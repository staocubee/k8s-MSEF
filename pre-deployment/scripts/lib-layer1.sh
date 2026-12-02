#!/usr/bin/env bash
#############################################################
# MSEF Layer 1 (pre-deployment) - shared shell helpers.
# Sourced by the other scripts in this directory; not executed.
#
# Rules enforced here and by compare_findings.py:
#   - no result value is ever defaulted, estimated or hardcoded;
#   - every output goes to a run directory (--run-dir / LAYER1_RUN_DIR),
#     never to pre-deployment/{scans,normalized,metrics,results,timings}.
#############################################################

layer1_die() {
    echo "ERROR: $*" >&2
    exit 1
}

LAYER1_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAYER1_DIR="$(cd "$LAYER1_SCRIPTS_DIR/.." && pwd)"
LAYER1_REPO_ROOT="$(cd "$LAYER1_DIR/.." && pwd)"
LAYER1_ARTIFACTS="$LAYER1_DIR/test-artifacts"
LAYER1_COMPARATOR="$LAYER1_SCRIPTS_DIR/compare_findings.py"
# Names, not results: which image to scan and which tools to compare.
LAYER1_IMAGE="${LAYER1_IMAGE:-msef/vulnerable-image:latest}"
# Second test image on a supported release (category "image-jammy", ground truth images-jammy.json).
LAYER1_IMAGE_JAMMY="${LAYER1_IMAGE_JAMMY:-msef/vulnerable-image-jammy:latest}"
LAYER1_TOOLS="${LAYER1_TOOLS:-trivy,snyk}"
LAYER1_RUN_DIR="${LAYER1_RUN_DIR:-}"
LAYER1_PY=""

layer1_find_python() {
    local candidate
    for candidate in ${PYTHON:+"$PYTHON"} python3 python; do
        if command -v "$candidate" >/dev/null 2>&1 &&
            "$candidate" -c "import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)" >/dev/null 2>&1; then
            LAYER1_PY="$candidate"
            return 0
        fi
    done
    layer1_die "Python >= 3.7 is required (tried \$PYTHON, python3, python)."
}

# layer1_setup new|existing "$@"
#   new      : --run-dir is optional; default is
#              <repo>/results/runs/layer1-<UTC timestamp>/ ; run.json is created.
#   existing : the run directory must already contain run.json.
layer1_setup() {
    local mode="$1"
    shift
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --run-dir)
                [ "$#" -ge 2 ] || layer1_die "--run-dir needs a value"
                LAYER1_RUN_DIR="$2"
                shift 2
                ;;
            --run-dir=*)
                LAYER1_RUN_DIR="${1#--run-dir=}"
                shift
                ;;
            -h | --help)
                echo "usage: $(basename "$0") [--run-dir DIR]   (or env LAYER1_RUN_DIR)"
                exit 0
                ;;
            *)
                layer1_die "unknown argument: $1 (usage: $(basename "$0") [--run-dir DIR])"
                ;;
        esac
    done
    layer1_find_python
    [ -f "$LAYER1_COMPARATOR" ] || layer1_die "missing $LAYER1_COMPARATOR"
    if [ "$mode" = "new" ]; then
        if [ -z "$LAYER1_RUN_DIR" ]; then
            # Same rule as scripts/lib/msef_common.py: a run is a rehearsal unless
            # MSEF_PUBLICATION=1 was set explicitly.
            if [ -n "${MSEF_RESULTS_ROOT:-}" ]; then L1_ROOT="$MSEF_RESULTS_ROOT"
            elif [ "${MSEF_PUBLICATION:-}" = 1 ]; then L1_ROOT="$LAYER1_REPO_ROOT/results"
            else L1_ROOT="$LAYER1_REPO_ROOT/results/rehearsal"; fi
            LAYER1_RUN_DIR="$L1_ROOT/runs/layer1-$(date -u +%Y%m%dT%H%M%SZ)"
        fi
        mkdir -p "$LAYER1_RUN_DIR" || layer1_die "cannot create $LAYER1_RUN_DIR"
        LAYER1_RUN_DIR="$(cd "$LAYER1_RUN_DIR" && pwd)"
        layer1_refuse_legacy_dir
        "$LAYER1_PY" "$LAYER1_COMPARATOR" init-run \
            --run-dir "$LAYER1_RUN_DIR" --repo-root "$LAYER1_REPO_ROOT" >/dev/null ||
            layer1_die "could not initialise run directory $LAYER1_RUN_DIR"
    else
        [ -n "$LAYER1_RUN_DIR" ] ||
            layer1_die "a run directory is required: pass --run-dir DIR or set LAYER1_RUN_DIR"
        [ -f "$LAYER1_RUN_DIR/run.json" ] ||
            layer1_die "$LAYER1_RUN_DIR is not a Layer 1 run directory (run.json missing)"
        LAYER1_RUN_DIR="$(cd "$LAYER1_RUN_DIR" && pwd)"
        layer1_refuse_legacy_dir
    fi
    export LAYER1_RUN_DIR
    # stderr, so that wrappers which print a metric keep stdout pure JSON
    echo "Layer 1 run directory: $LAYER1_RUN_DIR" >&2
}

# Nothing new may be written under pre-deployment/ (stale v1 outputs live there).
layer1_refuse_legacy_dir() {
    case "$LAYER1_RUN_DIR/" in
        "$LAYER1_DIR"/*)
            layer1_die "the run directory must not be inside pre-deployment/: $LAYER1_RUN_DIR"
            ;;
    esac
}

layer1_require_cmd() {
    command -v "$1" >/dev/null 2>&1 || layer1_die "$1 is not installed or not on PATH."
}

# layer1_require_image <tool> [image] [run.json section] [artifact directory]:
# both scanners must see the same, already built image. Defaults: the bionic image.
layer1_require_image() {
    layer1_require_cmd docker
    local image="${2:-$LAYER1_IMAGE}" section="${3:-image}" artifact="${4:-vulnerable-image}"
    local image_id
    image_id="$(docker image inspect --format "{{.Id}}" "$image")" ||
        layer1_die "image $image not found locally. Build it first:
       docker build -t $image $LAYER1_ARTIFACTS/$artifact"
    [ -n "$image_id" ] || layer1_die "docker returned an empty image id for $image"
    "$LAYER1_PY" "$LAYER1_COMPARATOR" annotate --run-dir "$LAYER1_RUN_DIR" \
        --section "$section" "name=$image" "id_seen_by_$1=$image_id" ||
        layer1_die "could not record the image id in run.json"
}

# Neither Trivy nor Snyk resolves npm dependencies from a bare package.json.
# Scanning without a lockfile would silently leave the npm ground-truth
# entries undetectable, so it is refused.
layer1_require_dependency_inputs() {
    local dir="$LAYER1_ARTIFACTS/vulnerable-dependencies"
    [ -f "$dir/package.json" ] || layer1_die "missing $dir/package.json"
    [ -f "$dir/requirements.txt" ] || layer1_die "missing $dir/requirements.txt"
    if [ ! -f "$dir/package-lock.json" ] && [ ! -f "$dir/yarn.lock" ] && [ ! -f "$dir/pnpm-lock.yaml" ]; then
        layer1_die "no npm lockfile in $dir.
       Neither scanner can resolve package.json without one, so the npm
       ground-truth entries could never be detected. Create and commit it:
         (cd $dir && npm install --package-lock-only)"
    fi
}

# layer1_scan <tool> <run-scan options...> -- <scanner command...>
# Counts a failure and keeps going so that every failing scan is reported;
# the caller must end with layer1_finish_scans, which exits non-zero.
LAYER1_FAILED_SCANS=0
layer1_scan() {
    local tool="$1"
    shift
    if ! "$LAYER1_PY" "$LAYER1_COMPARATOR" run-scan --run-dir "$LAYER1_RUN_DIR" --tool "$tool" "$@"; then
        LAYER1_FAILED_SCANS=$((LAYER1_FAILED_SCANS + 1))
    fi
}

layer1_finish_scans() {
    if [ "$LAYER1_FAILED_SCANS" -ne 0 ]; then
        layer1_die "$LAYER1_FAILED_SCANS $1 scan(s) FAILED. See the *.meta.json and *.stderr.log files in
       $LAYER1_RUN_DIR/scans
       No metric can be computed from this run directory; fix the cause and re-run with a fresh --run-dir."
    fi
    echo "All $1 scans completed. Sidecars: $LAYER1_RUN_DIR/scans/$1-*.meta.json"
}
