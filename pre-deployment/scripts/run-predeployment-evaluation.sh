#!/usr/bin/env bash
###############################################################################
# Kubernetes MSEF - Layer 1 pre-deployment evaluation (full pipeline)
#
# usage: run-predeployment-evaluation.sh [--run-dir DIR]   (or LAYER1_RUN_DIR)
#        default run dir: <repo>/results/runs/layer1-<UTC timestamp>/
#
# 1. builds the two vulnerable test images (bionic: stratum B; jammy: stratum A)
# 2. runs every Trivy and Snyk scan (run-trivy.sh, run-synk.sh)
# 3. matches findings against ground truth (compare_findings.py compare)
# 4. renders the report
#
# Any failing scan, missing/empty/{}-valued/invalid scanner output or
# unmapped ground-truth entry stops the pipeline with a non-zero exit before
# any metric is written.
###############################################################################

set -euo pipefail

# shellcheck source=lib-layer1.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-layer1.sh"
layer1_setup new "$@"

for tool in docker trivy snyk; do
    layer1_require_cmd "$tool"
done

for required in \
    "$LAYER1_ARTIFACTS/vulnerable-image/Dockerfile" \
    "$LAYER1_ARTIFACTS/vulnerable-image-jammy/Dockerfile" \
    "$LAYER1_ARTIFACTS/vulnerable-manifests" \
    "$LAYER1_ARTIFACTS/vulnerable-terraform" \
    "$LAYER1_ARTIFACTS/vulnerable-secrets" \
    "$LAYER1_ARTIFACTS/vulnerable-dependencies" \
    "$LAYER1_ARTIFACTS/vulnerable-workflow"; do
    [ -e "$required" ] || layer1_die "missing test artifact: $required"
done

echo "=================================================="
echo "Building $LAYER1_IMAGE"
echo "=================================================="
"$LAYER1_PY" "$LAYER1_COMPARATOR" run-logged --run-dir "$LAYER1_RUN_DIR" \
    --label docker-build -- \
    docker build -t "$LAYER1_IMAGE" "$LAYER1_ARTIFACTS/vulnerable-image" ||
    layer1_die "docker build failed"

echo "=================================================="
echo "Building $LAYER1_IMAGE_JAMMY"
echo "=================================================="
"$LAYER1_PY" "$LAYER1_COMPARATOR" run-logged --run-dir "$LAYER1_RUN_DIR" \
    --label docker-build-jammy -- \
    docker build -t "$LAYER1_IMAGE_JAMMY" "$LAYER1_ARTIFACTS/vulnerable-image-jammy" ||
    layer1_die "docker build of the jammy image failed"

echo "=================================================="
echo "Verifying the image ground truth inside the image"
echo "=================================================="
# Independent of the scanners: every ground-truth CVE must belong to a package
# that is installed at a version older than Ubuntu's fix. Stops the pipeline
# otherwise (2026-12-01: four of the five v1 CVEs were not in the image).
"$LAYER1_PY" "$LAYER1_SCRIPTS_DIR/verify_image_ground_truth.py" --image "$LAYER1_IMAGE" --run-dir "$LAYER1_RUN_DIR" ||
    layer1_die "image ground truth is not confirmed by the image; see $LAYER1_RUN_DIR/image-ground-truth-verification.json"
"$LAYER1_PY" "$LAYER1_SCRIPTS_DIR/verify_image_ground_truth.py" --image "$LAYER1_IMAGE_JAMMY" --run-dir "$LAYER1_RUN_DIR" \
    --ground-truth "$LAYER1_DIR/ground-truth/images-jammy.json" --tag jammy ||
    layer1_die "jammy image ground truth is not confirmed by the image; see $LAYER1_RUN_DIR/image-ground-truth-verification-jammy.json"

# Run both runners even if the first fails, so that every failing scan is
# reported in one pass; then refuse to compare.
SCAN_FAILURES=0
"$LAYER1_SCRIPTS_DIR/run-trivy.sh" --run-dir "$LAYER1_RUN_DIR" || SCAN_FAILURES=$((SCAN_FAILURES + 1))
"$LAYER1_SCRIPTS_DIR/run-synk.sh" --run-dir "$LAYER1_RUN_DIR" || SCAN_FAILURES=$((SCAN_FAILURES + 1))
if [ "$SCAN_FAILURES" -ne 0 ]; then
    layer1_die "$SCAN_FAILURES scanner runner(s) failed; no comparison was computed. Run directory: $LAYER1_RUN_DIR"
fi

echo "=================================================="
echo "Comparing findings with ground truth"
echo "=================================================="
"$LAYER1_PY" "$LAYER1_COMPARATOR" compare --run-dir "$LAYER1_RUN_DIR" --tools "$LAYER1_TOOLS"
"$LAYER1_PY" "$LAYER1_COMPARATOR" normalize --run-dir "$LAYER1_RUN_DIR" --tools "$LAYER1_TOOLS"
"$LAYER1_PY" "$LAYER1_COMPARATOR" report --run-dir "$LAYER1_RUN_DIR" --tools "$LAYER1_TOOLS"

echo
echo "Layer 1 evaluation complete."
echo "  run metadata : $LAYER1_RUN_DIR/run.json"
echo "  raw scans    : $LAYER1_RUN_DIR/scans/"
echo "  comparison   : $LAYER1_RUN_DIR/comparison/comparison.json"
echo "  metrics      : $LAYER1_RUN_DIR/comparison/metrics/"
echo "  report       : $LAYER1_RUN_DIR/comparison/report.md"
