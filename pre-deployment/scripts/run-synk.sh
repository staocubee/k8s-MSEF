#!/usr/bin/env bash
#############################################################
# MSEF Pre-Deployment Evaluation Framework (Layer 1)
# Snyk scans   (file name kept as run-synk.sh: the runbook references it)
#
# usage: run-synk.sh [--run-dir DIR]         (or env LAYER1_RUN_DIR)
#
# Prerequisites: snyk CLI, authenticated (SNYK_TOKEN or "snyk auth"),
# Snyk Code enabled for the org, the image built locally, an npm lockfile in
# vulnerable-dependencies, and a Python interpreter that has
# requirements.txt installed (SNYK_PYTHON_CMD).
#
# Snyk exit codes: 0 = no issues, 1 = issues found (both are SUCCESSFUL
# scans), 2 = failure, 3 = no supported projects detected.
# Every scan is executed by compare_findings.py run-scan, which writes
# <run-dir>/scans/snyk-<scan>.meta.json (exit code, tool version, command
# line, UTC start/end, wall time, sha256) and treats exit 2/3, empty output,
# {}, invalid JSON or a body with an "error" field as a hard failure.
# No placeholder file is ever written.
#
# "Not applicable": for the secrets and workflow targets only, exit code 3
# is the scanner's own statement that it supports no file in the target
# (Snyk Code analyses source code, not .env/.txt files; Snyk IaC does not
# analyse GitHub Actions workflows). That outcome is recorded as
# "supported": false with the reason and the scanner's stderr, and the
# comparison reports the category as "not applicable" for Snyk, not as 0%.
# Exit code 3 on any other scan is a failure.
#############################################################

set -euo pipefail

# shellcheck source=lib-layer1.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-layer1.sh"
layer1_setup new "$@"

layer1_require_cmd snyk

#############################################
# Authentication (checked before any scan)
#############################################

AUTH_METHOD=""
if [ -n "${SNYK_TOKEN:-}" ]; then
    AUTH_METHOD="SNYK_TOKEN environment variable"
elif [ -n "${SNYK_OAUTH_TOKEN:-}" ]; then
    AUTH_METHOD="SNYK_OAUTH_TOKEN environment variable"
else
    if ! CFG_API="$(snyk config get api)"; then
        layer1_die "\"snyk config get api\" failed; cannot determine the authentication state."
    fi
    if ! CFG_OAUTH="$(snyk config get INTERNAL_OAUTH_TOKEN_STORAGE)"; then
        layer1_die "\"snyk config get INTERNAL_OAUTH_TOKEN_STORAGE\" failed; cannot determine the authentication state."
    fi
    if [ -n "$CFG_API" ]; then
        AUTH_METHOD="API token stored by snyk auth (snyk config: api)"
    elif [ -n "$CFG_OAUTH" ]; then
        AUTH_METHOD="OAuth token stored by snyk auth"
    fi
    unset CFG_API CFG_OAUTH
fi
[ -n "$AUTH_METHOD" ] || layer1_die "Snyk is not authenticated.
       Export SNYK_TOKEN=<token> or run \"snyk auth\" before running Layer 1."

# Informational only (older CLIs have no "whoami"); it feeds no metric. A real
# authentication failure makes every scan exit 2 with an error body, which
# run-scan treats as a hard failure.
if snyk whoami --experimental >/dev/null 2>&1; then
    WHOAMI="verified"
else
    WHOAMI="not-verified"
    echo "WARNING: \"snyk whoami --experimental\" did not succeed; credentials are present but unverified." >&2
fi
"$LAYER1_PY" "$LAYER1_COMPARATOR" annotate --run-dir "$LAYER1_RUN_DIR" \
    --section snyk_auth "method=$AUTH_METHOD" "whoami=$WHOAMI" ||
    layer1_die "could not record the Snyk authentication state in run.json"

layer1_require_image snyk
layer1_require_image snyk "$LAYER1_IMAGE_JAMMY" image_jammy vulnerable-image-jammy
layer1_require_dependency_inputs

A="$LAYER1_ARTIFACTS"
PIP_CMD=()
if [ -n "${SNYK_PYTHON_CMD:-}" ]; then
    PIP_CMD=("--command=$SNYK_PYTHON_CMD")
fi

echo "=========================================="
echo "Running Snyk scans"
echo "=========================================="

layer1_scan snyk --category image --scan-id image --scan-type container -- \
    snyk container test "$LAYER1_IMAGE" --json

# Second test image, supported release (22.04).
layer1_scan snyk --category image-jammy --scan-id image-jammy --scan-type container -- \
    snyk container test "$LAYER1_IMAGE_JAMMY" --json

layer1_scan snyk --category manifests --scan-id manifests --scan-type iac -- \
    snyk iac test "$A/vulnerable-manifests" --json

layer1_scan snyk --category terraform --scan-id terraform --scan-type iac -- \
    snyk iac test "$A/vulnerable-terraform" --json

layer1_scan snyk --category secrets --scan-id secrets --scan-type code \
    --na-on-exit 3 -- \
    snyk code test "$A/vulnerable-secrets" --json

# --file is resolved against the working directory, not against a directory
# argument, so it is given as an absolute path (2026-12-01: the relative form
# failed with "Could not find the specified file"). The pip scan needs the
# pinned packages installed: see setup-snyk-pip-env.sh and SNYK_PYTHON_CMD.
# One scan per manifest: "--all-projects" would skip a project that fails to
# resolve and still exit as a success, i.e. a silent partial result.
layer1_scan snyk --category dependencies --scan-id dependencies-npm --scan-type oss -- \
    snyk test --file="$A/vulnerable-dependencies/package-lock.json" --json

layer1_scan snyk --category dependencies --scan-id dependencies-pip --scan-type oss -- \
    snyk test --file="$A/vulnerable-dependencies/requirements.txt" \
    --package-manager=pip ${PIP_CMD[@]+"${PIP_CMD[@]}"} --json

layer1_scan snyk --category workflows --scan-id workflows --scan-type iac \
    --na-on-exit 3 -- \
    snyk iac test "$A/vulnerable-workflow" --json

layer1_finish_scans snyk
