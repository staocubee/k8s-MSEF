#!/usr/bin/env bash
#############################################################
# MSEF Pre-Deployment Evaluation Framework (Layer 1)
# Trivy scans
#
# usage: run-trivy.sh [--run-dir DIR]        (or env LAYER1_RUN_DIR)
#
# Each scan is executed by compare_findings.py run-scan, which captures the
# raw JSON, exit code, tool version, command line, UTC start/end and wall
# time into <run-dir>/scans/trivy-<scan>.meta.json and FAILS on a non-zero
# exit code, empty output, {}, invalid JSON or an error body.
# No placeholder file is ever written.
#############################################################

set -euo pipefail

# shellcheck source=lib-layer1.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-layer1.sh"
layer1_setup new "$@"

layer1_require_cmd trivy
layer1_require_image trivy
layer1_require_dependency_inputs

A="$LAYER1_ARTIFACTS"

echo "=========================================="
echo "Running Trivy scans"
echo "=========================================="

layer1_scan trivy --category image --scan-id image --scan-type image -- \
    trivy image --quiet --scanners vuln --format json "$LAYER1_IMAGE"

layer1_scan trivy --category manifests --scan-id manifests --scan-type config -- \
    trivy config --quiet --format json "$A/vulnerable-manifests"

layer1_scan trivy --category terraform --scan-id terraform --scan-type config -- \
    trivy config --quiet --format json "$A/vulnerable-terraform"

layer1_scan trivy --category secrets --scan-id secrets --scan-type fs -- \
    trivy fs --quiet --scanners secret --format json "$A/vulnerable-secrets"

layer1_scan trivy --category dependencies --scan-id dependencies --scan-type fs -- \
    trivy fs --quiet --scanners vuln --format json "$A/vulnerable-dependencies"

# "trivy config" lists every file it recognises under Results. A valid report
# with no Results means Trivy has no checker for anything in the directory;
# that is recorded as supported=false ("not applicable"), not as 0 findings.
layer1_scan trivy --category workflows --scan-id workflows --scan-type config \
    --na-if-no-results -- \
    trivy config --quiet --format json "$A/vulnerable-workflow"

layer1_finish_scans trivy
