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
layer1_require_image trivy "$LAYER1_IMAGE_JAMMY" image_jammy vulnerable-image-jammy
layer1_require_dependency_inputs

A="$LAYER1_ARTIFACTS"

echo "=========================================="
echo "Running Trivy scans"
echo "=========================================="

layer1_scan trivy --category image --scan-id image --scan-type image -- \
    trivy image --quiet --scanners vuln --format json "$LAYER1_IMAGE"

# NON-DEFAULT setting, reported as a separate row and never merged into the
# image result above (category "image@<variant>", see compare_findings.py).
# For an end-of-life Ubuntu release Trivy keeps the ESM-only fixes in a separate
# database bucket ("ubuntu 18.04-ESM") that it queries only when the image has
# Ubuntu Pro enabled. --distro (experimental, Trivy >= 0.59) makes it query that
# bucket. Trivy's documentation does not describe this use of the flag; it is
# run here only to show what the default leaves out (READINESS.md, check A1).
layer1_scan trivy --category "image@distro-18.04-ESM" --scan-id image-distro-esm --scan-type image --     trivy image --quiet --scanners vuln --format json --distro ubuntu/18.04-ESM "$LAYER1_IMAGE"

# Second test image, supported release (22.04): default settings, like the first scan.
layer1_scan trivy --category image-jammy --scan-id image-jammy --scan-type image -- \
    trivy image --quiet --scanners vuln --format json "$LAYER1_IMAGE_JAMMY"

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
