#!/usr/bin/env bash

###############################################################################
# MSEF Common Library
###############################################################################

set -euo pipefail

###############################################################################
# Project paths
###############################################################################

# Set SCRIPT_DIR to the parent 'scripts/' directory, not 'scripts/lib/'
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Project root is one level above 'scripts/'
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

RESULTS_DIR="${RESULTS_DIR:-$PROJECT_ROOT/results}"

JSON_DIR="$RESULTS_DIR/json"
TXT_DIR="$RESULTS_DIR/txt"
LOG_DIR="$RESULTS_DIR/logs"
TMP_DIR="$RESULTS_DIR/tmp"

mkdir -p \
    "$RESULTS_DIR" \
    "$JSON_DIR" \
    "$TXT_DIR" \
    "$LOG_DIR" \
    "$TMP_DIR"


###############################################################################

# Colours

###############################################################################



RED="\033[0;31m"

GREEN="\033[0;32m"

YELLOW="\033[1;33m"

BLUE="\033[0;34m"

NC="\033[0m"



###############################################################################

# Logging

###############################################################################

log_info() {
echo -e "${BLUE}[INFO]${NC} $*"
}



log_warn() {
echo -e "${YELLOW}[WARN]${NC} $*"
}

log_error() {
echo -e "${RED}[ERROR]${NC} $*" >&2
}

log_success() {
echo -e "${GREEN}[PASS]${NC} $*"
}


###############################################################################

# Timestamp

###############################################################################

timestamp() {
date -u +"%Y-%m-%dT%H:%M:%SZ"
}

###############################################################################
# Banner
###############################################################################
banner() {
    print_banner "$@"
}


print_banner() {
cat <<EOF
==========================================
$1
==========================================
EOF
}

###############################################################################
# Require command
###############################################################################
require_file() {
    local file="$1"
    [[ -f "$file" ]] || {
        echo "Required file not found: $file"
        exit 1
    }
}


require_command() {
command -v "$1" >/dev/null 2>&1 || {
log_error "$1 is not installed."
exit 1
}
}



###############################################################################

# Initialise Framework

###############################################################################



init_framework() {



require_command kubectl

require_command jq

require_command awk



} 

###############################################################################
# Calculate ratio (returns value between 0.00 and 1.00)
###############################################################################

calculate_ratio() {

    local numerator="$1"
    local denominator="$2"

    if [[ "$denominator" -eq 0 ]]; then
        echo "calculate_ratio: denominator is 0, refusing to invent a value" >&2
        return 1
    fi

    awk -v n="$numerator" -v d="$denominator" \
        'BEGIN { printf "%.2f", n/d }'
}

###############################################################################
# Exit with error
###############################################################################

fail() {
    log_error "$1"
    exit 1
}