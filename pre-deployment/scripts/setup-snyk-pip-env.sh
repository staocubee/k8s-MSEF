#!/usr/bin/env bash
# Build the Python environment that "snyk test --package-manager=pip" inspects.
# Snyk resolves a requirements.txt against the packages installed for the given
# interpreter, so the pinned (deliberately old) versions must be installed.
# They conflict with each other (requests 2.19.1 wants urllib3 < 1.24), hence
# --no-deps plus the transitive dependencies by hand, and they need an old
# interpreter (Pillow 6.2.0 has wheels up to Python 3.8).
#
# usage: setup-snyk-pip-env.sh [VENV_DIR]   (default ~/snyk-pip-venv)
#        PY36=/usr/bin/python3 by default (Oracle Linux 8 platform Python 3.6)
# then:  export SNYK_PYTHON_CMD=<VENV_DIR>/bin/python
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REQ="$HERE/../test-artifacts/vulnerable-dependencies/requirements.txt"
VENV="${1:-$HOME/snyk-pip-venv}"
"${PY36:-/usr/bin/python3}" -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q --no-deps -r "$REQ"
"$VENV/bin/pip" install -q sqlparse pytz Werkzeug click itsdangerous MarkupSafe "chardet<3.1" "idna<2.8" certifi || true
"$VENV/bin/pip" list
echo "export SNYK_PYTHON_CMD=$VENV/bin/python"
