#!/usr/bin/env bash
# install.sh — bootstrap Python project on Linux/macOS
set -euo pipefail

PYTHON_BIN="${PYTHON_BIN:-python3}"
VENV_DIR="${VENV_DIR:-.venv}"

echo "==> Checking Python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || {
  echo "ERROR: $PYTHON_BIN not found. Install Python 3.10+ first." >&2
  exit 1
}

echo "==> Creating virtual environment in $VENV_DIR"
"$PYTHON_BIN" -m venv "$VENV_DIR"

# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"

echo "==> Upgrading pip"
python -m pip install --upgrade pip

echo "==> Installing requirements"
pip install -r requirements.txt

echo "==> Done. Activate with: source $VENV_DIR/bin/activate"
