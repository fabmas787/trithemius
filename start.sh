#!/usr/bin/env bash
# ==============================================================================
# Trithemius — 1-Click Launcher for macOS & Linux
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"

if [ ! -d "$VENV_DIR" ]; then
    echo "[!] Virtual environment not found. Running setup first..."
    bash "$SCRIPT_DIR/install.sh"
fi

source "$VENV_DIR/bin/activate"
python3 "$SCRIPT_DIR/trithemius.py" "$@"
