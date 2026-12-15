#!/usr/bin/env bash
# ==============================================================================
# Trithemius — Automated Setup for macOS & Linux
# ==============================================================================

set -e

# Terminal colors
BOLD='\033[1m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "\n${BOLD}${CYAN}======================================================================${NC}"
echo -e "${BOLD}${CYAN}          TRITHEMIUS — Automated Setup for macOS & Linux            ${NC}"
echo -e "${BOLD}${CYAN}======================================================================${NC}\n"

# 1. Detect Python 3.10+ interpreter
echo -e "${CYAN}[1/3] Checking Python installation...${NC}"

find_python() {
    for candidate in python3.13 python3.12 python3.11 python3.10 /opt/homebrew/bin/python3.11 /usr/local/bin/python3.11 python3 /opt/homebrew/bin/python3; do
        if command -v "$candidate" >/dev/null 2>&1; then
            PY_MAJOR=$("$candidate" -c "import sys; print(sys.version_info.major)" 2>/dev/null || echo "0")
            PY_MINOR=$("$candidate" -c "import sys; print(sys.version_info.minor)" 2>/dev/null || echo "0")
            if [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -ge 10 ]; then
                echo "$candidate"
                return 0
            fi
        fi
    done
    return 1
}

PYTHON_BIN=$(find_python || true)

if [ -z "$PYTHON_BIN" ]; then
    echo -e "\n  ${RED}✗ Could not find Python 3.10+.${NC}"
    echo -e "    Please install Python 3.10+ (e.g. ${BOLD}brew install python@3.11${NC}) and re-run ${BOLD}./install.sh${NC}\n"
    exit 1
fi

PY_VER=$("$PYTHON_BIN" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo -e "  ${GREEN}✓ Using Python: $PYTHON_BIN (v$PY_VER)${NC}"

# 2. Setup Virtual Environment
echo -e "\n${CYAN}[2/3] Setting up Python virtual environment (venv)...${NC}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"

# If venv exists with different/incompatible python, recreate it
if [ -d "$VENV_DIR" ]; then
    CURRENT_VENV_PY=$("$VENV_DIR/bin/python" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null || echo "0.0")
    if [ "$CURRENT_VENV_PY" != "$PY_VER" ]; then
        echo -e "  Rebuilding venv to match compatible Python $PY_VER (previous was $CURRENT_VENV_PY)..."
        rm -rf "$VENV_DIR"
    fi
fi

if [ ! -d "$VENV_DIR" ]; then
    echo -e "  Creating virtual environment with $PYTHON_BIN..."
    "$PYTHON_BIN" -m venv "$VENV_DIR"
    echo -e "  ${GREEN}✓ Virtual environment created.${NC}"
else
    echo -e "  ${GREEN}✓ Existing compatible virtual environment found.${NC}"
fi

# Activate venv
source "$VENV_DIR/bin/activate"

# 3. Install Python dependencies
echo -e "\n${CYAN}[3/3] Installing Python dependencies...${NC}"
pip install --upgrade pip --quiet

echo -e "  Installing dependencies from requirements.txt..."
pip install -r "$SCRIPT_DIR/requirements.txt"

echo -e "  Installing trithemius CLI entrypoint (editable)..."
pip install --no-deps --no-build-isolation -e "$SCRIPT_DIR" --quiet || echo -e "  ${YELLOW}! Editable install skipped (use ./venv/bin/python trithemius.py)${NC}"

echo -e "  ${GREEN}✓ Dependencies check completed.${NC}"

echo -e "  Building optional native acceleration libraries (non-fatal if compiler unavailable)..."
"$VENV_DIR/bin/python" -c "from ciphers.native_accel import compile_native_dylib; print('  Native C99 engine:', 'built' if compile_native_dylib() else 'skipped (Python/NumPy fallback)')" || true
if [ "$(uname -s)" = "Darwin" ]; then
    "$VENV_DIR/bin/python" -c "from ciphers.metal_accel import compile_metal_dylib; print('  Apple Metal engine:', 'built' if compile_metal_dylib() else 'skipped (CPU fallback)')" || true
fi
if command -v cargo >/dev/null 2>&1 && "$VENV_DIR/bin/python" -m maturin --version >/dev/null 2>&1; then
    VIRTUAL_ENV="$VENV_DIR" "$VENV_DIR/bin/python" -m maturin develop --release -m "$SCRIPT_DIR/trithemius_rs/Cargo.toml" && echo "  Rust Tier-2C engine: built" || echo "  Rust Tier-2C engine: skipped (Python fallback)"
fi

echo -e "\n${BOLD}${GREEN}======================================================================${NC}"
echo -e "${BOLD}${GREEN}                   SETUP COMPLETED SUCCESSFULLY!                      ${NC}"
echo -e "${BOLD}${GREEN}======================================================================${NC}"
echo -e "\nTo start the Trithemius Terminal Workstation, run:"
echo -e "  ${BOLD}${CYAN}./start.sh${NC}   (or: ${CYAN}./venv/bin/trithemius${NC} / ${CYAN}python3 trithemius.py${NC})\n"
echo -e "To run on low-spec hardware (reduced memory footprint):"
echo -e "  ${BOLD}${CYAN}./start.sh --low-spec${NC}\n"
