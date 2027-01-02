#!/bin/sh
# ==============================================================================
# Script Name:   run.sh
# Description:   Universal launcher for OSPF TopoViz (Linux/macOS/WSL).
# Author:        Mai Tan Duc <ducmai.network@gmail.com>
# Created:       2026-10-10
# Version:       1.0.0
# License:       MIT
# ==============================================================================
# Usage:         ./run.sh [options]
# ==============================================================================

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$ROOT_DIR/.venv"

find_venv_python() {
    if [ -x "$VENV_DIR/bin/python" ]; then
        printf '%s\n' "$VENV_DIR/bin/python"
    elif [ -x "$VENV_DIR/Scripts/python.exe" ]; then
        printf '%s\n' "$VENV_DIR/Scripts/python.exe"
    fi
}

VENV_PYTHON="$(find_venv_python)"

# 1. Initialize config/settings.yaml and .env from examples if missing
if [ ! -f "$ROOT_DIR/config/settings.yaml" ] && [ -f "$ROOT_DIR/config/settings.yaml.example" ]; then
    (umask 077 && cp "$ROOT_DIR/config/settings.yaml.example" "$ROOT_DIR/config/settings.yaml")
    chmod 600 "$ROOT_DIR/config/settings.yaml"
    echo "Initialized config/settings.yaml from template."
fi

if [ ! -f "$ROOT_DIR/.env" ] && [ -f "$ROOT_DIR/.env.example" ]; then
    (umask 077 && cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env")
    chmod 600 "$ROOT_DIR/.env"
    echo "Initialized .env from template."
fi

# 2. Export environment variables from .env if present
if [ -f "$ROOT_DIR/.env" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$ROOT_DIR/.env"
    set +a
fi

# 3. Check and bootstrap virtual environment if missing
if [ -z "$VENV_PYTHON" ]; then
    echo "Virtual environment not found in .venv. Initializing..."

    PYTHON_CMD=""
    if command -v python3 >/dev/null 2>&1; then
        PYTHON_CMD="python3"
    elif command -v python >/dev/null 2>&1; then
        PYTHON_CMD="python"
    else
        echo "Error: Python 3 is not installed or not in PATH."
        exit 1
    fi

    "$PYTHON_CMD" -m venv "$VENV_DIR" || exit 1
    VENV_PYTHON="$(find_venv_python)"
    if [ -z "$VENV_PYTHON" ]; then
        echo "Error: Virtual environment Python executable not found in $VENV_DIR."
        exit 1
    fi

    if [ -f "$ROOT_DIR/requirements.lock" ]; then
        echo "Installing locked dependencies..."
        "$VENV_PYTHON" -m pip install --quiet -r "$ROOT_DIR/requirements.lock" || exit 1
    elif [ -f "$ROOT_DIR/requirements.txt" ]; then
        echo "Installing dependencies from requirements.txt..."
        "$VENV_PYTHON" -m pip install --quiet -r "$ROOT_DIR/requirements.txt" || exit 1
    fi
fi

# 4. Execute main.py with virtual environment python forwarding all arguments
exec "$VENV_PYTHON" "$ROOT_DIR/main.py" "$@"
