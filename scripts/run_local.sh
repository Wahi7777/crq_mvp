#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment (.venv)..."
  python3.11 -m venv .venv
fi

echo "Activating virtual environment..."
source .venv/bin/activate

echo "Installing dependencies..."
pip install --upgrade pip
pip install -e ".[dev]"

echo "Starting uvicorn on http://127.0.0.1:8000 ..."
uvicorn app.main:app --reload

