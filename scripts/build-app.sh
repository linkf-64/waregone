#!/usr/bin/env bash
# Build the Waregone desktop app for Linux into dist/waregone/.
# Then run scripts/install-linux.sh to add it to the application menu.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-.venv/bin/python}"
"$PY" -m pip install --quiet -e '.[app]'
"$PY" packaging/make_icons.py packaging/build-icons
"$PY" -m PyInstaller --noconfirm --clean --distpath dist --workpath build/pyinstaller packaging/waregone.spec
echo "Built: dist/waregone/waregone"
