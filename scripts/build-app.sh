#!/usr/bin/env bash
# Build the Waregone desktop app for Linux into dist/waregone/.
# Then run scripts/install-linux.sh to add it to the application menu,
# or scripts/build-packages.sh to make the .deb and the Arch package.
# The app contains the Rust programs wg and wg-agent (dist/waregone/bin/).
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-.venv/bin/python}"
command -v cargo >/dev/null || PATH="$HOME/.cargo/bin:$PATH"
(cd rust && cargo build --release --locked -p wg -p wg-agent)
"$PY" -m pip install --quiet -e '.[app]'
"$PY" packaging/make_icons.py packaging/build-icons
"$PY" -m PyInstaller --noconfirm --clean --distpath dist --workpath build/pyinstaller packaging/waregone.spec
install -D -m 755 -t dist/waregone/bin rust/target/release/wg rust/target/release/wg-agent
"$PY" packaging/make_licenses.py dist/waregone/licenses
echo "Built: dist/waregone/waregone"
