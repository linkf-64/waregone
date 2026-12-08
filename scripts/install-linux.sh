#!/usr/bin/env bash
# Install the built app (dist/waregone) for this user only. No root needed.
#   scripts/install-linux.sh            install or update
#   scripts/install-linux.sh --remove   uninstall (your settings and quarantine in ~/.waregone stay)
set -euo pipefail
cd "$(dirname "$0")/.."
APP="$HOME/.local/opt/waregone"
BIN="$HOME/.local/bin/waregone-app"
DESK="$HOME/.local/share/applications/waregone.desktop"
ICON_DIR="$HOME/.local/share/icons/hicolor"

if [[ "${1:-}" == "--remove" ]]; then
    rm -rf "$APP" "$BIN" "$DESK"
    rm -f "$ICON_DIR"/*/apps/waregone.png "$ICON_DIR/scalable/apps/waregone.svg"
    update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
    echo "Waregone removed."
    exit 0
fi

[[ -x dist/waregone/waregone ]] || { echo "error: run scripts/build-app.sh first" >&2; exit 1; }
rm -rf "$APP.new"
mkdir -p "$(dirname "$APP")" "$(dirname "$BIN")" "$(dirname "$DESK")"
cp -a dist/waregone "$APP.new"
rm -rf "$APP"
mv "$APP.new" "$APP"
ln -sf "$APP/waregone" "$BIN"

for s in 16 32 48 64 128 256; do
    mkdir -p "$ICON_DIR/${s}x${s}/apps"
    cp packaging/build-icons/waregone-$s.png "$ICON_DIR/${s}x${s}/apps/waregone.png"
done
mkdir -p "$ICON_DIR/scalable/apps"
cp packaging/build-icons/waregone.svg "$ICON_DIR/scalable/apps/waregone.svg"

cat > "$DESK" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Waregone
GenericName=Malware Scanner
Comment=Find malware and rootkits, stop ransomware, recover encrypted files
Exec=$APP/waregone
Icon=waregone
Terminal=false
Categories=System;Security;
Keywords=malware;virus;antivirus;ransomware;rootkit;scanner;security;
StartupWMClass=waregone
DESKTOP
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
gtk-update-icon-cache -q "$ICON_DIR" 2>/dev/null || true
echo "Installed. Open Waregone from the application menu, or run: $BIN"
