#!/usr/bin/env bash
# Install the package in a clean container, run the programs, and remove the package.
# Run it only in a container, as root: it installs and removes system packages.
#   test-package.sh deb|arch     (the repository is in /src, or in $SRC)
set -euo pipefail
src="${SRC:-/src}"
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo "error: run this only in a container" >&2; exit 1; }
case "${1:-}" in
deb)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends "$src"/dist/waregone_*_amd64.deb >/dev/null
    remove() { apt-get purge -y -qq waregone >/dev/null; } ;;
arch)
    pacman -Syu --noconfirm >/dev/null
    pacman -U --noconfirm "$src"/dist/waregone-*-x86_64.pkg.tar.zst >/dev/null
    remove() { pacman -R --noconfirm waregone >/dev/null; } ;;
*) echo "usage: $0 deb|arch" >&2; exit 2 ;;
esac

waregone-wg --version
wg-agent --version
waregone --help >/dev/null
for f in LICENSE.txt LGPL-3.0.txt THIRD-PARTY.txt; do [[ -s "/usr/lib/waregone/licenses/$f" ]]; done

t="$(mktemp -d)"
export HOME="$t/home" WAREGONE_HOME="$t/home/.waregone"
mkdir -p "$HOME" "$t/data"
echo "hello" > "$t/data/clean.txt"
# The EICAR test text (harmless), in two parts so that this script is not a test file.
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$t/data/eicar.com"
rc=0; waregone-wg scan --no-clamav "$t/data" > "$t/out" || rc=$?
cat "$t/out"
[[ $rc -eq 1 ]] && grep -q eicar.com "$t/out" || { echo "error: wg did not find the test file" >&2; exit 1; }
rc=0; waregone scan "$t/data" > "$t/out" || rc=$?
grep -q eicar.com "$t/out" || { cat "$t/out"; echo "error: waregone scan did not find the test file (code $rc)" >&2; exit 1; }

# The window must open and stay open (no display: Qt uses its offscreen mode).
rc=0; QT_QPA_PLATFORM=offscreen timeout 15 waregone > "$t/gui" 2>&1 || rc=$?
[[ $rc -eq 124 ]] || { cat "$t/gui"; echo "error: the app stopped with code $rc" >&2; exit 1; }
# The X11 plug-in must find all its libraries.
xcb="$(find /usr/lib/waregone -name libqxcb.so)"
if LD_LIBRARY_PATH="$(find /usr/lib/waregone/_internal -name 'libQt6Core*' -printf '%h\n' | head -n1):/usr/lib/waregone/_internal" \
    ldd "$xcb" | grep "not found"; then
    echo "error: libraries missing for $xcb" >&2; exit 1
fi

remove
for p in /usr/lib/waregone /usr/bin/waregone /usr/bin/wg-agent /usr/bin/waregone-wg; do
    [[ ! -e "$p" && ! -L "$p" ]] || { echo "error: $p stays after the removal" >&2; exit 1; }
done
echo "package test passed"
