#!/usr/bin/env bash
# Make the Linux packages from dist/waregone (run scripts/build-app.sh first).
#   scripts/build-packages.sh          both packages
#   scripts/build-packages.sh deb      dist/waregone_<version>_amd64.deb
#   scripts/build-packages.sh arch     dist/waregone-<version>-1-x86_64.pkg.tar.zst (needs makepkg)
# No root needed. The .deb needs only tar, xz and ar, so it can be built on any Linux.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022
what="${1:-all}"
case "$what" in all | deb | arch) ;; *) echo "usage: $0 [deb|arch]" >&2; exit 2 ;; esac
[[ "$(uname -m)" == x86_64 ]] || { echo "error: only x86_64 is supported" >&2; exit 1; }
for f in waregone bin/wg bin/wg-agent; do
    [[ -x "dist/waregone/$f" ]] || { echo "error: dist/waregone/$f missing: run scripts/build-app.sh first" >&2; exit 1; }
done
version="$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -n1)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "error: bad version '$version'" >&2; exit 1; }

# The file tree that both packages contain.
root="$PWD/build/pkgroot"
rm -rf "$root"
mkdir -p "$root/usr/lib" "$root/usr/bin"
cp -a dist/waregone "$root/usr/lib/waregone"
ln -s ../lib/waregone/waregone "$root/usr/bin/waregone"
ln -s ../lib/waregone/bin/wg-agent "$root/usr/bin/wg-agent"
ln -s ../lib/waregone/bin/wg "$root/usr/bin/waregone-wg"    # "wg" is the WireGuard command
install -D -m 644 packaging/linux/waregone.desktop "$root/usr/share/applications/waregone.desktop"
for s in 16 32 48 64 128 256; do
    install -D -m 644 "packaging/build-icons/waregone-$s.png" "$root/usr/share/icons/hicolor/${s}x${s}/apps/waregone.png"
done
install -D -m 644 packaging/build-icons/waregone.svg "$root/usr/share/icons/hicolor/scalable/apps/waregone.svg"
install -D -m 644 README.md "$root/usr/share/doc/waregone/README.md"
ln -s ../../../lib/waregone/licenses "$root/usr/share/doc/waregone/licenses"
chmod -R u=rwX,go=rX "$root"

if [[ "$what" != arch ]]; then
    w="$PWD/build/deb"
    rm -rf "$w" && mkdir -p "$w/control"
    # The programs need the glibc of the build computer or newer.
    glibc="$(getconf GNU_LIBC_VERSION | cut -d' ' -f2)"
    sed -e "s/@VERSION@/$version/" -e "s/@GLIBC@/$glibc/" \
        -e "s/@SIZE@/$(du -sk --apparent-size "$root" | cut -f1)/" packaging/linux/control.in > "$w/control/control"
    cat > "$root/usr/share/doc/waregone/copyright" <<'COPYRIGHT'
Waregone is free software under the GNU General Public License, version 3 or later.
The full text is in /usr/share/common-licenses/GPL-3 and in
/usr/lib/waregone/licenses/LICENSE.txt. The licences of the parts from other projects are
in /usr/lib/waregone/licenses/THIRD-PARTY.txt.
COPYRIGHT
    (cd "$root" && find . -type f -printf '%P\0' | sort -z | xargs -0 md5sum) > "$w/control/md5sums"
    tarf=(--owner=0 --group=0 --numeric-owner --sort=name --format=gnu)
    tar "${tarf[@]}" -C "$w/control" -cJf "$w/control.tar.xz" ./control ./md5sums
    tar "${tarf[@]}" -C "$root" -c . | xz -T4 -6 > "$w/data.tar.xz"
    echo 2.0 > "$w/debian-binary"
    deb="$PWD/dist/waregone_${version}_amd64.deb"
    rm -f "$deb"
    (cd "$w" && ar rcD "$deb" debian-binary control.tar.xz data.tar.xz)
    echo "Built: $deb"
fi
if [[ "$what" != deb ]]; then
    WG_VERSION="$version" WG_PKGROOT="$root" PKGDEST="$PWD/dist" BUILDDIR="$PWD/build/arch" \
        bash -c 'cd packaging/arch && makepkg --force --nodeps --clean'
    echo "Built: dist/waregone-$version-1-x86_64.pkg.tar.zst"
fi
