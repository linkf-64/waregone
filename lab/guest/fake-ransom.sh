#!/usr/bin/env bash
# SAFE fake ransomware for the Waregone lab (Linux guest).
# It changes files ONLY in the test folder that you give as argument.
# The folder must hold the marker file .wg-lab-testfolder. Without it, the script stops.
# It keeps no key: "encryption" means random bytes. It sends nothing anywhere.
#   fake-ransom.sh TESTDIR [DELAY_MS]
set -euo pipefail
dir="${1:-}"
delay_ms="${2:-100}"
marker=".wg-lab-testfolder"
[[ -n "$dir" && -d "$dir" && ! -L "$dir" ]] || { echo "fake-ransom: need a real test folder" >&2; exit 2; }
[[ -f "$dir/$marker" && ! -L "$dir/$marker" ]] || { echo "fake-ransom: marker $marker missing, refuse" >&2; exit 2; }
dir="$(cd "$dir" && pwd -P)"
case "$dir" in / | /home | /root | /etc | /usr | /var | /bin | /boot) echo "fake-ransom: refuse $dir" >&2; exit 2 ;; esac
while IFS= read -r -d '' f; do
    [[ -L "$f" || "$(basename "$f")" == "$marker" ]] && continue
    size="$(stat -c %s "$f")"
    head -c "$size" /dev/urandom >"$f"
    mv -- "$f" "$f.locked"
    sleep "$(awk -v ms="$delay_ms" 'BEGIN{printf "%.3f", ms/1000}')"
done < <(find "$dir" -maxdepth 4 -type f ! -name '*.locked' -print0 | sort -z)
echo "All your test files are encrypted (this is a lab simulation)." >"$dir/README_FAKE_RANSOM.txt"
