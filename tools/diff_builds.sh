#!/usr/bin/env bash
# lang: bash — file: tools/diff_builds.sh
# Driver for recovering the 27.3 fix from a 27.2.1 -> 27.3 binary delta.
# Requires: ipsw (blacktop/ipsw) on PATH; a diff tool (Diaphora/BinDiff/Ghidra
# Version Tracking) for the actual function matching. See chain/recover_trigger.md.
#
# usage: tools/diff_builds.sh <old.ipsw> <new.ipsw> <workdir>
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <old.ipsw> <new.ipsw> <workdir>" >&2
    exit 2
fi
OLD="$1"; NEW="$2"; WORK="$3"

command -v ipsw >/dev/null 2>&1 || {
    echo "[!] ipsw not found: https://github.com/blacktop/ipsw (brew install blacktop/tap/ipsw)" >&2
    exit 1
}

mkdir -p "$WORK/old" "$WORK/new"

for side in old new; do
    ipsw_path=""
    [[ $side == old ]] && ipsw_path="$OLD" || ipsw_path="$NEW"
    echo "[*] extracting $side ($ipsw_path)"
    # kernelcache + dyld_shared_cache are decrypted/extracted directly
    ipsw extract --kernel "$ipsw_path" --output "$WORK/$side"
    ipsw extract --dyld   "$ipsw_path" --output "$WORK/$side"
done

echo "[+] outputs:"
find "$WORK" -maxdepth 3 -type f \( -name 'kernelcache*' -o -name 'dyld_shared_cache*' \) -print

cat <<'EOF'

Next (see chain/recover_trigger.md):

  1. kernelcache pair  -> Diaphora/BinDiff; look at the component from the CVE
     (APFS / ANE / AVEVideoEncoder / IOSurfaceAccelerator / SMB / Kernel / ...)
  2. dyld cache pair   -> diff the framework/dylib named by the CVE
  3. FaceTime / daemons not in dyld cache:
       - extract the filesystem (decrypt it first; ipsw handles encrypted DMGs
         when given the key)
       - locate the Mach-O by CFBundleIdentifier (e.g. com.apple.FaceTime)
       - Diaphora/BinDiff old vs new; the added bounds check is the fix
  4. From the added check, write the trigger for the OLD build and confirm with
     tools/sandbox_probe on a device running that build.
EOF
