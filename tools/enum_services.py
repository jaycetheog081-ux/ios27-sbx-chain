#!/usr/bin/env python3
# lang: Python 3 — file: tools/enum_services.py
# Enumerate MachServices advertised by launchd plists in an extracted iOS
# rootfs. Feed the output (one service per line) to sandbox_probe on device to
# find which services a sandboxed app can actually look up.
#
# usage: enum_services.py <rootfs> [--all]
#   default: prints service names only
#   --all:   prints name <TAB> plist <TAB> program
import glob
import os
import plistlib
import sys


def iter_plists(rootfs):
    for sub in ("System/Library/LaunchDaemons", "System/Library/LaunchAgents"):
        for path in sorted(glob.glob(os.path.join(rootfs, sub.lstrip("/"), "*.plist"))):
            yield path


def main(argv):
    if len(argv) < 2:
        print(__doc__ or "usage: enum_services.py <rootfs> [--all]", file=sys.stderr)
        return 2
    rootfs = argv[1]
    show_all = "--all" in argv[2:]
    seen = set()
    for path in iter_plists(rootfs):
        try:
            with open(path, "rb") as fh:
                pl = plistlib.load(fh)
        except Exception:
            continue
        services = pl.get("MachServices") or {}
        if not isinstance(services, dict):
            continue
        label = pl.get("Label", os.path.basename(path))
        program = pl.get("Program", "")
        for name in services:
            if name in seen:
                continue
            seen.add(name)
            if show_all:
                print(f"{name}\t{label}\t{program}")
            else:
                print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
