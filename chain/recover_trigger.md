# Recovering the trigger from the 27.2.1 → 27.3 delta

Apple's advisories give component, class and impact — not the bug. The trigger
for any 27.3-fixed CVE has to be read out of the binary difference between a
build that has the bug (27.2.1) and one where it is fixed (27.3). This is the
procedure; `tools/diff_builds.sh` is the driver.

## 0. Preconditions

- Both IPSWs (`iPhone_27.2.1_*.ipsw`, `iPhone_27.3_*.ipsw`).
- `ipsw` (blacktop) on PATH.
- A function-matching diff tool: Diaphora (IDA) or Ghidra Version Tracking.
- A device on 27.2.1 (and one on 27.3 to prove the fix) with a way to run a
  provisioned test binary — free provisioning with `get-task-allow` is enough.
- `tools/sandbox_probe.c` built and running inside that app (see README).

## 1. Extract the pair

```bash
bash tools/diff_builds.sh work/old.ipsw work/new.ipsw work/
```

This runs `ipsw extract --kernel` and `ipsw extract --dyld` for both builds.
Daemons that are not in the dyld shared cache (FaceTime for CVE-2026-132466)
live in the filesystem image:

```bash
# extract the filesystem from each IPSW (it is an encrypted DMG; ipsw handles
# the decryption — check `ipsw extract --help` for the exact flag in your version)
ipsw extract --filesystem work/old.ipsw --output work/old
ipsw extract --filesystem work/new.ipsw --output work/new
```

Locate the component binary by bundle id rather than by path — recent iOS ships
system apps in more than one place (rootfs `/Applications` and app cryptexes):

```bash
# on a mounted, decrypted rootfs (old and new)
grep -rl --include=Info.plist -A1 '<key>CFBundleIdentifier</key>' ...  # or plutil:
find / -name Info.plist 2>/dev/null | while read p; do
  v=$(plutil -extract CFBundleIdentifier raw "$p" 2>/dev/null)
  [ "$v" = "com.apple.FaceTime" ] && echo "$p"
done
```

For dyld-cache components (frameworks, system daemons), identify the dylib
image by the component name from the advisory and pull it from
`dyld_shared_cache_arm64e` on both builds.

## 2. Diff the component

- **Kernel / kext CVEs** (APFS, ANE, AVEVideoEncoder, IOSurfaceAccelerator,
  SMB, Kernel, Logging, IOHIDFamily, Secure Exclaves): diff the two
  `kernelcache` files in Diaphora. The touched function is the bug.
- **Userspace daemon CVEs** (FaceTime, TCC, Siri, Software Update, Game Center,
  BOM, FrontBoard): diff the Mach-O per-bundle. Match functions by structure
  (Diaphora), not by address — the layout shifts between builds.

What to look for in the diff, by bug class:

| class (advisory wording) | what appears in the fixed build |
|---|---|
| OOB write, "improved bounds checking" | new length check / clamp / `CMP`+branch before a copy or index write |
| OOB read, "improved input validation" | new size check before a load / copy |
| race condition, "additional validation" | new lock, new re-check, or moved check |
| path handling, "improved validation" | new path canonicalisation / `realpath` / symlink check |
| logic issue, "improved checks" | new condition / entitlement / signature check in the path |

The new check names the field and the object. In the old build, that check is
absent — that is the trigger surface.

## 3. Find the entry surface

The escaped context is only useful if a sandboxed app can reach the input that
hits the buggy function.

```bash
# what mach services does the daemon advertise?
python3 tools/enum_services.py /path/to/rootfs --all | grep -i <component>
# then on device, from inside the sandbox:
#   sandbox_probe services.txt
```

For a daemon reached via XPC/MIG, map the service name to its
handler/dispatch table in the binary (`__DATA` tables of string→function
pointers; `xpc_connection_create_mach_service`; `mach_msg` dispatch). The
affected parse routine is reachable through one of those message types /
dictionary keys. The buggy field is the one the new bounds check guards.

## 4. Write the trigger and prove it

1. Build the input that makes the old code compute a length / index past the
   allocation.
2. Run it from the sandboxed test app on 27.2.1. Confirm:
   - the process of the affected component crashes or corrupts in the target
     function (check the crash log for the new / old PC and symbol), and
   - `sandbox_probe` shows a protected WRITE or MACH line flipping from DENY
     to allow once control is carried into the daemon context.
3. Same input on 27.3 must be rejected by the new check (proving the bug).
4. Only then invest in turning the primitive into a stable control-flow step
   (the escalation stage).

## 5. Per-CVE notes

- **CVE-2026-132466 — FaceTime.** OOB write; app attacker; fixed by bounds
  check. → `entry_facetime.md`
- **CVE-2026-132413 — TCC.** Race; fixed by additional validation. →
  `entry_tcc.md`
- **Tier A and kernel** → `escalate.md`, `root.md`.
