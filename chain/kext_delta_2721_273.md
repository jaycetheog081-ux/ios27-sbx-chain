# 27.2.1 vs 27.3 kernelcache delta — first survey (PoC groundwork)

The kernelcache is the one artifact in the IPSW that is **not** AEA-encrypted:
it is a deflated `kernelcache.release.iphone16` entry containing DER-wrapped
IM4P/`krnl` with an LZFSE (`bvx2`) payload. Extracted by HTTP range request
from both builds, inflated (raw deflate), then `lzfse -decode`
(lzfse/lzfse master, built with gcc).

Resulting Mach-O: arm64e (`cputype 0x0100000c`, `cpusubtype 0xc0000002`).

| build | IPSW entry | file | decompressed |
|---|---|---|---|
| 27.2.1 (24B156) | kernelcache.release.iphone16 | 22,665,289 B | **73,351,168 B** |
| 27.3 (24C69) | kernelcache.release.iphone16 | 22,774,004 B | **73,646,080 B** |

Segment sizes shift: `__PRELINK_TEXT` 0xce4000 → 0xcf4000;
`__TEXT_EXEC` 0x2d68000 → 0x2d9c000 (+0x34000 = the XNU text changes);
`__PRELINK_INFO` stays 0x250000 (263 kext dicts each, same set).

## Prelinked kexts with changed code size (64 of 263)

Load addresses and sizes from each build's `__PRELINK_INFO` plist, matched by
`CFBundleIdentifier`. Selected rows mapped to the advisory components:

| kext | 27.2.1 size | 27.3 size | delta | advisory match |
|---|---|---|---|---|
| com.apple.driver.AppleMobileFileIntegrity | 264,242 | 264,454 | +212 | **CVE-2026-132369** (AMFI logic → elevated privileges) |
| com.apple.filesystems.apfs | 1,804,485 | 1,804,561 | +76 | CVE-2026-113928 (APFS OOB write) |
| com.apple.filesystems.lifs | 174,320 | 174,860 | +540 | — |
| com.apple.driver.AppleAVE2 | 2,990,802 | 2,994,610 | +3,808 | CVE-2026-132490 / 145426 (AVEVideoEncoder) |
| com.apple.driver.AppleH16ANEInterface | 1,923,548 | 2,090,518 | +166,970 | CVE-2026-113923 (Apple Neural Engine) — likely feature work too |
| com.apple.iokit.IOHIDFamily | 630,520 | 630,813 | +293 | CVE-2026-113927 (IOHIDFamily leak) |
| com.apple.AppleFSCompression.AppleFSCompressionTypeZlib | 59,958 | 60,166 | +208 | CVE-2026-132470 / 112411 (Compression kernel leak) |
| com.apple.security.sandbox | 2,425,322 | 2,442,755 | +17,433 | sandbox profiles (advisory doesn't list it) |
| com.apple.iokit.IOAccessoryManager | 1,295,432 | 1,298,436 | +3,004 | — |
| com.apple.iokit.IOGPUFamily | 372,545 | 377,073 | +4,528 | — |
| com.apple.driver.AppleH16CameraInterface | 1,006,570 | 1,007,434 | +864 | — |
| com.apple.driver.AppleSEPKeyStore | 315,544 | 317,652 | +2,108 | — |
| com.apple.driver.AppleT8130CLPC | 540,648 | 546,948 | +6,300 | — |
| com.apple.driver.usb.AppleSynopsysUSBXHCI | 436,730 | 440,393 | +3,663 | — |
| com.apple.driver.ApplePTD | 53,344 | 61,112 | +7,768 | — |
| com.apple.driver.AppleM2ScalerCSCDriver | 2,634,964 | 2,643,567 | +8,603 | — |
| com.apple.driver.AppleMobileDispH16P-DCP | 227,913 | 222,461 | −5,452 | — |
| com.apple.driver.AppleA7IOP | 40,999 | 30,789 | −10,210 | — |

Full list from the run: 64 size-changed kexts; same 263 identifiers on both
sides (no add/remove). Many are routine driver/version churn; the CVEs above
are the security-relevant correspondences.

## AMFI kext (CVE-2026-132369) — the PoC candidate for unsigned installs

Kext header at load address `0xfffffff00767dff0` (27.2.1) /
`0xfffffff007686de0` (27.3) inside `__PRELINK_TEXT`; its `__TEXT_EXEC,__text`
section:

| | 27.2.1 | 27.3 |
|---|---|---|
| `__text` addr | 0xfffffff00918dff0 | 0xfffffff0091bd260 |
| `__text` size | 0x2a7ac (43,499 insns) | 0x2a838 (43,534 insns) |
| `__auth_stubs` | 0x10c0 | 0x10f0 (+0x30) |
| `__auth_got` | 0x860 | 0x878 (+0x18) |
| `__cstring` / `__const` / `__os_log` | same sizes (0xb98c / 0x1568 / 0x3a5) | same sizes |

Quick `difflib` on raw 4-byte instruction words: 84% identical, 3,528
non-equal blocks — dominated by `adrp`/`add` and branch re-encoding because
`__TEXT_EXEC` moved +0x2f270 while `__TEXT` moved +0x8df0. The next step is a
normalized arm64e disassembly diff (capstone 4.0.2 built locally):
classify every absolute operand by containing section + offset, align
functions, and isolate the added check. `__auth_stubs` +0x30 / `__auth_got`
+0x18 also mean three new PAC-signed external calls.

Not a PoC yet: this only locates ~35 net new instructions inside a 174 KB
kext text. The trigger and app-reachable call path still have to be read out
of the normalized diff, and testing needs a 27.2.1 device.

## Blocked candidates (need userspace binaries — AEA-encrypted)

- **CVE-2026-132445** (Game Center, code signature validation) — userspace,
  needs the 27.2.1/27.3 dyld cache / cryptex.
- **CVE-2026-112487** (Storage path → root), **CVE-2026-86968** (System
  Preferences), **CVE-2022-26704** (Spotlight symlink) — 27.2-fixed, need
  the 27.0.1/27.1/27.2 rootfs, also inside AEA.
- Kernel-side CVEs (132409 UAF, 132416 layout, 113926 PAC, etc.) live in the
  XNU `__TEXT_EXEC` delta — same decompressed kernelcache, next after AMFI.

---

## AMFI `CVE-2026-132369` located (diff pass, Dec 19)

Method: parse `LC_FUNCTION_STARTS` (0x518 bytes both builds → 921 functions each),
disassemble with capstone (arm64e `.word` kept), normalise operands, match by
mnemonic+register skeleton, then compare immediates.

Result: **920 of 921 functions are identical** (including immediate constants);
one function changed, two functions are new, and there are 3 new auth stubs
(`__auth_stubs` +0x30, `__auth_got` +0x18):

| item | 27.2.1 | 27.3 |
|---|---|---|
| changed function `F` | text+0x1693c, size 0xa4 | text+0x169c4, size 0xa8 |
| new helper `newF` | — | text+0x12f10, size 0x64 |
| new ctor-like fn | — | text+0x126f4, size 0x54 (alloc 0x98, store vtable at [x0]) |

### Semantics read from the disassembly

Helper `cmpObj` (0x12e00 → 0x12e24): `val(a) = [a+0x80] ? stub([a+0x80]) : -1`;
returns `val(a) != val(b)`.

Old `F(x0,x1,x2,x3,x4)`:
```
h = cmpObj(x2, x3)
if (G(...)) return 1          // G is a dead stub: `movz w0,#0; ret` in both builds
k = K(x3)                     // K(a) = a->[0x80] != 0 && check(a->[0x80]) != 0
return h | k
// else: L(x0, x4) fills error struct; return 0
```

New `F(x0,x1,x2,x3,x4,x5)` (an argument was inserted at position 3: old x3→x4, x4→x5):
```
n = newF(x2, x3, x4)
if (G(...)) return 1
return K(x4) & n
// else: L(x0, x5) fills error struct; return 0
```

New `newF(a,b,c)`:
```
p1..p3 = three predicates on [a+8]  (wrappers: ldr x0,[x0,#8]; b auth_stub)
if (p1(a)==0 || p2(a)!=0 || p3(a)!=0)
    return cmpObj(b,c) == 0          // values equal
return 0
```
So the fix turned `(val(x2)!=val(x3)) OR K(x3)` into
`K(x4) AND (cond(x2) AND val(x3)==val(x4))` — an OR→AND tightening plus a new
equality requirement, gated by three predicates on `[x2+8]`.

Cstring diff (same build) in the same area:
`"AMFI: Only launchd can set the system service launch type (parent changed: %d)\n"`
→ `"... (parent trusted? %d)\n"` (cstring+0x8b54) — points at the launch-type /
trusted-parent logic.

### Still missing for a trigger

- Names of the stub targets (auth stub → GOT slot → kernel/kext pointer). The
  3 new predicates and `check()` inside `K` need names to know what object
  fields are being read (`+0x08`, `+0x80`).
- Caller of `F`: no direct `bl` to it in the kernelcache → it is reached
  indirectly (table function pointer / vtable). Need the pointer-table lookup
  to find the hook and what x2/x3/x4 are.
- Only after those: the app-visible condition and the test app.
