# Stage 3 — kernel primitives (all fixed in 27.3 → live 27.0.1–27.2.1)

Quoted from Apple 150141 (iOS 27.3).

## Root directly

### CVE-2026-132409 — Kernel
- Impact: *"An app may be able to gain root privileges."*
- Description: *"A use-after-free issue was addressed with improved memory management."*
- Credit: Paweł Płatek of Trail of Bits
- Why: the clean app → root bug of the cycle. A UAF in the kernel reachable
  from an app; the fix is a memory-management change.
- Recover: kernelcache diff → the freed object and the stale reference; then
  a reclaim and a controlled read/write to reach root.

## Supporting

### CVE-2026-132416 — Kernel
- Impact: *"An app may be able to determine kernel memory layout."*
- Description: *"A logic issue was addressed with improved checks."*
- Credit: Pasquale Scola
- Why: KASLR / layout leak. Feed into 132409.

### CVE-2026-113926 — Kernel
- Impact: *"An app with arbitrary kernel read and write capability may be
  able to bypass Pointer Authentication."*
- Description: *"The issue was addressed with improved memory handling."*
- Credit: 정우 하 (@repz_ret), Junsu Han, Kyeongjin Kim, Sangwon Ryu, Yeojin
  Kim and Youngin Won of Team PAC, BoB 15th, Adrien Sacco, xia0o0o0o
  (@Nyaaaaa_ovo) of Nebula Security (@nebusecurity)
- Why: the post-kRW step — once you have kernel read/write, this bug turns it
  into a PAC bypass. It does not get you kRW; it is what you do after.

## Other kernel memory-corruption rows on the same window

| CVE | component | impact |
|---|---|---|
| CVE-2026-113928 | APFS | OOB write → corrupt kernel memory |
| CVE-2026-132537 / 145403 | Kernel | UAF → corrupt kernel memory |
| CVE-2026-132463 | Kernel | double free (remote) → corrupt kernel memory |
| CVE-2026-132460 | Kernel | integer underflow (remote) → corrupt kernel memory |
| CVE-2026-132439 | Kernel | race → corrupt kernel memory |
| CVE-2026-113923 | Apple Neural Engine | OOB write → corrupt kernel memory |
| CVE-2026-132490 / 145426 | AVEVideoEncoder | OOB write → corrupt / write kernel memory |
| CVE-2026-132377 / 145423 | IOSurfaceAccelerator | OOB write → corrupt kernel memory |
| CVE-2026-145387 / 132557 | SMB | UAF → corrupt; integer overflow → read kernel memory |
| CVE-2026-132508 | Logging | race → read kernel memory |
| CVE-2026-132539 | CoreIO | malicious USB → read kernel memory |
| CVE-2026-132470 / 112411 | Compression | disclose kernel memory |
| CVE-2026-113927 | IOHIDFamily | leak sensitive kernel state |
| CVE-2026-145402 / 145396 | Secure Exclaves | post-kernel-code-exec bypass of kernel memory protections |
| CVE-2026-145421 | Secure Exclaves | elevate privileges |
