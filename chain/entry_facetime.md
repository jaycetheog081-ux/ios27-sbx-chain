# CVE-2026-132466 — FaceTime (entry, primary)

**Advisory (Apple 150141, iOS 27.3, released 2026-12-14):**

> FaceTime
> Impact: A malicious app may be able to break out of its sandbox
> Description: An out-of-bounds write issue was addressed with improved bounds checking.
> CVE-2026-132466: Hcamael and 章鱼哥@aipy (aipyaipy.com), Narendra Singh (@_3P1C)

**Also fixed in:** iOS 26.7.4 / iPadOS 26.7.4 (same day), per the CVE record.
**CVE record:** references only the Apple advisories — no extra detail.

## What the row buys

- An ordinary malicious app can reach input that the FaceTime component
  parses, and an out-of-bounds write lets that app execute in the FaceTime
  daemon's context — a process with a wider sandbox profile than the app's.
- That is the escape: control moves from the app's SBPL profile to the
  daemon's, without any kernel primitive.
- Span: live on 27.0.1, 27.1, 27.2, 27.2.1. Fixed on 27.3.

## Open questions (to answer from the delta)

1. Which FaceTime Mach-O / daemon is meant — the FaceTime app extension,
   `callservicesd`, `identityservicesd`, `imagent`, or a FaceTime framework in
   the dyld cache? Resolve by locating `com.apple.FaceTime` in the rootfs and
   the FaceTime-related launchd plists / XPC services in both builds.
2. Which IPC message carries the malformed input from an app? Look at
   `MachServices` in the FaceTime-related plists, then map the service to the
   dispatch table in the binary.
3. What is the object being overflowed (fixed buffer, array, bucketed
   allocation) and which field sets the length?
4. What is the allocator/zone size class involved (for heap grooming)?

## Method

See `recover_trigger.md`. Concretely for this CVE:

1. Diff FaceTime from 27.2.1 vs 27.3 (Diaphora). Look for a new bounds check
   before a `memcpy`/`memmove`/store loop or an index write.
2. The check's operand is the length field; the destination is the object to
   overflow.
3. Reconstruct the message / dictionary key that carries the length and the
   data by reading the handler around the fixed function.
4. Check on 27.2.1 from a sandboxed test app; `tools/sandbox_probe` should
   show a protected operation flip to allow after the write succeeds.

## Acceptance test

- On 27.2.1: crashing input reaches the identified function; the crash log
  names the FaceTime component and the write PC.
- On 27.3: the same input is refused by the new check before the write.
