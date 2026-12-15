# CVE-2026-132413 — TCC (entry, alternate)

**Advisory (Apple 150141, iOS 27.3, released 2026-12-14):**

> TCC
> Impact: An app may be able to break out of its sandbox
> Description: A race condition was addressed with additional validation.
> CVE-2026-132413: Spencer Zach (@spenny381), Dragon Fruit Security (Davis Dai
> & ORACL落云 & Frank Du cooperative discovery), Taj C (@forcequitOS) and
> Johnny Franks (@0xjohnny), Huy Nguyen (@34306) of Calif.io

**Also fixed in:** iOS 26.7.4 / iPadOS 26.7.4 (per the CVE record).
**CVE record:** references only the Apple advisories.

## What the row buys

- A race in the TCC grant/attribution path lets an app break out of its
  sandbox. TCC's daemon (`tccd`) validates the requesting identity
  (responsable process / audit token / bundle identity) before acting; a
  race between validation and use is the classic way to make the operation
  carry a different, more privileged identity.
- Span: live on 27.0.1 – 27.2.1; fixed on 27.3.

## Open questions (to answer from the delta)

1. Where is the new validation in `tccd` (or the TCC framework) — a re-check
   after the decision, a lock, or an identity snapshot?
2. Which request does the race win — a TCC database grant, an indirect
   attribution to another process, or a TCC-mediated capability that reaches
   outside the container?
3. What is the race window and what mechanism widens it (PID reuse?
   `responsabile` swap? concurrent `open`?)?
4. How does the outcome verify via `tools/sandbox_probe` (which line flips)?

## Method

Same pipeline as `recover_trigger.md`:

1. Diff the TCC daemon / framework between 27.2.1 and 27.3.
2. The added validation marks the raced state; the old code path between the
   check and the use is the window.
3. Build a reproducer that swings the race under load; confirm the probe flip
   on 27.2.1 and refusal on 27.3.
