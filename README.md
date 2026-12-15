# ios27-sbx-chain

Sandbox-escape chain research for **iOS 27.0.1 – 27.2.1**, assembled from the
public Apple security advisories of iOS 27.2, 27.2.1 and 27.3.

The chain: a sandboxed app → FaceTime daemon (sandbox escape) → AMFI (elevated
privileges) → kernel (root), with the kernel/PAC tail.

> **Status.** The matrix, chain spec, device-side probe and trigger-recovery
> pipeline are complete and runnable. The exploit trigger itself is **not**
> included — see [Status](#status). No public PoC for these CVEs exists in the
> advisory records as of 2026-12-15; the trigger is recovered by diffing the
> 27.2.1 → 27.3 binaries.

## Target window

**Chain target range: iOS 27.0 – 27.2.1 (incl. betas) and 26.x below 26.7.4.**
Entry `CVE-2026-132466` (FaceTime, OOB write) and alt `CVE-2026-132413` (TCC
race) are fixed in both iOS 27.3 (advisory 150141) and iOS 26.7.4 (advisory
150142), so they are live on 27.0, 27.0.1, 27.1, 27.2, 27.2.1 (36 published
escape-class rows on 27.2/27.2.1; 44 on 27.0/27.0.1/27.1) and on 26.x below
26.7.4.

| build | released | live escape-class CVEs |
|---|---|---|
| 27.0.1 | 2026-09-28 | 44 |
| 27.1 | 2026-10-23 | 44 |
| 27.2 | 2026-10-26 | 36 |
| 27.2.1 | 2026-11-09 | 36 |
| 27.3 | 2026-12-14 | 0 |

All published fixes in 27.3 died on 27.3 and are live on everything below it.
27.0.1 and 27.1 additionally expose the bugs fixed in 27.2 (e.g. Storage
`CVE-2026-112487`: app → root via path handling). 27.3 has zero live public
escape-class CVEs; that column is 0-day-only until 27.3.1 / 27.4

## Chain (27.0.1 – 27.2.1)

```
sandboxed app
  │
  ├─ CVE-2026-132466   FaceTime, OOB write, app breaks out of sandbox     [Tier S]
  │   (alt: CVE-2026-132413  TCC race, app breaks out of sandbox)
  │
  ├─ CVE-2026-132369   AppleMobileFileIntegrity, logic → elevated privs   [Tier A]
  │   (alt: CVE-2026-132382 Siri / CVE-2026-132430 Software Update
  │         → modify protected parts of the filesystem)
  │
  ├─ CVE-2026-132416   Kernel, logic → determine kernel memory layout     [KASLR]
  │
  ├─ CVE-2026-132409   Kernel, UAF → gain root privileges                 [root]
  │
  └─ CVE-2026-113926   Kernel, kRW → bypass Pointer Authentication        [post-kRW]
```

27.0.1 / 27.1 only, add: `CVE-2026-112487` (Storage path handling → root in
one hop), `CVE-2026-113897` / `CVE-2026-112690` (WebContent sandbox breakout
from a remote attacker), `CVE-2026-86968` (System Preferences restricted
interfaces / launder launch attribution).

Side yields live on the whole window: `CVE-2026-145401` (BackBoardServices —
keystroke logging across apps incl. secure input), `CVE-2026-132549` (BOM —
archive extraction rewrites file permissions), `CVE-2026-132523` (FrontBoard —
sandboxed app reads sensitive user data), `CVE-2026-132445` (Game Center —
code signature validation).

## Repository layout

```
README.md
.github/workflows/ios.yml   GitHub Actions: xcodegen + xcodebuild -> unsigned IPA artifact
ios/                        Portolan Probe: SwiftUI test app + ProbeC (device-side probe)
data/
  cves.csv            extracted CVE matrix (44 rows) from the advisories
  sources.md          advisory URLs, release dates, document IDs
matrix.py             prints the version × CVE exposure matrix
chain/
  CHAIN.md            the full staged chain with what each CVE buys
  recover_trigger.md  how to recover the CVE-2026-132466 trigger from the
                      27.2.1 → 27.3 binary delta
  entry_facetime.md   CVE-2026-132466 notes / open questions
  entry_tcc.md        CVE-2026-132413 notes
  escalate.md         Tier A pivot primitives (132369, 132382, 132430, ...)
  root.md             kernel primitives (132409, 113926, 132416, ...)
tools/
  sandbox_probe.c     on-device probe: real open()/bootstrap_look_up attempts
                      + sandbox_check prediction; prints allow/deny per path
                      and reachable mach service
  build_probe.sh      clang arm64 build (iphoneos SDK) + ad-hoc sign
  entitlements.plist  minimal get-task-allow entitlements for the probe
  enum_services.py    host: MachServices list from a rootfs launchd plists
  diff_builds.sh      driver: IPSW extraction + binary diff of the pair
tests/
  test_matrix.py      sanity checks against the documented counts
```

## Quickstart

```bash
# 1. exposure matrix (no extra deps)
python3 matrix.py data/cves.csv

# 2. device-side probe (macOS with Xcode + an iOS device)
bash tools/build_probe.sh
# push the signed binary into a test app / runner, run:
#   sandbox_probe services.txt

# 3. enumerate candidate mach services from an extracted rootfs (host)
python3 tools/enum_services.py /path/to/rootfs

# 4. trigger recovery pipeline (needs both IPSWs + ipsw + a diff tool)
bash tools/diff_builds.sh iPhone_27.2.1.ipsw iPhone_27.3.ipsw work/

# 5. tests
python3 -m unittest discover -s tests

# 6. iPhone test app — GitHub Actions builds the unsigned IPA
#    download the latest run's artifact, then re-sign with AltStore / Sideloadly
gh run download -n PortolanProbe-unsigned-ipa
#    or build locally:  cd ios && brew install xcodegen && xcodegen generate
```

## Status

| piece | state |
|---|---|
| CVE matrix from advisories | complete (`data/cves.csv`, `matrix.py`) |
| chain spec | complete (`chain/`) |
| on-device sandbox probe | complete, compilable (`tools/sandbox_probe.c`) |
| rootfs service enumeration | complete (`tools/enum_services.py`) |
| patch-diff pipeline | complete as a script (`tools/diff_builds.sh`) |
| exploit trigger | **requires binary reversal** — see below |
| end-to-end exploit | not shipped |
| iOS test app (Portolan Probe) | complete — built by `.github/workflows/ios.yml` into `PortolanProbe-unsigned.ipa` |
| 27.3 escape | none exists publicly: 27.3 carries all published fixes (0 live CVEs); the app confirms the baseline there |

Why no trigger: Apple's advisory for `CVE-2026-132466` states only "FaceTime —
An out-of-bounds write issue was addressed with improved bounds checking. A
malicious app may be able to break out of its sandbox." Neither the advisory
nor the CVE record (CVE.org, which links only the Apple pages) includes a
crash, a message type, or a patched function. The trigger has to be recovered
from the 27.2.1 → 27.3 binary delta. `chain/recover_trigger.md` is the exact
procedure; `chain/entry_facetime.md` lists what to look for. Shipping a made-up
trigger claiming to work on 27.2.1 would be false.

## Sources

- iOS 27.3 / iPadOS 27.3 — https://support.apple.com/en-us/150141 (2026-12-14)
- iOS 27.2 / iPadOS 27.2 — https://support.apple.com/en-us/149230 (2026-10-26)
- iOS 27.2.1 / iPadOS 27.2.1 — https://support.apple.com/en-us/149715 (2026-11-09)
- iOS 27 / iPadOS 27 — https://support.apple.com/en-us/149034 (2026-09-14)
- Apple security releases index — https://support.apple.com/en-us/100100

## License

MIT — see `LICENSE`. Advisory wording is quoted from Apple's published notes;
the analysis, harnesses and matrix are original.
