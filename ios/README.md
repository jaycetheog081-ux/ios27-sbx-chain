# Portolan Probe — iOS test app

A small SwiftUI app that runs the sandbox boundary probe **inside the app
sandbox on a real iPhone**, and a GitHub Actions workflow that builds it into
an unsigned IPA.

**Target device build: iOS 27.2.1.** That is the newest build where the
escape-class CVEs are still live (36 published rows in `../data/cves.csv`;
entry `CVE-2026-132466` FaceTime OOB write, alt `CVE-2026-132413` TCC race,
root `CVE-2026-132409`). The app shows a "Chain target" card and compares the
device's iOS version against 27.2.1.

## Honest target note: 27.3

iOS 27.3 shipped 2026-12-14. Every published CVE in the 27.3 advisory is fixed
in 27.3, so there are **0 live public escape-class CVEs on 27.3** (see
`../data/cves.csv`, matrix row 27.3). There is no public bug to turn into an
escape on that build, and this app does not pretend otherwise.

What the app does on 27.3: confirms the baseline — every guarded READ/WRITE to
another domain returns DENY, protected mach services are unreachable, and the
verdict reads **"Baseline — sandbox holds"**. That is the control measurement
for the chain.

On 27.0.1 – 27.2.1 the same app is the acceptance harness for the chain in
`../chain/`: once the `CVE-2026-132466` FaceTime trigger is recovered
(`../chain/recover_trigger.md`), the verdict flips to **"ESCAPE DETECTED"**
when a guarded line turns allow.

## What it shows

- Device iOS version, and how many published escape-class CVEs are live on it
  (27.0.1: 44 · 27.1: 44 · 27.2: 36 · 27.2.1: 36 · 27.3: 0).
- Verdict: `Baseline — sandbox holds` or `ESCAPE DETECTED`, with the count of
  escape-evidence lines.
- Probe report:
  - real `open(2)` READ / WRITE checks against guarded paths (SMS db,
    CallHistory, SpringBoard prefs, MobileInstallation, Keyboard, other-app
    containers, keybag, mds; plus `/etc/hosts` and launchd as readable
    controls). WRITE opens without `O_TRUNC`/`O_CREAT` — permission check only.
  - `bootstrap_look_up` checks for a built-in mach service list; an optional
    extra service name can be typed in. Mach results are informational and do
    not count as escape evidence.

## GitHub Actions build

Workflow: `.github/workflows/ios.yml` (runs on push touching `ios/**`, or
manually via `workflow_dispatch`).

Steps: `brew install xcodegen` → `xcodegen generate` → `xcodebuild` for
`generic/platform=iOS`, `CODE_SIGNING_ALLOWED=NO` → package `Payload/` into
`PortolanProbe-unsigned.ipa` → upload artifact **`PortolanProbe-unsigned-ipa`**.

Latest built IPA (release asset, no login needed to fetch):
**https://github.com/jaycetheog081-ux/ios27-sbx-chain/releases/tag/app-v1.0.0**

Or download the artifact from the latest run:

```bash
gh run list --workflow=ios.yml --limit 1
gh run download <run-id> -n PortolanProbe-unsigned-ipa
```

### Install on an iPhone

The IPA is unsigned. Re-sign it with an Apple ID using any sideloader:

- **AltStore / SideStore** — add the IPA, sign with your free Apple ID.
- **Sideloadly** — drag the IPA, enter Apple ID, install.
- **Xcode** — open `ios/PortolanProbe.xcodeproj` (after `xcodegen generate`),
  set your team, run on the device (7-day free profile).

Free provisioning gives `get-task-allow` automatically; no other entitlement is
required. Bundle id: `com.portolan.probe`.

## Build locally

```bash
brew install xcodegen
cd ios && xcodegen generate
open PortolanProbe.xcodeproj
```

## Files

```
ios/project.yml                    XcodeGen spec (app target, scheme, bridging header)
ios/PortolanProbe/PortolanProbeApp.swift
ios/PortolanProbe/ContentView.swift
ios/PortolanProbe/ProbeC.h
ios/PortolanProbe/ProbeC.c         probe implementation (same checks as tools/sandbox_probe.c)
```
