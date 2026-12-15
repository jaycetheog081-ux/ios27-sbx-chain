# Chain — iOS 27.0.1 → 27.2.1

Source for every line: Apple advisories 150141 (27.3), 149230 (27.2),
149715 (27.2.1). `data/cves.csv` is the machine-readable copy.

```
sandboxed app
  │  entry
  ├─ CVE-2026-132466  FaceTime · OOB write · break out of sandbox       [27.3]
  │  alt: CVE-2026-132413  TCC · race · break out of sandbox             [27.3]
  │
  │  escalate
  ├─ CVE-2026-132369  AMFI · logic · gain elevated privileges            [27.3]
  │  alt: CVE-2026-132382  Siri · path handling · modify protected FS     [27.3]
  │  alt: CVE-2026-132430  Software Update · authorization · protected FS [27.3]
  │
  │  kernel
  ├─ CVE-2026-132416  Kernel · logic · determine kernel memory layout    [27.3]
  ├─ CVE-2026-132409  Kernel · UAF · gain root privileges                [27.3]
  └─ CVE-2026-113926  Kernel · kRW → bypass Pointer Authentication       [27.3]
```

## Coverage

| build | live chain | note |
|---|---|---|
| 27.0 / 27 betas | full + 27.2 extras | same set as 27.0.1 (44 rows); betas predate 27.0.1 |
| 27.0.1 | full + 27.2 extras | `CVE-2026-112487` Storage path handling → root (one hop); `113897` / `112690` WebContent sandbox breakout |
| 27.1 | same as 27.0.1 | no published CVEs between 27.0.1 and 27.1 |
| 27.2 | 27.3-fixed set only | 27.2 extras were fixed in 27.2 |
| 27.2.1 | 27.3-fixed set only | 27.2.1 fixes are BT/iMessage/AirPlay/App Intents — no escape class |
| 26.7.3 and below / 26.x | 27.3-fixed set | `CVE-2026-132466` / `132413` fixed in iOS 26.7.4 (advisory 150142) the same day as 27.3 |
| 27.3, 26.7.4 | none | all entries fixed; 0-day only until 27.3.1 / 27.4 |

Coverage checked against the CVE records: `CVE-2026-132466` is fixed in
"iOS 26.7.4 and iPadOS 26.7.4, iOS 27.3 and iPadOS 27.3, ..."; the 26.7.4
advisory (150142) lists both `CVE-2026-132466` and `CVE-2026-132413`.

## Stage detail

### Stage 1 — entry (sandbox escape)

- **CVE-2026-132466** (FaceTime) — *"An out-of-bounds write issue was addressed
  with improved bounds checking."* Credit: Hcamael and 章鱼哥@aipy
  (aipyaipy.com), Narendra Singh (@_3P1C). Also fixed in iOS 26.7.4. → `entry_facetime.md`
- **CVE-2026-132413** (TCC) — *"A race condition was addressed with additional
  validation."* Credit: Spencer Zach (@spenny381), Dragon Fruit Security
  (Davis Dai & ORACL落云 & Frank Du cooperative discovery), Taj C
  (@forcequitOS) and Johnny Franks (@0xjohnny), Huy Nguyen (@34306) of
  Calif.io. → `entry_tcc.md`

Both grant code execution outside the app's SBPL profile in a system process
context. 132466 is the primary pick: simple bug class (bounds), app-reachable,
three credited reporters, and the widest live span (all of 27.0.1 – 27.2.1).

### Stage 2 — escalate (Tier A)

- **CVE-2026-132369** (AppleMobileFileIntegrity) — logic issue, *"An app may
  be able to gain elevated privileges."* Credit: Kun Peeks (@SwayZGl1tZyyy).
  Walking the AMFI code-signing boundary from the escaped context.
- **CVE-2026-132382** (Siri) — path handling, *"An app may be able to modify
  protected parts of the file system."* Credit: silo.
- **CVE-2026-132430** (Software Update) — authorization, *modify protected
  parts of the file system*. Credit: kaltzl, Nguyen Duc Anh of Noventiq.
- **CVE-2026-132445** (Game Center) — *"An issue in code signature validation
  was addressed with improved checks."* Credit: onetwo, Eine Tasse Kaffee.
- **CVE-2026-132549** (BOM) — extracting a crafted archive modifies file
  permissions (path validation). Credit: Apple.
- **CVE-2026-132523** (FrontBoard) — sandboxed app accesses sensitive user data.
- **CVE-2026-145401** (BackBoardServices) — unprivileged app logs keystrokes
  in other apps, including secure input mode. Credit: Apple.

### Stage 3 — root

- **CVE-2026-132409** (Kernel) — UAF, *"An app may be able to gain root
  privileges."* Credit: Paweł Płatek of Trail of Bits.
- **CVE-2026-132416** (Kernel) — logic, *"An app may be able to determine
  kernel memory layout."* Credit: Pasquale Scola.
- **CVE-2026-113926** (Kernel) — *"An app with arbitrary kernel read and write
  capability may be able to bypass Pointer Authentication."* Credit: Team PAC
  (BoB 15th), Adrien Sacco, xia0o0o0o (@Nyaaaaa_ovo) of Nebula Security.
  Post-kRW only; it is the PAC step, not the entry.
- Other kernel primitives live on the same window (APFS OOB write,
  AVEVideoEncoder OOB writes incl. write-kernel-memory, IOSurfaceAccelerator
  OOB writes, ANE, SMB UAF / kernel read, Logging race kernel read, CoreIO USB
  kernel read, Compression kernel leak, IOHIDFamily kernel state leak,
  Secure Exclaves). Full list in `data/cves.csv`.

## What is not here

The per-CVE trigger code. Advisory rows describe component, class and impact;
they do not include a message layout, a patch address or a crash. For two-day
old CVEs there is no public PoC in the CVE record. Recovering the trigger is a
binary-reversal step documented in `recover_trigger.md`.
