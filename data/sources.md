# Sources

Advisory documents used to build `cves.csv` (fetched 2026-12-15):

| doc id | product | released | notes |
|---|---|---|---|
| 150141 | iOS 27.3 / iPadOS 27.3 | 2026-12-14 | 142 entries; 14 sandbox/kernel-relevant rows in `cves.csv` plus memory rows |
| 149230 | iOS 27.2 / iPadOS 27.2 | 2026-10-26 | 202 entries; 8 rows in `cves.csv` |
| 149715 | iOS 27.2.1 / iPadOS 27.2.1 | 2026-11-09 | 12 entries; Bluetooth/iMessage/AirPlay/App Intents only — no escape-class CVEs |
| 149034 | iOS 27 / iPadOS 27 | 2026-09-14 | baseline; fixed before 27.0.1, not in matrix |
| 149226 | iOS 26.7.1 | 2026-09-28 | 26-branch, out of scope |
| 150142 | iOS 26.7.4 | 2026-12-14 | 26-branch; shares CVE-2026-132466 / 132413 fixes |

Index: https://support.apple.com/en-us/100100

Release facts:

- iOS 27.0.1 (2026-09-28) — no published CVE entries.
- iOS 27.1 (2026-10-23) — "iPhone Duo" only, no published CVE entries.
- iOS 27.2 (2026-10-26) — 149230.
- iOS 27.2.1 (2026-11-09) — 149715.
- iOS 27.3 (2026-12-14) — 150141. Latest at time of writing; no 27.3.1 yet.
- CVE records at `https://cveawg.mitre.org/api/cve/<CVE-ID>` carry the same
  Apple wording and reference only the support.apple.com pages; no extra
  technical detail.
