# Stage 2 — escalation primitives (all fixed in 27.3 → live 27.0.1–27.2.1)

After the entry has moved control into a daemon context, these rows raise the
privilege / reach. All wording is quoted from Apple 150141.

## CVE-2026-132369 — AppleMobileFileIntegrity
- Impact: *"An app may be able to gain elevated privileges."*
- Description: *"A logic issue was addressed with improved checks."*
- Credit: Kun Peeks (@SwayZGl1tZyyy)
- Why: AMFI is the code-signing / entitlement boundary. The fix is a new
  check in the AMFI daemon. Walking this takes the escaped context over the
  signing boundary (entitlement acceptance), which is the natural next step
  after the sandbox.
- Diff target: AMFI daemon / `libAppleMobileFileIntegrity` in the dyld cache.
- Recover: find the new condition; the un-checked state in 27.2.1 is the
  primitive.

## CVE-2026-132382 — Siri
- Impact: *"An app may be able to modify protected parts of the file system."*
- Description: *"A path handling issue was addressed with improved validation."*
- Credit: silo
- Why: a path-handling validation gap in Siri services — an app can modify
  protected paths. Useful directly as a protected-filesystem write, or as the
  pivot if the entry has already touched the same service.
- Diff target: Siri / `assistantd` set, path canonicalisation changes.

## CVE-2026-132430 — Software Update
- Impact: *"An app may be able to modify protected parts of the file system."*
- Description: *"An authorization issue was addressed with improved state management."*
- Credit: kaltzl, Nguyen Duc Anh of Noventiq
- Why: same outcome as 132382 through an authorization path; pick whichever
  diff is cleaner.

## CVE-2026-132445 — Game Center
- Impact: *"An app may be able to access sensitive user data."*
- Description: *"An issue in code signature validation was addressed with improved checks."*
- Credit: onetwo, Eine Tasse Kaffee
- Why: a signature-validation logic gap inside Game Center. Interesting for
  the signing boundary angle (same class as 132369, different component).

## CVE-2026-145401 — BackBoardServices
- Impact: *"An unprivileged app may be able to log keystrokes in other apps
  including those using secure input mode."*
- Description: *"A logic issue was addressed with improved validation."*
- Credit: Apple
- Why: not an escalation to root — a high-value endgame by itself. An
  unprivileged app capturing keystrokes across apps (including secure input)
  is worth a chain on its own; note it also fits `#26.7` branch.

## CVE-2026-132549 — BOM
- Impact: *"Extracting a maliciously crafted archive may lead to unexpected
  modification of file permissions."*
- Description: *"A permissions issue was addressed with improved path validation."*
- Credit: Apple
- Why: archive extraction path bug → permission rewrite. Handy for planting a
  file that a privileged component later executes/reads.

## CVE-2026-132523 — FrontBoard
- Impact: *"A sandboxed app may be able to access sensitive user data."*
- Description: *"An authorization issue was addressed with improved validation."*
- Credit: Apple
- Why: sandboxed-app data access; alternative data-leak primitive via the
  FrontBoard IPC surface.
