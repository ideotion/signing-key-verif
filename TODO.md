# TODO / deferred items

Things that cannot be finished or verified from this machine/session, plus
anything blocked and worked around. Newest entries at the bottom.

## Phase 0

- Nothing deferred yet. All Phase 0 steps completed on this machine
  (Debian 13 "trixie", x86_64, with a display available for a best-effort
  smoke run).

## Phase 3 — codesign, settings

- **macOS `codesign`/`spctl` adapter (`src/codesign.rs::check_macos`) needs
  human/CI verification on a real Mac.** The dispatch and subprocess-calling
  code compiles here, and the *parsing* logic
  (`parse_codesign_output`) is unit-tested against fixture strings, but those
  fixtures are based on widely-corroborated real-world reports rather than
  an Apple document quoting the exact stderr wording verbatim (see
  DECISIONS.md). To verify: on a Mac, run `codesign --verify --deep --strict
  --verbose=2` against (a) a validly-signed app, (b) an unsigned binary, and
  (c) a deliberately-tampered signed app, and confirm the stderr substrings
  this module matches on (`"code object is not signed at all"`, `"a sealed
  resource is missing or invalid"`, `"invalid signature (code or signature
  have been modified)"`) still appear on the macOS version being tested.
  Also spot-check `.app` bundles trigger the additional `spctl --assess`
  call once that's wired into the GUI (not yet — `check_macos` currently only
  calls `codesign`, not `spctl`; wiring `spctl` for `.app` bundles specifically
  is still open and should happen alongside this verification).
- **Windows `Get-AuthenticodeSignature` adapter
  (`src/codesign.rs::check_windows`) needs human/CI verification on real
  Windows.** The `SignatureStatus` enum values are confirmed from Microsoft's
  own docs and all seven are handled explicitly, and `parse_authenticode_json`
  is unit-tested against constructed fixture JSON, but no real
  `ConvertTo-Json` output has been seen. To verify: on Windows, run the exact
  PowerShell command this module builds against a signed .exe, an unsigned
  .exe, and a tampered one, and confirm the real JSON shape (especially
  `SignerCertificate.Subject`'s exact format) matches what
  `parse_authenticode_json` expects.
- **Windows locale is not auto-detected.** `settings::detect_system_language`
  only checks Unix locale environment variables. On Windows it will always
  fall back to English on first run, even if the user's system language is
  French. The user can still switch manually in Settings — this is a
  first-run-default gap, not a broken feature — but proper Windows locale
  detection (e.g. via `GetUserDefaultUILanguage`) should be added once this
  is being tested on a real Windows machine.
- **GUI visuals cannot be inspected from this session beyond a best-effort
  smoke run** (Section 2.7) — real human verification of layout, theming,
  and the Verify/Batch/Compare/Publish/Settings tabs happens once a human
  runs the built binary. Not yet applicable since the GUI (Phase 4) has not
  been built as of this entry; will be expanded when it is.
