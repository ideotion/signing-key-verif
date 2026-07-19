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
- **GUI visuals: human verification still needed beyond the Phase 4
  screenshot.** A best-effort screenshot (Section 2.7) confirmed the tab bar,
  dark theme, and Verify tab drop zone render correctly on Linux. Still
  needed from a human: actually dropping files and exercising the full
  Verify flow (evidence cards, progress bar, cancel, verdict banner colors),
  and everything on macOS/Windows. A human should also try resizing the
  window below the stated minimum (640x420) and confirm nothing clips
  badly, and check keyboard navigation (Tab order, Ctrl+O, Esc-cancels-job)
  once more tabs exist.
- **Batch, Compare, Publish, and Settings tabs were built out in Phase 5**;
  the Phase 4 note above about them being stubs no longer applies.
## Phase 6

- **CI/release workflows are untested — they cannot run until the repo is
  pushed to GitHub.** `.github/workflows/ci.yml` and `release.yml` are
  written against current, verified Actions (`actions/checkout@v4`,
  `dtolnay/rust-toolchain`, `Swatinem/rust-cache@v2`,
  `actions/upload-artifact@v4`) and mirror the exact local Linux dependency
  install command that worked on this machine, but the first real signal on
  whether they work comes from watching the first real run after pushing
  (see SESSION_REPORT.md's first-five-things list). In particular: the
  Windows and macOS builds have never actually been compiled anywhere in
  this session (this machine is Linux-only) — only their macOS/Windows
  `codesign`/Authenticode *parsing* logic was unit-testable here (see the
  Phase 3 entries above). If either platform fails to compile in CI, look
  there first.
- **Only the Verify tab was screenshotted successfully in Phase 5.** A
  second attempt to click through to the Settings tab, using `xdotool` to
  simulate a click by window ID, captured an unrelated window's content
  instead of EasyKeyzy — this session's X display appears to be shared with
  other concurrent background jobs, and window IDs got reassigned
  unpredictably. No further automated screenshots were attempted, to avoid
  risking capture of another session's content. A human should visually
  verify Batch, Compare, Publish, and Settings directly; only Verify and the
  tab bar/theme are confirmed via screenshot (Section 2.7).
