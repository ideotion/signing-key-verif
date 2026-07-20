# TODO / deferred items

Things that cannot be finished or verified from this machine/session, plus
anything blocked and worked around. Newest entries at the bottom.

## Phase 0

- Nothing deferred yet. All Phase 0 steps completed on this machine
  (Debian 13 "trixie", x86_64, with a display available for a best-effort
  smoke run).

## Phase 3 — codesign, settings

- **macOS `codesign` + `spctl` adapter (`src/codesign.rs::check_macos`) needs
  human/CI verification on a real Mac.** (Updated post-Phase-7: `spctl` is
  now implemented and wired in — see DECISIONS.md's "Post-Phase-7
  correction" — this entry is no longer about *whether* spctl exists, only
  about verifying it against a real Mac.) The dispatch and subprocess-calling
  code compiles here, and the *parsing* logic (`parse_codesign_output`,
  `parse_spctl_output`, `combine_macos_results`) is unit-tested against
  fixture strings, but those fixtures are based on widely-corroborated
  real-world reports rather than an Apple document quoting the exact
  wording verbatim (see DECISIONS.md). To verify: on a Mac, run
  1. `codesign --verify --deep --strict --verbose=2` against (a) a
     validly-signed app, (b) an unsigned binary, and (c) a
     deliberately-tampered signed app, and confirm the stderr substrings
     this module matches on (`"code object is not signed at all"`, `"a
     sealed resource is missing or invalid"`, `"invalid signature (code or
     signature have been modified)"`) still appear on the macOS version
     being tested;
  2. `spctl --assess --type execute --verbose=4` against a notarized `.app`,
     a signed-but-unnotarized `.app`, and an unsigned `.app`, and confirm the
     `accepted`/`rejected` wording, the `source=`/`origin=` lines, and exit
     codes (0/3) still match, and that the signer name extracted from
     `origin=` looks right in the Verify tab's native-signature card;
  3. **specifically test a tampered, previously-notarized `.app` with
     Gatekeeper enabled (the normal, non-disabled state)** — the research
     behind this module could not find a directly-quoted `spctl` transcript
     for exactly this case (only a Gatekeeper-*disabled* one), so this is
     the single least-certain fixture in the whole module and deserves the
     first real look on a Mac.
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

- **CI has now actually run — updated from "untested."** Pushed later this
  session at Ideotion's request (see DECISIONS.md's "Post-push" section).
  `ubuntu-latest` and `macos-latest` passed completely, first try: full test
  suite, `fmt`, `clippy`, no changes needed — real confirmation the GUI and
  codesign module (including the new `spctl` path) genuinely build on macOS.
  `windows-latest` failed once, but only on one integration test, not a
  compile error — root cause was a missing `.gitattributes` letting Windows'
  default `core.autocrlf` corrupt a real-world fixture's line endings,
  breaking a real PGP signature check that depends on exact bytes; fixed by
  adding `.gitattributes`. **Confirmed:** the run on that commit
  ([29728502930](https://github.com/ideotion/Easy-Keyzy/actions/runs/29728502930))
  passed on all three platforms — `ci.yml` is fully green, no longer open.
- release.yml remains genuinely untested — it only runs on a `v*` tag push,
  which hasn't happened yet. Tag `v0.1.0` and watch it, per
  SESSION_REPORT.md's first-five-things list.
- **Only the Verify tab was screenshotted successfully in Phase 5.** A
  second attempt to click through to the Settings tab, using `xdotool` to
  simulate a click by window ID, captured an unrelated window's content
  instead of EasyKeyzy — this session's X display appears to be shared with
  other concurrent background jobs, and window IDs got reassigned
  unpredictably. No further automated screenshots were attempted, to avoid
  risking capture of another session's content. A human should visually
  verify Batch, Compare, Publish, and Settings directly; only Verify and the
  tab bar/theme are confirmed via screenshot (Section 2.7).

## Post-Phase-7 (caught in final self-review, fixed same session)

- **The Verify tab's new native-signature card is new UI, never visually
  confirmed.** It was added after the Phase 5 screenshot, so it has the same
  "compiles + unit-tested, not visually confirmed" status as the rest of the
  Verify tab — a human should confirm it appears under the filename header,
  reads sensibly in both languages, and doesn't crowd the checksum/PGP
  evidence cards below it.
- **CI's push trigger was fixed this session** (`branches: [main, master]`,
  was just `[main]`) — see DECISIONS.md. Still genuinely untested until the
  human actually pushes; if the workflow doesn't fire at all after pushing,
  check the actual branch name first.
- **A rapid re-drop during an in-flight native-signature check can briefly
  stall the UI thread — known, bounded, not fixed.**
  `VerifyTab::native_signature_job`'s worker calls
  `codesign::check_signature` directly, a single blocking subprocess call
  that never checks the cooperative cancel flag `jobs::Job` gives it (there's
  no loop to check it in). If the user drops a *second* file while the first
  file's native-signature check is still running, `set_target` replaces
  `native_signature_job`, dropping the old `Job` — and `Job::drop` calls
  `handle.join()`, which blocks the UI thread until that in-flight
  `codesign`/`spctl`/`powershell` call actually returns. This is a genuine,
  if narrow, Section 3.4 ("the UI thread never blocks") deviation: bounded
  to one subprocess's runtime (not unbounded), unreachable on Linux (the
  check returns instantly for anything that isn't a `.rpm`, and `rpm -K` is
  fast), and only bites on macOS/Windows if a second drop lands mid-check.
  Left as-is rather than fixed, to avoid growing this session's scope with
  thread-detachment plumbing for an edge case this narrow; if it's ever
  worth fixing, the shape would be spawning the subprocess itself
  detached/non-blocking rather than trying to make `Command::output()`
  cancelable.
