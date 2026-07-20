# EasyKeyzy — Session Report, v0.1.0

Written at the close of the autonomous build session described in the
build brief. This document is for Ideotion (the product owner) and for
whoever picks this up next — it assumes no context beyond the brief itself.

## What was built

Everything specified in Section 5 of the brief, across all 8 phases:

- **Core library** (`src/`, ~6,150 lines): hashing (MD5/SHA-1/SHA-256/
  SHA-512/BLAKE2b-512, streaming, auto-detected by digest length),
  checksum-list parsing (GNU and BSD formats), OpenPGP signature
  verification and signing (via `rpgp`), sibling-evidence discovery,
  the four-state verdict logic, native code-signing checks (macOS/Windows/
  Linux adapters), file comparison, batch hashing/verification, checksum
  publishing, portable settings persistence, a thread+channel job/progress
  model, and a full bilingual (English/French) string table.
- **GUI** (`src/gui/`, eframe/egui): all five tabs — Verify, Batch, Compare,
  Publish, Settings — a tab bar, system/light/dark theme handling, a
  procedurally-drawn window icon, drag-and-drop, native file dialogs,
  keyboard shortcuts (Ctrl+O, Esc-cancels-job), and middle-truncated path
  display with full-path-on-hover.
- **Ship kit**: README (end-user-first, with a French summary and a
  build-from-source section), the exact GPLv3 license text, a CHANGELOG,
  CI and release GitHub Actions workflows, and this report.

### A deliberate mid-build correction worth knowing about

Partway through, the evidence-orchestration logic for the Verify tab (which
evidence combinations produce which verdict) was originally going to be
written directly inside the GUI's Verify tab code. That would have made the
single most important piece of logic in the app untestable from this
session (GUI code here can only be compile-checked and screenshotted, never
unit-tested). It was pulled out into `src/verify.rs`, a pure library
function with its own 17-test suite covering every evidence shape and their
interactions (a valid signature over a checksum list only counts as
"covering the file" if that list's entry for the file also matches; a
checksum mismatch is red even next to an otherwise-valid signature; and so
on). This is documented in `DECISIONS.md` under "Phase 4."

### A correction made just before reporting this session complete

A final self-review, done deliberately before actually telling Ideotion the
build was finished, caught two real problems — both fixed in this same
session, so this report and the code already reflect the fix, but they're
worth knowing about:

1. **`src/codesign.rs` (Section 5.4's native code-signing module) was fully
   built and unit-tested, but nothing ever called it.** Not the Verify tab,
   not any other GUI code — a user running EasyKeyzy would have seen zero
   native-signature information for any file, ever. It's now wired into the
   Verify tab as its own small, separately-labeled card that runs
   automatically per dropped file — deliberately kept out of the checksum/
   PGP verdict banner, since Section 3.2 fences that four-state verdict to
   checksum and signature evidence only, and blending in a third mechanism
   would be exactly the kind of blurring that section forbids. Full
   reasoning in `DECISIONS.md`'s "Post-Phase-7 correction" section.
2. **`spctl` for `.app` bundles — specified in Section 5.4 alongside
   `codesign` — had only ever been deferred, not built.** It's now
   implemented and fixture-tested the same way the Windows Authenticode
   adapter already was (parsing logic unit-tested against researched,
   quoted real-world output; the subprocess-calling wrapper around it still
   needs a real Mac). See the updated item 1 under "What compiles here but
   could not be run or verified here," below.

Also fixed: `.github/workflows/ci.yml` was listening for pushes to `main`
only, but this repository's branches are `master` and the session's worktree
branch — the push-CI trigger would have silently never fired. Now listens
for `[main, master]`.

A third, more subtle bug turned up in the same pass, in the brand-new
`spctl` parser itself: it matched the bare substring `"accepted"`/
`"rejected"` anywhere in spctl's output, but spctl's real verdict line is
`<path>: accepted`/`<path>: rejected` — so a rejected app sitting in, say,
`~/Downloads/accepted-builds/Sketchy.app` would have had its path text
"accepted" mistaken for the verdict, reporting a false "Verified" for
something macOS actually rejected. Every existing fixture used a clean path
without either word in it, so this was invisible to the tests until checked
specifically for it. Fixed by anchoring on the colon-prefixed verdict token
(`": accepted"` / `": rejected"`) and checking "rejected" first so any
future ambiguous output fails closed; a fixture with the verdict word
embedded in the path now locks this in.

## Testing

**135 automated tests, all passing:** 131 unit tests across every library
module, plus 4 integration tests in `tests/real_world_fixtures.rs` that
verify a genuinely published Ubuntu release's `SHA256SUMS` file against its
real detached signature and the real publisher's key (see
`tests/fixtures/ubuntu-24.04.2/ORIGIN.md`) — a stronger check than any
self-generated fixture, since it proves the OpenPGP code works against
something EasyKeyzy didn't create itself.

`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and
`cargo test` are all clean as of the final commit. `cargo build --release`
produces a working 31 MB binary on this machine (Debian 13, x86_64).

## What compiles here but could not be run or verified here

This session ran on Linux only, with no access to a Mac or a Windows
machine, and no direct way to click through the GUI (only a screenshot of
whatever's on screen at a moment in time). Here's exactly what still needs
a human, and how:

1. **macOS `codesign` + `spctl` code-signing checks**
   (`src/codesign.rs::check_macos`). The dispatch logic and subprocess
   command-building compile and are covered by unit tests, but those tests
   exercise pure parsing/combination functions (`parse_codesign_output`,
   `parse_spctl_output`, `combine_macos_results`) against *fixture strings*
   built from web research (see `DECISIONS.md`'s Phase 3 and "Post-Phase-7
   correction" sections), not real tool output — no Mac was available to
   actually run either tool.
   **To verify:** on a Mac, against (a) a notarized `.app`, (b) a
   Developer-ID-signed but unnotarized `.app`, (c) an unsigned `.app`, and
   (d) a `.app` that was validly signed/notarized and then tampered with
   afterward:
   - run `codesign --verify --deep --strict --verbose=2 <path>` and confirm
     the stderr substrings `parse_codesign_output` matches on still appear
     (see that function's doc comment);
   - run `spctl --assess --type execute --verbose=4 <path>` and confirm the
     `accepted`/`rejected` wording, `source=`/`origin=` lines, and exit
     codes (0 accepted / 3 denied) still match, and that the Verify tab's
     native-signature card shows a sensible signer name for the accepted
     cases;
   - **case (d), the tampered-and-previously-notarized app with Gatekeeper
     left enabled, is the single least-certain fixture in the module** — the
     research behind it could not find a directly-quoted `spctl` transcript
     for this exact case (only a Gatekeeper-*disabled* one was found), so
     this is the first thing to actually look at on a Mac.
2. **Windows `Get-AuthenticodeSignature` check**
   (`src/codesign.rs::check_windows`). Same situation: the `SignatureStatus`
   enum values are confirmed from Microsoft's own documentation and all
   handled, and the JSON parser is unit-tested against constructed fixture
   JSON, but no real PowerShell output was ever seen.
   **To verify:** on Windows, run the exact PowerShell command
   `check_windows` builds, against a signed .exe, an unsigned one, and a
   tampered one, and confirm the real JSON (especially
   `SignerCertificate.Subject`'s exact string format) matches what
   `parse_authenticode_json` expects.
3. **The GUI on macOS and Windows — updated, this is no longer unknown.**
   Once pushed, CI compiled and ran the full test suite on all three
   platforms. **`ubuntu-latest` and `macos-latest`: complete success** —
   every unit test, both real-world-fixture integration tests, `fmt`, and
   `clippy` passed with zero changes needed. **`windows-latest`: one real,
   now-fixed bug**, not a compile failure — all 131 library tests passed
   there too; only the Ubuntu-signature integration test failed, because
   this repository had no `.gitattributes` and Windows runners' default
   `core.autocrlf` silently rewrote the plain-text `SHA256SUMS` fixture's
   line endings on checkout, changing the exact bytes a real PGP signature
   was computed over. Not a bug in `pgpsig.rs` itself (Rust's file I/O
   never does line-ending translation on any platform) — fixed with a
   `.gitattributes` at the repo root. See DECISIONS.md's "Post-push" section
   for the full account. This still doesn't confirm the GUI *visually*
   renders correctly on macOS/Windows (CI only compiles and runs headless
   library/integration tests, it can't screenshot a window) — that part of
   this item still stands.
4. **Batch, Compare, Publish, and Settings tabs' visuals, and the Verify
   tab's native-signature card.** A screenshot confirmed the Verify tab,
   tab bar, and dark theme render correctly on Linux (Section 2.7's
   best-effort check), but that screenshot predates the native-signature
   card added in the post-Phase-7 correction above, so it has never been
   visually confirmed at all. A second screenshot attempt (trying to click
   through to Settings) accidentally captured a window belonging to a
   different, concurrent background session on this machine's shared X
   display — not a bug in EasyKeyzy, but it meant further automated
   screenshots were abandoned rather than risk exposing another session's
   content. **A human should visually check all five tabs, including the
   new card under the Verify tab's filename header.**
5. **Windows locale auto-detection.** `settings::detect_system_language`
   only reads Unix locale environment variables, so on first run on Windows
   the app will default to English even if the user's system language is
   French (the user can still switch manually in Settings). A real fix
   needs testing on Windows.

Everything above is also logged in `TODO.md` with the same detail.

## Known limitations (by design, not oversight)

- EasyKeyzy never makes a network connection of any kind — this is a
  permanent feature, not a gap.
- Everything listed in the brief's Section 10 ("explicitly out of scope")
  was deliberately not built: no history/export, no keyserver/WKD lookups,
  no trust-on-first-use alerts, no AppImage signature checks, no OS
  context-menu integration, no languages beyond English/French, no
  package-manager distribution, no auto-update.
- Linux has no universal executable-signing scheme; EasyKeyzy's Linux
  adapter only covers `.rpm` files via `rpm -K` (when `rpm` is installed),
  and otherwise gives a plain explanation pointing to checksums and PGP
  instead — this matches Section 5.4 exactly, not a shortcut.

## How to run it

```sh
cargo run             # debug build, launches the GUI directly
cargo run --release   # optimized build
```

No installation, no setup. On first run it detects the system locale
(English/French) and creates a `settings.json` next to the executable if
that location is writable, otherwise in the platform config directory
(shown in the Settings tab either way).

## How to build it

```sh
git clone <repo>
cd EasyKeyzy
cargo build --release
```

On Linux you'll need the GUI toolkit's development headers first — the
exact command for Debian/Ubuntu is in `README.md`'s build section (and in
`ci.yml`). This machine is Debian 13 "trixie"; Fedora/Arch users need the
equivalent `-devel`/plain-named packages for the same libraries.

```sh
cargo test        # full suite, offline, ~3 seconds
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

## The first five things to check after pushing to GitHub

1. **Done, by explicit request.** Session Rule 2 and Phase 7's instructions
   said not to create a remote or push autonomously, and this session
   didn't — until Ideotion explicitly asked, after the rest of this report
   was already written, to push to `github.com/ideotion/Easy-Keyzy`. That
   repository already existed (created via GitHub's UI, with its own
   one-commit "Initial commit" containing just a LICENSE, byte-identical to
   this project's own). Rather than force-pushing over it, the two
   histories were merged (`--allow-unrelated-histories`) so that commit
   stays in the log, and the merge was pushed to `main` as a fast-forward —
   no force-push needed. One real bug turned up doing this: `Cargo.toml`,
   `README.md`, and the Settings tab's About-screen GitHub link all still
   said `ideotion/EasyKeyzy` (no hyphen) — the name assumed throughout the
   build brief and this report — when the actual repository Ideotion created
   is `Easy-Keyzy` (hyphenated). Fixed in all four places before pushing.
2. **Done — and confirmed fully green.** The first CI run (on the merge
   commit) failed on `windows-latest` only — see item 3 under "what compiles
   here but could not be run or verified here," above, for the real bug that
   turned up (a missing `.gitattributes`) and why `ubuntu-latest` and
   `macos-latest` succeeding on the first try was already good, real news.
   The very next run, on the commit that added `.gitattributes`, passed
   **all three platforms** — `fmt`, `clippy`, and the full test suite
   (including the real-world Ubuntu signature fixtures) all green on Linux,
   macOS, and Windows. This is the strongest cross-platform confirmation
   this project has had: run
   [29728502930](https://github.com/ideotion/Easy-Keyzy/actions/runs/29728502930).
3. **Tag `v0.1.0`** to trigger the release workflow, then **download and
   hand-test all three platform binaries** (Linux, Windows, macOS — both
   architectures on macOS) it produces. In particular, actually drop files
   onto the Windows and macOS builds and confirm native dialogs, drag-and-
   drop, and the codesign checks behave as expected — none of that was
   possible to confirm from this Linux-only session.
4. **Visually review the four tabs that were only screenshot-checked on
   Linux** (Batch, Compare, Publish, Settings), plus the Verify tab's
   native-signature card (added after that screenshot was taken, never
   visually confirmed at all) — layout, French text fitting inside labels/
   buttons, and the dark/light/system theme toggle actually working.
5. **Specifically test a tampered, previously-notarized `.app` on a Mac
   with Gatekeeper left enabled** (see item 1 above under "what could not
   be verified") — this is the one `spctl` fixture the research behind this
   session could not find a directly-quoted real transcript for, so it's
   the single least-certain piece of the whole codesign module.

## What I would do next if the session continued

1. Extend the `.app`-bundle signer-name extraction (currently sourced from
   `spctl`'s `origin=` line) to plain macOS binaries too, by additionally
   running `codesign -dv --verbose=4` and parsing its `Authority=` line —
   skipped this session to avoid a third subprocess call for what was
   already a same-session addition; see DECISIONS.md's "Post-Phase-7
   correction."
2. Add a `NOTES.md`-adjacent audit for Section 7.8's second half — "a
   documented check that no user-facing string bypasses the [i18n] layer."
   Right now this is upheld by discipline (every new GUI string in Phases
   4-5 was routed through `i18n::t`) rather than by an automated check; a
   small test that greps `src/gui/*.rs` for suspicious bare string literals
   passed to `ui.label`/`ui.button`/etc. (excluding known-safe cases like
   formatted numbers and file paths) would catch a future regression.
3. Multi-key matching in the Verify tab: right now, when several public
   keys are discovered or supplied alongside a signature, `verify::run`
   only tries the *first* loaded key against each signature. Matching a
   signature's issuer key ID against all supplied keys and picking the
   right one automatically (falling back to "no matching key" only if truly
   none match) would be a meaningfully better experience when a folder has
   multiple keys sitting in it.
4. A proper aligned table widget for the Batch tab's results (currently a
   plain vertical list with a header row above it) — would need either a
   hand-rolled column-alignment layout or taking a dependency on
   `egui_extras`, which wasn't added in this session to stay within
   Section 4's dependency discipline without a clear enough justification
   yet.
5. Proper Windows locale detection (see "what could not be verified," item
   5) once there's a Windows machine to test it on.
