# Decisions

This file records the choices made while building EasyKeyzy, and why, whenever
the build brief left a decision to the engineer. Newest entries at the bottom.

## Phase 0 — environment and skeleton

- **Edition 2024.** `cargo init` on the installed stable toolchain (rustc
  1.97.1) defaults to the 2024 edition. Kept it: it is the current stable
  edition and there is no reason to target an older one for a new project.
- **Dependency versions.** All Section 4 crates were added with `cargo add`
  against the current crates.io index on 2026-07-19, so versions are whatever
  was latest-stable that day (see Cargo.toml / Cargo.lock for exact numbers).
  Notably `pgp = "0.20.0"` and `eframe = "0.35.0"`.
- **eframe 0.35 App trait.** This version of eframe changed the core trait:
  `App::update(&mut self, ctx: &egui::Context, frame: &mut Frame)` from older
  eframe releases has been replaced by
  `App::ui(&mut self, ui: &mut egui::Ui, frame: &mut Frame)`. The smoke-test
  app was written against the real trait definition read from the local
  cargo registry source (`eframe-0.35.0/src/epi.rs`), not from memory, per the
  session rule to never guess a dependency API. All later GUI code must use
  `fn ui(...)`, not `fn update(...)`.
- **Repository-local git identity.** No global `user.name`/`user.email` was
  configured on this machine, so a repository-local identity was set
  (`user.name = Ideotion`, `user.email` = the address on file for this
  account) per Section 8's instruction to set one "if none is configured".
- **Linux system packages.** Installed the exact Debian package set listed in
  Section 8 (this machine is Debian 13 "trixie", not Fedora/Arch, so no
  translation was needed) via `sudo apt-get install`, non-interactively.
  Passwordless sudo was available, so this did not block the session.
- **Best-effort GUI smoke run.** `DISPLAY=:0` was set in this environment, so
  after a clean `cargo build`, the binary was briefly run under a 5-second
  `timeout` as a non-blocking sanity check (Section 2.7). It produced no
  panic/error output before being killed, which is as much confirmation as is
  available without a human watching the screen. This is enrichment only,
  never a substitute for the library test suite.

## Phase 1 — core engine (hashing, sums, verdict, i18n)

- **`digest` trait version split.** `blake2 = "0.10.6"` (the latest release on
  crates.io) has not yet migrated to `digest` 0.11, while `sha1`, `sha2`, and
  `md-5` at their latest versions already have. Both incompatible generations
  of the `Digest` trait therefore exist in the dependency graph. Resolved by
  importing both anonymously (`use digest::Digest as _; use blake2::Digest as
  _;`) in `hashing.rs` — method calls resolve unambiguously because each
  concrete hasher type implements only one of them. No workaround crate or
  version pin was needed.
- **Test vectors verified independently, not from memory.** Known-hash test
  vectors for MD5/SHA-1/SHA-256/SHA-512/BLAKE2b-512 were generated with GNU
  coreutils (`md5sum`, `sha1sum`, `sha256sum`, `sha512sum`, `b2sum`) and
  cross-checked with Python's `hashlib`, rather than typed from memory. This
  caught a real transcription mistake on the first attempt (SHA-1("abc") was
  mistyped one hex digit short) before it could hide in the test suite as a
  false "known-good" value.
- **Hash auto-detection is a pure length lookup.** `Algorithm::candidates_for_hex_len`
  implements Section 4's rule exactly: 32→MD5, 40→SHA-1, 64→SHA-256, and the
  ambiguous 128→[SHA-512, BLAKE2b-512]. `hash_file_multi` computes every
  candidate for a given digest length in one read pass so a multi-gigabyte
  file is only streamed once even when the algorithm is ambiguous.
- **Checksum-file matching fallback.** Per Section 5.2, `SumsFile::find`
  tries an exact basename match first and only falls back to a
  case-insensitive match if no exact match exists, returning which kind of
  match was used (`MatchKind`) so the GUI (built in a later phase) can
  disclose to the user when the looser match fired, rather than silently
  treating it as equivalent to an exact match.
- **Unrecognized checksum-file tags/lines are skipped, not rejected.** Both
  the BSD-tag parser and the GNU-line parser silently skip a line that
  doesn't match their shape; the whole file is only rejected as
  "not a checksum list" (`SumsParseError::NotASumsFile`) if *no* line in it
  parsed at all. This matches Section 5.2's instruction to accept checksum
  files tolerantly while still cleanly rejecting files that only "merely
  resemble" one.
- **Verdict priority order.** When more than one `Evidence` condition is true
  at once, `Evidence::reason()` resolves them in a fixed priority:
  checksum mismatch → invalid signature → signature covers file (green) →
  checksum-only (amber) → signature-without-key (amber) → nothing checked
  (neutral). This guarantees Section 3.3's "red always wins" rule, and gives
  a single deterministic detail sentence to show even when multiple things
  were checked. Choosing "checksum-only" over "signature-without-key" when
  both amber conditions hold was a judgment call: a confirmed-matching
  checksum is a more concrete, actionable fact for a non-technical user than
  "there's a signature we can't check," so it is surfaced first.
- **i18n exhaustiveness enforced by the compiler.** `i18n::en()` and
  `i18n::fr()` are both exhaustive `match` statements over the same `Key`
  enum, so a `Key` variant added without a translation in both languages is a
  compile error, not just a test failure. The Section 7.8 "French covers
  every English key" test still exists (`i18n::tests::french_covers_every_key_with_real_translated_text`)
  as a second line of defense and to catch an accidentally-identical
  (untranslated-in-practice) string.
- **i18n scaffold scope.** Per the phase plan, only the verdict-banner
  strings (Section 3.3) and the one-time checksum explainer (Section 6) were
  added in Phase 1. Every tab built in later phases must add its strings to
  this same table — never as inline literals in GUI code.

## Phase 2 — PGP (pgpsig module)

- **rpgp API discovered from its own tests/examples, not the trait
  definitions alone.** As advised, before writing any code the local registry
  copy of `pgp-0.20.0` was read directly: `examples/generate_key.rs` for the
  key-generation builder pattern, `src/composed/{signature,cleartext}.rs` for
  the `DetachedSignature`/`CleartextSignedMessage` verify APIs, and
  `src/types/key_traits.rs` for `KeyDetails`/`VerifyingKey`. The Section 7.5
  keygen-sign-verify smoke test passed on the first attempt as a result — no
  API guesswork needed correcting.
- **`rand` version pinned to what `pgp` actually needs.** `cargo add --dev
  rand` had picked `rand 0.10.2` (latest), but `pgp = "0.20.0"` depends on
  `rand = "0.8.6"` and its key-generation functions require an `RNG: Rng +
  CryptoRng` from that exact major version. Since nothing yet used rand 0.10,
  the dev-dependency was simply re-pinned to `rand = "0.8"` rather than
  maintaining two coexisting major versions (unlike the `digest` 0.10/0.11
  split, which was unavoidable because both sides are direct dependencies of
  crates already in use).
- **"No matching key" vs "wrong key" are different states, by design, not by
  omission.** Section 5.3 calls out "no matching public key supplied" as its
  own amber state, distinct from a plain verification failure. This module
  encodes that literally: `verify_detached`/`verify_cleartext` take
  `key: Option<&SignedPublicKey>`. `None` (no key was ever supplied) always
  produces `SignatureOutcome::NoKeySupplied`. `Some(key)` always attempts
  verification and reports `Valid`/`Invalid` — including when the supplied
  key is simply the wrong one (Section 7.5's "wrong key" test case), which is
  a real verification failure, not a missing-key situation. Matching a
  signature's issuer key ID against several candidate keys discovered
  alongside a file (to decide *which* supplied key to try) is left to the
  orchestration layer built in a later phase — this module only ever checks
  one signature against one optional key.
- **Signing/key-generation stays out of this module.** Section 5.3 only asks
  for verification; Section 5.7 (Publish tab, signing) is separate scope for
  a later phase. `pgpsig.rs` therefore has no `sign_*` function in its public
  API — only the test module signs, to build fixtures, exactly as Section 7.5
  permits ("tests may generate ephemeral keys").
- **Fingerprint/key-id formatting.** `PublicKeyInfo::fingerprint_grouped` is
  uppercase hex in groups of four (Section 5.1's "displayed uppercase in
  groups of four"), built by a small local `group_hex` helper rather than a
  new dependency — rpgp's own `Fingerprint`/`KeyId` types only provide
  lowercase, ungrouped hex via their `Display`/`LowerHex` impls.
- **Signing (Section 5.7) added to `pgpsig.rs` in this phase after all,
  ahead of Phase 3's `publish.rs`.** Publish-tab signing needs
  `load_secret_key` and `sign_detached`, and it makes more sense for every
  rpgp interaction to live in one module than to split key/signature logic
  across `pgpsig.rs` and `publish.rs`. Confirmed via
  `pgp-0.20.0/src/composed/key/builder.rs`'s own tests that
  `key_pw: &Password` passed to `sign_binary_data` is exactly the passphrase
  used to unlock an encrypted secret key at sign time, so a wrong passphrase
  naturally surfaces as an `Err` from the sign call itself — no separate
  unlock step was needed.
- **`rand` promoted from dev-dependency to a real dependency.** Signing at
  runtime needs a `CryptoRng`, and `rand 0.8` (already present transitively
  through `pgp`) is the obvious choice — re-pinned as a direct dependency
  rather than only a dev-dependency, removing the now-redundant duplicate
  entry. Section 4 lists `rand` under dev-dependencies because at the time
  that list was written no runtime signing had been designed yet; Section 5.7
  makes an RNG a real runtime need.

## Phase 3 — discover, compare, publish, codesign, settings, jobs

- **Discovery precedence and overlap.** A `.asc`/`.sig`/`.gpg` file can only
  ever be classified as one of: a sums-list's signature, a detached signature
  over the target itself, or a public-key candidate. `discover_siblings`
  resolves this by classifying sums-list signatures and file signatures
  first (by exact expected filename), then only parse-probing whatever's
  left over as a possible key — so a checksum-list's own signature file (e.g.
  `SHA256SUMS.asc`) is never double-counted as a "key candidate" even though
  it shares the same extension and fails the key parse-probe naturally
  anyway. Covered by
  `discover::tests::a_sig_file_beside_a_sums_list_is_not_also_flagged_as_a_key`.
  The target file itself is always excluded from its own evidence, even if
  its own name happens to end in `.asc`/`.sig` (defensive; not expected in
  practice).
- **`compare.rs` uses `std::thread::scope`, not `jobs::Job`.** Comparing two
  files needs exactly two threads racing to completion with results joined
  at the end — a simpler shape than `Job`'s single-result-with-progress-
  events model built for one long-running operation. Section 4's job model
  is for GUI-facing background work (Phase 4+); `compare_files` is a plain
  synchronous function that happens to parallelize its own hashing
  internally, and the GUI can still run it inside a `Job` if it wants
  progress events surfaced.
- **Collision-safe naming splits on file stem/extension**, so
  `SHA256SUMS.asc` collides to `SHA256SUMS (2).asc` rather than
  `SHA256SUMS.asc (2)`. Section 5.7 only specifies "a numbered alternative
  name" without an exact format; this was chosen because it matches what
  most desktop file managers already do, so it will look familiar rather
  than surprising.
- **codesign.rs: macOS/Windows output formats researched, not guessed
  or recalled from memory**, per Section 2.3's instruction to use the
  session's internet access for exactly this kind of external-format
  research. Findings (all attributed to sources, not assumed):
  - `codesign --verify --deep --strict --verbose=2` writes diagnostics to
    **stderr**, and uses exit code 1 for *both* "completely unsigned" and
    "signature invalid/tampered" — Apple does not distinguish these by exit
    code, only by stderr wording, so `parse_codesign_output` matches on
    stderr substrings (`"code object is not signed at all"` for unsigned;
    `"a sealed resource is missing or invalid"` or `"invalid signature (code
    or signature have been modified)"` for tampered/invalid). These exact
    strings are corroborated by multiple independent real-world reports, not
    quoted verbatim from an Apple document — Apple's own docs describe the
    behavior, not the literal wording, so this is flagged as needing human
    confirmation on a real Mac (see TODO.md).
  - `Get-AuthenticodeSignature`'s `.Status` is the `SignatureStatus` .NET
    enum, confirmed from Microsoft Learn's own reference page: `Valid`,
    `UnknownError`, `NotSigned`, `HashMismatch`, `NotTrusted`,
    `NotSupportedFileFormat`, `Incompatible`. `parse_authenticode_json` maps
    all seven explicitly (`Valid`→Verified, `NotSigned`→NotSigned,
    `HashMismatch`/`NotTrusted`→Invalid,
    `NotSupportedFileFormat`/`Incompatible`→Unavailable, `UnknownError` and
    anything else unrecognized→Invalid/Unavailable as appropriate) rather
    than leaving any status silently unhandled.
  - Both adapters' *parsing* functions (`parse_codesign_output`,
    `parse_authenticode_json`) are pure and unit-tested against fixture
    strings built from this research (Section 5.4's explicit instruction),
    since the subprocess-calling wrapper functions around them cannot
    actually be exercised on this Linux machine.
  - The Linux `rpm -K` adapter is the one path actually exercised
    end-to-end-testable here; its stdout format (`"... digests signatures
    OK"` / `"... digests SIGNATURES NOT OK"`) was already known/verifiable
    without external research since `rpm` itself is a Linux tool.
- **Windows locale detection is a known gap, not silently skipped.**
  `settings::detect_system_language` only reads Unix locale environment
  variables (`LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE`), which are
  typically unset on Windows, so Windows always starts in English on first
  run regardless of the user's actual system language. This compiles and
  runs harmlessly everywhere (no `cfg`-gated code, per Section 2.8) but is a
  real functional gap logged in TODO.md — the user can still switch languages
  manually in Settings, so nothing is broken, just not auto-detected.
- **Recent-key-paths cap.** `Settings::remember_key_path` caps the list at
  10 entries (`MAX_RECENT_KEY_PATHS`). Section 5.1 doesn't specify a limit;
  10 was chosen as a small, obviously-reasonable bound so the list stays a
  quick-pick shortlist rather than growing forever.
- **Evidence orchestration (`verify.rs`) is library code, not GUI code.**
  `verdict::Evidence`'s booleans and `pgpsig`'s per-signature results were
  both designed in earlier phases with a note that "the orchestration layer"
  — deciding which cards chain into which, and turning that into the
  booleans — would come later. Rather than let that logic land inside the
  Verify tab's `ui()` function in Phase 4 (untestable there, since the GUI
  can only be compile-checked and best-effort smoke-run from this session),
  it was pulled forward into `src/verify.rs`: a pure `run(target, items,
  keys, cancel, on_progress) -> (Vec<CardResult>, verdict::Evidence)`
  function with its own test suite covering the real chain semantics —
  valid-signature-over-a-list only counts as covering the file when that
  list's entry for the target *also* matches; a checksum mismatch is red
  even next to an otherwise-valid signature; checksum evidence is evaluated
  independently of signature status per Section 3.2 ("integrity is not
  authenticity"), so a matching checksum next to a signature with no key
  still resolves to amber via the checksum, not silently dropped. Phase 4's
  Verify tab should call this function and render its output, not
  reimplement any of this branching.
- **Target hashing is batched by need, not by evidence count.** `verify::run`
  first parses/verifies every checksum-list item (small text files) to learn
  which algorithms their matched entries require, unions that with whatever
  per-file/manual checksums ask for, and only then hashes the target once via
  `hash_file_multi` with the complete algorithm set — so a large dropped file
  is still only streamed once even when, say, a SHA-256 sums list, a
  standalone `.sha512` file, and a pasted checksum are all ticked at once.
- **Real-world fixtures (Section 7.3): Ubuntu 24.04.2's `SHA256SUMS` +
  `SHA256SUMS.gpg` + signing key**, fetched from `releases.ubuntu.com` and
  `keyserver.ubuntu.com` respectively and committed under
  `tests/fixtures/ubuntu-24.04.2/` (see that directory's `ORIGIN.md` for
  exact URLs and the local `gpg --verify` confirmation performed before
  committing). The signing key was re-exported with `gpg --export-options
  export-minimal` to drop 102 unrelated third-party certifications, shrinking
  it from 65 KB to under 2 KB while still verifying identically — keeping
  fixtures small per Section 7.3's "small text files and keys only." The new
  integration test `tests/real_world_fixtures.rs` confirms rpgp actually
  verifies this real, independently-issued signature end to end, which is a
  meaningfully stronger check than any fixture EasyKeyzy generates itself.

## Phase 4 — GUI shell + Verify tab

- **eframe 0.35 re-verified before writing any GUI code, per review
  feedback.** Beyond the `App::ui()` change already found in Phase 0,
  reading `egui-0.35.0`'s own source surfaced a second real API change:
  `SidePanel`/`TopBottomPanel` no longer exist as separate types — they were
  unified into a single `egui::Panel` with `Panel::top(id)` /
  `Panel::left(id)` etc. constructors, and both `Panel::show` and
  `CentralPanel::show` now take `&mut Ui` directly (their old
  `show_inside(ctx, ...)` is a deprecated alias for the same `show(ui, ...)`
  method). Writing `egui::TopBottomPanel::top(...).show_inside(ctx, ...)`
  from memory would not have compiled. Also confirmed from source rather
  than assumed: `RawInput.dropped_files` (accessed via
  `ctx.input(|i| i.raw.dropped_files.clone())`), `egui::ThemePreference`
  (`Dark`/`Light`/`System`, matching `settings::Theme` one-to-one), and
  `egui::IconData`'s plain `{ rgba, width, height }` shape.
- **Evidence orchestration stayed in `verify.rs`; the Verify tab is a thin
  renderer.** Exactly per the plan from before this phase: `VerifyTab`
  builds a `Vec<verify::EvidenceItem>` from ticked discovered evidence plus
  manual entries, hands it to `verify::run` inside a `jobs::Job` (so hashing
  never blocks the UI thread), and renders whatever comes back. No
  chain/verdict logic was duplicated in GUI code.
- **`verify::CardResult::note` changed from a raw `String` to a `CardNote`
  enum** while wiring up the Verify tab, because the original design (found
  while writing this phase, not before) baked untranslated English prose
  directly into library output — a real violation of Section 7.8 caught by
  actually trying to render it. The two notes that existed
  (case-insensitive-match disclosure, signature-covers-list disclosure) are
  now keys; the GUI maps them to `i18n::t`. `CardOutcome::Error`'s raw
  messages were deliberately left as plain (untranslated) `String`s — Section
  4 explicitly carves out the details expander as the one place raw
  debug/error text is allowed to appear verbatim, and error cards only ever
  render inside that per-evidence-card expandable row, never the one-sentence
  verdict banner.
- **Signing keys are passed into the verify `Job` as paths, not parsed
  `SignedPublicKey` values**, and re-loaded from disk on the worker thread.
  This sidesteps needing to confirm rpgp's composed types are `Send` (they
  likely are, but there was no reason to depend on it) and keeps `Job<P, T>`
  usage simple: `T` here is just card results and plain data, never an rpgp
  type.
- **Job progress type is `hashing::Progress` directly** — `verify::run`'s
  `on_progress` callback is passed straight through to `jobs::Job::spawn`'s
  progress channel, so the Verify tab's progress bar reads real per-chunk
  hashing progress, not a synthetic percentage.
- **Best-effort visual smoke test (Section 2.7).** With `DISPLAY=:0`
  available, the built binary was launched and screenshotted (via `xwd`,
  hand-parsed since no PNG-capable screenshot tool was installed, cropped
  with PIL). The capture confirms: all five tabs render in the top bar, the
  dark theme applied automatically (system theme detection working through
  `egui::ThemePreference::System`), and the Verify tab's drop zone renders
  centered with the exact Section 5.1 prompt text. A second capture attempt
  by X window ID returned a stale/reused window ID after the backgrounded
  process was reaped when its parent shell command completed — not a bug in
  the app, just an artifact of how the background launch was reaped in this
  session; the first capture is the one that matters and it looks correct.
  This is enrichment only, not a substitute for the test suite, per Section
  2.7.

## Phase 5 — remaining tabs, complete French, polish

- **Batch, Compare, Publish, and Settings each got their own core-logic
  module (or reused an existing one) before the GUI was written**, same
  discipline as Verify: `batch.rs` is new (folder-hash and checksum-file-verify
  modes, tested with 5 cases including cancellation and garbage-input
  rejection); Compare and Publish reused the `compare.rs`/`publish.rs` built
  in Phase 3 unchanged. No new business logic was written inside a tab's
  `show()` method.
- **`Algorithm` gained `#[derive(Default)]` with `#[default] Sha256`**,
  needed so `PublishTab` (which derives `Default` for its whole struct) has
  a sensible starting algorithm. Implementing `Default` for `Algorithm`
  directly in the GUI binary would have violated Rust's orphan rules (a
  foreign trait on a foreign type, from the bin crate's perspective) — this
  surfaced as a real compile error before being caught, not a hypothetical.
- **Batch tab's folder mode always hashes with SHA-256**, not a
  user-selectable algorithm. Section 5.5 doesn't specify a choice for that
  mode (unlike Publish, which explicitly does), so the simplest sensible
  default was kept rather than adding an unspecified control.
- **Compare tab's two progress bars share one `Job`** via a small
  `CompareProgress::{A, B}` enum wrapping `hashing::Progress`, since
  `jobs::Job<P, T>` carries one progress type per job and `compare_files`
  hashes both files on separate threads concurrently. Simpler than running
  two independent jobs for what is conceptually one operation.
- **Middle-path truncation (`gui::truncate_middle`/`gui::path_label`),
  Ctrl+O, and the checksum inline explainer were added as an explicit polish
  pass**, per Section 6's literal requirements, applied to every path label
  added across Phase 5's new tabs plus retrofitted onto Settings' file-location
  display. The checksum explainer (`i18n::Key::ChecksumExplainer`, already
  defined in Phase 1) is now actually shown once per screen on the Verify and
  Batch tabs, where "checksum" first appears — it existed in the i18n table
  since Phase 1 but had never been wired into any UI until now.
- **Every new key added in this phase has real English and French text**,
  enforced the same way as Phase 1: `i18n::en()`/`i18n::fr()` are exhaustive
  matches, so a key without both would not compile. One legitimate
  exception was added to the i18n completeness test's identical-text check:
  "Version" is spelled the same in French, so it's explicitly allow-listed
  in `french_covers_every_key_with_real_translated_text` rather than being a
  false-positive "looks untranslated" failure.
- **A second screenshot attempt captured an unrelated window** (see
  TODO.md) — this session's X display appears shared with other concurrent
  background jobs. Stopped further automated screenshot attempts rather than
  risk exposing another session's content; the first (Verify tab, tab bar,
  theme) screenshot from Phase 4 remains the only automated visual
  confirmation. Batch/Compare/Publish/Settings need human visual review.

## Phase 6 — ship kit

- **`anyhow` was actually wired in, not left as dead weight.** Auditing the
  dependency list against actual usage (`grep -rn anyhow src/`) found it had
  been added in Phase 0 per Section 4's baseline list but never used
  anywhere — Section 4 also says "anyhow at the GUI edge," which hadn't been
  honored. Fixed by having `PublishTab::start_publish`'s multi-step job
  closure (write sums → read key → sign) build an `anyhow::Result` with
  `.context(...)` at each step, converted to a plain string only at the very
  end for the `jobs::Job` channel. This is the one job closure in the GUI
  that genuinely chains several independently-fallible steps, so it's the
  one that benefits from anyhow's context-stacking; Verify/Batch/Compare's
  single-purpose closures were left as plain `.map_err(|e| e.to_string())`,
  which is simpler and equally clear for one step.
- **LICENSE is the exact, unmodified text from `gnu.org/licenses/gpl-3.0.txt`**
  (674 lines), fetched directly rather than reproduced from memory, per
  Section 8's explicit instruction.
- **`Cargo.toml` gained `description`/`license`/`repository` fields.** Not
  explicitly required by the brief, but standard practice for a published
  Rust package and free given the license/repo are now both fixed facts.
- **Release workflow uploads platform archives as GitHub Actions artifacts**
  (`actions/upload-artifact`), not as attachments on an auto-created GitHub
  Release. Section 8 says "uploaded as artifacts," and creating an actual
  Release automatically would require deciding release-notes content and
  additional token permissions that are really the human's call once they
  push a tag — Section 9's human checklist already covers "tag v0.1.0" as a
  separate, deliberate step.
- **macOS release builds target both `aarch64-apple-darwin` and
  `x86_64-apple-darwin` from the same `macos-latest` (Apple Silicon) runner**,
  cross-compiling the Intel build rather than using a separate Intel runner
  — Xcode's toolchain on Apple Silicon runners supports both targets
  natively via `rustup target add`, so no extra runner or cross-linker setup
  is needed.

## Post-Phase-7 correction — before reporting the session complete

A final self-review, done before actually telling Ideotion the build was
finished, caught two real problems that the Phase 7 close missed. Both are
fixed now; recorded here rather than quietly folded into the phase sections
above, since they were genuine gaps, not just polish.

- **`codesign.rs` was fully built and unit-tested but never actually called
  by the app.** `check_signature` had zero callers outside its own test
  module — not from `verify.rs`, not from any GUI tab. A user running
  EasyKeyzy would never see any native-signature information, no matter what
  file they dropped. This is a real Section 11 gap ("every Section-5 feature
  implemented" cannot stretch to cover a function only tests can reach), not
  a cosmetic one. A sweep of every library module's usage from `src/gui/` and
  `src/main.rs` confirmed `codesign` was the only orphan — `sums`, for
  comparison, also has no direct GUI caller, but that's correct layering
  (`verify.rs`/`batch.rs` call it internally on the GUI's behalf).
  Fixed by wiring `codesign::check_signature` into the Verify tab as its own
  small, separately-labeled card (`show_native_signature_card`), shown right
  under the filename header:
  - It runs automatically the moment a target file is set — not gated by
    the tick-boxes or the Verify button, since (unlike checksums/signatures)
    it isn't "evidence" the user selects: it inspects the dropped file
    itself, not a sibling file, so there's nothing to tick.
  - It still runs on its own worker thread via the existing `jobs::Job`
    model (`Job<(), CodesignResult>`), because spawning `codesign`/`spctl`/
    `powershell` has real, unpredictable latency (Section 3.4: the UI thread
    must never block on it), even though it needs no progress reporting.
  - **It deliberately never touches `verdict.rs` or the Green/Amber/Red/
    Neutral banner.** Section 3.2 ("integrity is not authenticity, never
    blur the two") already fences the verdict to checksum+signature
    evidence; re-reading Section 3.3's exact verdict wording confirmed
    native code signing is never mentioned there. A third trust mechanism
    folded into that same fixed vocabulary would blur exactly what Section
    3.2 forbids blurring, so the native-signature card is visually and
    architecturally separate, with its own heading, and cannot change the
    verdict banner's color or text.
  - Its headline text is always a translated i18n string (`Verified` /
    `Not signed` / `Could not verify` / `Not available`), never the raw
    `reason` string `Invalid`/`Unavailable` carry — those are hand-written
    English sentences baked into the library, which would bypass the i18n
    layer if shown directly in French mode (the exact class of bug already
    caught once this session in `verify::CardResult::note`). The raw reason
    is shown only inside the same "Details" expander every other evidence
    card already uses for undivided raw output (mirroring how
    `CardOutcome::Error(String)` is already handled in `show_card`), which
    keeps the first layer honest and translated without a wider refactor of
    `CodesignResult` itself.
  - Whether to show the card at all for the "Unavailable" case (which, on
    Linux, is nearly every file, since only `.rpm` gets a real check) was
    an open judgment call: shown, always, in a small subdued group rather
    than hidden — Section 5.4 itself calls Unavailable "the answer," not a
    non-answer, and Section 3.4 ("nothing silent") favors saying the honest,
    boring thing over saying nothing.
- **`spctl` for `.app` bundles was never implemented, only deferred** — a
  real Section 5.4 gap (macOS is specified as codesign *and* spctl), and
  inconsistent with how this session already treated the equally
  un-runnable-here Windows Authenticode adapter (fixture-tested parser,
  not just a TODO note). Researched properly rather than guessed (Section
  2.3): exact command `spctl --assess --type execute --verbose=4 <path>`;
  exit codes 0 accepted / 3 denied / 2 bad arguments / 4 deprecated
  operation (from spctl's own man page, via a mirror — corrected an initial
  assumption that 1 meant denial); exact accept/reject text confirmed
  against quoted real-world transcripts, since Apple's own docs have no
  worked spctl examples (Eclectic Light Company, Apple Developer Forums,
  and GitHub issue threads — all cited in code comments). One important,
  clearly-flagged gap in the research itself: a *tampered* app's exact
  `spctl` wording (with Gatekeeper enabled, the normal case) was not found
  quoted anywhere — only a Gatekeeper-*disabled* transcript was available.
  This is why `codesign` stays the authoritative tamper detector and `spctl`
  is only ever consulted after `codesign` already reports `Verified`:
  `combine_macos_results` returns `NotSigned`/`Invalid` from `codesign`
  immediately, without running `spctl` at all, and only asks `spctl`'s
  opinion when `codesign` passed and the path is a `.app` bundle. A
  `spctl`-rejected `.app` (e.g., signed but not notarized) downgrades the
  result to `Invalid` with an honest, specific reason mentioning Gatekeeper
  and notarization — not reused verdict wording, since this is a different
  mechanism saying a different thing. A pleasant side effect: `spctl`'s
  `origin=` line is the only place this module can get a real signer name
  from on macOS at all (`source=` is policy-only, confirmed by research —
  plain `codesign --verify` never runs with `-dv` and so never printed an
  `Authority=` line), so `.app` bundles now show a signer name that plain
  Mach-O binaries still don't; adding a second `codesign -dv` call just to
  get a name for non-`.app` binaries was judged not worth a third
  subprocess invocation for this session.

## Post-push — first real CI signal, and a genuine Windows-only bug

Ideotion asked, after the rest of this document was already written, to
push this repository to GitHub. Doing so gave the first real CI signal this
project has ever had — and it was good news with one real, fixed bug:

- **Ubuntu and macOS: full success, first try.** Every unit test, both
  integration tests against the real Ubuntu fixtures, `fmt`, and `clippy` all
  passed on both `ubuntu-latest` and `macos-latest` without any changes.
  This is the first actual confirmation (not just "compiles in theory") that
  the GUI, the codesign module (including the brand-new `spctl` path), and
  everything else genuinely builds and runs correctly on macOS.
- **Windows: one real, Windows-specific bug**, not a compile failure — all
  131 library tests passed there too. The failure was
  `real_detached_signature_verifies_against_the_real_signing_key`
  (`tests/real_world_fixtures.rs`): Ubuntu's real signature over its real
  `SHA256SUMS` reported `Invalid` instead of `Valid`, on Windows only.
  Root cause: no `.gitattributes` existed anywhere in this repository, and
  `tests/fixtures/ubuntu-24.04.2/SHA256SUMS` is plain LF-terminated text —
  exactly the case GitHub's `windows-latest` runners' default
  `core.autocrlf=true` checkout behavior rewrites, inserting a `\r` before
  every `\n`. That's not cosmetic: a PGP signature is computed over exact
  bytes, so a file that's been silently CRLF-converted since it was signed
  no longer matches what was signed — the signature-invalid result was
  *correct* given the (corrupted) bytes actually on disk, which is exactly
  why it was invisible to every check this session ran on Linux, where no
  such conversion happens. This is a repository-hygiene gap, not a bug in
  `pgpsig.rs`/`hashing.rs`/`verify.rs` themselves — Rust's own file I/O never
  does OS-level newline translation on any platform, so the actual
  verification code was never in question.
  Fixed with a `.gitattributes` at the repo root: `* text=auto eol=lf` for
  general hygiene (normalizes any future text file to LF everywhere,
  closing off this entire bug class going forward), plus
  `tests/fixtures/** -text` specifically, so the real-world fixtures are
  never touched by line-ending conversion on any platform, on any git
  operation, since their whole value is being byte-identical to what was
  actually published and signed.
- **`ci.yml`'s push trigger only listened for `main`.** This repository's
  branches are `master` (from `cargo init`/the default `git init` on this
  machine) and the worktree branch this session actually worked on — neither
  is `main`, so the CI workflow would have silently never run on a push,
  even though `SESSION_REPORT.md` explicitly tells the human to push and
  then "watch the CI workflow's first run." Fixed by broadening the trigger
  to `branches: [main, master]`, which covers this repository as it exists
  today regardless of which name the human's eventual GitHub push ends up
  using, without requiring them to rename anything first.
- **`parse_spctl_output`'s first version matched a bare substring, which a
  crafted (or just unluckily-named) file path could fool.** spctl's real
  verdict line is `<path>: accepted` / `<path>: rejected` — the path text
  sits before the colon in the very same string being matched. The initial
  implementation checked `combined.contains("accepted")` /
  `.contains("rejected")` with no anchor, so a rejected `.app` sitting in a
  directory literally named e.g. `accepted-builds` would have had that
  substring mistaken for the verdict and reported `Verified` — a false
  positive for something the OS actually rejected. All of that function's
  own fixtures used clean, word-free paths, so this passed every test until
  specifically checked for. Fixed by anchoring on the colon-prefixed verdict
  token (`": accepted"` / `": rejected"`, matching the exact format quoted
  in every real transcript this module's research turned up) and checking
  `": rejected"` before `": accepted"`, so any future output this parser
  doesn't cleanly recognize fails closed rather than open (Section 2.1's
  "pick the cautious option" applied to parsing, not just to product
  decisions). A regression fixture
  (`spctl_verdict_is_not_confused_by_the_word_accepted_appearing_in_the_path`)
  locks this in.
