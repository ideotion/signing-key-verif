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
