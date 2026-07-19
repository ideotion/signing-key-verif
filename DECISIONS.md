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
