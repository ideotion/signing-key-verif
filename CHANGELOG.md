# Changelog

All notable changes to EasyKeyzy are documented in this file.

## [0.1.0] — first release

The first release of EasyKeyzy: a small, offline, cross-platform desktop app
that checks whether a downloaded file is intact and, where possible,
authentic — and says so in one plain sentence.

### Added

- **Verify tab**: drop a file and EasyKeyzy discovers checksum files,
  checksum lists, detached signatures, and public keys sitting beside it,
  pre-ticks everything it finds, and checks it all with one click. Supports
  pasting a checksum manually and picking a signature or public key file by
  hand.
- **Checksum support**: MD5, SHA-1, SHA-256, SHA-512, and BLAKE2b-512, with
  automatic algorithm detection by digest length (including disambiguating
  the 128-hex-character case between SHA-512 and BLAKE2b-512).
- **Checksum-list parsing**: both GNU coreutils style (`SHA256SUMS`-type
  files, including the binary-mode asterisk marker and backslash-escaped
  filenames) and BSD-tagged style (`SHA256 (file) = hex`), tolerant of CRLF
  line endings, comments, and mixed-case hex.
- **OpenPGP signature verification**: detached signatures over a file or a
  checksum list, and cleartext-signed checksum lists, with fingerprint,
  key ID, user ID, and signature timestamp displayed. A signature with no
  matching public key is its own clear state, not an error.
- **Native code-signing checks**: macOS (`codesign`), Windows
  (`Get-AuthenticodeSignature`), and RPM package signatures on Linux
  (`rpm -K`), each degrading to a kindly worded explanation when the
  relevant tool or platform isn't available.
- **Batch tab**: hash every file in a folder (optionally recursive), or
  verify every entry in a checksum list against files on disk, with
  failures sorted to the top.
- **Compare tab**: check whether two files are byte-for-byte identical.
- **Publish tab**: generate a GNU-format checksum list for a set of files
  or a folder, with collision-safe naming, and optionally sign it with a
  PGP private key.
- **Settings tab**: language (English/Français, auto-detected on first run),
  theme (system/light/dark), and control over remembering recently used key
  file paths (paths only, never key material).
- **Bilingual throughout**: every user-facing string is available in both
  English and French, enforced at compile time so the two can never drift
  out of sync.
- **Fully offline**: EasyKeyzy never makes a network connection of any kind.
  Its only file-system write is its own settings file, stored next to the
  executable when possible.

[0.1.0]: https://github.com/ideotion/Easy-Keyzy/releases/tag/v0.1.0
