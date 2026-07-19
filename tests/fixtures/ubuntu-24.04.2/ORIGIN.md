# Origin of these fixtures

Fetched 2026-07-19 for Section 7.3's "real-world fixtures" test requirement:
genuinely published verification material, used for end-to-end parser and
signature tests against reality, not just EasyKeyzy's own generated
fixtures.

- `SHA256SUMS` — <https://releases.ubuntu.com/24.04.2/SHA256SUMS>
- `SHA256SUMS.gpg` — <https://releases.ubuntu.com/24.04.2/SHA256SUMS.gpg>
  (detached OpenPGP signature over `SHA256SUMS`)
- `ubuntu-cdimage-signing-key.asc` — the public key with fingerprint
  `8439 38DF 228D 22F7 B374 2BC0 D94A A3F0 EFE2 1092` ("Ubuntu CD Image
  Automatic Signing Key (2012) <cdimage@ubuntu.com>"), which
  `SHA256SUMS.gpg`'s issuer-fingerprint subpacket names as its signer.
  Fetched from `keyserver.ubuntu.com` and re-exported with
  `gpg --export-options export-minimal` to strip third-party certifications
  unrelated to verifying this signature (the keyserver copy was 65 KB with
  102 signatures; the minimal export below is under 2 KB and verifies
  identically).

Verified locally with system `gpg` before committing:

```
$ gpg --import ubuntu-cdimage-signing-key.asc
$ gpg --verify SHA256SUMS.gpg SHA256SUMS
gpg: Good signature from "Ubuntu CD Image Automatic Signing Key (2012) <cdimage@ubuntu.com>" [unknown]
Primary key fingerprint: 8439 38DF 228D 22F7 B374  2BC0 D94A A3F0 EFE2 1092
```

All three files are small, plain text (SHA256SUMS is a checksum list,
SHA256SUMS.gpg is a ~800-byte binary detached signature, and the key is
ASCII-armored) — no ISO images or other large binaries are fetched or
committed. Nothing here is fetched at test time: these are committed
fixtures, read from disk, so the test suite runs fully offline.
