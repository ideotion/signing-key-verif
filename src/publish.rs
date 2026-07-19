//! Publish tab (Section 5.7): the reverse direction of Verify, for
//! developers releasing software. Hashes a set of files, writes a
//! GNU-format sums list, and optionally produces a detached signature over
//! it.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crate::hashing::{Algorithm, HashError, Progress, hash_file};
use crate::pgpsig::{self, PgpError};

#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error(transparent)]
    Hash(#[from] HashError),
    #[error("could not write \"{path}\": {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Pgp(#[from] PgpError),
}

/// The default sums-file name for an algorithm (Section 5.7 item 3):
/// `SHA256SUMS`, adjusted per algorithm.
pub fn default_sums_filename(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Md5 => "MD5SUMS",
        Algorithm::Sha1 => "SHA1SUMS",
        Algorithm::Sha256 => "SHA256SUMS",
        Algorithm::Sha512 => "SHA512SUMS",
        Algorithm::Blake2b512 => "B2SUMS",
    }
}

/// Builds the text of a GNU-format sums file: LF endings, the binary
/// asterisk marker, one `hex *filename` line per entry.
pub fn build_sums_file_content(entries: &[(String, String)]) -> String {
    let mut out = String::new();
    for (filename, hex) in entries {
        out.push_str(hex);
        out.push_str(" *");
        out.push_str(filename);
        out.push('\n');
    }
    out
}

/// Picks a collision-safe path: `dir/name`, or `dir/name (2)`, `dir/name (3)`,
/// ... appended before any file extension, if `name` already exists in `dir`
/// (Section 5.7: "never overwrite silently").
pub fn collision_safe_path(dir: &Path, name: &str) -> PathBuf {
    let candidate = dir.join(name);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
    let ext = path.extension().and_then(|s| s.to_str());
    let mut n = 2;
    loop {
        let alt_name = match ext {
            Some(ext) => format!("{stem} ({n}).{ext}"),
            None => format!("{stem} ({n})"),
        };
        let candidate = dir.join(&alt_name);
        if !candidate.exists() {
            return candidate;
        }
        n += 1;
    }
}

/// What publishing produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishResult {
    pub sums_path: PathBuf,
    pub signature_path: Option<PathBuf>,
}

/// Hashes every file in `files` with `algorithm`, writes a collision-safe
/// GNU-format sums file into `dest_dir`, and returns where it went
/// (Section 5.7 items 2-3). Does not sign; see [`sign_sums_file`] for that
/// optional step.
pub fn write_sums_file(
    files: &[PathBuf],
    algorithm: Algorithm,
    dest_dir: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(Progress),
) -> Result<PathBuf, PublishError> {
    let mut entries = Vec::with_capacity(files.len());
    for file in files {
        let hex = hash_file(file, algorithm, cancel, &mut on_progress)?;
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        entries.push((name, hex));
    }

    let content = build_sums_file_content(&entries);
    let path = collision_safe_path(dest_dir, default_sums_filename(algorithm));
    std::fs::write(&path, content).map_err(|source| PublishError::Io {
        path: path.clone(),
        source,
    })?;
    Ok(path)
}

/// Signs an already-written sums file, writing an armored detached signature
/// named after it with `.asc` appended, beside it, collision-safe
/// (Section 5.7 item 4). A wrong passphrase or a key that cannot sign
/// surfaces as [`PublishError::Pgp`], with the plain explanation from
/// [`pgpsig::sign_detached`].
pub fn sign_sums_file(
    sums_path: &Path,
    secret_key: &pgp::composed::SignedSecretKey,
    passphrase: &str,
) -> Result<PathBuf, PublishError> {
    let content = std::fs::read(sums_path).map_err(|source| PublishError::Io {
        path: sums_path.to_path_buf(),
        source,
    })?;
    let armored = pgpsig::sign_detached(secret_key, passphrase, &content)?;

    let sums_name = sums_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("SUMS");
    let sig_name = format!("{sums_name}.asc");
    let dest_dir = sums_path.parent().unwrap_or_else(|| Path::new("."));
    let sig_path = collision_safe_path(dest_dir, &sig_name);
    std::fs::write(&sig_path, armored).map_err(|source| PublishError::Io {
        path: sig_path.clone(),
        source,
    })?;
    Ok(sig_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;

    #[test]
    fn default_filenames_match_section_5_7() {
        assert_eq!(default_sums_filename(Algorithm::Sha256), "SHA256SUMS");
        assert_eq!(default_sums_filename(Algorithm::Sha512), "SHA512SUMS");
        assert_eq!(default_sums_filename(Algorithm::Sha1), "SHA1SUMS");
        assert_eq!(default_sums_filename(Algorithm::Md5), "MD5SUMS");
        assert_eq!(default_sums_filename(Algorithm::Blake2b512), "B2SUMS");
    }

    #[test]
    fn build_sums_file_content_uses_lf_and_asterisk() {
        let content = build_sums_file_content(&[
            ("a.txt".to_string(), "deadbeef".to_string()),
            ("b.txt".to_string(), "cafef00d".to_string()),
        ]);
        assert_eq!(content, "deadbeef *a.txt\ncafef00d *b.txt\n");
        assert!(!content.contains('\r'));
    }

    #[test]
    fn collision_safe_path_returns_plain_name_when_free() {
        let dir = TempDir::new().unwrap();
        let path = collision_safe_path(dir.path(), "SHA256SUMS");
        assert_eq!(path, dir.path().join("SHA256SUMS"));
    }

    #[test]
    fn collision_safe_path_numbers_alternatives() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("SHA256SUMS"), "existing").unwrap();
        let path = collision_safe_path(dir.path(), "SHA256SUMS");
        assert_eq!(path, dir.path().join("SHA256SUMS (2)"));

        std::fs::write(&path, "also existing").unwrap();
        let path = collision_safe_path(dir.path(), "SHA256SUMS");
        assert_eq!(path, dir.path().join("SHA256SUMS (3)"));
    }

    #[test]
    fn collision_safe_path_preserves_extension() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("SHA256SUMS.asc"), "existing").unwrap();
        let path = collision_safe_path(dir.path(), "SHA256SUMS.asc");
        assert_eq!(path, dir.path().join("SHA256SUMS (2).asc"));
    }

    #[test]
    fn write_sums_file_hashes_every_input_file() {
        let dir = TempDir::new().unwrap();
        let file_a = dir.path().join("a.bin");
        let file_b = dir.path().join("b.bin");
        std::fs::write(&file_a, b"content a").unwrap();
        std::fs::write(&file_b, b"content b").unwrap();
        let cancel = AtomicBool::new(false);

        let sums_path = write_sums_file(
            &[file_a, file_b],
            Algorithm::Sha256,
            dir.path(),
            &cancel,
            |_| {},
        )
        .unwrap();

        assert_eq!(sums_path, dir.path().join("SHA256SUMS"));
        let content = std::fs::read_to_string(&sums_path).unwrap();
        let parsed = crate::sums::parse_sums(&content).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert!(parsed.find("a.bin").is_some());
        assert!(parsed.find("b.bin").is_some());
    }

    #[test]
    fn publish_then_reparse_then_verify_round_trip() {
        // Section 7.7: publish, re-parse, verify round trip.
        let dir = TempDir::new().unwrap();
        let file_a = dir.path().join("release.bin");
        std::fs::write(&file_a, b"the actual release bytes").unwrap();
        let cancel = AtomicBool::new(false);

        let sums_path = write_sums_file(
            std::slice::from_ref(&file_a),
            Algorithm::Sha256,
            dir.path(),
            &cancel,
            |_| {},
        )
        .unwrap();
        let content = std::fs::read_to_string(&sums_path).unwrap();
        let parsed = crate::sums::parse_sums(&content).unwrap();
        let (entry, _kind) = parsed.find("release.bin").unwrap();

        let recomputed = hash_file(&file_a, Algorithm::Sha256, &cancel, |_| {}).unwrap();
        assert_eq!(entry.hex, recomputed);
    }

    #[test]
    fn sign_sums_file_produces_a_verifiable_signature() {
        use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey};

        let dir = TempDir::new().unwrap();
        let file_a = dir.path().join("release.bin");
        std::fs::write(&file_a, b"the actual release bytes").unwrap();
        let cancel = AtomicBool::new(false);
        let sums_path =
            write_sums_file(&[file_a], Algorithm::Sha256, dir.path(), &cancel, |_| {}).unwrap();

        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id("Publisher <publisher@example.com>".into());
        let secret_key = params
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap();
        let public_key = SignedPublicKey::from(secret_key.clone());

        let sig_path = sign_sums_file(&sums_path, &secret_key, "").unwrap();
        assert_eq!(sig_path, dir.path().join("SHA256SUMS.asc"));

        let sig_bytes = std::fs::read(&sig_path).unwrap();
        let sums_content = std::fs::read(&sums_path).unwrap();
        let outcome =
            pgpsig::verify_detached(&sig_bytes, &sums_content, Some(&public_key)).unwrap();
        assert!(matches!(outcome, pgpsig::SignatureOutcome::Valid(_)));
    }

    #[test]
    fn sign_sums_file_with_wrong_passphrase_fails_plainly() {
        use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder};

        let dir = TempDir::new().unwrap();
        let file_a = dir.path().join("release.bin");
        std::fs::write(&file_a, b"the actual release bytes").unwrap();
        let cancel = AtomicBool::new(false);
        let sums_path =
            write_sums_file(&[file_a], Algorithm::Sha256, dir.path(), &cancel, |_| {}).unwrap();

        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .passphrase(Some("right passphrase".into()))
            .primary_user_id("Publisher <publisher@example.com>".into());
        let secret_key = params
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap();

        let result = sign_sums_file(&sums_path, &secret_key, "wrong passphrase");
        assert!(matches!(result, Err(PublishError::Pgp(PgpError::Sign(_)))));
    }
}
