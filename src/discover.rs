//! Sibling evidence discovery (Section 5.1): when a file is dropped, look in
//! its own directory — never recursively, never anywhere else — for anything
//! that could help verify it.

use std::path::{Path, PathBuf};

use crate::hashing::Algorithm;

/// What kind of evidence a discovered file represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceKind {
    /// `<name>.sha256` etc.: a checksum file naming only the target.
    PerFileChecksum { algorithm: Algorithm },
    /// `SHA256SUMS`, `checksums.txt`, etc.: a list naming many files.
    SumsList,
    /// A `.asc`/`.sig`/`.gpg` file sitting beside a [`EvidenceKind::SumsList`].
    SumsListSignature { sums_list: PathBuf },
    /// `<name>.asc` or `<name>.sig`: a detached signature over the target
    /// file's own bytes.
    DetachedSignatureOverFile,
    /// A `.asc`/`.pub`/`.gpg` file that cheaply parse-probed as a public key.
    PublicKeyCandidate,
}

/// One piece of evidence found beside the target file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub path: PathBuf,
    pub kind: EvidenceKind,
}

const PER_FILE_CHECKSUM_EXTS: &[(&str, Algorithm)] = &[
    ("sha256", Algorithm::Sha256),
    ("sha512", Algorithm::Sha512),
    ("sha1", Algorithm::Sha1),
    ("md5", Algorithm::Md5),
    ("b2", Algorithm::Blake2b512),
    ("b2sum", Algorithm::Blake2b512),
];

const SUMS_LIST_NAMES: &[&str] = &[
    "SHA256SUMS",
    "SHA512SUMS",
    "SHA1SUMS",
    "MD5SUMS",
    "CHECKSUMS",
    "checksums.txt",
];

const SUMS_LIST_SIGNATURE_EXTS: &[&str] = &["asc", "sig", "gpg"];

/// Scans `target`'s own directory (non-recursively) for evidence relevant to
/// verifying it. Requires filesystem access, so it returns [`std::io::Error`]
/// if the directory cannot be listed.
pub fn discover_siblings(target: &Path) -> std::io::Result<Vec<Evidence>> {
    let dir = target.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = match dir {
        Some(d) => d,
        None => Path::new("."),
    };
    let target_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    let mut siblings: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == target_name {
            continue;
        }
        siblings.push((name, entry.path()));
    }

    let find = |candidate: &str| -> Option<PathBuf> {
        siblings
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(candidate))
            .map(|(_, path)| path.clone())
    };

    let mut evidence = Vec::new();

    for (ext, algorithm) in PER_FILE_CHECKSUM_EXTS {
        if let Some(path) = find(&format!("{target_name}.{ext}")) {
            evidence.push(Evidence {
                path,
                kind: EvidenceKind::PerFileChecksum {
                    algorithm: *algorithm,
                },
            });
        }
    }

    let mut sums_list_paths = Vec::new();
    for name in SUMS_LIST_NAMES {
        if let Some(path) = find(name) {
            sums_list_paths.push(path.clone());
            evidence.push(Evidence {
                path,
                kind: EvidenceKind::SumsList,
            });
        }
    }

    for sums_path in &sums_list_paths {
        let sums_name = sums_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        for ext in SUMS_LIST_SIGNATURE_EXTS {
            if let Some(path) = find(&format!("{sums_name}.{ext}")) {
                evidence.push(Evidence {
                    path,
                    kind: EvidenceKind::SumsListSignature {
                        sums_list: sums_path.clone(),
                    },
                });
            }
        }
    }

    for ext in ["asc", "sig"] {
        if let Some(path) = find(&format!("{target_name}.{ext}")) {
            evidence.push(Evidence {
                path,
                kind: EvidenceKind::DetachedSignatureOverFile,
            });
        }
    }

    let already_classified: std::collections::HashSet<PathBuf> =
        evidence.iter().map(|e| e.path.clone()).collect();
    for (name, path) in &siblings {
        let lower = name.to_ascii_lowercase();
        let is_key_shaped =
            lower.ends_with(".asc") || lower.ends_with(".pub") || lower.ends_with(".gpg");
        if !is_key_shaped || already_classified.contains(path) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(path)
            && crate::pgpsig::load_public_key(&bytes).is_ok()
        {
            evidence.push(Evidence {
                path: path.clone(),
                kind: EvidenceKind::PublicKeyCandidate,
            });
        }
    }

    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn setup() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("app.exe");
        fs::write(&target, b"pretend binary").unwrap();
        (dir, target)
    }

    #[test]
    fn finds_per_file_sha256_sibling() {
        let (dir, target) = setup();
        fs::write(dir.path().join("app.exe.sha256"), "deadbeef").unwrap();

        let found = discover_siblings(&target).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].kind,
            EvidenceKind::PerFileChecksum {
                algorithm: Algorithm::Sha256
            }
        );
    }

    #[test]
    fn finds_all_per_file_checksum_variants() {
        let (dir, target) = setup();
        for ext in ["sha256", "sha512", "sha1", "md5", "b2", "b2sum"] {
            fs::write(dir.path().join(format!("app.exe.{ext}")), "abc").unwrap();
        }

        let found = discover_siblings(&target).unwrap();
        assert_eq!(found.len(), 6);
    }

    #[test]
    fn finds_sums_list_case_insensitively() {
        let (dir, target) = setup();
        fs::write(dir.path().join("sha256sums"), "deadbeef  app.exe\n").unwrap();

        let found = discover_siblings(&target).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, EvidenceKind::SumsList);
    }

    #[test]
    fn finds_signature_beside_sums_list() {
        let (dir, target) = setup();
        fs::write(dir.path().join("SHA256SUMS"), "deadbeef  app.exe\n").unwrap();
        fs::write(dir.path().join("SHA256SUMS.asc"), "-----BEGIN-----").unwrap();

        let found = discover_siblings(&target).unwrap();
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|e| e.kind == EvidenceKind::SumsList));
        assert!(found.iter().any(|e| matches!(
            &e.kind,
            EvidenceKind::SumsListSignature { sums_list } if sums_list.ends_with("SHA256SUMS")
        )));
    }

    #[test]
    fn finds_detached_signature_over_target_itself() {
        let (dir, target) = setup();
        fs::write(dir.path().join("app.exe.sig"), b"sig bytes").unwrap();

        let found = discover_siblings(&target).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, EvidenceKind::DetachedSignatureOverFile);
    }

    #[test]
    fn finds_public_key_candidate_by_parse_probe() {
        use pgp::composed::{ArmorOptions, EncryptionCaps, KeyType, SecretKeyParamsBuilder};

        let (dir, target) = setup();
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
        let public_key = pgp::composed::SignedPublicKey::from(secret_key);
        let armored = public_key
            .to_armored_bytes(ArmorOptions::default())
            .unwrap();
        fs::write(dir.path().join("publisher-key.asc"), armored).unwrap();

        let found = discover_siblings(&target).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, EvidenceKind::PublicKeyCandidate);
    }

    #[test]
    fn a_sig_file_beside_a_sums_list_is_not_also_flagged_as_a_key() {
        let (dir, target) = setup();
        fs::write(dir.path().join("SHA256SUMS"), "deadbeef  app.exe\n").unwrap();
        fs::write(dir.path().join("SHA256SUMS.asc"), b"not a real key").unwrap();

        let found = discover_siblings(&target).unwrap();
        // SHA256SUMS.asc should be classified only as SumsListSignature, and
        // fail the public-key parse-probe (it isn't one), so it must not
        // also appear as a PublicKeyCandidate.
        let key_candidates = found
            .iter()
            .filter(|e| e.kind == EvidenceKind::PublicKeyCandidate)
            .count();
        assert_eq!(key_candidates, 0);
    }

    #[test]
    fn decoy_files_are_ignored() {
        let (dir, target) = setup();
        fs::write(dir.path().join("README.md"), "hello").unwrap();
        fs::write(dir.path().join("other-app.exe.sha256"), "deadbeef").unwrap();
        fs::write(dir.path().join("app.exe.txt"), "not evidence").unwrap();

        let found = discover_siblings(&target).unwrap();
        assert!(found.is_empty());
    }

    #[test]
    fn no_evidence_is_an_empty_list_not_an_error() {
        let (_dir, target) = setup();
        let found = discover_siblings(&target).unwrap();
        assert!(found.is_empty());
    }

    #[test]
    fn target_file_itself_is_never_treated_as_its_own_evidence() {
        let (dir, _target) = setup();
        // Rename target to end in .asc to make sure the exclusion is by
        // identity/name, not just extension filtering.
        let target = dir.path().join("weird.asc");
        fs::write(&target, b"pretend binary").unwrap();

        let found = discover_siblings(&target).unwrap();
        assert!(found.is_empty());
    }
}
