//! Evidence orchestration for the Verify tab (Section 5.1, 5.3): turns a
//! target file plus a set of selected evidence (discovered siblings, a
//! pasted checksum, manually-picked signature/key files) into one result per
//! piece of evidence and the aggregate [`verdict::Evidence`] that decides the
//! banner. This is deliberately all library code with no GUI dependency, so
//! the actual "does this evidence add up to green/amber/red" logic is
//! covered by tests here rather than only by eyeballing the running app.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use pgp::composed::SignedPublicKey;

use crate::hashing::{self, Algorithm, Progress};
use crate::pgpsig::{self, SignatureDetails, SignatureOutcome};
use crate::sums::{self, MatchKind};
use crate::verdict::Evidence as VerdictEvidence;

/// One piece of evidence the user has ticked, ready to be checked. Built
/// from [`crate::discover::Evidence`] plus anything entered manually
/// (Section 5.1 items 2-3).
#[derive(Debug, Clone)]
pub enum EvidenceItem {
    /// A checksum pasted or read from the clipboard.
    ManualChecksum { hex: String },
    /// `<name>.sha256` etc.: a small file containing one checksum for the
    /// target.
    PerFileChecksum { path: PathBuf, algorithm: Algorithm },
    /// A checksum list (`SHA256SUMS`, `checksums.txt`, ...), optionally with
    /// a detached signature sitting beside it. The list's own content is
    /// inspected at run time to detect whether it is itself a cleartext-signed
    /// document (Section 5.3 shape 3) rather than requiring a separate flag.
    SumsList {
        path: PathBuf,
        signature_path: Option<PathBuf>,
    },
    /// A detached signature over the target file's own bytes (Section 5.3
    /// shape 1).
    DetachedSignatureOverFile { path: PathBuf },
}

/// How a signature's covered content relates to the target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureCoverage {
    /// The signature covers the target file's bytes directly.
    File,
    /// The signature covers a checksum list; whether it also covers the
    /// target depends on whether that list's entry for the target matches.
    ChecksumList,
}

/// What checking one piece of evidence found.
#[derive(Debug, Clone, PartialEq)]
pub enum CardOutcome {
    ChecksumMatch {
        matched_algorithm: Algorithm,
        computed: String,
    },
    /// `attempted` lists every algorithm tried (more than one only when the
    /// digest length was the ambiguous 128 hex characters).
    ChecksumMismatch {
        attempted: Vec<(Algorithm, String)>,
        expected: String,
    },
    SignatureValid {
        details: SignatureDetails,
        coverage: SignatureCoverage,
    },
    SignatureInvalid {
        details: SignatureDetails,
        coverage: SignatureCoverage,
    },
    SignatureNoKey {
        key_id_hex: Option<String>,
        coverage: SignatureCoverage,
    },
    /// The evidence itself could not be used (unreadable file, a checksum
    /// list that didn't name the target, ...) — shown plainly, never a raw
    /// panic or silent skip.
    Error(String),
}

/// One evidence card's result, with a human label and an optional disclosure
/// note for the details layer. A key rather than a string, so the GUI (the
/// only place that owns a [`crate::i18n::Lang`]) is what turns it into
/// actual words — this library never embeds English prose meant for
/// display (Section 7.8).
#[derive(Debug, Clone, PartialEq)]
pub struct CardResult {
    pub label: String,
    pub outcome: CardOutcome,
    pub note: Option<CardNote>,
}

/// A short, deliberate disclosure about how a card's result was reached —
/// distinct from [`CardOutcome::Error`]'s raw messages, which are
/// details-expander-only debug text per Section 4's error-handling rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardNote {
    /// [`sums::MatchKind::CaseInsensitiveFallback`] fired: the list names the
    /// file with different capitalization.
    CaseInsensitiveMatch,
    /// A checksum-list signature verified, and the list's own entry for the
    /// target matched — the two-hop chain from Section 5.3 shape 2/3.
    SignatureCoversChecksumList,
}

/// Runs every selected evidence item against `target` and against `keys`
/// (already-loaded public keys — from discovered candidates and/or manually
/// picked). Hashes the target once per distinct algorithm actually needed,
/// no matter how many pieces of evidence ask for it.
pub fn run(
    target: &Path,
    items: &[EvidenceItem],
    keys: &[SignedPublicKey],
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(Progress),
) -> (Vec<CardResult>, VerdictEvidence) {
    let key = keys.first();

    // Pass 1: read and (if applicable) verify/parse every sums-list item up
    // front, so we know every algorithm we'll need before touching the
    // (possibly huge) target file.
    struct SumsListWork {
        label: String,
        signature_outcome: Option<(SignatureOutcome, SignatureCoverage)>,
        matched: Option<(sums::SumEntry, MatchKind)>,
        parse_error: Option<String>,
    }

    let target_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    let mut sums_list_work = Vec::new();
    for item in items {
        if let EvidenceItem::SumsList {
            path,
            signature_path,
        } = item
        {
            let label = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("checksum list")
                .to_string();
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => {
                    sums_list_work.push(SumsListWork {
                        label,
                        signature_outcome: None,
                        matched: None,
                        parse_error: Some(format!("could not read this file: {e}")),
                    });
                    continue;
                }
            };
            let text = String::from_utf8_lossy(&bytes).into_owned();

            let (signature_outcome, sums_text) = if text
                .trim_start()
                .starts_with("-----BEGIN PGP SIGNED MESSAGE-----")
            {
                // Shape 3: the list is itself a cleartext-signed document.
                match pgpsig::verify_cleartext(&bytes, key) {
                    Ok((outcome, recovered)) => {
                        (Some((outcome, SignatureCoverage::ChecksumList)), recovered)
                    }
                    Err(e) => {
                        sums_list_work.push(SumsListWork {
                            label,
                            signature_outcome: None,
                            matched: None,
                            parse_error: Some(format!(
                                "could not read this cleartext-signed list: {e}"
                            )),
                        });
                        continue;
                    }
                }
            } else if let Some(sig_path) = signature_path {
                // Shape 2: a separate detached signature beside the list.
                match std::fs::read(sig_path)
                    .map(|sig_bytes| pgpsig::verify_detached(&sig_bytes, &bytes, key))
                {
                    Ok(Ok(outcome)) => (Some((outcome, SignatureCoverage::ChecksumList)), text),
                    Ok(Err(e)) => {
                        sums_list_work.push(SumsListWork {
                            label,
                            signature_outcome: None,
                            matched: None,
                            parse_error: Some(format!("could not read this list's signature: {e}")),
                        });
                        continue;
                    }
                    Err(e) => {
                        sums_list_work.push(SumsListWork {
                            label,
                            signature_outcome: None,
                            matched: None,
                            parse_error: Some(format!(
                                "could not read this list's signature file: {e}"
                            )),
                        });
                        continue;
                    }
                }
            } else {
                (None, text)
            };

            match sums::parse_sums(&sums_text) {
                Ok(parsed) => match parsed.find(target_name) {
                    Some((entry, kind)) => sums_list_work.push(SumsListWork {
                        label,
                        signature_outcome,
                        matched: Some((entry.clone(), kind)),
                        parse_error: None,
                    }),
                    None => sums_list_work.push(SumsListWork {
                        label,
                        signature_outcome,
                        matched: None,
                        parse_error: Some(format!("this list does not mention \"{target_name}\"")),
                    }),
                },
                Err(e) => sums_list_work.push(SumsListWork {
                    label,
                    signature_outcome,
                    matched: None,
                    parse_error: Some(e.to_string()),
                }),
            }
        }
    }

    // Pass 2: collect every algorithm the target itself needs to be hashed
    // with, across every evidence source.
    let mut needed: Vec<Algorithm> = Vec::new();
    for item in items {
        match item {
            EvidenceItem::PerFileChecksum { algorithm, .. } => needed.push(*algorithm),
            EvidenceItem::ManualChecksum { hex } => {
                if let Some(trimmed) = hashing::plausible_hex_hash(hex) {
                    needed.extend(Algorithm::candidates_for_hex_len(trimmed.len()));
                }
            }
            _ => {}
        }
    }
    for work in &sums_list_work {
        if let Some((entry, _)) = &work.matched {
            needed.extend(entry.candidates.iter().copied());
        }
    }
    needed.sort_by_key(|a| format!("{a:?}"));
    needed.dedup();

    let target_hashes: HashMap<Algorithm, String> = if needed.is_empty() {
        HashMap::new()
    } else {
        match hashing::hash_file_multi(target, &needed, cancel, &mut on_progress) {
            Ok(hashes) => hashes,
            Err(e) => {
                // The target itself couldn't be hashed at all (canceled, or
                // unreadable) — every checksum-based card fails the same way.
                let reason = e.to_string();
                return (
                    vec![CardResult {
                        label: "target file".to_string(),
                        outcome: CardOutcome::Error(reason),
                        note: None,
                    }],
                    VerdictEvidence::default(),
                );
            }
        }
    };

    // Pass 3: evaluate every card against the precomputed hashes.
    let mut cards = Vec::new();
    let mut verdict = VerdictEvidence::default();

    let check_hex = |candidates: &[Algorithm], expected: &str| -> CardOutcome {
        let expected_trimmed = expected.trim();
        for &algorithm in candidates {
            if let Some(computed) = target_hashes.get(&algorithm)
                && computed.eq_ignore_ascii_case(expected_trimmed)
            {
                return CardOutcome::ChecksumMatch {
                    matched_algorithm: algorithm,
                    computed: computed.clone(),
                };
            }
        }
        CardOutcome::ChecksumMismatch {
            attempted: candidates
                .iter()
                .filter_map(|a| target_hashes.get(a).map(|h| (*a, h.clone())))
                .collect(),
            expected: expected_trimmed.to_string(),
        }
    };

    for item in items {
        match item {
            EvidenceItem::PerFileChecksum { path, algorithm } => {
                let label = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("checksum file")
                    .to_string();
                let outcome = match std::fs::read_to_string(path) {
                    Ok(content) => match extract_single_hex(&content) {
                        Some(hex) => check_hex(&[*algorithm], hex),
                        None => CardOutcome::Error(
                            "this file doesn't contain a recognizable checksum".to_string(),
                        ),
                    },
                    Err(e) => CardOutcome::Error(format!("could not read this file: {e}")),
                };
                record_checksum_outcome(&outcome, &mut verdict);
                cards.push(CardResult {
                    label,
                    outcome,
                    note: None,
                });
            }
            EvidenceItem::ManualChecksum { hex } => {
                let outcome = match hashing::plausible_hex_hash(hex) {
                    Some(trimmed) => {
                        check_hex(Algorithm::candidates_for_hex_len(trimmed.len()), trimmed)
                    }
                    None => CardOutcome::Error("this doesn't look like a checksum".to_string()),
                };
                record_checksum_outcome(&outcome, &mut verdict);
                cards.push(CardResult {
                    label: "Pasted checksum".to_string(),
                    outcome,
                    note: None,
                });
            }
            EvidenceItem::DetachedSignatureOverFile { path } => {
                let label = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("signature")
                    .to_string();
                let outcome = match std::fs::read(path).and_then(|sig_bytes| {
                    let target_bytes = std::fs::read(target)?;
                    Ok(pgpsig::verify_detached(&sig_bytes, &target_bytes, key))
                }) {
                    Ok(Ok(sig_outcome)) => {
                        signature_card_outcome(sig_outcome, SignatureCoverage::File, &mut verdict)
                    }
                    Ok(Err(e)) => CardOutcome::Error(e.to_string()),
                    Err(e) => CardOutcome::Error(format!("could not read this file: {e}")),
                };
                cards.push(CardResult {
                    label,
                    outcome,
                    note: None,
                });
            }
            EvidenceItem::SumsList { .. } => {} // handled below, in discovery order
        }
    }

    for work in sums_list_work {
        let SumsListWork {
            label,
            signature_outcome,
            matched,
            parse_error,
        } = work;

        if let Some(reason) = parse_error {
            cards.push(CardResult {
                label,
                outcome: CardOutcome::Error(reason),
                note: None,
            });
            continue;
        }

        let (entry, match_kind) = matched.expect("no parse error implies a match was found");
        let checksum_outcome = check_hex(&entry.candidates, &entry.hex);
        let checksum_matched = matches!(checksum_outcome, CardOutcome::ChecksumMatch { .. });
        record_checksum_outcome(&checksum_outcome, &mut verdict);

        let note = if match_kind == MatchKind::CaseInsensitiveFallback {
            Some(CardNote::CaseInsensitiveMatch)
        } else {
            None
        };
        cards.push(CardResult {
            label: label.clone(),
            outcome: checksum_outcome,
            note,
        });

        if let Some((sig_outcome, coverage)) = signature_outcome {
            let is_valid = matches!(sig_outcome, SignatureOutcome::Valid(_));
            let card_outcome = signature_card_outcome_for_list(
                sig_outcome,
                coverage,
                checksum_matched,
                &mut verdict,
            );
            cards.push(CardResult {
                // Same filename as the checksum card above: the GUI tells
                // the two apart by outcome variant (checksum vs signature)
                // and prefixes its own translated label, rather than this
                // library baking English words into the identifier.
                label: label.clone(),
                outcome: card_outcome,
                note: if is_valid && checksum_matched {
                    Some(CardNote::SignatureCoversChecksumList)
                } else {
                    None
                },
            });
        }
    }

    (cards, verdict)
}

fn record_checksum_outcome(outcome: &CardOutcome, verdict: &mut VerdictEvidence) {
    match outcome {
        CardOutcome::ChecksumMatch { .. } => {
            verdict.any_checksum_checked = true;
        }
        CardOutcome::ChecksumMismatch { .. } => {
            verdict.any_checksum_checked = true;
            verdict.any_checksum_mismatch = true;
        }
        _ => {}
    }
}

/// Signature-over-the-file-directly (shape 1): a valid signature always
/// covers the file, no checksum chain needed.
fn signature_card_outcome(
    outcome: SignatureOutcome,
    coverage: SignatureCoverage,
    verdict: &mut VerdictEvidence,
) -> CardOutcome {
    match outcome {
        SignatureOutcome::Valid(details) => {
            verdict.any_signature_valid_and_covers_file = true;
            CardOutcome::SignatureValid { details, coverage }
        }
        SignatureOutcome::Invalid(details) => {
            verdict.any_signature_invalid = true;
            CardOutcome::SignatureInvalid { details, coverage }
        }
        SignatureOutcome::NoKeySupplied { key_id_hex } => {
            verdict.any_signature_missing_key = true;
            CardOutcome::SignatureNoKey {
                key_id_hex,
                coverage,
            }
        }
    }
}

/// Signature-over-a-checksum-list (shapes 2/3): only counts as covering the
/// file when the signature is valid *and* the list's entry for the target
/// matched (Section 5.3's chain: "the signature covers the checksum list,
/// and the checksum list covers your file").
fn signature_card_outcome_for_list(
    outcome: SignatureOutcome,
    coverage: SignatureCoverage,
    checksum_matched: bool,
    verdict: &mut VerdictEvidence,
) -> CardOutcome {
    match outcome {
        SignatureOutcome::Valid(details) => {
            if checksum_matched {
                verdict.any_signature_valid_and_covers_file = true;
            }
            CardOutcome::SignatureValid { details, coverage }
        }
        SignatureOutcome::Invalid(details) => {
            verdict.any_signature_invalid = true;
            CardOutcome::SignatureInvalid { details, coverage }
        }
        SignatureOutcome::NoKeySupplied { key_id_hex } => {
            verdict.any_signature_missing_key = true;
            CardOutcome::SignatureNoKey {
                key_id_hex,
                coverage,
            }
        }
    }
}

/// Extracts the first hex-plausible token from a per-file checksum file's
/// content, e.g. `"deadbeef  app.exe\n"` or a bare `"deadbeef\n"`.
fn extract_single_hex(content: &str) -> Option<&str> {
    content
        .split_whitespace()
        .find_map(hashing::plausible_hex_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::VerdictLevel;
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder};
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;

    fn write(dir: &TempDir, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn generate_key(uid: &str) -> pgp::composed::SignedSecretKey {
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id(uid.into());
        params
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap()
    }

    #[test]
    fn per_file_checksum_match_is_amber_checksum_only() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"the file contents");
        let expected_hex =
            hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
                .unwrap();
        write(&dir, "app.exe.sha256", &expected_hex);

        let items = vec![EvidenceItem::PerFileChecksum {
            path: dir.path().join("app.exe.sha256"),
            algorithm: Algorithm::Sha256,
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[], &cancel, |_| {});

        assert_eq!(cards.len(), 1);
        assert!(matches!(
            cards[0].outcome,
            CardOutcome::ChecksumMatch { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Amber);
    }

    #[test]
    fn per_file_checksum_mismatch_is_red() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"the file contents");
        write(&dir, "app.exe.sha256", "0".repeat(64));

        let items = vec![EvidenceItem::PerFileChecksum {
            path: dir.path().join("app.exe.sha256"),
            algorithm: Algorithm::Sha256,
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[], &cancel, |_| {});

        assert!(matches!(
            cards[0].outcome,
            CardOutcome::ChecksumMismatch { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Red);
    }

    #[test]
    fn manual_checksum_resolves_128_char_ambiguity() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"some bytes to hash");
        let sha512 =
            hashing::hash_file(&target, Algorithm::Sha512, &AtomicBool::new(false), |_| {})
                .unwrap();

        let items = vec![EvidenceItem::ManualChecksum {
            hex: sha512.clone(),
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[], &cancel, |_| {});

        match &cards[0].outcome {
            CardOutcome::ChecksumMatch {
                matched_algorithm,
                computed,
            } => {
                assert_eq!(*matched_algorithm, Algorithm::Sha512);
                assert_eq!(computed, &sha512);
            }
            other => panic!("expected ChecksumMatch, got {other:?}"),
        }
        assert_eq!(verdict.level(), VerdictLevel::Amber);
    }

    #[test]
    fn sums_list_without_signature_is_amber_on_match() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"release bytes");
        let hex = hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
            .unwrap();
        let sums_path = write(&dir, "SHA256SUMS", format!("{hex} *app.exe\n"));

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: None,
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[], &cancel, |_| {});

        assert_eq!(cards.len(), 1);
        assert!(matches!(
            cards[0].outcome,
            CardOutcome::ChecksumMatch { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Amber);
    }

    #[test]
    fn sums_list_case_insensitive_match_is_disclosed() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "App.EXE", b"release bytes");
        let hex = hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
            .unwrap();
        let sums_path = write(&dir, "SHA256SUMS", format!("{hex} *app.exe\n"));

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: None,
        }];
        let cancel = AtomicBool::new(false);
        let (cards, _verdict) = run(&target, &items, &[], &cancel, |_| {});

        assert!(cards[0].note.is_some());
    }

    #[test]
    fn sums_list_with_valid_signature_and_matching_checksum_is_green() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"release bytes");
        let hex = hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
            .unwrap();
        let sums_content = format!("{hex} *app.exe\n");
        let sums_path = write(&dir, "SHA256SUMS", &sums_content);

        let secret_key = generate_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let sig_bytes = pgpsig::sign_detached(&secret_key, "", sums_content.as_bytes()).unwrap();
        let sig_path = write(&dir, "SHA256SUMS.asc", &sig_bytes);

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: Some(sig_path),
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[public_key], &cancel, |_| {});

        assert_eq!(cards.len(), 2, "checksum card + signature card");
        assert!(matches!(
            cards[0].outcome,
            CardOutcome::ChecksumMatch { .. }
        ));
        assert!(matches!(
            cards[1].outcome,
            CardOutcome::SignatureValid { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Green);
    }

    #[test]
    fn sums_list_with_valid_signature_but_tampered_target_is_red() {
        // The signature over the list is genuine, but the actual file on
        // disk doesn't match what the (authentic) list says it should.
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"the REAL release bytes");
        let wrong_hex = "0".repeat(64);
        let sums_content = format!("{wrong_hex} *app.exe\n");
        let sums_path = write(&dir, "SHA256SUMS", &sums_content);

        let secret_key = generate_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let sig_bytes = pgpsig::sign_detached(&secret_key, "", sums_content.as_bytes()).unwrap();
        let sig_path = write(&dir, "SHA256SUMS.asc", &sig_bytes);

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: Some(sig_path),
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[public_key], &cancel, |_| {});

        assert!(matches!(
            cards[0].outcome,
            CardOutcome::ChecksumMismatch { .. }
        ));
        assert!(matches!(
            cards[1].outcome,
            CardOutcome::SignatureValid { .. }
        ));
        assert_eq!(
            verdict.level(),
            VerdictLevel::Red,
            "a valid signature must never paper over a checksum mismatch"
        );
    }

    #[test]
    fn sums_list_with_invalid_signature_is_red() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"release bytes");
        let hex = hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
            .unwrap();
        let sums_content = format!("{hex} *app.exe\n");
        let sums_path = write(&dir, "SHA256SUMS", &sums_content);

        let secret_key = generate_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        // Sign different content than what's on disk, so the signature
        // itself won't verify against the (real) sums file bytes.
        let sig_bytes = pgpsig::sign_detached(&secret_key, "", b"unrelated content").unwrap();
        let sig_path = write(&dir, "SHA256SUMS.asc", &sig_bytes);

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: Some(sig_path),
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[public_key], &cancel, |_| {});

        assert!(matches!(
            cards[1].outcome,
            CardOutcome::SignatureInvalid { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Red);
    }

    #[test]
    fn sums_list_with_signature_but_no_key_is_amber_via_checksum() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"release bytes");
        let hex = hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
            .unwrap();
        let sums_content = format!("{hex} *app.exe\n");
        let sums_path = write(&dir, "SHA256SUMS", &sums_content);

        let secret_key = generate_key("Publisher <publisher@example.com>");
        let sig_bytes = pgpsig::sign_detached(&secret_key, "", sums_content.as_bytes()).unwrap();
        let sig_path = write(&dir, "SHA256SUMS.asc", &sig_bytes);

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: Some(sig_path),
        }];
        let cancel = AtomicBool::new(false);
        // No keys supplied at all.
        let (cards, verdict) = run(&target, &items, &[], &cancel, |_| {});

        assert!(matches!(
            cards[0].outcome,
            CardOutcome::ChecksumMatch { .. }
        ));
        assert!(matches!(
            cards[1].outcome,
            CardOutcome::SignatureNoKey { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Amber);
    }

    #[test]
    fn cleartext_signed_sums_list_valid_is_green() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"release bytes");
        let hex = hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
            .unwrap();
        let sums_content = format!("{hex} *app.exe\n");

        let secret_key = generate_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let msg = pgp::composed::CleartextSignedMessage::sign(
            rand::thread_rng(),
            &sums_content,
            &secret_key.primary_key,
            &pgp::types::Password::empty(),
        )
        .unwrap();
        let armored = msg
            .to_armored_bytes(pgp::composed::ArmorOptions::default())
            .unwrap();
        let sums_path = write(&dir, "checksums.txt", &armored);

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: None,
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[public_key], &cancel, |_| {});

        assert_eq!(cards.len(), 2);
        assert!(matches!(
            cards[0].outcome,
            CardOutcome::ChecksumMatch { .. }
        ));
        assert!(matches!(
            cards[1].outcome,
            CardOutcome::SignatureValid { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Green);
    }

    #[test]
    fn detached_signature_over_file_directly_is_green_with_no_checksum_involved() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"release bytes");
        let secret_key = generate_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let sig_bytes = pgpsig::sign_detached(&secret_key, "", b"release bytes").unwrap();
        let sig_path = write(&dir, "app.exe.sig", &sig_bytes);

        let items = vec![EvidenceItem::DetachedSignatureOverFile { path: sig_path }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[public_key], &cancel, |_| {});

        assert_eq!(cards.len(), 1);
        assert!(matches!(
            cards[0].outcome,
            CardOutcome::SignatureValid { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Green);
    }

    #[test]
    fn detached_signature_over_wrong_file_is_red() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"tampered on disk");
        let secret_key = generate_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let sig_bytes = pgpsig::sign_detached(&secret_key, "", b"the original bytes").unwrap();
        let sig_path = write(&dir, "app.exe.sig", &sig_bytes);

        let items = vec![EvidenceItem::DetachedSignatureOverFile { path: sig_path }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[public_key], &cancel, |_| {});

        assert!(matches!(
            cards[0].outcome,
            CardOutcome::SignatureInvalid { .. }
        ));
        assert_eq!(verdict.level(), VerdictLevel::Red);
    }

    #[test]
    fn no_evidence_at_all_is_neutral() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"whatever");
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &[], &[], &cancel, |_| {});

        assert!(cards.is_empty());
        assert_eq!(verdict.level(), VerdictLevel::Neutral);
    }

    #[test]
    fn sums_list_not_mentioning_target_is_a_clean_error_card() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"whatever");
        let sums_path = write(
            &dir,
            "SHA256SUMS",
            format!("{}  other-file.bin\n", "a".repeat(64)),
        );

        let items = vec![EvidenceItem::SumsList {
            path: sums_path,
            signature_path: None,
        }];
        let cancel = AtomicBool::new(false);
        let (cards, verdict) = run(&target, &items, &[], &cancel, |_| {});

        assert!(matches!(cards[0].outcome, CardOutcome::Error(_)));
        assert_eq!(verdict.level(), VerdictLevel::Neutral);
    }

    #[test]
    fn combining_a_matching_manual_checksum_with_an_unrelated_missing_key_signature_is_amber() {
        let dir = TempDir::new().unwrap();
        let target = write(&dir, "app.exe", b"release bytes");
        let hex = hashing::hash_file(&target, Algorithm::Sha256, &AtomicBool::new(false), |_| {})
            .unwrap();
        let secret_key = generate_key("Publisher <publisher@example.com>");
        let sig_bytes = pgpsig::sign_detached(&secret_key, "", b"release bytes").unwrap();
        let sig_path = write(&dir, "app.exe.sig", &sig_bytes);

        let items = vec![
            EvidenceItem::ManualChecksum { hex },
            EvidenceItem::DetachedSignatureOverFile { path: sig_path },
        ];
        let cancel = AtomicBool::new(false);
        // No key supplied, so the signature card can't be checked.
        let (_cards, verdict) = run(&target, &items, &[], &cancel, |_| {});

        assert_eq!(verdict.level(), VerdictLevel::Amber);
    }
}
