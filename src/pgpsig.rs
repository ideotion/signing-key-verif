//! OpenPGP operations: signature verification (Section 5.3) for the Verify
//! tab — detached signatures over arbitrary content (a target file directly,
//! or a checksum list) and cleartext-signed checksum lists — plus detached
//! signing (Section 5.7) for the Publish tab. No key generation, no
//! keyservers: EasyKeyzy only ever reads keys the user already has.

use chrono::{DateTime, Utc};
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey,
    SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::{KeyDetails, Password};

#[derive(Debug, thiserror::Error)]
pub enum PgpError {
    #[error("could not read the public key: {0}")]
    KeyParse(String),
    #[error("could not read the private key: {0}")]
    SecretKeyParse(String),
    #[error("could not read the signature: {0}")]
    SignatureParse(String),
    #[error("could not read the cleartext-signed message: {0}")]
    CleartextParse(String),
    #[error("could not sign with this key: {0}")]
    Sign(String),
}

/// Everything about a loaded public key worth showing a user (Section 5.1):
/// its fingerprint, formatted the way OpenPGP tooling conventionally prints
/// it, and any user IDs (name/email) it certifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// Uppercase hex, in groups of four, e.g. "ABCD 1234 ...".
    pub fingerprint_grouped: String,
    pub key_id_hex: String,
    pub user_ids: Vec<String>,
}

/// Reads a public key, armored or binary (Section 5.3 requires both).
pub fn load_public_key(bytes: &[u8]) -> Result<SignedPublicKey, PgpError> {
    let (key, _headers) = SignedPublicKey::from_reader_single(bytes)
        .map_err(|e| PgpError::KeyParse(e.to_string()))?;
    Ok(key)
}

pub fn public_key_info(key: &SignedPublicKey) -> PublicKeyInfo {
    PublicKeyInfo {
        fingerprint_grouped: group_hex(&hex::encode_upper(key.fingerprint().as_bytes())),
        key_id_hex: hex::encode_upper(key.legacy_key_id().as_ref()),
        user_ids: key
            .details
            .users
            .iter()
            .filter_map(|u| u.id.clone().try_into_string().ok())
            .collect(),
    }
}

/// Reads a private key, armored or binary, for signing (Section 5.7).
pub fn load_secret_key(bytes: &[u8]) -> Result<SignedSecretKey, PgpError> {
    let (key, _headers) = SignedSecretKey::from_reader_single(bytes)
        .map_err(|e| PgpError::SecretKeyParse(e.to_string()))?;
    Ok(key)
}

/// Produces an armored detached signature over `content` (Section 5.7): the
/// Publish tab's optional signing step. A wrong passphrase or a key that
/// cannot sign both surface as [`PgpError::Sign`], so the caller can say so
/// plainly rather than showing a raw error.
pub fn sign_detached(
    secret_key: &SignedSecretKey,
    passphrase: &str,
    content: &[u8],
) -> Result<Vec<u8>, PgpError> {
    let sig = DetachedSignature::sign_binary_data(
        rand::thread_rng(),
        &secret_key.primary_key,
        &Password::from(passphrase),
        HashAlgorithm::Sha256,
        content,
    )
    .map_err(|e| PgpError::Sign(e.to_string()))?;
    sig.to_armored_bytes(ArmorOptions::default())
        .map_err(|e| PgpError::Sign(e.to_string()))
}

/// Groups an already-uppercased hex string into 4-character chunks separated
/// by spaces, the conventional way OpenPGP fingerprints are displayed.
fn group_hex(hex: &str) -> String {
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex digits are ASCII"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The outcome of checking one signature against whatever content it claims
/// to cover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureOutcome {
    /// The signature verified successfully against the supplied key.
    Valid(SignatureDetails),
    /// A key was supplied, but the signature did not verify against it —
    /// tampered content, the wrong key, or a corrupt signature all land
    /// here.
    Invalid(SignatureDetails),
    /// No public key was supplied at all, so the signature could not be
    /// checked either way. This is its own explicit state, not an error
    /// (Section 5.3): the amber "cannot check without the publisher's key".
    NoKeySupplied { key_id_hex: Option<String> },
}

/// Metadata read directly off a signature packet, independent of whether it
/// turned out to verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureDetails {
    pub key_id_hex: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

fn signature_details(sig: &pgp::packet::Signature) -> SignatureDetails {
    SignatureDetails {
        key_id_hex: sig
            .issuer_key_id()
            .first()
            .map(|id| hex::encode_upper(id.as_ref())),
        created_at: sig.created().map(timestamp_to_datetime),
    }
}

fn timestamp_to_datetime(ts: pgp::types::Timestamp) -> DateTime<Utc> {
    DateTime::<Utc>::from(std::time::SystemTime::from(ts))
}

/// Verifies a detached signature (`.sig`/`.asc`, armored or binary) over
/// `content`. The caller decides what `content` is: the target file's own
/// bytes (Section 5.3 shape 1), or a checksum list's bytes (shape 2) — this
/// function only checks the signature, and does not know or care which.
pub fn verify_detached(
    sig_bytes: &[u8],
    content: &[u8],
    key: Option<&SignedPublicKey>,
) -> Result<SignatureOutcome, PgpError> {
    let (sig, _headers) = DetachedSignature::from_reader_single(sig_bytes)
        .map_err(|e| PgpError::SignatureParse(e.to_string()))?;
    let details = signature_details(&sig.signature);
    Ok(match key {
        None => SignatureOutcome::NoKeySupplied {
            key_id_hex: details.key_id_hex,
        },
        Some(k) => match sig.verify(k, content) {
            Ok(()) => SignatureOutcome::Valid(details),
            Err(_) => SignatureOutcome::Invalid(details),
        },
    })
}

/// Verifies a cleartext-signed document
/// (`-----BEGIN PGP SIGNED MESSAGE-----`) and returns both the outcome and
/// the recovered inner text (Section 5.3 shape 3). The recovered text should
/// only be treated as a trustworthy checksum list by the caller when the
/// outcome is [`SignatureOutcome::Valid`].
pub fn verify_cleartext(
    armored: &[u8],
    key: Option<&SignedPublicKey>,
) -> Result<(SignatureOutcome, String), PgpError> {
    let (msg, _headers) = CleartextSignedMessage::from_armor(armored)
        .map_err(|e| PgpError::CleartextParse(e.to_string()))?;
    let text = msg.text().to_string();
    let details = msg
        .signatures()
        .first()
        .map(signature_details)
        .unwrap_or(SignatureDetails {
            key_id_hex: None,
            created_at: None,
        });
    let outcome = match key {
        None => SignatureOutcome::NoKeySupplied {
            key_id_hex: details.key_id_hex.clone(),
        },
        Some(k) => match msg.verify(k) {
            Ok(_) => SignatureOutcome::Valid(details),
            Err(_) => SignatureOutcome::Invalid(details),
        },
    };
    Ok((outcome, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder};

    /// Generates a small ephemeral signing-only key, entirely in memory, for
    /// tests. EasyKeyzy itself never generates keys (Section 5.3).
    fn generate_test_key(uid: &str) -> SignedSecretKey {
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id(uid.into());
        params
            .build()
            .expect("valid key params")
            .generate(rand::thread_rng())
            .expect("key generation succeeds")
    }

    /// Test fixtures sign with an empty passphrase via the real
    /// [`sign_detached`], rather than duplicating its logic.
    fn sign_fixture(secret_key: &SignedSecretKey, data: &[u8]) -> Vec<u8> {
        sign_detached(secret_key, "", data).expect("signing succeeds")
    }

    // This is the very first test in Phase 2, per Section 7.5: an ephemeral
    // keygen + sign + verify round trip through rpgp's real API, so any
    // friction with the exact installed version (0.20.0) surfaces here,
    // before the rest of this module is built on top of assumptions about
    // it. Every type and method above was confirmed by reading
    // `pgp-0.20.0`'s own source and tests in the local cargo registry, not
    // recalled from memory (see DECISIONS.md).
    #[test]
    fn keygen_sign_verify_smoke_test() {
        let secret_key = generate_test_key("Smoke Test <smoke@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());

        let data = b"EasyKeyzy Phase 2 smoke test fixture";
        let sig_bytes = sign_fixture(&secret_key, data);

        let outcome = verify_detached(&sig_bytes, data, Some(&public_key)).unwrap();
        assert!(matches!(outcome, SignatureOutcome::Valid(_)));
    }

    #[test]
    fn valid_detached_signature_over_file_content() {
        let secret_key = generate_test_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let data = b"the exact bytes of a downloaded file";
        let sig_bytes = sign_fixture(&secret_key, data);

        let outcome = verify_detached(&sig_bytes, data, Some(&public_key)).unwrap();
        match outcome {
            SignatureOutcome::Valid(details) => {
                assert!(details.key_id_hex.is_some());
                assert!(details.created_at.is_some());
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[test]
    fn valid_cleartext_signed_checksum_list() {
        let secret_key = generate_test_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let checksum_list =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.txt\n";

        let msg = CleartextSignedMessage::sign(
            rand::thread_rng(),
            checksum_list,
            &secret_key.primary_key,
            &Password::empty(),
        )
        .expect("cleartext signing succeeds");
        let armored = msg
            .to_armored_bytes(ArmorOptions::default())
            .expect("armoring succeeds");

        let (outcome, recovered_text) = verify_cleartext(&armored, Some(&public_key)).unwrap();
        assert!(matches!(outcome, SignatureOutcome::Valid(_)));
        assert_eq!(recovered_text, checksum_list);
    }

    #[test]
    fn tampered_content_is_invalid() {
        let secret_key = generate_test_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let data = b"original content";
        let sig_bytes = sign_fixture(&secret_key, data);

        let outcome = verify_detached(&sig_bytes, b"tampered content!", Some(&public_key)).unwrap();
        assert!(matches!(outcome, SignatureOutcome::Invalid(_)));
    }

    #[test]
    fn wrong_key_is_invalid() {
        let signer_key = generate_test_key("Real Publisher <real@example.com>");
        let other_key = generate_test_key("Someone Else <other@example.com>");
        let wrong_public_key = SignedPublicKey::from(other_key);
        let data = b"a file only the real publisher signed";
        let sig_bytes = sign_fixture(&signer_key, data);

        let outcome = verify_detached(&sig_bytes, data, Some(&wrong_public_key)).unwrap();
        assert!(matches!(outcome, SignatureOutcome::Invalid(_)));
    }

    #[test]
    fn no_key_supplied_is_its_own_state_not_an_error() {
        let secret_key = generate_test_key("Publisher <publisher@example.com>");
        let data = b"a file with a signature but no key on hand";
        let sig_bytes = sign_fixture(&secret_key, data);

        let outcome = verify_detached(&sig_bytes, data, None).unwrap();
        match outcome {
            SignatureOutcome::NoKeySupplied { key_id_hex } => assert!(key_id_hex.is_some()),
            other => panic!("expected NoKeySupplied, got {other:?}"),
        }
    }

    #[test]
    fn truncated_signature_fails_to_parse() {
        let secret_key = generate_test_key("Publisher <publisher@example.com>");
        let public_key = SignedPublicKey::from(secret_key.clone());
        let data = b"some file content";
        let sig_bytes = sign_fixture(&secret_key, data);
        let truncated = &sig_bytes[..sig_bytes.len() / 2];

        let result = verify_detached(truncated, data, Some(&public_key));
        assert!(matches!(result, Err(PgpError::SignatureParse(_))));
    }

    #[test]
    fn load_secret_key_round_trips_through_bytes() {
        let secret_key = generate_test_key("Publisher <publisher@example.com>");
        let bytes = secret_key
            .to_armored_bytes(ArmorOptions::default())
            .unwrap();

        let loaded = load_secret_key(&bytes).unwrap();
        assert_eq!(
            loaded.primary_key.fingerprint(),
            secret_key.primary_key.fingerprint()
        );
    }

    #[test]
    fn sign_detached_with_correct_passphrase_verifies() {
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .passphrase(Some("correct horse battery staple".into()))
            .primary_user_id("Locked Key <locked@example.com>".into());
        let secret_key = params
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap();
        let public_key = SignedPublicKey::from(secret_key.clone());
        let data = b"a file protected by a passphrase-locked signing key";

        let sig_bytes = sign_detached(&secret_key, "correct horse battery staple", data).unwrap();
        let outcome = verify_detached(&sig_bytes, data, Some(&public_key)).unwrap();
        assert!(matches!(outcome, SignatureOutcome::Valid(_)));
    }

    #[test]
    fn sign_detached_with_wrong_passphrase_fails_plainly() {
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .passphrase(Some("correct horse battery staple".into()))
            .primary_user_id("Locked Key <locked@example.com>".into());
        let secret_key = params
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap();
        let data = b"a file protected by a passphrase-locked signing key";

        let result = sign_detached(&secret_key, "wrong passphrase", data);
        assert!(matches!(result, Err(PgpError::Sign(_))));
    }

    #[test]
    fn public_key_info_exposes_fingerprint_and_user_id() {
        let secret_key = generate_test_key("Jane Doe <jane@example.com>");
        let public_key = SignedPublicKey::from(secret_key);
        let info = public_key_info(&public_key);

        assert_eq!(info.user_ids, vec!["Jane Doe <jane@example.com>"]);
        assert!(!info.key_id_hex.is_empty());
        // Grouped in chunks of four, separated by single spaces, all uppercase hex.
        assert!(
            info.fingerprint_grouped
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ' ' || c.is_ascii_uppercase())
        );
        for group in info.fingerprint_grouped.split(' ') {
            assert!(group.len() <= 4 && !group.is_empty());
        }
    }
}
