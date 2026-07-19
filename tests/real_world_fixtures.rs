//! End-to-end tests against genuinely published verification material
//! (Section 7.3), not just EasyKeyzy's own generated fixtures. See
//! `tests/fixtures/ubuntu-24.04.2/ORIGIN.md` for where these came from and
//! how they were confirmed valid before being committed. Everything here
//! reads from disk only — no network access, so this runs fully offline.

use easykeyzy::{hashing::Algorithm, pgpsig, sums};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ubuntu-24.04.2");

fn read_fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURE_DIR}/{name}")).expect("fixture file should be committed")
}

#[test]
fn real_sha256sums_parses_as_a_gnu_binary_marker_sums_file() {
    let content = String::from_utf8(read_fixture("SHA256SUMS")).unwrap();
    let parsed = sums::parse_sums(&content).expect("a real distro SHA256SUMS must parse");

    assert!(
        parsed.entries.len() > 5,
        "expected many entries in a real release's SHA256SUMS"
    );
    for entry in &parsed.entries {
        assert_eq!(
            entry.hex.len(),
            64,
            "every entry should be a SHA-256 digest"
        );
        assert_eq!(entry.candidates, vec![Algorithm::Sha256]);
    }

    let (entry, kind) = parsed
        .find("ubuntu-24.04-beta-desktop-amd64.iso")
        .expect("the desktop ISO entry should be present");
    assert_eq!(kind, sums::MatchKind::Exact);
    assert_eq!(
        entry.hex,
        "0b5fc5eb91f108e60551517474107560d9325b23b8a1c69e3690dbf7cc6df583"
    );
}

#[test]
fn real_detached_signature_verifies_against_the_real_signing_key() {
    let sums_bytes = read_fixture("SHA256SUMS");
    let sig_bytes = read_fixture("SHA256SUMS.gpg");
    let key_bytes = read_fixture("ubuntu-cdimage-signing-key.asc");

    let key = pgpsig::load_public_key(&key_bytes).expect("the committed key must parse");
    let info = pgpsig::public_key_info(&key);
    assert_eq!(
        info.fingerprint_grouped,
        "8439 38DF 228D 22F7 B374 2BC0 D94A A3F0 EFE2 1092"
    );

    let outcome = pgpsig::verify_detached(&sig_bytes, &sums_bytes, Some(&key))
        .expect("the signature bytes should at least parse");
    assert!(
        matches!(outcome, pgpsig::SignatureOutcome::Valid(_)),
        "a real distro's real signature over its real checksum list must verify: {outcome:?}"
    );
}

#[test]
fn real_signature_is_rejected_against_the_wrong_content() {
    let sig_bytes = read_fixture("SHA256SUMS.gpg");
    let key_bytes = read_fixture("ubuntu-cdimage-signing-key.asc");
    let key = pgpsig::load_public_key(&key_bytes).unwrap();

    let outcome =
        pgpsig::verify_detached(&sig_bytes, b"this is not the real SHA256SUMS", Some(&key))
            .unwrap();
    assert!(matches!(outcome, pgpsig::SignatureOutcome::Invalid(_)));
}

#[test]
fn real_signature_with_no_key_supplied_is_amber_not_an_error() {
    let sums_bytes = read_fixture("SHA256SUMS");
    let sig_bytes = read_fixture("SHA256SUMS.gpg");

    let outcome = pgpsig::verify_detached(&sig_bytes, &sums_bytes, None).unwrap();
    match outcome {
        pgpsig::SignatureOutcome::NoKeySupplied { key_id_hex } => {
            assert_eq!(key_id_hex.as_deref(), Some("D94AA3F0EFE21092"));
        }
        other => panic!("expected NoKeySupplied, got {other:?}"),
    }
}
