//! Turns the evidence gathered for one file into the single verdict banner
//! described in Section 3.3: exactly four states, with a fixed tone, and a
//! priority order so that "do not use this file" always wins over anything
//! reassuring.

/// The banner color/tone. The exact wording for each level lives in
/// [`crate::i18n`]; this module only decides which one applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictLevel {
    Green,
    Amber,
    Red,
    Neutral,
}

/// Why a given [`VerdictLevel`] was reached — fine-grained enough to pick the
/// one-sentence detail text. Ordered by priority: earlier variants win when
/// more than one condition is true (see [`Evidence::reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictReason {
    /// Red: at least one checksum was computed and did not match.
    ChecksumMismatch,
    /// Red: at least one signature was checked and is not valid (tampered
    /// content, wrong key, or a corrupt/truncated signature).
    SignatureInvalid,
    /// Green: a valid signature's covered content reaches the file's actual
    /// bytes — either a signature directly over the file, or a signature
    /// over a checksum list whose entry for this file matches — and no
    /// checksum involved anywhere mismatched.
    SignatureCoversFile,
    /// Amber: a checksum matched, but no signature was ever brought into the
    /// picture, so the publisher is unconfirmed.
    ChecksumOnly,
    /// Amber: a signature exists but no matching public key was supplied, so
    /// it could not be checked either way.
    SignatureNoKey,
    /// Neutral: no evidence has been checked yet.
    NothingChecked,
}

impl VerdictReason {
    pub fn level(self) -> VerdictLevel {
        match self {
            VerdictReason::ChecksumMismatch | VerdictReason::SignatureInvalid => VerdictLevel::Red,
            VerdictReason::SignatureCoversFile => VerdictLevel::Green,
            VerdictReason::ChecksumOnly | VerdictReason::SignatureNoKey => VerdictLevel::Amber,
            VerdictReason::NothingChecked => VerdictLevel::Neutral,
        }
    }
}

/// What was found while checking one file's evidence cards. Set by whatever
/// orchestrates the individual checksum and signature checks; this struct
/// only needs to know the aggregate facts, not which specific card produced
/// them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Evidence {
    /// At least one checksum was computed and compared against a supplied or
    /// discovered digest.
    pub any_checksum_checked: bool,
    /// At least one of those comparisons did not match.
    pub any_checksum_mismatch: bool,
    /// At least one signature verified successfully, and its covered content
    /// has been confirmed (by the caller) to reach this file's actual bytes.
    pub any_signature_valid_and_covers_file: bool,
    /// At least one signature was checked and failed to verify.
    pub any_signature_invalid: bool,
    /// At least one signature exists but no matching public key was supplied.
    pub any_signature_missing_key: bool,
}

impl Evidence {
    /// Computes the reason (and, via [`VerdictReason::level`], the level) for
    /// this evidence. Red conditions are checked first regardless of what
    /// else is true, so a valid signature can never paper over a checksum
    /// mismatch.
    pub fn reason(&self) -> VerdictReason {
        if self.any_checksum_mismatch {
            return VerdictReason::ChecksumMismatch;
        }
        if self.any_signature_invalid {
            return VerdictReason::SignatureInvalid;
        }
        if self.any_signature_valid_and_covers_file {
            return VerdictReason::SignatureCoversFile;
        }
        if self.any_checksum_checked {
            return VerdictReason::ChecksumOnly;
        }
        if self.any_signature_missing_key {
            return VerdictReason::SignatureNoKey;
        }
        VerdictReason::NothingChecked
    }

    pub fn level(&self) -> VerdictLevel {
        self.reason().level()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(
        checked: bool,
        mismatch: bool,
        sig_covers: bool,
        sig_invalid: bool,
        sig_no_key: bool,
    ) -> Evidence {
        Evidence {
            any_checksum_checked: checked,
            any_checksum_mismatch: mismatch,
            any_signature_valid_and_covers_file: sig_covers,
            any_signature_invalid: sig_invalid,
            any_signature_missing_key: sig_no_key,
        }
    }

    #[test]
    fn nothing_checked_is_neutral() {
        assert_eq!(
            evidence(false, false, false, false, false).reason(),
            VerdictReason::NothingChecked
        );
    }

    #[test]
    fn checksum_match_alone_is_amber_checksum_only() {
        assert_eq!(
            evidence(true, false, false, false, false).reason(),
            VerdictReason::ChecksumOnly
        );
    }

    #[test]
    fn signature_missing_key_alone_is_amber_no_key() {
        assert_eq!(
            evidence(false, false, false, false, true).reason(),
            VerdictReason::SignatureNoKey
        );
    }

    #[test]
    fn valid_signature_directly_over_file_is_green() {
        assert_eq!(
            evidence(false, false, true, false, false).reason(),
            VerdictReason::SignatureCoversFile
        );
    }

    #[test]
    fn valid_signature_over_matching_checksum_list_is_green() {
        // Signature verified the checksum list, and the checksum list's
        // entry for this file matched: caller sets both flags.
        assert_eq!(
            evidence(true, false, true, false, false).reason(),
            VerdictReason::SignatureCoversFile
        );
    }

    #[test]
    fn any_checksum_mismatch_is_red_even_with_a_valid_signature_elsewhere() {
        assert_eq!(
            evidence(true, true, true, false, false).reason(),
            VerdictReason::ChecksumMismatch
        );
    }

    #[test]
    fn invalid_signature_is_red() {
        assert_eq!(
            evidence(false, false, false, true, false).reason(),
            VerdictReason::SignatureInvalid
        );
    }

    #[test]
    fn checksum_mismatch_outranks_invalid_signature_report_but_both_are_red() {
        let e = evidence(true, true, false, true, false);
        assert_eq!(e.reason(), VerdictReason::ChecksumMismatch);
        assert_eq!(e.level(), VerdictLevel::Red);
    }

    #[test]
    fn checksum_only_outranks_missing_key_when_both_present() {
        // A checksum matched independently of an unrelated signature that has
        // no key: the positive checksum fact is surfaced first.
        assert_eq!(
            evidence(true, false, false, false, true).reason(),
            VerdictReason::ChecksumOnly
        );
    }

    #[test]
    fn every_reason_maps_to_the_expected_level() {
        assert_eq!(VerdictReason::ChecksumMismatch.level(), VerdictLevel::Red);
        assert_eq!(VerdictReason::SignatureInvalid.level(), VerdictLevel::Red);
        assert_eq!(
            VerdictReason::SignatureCoversFile.level(),
            VerdictLevel::Green
        );
        assert_eq!(VerdictReason::ChecksumOnly.level(), VerdictLevel::Amber);
        assert_eq!(VerdictReason::SignatureNoKey.level(), VerdictLevel::Amber);
        assert_eq!(VerdictReason::NothingChecked.level(), VerdictLevel::Neutral);
    }
}
