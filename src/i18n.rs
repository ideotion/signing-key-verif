//! Every user-facing string in EasyKeyzy goes through this table. Nothing
//! shown to a user should be a raw string literal anywhere else in the
//! codebase (Section 7.8) — the details expander is the one place raw tool
//! output is allowed to appear verbatim, and even there it is labeled through
//! this layer.
//!
//! English and French must always cover exactly the same set of [`Key`]
//! variants: both `en()` and `fr()` are exhaustive matches, so the compiler
//! itself rejects a key added to one language and not the other.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    En,
    Fr,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::En, Lang::Fr];
}

/// Every user-facing string in the app, named for what it says rather than
/// where it appears, since the same sentence is sometimes reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    VerdictGreenTitle,
    VerdictAmberTitle,
    VerdictRedTitle,
    VerdictNeutralTitle,
    VerdictDetailSignatureCoversFile,
    VerdictDetailChecksumOnly,
    VerdictDetailSignatureNoKey,
    VerdictDetailChecksumMismatch,
    VerdictDetailSignatureInvalid,
    VerdictDetailNothingChecked,
    ChecksumExplainer,

    TabVerify,
    TabBatch,
    TabCompare,
    TabPublish,
    TabSettings,

    DropZonePrompt,
    ChooseFileButton,
    VerifyButton,
    CancelButton,
    CopyComputedHashButton,
    HashCopiedNotice,
    VerifyAnotherFileButton,
    ChooseSignatureFileButton,
    ChoosePublicKeyButton,
    PasteChecksumLabel,
    RemoveButton,

    EvidencePerFileChecksum,
    EvidenceSumsList,
    EvidenceDetachedSignature,
    SignatureLabelPrefix,

    OutcomeChecksumMatch,
    OutcomeChecksumMismatch,
    OutcomeSignatureValid,
    OutcomeSignatureInvalid,
    OutcomeSignatureNoKey,

    NoteCaseInsensitiveMatch,
    NoteSignatureCoversChecksumList,

    FingerprintCompareHint,
    KeyUserIdsLabel,
    KeyFingerprintLabel,

    ComingInALaterPhase,
    DetailsLabel,
}

impl Key {
    pub const ALL: &'static [Key] = &[
        Key::VerdictGreenTitle,
        Key::VerdictAmberTitle,
        Key::VerdictRedTitle,
        Key::VerdictNeutralTitle,
        Key::VerdictDetailSignatureCoversFile,
        Key::VerdictDetailChecksumOnly,
        Key::VerdictDetailSignatureNoKey,
        Key::VerdictDetailChecksumMismatch,
        Key::VerdictDetailSignatureInvalid,
        Key::VerdictDetailNothingChecked,
        Key::ChecksumExplainer,
        Key::TabVerify,
        Key::TabBatch,
        Key::TabCompare,
        Key::TabPublish,
        Key::TabSettings,
        Key::DropZonePrompt,
        Key::ChooseFileButton,
        Key::VerifyButton,
        Key::CancelButton,
        Key::CopyComputedHashButton,
        Key::HashCopiedNotice,
        Key::VerifyAnotherFileButton,
        Key::ChooseSignatureFileButton,
        Key::ChoosePublicKeyButton,
        Key::PasteChecksumLabel,
        Key::RemoveButton,
        Key::EvidencePerFileChecksum,
        Key::EvidenceSumsList,
        Key::EvidenceDetachedSignature,
        Key::SignatureLabelPrefix,
        Key::OutcomeChecksumMatch,
        Key::OutcomeChecksumMismatch,
        Key::OutcomeSignatureValid,
        Key::OutcomeSignatureInvalid,
        Key::OutcomeSignatureNoKey,
        Key::NoteCaseInsensitiveMatch,
        Key::NoteSignatureCoversChecksumList,
        Key::FingerprintCompareHint,
        Key::KeyUserIdsLabel,
        Key::KeyFingerprintLabel,
        Key::ComingInALaterPhase,
        Key::DetailsLabel,
    ];
}

/// Looks up the string for `key` in `lang`.
pub fn t(lang: Lang, key: Key) -> &'static str {
    match lang {
        Lang::En => en(key),
        Lang::Fr => fr(key),
    }
}

fn en(key: Key) -> &'static str {
    match key {
        Key::VerdictGreenTitle => "Intact and authentic",
        Key::VerdictAmberTitle => "Intact, publisher not verified",
        Key::VerdictRedTitle => "Do not use this file",
        Key::VerdictNeutralTitle => "Nothing verified yet",
        Key::VerdictDetailSignatureCoversFile => {
            "A valid signature confirms who published this file, and its checksum matches exactly."
        }
        Key::VerdictDetailChecksumOnly => {
            "This file's checksum matches, but no signature was checked, so its publisher is not confirmed."
        }
        Key::VerdictDetailSignatureNoKey => {
            "A signature was found, but without the publisher's public key it cannot be checked."
        }
        Key::VerdictDetailChecksumMismatch => {
            "This file's checksum does not match. Do not use it — re-download it from the official source and try again."
        }
        Key::VerdictDetailSignatureInvalid => {
            "This file's signature is not valid. Do not use it — re-download it from the official source and try again."
        }
        Key::VerdictDetailNothingChecked => "Drop a file, or add some evidence, then press Verify.",
        Key::ChecksumExplainer => "checksum (the file's fingerprint)",

        Key::TabVerify => "Verify",
        Key::TabBatch => "Batch",
        Key::TabCompare => "Compare",
        Key::TabPublish => "Publish",
        Key::TabSettings => "Settings",

        Key::DropZonePrompt => "Drop a file here, or click to choose",
        Key::ChooseFileButton => "Choose a file…",
        Key::VerifyButton => "Verify",
        Key::CancelButton => "Cancel",
        Key::CopyComputedHashButton => "Copy computed hash",
        Key::HashCopiedNotice => "Copied to clipboard.",
        Key::VerifyAnotherFileButton => "Verify another file",
        Key::ChooseSignatureFileButton => "Choose a signature file…",
        Key::ChoosePublicKeyButton => "Choose a public key…",
        Key::PasteChecksumLabel => "Paste a checksum",
        Key::RemoveButton => "Remove",

        Key::EvidencePerFileChecksum => "A checksum file for this file",
        Key::EvidenceSumsList => "A list of checksums that includes this file",
        Key::EvidenceDetachedSignature => "A signature over this file itself",
        Key::SignatureLabelPrefix => "Signature: ",

        Key::OutcomeChecksumMatch => "Checksum matches",
        Key::OutcomeChecksumMismatch => "Checksum does not match",
        Key::OutcomeSignatureValid => "Signature is valid",
        Key::OutcomeSignatureInvalid => "Signature is not valid",
        Key::OutcomeSignatureNoKey => "Cannot check without the publisher's key",

        Key::NoteCaseInsensitiveMatch => {
            "This list names your file with different capital letters, but otherwise matches."
        }
        Key::NoteSignatureCoversChecksumList => {
            "This signature covers the checksum list above, which covers your file."
        }

        Key::FingerprintCompareHint => {
            "Compare this fingerprint with the one the developers publish through a channel you trust."
        }
        Key::KeyUserIdsLabel => "User ID",
        Key::KeyFingerprintLabel => "Fingerprint",

        Key::ComingInALaterPhase => "This tab isn't built yet.",
        Key::DetailsLabel => "Details",
    }
}

fn fr(key: Key) -> &'static str {
    match key {
        Key::VerdictGreenTitle => "Intact et authentique",
        Key::VerdictAmberTitle => "Intact, éditeur non vérifié",
        Key::VerdictRedTitle => "N'utilisez pas ce fichier",
        Key::VerdictNeutralTitle => "Rien n'a encore été vérifié",
        Key::VerdictDetailSignatureCoversFile => {
            "Une signature valide confirme qui a publié ce fichier, et sa somme de contrôle correspond exactement."
        }
        Key::VerdictDetailChecksumOnly => {
            "La somme de contrôle de ce fichier correspond, mais aucune signature n'a été vérifiée : son éditeur n'est donc pas confirmé."
        }
        Key::VerdictDetailSignatureNoKey => {
            "Une signature a été trouvée, mais sans la clé publique de l'éditeur, elle ne peut pas être vérifiée."
        }
        Key::VerdictDetailChecksumMismatch => {
            "La somme de contrôle de ce fichier ne correspond pas. Ne l'utilisez pas : retéléchargez-le depuis la source officielle et réessayez."
        }
        Key::VerdictDetailSignatureInvalid => {
            "La signature de ce fichier n'est pas valide. Ne l'utilisez pas : retéléchargez-le depuis la source officielle et réessayez."
        }
        Key::VerdictDetailNothingChecked => {
            "Déposez un fichier, ou ajoutez des éléments de preuve, puis appuyez sur Vérifier."
        }
        Key::ChecksumExplainer => "somme de contrôle (l'empreinte du fichier)",

        Key::TabVerify => "Vérifier",
        Key::TabBatch => "Lot",
        Key::TabCompare => "Comparer",
        Key::TabPublish => "Publier",
        Key::TabSettings => "Réglages",

        Key::DropZonePrompt => "Déposez un fichier ici, ou cliquez pour en choisir un",
        Key::ChooseFileButton => "Choisir un fichier…",
        Key::VerifyButton => "Vérifier",
        Key::CancelButton => "Annuler",
        Key::CopyComputedHashButton => "Copier l'empreinte calculée",
        Key::HashCopiedNotice => "Copié dans le presse-papiers.",
        Key::VerifyAnotherFileButton => "Vérifier un autre fichier",
        Key::ChooseSignatureFileButton => "Choisir un fichier de signature…",
        Key::ChoosePublicKeyButton => "Choisir une clé publique…",
        Key::PasteChecksumLabel => "Collez une somme de contrôle",
        Key::RemoveButton => "Retirer",

        Key::EvidencePerFileChecksum => "Un fichier de somme de contrôle pour ce fichier",
        Key::EvidenceSumsList => "Une liste de sommes de contrôle qui inclut ce fichier",
        Key::EvidenceDetachedSignature => "Une signature sur ce fichier lui-même",
        Key::SignatureLabelPrefix => "Signature : ",

        Key::OutcomeChecksumMatch => "La somme de contrôle correspond",
        Key::OutcomeChecksumMismatch => "La somme de contrôle ne correspond pas",
        Key::OutcomeSignatureValid => "La signature est valide",
        Key::OutcomeSignatureInvalid => "La signature n'est pas valide",
        Key::OutcomeSignatureNoKey => "Impossible de vérifier sans la clé de l'éditeur",

        Key::NoteCaseInsensitiveMatch => {
            "Cette liste désigne votre fichier avec une casse différente, mais correspond par ailleurs."
        }
        Key::NoteSignatureCoversChecksumList => {
            "Cette signature couvre la liste de sommes de contrôle ci-dessus, qui couvre votre fichier."
        }

        Key::FingerprintCompareHint => {
            "Comparez cette empreinte avec celle que les développeurs publient par un canal auquel vous faites confiance."
        }
        Key::KeyUserIdsLabel => "Identifiant",
        Key::KeyFingerprintLabel => "Empreinte",

        Key::ComingInALaterPhase => "Cet onglet n'est pas encore construit.",
        Key::DetailsLabel => "Détails",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn french_covers_every_key_with_real_translated_text() {
        for &key in Key::ALL {
            let english = t(Lang::En, key);
            let french = t(Lang::Fr, key);
            assert!(!english.is_empty(), "{key:?} has empty English text");
            assert!(!french.is_empty(), "{key:?} has empty French text");
            assert_ne!(
                english, french,
                "{key:?} has identical English and French text — looks untranslated"
            );
        }
    }
}
