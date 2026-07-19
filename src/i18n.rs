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
