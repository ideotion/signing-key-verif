//! Tolerant parser for checksum-list files: GNU coreutils style
//! (`hex  filename`, `hex *filename`, and the backslash-escaped form) and BSD
//! tagged style (`ALGO (filename) = hex`).

use crate::hashing::Algorithm;

/// One entry parsed out of a checksum file: a filename and the digest that
/// should match it, plus which algorithm(s) that digest's length is
/// consistent with (a single algorithm for BSD-tagged entries; possibly two
/// for an untagged 128-character GNU entry, per Section 4's auto-detection
/// rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SumEntry {
    pub filename: String,
    pub hex: String,
    pub candidates: Vec<Algorithm>,
}

/// A parsed checksum file: at least one recognizable entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SumsFile {
    pub entries: Vec<SumEntry>,
}

#[derive(Debug, thiserror::Error)]
pub enum SumsParseError {
    #[error(
        "this file does not look like a checksum list: no recognizable checksum lines were found"
    )]
    NotASumsFile,
}

/// How [`SumsFile::find`] located an entry for a given file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    /// The checksum file names the target file exactly (including case).
    Exact,
    /// No exact match existed; a same-name-different-case entry was used
    /// instead. Callers should surface this to the user rather than treat it
    /// as an ordinary exact match.
    CaseInsensitiveFallback,
}

impl SumsFile {
    /// Finds the entry for `basename`: exact match first, then
    /// case-insensitively as a fallback (Section 5.2).
    pub fn find(&self, basename: &str) -> Option<(&SumEntry, MatchKind)> {
        if let Some(entry) = self.entries.iter().find(|e| e.filename == basename) {
            return Some((entry, MatchKind::Exact));
        }
        self.entries
            .iter()
            .find(|e| e.filename.eq_ignore_ascii_case(basename))
            .map(|entry| (entry, MatchKind::CaseInsensitiveFallback))
    }
}

/// Parses the text of a checksum file, tolerating CRLF/LF endings, blank
/// lines, `#` comments, mixed-case hex, and UTF-8 filenames with spaces.
/// Lines that do not match a recognized shape are silently skipped; if
/// *nothing* in the file parses, the whole file is rejected as not being a
/// checksum list at all.
pub fn parse_sums(content: &str) -> Result<SumsFile, SumsParseError> {
    let mut entries = Vec::new();
    for raw_line in content.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(entry) = parse_bsd_line(line).or_else(|| parse_gnu_line(line)) {
            entries.push(entry);
        }
    }
    if entries.is_empty() {
        return Err(SumsParseError::NotASumsFile);
    }
    Ok(SumsFile { entries })
}

/// BSD/tagged format: `ALGO (filename) = hex`.
fn parse_bsd_line(line: &str) -> Option<SumEntry> {
    let open_paren = line.find(" (")?;
    let tag = &line[..open_paren];
    if tag.is_empty()
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    let after_tag = &line[open_paren + 2..];
    let close_marker = after_tag.rfind(") = ")?;
    let filename = &after_tag[..close_marker];
    let hex = &after_tag[close_marker + 4..];
    if filename.is_empty() || hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let algorithm = bsd_tag_to_algorithm(tag)?;
    Some(SumEntry {
        filename: filename.to_string(),
        hex: hex.to_string(),
        candidates: vec![algorithm],
    })
}

fn bsd_tag_to_algorithm(tag: &str) -> Option<Algorithm> {
    let normalized: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    match normalized.as_str() {
        "MD5" => Some(Algorithm::Md5),
        "SHA1" | "SHA" => Some(Algorithm::Sha1),
        "SHA256" => Some(Algorithm::Sha256),
        "SHA512" => Some(Algorithm::Sha512),
        "BLAKE2" | "BLAKE2B" | "BLAKE2B512" | "B2" => Some(Algorithm::Blake2b512),
        _ => None,
    }
}

/// GNU coreutils format: `hex  filename` or `hex *filename`, optionally
/// prefixed with `\` when the filename contains a backslash or newline that
/// has been escaped.
fn parse_gnu_line(line: &str) -> Option<SumEntry> {
    let (escaped, line) = match line.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, line),
    };

    let hex_len = line.bytes().take_while(u8::is_ascii_hexdigit).count();
    if hex_len == 0 {
        return None;
    }
    let candidates = Algorithm::candidates_for_hex_len(hex_len);
    if candidates.is_empty() {
        return None;
    }
    let hex = &line[..hex_len];
    let rest = &line[hex_len..];

    let filename_part = rest
        .strip_prefix(" *")
        .or_else(|| rest.strip_prefix("  "))?;
    if filename_part.is_empty() {
        return None;
    }

    let filename = if escaped {
        unescape_filename(filename_part)
    } else {
        filename_part.to_string()
    };

    Some(SumEntry {
        filename,
        hex: hex.to_string(),
        candidates: candidates.to_vec(),
    })
}

/// Reverses GNU coreutils' `\n` / `\\` escaping of a filename.
fn unescape_filename(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnu_two_space_format() {
        let content =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.txt\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        let e = &parsed.entries[0];
        assert_eq!(e.filename, "empty.txt");
        assert_eq!(
            e.hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(e.candidates, vec![Algorithm::Sha256]);
    }

    #[test]
    fn gnu_binary_asterisk_marker() {
        let content = "d41d8cd98f00b204e9800998ecf8427e *image.iso\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries[0].filename, "image.iso");
        assert_eq!(parsed.entries[0].candidates, vec![Algorithm::Md5]);
    }

    #[test]
    fn gnu_leading_backslash_escaped_filename() {
        // A filename containing a literal backslash and a newline, escaped
        // per GNU coreutils convention, prefixed with a leading backslash.
        let content = "\\d41d8cd98f00b204e9800998ecf8427e  weird\\\\name\\nwith-escapes.bin\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries[0].filename, "weird\\name\nwith-escapes.bin");
    }

    #[test]
    fn bsd_tagged_format() {
        let content = "SHA256 (release.tar.gz) = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries[0].filename, "release.tar.gz");
        assert_eq!(parsed.entries[0].candidates, vec![Algorithm::Sha256]);
    }

    #[test]
    fn bsd_tagged_format_variants() {
        for (tag, algo) in [
            ("MD5", Algorithm::Md5),
            ("SHA1", Algorithm::Sha1),
            ("SHA256", Algorithm::Sha256),
            ("SHA512", Algorithm::Sha512),
            ("BLAKE2b", Algorithm::Blake2b512),
        ] {
            let content = format!("{tag} (f) = {}", "a".repeat(algo.hex_len()));
            let parsed = parse_sums(&content).unwrap();
            assert_eq!(parsed.entries[0].candidates, vec![algo], "tag {tag}");
        }
    }

    #[test]
    fn crlf_line_endings() {
        let content = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.txt\r\nd41d8cd98f00b204e9800998ecf8427e  b.txt\r\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].filename, "a.txt");
        assert_eq!(parsed.entries[1].filename, "b.txt");
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let content = "# this is a comment\n\n   \ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.txt\n# trailing comment\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries.len(), 1);
    }

    #[test]
    fn utf8_filenames_with_spaces() {
        let content = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  mon fichier été.txt\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries[0].filename, "mon fichier été.txt");
    }

    #[test]
    fn mixed_case_hex_is_accepted() {
        let content = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855  a.txt\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(
            parsed.entries[0].hex,
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        );
    }

    #[test]
    fn hundred_twenty_eight_char_hex_is_ambiguous() {
        let content = format!("{}  big.bin\n", "a".repeat(128));
        let parsed = parse_sums(&content).unwrap();
        assert_eq!(
            parsed.entries[0].candidates,
            vec![Algorithm::Sha512, Algorithm::Blake2b512]
        );
    }

    #[test]
    fn garbage_is_rejected_cleanly() {
        let content = "this is just some prose\nabout a file, not a checksum list\nwith no colons or hex runs of the right length\n";
        let err = parse_sums(content).unwrap_err();
        assert!(matches!(err, SumsParseError::NotASumsFile));
    }

    #[test]
    fn find_matches_exact_before_case_insensitive() {
        let content =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Readme.TXT\n";
        let parsed = parse_sums(content).unwrap();
        let (entry, kind) = parsed.find("Readme.TXT").unwrap();
        assert_eq!(entry.filename, "Readme.TXT");
        assert_eq!(kind, MatchKind::Exact);
    }

    #[test]
    fn find_falls_back_to_case_insensitive() {
        let content =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Readme.TXT\n";
        let parsed = parse_sums(content).unwrap();
        let (entry, kind) = parsed.find("README.txt").unwrap();
        assert_eq!(entry.filename, "Readme.TXT");
        assert_eq!(kind, MatchKind::CaseInsensitiveFallback);
    }

    #[test]
    fn find_returns_none_when_absent() {
        let content = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.txt\n";
        let parsed = parse_sums(content).unwrap();
        assert!(parsed.find("nope.txt").is_none());
    }

    #[test]
    fn mixed_bsd_and_gnu_lines_in_one_file() {
        let content = "SHA256 (a.txt) = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nd41d8cd98f00b204e9800998ecf8427e  b.txt\n";
        let parsed = parse_sums(content).unwrap();
        assert_eq!(parsed.entries.len(), 2);
    }
}
