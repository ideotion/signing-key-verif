//! Streaming file hashing for every algorithm EasyKeyzy understands.
//!
//! Files are read in fixed-size chunks so that hashing a multi-gigabyte image
//! never requires loading it into memory, and so callers can report progress
//! and honor cancellation between chunks.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

// `blake2` has not yet migrated to `digest` 0.11 (the version sha1/sha2/md-5
// use), so two incompatible generations of the `Digest` trait exist in the
// dependency graph. Both are imported anonymously here; method calls still
// resolve unambiguously because each concrete hasher type implements only one
// of them.
use blake2::Digest as _;
use digest::Digest as _;

/// Read buffer size used while streaming a file through one or more hashers.
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// A checksum algorithm EasyKeyzy can compute or verify.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Md5,
    Sha1,
    #[default]
    Sha256,
    Sha512,
    Blake2b512,
}

impl Algorithm {
    /// Every algorithm EasyKeyzy supports, in the order they should be offered to a user.
    pub const ALL: [Algorithm; 5] = [
        Algorithm::Sha256,
        Algorithm::Sha512,
        Algorithm::Blake2b512,
        Algorithm::Sha1,
        Algorithm::Md5,
    ];

    /// Short, human-facing name (used in both English and French UI, since the
    /// algorithm name itself is not translated).
    pub fn label(self) -> &'static str {
        match self {
            Algorithm::Md5 => "MD5",
            Algorithm::Sha1 => "SHA-1",
            Algorithm::Sha256 => "SHA-256",
            Algorithm::Sha512 => "SHA-512",
            Algorithm::Blake2b512 => "BLAKE2b-512",
        }
    }

    /// Length, in hex characters, of a digest produced by this algorithm.
    pub fn hex_len(self) -> usize {
        match self {
            Algorithm::Md5 => 32,
            Algorithm::Sha1 => 40,
            Algorithm::Sha256 => 64,
            Algorithm::Sha512 | Algorithm::Blake2b512 => 128,
        }
    }

    /// Which algorithms a hex string of this length could plausibly be under
    /// (Section 4's auto-detection rule). 128 hex characters is ambiguous
    /// between SHA-512 and BLAKE2b-512, so both are returned; callers compute
    /// both in the same pass and report whichever one matches.
    pub fn candidates_for_hex_len(len: usize) -> &'static [Algorithm] {
        match len {
            32 => &[Algorithm::Md5],
            40 => &[Algorithm::Sha1],
            64 => &[Algorithm::Sha256],
            128 => &[Algorithm::Sha512, Algorithm::Blake2b512],
            _ => &[],
        }
    }
}

/// Trims a candidate string and, if it looks like a plausible hex digest of a
/// length EasyKeyzy recognizes, returns its trimmed form. Used both to parse
/// checksum-file entries and to probe the clipboard for a pasted checksum.
pub fn plausible_hex_hash(candidate: &str) -> Option<&str> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if Algorithm::candidates_for_hex_len(trimmed.len()).is_empty() {
        return None;
    }
    Some(trimmed)
}

/// A single algorithm's hasher, behind one streaming interface.
enum StreamingHasher {
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
    Blake2b512(blake2::Blake2b512),
}

impl StreamingHasher {
    fn new(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Md5 => StreamingHasher::Md5(md5::Md5::new()),
            Algorithm::Sha1 => StreamingHasher::Sha1(sha1::Sha1::new()),
            Algorithm::Sha256 => StreamingHasher::Sha256(sha2::Sha256::new()),
            Algorithm::Sha512 => StreamingHasher::Sha512(sha2::Sha512::new()),
            Algorithm::Blake2b512 => StreamingHasher::Blake2b512(blake2::Blake2b512::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            StreamingHasher::Md5(h) => h.update(data),
            StreamingHasher::Sha1(h) => h.update(data),
            StreamingHasher::Sha256(h) => h.update(data),
            StreamingHasher::Sha512(h) => h.update(data),
            StreamingHasher::Blake2b512(h) => h.update(data),
        }
    }

    fn finalize_hex(self) -> String {
        match self {
            StreamingHasher::Md5(h) => hex::encode(h.finalize()),
            StreamingHasher::Sha1(h) => hex::encode(h.finalize()),
            StreamingHasher::Sha256(h) => hex::encode(h.finalize()),
            StreamingHasher::Sha512(h) => hex::encode(h.finalize()),
            StreamingHasher::Blake2b512(h) => hex::encode(h.finalize()),
        }
    }
}

/// Bytes processed so far and the total size being hashed, reported after every chunk.
#[derive(Debug, Clone, Copy)]
pub struct Progress {
    pub bytes_done: u64,
    pub bytes_total: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum HashError {
    #[error("could not read \"{path}\": {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the operation was canceled")]
    Canceled,
}

fn io_err(path: &Path, source: std::io::Error) -> HashError {
    HashError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Hashes a file with a single algorithm, streaming it in [`CHUNK_SIZE`] chunks.
pub fn hash_file(
    path: &Path,
    algorithm: Algorithm,
    cancel: &AtomicBool,
    on_progress: impl FnMut(Progress),
) -> Result<String, HashError> {
    let mut results = hash_file_multi(path, &[algorithm], cancel, on_progress)?;
    Ok(results.remove(&algorithm).expect("algorithm was requested"))
}

/// Hashes a file with several algorithms in a single read pass, so that
/// hashing e.g. a multi-gigabyte image once suffices to check it against
/// both a SHA-512 and a BLAKE2b-512 candidate.
pub fn hash_file_multi(
    path: &Path,
    algorithms: &[Algorithm],
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(Progress),
) -> Result<HashMap<Algorithm, String>, HashError> {
    let mut file = File::open(path).map_err(|e| io_err(path, e))?;
    let bytes_total = file.metadata().map_err(|e| io_err(path, e))?.len();

    let mut hashers: Vec<(Algorithm, StreamingHasher)> = algorithms
        .iter()
        .map(|&a| (a, StreamingHasher::new(a)))
        .collect();

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut bytes_done = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(HashError::Canceled);
        }
        let read = file.read(&mut buf).map_err(|e| io_err(path, e))?;
        if read == 0 {
            break;
        }
        for (_, hasher) in hashers.iter_mut() {
            hasher.update(&buf[..read]);
        }
        bytes_done += read as u64;
        on_progress(Progress {
            bytes_done,
            bytes_total,
        });
    }

    Ok(hashers
        .into_iter()
        .map(|(a, h)| (a, h.finalize_hex()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::AtomicBool;

    fn write_temp(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(bytes).unwrap();
        f.flush().unwrap();
        f
    }

    fn hash(bytes: &[u8], algo: Algorithm) -> String {
        let f = write_temp(bytes);
        let cancel = AtomicBool::new(false);
        hash_file(f.path(), algo, &cancel, |_| {}).unwrap()
    }

    // Vectors below were computed independently with GNU coreutils
    // (md5sum/sha1sum/sha256sum/sha512sum/b2sum) and cross-checked with
    // Python's hashlib, not copied from memory.
    #[test]
    fn known_vectors_empty() {
        assert_eq!(
            hash(b"", Algorithm::Md5),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hash(b"", Algorithm::Sha1),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hash(b"", Algorithm::Sha256),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash(b"", Algorithm::Sha512),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hash(b"", Algorithm::Blake2b512),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
    }

    #[test]
    fn known_vectors_abc() {
        assert_eq!(
            hash(b"abc", Algorithm::Md5),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hash(b"abc", Algorithm::Sha1),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hash(b"abc", Algorithm::Sha256),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash(b"abc", Algorithm::Sha512),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hash(b"abc", Algorithm::Blake2b512),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    /// Deterministic pseudo-random bytes (not all-zero, so a chunking bug that
    /// drops or duplicates a chunk cannot hide behind a repeating pattern).
    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state: u32 = 0x1234_5678;
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            out.push((state & 0xff) as u8);
        }
        out
    }

    /// Chunked hashing must agree with a plain, unchunked digest computation
    /// exactly at and around a chunk boundary.
    fn assert_chunked_matches_whole(len: usize) {
        let bytes = pseudo_random_bytes(len);
        let f = write_temp(&bytes);
        let cancel = AtomicBool::new(false);
        let chunked = hash_file(f.path(), Algorithm::Sha256, &cancel, |_| {}).unwrap();
        let whole = hex::encode(sha2::Sha256::digest(&bytes));
        assert_eq!(chunked, whole, "mismatch at length {len}");
    }

    #[test]
    fn chunk_boundary_exactly_one_chunk() {
        assert_chunked_matches_whole(CHUNK_SIZE);
    }

    #[test]
    fn chunk_boundary_one_chunk_plus_one_byte() {
        assert_chunked_matches_whole(CHUNK_SIZE + 1);
    }

    #[test]
    fn chunk_boundary_one_byte_short_of_a_chunk() {
        assert_chunked_matches_whole(CHUNK_SIZE - 1);
    }

    #[test]
    fn candidates_for_hex_len_matches_section_4() {
        assert_eq!(Algorithm::candidates_for_hex_len(32), &[Algorithm::Md5]);
        assert_eq!(Algorithm::candidates_for_hex_len(40), &[Algorithm::Sha1]);
        assert_eq!(Algorithm::candidates_for_hex_len(64), &[Algorithm::Sha256]);
        assert_eq!(
            Algorithm::candidates_for_hex_len(128),
            &[Algorithm::Sha512, Algorithm::Blake2b512]
        );
        assert!(Algorithm::candidates_for_hex_len(7).is_empty());
    }

    #[test]
    fn hash_file_multi_computes_both_128_char_candidates_in_one_pass() {
        let bytes = pseudo_random_bytes(1024);
        let f = write_temp(&bytes);
        let cancel = AtomicBool::new(false);
        let results = hash_file_multi(
            f.path(),
            &[Algorithm::Sha512, Algorithm::Blake2b512],
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(
            results[&Algorithm::Sha512],
            hex::encode(sha2::Sha512::digest(&bytes))
        );
        assert_eq!(
            results[&Algorithm::Blake2b512],
            hex::encode(blake2::Blake2b512::digest(&bytes))
        );
    }

    #[test]
    fn plausible_hex_hash_trims_and_validates() {
        assert_eq!(plausible_hex_hash("  abc  "), None); // wrong length, not hex-plausible length
        assert_eq!(
            plausible_hex_hash(
                "  E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855  "
            ),
            Some("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
        );
        assert_eq!(
            plausible_hex_hash("not hex at all, but 64 chars long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
            None
        );
        assert_eq!(plausible_hex_hash(""), None);
    }

    #[test]
    fn progress_reports_full_size_on_completion() {
        let bytes = pseudo_random_bytes(CHUNK_SIZE + 100);
        let f = write_temp(&bytes);
        let cancel = AtomicBool::new(false);
        let mut last = Progress {
            bytes_done: 0,
            bytes_total: 0,
        };
        hash_file(f.path(), Algorithm::Sha256, &cancel, |p| last = p).unwrap();
        assert_eq!(last.bytes_done, (CHUNK_SIZE + 100) as u64);
        assert_eq!(last.bytes_total, (CHUNK_SIZE + 100) as u64);
    }

    #[test]
    fn cancellation_stops_hashing() {
        let bytes = pseudo_random_bytes(CHUNK_SIZE * 3);
        let f = write_temp(&bytes);
        let cancel = AtomicBool::new(true);
        let result = hash_file(f.path(), Algorithm::Sha256, &cancel, |_| {});
        assert!(matches!(result, Err(HashError::Canceled)));
    }
}
