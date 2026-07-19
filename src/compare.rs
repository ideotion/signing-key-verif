//! Compare tab (Section 5.6): are two files identical? Sizes differ is an
//! immediate answer; same size means streaming SHA-256 over both, in
//! parallel, and comparing digests.

use std::path::Path;
use std::sync::atomic::AtomicBool;

use crate::hashing::{Algorithm, HashError, Progress, hash_file};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareOutcome {
    /// The fast path: sizes already differ, so the files cannot be identical.
    DifferentSizes {
        size_a: u64,
        size_b: u64,
    },
    Identical {
        sha256: String,
    },
    Different {
        sha256_a: String,
        sha256_b: String,
    },
}

/// Compares two files. Sizes are checked first as a fast path; if they
/// match, both files are streamed through SHA-256 concurrently on their own
/// threads. `on_progress_a`/`on_progress_b` are called from those threads.
pub fn compare_files(
    path_a: &Path,
    path_b: &Path,
    cancel: &AtomicBool,
    on_progress_a: impl Fn(Progress) + Send,
    on_progress_b: impl Fn(Progress) + Send,
) -> Result<CompareOutcome, HashError> {
    let size_a = std::fs::metadata(path_a)
        .map_err(|source| HashError::Io {
            path: path_a.to_path_buf(),
            source,
        })?
        .len();
    let size_b = std::fs::metadata(path_b)
        .map_err(|source| HashError::Io {
            path: path_b.to_path_buf(),
            source,
        })?
        .len();

    if size_a != size_b {
        return Ok(CompareOutcome::DifferentSizes { size_a, size_b });
    }

    let (hash_a, hash_b) = std::thread::scope(|scope| {
        let ta = scope.spawn(|| hash_file(path_a, Algorithm::Sha256, cancel, on_progress_a));
        let tb = scope.spawn(|| hash_file(path_b, Algorithm::Sha256, cancel, on_progress_b));
        (
            ta.join().expect("hashing thread for file A panicked"),
            tb.join().expect("hashing thread for file B panicked"),
        )
    });
    let hash_a = hash_a?;
    let hash_b = hash_b?;

    Ok(if hash_a == hash_b {
        CompareOutcome::Identical { sha256: hash_a }
    } else {
        CompareOutcome::Different {
            sha256_a: hash_a,
            sha256_b: hash_b,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tempfile::NamedTempFile;

    fn write_temp(bytes: &[u8]) -> NamedTempFile {
        use std::io::Write;
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(bytes).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn different_sizes_is_the_fast_path() {
        let a = write_temp(b"short");
        let b = write_temp(b"a good bit longer than that");
        let cancel = AtomicBool::new(false);

        let outcome = compare_files(a.path(), b.path(), &cancel, |_| {}, |_| {}).unwrap();
        assert_eq!(
            outcome,
            CompareOutcome::DifferentSizes {
                size_a: 5,
                size_b: 27
            }
        );
    }

    #[test]
    fn same_content_is_identical() {
        let a = write_temp(b"identical content");
        let b = write_temp(b"identical content");
        let cancel = AtomicBool::new(false);

        let outcome = compare_files(a.path(), b.path(), &cancel, |_| {}, |_| {}).unwrap();
        match outcome {
            CompareOutcome::Identical { sha256 } => assert_eq!(sha256.len(), 64),
            other => panic!("expected Identical, got {other:?}"),
        }
    }

    #[test]
    fn same_size_different_content_is_different() {
        let a = write_temp(b"aaaaaaaaaa");
        let b = write_temp(b"bbbbbbbbbb");
        let cancel = AtomicBool::new(false);

        let outcome = compare_files(a.path(), b.path(), &cancel, |_| {}, |_| {}).unwrap();
        match outcome {
            CompareOutcome::Different { sha256_a, sha256_b } => assert_ne!(sha256_a, sha256_b),
            other => panic!("expected Different, got {other:?}"),
        }
    }

    #[test]
    fn empty_files_are_identical() {
        let a = write_temp(b"");
        let b = write_temp(b"");
        let cancel = AtomicBool::new(false);

        let outcome = compare_files(a.path(), b.path(), &cancel, |_| {}, |_| {}).unwrap();
        assert!(matches!(outcome, CompareOutcome::Identical { .. }));
    }

    #[test]
    fn progress_is_reported_for_both_files() {
        let a = write_temp(b"some content for file a");
        let b = write_temp(b"some content for file b");
        let cancel = AtomicBool::new(false);
        let seen_a = std::sync::atomic::AtomicBool::new(false);
        let seen_b = std::sync::atomic::AtomicBool::new(false);

        compare_files(
            a.path(),
            b.path(),
            &cancel,
            |_| seen_a.store(true, std::sync::atomic::Ordering::Relaxed),
            |_| seen_b.store(true, std::sync::atomic::Ordering::Relaxed),
        )
        .unwrap();

        assert!(seen_a.load(std::sync::atomic::Ordering::Relaxed));
        assert!(seen_b.load(std::sync::atomic::Ordering::Relaxed));
    }
}
