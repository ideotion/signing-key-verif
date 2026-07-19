//! Batch tab (Section 5.5): hash every file in a folder, or verify every
//! entry listed in a checksum file.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crate::hashing::{self, Algorithm};
use crate::sums;

/// What one row in the Batch tab's table found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchStatus {
    /// Folder mode: the file was hashed; there is nothing to compare it
    /// against, so this is simply the result.
    Computed { hex: String },
    /// Checksum-file mode: the entry's digest matched.
    Verified,
    /// Checksum-file mode: the entry's digest did not match, or the file
    /// could not be read.
    Failed { reason: String },
    /// Checksum-file mode: the list names a file that isn't on disk.
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRow {
    pub file: PathBuf,
    pub algorithm: Option<Algorithm>,
    pub status: BatchStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchSummary {
    pub computed: usize,
    pub verified: usize,
    pub failed: usize,
    pub missing: usize,
}

impl BatchSummary {
    fn record(&mut self, status: &BatchStatus) {
        match status {
            BatchStatus::Computed { .. } => self.computed += 1,
            BatchStatus::Verified => self.verified += 1,
            BatchStatus::Failed { .. } => self.failed += 1,
            BatchStatus::Missing => self.missing += 1,
        }
    }
}

/// Progress through a batch run: how many of the (already-known) total
/// entries have been processed so far.
#[derive(Debug, Clone, Copy)]
pub struct BatchProgress {
    pub done: usize,
    pub total: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum BatchError {
    #[error("could not read \"{path}\": {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    SumsParse(#[from] sums::SumsParseError),
}

/// Hashes every file directly inside `dir` (or, with `recurse`, every file
/// in every subdirectory too), non-recursively by default (Section 5.5).
pub fn hash_folder(
    dir: &Path,
    algorithm: Algorithm,
    recurse: bool,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(BatchProgress),
) -> Result<(Vec<BatchRow>, BatchSummary), BatchError> {
    let mut walker = walkdir::WalkDir::new(dir).min_depth(1);
    if !recurse {
        walker = walker.max_depth(1);
    }
    let files: Vec<PathBuf> = walker
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.path().to_path_buf())
        .collect();

    let total = files.len();
    let mut rows = Vec::with_capacity(total);
    let mut summary = BatchSummary::default();

    for (done, file) in files.into_iter().enumerate() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let status = match hashing::hash_file(&file, algorithm, cancel, |_| {}) {
            Ok(hex) => BatchStatus::Computed { hex },
            Err(e) => BatchStatus::Failed {
                reason: e.to_string(),
            },
        };
        summary.record(&status);
        rows.push(BatchRow {
            file,
            algorithm: Some(algorithm),
            status,
        });
        on_progress(BatchProgress {
            done: done + 1,
            total,
        });
    }

    sort_failures_first(&mut rows);
    Ok((rows, summary))
}

/// Verifies every entry in a checksum file against the files beside it
/// (Section 5.5).
pub fn verify_checksum_file(
    sums_path: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(BatchProgress),
) -> Result<(Vec<BatchRow>, BatchSummary), BatchError> {
    let content = std::fs::read_to_string(sums_path).map_err(|source| BatchError::Io {
        path: sums_path.to_path_buf(),
        source,
    })?;
    let parsed = sums::parse_sums(&content)?;
    let dir = sums_path.parent().unwrap_or_else(|| Path::new("."));

    let total = parsed.entries.len();
    let mut rows = Vec::with_capacity(total);
    let mut summary = BatchSummary::default();

    for (done, entry) in parsed.entries.iter().enumerate() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let file = dir.join(&entry.filename);
        let status = if !file.is_file() {
            BatchStatus::Missing
        } else {
            match hashing::hash_file_multi(&file, &entry.candidates, cancel, |_| {}) {
                Ok(hashes) => {
                    let matched = entry.candidates.iter().any(|a| {
                        hashes
                            .get(a)
                            .is_some_and(|h| h.eq_ignore_ascii_case(&entry.hex))
                    });
                    if matched {
                        BatchStatus::Verified
                    } else {
                        BatchStatus::Failed {
                            reason: "checksum does not match".to_string(),
                        }
                    }
                }
                Err(e) => BatchStatus::Failed {
                    reason: e.to_string(),
                },
            }
        };
        summary.record(&status);
        rows.push(BatchRow {
            file,
            algorithm: entry.candidates.first().copied(),
            status,
        });
        on_progress(BatchProgress {
            done: done + 1,
            total,
        });
    }

    sort_failures_first(&mut rows);
    Ok((rows, summary))
}

/// Failures sort to the top (Section 5.5), then missing, then everything
/// else, each group keeping its original order.
fn sort_failures_first(rows: &mut [BatchRow]) {
    rows.sort_by_key(|row| match row.status {
        BatchStatus::Failed { .. } => 0,
        BatchStatus::Missing => 1,
        BatchStatus::Verified => 2,
        BatchStatus::Computed { .. } => 2,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;

    #[test]
    fn hash_folder_non_recursive_by_default() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        std::fs::write(dir.path().join("b.txt"), b"b").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("c.txt"), b"c").unwrap();
        let cancel = AtomicBool::new(false);

        let (rows, summary) =
            hash_folder(dir.path(), Algorithm::Sha256, false, &cancel, |_| {}).unwrap();

        assert_eq!(rows.len(), 2);
        assert_eq!(summary.computed, 2);
        assert!(
            rows.iter()
                .all(|r| matches!(r.status, BatchStatus::Computed { .. }))
        );
    }

    #[test]
    fn hash_folder_recurses_when_asked() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("c.txt"), b"c").unwrap();
        let cancel = AtomicBool::new(false);

        let (rows, summary) =
            hash_folder(dir.path(), Algorithm::Sha256, true, &cancel, |_| {}).unwrap();

        assert_eq!(rows.len(), 2);
        assert_eq!(summary.computed, 2);
    }

    #[test]
    fn verify_checksum_file_reports_verified_failed_missing() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("good.txt"), b"good content").unwrap();
        std::fs::write(dir.path().join("bad.txt"), b"tampered content").unwrap();
        let good_hex = hashing::hash_file(
            &dir.path().join("good.txt"),
            Algorithm::Sha256,
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let sums_content = format!(
            "{good_hex} *good.txt\n{} *bad.txt\n{} *missing.txt\n",
            "0".repeat(64),
            "1".repeat(64)
        );
        let sums_path = dir.path().join("SHA256SUMS");
        std::fs::write(&sums_path, sums_content).unwrap();
        let cancel = AtomicBool::new(false);

        let (rows, summary) = verify_checksum_file(&sums_path, &cancel, |_| {}).unwrap();

        assert_eq!(rows.len(), 3);
        assert_eq!(summary.verified, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.missing, 1);
        // Failures sort to the top.
        assert!(matches!(rows[0].status, BatchStatus::Failed { .. }));
    }

    #[test]
    fn verify_checksum_file_rejects_garbage() {
        let dir = TempDir::new().unwrap();
        let sums_path = dir.path().join("not-a-sums-file.txt");
        std::fs::write(&sums_path, "just some prose, no checksums here").unwrap();
        let cancel = AtomicBool::new(false);

        let result = verify_checksum_file(&sums_path, &cancel, |_| {});
        assert!(matches!(result, Err(BatchError::SumsParse(_))));
    }

    #[test]
    fn cancellation_stops_partway_through() {
        let dir = TempDir::new().unwrap();
        for i in 0..5 {
            std::fs::write(dir.path().join(format!("f{i}.txt")), format!("content {i}")).unwrap();
        }
        let cancel = AtomicBool::new(true);

        let (rows, _summary) =
            hash_folder(dir.path(), Algorithm::Sha256, false, &cancel, |_| {}).unwrap();
        assert!(rows.is_empty());
    }
}
