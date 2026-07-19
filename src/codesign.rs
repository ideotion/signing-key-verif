//! Native code-signing checks (Section 5.4). Thin subprocess adapters,
//! selected at runtime via [`std::env::consts::OS`] — never `cfg`-gated
//! platform code or platform-only crates (Section 2.8), so this module
//! compiles the same on every OS. Only the branch matching the OS actually
//! running ever executes a subprocess; the other two can only be exercised
//! here against fixture strings (see the parsing-only tests, and TODO.md for
//! what still needs a human on the real OS).

use std::path::Path;
use std::process::Command;

/// The result of checking one file's native signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodesignResult {
    /// Signed, and the signature checks out.
    Verified { signer: Option<String> },
    /// No signature was present at all.
    NotSigned,
    /// A signature was present but did not check out (tampered content, a
    /// broken signature blob, or similar).
    Invalid { reason: String },
    /// This OS/file type has no applicable check, or the required tool isn't
    /// installed. Always a kindly phrased explanation, never a raw error
    /// (Section 5.4).
    Unavailable { reason: String },
}

/// Checks `path`'s native signature using whichever adapter matches the
/// operating system this binary is actually running on.
pub fn check_signature(path: &Path) -> CodesignResult {
    match std::env::consts::OS {
        "macos" => check_macos(path),
        "windows" => check_windows(path),
        "linux" => check_linux(path),
        other => CodesignResult::Unavailable {
            reason: format!("Native code-signing checks are not available on {other}."),
        },
    }
}

// ---------------------------------------------------------------------
// macOS: `codesign --verify --deep --strict --verbose=2`, plus `spctl
// --assess` for .app bundles. Diagnostics are printed to stderr; codesign
// uses exit code 1 for both "unsigned" and "invalid" (Section research:
// Apple does not distinguish these by exit code), so the stderr text itself
// has to be matched.
// ---------------------------------------------------------------------

fn check_macos(path: &Path) -> CodesignResult {
    let output = match Command::new("codesign")
        .args(["--verify", "--deep", "--strict", "--verbose=2"])
        .arg(path)
        .output()
    {
        Ok(output) => output,
        Err(e) => {
            return CodesignResult::Unavailable {
                reason: format!("could not run codesign: {e}"),
            };
        }
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_codesign_output(output.status.code(), &stderr)
}

/// Pure parsing of `codesign`'s output, so this can be unit-tested with
/// fixture strings without a Mac. Real wording confirmed against
/// widely-corroborated real-world `codesign` output (Apple does not
/// document the exact stderr strings verbatim — see DECISIONS.md).
fn parse_codesign_output(exit_code: Option<i32>, stderr: &str) -> CodesignResult {
    if exit_code == Some(0) {
        return CodesignResult::Verified { signer: None };
    }
    if stderr.contains("code object is not signed at all") {
        return CodesignResult::NotSigned;
    }
    if stderr.contains("a sealed resource is missing or invalid")
        || stderr.contains("invalid signature (code or signature have been modified)")
    {
        return CodesignResult::Invalid {
            reason: stderr.trim().to_string(),
        };
    }
    CodesignResult::Unavailable {
        reason: format!(
            "codesign produced an unrecognized result: {}",
            stderr.trim()
        ),
    }
}

// ---------------------------------------------------------------------
// Windows: `powershell -NoProfile -Command "Get-AuthenticodeSignature
// -LiteralPath <path> | ConvertTo-Json"`. `.Status` is a
// `System.Management.Automation.SignatureStatus` enum (Microsoft Learn):
// Valid=0, UnknownError=1, NotSigned=2, HashMismatch=3, NotTrusted=4,
// NotSupportedFileFormat=5, Incompatible=6. ConvertTo-Json renders the enum
// by name, e.g. "Valid".
// ---------------------------------------------------------------------

fn check_windows(path: &Path) -> CodesignResult {
    let path_str = path.to_string_lossy();
    // The path is passed as a single argument to -Command; PowerShell's own
    // quoting inside the string, not shell interpolation, keeps this safe
    // from injection (Command::arg still passes it as one argv element).
    let script = format!(
        "Get-AuthenticodeSignature -LiteralPath '{}' | ConvertTo-Json",
        path_str.replace('\'', "''")
    );
    let output = match Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
    {
        Ok(output) => output,
        Err(e) => {
            return CodesignResult::Unavailable {
                reason: format!("could not run PowerShell: {e}"),
            };
        }
    };
    if !output.status.success() {
        return CodesignResult::Unavailable {
            reason: "PowerShell could not check this file's signature.".to_string(),
        };
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_authenticode_json(&stdout)
}

/// Pure parsing of `Get-AuthenticodeSignature`'s JSON, testable with fixture
/// strings without Windows.
fn parse_authenticode_json(json: &str) -> CodesignResult {
    let parsed: serde_json::Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return CodesignResult::Unavailable {
                reason: format!("could not understand PowerShell's output: {e}"),
            };
        }
    };
    let status = parsed.get("Status").and_then(|v| v.as_str()).unwrap_or("");
    let signer = parsed
        .get("SignerCertificate")
        .and_then(|v| v.get("Subject"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    match status {
        "Valid" => CodesignResult::Verified { signer },
        "NotSigned" => CodesignResult::NotSigned,
        "HashMismatch" => CodesignResult::Invalid {
            reason: "the file's contents do not match its signature".to_string(),
        },
        "NotTrusted" => CodesignResult::Invalid {
            reason: "the signature does not chain to a trusted certificate".to_string(),
        },
        "NotSupportedFileFormat" | "Incompatible" => CodesignResult::Unavailable {
            reason: "this file type cannot be signature-checked on Windows".to_string(),
        },
        "" => CodesignResult::Unavailable {
            reason: "PowerShell returned an unrecognized signature status".to_string(),
        },
        other => CodesignResult::Invalid {
            reason: format!("signature status: {other}"),
        },
    }
}

// ---------------------------------------------------------------------
// Linux: no universal executable-signing scheme exists. The one concrete
// case EasyKeyzy can check is RPM package signatures via `rpm -K`, when the
// `rpm` binary happens to be installed (Section 5.4).
// ---------------------------------------------------------------------

fn check_linux(path: &Path) -> CodesignResult {
    let is_rpm = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rpm"));
    if !is_rpm {
        return CodesignResult::Unavailable {
            reason: "Linux has no universal executable-signing scheme. Use the checksum \
                     and PGP signature checks on the Verify tab instead."
                .to_string(),
        };
    }
    if which("rpm").is_none() {
        return CodesignResult::Unavailable {
            reason: "the \"rpm\" tool is not installed, so this .rpm's signature cannot be \
                     checked here. Use the checksum and PGP signature checks instead."
                .to_string(),
        };
    }
    let output = match Command::new("rpm").arg("-K").arg(path).output() {
        Ok(output) => output,
        Err(e) => {
            return CodesignResult::Unavailable {
                reason: format!("could not run rpm: {e}"),
            };
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_rpm_k_output(&stdout)
}

/// Pure parsing of `rpm -K`'s stdout, e.g.
/// `package.rpm: digests signatures OK` or
/// `package.rpm: digests SIGNATURES NOT OK`.
fn parse_rpm_k_output(stdout: &str) -> CodesignResult {
    let lower = stdout.to_ascii_lowercase();
    if lower.contains("signatures ok") || lower.contains("digests ok") {
        CodesignResult::Verified { signer: None }
    } else if lower.contains("not ok") || lower.contains("nokey") || lower.contains("bad") {
        CodesignResult::Invalid {
            reason: stdout.trim().to_string(),
        }
    } else {
        CodesignResult::Unavailable {
            reason: format!("rpm produced an unrecognized result: {}", stdout.trim()),
        }
    }
}

fn which(program: &str) -> Option<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- macOS parsing fixtures ---
    // Exact wording confirmed via web research against widely-corroborated
    // real-world codesign output (Apple's own docs describe behavior, not
    // verbatim strings) — see DECISIONS.md.

    #[test]
    fn macos_valid_signature() {
        let result = parse_codesign_output(Some(0), "");
        assert_eq!(result, CodesignResult::Verified { signer: None });
    }

    #[test]
    fn macos_unsigned() {
        let stderr = "/path/to/App.app: code object is not signed at all\n";
        let result = parse_codesign_output(Some(1), stderr);
        assert_eq!(result, CodesignResult::NotSigned);
    }

    #[test]
    fn macos_tampered_sealed_resource() {
        let stderr = "/path/to/App.app: a sealed resource is missing or invalid\n\
                      file added: /path/to/App.app/Contents/MacOS/extra\n";
        let result = parse_codesign_output(Some(1), stderr);
        assert!(matches!(result, CodesignResult::Invalid { .. }));
    }

    #[test]
    fn macos_invalid_signature_blob() {
        let stderr = "/path/to/App.app: invalid signature (code or signature have been modified)\n";
        let result = parse_codesign_output(Some(1), stderr);
        assert!(matches!(result, CodesignResult::Invalid { .. }));
    }

    #[test]
    fn macos_unrecognized_output_is_unavailable_not_a_crash() {
        let result = parse_codesign_output(Some(1), "something codesign has never printed before");
        assert!(matches!(result, CodesignResult::Unavailable { .. }));
    }

    // --- Windows parsing fixtures ---
    // SignatureStatus enum confirmed from Microsoft Learn documentation —
    // see DECISIONS.md.

    #[test]
    fn windows_valid_signature() {
        let json = r#"{
            "SignerCertificate": {"Subject": "CN=Contoso, O=Contoso Corp, C=US"},
            "Status": "Valid",
            "StatusMessage": "Signature verified."
        }"#;
        let result = parse_authenticode_json(json);
        assert_eq!(
            result,
            CodesignResult::Verified {
                signer: Some("CN=Contoso, O=Contoso Corp, C=US".to_string())
            }
        );
    }

    #[test]
    fn windows_not_signed() {
        let json = r#"{"SignerCertificate": null, "Status": "NotSigned"}"#;
        let result = parse_authenticode_json(json);
        assert_eq!(result, CodesignResult::NotSigned);
    }

    #[test]
    fn windows_hash_mismatch_is_invalid() {
        let json = r#"{"SignerCertificate": null, "Status": "HashMismatch"}"#;
        let result = parse_authenticode_json(json);
        assert!(matches!(result, CodesignResult::Invalid { .. }));
    }

    #[test]
    fn windows_not_trusted_is_invalid() {
        let json = r#"{"SignerCertificate": {"Subject": "CN=Someone"}, "Status": "NotTrusted"}"#;
        let result = parse_authenticode_json(json);
        assert!(matches!(result, CodesignResult::Invalid { .. }));
    }

    #[test]
    fn windows_unsupported_file_format_is_unavailable() {
        let json = r#"{"SignerCertificate": null, "Status": "NotSupportedFileFormat"}"#;
        let result = parse_authenticode_json(json);
        assert!(matches!(result, CodesignResult::Unavailable { .. }));
    }

    #[test]
    fn windows_malformed_json_is_unavailable_not_a_crash() {
        let result = parse_authenticode_json("not json at all");
        assert!(matches!(result, CodesignResult::Unavailable { .. }));
    }

    // --- Linux (rpm -K) parsing fixtures — this is the one adapter
    // actually runnable and end-to-end-testable in this environment. ---

    #[test]
    fn rpm_signatures_ok() {
        let result = parse_rpm_k_output("package-1.0.rpm: digests signatures OK\n");
        assert_eq!(result, CodesignResult::Verified { signer: None });
    }

    #[test]
    fn rpm_signatures_not_ok() {
        let result = parse_rpm_k_output("package-1.0.rpm: digests SIGNATURES NOT OK\n");
        assert!(matches!(result, CodesignResult::Invalid { .. }));
    }

    #[test]
    fn rpm_unrecognized_output_is_unavailable() {
        let result = parse_rpm_k_output("some future rpm output format\n");
        assert!(matches!(result, CodesignResult::Unavailable { .. }));
    }

    #[test]
    fn non_rpm_file_on_linux_is_unavailable_with_guidance() {
        let result = check_linux(Path::new("/tmp/some-binary"));
        match result {
            CodesignResult::Unavailable { reason } => {
                assert!(reason.contains("checksum"));
                assert!(reason.contains("PGP"));
            }
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    #[test]
    fn dispatch_reaches_the_linux_adapter_on_this_machine() {
        // This test only asserts something meaningful when actually run on
        // Linux (which is the only OS this session can execute on); on
        // other OSes it would exercise a different branch entirely.
        if std::env::consts::OS == "linux" {
            let result = check_signature(Path::new("/tmp/does-not-matter.txt"));
            assert!(matches!(result, CodesignResult::Unavailable { .. }));
        }
    }
}
