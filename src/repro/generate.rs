use std::path::Path;

use crate::contracts::repro::{FailureSignature, GeneratedFile};
use crate::repro::{
    MAX_GENERATED_FILE_BYTES,
    error::ReproError,
    signature::{failure_literal, validate_signature},
};

/// Generates a dependency-free Rust integration test whose only artifact-derived
/// text is a compact JSON literal inside a Rust raw string.
pub fn failing_test_file(signature: &FailureSignature) -> Result<GeneratedFile, ReproError> {
    validate_signature(signature)?;
    let suffix = &signature.stable_sha256[..16];
    let path = format!("tests/repro_{suffix}.rs");
    let json = failure_literal(signature)?;
    let literal = raw_json_literal(&json);
    let content = format!(
        "#![forbid(unsafe_code)]\n\n\
         const FAILURE_JSON: &str = {literal};\n\n\
         #[test]\n\
         fn repro_{suffix}() {{\n\
             panic!(\"{{}}\", FAILURE_JSON);\n\
         }}\n"
    );
    if content.len() > MAX_GENERATED_FILE_BYTES {
        return Err(ReproError::GeneratedFileTooLarge);
    }
    Ok(GeneratedFile { path, content })
}

pub(crate) fn validate_relative_path(path: &str) -> Result<(), ReproError> {
    if path.is_empty()
        || path.len() > 4096
        || path.contains('\\')
        || path.contains(':')
        || path
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
        || path.split('/').any(|part| {
            part.is_empty()
                || part == "."
                || part == ".."
                || part.ends_with(' ')
                || part.ends_with('.')
        })
        || path.split('/').any(is_windows_device_name)
    {
        return Err(ReproError::InvalidGeneratedPath);
    }
    if Path::new(path).is_absolute() {
        return Err(ReproError::InvalidGeneratedPath);
    }
    Ok(())
}

fn is_windows_device_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or_default();
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn raw_json_literal(json: &str) -> String {
    let bytes = json.as_bytes();
    let mut required_hashes = 1;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'"' {
            continue;
        }
        let mut following = 0;
        for next in &bytes[index + 1..] {
            if *next != b'#' {
                break;
            }
            following += 1;
        }
        required_hashes = required_hashes.max(following + 1);
    }
    let hashes = "#".repeat(required_hashes);
    format!("r{hashes}\"{json}\"{hashes}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repro::hash::is_sha256_hex;
    use crate::repro::signature::{FailureObservation, signature_from_observation};

    #[test]
    fn generated_test_has_a_contained_path_and_json_literal() {
        let signature = signature_from_observation(&FailureObservation {
            exception_type: None,
            message: "artifact \"# text \\ control\n".to_owned(),
            stack_frames: Vec::new(),
        })
        .expect("signature");
        let file = failing_test_file(&signature).expect("generated file");
        assert!(file.path.starts_with("tests/repro_"));
        assert!(file.content.contains("const FAILURE_JSON"));
        assert!(file.content.contains("panic!"));
        assert!(is_sha256_hex(&signature.stable_sha256));
    }

    #[test]
    fn path_boundary_rejects_escape_forms() {
        for path in [
            "",
            "/absolute.rs",
            "../escape.rs",
            "a/../b.rs",
            "C:\\x.rs",
            "a\\b.rs",
        ] {
            assert!(
                validate_relative_path(path).is_err(),
                "path must reject: {path}"
            );
        }
        assert!(validate_relative_path("tests/repro.rs").is_ok());
    }
}
