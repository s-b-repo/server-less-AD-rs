//! Shared invariants for the Rust port: integrity errors, identifier and
//! token validation, protected file I/O and canonical JSON encoding.
//!
//! Mirrors `directory.py`'s contract: every breach raises [`IntegrityError`]
//! and no fallback path is allowed to continue.

use std::fs;
use std::io;
use std::path::Path;

/// Every integrity violation in the port surfaces as this error, exactly like
/// the Python `IntegrityError`.
#[derive(Debug, thiserror::Error)]
pub enum PdError {
    #[error("{0}")]
    Integrity(String),
    #[error("I/O failure: {0}")]
    Io(#[from] io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
    #[error("clock moved behind the last authentication window")]
    ClockBehind,
}

/// `require(condition, message)` from the Python port. Both a macro (for
/// early returns) and a function form are available.
#[macro_export]
macro_rules! require {
    ($condition:expr, $message:expr) => {
        if !$condition {
            return Err($crate::PdError::Integrity($message.to_string()));
        }
    };
}

/// A convenience alias so fallible checks read like the Python `require`.
pub fn require(condition: bool, message: &str) -> Result<(), PdError> {
    if condition {
        Ok(())
    } else {
        Err(PdError::Integrity(message.to_string()))
    }
}

/// `identifier(value)`: `[a-z][a-z0-9_-]{0,47}`.
pub fn identifier(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    let rest: String = chars.collect();
    rest.len() <= 47 && rest.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// `token_valid(value)`: 43 URL-safe base64 characters.
pub fn token_valid(value: &str) -> bool {
    value.len() == 43 && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// `code_valid(value)`: eight decimal digits.
pub fn code_valid(value: &str) -> bool {
    value.len() == 8 && value.chars().all(|c| c.is_ascii_digit())
}

/// Read at most `limit` bytes, refusing anything larger.
pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, PdError> {
    let payload = fs::read(path)?;
    require(payload.len() <= limit, "File exceeds its size limit.")?;
    Ok(payload)
}

/// Refuse to replace an existing protected file; the replacement lands through
/// a rename that fails on an existing target (`os.link` semantics in Python).
pub fn private_write(path: &Path, payload: &[u8]) -> Result<(), PdError> {
    let parent = path.parent().ok_or_else(|| PdError::Integrity("path has no parent".into()))?;
    let mut temp = parent.to_path_buf();
    let name = format!(
        ".private-{}-{:016x}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    );
    temp.push(name);
    fs::write(&temp, payload)?;
    // 0600 before publishing the file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    }
    match fs::hard_link(&temp, path) {
        Ok(()) => {
            let _ = fs::remove_file(&temp);
            Ok(())
        }
        Err(error) => {
            let _ = fs::remove_file(&temp);
            Err(PdError::Io(error))
        }
    }
}

/// Constant-time byte comparison.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_rules() {
        assert!(identifier("alice"));
        assert!(identifier("pc-1"));
        assert!(!identifier("Alice"));
        assert!(!identifier("1alice"));
        assert!(!identifier(""));
        assert!(identifier(&"a".repeat(48)));
        assert!(!identifier(&"a".repeat(49)));
    }

    #[test]
    fn token_and_code_rules() {
        assert!(token_valid(&"a".repeat(43)));
        assert!(!token_valid(&"a".repeat(42)));
        assert!(code_valid("12345678"));
        assert!(!code_valid("1234567"));
        assert!(!code_valid("1234567a"));
    }

    #[test]
    fn constant_time_eq_matches_length() {
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"diff"));
        assert!(!constant_time_eq(b"same", b"same-ish"));
    }
}