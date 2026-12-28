//! Path safety for archive entry names.
//!
//! Archive entry names come from untrusted binary data; a crafted archive
//! must not be able to write outside the output directory. This is the
//! same class of guard VNTools-rs ships (`safe_member_path` /
//! `is_windows_device_name` in `vntools-cli/src/main.rs`), restricted for
//! the MVP to: reject empty, absolute, `..`-traversal and control-character
//! names, and normalize separators to the host convention.

use std::path::{Component, Path, PathBuf};

use crate::SafePathError;

/// Validate an archive entry name and turn it into a safe relative path.
///
/// Rules:
/// * must be non-empty and UTF-8,
/// * backslashes are treated as separators (VN archives are Windows-born),
/// * absolute paths and any `..` component are rejected,
/// * NUL and C0 control characters are rejected (invalid on Windows/NTFS
///   and a common corruption tell),
/// * the result is relative and always uses the host separator.
pub fn safe_entry_path(name: &str) -> std::result::Result<PathBuf, SafePathError> {
    if name.is_empty() {
        return Err(SafePathError::Empty);
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SafePathError::ControlChars(name.to_string()));
    }
    // Windows archives store paths with `\`; treat both separators alike.
    let normalized = name.replace('\\', "/");
    // Windows drive-absolute names ("C:/Windows/evil") are not caught by
    // `Path::is_absolute()` on POSIX hosts, so check for the drive prefix
    // explicitly (VNTools-rs guards the same case via `is_windows_device_name`).
    if normalized.len() >= 2 {
        let b = normalized.as_bytes();
        if b[1] == b':' && b[0].is_ascii_alphabetic() {
            return Err(SafePathError::Absolute(name.to_string()));
        }
    }
    let path = Path::new(&normalized);
    if path.is_absolute() {
        return Err(SafePathError::Absolute(name.to_string()));
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => continue, // `.` is harmless, drop it
            Component::ParentDir => return Err(SafePathError::Traversal(name.to_string())),
            _ => return Err(SafePathError::Absolute(name.to_string())),
        }
    }
    if out.as_os_str().is_empty() {
        return Err(SafePathError::Empty);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_names() {
        assert_eq!(
            safe_entry_path("bg/image.jpg").unwrap(),
            PathBuf::from("bg/image.jpg")
        );
        assert_eq!(
            safe_entry_path("bg\\image.jpg").unwrap(),
            PathBuf::from("bg/image.jpg")
        );
        assert_eq!(safe_entry_path("./a.png").unwrap(), PathBuf::from("a.png"));
    }

    #[test]
    fn rejects_traversal() {
        assert!(safe_entry_path("../evil.txt").is_err());
        assert!(safe_entry_path("a/../../evil.txt").is_err());
        assert!(safe_entry_path("..\\evil.txt").is_err());
    }

    #[test]
    fn rejects_absolute_and_control() {
        assert!(safe_entry_path("/etc/passwd").is_err());
        assert!(safe_entry_path("C:\\Windows\\evil").is_err());
        assert!(safe_entry_path("bad\u{0}name").is_err());
        assert!(safe_entry_path("").is_err());
    }
}
