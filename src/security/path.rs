#![forbid(unsafe_code)]

//! Capability-rooted path containment.
//!
//! One `cap_std::fs::Dir` is rooted at a 0700 workspace. `AmbientAuthority`
//! is obtained exactly once in `Workspace::open` and is never passed below
//! that constructor. Every path-valued CLI/MCP argument is checked with the
//! same `contain` guard. Absolute paths, `..`, UNC/`\\?\`, drive letters,
//! device names, trailing dot/space, NTFS ADS, symlinks, archive link
//! entries, and canonicalization outside the root are rejected.

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use cap_std::fs::{Dir, DirBuilder};

use crate::security::error::{SecurityError, SecurityResult};
use crate::security::limits::{CAPTURED_BYTES, WORKSPACE_MODE};

#[cfg(unix)]
use cap_std::fs::DirBuilderExt as CapDirBuilderExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as StdDirBuilderExt, PermissionsExt};

/// A path that has passed every containment check and is safe to hand to the
/// capability `Dir`. It is always relative and contains only normal components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainedPath {
    relative: PathBuf,
}

impl ContainedPath {
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.relative
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.relative.to_str().unwrap_or("")
    }
}

/// The single capability root for a session workspace.
pub struct Workspace {
    dir: Dir,
    root: PathBuf,
}

fn is_device_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if let Some(rest) = upper.strip_prefix("COM") {
        if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() && rest != "0" {
            return true;
        }
    }
    if let Some(rest) = upper.strip_prefix("LPT") {
        if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() && rest != "0" {
            return true;
        }
    }
    false
}

impl Workspace {
    /// Open (and, if needed, create with mode 0700) a trusted absolute root.
    /// This is the only place `AmbientAuthority` is obtained.
    pub fn open(root: &Path) -> SecurityResult<Self> {
        if !root.is_absolute() {
            return Err(SecurityError::PathRejected(
                "workspace root must be absolute",
            ));
        }
        if root.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(SecurityError::PathRejected("workspace root contains .."));
        }
        let existing = match std::fs::symlink_metadata(root) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        if existing.is_some_and(|meta| meta.file_type().is_symlink()) {
            return Err(SecurityError::PathRejected("workspace root is a symlink"));
        }

        #[cfg(unix)]
        {
            // The trusted ambient root is created once at this boundary using
            // std::fs::DirBuilder; cap_std::fs::DirBuilder is options only and
            // intentionally has no create() method (cap-std 3.4.6 source).
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            StdDirBuilderExt::mode(&mut builder, WORKSPACE_MODE);
            builder.create(root)?;
            let mode = std::fs::metadata(root)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(SecurityError::PathRejected(
                    "workspace root is group/world accessible",
                ));
            }
        }
        #[cfg(not(unix))]
        {
            // 0700 is advisory on Windows; equivalent icacls is asserted by CI.
            debug_assert_eq!(WORKSPACE_MODE, 0o700);
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            builder.create(root)?;
        }

        // open_ambient_dir is directory-only; a non-directory root fails here.
        let dir = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
        Ok(Self {
            dir,
            root: root.to_path_buf(),
        })
    }

    /// The capability root. Never expose a bearer of `AmbientAuthority`.
    #[must_use]
    pub fn dir(&self) -> &Dir {
        &self.dir
    }

    /// The absolute root path (metadata only; not a capability).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Apply the full containment guard to a relative path or CLI/MCP argument.
    pub fn contain(&self, value: &str) -> SecurityResult<ContainedPath> {
        if value.is_empty() {
            return Err(SecurityError::PathRejected("empty path"));
        }
        if value.contains('\0') {
            return Err(SecurityError::PathRejected("NUL byte in path"));
        }
        if value.starts_with("\\\\") || value.starts_with("//") {
            return Err(SecurityError::PathRejected("UNC or \\\\?\\ path"));
        }
        let bytes = value.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(SecurityError::PathRejected("drive-letter path"));
        }

        // Normalize Windows separators only after rejecting UNC/device prefixes.
        let normalized = value.replace('\\', "/");
        let path = Path::new(&normalized);
        if path.is_absolute() {
            return Err(SecurityError::PathRejected("absolute path"));
        }

        let mut relative = PathBuf::new();
        for component in path.components() {
            let Component::Normal(part) = component else {
                return Err(SecurityError::PathRejected("non-normal path component"));
            };
            let part = part
                .to_str()
                .ok_or(SecurityError::PathRejected("non-UTF-8 path"))?;
            if part.contains(':') {
                return Err(SecurityError::PathRejected("NTFS alternate data stream"));
            }
            if part.ends_with('.') || part.ends_with(' ') {
                return Err(SecurityError::PathRejected("trailing dot or space"));
            }
            if is_device_name(part) {
                return Err(SecurityError::PathRejected("reserved device name"));
            }
            relative.push(part);

            // No symlink may appear anywhere in the resolved prefix.
            if let Ok(meta) = self.dir.symlink_metadata(&relative) {
                if meta.is_symlink() {
                    return Err(SecurityError::PathRejected("symlink in path prefix"));
                }
            }
            if self.dir.read_link(&relative).is_ok() {
                return Err(SecurityError::PathRejected("symlink in path prefix"));
            }
        }

        // Canonicalization must not escape the root. A missing leaf is fine
        // because the symlink check above already covered existing prefixes.
        match self.dir.canonicalize(&relative) {
            Ok(canonical) => {
                if canonical
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
                {
                    return Err(SecurityError::PathRejected("canonicalization escaped root"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        Ok(ContainedPath { relative })
    }

    /// Alias making it explicit that every CLI/MCP path argument uses this guard.
    pub fn contain_arg(&self, value: &str) -> SecurityResult<ContainedPath> {
        self.contain(value)
    }

    /// Open a contained subdirectory.
    pub fn open_dir(&self, path: &ContainedPath) -> SecurityResult<Dir> {
        Ok(self.dir.open_dir(path.as_path())?)
    }

    /// Create a contained directory tree with the frozen 0700 mode.
    pub fn create_dir_all(&self, path: &ContainedPath) -> SecurityResult<()> {
        // Correct capability-rooted creation API in cap-std 3.4.6:
        // Dir::create_dir_with(relative_path, &DirBuilder). The path has
        // already passed `contain`, and the operation is performed through
        // this Dir, never through ambient authority.
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        CapDirBuilderExt::mode(&mut builder, WORKSPACE_MODE);
        self.dir.create_dir_with(path.as_path(), &builder)?;
        Ok(())
    }

    /// Read a contained file with a hard capture cap; returns `(bytes, truncated)`.
    pub fn read_capped(&self, path: &ContainedPath) -> SecurityResult<(Vec<u8>, bool)> {
        let file = self.dir.open(path.as_path())?;
        let mut reader = file.take(CAPTURED_BYTES.saturating_add(1));
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        let truncated = bytes.len() as u64 > CAPTURED_BYTES;
        if truncated {
            bytes.truncate(CAPTURED_BYTES as usize);
        }
        Ok((bytes, truncated))
    }

    /// Write a contained file (only after `contain` has rejected links/escapes).
    pub fn write(&self, path: &ContainedPath, bytes: &[u8]) -> SecurityResult<()> {
        let mut file = self.dir.create(path.as_path())?;
        file.write_all(bytes)?;
        Ok(())
    }
}

/// Archive adapters must call this for every link-type entry before extraction.
pub fn reject_archive_link(is_link: bool) -> SecurityResult<()> {
    if is_link {
        Err(SecurityError::PathRejected("archive link entry rejected"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names_are_rejected() {
        assert!(is_device_name("CON"));
        assert!(is_device_name("com1.txt"));
        assert!(is_device_name("LPT9"));
        assert!(!is_device_name("console.log"));
        assert!(!is_device_name("com10"));
    }
}
