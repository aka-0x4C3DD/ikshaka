//! Symlink-safe host filesystem guards (`O_NOFOLLOW` / Windows reparse-point checks)
//! for reading scratch artifacts and writing private local files.

use std::fs::{self, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::SandboxError;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Validates a relative path inside a sandbox root, rejecting empty paths, `.`-only paths,
/// absolute paths, `..`, Windows prefixes, and NUL/control bytes.
pub fn validate_sandbox_relative_path(rel_path: &Path) -> Result<PathBuf, SandboxError> {
    let raw = rel_path.as_os_str().to_string_lossy();
    if raw.is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(SandboxError::Validation {
            field: "rel_path".to_owned(),
            reason: "relative path must be non-empty and free of NUL/control bytes".to_owned(),
        });
    }

    let mut clean = PathBuf::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::PolicyViolation {
                    rule: "sandbox.path_traversal".to_owned(),
                    reason: format!(
                        "sandbox relative path `{}` escapes canonical root",
                        rel_path.display()
                    ),
                });
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(SandboxError::Validation {
            field: "rel_path".to_owned(),
            reason: "relative path must identify a file beneath sandbox root".to_owned(),
        });
    }

    Ok(clean)
}

/// Verifies every component of `path` has zero symlink or Windows reparse-point segments.
pub(crate) fn ensure_no_symlink_components(
    path: &Path,
    require_dir: bool,
) -> Result<(), SandboxError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(SandboxError::Validation {
            field: "path".to_owned(),
            reason: "path must be non-empty and free of NUL/control bytes".to_owned(),
        });
    }

    let mut prefix = PathBuf::new();
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.path_traversal".to_owned(),
                reason: format!("non-canonical `..` segment in `{}`", path.display()),
            });
        }
        prefix.push(component);
        if matches!(component, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        let meta = fs::symlink_metadata(&prefix)?;
        reject_symlink_or_reparse(&prefix, &meta)?;
    }

    if require_dir {
        let root_meta = fs::symlink_metadata(path)?;
        reject_symlink_or_reparse(path, &root_meta)?;
        if !root_meta.file_type().is_dir() {
            return Err(SandboxError::Validation {
                field: "canonical_root".to_owned(),
                reason: format!("canonical root `{}` is not a directory", path.display()),
            });
        }
    }
    Ok(())
}

/// Safely reads a regular file beneath `canonical_root` without following symlinks or
/// NTFS reparse points, enforcing a hard `max_bytes` ceiling.
pub fn read_sandbox_file_nofollow(
    canonical_root: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, SandboxError> {
    if max_bytes == 0 {
        return Err(SandboxError::Validation {
            field: "max_bytes".to_owned(),
            reason: "max_bytes must be greater than zero".to_owned(),
        });
    }

    ensure_no_symlink_components(canonical_root, true)?;
    let clean_rel = validate_sandbox_relative_path(rel_path)?;

    let mut cursor = canonical_root.to_path_buf();
    for component in clean_rel.components() {
        cursor.push(component);
        let meta = fs::symlink_metadata(&cursor)?;
        reject_symlink_or_reparse(&cursor, &meta)?;
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts
        .open(&cursor)
        .map_err(|err| map_open_nofollow_err(&cursor, err))?;
    let meta = file.metadata()?;
    reject_symlink_or_reparse(&cursor, &meta)?;
    if !meta.file_type().is_file() {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.non_regular_file".to_owned(),
            reason: format!("target `{}` is not a regular file", cursor.display()),
        });
    }

    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX - 1);
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.max_read_bytes_exceeded".to_owned(),
            reason: format!(
                "sandbox file `{}` exceeds max_bytes cap ({max_bytes})",
                clean_rel.display()
            ),
        });
    }

    Ok(buf)
}

/// Atomically writes `bytes` to a private regular non-symlink file using `O_NOFOLLOW`
/// and explicit Unix file `mode` (e.g., `0o600`).
pub fn write_private_nofollow(path: &Path, bytes: &[u8], mode: u32) -> Result<(), SandboxError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(SandboxError::Validation {
            field: "path".to_owned(),
            reason: "target path must be non-empty and free of NUL/control bytes".to_owned(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.path_traversal".to_owned(),
            reason: format!("refusing `..` traversal in `{}`", path.display()),
        });
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_no_symlink_components(parent, true)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            reject_symlink_or_reparse(path, &meta)?;
            if !meta.file_type().is_file() {
                return Err(SandboxError::PolicyViolation {
                    rule: "sandbox.non_regular_file".to_owned(),
                    reason: format!("target `{}` is not a regular file", path.display()),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts
        .open(path)
        .map_err(|err| map_open_nofollow_err(path, err))?;
    let meta = file.metadata()?;
    reject_symlink_or_reparse(path, &meta)?;
    if !meta.file_type().is_file() {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.non_regular_file".to_owned(),
            reason: format!("opened target `{}` is not a regular file", path.display()),
        });
    }

    file.set_len(0)?;
    file.write_all(bytes)?;
    file.flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;

    Ok(())
}

pub(crate) fn reject_symlink_or_reparse(path: &Path, meta: &Metadata) -> Result<(), SandboxError> {
    if meta.file_type().is_symlink() {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.symlink_escape".to_owned(),
            reason: format!("refusing symlink path `{}`", path.display()),
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.symlink_escape".to_owned(),
                reason: format!("refusing NTFS reparse point `{}`", path.display()),
            });
        }
    }
    Ok(())
}

fn map_open_nofollow_err(path: &Path, err: std::io::Error) -> SandboxError {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return SandboxError::PolicyViolation {
            rule: "sandbox.symlink_escape".to_owned(),
            reason: format!("O_NOFOLLOW rejected symlink `{}`", path.display()),
        };
    }
    let _ = path;
    SandboxError::Io(err)
}
