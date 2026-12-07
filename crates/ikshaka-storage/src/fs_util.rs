use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::path::Path;

use ikshaka_core::CoreError;
use serde::Serialize;

pub(crate) fn storage_err(ctx: &str, err: impl Display) -> CoreError {
    CoreError::Storage(format!("{ctx}: {err}"))
}

pub(crate) fn enum_to_str<T: Serialize>(value: &T) -> Result<String, CoreError> {
    match serde_json::to_value(value)? {
        serde_json::Value::String(s) => Ok(s),
        other => Err(CoreError::Serialization(format!(
            "expected enum string, got {other}"
        ))),
    }
}

pub(crate) fn require_non_blank(field: &str, val: &str) -> Result<(), CoreError> {
    if val.trim().is_empty() {
        return Err(CoreError::Validation {
            field: field.to_owned(),
            reason: "must not be empty".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn ensure_non_symlink(path: &Path) -> Result<(), CoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::PolicyViolation {
                    rule: "no-symlink-target".to_owned(),
                    reason: format!("refusing symlink path `{}`", path.display()),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(storage_err("stat path", err)),
    }
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), CoreError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| storage_err("create directory", e))?;
    ensure_non_symlink(dir)?;
    set_unix_mode(dir, 0o700)
}

pub(crate) fn set_unix_mode(path: &Path, mode: u32) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| storage_err("set permissions", e))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

pub(crate) fn map_open_error(ctx: &str, path: &Path, err: std::io::Error) -> CoreError {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return CoreError::PolicyViolation {
            rule: "no-symlink-target".to_owned(),
            reason: format!("O_NOFOLLOW rejected symlink path `{}`", path.display()),
        };
    }
    let _ = path;
    storage_err(ctx, err)
}

/// Opens or creates a private (`0o600` on Unix) non-symlink read/write regular file using `O_NOFOLLOW`.
pub(crate) fn open_private_rw_file(path: &Path) -> Result<File, CoreError> {
    ensure_non_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| map_open_error("open private rw file", path, e))?;
    let meta = file
        .metadata()
        .map_err(|e| storage_err("stat opened file", e))?;
    if !meta.file_type().is_file() {
        return Err(CoreError::PolicyViolation {
            rule: "non-regular-target".to_owned(),
            reason: format!("path `{}` is not a regular file", path.display()),
        });
    }
    set_unix_mode(path, 0o600)?;
    Ok(file)
}

/// Atomically creates a brand-new private non-symlink file with the given Unix mode using `O_NOFOLLOW`.
pub(crate) fn open_private_create_new_file(path: &Path, mode: u32) -> Result<File, CoreError> {
    ensure_non_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
        .map_err(|e| map_open_error("create private file", path, e))
}
