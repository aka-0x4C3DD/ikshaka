use std::fmt::Display;
use std::fs;
use std::path::Path;

use ikshaka_core::CoreError;

pub(crate) fn storage_err(ctx: &str, err: impl Display) -> CoreError {
    CoreError::Storage(format!("{ctx}: {err}"))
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
