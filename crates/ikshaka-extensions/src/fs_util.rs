use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use ikshaka_core::CoreError;
use uuid::Uuid;

use crate::error::ExtensionError;

#[cfg(unix)]
pub(crate) const DIR_MODE: u32 = 0o700;
#[cfg(unix)]
pub(crate) const PRIVATE_FILE_MODE: u32 = 0o600;
#[cfg(unix)]
pub(crate) const PINNED_FILE_MODE: u32 = 0o444;

#[cfg(not(unix))]
pub(crate) const DIR_MODE: u32 = 0o700;
#[cfg(not(unix))]
pub(crate) const PRIVATE_FILE_MODE: u32 = 0o600;
#[cfg(not(unix))]
pub(crate) const PINNED_FILE_MODE: u32 = 0o444;

/// Rejects symlinks on `path` when it exists, returning `NotFound`-safe `Ok(())` if absent.
pub(crate) fn ensure_non_symlink(path: &Path) -> Result<(), ExtensionError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.symlink_rejected".to_owned(),
                    reason: format!("refusing symlink path `{}`", path.display()),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ExtensionError::Io(err)),
    }
}

/// Validates that `extensions_root` is not a symlink and does not equal, sit inside,
/// or enclose any root in `forbidden_core_roots`, then ensures `0o700` subdirs exist.
pub(crate) fn validate_and_init_isolated_root(
    extensions_root: &Path,
    forbidden_core_roots: &[PathBuf],
) -> Result<PathBuf, ExtensionError> {
    validate_clean_fs_path("extensions_root", extensions_root)?;
    ensure_non_symlink(extensions_root)?;
    if let Ok(meta) = fs::symlink_metadata(extensions_root)
        && !meta.file_type().is_dir()
    {
        return Err(ExtensionError::Validation {
            field: "extensions_root".to_owned(),
            reason: format!(
                "`{}` exists and is not a directory",
                extensions_root.display()
            ),
        });
    }

    let candidate_canon = resolve_canonical_like(extensions_root)?;
    check_no_core_overlap(&candidate_canon, forbidden_core_roots)?;

    ensure_private_dir(extensions_root)?;
    let real_canon = fs::canonicalize(extensions_root)?;
    check_no_core_overlap(&real_canon, forbidden_core_roots)?;

    ensure_private_dir(&real_canon.join("quarantine"))?;
    ensure_private_dir(&real_canon.join("installed"))?;
    Ok(real_canon)
}

fn check_no_core_overlap(
    ext_canon: &Path,
    forbidden_core_roots: &[PathBuf],
) -> Result<(), ExtensionError> {
    for raw_forbidden in forbidden_core_roots {
        if raw_forbidden.as_os_str().is_empty() {
            continue;
        }
        let forb_canon = resolve_canonical_like(raw_forbidden)?;
        if ext_canon.starts_with(&forb_canon) || forb_canon.starts_with(ext_canon) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.core_isolation".to_owned(),
                reason: format!(
                    "extensions_root `{}` overlaps forbidden core/hermes root `{}`",
                    ext_canon.display(),
                    forb_canon.display()
                ),
            });
        }
    }
    Ok(())
}

/// Canonicalizes existing paths directly and non-existent paths via their nearest existing ancestor.
fn resolve_canonical_like(path: &Path) -> Result<PathBuf, ExtensionError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if fs::symlink_metadata(&abs).is_ok() {
        return Ok(fs::canonicalize(&abs)?);
    }

    let mut cur = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
        if fs::symlink_metadata(cur).is_ok() {
            let mut base = fs::canonicalize(cur)?;
            for seg in tail.into_iter().rev() {
                if seg == ".." {
                    return Err(ExtensionError::PolicyViolation {
                        rule: "extensions.path_traversal".to_owned(),
                        reason: format!("parent traversal `..` disallowed in `{}`", path.display()),
                    });
                }
                if seg != "." {
                    base.push(seg);
                }
            }
            return Ok(base);
        }
    }
    Ok(normalize_lexical(&abs))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn validate_clean_fs_path(field: &str, path: &Path) -> Result<(), ExtensionError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(ExtensionError::Validation {
            field: field.to_owned(),
            reason: "path must be non-empty and free of NUL bytes".to_owned(),
        });
    }
    Ok(())
}

/// Ensures every path component from `base_root` down to `target_dir` exists as a non-symlink
/// `0o700` directory, creating missing subdirectories safely.
pub(crate) fn ensure_private_dir_under(
    base_root: &Path,
    rel: &Path,
) -> Result<PathBuf, ExtensionError> {
    ensure_non_symlink(base_root)?;
    let mut cur = base_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                ensure_private_dir(&cur)?;
            }
            Component::CurDir => {}
            _ => {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.path_traversal".to_owned(),
                    reason: format!("unsafe path component in `{}`", rel.display()),
                });
            }
        }
    }
    Ok(cur)
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), ExtensionError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    ensure_non_symlink(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.non_directory_target".to_owned(),
                    reason: format!("expected directory at `{}`", dir.display()),
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(err) => return Err(ExtensionError::Io(err)),
    }
    ensure_non_symlink(dir)?;
    set_mode(dir, DIR_MODE)
}

/// Verifies every directory segment from `base_root` down through `rel` exists as a non-symlink dir.
pub(crate) fn check_existing_dir_chain_non_symlink(
    base_root: &Path,
    rel: &Path,
) -> Result<Option<PathBuf>, ExtensionError> {
    ensure_non_symlink(base_root)?;
    let mut cur = base_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(ExtensionError::PolicyViolation {
                                rule: "extensions.symlink_rejected".to_owned(),
                                reason: format!("refusing symlink directory `{}`", cur.display()),
                            });
                        }
                        if !meta.file_type().is_dir() {
                            return Err(ExtensionError::PolicyViolation {
                                rule: "extensions.non_directory_target".to_owned(),
                                reason: format!("expected directory at `{}`", cur.display()),
                            });
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(err) => return Err(ExtensionError::Io(err)),
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.path_traversal".to_owned(),
                    reason: format!("unsafe path component in `{}`", rel.display()),
                });
            }
        }
    }
    Ok(Some(cur))
}

/// Opens an existing regular file for reading without following symlinks (`O_NOFOLLOW` / Windows reparse point guard).
pub(crate) fn open_nofollow_read(path: &Path) -> Result<File, ExtensionError> {
    ensure_non_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow_open_flag(&mut opts);

    let file = opts.open(path).map_err(|err| map_open_err(path, err))?;
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.symlink_rejected".to_owned(),
            reason: format!("refusing symlink/reparse file `{}`", path.display()),
        });
    }
    if !meta.file_type().is_file() {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.non_regular_target".to_owned(),
            reason: format!("path `{}` is not a regular file", path.display()),
        });
    }
    Ok(file)
}

/// Reads bytes from a regular file using `O_NOFOLLOW` / Windows reparse point protection.
pub(crate) fn read_nofollow_bytes_opt(path: &Path) -> Result<Option<Vec<u8>>, ExtensionError> {
    match open_nofollow_read(path) {
        Ok(mut file) => {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            Ok(Some(buf))
        }
        Err(ExtensionError::Io(err)) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Reads bytes from a regular file, failing with `CoreError::IntegrityMismatch` if missing on rollback verification.
pub(crate) fn read_nofollow_bytes_or_integrity(
    path: &Path,
    expected_sha256: &str,
) -> Result<Vec<u8>, ExtensionError> {
    match read_nofollow_bytes_opt(path)? {
        Some(bytes) => Ok(bytes),
        None => Err(ExtensionError::IntegrityMismatch {
            expected: expected_sha256.to_owned(),
            actual: format!("missing_file:{}", path.display()),
        }),
    }
}

/// Atomically writes `bytes` to `dest` via a sibling `O_NOFOLLOW` temp file and sets `mode`.
pub(crate) fn atomic_write_nofollow(
    dest: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), ExtensionError> {
    let parent = dest.parent().ok_or_else(|| ExtensionError::Validation {
        field: "dest".to_owned(),
        reason: "destination path has no parent directory".to_owned(),
    })?;
    ensure_private_dir(parent)?;
    ensure_non_symlink(dest)?;
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_dir()
    {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.non_regular_target".to_owned(),
            reason: format!("destination `{}` is a directory", dest.display()),
        });
    }

    let tmp_name = format!(
        ".tmp-{}-{}",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact"),
        Uuid::now_v7()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(PRIVATE_FILE_MODE);
    }
    apply_nofollow_open_flag(&mut opts);

    let mut file = opts
        .open(&tmp_path)
        .map_err(|err| map_open_err(&tmp_path, err))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ExtensionError::Io(err));
    }
    drop(file);

    #[cfg(unix)]
    set_mode(&tmp_path, mode)?;

    #[cfg(not(unix))]
    clear_readonly_file_if_exists(dest);

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ExtensionError::Io(err));
    }

    set_mode(dest, mode)?;
    Ok(())
}

/// Safely deletes a file (rejecting symlinks and clearing Windows read-only flags if needed).
pub(crate) fn remove_regular_file_safe(path: &Path) -> Result<(), ExtensionError> {
    ensure_non_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.non_regular_target".to_owned(),
                    reason: format!("expected regular file at `{}`", path.display()),
                });
            }
            #[cfg(not(unix))]
            clear_readonly_file_if_exists(path);
            fs::remove_file(path)?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ExtensionError::Io(err)),
    }
}

/// Safely removes a directory tree without following symlinks (refuses symlinks if encountered).
pub(crate) fn remove_dir_tree_safe(dir: &Path) -> Result<(), ExtensionError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.symlink_rejected".to_owned(),
                    reason: format!("refusing symlink directory `{}`", dir.display()),
                });
            }
            if !meta.file_type().is_dir() {
                return remove_regular_file_safe(dir);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ExtensionError::Io(err)),
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.symlink_rejected".to_owned(),
                reason: format!("refusing symlink `{}` during cleanup", p.display()),
            });
        }
        if meta.file_type().is_dir() {
            remove_dir_tree_safe(&p)?;
        } else {
            #[cfg(not(unix))]
            clear_readonly_file_if_exists(&p);
            fs::remove_file(&p)?;
        }
    }
    fs::remove_dir(dir)?;
    Ok(())
}

/// Recursively walks `root_dir` without following symlinks and returns `rel_path -> sha256_hex`.
pub(crate) fn hash_regular_files_tree(
    root_dir: &Path,
) -> Result<BTreeMap<String, String>, ExtensionError> {
    ensure_non_symlink(root_dir)?;
    let mut out = BTreeMap::new();
    walk_regular_files(root_dir, root_dir, &mut out)?;
    Ok(out)
}

fn walk_regular_files(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), ExtensionError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.symlink_rejected".to_owned(),
                reason: format!(
                    "unexpected symlink `{}` inside pinned files",
                    path.display()
                ),
            });
        }
        if meta.file_type().is_dir() {
            walk_regular_files(base, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path.strip_prefix(base).map_err(|_| {
                ExtensionError::Core(CoreError::Internal("strip_prefix failed".to_owned()))
            })?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let mut file = open_nofollow_read(&path)?;
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            out.insert(rel_str, ikshaka_core::sha256_hex(&buf));
        } else {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.non_regular_target".to_owned(),
                reason: format!("unexpected non-regular entry `{}`", path.display()),
            });
        }
    }
    Ok(())
}

fn apply_nofollow_open_flag(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT prevents CreateFile from traversing junctions/symlinks.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = opts;
}

fn map_open_err(path: &Path, err: std::io::Error) -> ExtensionError {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return ExtensionError::PolicyViolation {
            rule: "extensions.symlink_rejected".to_owned(),
            reason: format!("O_NOFOLLOW rejected symlink path `{}`", path.display()),
        };
    }
    let _ = path;
    ExtensionError::Io(err)
}

pub(crate) fn set_mode(path: &Path, mode: u32) -> Result<(), ExtensionError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_file() {
            let mut perms = meta.permissions();
            perms.set_readonly((mode & 0o222) == 0);
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn clear_readonly_file_if_exists(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
    {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}
