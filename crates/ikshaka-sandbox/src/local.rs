//! Local OS-sandboxed execution (`bubblewrap` on Linux, Seatbelt `sandbox-exec` on macOS,
//! and isolated environment/read-only path hardening on Windows).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};

use ikshaka_policy::AtomicKillSwitch;
use tokio::process::{Child, Command};
#[cfg(target_os = "linux")]
use uuid::Uuid;

use crate::env::build_sanitized_env;
use crate::exec::{execute_piped_oneshot, spawn_sandbox_command};
#[cfg(target_os = "linux")]
use crate::fs_guard::ensure_no_symlink_components;
use crate::fs_guard::reject_symlink_or_reparse;
use crate::{LocalSandboxConfig, SandboxError, SandboxNetworkMode};

#[cfg(target_os = "linux")]
const HERMES_SUBPATHS: &[&str] = &["skills", "memories", "cron", "plugins", "config.yaml"];

/// Output and termination status captured from a bounded sandboxed command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub killed_by_switch: bool,
}

/// Executes BYO binaries inside a local OS-enforced sandbox boundary.
#[derive(Debug, Clone)]
pub struct LocalSandboxRunner {
    config: LocalSandboxConfig,
    #[cfg(target_os = "linux")]
    staged_dirs: Arc<StagedDirCleanup>,
}

impl LocalSandboxRunner {
    /// Creates a new local sandbox runner after validating all configuration invariants.
    pub fn new(config: LocalSandboxConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        Ok(Self {
            config,
            #[cfg(target_os = "linux")]
            staged_dirs: Arc::default(),
        })
    }

    /// Returns a reference to the validated [`LocalSandboxConfig`].
    pub fn config(&self) -> &LocalSandboxConfig {
        &self.config
    }

    /// Spawns a piped child process inside the platform OS sandbox.
    pub fn spawn_piped_child(
        &self,
        program: &Path,
        args: &[String],
    ) -> Result<Child, SandboxError> {
        self.config.validate()?;
        validate_args(args)?;
        let env_map = build_sanitized_env(&self.config)?;
        #[cfg(target_os = "linux")]
        {
            let (cmd, runtime_name, stage_guard) =
                self.build_linux_bwrap_command(program, args, &env_map)?;
            let child = spawn_sandbox_command(cmd, runtime_name)?;
            if let Some(guard) = stage_guard {
                self.staged_dirs.push(guard.into_path());
            }
            Ok(child)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (cmd, runtime_name) = self.build_platform_command(program, args, &env_map)?;
            spawn_sandbox_command(cmd, runtime_name)
        }
    }

    /// Runs a command to completion inside the OS sandbox, enforcing `timeout_secs`,
    /// `max_output_bytes`, and instant [`AtomicKillSwitch`] termination.
    pub async fn run_oneshot(
        &self,
        program: &Path,
        args: &[String],
        kill_switch: Option<&AtomicKillSwitch>,
    ) -> Result<SandboxOutput, SandboxError> {
        self.config.validate()?;
        validate_args(args)?;
        let env_map = build_sanitized_env(&self.config)?;

        #[cfg(target_os = "linux")]
        {
            let _tmpfs_guard = if is_linux_root() {
                Some(TmpfsNoexecGuard::mount(&self.config.scratch_dir)?)
            } else {
                None
            };
            let (cmd, runtime_name, _stage_guard) =
                self.build_linux_bwrap_command(program, args, &env_map)?;
            execute_piped_oneshot(
                cmd,
                runtime_name,
                self.config.timeout_secs,
                self.config.max_output_bytes,
                kill_switch,
            )
            .await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (cmd, runtime_name) = self.build_platform_command(program, args, &env_map)?;
            execute_piped_oneshot(
                cmd,
                runtime_name,
                self.config.timeout_secs,
                self.config.max_output_bytes,
                kill_switch,
            )
            .await
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn build_platform_command(
        &self,
        program: &Path,
        args: &[String],
        env_map: &BTreeMap<String, String>,
    ) -> Result<(Command, &'static str), SandboxError> {
        #[cfg(target_os = "macos")]
        {
            self.build_macos_seatbelt_command(program, args, env_map)
        }
        #[cfg(windows)]
        {
            self.build_windows_command(program, args, env_map)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = (program, args, env_map);
            Err(SandboxError::RuntimeUnavailable {
                runtime: "local-os-sandbox".to_owned(),
                detail: "unsupported target OS for local sandbox runner".to_owned(),
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn build_linux_bwrap_command(
        &self,
        program: &Path,
        args: &[String],
        env_map: &BTreeMap<String, String>,
    ) -> Result<(Command, &'static str, Option<StagedDirGuard>), SandboxError> {
        let canonical_program = resolve_canonical_program(program)?;
        let sandbox_prog_name = program
            .file_name()
            .or_else(|| canonical_program.file_name())
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\0'))
            .map(str::to_owned)
            .ok_or_else(|| SandboxError::Validation {
                field: "program".to_owned(),
                reason: "unable to derive safe program basename".to_owned(),
            })?;

        verify_dir_no_leaf_symlink(&self.config.hermes_home, "hermes_home")?;
        verify_dir_no_leaf_symlink(&self.config.scratch_dir, "scratch_dir")?;
        for mount in &self.config.readonly_mounts {
            if !mount.is_absolute() {
                return Err(SandboxError::Validation {
                    field: "readonly_mounts".to_owned(),
                    reason: format!("readonly mount `{}` must be absolute", mount.display()),
                });
            }
            let meta = fs::symlink_metadata(mount)?;
            reject_symlink_or_reparse(mount, &meta)?;
        }

        let is_root = is_linux_root();
        let (mount_program, stage_guard) =
            if is_root && !is_world_traversable_and_readable(&canonical_program) {
                let (staged_path, guard) =
                    stage_program_for_root_userns(&canonical_program, &sandbox_prog_name)?;
                (staged_path, Some(guard))
            } else {
                (canonical_program, None)
            };

        let bwrap_args = build_bwrap_args(
            &self.config,
            &mount_program,
            &sandbox_prog_name,
            env_map,
            args,
            is_root,
        )?;

        let bwrap_bin = if Path::new("/usr/bin/bwrap").is_file() {
            "/usr/bin/bwrap"
        } else {
            "bwrap"
        };
        let mut cmd = Command::new(bwrap_bin);
        cmd.env_clear();
        cmd.args(&bwrap_args);
        Ok((cmd, "bwrap", stage_guard))
    }

    #[cfg(target_os = "macos")]
    fn build_macos_seatbelt_command(
        &self,
        program: &Path,
        args: &[String],
        env_map: &BTreeMap<String, String>,
    ) -> Result<(Command, &'static str), SandboxError> {
        let canonical_program = resolve_canonical_program(program)?;
        verify_dir_no_leaf_symlink(&self.config.hermes_home, "hermes_home")?;
        verify_dir_no_leaf_symlink(&self.config.scratch_dir, "scratch_dir")?;

        let hermes_paths = collect_canonical_and_raw(&self.config.hermes_home)?;
        let scratch_paths = collect_canonical_and_raw(&self.config.scratch_dir)?;
        let mut ro_paths = Vec::new();
        for mount in &self.config.readonly_mounts {
            let meta = fs::symlink_metadata(mount)?;
            reject_symlink_or_reparse(mount, &meta)?;
            ro_paths.extend(collect_canonical_and_raw(mount)?);
        }

        let sbpl = build_macos_sbpl(
            &hermes_paths,
            &ro_paths,
            &scratch_paths,
            &self.config.network_mode,
        )?;
        let canonical_scratch = fs::canonicalize(&self.config.scratch_dir)?;

        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.arg("-p")
            .arg(&sbpl)
            .arg(&canonical_program)
            .args(args)
            .env_clear()
            .envs(env_map)
            .current_dir(canonical_scratch);
        Ok((cmd, "sandbox-exec"))
    }

    #[cfg(windows)]
    fn build_windows_command(
        &self,
        program: &Path,
        args: &[String],
        env_map: &BTreeMap<String, String>,
    ) -> Result<(Command, &'static str), SandboxError> {
        validate_windows_path(&self.config.hermes_home, "hermes_home", true)?;
        validate_windows_path(&self.config.scratch_dir, "scratch_dir", true)?;
        for mount in &self.config.readonly_mounts {
            validate_windows_path(mount, "readonly_mounts", false)?;
        }

        let canonical_program = resolve_canonical_program(program)?;
        let launch_program = strip_windows_verbatim_prefix(&canonical_program);
        let canonical_scratch = fs::canonicalize(&self.config.scratch_dir)?;
        let launch_scratch = strip_windows_verbatim_prefix(&canonical_scratch);

        mark_subtree_readonly(&self.config.hermes_home)?;
        for mount in &self.config.readonly_mounts {
            mark_subtree_readonly(mount)?;
        }

        let mut cmd = Command::new(launch_program);
        cmd.args(args)
            .env_clear()
            .envs(env_map)
            .current_dir(launch_scratch);
        Ok((cmd, "windows-sandbox"))
    }
}

fn validate_args(args: &[String]) -> Result<(), SandboxError> {
    for arg in args {
        if arg.contains('\0') {
            return Err(SandboxError::Validation {
                field: "args".to_owned(),
                reason: "command argument must not contain NUL bytes".to_owned(),
            });
        }
    }
    Ok(())
}

fn resolve_canonical_program(program: &Path) -> Result<PathBuf, SandboxError> {
    let raw = program.as_os_str().to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(SandboxError::Validation {
            field: "program".to_owned(),
            reason: "program path must be non-empty and free of NUL/control bytes".to_owned(),
        });
    }
    if program
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.path_traversal".to_owned(),
            reason: format!("program path `{}` must not contain `..`", program.display()),
        });
    }

    let candidate = if program.components().count() == 1 {
        find_on_path(program).ok_or_else(|| SandboxError::RuntimeUnavailable {
            runtime: program.display().to_string(),
            detail: format!("program `{}` not found on PATH", program.display()),
        })?
    } else {
        program.to_path_buf()
    };

    let canonical = fs::canonicalize(&candidate).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SandboxError::RuntimeUnavailable {
                runtime: program.display().to_string(),
                detail: format!("program `{}` does not exist", program.display()),
            }
        } else {
            SandboxError::Io(err)
        }
    })?;

    let meta = fs::symlink_metadata(&canonical)?;
    reject_symlink_or_reparse(&canonical, &meta)?;
    if !meta.file_type().is_file() {
        return Err(SandboxError::Validation {
            field: "program".to_owned(),
            reason: format!("program `{}` is not a regular file", canonical.display()),
        });
    }

    Ok(canonical)
}

fn find_on_path(binary: &Path) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn verify_dir_no_leaf_symlink(dir: &Path, field: &str) -> Result<(), SandboxError> {
    let meta = fs::symlink_metadata(dir)?;
    reject_symlink_or_reparse(dir, &meta)?;
    if !meta.file_type().is_dir() {
        return Err(SandboxError::Validation {
            field: field.to_owned(),
            reason: format!("`{}` must be an existing directory", dir.display()),
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_linux_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct StagedDirCleanup {
    dirs: Mutex<Vec<PathBuf>>,
}

#[cfg(target_os = "linux")]
impl StagedDirCleanup {
    fn push(&self, dir: PathBuf) {
        if let Ok(mut guard) = self.dirs.lock() {
            guard.push(dir);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for StagedDirCleanup {
    fn drop(&mut self) {
        if let Ok(guard) = self.dirs.lock() {
            for dir in guard.iter() {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct StagedDirGuard {
    dir: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
impl StagedDirGuard {
    fn into_path(mut self) -> PathBuf {
        self.dir.take().unwrap_or_default()
    }
}

#[cfg(target_os = "linux")]
impl Drop for StagedDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

#[cfg(target_os = "linux")]
fn is_dir_world_traversable(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let mut prefix = PathBuf::new();
    for comp in dir.components() {
        prefix.push(comp);
        if matches!(comp, Component::RootDir) {
            continue;
        }
        let Ok(meta) = fs::metadata(&prefix) else {
            return false;
        };
        if !meta.is_dir() || (meta.permissions().mode() & 0o001) == 0 {
            return false;
        }
    }
    true
}

#[cfg(target_os = "linux")]
fn is_world_traversable_and_readable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let Ok(file_meta) = fs::metadata(path) else {
        return false;
    };
    if (file_meta.permissions().mode() & 0o005) != 0o005 {
        return false;
    }
    path.parent().is_none_or(is_dir_world_traversable)
}

/// Copies a binary residing under a restricted host directory (e.g. `0750` `/home/runner` when
/// running under `sudo`) into a world-traversable `0755`/`0555` temp directory so `bwrap` can
/// `--ro-bind` it after `clone(CLONE_NEWUSER)` drops host `CAP_DAC_READ_SEARCH`.
#[cfg(target_os = "linux")]
fn stage_program_for_root_userns(
    canonical_program: &Path,
    sandbox_prog_name: &str,
) -> Result<(PathBuf, StagedDirGuard), SandboxError> {
    use std::fs::{DirBuilder, OpenOptions};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    let candidate_temp = std::env::temp_dir();
    let stage_base = if ensure_no_symlink_components(&candidate_temp, true).is_ok()
        && is_dir_world_traversable(&candidate_temp)
    {
        candidate_temp
    } else {
        let fallback = PathBuf::from("/tmp");
        ensure_no_symlink_components(&fallback, true)?;
        fallback
    };

    let stage_dir = stage_base.join(format!("ikshaka-sbx-bin-{}", Uuid::now_v7()));
    DirBuilder::new().mode(0o755).create(&stage_dir)?;
    let guard = StagedDirGuard {
        dir: Some(stage_dir.clone()),
    };
    fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o755))?;

    let mut src = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(canonical_program)?;
    let src_meta = src.metadata()?;
    reject_symlink_or_reparse(canonical_program, &src_meta)?;
    if !src_meta.file_type().is_file() {
        return Err(SandboxError::Validation {
            field: "program".to_owned(),
            reason: format!(
                "program `{}` is not a regular file",
                canonical_program.display()
            ),
        });
    }

    let staged_path = stage_dir.join(sandbox_prog_name);
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o555)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staged_path)?;
    std::io::copy(&mut src, &mut dst)?;
    dst.set_permissions(fs::Permissions::from_mode(0o555))?;
    dst.sync_all()?;

    Ok((staged_path, guard))
}

#[cfg(target_os = "linux")]
fn build_bwrap_args(
    config: &LocalSandboxConfig,
    canonical_program: &Path,
    sandbox_prog_name: &str,
    env_map: &BTreeMap<String, String>,
    args: &[String],
    is_root: bool,
) -> Result<Vec<String>, SandboxError> {
    let mut bwrap = Vec::new();
    let sandbox_bin_path = format!("/sandbox-bin/{sandbox_prog_name}");

    let ro_try_system = [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/lib32",
        "/etc/resolv.conf",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/pki",
        "/etc/alternatives",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
    ];
    for sys_path in ro_try_system {
        bwrap.push("--ro-bind-try".to_owned());
        bwrap.push(sys_path.to_owned());
        bwrap.push(sys_path.to_owned());
    }

    bwrap.extend([
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--size".to_owned(),
        "67108864".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
        "--ro-bind".to_owned(),
        canonical_program.to_string_lossy().into_owned(),
        sandbox_bin_path.clone(),
        "--ro-bind".to_owned(),
        config.hermes_home.to_string_lossy().into_owned(),
        "/hermes".to_owned(),
    ]);

    for sub in HERMES_SUBPATHS {
        let host_sub = config.hermes_home.join(sub);
        match fs::symlink_metadata(&host_sub) {
            Ok(meta) => {
                reject_symlink_or_reparse(&host_sub, &meta)?;
                bwrap.push("--ro-bind".to_owned());
                bwrap.push(host_sub.to_string_lossy().into_owned());
                bwrap.push(format!("/hermes/{sub}"));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }

    for mount in &config.readonly_mounts {
        let s = mount.to_string_lossy().into_owned();
        bwrap.push("--ro-bind".to_owned());
        bwrap.push(s.clone());
        bwrap.push(s);
    }

    bwrap.push("--bind".to_owned());
    bwrap.push(config.scratch_dir.to_string_lossy().into_owned());
    bwrap.push("/scratch".to_owned());
    if is_root {
        bwrap.push("--chmod".to_owned());
        bwrap.push("0777".to_owned());
        bwrap.push("/scratch".to_owned());
    }

    bwrap.extend([
        "--chdir".to_owned(),
        "/scratch".to_owned(),
        "--die-with-parent".to_owned(),
        "--new-session".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-ipc".to_owned(),
        "--unshare-uts".to_owned(),
        "--unshare-cgroup-try".to_owned(),
        "--unshare-user".to_owned(),
    ]);
    if is_root {
        bwrap.extend([
            "--uid".to_owned(),
            "65534".to_owned(),
            "--gid".to_owned(),
            "65534".to_owned(),
        ]);
    }
    bwrap.extend([
        "--disable-userns".to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
    ]);

    if matches!(config.network_mode, SandboxNetworkMode::Isolated) {
        bwrap.push("--unshare-net".to_owned());
    }

    bwrap.push("--clearenv".to_owned());
    for (key, value) in env_map {
        bwrap.push("--setenv".to_owned());
        bwrap.push(key.clone());
        bwrap.push(value.clone());
    }

    bwrap.push("--".to_owned());
    bwrap.push(sandbox_bin_path);
    bwrap.extend(args.iter().cloned());
    Ok(bwrap)
}

#[cfg(target_os = "linux")]
struct TmpfsNoexecGuard {
    mount_point: PathBuf,
}

#[cfg(target_os = "linux")]
impl TmpfsNoexecGuard {
    fn mount(scratch_dir: &Path) -> Result<Self, SandboxError> {
        use std::os::unix::fs::PermissionsExt;

        verify_dir_no_leaf_symlink(scratch_dir, "scratch_dir")?;

        // Snapshot pre-staged regular files so tests staging `/scratch/payload.sh` before
        // `run_oneshot` retain those artifacts on the mounted `noexec` tmpfs.
        let mut prestaged = Vec::new();
        for entry in fs::read_dir(scratch_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            reject_symlink_or_reparse(&path, &meta)?;
            if meta.file_type().is_file() {
                let bytes = fs::read(&path)?;
                let mode = meta.permissions().mode() & 0o777;
                prestaged.push((entry.file_name(), bytes, mode));
            }
        }

        let output = std::process::Command::new("mount")
            .args([
                "-t",
                "tmpfs",
                "-o",
                "rw,nosuid,nodev,noexec,size=64m,mode=0777",
                "tmpfs",
            ])
            .arg(scratch_dir)
            .output()?;
        if !output.status.success() {
            return Err(SandboxError::ProcessFailed {
                exit_code: output.status.code(),
                detail: format!(
                    "failed to mount noexec tmpfs on `{}`: {}",
                    scratch_dir.display(),
                    String::from_utf8_lossy(&output.stderr)
                ),
            });
        }

        let guard = Self {
            mount_point: scratch_dir.to_path_buf(),
        };

        for (name, bytes, mode) in prestaged {
            let dst = scratch_dir.join(name);
            crate::fs_guard::write_private_nofollow(&dst, &bytes, mode)?;
        }

        Ok(guard)
    }
}

#[cfg(target_os = "linux")]
impl Drop for TmpfsNoexecGuard {
    fn drop(&mut self) {
        let sync_ok = std::process::Command::new("umount")
            .arg(&self.mount_point)
            .status()
            .is_ok_and(|s| s.success());
        if !sync_ok {
            let _ = std::process::Command::new("umount")
                .arg("-l")
                .arg(&self.mount_point)
                .status();
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_canonical_and_raw(path: &Path) -> Result<Vec<PathBuf>, SandboxError> {
    let mut out = Vec::new();
    if path.is_absolute() {
        out.push(path.to_path_buf());
    }
    let canonical = fs::canonicalize(path)?;
    if !out.contains(&canonical) {
        out.push(canonical);
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
fn validate_sbpl_literal(path: &Path) -> Result<String, SandboxError> {
    let s = path.to_string_lossy();
    if s.contains('"')
        || s.contains('\\')
        || s.contains('\n')
        || s.contains('\r')
        || s.contains('\0')
    {
        return Err(SandboxError::Validation {
            field: "sbpl_path".to_owned(),
            reason: format!("unsafe character in Seatbelt path `{s}`"),
        });
    }
    Ok(s.into_owned())
}

#[cfg(target_os = "macos")]
fn build_macos_sbpl(
    hermes_paths: &[PathBuf],
    ro_paths: &[PathBuf],
    scratch_paths: &[PathBuf],
    network_mode: &SandboxNetworkMode,
) -> Result<String, SandboxError> {
    let mut rules = vec![
        "(version 1)".to_owned(),
        "(deny default)".to_owned(),
        "(allow process-fork)".to_owned(),
        "(allow process-exec*)".to_owned(),
        "(allow file-map-executable)".to_owned(),
        "(allow sysctl-read)".to_owned(),
        "(allow mach-lookup)".to_owned(),
        "(allow signal (target self))".to_owned(),
        "(allow file-read*)".to_owned(),
        "(allow file-write* (literal \"/dev/null\"))".to_owned(),
    ];

    for p in scratch_paths {
        let lit = validate_sbpl_literal(p)?;
        rules.push(format!("(deny process-exec (subpath \"{lit}\"))"));
        rules.push(format!("(deny file-map-executable (subpath \"{lit}\"))"));
        rules.push(format!("(allow file-write* (subpath \"{lit}\"))"));
    }

    for p in hermes_paths.iter().chain(ro_paths.iter()) {
        let lit = validate_sbpl_literal(p)?;
        rules.push(format!("(deny file-write* (subpath \"{lit}\"))"));
    }

    match network_mode {
        SandboxNetworkMode::Isolated => rules.push("(deny network*)".to_owned()),
        SandboxNetworkMode::EgressProxy { .. } => rules.push("(allow network*)".to_owned()),
    }

    Ok(rules.join("\n"))
}

#[cfg(windows)]
fn validate_windows_path(path: &Path, field: &str, require_dir: bool) -> Result<(), SandboxError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(SandboxError::Validation {
            field: field.to_owned(),
            reason: "path must be non-empty and free of NUL/control bytes".to_owned(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.path_traversal".to_owned(),
            reason: format!("non-canonical `..` segment in `{}`", path.display()),
        });
    }
    for comp in path.components() {
        if let Component::Prefix(p) = comp
            && matches!(
                p.kind(),
                std::path::Prefix::UNC(..) | std::path::Prefix::VerbatimUNC(..)
            )
        {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.forbidden_unc_path".to_owned(),
                reason: format!("UNC network paths are forbidden: `{}`", path.display()),
            });
        }
    }
    let canonical = fs::canonicalize(path)?;
    let stripped = strip_windows_verbatim_prefix(&canonical);
    let lower = stripped.to_string_lossy().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('\\');
    if trimmed.ends_with(':') || trimmed == r"c:\windows" || trimmed == r"c:\program files" {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.forbidden_system_path".to_owned(),
            reason: format!("refusing system root path `{}`", stripped.display()),
        });
    }
    let meta = fs::symlink_metadata(path)?;
    reject_symlink_or_reparse(path, &meta)?;
    if require_dir && !meta.file_type().is_dir() {
        return Err(SandboxError::Validation {
            field: field.to_owned(),
            reason: format!("`{}` must be a directory", path.display()),
        });
    }
    Ok(())
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map_or_else(|| path.to_path_buf(), PathBuf::from)
}

#[cfg(windows)]
fn mark_subtree_readonly(root: &Path) -> Result<(), SandboxError> {
    let meta = fs::symlink_metadata(root)?;
    reject_symlink_or_reparse(root, &meta)?;
    if meta.is_dir() {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            mark_subtree_readonly(&entry.path())?;
        }
    } else if meta.is_file() {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        fs::set_permissions(root, perms)?;
    }
    Ok(())
}
