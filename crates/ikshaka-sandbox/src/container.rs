//! Hardened non-root OCI container runner (`docker` / `podman`) with cgroup, capability,
//! read-only rootfs, network, and sensitive-mount guards.

use std::path::{Component, Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};

use ikshaka_policy::AtomicKillSwitch;
use serde::{Deserialize, Serialize};
use tokio::process::{Child, Command};
use uuid::Uuid;

use crate::env::build_container_env;
use crate::exec::{execute_piped_oneshot, spawn_sandbox_command};
use crate::local::SandboxOutput;
use crate::{ContainerSandboxConfig, SandboxError, SandboxNetworkMode};

const SENSITIVE_RW_PREFIXES: &[&str] = &["/etc", "/usr", "/proc", "/sys", "/dev"];
const ALWAYS_FORBIDDEN_PATHS: &[&str] =
    &["/var/run/docker.sock", "/run/docker.sock", "/run/podman"];

/// Supported hardened OCI container runtimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntime {
    Docker,
    Podman,
}

impl ContainerRuntime {
    /// Detects an active container runtime (`docker` first, then `podman`) via `info` check.
    pub fn detect() -> Result<Self, SandboxError> {
        for (binary, variant) in [("docker", Self::Docker), ("podman", Self::Podman)] {
            if let Ok(status) = StdCommand::new(binary)
                .arg("info")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                && status.success()
            {
                return Ok(variant);
            }
        }
        Err(SandboxError::RuntimeUnavailable {
            runtime: "docker/podman".to_owned(),
            detail: "neither docker nor podman runtime daemon is available".to_owned(),
        })
    }

    /// Returns the CLI executable name for this container runtime.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

/// Executes commands inside a hardened non-root OCI container.
#[derive(Debug, Clone)]
pub struct HardenedContainerRunner {
    config: ContainerSandboxConfig,
}

impl HardenedContainerRunner {
    /// Creates a container runner after validating all hardening and mount invariants.
    pub fn new(config: ContainerSandboxConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        validate_container_mounts(&config)?;
        Ok(Self { config })
    }

    /// Returns a reference to the validated [`ContainerSandboxConfig`].
    pub fn config(&self) -> &ContainerSandboxConfig {
        &self.config
    }

    /// Builds deterministic hardened `docker`/`podman run` arguments for `command`.
    pub fn build_run_args(&self, command: &[String]) -> Result<Vec<String>, SandboxError> {
        self.config.validate()?;
        validate_container_mounts(&self.config)?;
        if command.is_empty() {
            return Err(SandboxError::Validation {
                field: "command".to_owned(),
                reason: "container command must not be empty".to_owned(),
            });
        }
        for arg in command {
            if arg.contains('\0') {
                return Err(SandboxError::Validation {
                    field: "command".to_owned(),
                    reason: "container command argument must not contain NUL bytes".to_owned(),
                });
            }
        }

        let env_map = build_container_env(&self.config)?;
        let mut args = vec![
            "run".to_owned(),
            "--rm".to_owned(),
            "-i".to_owned(),
            "--user".to_owned(),
            format!("{}:{}", self.config.non_root_uid, self.config.non_root_gid),
            "--cap-drop=ALL".to_owned(),
            "--security-opt=no-new-privileges".to_owned(),
            "--read-only".to_owned(),
            format!("--pids-limit={}", self.config.pids_limit),
            format!("--memory={}m", self.config.memory_limit_mb),
        ];

        if let Some(cpu_pct) = self.config.cpu_quota_percent {
            if cpu_pct % 100 == 0 {
                args.push(format!("--cpus={}", cpu_pct / 100));
            } else {
                args.push(format!("--cpus={:.2}", f64::from(cpu_pct) / 100.0));
            }
        }

        args.push("--tmpfs".to_owned());
        args.push("/tmp:rw,nosuid,nodev,noexec,size=64m".to_owned());

        if matches!(self.config.network_mode, SandboxNetworkMode::Isolated) {
            args.push("--network=none".to_owned());
        }

        let mut mounts_scratch = false;
        for mount in &self.config.mounts {
            let norm_target = normalize_posix_container_path(&mount.container_path)?;
            if norm_target == "/scratch" {
                mounts_scratch = true;
            }
            let mode = if mount.read_only { "ro" } else { "rw" };
            args.push("-v".to_owned());
            args.push(format!(
                "{}:{}:{}",
                mount.host_path.display(),
                mount.container_path.display(),
                mode
            ));
        }

        if let Some(scratch) = &self.config.scratch_dir {
            if !mounts_scratch {
                args.push("-v".to_owned());
                args.push(format!("{}:/scratch:rw", scratch.display()));
                args.push("-w".to_owned());
                args.push("/scratch".to_owned());
            }
        } else if !mounts_scratch {
            args.push("--tmpfs".to_owned());
            args.push("/scratch:rw,nosuid,nodev,noexec,size=64m".to_owned());
            args.push("-w".to_owned());
            args.push("/scratch".to_owned());
        }

        for (key, value) in env_map {
            args.push("--env".to_owned());
            args.push(format!("{key}={value}"));
        }

        args.push(self.config.image.trim().to_owned());
        args.extend(command.iter().cloned());
        Ok(args)
    }

    /// Spawns a piped hardened container child process.
    pub fn spawn_piped_child(&self, command: &[String]) -> Result<Child, SandboxError> {
        let args = self.build_run_args(command)?;
        let runtime = self.config.runtime_binary.trim();
        let mut cmd = Command::new(runtime);
        cmd.args(&args);
        spawn_sandbox_command(cmd, runtime)
    }

    /// Runs a hardened container command to completion with timeout, output cap, and
    /// `AtomicKillSwitch` termination + container cleanup.
    pub async fn run_oneshot(
        &self,
        command: &[String],
        kill_switch: Option<&AtomicKillSwitch>,
    ) -> Result<SandboxOutput, SandboxError> {
        let mut args = self.build_run_args(command)?;
        let container_name = format!("ikshaka-sbx-{}", Uuid::now_v7());
        args.splice(1..1, ["--name".to_owned(), container_name.clone()]);

        let runtime = self.config.runtime_binary.trim();
        let mut cmd = Command::new(runtime);
        cmd.args(&args);

        let output = execute_piped_oneshot(
            cmd,
            runtime,
            self.config.timeout_secs,
            1_048_576,
            kill_switch,
        )
        .await?;

        if output.timed_out || output.killed_by_switch {
            let _ = StdCommand::new(runtime)
                .args(["rm", "-f", &container_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        Ok(output)
    }
}

/// Validates a container mount target as a POSIX absolute path (works uniformly on Linux, macOS, and Windows).
pub(crate) fn validate_posix_container_path(path: &Path) -> Result<(), SandboxError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(SandboxError::Validation {
            field: "mounts.container_path".to_owned(),
            reason: "container mount target must be free of NUL/control bytes".to_owned(),
        });
    }
    if !raw.starts_with('/') || raw.contains('\\') || raw.contains(':') {
        return Err(SandboxError::Validation {
            field: "mounts.container_path".to_owned(),
            reason: "container mount target must be an absolute POSIX path".to_owned(),
        });
    }
    let _ = normalize_posix_container_path(path)?;
    Ok(())
}

/// Validates container mounts against dangerous host/container targets and `-v` injection.
pub(crate) fn validate_container_mounts(
    config: &ContainerSandboxConfig,
) -> Result<(), SandboxError> {
    for mount in &config.mounts {
        reject_colon_outside_drive(&mount.host_path, "mounts.host_path")?;
        validate_posix_container_path(&mount.container_path)?;

        let norm_host = normalize_lexical(&mount.host_path)?;
        let norm_container = normalize_posix_container_path(&mount.container_path)?;

        if is_under_any_posix(&norm_container, ALWAYS_FORBIDDEN_PATHS)
            || is_under_any(&norm_host, ALWAYS_FORBIDDEN_PATHS)
        {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.forbidden_container_mount".to_owned(),
                reason: format!(
                    "mounting container runtime socket `{}` -> `{}` is strictly forbidden",
                    norm_host.display(),
                    norm_container
                ),
            });
        }
        if !mount.read_only
            && (norm_container == "/"
                || is_under_any_posix(&norm_container, SENSITIVE_RW_PREFIXES)
                || norm_host == Path::new("/")
                || is_under_any(&norm_host, SENSITIVE_RW_PREFIXES))
        {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.forbidden_rw_mount".to_owned(),
                reason: format!(
                    "read-write container mount targeting sensitive path `{}` -> `{}` is forbidden",
                    norm_host.display(),
                    norm_container
                ),
            });
        }
    }

    if let Some(scratch) = &config.scratch_dir {
        reject_colon_outside_drive(scratch, "scratch_dir")?;
        let norm_scratch = normalize_lexical(scratch)?;
        if is_under_any(&norm_scratch, ALWAYS_FORBIDDEN_PATHS)
            || norm_scratch == Path::new("/")
            || is_under_any(&norm_scratch, SENSITIVE_RW_PREFIXES)
        {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.forbidden_rw_mount".to_owned(),
                reason: format!(
                    "scratch_dir cannot target sensitive path `{}`",
                    norm_scratch.display()
                ),
            });
        }
    }

    Ok(())
}

fn normalize_posix_container_path(path: &Path) -> Result<String, SandboxError> {
    let raw = path.as_os_str().to_string_lossy();
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(SandboxError::PolicyViolation {
                    rule: "sandbox.path_traversal".to_owned(),
                    reason: format!("container mount path `{raw}` must not contain `..`"),
                });
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn is_under_any_posix(norm_path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| {
        norm_path == *prefix
            || (norm_path.len() > prefix.len()
                && norm_path.starts_with(prefix)
                && norm_path.as_bytes()[prefix.len()] == b'/')
    })
}

fn reject_colon_outside_drive(path: &Path, field: &str) -> Result<(), SandboxError> {
    let s = path.as_os_str().to_string_lossy();
    let tail = if s.len() >= 2 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic() {
        &s[2..]
    } else {
        &s
    };
    if tail.contains(':') {
        return Err(SandboxError::Validation {
            field: field.to_owned(),
            reason: format!("mount path `{s}` must not contain `:` delimiters"),
        });
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> Result<PathBuf, SandboxError> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(SandboxError::PolicyViolation {
                    rule: "sandbox.path_traversal".to_owned(),
                    reason: format!("mount path `{}` must not contain `..`", path.display()),
                });
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    Ok(out)
}

fn is_under_any(path: &Path, prefixes: &[&str]) -> bool {
    prefixes
        .iter()
        .any(|prefix| path == Path::new(prefix) || path.starts_with(Path::new(prefix)))
}
