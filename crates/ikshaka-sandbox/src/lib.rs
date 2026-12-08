#![forbid(unsafe_code)]
//! OS and hardened OCI container sandboxing for Stage 2 BYO agents and media sub-tools.

pub mod error;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use error::SandboxError;
use ikshaka_core::DeploymentTopology;
use ikshaka_policy::{EgressPolicyConfig, strip_ansi_and_control};
use serde::{Deserialize, Serialize};

/// Environment variables stripped or locked at the sandbox boundary (`threat-model.md` §3.1).
pub const FORBIDDEN_SANDBOX_ENV_VARS: &[&str] = &[
    "HERMES_YOLO_MODE",
    "HERMES_HOME",
    "PYTHONPATH",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
];

/// Network egress mode enforced on a local sandbox or container runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxNetworkMode {
    /// Unshared network namespace / `--network=none` with zero outbound access.
    Isolated,
    /// Traffic routed exclusively through Ikshaka's SSRF-validated egress proxy.
    EgressProxy { proxy_url: String },
}

impl SandboxNetworkMode {
    /// Validates network mode configuration before sandbox launch.
    pub fn validate(&self) -> Result<(), SandboxError> {
        match self {
            Self::Isolated => Ok(()),
            Self::EgressProxy { proxy_url } => validate_proxy_url(proxy_url),
        }
    }
}

/// Bind mount specification for a hardened container execution environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerMount {
    pub host_path: PathBuf,
    pub container_path: PathBuf,
    pub read_only: bool,
}

/// Configuration for local OS-sandboxed BYO execution (`bubblewrap`, Seatbelt, AppContainer/Job).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSandboxConfig {
    pub hermes_home: PathBuf,
    pub readonly_mounts: Vec<PathBuf>,
    pub scratch_dir: PathBuf,
    pub network_mode: SandboxNetworkMode,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
}

impl LocalSandboxConfig {
    /// Validates all local OS sandbox invariants, failing closed on unsafe paths or env overrides.
    pub fn validate(&self) -> Result<(), SandboxError> {
        validate_local_sandbox_config(self)
    }
}

/// Configuration for hardened non-root OCI container execution (`docker` / `podman`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerSandboxConfig {
    pub runtime_binary: String,
    pub image: String,
    pub non_root_uid: u32,
    pub non_root_gid: u32,
    pub read_only_rootfs: bool,
    pub drop_all_capabilities: bool,
    pub no_new_privileges: bool,
    pub pids_limit: u32,
    pub memory_limit_mb: u64,
    pub cpu_quota_percent: Option<u32>,
    #[serde(default)]
    pub mounts: Vec<ContainerMount>,
    pub scratch_dir: Option<PathBuf>,
    pub network_mode: SandboxNetworkMode,
    pub timeout_secs: u64,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
}

impl ContainerSandboxConfig {
    /// Builds a hardened default configuration with non-root UID/GID, RO rootfs, `--cap-drop=ALL`,
    /// `no-new-privileges`, cgroup limits, and isolated networking.
    pub fn hardened(runtime_binary: impl Into<String>, image: impl Into<String>) -> Self {
        Self {
            runtime_binary: runtime_binary.into(),
            image: image.into(),
            non_root_uid: 65_534,
            non_root_gid: 65_534,
            read_only_rootfs: true,
            drop_all_capabilities: true,
            no_new_privileges: true,
            pids_limit: 128,
            memory_limit_mb: 512,
            cpu_quota_percent: Some(100),
            mounts: Vec::new(),
            scratch_dir: None,
            network_mode: SandboxNetworkMode::Isolated,
            timeout_secs: 60,
            extra_env: BTreeMap::new(),
        }
    }

    /// Validates all container hardening requirements, failing closed if any isolation flag is weakened.
    pub fn validate(&self) -> Result<(), SandboxError> {
        validate_container_sandbox_config(self)
    }
}

/// Builds the SSRF- and registry-hardened [`EgressPolicyConfig`] for sandboxed execution.
pub fn sandbox_egress_policy<I, S>(
    topology: DeploymentTopology,
    allowlisted_domains: I,
) -> EgressPolicyConfig
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    match topology {
        DeploymentTopology::OnPremAirGapped => {
            let mut cfg = EgressPolicyConfig::on_prem_airgapped(allowlisted_domains);
            cfg.in_agent_sandbox = true;
            cfg
        }
        DeploymentTopology::HybridEdgeCloud => {
            EgressPolicyConfig::hybrid_sandbox(allowlisted_domains)
        }
    }
}

/// Validates a [`LocalSandboxConfig`] against path-separation, timeout, network, and env rules.
pub fn validate_local_sandbox_config(config: &LocalSandboxConfig) -> Result<(), SandboxError> {
    validate_clean_path("hermes_home", &config.hermes_home)?;
    validate_clean_path("scratch_dir", &config.scratch_dir)?;

    if config.hermes_home == config.scratch_dir
        || config.scratch_dir.starts_with(&config.hermes_home)
        || config.hermes_home.starts_with(&config.scratch_dir)
    {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.path_isolation".to_owned(),
            reason: "scratch_dir must be strictly disjoint from read-only hermes_home".to_owned(),
        });
    }

    for mount in &config.readonly_mounts {
        validate_clean_path("readonly_mounts", mount)?;
        if mount == &config.scratch_dir {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.path_isolation".to_owned(),
                reason: "readonly_mounts must not collide with writable scratch_dir".to_owned(),
            });
        }
    }

    validate_positive_limits(config.timeout_secs, config.max_output_bytes)?;
    config.network_mode.validate()?;
    validate_extra_env(&config.extra_env)?;
    Ok(())
}

/// Validates a [`ContainerSandboxConfig`] against non-root, RO rootfs, `--cap-drop=ALL`, and cgroup rules.
pub fn validate_container_sandbox_config(
    config: &ContainerSandboxConfig,
) -> Result<(), SandboxError> {
    validate_runtime_binary(&config.runtime_binary)?;
    let image = config.image.trim();
    if image.is_empty() || image.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SandboxError::Validation {
            field: "image".to_owned(),
            reason: "container image must be non-empty without whitespace or control chars"
                .to_owned(),
        });
    }
    if config.non_root_uid == 0 || config.non_root_gid == 0 {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.container_non_root".to_owned(),
            reason: "container must run as non-root UID and GID".to_owned(),
        });
    }
    if !config.read_only_rootfs {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.container_ro_rootfs".to_owned(),
            reason: "container read_only_rootfs must be enabled".to_owned(),
        });
    }
    if !config.drop_all_capabilities {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.container_cap_drop_all".to_owned(),
            reason: "container drop_all_capabilities (--cap-drop=ALL) must be enabled".to_owned(),
        });
    }
    if !config.no_new_privileges {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.container_no_new_privileges".to_owned(),
            reason: "container no_new_privileges must be enabled".to_owned(),
        });
    }
    if config.pids_limit == 0 {
        return Err(SandboxError::Validation {
            field: "pids_limit".to_owned(),
            reason: "pids_limit must be greater than zero".to_owned(),
        });
    }
    if config.memory_limit_mb < 64 {
        return Err(SandboxError::Validation {
            field: "memory_limit_mb".to_owned(),
            reason: "memory_limit_mb must be at least 64 MiB".to_owned(),
        });
    }
    if config.cpu_quota_percent == Some(0) {
        return Err(SandboxError::Validation {
            field: "cpu_quota_percent".to_owned(),
            reason: "cpu_quota_percent must be positive when configured".to_owned(),
        });
    }
    if config.timeout_secs == 0 {
        return Err(SandboxError::Validation {
            field: "timeout_secs".to_owned(),
            reason: "timeout_secs must be greater than zero".to_owned(),
        });
    }
    for mount in &config.mounts {
        validate_clean_path("mounts.host_path", &mount.host_path)?;
        validate_clean_path("mounts.container_path", &mount.container_path)?;
        if !mount.container_path.is_absolute() {
            return Err(SandboxError::Validation {
                field: "mounts.container_path".to_owned(),
                reason: "container mount target must be an absolute path".to_owned(),
            });
        }
    }
    if let Some(scratch) = &config.scratch_dir {
        validate_clean_path("scratch_dir", scratch)?;
    }
    config.network_mode.validate()?;
    validate_extra_env(&config.extra_env)?;
    Ok(())
}

fn validate_clean_path(field: &str, path: &Path) -> Result<(), SandboxError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(SandboxError::Validation {
            field: field.to_owned(),
            reason: "path must be non-empty and free of NUL bytes".to_owned(),
        });
    }
    Ok(())
}

fn validate_positive_limits(
    timeout_secs: u64,
    max_output_bytes: usize,
) -> Result<(), SandboxError> {
    if timeout_secs == 0 {
        return Err(SandboxError::Validation {
            field: "timeout_secs".to_owned(),
            reason: "timeout_secs must be greater than zero".to_owned(),
        });
    }
    if max_output_bytes == 0 {
        return Err(SandboxError::Validation {
            field: "max_output_bytes".to_owned(),
            reason: "max_output_bytes must be greater than zero".to_owned(),
        });
    }
    Ok(())
}

fn validate_runtime_binary(binary: &str) -> Result<(), SandboxError> {
    let trimmed = binary.trim();
    if !matches!(trimmed, "docker" | "podman") {
        return Err(SandboxError::PolicyViolation {
            rule: "sandbox.allowed_container_runtime".to_owned(),
            reason: format!("unsupported container runtime `{trimmed}`; expected docker or podman"),
        });
    }
    Ok(())
}

fn validate_proxy_url(proxy_url: &str) -> Result<(), SandboxError> {
    let trimmed = proxy_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SandboxError::Validation {
            field: "network_mode.proxy_url".to_owned(),
            reason: "proxy URL must be non-empty without whitespace or control chars".to_owned(),
        });
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .ok_or_else(|| SandboxError::PolicyViolation {
            rule: "sandbox.proxy_scheme".to_owned(),
            reason: "proxy_url must use http://, https://, or socks5://".to_owned(),
        })?;
    if rest.is_empty() || rest.starts_with('/') {
        return Err(SandboxError::Validation {
            field: "network_mode.proxy_url".to_owned(),
            reason: "proxy_url must include a host".to_owned(),
        });
    }
    Ok(())
}

fn validate_extra_env(extra_env: &BTreeMap<String, String>) -> Result<(), SandboxError> {
    for (k, v) in extra_env {
        let trimmed = k.trim();
        if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('\0') {
            return Err(SandboxError::Validation {
                field: "extra_env".to_owned(),
                reason: format!("invalid environment variable name `{k}`"),
            });
        }
        if v.contains('\0') || strip_ansi_and_control(v) != *v {
            return Err(SandboxError::Validation {
                field: "extra_env".to_owned(),
                reason: format!("environment variable `{k}` contains NUL or control/ANSI bytes"),
            });
        }
        if FORBIDDEN_SANDBOX_ENV_VARS
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(trimmed))
        {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.locked_env_var".to_owned(),
                reason: format!("cannot override locked sandbox environment variable `{trimmed}`"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikshaka_core::CoreError;

    fn sample_local_config() -> LocalSandboxConfig {
        LocalSandboxConfig {
            hermes_home: PathBuf::from("/var/lib/ikshaka/hermes"),
            readonly_mounts: vec![PathBuf::from("/etc/ssl/certs")],
            scratch_dir: PathBuf::from("/tmp/ikshaka-scratch"),
            network_mode: SandboxNetworkMode::Isolated,
            timeout_secs: 60,
            max_output_bytes: 1_048_576,
            extra_env: BTreeMap::from([("LANG".to_owned(), "C.UTF-8".to_owned())]),
        }
    }

    #[test]
    fn local_sandbox_config_validates_and_rejects_overlap_or_locked_env() {
        let valid = sample_local_config();
        assert!(valid.validate().is_ok());

        let mut overlap = valid.clone();
        overlap.scratch_dir = overlap.hermes_home.join("scratch");
        assert!(matches!(
            overlap.validate(),
            Err(SandboxError::PolicyViolation { .. })
        ));

        for forbidden in ["HERMES_YOLO_MODE", "ld_preload", "PYTHONPATH"] {
            let mut tampered = valid.clone();
            tampered
                .extra_env
                .insert(forbidden.to_owned(), "1".to_owned());
            assert!(matches!(
                tampered.validate(),
                Err(SandboxError::PolicyViolation { .. })
            ));
        }

        let mut bad_proxy = valid;
        bad_proxy.network_mode = SandboxNetworkMode::EgressProxy {
            proxy_url: "ftp://127.0.0.1:8080".to_owned(),
        };
        assert!(matches!(
            bad_proxy.validate(),
            Err(SandboxError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn container_sandbox_config_enforces_all_hardening_guards() {
        let valid = ContainerSandboxConfig::hardened("podman", "alpine:3.21");
        assert!(valid.validate().is_ok());

        let mut root_uid = valid.clone();
        root_uid.non_root_uid = 0;
        assert!(matches!(
            root_uid.validate(),
            Err(SandboxError::PolicyViolation { .. })
        ));

        let mut writable_root = valid.clone();
        writable_root.read_only_rootfs = false;
        assert!(matches!(
            writable_root.validate(),
            Err(SandboxError::PolicyViolation { .. })
        ));

        let mut no_cap_drop = valid.clone();
        no_cap_drop.drop_all_capabilities = false;
        assert!(matches!(
            no_cap_drop.validate(),
            Err(SandboxError::PolicyViolation { .. })
        ));

        let mut allow_priv = valid.clone();
        allow_priv.no_new_privileges = false;
        assert!(matches!(
            allow_priv.validate(),
            Err(SandboxError::PolicyViolation { .. })
        ));

        let mut bad_runtime = valid;
        bad_runtime.runtime_binary = "runc-unchecked".to_owned();
        assert!(matches!(
            bad_runtime.validate(),
            Err(SandboxError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn sandbox_error_converts_cleanly_to_core_error() {
        let core: CoreError = SandboxError::PolicyViolation {
            rule: "sandbox.test".to_owned(),
            reason: "denied".to_owned(),
        }
        .into();
        assert!(matches!(core, CoreError::PolicyViolation { .. }));

        let mut ansi_cfg = sample_local_config();
        ansi_cfg
            .extra_env
            .insert("SAFE_VAR".to_owned(), "\x1b[31mred".to_owned());
        assert!(matches!(
            ansi_cfg.validate(),
            Err(SandboxError::Validation { .. })
        ));

        let hybrid = sandbox_egress_policy(DeploymentTopology::HybridEdgeCloud, ["nvd.nist.gov"]);
        assert!(hybrid.in_agent_sandbox);
        assert!(hybrid.require_https);
    }
}
