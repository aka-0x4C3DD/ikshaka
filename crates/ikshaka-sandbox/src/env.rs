//! Fail-closed environment variable sanitization for local OS and hardened container sandboxes.

use std::collections::BTreeMap;

use ikshaka_policy::strip_ansi_and_control;

use crate::{ContainerSandboxConfig, LocalSandboxConfig, SandboxError, SandboxNetworkMode};

/// Environment variables stripped or locked at the sandbox boundary (`threat-model.md` §3.1).
pub const FORBIDDEN_SANDBOX_ENV_VARS: &[&str] = &[
    "HERMES_YOLO_MODE",
    "HERMES_HOME",
    "PYTHONPATH",
    "PYTHONUSERBASE",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "NODE_OPTIONS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "RUBYOPT",
    "PERL5OPT",
    "BASH_ENV",
    "ENV",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "GOOGLE_API_KEY",
];

const LOCKED_RUNTIME_ENV_VARS: &[&str] = &[
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "PATH",
    "PYTHONNOUSERSITE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "SYSTEMROOT",
];

#[cfg(target_os = "linux")]
const SANDBOX_SAFE_PATH: &str = "/sandbox-bin:/usr/local/bin:/usr/bin:/bin";
#[cfg(all(not(target_os = "linux"), not(windows)))]
const SANDBOX_SAFE_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const CONTAINER_SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Validates caller-supplied `extra_env` entries against NUL/ANSI control bytes and forbidden keys.
pub fn validate_extra_env(extra_env: &BTreeMap<String, String>) -> Result<(), SandboxError> {
    for (key, value) in extra_env {
        let trimmed = key.trim();
        if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('\0') {
            return Err(SandboxError::Validation {
                field: "extra_env".to_owned(),
                reason: format!("invalid environment variable name `{key}`"),
            });
        }
        if value.contains('\0') || strip_ansi_and_control(value) != *value {
            return Err(SandboxError::Validation {
                field: "extra_env".to_owned(),
                reason: format!("environment variable `{key}` contains NUL or control/ANSI bytes"),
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

/// Builds the minimal fail-closed environment map for a local OS sandbox launch.
pub fn build_sanitized_env(
    config: &LocalSandboxConfig,
) -> Result<BTreeMap<String, String>, SandboxError> {
    config.validate()?;
    reject_locked_runtime_overrides(&config.extra_env)?;

    let mut env = BTreeMap::new();
    #[cfg(target_os = "linux")]
    {
        env.insert("HERMES_HOME".to_owned(), "/hermes".to_owned());
        env.insert("HOME".to_owned(), "/scratch".to_owned());
        env.insert("TMPDIR".to_owned(), "/scratch".to_owned());
        env.insert("PATH".to_owned(), SANDBOX_SAFE_PATH.to_owned());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let hermes_home = config.hermes_home.to_string_lossy().into_owned();
        let scratch = config.scratch_dir.to_string_lossy().into_owned();
        env.insert("HERMES_HOME".to_owned(), hermes_home);
        env.insert("HOME".to_owned(), scratch.clone());
        env.insert("TMPDIR".to_owned(), scratch.clone());
        #[cfg(windows)]
        {
            let sys_root = windows_system_root();
            env.insert("TEMP".to_owned(), scratch.clone());
            env.insert("TMP".to_owned(), scratch.clone());
            env.insert("USERPROFILE".to_owned(), scratch);
            env.insert(
                "PATH".to_owned(),
                format!("{sys_root}\\System32;{sys_root}"),
            );
            env.insert("SystemRoot".to_owned(), sys_root);
        }
        #[cfg(not(windows))]
        {
            let _ = scratch;
            env.insert("PATH".to_owned(), SANDBOX_SAFE_PATH.to_owned());
        }
    }

    insert_locked_sanitizer_vars(&mut env, &config.network_mode, &config.extra_env);
    Ok(env)
}

/// Builds the minimal fail-closed `--env` map for a hardened OCI container launch.
pub fn build_container_env(
    config: &ContainerSandboxConfig,
) -> Result<BTreeMap<String, String>, SandboxError> {
    config.validate()?;
    reject_locked_runtime_overrides(&config.extra_env)?;

    let mut env = BTreeMap::new();
    env.insert("HERMES_HOME".to_owned(), "/hermes".to_owned());
    env.insert("HOME".to_owned(), "/scratch".to_owned());
    env.insert("TMPDIR".to_owned(), "/scratch".to_owned());
    env.insert("PATH".to_owned(), CONTAINER_SAFE_PATH.to_owned());

    insert_locked_sanitizer_vars(&mut env, &config.network_mode, &config.extra_env);
    Ok(env)
}

fn reject_locked_runtime_overrides(
    extra_env: &BTreeMap<String, String>,
) -> Result<(), SandboxError> {
    for key in extra_env.keys() {
        let trimmed = key.trim();
        if LOCKED_RUNTIME_ENV_VARS
            .iter()
            .any(|locked| locked.eq_ignore_ascii_case(trimmed))
        {
            return Err(SandboxError::PolicyViolation {
                rule: "sandbox.locked_env_var".to_owned(),
                reason: format!("cannot override sandbox-controlled runtime variable `{trimmed}`"),
            });
        }
    }
    Ok(())
}

fn insert_locked_sanitizer_vars(
    env: &mut BTreeMap<String, String>,
    network_mode: &SandboxNetworkMode,
    extra_env: &BTreeMap<String, String>,
) {
    env.insert("PYTHONPATH".to_owned(), String::new());
    env.insert("PYTHONUSERBASE".to_owned(), "/nonexistent".to_owned());
    env.insert("PYTHONNOUSERSITE".to_owned(), "1".to_owned());
    env.insert("NODE_OPTIONS".to_owned(), String::new());
    env.insert("LD_PRELOAD".to_owned(), String::new());

    if let SandboxNetworkMode::EgressProxy { proxy_url } = network_mode {
        let trimmed = proxy_url.trim().to_owned();
        env.insert("HTTP_PROXY".to_owned(), trimmed.clone());
        env.insert("HTTPS_PROXY".to_owned(), trimmed.clone());
        env.insert("http_proxy".to_owned(), trimmed.clone());
        env.insert("https_proxy".to_owned(), trimmed);
        env.insert("NO_PROXY".to_owned(), String::new());
        env.insert("no_proxy".to_owned(), String::new());
    }

    for (key, value) in extra_env {
        env.insert(key.trim().to_owned(), value.clone());
    }
}

#[cfg(windows)]
fn windows_system_root() -> String {
    std::env::var("SystemRoot")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains('\0') && strip_ansi_and_control(s) == *s)
        .unwrap_or_else(|| r"C:\Windows".to_owned())
}
