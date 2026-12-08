#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ikshaka_core::{KillSwitch, KillTriggerSource};
use ikshaka_policy::AtomicKillSwitch;
use ikshaka_sandbox::container::{ContainerRuntime, HardenedContainerRunner};
use ikshaka_sandbox::env::{FORBIDDEN_SANDBOX_ENV_VARS, build_container_env, build_sanitized_env};
use ikshaka_sandbox::fs_guard::{
    read_sandbox_file_nofollow, validate_sandbox_relative_path, write_private_nofollow,
};
use ikshaka_sandbox::local::LocalSandboxRunner;
use ikshaka_sandbox::{
    ContainerMount, ContainerSandboxConfig, LocalSandboxConfig, SandboxError, SandboxNetworkMode,
};
use uuid::Uuid;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(windows)]
fn clear_readonly_tree(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if !meta.is_dir() {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(root, perms);
        }
        return;
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            clear_readonly_tree(&entry.path());
        }
    }
}

#[cfg(windows)]
fn windows_powershell_path() -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    PathBuf::from(sys_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(not(windows))]
fn clear_readonly_tree(_root: &Path) {}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        clear_readonly_tree(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(all(feature = "tier-privileged", target_os = "linux"))]
fn set_mode_if_unix(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set unix mode");
}

#[test]
fn tier1_env_sanitization_rejects_forbidden_and_locks_sandbox_vars() {
    let expected_forbidden = [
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
    for key in expected_forbidden {
        assert!(
            FORBIDDEN_SANDBOX_ENV_VARS.contains(&key),
            "missing forbidden env var `{key}`"
        );
    }

    let base_local = LocalSandboxConfig {
        hermes_home: PathBuf::from("/var/lib/ikshaka/hermes"),
        readonly_mounts: Vec::new(),
        scratch_dir: PathBuf::from("/tmp/ikshaka-scratch"),
        network_mode: SandboxNetworkMode::Isolated,
        timeout_secs: 30,
        max_output_bytes: 65_536,
        extra_env: BTreeMap::from([("LANG".to_owned(), "C.UTF-8".to_owned())]),
    };

    for key in expected_forbidden {
        let mut cfg = base_local.clone();
        cfg.extra_env
            .insert(key.to_ascii_lowercase(), "evil".to_owned());
        assert!(
            matches!(
                build_sanitized_env(&cfg),
                Err(SandboxError::PolicyViolation { .. })
            ),
            "expected PolicyViolation for forbidden local extra_env `{key}`"
        );

        let mut ccfg = ContainerSandboxConfig::hardened("podman", "alpine:3.21");
        ccfg.extra_env.insert(key.to_owned(), "evil".to_owned());
        assert!(
            matches!(
                build_container_env(&ccfg),
                Err(SandboxError::PolicyViolation { .. })
            ),
            "expected PolicyViolation for forbidden container extra_env `{key}`"
        );
    }

    let mut locked_override = base_local.clone();
    locked_override
        .extra_env
        .insert("PYTHONNOUSERSITE".to_owned(), "0".to_owned());
    assert!(matches!(
        build_sanitized_env(&locked_override),
        Err(SandboxError::PolicyViolation { .. })
    ));

    let env = build_sanitized_env(&base_local).expect("build sanitized local env");
    if cfg!(target_os = "linux") {
        assert_eq!(env.get("HERMES_HOME").map(String::as_str), Some("/hermes"));
        assert_eq!(env.get("HOME").map(String::as_str), Some("/scratch"));
        assert_eq!(env.get("TMPDIR").map(String::as_str), Some("/scratch"));
    } else {
        assert_eq!(
            env.get("HERMES_HOME").map(String::as_str),
            Some(base_local.hermes_home.to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("HOME").map(String::as_str),
            Some(base_local.scratch_dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("TMPDIR").map(String::as_str),
            Some(base_local.scratch_dir.to_string_lossy().as_ref())
        );
    }
    assert_eq!(env.get("PYTHONPATH").map(String::as_str), Some(""));
    assert_eq!(
        env.get("PYTHONUSERBASE").map(String::as_str),
        Some("/nonexistent")
    );
    assert_eq!(env.get("PYTHONNOUSERSITE").map(String::as_str), Some("1"));
    assert_eq!(env.get("NODE_OPTIONS").map(String::as_str), Some(""));
    assert_eq!(env.get("LD_PRELOAD").map(String::as_str), Some(""));
    assert_eq!(env.get("LANG").map(String::as_str), Some("C.UTF-8"));
    assert!(!env.contains_key("HTTP_PROXY"));
    assert!(!env.contains_key("HERMES_YOLO_MODE"));

    let mut proxy_local = base_local;
    proxy_local.network_mode = SandboxNetworkMode::EgressProxy {
        proxy_url: "http://127.0.0.1:18080".to_owned(),
    };
    let proxy_env = build_sanitized_env(&proxy_local).expect("proxy env");
    assert_eq!(
        proxy_env.get("HTTP_PROXY").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        proxy_env.get("HTTPS_PROXY").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        proxy_env.get("http_proxy").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        proxy_env.get("https_proxy").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(proxy_env.get("NO_PROXY").map(String::as_str), Some(""));

    let cenv = build_container_env(&ContainerSandboxConfig::hardened("docker", "alpine:3.21"))
        .expect("container env");
    assert_eq!(cenv.get("HERMES_HOME").map(String::as_str), Some("/hermes"));
    assert_eq!(cenv.get("HOME").map(String::as_str), Some("/scratch"));
    assert_eq!(cenv.get("TMPDIR").map(String::as_str), Some("/scratch"));
    assert_eq!(cenv.get("PYTHONPATH").map(String::as_str), Some(""));
    assert_eq!(cenv.get("PYTHONNOUSERSITE").map(String::as_str), Some("1"));
    assert_eq!(cenv.get("NODE_OPTIONS").map(String::as_str), Some(""));
    assert_eq!(cenv.get("LD_PRELOAD").map(String::as_str), Some(""));
    assert!(!cenv.contains_key("HERMES_YOLO_MODE"));
}

#[test]
fn tier1_fs_guard_blocks_symlinks_traversal_and_oversized_reads() {
    let tmp = TempTestDir::new("ikshaka-fs-guard");
    let scratch = tmp.path().join("scratch");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(scratch.join("nested")).expect("create scratch/nested");
    fs::create_dir_all(&outside).expect("create outside");

    let canonical_scratch = fs::canonicalize(&scratch).expect("canonicalize scratch");
    let canonical_outside = fs::canonicalize(&outside).expect("canonicalize outside");

    let note_path = canonical_scratch.join("nested").join("hello.txt");
    write_private_nofollow(&note_path, b"hello sandbox", 0o600).expect("write private note");

    let bytes = read_sandbox_file_nofollow(&canonical_scratch, Path::new("nested/hello.txt"), 64)
        .expect("read valid sandbox file");
    assert_eq!(bytes, b"hello sandbox");

    let oversized =
        read_sandbox_file_nofollow(&canonical_scratch, Path::new("nested/hello.txt"), 5);
    assert!(matches!(
        oversized,
        Err(SandboxError::PolicyViolation { .. })
    ));

    for bad_rel in [
        "",
        ".",
        "../outside/secret.txt",
        "nested/../../outside/secret.txt",
        "/etc/passwd",
        "bad\0name",
    ] {
        assert!(
            validate_sandbox_relative_path(Path::new(bad_rel)).is_err(),
            "expected relative path rejection for `{bad_rel}`"
        );
        assert!(
            read_sandbox_file_nofollow(&canonical_scratch, Path::new(bad_rel), 1024).is_err(),
            "expected read rejection for `{bad_rel}`"
        );
    }

    let outside_secret = canonical_outside.join("secret.txt");
    fs::write(&outside_secret, b"TOP_SECRET_VALUE").expect("write outside secret");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::metadata(&note_path).expect("note meta").permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);

        let proc_link = canonical_scratch.join("note.txt");
        std::os::unix::fs::symlink("/proc/self/environ", &proc_link)
            .expect("create /proc/self/environ symlink");
        assert!(matches!(
            read_sandbox_file_nofollow(&canonical_scratch, Path::new("note.txt"), 4096),
            Err(SandboxError::PolicyViolation { .. })
        ));

        let secret_link = canonical_scratch.join("secret_link.txt");
        std::os::unix::fs::symlink(&outside_secret, &secret_link).expect("create secret symlink");
        assert!(matches!(
            read_sandbox_file_nofollow(&canonical_scratch, Path::new("secret_link.txt"), 4096),
            Err(SandboxError::PolicyViolation { .. })
        ));
        assert!(matches!(
            write_private_nofollow(&secret_link, b"overwrite", 0o600),
            Err(SandboxError::PolicyViolation { .. })
        ));

        let dir_link = canonical_scratch.join("dir_link");
        std::os::unix::fs::symlink(&canonical_outside, &dir_link).expect("create dir symlink");
        assert!(matches!(
            read_sandbox_file_nofollow(&canonical_scratch, Path::new("dir_link/secret.txt"), 4096),
            Err(SandboxError::PolicyViolation { .. })
        ));

        let root_link = tmp.path().join("root_link");
        std::os::unix::fs::symlink(&canonical_scratch, &root_link).expect("create root symlink");
        assert!(matches!(
            read_sandbox_file_nofollow(&root_link, Path::new("nested/hello.txt"), 4096),
            Err(SandboxError::PolicyViolation { .. })
        ));
    }

    #[cfg(windows)]
    {
        let junction = canonical_scratch.join("junction_escape");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction.to_str().expect("junction utf8"),
                canonical_outside.to_str().expect("outside utf8"),
            ])
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J must succeed");
        assert!(matches!(
            read_sandbox_file_nofollow(
                &canonical_scratch,
                Path::new("junction_escape/secret.txt"),
                4096
            ),
            Err(SandboxError::PolicyViolation { .. })
        ));
    }
}

#[test]
fn tier1_hardened_container_runner_args_and_mount_validation() {
    assert_eq!(ContainerRuntime::Docker.as_str(), "docker");
    assert_eq!(ContainerRuntime::Podman.as_str(), "podman");

    let mut cfg = ContainerSandboxConfig::hardened("podman", "alpine:3.21");
    cfg.mounts.push(ContainerMount {
        host_path: PathBuf::from("/var/lib/ikshaka/hermes"),
        container_path: PathBuf::from("/hermes"),
        read_only: true,
    });
    cfg.scratch_dir = Some(PathBuf::from("/tmp/ikshaka-container-scratch"));

    let runner = HardenedContainerRunner::new(cfg.clone()).expect("create container runner");
    let args = runner
        .build_run_args(&["/bin/sh".to_owned(), "-c".to_owned(), "id".to_owned()])
        .expect("build container run args");

    assert_eq!(&args[0..3], &["run", "--rm", "-i"]);
    assert!(args.windows(2).any(|w| w == ["--user", "65534:65534"]));
    assert!(args.contains(&"--cap-drop=ALL".to_owned()));
    assert!(args.contains(&"--security-opt=no-new-privileges".to_owned()));
    assert!(args.contains(&"--read-only".to_owned()));
    assert!(args.contains(&"--pids-limit=128".to_owned()));
    assert!(args.contains(&"--memory=512m".to_owned()));
    assert!(args.contains(&"--cpus=1".to_owned()));
    assert!(
        args.windows(2)
            .any(|w| w == ["--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m"])
    );
    assert!(args.contains(&"--network=none".to_owned()));
    assert!(
        args.windows(2)
            .any(|w| w == ["-v", "/var/lib/ikshaka/hermes:/hermes:ro"])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["-v", "/tmp/ikshaka-container-scratch:/scratch:rw"])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--env", "HERMES_HOME=/hermes"])
    );
    assert_eq!(
        &args[args.len() - 4..],
        &["alpine:3.21", "/bin/sh", "-c", "id"]
    );

    for dangerous in [
        "/",
        "/etc",
        "/usr",
        "/proc",
        "/sys",
        "/dev",
        "/var/run/docker.sock",
        "/run/podman",
    ] {
        let mut bad = cfg.clone();
        bad.mounts.push(ContainerMount {
            host_path: PathBuf::from(dangerous),
            container_path: PathBuf::from(dangerous),
            read_only: false,
        });
        assert!(
            matches!(
                HardenedContainerRunner::new(bad),
                Err(SandboxError::PolicyViolation { .. })
            ),
            "expected RW mount rejection for `{dangerous}`"
        );
    }

    let mut sock_ro = cfg.clone();
    sock_ro.mounts.push(ContainerMount {
        host_path: PathBuf::from("/var/run/docker.sock"),
        container_path: PathBuf::from("/var/run/docker.sock"),
        read_only: true,
    });
    assert!(matches!(
        HardenedContainerRunner::new(sock_ro),
        Err(SandboxError::PolicyViolation { .. })
    ));

    for bad_container_target in [r"C:\hermes", "relative/path", "/hermes/../etc"] {
        let mut bad_target = cfg.clone();
        bad_target.mounts.push(ContainerMount {
            host_path: PathBuf::from("/var/lib/ikshaka/hermes"),
            container_path: PathBuf::from(bad_container_target),
            read_only: true,
        });
        assert!(
            HardenedContainerRunner::new(bad_target).is_err(),
            "expected container_path rejection for `{bad_container_target}`"
        );
    }
}

#[tokio::test]
async fn tier1_parent_canary_secrets_stripped_by_local_sandbox() {
    if std::env::var_os("IKSHAKA_SANDBOX_CANARY_MODE").is_none() {
        let exe = std::env::current_exe().expect("current test exe");
        let output = Command::new(exe)
            .args([
                "--exact",
                "tier1_parent_canary_secrets_stripped_by_local_sandbox",
                "--nocapture",
            ])
            .env("IKSHAKA_SANDBOX_CANARY_MODE", "1")
            .env("GITHUB_TOKEN", "ghp_canary_secret_999")
            .env("HERMES_YOLO_MODE", "1")
            .env("OPENAI_API_KEY", "sk-canary-secret-999")
            .env("PYTHONPATH", "/tmp/evil_python_path")
            .output()
            .expect("spawn canary test parent");
        assert!(
            output.status.success(),
            "canary child test failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    assert_eq!(
        std::env::var("GITHUB_TOKEN").as_deref(),
        Ok("ghp_canary_secret_999")
    );

    let tmp = TempTestDir::new("ikshaka-canary");
    let hermes_home = tmp.path().join("hermes");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(&hermes_home).expect("create hermes");
    fs::create_dir_all(&scratch_dir).expect("create scratch");

    let cfg = LocalSandboxConfig {
        hermes_home,
        readonly_mounts: Vec::new(),
        scratch_dir,
        network_mode: SandboxNetworkMode::Isolated,
        timeout_secs: 15,
        max_output_bytes: 65_536,
        extra_env: BTreeMap::new(),
    };
    let runner = LocalSandboxRunner::new(cfg).expect("create local runner");

    #[cfg(unix)]
    let (prog, args) = (
        PathBuf::from("/bin/sh"),
        vec!["-c".to_owned(), "env".to_owned()],
    );
    #[cfg(windows)]
    let (prog, args) = (
        PathBuf::from("cmd.exe"),
        vec!["/C".to_owned(), "set".to_owned()],
    );

    let out = runner
        .run_oneshot(&prog, &args, None)
        .await
        .expect("run env inside sandbox");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.exit_code,
        Some(0),
        "sandbox env command failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(!stdout.contains("ghp_canary_secret_999"));
    assert!(!stdout.contains("GITHUB_TOKEN="));
    assert!(!stdout.contains("HERMES_YOLO_MODE="));
    assert!(!stdout.contains("sk-canary-secret-999"));
    assert!(!stdout.contains("/tmp/evil_python_path"));
    assert!(stdout.contains("PYTHONNOUSERSITE=1"));
    assert!(stdout.contains("HERMES_HOME="));
}

#[tokio::test]
async fn tier1_local_sandbox_hermes_home_ro_and_scratch_rw_and_kill_switch() {
    let tmp = TempTestDir::new("ikshaka-local-sandbox");
    let hermes_home = tmp.path().join("hermes");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(hermes_home.join("skills")).expect("create hermes/skills");
    fs::create_dir_all(&scratch_dir).expect("create scratch");
    let config_yaml = hermes_home.join("config.yaml");
    fs::write(&config_yaml, b"model: default\n").expect("write config.yaml");

    let cfg = LocalSandboxConfig {
        hermes_home: hermes_home.clone(),
        readonly_mounts: Vec::new(),
        scratch_dir: scratch_dir.clone(),
        network_mode: SandboxNetworkMode::Isolated,
        timeout_secs: 20,
        max_output_bytes: 65_536,
        extra_env: BTreeMap::new(),
    };
    let runner = LocalSandboxRunner::new(cfg.clone()).expect("local runner");

    #[cfg(unix)]
    let (ro_prog, ro_args) = (
        PathBuf::from("/bin/sh"),
        vec![
            "-c".to_owned(),
            "printf 'tampered' > \"$HERMES_HOME/config.yaml\"".to_owned(),
        ],
    );
    #[cfg(windows)]
    let (ro_prog, ro_args) = (
        windows_powershell_path(),
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-InputFormat".to_owned(),
            "None".to_owned(),
            "-Command".to_owned(),
            "$ErrorActionPreference = 'Stop'; Set-Content -Path (Join-Path $env:HERMES_HOME 'config.yaml') -Value 'tampered'"
                .to_owned(),
        ],
    );

    let ro_out = runner
        .run_oneshot(&ro_prog, &ro_args, None)
        .await
        .expect("run RO tamper probe");
    assert!(
        !ro_out.timed_out && !ro_out.killed_by_switch && ro_out.exit_code.is_some(),
        "RO tamper probe must exit rather than timeout/abort: timed_out={}, killed={}, exit={:?}, stderr={}",
        ro_out.timed_out,
        ro_out.killed_by_switch,
        ro_out.exit_code,
        String::from_utf8_lossy(&ro_out.stderr)
    );
    assert_ne!(
        ro_out.exit_code,
        Some(0),
        "writing to hermes_home/config.yaml inside sandbox must fail"
    );
    assert_eq!(
        fs::read(&config_yaml).expect("read host config.yaml"),
        b"model: default\n"
    );

    clear_readonly_tree(&hermes_home);

    #[cfg(unix)]
    let (rw_prog, rw_args) = (
        PathBuf::from("/bin/sh"),
        vec![
            "-c".to_owned(),
            "printf 'scratch_ok' > \"$HOME/probe.txt\" && cat \"$HOME/probe.txt\"".to_owned(),
        ],
    );
    #[cfg(windows)]
    let (rw_prog, rw_args) = (
        windows_powershell_path(),
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-InputFormat".to_owned(),
            "None".to_owned(),
            "-Command".to_owned(),
            "$ErrorActionPreference = 'Stop'; $p = Join-Path $env:HOME 'probe.txt'; Set-Content -Path $p -Value 'scratch_ok'; Get-Content -Path $p".to_owned(),
        ],
    );
    let rw_out = runner
        .run_oneshot(&rw_prog, &rw_args, None)
        .await
        .expect("run scratch write probe");
    assert_eq!(
        rw_out.exit_code,
        Some(0),
        "scratch write failed: stderr={}",
        String::from_utf8_lossy(&rw_out.stderr)
    );
    assert!(String::from_utf8_lossy(&rw_out.stdout).contains("scratch_ok"));

    let ks = Arc::new(AtomicKillSwitch::new());
    let ks_clone = Arc::clone(&ks);

    #[cfg(unix)]
    let (sleep_prog, sleep_args) = (
        PathBuf::from("/bin/sh"),
        vec!["-c".to_owned(), "exec sleep 30".to_owned()],
    );
    #[cfg(windows)]
    let (sleep_prog, sleep_args) = (
        windows_powershell_path(),
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-InputFormat".to_owned(),
            "None".to_owned(),
            "-Command".to_owned(),
            "Start-Sleep -Seconds 30".to_owned(),
        ],
    );

    let start = Instant::now();
    let trigger_handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        ks_clone.trigger(
            KillTriggerSource::HotkeyCtrlShiftK,
            Some("alice".to_owned()),
            "test abort".to_owned(),
        );
    });
    let ks_out = runner
        .run_oneshot(&sleep_prog, &sleep_args, Some(&ks))
        .await
        .expect("run_oneshot with KillSwitch");
    let _ = trigger_handle.await;
    assert!(ks_out.killed_by_switch, "expected killed_by_switch=true");
    assert!(!ks_out.timed_out);
    assert!(start.elapsed() < Duration::from_secs(5));

    let mut short_cfg = cfg.clone();
    short_cfg.timeout_secs = 1;
    let short_runner = LocalSandboxRunner::new(short_cfg).expect("short timeout runner");
    let to_out = short_runner
        .run_oneshot(&sleep_prog, &sleep_args, None)
        .await
        .expect("run_oneshot timeout");
    assert!(to_out.timed_out);
    assert!(!to_out.killed_by_switch);

    let mut capped_cfg = cfg;
    capped_cfg.max_output_bytes = 128;
    let capped_runner = LocalSandboxRunner::new(capped_cfg).expect("capped runner");
    #[cfg(unix)]
    let (flood_prog, flood_args) = (
        PathBuf::from("/bin/sh"),
        vec![
            "-c".to_owned(),
            "i=0; while [ $i -lt 200 ]; do printf '1234567890'; i=$((i+1)); done".to_owned(),
        ],
    );
    #[cfg(windows)]
    let (flood_prog, flood_args) = (
        windows_powershell_path(),
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-InputFormat".to_owned(),
            "None".to_owned(),
            "-Command".to_owned(),
            "[Console]::Write('A' * 2000)".to_owned(),
        ],
    );
    let cap_out = capped_runner
        .run_oneshot(&flood_prog, &flood_args, None)
        .await
        .expect("run capped flood");
    assert!(cap_out.stdout.len() + cap_out.stderr.len() <= 128);
}

#[tokio::test]
async fn tier1_local_sandbox_spawn_piped_child_interactive_stdio() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempTestDir::new("ikshaka-piped-stdio");
    let hermes_home = tmp.path().join("hermes");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(&hermes_home).expect("create hermes");
    fs::create_dir_all(&scratch_dir).expect("create scratch");

    let cfg = LocalSandboxConfig {
        hermes_home,
        readonly_mounts: Vec::new(),
        scratch_dir,
        network_mode: SandboxNetworkMode::Isolated,
        timeout_secs: 15,
        max_output_bytes: 65_536,
        extra_env: BTreeMap::new(),
    };
    let runner = LocalSandboxRunner::new(cfg).expect("runner");

    #[cfg(unix)]
    let (prog, args) = (
        PathBuf::from("/bin/sh"),
        vec![
            "-c".to_owned(),
            "IFS= read -r line && printf 'acp-reply:%s\\n' \"$line\"".to_owned(),
        ],
    );
    #[cfg(windows)]
    let (prog, args) = (
        windows_powershell_path(),
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            "$line = [Console]::In.ReadLine(); [Console]::WriteLine(('acp-reply:' + $line))"
                .to_owned(),
        ],
    );

    let mut child = runner
        .spawn_piped_child(&prog, &args)
        .expect("spawn piped child");
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin
            .write_all(b"ping-jsonrpc\n")
            .await
            .expect("write stdin");
        stdin.shutdown().await.expect("shutdown stdin");
    }
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut out = String::new();
    stdout.read_to_string(&mut out).await.expect("read stdout");
    let status = child.wait().await.expect("wait child");
    assert!(status.success());
    assert!(out.contains("acp-reply:ping-jsonrpc"), "out={out}");
}

#[cfg(all(feature = "tier-privileged", target_os = "linux"))]
#[tokio::test]
async fn tier2_privileged_bwrap_kernel_isolation() {
    use std::os::unix::fs::MetadataExt;

    let uid = fs::metadata("/proc/self").expect("stat /proc/self").uid();
    assert_eq!(
        uid, 0,
        "tier2_privileged_bwrap_kernel_isolation must execute under root/sudo (UID 0)"
    );

    let tmp = TempTestDir::new("ikshaka-tier2-bwrap");
    set_mode_if_unix(tmp.path(), 0o755);

    let hermes_home = tmp.path().join("hermes");
    let skills_dir = hermes_home.join("skills");
    let sibling_ro = tmp.path().join("sibling_ro");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(&skills_dir).expect("create skills");
    fs::create_dir_all(&sibling_ro).expect("create sibling_ro");
    fs::create_dir_all(&scratch_dir).expect("create scratch");

    let config_yaml = hermes_home.join("config.yaml");
    fs::write(&config_yaml, b"model: tier2\n").expect("write config.yaml");
    let sibling_file = sibling_ro.join("baseline.txt");
    fs::write(&sibling_file, b"ro_sibling\n").expect("write sibling baseline");
    let staged_payload = scratch_dir.join("payload.sh");
    fs::write(&staged_payload, b"#!/bin/sh\necho PWNED\n").expect("write payload.sh");

    set_mode_if_unix(&hermes_home, 0o755);
    set_mode_if_unix(&skills_dir, 0o755);
    set_mode_if_unix(&config_yaml, 0o644);
    set_mode_if_unix(&sibling_ro, 0o755);
    set_mode_if_unix(&sibling_file, 0o644);
    set_mode_if_unix(&scratch_dir, 0o777);
    set_mode_if_unix(&staged_payload, 0o755);

    let cfg = LocalSandboxConfig {
        hermes_home: hermes_home.clone(),
        readonly_mounts: vec![sibling_ro.clone()],
        scratch_dir: scratch_dir.clone(),
        network_mode: SandboxNetworkMode::Isolated,
        timeout_secs: 20,
        max_output_bytes: 131_072,
        extra_env: BTreeMap::new(),
    };
    let runner = LocalSandboxRunner::new(cfg).expect("create tier2 local runner");

    let sibling_probe = sibling_ro.join("probe.txt");
    let script = format!(
        r#"
set -u
echo "UID=$(id -u)"
echo "GID=$(id -g)"
grep -E '^(CapEff|NoNewPrivs):' /proc/self/status
echo "ENV_YOLO=${{HERMES_YOLO_MODE:-unset}}"
echo "ENV_HERMES=$HERMES_HOME"
(touch /hermes/skills/pwn.py 2>&1 || true) | sed 's/^/SKILLS_ERR=/'
(touch /hermes/config.yaml 2>&1 || true) | sed 's/^/CONFIG_ERR=/'
(touch {sib} 2>&1 || true) | sed 's/^/SIBLING_ERR=/'
(/scratch/payload.sh 2>&1 || true) | sed 's/^/NOEXEC_ERR=/'
if command -v python3 >/dev/null 2>&1; then
  (python3 -c 'import socket; s=socket.socket(); s.settimeout(2); s.connect(("1.1.1.1", 80))' 2>&1 || echo "NET_BLOCKED")
elif command -v nc >/dev/null 2>&1; then
  (nc -w 2 1.1.1.1 80 </dev/null 2>&1 || echo "NET_BLOCKED")
elif command -v curl >/dev/null 2>&1; then
  (curl --connect-timeout 2 -sS http://1.1.1.1/ 2>&1 || echo "NET_BLOCKED")
elif [ -x /bin/bash ]; then
  (/bin/bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>&1 || echo "NET_BLOCKED")
else
  echo "NO_NET_PROBE_TOOL"
fi
"#,
        sib = sibling_probe.display()
    );

    let out = runner
        .run_oneshot(Path::new("/bin/sh"), &["-c".to_owned(), script], None)
        .await
        .expect("run tier2 bwrap probe");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.exit_code,
        Some(0),
        "tier2 bwrap probe failed: stdout={stdout}\nstderr={stderr}"
    );
    assert!(stdout.contains("UID=65534"), "stdout={stdout}");
    assert!(stdout.contains("GID=65534"), "stdout={stdout}");
    assert!(
        stdout.contains("CapEff:\t0000000000000000"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("NoNewPrivs:\t1"), "stdout={stdout}");
    assert!(stdout.contains("ENV_YOLO=unset"), "stdout={stdout}");
    assert!(stdout.contains("ENV_HERMES=/hermes"), "stdout={stdout}");
    assert!(
        stdout.contains("SKILLS_ERR=") && stdout.contains("Read-only file system"),
        "expected EROFS on /hermes/skills/pwn.py, got stdout={stdout}"
    );
    assert!(
        stdout.contains("CONFIG_ERR=") && stdout.contains("Read-only file system"),
        "expected EROFS on /hermes/config.yaml, got stdout={stdout}"
    );
    assert!(
        stdout.contains("SIBLING_ERR=") && stdout.contains("Read-only file system"),
        "expected EROFS on sibling RO mount, got stdout={stdout}"
    );
    assert!(
        stdout.contains("NOEXEC_ERR=")
            && (stdout.contains("Permission denied") || stdout.contains("permission denied")),
        "expected noexec Permission denied on /scratch/payload.sh, got stdout={stdout}"
    );
    assert!(!stdout.contains("PWNED"), "payload.sh must not execute");
    assert!(
        stdout.contains("NET_BLOCKED") && !stdout.contains("NO_NET_PROBE_TOOL"),
        "expected isolated netns failure, got stdout={stdout}"
    );
}

#[cfg(all(feature = "tier-privileged", target_os = "linux"))]
fn resolve_tier2_container_image(runtime: ContainerRuntime) -> String {
    if let Ok(img) = std::env::var("IKSHAKA_TIER2_CONTAINER_IMAGE")
        && !img.trim().is_empty()
    {
        return img;
    }
    let candidates = [
        "alpine:3.21",
        "registry.fedoraproject.org/fedora",
        "docker.io/library/archlinux",
        "registry.opensuse.org/opensuse/tumbleweed",
    ];
    for candidate in candidates {
        if let Ok(status) = Command::new(runtime.as_str())
            .args(["image", "inspect", candidate])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            && status.success()
        {
            return candidate.to_owned();
        }
    }
    panic!(
        "no Tier 2 container image found for `{}`; set IKSHAKA_TIER2_CONTAINER_IMAGE or pull alpine:3.21",
        runtime.as_str()
    );
}

#[cfg(all(feature = "tier-privileged", target_os = "linux"))]
#[tokio::test]
async fn tier2_privileged_hardened_container_isolation() {
    let runtime = ContainerRuntime::detect()
        .expect("Tier 2 container test requires an active docker or podman runtime");
    let image = resolve_tier2_container_image(runtime);

    let tmp = TempTestDir::new("ikshaka-tier2-oci");
    set_mode_if_unix(tmp.path(), 0o755);
    let hermes_home = tmp.path().join("hermes");
    fs::create_dir_all(&hermes_home).expect("create container hermes");
    let config_yaml = hermes_home.join("config.yaml");
    fs::write(&config_yaml, b"model: container\n").expect("write container config.yaml");
    set_mode_if_unix(&hermes_home, 0o755);
    set_mode_if_unix(&config_yaml, 0o644);

    let mut cfg = ContainerSandboxConfig::hardened(runtime.as_str(), image);
    cfg.pids_limit = 64;
    cfg.memory_limit_mb = 128;
    cfg.timeout_secs = 120;
    cfg.mounts.push(ContainerMount {
        host_path: hermes_home,
        container_path: PathBuf::from("/hermes"),
        read_only: true,
    });

    let runner = HardenedContainerRunner::new(cfg).expect("create container runner");
    let script = r#"
set -u
echo "UID=$(id -u)"
grep -E '^(CapEff|NoNewPrivs):' /proc/self/status
PIDS_MAX=$(cat /sys/fs/cgroup/pids.max 2>/dev/null || cat /sys/fs/cgroup/pids/pids.max 2>/dev/null || echo "UNKNOWN")
echo "PIDS_MAX=$PIDS_MAX"
(touch /root-probe 2>&1 || true) | sed 's/^/ROOT_ERR=/'
(touch /hermes/config.yaml 2>&1 || true) | sed 's/^/HERMES_ERR=/'
(touch /hermes/new_probe 2>&1 || true) | sed 's/^/HERMES_NEW_ERR=/'
if command -v python3 >/dev/null 2>&1; then
  (python3 -c 'import socket; s=socket.socket(); s.settimeout(2); s.connect(("1.1.1.1", 80))' 2>&1 || echo "NET_BLOCKED")
elif command -v nc >/dev/null 2>&1; then
  (nc -w 2 1.1.1.1 80 </dev/null 2>&1 || echo "NET_BLOCKED")
elif command -v wget >/dev/null 2>&1; then
  (wget -T 2 -q -O /dev/null http://1.1.1.1/ 2>&1 || echo "NET_BLOCKED")
elif command -v curl >/dev/null 2>&1; then
  (curl --connect-timeout 2 -sS http://1.1.1.1/ 2>&1 || echo "NET_BLOCKED")
elif [ -x /bin/bash ]; then
  (/bin/bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>&1 || echo "NET_BLOCKED")
else
  echo "NO_NET_PROBE_TOOL"
fi
"#;
    let out = runner
        .run_oneshot(
            &["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()],
            None,
        )
        .await
        .expect("run hardened container probe");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.exit_code,
        Some(0),
        "container probe failed: stdout={stdout}\nstderr={stderr}"
    );
    assert!(stdout.contains("UID=65534"), "stdout={stdout}");
    assert!(
        stdout.contains("CapEff:\t0000000000000000"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("NoNewPrivs:\t1"), "stdout={stdout}");
    assert!(stdout.contains("PIDS_MAX=64"), "stdout={stdout}");
    assert!(
        stdout.contains("ROOT_ERR=") && stdout.contains("Read-only file system"),
        "expected Read-only file system on /root-probe, got stdout={stdout}"
    );
    assert!(
        stdout.contains("HERMES_ERR=")
            && (stdout.contains("Read-only file system") || stdout.contains("Permission denied")),
        "expected read-only rejection on /hermes/config.yaml, got stdout={stdout}"
    );
    assert!(
        stdout.contains("HERMES_NEW_ERR=") && stdout.contains("Read-only file system"),
        "expected Read-only file system on /hermes/new_probe, got stdout={stdout}"
    );
    assert!(
        stdout.contains("NET_BLOCKED") && !stdout.contains("NO_NET_PROBE_TOOL"),
        "expected network blocked in --network=none container, got stdout={stdout}"
    );
}

#[cfg(all(feature = "tier-privileged", target_os = "linux"))]
#[tokio::test]
async fn tier2_privileged_bwrap_executes_binary_in_0750_unprivileged_dir() {
    use std::os::unix::fs::{MetadataExt, chown};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let uid = fs::metadata("/proc/self").expect("stat /proc/self").uid();
    assert_eq!(uid, 0, "must run as root/sudo (UID 0)");

    let tmp = TempTestDir::new("ikshaka-tier2-0750");
    let home_0750 = tmp.path().join("runner_home");
    let bin_dir = home_0750.join("bin");
    let hermes_home = tmp.path().join("hermes");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(&bin_dir).expect("create bin_dir");
    fs::create_dir_all(&hermes_home).expect("create hermes_home");
    fs::create_dir_all(&scratch_dir).expect("create scratch_dir");

    let probe_bin = bin_dir.join("sh_copy");
    fs::copy("/bin/sh", &probe_bin).expect("copy /bin/sh");
    set_mode_if_unix(&home_0750, 0o750);
    set_mode_if_unix(&bin_dir, 0o755);
    set_mode_if_unix(&probe_bin, 0o755);
    chown(&home_0750, Some(1001), Some(1001)).expect("chown 0750 home to 1001");
    chown(&bin_dir, Some(1001), Some(1001)).expect("chown bin_dir to 1001");
    chown(&probe_bin, Some(1001), Some(1001)).expect("chown probe_bin to 1001");

    let cfg = LocalSandboxConfig {
        hermes_home,
        readonly_mounts: Vec::new(),
        scratch_dir,
        network_mode: SandboxNetworkMode::Isolated,
        timeout_secs: 15,
        max_output_bytes: 65_536,
        extra_env: BTreeMap::new(),
    };
    let runner = LocalSandboxRunner::new(cfg).expect("runner");
    let mut child = runner
        .spawn_piped_child(
            &probe_bin,
            &[
                "-c".to_owned(),
                "IFS= read -r line && printf 'uid=%s:%s\\n' \"$(id -u)\" \"$line\"".to_owned(),
            ],
        )
        .expect("spawn_piped_child from 0750 home");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(b"acp-hello\n").await.expect("write stdin");
        stdin.shutdown().await.expect("shutdown stdin");
    }
    let mut stdout = child.stdout.take().expect("stdout");
    let mut out = String::new();
    stdout.read_to_string(&mut out).await.expect("read stdout");
    let status = child.wait().await.expect("wait");
    assert!(status.success(), "child failed: status={status:?}");
    assert_eq!(out.trim(), "uid=65534:acp-hello");
}
