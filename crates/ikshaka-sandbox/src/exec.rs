//! Shared bounded piped child execution with wall-clock timeout and `AtomicKillSwitch` abort.

use std::future::pending;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ikshaka_core::{CoreError, HaltSignal, KillSwitch};
use ikshaka_policy::AtomicKillSwitch;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::SandboxError;
use crate::local::SandboxOutput;

const POST_KILL_DRAIN_MS: u64 = 50;

pub(crate) fn spawn_sandbox_command(
    cmd: Command,
    runtime_name: &str,
) -> Result<Child, SandboxError> {
    spawn_with_stdin(cmd, runtime_name, std::process::Stdio::piped())
}

fn spawn_with_stdin(
    mut cmd: Command,
    runtime_name: &str,
    stdin_cfg: std::process::Stdio,
) -> Result<Child, SandboxError> {
    cmd.kill_on_drop(true)
        .stdin(stdin_cfg)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SandboxError::RuntimeUnavailable {
                runtime: runtime_name.to_owned(),
                detail: format!("executable `{runtime_name}` not found on PATH"),
            }
        } else {
            SandboxError::Io(err)
        }
    })
}

pub(crate) async fn execute_piped_oneshot(
    cmd: Command,
    runtime_name: &str,
    timeout_secs: u64,
    max_output_bytes: usize,
    kill_switch: Option<&AtomicKillSwitch>,
) -> Result<SandboxOutput, SandboxError> {
    let mut halt_rx = kill_switch.map(AtomicKillSwitch::subscribe);
    if kill_switch.is_some_and(KillSwitch::is_tripped) {
        return Err(SandboxError::Core(CoreError::KillSwitchActive));
    }

    let mut child = spawn_with_stdin(cmd, runtime_name, std::process::Stdio::null())?;

    let shared_used = Arc::new(AtomicUsize::new(0));
    let stdout_task = tokio::spawn(read_bounded_stream(
        child.stdout.take(),
        max_output_bytes,
        Arc::clone(&shared_used),
    ));
    let stderr_task = tokio::spawn(read_bounded_stream(
        child.stderr.take(),
        max_output_bytes,
        shared_used,
    ));

    let sleep = tokio::time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(sleep);

    let (exit_code, timed_out, killed_by_switch) = tokio::select! {
        wait_res = child.wait() => {
            let status = wait_res?;
            (status.code(), false, false)
        }
        () = &mut sleep => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, true, false)
        }
        () = wait_for_halt(&mut halt_rx) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, false, true)
        }
    };

    let drain_briefly = timed_out || killed_by_switch;
    let stdout = collect_stream(stdout_task, drain_briefly).await;
    let stderr = collect_stream(stderr_task, drain_briefly).await;

    Ok(SandboxOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
        killed_by_switch,
    })
}

async fn wait_for_halt(halt_rx: &mut Option<broadcast::Receiver<HaltSignal>>) {
    let Some(rx) = halt_rx.as_mut() else {
        return pending().await;
    };
    loop {
        match rx.recv().await {
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => return,
            Err(broadcast::error::RecvError::Closed) => pending().await,
        }
    }
}

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    maybe_reader: Option<R>,
    max_total_bytes: usize,
    shared_used: Arc<AtomicUsize>,
) -> Vec<u8> {
    let Some(mut reader) = maybe_reader else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];

    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let res = shared_used.try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
            let remaining = max_total_bytes.saturating_sub(used);
            if remaining == 0 {
                None
            } else {
                Some(used + n.min(remaining))
            }
        });
        let granted = match res {
            Ok(prev) => n.min(max_total_bytes.saturating_sub(prev)),
            Err(_) => 0,
        };
        if granted == 0 {
            break;
        }
        out.extend_from_slice(&buf[..granted]);
        if granted < n {
            break;
        }
    }
    out
}

async fn collect_stream(mut handle: JoinHandle<Vec<u8>>, drain_briefly: bool) -> Vec<u8> {
    if !drain_briefly {
        return handle.await.unwrap_or_default();
    }
    match tokio::time::timeout(Duration::from_millis(POST_KILL_DRAIN_MS), &mut handle).await {
        Ok(Ok(bytes)) => bytes,
        _ => {
            handle.abort();
            Vec::new()
        }
    }
}
