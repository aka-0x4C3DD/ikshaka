#![forbid(unsafe_code)]

use std::process::ExitCode;

use ikshaka_core::{AgentTransportMode, CoreError};
use ikshaka_investigate::{InvestigateConfig, InvestigateError, MAX_CONCURRENT_STAGE2_SESSIONS};

struct TestCase {
    name: &'static str,
    run: fn(),
}

fn test_config_session_bounds_and_transport_honesty() {
    let default_cfg = InvestigateConfig::default();
    default_cfg
        .validate()
        .expect("default InvestigateConfig must be valid");
    assert!(default_cfg.enforces_host_os_sandbox());

    let remote_cfg = InvestigateConfig {
        transport_mode: AgentTransportMode::RemoteSshMtls,
        max_concurrent_sessions: MAX_CONCURRENT_STAGE2_SESSIONS,
        turn_timeout_secs: 45,
    };
    remote_cfg
        .validate()
        .expect("max bounded RemoteSshMtls config must be valid");
    assert!(
        !remote_cfg.enforces_host_os_sandbox(),
        "RemoteSshMtls must never claim host OS sandboxing"
    );

    let zero_timeout = InvestigateConfig {
        turn_timeout_secs: 0,
        ..default_cfg
    };
    assert!(matches!(
        zero_timeout.validate(),
        Err(InvestigateError::Validation { .. })
    ));
}

fn test_error_conversions_preserve_kill_switch_and_policy_semantics() {
    let kill: CoreError = InvestigateError::KillSwitchActive.into();
    assert!(matches!(kill, CoreError::KillSwitchActive));

    let cap: CoreError = InvestigateError::CapacityExceeded {
        resource: "stage2_sessions".to_owned(),
        limit: MAX_CONCURRENT_STAGE2_SESSIONS,
    }
    .into();
    assert!(matches!(
        cap,
        CoreError::CapacityExceeded {
            limit: MAX_CONCURRENT_STAGE2_SESSIONS,
            ..
        }
    ));

    let approval: CoreError = InvestigateError::ApprovalRequired {
        operation: "extension.install".to_owned(),
        reason: "human ticket required".to_owned(),
    }
    .into();
    assert!(matches!(approval, CoreError::ApprovalDenied { .. }));
}

const TESTS: &[TestCase] = &[
    TestCase {
        name: "investigate_config_session_bounds_and_transport_honesty",
        run: test_config_session_bounds_and_transport_honesty,
    },
    TestCase {
        name: "investigate_error_conversions_preserve_kill_switch_and_policy_semantics",
        run: test_error_conversions_preserve_kill_switch_and_policy_semantics,
    },
];

struct RunnerArgs {
    list_only: bool,
    exact: bool,
    only_ignored: bool,
    filters: Vec<String>,
    skips: Vec<String>,
}

fn parse_runner_args() -> Result<RunnerArgs, String> {
    let mut parsed = RunnerArgs {
        list_only: false,
        exact: false,
        only_ignored: false,
        filters: Vec::new(),
        skips: Vec::new(),
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--list" => parsed.list_only = true,
            "--exact" => parsed.exact = true,
            "--ignored" => parsed.only_ignored = true,
            "--include-ignored" | "--nocapture" | "--show-output" | "--quiet" | "-q" => {}
            "--skip" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value after --skip".to_owned())?;
                parsed.skips.push(val);
            }
            "--format" | "--color" | "--test-threads" => {
                let _ = args
                    .next()
                    .ok_or_else(|| format!("missing value after {arg}"))?;
            }
            other
                if other.starts_with("--format=")
                    || other.starts_with("--color=")
                    || other.starts_with("--test-threads=") => {}
            other if other.starts_with("--skip=") => {
                if let Some(val) = other.strip_prefix("--skip=") {
                    parsed.skips.push(val.to_owned());
                }
            }
            other if other.starts_with('-') => {
                return Err(format!("unrecognized test runner flag `{other}`"));
            }
            positional => parsed.filters.push(positional.to_owned()),
        }
    }
    Ok(parsed)
}

fn matches_filters(name: &str, args: &RunnerArgs) -> bool {
    if args.only_ignored {
        return false;
    }
    if args.skips.iter().any(|skip| name.contains(skip)) {
        return false;
    }
    if args.filters.is_empty() {
        return true;
    }
    if args.exact {
        args.filters.iter().any(|f| name == f)
    } else {
        args.filters.iter().any(|f| name.contains(f))
    }
}

fn main() -> ExitCode {
    let args = match parse_runner_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let selected: Vec<&TestCase> = TESTS
        .iter()
        .filter(|tc| matches_filters(tc.name, &args))
        .collect();

    if args.list_only {
        for tc in &selected {
            println!("{}: test", tc.name);
        }
        return ExitCode::SUCCESS;
    }

    println!("\nrunning {} tests", selected.len());
    let mut passed = 0usize;
    let mut failed = 0usize;
    for tc in &selected {
        match std::panic::catch_unwind(tc.run) {
            Ok(()) => {
                println!("test {} ... ok", tc.name);
                passed += 1;
            }
            Err(_) => {
                println!("test {} ... FAILED", tc.name);
                failed += 1;
            }
        }
    }

    let filtered_out = TESTS.len().saturating_sub(selected.len());
    let status = if failed == 0 { "ok" } else { "FAILED" };
    println!(
        "\ntest result: {status}. {passed} passed; {failed} failed; 0 ignored; 0 measured; {filtered_out} filtered out\n"
    );

    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
