use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ikshaka_bus::DurableOutbox;
use ikshaka_core::{
    ActuatorKind, ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, BlastRadiusTier,
    BoxFuture, ContainmentActuator, ContainmentIntent, ContainmentOutcome, ContainmentReceipt,
    CoreError, KillSwitch, canonical_json_sha256, validate_human_operator_id,
};
use ikshaka_policy::{AtomicKillSwitch, PolicyApprovalGate, ProtectedAssets};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::process::Command;
use tokio::sync::Mutex;
use uuid::Uuid;

const AUTONOMOUS_POLICY_OPERATOR_ID: &str = "policy:autonomous";
const DEFAULT_NFT_COMMAND_TIMEOUT_SECS: u64 = 10;
const MAX_NFT_IDENT_LEN: usize = 32;

/// Configuration for [`HostFirewallContainmentActuator`] (`nftables`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFirewallConfig {
    pub nft_binary: PathBuf,
    pub family: String,
    pub table: String,
    pub set: String,
    pub command_timeout: Duration,
}

impl Default for HostFirewallConfig {
    fn default() -> Self {
        Self {
            nft_binary: PathBuf::from("nft"),
            family: "inet".to_owned(),
            table: "ikshaka".to_owned(),
            set: "blocked_ips".to_owned(),
            command_timeout: Duration::from_secs(DEFAULT_NFT_COMMAND_TIMEOUT_SECS),
        }
    }
}

impl HostFirewallConfig {
    /// Validates `nft_binary`, `family` (`inet`/`ip`/`ip6`), `table`, `set`, and timeout.
    pub fn validate(&self) -> Result<(), CoreError> {
        let bin = self.nft_binary.as_os_str().to_string_lossy();
        if bin.trim().is_empty() || bin.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CoreError::Validation {
                field: "nft_binary".to_owned(),
                reason: "nft_binary must be non-empty without whitespace or control chars"
                    .to_owned(),
            });
        }
        if !matches!(self.family.as_str(), "inet" | "ip" | "ip6") {
            return Err(CoreError::Validation {
                field: "family".to_owned(),
                reason: format!(
                    "nft family `{}` must be one of `inet`, `ip`, or `ip6`",
                    self.family
                ),
            });
        }
        validate_nft_identifier("table", &self.table)?;
        validate_nft_identifier("set", &self.set)?;
        if self.command_timeout.is_zero() {
            return Err(CoreError::Validation {
                field: "command_timeout".to_owned(),
                reason: "command_timeout must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }
}

fn validate_nft_identifier(field: &str, value: &str) -> Result<(), CoreError> {
    if value.is_empty()
        || value.len() > MAX_NFT_IDENT_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CoreError::Validation {
            field: field.to_owned(),
            reason: format!(
                "nft {field} `{value}` must match [A-Za-z0-9_]{{1,{MAX_NFT_IDENT_LEN}}}"
            ),
        });
    }
    Ok(())
}

fn parse_strict_ip(target: &str, family: &str) -> Result<IpAddr, CoreError> {
    let ip = IpAddr::from_str(target).map_err(|_| CoreError::Validation {
        field: "target".to_owned(),
        reason: format!("host firewall target `{target}` must be an exact IPv4/IPv6 address"),
    })?;
    match (family, ip) {
        ("ip", IpAddr::V6(_)) => Err(CoreError::Validation {
            field: "target".to_owned(),
            reason: format!("IPv6 target `{ip}` is incompatible with nft family `ip`"),
        }),
        ("ip6", IpAddr::V4(_)) => Err(CoreError::Validation {
            field: "target".to_owned(),
            reason: format!("IPv4 target `{ip}` is incompatible with nft family `ip6`"),
        }),
        _ => Ok(ip),
    }
}

#[derive(Default)]
pub(crate) struct ActuatorPolicyGuards {
    pub(crate) kill_switch: Option<Arc<AtomicKillSwitch>>,
    pub(crate) approval_gate: Option<Arc<PolicyApprovalGate>>,
    pub(crate) protected_assets: Option<ProtectedAssets>,
    pub(crate) expected_session_id: Option<String>,
    pub(crate) applied_once_tickets: Mutex<HashSet<Uuid>>,
}

impl ActuatorPolicyGuards {
    pub(crate) fn check_kill_switch(&self) -> Result<(), CoreError> {
        if let Some(ks) = &self.kill_switch
            && ks.is_tripped()
        {
            return Err(CoreError::KillSwitchActive);
        }
        if let Some(gate) = &self.approval_gate {
            gate.sync_kill_switch()?;
        }
        Ok(())
    }

    pub(crate) fn check_pre_action(&self, target: &str) -> Result<(), CoreError> {
        self.check_kill_switch()?;
        if target.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "target".to_owned(),
                reason: "containment target must not be empty".to_owned(),
            });
        }
        if let Some(protected) = &self.protected_assets
            && protected.is_protected(target)
        {
            return Err(CoreError::PolicyViolation {
                rule: "protected_assets.deny".to_owned(),
                reason: format!("target `{target}` belongs to ProtectedAssets"),
            });
        }
        Ok(())
    }

    pub(crate) async fn validate_apply(
        &self,
        intent: &ContainmentIntent,
        ticket: Option<&ApprovalTicket>,
        missing_ticket_reason: &str,
    ) -> Result<ApprovalTicket, CoreError> {
        self.check_pre_action(&intent.target)?;
        let Some(ticket) = ticket else {
            return Err(CoreError::ApprovalDenied {
                reason: missing_ticket_reason.to_owned(),
            });
        };
        if intent.rollback_token.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "rollback_token".to_owned(),
                reason: "rollback_token is mandatory before applying containment".to_owned(),
            });
        }
        if let Some(expected_id) = intent.ticket_id
            && expected_id != ticket.ticket_id
        {
            return Err(CoreError::TicketMismatch {
                reason: "ContainmentIntent ticket_id does not match ApprovalTicket".to_owned(),
            });
        }
        if ticket.revoked {
            return Err(CoreError::ApprovalDenied {
                reason: "approval ticket has been revoked".to_owned(),
            });
        }
        let now = Utc::now();
        if now > ticket.expiry_utc {
            return Err(CoreError::ApprovalExpired);
        }
        ticket.verify_integrity()?;

        if ticket.operation_kind != intent.operation_kind {
            return Err(CoreError::TicketMismatch {
                reason: "operation_kind mismatch".to_owned(),
            });
        }
        if ticket.target != intent.target {
            return Err(CoreError::TicketMismatch {
                reason: "target mismatch".to_owned(),
            });
        }
        if ticket.session_id.trim().is_empty() {
            return Err(CoreError::TicketMismatch {
                reason: "ApprovalTicket session_id must not be empty".to_owned(),
            });
        }
        if let Some(expected_sess) = &self.expected_session_id
            && ticket.session_id != *expected_sess
        {
            return Err(CoreError::TicketMismatch {
                reason: "session_id mismatch".to_owned(),
            });
        }

        let matched_args = match_canonical_arguments(intent, &ticket.canonical_arguments_digest)?;

        if let Some(gate) = &self.approval_gate {
            let active_profile = gate.active_profile();
            let mut synthetic_req = ApprovalRequest::new(
                &intent.operation_kind,
                matched_args,
                &intent.target,
                &ticket.session_id,
                BlastRadiusTier::LowReversible,
                &intent.rollback_token,
                active_profile,
                ticket.issued_at,
                ticket.expiry_utc,
            )?;
            synthetic_req.request_id = ticket.request_id;
            gate.consume_or_claim_actuator_dispatch(&synthetic_req, ticket)?;
        } else {
            if ticket.operator_id != AUTONOMOUS_POLICY_OPERATOR_ID {
                validate_human_operator_id(&ticket.operator_id)?;
            }
            if let Some(ks) = &self.kill_switch
                && let Some(sig) = ks.last_signal()
                && ticket.issued_at <= sig.triggered_at
            {
                return Err(CoreError::ApprovalDenied {
                    reason: "approval ticket invalidated by KillSwitch".to_owned(),
                });
            }
            if matches!(ticket.scope, ApprovalScope::AllowOnce) {
                let mut applied = self.applied_once_tickets.lock().await;
                if applied.contains(&ticket.ticket_id) {
                    return Err(CoreError::ApprovalDenied {
                        reason: "AllowOnce approval ticket has already been consumed".to_owned(),
                    });
                }
                applied.insert(ticket.ticket_id);
            }
        }

        Ok(ticket.clone())
    }
}

/// Matches an `ApprovalTicket`'s `canonical_arguments_digest` against canonical parameter shapes
/// derived strictly from `intent`.
pub(crate) fn match_canonical_arguments(
    intent: &ContainmentIntent,
    expected_digest: &str,
) -> Result<Value, CoreError> {
    let params_obj: Map<String, Value> = intent
        .parameters
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();

    let mut candidates = Vec::new();
    for include_target in [true, false] {
        for nested_params in [true, false] {
            for target_key in ["target", "ip", "host"] {
                if !include_target && target_key != "target" {
                    continue;
                }
                let mut map = Map::new();
                if include_target {
                    map.insert(target_key.to_owned(), Value::String(intent.target.clone()));
                }
                if let Some(ttl) = intent.ttl_secs {
                    map.insert("ttl_secs".to_owned(), Value::from(ttl));
                }
                if nested_params {
                    map.insert("parameters".to_owned(), Value::Object(params_obj.clone()));
                } else {
                    for (k, v) in &params_obj {
                        map.insert(k.clone(), v.clone());
                    }
                }
                candidates.push(Value::Object(map));
            }
        }
    }

    for candidate in candidates {
        if canonical_json_sha256(&candidate)? == expected_digest {
            return Ok(candidate);
        }
    }

    Err(CoreError::TicketMismatch {
        reason: "canonical_arguments_digest does not match ContainmentIntent parameters".to_owned(),
    })
}

/// Shell-free, policy-gated `ContainmentActuator` executing parameterized `nftables` commands
/// (`ActuatorKind::HostFirewall`) with `DurableOutbox` persistence and rollback compensation.
pub struct HostFirewallContainmentActuator {
    config: HostFirewallConfig,
    guards: ActuatorPolicyGuards,
    outbox: Option<Arc<DurableOutbox>>,
    applied_elements: Mutex<HashMap<Uuid, IpAddr>>,
}

impl HostFirewallContainmentActuator {
    /// Creates a new `HostFirewallContainmentActuator` validated against `config`.
    pub fn new(config: HostFirewallConfig) -> Result<Self, CoreError> {
        config.validate()?;
        Ok(Self {
            config,
            guards: ActuatorPolicyGuards::default(),
            outbox: None,
            applied_elements: Mutex::new(HashMap::new()),
        })
    }

    /// Attaches an `AtomicKillSwitch` checked prior to firewall containment actions.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.guards.kill_switch = Some(kill_switch);
        self
    }

    /// Attaches a `PolicyApprovalGate` enforcing cross-actuator `AllowOnce` replay protection.
    pub fn with_approval_gate(mut self, gate: Arc<PolicyApprovalGate>) -> Self {
        self.guards.approval_gate = Some(gate);
        self
    }

    /// Attaches a `ProtectedAssets` registry blocking protected targets fail-closed.
    pub fn with_protected_assets(mut self, protected: ProtectedAssets) -> Self {
        self.guards.protected_assets = Some(protected);
        self
    }

    /// Binds this actuator instance to an expected `session_id`.
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.guards.expected_session_id = Some(session_id.into());
        self
    }

    /// Attaches `DurableOutbox` so containment commands and rollback tokens are persisted before execution.
    pub fn with_outbox(mut self, outbox: Arc<DurableOutbox>) -> Self {
        self.outbox = Some(outbox);
        self
    }

    /// Returns the actuator configuration.
    pub fn config(&self) -> &HostFirewallConfig {
        &self.config
    }

    /// Canonical `ApprovalRequest.canonical_arguments` payload matching `ContainmentCoordinator`.
    pub fn canonical_arguments_for_intent(intent: &ContainmentIntent) -> Value {
        let mut root = Map::new();
        root.insert("target".to_owned(), Value::String(intent.target.clone()));
        if let Some(ttl) = intent.ttl_secs {
            root.insert("ttl_secs".to_owned(), Value::from(ttl));
        }
        let params: Map<String, Value> = intent
            .parameters
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        root.insert("parameters".to_owned(), Value::Object(params));
        Value::Object(root)
    }

    async fn run_nft(&self, args: &[String]) -> Result<(bool, String), CoreError> {
        let mut cmd = Command::new(&self.config.nft_binary);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let child = cmd.spawn().map_err(|err| {
            let prefix = if err.kind() == ErrorKind::NotFound {
                "nft binary not found"
            } else {
                "failed to spawn nft binary"
            };
            CoreError::BackendUnavailable(format!(
                "{prefix} `{}`: {err}",
                self.config.nft_binary.display()
            ))
        })?;

        let output = tokio::time::timeout(self.config.command_timeout, child.wait_with_output())
            .await
            .map_err(|_| {
                CoreError::BackendUnavailable(format!(
                    "nft command timed out after {:?}",
                    self.config.command_timeout
                ))
            })?
            .map_err(|e| CoreError::Transport(format!("nft process wait failed: {e}")))?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let combined = match (stdout.is_empty(), stderr.is_empty()) {
            (false, false) => format!("{stdout}; stderr={stderr}"),
            (false, true) => stdout,
            (true, false) => stderr,
            (true, true) => format!("exit={}", output.status),
        };
        Ok((output.status.success(), combined))
    }
}

impl ContainmentActuator for HostFirewallContainmentActuator {
    fn actuator_kind(&self) -> ActuatorKind {
        ActuatorKind::HostFirewall
    }

    fn dry_run_healthcheck<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            self.config.validate()?;
            self.guards.check_pre_action(&intent.target)?;
            let _ip = parse_strict_ip(&intent.target, &self.config.family)?;

            let args = vec![
                "list".to_owned(),
                "set".to_owned(),
                self.config.family.clone(),
                self.config.table.clone(),
                self.config.set.clone(),
            ];
            let (ok, detail) = self.run_nft(&args).await?;
            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::HostFirewall,
                target: intent.target.clone(),
                outcome: if ok {
                    ContainmentOutcome::DryRunPassed
                } else {
                    ContainmentOutcome::DryRunFailed
                },
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail,
            })
        })
    }

    fn apply<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            self.config.validate()?;
            let _validated_ticket = self
                .guards
                .validate_apply(
                    intent,
                    ticket,
                    "host firewall containment requires an ApprovalTicket",
                )
                .await?;
            let ip = parse_strict_ip(&intent.target, &self.config.family)?;
            if let Some(0) = intent.ttl_secs {
                return Err(CoreError::Validation {
                    field: "ttl_secs".to_owned(),
                    reason: "ttl_secs must be greater than zero when provided".to_owned(),
                });
            }

            let element_arg = match intent.ttl_secs {
                Some(ttl) => format!("{{ {ip} timeout {ttl}s }}"),
                None => format!("{{ {ip} }}"),
            };
            let args = vec![
                "add".to_owned(),
                "element".to_owned(),
                self.config.family.clone(),
                self.config.table.clone(),
                self.config.set.clone(),
                element_arg,
            ];

            let outbox_entry_id = if let Some(outbox) = &self.outbox {
                let entry = outbox.enqueue_containment(intent.clone())?;
                let _ = outbox.claim(entry.id)?;
                Some(entry.id)
            } else {
                None
            };

            let (ok, detail) = self.run_nft(&args).await?;
            if !ok {
                return Err(CoreError::Transport(format!(
                    "nft add element failed for `{ip}`: {detail}"
                )));
            }

            self.applied_elements
                .lock()
                .await
                .insert(intent.intent_id, ip);

            if let (Some(outbox), Some(entry_id)) = (&self.outbox, outbox_entry_id) {
                let _ = outbox.ack(entry_id)?;
            }

            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::HostFirewall,
                target: intent.target.clone(),
                outcome: ContainmentOutcome::Applied,
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: format!(
                    "nft add element {} {} {} ({detail})",
                    self.config.family, self.config.table, self.config.set
                ),
            })
        })
    }

    fn rollback_or_compensate<'a>(
        &'a self,
        receipt: &'a ContainmentReceipt,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            self.config.validate()?;
            if receipt.actuator_kind != ActuatorKind::HostFirewall {
                return Err(CoreError::Validation {
                    field: "actuator_kind".to_owned(),
                    reason: format!(
                        "HostFirewallContainmentActuator cannot rollback `{:?}` receipt",
                        receipt.actuator_kind
                    ),
                });
            }
            if receipt.rollback_token.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "rollback_token".to_owned(),
                    reason: "cannot rollback host firewall element without rollback_token"
                        .to_owned(),
                });
            }

            let recorded_ip = self
                .applied_elements
                .lock()
                .await
                .remove(&receipt.intent_id);
            let ip = match recorded_ip {
                Some(ip) => ip,
                None => parse_strict_ip(&receipt.target, &self.config.family)?,
            };

            let element_arg = format!("{{ {ip} }}");
            let args = vec![
                "delete".to_owned(),
                "element".to_owned(),
                self.config.family.clone(),
                self.config.table.clone(),
                self.config.set.clone(),
                element_arg,
            ];
            let (ok, detail) = self.run_nft(&args).await?;
            if !ok {
                return Err(CoreError::Transport(format!(
                    "nft delete element failed for `{ip}`: {detail}"
                )));
            }

            Ok(ContainmentReceipt {
                intent_id: receipt.intent_id,
                actuator_kind: ActuatorKind::HostFirewall,
                target: receipt.target.clone(),
                outcome: ContainmentOutcome::RolledBack,
                rollback_token: receipt.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: format!(
                    "nft delete element {} {} {} ({detail})",
                    self.config.family, self.config.table, self.config.set
                ),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::TimeDelta;
    use ikshaka_core::{KillTriggerSource, SecurityProfile};
    use ikshaka_policy::ContainmentCoordinator;

    use super::*;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_intent(target: &str, ttl_secs: Option<u64>, rollback_token: &str) -> ContainmentIntent {
        ContainmentIntent {
            intent_id: Uuid::now_v7(),
            actuator_kind: ActuatorKind::HostFirewall,
            operation_kind: "firewall.block_ip".to_owned(),
            target: target.to_owned(),
            ttl_secs,
            rollback_token: rollback_token.to_owned(),
            parameters: BTreeMap::new(),
            ticket_id: None,
        }
    }

    #[tokio::test]
    async fn firewall_validates_strict_ip_nft_identifiers_and_missing_binary() {
        let bad_family = HostFirewallConfig {
            family: "bridge;rm".to_owned(),
            ..Default::default()
        };
        assert!(matches!(
            HostFirewallContainmentActuator::new(bad_family),
            Err(CoreError::Validation { .. })
        ));

        let bad_table = HostFirewallConfig {
            table: "ikshaka-bad!".to_owned(),
            ..Default::default()
        };
        assert!(matches!(
            HostFirewallContainmentActuator::new(bad_table),
            Err(CoreError::Validation { .. })
        ));

        let missing_cfg = HostFirewallConfig {
            nft_binary: PathBuf::from("/nonexistent/ikshaka-missing-nft-bin"),
            ..Default::default()
        };
        let act = HostFirewallContainmentActuator::new(missing_cfg).expect("valid config");

        for bad_target in [
            "203.0.113.0/24",
            "evil.example.com",
            "203.0.113.10; id",
            "--flush",
            " 203.0.113.10 ",
        ] {
            let intent = make_intent(bad_target, Some(300), "rb-1");
            let err = act
                .dry_run_healthcheck(&intent)
                .await
                .expect_err("must reject non-IP target");
            assert!(
                matches!(err, CoreError::Validation { .. }),
                "expected validation failure for `{bad_target}`, got {err:?}"
            );
        }

        let valid_intent = make_intent("203.0.113.10", Some(300), "rb-missing-bin");
        let err = act
            .dry_run_healthcheck(&valid_intent)
            .await
            .expect_err("missing nft binary returns BackendUnavailable");
        assert!(matches!(err, CoreError::BackendUnavailable(_)));
    }

    #[tokio::test]
    async fn firewall_enforces_protected_assets_kill_switch_and_cross_actuator_replay() {
        let ks = Arc::new(AtomicKillSwitch::new());
        let mut protected = ProtectedAssets::default();
        protected.add_cidr("10.10.0.0/16").expect("add cidr");

        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            protected.clone(),
            ks.clone(),
        ));

        let act_a = HostFirewallContainmentActuator::new(HostFirewallConfig {
            nft_binary: PathBuf::from("/nonexistent/nft"),
            ..Default::default()
        })
        .expect("act_a")
        .with_kill_switch(ks.clone())
        .with_approval_gate(gate.clone())
        .with_protected_assets(protected.clone())
        .with_session_id("sess-fw-1");

        let protected_intent = make_intent("10.10.1.5", Some(120), "rb-prot");
        let prot_err = act_a
            .dry_run_healthcheck(&protected_intent)
            .await
            .expect_err("must block ProtectedAssets");
        assert!(matches!(prot_err, CoreError::PolicyViolation { .. }));

        let now = Utc::now();
        let intent = make_intent("198.51.100.42", Some(300), "rb-fw-1");
        let req = ApprovalRequest::new(
            &intent.operation_kind,
            HostFirewallContainmentActuator::canonical_arguments_for_intent(&intent),
            &intent.target,
            "sess-fw-1",
            BlastRadiusTier::LowReversible,
            &intent.rollback_token,
            SecurityProfile::Strict,
            now,
            now + TimeDelta::minutes(5),
        )
        .expect("approval req");
        let ticket = gate
            .issue_human_ticket(
                &req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("issue ticket");

        // Missing ticket rejected.
        let missing_err = act_a
            .apply(&intent, None)
            .await
            .expect_err("missing ticket denied");
        assert!(matches!(missing_err, CoreError::ApprovalDenied { .. }));

        // Consumed ticket cannot be replayed on a second actuator instance.
        gate.consume_ticket(&req, &ticket)
            .await
            .expect("consume ticket once");
        let replay_err = act_a
            .apply(&intent, Some(&ticket))
            .await
            .expect_err("replayed AllowOnce ticket denied");
        assert!(matches!(replay_err, CoreError::ApprovalDenied { .. }));

        // KillSwitch halts dry-run immediately.
        ks.trigger(
            KillTriggerSource::HotkeyF12,
            Some("operator-alice".to_owned()),
            "halt fw".to_owned(),
        );
        let ks_err = act_a
            .dry_run_healthcheck(&intent)
            .await
            .expect_err("KillSwitch active");
        assert!(matches!(ks_err, CoreError::KillSwitchActive));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn firewall_executes_parameterized_nft_command_outbox_and_rollback() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            TempDirGuard(std::env::temp_dir().join(format!("ikshaka-fw-unix-{}", Uuid::now_v7())));
        std::fs::create_dir_all(&dir.0).expect("create temp dir");
        let log_path = dir.0.join("nft-invocations.log");
        let fail_flag = dir.0.join("fail-dry-run");
        let nft_script = dir.0.join("nft-runner.sh");
        let script_body = format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ -f \"{}\" ]; then\n  echo \"table/set missing\" >&2\n  exit 1\nfi\necho \"$*\" >> \"{}\"\nexit 0\n",
            fail_flag.display(),
            log_path.display()
        );
        std::fs::write(&nft_script, script_body).expect("write nft script");
        std::fs::set_permissions(&nft_script, std::fs::Permissions::from_mode(0o700))
            .expect("chmod script");

        let outbox = Arc::new(DurableOutbox::open(dir.0.join("outbox.redb")).expect("open outbox"));
        let ks = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            ProtectedAssets::default(),
            ks.clone(),
        ));

        let actuator = HostFirewallContainmentActuator::new(HostFirewallConfig {
            nft_binary: nft_script,
            family: "inet".to_owned(),
            table: "ikshaka".to_owned(),
            set: "blocked_ips".to_owned(),
            command_timeout: Duration::from_secs(5),
        })
        .expect("create actuator")
        .with_kill_switch(ks.clone())
        .with_approval_gate(gate.clone())
        .with_outbox(outbox.clone())
        .with_session_id("sess-fw-exec");

        let intent = make_intent("203.0.113.77", Some(600), "rb-nft-77");

        // DryRunFailed when nft exits non-zero.
        std::fs::write(&fail_flag, b"1").expect("create fail flag");
        let failed_dr = actuator
            .dry_run_healthcheck(&intent)
            .await
            .expect("dry run returns DryRunFailed receipt");
        assert_eq!(failed_dr.outcome, ContainmentOutcome::DryRunFailed);
        std::fs::remove_file(&fail_flag).expect("remove fail flag");

        // Full ContainmentCoordinator execute_containment + undo flow.
        let now = Utc::now();
        let req = ApprovalRequest::new(
            &intent.operation_kind,
            HostFirewallContainmentActuator::canonical_arguments_for_intent(&intent),
            &intent.target,
            "sess-fw-exec",
            BlastRadiusTier::LowReversible,
            &intent.rollback_token,
            SecurityProfile::Strict,
            now,
            now + TimeDelta::minutes(5),
        )
        .expect("approval req");
        let ticket = gate
            .issue_human_ticket(
                &req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("ticket");

        let coordinator = ContainmentCoordinator::new(gate.clone(), ks.clone());
        let applied = coordinator
            .execute_containment(&actuator, &intent, &req, Some(&ticket))
            .await
            .expect("coordinated containment apply");
        assert_eq!(applied.outcome, ContainmentOutcome::Applied);
        assert_eq!(outbox.acked_count().expect("acked count"), 1);

        let rolled_back = coordinator
            .undo(&actuator, &applied)
            .await
            .expect("rollback_or_compensate succeeds");
        assert_eq!(rolled_back.outcome, ContainmentOutcome::RolledBack);

        let logged = std::fs::read_to_string(&log_path).expect("read nft invocations");
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "list set inet ikshaka blocked_ips");
        assert_eq!(
            lines[1],
            "add element inet ikshaka blocked_ips { 203.0.113.77 timeout 600s }"
        );
        assert_eq!(
            lines[2],
            "delete element inet ikshaka blocked_ips { 203.0.113.77 }"
        );
    }
}
