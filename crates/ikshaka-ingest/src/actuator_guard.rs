use std::collections::HashSet;
use std::sync::Arc;

use chrono::Utc;
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, BlastRadiusTier,
    ContainmentIntent, CoreError, KillSwitch, canonical_json_sha256, validate_human_operator_id,
};
use ikshaka_policy::{AtomicKillSwitch, PolicyApprovalGate, ProtectedAssets};
use serde_json::{Map, Value};
use tokio::sync::Mutex;
use uuid::Uuid;

pub(crate) const AUTONOMOUS_POLICY_OPERATOR_ID: &str = "policy:autonomous";

/// Shared policy, kill-switch, protected-assets, and exact `ApprovalTicket` guards
/// enforced across all `ikshaka-ingest` containment actuators.
#[derive(Default)]
pub(crate) struct ActuatorPolicyGuards {
    pub(crate) kill_switch: Option<Arc<AtomicKillSwitch>>,
    pub(crate) approval_gate: Option<Arc<PolicyApprovalGate>>,
    pub(crate) protected_assets: Option<ProtectedAssets>,
    pub(crate) expected_session_id: Option<String>,
    pub(crate) applied_once_tickets: Mutex<HashSet<Uuid>>,
}

impl ActuatorPolicyGuards {
    /// Verifies `AtomicKillSwitch` and synchronizes any attached `PolicyApprovalGate`.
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

    /// Runs kill-switch, non-empty target, and `ProtectedAssets` checks prior to healthcheck/apply.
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

    /// Enforces kill-switch, protected-assets, rollback-token, and exact `ApprovalTicket` binding
    /// on `(operation, canonical parameters, target, session_id)` plus optional `PolicyApprovalGate`.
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

/// Verifies that `expected_digest` matches a canonical JSON representation of
/// `(intent.target, intent.ttl_secs, intent.parameters)` and returns the matched JSON value.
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::TimeDelta;
    use ikshaka_core::{
        ActuatorKind, ApprovalGate, ArtifactId, ArtifactManifest, KillTriggerSource, MediaKind,
        SecurityProfile,
    };
    use ikshaka_policy::HybridEgressGate;

    use super::*;

    fn sample_intent(target: &str, ttl_secs: Option<u64>, hostbit: &str) -> ContainmentIntent {
        ContainmentIntent {
            intent_id: Uuid::now_v7(),
            actuator_kind: ActuatorKind::SuricataSocket,
            operation_kind: "suricata.add_hostbit".to_owned(),
            target: target.to_owned(),
            ttl_secs,
            rollback_token: "rb-guard-1".to_owned(),
            parameters: BTreeMap::from([("hostbit".to_owned(), hostbit.to_owned())]),
            ticket_id: None,
        }
    }

    #[tokio::test]
    async fn guard_rejects_revoked_forged_autonomous_and_scoped_under_strict() {
        let ks = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            ProtectedAssets::default(),
            ks.clone(),
        ));
        let guards = ActuatorPolicyGuards {
            kill_switch: Some(ks.clone()),
            approval_gate: Some(gate.clone()),
            expected_session_id: Some("sess-guard-1".to_owned()),
            ..Default::default()
        };

        let now = Utc::now();
        let intent = sample_intent("203.0.113.77", Some(300), "c2_block");
        let req = ApprovalRequest::new(
            "suricata.add_hostbit",
            serde_json::json!({
                "ip": "203.0.113.77",
                "ttl_secs": 300,
                "parameters": {"hostbit": "c2_block"}
            }),
            "203.0.113.77",
            "sess-guard-1",
            BlastRadiusTier::LowReversible,
            "remove hostbit",
            SecurityProfile::Strict,
            now,
            now + TimeDelta::minutes(5),
        )
        .unwrap();

        let ticket = gate
            .issue_human_ticket(
                &req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .unwrap();

        // Parameter/TTL drift rejected
        let bad_ttl = sample_intent("203.0.113.77", Some(999_999), "c2_block");
        assert!(matches!(
            guards.validate_apply(&bad_ttl, Some(&ticket), "req").await,
            Err(CoreError::TicketMismatch { .. })
        ));
        let bad_param = sample_intent("203.0.113.77", Some(300), "other_bit");
        assert!(matches!(
            guards
                .validate_apply(&bad_param, Some(&ticket), "req")
                .await,
            Err(CoreError::TicketMismatch { .. })
        ));

        // Gate revocation blocks cloned ticket
        gate.revoke_ticket(ticket.ticket_id).await.unwrap();
        assert!(matches!(
            guards.validate_apply(&intent, Some(&ticket), "req").await,
            Err(CoreError::ApprovalDenied { .. })
        ));

        // Forged autonomous ticket rejected by gate ledger check
        let forged_auto = ApprovalTicket::issue(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            AUTONOMOUS_POLICY_OPERATOR_ID,
            now,
        )
        .unwrap();
        assert!(matches!(
            guards
                .validate_apply(&intent, Some(&forged_auto), "req")
                .await,
            Err(CoreError::ApprovalDenied { .. })
        ));

        // AllowScopedSession disallowed under Strict profile
        let forged_scoped = ApprovalTicket::issue(
            &req,
            ApprovalScope::AllowScopedSession { ttl_secs: 60 },
            now + TimeDelta::minutes(5),
            "operator-alice",
            now,
        )
        .unwrap();
        assert!(matches!(
            guards
                .validate_apply(&intent, Some(&forged_scoped), "req")
                .await,
            Err(CoreError::PolicyViolation { .. })
        ));
    }

    #[tokio::test]
    async fn guard_without_gate_checks_human_operator_and_kill_switch_invalidation() {
        let ks = Arc::new(AtomicKillSwitch::new());
        let guards = ActuatorPolicyGuards {
            kill_switch: Some(ks.clone()),
            approval_gate: None,
            ..Default::default()
        };

        let now = Utc::now();
        let intent = sample_intent("203.0.113.88", Some(120), "c2_block");
        let req = ApprovalRequest::new(
            "suricata.add_hostbit",
            serde_json::json!({
                "target": "203.0.113.88",
                "ttl_secs": 120,
                "parameters": {"hostbit": "c2_block"}
            }),
            "203.0.113.88",
            "sess-nogate",
            BlastRadiusTier::LowReversible,
            "remove hostbit",
            SecurityProfile::Balanced,
            now,
            now + TimeDelta::minutes(5),
        )
        .unwrap();

        let non_human = ApprovalTicket::issue(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "hermes-agent-1",
            now,
        )
        .unwrap();
        assert!(matches!(
            guards
                .validate_apply(&intent, Some(&non_human), "req")
                .await,
            Err(CoreError::PolicyViolation { .. })
        ));

        let pre_kill = ApprovalTicket::issue(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
            now,
        )
        .unwrap();
        ks.trigger(
            KillTriggerSource::CliCommand,
            Some("operator-alice".to_owned()),
            "halt".to_owned(),
        );
        ks.reset("operator-alice").unwrap();
        assert!(matches!(
            guards.validate_apply(&intent, Some(&pre_kill), "req").await,
            Err(CoreError::ApprovalDenied { .. })
        ));
    }

    #[tokio::test]
    async fn guard_prevents_cross_instance_and_hybrid_egress_allow_once_replay() {
        let ks = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Balanced,
            ProtectedAssets::default(),
            ks.clone(),
        ));
        let guard_a = ActuatorPolicyGuards {
            kill_switch: Some(ks.clone()),
            approval_gate: Some(gate.clone()),
            ..Default::default()
        };
        let guard_b = ActuatorPolicyGuards {
            kill_switch: Some(ks),
            approval_gate: Some(gate.clone()),
            ..Default::default()
        };

        let now = Utc::now();
        let intent = sample_intent("203.0.113.50", Some(300), "c2_block");
        let req = ApprovalRequest::new(
            "suricata.add_hostbit",
            serde_json::json!({
                "ip": "203.0.113.50",
                "ttl_secs": 300,
                "parameters": {"hostbit": "c2_block"}
            }),
            "203.0.113.50",
            "sess-cross",
            BlastRadiusTier::HighImpact,
            "remove hostbit",
            SecurityProfile::Balanced,
            now,
            now + TimeDelta::minutes(5),
        )
        .unwrap();
        let ticket = gate
            .issue_human_ticket(
                &req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .unwrap();

        guard_a
            .validate_apply(&intent, Some(&ticket), "req")
            .await
            .expect("first direct claim succeeds");
        assert!(matches!(
            guard_b.validate_apply(&intent, Some(&ticket), "req").await,
            Err(CoreError::ApprovalDenied { .. })
        ));

        // Ticket consumed by HybridEgressGate cannot be replayed into ActuatorPolicyGuards
        let hybrid = HybridEgressGate::new(gate.clone());
        let artifact_id = ArtifactId::from_bytes(b"redacted-image-bytes");
        let manifest = ArtifactManifest {
            artifact_id: artifact_id.clone(),
            media_kind: MediaKind::Image,
            mime_type: "image/png".to_owned(),
            byte_len: 20,
            created_at: now,
            metadata: BTreeMap::new(),
            keyframe_refs: Vec::new(),
            bounded_preview: None,
        };
        let mut img_req = ApprovalRequest::new(
            "hybrid.egress_image",
            serde_json::json!({"target": artifact_id.as_str(), "parameters": {}}),
            artifact_id.as_str(),
            "sess-hybrid-img",
            BlastRadiusTier::HighImpact,
            "none",
            SecurityProfile::Balanced,
            now,
            now + TimeDelta::minutes(5),
        )
        .unwrap();
        img_req.artifact_sha256 = Some(artifact_id.clone());
        let img_ticket = gate
            .issue_human_ticket(
                &img_req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .unwrap();
        hybrid
            .validate_hybrid_artifact_egress(&manifest, Some(&img_req), Some(&img_ticket), true)
            .expect("HybridEgressGate consumes AllowOnce ticket");

        let replay_intent = ContainmentIntent {
            intent_id: Uuid::now_v7(),
            actuator_kind: ActuatorKind::ExternalWebhook,
            operation_kind: "hybrid.egress_image".to_owned(),
            target: artifact_id.as_str().to_owned(),
            ttl_secs: None,
            rollback_token: "rb-img".to_owned(),
            parameters: BTreeMap::new(),
            ticket_id: Some(img_ticket.ticket_id),
        };
        assert!(matches!(
            guard_a
                .validate_apply(&replay_intent, Some(&img_ticket), "req")
                .await,
            Err(CoreError::ApprovalDenied { .. })
        ));
    }
}
