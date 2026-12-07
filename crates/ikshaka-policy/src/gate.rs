use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, BoxFuture, ContainmentActuator,
    ContainmentIntent, ContainmentOutcome, ContainmentReceipt, CoreError, HaltSignal, KillSwitch,
    KillTriggerSource, SecurityProfile,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::profile::{ActionPolicyContext, PolicyDecision, ProtectedAssets, SecurityProfileEngine};

const NON_HUMAN_CALLER_PREFIXES: &[&str] = &[
    "stage1",
    "stage2",
    "hermes",
    "agent",
    "system",
    "daemon",
    "ikshakad",
    "policy",
    "bot",
    "mcp",
    "auto",
    "autonomous",
    "llm",
    "model",
    "cron",
    "skill",
    "rss",
    "extension",
    "ai",
];

/// Validates that an operator identifier represents a human operator rather than an automated agent.
pub fn validate_human_operator_id(operator_id: &str) -> Result<(), CoreError> {
    let trimmed = operator_id.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Validation {
            field: "operator_id".to_owned(),
            reason: "human operator_id must not be empty".to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in NON_HUMAN_CALLER_PREFIXES {
        if lower == *prefix
            || lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(['-', '_', ':', '/', '.']))
        {
            return Err(CoreError::PolicyViolation {
                rule: "kill_switch.human_caller_required".to_owned(),
                reason: format!("non-human caller `{trimmed}` cannot authorize or reset policy"),
            });
        }
    }
    Ok(())
}

/// Lock-free `AtomicBool` (`SeqCst`) kill switch with un-sheddable broadcast `HaltSignal`.
pub struct AtomicKillSwitch {
    tripped: AtomicBool,
    last_signal: RwLock<Option<HaltSignal>>,
    halt_tx: broadcast::Sender<HaltSignal>,
    authorized_operators: RwLock<HashSet<String>>,
}

impl Default for AtomicKillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicKillSwitch {
    /// Creates an un-tripped `AtomicKillSwitch`.
    pub fn new() -> Self {
        let (halt_tx, _) = broadcast::channel(64);
        Self {
            tripped: AtomicBool::new(false),
            last_signal: RwLock::new(None),
            halt_tx,
            authorized_operators: RwLock::new(HashSet::new()),
        }
    }

    /// Restricts `KillSwitch::reset` to an explicit set of authenticated human operator IDs.
    pub fn with_authorized_operators<I, S>(self, operators: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if let Ok(mut guard) = self.authorized_operators.write() {
            guard.extend(operators.into_iter().map(Into::into));
        }
        self
    }

    /// Subscribes to live `HaltSignal` notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<HaltSignal> {
        self.halt_tx.subscribe()
    }

    /// Resets the kill switch only when `is_human_authenticated` is explicitly verified.
    pub fn reset_verified(
        &self,
        operator_id: &str,
        is_human_authenticated: bool,
    ) -> Result<(), CoreError> {
        if !is_human_authenticated {
            return Err(CoreError::PolicyViolation {
                rule: "kill_switch.human_auth_required".to_owned(),
                reason: "KillSwitch reset requires explicit human authentication".to_owned(),
            });
        }
        self.reset(operator_id)
    }
}

impl KillSwitch for AtomicKillSwitch {
    fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    fn trigger(
        &self,
        source: KillTriggerSource,
        operator_id: Option<String>,
        reason: String,
    ) -> HaltSignal {
        self.tripped.store(true, Ordering::SeqCst);
        let signal = HaltSignal {
            signal_id: Uuid::now_v7(),
            triggered_at: Utc::now(),
            source,
            operator_id,
            reason,
        };
        if let Ok(mut guard) = self.last_signal.write() {
            *guard = Some(signal.clone());
        }
        tracing::warn!(
            signal_id = %signal.signal_id,
            source = ?signal.source,
            "KillSwitch asserted"
        );
        let _ = self.halt_tx.send(signal.clone());
        signal
    }

    fn reset(&self, operator_id: &str) -> Result<(), CoreError> {
        validate_human_operator_id(operator_id)?;
        let allowed = self
            .authorized_operators
            .read()
            .map_err(|_| CoreError::Internal("kill switch lock poisoned".to_owned()))?;
        if !allowed.is_empty() && !allowed.contains(operator_id.trim()) {
            return Err(CoreError::PolicyViolation {
                rule: "kill_switch.unauthorized_operator".to_owned(),
                reason: format!("operator `{operator_id}` is not authorized to clear KillSwitch"),
            });
        }
        self.tripped.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn last_signal(&self) -> Option<HaltSignal> {
        self.last_signal.read().ok().and_then(|g| g.clone())
    }
}

#[derive(Default)]
struct TicketLedger {
    issued: HashMap<Uuid, ApprovalTicket>,
    revoked: HashSet<Uuid>,
    consumed_once: HashSet<Uuid>,
    scoped_sessions: Vec<ApprovalTicket>,
    invalidated_at_or_before: Option<DateTime<Utc>>,
}

impl TicketLedger {
    fn invalidate_before(&mut self, ts: DateTime<Utc>) {
        if self.invalidated_at_or_before.is_none_or(|prev| ts > prev) {
            self.invalidated_at_or_before = Some(ts);
        }
        for ticket in self.issued.values_mut() {
            if ticket.issued_at <= ts {
                ticket.revoked = true;
                self.revoked.insert(ticket.ticket_id);
            }
        }
        for ticket in &mut self.scoped_sessions {
            if ticket.issued_at <= ts {
                ticket.revoked = true;
                self.revoked.insert(ticket.ticket_id);
            }
        }
    }
}

/// Independent Rust `ApprovalGate` enforcing `SecurityProfile`, exact parameter binding,
/// single-use/revocation checks, and `AtomicKillSwitch` coordination.
pub struct PolicyApprovalGate {
    profile: RwLock<SecurityProfile>,
    protected_assets: RwLock<ProtectedAssets>,
    kill_switch: Arc<AtomicKillSwitch>,
    ledger: RwLock<TicketLedger>,
}

impl PolicyApprovalGate {
    /// Creates an approval gate with the specified profile, protected assets, and shared kill switch.
    pub fn new(
        profile: SecurityProfile,
        protected_assets: ProtectedAssets,
        kill_switch: Arc<AtomicKillSwitch>,
    ) -> Self {
        Self {
            profile: RwLock::new(profile),
            protected_assets: RwLock::new(protected_assets),
            kill_switch,
            ledger: RwLock::new(TicketLedger::default()),
        }
    }

    /// Updates the active `SecurityProfile` (intended for authenticated Stage 3 operator actions).
    pub fn set_profile(
        &self,
        profile: SecurityProfile,
        operator_id: &str,
    ) -> Result<(), CoreError> {
        validate_human_operator_id(operator_id)?;
        let mut guard = self
            .profile
            .write()
            .map_err(|_| CoreError::Internal("profile lock poisoned".to_owned()))?;
        *guard = profile;
        Ok(())
    }

    /// Synchronizes kill-switch state and permanently invalidates tickets issued prior to any halt.
    pub fn sync_kill_switch(&self) -> Result<(), CoreError> {
        let last = self.kill_switch.last_signal();
        if let Some(sig) = last {
            let mut ledger = self
                .ledger
                .write()
                .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
            ledger.invalidate_before(sig.triggered_at);
        }
        if self.kill_switch.is_tripped() {
            return Err(CoreError::KillSwitchActive);
        }
        Ok(())
    }

    /// Issues a human-signed `ApprovalTicket` bound to `(op, args_digest, target, session, expiry, operator)`.
    pub fn issue_human_ticket(
        &self,
        request: &ApprovalRequest,
        scope: ApprovalScope,
        expiry_utc: DateTime<Utc>,
        operator_id: &str,
    ) -> Result<ApprovalTicket, CoreError> {
        self.sync_kill_switch()?;
        validate_human_operator_id(operator_id)?;

        let now = Utc::now();
        if now > request.expires_at {
            return Err(CoreError::ApprovalExpired);
        }

        let active = self.active_profile();
        if is_weaker_profile(request.active_profile, active) {
            return Err(CoreError::PolicyViolation {
                rule: "policy.profile_downgrade".to_owned(),
                reason: format!(
                    "request profile {:?} cannot weaken active profile {active:?}",
                    request.active_profile
                ),
            });
        }

        let ctx = ActionPolicyContext::from_approval_request(request);
        let protected = self
            .protected_assets
            .read()
            .map_err(|_| CoreError::Internal("protected assets lock poisoned".to_owned()))?;
        let engine = SecurityProfileEngine::new(active, protected.clone());

        if let PolicyDecision::Deny { rule, reason } = engine.evaluate(&ctx) {
            return Err(CoreError::PolicyViolation { rule, reason });
        }

        if let ApprovalScope::AllowScopedSession { ttl_secs } = scope {
            if ttl_secs == 0 || ttl_secs > crate::profile::BALANCED_MAX_TTL_SECS {
                return Err(CoreError::PolicyViolation {
                    rule: "approval.scoped_session_ttl".to_owned(),
                    reason: "scoped session TTL must be within 1..=900 seconds".to_owned(),
                });
            }
            if active != SecurityProfile::Flexible
                || engine.mandatory_allow_once_reason(&ctx).is_some()
                || ctx.blast_radius == ikshaka_core::BlastRadiusTier::FleetWide
            {
                return Err(CoreError::PolicyViolation {
                    rule: "approval.scoped_session_disallowed".to_owned(),
                    reason: "AllowOnce required for this profile/target/operation".to_owned(),
                });
            }
        }

        let ticket = ApprovalTicket::issue(request, scope, expiry_utc, operator_id, now)?;
        let mut ledger = self
            .ledger
            .write()
            .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
        ledger.issued.insert(ticket.ticket_id, ticket.clone());
        if matches!(scope, ApprovalScope::AllowScopedSession { .. }) {
            ledger.scoped_sessions.push(ticket.clone());
        }
        Ok(ticket)
    }

    /// Verifies a ticket and atomically consumes single-use `AllowOnce` tickets to prevent replay.
    pub async fn consume_ticket(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<(), CoreError> {
        self.verify_ticket_sync(request, ticket)?;
        if matches!(ticket.scope, ApprovalScope::AllowOnce) {
            let mut ledger = self
                .ledger
                .write()
                .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
            if !ledger.consumed_once.insert(ticket.ticket_id) {
                return Err(CoreError::ApprovalDenied {
                    reason: "AllowOnce approval ticket has already been consumed".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn verify_ticket_sync(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<(), CoreError> {
        self.sync_kill_switch()?;

        let active = self.active_profile();
        if is_weaker_profile(request.active_profile, active) {
            return Err(CoreError::PolicyViolation {
                rule: "policy.profile_downgrade".to_owned(),
                reason: "request profile cannot weaken active profile".to_owned(),
            });
        }

        let now = Utc::now();
        {
            let ledger = self
                .ledger
                .read()
                .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
            if ledger.revoked.contains(&ticket.ticket_id) {
                return Err(CoreError::ApprovalDenied {
                    reason: "approval ticket has been revoked".to_owned(),
                });
            }
            if ledger.consumed_once.contains(&ticket.ticket_id) {
                return Err(CoreError::ApprovalDenied {
                    reason: "AllowOnce approval ticket has already been consumed".to_owned(),
                });
            }
            if ledger
                .invalidated_at_or_before
                .is_some_and(|cutoff| ticket.issued_at <= cutoff)
            {
                return Err(CoreError::ApprovalDenied {
                    reason: "approval ticket invalidated by KillSwitch".to_owned(),
                });
            }
        }

        if matches!(ticket.scope, ApprovalScope::AllowScopedSession { .. }) {
            let ctx = ActionPolicyContext::from_approval_request(request);
            let protected = self
                .protected_assets
                .read()
                .map_err(|_| CoreError::Internal("protected assets lock poisoned".to_owned()))?;
            let engine = SecurityProfileEngine::new(active, protected.clone());
            if active != SecurityProfile::Flexible
                || engine.mandatory_allow_once_reason(&ctx).is_some()
            {
                return Err(CoreError::PolicyViolation {
                    rule: "approval.scoped_session_disallowed".to_owned(),
                    reason: "AllowScopedSession cannot authorize this action".to_owned(),
                });
            }
        }

        ticket.verify_binding(request, now)
    }
}

impl ApprovalGate for PolicyApprovalGate {
    fn active_profile(&self) -> SecurityProfile {
        self.profile
            .read()
            .map(|g| *g)
            .unwrap_or(SecurityProfile::Strict)
    }

    fn evaluate<'a>(
        &'a self,
        request: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<Option<ApprovalTicket>, CoreError>> {
        Box::pin(async move {
            self.sync_kill_switch()?;
            let now = Utc::now();
            if now > request.expires_at {
                return Err(CoreError::ApprovalExpired);
            }

            let active = self.active_profile();
            if is_weaker_profile(request.active_profile, active) {
                return Err(CoreError::PolicyViolation {
                    rule: "policy.profile_downgrade".to_owned(),
                    reason: format!(
                        "request profile {:?} cannot weaken active profile {active:?}",
                        request.active_profile
                    ),
                });
            }

            let ctx = ActionPolicyContext::from_approval_request(request);
            let protected = self
                .protected_assets
                .read()
                .map_err(|_| CoreError::Internal("protected assets lock poisoned".to_owned()))?
                .clone();
            let engine = SecurityProfileEngine::new(active, protected);

            match engine.evaluate(&ctx) {
                PolicyDecision::AllowAutonomous { scope, .. } => {
                    let ticket = ApprovalTicket::issue(
                        request,
                        scope,
                        request.expires_at,
                        "policy:autonomous",
                        now,
                    )?;
                    let mut ledger = self
                        .ledger
                        .write()
                        .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
                    ledger.issued.insert(ticket.ticket_id, ticket.clone());
                    Ok(Some(ticket))
                }
                PolicyDecision::AllowByScopedTicket { ticket_id } => {
                    let ledger = self
                        .ledger
                        .read()
                        .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
                    Ok(ledger.issued.get(&ticket_id).cloned())
                }
                PolicyDecision::RequireHumanApproval { allowed_scopes, .. } => {
                    if allowed_scopes
                        .iter()
                        .any(|s| matches!(s, ApprovalScope::AllowScopedSession { .. }))
                    {
                        let candidate = {
                            let ledger = self.ledger.read().map_err(|_| {
                                CoreError::Internal("ledger lock poisoned".to_owned())
                            })?;
                            ledger
                                .scoped_sessions
                                .iter()
                                .rev()
                                .find(|t| t.verify_binding(request, now).is_ok())
                                .cloned()
                        };
                        if let Some(t) = candidate
                            && self.verify_ticket_sync(request, &t).is_ok()
                        {
                            return Ok(Some(t));
                        }
                    }
                    Ok(None)
                }
                PolicyDecision::Deny { rule, reason } => {
                    Err(CoreError::PolicyViolation { rule, reason })
                }
            }
        })
    }

    fn verify_ticket<'a>(
        &'a self,
        request: &'a ApprovalRequest,
        ticket: &'a ApprovalTicket,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { self.verify_ticket_sync(request, ticket) })
    }

    fn revoke_ticket(&self, ticket_id: Uuid) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let mut ledger = self
                .ledger
                .write()
                .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
            ledger.revoked.insert(ticket_id);
            if let Some(t) = ledger.issued.get_mut(&ticket_id) {
                t.revoked = true;
            }
            for t in &mut ledger.scoped_sessions {
                if t.ticket_id == ticket_id {
                    t.revoked = true;
                }
            }
            Ok(())
        })
    }
}

fn is_weaker_profile(candidate: SecurityProfile, active: SecurityProfile) -> bool {
    rank(candidate) > rank(active)
}

fn rank(profile: SecurityProfile) -> u8 {
    match profile {
        SecurityProfile::Strict => 0,
        SecurityProfile::Balanced => 1,
        SecurityProfile::Flexible => 2,
    }
}

/// Orchestrates `ContainmentActuator` execution (`dry_run_healthcheck` -> `apply` ->
/// `rollback_or_compensate`) under `PolicyApprovalGate` and `AtomicKillSwitch`.
pub struct ContainmentCoordinator {
    gate: Arc<PolicyApprovalGate>,
    kill_switch: Arc<AtomicKillSwitch>,
}

impl ContainmentCoordinator {
    /// Creates a coordinator backed by `gate` and `kill_switch`.
    pub fn new(gate: Arc<PolicyApprovalGate>, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        Self { gate, kill_switch }
    }

    /// Executes `dry_run_healthcheck` -> `apply` with exact ticket verification and automatic
    /// `rollback_or_compensate` if `KillSwitch` fires mid-flight.
    pub async fn execute_containment(
        &self,
        actuator: &dyn ContainmentActuator,
        intent: &ContainmentIntent,
        request: &ApprovalRequest,
        ticket: Option<&ApprovalTicket>,
    ) -> Result<ContainmentReceipt, CoreError> {
        self.gate.sync_kill_switch()?;
        if intent.operation_kind != request.operation_kind || intent.target != request.target {
            return Err(CoreError::TicketMismatch {
                reason: "ContainmentIntent operation/target does not match ApprovalRequest"
                    .to_owned(),
            });
        }
        if let Some(ttl_val) = request.canonical_arguments.get("ttl_secs")
            && !ttl_val.is_null()
        {
            let Some(req_ttl) = ttl_val.as_u64() else {
                return Err(CoreError::TicketMismatch {
                    reason: "ApprovalRequest ttl_secs must be an unsigned integer".to_owned(),
                });
            };
            if intent.ttl_secs != Some(req_ttl) {
                return Err(CoreError::TicketMismatch {
                    reason: format!(
                        "ContainmentIntent ttl_secs ({:?}) does not match ApprovalRequest ttl_secs ({req_ttl})",
                        intent.ttl_secs
                    ),
                });
            }
        }
        if intent.rollback_token.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "rollback_token".to_owned(),
                reason: "rollback_token is required before containment execution".to_owned(),
            });
        }

        let effective_ticket = match ticket {
            Some(t) => {
                self.gate.verify_ticket(request, t).await?;
                t.clone()
            }
            None => {
                self.gate
                    .evaluate(request)
                    .await?
                    .ok_or_else(|| CoreError::ApprovalDenied {
                        reason: "human approval ticket required before containment".to_owned(),
                    })?
            }
        };

        let dry_run = actuator.dry_run_healthcheck(intent).await?;
        if dry_run.outcome != ContainmentOutcome::DryRunPassed {
            return Ok(dry_run);
        }

        if self.kill_switch.is_tripped() {
            return Ok(aborted_receipt(actuator, intent, "aborted before apply"));
        }

        // Consume single-use ticket right before dispatch.
        self.gate.consume_ticket(request, &effective_ticket).await?;

        let mut halt_rx = self.kill_switch.subscribe();
        if self.kill_switch.is_tripped() {
            return Ok(aborted_receipt(actuator, intent, "aborted before apply"));
        }

        let apply_fut = actuator.apply(intent, Some(&effective_ticket));
        tokio::pin!(apply_fut);

        tokio::select! {
            biased;
            _ = halt_rx.recv() => {
                let provisional = aborted_receipt(
                    actuator,
                    intent,
                    "mid-flight KillSwitch triggered during apply",
                );
                let compensated = actuator.rollback_or_compensate(&provisional).await?;
                Ok(ContainmentReceipt {
                    outcome: ContainmentOutcome::AbortedByKillSwitch,
                    detail: format!("aborted mid-flight and compensated: {}", compensated.detail),
                    ..compensated
                })
            }
            res = &mut apply_fut => {
                let receipt = res?;
                if self.kill_switch.is_tripped() {
                    let compensated = actuator.rollback_or_compensate(&receipt).await?;
                    return Ok(ContainmentReceipt {
                        outcome: ContainmentOutcome::AbortedByKillSwitch,
                        detail: format!("post-apply KillSwitch compensated: {}", compensated.detail),
                        ..compensated
                    });
                }
                Ok(receipt)
            }
        }
    }

    /// Invokes compensating rollback (`[u] Undo`) regardless of whether `KillSwitch` is active.
    pub async fn undo(
        &self,
        actuator: &dyn ContainmentActuator,
        receipt: &ContainmentReceipt,
    ) -> Result<ContainmentReceipt, CoreError> {
        actuator.rollback_or_compensate(receipt).await
    }
}

fn aborted_receipt(
    actuator: &dyn ContainmentActuator,
    intent: &ContainmentIntent,
    detail: &str,
) -> ContainmentReceipt {
    ContainmentReceipt {
        intent_id: intent.intent_id,
        actuator_kind: actuator.actuator_kind(),
        target: intent.target.clone(),
        outcome: ContainmentOutcome::AbortedByKillSwitch,
        rollback_token: intent.rollback_token.clone(),
        executed_at: Utc::now(),
        detail: detail.to_owned(),
    }
}
