use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, TimeDelta, Utc};
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, BoxFuture, ContainmentActuator,
    ContainmentIntent, ContainmentOutcome, ContainmentReceipt, CoreError, HaltSignal, KillSwitch,
    KillTriggerSource, SecurityProfile, validate_human_operator_id,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::profile::{
    ActionPolicyContext, PolicyDecision, ProtectedAssets, RuntimePolicyAttestation,
    SecurityProfileEngine,
};

const AUTONOMOUS_POLICY_OPERATOR_ID: &str = "policy:autonomous";
const DEFAULT_EXTERNAL_REVOCATION_TTL_SECS: i64 = 86_400;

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
    revoked: HashMap<Uuid, DateTime<Utc>>,
    consumed_once: HashMap<Uuid, DateTime<Utc>>,
    active_coordinated_dispatches: HashMap<Uuid, String>,
    scoped_sessions: Vec<ApprovalTicket>,
    invalidated_at_or_before: Option<DateTime<Utc>>,
}

/// RAII lease held by [`ContainmentCoordinator`] across a single `apply()` dispatch.
///
/// If dropped without being claimed via [`PolicyApprovalGate::consume_or_claim_actuator_dispatch`],
/// the un-claimed active dispatch entry is removed while the ticket remains permanently recorded
/// in `consumed_once` so it cannot be replayed.
pub struct CoordinatedDispatchLease<'a> {
    gate: &'a PolicyApprovalGate,
    ticket_id: Option<Uuid>,
}

impl Drop for CoordinatedDispatchLease<'_> {
    fn drop(&mut self) {
        if let Some(ticket_id) = self.ticket_id
            && let Ok(mut ledger) = self.gate.ledger.write()
        {
            ledger.active_coordinated_dispatches.remove(&ticket_id);
        }
    }
}

impl TicketLedger {
    fn invalidate_before(&mut self, ts: DateTime<Utc>) {
        if self.invalidated_at_or_before.is_none_or(|prev| ts > prev) {
            self.invalidated_at_or_before = Some(ts);
        }
        for ticket in self.issued.values_mut() {
            if ticket.issued_at <= ts {
                ticket.revoked = true;
                self.revoked.insert(ticket.ticket_id, ticket.expiry_utc);
            }
        }
        for ticket in &mut self.scoped_sessions {
            if ticket.issued_at <= ts {
                ticket.revoked = true;
                self.revoked.insert(ticket.ticket_id, ticket.expiry_utc);
            }
        }
    }

    fn prune_expired(&mut self, now: DateTime<Utc>) {
        self.issued.retain(|_, t| t.expiry_utc >= now);
        self.scoped_sessions.retain(|t| t.expiry_utc >= now);
        self.revoked.retain(|_, exp| *exp >= now);
        self.consumed_once.retain(|_, exp| *exp >= now);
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

    /// Returns `(issued, revoked, consumed_once, scoped_sessions)` ledger sizes.
    pub fn ledger_counts(&self) -> (usize, usize, usize, usize) {
        self.ledger
            .read()
            .map(|l| {
                (
                    l.issued.len(),
                    l.revoked.len(),
                    l.consumed_once.len(),
                    l.scoped_sessions.len(),
                )
            })
            .unwrap_or((0, 0, 0, 0))
    }

    /// Returns the number of unclaimed in-flight coordinated `AllowOnce` dispatch leases.
    pub fn active_coordinated_dispatch_count(&self) -> usize {
        self.ledger
            .read()
            .map(|l| l.active_coordinated_dispatches.len())
            .unwrap_or(0)
    }

    /// Prunes expired tickets and revocation/consumption tombstones as of `now`.
    pub fn prune_expired_at(&self, now: DateTime<Utc>) {
        if let Ok(mut ledger) = self.ledger.write() {
            ledger.prune_expired(now);
        }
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
            ledger.prune_expired(Utc::now());
        }
        if self.kill_switch.is_tripped() {
            return Err(CoreError::KillSwitchActive);
        }
        Ok(())
    }

    /// Evaluates an `ApprovalRequest` with Rust-verified `RuntimePolicyAttestation`.
    pub async fn evaluate_with_attestation(
        &self,
        request: &ApprovalRequest,
        attestation: &RuntimePolicyAttestation,
    ) -> Result<Option<ApprovalTicket>, CoreError> {
        let ctx = ActionPolicyContext::from_approval_request(request).with_attestation(attestation);
        self.evaluate_with_ctx(request, ctx)
    }

    fn evaluate_with_ctx(
        &self,
        request: &ApprovalRequest,
        ctx: ActionPolicyContext,
    ) -> Result<Option<ApprovalTicket>, CoreError> {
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
                    AUTONOMOUS_POLICY_OPERATOR_ID,
                    now,
                )?;
                let mut ledger = self
                    .ledger
                    .write()
                    .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
                ledger.prune_expired(now);
                ledger.issued.insert(ticket.ticket_id, ticket.clone());
                Ok(Some(ticket))
            }
            PolicyDecision::RequireHumanApproval { allowed_scopes, .. } => {
                if allowed_scopes
                    .iter()
                    .any(|s| matches!(s, ApprovalScope::AllowScopedSession { .. }))
                {
                    let candidate = {
                        let ledger = self
                            .ledger
                            .read()
                            .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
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
        ledger.prune_expired(now);
        ledger.issued.insert(ticket.ticket_id, ticket.clone());
        if matches!(scope, ApprovalScope::AllowScopedSession { .. }) {
            ledger.scoped_sessions.push(ticket.clone());
        }
        Ok(ticket)
    }

    /// Synchronously verifies a ticket and atomically consumes `AllowOnce` tickets to prevent replay.
    pub fn consume_ticket_sync(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<(), CoreError> {
        let active = self.preflight_ticket_check(request, ticket)?;
        let mut ledger = self
            .ledger
            .write()
            .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
        let now = Utc::now();
        ledger.prune_expired(now);
        self.verify_ticket_with_ledger(&ledger, active, request, ticket, now, true)?;
        if matches!(ticket.scope, ApprovalScope::AllowOnce) {
            ledger
                .consumed_once
                .insert(ticket.ticket_id, ticket.expiry_utc);
        }
        Ok(())
    }

    /// Verifies a ticket and atomically consumes single-use `AllowOnce` tickets to prevent replay.
    pub async fn consume_ticket(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<(), CoreError> {
        self.consume_ticket_sync(request, ticket)
    }

    /// Atomically verifies and consumes an `AllowOnce` ticket for [`ContainmentCoordinator`],
    /// returning a [`CoordinatedDispatchLease`] whose single claim may be consumed by the
    /// downstream actuator via [`Self::consume_or_claim_actuator_dispatch`].
    pub fn begin_coordinated_dispatch(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<CoordinatedDispatchLease<'_>, CoreError> {
        let active = self.preflight_ticket_check(request, ticket)?;
        let mut ledger = self
            .ledger
            .write()
            .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
        let now = Utc::now();
        ledger.prune_expired(now);
        self.verify_ticket_with_ledger(&ledger, active, request, ticket, now, true)?;

        let lease_ticket_id = if matches!(ticket.scope, ApprovalScope::AllowOnce) {
            ledger
                .consumed_once
                .insert(ticket.ticket_id, ticket.expiry_utc);
            ledger
                .active_coordinated_dispatches
                .insert(ticket.ticket_id, ticket.binding_sha256.clone());
            Some(ticket.ticket_id)
        } else {
            None
        };

        Ok(CoordinatedDispatchLease {
            gate: self,
            ticket_id: lease_ticket_id,
        })
    }

    /// Atomically verifies a ticket and either claims the active coordinated `AllowOnce` lease
    /// (preventing cross-actuator or post-coordinator replay) or consumes a fresh `AllowOnce` ticket.
    pub fn consume_or_claim_actuator_dispatch(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<(), CoreError> {
        let active = self.preflight_ticket_check(request, ticket)?;
        let mut ledger = self
            .ledger
            .write()
            .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
        let now = Utc::now();
        ledger.prune_expired(now);
        let is_active_coordinated = matches!(ticket.scope, ApprovalScope::AllowOnce)
            && ledger
                .active_coordinated_dispatches
                .get(&ticket.ticket_id)
                .is_some_and(|b| b == &ticket.binding_sha256);
        self.verify_ticket_with_ledger(
            &ledger,
            active,
            request,
            ticket,
            now,
            !is_active_coordinated,
        )?;

        if matches!(ticket.scope, ApprovalScope::AllowOnce) {
            if is_active_coordinated {
                ledger
                    .active_coordinated_dispatches
                    .remove(&ticket.ticket_id);
            } else {
                match ledger.consumed_once.entry(ticket.ticket_id) {
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(ticket.expiry_utc);
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        return Err(CoreError::ApprovalDenied {
                            reason: "AllowOnce approval ticket has already been consumed"
                                .to_owned(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn verify_ticket_sync(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<(), CoreError> {
        let active = self.preflight_ticket_check(request, ticket)?;
        let now = Utc::now();
        let ledger = self
            .ledger
            .read()
            .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
        self.verify_ticket_with_ledger(&ledger, active, request, ticket, now, true)
    }

    fn preflight_ticket_check(
        &self,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
    ) -> Result<SecurityProfile, CoreError> {
        self.sync_kill_switch()?;

        let active = self.active_profile();
        if is_weaker_profile(request.active_profile, active) {
            return Err(CoreError::PolicyViolation {
                rule: "policy.profile_downgrade".to_owned(),
                reason: "request profile cannot weaken active profile".to_owned(),
            });
        }

        if ticket.operator_id != AUTONOMOUS_POLICY_OPERATOR_ID {
            validate_human_operator_id(&ticket.operator_id)?;
        }
        Ok(active)
    }

    fn verify_ticket_with_ledger(
        &self,
        ledger: &TicketLedger,
        active: SecurityProfile,
        request: &ApprovalRequest,
        ticket: &ApprovalTicket,
        now: DateTime<Utc>,
        check_consumed_once: bool,
    ) -> Result<(), CoreError> {
        if ledger.revoked.contains_key(&ticket.ticket_id) {
            return Err(CoreError::ApprovalDenied {
                reason: "approval ticket has been revoked".to_owned(),
            });
        }
        if check_consumed_once && ledger.consumed_once.contains_key(&ticket.ticket_id) {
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
        if ticket.operator_id == AUTONOMOUS_POLICY_OPERATOR_ID
            && !ledger
                .issued
                .get(&ticket.ticket_id)
                .is_some_and(|t| !t.revoked && t.binding_sha256 == ticket.binding_sha256)
        {
            return Err(CoreError::ApprovalDenied {
                reason: "autonomous policy ticket missing from gate ledger or forged".to_owned(),
            });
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
            let ctx = ActionPolicyContext::from_approval_request(request);
            self.evaluate_with_ctx(request, ctx)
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
            let now = Utc::now();
            let mut ledger = self
                .ledger
                .write()
                .map_err(|_| CoreError::Internal("ledger lock poisoned".to_owned()))?;
            let mut expiry = ledger
                .issued
                .get(&ticket_id)
                .map(|t| t.expiry_utc)
                .or_else(|| {
                    ledger
                        .scoped_sessions
                        .iter()
                        .find(|t| t.ticket_id == ticket_id)
                        .map(|t| t.expiry_utc)
                })
                .unwrap_or_else(|| now + TimeDelta::seconds(DEFAULT_EXTERNAL_REVOCATION_TTL_SECS));
            if expiry < now {
                expiry = now;
            }
            ledger.revoked.insert(ticket_id, expiry);
            if let Some(t) = ledger.issued.get_mut(&ticket_id) {
                t.revoked = true;
            }
            for t in &mut ledger.scoped_sessions {
                if t.ticket_id == ticket_id {
                    t.revoked = true;
                }
            }
            ledger.prune_expired(now);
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

    /// Executes `dry_run_healthcheck` -> `apply` with exact ticket/TTL/parameter binding
    /// and automatic `rollback_or_compensate` if `KillSwitch` fires mid-flight.
    pub async fn execute_containment(
        &self,
        actuator: &dyn ContainmentActuator,
        intent: &ContainmentIntent,
        request: &ApprovalRequest,
        ticket: Option<&ApprovalTicket>,
    ) -> Result<ContainmentReceipt, CoreError> {
        self.execute_containment_with_attestation(actuator, intent, request, ticket, None)
            .await
    }

    /// Executes `dry_run_healthcheck` -> `apply` using optional Rust-verified `RuntimePolicyAttestation`.
    pub async fn execute_containment_with_attestation(
        &self,
        actuator: &dyn ContainmentActuator,
        intent: &ContainmentIntent,
        request: &ApprovalRequest,
        ticket: Option<&ApprovalTicket>,
        attestation: Option<&RuntimePolicyAttestation>,
    ) -> Result<ContainmentReceipt, CoreError> {
        self.gate.sync_kill_switch()?;
        verify_intent_binding(intent, request)?;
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
                let evaluated = match attestation {
                    Some(att) => self.gate.evaluate_with_attestation(request, att).await?,
                    None => self.gate.evaluate(request).await?,
                };
                evaluated.ok_or_else(|| CoreError::ApprovalDenied {
                    reason: "human approval ticket required before containment".to_owned(),
                })?
            }
        };

        if let Some(tid) = intent.ticket_id
            && tid != effective_ticket.ticket_id
        {
            return Err(CoreError::TicketMismatch {
                reason: "ContainmentIntent ticket_id does not match authorized ApprovalTicket"
                    .to_owned(),
            });
        }

        let dry_run = actuator.dry_run_healthcheck(intent).await?;
        if dry_run.outcome != ContainmentOutcome::DryRunPassed {
            return Ok(dry_run);
        }

        if self.kill_switch.is_tripped() {
            return Ok(aborted_receipt(actuator, intent, "aborted before apply"));
        }

        // Consume single-use ticket and issue an active dispatch lease right before apply().
        let _dispatch_lease = self
            .gate
            .begin_coordinated_dispatch(request, &effective_ticket)?;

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

fn verify_intent_binding(
    intent: &ContainmentIntent,
    request: &ApprovalRequest,
) -> Result<(), CoreError> {
    if intent.operation_kind != request.operation_kind || intent.target != request.target {
        return Err(CoreError::TicketMismatch {
            reason: "ContainmentIntent operation/target does not match ApprovalRequest".to_owned(),
        });
    }

    let req_obj =
        request
            .canonical_arguments
            .as_object()
            .ok_or_else(|| CoreError::TicketMismatch {
                reason: "ApprovalRequest canonical_arguments must be a JSON object".to_owned(),
            })?;

    let req_ttl = match req_obj.get("ttl_secs") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => Some(val.as_u64().ok_or_else(|| CoreError::TicketMismatch {
            reason: "ApprovalRequest ttl_secs must be an unsigned integer".to_owned(),
        })?),
    };
    if intent.ttl_secs != req_ttl {
        return Err(CoreError::TicketMismatch {
            reason: format!(
                "ContainmentIntent ttl_secs ({:?}) does not match ApprovalRequest ttl_secs ({req_ttl:?})",
                intent.ttl_secs
            ),
        });
    }

    if let Some(params_val) = req_obj.get("parameters") {
        let params_obj = params_val
            .as_object()
            .ok_or_else(|| CoreError::TicketMismatch {
                reason: "ApprovalRequest canonical_arguments.parameters must be a JSON object"
                    .to_owned(),
            })?;
        if intent.parameters.len() != params_obj.len() {
            return Err(CoreError::TicketMismatch {
                reason:
                    "ContainmentIntent parameters count differs from ApprovalRequest.parameters"
                        .to_owned(),
            });
        }
        for (k, v) in &intent.parameters {
            if params_obj.get(k).and_then(|pv| pv.as_str()) != Some(v.as_str()) {
                return Err(CoreError::TicketMismatch {
                    reason: format!(
                        "ContainmentIntent parameter `{k}` does not match ApprovalRequest"
                    ),
                });
            }
        }
        return Ok(());
    }

    for (k, v) in &intent.parameters {
        if req_obj.get(k).and_then(|rv| rv.as_str()) != Some(v.as_str()) {
            return Err(CoreError::TicketMismatch {
                reason: format!("ContainmentIntent parameter `{k}` does not match ApprovalRequest"),
            });
        }
    }
    for (k, rv) in req_obj {
        if k == "ttl_secs" {
            continue;
        }
        let is_target_echo = matches!(k.as_str(), "target" | "ip" | "host")
            && rv.as_str() == Some(request.target.as_str());
        if is_target_echo {
            continue;
        }
        if rv
            .as_str()
            .is_none_or(|s| intent.parameters.get(k).map(String::as_str) != Some(s))
        {
            return Err(CoreError::TicketMismatch {
                reason: format!(
                    "ApprovalRequest argument `{k}` missing or mismatched in ContainmentIntent"
                ),
            });
        }
    }
    Ok(())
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
