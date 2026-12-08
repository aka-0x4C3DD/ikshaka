use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ikshaka_core::{ApprovalRequest, ApprovalScope, BlastRadiusTier, CoreError, SecurityProfile};

/// Calibrated confidence floor for autonomous low-blast containment under `Balanced`.
pub const BALANCED_CONFIDENCE_FLOOR: f64 = 0.92;

/// Maximum containment TTL (15 minutes) for autonomous containment under `Balanced`.
pub const BALANCED_MAX_TTL_SECS: u64 = 900;

/// Calibrated confidence floor for autonomous low-blast containment under `Flexible`.
pub const FLEXIBLE_CONFIDENCE_FLOOR: f64 = 0.85;

/// Parsed IPv4 or IPv6 CIDR range used by `ProtectedAssets`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    fn parse(raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.trim();
        let (addr_str, prefix_str) =
            trimmed
                .split_once('/')
                .ok_or_else(|| CoreError::Validation {
                    field: "cidr".to_owned(),
                    reason: format!("expected `<ip>/<prefix>`, got `{trimmed}`"),
                })?;
        let ip: IpAddr = addr_str.parse().map_err(|_| CoreError::Validation {
            field: "cidr".to_owned(),
            reason: format!("invalid IP address `{addr_str}`"),
        })?;
        let prefix: u32 = prefix_str.parse().map_err(|_| CoreError::Validation {
            field: "cidr".to_owned(),
            reason: format!("invalid CIDR prefix `{prefix_str}`"),
        })?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(CoreError::Validation {
                        field: "cidr".to_owned(),
                        reason: format!("IPv4 prefix `{prefix}` exceeds 32"),
                    });
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(CoreError::Validation {
                        field: "cidr".to_owned(),
                        reason: format!("IPv6 prefix `{prefix}` exceeds 128"),
                    });
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            _ => false,
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Registry of high-value assets (`dc-*`, `ikshakad`, bastions, internal CIDRs) that
/// never permit autonomous containment or `allow_always` exemptions.
#[derive(Debug, Clone, Default)]
pub struct ProtectedAssets {
    exact_ids: HashSet<String>,
    host_patterns: Vec<String>,
    cidrs: Vec<IpCidr>,
}

fn normalize_asset_identifier(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl ProtectedAssets {
    /// Registers an exact protected entity or host identifier (case-insensitive).
    pub fn add_exact(&mut self, identifier: impl Into<String>) {
        let normalized = normalize_asset_identifier(&identifier.into());
        if !normalized.is_empty() {
            self.exact_ids.insert(normalized);
        }
    }

    /// Registers a `*`-wildcard host/domain pattern (case-insensitive).
    pub fn add_host_pattern(&mut self, pattern: impl Into<String>) {
        let normalized = normalize_asset_identifier(&pattern.into());
        if !normalized.is_empty() {
            self.host_patterns.push(normalized);
        }
    }

    /// Registers an IPv4 or IPv6 CIDR block in the protected-assets registry.
    pub fn add_cidr(&mut self, cidr: &str) -> Result<(), CoreError> {
        self.cidrs.push(IpCidr::parse(cidr)?);
        Ok(())
    }

    /// Returns `true` if `target` matches any protected identifier, glob pattern, or CIDR.
    pub fn is_protected(&self, target: &str) -> bool {
        let norm = normalize_asset_identifier(target);
        if norm.is_empty() {
            return false;
        }
        if self.exact_ids.contains(&norm) {
            return true;
        }
        if self
            .host_patterns
            .iter()
            .any(|pat| wildcard_match(pat, &norm))
        {
            return true;
        }
        if let Some(ip) = parse_target_ip(&norm) {
            return self.cidrs.iter().any(|cidr| cidr.contains(ip));
        }
        false
    }
}

fn parse_target_ip(target: &str) -> Option<IpAddr> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = target.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
        && let Ok(v6) = host.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    if let Some((host, port)) = target.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && let Ok(v4) = host.parse::<Ipv4Addr>()
    {
        return Some(IpAddr::V4(v4));
    }
    None
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut match_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Rust-verified Stage 1 calibration, health, and tenant-enclave attestation
/// supplied by `ikshakad` / `ikshaka-triage` (never sourced from untrusted JSON arguments).
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimePolicyAttestation {
    pub stage1_calibrated: bool,
    pub stage1_confidence: Option<f64>,
    pub system1_degraded: bool,
    pub tenant_scope: String,
}

impl Default for RuntimePolicyAttestation {
    fn default() -> Self {
        Self {
            stage1_calibrated: false,
            stage1_confidence: None,
            system1_degraded: false,
            tenant_scope: "prod".to_owned(),
        }
    }
}

/// Inputs evaluated by `SecurityProfileEngine` per `threat-model.md` §4.1.
#[derive(Debug, Clone)]
pub struct ActionPolicyContext {
    pub operation_kind: String,
    pub target: String,
    pub tenant_scope: String,
    pub blast_radius: BlastRadiusTier,
    pub ttl_secs: Option<u64>,
    pub has_rollback: bool,
    pub is_external_egress: bool,
    pub is_suppression_or_whitelist: bool,
    pub is_extension_install: bool,
    pub stage1_calibrated: bool,
    pub stage1_confidence: Option<f64>,
    pub system1_degraded: bool,
    pub read_rate_exceeded: bool,
    pub allow_always_requested: bool,
}

impl ActionPolicyContext {
    /// Builds context for a harmless read-only operation.
    pub fn readonly(operation_kind: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            operation_kind: operation_kind.into(),
            target: target.into(),
            tenant_scope: "prod".to_owned(),
            blast_radius: BlastRadiusTier::ReadOnly,
            ttl_secs: None,
            has_rollback: true,
            is_external_egress: false,
            is_suppression_or_whitelist: false,
            is_extension_install: false,
            stage1_calibrated: false,
            stage1_confidence: None,
            system1_degraded: false,
            read_rate_exceeded: false,
            allow_always_requested: false,
        }
    }

    /// Builds context for a low-blast reversible containment action.
    pub fn low_reversible(
        operation_kind: impl Into<String>,
        target: impl Into<String>,
        ttl_secs: Option<u64>,
        has_rollback: bool,
    ) -> Self {
        Self {
            operation_kind: operation_kind.into(),
            target: target.into(),
            tenant_scope: "prod".to_owned(),
            blast_radius: BlastRadiusTier::LowReversible,
            ttl_secs,
            has_rollback,
            is_external_egress: false,
            is_suppression_or_whitelist: false,
            is_extension_install: false,
            stage1_calibrated: false,
            stage1_confidence: None,
            system1_degraded: false,
            read_rate_exceeded: false,
            allow_always_requested: false,
        }
    }

    /// Builds context for an external data egress operation.
    pub fn external_egress(operation_kind: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            is_external_egress: true,
            blast_radius: BlastRadiusTier::HighImpact,
            ..Self::readonly(operation_kind, target)
        }
    }

    /// Builds context for an alert suppression or watchlist whitelisting proposal.
    pub fn suppression_or_whitelist(
        operation_kind: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            is_suppression_or_whitelist: true,
            blast_radius: BlastRadiusTier::HighImpact,
            ..Self::readonly(operation_kind, target)
        }
    }

    /// Builds context for an extension/MCP/skill install.
    pub fn extension_install(operation_kind: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            is_extension_install: true,
            blast_radius: BlastRadiusTier::HighImpact,
            ..Self::readonly(operation_kind, target)
        }
    }

    /// Derives an `ActionPolicyContext` from a Rust-grounded `ApprovalRequest`.
    ///
    /// Privilege-granting Stage 1 calibration, confidence, health, and tenant-scope fields
    /// are NEVER read from untrusted `request.canonical_arguments` JSON; they stay fail-closed
    /// unless explicitly supplied via `with_attestation` from trusted Rust state.
    pub fn from_approval_request(request: &ApprovalRequest) -> Self {
        let obj = request.canonical_arguments.as_object();
        let ttl_secs = obj.and_then(|m| m.get("ttl_secs")).and_then(|v| v.as_u64());
        let allow_always_requested = obj
            .and_then(|m| m.get("allow_always"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let read_rate_exceeded = obj
            .and_then(|m| m.get("read_rate_exceeded"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let op_lower = request.operation_kind.to_ascii_lowercase();
        let has_rollback = !request.rollback_plan.trim().is_empty()
            && !request.rollback_plan.trim().eq_ignore_ascii_case("none");

        Self {
            operation_kind: request.operation_kind.clone(),
            target: request.target.clone(),
            tenant_scope: "prod".to_owned(),
            blast_radius: request.blast_radius,
            ttl_secs,
            has_rollback,
            is_external_egress: is_external_egress_op(&op_lower),
            is_suppression_or_whitelist: is_suppression_op(&op_lower),
            is_extension_install: is_extension_install_op(&op_lower),
            stage1_calibrated: false,
            stage1_confidence: None,
            system1_degraded: false,
            read_rate_exceeded,
            allow_always_requested,
        }
    }

    /// Attaches Rust-verified `RuntimePolicyAttestation` signals.
    pub fn with_attestation(mut self, attestation: &RuntimePolicyAttestation) -> Self {
        self.stage1_calibrated = attestation.stage1_calibrated;
        self.stage1_confidence = attestation.stage1_confidence;
        self.system1_degraded = attestation.system1_degraded;
        self.tenant_scope = attestation.tenant_scope.clone();
        self
    }
}

fn is_external_egress_op(op_lower: &str) -> bool {
    op_lower.starts_with("egress.")
        || op_lower.starts_with("hybrid.egress")
        || op_lower.starts_with("hybrid_egress.")
        || op_lower.starts_with("image.egress")
        || op_lower.starts_with("openui.open_url")
        || op_lower.contains("external_egress")
}

fn is_suppression_op(op_lower: &str) -> bool {
    op_lower.starts_with("watchlist.suppress")
        || op_lower.starts_with("watchlist.whitelist")
        || op_lower.starts_with("alert.suppress")
        || op_lower.starts_with("alert.whitelist")
        || op_lower.starts_with("watchlist_suppress")
        || op_lower.starts_with("watchlist_whitelist")
        || op_lower.starts_with("alert_suppress")
        || op_lower.starts_with("alert_whitelist")
}

fn is_extension_install_op(op_lower: &str) -> bool {
    op_lower.starts_with("extension.")
        || op_lower.contains("extension_install")
        || op_lower.contains("skill_install")
        || op_lower.contains("mcp_install")
}

fn is_containment_op(op_lower: &str) -> bool {
    op_lower.starts_with("containment.")
        || op_lower.starts_with("hunt.")
        || op_lower.starts_with("firewall.")
        || op_lower.starts_with("openui.mutation")
        || op_lower.starts_with("openui.run")
}

/// Decision returned by `SecurityProfileEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    AllowAutonomous {
        scope: ApprovalScope,
        reason: String,
    },
    RequireHumanApproval {
        allow_always_allowed: bool,
        allowed_scopes: Vec<ApprovalScope>,
        reason: String,
    },
    Deny {
        rule: String,
        reason: String,
    },
}

/// Evaluates `Strict`, `Balanced`, and `Flexible` security profile rules (`threat-model.md` §4.1).
#[derive(Debug, Clone)]
pub struct SecurityProfileEngine {
    profile: SecurityProfile,
    protected_assets: ProtectedAssets,
}

impl SecurityProfileEngine {
    /// Creates a profile engine bound to `profile` and `protected_assets`.
    pub fn new(profile: SecurityProfile, protected_assets: ProtectedAssets) -> Self {
        Self {
            profile,
            protected_assets,
        }
    }

    /// Returns the active `SecurityProfile`.
    pub fn profile(&self) -> SecurityProfile {
        self.profile
    }

    /// Returns a reference to the protected-assets registry.
    pub fn protected_assets(&self) -> &ProtectedAssets {
        &self.protected_assets
    }

    /// Returns a rule label if this action strictly requires `AllowOnce` human approval
    /// across ALL profiles (including `Flexible`).
    pub fn mandatory_allow_once_reason(&self, ctx: &ActionPolicyContext) -> Option<&'static str> {
        let op_lower = ctx.operation_kind.to_ascii_lowercase();
        if self.protected_assets.is_protected(&ctx.target)
            && (ctx.blast_radius != BlastRadiusTier::ReadOnly || is_containment_op(&op_lower))
        {
            return Some("target matches ProtectedAssets");
        }
        if ctx.blast_radius == BlastRadiusTier::FleetWide {
            return Some("Tier 3 fleet-wide containment requires human approval");
        }
        if ctx.is_external_egress || is_external_egress_op(&op_lower) {
            return Some("external data egress requires human approval");
        }
        if ctx.is_suppression_or_whitelist || is_suppression_op(&op_lower) {
            return Some("alert suppression or whitelisting requires Stage 3 human approval");
        }
        if ctx.is_extension_install || is_extension_install_op(&op_lower) {
            return Some("extension installation requires human approval");
        }
        None
    }

    /// Evaluates an `ActionPolicyContext` under the configured `SecurityProfile`.
    pub fn evaluate(&self, ctx: &ActionPolicyContext) -> PolicyDecision {
        if ctx.allow_always_requested {
            return PolicyDecision::Deny {
                rule: "policy.allow_always_disabled".to_owned(),
                reason: "allow_always is strictly disabled".to_owned(),
            };
        }

        if let Some(reason) = self.mandatory_allow_once_reason(ctx) {
            return require_allow_once(reason);
        }

        let op_lower = ctx.operation_kind.to_ascii_lowercase();
        // Prevent mislabeling a containment op as ReadOnly.
        if ctx.blast_radius == BlastRadiusTier::ReadOnly && !is_containment_op(&op_lower) {
            if ctx.read_rate_exceeded {
                return PolicyDecision::Deny {
                    rule: "policy.readonly_rate_cap".to_owned(),
                    reason: "read-only rate cap exceeded".to_owned(),
                };
            }
            return PolicyDecision::AllowAutonomous {
                scope: ApprovalScope::AllowOnce,
                reason: "read-only operation within profile cap".to_owned(),
            };
        }

        let effective_tier = if ctx.blast_radius == BlastRadiusTier::ReadOnly {
            BlastRadiusTier::HighImpact
        } else {
            ctx.blast_radius
        };

        match effective_tier {
            BlastRadiusTier::LowReversible => self.evaluate_low_reversible(ctx),
            BlastRadiusTier::HighImpact => self.evaluate_high_impact(),
            BlastRadiusTier::FleetWide => {
                require_allow_once("Tier 3 fleet-wide containment requires human approval")
            }
            BlastRadiusTier::ReadOnly => unreachable!("handled above"),
        }
    }

    fn evaluate_low_reversible(&self, ctx: &ActionPolicyContext) -> PolicyDecision {
        // Uncalibrated Stage 1 NEVER auto-contains under any profile.
        if !ctx.stage1_calibrated {
            return require_allow_once("uncalibrated Stage 1 never auto-contains");
        }
        if ctx.system1_degraded {
            return require_allow_once("System-1 is degraded; autonomous containment suspended");
        }
        if !ctx.has_rollback {
            return require_allow_once("rollback metadata is required for autonomous containment");
        }

        match self.profile {
            SecurityProfile::Strict => {
                require_allow_once("Strict profile requires human approval for all containment")
            }
            SecurityProfile::Balanced => {
                let ttl_ok = ctx
                    .ttl_secs
                    .is_some_and(|ttl| ttl > 0 && ttl <= BALANCED_MAX_TTL_SECS);
                let conf_ok = ctx
                    .stage1_confidence
                    .is_some_and(|c| c.is_finite() && c >= BALANCED_CONFIDENCE_FLOOR);
                if ttl_ok && conf_ok {
                    PolicyDecision::AllowAutonomous {
                        scope: ApprovalScope::AllowOnce,
                        reason: "Balanced profile calibrated low-reversible containment".to_owned(),
                    }
                } else {
                    require_allow_once(
                        "Balanced autonomous containment requires calibrated >=0.92, TTL <=15m, rollback, and healthy System-1",
                    )
                }
            }
            SecurityProfile::Flexible => {
                let in_canary_or_lab = matches!(
                    ctx.tenant_scope.trim().to_ascii_lowercase().as_str(),
                    "canary" | "lab"
                );
                let conf_ok = ctx
                    .stage1_confidence
                    .is_some_and(|c| c.is_finite() && c >= FLEXIBLE_CONFIDENCE_FLOOR);
                let ttl_ok = ctx
                    .ttl_secs
                    .is_none_or(|ttl| ttl > 0 && ttl <= BALANCED_MAX_TTL_SECS);
                if (in_canary_or_lab || conf_ok) && ttl_ok {
                    PolicyDecision::AllowAutonomous {
                        scope: ApprovalScope::AllowOnce,
                        reason: "Flexible profile calibrated low-reversible containment".to_owned(),
                    }
                } else {
                    require_allow_once(
                        "Flexible autonomous containment requires canary/lab scope or >=0.85 calibrated confidence",
                    )
                }
            }
        }
    }

    fn evaluate_high_impact(&self) -> PolicyDecision {
        match self.profile {
            SecurityProfile::Strict | SecurityProfile::Balanced => require_allow_once(
                "sensitive writes and high-impact containment require AllowOnce approval",
            ),
            SecurityProfile::Flexible => PolicyDecision::RequireHumanApproval {
                allow_always_allowed: false,
                allowed_scopes: vec![
                    ApprovalScope::AllowOnce,
                    ApprovalScope::AllowScopedSession {
                        ttl_secs: BALANCED_MAX_TTL_SECS,
                    },
                ],
                reason: "Flexible profile permits AllowOnce or bounded AllowScopedSession"
                    .to_owned(),
            },
        }
    }
}

fn require_allow_once(reason: &str) -> PolicyDecision {
    PolicyDecision::RequireHumanApproval {
        allow_always_allowed: false,
        allowed_scopes: vec![ApprovalScope::AllowOnce],
        reason: reason.to_owned(),
    }
}
