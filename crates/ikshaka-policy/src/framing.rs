use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use chrono::{TimeDelta, Utc};
use ikshaka_core::{
    ApprovalRequest, BlastRadiusTier, CoreError, DeploymentTopology, GITHUB_BUG_REPORT_BASE_URL,
    MAX_ISSUE_URL_BYTES, OpenUiComponentKind, OpenUiEffect, OpenUiIr, OpenUiNode, SecurityProfile,
};
use url::Url;

/// Maximum permitted nesting depth for `OpenUiIr` component trees (`threat-model.md` §5.2).
pub const MAX_OPENUI_NESTING_DEPTH: usize = 32;

/// Maximum permitted node count inside OpenUI `EntityGraph` projections.
pub const MAX_OPENUI_GRAPH_NODES: usize = 250;

/// Maximum redirect hops accepted during SSRF-validated outbound HTTP fetches.
pub const MAX_REDIRECT_HOPS: usize = 5;

const SANDBOX_BLOCKED_REGISTRIES: &[&str] = &[
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "rubygems.org",
    "pkg.go.dev",
    "proxy.golang.org",
    "repo.maven.apache.org",
];

const METADATA_BLOCKED_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "localhost",
];

const ALLOWLISTED_LOCAL_VIEWS: &[&str] = &[
    "incidents",
    "alerts",
    "graph",
    "chatboard",
    "triage",
    "system",
    "connectors",
    "diagnostics",
    "extensions",
    "approvals",
];

/// Escapes all 5 XML special characters (`&`, `<`, `>`, `"`, `'`).
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Wraps untrusted telemetry strings inside XML-escaped `<untrusted_telemetry>` delimiters.
pub fn frame_untrusted_telemetry(source: &str, event_id: &str, content: &str) -> String {
    format!(
        "<untrusted_telemetry source=\"{}\" event_id=\"{}\">{}</untrusted_telemetry>",
        xml_escape(source),
        xml_escape(event_id),
        xml_escape(content),
    )
}

/// Wraps untrusted RSS/Atom items inside XML-escaped `<untrusted_rss>` delimiters.
pub fn frame_untrusted_rss(feed: &str, post_id: &str, content: &str) -> String {
    format!(
        "<untrusted_rss feed=\"{}\" post_id=\"{}\">{}</untrusted_rss>",
        xml_escape(feed),
        xml_escape(post_id),
        xml_escape(content),
    )
}

/// Validates an IP address against SSRF/IMDS/private/reserved blocks, unwrapping
/// `Ipv6Addr::to_ipv4_mapped()` (`::ffff:0:0/96`) before applying IPv4 CIDR checks.
pub fn validate_egress_ip(ip: IpAddr) -> Result<IpAddr, CoreError> {
    match ip {
        IpAddr::V4(v4) => {
            if let Some(reason) = blocked_ipv4_reason(v4) {
                return Err(CoreError::PolicyViolation {
                    rule: "ssrf.blocked_ip".to_owned(),
                    reason: format!("blocked IPv4 destination {v4}: {reason}"),
                });
            }
            Ok(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                if let Some(reason) = blocked_ipv4_reason(mapped) {
                    return Err(CoreError::PolicyViolation {
                        rule: "ssrf.blocked_ipv4_mapped".to_owned(),
                        reason: format!("blocked IPv4-mapped IPv6 {v6} ({mapped}): {reason}"),
                    });
                }
                return Ok(IpAddr::V6(v6));
            }
            if let Some(reason) = blocked_ipv6_reason(v6) {
                return Err(CoreError::PolicyViolation {
                    rule: "ssrf.blocked_ip".to_owned(),
                    reason: format!("blocked IPv6 destination {v6}: {reason}"),
                });
            }
            Ok(IpAddr::V6(v6))
        }
    }
}

fn blocked_ipv4_reason(v4: Ipv4Addr) -> Option<&'static str> {
    let n = u32::from(v4);
    if (n >> 24) == 0 {
        Some("0.0.0.0/8 unspecified")
    } else if (n >> 24) == 127 {
        Some("127.0.0.0/8 loopback")
    } else if (n >> 24) == 10 || (n & 0xfff0_0000) == 0xac10_0000 || (n >> 16) == 0xc0a8 {
        Some("RFC1918 private range")
    } else if (n >> 16) == 0xa9fe {
        Some("169.254.0.0/16 link-local / IMDS")
    } else if (n & 0xffc0_0000) == 0x6440_0000 {
        Some("100.64.0.0/10 CGNAT")
    } else if (n >> 8) == 0x00c0_0000 {
        Some("192.0.0.0/24 IETF protocol assignments")
    } else if (n >> 28) == 0xe {
        Some("224.0.0.0/4 multicast")
    } else if (n >> 28) == 0xf {
        Some("240.0.0.0/4 reserved/broadcast")
    } else {
        None
    }
}

fn blocked_ipv6_reason(v6: Ipv6Addr) -> Option<&'static str> {
    if v6.is_unspecified() {
        return Some("::/128 unspecified");
    }
    if v6.is_loopback() {
        return Some("::1/128 loopback");
    }
    let segs = v6.segments();
    if segs[..6] == [0; 6] {
        return Some("::/96 IPv4-compatible reserved");
    }
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Some("fc00::/7 ULA (including fd00:ec2::254 IMDS)");
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Some("fe80::/10 link-local");
    }
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Some("fec0::/10 deprecated site-local");
    }
    if segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || segs[..3] == [0x0064, 0xff9b, 0x0001] {
        return Some("64:ff9b::/96 NAT64");
    }
    if (segs[0] & 0xff00) == 0xff00 {
        return Some("ff00::/8 multicast");
    }
    None
}

/// Outbound URL/network egress policy configuration.
#[derive(Debug, Clone)]
pub struct EgressPolicyConfig {
    pub topology: DeploymentTopology,
    pub in_agent_sandbox: bool,
    pub require_https: bool,
    pub allowlisted_domains: HashSet<String>,
}

fn normalize_allowlist<I, S>(domains: I) -> HashSet<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    domains
        .into_iter()
        .map(|s| normalize_host(&s.into()))
        .filter(|s| !s.is_empty())
        .collect()
}

impl EgressPolicyConfig {
    /// Policy for Stage 2 agent sandboxes in `HybridEdgeCloud` mode.
    pub fn hybrid_sandbox<I, S>(allowlisted_domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            topology: DeploymentTopology::HybridEdgeCloud,
            in_agent_sandbox: true,
            require_https: true,
            allowlisted_domains: normalize_allowlist(allowlisted_domains),
        }
    }

    /// Policy for operator-facing OpenUI / Stage 3 URL checks in `HybridEdgeCloud` mode.
    pub fn hybrid_operator<I, S>(allowlisted_domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            topology: DeploymentTopology::HybridEdgeCloud,
            in_agent_sandbox: false,
            require_https: true,
            allowlisted_domains: normalize_allowlist(allowlisted_domains),
        }
    }

    /// Policy for `OnPremAirGapped` enclaves permitting only explicit internal LAN allowlists.
    pub fn on_prem_airgapped<I, S>(lan_allowlist: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            topology: DeploymentTopology::OnPremAirGapped,
            in_agent_sandbox: false,
            require_https: false,
            allowlisted_domains: normalize_allowlist(lan_allowlist),
        }
    }
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn host_matches_allowlist(host: &str, allowlist: &HashSet<String>) -> bool {
    if allowlist.contains(host) {
        return true;
    }
    allowlist.iter().any(|allowed| {
        !allowed.is_empty()
            && host.len() > allowed.len()
            && host.ends_with(allowed)
            && host.as_bytes()[host.len() - allowed.len() - 1] == b'.'
    })
}

/// Validates an outbound URL against scheme, SSRF/IMDS/IP, sandbox registry, and topology rules.
pub fn validate_egress_url(raw_url: &str, policy: &EgressPolicyConfig) -> Result<Url, CoreError> {
    let url = Url::parse(raw_url).map_err(|err| CoreError::PolicyViolation {
        rule: "ssrf.invalid_url".to_owned(),
        reason: format!("invalid URL: {err}"),
    })?;

    match url.scheme() {
        "https" => {}
        "http" if !policy.require_https => {}
        other => {
            return Err(CoreError::PolicyViolation {
                rule: "ssrf.disallowed_scheme".to_owned(),
                reason: format!("disallowed URL scheme `{other}`"),
            });
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(CoreError::PolicyViolation {
            rule: "ssrf.userinfo_disallowed".to_owned(),
            reason: "URL userinfo credentials are forbidden".to_owned(),
        });
    }

    let host_raw = url.host_str().ok_or_else(|| CoreError::PolicyViolation {
        rule: "ssrf.missing_host".to_owned(),
        reason: "URL must include a host".to_owned(),
    })?;
    let host = normalize_host(host_raw);

    if METADATA_BLOCKED_HOSTS.contains(&host.as_str()) || host.ends_with(".localhost") {
        return Err(CoreError::PolicyViolation {
            rule: "ssrf.blocked_host".to_owned(),
            reason: format!("blocked metadata/local hostname `{host}`"),
        });
    }

    match url.host() {
        Some(url::Host::Ipv4(v4)) => {
            validate_egress_ip(IpAddr::V4(v4))?;
        }
        Some(url::Host::Ipv6(v6)) => {
            validate_egress_ip(IpAddr::V6(v6))?;
        }
        _ => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                validate_egress_ip(ip)?;
            }
        }
    }

    if policy.in_agent_sandbox {
        let blocked_reg = SANDBOX_BLOCKED_REGISTRIES.iter().any(|reg| {
            host == *reg
                || (host.len() > reg.len()
                    && host.ends_with(reg)
                    && host.as_bytes()[host.len() - reg.len() - 1] == b'.')
        });
        let raw_gh_path = host == "github.com"
            && (url.path().contains("/raw/")
                || url.path().contains("/releases/download/")
                || url.path().contains("/archive/"));
        if blocked_reg || raw_gh_path {
            return Err(CoreError::PolicyViolation {
                rule: "egress.sandbox_registry_blocked".to_owned(),
                reason: format!("package/raw download `{host}` is blocked inside agent sandboxes"),
            });
        }
    }

    match policy.topology {
        DeploymentTopology::OnPremAirGapped => {
            if !host_matches_allowlist(&host, &policy.allowlisted_domains) {
                return Err(CoreError::PolicyViolation {
                    rule: "egress.airgap_denied".to_owned(),
                    reason: format!("host `{host}` is not in OnPremAirGapped LAN allowlist"),
                });
            }
        }
        DeploymentTopology::HybridEdgeCloud => {
            if policy
                .allowlisted_domains
                .iter()
                .all(|d| d.trim().is_empty())
            {
                return Err(CoreError::PolicyViolation {
                    rule: "egress.allowlist_empty".to_owned(),
                    reason:
                        "HybridEdgeCloud egress requires a non-empty allowlisted_domains policy"
                            .to_owned(),
                });
            }
            if !host_matches_allowlist(&host, &policy.allowlisted_domains) {
                return Err(CoreError::PolicyViolation {
                    rule: "egress.domain_not_allowlisted".to_owned(),
                    reason: format!("host `{host}` is not in Hybrid allowlist"),
                });
            }
        }
    }

    Ok(url)
}

/// Validates every DNS-resolved `SocketAddr` against SSRF rules to block DNS rebinding.
pub fn validate_connect_addrs(addrs: &[SocketAddr]) -> Result<(), CoreError> {
    if addrs.is_empty() {
        return Err(CoreError::PolicyViolation {
            rule: "ssrf.no_resolved_addrs".to_owned(),
            reason: "DNS resolution returned no socket addresses".to_owned(),
        });
    }
    for addr in addrs {
        validate_egress_ip(addr.ip())?;
    }
    Ok(())
}

/// Validates all resolved addresses and returns the pinned `SocketAddr` for `connect()`.
pub fn resolve_and_pin_socket_addr(
    _url: &Url,
    resolved_addrs: &[SocketAddr],
) -> Result<SocketAddr, CoreError> {
    validate_connect_addrs(resolved_addrs)?;
    Ok(resolved_addrs[0])
}

/// Re-validates an HTTP redirect hop (`301`/`302`/`307`/`308`) against SSRF and topology policy.
pub fn validate_redirect_hop(
    current_url: &Url,
    location: &str,
    hop_count: usize,
    policy: &EgressPolicyConfig,
) -> Result<Url, CoreError> {
    if hop_count > MAX_REDIRECT_HOPS {
        return Err(CoreError::CapacityExceeded {
            resource: "http_redirect_hops".to_owned(),
            limit: MAX_REDIRECT_HOPS,
        });
    }
    let next = current_url
        .join(location)
        .map_err(|err| CoreError::PolicyViolation {
            rule: "ssrf.invalid_redirect".to_owned(),
            reason: format!("invalid redirect target `{location}`: {err}"),
        })?;
    validate_egress_url(next.as_str(), policy)
}

/// Strips ANSI CSI/OSC/DCS/ESC sequences, C0/C1 control characters (preserving `\n` and `\t`),
/// standalone `\r`, and Unicode BiDi override characters.
pub fn strip_ansi_and_control(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('X') | Some('^') | Some('_') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(next) if (' '..='~').contains(&next) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\r' {
            continue;
        }
        if ch == '\n' || ch == '\t' {
            out.push(ch);
            continue;
        }
        let code = ch as u32;
        if code < 0x20
            || code == 0x7f
            || (0x80..=0x9f).contains(&code)
            || (0x202a..=0x202e).contains(&code)
            || (0x2066..=0x2069).contains(&code)
        {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Rust `OpenUiEffect` policy filter (`threat-model.md` §5.2): strips terminal escapes,
/// enforces nesting (`<= 32`) & graph node caps (`<= 250`), gates `Fetch`, and converts
/// `Mutation`/`@Run`/`@OpenUrl` into typed `ApprovalRequest`s.
#[derive(Debug, Clone)]
pub struct OpenUiPolicyFilter {
    egress_policy: EgressPolicyConfig,
    allowed_local_views: HashSet<String>,
}

impl OpenUiPolicyFilter {
    /// Creates an OpenUI policy filter bound to `egress_policy`.
    pub fn new(egress_policy: EgressPolicyConfig) -> Self {
        Self {
            egress_policy,
            allowed_local_views: ALLOWLISTED_LOCAL_VIEWS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    /// Sanitizes all nodes and evaluates/filters every `OpenUiEffect` in `ir`.
    pub fn filter_effects(
        &self,
        ir: &mut OpenUiIr,
        profile: SecurityProfile,
    ) -> Result<Vec<ApprovalRequest>, CoreError> {
        if let Some(fb) = ir.fallback_text.take() {
            ir.fallback_text = Some(strip_ansi_and_control(&fb));
        }
        sanitize_node(&mut ir.root, 1)?;

        let mut approval_requests = Vec::new();
        let mut retained_effects = Vec::new();
        let now = Utc::now();

        for effect in ir.effects.drain(..) {
            match effect {
                OpenUiEffect::Fetch { target, query } => {
                    let clean_target = strip_ansi_and_control(&target);
                    let clean_query = strip_ansi_and_control(&query);
                    self.validate_local_fetch(&clean_target, &clean_query)?;
                    retained_effects.push(OpenUiEffect::Fetch {
                        target: clean_target,
                        query: clean_query,
                    });
                }
                OpenUiEffect::Mutation {
                    operation,
                    arguments,
                    target,
                } => {
                    let clean_op = strip_ansi_and_control(&operation);
                    let clean_target = strip_ansi_and_control(&target);
                    let clean_args = sanitize_json_value(arguments);
                    let req = ApprovalRequest::new(
                        clean_op,
                        clean_args,
                        clean_target,
                        "openui-session",
                        BlastRadiusTier::HighImpact,
                        "Operator confirmation required for OpenUI Mutation",
                        profile,
                        now,
                        now + TimeDelta::minutes(10),
                    )?;
                    approval_requests.push(req);
                }
                OpenUiEffect::Run { command, target } => {
                    let clean_cmd = strip_ansi_and_control(&command);
                    let clean_target = strip_ansi_and_control(&target);
                    let req = ApprovalRequest::new(
                        "openui.run",
                        serde_json::json!({"command": clean_cmd}),
                        clean_target,
                        "openui-session",
                        BlastRadiusTier::HighImpact,
                        "Operator confirmation required for OpenUI @Run",
                        profile,
                        now,
                        now + TimeDelta::minutes(10),
                    )?;
                    approval_requests.push(req);
                }
                OpenUiEffect::OpenUrl { url } => {
                    let clean_url = strip_ansi_and_control(&url);
                    let parsed = self.validate_open_url(&clean_url)?;
                    let req = ApprovalRequest::new(
                        "openui.open_url",
                        serde_json::json!({
                            "url": clean_url,
                            "has_query": parsed.query().is_some(),
                        }),
                        clean_url,
                        "openui-session",
                        BlastRadiusTier::HighImpact,
                        "Operator confirmation required to open external URL",
                        profile,
                        now,
                        now + TimeDelta::minutes(10),
                    )?;
                    approval_requests.push(req);
                }
                OpenUiEffect::Wake { target } => {
                    let clean_target = strip_ansi_and_control(&target);
                    if clean_target.trim().is_empty() {
                        return Err(CoreError::Validation {
                            field: "wake.target".to_owned(),
                            reason: "Wake target must not be empty".to_owned(),
                        });
                    }
                    retained_effects.push(OpenUiEffect::Wake {
                        target: clean_target,
                    });
                }
            }
        }

        ir.effects = retained_effects;
        Ok(approval_requests)
    }

    fn validate_local_fetch(&self, target: &str, query: &str) -> Result<(), CoreError> {
        let lower_target = target.trim().to_ascii_lowercase();
        let view_name = lower_target
            .strip_prefix("ikshakad://")
            .or_else(|| lower_target.strip_prefix("local://"))
            .unwrap_or(&lower_target)
            .split('/')
            .next()
            .unwrap_or("");

        if lower_target.contains("://")
            && !lower_target.starts_with("ikshakad://")
            && !lower_target.starts_with("local://")
        {
            return Err(CoreError::PolicyViolation {
                rule: "openui.effect_fetch_disallowed".to_owned(),
                reason: format!("OpenUI Query/Fetch cannot target external URL `{target}`"),
            });
        }
        if !self.allowed_local_views.contains(view_name) {
            return Err(CoreError::PolicyViolation {
                rule: "openui.effect_fetch_disallowed".to_owned(),
                reason: format!("OpenUI Query/Fetch view `{view_name}` is not allowlisted"),
            });
        }
        let q_upper = query.trim().to_ascii_uppercase();
        if q_upper
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|tok| {
                matches!(
                    tok,
                    "INSERT"
                        | "UPDATE"
                        | "DELETE"
                        | "DROP"
                        | "ALTER"
                        | "ATTACH"
                        | "PRAGMA"
                        | "REPLACE"
                        | "CREATE"
                )
            })
        {
            return Err(CoreError::PolicyViolation {
                rule: "openui.effect_fetch_mutating_query".to_owned(),
                reason: "OpenUI Query/Fetch must be strictly read-only".to_owned(),
            });
        }
        Ok(())
    }

    fn validate_open_url(&self, raw_url: &str) -> Result<Url, CoreError> {
        let mut strict_https = self.egress_policy.clone();
        strict_https.require_https = true;
        let parsed = validate_egress_url(raw_url, &strict_https)?;
        if parsed.as_str().starts_with(GITHUB_BUG_REPORT_BASE_URL) {
            if parsed.as_str().len() > MAX_ISSUE_URL_BYTES {
                return Err(CoreError::CapacityExceeded {
                    resource: "github_issue_url_bytes".to_owned(),
                    limit: MAX_ISSUE_URL_BYTES,
                });
            }
            for (k, _) in parsed.query_pairs() {
                if k == "verbose_logs" {
                    return Err(CoreError::PolicyViolation {
                        rule: "diag.verbose_logs_in_url".to_owned(),
                        reason: "verbose_logs must never be embedded in issue URLs".to_owned(),
                    });
                }
            }
        }
        Ok(parsed)
    }
}

fn sanitize_node(node: &mut OpenUiNode, depth: usize) -> Result<(), CoreError> {
    if depth > MAX_OPENUI_NESTING_DEPTH {
        return Err(CoreError::CapacityExceeded {
            resource: "openui_nesting_depth".to_owned(),
            limit: MAX_OPENUI_NESTING_DEPTH,
        });
    }
    node.id = strip_ansi_and_control(&node.id);
    let sanitized_props: BTreeMap<String, serde_json::Value> = std::mem::take(&mut node.props)
        .into_iter()
        .map(|(k, v)| (strip_ansi_and_control(&k), sanitize_json_value(v)))
        .collect();
    node.props = sanitized_props;

    if node.component == OpenUiComponentKind::EntityGraph
        && let Some(nodes_arr) = node.props.get("nodes").and_then(|v| v.as_array())
        && nodes_arr.len() > MAX_OPENUI_GRAPH_NODES
    {
        return Err(CoreError::CapacityExceeded {
            resource: "openui_entity_graph_nodes".to_owned(),
            limit: MAX_OPENUI_GRAPH_NODES,
        });
    }

    for child in &mut node.children {
        sanitize_node(child, depth + 1)?;
    }
    Ok(())
}

fn sanitize_json_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(strip_ansi_and_control(&s)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sanitize_json_value).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| (strip_ansi_and_control(&k), sanitize_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}
