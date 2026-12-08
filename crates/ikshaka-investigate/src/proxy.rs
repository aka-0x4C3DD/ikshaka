use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ikshaka_core::{AgentTransportMode, CoreError, KillSwitch, canonical_json_sha256, sha256_hex};
use ikshaka_policy::{
    AtomicKillSwitch, EgressPolicyConfig, resolve_and_pin_socket_addr, validate_connect_addrs,
    validate_egress_url, validate_redirect_hop,
};
use ikshaka_storage::{AuditPayload, SqliteStore};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

use crate::InvestigateError;

/// Maximum response body size permitted across the Stage 2 research proxy (`2 MiB`).
pub const MAX_EGRESS_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Default connect timeout for outbound research requests.
pub const DEFAULT_EGRESS_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Default total request timeout for outbound research requests.
pub const DEFAULT_EGRESS_TIMEOUT_SECS: u64 = 15;

/// Injectable connect-time DNS resolution hook for deterministic SSRF/DNS-rebinding verification.
pub type DnsLookupFn = Arc<dyn Fn(&str) -> Result<Vec<SocketAddr>, InvestigateError> + Send + Sync>;

/// Audited HTTP `GET` fetch returned by [`SandboxEgressProxy::fetch_get`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditedHttpFetch {
    pub url: String,
    pub status_code: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub body_sha256: String,
    pub redirects_followed: usize,
    pub pinned_addrs: Vec<SocketAddr>,
}

/// Handle for a running loopback `axum` HTTP research proxy listener (`127.0.0.1:0`).
pub struct ProxyServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ProxyServerHandle {
    /// Returns the bound loopback socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the `http://127.0.0.1:<port>` base proxy URL.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Gracefully stops the proxy listener and awaits task completion.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ProxyServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[derive(Debug)]
struct DnsPolicyError(InvestigateError);

impl fmt::Display for DnsPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl StdError for DnsPolicyError {}

#[derive(Clone)]
struct ProxyDnsResolver {
    allow_loopback_test_hosts: HashSet<String>,
    custom_lookup: Option<DnsLookupFn>,
}

impl ProxyDnsResolver {
    fn validate_addrs(
        &self,
        host: &str,
        addrs: &[SocketAddr],
    ) -> Result<SocketAddr, InvestigateError> {
        let norm_host = normalize_host(host);
        if self.allow_loopback_test_hosts.contains(&norm_host) {
            if addrs.is_empty() {
                return Err(InvestigateError::PolicyViolation {
                    rule: "ssrf.no_resolved_addrs".to_owned(),
                    reason: format!("DNS resolution returned no addresses for `{norm_host}`"),
                });
            }
            for addr in addrs {
                if !normalize_ip(addr.ip()).is_loopback() {
                    return Err(InvestigateError::PolicyViolation {
                        rule: "proxy.dns_rebinding_loopback_mismatch".to_owned(),
                        reason: format!(
                            "loopback test host `{norm_host}` resolved to non-loopback address `{}`",
                            addr.ip()
                        ),
                    });
                }
            }
            return Ok(addrs
                .iter()
                .copied()
                .find(|a| a.is_ipv4())
                .unwrap_or(addrs[0]));
        }

        validate_connect_addrs(addrs)?;
        let dummy_url = Url::parse(&format!("https://{norm_host}/"))
            .unwrap_or_else(|_| Url::parse("https://invalid.invalid/").expect("static URL"));
        Ok(resolve_and_pin_socket_addr(&dummy_url, addrs)?)
    }
}

impl Resolve for ProxyDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = if let Some(lookup) = &this.custom_lookup {
                lookup(&host)
                    .map_err(|e| Box::new(DnsPolicyError(e)) as Box<dyn StdError + Send + Sync>)?
            } else {
                tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map_err(|e| {
                        Box::new(DnsPolicyError(InvestigateError::Transport(format!(
                            "DNS lookup `{host}` failed: {e}"
                        )))) as Box<dyn StdError + Send + Sync>
                    })?
                    .collect()
            };
            let pinned = this
                .validate_addrs(&host, &addrs)
                .map_err(|e| Box::new(DnsPolicyError(e)) as Box<dyn StdError + Send + Sync>)?;
            let iter: Addrs = Box::new(std::iter::once(pinned));
            Ok(iter)
        })
    }
}

/// SSRF-hardened outbound HTTP `GET` proxy for Stage 2 agent research.
///
/// Enforces [`EgressPolicyConfig`] with `in_agent_sandbox: true`, manual redirect validation
/// up to [`MAX_REDIRECT_HOPS`], connect-time DNS validation/socket pinning, a streaming `2 MiB`
/// body cap, `KillSwitch` halting, and hash-chained `Stage2GatewayCall` audit logging.
#[derive(Clone)]
pub struct SandboxEgressProxy {
    policy: EgressPolicyConfig,
    allow_loopback_test_hosts: HashSet<String>,
    dns_lookup: Option<DnsLookupFn>,
    kill_switch: Option<Arc<AtomicKillSwitch>>,
    sqlite: Option<Arc<SqliteStore>>,
    transport_mode: AgentTransportMode,
    max_body_bytes: usize,
    connect_timeout: Duration,
    request_timeout: Duration,
    http: reqwest::Client,
}

impl fmt::Debug for SandboxEgressProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxEgressProxy")
            .field("topology", &self.policy.topology)
            .field("in_agent_sandbox", &self.policy.in_agent_sandbox)
            .field("allowlisted_domains", &self.policy.allowlisted_domains)
            .field("allow_loopback_test_hosts", &self.allow_loopback_test_hosts)
            .field("transport_mode", &self.transport_mode)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

impl SandboxEgressProxy {
    /// Builds a `SandboxEgressProxy` enforcing `policy` (forcing `in_agent_sandbox = true`).
    pub fn new(mut policy: EgressPolicyConfig) -> Result<Self, InvestigateError> {
        policy.in_agent_sandbox = true;
        let allow_loopback_test_hosts = HashSet::new();
        let connect_timeout = Duration::from_secs(DEFAULT_EGRESS_CONNECT_TIMEOUT_SECS);
        let request_timeout = Duration::from_secs(DEFAULT_EGRESS_TIMEOUT_SECS);
        let http = build_proxy_http_client(
            &allow_loopback_test_hosts,
            None,
            connect_timeout,
            request_timeout,
        )?;
        Ok(Self {
            policy,
            allow_loopback_test_hosts,
            dns_lookup: None,
            kill_switch: None,
            sqlite: None,
            transport_mode: AgentTransportMode::LocalSandbox,
            max_body_bytes: MAX_EGRESS_BODY_BYTES,
            connect_timeout,
            request_timeout,
            http,
        })
    }

    /// Convenience constructor using `EgressPolicyConfig::hybrid_sandbox(allowlisted_domains)`.
    pub fn hybrid_sandbox<I, S>(allowlisted_domains: I) -> Result<Self, InvestigateError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(EgressPolicyConfig::hybrid_sandbox(allowlisted_domains))
    }

    /// Explicitly marks DNS test hostnames whose resolution is pinned strictly to loopback IPs.
    ///
    /// Rejects IP literals, `localhost`, metadata hosts, and blocked package registries.
    pub fn with_allow_loopback_test_hosts<I, S>(
        mut self,
        hosts: I,
    ) -> Result<Self, InvestigateError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut set = HashSet::new();
        for raw in hosts {
            let host = normalize_host(&raw.into());
            validate_loopback_test_host_name(&host)?;
            set.insert(host);
        }
        self.allow_loopback_test_hosts = set;
        self.rebuild_http_client()?;
        Ok(self)
    }

    /// Installs a custom DNS lookup hook for deterministic connect-time rebinding tests.
    pub fn with_dns_lookup(mut self, dns_lookup: DnsLookupFn) -> Result<Self, InvestigateError> {
        self.dns_lookup = Some(dns_lookup);
        self.rebuild_http_client()?;
        Ok(self)
    }

    /// Attaches an `AtomicKillSwitch` checked before connecting and across redirects.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.kill_switch = Some(kill_switch);
        self
    }

    /// Attaches `SqliteStore` to audit every allow and deny egress attempt.
    pub fn with_sqlite(mut self, sqlite: Arc<SqliteStore>) -> Self {
        self.sqlite = Some(sqlite);
        self
    }

    /// Sets the `AgentTransportMode` recorded in `Stage2GatewayCall` audit entries.
    pub fn with_transport_mode(mut self, mode: AgentTransportMode) -> Self {
        self.transport_mode = mode;
        self
    }

    /// Overrides the streaming response body cap (`1..=MAX_EGRESS_BODY_BYTES`).
    pub fn with_max_body_bytes(mut self, max_bytes: usize) -> Result<Self, InvestigateError> {
        if max_bytes == 0 || max_bytes > MAX_EGRESS_BODY_BYTES {
            return Err(InvestigateError::Validation {
                field: "max_body_bytes".to_owned(),
                reason: format!("must be within 1..={MAX_EGRESS_BODY_BYTES}"),
            });
        }
        self.max_body_bytes = max_bytes;
        Ok(self)
    }

    /// Overrides connect and request timeouts.
    pub fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, InvestigateError> {
        if connect_timeout.is_zero() || request_timeout.is_zero() {
            return Err(InvestigateError::Validation {
                field: "timeouts".to_owned(),
                reason: "connect_timeout and request_timeout must be greater than zero".to_owned(),
            });
        }
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self.rebuild_http_client()?;
        Ok(self)
    }

    fn rebuild_http_client(&mut self) -> Result<(), InvestigateError> {
        self.http = build_proxy_http_client(
            &self.allow_loopback_test_hosts,
            self.dns_lookup.clone(),
            self.connect_timeout,
            self.request_timeout,
        )?;
        Ok(())
    }

    /// Performs an audited, SSRF-validated outbound HTTP `GET` request.
    pub async fn fetch_get(
        &self,
        session_id: &str,
        raw_url: &str,
    ) -> Result<AuditedHttpFetch, InvestigateError> {
        let session_id = session_id.trim();
        if session_id.is_empty() {
            return Err(InvestigateError::Validation {
                field: "session_id".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }

        let res = self.fetch_get_inner(raw_url).await;
        match &res {
            Ok(fetched) => {
                self.audit_attempt(
                    session_id,
                    "GET",
                    raw_url,
                    &format!("allow:http_{}", fetched.status_code),
                )?;
            }
            Err(err) => {
                self.audit_attempt(session_id, "GET", raw_url, &format!("deny:{err}"))?;
            }
        }
        res
    }

    /// Starts a real loopback `axum` HTTP proxy listener on `127.0.0.1:0`.
    ///
    /// Rejects `CONNECT`, `POST`, `PUT`, `DELETE`, `PATCH`, and other non-`GET` methods
    /// with `405 Method Not Allowed`, and validates every `GET` target through [`Self::fetch_get`].
    pub async fn serve_loopback(&self) -> Result<ProxyServerHandle, InvestigateError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let state = Arc::new(self.clone());
        let app = Router::new()
            .fallback(handle_proxy_http_request)
            .with_state(state);

        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(ProxyServerHandle {
            addr,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    async fn fetch_get_inner(&self, raw_url: &str) -> Result<AuditedHttpFetch, InvestigateError> {
        self.check_kill_switch()?;
        let mut current_url = self.validate_target_url(raw_url)?;
        let mut redirects_followed = 0usize;
        let mut pinned_addrs = Vec::new();

        loop {
            self.check_kill_switch()?;
            let mut resp = self
                .http
                .get(current_url.clone())
                .send()
                .await
                .map_err(map_reqwest_error)?;

            if let Some(remote) = resp.remote_addr() {
                pinned_addrs.push(remote);
            }

            let status = resp.status();
            if status.is_redirection() {
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        InvestigateError::Protocol(format!(
                            "HTTP {status} redirect response missing valid Location header"
                        ))
                    })?;
                redirects_followed += 1;
                current_url =
                    self.validate_redirect_url(&current_url, location, redirects_followed)?;
                continue;
            }

            if let Some(len) = resp.content_length()
                && len > self.max_body_bytes as u64
            {
                return Err(InvestigateError::Core(CoreError::CapacityExceeded {
                    resource: "http_egress_body_bytes".to_owned(),
                    limit: self.max_body_bytes,
                }));
            }

            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(map_reqwest_error)? {
                self.check_kill_switch()?;
                if body.len().saturating_add(chunk.len()) > self.max_body_bytes {
                    return Err(InvestigateError::Core(CoreError::CapacityExceeded {
                        resource: "http_egress_body_bytes".to_owned(),
                        limit: self.max_body_bytes,
                    }));
                }
                body.extend_from_slice(&chunk);
            }

            let body_sha256 = sha256_hex(&body);
            return Ok(AuditedHttpFetch {
                url: current_url.to_string(),
                status_code: status.as_u16(),
                content_type,
                body,
                body_sha256,
                redirects_followed,
                pinned_addrs,
            });
        }
    }

    fn check_kill_switch(&self) -> Result<(), InvestigateError> {
        if let Some(ks) = &self.kill_switch
            && ks.is_tripped()
        {
            return Err(InvestigateError::KillSwitchActive);
        }
        Ok(())
    }

    fn effective_policy_for_url(&self, candidate: &Url) -> EgressPolicyConfig {
        let mut cfg = self.policy.clone();
        cfg.in_agent_sandbox = true;
        if let Some(url::Host::Domain(domain)) = candidate.host() {
            let norm = normalize_host(domain);
            if self.allow_loopback_test_hosts.contains(&norm) {
                cfg.require_https = false;
            }
        }
        cfg
    }

    fn validate_target_url(&self, raw_url: &str) -> Result<Url, InvestigateError> {
        let parsed = Url::parse(raw_url).map_err(|err| CoreError::PolicyViolation {
            rule: "ssrf.invalid_url".to_owned(),
            reason: format!("invalid URL: {err}"),
        })?;
        let policy = self.effective_policy_for_url(&parsed);
        Ok(validate_egress_url(raw_url, &policy)?)
    }

    fn validate_redirect_url(
        &self,
        current: &Url,
        location: &str,
        hop_count: usize,
    ) -> Result<Url, InvestigateError> {
        let joined = current
            .join(location)
            .map_err(|err| CoreError::PolicyViolation {
                rule: "ssrf.invalid_redirect".to_owned(),
                reason: format!("invalid redirect target `{location}`: {err}"),
            })?;
        let policy = self.effective_policy_for_url(&joined);
        Ok(validate_redirect_hop(
            current, location, hop_count, &policy,
        )?)
    }

    fn audit_attempt(
        &self,
        session_id: &str,
        method: &str,
        target: &str,
        decision: &str,
    ) -> Result<(), InvestigateError> {
        let Some(store) = &self.sqlite else {
            return Ok(());
        };
        let args_sha = canonical_json_sha256(&serde_json::json!({
            "method": method,
            "url": target,
        }))?;
        store.append_audit_entry(&AuditPayload::Stage2GatewayCall {
            session_id: session_id.to_owned(),
            transport_mode: self.transport_mode,
            host_os_sandboxed: self.transport_mode.enforces_host_os_sandbox(),
            protocol: "http_proxy".to_owned(),
            method: method.to_owned(),
            arguments_sha256: args_sha,
            decision: decision.to_owned(),
            ticket_sha256: None,
        })?;
        Ok(())
    }
}

async fn handle_proxy_http_request(
    State(proxy): State<Arc<SandboxEgressProxy>>,
    req: Request<Body>,
) -> Response {
    let session_id = req
        .headers()
        .get("x-ikshaka-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("proxy-http")
        .to_owned();

    if req.method() != Method::GET {
        let method = req.method().as_str().to_owned();
        let target = req.uri().to_string();
        let _ = proxy.audit_attempt(&session_id, &method, &target, "deny:method_not_allowed");
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            format!("405 Method Not Allowed: `{method}` is blocked by SandboxEgressProxy"),
        )
            .into_response();
    }

    let Some(target_url) = extract_proxy_target_url(&req) else {
        let _ = proxy.audit_attempt(
            &session_id,
            "GET",
            &req.uri().to_string(),
            "deny:missing_target_url",
        );
        return (
            StatusCode::BAD_REQUEST,
            "missing target URL (use absolute proxy URI, `/fetch?url=...`, or `X-Target-Url`)",
        )
            .into_response();
    };

    match proxy.fetch_get(&session_id, &target_url).await {
        Ok(fetched) => {
            let status = StatusCode::from_u16(fetched.status_code).unwrap_or(StatusCode::OK);
            let mut resp = Response::builder().status(status);
            if let Some(ct) = fetched.content_type
                && let Ok(val) = HeaderValue::from_str(&ct)
            {
                resp = resp.header(header::CONTENT_TYPE, val);
            }
            if let Ok(sha) = HeaderValue::from_str(&fetched.body_sha256) {
                resp = resp.header("x-ikshaka-body-sha256", sha);
            }
            resp.body(Body::from(fetched.body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(InvestigateError::PolicyViolation { rule, reason }) => (
            StatusCode::FORBIDDEN,
            format!("policy violation ({rule}): {reason}"),
        )
            .into_response(),
        Err(InvestigateError::Core(CoreError::PolicyViolation { rule, reason })) => (
            StatusCode::FORBIDDEN,
            format!("policy violation ({rule}): {reason}"),
        )
            .into_response(),
        Err(InvestigateError::KillSwitchActive)
        | Err(InvestigateError::Core(CoreError::KillSwitchActive)) => {
            (StatusCode::FORBIDDEN, "kill switch is active").into_response()
        }
        Err(InvestigateError::Core(CoreError::CapacityExceeded { resource, limit })) => (
            StatusCode::BAD_GATEWAY,
            format!("capacity exceeded for `{resource}` (limit: {limit})"),
        )
            .into_response(),
        Err(InvestigateError::Validation { field, reason }) => (
            StatusCode::BAD_REQUEST,
            format!("validation failed on `{field}`: {reason}"),
        )
            .into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, err.to_string()).into_response(),
    }
}

fn extract_proxy_target_url(req: &Request<Body>) -> Option<String> {
    if req.uri().scheme().is_some() {
        return Some(req.uri().to_string());
    }
    if let Some(hdr) = req
        .headers()
        .get("x-target-url")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = hdr.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if req.uri().path() == "/fetch"
        && let Some(query) = req.uri().query()
    {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k == "url" && !v.trim().is_empty() {
                return Some(v.into_owned());
            }
        }
    }
    None
}

fn build_proxy_http_client(
    allow_loopback_test_hosts: &HashSet<String>,
    dns_lookup: Option<DnsLookupFn>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, InvestigateError> {
    let provider = ensure_ring_crypto_provider();
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| InvestigateError::Transport(format!("rustls protocol versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let resolver = ProxyDnsResolver {
        allow_loopback_test_hosts: allow_loopback_test_hosts.clone(),
        custom_lookup: dns_lookup,
    };

    reqwest::Client::builder()
        .tls_backend_preconfigured(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(resolver))
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .build()
        .map_err(|e| InvestigateError::Transport(format!("build egress reqwest client: {e}")))
}

pub(crate) fn ensure_ring_crypto_provider() -> Arc<CryptoProvider> {
    if let Some(existing) = CryptoProvider::get_default() {
        return Arc::clone(existing);
    }
    // `rustls 0.23.48` marked `ring::default_provider` deprecated due to lack of PQ support;
    // Ikshaka intentionally pins `ring` over `aws-lc-rs` C/CMake build requirements.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    Arc::new(provider)
}

fn map_reqwest_error(err: reqwest::Error) -> InvestigateError {
    let mut cursor: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(source) = cursor {
        if let Some(policy_err) = source.downcast_ref::<DnsPolicyError>() {
            return match &policy_err.0 {
                InvestigateError::PolicyViolation { rule, reason } => {
                    InvestigateError::PolicyViolation {
                        rule: rule.clone(),
                        reason: reason.clone(),
                    }
                }
                InvestigateError::Core(CoreError::PolicyViolation { rule, reason }) => {
                    InvestigateError::PolicyViolation {
                        rule: rule.clone(),
                        reason: reason.clone(),
                    }
                }
                InvestigateError::KillSwitchActive => InvestigateError::KillSwitchActive,
                InvestigateError::Timeout {
                    operation,
                    timeout_secs,
                } => InvestigateError::Timeout {
                    operation: operation.clone(),
                    timeout_secs: *timeout_secs,
                },
                other => InvestigateError::Transport(other.to_string()),
            };
        }
        cursor = source.source();
    }
    if err.is_timeout() {
        return InvestigateError::Timeout {
            operation: "http_egress_fetch".to_owned(),
            timeout_secs: DEFAULT_EGRESS_TIMEOUT_SECS,
        };
    }
    InvestigateError::Transport(format!("outbound HTTP request failed: {err}"))
}

fn validate_loopback_test_host_name(host: &str) -> Result<(), InvestigateError> {
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InvestigateError::Validation {
            field: "allow_loopback_test_hosts".to_owned(),
            reason: "hostname must be non-empty without whitespace or control chars".to_owned(),
        });
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(InvestigateError::PolicyViolation {
            rule: "ssrf.loopback_test_ip_literal_disallowed".to_owned(),
            reason: format!("literal IP `{host}` cannot be added to allow_loopback_test_hosts"),
        });
    }
    if matches!(
        host,
        "localhost" | "metadata" | "metadata.google.internal" | "metadata.goog" | "instance-data"
    ) || host.ends_with(".localhost")
    {
        return Err(InvestigateError::PolicyViolation {
            rule: "ssrf.loopback_test_reserved_host".to_owned(),
            reason: format!("reserved host `{host}` cannot be added to allow_loopback_test_hosts"),
        });
    }
    Ok(())
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::routing::get;
    use ikshaka_core::KillTriggerSource;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use uuid::Uuid;

    use super::*;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_sqlite(label: &str) -> (TempDirGuard, Arc<SqliteStore>) {
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("ikshaka-proxy-{label}-{}", Uuid::now_v7())),
        );
        std::fs::create_dir_all(&dir.0).expect("create temp dir");
        let store = SqliteStore::open(dir.0.join("audit.sqlite")).expect("open sqlite");
        (dir, Arc::new(store))
    }

    async fn start_upstream_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("local addr");

        let app = Router::new()
            .route(
                "/advisory",
                get(|| async { ([("content-type", "text/plain")], "cve-2026-9999 ok") }),
            )
            .route(
                "/redir-ok",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/advisory")
                        .body(Body::empty())
                        .expect("redir resp")
                }),
            )
            .route(
                "/redir-imds",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "http://169.254.169.254/latest/meta-data/")
                        .body(Body::empty())
                        .expect("imds redir")
                }),
            )
            .route(
                "/redir-loop",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, "/redir-loop")
                        .body(Body::empty())
                        .expect("loop redir")
                }),
            )
            .route(
                "/oversize",
                get(|| async { vec![b'A'; MAX_EGRESS_BODY_BYTES + 128] }),
            );

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    async fn raw_http_request(addr: SocketAddr, req_bytes: &[u8]) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
        stream.write_all(req_bytes).await.expect("write req");
        stream.flush().await.expect("flush req");
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.expect("read resp");
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn proxy_blocks_ssrf_imds_registries_and_logs_audit_chain() {
        let (_dir, sqlite) = temp_sqlite("ssrf-audit");
        let proxy = SandboxEgressProxy::hybrid_sandbox([
            "pypi.org",
            "files.pythonhosted.org",
            "registry.npmjs.org",
            "crates.io",
            "raw.githubusercontent.com",
            "github.com",
            "169.254.169.254",
            "[::ffff:169.254.169.254]",
            "[fd00:ec2::254]",
            "metadata.google.internal",
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "[64:ff9b::1.2.3.4]",
        ])
        .expect("build proxy")
        .with_sqlite(sqlite.clone());

        let blocked_urls = [
            "https://pypi.org/simple/evil/",
            "https://files.pythonhosted.org/packages/evil.whl",
            "https://registry.npmjs.org/evil-pkg",
            "https://crates.io/api/v1/crates/evil",
            "https://raw.githubusercontent.com/org/repo/main/script.sh",
            "https://github.com/org/repo/raw/main/script.sh",
            "https://github.com/org/repo/releases/download/v1.0/bin",
            "https://github.com/org/repo/archive/refs/heads/main.tar.gz",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://127.0.0.1/admin",
            "https://100.64.0.1/cgnat",
            "https://[64:ff9b::1.2.3.4]/nat64",
        ];

        for bad in blocked_urls {
            let err = proxy
                .fetch_get("sess-ssrf-1", bad)
                .await
                .expect_err("must block SSRF/registry URL");
            assert!(
                matches!(
                    err,
                    InvestigateError::Core(CoreError::PolicyViolation { .. })
                        | InvestigateError::PolicyViolation { .. }
                ),
                "unexpected error for {bad}: {err:?}"
            );
        }

        let chain = sqlite.verify_chain().expect("audit chain valid");
        assert_eq!(chain.entry_count, blocked_urls.len() as u64);
    }

    #[tokio::test]
    async fn proxy_pins_loopback_test_hosts_and_blocks_dns_rebinding_redirects_and_oversize() {
        let (_dir, sqlite) = temp_sqlite("rebinding");
        let (upstream_addr, upstream_task) = start_upstream_server().await;

        let rebind_calls = Arc::new(AtomicUsize::new(0));
        let rebind_counter = Arc::clone(&rebind_calls);
        let lookup: DnsLookupFn = Arc::new(move |host| match host {
            "research-feed.test" => Ok(vec![upstream_addr]),
            "rebind-imds.test" => {
                let n = rebind_counter.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Ok(vec![SocketAddr::new(
                        "169.254.169.254".parse().unwrap(),
                        80,
                    )])
                } else {
                    Ok(vec![SocketAddr::new(
                        "::ffff:169.254.169.254".parse().unwrap(),
                        80,
                    )])
                }
            }
            _ => Ok(Vec::new()),
        });

        let proxy = SandboxEgressProxy::hybrid_sandbox(["research-feed.test", "rebind-imds.test"])
            .expect("build proxy")
            .with_allow_loopback_test_hosts(["research-feed.test", "rebind-imds.test"])
            .expect("set loopback test hosts")
            .with_dns_lookup(lookup)
            .expect("install dns hook")
            .with_sqlite(sqlite.clone());

        let base = format!("http://research-feed.test:{}", upstream_addr.port());

        // Valid loopback test host fetch succeeds and follows valid same-host redirect.
        let fetched = proxy
            .fetch_get("sess-ok", &format!("{base}/redir-ok"))
            .await
            .expect("loopback test host fetch succeeds");
        assert_eq!(fetched.status_code, 200);
        assert_eq!(fetched.redirects_followed, 1);
        assert_eq!(fetched.body, b"cve-2026-9999 ok");
        assert_eq!(fetched.body_sha256, sha256_hex(b"cve-2026-9999 ok"));
        assert!(!fetched.pinned_addrs.is_empty());

        // DNS rebinding to 169.254.169.254 and ::ffff:169.254.169.254 fails closed at connect time.
        let rebind_v4 = proxy
            .fetch_get(
                "sess-rebind",
                &format!("http://rebind-imds.test:{}/advisory", upstream_addr.port()),
            )
            .await
            .expect_err("must block DNS rebinding to 169.254.169.254");
        assert!(matches!(
            rebind_v4,
            InvestigateError::PolicyViolation { .. }
        ));

        let rebind_v6 = proxy
            .fetch_get(
                "sess-rebind",
                &format!("http://rebind-imds.test:{}/advisory", upstream_addr.port()),
            )
            .await
            .expect_err("must block DNS rebinding to ::ffff:169.254.169.254");
        assert!(matches!(
            rebind_v6,
            InvestigateError::PolicyViolation { .. }
        ));

        // Redirect to IMDS is blocked immediately.
        let imds_redir = proxy
            .fetch_get("sess-redir", &format!("{base}/redir-imds"))
            .await
            .expect_err("must block redirect to IMDS");
        assert!(matches!(
            imds_redir,
            InvestigateError::Core(CoreError::PolicyViolation { .. })
        ));

        // Redirect loop exceeds MAX_REDIRECT_HOPS.
        let loop_err = proxy
            .fetch_get("sess-loop", &format!("{base}/redir-loop"))
            .await
            .expect_err("must reject excessive redirects");
        assert!(matches!(
            loop_err,
            InvestigateError::Core(CoreError::CapacityExceeded { .. })
        ));

        // Oversized > 2 MiB response body fails closed.
        let size_err = proxy
            .fetch_get("sess-size", &format!("{base}/oversize"))
            .await
            .expect_err("must cap body at 2 MiB");
        assert!(matches!(
            size_err,
            InvestigateError::Core(CoreError::CapacityExceeded { .. })
        ));

        upstream_task.abort();
        sqlite.verify_chain().expect("audit chain intact");
    }

    #[tokio::test]
    async fn loopback_axum_proxy_rejects_connect_and_mutating_methods_with_405() {
        let (_dir, sqlite) = temp_sqlite("http-proxy-server");
        let (upstream_addr, upstream_task) = start_upstream_server().await;
        let ks = Arc::new(AtomicKillSwitch::new());

        let lookup: DnsLookupFn = Arc::new(move |host| match host {
            "research-feed.test" => Ok(vec![upstream_addr]),
            _ => Ok(Vec::new()),
        });

        let proxy = SandboxEgressProxy::hybrid_sandbox(["research-feed.test"])
            .expect("build proxy")
            .with_allow_loopback_test_hosts(["research-feed.test"])
            .expect("loopback host")
            .with_dns_lookup(lookup)
            .expect("dns lookup")
            .with_kill_switch(ks.clone())
            .with_sqlite(sqlite.clone());

        let handle = proxy.serve_loopback().await.expect("start loopback proxy");
        let paddr = handle.addr();

        for method in ["CONNECT", "POST", "PUT", "DELETE", "PATCH"] {
            let req = if method == "CONNECT" {
                "CONNECT research-feed.test:443 HTTP/1.1\r\nHost: research-feed.test:443\r\nConnection: close\r\n\r\n".to_owned()
            } else {
                format!(
                    "{method} http://research-feed.test:{}/advisory HTTP/1.1\r\nHost: research-feed.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    upstream_addr.port()
                )
            };
            let resp = raw_http_request(paddr, req.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "expected 405 for {method}, got:\n{resp}"
            );
        }

        // Valid absolute-URI GET through axum forward proxy succeeds.
        let get_req = format!(
            "GET http://research-feed.test:{}/advisory HTTP/1.1\r\nHost: research-feed.test\r\nX-Ikshaka-Session-Id: sess-axum\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        let get_resp = raw_http_request(paddr, get_req.as_bytes()).await;
        assert!(get_resp.starts_with("HTTP/1.1 200 OK"), "got:\n{get_resp}");
        assert!(get_resp.contains("cve-2026-9999 ok"));

        // Tripped KillSwitch blocks subsequent GET via proxy.
        ks.trigger(
            KillTriggerSource::CliCommand,
            Some("operator-alice".to_owned()),
            "halt egress".to_owned(),
        );
        let halted_resp = raw_http_request(paddr, get_req.as_bytes()).await;
        assert!(
            halted_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "got:\n{halted_resp}"
        );

        handle.shutdown().await;
        upstream_task.abort();
        let chain = sqlite.verify_chain().expect("audit chain valid");
        assert_eq!(chain.entry_count, 7);
    }
}
