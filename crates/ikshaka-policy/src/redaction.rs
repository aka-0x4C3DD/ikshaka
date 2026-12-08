use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ikshaka_core::{
    ApprovalRequest, ApprovalScope, ApprovalTicket, ArtifactManifest, BlastRadiusTier, CoreError,
    EntityKind, EntityRef, EventEnvelope, MediaKind, RedactionCounts, RedactionState,
    validate_human_operator_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::gate::PolicyApprovalGate;

/// Entity class handled by `SessionPseudonymizer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PseudonymKind {
    InternalIp,
    Host,
    User,
}

impl PseudonymKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::InternalIp => "IP-INT",
            Self::Host => "HOST",
            Self::User => "USER",
        }
    }

    fn domain(self) -> &'static [u8] {
        match self {
            Self::InternalIp => b"ikshaka:pseudonym:ip:",
            Self::Host => b"ikshaka:pseudonym:host:",
            Self::User => b"ikshaka:pseudonym:user:",
        }
    }
}

/// Deterministic per-session keyed SHA-256 pseudonymizer with CSPRNG salt held in
/// `Zeroizing<[u8; 32]>` RAM and collision-checked on-prem bijection maps.
pub struct SessionPseudonymizer {
    salt: Zeroizing<[u8; 32]>,
    forward: HashMap<(PseudonymKind, String), String>,
    reverse: HashMap<(PseudonymKind, String), String>,
}

impl SessionPseudonymizer {
    /// Initializes a session pseudonymizer using a fresh 256-bit OS CSPRNG salt.
    pub fn new() -> Result<Self, CoreError> {
        let mut salt = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *salt)
            .map_err(|err| CoreError::Internal(format!("OS CSPRNG failure: {err}")))?;
        Ok(Self::from_salt(salt))
    }

    /// Initializes a session pseudonymizer from an explicit `Zeroizing<[u8; 32]>` salt.
    pub fn from_salt(salt: Zeroizing<[u8; 32]>) -> Self {
        Self {
            salt,
            forward: HashMap::new(),
            reverse: HashMap::new(),
        }
    }

    /// Returns a deterministic 64-bit keyed SHA-256 pseudonym (`IP-INT-<16hex>`,
    /// `HOST-<16hex>`, `USER-<16hex>`) enforcing an injective/bijective session map.
    pub fn pseudonymize(&mut self, kind: PseudonymKind, original: &str) -> String {
        let canonical = canonicalize_for_kind(kind, original);
        if let Some(existing) = self.forward.get(&(kind, canonical.clone())) {
            return existing.clone();
        }

        let mut counter: u64 = 0;
        loop {
            let mut hasher = Sha256::new();
            hasher.update(*self.salt);
            hasher.update(kind.domain());
            hasher.update(counter.to_le_bytes());
            hasher.update(canonical.as_bytes());
            let digest = hasher.finalize();
            let tag = format!(
                "{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                kind.prefix(),
                digest[0],
                digest[1],
                digest[2],
                digest[3],
                digest[4],
                digest[5],
                digest[6],
                digest[7],
            );
            match self.reverse.get(&(kind, tag.clone())) {
                Some(prev) if prev != &canonical => {
                    counter = counter.saturating_add(1);
                }
                _ => {
                    self.forward.insert((kind, canonical.clone()), tag.clone());
                    self.reverse.insert((kind, tag.clone()), canonical);
                    return tag;
                }
            }
        }
    }

    /// Resolves a pseudonym back to its original identifier strictly on-prem.
    pub fn unmask(&self, kind: PseudonymKind, pseudonym: &str) -> Option<&str> {
        self.reverse
            .get(&(kind, pseudonym.to_owned()))
            .map(String::as_str)
    }
}

fn canonicalize_for_kind(kind: PseudonymKind, raw: &str) -> String {
    let trimmed = raw.trim();
    match kind {
        PseudonymKind::InternalIp => match trimmed.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
            Ok(IpAddr::V4(v4)) => v4.to_string(),
            Err(_) => trimmed.to_ascii_lowercase(),
        },
        PseudonymKind::Host => trimmed.trim_end_matches('.').to_ascii_lowercase(),
        PseudonymKind::User => trimmed.to_owned(),
    }
}

/// Computes Shannon entropy in bits per byte over UTF-8 bytes of `token`.
pub fn shannon_entropy(token: &str) -> f64 {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Returns `true` for strict hexadecimal `FileHash` strings (`^[0-9a-fA-F]{32,128}$`).
pub fn is_strict_file_hash(token: &str) -> bool {
    (32..=128).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` if `ip` is an internal/private/non-public address requiring pseudonymization.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_internal_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_internal_ipv4(mapped);
            }
            let segs = v6.segments();
            v6.is_loopback()
                || (segs[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (segs[0] & 0xffc0) == 0xfec0 // Site-local fec0::/10
        }
    }
}

fn is_internal_ipv4(v4: Ipv4Addr) -> bool {
    let n = u32::from(v4);
    (n >> 24) == 10
        || (n & 0xfff0_0000) == 0xac10_0000
        || (n >> 16) == 0xc0a8
        || (n >> 24) == 127
        || (n >> 16) == 0xa9fe
        || (n & 0xffc0_0000) == 0x6440_0000
}

pub(crate) const SECRET_PREFIXES: &[&str] = &[
    "sk-", "ghp_", "gho_", "ghs_", "glpat-", "AIza", "pypi-", "npm_", "AKIA", "ASIA", "xoxb-",
    "eyJ",
];

const EXPLICIT_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "session_key",
    "secret_key",
    "access_key",
];

const AUTH_CONTEXT_KEY_PARTS: &[&str] = &[
    "auth",
    "token",
    "secret",
    "key",
    "pass",
    "pwd",
    "cred",
    "bearer",
    "basic",
    "session",
    "cookie",
    "signature",
    "jwt",
    "oauth",
];

const HASH_KEY_HINTS: &[&str] = &[
    "sha256",
    "sha1",
    "sha512",
    "md5",
    "hash",
    "file_hash",
    "digest",
    "checksum",
    "integrity_sha256",
    "binding_sha256",
    "trace_id",
    "span_id",
];

const INTERNAL_HOST_SUFFIXES: &[&str] = &[
    ".internal",
    ".local",
    ".corp",
    ".lan",
    ".home",
    ".intranet",
    ".localdomain",
    ".private",
];

/// Hybrid PII/secret scrubber applying PEM, URL userinfo, Bearer/Basic, prefix,
/// delimiter sub-tokenization, Shannon entropy (`>=3.8` auth / `>=4.5` general),
/// strict `FileHash` exemption, and internal IP/host/user pseudonymization.
#[derive(Debug, Clone, Default)]
pub struct SecretScrubber {
    known_internal_hosts: HashSet<String>,
    known_users: HashSet<String>,
}

impl SecretScrubber {
    /// Registers an internal hostname to pseudonymize deterministically as `HOST-<16hex>`.
    pub fn add_internal_host(&mut self, host: impl Into<String>) {
        let norm = host
            .into()
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !norm.is_empty() {
            self.known_internal_hosts.insert(norm);
        }
    }

    /// Registers an internal username to pseudonymize deterministically as `USER-<16hex>`.
    pub fn add_user(&mut self, user: impl Into<String>) {
        let norm = user.into().trim().to_owned();
        if !norm.is_empty() {
            self.known_users.insert(norm);
        }
    }

    /// Scrubs secrets and pseudonymizes internal IPs, internal hostnames, and users in `input`.
    pub fn scrub_with_pseudonymizer(
        &self,
        input: &str,
        pseudo: &mut SessionPseudonymizer,
    ) -> (String, RedactionCounts) {
        let mut counts = RedactionCounts::default();

        // 1. Multi-line PEM private key blocks
        let after_pem = scrub_pem_blocks(input, &mut counts);
        // 2. URL credentials: scheme://user:pass@
        let after_url = scrub_url_credentials(&after_pem, &mut counts);
        // 3. Bearer / Basic auth schemes
        let after_auth = scrub_bearer_and_basic(&after_url, &mut counts);
        // 4. Internal IPv4 / IPv6 literals (before `:` sub-tokenization splits IPv6)
        let after_ips = pseudonymize_ips_in_text(&after_auth, pseudo, &mut counts);
        // 5. Delimiter sub-tokenization + prefix + key/value + entropy + hosts + users
        let after_tokens = self.scrub_subtokens(&after_ips, pseudo, &mut counts);

        (after_tokens, counts)
    }

    fn scrub_subtokens(
        &self,
        input: &str,
        pseudo: &mut SessionPseudonymizer,
        counts: &mut RedactionCounts,
    ) -> String {
        let mut out = String::with_capacity(input.len());
        let mut idx = 0usize;
        let bytes = input.as_bytes();
        let mut pending_key: Option<String> = None;
        let mut prev_path_seg: Option<String> = None;

        while idx < bytes.len() {
            // Preserve `[REDACTED:...]` or `[EXCLUDED:...]` markers intact.
            if (input[idx..].starts_with("[REDACTED:") || input[idx..].starts_with("[EXCLUDED:"))
                && let Some(end_rel) = input[idx..].find(']')
            {
                let marker = &input[idx..=idx + end_rel];
                out.push_str(marker);
                idx += end_rel + 1;
                pending_key = None;
                continue;
            }

            if is_subtoken_delim(bytes[idx]) {
                let start = idx;
                while idx < bytes.len()
                    && is_subtoken_delim(bytes[idx])
                    && !input[idx..].starts_with("[REDACTED:")
                    && !input[idx..].starts_with("[EXCLUDED:")
                {
                    idx += 1;
                }
                let delim_span = &input[start..idx];
                out.push_str(delim_span);
                // Keep `pending_key` only across assignment separators (`=` or `:` with optional quotes/spaces).
                if !delim_span.contains('=') && !delim_span.contains(':') {
                    pending_key = None;
                }
                if !delim_span.contains('/') && !delim_span.contains('\\') {
                    prev_path_seg = None;
                }
                continue;
            }

            let start = idx;
            while idx < bytes.len() && !is_subtoken_delim(bytes[idx]) {
                // Advance full UTF-8 character safely.
                let ch = input[idx..].chars().next().unwrap_or('\0');
                idx += ch.len_utf8();
            }
            let tok = &input[start..idx];

            // Detect user path context `/home/<user>`, `/Users/<user>`, `C:\Users\<user>`
            let is_user_path_seg = prev_path_seg
                .as_deref()
                .is_some_and(|seg| seg == "home" || seg == "Users");
            let is_user_key = pending_key
                .as_deref()
                .is_some_and(|k| matches!(k, "user" | "username" | "uid_name" | "account"));

            let esc_len = json_escape_prefix_len(bytes, start, tok.as_bytes());
            let split_escape =
                esc_len > 0 && (!is_user_path_seg || is_pseudonym_token(&tok[esc_len..]));
            let (esc_prefix, eff_start, eff_tok) = if split_escape {
                (&tok[..esc_len], start + esc_len, &tok[esc_len..])
            } else {
                ("", start, tok)
            };

            if is_pseudonym_token(eff_tok) {
                out.push_str(esc_prefix);
                out.push_str(eff_tok);
                pending_key = None;
                prev_path_seg = Some(eff_tok.to_owned());
                continue;
            }

            // Explicit secret/auth/entropy/prefix scrub
            if let Some(redacted) = self.maybe_redact_secret_token(eff_tok, pending_key.as_deref())
            {
                out.push_str(esc_prefix);
                out.push_str(redacted);
                counts.secrets_scrubbed += 1;
                pending_key = None;
                prev_path_seg = None;
                continue;
            }

            // Catch embedded secret prefixes inside compound hyphen/underscore tokens
            if let Some(scrubbed_compound) =
                scrub_embedded_secret_prefixes(input, eff_start, eff_tok, counts)
            {
                out.push_str(esc_prefix);
                out.push_str(&scrubbed_compound);
                pending_key = None;
                prev_path_seg = None;
                continue;
            }

            // Usernames in path or user= context or registered known_users
            if is_user_path_seg || is_user_key || self.known_users.contains(eff_tok) {
                let p = pseudo.pseudonymize(PseudonymKind::User, eff_tok);
                out.push_str(esc_prefix);
                out.push_str(&p);
                counts.users_scrubbed += 1;
                pending_key = None;
                prev_path_seg = Some(eff_tok.to_owned());
                continue;
            }

            // Internal hostnames
            if self.is_internal_hostname(eff_tok) {
                let p = pseudo.pseudonymize(PseudonymKind::Host, eff_tok);
                out.push_str(esc_prefix);
                out.push_str(&p);
                counts.hosts_pseudonymized += 1;
                pending_key = None;
                prev_path_seg = Some(eff_tok.to_owned());
                continue;
            }

            out.push_str(esc_prefix);
            out.push_str(eff_tok);
            let lookahead_assign = input[idx..]
                .trim_start_matches(['"', '\'', ' '])
                .starts_with(['=', ':']);
            pending_key = if lookahead_assign {
                Some(eff_tok.to_ascii_lowercase())
            } else {
                None
            };
            prev_path_seg = Some(eff_tok.to_owned());
        }

        out
    }

    fn maybe_redact_secret_token(&self, tok: &str, key_ctx: Option<&str>) -> Option<&'static str> {
        // Explicit prefix match takes highest priority (never exempt).
        if matches_secret_prefix(tok) {
            return Some("[REDACTED:SECRET_PREFIX]");
        }

        if let Some(key) = key_ctx
            && EXPLICIT_SECRET_KEYS.contains(&key)
            && tok.len() >= 4
        {
            return Some("[REDACTED:CREDENTIAL]");
        }

        let is_hash_key = key_ctx.is_some_and(|k| HASH_KEY_HINTS.iter().any(|h| k.contains(h)));
        if is_strict_file_hash(tok) {
            return None;
        }

        if let Some(key) = key_ctx {
            let is_auth_ctx =
                !is_hash_key && AUTH_CONTEXT_KEY_PARTS.iter().any(|part| key.contains(part));
            if is_auth_ctx && tok.len() >= 16 && shannon_entropy(tok) >= 3.8 {
                return Some("[REDACTED:AUTH_ENTROPY]");
            }
        }

        if tok.len() >= 20 && shannon_entropy(tok) >= 4.5 {
            return Some("[REDACTED:HIGH_ENTROPY]");
        }

        None
    }

    fn is_internal_hostname(&self, tok: &str) -> bool {
        let norm = tok.trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
            return false;
        }
        if self.known_internal_hosts.contains(&norm) {
            return true;
        }
        INTERNAL_HOST_SUFFIXES
            .iter()
            .any(|suffix| norm.len() > suffix.len() && norm.ends_with(suffix))
    }
}

fn is_subtoken_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'=' | b'&'
                | b'?'
                | b'/'
                | b'\\'
                | b':'
                | b';'
                | b','
                | b'"'
                | b'\''
                | b'@'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'<'
                | b'>'
        )
}

fn is_pseudonym_token(tok: &str) -> bool {
    (tok.starts_with("IP-INT-") || tok.starts_with("HOST-") || tok.starts_with("USER-"))
        && tok
            .rsplit_once('-')
            .is_some_and(|(_, hex)| hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn count_preceding_backslashes(bytes: &[u8], idx: usize) -> usize {
    let mut count = 0usize;
    let mut i = idx;
    while i > 0 && bytes[i - 1] == b'\\' {
        count += 1;
        i -= 1;
    }
    count
}

pub(crate) fn is_json_escape_boundary(bytes: &[u8], pos: usize) -> bool {
    if pos >= 2
        && matches!(bytes[pos - 1], b'n' | b'r' | b't' | b'b' | b'f')
        && !count_preceding_backslashes(bytes, pos - 1).is_multiple_of(2)
    {
        return true;
    }
    pos >= 6
        && bytes[pos - 5] == b'u'
        && bytes[pos - 4..pos].iter().all(|b| b.is_ascii_hexdigit())
        && !count_preceding_backslashes(bytes, pos - 5).is_multiple_of(2)
}

/// Returns `true` when `pos` sits at a token start boundary in raw text or serialized JSON
/// (`\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX` with an odd number of preceding backslashes).
pub(crate) fn has_token_start_boundary(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() || is_json_escape_boundary(bytes, pos)
}

fn json_escape_prefix_len(full_bytes: &[u8], tok_start: usize, tok_bytes: &[u8]) -> usize {
    if tok_start == 0
        || full_bytes[tok_start - 1] != b'\\'
        || count_preceding_backslashes(full_bytes, tok_start).is_multiple_of(2)
    {
        return 0;
    }
    if tok_bytes.len() > 1 && matches!(tok_bytes[0], b'n' | b'r' | b't' | b'b' | b'f') {
        return 1;
    }
    if tok_bytes.len() > 5
        && tok_bytes[0] == b'u'
        && tok_bytes[1..5].iter().all(|b| b.is_ascii_hexdigit())
    {
        return 5;
    }
    0
}

fn scrub_embedded_secret_prefixes(
    full_input: &str,
    tok_start: usize,
    tok: &str,
    counts: &mut RedactionCounts,
) -> Option<String> {
    let full_bytes = full_input.as_bytes();
    let bytes = tok.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    let mut changed = false;

    while i < bytes.len() {
        let boundary_ok = has_token_start_boundary(full_bytes, tok_start + i);
        let mut matched_len = None;
        if boundary_ok {
            for prefix in SECRET_PREFIXES {
                if let Some(after) = tok[i..].strip_prefix(prefix) {
                    let mut secret_len = prefix.len();
                    let after_bytes = after.as_bytes();
                    let mut j = 0usize;
                    while j < after_bytes.len() {
                        if after[j..].starts_with("-IP-INT-")
                            || after[j..].starts_with("-HOST-")
                            || after[j..].starts_with("-USER-")
                        {
                            break;
                        }
                        let b = after_bytes[j];
                        if b.is_ascii_alphanumeric()
                            || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/')
                        {
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    if j >= 4 {
                        secret_len += j;
                        matched_len = Some(secret_len);
                        break;
                    }
                }
            }
        }
        if let Some(slen) = matched_len {
            if !changed {
                out.push_str(&tok[..i]);
                changed = true;
            }
            out.push_str("[REDACTED:SECRET_PREFIX]");
            counts.secrets_scrubbed += 1;
            i += slen;
        } else {
            let ch = tok[i..].chars().next().unwrap_or('\0');
            if changed {
                out.push(ch);
            }
            i += ch.len_utf8();
        }
    }

    changed.then_some(out)
}

fn matches_secret_prefix(tok: &str) -> bool {
    for prefix in SECRET_PREFIXES {
        if let Some(rest) = tok.strip_prefix(prefix)
            && rest.len() >= 4
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/'))
        {
            return true;
        }
    }
    false
}

fn scrub_pem_blocks(input: &str, counts: &mut RedactionCounts) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_pos..];
        let Some(header_end) = after_begin.find("-----") else {
            break;
        };
        // Check header label contains PRIVATE KEY
        let first_line_end = after_begin.find('\n').unwrap_or(after_begin.len());
        let header_line = &after_begin[..first_line_end];
        if !header_line.contains("PRIVATE KEY") {
            let advance = begin_pos + header_end + 5;
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }
        out.push_str(&rest[..begin_pos]);
        if let Some(end_marker) = after_begin.find("-----END ") {
            let after_end_prefix = &after_begin[end_marker + 9..];
            if let Some(end_dashes) = after_end_prefix.find("-----") {
                out.push_str("[REDACTED:PEM_KEY]");
                counts.secrets_scrubbed += 1;
                let total_skip = end_marker + 9 + end_dashes + 5;
                rest = &after_begin[total_skip..];
                continue;
            }
        }
        // Truncated PEM private key: redact remainder fail-closed.
        out.push_str("[REDACTED:PEM_KEY]");
        counts.secrets_scrubbed += 1;
        rest = "";
        break;
    }
    out.push_str(rest);
    out
}

fn scrub_url_credentials(input: &str, counts: &mut RedactionCounts) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if input[i..].starts_with("://") && i > 0 {
            // Confirm preceding characters contain a valid URL scheme.
            let prefix_slice = &input[..i];
            let scheme_ok = prefix_slice
                .bytes()
                .rev()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                .count()
                >= 2;
            if scheme_ok {
                let auth_start = i + 3;
                let mut scan = auth_start;
                let mut at_pos = None;
                while scan < bytes.len() {
                    let b = bytes[scan];
                    if b == b'@' {
                        at_pos = Some(scan);
                    } else if b.is_ascii_whitespace()
                        || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b'\\')
                    {
                        break;
                    }
                    scan += 1;
                }
                if let Some(at) = at_pos {
                    let userinfo = &input[auth_start..at];
                    if !userinfo.is_empty() && userinfo != "[REDACTED:URL_CREDENTIALS]" {
                        out.push_str("://");
                        out.push_str("[REDACTED:URL_CREDENTIALS]@");
                        counts.secrets_scrubbed += 1;
                        i = at + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_bearer_and_basic(input: &str, counts: &mut RedactionCounts) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let matched = [
            "Bearer ", "bearer ", "BEARER ", "Basic ", "basic ", "BASIC ",
        ]
        .into_iter()
        .find(|kw| input[i..].starts_with(kw) && has_token_start_boundary(bytes, i));

        if let Some(kw) = matched {
            let mut tok_start = i + kw.len();
            while tok_start < bytes.len() && bytes[tok_start] == b' ' {
                tok_start += 1;
            }
            if tok_start < bytes.len() && !input[tok_start..].starts_with("[REDACTED:") {
                let mut tok_end = tok_start;
                while tok_end < bytes.len()
                    && !bytes[tok_end].is_ascii_whitespace()
                    && !matches!(
                        bytes[tok_end],
                        b'"' | b'\'' | b',' | b';' | b')' | b'>' | b'&' | b'\\' | b'}' | b']'
                    )
                {
                    tok_end += 1;
                }
                if tok_end > tok_start {
                    out.push_str(&input[i..tok_start]);
                    if kw.to_ascii_lowercase().starts_with("bearer") {
                        out.push_str("[REDACTED:BEARER_TOKEN]");
                    } else {
                        out.push_str("[REDACTED:BASIC_AUTH]");
                    }
                    counts.secrets_scrubbed += 1;
                    i = tok_end;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn pseudonymize_ips_in_text(
    input: &str,
    pseudo: &mut SessionPseudonymizer,
    counts: &mut RedactionCounts,
) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if let Some((end, ip)) = try_match_ip_at(input, i)
            && is_internal_ip(ip)
        {
            let tag = pseudo.pseudonymize(PseudonymKind::InternalIp, &ip.to_string());
            out.push_str(&tag);
            counts.ips_pseudonymized += 1;
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

pub(crate) fn try_match_ip_at(input: &str, start: usize) -> Option<(usize, IpAddr)> {
    let bytes = input.as_bytes();
    if start > 0 {
        let prev = bytes[start - 1];
        if prev == b'.' || !has_token_start_boundary(bytes, start) {
            return None;
        }
    }

    // Check IPv6 literal first (must contain at least two colons to distinguish from host:port)
    if bytes[start].is_ascii_hexdigit() || input[start..].starts_with("::") {
        if start > 0 && bytes[start - 1] == b':' {
            return None;
        }
        let mut end = start;
        let mut colons = 0usize;
        while end < bytes.len() {
            let b = bytes[end];
            if b.is_ascii_hexdigit() || b == b':' || b == b'.' {
                if b == b':' {
                    colons += 1;
                }
                end += 1;
            } else {
                break;
            }
        }
        if colons >= 2 {
            // Trim trailing ':' or '.' if sentence punctuation attached
            let mut trimmed_end = end;
            while trimmed_end > start
                && matches!(bytes[trimmed_end - 1], b':' | b'.')
                && !input[start..trimmed_end].ends_with("::")
            {
                trimmed_end -= 1;
            }
            if let Ok(v6) = input[start..trimmed_end].parse::<Ipv6Addr>()
                && (trimmed_end == bytes.len() || !bytes[trimmed_end].is_ascii_alphanumeric())
            {
                return Some((trimmed_end, IpAddr::V6(v6)));
            }
        }
    }

    // Check IPv4 literal
    if bytes[start].is_ascii_digit() {
        let mut end = start;
        let mut dots = 0usize;
        while end < bytes.len() {
            let b = bytes[end];
            if b.is_ascii_digit() || b == b'.' {
                if b == b'.' {
                    dots += 1;
                }
                end += 1;
            } else {
                break;
            }
        }
        if dots == 3
            && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric())
            && let Ok(v4) = input[start..end].parse::<Ipv4Addr>()
        {
            return Some((end, IpAddr::V4(v4)));
        }
    }

    None
}

/// Sanitized Hybrid-egress event projection where internal IPs/hosts/users hold pseudonym strings
/// and `raw_ref` is permanently removed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedHybridPayload {
    pub envelope: EventEnvelope,
    pub counts: RedactionCounts,
}

/// Enforces `SEC-01` / §6.1 Hybrid egress controls: pseudonymization, secret scrubbing,
/// hard raw-blob block, and OCR/EXIF-strip + `AllowOnce` `ApprovalTicket` gating for images.
pub struct HybridEgressGate {
    approval_gate: Arc<PolicyApprovalGate>,
    scrubber: SecretScrubber,
}

impl HybridEgressGate {
    /// Creates a `HybridEgressGate` backed by `approval_gate`.
    pub fn new(approval_gate: Arc<PolicyApprovalGate>) -> Self {
        Self {
            approval_gate,
            scrubber: SecretScrubber::default(),
        }
    }

    /// Creates a `HybridEgressGate` with a pre-configured `SecretScrubber`.
    pub fn with_scrubber(approval_gate: Arc<PolicyApprovalGate>, scrubber: SecretScrubber) -> Self {
        Self {
            approval_gate,
            scrubber,
        }
    }

    /// Scrubs and pseudonymizes an `EventEnvelope` for `HybridEdgeCloud` egress,
    /// removing `raw_ref`, pseudonymizing internal IPs/hosts/users, setting `PiiScrubbed`,
    /// and recomputing `integrity_sha256`.
    pub fn prepare_envelope_for_hybrid(
        &self,
        envelope: &EventEnvelope,
        pseudo: &mut SessionPseudonymizer,
    ) -> Result<(EventEnvelope, RedactionCounts), CoreError> {
        let mut local_scrubber = self.scrubber.clone();
        if let Some(host_id) = &envelope.host_id {
            local_scrubber.add_internal_host(host_id);
        }
        for ent in &envelope.entities {
            match ent.kind {
                EntityKind::Host => {
                    local_scrubber.add_internal_host(&ent.id);
                    local_scrubber.add_internal_host(&ent.label);
                }
                EntityKind::User => {
                    local_scrubber.add_user(&ent.id);
                    local_scrubber.add_user(&ent.label);
                }
                _ => {}
            }
        }

        let mut counts = RedactionCounts::default();
        let mut out = envelope.clone();

        if out.raw_ref.take().is_some() {
            counts.raw_blobs_excluded += 1;
        }

        if let Some(host_id) = out.host_id.take() {
            out.host_id = Some(pseudo.pseudonymize(PseudonymKind::Host, &host_id));
            counts.hosts_pseudonymized += 1;
        }

        let (scrubbed_instance, inst_counts) =
            local_scrubber.scrub_with_pseudonymizer(&out.source_instance, pseudo);
        out.source_instance = scrubbed_instance;
        merge_counts(&mut counts, &inst_counts);

        let (scrubbed_tenant, tenant_counts) =
            local_scrubber.scrub_with_pseudonymizer(&out.tenant_scope, pseudo);
        out.tenant_scope = scrubbed_tenant;
        merge_counts(&mut counts, &tenant_counts);

        for tactic in &mut out.mitre_tactics {
            let (t_s, tc) = local_scrubber.scrub_with_pseudonymizer(tactic, pseudo);
            *tactic = t_s;
            merge_counts(&mut counts, &tc);
        }

        if let Some(tid) = out.trace_id.take() {
            let (t_s, tc) = local_scrubber.scrub_with_pseudonymizer(&tid, pseudo);
            out.trace_id = Some(t_s);
            merge_counts(&mut counts, &tc);
        }
        if let Some(sid) = out.span_id.take() {
            let (s_s, sc) = local_scrubber.scrub_with_pseudonymizer(&sid, pseudo);
            out.span_id = Some(s_s);
            merge_counts(&mut counts, &sc);
        }

        let mut new_entities = Vec::with_capacity(out.entities.len());
        for mut ent in out.entities {
            match ent.kind {
                EntityKind::Host => {
                    ent.id = pseudo.pseudonymize(PseudonymKind::Host, &ent.id);
                    ent.label = pseudo.pseudonymize(PseudonymKind::Host, &ent.label);
                    counts.hosts_pseudonymized += 1;
                }
                EntityKind::User => {
                    ent.id = pseudo.pseudonymize(PseudonymKind::User, &ent.id);
                    ent.label = pseudo.pseudonymize(PseudonymKind::User, &ent.label);
                    counts.users_scrubbed += 1;
                }
                EntityKind::Ip => {
                    if let Ok(ip) = ent.id.trim().parse::<IpAddr>()
                        && is_internal_ip(ip)
                    {
                        let tag = pseudo.pseudonymize(PseudonymKind::InternalIp, &ip.to_string());
                        ent.id = tag.clone();
                        ent.label = tag;
                        counts.ips_pseudonymized += 1;
                    } else {
                        let (id_s, c1) = local_scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
                        let (lbl_s, c2) =
                            local_scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
                        ent.id = id_s;
                        ent.label = lbl_s;
                        merge_counts(&mut counts, &c1);
                        merge_counts(&mut counts, &c2);
                    }
                }
                EntityKind::FileHash => {
                    if !is_strict_file_hash(&ent.id) {
                        let (id_s, c1) = local_scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
                        ent.id = if is_strict_file_hash(&id_s)
                            || id_s.starts_with("[REDACTED:")
                            || is_pseudonym_token(&id_s)
                        {
                            id_s
                        } else {
                            counts.secrets_scrubbed += 1;
                            "[REDACTED:NON_HEX_FILE_HASH]".to_owned()
                        };
                        merge_counts(&mut counts, &c1);
                    }
                    if !is_strict_file_hash(&ent.label) {
                        let (lbl_s, c2) =
                            local_scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
                        ent.label = lbl_s;
                        merge_counts(&mut counts, &c2);
                    }
                }
                _ => {
                    let (id_s, c1) = local_scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
                    let (lbl_s, c2) = local_scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
                    ent.id = id_s;
                    ent.label = lbl_s;
                    merge_counts(&mut counts, &c1);
                    merge_counts(&mut counts, &c2);
                }
            }
            for val in ent.attributes.values_mut() {
                let (v_s, vc) = local_scrubber.scrub_with_pseudonymizer(val, pseudo);
                *val = v_s;
                merge_counts(&mut counts, &vc);
            }
            new_entities.push(ent);
        }
        out.entities = new_entities;

        if let Some(mut tuple) = out.network_tuple.take() {
            if is_internal_ip(tuple.src_ip) || is_internal_ip(tuple.dst_ip) {
                // Ensure pseudonymized internal IP entities exist while stripping raw internal IpAddr.
                if is_internal_ip(tuple.src_ip) {
                    let tag =
                        pseudo.pseudonymize(PseudonymKind::InternalIp, &tuple.src_ip.to_string());
                    counts.ips_pseudonymized += 1;
                    push_ip_entity_if_missing(&mut out.entities, tag);
                }
                if is_internal_ip(tuple.dst_ip) {
                    let tag =
                        pseudo.pseudonymize(PseudonymKind::InternalIp, &tuple.dst_ip.to_string());
                    counts.ips_pseudonymized += 1;
                    push_ip_entity_if_missing(&mut out.entities, tag);
                }
            } else {
                if let Some(fid) = tuple.flow_id.take() {
                    let (fid_s, fc) = local_scrubber.scrub_with_pseudonymizer(&fid, pseudo);
                    tuple.flow_id = Some(fid_s);
                    merge_counts(&mut counts, &fc);
                }
                out.network_tuple = Some(tuple);
            }
        }

        if let Some(mut pctx) = out.process_ctx.take() {
            let (exe_s, c1) = local_scrubber.scrub_with_pseudonymizer(&pctx.exe, pseudo);
            pctx.exe = exe_s;
            merge_counts(&mut counts, &c1);
            if let Some(cmd) = pctx.cmdline.take() {
                let (cmd_s, c2) = local_scrubber.scrub_with_pseudonymizer(&cmd, pseudo);
                pctx.cmdline = Some(cmd_s);
                merge_counts(&mut counts, &c2);
            }
            if let Some(sha) = pctx.sha256.take() {
                pctx.sha256 = Some(if is_strict_file_hash(&sha) {
                    sha
                } else {
                    let (sha_s, sc) = local_scrubber.scrub_with_pseudonymizer(&sha, pseudo);
                    merge_counts(&mut counts, &sc);
                    sha_s
                });
            }
            out.process_ctx = Some(pctx);
        }

        out.redaction_state = RedactionState::PiiScrubbed;
        out.recompute_integrity()?;
        Ok((out, counts))
    }

    /// Hard fail-closed gate rejecting `RawLocal`, `raw_ref`, unredacted internal IPs,
    /// unpseudonymized `Host`/`User` entities, or residual secrets before Hybrid egress.
    pub fn validate_hybrid_envelope_egress(
        &self,
        envelope: &EventEnvelope,
    ) -> Result<(), CoreError> {
        if envelope.redaction_state != RedactionState::PiiScrubbed {
            return Err(CoreError::PolicyViolation {
                rule: "hybrid_egress.raw_local_blocked".to_owned(),
                reason: "RawLocal EventEnvelope is forbidden from Hybrid cloud egress".to_owned(),
            });
        }
        if envelope.raw_ref.is_some() {
            return Err(CoreError::PolicyViolation {
                rule: "hybrid_egress.raw_ref_blocked".to_owned(),
                reason: "ArtifactId raw_ref must never leave on-prem to Hybrid cloud".to_owned(),
            });
        }
        if let Some(tuple) = &envelope.network_tuple {
            if is_internal_ip(tuple.src_ip) || is_internal_ip(tuple.dst_ip) {
                return Err(CoreError::PolicyViolation {
                    rule: "hybrid_egress.internal_ip_leak".to_owned(),
                    reason: "unpseudonymized internal IP in network_tuple".to_owned(),
                });
            }
            if let Some(flow_id) = &tuple.flow_id {
                crate::diagnostics::verify_no_residual_leaks(flow_id)?;
            }
        }
        for ent in &envelope.entities {
            if matches!(ent.kind, EntityKind::Host) && !ent.id.starts_with("HOST-") {
                return Err(CoreError::PolicyViolation {
                    rule: "hybrid_egress.unpseudonymized_host".to_owned(),
                    reason: "Host entity must be pseudonymized before Hybrid egress".to_owned(),
                });
            }
            if matches!(ent.kind, EntityKind::User) && !ent.id.starts_with("USER-") {
                return Err(CoreError::PolicyViolation {
                    rule: "hybrid_egress.unpseudonymized_user".to_owned(),
                    reason: "User entity must be pseudonymized before Hybrid egress".to_owned(),
                });
            }
            if matches!(ent.kind, EntityKind::Ip)
                && let Ok(ip) = ent.id.trim().parse::<IpAddr>()
                && is_internal_ip(ip)
            {
                return Err(CoreError::PolicyViolation {
                    rule: "hybrid_egress.internal_ip_leak".to_owned(),
                    reason: "unpseudonymized internal IP entity".to_owned(),
                });
            }
            if matches!(ent.kind, EntityKind::FileHash)
                && !is_strict_file_hash(&ent.id)
                && !ent.id.starts_with("[REDACTED:")
                && !is_pseudonym_token(&ent.id)
            {
                return Err(CoreError::PolicyViolation {
                    rule: "hybrid_egress.invalid_file_hash".to_owned(),
                    reason: "FileHash entity id must be a strict hex hash or redacted marker"
                        .to_owned(),
                });
            }
            crate::diagnostics::verify_no_residual_leaks(&ent.id)?;
            crate::diagnostics::verify_no_residual_leaks(&ent.label)?;
            for val in ent.attributes.values() {
                crate::diagnostics::verify_no_residual_leaks(val)?;
            }
        }
        if let Some(host_id) = &envelope.host_id
            && !host_id.starts_with("HOST-")
        {
            return Err(CoreError::PolicyViolation {
                rule: "hybrid_egress.unpseudonymized_host".to_owned(),
                reason: "host_id must be pseudonymized before Hybrid egress".to_owned(),
            });
        }
        crate::diagnostics::verify_no_residual_leaks(&envelope.source_instance)?;
        crate::diagnostics::verify_no_residual_leaks(&envelope.tenant_scope)?;
        for tactic in &envelope.mitre_tactics {
            crate::diagnostics::verify_no_residual_leaks(tactic)?;
        }
        if let Some(tid) = &envelope.trace_id {
            crate::diagnostics::verify_no_residual_leaks(tid)?;
        }
        if let Some(sid) = &envelope.span_id {
            crate::diagnostics::verify_no_residual_leaks(sid)?;
        }
        if let Some(pctx) = &envelope.process_ctx {
            crate::diagnostics::verify_no_residual_leaks(&pctx.exe)?;
            if let Some(cmd) = &pctx.cmdline {
                crate::diagnostics::verify_no_residual_leaks(cmd)?;
            }
            if let Some(sha) = &pctx.sha256 {
                crate::diagnostics::verify_no_residual_leaks(sha)?;
            }
        }
        envelope.verify_integrity()
    }

    /// Enforces the hard raw-blob and image/thumbnail gate (`threat-model.md` §6.1(3)):
    /// unconditionally rejects PCAP/executable/video/archive blobs, and permits images only
    /// after OCR/redaction/EXIF-strip PLUS a verified per-artifact `AllowOnce` `ApprovalTicket`.
    pub fn validate_hybrid_artifact_egress(
        &self,
        manifest: &ArtifactManifest,
        request: Option<&ApprovalRequest>,
        ticket: Option<&ApprovalTicket>,
        ocr_redacted_and_exif_stripped: bool,
    ) -> Result<(), CoreError> {
        self.approval_gate.sync_kill_switch()?;

        match manifest.media_kind {
            MediaKind::Image => {
                if !ocr_redacted_and_exif_stripped {
                    return Err(CoreError::PolicyViolation {
                        rule: "hybrid_egress.image_unredacted".to_owned(),
                        reason:
                            "image egress blocked until on-prem OCR/redaction/EXIF-strip completes"
                                .to_owned(),
                    });
                }
                let req = request.ok_or_else(|| CoreError::ApprovalDenied {
                    reason: "per-artifact AllowOnce ApprovalRequest required for image egress"
                        .to_owned(),
                })?;
                let tick = ticket.ok_or_else(|| CoreError::ApprovalDenied {
                    reason: "per-artifact AllowOnce ApprovalTicket required for image egress"
                        .to_owned(),
                })?;
                validate_human_operator_id(&tick.operator_id)?;
                if tick.scope != ApprovalScope::AllowOnce {
                    return Err(CoreError::PolicyViolation {
                        rule: "hybrid_egress.allow_once_required".to_owned(),
                        reason: "image egress requires AllowOnce ticket".to_owned(),
                    });
                }
                let op_lower = req.operation_kind.to_ascii_lowercase();
                if req.blast_radius == BlastRadiusTier::ReadOnly || !is_image_egress_op(&op_lower) {
                    return Err(CoreError::PolicyViolation {
                        rule: "hybrid_egress.invalid_operation".to_owned(),
                        reason: format!(
                            "image egress requires non-ReadOnly image egress operation, got `{}` ({:?})",
                            req.operation_kind, req.blast_radius
                        ),
                    });
                }
                if req.artifact_sha256.as_ref() != Some(&manifest.artifact_id) {
                    return Err(CoreError::TicketMismatch {
                        reason: "approval request does not match artifact SHA-256".to_owned(),
                    });
                }
                if tick.artifact_sha256.as_ref() != Some(&manifest.artifact_id) {
                    return Err(CoreError::TicketMismatch {
                        reason: "approval ticket does not match artifact SHA-256".to_owned(),
                    });
                }
                self.approval_gate.consume_ticket_sync(req, tick)
            }
            MediaKind::Pcap
            | MediaKind::BinaryExecutable
            | MediaKind::Video
            | MediaKind::Archive
            | MediaKind::Unknown
            | MediaKind::Text => Err(CoreError::PolicyViolation {
                rule: "hybrid_egress.raw_blob_blocked".to_owned(),
                reason: format!(
                    "media kind {:?} is unconditionally blocked from Hybrid cloud egress",
                    manifest.media_kind
                ),
            }),
        }
    }
}

fn is_image_egress_op(op_lower: &str) -> bool {
    matches!(
        op_lower,
        "egress.box_image" | "egress.hybrid_image" | "hybrid.egress_image" | "image.egress"
    ) || op_lower.starts_with("egress.image")
        || op_lower.starts_with("hybrid_egress.image")
}

fn push_ip_entity_if_missing(entities: &mut Vec<EntityRef>, tag: String) {
    if !entities
        .iter()
        .any(|e| e.kind == EntityKind::Ip && e.id == tag)
    {
        entities.push(EntityRef {
            kind: EntityKind::Ip,
            id: tag.clone(),
            label: tag,
            attributes: Default::default(),
        });
    }
}

pub(crate) fn merge_counts(dst: &mut RedactionCounts, src: &RedactionCounts) {
    dst.secrets_scrubbed += src.secrets_scrubbed;
    dst.hosts_pseudonymized += src.hosts_pseudonymized;
    dst.ips_pseudonymized += src.ips_pseudonymized;
    dst.users_scrubbed += src.users_scrubbed;
    dst.raw_blobs_excluded += src.raw_blobs_excluded;
}
