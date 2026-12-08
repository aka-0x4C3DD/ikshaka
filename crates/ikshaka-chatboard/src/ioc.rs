use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ikshaka_policy::{is_strict_file_hash, validate_egress_ip};
use url::{Host, Url};

/// Maximum number of deduplicated IoCs retained from a single advisory or post.
pub const MAX_EXTRACTED_IOCS: usize = 128;

const NON_IOC_RESERVED_TLDS: &[&str] = &["localhost", "local", "localdomain", "internal", "arpa"];

const NON_IOC_FILE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "bin", "dat", "tmp", "log", "txt", "json", "jsonl", "xml", "yaml", "yml",
    "toml", "csv", "tsv", "ini", "cfg", "conf", "env", "rs", "py", "js", "ts", "tsx", "jsx", "sh",
    "bash", "zsh", "ps1", "bat", "cmd", "elf", "so", "dylib", "jar", "war", "class", "pyc", "zip",
    "tar", "gz", "bz2", "xz", "7z", "rar", "iso", "img", "pcap", "pcapng", "pdf", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico", "mp4",
    "avi", "mkv", "mov", "mp3", "wav", "sqlite", "sqlite3", "db", "redb", "lock", "pem", "crt",
    "cer", "der", "key", "pub", "html", "htm", "css", "scss", "wasm", "md", "rst", "adoc", "sql",
    "proto",
];

const KNOWN_INDICATOR_PREFIXES: &[&str] = &[
    "sha256:", "sha-256:", "hash:", "ip:", "host:", "domain:", "url:",
];

/// Deterministically extracts deduplicated, normalized, order-preserved IoCs from `text`,
/// capped at [`MAX_EXTRACTED_IOCS`] (`128`).
///
/// Captures:
/// - `CVE-YYYY-NNNN+` (normalized uppercase);
/// - Public IPv4 and IPv6 literals (excluding loopback, unspecified, link-local, RFC1918, ULA,
///   and other SSRF-blocked ranges while preserving external threat/test-net IPs such as
///   `198.51.100.*` and `203.0.113.*`);
/// - 64-hex SHA-256 file digests (lowercase hex);
/// - Defanged and standard URLs/domains (`hxxp[s]://`, `[.]` -> normalized hostnames).
pub fn extract_iocs(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let unescaped = decode_basic_xml_entities(text);

    for ws in unescaped.split_whitespace() {
        if out.len() >= MAX_EXTRACTED_IOCS {
            break;
        }
        for raw_sub in ws.split(['<', '>', '"', '\'', ',', ';', '|']) {
            if out.len() >= MAX_EXTRACTED_IOCS {
                break;
            }
            if raw_sub.is_empty() {
                continue;
            }
            let (normalized_sub, had_defang_dot) = normalize_defanged_chunk(raw_sub);
            for sub in split_bracket_delimiters(&normalized_sub) {
                if out.len() >= MAX_EXTRACTED_IOCS {
                    break;
                }
                extract_cves_into(sub, &mut seen, &mut out);
                extract_token_indicator(sub, had_defang_dot, &mut seen, &mut out);
            }
        }
    }

    out
}

fn decode_basic_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    input
        .replace("&lt;", " ")
        .replace("&gt;", " ")
        .replace("&quot;", " ")
        .replace("&apos;", " ")
        .replace("&amp;", "&")
}

fn normalize_defanged_chunk(chunk: &str) -> (String, bool) {
    let mut out = String::with_capacity(chunk.len());
    let mut had_defang_dot = false;
    let bytes = chunk.as_bytes();
    let mut i = 0;

    while i < chunk.len() {
        let rest = &chunk[i..];
        let lower_prefix = |pat: &str| -> bool {
            rest.len() >= pat.len() && rest[..pat.len()].eq_ignore_ascii_case(pat)
        };

        if lower_prefix("hxxp[s]://") || lower_prefix("http[s]://") || lower_prefix("hxxps[://]") {
            out.push_str("https://");
            i += 10;
        } else if lower_prefix("hxxp[://]") {
            out.push_str("http://");
            i += 9;
        } else if lower_prefix("hxxps://") {
            out.push_str("https://");
            i += 8;
        } else if lower_prefix("hxxp://") {
            out.push_str("http://");
            i += 7;
        } else if rest.starts_with("[.]") || rest.starts_with("(.)") || rest.starts_with("{.}") {
            out.push('.');
            had_defang_dot = true;
            i += 3;
        } else if rest.starts_with("[://]") || rest.starts_with("(://)") {
            out.push_str("://");
            i += 5;
        } else if rest.starts_with("[:]") || rest.starts_with("(:)") {
            out.push(':');
            i += 3;
        } else if bytes[i].is_ascii() {
            out.push(bytes[i] as char);
            i += 1;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, had_defang_dot)
}

fn split_bracket_delimiters(chunk: &str) -> Vec<&str> {
    chunk
        .split(['(', ')', '{', '}'])
        .filter(|s| !s.is_empty())
        .collect()
}

fn push_unique(value: String, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    if out.len() < MAX_EXTRACTED_IOCS && seen.insert(value.clone()) {
        out.push(value);
    }
}

fn extract_cves_into(tok: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let bytes = tok.as_bytes();
    let mut i = 0;
    while i + 13 <= bytes.len() {
        if out.len() >= MAX_EXTRACTED_IOCS {
            return;
        }
        let is_cve_prefix = (bytes[i] == b'c' || bytes[i] == b'C')
            && (bytes[i + 1] == b'v' || bytes[i + 1] == b'V')
            && (bytes[i + 2] == b'e' || bytes[i + 2] == b'E')
            && bytes[i + 3] == b'-';
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();

        if is_cve_prefix
            && prev_ok
            && bytes[i + 4..i + 8].iter().all(u8::is_ascii_digit)
            && bytes[i + 8] == b'-'
        {
            let mut end = i + 9;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let num_digits = end - (i + 9);
            let next_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if num_digits >= 4 && next_ok {
                let year = &tok[i + 4..i + 8];
                let num = &tok[i + 9..end];
                push_unique(format!("CVE-{year}-{num}"), seen, out);
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_token_indicator(
    raw_tok: &str,
    had_defang_dot: bool,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    if out.len() >= MAX_EXTRACTED_IOCS {
        return;
    }
    if let Some(url_str) = find_url_slice(raw_tok) {
        let trimmed_url = trim_outer_url_punctuation(url_str);
        if let Ok(parsed) = Url::parse(trimmed_url) {
            extract_from_parsed_url(&parsed, seen, out);
            return;
        }
    }

    let mut cand = trim_token_punctuation(raw_tok);
    if cand.is_empty() {
        return;
    }
    cand = strip_known_prefix(cand);
    if cand.is_empty() {
        return;
    }

    if cand.len() == 64 && is_strict_file_hash(cand) {
        push_unique(cand.to_ascii_lowercase(), seen, out);
        return;
    }

    if let Some(v4) = parse_ipv4_maybe_port(cand) {
        push_public_ip(IpAddr::V4(v4), seen, out);
        return;
    }

    if let Some(v6) = parse_ipv6_maybe_bracketed_port(cand) {
        push_public_ip(IpAddr::V6(v6), seen, out);
        return;
    }

    // Bare or defanged host/domain (reject filesystem paths like `/var/log/a.log` or `./foo.rs`)
    if cand.starts_with('/') || cand.starts_with("./") || cand.starts_with("../") {
        return;
    }
    let before_slash = cand.split('/').next().unwrap_or(cand);
    let host_candidate = strip_optional_port(before_slash)
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if let Some(v4) = parse_ipv4_maybe_port(&host_candidate) {
        push_public_ip(IpAddr::V4(v4), seen, out);
        return;
    }

    if is_valid_ioc_domain(&host_candidate, had_defang_dot) {
        push_unique(host_candidate, seen, out);
    }
}

fn find_url_slice(tok: &str) -> Option<&str> {
    let trimmed = tok.trim_start_matches('[');
    if starts_with_http_scheme(trimmed) {
        return Some(trimmed);
    }
    if let Some((_, rhs)) = trimmed.split_once('=') {
        let rhs_trimmed = rhs.trim_start_matches(['"', '\'', '[']);
        if starts_with_http_scheme(rhs_trimmed) {
            return Some(rhs_trimmed);
        }
    }
    None
}

fn starts_with_http_scheme(s: &str) -> bool {
    (s.len() >= 7 && s[..7].eq_ignore_ascii_case("http://"))
        || (s.len() >= 8 && s[..8].eq_ignore_ascii_case("https://"))
}

fn trim_outer_url_punctuation(url_str: &str) -> &str {
    url_str.trim_end_matches(['.', '!', '?', ']', ')'])
}

fn extract_from_parsed_url(parsed: &Url, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    match parsed.host() {
        Some(Host::Ipv4(v4)) => push_public_ip(IpAddr::V4(v4), seen, out),
        Some(Host::Ipv6(v6)) => push_public_ip(IpAddr::V6(v6), seen, out),
        Some(Host::Domain(dom)) => {
            let norm = dom.trim_end_matches('.').to_ascii_lowercase();
            if is_valid_ioc_domain(&norm, true) {
                push_unique(norm, seen, out);
            }
        }
        None => {}
    }
}

fn trim_token_punctuation(tok: &str) -> &str {
    let trimmed = tok.trim_matches(|c: char| matches!(c, '.' | '!' | '?' | '*'));
    if parse_ipv6_maybe_bracketed_port(trimmed).is_some() {
        return trimmed;
    }
    trimmed.trim_matches(|c: char| matches!(c, '[' | ']' | ':'))
}

fn strip_known_prefix(tok: &str) -> &str {
    for prefix in KNOWN_INDICATOR_PREFIXES {
        if tok.len() > prefix.len() && tok[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return &tok[prefix.len()..];
        }
    }
    tok
}

fn parse_ipv4_maybe_port(cand: &str) -> Option<Ipv4Addr> {
    if let Ok(v4) = cand.parse::<Ipv4Addr>() {
        return Some(v4);
    }
    let (host, port) = cand.rsplit_once(':')?;
    if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok() {
        return host.parse::<Ipv4Addr>().ok();
    }
    None
}

fn parse_ipv6_maybe_bracketed_port(cand: &str) -> Option<Ipv6Addr> {
    if let Some(rest) = cand.strip_prefix('[') {
        let (addr_part, after) = rest.split_once(']')?;
        if after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok())
        {
            return addr_part.parse::<Ipv6Addr>().ok();
        }
        return None;
    }
    cand.parse::<Ipv6Addr>().ok()
}

fn strip_optional_port(cand: &str) -> &str {
    if let Some((host, port)) = cand.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
    {
        return host;
    }
    cand
}

fn push_public_ip(ip: IpAddr, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let normalized = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    if validate_egress_ip(normalized).is_ok() {
        push_unique(normalized.to_string(), seen, out);
    }
}

fn is_valid_ioc_domain(domain: &str, from_url_or_defanged: bool) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    if domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }

    let tld = labels[labels.len() - 1];
    if !(2..=24).contains(&tld.len()) || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    if NON_IOC_RESERVED_TLDS.contains(&tld) {
        return false;
    }
    if !from_url_or_defanged && NON_IOC_FILE_EXTENSIONS.contains(&tld) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_iocs_handles_cves_ips_hashes_and_defanged_urls() {
        let sha = "DEADBEEF".repeat(8);
        let input = format!(
            "Observed cve-2026-1001 and (CVE-2025-99999) from 203.0.113.10, \
             198[.]51[.]100[.]25:443, [2001:db8::9]:8443, hxxp[s]://C2[.]Bad-Actor[.]ORG/a, \
             hash:{sha}; ignore 127.0.0.1 10.1.2.3 192.168.1.1 ::1 fe80::1 fd00:ec2::254 \
             ::ffff:169.254.169.254 README.md /tmp/run.py"
        );
        let got = extract_iocs(&input);
        assert_eq!(
            got,
            vec![
                "CVE-2026-1001".to_owned(),
                "CVE-2025-99999".to_owned(),
                "203.0.113.10".to_owned(),
                "198.51.100.25".to_owned(),
                "2001:db8::9".to_owned(),
                "c2.bad-actor.org".to_owned(),
                sha.to_ascii_lowercase(),
            ]
        );
    }
}
