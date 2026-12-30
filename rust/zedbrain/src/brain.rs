//! App-brain logic moved from Kotlin (shared/commonMain) to Rust.
//!
//! Each operation mirrors the previous Kotlin implementation exactly
//! (same inputs, same outputs) so behaviour does not change; Kotlin
//! keeps a fallback for desktop where the native library is absent.
//! Wire format is plain text: `key=value` lines or raw text, matching
//! the existing Aether environment bridge.

use std::collections::BTreeMap;

pub fn parse_kv(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn flag(map: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(map.get(key).map(|s| s.as_str()), Some("1") | Some("true"))
}

// ---------- engine selection (StartPlanner.engineKindOf) ----------

pub fn engine_kind(input: &str) -> String {
    let m = parse_kv(input);
    let kind = if flag(&m, "geph") {
        "geph"
    } else if flag(&m, "crossChain") {
        "cross_chain"
    } else if flag(&m, "psiphon") {
        "psiphon"
    } else if flag(&m, "aether") {
        "aether"
    } else if flag(&m, "dnsTunnel") {
        "dns_tunnel"
    } else if flag(&m, "masterDns") {
        "master_dns"
    } else if flag(&m, "openConnect") {
        "openconnect"
    } else if flag(&m, "ikev2") {
        "ikev2"
    } else if flag(&m, "tor") {
        "tor"
    } else if flag(&m, "ssh") {
        "ssh"
    } else if flag(&m, "sniSpoof") {
        "sni_spoof"
    } else if flag(&m, "singBox") {
        "sing_box"
    } else {
        "xray"
    };
    kind.to_string()
}

/// proxyOnly decision from StartPlanner.plan: runMode + engine kind.
pub fn proxy_only(input: &str) -> String {
    if input.lines().filter(|l| l.trim_start().starts_with("kind=")).count() > 1 {
        return "0".into();
    }
    let m = parse_kv(input);
    let kind = m.get("kind").map(|s| s.as_str()).unwrap_or("");
    // Exact Kotlin mirror (StartPlanner PROXY_ENGINES + xray).
    // sing_box/sni_spoof/openconnect/cross_chain must NOT be
    // proxy-only: that path skips the Private-DNS gate and then
    // resets to TUN, which could let manual DoT bypass the tunnel.
    let proxy_engines = [
        "xray", "psiphon", "geph", "aether", "dns_tunnel", "master_dns", "tor", "ssh",
    ];
    let yes = flag(&m, "allowProxyOnly")
        && m.get("runMode").map(|s| s.as_str()) == Some("ProxyOnly")
        && proxy_engines.contains(&kind);
    if yes { "1".into() } else { "0".into() }
}

// ---------- base64 / percent decoding (ConfigParser helpers) ----------

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
        .collect();
    if cleaned.is_empty() || cleaned.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    for chunk in cleaned.chunks(4) {
        let mut vals = [0u32; 4];
        for (i, c) in chunk.iter().enumerate() {
            vals[i] = b64_val(*c)?;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub fn base64_decode_utf8(input: &str) -> Option<String> {
    let bytes = base64_decode(input.trim())?;
    String::from_utf8(bytes).ok()
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- link classification (ConfigParser.isSupportedLink) ----------

fn scheme_of(link: &str) -> String {
    let t = link.trim();
    match t.find("://") {
        Some(i) => t[..i].to_lowercase(),
        None => String::new(),
    }
}

fn protocol_scheme(scheme: &str) -> bool {
    matches!(
        scheme,
        "vless" | "vmess" | "trojan" | "ss" | "shadowsocks" | "socks" | "socks5" | "socks4"
            | "socks4a" | "http" | "https" | "wireguard" | "wg" | "awg" | "amneziawg"
            | "hysteria" | "hysteria2" | "hy2" | "masque"
    )
}

fn singbox_handles(link: &str) -> bool {
    let scheme = scheme_of(link);
    const SCHEMES: &[&str] = &[
        "tuic", "anytls", "hysteria", "naive+https", "naive+quic", "socks4", "socks4a",
        "snell", "sudoku", "juicity", "shadowquic", "mierus", "tt",
    ];
    if !SCHEMES.contains(&scheme.as_str()) {
        return false;
    }
    if scheme == "hysteria" {
        // Hysteria1 form: no userinfo, carries auth/obfs/upmbps params.
        let rest = link.trim().split("://").nth(1).unwrap_or("");
        let authority = rest.split(['?', '#', '/']).next().unwrap_or("");
        if authority.contains('@') {
            return false;
        }
        let query = rest.split('?').nth(1).unwrap_or("").split('#').next().unwrap_or("");
        let keys: Vec<&str> = query
            .split('&')
            .filter_map(|p| p.split('=').next())
            .collect();
        return keys.iter().any(|k| {
            matches!(*k, "auth" | "obfsParam" | "upmbps" | "protocol" | "peer")
        });
    }
    true
}

pub fn is_supported_link(link: &str) -> bool {
    protocol_scheme(&scheme_of(link)) || singbox_handles(link)
}

/// SubscriptionParser.extractLinks: direct lines first, else base64 body.
pub fn subscription_links(body: &str) -> Vec<String> {
    fn split_lines(text: &str) -> Vec<String> {
        text.lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && is_supported_link(l))
            .collect()
    }
    let direct = split_lines(body);
    if !direct.is_empty() {
        return direct;
    }
    match base64_decode_utf8(body.trim()) {
        Some(decoded) => split_lines(&decoded),
        None => Vec::new(),
    }
}

// ---------- server identity (ServerIdentity.link) ----------

fn decoded_text(value: &str) -> Option<String> {
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
    {
        return None;
    }
    let text = base64_decode_utf8(value)?;
    if text.is_empty() || text.chars().any(|c| c.is_control()) || text.contains('\u{fffd}') {
        return None;
    }
    Some(text)
}

fn identity_authority(scheme: &str, value: &str) -> String {
    match value.rfind('@') {
        None => {
            if scheme == "ss" {
                if let Some(d) = decoded_text(value) {
                    if d.contains('@') {
                        return identity_authority(scheme, &d);
                    }
                }
            }
            value.to_lowercase()
        }
        Some(at) => {
            let mut user = percent_decode(&value[..at]);
            if matches!(scheme, "ss" | "socks" | "http" | "https") {
                if let Some(d) = decoded_text(&user) {
                    if d.contains(':') {
                        user = d;
                    }
                }
            }
            format!("{}@{}", user, value[at + 1..].to_lowercase())
        }
    }
}

/// Flat vmess JSON identity: sorted fields minus remark/version keys.
fn vmess_identity(rest: &str) -> Option<String> {
    let text = decoded_text(rest.trim())?;
    // Minimal flat-object scan: "key":"value" / "key":number pairs.
    let bytes = text.as_bytes();
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    let read_string = |bytes: &[u8], start: usize| -> Option<(String, usize)> {
        if bytes.get(start) != Some(&b'"') {
            return None;
        }
        let mut out = String::new();
        let mut j = start + 1;
        while j < bytes.len() {
            match bytes[j] {
                b'\\' if j + 1 < bytes.len() => {
                    match bytes[j + 1] {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'u' if j + 5 < bytes.len() => {
                            let hex = std::str::from_utf8(&bytes[j + 2..j + 6]).ok()?;
                            let code = u32::from_str_radix(hex, 16).ok()?;
                            out.push(char::from_u32(code)?);
                            j += 4;
                        }
                        c => out.push(c as char),
                    }
                    j += 2;
                }
                b'"' => return Some((out, j + 1)),
                _ => {
                    // copy one UTF-8 char
                    let s = std::str::from_utf8(&bytes[j..]).ok()?;
                    let ch = s.chars().next()?;
                    out.push(ch);
                    j += ch.len_utf8();
                }
            }
        }
        None
    };
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((key, after_key)) = read_string(bytes, i) {
                let mut j = after_key;
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b':') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    if let Some((value, after_value)) = read_string(bytes, j) {
                        fields.push((key, value));
                        i = after_value;
                        continue;
                    }
                } else {
                    // number / bool / null literal
                    let start = j;
                    while j < bytes.len() && !matches!(bytes[j], b',' | b'}' | b' ') {
                        j += 1;
                    }
                    if j > start {
                        fields.push((key, text[start..j].to_string()));
                        i = j;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    if fields.is_empty() {
        return None;
    }
    let mut kept: Vec<(String, String)> = fields
        .into_iter()
        .filter(|(k, _)| !matches!(k.to_lowercase().as_str(), "ps" | "remark" | "remarks" | "v"))
        .filter_map(|(k, v)| {
            let content = v.trim().to_string();
            if content.is_empty() {
                return None;
            }
            let name = k.to_lowercase();
            let value = if matches!(name.as_str(), "add" | "host" | "sni") {
                content.to_lowercase()
            } else {
                content
            };
            Some((name, value))
        })
        .filter(|(k, v)| !(k == "aid" && v == "0"))
        .collect();
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    let joined = kept
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    Some(format!("vmess://{joined}"))
}

pub fn link_identity(raw: &str) -> String {
    let trimmed = raw.trim();
    let cut = match trimmed.find("://") {
        Some(i) if i > 0 => i,
        _ => return trimmed.to_string(),
    };
    let raw_scheme = trimmed[..cut].to_lowercase();
    let scheme = match raw_scheme.as_str() {
        "hy2" => "hysteria2".to_string(),
        "socks5" => "socks".to_string(),
        "wg" => "wireguard".to_string(),
        _ => raw_scheme,
    };
    let rest_full = &trimmed[cut + 3..];
    let rest = rest_full.split('#').next().unwrap_or("");
    if scheme == "vmess" {
        if let Some(id) = vmess_identity(rest) {
            return id;
        }
    }
    let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut params: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.trim().is_empty())
        .map(|p| {
            let (k, v) = match p.split_once('=') {
                Some((k, v)) => (k, v),
                None => (p, ""),
            };
            (percent_decode(k).to_lowercase(), percent_decode(v))
        })
        .filter(|(k, v)| {
            !v.is_empty()
                && !matches!(k.as_str(), "remark" | "remarks")
                && !matches!(
                    format!("{k}={}", v.to_lowercase()).as_str(),
                    "encryption=none" | "headertype=none" | "security=none" | "type=tcp"
                )
        })
        .collect();
    params.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let authority_raw = rest.split('?').next().unwrap_or("").trim_end_matches('/');
    let authority = identity_authority(&scheme, authority_raw);
    let params_joined = params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    if params_joined.is_empty() {
        format!("{scheme}://{authority}")
    } else {
        format!("{scheme}://{authority}?{params_joined}")
    }
}

// ---------- rule validation (RuleValidation) ----------

pub fn is_geo_domain(entry: &str) -> bool {
    ["geosite:", "ext:", "ext-domain:", "ext-site:"]
        .iter()
        .any(|p| entry.starts_with(p))
}

pub fn is_geo_ip(entry: &str) -> bool {
    let bare = entry.trim_start_matches('!');
    ["geoip:", "ext:", "ext-ip:"].iter().any(|p| bare.starts_with(p))
}

pub fn check_domain_entry(entry: &str) -> Option<&'static str> {
    let e = entry.trim();
    if e.is_empty() {
        return None;
    }
    if e.starts_with('!') {
        return Some("NegationInDomainField");
    }
    if e.starts_with("geoip:") || e.starts_with("ext-ip:") {
        return Some("GeoIpInDomainField");
    }
    if let Some(rest) = e.strip_prefix("dotless:") {
        if rest.contains('.') {
            return Some("DotlessWithDot");
        }
    }
    if let Some(pattern) = e.strip_prefix("regexp:") {
        if !regex_syntax_ok(pattern) {
            return Some("BadRegex");
        }
    }
    None
}

/// Conservative regex syntax check (balanced groups/classes/escapes),
/// mirroring "does it compile" for the patterns routing rules use.
fn regex_syntax_ok(pattern: &str) -> bool {
    let mut depth = 0i32;
    let mut in_class = false;
    let mut chars = pattern.chars().peekable();
    let mut prev_atom = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if chars.next().is_none() {
                    return false;
                }
                prev_atom = true;
            }
            '[' if !in_class => {
                in_class = true;
                if chars.peek() == Some(&'^') {
                    chars.next();
                }
                if chars.peek() == Some(&']') {
                    chars.next();
                }
            }
            ']' if in_class => {
                in_class = false;
                prev_atom = true;
            }
            '(' if !in_class => {
                depth += 1;
                prev_atom = false;
            }
            ')' if !in_class => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                prev_atom = true;
            }
            '*' | '+' | '?' if !in_class => {
                if !prev_atom {
                    return false;
                }
            }
            '{' if !in_class => {
                // {n} {n,} {n,m} quantifier or literal
                let mut body = String::new();
                let mut closed = false;
                for c2 in chars.by_ref() {
                    if c2 == '}' {
                        closed = true;
                        break;
                    }
                    body.push(c2);
                }
                if closed
                    && body
                        .split(',')
                        .all(|p| p.is_empty() || p.chars().all(|d| d.is_ascii_digit()))
                    && body.chars().any(|d| d.is_ascii_digit())
                {
                    if !prev_atom {
                        return false;
                    }
                } else {
                    prev_atom = true;
                }
            }
            _ => {
                if !in_class {
                    prev_atom = true;
                }
            }
        }
    }
    depth == 0 && !in_class
}

pub fn is_address_or_cidr(value: &str) -> bool {
    let (addr, mask_part) = match value.split_once('/') {
        Some((a, m)) => (a, Some(m)),
        None => (value, None),
    };
    if let Some(mask_str) = mask_part {
        // Kotlin: split("/", limit=2) keeps the rest, toIntOrNull fails on junk.
        let mask: i64 = match mask_str.parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let max = if addr.contains(':') { 128 } else { 32 };
        if !(0..=max).contains(&mask) {
            return false;
        }
    }
    if addr.contains(':') {
        return !addr.is_empty()
            && addr
                .chars()
                .all(|c| c.is_ascii_digit() || "abcdefABCDEF:.".contains(c));
    }
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.chars().all(|c| c.is_ascii_digit())
            && p.parse::<i64>().map(|v| (0..=255).contains(&v)).unwrap_or(false)
    })
}

pub fn check_ip_entry(entry: &str) -> Option<&'static str> {
    let e = entry.trim();
    if e.is_empty() {
        return None;
    }
    let bare = e.trim_start_matches('!');
    if bare.starts_with("geosite:") || bare.starts_with("ext-site:") || bare.starts_with("ext-domain:") {
        return Some("GeoSiteInIpField");
    }
    if ["geoip:", "ext:", "ext-ip:"].iter().any(|p| bare.starts_with(p)) {
        return None;
    }
    if bare.starts_with("domain:") || bare.starts_with("full:") || bare.starts_with("regexp:") {
        return Some("NotAnAddress");
    }
    if is_address_or_cidr(bare) {
        None
    } else {
        Some("NotAnAddress")
    }
}

pub fn is_valid_port(port: &str) -> bool {
    let p = port.trim();
    if p.is_empty() {
        return true;
    }
    p.split(',').all(|part| {
        let t = part.trim();
        if t.is_empty() {
            return false;
        }
        if t.starts_with("env:") {
            return true;
        }
        if t.contains('-') {
            let mut it = t.splitn(2, '-');
            let from = it.next().unwrap_or("").trim().parse::<i64>();
            let to = it.next().unwrap_or("").trim().parse::<i64>();
            match (from, to) {
                (Ok(f), Ok(e)) => (0..=65535).contains(&f) && (0..=65535).contains(&e) && f <= e,
                _ => false,
            }
        } else {
            t.parse::<i64>().map(|v| (0..=65535).contains(&v)).unwrap_or(false)
        }
    })
}

// ---------- connection fault classification ----------

pub fn classify_fault(raw: &str) -> &'static str {
    let text = raw.trim();
    if text.is_empty() {
        return "Unknown";
    }
    let lower = text.to_lowercase();
    const RULES: &[(&str, &[&str])] = &[
        ("ServerKeyChanged", &["the server's ssh key changed"]),
        ("ServerKeyMismatch", &["the server's ssh key does not match its fingerprint"]),
        ("PortBusy", &["address already in use", "failed to listen", "eaddrinuse", "only one usage of each socket address"]),
        ("Config", &["config error", "failed to parse json config", "failed to parse config", "failed to load config", "failed to build conf", "failed to build outbound", "failed to build inbound", "failed to build stream settings", "json: cannot unmarshal", "unknown field"]),
        ("Reality", &["reality"]),
        ("Certificate", &["x509:", "certificate signed by unknown authority", "certificate is not valid", "certificate has expired", "certificate is valid for"]),
        ("TlsHandshake", &["tls: handshake failure", "remote error: tls", "tls: first record does not look like", "tls: bad certificate", "handshake failure"]),
        ("Auth", &["invalid user", "authentication failed", "auth failed", "permission denied", "unauthorized", "status code 401", "status code 403", "wrong password", "invalid password", "bad password"]),
        ("Transport", &["websocket: bad handshake", "bad handshake", "status code 404", "http2: ", "grpc: ", "unexpected status", "protocol error"]),
        ("DnsFailed", &["no such host", "server misbehaving", "lookup "]),
        ("Timeout", &["context deadline exceeded", "i/o timeout", "timed out", "timeout", "deadline exceeded"]),
        ("Refused", &["connection refused"]),
        ("Reset", &["connection reset", "broken pipe", "reset by peer", "forcibly closed"]),
        ("Unreachable", &["no route to host", "network is unreachable", "host is unreachable", "network unreachable"]),
        ("ServerClosed", &["unexpected eof", "eof"]),
    ];
    for (cause, needles) in RULES {
        if needles.iter().any(|n| fault_matches(&lower, n)) {
            return cause;
        }
    }
    "Unknown"
}

fn fault_matches(haystack: &str, needle: &str) -> bool {
    if needle != "eof" {
        return haystack.contains(needle);
    }
    let bytes = haystack.as_bytes();
    let mut from = 0;
    while let Some(pos) = haystack[from..].find("eof") {
        let at = from + pos;
        let before = if at == 0 { b' ' } else { bytes[at - 1] };
        let after = if at + 3 >= bytes.len() { b' ' } else { bytes[at + 3] };
        if !before.is_ascii_alphanumeric() && !after.is_ascii_alphanumeric() {
            return true;
        }
        from = at + 1;
    }
    false
}

// ---------- MTU overhead (MtuOverheads.of) ----------

pub fn mtu_overhead(input: &str) -> String {
    let m = parse_kv(input);
    let protocol = m.get("protocol").map(|s| s.to_lowercase()).unwrap_or_default();
    let network = m.get("network").map(|s| s.to_lowercase()).unwrap_or_else(|| "tcp".into());
    let tls = flag(&m, "tls");
    let ipv6 = flag(&m, "ipv6");
    let mut parts: Vec<(&str, i64)> = vec![if ipv6 { ("IPv6", 40) } else { ("IPv4", 20) }];
    match protocol.as_str() {
        "wireguard" | "amneziawg" => {
            parts.push(("UDP", 8));
            parts.push(("WireGuard", 32));
        }
        "hysteria" | "masque" => {
            parts.push(("UDP", 8));
            parts.push(("QUIC", 29));
        }
        _ => {
            if network == "quic" {
                parts.push(("UDP", 8));
                parts.push(("QUIC", 29));
            } else if network == "kcp" || network == "mkcp" {
                parts.push(("UDP", 8));
                parts.push(("mKCP", 24));
            } else {
                parts.push(("TCP", 32));
                if tls {
                    parts.push(("TLS", 21));
                }
                match network.as_str() {
                    "ws" | "websocket" | "httpupgrade" => parts.push(("WebSocket", 8)),
                    "grpc" | "gun" => parts.push(("gRPC", 14)),
                    "xhttp" | "splithttp" => parts.push(("XHTTP", 9)),
                    _ => {}
                }
            }
            match protocol.as_str() {
                "shadowsocks" => parts.push(("Shadowsocks", 34)),
                "vmess" => parts.push(("VMess", 18)),
                _ => {}
            }
        }
    }
    let total: i64 = parts.iter().map(|p| p.1).sum();
    let mut out = format!("total={total}");
    for (name, bytes) in parts {
        out.push_str(&format!("\n{name}={bytes}"));
    }
    out
}

// ---------- local ports + DNS policy (LocalPorts, SettingsBridge) ----------

fn is_internal_port(port: i64) -> bool {
    matches!(port, 10808 | 10809 | 10811 | 10817 | 10820 | 10821 | 10830 | 10831 | 9250 | 10890)
        || (10840..=10849).contains(&port)
        || (10850..=10859).contains(&port)
        || (10860..=10869).contains(&port)
        || (10870..=10879).contains(&port)
}

pub fn local_proxy_port(requested: i64) -> i64 {
    if requested == 10808
        || ((1024..=65534).contains(&requested)
            && !is_internal_port(requested)
            && !is_internal_port(requested + 1))
    {
        requested
    } else {
        10808
    }
}

pub fn lan_socks_port(requested: i64) -> i64 {
    if (1024..=65534).contains(&requested)
        && !is_internal_port(requested)
        && !is_internal_port(requested + 1)
    {
        requested
    } else {
        10880
    }
}

/// effectiveLocalProxyPort + effectiveLanSocksPort + engineRemoteDns.
pub fn settings_policy(input: &str) -> String {
    let m = parse_kv(input);
    let lan = lan_socks_port(m.get("socksPort").and_then(|v| v.parse().ok()).unwrap_or(10880));
    let local_req = m.get("localProxyPort").and_then(|v| v.parse().ok()).unwrap_or(10808);
    let local_candidate = local_proxy_port(local_req);
    let local = if local_candidate != lan && local_candidate + 1 != lan {
        local_candidate
    } else {
        10808
    };
    let primary = m.get("remoteDnsPrimary").map(|s| s.trim().to_string()).unwrap_or_default();
    let dns = if m.get("remoteDnsMode").map(|s| s.as_str()) == Some("custom") && !primary.is_empty() {
        primary
    } else {
        "8.8.8.8".to_string()
    };
    format!("effectiveLanSocksPort={lan}\neffectiveLocalProxyPort={local}\nengineRemoteDns={dns}")
}

/// Routing flags for BuildOptions: bypassLan / bypassIran / fakeDns.
pub fn routing_flags(input: &str) -> String {
    let m = parse_kv(input);
    let mode = m.get("routingMode").map(|s| s.as_str()).unwrap_or("");
    let bypass_lan = matches!(mode, "BypassLan" | "BypassLanAndIran");
    let bypass_iran = matches!(mode, "BypassIran" | "BypassLanAndIran");
    let fake_dns = flag(&m, "localDnsEnabled") && flag(&m, "fakeDnsEnabled");
    format!(
        "bypassLan={}\nbypassIran={}\nfakeDns={}",
        bypass_lan as u8, bypass_iran as u8, fake_dns as u8
    )
}

/// Split a custom-rules text block into trimmed non-comment entries.
pub fn rule_list(input: &str) -> String {
    input
        .split(['\n', ','])
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------- AutoSelect state mapping + best member ----------

pub fn autoselect_map(input: &str) -> String {
    let m = parse_kv(input);
    let phase = match m.get("state").map(|s| s.as_str()) {
        Some("ok") => "Ok",
        Some("degraded") => "Degraded",
        Some("down") => "Down",
        Some("idle") => "Idle",
        _ => "Starting",
    };
    let health = match m.get("memberState").map(|s| s.as_str()) {
        Some("alive") => "Alive",
        Some("suspect") => "Suspect",
        Some("dead") => "Dead",
        _ => "Unknown",
    };
    let reason = match m.get("reason").map(|s| s.as_str()) {
        Some("failover") => "Failover",
        Some("faster") => "Faster",
        Some("pinned") => "Pinned",
        Some("recovered") => "Recovered",
        _ => "Startup",
    };
    format!("phase={phase}\nhealth={health}\nreason={reason}")
}

/// Pick the best member: alive first, then lowest score, then delay.
/// Input lines: tag|state|score|delayMs|failRatio
pub fn autoselect_best(input: &str) -> String {
    let mut best: Option<(i64, f64, i64, String)> = None;
    for line in input.lines() {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 5 {
            continue;
        }
        let state_rank = match f[1] {
            "alive" => 0,
            "suspect" => 1,
            "unknown" => 2,
            _ => 3,
        };
        let score: f64 = f[2].parse().unwrap_or(-1.0);
        let delay: i64 = f[3].parse().unwrap_or(-1);
        let fail: f64 = f[4].parse().unwrap_or(0.0);
        let eff_score = if score < 0.0 { f64::MAX } else { score + fail * 1000.0 };
        let eff_delay = if delay < 0 { i64::MAX } else { delay };
        let cand = (state_rank, eff_score, eff_delay, f[0].to_string());
        if best.as_ref().map(|b| cand < *b).unwrap_or(true) {
            best = Some(cand);
        }
    }
    best.map(|b| b.3).unwrap_or_default()
}

// ---------- traffic / duration formatting (stats) ----------

pub fn format_bytes(bytes: i64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes.max(0) as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes.max(0), UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn format_duration(total_seconds: i64) -> String {
    let s = total_seconds.max(0);
    let (h, m, sec) = (s / 3600, (s % 3600) / 60, s % 60);
    if h > 0 {
        format!("{h:02}:{m:02}:{sec:02}")
    } else {
        format!("{m:02}:{sec:02}")
    }
}

// ---------- dispatch ----------

pub fn brain_call(op: &str, input: &str) -> Option<String> {
    if op.len() > 128 || input.len() > 16 * 1024 * 1024 { return None; }
    Some(match op {
        "engine_kind" => engine_kind(input),
        "proxy_only" => proxy_only(input),
        "supported_link" => if is_supported_link(input) { "1".into() } else { "0".into() },
        "subscription_links" => subscription_links(input).join("\n"),
        "link_identity" => link_identity(input),
        "percent_decode" => percent_decode(input),
        "base64_decode_utf8" => base64_decode_utf8(input)?,
        "rule_domain" => check_domain_entry(input).unwrap_or("").to_string(),
        "rule_ip" => check_ip_entry(input).unwrap_or("").to_string(),
        "valid_port" => if is_valid_port(input) { "1".into() } else { "0".into() },
        "is_geo_domain" => if is_geo_domain(input) { "1".into() } else { "0".into() },
        "is_geo_ip" => if is_geo_ip(input) { "1".into() } else { "0".into() },
        "address_cidr" => if is_address_or_cidr(input.trim()) { "1".into() } else { "0".into() },
        "fault_classify" => classify_fault(input).to_string(),
        "mtu_overhead" => mtu_overhead(input),
        "settings_policy" => settings_policy(input),
        "routing_flags" => routing_flags(input),
        "rule_list" => rule_list(input),
        "autoselect_map" => autoselect_map(input),
        "autoselect_best" => autoselect_best(input),
        "wg_conf_like" => {
            let mut iface = false;
            let mut peer = false;
            for line in input.lines() {
                match line.trim().trim_matches('\u{feff}').to_lowercase().as_str() {
                    "[interface]" => iface = true,
                    "[peer]" => peer = true,
                    _ => {}
                }
            }
            if iface && peer { "1".into() } else { "0".into() }
        }
        "wg_conf_name" => {
            let mut name = String::new();
            for line in input.lines() {
                let t = line.trim().trim_matches('\u{feff}');
                if t.starts_with('#') || t.starts_with(';') {
                    let body = t[1..].trim();
                    if let Some(sep) = body.find(['=', ':']) {
                        if sep > 0 && body[..sep].trim().eq_ignore_ascii_case("name") {
                            let v = body[sep + 1..].trim();
                            if !v.is_empty() {
                                name = v.to_string();
                                break;
                            }
                        }
                    }
                }
            }
            name
        }
        "format_bytes" => format_bytes(input.trim().parse().ok()?),
        "format_duration" => format_duration(input.trim().parse().ok()?),
        "psiphon_config" => psiphon_config(input)?,
        "geph_config" => geph_config(input)?,
        "dns_tunnel_config" => dns_tunnel_config(input)?,
        "master_dns_toml" => master_dns_toml(input)?,
        "master_dns_resolvers" => master_dns_resolvers(input),
        "master_dns_invalid_resolvers" => master_dns_invalid_resolvers(input),
        "master_dns_numeric_resolver" => if master_dns_is_numeric_resolver(input) { "1".into() } else { "0".into() },
        "awg_from" => awg_from(input),
        "awg_canonical_key" => awg_canonical_key(input).unwrap_or("").to_string(),
        "deep_link_parse" => deep_link_parse(input),
        "tor_config_build" => tor_config_build(input)?,
        "snowflake_bridge_lines" => snowflake_bridge_lines_op(input)?,
        "openconnect_profile" => openconnect_profile(input)?,
        "ikev2_profile" => ikev2_profile(input)?,
        "custom_looks_like" => if custom_looks_like(input) { "1".into() } else { "0".into() },
        "custom_inspect" => custom_inspect_wire(input),
        "custom_label" => custom_label(unframe_one(input)?.as_deref()),
        "custom_serverless" => if custom_is_serverless(input) { "1".into() } else { "0".into() },
        "custom_tcp_probeable" => if custom_tcp_probeable(input) { "1".into() } else { "0".into() },
        "archive_is_zip" => archive_is_zip_wire(input)?,
        "archive_entries" => archive_entries_wire(input)?,
        "archive_entry_meta" => {
            let mut out = format!("{}\n", archive_entry_is_ovpn(input) as u8);
            frame_field(&mut out, Some(&archive_entry_base_name(input)));
            out
        }
        "config_parse" => config_parse_op(input)?,
        "config_parse_wg_conf" => config_parse_wg_conf_op(input)?,
        "config_parse_link" => config_parse_link_op(input)?,
        "config_keepalive" => config_keepalive_op(input)?,
        "config_wg_conf_name" => config_wg_conf_name_op(input)?,
        "config_wg_conf_like" => if cp_wg_conf_like(input) { "1".into() } else { "0".into() },
        "config_percent_decode" => config_percent_decode_op(input)?,
        "config_base64_decode_utf8" => config_base64_decode_utf8_op(input)?,
        "ovpn_looks_like" => ovpn_looks_like_op(input)?,
        "ovpn_inspect" => ovpn_inspect_op(input)?,
        "ovpn_fragment" => ovpn_fragment_op(input)?,
        "singbox_prepare_device" => singbox_prepare_device_op(input)?,
        "singbox_prepare_desktop" => singbox_prepare_desktop_op(input)?,
        "singbox_guard_device" => singbox_guard_device_op(input)?,
        "singbox_local_port" => singbox_local_port_op(input)?,
        "log_clean" => log_clean_op(input)?,
        "log_level_in" => log_level_in_op(input)?,
        "log_source_of_tag" => log_source_of_tag_op(input)?,
        "xray_json" => xray_json_op(input)?,
        "subscription_used" => subscription_used_op(input)?,
        "subscription_is_geph" => subscription_is_geph_op(input),
        "share_link_build" => share_link_build_op(input)?,
        "share_link_enc" => share_link_enc_op(input)?,
        "perapp_routing" => perapp_routing_op(input)?,
        _ => return crate::migration67_dispatch::dispatch(op, input),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_kind_priority() {
        assert_eq!(engine_kind("aether=1"), "aether");
        assert_eq!(engine_kind("crossChain=1\naether=1"), "cross_chain");
        assert_eq!(engine_kind("psiphon=1\naether=1"), "psiphon");
        assert_eq!(engine_kind("tor=1\nssh=1"), "tor");
        assert_eq!(engine_kind(""), "xray");
        assert_eq!(engine_kind("singBox=1"), "sing_box");
        assert_eq!(engine_kind("geph=1\ncrossChain=1"), "geph");
    }

    #[test]
    fn proxy_only_decision() {
        assert_eq!(proxy_only("allowProxyOnly=1\nrunMode=ProxyOnly\nkind=aether"), "1");
        assert_eq!(proxy_only("allowProxyOnly=1\nrunMode=Vpn\nkind=aether"), "0");
        assert_eq!(proxy_only("allowProxyOnly=0\nrunMode=ProxyOnly\nkind=xray"), "0");
        assert_eq!(proxy_only("allowProxyOnly=1\nrunMode=ProxyOnly\nkind=ikev2"), "0");
        assert_eq!(proxy_only("allowProxyOnly=1\nrunMode=ProxyOnly\nkind=geph"), "1");
        // 3.4.36: exact Kotlin set; these four are never proxy-only
        // (Private-DNS gate must not be skipped for them).
        for kind in ["sing_box", "sni_spoof", "openconnect", "cross_chain", "ikev2", "خراب", ""] {
            assert_eq!(
                proxy_only(&format!("allowProxyOnly=1\nrunMode=ProxyOnly\nkind={kind}")),
                "0",
                "kind={kind}"
            );
        }
        for kind in ["xray", "psiphon", "aether", "dns_tunnel", "master_dns", "tor", "ssh"] {
            assert_eq!(
                proxy_only(&format!("allowProxyOnly=1\nrunMode=ProxyOnly\nkind={kind}")),
                "1",
                "kind={kind}"
            );
        }
    }

    #[test]
    fn jni_input_guards() {
        assert!(brain_call("unknown_op_xyz", "").is_none());
        assert!(brain_call("log_clean", "!!!").is_none());
        assert!(brain_call("proxy_only", &"x".repeat(16 * 1024 * 1024 + 1)).is_none());
        // Injection attempt cannot turn a non-proxy engine proxy-only.
        assert_eq!(brain_call("proxy_only", "allowProxyOnly=1\nrunMode=ProxyOnly\nkind=ikev2\nkind=xray").as_deref(), Some("0"));
    }

    #[test]
    fn supported_links() {
        assert!(is_supported_link("vless://uuid@host:443#x"));
        assert!(is_supported_link("hy2://pass@host:443"));
        assert!(is_supported_link("tuic://uuid:pass@host:443"));
        assert!(is_supported_link("hysteria://host:443?auth=secret"));
        assert!(is_supported_link("hysteria://pass@host:443"));
        assert!(!is_supported_link("ftp://example.com/sub"));
        assert!(is_supported_link("https://user:pass@host:443"));
    }

    #[test]
    fn subscription_direct_and_base64() {
        let body = "vless://a@h:443#one\nnot a link\ntrojan://p@h2:443#two\n";
        assert_eq!(subscription_links(body).len(), 2);
        // base64 of "ss://abc@h:8388#x\n"
        let encoded = "c3M6Ly9hYmNAaDo4Mzg4I3gK";
        assert_eq!(subscription_links(encoded), vec!["ss://abc@h:8388#x".to_string()]);
        assert!(subscription_links("garbage!!!").is_empty());
    }

    #[test]
    fn identity_normalizes() {
        assert_eq!(
            link_identity("hy2://pass@EXAMPLE.com:443?security=none&sni=a.com#remark"),
            "hysteria2://pass@example.com:443?sni=a.com"
        );
        assert_eq!(
            link_identity("vless://uuid@host:443?type=tcp&encryption=none#x"),
            "vless://uuid@host:443"
        );
        // ss with base64 userinfo method:pass
        assert_eq!(
            link_identity("ss://YWVzLTI1Ni1nY206cGFzcw==@host:8388#x"),
            "ss://aes-256-gcm:pass@host:8388"
        );
    }

    #[test]
    fn identity_vmess() {
        // {"v":"2","ps":"name","add":"EXAMPLE.com","port":"443","id":"uuid","aid":"0","net":"ws"}
        let link = "vmess://eyJ2IjoiMiIsInBzIjoibmFtZSIsImFkZCI6IkVYQU1QTEUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoidXVpZCIsImFpZCI6IjAiLCJuZXQiOiJ3cyJ9";
        assert_eq!(
            link_identity(link),
            "vmess://add=example.com&id=uuid&net=ws&port=443"
        );
    }

    #[test]
    fn rule_validation_matches_kotlin() {
        assert_eq!(check_domain_entry("!example.com"), Some("NegationInDomainField"));
        assert_eq!(check_domain_entry("geoip:ir"), Some("GeoIpInDomainField"));
        assert_eq!(check_domain_entry("dotless:a.b"), Some("DotlessWithDot"));
        assert_eq!(check_domain_entry("regexp:([a-z"), Some("BadRegex"));
        assert_eq!(check_domain_entry("regexp:^.*\\.ir$"), None);
        assert_eq!(check_domain_entry("geosite:ir"), None);
        assert_eq!(check_ip_entry("geosite:ir"), Some("GeoSiteInIpField"));
        assert_eq!(check_ip_entry("geoip:ir"), None);
        assert_eq!(check_ip_entry("!10.0.0.0/8"), None);
        assert_eq!(check_ip_entry("999.1.1.1"), Some("NotAnAddress"));
        assert_eq!(check_ip_entry("2001:db8::1/64"), None);
        assert!(is_valid_port(""));
        assert!(is_valid_port("443,8000-9000,env:PORT"));
        assert!(!is_valid_port("70000"));
        assert!(!is_valid_port("9000-8000"));
    }

    #[test]
    fn fault_classification() {
        assert_eq!(classify_fault("dial tcp: i/o timeout"), "Timeout");
        assert_eq!(classify_fault("x509: certificate signed by unknown authority"), "Certificate");
        assert_eq!(classify_fault("REALITY: handshake failed"), "Reality");
        assert_eq!(classify_fault("unexpected EOF"), "ServerClosed");
        assert_eq!(classify_fault("something else"), "Unknown");
        assert_eq!(classify_fault(""), "Unknown");
    }

    #[test]
    fn mtu_totals() {
        let out = mtu_overhead("protocol=wireguard\nnetwork=udp\ntls=0\nipv6=0");
        assert!(out.starts_with("total=60"));
        let out = mtu_overhead("protocol=vmess\nnetwork=ws\ntls=1\nipv6=0");
        assert!(out.starts_with("total=99")); // 20+32+21+8+18
        let out = mtu_overhead("protocol=masque\nnetwork=quic\ntls=1\nipv6=1");
        assert!(out.starts_with("total=77")); // 40+8+29
    }

    #[test]
    fn settings_policy_ports_and_dns() {
        let out = settings_policy("socksPort=10880\nlocalProxyPort=10808\nremoteDnsMode=auto\nremoteDnsPrimary=1.1.1.1");
        assert!(out.contains("effectiveLocalProxyPort=10808"));
        assert!(out.contains("engineRemoteDns=8.8.8.8"));
        let out = settings_policy("socksPort=10820\nlocalProxyPort=12000\nremoteDnsMode=custom\nremoteDnsPrimary= 9.9.9.9 ");
        assert!(out.contains("effectiveLanSocksPort=10880")); // internal port rejected
        assert!(out.contains("effectiveLocalProxyPort=12000"));
        assert!(out.contains("engineRemoteDns=9.9.9.9"));
    }

    #[test]
    fn routing_and_rule_list() {
        let out = routing_flags("routingMode=BypassLanAndIran\nlocalDnsEnabled=1\nfakeDnsEnabled=1");
        assert_eq!(out, "bypassLan=1\nbypassIran=1\nfakeDns=1");
        assert_eq!(rule_list("a.com, b.com\n# comment\n\nc.com"), "a.com\nb.com\nc.com");
    }

    #[test]
    fn autoselect_mapping_and_best() {
        let out = autoselect_map("state=degraded\nmemberState=suspect\nreason=failover");
        assert_eq!(out, "phase=Degraded\nhealth=Suspect\nreason=Failover");
        let best = autoselect_best("a|dead|10|50|0\nb|alive|80|120|0\nc|alive|40|200|0");
        assert_eq!(best, "c");
    }

    #[test]
    fn formatting() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_duration(65), "01:05");
        assert_eq!(format_duration(3725), "01:02:05");
    }
}

pub fn psiphon_config(input: &str) -> Option<String> {
    let m = parse_kv(input);
    let data_dir = m.get("dataDir")?.clone();
    if !data_dir.starts_with('/') || data_dir.contains('\n') { return None; }
    let port = |k: &str| m.get(k).and_then(|v| v.parse::<u16>().ok()).filter(|p| *p >= 1024);
    let (socks, http) = (port("socksPort")?, port("httpPort")?);
    if socks == http { return None; }
    let workers = m.get("workers").and_then(|v| v.parse::<u32>().ok()).unwrap_or(12);
    let tunnels = m.get("tunnels").and_then(|v| v.parse::<u32>().ok()).unwrap_or(1);
    let mode = match m.get("mode").map(|s| s.trim()) { Some("cdn") => "cdn", Some("direct") => "direct", _ => "auto" };
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
    let arr = |items: &[&str]| items.iter().map(|x| format!("\"{}\"", esc(x))).collect::<Vec<_>>().join(",");
    let mut out = String::from("{");
    let mut first = true;
    let mut put = |out: &mut String, key: &str, raw: String| {
        if !first { out.push(','); } first = false;
        out.push_str(&format!("\"{}\":{}", key, raw));
    };
    put(&mut out, "PropagationChannelId", "\"FFFFFFFFFFFFFFFF\"".into());
    put(&mut out, "SponsorId", "\"FFFFFFFFFFFFFFFF\"".into());
    put(&mut out, "ClientVersion", "\"1\"".into());
    put(&mut out, "DataRootDirectory", format!("\"{}\"", esc(&data_dir)));
    put(&mut out, "LocalSocksProxyPort", socks.to_string());
    put(&mut out, "LocalHttpProxyPort", http.to_string());
    put(&mut out, "EmitDiagnosticNotices", "true".into());
    put(&mut out, "EmitDiagnosticNetworkParameters", "false".into());
    let region = m.get("country").map(|s| s.trim().to_ascii_uppercase()).unwrap_or_default();
    if !region.is_empty() { put(&mut out, "EgressRegion", format!("\"{}\"", esc(&region))); }
    put(&mut out, "RemoteServerListURLs", "[{\"URL\":\"aHR0cHM6Ly9zMy5hbWF6b25hd3MuY29tLy9wc2lwaG9uL3dlYi9tanI0LXAyM3ItcHV3bC9zZXJ2ZXJfbGlzdF9jb21wcmVzc2Vk\"}]".into());
    put(&mut out, "RemoteServerListSignaturePublicKey", "\"MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=\"".into());
    put(&mut out, "ServerEntrySignaturePublicKey", "\"sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=\"".into());
    put(&mut out, "InproxyTunnelProtocolPreferProbability", "0.0".into());
    put(&mut out, "InproxyTunnelProtocolSelectionProbability", "0.0".into());
    put(&mut out, "TunnelPoolSize", tunnels.to_string());
    put(&mut out, "ConnectionWorkerPoolSize", workers.to_string());
    let split = |k: &str| m.get(k).map(|s| s.split_whitespace().filter(|x| !x.is_empty()).map(|x| x.to_string()).collect::<Vec<_>>()).unwrap_or_default();
    if mode == "cdn" {
        let addresses = split("cdnIps");
        let names = split("cdnSni");
        if addresses.is_empty() {
            put(&mut out, "FrontedMeekCDNScanUseBuiltInSpec", "true".into());
        } else {
            let a: Vec<&str> = addresses.iter().map(|s| s.as_str()).collect();
            let mut spec = format!("{{\"IPCandidates\":[{}]", arr(&a));
            if !names.is_empty() { let n: Vec<&str> = names.iter().map(|s| s.as_str()).collect(); spec.push_str(&format!(",\"SNIServerNames\":[{}]", arr(&n))); }
            spec.push('}');
            put(&mut out, "FrontedMeekCDNScanSpec", spec);
        }
        let dial = if addresses.is_empty() { &names } else { &addresses };
        if !dial.is_empty() && !names.is_empty() {
            let d: Vec<&str> = dial.iter().map(|s| s.as_str()).collect();
            let n: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            put(&mut out, "FrontedMeekDialOverrides", format!("[{{\"OverrideID\":\"user\",\"MatchDialAddressRegexes\":[\".*\"],\"DialAddresses\":[{}],\"SNIServerName\":\"{}\",\"VerifyServerNames\":[{}]}}]", arr(&d), esc(&names[0]), arr(&n)));
        }
    }
    let limited = m.get("limitProtocols").filter(|s| !s.is_empty()).map(|s| s.split(',').filter(|x| !x.is_empty()).collect::<Vec<_>>());
    let protocols: Vec<&str> = if let Some(p) = limited { p } else if mode == "cdn" { vec!["FRONTED-MEEK-CDN-OSSH"] } else { vec!["SSH","OSSH","TLS-OSSH","UNFRONTED-MEEK-OSSH","UNFRONTED-MEEK-HTTPS-OSSH","UNFRONTED-MEEK-SESSION-TICKET-OSSH","QUIC-OSSH","SHADOWSOCKS-OSSH","FRONTED-MEEK-OSSH","FRONTED-MEEK-HTTP-OSSH","FRONTED-MEEK-QUIC-OSSH"] };
    put(&mut out, "LimitTunnelProtocols", format!("[{}]", arr(&protocols)));
    put(&mut out, "DisableTactics", "true".into());
    out.push('}');
    Some(out)
}

// ---------- Geph config builder (GephConfigBuilder.build) ----------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn geph_config(input: &str) -> Option<String> {
    let m = parse_kv(input);
    let control = m.get("controlUnixPath")?.clone();
    let cache = m.get("cachePath")?.clone();
    if control.is_empty() || cache.is_empty() { return None; }
    let socks: i64 = m.get("socksPort").and_then(|v| v.parse().ok()).unwrap_or(0);
    let http: i64 = m.get("httpPort").and_then(|v| v.parse().ok()).unwrap_or(0);
    let dry = flag(&m, "dryRun");
    let listen = |port: i64| if !dry && port > 0 {
        format!("\"127.0.0.1:{port}\"")
    } else { "null".to_string() };
    let hostname = m.get("exitHostname").map(|s| s.trim()).unwrap_or("");
    let country = m.get("exitCountry").map(|s| s.trim()).unwrap_or("");
    let city = m.get("exitCity").map(|s| s.trim()).unwrap_or("");
    let constraint = if !hostname.is_empty() {
        format!("{{\"hostname\":\"{}\"}}", json_escape(hostname))
    } else if !country.is_empty() && !city.is_empty() {
        format!("{{\"country_city\":[\"{}\",\"{}\"]}}",
            json_escape(&country.to_ascii_uppercase()), json_escape(city))
    } else if !country.is_empty() {
        format!("{{\"country\":\"{}\"}}", json_escape(&country.to_ascii_uppercase()))
    } else { "\"auto\"".to_string() };
    let secret = if dry { "" } else { m.get("secret").map(|s| s.trim()).unwrap_or("") };
    Some(format!(
        concat!(
            "{{\"socks5_listen\":{},\"http_proxy_listen\":{},\"pac_listen\":null,",
            "\"control_listen\":null,\"control_listen_unix\":\"{}\",",
            "\"exit_constraint\":{},\"allow_direct\":false,\"cache\":\"{}\",",
            "\"broker\":{{\"priority_race\":{{",
            "\"1500\":{{\"aws_lambda\":{{\"function_name\":\"geph-lambda-bouncer\",\"region\":\"us-east-1\",\"obfs_key\":\"855MJGAMB58MCPJBB97NADJ36D64WM2T:C4TN2M1H68VNMRVCCH57GDV2C5VN6V3RB8QMWP235D0P4RT2ACV7GVTRCHX3EC37\"}}}},",
            "\"1000\":{{\"fronted\":{{\"front\":\"https://gcore.com/\",\"host\":\"broker-gcore.geph.io\"}}}},",
            "\"0\":{{\"fronted\":{{\"front\":\"https://fonts.bunny.net/\",\"host\":\"geph-broker-d5ff98b7.b-cdn.net\"}}}},",
            "\"500\":{{\"fronted\":{{\"front\":\"https://www.cdn77.com/\",\"host\":\"1826209743.rsc.cdn77.org\"}}}}",
            "}}}},",
            "\"tunneled_broker\":{{\"direct\":\"https://broker.geph.io\"}},",
            "\"broker_keys\":{{\"master\":\"88c1d2d4197bed815b01a22cadfc6c35aa246dddb553682037a118aebfaa3954\",",
            "\"mizaru_free\":\"0558216cbab7a9c46f298f4c26e171add9af87d0694988b8a8fe52ee932aa754\",",
            "\"mizaru_plus\":\"cf6f58868c6d9459b3a63bc2bd86165631b3e916bad7f62b578cd9614e0bcb3b\",",
            "\"mizaru_bw\":\"3082010a0282010100d0ae53a794ea37bf2e100cb3a872177ec6c11e8375fdcbf92960ce0293465674eb1426a1841b7622a58979a5ff3f8aa2301a621545e9b90bb39d1a6bfda19d6ca1aae74a3192ddfd2b9558eb652c3c2c22f42bdde272852fb67d93cae5846213512c474bf799844aee019bf718f6fa64223be06364459fc8dec66796b141d450d730c4fffe1cac7df8f05591560afa44bcf274f6c0e2303b39c21ab09d19b459ee594512b8341f3d407c026e2509f42c6d89f82f6a3a36fd5c05ad423cd99ad39089403eb9122ea60ef6648afff65438e8e26ce41fa55b9b18741965c77a627bae947bd38fc345e9adab42d6c458f6e194e4232cfd3f04924d5a5e932fe769610203010001\"}},",
            "\"port_forward\":[],\"spoof_dns\":false,\"passthrough_china\":false,",
            "\"allow_lan\":false,\"dry_run\":{},\"credentials\":{{\"secret\":\"{}\"}},",
            "\"sess_metadata\":{{}},\"task_limit\":null}}"
        ),
        listen(socks), listen(http), json_escape(&control), constraint,
        json_escape(&cache), dry, json_escape(secret)
    ))
}

#[cfg(test)]
mod geph_tests {
    use super::*;

    #[test]
    fn geph_config_auto_and_dry_run() {
        let out = geph_config(
            "socksPort=1080\nhttpPort=8080\ncontrolUnixPath=/tmp/c.sock\ncachePath=/tmp/cache.db\nsecret= abc \ndryRun=0",
        ).unwrap();
        assert!(out.starts_with("{\"socks5_listen\":\"127.0.0.1:1080\",\"http_proxy_listen\":\"127.0.0.1:8080\",\"pac_listen\":null,\"control_listen\":null,\"control_listen_unix\":\"/tmp/c.sock\",\"exit_constraint\":\"auto\",\"allow_direct\":false,\"cache\":\"/tmp/cache.db\",\"broker\":{\"priority_race\":{\"1500\":"));
        assert!(out.ends_with("\"allow_lan\":false,\"dry_run\":false,\"credentials\":{\"secret\":\"abc\"},\"sess_metadata\":{},\"task_limit\":null}"));
        let dry = geph_config(
            "socksPort=1080\nhttpPort=8080\ncontrolUnixPath=/tmp/c.sock\ncachePath=/tmp/cache.db\nsecret=abc\ndryRun=1",
        ).unwrap();
        assert!(dry.starts_with("{\"socks5_listen\":null,\"http_proxy_listen\":null,"));
        assert!(dry.contains("\"dry_run\":true,\"credentials\":{\"secret\":\"\"}"));
    }

    #[test]
    fn geph_config_exit_constraints() {
        let base = "controlUnixPath=/c\ncachePath=/k\nsecret=s\n";
        assert!(geph_config(&format!("{base}exitHostname= exit1.example "))
            .unwrap().contains("\"exit_constraint\":{\"hostname\":\"exit1.example\"}"));
        assert!(geph_config(&format!("{base}exitCountry=us\nexitCity=nyc"))
            .unwrap().contains("\"exit_constraint\":{\"country_city\":[\"US\",\"nyc\"]}"));
        assert!(geph_config(&format!("{base}exitCountry=de"))
            .unwrap().contains("\"exit_constraint\":{\"country\":\"DE\"}"));
        assert!(geph_config("secret=s").is_none());
    }
}

// ---------- DNS tunnel config builder (DnsTunnelEngineConfig.build) ----------

pub fn dns_tunnel_config(input: &str) -> Option<String> {
    let m = parse_kv(input);
    let get = |k: &str| m.get(k).map(|s| s.as_str()).unwrap_or("");
    let int = |k: &str| get(k).parse::<i64>().ok();
    let vaydns = flag(&m, "isVaydns");
    let mut parts: Vec<String> = Vec::new();
    let put = |parts: &mut Vec<String>, key: &str, raw: String| {
        parts.push(format!("\"{}\":{}", key, raw));
    };
    let quoted = |v: &str| format!("\"{}\"", json_escape(v));
    put(&mut parts, "listen", quoted(get("listen")));
    put(&mut parts, "domain", quoted(get("domain").trim()));
    put(&mut parts, "serverKey", quoted(get("publicKey").trim()));
    let resolvers: Vec<String> = get("resolvers")
        .split(',')
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(quoted)
        .collect();
    put(&mut parts, "resolvers", format!("[{}]", resolvers.join(",")));
    put(&mut parts, "strategy", quoted(if get("resolverMode") == "roundrobin" { "rotate" } else { "all" }));
    put(&mut parts, "perQuery", int("rrSpreadCount")?.to_string());
    put(&mut parts, "wire", quoted(if !vaydns || flag(&m, "dnsttCompat") { "dnstt" } else { "vaydns" }));
    if !get("socksUser").is_empty() {
        put(&mut parts, "exitAuth", format!(
            "{{\"user\":{},\"pass\":{}}}", quoted(get("socksUser")), quoted(get("socksPass"))));
    }
    if flag(&m, "hasListenAuth") {
        put(&mut parts, "listenAuth", format!(
            "{{\"user\":{},\"pass\":{}}}", quoted(get("listenAuthUser")), quoted(get("listenAuthPass"))));
    }
    if flag(&m, "hasVia") {
        put(&mut parts, "via", format!(
            "{{\"address\":{},\"user\":{},\"pass\":{}}}",
            quoted(get("viaAddress")), quoted(get("viaUser")), quoted(get("viaPass"))));
    }
    if vaydns {
        put(&mut parts, "record", quoted(get("recordType")));
        if let Some(v) = int("maxQnameLen") {
            if v != 101 { put(&mut parts, "nameLimit", v.to_string()); }
        }
        if let Ok(rps) = get("rps").parse::<f64>() {
            if rps > 0.0 && rps.is_finite() {
                let raw = if rps.fract() == 0.0 && rps.abs() < 1e15 {
                    format!("{rps:.1}")
                } else {
                    let mut t = format!("{rps}");
                    if !t.contains('.') && !t.contains('e') { t.push_str(".0"); }
                    t
                };
                put(&mut parts, "queriesPerSecond", raw);
            }
        }
        for (field, key) in [
            ("idleTimeout", "idleSeconds"),
            ("keepalive", "keepaliveSeconds"),
            ("udpTimeout", "resolverTimeoutMs"),
            ("maxNumLabels", "labelLimit"),
            ("clientIdSize", "idBytes"),
        ] {
            if let Some(v) = int(field) {
                if v > 0 { put(&mut parts, key, v.to_string()); }
            }
        }
    } else {
        put(&mut parts, "authoritative", flag(&m, "authoritative").to_string());
        if let Some(v) = int("dnsPayloadSize") {
            if v > 0 { put(&mut parts, "payloadLimit", v.to_string()); }
        }
    }
    Some(format!("{{{}}}", parts.join(",")))
}

#[cfg(test)]
mod dns_tunnel_tests {
    use super::*;

    #[test]
    fn dns_tunnel_config_dnstt_matches_kotlin() {
        let out = dns_tunnel_config(
            "listen=127.0.0.1:1080\ndomain= example.com \npublicKey= abc \nresolvers=8.8.8.8, 1.1.1.1,,\nresolverMode=fanout\nrrSpreadCount=3\nisVaydns=0\ndnsttCompat=0\nauthoritative=1\ndnsPayloadSize=100",
        ).unwrap();
        assert_eq!(out, "{\"listen\":\"127.0.0.1:1080\",\"domain\":\"example.com\",\"serverKey\":\"abc\",\"resolvers\":[\"8.8.8.8\",\"1.1.1.1\"],\"strategy\":\"all\",\"perQuery\":3,\"wire\":\"dnstt\",\"authoritative\":true,\"payloadLimit\":100}");
    }

    #[test]
    fn dns_tunnel_config_vaydns_auth_via_and_limits() {
        let out = dns_tunnel_config(
            "listen=127.0.0.1:1080\ndomain=t.example\npublicKey=key\nresolvers=9.9.9.9\nresolverMode=roundrobin\nrrSpreadCount=2\nisVaydns=1\ndnsttCompat=0\nsocksUser=u\nsocksPass=p\nhasListenAuth=1\nlistenAuthUser=lu\nlistenAuthPass=lp\nhasVia=1\nviaAddress=127.0.0.1:9000\nviaUser=vu\nviaPass=vp\nrecordType=txt\nmaxQnameLen=80\nrps=2.5\nidleTimeout=30\nkeepalive=10\nudpTimeout=500\nmaxNumLabels=4\nclientIdSize=2",
        ).unwrap();
        assert_eq!(out, "{\"listen\":\"127.0.0.1:1080\",\"domain\":\"t.example\",\"serverKey\":\"key\",\"resolvers\":[\"9.9.9.9\"],\"strategy\":\"rotate\",\"perQuery\":2,\"wire\":\"vaydns\",\"exitAuth\":{\"user\":\"u\",\"pass\":\"p\"},\"listenAuth\":{\"user\":\"lu\",\"pass\":\"lp\"},\"via\":{\"address\":\"127.0.0.1:9000\",\"user\":\"vu\",\"pass\":\"vp\"},\"record\":\"txt\",\"nameLimit\":80,\"queriesPerSecond\":2.5,\"idleSeconds\":30,\"keepaliveSeconds\":10,\"resolverTimeoutMs\":500,\"labelLimit\":4,\"idBytes\":2}");
    }

    #[test]
    fn dns_tunnel_config_defaults_omitted() {
        let out = dns_tunnel_config(
            "listen=x\ndomain=d\npublicKey=k\nresolvers=\nresolverMode=fanout\nrrSpreadCount=3\nisVaydns=1\ndnsttCompat=1\nrecordType=a\nmaxQnameLen=101\nrps=0.0\nidleTimeout=0",
        ).unwrap();
        assert_eq!(out, "{\"listen\":\"x\",\"domain\":\"d\",\"serverKey\":\"k\",\"resolvers\":[],\"strategy\":\"all\",\"perQuery\":3,\"wire\":\"dnstt\",\"record\":\"a\"}");
        assert!(dns_tunnel_config("listen=x").is_none());
    }
}

// ---------- MasterDns config/profile logic (MasterDnsProfile) ----------

fn master_dns_split(raw: &str) -> Vec<String> {
    raw.split([',', '\n'])
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty() && !x.starts_with('#'))
        .collect()
}

pub fn master_dns_resolvers(raw: &str) -> String {
    master_dns_split(raw).join("\n")
}

fn master_dns_is_port(s: &str) -> bool {
    s.parse::<i64>().map(|v| (1..=65535).contains(&v)).unwrap_or(false)
}

fn master_dns_looks_numeric_host(h: &str) -> bool {
    let bare = h.split('/').next().unwrap_or("");
    if h.contains('/') {
        let suffix = h.split_once('/').map(|x| x.1).unwrap_or("");
        if !suffix.parse::<i64>().map(|v| (0..=128).contains(&v)).unwrap_or(false) {
            return false;
        }
    }
    if bare.is_empty() { return false; }
    if bare.matches(':').count() >= 2 {
        return bare.chars().all(|c| c.is_ascii_digit() || c == ':' || c == '.' || c.is_ascii_hexdigit());
    }
    if bare.contains(':') { return false; }
    let parts: Vec<&str> = bare.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| {
        !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
            && p.parse::<i64>().map(|v| (0..=255).contains(&v)).unwrap_or(false)
    })
}

pub fn master_dns_is_numeric_resolver(entry: &str) -> bool {
    let text = entry.trim();
    if text.is_empty() { return false; }
    if master_dns_looks_numeric_host(text) { return true; }
    let host: &str;
    if let Some(rest) = text.strip_prefix('[') {
        let Some(close) = rest.find(']') else { return false; };
        host = &rest[..close];
        let tail = &rest[close + 1..];
        if !tail.is_empty() && !master_dns_is_port(tail.strip_prefix(':').unwrap_or(tail)) {
            return false;
        }
    } else {
        let Some(sep) = text.rfind(':') else { return false; };
        host = &text[..sep];
        if !master_dns_is_port(&text[sep + 1..]) { return false; }
    }
    master_dns_looks_numeric_host(host)
}

pub fn master_dns_invalid_resolvers(raw: &str) -> String {
    master_dns_split(raw)
        .into_iter()
        .filter(|x| !master_dns_is_numeric_resolver(x))
        .collect::<Vec<_>>()
        .join("\n")
}

fn toml_string(raw: &str) -> String {
    let mut out = String::from("\"");
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn master_dns_toml(input: &str) -> Option<String> {
    let m = parse_kv(input);
    let decoded = |k: &str| -> Option<String> {
        let v = m.get(k)?;
        if v.is_empty() { Some(String::new()) } else { base64_decode_utf8(v) }
    };
    let domains_raw = decoded("domainsB64")?;
    let domains: Vec<String> = domains_raw.split([',', '\n'])
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect();
    let domains_array = format!("[{}]",
        domains.iter().map(|x| toml_string(x)).collect::<Vec<_>>().join(", "));
    let int = |k: &str| m.get(k).and_then(|v| v.parse::<i64>().ok());
    let packet = int("packetDuplication")?.clamp(1, 10);
    let log = if decoded("logLevelB64")?.trim().eq_ignore_ascii_case("DEBUG") { "DEBUG" } else { "INFO" };
    Some(format!(
        concat!(
            "DOMAINS = {}\n",
            "DATA_ENCRYPTION_METHOD = {}\n",
            "ENCRYPTION_KEY = {}\n",
            "PROTOCOL_TYPE = \"SOCKS5\"\n",
            "LISTEN_IP = {}\n",
            "LISTEN_PORT = {}\n",
            "SOCKS5_AUTH = true\n",
            "SOCKS5_USER = {}\n",
            "SOCKS5_PASS = {}\n",
            "RESOLVER_BALANCING_STRATEGY = {}\n",
            "PACKET_DUPLICATION_COUNT = {}\n",
            "UPLOAD_COMPRESSION_TYPE = {}\n",
            "DOWNLOAD_COMPRESSION_TYPE = {}\n",
            "AUTO_DISABLE_TIMEOUT_SERVERS = {}\n",
            "LOG_LEVEL = {}\n"
        ),
        domains_array,
        int("encryptionMethod")?,
        toml_string(&decoded("encryptionKeyB64")?),
        toml_string(&decoded("listenIpB64")?),
        int("listenPort")?,
        toml_string(&decoded("socksUserB64")?),
        toml_string(&decoded("socksPassB64")?),
        int("balancingStrategy")?,
        packet,
        int("compression")?,
        int("compression")?,
        flag(&m, "autoDisableDeadResolvers"),
        toml_string(log),
    ))
}

#[cfg(test)]
mod master_dns_tests {
    use super::*;

    #[test]
    fn master_dns_resolvers_and_invalid_match_kotlin() {
        let raw = " 8.8.8.8, # comment\n1.1.1.1:53\n[2001:db8::1]:53\nexample.com\n999.1.1.1\n10.0.0.0/8\n";
        assert_eq!(master_dns_resolvers(raw),
            "8.8.8.8\n1.1.1.1:53\n[2001:db8::1]:53\nexample.com\n999.1.1.1\n10.0.0.0/8");
        assert_eq!(master_dns_invalid_resolvers(raw), "example.com\n999.1.1.1");
        assert!(master_dns_is_numeric_resolver("2001:db8::1"));
        assert!(master_dns_is_numeric_resolver("[2001:db8::1]"));
        assert!(!master_dns_is_numeric_resolver("[2001:db8::1]x"));
        assert!(!master_dns_is_numeric_resolver("8.8.8.8:0"));
        assert!(!master_dns_is_numeric_resolver("8.8.8.8/129"));
        assert_eq!(master_dns_resolvers(" # only\n,,"), "");
    }

    #[test]
    fn master_dns_toml_matches_kotlin() {
        // base64: domains="a.example, b.example\nc.example", key="k\"ey",
        // listen="127.0.0.1", user="u", pass="p\\q", log=" debug "
        let out = master_dns_toml(concat!(
            "domainsB64=YS5leGFtcGxlLCBiLmV4YW1wbGUKYy5leGFtcGxl\n",
            "encryptionMethod=2\nencryptionKeyB64=ayJleQ==\nlistenIpB64=MTI3LjAuMC4x\n",
            "listenPort=18000\nsocksUserB64=dQ==\nsocksPassB64=cFxx\n",
            "balancingStrategy=3\npacketDuplication=99\ncompression=1\n",
            "autoDisableDeadResolvers=0\nlogLevelB64=IGRlYnVnIA==",
        )).unwrap();
        assert_eq!(out, concat!(
            "DOMAINS = [\"a.example\", \"b.example\", \"c.example\"]\n",
            "DATA_ENCRYPTION_METHOD = 2\n",
            "ENCRYPTION_KEY = \"k\\\"ey\"\n",
            "PROTOCOL_TYPE = \"SOCKS5\"\n",
            "LISTEN_IP = \"127.0.0.1\"\n",
            "LISTEN_PORT = 18000\n",
            "SOCKS5_AUTH = true\n",
            "SOCKS5_USER = \"u\"\n",
            "SOCKS5_PASS = \"p\\\\q\"\n",
            "RESOLVER_BALANCING_STRATEGY = 3\n",
            "PACKET_DUPLICATION_COUNT = 10\n",
            "UPLOAD_COMPRESSION_TYPE = 1\n",
            "DOWNLOAD_COMPRESSION_TYPE = 1\n",
            "AUTO_DISABLE_TIMEOUT_SERVERS = false\n",
            "LOG_LEVEL = \"DEBUG\"\n",
        ));
        assert!(master_dns_toml("domainsB64=***").is_none());
    }
}


pub const AWG_KEYS: &[&str] = &[
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
    "i1", "i2", "i3", "i4", "i5", "header_protection_key",
    "content_padding_addition", "rekey_after_time", "rekey_timeout",
    "reject_after_time", "keepalive_timeout", "max_handshake_attempts",
    "random_trailers", "disable_cookies",
];

pub fn awg_canonical_key(raw: &str) -> Option<&'static str> {
    let norm: String = raw.trim().to_lowercase().chars()
        .filter(|c| *c != '_' && *c != '-').collect();
    AWG_KEYS.iter().copied().find(|k| k.replace('_', "") == norm)
}

/// AwgConfig.from: first entry per canonical key, KEYS order,
/// trimmed non-blank values. Input is key=value lines in map order.
pub fn awg_from(input: &str) -> String {
    let entries: Vec<(&str, &str)> = input.lines()
        .filter_map(|l| l.split_once('=')).collect();
    let mut out = Vec::new();
    for key in AWG_KEYS {
        if let Some((_, v)) = entries.iter().find(|(k, _)| awg_canonical_key(k) == Some(key)) {
            let v = v.trim();
            if !v.is_empty() { out.push(format!("{key}={v}")); }
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod awg_tests {
    use super::*;

    #[test]
    fn awg_canonical_and_from_match_kotlin() {
        assert_eq!(awg_canonical_key(" Header-Protection_Key "), Some("header_protection_key"));
        assert_eq!(awg_canonical_key("JMAX"), Some("jmax"));
        assert_eq!(awg_canonical_key("nope"), None);
        // first canonical match wins even if blank (Kotlin firstOrNull),
        // unknown keys dropped, output in KEYS order, values trimmed
        let raw = "h2=2\nJc= 5 \njc=9\nunknown=x\ns1=\nheader-protection-key=abc=def\n";
        assert_eq!(awg_from(raw), "jc=5\nh2=2\nheader_protection_key=abc=def");
        assert_eq!(awg_from("jc=\njc=9"), "");
        assert_eq!(awg_from(""), "");
    }
}


// ---------- DeepLinkParser.parse ----------
fn dl_decode(value: &str) -> String {
    if !value.contains('%') { return value.to_string(); }
    let b = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len()
            && (b[i+1] as char).is_ascii_hexdigit() && (b[i+2] as char).is_ascii_hexdigit() {
            out.push(u8::from_str_radix(&value[i+1..i+3], 16).unwrap());
            i += 3;
        } else {
            // copy one UTF-8 char
            let ch_len = value[i..].chars().next().unwrap().len_utf8();
            out.extend_from_slice(&b[i..i+ch_len]);
            i += ch_len;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn dl_find_ci(hay: &str, needle: &str) -> Option<usize> {
    let h: Vec<(usize, char)> = hay.char_indices().collect();
    let n: Vec<char> = needle.chars().collect();
    if n.is_empty() || h.len() < n.len() { return None; }
    (0..=h.len()-n.len()).find(|&i| (0..n.len()).all(|j| h[i+j].1.eq_ignore_ascii_case(&n[j])))
        .map(|i| h[i].0)
}
fn dl_starts_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}
fn dl_config_text(text: &str) -> Option<String> {
    let t = text.trim();
    let readable = (is_supported_link(t) && !dl_starts_ci(t, "http"))
        || dl_starts_ci(t, "snispoof://") || dl_starts_ci(t, "zedsecure://");
    if readable { Some(format!("config\n{t}")) } else { None }
}
fn dl_payload(raw: Option<&str>, name: Option<String>, raw_fragment: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    let head: String = raw.chars().take(24).collect();
    let decoded = if !head.contains("://") && dl_find_ci(&head, "%3A").is_some() {
        dl_decode(raw)
    } else { raw.to_string() };
    let value = decoded.trim();
    if value.is_empty() { return None; }
    if dl_starts_ci(value, "https://") {
        let url = value.split('#').next().unwrap();
        let label = name.or_else(|| {
            let f = value.split_once('#').map(|x| x.1).filter(|f| !f.is_empty());
            f.map(dl_decode)
        });
        if url.chars().any(|c| c.is_whitespace()) || url.len() <= 8 { return None; }
        let label = label.map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).unwrap_or_default();
        return Some(format!("sub\n{url}\n{label}"));
    }
    let config = if !value.contains('#') {
        match raw_fragment { Some(f) => format!("{value}#{f}"), None => value.to_string() }
    } else { value.to_string() };
    dl_config_text(&config)
}
const DL_NAME_KEYS: &[&str] = &["name", "remarks", "remark", "title"];
fn dl_query_url(query: &str) -> Option<&str> {
    if query.is_empty() { return None; }
    let start = if dl_starts_ci(query, "url=") { 4 }
        else { dl_find_ci(query, "&url=")? + 5 };
    let tail = &query[start..];
    let end = DL_NAME_KEYS.iter()
        .filter_map(|k| dl_find_ci(tail, &format!("&{k}=")))
        .min().unwrap_or(tail.len());
    let v = &tail[..end];
    if v.is_empty() { None } else { Some(v) }
}
fn dl_query_name(query: &str) -> Option<String> {
    for key in DL_NAME_KEYS {
        let marker = format!("{key}=");
        let at = if dl_starts_ci(query, &marker) { 0 }
            else { match dl_find_ci(query, &format!("&{marker}")) { Some(i) => i + 1, None => continue } };
        let value = query[at + marker.len()..].split('&').next().unwrap();
        let v = dl_decode(value).trim().to_string();
        if !v.is_empty() { return Some(v); }
    }
    None
}
fn dl_raw_remainder<'a>(rest: &'a str, prefix: &str) -> Option<&'a str> {
    if !dl_starts_ci(rest, prefix) { return None; }
    let v = &rest[prefix.len()..];
    if v.is_empty() { None } else { Some(v) }
}

/// Output: "" = null; "sub\n<url>\n<name>"; "config\n<text>".
pub fn deep_link_parse(uri: &str) -> String {
    let link = uri.trim();
    if link.is_empty() || link.encode_utf16().count() > 64 * 1024 { return String::new(); }
    let sep = match link.find("://") { Some(i) if i > 0 => i, _ => return String::new() };
    let scheme = link[..sep].to_lowercase();
    const SCHEMES: &[&str] = &["zedsecure","v2rayng","hiddify","sing-box","clash","clashmeta",
        "v2raytun","streisand","happ","vless","vmess","trojan","ss","hysteria","hysteria2","hy2",
        "wireguard","wg","awg","socks","socks5","snispoof"];
    if !SCHEMES.contains(&scheme.as_str()) { return String::new(); }
    let rest = &link[sep+3..];
    const CONFIG: &[&str] = &["vless","vmess","trojan","ss","hysteria","hysteria2","hy2",
        "wireguard","wg","awg","socks","socks5","snispoof"];
    if CONFIG.contains(&scheme.as_str()) {
        return dl_config_text(link).unwrap_or_default();
    }
    let raw_fragment = rest.split_once('#').map(|x| x.1).filter(|f| !f.is_empty());
    let fragment = raw_fragment.map(dl_decode);
    let before_fragment = rest.split('#').next().unwrap();
    let action = before_fragment.split('?').next().unwrap()
        .split('/').next().unwrap().to_lowercase();
    let query = before_fragment.split_once('?').map(|x| x.1).unwrap_or("");
    let out = match scheme.as_str() {
        "zedsecure" => match action.as_str() {
            "import" | "sub" | "subscription" | "install-config" | "install-sub" =>
                dl_payload(dl_query_url(query), dl_query_name(query).or(fragment), raw_fragment)
                    .or_else(|| dl_payload(dl_raw_remainder(rest, &format!("{action}/")), dl_query_name(query), None)),
            _ => if dl_starts_ci(link, "zedsecure://") { dl_config_text(link) } else { None },
        },
        "v2rayng" => match action.as_str() {
            "install-config" | "install-sub" =>
                dl_payload(dl_query_url(query), dl_query_name(query).or(fragment), raw_fragment),
            _ => None,
        },
        "hiddify" => match action.as_str() {
            "import" => dl_payload(dl_raw_remainder(rest, "import/"), None, None),
            "install-config" | "install-sub" =>
                dl_payload(dl_query_url(query), dl_query_name(query).or(fragment), raw_fragment),
            _ => None,
        },
        "sing-box" => match action.as_str() {
            "import-remote-profile" =>
                dl_payload(dl_query_url(query), dl_query_name(query).or(fragment), raw_fragment),
            _ => None,
        },
        "clash" | "clashmeta" => match action.as_str() {
            "install-config" =>
                dl_payload(dl_query_url(query), dl_query_name(query).or(fragment), raw_fragment),
            _ => None,
        },
        "v2raytun" | "streisand" | "happ" => match action.as_str() {
            "import" | "add" => dl_payload(dl_raw_remainder(rest, &format!("{action}/")), None, None),
            _ => None,
        },
        _ => None,
    };
    out.unwrap_or_default()
}

#[cfg(test)]
mod deep_link_tests {
    use super::*;

    #[test]
    fn deep_link_golden() {
        assert_eq!(deep_link_parse("vless://uuid@host:443#x"), "config\nvless://uuid@host:443#x");
        assert_eq!(deep_link_parse("snispoof://abc"), "config\nsnispoof://abc");
        assert_eq!(deep_link_parse("unknown://x"), "");
        assert_eq!(deep_link_parse(""), "");
        assert_eq!(deep_link_parse("vless:/missing"), "");
        // subscription via query url + name, fragment fallback name
        assert_eq!(
            deep_link_parse("clash://install-config?url=https%3A%2F%2Fex.com%2Fsub&name=My%20Sub"),
            "sub\nhttps://ex.com/sub\nMy Sub");
        assert_eq!(
            deep_link_parse("sing-box://import-remote-profile?url=https://ex.com/s#Frag"),
            "sub\nhttps://ex.com/s\nFrag");
        // plain http subscription rejected (fail-closed)
        assert_eq!(deep_link_parse("clash://install-config?url=http://ex.com/sub"), "");
        assert_eq!(deep_link_parse("happ://import/https://ex.com/sub"), "sub\nhttps://ex.com/sub\n");
        assert_eq!(deep_link_parse("zedsecure://import/vless://uuid@host:443"),
            "config\nvless://uuid@host:443");
        assert_eq!(deep_link_parse("v2rayng://bogus?url=https://ex.com"), "");
        // oversized rejected
        assert_eq!(deep_link_parse(&format!("vless://{}", "a".repeat(64 * 1024))), "");
    }
}


// ---------- OpenConnectProfile / Ikev2Profile pure logic ----------
// String fields ride base64 (see master_dns_toml) so edge whitespace
// and newlines survive the key=value wire byte-for-byte; string
// results return as "ok\n<base64>" so an empty result is distinct
// from a missing native library. No secrets cross: IKEv2 validity
// receives only isNotBlank flags, and seal/open stay in Kotlin with
// ZsxCrypto.

fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

fn profile_decoded(m: &BTreeMap<String, String>, k: &str) -> Option<String> {
    let v = m.get(k)?;
    if v.is_empty() { Some(String::new()) } else { base64_decode_utf8(v) }
}

fn profile_ok_str(s: &str) -> String {
    format!("ok\n{}", b64_encode(s.as_bytes()))
}

fn kt_is_blank(s: &str) -> bool {
    s.trim().is_empty()
}

/// Kotlin startsWith(prefix, ignoreCase = true) for an ASCII prefix;
/// returns the byte length matched in `s`.
fn kt_starts_with_ci(s: &str, prefix: &str) -> Option<usize> {
    let mut chars = s.char_indices();
    for p in prefix.chars() {
        let (_, c) = chars.next()?;
        if !c.to_uppercase().eq(p.to_uppercase()) {
            return None;
        }
    }
    Some(chars.next().map(|(i, _)| i).unwrap_or(s.len()))
}

/// Kotlin String.toIntOrNull for ASCII input (sign + digits, Int range).
fn kt_to_int(s: &str) -> Option<i32> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i32>().ok()
}

fn oc_default_user_agent(protocol: &str) -> &'static str {
    match protocol {
        "gp" => "PAN GlobalProtect",
        "pulse" | "nc" => "Pulse-Secure/9.1.11.6725",
        "f5" => "F5 Networks",
        "fortinet" => "FortiGate",
        "array" => "Array",
        _ => "Cisco AnyConnect VPN Agent for Windows 4.10.06079",
    }
}

fn oc_server_url(server: &str) -> String {
    let s = server.trim();
    if kt_starts_with_ci(s, "https://").is_some() {
        s.to_string()
    } else if let Some(n) = kt_starts_with_ci(s, "http://") {
        format!("https://{}", &s[n..])
    } else {
        format!("https://{s}")
    }
}

fn oc_server_port(server: &str) -> i32 {
    let url = oc_server_url(server);
    // Kotlin removePrefix is case-sensitive: an "HTTPS://" server keeps
    // its scheme here, the authority becomes "HTTPS:" and the port
    // falls back to 443. Preserved exactly.
    let authority = url.strip_prefix("https://").unwrap_or(&url)
        .split('/').next().unwrap_or("");
    let host_end = if authority.starts_with('[') {
        authority.find(']').map(|i| i + 1).unwrap_or(0)
    } else {
        0
    };
    let Some(colon) = authority[host_end..].find(':').map(|i| i + host_end) else {
        return 443;
    };
    kt_to_int(authority[colon + 1..].split('/').next().unwrap_or(""))
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(443)
}

fn oc_split_port(server: &str) -> (String, Option<i32>) {
    let s = server.trim();
    if s.is_empty() {
        return (String::new(), None);
    }
    let scheme_end = s.find("://").map(|i| i + 3).unwrap_or(0);
    let (scheme, rest) = s.split_at(scheme_end);
    let path_start = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(path_start);
    let host_end = if authority.starts_with('[') {
        authority.find(']').map(|i| i + 1).unwrap_or(0)
    } else {
        0
    };
    let Some(colon) = authority[host_end..].find(':').map(|i| i + host_end) else {
        return (s.to_string(), None);
    };
    let Some(port) = kt_to_int(&authority[colon + 1..]).filter(|p| (1..=65535).contains(p))
    else {
        return (s.to_string(), None);
    };
    (format!("{scheme}{}{path}", &authority[..colon]), Some(port))
}

fn oc_with_port(server: &str, port: Option<i32>) -> String {
    let base = oc_split_port(server).0;
    let Some(port) = port.filter(|p| (1..=65535).contains(p)) else {
        return base;
    };
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let (scheme, rest) = base.split_at(scheme_end);
    let path_start = rest.find('/').unwrap_or(rest.len());
    format!("{scheme}{}:{port}{}", &rest[..path_start], &rest[path_start..])
}

/// OpenConnectProfile pure logic. Input: mode= plus base64 fields
/// serverB64/protocolB64/userAgentB64/osB64 and port= (int or "null").
pub fn openconnect_profile(input: &str) -> Option<String> {
    let m = parse_kv(input);
    Some(match m.get("mode")?.as_str() {
        "effective_user_agent" => {
            let ua = profile_decoded(&m, "userAgentB64")?;
            let trimmed = ua.trim();
            if trimmed.is_empty() {
                profile_ok_str(oc_default_user_agent(&profile_decoded(&m, "protocolB64")?))
            } else {
                profile_ok_str(trimmed)
            }
        }
        "server_url" => profile_ok_str(&oc_server_url(&profile_decoded(&m, "serverB64")?)),
        "server_port" => format!("ok\n{}", oc_server_port(&profile_decoded(&m, "serverB64")?)),
        "is_valid" => format!("ok\n{}", !kt_is_blank(&profile_decoded(&m, "serverB64")?) as u8),
        "split_port" => {
            let (base, port) = oc_split_port(&profile_decoded(&m, "serverB64")?);
            format!("ok\n{}\n{}", b64_encode(base.as_bytes()),
                port.map(|p| p.to_string()).unwrap_or_default())
        }
        "with_port" => {
            let port = match m.get("port")?.as_str() {
                "null" => None,
                v => Some(v.parse::<i32>().ok()?),
            };
            profile_ok_str(&oc_with_port(&profile_decoded(&m, "serverB64")?, port))
        }
        "is_mobile_os" => {
            let os = profile_decoded(&m, "osB64")?;
            format!("ok\n{}", (os == "android" || os == "apple-ios") as u8)
        }
        "default_user_agent" => {
            profile_ok_str(oc_default_user_agent(&profile_decoded(&m, "protocolB64")?))
        }
        _ => return None,
    })
}

fn ike_effective_auth(auth: &str) -> Option<&'static str> {
    match auth {
        "eap_tls" => Some("certificate"),
        "eap_mschapv2" => Some("eap_mschapv2"),
        "certificate" => Some("certificate"),
        "psk" => Some("psk"),
        _ => None,
    }
}

/// Ikev2Profile pure logic. Input: mode=, engine=/auth= serial names,
/// serverB64/remoteIdB64, and *NotBlank=0/1 flags for is_valid.
pub fn ikev2_profile(input: &str) -> Option<String> {
    let m = parse_kv(input);
    let on_sing_box = match m.get("engine").map(|s| s.as_str()) {
        Some("sing_box") => Some(true),
        Some("system") => Some(false),
        _ => None,
    };
    Some(match m.get("mode")?.as_str() {
        "on_sing_box" => format!("ok\n{}", on_sing_box? as u8),
        "effective_remote_id" => {
            let remote = profile_decoded(&m, "remoteIdB64")?;
            if kt_is_blank(&remote) {
                profile_ok_str(&profile_decoded(&m, "serverB64")?)
            } else {
                profile_ok_str(&remote)
            }
        }
        "effective_auth" => format!("ok\n{}", ike_effective_auth(m.get("auth")?)?),
        "is_valid" => {
            let req = |k: &str| -> Option<bool> {
                m.get(k).map(|_| flag(&m, k))
            };
            let valid = req("serverNotBlank")? && match ike_effective_auth(m.get("auth")?)? {
                "eap_mschapv2" => req("usernameNotBlank")? && req("passwordNotBlank")?,
                "certificate" => {
                    if on_sing_box? {
                        req("userCertPemNotBlank")? && req("userKeyPemNotBlank")?
                    } else {
                        req("userCertAliasNotBlank")?
                    }
                }
                "psk" => req("pskNotBlank")?,
                _ => false,
            };
            format!("ok\n{}", valid as u8)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod openconnect_ikev2_tests {
    use super::*;

    #[test]
    fn openconnect_url_and_port_golden() {
        assert_eq!(oc_server_url(" Example.COM:8443/path "), "https://Example.COM:8443/path");
        assert_eq!(oc_server_url("HTTPS://Example.COM:8443/path"), "HTTPS://Example.COM:8443/path");
        assert_eq!(oc_server_url("Http://host:8080/x"), "https://host:8080/x");
        assert_eq!(oc_server_url(""), "https://");
        assert_eq!(oc_server_port("Example.COM:8443/path"), 8443);
        // case-sensitive removePrefix quirk: uppercase scheme -> 443
        assert_eq!(oc_server_port("HTTPS://Example.COM:8443/path"), 443);
        assert_eq!(oc_server_port("http://host:8080/x"), 8080);
        assert_eq!(oc_server_port("host"), 443);
        assert_eq!(oc_server_port("[2001:db8::1]:8443/p"), 8443);
        assert_eq!(oc_server_port("[2001:db8::1]"), 443);
        assert_eq!(oc_server_port("host:0"), 443);
        assert_eq!(oc_server_port("host:65536"), 443);
        assert_eq!(oc_server_port("host:+443"), 443);
        assert_eq!(oc_server_port("host:abc"), 443);
    }

    #[test]
    fn openconnect_split_with_port_golden() {
        assert_eq!(oc_split_port(" https://h:8443/p "), ("https://h/p".into(), Some(8443)));
        assert_eq!(oc_split_port("[2001:db8::1]:8443/p"), ("[2001:db8::1]/p".into(), Some(8443)));
        assert_eq!(oc_split_port("[2001:db8::1]"), ("[2001:db8::1]".into(), None));
        assert_eq!(oc_split_port("host:0"), ("host:0".into(), None));
        assert_eq!(oc_split_port("host:65536"), ("host:65536".into(), None));
        assert_eq!(oc_split_port("host:+443"), ("host".into(), Some(443)));
        assert_eq!(oc_split_port("https://h:443?x"), ("https://h:443?x".into(), None));
        assert_eq!(oc_split_port(""), ("".into(), None));
        assert_eq!(oc_split_port("  "), ("".into(), None));
        assert_eq!(oc_with_port("https://h:8443/p", Some(443)), "https://h:443/p");
        assert_eq!(oc_with_port("[2001:db8::1]/p", Some(8443)), "[2001:db8::1]:8443/p");
        assert_eq!(oc_with_port(" host:8443 ", None), "host");
        assert_eq!(oc_with_port("host:8443", Some(0)), "host");
        assert_eq!(oc_with_port("host", Some(65536)), "host");
    }

    #[test]
    fn openconnect_dispatch_golden() {
        // base64: server="Example.COM:8443/path", protocol="gp",
        // userAgent="  My Agent  ", os="android"
        let base = "serverB64=RXhhbXBsZS5DT006ODQ0My9wYXRo\nprotocolB64=Z3A=\nuserAgentB64=ICBNeSBBZ2VudCAg\nosB64=YW5kcm9pZA==\n";
        assert_eq!(openconnect_profile(&format!("mode=server_url\n{base}")).unwrap(),
            "ok\naHR0cHM6Ly9FeGFtcGxlLkNPTTo4NDQzL3BhdGg=");
        assert_eq!(openconnect_profile(&format!("mode=server_port\n{base}")).unwrap(), "ok\n8443");
        assert_eq!(openconnect_profile(&format!("mode=is_valid\n{base}")).unwrap(), "ok\n1");
        assert_eq!(openconnect_profile(&format!("mode=effective_user_agent\n{base}")).unwrap(),
            "ok\nTXkgQWdlbnQ=");
        assert_eq!(openconnect_profile(&format!("mode=default_user_agent\n{base}")).unwrap(),
            "ok\nUEFOIEdsb2JhbFByb3RlY3Q=");
        assert_eq!(openconnect_profile(&format!("mode=is_mobile_os\n{base}")).unwrap(), "ok\n1");
        assert_eq!(openconnect_profile(&format!("mode=split_port\n{base}")).unwrap(),
            "ok\nRXhhbXBsZS5DT00vcGF0aA==\n8443");
        assert_eq!(openconnect_profile(&format!("mode=with_port\nport=443\n{base}")).unwrap(),
            "ok\nRXhhbXBsZS5DT006NDQzL3BhdGg=");
        // blank user agent falls back to the protocol default; blank
        // server is invalid; unknown mode / bad base64 -> None
        assert_eq!(openconnect_profile("mode=effective_user_agent\nuserAgentB64=ICA=\nprotocolB64=Z3A=").unwrap(),
            "ok\nUEFOIEdsb2JhbFByb3RlY3Q=");
        assert_eq!(openconnect_profile("mode=is_valid\nserverB64=ICA=").unwrap(), "ok\n0");
        assert_eq!(oc_default_user_agent("pulse"), "Pulse-Secure/9.1.11.6725");
        assert_eq!(oc_default_user_agent("nc"), "Pulse-Secure/9.1.11.6725");
        assert_eq!(oc_default_user_agent("f5"), "F5 Networks");
        assert_eq!(oc_default_user_agent("fortinet"), "FortiGate");
        assert_eq!(oc_default_user_agent("array"), "Array");
        assert_eq!(oc_default_user_agent("anyconnect"),
            "Cisco AnyConnect VPN Agent for Windows 4.10.06079");
        assert_eq!(oc_default_user_agent("bogus"),
            "Cisco AnyConnect VPN Agent for Windows 4.10.06079");
        assert!(openconnect_profile("mode=bogus").is_none());
        assert!(openconnect_profile("mode=server_url\nserverB64=***").is_none());
    }

    #[test]
    fn ikev2_dispatch_golden() {
        // base64: server="vpn.example.com", remoteId="  " / "remote-id"
        assert_eq!(ikev2_profile("mode=on_sing_box\nengine=sing_box").unwrap(), "ok\n1");
        assert_eq!(ikev2_profile("mode=on_sing_box\nengine=system").unwrap(), "ok\n0");
        assert!(ikev2_profile("mode=on_sing_box\nengine=bogus").is_none());
        assert_eq!(ikev2_profile(
            "mode=effective_remote_id\nremoteIdB64=ICA=\nserverB64=dnBuLmV4YW1wbGUuY29t").unwrap(),
            "ok\ndnBuLmV4YW1wbGUuY29t");
        // non-blank remote id is kept byte-for-byte (no trim)
        assert_eq!(ikev2_profile(
            "mode=effective_remote_id\nremoteIdB64=cmVtb3RlLWlk\nserverB64=dnBuLmV4YW1wbGUuY29t").unwrap(),
            "ok\ncmVtb3RlLWlk");
        assert_eq!(ikev2_profile("mode=effective_auth\nauth=eap_tls").unwrap(), "ok\ncertificate");
        assert_eq!(ikev2_profile("mode=effective_auth\nauth=psk").unwrap(), "ok\npsk");
        assert!(ikev2_profile("mode=effective_auth\nauth=bogus").is_none());

        let flags = "serverNotBlank=1\nusernameNotBlank=1\npasswordNotBlank=1\npskNotBlank=0\nuserCertAliasNotBlank=0\nuserCertPemNotBlank=1\nuserKeyPemNotBlank=1\n";
        let valid = |auth: &str, engine: &str, f: &str| {
            ikev2_profile(&format!("mode=is_valid\nauth={auth}\nengine={engine}\n{f}")).unwrap()
        };
        assert_eq!(valid("eap_mschapv2", "system", flags), "ok\n1");
        assert_eq!(valid("psk", "system", flags), "ok\n0");
        // certificate: system engine needs the alias, sing-box the PEM pair;
        // eap_tls is judged as certificate (effectiveAuth)
        assert_eq!(valid("certificate", "system", flags), "ok\n0");
        assert_eq!(valid("certificate", "sing_box", flags), "ok\n1");
        assert_eq!(valid("eap_tls", "sing_box", flags), "ok\n1");
        assert_eq!(valid("eap_mschapv2", "system",
            &flags.replace("serverNotBlank=1", "serverNotBlank=0")), "ok\n0");
        assert_eq!(valid("eap_mschapv2", "system",
            &flags.replace("passwordNotBlank=1", "passwordNotBlank=0")), "ok\n0");
        // missing flag -> None so Kotlin falls back instead of guessing
        assert!(ikev2_profile("mode=is_valid\nauth=psk\nengine=system\nserverNotBlank=1").is_none());
    }
}


// ---------- Tor config + Snowflake bridges ----------
// (TorConfigBuilder.build, SnowflakeConfigurator.bridgeLines)
//
// Pure logic only: Kotlin still reads bridges_default.lst (file I/O)
// and passes its raw text base64, like every other string field, so
// multiline bridges, node lists, paths and the upstream SOCKS
// credentials survive the key=value wire byte-for-byte. A missing or
// undecodable field returns None and Kotlin falls back to its own
// implementation, so output can never silently diverge.

fn b64_field(m: &BTreeMap<String, String>, key: &str) -> Option<String> {
    let v = m.get(key)?;
    if v.is_empty() {
        Some(String::new())
    } else {
        base64_decode_utf8(v)
    }
}

/// Kotlin `String.trim()` (Char.isWhitespace || Char.isSpaceChar):
/// Rust's Unicode White_Space set plus U+001C..U+001F.
fn kt_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

fn kt_lines_trimmed(raw: &str) -> Vec<String> {
    raw.split('\n')
        .map(|l| kt_trim(l).to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

const SNOWFLAKE_UTLS: &str = "hellorandomizedalpn";
const SNOWFLAKE_COVERT_DTLS: &str = "randomizemimic";
const SNOWFLAKE_ARG_MAX: usize = 510;
const SNOWFLAKE_SQS_QUEUE: &str =
    "https://sqs.us-east-1.amazonaws.com/893902434899/snowflake-broker";
const SNOWFLAKE_SQS_CREDS: &str = concat!(
    "eyJhd3MtYWNjZXNzLWtleS1pZCI6IkFLSUE1QUlGNFdKSlhTN1lIRUczIiwiYXdzLXNlY3JldC1rZXkiOiI3U0RN",
    "c0pBNHM1RitXZWJ1L3pMOHZrMFFXV0lsa1c2Y1dOZlVsQ0tRIn0="
);
const SNOWFLAKE_DEFAULT_STUN: &[&str] = &[
    "stun.l.google.com:19302",
    "stun.antisip.com:3478",
    "stun.bluesip.net:3478",
    "stun.dus.net:3478",
    "stun.epygi.com:3478",
    "stun.sonetel.com:3478",
    "stun.uls.co.za:3478",
    "stun.voipgate.com:3478",
    "stun.voys.nl:3478",
];
const SNOWFLAKE_ANCHORS: &[&str] = &[
    concat!(
        "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 ",
        "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72"
    ),
    concat!(
        "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA ",
        "fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA"
    ),
];

/// Kotlin Regex(".+\\..+:\\d+") full match: `.` excludes Java line
/// terminators, `\d` is ASCII. Existence of a split point is enough.
fn stun_matches(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    let is_term = |c: char| matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}');
    // colon position: suffix after it must be 1+ ASCII digits
    for colon in 0..chars.len() {
        if chars[colon] != ':' || colon + 1 >= chars.len() {
            continue;
        }
        if !chars[colon + 1..].iter().all(|c| c.is_ascii_digit()) {
            continue;
        }
        // dot position inside chars[..colon]: 1+ chars before it and
        // 1+ chars between dot and colon, none a line terminator
        if chars[..colon].iter().any(|&c| is_term(c)) {
            continue;
        }
        if (1..colon.saturating_sub(1)).any(|dot| chars[dot] == '.') {
            return true;
        }
    }
    false
}

pub fn snowflake_bridge_lines(rendezvous: &str, stun_override: &str) -> Vec<String> {
    let mut stun: Vec<String> = stun_override
        .split([',', '\n'])
        .map(|s| kt_trim(s).to_string())
        .filter(|s| stun_matches(s))
        .collect();
    if stun.is_empty() {
        stun = SNOWFLAKE_DEFAULT_STUN.iter().map(|s| s.to_string()).collect();
    }
    let head = match rendezvous {
        "cdn77" => "url=https://1098762253.rsc.cdn77.org/ \
                    fronts=www.cdn77.com,www.phpmyadmin.net"
            .to_string(),
        "amazon" => format!(
            "fronts=ajax.aspnetcdn.com sqsqueue={SNOWFLAKE_SQS_QUEUE} sqscreds={SNOWFLAKE_SQS_CREDS}"
        ),
        _ => "url=https://snowflake-broker.torproject.net/ \
              ampcache=https://cdn.ampproject.org/ fronts=www.google.com"
            .to_string(),
    };
    // Kotlin String.length counts UTF-16 code units.
    let utf16_len = |s: &str| s.encode_utf16().count();
    SNOWFLAKE_ANCHORS
        .iter()
        .map(|anchor| {
            let mut line = format!(
                "{anchor} {head} utls-imitate={SNOWFLAKE_UTLS} covertdtls-config={SNOWFLAKE_COVERT_DTLS}"
            );
            let mut ice = String::from("ice=");
            for (i, s) in stun.iter().enumerate() {
                let next = format!("{}stun:{s}", if i == 0 { "" } else { "," });
                if utf16_len(&line) + utf16_len(&ice) + utf16_len(&next) > SNOWFLAKE_ARG_MAX {
                    break;
                }
                ice.push_str(&next);
            }
            if ice.len() > "ice=".len() {
                line = format!("{line} {ice}");
            }
            line
        })
        .collect()
}

pub fn snowflake_bridge_lines_op(input: &str) -> Option<String> {
    let m = parse_kv(input);
    let rendezvous = b64_field(&m, "rendezvousB64")?;
    let stun = b64_field(&m, "stunB64")?;
    Some(snowflake_bridge_lines(&rendezvous, &stun).join("\n"))
}

fn tor_supports_upstream_proxy(bridges_mode: &str, transport: &str) -> bool {
    bridges_mode == "none"
        || matches!(
            transport,
            "obfs4" | "obfs3" | "scramblesuit" | "meek_lite" | "webtunnel" | "snowflake"
                | "vanilla"
        )
}

/// TorConfigBuilder.defaultBridges over the raw bridges_default.lst
/// text Kotlin read (readLines splits on \n, \r\n and lone \r).
fn tor_default_bridges(raw: &str, transport: &str) -> Vec<String> {
    let all: Vec<String> = raw
        .split(['\n', '\r'])
        .map(|l| kt_trim(l).to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if transport == "vanilla" {
        all.into_iter()
            .filter(|line| {
                let first = line.split(' ').next().unwrap_or("");
                first.contains(':') && !first.chars().any(|c| c.is_alphabetic())
            })
            .collect()
    } else {
        let prefix = format!("{transport} ");
        all.into_iter().filter(|l| l.starts_with(&prefix)).collect()
    }
}

pub fn tor_config_build(input: &str) -> Option<String> {
    let m = parse_kv(input);
    // Every field Kotlin sends must be present; anything missing
    // means wire skew and the Kotlin fallback decides.
    const REQUIRED: &[&str] = &[
        "bridgesModeB64", "bridgeTransportB64", "ownBridgesB64", "entryNodesB64",
        "exitNodesB64", "excludeNodesB64", "excludeExitNodesB64", "strictNodes",
        "virtualAddrNetworkB64", "hardwareAccel", "avoidDiskWrites", "connectionPadding",
        "reducedConnectionPadding", "fascistFirewall", "newCircuitPeriod",
        "maxCircuitDirtiness", "dormantClientTimeout", "enforceDistinctSubnets",
        "trackHostExits", "clientUseIPv4", "clientUseIPv6", "isolateDestAddr",
        "isolateDestPort", "snowflakeRendezvousB64", "snowflakeStunB64",
        "enabledBridgesB64", "dataDirB64", "geoipB64", "geoip6B64",
        "upstreamSocksPort", "dnsPort", "socksPort", "socksUnixPresent",
        "socksUnixPathB64", "upstreamUserB64", "upstreamPassB64",
        "obfsPresent", "obfsB64", "transportSnowflakePresent", "transportSnowflakeB64",
        "conjurePresent", "conjureB64", "dnsttPresent", "dnsttB64", "defaultBridgesB64",
    ];
    if REQUIRED.iter().any(|k| !m.contains_key(*k)) {
        return None;
    }
    let int = |k: &str| m.get(k).and_then(|v| v.parse::<i64>().ok());
    let opt_int = |k: &str| -> Option<Option<i64>> {
        match m.get(k).map(|s| s.as_str()) {
            Some("") => Some(None),
            Some(v) => v.parse::<i64>().ok().map(Some),
            None => None,
        }
    };
    let b = |k: &str| if flag(&m, k) { 1 } else { 0 };

    let bridges_mode = b64_field(&m, "bridgesModeB64")?;
    let transport = b64_field(&m, "bridgeTransportB64")?;
    let upstream_port = opt_int("upstreamSocksPort")?;
    let dns_port = opt_int("dnsPort")?;
    let socks_port = int("socksPort")?;
    let upstream_user = b64_field(&m, "upstreamUserB64")?;
    let upstream_pass = b64_field(&m, "upstreamPassB64")?;
    // Decode every string field up front: a corrupt field falls
    // back to Kotlin even if this branch would not have used it.
    for key in REQUIRED.iter().filter(|k| k.ends_with("B64")) {
        b64_field(&m, key)?;
    }

    let mut out = String::new();
    let line = |out: &mut String, text: String| {
        out.push_str(&text);
        out.push('\n');
    };

    let mut isolation = String::new();
    if flag(&m, "isolateDestAddr") {
        isolation.push_str(" IsolateDestAddr");
    }
    if flag(&m, "isolateDestPort") {
        isolation.push_str(" IsolateDestPort");
    }
    if flag(&m, "socksUnixPresent") {
        let path = b64_field(&m, "socksUnixPathB64")?;
        line(&mut out, format!("SocksPort unix:{path}{isolation}"));
    } else {
        line(&mut out, format!("SocksPort 127.0.0.1:{socks_port}{isolation}"));
    }
    line(
        &mut out,
        format!(
            "DNSPort {}",
            dns_port.map(|p| format!("127.0.0.1:{p}")).unwrap_or_else(|| "0".into())
        ),
    );
    line(&mut out, "RunAsDaemon 0".into());
    line(&mut out, "ClientOnly 1".into());
    line(&mut out, "Schedulers Vanilla".into());
    line(&mut out, format!("DataDirectory {}", b64_field(&m, "dataDirB64")?));
    line(&mut out, format!("GeoIPFile {}", b64_field(&m, "geoipB64")?));
    line(&mut out, format!("GeoIPv6File {}", b64_field(&m, "geoip6B64")?));
    line(&mut out, "Log notice stdout".into());
    line(&mut out, "DormantCanceledByStartup 1".into());
    line(&mut out, "AutomapHostsOnResolve 1".into());
    line(&mut out, "CircuitsAvailableTimeout 86400".into());

    if let Some(port) = upstream_port {
        if port > 0 && tor_supports_upstream_proxy(&bridges_mode, &transport) {
            line(&mut out, format!("Socks5Proxy 127.0.0.1:{port}"));
            if !upstream_user.is_empty() {
                line(&mut out, format!("Socks5ProxyUsername {upstream_user}"));
                line(&mut out, format!("Socks5ProxyPassword {upstream_pass}"));
            }
        }
    }

    line(
        &mut out,
        format!("VirtualAddrNetwork {}", b64_field(&m, "virtualAddrNetworkB64")?),
    );
    line(&mut out, format!("HardwareAccel {}", b("hardwareAccel")));
    line(&mut out, format!("AvoidDiskWrites {}", b("avoidDiskWrites")));
    line(&mut out, format!("ConnectionPadding {}", b("connectionPadding")));
    line(
        &mut out,
        format!("ReducedConnectionPadding {}", b("reducedConnectionPadding")),
    );
    if flag(&m, "fascistFirewall") {
        line(&mut out, "FascistFirewall 1".into());
    }
    line(&mut out, format!("NewCircuitPeriod {}", int("newCircuitPeriod")?));
    line(
        &mut out,
        format!("MaxCircuitDirtiness {}", int("maxCircuitDirtiness")?),
    );
    line(
        &mut out,
        format!(
            "DormantClientTimeout {} minutes",
            int("dormantClientTimeout")?.max(10)
        ),
    );
    line(
        &mut out,
        format!("EnforceDistinctSubnets {}", b("enforceDistinctSubnets")),
    );
    if flag(&m, "trackHostExits") {
        line(&mut out, "TrackHostExits .".into());
    }
    line(&mut out, format!("ClientUseIPv4 {}", b("clientUseIPv4")));
    line(&mut out, format!("ClientUseIPv6 {}", b("clientUseIPv6")));

    for (directive, key) in [
        ("EntryNodes", "entryNodesB64"),
        ("ExitNodes", "exitNodesB64"),
        ("ExcludeNodes", "excludeNodesB64"),
        ("ExcludeExitNodes", "excludeExitNodesB64"),
    ] {
        let v = b64_field(&m, key)?;
        let v = kt_trim(&v);
        if !v.is_empty() {
            line(&mut out, format!("{directive} {v}"));
        }
    }
    line(&mut out, format!("StrictNodes {}", b("strictNodes")));

    // appendBridges
    if bridges_mode == "none" {
        line(&mut out, "UseBridges 0".into());
        return Some(out);
    }
    line(&mut out, "UseBridges 1".into());
    for (present_key, path_key, plugin) in [
        ("obfsPresent", "obfsB64", "obfs4,obfs3,scramblesuit,meek_lite,webtunnel"),
        ("transportSnowflakePresent", "transportSnowflakeB64", "snowflake"),
        ("conjurePresent", "conjureB64", "conjure"),
        ("dnsttPresent", "dnsttB64", "dnstt"),
    ] {
        if flag(&m, present_key) {
            let path = b64_field(&m, path_key)?;
            line(
                &mut out,
                format!("ClientTransportPlugin {plugin} exec {path}"),
            );
        }
    }
    let lines: Vec<String> = if bridges_mode == "own" {
        kt_lines_trimmed(&b64_field(&m, "ownBridgesB64")?)
    } else if transport == "snowflake" {
        snowflake_bridge_lines(
            &b64_field(&m, "snowflakeRendezvousB64")?,
            &b64_field(&m, "snowflakeStunB64")?,
        )
    } else {
        let defaults = tor_default_bridges(&b64_field(&m, "defaultBridgesB64")?, &transport);
        let enabled: std::collections::HashSet<String> =
            kt_lines_trimmed(&b64_field(&m, "enabledBridgesB64")?)
                .into_iter()
                .collect();
        let kept: Vec<String> = defaults
            .iter()
            .filter(|l| enabled.contains(*l))
            .cloned()
            .collect();
        if kept.is_empty() { defaults } else { kept }
    };
    for l in lines {
        line(&mut out, format!("Bridge {l}"));
    }
    Some(out)
}

#[cfg(test)]
mod tor_tests {
    use super::*;

    // Golden outputs captured from the original Kotlin
    // TorConfigBuilder.build / SnowflakeConfigurator.bridgeLines
    // (stub harness, AppSettings defaults, torDir=/tmp/tor-golden/tordir
    // with the bridges_default.lst in DEFAULT_BRIDGES_RAW below).
    // Equality here is the migration contract.

    fn b64_encode(data: &[u8]) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = chunk.iter().fold(0u32, |a, &b| (a << 8) | b as u32)
                << (8 * (3 - chunk.len()));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    const DEFAULT_BRIDGES_RAW: &str = concat!(
        "# comment\n\n",
        "obfs4 1.2.3.4:443 ABC cert=xyz iat-mode=0\n",
        "  obfs4 5.6.7.8:9001 DEF cert=uvw  \n",
        "webtunnel [2001:db8::1]:443 GHI url=https://example.com\n",
        "1.2.3.4:9001 JKL\n",
        "example.com:9001 MNO\n",
        "[2001:db8::2]:9001 PQR\n",
        "9.9.9.9:443 STU\n",
    );

    /// Mirrors the Kotlin wrapper wire format + AppSettings defaults.
    struct TorIn {
        pairs: Vec<(String, String)>,
    }

    impl TorIn {
        fn new() -> Self {
            let s = |v: &str| b64_encode(v.as_bytes());
            let pairs: Vec<(&str, String)> = vec![
                ("bridgesModeB64", s("none")),
                ("bridgeTransportB64", s("obfs4")),
                ("ownBridgesB64", s("")),
                ("entryNodesB64", s("")),
                ("exitNodesB64", s("")),
                ("excludeNodesB64", s("")),
                ("excludeExitNodesB64", s("")),
                ("strictNodes", "0".into()),
                ("virtualAddrNetworkB64", s("10.192.0.0/10")),
                ("hardwareAccel", "1".into()),
                ("avoidDiskWrites", "1".into()),
                ("connectionPadding", "1".into()),
                ("reducedConnectionPadding", "1".into()),
                ("fascistFirewall", "0".into()),
                ("newCircuitPeriod", "30".into()),
                ("maxCircuitDirtiness", "600".into()),
                ("dormantClientTimeout", "15".into()),
                ("enforceDistinctSubnets", "1".into()),
                ("trackHostExits", "0".into()),
                ("clientUseIPv4", "1".into()),
                ("clientUseIPv6", "1".into()),
                ("isolateDestAddr", "0".into()),
                ("isolateDestPort", "0".into()),
                ("snowflakeRendezvousB64", s("cdn77")),
                ("snowflakeStunB64", s("")),
                ("enabledBridgesB64", s("")),
                ("dataDirB64", s("/tmp/tor-golden/data")),
                ("geoipB64", s("/tmp/tor-golden/tordir/geoip")),
                ("geoip6B64", s("/tmp/tor-golden/tordir/geoip6")),
                ("upstreamSocksPort", "".into()),
                ("dnsPort", "".into()),
                ("socksPort", "9250".into()),
                ("socksUnixPresent", "0".into()),
                ("socksUnixPathB64", s("")),
                ("upstreamUserB64", s("")),
                ("upstreamPassB64", s("")),
                ("obfsPresent", "1".into()),
                ("obfsB64", s("/data/app/lib/arm64/libobfs4proxy.so")),
                ("transportSnowflakePresent", "1".into()),
                ("transportSnowflakeB64", s("/data/app/lib/arm64/libsnowflake.so")),
                ("conjurePresent", "1".into()),
                ("conjureB64", s("/data/app/lib/arm64/libconjure.so")),
                ("dnsttPresent", "1".into()),
                ("dnsttB64", s("/data/app/lib/arm64/libdnstt.so")),
                ("defaultBridgesB64", s(DEFAULT_BRIDGES_RAW)),
            ];
            TorIn {
                pairs: pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            }
        }
        fn set(mut self, key: &str, value: String) -> Self {
            for p in self.pairs.iter_mut() {
                if p.0 == key {
                    p.1 = value;
                    return self;
                }
            }
            panic!("unknown key {key}");
        }
        fn set_str(self, key: &str, value: &str) -> Self {
            self.set(key, b64_encode(value.as_bytes()))
        }
        fn input(&self) -> String {
            self.pairs
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        fn build(&self) -> String {
            tor_config_build(&self.input()).expect("tor_config_build")
        }
    }

    const UNIX_SOCK: &str = "/data/data/app/no_backup/tor-socks/socks.sock";

    #[test]
    fn tor_golden_default_none_unix() {
        let out = TorIn::new()
            .set("socksUnixPresent", "1".into())
            .set_str("socksUnixPathB64", UNIX_SOCK)
            .build();
        assert_eq!(out, GOLDEN_A_DEFAULT_NONE);
    }

    #[test]
    fn tor_golden_obfs4_enabled_upstream_auth() {
        let out = TorIn::new()
            .set_str("bridgesModeB64", "default")
            .set_str(
                "enabledBridgesB64",
                "obfs4 5.6.7.8:9001 DEF cert=uvw\n\n obfs4 1.2.3.4:443 ABC cert=xyz iat-mode=0 ",
            )
            .set_str("entryNodesB64", " {de} ")
            .set_str("exitNodesB64", "{us},{nl}")
            .set_str("excludeNodesB64", "  ")
            .set_str("excludeExitNodesB64", "{ir}")
            .set("strictNodes", "1".into())
            .set_str("virtualAddrNetworkB64", "10.200.0.0/10")
            .set("hardwareAccel", "0".into())
            .set("avoidDiskWrites", "0".into())
            .set("connectionPadding", "0".into())
            .set("reducedConnectionPadding", "0".into())
            .set("fascistFirewall", "1".into())
            .set("newCircuitPeriod", "60".into())
            .set("maxCircuitDirtiness", "1200".into())
            .set("dormantClientTimeout", "5".into())
            .set("enforceDistinctSubnets", "0".into())
            .set("trackHostExits", "1".into())
            .set("clientUseIPv4", "0".into())
            .set("clientUseIPv6", "0".into())
            .set("isolateDestAddr", "1".into())
            .set("isolateDestPort", "1".into())
            .set("upstreamSocksPort", "10820".into())
            .set("dnsPort", "9253".into())
            .set("socksUnixPresent", "1".into())
            .set_str("socksUnixPathB64", UNIX_SOCK)
            .set_str("upstreamUserB64", "user name ")
            .set_str("upstreamPassB64", "p@ss =word ")
            .build();
        assert_eq!(out, GOLDEN_B_OBFS4_ENABLED);
    }

    #[test]
    fn tor_golden_own_conjure_no_upstream_null_transports() {
        let out = TorIn::new()
            .set_str("bridgesModeB64", "own")
            .set_str("bridgeTransportB64", "conjure")
            .set_str(
                "ownBridgesB64",
                "  conjure 1.1.1.1:443 AAA  \n\nconjure 2.2.2.2:443 BBB\n",
            )
            .set("upstreamSocksPort", "10820".into())
            .set("obfsPresent", "0".into())
            .set_str("transportSnowflakeB64", "/x/libsnowflake.so")
            .set_str("conjureB64", "")
            .set("dnsttPresent", "0".into())
            .set("socksPort", "19050".into())
            .set_str("upstreamUserB64", "u")
            .set_str("upstreamPassB64", "p")
            .build();
        assert_eq!(out, GOLDEN_C_OWN_CONJURE);
    }

    #[test]
    fn tor_golden_snowflake_cdn77_empty_user() {
        let out = TorIn::new()
            .set_str("bridgesModeB64", "default")
            .set_str("bridgeTransportB64", "snowflake")
            .set("upstreamSocksPort", "10820".into())
            .set_str("upstreamPassB64", "orphan")
            .build();
        assert_eq!(out, GOLDEN_D_SNOWFLAKE_CDN77);
    }

    #[test]
    fn tor_golden_vanilla_and_enabled_nomatch() {
        let out = TorIn::new()
            .set_str("bridgesModeB64", "default")
            .set_str("bridgeTransportB64", "vanilla")
            .build();
        assert_eq!(out, GOLDEN_E_VANILLA_ALL);
        let out = TorIn::new()
            .set_str("bridgesModeB64", "default")
            .set_str("bridgeTransportB64", "webtunnel")
            .set_str("enabledBridgesB64", "webtunnel 8.8.8.8:443 NOPE")
            .set("upstreamSocksPort", "0".into())
            .set_str("upstreamUserB64", "u")
            .set_str("upstreamPassB64", "p")
            .build();
        assert_eq!(out, GOLDEN_F_ENABLED_NOMATCH);
    }

    #[test]
    fn snowflake_golden_lines() {
        let join = |r: &str, s: &str| snowflake_bridge_lines(r, s).join("\n");
        assert_eq!(join("cdn77", ""), GOLDEN_S_CDN77_DEFAULT);
        assert_eq!(
            join(
                "amazon",
                "stun.example.com:3478, bogus, noport.example.com, a.b:12x, x.y:9999\nsecond.example.org:19302"
            ),
            GOLDEN_S_AMAZON_CUSTOM
        );
        assert_eq!(join("amp", "bogus,also-bad"), GOLDEN_S_AMP_INVALID_STUN);
        assert_eq!(
            join("whatever", "stun.example.com:3478"),
            GOLDEN_S_UNKNOWN_RENDEZVOUS
        );
        let many: Vec<String> = (1..=40)
            .map(|i| format!("stun{i}.example-domain.com:3478"))
            .collect();
        assert_eq!(
            join("cdn77", &many.join(",")),
            GOLDEN_S_LONG_STUN_TRUNCATE
        );
        assert_eq!(
            join("cdn77", &format!("stun.{}.example.com:3478", "a".repeat(600))),
            GOLDEN_S_HUGE_STUN_NO_ICE
        );
    }

    #[test]
    fn tor_dispatch_and_wire_skew_falls_back() {
        let input = TorIn::new().input();
        assert_eq!(
            brain_call("tor_config_build", &input),
            tor_config_build(&input)
        );
        // missing field / bad base64 / bad int -> None (Kotlin fallback)
        assert!(tor_config_build("bridgesModeB64=bm9uZQ==").is_none());
        let bad = TorIn::new().set("ownBridgesB64", "!!!".into()).input();
        assert!(tor_config_build(&bad).is_none());
        let bad = TorIn::new().set("socksPort", "abc".into()).input();
        assert!(tor_config_build(&bad).is_none());
        assert!(snowflake_bridge_lines_op("rendezvousB64=!!!\nstunB64=").is_none());
        let op_input = format!(
            "rendezvousB64={}\nstunB64={}",
            b64_encode(b"cdn77"),
            b64_encode(b"")
        );
        assert_eq!(
            brain_call("snowflake_bridge_lines", &op_input).as_deref(),
            Some(GOLDEN_S_CDN77_DEFAULT)
        );
    }

    const GOLDEN_A_DEFAULT_NONE: &str = r##"SocksPort unix:/data/data/app/no_backup/tor-socks/socks.sock
DNSPort 0
RunAsDaemon 0
ClientOnly 1
Schedulers Vanilla
DataDirectory /tmp/tor-golden/data
GeoIPFile /tmp/tor-golden/tordir/geoip
GeoIPv6File /tmp/tor-golden/tordir/geoip6
Log notice stdout
DormantCanceledByStartup 1
AutomapHostsOnResolve 1
CircuitsAvailableTimeout 86400
VirtualAddrNetwork 10.192.0.0/10
HardwareAccel 1
AvoidDiskWrites 1
ConnectionPadding 1
ReducedConnectionPadding 1
NewCircuitPeriod 30
MaxCircuitDirtiness 600
DormantClientTimeout 15 minutes
EnforceDistinctSubnets 1
ClientUseIPv4 1
ClientUseIPv6 1
StrictNodes 0
UseBridges 0
"##;
    const GOLDEN_B_OBFS4_ENABLED: &str = r##"SocksPort unix:/data/data/app/no_backup/tor-socks/socks.sock IsolateDestAddr IsolateDestPort
DNSPort 127.0.0.1:9253
RunAsDaemon 0
ClientOnly 1
Schedulers Vanilla
DataDirectory /tmp/tor-golden/data
GeoIPFile /tmp/tor-golden/tordir/geoip
GeoIPv6File /tmp/tor-golden/tordir/geoip6
Log notice stdout
DormantCanceledByStartup 1
AutomapHostsOnResolve 1
CircuitsAvailableTimeout 86400
Socks5Proxy 127.0.0.1:10820
Socks5ProxyUsername user name 
Socks5ProxyPassword p@ss =word 
VirtualAddrNetwork 10.200.0.0/10
HardwareAccel 0
AvoidDiskWrites 0
ConnectionPadding 0
ReducedConnectionPadding 0
FascistFirewall 1
NewCircuitPeriod 60
MaxCircuitDirtiness 1200
DormantClientTimeout 10 minutes
EnforceDistinctSubnets 0
TrackHostExits .
ClientUseIPv4 0
ClientUseIPv6 0
EntryNodes {de}
ExitNodes {us},{nl}
ExcludeExitNodes {ir}
StrictNodes 1
UseBridges 1
ClientTransportPlugin obfs4,obfs3,scramblesuit,meek_lite,webtunnel exec /data/app/lib/arm64/libobfs4proxy.so
ClientTransportPlugin snowflake exec /data/app/lib/arm64/libsnowflake.so
ClientTransportPlugin conjure exec /data/app/lib/arm64/libconjure.so
ClientTransportPlugin dnstt exec /data/app/lib/arm64/libdnstt.so
Bridge obfs4 1.2.3.4:443 ABC cert=xyz iat-mode=0
Bridge obfs4 5.6.7.8:9001 DEF cert=uvw
"##;
    const GOLDEN_C_OWN_CONJURE: &str = r##"SocksPort 127.0.0.1:19050
DNSPort 0
RunAsDaemon 0
ClientOnly 1
Schedulers Vanilla
DataDirectory /tmp/tor-golden/data
GeoIPFile /tmp/tor-golden/tordir/geoip
GeoIPv6File /tmp/tor-golden/tordir/geoip6
Log notice stdout
DormantCanceledByStartup 1
AutomapHostsOnResolve 1
CircuitsAvailableTimeout 86400
VirtualAddrNetwork 10.192.0.0/10
HardwareAccel 1
AvoidDiskWrites 1
ConnectionPadding 1
ReducedConnectionPadding 1
NewCircuitPeriod 30
MaxCircuitDirtiness 600
DormantClientTimeout 15 minutes
EnforceDistinctSubnets 1
ClientUseIPv4 1
ClientUseIPv6 1
StrictNodes 0
UseBridges 1
ClientTransportPlugin snowflake exec /x/libsnowflake.so
ClientTransportPlugin conjure exec 
Bridge conjure 1.1.1.1:443 AAA
Bridge conjure 2.2.2.2:443 BBB
"##;
    const GOLDEN_D_SNOWFLAKE_CDN77: &str = r##"SocksPort 127.0.0.1:9250
DNSPort 0
RunAsDaemon 0
ClientOnly 1
Schedulers Vanilla
DataDirectory /tmp/tor-golden/data
GeoIPFile /tmp/tor-golden/tordir/geoip
GeoIPv6File /tmp/tor-golden/tordir/geoip6
Log notice stdout
DormantCanceledByStartup 1
AutomapHostsOnResolve 1
CircuitsAvailableTimeout 86400
Socks5Proxy 127.0.0.1:10820
VirtualAddrNetwork 10.192.0.0/10
HardwareAccel 1
AvoidDiskWrites 1
ConnectionPadding 1
ReducedConnectionPadding 1
NewCircuitPeriod 30
MaxCircuitDirtiness 600
DormantClientTimeout 15 minutes
EnforceDistinctSubnets 1
ClientUseIPv4 1
ClientUseIPv6 1
StrictNodes 0
UseBridges 1
ClientTransportPlugin obfs4,obfs3,scramblesuit,meek_lite,webtunnel exec /data/app/lib/arm64/libobfs4proxy.so
ClientTransportPlugin snowflake exec /data/app/lib/arm64/libsnowflake.so
ClientTransportPlugin conjure exec /data/app/lib/arm64/libconjure.so
ClientTransportPlugin dnstt exec /data/app/lib/arm64/libdnstt.so
Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478
Bridge snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478
"##;
    const GOLDEN_E_VANILLA_ALL: &str = r##"SocksPort 127.0.0.1:9250
DNSPort 0
RunAsDaemon 0
ClientOnly 1
Schedulers Vanilla
DataDirectory /tmp/tor-golden/data
GeoIPFile /tmp/tor-golden/tordir/geoip
GeoIPv6File /tmp/tor-golden/tordir/geoip6
Log notice stdout
DormantCanceledByStartup 1
AutomapHostsOnResolve 1
CircuitsAvailableTimeout 86400
VirtualAddrNetwork 10.192.0.0/10
HardwareAccel 1
AvoidDiskWrites 1
ConnectionPadding 1
ReducedConnectionPadding 1
NewCircuitPeriod 30
MaxCircuitDirtiness 600
DormantClientTimeout 15 minutes
EnforceDistinctSubnets 1
ClientUseIPv4 1
ClientUseIPv6 1
StrictNodes 0
UseBridges 1
ClientTransportPlugin obfs4,obfs3,scramblesuit,meek_lite,webtunnel exec /data/app/lib/arm64/libobfs4proxy.so
ClientTransportPlugin snowflake exec /data/app/lib/arm64/libsnowflake.so
ClientTransportPlugin conjure exec /data/app/lib/arm64/libconjure.so
ClientTransportPlugin dnstt exec /data/app/lib/arm64/libdnstt.so
Bridge 1.2.3.4:9001 JKL
Bridge 9.9.9.9:443 STU
"##;
    const GOLDEN_F_ENABLED_NOMATCH: &str = r##"SocksPort 127.0.0.1:9250
DNSPort 0
RunAsDaemon 0
ClientOnly 1
Schedulers Vanilla
DataDirectory /tmp/tor-golden/data
GeoIPFile /tmp/tor-golden/tordir/geoip
GeoIPv6File /tmp/tor-golden/tordir/geoip6
Log notice stdout
DormantCanceledByStartup 1
AutomapHostsOnResolve 1
CircuitsAvailableTimeout 86400
VirtualAddrNetwork 10.192.0.0/10
HardwareAccel 1
AvoidDiskWrites 1
ConnectionPadding 1
ReducedConnectionPadding 1
NewCircuitPeriod 30
MaxCircuitDirtiness 600
DormantClientTimeout 15 minutes
EnforceDistinctSubnets 1
ClientUseIPv4 1
ClientUseIPv6 1
StrictNodes 0
UseBridges 1
ClientTransportPlugin obfs4,obfs3,scramblesuit,meek_lite,webtunnel exec /data/app/lib/arm64/libobfs4proxy.so
ClientTransportPlugin snowflake exec /data/app/lib/arm64/libsnowflake.so
ClientTransportPlugin conjure exec /data/app/lib/arm64/libconjure.so
ClientTransportPlugin dnstt exec /data/app/lib/arm64/libdnstt.so
Bridge webtunnel [2001:db8::1]:443 GHI url=https://example.com
"##;
    const GOLDEN_S_CDN77_DEFAULT: &str = r##"snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478
snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478"##;
    const GOLDEN_S_AMAZON_CUSTOM: &str = r##"snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 fronts=ajax.aspnetcdn.com sqsqueue=https://sqs.us-east-1.amazonaws.com/893902434899/snowflake-broker sqscreds=eyJhd3MtYWNjZXNzLWtleS1pZCI6IkFLSUE1QUlGNFdKSlhTN1lIRUczIiwiYXdzLXNlY3JldC1rZXkiOiI3U0RNc0pBNHM1RitXZWJ1L3pMOHZrMFFXV0lsa1c2Y1dOZlVsQ0tRIn0= utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.example.com:3478,stun:x.y:9999,stun:second.example.org:19302
snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA fronts=ajax.aspnetcdn.com sqsqueue=https://sqs.us-east-1.amazonaws.com/893902434899/snowflake-broker sqscreds=eyJhd3MtYWNjZXNzLWtleS1pZCI6IkFLSUE1QUlGNFdKSlhTN1lIRUczIiwiYXdzLXNlY3JldC1rZXkiOiI3U0RNc0pBNHM1RitXZWJ1L3pMOHZrMFFXV0lsa1c2Y1dOZlVsQ0tRIn0= utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.example.com:3478,stun:x.y:9999,stun:second.example.org:19302"##;
    const GOLDEN_S_AMP_INVALID_STUN: &str = r##"snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ fronts=www.google.com utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478
snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ fronts=www.google.com utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478"##;
    const GOLDEN_S_UNKNOWN_RENDEZVOUS: &str = r##"snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ fronts=www.google.com utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.example.com:3478
snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ fronts=www.google.com utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun.example.com:3478"##;
    const GOLDEN_S_LONG_STUN_TRUNCATE: &str = r##"snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun1.example-domain.com:3478,stun:stun2.example-domain.com:3478,stun:stun3.example-domain.com:3478,stun:stun4.example-domain.com:3478,stun:stun5.example-domain.com:3478,stun:stun6.example-domain.com:3478,stun:stun7.example-domain.com:3478
snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic ice=stun:stun1.example-domain.com:3478,stun:stun2.example-domain.com:3478,stun:stun3.example-domain.com:3478,stun:stun4.example-domain.com:3478,stun:stun5.example-domain.com:3478,stun:stun6.example-domain.com:3478,stun:stun7.example-domain.com:3478"##;
    const GOLDEN_S_HUGE_STUN_NO_ICE: &str = r##"snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic
snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net utls-imitate=hellorandomizedalpn covertdtls-config=randomizemimic"##;
}


// ---------- CustomConfig + ConfigArchive (domain/config, data/config) ----------
//
// Pure logic mirrored from CustomConfig.kt / ConfigArchive.kt (with the
// Jsonc.strip and SingBoxJson.isSingBox helpers they depend on). Kotlin
// keeps the original bodies verbatim as fallback when the native library
// is absent. No secrets are handled here beyond the config text the
// caller already passes to the Kotlin implementation.
//
// Wire framing for nullable/multi-field results: each field is
// "-1\n" (null) or "<utf16-count>\n<chars>\n" (Kotlin String
// length units). Archive bytes travel as
// base64 (the brain bridge is text-only); entries return a count line
// followed by framed path/text pairs.

fn frame_field(out: &mut String, value: Option<&str>) {
    match value {
        None => out.push_str("-1\n"),
        Some(v) => {
            out.push_str(&format!("{}\n", v.encode_utf16().count()));
            out.push_str(v);
            out.push('\n');
        }
    }
}

fn unframe_one(input: &str) -> Option<Option<String>> {
    let (line, rest) = input.split_once('\n')?;
    let n: i64 = line.trim().parse().ok()?;
    if n < 0 {
        return Some(None);
    }
    let mut taken = String::new();
    let mut units = 0i64;
    for c in rest.chars() {
        if units >= n {
            break;
        }
        units += c.len_utf16() as i64;
        taken.push(c);
    }
    if units != n {
        return None;
    }
    Some(Some(taken))
}

// ----- Jsonc.strip (exact port) -----

fn jsonc_strip(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut quote = ' ';
    while i < n {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < n {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == quote {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' | '\'' => {
                in_string = true;
                quote = c;
                out.push(c);
                i += 1;
            }
            '/' if i + 1 < n && chars[i + 1] == '/' => {
                i += 2;
                while i < n && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if i + 1 < n && chars[i + 1] == '*' => {
                i += 2;
                while i + 1 < n && !(chars[i] == '*' && chars[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    jsonc_remove_trailing_commas(&out)
}

fn jsonc_remove_trailing_commas(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut in_string = false;
    let mut quote = ' ';
    while i < n {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < n {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == quote {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            in_string = true;
            quote = c;
            out.push(c);
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < n && chars[j].is_whitespace() {
                j += 1;
            }
            if j < n && (chars[j] == '}' || chars[j] == ']') {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

// ----- minimal lenient JSON (kotlinx Json { isLenient = true }) -----
//
// Only what CustomConfig/SingBoxJson read: objects, arrays and
// primitives. Primitive content mirrors JsonPrimitive.content
// (JsonNull -> "null"); contentOrNull is None for JsonNull.
// Unquoted literals are accepted (lenient mode); single-quoted
// strings are not (they parse as unquoted literals, quotes included,
// exactly as kotlinx does). Depth is capped so hostile nesting
// cannot overflow the stack; Kotlin would fail such input too,
// just later.

#[derive(Debug, Clone, PartialEq)]
enum JVal {
    Obj(Vec<(String, JVal)>),
    Arr(Vec<JVal>),
    /// (content, is_null)
    Prim(String, bool),
}

impl JVal {
    fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(fields) => fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn as_obj(&self) -> Option<&JVal> {
        matches!(self, JVal::Obj(_)).then_some(self)
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(items) => Some(items),
            _ => None,
        }
    }
    /// JsonPrimitive.content; None when not a primitive.
    fn prim_content(&self) -> Option<&str> {
        match self {
            JVal::Prim(content, _) => Some(content),
            _ => None,
        }
    }
    /// JsonPrimitive.contentOrNull; None for JsonNull / non-primitive.
    fn content_or_null(&self) -> Option<&str> {
        match self {
            JVal::Prim(content, false) => Some(content),
            _ => None,
        }
    }
}

struct JParser {
    chars: Vec<char>,
    pos: usize,
}

const JSON_MAX_DEPTH: usize = 512;

impl JParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, c: char) -> Option<()> {
        self.skip_ws();
        if self.peek() == Some(c) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }
    fn parse_root(&mut self) -> Option<JVal> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.chars.len() {
            return None;
        }
        Some(value)
    }
    fn parse_value(&mut self, depth: usize) -> Option<JVal> {
        if depth > JSON_MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            '{' => {
                self.pos += 1;
                let mut fields = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Some(JVal::Obj(fields));
                }
                loop {
                    self.skip_ws();
                    let key = if self.peek() == Some('"') {
                        self.parse_string()?
                    } else {
                        self.parse_literal()?
                    };
                    self.expect(':')?;
                    let value = self.parse_value(depth + 1)?;
                    fields.push((key, value));
                    self.skip_ws();
                    match self.peek()? {
                        ',' => {
                            self.pos += 1;
                        }
                        '}' => {
                            self.pos += 1;
                            return Some(JVal::Obj(fields));
                        }
                        _ => return None,
                    }
                }
            }
            '[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Some(JVal::Arr(items));
                }
                loop {
                    items.push(self.parse_value(depth + 1)?);
                    self.skip_ws();
                    match self.peek()? {
                        ',' => {
                            self.pos += 1;
                        }
                        ']' => {
                            self.pos += 1;
                            return Some(JVal::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            '"' => Some(JVal::Prim(self.parse_string()?, false)),
            _ => {
                let literal = self.parse_literal()?;
                let is_null = literal == "null";
                Some(JVal::Prim(literal, is_null))
            }
        }
    }
    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some('"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&hi)
                                && self.peek() == Some('\\')
                                && self.chars.get(self.pos + 1) == Some(&'u')
                            {
                                let save = self.pos;
                                self.pos += 2;
                                if let Some(lo) = self.parse_hex4() {
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let code =
                                            0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                        out.push(char::from_u32(code)?);
                                        continue;
                                    }
                                }
                                self.pos = save;
                                out.push('\u{fffd}');
                            } else {
                                // Lone surrogates cannot exist in a Rust
                                // String; Kotlin would keep the raw unit.
                                out.push(char::from_u32(hi).unwrap_or('\u{fffd}'));
                            }
                        }
                        _ => return None,
                    }
                }
                // Lenient mode tolerates raw control characters.
                c => out.push(c),
            }
        }
    }
    fn parse_hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = self.peek()?;
            self.pos += 1;
            value = value * 16 + c.to_digit(16)?;
        }
        Some(value)
    }
    fn parse_literal(&mut self) -> Option<String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ' ' | '\t' | '\n' | '\r' | ',' | '}' | ']' | ':') {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        Some(self.chars[start..self.pos].iter().collect())
    }
}

fn parse_json_lenient(text: &str) -> Option<JVal> {
    let stripped = jsonc_strip(text);
    let mut parser = JParser {
        chars: stripped.chars().collect(),
        pos: 0,
    };
    parser.parse_root()
}

// ----- SingBoxJson.isSingBox (shape detection only) -----

const SB_PROXY_TYPES: &[&str] = &[
    "socks", "http", "shadowsocks", "vmess", "trojan", "naive", "hysteria", "shadowtls",
    "vless", "tuic", "hysteria2", "anytls", "tor", "ssh", "snell", "shadowsocksr", "sudoku",
    "mieru", "trusttunnel", "juicity", "shadowquic",
];
const SB_ENDPOINT_TYPES: &[&str] = &[
    "wireguard", "tailscale", "openvpn-client", "ikev2-client", "masque-client", "openconnect",
    "openvpn",
];
const SB_NON_SERVER_TYPES: &[&str] = &["direct", "block", "dns", "selector", "urltest", "bridge"];

fn sb_type(obj: &JVal) -> Option<String> {
    obj.get("type")
        .and_then(|v| v.content_or_null())
        .map(|s| s.to_lowercase())
}

fn sb_looks_like_entry(obj: &JVal) -> bool {
    !obj.contains_key("protocol") && sb_type(obj).is_some()
}

fn sb_is_outbound(obj: &JVal) -> bool {
    if obj.contains_key("protocol") {
        return false;
    }
    match sb_type(obj) {
        Some(t) => {
            SB_PROXY_TYPES.contains(&t.as_str())
                || SB_ENDPOINT_TYPES.contains(&t.as_str())
                || SB_NON_SERVER_TYPES.contains(&t.as_str())
        }
        None => false,
    }
}

fn sb_is_config(root: &JVal) -> bool {
    let mut entries: Vec<&JVal> = Vec::new();
    for key in ["outbounds", "endpoints"] {
        if let Some(items) = root.get(key).and_then(|v| v.as_arr()) {
            entries.extend(items.iter().filter(|it| it.as_obj().is_some()));
        }
    }
    if entries.is_empty() {
        let inbounds: Vec<&JVal> = root
            .get("inbounds")
            .and_then(|v| v.as_arr())
            .map(|items| items.iter().filter(|it| it.as_obj().is_some()).collect())
            .unwrap_or_default();
        return !inbounds.is_empty()
            && inbounds
                .iter()
                .all(|it| it.contains_key("type") && !it.contains_key("protocol"));
    }
    entries.iter().all(|it| sb_looks_like_entry(it))
        && entries.iter().any(|it| sb_is_outbound(it))
}

fn singbox_is_singbox(text: &str) -> bool {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return false;
    }
    let root = match parse_json_lenient(trimmed) {
        Some(root) => root,
        None => return false,
    };
    match &root {
        JVal::Arr(items) => {
            let objects: Vec<&JVal> =
                items.iter().filter(|it| it.as_obj().is_some()).collect();
            !objects.is_empty()
                && objects.iter().all(|it| sb_looks_like_entry(it))
                && objects.iter().any(|it| sb_is_outbound(it))
        }
        JVal::Obj(_) => {
            if (sb_is_outbound(&root) && root.get("server").is_some())
                || (sb_type(&root)
                    .map(|t| SB_ENDPOINT_TYPES.contains(&t.as_str()))
                    .unwrap_or(false)
                    && root.get("peers").is_some())
            {
                return true;
            }
            sb_is_config(&root)
        }
        _ => false,
    }
}

// ----- CustomConfig -----

const CUSTOM_PROXY_PROTOCOLS: &[&str] = &[
    "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard", "hysteria2",
    "hysteria",
];
const CUSTOM_UDP_PROTOCOLS: &[&str] = &["wireguard", "hysteria2", "hysteria"];
const CUSTOM_SERVERLESS_PROTOCOLS: &[&str] =
    &["freedom", "direct", "blackhole", "block", "dns", "loopback"];

pub fn custom_looks_like(text: &str) -> bool {
    let t = jsonc_strip(text);
    let t = t.trim();
    if !t.starts_with('{') && !t.starts_with('[') {
        return false;
    }
    t.contains("outbounds") && !singbox_is_singbox(t)
}

pub fn custom_label(protocol: Option<&str>) -> String {
    match protocol {
        Some(p) => format!("{} · Custom", p.to_uppercase()),
        None => "Custom".to_string(),
    }
}

/// (remarks, protocol, address, port) mirroring CustomConfig.inspect.
pub fn custom_inspect(
    raw_json: &str,
) -> (Option<String>, Option<String>, Option<String>, Option<i32>) {
    let root = match parse_json_lenient(raw_json) {
        Some(root) => root,
        None => return (None, None, None, None),
    };
    let obj = match root.as_obj() {
        Some(obj) => obj.clone(),
        None => return (None, None, None, None),
    };
    let remarks = obj
        .get("remarks")
        .and_then(|v| v.prim_content())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string());
    let outbound = obj
        .get("outbounds")
        .and_then(|v| v.as_arr())
        .and_then(|items| {
            items
                .iter()
                .filter(|it| it.as_obj().is_some())
                .find(|ob| {
                    ob.get("protocol")
                        .and_then(|v| v.prim_content())
                        .map(|p| CUSTOM_PROXY_PROTOCOLS.contains(&p.to_lowercase().as_str()))
                        .unwrap_or(false)
                })
                .cloned()
        });
    let protocol = outbound
        .as_ref()
        .and_then(|ob| ob.get("protocol"))
        .and_then(|v| v.prim_content())
        .map(|s| s.to_string());
    let settings = outbound
        .as_ref()
        .and_then(|ob| ob.get("settings"))
        .and_then(|v| v.as_obj())
        .cloned();
    let node = settings
        .as_ref()
        .and_then(|s| s.get("vnext"))
        .and_then(|v| v.as_arr())
        .and_then(|items| items.first())
        .and_then(|v| v.as_obj())
        .cloned()
        .or_else(|| {
            settings
                .as_ref()
                .and_then(|s| s.get("servers"))
                .and_then(|v| v.as_arr())
                .and_then(|items| items.first())
                .and_then(|v| v.as_obj())
                .cloned()
        })
        .or(settings);
    let address = node
        .as_ref()
        .and_then(|n| n.get("address"))
        .and_then(|v| v.prim_content())
        .map(|s| s.to_string());
    let port = node
        .as_ref()
        .and_then(|n| n.get("port"))
        .and_then(|v| v.prim_content())
        .and_then(|s| s.parse::<i32>().ok());
    (remarks, protocol, address, port)
}

fn custom_inspect_wire(raw_json: &str) -> String {
    let (remarks, protocol, address, port) = custom_inspect(raw_json);
    let mut out = String::new();
    frame_field(&mut out, remarks.as_deref());
    frame_field(&mut out, protocol.as_deref());
    frame_field(&mut out, address.as_deref());
    frame_field(&mut out, port.map(|p| p.to_string()).as_deref());
    out
}

pub fn custom_is_serverless(raw_json: &str) -> bool {
    let obj = match parse_json_lenient(raw_json) {
        Some(root) if root.as_obj().is_some() => root,
        _ => return false,
    };
    let protocols: Vec<String> = obj
        .get("outbounds")
        .and_then(|v| v.as_arr())
        .map(|items| {
            items
                .iter()
                .filter_map(|ob| {
                    ob.as_obj()
                        .and_then(|o| o.get("protocol"))
                        .and_then(|v| v.prim_content())
                        .map(|p| p.to_lowercase())
                })
                .collect()
        })
        .unwrap_or_default();
    !protocols.is_empty()
        && protocols
            .iter()
            .all(|p| CUSTOM_SERVERLESS_PROTOCOLS.contains(&p.as_str()))
        && protocols.iter().any(|p| p == "freedom" || p == "direct")
}

pub fn custom_tcp_probeable(raw_json: &str) -> bool {
    let obj = match parse_json_lenient(raw_json) {
        Some(root) if root.as_obj().is_some() => root,
        _ => return false,
    };
    let outbounds: Vec<&JVal> = match obj.get("outbounds").and_then(|v| v.as_arr()) {
        Some(items) => items.iter().filter(|it| it.as_obj().is_some()).collect(),
        None => return false,
    };
    let has_dialer = outbounds.iter().any(|ob| {
        ob.get("streamSettings")
            .and_then(|v| v.as_obj())
            .and_then(|s| s.get("sockopt"))
            .and_then(|v| v.as_obj())
            .map(|sockopt| sockopt.get("dialerProxy").is_some())
            .unwrap_or(false)
    });
    if has_dialer {
        return false;
    }
    let proxy = outbounds.iter().find(|ob| {
        ob.get("protocol")
            .and_then(|v| v.prim_content())
            .map(|p| CUSTOM_PROXY_PROTOCOLS.contains(&p.to_lowercase().as_str()))
            .unwrap_or(false)
    });
    match proxy
        .and_then(|ob| ob.get("protocol"))
        .and_then(|v| v.prim_content())
        .map(|p| p.to_lowercase())
    {
        Some(protocol) => !CUSTOM_UDP_PROTOCOLS.contains(&protocol.as_str()),
        None => false,
    }
}

// ----- ConfigArchive: ZIP reading (ZipInputStream semantics) -----
//
// Streaming local-header walk like java.util.zip.ZipInputStream:
// stops at the central directory / first garbage, unsupported or
// encrypted entries end the walk keeping what was collected, a bad
// CRC or oversized entry is skipped, entry names decode as UTF-8
// (strict; failure retries the whole archive as ISO-8859-1 unless
// the EFS flag forces UTF-8, mirroring the Kotlin fallback).

const ARCHIVE_MAX_ENTRIES: usize = 5_000;
const ARCHIVE_MAX_ENTRY_BYTES: usize = 1 << 20;
const ARCHIVE_MAX_TOTAL_BYTES: u64 = 64 << 20;
const ARCHIVE_SKIPPED: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "pdf", "apk", "exe", "dll", "so", "zip",
    "rar", "7z", "gz", "tgz", "tar", "xz", "mp3", "mp4", "mkv", "doc", "docx", "xls", "xlsx",
];

pub fn archive_is_zip(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4B && bytes[2] == 0x03 && bytes[3] == 0x04
}

pub fn archive_entry_base_name(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = match name.rfind('.') {
        Some(i) => &name[..i],
        None => name,
    };
    stem.trim().to_string()
}

pub fn archive_entry_is_ovpn(path: &str) -> bool {
    path.to_lowercase().ends_with(".ovpn")
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

struct InflateSink {
    stored: Vec<u8>,
    total: u64,
    crc: u32,
    window: [u8; 32768],
    window_pos: usize,
}

impl InflateSink {
    fn new() -> Self {
        InflateSink {
            stored: Vec::new(),
            total: 0,
            crc: 0xFFFF_FFFF,
            window: [0; 32768],
            window_pos: 0,
        }
    }
    fn push(&mut self, byte: u8) {
        if self.stored.len() < ARCHIVE_MAX_ENTRY_BYTES {
            self.stored.push(byte);
        }
        self.total += 1;
        self.crc = CRC_TABLE[((self.crc ^ byte as u32) & 0xFF) as usize] ^ (self.crc >> 8);
        self.window[self.window_pos] = byte;
        self.window_pos = (self.window_pos + 1) & 32767;
    }
    fn push_slice(&mut self, data: &[u8]) {
        for &b in data {
            self.push(b);
        }
    }
    fn copy_from_window(&mut self, distance: usize, length: usize) -> Option<()> {
        if distance == 0 || distance > 32768 || distance as u64 > self.total {
            return None;
        }
        for _ in 0..length {
            let idx = (self.window_pos + 32768 - distance) & 32767;
            let byte = self.window[idx];
            self.push(byte);
        }
        Some(())
    }
    fn crc_final(&self) -> u32 {
        self.crc ^ 0xFFFF_FFFF
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }
    fn bits(&mut self, need: u32) -> Option<u32> {
        while self.bit_count < need {
            let byte = *self.data.get(self.byte_pos)?;
            self.byte_pos += 1;
            self.bit_buf |= (byte as u32) << self.bit_count;
            self.bit_count += 8;
        }
        let value = if need == 0 {
            0
        } else {
            self.bit_buf & ((1u32 << need) - 1)
        };
        self.bit_buf >>= need;
        self.bit_count -= need;
        Some(value)
    }
    fn align_byte(&mut self) {
        let drop = self.bit_count % 8;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }
    fn read_aligned(&mut self, out: &mut [u8]) -> Option<()> {
        // After align_byte, whole bytes may still sit in bit_buf.
        let mut i = 0;
        while self.bit_count >= 8 && i < out.len() {
            out[i] = (self.bit_buf & 0xFF) as u8;
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            i += 1;
        }
        let rest = out.len() - i;
        if self.byte_pos + rest > self.data.len() {
            return None;
        }
        out[i..].copy_from_slice(&self.data[self.byte_pos..self.byte_pos + rest]);
        self.byte_pos += rest;
        Some(())
    }
    fn consumed(&self) -> usize {
        self.byte_pos - (self.bit_count / 8) as usize
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Option<Huffman> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return None;
            }
            counts[len as usize] += 1;
        }
        if counts[0] as usize == lengths.len() {
            return Some(Huffman {
                counts,
                symbols: Vec::new(),
            });
        }
        // Reject over-subscribed / incomplete codes (single-code
        // incomplete distance code is the one legal exception,
        // handled by the caller padding to two codes).
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return None;
            }
        }
        if left > 0 {
            return None;
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let total: usize = counts[1..].iter().map(|c| *c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Some(Huffman { counts, symbols })
    }
    fn decode(&self, reader: &mut BitReader) -> Option<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_block(
    reader: &mut BitReader,
    sink: &mut InflateSink,
    lit: &Huffman,
    dist: &Huffman,
) -> Option<()> {
    loop {
        let symbol = lit.decode(reader)?;
        match symbol {
            0..=255 => sink.push(symbol as u8),
            256 => return Some(()),
            257..=285 => {
                let idx = (symbol - 257) as usize;
                let length = LENGTH_BASE[idx] + reader.bits(LENGTH_EXTRA[idx])? as usize;
                let dist_symbol = dist.decode(reader)? as usize;
                if dist_symbol >= 30 {
                    return None;
                }
                let distance =
                    DIST_BASE[dist_symbol] + reader.bits(DIST_EXTRA[dist_symbol])? as usize;
                sink.copy_from_window(distance, length)?;
            }
            _ => return None,
        }
    }
}

/// Raw DEFLATE. Returns (sink, consumed input bytes).
fn inflate(data: &[u8]) -> Option<(InflateSink, usize)> {
    let mut reader = BitReader::new(data);
    let mut sink = InflateSink::new();
    loop {
        let last = reader.bits(1)?;
        let block_type = reader.bits(2)?;
        match block_type {
            0 => {
                reader.align_byte();
                let mut header = [0u8; 4];
                reader.read_aligned(&mut header)?;
                let len = u16::from_le_bytes([header[0], header[1]]) as usize;
                let nlen = u16::from_le_bytes([header[2], header[3]]);
                if len as u16 != !nlen {
                    return None;
                }
                let mut remaining = len;
                let mut chunk = [0u8; 8192];
                while remaining > 0 {
                    let take = remaining.min(chunk.len());
                    reader.read_aligned(&mut chunk[..take])?;
                    sink.push_slice(&chunk[..take]);
                    remaining -= take;
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                lit_lengths[0..144].fill(8);
                lit_lengths[144..256].fill(9);
                lit_lengths[256..280].fill(7);
                lit_lengths[280..288].fill(8);
                let lit = Huffman::new(&lit_lengths)?;
                let dist = Huffman::new(&[5u8; 32])?;
                inflate_block(&mut reader, &mut sink, &lit, &dist)?;
            }
            2 => {
                let hlit = reader.bits(5)? as usize + 257;
                let hdist = reader.bits(5)? as usize + 1;
                let hclen = reader.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 32 {
                    return None;
                }
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut code_lengths = [0u8; 19];
                for &slot in ORDER.iter().take(hclen) {
                    code_lengths[slot] = reader.bits(3)? as u8;
                }
                let code_huff = Huffman::new(&code_lengths)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut i = 0;
                while i < total {
                    let symbol = code_huff.decode(&mut reader)?;
                    match symbol {
                        0..=15 => {
                            lengths[i] = symbol as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return None;
                            }
                            let prev = lengths[i - 1];
                            let repeat = 3 + reader.bits(2)? as usize;
                            if i + repeat > total {
                                return None;
                            }
                            for _ in 0..repeat {
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let repeat = 3 + reader.bits(3)? as usize;
                            if i + repeat > total {
                                return None;
                            }
                            i += repeat;
                        }
                        18 => {
                            let repeat = 11 + reader.bits(7)? as usize;
                            if i + repeat > total {
                                return None;
                            }
                            i += repeat;
                        }
                        _ => return None,
                    }
                }
                if lengths[256] == 0 {
                    return None;
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let mut dist_lengths = lengths[hlit..].to_vec();
                // A single distance code is legal if incomplete;
                // pad with a dummy code so the table validates.
                if dist_lengths.iter().filter(|l| **l != 0).count() == 1 {
                    if dist_lengths.len() < 2 {
                        dist_lengths.push(0);
                    }
                    let pos = dist_lengths.iter().position(|l| *l == 0).unwrap();
                    dist_lengths[pos] = dist_lengths.iter().copied().find(|l| *l != 0).unwrap();
                }
                let dist = Huffman::new(&dist_lengths)?;
                inflate_block(&mut reader, &mut sink, &lit, &dist)?;
            }
            _ => return None,
        }
        if last == 1 {
            break;
        }
    }
    reader.align_byte();
    Some((sink, reader.consumed()))
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}
fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *bytes.get(at)?,
        *bytes.get(at + 1)?,
        *bytes.get(at + 2)?,
        *bytes.get(at + 3)?,
    ]))
}
fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes.get(at..at + 8)?);
    Some(u64::from_le_bytes(raw))
}

/// One pass over the archive. Err(()) only for entry-name decoding
/// failure, which Kotlin retries with ISO-8859-1.
fn archive_read(bytes: &[u8], iso_names: bool) -> Result<Vec<(String, String)>, ()> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut total: u64 = 0;
    let mut pos = 0usize;
    while out.len() < ARCHIVE_MAX_ENTRIES {
        // Local file header signature; anything else ends the walk
        // (central directory, end record, garbage, truncation).
        if read_u32(bytes, pos) != Some(0x0403_4B50) {
            break;
        }
        let (flags, method, header_crc, mut comp_size, mut uncomp_size, name_len, extra_len) =
            match (
                read_u16(bytes, pos + 6),
                read_u16(bytes, pos + 8),
                read_u32(bytes, pos + 14),
                read_u32(bytes, pos + 18),
                read_u32(bytes, pos + 22),
                read_u16(bytes, pos + 26),
                read_u16(bytes, pos + 28),
            ) {
                (Some(f), Some(m), Some(c), Some(cs), Some(us), Some(nl), Some(el)) => {
                    (f, m, c, cs as u64, us as u64, nl as usize, el as usize)
                }
                _ => break,
            };
        let name_start = pos + 30;
        let extra_start = name_start + name_len;
        let data_start = extra_start + extra_len;
        if data_start > bytes.len() {
            break;
        }
        // ZIP64 extra field carries the real sizes when 0xFFFFFFFF.
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
            let mut at = extra_start;
            while at + 4 <= data_start {
                let (tag, size) = match (read_u16(bytes, at), read_u16(bytes, at + 2)) {
                    (Some(t), Some(s)) => (t, s as usize),
                    _ => break,
                };
                if tag == 0x0001 {
                    let mut field = at + 4;
                    if uncomp_size == 0xFFFF_FFFF {
                        if let Some(v) = read_u64(bytes, field) {
                            uncomp_size = v;
                        }
                        field += 8;
                    }
                    if comp_size == 0xFFFF_FFFF {
                        if let Some(v) = read_u64(bytes, field) {
                            comp_size = v;
                        }
                    }
                }
                at += 4 + size;
            }
        }
        let _ = uncomp_size;
        let name_bytes = &bytes[name_start..extra_start];
        let efs_utf8 = flags & 0x0800 != 0;
        let raw_name = if efs_utf8 || !iso_names {
            match std::str::from_utf8(name_bytes) {
                Ok(name) => name.to_string(),
                Err(_) => return Err(()),
            }
        } else {
            name_bytes.iter().map(|b| *b as char).collect()
        };
        let encrypted = flags & 0x0001 != 0;
        let has_descriptor = flags & 0x0008 != 0;
        if encrypted || (method != 0 && method != 8) || (method == 0 && has_descriptor) {
            // ZipInputStream fails the read/nextEntry here; Kotlin
            // keeps whatever was collected before this entry.
            break;
        }
        // Extract entry data: (stored bytes capped, full length, crc,
        // next header position). None = unreadable entry, skip it
        // when its extent is known, else stop.
        let extracted: Option<(Vec<u8>, u64, u32, usize)> = if has_descriptor {
            // Only deflated entries reach here; the stream itself
            // says where the data ends, then a descriptor follows.
            match inflate(&bytes[data_start..]) {
                Some((sink, consumed)) => {
                    let mut next = data_start + consumed;
                    let mut descriptor_crc = None;
                    if read_u32(bytes, next) == Some(0x0807_4B50) {
                        descriptor_crc = read_u32(bytes, next + 4);
                        // 12-byte descriptor, or 24-byte ZIP64 form:
                        // pick the one landing on a known signature.
                        let short = next + 16;
                        let long = next + 28;
                        let known = |at: usize| {
                            at >= bytes.len()
                                || matches!(
                                    read_u32(bytes, at),
                                    Some(0x0403_4B50) | Some(0x0201_4B50) | Some(0x0605_4B50)
                                )
                        };
                        next = if known(short) || !known(long) { short } else { long };
                    } else if read_u32(bytes, next).is_some() {
                        descriptor_crc = read_u32(bytes, next);
                        next += 12;
                    }
                    let crc = sink.crc_final();
                    if descriptor_crc.map(|c| c != crc).unwrap_or(false) {
                        // CRC mismatch: skip entry, keep walking.
                        pos = next.min(bytes.len());
                        continue;
                    }
                    Some((sink.stored, sink.total, crc, next))
                }
                None => None,
            }
        } else {
            let data_end = data_start.saturating_add(comp_size as usize);
            if data_end > bytes.len() {
                break;
            }
            let data = &bytes[data_start..data_end];
            if method == 0 {
                let crc = crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF;
                let stored = data[..data.len().min(ARCHIVE_MAX_ENTRY_BYTES)].to_vec();
                Some((stored, data.len() as u64, crc, data_end))
            } else {
                match inflate(data) {
                    Some((sink, _)) => {
                        let crc = sink.crc_final();
                        Some((sink.stored, sink.total, crc, data_end))
                    }
                    None => {
                        pos = data_end;
                        continue;
                    }
                }
            }
        };
        let (data, full_len, crc, next) = match extracted {
            Some(parts) => parts,
            None => break,
        };
        pos = next.min(bytes.len());
        if crc != header_crc && !has_descriptor {
            continue;
        }
        let path = raw_name.replace('\\', "/");
        let name = path.rsplit('/').next().unwrap_or("").to_string();
        let is_directory = raw_name.ends_with('/');
        if is_directory
            || name.is_empty()
            || name.starts_with('.')
            || path.starts_with("__MACOSX/")
        {
            continue;
        }
        let extension = match name.rfind('.') {
            Some(i) => name[i + 1..].to_lowercase(),
            None => String::new(),
        };
        if ARCHIVE_SKIPPED.contains(&extension.as_str()) {
            continue;
        }
        if full_len > ARCHIVE_MAX_ENTRY_BYTES as u64 {
            continue;
        }
        total += full_len;
        if total > ARCHIVE_MAX_TOTAL_BYTES {
            break;
        }
        let text = String::from_utf8_lossy(&data)
            .trim_start_matches('\u{feff}')
            .trim()
            .to_string();
        if text.is_empty() || text.contains('\u{0000}') {
            continue;
        }
        out.push((path, text));
    }
    Ok(out)
}

pub fn archive_entries(bytes: &[u8]) -> Vec<(String, String)> {
    match archive_read(bytes, false) {
        Ok(entries) => entries,
        Err(()) => archive_read(bytes, true).unwrap_or_default(),
    }
}

fn archive_entries_wire(input: &str) -> Option<String> {
    let bytes = if input.is_empty() {
        Vec::new()
    } else {
        base64_decode(input)?
    };
    let entries = archive_entries(&bytes);
    let mut out = format!("{}\n", entries.len());
    for (path, text) in &entries {
        frame_field(&mut out, Some(path));
        frame_field(&mut out, Some(text));
    }
    Some(out)
}

fn archive_is_zip_wire(input: &str) -> Option<String> {
    let bytes = if input.is_empty() {
        Vec::new()
    } else {
        base64_decode(input)?
    };
    Some(if archive_is_zip(&bytes) { "1" } else { "0" }.to_string())
}

#[cfg(test)]
mod custom_archive_tests {
    use super::*;

    fn cc(
        input: &str,
    ) -> (bool, bool, bool, Option<String>, Option<String>, Option<String>, Option<i32>, String)
    {
        let (remarks, protocol, address, port) = custom_inspect(input);
        let label = custom_label(protocol.as_deref());
        (
            custom_looks_like(input),
            custom_is_serverless(input),
            custom_tcp_probeable(input),
            remarks,
            protocol,
            address,
            port,
            label,
        )
    }

    fn expect(
        input: &str,
        looks: bool,
        serverless: bool,
        tcp: bool,
        remarks: Option<&str>,
        protocol: Option<&str>,
        address: Option<&str>,
        port: Option<i32>,
        label: &str,
    ) {
        let got = cc(input);
        assert_eq!(
            got,
            (
                looks,
                serverless,
                tcp,
                remarks.map(|s| s.to_string()),
                protocol.map(|s| s.to_string()),
                address.map(|s| s.to_string()),
                port,
                label.to_string(),
            ),
            "input: {input}"
        );
    }

    // Golden values below were produced by running the original
    // Kotlin CustomConfig (with Jsonc/SingBoxJson) on these inputs.
    #[test]
    fn custom_config_golden() {
        expect(
            r#"{"remarks":"My Server","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443}]}}]}"#,
            true, false, true, Some("My Server"), Some("vless"), Some("example.com"), Some(443),
            "VLESS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"freedom"},{"protocol":"trojan","settings":{"servers":[{"address":"t.example","port":"8443"}]}}]}"#,
            true, false, true, None, Some("trojan"), Some("t.example"), Some(8443),
            "TROJAN · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"socks","settings":{"address":"127.0.0.1","port":"+1080"}}]}"#,
            true, false, true, None, Some("socks"), Some("127.0.0.1"), Some(1080),
            "SOCKS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"wireguard","settings":{"address":"wg.example","port":51820}}]}"#,
            true, false, false, None, Some("wireguard"), Some("wg.example"), Some(51820),
            "WIREGUARD · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"hysteria2","settings":{"address":"h.example","port":443}}]}"#,
            true, false, false, None, Some("hysteria2"), Some("h.example"), Some(443),
            "HYSTERIA2 · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"freedom"},{"protocol":"dns"}]}"#,
            true, true, false, None, None, None, None, "Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"freedom"},{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1}]}}]}"#,
            true, false, true, None, Some("vless"), Some("a"), Some(1), "VLESS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"blackhole"}]}"#,
            true, false, false, None, None, None, None, "Custom",
        );
        expect(
            r#"{"outbounds":[{"type":"vless","server":"example.com","server_port":443}]}"#,
            false, false, false, None, None, None, None, "Custom",
        );
        expect(
            r#"{"endpoints":[{"type":"wireguard","peers":[{"address":"1.2.3.4","port":51820}]}],"outbounds":[{"type":"direct"}]}"#,
            false, false, false, None, None, None, None, "Custom",
        );
        expect(r#"[{"outbounds":[]}]"#, true, false, false, None, None, None, None, "Custom");
        expect(
            "// comment\n{\"remarks\":\"x\", /* c */ \"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example\",\"port\":443,}],},},],}",
            true, false, true, Some("x"), Some("vless"), Some("a.example"), Some(443),
            "VLESS · Custom",
        );
        expect(
            r#"{"remarks":"   ","outbounds":[{"protocol":"http","settings":{"address":"p.example","port":8080}}]}"#,
            true, false, true, None, Some("http"), Some("p.example"), Some(8080), "HTTP · Custom",
        );
        // JsonNull primitive content is the string "null" in Kotlin.
        expect(
            r#"{"remarks":null,"outbounds":[{"protocol":"http","settings":{"address":null,"port":null}}]}"#,
            true, false, true, Some("null"), Some("http"), Some("null"), None, "HTTP · Custom",
        );
        expect(
            r#"{"remarks":42,"outbounds":[{"protocol":7,"settings":{}}]}"#,
            true, false, false, Some("42"), None, None, None, "Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":443.0}]}}]}"#,
            true, false, true, None, Some("vless"), Some("a"), None, "VLESS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":"0443"}]}}]}"#,
            true, false, true, None, Some("vless"), Some("a"), Some(443), "VLESS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"vless","streamSettings":{"sockopt":{"dialerProxy":"chain"}},"settings":{"vnext":[{"address":"a","port":443}]}}]}"#,
            true, false, false, None, Some("vless"), Some("a"), Some(443), "VLESS · Custom",
        );
        expect(r#"{"outbounds":[}"#, true, false, false, None, None, None, None, "Custom");
        expect("", false, false, false, None, None, None, None, "Custom");
        expect(
            "vless://uuid@example.com:443",
            false, false, false, None, None, None, None, "Custom",
        );
        expect(
            "{outbounds:[{protocol:vless,settings:{address:example.com,port:443}}]}",
            true, false, true, None, Some("vless"), Some("example.com"), Some(443),
            "VLESS · Custom",
        );
        expect(
            "{'outbounds':[{'protocol':'vless','settings':{'address':'a.example','port':443}}]}",
            true, false, false, None, None, None, None, "Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"freedom","protocol":"vless","settings":{"address":"dup.example","port":443}}]}"#,
            true, false, true, None, Some("vless"), Some("dup.example"), Some(443),
            "VLESS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"VLESS","settings":{"vnext":[{"address":"UP.example","port":443}]}}]}"#,
            true, false, true, None, Some("VLESS"), Some("UP.example"), Some(443),
            "VLESS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[],"servers":[{"address":"s.example","port":10086}]}}]}"#,
            true, false, true, None, Some("vmess"), Some("s.example"), Some(10086),
            "VMESS · Custom",
        );
        expect(
            r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":["x"],"servers":[{"address":"s2.example","port":10087}]}}]}"#,
            true, false, true, None, Some("vmess"), Some("s2.example"), Some(10087),
            "VMESS · Custom",
        );
        expect(
            "{\"remarks\":\"سرور\\nیک=1\",\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"ss.example\",\"port\":8388}]}}]}",
            true, false, true, Some("سرور\nیک=1"), Some("shadowsocks"), Some("ss.example"),
            Some(8388), "SHADOWSOCKS · Custom",
        );
        expect(
            r#"{"inbounds":[{"port":10808,"protocol":"socks"}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":443}]}}]}"#,
            true, false, true, None, Some("vless"), Some("a"), Some(443), "VLESS · Custom",
        );
        expect(
            r#"{"remarks":"only"}"#,
            false, false, false, Some("only"), None, None, None, "Custom",
        );
        expect(
            r#"{"outbounds":{"protocol":"vless"}}"#,
            true, false, false, None, None, None, None, "Custom",
        );
        // Lenient-mode edges probed against the Kotlin original.
        expect(
            "{outbounds:[{protocol:vless,settings:{address:http://x.example,port:443}}]}",
            true, false, false, None, None, None, None, "Custom",
        );
        expect(
            "{remarks:tru,outbounds:[{protocol:vless,settings:{address:a,port:01}}]}",
            true, false, true, Some("tru"), Some("vless"), Some("a"), Some(1), "VLESS · Custom",
        );
        expect(
            "{\"remarks\":\"line1\nline2\",\"outbounds\":[]}",
            true, false, false, Some("line1\nline2"), None, None, None, "Custom",
        );
        expect(
            "{outbounds:[{protocol:vless,settings:{address:a,port:+443}}]}",
            true, false, true, None, Some("vless"), Some("a"), Some(443), "VLESS · Custom",
        );
        expect(
            "{\"remarks\":NaN,\"outbounds\":[]}",
            true, false, false, Some("NaN"), None, None, None, "Custom",
        );
        expect(
            "{\"remarks\":'single',\"outbounds\":[]}",
            true, false, false, Some("'single'"), None, None, None, "Custom",
        );
    }

    #[test]
    fn custom_wire_framing() {
        let wire = custom_inspect_wire(
            "{\"remarks\":\"سرور\\nیک=1\",\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"ss.example\",\"port\":8388}]}}]}",
        );
        assert_eq!(
            wire,
            "9\nسرور\nیک=1\n11\nshadowsocks\n10\nss.example\n4\n8388\n"
        );
        assert_eq!(custom_inspect_wire("nope"), "-1\n-1\n-1\n-1\n");
        assert_eq!(brain_call("custom_label", "-1\n").as_deref(), Some("Custom"));
        assert_eq!(
            brain_call("custom_label", "5\nvless\n").as_deref(),
            Some("VLESS · Custom")
        );
        assert_eq!(brain_call("custom_label", "junk"), None);
    }

    // --- archive fixtures: stored/deflated zips built in-code ---

    fn zip_entry(name: &[u8], data: &[u8], method: u16, flags: u16, compressed: &[u8]) -> Vec<u8> {
        let crc = crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(compressed);
        out
    }

    fn stored(name: &str, data: &[u8]) -> Vec<u8> {
        zip_entry(name.as_bytes(), data, 0, 0, data)
    }

    /// Fixed-Huffman literal-only DEFLATE stream (valid, if bulky).
    fn deflate_literals(data: &[u8]) -> Vec<u8> {
        let mut bits: Vec<bool> = Vec::new();
        let push_bits = |bits: &mut Vec<bool>, value: u32, count: u32| {
            for i in 0..count {
                bits.push((value >> i) & 1 == 1);
            }
        };
        push_bits(&mut bits, 1, 1); // final block
        push_bits(&mut bits, 1, 2); // fixed Huffman
        for &byte in data {
            // Fixed literal codes: 0-143 -> 8 bits from 0x30,
            // 144-255 -> 9 bits from 0x190. Huffman codes are
            // written most-significant bit first.
            let (code, len) = if byte < 144 {
                (0x30 + byte as u32, 8)
            } else {
                (0x190 + (byte as u32 - 144), 9)
            };
            for i in (0..len).rev() {
                bits.push((code >> i) & 1 == 1);
            }
        }
        // End of block: symbol 256 -> 7 bits, code 0.
        for _ in 0..7 {
            bits.push(false);
        }
        let mut out = vec![0u8; bits.len().div_ceil(8)];
        for (i, bit) in bits.iter().enumerate() {
            if *bit {
                out[i / 8] |= 1 << (i % 8);
            }
        }
        out
    }

    fn deflated(name: &str, data: &[u8]) -> Vec<u8> {
        zip_entry(name.as_bytes(), data, 8, 0x0800, &deflate_literals(data))
    }

    fn pairs(entries: Vec<(String, String)>) -> Vec<(String, String)> {
        entries
    }

    // Golden values produced by running the original Kotlin
    // ConfigArchive on equivalent archives.
    #[test]
    fn archive_golden_basic() {
        let mut zip = Vec::new();
        zip.extend(deflated("configs/server1.txt", b"vless://a@example.com:443#one\n"));
        zip.extend(deflated("client.ovpn", b"client\nremote vpn.example 1194\n"));
        zip.extend(deflated("image.png", &[1, 2, 3]));
        zip.extend(deflated(".hidden.txt", b"secret"));
        zip.extend(deflated("__MACOSX/._x.txt", b"junk"));
        zip.extend(deflated("dir/", b""));
        zip.extend(deflated("empty.txt", b"   \n"));
        zip.extend(deflated("nul.txt", &[97, 0, 98]));
        zip.extend(deflated("bom.txt", "﻿  hello bom  ".as_bytes()));
        zip.extend(deflated("UPPER.OVPN", b"client\n"));
        zip.extend(deflated("noext", b"plain text"));
        zip.extend(deflated("archive.zip", b"PK"));
        zip.extend(deflated("back\\slash.txt", b"win path"));
        assert!(archive_is_zip(&zip));
        assert_eq!(
            pairs(archive_entries(&zip)),
            vec![
                ("configs/server1.txt".into(), "vless://a@example.com:443#one".into()),
                ("client.ovpn".into(), "client\nremote vpn.example 1194".into()),
                ("bom.txt".into(), "hello bom".into()),
                ("UPPER.OVPN".into(), "client".into()),
                ("noext".into(), "plain text".into()),
                ("back/slash.txt".into(), "win path".into()),
            ]
        );
    }

    #[test]
    fn archive_golden_stored_and_junk() {
        let mut zip = stored("a.txt", b"stored text");
        zip.extend(stored("b.conf", b"[Interface]\n"));
        assert_eq!(
            archive_entries(&zip),
            vec![
                ("a.txt".to_string(), "stored text".to_string()),
                ("b.conf".to_string(), "[Interface]".to_string()),
            ]
        );
        assert!(!archive_is_zip(b"hello world"));
        assert!(archive_entries(b"hello world").is_empty());
        assert!(!archive_is_zip(b""));
        assert!(archive_entries(b"").is_empty());
        assert!(archive_is_zip(&[0x50, 0x4B, 0x03, 0x04]));
        assert!(archive_entries(&[0x50, 0x4B, 0x03, 0x04]).is_empty());
    }

    #[test]
    fn archive_golden_oversized_and_bad_crc() {
        let big = vec![b'a'; (1 << 20) + 10];
        let mut zip = deflated("big.txt", &big);
        zip.extend(deflated("small.txt", b"after big"));
        assert_eq!(
            archive_entries(&zip),
            vec![("small.txt".to_string(), "after big".to_string())]
        );
        let mut zip = stored("a.txt", b"crc text here");
        zip.extend(stored("b.txt", b"second"));
        let at = zip.windows(3).position(|w| w == b"crc").unwrap();
        zip[at] = b'X';
        assert_eq!(
            archive_entries(&zip),
            vec![("b.txt".to_string(), "second".to_string())]
        );
    }

    #[test]
    fn archive_golden_names_and_methods() {
        // ISO-8859-1 name without EFS: UTF-8 pass fails, ISO retry.
        let mut zip = zip_entry(b"caf\xe9.txt", b"iso name", 0, 0, b"iso name");
        zip.extend(stored("b.txt", b"second"));
        assert_eq!(
            archive_entries(&zip),
            vec![
                ("café.txt".to_string(), "iso name".to_string()),
                ("b.txt".to_string(), "second".to_string()),
            ]
        );
        // Same name with EFS: UTF-8 is forced, both passes fail.
        let mut zip = zip_entry(b"caf\xe9.txt", b"efs bad", 0, 0x0800, b"efs bad");
        zip.extend(stored("b.txt", b"second"));
        assert!(archive_entries(&zip).is_empty());
        // UTF-8 name with EFS.
        let zip = deflated("سرور.txt", b"utf8 name");
        assert_eq!(
            archive_entries(&zip),
            vec![("سرور.txt".to_string(), "utf8 name".to_string())]
        );
        // Unsupported method ends the walk.
        let mut zip = stored("a.txt", b"method text");
        zip.extend(stored("b.txt", b"second"));
        zip[8] = 99;
        zip[9] = 0;
        assert!(archive_entries(&zip).is_empty());
        // Encrypted flag ends the walk.
        let mut zip = zip_entry(b"a.txt", b"enc text", 0, 0x0001, b"enc text");
        zip.extend(stored("b.txt", b"second"));
        assert!(archive_entries(&zip).is_empty());
        // Garbage between entries stops the walk, keeping prior.
        let mut zip = stored("a.txt", b"first");
        zip.extend_from_slice(b"GARBAGE!");
        zip.extend(stored("b.txt", b"second"));
        assert_eq!(
            archive_entries(&zip),
            vec![("a.txt".to_string(), "first".to_string())]
        );
        // Truncated entry data drops the entry.
        let mut zip = stored("a.txt", b"full text here");
        zip.truncate(zip.len() - 5);
        assert!(archive_entries(&zip).is_empty());
    }

    #[test]
    fn archive_golden_descriptor_deflate() {
        let data = b"descriptor text ".repeat(20);
        let compressed = deflate_literals(&data);
        let crc = crc32_update(0xFFFF_FFFF, &data) ^ 0xFFFF_FFFF;
        let mut zip = Vec::new();
        zip.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0x0008u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&5u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(b"d.txt");
        zip.extend_from_slice(&compressed);
        zip.extend_from_slice(&0x0807_4B50u32.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend(stored("e.txt", b"after"));
        let entries = archive_entries(&zip);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "d.txt");
        assert_eq!(entries[0].1, String::from_utf8_lossy(&data).trim());
        assert_eq!(entries[1], ("e.txt".to_string(), "after".to_string()));
        // Stored + descriptor: Kotlin yields nothing.
        let mut zip = zip_entry(b"s.txt", b"stored descriptor", 0, 0x0008, b"stored descriptor");
        zip.extend(stored("e.txt", b"after"));
        assert!(archive_entries(&zip).is_empty());
    }

    #[test]
    fn archive_entry_meta_golden() {
        assert_eq!(archive_entry_base_name("a/b/server.ovpn"), "server");
        assert!(archive_entry_is_ovpn("a/b/server.ovpn"));
        assert_eq!(archive_entry_base_name("noext"), "noext");
        assert_eq!(archive_entry_base_name(".hidden"), "");
        assert_eq!(archive_entry_base_name("a/ spaced .txt"), "spaced");
        assert!(archive_entry_is_ovpn("UPPER.OVPN"));
        assert!(!archive_entry_is_ovpn("a.txt"));
    }

    #[test]
    fn archive_wire() {
        assert_eq!(brain_call("archive_is_zip", "").as_deref(), Some("0"));
        // base64 of PK\x03\x04
        assert_eq!(brain_call("archive_is_zip", "UEsDBA==").as_deref(), Some("1"));
        assert_eq!(brain_call("archive_entries", "").as_deref(), Some("0\n"));
        assert_eq!(brain_call("archive_entries", "!!!"), None);
        assert_eq!(
            brain_call("archive_entry_meta", "a/b/server.ovpn").as_deref(),
            Some("1\n6\nserver\n")
        );
    }

    #[test]
    fn inflate_dynamic_huffman_roundtrip_shape() {
        // Stored-block DEFLATE inside a zip entry.
        let data = b"stored block payload, stored block payload";
        let mut comp = vec![0x01u8];
        comp.extend_from_slice(&(data.len() as u16).to_le_bytes());
        comp.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        comp.extend_from_slice(data);
        let zip = zip_entry(b"s.txt", data, 8, 0, &comp);
        assert_eq!(
            archive_entries(&zip),
            vec![(
                "s.txt".to_string(),
                "stored block payload, stored block payload".to_string()
            )]
        );
    }
    #[test]
    fn archive_dynamic_huffman_real_zip() {
        // Real ZIP_DEFLATED archive (dynamic Huffman + backrefs),
        // verified against the Kotlin original: 2 entries.
        let zip = base64_decode("UEsDBBQAAAAIANOenV3k9GN3RAAAAIwKAAAHAAAAcmVwLnR4dO3K2xVAMBQF0VZOBXoignhdIvGqnqUGn/M5a3bqvNYc3KAq2jGrsVN9npZNtvuo9O6xvC/V1hZfgcFgMBgMBoPBP+EHUEsDBBQAAAAIANOenV0NA2AyeAAAALgLAAAHAAAAbWl4LnR4dFN0yzaLVvMusE7QDih1SDUIrXLNMo1S9cq3itfyL7FP0Q+pdMk0iVTxzLOM0/QrtkvWC65wzjCOUPbItYjV8C2yTdINKndKNwpXcs8xj1H3KbRJ1Aksc0wzDFMcNXnU5FGTR00eNXnU5FGTR00eNXnU5FGTqWQyAFBLAQIUAxQAAAAIANOenV3k9GN3RAAAAIwKAAAHAAAAAAAAAAAAAACAAQAAAAByZXAudHh0UEsBAhQDFAAAAAgA056dXQ0DYDJ4AAAAuAsAAAcAAAAAAAAAAAAAAIABaQAAAG1peC50eHRQSwUGAAAAAAIAAgBqAAAABgEAAAAA").unwrap();
        let entries = archive_entries(&zip);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "rep.txt");
        assert_eq!(
            entries[0].1,
            "the quick brown fox jumps over the lazy dog. ".repeat(60).trim()
        );
        assert_eq!(entries[1].0, "mix.txt");
        let expected: String = (0..3000)
            .map(|i| char::from_u32(33 + (i * 37) % 90).unwrap())
            .collect();
        assert_eq!(entries[1].1, expected.trim());
    }

}


// ---------- ConfigParser (domain/config/ConfigParser.kt) ----------
// Pure link / WireGuard-conf parsing for every protocol, mirroring
// the Kotlin implementation field-for-field. Kotlin stays as the
// verbatim fallback: an op returns None only where exact Kotlin
// semantics cannot cross the bridge (e.g. a non-ASCII decimal digit
// in a port, which Java's parseInt accepts, a lone surrogate in a
// VMess JSON string, or the exact Kotlin Base64 error message of a
// bare ss:// payload), and Kotlin then runs its own code unchanged.
//
// Wire format (base64 fields so whitespace/newlines survive):
//   ok\nkey=value lines; string values base64, nullable fields are
//   omitted when null (present-but-empty base64 is ""), ints plain,
//   bools 0/1, lists as <name>.count + <name>.<i>, the AWG map as
//   awg.count + awg.<i>.key/value, protocol as the enum name.
//   err\nkind=config|illegal_argument\nreason=<Reason or empty>\n
//   message=<base64>

enum CpErr {
    Config(String, Option<&'static str>),
    IllegalArg(String),
    Fallback,
}

type CpResult<T> = Result<T, CpErr>;

fn cp_cfg<T>(message: &str) -> CpResult<T> {
    Err(CpErr::Config(message.to_string(), None))
}

/// Kotlin Char.isWhitespace: space, \t..\r, U+001C..U+001F and the
/// Unicode space/line/paragraph separators (not U+0085, not U+FEFF).
fn cp_is_ws(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t'..='\r'
            | '\u{1c}'..='\u{1f}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

fn cp_trim(s: &str) -> &str {
    s.trim_matches(cp_is_ws)
}

fn cp_is_blank(s: &str) -> bool {
    s.chars().all(cp_is_ws)
}

fn cp_not_blank(s: &str) -> bool {
    !cp_is_blank(s)
}

fn cp_lower(s: &str) -> String {
    s.to_lowercase()
}

/// Kotlin String.equals(other, ignoreCase = true): char-wise
/// uppercase/lowercase comparison.
fn cp_eq_ignore_case(a: &str, b: &str) -> bool {
    let mut ai = a.chars();
    let mut bi = b.chars();
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if x == y {
                    continue;
                }
                if x.to_uppercase().eq(y.to_uppercase()) {
                    continue;
                }
                if x.to_lowercase().eq(y.to_lowercase()) {
                    continue;
                }
                return false;
            }
            _ => return false,
        }
    }
}

/// Kotlin String.toIntOrNull(): optional sign, digits, Int range.
/// Java also accepts non-ASCII decimal digits; those fall back.
fn cp_to_int(s: &str) -> CpResult<Option<i32>> {
    if s.chars().any(|c| !c.is_ascii() && c.is_numeric()) {
        return Err(CpErr::Fallback);
    }
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    Ok(s.parse::<i32>().ok())
}

/// Java String(bytes, UTF_8) replacement: maximal-subpart U+FFFD,
/// except a surrogate sequence ED A0..BF xx collapses to one U+FFFD
/// (Rust from_utf8_lossy would emit three).
fn cp_java_utf8_lossy(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
            continue;
        }
        let (len, lo, hi): (usize, u8, u8) = match b {
            0xC2..=0xDF => (2, 0x80, 0xBF),
            0xE0 => (3, 0xA0, 0xBF),
            0xE1..=0xEC => (3, 0x80, 0xBF),
            0xED => (3, 0x80, 0x9F),
            0xEE..=0xEF => (3, 0x80, 0xBF),
            0xF0 => (4, 0x90, 0xBF),
            0xF1..=0xF3 => (4, 0x80, 0xBF),
            0xF4 => (4, 0x80, 0x8F),
            _ => {
                out.push('\u{fffd}');
                i += 1;
                continue;
            }
        };
        // Valid prefix length of this sequence.
        let mut valid = 1;
        if i + 1 < bytes.len() && (lo..=hi).contains(&bytes[i + 1]) {
            valid = 2;
            while valid < len
                && i + valid < bytes.len()
                && (0x80..=0xBF).contains(&bytes[i + valid])
            {
                valid += 1;
            }
        }
        if valid == len {
            let s = std::str::from_utf8(&bytes[i..i + len]).unwrap_or("\u{fffd}");
            out.push_str(s);
            i += len;
        } else if b == 0xED
            && i + 1 < bytes.len()
            && (0xA0..=0xBF).contains(&bytes[i + 1])
        {
            // Surrogate: Java consumes ED + continuation(s) as one
            // malformed unit.
            let mut consumed = 2;
            if i + 2 < bytes.len() && (0x80..=0xBF).contains(&bytes[i + 2]) {
                consumed = 3;
            }
            out.push('\u{fffd}');
            i += consumed;
        } else {
            out.push('\u{fffd}');
            i += valid;
        }
    }
    out
}

/// ConfigParser.percentDecode (Kotlin body): %XX via signed hex
/// toIntOrNull(16), so "%-1" is byte 0xFF and "%+f" is 15.
fn cp_percent_decode(s: &str) -> CpResult<String> {
    if !s.contains('%') {
        return Ok(s.to_string());
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '%' && i + 2 < chars.len() {
            let (h1, h2) = (chars[i + 1], chars[i + 2]);
            if [h1, h2]
                .iter()
                .any(|h| !h.is_ascii() && (h.is_numeric() || h.is_alphabetic()))
            {
                return Err(CpErr::Fallback);
            }
            let hex: String = [h1, h2].iter().collect();
            if let Some(v) = cp_hex_signed(&hex) {
                out.push(v as u8);
                i += 3;
                continue;
            }
        }
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        i += 1;
    }
    Ok(cp_java_utf8_lossy(&out))
}

fn cp_hex_signed(s: &str) -> Option<i32> {
    let (sign, digits) = match s.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, s.strip_prefix('+').unwrap_or(s)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    i32::from_str_radix(digits, 16).ok().map(|v| sign * v)
}

/// ConfigParser.decodeBase64Utf8 (Kotlin body): trim, URL-safe
/// alphabet folded to standard, CR/LF dropped, padding completed,
/// then strict Kotlin Base64.Default (pad bits must be zero, no
/// symbols after the pad). None = Kotlin would throw.
fn cp_b64_decode_utf8(raw: &str) -> Option<String> {
    let cleaned: String = cp_trim(raw)
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .filter(|c| *c != '\n' && *c != '\r')
        .collect();
    let padded = match cleaned.chars().count() % 4 {
        2 => format!("{cleaned}=="),
        3 => format!("{cleaned}="),
        _ => cleaned,
    };
    let bytes = cp_b64_strict_decode(&padded)?;
    Some(cp_java_utf8_lossy(&bytes))
}

fn cp_b64_strict_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Some(Vec::new());
    }
    if b.len() % 4 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let pad_at = b.iter().position(|c| *c == b'=');
    let data_len = match pad_at {
        None => b.len(),
        Some(p) => {
            match p % 4 {
                2 => {
                    if b.len() != p + 2 || b[p + 1] != b'=' {
                        return None;
                    }
                    if val(b[p - 1])? & 0x0F != 0 {
                        return None;
                    }
                }
                3 => {
                    if b.len() != p + 1 {
                        return None;
                    }
                    if val(b[p - 1])? & 0x03 != 0 {
                        return None;
                    }
                }
                _ => return None,
            }
            p
        }
    };
    let mut out = Vec::with_capacity(b.len() * 3 / 4);
    let mut i = 0;
    while i < data_len {
        let take = (data_len - i).min(4);
        let mut vals = [0u32; 4];
        for (j, v) in vals.iter_mut().enumerate().take(take) {
            *v = val(b[i + j])?;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if take > 2 {
            out.push((n >> 8) as u8);
        }
        if take > 3 {
            out.push(n as u8);
        }
        i += 4;
    }
    Some(out)
}

/// Kotlin CharSequence.lineSequence(): splits on \r\n, \n or \r;
/// "" yields nothing, a trailing separator yields a final "".
fn cp_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                out.push(text[start..i].to_string());
                i += 1;
                start = i;
            }
            b'\r' => {
                out.push(text[start..i].to_string());
                i += if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    2
                } else {
                    1
                };
                start = i;
            }
            _ => i += 1,
        }
    }
    out.push(text[start..].to_string());
    out
}

fn cp_sub_before<'a>(s: &'a str, delim: char) -> &'a str {
    match s.find(delim) {
        Some(i) => &s[..i],
        None => s,
    }
}

fn cp_sub_after<'a>(s: &'a str, delim: char) -> &'a str {
    match s.find(delim) {
        Some(i) => &s[i + delim.len_utf8()..],
        None => "",
    }
}

fn cp_sub_before_last<'a>(s: &'a str, delim: char) -> &'a str {
    match s.rfind(delim) {
        Some(i) => &s[..i],
        None => s,
    }
}

fn cp_sub_after_last<'a>(s: &'a str, delim: char) -> &'a str {
    match s.rfind(delim) {
        Some(i) => &s[i + delim.len_utf8()..],
        None => "",
    }
}

fn cp_sub_after_last_or<'a>(s: &'a str, delim: char, missing: &'a str) -> &'a str {
    match s.rfind(delim) {
        Some(i) => &s[i + delim.len_utf8()..],
        None => missing,
    }
}

/// Kotlin substringAfter("://") on a link whose scheme matched.
fn cp_after_scheme(link: &str) -> &str {
    match link.find("://") {
        Some(i) => &link[i + 3..],
        None => link,
    }
}

fn cp_take_not_blank(s: Option<&str>) -> Option<String> {
    s.filter(|v| cp_not_blank(v)).map(|v| v.to_string())
}

fn cp_opt(s: Option<&str>) -> Option<String> {
    s.map(|v| v.to_string())
}

// ----- ServerConfig mirror (defaults = Kotlin data class) -----

#[derive(Clone)]
struct CpTransport {
    network: String,
    header_type: Option<String>,
    host: Option<String>,
    path: Option<String>,
    seed: Option<String>,
    quic_security: Option<String>,
    quic_key: Option<String>,
    mode: Option<String>,
    service_name: Option<String>,
    authority: Option<String>,
    xhttp_extra: Option<String>,
    kcp_mtu: Option<i32>,
    kcp_tti: Option<i32>,
    final_mask: Option<String>,
    headers: Option<String>,
    xdrive_settings: Option<String>,
}

impl Default for CpTransport {
    fn default() -> Self {
        CpTransport {
            network: "tcp".to_string(),
            header_type: None,
            host: None,
            path: None,
            seed: None,
            quic_security: None,
            quic_key: None,
            mode: None,
            service_name: None,
            authority: None,
            xhttp_extra: None,
            kcp_mtu: None,
            kcp_tti: None,
            final_mask: None,
            headers: None,
            xdrive_settings: None,
        }
    }
}

#[derive(Clone, Default)]
struct CpSecurity {
    security: String,
    sni: Option<String>,
    fingerprint: Option<String>,
    alpn: Option<String>,
    public_key: Option<String>,
    short_id: Option<String>,
    spider_x: Option<String>,
    ech_config_list: Option<String>,
    cipher_suites: Option<String>,
    verify_peer_cert_by_name: Option<String>,
    mldsa65_verify: Option<String>,
    allow_insecure: bool,
}

#[derive(Clone)]
struct CpServer {
    protocol: &'static str,
    remark: String,
    address: String,
    port: i32,
    user_id: String,
    alter_id: Option<i32>,
    encryption: String,
    vmess_security: String,
    flow: Option<String>,
    shadowsocks_method: Option<String>,
    transport: CpTransport,
    tls: CpSecurity,
    username: String,
    secret_key: String,
    peer_public_key: String,
    pre_shared_key: Option<String>,
    reserved: Option<String>,
    wireguard_mtu: Option<i32>,
    awg: Vec<(String, String)>,
    obfs_password: Option<String>,
    port_hopping: Option<String>,
    hop_interval: Option<String>,
    pinned_cert_sha256: Option<String>,
    local_addresses: Vec<String>,
    dns_servers: Vec<String>,
    wireguard_keepalive: Option<i32>,
    allowed_ips: Vec<String>,
    bandwidth_up: Option<String>,
    bandwidth_down: Option<String>,
    run_on_sing_box: bool,
}

impl CpServer {
    fn new(protocol: &'static str, remark: String, address: String, port: i32) -> Self {
        CpServer {
            protocol,
            remark,
            address,
            port,
            user_id: String::new(),
            alter_id: None,
            encryption: "none".to_string(),
            vmess_security: "auto".to_string(),
            flow: None,
            shadowsocks_method: None,
            transport: CpTransport::default(),
            tls: CpSecurity::default(),
            username: String::new(),
            secret_key: String::new(),
            peer_public_key: String::new(),
            pre_shared_key: None,
            reserved: None,
            wireguard_mtu: None,
            awg: Vec::new(),
            obfs_password: None,
            port_hopping: None,
            hop_interval: None,
            pinned_cert_sha256: None,
            local_addresses: Vec::new(),
            dns_servers: Vec::new(),
            wireguard_keepalive: None,
            allowed_ips: Vec::new(),
            bandwidth_up: None,
            bandwidth_down: None,
            run_on_sing_box: false,
        }
    }
}

// ----- LinkParts / query (insertion order, last value wins) -----

#[derive(Clone, Default)]
struct CpQuery(Vec<(String, String)>);

impl CpQuery {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    fn put(&mut self, key: String, value: String) {
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.0.push((key, value));
        }
    }
}

struct CpLink {
    user_info: String,
    host: String,
    port: Option<i32>,
    query: CpQuery,
    fragment: String,
}

fn cp_parse_link(input: &str) -> CpResult<CpLink> {
    let fragment = if input.contains('#') {
        cp_percent_decode(cp_sub_after(input, '#'))?
    } else {
        String::new()
    };
    let rest = cp_sub_before(input, '#');
    let query_str = if rest.contains('?') {
        cp_sub_after(rest, '?')
    } else {
        ""
    };
    let rest = cp_sub_before(rest, '?');
    let (user_info, host_port) = if rest.contains('@') {
        (
            cp_percent_decode(cp_sub_before_last(rest, '@'))?,
            cp_sub_after_last(rest, '@'),
        )
    } else {
        (String::new(), rest)
    };
    let host_port = cp_sub_before(host_port, '/');
    let (host, port) = if host_port.starts_with('[') {
        let host = cp_sub_before(cp_sub_after(host_port, '['), ']');
        let port_text = match host_port.find("]:") {
            Some(i) => &host_port[i + 2..],
            None => "",
        };
        (host.to_string(), cp_to_int(port_text)?)
    } else if host_port.contains(':') {
        (
            cp_sub_before_last(host_port, ':').to_string(),
            cp_to_int(cp_sub_after_last(host_port, ':'))?,
        )
    } else {
        (host_port.to_string(), None)
    };
    let mut query = CpQuery::default();
    if !query_str.is_empty() {
        for part in query_str.split('&') {
            if part.is_empty() {
                continue;
            }
            let k = cp_percent_decode(cp_sub_before(part, '='))?;
            let v = cp_percent_decode(cp_sub_after(part, '='))?;
            query.put(k, v);
        }
    }
    Ok(CpLink {
        user_info,
        host,
        port,
        query,
        fragment,
    })
}

fn cp_wants_sing_box(value: Option<&str>) -> bool {
    match value {
        Some(v) => {
            let v = cp_lower(cp_trim(v));
            v == "singbox" || v == "sing-box"
        }
        None => false,
    }
}

fn cp_transport_from(q: &CpQuery) -> CpResult<CpTransport> {
    let network = match q.get("type") {
        Some(t) => {
            let t = cp_trim(cp_sub_before(t, '#'));
            if t.is_empty() {
                "tcp".to_string()
            } else {
                t.to_string()
            }
        }
        None => "tcp".to_string(),
    };
    let host = match q.get("host") {
        Some(h) => Some(h.to_string()),
        None => {
            if q.get("type") == Some("ws") {
                cp_opt(q.get("sni"))
            } else {
                None
            }
        }
    };
    Ok(CpTransport {
        network,
        header_type: cp_opt(q.get("headerType")),
        host,
        path: cp_opt(q.get("path")),
        seed: cp_opt(q.get("seed")),
        quic_security: cp_opt(q.get("quicSecurity")),
        quic_key: cp_opt(q.get("key")),
        mode: cp_opt(q.get("mode")),
        service_name: cp_opt(q.get("serviceName")),
        authority: cp_opt(q.get("authority")),
        xhttp_extra: cp_opt(q.get("extra")),
        kcp_mtu: match q.get("mtu") {
            Some(v) => cp_to_int(v)?,
            None => None,
        },
        kcp_tti: match q.get("tti") {
            Some(v) => cp_to_int(v)?,
            None => None,
        },
        final_mask: cp_take_not_blank(q.get("fm")),
        headers: None,
        xdrive_settings: cp_take_not_blank(q.get("xdrive")),
    })
}

fn cp_security_from(q: &CpQuery, default_security: &str) -> CpSecurity {
    CpSecurity {
        security: if default_security == "tls" || default_security == "reality" {
            default_security.to_string()
        } else {
            String::new()
        },
        sni: cp_opt(q.get("sni")),
        fingerprint: cp_opt(q.get("fp")),
        alpn: cp_opt(q.get("alpn")),
        public_key: cp_opt(q.get("pbk")),
        short_id: cp_opt(q.get("sid")),
        spider_x: cp_opt(q.get("spx")),
        ech_config_list: cp_take_not_blank(q.get("ech").or_else(|| q.get("echConfigList"))),
        cipher_suites: cp_take_not_blank(q.get("cs")),
        verify_peer_cert_by_name: cp_take_not_blank(q.get("vcn")),
        mldsa65_verify: cp_take_not_blank(q.get("pqv")),
        allow_insecure: ["insecure", "allowInsecure", "allow_insecure"]
            .iter()
            .any(|k| q.get(k) == Some("1") || q.get(k).map(cp_lower).as_deref() == Some("true")),
    }
}

// ----- AwgConfig.from (canonical keys, KEYS order) -----

fn cp_awg_canonical_key(raw: &str) -> Option<&'static str> {
    let norm: String = cp_lower(cp_trim(raw))
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect();
    AWG_KEYS
        .iter()
        .copied()
        .find(|k| k.replace('_', "") == norm)
}

fn cp_awg_from(entries: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for key in AWG_KEYS {
        if let Some((_, v)) = entries
            .iter()
            .find(|(k, _)| cp_awg_canonical_key(k) == Some(*key))
        {
            let v = cp_trim(v);
            if !v.is_empty() {
                out.push((key.to_string(), v.to_string()));
            }
        }
    }
    out
}

// ----- per-protocol parsers -----

fn cp_parse_vless(link: &str) -> CpResult<CpServer> {
    let p = cp_parse_link(link.strip_prefix("vless://").unwrap_or(link))?;
    if cp_is_blank(&p.user_info) || cp_is_blank(&p.host) {
        return cp_cfg("Invalid vless link");
    }
    let q = &p.query;
    let flow = q.get("flow").unwrap_or("");
    let mut s = CpServer::new("VLESS", p.fragment.clone(), p.host.clone(), p.port.unwrap_or(443));
    s.user_id = p.user_info.clone();
    s.encryption = q.get("encryption").unwrap_or("none").to_string();
    s.flow = if flow.is_empty() {
        None
    } else {
        Some(flow.to_string())
    };
    s.transport = cp_transport_from(q)?;
    s.pinned_cert_sha256 = cp_take_not_blank(q.get("pcs"));
    s.tls = cp_security_from(q, q.get("security").unwrap_or(""));
    s.run_on_sing_box = cp_wants_sing_box(q.get("core"));
    Ok(s)
}

fn cp_parse_trojan(link: &str) -> CpResult<CpServer> {
    let p = cp_parse_link(link.strip_prefix("trojan://").unwrap_or(link))?;
    if cp_is_blank(&p.user_info) || cp_is_blank(&p.host) {
        return cp_cfg("Invalid trojan link");
    }
    let q = &p.query;
    let mut s = CpServer::new("TROJAN", p.fragment.clone(), p.host.clone(), p.port.unwrap_or(443));
    s.user_id = p.user_info.clone();
    s.transport = cp_transport_from(q)?;
    s.pinned_cert_sha256 = cp_take_not_blank(q.get("pcs"));
    s.tls = cp_security_from(q, q.get("security").unwrap_or("tls"));
    s.run_on_sing_box = cp_wants_sing_box(q.get("core"));
    Ok(s)
}

// ----- VMess JSON (kotlinx Json { isLenient = true }) -----
// Primitive content + isString are kept apart because ConfigParser's
// contentOrNull() returns "" for a quoted empty string but null for
// a blank literal, and "null" for JsonNull.

enum CpJson {
    Prim(String, bool),
    Obj(Vec<(String, CpJson)>),
    Arr,
}

struct CpJsonParser {
    chars: Vec<char>,
    pos: usize,
}

const CP_JSON_MAX_DEPTH: usize = 200;

impl CpJsonParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn parse_root(&mut self) -> CpResult<CpJson> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.chars.len() {
            return cp_cfg("Invalid vmess payload");
        }
        Ok(value)
    }
    fn parse_value(&mut self, depth: usize) -> CpResult<CpJson> {
        if depth > CP_JSON_MAX_DEPTH {
            return Err(CpErr::Fallback);
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let mut fields: Vec<(String, CpJson)> = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(CpJson::Obj(fields));
                }
                loop {
                    self.skip_ws();
                    let key = if self.peek() == Some('"') {
                        self.parse_string()?
                    } else {
                        self.parse_literal()?
                    };
                    self.skip_ws();
                    if self.peek() != Some(':') {
                        return cp_cfg("Invalid vmess payload");
                    }
                    self.pos += 1;
                    let value = self.parse_value(depth + 1)?;
                    if let Some(slot) = fields.iter_mut().find(|(k, _)| *k == key) {
                        slot.1 = value;
                    } else {
                        fields.push((key, value));
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.peek() == Some('}') {
                                return cp_cfg("Invalid vmess payload");
                            }
                        }
                        Some('}') => {
                            self.pos += 1;
                            return Ok(CpJson::Obj(fields));
                        }
                        _ => return cp_cfg("Invalid vmess payload"),
                    }
                }
            }
            Some('[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(CpJson::Arr);
                }
                loop {
                    self.parse_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.pos += 1;
                            self.skip_ws();
                            if self.peek() == Some(']') {
                                return cp_cfg("Invalid vmess payload");
                            }
                        }
                        Some(']') => {
                            self.pos += 1;
                            return Ok(CpJson::Arr);
                        }
                        _ => return cp_cfg("Invalid vmess payload"),
                    }
                }
            }
            Some('"') => Ok(CpJson::Prim(self.parse_string()?, true)),
            Some(_) => Ok(CpJson::Prim(self.parse_literal()?, false)),
            None => cp_cfg("Invalid vmess payload"),
        }
    }
    fn parse_string(&mut self) -> CpResult<String> {
        if self.peek() != Some('"') {
            return cp_cfg("Invalid vmess payload");
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = match self.peek() {
                Some(c) => c,
                None => return cp_cfg("Invalid vmess payload"),
            };
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = match self.peek() {
                        Some(e) => e,
                        None => return cp_cfg("Invalid vmess payload"),
                    };
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.peek() == Some('\\')
                                    && self.chars.get(self.pos + 1) == Some(&'u')
                                {
                                    let save = self.pos;
                                    self.pos += 2;
                                    match self.parse_hex4() {
                                        Ok(lo) if (0xDC00..0xE000).contains(&lo) => {
                                            let code =
                                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                            match char::from_u32(code) {
                                                Some(ch) => out.push(ch),
                                                None => return Err(CpErr::Fallback),
                                            }
                                        }
                                        _ => {
                                            self.pos = save;
                                            return Err(CpErr::Fallback);
                                        }
                                    }
                                } else {
                                    // Lone surrogate: Kotlin keeps the
                                    // raw UTF-16 unit; cannot cross.
                                    return Err(CpErr::Fallback);
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(CpErr::Fallback);
                            } else {
                                match char::from_u32(hi) {
                                    Some(ch) => out.push(ch),
                                    None => return Err(CpErr::Fallback),
                                }
                            }
                        }
                        _ => return cp_cfg("Invalid vmess payload"),
                    }
                }
                c => out.push(c),
            }
        }
    }
    fn parse_hex4(&mut self) -> CpResult<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            match self.peek().and_then(|c| c.to_digit(16)) {
                Some(d) => {
                    value = value * 16 + d;
                    self.pos += 1;
                }
                None => return cp_cfg("Invalid vmess payload"),
            }
        }
        Ok(value)
    }
    fn parse_literal(&mut self) -> CpResult<String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ' ' | '\t' | '\n' | '\r' | ',' | '}' | ']' | ':') {
                break;
            }
            if matches!(c, '"' | '{' | '[' | '\\') || (c.is_control() && c != '\t') {
                return Err(CpErr::Fallback);
            }
            self.pos += 1;
        }
        if self.pos == start {
            return cp_cfg("Invalid vmess payload");
        }
        Ok(self.chars[start..self.pos].iter().collect())
    }
}

fn cp_json_str(obj: &[(String, CpJson)], key: &str) -> CpResult<Option<String>> {
    match obj.iter().find(|(k, _)| k == key) {
        None => Ok(None),
        Some((_, CpJson::Prim(content, is_string))) => {
            if *is_string {
                Ok(Some(content.clone()))
            } else if cp_is_blank(content) {
                Ok(None)
            } else {
                Ok(Some(content.clone()))
            }
        }
        Some((_, CpJson::Obj(_))) => Err(CpErr::IllegalArg(
            "Element class kotlinx.serialization.json.JsonObject is not a JsonPrimitive"
                .to_string(),
        )),
        Some((_, CpJson::Arr)) => Err(CpErr::IllegalArg(
            "Element class kotlinx.serialization.json.JsonArray is not a JsonPrimitive"
                .to_string(),
        )),
    }
}

fn cp_parse_vmess(link: &str) -> CpResult<CpServer> {
    let payload = link.strip_prefix("vmess://").unwrap_or(link);
    if payload.contains('@') || (payload.contains('?') && payload.contains('&')) {
        return cp_parse_vmess_std(payload);
    }
    let fragment = cp_sub_after(payload, '#');
    let decoded = match cp_b64_decode_utf8(cp_sub_before(payload, '#')) {
        Some(d) => d,
        None => return cp_cfg("Invalid vmess payload"),
    };
    if decoded.contains('\u{feff}') {
        return Err(CpErr::Fallback);
    }
    let mut parser = CpJsonParser {
        chars: decoded.chars().collect(),
        pos: 0,
    };
    let obj = match parser.parse_root()? {
        CpJson::Obj(fields) => fields,
        _ => return cp_cfg("Invalid vmess payload"),
    };
    // Same evaluation order as Kotlin: net/type/host/path/tls/scy,
    // then the ServerConfig arguments in written order.
    let net_raw = cp_json_str(&obj, "net")?;
    let net = match net_raw.as_deref() {
        Some(n) => {
            let n = cp_trim(cp_sub_before(n, '#'));
            if n.is_empty() || cp_eq_ignore_case(n, "none") {
                "tcp".to_string()
            } else {
                n.to_string()
            }
        }
        None => "tcp".to_string(),
    };
    let typ = cp_json_str(&obj, "type")?;
    let host = cp_json_str(&obj, "host")?;
    let path = cp_json_str(&obj, "path")?;
    let tls_name = cp_json_str(&obj, "tls")?.unwrap_or_default();
    let scy = cp_json_str(&obj, "scy")?.unwrap_or_default();
    let is_grpc = net == "grpc";
    let is_kcp = net == "kcp" || net == "mkcp";

    let ps = cp_json_str(&obj, "ps")?;
    let remark = match ps.filter(|v| cp_not_blank(v)) {
        Some(v) => v,
        None => cp_percent_decode(fragment)?,
    };
    let address = cp_json_str(&obj, "add")?.unwrap_or_default();
    let port = match cp_json_str(&obj, "port")? {
        Some(v) => cp_to_int(&v)?.unwrap_or(443),
        None => 443,
    };
    let user_id = cp_json_str(&obj, "id")?.unwrap_or_default();
    let alter_id = match cp_json_str(&obj, "aid")? {
        Some(v) => cp_to_int(&v)?.unwrap_or(0),
        None => 0,
    };
    let extra = cp_json_str(&obj, "extra")?;
    let fm = cp_json_str(&obj, "fm")?;
    let authority = if is_grpc {
        host.clone()
    } else {
        cp_json_str(&obj, "authority")?
    };
    let mode = if is_grpc {
        typ.clone()
    } else {
        cp_json_str(&obj, "mode")?
    };
    let sni = cp_json_str(&obj, "sni")?;
    let fp = cp_json_str(&obj, "fp")?;
    let alpn = cp_json_str(&obj, "alpn")?;
    let cs = cp_json_str(&obj, "cs")?;
    let pbk = cp_json_str(&obj, "pbk")?;
    let sid = cp_json_str(&obj, "sid")?;
    let spx = cp_json_str(&obj, "spx")?;
    let pqv = cp_json_str(&obj, "pqv")?;
    let ech = cp_json_str(&obj, "ech")?;
    let vcn = cp_json_str(&obj, "vcn")?;
    let allow_insecure_raw = cp_json_str(&obj, "allowInsecure")?;
    let pcs = cp_json_str(&obj, "pcs")?;
    let core = cp_json_str(&obj, "core")?;

    let mut s = CpServer::new("VMESS", remark, address, port);
    s.user_id = user_id;
    s.alter_id = Some(alter_id);
    s.encryption = String::new();
    s.vmess_security = if scy.is_empty() { "auto".to_string() } else { scy };
    s.transport = CpTransport {
        network: net.clone(),
        header_type: if is_grpc || net == "xhttp" { None } else { typ },
        host: if is_grpc { None } else { host },
        path: if is_grpc || is_kcp { None } else { path.clone() },
        seed: if is_kcp { path.clone() } else { None },
        service_name: if is_grpc { path } else { None },
        authority,
        mode,
        xhttp_extra: extra.filter(|v| cp_not_blank(v)),
        final_mask: fm.filter(|v| cp_not_blank(v)),
        ..CpTransport::default()
    };
    s.tls = CpSecurity {
        security: tls_name,
        sni,
        fingerprint: fp,
        alpn,
        cipher_suites: cs.filter(|v| cp_not_blank(v)),
        public_key: pbk.filter(|v| cp_not_blank(v)),
        short_id: sid.filter(|v| cp_not_blank(v)),
        spider_x: spx.filter(|v| cp_not_blank(v)),
        mldsa65_verify: pqv.filter(|v| cp_not_blank(v)),
        ech_config_list: ech.filter(|v| cp_not_blank(v)),
        verify_peer_cert_by_name: vcn.filter(|v| cp_not_blank(v)),
        allow_insecure: allow_insecure_raw.as_deref() == Some("1")
            || allow_insecure_raw.as_deref().map(cp_lower).as_deref() == Some("true"),
    };
    s.pinned_cert_sha256 = pcs.filter(|v| cp_not_blank(v));
    s.run_on_sing_box = cp_wants_sing_box(core.as_deref());
    Ok(s)
}

fn cp_parse_vmess_std(payload: &str) -> CpResult<CpServer> {
    let p = cp_parse_link(payload)?;
    if cp_is_blank(&p.user_info) || cp_is_blank(&p.host) {
        return cp_cfg("Invalid vmess link");
    }
    let q = &p.query;
    let mut s = CpServer::new("VMESS", p.fragment.clone(), p.host.clone(), p.port.unwrap_or(443));
    s.user_id = p.user_info.clone();
    s.alter_id = Some(match q.get("aid") {
        Some(v) => cp_to_int(v)?.unwrap_or(0),
        None => 0,
    });
    s.encryption = String::new();
    s.vmess_security = q
        .get("encryption")
        .or_else(|| q.get("scy"))
        .filter(|v| cp_not_blank(v))
        .unwrap_or("auto")
        .to_string();
    s.transport = cp_transport_from(q)?;
    s.pinned_cert_sha256 = cp_take_not_blank(q.get("pcs"));
    s.tls = cp_security_from(q, q.get("security").unwrap_or(""));
    s.run_on_sing_box = cp_wants_sing_box(q.get("core"));
    Ok(s)
}

// ----- Shadowsocks + SIP003 plugin -----

fn cp_sip003_transport(plugin: &str) -> CpResult<(CpTransport, bool)> {
    let segments: Vec<&str> = plugin
        .split(';')
        .map(cp_trim)
        .filter(|seg| !seg.is_empty())
        .collect();
    let name = segments
        .first()
        .map(|seg| cp_lower(seg))
        .unwrap_or_default();
    let mut opts: Vec<(String, String)> = Vec::new();
    let mut flags: Vec<String> = Vec::new();
    for seg in segments.iter().skip(1) {
        match seg.find('=') {
            Some(i) => {
                let key = cp_lower(&seg[..i]);
                let value = seg[i + 1..].to_string();
                if let Some(slot) = opts.iter_mut().find(|(k, _)| *k == key) {
                    slot.1 = value;
                } else {
                    opts.push((key, value));
                }
            }
            None => flags.push(cp_lower(seg)),
        }
    }
    let opt = |key: &str| -> Option<&str> {
        opts.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    };
    let unsupported = |what: &str| -> CpErr {
        CpErr::Config(
            format!("Unsupported Shadowsocks plugin: {what}"),
            Some("UnsupportedSsPlugin"),
        )
    };
    match name.as_str() {
        "obfs-local" | "simple-obfs" | "obfs" => match opt("obfs").map(cp_lower).as_deref() {
            Some("http") => Ok((
                CpTransport {
                    network: "tcp".to_string(),
                    header_type: Some("http".to_string()),
                    host: cp_take_not_blank(opt("obfs-host")),
                    path: Some(
                        opt("obfs-uri")
                            .or_else(|| opt("path"))
                            .filter(|v| cp_not_blank(v))
                            .unwrap_or("/")
                            .to_string(),
                    ),
                    ..CpTransport::default()
                },
                false,
            )),
            Some("tls") => Err(unsupported("obfs=tls")),
            _ => Err(unsupported(plugin)),
        },
        "v2ray-plugin" => {
            let mode = opt("mode").map(cp_lower).unwrap_or_else(|| "websocket".to_string());
            if mode != "websocket" && mode != "ws" {
                return Err(unsupported(&format!("v2ray-plugin mode={mode}")));
            }
            Ok((
                CpTransport {
                    network: "ws".to_string(),
                    host: cp_take_not_blank(opt("host")),
                    path: Some(
                        opt("path")
                            .filter(|v| cp_not_blank(v))
                            .unwrap_or("/")
                            .to_string(),
                    ),
                    ..CpTransport::default()
                },
                flags.iter().any(|f| f == "tls"),
            ))
        }
        "shadow-tls" | "restls" => Err(unsupported(&name)),
        _ => Err(unsupported(plugin)),
    }
}

fn cp_parse_shadowsocks(link: &str) -> CpResult<CpServer> {
    let mut body = link.strip_prefix("ss://").unwrap_or(link);
    let fragment = cp_percent_decode(cp_sub_after(body, '#'))?;
    body = cp_sub_before(body, '#');
    let mut method = String::new();
    let mut password = String::new();
    let p: CpLink;
    if body.contains('@') {
        p = cp_parse_link(body)?;
        let decoded = cp_b64_decode_utf8(&p.user_info).unwrap_or_else(|| p.user_info.clone());
        if decoded.contains(':') {
            method = cp_sub_before(&decoded, ':').to_string();
            password = cp_sub_after(&decoded, ':').to_string();
        }
    } else {
        // Kotlin lets the Base64 IllegalArgumentException escape
        // here; its exact message is Kotlin's, so fall back.
        let decoded = match cp_b64_decode_utf8(cp_sub_before(body, '?')) {
            Some(d) => d,
            None => return Err(CpErr::Fallback),
        };
        let query_part = cp_sub_after(body, '?');
        let joined = if query_part.is_empty() {
            decoded.clone()
        } else {
            format!("{decoded}?{query_part}")
        };
        p = cp_parse_link(&joined)?;
        let creds = cp_sub_before_last(&decoded, '@');
        if creds.contains(':') {
            method = cp_sub_before(creds, ':').to_string();
            password = cp_sub_after(creds, ':').to_string();
        }
    }
    if cp_is_blank(&p.host) {
        return cp_cfg("Invalid shadowsocks link");
    }
    let normalised = cp_lower(cp_trim(&method));
    if normalised.is_empty() {
        return Err(CpErr::Config(
            "Shadowsocks link carries no cipher".to_string(),
            Some("MissingSsCipher"),
        ));
    }
    if normalised == "none" || normalised == "plain" {
        return Err(CpErr::Config(
            format!("Unsupported Shadowsocks cipher: {method}"),
            Some("UnsupportedSsCipher"),
        ));
    }
    let q = &p.query;
    let plugin = q.get("plugin").filter(|v| cp_not_blank(v));
    let mapped = match plugin {
        Some(plugin) => Some(cp_sip003_transport(plugin)?),
        None => None,
    };
    let mut s = CpServer::new(
        "SHADOWSOCKS",
        fragment,
        p.host.clone(),
        p.port.unwrap_or(443),
    );
    s.user_id = password;
    s.shadowsocks_method = Some(method);
    s.transport = match &mapped {
        Some((transport, _)) => transport.clone(),
        None => cp_transport_from(q)?,
    };
    s.pinned_cert_sha256 = cp_take_not_blank(q.get("pcs"));
    let default_security = match q.get("security") {
        Some(v) => v,
        None => {
            if mapped.as_ref().map(|(_, tls)| *tls) == Some(true) {
                "tls"
            } else {
                ""
            }
        }
    };
    s.tls = cp_security_from(q, default_security);
    s.run_on_sing_box = cp_wants_sing_box(q.get("core"));
    Ok(s)
}

// ----- SOCKS / HTTP -----

fn cp_has_path(body: &str) -> bool {
    let stripped = cp_sub_before(cp_sub_before(body, '#'), '?');
    // Kotlin substringAfterLast('@') returns the whole string when
    // there is no '@'.
    let authority = cp_sub_after_last_or(stripped, '@', stripped);
    !cp_sub_after(authority, '/').is_empty()
}

fn cp_parse_user_pass(link: &str, protocol: &'static str, scheme: &str) -> CpResult<CpServer> {
    let body = cp_after_scheme(link);
    if protocol == "HTTP" && cp_has_path(body) {
        return cp_cfg("A web address, not an HTTP proxy");
    }
    let p = cp_parse_link(body)?;
    if cp_is_blank(&p.host) {
        let id = if protocol == "HTTP" { "http" } else { "socks" };
        return cp_cfg(&format!("Invalid {id} link"));
    }
    let mut user = String::new();
    let mut pass = String::new();
    if cp_not_blank(&p.user_info) {
        let raw = &p.user_info;
        if raw.contains(':') {
            user = cp_sub_before(raw, ':').to_string();
            pass = cp_sub_after(raw, ':').to_string();
        } else {
            match cp_b64_decode_utf8(raw) {
                Some(decoded) if decoded.contains(':') => {
                    user = cp_sub_before(&decoded, ':').to_string();
                    pass = cp_sub_after(&decoded, ':').to_string();
                }
                _ => user = raw.clone(),
            }
        }
    }
    let mut s = CpServer::new(
        protocol,
        p.fragment.clone(),
        p.host.clone(),
        p.port
            .unwrap_or(if protocol == "HTTP" { 80 } else { 1080 }),
    );
    s.user_id = pass;
    s.username = user;
    s.transport = cp_transport_from(&p.query)?;
    s.transport.headers = p
        .query
        .get("headers")
        .filter(|v| protocol == "HTTP" && cp_not_blank(v))
        .map(|v| v.to_string());
    s.pinned_cert_sha256 = cp_take_not_blank(p.query.get("pcs"));
    let default_security = match p.query.get("security") {
        Some(v) => v,
        None => {
            if scheme == "https" {
                "tls"
            } else {
                ""
            }
        }
    };
    s.tls = cp_security_from(&p.query, default_security);
    s.run_on_sing_box = cp_wants_sing_box(p.query.get("core"));
    Ok(s)
}

// ----- Hysteria -----

fn cp_raw_port_spec(body: &str) -> Option<String> {
    let stripped = cp_sub_before(cp_sub_before(cp_sub_before(body, '#'), '?'), '/');
    let authority = cp_sub_after_last_or(stripped, '@', stripped);
    let spec = if authority.starts_with('[') {
        match authority.find("]:") {
            Some(i) => &authority[i + 2..],
            None => "",
        }
    } else {
        cp_sub_after(authority, ':')
    };
    let spec = cp_trim(spec);
    if spec.is_empty() {
        None
    } else {
        Some(spec.to_string())
    }
}

fn cp_parse_hysteria(link: &str) -> CpResult<CpServer> {
    let body = cp_after_scheme(link);
    let p = cp_parse_link(body)?;
    if cp_is_blank(&p.host) {
        return cp_cfg("Invalid hysteria link");
    }
    let port_spec = cp_raw_port_spec(body);
    let multi_port = port_spec.filter(|spec| spec.contains('-') || spec.contains(','));
    let mut first_port: Option<i32> = None;
    if let Some(spec) = &multi_port {
        for part in spec.split([',', '-']) {
            if let Some(v) = cp_to_int(cp_trim(part))? {
                first_port = Some(v);
                break;
            }
        }
    }
    let q = &p.query;
    let mut s = CpServer::new(
        "HYSTERIA",
        p.fragment.clone(),
        p.host.clone(),
        p.port.or(first_port).unwrap_or(443),
    );
    s.user_id = p.user_info.clone();
    s.secret_key = p.user_info.clone();
    s.tls = cp_security_from(q, "tls");
    s.transport = CpTransport {
        final_mask: cp_take_not_blank(q.get("fm")),
        ..CpTransport::default()
    };
    s.run_on_sing_box = cp_wants_sing_box(q.get("core"));
    s.obfs_password = cp_take_not_blank(q.get("obfs-password"));
    s.port_hopping = cp_take_not_blank(q.get("mport")).or(multi_port);
    s.hop_interval = q
        .get("hopInterval")
        .or_else(|| q.get("hop_interval"))
        .or_else(|| q.get("mportHopInt"))
        .map(|v| cp_trim(v).strip_suffix('s').unwrap_or(cp_trim(v)))
        .filter(|v| cp_not_blank(v))
        .map(|v| v.to_string());
    s.pinned_cert_sha256 = cp_take_not_blank(q.get("pinSHA256"));
    s.bandwidth_up = cp_take_not_blank(q.get("upmbps"));
    s.bandwidth_down = cp_take_not_blank(q.get("downmbps"));
    Ok(s)
}

// ----- MASQUE -----

fn cp_split_list(value: Option<&str>) -> Vec<String> {
    match value {
        Some(v) => v
            .split(',')
            .map(|part| cp_trim(part).to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        None => Vec::new(),
    }
}

fn cp_parse_masque(link: &str) -> CpResult<CpServer> {
    let p = cp_parse_link(cp_after_scheme(link))?;
    if cp_is_blank(&p.host) {
        return cp_cfg("Invalid masque link");
    }
    let q = &p.query;
    let (user, pass) = if p.user_info.contains(':') {
        (
            cp_sub_before(&p.user_info, ':').to_string(),
            cp_sub_after(&p.user_info, ':').to_string(),
        )
    } else {
        (p.user_info.clone(), String::new())
    };
    let mut s = CpServer::new("MASQUE", p.fragment.clone(), p.host.clone(), p.port.unwrap_or(443));
    s.username = user;
    s.user_id = pass;
    s.secret_key = cp_trim(q.get("privatekey").unwrap_or("")).to_string();
    s.peer_public_key = cp_trim(q.get("publickey").unwrap_or("")).to_string();
    s.local_addresses = cp_split_list(q.get("address"));
    s.dns_servers = cp_split_list(q.get("dns"));
    s.pinned_cert_sha256 = cp_take_not_blank(q.get("pcs"));
    s.transport = CpTransport {
        network: "masque".to_string(),
        host: cp_take_not_blank(q.get("host")),
        path: cp_take_not_blank(q.get("path")),
        headers: cp_take_not_blank(q.get("headers")),
        xhttp_extra: cp_take_not_blank(q.get("extra")),
        final_mask: cp_take_not_blank(q.get("fm")),
        ..CpTransport::default()
    };
    s.tls = cp_security_from(q, "tls");
    Ok(s)
}

// ----- WireGuard / AmneziaWG link -----

fn cp_link_key(raw: &str) -> String {
    cp_lower(cp_trim(raw))
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect()
}

fn cp_keepalive_seconds(value: Option<&str>) -> CpResult<Option<i32>> {
    match value {
        None => Ok(None),
        Some(v) => {
            let head = cp_trim(cp_sub_before(cp_trim(v), '-'));
            Ok(cp_to_int(head)?.filter(|n| *n > 0))
        }
    }
}

fn cp_wg_param<'a>(q: &'a CpQuery, names: &[&str]) -> Option<&'a str> {
    for name in names {
        if let Some((_, v)) = q.0.iter().find(|(k, _)| cp_link_key(k) == *name) {
            let v = cp_trim(v);
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn cp_parse_wireguard(link: &str, protocol: &'static str) -> CpResult<CpServer> {
    let p = cp_parse_link(cp_after_scheme(link))?;
    if cp_is_blank(&p.host) {
        return cp_cfg("Invalid wireguard link");
    }
    let q = &p.query;
    let addresses = cp_split_list(cp_wg_param(
        q,
        &["address", "ip", "localaddress", "addresses"],
    ));
    let awg = cp_awg_from(&q.0);
    let proto = if protocol == "AMNEZIAWG" || !awg.is_empty() {
        "AMNEZIAWG"
    } else {
        "WIREGUARD"
    };
    let mut s = CpServer::new(proto, p.fragment.clone(), p.host.clone(), p.port.unwrap_or(51820));
    s.secret_key = if cp_is_blank(&p.user_info) {
        cp_wg_param(q, &["privatekey", "secretkey", "key"])
            .unwrap_or("")
            .to_string()
    } else {
        p.user_info.clone()
    };
    s.peer_public_key = cp_wg_param(q, &["publickey", "pbk", "peerpublickey", "serverpublickey"])
        .unwrap_or("")
        .to_string();
    s.pre_shared_key = cp_wg_param(q, &["presharedkey", "psk"]).map(|v| v.to_string());
    s.local_addresses = addresses;
    s.reserved = cp_wg_param(q, &["reserved"]).map(|v| v.to_string());
    s.wireguard_mtu = match cp_wg_param(q, &["mtu"]) {
        Some(v) => cp_to_int(v)?,
        None => None,
    };
    s.wireguard_keepalive = cp_keepalive_seconds(cp_wg_param(
        q,
        &[
            "keepalive",
            "persistentkeepalive",
            "persistentkeepaliveinterval",
        ],
    ))?;
    s.allowed_ips = cp_split_list(cp_wg_param(q, &["allowedips"]));
    s.dns_servers = cp_split_list(cp_wg_param(q, &["dns"]));
    s.awg = awg;
    s.transport = CpTransport {
        final_mask: cp_take_not_blank(q.get("fm")),
        ..CpTransport::default()
    };
    s.run_on_sing_box = cp_wants_sing_box(q.get("core"));
    Ok(s)
}

// ----- WireGuard .conf -----

fn cp_wg_conf_like(text: &str) -> bool {
    let mut iface = false;
    let mut peer = false;
    for line in cp_lines(text) {
        let t = cp_trim(&line).trim_matches('\u{feff}');
        match cp_lower(t).as_str() {
            "[interface]" => iface = true,
            "[peer]" => peer = true,
            _ => {}
        }
    }
    iface && peer
}

fn cp_wg_conf_name(text: &str) -> String {
    for line in cp_lines(text) {
        let t = cp_trim(&line).trim_matches('\u{feff}');
        if !t.starts_with('#') && !t.starts_with(';') {
            continue;
        }
        let body = cp_trim(&t[1..]);
        let sep = body.char_indices().find(|(_, c)| *c == '=' || *c == ':');
        if let Some((i, c)) = sep {
            if i == 0 {
                continue;
            }
            let value = cp_trim(&body[i + c.len_utf8()..]);
            if !value.is_empty() && cp_eq_ignore_case(cp_trim(&body[..i]), "name") {
                return value.to_string();
            }
        }
    }
    String::new()
}

fn cp_map_put(map: &mut Vec<(String, String)>, key: String, value: String) {
    if let Some(slot) = map.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    } else {
        map.push((key, value));
    }
}

fn cp_map_get<'a>(map: &'a [(String, String)], key: &str) -> Option<&'a str> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn cp_parse_wireguard_conf(text: &str, remark: &str) -> CpResult<CpServer> {
    let mut section = String::new();
    let mut peers = 0usize;
    let mut iface: Vec<(String, String)> = Vec::new();
    let mut peer: Vec<(String, String)> = Vec::new();
    for raw_line in cp_lines(text) {
        let line = cp_trim(cp_sub_before(cp_sub_before(&raw_line, '#'), ';'));
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = cp_lower(line.trim_matches(['[', ']']));
            if section == "peer" {
                peers += 1;
            }
            continue;
        }
        let k = cp_lower(cp_trim(cp_sub_before_or_empty(line, '=')));
        let v = cp_trim(cp_sub_after(line, '='));
        if k.is_empty() || v.is_empty() || (section == "peer" && peers > 1) {
            continue;
        }
        let target = if section == "peer" { &mut peer } else { &mut iface };
        let previous = cp_map_get(target, &k).map(|v| v.to_string());
        let value = match previous {
            Some(prev) if matches!(k.as_str(), "address" | "allowedips" | "dns") => {
                format!("{prev}, {v}")
            }
            _ => v.to_string(),
        };
        cp_map_put(target, k, value);
    }
    let endpoint = cp_map_get(&peer, "endpoint").unwrap_or("");
    if cp_is_blank(endpoint) {
        return cp_cfg("Config has no [Peer] Endpoint");
    }
    let (host, port_text) = if endpoint.starts_with('[') {
        (
            cp_sub_before(cp_sub_after(endpoint, '['), ']').to_string(),
            cp_sub_after_last(endpoint, ':'),
        )
    } else {
        (
            cp_sub_before_last_or(endpoint, ':', endpoint).to_string(),
            cp_sub_after_last(endpoint, ':'),
        )
    };
    if cp_is_blank(&host) {
        return cp_cfg("Config has an invalid Endpoint");
    }
    // AwgConfig.from(iface + peer): peer wins, iface order kept.
    let mut merged = iface.clone();
    for (k, v) in &peer {
        cp_map_put(&mut merged, k.clone(), v.clone());
    }
    let awg = cp_awg_from(&merged);
    let proto = if awg.is_empty() { "WIREGUARD" } else { "AMNEZIAWG" };
    let remark = if cp_is_blank(remark) {
        let name = cp_wg_conf_name(text);
        if cp_is_blank(&name) {
            host.clone()
        } else {
            name
        }
    } else {
        remark.to_string()
    };
    let mut s = CpServer::new(
        proto,
        remark,
        host,
        cp_to_int(port_text)?.unwrap_or(51820),
    );
    s.secret_key = cp_map_get(&iface, "privatekey").unwrap_or("").to_string();
    s.peer_public_key = cp_map_get(&peer, "publickey").unwrap_or("").to_string();
    s.pre_shared_key = cp_take_not_blank(cp_map_get(&peer, "presharedkey"));
    s.local_addresses = cp_split_list(cp_map_get(&iface, "address"));
    s.dns_servers = cp_split_list(cp_map_get(&iface, "dns"));
    s.wireguard_mtu = match cp_map_get(&iface, "mtu") {
        Some(v) => cp_to_int(v)?,
        None => None,
    };
    s.wireguard_keepalive = cp_keepalive_seconds(cp_map_get(&peer, "persistentkeepalive"))?;
    s.allowed_ips = cp_split_list(cp_map_get(&peer, "allowedips"));
    s.awg = awg;
    Ok(s)
}

fn cp_sub_before_or_empty<'a>(s: &'a str, delim: char) -> &'a str {
    match s.find(delim) {
        Some(i) => &s[..i],
        None => "",
    }
}

fn cp_sub_before_last_or<'a>(s: &'a str, delim: char, missing: &'a str) -> &'a str {
    match s.rfind(delim) {
        Some(i) => &s[..i],
        None => missing,
    }
}

// ----- scheme dispatch (ConfigParser.parse) -----

fn cp_protocol_from_scheme(scheme: &str) -> Option<&'static str> {
    match cp_lower(scheme).as_str() {
        "vless" => Some("VLESS"),
        "vmess" => Some("VMESS"),
        "trojan" => Some("TROJAN"),
        "ss" | "shadowsocks" => Some("SHADOWSOCKS"),
        "socks" | "socks5" | "socks4" | "socks4a" => Some("SOCKS"),
        "http" | "https" => Some("HTTP"),
        "wireguard" | "wg" => Some("WIREGUARD"),
        "awg" | "amneziawg" => Some("AMNEZIAWG"),
        "hysteria" | "hysteria2" | "hy2" => Some("HYSTERIA"),
        "masque" => Some("MASQUE"),
        _ => None,
    }
}

fn cp_parse(link: &str) -> CpResult<CpServer> {
    let trimmed = cp_trim(link);
    let scheme = match trimmed.find("://") {
        Some(i) => cp_lower(&trimmed[..i]),
        None => String::new(),
    };
    let mut parsed = match cp_protocol_from_scheme(&scheme) {
        Some("VLESS") => cp_parse_vless(trimmed)?,
        Some("VMESS") => cp_parse_vmess(trimmed)?,
        Some("TROJAN") => cp_parse_trojan(trimmed)?,
        Some("SHADOWSOCKS") => cp_parse_shadowsocks(trimmed)?,
        Some("SOCKS") => cp_parse_user_pass(trimmed, "SOCKS", &scheme)?,
        Some("HTTP") => cp_parse_user_pass(trimmed, "HTTP", &scheme)?,
        Some("HYSTERIA") => cp_parse_hysteria(trimmed)?,
        Some("WIREGUARD") => cp_parse_wireguard(trimmed, "WIREGUARD")?,
        Some("AMNEZIAWG") => cp_parse_wireguard(trimmed, "AMNEZIAWG")?,
        Some("MASQUE") => cp_parse_masque(trimmed)?,
        _ => return cp_cfg("Unsupported or invalid link scheme"),
    };
    let is_warp = parsed.protocol == "MASQUE" && cp_not_blank(&parsed.secret_key);
    if parsed.run_on_sing_box && (parsed.protocol == "AMNEZIAWG" || is_warp) {
        parsed.run_on_sing_box = false;
    }
    Ok(parsed)
}

// ----- wire encoding -----

fn cp_wire_str(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push('=');
    out.push_str(&b64_encode(value.as_bytes()));
    out.push('\n');
}

fn cp_wire_opt_str(out: &mut String, key: &str, value: &Option<String>) {
    if let Some(v) = value {
        cp_wire_str(out, key, v);
    }
}

fn cp_wire_int(out: &mut String, key: &str, value: i32) {
    out.push_str(&format!("{key}={value}\n"));
}

fn cp_wire_opt_int(out: &mut String, key: &str, value: Option<i32>) {
    if let Some(v) = value {
        cp_wire_int(out, key, v);
    }
}

fn cp_wire_list(out: &mut String, key: &str, values: &[String]) {
    out.push_str(&format!("{key}.count={}\n", values.len()));
    for (i, v) in values.iter().enumerate() {
        cp_wire_str(out, &format!("{key}.{i}"), v);
    }
}

fn cp_wire_server(s: &CpServer) -> String {
    let mut out = String::from("ok\n");
    out.push_str(&format!("protocol={}\n", s.protocol));
    cp_wire_str(&mut out, "remark", &s.remark);
    cp_wire_str(&mut out, "address", &s.address);
    cp_wire_int(&mut out, "port", s.port);
    cp_wire_str(&mut out, "userId", &s.user_id);
    cp_wire_opt_int(&mut out, "alterId", s.alter_id);
    cp_wire_str(&mut out, "encryption", &s.encryption);
    cp_wire_str(&mut out, "vmessSecurity", &s.vmess_security);
    cp_wire_opt_str(&mut out, "flow", &s.flow);
    cp_wire_opt_str(&mut out, "shadowsocksMethod", &s.shadowsocks_method);
    let t = &s.transport;
    cp_wire_str(&mut out, "transport.network", &t.network);
    cp_wire_opt_str(&mut out, "transport.headerType", &t.header_type);
    cp_wire_opt_str(&mut out, "transport.host", &t.host);
    cp_wire_opt_str(&mut out, "transport.path", &t.path);
    cp_wire_opt_str(&mut out, "transport.seed", &t.seed);
    cp_wire_opt_str(&mut out, "transport.quicSecurity", &t.quic_security);
    cp_wire_opt_str(&mut out, "transport.quicKey", &t.quic_key);
    cp_wire_opt_str(&mut out, "transport.mode", &t.mode);
    cp_wire_opt_str(&mut out, "transport.serviceName", &t.service_name);
    cp_wire_opt_str(&mut out, "transport.authority", &t.authority);
    cp_wire_opt_str(&mut out, "transport.xhttpExtra", &t.xhttp_extra);
    cp_wire_opt_int(&mut out, "transport.kcpMtu", t.kcp_mtu);
    cp_wire_opt_int(&mut out, "transport.kcpTti", t.kcp_tti);
    cp_wire_opt_str(&mut out, "transport.finalMask", &t.final_mask);
    cp_wire_opt_str(&mut out, "transport.headers", &t.headers);
    cp_wire_opt_str(&mut out, "transport.xdriveSettings", &t.xdrive_settings);
    let tls = &s.tls;
    cp_wire_str(&mut out, "tls.security", &tls.security);
    cp_wire_opt_str(&mut out, "tls.sni", &tls.sni);
    cp_wire_opt_str(&mut out, "tls.fingerprint", &tls.fingerprint);
    cp_wire_opt_str(&mut out, "tls.alpn", &tls.alpn);
    cp_wire_opt_str(&mut out, "tls.publicKey", &tls.public_key);
    cp_wire_opt_str(&mut out, "tls.shortId", &tls.short_id);
    cp_wire_opt_str(&mut out, "tls.spiderX", &tls.spider_x);
    cp_wire_opt_str(&mut out, "tls.echConfigList", &tls.ech_config_list);
    cp_wire_opt_str(&mut out, "tls.cipherSuites", &tls.cipher_suites);
    cp_wire_opt_str(
        &mut out,
        "tls.verifyPeerCertByName",
        &tls.verify_peer_cert_by_name,
    );
    cp_wire_opt_str(&mut out, "tls.mldsa65Verify", &tls.mldsa65_verify);
    out.push_str(&format!("tls.allowInsecure={}\n", tls.allow_insecure as u8));
    cp_wire_str(&mut out, "username", &s.username);
    cp_wire_str(&mut out, "secretKey", &s.secret_key);
    cp_wire_str(&mut out, "peerPublicKey", &s.peer_public_key);
    cp_wire_opt_str(&mut out, "preSharedKey", &s.pre_shared_key);
    cp_wire_opt_str(&mut out, "reserved", &s.reserved);
    cp_wire_opt_int(&mut out, "wireguardMtu", s.wireguard_mtu);
    out.push_str(&format!("awg.count={}\n", s.awg.len()));
    for (i, (k, v)) in s.awg.iter().enumerate() {
        cp_wire_str(&mut out, &format!("awg.{i}.key"), k);
        cp_wire_str(&mut out, &format!("awg.{i}.value"), v);
    }
    cp_wire_opt_str(&mut out, "obfsPassword", &s.obfs_password);
    cp_wire_opt_str(&mut out, "portHopping", &s.port_hopping);
    cp_wire_opt_str(&mut out, "hopInterval", &s.hop_interval);
    cp_wire_opt_str(&mut out, "pinnedCertSha256", &s.pinned_cert_sha256);
    cp_wire_list(&mut out, "localAddresses", &s.local_addresses);
    cp_wire_list(&mut out, "dnsServers", &s.dns_servers);
    cp_wire_opt_int(&mut out, "wireguardKeepalive", s.wireguard_keepalive);
    cp_wire_list(&mut out, "allowedIps", &s.allowed_ips);
    cp_wire_opt_str(&mut out, "bandwidthUp", &s.bandwidth_up);
    cp_wire_opt_str(&mut out, "bandwidthDown", &s.bandwidth_down);
    out.push_str(&format!("runOnSingBox={}\n", s.run_on_sing_box as u8));
    out.trim_end_matches('\n').to_string()
}

fn cp_wire_result(result: CpResult<CpServer>) -> Option<String> {
    match result {
        Ok(server) => Some(cp_wire_server(&server)),
        Err(CpErr::Config(message, reason)) => Some(format!(
            "err\nkind=config\nreason={}\nmessage={}",
            reason.unwrap_or(""),
            b64_encode(message.as_bytes())
        )),
        Err(CpErr::IllegalArg(message)) => Some(format!(
            "err\nkind=illegal_argument\nreason=\nmessage={}",
            b64_encode(message.as_bytes())
        )),
        Err(CpErr::Fallback) => None,
    }
}

pub fn config_parse_op(input: &str) -> Option<String> {
    cp_wire_result(cp_parse(input))
}

pub fn config_parse_wg_conf_op(input: &str) -> Option<String> {
    let m = parse_kv(input);
    let remark = b64_field(&m, "remarkB64")?;
    let text = b64_field(&m, "textB64")?;
    cp_wire_result(cp_parse_wireguard_conf(&text, &remark))
}

pub fn config_parse_link_op(input: &str) -> Option<String> {
    let p = match cp_parse_link(input) {
        Ok(p) => p,
        Err(_) => return None,
    };
    let mut out = String::from("ok\n");
    cp_wire_str(&mut out, "userInfo", &p.user_info);
    cp_wire_str(&mut out, "host", &p.host);
    cp_wire_opt_int(&mut out, "port", p.port);
    cp_wire_str(&mut out, "fragment", &p.fragment);
    out.push_str(&format!("query.count={}\n", p.query.0.len()));
    for (i, (k, v)) in p.query.0.iter().enumerate() {
        cp_wire_str(&mut out, &format!("query.{i}.key"), k);
        cp_wire_str(&mut out, &format!("query.{i}.value"), v);
    }
    Some(out.trim_end_matches('\n').to_string())
}

pub fn config_keepalive_op(input: &str) -> Option<String> {
    match cp_keepalive_seconds(Some(input)) {
        Ok(Some(v)) => Some(format!("ok\n{v}")),
        Ok(None) => Some("ok\n".to_string()),
        Err(_) => None,
    }
}

pub fn config_wg_conf_name_op(input: &str) -> Option<String> {
    Some(format!("ok\n{}", b64_encode(cp_wg_conf_name(input).as_bytes())))
}

pub fn config_percent_decode_op(input: &str) -> Option<String> {
    match cp_percent_decode(input) {
        Ok(v) => Some(format!("ok\n{}", b64_encode(v.as_bytes()))),
        Err(_) => None,
    }
}

pub fn config_base64_decode_utf8_op(input: &str) -> Option<String> {
    // Invalid input returns None so Kotlin's own decoder throws its
    // exact IllegalArgumentException.
    cp_b64_decode_utf8(input).map(|v| format!("ok\n{}", b64_encode(v.as_bytes())))
}

#[cfg(test)]
mod config_parser_tests {
    use super::*;

    fn wire(link: &str) -> BTreeMap<String, String> {
        let out = config_parse_op(link).unwrap_or_else(|| panic!("fallback for {link}"));
        let mut lines = out.lines();
        assert_eq!(lines.next(), Some("ok"), "{link} -> {out}");
        lines
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn err(link: &str) -> (String, String, String) {
        let out = config_parse_op(link).unwrap_or_else(|| panic!("fallback for {link}"));
        let m: BTreeMap<String, String> = out
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert!(out.starts_with("err\n"), "{link} -> {out}");
        (
            m["kind"].clone(),
            m["reason"].clone(),
            unb64(&m["message"]),
        )
    }

    fn unb64(v: &str) -> String {
        if v.is_empty() {
            String::new()
        } else {
            base64_decode_utf8(v).unwrap()
        }
    }

    fn f<'a>(m: &'a BTreeMap<String, String>, key: &str) -> String {
        unb64(m.get(key).unwrap_or_else(|| panic!("missing {key} in {m:?}")))
    }

    fn absent(m: &BTreeMap<String, String>, key: &str) {
        assert!(!m.contains_key(key), "{key} should be null in {m:?}");
    }

    #[test]
    fn vless_golden_full_and_defaults() {
        let m = wire("vless://uuid-1@example.com:8443?encryption=none&flow=xtls-rprx-vision&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D2048&security=tls&sni=sni.example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&pcs=abc123&core=sing-box#My%20Server");
        assert_eq!(m["protocol"], "VLESS");
        assert_eq!(f(&m, "remark"), "My Server");
        assert_eq!(f(&m, "address"), "example.com");
        assert_eq!(m["port"], "8443");
        assert_eq!(f(&m, "userId"), "uuid-1");
        assert_eq!(f(&m, "encryption"), "none");
        assert_eq!(f(&m, "flow"), "xtls-rprx-vision");
        assert_eq!(f(&m, "transport.network"), "ws");
        assert_eq!(f(&m, "transport.host"), "cdn.example.com");
        assert_eq!(f(&m, "transport.path"), "/ws?ed=2048");
        assert_eq!(f(&m, "tls.security"), "tls");
        assert_eq!(f(&m, "tls.sni"), "sni.example.com");
        assert_eq!(f(&m, "tls.fingerprint"), "chrome");
        assert_eq!(f(&m, "tls.alpn"), "h2,http/1.1");
        assert_eq!(f(&m, "pinnedCertSha256"), "abc123");
        assert_eq!(m["runOnSingBox"], "1");
        absent(&m, "alterId");
        absent(&m, "shadowsocksMethod");

        // defaults: port 443, tcp, no tls, encryption none
        let m = wire("vless://uuid@host.example");
        assert_eq!(m["port"], "443");
        assert_eq!(f(&m, "transport.network"), "tcp");
        assert_eq!(f(&m, "tls.security"), "");
        assert_eq!(f(&m, "remark"), "");
        absent(&m, "flow");

        // reality + ws host falls back to sni; duplicate query last wins
        let m = wire("vless://u@h:443?type=ws&security=reality&pbk=PUB&sid=ab&spx=%2F&sni=first&sni=second");
        assert_eq!(f(&m, "tls.security"), "reality");
        assert_eq!(f(&m, "tls.publicKey"), "PUB");
        assert_eq!(f(&m, "transport.host"), "second");
        assert_eq!(f(&m, "tls.sni"), "second");

        // boundary: uppercase scheme keeps the literal prefix in
        // userInfo (Kotlin removePrefix is case-sensitive)
        let m = wire("VLESS://uuid@host.example:443");
        assert_eq!(f(&m, "userId"), "VLESS://uuid");
        // security is case-sensitive, blank flow is kept
        let m = wire("vless://u@h?security=TLS&flow=%20");
        assert_eq!(f(&m, "tls.security"), "");
        assert_eq!(f(&m, "flow"), " ");
        // port boundaries: 0 and 65536 kept, overflow -> default
        assert_eq!(wire("vless://u@h:0")["port"], "0");
        assert_eq!(wire("vless://u@h:65536")["port"], "65536");
        assert_eq!(wire("vless://u@h:9999999999")["port"], "443");
        assert_eq!(wire("vless://u@[2001:db8::1]:8443")["port"], "8443");
        assert_eq!(f(&wire("vless://u@[2001:db8::1]:8443"), "address"), "2001:db8::1");
        // non-ASCII digit port: Java parseInt accepts, so fall back
        assert!(config_parse_op("vless://u@h:\u{664}\u{664}\u{663}").is_none());

        assert_eq!(err("vless://@host").2, "Invalid vless link");
        assert_eq!(err("vless://uuid@").2, "Invalid vless link");
        assert_eq!(err("vless://").2, "Invalid vless link");
    }

    #[test]
    fn vmess_json_golden() {
        let json = r#"{"v":"2","ps":"VM","add":"vm.example.com","port":"8443","id":"uuid","aid":"2","scy":"aes-128-gcm","net":"ws","type":"none","host":"cdn.example.com","path":"/vm","tls":"tls","sni":"sni.example.com","fp":"firefox","alpn":"h2","core":"singbox"}"#;
        let m = wire(&format!("vmess://{}", b64_encode(json.as_bytes())));
        assert_eq!(m["protocol"], "VMESS");
        assert_eq!(f(&m, "remark"), "VM");
        assert_eq!(f(&m, "address"), "vm.example.com");
        assert_eq!(m["port"], "8443");
        assert_eq!(m["alterId"], "2");
        assert_eq!(f(&m, "encryption"), "");
        assert_eq!(f(&m, "vmessSecurity"), "aes-128-gcm");
        assert_eq!(f(&m, "transport.network"), "ws");
        assert_eq!(f(&m, "transport.headerType"), "none");
        assert_eq!(f(&m, "transport.host"), "cdn.example.com");
        assert_eq!(f(&m, "tls.security"), "tls");
        assert_eq!(m["runOnSingBox"], "1");

        // grpc: path->serviceName, host->authority, type->mode
        let json = r#"{"add":"h","id":"u","net":"grpc","type":"multi","host":"auth.example","path":"svc","tls":"reality","pbk":"P","sid":"01"}"#;
        let m = wire(&format!("vmess://{}", b64_encode(json.as_bytes())));
        assert_eq!(f(&m, "transport.serviceName"), "svc");
        assert_eq!(f(&m, "transport.authority"), "auth.example");
        assert_eq!(f(&m, "transport.mode"), "multi");
        absent(&m, "transport.host");
        absent(&m, "transport.path");
        absent(&m, "transport.headerType");
        assert_eq!(f(&m, "tls.security"), "reality");
        assert_eq!(m["port"], "443");
        assert_eq!(m["alterId"], "0");
        assert_eq!(f(&m, "vmessSecurity"), "auto");

        // kcp: path->seed; net none -> tcp; numeric port/aid; ps null
        let json = r#"{"add":"h","id":"u","net":"kcp","path":"seedval","port":10086,"aid":0,"ps":null}"#;
        let m = wire(&format!("vmess://{}", b64_encode(json.as_bytes())));
        assert_eq!(f(&m, "transport.seed"), "seedval");
        absent(&m, "transport.path");
        assert_eq!(m["port"], "10086");
        assert_eq!(f(&m, "remark"), "null");
        let json = r#"{"add":"h","id":"u","net":"none"}"#;
        let m = wire(&format!("vmess://{}#Frag%20Name", b64_encode(json.as_bytes())));
        assert_eq!(f(&m, "transport.network"), "tcp");
        assert_eq!(f(&m, "remark"), "Frag Name");

        // empty object: no address/user validation in Kotlin
        let m = wire(&format!("vmess://{}", b64_encode(b"{}")));
        assert_eq!(f(&m, "address"), "");
        assert_eq!(f(&m, "userId"), "");
        // lenient unquoted keys/values
        let m = wire(&format!("vmess://{}", b64_encode(b"{add:h,port:8443,id:u}")));
        assert_eq!(f(&m, "address"), "h");
        assert_eq!(m["port"], "8443");

        assert_eq!(err("vmess://!!!not-base64!!!").2, "Invalid vmess payload");
        assert_eq!(
            err(&format!("vmess://{}", b64_encode(b"[1,2]"))).2,
            "Invalid vmess payload"
        );
        assert_eq!(
            err(&format!("vmess://{}", b64_encode(br#"{"add":"h",}"#))).2,
            "Invalid vmess payload"
        );
        // nested value for a read key: IllegalArgumentException escapes
        let (kind, _, message) = err(&format!(
            "vmess://{}",
            b64_encode(br#"{"add":{"x":1}}"#)
        ));
        assert_eq!(kind, "illegal_argument");
        assert!(message.contains("JsonObject is not a JsonPrimitive"), "{message}");
    }

    #[test]
    fn vmess_std_and_trojan_golden() {
        let m = wire("vmess://uuid@vm.example.com:443?encryption=chacha20-poly1305&aid=1&type=ws&security=tls#VMStd");
        assert_eq!(f(&m, "vmessSecurity"), "chacha20-poly1305");
        assert_eq!(m["alterId"], "1");
        assert_eq!(f(&m, "encryption"), "");
        assert_eq!(err("vmess://@h?x=1&y=2").2, "Invalid vmess link");

        let m = wire("trojan://p%40ss@tr.example.com:443?type=ws&host=cdn&path=%2Ftr&sni=sni#TR");
        assert_eq!(m["protocol"], "TROJAN");
        assert_eq!(f(&m, "userId"), "p@ss");
        assert_eq!(f(&m, "tls.security"), "tls");
        assert_eq!(f(&m, "encryption"), "none");
        absent(&m, "flow");
        // explicit security=none clears the tls default
        let m = wire("trojan://pw@h?security=none");
        assert_eq!(f(&m, "tls.security"), "");
        assert_eq!(err("trojan://@h").2, "Invalid trojan link");
    }

    #[test]
    fn shadowsocks_golden() {
        // plain method:password@host (password keeps its colon)
        let m = wire("ss://aes-256-gcm:p%40ss%3Aword@ss.example.com:8388#SS");
        assert_eq!(m["protocol"], "SHADOWSOCKS");
        assert_eq!(f(&m, "shadowsocksMethod"), "aes-256-gcm");
        assert_eq!(f(&m, "userId"), "p@ss:word");
        assert_eq!(m["port"], "8388");
        // base64 userinfo
        let creds = b64_encode(b"chacha20-ietf-poly1305:secret");
        let m = wire(&format!("ss://{creds}@ss.example.com:8388"));
        assert_eq!(f(&m, "shadowsocksMethod"), "chacha20-ietf-poly1305");
        assert_eq!(f(&m, "userId"), "secret");
        // whole-link base64 (SIP002 legacy) + query
        let whole = b64_encode(b"aes-128-gcm:pw@ss.example.com:8388");
        let m = wire(&format!("ss://{whole}?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws#Legacy"));
        assert_eq!(f(&m, "address"), "ss.example.com");
        assert_eq!(f(&m, "transport.network"), "ws");
        assert_eq!(f(&m, "transport.host"), "cdn.example.com");
        assert_eq!(f(&m, "transport.path"), "/ws");
        assert_eq!(f(&m, "tls.security"), "tls");
        assert_eq!(f(&m, "remark"), "Legacy");
        // obfs http plugin
        let m = wire("ss://aes-256-gcm:pw@h:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.example.com");
        assert_eq!(f(&m, "transport.headerType"), "http");
        assert_eq!(f(&m, "transport.host"), "www.example.com");
        assert_eq!(f(&m, "transport.path"), "/");
        assert_eq!(f(&m, "tls.security"), "");
        // method case preserved
        let m = wire("ss://AES-256-GCM:pw@h");
        assert_eq!(f(&m, "shadowsocksMethod"), "AES-256-GCM");
        assert_eq!(m["port"], "443");

        let (_, reason, message) = err("ss://none:pw@h:8388");
        assert_eq!(reason, "UnsupportedSsCipher");
        assert_eq!(message, "Unsupported Shadowsocks cipher: none");
        let (_, reason, _) = err("ss://plain:pw@h");
        assert_eq!(reason, "UnsupportedSsCipher");
        let (_, reason, message) = err(&format!("ss://{}@h", b64_encode(b"nocolon")));
        assert_eq!(reason, "MissingSsCipher");
        assert_eq!(message, "Shadowsocks link carries no cipher");
        let (_, reason, message) =
            err("ss://aes-256-gcm:pw@h?plugin=shadow-tls%3Bhost%3Dx");
        assert_eq!(reason, "UnsupportedSsPlugin");
        assert_eq!(message, "Unsupported Shadowsocks plugin: shadow-tls");
        let (_, reason, message) =
            err("ss://aes-256-gcm:pw@h?plugin=obfs-local%3Bobfs%3Dtls");
        assert_eq!(reason, "UnsupportedSsPlugin");
        assert_eq!(message, "Unsupported Shadowsocks plugin: obfs=tls");
        assert_eq!(err("ss://aes-256-gcm:pw@").2, "Invalid shadowsocks link");
        // bare payload that is not base64: Kotlin throws its own
        // IllegalArgumentException, so the op falls back
        assert!(config_parse_op("ss://!!!").is_none());
    }

    #[test]
    fn socks_http_golden() {
        let m = wire("socks5://user:pass@socks.example.com:1080#SOCKS");
        assert_eq!(m["protocol"], "SOCKS");
        assert_eq!(f(&m, "username"), "user");
        assert_eq!(f(&m, "userId"), "pass");
        let m = wire("socks://socks.example.com");
        assert_eq!(m["port"], "1080");
        assert_eq!(f(&m, "username"), "");
        // base64 userinfo without colon
        let m = wire(&format!(
            "socks://{}@h:1080",
            b64_encode(b"user:pass")
        ));
        assert_eq!(f(&m, "username"), "user");
        assert_eq!(f(&m, "userId"), "pass");

        let m = wire("http://user:pass@proxy.example.com:8080?headers=X-A%3A%20b#HTTP");
        assert_eq!(m["protocol"], "HTTP");
        assert_eq!(m["port"], "8080");
        assert_eq!(f(&m, "transport.headers"), "X-A: b");
        assert_eq!(f(&m, "tls.security"), "");
        let m = wire("https://proxy.example.com");
        assert_eq!(m["port"], "80");
        assert_eq!(f(&m, "tls.security"), "tls");
        // a web address is not an HTTP proxy; socks tolerates a path
        assert_eq!(
            err("http://example.com/some/page").2,
            "A web address, not an HTTP proxy"
        );
        let m = wire("socks://h:1080/path");
        assert_eq!(f(&m, "address"), "h");
        assert_eq!(err("socks://:1080").2, "Invalid socks link");
    }

    #[test]
    fn hysteria_golden() {
        let m = wire("hysteria2://authpass@hy.example.com:443?sni=sni.example.com&obfs-password=obfspw&pinSHA256=abc&upmbps=100&downmbps=200&insecure=1#HY");
        assert_eq!(m["protocol"], "HYSTERIA");
        assert_eq!(f(&m, "userId"), "authpass");
        assert_eq!(f(&m, "secretKey"), "authpass");
        assert_eq!(f(&m, "tls.security"), "tls");
        assert_eq!(m["tls.allowInsecure"], "1");
        assert_eq!(f(&m, "obfsPassword"), "obfspw");
        assert_eq!(f(&m, "pinnedCertSha256"), "abc");
        assert_eq!(f(&m, "bandwidthUp"), "100");
        assert_eq!(f(&m, "bandwidthDown"), "200");
        // port hopping from the authority, first port wins
        let m = wire("hy2://pw@hy.example.com:20000-30000?hopInterval=30s");
        assert_eq!(m["port"], "20000");
        assert_eq!(f(&m, "portHopping"), "20000-30000");
        assert_eq!(f(&m, "hopInterval"), "30");
        let m = wire("hysteria://pw@h:1234,5678?mport=9000-9010");
        assert_eq!(m["port"], "1234");
        assert_eq!(f(&m, "portHopping"), "9000-9010");
        assert_eq!(err("hysteria2://pw@").2, "Invalid hysteria link");
        // no userinfo: authority is the whole string
        let m = wire("hy2://hy.example.com:20000-30000");
        assert_eq!(m["port"], "20000");
        assert_eq!(f(&m, "portHopping"), "20000-30000");
    }

    #[test]
    fn wireguard_link_golden() {
        let m = wire("wireguard://PRIVKEY@wg.example.com:51820?publickey=PUBKEY&presharedkey=PSK&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&dns=1.1.1.1%2C8.8.8.8&mtu=1280&keepalive=25&allowedips=0.0.0.0%2F0%2C%3A%3A%2F0&reserved=1%2C2%2C3#WG");
        assert_eq!(m["protocol"], "WIREGUARD");
        assert_eq!(f(&m, "secretKey"), "PRIVKEY");
        assert_eq!(f(&m, "peerPublicKey"), "PUBKEY");
        assert_eq!(f(&m, "preSharedKey"), "PSK");
        assert_eq!(m["localAddresses.count"], "2");
        assert_eq!(f(&m, "localAddresses.0"), "10.0.0.2/32");
        assert_eq!(f(&m, "localAddresses.1"), "fd00::2/128");
        assert_eq!(f(&m, "dnsServers.1"), "8.8.8.8");
        assert_eq!(m["wireguardMtu"], "1280");
        assert_eq!(m["wireguardKeepalive"], "25");
        assert_eq!(f(&m, "allowedIps.1"), "::/0");
        assert_eq!(f(&m, "reserved"), "1,2,3");
        assert_eq!(m["awg.count"], "0");

        // aliases + AWG params promote to AMNEZIAWG and clear sing-box
        let m = wire("wg://wg.example.com?privateKey=PRIV&pbk=PUB&ip=10.0.0.3%2F32&jc=5&jmin=10&jmax=50&s1=0&h1=1&core=singbox");
        assert_eq!(m["protocol"], "AMNEZIAWG");
        assert_eq!(f(&m, "secretKey"), "PRIV");
        assert_eq!(f(&m, "peerPublicKey"), "PUB");
        assert_eq!(m["port"], "51820");
        assert_eq!(m["runOnSingBox"], "0");
        assert_eq!(m["awg.count"], "5");
        assert_eq!(f(&m, "awg.0.key"), "jc");
        assert_eq!(f(&m, "awg.0.value"), "5");
        // awg scheme without params stays AMNEZIAWG
        assert_eq!(wire("awg://KEY@h")["protocol"], "AMNEZIAWG");
        assert_eq!(err("wireguard://KEY@").2, "Invalid wireguard link");
    }

    #[test]
    fn masque_golden() {
        let m = wire("masque://user:pass@mq.example.com:443?privatekey=PRIV&publickey=PUB&address=172.16.0.2%2F32&dns=1.1.1.1&host=cdn.example.com&path=%2Fmasque&core=singbox#MQ");
        assert_eq!(m["protocol"], "MASQUE");
        assert_eq!(f(&m, "username"), "user");
        assert_eq!(f(&m, "userId"), "pass");
        assert_eq!(f(&m, "secretKey"), "PRIV");
        assert_eq!(f(&m, "peerPublicKey"), "PUB");
        assert_eq!(f(&m, "localAddresses.0"), "172.16.0.2/32");
        assert_eq!(f(&m, "transport.network"), "masque");
        assert_eq!(f(&m, "transport.host"), "cdn.example.com");
        assert_eq!(f(&m, "tls.security"), "tls");
        // Kotlin parseMasque never sets runOnSingBox
        assert_eq!(m["runOnSingBox"], "0");
        assert_eq!(err("masque://user@").2, "Invalid masque link");
    }

    #[test]
    fn wireguard_conf_golden() {
        let conf = "# Name = My WG\n[Interface]\nPrivateKey = PRIV\nAddress = 10.0.0.2/32\nAddress = fd00::2/128\nDNS = 1.1.1.1\nMTU = 1280\nJc = 5\nJmin = 10\n\n[Peer]\nPublicKey = PUB\nPresharedKey = PSK\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n\n[Peer]\nPublicKey = SECOND\nEndpoint = other.example.com:51820\n";
        let input = format!(
            "remarkB64=\ntextB64={}",
            b64_encode(conf.as_bytes())
        );
        let out = config_parse_wg_conf_op(&input).unwrap();
        let m: BTreeMap<String, String> = out
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(m["protocol"], "AMNEZIAWG");
        assert_eq!(f(&m, "remark"), "My WG");
        assert_eq!(f(&m, "address"), "wg.example.com");
        assert_eq!(m["port"], "51820");
        assert_eq!(f(&m, "secretKey"), "PRIV");
        assert_eq!(f(&m, "peerPublicKey"), "PUB");
        assert_eq!(f(&m, "preSharedKey"), "PSK");
        assert_eq!(m["localAddresses.count"], "2");
        assert_eq!(m["wireguardMtu"], "1280");
        assert_eq!(m["wireguardKeepalive"], "25");
        assert_eq!(m["awg.count"], "2");
        assert_eq!(f(&m, "awg.0.key"), "jc");

        // explicit remark wins; IPv6 endpoint; no AWG -> WIREGUARD
        let conf = "[Interface]\nPrivateKey = PRIV\n[Peer]\nPublicKey = PUB\nEndpoint = [2001:db8::1]:51821\n";
        let input = format!(
            "remarkB64={}\ntextB64={}",
            b64_encode(b"Given"),
            b64_encode(conf.as_bytes())
        );
        let out = config_parse_wg_conf_op(&input).unwrap();
        assert!(out.contains(&format!("remark={}", b64_encode(b"Given"))), "{out}");
        assert!(out.contains("protocol=WIREGUARD"), "{out}");
        assert!(out.contains("port=51821"), "{out}");

        let bad = "[Interface]\nPrivateKey = PRIV\n";
        let input = format!("remarkB64=\ntextB64={}", b64_encode(bad.as_bytes()));
        let out = config_parse_wg_conf_op(&input).unwrap();
        assert!(out.starts_with("err\n"), "{out}");
        assert!(out.contains(&b64_encode(b"Config has no [Peer] Endpoint")), "{out}");
    }

    #[test]
    fn scheme_and_helper_boundaries() {
        assert_eq!(err("").2, "Unsupported or invalid link scheme");
        assert_eq!(err("not a link").2, "Unsupported or invalid link scheme");
        assert_eq!(err("tuic://u@h").2, "Unsupported or invalid link scheme");
        assert_eq!(err("vless:foo://u@h").2, "Unsupported or invalid link scheme");
        // surrounding whitespace is trimmed
        assert_eq!(wire("  vless://u@h  ")["protocol"], "VLESS");

        // parse_link op: query order + duplicate last-wins position
        let out = config_parse_link_op("user%40name@[2001:db8::1]:8443?a=1&b=2&a=3#Frag").unwrap();
        assert!(out.contains(&format!("userInfo={}", b64_encode(b"user@name"))), "{out}");
        assert!(out.contains("port=8443"), "{out}");
        assert!(out.contains("query.count=2"), "{out}");
        assert!(out.contains(&format!("query.0.key={}", b64_encode(b"a"))), "{out}");
        assert!(out.contains(&format!("query.0.value={}", b64_encode(b"3"))), "{out}");

        // percent decode: signed hex, invalid UTF-8 surrogate bytes
        assert_eq!(
            config_percent_decode_op("%-1%+f%41").unwrap(),
            format!("ok\n{}", b64_encode("\u{fffd}\u{f}A".as_bytes()))
        );
        assert_eq!(
            config_percent_decode_op("%ed%a0%80").unwrap(),
            format!("ok\n{}", b64_encode("\u{fffd}".as_bytes()))
        );
        assert_eq!(config_percent_decode_op("plain").unwrap(), format!("ok\n{}", b64_encode(b"plain")));
        assert!(config_percent_decode_op("%\u{664}\u{664}").is_none());

        // base64 helper: strict Kotlin semantics, invalid falls back
        assert_eq!(
            config_base64_decode_utf8_op("aGVsbG8=").unwrap(),
            format!("ok\n{}", b64_encode(b"hello"))
        );
        assert_eq!(
            config_base64_decode_utf8_op("aGVsbG8").unwrap(),
            format!("ok\n{}", b64_encode(b"hello"))
        );
        assert_eq!(config_base64_decode_utf8_op("").unwrap(), "ok\n");
        assert!(config_base64_decode_utf8_op("QR==").is_none());
        assert!(config_base64_decode_utf8_op("aGVs bG8=").is_none());

        // keepalive + conf name/like, CR line endings and BOM
        assert_eq!(config_keepalive_op("25-30").unwrap(), "ok\n25");
        assert_eq!(config_keepalive_op(" 25 ").unwrap(), "ok\n25");
        assert_eq!(config_keepalive_op("0").unwrap(), "ok\n");
        assert_eq!(config_keepalive_op("-5").unwrap(), "ok\n");
        assert!(cp_wg_conf_like("[Interface]\r[Peer]\r"));
        assert!(cp_wg_conf_like("\u{feff}[interface]\n[peer]"));
        assert!(!cp_wg_conf_like("[Interface]\n"));
        assert_eq!(cp_wg_conf_name("; name: Home WG\n[Interface]"), "Home WG");
        assert_eq!(cp_wg_conf_name("# other = x\n"), "");
    }
}


// ---------- OvpnConfig (domain/config/OvpnConfig.kt) ----------
//
// Pure logic mirrored from OvpnConfig.kt: looksLikeOvpn, inspect and
// toSingBoxFragment (including the pretty-printed sing-box JSON, byte
// for byte). Kotlin keeps the original bodies verbatim as fallback
// when the native library is absent or the wire is malformed.
//
// Wire: every string field travels base64 (textB64, nameB64,
// usernameB64, passwordB64 in; host/network/name/detail/fragment
// out) so secrets, edge whitespace, newlines and NULs survive the
// text bridge exactly; nullable arguments carry a Present flag so
// null stays distinct from "". Results are "ok\n..." or
// "err\nreason=<Reason>\ndetail=<base64>", which Kotlin turns back
// into the exact UnsupportedException the fallback would throw.
//
// Exactness guard: directive tokens and block names containing
// non-ASCII letters/digits return None (Kotlin fallback), because
// Kotlin's Unicode case mapping / Character.digit parsing can
// differ from Rust's there. Block contents, comments and the
// name/username/password arguments are copied verbatim and are not
// guarded, so non-ASCII profile names and credentials still run in
// Rust.

struct OvpnDirective {
    name: String,
    args: Vec<String>,
}

struct OvpnRemote {
    host: String,
    port: i32,
    network: String,
}

struct OvpnError {
    reason: &'static str,
    detail: String,
}

fn ovpn_err(reason: &'static str, detail: &str) -> OvpnError {
    OvpnError { reason, detail: detail.to_string() }
}

/// Kotlin Char.isWhitespace: isSpaceChar (Zs/Zl/Zp) plus
/// \t \n \x0B \f \r and \x1C..\x1F. Rust's White_Space set is the
/// same except it also has U+0085, which Kotlin excludes.
fn ovpn_is_ws(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn ovpn_trim(s: &str) -> &str {
    s.trim_matches(ovpn_is_ws)
}

fn ovpn_is_blank(s: &str) -> bool {
    ovpn_trim(s).is_empty()
}

/// Kotlin String.lineSequence: splits on \r\n, \n or \r.
fn ovpn_lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                out.push(&text[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                out.push(&text[start..i]);
                i += if bytes.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
                start = i;
            }
            _ => i += 1,
        }
    }
    out.push(&text[start..]);
    out
}

/// Kotlin equals(other, ignoreCase = true), per character.
fn ovpn_eq_ci(a: &str, b: &str) -> bool {
    let mut ai = a.chars();
    let mut bi = b.chars();
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if x != y
                    && !x.to_uppercase().eq(y.to_uppercase())
                    && !x.to_lowercase().eq(y.to_lowercase())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn ovpn_utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn ovpn_tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            c if ovpn_is_ws(c) && !quoted => {
                if !token.is_empty() {
                    out.push(std::mem::take(&mut token));
                }
            }
            c => token.push(c),
        }
    }
    if !token.is_empty() {
        out.push(token);
    }
    out
}

fn ovpn_directives(text: &str) -> Vec<OvpnDirective> {
    let mut out = Vec::new();
    let mut skip_until: Option<String> = None;
    for raw in ovpn_lines(text) {
        let line = ovpn_trim(raw);
        if ovpn_eq_ci(line, "<connection>") || ovpn_eq_ci(line, "</connection>") {
            continue;
        }
        if let Some(skip) = &skip_until {
            if ovpn_eq_ci(line, skip) {
                skip_until = None;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") {
            skip_until = Some(format!("</{}>", line.trim_matches(['<', '>'])));
            continue;
        }
        let tokens = ovpn_tokenize(line);
        if !tokens.is_empty() {
            out.push(OvpnDirective {
                name: tokens[0].to_lowercase(),
                args: tokens[1..].to_vec(),
            });
        }
    }
    out
}

fn ovpn_blocks(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut name: Option<String> = None;
    let mut lines: Vec<String> = Vec::new();
    for raw in ovpn_lines(text) {
        let line = ovpn_trim(raw);
        match &name {
            None if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") => {
                name = Some(line.trim_matches(['<', '>']).to_lowercase());
                lines.clear();
            }
            Some(n) if ovpn_eq_ci(line, &format!("</{n}>")) => {
                out.insert(n.clone(), std::mem::take(&mut lines));
                name = None;
            }
            Some(_) => lines.push(line.to_string()),
            None => {}
        }
    }
    out
}

/// See the exactness guard note above: true means "fall back".
fn ovpn_guard(directives: &[OvpnDirective], blocks: &BTreeMap<String, Vec<String>>) -> bool {
    let exotic = |s: &str| s.chars().any(|c| !c.is_ascii() && (c.is_alphabetic() || c.is_numeric()));
    directives.iter().any(|d| exotic(&d.name) || d.args.iter().any(|a| exotic(a)))
        || blocks.keys().any(|k| exotic(k))
}

fn ovpn_first<'a>(directives: &'a [OvpnDirective], name: &str) -> Option<&'a Vec<String>> {
    directives.iter().find(|d| d.name == name).map(|d| &d.args)
}

fn ovpn_flag(directives: &[OvpnDirective], name: &str) -> bool {
    directives.iter().any(|d| d.name == name)
}

fn ovpn_number(directives: &[OvpnDirective], name: &str) -> Option<i32> {
    ovpn_first(directives, name)?.first().and_then(|v| kt_to_int(v))
}

fn ovpn_refuse(
    directives: &[OvpnDirective],
    blocks: &BTreeMap<String, Vec<String>>,
) -> Result<(), OvpnError> {
    if let Some(v) = ovpn_first(directives, "dev").and_then(|a| a.first()) {
        if v.starts_with("tap") {
            return Err(ovpn_err("Tap", v));
        }
    }
    if let Some(v) = ovpn_first(directives, "dev-type").and_then(|a| a.first()) {
        if v.starts_with("tap") {
            return Err(ovpn_err("Tap", v));
        }
    }
    for name in ["pkcs12", "cryptoapicert", "pkcs11-id"] {
        if directives.iter().any(|d| d.name == name) {
            return Err(ovpn_err("UnsupportedCredentials", name));
        }
    }
    let skips_client_cert = ovpn_flag(directives, "client-cert-not-required");
    for name in ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret"] {
        if skips_client_cert && (name == "cert" || name == "key") {
            continue;
        }
        if let Some(named) = ovpn_first(directives, name).and_then(|a| a.first()) {
            if !blocks.contains_key(name) {
                return Err(ovpn_err("ExternalFiles", &format!("{name} {named}")));
            }
        }
    }
    Ok(())
}

fn ovpn_network(value: Option<&str>) -> Option<&'static str> {
    match value {
        None => None,
        Some(v) if v.starts_with("tcp") => Some("tcp"),
        Some(v) if v.starts_with("udp") => Some("udp"),
        Some(_) => None,
    }
}

fn ovpn_remotes(directives: &[OvpnDirective]) -> Vec<OvpnRemote> {
    let default_port = ovpn_number(directives, "port").unwrap_or(1194);
    let default_network =
        ovpn_network(ovpn_first(directives, "proto").and_then(|a| a.first()).map(|s| s.as_str()))
            .unwrap_or("udp");
    directives
        .iter()
        .filter(|d| d.name == "remote")
        .filter_map(|d| {
            let host = d.args.first().filter(|h| !ovpn_is_blank(h))?;
            Some(OvpnRemote {
                host: host.clone(),
                port: d.args.get(1).and_then(|v| kt_to_int(v)).unwrap_or(default_port),
                network: ovpn_network(d.args.get(2).map(|s| s.as_str()))
                    .unwrap_or(default_network)
                    .to_string(),
            })
        })
        .collect()
}

fn ovpn_inline_credentials(
    blocks: &BTreeMap<String, Vec<String>>,
) -> Option<(String, String)> {
    let lines: Vec<&String> = blocks
        .get("auth-user-pass")?
        .iter()
        .filter(|l| !ovpn_is_blank(l))
        .collect();
    if lines.len() < 2 {
        return None;
    }
    Some((lines[0].clone(), lines[1].clone()))
}

fn ovpn_comment(text: &str) -> Option<String> {
    let raw = ovpn_lines(text)
        .into_iter()
        .map(ovpn_trim)
        .find(|l| (l.starts_with('#') || l.starts_with(';')) && ovpn_utf16_len(l) > 2)?;
    // drop(1): the first char is '#' or ';' (ASCII).
    let body = ovpn_trim(&raw[1..]);
    // Regex ^OVPN_[A-Z0-9_]*NAME\s*=\s* removed; \s is the ASCII
    // regex class [ \t\n\x0B\f\r]. The [A-Z0-9_]* is greedy.
    let stripped = ovpn_strip_ovpn_name(body).unwrap_or(body);
    if !ovpn_is_blank(stripped) && ovpn_utf16_len(stripped) <= 60 {
        Some(stripped.to_string())
    } else {
        None
    }
}

fn ovpn_strip_ovpn_name(body: &str) -> Option<&str> {
    let rest = body.strip_prefix("OVPN_")?;
    let bytes = rest.as_bytes();
    // Longest [A-Z0-9_]* first (greedy), then literal NAME.
    let mut split = bytes.len();
    loop {
        if bytes[..split]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
            && rest[split..].starts_with("NAME")
        {
            let mut at = split + 4;
            while at < bytes.len() && matches!(bytes[at], b' ' | b'\t' | 0x0b | 0x0c | b'\r') {
                at += 1;
            }
            if bytes.get(at) == Some(&b'=') {
                at += 1;
                while at < bytes.len()
                    && matches!(bytes[at], b' ' | b'\t' | 0x0b | 0x0c | b'\r')
                {
                    at += 1;
                }
                return Some(&rest[at..]);
            }
        }
        if split == 0 {
            return None;
        }
        split -= 1;
    }
}

const OVPN_MARKERS: &[&str] = &[
    "client", "dev", "proto", "ca", "cert", "key", "auth-user-pass", "tls-client",
    "remote-cert-tls", "cipher", "comp-lzo", "compress", "tls-auth", "tls-crypt",
    "resolv-retry", "persist-tun", "nobind",
];

const OVPN_INLINE_BLOCKS: &[&str] =
    &["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret"];

const OVPN_OFFERED_DATA_CIPHERS: &[&str] = &[
    "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-192-GCM", "AES-256-CBC",
    "AES-192-CBC", "AES-128-CBC",
];

// SECURITY FIX (mirrored): BF/DES/3DES/CAST5 rejected on import.
const OVPN_DATA_CIPHERS: &[&str] = &[
    "AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "ARIA-128-CBC", "ARIA-192-CBC",
    "ARIA-256-CBC", "CAMELLIA-128-CBC", "CAMELLIA-192-CBC", "CAMELLIA-256-CBC", "SEED-CBC",
    "SM4-CBC", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305",
];

// SECURITY FIX (mirrored): MD5/NONE/RIPEMD160 digests rejected.
const OVPN_DIGESTS: &[&str] = &["SHA1", "SHA224", "SHA256", "SHA384", "SHA512"];

const OVPN_TLS_GROUP_NAMES: &[&str] = &[
    "X25519", "CURVE25519", "SECP256R1", "PRIME256V1", "P-256", "NISTP256", "SECP384R1",
    "P-384", "NISTP384", "SECP521R1", "P-521", "NISTP521",
];

const OVPN_TLS_CIPHER_NAMES: &[&str] = &[
    "RC4-SHA", "TLS_RSA_WITH_RC4_128_SHA", "DES-CBC3-SHA",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA",
    "AES256-SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "AES128-SHA256",
    "TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-GCM-SHA256",
    "TLS_RSA_WITH_AES_128_GCM_SHA256", "AES256-GCM-SHA384",
    "TLS_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES128-SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES256-SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-RC4-SHA",
    "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "ECDHE-RSA-RC4-SHA",
    "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE-RSA-DES-CBC3-SHA",
    "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-RSA-AES128-SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES256-SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES128-SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

fn ovpn_distinct(values: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

fn ovpn_data_cipher(raw: &str) -> Option<String> {
    let name = ovpn_trim(raw).strip_prefix('?').unwrap_or(ovpn_trim(raw)).to_uppercase();
    if OVPN_DATA_CIPHERS.contains(&name.as_str()) {
        return Some(name);
    }
    let stream = ["-CFB", "-OFB"].into_iter().find(|s| name.ends_with(s))?;
    let cbc = format!("{}-CBC", &name[..name.len() - stream.len()]);
    if OVPN_DATA_CIPHERS.contains(&cbc.as_str()) {
        Some(name)
    } else {
        None
    }
}

fn ovpn_digest(raw: &str) -> Option<String> {
    let upper = ovpn_trim(raw).to_uppercase();
    let name = upper.strip_prefix("RSA-").unwrap_or(&upper);
    // Regex ^SHA2?- -> SHA, then ^(RIPEMD-?160|RMD160)$ -> RIPEMD160.
    let name = if let Some(rest) = name.strip_prefix("SHA2-") {
        format!("SHA{rest}")
    } else if let Some(rest) = name.strip_prefix("SHA-") {
        format!("SHA{rest}")
    } else {
        name.to_string()
    };
    let name = if matches!(name.as_str(), "RIPEMD160" | "RIPEMD-160" | "RMD160") {
        "RIPEMD160".to_string()
    } else {
        name
    };
    if OVPN_DIGESTS.contains(&name.as_str()) {
        Some(name)
    } else {
        None
    }
}

fn ovpn_key_direction(directives: &[OvpnDirective], directive: &str) -> Option<&'static str> {
    let value = ovpn_first(directives, "key-direction")
        .and_then(|a| a.first())
        .cloned()
        .or_else(|| {
            ovpn_first(directives, directive)
                .and_then(|a| a.last())
                .filter(|v| *v == "0" || *v == "1")
                .cloned()
        })?;
    match value.as_str() {
        "1" => Some("client"),
        "0" => Some("server"),
        _ => None,
    }
}

fn ovpn_tls_group_list(raw: Option<&str>) -> Option<String> {
    let tokens: Vec<String> = raw?
        .split(':')
        .map(|t| ovpn_trim(t).to_uppercase())
        .filter(|t| !t.is_empty())
        .collect();
    let joined = ovpn_distinct(
        tokens.into_iter().filter(|t| OVPN_TLS_GROUP_NAMES.contains(&t.as_str())).collect(),
    )
    .join(":");
    if joined.is_empty() { None } else { Some(joined) }
}

fn ovpn_cert_fingerprint(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect::<String>()
        .to_lowercase();
    if ovpn_utf16_len(&cleaned) == 64
        && cleaned.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        Some(cleaned)
    } else {
        None
    }
}

fn ovpn_tls_cipher_list(raw: Option<&str>) -> Option<String> {
    let tokens: Vec<String> = raw?
        .split(':')
        .map(|t| ovpn_trim(t).to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let usable: Vec<String> = tokens
        .into_iter()
        .map(|t| {
            if kt_starts_with_ci(&t, "TLS-").is_some() {
                t.replace('-', "_")
            } else {
                t
            }
        })
        .filter(|t| OVPN_TLS_CIPHER_NAMES.contains(&t.as_str()))
        .collect();
    let joined = ovpn_distinct(usable).join(":");
    if joined.is_empty() { None } else { Some(joined) }
}

fn ovpn_ipv4(value: Option<&str>) -> Option<u64> {
    let parts: Vec<&str> = value?.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u64 = 0;
    for part in parts {
        let octet = kt_to_int(part)
            .filter(|_| !part.is_empty() && ovpn_utf16_len(part) <= 3)
            .filter(|v| (0..=255).contains(v))?;
        out = (out << 8) | octet as u64;
    }
    Some(out)
}

fn ovpn_dotted(value: u64) -> String {
    [24, 16, 8, 0]
        .iter()
        .map(|shift| ((value >> shift) & 0xff).to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn ovpn_local_routes(directives: &[OvpnDirective]) -> Vec<String> {
    const OUTSIDE_GATEWAYS: &[&str] = &["net_gateway", "remote_host"];
    let mut out: Vec<String> = Vec::new();
    for d in directives {
        match d.name.as_str() {
            "route" => {
                if d.args
                    .get(2)
                    .map(|g| OUTSIDE_GATEWAYS.contains(&g.to_lowercase().as_str()))
                    .unwrap_or(false)
                {
                    continue;
                }
                let Some(network) = ovpn_ipv4(d.args.first().map(|s| s.as_str())) else {
                    continue;
                };
                let mask_text = d
                    .args
                    .get(1)
                    .filter(|m| !ovpn_eq_ci(m, "default"))
                    .map(|s| s.as_str());
                let mask: u64 = match mask_text {
                    None => u64::MAX,
                    Some(m) => match ovpn_ipv4(Some(m)) {
                        Some(v) => v,
                        None => continue,
                    },
                };
                let bits = (mask & 0xffff_ffff).count_ones();
                if (mask & 0xffff_ffff) != ((0xffff_ffffu64 << (32 - bits)) & 0xffff_ffff) {
                    continue;
                }
                out.push(format!("{}/{bits}", ovpn_dotted(network & mask)));
            }
            "route-ipv6" => {
                if d.args
                    .get(1)
                    .map(|g| OUTSIDE_GATEWAYS.contains(&g.to_lowercase().as_str()))
                    .unwrap_or(false)
                {
                    continue;
                }
                let Some(value) = d.args.first() else { continue };
                let address = value.split('/').next().unwrap_or("");
                let bits: i32 = if value.contains('/') {
                    match kt_to_int(value.split_once('/').map(|(_, b)| b).unwrap_or("")) {
                        Some(b) => b,
                        None => continue,
                    }
                } else {
                    128
                };
                let plausible = address.contains(':')
                    && (0..=128).contains(&bits)
                    && address.chars().all(|c| {
                        c.is_ascii_digit()
                            || ('a'..='f').contains(&c)
                            || ('A'..='F').contains(&c)
                            || c == ':'
                            || c == '.'
                    });
                if plausible {
                    out.push(format!("{address}/{bits}"));
                }
            }
            _ => {}
        }
    }
    ovpn_distinct(out)
}

fn ovpn_ifconfig(directives: &[OvpnDirective]) -> Option<(String, String)> {
    let args = ovpn_first(directives, "ifconfig")?;
    let local = args.first().filter(|v| v.matches('.').count() == 3)?;
    let peer = args.get(1).filter(|v| v.matches('.').count() == 3)?;
    Some((format!("{local}/32"), peer.clone()))
}

// Minimal ordered JSON value + kotlinx prettyPrint rendering
// (4-space indent, "key": value, empty object {}, empty array []).
enum OvpnJson {
    Str(String),
    Int(i32),
    Bool(bool),
    Arr(Vec<OvpnJson>),
    Obj(Vec<(String, OvpnJson)>),
}

fn ovpn_json_strs(values: &[String]) -> OvpnJson {
    OvpnJson::Arr(values.iter().cloned().map(OvpnJson::Str).collect())
}

fn ovpn_json_render(value: &OvpnJson, indent: usize, out: &mut String) {
    match value {
        OvpnJson::Str(s) => {
            out.push('"');
            out.push_str(&json_escape(s));
            out.push('"');
        }
        OvpnJson::Int(n) => out.push_str(&n.to_string()),
        OvpnJson::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        OvpnJson::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                out.push_str(&"    ".repeat(indent + 1));
                ovpn_json_render(item, indent + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"    ".repeat(indent));
            out.push(']');
        }
        OvpnJson::Obj(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (key, item)) in entries.iter().enumerate() {
                out.push_str(&"    ".repeat(indent + 1));
                out.push('"');
                out.push_str(&json_escape(key));
                out.push_str("\": ");
                ovpn_json_render(item, indent + 1, out);
                if i + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"    ".repeat(indent));
            out.push('}');
        }
    }
}

fn ovpn_tls(
    directives: &[OvpnDirective],
    blocks: &BTreeMap<String, Vec<String>>,
) -> Option<OvpnJson> {
    let ca = blocks.get("ca");
    let sends_client_cert = !ovpn_flag(directives, "client-cert-not-required")
        && blocks.contains_key("cert")
        && blocks.contains_key("key");
    let cert = blocks.get("cert").filter(|_| sends_client_cert);
    let key = blocks.get("key").filter(|_| sends_client_cert);
    let wrap_type = if blocks.contains_key("tls-crypt-v2") {
        Some("tls_crypt_v2")
    } else if blocks.contains_key("tls-crypt") {
        Some("tls_crypt")
    } else if blocks.contains_key("tls-auth") {
        Some("tls_auth")
    } else {
        None
    };
    let verify = ovpn_first(directives, "verify-x509-name");
    let arg0 = |name: &str| {
        ovpn_first(directives, name).and_then(|a| a.first()).map(|s| s.as_str())
    };
    let remote_cert = arg0("remote-cert-tls");
    let version_min = arg0("tls-version-min");
    let version_max = arg0("tls-version-max");
    let tls_cipher = ovpn_tls_cipher_list(arg0("tls-cipher"));
    let groups = ovpn_tls_group_list(arg0("tls-groups"));
    let fingerprint_source: Option<Vec<String>> = match blocks.get("peer-fingerprint") {
        Some(lines) => Some(lines.clone()),
        None => ovpn_first(directives, "peer-fingerprint").cloned(),
    };
    let fingerprints: Option<Vec<String>> = fingerprint_source
        .map(|src| src.iter().filter_map(|r| ovpn_cert_fingerprint(r)).collect::<Vec<_>>())
        .filter(|v| !v.is_empty());
    let remote_ku = ovpn_first(directives, "remote-cert-ku").filter(|a| !a.is_empty());
    let remote_eku = ovpn_first(directives, "remote-cert-eku")
        .map(|a| a.join(" "))
        .filter(|s| !ovpn_is_blank(s));
    let ns_cert_type = arg0("ns-cert-type");
    if ca.is_none()
        && cert.is_none()
        && key.is_none()
        && wrap_type.is_none()
        && verify.is_none()
        && remote_cert.is_none()
        && version_min.is_none()
        && version_max.is_none()
        && tls_cipher.is_none()
        && groups.is_none()
        && fingerprints.is_none()
        && remote_ku.is_none()
        && remote_eku.is_none()
        && ns_cert_type.is_none()
    {
        return None;
    }
    let mut entries: Vec<(String, OvpnJson)> = Vec::new();
    let put = |entries: &mut Vec<(String, OvpnJson)>, key: &str, value: OvpnJson| {
        entries.push((key.to_string(), value));
    };
    if let Some(v) = ca {
        put(&mut entries, "certificate", ovpn_json_strs(v));
    }
    if let Some(v) = cert {
        put(&mut entries, "client_certificate", ovpn_json_strs(v));
    }
    if let Some(v) = key {
        put(&mut entries, "client_key", ovpn_json_strs(v));
    }
    if let Some(args) = verify {
        if let Some(name) = args.first() {
            put(&mut entries, "server_name", OvpnJson::Str(name.clone()));
        }
        put(
            &mut entries,
            "server_name_type",
            OvpnJson::Str(args.get(1).cloned().unwrap_or_else(|| "subject".to_string())),
        );
    }
    if let Some(v) = remote_cert {
        put(&mut entries, "remote_certificate_tls", OvpnJson::Str(v.to_string()));
    }
    if let Some(v) = version_min {
        put(&mut entries, "version_min", OvpnJson::Str(v.to_string()));
    }
    if let Some(v) = version_max {
        put(&mut entries, "version_max", OvpnJson::Str(v.to_string()));
    }
    if let Some(v) = tls_cipher {
        put(&mut entries, "cipher", OvpnJson::Str(v));
    }
    if let Some(v) = groups {
        put(&mut entries, "groups", OvpnJson::Str(v));
    }
    if let Some(v) = fingerprints {
        put(&mut entries, "peer_fingerprint", ovpn_json_strs(&v));
    }
    if let Some(v) = remote_ku {
        put(&mut entries, "remote_certificate_ku", ovpn_json_strs(v));
    }
    if let Some(v) = remote_eku {
        put(&mut entries, "remote_certificate_eku", OvpnJson::Str(v));
    }
    if let Some(v) = ns_cert_type {
        put(&mut entries, "ns_certificate_type", OvpnJson::Str(v.to_string()));
    }
    if let Some(wrap) = wrap_type {
        let material = blocks
            .get("tls-crypt-v2")
            .or_else(|| blocks.get("tls-crypt"))
            .unwrap_or_else(|| &blocks["tls-auth"]);
        let mut wrap_entries: Vec<(String, OvpnJson)> = vec![
            ("type".to_string(), OvpnJson::Str(wrap.to_string())),
            ("key".to_string(), ovpn_json_strs(material)),
        ];
        if wrap == "tls_auth" {
            if let Some(direction) = ovpn_key_direction(directives, "tls-auth") {
                wrap_entries.push(("direction".to_string(), OvpnJson::Str(direction.to_string())));
            }
        }
        put(&mut entries, "control_wrap", OvpnJson::Obj(wrap_entries));
    }
    Some(OvpnJson::Obj(entries))
}

fn ovpn_looks_like(text: &str) -> Option<bool> {
    let trimmed = ovpn_trim(text);
    if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Some(false);
    }
    if kt_starts_with_ci(trimmed, "[Interface]").is_some() {
        return Some(false);
    }
    let directives = ovpn_directives(trimmed);
    let blocks = ovpn_blocks(trimmed);
    if ovpn_guard(&directives, &blocks) {
        return None;
    }
    if !directives.iter().any(|d| d.name == "remote") {
        return Some(false);
    }
    let marks = directives.iter().filter(|d| OVPN_MARKERS.contains(&d.name.as_str())).count()
        + blocks.keys().filter(|k| OVPN_INLINE_BLOCKS.contains(&k.as_str())).count();
    Some(marks > 0)
}

struct OvpnInfo {
    host: String,
    port: i32,
    network: String,
    needs_credentials: bool,
    has_inline_credentials: bool,
    name: String,
}

/// None = exactness guard, fall back to Kotlin.
fn ovpn_inspect(text: &str) -> Option<Result<OvpnInfo, OvpnError>> {
    let directives = ovpn_directives(text);
    let blocks = ovpn_blocks(text);
    if ovpn_guard(&directives, &blocks) {
        return None;
    }
    Some((|| {
        ovpn_refuse(&directives, &blocks)?;
        let remote = ovpn_remotes(&directives)
            .into_iter()
            .next()
            .ok_or_else(|| ovpn_err("NoRemote", ""))?;
        let credentials = ovpn_inline_credentials(&blocks);
        Ok(OvpnInfo {
            name: ovpn_comment(text).unwrap_or_else(|| remote.host.clone()),
            host: remote.host,
            port: remote.port,
            network: remote.network,
            needs_credentials: directives.iter().any(|d| d.name == "auth-user-pass")
                || credentials.is_some(),
            has_inline_credentials: credentials.is_some(),
        })
    })())
}

/// None = exactness guard, fall back to Kotlin.
fn ovpn_fragment(
    text: &str,
    name: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
) -> Option<Result<String, OvpnError>> {
    let directives = ovpn_directives(text);
    let blocks = ovpn_blocks(text);
    if ovpn_guard(&directives, &blocks) {
        return None;
    }
    Some((|| {
        ovpn_refuse(&directives, &blocks)?;
        let remotes = ovpn_remotes(&directives);
        let first = remotes.first().ok_or_else(|| ovpn_err("NoRemote", ""))?;
        let inline = ovpn_inline_credentials(&blocks);
        let static_key = blocks.get("secret").or_else(|| blocks.get("static-key"));

        let mut entries: Vec<(String, OvpnJson)> = Vec::new();
        let put = |entries: &mut Vec<(String, OvpnJson)>, key: &str, value: OvpnJson| {
            entries.push((key.to_string(), value));
        };
        // SingBoxJson.OPENVPN_TYPE
        put(&mut entries, "type", OvpnJson::Str("openvpn-client".to_string()));
        let tag = name
            .filter(|n| !ovpn_is_blank(n))
            .map(|n| n.to_string())
            .or_else(|| ovpn_comment(text))
            .unwrap_or_else(|| first.host.clone());
        put(&mut entries, "tag", OvpnJson::Str(tag));
        if remotes.len() > 1 {
            let servers = remotes
                .iter()
                .map(|r| {
                    OvpnJson::Obj(vec![
                        ("server".to_string(), OvpnJson::Str(r.host.clone())),
                        ("server_port".to_string(), OvpnJson::Int(r.port)),
                        ("network".to_string(), OvpnJson::Str(r.network.clone())),
                    ])
                })
                .collect();
            put(&mut entries, "servers", OvpnJson::Arr(servers));
        } else {
            put(&mut entries, "server", OvpnJson::Str(first.host.clone()));
            put(&mut entries, "server_port", OvpnJson::Int(first.port));
        }
        put(&mut entries, "network", OvpnJson::Str(first.network.clone()));
        if ovpn_flag(&directives, "remote-random") {
            put(&mut entries, "remote_random", OvpnJson::Bool(true));
        }

        if let Some(static_key) = static_key {
            put(&mut entries, "mode", OvpnJson::Str("static_key".to_string()));
            put(&mut entries, "static_key", ovpn_json_strs(static_key));
            if let Some(direction) = ovpn_key_direction(&directives, "secret") {
                put(&mut entries, "key_direction", OvpnJson::Str(direction.to_string()));
            }
            if let Some((local, peer)) = ovpn_ifconfig(&directives) {
                put(&mut entries, "address", ovpn_json_strs(&[local]));
                put(&mut entries, "peer_address", OvpnJson::Str(peer));
            }
            if let Some(cipher) = ovpn_first(&directives, "cipher")
                .and_then(|a| a.first())
                .and_then(|v| ovpn_data_cipher(v))
            {
                put(&mut entries, "cipher", OvpnJson::Str(cipher));
            }
        } else {
            put(
                &mut entries,
                "tls",
                ovpn_tls(&directives, &blocks).unwrap_or(OvpnJson::Obj(Vec::new())),
            );
            let chosen_user = username.map(|s| s.to_string()).or_else(|| {
                inline.as_ref().map(|(u, _)| u.clone())
            });
            if let Some(user) = chosen_user.filter(|u| !ovpn_is_blank(u)) {
                put(&mut entries, "username", OvpnJson::Str(user));
            }
            let chosen_pass = password.map(|s| s.to_string()).or_else(|| {
                inline.as_ref().map(|(_, p)| p.clone())
            });
            if let Some(pass) = chosen_pass.filter(|p| !ovpn_is_blank(p)) {
                put(&mut entries, "password", OvpnJson::Str(pass));
            }
            if let Some(args) = ovpn_first(&directives, "static-challenge") {
                if let Some(challenge) = args.first() {
                    put(&mut entries, "static_challenge", OvpnJson::Str(challenge.clone()));
                }
                if args.get(1).map(|s| s.as_str()) == Some("1") {
                    put(&mut entries, "static_challenge_echo", OvpnJson::Bool(true));
                }
            }
            let pinned: Vec<String> = ovpn_distinct(
                ovpn_first(&directives, "data-ciphers")
                    .or_else(|| ovpn_first(&directives, "ncp-ciphers"))
                    .and_then(|a| a.first())
                    .map(|v| {
                        v.split(':').filter_map(ovpn_data_cipher).collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            );
            let fallback = ovpn_first(&directives, "data-ciphers-fallback")
                .or_else(|| ovpn_first(&directives, "cipher"))
                .and_then(|a| a.first())
                .and_then(|v| ovpn_data_cipher(v));
            let offered = if !pinned.is_empty() {
                pinned
            } else {
                let mut all: Vec<String> =
                    OVPN_OFFERED_DATA_CIPHERS.iter().map(|s| s.to_string()).collect();
                if let Some(f) = fallback.clone().filter(|f| f != "NONE") {
                    all.push(f);
                }
                ovpn_distinct(all)
            };
            put(&mut entries, "data_ciphers", ovpn_json_strs(&offered));
            if let Some(f) = fallback {
                put(&mut entries, "data_ciphers_fallback", OvpnJson::Str(f));
            }
            if let Some(reneg) = ovpn_number(&directives, "reneg-sec") {
                if reneg == 0 {
                    put(&mut entries, "renegotiate_disabled", OvpnJson::Bool(true));
                } else {
                    put(
                        &mut entries,
                        "renegotiate_interval",
                        OvpnJson::Str(format!("{reneg}s")),
                    );
                }
            }
            if ovpn_flag(&directives, "route-nopull") {
                put(&mut entries, "route_no_pull", OvpnJson::Bool(true));
            }
            let pull_filters: Vec<(String, String)> = directives
                .iter()
                .filter(|d| d.name == "pull-filter")
                .filter_map(|d| {
                    let action = d
                        .args
                        .first()
                        .map(|a| a.to_lowercase())
                        .filter(|a| ["accept", "ignore", "reject"].contains(&a.as_str()))?;
                    let text = d.args.get(1)?;
                    Some((action, text.clone()))
                })
                .collect();
            if !pull_filters.is_empty() {
                let arr = pull_filters
                    .into_iter()
                    .map(|(action, text)| {
                        OvpnJson::Obj(vec![
                            ("action".to_string(), OvpnJson::Str(action)),
                            ("text".to_string(), OvpnJson::Str(text)),
                        ])
                    })
                    .collect();
                put(&mut entries, "pull_filters", OvpnJson::Arr(arr));
            }
        }

        let routes = ovpn_local_routes(&directives);
        if !routes.is_empty() {
            put(&mut entries, "routes", ovpn_json_strs(&routes));
        }
        if let Some(flags) = ovpn_first(&directives, "redirect-gateway") {
            put(&mut entries, "redirect_gateway", OvpnJson::Bool(true));
            if !flags.is_empty() {
                put(&mut entries, "redirect_gateway_flags", ovpn_json_strs(flags));
            }
        }
        if ovpn_flag(&directives, "redirect-private") {
            put(&mut entries, "redirect_private", OvpnJson::Bool(true));
        }
        if ovpn_flag(&directives, "block-ipv6") {
            put(&mut entries, "block_ipv6", OvpnJson::Bool(true));
        }
        if let Some(auth) = ovpn_first(&directives, "auth")
            .and_then(|a| a.first())
            .and_then(|v| ovpn_digest(v))
        {
            put(&mut entries, "auth", OvpnJson::Str(auth));
        }
        if let Some(args) = ovpn_first(&directives, "compress") {
            put(
                &mut entries,
                "compression",
                OvpnJson::Str(args.first().cloned().unwrap_or_else(|| "stub".to_string())),
            );
        }
        if let Some(args) = ovpn_first(&directives, "comp-lzo") {
            put(
                &mut entries,
                "compression_lzo",
                OvpnJson::Str(args.first().cloned().unwrap_or_else(|| "yes".to_string())),
            );
        }
        if let Some(v) = ovpn_first(&directives, "allow-compression").and_then(|a| a.first()) {
            put(&mut entries, "allow_compression", OvpnJson::Str(v.clone()));
        }
        if let Some(mss) = ovpn_number(&directives, "mssfix") {
            if mss == 0 {
                put(&mut entries, "mss_fix_disabled", OvpnJson::Bool(true));
            } else {
                put(&mut entries, "mss_fix", OvpnJson::Int(mss));
            }
        }
        if let Some(mode) = ovpn_first(&directives, "mssfix").and_then(|a| a.get(1)) {
            put(&mut entries, "mss_fix_mode", OvpnJson::Str(mode.clone()));
        }
        if let Some(v) = ovpn_number(&directives, "fragment") {
            put(&mut entries, "fragment", OvpnJson::Int(v));
        }
        if let Some(v) = ovpn_number(&directives, "tun-mtu") {
            put(&mut entries, "mtu", OvpnJson::Int(v));
        }
        if let Some(v) = ovpn_number(&directives, "replay-window") {
            put(&mut entries, "replay_window", OvpnJson::Int(v));
        }
        if let Some(v) = ovpn_first(&directives, "replay-window")
            .and_then(|a| a.get(1))
            .and_then(|v| kt_to_int(v))
        {
            put(&mut entries, "replay_window_time", OvpnJson::Str(format!("{v}s")));
        }
        if let Some(v) = ovpn_first(&directives, "auth-retry")
            .and_then(|a| a.first())
            .filter(|v| ["none", "nointeract", "interact"].contains(&v.as_str()))
        {
            put(&mut entries, "auth_retry", OvpnJson::Str(v.clone()));
        }
        let keepalive = ovpn_first(&directives, "keepalive");
        let ping_interval = keepalive
            .and_then(|a| a.first())
            .and_then(|v| kt_to_int(v))
            .or_else(|| ovpn_number(&directives, "ping"));
        let ping_restart = keepalive
            .and_then(|a| a.get(1))
            .and_then(|v| kt_to_int(v))
            .or_else(|| ovpn_number(&directives, "ping-restart"));
        if let Some(v) = ping_interval {
            put(&mut entries, "ping_interval", OvpnJson::Str(format!("{v}s")));
        }
        if let Some(v) = ping_restart {
            put(&mut entries, "ping_restart", OvpnJson::Str(format!("{v}s")));
        }
        if let Some(args) = ovpn_first(&directives, "explicit-exit-notify") {
            let v = args.first().and_then(|v| kt_to_int(v)).unwrap_or(1);
            put(&mut entries, "explicit_exit_notify", OvpnJson::Int(v));
        }

        let root = OvpnJson::Obj(vec![(
            "endpoints".to_string(),
            OvpnJson::Arr(vec![OvpnJson::Obj(entries)]),
        )]);
        let mut out = String::new();
        ovpn_json_render(&root, 0, &mut out);
        Ok(out)
    })())
}

fn ovpn_err_wire(error: &OvpnError) -> String {
    format!(
        "err\nreason={}\ndetail={}",
        error.reason,
        b64_encode(error.detail.as_bytes())
    )
}

fn ovpn_looks_like_op(input: &str) -> Option<String> {
    let m = parse_kv(input);
    if m.len() != 1 {
        return None;
    }
    let text = b64_field(&m, "textB64")?;
    Some(if ovpn_looks_like(&text)? { "1".into() } else { "0".into() })
}

fn ovpn_inspect_op(input: &str) -> Option<String> {
    let m = parse_kv(input);
    if m.len() != 1 {
        return None;
    }
    let text = b64_field(&m, "textB64")?;
    Some(match ovpn_inspect(&text)? {
        Ok(info) => format!(
            "ok\nhost={}\nport={}\nnetwork={}\nneedsCredentials={}\nhasInlineCredentials={}\nname={}",
            b64_encode(info.host.as_bytes()),
            info.port,
            b64_encode(info.network.as_bytes()),
            info.needs_credentials as u8,
            info.has_inline_credentials as u8,
            b64_encode(info.name.as_bytes()),
        ),
        Err(e) => ovpn_err_wire(&e),
    })
}

fn ovpn_nullable_field(
    m: &BTreeMap<String, String>,
    present_key: &str,
    value_key: &str,
) -> Option<Option<String>> {
    match m.get(present_key).map(|s| s.as_str()) {
        Some("0") => {
            if m.get(value_key).map(|s| s.is_empty()).unwrap_or(false) {
                Some(None)
            } else {
                None
            }
        }
        Some("1") => b64_field(m, value_key).map(Some),
        _ => None,
    }
}

fn ovpn_fragment_op(input: &str) -> Option<String> {
    let m = parse_kv(input);
    if m.len() != 7 {
        return None;
    }
    let text = b64_field(&m, "textB64")?;
    let name = ovpn_nullable_field(&m, "namePresent", "nameB64")?;
    let username = ovpn_nullable_field(&m, "usernamePresent", "usernameB64")?;
    let password = ovpn_nullable_field(&m, "passwordPresent", "passwordB64")?;
    Some(
        match ovpn_fragment(&text, name.as_deref(), username.as_deref(), password.as_deref())? {
            Ok(fragment) => format!("ok\n{}", b64_encode(fragment.as_bytes())),
            Err(e) => ovpn_err_wire(&e),
        },
    )
}

#[cfg(test)]
mod ovpn_tests {
    use super::*;

    fn text_wire(text: &str) -> String {
        format!("textB64={}", b64_encode(text.as_bytes()))
    }

    fn fragment_wire(
        text: &str,
        name: Option<&str>,
        username: Option<&str>,
        password: Option<&str>,
    ) -> String {
        let field = |key: &str, value: Option<&str>| match value {
            Some(v) => format!("{key}Present=1\n{key}B64={}", b64_encode(v.as_bytes())),
            None => format!("{key}Present=0\n{key}B64="),
        };
        format!(
            "{}\n{}\n{}\n{}",
            text_wire(text),
            field("name", name),
            field("username", username),
            field("password", password),
        )
    }

    fn fragment_ok(text: &str, name: Option<&str>, user: Option<&str>, pass: Option<&str>) -> String {
        let out = ovpn_fragment_op(&fragment_wire(text, name, user, pass)).unwrap();
        let payload = out.strip_prefix("ok\n").expect(&out);
        base64_decode_utf8(payload).unwrap()
    }

    const PROFILE: &str = "# OVPN_PROFILE_NAME = My VPN\nclient\ndev tun\nproto udp\nremote vpn.example.com 1194 udp\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n<auth-user-pass>\nuser name\np@ss word\n</auth-user-pass>\n";

    #[test]
    fn looks_like_golden() {
        assert_eq!(ovpn_looks_like_op(&text_wire(PROFILE)).unwrap(), "1");
        assert_eq!(ovpn_looks_like_op(&text_wire("remote h 1194\n")).unwrap(), "0");
        assert_eq!(ovpn_looks_like_op(&text_wire("client\nremote h\n")).unwrap(), "1");
        assert_eq!(ovpn_looks_like_op(&text_wire("{\"outbounds\":[]}")).unwrap(), "0");
        assert_eq!(
            ovpn_looks_like_op(&text_wire("[Interface]\nPrivateKey = x\n[Peer]\n")).unwrap(),
            "0"
        );
        assert_eq!(ovpn_looks_like_op(&text_wire("   \n")).unwrap(), "0");
        // Inline block alone is a marker; <connection> remotes count.
        assert_eq!(
            ovpn_looks_like_op(&text_wire("remote h\n<ca>\nMIIB\n</ca>\n")).unwrap(),
            "1"
        );
        assert_eq!(
            ovpn_looks_like_op(&text_wire(
                "client\n<connection>\nremote h 443 tcp\n</connection>\n"
            ))
            .unwrap(),
            "1"
        );
        // Malformed wire falls back (None), never a guessed answer.
        assert!(ovpn_looks_like_op("textB64=!!!").is_none());
        assert!(ovpn_looks_like_op("").is_none());
        assert!(ovpn_looks_like_op(&format!("{}\nextra=1", text_wire(PROFILE))).is_none());
    }

    #[test]
    fn inspect_golden_wire() {
        // host=vpn.example.com network=udp name="My VPN" (base64).
        assert_eq!(
            ovpn_inspect_op(&text_wire(PROFILE)).unwrap(),
            "ok\nhost=dnBuLmV4YW1wbGUuY29t\nport=1194\nnetwork=dWRw\nneedsCredentials=1\nhasInlineCredentials=1\nname=TXkgVlBO"
        );
        // Defaults: port 1194, udp, name falls back to host.
        let out = ovpn_inspect_op(&text_wire("client\nremote only.example\n")).unwrap();
        assert!(out.contains("port=1194"), "{out}");
        assert!(out.contains("needsCredentials=0"), "{out}");
        assert!(out.contains(&format!("name={}", b64_encode(b"only.example"))), "{out}");
        // proto/port directives are the defaults remotes inherit.
        let out = ovpn_inspect_op(&text_wire(
            "client\nproto tcp-client\nport 8443\nremote h.example\n",
        ))
        .unwrap();
        assert!(out.contains("port=8443"), "{out}");
        assert!(out.contains(&format!("network={}", b64_encode(b"tcp"))), "{out}");
    }

    #[test]
    fn inspect_errors_exact() {
        // detail base64: "tap0", "ca ca.crt", "pkcs12", "".
        assert_eq!(
            ovpn_inspect_op(&text_wire("dev tap0\nremote h\n")).unwrap(),
            "err\nreason=Tap\ndetail=dGFwMA=="
        );
        assert_eq!(
            ovpn_inspect_op(&text_wire("client\nremote h\nca ca.crt\n")).unwrap(),
            "err\nreason=ExternalFiles\ndetail=Y2EgY2EuY3J0"
        );
        assert_eq!(
            ovpn_inspect_op(&text_wire("client\nremote h\npkcs12 bundle.p12\n")).unwrap(),
            "err\nreason=UnsupportedCredentials\ndetail=cGtjczEy"
        );
        assert_eq!(
            ovpn_inspect_op(&text_wire("client\ndev tun\n")).unwrap(),
            "err\nreason=NoRemote\ndetail="
        );
        // client-cert-not-required: external cert/key are not refused.
        let out = ovpn_inspect_op(&text_wire(
            "client\nremote h\nclient-cert-not-required\ncert c.crt\nkey c.key\n",
        ))
        .unwrap();
        assert!(out.starts_with("ok\n"), "{out}");
    }

    #[test]
    fn fragment_golden_pretty_json() {
        let expected = r#"{
    "endpoints": [
        {
            "type": "openvpn-client",
            "tag": "My VPN",
            "server": "vpn.example.com",
            "server_port": 1194,
            "network": "udp",
            "tls": {
                "certificate": [
                    "-----BEGIN CERTIFICATE-----",
                    "MIIB",
                    "-----END CERTIFICATE-----"
                ]
            },
            "username": "user name",
            "password": "p@ss word",
            "data_ciphers": [
                "AES-256-GCM",
                "AES-128-GCM",
                "CHACHA20-POLY1305",
                "AES-192-GCM",
                "AES-256-CBC",
                "AES-192-CBC",
                "AES-128-CBC"
            ]
        }
    ]
}"#;
        assert_eq!(fragment_ok(PROFILE, None, None, None), expected);
    }

    #[test]
    fn fragment_rich_profile() {
        let text = "\
client
dev tun
remote-random
remote a.example.com 443 tcp
remote b.example.com 1194 udp
auth-user-pass
static-challenge \"Enter PIN\" 1
data-ciphers AES-256-GCM:?AES-128-CFB:BF-CBC:AES-256-GCM
data-ciphers-fallback AES-128-CBC
reneg-sec 0
route-nopull
pull-filter ignore \"route \"
pull-filter bogus x
route 10.0.0.0 255.0.0.0
route 192.168.1.77 255.255.255.0 net_gateway
route 172.16.0.0 255.255.0.255
route-ipv6 fd00::/64
redirect-gateway def1 bypass-dhcp
block-ipv6
auth RSA-SHA2-256
compress lz4-v2
mssfix 1400 mtu
fragment 1300
tun-mtu 1500
replay-window 64 15
auth-retry nointeract
keepalive 10 60
explicit-exit-notify 2
verify-x509-name server.example.com name
remote-cert-tls server
tls-version-min 1.2
tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA
tls-groups X25519:secp384r1:X25519:bogus
peer-fingerprint AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99
remote-cert-ku a0 88
remote-cert-eku serverAuth
<ca>
CA-LINE
</ca>
<cert>
CERT-LINE
</cert>
<key>
KEY-LINE
</key>
<tls-auth>
TA-LINE
</tls-auth>
tls-auth ta.key 1
";
        let json = fragment_ok(text, Some("  Named  "), Some("u"), Some("p"));
        // Explicit name is kept verbatim (only blank falls back).
        assert!(json.contains("\"tag\": \"  Named  \""), "{json}");
        assert!(json.contains("\"servers\": ["), "{json}");
        assert!(json.contains("\"remote_random\": true"), "{json}");
        assert!(json.contains("\"static_challenge\": \"Enter PIN\""), "{json}");
        assert!(json.contains("\"static_challenge_echo\": true"), "{json}");
        // BF-CBC rejected, ?-prefix and CFB kept, duplicates dropped.
        assert!(json.contains("\"AES-128-CFB\""), "{json}");
        assert!(!json.contains("BF-CBC"), "{json}");
        assert!(json.contains("\"data_ciphers_fallback\": \"AES-128-CBC\""), "{json}");
        assert!(json.contains("\"renegotiate_disabled\": true"), "{json}");
        assert!(json.contains("\"route_no_pull\": true"), "{json}");
        assert!(json.contains("\"action\": \"ignore\""), "{json}");
        assert!(!json.contains("bogus"), "{json}");
        // Contiguous route kept, gateway/non-contiguous dropped.
        assert!(json.contains("\"10.0.0.0/8\""), "{json}");
        assert!(!json.contains("192.168"), "{json}");
        assert!(!json.contains("172.16"), "{json}");
        assert!(json.contains("\"fd00::/64\""), "{json}");
        assert!(json.contains("\"redirect_gateway\": true"), "{json}");
        assert!(json.contains("\"bypass-dhcp\""), "{json}");
        assert!(json.contains("\"block_ipv6\": true"), "{json}");
        assert!(json.contains("\"auth\": \"SHA256\""), "{json}");
        assert!(json.contains("\"compression\": \"lz4-v2\""), "{json}");
        assert!(json.contains("\"mss_fix\": 1400"), "{json}");
        assert!(json.contains("\"mss_fix_mode\": \"mtu\""), "{json}");
        assert!(json.contains("\"fragment\": 1300"), "{json}");
        assert!(json.contains("\"mtu\": 1500"), "{json}");
        assert!(json.contains("\"replay_window\": 64"), "{json}");
        assert!(json.contains("\"replay_window_time\": \"15s\""), "{json}");
        assert!(json.contains("\"auth_retry\": \"nointeract\""), "{json}");
        assert!(json.contains("\"ping_interval\": \"10s\""), "{json}");
        assert!(json.contains("\"ping_restart\": \"60s\""), "{json}");
        assert!(json.contains("\"explicit_exit_notify\": 2"), "{json}");
        assert!(json.contains("\"client_certificate\""), "{json}");
        assert!(json.contains("\"server_name\": \"server.example.com\""), "{json}");
        assert!(json.contains("\"server_name_type\": \"name\""), "{json}");
        assert!(json.contains("\"remote_certificate_tls\": \"server\""), "{json}");
        assert!(json.contains("\"version_min\": \"1.2\""), "{json}");
        assert!(json.contains(
            "\"cipher\": \"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA\""
        ), "{json}");
        assert!(json.contains("\"groups\": \"X25519:SECP384R1\""), "{json}");
        assert!(json.contains(
            "\"aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899\""
        ), "{json}");
        assert!(json.contains("\"remote_certificate_eku\": \"serverAuth\""), "{json}");
        assert!(json.contains("\"type\": \"tls_auth\""), "{json}");
        // Direction from the tls-auth directive's trailing 1.
        assert!(json.contains("\"direction\": \"client\""), "{json}");
    }

    #[test]
    fn fragment_static_key_and_empty_tls() {
        let text = "remote s.example.com 1194 udp\nifconfig 10.8.0.2 10.8.0.1\ncipher AES-256-CBC\nkey-direction 0\n<secret>\n-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----\n</secret>\n";
        let json = fragment_ok(text, None, None, None);
        assert!(json.contains("\"mode\": \"static_key\""), "{json}");
        assert!(json.contains("\"key_direction\": \"server\""), "{json}");
        assert!(json.contains("\"10.8.0.2/32\""), "{json}");
        assert!(json.contains("\"peer_address\": \"10.8.0.1\""), "{json}");
        assert!(json.contains("\"cipher\": \"AES-256-CBC\""), "{json}");
        assert!(!json.contains("\"tls\""), "{json}");
        assert!(!json.contains("data_ciphers"), "{json}");

        // No TLS material at all: empty object, exactly "{}".
        let json = fragment_ok("client\nremote h.example\n", None, None, None);
        assert!(json.contains("\"tls\": {},"), "{json}");
    }

    #[test]
    fn secrets_exact_via_base64_wire() {
        // Edge whitespace, newline, quote and non-ASCII in the
        // password argument survive byte-for-byte (JSON-escaped).
        let json = fragment_ok(
            PROFILE,
            None,
            Some(" user "),
            Some("  p@ss\nword \"x\" \\ رمز  "),
        );
        assert!(json.contains("\"username\": \" user \""), "{json}");
        assert!(
            json.contains("\"password\": \"  p@ss\\nword \\\"x\\\" \\\\ رمز  \""),
            "{json}"
        );
        // Provided-but-blank username does NOT fall back to inline.
        let json = fragment_ok(PROFILE, None, Some("   "), None);
        assert!(!json.contains("\"username\""), "{json}");
        assert!(json.contains("\"password\": \"p@ss word\""), "{json}");
        // Null vs empty stay distinct on the wire.
        assert!(ovpn_fragment_op(&fragment_wire(PROFILE, None, None, Some(""))).is_some());
        let bad = fragment_wire(PROFILE, None, None, None)
            .replace("passwordPresent=0", "passwordPresent=2");
        assert!(ovpn_fragment_op(&bad).is_none());
        let bad = fragment_wire(PROFILE, None, None, None)
            .replace("nameB64=\n", "nameB64=QQ==\n");
        assert!(ovpn_fragment_op(&bad).is_none());
    }

    #[test]
    fn weak_crypto_rejected() {
        let json = fragment_ok(
            "client\nremote h\ncipher BF-CBC\nauth MD5\n<ca>\nX\n</ca>\n",
            None,
            None,
            None,
        );
        assert!(!json.contains("BF-CBC"), "{json}");
        assert!(!json.contains("\"auth\""), "{json}");
        assert!(!json.contains("data_ciphers_fallback"), "{json}");
        let json = fragment_ok(
            "client\nremote h\nauth RIPEMD160\ncipher DES-CBC\n",
            None,
            None,
            None,
        );
        assert!(!json.contains("RIPEMD"), "{json}");
        assert!(!json.contains("DES-CBC"), "{json}");
    }

    #[test]
    fn comment_name_rules() {
        // Over 60 chars: ignored, host is the name.
        let long = format!("# {}\nclient\nremote h.example\n", "x".repeat(61));
        let out = ovpn_inspect_op(&text_wire(&long)).unwrap();
        assert!(out.contains(&format!("name={}", b64_encode(b"h.example"))), "{out}");
        // Non-ASCII comment names run in Rust and survive exactly.
        let fa = "# سرور من\nclient\nremote h.example\n";
        let out = ovpn_inspect_op(&text_wire(fa)).unwrap();
        assert!(out.contains(&format!("name={}", b64_encode("سرور من".as_bytes()))), "{out}");
        // Non-ASCII directive token: exactness guard -> fallback.
        assert!(ovpn_inspect_op(&text_wire("client\nremote سرور.example\n")).is_none());
    }
}

// ---------- SingBoxConfigs (prepare/guard/local-port) ----------
//
// Pure logic mirrored from SingBoxConfigs.kt, including the
// ImportedListeners.singBox listener-closing it depends on and the
// SingBoxJson lenient parse (Jsonc.strip + kotlinx Json isLenient)
// and pretty-print encode. Kotlin keeps the original bodies verbatim
// as fallback when the native library is absent or this returns
// None (unparseable input, token source unavailable, wire mismatch),
// in which case the Kotlin body reproduces the original behaviour
// (including throwing for a non-object config) exactly.
//
// Wire framing matches custom_*: each field is "-1\n" (null) or
// "<utf16-count>\n<chars>\n". Field layouts:
//   singbox_prepare_device:  json, socksPort, ipv6, stack,
//     strictRoute, mtu, storeCache, ntpServer, lanPort, lanUsername,
//     lanPassword, lanUdp, lanAuth, lanHttp
//     -> json, socksPort, addedTun
//   singbox_prepare_desktop: json, socksPort, clashApiPort, lanPort,
//     lanUsername, lanPassword, lanUdp, lanAuth, lanHttp
//     -> json, socksPort, clashApi, clashSecret
//   singbox_guard_device:    json -> json
//   singbox_local_port:      json -> port-or-null
// Booleans travel as "1"/"0"; a null lanPort means no LAN share.
// Secrets generated here (clash/service) come from /dev/urandom
// with rejection sampling over the same alphabet as Kotlin's
// secureRandomToken; if that source is unavailable the op returns
// None and Kotlin generates them instead. LAN credentials travel
// in the wire input exactly as they already reach the Kotlin body.

const SBC_TUN_TAG: &str = "zed-tun";
const SBC_LOCAL_TAG: &str = "zed-local";
const SBC_BLOCKED_APP: &str = "zedsecure.blocked";
const SBC_LOOPBACK: &str = "127.0.0.1";
const SBC_TOKEN_ALPHABET: &[u8] =
    b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// JSON value preserving what kotlinx JsonElement preserves:
/// object key order (duplicate keys: first position, last value),
/// string vs raw (number/boolean) primitives, and JsonNull.
/// Numbers are stored normalized the way kotlinx stores them
/// (Long, then ULong, then Double), booleans as their literal;
/// unquoted lenient literals that are not numbers/booleans/null
/// become strings, exactly as kotlinx encodes them back.
#[derive(Debug, Clone, PartialEq)]
enum SbcVal {
    Obj(Vec<(String, SbcVal)>),
    Arr(Vec<SbcVal>),
    Str(String),
    Raw(String),
    Null,
}

impl SbcVal {
    fn get(&self, key: &str) -> Option<&SbcVal> {
        match self {
            SbcVal::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_obj(&self) -> Option<&Vec<(String, SbcVal)>> {
        match self {
            SbcVal::Obj(fields) => Some(fields),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&Vec<SbcVal>> {
        match self {
            SbcVal::Arr(items) => Some(items),
            _ => None,
        }
    }
    /// JsonPrimitive.contentOrNull.
    fn content_or_null(&self) -> Option<&str> {
        match self {
            SbcVal::Str(s) | SbcVal::Raw(s) => Some(s),
            _ => None,
        }
    }
    /// SingBoxConfigs' JsonObject.string extension.
    fn string(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.content_or_null())
    }
    /// SingBoxConfigs' JsonObject.int extension:
    /// intOrNull ?: contentOrNull?.toIntOrNull().
    fn int(&self, key: &str) -> Option<i32> {
        self.get(key)
            .and_then(|v| v.content_or_null())
            .and_then(sbc_kotlin_int)
    }
}

/// Kotlin String.toIntOrNull: optional sign, digits only, i32 range.
fn sbc_kotlin_int(s: &str) -> Option<i32> {
    if s.starts_with("+-") {
        return None;
    }
    let digits = s.strip_prefix('+').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return None;
    }
    // Reject a '-' anywhere but the front (parse would too, but keep
    // the digit check above from admitting "1-2" to the parser).
    if digits[1..].contains('-') {
        return None;
    }
    digits.parse::<i32>().ok()
}

/// Kotlin Char.isWhitespace / String.isBlank approximation.
fn sbc_is_blank(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

fn sbc_put(fields: &mut Vec<(String, SbcVal)>, key: &str, value: SbcVal) {
    if let Some(slot) = fields.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value;
    } else {
        fields.push((key.to_string(), value));
    }
}

/// Kotlin Map.plus / buildMap putAll-then-put ordering: existing
/// keys keep their position, new keys append in change order.
fn sbc_plus(base: &[(String, SbcVal)], changes: Vec<(String, SbcVal)>) -> SbcVal {
    let mut fields = base.to_vec();
    for (key, value) in changes {
        sbc_put(&mut fields, &key, value);
    }
    SbcVal::Obj(fields)
}

/// JsonObject/JsonElement equality: objects compare as maps
/// (order-insensitive), everything else structurally.
fn sbc_eq(a: &SbcVal, b: &SbcVal) -> bool {
    match (a, b) {
        (SbcVal::Obj(x), SbcVal::Obj(y)) => {
            x.len() == y.len()
                && x.iter().all(|(k, v)| {
                    y.iter()
                        .find(|(yk, _)| yk == k)
                        .map(|(_, yv)| sbc_eq(v, yv))
                        .unwrap_or(false)
                })
        }
        (SbcVal::Arr(x), SbcVal::Arr(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(u, v)| sbc_eq(u, v))
        }
        _ => a == b,
    }
}

// ----- lenient JSON parse (SingBoxJson.parse) -----

struct SbcParser {
    chars: Vec<char>,
    pos: usize,
}

impl SbcParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn parse_root(&mut self) -> Option<SbcVal> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.chars.len() {
            return None;
        }
        Some(value)
    }
    fn parse_value(&mut self, depth: usize) -> Option<SbcVal> {
        if depth > JSON_MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            '{' => {
                self.pos += 1;
                let mut fields: Vec<(String, SbcVal)> = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Some(SbcVal::Obj(fields));
                }
                loop {
                    self.skip_ws();
                    let key = if self.peek() == Some('"') {
                        self.parse_string()?
                    } else {
                        self.parse_literal()?
                    };
                    self.skip_ws();
                    if self.peek() != Some(':') {
                        return None;
                    }
                    self.pos += 1;
                    let value = self.parse_value(depth + 1)?;
                    sbc_put(&mut fields, &key, value);
                    self.skip_ws();
                    match self.peek()? {
                        ',' => {
                            self.pos += 1;
                        }
                        '}' => {
                            self.pos += 1;
                            return Some(SbcVal::Obj(fields));
                        }
                        _ => return None,
                    }
                }
            }
            '[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Some(SbcVal::Arr(items));
                }
                loop {
                    items.push(self.parse_value(depth + 1)?);
                    self.skip_ws();
                    match self.peek()? {
                        ',' => {
                            self.pos += 1;
                        }
                        ']' => {
                            self.pos += 1;
                            return Some(SbcVal::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            '"' => Some(SbcVal::Str(self.parse_string()?)),
            _ => sbc_literal(&self.parse_literal()?),
        }
    }
    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some('"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // A valid pair combines; a lone
                                // surrogate cannot be represented
                                // exactly, so fall back to Kotlin.
                                if self.peek() == Some('\\')
                                    && self.chars.get(self.pos + 1) == Some(&'u')
                                {
                                    let save = self.pos;
                                    self.pos += 2;
                                    if let Some(lo) = self.parse_hex4() {
                                        if (0xDC00..0xE000).contains(&lo) {
                                            let code =
                                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                            out.push(char::from_u32(code)?);
                                            continue;
                                        }
                                    }
                                    self.pos = save;
                                }
                                return None;
                            }
                            if (0xDC00..0xE000).contains(&hi) {
                                return None;
                            }
                            out.push(char::from_u32(hi)?);
                        }
                        // Unknown escapes: kotlinx lenient handling
                        // is not mirrored; fall back to Kotlin.
                        _ => return None,
                    }
                }
                c => out.push(c),
            }
        }
    }
    fn parse_hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = self.peek()?;
            self.pos += 1;
            value = value * 16 + c.to_digit(16)?;
        }
        Some(value)
    }
    fn parse_literal(&mut self) -> Option<String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ' ' | '\t' | '\n' | '\r' | ',' | '}' | ']' | ':') {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let literal: String = self.chars[start..self.pos].iter().collect();
        // Structural characters inside an unquoted literal are not
        // mirrored; fall back to Kotlin for such input.
        if literal.contains(['"', '\'', '[', '{']) {
            return None;
        }
        Some(literal)
    }
}

/// Classify an unquoted lenient literal the way kotlinx does:
/// null/boolean/number primitives, anything else a string.
/// Non-finite doubles are rejected by kotlinx, so they fail here
/// and the Kotlin fallback reproduces that.
fn sbc_literal(literal: &str) -> Option<SbcVal> {
    match literal {
        "null" => return Some(SbcVal::Null),
        "true" | "false" => return Some(SbcVal::Raw(literal.to_string())),
        "NaN" | "Infinity" | "-Infinity" | "+Infinity" => return None,
        _ => {}
    }
    if let Some(number) = sbc_number(literal) {
        return number.map(SbcVal::Raw);
    }
    Some(SbcVal::Str(literal.to_string()))
}

/// Some(Some(normalized)) for a number literal, Some(None) for a
/// numeric literal kotlinx rejects (non-finite), None if the
/// literal is not numeric at all.
fn sbc_number(literal: &str) -> Option<Option<String>> {
    let body = literal
        .strip_prefix('+')
        .or_else(|| literal.strip_prefix('-'))
        .unwrap_or(literal);
    if !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = literal.parse::<i64>() {
            return Some(Some(v.to_string()));
        }
        if !literal.starts_with('-') {
            if let Ok(v) = body.parse::<u64>() {
                return Some(Some(v.to_string()));
            }
        }
        let v: f64 = literal.parse().ok()?;
        return Some(if v.is_finite() {
            Some(sbc_java_double(v))
        } else {
            None
        });
    }
    // Decimal / exponent form: [+-]? (digits [. digits?] | . digits)
    // ([eE] [+-]? digits)?, with a '.' or exponent present.
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut int_digits = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
        int_digits += 1;
    }
    let mut frac_digits = 0;
    let mut has_dot = false;
    if i < bytes.len() && bytes[i] == b'.' {
        has_dot = true;
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            frac_digits += 1;
        }
    }
    if int_digits == 0 && frac_digits == 0 {
        return None;
    }
    let mut has_exp = false;
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        has_exp = true;
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return None;
        }
    }
    if i != bytes.len() || (!has_dot && !has_exp) {
        return None;
    }
    let v: f64 = literal.parse().ok()?;
    Some(if v.is_finite() {
        Some(sbc_java_double(v))
    } else {
        None
    })
}

/// Java Double.toString rendering (what kotlinx emits for a Double
/// primitive): plain notation for 1e-3 <= |x| < 1e7, otherwise
/// scientific with an uppercase E and at least one fraction digit.
/// Shortest-round-trip digits come from Rust's LowerExp formatting;
/// they agree with Java's except for rare subnormal edge cases.
fn sbc_java_double(v: f64) -> String {
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }
    let sci = format!("{:e}", v); // e.g. "-1.2345e29", "5e-324"
    let (mantissa, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let negative = mantissa.starts_with('-');
    let digits: String = mantissa
        .trim_start_matches('-')
        .chars()
        .filter(|c| *c != '.')
        .collect();
    let sign = if negative { "-" } else { "" };
    if (-3..7).contains(&exp) {
        // Decimal point sits after exp+1 digits.
        let point = exp + 1;
        let mut out = String::from(sign);
        if point <= 0 {
            out.push_str("0.");
            for _ in 0..(-point) {
                out.push('0');
            }
            out.push_str(&digits);
        } else if (point as usize) >= digits.len() {
            out.push_str(&digits);
            for _ in 0..(point as usize - digits.len()) {
                out.push('0');
            }
            out.push_str(".0");
        } else {
            out.push_str(&digits[..point as usize]);
            out.push('.');
            out.push_str(&digits[point as usize..]);
        }
        out
    } else {
        let mut out = String::from(sign);
        out.push_str(&digits[..1]);
        out.push('.');
        if digits.len() > 1 {
            out.push_str(&digits[1..]);
        } else {
            out.push('0');
        }
        out.push('E');
        out.push_str(&exp.to_string());
        out
    }
}

fn sbc_parse(text: &str) -> Option<SbcVal> {
    let stripped = jsonc_strip(text);
    let mut parser = SbcParser {
        chars: stripped.chars().collect(),
        pos: 0,
    };
    parser.parse_root()
}

// ----- pretty-print encode (SingBoxJson.encode) -----

fn sbc_escape(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn sbc_encode_into(out: &mut String, value: &SbcVal, indent: usize) {
    match value {
        SbcVal::Obj(fields) => {
            if fields.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (key, v)) in fields.iter().enumerate() {
                for _ in 0..(indent + 1) {
                    out.push_str("    ");
                }
                sbc_escape(out, key);
                out.push_str(": ");
                sbc_encode_into(out, v, indent + 1);
                if i + 1 < fields.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..indent {
                out.push_str("    ");
            }
            out.push('}');
        }
        SbcVal::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, v) in items.iter().enumerate() {
                for _ in 0..(indent + 1) {
                    out.push_str("    ");
                }
                sbc_encode_into(out, v, indent + 1);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..indent {
                out.push_str("    ");
            }
            out.push(']');
        }
        SbcVal::Str(s) => sbc_escape(out, s),
        SbcVal::Raw(s) => out.push_str(s),
        SbcVal::Null => out.push_str("null"),
    }
}

fn sbc_encode(value: &SbcVal) -> String {
    let mut out = String::new();
    sbc_encode_into(&mut out, value, 0);
    out
}

fn sbc_str(s: &str) -> SbcVal {
    SbcVal::Str(s.to_string())
}

fn sbc_obj(fields: Vec<(&str, SbcVal)>) -> SbcVal {
    SbcVal::Obj(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

// ----- ImportedListeners.singBox (listener closing) -----

const SBC_SING_BOX_KEYS: &[&str] = &[
    "log", "dns", "ntp", "route", "inbounds", "outbounds", "endpoints", "services",
    "experimental",
];
const SBC_SING_BOX_LISTENER_KEYS: &[&str] = &["type", "tag", "listen", "listen_port", "users"];
const SBC_SING_BOX_API_KEYS: &[&str] = &["clash_api", "v2ray_api", "debug", "cache_file"];
const SBC_CLASH_KEYS: &[&str] = &["external_controller", "secret"];

fn sbc_is_loopback(host: &str) -> bool {
    let name = host
        .trim()
        .strip_prefix('[')
        .unwrap_or(host.trim())
        .strip_suffix(']')
        .unwrap_or(host.trim().strip_prefix('[').unwrap_or(host.trim()))
        .to_lowercase();
    if name == "localhost" || name == "::1" {
        return true;
    }
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts
            .iter()
            .all(|part| sbc_kotlin_int(part).map(|v| (0..=255).contains(&v)).unwrap_or(false))
}

fn sbc_is_socket_path(value: &str) -> bool {
    if value.starts_with('/') || value.starts_with('@') {
        return true;
    }
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// ImportedListeners.Closer.hostOnly (the `closed` report set has
/// no effect on the returned config and is not mirrored).
fn sbc_host_only(listen: &str) -> String {
    if sbc_is_loopback(listen) || sbc_is_socket_path(listen.trim()) {
        listen.to_string()
    } else {
        SBC_LOOPBACK.to_string()
    }
}

/// ImportedListeners.Closer.address.
fn sbc_address(value: &str) -> String {
    let text = value.trim();
    let before_last = match text.rfind(':') {
        Some(i) => &text[..i],
        None => "",
    };
    if text.is_empty() || sbc_is_socket_path(text) || sbc_is_loopback(before_last) {
        return text.to_string();
    }
    let after_last = match text.rfind(':') {
        Some(i) => &text[i + 1..],
        None => text,
    };
    format!("{SBC_LOOPBACK}:{after_last}")
}

/// ImportedListeners.named: canonicalize case-variant keys.
fn sbc_named(fields: &[(String, SbcVal)], names: &[&str]) -> Vec<(String, SbcVal)> {
    let has_variant = fields.iter().any(|(key, _)| {
        names
            .iter()
            .any(|name| *name != key && name.to_lowercase() == key.to_lowercase())
    });
    if !has_variant {
        return fields.to_vec();
    }
    let mut out: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in fields {
        let canonical = names
            .iter()
            .find(|name| name.to_lowercase() == key.to_lowercase())
            .map(|name| name.to_string())
            .unwrap_or_else(|| key.clone());
        sbc_put(&mut out, &canonical, value.clone());
    }
    out
}

fn sbc_address_only(fields: &[(String, SbcVal)], key: &str) -> SbcVal {
    let obj = SbcVal::Obj(fields.to_vec());
    match obj.string(key) {
        None => obj,
        Some(value) => {
            let fixed = sbc_address(value);
            sbc_plus(fields, vec![(key.to_string(), sbc_str(&fixed))])
        }
    }
}

fn sbc_experimental(fields: &[(String, SbcVal)]) -> SbcVal {
    let named = sbc_named(fields, SBC_SING_BOX_API_KEYS);
    let mut out = named.clone();
    for (key, value) in &named {
        let replacement = match (key.as_str(), value.as_obj()) {
            ("clash_api", Some(inner)) => {
                Some(sbc_address_only(&sbc_named(inner, SBC_CLASH_KEYS), "external_controller"))
            }
            ("v2ray_api" | "debug", Some(inner)) => {
                Some(sbc_address_only(&sbc_named(inner, &["listen"]), "listen"))
            }
            _ => None,
        };
        if let Some(replacement) = replacement {
            sbc_put(&mut out, key, replacement);
        }
    }
    SbcVal::Obj(out)
}

fn sbc_hosts_only(element: &SbcVal) -> SbcVal {
    match element {
        SbcVal::Arr(items) => SbcVal::Arr(items.iter().map(sbc_hosts_only).collect()),
        SbcVal::Obj(fields) => {
            let entry = sbc_named(fields, SBC_SING_BOX_LISTENER_KEYS);
            let mut edited = entry.clone();
            for (key, value) in &entry {
                let replacement = if key == "listen" {
                    match value.content_or_null() {
                        Some(listen) => sbc_str(&sbc_host_only(listen)),
                        None => sbc_hosts_only(value),
                    }
                } else {
                    sbc_hosts_only(value)
                };
                sbc_put(&mut edited, key, replacement);
            }
            let edited_val = SbcVal::Obj(edited.clone());
            // A listener without an explicit listen address must not
            // fall back to the core default; pin it to loopback.
            if edited_val.get("listen").is_none()
                && edited_val.string("listen_port").is_some()
                && edited_val
                    .string("type")
                    .map(|t| t.to_lowercase())
                    .as_deref()
                    != Some("tun")
            {
                sbc_plus(&edited, vec![("listen".to_string(), sbc_str(SBC_LOOPBACK))])
            } else {
                edited_val
            }
        }
        _ => element.clone(),
    }
}

/// ImportedListeners.singBox.
fn sbc_close_listeners(root: &[(String, SbcVal)]) -> Vec<(String, SbcVal)> {
    let named = sbc_named(root, SBC_SING_BOX_KEYS);
    let mut out = named.clone();
    for (key, value) in &named {
        let replacement = match key.as_str() {
            "inbounds" | "endpoints" | "services" => Some(sbc_hosts_only(value)),
            "experimental" => value.as_obj().map(|inner| sbc_experimental(inner)),
            _ => None,
        };
        if let Some(replacement) = replacement {
            sbc_put(&mut out, key, replacement);
        }
    }
    out
}

// ----- SingBoxConfigs proper -----

#[derive(Debug, Clone, Default)]
struct SbcDeviceOptions {
    stack: String,
    strict_route: bool,
    mtu: i32,
    store_cache: bool,
    ntp_server: String,
}

#[derive(Debug, Clone)]
struct SbcLanShare {
    port: i32,
    username: String,
    password: String,
    auth: bool,
    http: bool,
}

impl SbcLanShare {
    /// XrayJsonBuilder.LanShare.isUsable (LocalPorts.isInternal
    /// inlined with the same port table).
    fn is_usable(&self) -> bool {
        fn is_internal(port: i32) -> bool {
            matches!(
                port,
                10808 | 10809 | 10811 | 10817 | 10820 | 10821 | 10830 | 10831 | 9250 | 10890
                    | 10940 | 10941
            ) || (10840..=10849).contains(&port)
                || (10850..=10859).contains(&port)
                || (10860..=10869).contains(&port)
                || (10870..=10879).contains(&port)
        }
        self.auth
            && !sbc_is_blank(&self.username)
            && self.password.encode_utf16().count() >= 16
            && (1..=65534).contains(&self.port)
            && !is_internal(self.port)
            && !is_internal(self.port + 1)
    }
}

fn sbc_inbounds_of(root: &SbcVal) -> Vec<SbcVal> {
    root.get("inbounds")
        .and_then(|v| v.as_arr())
        .map(|items| {
            items
                .iter()
                .filter(|it| it.as_obj().is_some())
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn sbc_open_local_port(inbounds: &[SbcVal]) -> Option<i32> {
    for inbound in inbounds {
        let ty = inbound.string("type");
        let listen = inbound.string("listen");
        let open = match inbound.get("users") {
            Some(SbcVal::Arr(users)) => users.is_empty(),
            _ => true,
        };
        if (ty == Some("mixed") || ty == Some("socks"))
            && open
            && listen.map(sbc_is_loopback).unwrap_or(false)
        {
            if let Some(port) = inbound.int("listen_port") {
                return Some(port);
            }
        }
    }
    None
}

fn sbc_lan_inbounds(lan: Option<&SbcLanShare>, taken: &[SbcVal]) -> Vec<SbcVal> {
    let lan = match lan {
        Some(lan) if lan.is_usable() => lan,
        _ => return Vec::new(),
    };
    let ports: Vec<i32> = taken.iter().filter_map(|it| it.int("listen_port")).collect();
    let mut wanted = vec![("socks", lan.port)];
    if lan.http {
        wanted.push(("http", lan.port + 1));
    }
    wanted
        .into_iter()
        .filter(|(_, port)| !ports.contains(port))
        .map(|(ty, port)| {
            let mut fields = vec![
                ("type".to_string(), sbc_str(ty)),
                ("tag".to_string(), sbc_str(&format!("zed-lan-{ty}"))),
                ("listen".to_string(), sbc_str("0.0.0.0")),
                ("listen_port".to_string(), SbcVal::Raw(port.to_string())),
            ];
            if lan.auth {
                fields.push((
                    "users".to_string(),
                    SbcVal::Arr(vec![sbc_obj(vec![
                        ("username", sbc_str(&lan.username)),
                        ("password", sbc_str(&lan.password)),
                    ])]),
                ));
            }
            SbcVal::Obj(fields)
        })
        .collect()
}

fn sbc_tun_inbound(ipv6: bool, device: &SbcDeviceOptions) -> SbcVal {
    let mut address = vec![sbc_str("172.19.0.1/30")];
    if ipv6 {
        address.push(sbc_str("fdfe:dcba:9876::1/126"));
    }
    let mut fields = vec![
        ("type".to_string(), sbc_str("tun")),
        ("tag".to_string(), sbc_str(SBC_TUN_TAG)),
        ("address".to_string(), SbcVal::Arr(address)),
        ("auto_route".to_string(), SbcVal::Raw("true".to_string())),
    ];
    if !sbc_is_blank(&device.stack) {
        fields.push(("stack".to_string(), sbc_str(&device.stack)));
    }
    if device.mtu > 0 {
        fields.push((
            "mtu".to_string(),
            SbcVal::Raw(device.mtu.to_string()),
        ));
    }
    if device.strict_route {
        fields.push((
            "strict_route".to_string(),
            SbcVal::Raw("true".to_string()),
        ));
    }
    SbcVal::Obj(fields)
}

fn sbc_with_device_options(tun: &SbcVal, device: &SbcDeviceOptions) -> SbcVal {
    let mut changes: Vec<(String, SbcVal)> = Vec::new();
    if !sbc_is_blank(&device.stack) {
        changes.push(("stack".to_string(), sbc_str(&device.stack)));
    }
    if device.strict_route {
        changes.push((
            "strict_route".to_string(),
            SbcVal::Raw("true".to_string()),
        ));
    }
    // Imported TUNs must also capture IPv6, or v6 traffic
    // bypasses the tunnel entirely.
    let addresses: Vec<String> = tun
        .get("address")
        .and_then(|v| v.as_arr())
        .map(|items| {
            items
                .iter()
                .filter_map(|it| it.content_or_null().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if !addresses.iter().any(|a| a.contains(':')) {
        let mut next: Vec<SbcVal> = addresses.iter().map(|a| sbc_str(a)).collect();
        if addresses.is_empty() {
            next.push(sbc_str("172.19.0.1/30"));
        }
        next.push(sbc_str("fdfe:dcba:9876::1/126"));
        changes.push(("address".to_string(), SbcVal::Arr(next)));
    }
    if changes.is_empty() {
        tun.clone()
    } else {
        sbc_plus(tun.as_obj().unwrap(), changes)
    }
}

fn sbc_experimental_with_cache(root: &SbcVal, device: &SbcDeviceOptions) -> Option<SbcVal> {
    if !device.store_cache {
        return None;
    }
    let experimental = root.get("experimental").and_then(|v| v.as_obj());
    if let Some(exp) = experimental {
        let exp_val = SbcVal::Obj(exp.clone());
        if exp_val
            .get("cache_file")
            .map(|v| v.as_obj().is_some())
            .unwrap_or(false)
        {
            return None;
        }
    }
    let base = experimental.cloned().unwrap_or_default();
    Some(sbc_plus(
        &base,
        vec![(
            "cache_file".to_string(),
            sbc_obj(vec![("enabled", SbcVal::Raw("true".to_string()))]),
        )],
    ))
}

fn sbc_ntp(root: &SbcVal, device: &SbcDeviceOptions) -> Option<SbcVal> {
    if sbc_is_blank(&device.ntp_server) || root.get("ntp").is_some() {
        return None;
    }
    Some(sbc_obj(vec![
        ("enabled", SbcVal::Raw("true".to_string())),
        ("server", sbc_str(&device.ntp_server)),
        ("interval", sbc_str("30m")),
    ]))
}

fn sbc_local_inbound(port: i32) -> SbcVal {
    sbc_obj(vec![
        ("type", sbc_str("mixed")),
        ("tag", sbc_str(SBC_LOCAL_TAG)),
        ("listen", sbc_str(SBC_LOOPBACK)),
        ("listen_port", SbcVal::Raw(port.to_string())),
    ])
}

fn sbc_route_for_added_tun(route: Option<&Vec<(String, SbcVal)>>) -> SbcVal {
    let rules: Vec<SbcVal> = route
        .and_then(|r| SbcVal::Obj(r.clone()).get("rules").cloned())
        .and_then(|v| v.as_arr().cloned())
        .map(|items| {
            items
                .into_iter()
                .filter(|it| it.as_obj().is_some())
                .collect()
        })
        .unwrap_or_default();
    let sniffs = rules.iter().any(|it| it.string("action") == Some("sniff"));
    let hijacks = rules
        .iter()
        .any(|it| it.string("action") == Some("hijack-dns"));
    let mut new_rules = Vec::new();
    if !sniffs {
        new_rules.push(sbc_obj(vec![
            ("inbound", sbc_str(SBC_TUN_TAG)),
            ("action", sbc_str("sniff")),
        ]));
    }
    if !hijacks {
        new_rules.push(sbc_obj(vec![
            ("protocol", sbc_str("dns")),
            ("action", sbc_str("hijack-dns")),
        ]));
    }
    new_rules.extend(rules);
    sbc_plus(
        route.map(|r| r.as_slice()).unwrap_or(&[]),
        vec![("rules".to_string(), SbcVal::Arr(new_rules))],
    )
}

fn sbc_locked_services(
    root: &SbcVal,
    token: &mut dyn FnMut(usize) -> Option<String>,
) -> Option<Option<SbcVal>> {
    let services = match root.get("services").and_then(|v| v.as_arr()) {
        Some(services) => services.clone(),
        None => return Some(None),
    };
    let mut locked = Vec::with_capacity(services.len());
    for element in &services {
        let needs_secret = match element.as_obj() {
            Some(_) => {
                element.string("type") == Some("api")
                    && element
                        .string("secret")
                        .map(sbc_is_blank)
                        .unwrap_or(true)
            }
            None => false,
        };
        if needs_secret {
            let secret = token(32)?;
            locked.push(sbc_plus(
                element.as_obj().unwrap(),
                vec![("secret".to_string(), sbc_str(&secret))],
            ));
        } else {
            locked.push(element.clone());
        }
    }
    let unchanged = locked.len() == services.len()
        && locked
            .iter()
            .zip(services.iter())
            .all(|(a, b)| sbc_eq(a, b));
    Some(if unchanged {
        None
    } else {
        Some(SbcVal::Arr(locked))
    })
}

/// SingBoxConfigs.prepareForDevice. None means the Kotlin body
/// must run (non-object/unparseable input throws there verbatim).
fn sbc_prepare_device(
    json: &str,
    socks_port: i32,
    ipv6: bool,
    device: &SbcDeviceOptions,
    lan: Option<&SbcLanShare>,
) -> Option<(String, i32, bool)> {
    let given = sbc_parse(json)?;
    let given_fields = given.as_obj()?.clone();
    let local_port = sbc_open_local_port(&sbc_inbounds_of(&given));
    let root_fields = sbc_close_listeners(&given_fields);
    let root = SbcVal::Obj(root_fields.clone());
    let inbounds = sbc_inbounds_of(&root);
    let has_tun = inbounds.iter().any(|it| it.string("type") == Some("tun"));

    let mut new_inbounds = Vec::new();
    if !has_tun {
        new_inbounds.push(sbc_tun_inbound(ipv6, device));
    }
    for inbound in &inbounds {
        if inbound.string("type") == Some("tun") {
            new_inbounds.push(sbc_with_device_options(inbound, device));
        } else {
            new_inbounds.push(inbound.clone());
        }
    }
    if local_port.is_none() {
        new_inbounds.push(sbc_local_inbound(socks_port));
    }
    new_inbounds.extend(sbc_lan_inbounds(lan, &inbounds));

    let route = root.get("route").and_then(|v| v.as_obj()).cloned();
    let new_route = if has_tun {
        route.map(SbcVal::Obj)
    } else {
        Some(sbc_route_for_added_tun(route.as_ref()))
    };

    let mut prepared = root_fields;
    sbc_put(
        &mut prepared,
        "inbounds",
        SbcVal::Arr(new_inbounds),
    );
    if let Some(new_route) = new_route {
        sbc_put(&mut prepared, "route", new_route);
    }
    if let Some(experimental) = sbc_experimental_with_cache(&root, device) {
        sbc_put(&mut prepared, "experimental", experimental);
    }
    if let Some(ntp) = sbc_ntp(&root, device) {
        sbc_put(&mut prepared, "ntp", ntp);
    }
    Some((
        sbc_encode(&SbcVal::Obj(prepared)),
        local_port.unwrap_or(socks_port),
        !has_tun,
    ))
}

/// SingBoxConfigs.prepareForDesktop.
fn sbc_prepare_desktop(
    json: &str,
    socks_port: i32,
    clash_api_port: i32,
    lan: Option<&SbcLanShare>,
    token: &mut dyn FnMut(usize) -> Option<String>,
) -> Option<(String, i32, String, Option<String>)> {
    let given = sbc_parse(json)?;
    let given_fields = given.as_obj()?.clone();
    let local_port = sbc_open_local_port(&sbc_inbounds_of(&given));
    let root_fields = sbc_close_listeners(&given_fields);
    let root = SbcVal::Obj(root_fields.clone());
    let inbounds: Vec<SbcVal> = sbc_inbounds_of(&root)
        .into_iter()
        .filter(|it| it.string("type") != Some("tun"))
        .collect();
    let mut new_inbounds = inbounds.clone();
    if local_port.is_none() {
        new_inbounds.push(sbc_local_inbound(socks_port));
    }
    new_inbounds.extend(sbc_lan_inbounds(lan, &inbounds));

    let experimental = root.get("experimental").and_then(|v| v.as_obj()).cloned();
    let clash = experimental
        .as_ref()
        .and_then(|exp| SbcVal::Obj(exp.clone()).get("clash_api").cloned())
        .and_then(|v| v.as_obj().cloned());
    let clash_val = clash.as_ref().map(|c| SbcVal::Obj(c.clone()));
    let controller = clash_val
        .as_ref()
        .and_then(|c| c.string("external_controller"))
        .filter(|s| !sbc_is_blank(s))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("127.0.0.1:{clash_api_port}"));
    let secret = match clash_val
        .as_ref()
        .and_then(|c| c.string("secret"))
        .filter(|s| !sbc_is_blank(s))
    {
        Some(existing) => existing.to_string(),
        None => token(32)?,
    };
    let new_clash = sbc_plus(
        clash.as_deref().unwrap_or(&[]),
        vec![
            (
                "external_controller".to_string(),
                sbc_str(&controller),
            ),
            ("secret".to_string(), sbc_str(&secret)),
        ],
    );
    let new_experimental = sbc_plus(
        experimental.as_deref().unwrap_or(&[]),
        vec![("clash_api".to_string(), new_clash)],
    );

    let route = root.get("route").and_then(|v| v.as_obj()).cloned();
    let rules: Vec<SbcVal> = route
        .as_ref()
        .and_then(|r| SbcVal::Obj(r.clone()).get("rules").cloned())
        .and_then(|v| v.as_arr().cloned())
        .map(|items| {
            items
                .into_iter()
                .filter(|it| it.as_obj().is_some())
                .collect()
        })
        .unwrap_or_default();
    let mut new_rules = Vec::new();
    if !rules
        .iter()
        .any(|it| it.string("action") == Some("sniff") && it.get("inbound").is_none())
    {
        new_rules.push(sbc_obj(vec![("action", sbc_str("sniff"))]));
    }
    if !rules
        .iter()
        .any(|it| it.string("action") == Some("hijack-dns"))
    {
        new_rules.push(sbc_obj(vec![
            ("protocol", sbc_str("dns")),
            ("action", sbc_str("hijack-dns")),
        ]));
    }
    new_rules.extend(rules);
    let new_route = sbc_plus(
        route.as_deref().unwrap_or(&[]),
        vec![("rules".to_string(), SbcVal::Arr(new_rules))],
    );

    let mut prepared = root_fields;
    sbc_put(&mut prepared, "inbounds", SbcVal::Arr(new_inbounds));
    sbc_put(&mut prepared, "route", new_route);
    sbc_put(&mut prepared, "experimental", new_experimental);
    if let Some(services) = sbc_locked_services(&root, token)? {
        sbc_put(&mut prepared, "services", services);
    }
    Some((
        sbc_encode(&SbcVal::Obj(prepared)),
        local_port.unwrap_or(socks_port),
        controller,
        Some(secret),
    ))
}

/// SingBoxConfigs.guardForDevice. None only when a generated
/// secret is needed but the token source is unavailable.
fn sbc_guard_device(
    json: &str,
    token: &mut dyn FnMut(usize) -> Option<String>,
) -> Option<String> {
    let root = match sbc_parse(json) {
        Some(root) if root.as_obj().is_some() => root,
        _ => return Some(json.to_string()),
    };
    let root_fields = root.as_obj().unwrap().clone();
    let route = root.get("route").and_then(|v| v.as_obj()).cloned();
    let rules: Vec<SbcVal> = route
        .as_ref()
        .and_then(|r| SbcVal::Obj(r.clone()).get("rules").cloned())
        .and_then(|v| v.as_arr().cloned())
        .unwrap_or_default();
    let guard = sbc_obj(vec![
        (
            "package_name",
            SbcVal::Arr(vec![sbc_str(SBC_BLOCKED_APP)]),
        ),
        ("action", sbc_str("reject")),
    ]);
    let guarded = rules.first().map(|first| sbc_eq(first, &guard)).unwrap_or(false);
    let experimental = root.get("experimental").and_then(|v| v.as_obj()).cloned();
    let clash = experimental
        .as_ref()
        .and_then(|exp| SbcVal::Obj(exp.clone()).get("clash_api").cloned())
        .and_then(|v| v.as_obj().cloned());
    let locked_clash = match &clash {
        Some(clash_fields) => {
            let clash_val = SbcVal::Obj(clash_fields.clone());
            let controller_open = clash_val
                .string("external_controller")
                .map(|s| !sbc_is_blank(s))
                .unwrap_or(false);
            let secret_blank = clash_val
                .string("secret")
                .map(sbc_is_blank)
                .unwrap_or(true);
            if controller_open && secret_blank {
                let secret = token(32)?;
                Some(sbc_plus(
                    clash_fields,
                    vec![("secret".to_string(), sbc_str(&secret))],
                ))
            } else {
                None
            }
        }
        None => None,
    };
    let locked_services = sbc_locked_services(&root, token)?;
    if guarded && locked_clash.is_none() && locked_services.is_none() {
        return Some(json.to_string());
    }
    let mut changes: Vec<(String, SbcVal)> = Vec::new();
    if !guarded {
        let mut new_rules = vec![guard];
        new_rules.extend(rules);
        changes.push((
            "route".to_string(),
            sbc_plus(
                route.as_deref().unwrap_or(&[]),
                vec![("rules".to_string(), SbcVal::Arr(new_rules))],
            ),
        ));
    }
    if let Some(locked_clash) = locked_clash {
        changes.push((
            "experimental".to_string(),
            sbc_plus(
                experimental.as_deref().unwrap_or(&[]),
                vec![("clash_api".to_string(), locked_clash)],
            ),
        ));
    }
    if let Some(locked_services) = locked_services {
        changes.push(("services".to_string(), locked_services));
    }
    Some(sbc_encode(&sbc_plus(&root_fields, changes)))
}

/// SingBoxConfigs.localPortOf.
fn sbc_local_port_of(json: &str) -> Option<i32> {
    let inbounds = match sbc_parse(json) {
        Some(root) if root.as_obj().is_some() => sbc_inbounds_of(&root),
        _ => Vec::new(),
    };
    inbounds
        .iter()
        .find(|it| it.string("tag") == Some(SBC_LOCAL_TAG))
        .and_then(|it| it.int("listen_port"))
        .or_else(|| sbc_open_local_port(&inbounds))
}

/// secureRandomToken equivalent: OS randomness, rejection-sampled
/// over the same alphabet. None when /dev/urandom is unavailable,
/// so Kotlin generates the secret instead.
fn sbc_os_token(length: usize) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open("/dev/urandom").ok()?;
    let alphabet_len = SBC_TOKEN_ALPHABET.len() as u16;
    let limit = (256 / alphabet_len) * alphabet_len;
    let mut out = String::with_capacity(length);
    let mut buf = [0u8; 64];
    while out.len() < length {
        file.read_exact(&mut buf).ok()?;
        for byte in buf {
            if (byte as u16) < limit && out.len() < length {
                out.push(SBC_TOKEN_ALPHABET[(byte as u16 % alphabet_len) as usize] as char);
            }
        }
    }
    Some(out)
}

// ----- wire ops -----

fn sbc_unframe(input: &str, count: usize) -> Option<Vec<Option<String>>> {
    let chars: Vec<char> = input.chars().collect();
    let mut pos = 0usize;
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        let start = pos;
        while pos < chars.len() && chars[pos] != '\n' {
            pos += 1;
        }
        if pos >= chars.len() {
            return None;
        }
        let header: String = chars[start..pos].iter().collect();
        pos += 1;
        let n: i64 = header.parse().ok()?;
        if n < 0 {
            fields.push(None);
            continue;
        }
        let mut taken = String::new();
        let mut units = 0i64;
        while units < n {
            let c = *chars.get(pos)?;
            units += c.len_utf16() as i64;
            taken.push(c);
            pos += 1;
        }
        if units != n || chars.get(pos) != Some(&'\n') {
            return None;
        }
        pos += 1;
        fields.push(Some(taken));
    }
    if pos != chars.len() {
        return None;
    }
    Some(fields)
}

fn sbc_field_int(fields: &[Option<String>], index: usize) -> Option<i32> {
    fields.get(index)?.as_deref()?.parse::<i32>().ok()
}

fn sbc_field_bool(fields: &[Option<String>], index: usize) -> Option<bool> {
    match fields.get(index)?.as_deref()? {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn sbc_field_str(fields: &[Option<String>], index: usize) -> Option<String> {
    fields.get(index)?.clone()
}

/// LAN fields start at `base`: port, username, password, udp
/// (unused by SingBoxConfigs, validated only), auth, http.
fn sbc_wire_lan(fields: &[Option<String>], base: usize) -> Option<Option<SbcLanShare>> {
    let port = match fields.get(base)? {
        None => return Some(None),
        Some(raw) => raw.parse::<i32>().ok()?,
    };
    let _udp = sbc_field_bool(fields, base + 3)?;
    Some(Some(SbcLanShare {
        port,
        username: sbc_field_str(fields, base + 1)?,
        password: sbc_field_str(fields, base + 2)?,
        auth: sbc_field_bool(fields, base + 4)?,
        http: sbc_field_bool(fields, base + 5)?,
    }))
}

pub fn singbox_prepare_device_op(input: &str) -> Option<String> {
    let fields = sbc_unframe(input, 14)?;
    let json = sbc_field_str(&fields, 0)?;
    let device = SbcDeviceOptions {
        stack: sbc_field_str(&fields, 3)?,
        strict_route: sbc_field_bool(&fields, 4)?,
        mtu: sbc_field_int(&fields, 5)?,
        store_cache: sbc_field_bool(&fields, 6)?,
        ntp_server: sbc_field_str(&fields, 7)?,
    };
    let lan = sbc_wire_lan(&fields, 8)?;
    let (prepared, socks_port, added_tun) = sbc_prepare_device(
        &json,
        sbc_field_int(&fields, 1)?,
        sbc_field_bool(&fields, 2)?,
        &device,
        lan.as_ref(),
    )?;
    let mut out = String::new();
    frame_field(&mut out, Some(&prepared));
    frame_field(&mut out, Some(&socks_port.to_string()));
    frame_field(&mut out, Some(if added_tun { "1" } else { "0" }));
    Some(out)
}

pub fn singbox_prepare_desktop_op(input: &str) -> Option<String> {
    let fields = sbc_unframe(input, 9)?;
    let json = sbc_field_str(&fields, 0)?;
    let lan = sbc_wire_lan(&fields, 3)?;
    let mut token = |length: usize| sbc_os_token(length);
    let (prepared, socks_port, clash_api, clash_secret) = sbc_prepare_desktop(
        &json,
        sbc_field_int(&fields, 1)?,
        sbc_field_int(&fields, 2)?,
        lan.as_ref(),
        &mut token,
    )?;
    let mut out = String::new();
    frame_field(&mut out, Some(&prepared));
    frame_field(&mut out, Some(&socks_port.to_string()));
    frame_field(&mut out, Some(&clash_api));
    frame_field(&mut out, clash_secret.as_deref());
    Some(out)
}

pub fn singbox_guard_device_op(input: &str) -> Option<String> {
    let fields = sbc_unframe(input, 1)?;
    let json = sbc_field_str(&fields, 0)?;
    let mut token = |length: usize| sbc_os_token(length);
    let guarded = sbc_guard_device(&json, &mut token)?;
    let mut out = String::new();
    frame_field(&mut out, Some(&guarded));
    Some(out)
}

pub fn singbox_local_port_op(input: &str) -> Option<String> {
    let fields = sbc_unframe(input, 1)?;
    let json = sbc_field_str(&fields, 0)?;
    let port = sbc_local_port_of(&json);
    let mut out = String::new();
    frame_field(&mut out, port.map(|p| p.to_string()).as_deref());
    Some(out)
}

// Golden tests for the SingBoxConfigs port: expected JSON was
// produced by running the original Kotlin SingBoxConfigs.kt /
// ImportedListeners.kt / SingBoxJson.kt against kotlinx-serialization
// 1.11.0 (the version in gradle/libs.versions.toml) with
// secureRandomToken stubbed to "T".repeat(length), which the token
// closure below mirrors.
#[cfg(test)]
mod sbc_tests {
    use super::*;

    fn t_token(length: usize) -> Option<String> {
        Some("T".repeat(length))
    }

    fn frame(fields: &[Option<&str>]) -> String {
        let mut out = String::new();
        for f in fields {
            frame_field(&mut out, *f);
        }
        out
    }

    #[test]
    fn sbc_device_minimal_golden() {
        let (json, socks, added) =
            sbc_prepare_device("{}", 10808, true, &SbcDeviceOptions::default(), None).unwrap();
        assert_eq!((socks, added), (10808, true));
        assert_eq!(json, r#"{
    "inbounds": [
        {
            "type": "tun",
            "tag": "zed-tun",
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "auto_route": true
        },
        {
            "type": "mixed",
            "tag": "zed-local",
            "listen": "127.0.0.1",
            "listen_port": 10808
        }
    ],
    "route": {
        "rules": [
            {
                "inbound": "zed-tun",
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            }
        ]
    }
}"#);
    }

    #[test]
    fn sbc_device_no_ipv6_golden() {
        let (json, socks, added) = sbc_prepare_device(
            r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#,
            10808,
            false,
            &SbcDeviceOptions::default(),
            None,
        )
        .unwrap();
        assert_eq!((socks, added), (10808, true));
        assert_eq!(json, r#"{
    "outbounds": [
        {
            "type": "direct",
            "tag": "d"
        }
    ],
    "inbounds": [
        {
            "type": "tun",
            "tag": "zed-tun",
            "address": [
                "172.19.0.1/30"
            ],
            "auto_route": true
        },
        {
            "type": "mixed",
            "tag": "zed-local",
            "listen": "127.0.0.1",
            "listen_port": 10808
        }
    ],
    "route": {
        "rules": [
            {
                "inbound": "zed-tun",
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            }
        ]
    }
}"#);
    }

    #[test]
    fn sbc_device_existing_tun_golden() {
        let device = SbcDeviceOptions {
            stack: "gvisor".to_string(),
            strict_route: true,
            mtu: 1400,
            store_cache: true,
            ntp_server: "time.example.com".to_string(),
        };
        let (json, socks, added) =
            sbc_prepare_device(r#"{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"auto_route":true},{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":2080}],"route":{"rules":[{"action":"sniff"}],"final":"proxy"},"outbounds":[{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"ratio":1.50,"big":12345678901234567890,"tls":{"enabled":true},"x":null}]}"#, 10808, true, &device, None).unwrap();
        assert_eq!((socks, added), (2080, false));
        assert_eq!(json, r#"{
    "inbounds": [
        {
            "type": "tun",
            "tag": "tun-in",
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "auto_route": true,
            "stack": "gvisor",
            "strict_route": true
        },
        {
            "type": "mixed",
            "tag": "in",
            "listen": "127.0.0.1",
            "listen_port": 2080
        }
    ],
    "route": {
        "rules": [
            {
                "action": "sniff"
            }
        ],
        "final": "proxy"
    },
    "outbounds": [
        {
            "type": "vless",
            "tag": "proxy",
            "server": "example.com",
            "server_port": 443,
            "ratio": 1.5,
            "big": 12345678901234567890,
            "tls": {
                "enabled": true
            },
            "x": null
        }
    ],
    "experimental": {
        "cache_file": {
            "enabled": true
        }
    },
    "ntp": {
        "enabled": true,
        "server": "time.example.com",
        "interval": "30m"
    }
}"#);
    }

    #[test]
    fn sbc_device_imported_closing_golden() {
        // Case-variant keys canonicalized, exposed listeners closed
        // to loopback, missing listen pinned; the open-local-port
        // probe ran on the given config, so a local inbound is added.
        let (json, socks, added) =
            sbc_prepare_device(r#"{"Inbounds":[{"TYPE":"mixed","Tag":"in","Listen":"0.0.0.0","Listen_Port":2080,"users":[{"username":"u","password":"p"}]},{"type":"socks","listen_port":2081}],"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090","secret":"s3cret","extra":1},"v2ray_api":{"listen":"[::]:10085"}},"services":[{"type":"api","listen":"0.0.0.0","listen_port":10086}],"endpoints":[{"type":"wireguard","tag":"wg","listen_port":51820}]}"#, 10808, true, &SbcDeviceOptions::default(), None)
                .unwrap();
        assert_eq!((socks, added), (10808, true));
        assert_eq!(json, r#"{
    "inbounds": [
        {
            "type": "tun",
            "tag": "zed-tun",
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "auto_route": true
        },
        {
            "type": "mixed",
            "tag": "in",
            "listen": "127.0.0.1",
            "listen_port": 2080,
            "users": [
                {
                    "username": "u",
                    "password": "p"
                }
            ]
        },
        {
            "type": "socks",
            "listen_port": 2081,
            "listen": "127.0.0.1"
        },
        {
            "type": "mixed",
            "tag": "zed-local",
            "listen": "127.0.0.1",
            "listen_port": 10808
        }
    ],
    "experimental": {
        "clash_api": {
            "external_controller": "127.0.0.1:9090",
            "secret": "s3cret",
            "extra": 1
        },
        "v2ray_api": {
            "listen": "127.0.0.1:10085"
        }
    },
    "services": [
        {
            "type": "api",
            "listen": "127.0.0.1",
            "listen_port": 10086
        }
    ],
    "endpoints": [
        {
            "type": "wireguard",
            "tag": "wg",
            "listen_port": 51820,
            "listen": "127.0.0.1"
        }
    ],
    "route": {
        "rules": [
            {
                "inbound": "zed-tun",
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            }
        ]
    }
}"#);
    }

    #[test]
    fn sbc_device_lan_golden() {
        // LAN http port 10881 is taken, so only the socks LAN
        // inbound is added, with its users.
        let lan = SbcLanShare {
            port: 10880,
            username: "lanuser".to_string(),
            password: "0123456789abcdef".to_string(),
            auth: true,
            http: true,
        };
        let (json, socks, added) = sbc_prepare_device(
            r#"{"inbounds":[{"type":"mixed","tag":"zed-local","listen":"127.0.0.1","listen_port":10808},{"type":"socks","tag":"taken","listen":"127.0.0.1","listen_port":10881}]}"#,
            10808,
            true,
            &SbcDeviceOptions::default(),
            Some(&lan),
        )
        .unwrap();
        assert_eq!((socks, added), (10808, true));
        assert_eq!(json, r#"{
    "inbounds": [
        {
            "type": "tun",
            "tag": "zed-tun",
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "auto_route": true
        },
        {
            "type": "mixed",
            "tag": "zed-local",
            "listen": "127.0.0.1",
            "listen_port": 10808
        },
        {
            "type": "socks",
            "tag": "taken",
            "listen": "127.0.0.1",
            "listen_port": 10881
        },
        {
            "type": "socks",
            "tag": "zed-lan-socks",
            "listen": "0.0.0.0",
            "listen_port": 10880,
            "users": [
                {
                    "username": "lanuser",
                    "password": "0123456789abcdef"
                }
            ]
        }
    ],
    "route": {
        "rules": [
            {
                "inbound": "zed-tun",
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            }
        ]
    }
}"#);
        // Unusable LAN (internal port) adds nothing.
        let bad = SbcLanShare { port: 10808, ..lan.clone() };
        let (json2, _, _) = sbc_prepare_device(
            "{}",
            10808,
            true,
            &SbcDeviceOptions::default(),
            Some(&bad),
        )
        .unwrap();
        assert!(!json2.contains("zed-lan"), "{json2}");
    }

    #[test]
    fn sbc_device_jsonc_dup_escape_golden() {
        let (json, socks, added) =
            sbc_prepare_device(r#"// comment
{"log":{"level":"info",},"log":{"level":"debug"},"outbounds":[{"type":"direct","tag":"d","note":"a\u0001b\u001fc \"q\" \\ / é"}],}"#, 10808, true, &SbcDeviceOptions::default(), None)
                .unwrap();
        assert_eq!((socks, added), (10808, true));
        assert_eq!(json, r#"{
    "log": {
        "level": "debug"
    },
    "outbounds": [
        {
            "type": "direct",
            "tag": "d",
            "note": "a\u0001b\u001fc \"q\" \\ / é"
        }
    ],
    "inbounds": [
        {
            "type": "tun",
            "tag": "zed-tun",
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "auto_route": true
        },
        {
            "type": "mixed",
            "tag": "zed-local",
            "listen": "127.0.0.1",
            "listen_port": 10808
        }
    ],
    "route": {
        "rules": [
            {
                "inbound": "zed-tun",
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            }
        ]
    }
}"#);
    }

    #[test]
    fn sbc_lenient_semantics_golden() {
        // Unquoted literal becomes a string, numbers normalize the
        // kotlinx way (01 -> 1, 1e2 -> 100.0), empty containers
        // stay on one line, "+2080" still reads as a port.
        let (json, socks, added) =
            sbc_prepare_device(r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":"+2080"}],"x":abc,"y":01,"z":1e2,"w":{},"v":[],"u":true}"#, 10808, true, &SbcDeviceOptions::default(), None)
                .unwrap();
        assert_eq!((socks, added), (2080, true));
        assert_eq!(json, r#"{
    "inbounds": [
        {
            "type": "tun",
            "tag": "zed-tun",
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "auto_route": true
        },
        {
            "type": "mixed",
            "listen": "127.0.0.1",
            "listen_port": "+2080"
        }
    ],
    "x": "abc",
    "y": 1,
    "z": 100.0,
    "w": {},
    "v": [],
    "u": true,
    "route": {
        "rules": [
            {
                "inbound": "zed-tun",
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            }
        ]
    }
}"#);
    }

    #[test]
    fn sbc_number_normalization() {
        for (input, expected) in [
            ("-0", "0"),
            ("1.0", "1.0"),
            ("0.1", "0.1"),
            ("1e30", "1.0E30"),
            ("123456789012345678901234567890", "1.2345678901234568E29"),
            ("-9223372036854775808", "-9223372036854775808"),
            ("18446744073709551615", "18446744073709551615"),
            ("18446744073709551616", "1.8446744073709552E19"),
            ("2.5e-10", "2.5E-10"),
            ("+1", "1"),
            (".5", "0.5"),
            ("1.", "1.0"),
            ("0.000001", "1.0E-6"),
            ("123456789.123456789", "1.2345678912345679E8"),
            ("-1.50e-3", "-0.0015"),
        ] {
            assert_eq!(
                sbc_number(input),
                Some(Some(expected.to_string())),
                "{input}"
            );
        }
        assert_eq!(sbc_number("0x10"), None);
        assert_eq!(sbc_number("1_000"), None);
        // Non-finite: kotlinx rejects, so the op falls back.
        assert!(sbc_parse(r#"{"n":NaN}"#).is_none());
        assert!(sbc_parse(r#"{"n":1e999}"#).is_none());
    }

    #[test]
    fn sbc_desktop_minimal_golden() {
        let mut token = t_token;
        let (json, socks, clash, secret) =
            sbc_prepare_desktop("{}", 10808, 9090, None, &mut token).unwrap();
        assert_eq!(socks, 10808);
        assert_eq!(clash, "127.0.0.1:9090");
        assert_eq!(secret.as_deref(), Some("TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"));
        assert_eq!(json, r#"{
    "inbounds": [
        {
            "type": "mixed",
            "tag": "zed-local",
            "listen": "127.0.0.1",
            "listen_port": 10808
        }
    ],
    "route": {
        "rules": [
            {
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            }
        ]
    },
    "experimental": {
        "clash_api": {
            "external_controller": "127.0.0.1:9090",
            "secret": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
        }
    }
}"#);
    }

    #[test]
    fn sbc_desktop_existing_golden() {
        // TUN dropped, existing clash kept, sniff/hijack not
        // duplicated, api service without a secret gets one.
        let mut token = t_token;
        let (json, socks, clash, secret) =
            sbc_prepare_desktop(r#"{"inbounds":[{"type":"tun","tag":"t"},{"type":"mixed","tag":"in","listen":"localhost","listen_port":2080}],"experimental":{"clash_api":{"external_controller":"127.0.0.1:19090","secret":"keepme"}},"route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"domain":["example.com"],"outbound":"proxy"}]},"services":[{"type":"api","listen":"127.0.0.1","listen_port":10086},{"type":"api","secret":"has"}]}"#, 10808, 9090, None, &mut token).unwrap();
        assert_eq!(socks, 2080);
        assert_eq!(clash, "127.0.0.1:19090");
        assert_eq!(secret.as_deref(), Some("keepme"));
        assert_eq!(json, r#"{
    "inbounds": [
        {
            "type": "mixed",
            "tag": "in",
            "listen": "localhost",
            "listen_port": 2080
        }
    ],
    "experimental": {
        "clash_api": {
            "external_controller": "127.0.0.1:19090",
            "secret": "keepme"
        }
    },
    "route": {
        "rules": [
            {
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            },
            {
                "domain": [
                    "example.com"
                ],
                "outbound": "proxy"
            }
        ]
    },
    "services": [
        {
            "type": "api",
            "listen": "127.0.0.1",
            "listen_port": 10086,
            "secret": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
        },
        {
            "type": "api",
            "secret": "has"
        }
    ]
}"#);
    }

    #[test]
    fn sbc_guard_goldens() {
        let mut token = t_token;
        assert_eq!(
            sbc_guard_device(
                r#"{"route":{"rules":[{"action":"sniff"}]},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}},"services":[{"type":"api","listen":"127.0.0.1"}]}"#,
                &mut token,
            )
            .unwrap(),
            r#"{
    "route": {
        "rules": [
            {
                "package_name": [
                    "zedsecure.blocked"
                ],
                "action": "reject"
            },
            {
                "action": "sniff"
            }
        ]
    },
    "experimental": {
        "clash_api": {
            "external_controller": "127.0.0.1:9090",
            "secret": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
        }
    },
    "services": [
        {
            "type": "api",
            "listen": "127.0.0.1",
            "secret": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
        }
    ]
}"#
        );
        // Already guarded (key order differs): input verbatim.
        let already = r#"{ "route" : { "rules" : [ { "action" : "reject", "package_name" : [ "zedsecure.blocked" ] } ] } }"#;
        assert_eq!(sbc_guard_device(already, &mut token).unwrap(), already);
        assert_eq!(
            sbc_guard_device(r#"{"outbounds":[]}"#, &mut token).unwrap(),
            r#"{
    "outbounds": [],
    "route": {
        "rules": [
            {
                "package_name": [
                    "zedsecure.blocked"
                ],
                "action": "reject"
            }
        ]
    }
}"#
        );
        // Non-object / unparseable: input verbatim.
        assert_eq!(sbc_guard_device("  [1] ", &mut token).unwrap(), "  [1] ");
        assert_eq!(sbc_guard_device("{oops", &mut token).unwrap(), "{oops");
    }

    #[test]
    fn sbc_local_port_goldens() {
        assert_eq!(
            sbc_local_port_of(
                r#"{"inbounds":[{"type":"mixed","tag":"zed-local","listen":"127.0.0.1","listen_port":"10809"}]}"#
            ),
            Some(10809)
        );
        assert_eq!(
            sbc_local_port_of(
                r#"{"inbounds":[{"type":"socks","listen":"[::1]","listen_port":2080,"users":[]},{"type":"mixed","listen":"0.0.0.0","listen_port":2081}]}"#
            ),
            Some(2080)
        );
        assert_eq!(
            sbc_local_port_of(
                r#"{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":2080,"users":[{"username":"u"}]}]}"#
            ),
            None
        );
        assert_eq!(sbc_local_port_of(r#"{"inbounds":[]}"#), None);
        assert_eq!(sbc_local_port_of("junk"), None);
    }

    #[test]
    fn sbc_prepare_rejects_non_object() {
        // None makes Kotlin run its body, which throws verbatim.
        assert!(sbc_prepare_device("[1,2]", 10808, true, &SbcDeviceOptions::default(), None).is_none());
        assert!(sbc_prepare_device("{oops", 10808, true, &SbcDeviceOptions::default(), None).is_none());
        let mut token = t_token;
        assert!(sbc_prepare_desktop("[1]", 10808, 9090, None, &mut token).is_none());
    }

    #[test]
    fn sbc_wire_ops() {
        let input = frame(&[
            Some("{}"),
            Some("10808"),
            Some("1"),
            Some(""),
            Some("0"),
            Some("0"),
            Some("0"),
            Some(""),
            None,
            None,
            None,
            None,
            None,
            None,
        ]);
        let out = singbox_prepare_device_op(&input).unwrap();
        let fields = sbc_unframe(&out, 3).unwrap();
        assert_eq!(fields[1].as_deref(), Some("10808"));
        assert_eq!(fields[2].as_deref(), Some("1"));
        assert!(fields[0].as_deref().unwrap().contains("zed-tun"));
        // Malformed wire falls back.
        assert!(singbox_prepare_device_op("junk").is_none());
        assert!(singbox_guard_device_op("junk").is_none());
        assert!(singbox_local_port_op("junk").is_none());
        // Guard through the op: generated secret is 32 chars from
        // the secure-token alphabet.
        let out = singbox_guard_device_op(&frame(&[Some(
            r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#,
        )]))
        .unwrap();
        let fields = sbc_unframe(&out, 1).unwrap();
        let json = fields[0].as_deref().unwrap();
        let secret = json
            .split("\"secret\": \"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap();
        assert_eq!(secret.len(), 32);
        assert!(secret
            .bytes()
            .all(|b| SBC_TOKEN_ALPHABET.contains(&b)));
        // Local port through the op, null framed as -1.
        let out = singbox_local_port_op(&frame(&[Some(r#"{"inbounds":[]}"#)])).unwrap();
        assert_eq!(out, "-1\n");
    }
}


// ---------- LogBus pure logic (core/LogBus.kt) ----------
//
// clean (secret scrub), levelIn and sourceOfTag, ported exactly:
// same gates, same replacement order, same Java-regex semantics
// (ASCII \s/\d/\b, ASCII case-insensitive (?i), leftmost match,
// greedy/lazy quantifiers with backtracking). No regex crate in
// this crate, so each pattern is a hand scanner. Quirks of the
// Kotlin original are kept verbatim, including its gate misses:
// "pre_shared_key=..." / "presharedkey=..." (no gate keyword) and
// "android-id=..." (gate wants "android_id") are not redacted, and
// a bare "::ffff:..." or trailing "2001:db8::" does not match the
// IPv6 pattern's \b anchors. Wire: text rides base64 both ways
// (log lines may carry NUL / non-BMP, which the JNI modified-UTF-8
// bridge would mangle); levelIn returns the Char code as decimal.

fn lb_is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn lb_boundary(b: &[u8], pos: usize) -> bool {
    // Java \b over ASCII \w: a neighbouring byte >= 0x80 belongs to
    // a non-ASCII char, which is a non-word char here.
    let prev = pos > 0 && lb_is_word_byte(b[pos - 1]);
    let next = pos < b.len() && lb_is_word_byte(b[pos]);
    prev != next
}

fn lb_is_regex_space(c: u8) -> bool {
    // Java \s without UNICODE_CHARACTER_CLASS.
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn lb_match_ci(b: &[u8], pos: usize, pat: &[u8]) -> Option<usize> {
    if pos + pat.len() > b.len() {
        return None;
    }
    for (i, p) in pat.iter().enumerate() {
        if b[pos + i].to_ascii_lowercase() != *p {
            return None;
        }
    }
    Some(pos + pat.len())
}

fn lb_scan_while(b: &[u8], mut pos: usize, pred: impl Fn(u8) -> bool) -> usize {
    while pos < b.len() && pred(b[pos]) {
        pos += 1;
    }
    pos
}

/// Java Regex.replace: leftmost, non-overlapping; the matcher
/// returns (end, replacement) for a match starting at `pos`.
fn lb_replace(
    s: &str,
    mut try_match: impl FnMut(&str, usize) -> Option<(usize, String)>,
) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0;
    while pos < s.len() {
        match try_match(s, pos) {
            Some((end, replacement)) if end > pos => {
                out.push_str(&replacement);
                pos = end;
            }
            _ => {
                let ch_len = s[pos..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                out.push_str(&s[pos..pos + ch_len]);
                pos += ch_len;
            }
        }
    }
    out
}

fn lb_trim_end(s: &str) -> &str {
    // Kotlin trimEnd() on JVM: Char.isWhitespace
    // (java.lang.Character.isWhitespace).
    s.trim_end_matches(|c: char| {
        matches!(c, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{1c}'..='\u{1f}'
            | '\u{1680}' | '\u{2000}'..='\u{2006}' | '\u{2008}'..='\u{200a}'
            | '\u{2028}' | '\u{2029}' | '\u{205f}' | '\u{3000}')
    })
}

// ansi = Regex("\u001B\\[[0-9;]*[A-Za-z]")
fn lb_strip_ansi(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if b[pos] != 0x1b || b.get(pos + 1) != Some(&b'[') {
            return None;
        }
        let end = lb_scan_while(b, pos + 2, |c| c.is_ascii_digit() || c == b';');
        if end < b.len() && b[end].is_ascii_alphabetic() {
            Some((end + 1, String::new()))
        } else {
            None
        }
    })
}

// bearer = Regex("(?i)\\b(Bearer)\\s+\\S+"), replaced "$1 •••"
fn lb_scrub_bearer(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_boundary(b, pos) {
            return None;
        }
        let after = lb_match_ci(b, pos, b"bearer")?;
        let ws_end = lb_scan_while(b, after, lb_is_regex_space);
        if ws_end == after {
            return None;
        }
        let val_end = lb_scan_while(b, ws_end, |c| !lb_is_regex_space(c));
        if val_end == ws_end {
            return None;
        }
        Some((val_end, format!("{} •••", &s[pos..after])))
    })
}

/// Keyword pattern where '?' stands for [_-]? (optional _ or -).
fn lb_keyword_at(b: &[u8], pos: usize, limit: usize, pat: &[u8]) -> bool {
    fn rec(b: &[u8], pos: usize, limit: usize, pat: &[u8]) -> bool {
        if pat.is_empty() {
            return true;
        }
        if pat[0] == b'?' {
            // [_-]? greedy, then backtrack to empty.
            if pos < limit && (b[pos] == b'_' || b[pos] == b'-')
                && rec(b, pos + 1, limit, &pat[1..])
            {
                return true;
            }
            return rec(b, pos, limit, &pat[1..]);
        }
        pos < limit
            && b[pos].to_ascii_lowercase() == pat[0]
            && rec(b, pos + 1, limit, &pat[1..])
    }
    rec(b, pos, limit, pat)
}

const LB_SECRET_KEYWORDS: &[&[u8]] = &[
    b"access?token",
    b"client?secret",
    b"service?token",
    b"password",
    b"passwd",
    b"passphrase",
    b"private?key",
    b"secret?key",
    b"pre?shared?key",
    b"psk",
    b"authorization",
    b"api?key",
    b"secret",
    b"token",
    b"cookie",
    b"session?id",
];

fn lb_is_key_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// Separator+value of secretPair: (\s*["']?\s*[:=]\s*["']?)(\S+).
/// Returns (separator end, value end). The deterministic parse is
/// the backtracking result: whitespace/quote splits cannot change
/// the extent, except a final quote followed by whitespace/end is
/// itself the value (the ["']? backtracks to empty).
fn lb_secret_sep_value(b: &[u8], pos: usize) -> Option<(usize, usize)> {
    let mut p = lb_scan_while(b, pos, lb_is_regex_space);
    if p < b.len() && (b[p] == b'"' || b[p] == b'\'') {
        p += 1;
        p = lb_scan_while(b, p, lb_is_regex_space);
    }
    if p >= b.len() || (b[p] != b':' && b[p] != b'=') {
        return None;
    }
    p += 1;
    p = lb_scan_while(b, p, lb_is_regex_space);
    if p < b.len() && (b[p] == b'"' || b[p] == b'\'')
        && p + 1 < b.len()
        && !lb_is_regex_space(b[p + 1])
    {
        p += 1;
    }
    let val_end = lb_scan_while(b, p, |c| !lb_is_regex_space(c));
    if val_end == p {
        return None;
    }
    Some((p, val_end))
}

// secretPair: the key group is the whole [A-Za-z0-9_-] run holding
// a keyword (prefix/suffix quantifiers cannot change its extent),
// then separator, then value. Replaced "$1$2•••".
fn lb_scrub_secret_pair(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_is_key_byte(b[pos]) || (pos > 0 && lb_is_key_byte(b[pos - 1])) {
            return None;
        }
        let run_end = lb_scan_while(b, pos, lb_is_key_byte);
        let has_keyword = (pos..run_end).any(|at| {
            LB_SECRET_KEYWORDS
                .iter()
                .any(|kw| lb_keyword_at(b, at, run_end, kw))
        });
        if !has_keyword {
            return None;
        }
        let (sep_end, val_end) = lb_secret_sep_value(b, run_end)?;
        Some((val_end, format!("{}•••", &s[pos..sep_end])))
    })
}

// secretSpacePair = Regex("(?i)\\b(password|passwd|authorization|api[_-]?key)\\b(\\s+)(\\S+)")
fn lb_scrub_secret_space_pair(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_boundary(b, pos) {
            return None;
        }
        for kw in [&b"password"[..], b"passwd", b"authorization", b"api?key"] {
            // Keyword extent: try [_-]? consumed, then empty.
            let mut ends = Vec::new();
            if kw.contains(&b'?') {
                let (head, tail) = kw.split_at(kw.iter().position(|c| *c == b'?').unwrap());
                if let Some(mid) = lb_match_ci(b, pos, head) {
                    if mid < b.len() && (b[mid] == b'_' || b[mid] == b'-') {
                        if let Some(end) = lb_match_ci(b, mid + 1, &tail[1..]) {
                            ends.push(end);
                        }
                    }
                    if let Some(end) = lb_match_ci(b, mid, &tail[1..]) {
                        ends.push(end);
                    }
                }
            } else if let Some(end) = lb_match_ci(b, pos, kw) {
                ends.push(end);
            }
            for end in ends {
                if !lb_boundary(b, end) {
                    continue;
                }
                let ws_end = lb_scan_while(b, end, lb_is_regex_space);
                if ws_end == end {
                    continue;
                }
                let val_end = lb_scan_while(b, ws_end, |c| !lb_is_regex_space(c));
                if val_end == ws_end {
                    continue;
                }
                return Some((val_end, format!("{}•••", &s[pos..ws_end])));
            }
        }
        None
    })
}

/// https?:(?:\\?/){2} at pos; returns the position after the
/// slashes. Deterministic: 's' and '\\' cannot be the next
/// required char, so greedy/backtrack choices coincide.
fn lb_http_slashes(b: &[u8], pos: usize) -> Option<usize> {
    let mut p = lb_match_ci(b, pos, b"http")?;
    if p < b.len() && b[p].to_ascii_lowercase() == b's' {
        p += 1;
    }
    if p >= b.len() || b[p] != b':' {
        return None;
    }
    p += 1;
    for _ in 0..2 {
        if p < b.len() && b[p] == b'\\' {
            p += 1;
        }
        if p >= b.len() || b[p] != b'/' {
            return None;
        }
        p += 1;
    }
    Some(p)
}

fn lb_is_url_byte(c: u8) -> bool {
    !lb_is_regex_space(c) && c != b'"'
}

// homepageUrl = Regex("(?i)https?:(?:\\\\?/){2}[^\\s\"]+"),
// replaced "https://•••" (always https, even for http).
fn lb_scrub_homepage_url(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        let after = lb_http_slashes(b, pos)?;
        let end = lb_scan_while(b, after, lb_is_url_byte);
        if end == after {
            return None;
        }
        Some((end, "https://•••".to_string()))
    })
}

// shareLink alternation order, with the optional trailing char of
// hysteria2? / socks5? / https? as (base, optional).
const LB_SHARE_SCHEMES_USERINFO: &[(&[u8], Option<u8>)] = &[
    (b"vless", None),
    (b"vmess", None),
    (b"trojan", None),
    (b"ss", None),
    (b"hysteria", Some(b'2')),
    (b"tuic", None),
    (b"masque", None),
    (b"zedlink", None),
    (b"wg", None),
    (b"awg", None),
    (b"wireguard", None),
    (b"ssh", None),
    (b"socks", Some(b'5')),
    (b"http", Some(b's')),
];
const LB_SHARE_SCHEMES_PLAIN: &[(&[u8], Option<u8>)] = &[
    (b"vless", None),
    (b"vmess", None),
    (b"trojan", None),
    (b"ss", None),
    (b"hysteria", Some(b'2')),
    (b"tuic", None),
    (b"masque", None),
    (b"zedlink", None),
    (b"wg", None),
    (b"awg", None),
    (b"wireguard", None),
];

fn lb_scheme_ends(
    b: &[u8],
    pos: usize,
    schemes: &[(&[u8], Option<u8>)],
) -> Vec<usize> {
    // Scheme ends in alternation order; the optional char is tried
    // consumed first, then empty (regex backtracking order).
    let mut out = Vec::new();
    for (base, opt) in schemes {
        if let Some(end) = lb_match_ci(b, pos, base) {
            if let Some(o) = opt {
                if end < b.len() && b[end].to_ascii_lowercase() == *o {
                    out.push(end + 1);
                }
            }
            out.push(end);
        }
    }
    out
}

// shareLink, replaced "$scheme://•••" (scheme case preserved).
fn lb_scrub_share_link(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_boundary(b, pos) {
            return None;
        }
        // Alternative 1: scheme://[^\s@]+@\S+
        for scheme_end in lb_scheme_ends(b, pos, LB_SHARE_SCHEMES_USERINFO) {
            if b.get(scheme_end..scheme_end + 3) != Some(b"://".as_slice()) {
                continue;
            }
            let user_start = scheme_end + 3;
            let user_end = lb_scan_while(b, user_start, |c| {
                !lb_is_regex_space(c) && c != b'@'
            });
            if user_end == user_start || user_end >= b.len() || b[user_end] != b'@' {
                continue;
            }
            let val_end = lb_scan_while(b, user_end + 1, |c| !lb_is_regex_space(c));
            if val_end == user_end + 1 {
                continue;
            }
            return Some((val_end, format!("{}://•••", &s[pos..scheme_end])));
        }
        // Alternative 2: scheme://\S+
        for scheme_end in lb_scheme_ends(b, pos, LB_SHARE_SCHEMES_PLAIN) {
            if b.get(scheme_end..scheme_end + 3) != Some(b"://".as_slice()) {
                continue;
            }
            let val_end = lb_scan_while(b, scheme_end + 3, |c| !lb_is_regex_space(c));
            if val_end == scheme_end + 3 {
                continue;
            }
            return Some((val_end, format!("{}://•••", &s[pos..scheme_end])));
        }
        None
    })
}

// urlQuery = Regex("(?i)\\b(https?:(?:\\\\?/){2}[^\\s\"]+?)\\?[^\\s\"]*"),
// replaced "$1?•••". The lazy +? stops at the first usable '?'.
fn lb_scrub_url_query(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_boundary(b, pos) {
            return None;
        }
        let path_start = lb_http_slashes(b, pos)?;
        let mut end = path_start + 1;
        while end <= b.len() {
            if !lb_is_url_byte(b[end - 1]) {
                return None;
            }
            if end < b.len() && b[end] == b'?' {
                let query_end = lb_scan_while(b, end + 1, lb_is_url_byte);
                return Some((query_end, format!("{}?•••", &s[pos..end])));
            }
            end += 1;
        }
        None
    })
}

fn lb_hex_run(b: &[u8], pos: usize) -> usize {
    let mut n = 0;
    while pos + n < b.len() && b[pos + n].is_ascii_hexdigit() {
        n += 1;
    }
    n
}

// uuid = Regex("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b")
fn lb_scrub_uuid(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_boundary(b, pos) {
            return None;
        }
        let mut p = pos;
        for (i, len) in [8usize, 4, 4, 4, 12].iter().enumerate() {
            if lb_hex_run(b, p) < *len {
                return None;
            }
            p += len;
            if i < 4 {
                if p >= b.len() || b[p] != b'-' {
                    return None;
                }
                p += 1;
            }
        }
        if !lb_boundary(b, p) {
            return None;
        }
        Some((p, "•••".to_string()))
    })
}

// ipv6 alternative 1 as a backtracking search with dead-state
// memo: stages B = (:[0-9a-f]{0,4})* before "::", Rest = "::"
// + [0-9a-f]{0,4}, D = (:[0-9a-f]{0,4})* then \b. Children are
// generated in regex order (extend greedily, hex length
// descending, stop last), so the first success is Java's match.
fn lb_ipv6_alt1(
    b: &[u8],
    start: usize,
    dead: &mut std::collections::HashSet<(u8, usize)>,
) -> Option<usize> {
    const STAGE_B: u8 = 0;
    const STAGE_REST: u8 = 1;
    const STAGE_D: u8 = 2;
    if !lb_boundary(b, start) {
        return None;
    }
    // Child `idx` of (stage, pos): Some(Some((stage, pos))) to
    // descend, Some(None) for the terminal \b success at pos,
    // None when exhausted.
    fn child(
        b: &[u8],
        stage: u8,
        pos: usize,
        idx: usize,
    ) -> Option<Option<(u8, usize)>> {
        match stage {
            STAGE_B | STAGE_D => {
                let extend_stage = stage;
                if pos < b.len() && b[pos] == b':' {
                    let max_hex = lb_hex_run(b, pos + 1).min(4);
                    if idx <= max_hex {
                        // Hex lengths descending: max, ..., 0.
                        return Some(Some((extend_stage, pos + 1 + (max_hex - idx))));
                    }
                    if idx == max_hex + 1 {
                        return if stage == STAGE_B {
                            Some(Some((STAGE_REST, pos)))
                        } else if lb_boundary(b, pos) {
                            Some(None)
                        } else {
                            None
                        };
                    }
                    None
                } else if idx == 0 {
                    if stage == STAGE_B {
                        Some(Some((STAGE_REST, pos)))
                    } else if lb_boundary(b, pos) {
                        Some(None)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => {
                // STAGE_REST
                if b.get(pos..pos + 2) == Some(b"::".as_slice()) {
                    let max_hex = lb_hex_run(b, pos + 2).min(4);
                    if idx <= max_hex {
                        return Some(Some((STAGE_D, pos + 2 + (max_hex - idx))));
                    }
                }
                None
            }
        }
    }
    let max_a = lb_hex_run(b, start).min(4);
    for a_len in (0..=max_a).rev() {
        let root = (STAGE_B, start + a_len);
        if dead.contains(&root) {
            continue;
        }
        // Explicit stack: (stage, pos, next child index).
        let mut stack: Vec<(u8, usize, usize)> = vec![(root.0, root.1, 0)];
        while let Some(frame) = stack.last_mut() {
            let (stage, pos, idx) = *frame;
            frame.2 += 1;
            match child(b, stage, pos, idx) {
                None => {
                    dead.insert((stage, pos));
                    stack.pop();
                }
                Some(None) => return Some(pos),
                Some(Some(next)) => {
                    if !dead.contains(&next) {
                        stack.push((next.0, next.1, 0));
                    }
                }
            }
        }
    }
    None
}

// ipv6 alternative 2: \b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b
fn lb_ipv6_alt2(b: &[u8], start: usize) -> Option<usize> {
    fn rec(b: &[u8], pos: usize, groups_left: usize) -> Option<usize> {
        let max_hex = lb_hex_run(b, pos).min(4);
        for len in (1..=max_hex).rev() {
            let end = pos + len;
            if groups_left == 0 {
                if lb_boundary(b, end) {
                    return Some(end);
                }
            } else if end < b.len() && b[end] == b':' {
                if let Some(found) = rec(b, end + 1, groups_left - 1) {
                    return Some(found);
                }
            }
        }
        None
    }
    if !lb_boundary(b, start) {
        return None;
    }
    rec(b, start, 7)
}

fn lb_scrub_ipv6(s: &str) -> String {
    let mut dead = std::collections::HashSet::new();
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        let end = lb_ipv6_alt1(b, pos, &mut dead).or_else(|| lb_ipv6_alt2(b, pos))?;
        let matched = &s[pos..end];
        let lower = matched.to_lowercase();
        let keep = lower == "::1"
            || lower.starts_with("fe80:")
            || lower.starts_with("fc")
            || lower.starts_with("fd");
        Some((end, if keep { matched.to_string() } else { "•••".to_string() }))
    })
}

/// Separator+value of deviceId: (\s*[:=]\s*|\s+)(\S+). The second
/// alternative is reachable when the first leaves no value, e.g.
/// "device_id =" redacts the "=" itself.
fn lb_device_sep_value(b: &[u8], pos: usize) -> Option<(usize, usize)> {
    let ws_end = lb_scan_while(b, pos, lb_is_regex_space);
    if ws_end < b.len() && (b[ws_end] == b':' || b[ws_end] == b'=') {
        let val_start = lb_scan_while(b, ws_end + 1, lb_is_regex_space);
        let val_end = lb_scan_while(b, val_start, |c| !lb_is_regex_space(c));
        if val_end > val_start {
            return Some((val_start, val_end));
        }
    }
    if ws_end > pos {
        let val_end = lb_scan_while(b, ws_end, |c| !lb_is_regex_space(c));
        if val_end > ws_end {
            return Some((ws_end, val_end));
        }
    }
    None
}

// deviceId = Regex("(?i)\\b(device[_-]?id|device[_-]?identifier|android[_-]?id)\\b(\\s*[:=]\\s*|\\s+)(\\S+)")
fn lb_scrub_device_id(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_boundary(b, pos) {
            return None;
        }
        for kw in [&b"aid"[..], b"imei", b"meid", b"mac", b"ssid"] {
            if let Some(end) = lb_match_ci(b, pos, kw) {
                if lb_boundary(b, end) {
                    if let Some((sep_end, val_end)) = lb_device_sep_value(b, end) {
                        return Some((val_end, format!("{}•••", &s[pos..sep_end])));
                    }
                }
            }
        }
        for (head, tail) in [
            (&b"device"[..], &b"id"[..]),
            (b"device", b"identifier"),
            (b"android", b"id"),
        ] {
            let Some(mid) = lb_match_ci(b, pos, head) else {
                continue;
            };
            let mut ends = Vec::new();
            if mid < b.len() && (b[mid] == b'_' || b[mid] == b'-') {
                if let Some(end) = lb_match_ci(b, mid + 1, tail) {
                    ends.push(end);
                }
            }
            if let Some(end) = lb_match_ci(b, mid, tail) {
                ends.push(end);
            }
            for end in ends {
                if !lb_boundary(b, end) {
                    continue;
                }
                if let Some((sep_end, val_end)) = lb_device_sep_value(b, end) {
                    return Some((val_end, format!("{}•••", &s[pos..sep_end])));
                }
            }
        }
        None
    })
}

// ipv4 = Regex("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b");
// loopback and RFC1918 stay, everything else is redacted. Each
// group must be its whole digit run (a shorter group would leave
// a digit where '.' or \b is required), so the parse is exact.
fn lb_scrub_ipv4(s: &str) -> String {
    lb_replace(s, |s, pos| {
        let b = s.as_bytes();
        if !lb_boundary(b, pos) || !b[pos].is_ascii_digit() {
            return None;
        }
        let mut p = pos;
        let mut octets = [0u32; 4];
        for i in 0..4 {
            let run = lb_scan_while(b, p, |c| c.is_ascii_digit());
            let len = run - p;
            if len == 0 || len > 3 {
                return None;
            }
            octets[i] = s[p..run].parse().ok()?;
            p = run;
            if i < 3 {
                if p >= b.len() || b[p] != b'.' {
                    return None;
                }
                p += 1;
            }
        }
        if !lb_boundary(b, p) {
            return None;
        }
        let (a, bb) = (octets[0], octets[1]);
        let local = a == 127
            || a == 10
            || (a == 192 && bb == 168)
            || (a == 172 && (16..=31).contains(&bb))
            || a == 0;
        Some((
            p,
            if local {
                s[pos..p].to_string()
            } else {
                "•••".to_string()
            },
        ))
    })
}

/// LogBus.clean: strip ANSI and redact secrets, verbatim order
/// and gates (the lowercase snapshot is taken once, before any
/// replacement, exactly as in Kotlin).
pub fn log_clean(text: &str) -> String {
    let mut out = lb_trim_end(&lb_strip_ansi(text)).to_string();
    let lower = out.to_lowercase();
    // Bearer first: otherwise the pair regex eats the word
    // "Bearer" as the authorization value and leaves the token.
    if lower.contains("bearer") {
        out = lb_scrub_bearer(&out);
    }
    if lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("private")
        || lower.contains("authorization")
        || lower.contains("api")
        || lower.contains("cookie")
        || lower.contains("session")
        || lower.contains("psk")
        || lower.contains("passphrase")
        || lower.contains("shared")
    {
        out = lb_scrub_secret_pair(&out);
        out = lb_scrub_secret_space_pair(&out);
    }
    if lower.contains("homepage") {
        // Any URL on a Homepage line is the secret-bearing one.
        out = lb_scrub_homepage_url(&out);
    }
    if out.contains("://") || out.contains(":\\/\\/") {
        out = lb_scrub_share_link(&out);
        // Homepage/diagnostic URLs carry secrets in the query.
        if out.contains('?') {
            out = lb_scrub_url_query(&out);
        }
    }
    if out.contains('-') {
        out = lb_scrub_uuid(&out);
    }
    if out.contains(':') {
        out = lb_scrub_ipv6(&out);
    }
    if lower.contains("device") || lower.contains("android") || lower.contains("aid") || lower.contains("imei") || lower.contains("meid") || lower.contains("mac") || lower.contains("ssid") {
        out = lb_scrub_device_id(&out);
    }
    if out.contains('.') {
        out = lb_scrub_ipv4(&out);
    }
    out
}

/// LogBus.levelIn.
pub fn log_level_in(text: &str, fallback: u16) -> u16 {
    let t = text.to_uppercase();
    if t.contains("[ERROR]")
        || t.contains("[ERR]")
        || t.contains("ERROR[")
        || t.contains(" ERROR ")
        || t.contains("FATAL")
        || t.contains("PANIC")
    {
        b'E' as u16
    } else if t.contains("[WARNING]")
        || t.contains("[WARN]")
        || t.contains("WARN[")
        || t.contains(" WARN ")
    {
        b'W' as u16
    } else if t.contains("[DEBUG]") || t.contains("DEBUG[") || t.contains(" DEBUG ") {
        b'D' as u16
    } else {
        fallback
    }
}

/// LogBus.sourceOfTag; returns the LogSource enum name.
pub fn log_source_of_tag(tag: &str) -> &'static str {
    match tag {
        "XrayController" | "FrontCore" | "CoreProbe" | "CoreCrash" | "GoLog" | "xray"
        | "Auto-select" => "Xray",
        "sing-box" | "SingBoxEngine" => "SingBox",
        "Tor" | "TorController" => "Tor",
        "Psiphon" => "Psiphon",
        "Geph" => "Geph",
        "DnsTunnel" | "zeddns" | "DesktopDns" => "DnsTunnel",
        "MasterDns" | "MasterDnsController" => "MasterDns",
        "Ssh" | "SSH" => "Ssh",
        "OpenConnect" => "OpenConnect",
        "Ikev2Controller" | "Ikev2EventReceiver" | "IKEv2" => "Ikev2",
        "SniSpoof" => "SniSpoof",
        "HevTunCore" | "ZepTunCore" | "tun" => "Tun",
        _ => "App",
    }
}

fn lb_wire_decode(input: &str) -> Option<String> {
    if input.is_empty() {
        return Some(String::new());
    }
    base64_decode_utf8(input)
}

pub fn log_clean_op(input: &str) -> Option<String> {
    let text = lb_wire_decode(input)?;
    Some(b64_encode(log_clean(&text).as_bytes()))
}

pub fn log_level_in_op(input: &str) -> Option<String> {
    let (code, payload) = input.split_once('\n')?;
    let fallback: u16 = code.trim().parse().ok()?;
    let text = lb_wire_decode(payload)?;
    Some(log_level_in(&text, fallback).to_string())
}

pub fn log_source_of_tag_op(input: &str) -> Option<String> {
    let tag = lb_wire_decode(input)?;
    Some(log_source_of_tag(&tag).to_string())
}

#[cfg(test)]
mod log_bus_tests {
    use super::*;

    // Golden table produced by running the verbatim Kotlin
    // LogBus.clean/levelIn/sourceOfTag bodies (extracted from
    // LogBus.kt) under kotlinc/JDK; inputs include secrets,
    // UUIDs, IPs, URLs, bearer and Homepage lines, plus the
    // original gate/anchor quirks kept verbatim.
    #[test]
    fn log_clean_golden() {
        let cases: &[(&str, &str)] = &[
            ("hello world", "hello world"),
            ("\u{1b}[31mred\u{1b}[0m plain  ", "red plain"),
            ("\u{1b}[31", "\u{1b}[31"),
            ("\u{1b}[?25lshow", "\u{1b}[?25lshow"),
            ("Authorization: Bearer SECRETXYZ", "Authorization: ••• •••"),
            ("bearer abc123 rest", "bearer ••• rest"),
            ("Bearer ", "Bearer"),
            ("AETHER_ACCESS_TOKEN=SECRETXYZ", "AETHER_ACCESS_TOKEN=•••"),
            ("\"access_token\":\"SECRETXYZ\"", "\"access_token\":\"•••"),
            ("token expired", "token expired"),
            ("AETHER_TLS_VERIFY=1", "AETHER_TLS_VERIFY=1"),
            ("Homepage: {\"URL\":\"https:\\/\\/example.com\\/hp?secret=ABC123\"}", "Homepage: {\"URL\":\"https://•••"),
            ("Homepage: https://example.com/hp/SECRETXYZ", "Homepage: https://•••"),
            ("Info: {\"message\":\"see https:\\/\\/example.com\\/x?token=zzz\"}", "Info: {\"message\":\"see https:\\/\\/example.com\\/x?•••"),
            ("see https://example.com/x?a=1&b=2 end", "see https://example.com/x?••• end"),
            ("see https://example.com/path end", "see https://example.com/path end"),
            ("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#name", "vless://•••"),
            ("trojan://example.com:443", "trojan://•••"),
            ("ssh://example.com", "ssh://example.com"),
            ("ssh://user:pass@example.com", "ssh://•••"),
            ("socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080"),
            ("https://user:pass@example.com/x?y=1", "https://•••"),
            ("https://user@", "https://user@"),
            ("VLESS://x@example.com", "VLESS://•••"),
            ("id 123e4567-e89b-12d3-a456-426614174000 end", "id ••• end"),
            ("123E4567-E89B-12D3-A456-426614174000X", "123E4567-E89B-12D3-A456-426614174000X"),
            ("exit 8.8.8.8 ok", "exit ••• ok"),
            ("127.0.0.1 10.1.2.3 192.168.1.1 172.16.0.1 172.31.255.1 0.0.0.0", "127.0.0.1 10.1.2.3 192.168.1.1 172.16.0.1 172.31.255.1 0.0.0.0"),
            ("172.32.0.1 172.15.0.1", "••• •••"),
            ("999.1.1.1", "•••"),
            ("1.2.3.4567", "1.2.3.4567"),
            ("x1.2.3.4", "x1.2.3.4"),
            ("1.2.3.4.5", "•••.5"),
            ("addr 2001:db8::1 end", "addr ••• end"),
            ("fe80::1 fd00::1 fc00::1 x::1", "fe80::1 fd00::1 fc00::1 x::1"),
            ("addr ::ffff:aaaa end", "addr ::ffff:aaaa end"),
            ("addr 2001:db8:: end", "addr 2001:db8:: end"),
            ("2001:0db8:85a3:0000:0000:8a2e:0370:7334", "•••"),
            ("fd00:0:0:0:0:0:0:1", "fd00:0:0:0:0:0:0:1"),
            ("12:34:56 aa:bb:cc:dd:ee:ff", "12:34:56 aa:bb:cc:dd:ee:ff"),
            ("2001:db8::1x", "•••1x"),
            ("abcde::ffff", "abcde•••"),
            ("12345::1", "12345::1"),
            ("password hunter2 ok", "password ••• ok"),
            ("api-key hunter2 ok", "api-key ••• ok"),
            ("authorization hunter2 ok", "authorization ••• ok"),
            ("client_secret: abc", "client_secret: •••"),
            ("psk=abc", "psk=•••"),
            ("pre_shared_key=abc", "pre_shared_key=•••"),
            ("presharedkey=abc", "presharedkey=•••"),
            ("session_id=abc", "session_id=•••"),
            ("cookie=abc", "cookie=•••"),
            ("private_key=abc", "private_key=•••"),
            ("my_token_here=abc", "my_token_here=•••"),
            ("token=\"abc\" rest", "token=\"••• rest"),
            ("token= ' abc", "token= ••• abc"),
            ("token='abc'", "token='•••"),
            ("device_id=abc123", "device_id=•••"),
            ("deviceId: abc", "deviceId: •••"),
            ("android_id=abc", "android_id=•••"),
            ("android-id=abc", "android-id=•••"),
            ("device_identifier=abc", "device_identifier=•••"),
            ("device_id =", "device_id •••"),
            ("device_id=", "device_id="),
            ("Homepage http://example.com/secret", "Homepage https://•••"),
            ("Homepage unavailable", "Homepage unavailable"),
            ("https://?a?b", "https://?a?•••"),
            ("ERROR token=abc from 8.8.8.8 via vless://u@h:443 id 123e4567-e89b-12d3-a456-426614174000", "ERROR token=••• from ••• via vless://••• id •••"),
            ("", ""),
            ("   ", ""),
            ("ok 🔥 token=abc", "ok 🔥 token=•••"),
            ("a\u{0}b token=abc", "a\u{0}b token=•••"),
            ("token = foo=bar baz", "token = ••• baz"),
            ("passwd: hunter2", "passwd: •••"),
            ("password= hunter2", "password= •••"),
            ("1::2::3", "•••"),
            ("fe80:0:0:0:0:0:0:1", "fe80:0:0:0:0:0:0:1"),
            ("hysteria2://pass@example.com:443", "hysteria2://•••"),
            ("hy2://x", "hy2://x"),
            ("wg://abc", "wg://•••"),
            ("wireguard://abc", "wireguard://•••"),
            ("ss://abc@example.com", "ss://•••"),
            ("socks://u@h", "socks://•••"),
            ("example.com/path?x=1", "example.com/path?x=1"),
            ("Homepage: https://example.com/a https://other.com/b", "Homepage: https://••• https://•••"),
            ("token foo token2=bar", "token foo token2=•••"),
            ("device_id = x", "device_id = •••"),
            ("2001:db8:12345::1", "2001:db8:12345::1"),
            ("a::g", "•••g"),
            ("[::1]", "[::1]"),
            ("api key hunter2", "api key hunter2"),
            ("passwdx hunter2", "passwdx hunter2"),
            ("_password hunter2", "_password hunter2"),
            ("-password hunter2", "-password •••"),
            ("httpss://user@example.com", "httpss://user@example.com"),
            ("hysteria22://x@example.com", "hysteria22://x@example.com"),
        ];
        for (input, expected) in cases {
            assert_eq!(&log_clean(input), expected, "input: {input:?}");
        }
    }

    #[test]
    fn log_clean_shared_corpus() {
        let corpus = include_str!("../../../docs/log-redaction-corpus.tsv");
        let mut count = 0;
        for line in corpus.lines() {
            let (input, expected) = line.split_once('\t').expect("corpus tab");
            assert_eq!(log_clean(input), expected, "input: {input:?}");
            count += 1;
        }
        assert!(count >= 50);
    }

    #[test]
    fn log_level_in_golden() {
        let cases: &[(&str, u16, u16)] = &[
            ("[ERROR] x", 73, 69),
            ("x ERROR y", 73, 69),
            ("error at start", 73, 73),
            ("[WARN] x", 73, 87),
            ("x WARN y", 73, 87),
            ("warning: x", 73, 73),
            ("[DEBUG] x", 73, 68),
            ("FATAL x", 73, 69),
            ("panic: x", 73, 69),
            ("plain", 86, 86),
            ("", 87, 87),
            ("[ERR] x", 73, 69),
            ("ERROR[tag] x", 73, 69),
            ("WARN[tag] x", 73, 87),
            ("[WARN] [ERROR]", 73, 69),
            ("[DEBUG] [WARN]", 73, 87),
            ("DEBUG[tag]", 73, 68),
            ("x debug y", 73, 68),
            ("[WARNING] x", 73, 87),
        ];
        for (text, fallback, expected) in cases {
            assert_eq!(log_level_in(text, *fallback), *expected, "text: {text:?}");
        }
    }

    #[test]
    fn log_source_of_tag_golden() {
        let cases: &[(&str, &str)] = &[
            ("XrayController", "Xray"),
            ("FrontCore", "Xray"),
            ("CoreProbe", "Xray"),
            ("CoreCrash", "Xray"),
            ("GoLog", "Xray"),
            ("xray", "Xray"),
            ("Auto-select", "Xray"),
            ("sing-box", "SingBox"),
            ("SingBoxEngine", "SingBox"),
            ("Tor", "Tor"),
            ("TorController", "Tor"),
            ("Psiphon", "Psiphon"),
            ("Geph", "Geph"),
            ("DnsTunnel", "DnsTunnel"),
            ("zeddns", "DnsTunnel"),
            ("DesktopDns", "DnsTunnel"),
            ("MasterDns", "MasterDns"),
            ("MasterDnsController", "MasterDns"),
            ("Ssh", "Ssh"),
            ("SSH", "Ssh"),
            ("ssh", "App"),
            ("OpenConnect", "OpenConnect"),
            ("Ikev2Controller", "Ikev2"),
            ("Ikev2EventReceiver", "Ikev2"),
            ("IKEv2", "Ikev2"),
            ("SniSpoof", "SniSpoof"),
            ("HevTunCore", "Tun"),
            ("ZepTunCore", "Tun"),
            ("tun", "Tun"),
            ("", "App"),
            ("Unknown", "App"),
        ];
        for (tag, expected) in cases {
            assert_eq!(log_source_of_tag(tag), *expected, "tag: {tag:?}");
        }
    }

    #[test]
    fn log_bus_wire_ops() {
        // Empty text rides as empty base64 both ways.
        assert_eq!(log_clean_op("").as_deref(), Some(""));
        assert_eq!(log_source_of_tag_op("").as_deref(), Some("App"));
        // NUL and non-BMP survive the base64 wire exactly.
        let wire = b64_encode("a\u{0}b \u{1f525} token=abc".as_bytes());
        let out = log_clean_op(&wire).unwrap();
        assert_eq!(
            base64_decode_utf8(&out).as_deref(),
            Some("a\u{0}b \u{1f525} token=•••")
        );
        // levelIn wire: fallback Char code, then base64 text.
        let wire = format!("86\n{}", b64_encode(b"[WARN] x"));
        assert_eq!(log_level_in_op(&wire).as_deref(), Some("87"));
        let wire = format!("86\n{}", b64_encode(b"plain"));
        assert_eq!(log_level_in_op(&wire).as_deref(), Some("86"));
        assert_eq!(log_level_in_op("86\n").as_deref(), Some("86"));
        // Malformed wire falls back to Kotlin (None).
        assert!(log_clean_op("!!!").is_none());
        assert!(log_level_in_op("junk").is_none());
        assert!(log_level_in_op("99999\n").is_none());
        assert!(log_source_of_tag_op("!!!").is_none());
        // Dispatch reaches the ops.
        assert_eq!(brain_call("log_clean", "").as_deref(), Some(""));
        assert_eq!(
            brain_call("log_source_of_tag", &b64_encode(b"Geph")).as_deref(),
            Some("Geph")
        );
    }
}

// ---------- XrayJsonBuilder (domain/config/XrayJsonBuilder.kt) ----------
//
// Pure logic mirrored from XrayJsonBuilder.kt, including the helpers
// it depends on: RuleValidation usable-domain/IP filtering (already
// above), RoutingMigration.looksLikeAddress, GeoCodes, RulesetItem
// appliesOn, RulesetPresets.PRIVATE_RANGES, ImportedListeners.xray,
// SingBoxTuning (dropRejectedTls/apply/insideTunnel/dialSockopt),
// SingBoxConvert (canRun/fragment, used for runOnSingBox servers),
// AwgConfig entries/CONF_NAME and LocalPorts.isInternal. Kotlin
// keeps the original bodies verbatim as fallback when the native
// library is absent or this returns None. Every condition under
// which the Kotlin body throws (removed transport, serverless /
// UDP-hop chain errors, auto-select with no members, unsupported
// Shadowsocks cipher in a raw config, non-object raw/fragment JSON,
// carrier attach failures, missing local-proxy session token)
// returns None here, so the Kotlin fallback reproduces the exact
// exception. The two impure inputs travel in the wire instead of
// being read here: LocalProxyAuth.current (user/pass or null; the
// Kotlin side reads the volatile without throwing, and a null that
// the builder actually needs becomes None -> fallback throws
// requireCurrent's IllegalStateException) and hasAesGcmHardware()
// for SingBoxConvert's VMess cipher choice.
//
// Wire framing matches singbox_*: each field is "-1\n" (null) or
// "<utf16-count>\n<chars>\n". One op, xray_json, whose first field
// is the mode (the Kotlin entry point); the remaining fields are
// the entry point's arguments in declaration order, with data
// classes flattened field-by-field in declaration order, lists as
// a count field followed by their items, maps as a count followed
// by key/value pairs in iteration order, and the env trailer
// (authUser, authPass, aesHardware) last. Results are framed the
// same way: a single string field for the String builders, a
// nullable field for dnsServerAddress/masqueHeaders/finalMaskOf
// (JSON objects travel as compact JSON text), "1"/"0" for the
// Boolean entry points, and for buildAutoSelect / lift* a count
// followed by that many fields (liftCustomOutbounds prefixes a
// "1"/"0" present flag). Booleans travel as "1"/"0", ints as
// decimal, Protocol as its enum name (AMNEZIAWG and WIREGUARD
// share the wire id "wireguard").

// ----- Kotlin string semantics -----

fn xj_is_ws(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn xj_trim(s: &str) -> &str {
    s.trim_matches(xj_is_ws)
}

fn xj_lower(s: &str) -> String {
    s.to_lowercase()
}

fn xj_not_blank(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|v| !sbc_is_blank(v))
}

fn xj_split_chars(s: &str, delims: &[char]) -> Vec<String> {
    s.split(|c| delims.contains(&c)).map(|p| p.to_string()).collect()
}

fn xj_before<'a>(s: &'a str, delim: &str, missing: &'a str) -> &'a str {
    match s.find(delim) {
        Some(i) => &s[..i],
        None => missing,
    }
}

/// Kotlin substringAfter: missing delimiter returns the whole string.
fn xj_after<'a>(s: &'a str, delim: &str) -> &'a str {
    match s.find(delim) {
        Some(i) => &s[i + delim.len()..],
        None => s,
    }
}

/// Kotlin substringAfter(delim, "").
fn xj_after_empty<'a>(s: &'a str, delim: &str) -> &'a str {
    match s.find(delim) {
        Some(i) => &s[i + delim.len()..],
        None => "",
    }
}

fn xj_before_last<'a>(s: &'a str, delim: &str) -> &'a str {
    match s.rfind(delim) {
        Some(i) => &s[..i],
        None => s,
    }
}

fn xj_distinct(values: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// Kotlin Map.plus / associate / toMap ordering for generic values:
/// an existing key keeps its position and takes the new value.
fn xj_map_put<T>(map: &mut Vec<(String, T)>, key: String, value: T) {
    if let Some(slot) = map.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    } else {
        map.push((key, value));
    }
}

// ----- JSON value helpers (on SbcVal) -----

/// JsonPrimitive.content: JsonNull reads as "null".
fn xj_content(value: &SbcVal) -> Option<String> {
    match value {
        SbcVal::Str(s) | SbcVal::Raw(s) => Some(s.clone()),
        SbcVal::Null => Some("null".to_string()),
        _ => None,
    }
}

fn xj_is_prim(value: &SbcVal) -> bool {
    matches!(value, SbcVal::Str(_) | SbcVal::Raw(_) | SbcVal::Null)
}

/// (obj[key] as? JsonPrimitive)?.content
fn xj_text(obj: &SbcVal, key: &str) -> Option<String> {
    obj.get(key).and_then(xj_content)
}

/// (obj[key] as? JsonPrimitive)?.contentOrNull
fn xj_text_or_null(obj: &SbcVal, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(|v| v.content_or_null())
        .map(|s| s.to_string())
}

fn xj_obj(fields: Vec<(&str, SbcVal)>) -> SbcVal {
    let mut out: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in fields {
        sbc_put(&mut out, key, value);
    }
    SbcVal::Obj(out)
}

fn xj_fields(value: &SbcVal) -> Vec<(String, SbcVal)> {
    value.as_obj().cloned().unwrap_or_default()
}

fn xj_s(s: &str) -> SbcVal {
    SbcVal::Str(s.to_string())
}

fn xj_i(v: i32) -> SbcVal {
    SbcVal::Raw(v.to_string())
}

fn xj_b(v: bool) -> SbcVal {
    SbcVal::Raw(if v { "true" } else { "false" }.to_string())
}

fn xj_strs(values: &[String]) -> SbcVal {
    SbcVal::Arr(values.iter().map(|v| xj_s(v)).collect())
}

fn xj_compact(value: &SbcVal) -> String {
    fn write(out: &mut String, value: &SbcVal) {
        match value {
            SbcVal::Obj(fields) => {
                out.push('{');
                for (i, (key, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    sbc_escape(out, key);
                    out.push(':');
                    write(out, v);
                }
                out.push('}');
            }
            SbcVal::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(out, v);
                }
                out.push(']');
            }
            SbcVal::Str(s) => sbc_escape(out, s),
            SbcVal::Raw(s) => out.push_str(s),
            SbcVal::Null => out.push_str("null"),
        }
    }
    let mut out = String::new();
    write(&mut out, value);
    out
}

/// leanJson / SingBoxJson.parse: Jsonc.strip + lenient parse.
fn xj_parse_lenient(text: &str) -> Option<SbcVal> {
    sbc_parse(text)
}

/// Strict kotlinx Json.parseToJsonElement (optionally after
/// Jsonc.strip): quoted keys/strings only, literals restricted to
/// true/false/null/numbers with the strict number grammar.
struct XjStrictParser {
    chars: Vec<char>,
    pos: usize,
}

impl XjStrictParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn parse_root(&mut self) -> Option<SbcVal> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.chars.len() {
            return None;
        }
        Some(value)
    }
    fn parse_value(&mut self, depth: usize) -> Option<SbcVal> {
        if depth > JSON_MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            '{' => {
                self.pos += 1;
                let mut fields: Vec<(String, SbcVal)> = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Some(SbcVal::Obj(fields));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some('"') {
                        return None;
                    }
                    let key = self.parse_string()?;
                    self.skip_ws();
                    if self.peek() != Some(':') {
                        return None;
                    }
                    self.pos += 1;
                    let value = self.parse_value(depth + 1)?;
                    sbc_put(&mut fields, &key, value);
                    self.skip_ws();
                    match self.peek()? {
                        ',' => {
                            self.pos += 1;
                        }
                        '}' => {
                            self.pos += 1;
                            return Some(SbcVal::Obj(fields));
                        }
                        _ => return None,
                    }
                }
            }
            '[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Some(SbcVal::Arr(items));
                }
                loop {
                    items.push(self.parse_value(depth + 1)?);
                    self.skip_ws();
                    match self.peek()? {
                        ',' => {
                            self.pos += 1;
                        }
                        ']' => {
                            self.pos += 1;
                            return Some(SbcVal::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            '"' => Some(SbcVal::Str(self.parse_string()?)),
            _ => self.parse_literal(),
        }
    }
    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some('"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.peek() == Some('\\')
                                    && self.chars.get(self.pos + 1) == Some(&'u')
                                {
                                    let save = self.pos;
                                    self.pos += 2;
                                    if let Some(lo) = self.parse_hex4() {
                                        if (0xDC00..0xE000).contains(&lo) {
                                            let code =
                                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                            out.push(char::from_u32(code)?);
                                            continue;
                                        }
                                    }
                                    self.pos = save;
                                }
                                return None;
                            }
                            if (0xDC00..0xE000).contains(&hi) {
                                return None;
                            }
                            out.push(char::from_u32(hi)?);
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
        }
    }
    fn parse_hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = self.peek()?;
            self.pos += 1;
            value = value * 16 + c.to_digit(16)?;
        }
        Some(value)
    }
    fn parse_literal(&mut self) -> Option<SbcVal> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ' ' | '\t' | '\n' | '\r' | ',' | '}' | ']' | ':') {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let literal: String = self.chars[start..self.pos].iter().collect();
        match literal.as_str() {
            "null" => return Some(SbcVal::Null),
            "true" | "false" => return Some(SbcVal::Raw(literal)),
            _ => {}
        }
        if !xj_strict_number(&literal) {
            return None;
        }
        sbc_number(&literal)?.map(SbcVal::Raw)
    }
}

/// Strict JSON number grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
fn xj_strict_number(literal: &str) -> bool {
    let bytes = literal.as_bytes();
    let mut i = 0;
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }
    if i >= bytes.len() {
        return false;
    }
    if bytes[i] == b'0' {
        i += 1;
    } else if bytes[i].is_ascii_digit() {
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == bytes.len()
}

fn xj_parse_strict(text: &str, strip_jsonc: bool) -> Option<SbcVal> {
    let owned;
    let text = if strip_jsonc {
        owned = jsonc_strip(text);
        &owned
    } else {
        text
    };
    let mut parser = XjStrictParser {
        chars: text.chars().collect(),
        pos: 0,
    };
    parser.parse_root()
}

// ----- mirrored data classes -----

#[derive(Clone, Copy, PartialEq)]
enum XjProtocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Socks,
    Http,
    Wireguard,
    Amneziawg,
    Hysteria,
    Masque,
}

impl XjProtocol {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "VLESS" => XjProtocol::Vless,
            "VMESS" => XjProtocol::Vmess,
            "TROJAN" => XjProtocol::Trojan,
            "SHADOWSOCKS" => XjProtocol::Shadowsocks,
            "SOCKS" => XjProtocol::Socks,
            "HTTP" => XjProtocol::Http,
            "WIREGUARD" => XjProtocol::Wireguard,
            "AMNEZIAWG" => XjProtocol::Amneziawg,
            "HYSTERIA" => XjProtocol::Hysteria,
            "MASQUE" => XjProtocol::Masque,
            _ => return None,
        })
    }
    fn id(&self) -> &'static str {
        match self {
            XjProtocol::Vless => "vless",
            XjProtocol::Vmess => "vmess",
            XjProtocol::Trojan => "trojan",
            XjProtocol::Shadowsocks => "shadowsocks",
            XjProtocol::Socks => "socks",
            XjProtocol::Http => "http",
            XjProtocol::Wireguard | XjProtocol::Amneziawg => "wireguard",
            XjProtocol::Hysteria => "hysteria",
            XjProtocol::Masque => "masque",
        }
    }
    fn is_wireguard_family(&self) -> bool {
        matches!(self, XjProtocol::Wireguard | XjProtocol::Amneziawg)
    }
    fn is_udp_based(&self) -> bool {
        self.is_wireguard_family()
            || matches!(self, XjProtocol::Hysteria | XjProtocol::Masque)
    }
    fn carries_udp(&self) -> bool {
        *self != XjProtocol::Http
    }
    fn supports_transport(&self) -> bool {
        matches!(
            self,
            XjProtocol::Vless
                | XjProtocol::Vmess
                | XjProtocol::Trojan
                | XjProtocol::Shadowsocks
        )
    }
    fn supports_mux(&self) -> bool {
        matches!(self, XjProtocol::Vless | XjProtocol::Vmess)
    }
    fn shared_with_sing_box(&self) -> bool {
        *self != XjProtocol::Amneziawg
    }
}

#[derive(Clone)]
struct XjTransport {
    network: String,
    header_type: Option<String>,
    host: Option<String>,
    path: Option<String>,
    seed: Option<String>,
    mode: Option<String>,
    service_name: Option<String>,
    authority: Option<String>,
    xhttp_extra: Option<String>,
    kcp_mtu: Option<i32>,
    kcp_tti: Option<i32>,
    final_mask: Option<String>,
    headers: Option<String>,
    xdrive_settings: Option<String>,
}

#[derive(Clone)]
struct XjTls {
    security: String,
    sni: Option<String>,
    fingerprint: Option<String>,
    alpn: Option<String>,
    public_key: Option<String>,
    short_id: Option<String>,
    spider_x: Option<String>,
    ech_config_list: Option<String>,
    cipher_suites: Option<String>,
    verify_peer_cert_by_name: Option<String>,
    mldsa65_verify: Option<String>,
    allow_insecure: bool,
}

#[derive(Clone)]
struct XjServer {
    protocol: XjProtocol,
    remark: String,
    address: String,
    port: i32,
    user_id: String,
    alter_id: Option<i32>,
    encryption: String,
    vmess_security: String,
    flow: Option<String>,
    shadowsocks_method: Option<String>,
    transport: XjTransport,
    tls: XjTls,
    username: String,
    secret_key: String,
    peer_public_key: String,
    pre_shared_key: Option<String>,
    reserved: Option<String>,
    wireguard_mtu: Option<i32>,
    /// AwgConfig.entries (KEYS order, non-blank only), computed by
    /// the Kotlin wire encoder from the AwgConfig itself.
    awg_entries: Vec<(String, String)>,
    obfs_password: Option<String>,
    port_hopping: Option<String>,
    hop_interval: Option<String>,
    pinned_cert_sha256: Option<String>,
    local_addresses: Vec<String>,
    dns_servers: Vec<String>,
    wireguard_keepalive: Option<i32>,
    allowed_ips: Vec<String>,
    bandwidth_up: Option<String>,
    bandwidth_down: Option<String>,
    run_on_sing_box: bool,
}

impl XjServer {
    fn is_warp(&self) -> bool {
        self.protocol == XjProtocol::Masque && !sbc_is_blank(&self.secret_key)
    }
}

#[derive(Clone)]
struct XjTuning {
    mux_enabled: bool,
    mux_protocol: String,
    mux_max_connections: i32,
    mux_padding: bool,
    brutal_enabled: bool,
    brutal_up_mbps: i32,
    brutal_down_mbps: i32,
    tls_fragment: bool,
    tls_record_fragment: bool,
    utls_fingerprint: String,
    udp_over_tcp: bool,
}

impl XjTuning {
    fn is_empty(&self) -> bool {
        !self.mux_enabled
            && !self.tls_fragment
            && !self.tls_record_fragment
            && sbc_is_blank(&self.utls_fingerprint)
            && !self.udp_over_tcp
    }
}

#[derive(Clone)]
struct XjLan {
    port: i32,
    username: String,
    password: String,
    udp: bool,
    auth: bool,
    // LanShare.http is read by SingBoxConfigs, not by this builder.
    _http: bool,
}

fn xj_is_internal_port(port: i32) -> bool {
    matches!(
        port,
        10808 | 10809 | 10811 | 10817 | 10820 | 10821 | 10830 | 10831 | 9250 | 10890 | 10940
            | 10941
    ) || (10840..=10849).contains(&port)
        || (10850..=10859).contains(&port)
        || (10860..=10869).contains(&port)
        || (10870..=10879).contains(&port)
}

impl XjLan {
    fn is_usable(&self) -> bool {
        self.auth
            && !sbc_is_blank(&self.username)
            && self.password.encode_utf16().count() >= 16
            && (1..=65534).contains(&self.port)
            && !xj_is_internal_port(self.port)
            && !xj_is_internal_port(self.port + 1)
    }
}

#[derive(Clone)]
struct XjGeoCodes {
    site: Vec<String>,
    ip: Vec<String>,
}

impl XjGeoCodes {
    fn has_site(&self, code: &str) -> bool {
        self.site.contains(&code.to_uppercase())
    }
    fn has_ip(&self, code: &str) -> bool {
        self.ip.contains(&code.to_uppercase())
    }
    fn allows_domain(&self, entry: &str) -> bool {
        let e = xj_trim(entry);
        if !e.starts_with("geosite:") {
            return true;
        }
        self.has_site(xj_trim(xj_before(&e["geosite:".len()..], "@", &e["geosite:".len()..])))
    }
    fn allows_ip(&self, entry: &str) -> bool {
        let bare = xj_trim(entry).trim_start_matches('!');
        if !bare.starts_with("geoip:") {
            return true;
        }
        self.has_ip(xj_trim(bare["geoip:".len()..].trim_start_matches('!')))
    }
}

#[derive(Clone)]
struct XjRuleset {
    outbound_tag: String,
    domain: Vec<String>,
    ip: Vec<String>,
    port: String,
    network: String,
    protocol: Vec<String>,
    network_type: Vec<String>,
    enabled: bool,
}

impl XjRuleset {
    fn applies_on(&self, current: Option<&str>) -> bool {
        self.network_type.is_empty()
            || current.map(|c| self.network_type.iter().any(|t| t == c)).unwrap_or(false)
    }
}

#[derive(Clone)]
enum XjMember {
    Server(String, XjServer),
    Custom(String, String),
    SingBox(String, String, Option<String>),
}

impl XjMember {
    fn profile_id(&self) -> &str {
        match self {
            XjMember::Server(id, _)
            | XjMember::Custom(id, _)
            | XjMember::SingBox(id, _, _) => id,
        }
    }
}

#[derive(Clone)]
struct XjAutoTuning {
    probe_url: String,
    probe_timeout_sec: i32,
    active_interval_sec: i32,
    sweep_interval_min: i32,
    switch_margin_percent: i32,
    retry: bool,
    initial_profile_id: Option<String>,
}

#[derive(Clone)]
struct XjRuleGroup {
    members: Vec<XjMember>,
    initial_profile_id: Option<String>,
}

#[derive(Clone)]
struct XjOptions {
    sing_box: XjTuning,
    log_level: String,
    domain_strategy: String,
    sniffing: bool,
    route_only: bool,
    carrier: bool,
    tun_traffic: bool,
    bypass_lan: bool,
    bypass_iran: bool,
    block_ads: bool,
    geo_assets_available: bool,
    geo_codes: Option<XjGeoCodes>,
    custom_proxy_rules: Vec<String>,
    custom_direct_rules: Vec<String>,
    custom_block_rules: Vec<String>,
    rulesets: Vec<XjRuleset>,
    network_type: Option<String>,
    rule_outbounds: Vec<(String, XjServer)>,
    rule_groups: Vec<(String, XjRuleGroup)>,
    rule_group_tuning: XjAutoTuning,
    remote_dns: String,
    server_dns: Vec<String>,
    direct_dns: String,
    mux_enabled: bool,
    mux_concurrency: i32,
    fragment_enabled: bool,
    fragment_packets: String,
    fragment_length: String,
    fragment_interval: String,
    fragment_max_split: i32,
    lan: Option<XjLan>,
    append_http_proxy: bool,
    local_dns: bool,
    fake_dns: bool,
    outbound_domain_resolve: String,
    resolved_server_hosts: Vec<(String, Vec<String>)>,
    dns_hosts: String,
    prefer_ipv6: bool,
    mux_xudp_concurrency: i32,
    mux_xudp_quic: String,
    dialer_socks_port: Option<i32>,
    engine_front: Option<(i32, bool)>,
    use_system_ca: bool,
    block_dot_port_853: bool,
}

/// Impure inputs carried in the wire trailer.
struct XjEnv {
    auth: Option<(String, String)>,
    aes_hardware: bool,
}

// ----- wire decoding -----

fn xj_unframe_all(input: &str) -> Option<Vec<Option<String>>> {
    let chars: Vec<char> = input.chars().collect();
    let mut pos = 0usize;
    let mut fields = Vec::new();
    while pos < chars.len() {
        let start = pos;
        while pos < chars.len() && chars[pos] != '\n' {
            pos += 1;
        }
        if pos >= chars.len() {
            return None;
        }
        let header: String = chars[start..pos].iter().collect();
        pos += 1;
        let n: i64 = header.parse().ok()?;
        if n < 0 {
            fields.push(None);
            continue;
        }
        let mut taken = String::new();
        let mut units = 0i64;
        while units < n {
            let c = *chars.get(pos)?;
            units += c.len_utf16() as i64;
            taken.push(c);
            pos += 1;
        }
        if units != n || chars.get(pos) != Some(&'\n') {
            return None;
        }
        pos += 1;
        fields.push(Some(taken));
    }
    Some(fields)
}

struct XjIn {
    fields: Vec<Option<String>>,
    pos: usize,
}

impl XjIn {
    fn next(&mut self) -> Option<Option<String>> {
        let field = self.fields.get(self.pos)?.clone();
        self.pos += 1;
        Some(field)
    }
    fn str(&mut self) -> Option<String> {
        self.next()?
    }
    fn opt_str(&mut self) -> Option<Option<String>> {
        self.next()
    }
    fn int(&mut self) -> Option<i32> {
        self.str()?.parse::<i32>().ok()
    }
    fn opt_int(&mut self) -> Option<Option<i32>> {
        match self.next()? {
            None => Some(None),
            Some(raw) => raw.parse::<i32>().ok().map(Some),
        }
    }
    fn bool(&mut self) -> Option<bool> {
        match self.str()?.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        }
    }
    fn count(&mut self) -> Option<usize> {
        let n = self.int()?;
        if n < 0 {
            return None;
        }
        Some(n as usize)
    }
    fn str_list(&mut self) -> Option<Vec<String>> {
        let n = self.count()?;
        let mut out = Vec::with_capacity(n.min(1_000_000));
        for _ in 0..n {
            out.push(self.str()?);
        }
        Some(out)
    }
    fn server(&mut self) -> Option<XjServer> {
        let protocol = XjProtocol::from_name(&self.str()?)?;
        let remark = self.str()?;
        let address = self.str()?;
        let port = self.int()?;
        let user_id = self.str()?;
        let alter_id = self.opt_int()?;
        let encryption = self.str()?;
        let vmess_security = self.str()?;
        let flow = self.opt_str()?;
        let shadowsocks_method = self.opt_str()?;
        let transport = XjTransport {
            network: self.str()?,
            header_type: self.opt_str()?,
            host: self.opt_str()?,
            path: self.opt_str()?,
            seed: self.opt_str()?,
            mode: self.opt_str()?,
            service_name: self.opt_str()?,
            authority: self.opt_str()?,
            xhttp_extra: self.opt_str()?,
            kcp_mtu: self.opt_int()?,
            kcp_tti: self.opt_int()?,
            final_mask: self.opt_str()?,
            headers: self.opt_str()?,
            xdrive_settings: self.opt_str()?,
        };
        // TransportConfig.quicSecurity/quicKey are not read by the
        // builder and do not travel.
        let tls = XjTls {
            security: self.str()?,
            sni: self.opt_str()?,
            fingerprint: self.opt_str()?,
            alpn: self.opt_str()?,
            public_key: self.opt_str()?,
            short_id: self.opt_str()?,
            spider_x: self.opt_str()?,
            ech_config_list: self.opt_str()?,
            cipher_suites: self.opt_str()?,
            verify_peer_cert_by_name: self.opt_str()?,
            mldsa65_verify: self.opt_str()?,
            allow_insecure: self.bool()?,
        };
        let username = self.str()?;
        let secret_key = self.str()?;
        let peer_public_key = self.str()?;
        let pre_shared_key = self.opt_str()?;
        let reserved = self.opt_str()?;
        let wireguard_mtu = self.opt_int()?;
        let awg_count = self.count()?;
        let mut awg_entries = Vec::new();
        for _ in 0..awg_count {
            let key = self.str()?;
            let value = self.str()?;
            awg_entries.push((key, value));
        }
        Some(XjServer {
            protocol,
            remark,
            address,
            port,
            user_id,
            alter_id,
            encryption,
            vmess_security,
            flow,
            shadowsocks_method,
            transport,
            tls,
            username,
            secret_key,
            peer_public_key,
            pre_shared_key,
            reserved,
            wireguard_mtu,
            awg_entries,
            obfs_password: self.opt_str()?,
            port_hopping: self.opt_str()?,
            hop_interval: self.opt_str()?,
            pinned_cert_sha256: self.opt_str()?,
            local_addresses: self.str_list()?,
            dns_servers: self.str_list()?,
            wireguard_keepalive: self.opt_int()?,
            allowed_ips: self.str_list()?,
            bandwidth_up: self.opt_str()?,
            bandwidth_down: self.opt_str()?,
            run_on_sing_box: self.bool()?,
        })
    }
    fn tuning(&mut self) -> Option<XjTuning> {
        Some(XjTuning {
            mux_enabled: self.bool()?,
            mux_protocol: self.str()?,
            mux_max_connections: self.int()?,
            mux_padding: self.bool()?,
            brutal_enabled: self.bool()?,
            brutal_up_mbps: self.int()?,
            brutal_down_mbps: self.int()?,
            tls_fragment: self.bool()?,
            tls_record_fragment: self.bool()?,
            utls_fingerprint: self.str()?,
            udp_over_tcp: self.bool()?,
        })
    }
    fn lan(&mut self) -> Option<Option<XjLan>> {
        if !self.bool()? {
            return Some(None);
        }
        Some(Some(XjLan {
            port: self.int()?,
            username: self.str()?,
            password: self.str()?,
            udp: self.bool()?,
            auth: self.bool()?,
            _http: self.bool()?,
        }))
    }
    fn geo_codes(&mut self) -> Option<Option<XjGeoCodes>> {
        if !self.bool()? {
            return Some(None);
        }
        Some(Some(XjGeoCodes {
            site: self.str_list()?,
            ip: self.str_list()?,
        }))
    }
    fn member(&mut self) -> Option<XjMember> {
        let kind = self.str()?;
        let profile_id = self.str()?;
        Some(match kind.as_str() {
            "server" => XjMember::Server(profile_id, self.server()?),
            "custom" => XjMember::Custom(profile_id, self.str()?),
            "singbox" => {
                let fragment = self.str()?;
                let carrier = self.opt_str()?;
                XjMember::SingBox(profile_id, fragment, carrier)
            }
            _ => return None,
        })
    }
    fn members(&mut self) -> Option<Vec<XjMember>> {
        let n = self.count()?;
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(self.member()?);
        }
        Some(out)
    }
    fn auto_tuning(&mut self) -> Option<XjAutoTuning> {
        Some(XjAutoTuning {
            probe_url: self.str()?,
            probe_timeout_sec: self.int()?,
            active_interval_sec: self.int()?,
            sweep_interval_min: self.int()?,
            switch_margin_percent: self.int()?,
            retry: self.bool()?,
            initial_profile_id: self.opt_str()?,
        })
    }
    fn options(&mut self) -> Option<XjOptions> {
        let sing_box = self.tuning()?;
        let log_level = self.str()?;
        let domain_strategy = self.str()?;
        let sniffing = self.bool()?;
        let route_only = self.bool()?;
        let carrier = self.bool()?;
        let tun_traffic = self.bool()?;
        let bypass_lan = self.bool()?;
        let bypass_iran = self.bool()?;
        let block_ads = self.bool()?;
        let geo_assets_available = self.bool()?;
        let geo_codes = self.geo_codes()?;
        let custom_proxy_rules = self.str_list()?;
        let custom_direct_rules = self.str_list()?;
        let custom_block_rules = self.str_list()?;
        let ruleset_count = self.count()?;
        let mut rulesets = Vec::new();
        for _ in 0..ruleset_count {
            rulesets.push(XjRuleset {
                outbound_tag: self.str()?,
                domain: self.str_list()?,
                ip: self.str_list()?,
                port: self.str()?,
                network: self.str()?,
                protocol: self.str_list()?,
                network_type: self.str_list()?,
                enabled: self.bool()?,
            });
        }
        let network_type = self.opt_str()?;
        let outbound_count = self.count()?;
        let mut rule_outbounds = Vec::new();
        for _ in 0..outbound_count {
            let tag = self.str()?;
            let server = self.server()?;
            rule_outbounds.push((tag, server));
        }
        let group_count = self.count()?;
        let mut rule_groups = Vec::new();
        for _ in 0..group_count {
            let tag = self.str()?;
            let members = self.members()?;
            let initial_profile_id = self.opt_str()?;
            rule_groups.push((tag, XjRuleGroup { members, initial_profile_id }));
        }
        let rule_group_tuning = self.auto_tuning()?;
        let remote_dns = self.str()?;
        let server_dns = self.str_list()?;
        let direct_dns = self.str()?;
        let mux_enabled = self.bool()?;
        let mux_concurrency = self.int()?;
        let fragment_enabled = self.bool()?;
        let fragment_packets = self.str()?;
        let fragment_length = self.str()?;
        let fragment_interval = self.str()?;
        let fragment_max_split = self.int()?;
        let lan = self.lan()?;
        let append_http_proxy = self.bool()?;
        let local_dns = self.bool()?;
        let fake_dns = self.bool()?;
        let outbound_domain_resolve = self.str()?;
        let resolved_count = self.count()?;
        let mut resolved_server_hosts = Vec::new();
        for _ in 0..resolved_count {
            let host = self.str()?;
            let ips = self.str_list()?;
            resolved_server_hosts.push((host, ips));
        }
        let dns_hosts = self.str()?;
        let prefer_ipv6 = self.bool()?;
        let mux_xudp_concurrency = self.int()?;
        let mux_xudp_quic = self.str()?;
        let dialer_socks_port = self.opt_int()?;
        let engine_front = if self.bool()? {
            let port = self.int()?;
            let onion = self.bool()?;
            Some((port, onion))
        } else {
            None
        };
        Some(XjOptions {
            sing_box,
            log_level,
            domain_strategy,
            sniffing,
            route_only,
            carrier,
            tun_traffic,
            bypass_lan,
            bypass_iran,
            block_ads,
            geo_assets_available,
            geo_codes,
            custom_proxy_rules,
            custom_direct_rules,
            custom_block_rules,
            rulesets,
            network_type,
            rule_outbounds,
            rule_groups,
            rule_group_tuning,
            remote_dns,
            server_dns,
            direct_dns,
            mux_enabled,
            mux_concurrency,
            fragment_enabled,
            fragment_packets,
            fragment_length,
            fragment_interval,
            fragment_max_split,
            lan,
            append_http_proxy,
            local_dns,
            fake_dns,
            outbound_domain_resolve,
            resolved_server_hosts,
            dns_hosts,
            prefer_ipv6,
            mux_xudp_concurrency,
            mux_xudp_quic,
            dialer_socks_port,
            engine_front,
            use_system_ca: self.bool()?,
            block_dot_port_853: self.bool()?,
        })
    }
    fn env(&mut self) -> Option<XjEnv> {
        let user = self.opt_str()?;
        let pass = self.opt_str()?;
        let auth = match (user, pass) {
            (Some(u), Some(p)) => Some((u, p)),
            (None, None) => None,
            _ => return None,
        };
        Some(XjEnv {
            auth,
            aes_hardware: self.bool()?,
        })
    }
    fn done(&self) -> bool {
        self.pos == self.fields.len()
    }
}

fn xj_frame(fields: &[Option<&str>]) -> String {
    let mut out = String::new();
    for field in fields {
        frame_field(&mut out, *field);
    }
    out
}

// ----- small public helpers -----

const XJ_REMOVED_NETWORKS: &[&str] = &["h2", "h3", "http", "quic"];
const XJ_CORE_NETWORKS: &[&str] = &[
    "tcp", "raw", "ws", "websocket", "grpc", "httpupgrade", "xhttp", "splithttp", "kcp",
    "mkcp", "hysteria", "masque", "xdrive",
];
const XJ_CORE_SS_METHODS: &[&str] = &[
    "aes-128-gcm", "aead_aes_128_gcm", "aes-256-gcm", "aead_aes_256_gcm",
    "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "none", "plain",
];
const XJ_PRESET_FINGERPRINTS: &[&str] = &[
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random",
    "randomized", "randomizednoalpn", "unsafe",
];
const XJ_ALLOWED_VLESS_FLOWS: &[&str] = &["xtls-rprx-vision", "xtls-rprx-vision-udp443"];
const XJ_WARP_MASQUE_SNI: &str = "consumer-masque.cloudflareclient.com";
const XJ_MASQUE_TYPED_KEYS: &[&str] = &["host", "path", "user", "pass", "headers", "warp"];
const XJ_BUILTIN_OUTBOUND_TAGS: &[&str] = &["proxy", "direct", "block"];
const XJ_CHAIN_OUT_TAG: &str = "chain-out";
const XJ_FRAGMENT_TAG: &str = "fragment";
const XJ_TAG_DNS_MODULE: &str = "dns-module";
const XJ_TAG_DOMESTIC_DNS: &str = "domestic-dns";
const XJ_TAG_SOCKS_IN: &str = "socks-in";
const XJ_TAG_DNS_OUT: &str = "dns-out";
const XJ_ONION_DOMAIN: &str = "domain:onion";
const XJ_ENGINE_REMOTE_DNS: &str = "8.8.8.8";
const XJ_DEFAULT_WIREGUARD_MTU: i32 = 1280;

fn xj_core_can_build(s: &XjServer) -> bool {
    let net = xj_lower(&s.transport.network);
    let own_transport = matches!(
        s.protocol,
        XjProtocol::Wireguard
            | XjProtocol::Amneziawg
            | XjProtocol::Hysteria
            | XjProtocol::Masque
    );
    if !own_transport && !XJ_CORE_NETWORKS.contains(&net.as_str()) {
        return false;
    }
    if s.protocol != XjProtocol::Shadowsocks {
        return true;
    }
    let method = s
        .shadowsocks_method
        .as_deref()
        .map(|m| xj_lower(xj_trim(m)))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "aes-256-gcm".to_string());
    XJ_CORE_SS_METHODS.contains(&method.as_str())
}

fn xj_stream_dns(address: &str) -> String {
    let trimmed = xj_trim(address);
    let value = if trimmed.is_empty() { XJ_ENGINE_REMOTE_DNS } else { trimmed };
    let scheme = xj_lower(xj_before(value, "://", ""));
    if !scheme.is_empty() && scheme != "udp" {
        return value.to_string();
    }
    let host_port = xj_after(value, "://");
    if host_port.eq_ignore_ascii_case("localhost") {
        return value.to_string();
    }
    let bracketed = host_port.starts_with('[');
    let colon_count = host_port.matches(':').count();
    let host = if bracketed {
        xj_before(xj_after(host_port, "["), "]", xj_after(host_port, "["))
    } else if colon_count == 1 {
        xj_before(host_port, ":", host_port)
    } else {
        host_port
    };
    let port = if bracketed {
        sbc_kotlin_int(xj_after_empty(host_port, "]:"))
    } else if colon_count == 1 {
        sbc_kotlin_int(xj_after(host_port, ":"))
    } else {
        None
    }
    .unwrap_or(53);
    if host.is_empty() {
        return format!("tcp://{XJ_ENGINE_REMOTE_DNS}:53");
    }
    if host.contains(':') {
        format!("tcp://[{host}]:{port}")
    } else {
        format!("tcp://{host}:{port}")
    }
}

fn xj_is_ip_literal(value: &str) -> bool {
    let v = xj_trim(value);
    let v = v.strip_prefix('[').unwrap_or(v);
    let v = v.strip_suffix(']').unwrap_or(v);
    if v.is_empty() {
        return false;
    }
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<i32>().map(|n| n <= 255).unwrap_or(false)
        })
    {
        return true;
    }
    v.contains(':')
        && v.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c) || ('A'..='F').contains(&c) || c == ':' || c == '.')
}

fn xj_dns_server_address(entry: &str) -> Option<String> {
    let v = xj_trim(entry);
    if v.is_empty() || v.contains('$') {
        return None;
    }
    if v.contains("://") {
        return Some(v.to_string());
    }
    let host = if v.starts_with('[') {
        xj_before(xj_after(v, "["), "]", xj_after(v, "["))
    } else if v.matches(':').count() == 1 {
        xj_before(v, ":", v)
    } else {
        v
    };
    if xj_is_ip_literal(host) {
        Some(host.to_string())
    } else {
        None
    }
}

fn xj_hop_interval_of(raw: Option<&str>) -> String {
    let text = raw
        .map(xj_trim)
        .map(|t| t.strip_suffix('s').unwrap_or(t))
        .filter(|t| !t.is_empty());
    let text = match text {
        Some(t) => t,
        None => return "30".to_string(),
    };
    if let Some(n) = sbc_kotlin_int(text) {
        return if n < 5 { "30".to_string() } else { n.to_string() };
    }
    let parts: Vec<Option<i32>> = text
        .split('-')
        .map(|p| sbc_kotlin_int(xj_trim(p)))
        .collect();
    if parts.len() == 2 {
        if let (Some(a), Some(b)) = (parts[0], parts[1]) {
            let from = a.max(5);
            return format!("{}-{}", from, from.max(b));
        }
    }
    "30".to_string()
}

fn xj_masque_headers(raw: Option<&str>) -> Option<SbcVal> {
    let text = raw.map(xj_trim).filter(|t| !t.is_empty())?;
    if let Some(obj) = xj_parse_strict(text, false) {
        if let Some(fields) = obj.as_obj() {
            let kept: Vec<(String, SbcVal)> = fields
                .iter()
                .filter(|(_, v)| xj_is_prim(v))
                .cloned()
                .collect();
            return Some(SbcVal::Obj(kept));
        }
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for line in xj_split_chars(text, &['\n', ';']) {
        let name = xj_trim(xj_before(&line, ":", ""));
        let value = xj_trim(xj_after_empty(&line, ":"));
        if name.is_empty() || name.eq_ignore_ascii_case("host") {
            continue;
        }
        pairs.push((name.to_string(), value.to_string()));
    }
    if pairs.is_empty() {
        return None;
    }
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in pairs {
        sbc_put(&mut fields, &key, xj_s(&value));
    }
    Some(SbcVal::Obj(fields))
}

fn xj_final_mask_of(raw: Option<&str>) -> Option<SbcVal> {
    let text = raw.map(xj_trim).filter(|t| !t.is_empty())?;
    match xj_parse_strict(text, true) {
        Some(value @ SbcVal::Obj(_)) => Some(value),
        _ => None,
    }
}

fn xj_mask_type(mask: &SbcVal) -> Option<String> {
    xj_text(mask, "type").map(|t| xj_lower(&t))
}

fn xj_merge_final_mask(base: Option<&SbcVal>, user: &SbcVal) -> SbcVal {
    const DIAL_MASKS: &[&str] = &["udphop", "xicmp"];
    fn masks(value: Option<&SbcVal>) -> Vec<SbcVal> {
        value
            .and_then(|v| v.as_arr())
            .cloned()
            .unwrap_or_default()
    }
    fn dial_last(list: Vec<SbcVal>) -> Vec<SbcVal> {
        let mut out: Vec<SbcVal> = list
            .iter()
            .filter(|m| !xj_mask_type(m).map(|t| DIAL_MASKS.contains(&t.as_str())).unwrap_or(false))
            .cloned()
            .collect();
        out.extend(
            list.iter()
                .filter(|m| xj_mask_type(m).map(|t| DIAL_MASKS.contains(&t.as_str())).unwrap_or(false))
                .cloned(),
        );
        out
    }
    let user_udp = masks(user.get("udp"));
    let user_types: Vec<String> = user_udp.iter().filter_map(xj_mask_type).collect();
    let base_udp: Vec<SbcVal> = masks(base.and_then(|b| b.get("udp")))
        .into_iter()
        .filter(|mask| {
            let mask_type = xj_mask_type(mask);
            let drop = match &mask_type {
                Some(t) => {
                    (user_types.contains(t) && t == "salamander")
                        || (DIAL_MASKS.contains(&t.as_str())
                            && user_types.iter().any(|u| DIAL_MASKS.contains(&u.as_str())))
                }
                None => false,
            };
            !drop
        })
        .collect();
    let mut tcp = masks(base.and_then(|b| b.get("tcp")));
    tcp.extend(masks(user.get("tcp")));
    let mut udp_input = base_udp;
    udp_input.extend(user_udp);
    let udp = dial_last(udp_input);
    let base_quic = base.and_then(|b| b.get("quicParams")).and_then(|v| v.as_obj());
    let user_quic = user.get("quicParams").and_then(|v| v.as_obj());
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    if let Some(base) = base {
        for (key, value) in xj_fields(base) {
            if !matches!(key.as_str(), "tcp" | "udp" | "quicParams") {
                sbc_put(&mut fields, &key, value);
            }
        }
    }
    for (key, value) in xj_fields(user) {
        if !matches!(key.as_str(), "tcp" | "udp" | "quicParams") {
            sbc_put(&mut fields, &key, value);
        }
    }
    if !tcp.is_empty() {
        sbc_put(&mut fields, "tcp", SbcVal::Arr(tcp));
    }
    if !udp.is_empty() {
        sbc_put(&mut fields, "udp", SbcVal::Arr(udp));
    }
    if base_quic.is_some() || user_quic.is_some() {
        let mut quic: Vec<(String, SbcVal)> = base_quic.cloned().unwrap_or_default();
        for (key, value) in user_quic.cloned().unwrap_or_default() {
            sbc_put(&mut quic, &key, value);
        }
        sbc_put(&mut fields, "quicParams", SbcVal::Obj(quic));
    }
    SbcVal::Obj(fields)
}

fn xj_tun_noise_rules(inbound_tag: &str) -> Vec<SbcVal> {
    vec![
        xj_obj(vec![
            ("type", xj_s("field")),
            ("inboundTag", SbcVal::Arr(vec![xj_s(inbound_tag)])),
            ("network", xj_s("udp")),
            ("port", xj_s("135,137-139,5353")),
            ("outboundTag", xj_s("block")),
        ]),
        xj_obj(vec![
            ("type", xj_s("field")),
            ("inboundTag", SbcVal::Arr(vec![xj_s(inbound_tag)])),
            (
                "ip",
                SbcVal::Arr(vec![xj_s("224.0.0.0/3"), xj_s("ff00::/8")]),
            ),
            ("outboundTag", xj_s("block")),
        ]),
    ]
}

fn xj_with_socks_port(config: &str, from: i32, to: i32) -> String {
    if from == to {
        return config.to_string();
    }
    let root = match xj_parse_lenient(config) {
        Some(value @ SbcVal::Obj(_)) => value,
        _ => return config.to_string(),
    };
    let inbounds = match root.get("inbounds").and_then(|v| v.as_arr()) {
        Some(items) => items.clone(),
        None => return config.to_string(),
    };
    let moved: Vec<SbcVal> = inbounds
        .into_iter()
        .map(|element| {
            let is_obj = element.as_obj().is_some();
            if !is_obj {
                return element;
            }
            let port = xj_text(&element, "port").and_then(|p| sbc_kotlin_int(&p));
            if port == Some(from) {
                sbc_plus(&xj_fields(&element), vec![("port".to_string(), xj_i(to))])
            } else {
                element
            }
        })
        .collect();
    xj_compact(&sbc_plus(
        &xj_fields(&root),
        vec![("inbounds".to_string(), SbcVal::Arr(moved))],
    ))
}

fn xj_references_geo_data(raw_json: &str) -> bool {
    let root = match xj_parse_lenient(raw_json) {
        Some(value @ SbcVal::Obj(_)) => value,
        _ => return false,
    };
    let rules = match root
        .get("routing")
        .and_then(|r| r.get("rules"))
        .and_then(|r| r.as_arr())
    {
        Some(rules) => rules.clone(),
        None => return false,
    };
    rules.iter().any(|rule| {
        if rule.as_obj().is_none() {
            return false;
        }
        let contents = |key: &str| -> Vec<String> {
            rule.get(key)
                .and_then(|v| v.as_arr())
                .map(|items| items.iter().filter_map(xj_content).collect())
                .unwrap_or_default()
        };
        contents("domain").iter().any(|d| is_geo_domain(d))
            || contents("ip").iter().any(|i| is_geo_ip(i))
    })
}

// ----- SingBoxTuning -----

fn xj_duration_seconds(text: &str) -> Option<i32> {
    let value = xj_trim(text);
    if value.is_empty() {
        return None;
    }
    let chars: Vec<char> = value.chars().collect();
    let mut pos = 0usize;
    let mut total = 0.0f64;
    while pos < chars.len() {
        let start = pos;
        while pos < chars.len() && chars[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        if pos < chars.len() && chars[pos] == '.' {
            let dot = pos;
            pos += 1;
            let frac_start = pos;
            while pos < chars.len() && chars[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos == frac_start {
                pos = dot;
            }
        }
        let amount: f64 = chars[start..pos].iter().collect::<String>().parse().ok()?;
        let rest: String = chars[pos..].iter().collect();
        let (unit_len, factor) = if rest.starts_with("ns") {
            (2, 1e-9)
        } else if rest.starts_with("us") || rest.starts_with("\u{b5}s") {
            (2, 1e-6)
        } else if rest.starts_with("ms") {
            (2, 1e-3)
        } else if rest.starts_with('s') {
            (1, 1.0)
        } else if rest.starts_with('m') {
            (1, 60.0)
        } else if rest.starts_with('h') {
            (1, 3600.0)
        } else if rest.starts_with('d') {
            (1, 86400.0)
        } else {
            return None;
        };
        total += amount * factor;
        pos += unit_len;
    }
    Some(total as i32)
}

fn xj_singbox_dial_sockopt(config: &SbcVal, carrier: Option<&str>) -> Vec<(String, SbcVal)> {
    let mut entries: Vec<SbcVal> = Vec::new();
    for key in ["outbounds", "endpoints"] {
        if let Some(items) = config.get(key).and_then(|v| v.as_arr()) {
            entries.extend(items.iter().filter(|i| i.as_obj().is_some()).cloned());
        }
    }
    if entries.is_empty() {
        return Vec::new();
    }
    let mut hop = entries
        .iter()
        .position(|entry| {
            carrier.is_some() && xj_text(entry, "tag").as_deref() == carrier
        })
        .unwrap_or(0);
    let mut seen: Vec<usize> = Vec::new();
    while !seen.contains(&hop) {
        seen.push(hop);
        let detour = xj_text(&entries[hop], "detour").filter(|d| !sbc_is_blank(d));
        let detour = match detour {
            Some(d) => d,
            None => break,
        };
        match entries.iter().position(|entry| xj_text(entry, "tag").as_deref() == Some(detour.as_str())) {
            Some(next) => hop = next,
            None => return Vec::new(),
        }
    }
    let hop = &entries[hop];
    if matches!(xj_text(hop, "type").as_deref(), Some("selector") | Some("urltest")) {
        return Vec::new();
    }
    let flag = |key: &str| xj_text(hop, key).as_deref() == Some("true");
    let seconds = |key: &str| {
        xj_text(hop, key)
            .and_then(|v| xj_duration_seconds(&v))
            .filter(|v| *v > 0)
    };
    let mut out: Vec<(String, SbcVal)> = Vec::new();
    if flag("tcp_fast_open") {
        out.push(("tcpFastOpen".to_string(), xj_b(true)));
    }
    if flag("tcp_multi_path") {
        out.push(("tcpMptcp".to_string(), xj_b(true)));
    }
    if flag("disable_tcp_keep_alive") {
        out.push(("tcpKeepAliveIdle".to_string(), xj_i(-1)));
    } else {
        if let Some(v) = seconds("tcp_keep_alive") {
            out.push(("tcpKeepAliveIdle".to_string(), xj_i(v)));
        }
        if let Some(v) = seconds("tcp_keep_alive_interval") {
            out.push(("tcpKeepAliveInterval".to_string(), xj_i(v)));
        }
    }
    out
}

fn xj_singbox_drop_rejected_tls(fragment: &str) -> String {
    const NAIVE_REJECTED: &[&str] = &[
        "utls", "fragment", "record_fragment", "insecure", "alpn", "disable_sni",
        "min_version", "max_version", "cipher_suites", "curve_preferences", "kernel_tx",
        "kernel_rx",
    ];
    const QUIC_REJECTED: &[&str] = &["utls", "fragment", "record_fragment"];
    const QUIC_TYPES: &[&str] = &["tuic", "hysteria", "hysteria2"];
    let root = match xj_parse_lenient(fragment) {
        Some(value @ SbcVal::Obj(_)) => value,
        _ => return fragment.to_string(),
    };
    let outbounds = match root.get("outbounds").and_then(|v| v.as_arr()) {
        Some(items) => items.clone(),
        None => return fragment.to_string(),
    };
    let mut changed = false;
    let fixed: Vec<SbcVal> = outbounds
        .into_iter()
        .map(|element| {
            let outbound = if element.as_obj().is_some() { Some(element.clone()) } else { None };
            let ty = outbound
                .as_ref()
                .and_then(|o| xj_text(o, "type"))
                .map(|t| xj_lower(&t));
            let rejected: &[&str] = match ty.as_deref() {
                Some("naive") => NAIVE_REJECTED,
                Some(t) if QUIC_TYPES.contains(&t) => QUIC_REJECTED,
                _ => &[],
            };
            let tls = outbound
                .as_ref()
                .and_then(|o| o.get("tls").cloned())
                .filter(|t| t.as_obj().is_some());
            match (outbound, tls) {
                (Some(outbound), Some(tls))
                    if rejected.iter().any(|key| tls.get(key).is_some()) =>
                {
                    changed = true;
                    let kept: Vec<(String, SbcVal)> = xj_fields(&tls)
                        .into_iter()
                        .filter(|(key, _)| !rejected.contains(&key.as_str()))
                        .collect();
                    sbc_plus(
                        &xj_fields(&outbound),
                        vec![("tls".to_string(), SbcVal::Obj(kept))],
                    )
                }
                _ => element,
            }
        })
        .collect();
    if changed {
        sbc_encode(&sbc_plus(
            &xj_fields(&root),
            vec![("outbounds".to_string(), SbcVal::Arr(fixed))],
        ))
    } else {
        fragment.to_string()
    }
}

fn xj_singbox_inside_tunnel(fragment: &str) -> String {
    let root = match xj_parse_lenient(fragment) {
        Some(value @ SbcVal::Obj(_)) => value,
        _ => return fragment.to_string(),
    };
    let endpoints = match root.get("endpoints").and_then(|v| v.as_arr()) {
        Some(items) => items.clone(),
        None => return fragment.to_string(),
    };
    let fitted: Vec<SbcVal> = endpoints
        .iter()
        .map(|element| {
            if element.as_obj().is_none() {
                return element.clone();
            }
            match xj_text(element, "type").as_deref() {
                Some("wireguard") | Some("ikev2-client") => {
                    let mtu = xj_text(element, "mtu")
                        .and_then(|m| sbc_kotlin_int(&m))
                        .unwrap_or(0);
                    if (1..=XJ_DEFAULT_WIREGUARD_MTU).contains(&mtu) {
                        element.clone()
                    } else {
                        sbc_plus(
                            &xj_fields(element),
                            vec![("mtu".to_string(), xj_i(XJ_DEFAULT_WIREGUARD_MTU))],
                        )
                    }
                }
                Some("openvpn-client") => {
                    if element.get("mss_fix").is_some()
                        || xj_text(element, "mss_fix_disabled").as_deref() == Some("true")
                    {
                        element.clone()
                    } else {
                        sbc_plus(
                            &xj_fields(element),
                            vec![("mss_fix".to_string(), xj_i(1360))],
                        )
                    }
                }
                _ => element.clone(),
            }
        })
        .collect();
    let same = fitted.len() == endpoints.len()
        && fitted.iter().zip(endpoints.iter()).all(|(a, b)| sbc_eq(a, b));
    if same {
        fragment.to_string()
    } else {
        sbc_encode(&sbc_plus(
            &xj_fields(&root),
            vec![("endpoints".to_string(), SbcVal::Arr(fitted))],
        ))
    }
}

fn xj_singbox_apply_tuning(fragment: &str, tuning: &XjTuning) -> String {
    if tuning.is_empty() {
        return fragment.to_string();
    }
    let root = match xj_parse_lenient(fragment) {
        Some(value @ SbcVal::Obj(_)) => value,
        _ => return fragment.to_string(),
    };
    let outbounds = match root.get("outbounds").and_then(|v| v.as_arr()) {
        Some(items) => items.clone(),
        None => return fragment.to_string(),
    };
    let tuned: Vec<SbcVal> = outbounds
        .into_iter()
        .map(|element| {
            if element.as_obj().is_none() {
                element
            } else {
                xj_singbox_tuning_apply_to(&element, tuning)
            }
        })
        .collect();
    sbc_encode(&sbc_plus(
        &xj_fields(&root),
        vec![("outbounds".to_string(), SbcVal::Arr(tuned))],
    ))
}

fn xj_singbox_tuning_apply_to(outbound: &SbcVal, tuning: &XjTuning) -> SbcVal {
    const MUX_PROTOCOLS: &[&str] = &["vmess", "vless", "trojan", "shadowsocks"];
    const UDP_OVER_TCP_PROTOCOLS: &[&str] = &["shadowsocks", "socks"];
    let ty = match xj_text(outbound, "type") {
        Some(t) => xj_lower(&t),
        None => return outbound.clone(),
    };
    let mut result = outbound.clone();
    if tuning.mux_enabled
        && MUX_PROTOCOLS.contains(&ty.as_str())
        && outbound.get("multiplex").is_none()
    {
        let mut multiplex: Vec<(&str, SbcVal)> = vec![
            ("enabled", xj_b(true)),
            ("protocol", xj_s(&tuning.mux_protocol)),
        ];
        if tuning.mux_max_connections > 0 {
            multiplex.push(("max_connections", xj_i(tuning.mux_max_connections)));
        }
        if tuning.mux_padding {
            multiplex.push(("padding", xj_b(true)));
        }
        if tuning.brutal_enabled && tuning.brutal_up_mbps > 0 && tuning.brutal_down_mbps > 0 {
            multiplex.push((
                "brutal",
                xj_obj(vec![
                    ("enabled", xj_b(true)),
                    ("up_mbps", xj_i(tuning.brutal_up_mbps)),
                    ("down_mbps", xj_i(tuning.brutal_down_mbps)),
                ]),
            ));
        }
        result = sbc_plus(
            &xj_fields(&result),
            vec![("multiplex".to_string(), xj_obj(multiplex))],
        );
    }
    if tuning.udp_over_tcp
        && UDP_OVER_TCP_PROTOCOLS.contains(&ty.as_str())
        && outbound.get("udp_over_tcp").is_none()
    {
        result = sbc_plus(
            &xj_fields(&result),
            vec![("udp_over_tcp".to_string(), xj_b(true))],
        );
    }
    if let Some(tls) = xj_singbox_tuning_tls(outbound, tuning) {
        result = sbc_plus(&xj_fields(&result), vec![("tls".to_string(), tls)]);
    }
    result
}

fn xj_singbox_tuning_tls(outbound: &SbcVal, tuning: &XjTuning) -> Option<SbcVal> {
    const QUIC_TYPES: &[&str] = &["tuic", "hysteria", "hysteria2"];
    let tls = outbound.get("tls")?.clone();
    if tls.as_obj().is_none() {
        return None;
    }
    if xj_text(&tls, "enabled").as_deref() != Some("true") {
        return None;
    }
    let ty = xj_text(outbound, "type").map(|t| xj_lower(&t));
    if ty.as_deref() == Some("naive") {
        return None;
    }
    let quic = ty.map(|t| QUIC_TYPES.contains(&t.as_str())).unwrap_or(false);
    let mut result = tls.clone();
    if !quic && tuning.tls_fragment && tls.get("fragment").is_none() {
        result = sbc_plus(&xj_fields(&result), vec![("fragment".to_string(), xj_b(true))]);
    }
    if !quic && tuning.tls_record_fragment && tls.get("record_fragment").is_none() {
        result = sbc_plus(
            &xj_fields(&result),
            vec![("record_fragment".to_string(), xj_b(true))],
        );
    }
    if !quic && !sbc_is_blank(&tuning.utls_fingerprint) && tls.get("utls").is_none() {
        result = sbc_plus(
            &xj_fields(&result),
            vec![(
                "utls".to_string(),
                xj_obj(vec![
                    ("enabled", xj_b(true)),
                    ("fingerprint", xj_s(&tuning.utls_fingerprint)),
                ]),
            )],
        );
    }
    if sbc_eq(&result, &tls) {
        None
    } else {
        Some(result)
    }
}

// ----- SingBoxConvert -----

const XJ_SB_FINGERPRINTS: &[&str] = &[
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random",
    "randomized",
];

fn xj_sb_fingerprint(raw: Option<&str>) -> Option<String> {
    let fp = xj_lower(xj_trim(raw.unwrap_or("")));
    if fp.is_empty() {
        return None;
    }
    if XJ_SB_FINGERPRINTS.contains(&fp.as_str()) {
        return Some(fp);
    }
    let rest = fp.strip_prefix("hello")?;
    XJ_SB_FINGERPRINTS
        .iter()
        .find(|family| rest.starts_with(**family))
        .map(|family| family.to_string())
}

fn xj_sb_ss_method(method: &str) -> Option<&'static str> {
    Some(match method {
        "aes-128-gcm" => "aes-128-gcm",
        "aes-256-gcm" => "aes-256-gcm",
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => "chacha20-ietf-poly1305",
        "xchacha20-poly1305" | "xchacha20-ietf-poly1305" => "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm" => "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm" => "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305" => "2022-blake3-chacha20-poly1305",
        _ => return None,
    })
}

fn xj_sb_host_header(s: &XjServer) -> Option<String> {
    s.transport
        .host
        .as_deref()
        .and_then(|host| host.split(',').next())
        .map(xj_trim)
        .filter(|h| !h.is_empty())
        .map(|h| h.to_string())
}

fn xj_sb_effective_server_name(s: &XjServer) -> String {
    if let Some(sni) = s.tls.sni.as_deref().map(xj_trim).filter(|v| !v.is_empty()) {
        return sni.to_string();
    }
    if s.protocol != XjProtocol::Hysteria {
        if let Some(host) = xj_sb_host_header(s) {
            return host;
        }
    }
    s.address.clone()
}

fn xj_sb_alpn(s: &XjServer) -> Option<Vec<String>> {
    let parts: Vec<String> = s
        .tls
        .alpn
        .as_deref()?
        .split(',')
        .map(|p| xj_trim(p).to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

fn xj_sb_pins(s: &XjServer) -> Option<Vec<String>> {
    let raw = match s.pinned_cert_sha256.as_deref().map(xj_trim).filter(|v| !v.is_empty()) {
        Some(raw) => raw,
        None => return Some(Vec::new()),
    };
    let pins: Vec<String> = raw
        .split(',')
        .map(|p| xj_trim(p).replace(':', ""))
        .filter(|p| !p.is_empty())
        .collect();
    if pins.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for hex in pins {
        if hex.len() != 64
            || !hex.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c.to_ascii_lowercase()))
        {
            return None;
        }
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
            .collect();
        out.push(b64_encode(&bytes));
    }
    Some(out)
}

fn xj_sb_mbps_of(value: &str) -> Option<i32> {
    let text = xj_lower(xj_trim(value)).replace(' ', "");
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > i + 1 {
            i = j;
        }
    }
    let number: f64 = text[..i].parse().ok()?;
    let mut rest = &text[i..];
    let mut factor = 1.0f64;
    if let Some(first) = rest.chars().next() {
        if matches!(first, 'k' | 'm' | 'g' | 't') {
            factor = match first {
                'k' => 1.0 / 1000.0,
                'g' => 1000.0,
                't' => 1_000_000.0,
                _ => 1.0,
            };
            rest = &rest[1..];
        }
    }
    // (?:bps|bit|bits|b)?(?:/s|ps)? anchored: try every split the
    // regex could take, longest alternatives first as written.
    let suffix_ok = ["bps", "bits", "bit", "b", ""].iter().any(|mid| {
        rest.strip_prefix(mid)
            .map(|tail| matches!(tail, "" | "/s" | "ps"))
            .unwrap_or(false)
    });
    if !suffix_ok {
        return None;
    }
    let mbps = number * factor;
    Some((mbps.round() as i32).max(1))
}

fn xj_sb_port_ranges_of(spec: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = spec
        .split(',')
        .map(|p| p.trim_matches(' '))
        .filter(|p| !p.is_empty())
        .collect();
    // Kotlin removes every space before splitting; a part that was
    // only spaces disappears, matching the filter above, and spaces
    // inside a part are removed below before the bounds parse.
    if parts.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in parts {
        let cleaned = part.replace(' ', "");
        let bounds: Vec<&str> = cleaned.split(['-', ':']).collect();
        let from = sbc_kotlin_int(bounds.first().copied().unwrap_or(""))?;
        let to = if bounds.len() > 1 {
            sbc_kotlin_int(bounds[1])?
        } else {
            from
        };
        if bounds.len() > 2 || !(1..=65535).contains(&from) || !(from..=65535).contains(&to) {
            return None;
        }
        out.push(format!("{from}:{to}"));
    }
    Some(out)
}

fn xj_sb_prefix_of(address: &str) -> Option<String> {
    let trimmed = xj_trim(address);
    let text = trimmed.strip_prefix('[').unwrap_or(trimmed).replace(']', "");
    if text.is_empty() {
        return None;
    }
    let ip = xj_before(&text, "/", &text);
    let bits = if text.contains('/') {
        sbc_kotlin_int(xj_after_empty(&text, "/"))
    } else {
        None
    };
    let v6 = ip.contains(':');
    let valid = if v6 {
        ip.chars().all(|c| {
            c.is_ascii_digit()
                || ('a'..='f').contains(&c.to_ascii_lowercase())
                || c == ':'
                || c == '.'
        }) && ip.matches(':').count() >= 2
    } else {
        let octets: Vec<&str> = ip.split('.').collect();
        octets.len() == 4
            && octets.iter().all(|o| {
                sbc_kotlin_int(o).map(|n| (0..=255).contains(&n)).unwrap_or(false)
            })
    };
    if !valid {
        return None;
    }
    let max = if v6 { 128 } else { 32 };
    if text.contains('/') && bits.map(|b| !(0..=max).contains(&b)).unwrap_or(true) {
        return None;
    }
    Some(format!("{}/{}", ip, bits.unwrap_or(max)))
}

fn xj_sb_reserved_of(value: &str) -> Option<Vec<i32>> {
    let text = xj_trim(value);
    if text.contains(',')
        || text.chars().all(|c| c.is_ascii_digit() || xj_is_ws(c))
    {
        let mut bytes = Vec::new();
        for part in text.split(',') {
            bytes.push(sbc_kotlin_int(xj_trim(part))?);
        }
        if bytes.len() == 3 && bytes.iter().all(|b| (0..=255).contains(b)) {
            return Some(bytes);
        }
        return None;
    }
    let decoded = xj_base64_strict(text, false)
        .or_else(|| xj_base64_strict(text, true))?;
    if decoded.len() == 3 {
        Some(decoded.iter().map(|b| *b as i32).collect())
    } else {
        None
    }
}

/// kotlin.io.encoding.Base64 decode: padded, alphabet-checked.
fn xj_base64_strict(text: &str, url_safe: bool) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' if !url_safe => Some(62),
            b'/' if !url_safe => Some(63),
            b'-' if url_safe => Some(62),
            b'_' if url_safe => Some(63),
            _ => None,
        }
    };
    let padding = bytes.iter().rev().take_while(|c| **c == b'=').count();
    if padding > 2 {
        return None;
    }
    let body = &bytes[..bytes.len() - padding];
    if body.contains(&b'=') {
        return None;
    }
    let mut out = Vec::new();
    for chunk in body.chunks(4) {
        let mut vals = [0u32; 4];
        for (i, c) in chunk.iter().enumerate() {
            vals[i] = val(*c)?;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn xj_sb_sip003(pairs: &[(&str, Option<&str>)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| match value {
            None => key.to_string(),
            Some(v) => format!(
                "{}={}",
                key,
                v.replace('\\', "\\\\").replace(';', "\\;").replace('=', "\\=")
            ),
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn xj_sb_shadowsocks_plugin(s: &XjServer) -> Option<(String, String)> {
    let security = xj_lower(&s.tls.security);
    let network = xj_lower(&s.transport.network);
    if security == "reality" {
        return None;
    }
    let host = xj_sb_host_header(s).unwrap_or_else(|| s.address.clone());
    match network.as_str() {
        "tcp" | "raw" => {
            if !security.is_empty() {
                None
            } else if s.transport.header_type.as_deref() == Some("http") {
                Some((
                    "obfs-local".to_string(),
                    xj_sb_sip003(&[("obfs", Some("http")), ("obfs-host", Some(&host))]),
                ))
            } else {
                Some((String::new(), String::new()))
            }
        }
        "ws" | "websocket" => {
            let path = xj_not_blank(&s.transport.path).unwrap_or("/");
            if security == "tls" {
                let sni = s.tls.sni.as_deref().map(xj_trim).filter(|v| !v.is_empty());
                let plain = (sni.is_none() || sni == Some(host.as_str()))
                    && xj_not_blank(&s.tls.fingerprint).is_none()
                    && (xj_not_blank(&s.tls.alpn).is_none()
                        || s.tls.alpn.as_deref().map(xj_trim) == Some("http/1.1"))
                    && !s.tls.allow_insecure
                    && xj_not_blank(&s.tls.ech_config_list).is_none()
                    && xj_not_blank(&s.tls.cipher_suites).is_none();
                if !plain {
                    return None;
                }
                Some((
                    "v2ray-plugin".to_string(),
                    xj_sb_sip003(&[
                        ("mode", Some("websocket")),
                        ("host", Some(&host)),
                        ("path", Some(path)),
                        ("mux", Some("0")),
                        ("tls", None),
                    ]),
                ))
            } else {
                Some((
                    "v2ray-plugin".to_string(),
                    xj_sb_sip003(&[
                        ("mode", Some("websocket")),
                        ("host", Some(&host)),
                        ("path", Some(path)),
                        ("mux", Some("0")),
                    ]),
                ))
            }
        }
        _ => None,
    }
}

/// SingBoxConvert.problems(s).isEmpty()
fn xj_sb_can_run(s: &XjServer) -> bool {
    if !s.protocol.shared_with_sing_box() || s.is_warp() {
        return false;
    }
    let security = xj_lower(&s.tls.security);
    let network = xj_lower(&s.transport.network);
    if xj_not_blank(&s.transport.final_mask).is_some() {
        return false;
    }
    if xj_not_blank(&s.pinned_cert_sha256).is_some() && xj_sb_pins(s).is_none() {
        return false;
    }
    let vcn = s
        .tls
        .verify_peer_cert_by_name
        .as_deref()
        .map(xj_trim)
        .filter(|v| !v.is_empty());
    if let Some(vcn) = vcn {
        if vcn != xj_sb_effective_server_name(s) {
            return false;
        }
    }
    if security == "reality" {
        return false;
    }
    if security == "tls" || security == "reality" {
        let fp = xj_lower(xj_trim(s.tls.fingerprint.as_deref().unwrap_or("")));
        if !fp.is_empty() && xj_sb_fingerprint(Some(&fp)).is_none() {
            return false;
        }
    }
    match s.protocol {
        XjProtocol::Vless => {
            let encryption = xj_lower(xj_trim(&s.encryption));
            if !encryption.is_empty() && encryption != "none" {
                return false;
            }
            let flow = xj_lower(xj_trim(s.flow.as_deref().unwrap_or("")));
            if !flow.is_empty() && !XJ_ALLOWED_VLESS_FLOWS.contains(&flow.as_str()) {
                return false;
            }
        }
        XjProtocol::Shadowsocks => {
            let method = xj_lower(xj_trim(s.shadowsocks_method.as_deref().unwrap_or("")));
            let method = if method.is_empty() { "aes-256-gcm" } else { &method };
            if xj_sb_ss_method(method).is_none() {
                return false;
            }
            if xj_sb_shadowsocks_plugin(s).is_none() {
                return false;
            }
        }
        XjProtocol::Socks => {
            if !security.is_empty() {
                return false;
            }
            if network != "tcp" && network != "raw" {
                return false;
            }
        }
        XjProtocol::Http => {
            if network != "tcp" && network != "raw" {
                return false;
            }
            if s.transport.header_type.as_deref() == Some("http") {
                return false;
            }
        }
        XjProtocol::Hysteria => {
            for value in [&s.bandwidth_up, &s.bandwidth_down].into_iter().flatten() {
                if !sbc_is_blank(value) && xj_sb_mbps_of(value).is_none() {
                    return false;
                }
            }
            if let Some(hop) = xj_not_blank(&s.port_hopping) {
                if xj_sb_port_ranges_of(hop).is_none() {
                    return false;
                }
            }
        }
        XjProtocol::Wireguard => {
            for address in s.local_addresses.iter().chain(s.allowed_ips.iter()) {
                if xj_sb_prefix_of(address).is_none() {
                    return false;
                }
            }
            if let Some(reserved) = xj_not_blank(&s.reserved) {
                if xj_sb_reserved_of(reserved).is_none() {
                    return false;
                }
            }
        }
        _ => {}
    }
    if matches!(
        s.protocol,
        XjProtocol::Vless | XjProtocol::Vmess | XjProtocol::Trojan
    ) {
        const STREAM_NETWORKS: &[&str] =
            &["tcp", "raw", "ws", "websocket", "httpupgrade", "grpc"];
        if !STREAM_NETWORKS.contains(&network.as_str()) {
            return false;
        }
        if (network == "tcp" || network == "raw")
            && s.transport.header_type.as_deref() == Some("http")
        {
            return false;
        }
        if network == "grpc" {
            if s.transport
                .mode
                .as_deref()
                .map(|m| xj_lower(xj_trim(m)))
                .as_deref()
                == Some("multi")
                || s.transport.service_name.as_deref().unwrap_or("").starts_with('/')
            {
                return false;
            }
            let authority = s
                .transport
                .authority
                .as_deref()
                .map(xj_trim)
                .filter(|v| !v.is_empty());
            if let Some(authority) = authority {
                if authority != xj_sb_effective_server_name(s) && authority != s.address {
                    return false;
                }
            }
        }
    }
    true
}

fn xj_sb_tag_of(s: &XjServer) -> String {
    let remark = xj_trim(&s.remark);
    if remark.is_empty() {
        format!("{}:{}", s.address, s.port)
    } else {
        remark.to_string()
    }
}

fn xj_sb_is_endpoint(s: &XjServer) -> bool {
    matches!(s.protocol, XjProtocol::Wireguard | XjProtocol::Masque)
}

fn xj_sb_ech(s: &XjServer) -> Option<(&'static str, SbcVal)> {
    let value = s.tls.ech_config_list.as_deref().map(xj_trim).filter(|v| !v.is_empty())?;
    let mut fields: Vec<(&str, SbcVal)> = vec![("enabled", xj_b(true))];
    if !value.contains("://") && !value.chars().any(|c| c == '.' || c == ':') {
        fields.push((
            "config",
            SbcVal::Arr(vec![
                xj_s("-----BEGIN ECH CONFIGS-----"),
                xj_s(value),
                xj_s("-----END ECH CONFIGS-----"),
            ]),
        ));
    }
    Some(("ech", xj_obj(fields)))
}

fn xj_sb_tls(s: &XjServer) -> Option<(&'static str, SbcVal)> {
    if xj_lower(&s.tls.security) != "tls" {
        return None;
    }
    let mut fields: Vec<(&str, SbcVal)> = vec![("enabled", xj_b(true))];
    let server_name = s
        .tls
        .sni
        .as_deref()
        .map(xj_trim)
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string())
        .or_else(|| xj_sb_host_header(s));
    if let Some(name) = server_name {
        fields.push(("server_name", xj_s(&name)));
    }
    if s.tls.allow_insecure {
        fields.push(("insecure", xj_b(true)));
    }
    if let Some(alpn) = xj_sb_alpn(s) {
        fields.push(("alpn", xj_strs(&alpn)));
    }
    if let Some(pins) = xj_sb_pins(s).filter(|pins| !pins.is_empty()) {
        fields.push(("certificate_sha256", xj_strs(&pins)));
    }
    let suites: Vec<String> = s
        .tls
        .cipher_suites
        .as_deref()
        .map(|raw| {
            xj_split_chars(raw, &[':', ','])
                .iter()
                .map(|p| xj_trim(p).to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if !suites.is_empty() {
        fields.push(("cipher_suites", xj_strs(&suites)));
    }
    if let Some(ech) = xj_sb_ech(s) {
        fields.push(ech);
    }
    fields.push((
        "utls",
        xj_obj(vec![
            ("enabled", xj_b(true)),
            (
                "fingerprint",
                xj_s(xj_sb_fingerprint(s.tls.fingerprint.as_deref()).as_deref().unwrap_or("chrome")),
            ),
        ]),
    ));
    Some(("tls", xj_obj(fields)))
}

fn xj_sb_split_early_data(path: &str) -> (String, Option<i32>) {
    let query = xj_after_empty(path, "?");
    if query.is_empty() {
        return (path.to_string(), None);
    }
    let params: Vec<&str> = query.split('&').filter(|p| !p.is_empty()).collect();
    let ed = params
        .iter()
        .find(|p| xj_before(p, "=", p) == "ed")
        .and_then(|p| sbc_kotlin_int(xj_after_empty(p, "=")));
    let rest: Vec<&str> = params
        .iter()
        .copied()
        .filter(|p| xj_before(p, "=", p) != "ed")
        .collect();
    let base = xj_before(path, "?", path);
    if rest.is_empty() {
        (base.to_string(), ed)
    } else {
        (format!("{}?{}", base, rest.join("&")), ed)
    }
}

fn xj_sb_transport(s: &XjServer) -> Option<(&'static str, SbcVal)> {
    let host = xj_sb_host_header(s);
    let raw_path = xj_not_blank(&s.transport.path).unwrap_or("/");
    match xj_lower(&s.transport.network).as_str() {
        "ws" | "websocket" => {
            let (path, early_data) = xj_sb_split_early_data(raw_path);
            let mut fields: Vec<(&str, SbcVal)> =
                vec![("type", xj_s("ws")), ("path", xj_s(&path))];
            if let Some(host) = host {
                fields.push(("headers", xj_obj(vec![("Host", xj_s(&host))])));
            }
            if let Some(ed) = early_data.filter(|ed| *ed > 0) {
                fields.push(("max_early_data", xj_i(ed)));
                fields.push(("early_data_header_name", xj_s("Sec-WebSocket-Protocol")));
            }
            Some(("transport", xj_obj(fields)))
        }
        "httpupgrade" => {
            let mut fields: Vec<(&str, SbcVal)> = vec![("type", xj_s("httpupgrade"))];
            if let Some(host) = host {
                fields.push(("host", xj_s(&host)));
            }
            fields.push(("path", xj_s(&xj_sb_split_early_data(raw_path).0)));
            Some(("transport", xj_obj(fields)))
        }
        "grpc" => Some((
            "transport",
            xj_obj(vec![
                ("type", xj_s("grpc")),
                (
                    "service_name",
                    xj_s(s.transport.service_name.as_deref().unwrap_or("")),
                ),
            ]),
        )),
        _ => None,
    }
}

/// SingBoxConvert.outbound; None mirrors its require() throw (and
/// the AMNEZIAWG error), which callers either catch per member or
/// never reach because canRun was checked first.
fn xj_sb_outbound(s: &XjServer, tag: &str, env: &XjEnv) -> Option<SbcVal> {
    if !xj_sb_can_run(s) {
        return None;
    }
    let head = |ty: &str| -> Vec<(&'static str, SbcVal)> {
        vec![
            ("type", xj_s(ty)),
            ("tag", xj_s(tag)),
            ("server", xj_s(&s.address)),
            ("server_port", xj_i(s.port)),
        ]
    };
    let fields: Vec<(&str, SbcVal)> = match s.protocol {
        XjProtocol::Vless => {
            let mut fields = head("vless");
            fields.push(("uuid", xj_s(&s.user_id)));
            let flow = xj_lower(xj_trim(s.flow.as_deref().unwrap_or("")));
            if XJ_ALLOWED_VLESS_FLOWS.contains(&flow.as_str()) {
                fields.push(("flow", xj_s("xtls-rprx-vision")));
            }
            if let Some(tls) = xj_sb_tls(s) {
                fields.push(tls);
            }
            if let Some(transport) = xj_sb_transport(s) {
                fields.push(transport);
            }
            fields
        }
        XjProtocol::Vmess => {
            let mut fields = head("vmess");
            fields.push(("uuid", xj_s(&s.user_id)));
            let requested = xj_lower(xj_trim(&s.vmess_security));
            let cipher = if matches!(requested.as_str(), "aes-128-gcm" | "chacha20-poly1305") {
                requested.as_str()
            } else if env.aes_hardware {
                "aes-128-gcm"
            } else {
                "chacha20-poly1305"
            };
            fields.push(("security", xj_s(cipher)));
            fields.push(("global_padding", xj_b(true)));
            if let Some(tls) = xj_sb_tls(s) {
                fields.push(tls);
            }
            if let Some(transport) = xj_sb_transport(s) {
                fields.push(transport);
            }
            fields
        }
        XjProtocol::Trojan => {
            let mut fields = head("trojan");
            fields.push(("password", xj_s(&s.user_id)));
            if let Some(tls) = xj_sb_tls(s) {
                fields.push(tls);
            }
            if let Some(transport) = xj_sb_transport(s) {
                fields.push(transport);
            }
            fields
        }
        XjProtocol::Shadowsocks => {
            let mut fields = head("shadowsocks");
            let method = xj_lower(xj_trim(s.shadowsocks_method.as_deref().unwrap_or("")));
            let method = if method.is_empty() { "aes-256-gcm" } else { &method };
            fields.push(("method", xj_s(xj_sb_ss_method(method)?)));
            fields.push(("password", xj_s(&s.user_id)));
            if let Some((plugin, opts)) =
                xj_sb_shadowsocks_plugin(s).filter(|(plugin, _)| !plugin.is_empty())
            {
                fields.push(("plugin", xj_s(&plugin)));
                fields.push(("plugin_opts", xj_s(&opts)));
            }
            fields
        }
        XjProtocol::Socks => {
            let mut fields = head("socks");
            fields.push(("version", xj_s("5")));
            if !sbc_is_blank(&s.username) {
                fields.push(("username", xj_s(&s.username)));
            }
            if !sbc_is_blank(&s.user_id) {
                fields.push(("password", xj_s(&s.user_id)));
            }
            fields
        }
        XjProtocol::Http => {
            let mut fields = head("http");
            if !sbc_is_blank(&s.username) {
                fields.push(("username", xj_s(&s.username)));
            }
            if !sbc_is_blank(&s.user_id) {
                fields.push(("password", xj_s(&s.user_id)));
            }
            if let Some(headers) = xj_masque_headers(s.transport.headers.as_deref()) {
                fields.push(("headers", headers));
            }
            if let Some(tls) = xj_sb_tls(s) {
                fields.push(tls);
            }
            fields
        }
        XjProtocol::Hysteria => {
            let mut fields = head("hysteria2");
            if let Some(hop) = xj_not_blank(&s.port_hopping) {
                let ranges = xj_sb_port_ranges_of(hop).unwrap_or_default();
                fields.push(("server_ports", xj_strs(&ranges)));
                let interval = xj_hop_interval_of(s.hop_interval.as_deref());
                if interval.contains('-') {
                    fields.push((
                        "hop_interval",
                        xj_s(&format!("{}s", xj_before(&interval, "-", &interval))),
                    ));
                    fields.push((
                        "hop_interval_max",
                        xj_s(&format!("{}s", xj_after(&interval, "-"))),
                    ));
                } else {
                    fields.push(("hop_interval", xj_s(&format!("{interval}s"))));
                }
            }
            if let Some(up) = xj_not_blank(&s.bandwidth_up).and_then(xj_sb_mbps_of) {
                fields.push(("up_mbps", xj_i(up)));
            }
            if let Some(down) = xj_not_blank(&s.bandwidth_down).and_then(xj_sb_mbps_of) {
                fields.push(("down_mbps", xj_i(down)));
            }
            if let Some(password) = xj_not_blank(&s.obfs_password) {
                fields.push((
                    "obfs",
                    xj_obj(vec![
                        ("type", xj_s("salamander")),
                        ("password", xj_s(password)),
                    ]),
                ));
            }
            let auth = if sbc_is_blank(&s.secret_key) {
                s.user_id.as_str()
            } else {
                s.secret_key.as_str()
            };
            if !sbc_is_blank(auth) {
                fields.push(("password", xj_s(auth)));
            }
            let mut tls: Vec<(&str, SbcVal)> = vec![("enabled", xj_b(true))];
            if let Some(sni) = s.tls.sni.as_deref().map(xj_trim).filter(|v| !v.is_empty()) {
                tls.push(("server_name", xj_s(sni)));
            }
            if s.tls.allow_insecure {
                tls.push(("insecure", xj_b(true)));
            }
            if let Some(alpn) = xj_sb_alpn(s) {
                tls.push(("alpn", xj_strs(&alpn)));
            }
            if let Some(pins) = xj_sb_pins(s).filter(|pins| !pins.is_empty()) {
                tls.push(("certificate_sha256", xj_strs(&pins)));
            }
            if let Some(ech) = xj_sb_ech(s) {
                tls.push(ech);
            }
            fields.push(("tls", xj_obj(tls)));
            fields
        }
        XjProtocol::Masque => {
            let mut fields: Vec<(&str, SbcVal)> = vec![
                ("type", xj_s("masque-client")),
                ("tag", xj_s(tag)),
                ("server", xj_s(&s.address)),
                ("server_port", xj_i(s.port)),
            ];
            if !sbc_is_blank(&s.username) {
                fields.push(("username", xj_s(&s.username)));
            }
            if !sbc_is_blank(&s.user_id) {
                fields.push(("password", xj_s(&s.user_id)));
            }
            let h2 = xj_sb_alpn(s)
                .and_then(|alpn| {
                    alpn.into_iter()
                        .find(|a| a == "h3" || a == "h2")
                })
                .as_deref()
                == Some("h2");
            fields.push(("version", xj_i(if h2 { 2 } else { 3 })));
            if let Some(path) = s.transport.path.as_deref().map(xj_trim).filter(|v| !v.is_empty()) {
                fields.push(("path", xj_s(path)));
            }
            if let Some(headers) = xj_masque_headers(s.transport.headers.as_deref()) {
                fields.push(("headers", headers));
            }
            let mut tls: Vec<(&str, SbcVal)> = vec![("enabled", xj_b(true))];
            let server_name = s
                .tls
                .sni
                .as_deref()
                .map(xj_trim)
                .filter(|v| !v.is_empty())
                .map(|v| v.to_string())
                .or_else(|| xj_sb_host_header(s));
            if let Some(name) = server_name {
                tls.push(("server_name", xj_s(&name)));
            }
            if s.tls.allow_insecure {
                tls.push(("insecure", xj_b(true)));
            }
            if let Some(pins) = xj_sb_pins(s).filter(|pins| !pins.is_empty()) {
                tls.push(("certificate_sha256", xj_strs(&pins)));
            }
            if h2 {
                tls.push((
                    "utls",
                    xj_obj(vec![
                        ("enabled", xj_b(true)),
                        (
                            "fingerprint",
                            xj_s(
                                xj_sb_fingerprint(s.tls.fingerprint.as_deref())
                                    .as_deref()
                                    .unwrap_or("chrome"),
                            ),
                        ),
                    ]),
                ));
            }
            fields.push(("tls", xj_obj(tls)));
            fields
        }
        XjProtocol::Wireguard => {
            let mut fields: Vec<(&str, SbcVal)> = vec![
                ("type", xj_s("wireguard")),
                ("tag", xj_s(tag)),
                (
                    "mtu",
                    xj_i(s.wireguard_mtu.unwrap_or(XJ_DEFAULT_WIREGUARD_MTU)),
                ),
            ];
            let addresses = if s.local_addresses.is_empty() {
                vec!["172.16.0.2/32".to_string()]
            } else {
                s.local_addresses.clone()
            };
            let mut prefixed = Vec::new();
            for address in &addresses {
                prefixed.push(xj_sb_prefix_of(address)?);
            }
            fields.push(("address", xj_strs(&prefixed)));
            fields.push(("private_key", xj_s(xj_trim(&s.secret_key))));
            let mut peer: Vec<(&str, SbcVal)> = vec![
                ("address", xj_s(&s.address)),
                ("port", xj_i(s.port)),
                ("public_key", xj_s(xj_trim(&s.peer_public_key))),
            ];
            if let Some(psk) = s.pre_shared_key.as_deref().map(xj_trim).filter(|v| !v.is_empty()) {
                peer.push(("pre_shared_key", xj_s(psk)));
            }
            let allowed = if s.allowed_ips.is_empty() {
                vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
            } else {
                s.allowed_ips.clone()
            };
            let mut prefixed_allowed = Vec::new();
            for address in &allowed {
                prefixed_allowed.push(xj_sb_prefix_of(address)?);
            }
            peer.push(("allowed_ips", xj_strs(&prefixed_allowed)));
            if let Some(keepalive) = s.wireguard_keepalive.filter(|k| *k > 0) {
                peer.push(("persistent_keepalive_interval", xj_i(keepalive)));
            }
            if let Some(bytes) = xj_not_blank(&s.reserved)
                .and_then(xj_sb_reserved_of)
                .filter(|bytes| bytes.iter().any(|b| *b != 0))
            {
                peer.push((
                    "reserved",
                    SbcVal::Arr(bytes.iter().map(|b| xj_i(*b)).collect()),
                ));
            }
            fields.push(("peers", SbcVal::Arr(vec![xj_obj(peer)])));
            fields
        }
        XjProtocol::Amneziawg => return None,
    };
    Some(xj_obj(fields))
}

fn xj_sb_fragment(s: &XjServer, tag: &str, env: &XjEnv) -> Option<String> {
    let built = xj_sb_outbound(s, tag, env)?;
    let key = if xj_sb_is_endpoint(s) { "endpoints" } else { "outbounds" };
    Some(sbc_encode(&xj_obj(vec![(key, SbcVal::Arr(vec![built]))])))
}

// ----- ImportedListeners.xray -----

fn xj_imported_xray(root: &SbcVal) -> SbcVal {
    const XRAY_KEYS: &[&str] = &[
        "log", "dns", "fakedns", "routing", "inbounds", "outbounds", "policy", "api",
        "metrics", "stats", "env",
    ];
    const XRAY_INBOUND_KEYS: &[&str] =
        &["protocol", "port", "listen", "settings", "tag", "streamSettings", "sniffing"];
    let named = sbc_named(&xj_fields(root), XRAY_KEYS);
    let mut out = named.clone();
    for (key, value) in &named {
        let replacement = match key.as_str() {
            "inbounds" => value.as_arr().map(|items| {
                SbcVal::Arr(
                    items
                        .iter()
                        .map(|element| {
                            if element.as_obj().is_none() {
                                return element.clone();
                            }
                            let inbound = sbc_named(&xj_fields(element), XRAY_INBOUND_KEYS);
                            let inbound_val = SbcVal::Obj(inbound.clone());
                            if xj_text_or_null(&inbound_val, "protocol")
                                .map(|p| xj_lower(&p))
                                .as_deref()
                                == Some("tun")
                            {
                                return inbound_val;
                            }
                            let listen =
                                xj_text_or_null(&inbound_val, "listen").unwrap_or_default();
                            sbc_plus(
                                &inbound,
                                vec![("listen".to_string(), xj_s(&sbc_host_only(&listen)))],
                            )
                        })
                        .collect(),
                )
            }),
            "api" | "metrics" => value
                .as_obj()
                .map(|inner| sbc_address_only(&sbc_named(inner, &["listen"]), "listen")),
            "env" => value.as_obj().map(|inner| {
                let mut edited = inner.clone();
                for (env_key, env_value) in inner {
                    if xj_trim(env_key).to_uppercase().replace('.', "_")
                        == "XRAY_BROWSER_DIALER"
                    {
                        let raw = env_value.content_or_null().unwrap_or("");
                        sbc_put(&mut edited, env_key, xj_s(&sbc_address(raw)));
                    }
                }
                SbcVal::Obj(edited)
            }),
            _ => None,
        };
        if let Some(replacement) = replacement {
            sbc_put(&mut out, key, replacement);
        }
    }
    SbcVal::Obj(out)
}

// ----- lift custom / serverless outbounds -----

const XJ_NON_PROXY_PROTOCOLS: &[&str] =
    &["freedom", "direct", "blackhole", "block", "dns", "loopback"];
const XJ_DIRECT_PROTOCOLS: &[&str] = &["freedom", "direct"];
const XJ_DEAD_END_PROTOCOLS: &[&str] = &["blackhole", "block", "dns"];
const XJ_SERVERLESS_DIALER_TAG: &str = "serverless";

fn xj_outbound_tag(o: &SbcVal) -> Option<String> {
    xj_text(o, "tag")
}

fn xj_outbound_protocol(o: &SbcVal) -> Option<String> {
    xj_text(o, "protocol").map(|p| xj_lower(&p))
}

fn xj_sanitize_outbound(ob: &SbcVal, for_speedtest: bool) -> Option<SbcVal> {
    let protocol = xj_outbound_protocol(ob);
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(ob) {
        if key == "mux" && for_speedtest {
            continue;
        }
        let value = if key == "streamSettings" && value.as_obj().is_some() {
            xj_sanitize_stream_settings(&value)?
        } else if key == "settings" && value.as_obj().is_some() {
            xj_sanitize_settings(protocol.as_deref(), &value)?
        } else {
            value
        };
        sbc_put(&mut fields, &key, value);
    }
    Some(SbcVal::Obj(fields))
}

fn xj_sanitize_settings(protocol: Option<&str>, settings: &SbcVal) -> Option<SbcVal> {
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(settings) {
        if key != "servers" || value.as_arr().is_none() {
            sbc_put(&mut fields, &key, value);
            continue;
        }
        let mut servers = Vec::new();
        for entry in value.as_arr().cloned().unwrap_or_default() {
            if entry.as_obj().is_none() {
                servers.push(entry);
                continue;
            }
            if protocol == Some("shadowsocks") {
                let method = xj_text(&entry, "method")
                    .map(|m| xj_lower(xj_trim(&m)));
                // UNSUPPORTED_SS_CIPHERS: the ConfigParseException
                // throw becomes None -> Kotlin fallback.
                if matches!(method.as_deref(), Some("none") | Some("plain")) {
                    return None;
                }
            }
            let mut server_fields: Vec<(String, SbcVal)> = Vec::new();
            for (sk, sv) in xj_fields(&entry) {
                let drop_flow = protocol == Some("trojan")
                    && sk == "flow"
                    && !sbc_is_blank(&xj_content(&sv).unwrap_or_default());
                if !drop_flow {
                    sbc_put(&mut server_fields, &sk, sv);
                }
            }
            servers.push(SbcVal::Obj(server_fields));
        }
        sbc_put(&mut fields, "servers", SbcVal::Arr(servers));
    }
    Some(SbcVal::Obj(fields))
}

fn xj_sanitize_stream_settings(ss: &SbcVal) -> Option<SbcVal> {
    let network = xj_text(ss, "network").map(|n| xj_lower(&n));
    if let Some(network) = &network {
        if XJ_REMOVED_NETWORKS.contains(&network.as_str()) {
            // UnsupportedTransportException -> None -> fallback.
            return None;
        }
    }
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(ss) {
        let value = if key == "tlsSettings" && value.as_obj().is_some() {
            xj_sanitize_tls_settings(&value)
        } else {
            value
        };
        sbc_put(&mut fields, &key, value);
    }
    Some(SbcVal::Obj(fields))
}

fn xj_sanitize_tls_settings(tls: &SbcVal) -> SbcVal {
    let insecure = xj_text(tls, "allowInsecure").as_deref() == Some("true");
    let pinned = xj_text(tls, "pinnedPeerCertSha256").filter(|v| !sbc_is_blank(v));
    let server_name = xj_text(tls, "serverName").filter(|v| !sbc_is_blank(v));
    let has_vcn = xj_text(tls, "verifyPeerCertByName")
        .map(|v| !sbc_is_blank(&v))
        .unwrap_or(false);
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(tls) {
        if key == "allowInsecure" {
            continue;
        }
        sbc_put(&mut fields, &key, value);
    }
    if insecure && pinned.is_none() && !has_vcn {
        if let Some(server_name) = server_name {
            sbc_put(&mut fields, "verifyPeerCertByName", xj_s(&server_name));
        }
    }
    SbcVal::Obj(fields)
}

fn xj_retag_outbound(
    o: &SbcVal,
    new_tag: &str,
    renamed: &[(Option<String>, String)],
) -> SbcVal {
    fn repoint(obj: &SbcVal, key: &str, renamed: &[(Option<String>, String)]) -> SbcVal {
        let mut fields: Vec<(String, SbcVal)> = Vec::new();
        for (k, v) in xj_fields(obj) {
            let target = xj_content(&v).and_then(|content| {
                renamed
                    .iter()
                    .find(|(old, _)| old.as_deref() == Some(content.as_str()))
                    .map(|(_, new)| new.clone())
            });
            if k == key {
                if let Some(target) = target {
                    sbc_put(&mut fields, &k, xj_s(&target));
                    continue;
                }
            }
            sbc_put(&mut fields, &k, v);
        }
        SbcVal::Obj(fields)
    }
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    sbc_put(&mut fields, "tag", xj_s(new_tag));
    for (key, value) in xj_fields(o) {
        match key.as_str() {
            "tag" | "mux" => {}
            "streamSettings" if value.as_obj().is_some() => {
                let mut stream_fields: Vec<(String, SbcVal)> = Vec::new();
                for (sk, sv) in xj_fields(&value) {
                    let sv = if sk == "sockopt" && sv.as_obj().is_some() {
                        repoint(&sv, "dialerProxy", renamed)
                    } else {
                        sv
                    };
                    sbc_put(&mut stream_fields, &sk, sv);
                }
                sbc_put(&mut fields, &key, SbcVal::Obj(stream_fields));
            }
            "proxySettings" if value.as_obj().is_some() => {
                sbc_put(&mut fields, &key, repoint(&value, "tag", renamed));
            }
            _ => sbc_put(&mut fields, &key, value),
        }
    }
    SbcVal::Obj(fields)
}

fn xj_lift_with_dependencies(
    outbounds: &[SbcVal],
    main_index: usize,
    tag: &str,
) -> Option<Vec<SbcVal>> {
    fn dependencies_of(o: &SbcVal) -> Vec<String> {
        let mut deps = Vec::new();
        if let Some(dialer) = o
            .get("streamSettings")
            .and_then(|ss| ss.get("sockopt"))
            .and_then(|sockopt| xj_text(sockopt, "dialerProxy"))
        {
            deps.push(dialer);
        }
        if let Some(proxy_tag) = o
            .get("proxySettings")
            .and_then(|ps| xj_text(ps, "tag"))
        {
            deps.push(proxy_tag);
        }
        deps.into_iter().filter(|d| !sbc_is_blank(d)).collect()
    }
    // byTag: mapNotNull { tag?.let { it to o } }.toMap() - last wins.
    let mut by_tag: Vec<(String, usize)> = Vec::new();
    for (index, outbound) in outbounds.iter().enumerate() {
        if let Some(tag) = xj_outbound_tag(outbound) {
            xj_map_put(&mut by_tag, tag, index);
        }
    }
    let mut kept: Vec<(usize, String)> = vec![(main_index, tag.to_string())];
    let mut cursor = 0;
    while cursor < kept.len() && kept.len() <= outbounds.len() {
        let (index, _) = kept[cursor].clone();
        cursor += 1;
        for dependency in dependencies_of(&outbounds[index]) {
            let target = match by_tag.iter().find(|(t, _)| *t == dependency) {
                Some((_, target)) => *target,
                None => continue,
            };
            if kept.iter().any(|(kept_index, _)| *kept_index == target) {
                continue;
            }
            kept.push((target, format!("{tag}/{dependency}")));
        }
    }
    let renamed: Vec<(Option<String>, String)> = kept
        .iter()
        .map(|(index, new_tag)| (xj_outbound_tag(&outbounds[*index]), new_tag.clone()))
        .collect();
    // associate{}: duplicate old tags keep first position, last value.
    let mut renamed_map: Vec<(Option<String>, String)> = Vec::new();
    for (old, new) in renamed {
        if let Some(slot) = renamed_map.iter_mut().find(|(k, _)| *k == old) {
            slot.1 = new;
        } else {
            renamed_map.push((old, new));
        }
    }
    let mut out = Vec::new();
    for (index, new_tag) in &kept {
        let sanitized = xj_sanitize_outbound(&outbounds[*index], false)?;
        out.push(xj_retag_outbound(&sanitized, new_tag, &renamed_map));
    }
    Some(out)
}

fn xj_lift_custom_outbounds(raw_json: &str, tag: &str) -> Option<Option<Vec<SbcVal>>> {
    // Outer None = Kotlin would throw (parse failure is caught by
    // callers' runCatching in autoSelectGroup, but the direct entry
    // point propagates); inner None = Kotlin returns null.
    let root = xj_parse_lenient(raw_json)?;
    if root.as_obj().is_none() {
        return Some(None);
    }
    let outbounds: Vec<SbcVal> = match root.get("outbounds").and_then(|v| v.as_arr()) {
        Some(items) => items
            .iter()
            .filter(|i| i.as_obj().is_some())
            .cloned()
            .collect(),
        None => return Some(None),
    };
    let main = outbounds
        .iter()
        .position(|o| {
            xj_outbound_tag(o).as_deref() == Some("proxy")
                && !xj_outbound_protocol(o)
                    .map(|p| XJ_NON_PROXY_PROTOCOLS.contains(&p.as_str()))
                    .unwrap_or(false)
        })
        .or_else(|| {
            outbounds.iter().position(|o| {
                xj_outbound_protocol(o)
                    .map(|p| !XJ_NON_PROXY_PROTOCOLS.contains(&p.as_str()))
                    .unwrap_or(false)
            })
        });
    match main {
        Some(index) => xj_lift_with_dependencies(&outbounds, index, tag).map(Some),
        None => Some(None),
    }
}

fn xj_list_values(value: &SbcVal) -> Vec<String> {
    let raw: Vec<String> = match value {
        SbcVal::Arr(items) => items.iter().filter_map(xj_content).collect(),
        _ if xj_is_prim(value) => xj_content(value)
            .map(|content| content.split(',').map(|p| p.to_string()).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    raw.iter()
        .map(|v| xj_lower(xj_trim(v)))
        .filter(|v| !v.is_empty())
        .collect()
}

fn xj_port_covers(value: &SbcVal, port: i32) -> bool {
    xj_list_values(value).iter().any(|part| {
        let bounds: Vec<i32> = part
            .split('-')
            .filter_map(|p| sbc_kotlin_int(xj_trim(p)))
            .collect();
        match bounds.len() {
            1 => bounds[0] == port,
            2 => (bounds[0]..=bounds[1]).contains(&port),
            _ => false,
        }
    })
}

fn xj_tls_route_tag(routing: &SbcVal) -> Option<String> {
    const UNPROBEABLE: &[&str] = &[
        "domain", "domains", "inboundTag", "source", "sourceIP", "sourcePort", "localIP",
        "localPort", "user", "attrs", "process", "vlessRoute",
    ];
    let rules = routing.get("rules").and_then(|v| v.as_arr())?;
    for element in rules {
        if element.as_obj().is_none() {
            continue;
        }
        if xj_fields(element)
            .iter()
            .any(|(key, _)| UNPROBEABLE.contains(&key.as_str()))
        {
            continue;
        }
        if let Some(network) = element.get("network") {
            if !xj_list_values(network).contains(&"tcp".to_string()) {
                continue;
            }
        }
        if let Some(port) = element.get("port") {
            if !xj_port_covers(port, 443) {
                continue;
            }
        }
        if let Some(protocol) = element.get("protocol") {
            if !xj_list_values(protocol).contains(&"tls".to_string()) {
                continue;
            }
        }
        if let Some(ips) = element.get("ip") {
            if !xj_list_values(ips)
                .iter()
                .any(|ip| ip == "0.0.0.0/0" || ip.starts_with("geoip:!"))
            {
                continue;
            }
        }
        return xj_text(element, "outboundTag");
    }
    None
}

fn xj_lift_serverless_dialer(raw_json: &str, udp: bool) -> Option<Vec<SbcVal>> {
    // None mirrors ServerlessHopException(NoDirectOutbound) and any
    // parse throw; the Kotlin fallback reproduces both.
    let root = xj_parse_lenient(raw_json)?;
    if root.as_obj().is_none() {
        return None;
    }
    let outbounds: Vec<SbcVal> = root
        .get("outbounds")
        .and_then(|v| v.as_arr())
        .map(|items| {
            items
                .iter()
                .filter(|i| i.as_obj().is_some())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let masked = |o: &SbcVal, kind: &str| -> bool {
        o.get("streamSettings")
            .and_then(|ss| ss.get("finalmask"))
            .and_then(|fm| fm.get(kind))
            .and_then(|v| v.as_arr())
            .map(|items| !items.is_empty())
            .unwrap_or(false)
    };
    let direct: Vec<usize> = outbounds
        .iter()
        .enumerate()
        .filter(|(_, o)| {
            xj_outbound_protocol(o)
                .map(|p| XJ_DIRECT_PROTOCOLS.contains(&p.as_str()))
                .unwrap_or(false)
        })
        .map(|(index, _)| index)
        .collect();
    let routed = if udp {
        None
    } else {
        root.get("routing")
            .filter(|r| r.as_obj().is_some())
            .and_then(xj_tls_route_tag)
            .and_then(|route_tag| {
                direct
                    .iter()
                    .copied()
                    .find(|index| xj_outbound_tag(&outbounds[*index]).as_deref() == Some(route_tag.as_str()))
            })
    };
    let chosen = routed
        .or_else(|| {
            direct
                .iter()
                .copied()
                .find(|index| masked(&outbounds[*index], if udp { "udp" } else { "tcp" }))
        })
        .or_else(|| direct.first().copied())?;
    xj_lift_with_dependencies(&outbounds, chosen, XJ_SERVERLESS_DIALER_TAG)
}

// ----- BuildOptions-derived helpers -----

fn xj_geo_site(options: &XjOptions, code: &str) -> bool {
    options.geo_assets_available
        && options
            .geo_codes
            .as_ref()
            .map(|codes| codes.has_site(code))
            .unwrap_or(true)
}

fn xj_geo_ip(options: &XjOptions, code: &str) -> bool {
    options.geo_assets_available
        && options
            .geo_codes
            .as_ref()
            .map(|codes| codes.has_ip(code))
            .unwrap_or(true)
}

fn xj_local_dns_active(options: &XjOptions) -> bool {
    options.local_dns && !options.carrier
}

fn xj_fake_dns_active(options: &XjOptions) -> bool {
    xj_local_dns_active(options) && options.fake_dns
}

fn xj_onion_fake_dns(options: &XjOptions) -> bool {
    options.engine_front.map(|(_, onion)| onion).unwrap_or(false)
        && !xj_fake_dns_active(options)
}

fn xj_lan_domains(options: &XjOptions) -> Vec<String> {
    if xj_geo_site(options, "private") {
        vec!["geosite:private".to_string()]
    } else {
        vec![
            "domain:localhost".to_string(),
            "domain:local".to_string(),
            "domain:lan".to_string(),
        ]
    }
}

fn xj_entry_dialer(options: &XjOptions) -> Option<&'static str> {
    if options.dialer_socks_port.is_some() {
        Some(XJ_CHAIN_OUT_TAG)
    } else if options.fragment_enabled {
        Some(XJ_FRAGMENT_TAG)
    } else {
        None
    }
}

fn xj_inside_tunnel(dialer_proxy: Option<&str>) -> bool {
    dialer_proxy.map(|d| d != XJ_FRAGMENT_TAG).unwrap_or(false)
}

fn xj_outbound_resolve_active(options: &XjOptions) -> bool {
    options.dialer_socks_port.is_none()
        && options.outbound_domain_resolve != "0"
        && !options.resolved_server_hosts.is_empty()
}

fn xj_resolved_ips(host: &str, options: &XjOptions) -> Option<Vec<String>> {
    if !xj_outbound_resolve_active(options) || xj_is_ip_literal(host) {
        return None;
    }
    let ips: Vec<String> = options
        .resolved_server_hosts
        .iter()
        .find(|(key, _)| key == host)
        .map(|(_, values)| {
            values
                .iter()
                .map(|v| xj_trim(v).to_string())
                .filter(|v| !v.is_empty() && xj_is_ip_literal(v))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
}

fn xj_pins_server_host(s: &XjServer, options: &XjOptions) -> bool {
    options.outbound_domain_resolve == "1" && xj_resolved_ips(&s.address, options).is_some()
}

fn xj_dial_address(s: &XjServer, options: &XjOptions) -> String {
    if options.outbound_domain_resolve != "2" {
        return s.address.clone();
    }
    let ip = match xj_resolved_ips(&s.address, options).and_then(|ips| ips.into_iter().next()) {
        Some(ip) => ip,
        None => return s.address.clone(),
    };
    const HOST_HEADER_TRANSPORTS: &[&str] =
        &["ws", "websocket", "httpupgrade", "xhttp", "splithttp"];
    let net = xj_lower(&s.transport.network);
    let host_header = s
        .transport
        .host
        .as_deref()
        .and_then(|host| host.split(',').next())
        .map(xj_trim)
        .filter(|h| !h.is_empty());
    let sni = s.tls.sni.as_deref().map(xj_trim).filter(|v| !v.is_empty());
    let name_is_explicit = if matches!(s.protocol, XjProtocol::Hysteria | XjProtocol::Masque) {
        sni.is_some() || s.is_warp()
    } else if s.protocol.is_wireguard_family() {
        true
    } else if xj_lower(&s.tls.security) == "tls" {
        sni.is_some() || host_header.is_some()
    } else {
        true
    };
    let host_header_safe =
        !HOST_HEADER_TRANSPORTS.contains(&net.as_str()) || host_header.is_some();
    if name_is_explicit && host_header_safe {
        ip
    } else {
        s.address.clone()
    }
}

fn xj_sockopt(
    s: &XjServer,
    options: &XjOptions,
    dialer_proxy: Option<&str>,
) -> Option<(&'static str, SbcVal)> {
    let pin = xj_pins_server_host(s, options);
    if dialer_proxy.is_none() && !pin {
        return None;
    }
    let mut fields: Vec<(&str, SbcVal)> = Vec::new();
    if let Some(dialer) = dialer_proxy {
        fields.push(("dialerProxy", xj_s(dialer)));
    }
    if pin {
        fields.push(("domainStrategy", xj_s("UseIP")));
        fields.push((
            "happyEyeballs",
            xj_obj(vec![
                ("prioritizeIPv6", xj_b(options.prefer_ipv6)),
                ("interleave", xj_i(2)),
            ]),
        ));
    }
    Some(("sockopt", xj_obj(fields)))
}

fn xj_sniffing_block(options: &XjOptions) -> SbcVal {
    let fake = xj_fake_dns_active(options) || xj_onion_fake_dns(options);
    let mut dest_override: Vec<SbcVal> = Vec::new();
    if options.sniffing {
        dest_override.push(xj_s("http"));
        dest_override.push(xj_s("tls"));
        dest_override.push(xj_s("quic"));
    }
    if fake {
        dest_override.push(xj_s("fakedns"));
    }
    xj_obj(vec![
        (
            "enabled",
            xj_b((options.sniffing || fake) && !options.carrier),
        ),
        ("destOverride", SbcVal::Arr(dest_override)),
        ("routeOnly", xj_b(options.route_only)),
    ])
}

fn xj_socks_inbound(port: i32, options: &XjOptions) -> SbcVal {
    xj_obj(vec![
        ("tag", xj_s(XJ_TAG_SOCKS_IN)),
        ("port", xj_i(port)),
        ("protocol", xj_s("socks")),
        ("listen", xj_s("127.0.0.1")),
        (
            "settings",
            xj_obj(vec![
                ("auth", xj_s("noauth")),
                ("udp", xj_b(true)),
                ("userLevel", xj_i(8)),
            ]),
        ),
        ("sniffing", xj_sniffing_block(options)),
    ])
}

fn xj_http_inbound(port: i32) -> SbcVal {
    xj_obj(vec![
        ("tag", xj_s("http-in")),
        ("port", xj_i(port)),
        ("protocol", xj_s("http")),
        ("listen", xj_s("127.0.0.1")),
        ("settings", xj_obj(vec![("userLevel", xj_i(8))])),
    ])
}

fn xj_lan_socks_inbound(lan: &XjLan, options: &XjOptions) -> SbcVal {
    xj_obj(vec![
        ("tag", xj_s("socks-lan")),
        ("port", xj_i(lan.port)),
        ("protocol", xj_s("socks")),
        ("listen", xj_s("0.0.0.0")),
        (
            "settings",
            xj_obj(vec![
                ("auth", xj_s("password")),
                (
                    "accounts",
                    SbcVal::Arr(vec![xj_obj(vec![
                        ("user", xj_s(&lan.username)),
                        ("pass", xj_s(&lan.password)),
                    ])]),
                ),
                ("udp", xj_b(lan.udp)),
                ("userLevel", xj_i(8)),
            ]),
        ),
        ("sniffing", xj_sniffing_block(options)),
    ])
}

fn xj_lan_http_inbound(lan: &XjLan) -> SbcVal {
    xj_obj(vec![
        ("tag", xj_s("http-lan")),
        ("port", xj_i(lan.port.wrapping_add(1))),
        ("protocol", xj_s("http")),
        ("listen", xj_s("0.0.0.0")),
        (
            "settings",
            xj_obj(vec![(
                "accounts",
                SbcVal::Arr(vec![xj_obj(vec![
                    ("user", xj_s(&lan.username)),
                    ("pass", xj_s(&lan.password)),
                ])]),
            ), ("userLevel", xj_i(8))]),
        ),
    ])
}

fn xj_lan_inbounds(options: &XjOptions, taken: Option<&SbcVal>) -> Vec<SbcVal> {
    let lan = match options.lan.as_ref().filter(|lan| lan.is_usable()) {
        Some(lan) => lan,
        None => return Vec::new(),
    };
    let ports: Vec<String> = taken
        .and_then(|v| v.as_arr())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    if item.as_obj().is_none() {
                        return None;
                    }
                    xj_text(item, "port").map(|p| xj_trim(&p).to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = Vec::new();
    if lan.auth && !sbc_is_blank(&lan.username) && lan.password.encode_utf16().count() >= 16 {
        if !ports.contains(&lan.port.to_string()) {
            out.push(xj_lan_socks_inbound(lan, options));
        }
        if options.append_http_proxy
            && !ports.contains(&lan.port.wrapping_add(1).to_string())
        {
            out.push(xj_lan_http_inbound(lan));
        }
    }
    out
}

fn xj_dns_outbound() -> SbcVal {
    xj_obj(vec![("tag", xj_s(XJ_TAG_DNS_OUT)), ("protocol", xj_s("dns"))])
}

fn xj_direct_outbound() -> SbcVal {
    xj_obj(vec![
        ("tag", xj_s("direct")),
        ("protocol", xj_s("freedom")),
        (
            "streamSettings",
            xj_obj(vec![(
                "sockopt",
                xj_obj(vec![("domainStrategy", xj_s("UseIP"))]),
            )]),
        ),
    ])
}

fn xj_block_outbound() -> SbcVal {
    xj_obj(vec![
        ("tag", xj_s("block")),
        ("protocol", xj_s("blackhole")),
    ])
}

fn xj_stats_policy(slow_upstream: bool) -> SbcVal {
    let mut levels: Vec<(&str, SbcVal)> = Vec::new();
    if slow_upstream {
        levels.push(("0", xj_obj(vec![("handshake", xj_i(60))])));
    }
    levels.push((
        "8",
        xj_obj(vec![
            ("connIdle", xj_i(300)),
            ("downlinkOnly", xj_i(1)),
            ("handshake", xj_i(4)),
            ("uplinkOnly", xj_i(1)),
            ("statsUserUplink", xj_b(false)),
            ("statsUserDownlink", xj_b(false)),
        ]),
    ));
    xj_obj(vec![
        ("levels", xj_obj(levels)),
        (
            "system",
            xj_obj(vec![
                ("statsOutboundUplink", xj_b(true)),
                ("statsOutboundDownlink", xj_b(true)),
            ]),
        ),
    ])
}

fn xj_quiet_access_log(value: &SbcVal) -> SbcVal {
    if value.as_obj().is_none() {
        return value.clone();
    }
    let level = xj_fields(value)
        .into_iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("loglevel"))
        .and_then(|(_, v)| xj_content(&v));
    if matches!(level.as_deref(), Some("debug") | Some("info")) {
        return value.clone();
    }
    sbc_plus(&xj_fields(value), vec![("access".to_string(), xj_s("none"))])
}

fn xj_with_stats_policy(policy: Option<&SbcVal>) -> SbcVal {
    let base = xj_stats_policy(false);
    let policy = match policy {
        Some(policy) => policy,
        None => return base,
    };
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(policy) {
        if key != "levels" && key != "system" {
            sbc_put(&mut fields, &key, value);
        }
    }
    let mut levels: Vec<(String, SbcVal)> = Vec::new();
    if let Some(base_levels) = base.get("levels") {
        for (key, value) in xj_fields(base_levels) {
            sbc_put(&mut levels, &key, value);
        }
    }
    if let Some(policy_levels) = policy.get("levels").filter(|v| v.as_obj().is_some()) {
        for (key, value) in xj_fields(policy_levels) {
            sbc_put(&mut levels, &key, value);
        }
    }
    sbc_put(&mut fields, "levels", SbcVal::Obj(levels));
    let mut system: Vec<(String, SbcVal)> = Vec::new();
    if let Some(policy_system) = policy.get("system").filter(|v| v.as_obj().is_some()) {
        for (key, value) in xj_fields(policy_system) {
            sbc_put(&mut system, &key, value);
        }
    }
    sbc_put(&mut system, "statsOutboundUplink", xj_b(true));
    sbc_put(&mut system, "statsOutboundDownlink", xj_b(true));
    sbc_put(&mut fields, "system", SbcVal::Obj(system));
    SbcVal::Obj(fields)
}

/// engineOutbound / chainOutOutbound: None when the session token
/// is absent (Kotlin requireCurrent throws -> fallback).
fn xj_auth_socks_outbound(tag: &str, port: i32, env: &XjEnv) -> Option<SbcVal> {
    let (user, pass) = env.auth.as_ref()?;
    Some(xj_obj(vec![
        ("tag", xj_s(tag)),
        ("protocol", xj_s("socks")),
        (
            "settings",
            xj_obj(vec![(
                "servers",
                SbcVal::Arr(vec![xj_obj(vec![
                    ("address", xj_s("127.0.0.1")),
                    ("port", xj_i(port)),
                    (
                        "users",
                        SbcVal::Arr(vec![xj_obj(vec![
                            ("user", xj_s(user)),
                            ("pass", xj_s(pass)),
                        ])]),
                    ),
                ])]),
            )]),
        ),
    ]))
}

fn xj_fragment_outbound(options: &XjOptions) -> SbcVal {
    let mut fragment: Vec<(&str, SbcVal)> = vec![
        ("packets", xj_s(&options.fragment_packets)),
        ("length", xj_s(&options.fragment_length)),
        ("interval", xj_s(&options.fragment_interval)),
    ];
    if options.fragment_max_split > 0 {
        fragment.push(("maxSplit", xj_i(options.fragment_max_split)));
    }
    xj_obj(vec![
        ("tag", xj_s(XJ_FRAGMENT_TAG)),
        ("protocol", xj_s("freedom")),
        (
            "settings",
            xj_obj(vec![("fragment", xj_obj(fragment))]),
        ),
    ])
}

// ----- rules -----

struct XjEffectiveRule {
    domains: Vec<String>,
    ips: Vec<String>,
    port: String,
    network: String,
    protocol: Vec<String>,
    outbound_tag: String,
}

fn xj_usable_domains(
    domains: &[String],
    geo: bool,
    codes: Option<&XjGeoCodes>,
) -> Vec<String> {
    domains
        .iter()
        .filter(|entry| {
            check_domain_entry(entry).is_none()
                && (geo || !is_geo_domain(entry))
                && codes.map(|c| c.allows_domain(entry)).unwrap_or(true)
        })
        .cloned()
        .collect()
}

fn xj_usable_ips(ips: &[String], geo: bool, codes: Option<&XjGeoCodes>) -> Vec<String> {
    ips.iter()
        .filter(|entry| {
            check_ip_entry(entry).is_none()
                && (geo || !is_geo_ip(entry))
                && codes.map(|c| c.allows_ip(entry)).unwrap_or(true)
        })
        .cloned()
        .collect()
}

fn xj_effective_rules(
    rulesets: &[XjRuleset],
    geo: bool,
    network_type: Option<&str>,
    codes: Option<&XjGeoCodes>,
) -> Vec<XjEffectiveRule> {
    let mut out = Vec::new();
    for rule in rulesets
        .iter()
        .filter(|r| r.enabled && r.applies_on(network_type))
    {
        let domains = xj_usable_domains(&rule.domain, geo, codes);
        let ips = xj_usable_ips(&rule.ip, geo, codes);
        if !rule.domain.is_empty() && domains.is_empty() {
            continue;
        }
        if !rule.ip.is_empty() && ips.is_empty() {
            continue;
        }
        let only_network_type = domains.is_empty()
            && ips.is_empty()
            && sbc_is_blank(&rule.port)
            && sbc_is_blank(&rule.network)
            && rule.protocol.is_empty();
        if only_network_type && rule.network_type.is_empty() {
            continue;
        }
        if !is_valid_port(&rule.port) {
            continue;
        }
        let network = if only_network_type {
            "tcp,udp".to_string()
        } else {
            rule.network.clone()
        };
        out.push(XjEffectiveRule {
            domains,
            ips,
            port: rule.port.clone(),
            network,
            protocol: rule.protocol.clone(),
            outbound_tag: rule.outbound_tag.clone(),
        });
    }
    out
}

fn xj_emitted_tag_for(rule_tag: &str) -> String {
    let mut out = String::from("out-");
    for c in rule_tag.chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}

fn xj_looks_like_address(entry: &str) -> bool {
    if entry.starts_with("geoip:") {
        return true;
    }
    if entry.starts_with("geosite:") || entry.starts_with("domain:") {
        return false;
    }
    let host = xj_before(entry, "/", entry);
    let v4 = host.matches('.').count() == 3
        && host.chars().all(|c| c.is_ascii_digit() || c == '.');
    let v6 = host.contains(':')
        && host
            .chars()
            .all(|c| c.is_ascii_digit() || c == ':' || ('a'..='f').contains(&c) || ('A'..='F').contains(&c));
    v4 || v6
}

fn xj_custom_rule(
    entries: &[String],
    outbound_tag: &str,
    geo: bool,
    codes: Option<&XjGeoCodes>,
) -> Vec<SbcVal> {
    let clean: Vec<String> = entries
        .iter()
        .map(|entry| xj_trim(entry).to_string())
        .filter(|entry| !entry.is_empty() && !entry.starts_with('#'))
        .collect();
    if clean.is_empty() {
        return Vec::new();
    }
    let raw_ips: Vec<String> = clean
        .iter()
        .filter(|entry| xj_looks_like_address(entry))
        .cloned()
        .collect();
    let raw_domains: Vec<String> = clean
        .iter()
        .filter(|entry| !raw_ips.contains(entry))
        .cloned()
        .collect();
    let ips = xj_usable_ips(&raw_ips, geo, codes);
    let domains = xj_usable_domains(&raw_domains, geo, codes);
    let mut out = Vec::new();
    if !domains.is_empty() {
        out.push(xj_obj(vec![
            ("type", xj_s("field")),
            ("outboundTag", xj_s(outbound_tag)),
            ("domain", xj_strs(&domains)),
        ]));
    }
    if !ips.is_empty() {
        out.push(xj_obj(vec![
            ("type", xj_s("field")),
            ("outboundTag", xj_s(outbound_tag)),
            ("ip", xj_strs(&ips)),
        ]));
    }
    out
}

const XJ_PRIVATE_RANGES: &[&str] = &[
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "255.255.255.255/32", "::1/128", "fc00::/7", "fe80::/10",
];

// ----- DNS -----

struct XjDnsSplit {
    domestic_servers: Vec<(String, Vec<String>)>,
    proxy_domains: Vec<String>,
    blocked_domains: Vec<String>,
    enabled: bool,
}

fn xj_endpoint_hosts(outbounds: &[SbcVal]) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for outbound in outbounds.iter().filter(|o| o.as_obj().is_some()) {
        match xj_text(outbound, "protocol").as_deref() {
            Some("wireguard") => {
                let peers = outbound
                    .get("settings")
                    .and_then(|settings| settings.get("peers"))
                    .and_then(|peers| peers.as_arr())
                    .cloned()
                    .unwrap_or_default();
                for peer in peers {
                    if peer.as_obj().is_none() {
                        continue;
                    }
                    if let Some(endpoint) = xj_text(&peer, "endpoint") {
                        let host = if endpoint.starts_with('[') {
                            String::new()
                        } else {
                            xj_trim(xj_before_last(&endpoint, ":")).to_string()
                        };
                        hosts.push(host);
                    }
                }
            }
            Some("singbox") => {
                let config = outbound
                    .get("settings")
                    .and_then(|settings| settings.get("config"))
                    .filter(|config| config.as_obj().is_some());
                if let Some(config) = config {
                    for key in ["outbounds", "endpoints"] {
                        let items = config
                            .get(key)
                            .and_then(|v| v.as_arr())
                            .cloned()
                            .unwrap_or_default();
                        for item in items.iter().filter(|i| i.as_obj().is_some()) {
                            if let Some(server) = xj_text_or_null(item, "server") {
                                hosts.push(server);
                            }
                            let peers = item
                                .get("peers")
                                .and_then(|peers| peers.as_arr())
                                .cloned()
                                .unwrap_or_default();
                            for peer in peers.iter().filter(|p| p.as_obj().is_some()) {
                                if let Some(address) = xj_text_or_null(peer, "address") {
                                    hosts.push(address);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    xj_distinct(
        hosts
            .into_iter()
            .filter_map(|host| {
                let host = xj_trim(&host);
                if host.is_empty() || xj_is_ip_literal(host) {
                    None
                } else {
                    Some(format!("full:{host}"))
                }
            })
            .collect(),
    )
}

fn xj_dns_split(
    rules: &[XjEffectiveRule],
    options: &XjOptions,
    endpoint_hosts: &[String],
) -> XjDnsSplit {
    let mut domestic: Vec<(String, Vec<String>)> = Vec::new();
    let mut proxied: Vec<String> = Vec::new();
    let mut blocked: Vec<String> = Vec::new();
    let mut base = if options.bypass_lan {
        xj_lan_domains(options)
    } else {
        Vec::new()
    };
    base.extend(endpoint_hosts.iter().cloned());
    domestic.push((
        format!("{XJ_TAG_DOMESTIC_DNS}-base"),
        xj_distinct(base),
    ));
    for (index, rule) in rules.iter().enumerate() {
        if rule.domains.is_empty() {
            continue;
        }
        if rule.outbound_tag == "block" {
            blocked.extend(rule.domains.iter().cloned());
        } else if rule.outbound_tag == "direct" {
            domestic.push((
                format!("{XJ_TAG_DOMESTIC_DNS}-{index}"),
                rule.domains.clone(),
            ));
        } else {
            proxied.extend(rule.domains.iter().cloned());
        }
    }
    XjDnsSplit {
        domestic_servers: domestic,
        proxy_domains: xj_distinct(proxied),
        blocked_domains: xj_distinct(blocked),
        enabled: true,
    }
}

fn xj_dns_routing_rules(split: &XjDnsSplit) -> Vec<SbcVal> {
    if !split.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !split.domestic_servers.is_empty() {
        let tags: Vec<String> = split
            .domestic_servers
            .iter()
            .map(|(tag, _)| tag.clone())
            .collect();
        out.push(xj_obj(vec![
            ("type", xj_s("field")),
            ("outboundTag", xj_s("direct")),
            ("inboundTag", xj_strs(&tags)),
        ]));
    }
    out.push(xj_obj(vec![
        ("type", xj_s("field")),
        ("outboundTag", xj_s("proxy")),
        (
            "inboundTag",
            SbcVal::Arr(vec![xj_s(XJ_TAG_DNS_MODULE)]),
        ),
    ]));
    out
}

fn xj_dns_server_host(address: &str) -> Option<String> {
    let rest = xj_after_empty(xj_trim(address), "://");
    if rest.is_empty() {
        return None;
    }
    let host_port = xj_before(xj_before(rest, "/", rest), "?", xj_before(rest, "/", rest));
    if host_port.starts_with('[') {
        return None;
    }
    let host = xj_lower(xj_before(host_port, ":", host_port));
    if host.is_empty() || xj_is_ip_literal(&host) {
        None
    } else {
        Some(host)
    }
}

fn xj_known_dns_hosts(host: &str) -> Option<Vec<String>> {
    let ips: &[&str] = match host {
        "cloudflare-dns.com" => &["104.16.248.249", "104.16.249.249"],
        "dns.cloudflare.com" => &["162.159.61.8", "172.64.41.8"],
        "one.one.one.one" => &["1.1.1.1", "1.0.0.1"],
        "1dot1dot1dot1.cloudflare-dns.com" => &["1.1.1.1", "1.0.0.1"],
        "dns.google" => &["8.8.8.8", "8.8.4.4"],
        "dns.quad9.net" => &["9.9.9.9", "149.112.112.112"],
        "doh.opendns.com" => &["146.112.41.2"],
        "dns.adguard-dns.com" => &["94.140.14.14", "94.140.15.15"],
        "common.dot.dns.yandex.net" => &["77.88.8.8", "77.88.8.1"],
        "dns.alidns.com" => &["223.5.5.5", "223.6.6.6"],
        "doh.pub" => &["1.12.12.12", "120.53.53.53"],
        "dot.pub" => &["1.12.12.12", "120.53.53.53"],
        "dns.sb" => &["45.11.45.11", "185.222.222.222"],
        _ => return None,
    };
    Some(ips.iter().map(|ip| ip.to_string()).collect())
}

fn xj_dns(options: &XjOptions, split: &XjDnsSplit) -> SbcVal {
    let hosts: Vec<(String, String)> = xj_split_chars(&options.dns_hosts, &[',', '\n'])
        .iter()
        .filter_map(|entry| {
            let e = xj_trim(entry);
            let i = e.rfind(':')?;
            if i == 0 {
                return None;
            }
            Some((
                xj_trim(&e[..i]).to_string(),
                xj_trim(&e[i + 1..]).to_string(),
            ))
        })
        .filter(|(domain, address)| !domain.is_empty() && !address.is_empty())
        .collect();
    let mut dns_server_candidates = vec![options.remote_dns.clone(), options.direct_dns.clone()];
    dns_server_candidates.extend(options.server_dns.iter().cloned());
    let dns_server_hosts: Vec<(String, Vec<String>)> = xj_distinct(
        dns_server_candidates
            .iter()
            .filter_map(|address| xj_dns_server_host(address))
            .collect(),
    )
    .into_iter()
    .filter_map(|host| xj_known_dns_hosts(&host).map(|ips| (host, ips)))
    .filter(|(host, _)| {
        !hosts
            .iter()
            .any(|(domain, _)| domain.eq_ignore_ascii_case(host))
    })
    .collect();
    let pinned_servers: Vec<(String, Vec<String>)> =
        if options.outbound_domain_resolve == "1" {
            options
                .resolved_server_hosts
                .iter()
                .filter_map(|(host, _)| {
                    xj_resolved_ips(host, options).map(|ips| (host.clone(), ips))
                })
                .collect()
        } else {
            Vec::new()
        };
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    if !hosts.is_empty()
        || !split.blocked_domains.is_empty()
        || !pinned_servers.is_empty()
        || !dns_server_hosts.is_empty()
    {
        let mut host_fields: Vec<(String, SbcVal)> = Vec::new();
        for (host, ips) in &pinned_servers {
            if ips.len() == 1 {
                sbc_put(&mut host_fields, host, xj_s(&ips[0]));
            } else {
                sbc_put(&mut host_fields, host, xj_strs(ips));
            }
        }
        for (host, ips) in &dns_server_hosts {
            sbc_put(&mut host_fields, host, xj_strs(ips));
        }
        for domain in &split.blocked_domains {
            sbc_put(&mut host_fields, domain, xj_s("127.0.0.1"));
        }
        for (domain, address) in &hosts {
            sbc_put(&mut host_fields, domain, xj_s(address));
        }
        fields.push(("hosts".to_string(), SbcVal::Obj(host_fields)));
    }
    let mut servers: Vec<SbcVal> = Vec::new();
    if xj_fake_dns_active(options) {
        servers.push(xj_s("fakedns"));
    }
    if xj_onion_fake_dns(options) {
        servers.push(xj_obj(vec![
            ("address", xj_s("fakedns")),
            ("domains", SbcVal::Arr(vec![xj_s(XJ_ONION_DOMAIN)])),
            ("skipFallback", xj_b(true)),
        ]));
    }
    for server in &options.server_dns {
        servers.push(xj_s(server));
    }
    servers.push(xj_s(&options.remote_dns));
    if xj_fake_dns_active(options) {
        servers.push(xj_obj(vec![
            ("address", xj_s(&options.remote_dns)),
            (
                "domains",
                SbcVal::Arr(vec![
                    xj_s("domain:msftconnecttest.com"),
                    xj_s("domain:msftncsi.com"),
                ]),
            ),
            ("skipFallback", xj_b(true)),
        ]));
    }
    if !split.proxy_domains.is_empty() {
        servers.push(xj_obj(vec![
            ("address", xj_s(&options.remote_dns)),
            ("domains", xj_strs(&split.proxy_domains)),
        ]));
    }
    for (tag, domains) in &split.domestic_servers {
        servers.push(xj_obj(vec![
            ("address", xj_s(&options.direct_dns)),
            ("domains", xj_strs(domains)),
            ("skipFallback", xj_b(true)),
            ("tag", xj_s(tag)),
        ]));
    }
    fields.push(("servers".to_string(), SbcVal::Arr(servers)));
    fields.push(("tag".to_string(), xj_s(XJ_TAG_DNS_MODULE)));
    fields.push((
        "queryStrategy".to_string(),
        xj_s(if options.prefer_ipv6 { "UseIP" } else { "UseIPv4" }),
    ));
    SbcVal::Obj(fields)
}

// ----- outbound builders -----

fn xj_sing_box_outbound(
    fragment: &str,
    carrier: Option<&str>,
    tag: &str,
    dialer_proxy: Option<&str>,
    tuning: &XjTuning,
) -> Option<SbcVal> {
    let tuned = xj_singbox_apply_tuning(&xj_singbox_drop_rejected_tls(fragment), tuning);
    let tuned = if xj_inside_tunnel(dialer_proxy) {
        xj_singbox_inside_tunnel(&tuned)
    } else {
        tuned
    };
    let parsed = xj_parse_lenient(&tuned)?;
    if parsed.as_obj().is_none() {
        // IllegalArgumentException -> None -> fallback.
        return None;
    }
    let mut settings: Vec<(&str, SbcVal)> = vec![("config", parsed.clone())];
    if let Some(carrier) = carrier.filter(|c| !sbc_is_blank(c)) {
        settings.push(("use", xj_s(carrier)));
    }
    settings.push(("viaXray", xj_b(true)));
    let mut fields: Vec<(&str, SbcVal)> = vec![
        ("tag", xj_s(tag)),
        ("protocol", xj_s("singbox")),
        ("settings", xj_obj(settings)),
    ];
    let sockopt = xj_singbox_dial_sockopt(&parsed, carrier);
    if dialer_proxy.is_some() || !sockopt.is_empty() {
        let mut sockopt_fields = sockopt;
        if let Some(dialer) = dialer_proxy {
            sbc_put(&mut sockopt_fields, "dialerProxy", xj_s(dialer));
        }
        fields.push((
            "streamSettings",
            xj_obj(vec![("sockopt", SbcVal::Obj(sockopt_fields))]),
        ));
    }
    Some(xj_obj(fields))
}

fn xj_server_outbound(
    s: &XjServer,
    options: &XjOptions,
    tag: &str,
    env: &XjEnv,
) -> Option<SbcVal> {
    if s.run_on_sing_box && xj_sb_can_run(s) {
        let carrier = xj_sb_tag_of(s);
        let fragment = xj_sb_fragment(s, &carrier, env)?;
        xj_sing_box_outbound(
            &fragment,
            Some(&carrier),
            tag,
            xj_entry_dialer(options),
            &options.sing_box,
        )
    } else {
        xj_proxy_outbound(s, options, tag, xj_entry_dialer(options))
    }
}

fn xj_awg_conf_name(key: &str) -> Option<&'static str> {
    Some(match key {
        "jc" => "Jc",
        "jmin" => "Jmin",
        "jmax" => "Jmax",
        "s1" => "S1",
        "s2" => "S2",
        "s3" => "S3",
        "s4" => "S4",
        "h1" => "H1",
        "h2" => "H2",
        "h3" => "H3",
        "h4" => "H4",
        "i1" => "I1",
        "i2" => "I2",
        "i3" => "I3",
        "i4" => "I4",
        "i5" => "I5",
        "header_protection_key" => "HeaderProtectionKey",
        "content_padding_addition" => "ContentPaddingAddition",
        "rekey_after_time" => "RekeyAfterTime",
        "rekey_timeout" => "RekeyTimeout",
        "reject_after_time" => "RejectAfterTime",
        "keepalive_timeout" => "KeepaliveTimeout",
        "max_handshake_attempts" => "MaxHandshakeAttempts",
        "random_trailers" => "RandomTrailers",
        "disable_cookies" => "DisableCookies",
        _ => return None,
    })
}

fn xj_proxy_outbound(
    s: &XjServer,
    options: &XjOptions,
    tag: &str,
    dialer_proxy: Option<&str>,
) -> Option<SbcVal> {
    let address = xj_dial_address(s, options);
    let mut settings: Vec<(String, SbcVal)> = Vec::new();
    match s.protocol {
        XjProtocol::Vless => {
            let mut user: Vec<(&str, SbcVal)> = vec![
                ("id", xj_s(&s.user_id)),
                (
                    "encryption",
                    xj_s(if sbc_is_blank(&s.encryption) {
                        "none"
                    } else {
                        &s.encryption
                    }),
                ),
                ("level", xj_i(8)),
            ];
            if let Some(flow) = s.flow.as_deref().map(xj_lower) {
                if XJ_ALLOWED_VLESS_FLOWS.contains(&flow.as_str()) {
                    user.push(("flow", xj_s(&flow)));
                }
            }
            settings.push((
                "vnext".to_string(),
                SbcVal::Arr(vec![xj_obj(vec![
                    ("address", xj_s(&address)),
                    ("port", xj_i(s.port)),
                    ("users", SbcVal::Arr(vec![xj_obj(user)])),
                ])]),
            ));
        }
        XjProtocol::Vmess => {
            settings.push((
                "vnext".to_string(),
                SbcVal::Arr(vec![xj_obj(vec![
                    ("address", xj_s(&address)),
                    ("port", xj_i(s.port)),
                    (
                        "users",
                        SbcVal::Arr(vec![xj_obj(vec![
                            ("id", xj_s(&s.user_id)),
                            ("alterId", xj_i(s.alter_id.unwrap_or(0))),
                            (
                                "security",
                                xj_s(if sbc_is_blank(&s.vmess_security) {
                                    "auto"
                                } else {
                                    &s.vmess_security
                                }),
                            ),
                            ("level", xj_i(8)),
                        ])]),
                    ),
                ])]),
            ));
        }
        XjProtocol::Trojan => {
            settings.push((
                "servers".to_string(),
                SbcVal::Arr(vec![xj_obj(vec![
                    ("address", xj_s(&address)),
                    ("password", xj_s(&s.user_id)),
                    ("port", xj_i(s.port)),
                    ("level", xj_i(8)),
                ])]),
            ));
        }
        XjProtocol::Shadowsocks => {
            settings.push((
                "servers".to_string(),
                SbcVal::Arr(vec![xj_obj(vec![
                    ("address", xj_s(&address)),
                    (
                        "method",
                        xj_s(xj_not_blank(&s.shadowsocks_method).unwrap_or("aes-256-gcm")),
                    ),
                    ("password", xj_s(&s.user_id)),
                    ("port", xj_i(s.port)),
                    ("level", xj_i(8)),
                ])]),
            ));
        }
        XjProtocol::Socks | XjProtocol::Http => {
            let mut server: Vec<(&str, SbcVal)> =
                vec![("address", xj_s(&address)), ("port", xj_i(s.port))];
            if !sbc_is_blank(&s.username) || !sbc_is_blank(&s.user_id) {
                server.push((
                    "users",
                    SbcVal::Arr(vec![xj_obj(vec![
                        ("user", xj_s(&s.username)),
                        ("pass", xj_s(&s.user_id)),
                        ("level", xj_i(8)),
                    ])]),
                ));
            }
            settings.push((
                "servers".to_string(),
                SbcVal::Arr(vec![xj_obj(server)]),
            ));
            if s.protocol == XjProtocol::Http {
                if let Some(headers) = xj_masque_headers(s.transport.headers.as_deref()) {
                    settings.push(("headers".to_string(), headers));
                }
            }
        }
        XjProtocol::Wireguard | XjProtocol::Amneziawg => {
            settings.push(("secretKey".to_string(), xj_s(&s.secret_key)));
            let addresses = if s.local_addresses.is_empty() {
                vec!["172.16.0.2/32".to_string()]
            } else {
                s.local_addresses.clone()
            };
            settings.push(("address".to_string(), xj_strs(&addresses)));
            let mtu = s.wireguard_mtu.unwrap_or(XJ_DEFAULT_WIREGUARD_MTU);
            settings.push((
                "mtu".to_string(),
                xj_i(if xj_inside_tunnel(dialer_proxy) {
                    mtu.min(XJ_DEFAULT_WIREGUARD_MTU)
                } else {
                    mtu
                }),
            ));
            if let Some(bytes) = xj_not_blank(&s.reserved)
                .and_then(xj_sb_reserved_of)
                .filter(|bytes| bytes.iter().any(|b| *b != 0))
            {
                settings.push((
                    "reserved".to_string(),
                    SbcVal::Arr(bytes.iter().map(|b| xj_i(*b)).collect()),
                ));
            }
            let mut peer: Vec<(&str, SbcVal)> =
                vec![("publicKey", xj_s(&s.peer_public_key))];
            if let Some(psk) = xj_not_blank(&s.pre_shared_key) {
                peer.push(("preSharedKey", xj_s(psk)));
            }
            let endpoint_host = if address.contains(':') && !address.starts_with('[') {
                format!("[{address}]")
            } else {
                address.clone()
            };
            peer.push((
                "endpoint",
                xj_s(&format!("{endpoint_host}:{}", s.port)),
            ));
            if let Some(keepalive) = s.wireguard_keepalive {
                peer.push(("keepAlive", xj_i(keepalive)));
            }
            let allowed = if s.allowed_ips.is_empty() {
                vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
            } else {
                s.allowed_ips.clone()
            };
            peer.push(("allowedIPs", xj_strs(&allowed)));
            settings.push((
                "peers".to_string(),
                SbcVal::Arr(vec![xj_obj(peer)]),
            ));
            let wg_dns: Vec<String> = s
                .dns_servers
                .iter()
                .filter_map(|entry| xj_dns_server_address(entry))
                .filter(|entry| !entry.contains("://"))
                .collect();
            if !wg_dns.is_empty() {
                settings.push(("remoteDNS".to_string(), xj_strs(&wg_dns)));
            }
            if !s.awg_entries.is_empty() {
                let mut awg_fields: Vec<(String, SbcVal)> = Vec::new();
                for (key, value) in &s.awg_entries {
                    let name = xj_awg_conf_name(key).unwrap_or(key.as_str());
                    sbc_put(&mut awg_fields, name, xj_s(value));
                }
                settings.push(("awg".to_string(), SbcVal::Obj(awg_fields)));
            }
        }
        XjProtocol::Hysteria => {
            settings.push(("address".to_string(), xj_s(&address)));
            settings.push(("port".to_string(), xj_i(s.port)));
            settings.push(("version".to_string(), xj_i(2)));
        }
        XjProtocol::Masque => {
            settings.push(("address".to_string(), xj_s(&address)));
            settings.push(("port".to_string(), xj_i(s.port)));
            let dns: Vec<String> = s
                .dns_servers
                .iter()
                .filter_map(|entry| xj_dns_server_address(entry))
                .filter(|entry| !entry.contains("://"))
                .collect();
            if !dns.is_empty() {
                settings.push(("remoteDNS".to_string(), xj_strs(&dns)));
            }
        }
    }
    let mut fields: Vec<(String, SbcVal)> = vec![
        ("tag".to_string(), xj_s(tag)),
        ("protocol".to_string(), xj_s(s.protocol.id())),
        ("settings".to_string(), SbcVal::Obj(settings)),
    ];
    if s.protocol.supports_transport()
        || matches!(s.protocol, XjProtocol::Socks | XjProtocol::Http)
    {
        fields.push((
            "streamSettings".to_string(),
            xj_stream_settings(s, options, dialer_proxy),
        ));
        let xdrive = s.transport.network.eq_ignore_ascii_case("xdrive");
        if tag == "proxy" || xdrive {
            fields.push((
                "mux".to_string(),
                xj_obj(vec![
                    (
                        "enabled",
                        xj_b(xdrive || (options.mux_enabled && s.protocol.supports_mux())),
                    ),
                    (
                        "concurrency",
                        xj_i(if xdrive {
                            options.mux_concurrency.max(1)
                        } else {
                            options.mux_concurrency
                        }),
                    ),
                    (
                        "xudpConcurrency",
                        xj_i(if xdrive {
                            options.mux_xudp_concurrency.max(1)
                        } else {
                            options.mux_xudp_concurrency
                        }),
                    ),
                    (
                        "xudpProxyUDP443",
                        xj_s(if xdrive && options.mux_xudp_quic == "skip" {
                            "reject"
                        } else {
                            &options.mux_xudp_quic
                        }),
                    ),
                ]),
            ));
        }
    } else if s.protocol == XjProtocol::Hysteria {
        fields.push((
            "streamSettings".to_string(),
            xj_apply_final_mask(
                xj_hysteria_stream_settings(s, options, dialer_proxy),
                s.transport.final_mask.as_deref(),
            ),
        ));
    } else if s.protocol == XjProtocol::Masque {
        fields.push((
            "streamSettings".to_string(),
            xj_apply_final_mask(
                xj_masque_stream_settings(s, options, dialer_proxy),
                s.transport.final_mask.as_deref(),
            ),
        ));
    } else if s.protocol.is_wireguard_family() {
        let mut stream_fields: Vec<(String, SbcVal)> = Vec::new();
        if let Some((key, sockopt)) = xj_sockopt(s, options, dialer_proxy) {
            stream_fields.push((key.to_string(), sockopt));
        }
        let stream = xj_apply_final_mask(
            SbcVal::Obj(stream_fields),
            s.transport.final_mask.as_deref(),
        );
        if stream.as_obj().map(|f| !f.is_empty()).unwrap_or(false) {
            fields.push(("streamSettings".to_string(), stream));
        }
    }
    Some(SbcVal::Obj(fields))
}

fn xj_tls_settings_of(
    s: &XjServer,
    server_name: Option<&str>,
    options: &XjOptions,
    alpn_override: Option<Vec<String>>,
    fingerprint: bool,
) -> SbcVal {
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    if let Some(name) = server_name {
        fields.push(("serverName".to_string(), xj_s(name)));
    }
    if fingerprint {
        if let Some(fp) = s
            .tls
            .fingerprint
            .as_deref()
            .map(xj_lower)
            .filter(|fp| {
                fp == "unsafe"
                    || XJ_PRESET_FINGERPRINTS.contains(&fp.as_str())
                    || fp.starts_with("hello")
            })
        {
            fields.push(("fingerprint".to_string(), xj_s(&fp)));
        }
    }
    let pinned = xj_not_blank(&s.pinned_cert_sha256);
    if let Some(pinned) = pinned {
        fields.push(("pinnedPeerCertSha256".to_string(), xj_s(pinned)));
    }
    let vcn = xj_not_blank(&s.tls.verify_peer_cert_by_name);
    if let Some(vcn) = vcn {
        fields.push(("verifyPeerCertByName".to_string(), xj_s(vcn)));
    } else if pinned.is_none() && s.tls.allow_insecure {
        if let Some(name) = server_name {
            fields.push(("verifyPeerCertByName".to_string(), xj_s(name)));
        }
    }
    if let Some(suites) = xj_not_blank(&s.tls.cipher_suites) {
        fields.push(("cipherSuites".to_string(), xj_s(suites)));
    }
    let alpn = alpn_override.or_else(|| {
        s.tls.alpn.as_deref().map(|raw| {
            raw.split(',')
                .map(|p| xj_trim(p).to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
        })
    });
    if let Some(alpn) = alpn.filter(|alpn| !alpn.is_empty()) {
        fields.push(("alpn".to_string(), xj_strs(&alpn)));
    }
    if let Some(ech) = xj_not_blank(&s.tls.ech_config_list) {
        fields.push(("echConfigList".to_string(), xj_s(ech)));
    }
    if options.use_system_ca {
        fields.push(("useSystemCA".to_string(), xj_b(true)));
    }
    SbcVal::Obj(fields)
}

fn xj_hysteria_stream_settings(
    s: &XjServer,
    options: &XjOptions,
    dialer_proxy: Option<&str>,
) -> SbcVal {
    let mut fields: Vec<(String, SbcVal)> = vec![
        ("network".to_string(), xj_s("hysteria")),
        ("security".to_string(), xj_s("tls")),
    ];
    let alpn: Vec<String> = s
        .tls
        .alpn
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(|p| xj_trim(p).to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|parts| !parts.is_empty())
        .unwrap_or_else(|| vec!["h3".to_string()]);
    fields.push((
        "tlsSettings".to_string(),
        xj_tls_settings_of(
            s,
            xj_not_blank(&s.tls.sni),
            options,
            Some(alpn),
            false,
        ),
    ));
    let mut hysteria: Vec<(&str, SbcVal)> = vec![("version", xj_i(2))];
    let auth = if sbc_is_blank(&s.secret_key) {
        s.user_id.as_str()
    } else {
        s.secret_key.as_str()
    };
    if !sbc_is_blank(auth) {
        hysteria.push(("auth", xj_s(auth)));
    }
    fields.push(("hysteriaSettings".to_string(), xj_obj(hysteria)));
    let obfs = xj_not_blank(&s.obfs_password);
    let hop = xj_not_blank(&s.port_hopping);
    let up = xj_not_blank(&s.bandwidth_up);
    let down = xj_not_blank(&s.bandwidth_down);
    if obfs.is_some() || hop.is_some() || up.is_some() || down.is_some() {
        let mut finalmask: Vec<(String, SbcVal)> = Vec::new();
        if obfs.is_some() || hop.is_some() {
            let mut udp: Vec<SbcVal> = Vec::new();
            if let Some(obfs) = obfs {
                udp.push(xj_obj(vec![
                    ("type", xj_s("salamander")),
                    (
                        "settings",
                        xj_obj(vec![("password", xj_s(obfs))]),
                    ),
                ]));
            }
            if let Some(hop) = hop {
                udp.push(xj_obj(vec![
                    ("type", xj_s("udphop")),
                    (
                        "settings",
                        xj_obj(vec![
                            ("mode", xj_s("intervalLocal,intervalRemote")),
                            (
                                "interval",
                                xj_s(&xj_hop_interval_of(s.hop_interval.as_deref())),
                            ),
                            (
                                "remotePorts",
                                xj_s(&hop.replace(':', "-").replace(' ', "")),
                            ),
                        ]),
                    ),
                ]));
            }
            finalmask.push(("udp".to_string(), SbcVal::Arr(udp)));
        }
        if up.is_some() || down.is_some() {
            let mut quic: Vec<(&str, SbcVal)> = vec![("congestion", xj_s("brutal"))];
            if let Some(up) = up {
                quic.push((
                    "brutalUp",
                    xj_s(&if up.bytes().all(|b| b.is_ascii_digit()) {
                        format!("{up}mbps")
                    } else {
                        up.to_string()
                    }),
                ));
            }
            if let Some(down) = down {
                quic.push((
                    "brutalDown",
                    xj_s(&if down.bytes().all(|b| b.is_ascii_digit()) {
                        format!("{down}mbps")
                    } else {
                        down.to_string()
                    }),
                ));
            }
            finalmask.push(("quicParams".to_string(), xj_obj(quic)));
        }
        fields.push(("finalmask".to_string(), SbcVal::Obj(finalmask)));
    }
    if let Some((key, sockopt)) = xj_sockopt(s, options, dialer_proxy) {
        fields.push((key.to_string(), sockopt));
    }
    SbcVal::Obj(fields)
}

fn xj_masque_stream_settings(
    s: &XjServer,
    options: &XjOptions,
    dialer_proxy: Option<&str>,
) -> SbcVal {
    let mut fields: Vec<(String, SbcVal)> = vec![
        ("network".to_string(), xj_s("masque")),
        ("security".to_string(), xj_s("tls")),
    ];
    let alpn = s
        .tls
        .alpn
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(|p| xj_trim(p).to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
        })
        .and_then(|parts| parts.into_iter().find(|a| a == "h3" || a == "h2"))
        .unwrap_or_else(|| "h3".to_string());
    let sni = xj_not_blank(&s.tls.sni)
        .map(|v| v.to_string())
        .or_else(|| {
            if s.is_warp() {
                Some(XJ_WARP_MASQUE_SNI.to_string())
            } else {
                xj_not_blank(&s.transport.host).map(|v| v.to_string())
            }
        });
    fields.push((
        "tlsSettings".to_string(),
        xj_tls_settings_of(
            s,
            sni.as_deref(),
            options,
            Some(vec![alpn.clone()]),
            alpn == "h2",
        ),
    ));
    let mut masque: Vec<(String, SbcVal)> = Vec::new();
    if let Some(extra) = xj_parse_strict(s.transport.xhttp_extra.as_deref().unwrap_or(""), false) {
        if extra.as_obj().is_some() {
            for (key, value) in xj_fields(&extra) {
                if !XJ_MASQUE_TYPED_KEYS.contains(&key.as_str()) {
                    sbc_put(&mut masque, &key, value);
                }
            }
        }
    }
    if let Some(host) = xj_not_blank(&s.transport.host) {
        sbc_put(&mut masque, "host", xj_s(host));
    }
    if let Some(path) = xj_not_blank(&s.transport.path) {
        sbc_put(&mut masque, "path", xj_s(path));
    }
    if let Some(headers) = xj_masque_headers(s.transport.headers.as_deref()) {
        sbc_put(&mut masque, "headers", headers);
    }
    if s.is_warp() {
        let mut warp: Vec<(&str, SbcVal)> =
            vec![("privateKey", xj_s(xj_trim(&s.secret_key)))];
        if !sbc_is_blank(&s.peer_public_key) {
            warp.push(("publicKey", xj_s(xj_trim(&s.peer_public_key))));
        }
        let addresses: Vec<String> = s
            .local_addresses
            .iter()
            .map(|a| xj_trim(a).to_string())
            .collect();
        warp.push(("address", xj_strs(&addresses)));
        sbc_put(&mut masque, "warp", xj_obj(warp));
    } else {
        if !sbc_is_blank(&s.username) {
            sbc_put(&mut masque, "user", xj_s(&s.username));
        }
        if !sbc_is_blank(&s.user_id) {
            sbc_put(&mut masque, "pass", xj_s(&s.user_id));
        }
    }
    fields.push(("masqueSettings".to_string(), SbcVal::Obj(masque)));
    if let Some((key, sockopt)) = xj_sockopt(s, options, dialer_proxy) {
        fields.push((key.to_string(), sockopt));
    }
    SbcVal::Obj(fields)
}

fn xj_apply_final_mask(stream: SbcVal, raw: Option<&str>) -> SbcVal {
    let user = match xj_final_mask_of(raw) {
        Some(user) => user,
        None => return stream,
    };
    let merged = xj_merge_final_mask(stream.get("finalmask"), &user);
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(&stream) {
        if key != "finalmask" {
            sbc_put(&mut fields, &key, value);
        }
    }
    sbc_put(&mut fields, "finalmask", merged);
    SbcVal::Obj(fields)
}

fn xj_stream_settings(
    s: &XjServer,
    options: &XjOptions,
    dialer_proxy: Option<&str>,
) -> SbcVal {
    xj_apply_final_mask(
        xj_stream_settings_base(s, options, dialer_proxy),
        s.transport.final_mask.as_deref(),
    )
}

fn xj_stream_settings_base(
    s: &XjServer,
    options: &XjOptions,
    dialer_proxy: Option<&str>,
) -> SbcVal {
    let t = &s.transport;
    let net = xj_lower(&t.network);
    let host_header = xj_not_blank(&t.host);
    let path = xj_not_blank(&t.path).unwrap_or("/");
    let mut fields: Vec<(String, SbcVal)> = vec![("network".to_string(), xj_s(&net))];
    match net.as_str() {
        "tcp" | "raw" => {
            let header = if t.header_type.as_deref() == Some("http") {
                let paths: Vec<String> =
                    path.split(',').map(|p| p.to_string()).collect();
                let hosts: Vec<String> = host_header
                    .unwrap_or("")
                    .split(',')
                    .map(|h| h.to_string())
                    .collect();
                xj_obj(vec![
                    ("type", xj_s("http")),
                    (
                        "request",
                        xj_obj(vec![
                            ("path", xj_strs(&paths)),
                            (
                                "headers",
                                xj_obj(vec![("Host", xj_strs(&hosts))]),
                            ),
                        ]),
                    ),
                ])
            } else {
                xj_obj(vec![("type", xj_s("none"))])
            };
            fields.push((
                if net == "raw" { "rawSettings" } else { "tcpSettings" }.to_string(),
                xj_obj(vec![("header", header)]),
            ));
        }
        "kcp" | "mkcp" => {
            fields.push((
                "kcpSettings".to_string(),
                xj_obj(vec![
                    ("mtu", xj_i(t.kcp_mtu.unwrap_or(1350))),
                    ("tti", xj_i(t.kcp_tti.unwrap_or(50))),
                    ("uplinkCapacity", xj_i(12)),
                    ("downlinkCapacity", xj_i(100)),
                ]),
            ));
        }
        "ws" | "websocket" => {
            let mut ws: Vec<(&str, SbcVal)> = vec![("path", xj_s(path))];
            if let Some(host) = host_header {
                ws.push(("host", xj_s(host)));
            }
            fields.push(("wsSettings".to_string(), xj_obj(ws)));
        }
        "httpupgrade" => {
            let mut upgrade: Vec<(&str, SbcVal)> = vec![("path", xj_s(path))];
            if let Some(host) = host_header {
                upgrade.push(("host", xj_s(host)));
            }
            fields.push(("httpupgradeSettings".to_string(), xj_obj(upgrade)));
        }
        "xhttp" | "splithttp" => {
            let mut xhttp: Vec<(String, SbcVal)> = vec![
                ("path".to_string(), xj_s(path)),
            ];
            if let Some(host) = host_header {
                xhttp.push(("host".to_string(), xj_s(host)));
            }
            xhttp.push((
                "mode".to_string(),
                xj_s(xj_not_blank(&t.mode).unwrap_or("auto")),
            ));
            if let Some(raw) = xj_not_blank(&t.xhttp_extra) {
                if let Some(extra) = xj_parse_strict(raw, false) {
                    if extra.as_obj().is_some() {
                        xhttp.push(("extra".to_string(), extra));
                    }
                }
            }
            fields.push(("xhttpSettings".to_string(), SbcVal::Obj(xhttp)));
        }
        "grpc" => {
            let mut grpc: Vec<(String, SbcVal)> = vec![
                (
                    "serviceName".to_string(),
                    xj_s(t.service_name.as_deref().unwrap_or("")),
                ),
                (
                    "multiMode".to_string(),
                    xj_b(t.mode.as_deref() == Some("multi")),
                ),
            ];
            if let Some(authority) = t.authority.as_deref().or(host_header) {
                grpc.push(("authority".to_string(), xj_s(authority)));
            }
            fields.push(("grpcSettings".to_string(), SbcVal::Obj(grpc)));
        }
        "xdrive" => {
            let settings = xj_parse_strict(t.xdrive_settings.as_deref().unwrap_or(""), false)
                .filter(|v| v.as_obj().is_some())
                .unwrap_or_else(|| SbcVal::Obj(Vec::new()));
            fields.push(("xdriveSettings".to_string(), settings));
        }
        _ => {}
    }
    if net == "kcp" || net == "mkcp" {
        let header = xj_not_blank(&t.header_type).filter(|h| *h != "none");
        let seed = xj_not_blank(&t.seed);
        let mut udp: Vec<SbcVal> = Vec::new();
        let mut first: Vec<(&str, SbcVal)> = vec![("type", xj_s("mkcp-legacy"))];
        if let Some(seed) = seed {
            first.push((
                "settings",
                xj_obj(vec![("value", xj_s(seed))]),
            ));
        }
        udp.push(xj_obj(first));
        if let Some(header) = header {
            let mut mask_settings: Vec<(&str, SbcVal)> = vec![(
                "header",
                xj_s(if header == "wechat-video" { "wechat" } else { header }),
            )];
            if header == "dns" {
                if let Some(host) = host_header {
                    mask_settings.push(("value", xj_s(host)));
                }
            }
            udp.push(xj_obj(vec![
                ("type", xj_s("mkcp-legacy")),
                ("settings", xj_obj(mask_settings)),
            ]));
        }
        fields.push((
            "finalmask".to_string(),
            xj_obj(vec![("udp", SbcVal::Arr(udp))]),
        ));
    }
    let sec = xj_lower(&s.tls.security);
    if sec == "tls" || sec == "reality" {
        fields.push(("security".to_string(), xj_s(&sec)));
        let server_name = xj_not_blank(&s.tls.sni)
            .map(|v| v.to_string())
            .or_else(|| {
                host_header
                    .and_then(|host| host.split(',').next())
                    .filter(|h| !sbc_is_blank(h))
                    .map(|h| h.to_string())
            });
        let fingerprint = s.tls.fingerprint.as_deref().map(xj_lower).filter(|fp| {
            if sec == "reality" {
                fp != "unsafe"
                    && fp != "hellogolang"
                    && (XJ_PRESET_FINGERPRINTS.contains(&fp.as_str())
                        || fp.starts_with("hello"))
            } else {
                fp == "unsafe"
                    || XJ_PRESET_FINGERPRINTS.contains(&fp.as_str())
                    || fp.starts_with("hello")
            }
        });
        let pinned = xj_not_blank(&s.pinned_cert_sha256);
        let mut settings: Vec<(String, SbcVal)> = Vec::new();
        if let Some(name) = &server_name {
            settings.push(("serverName".to_string(), xj_s(name)));
        }
        if let Some(fp) = fingerprint {
            settings.push(("fingerprint".to_string(), xj_s(&fp)));
        }
        if sec == "tls" {
            if let Some(pinned) = pinned {
                settings.push(("pinnedPeerCertSha256".to_string(), xj_s(pinned)));
            }
            let vcn = xj_not_blank(&s.tls.verify_peer_cert_by_name);
            if let Some(vcn) = vcn {
                settings.push(("verifyPeerCertByName".to_string(), xj_s(vcn)));
            } else if pinned.is_none() && s.tls.allow_insecure {
                if let Some(name) = &server_name {
                    settings.push(("verifyPeerCertByName".to_string(), xj_s(name)));
                }
            }
            if let Some(suites) = xj_not_blank(&s.tls.cipher_suites) {
                settings.push(("cipherSuites".to_string(), xj_s(suites)));
            }
            if let Some(alpn) = xj_not_blank(&s.tls.alpn) {
                let parts: Vec<String> = alpn
                    .split(',')
                    .map(|p| xj_trim(p).to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                settings.push(("alpn".to_string(), xj_strs(&parts)));
            }
            if let Some(ech) = xj_not_blank(&s.tls.ech_config_list) {
                settings.push(("echConfigList".to_string(), xj_s(ech)));
            }
            if options.use_system_ca {
                settings.push(("useSystemCA".to_string(), xj_b(true)));
            }
        } else {
            if let Some(public_key) = xj_not_blank(&s.tls.public_key) {
                settings.push(("publicKey".to_string(), xj_s(public_key)));
            }
            if let Some(short_id) = xj_not_blank(&s.tls.short_id) {
                settings.push(("shortId".to_string(), xj_s(short_id)));
            }
            if let Some(spider_x) = xj_not_blank(&s.tls.spider_x) {
                settings.push(("spiderX".to_string(), xj_s(spider_x)));
            }
            if let Some(mldsa) = xj_not_blank(&s.tls.mldsa65_verify) {
                settings.push(("mldsa65Verify".to_string(), xj_s(mldsa)));
            }
        }
        fields.push((
            if sec == "reality" {
                "realitySettings"
            } else {
                "tlsSettings"
            }
            .to_string(),
            SbcVal::Obj(settings),
        ));
    }
    if let Some((key, sockopt)) = xj_sockopt(s, options, dialer_proxy) {
        fields.push((key.to_string(), sockopt));
    }
    SbcVal::Obj(fields)
}

// ----- assemble + entry points -----

struct XjGroupBuild {
    outbounds: Vec<SbcVal>,
    tags: Vec<(String, String)>,
    skipped: Vec<String>,
}

fn xj_auto_select_group(
    group_tag: &str,
    member_tag: &dyn Fn(usize) -> String,
    members: &[XjMember],
    tuning: &XjAutoTuning,
    options: &XjOptions,
    _env: &XjEnv,
) -> XjGroupBuild {
    let mut member_outbounds: Vec<SbcVal> = Vec::new();
    let mut tags: Vec<(String, String)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for member in members {
        let tag = member_tag(tags.len());
        // runCatching { ... }.getOrNull(): any throw skips the member.
        let lifted: Option<Vec<SbcVal>> = match member {
            XjMember::Server(_, server) => {
                if !xj_core_can_build(server) {
                    None
                } else {
                    xj_proxy_outbound(server, options, &tag, xj_entry_dialer(options))
                        .map(|outbound| vec![outbound])
                }
            }
            XjMember::Custom(_, raw_json) => {
                xj_lift_custom_outbounds(raw_json, &tag).unwrap_or(None)
            }
            XjMember::SingBox(_, fragment, carrier) => xj_sing_box_outbound(
                fragment,
                carrier.as_deref(),
                &tag,
                xj_entry_dialer(options),
                &options.sing_box,
            )
            .map(|outbound| vec![outbound]),
        };
        match lifted {
            Some(lifted) if !lifted.is_empty() => {
                member_outbounds.extend(lifted);
                tags.push((tag, member.profile_id().to_string()));
            }
            _ => skipped.push(member.profile_id().to_string()),
        }
    }
    if tags.is_empty() {
        return XjGroupBuild {
            outbounds: Vec::new(),
            tags,
            skipped,
        };
    }
    let initial_tag = tuning.initial_profile_id.as_ref().and_then(|id| {
        tags.iter()
            .find(|(_, profile_id)| profile_id == id)
            .map(|(tag, _)| tag.clone())
    });
    let probe = if sbc_is_blank(&tuning.probe_url) {
        "https://www.gstatic.com/generate_204"
    } else {
        tuning.probe_url.as_str()
    };
    let mut settings: Vec<(String, SbcVal)> = vec![(
        "outbounds".to_string(),
        xj_strs(&tags.iter().map(|(tag, _)| tag.clone()).collect::<Vec<_>>()),
    )];
    settings.push(("probeURL".to_string(), xj_s(probe)));
    if probe != "https://cp.cloudflare.com/generate_204" {
        settings.push((
            "fallbackProbeURL".to_string(),
            xj_s("https://cp.cloudflare.com/generate_204"),
        ));
    }
    settings.push((
        "probeTimeout".to_string(),
        xj_s(&format!("{}s", tuning.probe_timeout_sec.clamp(2, 20))),
    ));
    settings.push((
        "activeInterval".to_string(),
        xj_s(&format!("{}s", tuning.active_interval_sec.clamp(10, 600))),
    ));
    settings.push((
        "sweepInterval".to_string(),
        xj_s(&format!("{}m", tuning.sweep_interval_min.clamp(1, 120))),
    ));
    settings.push((
        "switchRatio".to_string(),
        SbcVal::Raw(sbc_java_double(
            tuning.switch_margin_percent.clamp(5, 90) as f64 / 100.0,
        )),
    ));
    settings.push(("retry".to_string(), xj_b(tuning.retry)));
    if let Some(initial) = initial_tag {
        settings.push(("initial".to_string(), xj_s(&initial)));
    }
    let group = xj_obj(vec![
        ("tag", xj_s(group_tag)),
        ("protocol", xj_s("autoselect")),
        ("settings", SbcVal::Obj(settings)),
    ]);
    let mut outbounds = vec![group];
    outbounds.extend(member_outbounds);
    XjGroupBuild {
        outbounds,
        tags,
        skipped,
    }
}

fn xj_assemble(
    socks_port: i32,
    options: &XjOptions,
    for_speedtest: bool,
    proxy_outbounds: Vec<SbcVal>,
    env: &XjEnv,
) -> Option<String> {
    let mut named_outbounds: Vec<(String, XjServer)> = Vec::new();
    if !for_speedtest {
        for (rule_tag, server) in &options.rule_outbounds {
            if xj_core_can_build(server) {
                xj_map_put(
                    &mut named_outbounds,
                    xj_emitted_tag_for(rule_tag),
                    server.clone(),
                );
            }
        }
    }
    let mut group_outbounds: Vec<(String, Vec<SbcVal>)> = Vec::new();
    if !for_speedtest {
        for (rule_tag, group) in &options.rule_groups {
            let tag = xj_emitted_tag_for(rule_tag);
            let mut tuning = options.rule_group_tuning.clone();
            tuning.initial_profile_id = group.initial_profile_id.clone();
            let member_prefix = tag.clone();
            let built = xj_auto_select_group(
                &tag,
                &move |i| format!("{member_prefix}@{i}"),
                &group.members,
                &tuning,
                options,
                env,
            );
            if !built.outbounds.is_empty() {
                xj_map_put(&mut group_outbounds, tag, built.outbounds);
            }
        }
    }
    let resolve_outbound_tag = |rule_tag: &str| -> String {
        if XJ_BUILTIN_OUTBOUND_TAGS.contains(&rule_tag) {
            rule_tag.to_string()
        } else if named_outbounds
            .iter()
            .any(|(tag, _)| *tag == xj_emitted_tag_for(rule_tag))
        {
            xj_emitted_tag_for(rule_tag)
        } else if group_outbounds
            .iter()
            .any(|(tag, _)| *tag == xj_emitted_tag_for(rule_tag))
        {
            xj_emitted_tag_for(rule_tag)
        } else {
            "proxy".to_string()
        }
    };
    let mut server_outbounds: Vec<SbcVal> = proxy_outbounds;
    for (tag, server) in &named_outbounds {
        server_outbounds.push(xj_server_outbound(server, options, tag, env)?);
    }
    for (_, outbounds) in &group_outbounds {
        server_outbounds.extend(outbounds.iter().cloned());
    }
    let endpoint_hosts = xj_endpoint_hosts(&server_outbounds);
    let mut config: Vec<(String, SbcVal)> = Vec::new();
    config.push((
        "log".to_string(),
        xj_obj(vec![
            ("logLevel", xj_s(&options.log_level)),
            (
                "access",
                xj_s(if options.log_level == "debug" || options.log_level == "info" {
                    ""
                } else {
                    "none"
                }),
            ),
        ]),
    ));
    if !for_speedtest {
        let mut inbounds = vec![xj_socks_inbound(socks_port, options)];
        if options.append_http_proxy {
            inbounds.push(xj_http_inbound(socks_port.wrapping_add(1)));
        }
        inbounds.extend(xj_lan_inbounds(options, None));
        config.push(("inbounds".to_string(), SbcVal::Arr(inbounds)));
    } else {
        config.push(("inbounds".to_string(), SbcVal::Arr(Vec::new())));
    }
    if !for_speedtest && (xj_fake_dns_active(options) || xj_onion_fake_dns(options)) {
        config.push((
            "fakedns".to_string(),
            SbcVal::Arr(vec![xj_obj(vec![
                ("ipPool", xj_s("198.18.0.0/15")),
                ("poolSize", xj_i(65535)),
            ])]),
        ));
    }
    let mut outbounds = server_outbounds;
    outbounds.push(xj_direct_outbound());
    outbounds.push(xj_block_outbound());
    if !for_speedtest && xj_local_dns_active(options) {
        outbounds.push(xj_dns_outbound());
    }
    if options.fragment_enabled && options.dialer_socks_port.is_none() {
        outbounds.push(xj_fragment_outbound(options));
    }
    if let Some(dialer_port) = options.dialer_socks_port {
        outbounds.push(xj_auth_socks_outbound(XJ_CHAIN_OUT_TAG, dialer_port, env)?);
    }
    config.push(("outbounds".to_string(), SbcVal::Arr(outbounds)));
    let geo = options.geo_assets_available;
    let rules = if for_speedtest {
        Vec::new()
    } else {
        xj_effective_rules(
            &options.rulesets,
            geo,
            options.network_type.as_deref(),
            options.geo_codes.as_ref(),
        )
    };
    let dns_split = if for_speedtest {
        XjDnsSplit {
            domestic_servers: Vec::new(),
            proxy_domains: Vec::new(),
            blocked_domains: Vec::new(),
            enabled: false,
        }
    } else {
        xj_dns_split(&rules, options, &endpoint_hosts)
    };
    if !for_speedtest {
        config.push(("dns".to_string(), xj_dns(options, &dns_split)));
    }
    let mut routing_rules: Vec<SbcVal> = Vec::new();
    if !for_speedtest {
        if options.tun_traffic && !options.carrier {
            routing_rules.extend(xj_tun_noise_rules(XJ_TAG_SOCKS_IN));
        }
        if options.block_dot_port_853 && !options.carrier {
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("network", xj_s("tcp")),
                ("port", xj_s("853")),
                ("outboundTag", xj_s("block")),
            ]));
        }
        if xj_local_dns_active(options) {
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                (
                    "inboundTag",
                    SbcVal::Arr(vec![xj_s(XJ_TAG_SOCKS_IN)]),
                ),
                ("port", xj_s("53")),
                ("outboundTag", xj_s(XJ_TAG_DNS_OUT)),
            ]));
        }
        routing_rules.extend(xj_dns_routing_rules(&dns_split));
        if options.engine_front.map(|(_, onion)| onion).unwrap_or(false) {
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("outboundTag", xj_s("proxy")),
                ("domain", SbcVal::Arr(vec![xj_s(XJ_ONION_DOMAIN)])),
            ]));
        }
        if !options.rulesets.is_empty() {
            for rule in &rules {
                let mut fields: Vec<(String, SbcVal)> = vec![
                    ("type".to_string(), xj_s("field")),
                    (
                        "outboundTag".to_string(),
                        xj_s(&resolve_outbound_tag(&rule.outbound_tag)),
                    ),
                ];
                if !rule.domains.is_empty() {
                    fields.push(("domain".to_string(), xj_strs(&rule.domains)));
                }
                if !rule.ips.is_empty() {
                    fields.push(("ip".to_string(), xj_strs(&rule.ips)));
                }
                if !sbc_is_blank(&rule.port) {
                    fields.push(("port".to_string(), xj_s(&rule.port)));
                }
                if !sbc_is_blank(&rule.network) {
                    fields.push(("network".to_string(), xj_s(&rule.network)));
                }
                if !rule.protocol.is_empty() {
                    fields.push(("protocol".to_string(), xj_strs(&rule.protocol)));
                }
                routing_rules.push(SbcVal::Obj(fields));
            }
        } else {
            routing_rules.extend(xj_custom_rule(
                &options.custom_block_rules,
                "block",
                geo,
                options.geo_codes.as_ref(),
            ));
            routing_rules.extend(xj_custom_rule(
                &options.custom_direct_rules,
                "direct",
                geo,
                options.geo_codes.as_ref(),
            ));
            routing_rules.extend(xj_custom_rule(
                &options.custom_proxy_rules,
                "proxy",
                geo,
                options.geo_codes.as_ref(),
            ));
        }
        if options.block_ads && xj_geo_site(options, "category-ads-all") {
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("outboundTag", xj_s("block")),
                (
                    "domain",
                    SbcVal::Arr(vec![xj_s("geosite:category-ads-all")]),
                ),
            ]));
        }
        if options.bypass_lan {
            let ips: Vec<String> = if xj_geo_ip(options, "private") {
                vec!["geoip:private".to_string()]
            } else {
                XJ_PRIVATE_RANGES.iter().map(|r| r.to_string()).collect()
            };
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("outboundTag", xj_s("direct")),
                ("ip", xj_strs(&ips)),
            ]));
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("outboundTag", xj_s("direct")),
                ("domain", xj_strs(&xj_lan_domains(options))),
            ]));
        }
        if options.bypass_iran && xj_geo_ip(options, "ir") {
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("outboundTag", xj_s("direct")),
                ("ip", SbcVal::Arr(vec![xj_s("geoip:ir")])),
            ]));
        }
        if options.bypass_iran && xj_geo_site(options, "category-ir") {
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("outboundTag", xj_s("direct")),
                (
                    "domain",
                    SbcVal::Arr(vec![xj_s("geosite:category-ir")]),
                ),
            ]));
        }
        if options.engine_front.is_some() {
            routing_rules.push(xj_obj(vec![
                ("type", xj_s("field")),
                ("network", xj_s("udp")),
                ("outboundTag", xj_s("block")),
            ]));
        }
    }
    config.push((
        "routing".to_string(),
        xj_obj(vec![
            ("domainStrategy", xj_s(&options.domain_strategy)),
            ("rules", SbcVal::Arr(routing_rules)),
        ]),
    ));
    if !for_speedtest {
        config.push((
            "policy".to_string(),
            xj_stats_policy(options.engine_front.is_some()),
        ));
        config.push(("stats".to_string(), SbcVal::Obj(Vec::new())));
    }
    Some(sbc_encode(&SbcVal::Obj(config)))
}

fn xj_build(
    server: &XjServer,
    socks_port: i32,
    options: &XjOptions,
    for_speedtest: bool,
    env: &XjEnv,
) -> Option<String> {
    let net = xj_lower(&server.transport.network);
    if XJ_REMOVED_NETWORKS.contains(&net.as_str()) {
        // UnsupportedTransportException -> None -> fallback.
        return None;
    }
    let config_dns: Vec<String> = server
        .dns_servers
        .iter()
        .filter_map(|entry| xj_dns_server_address(entry))
        .collect();
    let mut with_dns = options.clone();
    if !config_dns.is_empty() {
        with_dns.server_dns = config_dns;
    }
    let outbound = xj_proxy_outbound(
        server,
        &with_dns,
        "proxy",
        xj_entry_dialer(&with_dns),
    )?;
    xj_assemble(socks_port, &with_dns, for_speedtest, vec![outbound], env)
}

fn xj_build_engine_front(
    front_port: i32,
    front_onion: bool,
    socks_port: i32,
    options: &XjOptions,
    remote_dns: &str,
    env: &XjEnv,
) -> Option<String> {
    let mut front_options = options.clone();
    front_options.carrier = false;
    front_options.local_dns = true;
    front_options.dialer_socks_port = None;
    front_options.server_dns = Vec::new();
    front_options.remote_dns = xj_stream_dns(remote_dns);
    front_options.engine_front = Some((front_port, front_onion));
    let outbound = xj_auth_socks_outbound("proxy", front_port, env)?;
    xj_assemble(socks_port, &front_options, false, vec![outbound], env)
}

fn xj_build_sing_box(
    fragment: &str,
    carrier: Option<&str>,
    options: &XjOptions,
    for_speedtest: bool,
    socks_port: i32,
    env: &XjEnv,
) -> Option<String> {
    let outbound = xj_sing_box_outbound(
        fragment,
        carrier,
        "proxy",
        xj_entry_dialer(options),
        &options.sing_box,
    )?;
    xj_assemble(socks_port, options, for_speedtest, vec![outbound], env)
}

enum XjHop {
    Xray(XjServer),
    Serverless(String),
    SingBox {
        fragment: String,
        carrier: Option<String>,
        // ChainHop.label only appears in the UDP-hop exception
        // message, which the Kotlin fallback reproduces.
        _label: String,
        needs_udp: bool,
        carries_udp: bool,
    },
}

impl XjHop {
    fn needs_udp(&self) -> bool {
        match self {
            XjHop::Xray(server) => server.protocol.is_udp_based(),
            XjHop::Serverless(_) => false,
            XjHop::SingBox { needs_udp, .. } => *needs_udp,
        }
    }
    fn carries_udp(&self) -> bool {
        match self {
            XjHop::Xray(server) => server.protocol.carries_udp(),
            XjHop::Serverless(_) => true,
            XjHop::SingBox { carries_udp, .. } => *carries_udp,
        }
    }
}

fn xj_build_chain_hops(
    hops: &[XjHop],
    socks_port: i32,
    options: &XjOptions,
    for_speedtest: bool,
    env: &XjEnv,
) -> Option<String> {
    // Every require/throw below becomes None -> Kotlin fallback.
    if hops.is_empty() {
        return None;
    }
    if hops[1..].iter().any(|hop| matches!(hop, XjHop::Serverless(_))) {
        return None;
    }
    let entry = match &hops[0] {
        XjHop::Serverless(raw) => Some(raw.clone()),
        _ => None,
    };
    let servers: &[XjHop] = if entry.is_some() { &hops[1..] } else { hops };
    if servers.is_empty() {
        return None;
    }
    for hop in hops {
        if let XjHop::Xray(server) = hop {
            let net = xj_lower(&server.transport.network);
            if XJ_REMOVED_NETWORKS.contains(&net.as_str()) {
                return None;
            }
        }
    }
    for (index, hop) in hops.iter().enumerate() {
        if hop.needs_udp() && index > 0 && !hops[index - 1].carries_udp() {
            return None;
        }
    }
    let entry_outbounds = match &entry {
        Some(raw) => xj_lift_serverless_dialer(raw, servers[0].needs_udp())?,
        None => Vec::new(),
    };
    let last = servers.len() - 1;
    let tag_of = |i: usize| -> String {
        if i == last {
            "proxy".to_string()
        } else {
            format!("proxy-h{i}")
        }
    };
    let mut outbounds: Vec<SbcVal> = Vec::new();
    for i in (0..=last).rev() {
        let dialer: Option<String> = if i > 0 {
            Some(tag_of(i - 1))
        } else if entry.is_some() {
            Some(XJ_SERVERLESS_DIALER_TAG.to_string())
        } else {
            xj_entry_dialer(options).map(|d| d.to_string())
        };
        match &servers[i] {
            XjHop::Xray(server) => {
                outbounds.push(xj_proxy_outbound(
                    server,
                    options,
                    &tag_of(i),
                    dialer.as_deref(),
                )?);
            }
            XjHop::SingBox {
                fragment, carrier, ..
            } => {
                outbounds.push(xj_sing_box_outbound(
                    fragment,
                    carrier.as_deref(),
                    &tag_of(i),
                    dialer.as_deref(),
                    &options.sing_box,
                )?);
            }
            XjHop::Serverless(_) => {}
        }
    }
    outbounds.extend(entry_outbounds);
    xj_assemble(socks_port, options, for_speedtest, outbounds, env)
}

fn xj_build_auto_select(
    members: &[XjMember],
    tuning: &XjAutoTuning,
    options: &XjOptions,
    env: &XjEnv,
) -> Option<(String, Vec<(String, String)>, Vec<String>)> {
    let group = xj_auto_select_group(
        "proxy",
        &|i| format!("proxy@{i}"),
        members,
        tuning,
        options,
        env,
    );
    if group.tags.is_empty() {
        // AutoSelectNoMembersException -> None -> fallback.
        return None;
    }
    // LocalProxy.SOCKS_PORT = LocalPorts.XRAY_SOCKS = 10808.
    let json = xj_assemble(10808, options, false, group.outbounds, env)?;
    Some((json, group.tags, group.skipped))
}

// ----- normalizeRawJson / withCarrierProxy -----

fn xj_probe_first(outbounds: &[SbcVal], routing: Option<&SbcVal>) -> Vec<SbcVal> {
    let first_index = match outbounds.first() {
        Some(first) if first.as_obj().is_some() => 0,
        _ => return outbounds.to_vec(),
    };
    let first_protocol = xj_outbound_protocol(&outbounds[first_index]);
    if !first_protocol
        .map(|p| XJ_NON_PROXY_PROTOCOLS.contains(&p.as_str()))
        .unwrap_or(false)
    {
        return outbounds.to_vec();
    }
    let tag = match routing.and_then(xj_tls_route_tag) {
        Some(tag) => tag,
        None => return outbounds.to_vec(),
    };
    let target_index = outbounds.iter().position(|element| {
        element.as_obj().is_some()
            && xj_text(element, "tag").as_deref() == Some(tag.as_str())
    });
    let target_index = match target_index {
        Some(index) => index,
        None => return outbounds.to_vec(),
    };
    if xj_outbound_protocol(&outbounds[target_index])
        .map(|p| XJ_DEAD_END_PROTOCOLS.contains(&p.as_str()))
        .unwrap_or(false)
    {
        return outbounds.to_vec();
    }
    let mut out = vec![outbounds[target_index].clone()];
    out.extend(
        outbounds
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != target_index)
            .map(|(_, element)| element.clone()),
    );
    out
}

fn xj_strip_geo_from_routing(routing: &SbcVal) -> SbcVal {
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(routing) {
        if key != "rules" || value.as_arr().is_none() {
            sbc_put(&mut fields, &key, value);
            continue;
        }
        let mut rules: Vec<SbcVal> = Vec::new();
        for rule in value.as_arr().cloned().unwrap_or_default() {
            if rule.as_obj().is_none() {
                rules.push(rule);
                continue;
            }
            let contents = |key: &str| -> Vec<String> {
                rule.get(key)
                    .and_then(|v| v.as_arr())
                    .map(|items| items.iter().filter_map(xj_content).collect())
                    .unwrap_or_default()
            };
            let raw_domains = contents("domain");
            let raw_ips = contents("ip");
            if !raw_domains.iter().any(|d| is_geo_domain(d))
                && !raw_ips.iter().any(|i| is_geo_ip(i))
            {
                rules.push(rule);
                continue;
            }
            let domains: Vec<String> = raw_domains
                .iter()
                .filter(|d| !is_geo_domain(d))
                .cloned()
                .collect();
            let ips: Vec<String> =
                raw_ips.iter().filter(|i| !is_geo_ip(i)).cloned().collect();
            if !raw_domains.is_empty() && domains.is_empty() {
                continue;
            }
            if !raw_ips.is_empty() && ips.is_empty() {
                continue;
            }
            let mut rule_fields: Vec<(String, SbcVal)> = Vec::new();
            for (rule_key, rule_value) in xj_fields(&rule) {
                match rule_key.as_str() {
                    "domain" => {
                        if !domains.is_empty() {
                            sbc_put(&mut rule_fields, "domain", xj_strs(&domains));
                        }
                    }
                    "ip" => {
                        if !ips.is_empty() {
                            sbc_put(&mut rule_fields, "ip", xj_strs(&ips));
                        }
                    }
                    _ => sbc_put(&mut rule_fields, &rule_key, rule_value),
                }
            }
            rules.push(SbcVal::Obj(rule_fields));
        }
        sbc_put(&mut fields, "rules", SbcVal::Arr(rules));
    }
    SbcVal::Obj(fields)
}

fn xj_normalize_raw_json(
    raw_json: &str,
    socks_port: i32,
    for_speedtest: bool,
    geo_assets_available: bool,
    options: &XjOptions,
) -> Option<String> {
    // Parse failure / non-object cast throws in Kotlin -> None.
    let parsed = xj_parse_lenient(raw_json)?;
    if parsed.as_obj().is_none() {
        return None;
    }
    let root = xj_imported_xray(&parsed);
    let mut patched: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(&root) {
        match key.as_str() {
            "inbounds" => {
                let mut inbounds: Vec<SbcVal> = Vec::new();
                if !for_speedtest {
                    let mut rewrote_socks = false;
                    if let Some(items) = value.as_arr() {
                        for inbound in items {
                            let protocol = if inbound.as_obj().is_some() {
                                xj_text(inbound, "protocol").map(|p| xj_lower(&p))
                            } else {
                                None
                            };
                            if !rewrote_socks
                                && matches!(protocol.as_deref(), Some("socks") | Some("mixed"))
                            {
                                let mut fields: Vec<(String, SbcVal)> = Vec::new();
                                for (inbound_key, inbound_value) in xj_fields(inbound) {
                                    if inbound_key != "port" && inbound_key != "listen" {
                                        sbc_put(&mut fields, &inbound_key, inbound_value);
                                    }
                                }
                                sbc_put(&mut fields, "listen", xj_s("127.0.0.1"));
                                sbc_put(&mut fields, "port", xj_i(socks_port));
                                inbounds.push(SbcVal::Obj(fields));
                                rewrote_socks = true;
                            } else {
                                inbounds.push(inbound.clone());
                            }
                        }
                    }
                    if !rewrote_socks {
                        inbounds.push(xj_socks_inbound(socks_port, &XjOptions::default_for_inbound()));
                    }
                    inbounds.extend(xj_lan_inbounds(options, Some(&value)));
                }
                sbc_put(&mut patched, "inbounds", SbcVal::Arr(inbounds));
            }
            "outbounds" => {
                let outbounds = value.as_arr().cloned().unwrap_or_default();
                let ordered = if for_speedtest {
                    xj_probe_first(
                        &outbounds,
                        root.get("routing").filter(|r| r.as_obj().is_some()),
                    )
                } else {
                    outbounds
                };
                let mut sanitized = Vec::new();
                for outbound in ordered {
                    if outbound.as_obj().is_some() {
                        sanitized.push(xj_sanitize_outbound(&outbound, for_speedtest)?);
                    } else {
                        sanitized.push(outbound);
                    }
                }
                sbc_put(&mut patched, "outbounds", SbcVal::Arr(sanitized));
            }
            "routing" => {
                if !for_speedtest {
                    let routing = if geo_assets_available || value.as_obj().is_none() {
                        value
                    } else {
                        xj_strip_geo_from_routing(&value)
                    };
                    sbc_put(&mut patched, "routing", routing);
                }
            }
            "dns" | "fakedns" => {
                if !for_speedtest {
                    sbc_put(&mut patched, &key, value);
                }
            }
            "policy" => {
                if !for_speedtest {
                    let policy = if value.as_obj().is_some() {
                        Some(&value)
                    } else {
                        None
                    };
                    sbc_put(&mut patched, "policy", xj_with_stats_policy(policy));
                }
            }
            "stats" => {}
            "api" | "metrics" => {
                if !for_speedtest {
                    sbc_put(&mut patched, &key, value);
                }
            }
            "log" => {
                sbc_put(&mut patched, "log", xj_quiet_access_log(&value));
            }
            _ => sbc_put(&mut patched, &key, value),
        }
    }
    if !for_speedtest && root.get("inbounds").is_none() {
        let mut inbounds = vec![xj_socks_inbound(
            socks_port,
            &XjOptions::default_for_inbound(),
        )];
        inbounds.extend(xj_lan_inbounds(options, None));
        sbc_put(&mut patched, "inbounds", SbcVal::Arr(inbounds));
    }
    if for_speedtest && root.get("inbounds").is_none() {
        sbc_put(&mut patched, "inbounds", SbcVal::Arr(Vec::new()));
    }
    if !for_speedtest {
        if root
            .get("policy")
            .map(|policy| policy.as_obj().is_none())
            .unwrap_or(true)
        {
            sbc_put(&mut patched, "policy", xj_stats_policy(false));
        }
        sbc_put(&mut patched, "stats", SbcVal::Obj(Vec::new()));
    }
    let patched = SbcVal::Obj(patched);
    Some(if for_speedtest {
        xj_compact(&patched)
    } else {
        sbc_encode(&patched)
    })
}

impl XjOptions {
    /// BuildOptions() defaults, for normalizeRawJson's
    /// socksInbound(socksPort) call which uses default options
    /// (sniffing on, no carrier, no fake DNS).
    fn default_for_inbound() -> Self {
        XjOptions {
            sing_box: XjTuning {
                mux_enabled: false,
                mux_protocol: "h2mux".to_string(),
                mux_max_connections: 4,
                mux_padding: false,
                brutal_enabled: false,
                brutal_up_mbps: 0,
                brutal_down_mbps: 0,
                tls_fragment: false,
                tls_record_fragment: false,
                utls_fingerprint: String::new(),
                udp_over_tcp: false,
            },
            log_level: "warning".to_string(),
            domain_strategy: "AsIs".to_string(),
            sniffing: true,
            route_only: false,
            carrier: false,
            tun_traffic: false,
            bypass_lan: true,
            bypass_iran: false,
            block_ads: false,
            geo_assets_available: false,
            geo_codes: None,
            custom_proxy_rules: Vec::new(),
            custom_direct_rules: Vec::new(),
            custom_block_rules: Vec::new(),
            rulesets: Vec::new(),
            network_type: None,
            rule_outbounds: Vec::new(),
            rule_groups: Vec::new(),
            rule_group_tuning: XjAutoTuning {
                probe_url: String::new(),
                probe_timeout_sec: 5,
                active_interval_sec: 30,
                sweep_interval_min: 10,
                switch_margin_percent: 30,
                retry: true,
                initial_profile_id: None,
            },
            remote_dns: "https://1.1.1.1/dns-query".to_string(),
            server_dns: Vec::new(),
            direct_dns: "1.1.1.1".to_string(),
            mux_enabled: false,
            mux_concurrency: 8,
            fragment_enabled: false,
            fragment_packets: "tlshello".to_string(),
            fragment_length: "10-20".to_string(),
            fragment_interval: "10-20".to_string(),
            fragment_max_split: 0,
            lan: None,
            append_http_proxy: false,
            local_dns: false,
            fake_dns: false,
            outbound_domain_resolve: "1".to_string(),
            resolved_server_hosts: Vec::new(),
            dns_hosts: String::new(),
            prefer_ipv6: false,
            mux_xudp_concurrency: 16,
            mux_xudp_quic: "reject".to_string(),
            dialer_socks_port: None,
            engine_front: None,
            use_system_ca: false,
            block_dot_port_853: false,
        }
    }
}

fn xj_with_carrier_dialer(outbound: &SbcVal) -> SbcVal {
    let stream = outbound
        .get("streamSettings")
        .filter(|v| v.as_obj().is_some())
        .cloned();
    let sockopt = stream
        .as_ref()
        .and_then(|stream| stream.get("sockopt"))
        .filter(|v| v.as_obj().is_some())
        .cloned();
    let mut new_sockopt: Vec<(String, SbcVal)> = Vec::new();
    let mut replaced = false;
    if let Some(sockopt) = &sockopt {
        for (key, value) in xj_fields(sockopt) {
            if key == "dialerProxy" {
                sbc_put(&mut new_sockopt, &key, xj_s(XJ_CHAIN_OUT_TAG));
                replaced = true;
            } else {
                sbc_put(&mut new_sockopt, &key, value);
            }
        }
    }
    if !replaced {
        sbc_put(&mut new_sockopt, "dialerProxy", xj_s(XJ_CHAIN_OUT_TAG));
    }
    let mut new_stream: Vec<(String, SbcVal)> = Vec::new();
    let mut replaced = false;
    if let Some(stream) = &stream {
        for (key, value) in xj_fields(stream) {
            if key == "sockopt" {
                sbc_put(&mut new_stream, &key, SbcVal::Obj(new_sockopt.clone()));
                replaced = true;
            } else {
                sbc_put(&mut new_stream, &key, value);
            }
        }
    }
    if !replaced {
        sbc_put(&mut new_stream, "sockopt", SbcVal::Obj(new_sockopt));
    }
    let mut fields: Vec<(String, SbcVal)> = Vec::new();
    let mut replaced = false;
    for (key, value) in xj_fields(outbound) {
        if key == "streamSettings" {
            sbc_put(&mut fields, &key, SbcVal::Obj(new_stream.clone()));
            replaced = true;
        } else {
            sbc_put(&mut fields, &key, value);
        }
    }
    if !replaced {
        sbc_put(&mut fields, "streamSettings", SbcVal::Obj(new_stream));
    }
    SbcVal::Obj(fields)
}

fn xj_with_carrier_proxy(
    config_json: &str,
    carrier_port: i32,
    env: &XjEnv,
) -> Option<String> {
    // Parse/cast/require throws in Kotlin -> None -> fallback.
    let root = xj_parse_lenient(config_json)?;
    if root.as_obj().is_none() {
        return None;
    }
    let outbounds = root.get("outbounds").and_then(|v| v.as_arr())?.clone();
    if outbounds.is_empty() {
        return None;
    }
    let mut by_tag: Vec<(String, usize)> = Vec::new();
    for (index, outbound) in outbounds.iter().enumerate() {
        if outbound.as_obj().is_none() {
            continue;
        }
        if let Some(tag) = xj_text(outbound, "tag") {
            xj_map_put(&mut by_tag, tag, index);
        }
    }
    let dialer_tag_of = |o: &SbcVal| -> Option<String> {
        o.get("streamSettings")
            .and_then(|stream| stream.get("sockopt"))
            .and_then(|sockopt| xj_text(sockopt, "dialerProxy"))
    };
    let mut entry = match outbounds.first() {
        Some(first) if first.as_obj().is_some() => 0,
        _ => return Some(config_json.to_string()),
    };
    let mut steps = 0;
    while steps < outbounds.len() {
        steps += 1;
        let next = dialer_tag_of(&outbounds[entry])
            .filter(|tag| tag != XJ_FRAGMENT_TAG)
            .and_then(|tag| {
                by_tag
                    .iter()
                    .find(|(t, _)| *t == tag)
                    .map(|(_, index)| *index)
            });
        match next {
            Some(next) => entry = next,
            None => break,
        }
    }
    let mut patched: Vec<(String, SbcVal)> = Vec::new();
    for (key, value) in xj_fields(&root) {
        if key != "outbounds" {
            sbc_put(&mut patched, &key, value);
            continue;
        }
        let mut new_outbounds: Vec<SbcVal> = Vec::new();
        for (index, element) in outbounds.iter().enumerate() {
            let tag = if element.as_obj().is_some() {
                xj_text(element, "tag")
            } else {
                None
            };
            if tag.as_deref() == Some(XJ_FRAGMENT_TAG) {
                continue;
            }
            if element.as_obj().is_none() || index != entry {
                new_outbounds.push(element.clone());
            } else {
                new_outbounds.push(xj_with_carrier_dialer(element));
            }
        }
        new_outbounds.push(xj_auth_socks_outbound(
            XJ_CHAIN_OUT_TAG,
            carrier_port,
            env,
        )?);
        sbc_put(&mut patched, "outbounds", SbcVal::Arr(new_outbounds));
    }
    Some(sbc_encode(&SbcVal::Obj(patched)))
}

// ----- wire op -----

pub fn xray_json_op(input: &str) -> Option<String> {
    let fields = xj_unframe_all(input)?;
    let mut input = XjIn { fields, pos: 0 };
    let mode = input.str()?;
    let result = match mode.as_str() {
        "build" => {
            let server = input.server()?;
            let socks_port = input.int()?;
            let options = input.options()?;
            let for_speedtest = input.bool()?;
            let env = input.env()?;
            let json = xj_build(&server, socks_port, &options, for_speedtest, &env)?;
            xj_frame(&[Some(&json)])
        }
        "engine_front" => {
            let front_port = input.int()?;
            let front_onion = input.bool()?;
            let socks_port = input.int()?;
            let options = input.options()?;
            let remote_dns = input.str()?;
            let env = input.env()?;
            let json = xj_build_engine_front(
                front_port,
                front_onion,
                socks_port,
                &options,
                &remote_dns,
                &env,
            )?;
            xj_frame(&[Some(&json)])
        }
        "singbox" => {
            let fragment = input.str()?;
            let carrier = input.opt_str()?;
            let options = input.options()?;
            let for_speedtest = input.bool()?;
            let socks_port = input.int()?;
            let env = input.env()?;
            let json = xj_build_sing_box(
                &fragment,
                carrier.as_deref(),
                &options,
                for_speedtest,
                socks_port,
                &env,
            )?;
            xj_frame(&[Some(&json)])
        }
        "singbox_outbound" => {
            let fragment = input.str()?;
            let carrier = input.opt_str()?;
            let tag = input.str()?;
            let dialer = input.opt_str()?;
            let tuning = input.tuning()?;
            let _env = input.env()?;
            let outbound = xj_sing_box_outbound(
                &fragment,
                carrier.as_deref(),
                &tag,
                dialer.as_deref(),
                &tuning,
            )?;
            xj_frame(&[Some(&xj_compact(&outbound))])
        }
        "chain" => {
            let hop_count = input.count()?;
            let mut hops = Vec::new();
            for _ in 0..hop_count {
                let kind = input.str()?;
                hops.push(match kind.as_str() {
                    "xray" => XjHop::Xray(input.server()?),
                    "serverless" => XjHop::Serverless(input.str()?),
                    "singbox" => {
                        let fragment = input.str()?;
                        let carrier = input.opt_str()?;
                        let label = input.str()?;
                        let needs_udp = input.bool()?;
                        let carries_udp = input.bool()?;
                        XjHop::SingBox {
                            fragment,
                            carrier,
                            _label: label,
                            needs_udp,
                            carries_udp,
                        }
                    }
                    _ => return None,
                });
            }
            let socks_port = input.int()?;
            let options = input.options()?;
            let for_speedtest = input.bool()?;
            let env = input.env()?;
            let json = xj_build_chain_hops(&hops, socks_port, &options, for_speedtest, &env)?;
            xj_frame(&[Some(&json)])
        }
        "autoselect" => {
            let members = input.members()?;
            let tuning = input.auto_tuning()?;
            let options = input.options()?;
            let env = input.env()?;
            let (json, tags, skipped) = xj_build_auto_select(&members, &tuning, &options, &env)?;
            let mut out_fields: Vec<Option<String>> = vec![
                Some(json),
                Some(tags.len().to_string()),
            ];
            for (tag, profile_id) in tags {
                out_fields.push(Some(tag));
                out_fields.push(Some(profile_id));
            }
            out_fields.push(Some(skipped.len().to_string()));
            for profile_id in skipped {
                out_fields.push(Some(profile_id));
            }
            let refs: Vec<Option<&str>> =
                out_fields.iter().map(|field| field.as_deref()).collect();
            xj_frame(&refs)
        }
        "normalize" => {
            let raw_json = input.str()?;
            let socks_port = input.int()?;
            let for_speedtest = input.bool()?;
            let geo_assets_available = input.bool()?;
            let options = input.options()?;
            let _env = input.env()?;
            let json = xj_normalize_raw_json(
                &raw_json,
                socks_port,
                for_speedtest,
                geo_assets_available,
                &options,
            )?;
            xj_frame(&[Some(&json)])
        }
        "carrier" => {
            let config_json = input.str()?;
            let carrier_port = input.int()?;
            let env = input.env()?;
            let json = xj_with_carrier_proxy(&config_json, carrier_port, &env)?;
            xj_frame(&[Some(&json)])
        }
        "with_socks_port" => {
            let config = input.str()?;
            let from = input.int()?;
            let to = input.int()?;
            let _env = input.env()?;
            xj_frame(&[Some(&xj_with_socks_port(&config, from, to))])
        }
        "stream_dns" => {
            let address = input.str()?;
            let _env = input.env()?;
            xj_frame(&[Some(&xj_stream_dns(&address))])
        }
        "dns_server_address" => {
            let entry = input.str()?;
            let _env = input.env()?;
            let address = xj_dns_server_address(&entry);
            xj_frame(&[address.as_deref()])
        }
        "is_ip_literal" => {
            let value = input.str()?;
            let _env = input.env()?;
            xj_frame(&[Some(if xj_is_ip_literal(&value) { "1" } else { "0" })])
        }
        "hop_interval" => {
            let raw = input.opt_str()?;
            let _env = input.env()?;
            xj_frame(&[Some(&xj_hop_interval_of(raw.as_deref()))])
        }
        "masque_headers" => {
            let raw = input.opt_str()?;
            let _env = input.env()?;
            let headers = xj_masque_headers(raw.as_deref()).map(|h| xj_compact(&h));
            xj_frame(&[headers.as_deref()])
        }
        "final_mask" => {
            let raw = input.opt_str()?;
            let _env = input.env()?;
            let mask = xj_final_mask_of(raw.as_deref()).map(|m| xj_compact(&m));
            xj_frame(&[mask.as_deref()])
        }
        "merge_final_mask" => {
            let base = input.opt_str()?;
            let user = input.str()?;
            let _env = input.env()?;
            let base_value = match &base {
                Some(text) => Some(xj_parse_lenient(text)?),
                None => None,
            };
            let user_value = xj_parse_lenient(&user)?;
            let merged = xj_merge_final_mask(base_value.as_ref(), &user_value);
            xj_frame(&[Some(&xj_compact(&merged))])
        }
        "references_geo" => {
            let raw_json = input.str()?;
            let _env = input.env()?;
            xj_frame(&[Some(if xj_references_geo_data(&raw_json) {
                "1"
            } else {
                "0"
            })])
        }
        "tun_noise" => {
            let inbound_tag = input.str()?;
            let _env = input.env()?;
            let rules = xj_tun_noise_rules(&inbound_tag);
            let mut out_fields: Vec<Option<String>> =
                vec![Some(rules.len().to_string())];
            for rule in &rules {
                out_fields.push(Some(xj_compact(rule)));
            }
            let refs: Vec<Option<&str>> =
                out_fields.iter().map(|field| field.as_deref()).collect();
            xj_frame(&refs)
        }
        "lift_custom" => {
            let raw_json = input.str()?;
            let tag = input.str()?;
            let _env = input.env()?;
            match xj_lift_custom_outbounds(&raw_json, &tag)? {
                None => xj_frame(&[Some("0")]),
                Some(outbounds) => {
                    let mut out_fields: Vec<Option<String>> =
                        vec![Some("1".to_string()), Some(outbounds.len().to_string())];
                    for outbound in &outbounds {
                        out_fields.push(Some(xj_compact(outbound)));
                    }
                    let refs: Vec<Option<&str>> =
                        out_fields.iter().map(|field| field.as_deref()).collect();
                    xj_frame(&refs)
                }
            }
        }
        "lift_serverless" => {
            let raw_json = input.str()?;
            let udp = input.bool()?;
            let _env = input.env()?;
            let outbounds = xj_lift_serverless_dialer(&raw_json, udp)?;
            let mut out_fields: Vec<Option<String>> =
                vec![Some(outbounds.len().to_string())];
            for outbound in &outbounds {
                out_fields.push(Some(xj_compact(outbound)));
            }
            let refs: Vec<Option<&str>> =
                out_fields.iter().map(|field| field.as_deref()).collect();
            xj_frame(&refs)
        }
        _ => return None,
    };
    if !input.done() {
        return None;
    }
    Some(result)
}


// ---------- Subscription remaining pure logic + ShareLink ----------
// Subscription.used / Subscription.isGeph and the whole ShareLink
// object (build for every protocol + enc), moved from Kotlin
// verbatim; Kotlin keeps its bodies as the fallback when the native
// library is absent or the wire is malformed. The ServerConfig
// rides the same wire ConfigParser's serverFromWire reads: key=value
// lines, string values base64 (nullable fields omitted when null),
// ints plain, bools 0/1, lists as <name>.count + <name>.<i>, the
// raw AWG map as awg.count + awg.<i>.key/value (ShareLink's
// awg.entries ordering/blank filter is applied here), protocol as
// the enum name. Results return as "ok\n<base64>".

/// Subscription.used: input "upload=<Long or empty>\ndownload=<...>".
/// Empty result = null (both absent); malformed wire = None so
/// Kotlin falls back. Kotlin Long addition wraps on overflow.
pub fn subscription_used_op(input: &str) -> Option<String> {
    let mut upload: Option<Option<i64>> = None;
    let mut download: Option<Option<i64>> = None;
    for line in input.split('\n') {
        let (key, value) = line.split_once('=')?;
        let slot = match key {
            "upload" => &mut upload,
            "download" => &mut download,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(if value.is_empty() {
            None
        } else {
            let parsed: i64 = value.parse().ok()?;
            if parsed.to_string() != value {
                return None;
            }
            Some(parsed)
        });
    }
    let upload = upload?;
    let download = download?;
    if upload.is_none() && download.is_none() {
        return Some(String::new());
    }
    Some(
        upload
            .unwrap_or(0)
            .wrapping_add(download.unwrap_or(0))
            .to_string(),
    )
}

/// Subscription.isGeph: kind == KIND_GEPH ("geph"), exact match.
pub fn subscription_is_geph_op(input: &str) -> String {
    if input == "geph" { "1".into() } else { "0".into() }
}

/// ShareLink.enc: percent-encode every UTF-8 byte outside the
/// unreserved set, uppercase hex.
pub fn share_link_enc(value: &str) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// share_link_enc op: value rides base64 both ways.
pub fn share_link_enc_op(input: &str) -> Option<String> {
    let value = if input.is_empty() {
        String::new()
    } else {
        let decoded = base64_decode_utf8(input)?;
        if b64_encode(decoded.as_bytes()) != input {
            return None;
        }
        decoded
    };
    Some(profile_ok_str(&share_link_enc(&value)))
}

fn sl_parse_wire(input: &str) -> Option<CpServer> {
    const ALLOWED: &[&str] = &[
        "protocol", "remark", "address", "port", "userId", "alterId",
        "encryption", "vmessSecurity", "flow", "shadowsocksMethod",
        "transport.network", "transport.headerType", "transport.host",
        "transport.path", "transport.seed", "transport.quicSecurity",
        "transport.quicKey", "transport.mode", "transport.serviceName",
        "transport.authority", "transport.xhttpExtra", "transport.kcpMtu",
        "transport.kcpTti", "transport.finalMask", "transport.headers",
        "transport.xdriveSettings",
        "tls.security", "tls.sni", "tls.fingerprint", "tls.alpn",
        "tls.publicKey", "tls.shortId", "tls.spiderX", "tls.echConfigList",
        "tls.cipherSuites", "tls.verifyPeerCertByName", "tls.mldsa65Verify",
        "tls.allowInsecure",
        "username", "secretKey", "peerPublicKey", "preSharedKey", "reserved",
        "wireguardMtu", "awg.count", "obfsPassword", "portHopping",
        "hopInterval", "pinnedCertSha256", "localAddresses.count",
        "dnsServers.count", "wireguardKeepalive", "allowedIps.count",
        "bandwidthUp", "bandwidthDown", "runOnSingBox",
    ];
    let mut m: BTreeMap<String, String> = BTreeMap::new();
    for line in input.split('\n') {
        let (key, value) = line.split_once('=')?;
        if key.is_empty() || m.insert(key.to_string(), value.to_string()).is_some() {
            return None;
        }
    }
    let req = |key: &str| -> Option<&str> { m.get(key).map(|v| v.as_str()) };
    let decode = |value: &str| -> Option<String> {
        if value.is_empty() {
            return Some(String::new());
        }
        let decoded = base64_decode_utf8(value)?;
        if b64_encode(decoded.as_bytes()) != value {
            return None;
        }
        Some(decoded)
    };
    let str_field = |key: &str| -> Option<String> { decode(req(key)?) };
    let opt_str = |key: &str| -> Option<Option<String>> {
        match m.get(key) {
            None => Some(None),
            Some(value) => decode(value).map(Some),
        }
    };
    let int_field = |key: &str| -> Option<i32> {
        let value = req(key)?;
        let parsed: i32 = value.parse().ok()?;
        if parsed.to_string() != value {
            return None;
        }
        Some(parsed)
    };
    let opt_int = |key: &str| -> Option<Option<i32>> {
        match m.get(key) {
            None => Some(None),
            Some(_) => int_field(key).map(Some),
        }
    };
    let bool_field = |key: &str| -> Option<bool> {
        match req(key)? {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        }
    };
    let count = |key: &str| -> Option<usize> {
        let n = int_field(&format!("{key}.count"))?;
        if !(0..=100000).contains(&n) {
            return None;
        }
        Some(n as usize)
    };
    let list = |key: &str| -> Option<Vec<String>> {
        let n = count(key)?;
        let mut values = Vec::with_capacity(n);
        for i in 0..n {
            values.push(str_field(&format!("{key}.{i}"))?);
        }
        Some(values)
    };
    // No unknown keys: anything outside ALLOWED must be a list item
    // or an AWG pair inside its declared count.
    let list_counts = [
        ("localAddresses", count("localAddresses")?),
        ("dnsServers", count("dnsServers")?),
        ("allowedIps", count("allowedIps")?),
    ];
    let awg_count = count("awg")?;
    for key in m.keys() {
        if ALLOWED.contains(&key.as_str()) {
            continue;
        }
        let mut known = false;
        for (name, n) in &list_counts {
            if let Some(suffix) = key.strip_prefix(&format!("{name}.")) {
                if let Ok(index) = suffix.parse::<usize>() {
                    known = index < *n && index.to_string() == suffix;
                }
            }
        }
        if let Some(rest) = key.strip_prefix("awg.") {
            if let Some((index_text, tail)) = rest.split_once('.') {
                if let Ok(index) = index_text.parse::<usize>() {
                    known = index < awg_count
                        && index.to_string() == index_text
                        && (tail == "key" || tail == "value");
                }
            }
        }
        if !known {
            return None;
        }
    }
    let protocol: &'static str = match req("protocol")? {
        "VLESS" => "VLESS",
        "VMESS" => "VMESS",
        "TROJAN" => "TROJAN",
        "SHADOWSOCKS" => "SHADOWSOCKS",
        "SOCKS" => "SOCKS",
        "HTTP" => "HTTP",
        "WIREGUARD" => "WIREGUARD",
        "AMNEZIAWG" => "AMNEZIAWG",
        "HYSTERIA" => "HYSTERIA",
        "MASQUE" => "MASQUE",
        _ => return None,
    };
    let mut awg: Vec<(String, String)> = Vec::with_capacity(awg_count);
    for i in 0..awg_count {
        let key = str_field(&format!("awg.{i}.key"))?;
        let value = str_field(&format!("awg.{i}.value"))?;
        if awg.iter().any(|(k, _)| *k == key) {
            return None;
        }
        awg.push((key, value));
    }
    let mut server = CpServer::new(
        protocol,
        str_field("remark")?,
        str_field("address")?,
        int_field("port")?,
    );
    server.user_id = str_field("userId")?;
    server.alter_id = opt_int("alterId")?;
    server.encryption = str_field("encryption")?;
    server.vmess_security = str_field("vmessSecurity")?;
    server.flow = opt_str("flow")?;
    server.shadowsocks_method = opt_str("shadowsocksMethod")?;
    server.transport = CpTransport {
        network: str_field("transport.network")?,
        header_type: opt_str("transport.headerType")?,
        host: opt_str("transport.host")?,
        path: opt_str("transport.path")?,
        seed: opt_str("transport.seed")?,
        quic_security: opt_str("transport.quicSecurity")?,
        quic_key: opt_str("transport.quicKey")?,
        mode: opt_str("transport.mode")?,
        service_name: opt_str("transport.serviceName")?,
        authority: opt_str("transport.authority")?,
        xhttp_extra: opt_str("transport.xhttpExtra")?,
        kcp_mtu: opt_int("transport.kcpMtu")?,
        kcp_tti: opt_int("transport.kcpTti")?,
        final_mask: opt_str("transport.finalMask")?,
        headers: opt_str("transport.headers")?,
        xdrive_settings: opt_str("transport.xdriveSettings")?,
    };
    server.tls = CpSecurity {
        security: str_field("tls.security")?,
        sni: opt_str("tls.sni")?,
        fingerprint: opt_str("tls.fingerprint")?,
        alpn: opt_str("tls.alpn")?,
        public_key: opt_str("tls.publicKey")?,
        short_id: opt_str("tls.shortId")?,
        spider_x: opt_str("tls.spiderX")?,
        ech_config_list: opt_str("tls.echConfigList")?,
        cipher_suites: opt_str("tls.cipherSuites")?,
        verify_peer_cert_by_name: opt_str("tls.verifyPeerCertByName")?,
        mldsa65_verify: opt_str("tls.mldsa65Verify")?,
        allow_insecure: bool_field("tls.allowInsecure")?,
    };
    server.username = str_field("username")?;
    server.secret_key = str_field("secretKey")?;
    server.peer_public_key = str_field("peerPublicKey")?;
    server.pre_shared_key = opt_str("preSharedKey")?;
    server.reserved = opt_str("reserved")?;
    server.wireguard_mtu = opt_int("wireguardMtu")?;
    server.awg = awg;
    server.obfs_password = opt_str("obfsPassword")?;
    server.port_hopping = opt_str("portHopping")?;
    server.hop_interval = opt_str("hopInterval")?;
    server.pinned_cert_sha256 = opt_str("pinnedCertSha256")?;
    server.local_addresses = list("localAddresses")?;
    server.dns_servers = list("dnsServers")?;
    server.wireguard_keepalive = opt_int("wireguardKeepalive")?;
    server.allowed_ips = list("allowedIps")?;
    server.bandwidth_up = opt_str("bandwidthUp")?;
    server.bandwidth_down = opt_str("bandwidthDown")?;
    server.run_on_sing_box = bool_field("runOnSingBox")?;
    Some(server)
}

fn sl_host(s: &CpServer) -> String {
    if s.address.contains(':') {
        format!("[{}]", s.address)
    } else {
        s.address.clone()
    }
}

fn sl_fragment(s: &CpServer) -> String {
    if cp_is_blank(&s.remark) {
        String::new()
    } else {
        format!("#{}", share_link_enc(&s.remark))
    }
}

fn sl_join_params(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{k}={}", share_link_enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn sl_push_nb(params: &mut Vec<(String, String)>, key: &str, value: &Option<String>) {
    if let Some(v) = value {
        if cp_not_blank(v) {
            params.push((key.to_string(), v.clone()));
        }
    }
}

fn sl_common_stream_params(s: &CpServer) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    params.push(("type".to_string(), s.transport.network.clone()));
    if cp_not_blank(&s.tls.security) {
        params.push(("security".to_string(), s.tls.security.clone()));
    }
    sl_push_nb(&mut params, "host", &s.transport.host);
    sl_push_nb(&mut params, "path", &s.transport.path);
    sl_push_nb(&mut params, "serviceName", &s.transport.service_name);
    sl_push_nb(&mut params, "mode", &s.transport.mode);
    sl_push_nb(&mut params, "authority", &s.transport.authority);
    sl_push_nb(&mut params, "extra", &s.transport.xhttp_extra);
    if let Some(v) = s.transport.kcp_mtu {
        params.push(("mtu".to_string(), v.to_string()));
    }
    if let Some(v) = s.transport.kcp_tti {
        params.push(("tti".to_string(), v.to_string()));
    }
    sl_push_nb(&mut params, "headerType", &s.transport.header_type);
    sl_push_nb(&mut params, "seed", &s.transport.seed);
    sl_push_nb(&mut params, "sni", &s.tls.sni);
    sl_push_nb(&mut params, "alpn", &s.tls.alpn);
    sl_push_nb(&mut params, "fp", &s.tls.fingerprint);
    sl_push_nb(&mut params, "pbk", &s.tls.public_key);
    sl_push_nb(&mut params, "sid", &s.tls.short_id);
    sl_push_nb(&mut params, "spx", &s.tls.spider_x);
    sl_push_nb(&mut params, "ech", &s.tls.ech_config_list);
    sl_push_nb(&mut params, "cs", &s.tls.cipher_suites);
    sl_push_nb(&mut params, "fm", &s.transport.final_mask);
    sl_push_nb(&mut params, "xdrive", &s.transport.xdrive_settings);
    if s.protocol != "HYSTERIA" {
        sl_push_nb(&mut params, "pcs", &s.pinned_cert_sha256);
    }
    sl_push_nb(&mut params, "vcn", &s.tls.verify_peer_cert_by_name);
    sl_push_nb(&mut params, "pqv", &s.tls.mldsa65_verify);
    if s.tls.allow_insecure {
        params.push(("allowInsecure".to_string(), "1".to_string()));
    }
    if s.protocol == "HTTP" {
        sl_push_nb(&mut params, "headers", &s.transport.headers);
    }
    if s.run_on_sing_box {
        params.push(("core".to_string(), "singbox".to_string()));
    }
    params
}

fn sl_build_uri(scheme: &str, credential: &str, s: &CpServer) -> String {
    let mut params = sl_common_stream_params(s);
    if scheme == "vless" {
        let encryption = if cp_is_blank(&s.encryption) {
            "none".to_string()
        } else {
            s.encryption.clone()
        };
        params.push(("encryption".to_string(), encryption));
        sl_push_nb(&mut params, "flow", &s.flow);
    }
    if scheme == "hysteria2" {
        if let Some(v) = &s.obfs_password {
            if cp_not_blank(v) {
                params.push(("obfs".to_string(), "salamander".to_string()));
                params.push(("obfs-password".to_string(), v.clone()));
            }
        }
        sl_push_nb(&mut params, "mport", &s.port_hopping);
        sl_push_nb(&mut params, "hopInterval", &s.hop_interval);
        sl_push_nb(&mut params, "pinSHA256", &s.pinned_cert_sha256);
        sl_push_nb(&mut params, "upmbps", &s.bandwidth_up);
        sl_push_nb(&mut params, "downmbps", &s.bandwidth_down);
    }
    format!(
        "{}://{}@{}:{}?{}{}",
        scheme,
        share_link_enc(credential),
        sl_host(s),
        s.port,
        sl_join_params(&params),
        sl_fragment(s)
    )
}

fn sl_build_masque(s: &CpServer) -> String {
    let creds = if cp_is_blank(&s.username) && cp_is_blank(&s.user_id) {
        String::new()
    } else if cp_is_blank(&s.user_id) {
        format!("{}@", share_link_enc(&s.username))
    } else {
        format!("{}:{}@", share_link_enc(&s.username), share_link_enc(&s.user_id))
    };
    let mut params: Vec<(String, String)> = Vec::new();
    sl_push_nb(&mut params, "sni", &s.tls.sni);
    sl_push_nb(&mut params, "alpn", &s.tls.alpn);
    sl_push_nb(&mut params, "fp", &s.tls.fingerprint);
    sl_push_nb(&mut params, "ech", &s.tls.ech_config_list);
    sl_push_nb(&mut params, "vcn", &s.tls.verify_peer_cert_by_name);
    if s.tls.allow_insecure {
        params.push(("allowInsecure".to_string(), "1".to_string()));
    }
    sl_push_nb(&mut params, "pcs", &s.pinned_cert_sha256);
    sl_push_nb(&mut params, "host", &s.transport.host);
    sl_push_nb(&mut params, "path", &s.transport.path);
    sl_push_nb(&mut params, "headers", &s.transport.headers);
    sl_push_nb(&mut params, "extra", &s.transport.xhttp_extra);
    sl_push_nb(&mut params, "fm", &s.transport.final_mask);
    if !s.dns_servers.is_empty() {
        params.push(("dns".to_string(), s.dns_servers.join(",")));
    }
    if cp_not_blank(&s.secret_key) {
        params.push(("privatekey".to_string(), s.secret_key.clone()));
    }
    if cp_not_blank(&s.peer_public_key) {
        params.push(("publickey".to_string(), s.peer_public_key.clone()));
    }
    if !s.local_addresses.is_empty() {
        params.push(("address".to_string(), s.local_addresses.join(",")));
    }
    let query = if params.is_empty() {
        String::new()
    } else {
        format!("?{}", sl_join_params(&params))
    };
    format!("masque://{}{}:{}{}{}", creds, sl_host(s), s.port, query, sl_fragment(s))
}

fn sl_build_user_pass(s: &CpServer) -> String {
    // Protocol.id: SOCKS -> "socks", HTTP -> "http".
    let scheme = if s.protocol == "SOCKS" { "socks" } else { "http" };
    let creds = if cp_is_blank(&s.username) && cp_is_blank(&s.user_id) {
        String::new()
    } else {
        format!(
            "{}@",
            b64_encode(format!("{}:{}", s.username, s.user_id).as_bytes())
        )
    };
    let params: Vec<(String, String)> = sl_common_stream_params(s)
        .into_iter()
        .filter(|(k, v)| !(k == "type" && v == "tcp"))
        .collect();
    let query = sl_join_params(&params);
    let q = if cp_is_blank(&query) {
        String::new()
    } else {
        format!("?{query}")
    };
    format!("{}://{}{}:{}{}{}", scheme, creds, sl_host(s), s.port, q, sl_fragment(s))
}

fn sl_build_wireguard(s: &CpServer) -> String {
    // AwgConfig.entries: KEYS order, blank values dropped.
    const AWG_KEYS: &[&str] = &[
        "jc", "jmin", "jmax",
        "s1", "s2", "s3", "s4",
        "h1", "h2", "h3", "h4",
        "i1", "i2", "i3", "i4", "i5",
        "header_protection_key", "content_padding_addition",
        "rekey_after_time", "rekey_timeout", "reject_after_time",
        "keepalive_timeout", "max_handshake_attempts",
        "random_trailers", "disable_cookies",
    ];
    let mut params: Vec<(String, String)> = Vec::new();
    if cp_not_blank(&s.peer_public_key) {
        params.push(("publickey".to_string(), s.peer_public_key.clone()));
    }
    sl_push_nb(&mut params, "presharedkey", &s.pre_shared_key);
    if !s.local_addresses.is_empty() {
        params.push(("address".to_string(), s.local_addresses.join(",")));
    }
    sl_push_nb(&mut params, "reserved", &s.reserved);
    if let Some(v) = s.wireguard_mtu {
        params.push(("mtu".to_string(), v.to_string()));
    }
    if let Some(v) = s.wireguard_keepalive {
        params.push(("keepalive".to_string(), v.to_string()));
    }
    if !s.dns_servers.is_empty() {
        params.push(("dns".to_string(), s.dns_servers.join(",")));
    }
    if !s.allowed_ips.is_empty() {
        params.push(("allowedips".to_string(), s.allowed_ips.join(",")));
    }
    for key in AWG_KEYS {
        if let Some((_, value)) = s.awg.iter().find(|(k, _)| k == key) {
            if cp_not_blank(value) {
                params.push((key.to_string(), value.clone()));
            }
        }
    }
    sl_push_nb(&mut params, "fm", &s.transport.final_mask);
    if s.run_on_sing_box {
        params.push(("core".to_string(), "singbox".to_string()));
    }
    let scheme = if s.protocol == "AMNEZIAWG" { "awg" } else { "wireguard" };
    format!(
        "{}://{}@{}:{}?{}{}",
        scheme,
        share_link_enc(&s.secret_key),
        sl_host(s),
        s.port,
        sl_join_params(&params),
        sl_fragment(s)
    )
}

fn sl_build_vmess(s: &CpServer) -> String {
    let net = s.transport.network.as_str();
    let is_grpc = net == "grpc";
    let is_kcp = net == "kcp" || net == "mkcp";
    let mut fields: Vec<(&str, String)> = vec![
        ("v", "2".to_string()),
        ("ps", s.remark.clone()),
        ("add", s.address.clone()),
        ("port", s.port.to_string()),
        ("id", s.user_id.clone()),
        ("aid", s.alter_id.unwrap_or(0).to_string()),
        ("scy", s.vmess_security.clone()),
        ("net", net.to_string()),
        (
            "type",
            (if is_grpc { &s.transport.mode } else { &s.transport.header_type })
                .clone()
                .unwrap_or_else(|| "none".to_string()),
        ),
        (
            "host",
            (if is_grpc { &s.transport.authority } else { &s.transport.host })
                .clone()
                .unwrap_or_default(),
        ),
        (
            "path",
            (if is_grpc {
                &s.transport.service_name
            } else if is_kcp {
                &s.transport.seed
            } else {
                &s.transport.path
            })
            .clone()
            .unwrap_or_default(),
        ),
    ];
    if !is_grpc {
        if let Some(v) = &s.transport.mode {
            if cp_not_blank(v) {
                fields.push(("mode", v.clone()));
            }
        }
    }
    if let Some(v) = &s.transport.xhttp_extra {
        if cp_not_blank(v) {
            fields.push(("extra", v.clone()));
        }
    }
    if let Some(v) = &s.transport.final_mask {
        if cp_not_blank(v) {
            fields.push(("fm", v.clone()));
        }
    }
    fields.push(("tls", s.tls.security.clone()));
    fields.push(("sni", s.tls.sni.clone().unwrap_or_default()));
    fields.push(("alpn", s.tls.alpn.clone().unwrap_or_default()));
    fields.push(("fp", s.tls.fingerprint.clone().unwrap_or_default()));
    fields.push(("cs", s.tls.cipher_suites.clone().unwrap_or_default()));
    let mut push_nb = |key: &'static str, value: &Option<String>| {
        if let Some(v) = value {
            if cp_not_blank(v) {
                fields.push((key, v.clone()));
            }
        }
    };
    push_nb("pbk", &s.tls.public_key);
    push_nb("sid", &s.tls.short_id);
    push_nb("spx", &s.tls.spider_x);
    push_nb("pqv", &s.tls.mldsa65_verify);
    push_nb("ech", &s.tls.ech_config_list);
    push_nb("vcn", &s.tls.verify_peer_cert_by_name);
    push_nb("pcs", &s.pinned_cert_sha256);
    if s.tls.allow_insecure {
        fields.push(("allowInsecure", "1".to_string()));
    }
    if s.run_on_sing_box {
        fields.push(("core", "singbox".to_string()));
    }
    // kotlinx Json.encodeToString of the insertion-ordered object:
    // compact, string escaping as in json_escape.
    let mut payload = String::from("{");
    for (i, (key, value)) in fields.iter().enumerate() {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str(&format!("\"{}\":\"{}\"", json_escape(key), json_escape(value)));
    }
    payload.push('}');
    format!("vmess://{}", b64_encode(payload.as_bytes()))
}

fn sl_build_shadowsocks(s: &CpServer) -> String {
    let method = s.shadowsocks_method.as_deref().unwrap_or("aes-256-gcm");
    let creds = b64_encode(format!("{}:{}", method, s.user_id).as_bytes());
    let params: Vec<(String, String)> = sl_common_stream_params(s)
        .into_iter()
        .filter(|(k, v)| !(k == "type" && v == "tcp"))
        .collect();
    let query = sl_join_params(&params);
    let q = if cp_is_blank(&query) {
        String::new()
    } else {
        format!("?{query}")
    };
    format!("ss://{}@{}:{}{}{}", creds, sl_host(s), s.port, q, sl_fragment(s))
}

/// ShareLink.build dispatch, verbatim per protocol.
pub fn share_link_build(s: &CpServer) -> String {
    match s.protocol {
        "VMESS" => sl_build_vmess(s),
        "VLESS" => sl_build_uri("vless", &s.user_id.clone(), s),
        "TROJAN" => sl_build_uri("trojan", &s.user_id.clone(), s),
        "SHADOWSOCKS" => sl_build_shadowsocks(s),
        "SOCKS" | "HTTP" => sl_build_user_pass(s),
        "HYSTERIA" => {
            let credential = if cp_is_blank(&s.secret_key) {
                s.user_id.clone()
            } else {
                s.secret_key.clone()
            };
            sl_build_uri("hysteria2", &credential, s)
        }
        "WIREGUARD" | "AMNEZIAWG" => sl_build_wireguard(s),
        // MASQUE (the wire parser admits no other protocol).
        _ => sl_build_masque(s),
    }
}

/// share_link_build op: ServerConfig wire in, "ok\n<base64 link>" out.
pub fn share_link_build_op(input: &str) -> Option<String> {
    let server = sl_parse_wire(input)?;
    Some(profile_ok_str(&share_link_build(&server)))
}

#[cfg(test)]
mod share_link_tests {
    use super::*;

    fn srv(protocol: &'static str) -> CpServer {
        CpServer::new(protocol, String::new(), "example.com".to_string(), 443)
    }

    #[test]
    fn subscription_used_golden() {
        assert_eq!(subscription_used_op("upload=\ndownload=").as_deref(), Some(""));
        assert_eq!(subscription_used_op("upload=5\ndownload=").as_deref(), Some("5"));
        assert_eq!(subscription_used_op("upload=\ndownload=7").as_deref(), Some("7"));
        assert_eq!(subscription_used_op("upload=5\ndownload=7").as_deref(), Some("12"));
        assert_eq!(subscription_used_op("download=-3\nupload=5").as_deref(), Some("2"));
        // Kotlin Long overflow wraps.
        assert_eq!(
            subscription_used_op("upload=9223372036854775807\ndownload=1").as_deref(),
            Some("-9223372036854775808")
        );
        assert_eq!(subscription_used_op("upload=01\ndownload="), None);
        assert_eq!(subscription_used_op("upload=5"), None);
        assert_eq!(subscription_used_op("upload=5\nupload=6\ndownload="), None);
        assert_eq!(subscription_used_op("upload=x\ndownload="), None);
        assert_eq!(subscription_used_op(""), None);
    }

    #[test]
    fn subscription_is_geph_golden() {
        assert_eq!(subscription_is_geph_op("geph"), "1");
        assert_eq!(subscription_is_geph_op(""), "0");
        assert_eq!(subscription_is_geph_op("Geph"), "0");
        assert_eq!(subscription_is_geph_op("geph "), "0");
    }

    #[test]
    fn share_link_enc_golden() {
        assert_eq!(share_link_enc("abcXYZ019-_.~"), "abcXYZ019-_.~");
        assert_eq!(share_link_enc("a b/c+d=e&f#g"), "a%20b%2Fc%2Bd%3De%26f%23g");
        assert_eq!(share_link_enc("é"), "%C3%A9");
        assert_eq!(share_link_enc(""), "");
        assert_eq!(
            share_link_enc_op(&b64_encode("a b".as_bytes())),
            Some(profile_ok_str("a%20b"))
        );
        assert_eq!(share_link_enc_op(""), Some(profile_ok_str("")));
        assert_eq!(share_link_enc_op("YQ"), None); // non-canonical base64
    }

    #[test]
    fn share_link_vless_full_golden() {
        let mut s = srv("VLESS");
        s.remark = "My Server".to_string();
        s.user_id = "uuid-1".to_string();
        s.encryption = String::new();
        s.flow = Some("xtls-rprx-vision".to_string());
        s.transport.network = "ws".to_string();
        s.transport.host = Some("cdn.example.com".to_string());
        s.transport.path = Some("/ws?ed=2048".to_string());
        s.tls.security = "tls".to_string();
        s.tls.sni = Some("sni.example.com".to_string());
        s.tls.alpn = Some("h2,http/1.1".to_string());
        s.tls.fingerprint = Some("chrome".to_string());
        s.tls.public_key = Some("PBK".to_string());
        s.tls.short_id = Some("ab".to_string());
        s.tls.spider_x = Some("/sp".to_string());
        s.tls.ech_config_list = Some("ECH".to_string());
        s.tls.cipher_suites = Some("cs1".to_string());
        s.tls.verify_peer_cert_by_name = Some("vcn.example.com".to_string());
        s.tls.mldsa65_verify = Some("PQV".to_string());
        s.tls.allow_insecure = true;
        s.pinned_cert_sha256 = Some("PCS".to_string());
        s.run_on_sing_box = true;
        assert_eq!(
            share_link_build(&s),
            "vless://uuid-1@example.com:443?type=ws&security=tls&host=cdn.example.com&path=%2Fws%3Fed%3D2048&sni=sni.example.com&alpn=h2%2Chttp%2F1.1&fp=chrome&pbk=PBK&sid=ab&spx=%2Fsp&ech=ECH&cs=cs1&pcs=PCS&vcn=vcn.example.com&pqv=PQV&allowInsecure=1&core=singbox&encryption=none&flow=xtls-rprx-vision#My%20Server"
        );
    }

    #[test]
    fn share_link_trojan_and_ipv6_golden() {
        let mut s = srv("TROJAN");
        s.address = "2001:db8::1".to_string();
        s.user_id = "p@ss word".to_string();
        assert_eq!(
            share_link_build(&s),
            "trojan://p%40ss%20word@[2001:db8::1]:443?type=tcp"
        );
    }

    #[test]
    fn share_link_hysteria_golden() {
        let mut s = srv("HYSTERIA");
        s.remark = "Hy".to_string();
        s.secret_key = "authkey".to_string();
        s.user_id = "ignored".to_string();
        s.tls.security = "tls".to_string();
        s.tls.sni = Some("hy.example.com".to_string());
        s.obfs_password = Some("obfspw".to_string());
        s.port_hopping = Some("20000-30000".to_string());
        s.hop_interval = Some("30".to_string());
        s.pinned_cert_sha256 = Some("PIN".to_string());
        s.bandwidth_up = Some("50".to_string());
        s.bandwidth_down = Some("100".to_string());
        assert_eq!(
            share_link_build(&s),
            "hysteria2://authkey@example.com:443?type=tcp&security=tls&sni=hy.example.com&obfs=salamander&obfs-password=obfspw&mport=20000-30000&hopInterval=30&pinSHA256=PIN&upmbps=50&downmbps=100#Hy"
        );
        // Blank secret falls back to userId; blank remark, no fragment.
        s.secret_key = "  ".to_string();
        s.remark = " ".to_string();
        assert!(share_link_build(&s).starts_with("hysteria2://ignored@example.com:443?"));
        assert!(!share_link_build(&s).contains('#'));
    }

    #[test]
    fn share_link_vmess_golden() {
        let mut s = srv("VMESS");
        s.remark = "VM WS".to_string();
        s.address = "vm.example.com".to_string();
        s.port = 8443;
        s.user_id = "uuid-vm".to_string();
        s.transport.network = "ws".to_string();
        s.transport.host = Some("cdn.example.com".to_string());
        s.transport.path = Some("/ws".to_string());
        s.tls.security = "tls".to_string();
        s.tls.sni = Some("sni.example.com".to_string());
        assert_eq!(
            share_link_build(&s),
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0gV1MiLCJhZGQiOiJ2bS5leGFtcGxlLmNvbSIsInBvcnQiOiI4NDQzIiwiaWQiOiJ1dWlkLXZtIiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsInR5cGUiOiJub25lIiwiaG9zdCI6ImNkbi5leGFtcGxlLmNvbSIsInBhdGgiOiIvd3MiLCJ0bHMiOiJ0bHMiLCJzbmkiOiJzbmkuZXhhbXBsZS5jb20iLCJhbHBuIjoiIiwiZnAiOiIiLCJjcyI6IiJ9"
        );

        let mut g = srv("VMESS");
        g.address = "g.example.com".to_string();
        g.user_id = "uuid-g".to_string();
        g.alter_id = Some(2);
        g.vmess_security = "aes-128-gcm".to_string();
        g.transport.network = "grpc".to_string();
        g.transport.mode = Some("gun".to_string());
        g.transport.authority = Some("auth.example.com".to_string());
        g.transport.service_name = Some("svc".to_string());
        g.transport.xhttp_extra = Some("{\"x\":1}".to_string());
        g.transport.final_mask = Some("mask".to_string());
        g.tls.security = "reality".to_string();
        g.tls.alpn = Some("h2".to_string());
        g.tls.fingerprint = Some("chrome".to_string());
        g.tls.cipher_suites = Some("cs1".to_string());
        g.tls.public_key = Some("PBK".to_string());
        g.tls.short_id = Some("ab".to_string());
        g.tls.spider_x = Some("/sp".to_string());
        g.tls.mldsa65_verify = Some("PQV".to_string());
        g.tls.ech_config_list = Some("ECH".to_string());
        g.tls.verify_peer_cert_by_name = Some("vcn.example.com".to_string());
        g.pinned_cert_sha256 = Some("PCS".to_string());
        g.tls.allow_insecure = true;
        g.run_on_sing_box = true;
        assert_eq!(
            share_link_build(&g),
            "vmess://eyJ2IjoiMiIsInBzIjoiIiwiYWRkIjoiZy5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6InV1aWQtZyIsImFpZCI6IjIiLCJzY3kiOiJhZXMtMTI4LWdjbSIsIm5ldCI6ImdycGMiLCJ0eXBlIjoiZ3VuIiwiaG9zdCI6ImF1dGguZXhhbXBsZS5jb20iLCJwYXRoIjoic3ZjIiwiZXh0cmEiOiJ7XCJ4XCI6MX0iLCJmbSI6Im1hc2siLCJ0bHMiOiJyZWFsaXR5Iiwic25pIjoiIiwiYWxwbiI6ImgyIiwiZnAiOiJjaHJvbWUiLCJjcyI6ImNzMSIsInBiayI6IlBCSyIsInNpZCI6ImFiIiwic3B4IjoiL3NwIiwicHF2IjoiUFFWIiwiZWNoIjoiRUNIIiwidmNuIjoidmNuLmV4YW1wbGUuY29tIiwicGNzIjoiUENTIiwiYWxsb3dJbnNlY3VyZSI6IjEiLCJjb3JlIjoic2luZ2JveCJ9"
        );
    }

    #[test]
    fn share_link_shadowsocks_and_user_pass_golden() {
        let mut s = srv("SHADOWSOCKS");
        s.port = 8388;
        s.user_id = "pass".to_string();
        assert_eq!(
            share_link_build(&s),
            "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388"
        );
        s.tls.security = "tls".to_string();
        s.remark = "SS".to_string();
        assert_eq!(
            share_link_build(&s),
            "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388?security=tls#SS"
        );
        // Blank method is kept (only null defaults).
        s.shadowsocks_method = Some(String::new());
        assert!(share_link_build(&s).starts_with("ss://OnBhc3M=@"));

        let mut socks = srv("SOCKS");
        socks.port = 1080;
        socks.username = "user".to_string();
        socks.user_id = "pass".to_string();
        assert_eq!(
            share_link_build(&socks),
            "socks://dXNlcjpwYXNz@example.com:1080"
        );

        let mut http = srv("HTTP");
        http.port = 8080;
        http.user_id = "pass".to_string();
        http.transport.headers = Some("{\"A\":\"b\"}".to_string());
        assert_eq!(
            share_link_build(&http),
            "http://OnBhc3M=@example.com:8080?headers=%7B%22A%22%3A%22b%22%7D"
        );

        let mut bare = srv("SOCKS");
        bare.port = 1080;
        assert_eq!(share_link_build(&bare), "socks://example.com:1080");
    }

    #[test]
    fn share_link_wireguard_awg_golden() {
        let mut s = srv("WIREGUARD");
        s.port = 51820;
        s.secret_key = "priv/key=".to_string();
        s.peer_public_key = "pubkey=".to_string();
        s.pre_shared_key = Some("psk=".to_string());
        s.local_addresses = vec!["10.0.0.2/32".to_string(), "fd00::2/128".to_string()];
        s.reserved = Some("1,2,3".to_string());
        s.wireguard_mtu = Some(1280);
        s.wireguard_keepalive = Some(25);
        s.dns_servers = vec!["1.1.1.1".to_string()];
        s.allowed_ips = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
        s.remark = "WG".to_string();
        assert_eq!(
            share_link_build(&s),
            "wireguard://priv%2Fkey%3D@example.com:51820?publickey=pubkey%3D&presharedkey=psk%3D&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&reserved=1%2C2%2C3&mtu=1280&keepalive=25&dns=1.1.1.1&allowedips=0.0.0.0%2F0%2C%3A%3A%2F0#WG"
        );

        // AWG entries: KEYS order regardless of map order, blanks and
        // unknown keys dropped; empty params still emit "?".
        let mut a = srv("AMNEZIAWG");
        a.port = 51820;
        a.secret_key = "priv".to_string();
        a.awg = vec![
            ("h1".to_string(), "1".to_string()),
            ("jc".to_string(), "4".to_string()),
            ("jmin".to_string(), " ".to_string()),
            ("bogus".to_string(), "x".to_string()),
        ];
        assert_eq!(
            share_link_build(&a),
            "awg://priv@example.com:51820?jc=4&h1=1"
        );

        let mut empty = srv("WIREGUARD");
        empty.port = 51820;
        empty.secret_key = "priv".to_string();
        assert_eq!(
            share_link_build(&empty),
            "wireguard://priv@example.com:51820?"
        );
    }

    #[test]
    fn share_link_masque_golden() {
        let mut s = srv("MASQUE");
        s.username = "user".to_string();
        s.user_id = "pass".to_string();
        s.tls.sni = Some("sni.example.com".to_string());
        s.tls.alpn = Some("h3".to_string());
        s.tls.allow_insecure = true;
        s.dns_servers = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
        s.secret_key = "priv".to_string();
        s.peer_public_key = "pub".to_string();
        s.local_addresses = vec!["172.16.0.2/32".to_string()];
        s.remark = "MQ".to_string();
        assert_eq!(
            share_link_build(&s),
            "masque://user:pass@example.com:443?sni=sni.example.com&alpn=h3&allowInsecure=1&dns=1.1.1.1%2C8.8.8.8&privatekey=priv&publickey=pub&address=172.16.0.2%2F32#MQ"
        );

        let mut user_only = srv("MASQUE");
        user_only.username = "user".to_string();
        assert_eq!(
            share_link_build(&user_only),
            "masque://user@example.com:443"
        );

        let bare = srv("MASQUE");
        assert_eq!(share_link_build(&bare), "masque://example.com:443");
    }

    #[test]
    fn share_link_wire_op_golden_and_malformed() {
        let b64 = |v: &str| b64_encode(v.as_bytes());
        let wire = [
            "protocol=VLESS".to_string(),
            format!("remark={}", b64("R")),
            format!("address={}", b64("example.com")),
            "port=443".to_string(),
            format!("userId={}", b64("uuid-1")),
            format!("encryption={}", b64("none")),
            format!("vmessSecurity={}", b64("auto")),
            format!("transport.network={}", b64("tcp")),
            format!("tls.security={}", b64("")),
            "tls.allowInsecure=0".to_string(),
            format!("username={}", b64("")),
            format!("secretKey={}", b64("")),
            format!("peerPublicKey={}", b64("")),
            "awg.count=0".to_string(),
            "localAddresses.count=0".to_string(),
            "dnsServers.count=0".to_string(),
            "allowedIps.count=0".to_string(),
            "runOnSingBox=0".to_string(),
        ]
        .join("\n");
        assert_eq!(
            share_link_build_op(&wire),
            Some(profile_ok_str(
                "vless://uuid-1@example.com:443?type=tcp&encryption=none#R"
            ))
        );
        // Malformed wire never guesses: Kotlin fallback runs.
        assert_eq!(share_link_build_op(""), None);
        assert_eq!(share_link_build_op(&format!("{wire}\nbogus=1")), None);
        assert_eq!(share_link_build_op(&format!("{wire}\nport=443")), None);
        assert_eq!(
            share_link_build_op(&wire.replace("protocol=VLESS", "protocol=BOGUS")),
            None
        );
        assert_eq!(
            share_link_build_op(&wire.replace("port=443", "port=0443")),
            None
        );
        assert_eq!(
            share_link_build_op(&wire.replace(
                &format!("remark={}", b64("R")),
                "remark=UQ"
            )),
            None
        );
        assert_eq!(
            share_link_build_op(&wire.replace("dnsServers.count=0", "dnsServers.count=1")),
            None
        );
    }
}

// Golden tests for the XrayJsonBuilder port: each wire input was
// captured from the Kotlin wire encoder (rustBrainCall stubbed to
// record and return null, so the original Kotlin bodies ran) and
// each expected output is the fields those bodies returned,
// produced by running XrayJsonBuilder.kt and its dependencies
// against kotlinx-serialization 1.11.0 (the version in
// gradle/libs.versions.toml) with secureRandomToken stubbed to
// "T".repeat(length) and hasAesGcmHardware() stubbed true.
// Fields are joined with "@@FIELD@@" lines, null as "@@NULL@@".
#[cfg(test)]
mod xj_tests {
    use super::*;

    fn render(wire: &str) -> String {
        let out = xray_json_op(wire).expect("rust op returned None (would fall back)");
        let fields = xj_unframe_all(&out).expect("malformed rust wire output");
        fields
            .iter()
            .map(|f| f.clone().unwrap_or_else(|| "@@NULL@@".to_string()))
            .collect::<Vec<_>>()
            .join("\n@@FIELD@@\n")
    }


    #[test]
    fn xj_golden_build_vless_ws_default() {
        assert_eq!(render(r##"5
build
5
VLESS
8
vless-ws
11
example.com
3
443
36
11111111-2222-3333-4444-555555555555
-1
4
none
4
auto
16
xtls-rprx-vision
-1
2
ws
-1
15
cdn.example.com
11
/ws?ed=2048
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
3
tls
15
sni.example.com
6
chrome
11
h2,http/1.1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "example.com",
                        "port": 443,
                        "users": [
                            {
                                "id": "11111111-2222-3333-4444-555555555555",
                                "encryption": "none",
                                "level": 8,
                                "flow": "xtls-rprx-vision"
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {
                    "path": "/ws?ed=2048",
                    "host": "cdn.example.com"
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "sni.example.com",
                    "fingerprint": "chrome",
                    "alpn": [
                        "h2",
                        "http/1.1"
                    ]
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_trojan_grpc_rich_options() {
        assert_eq!(render(r##"5
build
6
TROJAN
6
trojan
18
trojan.example.org
4
8443
11
trojan-pass
-1
4
none
4
auto
-1
-1
4
grpc
-1
-1
-1
-1
5
multi
3
svc
16
auth.example.org
-1
-1
-1
-1
-1
-1
7
reality
17
www.microsoft.com
7
firefox
-1
9
pubkey123
4
abcd
7
/spider
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
4
info
12
IPIfNonMatch
1
1
1
0
1
0
1
1
1
1
1
1
1
1
1
1
1
1
1
3
16
CATEGORY-ADS-ALL
11
CATEGORY-IR
7
PRIVATE
1
2
2
IR
7
PRIVATE
1
0
1
0
1
0
1
5
6
direct
1
2
19
geosite:category-ir
17
domain:example.ir
1
0
0

0

1
0
1
0
1
1
5
block
1
0
1
2
8
geoip:ir
10
1.2.3.0/24
3
443
3
tcp
1
0
1
0
1
1
11
profile:abc
1
1
22
full:proxy.example.com
1
0
0

0

1
0
1
0
1
1
6
direct
1
0
1
0
0

0

1
0
1
1
4
wifi
1
1
5
proxy
1
1
20
geosite:missing-code
1
0
0

0

1
0
1
0
1
1
4
wifi
1
1
11
profile:abc
11
SHADOWSOCKS
2
ss
14
ss.example.com
4
8388
7
ss-pass
-1
4
none
4
auto
-1
22
chacha20-ietf-poly1305
3
tcp
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
0

-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
28
https://dns.google/dns-query
1
0
14
178.22.122.100
1
1
1
8
1
1
8
tlshello
5
10-20
5
10-20
1
0
1
1
5
18080
7
lanuser
19
lan-password-123456
1
1
1
1
1
0
1
1
1
0
1
0
1
1
1
0
41
example.com:1.2.3.4,other.example:5.6.7.8
1
0
2
16
6
reject
-1
1
0
1
0
1
1
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "info",
        "access": ""
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        },
        {
            "tag": "http-in",
            "port": 10809,
            "protocol": "http",
            "listen": "127.0.0.1",
            "settings": {
                "userLevel": 8
            }
        },
        {
            "tag": "socks-lan",
            "port": 18080,
            "protocol": "socks",
            "listen": "0.0.0.0",
            "settings": {
                "auth": "password",
                "accounts": [
                    {
                        "user": "lanuser",
                        "pass": "lan-password-123456"
                    }
                ],
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        },
        {
            "tag": "http-lan",
            "port": 18081,
            "protocol": "http",
            "listen": "0.0.0.0",
            "settings": {
                "accounts": [
                    {
                        "user": "lanuser",
                        "pass": "lan-password-123456"
                    }
                ],
                "userLevel": 8
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": "trojan.example.org",
                        "password": "trojan-pass",
                        "port": 8443,
                        "level": 8
                    }
                ]
            },
            "streamSettings": {
                "network": "grpc",
                "grpcSettings": {
                    "serviceName": "svc",
                    "multiMode": true,
                    "authority": "auth.example.org"
                },
                "security": "reality",
                "realitySettings": {
                    "serverName": "www.microsoft.com",
                    "fingerprint": "firefox",
                    "publicKey": "pubkey123",
                    "shortId": "abcd",
                    "spiderX": "/spider"
                },
                "sockopt": {
                    "dialerProxy": "fragment"
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "out-profile_abc",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": "ss.example.com",
                        "method": "chacha20-ietf-poly1305",
                        "password": "ss-pass",
                        "port": 8388,
                        "level": 8
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "tcpSettings": {
                    "header": {
                        "type": "none"
                    }
                },
                "sockopt": {
                    "dialerProxy": "fragment"
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        },
        {
            "tag": "fragment",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": "tlshello",
                    "length": "10-20",
                    "interval": "10-20"
                }
            }
        }
    ],
    "dns": {
        "hosts": {
            "dns.google": [
                "8.8.8.8",
                "8.8.4.4"
            ],
            "example.com": "1.2.3.4",
            "other.example": "5.6.7.8"
        },
        "servers": [
            "https://dns.google/dns-query",
            {
                "address": "https://dns.google/dns-query",
                "domains": [
                    "full:proxy.example.com"
                ]
            },
            {
                "address": "178.22.122.100",
                "domains": [
                    "geosite:private"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            },
            {
                "address": "178.22.122.100",
                "domains": [
                    "geosite:category-ir",
                    "domain:example.ir"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-0"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {
                "type": "field",
                "inboundTag": [
                    "socks-in"
                ],
                "network": "udp",
                "port": "135,137-139,5353",
                "outboundTag": "block"
            },
            {
                "type": "field",
                "inboundTag": [
                    "socks-in"
                ],
                "ip": [
                    "224.0.0.0/3",
                    "ff00::/8"
                ],
                "outboundTag": "block"
            },
            {
                "type": "field",
                "network": "tcp",
                "port": "853",
                "outboundTag": "block"
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base",
                    "domestic-dns-0"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "geosite:category-ir",
                    "domain:example.ir"
                ]
            },
            {
                "type": "field",
                "outboundTag": "block",
                "ip": [
                    "geoip:ir",
                    "1.2.3.0/24"
                ],
                "port": "443",
                "network": "tcp"
            },
            {
                "type": "field",
                "outboundTag": "out-profile_abc",
                "domain": [
                    "full:proxy.example.com"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "network": "tcp,udp"
            },
            {
                "type": "field",
                "outboundTag": "block",
                "domain": [
                    "geosite:category-ads-all"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "geoip:private"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "geosite:private"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "geoip:ir"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "geosite:category-ir"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_wireguard_awg_resolved() {
        assert_eq!(render(r##"5
build
9
AMNEZIAWG
3
awg
14
wg.example.com
5
51820
0

-1
4
none
4
auto
-1
-1
3
tcp
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
0

-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
1
0
0

9
wg-secret
7
wg-peer
3
psk
5
1,2,3
4
1400
1
3
2
jc
1
5
4
jmin
2
10
2
h1
3
123
-1
-1
-1
-1
1
2
11
10.0.0.2/32
11
fd00::2/128
1
3
7
1.1.1.1
28
https://dns.google/dns-query
10
8.8.8.8:53
2
25
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
1
14
wg.example.com
1
2
11
203.0.113.7
11
2001:db8::7
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "wireguard",
            "settings": {
                "secretKey": "wg-secret",
                "address": [
                    "10.0.0.2/32",
                    "fd00::2/128"
                ],
                "mtu": 1400,
                "reserved": [
                    1,
                    2,
                    3
                ],
                "peers": [
                    {
                        "publicKey": "wg-peer",
                        "preSharedKey": "psk",
                        "endpoint": "wg.example.com:51820",
                        "keepAlive": 25,
                        "allowedIPs": [
                            "0.0.0.0/0",
                            "::/0"
                        ]
                    }
                ],
                "remoteDNS": [
                    "1.1.1.1",
                    "8.8.8.8"
                ],
                "awg": {
                    "Jc": "5",
                    "Jmin": "10",
                    "H1": "123"
                }
            },
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP",
                    "happyEyeballs": {
                        "prioritizeIPv6": false,
                        "interleave": 2
                    }
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "hosts": {
            "wg.example.com": [
                "203.0.113.7",
                "2001:db8::7"
            ],
            "dns.google": [
                "8.8.8.8",
                "8.8.4.4"
            ]
        },
        "servers": [
            "1.1.1.1",
            "https://dns.google/dns-query",
            "8.8.8.8",
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan",
                    "full:wg.example.com"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_hysteria_finalmask() {
        assert_eq!(render(r##"5
build
8
HYSTERIA
3
hy2
14
hy.example.com
3
443
0

-1
4
none
4
auto
-1
-1
8
hysteria
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
112
{"udp":[{"type":"salamander","settings":{"password":"user-obfs"}}],"quicParams":{"initStreamReceiveWindow":123}}
-1
-1
3
tls
14
hy.example.com
-1
2
h3
-1
-1
-1
-1
-1
-1
-1
1
0
0

7
hy-auth
0

-1
-1
-1
1
0
9
obfs-pass
11
20000:30000
5
10-20
-1
1
0
1
0
-1
1
0
3
100
6
50mbps
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
5
10890
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "hysteria",
            "settings": {
                "address": "hy.example.com",
                "port": 443,
                "version": 2
            },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "hy.example.com",
                    "alpn": [
                        "h3"
                    ]
                },
                "hysteriaSettings": {
                    "version": 2,
                    "auth": "hy-auth"
                },
                "sockopt": {
                    "dialerProxy": "chain-out"
                },
                "finalmask": {
                    "udp": [
                        {
                            "type": "salamander",
                            "settings": {
                                "password": "user-obfs"
                            }
                        },
                        {
                            "type": "udphop",
                            "settings": {
                                "mode": "intervalLocal,intervalRemote",
                                "interval": "10-20",
                                "remotePorts": "20000-30000"
                            }
                        }
                    ],
                    "quicParams": {
                        "congestion": "brutal",
                        "brutalUp": "100mbps",
                        "brutalDown": "50mbps",
                        "initStreamReceiveWindow": 123
                    }
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        },
        {
            "tag": "chain-out",
            "protocol": "socks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": 10890,
                        "users": [
                            {
                                "user": "zTTTTTTTTTTT",
                                "pass": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
                            }
                        ]
                    }
                ]
            }
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_masque_warp() {
        assert_eq!(render(r##"5
build
6
MASQUE
4
warp
13
162.159.198.1
3
443
0

-1
4
none
4
auto
-1
-1
6
masque
-1
16
host.example.com
7
/masque
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
3
tls
-1
6
chrome
2
h2
-1
-1
-1
-1
-1
-1
-1
1
0
0

10
 warp-key 
11
 warp-peer 
-1
-1
-1
1
0
-1
-1
-1
-1
1
1
13
172.16.0.2/32
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "masque",
            "settings": {
                "address": "162.159.198.1",
                "port": 443
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "consumer-masque.cloudflareclient.com",
                    "fingerprint": "chrome",
                    "alpn": [
                        "h2"
                    ]
                },
                "masqueSettings": {
                    "host": "host.example.com",
                    "path": "/masque",
                    "warp": {
                        "privateKey": "warp-key",
                        "publicKey": "warp-peer",
                        "address": [
                            "172.16.0.2/32"
                        ]
                    }
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_masque_plain_headers() {
        assert_eq!(render(r##"5
build
6
MASQUE
6
masque
18
masque.example.com
4
8443
5
mpass
-1
4
none
4
auto
-1
-1
6
masque
-1
13
h.example.com
2
/p
-1
-1
-1
-1
38
{"custom":true,"host":"typed-ignored"}
-1
-1
-1
35
X-Test: 1
Authorization: Bearer abc
-1
3
tls
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
1
0
5
muser
0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "masque",
            "settings": {
                "address": "masque.example.com",
                "port": 8443
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "h.example.com",
                    "alpn": [
                        "h3"
                    ]
                },
                "masqueSettings": {
                    "custom": true,
                    "host": "h.example.com",
                    "path": "/p",
                    "headers": {
                        "X-Test": "1",
                        "Authorization": "Bearer abc"
                    },
                    "user": "muser",
                    "pass": "mpass"
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_vmess_singbox_convert() {
        assert_eq!(render(r##"5
build
5
VMESS
8
vmess-sb
14
vm.example.com
3
443
36
aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
1
0
4
none
4
auto
-1
-1
2
ws
-1
14
vm.example.com
11
/vm?ed=1024
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
3
tls
14
vm.example.com
-1
-1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
1
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": "vm.example.com",
                        "port": 443,
                        "users": [
                            {
                                "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                                "alterId": 0,
                                "security": "auto",
                                "level": 8
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {
                    "path": "/vm?ed=1024",
                    "host": "vm.example.com"
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "vm.example.com"
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_socks_http_xhttp() {
        assert_eq!(render(r##"5
build
5
SOCKS
5
socks
9
127.0.0.1
4
1080
2
sp
-1
4
none
4
auto
-1
-1
3
tcp
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
0

-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
1
0
2
su
0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "socks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": 1080,
                        "users": [
                            {
                                "user": "su",
                                "pass": "sp",
                                "level": 8
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "tcpSettings": {
                    "header": {
                        "type": "none"
                    }
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_xhttp_speedtest() {
        assert_eq!(render(r##"5
build
5
VLESS
5
xhttp
14
xh.example.com
3
443
6
uuid-x
-1
4
none
4
auto
-1
-1
5
xhttp
-1
14
xh.example.com
3
/xh
-1
9
packet-up
-1
-1
29
{"xmux":{"maxConcurrency":4}}
-1
-1
-1
-1
-1
3
tls
14
xh.example.com
-1
-1
-1
-1
-1
-1
-1
-1
-1
1
1
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
1
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "xh.example.com",
                        "port": 443,
                        "users": [
                            {
                                "id": "uuid-x",
                                "encryption": "none",
                                "level": 8
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": {
                    "path": "/xh",
                    "host": "xh.example.com",
                    "mode": "packet-up",
                    "extra": {
                        "xmux": {
                            "maxConcurrency": 4
                        }
                    }
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "xh.example.com",
                    "verifyPeerCertByName": "xh.example.com"
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "routing": {
        "domainStrategy": "AsIs",
        "rules": []
    }
}"##);
    }

    #[test]
    fn xj_golden_engine_front_onion() {
        assert_eq!(render(r##"12
engine_front
4
9250
1
1
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
1
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
7
9.9.9.9
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic",
                    "fakedns"
                ],
                "routeOnly": false
            }
        }
    ],
    "fakedns": [
        {
            "ipPool": "198.18.0.0/15",
            "poolSize": 65535
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "socks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": 9250,
                        "users": [
                            {
                                "user": "zTTTTTTTTTTT",
                                "pass": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
                            }
                        ]
                    }
                ]
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        },
        {
            "tag": "dns-out",
            "protocol": "dns"
        }
    ],
    "dns": {
        "servers": [
            "fakedns",
            "tcp://9.9.9.9:53",
            {
                "address": "tcp://9.9.9.9:53",
                "domains": [
                    "domain:msftconnecttest.com",
                    "domain:msftncsi.com"
                ],
                "skipFallback": true
            },
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "inboundTag": [
                    "socks-in"
                ],
                "port": "53",
                "outboundTag": "dns-out"
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "domain": [
                    "domain:onion"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            },
            {
                "type": "field",
                "network": "udp",
                "outboundTag": "block"
            }
        ]
    },
    "policy": {
        "levels": {
            "0": {
                "handshake": 60
            },
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_build_singbox_tuning() {
        assert_eq!(render(r##"7
singbox
286
{"outbounds":[{"type":"vless","tag":"sb","server":"sb.example.com","server_port":443,"uuid":"uuid-sb","tls":{"enabled":true,"server_name":"sb.example.com"},"tcp_fast_open":true,"detour":"hop"},{"type":"socks","tag":"hop","server":"127.0.0.1","server_port":1080,"tcp_keep_alive":"30s"}]}
2
sb
1
1
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
1
1
0
7
firefox
1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
5
10890
1
0
1
0
1
0
1
0
5
10808
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "singbox",
            "settings": {
                "config": {
                    "outbounds": [
                        {
                            "type": "vless",
                            "tag": "sb",
                            "server": "sb.example.com",
                            "server_port": 443,
                            "uuid": "uuid-sb",
                            "tls": {
                                "enabled": true,
                                "server_name": "sb.example.com",
                                "fragment": true,
                                "utls": {
                                    "enabled": true,
                                    "fingerprint": "firefox"
                                }
                            },
                            "tcp_fast_open": true,
                            "detour": "hop",
                            "multiplex": {
                                "enabled": true,
                                "protocol": "h2mux",
                                "max_connections": 4
                            }
                        },
                        {
                            "type": "socks",
                            "tag": "hop",
                            "server": "127.0.0.1",
                            "server_port": 1080,
                            "tcp_keep_alive": "30s"
                        }
                    ]
                },
                "use": "sb",
                "viaXray": true
            },
            "streamSettings": {
                "sockopt": {
                    "tcpKeepAliveIdle": 30,
                    "dialerProxy": "chain-out"
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        },
        {
            "tag": "chain-out",
            "protocol": "socks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": 10890,
                        "users": [
                            {
                                "user": "zTTTTTTTTTTT",
                                "pass": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
                            }
                        ]
                    }
                ]
            }
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan",
                    "full:sb.example.com"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_chain_xray_serverless() {
        assert_eq!(render(r##"5
chain
1
2
10
serverless
254
{"outbounds":[{"tag":"direct","protocol":"freedom","streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}},{"tag":"proxy","protocol":"vless","settings":{}}],"routing":{"rules":[{"type":"field","network":"tcp","port":"443","outboundTag":"direct"}]}}
4
xray
5
VLESS
8
vless-ws
11
example.com
3
443
36
11111111-2222-3333-4444-555555555555
-1
4
none
4
auto
16
xtls-rprx-vision
-1
2
ws
-1
15
cdn.example.com
11
/ws?ed=2048
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
3
tls
15
sni.example.com
6
chrome
11
h2,http/1.1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "example.com",
                        "port": 443,
                        "users": [
                            {
                                "id": "11111111-2222-3333-4444-555555555555",
                                "encryption": "none",
                                "level": 8,
                                "flow": "xtls-rprx-vision"
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {
                    "path": "/ws?ed=2048",
                    "host": "cdn.example.com"
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "sni.example.com",
                    "fingerprint": "chrome",
                    "alpn": [
                        "h2",
                        "http/1.1"
                    ]
                },
                "sockopt": {
                    "dialerProxy": "serverless"
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "serverless",
            "protocol": "freedom",
            "streamSettings": {
                "finalmask": {
                    "tcp": [
                        {
                            "type": "fragment"
                        }
                    ]
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_chain_two_xray() {
        assert_eq!(render(r##"5
chain
1
2
4
xray
6
TROJAN
6
trojan
18
trojan.example.org
4
8443
11
trojan-pass
-1
4
none
4
auto
-1
-1
4
grpc
-1
-1
-1
-1
5
multi
3
svc
16
auth.example.org
-1
-1
-1
-1
-1
-1
7
reality
17
www.microsoft.com
7
firefox
-1
9
pubkey123
4
abcd
7
/spider
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
4
xray
5
VLESS
8
vless-ws
11
example.com
3
443
36
11111111-2222-3333-4444-555555555555
-1
4
none
4
auto
16
xtls-rprx-vision
-1
2
ws
-1
15
cdn.example.com
11
/ws?ed=2048
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
3
tls
15
sni.example.com
6
chrome
11
h2,http/1.1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "example.com",
                        "port": 443,
                        "users": [
                            {
                                "id": "11111111-2222-3333-4444-555555555555",
                                "encryption": "none",
                                "level": 8,
                                "flow": "xtls-rprx-vision"
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {
                    "path": "/ws?ed=2048",
                    "host": "cdn.example.com"
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "sni.example.com",
                    "fingerprint": "chrome",
                    "alpn": [
                        "h2",
                        "http/1.1"
                    ]
                },
                "sockopt": {
                    "dialerProxy": "proxy-h0"
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "proxy-h0",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": "trojan.example.org",
                        "password": "trojan-pass",
                        "port": 8443,
                        "level": 8
                    }
                ]
            },
            "streamSettings": {
                "network": "grpc",
                "grpcSettings": {
                    "serviceName": "svc",
                    "multiMode": true,
                    "authority": "auth.example.org"
                },
                "security": "reality",
                "realitySettings": {
                    "serverName": "www.microsoft.com",
                    "fingerprint": "firefox",
                    "publicKey": "pubkey123",
                    "shortId": "abcd",
                    "spiderX": "/spider"
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_autoselect_mixed() {
        assert_eq!(render(r##"10
autoselect
1
4
6
server
2
p1
5
VLESS
8
vless-ws
11
example.com
3
443
36
11111111-2222-3333-4444-555555555555
-1
4
none
4
auto
16
xtls-rprx-vision
-1
2
ws
-1
15
cdn.example.com
11
/ws?ed=2048
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
3
tls
15
sni.example.com
6
chrome
11
h2,http/1.1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
6
custom
2
p2
216
{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"c.example.com","port":443,"password":"x"}]},"streamSettings":{"sockopt":{"dialerProxy":"hop"}}},{"tag":"hop","protocol":"freedom"}]}
6
server
2
p3
5
VLESS
3
bad
15
bad.example.com
3
443
0

-1
4
none
4
auto
-1
-1
4
quic
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
0

-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
7
singbox
2
p4
105
{"outbounds":[{"type":"trojan","tag":"sb2","server":"sb2.example.com","server_port":443,"password":"y"}]}
-1
0

1
3
2
30
2
10
2
25
1
1
2
p2
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic"
                ],
                "routeOnly": false
            }
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "autoselect",
            "settings": {
                "outbounds": [
                    "proxy@0",
                    "proxy@1",
                    "proxy@2"
                ],
                "probeURL": "https://www.gstatic.com/generate_204",
                "fallbackProbeURL": "https://cp.cloudflare.com/generate_204",
                "probeTimeout": "3s",
                "activeInterval": "30s",
                "sweepInterval": "10m",
                "switchRatio": 0.25,
                "retry": true,
                "initial": "proxy@1"
            }
        },
        {
            "tag": "proxy@0",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "example.com",
                        "port": 443,
                        "users": [
                            {
                                "id": "11111111-2222-3333-4444-555555555555",
                                "encryption": "none",
                                "level": 8,
                                "flow": "xtls-rprx-vision"
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {
                    "path": "/ws?ed=2048",
                    "host": "cdn.example.com"
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "sni.example.com",
                    "fingerprint": "chrome",
                    "alpn": [
                        "h2",
                        "http/1.1"
                    ]
                }
            }
        },
        {
            "tag": "proxy@1",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": "c.example.com",
                        "port": 443,
                        "password": "x"
                    }
                ]
            },
            "streamSettings": {
                "sockopt": {
                    "dialerProxy": "proxy@1/hop"
                }
            }
        },
        {
            "tag": "proxy@1/hop",
            "protocol": "freedom"
        },
        {
            "tag": "proxy@2",
            "protocol": "singbox",
            "settings": {
                "config": {
                    "outbounds": [
                        {
                            "type": "trojan",
                            "tag": "sb2",
                            "server": "sb2.example.com",
                            "server_port": 443,
                            "password": "y"
                        }
                    ]
                },
                "viaXray": true
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        }
    ],
    "dns": {
        "servers": [
            "https://1.1.1.1/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan",
                    "full:sb2.example.com"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}
@@FIELD@@
3
@@FIELD@@
proxy@0
@@FIELD@@
p1
@@FIELD@@
proxy@1
@@FIELD@@
p2
@@FIELD@@
proxy@2
@@FIELD@@
p4
@@FIELD@@
1
@@FIELD@@
p3"##);
    }

    #[test]
    fn xj_golden_normalize_raw() {
        assert_eq!(render(r##"9
normalize
1085
{
          // comment
          "log": {"logLevel": "warning", "access": ""},
          "inbounds": [{"tag":"socks-in","port":9999,"protocol":"socks","listen":"0.0.0.0","settings":{"auth":"noauth","udp":true}}],
          "outbounds": [
            {"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"t.example.com","port":443,"password":"x","flow":"xtls-rprx-vision"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"t.example.com"}}},
            {"tag":"direct","protocol":"freedom"}
          ],
          "routing": {"domainStrategy":"AsIs","rules":[{"type":"field","domain":["geosite:cn","domain:keep.example"],"outboundTag":"direct"},{"type":"field","ip":["geoip:cn"],"outboundTag":"direct"}]},
          "dns": {"servers":["8.8.8.8"]},
          "policy": {"levels":{"8":{"connIdle":60}},"system":{"statsInboundUplink":true}},
          "api": {"tag":"api","listen":"0.0.0.0:8080"},
          "env": {"xray.browser.dialer": "0.0.0.0:1234"},
          "customKey": {"keep": [1, 2.5, true, null]}
        }
5
10808
1
0
1
0
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": true
            },
            "listen": "127.0.0.1",
            "port": 10808
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": "t.example.com",
                        "port": 443,
                        "password": "x"
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "t.example.com",
                    "verifyPeerCertByName": "t.example.com"
                }
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom"
        }
    ],
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "domain": [
                    "domain:keep.example"
                ],
                "outboundTag": "direct"
            }
        ]
    },
    "dns": {
        "servers": [
            "8.8.8.8"
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 60
            }
        },
        "system": {
            "statsInboundUplink": true,
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "api": {
        "tag": "api",
        "listen": "127.0.0.1:8080"
    },
    "env": {
        "xray.browser.dialer": "127.0.0.1:1234"
    },
    "customKey": {
        "keep": [
            1,
            2.5,
            true,
            null
        ]
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_carrier_attach() {
        assert_eq!(render(r##"7
carrier
198
{"inbounds":[],"outbounds":[{"tag":"proxy","protocol":"vless","streamSettings":{"network":"ws","sockopt":{"dialerProxy":"fragment"}}},{"tag":"fragment","protocol":"freedom"}],"routing":{"rules":[]}}
5
10890
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "inbounds": [],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vless",
            "streamSettings": {
                "network": "ws",
                "sockopt": {
                    "dialerProxy": "chain-out"
                }
            }
        },
        {
            "tag": "chain-out",
            "protocol": "socks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": 10890,
                        "users": [
                            {
                                "user": "zTTTTTTTTTTT",
                                "pass": "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"
                            }
                        ]
                    }
                ]
            }
        }
    ],
    "routing": {
        "rules": []
    }
}"##);
    }

    #[test]
    fn xj_golden_stream_dns_variants() {
        assert_eq!(render(r##"10
stream_dns
24
udp://[2001:db8::1]:5353
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"tcp://[2001:db8::1]:5353"##);
    }

    #[test]
    fn xj_golden_dns_server_address_case() {
        assert_eq!(render(r##"18
dns_server_address
10
8.8.8.8:53
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"8.8.8.8"##);
    }

    #[test]
    fn xj_golden_dns_server_address_null() {
        assert_eq!(render(r##"18
dns_server_address
10
dns.google
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"@@NULL@@"##);
    }

    #[test]
    fn xj_golden_is_ip_literal_case() {
        assert_eq!(render(r##"13
is_ip_literal
11
2001:db8::1
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"1"##);
    }

    #[test]
    fn xj_golden_hop_interval_case() {
        assert_eq!(render(r##"12
hop_interval
5
10-5s
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"10-10"##);
    }

    #[test]
    fn xj_golden_masque_headers_json() {
        assert_eq!(render(r##"14
masque_headers
35
{"A":"1","B":2,"C":{"nested":true}}
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{"A":"1","B":2}"##);
    }

    #[test]
    fn xj_golden_masque_headers_lines() {
        assert_eq!(render(r##"14
masque_headers
22
Host: x
X-A: 1; X-B: 2
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{"X-A":"1","X-B":"2"}"##);
    }

    #[test]
    fn xj_golden_final_mask_case() {
        assert_eq!(render(r##"10
final_mask
29
{"tcp":[{"type":"fragment"}]}
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{"tcp":[{"type":"fragment"}]}"##);
    }

    #[test]
    fn xj_golden_merge_final_mask_case() {
        assert_eq!(render(r##"16
merge_final_mask
70
{"udp":[{"type":"salamander"},{"type":"udphop"}],"quicParams":{"a":1}}
61
{"udp":[{"type":"udphop"}],"quicParams":{"b":2},"extra":true}
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{"extra":true,"udp":[{"type":"salamander"},{"type":"udphop"}],"quicParams":{"a":1,"b":2}}"##);
    }

    #[test]
    fn xj_golden_references_geo_case() {
        assert_eq!(render(r##"14
references_geo
49
{"routing":{"rules":[{"domain":["geosite:cn"]}]}}
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"1"##);
    }

    #[test]
    fn xj_golden_with_socks_port_case() {
        assert_eq!(render(r##"15
with_socks_port
65
{"inbounds":[{"tag":"socks-in","port":10808,"protocol":"socks"}]}
5
10808
5
20808
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{"inbounds":[{"tag":"socks-in","port":20808,"protocol":"socks"}]}"##);
    }

    #[test]
    fn xj_golden_lift_and_tun_noise() {
        assert_eq!(render(r##"11
lift_custom
138
{"outbounds":[{"tag":"proxy","protocol":"vless","mux":{"enabled":true},"proxySettings":{"tag":"hop"}},{"tag":"hop","protocol":"freedom"}]}
6
member
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"1
@@FIELD@@
2
@@FIELD@@
{"tag":"member","protocol":"vless","proxySettings":{"tag":"member/hop"}}
@@FIELD@@
{"tag":"member/hop","protocol":"freedom"}"##);
    }

    #[test]
    fn xj_golden_tun_noise_case() {
        assert_eq!(render(r##"9
tun_noise
8
socks-in
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"2
@@FIELD@@
{"type":"field","inboundTag":["socks-in"],"network":"udp","port":"135,137-139,5353","outboundTag":"block"}
@@FIELD@@
{"type":"field","inboundTag":["socks-in"],"ip":["224.0.0.0/3","ff00::/8"],"outboundTag":"block"}"##);
    }

    #[test]
    fn xj_golden_fake_dns_local() {
        assert_eq!(render(r##"5
build
5
VLESS
8
vless-ws
11
example.com
3
443
36
11111111-2222-3333-4444-555555555555
-1
4
none
4
auto
16
xtls-rprx-vision
-1
2
ws
-1
15
cdn.example.com
11
/ws?ed=2048
-1
-1
-1
-1
-1
-1
-1
-1
-1
-1
3
tls
15
sni.example.com
6
chrome
11
h2,http/1.1
-1
-1
-1
-1
-1
-1
-1
1
0
0

0

0

-1
-1
-1
1
0
-1
-1
-1
-1
1
0
1
0
-1
1
0
-1
-1
1
0
5
10808
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
3
21
domain:direct.example
10
10.0.0.0/8
9
# comment
1
1
11
ads.example
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
1
36
https://cloudflare-dns.com/dns-query
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
1
1
1
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{
    "log": {
        "logLevel": "warning",
        "access": "none"
    },
    "inbounds": [
        {
            "tag": "socks-in",
            "port": 10808,
            "protocol": "socks",
            "listen": "127.0.0.1",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "userLevel": 8
            },
            "sniffing": {
                "enabled": true,
                "destOverride": [
                    "http",
                    "tls",
                    "quic",
                    "fakedns"
                ],
                "routeOnly": false
            }
        }
    ],
    "fakedns": [
        {
            "ipPool": "198.18.0.0/15",
            "poolSize": 65535
        }
    ],
    "outbounds": [
        {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "example.com",
                        "port": 443,
                        "users": [
                            {
                                "id": "11111111-2222-3333-4444-555555555555",
                                "encryption": "none",
                                "level": 8,
                                "flow": "xtls-rprx-vision"
                            }
                        ]
                    }
                ]
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {
                    "path": "/ws?ed=2048",
                    "host": "cdn.example.com"
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "sni.example.com",
                    "fingerprint": "chrome",
                    "alpn": [
                        "h2",
                        "http/1.1"
                    ]
                }
            },
            "mux": {
                "enabled": false,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        },
        {
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIP"
                }
            }
        },
        {
            "tag": "block",
            "protocol": "blackhole"
        },
        {
            "tag": "dns-out",
            "protocol": "dns"
        }
    ],
    "dns": {
        "hosts": {
            "cloudflare-dns.com": [
                "104.16.248.249",
                "104.16.249.249"
            ]
        },
        "servers": [
            "fakedns",
            "https://cloudflare-dns.com/dns-query",
            "https://1.1.1.1/dns-query",
            {
                "address": "https://1.1.1.1/dns-query",
                "domains": [
                    "domain:msftconnecttest.com",
                    "domain:msftncsi.com"
                ],
                "skipFallback": true
            },
            {
                "address": "1.1.1.1",
                "domains": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ],
                "skipFallback": true,
                "tag": "domestic-dns-base"
            }
        ],
        "tag": "dns-module",
        "queryStrategy": "UseIPv4"
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "inboundTag": [
                    "socks-in"
                ],
                "port": "53",
                "outboundTag": "dns-out"
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "inboundTag": [
                    "domestic-dns-base"
                ]
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "inboundTag": [
                    "dns-module"
                ]
            },
            {
                "type": "field",
                "outboundTag": "block",
                "domain": [
                    "ads.example"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:direct.example"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "10.0.0.0/8"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                ]
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "domain:localhost",
                    "domain:local",
                    "domain:lan"
                ]
            }
        ]
    },
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
                "statsUserUplink": false,
                "statsUserDownlink": false
            }
        },
        "system": {
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    },
    "stats": {}
}"##);
    }

    #[test]
    fn xj_golden_normalize_speedtest() {
        assert_eq!(render(r##"9
normalize
407
{"inbounds":[{"tag":"socks-in","port":9999,"protocol":"socks","listen":"0.0.0.0"}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"proxy","protocol":"vless","mux":{"enabled":true},"settings":{"vnext":[{"address":"a.example.com","port":443,"users":[{"id":"u"}]}]}}],"routing":{"rules":[{"type":"field","network":"tcp","port":"443","outboundTag":"proxy"}]},"dns":{"servers":["8.8.8.8"]},"stats":{}}
5
10808
1
1
1
1
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
7
warning
4
AsIs
1
1
1
0
1
0
1
0
1
1
1
0
1
0
1
0
1
0
1
0
1
0
1
0
1
0
-1
1
0
1
0
0

1
5
2
30
2
10
2
30
1
1
-1
25
https://1.1.1.1/dns-query
1
0
7
1.1.1.1
1
0
1
8
1
0
8
tlshello
5
10-20
5
10-20
1
0
1
0
1
0
1
0
1
0
1
1
1
0
0

1
0
2
16
6
reject
-1
1
0
1
0
1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{"inbounds":[],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"a.example.com","port":443,"users":[{"id":"u"}]}]}},{"tag":"direct","protocol":"freedom"}]}"##);
    }

    #[test]
    fn xj_golden_lift_serverless_case() {
        assert_eq!(render(r##"15
lift_serverless
149
{"outbounds":[{"tag":"direct","protocol":"freedom","streamSettings":{"finalmask":{"udp":[{"type":"udphop"}]}}},{"tag":"other","protocol":"freedom"}]}
1
1
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"1
@@FIELD@@
{"tag":"serverless","protocol":"freedom","streamSettings":{"finalmask":{"udp":[{"type":"udphop"}]}}}"##);
    }

    #[test]
    fn xj_golden_singbox_outbound_case() {
        assert_eq!(render(r##"16
singbox_outbound
150
{"outbounds":[{"type":"naive","tag":"nv","server":"nv.example.com","server_port":443,"tls":{"enabled":true,"utls":{"enabled":true},"fragment":true}}]}
-1
5
proxy
9
chain-out
1
0
5
h2mux
1
4
1
0
1
0
1
0
1
0
1
0
1
0
0

1
0
12
zTTTTTTTTTTT
48
TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
1
1
"##), r##"{"tag":"proxy","protocol":"singbox","settings":{"config":{"outbounds":[{"type":"naive","tag":"nv","server":"nv.example.com","server_port":443,"tls":{"enabled":true}}]},"viaXray":true},"streamSettings":{"sockopt":{"dialerProxy":"chain-out"}}}"##);
    }

    #[test]
    fn xj_throw_conditions_fall_back() {
        // Removed transport, empty chain, no auto-select members,
        // missing session token for the engine front, malformed
        // wire: all None so the Kotlin body throws verbatim.
        let fields = |items: &[Option<&str>]| xj_frame(items);
        assert!(xray_json_op("junk").is_none());
        assert!(xray_json_op(&fields(&[Some("nope")])).is_none());
    }
}


// ---------- PerAppConfigRouting (domain/config/PerAppConfigRouting.kt) ----------
//
// Pure logic mirrored from PerAppConfigRouting.kt: supports() and
// build() (exit selection, fragment retag/detour remap, DNS/route
// assembly, fail-closed Unsupported). It reuses the mirrors already
// in this file for its dependencies: ConfigParser.parse (cp_parse)
// + SingBoxConvert canRun/outbound/isEndpoint (xj_sb_*) for link
// servers, SingBoxJson lenient parse + pretty encode (sbc_*) for
// fragments and the result. Kotlin keeps the original bodies
// verbatim as fallback when the native library is absent or this
// returns None (malformed wire, empty routes so the Kotlin
// require() throws verbatim, a ConfigParser/SingBoxJson input this
// mirror cannot decide exactly).
//
// Two inputs stay on the Kotlin side of the wire, as with
// xray_json's env trailer: profile.unsealed() (Sealed decryption
// and the Ikev2-on-sing-box source transform are not pure) and
// SingBoxLinks.parse(link).fragment for Link profiles (that parser
// is not mirrored yet; the Kotlin wire encoder supplies its result
// or null, and the decision of when it is used -- and the
// Unsupported when it is absent -- is made here, exactly as
// exitOf does). LocalProxyAuth.current and hasAesGcmHardware()
// travel in the env trailer. The managed-core flag
// (aether/psiphon/geph settings present on the original profile)
// is a plain source-type check the encoder reports, like
// engine_kind's flags.
//
// Wire framing matches singbox_*/xray_json: each field is "-1\n"
// (null) or "<utf16-count>\n<chars>\n". One op, perapp_routing,
// first field the mode:
//   supports: profile, env -> framed "1"/"0"
//   build:    default profile, route count, per route (package,
//             profile id, present flag, profile when present),
//             localSocks count, per entry (profile id, port), env
//             -> framed ("ok", json) or ("unsupported", profileName)
// A profile is: id, name, managed flag, unsealed source kind
// ("link"/"singbox"/"other"), sing-box json or null, link or null,
// SingBoxLinks fragment or null. Booleans travel as "1"/"0".
// Fail-closed is preserved exactly: no direct/freedom outbound is
// ever emitted, a missing or unsupported assigned profile is an
// "unsupported" result naming it (Kotlin rethrows Unsupported),
// and only the first fragment entry's type is checked against
// direct/block/selector/urltest, as in the Kotlin body.

struct PaProfile {
    id: String,
    name: String,
    managed: bool,
    kind: String,
    json: Option<String>,
    link: Option<String>,
    fragment: Option<String>,
}

struct PaExit {
    tag: String,
    outbounds: Vec<SbcVal>,
    endpoints: Vec<SbcVal>,
}

/// Unsupported mirrors PerAppConfigRouting.Unsupported(profileName);
/// Fallback returns None from the op so the Kotlin body runs.
enum PaErr {
    Unsupported(String),
    Fallback,
}

type PaResult<T> = Result<T, PaErr>;

fn pa_profile(input: &mut XjIn) -> Option<PaProfile> {
    Some(PaProfile {
        id: input.str()?,
        name: input.str()?,
        managed: input.bool()?,
        kind: input.str()?,
        json: input.opt_str()?,
        link: input.opt_str()?,
        fragment: input.opt_str()?,
    })
}

/// SingBoxLinks.handles, exact (including percent-decoded query
/// keys for the hysteria1 form). Fallback when a key cannot be
/// percent-decoded exactly.
fn pa_singbox_handles(link: &str) -> PaResult<bool> {
    let trimmed = xj_trim(link);
    let scheme = match trimmed.find("://") {
        Some(i) => trimmed[..i].to_lowercase(),
        None => String::new(),
    };
    const SCHEMES: &[&str] = &[
        "tuic", "anytls", "hysteria", "naive+https", "naive+quic", "socks4", "socks4a",
        "snell", "sudoku", "juicity", "shadowquic", "mierus", "tt",
    ];
    if !SCHEMES.contains(&scheme.as_str()) {
        return Ok(false);
    }
    if scheme != "hysteria" {
        return Ok(true);
    }
    // isHysteria1: no userinfo, carries auth/obfs/upmbps params.
    let rest = &trimmed[trimmed.find("://").unwrap() + 3..];
    let authority = rest
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    if authority.contains('@') {
        return Ok(false);
    }
    // queryOf(rest): substringAfter('?', "").substringBefore('#'),
    // percent-decoded keys, empty parts dropped.
    let query = match rest.find('?') {
        Some(i) => &rest[i + 1..],
        None => "",
    };
    let query = query.split('#').next().unwrap_or("");
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let key = part.split('=').next().unwrap_or("");
        let key = cp_percent_decode(key).map_err(|_| PaErr::Fallback)?;
        if matches!(key.as_str(), "auth" | "obfsParam" | "upmbps" | "protocol" | "peer") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// VpnProfile.standardLink on the unsealed profile.
fn pa_standard_link(profile: &PaProfile) -> PaResult<Option<String>> {
    let link = match profile.kind.as_str() {
        "link" | "singbox" => profile.link.clone(),
        _ => None,
    };
    match link {
        Some(link) if !pa_singbox_handles(&link)? => Ok(Some(link)),
        _ => Ok(None),
    }
}

fn pa_server_from_cp(cp: CpServer) -> Option<XjServer> {
    Some(XjServer {
        protocol: XjProtocol::from_name(cp.protocol)?,
        remark: cp.remark,
        address: cp.address,
        port: cp.port,
        user_id: cp.user_id,
        alter_id: cp.alter_id,
        encryption: cp.encryption,
        vmess_security: cp.vmess_security,
        flow: cp.flow,
        shadowsocks_method: cp.shadowsocks_method,
        transport: XjTransport {
            network: cp.transport.network,
            header_type: cp.transport.header_type,
            host: cp.transport.host,
            path: cp.transport.path,
            seed: cp.transport.seed,
            mode: cp.transport.mode,
            service_name: cp.transport.service_name,
            authority: cp.transport.authority,
            xhttp_extra: cp.transport.xhttp_extra,
            kcp_mtu: cp.transport.kcp_mtu,
            kcp_tti: cp.transport.kcp_tti,
            final_mask: cp.transport.final_mask,
            headers: cp.transport.headers,
            xdrive_settings: cp.transport.xdrive_settings,
        },
        tls: XjTls {
            security: cp.tls.security,
            sni: cp.tls.sni,
            fingerprint: cp.tls.fingerprint,
            alpn: cp.tls.alpn,
            public_key: cp.tls.public_key,
            short_id: cp.tls.short_id,
            spider_x: cp.tls.spider_x,
            ech_config_list: cp.tls.ech_config_list,
            cipher_suites: cp.tls.cipher_suites,
            verify_peer_cert_by_name: cp.tls.verify_peer_cert_by_name,
            mldsa65_verify: cp.tls.mldsa65_verify,
            allow_insecure: cp.tls.allow_insecure,
        },
        username: cp.username,
        secret_key: cp.secret_key,
        peer_public_key: cp.peer_public_key,
        pre_shared_key: cp.pre_shared_key,
        reserved: cp.reserved,
        wireguard_mtu: cp.wireguard_mtu,
        awg_entries: cp.awg,
        obfs_password: cp.obfs_password,
        port_hopping: cp.port_hopping,
        hop_interval: cp.hop_interval,
        pinned_cert_sha256: cp.pinned_cert_sha256,
        local_addresses: cp.local_addresses,
        dns_servers: cp.dns_servers,
        wireguard_keepalive: cp.wireguard_keepalive,
        allowed_ips: cp.allowed_ips,
        bandwidth_up: cp.bandwidth_up,
        bandwidth_down: cp.bandwidth_down,
        run_on_sing_box: cp.run_on_sing_box,
    })
}

/// PerAppConfigRouting.fragmentExit.
fn pa_fragment_exit(profile: &PaProfile, fragment: &str, tag: &str) -> PaResult<PaExit> {
    // SingBoxJson.parse failure is Unsupported in Kotlin, but this
    // mirror also fails inputs kotlinx accepts (depth cap, lone
    // surrogates); fall back so Kotlin decides exactly. A parsed
    // non-object is Unsupported here, as in Kotlin.
    let root = sbc_parse(fragment).ok_or(PaErr::Fallback)?;
    let root_fields = match root.as_obj() {
        Some(fields) => fields.clone(),
        None => return Err(PaErr::Unsupported(profile.name.clone())),
    };
    let entries = |key: &str| -> Vec<Vec<(String, SbcVal)>> {
        root_fields
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.as_arr())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_obj().cloned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let outbounds = entries("outbounds");
    let endpoints = entries("endpoints");
    let all: Vec<&Vec<(String, SbcVal)>> = outbounds.iter().chain(endpoints.iter()).collect();
    if all.is_empty() {
        return Err(PaErr::Unsupported(profile.name.clone()));
    }
    // A per-app exit must never be a direct/block/selector
    // outbound: that would silently send the assigned app
    // outside the tunnel.
    let first_type = all[0]
        .iter()
        .find(|(k, _)| k == "type")
        .and_then(|(_, v)| v.content_or_null())
        .map(|s| s.to_lowercase());
    if matches!(
        first_type.as_deref(),
        Some("direct" | "block" | "selector" | "urltest")
    ) {
        return Err(PaErr::Unsupported(profile.name.clone()));
    }
    // Retag every entry under this exit's namespace and remap
    // detour references, so two profiles that both call their
    // outbound "proxy" cannot collide or cross-wire. The rename
    // map is Kotlin's toMap(): duplicate old tags, last wins; a
    // missing/JsonNull tag is the null key.
    let mut renamed: Vec<(Option<String>, String)> = Vec::new();
    for (index, entry) in all.iter().enumerate() {
        let old = entry
            .iter()
            .find(|(k, _)| k == "tag")
            .and_then(|(_, v)| v.content_or_null())
            .map(|s| s.to_string());
        let new = if index == 0 {
            tag.to_string()
        } else {
            format!("{tag}-{index}")
        };
        if let Some(slot) = renamed.iter_mut().find(|(k, _)| *k == old) {
            slot.1 = new;
        } else {
            renamed.push((old, new));
        }
    }
    let retag = |entry: &Vec<(String, SbcVal)>, index: usize| -> SbcVal {
        SbcVal::Obj(
            entry
                .iter()
                .map(|(key, value)| {
                    let value = if key == "tag" {
                        xj_s(&if index == 0 {
                            tag.to_string()
                        } else {
                            format!("{tag}-{index}")
                        })
                    } else if key == "detour" && xj_is_prim(value) {
                        let old = value.content_or_null().map(|s| s.to_string());
                        match renamed.iter().find(|(k, _)| *k == old) {
                            Some((_, new)) => xj_s(new),
                            None => value.clone(),
                        }
                    } else {
                        value.clone()
                    };
                    (key.clone(), value)
                })
                .collect(),
        )
    };
    Ok(PaExit {
        tag: tag.to_string(),
        outbounds: outbounds
            .iter()
            .enumerate()
            .map(|(i, entry)| retag(entry, i))
            .collect(),
        endpoints: endpoints
            .iter()
            .enumerate()
            .map(|(i, entry)| retag(entry, outbounds.len() + i))
            .collect(),
    })
}

/// PerAppConfigRouting.exitOf on the unsealed profile.
fn pa_exit_of(profile: &PaProfile, tag: &str, env: &XjEnv) -> PaResult<PaExit> {
    // linkServer: standardLink parsed by ConfigParser; a parse
    // failure is a null linkServer and falls through to the
    // source branch, exactly as runCatching { }.getOrNull() does.
    if let Some(link) = pa_standard_link(profile)? {
        match cp_parse(&link) {
            Ok(cp) => {
                let server = pa_server_from_cp(cp).ok_or(PaErr::Fallback)?;
                if !xj_sb_can_run(&server) {
                    return Err(PaErr::Unsupported(profile.name.clone()));
                }
                // Kotlin outbound() require()s canRun, checked
                // above; a None here is a mirror gap, fall back.
                let built = xj_sb_outbound(&server, tag, env).ok_or(PaErr::Fallback)?;
                return Ok(if xj_sb_is_endpoint(&server) {
                    PaExit {
                        tag: tag.to_string(),
                        outbounds: Vec::new(),
                        endpoints: vec![built],
                    }
                } else {
                    PaExit {
                        tag: tag.to_string(),
                        outbounds: vec![built],
                        endpoints: Vec::new(),
                    }
                });
            }
            Err(CpErr::Fallback) => return Err(PaErr::Fallback),
            Err(_) => {}
        }
    }
    let fragment = match profile.kind.as_str() {
        "singbox" => profile
            .json
            .clone()
            .ok_or_else(|| PaErr::Unsupported(profile.name.clone()))?,
        "link" => profile
            .fragment
            .clone()
            .ok_or_else(|| PaErr::Unsupported(profile.name.clone()))?,
        _ => return Err(PaErr::Unsupported(profile.name.clone())),
    };
    pa_fragment_exit(profile, &fragment, tag)
}

fn pa_supports(profile: &PaProfile, env: &XjEnv) -> PaResult<bool> {
    if profile.managed {
        return Ok(true);
    }
    match pa_exit_of(profile, "probe", env) {
        Ok(_) => Ok(true),
        Err(PaErr::Unsupported(_)) => Ok(false),
        Err(PaErr::Fallback) => Err(PaErr::Fallback),
    }
}

fn pa_build(
    default_profile: &PaProfile,
    routes: Vec<(String, String, Option<PaProfile>)>,
    local_socks: &[(String, i32)],
    env: &XjEnv,
) -> PaResult<String> {
    // LinkedHashMap<String, Exit> keyed by profile id.
    let mut exits: Vec<(String, PaExit)> = Vec::new();
    fn exit_for(
        exits: &mut Vec<(String, PaExit)>,
        profile: &PaProfile,
        local_socks: &[(String, i32)],
        env: &XjEnv,
    ) -> PaResult<String> {
        if let Some((_, exit)) = exits.iter().find(|(id, _)| *id == profile.id) {
            return Ok(exit.tag.clone());
        }
        let tag = format!("app-{}", exits.len());
        let exit = match local_socks.iter().find(|(id, _)| *id == profile.id) {
            Some((_, port)) => {
                let mut fields: Vec<(&str, SbcVal)> = vec![
                    ("type", xj_s("socks")),
                    ("tag", xj_s(&tag)),
                    ("server", xj_s("127.0.0.1")),
                    ("server_port", xj_i(*port)),
                    ("version", xj_s("5")),
                ];
                // 3.4.23: per-app local core requires the token.
                if let Some((user, pass)) = &env.auth {
                    fields.push(("username", xj_s(user)));
                    fields.push(("password", xj_s(pass)));
                }
                PaExit {
                    tag: tag.clone(),
                    outbounds: vec![xj_obj(fields)],
                    endpoints: Vec::new(),
                }
            }
            None => pa_exit_of(profile, &tag, env)?,
        };
        exits.push((profile.id.clone(), exit));
        Ok(tag)
    }

    let default_tag = exit_for(&mut exits, default_profile, local_socks, env)?;
    // routes.entries.sortedBy { it.key }: Kotlin String ordering
    // is UTF-16 code-unit order.
    let mut sorted = routes;
    sorted.sort_by(|a, b| {
        a.0.encode_utf16()
            .collect::<Vec<_>>()
            .cmp(&b.0.encode_utf16().collect::<Vec<_>>())
    });
    let mut package_rules: Vec<(String, String)> = Vec::new();
    for (pkg, profile_id, profile) in &sorted {
        let profile = match profile {
            Some(profile) => profile,
            None => return Err(PaErr::Unsupported(profile_id.clone())),
        };
        let tag = exit_for(&mut exits, profile, local_socks, env)?;
        package_rules.push((pkg.clone(), tag));
    }

    let dns_tag = |exit_tag: &str| format!("dns-{exit_tag}");
    let outbounds: Vec<SbcVal> = exits
        .iter()
        .flat_map(|(_, exit)| exit.outbounds.iter().cloned())
        .collect();
    let endpoints: Vec<SbcVal> = exits
        .iter()
        .flat_map(|(_, exit)| exit.endpoints.iter().cloned())
        .collect();
    let mut config: Vec<(&str, SbcVal)> = vec![
        (
            "log",
            xj_obj(vec![("level", xj_s("warn")), ("timestamp", xj_b(true))]),
        ),
        (
            "dns",
            xj_obj(vec![
                (
                    "servers",
                    SbcVal::Arr(
                        exits
                            .iter()
                            .map(|(_, exit)| {
                                xj_obj(vec![
                                    ("type", xj_s("udp")),
                                    ("tag", xj_s(&dns_tag(&exit.tag))),
                                    ("server", xj_s("8.8.8.8")),
                                    ("detour", xj_s(&exit.tag)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "rules",
                    SbcVal::Arr(
                        package_rules
                            .iter()
                            .map(|(pkg, tag)| {
                                xj_obj(vec![
                                    ("package_name", SbcVal::Arr(vec![xj_s(pkg)])),
                                    ("server", xj_s(&dns_tag(tag))),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("final", xj_s(&dns_tag(&default_tag))),
                ("strategy", xj_s("prefer_ipv4")),
            ]),
        ),
    ];
    if !outbounds.is_empty() {
        config.push(("outbounds", SbcVal::Arr(outbounds)));
    }
    if !endpoints.is_empty() {
        config.push(("endpoints", SbcVal::Arr(endpoints)));
    }
    let mut route_rules: Vec<SbcVal> = vec![
        xj_obj(vec![("action", xj_s("sniff"))]),
        xj_obj(vec![("protocol", xj_s("dns")), ("action", xj_s("hijack-dns"))]),
    ];
    for (pkg, tag) in &package_rules {
        route_rules.push(xj_obj(vec![
            ("package_name", SbcVal::Arr(vec![xj_s(pkg)])),
            ("outbound", xj_s(tag)),
        ]));
    }
    config.push((
        "route",
        xj_obj(vec![
            ("rules", SbcVal::Arr(route_rules)),
            ("final", xj_s(&default_tag)),
            ("auto_detect_interface", xj_b(true)),
            ("default_domain_resolver", xj_s(&dns_tag(&default_tag))),
        ]),
    ));
    Ok(sbc_encode(&xj_obj(config)))
}

pub fn perapp_routing_op(input: &str) -> Option<String> {
    let fields = xj_unframe_all(input)?;
    let mut input = XjIn { fields, pos: 0 };
    let mode = input.str()?;
    let result = match mode.as_str() {
        "supports" => {
            let profile = pa_profile(&mut input)?;
            let env = input.env()?;
            if input.pos != input.fields.len() {
                return None;
            }
            match pa_supports(&profile, &env) {
                Ok(yes) => xj_frame(&[Some(if yes { "1" } else { "0" })]),
                Err(_) => return None,
            }
        }
        "build" => {
            let default_profile = pa_profile(&mut input)?;
            let route_count = input.count()?;
            if route_count == 0 {
                // Kotlin require() throws verbatim in the fallback.
                return None;
            }
            let mut routes = Vec::new();
            for _ in 0..route_count {
                let pkg = input.str()?;
                let profile_id = input.str()?;
                let profile = if input.bool()? {
                    Some(pa_profile(&mut input)?)
                } else {
                    None
                };
                routes.push((pkg, profile_id, profile));
            }
            let socks_count = input.count()?;
            let mut local_socks = Vec::new();
            for _ in 0..socks_count {
                local_socks.push((input.str()?, input.int()?));
            }
            let env = input.env()?;
            if input.pos != input.fields.len() {
                return None;
            }
            match pa_build(&default_profile, routes, &local_socks, &env) {
                Ok(json) => xj_frame(&[Some("ok"), Some(&json)]),
                Err(PaErr::Unsupported(name)) => {
                    xj_frame(&[Some("unsupported"), Some(&name)])
                }
                Err(PaErr::Fallback) => return None,
            }
        }
        _ => return None,
    };
    Some(result)
}

#[cfg(test)]
mod pa_tests {
    use super::*;

    fn wire(fields: Vec<Option<String>>) -> String {
        xj_frame(&fields.iter().map(|f| f.as_deref()).collect::<Vec<_>>())
    }

    fn prof(
        id: &str,
        name: &str,
        managed: bool,
        kind: &str,
        json: Option<&str>,
        link: Option<&str>,
        fragment: Option<&str>,
    ) -> Vec<Option<String>> {
        vec![
            Some(id.to_string()),
            Some(name.to_string()),
            Some(if managed { "1" } else { "0" }.to_string()),
            Some(kind.to_string()),
            json.map(|s| s.to_string()),
            link.map(|s| s.to_string()),
            fragment.map(|s| s.to_string()),
        ]
    }

    fn socks_prof(id: &str, host: &str) -> Vec<Option<String>> {
        prof(
            id,
            id,
            false,
            "link",
            None,
            Some(&format!("socks://user:pass@{host}:1080#{id}")),
            None,
        )
    }

    fn env(auth: Option<(&str, &str)>) -> Vec<Option<String>> {
        vec![
            auth.map(|(u, _)| u.to_string()),
            auth.map(|(_, p)| p.to_string()),
            Some("0".to_string()),
        ]
    }

    fn build_wire(
        default: Vec<Option<String>>,
        routes: Vec<(String, String, Option<Vec<Option<String>>>)>,
        local_socks: Vec<(String, i32)>,
        auth: Option<(&str, &str)>,
    ) -> String {
        let mut fields = vec![Some("build".to_string())];
        fields.extend(default);
        fields.push(Some(routes.len().to_string()));
        for (pkg, profile_id, profile) in routes {
            fields.push(Some(pkg));
            fields.push(Some(profile_id));
            fields.push(Some(if profile.is_some() { "1" } else { "0" }.to_string()));
            if let Some(profile) = profile {
                fields.extend(profile);
            }
        }
        fields.push(Some(local_socks.len().to_string()));
        for (id, port) in local_socks {
            fields.push(Some(id));
            fields.push(Some(port.to_string()));
        }
        fields.extend(env(auth));
        wire(fields)
    }

    fn result_fields(out: &str) -> Vec<Option<String>> {
        xj_unframe_all(out).unwrap()
    }

    // Golden: PerAppConfigRouting.build over the three socks
    // profiles of PerAppConfigRoutingTest, SingBoxJson.encode
    // pretty form. Routes are passed unsorted on purpose.
    const GOLDEN: &str = r#"{
    "log": {
        "level": "warn",
        "timestamp": true
    },
    "dns": {
        "servers": [
            {
                "type": "udp",
                "tag": "dns-app-0",
                "server": "8.8.8.8",
                "detour": "app-0"
            },
            {
                "type": "udp",
                "tag": "dns-app-1",
                "server": "8.8.8.8",
                "detour": "app-1"
            },
            {
                "type": "udp",
                "tag": "dns-app-2",
                "server": "8.8.8.8",
                "detour": "app-2"
            }
        ],
        "rules": [
            {
                "package_name": [
                    "com.instagram.android"
                ],
                "server": "dns-app-1"
            },
            {
                "package_name": [
                    "org.telegram.messenger"
                ],
                "server": "dns-app-2"
            }
        ],
        "final": "dns-app-0",
        "strategy": "prefer_ipv4"
    },
    "outbounds": [
        {
            "type": "socks",
            "tag": "app-0",
            "server": "198.51.100.1",
            "server_port": 1080,
            "version": "5",
            "username": "user",
            "password": "pass"
        },
        {
            "type": "socks",
            "tag": "app-1",
            "server": "198.51.100.2",
            "server_port": 1080,
            "version": "5",
            "username": "user",
            "password": "pass"
        },
        {
            "type": "socks",
            "tag": "app-2",
            "server": "198.51.100.3",
            "server_port": 1080,
            "version": "5",
            "username": "user",
            "password": "pass"
        }
    ],
    "route": {
        "rules": [
            {
                "action": "sniff"
            },
            {
                "protocol": "dns",
                "action": "hijack-dns"
            },
            {
                "package_name": [
                    "com.instagram.android"
                ],
                "outbound": "app-1"
            },
            {
                "package_name": [
                    "org.telegram.messenger"
                ],
                "outbound": "app-2"
            }
        ],
        "final": "app-0",
        "auto_detect_interface": true,
        "default_domain_resolver": "dns-app-0"
    }
}"#;

    #[test]
    fn pa_build_golden_json_equality() {
        let out = perapp_routing_op(&build_wire(
            socks_prof("default", "198.51.100.1"),
            vec![
                (
                    "org.telegram.messenger".to_string(),
                    "telegram".to_string(),
                    Some(socks_prof("telegram", "198.51.100.3")),
                ),
                (
                    "com.instagram.android".to_string(),
                    "insta".to_string(),
                    Some(socks_prof("insta", "198.51.100.2")),
                ),
            ],
            vec![],
            None,
        ))
        .unwrap();
        assert_eq!(
            result_fields(&out),
            vec![Some("ok".to_string()), Some(GOLDEN.to_string())]
        );
        assert!(!GOLDEN.contains("\"direct\"") && !GOLDEN.contains("freedom"));
    }

    #[test]
    fn pa_unsupported_and_missing_fail_closed() {
        let tor = prof("tor", "Tor", false, "other", None, None, None);
        let out = perapp_routing_op(&build_wire(
            socks_prof("default", "198.51.100.1"),
            vec![(
                "com.example.app".to_string(),
                "tor".to_string(),
                Some(tor.clone()),
            )],
            vec![],
            None,
        ))
        .unwrap();
        assert_eq!(
            result_fields(&out),
            vec![Some("unsupported".to_string()), Some("Tor".to_string())]
        );
        let out = perapp_routing_op(&build_wire(
            socks_prof("default", "198.51.100.1"),
            vec![("com.example.app".to_string(), "deleted-id".to_string(), None)],
            vec![],
            None,
        ))
        .unwrap();
        assert_eq!(
            result_fields(&out),
            vec![
                Some("unsupported".to_string()),
                Some("deleted-id".to_string())
            ]
        );
        // supports(): tor no, socks yes, managed core yes.
        let supports = |p: Vec<Option<String>>| {
            let mut fields = vec![Some("supports".to_string())];
            fields.extend(p);
            fields.extend(env(None));
            result_fields(&perapp_routing_op(&wire(fields)).unwrap())
        };
        assert_eq!(supports(tor), vec![Some("0".to_string())]);
        assert_eq!(
            supports(socks_prof("default", "198.51.100.1")),
            vec![Some("1".to_string())]
        );
        assert_eq!(
            supports(prof("aether", "Aether", true, "other", None, None, None)),
            vec![Some("1".to_string())]
        );
    }

    #[test]
    fn pa_local_socks_exit_carries_token_and_no_direct() {
        let out = perapp_routing_op(&build_wire(
            prof("aether", "Aether", true, "other", None, None, None),
            vec![(
                "com.example.app".to_string(),
                "insta".to_string(),
                Some(socks_prof("insta", "198.51.100.2")),
            )],
            vec![("aether".to_string(), 10840)],
            Some(("zuser", "zpass")),
        ))
        .unwrap();
        let fields = result_fields(&out);
        assert_eq!(fields[0].as_deref(), Some("ok"));
        let json = fields[1].as_deref().unwrap();
        assert!(json.contains("\"server\": \"127.0.0.1\""), "{json}");
        assert!(json.contains("\"server_port\": 10840"), "{json}");
        assert!(json.contains("\"username\": \"zuser\""), "{json}");
        assert!(json.contains("\"password\": \"zpass\""), "{json}");
        assert!(!json.contains("\"direct\"") && !json.contains("freedom"), "{json}");
    }

    #[test]
    fn pa_fragment_retag_detour_and_endpoints() {
        let fragment = r#"{"outbounds":[{"type":"vless","tag":"proxy","server":"h","server_port":443,"uuid":"u","detour":"chain"},{"type":"socks","tag":"chain","server":"127.0.0.1","server_port":1080}],"endpoints":[{"type":"wireguard","tag":"wg","detour":"proxy"}]}"#;
        let profile = prof("sb", "SB", false, "singbox", Some(fragment), None, None);
        let out = perapp_routing_op(&build_wire(
            profile.clone(),
            vec![("com.example.app".to_string(), "sb".to_string(), Some(profile))],
            vec![],
            None,
        ))
        .unwrap();
        let fields = result_fields(&out);
        assert_eq!(fields[0].as_deref(), Some("ok"));
        let json = fields[1].as_deref().unwrap();
        // One exit (deduped by profile id), retagged namespace.
        assert_eq!(json.matches("\"tag\": \"dns-app-").count(), 1, "{json}");
        assert!(json.contains("\"tag\": \"app-0\""), "{json}");
        assert!(json.contains("\"tag\": \"app-0-1\""), "{json}");
        assert!(json.contains("\"tag\": \"app-0-2\""), "{json}");
        assert!(json.contains("\"detour\": \"app-0-1\""), "{json}");
        assert!(json.contains("\"detour\": \"app-0\""), "{json}");
        assert!(json.contains("\"endpoints\""), "{json}");
    }

    #[test]
    fn pa_fragment_first_entry_direct_like_fails_closed() {
        for ty in ["direct", "block", "selector", "urltest", "DIRECT"] {
            let fragment = format!(
                "{{\"outbounds\":[{{\"type\":\"{ty}\",\"tag\":\"x\"}}]}}"
            );
            let out = perapp_routing_op(&build_wire(
                socks_prof("default", "198.51.100.1"),
                vec![(
                    "com.example.app".to_string(),
                    "sb".to_string(),
                    Some(prof("sb", "SB", false, "singbox", Some(&fragment), None, None)),
                )],
                vec![],
                None,
            ))
            .unwrap();
            assert_eq!(
                result_fields(&out),
                vec![Some("unsupported".to_string()), Some("SB".to_string())],
                "{ty}"
            );
        }
        // Empty fragment and non-object fragment: Unsupported.
        for fragment in ["{}", "[]", "{\"outbounds\":[]}"] {
            let out = perapp_routing_op(&build_wire(
                socks_prof("default", "198.51.100.1"),
                vec![(
                    "com.example.app".to_string(),
                    "sb".to_string(),
                    Some(prof("sb", "SB", false, "singbox", Some(fragment), None, None)),
                )],
                vec![],
                None,
            ))
            .unwrap();
            assert_eq!(result_fields(&out)[0].as_deref(), Some("unsupported"), "{fragment}");
        }
        // Unparseable fragment: None, Kotlin fallback throws.
        let out = perapp_routing_op(&build_wire(
            socks_prof("default", "198.51.100.1"),
            vec![(
                "com.example.app".to_string(),
                "sb".to_string(),
                Some(prof("sb", "SB", false, "singbox", Some("{nope"), None, None)),
            )],
            vec![],
            None,
        ));
        assert!(out.is_none());
    }

    #[test]
    fn pa_singbox_link_fragment_used_only_when_supplied() {
        let fragment = "{\"outbounds\":[{\"type\":\"tuic\",\"tag\":\"x\",\"server\":\"h\",\"server_port\":443,\"uuid\":\"u\"}]}";
        let link = "tuic://u:p@h:443#x";
        let out = perapp_routing_op(&build_wire(
            socks_prof("default", "198.51.100.1"),
            vec![(
                "com.example.app".to_string(),
                "tuic".to_string(),
                Some(prof("tuic", "Tuic", false, "link", None, Some(link), Some(fragment))),
            )],
            vec![],
            None,
        ))
        .unwrap();
        let fields = result_fields(&out);
        assert_eq!(fields[0].as_deref(), Some("ok"));
        assert!(fields[1].as_deref().unwrap().contains("\"tag\": \"app-1\""));
        // No fragment supplied (SingBoxLinks.parse failed in
        // Kotlin): Unsupported, never the default exit.
        let out = perapp_routing_op(&build_wire(
            socks_prof("default", "198.51.100.1"),
            vec![(
                "com.example.app".to_string(),
                "tuic".to_string(),
                Some(prof("tuic", "Tuic", false, "link", None, Some(link), None)),
            )],
            vec![],
            None,
        ))
        .unwrap();
        assert_eq!(
            result_fields(&out),
            vec![Some("unsupported".to_string()), Some("Tuic".to_string())]
        );
    }

    #[test]
    fn pa_empty_routes_and_malformed_wire_fall_back() {
        assert!(perapp_routing_op("junk").is_none());
        assert!(perapp_routing_op(&build_wire(
            socks_prof("default", "198.51.100.1"),
            vec![],
            vec![],
            None,
        ))
        .is_none());
        // Trailing field: malformed, Kotlin fallback runs.
        let mut fields = vec![Some("supports".to_string())];
        fields.extend(socks_prof("default", "198.51.100.1"));
        fields.extend(env(None));
        fields.push(Some("extra".to_string()));
        assert!(perapp_routing_op(&wire(fields)).is_none());
    }

    #[test]
    fn parity_corpus() {
        fn unesc(s: &str) -> String { s.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\") }
        let mut dir = std::env::current_dir().unwrap();
        let corpus = loop {
            let c = dir.join("docs/parity-corpus");
            if c.is_dir() { break c; }
            assert!(dir.pop(), "parity corpus not found");
        };
        let mut files: Vec<_> = std::fs::read_dir(&corpus).unwrap().filter_map(|e| e.ok()).collect();
        files.sort_by_key(|e| e.file_name());
        assert_eq!(files.len(), 16);
        for entry in files {
            let op = entry.file_name().to_string_lossy().trim_end_matches(".tsv").to_string();
            let text = std::fs::read_to_string(entry.path()).unwrap();
            for line in text.lines() {
                let mut parts = line.splitn(2, '\t');
                let input = unesc(parts.next().unwrap_or(""));
                let expected = unesc(parts.next().unwrap_or(""));
                let got = brain_call(&op, &input).unwrap_or_default();
                if std::env::var("PARITY_PRINT").is_ok() {
                    println!("PARITY\t{}\t{}\t{}", op, input.replace('\n', "\\n"), got.replace('\n', "\\n"));
                } else {
                    assert_eq!(got, expected, "parity {op} input={input:?}");
                }
            }
        }
    }
}
