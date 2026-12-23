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
    let kind = if flag(&m, "crossChain") {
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
    let m = parse_kv(input);
    let kind = m.get("kind").map(|s| s.as_str()).unwrap_or("");
    let proxy_engines = [
        "xray", "sing_box", "psiphon", "aether", "dns_tunnel", "master_dns", "tor", "ssh",
        "sni_spoof", "openconnect", "cross_chain",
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
        _ => return None,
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
    }

    #[test]
    fn proxy_only_decision() {
        assert_eq!(proxy_only("allowProxyOnly=1\nrunMode=ProxyOnly\nkind=aether"), "1");
        assert_eq!(proxy_only("allowProxyOnly=1\nrunMode=Vpn\nkind=aether"), "0");
        assert_eq!(proxy_only("allowProxyOnly=0\nrunMode=ProxyOnly\nkind=xray"), "0");
        assert_eq!(proxy_only("allowProxyOnly=1\nrunMode=ProxyOnly\nkind=ikev2"), "0");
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
