//! Rust migration chunk D (extra 12) — standalone, NOT wired.
//!
//! Mapping (Kotlin -> here), one section per concern; sections are
//! deliberately not mixed (formatting/language never share code paths
//! with cert/port/MTU decisions):
//!  1 port      LocalPorts.kt + LocalPortPicker.kt (jvmMain) +
//!              ZedVpnService.freePairFor
//!  2 mtu       MtuOverhead.kt/MtuOptimizer.kt — only what brain.rs
//!              `mtu_overhead`/`settings_policy` do NOT already do
//!  3 geo       GeoAssets.kt, GeoAutoFetch.kt, GeoCodes.kt,
//!              GeoPayload.kt, ProfileCountry.kt, RulesetItem.kt,
//!              RulesetTransfer.kt
//!  4 probe     TunnelReadiness.kt, CoreProbe.kt, PingService.kt
//!  5 ranking   ConfigRepository.sortByTestResults, AutoSelectUi rows,
//!              EndpointCache.kt, SpeedTestMath.kt, PingCoordinator.kt
//!  6 update    UpdateChecker.kt (+ NudgePolicy)
//!  7 diag      LogBus.kt/AppLog.kt/CoreCrashLog.kt/GephController
//!              scrub — only what brain.rs `log_clean` does NOT do;
//!              every output here is redacted-only
//!  8 cert      CertFiles.kt, SniSpoofLink.kt, PsiphonProfile
//!              sni/ip candidates, SingBoxConvert.pinsOf/problems,
//!              XrayJsonBuilder TLS naming — validation only, no core
//!              change, pinning is never relaxed, NO silent fallback
//!  9 retry     ZedVpnService hold-retry, TunnelReadiness.verify,
//!              GeoAutoFetch RETRY_MS, UsStateExitPolicy,
//!              SubscriptionAutoUpdate/UpdateChecker intervals
//! 10 backup    AppBackup.kt, SettingsBackup.kt, BackupCrypto(.jvm).kt,
//!              ConfigArchive.kt — only what brain.rs `archive_entries`
//!              does NOT do; a secret is never emitted in plaintext
//! 11 format    ui/format/Format.kt — only what brain.rs
//!              `format_bytes`/`format_duration` do NOT already match
//! 12 language  AppSettings.AppLanguage, MainScaffold names, Theme.kt
//!              fa/RTL, Format.ltrIsolate, BidiText.kt, LocaleManager.kt
//!
//! Contract: deterministic `key=value` lines in, `key=value` lines out
//! (a `---` line separates kv head from a raw body where noted).
//! `None` = corrupt/unsupported wire input; the caller MUST fall back
//! to the Kotlin body, except section 8 where `None`/reject is a hard
//! stop (never fall back to a weaker cert/SNI/pin decision).
//!
//! Fallback/shadow plan (all sections): Kotlin stays authoritative.
//! Wire one section at a time behind a shadow compare (run both, log
//! only a mismatch counter, never the payload), require byte-equality
//! on the fixed/boundary/corrupt corpus in the tests below plus the
//! per-section phone check noted at each section, then flip. Port
//! auth (LocalProxyAuth session token on the chosen pair), the MTU
//! cap (1280..=1500) and "no Connected before readiness" are caller
//! invariants this module must never weaken: it only decides, the
//! caller still binds/authenticates/probes for real.

use std::collections::BTreeMap;

// ---------- shared wire helpers ----------

fn kv(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn head_body(input: &str) -> (&str, &str) {
    match input.split_once("\n---\n") {
        Some((h, b)) => (h, b),
        None => match input.strip_prefix("---\n") {
            Some(b) => ("", b),
            None => (input, ""),
        },
    }
}

fn get<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Option<&'a str> {
    m.get(k).map(|s| s.as_str())
}

fn req_i64(m: &BTreeMap<String, String>, k: &str) -> Option<i64> {
    get(m, k)?.parse().ok()
}

fn opt_i64(m: &BTreeMap<String, String>, k: &str, dflt: i64) -> Option<i64> {
    match get(m, k) {
        None | Some("") => Some(dflt),
        Some(v) => v.parse().ok(),
    }
}

fn flag(m: &BTreeMap<String, String>, k: &str) -> bool {
    matches!(get(m, k), Some("1") | Some("true") | Some("yes"))
}

fn csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn csv_i64(v: &str) -> Option<Vec<i64>> {
    if v.trim().is_empty() {
        return Some(Vec::new());
    }
    v.split(',').map(|s| s.trim().parse().ok()).collect()
}

fn out(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

fn b64_decode(v: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = v.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut res = Vec::new();
    for (i, chunk) in clean.chunks(4).enumerate() {
        let last = (i + 1) * 4 == clean.len();
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        if pad > 0 && (!last || pad > 2 || chunk[..4 - pad].contains(&b'=')) {
            return None;
        }
        let mut n: u32 = 0;
        for &b in chunk {
            n = (n << 6) | if b == b'=' { 0 } else { val(b)? };
        }
        res.push((n >> 16) as u8);
        if pad < 2 {
            res.push((n >> 8) as u8);
        }
        if pad < 1 {
            res.push(n as u8);
        }
    }
    Some(res)
}

// ---------- minimal JSON (lenient like the Kotlin Json configs) ----------

#[derive(Debug, Clone, PartialEq)]
enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(pairs) => pairs.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[J]> {
        match self {
            J::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn text(&self, k: &str) -> Option<String> {
        // GeoPayload.text / UpdateChecker.text: string primitives only,
        // trimmed, "" and "null" count as absent (GeoPayload rule is
        // applied by callers that want it via `text_nonnull`).
        self.get(k)?.as_str().map(|s| s.to_string())
    }
}

struct Jp<'a> {
    b: &'a [u8],
    i: usize,
}

impl Jp<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Option<J> {
        if depth > 64 {
            return None;
        }
        self.ws();
        match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut pairs = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Some(J::Obj(pairs));
                }
                loop {
                    self.ws();
                    let key = match self.value(depth + 1)? {
                        J::Str(s) => s,
                        _ => return None,
                    };
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    let v = self.value(depth + 1)?;
                    pairs.push((key, v));
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Some(J::Obj(pairs));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Some(J::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Some(J::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(J::Str),
            b't' => self.lit("true", J::Bool(true)),
            b'f' => self.lit("false", J::Bool(false)),
            b'n' => self.lit("null", J::Null),
            _ => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.i += 1;
                }
                if start == self.i {
                    return None;
                }
                let raw = std::str::from_utf8(&self.b[start..self.i]).ok()?;
                raw.parse::<f64>().ok()?;
                Some(J::Num(raw.to_string()))
            }
        }
    }
    fn lit(&mut self, word: &str, v: J) -> Option<J> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Some(v)
        } else {
            None
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        let s = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
        let n = u32::from_str_radix(s, 16).ok()?;
        self.i += 4;
        Some(n)
    }
    fn string(&mut self) -> Option<String> {
        if self.b.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        let mut s = String::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return Some(s),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'/' => s.push('/'),
                        b'b' => s.push('\u{8}'),
                        b'f' => s.push('\u{c}'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.b.get(self.i) == Some(&b'\\')
                                    && self.b.get(self.i + 1) == Some(&b'u')
                                {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return None;
                                    }
                                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    s.push(char::from_u32(cp)?);
                                } else {
                                    return None;
                                }
                            } else {
                                s.push(char::from_u32(hi)?);
                            }
                        }
                        _ => return None,
                    }
                }
                _ => {
                    // Re-decode one UTF-8 char starting at i-1.
                    let rest = std::str::from_utf8(&self.b[self.i - 1..]).ok()?;
                    let ch = rest.chars().next()?;
                    if (ch as u32) < 0x20 {
                        return None;
                    }
                    s.push(ch);
                    self.i += ch.len_utf8() - 1;
                }
            }
        }
    }
}

fn parse_json(text: &str) -> Option<J> {
    let mut p = Jp {
        b: text.as_bytes(),
        i: 0,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i == p.b.len() {
        Some(v)
    } else {
        None
    }
}

// ---------- 1. local port selection / conflict ----------
// Kotlin: LocalPorts (constants + isInternal, incl. GEPH 10940/10941
// which brain.rs is_internal_port does not know yet),
// LocalPortPicker.pick/pickPair (scan preferred..preferred+span,
// step 1 / step 2, then an OS ephemeral port), ZedVpnService
// .freePairFor (wait for the preferred pair, else pickPair(+2)).
// This decides only; the caller still binds and still applies the
// LocalProxyAuth session token to the chosen pair (port auth is not
// optional and is never decided here).
// Equality: same preferred/taken/occupied -> same port as the Kotlin
// scan. Phone: occupy 10808 with another app, connect, confirm the
// log line names the fallback pair and LAN/auth still work.
// Input: mode=single|pair, preferred, taken=csv, occupied=csv
// (occupied = isFree()==false on device), span (40 single/200 pair),
// waited=0|1 (freePairFor deadline already passed).
pub fn extra12_port_select(input: &str) -> Option<String> {
    let m = kv(input);
    let mode = get(&m, "mode").unwrap_or("single");
    let preferred = req_i64(&m, "preferred")?;
    let taken = csv_i64(get(&m, "taken").unwrap_or(""))?;
    let occupied = csv_i64(get(&m, "occupied").unwrap_or(""))?;
    let pair = match mode {
        "single" => false,
        "pair" => true,
        _ => return None,
    };
    let span = opt_i64(&m, "span", if pair { 200 } else { 40 })?;
    if span < 0 {
        return None;
    }
    let free = |p: i64| !taken.contains(&p) && !occupied.contains(&p);
    let internal = |p: i64| {
        matches!(
            p,
            10808
                | 10809
                | 10811
                | 10817
                | 10820
                | 10821
                | 10830
                | 10831
                | 9250
                | 10890
                | 10940
                | 10941
        ) || (10840..=10879).contains(&p)
    };
    // freePairFor: preferred pair busy and deadline not yet passed ->
    // wait/retry (200 ms), never jump early and never report ready.
    if pair && !flag(&m, "waited") && !(free(preferred) && free(preferred + 1)) {
        return Some(out(&[
            ("action", "wait".into()),
            ("port", preferred.to_string()),
            ("retryMs", "200".into()),
            ("internal", (internal(preferred) as u8).to_string()),
        ]));
    }
    let start = if pair && flag(&m, "waited") && !(free(preferred) && free(preferred + 1)) {
        preferred + 2
    } else {
        preferred
    };
    let limit = if pair {
        (start + span).min(65_535)
    } else {
        (start + span).min(65_536)
    };
    let mut p = start;
    while p < limit {
        if free(p) && (!pair || free(p + 1)) {
            return Some(out(&[
                ("action", "bind".into()),
                ("port", p.to_string()),
                (
                    "pairPort",
                    if pair {
                        (p + 1).to_string()
                    } else {
                        String::new()
                    },
                ),
                ("moved", ((p != preferred) as u8).to_string()),
                ("internal", (internal(p) as u8).to_string()),
                (
                    "policyOk",
                    (((1024..=65_534).contains(&p) && !internal(p) && (!pair || !internal(p + 1)))
                        as u8)
                        .to_string(),
                ),
            ]));
        }
        p += if pair { 2 } else { 1 };
    }
    // Scan exhausted: Kotlin asks the OS for an ephemeral port
    // (ServerSocket(0)); that value is nondeterministic, so the
    // decision is "ephemeral" and the caller performs it.
    Some(out(&[
        ("action", "ephemeral".into()),
        ("port", "0".into()),
        ("moved", "1".into()),
        ("internal", "0".into()),
        ("policyOk", "0".into()),
    ]))
}

// ---------- 2. MTU overhead: only the missing pieces ----------
// brain.rs mtu_overhead already totals the parts and settings_policy
// already resolves ports/DNS. Missing from MtuOverhead.kt /
// MtuOptimizer.kt: explain(), worstCase(), ofServer() flag derivation,
// recommend() with the 1280..=1500 cap, the fits() verdict/retry
// decision, the binary-search step, and target selection.
// Equality: recommend/explain byte-equal to Kotlin. Phone: run the
// MTU optimizer on Wi-Fi and mobile data; recommended stays in cap
// and a VPN-active run still refuses to measure.
// Input modes: recommend(pathMtu, overhead), explain(parts=name:bytes;..),
// worst(ipv6), of_server(security,address), fits(verdicts=csv),
// search(lo,hi,linkMtu), target(server,results=host:0|1;..)
pub fn extra12_mtu_missing(input: &str) -> Option<String> {
    let m = kv(input);
    match get(&m, "mode")? {
        "recommend" => {
            let path = req_i64(&m, "pathMtu")?;
            let overhead = req_i64(&m, "overhead")?;
            // MtuOptimizer.recommend: hard cap, never above 1500.
            let rec = (path - overhead).clamp(1280, 1500);
            Some(out(&[("recommended", rec.to_string())]))
        }
        "explain" => {
            let mut total: i64 = 0;
            let mut names = Vec::new();
            for part in get(&m, "parts")?
                .split(';')
                .filter(|s| !s.trim().is_empty())
            {
                let (name, bytes) = part.rsplit_once(':')?;
                let bytes: i64 = bytes.trim().parse().ok()?;
                total += bytes;
                names.push(format!("{} {}", name.trim(), bytes));
            }
            if names.is_empty() {
                return None;
            }
            Some(out(&[
                ("total", total.to_string()),
                (
                    "explain",
                    format!("{} = {} bytes", names.join(" + "), total),
                ),
            ]))
        }
        "worst" => {
            // worstCase = VMess/ws/TLS: IP + TCP32 + TLS21 + WS8 + VMess18.
            let ip = if flag(&m, "ipv6") { 40 } else { 20 };
            Some(out(&[
                ("protocol", "vmess".into()),
                ("network", "ws".into()),
                ("tls", "1".into()),
                ("total", (ip + 32 + 21 + 8 + 18).to_string()),
            ]))
        }
        "of_server" => {
            // ofServer flag derivation only; the total stays brain.rs.
            let security = get(&m, "security").unwrap_or("");
            let address = get(&m, "address").unwrap_or("");
            let tls = !security.trim().is_empty() && !security.trim().eq_ignore_ascii_case("none");
            let ipv6 = flag(&m, "ipv6") || address.matches(':').count() > 1;
            Some(out(&[
                ("tls", (tls as u8).to_string()),
                ("ipv6", (ipv6 as u8).to_string()),
            ]))
        }
        "fits" => {
            // fits(): Fits/TooBig/Unavailable decide at once, NoReply
            // retries; RETRIES=2 so at most 3 probes, then false.
            let verdicts = csv(get(&m, "verdicts")?);
            let mut probes = 0;
            for v in verdicts.iter().take(3) {
                probes += 1;
                match v.as_str() {
                    "Fits" => {
                        return Some(out(&[("fits", "1".into()), ("probes", probes.to_string())]))
                    }
                    "TooBig" | "Unavailable" => {
                        return Some(out(&[("fits", "0".into()), ("probes", probes.to_string())]))
                    }
                    "NoReply" => {}
                    _ => return None,
                }
            }
            Some(out(&[("fits", "0".into()), ("probes", probes.to_string())]))
        }
        "search" => {
            // One binary-search step of optimize(): ceiling is the
            // link MTU capped at 1500; payload = MTU - 28 (IP+ICMP).
            let lo = req_i64(&m, "lo")?;
            let hi = req_i64(&m, "hi")?;
            if lo < 0 || hi < 0 {
                return None;
            }
            if lo >= hi {
                return Some(out(&[
                    ("done", "1".into()),
                    ("pathMtu", (lo + 28).to_string()),
                    ("confirmPayload", lo.to_string()),
                    ("abovePayload", (lo + 1).to_string()),
                ]));
            }
            let mid = lo + (hi - lo + 1) / 2;
            Some(out(&[
                ("done", "0".into()),
                ("probePayload", mid.to_string()),
                ("ifFitsLo", mid.to_string()),
                ("ifNotHi", (mid - 1).to_string()),
            ]))
        }
        "ceiling" => {
            let link = opt_i64(&m, "linkMtu", 1500)?;
            let ceiling = link.min(1500);
            let hi = ceiling - 28;
            Some(out(&[
                ("ceiling", ceiling.to_string()),
                ("hi", hi.to_string()),
                ("measurable", ((hi > 64) as u8).to_string()),
                ("fallbackPathMtu", "92".into()),
            ]))
        }
        "target" => {
            // candidates = server (if non-blank) + fallbacks, first
            // that fits a 64-byte payload; toServer marks the server.
            let server = get(&m, "server").unwrap_or("").trim().to_string();
            let mut candidates: Vec<String> = Vec::new();
            if !server.is_empty() {
                candidates.push(server.clone());
            }
            for f in ["1.1.1.1", "8.8.8.8", "9.9.9.9", "217.218.155.155"] {
                candidates.push(f.to_string());
            }
            let mut results: BTreeMap<String, bool> = BTreeMap::new();
            for pair in get(&m, "results").unwrap_or("").split(';') {
                if let Some((h, ok)) = pair.rsplit_once(':') {
                    results.insert(h.trim().to_string(), ok.trim() == "1");
                }
            }
            for host in &candidates {
                if results.get(host) == Some(&true) {
                    return Some(out(&[
                        ("host", host.clone()),
                        (
                            "toServer",
                            ((!server.is_empty() && *host == server) as u8).to_string(),
                        ),
                    ]));
                }
            }
            Some(out(&[("host", String::new()), ("toServer", "0".into())]))
        }
        _ => None,
    }
}

// ---------- 3. geo / ruleset parsing ----------
// Kotlin: GeoCodes (allows/missing), GeoPayload.parse/complete,
// ProfileCountry, RulesetItem (isEmpty/appliesOn/profileTag),
// RulesetPresets, RoutingPresets.regionDirectDns, RulesetTransfer
// decode (defaults, networkType filter, empty-rule filter),
// GeoAutoFetch.keepFresh decision (missing/foreign/stale, retry gate).
// Equality: same JSON/text in -> same fields out. Phone: import a
// ruleset file and a geo update on device; rule count/order and the
// missing-geo warning match the Kotlin build.
// Modes: geo_codes, geo_payload (body=JSON), geo_complete,
// country, ruleset_decode (body=JSON array), preset, region_dns,
// applies, geo_fresh.
pub fn extra12_geo_ruleset(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    match get(&m, "mode")? {
        "geo_codes" => {
            let site: Vec<String> = csv(get(&m, "site").unwrap_or(""))
                .iter()
                .map(|s| s.to_uppercase())
                .collect();
            let ip: Vec<String> = csv(get(&m, "ip").unwrap_or(""))
                .iter()
                .map(|s| s.to_uppercase())
                .collect();
            let allows_domain = |e: &str| -> bool {
                let e = e.trim();
                if !e.starts_with("geosite:") {
                    return true;
                }
                let code = e["geosite:".len()..].split('@').next().unwrap_or("").trim();
                site.contains(&code.to_uppercase())
            };
            let allows_ip = |e: &str| -> bool {
                let bare = e.trim().trim_start_matches('!');
                if !bare.starts_with("geoip:") {
                    return true;
                }
                let code = bare["geoip:".len()..].trim_start_matches('!').trim();
                ip.contains(&code.to_uppercase())
            };
            // rules=enabled|domain1+domain2|ip1+ip2;... (missingIn)
            let mut missing: Vec<String> = Vec::new();
            for rule in get(&m, "rules")
                .unwrap_or("")
                .split(';')
                .filter(|s| !s.is_empty())
            {
                let f: Vec<&str> = rule.split('|').collect();
                if f.len() < 3 || f[0].trim() != "1" {
                    continue;
                }
                for e in f[1].split('+').filter(|s| !s.trim().is_empty()) {
                    if !allows_domain(e) && !missing.contains(&e.trim().to_string()) {
                        missing.push(e.trim().to_string());
                    }
                }
                for e in f[2].split('+').filter(|s| !s.trim().is_empty()) {
                    if !allows_ip(e) && !missing.contains(&e.trim().to_string()) {
                        missing.push(e.trim().to_string());
                    }
                }
            }
            Some(out(&[
                ("missing", missing.join(",")),
                ("missingCount", missing.len().to_string()),
            ]))
        }
        "geo_payload" => {
            let root = parse_json(body.trim())?;
            if !matches!(root, J::Obj(_)) {
                return None;
            }
            let text = |obj: &J, k: &str| -> Option<String> {
                obj.text(k)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s != "null")
            };
            if text(&root, "success").as_deref() == Some("false") {
                return None; // provider reported failure: Kotlin throws
            }
            let pick = |keys: &[&str]| keys.iter().find_map(|k| text(&root, k));
            let reported = pick(&["ip", "clientIp", "ip_addr", "query", "ipAddress"]);
            let is_v6 = reported
                .as_deref()
                .map(|s| s.contains(':'))
                .unwrap_or(false);
            let location = root.get("location").cloned().unwrap_or(J::Null);
            let connection = root.get("connection").cloned().unwrap_or(J::Null);
            let country_values: Vec<String> = ["country_name", "countryName", "country"]
                .iter()
                .filter_map(|k| text(&root, k))
                .collect();
            let is_iso = |v: &str| v.len() == 2 && v.chars().all(|c| c.is_alphabetic());
            let isp = pick(&[
                "isp",
                "organization",
                "asn_organization",
                "asOrganization",
                "asnOrganization",
                "asn_org",
                "org",
                "as",
            ])
            .or_else(|| text(&connection, "isp"))
            .or_else(|| text(&connection, "org"))
            .map(|v| {
                // withoutAsNumber: strip a leading "AS<digits> ".
                let stripped = (|| {
                    let rest = v
                        .strip_prefix("AS")
                        .or_else(|| v.strip_prefix("as"))
                        .or_else(|| v.strip_prefix("As"))
                        .or_else(|| v.strip_prefix("aS"))?;
                    let digits: usize = rest
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .map(|c| c.len_utf8())
                        .sum();
                    if digits == 0 {
                        return None;
                    }
                    let tail = &rest[digits..];
                    if !tail.starts_with(char::is_whitespace) {
                        return None;
                    }
                    Some(tail.trim().to_string())
                })();
                match stripped {
                    Some(s) if !s.is_empty() => s,
                    _ => v,
                }
            });
            let country_code = pick(&["country_code", "countryCode", "country_iso"])
                .or_else(|| text(&location, "country_code"))
                .or_else(|| country_values.iter().find(|v| is_iso(v)).cloned())
                .map(|s| s.to_uppercase());
            let country = country_values.iter().find(|v| !is_iso(v)).cloned();
            let city = pick(&["city", "cityName"]);
            let complete = isp.is_some() && city.is_some() && country.is_some();
            Some(out(&[
                (
                    "ipv4",
                    if is_v6 {
                        String::new()
                    } else {
                        reported.clone().unwrap_or_default()
                    },
                ),
                (
                    "ipv6",
                    if is_v6 {
                        reported.unwrap_or_default()
                    } else {
                        String::new()
                    },
                ),
                ("isp", isp.unwrap_or_default()),
                ("city", city.unwrap_or_default()),
                ("country", country.unwrap_or_default()),
                ("countryCode", country_code.unwrap_or_default()),
                ("complete", (complete as u8).to_string()),
            ]))
        }
        "country" => {
            // ProfileCountry.of: stored code (trim/upper, len 2) wins,
            // else the first regional-indicator flag pair in the name.
            let stored = get(&m, "countryCode").unwrap_or("").trim().to_uppercase();
            if stored.len() == 2 {
                return Some(out(&[("countryCode", stored), ("source", "stored".into())]));
            }
            let name = get(&m, "name").unwrap_or("");
            let mut prev: Option<u32> = None;
            for ch in name.chars() {
                let cp = ch as u32;
                let letter = if (0x1F1E6..=0x1F1FF).contains(&cp) {
                    Some(cp - 0x1F1E6)
                } else {
                    None
                };
                if let (Some(p), Some(l)) = (prev, letter) {
                    let code = format!(
                        "{}{}",
                        char::from_u32('A' as u32 + p).unwrap(),
                        char::from_u32('A' as u32 + l).unwrap()
                    );
                    return Some(out(&[("countryCode", code), ("source", "flag".into())]));
                }
                prev = letter;
            }
            Some(out(&[
                ("countryCode", String::new()),
                ("source", "none".into()),
            ]))
        }
        "ruleset_decode" => {
            // RulesetTransfer.decode: blank/corrupt -> None (Kotlin
            // returns null); defaults proxy/enabled; networkType is
            // filtered to the known set; empty rules are dropped.
            let trimmed = body.trim();
            if trimmed.is_empty() {
                return None;
            }
            let root = parse_json(trimmed)?;
            let items = root.as_arr()?;
            let str_list = |v: Option<&J>| -> Option<Vec<String>> {
                match v {
                    None => Some(Vec::new()),
                    Some(J::Arr(a)) => a
                        .iter()
                        .map(|x| x.as_str().map(|s| s.to_string()))
                        .collect(),
                    Some(_) => None,
                }
            };
            let mut lines = Vec::new();
            for item in items {
                if !matches!(item, J::Obj(_)) {
                    return None;
                }
                let remarks = item.text("remarks").unwrap_or_default();
                let outbound = item.text("outboundTag").unwrap_or_else(|| "proxy".into());
                let domain = str_list(item.get("domain"))?;
                let ip = str_list(item.get("ip"))?;
                let port = item.text("port").unwrap_or_default();
                let network = item.text("network").unwrap_or_default();
                let protocol = str_list(item.get("protocol"))?;
                let network_type: Vec<String> = str_list(item.get("networkType"))?
                    .into_iter()
                    .filter(|t| ["wifi", "cellular", "ethernet", "other"].contains(&t.as_str()))
                    .collect();
                let enabled = match item.get("enabled") {
                    None => true,
                    Some(J::Bool(b)) => *b,
                    Some(_) => return None,
                };
                let locked = match item.get("locked") {
                    None => false,
                    Some(J::Bool(b)) => *b,
                    Some(_) => return None,
                };
                let empty = domain.is_empty()
                    && ip.is_empty()
                    && port.trim().is_empty()
                    && network.trim().is_empty()
                    && protocol.is_empty()
                    && network_type.is_empty();
                if empty {
                    continue;
                }
                lines.push(format!(
                    "rule={}|{}|{}|{}|{}|{}|{}|{}|{}",
                    remarks,
                    outbound,
                    domain.join(","),
                    ip.join(","),
                    port,
                    network,
                    protocol.join(","),
                    network_type.join(","),
                    if enabled { 1 } else { 0 },
                ));
                let _ = locked;
            }
            let mut result = format!("count={}", lines.len());
            for l in lines {
                result.push('\n');
                result.push_str(&l);
            }
            Some(result)
        }
        "preset" => {
            let rules: &[&str] = match get(&m, "name")? {
                "blockAds" => &["Block ads|block|geosite:category-ads-all|"],
                "bypassLan" => &["Bypass LAN|direct||geoip:private"],
                "bypassIran" => &[
                    "Bypass Iran (domains)|direct|geosite:category-ir|",
                    "Bypass Iran (IPs)|direct||geoip:ir",
                ],
                "bypassChina" => &[
                    "Bypass China (domains)|direct|geosite:cn|",
                    "Bypass China (IPs)|direct||geoip:cn",
                ],
                "blockBittorrent" => &["Block BitTorrent|block|||bittorrent"],
                "bypassPrivate" => &[
                    "Bypass private (no geo assets)|direct||0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/4,240.0.0.0/4,255.255.255.255/32,::1/128,fc00::/7,fe80::/10",
                ],
                _ => return None,
            };
            let mut result = format!("count={}", rules.len());
            for r in rules {
                result.push_str(&format!("\nrule={r}"));
            }
            Some(result)
        }
        "region_dns" => {
            let (name, addr) = match get(&m, "code").unwrap_or("").trim().to_uppercase().as_str() {
                "IR" => ("Shecan", "178.22.122.100"),
                "CN" => ("AliDNS", "223.5.5.5"),
                "RU" => ("Yandex", "77.88.8.8"),
                _ => ("", ""),
            };
            Some(out(&[("name", name.into()), ("address", addr.into())]))
        }
        "applies" => {
            // RulesetItem.appliesOn + profileTag/profileIdOf.
            let types = csv(get(&m, "networkType").unwrap_or(""));
            let current = get(&m, "current").unwrap_or("");
            let applies =
                types.is_empty() || (!current.is_empty() && types.iter().any(|t| t == current));
            let tag = get(&m, "outboundTag").unwrap_or("");
            let profile_id = tag
                .strip_prefix("profile:")
                .filter(|id| !id.trim().is_empty())
                .unwrap_or("");
            Some(out(&[
                ("applies", (applies as u8).to_string()),
                ("profileId", profile_id.to_string()),
            ]))
        }
        "geo_fresh" => {
            // GeoAutoFetch.keepFresh decision (no download here):
            // assets=name:present:imported:sourceMatches:ageMs;...
            let now = req_i64(&m, "now")?;
            let last_try = opt_i64(&m, "lastTry", 0)?;
            let unmetered = !matches!(get(&m, "unmetered"), Some("0"));
            let mut missing = Vec::new();
            let mut foreign = Vec::new();
            let mut old = Vec::new();
            for a in get(&m, "assets")
                .unwrap_or("")
                .split(';')
                .filter(|s| !s.is_empty())
            {
                let f: Vec<&str> = a.split(':').collect();
                if f.len() < 5 {
                    return None;
                }
                let (name, present, imported, same_source) =
                    (f[0], f[1] == "1", f[2] == "1", f[3] == "1");
                let age: i64 = f[4].parse().ok()?;
                if !present {
                    missing.push(name.to_string());
                } else if !imported {
                    if !same_source {
                        foreign.push(name.to_string());
                    }
                    if age > 14 * 24 * 60 * 60 * 1000 {
                        old.push(name.to_string());
                    }
                }
            }
            let wrong: Vec<String> = [missing.clone(), foreign].concat();
            let mut names = wrong.clone();
            for o in old {
                if !names.contains(&o) {
                    names.push(o);
                }
            }
            let action = if !wrong.is_empty() && flag(&m, "bundledOk") {
                "bundled"
            } else if names.is_empty() || (missing.is_empty() && !unmetered) {
                "skip"
            } else if now - last_try < 10 * 60 * 1000 {
                "retry_gate"
            } else {
                "download"
            };
            Some(out(&[
                ("action", action.into()),
                ("names", names.join(",")),
                ("reload", ((!missing.is_empty()) as u8).to_string()),
            ]))
        }
        _ => None,
    }
}

// ---------- 4. probe / tunnel readiness decision ----------
// Kotlin: TunnelReadiness (verify attempts + 700 ms gap, strict
// loc/colo trace parse, SOCKS5 greeting/auth/connect replies),
// CoreProbe.DelayOutcome (ok = ms > 0), PingService
// (activeConnectionHealth fallback URL, runsXrayCore, shouldPrecheck,
// measureProfile quick-failure retry, measureAll permit sizing).
// Invariant: a decision here never marks Connected by itself; only a
// real in-tunnel probe success does (no early Connected), and a null
// SOCKS port never falls through to a direct connection.
// Equality: same probe bytes/results -> same decision. Phone: kill
// the exit mid-connect; the app must stay not-Connected and the
// !IR/US gate must reject an unreadable trace.
// Modes: trace(body), verify, socks_greeting, socks_connect,
// health, runs_xray, precheck, measure_retry, permits.
pub fn extra12_probe_readiness(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    match get(&m, "mode")? {
        "trace" => {
            let mut loc = String::new();
            let mut colo = String::new();
            for line in body.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "loc" => loc = v.trim().to_string(),
                        "colo" => colo = v.trim().to_string(),
                        _ => {}
                    }
                }
            }
            let loc_ok = loc.len() == 2 && loc.chars().all(|c| c.is_ascii_alphabetic());
            let colo_ok = colo.len() == 3 && colo.chars().all(|c| c.is_ascii_alphabetic());
            let loc = if loc_ok {
                loc.to_uppercase()
            } else {
                String::new()
            };
            let colo = if colo_ok {
                colo.to_uppercase()
            } else {
                String::new()
            };
            // exitColo is US-only; an unreadable loc stays empty so
            // the caller re-probes / fails closed, never accepts.
            let exit_colo = if loc == "US" {
                colo.clone()
            } else {
                String::new()
            };
            Some(out(&[
                ("loc", loc),
                ("colo", colo),
                ("exitColo", exit_colo),
                ("readable", (loc_ok as u8).to_string()),
            ]))
        }
        "verify" => {
            let attempts = opt_i64(&m, "attempts", 1)?;
            if attempts < 0 {
                return None;
            }
            let results = csv(get(&m, "results").unwrap_or(""));
            for (i, r) in results.iter().enumerate() {
                if (i as i64) >= attempts {
                    break;
                }
                if r == "1" {
                    return Some(out(&[
                        ("ready", "1".into()),
                        ("attempt", (i + 1).to_string()),
                        ("sleepMs", "0".into()),
                    ]));
                }
            }
            let done = (results.len() as i64).min(attempts);
            let more = done < attempts;
            Some(out(&[
                ("ready", "0".into()),
                ("attempt", done.to_string()),
                (
                    "sleepMs",
                    if more && done > 0 {
                        "700".into()
                    } else {
                        "0".into()
                    },
                ),
                ("exhausted", ((!more) as u8).to_string()),
            ]))
        }
        "socks_greeting" => {
            // Reply bytes as hex; credentials themselves never cross.
            let hex = get(&m, "reply")?.trim();
            let bytes = parse_hex(hex)?;
            if bytes.len() < 2 || bytes[0] != 0x05 {
                return Some(out(&[("action", "fail".into())]));
            }
            match bytes[1] {
                0x00 => Some(out(&[("action", "connect".into())])),
                0x02 if flag(&m, "hasAuth") => Some(out(&[("action", "auth".into())])),
                _ => Some(out(&[("action", "fail".into())])),
            }
        }
        "socks_auth" => {
            let bytes = parse_hex(get(&m, "reply")?.trim())?;
            let ok = bytes.len() >= 2 && bytes[1] == 0x00;
            Some(out(&[(
                "action",
                if ok { "connect".into() } else { "fail".into() },
            )]))
        }
        "socks_connect" => {
            // Head (4 bytes) + bound-address length decision.
            let bytes = parse_hex(get(&m, "reply")?.trim())?;
            if bytes.len() < 4 || bytes[1] != 0x00 {
                return Some(out(&[("action", "fail".into()), ("skipBytes", "0".into())]));
            }
            let skip = match bytes[3] {
                0x01 => 4,
                0x04 => 16,
                0x03 => {
                    // Length byte is read separately by the caller.
                    let len = opt_i64(&m, "domainLen", -1)?;
                    if len < 0 {
                        return Some(out(&[
                            ("action", "read_domain_len".into()),
                            ("skipBytes", "0".into()),
                        ]));
                    }
                    len
                }
                _ => return Some(out(&[("action", "fail".into()), ("skipBytes", "0".into())])),
            };
            Some(out(&[
                ("action", "ready".into()),
                ("skipBytes", (skip + 2).to_string()),
            ]))
        }
        "health" => {
            // activeConnectionHealth: first URL, then the fallback
            // URL (unless it already was the fallback); error is the
            // second probe's, else the first's. ok = ms > 0.
            let first_ms = req_i64(&m, "firstMs")?;
            if first_ms > 0 {
                return Some(out(&[
                    ("ok", "1".into()),
                    ("ms", first_ms.to_string()),
                    ("probeSecond", "0".into()),
                ]));
            }
            if flag(&m, "urlIsFallback") {
                return Some(out(&[
                    ("ok", "0".into()),
                    ("ms", first_ms.to_string()),
                    ("probeSecond", "0".into()),
                    ("errorFrom", "first".into()),
                ]));
            }
            match get(&m, "secondMs") {
                None | Some("") => Some(out(&[
                    ("ok", "0".into()),
                    ("ms", "-1".into()),
                    ("probeSecond", "1".into()),
                ])),
                Some(v) => {
                    let second_ms: i64 = v.parse().ok()?;
                    if second_ms > 0 {
                        Some(out(&[
                            ("ok", "1".into()),
                            ("ms", second_ms.to_string()),
                            ("probeSecond", "0".into()),
                        ]))
                    } else {
                        Some(out(&[
                            ("ok", "0".into()),
                            ("ms", "-1".into()),
                            ("probeSecond", "0".into()),
                            (
                                "errorFrom",
                                if flag(&m, "secondError") {
                                    "second".into()
                                } else {
                                    "first".into()
                                },
                            ),
                        ]))
                    }
                }
            }
        }
        "runs_xray" => {
            let kind = get(&m, "kind").unwrap_or("");
            let has_socks = flag(&m, "hasSocksPort");
            let runs = (kind.is_empty() && !has_socks) || kind == "xray" || kind == "sni_spoof";
            // kind values are VpnManager.KIND_* strings supplied by
            // the caller; unknown kind + SOCKS port probes end-to-end.
            Some(out(&[
                ("runsXrayCore", (runs as u8).to_string()),
                (
                    "probeVia",
                    if runs {
                        "core".into()
                    } else if has_socks {
                        "socks".into()
                    } else {
                        "none".into()
                    },
                ),
            ]))
        }
        "precheck" => {
            // shouldPrecheck: blank/"-" address or bad port -> no;
            // custom -> tcpProbeable; sing-box -> first server not
            // UDP and no detour; sing-box config -> no; UDP
            // protocols -> no; else yes.
            let address = get(&m, "address").unwrap_or("");
            let port = opt_i64(&m, "port", 0)?;
            let decision =
                if address.trim().is_empty() || address == "-" || !(1..=65535).contains(&port) {
                    false
                } else if flag(&m, "isCustom") {
                    flag(&m, "tcpProbeable")
                } else if flag(&m, "singBoxSource") {
                    flag(&m, "hasServer") && !flag(&m, "serverUdp") && !flag(&m, "hasDetour")
                } else if flag(&m, "isSingBoxConfig") {
                    false
                } else {
                    !matches!(
                        get(&m, "protocol").unwrap_or(""),
                        "WIREGUARD" | "AMNEZIAWG" | "HYSTERIA" | "MASQUE" | "IKEV2"
                    )
                };
            Some(out(&[("precheck", (decision as u8).to_string())]))
        }
        "measure_retry" => {
            // measureProfile: retry once only on a quick failure
            // (first < 0 and elapsed <= 3000 ms).
            let first = req_i64(&m, "firstMs")?;
            let elapsed = req_i64(&m, "elapsedMs")?;
            let retry = first < 0 && elapsed <= 3000;
            Some(out(&[
                ("retry", (retry as u8).to_string()),
                (
                    "resultMs",
                    if retry {
                        String::new()
                    } else {
                        first.to_string()
                    },
                ),
            ]))
        }
        "permits" => {
            // measureAll: concurrency outside 1..=128 -> 16; TCP
            // pings get double permits; custom heavy probes cap at 8.
            let requested = opt_i64(&m, "concurrency", 16)?;
            let real = if (1..=128).contains(&requested) {
                requested
            } else {
                16
            };
            let permits = if flag(&m, "useRealDelay") {
                real
            } else {
                real * 2
            };
            Some(out(&[
                ("permits", permits.to_string()),
                ("customPermits", real.min(8).to_string()),
                ("geoPermits", "8".into()),
                ("tcpTimeoutMs", "2500".into()),
                ("probeTimeoutMs", "8000".into()),
            ]))
        }
        _ => None,
    }
}

fn parse_hex(v: &str) -> Option<Vec<u8>> {
    let v = v.trim().trim_start_matches("0x");
    if v.len() % 2 != 0 {
        return None;
    }
    (0..v.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok())
        .collect()
}

// ---------- 5. server ranking: ping / loss / history ----------
// Kotlin: ConfigRepository.sortByTestResults (locked last, then
// lastPingMs>0 else MAX, stable), AutoSelectUi member rows (health
// rank Alive<Suspect<Unknown<Dead, then delay), EndpointCache
// (fresh/better/merge/onPinFailure: loss first with 0.1 tolerance,
// ping must win by 10%), SpeedTestMath (percentile/median/jitter),
// PingCoordinator (generation guard, progress). brain.rs
// autoselect_best already picks one member; ranking/history is here.
// Equality: same rows -> same order (stable for ties). Phone: run
// ping-all twice; order after auto-sort matches the Kotlin build.
// Modes: sort_test, member_rank, history_rank, endpoint, stats,
// progress. Rows: id|locked|pingMs (sort_test),
// id|health|delayMs (member_rank), id|locked|samplesCsv (history).
pub fn extra12_server_rank(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    match get(&m, "mode")? {
        "sort_test" | "member_rank" | "history_rank" => {
            let mode = get(&m, "mode").unwrap();
            #[derive(Clone)]
            struct Row {
                id: String,
                key: (i64, i64, i64, i64),
                idx: usize,
                extra: String,
            }
            let mut rows: Vec<Row> = Vec::new();
            for (idx, line) in body.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                let f: Vec<&str> = line.split('|').collect();
                if f.len() < 3 {
                    return None;
                }
                let id = f[0].trim().to_string();
                let (key, extra) = match mode {
                    "sort_test" => {
                        let locked = f[1].trim() == "1";
                        let ping: i64 = f[2].trim().parse().ok()?;
                        let eff = if ping > 0 { ping } else { i64::MAX };
                        ((locked as i64, eff, 0, 0), String::new())
                    }
                    "member_rank" => {
                        let rank = match f[1].trim() {
                            "alive" => 0,
                            "suspect" => 1,
                            "unknown" => 2,
                            "dead" => 3,
                            _ => 9,
                        };
                        let delay: i64 = f[2].trim().parse().ok()?;
                        let eff = if delay > 0 { delay } else { i64::MAX };
                        ((rank, eff, 0, 0), String::new())
                    }
                    _ => {
                        // History composite (shadow decision combining
                        // the Kotlin rules above): locked last, then
                        // has-success, loss ratio, median ping.
                        let locked = f[1].trim() == "1";
                        let samples = csv_i64(f[2].trim())?;
                        let total = samples.len() as i64;
                        let ok: Vec<i64> = samples.iter().copied().filter(|s| *s > 0).collect();
                        let fails = total - ok.len() as i64;
                        let loss_bp = if total > 0 {
                            fails * 10_000 / total
                        } else {
                            10_000
                        };
                        let median = median_i64(&ok).unwrap_or(i64::MAX);
                        (
                            (locked as i64, ok.is_empty() as i64, loss_bp, median),
                            format!(
                                "lossBp={loss_bp},medianMs={}",
                                if ok.is_empty() { -1 } else { median }
                            ),
                        )
                    }
                };
                rows.push(Row {
                    id,
                    key,
                    idx,
                    extra,
                });
            }
            rows.sort_by(|a, b| a.key.cmp(&b.key).then(a.idx.cmp(&b.idx)));
            let mut result = format!("count={}", rows.len());
            result.push_str(&format!(
                "\norder={}",
                rows.iter()
                    .map(|r| r.id.clone())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            for r in &rows {
                if !r.extra.is_empty() {
                    result.push_str(&format!("\n{}:{}", r.id, r.extra));
                }
            }
            Some(result)
        }
        "endpoint" => {
            // EndpointCache: TTL 24 h, max 2 pin failures.
            let now = req_i64(&m, "now")?;
            let parse_ep = |prefix: &str| -> Option<(String, f64, i64, i64, i64)> {
                let ep = get(&m, &format!("{prefix}Endpoint"))?.to_string();
                let loss: f64 = get(&m, &format!("{prefix}Loss"))?.parse().ok()?;
                let ping = req_i64(&m, &format!("{prefix}Ping"))?;
                let at = req_i64(&m, &format!("{prefix}At"))?;
                let fails = opt_i64(&m, &format!("{prefix}PinFailures"), 0)?;
                Some((ep, loss, ping, at, fails))
            };
            let measured = parse_ep("new")?;
            let incumbent = match get(&m, "oldEndpoint") {
                None | Some("") => None,
                Some(_) => Some(parse_ep("old")?),
            };
            let fresh = |e: &(String, f64, i64, i64, i64)| {
                (0..=24 * 60 * 60 * 1000).contains(&(now - e.3)) && e.4 < 2
            };
            let better = |cand: &(String, f64, i64, i64, i64),
                          inc: &(String, f64, i64, i64, i64)| {
                if cand.1 < inc.1 - 0.1 {
                    return true;
                }
                if cand.1 > inc.1 + 0.1 {
                    return false;
                }
                (cand.2 as f64) < (inc.2 as f64) * 0.9
            };
            let keep_new = match &incumbent {
                None => true,
                Some(inc) => !fresh(inc) || measured.0 == inc.0 || better(&measured, inc),
            };
            let pin_after = opt_i64(&m, "pinFailureOn", -1)?;
            let pin_result = if pin_after >= 0 {
                if pin_after + 1 < 2 {
                    "keep"
                } else {
                    "invalidate"
                }
            } else {
                ""
            };
            Some(out(&[
                ("keep", if keep_new { "new".into() } else { "old".into() }),
                (
                    "endpoint",
                    if keep_new {
                        measured.0.clone()
                    } else {
                        incumbent.as_ref().unwrap().0.clone()
                    },
                ),
                (
                    "pinFailures",
                    if keep_new {
                        "0".into()
                    } else {
                        incumbent.as_ref().unwrap().4.to_string()
                    },
                ),
                (
                    "incumbentFresh",
                    incumbent
                        .as_ref()
                        .map(|e| (fresh(e) as u8).to_string())
                        .unwrap_or_default(),
                ),
                ("pinFailureResult", pin_result.into()),
            ]))
        }
        "stats" => {
            // SpeedTestMath percentile/median/jitter over samples;
            // non-positive samples are failures for loss purposes.
            let samples = csv_i64(get(&m, "samples")?)?;
            let ok: Vec<i64> = samples.iter().copied().filter(|s| *s > 0).collect();
            let total = samples.len();
            let loss_bp = if total > 0 {
                (total - ok.len()) * 10_000 / total
            } else {
                10_000
            };
            let jitter = if ok.len() < 2 {
                String::new()
            } else {
                let sum: i64 = ok.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
                format!("{:.3}", sum as f64 / (ok.len() - 1) as f64)
            };
            Some(out(&[
                ("count", total.to_string()),
                ("okCount", ok.len().to_string()),
                ("lossBp", loss_bp.to_string()),
                (
                    "medianMs",
                    median_i64(&ok).map(|v| v.to_string()).unwrap_or_default(),
                ),
                (
                    "minMs",
                    ok.iter().min().map(|v| v.to_string()).unwrap_or_default(),
                ),
                (
                    "maxMs",
                    ok.iter().max().map(|v| v.to_string()).unwrap_or_default(),
                ),
                ("jitterMs", jitter),
            ]))
        }
        "progress" => {
            // PingCoordinator: a stale generation never publishes
            // progress or the finished callback; cancel bumps it.
            let generation = req_i64(&m, "generation")?;
            let mine = req_i64(&m, "mine")?;
            let done = opt_i64(&m, "done", 0)?;
            let total = opt_i64(&m, "total", 0)?;
            let current = mine == generation;
            Some(out(&[
                ("publish", (current as u8).to_string()),
                (
                    "done",
                    if current {
                        done.to_string()
                    } else {
                        String::new()
                    },
                ),
                (
                    "total",
                    if current {
                        total.to_string()
                    } else {
                        String::new()
                    },
                ),
                (
                    "finished",
                    ((current && flag(&m, "finished")) as u8).to_string(),
                ),
            ]))
        }
        _ => None,
    }
}

fn median_i64(values: &[i64]) -> Option<i64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    // SpeedTestMath.percentile(0.5) with linear interpolation,
    // rounded to the nearest ms for the wire.
    let idx = (sorted.len() - 1) as f64 * 0.5;
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    let v = sorted[lo] as f64 + (sorted[hi] - sorted[lo]) as f64 * (idx - lo as f64);
    Some(v.round() as i64)
}

// ---------- 6. update / version response parsing ----------
// Kotlin: UpdateChecker.parseGitHubRelease (tag version extract,
// asset pick by ABI name order, html_url/latest fallback),
// releaseNotesFrom ("### What's new" section cleanup), Play parse
// (version anchor + JS-string notes + htmlToPlainText),
// compareVersions (numeric segments), NudgePolicy intervals.
// No secret ever rides an update response; notes are plain text out.
// Equality: same release JSON/HTML -> same version/notes/URL.
// Phone: check-for-update on both distributions; offered version
// and notes match, and a dismissed update stays snoozed 24 h.
// Modes: github(body,abis,current), play(body,current),
// compare(a,b), nudge(now,lastCheck,dismissedAt,connections,rated).
pub fn extra12_update_parse(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    let compare = |a: &str, b: &str| -> i64 {
        let seg = |v: &str| -> Vec<i64> {
            let mut out = Vec::new();
            let mut cur = String::new();
            for c in v.chars() {
                if c.is_ascii_digit() {
                    cur.push(c);
                } else if !cur.is_empty() {
                    out.push(cur.parse().unwrap_or(0));
                    cur.clear();
                }
            }
            if !cur.is_empty() {
                out.push(cur.parse().unwrap_or(0));
            }
            out
        };
        let (x, y) = (seg(a), seg(b));
        for i in 0..x.len().max(y.len()) {
            let d = x
                .get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&y.get(i).copied().unwrap_or(0));
            if d != std::cmp::Ordering::Equal {
                return if d == std::cmp::Ordering::Greater {
                    1
                } else {
                    -1
                };
            }
        }
        0
    };
    match get(&m, "mode")? {
        "compare" => {
            let a = get(&m, "a")?;
            let b = get(&m, "b")?;
            Some(out(&[("cmp", compare(a, b).to_string())]))
        }
        "github" => {
            let root = parse_json(body.trim())?;
            if !matches!(root, J::Obj(_)) {
                return None;
            }
            let tag = root.text("tag_name")?;
            // First \d+(\.\d+)+ run in the tag.
            let version = {
                let bytes: Vec<char> = tag.chars().collect();
                let mut found: Option<String> = None;
                let mut i = 0;
                while i < bytes.len() && found.is_none() {
                    if bytes[i].is_ascii_digit() {
                        let start = i;
                        let mut dots = 0;
                        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == '.') {
                            if bytes[i] == '.' {
                                dots += 1;
                            }
                            i += 1;
                        }
                        let cand: String = bytes[start..i].iter().collect();
                        let cand = cand.trim_end_matches('.').to_string();
                        if dots >= 1 && cand.contains('.') {
                            found = Some(cand);
                        }
                    } else {
                        i += 1;
                    }
                }
                found?
            };
            let mut assets: Vec<(String, String)> = Vec::new();
            if let Some(arr) = root.get("assets").and_then(|a| a.as_arr()) {
                for asset in arr {
                    if let (Some(name), Some(url)) =
                        (asset.text("name"), asset.text("browser_download_url"))
                    {
                        assets.push((name, url));
                    }
                }
            }
            let abis = csv(get(&m, "abis").unwrap_or(""));
            let apk = if abis.is_empty() {
                None
            } else {
                let mut names: Vec<String> = abis
                    .iter()
                    .map(|abi| format!("ZedSecure-Aether-{version}-{abi}.apk"))
                    .collect();
                names.extend(
                    abis.iter()
                        .map(|abi| format!("ZedSecure-{version}-{abi}.apk")),
                );
                names.push(format!("ZedSecure-{version}-universal.apk"));
                names.iter().find_map(|n| {
                    assets
                        .iter()
                        .find(|(name, _)| name == n)
                        .map(|(_, u)| u.clone())
                })
            };
            let download = apk.or_else(|| root.text("html_url")).unwrap_or_else(|| {
                "https://github.com/aghamahan/Zed-Secure-Aether/releases/latest".into()
            });
            let notes = release_notes(&root.text("body").unwrap_or_default());
            let current = get(&m, "current").unwrap_or("");
            let available = !current.is_empty() && compare(&version, current) > 0;
            Some(format!(
                "version={version}\ndownloadUrl={download}\nassets={}\nupdateAvailable={}\n---\n{notes}",
                assets.len(),
                available as u8
            ))
        }
        "play" => {
            // VERSION_ANCHOR: [[["<version>"]],[[["  (1..32 chars)
            let marker = "[[[\"";
            let mut version: Option<String> = None;
            let mut search_from = 0;
            while let Some(pos) = body[search_from..].find(marker) {
                let start = search_from + pos + marker.len();
                if let Some(end) = body[start..].find("\"]],[[[\"") {
                    let cand = &body[start..start + end];
                    let ok = !cand.is_empty()
                        && cand.len() <= 32
                        && cand
                            .chars()
                            .next()
                            .map(|c| c.is_ascii_digit())
                            .unwrap_or(false)
                        && cand
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "._- ".contains(c));
                    if ok {
                        version = Some(cand.trim().to_string());
                        search_from = start + end + 8;
                        break;
                    }
                }
                search_from = start;
            }
            let version = version.filter(|v| !v.is_empty())?;
            let window_end = (search_from + 8000).min(body.len());
            let window = &body[search_from..window_end];
            let notes = match window.find("[null,[null,\"") {
                Some(at) => html_to_plain(&read_js_string(window, at + 13)),
                None => String::new(),
            };
            let current = get(&m, "current").unwrap_or("");
            let available = !current.is_empty() && compare(&version, current) > 0;
            Some(format!(
                "version={version}\nupdateAvailable={}\n---\n{notes}",
                available as u8
            ))
        }
        "nudge" => {
            let now = req_i64(&m, "now")?;
            let last_check = opt_i64(&m, "lastCheck", 0)?;
            let dismissed = opt_i64(&m, "dismissedAt", 0)?;
            let connections = opt_i64(&m, "connections", 0)?;
            let check_due = now - last_check >= 12 * 60 * 60 * 1000;
            let snoozed = dismissed > 0 && now - dismissed < 24 * 60 * 60 * 1000;
            let rate_due = !flag(&m, "rated")
                && connections >= 5
                && now - opt_i64(&m, "lastRatePrompt", 0)? >= 24 * 60 * 60 * 1000;
            Some(out(&[
                ("checkDue", (check_due as u8).to_string()),
                ("snoozed", (snoozed as u8).to_string()),
                ("showUpdate", ((check_due && !snoozed) as u8).to_string()),
                ("rateDue", (rate_due as u8).to_string()),
            ]))
        }
        _ => None,
    }
}

fn release_notes(markdown: &str) -> String {
    let marker = "### What's new";
    let Some(start) = markdown.find(marker) else {
        return String::new();
    };
    let mut section = &markdown[start + marker.len()..];
    if let Some(end) = section.find("\n<sub>") {
        section = &section[..end];
    }
    if let Some(end) = section.find("\n### ") {
        section = &section[..end];
    }
    let lines: Vec<String> = section
        .lines()
        .map(|line| {
            let mut s = line.trim().to_string();
            // [text](url) -> text
            loop {
                let Some(open) = s.find('[') else { break };
                let Some(close) = s[open..].find("](") else {
                    break;
                };
                let Some(end) = s[open + close..].find(')') else {
                    break;
                };
                let text = s[open + 1..open + close].to_string();
                s = format!("{}{}{}", &s[..open], text, &s[open + close + end + 1..]);
            }
            s = s.replace("**", "").replace('`', "");
            s = strip_html_tags(&s);
            if let Some(rest) = s.strip_prefix("- ").or_else(|| s.strip_prefix("* ")) {
                s = format!("• {rest}");
            }
            s
        })
        .collect();
    collapse_blank_lines(&lines.join("\n")).trim().to_string()
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

fn collapse_blank_lines(s: &str) -> String {
    let mut out = String::new();
    let mut run = 0;
    for c in s.chars() {
        if c == '\n' {
            run += 1;
            if run <= 2 {
                out.push(c);
            }
        } else {
            run = 0;
            out.push(c);
        }
    }
    out
}

fn read_js_string(s: &str, start: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let byte_to_char = s[..start.min(s.len())].chars().count();
    let mut out = String::new();
    let mut i = byte_to_char;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' {
            break;
        }
        if c != '\\' || i + 1 >= chars.len() {
            out.push(c);
            i += 1;
            continue;
        }
        match chars[i + 1] {
            'u' => {
                let hex: String = chars.iter().skip(i + 2).take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(ch) if hex.len() == 4 => {
                        out.push(ch);
                        i += 6;
                    }
                    _ => {
                        out.push('u');
                        i += 2;
                    }
                }
            }
            'n' => {
                out.push('\n');
                i += 2;
            }
            't' => {
                out.push('\t');
                i += 2;
            }
            'r' => i += 2,
            esc => {
                out.push(esc);
                i += 2;
            }
        }
    }
    out
}

fn html_to_plain(raw: &str) -> String {
    let mut s = raw.to_string();
    for (from, to) in [
        ("<br>", "\n"),
        ("<br/>", "\n"),
        ("<br />", "\n"),
        ("</p>", "\n"),
        ("</div>", "\n"),
        ("</li>", "\n"),
    ] {
        s = replace_ci(&s, from, to);
    }
    // <li ...> -> "• "
    loop {
        let lower = s.to_lowercase();
        let Some(at) = lower.find("<li") else { break };
        let Some(end) = s[at..].find('>') else { break };
        s = format!("{}• {}", &s[..at], &s[at + end + 1..]);
    }
    s = strip_html_tags(&s);
    for (from, to) in [
        ("&nbsp;", " "),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&amp;", "&"),
    ] {
        s = s.replace(from, to);
    }
    let lines: Vec<String> = s
        .lines()
        .map(|l| l.trim_end_matches([' ', '\t']).to_string())
        .collect();
    collapse_blank_lines(&lines.join("\n")).trim().to_string()
}

fn replace_ci(s: &str, from: &str, to: &str) -> String {
    let lower = s.to_lowercase();
    let needle = from.to_lowercase();
    let mut out = String::new();
    let mut at = 0;
    while let Some(pos) = lower[at..].find(&needle) {
        out.push_str(&s[at..at + pos]);
        out.push_str(to);
        at += pos + needle.len();
    }
    out.push_str(&s[at..]);
    out
}

// ---------- 7. diagnostics redaction: only the missing pieces ----------
// brain.rs log_clean already redacts a line. Missing: LogBus.append
// legacy "L/tag: rest" parse, capacity/merge/recent decisions,
// clock/render, attach/detach watcher counting, AppLog priority gate
// (release logcat: WARN+ only; in-app always), CoreCrashLog shown
// truncation + delete-copies decision, GephController exact-secret
// scrub (the one secret log_clean cannot know). Outputs are
// redacted-only: a supplied secret is replaced, never echoed, and
// only its presence/length class is reported.
// Equality: same line/secret -> same redacted text. Phone: share a
// diagnostic log after a Geph connect; no secret/IP/token inside.
// Modes: legacy(body=line), capacity, merge, clock, watchers,
// app_log, crash(body), scrub(secret,body), recent.
pub fn extra12_diagnostics_missing(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    match get(&m, "mode")? {
        "legacy" => {
            // ^([VDIWEF])/([^:\s]+):?\s?(.*)$ on the trimmed line.
            let line = body.trim();
            let chars: Vec<char> = line.chars().collect();
            let parsed = (|| {
                if chars.len() < 3 || !"VDIWEF".contains(chars[0]) || chars[1] != '/' {
                    return None;
                }
                let rest: String = chars[2..].iter().collect();
                let tag_end = rest
                    .find(|c: char| c == ':' || c.is_whitespace())
                    .unwrap_or(rest.len());
                if tag_end == 0 {
                    return None;
                }
                let tag = &rest[..tag_end];
                let mut tail = &rest[tag_end..];
                if let Some(t) = tail.strip_prefix(':') {
                    tail = t;
                }
                if tail.starts_with(char::is_whitespace) {
                    tail = &tail[tail.chars().next().unwrap().len_utf8()..];
                }
                Some((
                    chars[0],
                    tag.trim_end_matches(':').to_string(),
                    tail.to_string(),
                ))
            })();
            match parsed {
                Some((level, tag, rest)) => Some(out(&[
                    ("parsed", "1".into()),
                    ("level", level.to_string()),
                    ("tag", tag),
                    ("restBlank", ((rest.trim().is_empty()) as u8).to_string()),
                    ("restLen", rest.chars().count().to_string()),
                ])),
                None => Some(out(&[
                    ("parsed", "0".into()),
                    ("level", "I".into()),
                    ("tag", String::new()),
                    ("restBlank", "0".into()),
                    ("restLen", line.chars().count().to_string()),
                ])),
            }
        }
        "capacity" => {
            // CAPACITY 1000, SLACK 128: trim only past 1128, to 1000.
            let prev = req_i64(&m, "prev")?;
            let incoming = req_i64(&m, "incoming")?;
            if prev < 0 || incoming < 0 {
                return None;
            }
            let merged = prev + incoming;
            let kept = if merged > 1128 { 1000 } else { merged };
            Some(out(&[
                ("merged", merged.to_string()),
                ("kept", kept.to_string()),
                ("dropped", (merged - kept).to_string()),
            ]))
        }
        "merge" => {
            // Stable merge by time; ties keep the existing entry
            // first (b[j] only wins when strictly earlier).
            let a = csv_i64(get(&m, "a").unwrap_or(""))?;
            let b = csv_i64(get(&m, "b").unwrap_or(""))?;
            let fast_path = a.is_empty()
                || b.first()
                    .map(|first| a.last().map(|last| first >= last).unwrap_or(true))
                    == Some(true);
            let mut order: Vec<String> = Vec::new();
            if fast_path {
                order.extend((0..a.len()).map(|i| format!("a{i}")));
                order.extend((0..b.len()).map(|i| format!("b{i}")));
            } else {
                let (mut i, mut j) = (0, 0);
                while i < a.len() || j < b.len() {
                    if j >= b.len() || (i < a.len() && b[j] >= a[i]) {
                        order.push(format!("a{i}"));
                        i += 1;
                    } else {
                        order.push(format!("b{j}"));
                        j += 1;
                    }
                }
            }
            Some(out(&[
                ("fastPath", (fast_path as u8).to_string()),
                ("order", order.join(",")),
            ]))
        }
        "clock" => {
            // LogBus.clock with a caller-supplied tz offset (ms).
            let time = req_i64(&m, "time")?;
            let offset = opt_i64(&m, "offsetMs", 0)?;
            let local = time + offset;
            let day = ((local % 86_400_000) + 86_400_000) % 86_400_000;
            let (h, min, s, ms) = (
                day / 3_600_000,
                day / 60_000 % 60,
                day / 1_000 % 60,
                day % 1_000,
            );
            Some(out(&[("clock", format!("{h:02}:{min:02}:{s:02}.{ms:03}"))]))
        }
        "watchers" => {
            let mut watchers = opt_i64(&m, "watchers", 0)?;
            let mut events = Vec::new();
            for action in csv(get(&m, "actions").unwrap_or("")) {
                match action.as_str() {
                    "attach" => {
                        watchers += 1;
                        if watchers == 1 {
                            events.push("sourceOn");
                        }
                    }
                    "detach" => {
                        if watchers > 0 {
                            watchers -= 1;
                        }
                        if watchers == 0 {
                            events.push("sourceOff");
                        }
                    }
                    _ => return None,
                }
            }
            Some(out(&[
                ("watchers", watchers.to_string()),
                ("events", events.join(",")),
            ]))
        }
        "app_log" => {
            // AppLog.emit: release logcat gets WARN+ only; the
            // in-app log always gets the (already cleaned) line.
            let priority = req_i64(&m, "priority")?; // V2 D3 I4 W5 E6
            let debug = flag(&m, "debug");
            let level = match priority {
                2 => "V",
                3 => "D",
                4 => "I",
                5 => "W",
                _ => "E",
            };
            Some(out(&[
                ("level", level.into()),
                ("logcat", ((debug || priority >= 5) as u8).to_string()),
                ("inApp", "1".into()),
            ]))
        }
        "crash" => {
            // CoreCrashLog: show once (first 8192 chars, through the
            // redacting logger), delete every retained copy. The
            // text itself is NOT returned here.
            let text = body;
            let shown = text.chars().take(8192).count();
            Some(out(&[
                ("show", ((!text.trim().is_empty()) as u8).to_string()),
                ("shownChars", shown.to_string()),
                ("truncated", ((text.chars().count() > 8192) as u8).to_string()),
                (
                    "delete",
                    "core-crash.txt.prev,core-crash-last.txt,files/core-crash-last.txt,files/core-crash.txt,files/core-crash.txt.prev"
                        .into(),
                ),
            ]))
        }
        "scrub" => {
            // GephController.scrub + read(): exact secret (and its
            // trimmed form) -> <redacted>; log line capped at 400.
            let secret = get(&m, "secret").unwrap_or("");
            let mut text = body.trim().to_string();
            let mut hits = 0usize;
            if !secret.is_empty() {
                hits += text.matches(secret).count();
                text = text.replace(secret, "<redacted>");
                let trimmed = secret.trim();
                if trimmed != secret && !trimmed.is_empty() {
                    hits += text.matches(trimmed).count();
                    text = text.replace(trimmed, "<redacted>");
                }
            }
            let capped: String = text.chars().take(400).collect();
            Some(format!("hits={hits}\n---\n{capped}"))
        }
        "recent" => {
            let total = req_i64(&m, "total")?;
            let count = req_i64(&m, "count")?;
            if total < 0 || count < 0 {
                return None;
            }
            let kept = count.min(total);
            Some(out(&[
                ("kept", kept.to_string()),
                ("fromIndex", (total - kept).to_string()),
            ]))
        }
        _ => None,
    }
}

// ---------- 8. cert / SNI / endpoint validation (no core change) ----------
// Kotlin: SingBoxConvert.pinsOf (comma hex pins, ':' stripped, each
// exactly 64 hex -> base64; anything else is a blocker, never a
// silent drop), problems() VerifyName/authority checks,
// effectiveServerName (sni > host header (not Hysteria) > address),
// XrayJsonBuilder TLS naming (pinned > verifyPeerCertByName >
// allowInsecure+serverName), CertFiles.open classification
// (PEM chain+key / encrypted key / PKCS12 password-needed / no-key),
// labelOf CN extraction, PsiphonProfile sni/ip candidates,
// SniSpoofLink parse gate (fake SNI required).
// SECURITY: validation only. Pinning is never relaxed: a malformed
// pin, a verify-name mismatch or an encrypted key is a hard reject
// (decision=reject), NOT a fallback to unpinned/insecure, and the
// caller must not retry through Kotlin with weaker semantics.
// Shadow: positive AND negative corpus below must match Kotlin
// exactly before any flip; phone: pinned server connects, wrong-pin
// server fails closed, SNI-spoof profile with blank SNI is refused.
// Modes: pins, tls_name, cert_classify(body), cn_label,
// sni_candidates, ip_candidates, endpoint, snispoof_gate.
pub fn extra12_cert_sni_endpoint(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    match get(&m, "mode")? {
        "pins" => {
            let raw = get(&m, "pinned").unwrap_or("").trim();
            if raw.is_empty() {
                return Some(out(&[
                    ("decision", "none".into()),
                    ("pins", String::new()),
                    ("count", "0".into()),
                ]));
            }
            let pins: Vec<String> = raw
                .split(',')
                .map(|p| p.trim().replace(':', ""))
                .filter(|p| !p.is_empty())
                .collect();
            if pins.is_empty() {
                return Some(out(&[
                    ("decision", "none".into()),
                    ("pins", String::new()),
                    ("count", "0".into()),
                ]));
            }
            let mut encoded = Vec::new();
            for hex in &pins {
                if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    // Blocker.PinnedCert: hard reject, never unpinned.
                    return Some(out(&[
                        ("decision", "reject".into()),
                        ("reason", "pinned_cert_malformed".into()),
                        ("pins", String::new()),
                        ("count", "0".into()),
                    ]));
                }
                let bytes: Vec<u8> = (0..32)
                    .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
                    .collect();
                encoded.push(b64_encode(&bytes));
            }
            Some(out(&[
                ("decision", "pinned".into()),
                ("pins", encoded.join(",")),
                ("count", encoded.len().to_string()),
            ]))
        }
        "tls_name" => {
            let sni = get(&m, "sni").unwrap_or("").trim().to_string();
            let host_header = get(&m, "hostHeader").unwrap_or("").trim().to_string();
            let address = get(&m, "address").unwrap_or("").trim().to_string();
            let protocol = get(&m, "protocol").unwrap_or("");
            let effective = if !sni.is_empty() {
                sni.clone()
            } else if !host_header.is_empty() && protocol != "HYSTERIA" {
                host_header.clone()
            } else {
                address.clone()
            };
            let vcn = get(&m, "verifyPeerCertByName")
                .unwrap_or("")
                .trim()
                .to_string();
            let pinned = !get(&m, "pinned").unwrap_or("").trim().is_empty();
            let authority = get(&m, "authority").unwrap_or("").trim().to_string();
            // problems(): verify-name must equal the effective name;
            // gRPC authority must equal it or the address.
            if !vcn.is_empty() && vcn != effective {
                return Some(out(&[
                    ("decision", "reject".into()),
                    ("reason", "verify_name_mismatch".into()),
                    ("serverName", effective),
                ]));
            }
            if !authority.is_empty() && authority != effective && authority != address {
                return Some(out(&[
                    ("decision", "reject".into()),
                    ("reason", "grpc_authority_mismatch".into()),
                    ("serverName", effective),
                ]));
            }
            // Xray naming: explicit vcn wins; allowInsecure only
            // pins the name when there is no cert pin (never both
            // weakened at once, and never without a server name).
            let verify_name = if !vcn.is_empty() {
                vcn
            } else if !pinned && flag(&m, "allowInsecure") && !effective.is_empty() {
                effective.clone()
            } else {
                String::new()
            };
            Some(out(&[
                ("decision", "ok".into()),
                ("serverName", effective),
                ("verifyPeerCertByName", verify_name),
                ("pinned", (pinned as u8).to_string()),
            ]))
        }
        "cert_classify" => {
            // CertFiles.open decision only; X.509 parsing stays in
            // Kotlin (CertificateFactory is authoritative). The key
            // material itself is never returned.
            let text = body;
            let cert_blocks = text.matches("-----BEGIN CERTIFICATE-----").count();
            let key_label = find_private_key_label(text);
            if text.contains("-----BEGIN") {
                let ready = cert_blocks > 0
                    && key_label
                        .as_deref()
                        .map(|l| !l.contains("ENCRYPTED"))
                        .unwrap_or(false);
                return Some(out(&[
                    (
                        "decision",
                        if ready {
                            "ready_pem".into()
                        } else {
                            "no_key".into()
                        },
                    ),
                    ("certBlocks", cert_blocks.to_string()),
                    ("hasKey", (key_label.is_some() as u8).to_string()),
                    (
                        "encryptedKey",
                        key_label
                            .as_deref()
                            .map(|l| l.contains("ENCRYPTED") as u8)
                            .unwrap_or(0)
                            .to_string(),
                    ),
                ]));
            }
            // Binary path: empty / not DER SEQUENCE / a bare cert
            // (no key entry) -> NoKey; else PKCS12 needs the
            // password check in Kotlin (PasswordNeeded vs Ready is
            // decided there, never guessed here).
            let first = get(&m, "firstByte").unwrap_or("");
            let is_der = first == "30" || first.eq_ignore_ascii_case("0x30");
            let bare_cert = flag(&m, "bareCert");
            let decision = if text.is_empty() && first.is_empty() {
                "no_key"
            } else if !is_der || bare_cert {
                "no_key"
            } else {
                "pkcs12_password_check"
            };
            Some(out(&[
                ("decision", decision.into()),
                ("certBlocks", "0".into()),
                ("hasKey", "0".into()),
                ("encryptedKey", "0".into()),
            ]))
        }
        "cn_label" => {
            // CertFiles.labelOf over a subject DN string.
            let dn = get(&m, "dn").unwrap_or("");
            let label = dn
                .split(',')
                .map(|p| p.trim())
                .find(|p| p.to_lowercase().starts_with("cn="))
                .map(|p| p[3..].trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| dn.to_string());
            Some(out(&[("label", label)]))
        }
        "sni_candidates" => {
            // PsiphonProfile.sniCandidates/normalizeHostname.
            let raw = get(&m, "raw").unwrap_or("");
            let mut seen: Vec<String> = Vec::new();
            for token in raw.split([' ', '\t', '\n', '\r', ',', ';']) {
                let mut v = token.trim().to_lowercase();
                for prefix in ["https://", "http://"] {
                    if let Some(rest) = v.strip_prefix(prefix) {
                        v = rest.to_string();
                    }
                }
                v = v
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .trim_matches('.')
                    .to_string();
                if v.is_empty() || !v.contains('.') {
                    continue;
                }
                if v.chars().any(|c| {
                    (c as u32) > 127 || !(c.is_ascii_alphanumeric() || c == '.' || c == '-')
                }) {
                    continue;
                }
                if !seen.contains(&v) {
                    seen.push(v);
                }
            }
            Some(out(&[
                ("candidates", seen.join(",")),
                ("count", seen.len().to_string()),
            ]))
        }
        "ip_candidates" => {
            let raw = get(&m, "raw").unwrap_or("");
            let is_ipv4 = |v: &str| -> bool {
                let parts: Vec<&str> = v.split('.').collect();
                parts.len() == 4
                    && parts.iter().all(|p| {
                        !p.is_empty()
                            && p.len() <= 3
                            && p.chars().all(|c| c.is_ascii_digit())
                            && p.parse::<i64>().map(|n| n <= 255).unwrap_or(false)
                    })
            };
            let mut seen: Vec<String> = Vec::new();
            for token in raw.split([' ', '\t', '\n', '\r', ',', ';']) {
                let v = token.trim();
                let ok = is_ipv4(v) || {
                    let parts: Vec<&str> = v.split('/').collect();
                    parts.len() == 2
                        && is_ipv4(parts[0])
                        && !parts[1].is_empty()
                        && parts[1].chars().all(|c| c.is_ascii_digit())
                        && parts[1].parse::<i64>().map(|n| n <= 32).unwrap_or(false)
                };
                if ok && !seen.contains(&v.to_string()) {
                    seen.push(v.to_string());
                }
            }
            Some(out(&[
                ("candidates", seen.join(",")),
                ("count", seen.len().to_string()),
            ]))
        }
        "endpoint" => {
            // host:port / [v6]:port validation decision. A bad
            // endpoint rejects; it never defaults to a guessed one.
            let raw = get(&m, "endpoint").unwrap_or("").trim();
            let parsed: Option<(String, i64, bool)> = (|| {
                if let Some(rest) = raw.strip_prefix('[') {
                    let (host, tail) = rest.split_once(']')?;
                    let port: i64 = tail.strip_prefix(':')?.parse().ok()?;
                    if host.is_empty() || !host.contains(':') {
                        return None;
                    }
                    Some((host.to_string(), port, true))
                } else {
                    let (host, port_s) = raw.rsplit_once(':')?;
                    if host.is_empty() || host.contains(':') || host.contains(char::is_whitespace) {
                        return None;
                    }
                    let port: i64 = port_s.parse().ok()?;
                    Some((host.to_string(), port, false))
                }
            })();
            match parsed {
                Some((host, port, v6)) if (1..=65535).contains(&port) => Some(out(&[
                    ("decision", "ok".into()),
                    ("host", host),
                    ("port", port.to_string()),
                    ("ipv6", (v6 as u8).to_string()),
                ])),
                _ => Some(out(&[
                    ("decision", "reject".into()),
                    ("reason", "bad_endpoint".into()),
                    ("host", String::new()),
                    ("port", "0".into()),
                    ("ipv6", "0".into()),
                ])),
            }
        }
        "snispoof_gate" => {
            // SniSpoofLink.parse gate: scheme + non-blank underlying
            // link + non-blank fake SNI, else refuse the profile.
            let scheme_ok = flag(&m, "schemeOk");
            let underlying = get(&m, "underlying").unwrap_or("").trim();
            let fake_sni = get(&m, "fakeSni").unwrap_or("").trim();
            let ok = scheme_ok && !underlying.is_empty() && !fake_sni.is_empty();
            Some(out(&[
                ("decision", if ok { "ok".into() } else { "reject".into() }),
                (
                    "reason",
                    if ok {
                        String::new()
                    } else if !scheme_ok {
                        "bad_scheme".into()
                    } else if underlying.is_empty() {
                        "empty_link".into()
                    } else {
                        "blank_fake_sni".into()
                    },
                ),
            ]))
        }
        _ => None,
    }
}

fn find_private_key_label(text: &str) -> Option<String> {
    // -----BEGIN <LABEL>PRIVATE KEY----- ... -----END <LABEL>PRIVATE KEY-----
    let mut search = text;
    loop {
        let at = search.find("-----BEGIN ")?;
        let rest = &search[at + 11..];
        let end = rest.find("-----")?;
        let label = &rest[..end];
        if label.ends_with("PRIVATE KEY")
            && label
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == ' ')
        {
            let close = format!("-----END {label}-----");
            if rest[end..].contains(&close) {
                return Some(label.to_string());
            }
            return None;
        }
        search = &search[at + 11..];
    }
}

// ---------- 9. retry / backoff scheduling decision ----------
// Kotlin: ZedVpnService hold-retry (first 3000 ms, doubling, cap
// 60000 ms; reset on connect/network-back; stale attempt 8000 ms;
// network settle 1500 ms; reconnect attempt budget 150000 ms),
// TunnelReadiness.verify gap 700 ms, GeoAutoFetch RETRY_MS 10 min,
// UsStateExitPolicy (bounded state retry, strict fail-closed),
// PingService quick-failure retry (section 4), update intervals
// (section 6). Scheduling only: the caller owns timers and the
// kill-switch hold; a retry decision never releases traffic.
// Equality: same attempt/state -> same delay/decision. Phone:
// airplane-mode toggle while connected; reconnect delays grow
// 3s/6s/12s... capped, and traffic stays held throughout.
// Modes: hold, stale, geo_gate, us_state, port_wait.
pub fn extra12_retry_backoff(input: &str) -> Option<String> {
    let m = kv(input);
    match get(&m, "mode")? {
        "hold" => {
            // delay for failure number n (1-based): 3000 * 2^(n-1),
            // capped at 60000; next delay doubles the same way.
            let failures = req_i64(&m, "failures")?;
            if failures < 1 {
                return None;
            }
            let mut delay: i64 = 3000;
            for _ in 1..failures.min(32) {
                delay = (delay * 2).min(60_000);
            }
            if flag(&m, "userStop") || !flag(&m, "killSwitchActive") {
                return Some(out(&[
                    ("action", "stop".into()),
                    ("delayMs", "0".into()),
                    ("nextDelayMs", "3000".into()),
                ]));
            }
            if flag(&m, "noNetwork") {
                return Some(out(&[
                    ("action", "wait_network".into()),
                    ("delayMs", "0".into()),
                    ("nextDelayMs", delay.to_string()),
                ]));
            }
            Some(out(&[
                ("action", "retry".into()),
                ("delayMs", delay.to_string()),
                ("nextDelayMs", (delay * 2).min(60_000).to_string()),
            ]))
        }
        "stale" => {
            // networkCameBack during a reconnect: restart only when
            // the running attempt is stale (>= 8000 ms); otherwise
            // settle 1500 ms then retry with the delay reset.
            let running = req_i64(&m, "runningMs")?;
            if flag(&m, "userStop") {
                return Some(out(&[("action", "ignore".into()), ("delayMs", "0".into())]));
            }
            if flag(&m, "reconnecting") {
                if running < 8000 {
                    return Some(out(&[("action", "ignore".into()), ("delayMs", "0".into())]));
                }
                return Some(out(&[
                    ("action", "restart_attempt".into()),
                    ("delayMs", "0".into()),
                    ("resetDelayMs", "3000".into()),
                ]));
            }
            if !flag(&m, "killSwitchActive") {
                return Some(out(&[("action", "ignore".into()), ("delayMs", "0".into())]));
            }
            Some(out(&[
                ("action", "schedule".into()),
                ("delayMs", "1500".into()),
                ("resetDelayMs", "3000".into()),
            ]))
        }
        "geo_gate" => {
            let now = req_i64(&m, "now")?;
            let last = opt_i64(&m, "lastTry", 0)?;
            let wait = (10 * 60 * 1000 - (now - last)).max(0);
            Some(out(&[
                ("allowed", ((wait == 0) as u8).to_string()),
                ("waitMs", wait.to_string()),
            ]))
        }
        "us_state" => {
            // UsStateExitPolicy.decide; coloInState is supplied by
            // the caller (UsStates table stays Kotlin-side data).
            let loc = get(&m, "loc").unwrap_or("").trim().to_uppercase();
            let attempt = opt_i64(&m, "attempt", 1)?;
            let other_seen = opt_i64(&m, "otherUsSeen", 0)?;
            let max_attempts = opt_i64(&m, "maxAttempts", 3)?;
            let decision = if loc.is_empty() {
                "PROBE_AGAIN"
            } else if loc != "US" {
                "REJECT_NON_US"
            } else if flag(&m, "coloInState") {
                "ACCEPT_MATCH"
            } else if flag(&m, "strict") {
                if attempt >= max_attempts {
                    "REJECT_STATE_STRICT"
                } else {
                    "RETRY_STATE"
                }
            } else if other_seen >= 1 || attempt >= max_attempts {
                "ACCEPT_OTHER_US"
            } else {
                "RETRY_STATE"
            };
            Some(out(&[("decision", decision.into())]))
        }
        "port_wait" => {
            // freePairFor wait budget: 4000 ms total, 200 ms polls.
            let waited = req_i64(&m, "waitedMs")?;
            let free = flag(&m, "pairFree");
            let action = if free {
                "bind_preferred"
            } else if waited >= 4000 {
                "pick_pair"
            } else {
                "wait"
            };
            Some(out(&[
                ("action", action.into()),
                (
                    "pollMs",
                    if action == "wait" {
                        "200".into()
                    } else {
                        "0".into()
                    },
                ),
            ]))
        }
        _ => None,
    }
}

// ---------- 10. backup / archive decisions (secret-safe) ----------
// brain.rs archive_entries already extracts zip entries. Missing:
// ConfigArchive entry acceptance (skipped extensions, hidden/
// __MACOSX, caps 5000 / 1 MiB / 64 MiB, NUL/empty text), AppBackup
// read gate (mark + version > 0, per-item salvage counts) and export
// exclusions (Geph out, LAN password + AI creds stripped),
// SettingsBackup read gate (mark present, design forced Noir,
// secrets stripped), BackupCrypto envelope validation (mark, kdf,
// iterations, salt 16 / iv 12 / body >= 16 tag, password >= 8) and
// the compression/read decision for archive payloads (stored vs
// deflate by size/extension; never compress-then-plaintext a secret:
// encryption wraps the whole backup, compression only inside it).
// A secret value is NEVER emitted: only counts/flags/decisions.
// Equality: old backup files round-trip (read gate + counts match
// Kotlin) and a new export restores on the old build. Phone:
// export encrypted, restore with wrong then right password; Geph
// and LAN password absent from the file, profiles restored.
// Modes: entry_accept, archive_budget, backup_read(body),
// settings_read(body), export_plan, envelope(body), compress_plan.
pub fn extra12_backup_archive(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    match get(&m, "mode")? {
        "entry_accept" => {
            let path = get(&m, "path")?.replace('\\', "/");
            let size = opt_i64(&m, "size", 0)?;
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
            const SKIPPED: &[&str] = &[
                "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "pdf", "apk", "exe", "dll",
                "so", "zip", "rar", "7z", "gz", "tgz", "tar", "xz", "mp3", "mp4", "mkv", "doc",
                "docx", "xls", "xlsx",
            ];
            let reason = if flag(&m, "isDirectory") {
                "directory"
            } else if name.is_empty() || name.starts_with('.') {
                "hidden"
            } else if path.starts_with("__MACOSX/") {
                "macosx"
            } else if name.contains('.') && SKIPPED.contains(&ext.as_str()) {
                "skipped_ext"
            } else if size > (1 << 20) {
                "too_big"
            } else if flag(&m, "hasNul") {
                "nul_text"
            } else if flag(&m, "emptyText") {
                "empty_text"
            } else {
                ""
            };
            Some(out(&[
                ("accept", ((reason.is_empty()) as u8).to_string()),
                ("reason", reason.into()),
            ]))
        }
        "archive_budget" => {
            let entries = req_i64(&m, "entries")?;
            let total = req_i64(&m, "totalBytes")?;
            let next = opt_i64(&m, "nextBytes", 0)?;
            if entries < 0 || total < 0 || next < 0 {
                return None;
            }
            let action = if entries >= 5000 {
                "stop_entries"
            } else if next > (1 << 20) {
                "skip_entry"
            } else if total + next > (64 << 20) {
                "stop_total"
            } else {
                "accept"
            };
            Some(out(&[("action", action.into())]))
        }
        "backup_read" => {
            // AppBackup.read: mark substring gate, version > 0, then
            // settings/subscriptions/profiles/activeId presence and
            // salvageable item counts (objects only, like itemsOf).
            if !body.contains("\"zedsecureBackup\"") {
                return Some(out(&[
                    ("decision", "reject".into()),
                    ("reason", "no_mark".into()),
                ]));
            }
            let root = match parse_json(body.trim()) {
                Some(r) if matches!(r, J::Obj(_)) => r,
                _ => {
                    return Some(out(&[
                        ("decision", "reject".into()),
                        ("reason", "corrupt".into()),
                    ]))
                }
            };
            let version = match root.get("zedsecureBackup") {
                Some(J::Num(n)) => n.parse::<i64>().unwrap_or(0),
                Some(J::Str(s)) => s.parse::<i64>().unwrap_or(0),
                _ => 0,
            };
            if version <= 0 {
                return Some(out(&[
                    ("decision", "reject".into()),
                    ("reason", "bad_version".into()),
                ]));
            }
            let count_objects = |k: &str| -> i64 {
                root.get(k)
                    .and_then(|v| v.as_arr())
                    .map(|a| a.iter().filter(|x| matches!(x, J::Obj(_))).count() as i64)
                    .unwrap_or(0)
            };
            Some(out(&[
                ("decision", "ok".into()),
                ("version", version.to_string()),
                (
                    "hasSettings",
                    (matches!(root.get("settings"), Some(J::Obj(_))) as u8).to_string(),
                ),
                ("subscriptions", count_objects("subscriptions").to_string()),
                ("profiles", count_objects("profiles").to_string()),
                (
                    "hasActiveId",
                    (root.text("activeId").is_some() as u8).to_string(),
                ),
            ]))
        }
        "settings_read" => {
            let root = match parse_json(body.trim()) {
                Some(r) if matches!(r, J::Obj(_)) => r,
                _ => {
                    return Some(out(&[
                        ("decision", "reject".into()),
                        ("reason", "corrupt".into()),
                    ]))
                }
            };
            if root.get("zedsecureSettings").is_none() || root.get("settings").is_none() {
                return Some(out(&[
                    ("decision", "reject".into()),
                    ("reason", "no_mark".into()),
                ]));
            }
            Some(out(&[
                ("decision", "ok".into()),
                ("design", "Noir".into()),
                ("strip", "socksPassword,torOwnBridges,ai.sealedKeys".into()),
            ]))
        }
        "export_plan" => {
            // What an export may contain. Geph profiles/subs and
            // every secret field are excluded unconditionally; an
            // unencrypted export is refused when profiles carry keys
            // unless the caller confirms the UI warning was shown.
            let profiles = opt_i64(&m, "profiles", 0)?;
            let geph = opt_i64(&m, "gephProfiles", 0)?;
            let subs = opt_i64(&m, "subscriptions", 0)?;
            let geph_subs = opt_i64(&m, "gephSubscriptions", 0)?;
            let encrypted = flag(&m, "encrypted");
            let warned = flag(&m, "warned");
            let decision = if encrypted {
                if flag(&m, "passwordOk") {
                    "ok"
                } else {
                    "reject_password"
                }
            } else if profiles - geph > 0 && !warned {
                "require_warning"
            } else {
                "ok_plaintext_settings_only"
            };
            Some(out(&[
                ("decision", decision.into()),
                ("exportProfiles", (profiles - geph).max(0).to_string()),
                ("exportSubscriptions", (subs - geph_subs).max(0).to_string()),
                ("strip", "socksPassword,ai,geph".into()),
                ("fileName", "zedsecure-backup.json".into()),
            ]))
        }
        "envelope" => {
            // BackupCrypto envelope validation (decrypt stays in
            // Kotlin/JCA; wrong password/tamper fails closed there).
            // Field values are measured, never echoed.
            let is_encrypted = body.contains("\"zedsecureEncryptedBackup\"");
            if !is_encrypted {
                return Some(out(&[
                    ("decision", "not_encrypted".into()),
                    ("isEncrypted", "0".into()),
                ]));
            }
            let root = match parse_json(body.trim()) {
                Some(r) if matches!(r, J::Obj(_)) => r,
                _ => {
                    return Some(out(&[
                        ("decision", "reject".into()),
                        ("reason", "corrupt".into()),
                        ("isEncrypted", "1".into()),
                    ]))
                }
            };
            let version = match root.get("zedsecureEncryptedBackup") {
                Some(J::Num(n)) => n.parse::<i64>().unwrap_or(0),
                _ => 0,
            };
            let kdf = root.text("kdf").unwrap_or_default();
            let iterations = match root.get("iterations") {
                Some(J::Num(n)) => n.parse::<i64>().unwrap_or(0),
                _ => 0,
            };
            let salt_len = root
                .text("salt")
                .and_then(|s| b64_decode(&s))
                .map(|v| v.len());
            let iv_len = root
                .text("iv")
                .and_then(|s| b64_decode(&s))
                .map(|v| v.len());
            let body_len = root
                .text("body")
                .and_then(|s| b64_decode(&s))
                .map(|v| v.len());
            let reason = if version != 1 {
                "bad_version"
            } else if kdf != "PBKDF2-HMAC-SHA256" {
                "bad_kdf"
            } else if iterations < 210_000 {
                "weak_iterations"
            } else if salt_len != Some(16) {
                "bad_salt"
            } else if iv_len != Some(12) {
                "bad_iv"
            } else if body_len.map(|n| n < 16).unwrap_or(true) {
                "bad_body"
            } else {
                ""
            };
            Some(out(&[
                (
                    "decision",
                    if reason.is_empty() {
                        "ok".into()
                    } else {
                        "reject".into()
                    },
                ),
                ("reason", reason.into()),
                ("isEncrypted", "1".into()),
                ("iterations", iterations.to_string()),
                ("passwordMin", "8".into()),
            ]))
        }
        "compress_plan" => {
            // Read/compression decision for archive payloads: tiny
            // or already-compressed entries stay stored; text-like
            // entries deflate. Secrets are only ever inside the
            // encrypted envelope, compression never exposes them.
            let size = req_i64(&m, "size")?;
            let ext = get(&m, "ext").unwrap_or("").to_lowercase();
            let already = matches!(
                ext.as_str(),
                "zip"
                    | "gz"
                    | "xz"
                    | "7z"
                    | "rar"
                    | "png"
                    | "jpg"
                    | "jpeg"
                    | "webp"
                    | "mp3"
                    | "mp4"
                    | "apk"
                    | "zsx"
            );
            let method = if size < 512 || already {
                "stored"
            } else {
                "deflate"
            };
            Some(out(&[
                ("method", method.into()),
                (
                    "insideEncryptionOnly",
                    ((flag(&m, "secret")) as u8).to_string(),
                ),
            ]))
        }
        _ => None,
    }
}

// ---------- 11. unit / speed / volume / time formatting ----------
// brain.rs format_bytes (TB, 1 decimal) and format_duration (padded
// hours, negatives clamped) do NOT match ui/format/Format.kt:
// formatBytes caps at GB with 2 decimals and <=0 -> "0 B";
// formatElapsed hours are unpadded and negatives are not clamped;
// formatRate is missing entirely. Those exact Kotlin semantics are
// here; brain.rs versions stay for their existing callers.
// Note: Kotlin "%.1f" uses the default locale; the wire here is
// always '.' — shadow-compare must run under the same locale the
// phone uses (fa locale may localize digits/separator in Kotlin).
// Equality: same value -> same string. Phone: traffic counters and
// speed test readouts match the Kotlin build digit for digit.
// Modes: rate(bytesPerSecond), bytes(bytes), elapsed(seconds),
// volume_pair(up,down) -> both formatted, speed_pair likewise.
pub fn extra12_format_missing(input: &str) -> Option<String> {
    let m = kv(input);
    fn fmt1(v: f64) -> String {
        format!("{v:.1}")
    }
    fn rate(bps: i64) -> (String, &'static str) {
        match bps {
            i64::MIN..=0 => ("0".into(), "B/s"),
            1..=1023 => (bps.to_string(), "B/s"),
            1024..=1_048_575 => {
                let kb = bps as f64 / 1024.0;
                if kb < 10.0 {
                    (fmt1(kb), "KB/s")
                } else {
                    ((kb as i64).to_string(), "KB/s")
                }
            }
            1_048_576..=1_073_741_823 => (fmt1(bps as f64 / 1_048_576.0), "MB/s"),
            _ => (format!("{:.2}", bps as f64 / 1_073_741_824.0), "GB/s"),
        }
    }
    fn bytes_fmt(bytes: i64) -> String {
        match bytes {
            i64::MIN..=0 => "0 B".into(),
            1..=1023 => format!("{bytes} B"),
            1024..=1_048_575 => format!("{} KB", fmt1(bytes as f64 / 1024.0)),
            1_048_576..=1_073_741_823 => {
                format!("{} MB", fmt1(bytes as f64 / 1_048_576.0))
            }
            _ => format!("{:.2} GB", bytes as f64 / 1_073_741_824.0),
        }
    }
    fn elapsed(total: i64) -> String {
        // Kotlin Int division truncates toward zero; % keeps sign.
        let h = total / 3600;
        let min = (total % 3600) / 60;
        let s = total % 60;
        if h > 0 {
            format!("{h}:{min:02}:{s:02}")
        } else {
            format!("{min:02}:{s:02}")
        }
    }
    match get(&m, "mode")? {
        "rate" => {
            let (value, unit) = rate(req_i64(&m, "bytesPerSecond")?);
            Some(out(&[("value", value), ("unit", unit.into())]))
        }
        "bytes" => Some(out(&[("text", bytes_fmt(req_i64(&m, "bytes")?))])),
        "elapsed" => Some(out(&[("text", elapsed(req_i64(&m, "seconds")?))])),
        "volume_pair" => Some(out(&[
            ("up", bytes_fmt(req_i64(&m, "up")?)),
            ("down", bytes_fmt(req_i64(&m, "down")?)),
            (
                "total",
                bytes_fmt(req_i64(&m, "up")?.saturating_add(req_i64(&m, "down")?)),
            ),
        ])),
        "speed_pair" => {
            let (uv, uu) = rate(req_i64(&m, "up")?);
            let (dv, du) = rate(req_i64(&m, "down")?);
            Some(out(&[
                ("up", format!("{uv} {uu}")),
                ("down", format!("{dv} {du}")),
            ]))
        }
        _ => None,
    }
}

// ---------- 12. language / RTL logic ----------
// Kotlin: AppLanguage (System/en/fa/zh/ru/es tags), MainScaffold
// English/native names, Theme.kt (rtl isolate + latin fonts iff
// tag == "fa"), Format.ltrIsolate (LRI/PDI only when RTL and
// non-empty), BidiText.ltr (always isolate non-empty),
// LocaleManager (null/empty tag -> system default, else pin),
// SettingsRepository.readLanguageTag (unknown name -> null).
// Equality: same setting/tag -> same names/direction/isolates.
// Phone: switch to Persian; layout mirrors, numbers/IPs stay LTR
// inside isolates, switching back to System restores the device
// language without a restart loop.
// Modes: language(name|tag), isolate(text,rtl,always), locale(tag),
// direction(tag), names(name).
pub fn extra12_language_rtl(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head);
    // (enum name, tag, english, native)
    const LANGS: &[(&str, &str, &str, &str)] = &[
        ("System", "", "the language the user writes in", ""),
        ("English", "en", "English", "English"),
        ("Persian", "fa", "Persian", "فارسی"),
        ("Chinese", "zh", "Chinese", "中文"),
        ("Russian", "ru", "Russian", "Русский"),
        ("Spanish", "es", "Spanish", "Español"),
    ];
    match get(&m, "mode")? {
        "language" | "names" => {
            let by_name = get(&m, "name").unwrap_or("");
            let by_tag = get(&m, "tag").unwrap_or("");
            let found = LANGS.iter().find(|l| {
                (!by_name.is_empty() && l.0 == by_name) || (by_name.is_empty() && l.1 == by_tag)
            });
            match found {
                Some((name, tag, english, native)) => Some(out(&[
                    ("name", name.to_string()),
                    ("tag", tag.to_string()),
                    ("english", english.to_string()),
                    ("native", native.to_string()),
                    ("rtl", ((*tag == "fa") as u8).to_string()),
                    ("latinFonts", ((*tag != "fa") as u8).to_string()),
                ])),
                // Unknown stored name: readLanguageTag -> null,
                // i.e. system default; never guess a language.
                None => Some(out(&[
                    ("name", "System".into()),
                    ("tag", String::new()),
                    ("english", "the language the user writes in".into()),
                    ("native", String::new()),
                    ("rtl", "0".into()),
                    ("latinFonts", "1".into()),
                    ("unknown", "1".into()),
                ])),
            }
        }
        "direction" => {
            // Only fa flips this app to RTL (Theme.kt); other tags,
            // including other RTL languages, stay LTR by design.
            let tag = get(&m, "tag").unwrap_or("");
            let rtl = tag == "fa";
            Some(out(&[
                ("direction", if rtl { "Rtl".into() } else { "Ltr".into() }),
                ("layoutSign", if rtl { "-1".into() } else { "1".into() }),
                ("isolate", (rtl as u8).to_string()),
                ("latinFonts", ((!rtl) as u8).to_string()),
            ]))
        }
        "isolate" => {
            // Format.ltrIsolate vs BidiText.ltr (always=1).
            let text = if body.is_empty() {
                get(&m, "text").unwrap_or("").to_string()
            } else {
                body.to_string()
            };
            let wrap = !text.is_empty() && (flag(&m, "always") || flag(&m, "rtl"));
            let result = if wrap {
                format!("\u{2066}{text}\u{2069}")
            } else {
                text
            };
            Some(format!("wrapped={}\n---\n{result}", wrap as u8))
        }
        "locale" => {
            // LocaleManager.wrap/reassert decision.
            let tag = get(&m, "tag").unwrap_or("");
            if tag.is_empty() {
                Some(out(&[
                    ("action", "system_default".into()),
                    ("tag", String::new()),
                ]))
            } else {
                Some(out(&[("action", "pin".into()), ("tag", tag.to_string())]))
            }
        }
        _ => None,
    }
}

// ---------- tests: fixed / boundary / corrupt corpus per section ----------
#[cfg(test)]
mod tests {
    use super::*;

    fn has(out: &str, needle: &str) {
        assert!(out.contains(needle), "missing {needle:?} in {out:?}");
    }

    #[test]
    fn port_selection_conflict_and_geph_internal() {
        let o = extra12_port_select("mode=single\npreferred=12000").unwrap();
        has(&o, "action=bind");
        has(&o, "port=12000");
        has(&o, "policyOk=1");
        // Occupied preferred scans upward (LocalPortPicker.pick).
        let o = extra12_port_select("mode=single\npreferred=12000\noccupied=12000,12001").unwrap();
        has(&o, "port=12002");
        has(&o, "moved=1");
        // Pair steps by 2 and needs both free.
        let o =
            extra12_port_select("mode=pair\npreferred=12000\nwaited=1\noccupied=12001").unwrap();
        has(&o, "port=12002");
        has(&o, "pairPort=12003");
        // Pair busy before the wait deadline: wait, never jump.
        let o = extra12_port_select("mode=pair\npreferred=10808\noccupied=10808").unwrap();
        has(&o, "action=wait");
        has(&o, "retryMs=200");
        // Geph ports are internal (missing from brain.rs today).
        let o = extra12_port_select("mode=single\npreferred=10940").unwrap();
        has(&o, "internal=1");
        has(&o, "policyOk=0");
        // Boundary: scan past 65535 exhausts to ephemeral.
        let o = extra12_port_select("mode=single\npreferred=65535\noccupied=65535").unwrap();
        has(&o, "action=ephemeral");
        // Corrupt wire falls back (None).
        assert!(extra12_port_select("mode=single").is_none());
        assert!(extra12_port_select("mode=wat\npreferred=1").is_none());
        assert!(extra12_port_select("mode=single\npreferred=x").is_none());
    }

    #[test]
    fn mtu_missing_pieces_and_cap() {
        has(
            &extra12_mtu_missing("mode=recommend\npathMtu=1500\noverhead=60").unwrap(),
            "recommended=1440",
        );
        // Cap: never above 1500, never below 1280.
        has(
            &extra12_mtu_missing("mode=recommend\npathMtu=9000\noverhead=0").unwrap(),
            "recommended=1500",
        );
        has(
            &extra12_mtu_missing("mode=recommend\npathMtu=1000\noverhead=99").unwrap(),
            "recommended=1280",
        );
        has(
            &extra12_mtu_missing("mode=explain\nparts=IPv4:20;UDP:8;WireGuard:32").unwrap(),
            "explain=IPv4 20 + UDP 8 + WireGuard 32 = 60 bytes",
        );
        has(
            &extra12_mtu_missing("mode=worst\nipv6=0").unwrap(),
            "total=99",
        );
        has(
            &extra12_mtu_missing("mode=worst\nipv6=1").unwrap(),
            "total=119",
        );
        let o = extra12_mtu_missing("mode=of_server\nsecurity=tls\naddress=2001:db8::1").unwrap();
        has(&o, "tls=1");
        has(&o, "ipv6=1");
        let o = extra12_mtu_missing("mode=of_server\nsecurity=none\naddress=1.2.3.4").unwrap();
        has(&o, "tls=0");
        has(&o, "ipv6=0");
        // fits(): NoReply retries, third NoReply gives up.
        has(
            &extra12_mtu_missing("mode=fits\nverdicts=NoReply,Fits").unwrap(),
            "fits=1",
        );
        let o = extra12_mtu_missing("mode=fits\nverdicts=NoReply,NoReply,NoReply,Fits").unwrap();
        has(&o, "fits=0");
        has(&o, "probes=3");
        has(
            &extra12_mtu_missing("mode=fits\nverdicts=Unavailable").unwrap(),
            "probes=1",
        );
        assert!(extra12_mtu_missing("mode=fits\nverdicts=Maybe").is_none());
        let o = extra12_mtu_missing("mode=search\nlo=64\nhi=1472").unwrap();
        has(&o, "probePayload=768");
        let o = extra12_mtu_missing("mode=search\nlo=1472\nhi=1472").unwrap();
        has(&o, "pathMtu=1500");
        has(
            &extra12_mtu_missing("mode=ceiling\nlinkMtu=9000").unwrap(),
            "ceiling=1500",
        );
        let o =
            extra12_mtu_missing("mode=target\nserver=example.com\nresults=example.com:0;1.1.1.1:1")
                .unwrap();
        has(&o, "host=1.1.1.1");
        has(&o, "toServer=0");
        assert!(extra12_mtu_missing("mode=recommend\npathMtu=x\noverhead=1").is_none());
    }

    #[test]
    fn geo_ruleset_parsing() {
        let o = extra12_geo_ruleset(
            "mode=geo_codes\nsite=CN,IR\nip=IR,PRIVATE\nrules=1|geosite:cn+geosite:ads|geoip:ir;0|geosite:nope|geoip:nope",
        )
        .unwrap();
        has(&o, "missing=geosite:ads");
        has(&o, "missingCount=1");
        let o = extra12_geo_ruleset(
            "mode=geo_payload\n---\n{\"ip\":\"1.2.3.4\",\"country\":\"IR\",\"country_name\":\"Iran\",\"city\":\"Tehran\",\"org\":\"AS123 Example ISP\"}",
        )
        .unwrap();
        has(&o, "ipv4=1.2.3.4");
        has(&o, "countryCode=IR");
        has(&o, "country=Iran");
        has(&o, "isp=Example ISP");
        has(&o, "complete=1");
        // Provider failure and corrupt JSON are None (Kotlin throws).
        assert!(extra12_geo_ruleset("mode=geo_payload\n---\n{\"success\":\"false\"}").is_none());
        assert!(extra12_geo_ruleset("mode=geo_payload\n---\n{bad").is_none());
        let o = extra12_geo_ruleset("mode=country\nname=Server 🇮🇷 1").unwrap();
        has(&o, "countryCode=IR");
        has(&o, "source=flag");
        let o = extra12_geo_ruleset("mode=country\ncountryCode=us\nname=🇮🇷").unwrap();
        has(&o, "countryCode=US");
        // RulesetTransfer: defaults, networkType filter, empty drop.
        let o = extra12_geo_ruleset(
            "mode=ruleset_decode\n---\n[{\"remarks\":\"a\",\"domain\":[\"geosite:cn\"],\"networkType\":[\"wifi\",\"bogus\"]},{\"remarks\":\"empty\"},{\"ip\":[\"geoip:ir\"],\"enabled\":false}]",
        )
        .unwrap();
        has(&o, "count=2");
        has(&o, "rule=a|proxy|geosite:cn|||||wifi|1");
        has(&o, "rule=|proxy||geoip:ir|||||0");
        assert!(extra12_geo_ruleset("mode=ruleset_decode\n---\n").is_none());
        assert!(extra12_geo_ruleset("mode=ruleset_decode\n---\n[{\"domain\":[1]}]").is_none());
        has(
            &extra12_geo_ruleset("mode=preset\nname=bypassIran").unwrap(),
            "count=2",
        );
        has(
            &extra12_geo_ruleset("mode=region_dns\ncode=ir").unwrap(),
            "address=178.22.122.100",
        );
        has(
            &extra12_geo_ruleset("mode=region_dns\ncode=XX").unwrap(),
            "name=\n",
        );
        let o = extra12_geo_ruleset(
            "mode=applies\nnetworkType=wifi\ncurrent=cellular\noutboundTag=profile:abc",
        )
        .unwrap();
        has(&o, "applies=0");
        has(&o, "profileId=abc");
        let o = extra12_geo_ruleset(
            "mode=geo_fresh\nnow=100000000\nlastTry=0\nassets=geoip.dat:0:0:0:0;geosite.dat:1:0:1:9999999999",
        )
        .unwrap();
        has(&o, "action=download");
        has(&o, "reload=1");
        let o =
            extra12_geo_ruleset("mode=geo_fresh\nnow=1000\nlastTry=900\nassets=geoip.dat:0:0:0:0")
                .unwrap();
        has(&o, "action=retry_gate");
    }

    #[test]
    fn probe_readiness_decisions() {
        let o = extra12_probe_readiness("mode=trace\n---\nloc=US\ncolo=ATL\nip=1.2.3.4").unwrap();
        has(&o, "exitColo=ATL");
        has(&o, "readable=1");
        // Non-US: colo withheld; malformed loc unreadable (fail closed).
        let o = extra12_probe_readiness("mode=trace\n---\nloc=IR\ncolo=IKA").unwrap();
        has(&o, "exitColo=\n");
        let o = extra12_probe_readiness("mode=trace\n---\nloc=USA\ncolo=AT").unwrap();
        has(&o, "readable=0");
        has(&o, "loc=\n");
        let o = extra12_probe_readiness("mode=verify\nattempts=4\nresults=0,0,1").unwrap();
        has(&o, "ready=1");
        has(&o, "attempt=3");
        let o = extra12_probe_readiness("mode=verify\nattempts=4\nresults=0,0").unwrap();
        has(&o, "ready=0");
        has(&o, "sleepMs=700");
        has(
            &extra12_probe_readiness("mode=socks_greeting\nreply=0500").unwrap(),
            "action=connect",
        );
        has(
            &extra12_probe_readiness("mode=socks_greeting\nreply=0502\nhasAuth=1").unwrap(),
            "action=auth",
        );
        has(
            &extra12_probe_readiness("mode=socks_greeting\nreply=0502").unwrap(),
            "action=fail",
        );
        has(
            &extra12_probe_readiness("mode=socks_greeting\nreply=zz").unwrap_or_default(),
            "",
        );
        assert!(extra12_probe_readiness("mode=socks_greeting\nreply=zz").is_none());
        has(
            &extra12_probe_readiness("mode=socks_auth\nreply=0100").unwrap(),
            "action=connect",
        );
        has(
            &extra12_probe_readiness("mode=socks_auth\nreply=0101").unwrap(),
            "action=fail",
        );
        let o = extra12_probe_readiness("mode=socks_connect\nreply=05000001").unwrap();
        has(&o, "skipBytes=6");
        let o = extra12_probe_readiness("mode=socks_connect\nreply=05000003").unwrap();
        has(&o, "action=read_domain_len");
        has(
            &extra12_probe_readiness("mode=socks_connect\nreply=05050001").unwrap(),
            "action=fail",
        );
        let o = extra12_probe_readiness("mode=health\nfirstMs=-1\nsecondMs=42").unwrap();
        has(&o, "ok=1");
        has(&o, "ms=42");
        let o = extra12_probe_readiness("mode=health\nfirstMs=-1").unwrap();
        has(&o, "probeSecond=1");
        let o = extra12_probe_readiness("mode=health\nfirstMs=-1\nurlIsFallback=1").unwrap();
        has(&o, "probeSecond=0");
        // Unknown kind + SOCKS port probes end-to-end, never direct.
        has(
            &extra12_probe_readiness("mode=runs_xray\nkind=\nhasSocksPort=1").unwrap(),
            "probeVia=socks",
        );
        has(
            &extra12_probe_readiness("mode=runs_xray\nkind=xray").unwrap(),
            "probeVia=core",
        );
        has(
            &extra12_probe_readiness("mode=runs_xray\nkind=sni_spoof").unwrap(),
            "probeVia=core",
        );
        has(
            &extra12_probe_readiness(
                "mode=precheck\naddress=example.com\nport=443\nprotocol=VLESS",
            )
            .unwrap(),
            "precheck=1",
        );
        has(
            &extra12_probe_readiness(
                "mode=precheck\naddress=example.com\nport=443\nprotocol=HYSTERIA",
            )
            .unwrap(),
            "precheck=0",
        );
        has(
            &extra12_probe_readiness("mode=precheck\naddress=-\nport=443\nprotocol=VLESS").unwrap(),
            "precheck=0",
        );
        has(
            &extra12_probe_readiness("mode=measure_retry\nfirstMs=-1\nelapsedMs=3000").unwrap(),
            "retry=1",
        );
        has(
            &extra12_probe_readiness("mode=measure_retry\nfirstMs=-1\nelapsedMs=3001").unwrap(),
            "retry=0",
        );
        let o = extra12_probe_readiness("mode=permits\nconcurrency=999").unwrap();
        has(&o, "permits=32");
        has(&o, "customPermits=8");
    }

    #[test]
    fn ranking_ping_loss_history() {
        let o =
            extra12_server_rank("mode=sort_test\n---\na|0|100\nb|0|-1\nc|1|10\nd|0|50").unwrap();
        has(&o, "order=d,a,b,c");
        let o = extra12_server_rank(
            "mode=member_rank\n---\na|dead|10\nb|alive|200\nc|alive|100\nd|unknown|-1",
        )
        .unwrap();
        has(&o, "order=c,b,d,a");
        // History: loss first, then median; all-failed last.
        let o = extra12_server_rank(
            "mode=history_rank\n---\na|0|100,-1,100\nb|0|300,300\nc|0|-1,-1\nd|0|50,60",
        )
        .unwrap();
        has(&o, "order=d,b,a,c");
        has(&o, "a:lossBp=3333,medianMs=100");
        // EndpointCache: loss tolerance, 10% ping win, freshness.
        let o = extra12_server_rank(
            "mode=endpoint\nnow=1000\nnewEndpoint=2.2.2.2:443\nnewLoss=0.0\nnewPing=100\nnewAt=900\noldEndpoint=1.1.1.1:443\noldLoss=0.0\noldPing=120\noldAt=0",
        )
        .unwrap();
        has(&o, "keep=new");
        let o = extra12_server_rank(
            "mode=endpoint\nnow=1000\nnewEndpoint=2.2.2.2:443\nnewLoss=0.0\nnewPing=115\nnewAt=900\noldEndpoint=1.1.1.1:443\noldLoss=0.0\noldPing=120\noldAt=0",
        )
        .unwrap();
        has(&o, "keep=old");
        let o = extra12_server_rank(
            "mode=endpoint\nnow=90000000\nnewEndpoint=2.2.2.2:443\nnewLoss=0.9\nnewPing=900\nnewAt=90000000\noldEndpoint=1.1.1.1:443\noldLoss=0.0\noldPing=10\noldAt=0\npinFailureOn=1",
        )
        .unwrap();
        has(&o, "keep=new");
        has(&o, "incumbentFresh=0");
        has(&o, "pinFailureResult=invalidate");
        let o = extra12_server_rank("mode=stats\nsamples=100,120,-1,110").unwrap();
        has(&o, "lossBp=2500");
        has(&o, "medianMs=110");
        let o =
            extra12_server_rank("mode=progress\ngeneration=3\nmine=2\ndone=5\ntotal=9").unwrap();
        has(&o, "publish=0");
        assert!(extra12_server_rank("mode=sort_test\n---\na|0").is_none());
    }

    #[test]
    fn update_parsing() {
        let body = r#"{"tag_name":"v3.4.31-aether-rust","html_url":"https://example.com/r","body":"intro\n### What's new\n- **Fast** [link](https://x) `code`\n<sub>meta","assets":[{"name":"ZedSecure-3.4.31-arm64-v8a.apk","browser_download_url":"https://example.com/a.apk"},{"name":"ZedSecure-3.4.31-universal.apk","browser_download_url":"https://example.com/u.apk"}]}"#;
        let o = extra12_update_parse(&format!(
            "mode=github\nabis=arm64-v8a\ncurrent=3.4.30\n---\n{body}"
        ))
        .unwrap();
        has(&o, "version=3.4.31");
        has(&o, "downloadUrl=https://example.com/a.apk");
        has(&o, "updateAvailable=1");
        has(&o, "• Fast link code");
        // No ABI match -> universal, then html_url, then latest.
        let o = extra12_update_parse(&format!("mode=github\nabis=x86\n---\n{body}")).unwrap();
        has(&o, "downloadUrl=https://example.com/u.apk");
        assert!(extra12_update_parse("mode=github\n---\n{\"tag_name\":\"nightly\"}").is_none());
        assert!(extra12_update_parse("mode=github\n---\n{bad").is_none());
        let html = "x[[[\"3.4.31\"]],[[[\"y[null,[null,\"Line<br>two &amp; more\"";
        let o = extra12_update_parse(&format!("mode=play\ncurrent=3.4.31\n---\n{html}")).unwrap();
        has(&o, "version=3.4.31");
        has(&o, "updateAvailable=0");
        has(&o, "Line\ntwo & more");
        has(
            &extra12_update_parse("mode=compare\na=v3.4.31\nb=3.4.30").unwrap(),
            "cmp=1",
        );
        has(
            &extra12_update_parse("mode=compare\na=3.4\nb=3.4.0").unwrap(),
            "cmp=0",
        );
        has(
            &extra12_update_parse("mode=compare\na=3.4.9\nb=3.4.10").unwrap(),
            "cmp=-1",
        );
        let o = extra12_update_parse(
            "mode=nudge\nnow=100000000\nlastCheck=0\ndismissedAt=99900000\nconnections=9",
        )
        .unwrap();
        has(&o, "checkDue=1");
        has(&o, "snoozed=1");
        has(&o, "showUpdate=0");
        has(&o, "rateDue=1");
    }

    #[test]
    fn diagnostics_redacted_only() {
        let o = extra12_diagnostics_missing("mode=legacy\n---\nE/Geph: failed").unwrap();
        has(&o, "level=E");
        has(&o, "tag=Geph");
        let o = extra12_diagnostics_missing("mode=legacy\n---\nplain line").unwrap();
        has(&o, "parsed=0");
        has(&o, "level=I");
        has(
            &extra12_diagnostics_missing("mode=capacity\nprev=1100\nincoming=28").unwrap(),
            "kept=1128",
        );
        has(
            &extra12_diagnostics_missing("mode=capacity\nprev=1100\nincoming=29").unwrap(),
            "kept=1000",
        );
        let o = extra12_diagnostics_missing("mode=merge\na=1,3\nb=2,3").unwrap();
        has(&o, "order=a0,b0,a1,b1");
        has(
            &extra12_diagnostics_missing("mode=clock\ntime=3661007\noffsetMs=0").unwrap(),
            "clock=01:01:01.007",
        );
        let o = extra12_diagnostics_missing(
            "mode=watchers\nwatchers=0\nactions=attach,attach,detach,detach,detach",
        )
        .unwrap();
        has(&o, "watchers=0");
        has(&o, "events=sourceOn,sourceOff");
        // Release logcat gate: INFO suppressed, WARN kept.
        has(
            &extra12_diagnostics_missing("mode=app_log\npriority=4").unwrap(),
            "logcat=0",
        );
        has(
            &extra12_diagnostics_missing("mode=app_log\npriority=5").unwrap(),
            "logcat=1",
        );
        has(
            &extra12_diagnostics_missing("mode=app_log\npriority=3\ndebug=1").unwrap(),
            "logcat=1",
        );
        // Crash text is measured, never returned.
        let o = extra12_diagnostics_missing("mode=crash\n---\nsecret-crash-body").unwrap();
        has(&o, "show=1");
        assert!(!o.contains("secret-crash-body"));
        // Exact-secret scrub: secret never survives or echoes.
        let o = extra12_diagnostics_missing(
            "mode=scrub\nsecret=hunter2secret\n---\nlogin hunter2secret ok hunter2secret",
        )
        .unwrap();
        has(&o, "hits=2");
        has(&o, "login <redacted> ok <redacted>");
        assert!(!o.contains("hunter2secret"));
        has(
            &extra12_diagnostics_missing("mode=recent\ntotal=50\ncount=10").unwrap(),
            "fromIndex=40",
        );
    }

    #[test]
    fn cert_sni_endpoint_positive_negative_corpus() {
        // Positive: valid pin (colon form) -> base64, decision pinned.
        let pin = "aa".repeat(32);
        let colon_pin = (0..32).map(|_| "AA").collect::<Vec<_>>().join(":");
        let o = extra12_cert_sni_endpoint(&format!("mode=pins\npinned={colon_pin}")).unwrap();
        has(&o, "decision=pinned");
        has(&o, "count=1");
        let o = extra12_cert_sni_endpoint(&format!("mode=pins\npinned={pin},{}", "bb".repeat(32)))
            .unwrap();
        has(&o, "count=2");
        has(
            &extra12_cert_sni_endpoint("mode=pins\npinned=").unwrap(),
            "decision=none",
        );
        // Negative: malformed pins reject hard, never unpinned.
        for bad in [
            "xyz",
            &"aa".repeat(31),
            &"gg".repeat(32),
            &format!("{pin},bad"),
        ] {
            let o = extra12_cert_sni_endpoint(&format!("mode=pins\npinned={bad}")).unwrap();
            has(&o, "decision=reject");
            has(&o, "reason=pinned_cert_malformed");
        }
        // TLS naming: sni > host header > address; Hysteria skips host.
        let o = extra12_cert_sni_endpoint(
            "mode=tls_name\nsni=\nhostHeader=cdn.example.com\naddress=1.2.3.4\nprotocol=VLESS",
        )
        .unwrap();
        has(&o, "serverName=cdn.example.com");
        let o = extra12_cert_sni_endpoint(
            "mode=tls_name\nhostHeader=cdn.example.com\naddress=1.2.3.4\nprotocol=HYSTERIA",
        )
        .unwrap();
        has(&o, "serverName=1.2.3.4");
        // Verify-name mismatch rejects; allowInsecure never overrides a pin.
        let o = extra12_cert_sni_endpoint(
            "mode=tls_name\nsni=a.example.com\naddress=1.2.3.4\nverifyPeerCertByName=b.example.com",
        )
        .unwrap();
        has(&o, "decision=reject");
        let o = extra12_cert_sni_endpoint(&format!(
            "mode=tls_name\nsni=a.example.com\naddress=1.2.3.4\nallowInsecure=1\npinned={pin}"
        ))
        .unwrap();
        has(&o, "verifyPeerCertByName=\n");
        let o = extra12_cert_sni_endpoint(
            "mode=tls_name\nsni=a.example.com\naddress=1.2.3.4\nallowInsecure=1",
        )
        .unwrap();
        has(&o, "verifyPeerCertByName=a.example.com");
        // Cert classification: ready / encrypted key / no key / pkcs12.
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n";
        let o = extra12_cert_sni_endpoint(&format!("mode=cert_classify\n---\n{pem}")).unwrap();
        has(&o, "decision=ready_pem");
        assert!(!o.contains("BBBB"));
        let enc = pem.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        let o = extra12_cert_sni_endpoint(&format!("mode=cert_classify\n---\n{enc}")).unwrap();
        has(&o, "decision=no_key");
        has(&o, "encryptedKey=1");
        let o = extra12_cert_sni_endpoint("mode=cert_classify\nfirstByte=30\n---\nbinary").unwrap();
        has(&o, "decision=pkcs12_password_check");
        let o =
            extra12_cert_sni_endpoint("mode=cert_classify\nfirstByte=30\nbareCert=1\n---\nbinary")
                .unwrap();
        has(&o, "decision=no_key");
        has(
            &extra12_cert_sni_endpoint("mode=cn_label\ndn=CN=example.com,O=Org").unwrap(),
            "label=example.com",
        );
        has(
            &extra12_cert_sni_endpoint("mode=cn_label\ndn=O=Org").unwrap(),
            "label=O=Org",
        );
        // SNI/IP candidates normalize and dedupe; junk is dropped.
        let o = extra12_cert_sni_endpoint(
            "mode=sni_candidates\nraw=https://CDN.Example.com/path, cdn.example.com; nodot; bad_host.example.com",
        )
        .unwrap();
        has(&o, "candidates=cdn.example.com");
        let o = extra12_cert_sni_endpoint(
            "mode=ip_candidates\nraw=1.1.1.1, 999.1.1.1, 10.0.0.0/8, 10.0.0.0/33",
        )
        .unwrap();
        has(&o, "candidates=1.1.1.1,10.0.0.0/8");
        // Endpoint positive/negative.
        has(
            &extra12_cert_sni_endpoint("mode=endpoint\nendpoint=example.com:443").unwrap(),
            "decision=ok",
        );
        let o = extra12_cert_sni_endpoint("mode=endpoint\nendpoint=[2001:db8::1]:8443").unwrap();
        has(&o, "host=2001:db8::1");
        has(&o, "port=8443");
        for bad in [
            "example.com:0",
            "example.com:65536",
            "example.com",
            ":443",
            "a b:443",
            "[example.com]:443",
        ] {
            let o = extra12_cert_sni_endpoint(&format!("mode=endpoint\nendpoint={bad}")).unwrap();
            has(&o, "decision=reject");
        }
        // SNI-spoof gate: blank fake SNI refuses.
        has(
            &extra12_cert_sni_endpoint(
                "mode=snispoof_gate\nschemeOk=1\nunderlying=vless://x\nfakeSni=cdn.example.com",
            )
            .unwrap(),
            "decision=ok",
        );
        has(
            &extra12_cert_sni_endpoint(
                "mode=snispoof_gate\nschemeOk=1\nunderlying=vless://x\nfakeSni=",
            )
            .unwrap(),
            "reason=blank_fake_sni",
        );
    }

    #[test]
    fn retry_backoff_schedule() {
        has(
            &extra12_retry_backoff("mode=hold\nfailures=1\nkillSwitchActive=1").unwrap(),
            "delayMs=3000",
        );
        has(
            &extra12_retry_backoff("mode=hold\nfailures=3\nkillSwitchActive=1").unwrap(),
            "delayMs=12000",
        );
        // Cap at 60 s however many failures.
        has(
            &extra12_retry_backoff("mode=hold\nfailures=99\nkillSwitchActive=1").unwrap(),
            "delayMs=60000",
        );
        has(
            &extra12_retry_backoff("mode=hold\nfailures=2\nkillSwitchActive=1\nuserStop=1")
                .unwrap(),
            "action=stop",
        );
        has(
            &extra12_retry_backoff("mode=hold\nfailures=2\nkillSwitchActive=1\nnoNetwork=1")
                .unwrap(),
            "action=wait_network",
        );
        has(
            &extra12_retry_backoff("mode=stale\nrunningMs=100\nreconnecting=1").unwrap(),
            "action=ignore",
        );
        has(
            &extra12_retry_backoff("mode=stale\nrunningMs=8000\nreconnecting=1").unwrap(),
            "action=restart_attempt",
        );
        has(
            &extra12_retry_backoff("mode=stale\nrunningMs=0\nkillSwitchActive=1").unwrap(),
            "delayMs=1500",
        );
        has(
            &extra12_retry_backoff("mode=geo_gate\nnow=600000\nlastTry=0").unwrap(),
            "allowed=1",
        );
        has(
            &extra12_retry_backoff("mode=geo_gate\nnow=599999\nlastTry=0").unwrap(),
            "waitMs=1",
        );
        // US-state policy: non-US rejects, strict fails closed.
        has(
            &extra12_retry_backoff("mode=us_state\nloc=IR").unwrap(),
            "decision=REJECT_NON_US",
        );
        has(
            &extra12_retry_backoff("mode=us_state\nloc=").unwrap(),
            "decision=PROBE_AGAIN",
        );
        has(
            &extra12_retry_backoff("mode=us_state\nloc=US\ncoloInState=1").unwrap(),
            "decision=ACCEPT_MATCH",
        );
        has(
            &extra12_retry_backoff("mode=us_state\nloc=US\nattempt=1\notherUsSeen=0").unwrap(),
            "decision=RETRY_STATE",
        );
        has(
            &extra12_retry_backoff("mode=us_state\nloc=US\nattempt=2\notherUsSeen=1").unwrap(),
            "decision=ACCEPT_OTHER_US",
        );
        has(
            &extra12_retry_backoff("mode=us_state\nloc=US\nattempt=3\nstrict=1").unwrap(),
            "decision=REJECT_STATE_STRICT",
        );
        has(
            &extra12_retry_backoff("mode=port_wait\nwaitedMs=4000").unwrap(),
            "action=pick_pair",
        );
        assert!(extra12_retry_backoff("mode=hold\nfailures=0").is_none());
    }

    #[test]
    fn backup_archive_secret_safe_round_trip() {
        has(
            &extra12_backup_archive("mode=entry_accept\npath=a/b.ovpn\nsize=100").unwrap(),
            "accept=1",
        );
        has(
            &extra12_backup_archive("mode=entry_accept\npath=a/pic.png").unwrap(),
            "reason=skipped_ext",
        );
        has(
            &extra12_backup_archive("mode=entry_accept\npath=__MACOSX/x.ovpn").unwrap(),
            "reason=macosx",
        );
        has(
            &extra12_backup_archive("mode=entry_accept\npath=.hidden").unwrap(),
            "reason=hidden",
        );
        has(
            &extra12_backup_archive("mode=entry_accept\npath=a.ovpn\nsize=1048577").unwrap(),
            "reason=too_big",
        );
        has(
            &extra12_backup_archive("mode=archive_budget\nentries=5000\ntotalBytes=0").unwrap(),
            "action=stop_entries",
        );
        has(
            &extra12_backup_archive(
                "mode=archive_budget\nentries=1\ntotalBytes=67108864\nnextBytes=1",
            )
            .unwrap(),
            "action=stop_total",
        );
        // Old-format backup round-trips through the read gate; the
        // secret inside is counted, never echoed back out.
        let old = r#"{"zedsecureBackup":1,"settings":{"socksPassword":"hunter2secret"},"subscriptions":[{"id":"s1"}],"profiles":[{"id":"p1"},{"id":"p2"}],"activeId":"p1"}"#;
        let o = extra12_backup_archive(&format!("mode=backup_read\n---\n{old}")).unwrap();
        has(&o, "decision=ok");
        has(&o, "profiles=2");
        has(&o, "subscriptions=1");
        assert!(!o.contains("hunter2secret"));
        let o = extra12_backup_archive("mode=backup_read\n---\n{\"zedsecureBackup\":0}").unwrap();
        has(&o, "reason=bad_version");
        let o = extra12_backup_archive("mode=backup_read\n---\n{}").unwrap();
        has(&o, "reason=no_mark");
        let o = extra12_backup_archive("mode=backup_read\n---\n{\"zedsecureBackup\":1,").unwrap();
        has(&o, "reason=corrupt");
        let o = extra12_backup_archive(
            "mode=settings_read\n---\n{\"zedsecureSettings\":1,\"settings\":{\"appDesign\":\"Glass\"}}",
        )
        .unwrap();
        has(&o, "design=Noir");
        // Export plan excludes Geph and strips secrets; plaintext
        // with keyed profiles needs the warning first.
        let o = extra12_backup_archive(
            "mode=export_plan\nprofiles=5\ngephProfiles=1\nsubscriptions=3\ngephSubscriptions=1",
        )
        .unwrap();
        has(&o, "decision=require_warning");
        has(&o, "exportProfiles=4");
        let o = extra12_backup_archive(
            "mode=export_plan\nprofiles=5\ngephProfiles=1\nencrypted=1\npasswordOk=1",
        )
        .unwrap();
        has(&o, "decision=ok");
        // Envelope: valid shape ok; weak/tampered shapes reject and
        // field values never echo.
        let salt = b64_encode(&[7u8; 16]);
        let iv = b64_encode(&[9u8; 12]);
        let body = b64_encode(&[3u8; 64]);
        let env = format!(
            "{{\"zedsecureEncryptedBackup\":1,\"kdf\":\"PBKDF2-HMAC-SHA256\",\"iterations\":210000,\"salt\":\"{salt}\",\"iv\":\"{iv}\",\"body\":\"{body}\"}}"
        );
        let o = extra12_backup_archive(&format!("mode=envelope\n---\n{env}")).unwrap();
        has(&o, "decision=ok");
        assert!(!o.contains(&body));
        let weak = env.replace("210000", "1000");
        let o = extra12_backup_archive(&format!("mode=envelope\n---\n{weak}")).unwrap();
        has(&o, "reason=weak_iterations");
        let o = extra12_backup_archive("mode=envelope\n---\n{\"zedsecureBackup\":1}").unwrap();
        has(&o, "decision=not_encrypted");
        has(
            &extra12_backup_archive("mode=compress_plan\nsize=100000\next=json").unwrap(),
            "method=deflate",
        );
        has(
            &extra12_backup_archive("mode=compress_plan\nsize=100000\next=zip").unwrap(),
            "method=stored",
        );
        has(
            &extra12_backup_archive("mode=compress_plan\nsize=100\next=json").unwrap(),
            "method=stored",
        );
    }

    #[test]
    fn format_exact_kotlin_semantics() {
        let rate =
            |v: i64| extra12_format_missing(&format!("mode=rate\nbytesPerSecond={v}")).unwrap();
        has(&rate(0), "value=0");
        has(&rate(-5), "unit=B/s");
        has(&rate(512), "value=512");
        has(&rate(1536), "value=1.5");
        has(&rate(10240), "value=10");
        has(&rate(1_572_864), "value=1.5");
        has(&rate(1_572_864), "unit=MB/s");
        has(&rate(1_610_612_736), "value=1.50");
        has(&rate(1_610_612_736), "unit=GB/s");
        let bytes = |v: i64| extra12_format_missing(&format!("mode=bytes\nbytes={v}")).unwrap();
        has(&bytes(0), "text=0 B");
        has(&bytes(-1), "text=0 B");
        has(&bytes(1023), "text=1023 B");
        has(&bytes(1536), "text=1.5 KB");
        // GB cap with 2 decimals (brain.rs would say TB / 1 decimal).
        has(&bytes(5_368_709_120), "text=5.00 GB");
        let elapsed =
            |v: i64| extra12_format_missing(&format!("mode=elapsed\nseconds={v}")).unwrap();
        has(&elapsed(65), "text=01:05");
        // Unpadded hours (brain.rs pads to 01:02:05).
        has(&elapsed(3725), "text=1:02:05");
        has(&elapsed(0), "text=00:00");
        let o = extra12_format_missing("mode=volume_pair\nup=1024\ndown=2048").unwrap();
        has(&o, "total=3.0 KB");
        assert!(extra12_format_missing("mode=bytes\nbytes=x").is_none());
    }

    #[test]
    fn language_rtl_logic() {
        let o = extra12_language_rtl("mode=language\nname=Persian").unwrap();
        has(&o, "tag=fa");
        has(&o, "native=فارسی");
        has(&o, "rtl=1");
        has(&o, "latinFonts=0");
        let o = extra12_language_rtl("mode=language\ntag=zh").unwrap();
        has(&o, "name=Chinese");
        has(&o, "rtl=0");
        // Unknown stored name -> System, never a guessed language.
        let o = extra12_language_rtl("mode=language\nname=Klingon").unwrap();
        has(&o, "name=System");
        has(&o, "unknown=1");
        has(
            &extra12_language_rtl("mode=direction\ntag=fa").unwrap(),
            "direction=Rtl",
        );
        has(
            &extra12_language_rtl("mode=direction\ntag=ar").unwrap(),
            "direction=Ltr",
        );
        has(
            &extra12_language_rtl("mode=direction\ntag=fa").unwrap(),
            "layoutSign=-1",
        );
        // Isolate only in RTL (Format) or always (BidiText); empty never.
        let o = extra12_language_rtl("mode=isolate\nrtl=1\n---\n1.2.3.4:443").unwrap();
        has(&o, "wrapped=1");
        has(&o, "\u{2066}1.2.3.4:443\u{2069}");
        let o = extra12_language_rtl("mode=isolate\nrtl=0\n---\n1.2.3.4").unwrap();
        has(&o, "wrapped=0");
        let o = extra12_language_rtl("mode=isolate\nalways=1\n---\nabc").unwrap();
        has(&o, "wrapped=1");
        has(
            &extra12_language_rtl("mode=locale\ntag=").unwrap(),
            "action=system_default",
        );
        has(
            &extra12_language_rtl("mode=locale\ntag=fa").unwrap(),
            "action=pin",
        );
    }

    #[test]
    fn corrupt_wire_is_none_everywhere() {
        assert!(extra12_geo_ruleset("mode=wat").is_none());
        assert!(extra12_probe_readiness("mode=wat").is_none());
        assert!(extra12_server_rank("mode=wat").is_none());
        assert!(extra12_update_parse("mode=wat").is_none());
        assert!(extra12_diagnostics_missing("mode=wat").is_none());
        assert!(extra12_cert_sni_endpoint("mode=wat").is_none());
        assert!(extra12_retry_backoff("mode=wat").is_none());
        assert!(extra12_backup_archive("mode=wat").is_none());
        assert!(extra12_format_missing("mode=wat").is_none());
        assert!(extra12_language_rtl("mode=wat").is_none());
        assert!(extra12_mtu_missing("mode=wat").is_none());
    }
}
