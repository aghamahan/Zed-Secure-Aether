//! Rust migration chunk F (extra 20) — standalone, NOT wired.
//! brain.rs/lib.rs/Kotlin untouched. Pure decision logic only;
//! execution and all Android glue stay in Kotlin.
//!
//! Mapping (Kotlin -> here), one section per concern:
//!  1 search     NoirServers/ServersScreen list + ConfigRepository
//!               sortByTestResults (locked last, ping asc, MAX last)
//!  2 fav_hist   profile pin/recent lists (ids only, caller persists)
//!  3 dedup      ConfigRepository.removeDuplicates (locked always
//!               kept, active wins its identity group); identity key
//!               is caller-supplied (brain.rs `link_identity` already
//!               exists) and is never echoed back
//!  4 qr_share   QrCode.kt/ServersScreen share + AndroidPlatform
//!               INLINE_SHARE_LIMIT=64KiB, sensitive clip, 60s clear;
//!               brain.rs `share_link_build` already builds the link,
//!               here only channel/size decision, payload never seen
//!  5 clipboard  AndroidPlatform.readClipboard + ServersScreen
//!               importFromClipboard: classify only, text never echoed
//!  6 deep_route DeepLinkBus (CAS: second request never overwrites
//!               pending) + DeepLinkImportHost confirm; parsing is
//!               brain.rs `deep_link_parse`, not duplicated here
//!  7 perm_batt  MainActivity POST_NOTIFICATIONS, QrScanActivity
//!               CAMERA, VpnConsent, SettingsScreen battery-opt row
//!  8 wakelock   PowerPolicy.cadence (on 1000/2/3, off 10000/30/45)
//!               + foreground-service process policy decision
//!  9 log_rotate LogBus CAPACITY=1000 SLACK=128; scrubbing is
//!               brain.rs `log_clean`, not duplicated here
//! 10 theme      AppSettings ThemeMode/accentColor/themeProfileId,
//!               NoirTheme (Noir is the only interface; preserved)
//! 11 warning    MainActivity Private-DNS blocking dialog,
//!               allowInsecure/direct-config warnings
//! 12 name       ManualConfigSheet/config name+description validation
//! 13 grouping   ConfigRepository profiles by subscriptionId, manual
//!               bucket, Geph account group kept separate
//! 14 expiry     Subscription upload/download/total/expireAt
//!               (SubscriptionHeaders userinfo); used-sum exists in
//!               brain.rs, remaining/expiry state is the missing part
//! 15 autostart  BootReceiver (autoConnectOnBoot, active profile,
//!               system IKEv2 skipped, VPN consent, ProxyOnly exempt)
//!               + connect-on-open decision
//! 16 session    VpnManager sessionId (+1 on onStarting only, kept
//!               across error/disconnect), stale-callback rejection
//! 17 lock_shot  MainActivity.applyScreenshotPolicy (FLAG_SECURE
//!               default on, off only if user allowed) + app lock;
//!               selective behavior preserved, Tile/Boot entry never
//!               bypasses lock or screenshot policy
//! 18 crash      CoreCrashLog (show once, then delete) + core restart
//!               decision with hard attempt cap: no restart loop,
//!               never fall back to direct
//! 19 temp_clean EphemeralMode wipe, GephController/TorController/
//!               OpenConnectController temp+cert cleanup decision
//! 20 address    ServerConfig address/port, SubscriptionPreset host
//!               handling: host/port/domain normalization, fail-closed
//!
//! Contract: deterministic `key=value` lines in, `key=value` lines
//! out (a `---` line separates kv head from a raw body where noted).
//! Strict parse: unknown key, duplicate key, malformed number/bool
//! or out-of-range value = `None`; caller MUST fall back to the
//! Kotlin body. Fail-closed sections (4,5,6,11,17,18,20): a reject
//! decision is final, never fall back to a weaker allow.
//! Secrets: no section receives or emits a secret in plaintext.
//! Payloads arrive as lengths/kinds/identity keys only and outputs
//! carry ids, counts, schemes and decisions — never link text.
//!
//! Fallback/shadow plan: Kotlin stays authoritative. Wire one
//! section at a time behind a shadow compare (run both, log only a
//! mismatch counter, never the payload), require byte-equality on
//! the fixed/boundary/corrupt corpus below plus a phone check per
//! section, then flip. Stages stay separate: data logic (1,2,3,12,
//! 13,14,20) first, fail-closed routing (4,5,6,11) next, platform
//! policy (7,8,9,15,16,18,19) after, lock/screenshot (17) last.

use std::collections::BTreeMap;

// ---------- shared strict wire helpers ----------

fn kv(input: &str, allowed: &[&str]) -> Option<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        if !allowed.contains(&k) || map.insert(k.to_string(), v.to_string()).is_some() {
            return None;
        }
    }
    Some(map)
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
    let v = get(m, k)?;
    if v.is_empty() || (v.len() > 1 && v.starts_with('0')) || v.starts_with("+") {
        return None;
    }
    v.parse().ok()
}

fn opt_i64(m: &BTreeMap<String, String>, k: &str, dflt: i64) -> Option<i64> {
    match get(m, k) {
        None => Some(dflt),
        Some(_) => req_i64(m, k),
    }
}

/// Empty = unknown (None inside), present = strict non-negative.
fn opt_unknown_i64(m: &BTreeMap<String, String>, k: &str) -> Option<Option<i64>> {
    match get(m, k) {
        None | Some("") => Some(None),
        Some(_) => {
            let v = req_i64(m, k)?;
            if v < 0 {
                None
            } else {
                Some(Some(v))
            }
        }
    }
}

fn flag(m: &BTreeMap<String, String>, k: &str) -> Option<bool> {
    match get(m, k) {
        None | Some("0") => Some(false),
        Some("1") => Some(true),
        _ => None,
    }
}

fn csv(v: &str) -> Vec<String> {
    if v.is_empty() {
        return Vec::new();
    }
    v.split(',').map(|s| s.to_string()).collect()
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn out(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn b(v: bool) -> String {
    if v {
        "1".into()
    } else {
        "0".into()
    }
}

// ---------- 1 search/filter/sort ----------
// rows: `id|name|proto|ping|enabled|locked` per line after ---.
// ping -1/empty = untested. sort=ping mirrors sortByTestResults:
// unlocked first, tested ping ascending, untested last, stable.
pub fn config_search(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head, &["query", "proto", "enabled_only", "sort"])?;
    let query = get(&m, "query").unwrap_or("").to_lowercase();
    let proto = get(&m, "proto").unwrap_or("").to_lowercase();
    let enabled_only = flag(&m, "enabled_only")?;
    let sort = get(&m, "sort").unwrap_or("original");
    if !matches!(sort, "original" | "name" | "ping") || query.len() > 256 {
        return None;
    }
    struct Row {
        id: String,
        name: String,
        ping: i64,
        locked: bool,
        idx: usize,
    }
    let mut rows = Vec::new();
    for (idx, line) in body.lines().filter(|l| !l.is_empty()).enumerate() {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 6 || !valid_id(f[0]) {
            return None;
        }
        let ping = if f[3].is_empty() || f[3] == "-1" {
            i64::MAX
        } else {
            let p: i64 = f[3].parse().ok()?;
            if !(0..=600_000).contains(&p) {
                return None;
            }
            if p == 0 {
                i64::MAX
            } else {
                p
            }
        };
        let enabled = match f[4] {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        let locked = match f[5] {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        if enabled_only && !enabled {
            continue;
        }
        if !proto.is_empty() && f[2].to_lowercase() != proto {
            continue;
        }
        if !query.is_empty()
            && !f[1].to_lowercase().contains(&query)
            && !f[2].to_lowercase().contains(&query)
        {
            continue;
        }
        rows.push(Row {
            id: f[0].into(),
            name: f[1].to_lowercase(),
            ping,
            locked,
            idx,
        });
    }
    match sort {
        "name" => rows.sort_by(|a, c| a.name.cmp(&c.name).then(a.idx.cmp(&c.idx))),
        "ping" => rows.sort_by(|a, c| {
            a.locked
                .cmp(&c.locked)
                .then(a.ping.cmp(&c.ping))
                .then(a.idx.cmp(&c.idx))
        }),
        _ => {}
    }
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    Some(out(&[
        ("count", ids.len().to_string()),
        ("ids", ids.join(",")),
    ]))
}

// ---------- 2 favorites/history ----------
// op=toggle_fav|push_history|clear_history. History: most recent
// first, deduped, capped (cap 1..=200, default 20).
pub fn favorites_history(input: &str) -> Option<String> {
    let m = kv(input, &["op", "id", "favorites", "history", "cap"])?;
    let op = get(&m, "op")?;
    let id = get(&m, "id").unwrap_or("");
    let cap = opt_i64(&m, "cap", 20)?;
    if !(1..=200).contains(&cap) {
        return None;
    }
    let mut fav = csv(get(&m, "favorites").unwrap_or(""));
    let mut hist = csv(get(&m, "history").unwrap_or(""));
    if fav.iter().chain(hist.iter()).any(|s| !valid_id(s)) {
        return None;
    }
    match op {
        "toggle_fav" => {
            if !valid_id(id) {
                return None;
            }
            if let Some(p) = fav.iter().position(|s| s == id) {
                fav.remove(p);
            } else {
                fav.push(id.into());
            }
        }
        "push_history" => {
            if !valid_id(id) {
                return None;
            }
            hist.retain(|s| s != id);
            hist.insert(0, id.into());
            hist.truncate(cap as usize);
        }
        "clear_history" => hist.clear(),
        _ => return None,
    }
    Some(out(&[
        ("favorites", fav.join(",")),
        ("history", hist.join(",")),
        ("is_favorite", b(fav.iter().any(|s| s == id))),
    ]))
}

// ---------- 3 import dedup ----------
// rows: `id|identity|locked` after ---; active=id. Mirrors
// removeDuplicates: locked always kept and never a keeper; keeper
// is the active profile if in the group else first; empty identity
// is unique per id. Identity keys are never echoed.
pub fn import_dedup(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head, &["active"])?;
    let active = get(&m, "active").unwrap_or("");
    if !active.is_empty() && !valid_id(active) {
        return None;
    }
    let mut ids = Vec::new();
    let mut keys = Vec::new();
    let mut locked = Vec::new();
    for line in body.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 3 || !valid_id(f[0]) || f[1].len() > 4096 {
            return None;
        }
        ids.push(f[0].to_string());
        keys.push(if f[1].is_empty() {
            format!("id:{}", f[0])
        } else {
            f[1].to_string()
        });
        locked.push(match f[2] {
            "0" => false,
            "1" => true,
            _ => return None,
        });
    }
    let mut keeper: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, key) in keys.iter().enumerate() {
        if locked[i] {
            continue;
        }
        match keeper.get(key.as_str()) {
            None => {
                keeper.insert(key, i);
            }
            Some(&held) => {
                if ids[i] == active && ids[held] != active {
                    keeper.insert(key, i);
                }
            }
        }
    }
    let kept: Vec<String> = ids
        .iter()
        .enumerate()
        .filter(|(i, _)| locked[*i] || keeper.get(keys[*i].as_str()) == Some(i))
        .map(|(_, id)| id.clone())
        .collect();
    Some(out(&[
        ("kept", kept.join(",")),
        ("removed", (ids.len() - kept.len()).to_string()),
    ]))
}

// ---------- 4 QR/share payload decision ----------
// Lengths only; the payload itself never enters Rust. Locked
// profiles cannot share (ServersScreen lockedCannotShare).
// QR byte capacity default 2331 (version 40, ECC M); inline share
// limit 64KiB exactly as AndroidPlatform; clip sensitive + 60s clear.
pub fn qr_share_payload(input: &str) -> Option<String> {
    let m = kv(
        input,
        &["len_bytes", "locked", "kind", "qr_capacity", "want"],
    )?;
    let len = req_i64(&m, "len_bytes")?;
    let locked = flag(&m, "locked")?;
    let kind = get(&m, "kind").unwrap_or("config");
    let want = get(&m, "want").unwrap_or("auto");
    let qr_cap = opt_i64(&m, "qr_capacity", 2331)?;
    if len < 0 || len > 64 * 1024 * 1024 || !(1..=2953).contains(&qr_cap) {
        return None;
    }
    if !matches!(kind, "config" | "subscription" | "log" | "backup")
        || !matches!(want, "auto" | "qr" | "clipboard" | "share")
    {
        return None;
    }
    let (channel, reason) = if locked {
        ("deny", "locked")
    } else if len == 0 {
        ("deny", "empty")
    } else if want == "qr" && len > qr_cap {
        ("deny", "too_big_for_qr")
    } else if want == "qr" || (want == "auto" && len <= qr_cap) {
        ("qr", "fits_qr")
    } else if len > 64 * 1024 {
        ("file", "over_inline_limit")
    } else {
        ("inline", "fits_inline")
    };
    Some(out(&[
        ("channel", channel.into()),
        ("reason", reason.into()),
        ("sensitive", b(kind != "log")),
        ("clip_clear_ms", "60000".into()),
    ]))
}

// ---------- 5 clipboard/link parsing (classify only) ----------
// Body is the raw clipboard text; output carries kinds/counts only,
// never the text. Fail-closed: http subscription links are not
// importable (same rule as deep_link_parse), unknown = ignore.
const LINK_SCHEMES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "ss",
    "hysteria",
    "hysteria2",
    "hy2",
    "wireguard",
    "wg",
    "awg",
    "socks",
    "socks5",
    "snispoof",
    "zedsecure",
    "ssh",
    "tor",
    "psiphon",
    "geph",
];

pub fn clipboard_parse(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let _m = kv(head, &[])?;
    if body.len() > 1024 * 1024 {
        return None;
    }
    let mut kinds: Vec<&str> = Vec::new();
    let mut first_scheme = "";
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_lowercase();
        let kind = if let Some((scheme, _)) = lower.split_once("://") {
            if LINK_SCHEMES.contains(&scheme) {
                if first_scheme.is_empty() {
                    first_scheme = LINK_SCHEMES.iter().find(|s| **s == scheme).unwrap();
                }
                "config"
            } else if scheme == "https" {
                "subscription"
            } else if scheme == "http" {
                "insecure_http"
            } else {
                "unknown"
            }
        } else if t.len() >= 16
            && t.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_'))
        {
            "base64_blob"
        } else {
            "text"
        };
        kinds.push(kind);
    }
    let importable = kinds
        .iter()
        .filter(|k| matches!(**k, "config" | "subscription" | "base64_blob"))
        .count();
    let action = if kinds.is_empty() {
        "empty"
    } else if importable > 0 {
        "import"
    } else {
        "ignore"
    };
    Some(out(&[
        ("action", action.into()),
        ("lines", kinds.len().to_string()),
        ("importable", importable.to_string()),
        ("kinds", kinds.join(",")),
        ("first_scheme", first_scheme.into()),
    ]))
}

// ---------- 6 deep-link routing ----------
// Input is brain.rs deep_link_parse's verdict (kind), not the URI.
// DeepLinkBus CAS: a pending request is never overwritten. Import
// always needs user confirm; locked app holds, never auto-imports.
pub fn deep_link_route(input: &str) -> Option<String> {
    let m = kv(input, &["kind", "pending", "app_locked", "foreground"])?;
    let kind = get(&m, "kind")?;
    if !matches!(kind, "config" | "sub" | "none") {
        return None;
    }
    let pending = flag(&m, "pending")?;
    let locked = flag(&m, "app_locked")?;
    let fg = flag(&m, "foreground")?;
    let (route, reason) = if kind == "none" {
        ("drop", "unparseable")
    } else if pending {
        ("drop", "pending_exists")
    } else if locked {
        ("hold_locked", "app_locked")
    } else if fg {
        ("confirm", "needs_user_confirm")
    } else {
        ("queue", "background_queue")
    };
    Some(out(&[
        ("route", route.into()),
        ("reason", reason.into()),
        ("auto_import", "0".into()),
    ]))
}

// ---------- 7 permission/battery decision ----------
// VPN consent blocks connect (fail-closed); notification/camera
// never block the tunnel; battery exemption is a warn, not a gate.
pub fn permission_battery(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "vpn_granted",
            "notif_granted",
            "sdk",
            "camera_granted",
            "want_camera",
            "battery_exempt",
            "power_save",
            "run_mode",
        ],
    )?;
    let sdk = opt_i64(&m, "sdk", 0)?;
    if !(0..=100).contains(&sdk) {
        return None;
    }
    let run_mode = get(&m, "run_mode").unwrap_or("vpn");
    if !matches!(run_mode, "vpn" | "proxy_only" | "system_proxy") {
        return None;
    }
    let vpn = flag(&m, "vpn_granted")?;
    let mut ask: Vec<&str> = Vec::new();
    if run_mode == "vpn" && !vpn {
        ask.push("vpn");
    }
    if sdk >= 33 && !flag(&m, "notif_granted")? {
        ask.push("notifications");
    }
    if flag(&m, "want_camera")? && !flag(&m, "camera_granted")? {
        ask.push("camera");
    }
    let warn_battery = !flag(&m, "battery_exempt")? || flag(&m, "power_save")?;
    Some(out(&[
        ("ask", ask.join(",")),
        ("block_connect", b(run_mode == "vpn" && !vpn)),
        ("warn_battery", b(warn_battery)),
        (
            "camera_blocked",
            b(flag(&m, "want_camera")? && !flag(&m, "camera_granted")?),
        ),
    ]))
}

// ---------- 8 WakeLock/process policy ----------
// Cadence exactly PowerPolicy. WakeLock only while connected and
// (screen on or charging or battery healthy); never when idle, so
// the process can sleep. Kotlin acquires/releases for real.
pub fn wakelock_process(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "connected",
            "screen_on",
            "charging",
            "battery_pct",
            "thermal",
        ],
    )?;
    let connected = flag(&m, "connected")?;
    let screen = flag(&m, "screen_on")?;
    let charging = flag(&m, "charging")?;
    let pct = opt_i64(&m, "battery_pct", -1)?;
    if !(-1..=100).contains(&pct) {
        return None;
    }
    let thermal = get(&m, "thermal").unwrap_or("none");
    if !matches!(
        thermal,
        "none" | "light" | "moderate" | "severe" | "critical"
    ) {
        return None;
    }
    let (tick, notify, poll) = if screen {
        (1000, 2, 3)
    } else {
        (10000, 30, 45)
    };
    let hot = matches!(thermal, "severe" | "critical");
    let hold = connected && !hot && (screen || charging || pct < 0 || pct >= 20);
    Some(out(&[
        ("hold_wakelock", b(hold)),
        ("tick_ms", tick.to_string()),
        ("notify_s", notify.to_string()),
        ("auto_poll_s", poll.to_string()),
        (
            "process",
            if connected {
                "foreground"
            } else {
                "background"
            }
            .into(),
        ),
        (
            "throttle",
            b(hot || (connected && pct >= 0 && pct < 20 && !charging)),
        ),
    ]))
}

// ---------- 9 log rotation/cap ----------
// LogBus: CAPACITY=1000, SLACK=128 — trim only past cap+slack,
// down to cap. Byte cap is a hard ceiling on top. Scrubbing stays
// in brain.rs log_clean; here only counts.
pub fn log_rotation(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "count",
            "append_n",
            "bytes",
            "append_bytes",
            "capacity",
            "max_bytes",
        ],
    )?;
    let count = req_i64(&m, "count")?;
    let append = opt_i64(&m, "append_n", 1)?;
    let bytes = opt_i64(&m, "bytes", 0)?;
    let append_bytes = opt_i64(&m, "append_bytes", 0)?;
    let cap = opt_i64(&m, "capacity", 1000)?;
    let max_bytes = opt_i64(&m, "max_bytes", 0)?;
    if count < 0
        || append < 0
        || bytes < 0
        || append_bytes < 0
        || !(1..=100_000).contains(&cap)
        || max_bytes < 0
    {
        return None;
    }
    let total = count.saturating_add(append);
    let mut drop = if total > cap + 128 { total - cap } else { 0 };
    let total_bytes = bytes.saturating_add(append_bytes);
    let rotate = max_bytes > 0 && total_bytes > max_bytes;
    if rotate && total > 0 {
        // Byte ceiling: drop at least the overflow share of lines.
        let over = total_bytes - max_bytes;
        let per_line = (total_bytes / total).max(1);
        drop = drop.max((over + per_line - 1) / per_line).min(total);
    }
    Some(out(&[
        ("drop_n", drop.to_string()),
        ("keep_from", drop.to_string()),
        ("new_count", (total - drop).to_string()),
        ("rotate", b(rotate)),
    ]))
}

// ---------- 10 theme/icon/appearance state ----------
// Noir is the only interface and is preserved: unknown profile or
// icon falls back to noir with an explicit flag, never a silent
// different UI. ThemeMode System/Light/Dark per AppSettings.
pub fn theme_appearance(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "mode",
            "system_dark",
            "accent",
            "profile",
            "icon",
            "known_profiles",
        ],
    )?;
    let mode = get(&m, "mode").unwrap_or("system");
    if !matches!(mode, "system" | "light" | "dark") {
        return None;
    }
    let dark = match mode {
        "dark" => true,
        "light" => false,
        _ => flag(&m, "system_dark")?,
    };
    let accent_raw = get(&m, "accent").unwrap_or("");
    let accent = if accent_raw.is_empty() {
        "default".to_string()
    } else {
        let h = accent_raw.strip_prefix('#').unwrap_or(accent_raw);
        if h.len() != 6 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        format!("#{}", h.to_uppercase())
    };
    let known = csv(get(&m, "known_profiles").unwrap_or("noir"));
    let profile_in = get(&m, "profile").unwrap_or("");
    let (profile, profile_fallback) = if profile_in.is_empty() || profile_in == "noir" {
        ("noir".to_string(), false)
    } else if known.iter().any(|k| k == profile_in) && valid_id(profile_in) {
        (profile_in.to_string(), false)
    } else {
        ("noir".to_string(), true)
    };
    let icon_in = get(&m, "icon").unwrap_or("");
    let (icon, icon_fallback) = if icon_in.is_empty() || icon_in == "noir" {
        ("noir".to_string(), false)
    } else if valid_id(icon_in) && known.iter().any(|k| k == icon_in) {
        (icon_in.to_string(), false)
    } else {
        ("noir".to_string(), true)
    };
    Some(out(&[
        ("dark", b(dark)),
        ("accent", accent),
        ("profile", profile),
        ("profile_fallback", b(profile_fallback)),
        ("icon", icon),
        ("icon_fallback", b(icon_fallback)),
    ]))
}

// ---------- 11 warning/dialog decision ----------
// Private DNS: blocking dialog until acknowledged, connection
// blocked meanwhile (fail-closed). allow_insecure/direct: warn
// every time, acknowledgement is per-attempt, never remembered
// into a silent allow.
pub fn warning_dialog(input: &str) -> Option<String> {
    let m = kv(input, &["kind", "acknowledged", "remembered"])?;
    let kind = get(&m, "kind")?;
    let ack = flag(&m, "acknowledged")?;
    let remembered = flag(&m, "remembered")?;
    let (show, block, allow_remember) = match kind {
        "private_dns" => (!ack && !remembered, !ack && !remembered, true),
        "allow_insecure" | "direct_config" | "http_subscription" => (!ack, !ack, false),
        "delete" | "remove_duplicates" => (!ack, false, false),
        "none" => (false, false, false),
        _ => return None,
    };
    Some(out(&[
        ("show", b(show)),
        ("block_action", b(block)),
        ("allow_remember", b(allow_remember)),
    ]))
}

// ---------- 12 config name/description validation ----------
// Name required, trimmed, <=64 chars; description <=256. Control
// and bidi-format chars rejected (spoofing), never silently kept.
pub fn name_validation(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head, &["max_name", "max_desc"])?;
    let max_name = opt_i64(&m, "max_name", 64)?;
    let max_desc = opt_i64(&m, "max_desc", 256)?;
    if !(1..=512).contains(&max_name) || !(0..=4096).contains(&max_desc) {
        return None;
    }
    let mut lines = body.lines();
    let name_raw = lines.next().unwrap_or("");
    let desc_raw = lines.collect::<Vec<_>>().join("\n");
    let name = name_raw.trim();
    let desc = desc_raw.trim();
    let bad_char = |s: &str| {
        s.chars().any(|c| {
            (c.is_control() && c != '\n')
                || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
        })
    };
    let mut errors: Vec<&str> = Vec::new();
    if name.is_empty() {
        errors.push("name_empty");
    }
    if name.chars().count() > max_name as usize {
        errors.push("name_too_long");
    }
    if desc.chars().count() > max_desc as usize {
        errors.push("desc_too_long");
    }
    if bad_char(name) || bad_char(desc) {
        errors.push("bad_chars");
    }
    if name.contains('|') || name.contains('\n') {
        errors.push("name_separator");
    }
    let ok = errors.is_empty();
    Some(out(&[
        ("ok", b(ok)),
        ("name", if ok { name.into() } else { String::new() }),
        ("desc_len", desc.chars().count().to_string()),
        ("errors", errors.join(",")),
    ]))
}

// ---------- 13 config/subscription grouping ----------
// rows: `id|subscription_id|kind` after ---. Empty subscription =
// manual bucket; geph kind always its own group. Deterministic:
// manual first, then groups sorted by subscription id.
pub fn config_grouping(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let _m = kv(head, &[])?;
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in body.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 3 || !valid_id(f[0]) || (!f[1].is_empty() && !valid_id(f[1])) {
            return None;
        }
        let key = if f[2] == "geph" {
            "geph".to_string()
        } else if f[1].is_empty() {
            "manual".to_string()
        } else {
            format!("sub:{}", f[1])
        };
        groups.entry(key).or_default().push(f[0].into());
    }
    let mut order: Vec<&String> = groups.keys().collect();
    order.sort_by(|a, c| {
        let rank = |k: &str| match k {
            "manual" => 0,
            "geph" => 2,
            _ => 1,
        };
        rank(a).cmp(&rank(c)).then(a.cmp(c))
    });
    let mut pairs: Vec<(String, String)> = vec![("groups".into(), order.len().to_string())];
    for (i, k) in order.iter().enumerate() {
        pairs.push((format!("group{i}"), (*k).clone()));
        pairs.push((format!("group{i}_ids"), groups[*k].join(",")));
    }
    Some(
        pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

// ---------- 14 subscription expiry/remaining data ----------
// Empty field = unknown. total<=0 or expire<=0 from headers is
// already normalized to unknown by SubscriptionHeaders; a present
// 0 here is corrupt. Saturating math, never negative remaining.
pub fn subscription_expiry(input: &str) -> Option<String> {
    let m = kv(
        input,
        &["upload", "download", "total", "expire_at", "now_ms"],
    )?;
    let upload = opt_unknown_i64(&m, "upload")?;
    let download = opt_unknown_i64(&m, "download")?;
    let total = opt_unknown_i64(&m, "total")?;
    let expire = opt_unknown_i64(&m, "expire_at")?;
    let now = req_i64(&m, "now_ms")?;
    if now < 0 || total == Some(0) || expire == Some(0) {
        return None;
    }
    let used = match (upload, download) {
        (None, None) => None,
        (u, d) => Some(u.unwrap_or(0).saturating_add(d.unwrap_or(0))),
    };
    let remaining = match (total, used) {
        (Some(t), Some(u)) => Some((t - u).max(0)),
        _ => None,
    };
    let pct_x100 = match (total, used) {
        (Some(t), Some(u)) if t > 0 => Some(((u as i128 * 10_000) / t as i128).min(10_000) as i64),
        _ => None,
    };
    let expired = expire.map(|e| now >= e).unwrap_or(false);
    let days_left = expire.map(|e| (e - now).div_euclid(86_400_000));
    let state = if expired {
        "expired"
    } else if remaining == Some(0) {
        "exhausted"
    } else if pct_x100.map(|p| p >= 9000).unwrap_or(false)
        || days_left.map(|d| d <= 3).unwrap_or(false)
    {
        "low"
    } else if used.is_none() && expire.is_none() {
        "unknown"
    } else {
        "ok"
    };
    let fmt_opt = |v: Option<i64>| v.map(|x| x.to_string()).unwrap_or_default();
    Some(out(&[
        ("used", fmt_opt(used)),
        ("remaining", fmt_opt(remaining)),
        ("pct_used_x100", fmt_opt(pct_x100)),
        ("days_left", fmt_opt(days_left)),
        ("state", state.into()),
    ]))
}

// ---------- 15 auto-start/connect-on-open decision ----------
// Mirrors BootReceiver exactly for trigger=boot; trigger=open is
// the connect-on-open setting. Never starts without an active
// profile, never for system IKEv2 at boot, consent fail-closed.
pub fn autostart_decision(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "trigger",
            "auto_boot",
            "connect_on_open",
            "has_active",
            "system_ikev2",
            "run_mode",
            "vpn_granted",
            "already_connected",
        ],
    )?;
    let trigger = get(&m, "trigger")?;
    if !matches!(trigger, "boot" | "open") {
        return None;
    }
    let run_mode = get(&m, "run_mode").unwrap_or("vpn");
    if !matches!(run_mode, "vpn" | "proxy_only" | "system_proxy") {
        return None;
    }
    let enabled = if trigger == "boot" {
        flag(&m, "auto_boot")?
    } else {
        flag(&m, "connect_on_open")?
    };
    let (start, reason) = if !enabled {
        (false, "disabled")
    } else if flag(&m, "already_connected")? {
        (false, "already_connected")
    } else if !flag(&m, "has_active")? {
        (false, "no_active_profile")
    } else if trigger == "boot" && flag(&m, "system_ikev2")? {
        (false, "system_ikev2_boot")
    } else if run_mode == "vpn" && !flag(&m, "vpn_granted")? {
        (false, "vpn_permission_missing")
    } else {
        (true, "start")
    };
    Some(out(&[("start", b(start)), ("reason", reason.into())]))
}

// ---------- 16 session/connection ID management ----------
// VpnManager: +1 on onStarting only; error/disconnect keep the id.
// Callbacks carrying any other id are stale and rejected. Wrap at
// i32::MAX back to 1 (never 0, never negative, never reuse live).
pub fn session_id(input: &str) -> Option<String> {
    let m = kv(input, &["current", "event", "callback_session"])?;
    let current = req_i64(&m, "current")?;
    if !(0..=i32::MAX as i64).contains(&current) {
        return None;
    }
    let event = get(&m, "event")?;
    let next = match event {
        "starting" => {
            if current == i32::MAX as i64 {
                1
            } else {
                current + 1
            }
        }
        "connected" | "error" | "disconnected" | "metrics" => current,
        _ => return None,
    };
    let accept = match get(&m, "callback_session") {
        None | Some("") => true,
        Some(_) => req_i64(&m, "callback_session")? == next && next != 0,
    };
    Some(out(&[
        ("session_id", next.to_string()),
        ("accept_callback", b(accept)),
    ]))
}

// ---------- 17 app lock/screenshot decision ----------
// Selective behavior preserved: FLAG_SECURE on by default, off
// only when the user explicitly allowed screenshots. App lock
// re-locks after timeout; entry=tile/boot never bypasses either.
pub fn lock_screenshot(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "allow_screenshots",
            "lock_enabled",
            "unlocked_at_ms",
            "now_ms",
            "timeout_ms",
            "entry",
        ],
    )?;
    let entry = get(&m, "entry").unwrap_or("app");
    if !matches!(entry, "app" | "tile" | "boot" | "widget") {
        return None;
    }
    let now = req_i64(&m, "now_ms")?;
    let timeout = opt_i64(&m, "timeout_ms", 0)?;
    let unlocked_at = opt_unknown_i64(&m, "unlocked_at_ms")?;
    if now < 0 || timeout < 0 {
        return None;
    }
    let flag_secure = !flag(&m, "allow_screenshots")?;
    let require_unlock = if !flag(&m, "lock_enabled")? {
        false
    } else {
        match unlocked_at {
            None => true,
            Some(t) => timeout == 0 || now.saturating_sub(t) >= timeout || t > now,
        }
    };
    Some(out(&[
        ("flag_secure", b(flag_secure)),
        ("require_unlock", b(require_unlock)),
        ("entry_bypass", "0".into()),
    ]))
}

// ---------- 18 crash recovery logic ----------
// Hard cap: at most max_attempts (default 3) core restarts inside
// the window, exponential backoff capped at 60s, then stay blocked
// (kill-switch holds, never direct). Crash file shown once, then
// cleared (CoreCrashLog). No restart loop by construction.
pub fn crash_recovery(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "attempts_in_window",
            "max_attempts",
            "was_connected",
            "crash_file_present",
            "crash_file_shown",
            "user_stopped",
        ],
    )?;
    let attempts = req_i64(&m, "attempts_in_window")?;
    let max = opt_i64(&m, "max_attempts", 3)?;
    if attempts < 0 || !(0..=10).contains(&max) {
        return None;
    }
    let show_once = flag(&m, "crash_file_present")? && !flag(&m, "crash_file_shown")?;
    let (action, backoff) = if flag(&m, "user_stopped")? {
        ("stay_stopped", 0)
    } else if !flag(&m, "was_connected")? {
        ("stay_idle", 0)
    } else if attempts >= max {
        ("stay_blocked", 0)
    } else {
        let shift = attempts.min(6) as u32;
        ("restart_core", (1000i64 << shift).min(60_000))
    };
    Some(out(&[
        ("action", action.into()),
        ("backoff_ms", backoff.to_string()),
        ("show_crash_once", b(show_once)),
        (
            "clear_crash_file",
            b(flag(&m, "crash_file_present")? && !show_once),
        ),
        ("fallback_direct", "0".into()),
    ]))
}

// ---------- 19 core temp cleanup ----------
// rows: `name|age_ms|size|kind` after ---. Only known temp kinds,
// only stale entries, never cert material while connected, never
// a path (names with / or .. are rejected, flagged, kept).
pub fn temp_cleanup(input: &str) -> Option<String> {
    let (head, body) = head_body(input);
    let m = kv(head, &["connected", "ephemeral", "max_age_ms"])?;
    let connected = flag(&m, "connected")?;
    let ephemeral = flag(&m, "ephemeral")?;
    let max_age = opt_i64(&m, "max_age_ms", 86_400_000)?;
    if max_age < 0 {
        return None;
    }
    let mut delete: Vec<String> = Vec::new();
    let mut bytes: i64 = 0;
    let mut rejected = 0i64;
    for line in body.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 4 {
            return None;
        }
        let age: i64 = f[1].parse().ok()?;
        let size: i64 = f[2].parse().ok()?;
        if age < 0 || size < 0 {
            return None;
        }
        let kind = f[3];
        if !matches!(
            kind,
            "core_temp" | "shared" | "ephemeral" | "cert" | "crash" | "other"
        ) {
            return None;
        }
        if f[0].is_empty() || f[0].contains('/') || f[0].contains('\\') || f[0].contains("..") {
            rejected += 1;
            continue;
        }
        let stale = age >= max_age;
        let wipe = ephemeral && matches!(kind, "ephemeral" | "shared" | "crash");
        let deletable = wipe
            || (stale && matches!(kind, "core_temp" | "shared" | "ephemeral" | "crash"))
            || (stale && kind == "cert" && !connected);
        if deletable {
            delete.push(f[0].into());
            bytes = bytes.saturating_add(size);
        }
    }
    Some(out(&[
        ("delete", delete.join(",")),
        ("bytes_freed", bytes.to_string()),
        ("rejected_names", rejected.to_string()),
    ]))
}

// ---------- 20 address/port/domain conversion ----------
// Accepts host, host:port, [ipv6]:port, scheme://host[:port]/path.
// Normalizes: lowercase domain, strips one trailing dot, brackets
// IPv6 in authority. Fail-closed: bad port/labels/IP = None.
pub fn address_convert(input: &str) -> Option<String> {
    let m = kv(input, &["address", "default_port"])?;
    let raw = get(&m, "address")?.trim();
    let default_port = opt_i64(&m, "default_port", 0)?;
    if raw.is_empty() || raw.len() > 2048 || !(0..=65535).contains(&default_port) {
        return None;
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let mut rest = raw;
    if let Some((scheme, tail)) = raw.split_once("://") {
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        {
            return None;
        }
        rest = tail;
    }
    // Strip path/query/fragment and userinfo (userinfo never echoed).
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = match authority.rsplit_once('@') {
        Some((_, hostport)) => hostport,
        None => authority,
    };
    if authority.is_empty() {
        return None;
    }
    let (host_raw, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']')?;
        let p = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')?.parse::<i64>().ok()?
        };
        (h.to_string(), p)
    } else if authority.matches(':').count() == 1 {
        let (h, p) = authority.split_once(':')?;
        (h.to_string(), p.parse::<i64>().ok()?)
    } else if authority.contains(':') {
        (authority.to_string(), default_port) // bare IPv6
    } else {
        (authority.to_string(), default_port)
    };
    if !(0..=65535).contains(&port) || host_raw.is_empty() {
        return None;
    }
    let host = host_raw.trim_end_matches('.').to_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let kind = if host.contains(':') {
        // IPv6: hex groups and colons only, at least one :: or 7 colons.
        let ok = host
            .bytes()
            .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
            && (host.contains("::") || host.matches(':').count() == 7)
            && !host.contains(":::");
        if !ok {
            return None;
        }
        "ipv6"
    } else if host.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() != 4
            || parts.iter().any(|p| {
                p.is_empty()
                    || (p.len() > 1 && p.starts_with('0'))
                    || p.parse::<i64>().map(|v| v > 255).unwrap_or(true)
            })
        {
            return None;
        }
        "ipv4"
    } else {
        let labels: Vec<&str> = host.split('.').collect();
        if labels.iter().any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }) {
            return None;
        }
        "domain"
    };
    let authority_out = if kind == "ipv6" {
        if port > 0 {
            format!("[{host}]:{port}")
        } else {
            format!("[{host}]")
        }
    } else if port > 0 {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    Some(out(&[
        ("host", host),
        ("port", port.to_string()),
        ("kind", kind.into()),
        ("authority", authority_out),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t01_search() {
        let rows = "---\na|Alpha|vless|50|1|0\nb|beta|trojan|-1|1|0\nc|Alpine|vless|10|0|1";
        assert_eq!(
            config_search(&format!("query=alp\nsort=ping\n{rows}")).unwrap(),
            "count=2\nids=a,c"
        );
        assert_eq!(
            config_search(&format!("enabled_only=1\nsort=name\n{rows}")).unwrap(),
            "count=2\nids=a,b"
        );
        assert_eq!(config_search("sort=bogus\n---\na|A|vless|1|1|0"), None);
        assert_eq!(config_search("unknown=1\n---\na|A|vless|1|1|0"), None);
        assert_eq!(config_search("---\na|A|vless|999999|1|0"), None);
    }

    #[test]
    fn t02_fav_hist() {
        assert_eq!(
            favorites_history("op=toggle_fav\nid=a\nfavorites=b").unwrap(),
            "favorites=b,a\nhistory=\nis_favorite=1"
        );
        assert_eq!(
            favorites_history("op=push_history\nid=a\nhistory=b,a,c\ncap=2").unwrap(),
            "favorites=\nhistory=a,b\nis_favorite=0"
        );
        assert_eq!(favorites_history("op=push_history\nid=a\ncap=0"), None);
        assert_eq!(favorites_history("op=bogus\nid=a"), None);
    }

    #[test]
    fn t03_dedup() {
        let inp = "active=b\n---\na|k1|0\nb|k1|0\nc|k1|1\nd||0\ne||0";
        assert_eq!(import_dedup(inp).unwrap(), "kept=b,c,d,e\nremoved=1");
        assert_eq!(import_dedup("---\na|k|2"), None);
        assert!(!import_dedup(inp).unwrap().contains("k1"));
    }

    #[test]
    fn t04_qr_share() {
        assert!(qr_share_payload("len_bytes=100")
            .unwrap()
            .contains("channel=qr"));
        assert!(qr_share_payload("len_bytes=2331")
            .unwrap()
            .contains("channel=qr"));
        assert!(qr_share_payload("len_bytes=2332")
            .unwrap()
            .contains("channel=inline"));
        assert!(qr_share_payload("len_bytes=65537")
            .unwrap()
            .contains("channel=file"));
        assert!(qr_share_payload("len_bytes=10\nlocked=1")
            .unwrap()
            .contains("channel=deny"));
        assert!(qr_share_payload("len_bytes=9999\nwant=qr")
            .unwrap()
            .contains("reason=too_big_for_qr"));
        assert_eq!(qr_share_payload("len_bytes=-1"), None);
    }

    #[test]
    fn t05_clipboard() {
        let out = clipboard_parse("---\nvless://uuid@host:443#x\nhttps://ex.com/sub").unwrap();
        assert!(out.contains("action=import") && out.contains("importable=2"));
        assert!(!out.contains("uuid") && !out.contains("ex.com"));
        assert!(clipboard_parse("---\nhttp://ex.com/sub")
            .unwrap()
            .contains("action=ignore"));
        assert!(clipboard_parse("---\n").unwrap().contains("action=empty"));
        assert_eq!(clipboard_parse("x=1\n---\na"), None);
    }

    #[test]
    fn t06_deep_route() {
        assert!(deep_link_route("kind=config\nforeground=1")
            .unwrap()
            .contains("route=confirm"));
        assert!(deep_link_route("kind=config\npending=1")
            .unwrap()
            .contains("route=drop"));
        assert!(deep_link_route("kind=sub\napp_locked=1")
            .unwrap()
            .contains("route=hold_locked"));
        assert!(deep_link_route("kind=none").unwrap().contains("route=drop"));
        assert_eq!(deep_link_route("kind=bogus"), None);
    }

    #[test]
    fn t07_perm_batt() {
        let o = permission_battery("sdk=34").unwrap();
        assert!(o.contains("ask=vpn,notifications") && o.contains("block_connect=1"));
        let o = permission_battery("vpn_granted=1\nrun_mode=proxy_only\nbattery_exempt=1").unwrap();
        assert!(o.contains("block_connect=0") && o.contains("warn_battery=0"));
        assert_eq!(permission_battery("sdk=999"), None);
        assert_eq!(permission_battery("vpn_granted=yes"), None);
    }

    #[test]
    fn t08_wakelock() {
        let o = wakelock_process("connected=1\nscreen_on=1").unwrap();
        assert!(o.contains("hold_wakelock=1") && o.contains("tick_ms=1000"));
        let o = wakelock_process("connected=1\nbattery_pct=10").unwrap();
        assert!(o.contains("hold_wakelock=0") && o.contains("tick_ms=10000"));
        assert!(wakelock_process("connected=0")
            .unwrap()
            .contains("process=background"));
        assert_eq!(wakelock_process("battery_pct=101"), None);
    }

    #[test]
    fn t09_log_rotation() {
        assert!(log_rotation("count=1000\nappend_n=128")
            .unwrap()
            .contains("drop_n=0"));
        assert_eq!(
            log_rotation("count=1000\nappend_n=129").unwrap(),
            "drop_n=129\nkeep_from=129\nnew_count=1000\nrotate=0"
        );
        assert!(log_rotation("count=10\nbytes=2000\nmax_bytes=1000")
            .unwrap()
            .contains("rotate=1"));
        assert_eq!(log_rotation("count=-1"), None);
    }

    #[test]
    fn t10_theme() {
        let o = theme_appearance("mode=system\nsystem_dark=1").unwrap();
        assert!(o.contains("dark=1") && o.contains("profile=noir"));
        let o = theme_appearance("mode=light\nprofile=bogus\nicon=bogus\naccent=a1b2c3").unwrap();
        assert!(o.contains("profile_fallback=1") && o.contains("accent=#A1B2C3"));
        assert_eq!(theme_appearance("mode=neon"), None);
        assert_eq!(theme_appearance("accent=xyz"), None);
    }

    #[test]
    fn t11_warning() {
        assert_eq!(
            warning_dialog("kind=private_dns").unwrap(),
            "show=1\nblock_action=1\nallow_remember=1"
        );
        assert!(warning_dialog("kind=private_dns\nremembered=1")
            .unwrap()
            .contains("show=0"));
        // remembered never silences allow_insecure
        assert!(warning_dialog("kind=allow_insecure\nremembered=1")
            .unwrap()
            .contains("show=1"));
        assert_eq!(warning_dialog("kind=bogus"), None);
    }

    #[test]
    fn t12_name() {
        assert!(name_validation("---\n  My Server  \ndesc")
            .unwrap()
            .contains("ok=1\nname=My Server"));
        assert!(name_validation("---\n   ").unwrap().contains("name_empty"));
        assert!(name_validation("max_name=3\n---\nlongname")
            .unwrap()
            .contains("name_too_long"));
        assert!(name_validation("---\nbad\u{202E}name")
            .unwrap()
            .contains("bad_chars"));
        assert_eq!(name_validation("max_name=0\n---\nx"), None);
    }

    #[test]
    fn t13_grouping() {
        let o = config_grouping("---\na||vless\nb|s1|vless\nc|s1|trojan\nd||geph").unwrap();
        assert!(o.contains("groups=3"));
        assert!(o.contains("group0=manual") && o.contains("group1=sub:s1"));
        assert!(o.contains("group2=geph") && o.contains("group1_ids=b,c"));
        assert_eq!(config_grouping("---\na|s1"), None);
    }

    #[test]
    fn t14_expiry() {
        let o = subscription_expiry(
            "upload=100\ndownload=900\ntotal=1000\nexpire_at=864000000\nnow_ms=0",
        )
        .unwrap();
        assert!(o.contains("used=1000") && o.contains("remaining=0"));
        assert!(o.contains("state=exhausted") && o.contains("days_left=10"));
        assert!(subscription_expiry("expire_at=1000\nnow_ms=1000")
            .unwrap()
            .contains("state=expired"));
        assert!(subscription_expiry("now_ms=0")
            .unwrap()
            .contains("state=unknown"));
        assert_eq!(subscription_expiry("total=0\nnow_ms=0"), None);
        assert_eq!(subscription_expiry("upload=-5\nnow_ms=0"), None);
    }

    #[test]
    fn t15_autostart() {
        assert!(
            autostart_decision("trigger=boot\nauto_boot=1\nhas_active=1\nvpn_granted=1")
                .unwrap()
                .contains("start=1")
        );
        assert!(autostart_decision(
            "trigger=boot\nauto_boot=1\nhas_active=1\nsystem_ikev2=1\nvpn_granted=1"
        )
        .unwrap()
        .contains("reason=system_ikev2_boot"));
        assert!(
            autostart_decision("trigger=open\nconnect_on_open=1\nhas_active=1")
                .unwrap()
                .contains("reason=vpn_permission_missing")
        );
        assert!(autostart_decision(
            "trigger=open\nconnect_on_open=1\nhas_active=1\nrun_mode=proxy_only"
        )
        .unwrap()
        .contains("start=1"));
        assert_eq!(autostart_decision("trigger=bogus"), None);
    }

    #[test]
    fn t16_session() {
        assert!(session_id("current=5\nevent=starting")
            .unwrap()
            .contains("session_id=6"));
        assert!(session_id("current=5\nevent=error\ncallback_session=4")
            .unwrap()
            .contains("accept_callback=0"));
        assert!(session_id("current=2147483647\nevent=starting")
            .unwrap()
            .contains("session_id=1"));
        assert_eq!(session_id("current=-1\nevent=starting"), None);
        assert_eq!(session_id("current=1\nevent=bogus"), None);
    }

    #[test]
    fn t17_lock_shot() {
        // default: screenshots blocked, tile entry cannot bypass
        let o = lock_screenshot("now_ms=1000\nentry=tile\nlock_enabled=1").unwrap();
        assert!(o.contains("flag_secure=1") && o.contains("require_unlock=1"));
        assert!(o.contains("entry_bypass=0"));
        let o = lock_screenshot(
            "now_ms=1000\nallow_screenshots=1\nlock_enabled=1\nunlocked_at_ms=900\ntimeout_ms=200",
        )
        .unwrap();
        assert!(o.contains("flag_secure=0") && o.contains("require_unlock=0"));
        assert!(
            lock_screenshot("now_ms=1000\nlock_enabled=1\nunlocked_at_ms=0\ntimeout_ms=1000")
                .unwrap()
                .contains("require_unlock=1")
        );
        assert_eq!(lock_screenshot("now_ms=-1"), None);
    }

    #[test]
    fn t18_crash() {
        assert!(crash_recovery("attempts_in_window=0\nwas_connected=1")
            .unwrap()
            .contains("action=restart_core\nbackoff_ms=1000"));
        assert!(crash_recovery("attempts_in_window=2\nwas_connected=1")
            .unwrap()
            .contains("backoff_ms=4000"));
        let o = crash_recovery("attempts_in_window=3\nwas_connected=1").unwrap();
        assert!(o.contains("action=stay_blocked") && o.contains("fallback_direct=0"));
        assert!(
            crash_recovery("attempts_in_window=0\nwas_connected=1\nuser_stopped=1")
                .unwrap()
                .contains("action=stay_stopped")
        );
        assert!(crash_recovery("attempts_in_window=0\ncrash_file_present=1")
            .unwrap()
            .contains("show_crash_once=1"));
        assert_eq!(crash_recovery("attempts_in_window=-1"), None);
    }

    #[test]
    fn t19_temp_cleanup() {
        let inp = "connected=1\nmax_age_ms=1000\n---\nold.tmp|2000|50|core_temp\nnew.tmp|10|50|core_temp\ncert.pem|2000|9|cert\n../evil|2000|9|core_temp\nkeep.dat|2000|9|other";
        let o = temp_cleanup(inp).unwrap();
        assert!(o.contains("delete=old.tmp") && o.contains("rejected_names=1"));
        assert!(o.contains("bytes_freed=50"));
        let o = temp_cleanup("ephemeral=1\n---\na|0|5|shared\nb|0|5|cert").unwrap();
        assert!(o.contains("delete=a"));
        assert_eq!(temp_cleanup("---\na|0|5|bogus"), None);
    }

    #[test]
    fn t20_address() {
        assert_eq!(
            address_convert("address=EXAMPLE.com.:443").unwrap(),
            "host=example.com\nport=443\nkind=domain\nauthority=example.com:443"
        );
        assert!(address_convert("address=[2001:db8::1]:8443")
            .unwrap()
            .contains("kind=ipv6\nauthority=[2001:db8::1]:8443"));
        assert!(address_convert("address=https://user:pass@10.0.0.1/path")
            .unwrap()
            .contains("host=10.0.0.1"));
        assert!(!address_convert("address=https://user:pass@10.0.0.1/")
            .unwrap()
            .contains("pass"));
        assert!(address_convert("address=host\ndefault_port=1080")
            .unwrap()
            .contains("port=1080"));
        assert_eq!(address_convert("address=999.1.1.1"), None);
        assert_eq!(address_convert("address=host:70000"), None);
        assert_eq!(address_convert("address=-bad-.com"), None);
        assert_eq!(address_convert("address="), None);
    }
}
