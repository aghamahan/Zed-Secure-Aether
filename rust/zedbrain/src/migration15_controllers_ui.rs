//! Migration chunk C (1.5): formatting, UI-state decisions,
//! error/log leftovers, and Aether/Psiphon/Geph controller
//! *decisions* moved from Kotlin to pure Rust.
//!
//! Order of this file follows the migration order: formatting /
//! UI state / error / log first, controller decisions after.
//! Process, TUN, socket, file and Compose work stays Kotlin glue;
//! this module only decides. Nothing here touches a ready core,
//! a secret value, the clock, or randomness: every input arrives
//! on the wire, so every function is deterministic.
//!
//! Wire format matches brain.rs: `key=value` lines in, `key=value`
//! lines (or one plain string) out. Row inputs are pipe-separated
//! (`id|field|...`), one row per line after the kv header lines;
//! field values must not contain `|` or a newline (same contract
//! as brain.rs `autoselect_best`). Empty value = Kotlin `null`
//! unless a `*Present` flag says otherwise.
//!
//! Already in brain.rs and therefore NOT duplicated here (verified
//! rule-for-rule against the Kotlin sources):
//! - `classify_fault` == ConnectionFault.classify
//!   (shared/.../core/ConnectionFault.kt, same RULES order and
//!   the same word-boundary `eof` rule).
//! - `log_clean` / `log_level_in` / `log_source_of_tag` ==
//!   LogBus.clean / levelIn / sourceOfTag
//!   (shared/.../core/LogBus.kt).
//! - `format_bytes` / `format_duration` (stats variants; the UI
//!   variants below differ and are kept separate on purpose).
//! - `psiphon_config` / `geph_config` (config JSON builders).
//!
//! Kotlin remains the fallback until equality tests and a phone
//! test pass; wiring is one `pub mod` line plus brain_call arms
//! (see the report), deliberately not done in this chunk.

use std::collections::BTreeMap;

// ---------- wire helpers (same contract as brain.rs) ----------

pub fn parse_kv(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn get<'a>(m: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    m.get(key).map(|s| s.as_str()).unwrap_or("")
}

fn flag(m: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(m.get(key).map(|s| s.as_str()), Some("1") | Some("true"))
}

fn int(m: &BTreeMap<String, String>, key: &str, default: i64) -> i64 {
    m.get(key).and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn b(v: bool) -> &'static str {
    if v { "1" } else { "0" }
}

fn kv(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Rows after the kv header: lines containing `|`, split into fields.
fn rows(input: &str) -> Vec<Vec<String>> {
    input
        .lines()
        .filter(|l| l.contains('|'))
        .map(|l| l.split('|').map(|f| f.to_string()).collect())
        .collect()
}

fn field<'a>(row: &'a [String], idx: usize) -> &'a str {
    row.get(idx).map(|s| s.as_str()).unwrap_or("")
}

fn row_flag(row: &[String], idx: usize) -> bool {
    matches!(field(row, idx), "1" | "true")
}

/// Java `String.format("%.Nf")` rounding: HALF_UP on the magnitude
/// (Kotlin `"%..f".format(...)` and `String.format(Locale.US, ...)`
/// both go through java.util.Formatter). Rust `{:.1}` rounds
/// half-to-even, which would differ at exact .x5 ties, so the UI
/// formatters below use this instead. Inputs here are finite,
/// non-negative magnitudes after the callers' own sign handling;
/// the sign is applied outside, exactly like Formatter does.
fn fmt_fixed(value: f64, digits: usize) -> String {
    // java.util.Formatter spellings for non-finite values.
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value < 0.0 {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        };
    }
    let scale = 10f64.powi(digits as i32);
    let scaled = (value.abs() * scale + 0.5).floor();
    let int_part = (scaled / scale).floor() as i64;
    let frac_part = (scaled - int_part as f64 * scale).round() as i64;
    let sign = if value < 0.0 { "-" } else { "" };
    if digits == 0 {
        format!("{sign}{int_part}")
    } else {
        format!("{sign}{int_part}.{frac_part:0digits$}")
    }
}

// =====================================================================
// 1. Formatting (volume / time / status) beyond brain.rs
//    format_bytes / format_duration.
// =====================================================================

/// Format.kt `formatRate` and NoirHomeFormat.rate (identical):
/// returns `value` + `unit` separately, like the Kotlin Pair.
pub fn format_rate_op(input: &str) -> String {
    let m = parse_kv(input);
    let bps = int(&m, "bytesPerSecond", 0);
    let (value, unit) = format_rate(bps);
    kv(&[("value", value), ("unit", unit.to_string())])
}

pub fn format_rate(bps: i64) -> (String, &'static str) {
    if bps <= 0 {
        ("0".to_string(), "B/s")
    } else if bps < 1_024 {
        (bps.to_string(), "B/s")
    } else if bps < 1_048_576 {
        let kb = bps as f64 / 1024.0;
        // kb < 10 keeps one decimal; above that Kotlin truncates
        // with toInt(), it does not round.
        let v = if kb < 10.0 {
            fmt_fixed(kb, 1)
        } else {
            (kb as i64).to_string()
        };
        (v, "KB/s")
    } else if bps < 1_073_741_824 {
        (fmt_fixed(bps as f64 / 1_048_576.0, 1), "MB/s")
    } else {
        (fmt_fixed(bps as f64 / 1_073_741_824.0, 2), "GB/s")
    }
}

/// Format.kt `formatBytes` / NoirHomeFormat.bytes. This is NOT
/// brain.rs `format_bytes`: capped at GB with two decimals, and
/// `<= 0` collapses to "0 B" (brain.rs goes to TB, one decimal).
pub fn format_bytes_ui_op(input: &str) -> String {
    let m = parse_kv(input);
    format_bytes_ui(int(&m, "bytes", 0))
}

pub fn format_bytes_ui(bytes: i64) -> String {
    if bytes <= 0 {
        "0 B".to_string()
    } else if bytes < 1_024 {
        format!("{bytes} B")
    } else if bytes < 1_048_576 {
        format!("{} KB", fmt_fixed(bytes as f64 / 1024.0, 1))
    } else if bytes < 1_073_741_824 {
        format!("{} MB", fmt_fixed(bytes as f64 / 1_048_576.0, 1))
    } else {
        format!("{} GB", fmt_fixed(bytes as f64 / 1_073_741_824.0, 2))
    }
}

/// AssetsScreen.kt private `formatBytes`: truncates to one decimal
/// (never rounds), caps at GB, and negatives print as-is
/// ("-5 B") because only `< 1024` is checked. Kept verbatim.
pub fn format_bytes_assets_op(input: &str) -> String {
    let m = parse_kv(input);
    let bytes = int(&m, "bytes", 0);
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let units = ["KB", "MB", "GB"];
    let mut value = bytes as f64 / 1024.0;
    let mut i = 0usize;
    while value >= 1024.0 && i < units.len() - 1 {
        value /= 1024.0;
        i += 1;
    }
    // Kotlin: (value * 10).toLong() / 10.0, printed with Double
    // toString ("1.0", "1.5"). One forced decimal matches that
    // for every value this truncation can produce below 1e7;
    // above that Kotlin switches to exponent form, which the
    // assets screen never reaches (geo files), noted not faked.
    let rounded = (value * 10.0) as i64 as f64 / 10.0;
    format!("{} {}", fmt_fixed(rounded, 1), units[i])
}

/// Format.kt `formatElapsed`: hours unpadded, no clamping, so a
/// negative input prints Kotlin-style "-1:-1" (Int division and
/// remainder truncate toward zero in both languages).
pub fn format_elapsed_op(input: &str) -> String {
    let m = parse_kv(input);
    format_elapsed(int(&m, "totalSeconds", 0))
}

pub fn format_elapsed(total_seconds: i64) -> String {
    let h = total_seconds / 3600;
    let m = (total_seconds % 3600) / 60;
    let s = total_seconds % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

/// NoirHomeFormat.elapsed: clamped at 0, always HH:MM:SS with
/// zero-padded hours (differs from both formatElapsed and
/// brain.rs format_duration).
pub fn format_elapsed_noir_op(input: &str) -> String {
    let m = parse_kv(input);
    let s = int(&m, "seconds", 0).max(0);
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// DnsScannerPage.kt `duration(ms)`: clamped, minutes unpadded
/// under an hour ("5:03", not "05:03").
pub fn format_duration_scan_op(input: &str) -> String {
    let m = parse_kv(input);
    let s = (int(&m, "ms", 0) / 1000).max(0);
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

/// LiveMonitorPage.kt `formatDuration(ms)`: "1h 2m" / "2m 3s" /
/// "3s", no clamping (negative ms prints e.g. "-1s", verbatim).
pub fn format_duration_monitor_op(input: &str) -> String {
    let m = parse_kv(input);
    let total = int(&m, "ms", 0) / 1000;
    let h = total / 3600;
    let min = (total % 3600) / 60;
    let s = total % 60;
    if h > 0 {
        format!("{h}h {min}m")
    } else if min > 0 {
        format!("{min}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// LiveMonitorPage.kt `formatOneDecimal(Float)`: f32 arithmetic,
/// Math.round (half toward +infinity), and the negative quirk
/// "-1.-5" for -1.5 (Int division/remainder), kept verbatim.
pub fn format_one_decimal_op(input: &str) -> String {
    let m = parse_kv(input);
    let v: f32 = get(&m, "value").parse().unwrap_or(0.0);
    let scaled = ((v * 10.0f32) + 0.5f32).floor() as i64; // Kotlin roundToInt: half toward +inf
    format!("{}.{}", scaled / 10, scaled % 10)
}

/// NoirToolsSpeedTest.kt speedMbpsLabel / speedSizeLabel /
/// megabytes, and DnsScannerPage.kt count (`%,d` US grouping).
pub fn format_speed_op(input: &str) -> String {
    let m = parse_kv(input);
    let mbps: f64 = get(&m, "mbps").parse().unwrap_or(0.0);
    let mbps_label = if mbps >= 100.0 {
        // Double.roundToInt(): Math.round, half toward +infinity.
        (mbps.round() as i64).to_string()
    } else if mbps >= 10.0 {
        fmt_fixed(mbps, 1)
    } else {
        fmt_fixed(mbps, 2)
    };
    let bytes = int(&m, "bytes", 0);
    let size_label = if bytes >= 1_000_000 {
        format!("{} MB", bytes / 1_000_000)
    } else {
        format!("{} KB", bytes / 1_000)
    };
    kv(&[
        ("mbpsLabel", mbps_label),
        ("sizeLabel", size_label),
        (
            "megabytes",
            fmt_fixed(bytes as f64 / 1_000_000.0, 1),
        ),
        ("count", format_count(int(&m, "count", 0))),
    ])
}

pub fn format_count(v: i64) -> String {
    let sign = if v < 0 { "-" } else { "" };
    let digits = v.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    format!("{sign}{out}")
}

/// NoirShared.kt `noirUpdatedAgo` decision only (the string
/// resource stays Kotlin display): kind + value to substitute.
/// `nowMs` is an input; nothing here reads the clock. The
/// Long-to-Int narrowing wraps like Kotlin `toInt()`.
pub fn updated_ago_op(input: &str) -> String {
    let m = parse_kv(input);
    let now = int(&m, "nowMs", 0);
    let last = int(&m, "lastUpdatedMs", 0);
    if last <= 0 {
        return kv(&[("kind", "none".into()), ("value", "0".into())]);
    }
    let minutes = (((now - last) / 60_000).max(0)) as i32 as i64;
    let (kind, value) = if minutes < 1 {
        ("now", 0)
    } else if minutes < 60 {
        ("minutes", minutes)
    } else if minutes < 48 * 60 {
        ("hours", minutes / 60)
    } else {
        ("days", minutes / (24 * 60))
    };
    kv(&[("kind", kind.into()), ("value", value.to_string())])
}

/// Format.kt `ltrIsolate`: wraps in LRI/PDI only when RTL is on
/// and the text is non-empty. The RTL flag is an input here
/// (Kotlin keeps it in Compose state; display stays Kotlin).
/// Wire: first line `rtl=0|1`, the rest is the raw text.
pub fn ltr_isolate_op(input: &str) -> String {
    let (head, text) = input.split_once('\n').unwrap_or((input, ""));
    let rtl = matches!(head.trim(), "rtl=1" | "rtl=true");
    if text.is_empty() || !rtl {
        text.to_string()
    } else {
        format!("\u{2066}{text}\u{2069}")
    }
}

/// LogBus.clock: `time + tzOffset` rendered HH:MM:SS.mmm of day.
/// The offset (TimeZone.getOffset(time) in Kotlin) is an input.
pub fn log_clock_op(input: &str) -> String {
    let m = parse_kv(input);
    log_clock(int(&m, "timeMs", 0), int(&m, "tzOffsetMs", 0))
}

pub fn log_clock(time_ms: i64, tz_offset_ms: i64) -> String {
    let local = time_ms + tz_offset_ms;
    let day = ((local % 86_400_000) + 86_400_000) % 86_400_000;
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        day / 3_600_000,
        day / 60_000 % 60,
        day / 1_000 % 60,
        day % 1_000
    )
}

/// LogBus.render: "HH:MM:SS.mmm L/Source: text".
/// Wire: kv header lines, then `text=` is NOT used; the raw text
/// is everything after the first blank line, so log text with
/// `=` or newlines survives. Simpler: header kv, one empty line,
/// then text verbatim.
pub fn log_render_op(input: &str) -> String {
    let (head, text) = input.split_once("\n\n").unwrap_or((input, ""));
    let m = parse_kv(head);
    format!(
        "{} {}/{}: {}",
        log_clock(int(&m, "timeMs", 0), int(&m, "tzOffsetMs", 0)),
        get(&m, "level"),
        get(&m, "source"),
        text
    )
}

// =====================================================================
// 2. UI state logic (decisions only; screens/display stay Kotlin)
// =====================================================================

/// ConnectionState.kt flags + the label/action decisions the
/// screens derive from it:
/// - isActive / isTransitioning (ConnectionState.kt)
/// - on / busy / locked / error (NoirConnect.kt:125-129,
///   NoirHome.kt live/connecting)
/// - state label key (NoirConnect.kt:135-140 / NoirHome.kt)
/// - button action key + acceptsTap (ConnectControls.kt label /
///   acceptsTap: Disconnecting wins over transitioning)
/// - container kind (ConnectControls.kt containerFor)
/// Unknown state strings fall back to Idle, matching how a
/// malformed wire must never invent an active tunnel.
pub fn connection_flags_op(input: &str) -> String {
    let m = parse_kv(input);
    let state = match get(&m, "state") {
        "Connecting" | "Connected" | "Reconnecting" | "Disconnecting" | "Error" => {
            get(&m, "state")
        }
        _ => "Idle",
    };
    let is_active = matches!(state, "Connecting" | "Connected" | "Reconnecting");
    let is_transitioning = matches!(state, "Connecting" | "Reconnecting" | "Disconnecting");
    let action = if state == "Disconnecting" {
        "state_disconnecting"
    } else if is_transitioning {
        "action_cancel"
    } else if is_active {
        "action_disconnect"
    } else {
        "action_connect"
    };
    let container = if state == "Error" {
        "error"
    } else if is_active {
        "active"
    } else {
        "idle"
    };
    kv(&[
        ("state", state.into()),
        ("isActive", b(is_active).into()),
        ("isTransitioning", b(is_transitioning).into()),
        ("on", b(state == "Connected").into()),
        (
            "busy",
            b(matches!(state, "Connecting" | "Reconnecting")).into(),
        ),
        ("locked", b(state == "Disconnecting").into()),
        ("error", b(state == "Error").into()),
        (
            "labelKey",
            match state {
                "Connecting" => "state_connecting",
                "Connected" => "state_connected",
                "Reconnecting" => "state_reconnecting",
                "Disconnecting" => "state_disconnecting",
                "Error" => "state_error",
                _ => "state_idle",
            }
            .into(),
        ),
        ("actionKey", action.into()),
        ("acceptsTap", b(state != "Disconnecting").into()),
        ("containerKind", container.into()),
        // NoirDock.kt: dock row visible when a server name exists
        // or the tunnel is active (the outer `visible` stays UI).
        (
            "dockRowVisible",
            b(flag(&m, "hasServerName") || is_active).into(),
        ),
        // NoirServers.kt: switch vs use label.
        (
            "serverActionKey",
            if is_active {
                "noir_servers_switch"
            } else {
                "noir_servers_use"
            }
            .into(),
        ),
    ])
}

/// VpnManager.Status transitions (shared/.../core/VpnManager.kt),
/// one event per call. Input: current status fields + `event`
/// (+ event payload). Output: the full next status, `applied`
/// (did the status change the way the Kotlin function reports),
/// and the side-effect flags Kotlin performs outside the status
/// (clearing activeSocksPort / activeKind) so glue can replay
/// them in the same order. Note onDisconnected clears those
/// BEFORE the keepError early return; that order is preserved
/// in the flags even when applied=0.
pub fn vpn_status_transition_op(input: &str) -> String {
    let m = parse_kv(input);
    let cur_state = get(&m, "state");
    let session = int(&m, "sessionId", 0);
    // (state, duration, downBps, upBps, totalDown, totalUp,
    //  serverName, error, fallbackStage, sessionId, exitCountry)
    let cur = (
        cur_state.to_string(),
        int(&m, "durationSeconds", 0),
        int(&m, "downloadBps", 0),
        int(&m, "uploadBps", 0),
        int(&m, "totalDownload", 0),
        int(&m, "totalUpload", 0),
        get(&m, "serverName").to_string(),
        get(&m, "error").to_string(),
        get(&m, "fallbackStage").to_string(),
        session,
        get(&m, "exitCountry").to_string(),
    );
    let mut next = cur.clone();
    let mut applied = true;
    let mut clear_socks = false;
    let mut clear_kind = false;
    match get(&m, "event") {
        // onStarting: fresh Status, session + 1, kind cleared.
        "starting" => {
            clear_socks = true;
            clear_kind = true;
            next = (
                "Connecting".into(),
                0,
                0,
                0,
                0,
                0,
                get(&m, "remark").into(),
                String::new(),
                String::new(),
                session + 1,
                String::new(),
            );
        }
        // onStopping: Idle is a no-op returning false.
        "stopping" => {
            if cur_state == "Idle" || cur_state.is_empty() {
                applied = false;
            } else {
                next.0 = "Disconnecting".into();
            }
        }
        // onExitCountry: only a valid, different 2-letter code.
        "exitCountry" => {
            let code = get(&m, "country").trim().to_ascii_uppercase();
            let valid = code.len() == 2 && code.chars().all(|c| c.is_ascii_uppercase());
            if valid && cur.10 != code {
                next.10 = code;
            } else {
                applied = false;
            }
        }
        // onConnected: remark ?: old, error/fallback cleared,
        // metrics and exit country kept.
        "connected" => {
            next.0 = "Connected".into();
            if flag(&m, "remarkPresent") {
                next.6 = get(&m, "remark").into();
            }
            next.7 = String::new();
            next.8 = String::new();
        }
        // onFallback: Reconnecting, error cleared, stage set.
        "fallback" => {
            next.0 = "Reconnecting".into();
            next.7 = String::new();
            next.8 = get(&m, "stage").into();
        }
        // onMetrics: ignored unless Connected.
        "metrics" => {
            if cur_state != "Connected" {
                applied = false;
            } else {
                next.1 = int(&m, "durationSecondsIn", 0);
                next.2 = int(&m, "downloadBpsIn", 0);
                next.3 = int(&m, "uploadBpsIn", 0);
                next.4 = int(&m, "totalDownloadIn", 0);
                next.5 = int(&m, "totalUploadIn", 0);
            }
        }
        // onError: fresh Status, same session, name/metrics gone.
        "error" => {
            next = (
                "Error".into(),
                0,
                0,
                0,
                0,
                0,
                String::new(),
                get(&m, "reason").into(),
                String::new(),
                session,
                String::new(),
            );
        }
        // onDisconnected(keepError).
        "disconnected" => {
            clear_socks = true;
            clear_kind = true;
            if flag(&m, "keepError") && cur_state == "Error" {
                applied = false;
            } else {
                next = (
                    "Idle".into(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    cur.6.clone(),
                    String::new(),
                    String::new(),
                    session,
                    String::new(),
                );
            }
        }
        _ => applied = false,
    }
    kv(&[
        ("applied", b(applied).into()),
        ("clearActiveSocksPort", b(clear_socks).into()),
        ("clearActiveKind", b(clear_kind).into()),
        ("state", next.0),
        ("durationSeconds", next.1.to_string()),
        ("downloadBps", next.2.to_string()),
        ("uploadBps", next.3.to_string()),
        ("totalDownload", next.4.to_string()),
        ("totalUpload", next.5.to_string()),
        ("serverName", next.6),
        ("error", next.7),
        ("fallbackStage", next.8),
        ("sessionId", next.9.to_string()),
        ("exitCountry", next.10),
    ])
}

/// AutoSelectIds (AutoSelectConfig.kt): of / isAuto /
/// subscriptionOf. `subscriptionOf` throws in Kotlin for a
/// non-auto id; here that is kind=error, never a guessed scope.
pub fn auto_select_id_op(input: &str) -> String {
    let m = parse_kv(input);
    // scopeKind: all (null) | manual ("") | sub
    let id = match get(&m, "scopeKind") {
        "manual" => "auto:manual".to_string(),
        "sub" => format!("auto:sub:{}", get(&m, "subscriptionId")),
        _ => "auto:all".to_string(),
    };
    let check = get(&m, "checkId");
    let is_auto = check == "auto:all"
        || check == "auto:manual"
        || (check.starts_with("auto:sub:") && check.len() > "auto:sub:".len());
    let (sub_kind, sub_id) = if check == "auto:all" {
        ("all", String::new())
    } else if check == "auto:manual" {
        ("manual", String::new())
    } else if let Some(rest) = check.strip_prefix("auto:sub:") {
        ("sub", rest.to_string())
    } else {
        ("error", String::new())
    };
    kv(&[
        ("id", id),
        ("isAuto", b(is_auto).into()),
        ("subscriptionKind", sub_kind.into()),
        ("subscriptionId", sub_id),
    ])
}

/// ServersScreen.kt group state: which servers are shown for a
/// group tab, the auto-select scope of that tab, and the header
/// count. Group 0 = all (only when showAllGroup), 1 = manual,
/// 2+i = subscriptions[i]. Rows: `id|subscriptionId|locked`.
/// Locked profiles are removed first (`servers`), exactly like
/// the screen. Subscription ids ride as `subIds=a,b,c`.
pub fn server_group_plan_op(input: &str) -> String {
    let m = parse_kv(input);
    let group = int(&m, "groupIndex", 0);
    let subs: Vec<&str> = get(&m, "subIds")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let servers: Vec<Vec<String>> = rows(input)
        .into_iter()
        .filter(|r| !row_flag(r, 2))
        .collect();
    let shown: Vec<&Vec<String>> = if subs.is_empty() || group == 0 {
        servers.iter().collect()
    } else if group == 1 {
        servers
            .iter()
            .filter(|r| field(r, 1).is_empty())
            .collect()
    } else if let Some(sub) = subs.get((group - 2) as usize) {
        servers
            .iter()
            .filter(|r| field(r, 1) == *sub)
            .collect()
    } else {
        servers.iter().collect()
    };
    let (scope_kind, scope_id) = if subs.is_empty() || group == 0 {
        ("all", String::new())
    } else if group == 1 {
        ("manual", String::new())
    } else if let Some(sub) = subs.get((group - 2) as usize) {
        ("sub", sub.to_string())
    } else {
        // Kotlin: subscriptions.getOrNull(groupIndex - 2)?.id,
        // null here, which AutoSelectIds.of reads as ALL.
        ("all", String::new())
    };
    let auto_id = match scope_kind {
        "manual" => "auto:manual".to_string(),
        "sub" => format!("auto:sub:{scope_id}"),
        _ => "auto:all".to_string(),
    };
    kv(&[
        (
            "shownIds",
            shown
                .iter()
                .map(|r| field(r, 0))
                .collect::<Vec<_>>()
                .join(","),
        ),
        ("headerCount", shown.len().to_string()),
        ("autoScopeKind", scope_kind.into()),
        ("autoScopeId", scope_id),
        ("autoId", auto_id.clone()),
        (
            "autoLabelKind",
            match scope_kind {
                "manual" => "group_manual",
                "sub" => "subscription_name",
                _ => "auto_group_all",
            }
            .into(),
        ),
        // AutoSelectCard is shown only with >= 2 members, and is
        // active when the active id is this group's auto id.
        (
            "autoCardVisible",
            b(int(&m, "autoMemberCount", 0) >= 2).into(),
        ),
        (
            "autoCardActive",
            b(get(&m, "activeId") == auto_id.as_str()).into(),
        ),
    ])
}

/// ServersScreen.kt `activeGroupIndex()`: the tab that owns the
/// active profile (or the auto-select scope). Rows:
/// `id|subscriptionId`. Subscription ids as `subIds=a,b,c`.
pub fn active_group_index_op(input: &str) -> String {
    let m = parse_kv(input);
    let show_all = flag(&m, "showAllGroup");
    let fallback = if show_all { 0 } else { 1 };
    let active_id = get(&m, "activeId");
    let active_sub: String = if !active_id.is_empty()
        && (active_id == "auto:all"
            || active_id == "auto:manual"
            || (active_id.starts_with("auto:sub:")
                && active_id.len() > "auto:sub:".len()))
    {
        // subscriptionOf, with runCatching().getOrNull().orEmpty():
        // auto:all -> null -> "", auto:manual -> "", sub -> id.
        active_id
            .strip_prefix("auto:sub:")
            .unwrap_or("")
            .to_string()
    } else {
        rows(input)
            .iter()
            .find(|r| field(r, 0) == active_id && !active_id.is_empty())
            .map(|r| field(r, 1).to_string())
            .unwrap_or_default()
    };
    let subs: Vec<&str> = get(&m, "subIds")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let index = if active_sub.is_empty() {
        fallback
    } else {
        subs.iter()
            .position(|s| *s == active_sub)
            .map(|i| i as i64 + 2)
            .unwrap_or(fallback)
    };
    kv(&[("groupIndex", index.to_string())])
}

/// ServersScreen.kt group reconciliation effects:
/// - subscriptions changed: keep the open subscription's tab,
///   or fall back to activeGroupIndex when it vanished;
/// - showAllGroup turned off while on tab 0: jump to active tab.
/// Inputs carry the already-computed activeGroupIndex.
pub fn group_index_reconcile_op(input: &str) -> String {
    let m = parse_kv(input);
    let group = int(&m, "groupIndex", 0);
    let active_index = int(&m, "activeGroupIndex", 0);
    let subs: Vec<&str> = get(&m, "subIds")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let mut next = group;
    // LaunchedEffect(subscriptions)
    let open_id = get(&m, "openSubscriptionId");
    if flag(&m, "openSubscriptionPresent") {
        match subs.iter().position(|s| *s == open_id) {
            Some(i) if i as i64 + 2 != group => next = i as i64 + 2,
            None => next = active_index,
            _ => {}
        }
    }
    // LaunchedEffect(showAllGroup)
    if flag(&m, "showAllGroupChanged") && !flag(&m, "showAllGroup") && next == 0 {
        next = active_index;
    }
    // LaunchedEffect(groupIndex): openSubscriptionId follows tab.
    let open_next = subs
        .get((next - 2) as usize)
        .map(|s| s.to_string())
        .unwrap_or_default();
    kv(&[
        ("groupIndex", next.to_string()),
        ("openSubscriptionId", open_next),
        (
            "openSubscriptionPresent",
            b(next >= 2 && (next as usize) - 2 < subs.len()).into(),
        ),
    ])
}

/// ServersScreen.kt search: needle = query.trim().lowercase(),
/// matched against name/address/transportLabel/protocol, all
/// lowercased. Rows: `id|name|address|transportLabel|protocol`.
/// Also the no-match empty state and whether drag-reorder is
/// enabled (disabled while selecting or searching).
pub fn server_search_filter_op(input: &str) -> String {
    let m = parse_kv(input);
    let needle = get(&m, "query").trim().to_lowercase();
    let all = rows(input);
    let visible: Vec<&Vec<String>> = if needle.is_empty() {
        all.iter().collect()
    } else {
        all.iter()
            .filter(|r| {
                (1..=4).any(|i| field(r, i).to_lowercase().contains(&needle))
            })
            .collect()
    };
    kv(&[
        (
            "visibleIds",
            visible
                .iter()
                .map(|r| field(r, 0))
                .collect::<Vec<_>>()
                .join(","),
        ),
        (
            "noMatch",
            b(!needle.is_empty() && visible.is_empty()).into(),
        ),
        (
            "reorderEnabled",
            b(!flag(&m, "selecting") && needle.is_empty()).into(),
        ),
    ])
}

/// ServersScreen.kt reorder move: remove at fromIndex, insert at
/// toIndex; unknown keys leave the order untouched.
/// Input: `ids=a,b,c`, `fromKey`, `toKey`.
pub fn server_reorder_move_op(input: &str) -> String {
    let m = parse_kv(input);
    let mut ids: Vec<String> = get(&m, "ids")
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let from = ids.iter().position(|i| i == get(&m, "fromKey"));
    let to = ids.iter().position(|i| i == get(&m, "toKey"));
    if let (Some(f), Some(t)) = (from, to) {
        let item = ids.remove(f);
        ids.insert(t, item);
    }
    kv(&[("ids", ids.join(","))])
}

/// ServersScreen.kt selection pruning: while selecting, the
/// selection is intersected with the shown ids (order of the
/// selection set is not user-visible; shown order is used here
/// for determinism). Not selecting = selection untouched.
pub fn selection_intersect_op(input: &str) -> String {
    let m = parse_kv(input);
    let selected: Vec<&str> = get(&m, "selectedIds")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let shown: Vec<&str> = get(&m, "shownIds")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let next: Vec<&str> = if flag(&m, "selecting") {
        shown
            .iter()
            .copied()
            .filter(|id| selected.contains(id))
            .collect()
    } else {
        selected
    };
    kv(&[("selectedIds", next.join(","))])
}

/// ServersScreen.kt candidate lists, from per-profile flags the
/// Kotlin side already computes (rawPayload presence etc. stay
/// Kotlin; only the boolean combination moves). Rows:
/// `id|hasRawPayload|isCustom|isServerless|isManagedTunnel|
///  isProxyChain|isSingBoxConfig|isCrossChain|isSniSpoof|
///  isIkev2|canCarryChain|canDialThroughProxy|locked`
/// Locked profiles are excluded from `servers` first.
pub fn server_candidates_op(input: &str) -> String {
    let servers: Vec<Vec<String>> = rows(input)
        .into_iter()
        .filter(|r| !row_flag(r, 12))
        .collect();
    let pick = |pred: &dyn Fn(&[String]) -> bool| -> String {
        servers
            .iter()
            .filter(|r| pred(r))
            .map(|r| field(r, 0))
            .collect::<Vec<_>>()
            .join(",")
    };
    kv(&[
        (
            "chainCandidates",
            pick(&|r| {
                row_flag(r, 1)
                    && (!row_flag(r, 2) || row_flag(r, 3))
                    && !row_flag(r, 4)
                    && !row_flag(r, 5)
                    && !row_flag(r, 6)
            }),
        ),
        (
            "spoofCandidates",
            pick(&|r| {
                row_flag(r, 1)
                    && !row_flag(r, 4)
                    && !row_flag(r, 5)
                    && !row_flag(r, 7)
                    && !row_flag(r, 8)
                    && !row_flag(r, 9)
            }),
        ),
        (
            "crossCarriers",
            pick(&|r| row_flag(r, 10) && !row_flag(r, 7)),
        ),
        (
            "crossExits",
            pick(&|r| row_flag(r, 11) && !row_flag(r, 7)),
        ),
    ])
}

// =====================================================================
// 3. Error classification / log scrub: only the missing pieces.
//    ConnectionFault.classify and LogBus.clean/levelIn/sourceOfTag
//    already live in brain.rs (verified, see header). Below are
//    the pure decisions around them that were still Kotlin-only.
// =====================================================================

/// AetherFailureSignal.kt: terminal core-log signals, their
/// repeat thresholds and user messages. classify is
/// case-insensitive substring matching, in Kotlin's order
/// (exit-rejected, pin-mismatch, bootstrap-refused); only the
/// exitloc line counts, not its paired "tunnel ended" line.
/// Input: `line` is the raw log line (everything after the
/// first newline when `directRelaunch`/`count` header is used),
/// plus the running count for that kind and whether a steering
/// helper + callback exist, so the controller's next action
/// (wait / fail / steering-dead) is decided here too.
/// Wire: kv header, blank line, raw line.
pub fn aether_failure_signal_op(input: &str) -> String {
    let (head, line) = input.split_once("\n\n").unwrap_or((input, ""));
    let m = parse_kv(head);
    let lower = line.to_lowercase();
    let kind = if lower.contains("exit location") && lower.contains("rejected") {
        "EXIT_REJECTED"
    } else if lower.contains("tls pin") && lower.contains("none of the keys") {
        "PIN_MISMATCH"
    } else if lower.contains("bootstrap tunnel")
        && lower.contains("upstream proxy refused")
    {
        "BOOTSTRAP_REFUSED"
    } else {
        ""
    };
    let direct = flag(&m, "directRelaunch");
    let threshold = match kind {
        "EXIT_REJECTED" => {
            if direct {
                1
            } else {
                2
            }
        }
        "PIN_MISMATCH" => 3,
        "BOOTSTRAP_REFUSED" => 2,
        _ => 0,
    };
    let message = match kind {
        "EXIT_REJECTED" => {
            "Aether exit landed in the excluded country and was \
             rejected by the exit policy; failing fast to \
             auto-fallback instead of reconnecting forever"
        }
        "PIN_MISMATCH" => {
            "Aether gateway key matched none of the core TLS pins \
             repeatedly; pinning stays enforced, failing fast to \
             auto-fallback instead of reconnecting forever"
        }
        "BOOTSTRAP_REFUSED" => {
            "Aether bootstrap through the steering helper was \
             refused repeatedly; ending steering early"
        }
        _ => "",
    };
    // AetherController.pumpLogs: counts only while this
    // generation is current and not yet established; at the
    // threshold, bootstrap-refused with a handshake helper and
    // an onSteeringDead callback ends steering instead of
    // failing the whole attempt (fired once via CAS in Kotlin;
    // `steeringDeadAlreadyFired` carries that state).
    let countable = flag(&m, "generationCurrent") && !flag(&m, "established");
    let count = if countable && !kind.is_empty() {
        int(&m, "countBefore", 0) + 1
    } else {
        int(&m, "countBefore", 0)
    };
    let action = if kind.is_empty() || !countable || count < threshold {
        "wait"
    } else if kind == "BOOTSTRAP_REFUSED"
        && flag(&m, "hasHandshakeHelper")
        && flag(&m, "hasSteeringDeadCallback")
    {
        if flag(&m, "steeringDeadAlreadyFired") {
            "wait"
        } else {
            "steering_dead"
        }
    } else {
        "fail"
    };
    kv(&[
        ("kind", kind.into()),
        ("threshold", threshold.to_string()),
        ("count", count.to_string()),
        ("action", action.into()),
        ("message", message.into()),
        // pumpLogs also keeps the last line containing "error"
        // (case-insensitive) as lastError.
        (
            "isLastErrorLine",
            b(lower.contains("error")).into(),
        ),
    ])
}

/// GephController.failureMessage + the secret scrub applied to
/// core lines / RPC errors (`text.replace(secret, "<redacted>")`,
/// empty secret = untouched). The secret itself never crosses
/// this wire: Kotlin passes `secretPresent` and does the literal
/// replacement with the value it already holds; this op decides
/// the message text and whether scrubbing applies, and scrubs
/// a caller-supplied non-secret needle only in tests of shape.
/// failureText is truncated to 200 chars for Exited, verbatim.
pub fn geph_failure_message_op(input: &str) -> String {
    let m = parse_kv(input);
    let text = get(&m, "failureText");
    let message = match get(&m, "failure") {
        "Missing" => "Geph core is not available on this device (arm64 only)".to_string(),
        "InvalidSecret" => "Geph profile has no account secret".to_string(),
        "Timeout" => "Geph did not connect in time".to_string(),
        _ => {
            if !text.trim().is_empty() {
                // Kotlin take(200) counts UTF-16 units; chars()
                // matches for BMP text, which failure text is.
                format!("Geph stopped: {}", text.chars().take(200).collect::<String>())
            } else {
                "Geph stopped".to_string()
            }
        }
    };
    kv(&[
        ("message", message),
        ("scrubApplies", b(flag(&m, "secretPresent")).into()),
    ])
}

/// PsiphonController callback decisions: every HostService
/// callback is generation-guarded; failures only fire while
/// active (compareAndSet), onExiting reports a clean stop.
/// Messages are the controller's exact strings. The tunnel
/// object, protect() and config injection stay Kotlin glue;
/// no config or token crosses here.
pub fn psiphon_callback_op(input: &str) -> String {
    let m = parse_kv(input);
    let gen_current = int(&m, "generation", 0) == int(&m, "currentGeneration", 0);
    let active = flag(&m, "active");
    let (action, message) = match get(&m, "callback") {
        "listeningSocksProxyPort" => {
            if gen_current {
                ("report_port", String::new())
            } else {
                ("ignore", String::new())
            }
        }
        "connected" => {
            if gen_current {
                ("established", String::new())
            } else {
                ("ignore", String::new())
            }
        }
        "connectedServerRegion" => {
            if gen_current {
                ("report_region", String::new())
            } else {
                ("ignore", String::new())
            }
        }
        "socksProxyPortInUse" => (
            "fail",
            format!("socks port {} already in use", int(&m, "port", 0)),
        ),
        "upstreamProxyError" => (
            "fail",
            format!("upstream proxy error: {}", get(&m, "message")),
        ),
        "inproxyMustUpgrade" => (
            "fail",
            "this build cannot run the selected mode".to_string(),
        ),
        "exiting" => {
            if gen_current && active {
                ("stopped_clean", String::new())
            } else {
                ("ignore", String::new())
            }
        }
        // onConnecting / onDiagnosticMessage: log only.
        _ => ("log_only", String::new()),
    };
    // fail(): only the current generation, only while active,
    // and it flips active off exactly once.
    let (action, next_active) = if action == "fail" {
        if gen_current && active {
            ("fail", false)
        } else {
            ("ignore", active)
        }
    } else if action == "stopped_clean" {
        (action, false)
    } else {
        (action, active)
    };
    kv(&[
        ("action", action.into()),
        ("message", message),
        ("nextActive", b(next_active).into()),
    ])
}

/// LogBus.append legacy-line parse: `^([VDIWEF])/([^:\s]+):?\s?(.*)$`
/// over the trimmed line (DOT_MATCHES_ALL). A non-matching line
/// is logged as App/I with the original (untrimmed) text; a
/// matching line uses sourceOfTag(tag.trimEnd(':')) — the tag
/// group cannot contain ':' so trimEnd is a no-op kept for
/// parity — level = first char, text = rest, or the whole
/// original line when rest is blank. Source mapping itself is
/// brain.rs log_source_of_tag; this returns the tag to feed it.
/// Wire: raw line is everything after the first newline-less
/// input, i.e. the whole input is the line.
pub fn log_append_parse_op(input: &str) -> String {
    let line = input;
    let trimmed = line.trim();
    let parsed = (|| -> Option<(char, String, String)> {
        let mut chars = trimmed.chars();
        let level = chars.next()?;
        if !"VDIWEF".contains(level) {
            return None;
        }
        if chars.next()? != '/' {
            return None;
        }
        let rest = &trimmed[level.len_utf8() + 1..];
        let tag_end = rest
            .find(|c: char| c == ':' || matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r'))
            .unwrap_or(rest.len());
        if tag_end == 0 {
            return None;
        }
        let tag = &rest[..tag_end];
        let mut tail = &rest[tag_end..];
        if let Some(t) = tail.strip_prefix(':') {
            tail = t;
        }
        // \s? : at most one whitespace char.
        if tail.starts_with(|c: char| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')) {
            tail = &tail[tail.chars().next().unwrap().len_utf8()..];
        }
        Some((level, tag.to_string(), tail.to_string()))
    })();
    match parsed {
        Some((level, tag, rest)) => kv(&[
            ("matched", "1".into()),
            ("level", level.to_string()),
            ("tag", tag.trim_end_matches(':').to_string()),
            (
                "text",
                if rest.trim().is_empty() {
                    line.to_string()
                } else {
                    rest
                },
            ),
        ]),
        None => kv(&[
            ("matched", "0".into()),
            ("level", "I".into()),
            ("tag", String::new()),
            ("source", "App".into()),
            ("text", line.to_string()),
        ]),
    }
}

/// LogBus.add merge/trim decision: incoming entries are sorted
/// by time, appended when they do not predate the tail, else
/// stable-merged by time (existing entry wins ties); the list
/// is trimmed to the last 1000 only when it exceeds 1128.
/// Rows carry ids so glue can apply the same order to real
/// entries: prev rows `id|time`, then a line `---`, then
/// incoming rows `id|time`. Empty incoming = no-op.
pub fn log_merge_plan_op(input: &str) -> String {
    let mut prev: Vec<(String, i64)> = Vec::new();
    let mut incoming: Vec<(String, i64)> = Vec::new();
    let mut in_incoming = false;
    for line in input.lines() {
        if line.trim() == "---" {
            in_incoming = true;
            continue;
        }
        if let Some((id, time)) = line.split_once('|') {
            let entry = (id.to_string(), time.trim().parse().unwrap_or(0));
            if in_incoming {
                incoming.push(entry);
            } else {
                prev.push(entry);
            }
        }
    }
    if incoming.is_empty() {
        return kv(&[
            (
                "ids",
                prev.iter().map(|e| e.0.as_str()).collect::<Vec<_>>().join(","),
            ),
            ("changed", "0".into()),
        ]);
    }
    incoming.sort_by_key(|e| e.1);
    let mut merged: Vec<(String, i64)> = if prev.is_empty()
        || incoming.first().map(|e| e.1).unwrap_or(0)
            >= prev.last().map(|e| e.1).unwrap_or(0)
    {
        prev.iter().cloned().chain(incoming).collect()
    } else {
        let mut out = Vec::new();
        let (mut i, mut j) = (0usize, 0usize);
        while i < prev.len() || j < incoming.len() {
            if j >= incoming.len() {
                out.push(prev[i].clone());
                i += 1;
            } else if i >= prev.len() {
                out.push(incoming[j].clone());
                j += 1;
            } else if incoming[j].1 < prev[i].1 {
                out.push(incoming[j].clone());
                j += 1;
            } else {
                out.push(prev[i].clone());
                i += 1;
            }
        }
        out
    };
    if merged.len() > 1_000 + 128 {
        merged = merged.split_off(merged.len() - 1_000);
    }
    kv(&[
        (
            "ids",
            merged
                .iter()
                .map(|e| e.0.as_str())
                .collect::<Vec<_>>()
                .join(","),
        ),
        ("changed", "1".into()),
    ])
}

/// LogBus attach/detach watcher counting: the source callback
/// fires only on the 0->1 and 1->0 transitions.
pub fn log_watchers_op(input: &str) -> String {
    let m = parse_kv(input);
    let watchers = int(&m, "watchers", 0);
    let (next, notify) = match get(&m, "event") {
        "attach" => (watchers + 1, if watchers + 1 == 1 { "active" } else { "" }),
        "detach" => {
            // Kotlin: count floors at 0; reaching/staying at 0
            // notifies inactive (detach at 0 notifies too).
            let n = (watchers - 1).max(0);
            (n, if n == 0 { "inactive" } else { "" })
        }
        _ => (watchers, ""),
    };
    kv(&[
        ("watchers", next.to_string()),
        ("notify", notify.into()),
    ])
}

/// LogBus.recent(count): takeLast, so count<=0 yields empty and
/// count>size yields everything. Decision = start index.
pub fn log_recent_plan_op(input: &str) -> String {
    let m = parse_kv(input);
    let size = int(&m, "size", 0).max(0);
    let count = int(&m, "count", 0);
    let take = count.clamp(0, size);
    kv(&[
        ("startIndex", (size - take).to_string()),
        ("take", take.to_string()),
    ])
}

// =====================================================================
// 4. Controller decisions (Aether / Psiphon / Geph).
//    Decisions only: launching processes, TUN bridging, sockets,
//    files, protect() and every secret stay Kotlin glue. One
//    controller at a time, in migration order.
// =====================================================================

// ---------- Aether profile decisions (AetherProfile.kt) ----------

/// goolNat64Country / notIrNat64Country / handshakeSteerable /
/// probeBudgetMs / isEmptyConfigWithDefaultExit.
/// No team/endpoint/usState *values* cross the wire, only
/// blank-ness flags; exitCountry/protocol/transport/scanMode
/// are policy strings, not secrets.
pub fn aether_profile_decision_op(input: &str) -> String {
    let m = parse_kv(input);
    let exit = get(&m, "exitCountry").trim().to_ascii_uppercase();
    let protocol = get(&m, "protocol");
    let nat64 = gool_nat64_country(&exit, protocol, flag(&m, "teamBlank"));
    let not_ir = if exit == "!IR" {
        gool_nat64_country("NL", protocol, flag(&m, "teamBlank"))
    } else {
        String::new()
    };
    let budget = match get(&m, "scanMode") {
        "turbo" => 45_000,
        "thorough" => 180_000,
        "stealth" => 240_000,
        "ironclad" => 300_000,
        _ => 120_000,
    } + 60_000;
    kv(&[
        ("goolNat64Country", nat64),
        ("notIrNat64Country", not_ir),
        (
            "handshakeSteerable",
            b(protocol != "wg" && get(&m, "transport") != "h2").into(),
        ),
        ("probeBudgetMs", budget.to_string()),
        (
            "isEmptyConfigWithDefaultExit",
            b(exit == "!IR"
                && flag(&m, "endpointBlank")
                && flag(&m, "teamBlank")
                && flag(&m, "usStateBlank"))
            .into(),
        ),
        // Exit policy as the core env builder accepts it:
        // "!IR" or two letters, anything else dropped.
        (
            "exitLocEnv",
            if exit == "!IR"
                || (exit.len() == 2 && exit.chars().all(|c| c.is_ascii_alphabetic()))
            {
                exit.clone()
            } else {
                String::new()
            },
        ),
        // lastAetherExitPolicy (ZedVpnService.startAether).
        (
            "exitPolicyLabel",
            if flag(&m, "usStateStrict") && exit == "US" {
                "US-STRICT".to_string()
            } else {
                exit
            },
        ),
    ])
}

fn gool_nat64_country(exit: &str, protocol: &str, team_blank: bool) -> String {
    if !team_blank {
        return String::new();
    }
    // 3.4.25: explicit MASQUE is gool's carrier, not a gate.
    if protocol != "masque" && protocol != "gool" {
        return String::new();
    }
    if matches!(exit, "US" | "NL" | "GB" | "FI") {
        exit.to_string()
    } else {
        String::new()
    }
}

/// ZedVpnService.startAether steering plan, in the code's exact
/// order (comments there disagree with code in places; code
/// wins): NAT64-native first, then !IR NAT64 NL, then direct
/// when not steerable, then Geph steering (attempt 0, 2-letter
/// or !IR), then !IR NAT64 again if Geph steering unavailable,
/// then fail-closed hold (attempt 0 foreign exit without Geph),
/// else the Psiphon helper (attempt >= 1 path).
/// `gephSteeringAvailable` is the boolean result of the Kotlin
/// availability checks (core supported + profile + stored
/// secret present + pinned profile valid); the secret itself
/// never crosses. Output plan + the launch parameters glue
/// must use (verifyExitLoc / suppressPin / exit override).
pub fn aether_steering_plan_op(input: &str) -> String {
    let m = parse_kv(input);
    let exit = get(&m, "exitCountry").trim().to_ascii_uppercase();
    let protocol = get(&m, "protocol");
    let team_blank = flag(&m, "teamBlank");
    let upstream = flag(&m, "hasUpstreamSocks");
    let attempt = int(&m, "steeringAttempt", 0);
    let nat64 = if upstream {
        String::new()
    } else {
        gool_nat64_country(&exit, protocol, team_blank)
    };
    let not_ir = if upstream || exit != "!IR" {
        String::new()
    } else {
        gool_nat64_country("NL", protocol, team_blank)
    };
    let steerable = protocol != "wg" && get(&m, "transport") != "h2";
    let steer = !upstream && !exit.is_empty() && exit != "IR" && team_blank && steerable;
    let (plan, verify, suppress_pin, exit_override, pin) = if !nat64.is_empty() {
        ("nat64_native", true, true, nat64.clone(), String::new())
    } else if !not_ir.is_empty() {
        (
            "not_ir_nat64_native",
            true,
            true,
            not_ir.clone(),
            String::new(),
        )
    } else if !steer {
        // Direct launch, profile untouched, caller suppressPin.
        (
            "direct",
            false,
            flag(&m, "suppressPin"),
            String::new(),
            String::new(),
        )
    } else if attempt == 0 && (exit.chars().count() == 2 || exit == "!IR") {
        if flag(&m, "gephSteeringAvailable") {
            let pin = if exit == "!IR" {
                "NL".to_string()
            } else {
                exit.clone()
            };
            ("geph_steering", true, flag(&m, "suppressPin"), String::new(), pin)
        } else if exit == "!IR"
            && !gool_nat64_country("NL", protocol, team_blank).is_empty()
        {
            // Reached only when upstream is absent (steer) but
            // the earlier !IR branch was skipped, i.e. never in
            // current code order; kept so the plan stays total
            // and matches the Kotlin branch structure.
            (
                "not_ir_nat64_native",
                true,
                true,
                "NL".into(),
                String::new(),
            )
        } else {
            ("hold_fail_closed", false, false, String::new(), String::new())
        }
    } else if attempt == 0 && (exit == "!IR" || (exit.chars().count() == 2 && exit != "IR")) {
        ("hold_fail_closed", false, false, String::new(), String::new())
    } else {
        // Psiphon helper stage: region is the exit country when
        // Psiphon knows it, else any region.
        let region = if PSIPHON_REGIONS.contains(&exit.as_str()) {
            exit.clone()
        } else {
            String::new()
        };
        (
            "psiphon_helper",
            true,
            flag(&m, "suppressPin"),
            String::new(),
            region,
        )
    };
    kv(&[
        ("plan", plan.into()),
        ("verifyExitLoc", b(verify).into()),
        ("suppressPin", b(suppress_pin).into()),
        ("exitCountryOverride", exit_override),
        // Geph pin country, or Psiphon helper region ("" = any).
        ("helperPin", pin),
        (
            "holdMessage",
            if plan == "hold_fail_closed" {
                "Foreign exit unavailable without Geph steering".into()
            } else {
                String::new()
            },
        ),
        // Helper budgets (ZedVpnService constants): Geph steering
        // awaitReady and the Psiphon handshake deadline.
        ("gephSteeringBudgetMs", "40000".into()),
        ("handshakeTimeoutMs", "40000".into()),
        ("steeredWatchdogMs", "40000".into()),
    ])
}

/// PsiphonRegions.CODES (PsiphonRegions.kt).
pub const PSIPHON_REGIONS: &[&str] = &[
    "AT", "AU", "BE", "BG", "CA", "CH", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB",
    "HR", "HU", "IE", "IN", "IT", "JP", "KR", "LV", "MX", "NL", "NO", "PL", "PT", "RO",
    "RS", "SE", "SG", "SK", "UA", "US",
];

/// AetherHandshakeGate state machine: exactly one launch wins;
/// a stale attempt still consumes the gate. Input carries the
/// gate state, output the next state + whether to launch.
pub fn aether_handshake_gate_op(input: &str) -> String {
    let m = parse_kv(input);
    let launched = flag(&m, "launched");
    let current = flag(&m, "sessionStillCurrent");
    let (launch, next_launched) = match get(&m, "event") {
        "steered" | "fallback" => {
            if launched {
                (false, true)
            } else {
                (current, true)
            }
        }
        _ => (false, launched),
    };
    kv(&[
        ("launch", b(launch).into()),
        ("launched", b(next_launched).into()),
    ])
}

/// Psiphon-helper retry decision (ZedVpnService retryOrFallback):
/// one fresh helper retry at attempt 0 while current, gate not
/// launched and not already retried; otherwise direct fallback
/// through the gate. Currency itself (helper identity, stop
/// mark, userStop, sealed) is computed by Kotlin glue and
/// passed as one boolean, exactly as the Kotlin `current` val.
pub fn aether_helper_retry_op(input: &str) -> String {
    let m = parse_kv(input);
    let current = flag(&m, "current");
    let retry = int(&m, "steeringAttempt", 0) == 0
        && current
        && !flag(&m, "gateLaunched")
        && !flag(&m, "alreadyRetried");
    kv(&[
        (
            "action",
            if retry { "retry_helper" } else { "launch_fallback" }.into(),
        ),
        ("nextSteeringAttempt", if retry { "1" } else { "0" }.into()),
        ("markRetried", b(retry).into()),
    ])
}

/// Geph-steering outcome decision (startGephSteering after
/// awaitReady): loc proof through the helper, then steered
/// launch / !IR NAT64 / Geph full-tunnel fallback / hold.
/// `loc` is the proven exit country ("" = unreadable).
pub fn geph_steering_outcome_op(input: &str) -> String {
    let m = parse_kv(input);
    let ready = flag(&m, "ready");
    let policy = get(&m, "exitPolicy").trim().to_ascii_uppercase();
    let pin = get(&m, "pinCountry").trim().to_ascii_uppercase();
    let loc = get(&m, "loc").trim().to_ascii_uppercase();
    let loc_ok = ready
        && if policy == "!IR" {
            !loc.is_empty() && loc != "IR"
        } else {
            loc == pin
        };
    let current = flag(&m, "current");
    let action = if !current {
        "stop_helper"
    } else if loc_ok {
        "launch_steered"
    } else if policy == "!IR" && flag(&m, "notIrNat64Available") {
        "launch_not_ir_nat64"
    } else if flag(&m, "gephFallbackAvailable") {
        "geph_fallback"
    } else {
        "hold_fail_closed"
    };
    kv(&[
        ("locOk", b(loc_ok).into()),
        ("action", action.into()),
        (
            "holdMessage",
            if action == "hold_fail_closed" {
                "Foreign exit unavailable without Geph fallback".into()
            } else {
                String::new()
            },
        ),
        // Loc proof budget: up to 3 exitLoc reads, 1s apart,
        // only while loc is still unreadable.
        ("locProbeTries", "3".into()),
        ("locProbeDelayMs", "1000".into()),
    ])
}

/// AetherController.exitLocOk decision for one probe read, plus
/// the retry rule: a readable wrong loc fails at once, an
/// unreadable loc retries (3 reads, 1s apart), then fails.
/// Policy: "!IR" = not IR, 2 letters = equal, else always ok
/// (but a null loc still counts as not-ok for that read).
pub fn aether_exit_verify_op(input: &str) -> String {
    let m = parse_kv(input);
    let policy = get(&m, "policy").trim().to_ascii_uppercase();
    let loc = get(&m, "loc").trim().to_ascii_uppercase();
    let attempt = int(&m, "attempt", 1);
    let ok = if loc.is_empty() {
        false
    } else if policy == "!IR" {
        loc != "IR"
    } else if policy.len() == 2 {
        loc == policy
    } else {
        true
    };
    let action = if ok {
        "accept"
    } else if !loc.is_empty() {
        "reject"
    } else if attempt < 3 {
        "probe_again"
    } else {
        "reject"
    };
    kv(&[
        ("ok", b(ok).into()),
        ("action", action.into()),
        ("probeDelayMs", "1000".into()),
        (
            "failMessage",
            "Aether exit country check failed; not connecting with an unverified exit"
                .into(),
        ),
    ])
}

/// TunnelReadiness trace-field parsing decisions: strict loc
/// (2 letters) / colo (3 letters) from one trace body, and
/// exitColo's US-only rule. The TLS probe itself stays Kotlin.
/// Wire: kv header (mode), blank line, raw trace body.
pub fn exit_trace_parse_op(input: &str) -> String {
    let (head, body) = input.split_once("\n\n").unwrap_or(("", input));
    let m = parse_kv(head);
    let mut loc = String::new();
    let mut colo = String::new();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            if k == "loc" {
                loc = v.to_string();
            } else if k == "colo" {
                colo = v.to_string();
            }
        }
    }
    let loc = {
        let u = loc.to_ascii_uppercase();
        if u.len() == 2 && u.chars().all(|c| c.is_ascii_uppercase()) {
            u
        } else {
            String::new()
        }
    };
    let colo = {
        let u = colo.to_ascii_uppercase();
        if u.len() == 3 && u.chars().all(|c| c.is_ascii_uppercase()) {
            u
        } else {
            String::new()
        }
    };
    kv(&[
        ("loc", loc.clone()),
        ("colo", colo.clone()),
        // exitColo: null unless loc is US.
        (
            "exitColo",
            if loc == "US" { colo } else { String::new() },
        ),
        (
            "probeReadable",
            b(flag(&m, "probeSucceeded") && !loc.is_empty()).into(),
        ),
    ])
}

/// AetherController.awaitReady state-plan constants and the
/// trace re-probe decision: state preference applies only for
/// exit US with a known state code; one attempt (3.4.20);
/// unreadable trace re-probes the same tunnel up to 3 reads
/// inside 25s, 2s apart, never restarting for a closed probe.
pub fn aether_readiness_plan_op(input: &str) -> String {
    let m = parse_kv(input);
    let state = get(&m, "usState").trim().to_ascii_uppercase();
    let exit = get(&m, "exitCountry").trim().to_ascii_uppercase();
    let state_applies = exit == "US" && us_state_by_code(&state).is_some();
    let probe_tries = int(&m, "traceProbeTries", 1);
    let elapsed = int(&m, "traceElapsedMs", 0);
    let reprobe = flag(&m, "traceLocUnreadable")
        && probe_tries < 3
        && elapsed < 25_000
        && flag(&m, "active")
        && flag(&m, "sessionCurrent")
        && flag(&m, "processAlive");
    kv(&[
        ("stateApplies", b(state_applies).into()),
        ("state", if state_applies { state } else { String::new() }),
        ("maxAttempts", "1".into()),
        ("verifyTimeoutMs", "8000".into()),
        ("pollDelayMs", "1000".into()),
        ("maxTraceProbes", "3".into()),
        ("traceProbeCapMs", "25000".into()),
        ("traceReprobe", b(reprobe).into()),
        ("traceReprobeDelayMs", "2000".into()),
        ("stateRestartBackoffMs", "1000".into()),
        (
            "budgetExhaustedMessage",
            "Aether could not find a working WARP endpoint".into(),
        ),
    ])
}

/// AetherController.parseEndpoint: learned endpoint from a core
/// log line, only a validated ip:port / [ipv6]:port may pin.
/// Patterns, in order: "selected MASQUE gateway (\S+)",
/// "using cloudflare edge (\S+)"; trailing . , ) ] trimmed.
/// Wire: raw line after the blank line.
pub fn aether_parse_endpoint_op(input: &str) -> String {
    let (_, line) = input.split_once("\n\n").unwrap_or(("", input));
    kv(&[("endpoint", parse_endpoint(line))])
}

fn parse_endpoint(line: &str) -> String {
    for pat in ["selected MASQUE gateway ", "using cloudflare edge "] {
        if let Some(pos) = line.find(pat) {
            let rest = &line[pos + pat.len()..];
            let raw: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
            if raw.is_empty() {
                continue;
            }
            let raw = raw.trim_end_matches(['.', ',', ')', ']']);
            return validate_host_port(raw).unwrap_or_default();
        }
    }
    String::new()
}

fn validate_host_port(raw: &str) -> Option<String> {
    // ^(?:\[([0-9a-fA-F:]+)]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})$
    let (host, port_str) = raw.rsplit_once(':')?;
    if port_str.is_empty()
        || port_str.len() > 5
        || !port_str.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let port: i64 = port_str.parse().ok()?;
    if !(1..=65535).contains(&port) {
        return None;
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        if v6.is_empty()
            || !v6.chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':')
        {
            return None;
        }
    } else {
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() != 4
            || parts.iter().any(|p| {
                p.is_empty()
                    || p.len() > 3
                    || !p.chars().all(|c| c.is_ascii_digit())
                    || p.parse::<i64>().map(|v| v > 255).unwrap_or(true)
            })
        {
            return None;
        }
    }
    Some(raw.to_string())
}

/// AetherController quality probe summary: 10 probes, median is
/// sorted[size/2] (upper median), loss = failures/10 exactly
/// (denominator is the probe count, not attempts made), and no
/// report at all when every probe failed. RTT list rides as
/// `rttsMs=1,2,3`; failures as a count.
pub fn aether_quality_summary_op(input: &str) -> String {
    let m = parse_kv(input);
    let mut rtts: Vec<i64> = get(&m, "rttsMs")
        .split(',')
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();
    rtts.sort_unstable();
    let failures = int(&m, "failures", 0);
    if rtts.is_empty() {
        return kv(&[
            ("report", "0".into()),
            ("lossRatio", String::new()),
            ("medianPingMs", String::new()),
        ]);
    }
    let median = rtts[rtts.len() / 2];
    // Kotlin Double toString for failures/10.0: "0.0", "0.3", "1.0".
    let loss = format!("{:.1}", failures as f64 / 10.0);
    kv(&[
        ("report", "1".into()),
        ("lossRatio", loss),
        ("medianPingMs", median.to_string()),
        ("probes", "10".into()),
        ("probeTimeoutMs", "2000".into()),
        ("probeSpacingMs", "200".into()),
        ("capMs", "30000".into()),
    ])
}

// ---------- US states (UsStates.kt / UsStateExitPolicy) ----------

/// (code, stateName, city, colos) — UsStates.STATES verbatim.
pub const US_STATES: &[(&str, &str, &str, &[&str])] = &[
    ("AK", "Alaska", "Anchorage", &["ANC"]),
    ("AL", "Alabama", "Birmingham", &["BHM"]),
    ("AR", "Arkansas", "Little Rock", &["LIT"]),
    ("AZ", "Arizona", "Phoenix", &["PHX"]),
    ("CA", "California", "Los Angeles", &["LAX", "SFO", "SJC", "SAN"]),
    ("CO", "Colorado", "Denver", &["DEN"]),
    ("FL", "Florida", "Miami", &["MIA", "MCO", "TPA", "JAX"]),
    ("GA", "Georgia", "Atlanta", &["ATL"]),
    ("HI", "Hawaii", "Honolulu", &["HNL"]),
    ("IA", "Iowa", "Des Moines", &["DSM"]),
    ("ID", "Idaho", "Boise", &["BOI"]),
    ("IL", "Illinois", "Chicago", &["ORD"]),
    ("IN", "Indiana", "Indianapolis", &["IND"]),
    ("KS", "Kansas", "Wichita", &["ICT"]),
    ("KY", "Kentucky", "Louisville", &["SDF"]),
    ("LA", "Louisiana", "New Orleans", &["MSY"]),
    ("MA", "Massachusetts", "Boston", &["BOS"]),
    ("MD", "Maryland", "Baltimore", &["BWI"]),
    ("MI", "Michigan", "Detroit", &["DTW"]),
    ("MN", "Minnesota", "Minneapolis", &["MSP"]),
    ("MO", "Missouri", "Kansas City", &["MCI", "STL"]),
    ("MS", "Mississippi", "Jackson", &["JAN"]),
    ("NC", "North Carolina", "Charlotte", &["CLT"]),
    ("NE", "Nebraska", "Omaha", &["OMA"]),
    ("NJ", "New Jersey", "Newark", &["EWR"]),
    ("NM", "New Mexico", "Albuquerque", &["ABQ"]),
    ("NV", "Nevada", "Las Vegas", &["LAS", "RNO"]),
    ("NY", "New York", "New York", &["JFK", "LGA"]),
    ("OH", "Ohio", "Columbus", &["CMH"]),
    ("OK", "Oklahoma", "Oklahoma City", &["OKC", "TUL"]),
    ("OR", "Oregon", "Portland", &["PDX"]),
    ("PA", "Pennsylvania", "Philadelphia", &["PHL", "PIT"]),
    ("SC", "South Carolina", "Charleston", &["CHS"]),
    ("TN", "Tennessee", "Nashville", &["BNA", "MEM"]),
    ("TX", "Texas", "Dallas", &["DFW", "IAH", "AUS", "HOU"]),
    ("UT", "Utah", "Salt Lake City", &["SLC"]),
    ("VA", "Virginia", "Ashburn", &["IAD", "DCA", "RIC"]),
    ("WA", "Washington", "Seattle", &["SEA"]),
    ("WI", "Wisconsin", "Milwaukee", &["MKE"]),
];

/// UsStates.COLO_CITY verbatim (city per colo, for labels).
pub const COLO_CITY: &[(&str, &str)] = &[
    ("ANC", "Anchorage"), ("BHM", "Birmingham"), ("LIT", "Little Rock"),
    ("PHX", "Phoenix"), ("LAX", "Los Angeles"), ("SFO", "San Francisco"),
    ("SJC", "San Jose"), ("SAN", "San Diego"), ("DEN", "Denver"),
    ("MIA", "Miami"), ("MCO", "Orlando"), ("TPA", "Tampa"),
    ("JAX", "Jacksonville"), ("ATL", "Atlanta"), ("HNL", "Honolulu"),
    ("DSM", "Des Moines"), ("BOI", "Boise"), ("ORD", "Chicago"),
    ("IND", "Indianapolis"), ("ICT", "Wichita"), ("SDF", "Louisville"),
    ("MSY", "New Orleans"), ("BOS", "Boston"), ("BWI", "Baltimore"),
    ("DTW", "Detroit"), ("MSP", "Minneapolis"), ("MCI", "Kansas City"),
    ("STL", "St. Louis"), ("JAN", "Jackson"), ("CLT", "Charlotte"),
    ("OMA", "Omaha"), ("EWR", "Newark"), ("ABQ", "Albuquerque"),
    ("LAS", "Las Vegas"), ("RNO", "Reno"), ("JFK", "New York"),
    ("LGA", "New York"), ("CMH", "Columbus"), ("OKC", "Oklahoma City"),
    ("TUL", "Tulsa"), ("PDX", "Portland"), ("PHL", "Philadelphia"),
    ("PIT", "Pittsburgh"), ("CHS", "Charleston"), ("BNA", "Nashville"),
    ("MEM", "Memphis"), ("DFW", "Dallas"), ("IAH", "Houston"),
    ("AUS", "Austin"), ("HOU", "Houston"), ("SLC", "Salt Lake City"),
    ("IAD", "Ashburn"), ("DCA", "Washington"), ("RIC", "Richmond"),
    ("SEA", "Seattle"), ("MKE", "Milwaukee"),
];

fn us_state_by_code(code: &str) -> Option<&'static (&'static str, &'static str, &'static str, &'static [&'static str])> {
    let c = code.trim();
    US_STATES.iter().find(|s| s.0.eq_ignore_ascii_case(c))
}

fn colo_in_state(state_code: &str, colo: &str) -> bool {
    let Some(state) = us_state_by_code(state_code) else {
        return false;
    };
    let c = colo.trim().to_ascii_uppercase();
    !c.is_empty() && state.3.contains(&c.as_str())
}

fn colo_label(colo: &str) -> String {
    let c = colo.trim().to_ascii_uppercase();
    if c.is_empty() {
        return "?".to_string();
    }
    let Some((_, city)) = COLO_CITY.iter().find(|(k, _)| *k == c) else {
        return c;
    };
    match US_STATES.iter().find(|s| s.3.contains(&c.as_str())) {
        Some(state) => format!("{city} — {} ({c})", state.1),
        None => format!("{city} ({c})"),
    }
}

/// UsStates lookups + UsStateExitPolicy.decide, with the
/// controller's handling of each decision (accept / reject /
/// retry / probe-again-then-fail) as an action for glue.
/// Defaults match Kotlin: maxAttempts=3, strict=false; the
/// controller passes maxAttempts=1 (3.4.20).
pub fn us_state_exit_policy_op(input: &str) -> String {
    let m = parse_kv(input);
    let state_code = get(&m, "stateCode");
    let loc = get(&m, "loc").trim().to_ascii_uppercase();
    let colo = get(&m, "colo");
    let attempt = int(&m, "attempt", 1);
    let other_us_seen = int(&m, "otherUsSeen", 0);
    let max_attempts = int(&m, "maxAttempts", 3);
    let strict = flag(&m, "strict");
    let decision = if loc.is_empty() {
        "PROBE_AGAIN"
    } else if loc != "US" {
        "REJECT_NON_US"
    } else if colo_in_state(state_code, colo) {
        "ACCEPT_MATCH"
    } else if strict {
        if attempt >= max_attempts {
            "REJECT_STATE_STRICT"
        } else {
            "RETRY_STATE"
        }
    } else if other_us_seen >= 1 || attempt >= max_attempts {
        "ACCEPT_OTHER_US"
    } else {
        "RETRY_STATE"
    };
    let wanted = us_state_by_code(state_code);
    let wanted_name = wanted
        .map(|s| format!("{} — {}", s.2, s.1))
        .unwrap_or_default();
    let (action, message) = match decision {
        "ACCEPT_MATCH" | "ACCEPT_OTHER_US" => ("accept", String::new()),
        "REJECT_NON_US" => (
            "reject",
            format!(
                "Aether exit is {loc}, not US; not connecting with a non-US exit"
            ),
        ),
        "REJECT_STATE_STRICT" => (
            "reject",
            format!(
                "US state {wanted_name} ({}) not reached; actual exit {}; \
                 strict state is on, not connecting to another state",
                state_code.trim().to_ascii_uppercase(),
                colo_label(colo)
            ),
        ),
        "RETRY_STATE" => ("retry", String::new()),
        _ => {
            // PROBE_AGAIN in the controller: bounded restart,
            // then fail closed unverified.
            if attempt < max_attempts {
                ("retry", String::new())
            } else {
                (
                    "reject",
                    "Aether exit could not be verified; not connecting \
                     with an unverified exit"
                        .to_string(),
                )
            }
        }
    };
    kv(&[
        ("decision", decision.into()),
        ("action", action.into()),
        ("message", message),
        ("coloLabel", colo_label(colo)),
        ("coloInState", b(colo_in_state(state_code, colo)).into()),
        ("wantedName", wanted_name),
        (
            "stateKnown",
            b(wanted.is_some()).into(),
        ),
    ])
}

// ---------- Psiphon protocol selection (PsiphonProfile.kt) ----------

/// PsiphonConfigBuilder protocol lists. brain.rs psiphon_config
/// already emits these into the config JSON; this op exposes
/// the *selection decision* itself (mode normalization, which
/// list wins, CDN fronting on/off, tactics, upstream QUIC
/// stripping) so glue and tests can pin it without building a
/// config. Helper list = obfuscated/fronted only, never plain
/// SSH (3.4.15).
pub const PSIPHON_CDN_PROTOCOLS: &[&str] = &["FRONTED-MEEK-CDN-OSSH"];
pub const PSIPHON_NON_INPROXY_PROTOCOLS: &[&str] = &[
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "QUIC-OSSH",
    "SHADOWSOCKS-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
];
pub const PSIPHON_HELPER_PROTOCOLS: &[&str] = &[
    "OSSH",
    "TLS-OSSH",
    "QUIC-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "SHADOWSOCKS-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
];

pub fn psiphon_protocol_selection_op(input: &str) -> String {
    let m = parse_kv(input);
    // mode(raw): trim, exact cdn/direct, else auto.
    let mode = match get(&m, "mode").trim() {
        "cdn" => "cdn",
        "direct" => "direct",
        _ => "auto",
    };
    let limited: Vec<String> = get(&m, "limitProtocols")
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let has_limit = flag(&m, "hasLimitProtocols");
    let protocols: Vec<String> = if has_limit {
        limited
    } else if mode == "cdn" {
        PSIPHON_CDN_PROTOCOLS.iter().map(|s| s.to_string()).collect()
    } else {
        PSIPHON_NON_INPROXY_PROTOCOLS
            .iter()
            .map(|s| s.to_string())
            .collect()
    };
    // withUpstreamProxy: QUIC protocols cannot ride a SOCKS
    // upstream; the rest keep their order. An empty filtered
    // list omits LimitTunnelProtocols entirely in Kotlin.
    let upstream_protocols: Vec<&String> = protocols
        .iter()
        .filter(|p| !p.contains("QUIC"))
        .collect();
    let lost: Vec<&String> = protocols
        .iter()
        .filter(|p| p.contains("QUIC"))
        .collect();
    // protocolsLostToUpstreamProxy ignores any explicit limit
    // and looks only at the mode list (Kotlin, verbatim).
    let mode_list: &[&str] = if mode == "cdn" {
        PSIPHON_CDN_PROTOCOLS
    } else {
        PSIPHON_NON_INPROXY_PROTOCOLS
    };
    let lost_by_mode: Vec<&&str> = mode_list
        .iter()
        .filter(|p| p.contains("QUIC"))
        .collect();
    kv(&[
        ("mode", mode.into()),
        ("protocols", protocols.join(",")),
        // Tactics are off in every branch (3.4.12).
        ("disableTactics", "1".into()),
        // CDN fronting scan only in explicit CDN mode (3.4.14),
        // even when an explicit protocol limit wins the list.
        ("cdnFronting", b(mode == "cdn").into()),
        (
            "upstreamProtocols",
            upstream_protocols
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(","),
        ),
        (
            "upstreamOmitsLimit",
            b(upstream_protocols.is_empty()).into(),
        ),
        (
            "protocolsLostToUpstream",
            lost.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","),
        ),
        (
            "protocolsLostByMode",
            lost_by_mode
                .iter()
                .map(|s| **s)
                .collect::<Vec<_>>()
                .join(","),
        ),
        (
            "helperProtocols",
            PSIPHON_HELPER_PROTOCOLS.join(","),
        ),
        // Egress region: trimmed/uppercased, omitted when empty.
        (
            "egressRegion",
            get(&m, "country").trim().to_ascii_uppercase(),
        ),
        // Helper profile the service builds: MODE_DIRECT,
        // 8 workers, 1 tunnel, helper protocols.
        ("helperMode", "direct".into()),
        ("helperWorkers", "8".into()),
        ("helperTunnels", "1".into()),
    ])
}

/// PsiphonConfigBuilder ipCandidates / sniCandidates:
/// split on space/tab/newline/CR/comma/semicolon, validate,
/// distinct keeping first occurrence. Wire: raw text after the
/// blank line; header picks `kind=ip|sni`.
pub fn psiphon_candidates_op(input: &str) -> String {
    let (head, raw) = input.split_once("\n\n").unwrap_or(("", input));
    let m = parse_kv(head);
    let mut out: Vec<String> = Vec::new();
    for part in raw.split([' ', '\t', '\n', '\r', ',', ';']) {
        let cand = if get(&m, "kind") == "sni" {
            normalize_hostname(part)
        } else {
            let t = part.trim();
            if is_ipv4(t) || is_ipv4_cidr(t) {
                t.to_string()
            } else {
                String::new()
            }
        };
        if !cand.is_empty() && !out.contains(&cand) {
            out.push(cand);
        }
    }
    kv(&[("candidates", out.join(" "))])
}

// Kotlin Char.isDigit()/toIntOrNull accept Unicode decimal digits
// (e.g. Arabic-Indic), so the mirror folds them via to_digit(10).
fn unicode_digit_value(s: &str) -> Option<i64> {
    let mut v: i64 = 0;
    for c in s.chars() {
        v = v.checked_mul(10)?.checked_add(c.to_digit(10)? as i64)?;
    }
    Some(v)
}
fn is_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().count() <= 3
                && unicode_digit_value(p).map(|v| v <= 255).unwrap_or(false)
        })
}

fn is_ipv4_cidr(value: &str) -> bool {
    let parts: Vec<&str> = value.split('/').collect();
    parts.len() == 2
        && is_ipv4(parts[0])
        && !parts[1].is_empty()
        && unicode_digit_value(parts[1]).map(|v| v <= 32).unwrap_or(false)
}

fn normalize_hostname(raw: &str) -> String {
    let mut v = raw.trim().to_lowercase();
    for prefix in ["https://", "http://"] {
        if let Some(rest) = v.strip_prefix(prefix) {
            v = rest.to_string();
        }
    }
    let v = v.split('/').next().unwrap_or("").trim_matches('.');
    if v.is_empty() || !v.contains('.') {
        return String::new();
    }
    if v.chars()
        .any(|c| (c as u32) > 127 || !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    {
        return String::new();
    }
    v.to_string()
}

// ---------- Geph decisions (GephProfile.kt / GephController.kt) ----------

/// GephProfile exitLabel / exitConstraint kind / isValid, and
/// GephExit.isFree / GephAccount.isPlus. Only blank-ness of the
/// secret crosses; the label never contains it. allowDirect is
/// always written false by the builder, whatever the profile
/// says.
pub fn geph_profile_decision_op(input: &str) -> String {
    let m = parse_kv(input);
    let hostname = get(&m, "exitHostname");
    let country = get(&m, "exitCountry");
    let city = get(&m, "exitCity");
    // exitLabel checks isNotBlank but prints the raw values
    // (country uppercased, hostname/city as stored).
    let label = if !hostname.trim().is_empty() {
        hostname.to_string()
    } else if !country.trim().is_empty() && !city.trim().is_empty() {
        format!("{} · {}", country.to_uppercase(), city)
    } else if !country.trim().is_empty() {
        country.to_uppercase()
    } else {
        "Auto".to_string()
    };
    // exitConstraint trims, country uppercased, city as-is.
    let (constraint_kind, constraint_country, constraint_city, constraint_host) =
        if !hostname.trim().is_empty() {
            (
                "hostname",
                String::new(),
                String::new(),
                hostname.trim().to_string(),
            )
        } else if !country.trim().is_empty() && !city.trim().is_empty() {
            (
                "country_city",
                country.trim().to_ascii_uppercase(),
                city.trim().to_string(),
                String::new(),
            )
        } else if !country.trim().is_empty() {
            (
                "country",
                country.trim().to_ascii_uppercase(),
                String::new(),
                String::new(),
            )
        } else {
            ("auto", String::new(), String::new(), String::new())
        };
    let levels: Vec<&str> = get(&m, "allowedLevels")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    kv(&[
        ("isValid", b(flag(&m, "secretPresent")).into()),
        ("exitLabel", label),
        ("constraintKind", constraint_kind.into()),
        ("constraintCountry", constraint_country),
        ("constraintCity", constraint_city),
        ("constraintHostname", constraint_host),
        ("allowDirectWritten", "0".into()),
        (
            "isFree",
            b(levels.iter().any(|l| l.eq_ignore_ascii_case("free"))).into(),
        ),
        (
            "isPlus",
            b(int(&m, "plusExpiresUnix", 0) > 0).into(),
        ),
        // Redacted toString shape (never the secret).
        (
            "redactedProfile",
            format!(
                "GephProfile(secret=<redacted>, exit={}, allowDirect={})",
                // label recomputed above is moved; rebuild cheaply
                if !hostname.trim().is_empty() {
                    hostname.to_string()
                } else if !country.trim().is_empty() && !city.trim().is_empty() {
                    format!("{} · {}", country.to_uppercase(), city)
                } else if !country.trim().is_empty() {
                    country.to_uppercase()
                } else {
                    "Auto".to_string()
                },
                if flag(&m, "allowDirect") {
                    "true"
                } else {
                    "false"
                }
            ),
        ),
    ])
}

/// GephController.awaitReady loop step: ready only when the
/// control socket says Connected AND a traffic probe passes;
/// stopping/dead process fails at once; budget expiry becomes
/// Failure.Timeout only when no earlier failure and not
/// stopping. One step per call; sleeping/polling stays glue.
/// Budgets: 90s ready, 6s probe, 1.5s poll.
pub fn geph_readiness_step_op(input: &str) -> String {
    let m = parse_kv(input);
    let stopping = flag(&m, "stopping");
    let running = flag(&m, "running");
    let connected = get(&m, "connState") == "Connected";
    let tries = int(&m, "probeTries", 0);
    let (action, next_tries, failure) = if stopping || !running {
        ("fail", tries, String::new())
    } else if connected && flag(&m, "probeOk") {
        ("ready", tries, String::new())
    } else if flag(&m, "budgetExpired") {
        (
            "fail",
            if connected { tries + 1 } else { tries },
            if !flag(&m, "hasFailure") && !stopping {
                "Timeout".to_string()
            } else {
                String::new()
            },
        )
    } else if connected {
        ("probe_again", tries + 1, String::new())
    } else {
        ("poll", tries, String::new())
    };
    kv(&[
        ("action", action.into()),
        ("probeTries", next_tries.to_string()),
        // "tunnel carries nothing yet" log every 3rd failed probe.
        (
            "logProbeFailure",
            b(action == "probe_again" && next_tries % 3 == 0).into(),
        ),
        ("setFailure", failure),
        ("readyBudgetMs", "90000".into()),
        ("probeTimeoutMs", "6000".into()),
        ("pollMs", "1500".into()),
        ("controlBudgetMs", "30000".into()),
        ("rpcTimeoutMs", "30000".into()),
        ("stopRpcTimeoutMs", "2000".into()),
    ])
}

/// GephController start decision: invalid profile fails before
/// anything opens; missing/non-executable core is Failure.
/// Missing; dry-run query engine opens no listeners and needs
/// no secret; SOCKS auth env only for a real tunnel listener.
/// The secret/config file/process stay Kotlin glue.
pub fn geph_start_decision_op(input: &str) -> String {
    let m = parse_kv(input);
    let dry = flag(&m, "dryRun");
    let (action, failure, failure_text) = if !dry && !flag(&m, "secretPresent") {
        (
            "refuse",
            "InvalidSecret",
            "no Geph account secret in the profile",
        )
    } else if !flag(&m, "binaryPresent") || !flag(&m, "binaryExecutable") {
        ("refuse", "Missing", "")
    } else {
        ("start", "", "")
    };
    kv(&[
        ("action", action.into()),
        ("failure", failure.into()),
        ("failureText", failure_text.into()),
        (
            "stem",
            if dry {
                "query".into()
            } else {
                let s = get(&m, "stem");
                if s.is_empty() { "tunnel".into() } else { s.into() }
            },
        ),
        (
            "needsLocalProxyAuth",
            b(!dry && int(&m, "socksPort", 0) > 0).into(),
        ),
        // Geph dials direct only: no upstream, never Over Aether,
        // never a chain inner/carrier (controller contract).
        ("dialMode", "direct_only".into()),
    ])
}

/// GephController.controlRpc reply-unwrap decision, on fields
/// Kotlin extracts from the JSON (JSON parsing stays glue):
/// error object wins, then missing result, then single-key
/// Ok/Err unwrap, else the raw result. Error messages are
/// secret-scrubbed by glue before display.
pub fn geph_rpc_unwrap_op(input: &str) -> String {
    let m = parse_kv(input);
    let (action, message) = if flag(&m, "hasError") {
        let msg = get(&m, "errorMessage");
        (
            "throw",
            if msg.is_empty() {
                "Geph RPC error".to_string()
            } else {
                msg.to_string()
            },
        )
    } else if !flag(&m, "hasResult") {
        ("throw", "Geph RPC reply had no result".to_string())
    } else if int(&m, "resultKeyCount", 0) == 1 && flag(&m, "resultHasOk") {
        ("return_ok", String::new())
    } else if int(&m, "resultKeyCount", 0) == 1 && flag(&m, "resultHasErr") {
        let msg = get(&m, "errMessage");
        (
            "throw",
            if msg.is_empty() {
                "Geph RPC error".to_string()
            } else {
                msg.to_string()
            },
        )
    } else {
        ("return_result", String::new())
    };
    kv(&[("action", action.into()), ("message", message)])
}

/// GephController.validateSecret / registerFreeAccount poll
/// decisions. The pasted/registered secret never crosses:
/// blank-ness and broker outcomes are booleans from glue.
pub fn geph_secret_check_op(input: &str) -> String {
    let m = parse_kv(input);
    let result = if !flag(&m, "secretPresent") {
        // Blank secret is WrongSecret without starting the core.
        "wrong_secret"
    } else if !flag(&m, "queryEngineReady") {
        "unreachable_core_did_not_start"
    } else if flag(&m, "brokerError") {
        "unreachable_broker"
    } else if flag(&m, "accountParsed") {
        "valid"
    } else {
        // Null account = broker does not know that secret.
        "wrong_secret"
    };
    // Registration poll: progress 0..1, a non-blank secret that
    // is not the string "null" completes; dead core or budget
    // expiry fails; poll every 2s, budget 15 minutes.
    let registered = flag(&m, "registeredSecretPresent")
        && get(&m, "registeredSecretKind") != "null_literal";
    let reg_action = if registered {
        "registered"
    } else if !flag(&m, "running") || flag(&m, "budgetExpired") {
        "fail"
    } else {
        "poll_again"
    };
    kv(&[
        ("result", result.into()),
        (
            "unreachableReason",
            if result == "unreachable_core_did_not_start" {
                "Geph core did not start".into()
            } else {
                String::new()
            },
        ),
        ("registrationAction", reg_action.into()),
        ("registrationPollMs", "2000".into()),
        ("registrationBudgetMs", "900000".into()),
    ])
}

/// GephConfigBuilder.parseNetStatus ordering decision on rows
/// Kotlin extracts: sort by country, then city, then load
/// (stable). Rows: `hostname|country|city|load`. Rows without a
/// descriptor object are dropped by glue before this, exactly
/// like mapNotNull in Kotlin.
pub fn geph_exit_sort_op(input: &str) -> String {
    let mut exits = rows(input);
    exits.sort_by(|a, b| {
        field(a, 1)
            .cmp(field(b, 1))
            .then_with(|| field(a, 2).cmp(field(b, 2)))
            .then_with(|| {
                let la: f64 = field(a, 3).parse().unwrap_or(0.0);
                let lb: f64 = field(b, 3).parse().unwrap_or(0.0);
                la.partial_cmp(&lb).unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    kv(&[(
        "hostnames",
        exits
            .iter()
            .map(|r| field(r, 0))
            .collect::<Vec<_>>()
            .join(","),
    )])
}

// ---------- fallback chains (AutoFallback.kt / ChainFallback.kt) ----------

/// AutoFallback.next: Aether -> Psiphon chain -> Geph -> give
/// up, fail-closed, never direct. Geph stage needs a profile
/// AND the kill-switch holding TUN; any established session,
/// user stop, or disabled fallback gives up at once.
pub fn auto_fallback_op(input: &str) -> String {
    let m = parse_kv(input);
    let geph_ok = flag(&m, "gephProfileAvailable") && flag(&m, "killSwitchHolding");
    let next = if !flag(&m, "autoFallbackEnabled")
        || flag(&m, "userStopped")
        || flag(&m, "establishedOnce")
    {
        "GIVE_UP"
    } else {
        match get(&m, "current") {
            "AETHER" => {
                if flag(&m, "psiphonPairingAvailable") {
                    "PSIPHON_CHAIN"
                } else if geph_ok {
                    "GEPH"
                } else {
                    "GIVE_UP"
                }
            }
            "PSIPHON_CHAIN" => {
                if geph_ok {
                    "GEPH"
                } else {
                    "GIVE_UP"
                }
            }
            _ => "GIVE_UP",
        }
    };
    kv(&[("next", next.into())])
}

/// ChainFallback.decide: exactly one escalation, all seven
/// conditions required, else surface the original error.
pub fn chain_fallback_op(input: &str) -> String {
    let m = parse_kv(input);
    let escalate = flag(&m, "userEnabledChainFallback")
        && !flag(&m, "explicitCrossChainProfile")
        && !flag(&m, "alreadyEscalated")
        && !flag(&m, "userStopped")
        && flag(&m, "sessionCurrent")
        && !flag(&m, "establishedOnce")
        && flag(&m, "pairingAvailable");
    kv(&[(
        "decision",
        if escalate {
            "ESCALATE".into()
        } else {
            "SURFACE_ERROR".into()
        },
    )])
}

/// TunnelReadiness.verify retry plan: attempts with 700ms
/// between, first success wins; probe host/port defaults and
/// the SOCKS5 greeting/auth decision (credentials present =
/// offer no-auth + user/pass, server picks; auth reply must be
/// success). Socket work and credentials stay Kotlin glue.
pub fn tunnel_readiness_plan_op(input: &str) -> String {
    let m = parse_kv(input);
    let attempts = int(&m, "attempts", 1);
    let attempt = int(&m, "attempt", 1);
    let action = if flag(&m, "probeOk") {
        "ready"
    } else if attempt < attempts {
        "retry"
    } else {
        "fail"
    };
    let greeting = get(&m, "greetingMethod");
    let socks_action = match greeting {
        "none" => "connect",
        "userpass" => {
            if flag(&m, "credentialsPresent") {
                "auth_then_connect"
            } else {
                "fail"
            }
        }
        _ => "fail",
    };
    kv(&[
        ("action", action.into()),
        ("retryDelayMs", "700".into()),
        ("probeHost", "cp.cloudflare.com".into()),
        ("probePort", "80".into()),
        ("defaultTimeoutMs", "30000".into()),
        ("traceHost", "www.cloudflare.com".into()),
        ("tracePort", "443".into()),
        ("traceTimeoutMs", "10000".into()),
        ("socksConnectTimeoutMs", "5000".into()),
        (
            "socksMethodsOffered",
            if flag(&m, "credentialsPresent") {
                "none,userpass".into()
            } else {
                "none".into()
            },
        ),
        ("socksAction", socks_action.into()),
        (
            "authAccepted",
            b(int(&m, "authReplyStatus", -1) == 0).into(),
        ),
        (
            "connectAccepted",
            b(int(&m, "connectReplyStatus", -1) == 0).into(),
        ),
    ])
}

// =====================================================================
// Tests. Expected values are the Kotlin bodies' outputs worked
// by hand from the cited sources (no phone/core involved).
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn val(out: &str, key: &str) -> String {
        parse_kv(out).get(key).cloned().unwrap_or_default()
    }

    #[test]
    fn rate_and_bytes_ui() {
        assert_eq!(format_rate(0), ("0".into(), "B/s"));
        assert_eq!(format_rate(-5), ("0".into(), "B/s"));
        assert_eq!(format_rate(512), ("512".into(), "B/s"));
        assert_eq!(format_rate(1536), ("1.5".into(), "KB/s"));
        // 10240 = 10.0 KB exactly: not < 10, so truncated int.
        assert_eq!(format_rate(10_240), ("10".into(), "KB/s"));
        // 10239 = 9.999 KB -> %.1f half-up -> 10.0
        assert_eq!(format_rate(10_239), ("10.0".into(), "KB/s"));
        assert_eq!(format_rate(1_048_576), ("1.0".into(), "MB/s"));
        assert_eq!(format_rate(1_073_741_824), ("1.00".into(), "GB/s"));
        assert_eq!(format_bytes_ui(0), "0 B");
        assert_eq!(format_bytes_ui(-1), "0 B");
        assert_eq!(format_bytes_ui(1023), "1023 B");
        assert_eq!(format_bytes_ui(1536), "1.5 KB");
        assert_eq!(format_bytes_ui(5_242_880), "5.0 MB");
        assert_eq!(format_bytes_ui(2_147_483_648), "2.00 GB");
        // Half-up tie: 2.25 KB exactly (2304 bytes) -> 2.3, where
        // Rust {:.1} would give 2.2.
        assert_eq!(format_bytes_ui(2304), "2.3 KB");
    }

    #[test]
    fn bytes_assets_truncates() {
        assert_eq!(format_bytes_assets_op("bytes=512"), "512 B");
        assert_eq!(format_bytes_assets_op("bytes=-5"), "-5 B");
        assert_eq!(format_bytes_assets_op("bytes=1024"), "1.0 KB");
        // 1.99 KB truncates to 1.9, never rounds to 2.0.
        assert_eq!(format_bytes_assets_op("bytes=2037"), "1.9 KB");
        assert_eq!(
            format_bytes_assets_op("bytes=1073741824"),
            "1.0 GB"
        );
        // Cap at GB: 2 TB stays GB.
        assert_eq!(
            format_bytes_assets_op("bytes=2199023255552"),
            "2048.0 GB"
        );
    }

    #[test]
    fn elapsed_variants() {
        assert_eq!(format_elapsed(0), "00:00");
        assert_eq!(format_elapsed(61), "01:01");
        assert_eq!(format_elapsed(3661), "1:01:01");
        assert_eq!(format_elapsed(360_000), "100:00:00");
        assert_eq!(format_elapsed(-61), "-1:-1");
        assert_eq!(format_elapsed_noir_op("seconds=61"), "00:01:01");
        assert_eq!(format_elapsed_noir_op("seconds=-5"), "00:00:00");
        assert_eq!(format_duration_scan_op("ms=303000"), "5:03");
        assert_eq!(format_duration_scan_op("ms=3723000"), "1:02:03");
        assert_eq!(format_duration_scan_op("ms=-1000"), "0:00");
        assert_eq!(format_duration_monitor_op("ms=3000"), "3s");
        assert_eq!(format_duration_monitor_op("ms=123000"), "2m 3s");
        assert_eq!(format_duration_monitor_op("ms=3723000"), "1h 2m");
        assert_eq!(format_duration_monitor_op("ms=-61000"), "-1s");
        assert_eq!(format_one_decimal_op("value=1.25"), "1.3");
        assert_eq!(format_one_decimal_op("value=-1.5"), "-1.-5");
        assert_eq!(format_one_decimal_op("value=0.04"), "0.0");
    }

    #[test]
    fn wired_3436_differential_corpus() {
        // 3.4.36 wired ops vs deleted Kotlin bodies.
        // auto_select_id: null/empty/sub scopes, check kinds.
        let out = auto_select_id_op("scopeKind=all\ncheckId=auto:all");
        assert_eq!(val(&out, "id"), "auto:all");
        assert_eq!(val(&out, "subscriptionKind"), "all");
        let out = auto_select_id_op("scopeKind=manual\ncheckId=auto:manual");
        assert_eq!(val(&out, "id"), "auto:manual");
        assert_eq!(val(&out, "isAuto"), "1");
        // "auto:sub:" alone: isAuto false, subscriptionOf gives "".
        let out = auto_select_id_op("scopeKind=sub\nsubscriptionId=\ncheckId=auto:sub:");
        assert_eq!(val(&out, "isAuto"), "0");
        assert_eq!(val(&out, "subscriptionKind"), "sub");
        assert_eq!(val(&out, "subscriptionId"), "");
        let out = auto_select_id_op("scopeKind=سلام\ncheckId=\u{1f600}");
        assert_eq!(val(&out, "id"), "auto:all");
        assert_eq!(val(&out, "subscriptionKind"), "error");
        // log_watchers: attach/detach counts and notify, detach at 0.
        let out = log_watchers_op("event=attach\nwatchers=1");
        assert_eq!(val(&out, "watchers"), "2");
        assert_eq!(val(&out, "notify"), "");
        let out = log_watchers_op("event=detach\nwatchers=1");
        assert_eq!(val(&out, "watchers"), "0");
        assert_eq!(val(&out, "notify"), "inactive");
        let out = log_watchers_op("event=detach\nwatchers=0");
        assert_eq!(val(&out, "watchers"), "0");
        assert_eq!(val(&out, "notify"), "inactive");
        let out = log_watchers_op("event=خراب\nwatchers=abc");
        assert_eq!(val(&out, "watchers"), "0");
        // log_recent_plan boundaries.
        assert_eq!(val(&log_recent_plan_op("size=0\ncount=5"), "startIndex"), "0");
        assert_eq!(val(&log_recent_plan_op("size=5\ncount=99"), "take"), "5");
        assert_eq!(val(&log_recent_plan_op("size=5\ncount=-1"), "take"), "0");
        // auto_fallback full stage/flag matrix spot checks.
        let fb = |cur: &str, en: u8, stop: u8, est: u8, pair: u8, geph: u8, ks: u8| {
            val(&auto_fallback_op(&format!(
                "current={cur}\nautoFallbackEnabled={en}\nuserStopped={stop}\nestablishedOnce={est}\npsiphonPairingAvailable={pair}\ngephProfileAvailable={geph}\nkillSwitchHolding={ks}"
            )), "next").to_string()
        };
        assert_eq!(fb("AETHER", 1, 0, 0, 1, 0, 0), "PSIPHON_CHAIN");
        assert_eq!(fb("AETHER", 1, 0, 0, 0, 1, 1), "GEPH");
        assert_eq!(fb("AETHER", 1, 0, 0, 0, 1, 0), "GIVE_UP");
        assert_eq!(fb("PSIPHON_CHAIN", 1, 0, 0, 0, 1, 1), "GEPH");
        assert_eq!(fb("GEPH", 1, 0, 0, 1, 1, 1), "GIVE_UP");
        assert_eq!(fb("AETHER", 0, 0, 0, 1, 1, 1), "GIVE_UP");
        assert_eq!(fb("AETHER", 1, 1, 0, 1, 1, 1), "GIVE_UP");
        assert_eq!(fb("AETHER", 1, 0, 1, 1, 1, 1), "GIVE_UP");
        assert_eq!(fb("خراب", 1, 0, 0, 1, 1, 1), "GIVE_UP");
        // chain_fallback: only the all-true row escalates.
        let cf = |bits: [u8; 7]| {
            val(&chain_fallback_op(&format!(
                "userEnabledChainFallback={}\nexplicitCrossChainProfile={}\nalreadyEscalated={}\nuserStopped={}\nsessionCurrent={}\nestablishedOnce={}\npairingAvailable={}",
                bits[0], bits[1], bits[2], bits[3], bits[4], bits[5], bits[6]
            )), "decision").to_string()
        };
        assert_eq!(cf([1, 0, 0, 0, 1, 0, 1]), "ESCALATE");
        for i in 0..7 {
            let mut bits = [1u8, 0, 0, 0, 1, 0, 1];
            bits[i] = 1 - bits[i];
            assert_eq!(cf(bits), "SURFACE_ERROR", "bit {i}");
        }
    }

    #[test]
    fn wired_3435_differential_corpus() {
        // 3.4.35: ops wired Rust-first from Kotlin, boundary corpus
        // against the deleted Kotlin bodies' documented semantics.
        for (bps, v, u) in [
            (-1i64, "0", "B/s"), (0, "0", "B/s"), (1023, "1023", "B/s"),
            (1024, "1.0", "KB/s"), (10240, "10", "KB/s"),
            (1_048_575, "1023", "KB/s"), (1_048_576, "1.0", "MB/s"),
            (1_073_741_823, "1024.0", "MB/s"), (1_073_741_824, "1.00", "GB/s"),
        ] {
            assert_eq!(format_rate(bps), (v.into(), u), "bps={bps}");
        }
        assert_eq!(format_bytes_ui(1024), "1.0 KB");
        assert_eq!(format_bytes_assets_op("bytes=-5"), "-5 B");
        assert_eq!(format_bytes_assets_op("bytes=1023"), "1023 B");
        assert_eq!(format_elapsed_noir_op("seconds=360000"), "100:00:00");
        assert_eq!(format_duration_scan_op("ms=0"), "0:00");
        assert_eq!(format_duration_monitor_op("ms=0"), "0s");
        assert_eq!(format_one_decimal_op("value=-0.25"), "0.-2");
        assert_eq!(format_one_decimal_op("value=abc"), "0.0");
        assert_eq!(format_one_decimal_op(""), "0.0");
        // Malformed / unknown / unicode input never panics.
        assert_eq!(format_rate_op("bytesPerSecond=سلام"), "value=0\nunit=B/s");
        assert_eq!(format_bytes_ui_op("bytes=99999999999999999999"), "0 B");
        let ago = updated_ago_op("nowMs=\u{1f600}\nlastUpdatedMs=-1");
        assert_eq!(val(&ago, "kind"), "none");
    }

    #[test]
    fn speed_and_count_and_ago() {
        let out = format_speed_op("mbps=9.999\nbytes=1500000\ncount=1234567");
        assert_eq!(val(&out, "mbpsLabel"), "10.00");
        assert_eq!(val(&out, "sizeLabel"), "1 MB");
        assert_eq!(val(&out, "megabytes"), "1.5");
        assert_eq!(val(&out, "count"), "1,234,567");
        let out = format_speed_op("mbps=99.95\nbytes=999\ncount=-1234");
        assert_eq!(val(&out, "mbpsLabel"), "100.0");
        assert_eq!(val(&out, "sizeLabel"), "0 KB");
        assert_eq!(val(&out, "count"), "-1,234");
        assert_eq!(val(&format_speed_op("mbps=100.5"), "mbpsLabel"), "101");
        assert_eq!(val(&format_speed_op("mbps=NaN"), "mbpsLabel"), "NaN");
        let ago = |now: i64, last: i64| {
            updated_ago_op(&format!("nowMs={now}\nlastUpdatedMs={last}"))
        };
        assert_eq!(val(&ago(1000, 0), "kind"), "none");
        assert_eq!(val(&ago(60_000, 30_000), "kind"), "now");
        assert_eq!(val(&ago(3_600_000, 0 + 1), "kind"), "minutes");
        assert_eq!(val(&ago(7_200_000, 1), "value"), "1");
        assert_eq!(val(&ago(7_200_000, 1), "kind"), "hours");
        assert_eq!(val(&ago(259_200_000, 1), "kind"), "days");
        // Future timestamp clamps to "now".
        assert_eq!(val(&ago(0, 999_999), "kind"), "now");
    }

    #[test]
    fn isolate_and_log_clock_render() {
        assert_eq!(ltr_isolate_op("rtl=1\n12:30"), "\u{2066}12:30\u{2069}");
        assert_eq!(ltr_isolate_op("rtl=0\n12:30"), "12:30");
        assert_eq!(ltr_isolate_op("rtl=1\n"), "");
        assert_eq!(log_clock(0, 0), "00:00:00.000");
        assert_eq!(log_clock(3_723_004, 0), "01:02:03.004");
        assert_eq!(log_clock(0, -3_600_000), "23:00:00.000");
        assert_eq!(
            log_render_op("timeMs=3723004\ntzOffsetMs=0\nlevel=I\nsource=Aether\n\nhello = world"),
            "01:02:03.004 I/Aether: hello = world"
        );
    }

    #[test]
    fn connection_flags() {
        let out = connection_flags_op("state=Connecting");
        assert_eq!(val(&out, "isActive"), "1");
        assert_eq!(val(&out, "isTransitioning"), "1");
        assert_eq!(val(&out, "busy"), "1");
        assert_eq!(val(&out, "actionKey"), "action_cancel");
        let out = connection_flags_op("state=Disconnecting");
        assert_eq!(val(&out, "isActive"), "0");
        assert_eq!(val(&out, "actionKey"), "state_disconnecting");
        assert_eq!(val(&out, "acceptsTap"), "0");
        let out = connection_flags_op("state=Connected\nhasServerName=0");
        assert_eq!(val(&out, "actionKey"), "action_disconnect");
        assert_eq!(val(&out, "dockRowVisible"), "1");
        assert_eq!(val(&out, "serverActionKey"), "noir_servers_switch");
        let out = connection_flags_op("state=bogus");
        assert_eq!(val(&out, "state"), "Idle");
        assert_eq!(val(&out, "actionKey"), "action_connect");
        let out = connection_flags_op("state=Error");
        assert_eq!(val(&out, "containerKind"), "error");
        assert_eq!(val(&out, "labelKey"), "state_error");
    }

    #[test]
    fn vpn_status_transitions() {
        let out = vpn_status_transition_op(
            "event=starting\nremark=srv\nsessionId=4\nstate=Connected\nserverName=old",
        );
        assert_eq!(val(&out, "state"), "Connecting");
        assert_eq!(val(&out, "sessionId"), "5");
        assert_eq!(val(&out, "serverName"), "srv");
        assert_eq!(val(&out, "clearActiveKind"), "1");
        // stopping from Idle is a no-op.
        let out = vpn_status_transition_op("event=stopping\nstate=Idle");
        assert_eq!(val(&out, "applied"), "0");
        let out = vpn_status_transition_op("event=stopping\nstate=Connected");
        assert_eq!(val(&out, "state"), "Disconnecting");
        // exit country validation.
        let out = vpn_status_transition_op(
            "event=exitCountry\nstate=Connected\ncountry=us\nexitCountry=DE",
        );
        assert_eq!(val(&out, "exitCountry"), "US");
        let out = vpn_status_transition_op(
            "event=exitCountry\nstate=Connected\ncountry=USA\nexitCountry=DE",
        );
        assert_eq!(val(&out, "applied"), "0");
        assert_eq!(val(&out, "exitCountry"), "DE");
        // metrics only while Connected.
        let out = vpn_status_transition_op(
            "event=metrics\nstate=Connecting\ndurationSecondsIn=9",
        );
        assert_eq!(val(&out, "applied"), "0");
        let out = vpn_status_transition_op(
            "event=metrics\nstate=Connected\ndurationSecondsIn=9\ndownloadBpsIn=10",
        );
        assert_eq!(val(&out, "durationSeconds"), "9");
        // error resets, keeps session.
        let out = vpn_status_transition_op(
            "event=error\nstate=Connected\nserverName=srv\nsessionId=7\nreason=boom",
        );
        assert_eq!(val(&out, "state"), "Error");
        assert_eq!(val(&out, "serverName"), "");
        assert_eq!(val(&out, "sessionId"), "7");
        // disconnected keepError: status kept, side effects still fire.
        let out = vpn_status_transition_op(
            "event=disconnected\nstate=Error\nkeepError=1\nerror=boom\nsessionId=7",
        );
        assert_eq!(val(&out, "applied"), "0");
        assert_eq!(val(&out, "state"), "Error");
        assert_eq!(val(&out, "clearActiveSocksPort"), "1");
        let out = vpn_status_transition_op(
            "event=disconnected\nstate=Connected\nserverName=srv\nsessionId=7",
        );
        assert_eq!(val(&out, "state"), "Idle");
        assert_eq!(val(&out, "serverName"), "srv");
        // connected keeps metrics/exit, clears error+fallback.
        let out = vpn_status_transition_op(
            "event=connected\nstate=Reconnecting\nserverName=srv\nerror=x\nfallbackStage=GEPH\nexitCountry=NL\ndurationSeconds=3",
        );
        assert_eq!(val(&out, "error"), "");
        assert_eq!(val(&out, "fallbackStage"), "");
        assert_eq!(val(&out, "exitCountry"), "NL");
        assert_eq!(val(&out, "durationSeconds"), "3");
    }

    #[test]
    fn server_list_state() {
        let rows = "a||0\nb|sub1|0\nc|sub1|1\nd||0";
        let out = server_group_plan_op(&format!(
            "groupIndex=2\nsubIds=sub1,sub2\nautoMemberCount=3\nactiveId=auto:sub:sub1\n{rows}"
        ));
        assert_eq!(val(&out, "shownIds"), "b");
        assert_eq!(val(&out, "autoId"), "auto:sub:sub1");
        assert_eq!(val(&out, "autoCardVisible"), "1");
        assert_eq!(val(&out, "autoCardActive"), "1");
        let out = server_group_plan_op(&format!("groupIndex=1\nsubIds=sub1\n{rows}"));
        assert_eq!(val(&out, "shownIds"), "a,d");
        assert_eq!(val(&out, "autoScopeKind"), "manual");
        let out = server_group_plan_op(&format!("groupIndex=0\nsubIds=sub1\n{rows}"));
        assert_eq!(val(&out, "shownIds"), "a,b,d");
        // No subscriptions: everything, scope all.
        let out = server_group_plan_op(&format!("groupIndex=1\n{rows}"));
        assert_eq!(val(&out, "shownIds"), "a,b,d");
        assert_eq!(val(&out, "autoScopeKind"), "all");

        let out = active_group_index_op(
            "activeId=b\nshowAllGroup=1\nsubIds=sub1,sub2\na|\nb|sub2",
        );
        assert_eq!(val(&out, "groupIndex"), "3");
        let out = active_group_index_op(
            "activeId=auto:manual\nshowAllGroup=0\nsubIds=sub1",
        );
        assert_eq!(val(&out, "groupIndex"), "1");
        let out = active_group_index_op(
            "activeId=auto:sub:gone\nshowAllGroup=1\nsubIds=sub1",
        );
        assert_eq!(val(&out, "groupIndex"), "0");

        let out = group_index_reconcile_op(
            "groupIndex=2\nopenSubscriptionId=sub2\nopenSubscriptionPresent=1\nsubIds=sub1,sub2\nactiveGroupIndex=1",
        );
        assert_eq!(val(&out, "groupIndex"), "3");
        let out = group_index_reconcile_op(
            "groupIndex=3\nopenSubscriptionId=gone\nopenSubscriptionPresent=1\nsubIds=sub1\nactiveGroupIndex=1",
        );
        assert_eq!(val(&out, "groupIndex"), "1");

        let srows = "a|Alpha|1.2.3.4|tcp|vless\nb|Beta|example.com|ws|trojan";
        let out = server_search_filter_op(&format!("query= ALP \n{srows}"));
        assert_eq!(val(&out, "visibleIds"), "a");
        assert_eq!(val(&out, "reorderEnabled"), "0");
        let out = server_search_filter_op(&format!("query=zzz\n{srows}"));
        assert_eq!(val(&out, "noMatch"), "1");
        let out = server_search_filter_op(&format!("query=\n{srows}"));
        assert_eq!(val(&out, "visibleIds"), "a,b");
        assert_eq!(val(&out, "reorderEnabled"), "1");

        assert_eq!(
            val(&server_reorder_move_op("ids=a,b,c,d\nfromKey=a\ntoKey=c"), "ids"),
            "b,c,a,d"
        );
        assert_eq!(
            val(&server_reorder_move_op("ids=a,b\nfromKey=x\ntoKey=b"), "ids"),
            "a,b"
        );
        assert_eq!(
            val(
                &selection_intersect_op("selecting=1\nselectedIds=a,c\nshownIds=b,c,d"),
                "selectedIds"
            ),
            "c"
        );
        assert_eq!(
            val(
                &selection_intersect_op("selecting=0\nselectedIds=a,c\nshownIds=b"),
                "selectedIds"
            ),
            "a,c"
        );
    }

    #[test]
    fn auto_id_and_candidates() {
        let out = auto_select_id_op("scopeKind=sub\nsubscriptionId=s1\ncheckId=auto:sub:s1");
        assert_eq!(val(&out, "id"), "auto:sub:s1");
        assert_eq!(val(&out, "isAuto"), "1");
        assert_eq!(val(&out, "subscriptionKind"), "sub");
        let out = auto_select_id_op("scopeKind=all\ncheckId=plain");
        assert_eq!(val(&out, "isAuto"), "0");
        assert_eq!(val(&out, "subscriptionKind"), "error");
        // chain: raw, not custom (or serverless), not managed/
        // proxy-chain/singbox; locked excluded first.
        let rows = "a|1|0|0|0|0|0|0|0|0|1|1|0\n\
                    b|1|1|0|0|0|0|0|0|0|0|0|0\n\
                    c|1|0|0|0|0|0|0|0|0|1|0|1";
        let out = server_candidates_op(rows);
        assert_eq!(val(&out, "chainCandidates"), "a");
        assert_eq!(val(&out, "spoofCandidates"), "a,b");
        assert_eq!(val(&out, "crossCarriers"), "a");
        assert_eq!(val(&out, "crossExits"), "a");
    }

    #[test]
    fn aether_failure_signal() {
        let line = "exit location IR rejected by policy";
        let out = aether_failure_signal_op(&format!(
            "directRelaunch=1\ncountBefore=0\ngenerationCurrent=1\n\n{line}"
        ));
        assert_eq!(val(&out, "kind"), "EXIT_REJECTED");
        assert_eq!(val(&out, "threshold"), "1");
        assert_eq!(val(&out, "action"), "fail");
        // Steered: needs 2.
        let out = aether_failure_signal_op(&format!(
            "countBefore=0\ngenerationCurrent=1\n\n{line}"
        ));
        assert_eq!(val(&out, "action"), "wait");
        assert_eq!(val(&out, "count"), "1");
        // Paired tunnel-ended line does not count.
        let out = aether_failure_signal_op(
            "countBefore=1\ngenerationCurrent=1\n\nMASQUE tunnel ended: exit location does not satisfy",
        );
        assert_eq!(val(&out, "kind"), "");
        // Pin mismatch threshold 3.
        let out = aether_failure_signal_op(
            "countBefore=2\ngenerationCurrent=1\n\nTLS pin: none of the keys matched",
        );
        assert_eq!(val(&out, "kind"), "PIN_MISMATCH");
        assert_eq!(val(&out, "action"), "fail");
        // Bootstrap refused + helper -> steering dead, once.
        let boot = "bootstrap tunnel: upstream proxy refused";
        let out = aether_failure_signal_op(&format!(
            "countBefore=1\ngenerationCurrent=1\nhasHandshakeHelper=1\nhasSteeringDeadCallback=1\n\n{boot}"
        ));
        assert_eq!(val(&out, "action"), "steering_dead");
        let out = aether_failure_signal_op(&format!(
            "countBefore=1\ngenerationCurrent=1\nhasHandshakeHelper=1\nhasSteeringDeadCallback=1\nsteeringDeadAlreadyFired=1\n\n{boot}"
        ));
        assert_eq!(val(&out, "action"), "wait");
        // Established: never counts.
        let out = aether_failure_signal_op(&format!(
            "countBefore=0\ngenerationCurrent=1\nestablished=1\ndirectRelaunch=1\n\n{line}"
        ));
        assert_eq!(val(&out, "action"), "wait");
        assert_eq!(val(&out, "count"), "0");
    }

    #[test]
    fn geph_failure_and_psiphon_callbacks() {
        assert_eq!(
            val(&geph_failure_message_op("failure=Timeout"), "message"),
            "Geph did not connect in time"
        );
        assert_eq!(
            val(
                &geph_failure_message_op("failure=Exited\nfailureText=exit 1"),
                "message"
            ),
            "Geph stopped: exit 1"
        );
        assert_eq!(
            val(&geph_failure_message_op("failure="), "message"),
            "Geph stopped"
        );
        let out = psiphon_callback_op(
            "callback=socksProxyPortInUse\nport=1080\ngeneration=2\ncurrentGeneration=2\nactive=1",
        );
        assert_eq!(val(&out, "action"), "fail");
        assert_eq!(val(&out, "message"), "socks port 1080 already in use");
        assert_eq!(val(&out, "nextActive"), "0");
        // Stale generation cannot fail the new session.
        let out = psiphon_callback_op(
            "callback=upstreamProxyError\nmessage=x\ngeneration=1\ncurrentGeneration=2\nactive=1",
        );
        assert_eq!(val(&out, "action"), "ignore");
        let out = psiphon_callback_op(
            "callback=exiting\ngeneration=2\ncurrentGeneration=2\nactive=1",
        );
        assert_eq!(val(&out, "action"), "stopped_clean");
        let out = psiphon_callback_op(
            "callback=connected\ngeneration=1\ncurrentGeneration=2\nactive=1",
        );
        assert_eq!(val(&out, "action"), "ignore");
    }

    #[test]
    fn log_append_merge_watchers_recent() {
        let out = log_append_parse_op("I/Aether: hello");
        assert_eq!(val(&out, "matched"), "1");
        assert_eq!(val(&out, "level"), "I");
        assert_eq!(val(&out, "tag"), "Aether");
        assert_eq!(val(&out, "text"), "hello");
        let out = log_append_parse_op("plain line");
        assert_eq!(val(&out, "matched"), "0");
        assert_eq!(val(&out, "source"), "App");
        assert_eq!(val(&out, "text"), "plain line");
        // Blank rest falls back to the whole original line
        // (raw check: kv parsing trims the trailing space).
        let out = log_append_parse_op("E/Geph: ");
        assert!(out.contains("text=E/Geph: "), "{out}");
        // Merge: incoming older than tail -> stable merge.
        let out = log_merge_plan_op("a|10\nb|30\n---\nc|20\nd|30");
        assert_eq!(val(&out, "ids"), "a,c,b,d");
        // Append fast path.
        let out = log_merge_plan_op("a|10\n---\nb|20");
        assert_eq!(val(&out, "ids"), "a,b");
        // Trim only above 1128, down to last 1000.
        let mut input = String::new();
        for i in 0..1128 {
            input.push_str(&format!("e{i}|{i}\n"));
        }
        input.push_str("---\nnew|9999");
        let out = log_merge_plan_op(&input);
        let ids = val(&out, "ids");
        assert_eq!(ids.split(',').count(), 1000);
        assert!(ids.ends_with(",new"));
        let out = log_watchers_op("event=attach\nwatchers=0");
        assert_eq!(val(&out, "notify"), "active");
        let out = log_watchers_op("event=detach\nwatchers=2");
        assert_eq!(val(&out, "notify"), "");
        assert_eq!(val(&log_recent_plan_op("size=10\ncount=3"), "startIndex"), "7");
        assert_eq!(val(&log_recent_plan_op("size=10\ncount=0"), "take"), "0");
    }

    #[test]
    fn aether_profile_and_steering_plan() {
        let out = aether_profile_decision_op(
            "exitCountry=us\nprotocol=masque\ntransport=h3\nscanMode=stealth\nteamBlank=1",
        );
        assert_eq!(val(&out, "goolNat64Country"), "US");
        assert_eq!(val(&out, "probeBudgetMs"), "300000");
        assert_eq!(val(&out, "handshakeSteerable"), "1");
        // WireGuard / team never NAT64.
        let out = aether_profile_decision_op(
            "exitCountry=US\nprotocol=wg\nteamBlank=1",
        );
        assert_eq!(val(&out, "goolNat64Country"), "");
        assert_eq!(val(&out, "handshakeSteerable"), "0");
        let out = aether_profile_decision_op(
            "exitCountry=!IR\nprotocol=masque\nteamBlank=1\nendpointBlank=1\nusStateBlank=1",
        );
        assert_eq!(val(&out, "notIrNat64Country"), "NL");
        assert_eq!(val(&out, "isEmptyConfigWithDefaultExit"), "1");
        assert_eq!(val(&aether_profile_decision_op("scanMode=turbo"), "probeBudgetMs"), "105000");
        assert_eq!(val(&aether_profile_decision_op("scanMode=bogus"), "probeBudgetMs"), "180000");

        // Empty config: plain direct, no verify, no helper.
        let out = aether_steering_plan_op(
            "exitCountry=\nprotocol=masque\ntransport=h3\nteamBlank=1",
        );
        assert_eq!(val(&out, "plan"), "direct");
        assert_eq!(val(&out, "verifyExitLoc"), "0");
        // US explicit: NAT64 native + verify.
        let out = aether_steering_plan_op(
            "exitCountry=US\nprotocol=masque\ntransport=h3\nteamBlank=1",
        );
        assert_eq!(val(&out, "plan"), "nat64_native");
        assert_eq!(val(&out, "verifyExitLoc"), "1");
        assert_eq!(val(&out, "exitCountryOverride"), "US");
        // !IR: NAT64 NL native first.
        let out = aether_steering_plan_op(
            "exitCountry=!IR\nprotocol=masque\ntransport=h3\nteamBlank=1",
        );
        assert_eq!(val(&out, "plan"), "not_ir_nat64_native");
        assert_eq!(val(&out, "exitCountryOverride"), "NL");
        // DE with Geph available: Geph steering pinned DE.
        let out = aether_steering_plan_op(
            "exitCountry=DE\nprotocol=masque\ntransport=h3\nteamBlank=1\ngephSteeringAvailable=1",
        );
        assert_eq!(val(&out, "plan"), "geph_steering");
        assert_eq!(val(&out, "helperPin"), "DE");
        // DE without Geph at attempt 0: hold fail-closed.
        let out = aether_steering_plan_op(
            "exitCountry=DE\nprotocol=masque\ntransport=h3\nteamBlank=1",
        );
        assert_eq!(val(&out, "plan"), "hold_fail_closed");
        // Attempt 1 (Geph steering failed): Psiphon helper, region DE.
        let out = aether_steering_plan_op(
            "exitCountry=DE\nprotocol=masque\ntransport=h3\nteamBlank=1\nsteeringAttempt=1",
        );
        assert_eq!(val(&out, "plan"), "psiphon_helper");
        assert_eq!(val(&out, "helperPin"), "DE");
        // H2 cannot steer: direct.
        let out = aether_steering_plan_op(
            "exitCountry=DE\nprotocol=masque\ntransport=h2\nteamBlank=1",
        );
        assert_eq!(val(&out, "plan"), "direct");
        // Upstream carrier: no NAT64, no steering.
        let out = aether_steering_plan_op(
            "exitCountry=US\nprotocol=masque\ntransport=h3\nteamBlank=1\nhasUpstreamSocks=1",
        );
        assert_eq!(val(&out, "plan"), "direct");
    }

    #[test]
    fn gate_retry_geph_steering_outcome() {
        let out = aether_handshake_gate_op("event=steered\nlaunched=0\nsessionStillCurrent=1");
        assert_eq!(val(&out, "launch"), "1");
        // Stale fallback consumes the gate without launching.
        let out = aether_handshake_gate_op("event=fallback\nlaunched=0\nsessionStillCurrent=0");
        assert_eq!(val(&out, "launch"), "0");
        assert_eq!(val(&out, "launched"), "1");
        let out = aether_handshake_gate_op("event=steered\nlaunched=1\nsessionStillCurrent=1");
        assert_eq!(val(&out, "launch"), "0");

        let out = aether_helper_retry_op("steeringAttempt=0\ncurrent=1");
        assert_eq!(val(&out, "action"), "retry_helper");
        let out = aether_helper_retry_op("steeringAttempt=0\ncurrent=1\nalreadyRetried=1");
        assert_eq!(val(&out, "action"), "launch_fallback");
        let out = aether_helper_retry_op("steeringAttempt=1\ncurrent=1");
        assert_eq!(val(&out, "action"), "launch_fallback");

        let out = geph_steering_outcome_op(
            "ready=1\ncurrent=1\nexitPolicy=DE\npinCountry=DE\nloc=DE",
        );
        assert_eq!(val(&out, "action"), "launch_steered");
        let out = geph_steering_outcome_op(
            "ready=1\ncurrent=1\nexitPolicy=!IR\npinCountry=NL\nloc=IR\nnotIrNat64Available=1",
        );
        assert_eq!(val(&out, "locOk"), "0");
        assert_eq!(val(&out, "action"), "launch_not_ir_nat64");
        let out = geph_steering_outcome_op(
            "ready=0\ncurrent=1\nexitPolicy=DE\npinCountry=DE\ngephFallbackAvailable=1",
        );
        assert_eq!(val(&out, "action"), "geph_fallback");
        let out = geph_steering_outcome_op(
            "ready=0\ncurrent=0\nexitPolicy=DE\npinCountry=DE",
        );
        assert_eq!(val(&out, "action"), "stop_helper");
    }

    #[test]
    fn exit_verify_trace_endpoint_quality() {
        let out = aether_exit_verify_op("policy=!IR\nloc=NL\nattempt=1");
        assert_eq!(val(&out, "action"), "accept");
        let out = aether_exit_verify_op("policy=!IR\nloc=IR\nattempt=1");
        assert_eq!(val(&out, "action"), "reject");
        let out = aether_exit_verify_op("policy=DE\nloc=\nattempt=2");
        assert_eq!(val(&out, "action"), "probe_again");
        let out = aether_exit_verify_op("policy=DE\nloc=\nattempt=3");
        assert_eq!(val(&out, "action"), "reject");
        // No policy: readable loc always ok.
        let out = aether_exit_verify_op("policy=\nloc=IR\nattempt=1");
        assert_eq!(val(&out, "action"), "accept");

        let out = exit_trace_parse_op("probeSucceeded=1\n\nloc=US\ncolo=ORD\nip=1.2.3.4");
        assert_eq!(val(&out, "loc"), "US");
        assert_eq!(val(&out, "exitColo"), "ORD");
        let out = exit_trace_parse_op("\n\nloc=DE\ncolo=FRA");
        assert_eq!(val(&out, "exitColo"), "");
        let out = exit_trace_parse_op("\n\nloc=USA\ncolo=OR");
        assert_eq!(val(&out, "loc"), "");
        assert_eq!(val(&out, "colo"), "");

        assert_eq!(
            val(
                &aether_parse_endpoint_op("\n\nselected MASQUE gateway 162.159.1.1:443."),
                "endpoint"
            ),
            "162.159.1.1:443"
        );
        assert_eq!(
            val(
                &aether_parse_endpoint_op("\n\nusing cloudflare edge [2606:4700::1]:8443"),
                "endpoint"
            ),
            "[2606:4700::1]:8443"
        );
        assert_eq!(
            val(
                &aether_parse_endpoint_op("\n\nselected MASQUE gateway 999.1.1.1:443"),
                "endpoint"
            ),
            ""
        );
        assert_eq!(
            val(
                &aether_parse_endpoint_op("\n\nselected MASQUE gateway example.com:443"),
                "endpoint"
            ),
            ""
        );

        let out = aether_quality_summary_op("rttsMs=30,10,20\nfailures=7");
        assert_eq!(val(&out, "medianPingMs"), "20");
        assert_eq!(val(&out, "lossRatio"), "0.7");
        // Upper median for even counts.
        let out = aether_quality_summary_op("rttsMs=10,20,30,40\nfailures=6");
        assert_eq!(val(&out, "medianPingMs"), "30");
        let out = aether_quality_summary_op("rttsMs=\nfailures=10");
        assert_eq!(val(&out, "report"), "0");
    }

    #[test]
    fn us_state_policy() {
        // Atlanta wanted, Chicago got, attempt 1 of 1 (controller):
        // healthy US accepted, reported as Chicago.
        let out = us_state_exit_policy_op(
            "stateCode=GA\nloc=US\ncolo=ORD\nattempt=1\notherUsSeen=0\nmaxAttempts=1",
        );
        assert_eq!(val(&out, "decision"), "ACCEPT_OTHER_US");
        assert_eq!(val(&out, "coloLabel"), "Chicago — Illinois (ORD)");
        // With retries available: one retry, then accept.
        let out = us_state_exit_policy_op(
            "stateCode=GA\nloc=US\ncolo=ORD\nattempt=1\notherUsSeen=0\nmaxAttempts=3",
        );
        assert_eq!(val(&out, "decision"), "RETRY_STATE");
        let out = us_state_exit_policy_op(
            "stateCode=GA\nloc=US\ncolo=ORD\nattempt=2\notherUsSeen=1\nmaxAttempts=3",
        );
        assert_eq!(val(&out, "decision"), "ACCEPT_OTHER_US");
        // Match.
        let out = us_state_exit_policy_op(
            "stateCode=GA\nloc=US\ncolo=ATL\nattempt=1\nmaxAttempts=1",
        );
        assert_eq!(val(&out, "decision"), "ACCEPT_MATCH");
        assert_eq!(val(&out, "wantedName"), "Atlanta — Georgia");
        // Non-US always rejected.
        let out = us_state_exit_policy_op(
            "stateCode=GA\nloc=IR\ncolo=\nattempt=1\nmaxAttempts=1",
        );
        assert_eq!(val(&out, "decision"), "REJECT_NON_US");
        assert_eq!(val(&out, "action"), "reject");
        // Unreadable probe.
        let out = us_state_exit_policy_op(
            "stateCode=GA\nloc=\ncolo=\nattempt=1\nmaxAttempts=1",
        );
        assert_eq!(val(&out, "decision"), "PROBE_AGAIN");
        assert_eq!(val(&out, "action"), "reject");
        // Strict: other state never accepted.
        let out = us_state_exit_policy_op(
            "stateCode=TX\nloc=US\ncolo=ORD\nattempt=3\nmaxAttempts=3\nstrict=1",
        );
        assert_eq!(val(&out, "decision"), "REJECT_STATE_STRICT");
        assert!(val(&out, "message").contains("Dallas — Texas (TX)"));
        // Unknown colo stays bare, never invents a city.
        let out = us_state_exit_policy_op(
            "stateCode=GA\nloc=US\ncolo=XYZ\nattempt=1\nmaxAttempts=1",
        );
        assert_eq!(val(&out, "coloLabel"), "XYZ");
    }

    #[test]
    fn psiphon_selection_and_candidates() {
        let out = psiphon_protocol_selection_op("mode= cdn \ncountry=de");
        assert_eq!(val(&out, "mode"), "cdn");
        assert_eq!(val(&out, "protocols"), "FRONTED-MEEK-CDN-OSSH");
        assert_eq!(val(&out, "cdnFronting"), "1");
        assert_eq!(val(&out, "egressRegion"), "DE");
        // mode() is case-sensitive in Kotlin: "CDN" is auto.
        let out = psiphon_protocol_selection_op("mode=CDN");
        assert_eq!(val(&out, "mode"), "auto");
        let out = psiphon_protocol_selection_op("mode=bogus");
        assert_eq!(val(&out, "mode"), "auto");
        assert!(val(&out, "protocols").starts_with("SSH,OSSH,"));
        assert_eq!(
            val(&out, "protocolsLostByMode"),
            "QUIC-OSSH,FRONTED-MEEK-QUIC-OSSH"
        );
        assert!(!val(&out, "upstreamProtocols").contains("QUIC"));
        // Explicit limit wins over mode; helper never plain SSH.
        let out = psiphon_protocol_selection_op(
            "mode=direct\nhasLimitProtocols=1\nlimitProtocols=OSSH,QUIC-OSSH",
        );
        assert_eq!(val(&out, "protocols"), "OSSH,QUIC-OSSH");
        assert_eq!(val(&out, "upstreamProtocols"), "OSSH");
        assert!(!val(&out, "helperProtocols").split(',').any(|p| p == "SSH"));

        let out = psiphon_candidates_op(
            "kind=ip\n\n1.2.3.4, 999.1.1.1 10.0.0.0/8;1.2.3.4 example.com",
        );
        assert_eq!(val(&out, "candidates"), "1.2.3.4 10.0.0.0/8");
        let out = psiphon_candidates_op(
            "kind=sni\n\nhttps://CDN.Example.com/path, nodot, a.b-c.d",
        );
        assert_eq!(val(&out, "candidates"), "cdn.example.com a.b-c.d");
    }

    #[test]
    fn geph_decisions() {
        let out = geph_profile_decision_op(
            "secretPresent=1\nexitCountry=us\nexitCity=nyc\nallowedLevels=free,plus\nplusExpiresUnix=0",
        );
        assert_eq!(val(&out, "exitLabel"), "US · nyc");
        assert_eq!(val(&out, "constraintKind"), "country_city");
        assert_eq!(val(&out, "constraintCountry"), "US");
        assert_eq!(val(&out, "isFree"), "1");
        assert_eq!(val(&out, "isPlus"), "0");
        assert!(val(&out, "redactedProfile").contains("secret=<redacted>"));
        let out = geph_profile_decision_op("exitHostname=exit1.example");
        assert_eq!(val(&out, "constraintKind"), "hostname");
        assert_eq!(val(&out, "isValid"), "0");
        let out = geph_profile_decision_op("");
        assert_eq!(val(&out, "exitLabel"), "Auto");
        assert_eq!(val(&out, "constraintKind"), "auto");

        // Readiness: Connected alone is not ready.
        let out = geph_readiness_step_op(
            "running=1\nconnState=Connected\nprobeOk=0\nprobeTries=2",
        );
        assert_eq!(val(&out, "action"), "probe_again");
        assert_eq!(val(&out, "logProbeFailure"), "1");
        let out = geph_readiness_step_op(
            "running=1\nconnState=Connected\nprobeOk=1",
        );
        assert_eq!(val(&out, "action"), "ready");
        let out = geph_readiness_step_op(
            "running=1\nconnState=Connecting\nbudgetExpired=1",
        );
        assert_eq!(val(&out, "action"), "fail");
        assert_eq!(val(&out, "setFailure"), "Timeout");
        let out = geph_readiness_step_op("running=0\nconnState=Connected\nprobeOk=1");
        assert_eq!(val(&out, "action"), "fail");

        let out = geph_start_decision_op("secretPresent=0\nbinaryPresent=1\nbinaryExecutable=1");
        assert_eq!(val(&out, "failure"), "InvalidSecret");
        let out = geph_start_decision_op("dryRun=1\nbinaryPresent=1\nbinaryExecutable=1");
        assert_eq!(val(&out, "action"), "start");
        assert_eq!(val(&out, "stem"), "query");
        assert_eq!(val(&out, "needsLocalProxyAuth"), "0");
        let out = geph_start_decision_op(
            "secretPresent=1\nbinaryPresent=0\nbinaryExecutable=0",
        );
        assert_eq!(val(&out, "failure"), "Missing");

        let out = geph_rpc_unwrap_op("hasResult=1\nresultKeyCount=1\nresultHasErr=1\nerrMessage=nope");
        assert_eq!(val(&out, "action"), "throw");
        assert_eq!(val(&out, "message"), "nope");
        let out = geph_rpc_unwrap_op("hasResult=1\nresultKeyCount=1\nresultHasOk=1");
        assert_eq!(val(&out, "action"), "return_ok");
        let out = geph_rpc_unwrap_op("hasError=1\nerrorMessage=");
        assert_eq!(val(&out, "message"), "Geph RPC error");
        let out = geph_rpc_unwrap_op("hasResult=0");
        assert_eq!(val(&out, "message"), "Geph RPC reply had no result");

        assert_eq!(
            val(&geph_secret_check_op("secretPresent=0"), "result"),
            "wrong_secret"
        );
        assert_eq!(
            val(
                &geph_secret_check_op("secretPresent=1\nqueryEngineReady=0"),
                "result"
            ),
            "unreachable_core_did_not_start"
        );
        assert_eq!(
            val(
                &geph_secret_check_op(
                    "secretPresent=1\nqueryEngineReady=1\naccountParsed=1\nrunning=1"
                ),
                "result"
            ),
            "valid"
        );
        assert_eq!(
            val(
                &geph_secret_check_op(
                    "secretPresent=1\nqueryEngineReady=1\nrunning=1\nregisteredSecretPresent=1\nregisteredSecretKind=null_literal"
                ),
                "registrationAction"
            ),
            "poll_again"
        );

        let out = geph_exit_sort_op("h2|US|nyc|0.5\nh1|DE|fra|0.9\nh3|US|nyc|0.1");
        assert_eq!(val(&out, "hostnames"), "h1,h3,h2");
    }

    #[test]
    fn fallback_chains_and_readiness_plan() {
        let base = "autoFallbackEnabled=1\nkillSwitchHolding=1\ngephProfileAvailable=1";
        let out = auto_fallback_op(&format!(
            "current=AETHER\npsiphonPairingAvailable=1\n{base}"
        ));
        assert_eq!(val(&out, "next"), "PSIPHON_CHAIN");
        let out = auto_fallback_op(&format!("current=AETHER\n{base}"));
        assert_eq!(val(&out, "next"), "GEPH");
        // No kill-switch hold: never Geph.
        let out = auto_fallback_op(
            "current=PSIPHON_CHAIN\nautoFallbackEnabled=1\ngephProfileAvailable=1\nkillSwitchHolding=0",
        );
        assert_eq!(val(&out, "next"), "GIVE_UP");
        let out = auto_fallback_op(&format!(
            "current=AETHER\npsiphonPairingAvailable=1\nestablishedOnce=1\n{base}"
        ));
        assert_eq!(val(&out, "next"), "GIVE_UP");
        let out = auto_fallback_op(&format!("current=GEPH\n{base}"));
        assert_eq!(val(&out, "next"), "GIVE_UP");

        let all = "userEnabledChainFallback=1\nsessionCurrent=1\npairingAvailable=1";
        assert_eq!(val(&chain_fallback_op(all), "decision"), "ESCALATE");
        assert_eq!(
            val(
                &chain_fallback_op(&format!("{all}\nalreadyEscalated=1")),
                "decision"
            ),
            "SURFACE_ERROR"
        );
        assert_eq!(
            val(
                &chain_fallback_op(&format!("{all}\nexplicitCrossChainProfile=1")),
                "decision"
            ),
            "SURFACE_ERROR"
        );

        let out = tunnel_readiness_plan_op(
            "attempts=3\nattempt=1\nprobeOk=0\ncredentialsPresent=1\ngreetingMethod=userpass\nauthReplyStatus=0\nconnectReplyStatus=0",
        );
        assert_eq!(val(&out, "action"), "retry");
        assert_eq!(val(&out, "socksAction"), "auth_then_connect");
        assert_eq!(val(&out, "authAccepted"), "1");
        let out = tunnel_readiness_plan_op(
            "attempts=1\nattempt=1\nprobeOk=0\ngreetingMethod=userpass",
        );
        assert_eq!(val(&out, "action"), "fail");
        assert_eq!(val(&out, "socksAction"), "fail");
    }
}
