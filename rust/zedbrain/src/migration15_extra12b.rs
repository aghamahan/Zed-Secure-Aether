//! Rust migration chunk E (extra 12b) — standalone, NOT wired.
//! Do not edit brain.rs/lib.rs/Kotlin for this chunk; wiring is a
//! later, separately reviewed step (shadow first, see below).
//!
//! Order is the van/kain order, most sensitive last:
//!  1 stats    ZedVpnService.startStatsLoop/uidTrafficDelta,
//!             XrayController.trafficDeltaOf, VpnManager.onMetrics
//!             — numbers only, no secret, no live config.
//!  2 crash    AetherFailureSignal + CoreCrashLog ONLY. The generic
//!             fault table already lives in brain.rs `classify_fault`
//!             (ConnectionFault.kt) and log scrubbing in brain.rs
//!             `log_clean`/`log_level_in`/`log_source_of_tag`
//!             (LogBus.kt); neither is duplicated here.
//!  3 notif    VpnNotifications.kt + ui/format/Format.kt
//!             (formatRate/formatBytes differ from brain.rs
//!             `format_bytes`: UI caps at GB, 2 decimals).
//!  4 cache    EphemeralMode.kt, ZsxSharing.kt (cache/shared),
//!             SingBoxEngine tempPath, GephController geph-tmp,
//!             OpenConnectController.cleanupCertMaterial.
//!             Decision only; Kotlin deletes files.
//!  5 encrypted BackupCrypto(.jvm).kt + ZsxCrypto(.jvm).kt +
//!             ZsxModels.kt. Format/header decisions ONLY: no
//!             password, key, salt, iv, ciphertext or plaintext is
//!             accepted as a value to store or echoed back. Kotlin
//!             keeps all crypto. Fail-closed on corrupt input.
//!  6 import   MainActivity.readFile caps, ConfigArchive.kt caps,
//!             ZedVpnService pending-config cap. Fail-closed.
//!  7 sub      SubscriptionSchedule (SubscriptionHeaders.kt),
//!             SubscriptionAutoUpdate.kt, SubscriptionUpdateJob.kt
//!             scheduler sync. Decision only; Kotlin owns the
//!             JobScheduler and every network fetch.
//!  8 split    MainActivity empty-split dialog, ZedVpnService
//!             .applyAppRules, SingBoxEngine.applyAppLists,
//!             PerAppConfigRouting.kt matching contract.
//!             Separate stage from chain (9): never merged.
//!  9 chain    ChainFallback.kt + AutoFallback.kt, verbatim
//!             predicates. Never direct; Geph needs holding TUN.
//! 10 network  ZedVpnService watchUnderlyingNetwork /
//!             watchNetworkChanges / watchNetworkType /
//!             watchForNetwork+networkCameBack+retryFromHold,
//!             UnderlyingNetwork.kt request shape.
//! 11 entry    ZedTileService.kt, ZedWidgetProvider.kt,
//!             BootReceiver.kt, ZedVpnService.onStartCommand
//!             (CMD_START_ACTIVE / SERVICE_INTERFACE / always-on
//!             null intent). Four entry paths, one contract.
//! 12 dns      PrivateDns.kt + ZedVpnService.startTunnel gate +
//!             MainActivity manual-Private-DNS dialog +
//!             StartPlanner blockDotPort853. MOST SENSITIVE, last:
//!             all four entry paths (tile/widget/boot/always-on,
//!             plus in-app) converge on the same fail-closed
//!             gate; corrupt input blocks; no direct window.
//!
//! Contract: deterministic `key=value` lines in, `key=value` lines
//! out; a `---` line separates the kv head from raw body lines
//! where noted. Booleans are `1`/`0` only. Unknown/corrupt values
//! in sensitive sections (5,6,8,9,10,11,12) yield an explicit
//! block/hold decision, never a permissive default.
//!
//! Shadow/fallback plan: Kotlin stays authoritative. Wire one
//! section at a time behind a shadow compare (run both, log only
//! a mismatch counter — never payloads, hostnames, package lists
//! or config names), require equality on the fixed/boundary/
//! corrupt corpus below, then flip that section only. Sections
//! 10-12 flip last, together with a phone check of all four
//! entry paths. Any `fallback_kotlin=1` output means the caller
//! must run the original Kotlin body unchanged.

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

/// Strict boolean: only `1`/`0`; anything else is corrupt (`None`).
fn b01(m: &BTreeMap<String, String>, k: &str) -> Option<bool> {
    match get(m, k) {
        Some("1") => Some(true),
        Some("0") => Some(false),
        _ => None,
    }
}

fn i64_of(m: &BTreeMap<String, String>, k: &str) -> Option<i64> {
    get(m, k).and_then(|v| v.parse::<i64>().ok())
}

fn out(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("\n")
}

fn s(v: &str) -> String {
    v.to_string()
}

fn bit(v: bool) -> String {
    if v {
        s("1")
    } else {
        s("0")
    }
}

// ---------- 1. traffic / session stats aggregation ----------
//
// Kotlin: startStatsLoop accumulates per-tick deltas into
// totalDown/totalUp, bps = delta*1000/spanMs (span coerceAtLeast
// 1), elapsed = (now-startedAt)/1000. Delta sources: Xray/FrontCore
// queryAllOutboundTrafficStats (already deltas), UID TrafficStats
// cumulative (first sample 0, unsupported -> 0, negative clamped),
// sing-box cumulative totals (negative clamped), OpenConnect delta.
// Here: mode=delta|cumulative|uid, head lastDown/lastUp (cumulative
// baseline; -1 = none yet, mirroring lastUidRx<0), elapsedMs.
// Body lines: down,up,spanMs. Corrupt lines are counted, skipped.
// Saturating math replaces Kotlin Long wrap (safer, noted).

pub fn extra12b_stats_aggregate(input: &str) -> String {
    let (head, body) = head_body(input);
    let m = kv(head);
    let mode = get(&m, "mode").unwrap_or("delta");
    if !matches!(mode, "delta" | "cumulative" | "uid") {
        return out(&[
            ("decision", s("reject_corrupt_mode")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let mut last_down = i64_of(&m, "lastDown").unwrap_or(-1);
    let mut last_up = i64_of(&m, "lastUp").unwrap_or(-1);
    let elapsed_ms = i64_of(&m, "elapsedMs").unwrap_or(0).max(0);
    let (mut total_down, mut total_up) = (0i64, 0i64);
    let (mut last_down_bps, mut last_up_bps) = (0i64, 0i64);
    let (mut samples, mut rejected) = (0i64, 0i64);
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(',').collect();
        let parsed = if f.len() == 3 {
            match (
                f[0].trim().parse::<i64>(),
                f[1].trim().parse::<i64>(),
                f[2].trim().parse::<i64>(),
            ) {
                (Ok(a), Ok(b), Ok(c)) => Some((a, b, c)),
                _ => None,
            }
        } else {
            None
        };
        let (a, b, span) = match parsed {
            Some(v) => v,
            None => {
                rejected += 1;
                continue;
            }
        };
        // TrafficStats.UNSUPPORTED is -1: Kotlin returns 0,0 and
        // does not move the baseline.
        if mode == "uid" && (a == -1 || b == -1) {
            samples += 1;
            last_down_bps = 0;
            last_up_bps = 0;
            continue;
        }
        let (down, up) = if mode == "delta" {
            (a.max(0), b.max(0))
        } else if last_down < 0 || last_up < 0 {
            (0, 0) // first cumulative sample is baseline only
        } else {
            ((a - last_down).max(0), (b - last_up).max(0))
        };
        if mode != "delta" {
            last_down = a;
            last_up = b;
        }
        total_down = total_down.saturating_add(down);
        total_up = total_up.saturating_add(up);
        let span = span.max(1);
        last_down_bps = down.saturating_mul(1000) / span;
        last_up_bps = up.saturating_mul(1000) / span;
        samples += 1;
    }
    let avg = |total: i64| {
        if elapsed_ms > 0 {
            total.saturating_mul(1000) / elapsed_ms
        } else {
            0
        }
    };
    out(&[
        ("decision", s("ok")),
        ("samples", samples.to_string()),
        ("rejected", rejected.to_string()),
        ("totalDown", total_down.to_string()),
        ("totalUp", total_up.to_string()),
        ("total", total_down.saturating_add(total_up).to_string()),
        ("downBps", last_down_bps.to_string()),
        ("upBps", last_up_bps.to_string()),
        ("avgDownBps", avg(total_down).to_string()),
        ("avgUpBps", avg(total_up).to_string()),
        ("elapsedSeconds", (elapsed_ms / 1000).to_string()),
        ("lastDown", last_down.to_string()),
        ("lastUp", last_up.to_string()),
    ])
}

// ---------- 2. crash / core error classification (missing only) ----------
//
// AetherFailureSignal.classify/threshold/message and
// CoreCrashLog.install decision. Input is one raw core log line
// (head `line=` may contain `=`; it is never echoed) plus counts,
// or crash-file metadata. Generic faults: brain.rs classify_fault.

pub fn extra12b_aether_failure(input: &str) -> String {
    // `line=` takes the rest of its line verbatim.
    let mut line = "";
    let mut rest = String::new();
    for l in input.lines() {
        if let Some(v) = l.strip_prefix("line=") {
            line = v;
        } else {
            rest.push_str(l);
            rest.push('\n');
        }
    }
    let m = kv(&rest);
    let lower = line.to_lowercase();
    let kind = if lower.contains("exit location") && lower.contains("rejected") {
        "EXIT_REJECTED"
    } else if lower.contains("tls pin") && lower.contains("none of the keys") {
        "PIN_MISMATCH"
    } else if lower.contains("bootstrap tunnel") && lower.contains("upstream proxy refused") {
        "BOOTSTRAP_REFUSED"
    } else {
        "NONE"
    };
    let direct = b01(&m, "directRelaunch").unwrap_or(false);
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
    let count = i64_of(&m, "count").unwrap_or(0).max(0);
    let terminal = kind != "NONE" && count >= threshold;
    out(&[
        ("kind", s(kind)),
        ("threshold", threshold.to_string()),
        ("terminal", bit(terminal)),
        (
            "action",
            s(if terminal {
                "fail_fast_to_auto_fallback"
            } else if kind == "NONE" {
                "ignore"
            } else {
                "keep_counting"
            }),
        ),
        // Pinning/exit policy are never weakened by this decision.
        ("pinningWeakened", s("0")),
        ("exitPolicyDropped", s("0")),
    ])
}

/// CoreCrashLog: previous crash file shown once (first 8192 chars)
/// through the redacting logger, every retained copy deleted.
/// Metadata in, decision out; crash text never crosses.
pub fn extra12b_core_crash_log(input: &str) -> String {
    let m = kv(input);
    let prev_exists = b01(&m, "prevExists").unwrap_or(false);
    let prev_chars = i64_of(&m, "prevChars").unwrap_or(0).max(0);
    let text_blank = b01(&m, "textBlank").unwrap_or(true);
    if !prev_exists || prev_chars == 0 {
        return out(&[("decision", s("none")), ("deleteCopies", s("0"))]);
    }
    out(&[
        (
            "decision",
            s(if text_blank {
                "delete_only"
            } else {
                "show_once_redacted_then_delete"
            }),
        ),
        ("shownChars", prev_chars.min(8192).to_string()),
        ("deleteCopies", s("1")),
        // core-crash.txt.prev, core-crash-last.txt (noBackup+files),
        // core-crash.txt (files): Kotlin deletes all four.
        ("deleteCount", s("4")),
    ])
}

// ---------- 3. notification status speed/volume display ----------
//
// Format.kt formatRate/formatBytes verbatim thresholds; Kotlin
// "%.1f" rounds half-up via Formatter, Rust {:.1} rounds
// half-to-even on exact ties — shadow compare must include tie
// inputs before flipping. VpnNotifications chipText/shorten/
// elapsedShort/stage progress. Config name is never echoed: only
// its shortened length (caller already owns the string).

fn format_rate(bps: i64) -> (String, &'static str) {
    if bps <= 0 {
        (s("0"), "B/s")
    } else if bps < 1024 {
        (bps.to_string(), "B/s")
    } else if bps < 1_048_576 {
        let kb = bps as f64 / 1024.0;
        (
            if kb < 10.0 {
                format!("{:.1}", kb)
            } else {
                format!("{}", kb as i64)
            },
            "KB/s",
        )
    } else if bps < 1_073_741_824 {
        (format!("{:.1}", bps as f64 / 1_048_576.0), "MB/s")
    } else {
        (format!("{:.2}", bps as f64 / 1_073_741_824.0), "GB/s")
    }
}

fn format_bytes_ui(bytes: i64) -> String {
    if bytes <= 0 {
        s("0 B")
    } else if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1_048_576 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1_073_741_824 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{:.2} GB", bytes as f64 / 1_073_741_824.0)
    }
}

fn latin_digits(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{06f0}'..='\u{06f9}' => char::from_digit(c as u32 - 0x06f0, 10).unwrap(),
            '\u{0660}'..='\u{0669}' => char::from_digit(c as u32 - 0x0660, 10).unwrap(),
            '\u{066b}' => '.',
            '\u{066c}' => ',',
            _ => c,
        })
        .collect()
}

/// VpnNotifications.shorten: trim, empty -> app name (caller),
/// >10 chars -> first 9 trimmed-end + ellipsis. Kotlin counts
/// UTF-16 units; chars here (astral names differ — noted).
fn shorten_len(name: &str) -> (bool, usize) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        (true, 0)
    } else if trimmed.chars().count() <= 10 {
        (false, trimmed.chars().count())
    } else {
        let head: String = trimmed.chars().take(9).collect();
        (false, head.trim_end().chars().count() + 1)
    }
}

pub fn extra12b_notification_display(input: &str) -> String {
    let m = kv(input);
    let phase = get(&m, "phase").unwrap_or("connected");
    let stage_ord = match get(&m, "stage").unwrap_or("Preparing") {
        "Preparing" => 0,
        "Interface" => 1,
        "Engine" => 2,
        "Tunnel" => 3,
        "Connected" => 4,
        _ => -1,
    };
    if !matches!(phase, "connecting" | "connected" | "failed") || stage_ord < 0 {
        return out(&[
            ("decision", s("reject_corrupt_input")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let down_bps = i64_of(&m, "downBps").unwrap_or(0);
    let up_bps = i64_of(&m, "upBps").unwrap_or(0);
    let total_down = i64_of(&m, "totalDown").unwrap_or(0);
    let total_up = i64_of(&m, "totalUp").unwrap_or(0);
    let connected_at = i64_of(&m, "connectedAtMs").unwrap_or(0);
    let now_ms = i64_of(&m, "nowMs").unwrap_or(0);
    let show_speed = b01(&m, "showSpeed").unwrap_or(true);
    let chip = get(&m, "chip").unwrap_or("Speed");
    let (dl, dl_u) = format_rate(down_bps);
    let (ul, ul_u) = format_rate(up_bps);
    let elapsed_short = if connected_at <= 0 {
        s("0s")
    } else {
        let secs = ((now_ms - connected_at) / 1000).max(0);
        if secs < 60 {
            format!("{}s", secs)
        } else if secs < 3600 {
            format!("{}m", secs / 60)
        } else {
            format!("{}h", secs / 3600)
        }
    };
    // chipText order is load-bearing: ConfigName wins even when
    // showSpeed is off; None/showSpeed-off -> "on" chip.
    let (chip_kind, chip_text) = if chip == "ConfigName" {
        ("config_name", String::new())
    } else if !show_speed || chip == "None" {
        ("on", String::new())
    } else if chip == "Speed" {
        ("speed", format!("\u{2193} {}{}", latin_digits(&dl), dl_u))
    } else if chip == "Duration" {
        ("duration", elapsed_short.clone())
    } else {
        // Total, and any unknown chip falls into Kotlin's else.
        (
            "total",
            latin_digits(&format_bytes_ui(total_down.saturating_add(total_up))),
        )
    };
    let (name_empty, name_len) = shorten_len(get(&m, "configName").unwrap_or(""));
    out(&[
        ("decision", s("ok")),
        ("phase", s(phase)),
        // ProgressStyle: step coerceIn(0,4), progress = step*25.
        ("progress", (stage_ord.clamp(0, 4) * 25).to_string()),
        ("downRate", format!("{} {}", latin_digits(&dl), dl_u)),
        ("upRate", format!("{} {}", latin_digits(&ul), ul_u)),
        ("totalDownText", latin_digits(&format_bytes_ui(total_down))),
        ("totalUpText", latin_digits(&format_bytes_ui(total_up))),
        ("showSpeeds", bit(phase == "connected" && show_speed)),
        (
            "showChronometer",
            bit(phase == "connected" && show_speed && connected_at > 0),
        ),
        ("chipKind", s(chip_kind)),
        ("chipText", chip_text),
        ("chipNameEmpty", bit(name_empty)),
        ("chipNameChars", name_len.to_string()),
        ("elapsedShort", elapsed_short),
        (
            "retryAction",
            bit(phase == "failed" && b01(&m, "retryable").unwrap_or(true)),
        ),
    ])
}

// ---------- 4. cache / temp cleanup logic ----------
//
// Allowlist only. Kotlin executes deletion; this decides targets.
// EphemeralMode.wipe (init when enabled; work dirs under
// cache/ephemeral): cache/ephemeral, cache/shared,
// noBackup/pending-config.sealed, noBackup/core-crash.txt.
// cache/shared also holds live share files (ZsxSharing): never
// deleted on share_done, the receiving app may not have read yet.
// cache/sing-box + cache/geph-tmp are live core temp: proposed
// stale cleanup only when the core is stopped (Kotlin today only
// mkdirs them) — shadow-only until phone-checked.
// OpenConnect cleanupCertMaterial deletes direct children of
// files/openconnect only. Anything else (profiles, settings,
// keystore, traversal, absolute, symlink) is kept and counted.

pub fn extra12b_cache_cleanup(input: &str) -> String {
    let (head, body) = head_body(input);
    let m = kv(head);
    let event = get(&m, "event").unwrap_or("");
    let ephemeral = b01(&m, "ephemeral");
    let core_running = b01(&m, "coreRunning");
    if !matches!(
        event,
        "init" | "start" | "stop" | "share_done" | "cert_cleanup"
    ) || ephemeral.is_none()
        || core_running.is_none()
    {
        return out(&[
            ("decision", s("keep_all_corrupt_input")),
            ("delete", String::new()),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let ephemeral = ephemeral.unwrap();
    let core_running = core_running.unwrap();
    let wipe = ephemeral && matches!(event, "init" | "start" | "stop");
    let mut delete: Vec<String> = Vec::new();
    let (mut kept, mut rejected) = (0i64, 0i64);
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // path|kind(dir/file)|symlink(0/1)
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 3 || !matches!(f[1], "dir" | "file") || !matches!(f[2], "0" | "1") {
            rejected += 1;
            continue;
        }
        let path = f[0];
        let symlink = f[2] == "1";
        let traversal = path.starts_with('/') || path.split('/').any(|p| p == ".." || p.is_empty());
        if traversal || symlink {
            rejected += 1;
            continue;
        }
        let under = |root: &str| path == root || path.starts_with(&format!("{}/", root));
        let target = if wipe
            && (under("cache/ephemeral")
                || under("cache/shared")
                || path == "noBackup/pending-config.sealed"
                || path == "noBackup/core-crash.txt")
        {
            true
        } else if event == "cert_cleanup"
            && path.starts_with("files/openconnect/")
            && !path["files/openconnect/".len()..].contains('/')
        {
            true
        } else if event == "stop"
            && !core_running
            && (under("cache/sing-box") || under("cache/geph-tmp"))
        {
            true
        } else {
            false
        };
        if target {
            // Roots subsume children: keep the list minimal.
            if !delete.iter().any(|d| path.starts_with(&format!("{}/", d))) {
                delete.retain(|d| !d.starts_with(&format!("{}/", path)));
                delete.push(path.to_string());
            }
        } else {
            kept += 1;
        }
    }
    delete.sort();
    out(&[
        ("decision", s("ok")),
        (
            "workDirBase",
            s(if ephemeral {
                "cache/ephemeral"
            } else {
                "files"
            }),
        ),
        ("wipe", bit(wipe)),
        ("delete", delete.join(",")),
        ("kept", kept.to_string()),
        ("rejected", rejected.to_string()),
    ])
}

// ---------- 5. encrypted config format parsing decisions ----------
//
// NO secret storage in Rust, never plaintext: inputs carry only
// envelope text structure / header bytes / presence booleans;
// outputs carry decisions and lengths only. Kotlin performs
// PBKDF2/Argon2/AES-GCM and owns password handling.
//
// BackupCrypto.jvm: mark "zedsecureEncryptedBackup":1,
// kdf PBKDF2-HMAC-SHA256, 210000 iterations, salt 16B, iv 12B,
// AES-256-GCM tag 128, AAD = mark. Kotlin decrypt() only
// regex-extracts salt/iv/body and uses fixed iterations — it
// does not check version/kdf/iterations. This decision is
// stricter (fail-closed) and reports kotlinWouldTry so shadow
// compare can see the deliberate divergence instead of hiding it.

fn b64_decoded_len(text: &str) -> Option<usize> {
    let t = text.trim();
    if t.is_empty() || t.len() % 4 != 0 {
        return None;
    }
    let pad = t.bytes().rev().take_while(|&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &t[..t.len() - pad];
    if !body
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    {
        return None;
    }
    Some(t.len() / 4 * 3 - pad)
}

fn json_string_field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    // Mirror Kotlin Regex "\"name\"\\s*:\\s*\"([^\"]+)\"".
    let needle = format!("\"{}\"", name);
    let mut from = 0;
    while let Some(pos) = text[from..].find(&needle) {
        let mut i = from + pos + needle.len();
        let bytes = text.as_bytes();
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
            while i < bytes.len() && (bytes[i] as char).is_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                let start = i + 1;
                if let Some(end) = text[start..].find('"') {
                    if end > 0 {
                        return Some(&text[start..start + end]);
                    }
                }
            }
        }
        from += pos + needle.len();
    }
    None
}

fn json_number_field(text: &str, name: &str) -> Option<i64> {
    let needle = format!("\"{}\"", name);
    let pos = text.find(&needle)? + needle.len();
    let rest = text[pos..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse().ok()
}

pub fn extra12b_encrypted_backup_decide(text: &str) -> String {
    const MARK: &str = "zedsecureEncryptedBackup";
    let is_encrypted = text.contains(&format!("\"{}\"", MARK));
    if !is_encrypted {
        return out(&[
            ("decision", s("not_encrypted_backup")),
            ("kotlinWouldTry", s("0")),
        ]);
    }
    let fields = ["salt", "iv", "body"].map(|n| json_string_field(text, n));
    let kotlin_would_try = fields.iter().all(|f| f.is_some());
    let reject = |why: &str| {
        out(&[
            ("decision", s(why)),
            ("kotlinWouldTry", bit(kotlin_would_try)),
            ("failClosed", s("1")),
        ])
    };
    if json_number_field(text, MARK) != Some(1) {
        return reject("reject_unsupported_version");
    }
    if json_string_field(text, "kdf") != Some("PBKDF2-HMAC-SHA256") {
        return reject("reject_unknown_kdf");
    }
    if json_number_field(text, "iterations") != Some(210_000) {
        return reject("reject_unexpected_iterations");
    }
    let mut lens = [0usize; 3];
    for (i, f) in fields.iter().enumerate() {
        match f.and_then(b64_decoded_len) {
            Some(n) => lens[i] = n,
            None => return reject("reject_corrupt_field"),
        }
    }
    if lens[0] != 16 || lens[1] != 12 || lens[2] < 16 {
        return reject("reject_corrupt_lengths");
    }
    out(&[
        ("decision", s("ready_for_kotlin_decrypt")),
        ("kotlinWouldTry", s("1")),
        ("saltBytes", lens[0].to_string()),
        ("ivBytes", lens[1].to_string()),
        ("bodyBytes", lens[2].to_string()),
        ("failClosed", s("1")),
    ])
}

/// ZsxCrypto.jvm header: MAGIC "ZSX1" + version byte (2 current,
/// 1 legacy) + 12B outer nonce + outer AES-GCM (tag 16).
/// Input: hex of the file head + total size. readInner order:
/// size<5 tamper, bad magic tamper, v1 legacy, other version,
/// size<33 tamper. Inner mode/expiry/password gate is separate
/// (extra12b_zsx_open_decide) because it needs decrypted inner
/// metadata, which stays in Kotlin.
pub fn extra12b_zsx_header_decide(input: &str) -> String {
    let m = kv(input);
    let hex = get(&m, "headHex").unwrap_or("");
    let size = i64_of(&m, "sizeBytes").unwrap_or(-1);
    let bytes: Option<Vec<u8>> = if hex.len() % 2 == 0 && hex.len() <= 64 {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect()
    } else {
        None
    };
    let reject = |why: &str| out(&[("decision", s(why)), ("failClosed", s("1"))]);
    let bytes = match bytes {
        Some(b) if size >= 0 && (b.len() as i64) <= size => b,
        _ => return reject("reject_corrupt_input"),
    };
    if size < 5 || bytes.len() < 5 {
        return reject("reject_tamper_too_short");
    }
    if &bytes[..4] != b"ZSX1" {
        return reject("reject_tamper_bad_magic");
    }
    match bytes[4] {
        2 => {}
        1 => return reject("reject_legacy_version"),
        _ => return reject("reject_unsupported_version"),
    }
    if size < 5 + 12 + 16 {
        return reject("reject_tamper_truncated");
    }
    out(&[
        ("decision", s("ready_for_kotlin_outer_decrypt")),
        ("version", s("2")),
        ("failClosed", s("1")),
    ])
}

/// ZsxCrypto.open gate on inner metadata (Kotlin-decrypted):
/// expiry first (now > expiresAt, strict), mode==1 needs a
/// password (presence boolean only) and kdf params; any other
/// mode takes the open-key path in Kotlin — flagged, not hidden.
pub fn extra12b_zsx_open_decide(input: &str) -> String {
    let m = kv(input);
    let mode = i64_of(&m, "mode");
    let now = i64_of(&m, "nowMs");
    let expires = get(&m, "expiresAtMs").unwrap_or("");
    let password_present = b01(&m, "passwordPresent");
    let kdf_present = b01(&m, "kdfPresent");
    if mode.is_none() || now.is_none() || password_present.is_none() || kdf_present.is_none() {
        return out(&[
            ("decision", s("reject_corrupt_input")),
            ("failClosed", s("1")),
        ]);
    }
    if !expires.is_empty() {
        match expires.parse::<i64>() {
            Ok(exp) if now.unwrap() > exp => {
                return out(&[("decision", s("reject_expired")), ("failClosed", s("1"))])
            }
            Ok(_) => {}
            Err(_) => {
                return out(&[
                    ("decision", s("reject_corrupt_input")),
                    ("failClosed", s("1")),
                ])
            }
        }
    }
    if mode == Some(1) {
        if !password_present.unwrap() {
            return out(&[("decision", s("password_required")), ("failClosed", s("1"))]);
        }
        if !kdf_present.unwrap() {
            return out(&[
                ("decision", s("reject_tamper_missing_kdf")),
                ("failClosed", s("1")),
            ]);
        }
        // Argon2id params are fixed in Kotlin (64MiB/3/1); a file
        // claiming weaker params must not weaken derivation.
        let mem = i64_of(&m, "kdfMemKiB").unwrap_or(65_536);
        let iter = i64_of(&m, "kdfIterations").unwrap_or(3);
        let par = i64_of(&m, "kdfParallelism").unwrap_or(1);
        if mem < 65_536 || iter < 3 || par < 1 {
            return out(&[
                ("decision", s("reject_weak_kdf_params")),
                ("failClosed", s("1")),
            ]);
        }
        return out(&[
            ("decision", s("ready_for_kotlin_open_password")),
            ("passwordProtected", s("1")),
            ("failClosed", s("1")),
        ]);
    }
    out(&[
        ("decision", s("ready_for_kotlin_open_openkey")),
        ("passwordProtected", s("0")),
        ("modeOtherThanOne", bit(mode != Some(0))),
        ("failClosed", s("1")),
    ])
}

/// ZsxModels.zsxFileName: trim, blank->config, [^A-Za-z0-9._-]->_,
/// take 48, ensure .zsx suffix (checked after truncation).
pub fn extra12b_zsx_file_name(name: &str) -> String {
    let trimmed = name.trim();
    let base_src = if trimmed.is_empty() {
        "config"
    } else {
        trimmed
    };
    let base: String = base_src
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if base.ends_with(".zsx") {
        base
    } else {
        format!("{}.zsx", base)
    }
}

// ---------- 6. imported file validation / size cap ----------
//
// MainActivity.readFile: stream with 64KiB chunks, accept iff
// size <= limit (picked 64MiB, locked .zsx 8MiB); overshoot is
// detected after the chunk that crosses, then rejected whole.
// ConfigArchive: <=5000 entries, <=1MiB/entry, <=64MiB total,
// skipped extensions, hidden/__MACOSX/empty/NUL entries skipped.
// Pending config file: 1..=4MiB. Fail-closed: unknown kind or
// corrupt size rejects; file name itself is never echoed.

pub fn extra12b_import_validate(input: &str) -> String {
    let (head, body) = head_body(input);
    let m = kv(head);
    let kind = get(&m, "kind").unwrap_or("");
    let limit: i64 = match kind {
        "picked" => 64 * 1024 * 1024,
        "locked" => 8 * 1024 * 1024,
        "pending_config" => 4_194_304,
        "archive" => 64 * 1024 * 1024,
        _ => {
            return out(&[
                ("decision", s("reject_unknown_kind")),
                ("failClosed", s("1")),
            ])
        }
    };
    if kind == "archive" {
        // Body lines: name|sizeBytes|hasNul(0/1)
        const SKIPPED: &[&str] = &[
            "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "pdf", "apk", "exe", "dll", "so",
            "zip", "rar", "7z", "gz", "tgz", "tar", "xz", "mp3", "mp4", "mkv", "doc", "docx",
            "xls", "xlsx",
        ];
        let (mut accepted, mut skipped, mut total) = (0i64, 0i64, 0i64);
        let mut entries = 0i64;
        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            entries += 1;
            if entries > 5000 {
                break; // Kotlin loop stops at MAX_ENTRIES
            }
            let f: Vec<&str> = line.rsplitn(3, '|').collect();
            if f.len() != 3 {
                skipped += 1;
                continue;
            }
            let (has_nul, size_s, name) = (f[0], f[1], f[2]);
            let size = size_s.parse::<i64>().unwrap_or(-1);
            let path = name.replace('\\', "/");
            let base = path.rsplit('/').next().unwrap_or("");
            let ext = base
                .rsplit_once('.')
                .map(|(_, e)| e.to_lowercase())
                .unwrap_or_default();
            if size < 0
                || size > 1024 * 1024
                || base.is_empty()
                || base.starts_with('.')
                || path.starts_with("__MACOSX/")
                || SKIPPED.contains(&ext.as_str())
                || has_nul == "1"
                || size == 0
            {
                skipped += 1;
                continue;
            }
            total += size;
            if total > limit {
                // Kotlin breaks, keeping entries read so far.
                return out(&[
                    ("decision", s("accept_truncated_at_total_cap")),
                    ("accepted", accepted.to_string()),
                    ("skipped", skipped.to_string()),
                    ("totalBytes", total.to_string()),
                    ("failClosed", s("1")),
                ]);
            }
            accepted += 1;
        }
        return out(&[
            (
                "decision",
                s(if accepted > 0 {
                    "accept"
                } else {
                    "reject_no_usable_entries"
                }),
            ),
            ("accepted", accepted.to_string()),
            ("skipped", skipped.to_string()),
            ("totalBytes", total.to_string()),
            ("failClosed", s("1")),
        ]);
    }
    let size = i64_of(&m, "sizeBytes").unwrap_or(-1);
    if size < 0 {
        return out(&[
            ("decision", s("reject_corrupt_size")),
            ("failClosed", s("1")),
        ]);
    }
    if kind == "pending_config" && size == 0 {
        return out(&[
            ("decision", s("reject_empty")),
            ("limitBytes", limit.to_string()),
            ("failClosed", s("1")),
        ]);
    }
    out(&[
        (
            "decision",
            s(if size <= limit {
                "accept"
            } else {
                "reject_too_large"
            }),
        ),
        ("limitBytes", limit.to_string()),
        ("limitMiB", (limit / (1024 * 1024)).to_string()),
        // Streaming proof: Kotlin may read one 64KiB chunk past
        // the limit before rejecting; never the whole file.
        ("maxBytesRead", (limit + 64 * 1024).to_string()),
        ("failClosed", s("1")),
    ])
}

// ---------- 7. subscription auto-update decision ----------
//
// SubscriptionSchedule: interval = min(sub ?: global, global)
// coerceIn(1,168); due iff enabled, url non-blank, and
// lastUpdated<=0 or now-last >= interval*3600000 - 600000 slack.
// dueSubscriptions also drops Geph subscriptions.
// Scheduler sync: cancel when auto-update off or none enabled;
// periodMs = periodHours*900000 coerceAtLeast JobInfo min period
// (Kotlin passes the platform minimums in), flex =
// max(period/4, minFlex), persisted; keep if pending interval
// already equals. runDue/startTest/afterTest gates verbatim.
// Kotlin owns JobScheduler + network (tunnel SOCKS when connected
// else its existing direct fetch — flagged, not changed here).
// Corrupt input: no schedule change, no fetch (fail-closed).

pub fn extra12b_subscription_auto_update(input: &str) -> String {
    let (head, body) = head_body(input);
    let m = kv(head);
    let auto = b01(&m, "autoUpdate");
    let global_hours = i64_of(&m, "globalIntervalHours");
    let now = i64_of(&m, "nowMs");
    if auto.is_none() || global_hours.is_none() || now.is_none() {
        return out(&[
            ("decision", s("keep_schedule_corrupt_input")),
            ("fetch", s("0")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let global_hours = global_hours.unwrap();
    let now = now.unwrap();
    let interval = |sub_hours: Option<i64>| {
        sub_hours
            .unwrap_or(global_hours)
            .min(global_hours)
            .clamp(1, 168)
    };
    // Body lines: enabled|urlPresent|isGeph|lastUpdatedMs|intervalHoursOrEmpty
    let (mut enabled_count, mut due_count, mut corrupt) = (0i64, 0i64, 0i64);
    let mut period_hours: Option<i64> = None;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 5
            || !matches!(f[0], "0" | "1")
            || !matches!(f[1], "0" | "1")
            || !matches!(f[2], "0" | "1")
        {
            corrupt += 1;
            continue;
        }
        let last = match f[3].parse::<i64>() {
            Ok(v) => v,
            Err(_) => {
                corrupt += 1;
                continue;
            }
        };
        let sub_hours = if f[4].is_empty() {
            None
        } else {
            match f[4].parse::<i64>() {
                Ok(v) => Some(v),
                Err(_) => {
                    corrupt += 1;
                    continue;
                }
            }
        };
        if f[0] == "1" {
            enabled_count += 1;
            let ih = interval(sub_hours);
            period_hours = Some(period_hours.map_or(ih, |p: i64| p.min(ih)));
            let due =
                f[1] == "1" && f[2] == "0" && (last <= 0 || now - last >= ih * 3_600_000 - 600_000);
            if due {
                due_count += 1;
            }
        }
    }
    let period_hours = period_hours.unwrap_or_else(|| global_hours.clamp(1, 168));
    let min_period = i64_of(&m, "minPeriodMs").unwrap_or(900_000).max(1);
    let min_flex = i64_of(&m, "minFlexMs").unwrap_or(300_000).max(1);
    let period_ms = (period_hours * 900_000).max(min_period);
    let flex_ms = (period_ms / 4).max(min_flex);
    let pending_ms = i64_of(&m, "pendingIntervalMs").unwrap_or(-1);
    let schedule = if !auto.unwrap() || enabled_count == 0 {
        "cancel"
    } else if pending_ms == period_ms {
        "keep"
    } else {
        "schedule_persisted"
    };
    let fetch = auto.unwrap() && due_count > 0;
    // afterUpdate/startTest/afterTest gates.
    let start_test = fetch
        && b01(&m, "autoTestAfterUpdate").unwrap_or(false)
        && !b01(&m, "pingRunning").unwrap_or(false)
        && i64_of(&m, "profileCount").unwrap_or(0) > 0;
    let reachable = b01(&m, "anyReachable").unwrap_or(false);
    out(&[
        ("decision", s("ok")),
        ("schedule", s(schedule)),
        ("periodHours", period_hours.to_string()),
        ("periodMs", period_ms.to_string()),
        ("flexMs", flex_ms.to_string()),
        ("enabledCount", enabled_count.to_string()),
        ("dueCount", due_count.to_string()),
        ("corrupt", corrupt.to_string()),
        ("fetch", bit(fetch)),
        (
            "fetchRoute",
            s(if b01(&m, "tunnelConnected").unwrap_or(false) {
                "tunnel_socks_kotlin"
            } else {
                "direct_existing_kotlin"
            }),
        ),
        ("startTestAfterUpdate", bit(start_test)),
        (
            "removeInvalidAfterTest",
            bit(b01(&m, "autoRemoveInvalidAfterTest").unwrap_or(false) && reachable),
        ),
        (
            "sortAfterTest",
            bit(b01(&m, "autoSortAfterTest").unwrap_or(false)),
        ),
    ])
}

// ---------- 8. per-app split matching (separate stage) ----------
//
// Two layers, decided separately from chain fallback (9):
//  A. TUN include/exclude (applyAppRules / applyAppLists):
//     include-empty or per-app-config-empty is blocked at the UI
//     (MainActivity empty-split dialog: cancel / pick apps /
//     disable-and-connect) — never silently connect. Exclude-
//     empty is allowed (all tunnel except self). Self is always
//     disallowed unless selfInTunnel; in include mode self is
//     added only when selfInTunnel. Per-app-config mode needs
//     every app in the TUN, so include/exclude lists are ignored.
//  B. Per-app config routes (PerAppConfigRouting): assigned app
//     -> its profile, others -> default; missing profile is
//     Unsupported (fail-closed, never default/direct); empty
//     routes require() fails. No direct outbound exists.
// Query package is matched exactly (package_name semantics);
// package/profile ids in body lines: pkg|profileId|present(0/1).
// Only the query result is output, never the whole list.

pub fn extra12b_split_match(input: &str) -> String {
    let (head, body) = head_body(input);
    let m = kv(head);
    let enabled = b01(&m, "perAppEnabled");
    let bypass = b01(&m, "bypassMode");
    let config_enabled = b01(&m, "perAppConfigEnabled");
    let self_in_tunnel = b01(&m, "selfInTunnel").unwrap_or(false);
    let query = get(&m, "queryPackage").unwrap_or("");
    let self_pkg = get(&m, "selfPackage").unwrap_or("");
    if enabled.is_none()
        || bypass.is_none()
        || config_enabled.is_none()
        || query.is_empty()
        || self_pkg.is_empty()
    {
        return out(&[
            ("decision", s("block_corrupt_input")),
            ("directWindow", s("0")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let (enabled, bypass, config_enabled) =
        (enabled.unwrap(), bypass.unwrap(), config_enabled.unwrap());
    // Body: selected packages, one per line, or route lines
    // pkg|profileId|present when config mode is on.
    let mut selected: Vec<String> = Vec::new();
    let mut routes: Vec<(String, String, bool)> = Vec::new();
    let mut corrupt = false;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if config_enabled {
            let f: Vec<&str> = line.split('|').collect();
            if f.len() != 3 || f[0].is_empty() || f[1].is_empty() || !matches!(f[2], "0" | "1") {
                corrupt = true;
                continue;
            }
            if routes.iter().any(|(p, id, _)| p == f[0] && id != f[1]) {
                corrupt = true; // conflicting assignment
            }
            routes.push((s(f[0]), s(f[1]), f[2] == "1"));
        } else {
            selected.push(s(line));
        }
    }
    if corrupt {
        return out(&[
            ("decision", s("block_corrupt_input")),
            ("directWindow", s("0")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    if config_enabled {
        if routes.is_empty() {
            return out(&[
                ("decision", s("block_empty_split_dialog")),
                ("directWindow", s("0")),
            ]);
        }
        if routes.iter().any(|(_, _, present)| !present) {
            return out(&[
                ("decision", s("block_unsupported_missing_profile")),
                ("directWindow", s("0")),
            ]);
        }
        let assigned = routes.iter().find(|(p, _, _)| p == query);
        return out(&[
            (
                "decision",
                s(if assigned.is_some() {
                    "tunnel_assigned_exit"
                } else {
                    "tunnel_default_exit"
                }),
            ),
            ("tunIncludeExcludeIgnored", s("1")),
            ("directWindow", s("0")),
        ]);
    }
    if !enabled || selected.is_empty() {
        if enabled && !bypass && selected.is_empty() {
            return out(&[
                ("decision", s("block_empty_split_dialog")),
                ("directWindow", s("0")),
            ]);
        }
        // Off, or exclude-empty: everything tunnels except self
        // (unless selfInTunnel).
        let self_out = query == self_pkg && !self_in_tunnel;
        return out(&[
            (
                "decision",
                s(if self_out {
                    "bypass_self"
                } else {
                    "tunnel_default_exit"
                }),
            ),
            ("directWindow", s("0")),
        ]);
    }
    let in_list = selected.iter().any(|p| p == query);
    let decision = if bypass {
        if in_list || query == self_pkg {
            "bypass_disallowed"
        } else {
            "tunnel_default_exit"
        }
    } else if query == self_pkg {
        if self_in_tunnel {
            "tunnel_default_exit"
        } else {
            "bypass_self"
        }
    } else if in_list {
        "tunnel_default_exit"
    } else {
        "not_in_tunnel"
    };
    out(&[("decision", s(decision)), ("directWindow", s("0"))])
}

// ---------- 9. chain route / fallback selection (separate stage) ----------
//
// ChainFallback.decide and AutoFallback.next verbatim. Stage 1:
// one Psiphon-carrier + Aether-exit escalation. Stage 2: Geph,
// only with a Geph profile and the kill-switch holding TUN up.
// Never direct, never while established, never after user stop.
// Corrupt booleans fail closed to surface_error/give_up.

pub fn extra12b_chain_fallback(input: &str) -> String {
    let m = kv(input);
    let keys = [
        "userEnabled",
        "explicitCrossChain",
        "alreadyEscalated",
        "userStopped",
        "sessionCurrent",
        "establishedOnce",
        "pairingAvailable",
        "gephAvailable",
        "killSwitchHolding",
    ];
    if keys.iter().any(|k| b01(&m, k).is_none()) {
        return out(&[
            ("decision", s("surface_error")),
            ("nextStage", s("GIVE_UP")),
            ("directWindow", s("0")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let b = |k: &str| b01(&m, k).unwrap();
    let escalate = b("userEnabled")
        && !b("explicitCrossChain")
        && !b("alreadyEscalated")
        && !b("userStopped")
        && b("sessionCurrent")
        && !b("establishedOnce")
        && b("pairingAvailable");
    let current = get(&m, "currentStage").unwrap_or("AETHER");
    let next = if !b("userEnabled") || b("userStopped") || b("establishedOnce") {
        "GIVE_UP"
    } else {
        match current {
            "AETHER" => {
                if b("pairingAvailable") {
                    "PSIPHON_CHAIN"
                } else if b("gephAvailable") && b("killSwitchHolding") {
                    "GEPH"
                } else {
                    "GIVE_UP"
                }
            }
            "PSIPHON_CHAIN" => {
                if b("gephAvailable") && b("killSwitchHolding") {
                    "GEPH"
                } else {
                    "GIVE_UP"
                }
            }
            _ => "GIVE_UP", // GEPH, GIVE_UP, unknown: terminal
        }
    };
    out(&[
        (
            "decision",
            s(if escalate {
                "escalate_chain"
            } else {
                "surface_error"
            }),
        ),
        ("nextStage", s(next)),
        ("directWindow", s("0")),
    ])
}

// ---------- 10. network change / reconnect decision ----------
//
// watchUnderlyingNetwork: only xray/cross-chain kinds watch;
// first/same network ignored; after 1500ms settle (and swap
// drain) xray+reconnectOnNetworkChange+not-auto-select rebuilds
// in place (same session only, else log-and-keep), everything
// else moves sing-box connections. watchNetworkChanges:
// auto-select re-measures after settle. watchNetworkType: only
// when enabled rulesets depend on network type and type changed.
// Kill-switch hold: network back -> retry after settle, stale
// attempt (>8000ms) restarts, backoff 3000 doubling to 60000,
// attempt cap 150000ms. Corrupt input holds fail-closed: the
// holding TUN stays, no direct window, Kotlin decides.

pub fn extra12b_network_change(input: &str) -> String {
    let m = kv(input);
    let event = get(&m, "event").unwrap_or("");
    let kind = get(&m, "kind").unwrap_or("");
    let hold = |why: &str| {
        out(&[
            ("decision", s(why)),
            ("directWindow", s("0")),
            ("fallback_kotlin", s("1")),
        ])
    };
    if !matches!(
        event,
        "available" | "lost" | "capabilities" | "network_back" | "retry_tick"
    ) || kind.is_empty()
    {
        return hold("hold_fail_closed_corrupt_input");
    }
    let b = |k: &str| b01(&m, k).unwrap_or(false);
    let settle = 1500;
    let decision = match event {
        "available" => {
            let prev = i64_of(&m, "previousNetwork").unwrap_or(-1);
            let cur = i64_of(&m, "currentNetwork").unwrap_or(-1);
            if cur < 0 {
                return hold("hold_fail_closed_corrupt_input");
            }
            if prev < 0 || prev == cur {
                "ignore_first_or_same_network"
            } else if b("autoSelectSession") {
                "settle_then_remeasure_autoselect"
            } else if kind != "xray" && kind != "cross_chain" {
                "ignore_kind_not_watched"
            } else if kind == "xray" && b("reconnectOnNetworkChange") {
                if !b("connected")
                    || b("swappingCore")
                    || b("killSwitchActive")
                    || b("reconnecting")
                {
                    "ignore_rebuild_guard"
                } else if b("sameSessionPlan") {
                    "settle_then_rebuild_in_place"
                } else {
                    "keep_tunnel_log_reconnect_needed"
                }
            } else {
                "settle_then_move_singbox_connections"
            }
        }
        "capabilities" => {
            if kind != "xray" || b("autoSelectSession") || !b("networkTypeDependent") {
                "ignore_network_type_not_watched"
            } else if get(&m, "networkType").unwrap_or("").is_empty()
                || get(&m, "networkType") == get(&m, "builtNetworkType")
            {
                "ignore_same_network_type"
            } else if !b("connected") {
                "ignore_rebuild_guard"
            } else if b("sameSessionPlan") {
                "settle_then_rebuild_for_network_type"
            } else {
                "keep_tunnel_log_reconnect_needed"
            }
        }
        "lost" => {
            if b("killSwitchActive") {
                "hold_fail_closed_wait_network"
            } else {
                "ignore_network_lost"
            }
        }
        "network_back" => {
            if b("userStopped") {
                "ignore_user_stopped"
            } else if b("reconnecting") {
                if i64_of(&m, "attemptRunningMs").unwrap_or(0) < 8000 {
                    "ignore_attempt_fresh"
                } else {
                    "restart_stale_attempt"
                }
            } else if !b("killSwitchActive") {
                "ignore_no_kill_switch_hold"
            } else {
                "settle_then_retry_from_hold"
            }
        }
        _ => {
            // retry_tick
            if b("userStopped") || !b("killSwitchActive") || b("reconnecting") {
                "ignore_retry_guard"
            } else if b("holdWatchActive") && !b("holdNetworkPresent") {
                "wait_for_network"
            } else {
                "retry_from_hold_now"
            }
        }
    };
    let retry_delay = i64_of(&m, "retryDelayMs").unwrap_or(3000).clamp(1, 60_000);
    out(&[
        ("decision", s(decision)),
        ("settleMs", settle.to_string()),
        ("retryDelayMs", retry_delay.to_string()),
        (
            "nextRetryDelayMs",
            (retry_delay.saturating_mul(2)).min(60_000).to_string(),
        ),
        ("reconnectAttemptCapMs", s("150000")),
        ("directWindow", s("0")),
    ])
}

// ---------- 11. Tile / Widget / Boot / Always-on decision ----------
//
// Four entry paths; none may bypass the section-12 DNS gate or
// VPN consent. Tile: active/transitioning -> stop (IKEv2 vs
// AndroidVpn; locked -> unlockAndRun); else connect in place
// only with profile + consent + unlocked, else open app; plan
// failure -> disconnected + open app. Widget: toggle stops only
// when on; connect PendingIntent goes in-place only with
// profile + non-IKEv2 + consent, else opens app; refresh is
// throttled 900ms, skipped when no widgets or render key same.
// Boot: subscription sync always; auto-connect only when
// enabled, active profile present, non-IKEv2, and consent
// granted (proxy-only skips consent). Always-on: null intent +
// SDK>=29 + isAlwaysOn, or SERVICE_INTERFACE, starts active
// with allowProxyOnly=false; CMD_START_ACTIVE allows proxy-only.
// Corrupt state/entry: no start, Kotlin fallback.

pub fn extra12b_entry_decision(input: &str) -> String {
    let m = kv(input);
    let entry = get(&m, "entry").unwrap_or("");
    let state = get(&m, "state").unwrap_or("");
    let known_state = matches!(
        state,
        "Idle" | "Connecting" | "Connected" | "Reconnecting" | "Disconnecting" | "Error"
    );
    if !matches!(
        entry,
        "tile"
            | "widget"
            | "boot"
            | "always_on"
            | "service_interface"
            | "cmd_start_active"
            | "cmd_stop"
    ) || !known_state
    {
        return out(&[
            ("decision", s("block_corrupt_input")),
            ("directWindow", s("0")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let b = |k: &str| b01(&m, k).unwrap_or(false);
    let active = matches!(state, "Connecting" | "Connected" | "Reconnecting");
    let transitioning = matches!(state, "Connecting" | "Reconnecting" | "Disconnecting");
    let on = active || transitioning;
    let stop_target = if b("ikev2Active") {
        "stop_ikev2"
    } else {
        "stop_android_vpn"
    };
    let decision = match entry {
        "tile" => {
            if on {
                if b("locked") {
                    "unlock_then_stop"
                } else {
                    stop_target
                }
            } else if !b("hasProfile") || !b("consentGranted") || b("locked") {
                "open_app_to_connect"
            } else if b("planStart") {
                "connect_in_place"
            } else {
                "mark_disconnected_open_app"
            }
        }
        "widget" => {
            if get(&m, "action").unwrap_or("toggle") == "refresh" {
                let since = i64_of(&m, "sinceLastPushMs").unwrap_or(0);
                if !b("force") && since < 900 {
                    "skip_refresh_throttled"
                } else if !b("force") && !b("widgetsPresent") {
                    "skip_refresh_no_widgets"
                } else if !b("force") && b("renderKeySame") {
                    "skip_refresh_unchanged"
                } else {
                    "push_widget"
                }
            } else if on {
                stop_target
            } else if b("hasProfile") && !b("profileIkev2") && b("consentGranted") {
                "connect_in_place_foreground_service"
            } else {
                "open_app_to_connect"
            }
        }
        "boot" => {
            if get(&m, "action").unwrap_or("boot_completed") != "boot_completed" {
                "ignore_not_boot"
            } else if !b("autoConnectOnBoot") {
                "sync_subscriptions_only"
            } else if !b("hasProfile") || b("profileIkev2") {
                "sync_subscriptions_only"
            } else if !b("proxyOnly") && !b("consentGranted") {
                "sync_subscriptions_skip_no_consent"
            } else {
                "sync_subscriptions_start_active"
            }
        }
        "always_on" => {
            if i64_of(&m, "sdkInt").unwrap_or(0) >= 29 && b("isAlwaysOn") {
                if on {
                    "foreground_only_already_active"
                } else {
                    "start_active_no_proxy_only"
                }
            } else {
                "stop_everything"
            }
        }
        "service_interface" => {
            if on {
                "foreground_only_already_active"
            } else {
                "start_active_no_proxy_only"
            }
        }
        "cmd_start_active" => {
            if on {
                "foreground_only_already_active"
            } else {
                "start_active_allow_proxy_only"
            }
        }
        _ => "stop_everything", // cmd_stop
    };
    out(&[
        ("decision", s(decision)),
        ("entry", s(entry)),
        // Every start path still passes consent + section-12 gate.
        (
            "dnsGateRequired",
            bit(decision.contains("start") || decision.contains("connect_in_place")),
        ),
        ("directWindow", s("0")),
    ])
}

// ---------- 12. DNS / PrivateDNS / fail-closed (most sensitive) ----------
//
// PrivateDns: SDK<28 -> inactive. isActive: any non-VPN network
// with INTERNET capability and isPrivateDnsActive. manualHost:
// first non-VPN active network's privateDnsServerName (note:
// no INTERNET-capability check there — quirk kept, flagged).
// Body lines: transportVpn|internet|privateDnsActive|hostPresent
// (hostname itself never crosses; Kotlin compares ack exactly).
// Gate (startTunnel, all four entry paths + in-app): proxy-only
// bypasses (no TUN — flagged); manual host present and ack !=
// host -> block fail-closed; otherwise proceed with DoT/853
// blocked in routing where the front applies (StartPlanner
// blockDotPort853 = isActive, except carrier chains).
// Corrupt input blocks. No direct window in any branch.

pub fn extra12b_private_dns_gate(input: &str) -> String {
    let (head, body) = head_body(input);
    let m = kv(head);
    let entry = get(&m, "entry").unwrap_or("");
    let sdk = i64_of(&m, "sdkInt");
    let proxy_only = b01(&m, "proxyOnly");
    let ack_matches = b01(&m, "ackMatchesHost");
    if !matches!(entry, "tile" | "widget" | "boot" | "always_on" | "app")
        || sdk.is_none()
        || proxy_only.is_none()
        || ack_matches.is_none()
    {
        return out(&[
            ("decision", s("block_fail_closed_corrupt_input")),
            ("directWindow", s("0")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let mut is_active = false;
    let mut manual_host = false;
    let mut corrupt = false;
    if sdk.unwrap() >= 28 {
        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('|').collect();
            if f.len() != 4 || f.iter().any(|v| !matches!(*v, "0" | "1")) {
                corrupt = true;
                continue;
            }
            let (vpn, internet, pd_active, host) =
                (f[0] == "1", f[1] == "1", f[2] == "1", f[3] == "1");
            if vpn {
                continue;
            }
            if internet && pd_active {
                is_active = true;
            }
            if pd_active && host && !manual_host {
                manual_host = true; // first match wins (Kotlin)
            }
        }
    }
    if corrupt {
        return out(&[
            ("decision", s("block_fail_closed_corrupt_input")),
            ("directWindow", s("0")),
            ("fallback_kotlin", s("1")),
        ]);
    }
    let carrier = b01(&m, "carrierChain").unwrap_or(false);
    let block_dot = is_active && !carrier;
    if proxy_only.unwrap() {
        return out(&[
            ("decision", s("proceed_proxy_only_no_tun")),
            ("entry", s(entry)),
            ("privateDnsActive", bit(is_active)),
            ("manualHostPresent", bit(manual_host)),
            ("blockDotPort853", s("0")),
            ("directWindow", s("0")),
        ]);
    }
    if is_active && !ack_matches.unwrap() {
        return out(&[
            (
                "decision",
                s("block_fail_closed_unacknowledged_private_dns"),
            ),
            ("entry", s(entry)),
            ("privateDnsActive", s("1")),
            ("manualHostPresent", s("1")),
            ("blockDotPort853", bit(block_dot)),
            ("directWindow", s("0")),
        ]);
    }
    out(&[
        (
            "decision",
            s(if is_active {
                "proceed_acknowledged_block_dot853"
            } else {
                "proceed_private_dns_inactive"
            }),
        ),
        ("entry", s(entry)),
        ("privateDnsActive", bit(is_active)),
        ("manualHostPresent", bit(manual_host)),
        ("blockDotPort853", bit(block_dot)),
        ("directWindow", s("0")),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(out: &str, needle: &str) {
        assert!(out.contains(needle), "missing {needle} in:\n{out}");
    }

    // 1 stats
    #[test]
    fn stats_delta_cumulative_uid() {
        let o = extra12b_stats_aggregate(
            "mode=delta\nelapsedMs=2000\n---\n1000,500,1000\n2000,500,500\nbad\n",
        );
        has(&o, "totalDown=3000");
        has(&o, "downBps=4000");
        has(&o, "avgDownBps=1500");
        has(&o, "rejected=1");
        // Cumulative: first sample baseline only, decrease clamped.
        let o = extra12b_stats_aggregate("mode=cumulative\n---\n100,50,1000\n300,40,1000\n");
        has(&o, "totalDown=200");
        has(&o, "totalUp=0");
        // UID unsupported (-1) yields 0 and keeps baseline.
        let o = extra12b_stats_aggregate(
            "mode=uid\nlastDown=100\nlastUp=100\n---\n-1,-1,1000\n200,150,1000\n",
        );
        has(&o, "totalDown=100");
        has(&o, "totalUp=50");
        has(
            &extra12b_stats_aggregate("mode=bogus"),
            "reject_corrupt_mode",
        );
        // Boundary: span 0 coerced to 1, no div-by-zero.
        has(
            &extra12b_stats_aggregate("mode=delta\n---\n5,5,0"),
            "downBps=5000",
        );
    }

    // 2 crash
    #[test]
    fn aether_failure_thresholds() {
        let line = "line=MASQUE exit location IR rejected";
        has(
            &extra12b_aether_failure(&format!("{line}\ncount=1\ndirectRelaunch=0")),
            "terminal=0",
        );
        has(
            &extra12b_aether_failure(&format!("{line}\ncount=2\ndirectRelaunch=0")),
            "terminal=1",
        );
        has(
            &extra12b_aether_failure(&format!("{line}\ncount=1\ndirectRelaunch=1")),
            "terminal=1",
        );
        let pin = "line=tls pin: none of the keys matched\ncount=2";
        has(&extra12b_aether_failure(pin), "threshold=3");
        has(
            &extra12b_aether_failure("line=bootstrap tunnel upstream proxy refused\ncount=2"),
            "terminal=1",
        );
        // Paired non-exitloc line and empty line do not count.
        has(
            &extra12b_aether_failure("line=MASQUE tunnel ended"),
            "kind=NONE",
        );
        has(&extra12b_aether_failure(""), "kind=NONE");
    }

    #[test]
    fn core_crash_log_decision() {
        has(
            &extra12b_core_crash_log("prevExists=0\nprevChars=0\ntextBlank=1"),
            "decision=none",
        );
        let o = extra12b_core_crash_log("prevExists=1\nprevChars=99999\ntextBlank=0");
        has(&o, "show_once_redacted_then_delete");
        has(&o, "shownChars=8192");
        has(
            &extra12b_core_crash_log("prevExists=1\nprevChars=10\ntextBlank=1"),
            "delete_only",
        );
    }

    // 3 notification
    #[test]
    fn notification_display_logic() {
        let o = extra12b_notification_display(
            "phase=connected\ndownBps=512\nupBps=2048\ntotalDown=1048576\ntotalUp=0\nshowSpeed=1\nchip=Speed\nconnectedAtMs=1000\nnowMs=61000",
        );
        has(&o, "downRate=512 B/s");
        has(&o, "upRate=2.0 KB/s");
        has(&o, "totalDownText=1.0 MB");
        has(&o, "chipText=\u{2193} 512B/s");
        has(&o, "elapsedShort=1m");
        // Boundary rates.
        has(
            &extra12b_notification_display("phase=connected\ndownBps=1023"),
            "downRate=1023 B/s",
        );
        has(
            &extra12b_notification_display("phase=connected\ndownBps=1024"),
            "downRate=1.0 KB/s",
        );
        has(
            &extra12b_notification_display("phase=connected\ndownBps=1073741824"),
            "downRate=1.00 GB/s",
        );
        // showSpeed off -> on chip; ConfigName wins over showSpeed.
        has(
            &extra12b_notification_display("phase=connected\nshowSpeed=0\nchip=Speed"),
            "chipKind=on",
        );
        let o = extra12b_notification_display(
            "phase=connected\nshowSpeed=0\nchip=ConfigName\nconfigName=abcdefghijklmnop",
        );
        has(&o, "chipKind=config_name");
        has(&o, "chipNameChars=10");
        assert!(!o.contains("abcdefghij"), "config name echoed:\n{o}");
        // Total chip, stage progress, corrupt phase.
        has(
            &extra12b_notification_display(
                "phase=connected\nchip=Total\ntotalDown=1024\ntotalUp=1024",
            ),
            "chipText=2.0 KB",
        );
        has(
            &extra12b_notification_display("phase=connecting\nstage=Tunnel"),
            "progress=75",
        );
        has(
            &extra12b_notification_display("phase=bogus"),
            "reject_corrupt_input",
        );
    }

    // 4 cache
    #[test]
    fn cache_cleanup_allowlist() {
        let body = "cache/ephemeral|dir|0\ncache/ephemeral/aether|dir|0\ncache/shared/x.zsx|file|0\nnoBackup/pending-config.sealed|file|0\nfiles/profiles.json|file|0\n../etc|dir|0\ncache/shared/link|file|1";
        let o = extra12b_cache_cleanup(&format!(
            "event=stop\nephemeral=1\ncoreRunning=0\n---\n{body}"
        ));
        has(
            &o,
            "delete=cache/ephemeral,cache/shared/x.zsx,noBackup/pending-config.sealed",
        );
        has(&o, "rejected=2");
        assert!(!o.contains("profiles.json"));
        // Not ephemeral: no wipe. Share done: shared retained.
        let o = extra12b_cache_cleanup(&format!(
            "event=share_done\nephemeral=1\ncoreRunning=0\n---\n{body}"
        ));
        has(&o, "delete=\n");
        // Cert cleanup: direct children only.
        let o = extra12b_cache_cleanup("event=cert_cleanup\nephemeral=0\ncoreRunning=0\n---\nfiles/openconnect/key.pem|file|0\nfiles/openconnect/sub/x|file|0");
        has(&o, "delete=files/openconnect/key.pem");
        has(
            &extra12b_cache_cleanup("event=bogus"),
            "keep_all_corrupt_input",
        );
    }

    // 5 encrypted — prove no secret/plaintext ever leaves.
    #[test]
    fn encrypted_backup_decisions_no_secret() {
        // salt 16B, iv 12B, body 32B base64 (sentinel-ish values).
        let salt = "AAECAwQFBgcICQoLDA0ODw==";
        let iv = "AAECAwQFBgcICQoL";
        let body = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let good = format!(
            "{{\"zedsecureEncryptedBackup\":1,\"kdf\":\"PBKDF2-HMAC-SHA256\",\"iterations\":210000,\"salt\":\"{salt}\",\"iv\":\"{iv}\",\"body\":\"{body}\"}}"
        );
        let o = extra12b_encrypted_backup_decide(&good);
        has(&o, "ready_for_kotlin_decrypt");
        for secret in [salt, iv, body] {
            assert!(!o.contains(secret), "envelope value echoed");
        }
        has(
            &extra12b_encrypted_backup_decide("{\"plain\":true}"),
            "not_encrypted_backup",
        );
        // Weaker iterations: Kotlin would try, we fail closed.
        let weak = good.replace("210000", "1000");
        let o = extra12b_encrypted_backup_decide(&weak);
        has(&o, "reject_unexpected_iterations");
        has(&o, "kotlinWouldTry=1");
        let corrupt = good.replace(salt, "!!!not-base64!!!");
        has(
            &extra12b_encrypted_backup_decide(&corrupt),
            "reject_corrupt_field",
        );
        let short_iv = good.replace(&format!("\"iv\":\"{}\"", iv), "\"iv\":\"AAECAw==\"");
        has(
            &extra12b_encrypted_backup_decide(&short_iv),
            "reject_corrupt_lengths",
        );
    }

    #[test]
    fn zsx_header_and_open_decisions() {
        // "ZSX1" + v2.
        has(
            &extra12b_zsx_header_decide("headHex=5a53583102\nsizeBytes=100"),
            "ready_for_kotlin_outer_decrypt",
        );
        has(
            &extra12b_zsx_header_decide("headHex=5a53583101\nsizeBytes=100"),
            "reject_legacy_version",
        );
        has(
            &extra12b_zsx_header_decide("headHex=5a53583103\nsizeBytes=100"),
            "reject_unsupported_version",
        );
        has(
            &extra12b_zsx_header_decide("headHex=0011223302\nsizeBytes=100"),
            "reject_tamper_bad_magic",
        );
        has(
            &extra12b_zsx_header_decide("headHex=5a53583102\nsizeBytes=32"),
            "reject_tamper_truncated",
        );
        has(
            &extra12b_zsx_header_decide("headHex=zz\nsizeBytes=100"),
            "reject_corrupt_input",
        );
        // Expiry strict >, before password gate.
        has(
            &extra12b_zsx_open_decide(
                "mode=1\nnowMs=100\nexpiresAtMs=100\npasswordPresent=0\nkdfPresent=1",
            ),
            "password_required",
        );
        has(
            &extra12b_zsx_open_decide(
                "mode=1\nnowMs=101\nexpiresAtMs=100\npasswordPresent=0\nkdfPresent=1",
            ),
            "reject_expired",
        );
        has(
            &extra12b_zsx_open_decide("mode=1\nnowMs=1\npasswordPresent=1\nkdfPresent=0"),
            "reject_tamper_missing_kdf",
        );
        has(
            &extra12b_zsx_open_decide(
                "mode=1\nnowMs=1\npasswordPresent=1\nkdfPresent=1\nkdfMemKiB=1024",
            ),
            "reject_weak_kdf_params",
        );
        has(
            &extra12b_zsx_open_decide("mode=0\nnowMs=1\npasswordPresent=0\nkdfPresent=0"),
            "ready_for_kotlin_open_openkey",
        );
        assert_eq!(extra12b_zsx_file_name("  my config! "), "my_config_.zsx");
        assert_eq!(extra12b_zsx_file_name(""), "config.zsx");
        assert_eq!(extra12b_zsx_file_name("a.zsx"), "a.zsx");
    }

    // 6 import
    #[test]
    fn import_caps_fail_closed() {
        has(
            &extra12b_import_validate("kind=picked\nsizeBytes=67108864"),
            "decision=accept",
        );
        has(
            &extra12b_import_validate("kind=picked\nsizeBytes=67108865"),
            "reject_too_large",
        );
        has(
            &extra12b_import_validate("kind=locked\nsizeBytes=8388609"),
            "reject_too_large",
        );
        has(
            &extra12b_import_validate("kind=pending_config\nsizeBytes=0"),
            "reject_empty",
        );
        has(
            &extra12b_import_validate("kind=bogus\nsizeBytes=1"),
            "reject_unknown_kind",
        );
        has(
            &extra12b_import_validate("kind=picked\nsizeBytes=-5"),
            "reject_corrupt_size",
        );
        let o = extra12b_import_validate(
            "kind=archive\n---\na.conf|100|0\nb.png|100|0\n.hidden|10|0\n__MACOSX/x|10|0\nbig.conf|1048577|0\nnul.conf|10|1",
        );
        has(&o, "decision=accept");
        has(&o, "accepted=1");
        has(&o, "skipped=5");
    }

    // 7 subscription
    #[test]
    fn subscription_schedule_decisions() {
        // Due exactly at interval minus 10min slack.
        let now = 12 * 3_600_000 - 600_000 + 1;
        let o = extra12b_subscription_auto_update(&format!(
            "autoUpdate=1\nglobalIntervalHours=12\nnowMs={now}\n---\n1|1|0|0|\n1|1|0|1|\n1|1|1|0|\n0|1|0|0|"
        ));
        has(&o, "dueCount=2"); // never-updated + slack boundary; geph/disabled out
        has(&o, "schedule=schedule_persisted");
        has(&o, "fetch=1");
        // Sub interval shorter than global wins; period uses min.
        let o = extra12b_subscription_auto_update(
            "autoUpdate=1\nglobalIntervalHours=12\nnowMs=0\npendingIntervalMs=2700000\n---\n1|1|0|999999999|3",
        );
        has(&o, "periodHours=3");
        has(&o, "schedule=keep");
        // Off -> cancel, no fetch. Corrupt -> keep schedule.
        has(
            &extra12b_subscription_auto_update(
                "autoUpdate=0\nglobalIntervalHours=12\nnowMs=0\n---\n1|1|0|0|",
            ),
            "schedule=cancel",
        );
        has(
            &extra12b_subscription_auto_update("autoUpdate=x"),
            "keep_schedule_corrupt_input",
        );
        // afterTest: remove-invalid needs a reachable profile.
        let o = extra12b_subscription_auto_update(
            "autoUpdate=1\nglobalIntervalHours=12\nnowMs=0\nautoRemoveInvalidAfterTest=1\nanyReachable=0\n---\n1|1|0|0|",
        );
        has(&o, "removeInvalidAfterTest=0");
    }

    // 8 split
    #[test]
    fn split_matching_layers() {
        let base = "perAppEnabled=1\nbypassMode=0\nperAppConfigEnabled=0\nselfPackage=self.app\n";
        has(
            &extra12b_split_match(&format!("{base}queryPackage=a.app\n---\na.app")),
            "tunnel_default_exit",
        );
        has(
            &extra12b_split_match(&format!("{base}queryPackage=b.app\n---\na.app")),
            "not_in_tunnel",
        );
        has(
            &extra12b_split_match(&format!("{base}queryPackage=self.app\n---\na.app")),
            "bypass_self",
        );
        // Include-empty blocked; exclude-empty allowed.
        has(
            &extra12b_split_match(&format!("{base}queryPackage=a.app")),
            "block_empty_split_dialog",
        );
        let excl = base.replace("bypassMode=0", "bypassMode=1");
        has(
            &extra12b_split_match(&format!("{excl}queryPackage=a.app")),
            "tunnel_default_exit",
        );
        has(
            &extra12b_split_match(&format!("{excl}queryPackage=a.app\n---\na.app")),
            "bypass_disallowed",
        );
        // Per-app config: assigned/default/missing/empty/conflict.
        let cfg = "perAppEnabled=0\nbypassMode=0\nperAppConfigEnabled=1\nselfPackage=self.app\n";
        has(
            &extra12b_split_match(&format!("{cfg}queryPackage=a.app\n---\na.app|p1|1")),
            "tunnel_assigned_exit",
        );
        has(
            &extra12b_split_match(&format!("{cfg}queryPackage=b.app\n---\na.app|p1|1")),
            "tunnel_default_exit",
        );
        has(
            &extra12b_split_match(&format!("{cfg}queryPackage=a.app\n---\na.app|p1|0")),
            "block_unsupported_missing_profile",
        );
        has(
            &extra12b_split_match(&format!("{cfg}queryPackage=a.app")),
            "block_empty_split_dialog",
        );
        has(
            &extra12b_split_match(&format!(
                "{cfg}queryPackage=a.app\n---\na.app|p1|1\na.app|p2|1"
            )),
            "block_corrupt_input",
        );
    }

    // 9 chain
    #[test]
    fn chain_fallback_stages() {
        let ok = "userEnabled=1\nexplicitCrossChain=0\nalreadyEscalated=0\nuserStopped=0\nsessionCurrent=1\nestablishedOnce=0\npairingAvailable=1\ngephAvailable=1\nkillSwitchHolding=1\ncurrentStage=AETHER";
        let o = extra12b_chain_fallback(ok);
        has(&o, "decision=escalate_chain");
        has(&o, "nextStage=PSIPHON_CHAIN");
        // No pairing: Geph only with holding TUN.
        let no_pair = ok.replace("pairingAvailable=1", "pairingAvailable=0");
        has(&extra12b_chain_fallback(&no_pair), "nextStage=GEPH");
        let no_hold = no_pair.replace("killSwitchHolding=1", "killSwitchHolding=0");
        has(&extra12b_chain_fallback(&no_hold), "nextStage=GIVE_UP");
        // Established/user-stop/explicit chain never escalate.
        has(
            &extra12b_chain_fallback(&ok.replace("establishedOnce=0", "establishedOnce=1")),
            "surface_error",
        );
        has(
            &extra12b_chain_fallback(&ok.replace("explicitCrossChain=0", "explicitCrossChain=1")),
            "surface_error",
        );
        has(&extra12b_chain_fallback("userEnabled=1"), "surface_error");
    }

    // 10 network
    #[test]
    fn network_change_decisions() {
        let base = "event=available\nkind=xray\npreviousNetwork=1\ncurrentNetwork=2\nconnected=1\nsameSessionPlan=1\n";
        has(
            &extra12b_network_change(&format!("{base}reconnectOnNetworkChange=1")),
            "settle_then_rebuild_in_place",
        );
        has(
            &extra12b_network_change(&format!("{base}reconnectOnNetworkChange=0")),
            "settle_then_move_singbox_connections",
        );
        has(
            &extra12b_network_change(&base.replace("previousNetwork=1", "previousNetwork=2")),
            "ignore_first_or_same_network",
        );
        has(
            &extra12b_network_change(&format!("{base}autoSelectSession=1")),
            "settle_then_remeasure_autoselect",
        );
        // Kill-switch hold: backoff doubles, capped; stale restart.
        let o = extra12b_network_change(
            "event=network_back\nkind=xray\nkillSwitchActive=1\nretryDelayMs=40000",
        );
        has(&o, "settle_then_retry_from_hold");
        has(&o, "nextRetryDelayMs=60000");
        has(
            &extra12b_network_change(
                "event=network_back\nkind=xray\nreconnecting=1\nattemptRunningMs=8000",
            ),
            "restart_stale_attempt",
        );
        has(
            &extra12b_network_change(
                "event=network_back\nkind=xray\nreconnecting=1\nattemptRunningMs=7999",
            ),
            "ignore_attempt_fresh",
        );
        has(
            &extra12b_network_change("event=bogus\nkind=xray"),
            "hold_fail_closed_corrupt_input",
        );
    }

    // 11 entry — four paths
    #[test]
    fn entry_four_paths() {
        has(
            &extra12b_entry_decision("entry=tile\nstate=Connected"),
            "stop_android_vpn",
        );
        has(
            &extra12b_entry_decision("entry=tile\nstate=Connected\nlocked=1"),
            "unlock_then_stop",
        );
        has(
            &extra12b_entry_decision(
                "entry=tile\nstate=Idle\nhasProfile=1\nconsentGranted=1\nplanStart=1",
            ),
            "connect_in_place",
        );
        has(
            &extra12b_entry_decision("entry=tile\nstate=Idle\nhasProfile=0\nconsentGranted=1"),
            "open_app_to_connect",
        );
        has(
            &extra12b_entry_decision("entry=widget\nstate=Idle\nhasProfile=1\nconsentGranted=1"),
            "connect_in_place_foreground_service",
        );
        has(
            &extra12b_entry_decision(
                "entry=widget\nstate=Idle\nhasProfile=1\nprofileIkev2=1\nconsentGranted=1",
            ),
            "open_app_to_connect",
        );
        has(
            &extra12b_entry_decision(
                "entry=widget\nstate=Connected\naction=refresh\nsinceLastPushMs=100",
            ),
            "skip_refresh_throttled",
        );
        has(
            &extra12b_entry_decision(
                "entry=boot\nstate=Idle\nautoConnectOnBoot=1\nhasProfile=1\nconsentGranted=0",
            ),
            "sync_subscriptions_skip_no_consent",
        );
        has(&extra12b_entry_decision("entry=boot\nstate=Idle\nautoConnectOnBoot=1\nhasProfile=1\nproxyOnly=1\nconsentGranted=0"), "sync_subscriptions_start_active");
        has(
            &extra12b_entry_decision("entry=always_on\nstate=Idle\nsdkInt=34\nisAlwaysOn=1"),
            "start_active_no_proxy_only",
        );
        has(
            &extra12b_entry_decision("entry=always_on\nstate=Idle\nsdkInt=28\nisAlwaysOn=1"),
            "stop_everything",
        );
        has(
            &extra12b_entry_decision("entry=tile\nstate=Bogus"),
            "block_corrupt_input",
        );
    }

    // 12 DNS gate — same block on all four entry paths.
    #[test]
    fn private_dns_gate_four_paths() {
        for entry in ["tile", "widget", "boot", "always_on", "app"] {
            let o = extra12b_private_dns_gate(&format!(
                "entry={entry}\nsdkInt=34\nproxyOnly=0\nackMatchesHost=0\n---\n0|1|1|1"
            ));
            has(&o, "block_fail_closed_unacknowledged_private_dns");
            has(&o, "directWindow=0");
        }
        // Acknowledged exact host: proceed, DoT blocked.
        let o = extra12b_private_dns_gate(
            "entry=app\nsdkInt=34\nproxyOnly=0\nackMatchesHost=1\n---\n0|1|1|1",
        );
        has(&o, "proceed_acknowledged_block_dot853");
        has(&o, "blockDotPort853=1");
        // Automatic (active, no manual host): block fail-closed (3.4.52).
        has(
            &extra12b_private_dns_gate(
                "entry=tile\nsdkInt=34\nproxyOnly=0\nackMatchesHost=0\n---\n0|1|1|0",
            ),
            "block_fail_closed_unacknowledged_private_dns",
        );
        // VPN-transport network never counts; SDK<28 inactive.
        has(
            &extra12b_private_dns_gate(
                "entry=tile\nsdkInt=34\nproxyOnly=0\nackMatchesHost=0\n---\n1|1|1|1",
            ),
            "proceed_private_dns_inactive",
        );
        has(
            &extra12b_private_dns_gate(
                "entry=tile\nsdkInt=27\nproxyOnly=0\nackMatchesHost=0\n---\n0|1|1|1",
            ),
            "proceed_private_dns_inactive",
        );
        // Proxy-only bypass is explicit; corrupt blocks.
        has(
            &extra12b_private_dns_gate(
                "entry=tile\nsdkInt=34\nproxyOnly=1\nackMatchesHost=0\n---\n0|1|1|1",
            ),
            "proceed_proxy_only_no_tun",
        );
        has(
            &extra12b_private_dns_gate(
                "entry=tile\nsdkInt=34\nproxyOnly=0\nackMatchesHost=0\n---\n0|1|x|1",
            ),
            "block_fail_closed_corrupt_input",
        );
        has(
            &extra12b_private_dns_gate("entry=bogus"),
            "block_fail_closed_corrupt_input",
        );
    }
}
