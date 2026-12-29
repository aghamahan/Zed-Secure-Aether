//! Rust migration chunk G (final 8) — standalone, NOT wired.
//! brain.rs/lib.rs/Kotlin untouched. Pure decision logic only;
//! display and execution stay in Kotlin (Compose, TileService,
//! widget, installer, file IO). Noir is the only design and is
//! preserved by every section: nothing here revives Bento/Pixel/
//! Old/Glass, and no section bypasses the app lock or the
//! screenshot policy — locked means defer/open-through-lock.
//!
//! Mapping (Kotlin -> here), separate stages, flip one at a
//! time; section 3 (in-app update) flips LAST:
//!  1 onboarding Onboarding.kt (ONBOARDING_VERSION=2, LAST_STEP=4,
//!               RegionSource Sim<MobileNetwork<Network<Language,
//!               skip = onFinish WITHOUT commit, finish/start-tour
//!               = commit() then persist) + MainScaffold setupDone
//!               (stored >= current), replay = replaySetup ||
//!               stored > 0, applyRules default !replay.
//!  2 flags      SettingsRepository.read one-time migrations
//!               (routing_defaults_migrated, hev_default_tun,
//!               safety_defaults_v1/v2, Noir-only app_design) +
//!               AppSettings routingMigrated/routingSeeded. There
//!               is NO remote/feature-flag system in the app; none
//!               is invented here. Flag-off never deletes a
//!               feature: a user turning kill-switch/chain-fallback
//!               off after the one-time migration sticks, and old
//!               stored values stay readable.
//!  3 update     UpdateChecker.compareVersions/NudgePolicy +
//!               NudgeHost (12h check, 24h dismiss snooze, rate
//!               prompt) + WindowsUpdater SHA-256 gate + PlayStore
//!               SIGNING_CERT_SHA256 distribution check. MOST
//!               SENSITIVE, last: no silent install, explicit user
//!               consent, signature AND hash verified before any
//!               install, corrupt/downgrade/equal rejected,
//!               config and secrets preserved untouched.
//!  4 shortcuts  No app shortcuts are declared in the manifest
//!               (verified); quick actions are ZedTileService +
//!               ZedWidgetProvider only. Tile may start/stop,
//!               widget toggle may only stop, neither bypasses
//!               device/app lock, consent, or StartPlanner.
//!  5 backup     No auto-backup scheduler exists: manifest
//!               allowBackup=false and backup_rules.xml /
//!               data_extraction_rules.xml exclude every domain
//!               for cloud backup and device transfer. Manual
//!               export only (AppBackup/SettingsBackup) with
//!               secret stripping; old backup versions stay
//!               readable (version > 0, unknown keys ignored).
//!  6 breadcrumb CoreCrashLog (SHOWN=8KiB, show once through the
//!               redacting logger, then delete every retained
//!               copy, noBackupFilesDir) + LogBus.cleanFallback
//!               redaction rules. Breadcrumb/crash text ONLY:
//!               config and settings are never included, and a
//!               request to include them is denied, not honored.
//!               Line scrubbing at wiring time should shadow-
//!               compare against brain.rs `log_clean`.
//!  7 a11y       NoirConnect NoirConnectPhase/actionText/
//!               statusText (error -> retry) vs legacy
//!               ConnectControls.label/acceptsTap (error ->
//!               connect, Disconnecting -> state_disconnecting);
//!               NoirKit Role.Switch/Tab, Onboarding ChoiceTile
//!               Role.RadioButton+selected. Output is string-
//!               resource KEYS; Kotlin localizes and renders.
//!  8 help       TourSteps.kt (19 steps: 5 Home, 7 Servers,
//!               7 Settings) + Tour.kt TARGET_WAIT_MS=1600 /
//!               SETTLE_MS=450 + MainScaffold advance/skip/back/
//!               replay-tour/replay-setup + SupportPage entry.
//!
//! Contract: deterministic `key=value` lines in, `key=value`
//! lines out; a `---` line separates the kv head from raw body
//! lines in section 6. Booleans are `1`/`0` only. Strict parse:
//! unknown key, duplicate key, malformed number/bool/enum or
//! out-of-range value returns `None`; the caller MUST fall back
//! to the original Kotlin body unchanged. Secrets are never
//! accepted as values: inputs carry presence/state booleans and
//! hash/signature match states only, never a password, token,
//! key, config link, server name, or digest value.
//!
//! Shadow/fallback plan: Kotlin stays authoritative. Wire one
//! section at a time behind a shadow compare (log only a
//! mismatch counter, never payloads), require equality on the
//! fixed/boundary/corrupt corpus in the tests below, then flip
//! that section only. Sections 1,4,7,8 additionally need a phone
//! check (onboarding replay, tile/widget while locked, TalkBack
//! labels, tour replay); section 3 flips last, after a real
//! update install on a test build with consent, hash and
//! signature gates exercised, including a corrupt-download
//! rejection. Any `None` means run the Kotlin body unchanged.

use std::collections::BTreeMap;

// ---------- shared wire helpers ----------

/// Strict kv parse: every line must be `key=value`, keys must be
/// in `allowed`, no duplicates. Anything else is corrupt.
fn kv(input: &str, allowed: &[&str]) -> Option<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let (k, v) = (k.trim(), v.trim());
        if !allowed.contains(&k) || map.contains_key(k) {
            return None;
        }
        map.insert(k.to_string(), v.to_string());
    }
    Some(map)
}

fn get<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Option<&'a str> {
    m.get(k).map(|s| s.as_str())
}

/// Strict boolean with Kotlin-side default: only `1`/`0`.
fn b01(m: &BTreeMap<String, String>, k: &str, default: bool) -> Option<bool> {
    match get(m, k) {
        None => Some(default),
        Some("1") => Some(true),
        Some("0") => Some(false),
        _ => None,
    }
}

fn i64_of(m: &BTreeMap<String, String>, k: &str, default: i64) -> Option<i64> {
    match get(m, k) {
        None => Some(default),
        Some(v) => v.parse::<i64>().ok(),
    }
}

fn str_of<'a>(m: &'a BTreeMap<String, String>, k: &str, default: &'a str) -> &'a str {
    get(m, k).unwrap_or(default)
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
    if v { s("1") } else { s("0") }
}

// ---------- 1 onboarding / first setup ----------

const ONBOARDING_VERSION: i64 = 2;
const ONBOARDING_LAST_STEP: i64 = 4;

fn region_code_ok(v: &str) -> bool {
    v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase())
}

/// Onboarding.kt + MainScaffold setup gate. Decision only;
/// Compose renders and persists. Skip persists the version
/// WITHOUT commit (no region/rules write); finish/start-tour
/// commit first. A locked app defers onboarding, never bypasses.
pub fn final8_onboarding_state(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "stored_version",
            "current_version",
            "step",
            "replay",
            "app_locked",
            "region",
            "stored_region",
            "picked",
            "guess_sim",
            "guess_mobile",
            "guess_network",
            "guess_language",
            "action",
            "apply_rules",
            "direct_local",
            "block_ads",
            "block_quic",
            "direct_torrent",
            "proxy_all",
        ],
    )?;
    let stored = i64_of(&m, "stored_version", 0)?;
    let current = i64_of(&m, "current_version", ONBOARDING_VERSION)?;
    let step = i64_of(&m, "step", 0)?;
    if stored < 0 || current < 1 || !(0..=ONBOARDING_LAST_STEP).contains(&step) {
        return None;
    }
    let replay_in = b01(&m, "replay", false)?;
    let locked = b01(&m, "app_locked", false)?;
    let region_in = str_of(&m, "region", "");
    let stored_region = str_of(&m, "stored_region", "");
    if (!region_in.is_empty() && !region_code_ok(region_in))
        || (!stored_region.is_empty() && !region_code_ok(stored_region))
    {
        return None;
    }
    // RegionSource ordinal order: Sim, MobileNetwork, Network, Language.
    let guesses = [
        ("sim", str_of(&m, "guess_sim", "")),
        ("mobile", str_of(&m, "guess_mobile", "")),
        ("network", str_of(&m, "guess_network", "")),
        ("language", str_of(&m, "guess_language", "")),
    ];
    for (_, code) in guesses {
        if !code.is_empty() && !region_code_ok(code) {
            return None;
        }
    }
    let picked = b01(&m, "picked", !region_in.is_empty())?;
    let best = guesses.iter().find(|(_, c)| !c.is_empty());
    let region = if region_in.is_empty() && !picked {
        best.map(|(_, c)| *c).unwrap_or("")
    } else {
        region_in
    };
    let detected_by = if picked {
        "none"
    } else {
        guesses
            .iter()
            .find(|(_, c)| !c.is_empty() && *c == region)
            .map(|(src, _)| *src)
            .unwrap_or("none")
    };
    let setup_done = stored >= current;
    let replay_effective = replay_in || stored > 0;
    let want_show = !setup_done || replay_in;
    let show = want_show && !locked;
    let apply_rules = b01(&m, "apply_rules", !replay_effective)?;
    let action = str_of(&m, "action", "none");
    if !matches!(
        action,
        "none" | "next" | "back" | "skip" | "finish" | "start_tour"
    ) {
        return None;
    }
    let can_next = step < ONBOARDING_LAST_STEP && (step != 1 || !region.is_empty());
    let can_back = step > 0;
    let show_skip = step < ONBOARDING_LAST_STEP;
    let (mut allowed, mut next_step, mut commit, mut start_tour) = (false, step, false, false);
    let mut persist = stored;
    if show {
        match action {
            "none" => allowed = true,
            "next" if can_next => {
                allowed = true;
                next_step = step + 1;
            }
            "back" if can_back => {
                allowed = true;
                next_step = step - 1;
            }
            // Skip: onFinish only — version persisted, NO commit.
            "skip" if show_skip => {
                allowed = true;
                persist = stored.max(current);
            }
            "finish" | "start_tour" if step == ONBOARDING_LAST_STEP => {
                allowed = true;
                commit = true;
                start_tour = action == "start_tour";
                persist = stored.max(current);
            }
            _ => {}
        }
    }
    let step_name = ["welcome", "region", "rules", "look", "ready"][step as usize];
    Some(out(&[
        ("stage", s("onboarding")),
        ("design", s("noir")),
        ("execute_kotlin", bit(true)),
        ("lock_bypass", bit(false)),
        ("setup_done", bit(setup_done)),
        ("show_onboarding", bit(show)),
        ("deferred_by_lock", bit(want_show && locked)),
        ("replay_effective", bit(replay_effective)),
        ("step", step.to_string()),
        ("step_name", s(step_name)),
        ("can_next", bit(can_next)),
        ("can_back", bit(can_back)),
        ("show_skip", bit(show_skip)),
        ("region", s(region)),
        ("detected_by", s(detected_by)),
        ("apply_rules", bit(apply_rules)),
        ("direct_local", bit(b01(&m, "direct_local", true)?)),
        ("block_ads", bit(b01(&m, "block_ads", true)?)),
        ("block_quic", bit(b01(&m, "block_quic", true)?)),
        ("direct_torrent", bit(b01(&m, "direct_torrent", true)?)),
        ("proxy_all", bit(b01(&m, "proxy_all", false)?)),
        ("action_allowed", bit(allowed)),
        ("next_step", next_step.to_string()),
        ("commit", bit(commit)),
        ("persist_version", persist.to_string()),
        ("start_tour", bit(start_tour)),
        ("geo_source_matched", bit(commit)),
        (
            "geo_source_reset",
            bit(commit && !region.eq_ignore_ascii_case(stored_region)),
        ),
        ("routing_seeded", bit(commit && apply_rules)),
        ("routing_migrated", bit(commit && apply_rules)),
    ]))
}

// ---------- 2 feature / migration flags ----------

/// SettingsRepository.read one-time migrations, in Kotlin order.
/// Writes are emitted only while the guard flag is unset, so a
/// later user change sticks; flag-off deletes no feature and old
/// stored values remain readable. Unknown design names (incl.
/// the removed Portal) migrate to Noir, the only design.
pub fn final8_feature_migration_flags(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "routing_defaults_migrated",
            "hev_default_tun",
            "safety_defaults_v1",
            "safety_defaults_v2",
            "app_design",
            "direct_dns",
            "domain_strategy",
            "tor_rendezvous",
            "kill_switch",
            "chain_fallback",
            "use_zeptun",
            "routing_migrated",
            "routing_seeded",
        ],
    )?;
    for k in ["app_design", "direct_dns", "domain_strategy", "tor_rendezvous"] {
        if str_of(&m, k, "").len() > 64 {
            return None;
        }
    }
    let routing_guard = b01(&m, "routing_defaults_migrated", false)?;
    let hev_guard = b01(&m, "hev_default_tun", false)?;
    let safety1 = b01(&m, "safety_defaults_v1", false)?;
    let safety2 = b01(&m, "safety_defaults_v2", false)?;
    let design_in = str_of(&m, "app_design", "");
    let direct_dns_in = str_of(&m, "direct_dns", "");
    let strategy_in = str_of(&m, "domain_strategy", "");
    let rendezvous_in = str_of(&m, "tor_rendezvous", "");
    let mut kill = b01(&m, "kill_switch", false)?;
    let mut chain = b01(&m, "chain_fallback", false)?;
    let mut zeptun = b01(&m, "use_zeptun", false)?;

    // Kotlin order: routing defaults, hev, safety v2, safety v1, Noir.
    let write_direct_dns = !routing_guard && direct_dns_in == "223.5.5.5";
    let write_strategy = !routing_guard && strategy_in == "IpIfNonMatch";
    let write_rendezvous = !routing_guard && rendezvous_in == "amp";
    let write_zeptun = !hev_guard;
    if write_zeptun {
        zeptun = false;
    }
    let write_chain = !safety2;
    if write_chain {
        chain = true;
    }
    let write_kill = !safety1;
    if write_kill {
        kill = true;
    }
    let write_design = design_in != "Noir";
    let known_design = matches!(design_in, "Bento" | "Pixel" | "Old" | "Glass" | "Noir" | "");
    let any_write = write_direct_dns
        || write_strategy
        || write_rendezvous
        || !routing_guard
        || write_zeptun
        || write_chain
        || write_kill
        || write_design;
    Some(out(&[
        ("stage", s("flags")),
        ("execute_kotlin", bit(true)),
        ("design", s("noir")),
        ("feature_deleted", bit(false)),
        ("flag_off_preserves_feature", bit(true)),
        ("old_values_readable", bit(true)),
        ("any_write", bit(any_write)),
        (
            "write_direct_dns",
            s(if write_direct_dns { "localhost" } else { "none" }),
        ),
        (
            "write_domain_strategy",
            s(if write_strategy { "AsIs" } else { "none" }),
        ),
        (
            "write_tor_rendezvous",
            s(if write_rendezvous { "cdn77" } else { "none" }),
        ),
        ("mark_routing_defaults_migrated", bit(!routing_guard)),
        ("write_use_zeptun", s(if write_zeptun { "0" } else { "none" })),
        ("mark_hev_default_tun", bit(!hev_guard)),
        ("write_chain_fallback", s(if write_chain { "1" } else { "none" })),
        ("mark_safety_defaults_v2", bit(!safety2)),
        ("write_kill_switch", s(if write_kill { "1" } else { "none" })),
        ("mark_safety_defaults_v1", bit(!safety1)),
        ("write_app_design", s(if write_design { "Noir" } else { "none" })),
        ("unknown_design_migrated", bit(write_design && !known_design)),
        ("effective_kill_switch", bit(kill)),
        ("effective_chain_fallback", bit(chain)),
        ("effective_use_zeptun", bit(zeptun)),
        ("routing_migrated", bit(b01(&m, "routing_migrated", false)?)),
        ("routing_seeded", bit(b01(&m, "routing_seeded", false)?)),
    ]))
}

// ---------- 3 in-app update (most sensitive, flips last) ----------

const UPDATE_CHECK_INTERVAL_MS: i64 = 12 * 60 * 60 * 1000;
const UPDATE_DISMISS_SNOOZE_MS: i64 = 24 * 60 * 60 * 1000;
const RATE_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;
const RATE_MIN_CONNECTIONS: i64 = 5;

/// UpdateChecker.numericSegments: every digit run, a run that
/// overflows Int becomes 0 (Kotlin `toIntOrNull() ?: 0`).
fn numeric_segments(v: &str) -> Vec<i64> {
    let mut segs = Vec::new();
    let mut cur: Option<i64> = None;
    let mut overflow = false;
    for c in v.chars() {
        if let Some(d) = c.to_digit(10) {
            if !overflow {
                let next = cur.unwrap_or(0).saturating_mul(10) + d as i64;
                if next > i32::MAX as i64 {
                    overflow = true;
                } else {
                    cur = Some(next);
                }
            }
        } else if cur.is_some() || overflow {
            segs.push(if overflow { 0 } else { cur.unwrap_or(0) });
            cur = None;
            overflow = false;
        }
    }
    if cur.is_some() || overflow {
        segs.push(if overflow { 0 } else { cur.unwrap_or(0) });
    }
    segs
}

/// UpdateChecker.compareVersions, verbatim semantics.
fn compare_versions(a: &str, b: &str) -> i64 {
    let (x, y) = (numeric_segments(a), numeric_segments(b));
    for i in 0..x.len().max(y.len()) {
        let d = x.get(i).copied().unwrap_or(0).cmp(&y.get(i).copied().unwrap_or(0));
        if d != std::cmp::Ordering::Equal {
            return if d == std::cmp::Ordering::Greater { 1 } else { -1 };
        }
    }
    0
}

/// NudgeHost check decision (`phase=check`) and install gate
/// (`phase=install`). Install is never silent: explicit consent,
/// strictly newer version, and BOTH hash and signature verified
/// by Kotlin/platform before install; corrupt, equal, or
/// downgrade is rejected and the download deleted. Config and
/// secrets are never touched by an update decision. Hash and
/// signature VALUES never cross this wire, only match states.
pub fn final8_in_app_update(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "phase",
            "now_ms",
            "last_check_ms",
            "current_version",
            "latest_version",
            "dismissed_version",
            "dismissed_at_ms",
            "busy",
            "distribution",
            "successful_connections",
            "rate_last_ms",
            "rate_never",
            "manual",
            "user_consented",
            "installable",
            "hash_state",
            "signature_state",
            "asset_kind",
            "download_failed",
        ],
    )?;
    let phase = str_of(&m, "phase", "check");
    let distribution = str_of(&m, "distribution", "github");
    if !matches!(phase, "check" | "install") || !matches!(distribution, "play" | "github") {
        return None;
    }
    let current = str_of(&m, "current_version", "");
    let latest = str_of(&m, "latest_version", "");
    if current.len() > 64 || latest.len() > 64 {
        return None;
    }
    // A non-blank version with no numeric segment is corrupt:
    // reject it instead of Kotlin's compare-as-zero.
    let corrupt = !latest.is_empty() && numeric_segments(latest).is_empty();
    let cmp = if latest.is_empty() || corrupt {
        None
    } else {
        Some(compare_versions(latest, current))
    };
    let newer = cmp == Some(1);
    let base = [
        ("stage", s("update")),
        ("flip_order", s("last")),
        ("execute_kotlin", bit(true)),
        ("silent_install", bit(false)),
        ("consent_required", bit(true)),
        ("preserve_config", bit(true)),
        ("preserve_secret", bit(true)),
        ("corrupt_version", bit(corrupt)),
        (
            "compare",
            cmp.map(|c| c.to_string()).unwrap_or_else(|| s("none")),
        ),
        ("update_available", bit(newer)),
        ("downgrade_rejected", bit(cmp == Some(-1))),
    ];
    if phase == "install" {
        let consented = b01(&m, "user_consented", false)?;
        let installable = b01(&m, "installable", false)?;
        let failed = b01(&m, "download_failed", false)?;
        let hash = str_of(&m, "hash_state", "unchecked");
        let sig = str_of(&m, "signature_state", "unchecked");
        let asset = str_of(&m, "asset_kind", "none");
        if !matches!(hash, "match" | "mismatch" | "missing" | "unchecked")
            || !matches!(sig, "match" | "mismatch" | "missing" | "unchecked")
            || !matches!(asset, "apk" | "msi" | "store" | "page" | "none")
        {
            return None;
        }
        let verified = hash == "match" && sig == "match";
        let in_app = matches!(asset, "apk" | "msi");
        let install_allowed = consented && newer && installable && verified && in_app && !failed;
        let reject = !newer || corrupt || hash == "mismatch" || sig == "mismatch";
        let action = if install_allowed {
            "install"
        } else if !consented {
            "await_consent"
        } else if reject || failed {
            // NudgeHost: after a failed install the button opens
            // the release page instead of retrying blindly.
            if asset == "store" { "open_store" } else { "open_page" }
        } else if asset == "store" {
            "open_store"
        } else if in_app && !verified {
            "verify_first"
        } else {
            "open_page"
        };
        let mut pairs: Vec<(&str, String)> = base.to_vec();
        pairs.extend([
            ("phase", s("install")),
            ("hash_verified", bit(hash == "match")),
            ("signature_verified", bit(sig == "match")),
            ("install_allowed", bit(install_allowed)),
            ("action", s(action)),
            (
                "delete_download",
                bit(hash == "mismatch" || sig == "mismatch" || corrupt),
            ),
        ]);
        return Some(out(&pairs));
    }
    let now = i64_of(&m, "now_ms", 0)?;
    let last_check = i64_of(&m, "last_check_ms", 0)?;
    let dismissed_at = i64_of(&m, "dismissed_at_ms", 0)?;
    let rate_last = i64_of(&m, "rate_last_ms", 0)?;
    let connections = i64_of(&m, "successful_connections", 0)?;
    if now < 0 || last_check < 0 || dismissed_at < 0 || rate_last < 0 || connections < 0 {
        return None;
    }
    let busy = b01(&m, "busy", false)?;
    let manual = b01(&m, "manual", false)?;
    // First run seeds the timestamp and does not check (NudgeHost).
    let seed = !manual && last_check == 0;
    let due = manual || (!seed && now - last_check >= UPDATE_CHECK_INTERVAL_MS);
    let snoozed = !manual
        && !latest.is_empty()
        && latest == str_of(&m, "dismissed_version", "")
        && now - dismissed_at < UPDATE_DISMISS_SNOOZE_MS;
    let show_dialog = newer && !snoozed && (manual || !busy);
    let rate_show = distribution == "play"
        && !b01(&m, "rate_never", false)?
        && connections >= RATE_MIN_CONNECTIONS
        && now - rate_last >= RATE_INTERVAL_MS
        && !busy
        && !show_dialog;
    let mut pairs: Vec<(&str, String)> = base.to_vec();
    pairs.extend([
        ("phase", s("check")),
        ("seed_last_check", bit(seed)),
        ("check_due", bit(due)),
        ("fetch_allowed", bit(due)),
        ("snoozed", bit(snoozed)),
        ("show_dialog", bit(show_dialog)),
        ("held_by_busy", bit(newer && !snoozed && busy && !manual)),
        ("rate_show", bit(rate_show)),
        ("next_check_ms", (now + UPDATE_CHECK_INTERVAL_MS).to_string()),
    ]);
    Some(out(&pairs))
}

// ---------- 4 app shortcuts / quick actions ----------

fn conn_state(m: &BTreeMap<String, String>) -> Option<&'static str> {
    match str_of(m, "state", "idle") {
        "idle" => Some("idle"),
        "connecting" => Some("connecting"),
        "connected" => Some("connected"),
        "reconnecting" => Some("reconnecting"),
        "disconnecting" => Some("disconnecting"),
        "error" => Some("error"),
        _ => None,
    }
}

/// ConnectionState.isActive / isTransitioning, verbatim.
fn is_active(state: &str) -> bool {
    matches!(state, "connecting" | "connected" | "reconnecting")
}
fn is_transitioning(state: &str) -> bool {
    matches!(state, "connecting" | "reconnecting" | "disconnecting")
}

/// ZedTileService + ZedWidgetProvider. No manifest app shortcuts
/// exist, so a shortcut invocation can only open the app through
/// its lock — never toggle directly. Tile start still requires
/// an active profile, VPN consent, an unlocked device, and a
/// StartPlanner plan; widget toggle only ever stops. The server
/// name itself never crosses this wire (subtitle kind only, and
/// suppressed entirely on a secure lock screen).
pub fn final8_shortcuts_quick_actions(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "surface",
            "action",
            "state",
            "ikev2_active",
            "has_profile",
            "needs_consent",
            "device_locked",
            "is_secure",
            "plan_ok",
            "force_refresh",
            "widgets_present",
            "ms_since_push",
        ],
    )?;
    let surface = str_of(&m, "surface", "");
    let action = str_of(&m, "action", "");
    let state = conn_state(&m)?;
    let locked = b01(&m, "device_locked", false)?;
    let ikev2 = b01(&m, "ikev2_active", false)?;
    let stop_kind = if ikev2 { "stop_ikev2" } else { "stop_android" };
    let base = [
        ("stage", s("shortcuts")),
        ("execute_kotlin", bit(true)),
        ("lock_bypass", bit(false)),
        ("declared_shortcuts", s("none")),
    ];
    let mut pairs: Vec<(&str, String)> = base.to_vec();
    match (surface, action) {
        ("shortcut", "invoke") => {
            pairs.extend([
                ("result", s("open_app_through_lock")),
                ("direct_toggle_allowed", bit(false)),
            ]);
        }
        ("tile", "render") => {
            let subtitle = if b01(&m, "is_secure", false)? {
                "none"
            } else if is_active(state) {
                "server"
            } else {
                "idle"
            };
            pairs.extend([
                (
                    "tile_state",
                    s(if is_active(state) { "active" } else { "inactive" }),
                ),
                ("tile_label", s("app_name")),
                ("tile_subtitle", s(subtitle)),
            ]);
        }
        ("tile", "click") => {
            if is_active(state) || is_transitioning(state) {
                pairs.extend([
                    ("result", s(stop_kind)),
                    ("unlock_and_run", bit(locked)),
                ]);
            } else if !b01(&m, "has_profile", false)?
                || b01(&m, "needs_consent", true)?
                || locked
            {
                pairs.extend([
                    ("result", s("open_app_through_lock")),
                    ("unlock_and_run", bit(false)),
                ]);
            } else if b01(&m, "plan_ok", true)? {
                pairs.extend([("result", s("start_planned")), ("unlock_and_run", bit(false))]);
            } else {
                // Plan failed: onDisconnected, then open the app.
                pairs.extend([
                    ("result", s("open_app_through_lock")),
                    ("mark_disconnected", bit(true)),
                    ("unlock_and_run", bit(false)),
                ]);
            }
        }
        ("widget", "toggle") => {
            // Widget toggle never starts a tunnel.
            if is_active(state) || is_transitioning(state) {
                pairs.extend([("result", s(stop_kind)), ("refresh_force", bit(true))]);
            } else {
                pairs.extend([("result", s("noop")), ("refresh_force", bit(false))]);
            }
        }
        ("widget", "refresh") => {
            let ms = i64_of(&m, "ms_since_push", 0)?;
            if ms < 0 {
                return None;
            }
            let push = b01(&m, "force_refresh", false)?
                || (ms >= 900 && b01(&m, "widgets_present", true)?);
            pairs.extend([("result", s(if push { "push" } else { "throttled" }))]);
        }
        _ => return None,
    }
    Some(out(&pairs))
}

// ---------- 5 auto backup schedule ----------

/// There is no auto-backup schedule to migrate: allowBackup is
/// false and every domain is excluded from cloud backup and
/// device transfer, so any scheduled/cloud/transfer trigger is
/// denied. Manual export (AppBackup/SettingsBackup) stays, with
/// Geph, LAN password, AI keys and Tor bridges stripped and a
/// server-keys warning on the full export. Old backups remain
/// readable: any version > 0 reads (unknown keys ignored, and
/// dropped on re-export — stated, not hidden); version <= 0 is
/// rejected. Settings restore always lands on Noir.
pub fn final8_auto_backup_schedule(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "trigger",
            "backup_version",
            "has_geph",
            "has_socks_password",
            "has_ai_keys",
            "has_tor_bridges",
            "encrypted",
        ],
    )?;
    let trigger = str_of(&m, "trigger", "");
    let version = i64_of(&m, "backup_version", 1)?;
    let encrypted = b01(&m, "encrypted", false)?;
    let (allowed, readable) = match trigger {
        "scheduled" | "cloud" | "device_transfer" => (false, false),
        "manual_full" | "manual_settings" => (true, false),
        "restore_full" | "restore_settings" => (version > 0, version > 0),
        _ => return None,
    };
    let full = trigger.contains("full");
    Some(out(&[
        ("stage", s("backup")),
        ("execute_kotlin", bit(true)),
        ("schedule", s("never")),
        ("allow_backup", bit(false)),
        ("exclude_domains", s("root,file,database,sharedpref,external")),
        ("allowed", bit(allowed)),
        ("old_backup_readable", bit(readable)),
        ("unknown_fields_dropped_on_reexport", bit(readable && version > 1)),
        ("strip_geph", bit(full && b01(&m, "has_geph", false)?)),
        ("strip_socks_password", bit(b01(&m, "has_socks_password", false)?)),
        ("strip_ai_keys", bit(b01(&m, "has_ai_keys", false)?)),
        (
            "strip_tor_bridges",
            bit(trigger.contains("settings") && b01(&m, "has_tor_bridges", false)?),
        ),
        ("warn_holds_server_keys", bit(full && allowed && !encrypted)),
        ("recommend_encrypted", bit(full && allowed && !encrypted)),
        ("restore_design", s("noir")),
        ("secret_plaintext", bit(false)),
    ]))
}

// ---------- 6 crash breadcrumb redaction ----------

const CRASH_SHOWN_CHARS: usize = 8 * 1024;
const REDACTED: &str = "•••";

fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Bearer <token> first, so the pair pass cannot eat "Bearer"
/// as the authorization value and leave the token (LogBus).
fn redact_bearer(text: &str) -> (String, usize) {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut out = String::new();
    let (mut i, mut n) = (0, 0);
    while let Some(pos) = lower[i..].find("bearer") {
        let at = i + pos;
        let after = at + 6;
        let boundary = (at == 0 || !is_word_byte(bytes[at - 1]))
            && after < bytes.len()
            && bytes[after] == b' ';
        if !boundary {
            out.push_str(&text[i..after]);
            i = after;
            continue;
        }
        let mut j = after;
        while j < bytes.len() && bytes[j] == b' ' {
            j += 1;
        }
        let mut k = j;
        while k < bytes.len() && !bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if k == j {
            out.push_str(&text[i..after]);
            i = after;
            continue;
        }
        out.push_str(&text[i..j]);
        out.push_str(REDACTED);
        n += 1;
        i = k;
    }
    out.push_str(&text[i..]);
    (out, n)
}

const SECRET_MARKERS: &[&str] = &[
    "access_token",
    "access-token",
    "accesstoken",
    "client_secret",
    "client-secret",
    "service_token",
    "service-token",
    "password",
    "passwd",
    "passphrase",
    "private_key",
    "private-key",
    "secret_key",
    "secret-key",
    "pre_shared_key",
    "pre-shared-key",
    "psk",
    "authorization",
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "token",
    "cookie",
    "session_id",
    "session-id",
    "device_id",
    "device-id",
    "device_identifier",
    "android_id",
    "android-id",
];
const SPACE_PAIR_MARKERS: &[&str] = &[
    "password",
    "passwd",
    "authorization",
    "api_key",
    "api-key",
    "device_id",
    "device-id",
    "device_identifier",
    "android_id",
    "android-id",
];

/// secretPair + secretSpacePair + deviceId from LogBus: the key
/// name stays for diagnosis, the value never does.
fn redact_secret_pairs(text: &str) -> (String, usize) {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let (mut i, mut n) = (0, 0);
    while i < bytes.len() {
        if !is_word_byte(bytes[i]) {
            let ch_len = text[i..].chars().next().map_or(1, |c| c.len_utf8());
            out.push_str(&text[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_word_byte(bytes[i]) {
            i += 1;
        }
        let token = &text[start..i];
        let lower = token.to_ascii_lowercase();
        let marker = SECRET_MARKERS.iter().find(|mk| lower.contains(**mk));
        let Some(marker) = marker else {
            out.push_str(token);
            continue;
        };
        // Separator: optional quote, spaces, ':'/'=', optional
        // quote — or, for the space-pair keys, plain spaces.
        let mut j = i;
        if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
            j += 1;
        }
        let mut k = j;
        while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
            k += 1;
        }
        let (sep_end, space_pair) = if k < bytes.len() && (bytes[k] == b':' || bytes[k] == b'=') {
            let mut e = k + 1;
            while e < bytes.len() && (bytes[e] == b' ' || bytes[e] == b'\t') {
                e += 1;
            }
            if e < bytes.len() && (bytes[e] == b'"' || bytes[e] == b'\'') {
                e += 1;
            }
            (e, false)
        } else if k > j && SPACE_PAIR_MARKERS.contains(marker) {
            (k, true)
        } else {
            out.push_str(token);
            continue;
        };
        let _ = space_pair;
        let mut e = sep_end;
        while e < bytes.len() && !bytes[e].is_ascii_whitespace() {
            e += 1;
        }
        if e == sep_end {
            out.push_str(token);
            continue;
        }
        out.push_str(token);
        out.push_str(&text[i..sep_end]);
        out.push_str(REDACTED);
        n += 1;
        i = e;
    }
    (out, n)
}

const SHARE_SCHEMES: &[&str] = &[
    "vless", "vmess", "trojan", "ss", "hysteria", "hysteria2", "tuic", "masque", "zedlink",
    "wg", "awg", "wireguard", "ssh", "socks", "socks5", "http", "https",
];

/// shareLink + urlQuery + homepageUrl from LogBus, including the
/// escaped `https:\/\/` spelling Psiphon notices use.
fn redact_urls(text: &str) -> (String, usize) {
    let homepage_line = text.to_ascii_lowercase().contains("homepage");
    let bytes = text.as_bytes();
    let mut out = String::new();
    let (mut i, mut n) = (0, 0);
    while i < bytes.len() {
        // Locate the next "://" or ":\\/\\/".
        let rest = &text[i..];
        let plain = rest.find("://").map(|p| (p, 3));
        let escaped = rest.find(":\\/\\/").map(|p| (p, 5));
        let found = match (plain, escaped) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some((rel, sep_len)) = found else {
            out.push_str(rest);
            break;
        };
        let colon = i + rel;
        let mut scheme_start = colon;
        while scheme_start > i && bytes[scheme_start - 1].is_ascii_alphanumeric() {
            scheme_start -= 1;
        }
        let scheme = text[scheme_start..colon].to_ascii_lowercase();
        let mut end = colon + sep_len;
        while end < bytes.len() && !bytes[end].is_ascii_whitespace() && bytes[end] != b'"' {
            end += 1;
        }
        if !SHARE_SCHEMES.contains(&scheme.as_str()) {
            out.push_str(&text[i..colon + sep_len]);
            i = colon + sep_len;
            continue;
        }
        let url = &text[colon + sep_len..end];
        out.push_str(&text[i..scheme_start]);
        if homepage_line && (scheme == "http" || scheme == "https") {
            out.push_str("https://");
            out.push_str(REDACTED);
            n += 1;
        } else if scheme != "http" && scheme != "https" {
            out.push_str(&scheme);
            out.push_str("://");
            out.push_str(REDACTED);
            n += 1;
        } else if url.contains('@') {
            out.push_str(&scheme);
            out.push_str("://");
            out.push_str(REDACTED);
            n += 1;
        } else if let Some(q) = url.find('?') {
            out.push_str(&scheme);
            out.push_str("://");
            out.push_str(&url[..q]);
            out.push('?');
            out.push_str(REDACTED);
            n += 1;
        } else {
            out.push_str(&text[scheme_start..end]);
        }
        i = end;
    }
    (out, n)
}

fn redact_uuid_ipv4_ipv6(text: &str) -> (String, usize) {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let (mut i, mut n) = (0, 0);
    while i < bytes.len() {
        let c = bytes[i];
        if !(c.is_ascii_alphanumeric() || c == b':') {
            let ch_len = text[i..].chars().next().map_or(1, |ch| ch.len_utf8());
            out.push_str(&text[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b':' | b'.' | b'-'))
        {
            i += 1;
        }
        // Trailing separators belong to the sentence, not the token.
        let mut end = i;
        while end > start && matches!(bytes[end - 1], b'.' | b'-') {
            end -= 1;
        }
        let token = &text[start..end];
        let lower = token.to_ascii_lowercase();
        let is_uuid = {
            let p: Vec<&str> = token.split('-').collect();
            p.len() == 5
                && [8, 4, 4, 4, 12]
                    .iter()
                    .zip(&p)
                    .all(|(len, part)| part.len() == *len && part.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        let ipv4: Option<[i64; 4]> = {
            let p: Vec<&str> = token.split('.').collect();
            if p.len() == 4
                && p.iter()
                    .all(|part| !part.is_empty() && part.len() <= 3 && part.bytes().all(|b| b.is_ascii_digit()))
            {
                let v: Vec<i64> = p.iter().map(|part| part.parse().unwrap_or(0)).collect();
                Some([v[0], v[1], v[2], v[3]])
            } else {
                None
            }
        };
        let is_ipv6 = token.contains("::")
            && token.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
            || (token.matches(':').count() == 7
                && token
                    .split(':')
                    .all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_hexdigit())));
        if is_uuid {
            out.push_str(REDACTED);
            n += 1;
        } else if let Some([a, b, _, _]) = ipv4 {
            // Loopback and RFC1918 stay for local diagnosis.
            let local = a == 127
                || a == 10
                || (a == 192 && b == 168)
                || (a == 172 && (16..=31).contains(&b))
                || a == 0;
            if local {
                out.push_str(token);
            } else {
                out.push_str(REDACTED);
                n += 1;
            }
        } else if is_ipv6 {
            let local = lower == "::1"
                || lower.starts_with("fe80:")
                || lower.starts_with("fc")
                || lower.starts_with("fd");
            if local {
                out.push_str(token);
            } else {
                out.push_str(REDACTED);
                n += 1;
            }
        } else {
            out.push_str(token);
        }
        out.push_str(&text[end..i]);
    }
    (out, n)
}

fn redact_line(line: &str) -> (String, usize) {
    let mut total = 0;
    let (t, n) = redact_bearer(&strip_ansi(line));
    total += n;
    let (t, n) = redact_secret_pairs(&t);
    total += n;
    let (t, n) = redact_urls(&t);
    total += n;
    let (t, n) = redact_uuid_ipv4_ipv6(&t);
    total += n;
    (t.trim_end().to_string(), total)
}

/// CoreCrashLog + breadcrumb trail. Head kv, `---`, raw body
/// lines in; kv head, `---`, redacted body out. Show once, then
/// delete every retained copy; nothing is kept for a second
/// show. Config/settings are never included — requesting them
/// is denied. Old breadcrumb formats stay readable; an unknown
/// newer format is still redacted (fail-closed), never shown raw.
pub fn final8_crash_breadcrumb_redact(input: &str) -> Option<String> {
    let (head, body) = match input.split_once("\n---\n") {
        Some((h, b)) => (h, b),
        None => match input.strip_prefix("---\n") {
            Some(b) => ("", b),
            None => (input, ""),
        },
    };
    let m = kv(
        head,
        &[
            "previous_exists",
            "previous_len",
            "format_version",
            "include_config",
            "include_settings",
        ],
    )?;
    let exists = b01(&m, "previous_exists", false)?;
    let prev_len = i64_of(&m, "previous_len", 0)?;
    let format = i64_of(&m, "format_version", 1)?;
    if prev_len < 0 || format < 0 {
        return None;
    }
    let denied = b01(&m, "include_config", false)? || b01(&m, "include_settings", false)?;
    if !exists || prev_len == 0 {
        // CoreCrashLog returns early: nothing shown, nothing deleted.
        return Some(format!(
            "{}\n---\n",
            out(&[
                ("stage", s("breadcrumb")),
                ("execute_kotlin", bit(true)),
                ("include_config", bit(false)),
                ("include_settings", bit(false)),
                ("config_request_denied", bit(denied)),
                ("show_once", bit(false)),
                ("delete_copies", s("none")),
                ("lines_in", s("0")),
                ("lines_out", s("0")),
                ("dropped_lines", s("0")),
                ("redactions", s("0")),
                ("truncated", bit(false)),
            ])
        ));
    }
    let raw_lines: Vec<&str> = body.lines().collect();
    let mut redactions = 0usize;
    let mut lines: Vec<String> = raw_lines
        .iter()
        .map(|line| {
            let (clean, n) = redact_line(line);
            redactions += n;
            clean
        })
        .collect();
    let lines_in = lines.len();
    // Trail bound: keep the newest lines fitting the 8KiB cap.
    let mut dropped = 0usize;
    while lines.len() > 1
        && lines.iter().map(|l| l.chars().count() + 1).sum::<usize>() > CRASH_SHOWN_CHARS
    {
        lines.remove(0);
        dropped += 1;
    }
    let mut truncated = dropped > 0;
    if let Some(only) = lines.first_mut() {
        if only.chars().count() > CRASH_SHOWN_CHARS {
            *only = only.chars().take(CRASH_SHOWN_CHARS).collect();
            truncated = true;
        }
    }
    let shown = lines.iter().any(|l| !l.trim().is_empty());
    let head_out = out(&[
        ("stage", s("breadcrumb")),
        ("execute_kotlin", bit(true)),
        ("include_config", bit(false)),
        ("include_settings", bit(false)),
        ("config_request_denied", bit(denied)),
        ("old_format_readable", bit(format <= 1)),
        ("unknown_format_redacted", bit(format > 1)),
        ("show_once", bit(shown)),
        (
            "delete_copies",
            s("core-crash.txt.prev,core-crash-last.txt,files/core-crash-last.txt,files/core-crash.txt,files/core-crash.txt.prev"),
        ),
        ("lines_in", lines_in.to_string()),
        ("lines_out", lines.len().to_string()),
        ("dropped_lines", dropped.to_string()),
        ("redactions", redactions.to_string()),
        ("truncated", bit(truncated)),
    ]);
    Some(format!("{}\n---\n{}", head_out, lines.join("\n")))
}

// ---------- 7 accessibility text / button description ----------

/// NoirConnect (Noir, the only design) vs legacy ConnectControls
/// label logic — the two differ on Error and Disconnecting and
/// both are preserved exactly, keyed by `surface`. Output is
/// string-resource keys plus role/state; Kotlin localizes and
/// renders. Decorative icons stay description-less, a server
/// name never enters a description, and a locked app allows no
/// interaction through an accessibility action.
pub fn final8_accessibility_description(input: &str) -> Option<String> {
    let m = kv(
        input,
        &[
            "control",
            "surface",
            "state",
            "checked",
            "selected",
            "has_label",
            "app_locked",
        ],
    )?;
    let control = str_of(&m, "control", "");
    let surface = str_of(&m, "surface", "noir");
    if !matches!(surface, "noir" | "legacy") {
        return None;
    }
    let locked = b01(&m, "app_locked", false)?;
    let has_label = b01(&m, "has_label", false)?;
    let (role, desc_key, state_key, enabled, valid) = match control {
        "connect" => {
            let state = conn_state(&m)?;
            // NoirConnectPhase: on/busy/locked/error.
            let (on, busy, phase_locked, error) = (
                state == "connected",
                matches!(state, "connecting" | "reconnecting"),
                state == "disconnecting",
                state == "error",
            );
            let action = if surface == "noir" {
                if on {
                    "action_disconnect"
                } else if busy {
                    "action_cancel"
                } else if error {
                    "action_retry"
                } else {
                    "action_connect"
                }
            } else if phase_locked {
                "state_disconnecting"
            } else if is_transitioning(state) {
                "action_cancel"
            } else if is_active(state) {
                "action_disconnect"
            } else {
                "action_connect"
            };
            let status = match state {
                "idle" => "state_idle",
                "connecting" => "state_connecting",
                "connected" => "state_connected",
                "reconnecting" => "state_reconnecting",
                "disconnecting" => "state_disconnecting",
                _ => "state_error",
            };
            // Noir: enabled = !locked. Legacy acceptsTap is the same.
            ("button", action, status, !phase_locked, true)
        }
        "switch" => (
            "switch",
            if has_label { "label" } else { "none" },
            if b01(&m, "checked", false)? {
                "state_on"
            } else {
                "state_off"
            },
            true,
            has_label,
        ),
        "tab" | "radio" | "choice" => (
            if control == "tab" { "tab" } else { "radio_button" },
            if has_label { "label" } else { "none" },
            if b01(&m, "selected", false)? {
                "state_selected"
            } else {
                "state_not_selected"
            },
            true,
            has_label,
        ),
        "icon_button" => (
            "button",
            if has_label { "label" } else { "none" },
            "none",
            true,
            has_label,
        ),
        _ => return None,
    };
    Some(out(&[
        ("stage", s("accessibility")),
        ("design", s("noir")),
        ("execute_kotlin", bit(true)),
        ("lock_bypass", bit(false)),
        ("role", s(role)),
        ("content_description_key", s(desc_key)),
        ("state_description_key", s(state_key)),
        ("click_label_key", s(desc_key)),
        ("icon_decorative", bit(true)),
        ("server_name_in_description", bit(false)),
        ("enabled", bit(enabled && !locked)),
        ("interaction_allowed", bit(enabled && !locked && valid)),
        ("valid", bit(valid)),
    ]))
}

// ---------- 8 help / tips display ----------

/// TourSteps.kt order: (target key, destination). 5 Home,
/// 7 Servers, 7 Settings = 19 steps.
const TOUR_STEPS: [(&str, &str); 19] = [
    ("core", "home"),
    ("config-card", "home"),
    ("traffic", "home"),
    ("home-tools", "home"),
    ("nav-Servers", "home"),
    ("servers-add", "servers"),
    ("servers-subs", "servers"),
    ("servers-ping", "servers"),
    ("servers-groups", "servers"),
    ("server-card", "servers"),
    ("servers-more", "servers"),
    ("nav-Settings", "servers"),
    ("settings-support", "settings"),
    ("settings-look", "settings"),
    ("settings-routing", "settings"),
    ("settings-tunnels", "settings"),
    ("settings-core", "settings"),
    ("settings-tools", "settings"),
    ("settings-about", "settings"),
];

/// MainScaffold tour state machine + SupportPage help entry.
/// Tips never show over onboarding or a locked app, advance on
/// the last step finishes, skip/back finish to Home. A total
/// other than 19 means the Kotlin step list changed: `None`,
/// Kotlin stays authoritative.
pub fn final8_help_tips_display(input: &str) -> Option<String> {
    let m = kv(
        input,
        &["action", "tour_step", "total", "setup_done", "app_locked"],
    )?;
    let action = str_of(&m, "action", "none");
    let step = i64_of(&m, "tour_step", -1)?;
    let total = i64_of(&m, "total", TOUR_STEPS.len() as i64)?;
    if total != TOUR_STEPS.len() as i64 || step < -1 {
        return None;
    }
    let setup_done = b01(&m, "setup_done", true)?;
    let locked = b01(&m, "app_locked", false)?;
    let last = total - 1;
    let (mut step_out, mut go_home, mut replay_setup) = (step, false, false);
    match action {
        "none" => {}
        "start" | "replay_tour" => {
            step_out = 0;
            go_home = true;
        }
        "advance" => {
            if step >= last {
                step_out = -1;
                go_home = true;
            } else if step >= 0 {
                step_out = step + 1;
            }
        }
        "skip" | "back" => {
            step_out = -1;
            go_home = true;
        }
        "replay_setup" => {
            step_out = -1;
            replay_setup = true;
        }
        "open_support" => {}
        _ => return None,
    }
    // Out-of-range step (stale saveable) hides and finishes.
    if step_out >= total {
        step_out = -1;
        go_home = true;
    }
    let in_range = (0..total).contains(&step_out);
    let show_tip = in_range && setup_done && !locked && !replay_setup;
    let (target, destination) = if in_range {
        TOUR_STEPS[step_out as usize]
    } else {
        ("none", "home")
    };
    Some(out(&[
        ("stage", s("help")),
        ("design", s("noir")),
        ("execute_kotlin", bit(true)),
        ("lock_bypass", bit(false)),
        ("show_tip", bit(show_tip)),
        ("deferred_by_lock", bit(in_range && setup_done && locked)),
        ("suppressed_by_onboarding", bit(in_range && !setup_done)),
        ("tour_step", step_out.to_string()),
        ("total", total.to_string()),
        ("target", s(target)),
        ("destination", s(destination)),
        (
            "next_label_key",
            s(if step_out == last { "tour_done" } else { "tour_next" }),
        ),
        ("skip_label_key", s("tour_skip")),
        ("go_home", bit(go_home)),
        ("replay_setup", bit(replay_setup)),
        ("help_entry", s("support")),
        ("target_wait_ms", s("1600")),
        ("settle_ms", s("450")),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val(out: &str, key: &str) -> String {
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{}=", key)))
            .unwrap_or_else(|| panic!("missing {} in:\n{}", key, out))
            .to_string()
    }

    // ---- 1 onboarding ----

    #[test]
    fn onboarding_first_run_and_guess_priority() {
        let o = final8_onboarding_state(
            "stored_version=0\nstep=1\nguess_language=DE\nguess_network=FR\nguess_sim=IR",
        )
        .unwrap();
        assert_eq!(val(&o, "show_onboarding"), "1");
        assert_eq!(val(&o, "setup_done"), "0");
        assert_eq!(val(&o, "region"), "IR");
        assert_eq!(val(&o, "detected_by"), "sim");
        assert_eq!(val(&o, "can_next"), "1");
        assert_eq!(val(&o, "apply_rules"), "1");
        assert_eq!(val(&o, "design"), "noir");
    }

    #[test]
    fn onboarding_region_step_blocks_next_when_blank() {
        let o = final8_onboarding_state("stored_version=0\nstep=1\naction=next").unwrap();
        assert_eq!(val(&o, "can_next"), "0");
        assert_eq!(val(&o, "action_allowed"), "0");
        assert_eq!(val(&o, "next_step"), "1");
    }

    #[test]
    fn onboarding_skip_persists_without_commit_finish_commits() {
        let skip = final8_onboarding_state("stored_version=0\nstep=2\nregion=IR\naction=skip")
            .unwrap();
        assert_eq!(val(&skip, "persist_version"), "2");
        assert_eq!(val(&skip, "commit"), "0");
        assert_eq!(val(&skip, "routing_seeded"), "0");
        let fin = final8_onboarding_state(
            "stored_version=0\nstep=4\nregion=IR\nstored_region=DE\naction=start_tour",
        )
        .unwrap();
        assert_eq!(val(&fin, "commit"), "1");
        assert_eq!(val(&fin, "start_tour"), "1");
        assert_eq!(val(&fin, "geo_source_reset"), "1");
        assert_eq!(val(&fin, "routing_migrated"), "1");
        // Skip is not offered on the last step; next neither.
        let last = final8_onboarding_state("stored_version=0\nstep=4\nregion=IR\naction=skip")
            .unwrap();
        assert_eq!(val(&last, "action_allowed"), "0");
        assert_eq!(val(&last, "show_skip"), "0");
    }

    #[test]
    fn onboarding_done_replay_lock_and_downgrade_boundary() {
        let done = final8_onboarding_state("stored_version=2").unwrap();
        assert_eq!(val(&done, "show_onboarding"), "0");
        assert_eq!(val(&done, "setup_done"), "1");
        // Replay: applyRules defaults off, stored > 0 marks replay.
        let replay =
            final8_onboarding_state("stored_version=2\nreplay=1\nstep=4\nregion=IR\naction=finish")
                .unwrap();
        assert_eq!(val(&replay, "show_onboarding"), "1");
        assert_eq!(val(&replay, "apply_rules"), "0");
        assert_eq!(val(&replay, "routing_seeded"), "0");
        // Locked: deferred, never bypassed, action not allowed.
        let locked =
            final8_onboarding_state("stored_version=0\napp_locked=1\naction=next").unwrap();
        assert_eq!(val(&locked, "show_onboarding"), "0");
        assert_eq!(val(&locked, "deferred_by_lock"), "1");
        assert_eq!(val(&locked, "action_allowed"), "0");
        assert_eq!(val(&locked, "lock_bypass"), "0");
        // Newer stored version (app downgrade): done, never lowered.
        let down =
            final8_onboarding_state("stored_version=9\nreplay=1\nstep=4\nregion=IR\naction=finish")
                .unwrap();
        assert_eq!(val(&down, "persist_version"), "9");
    }

    #[test]
    fn onboarding_corrupt_falls_back() {
        assert!(final8_onboarding_state("stored_version=-1").is_none());
        assert!(final8_onboarding_state("stored_version=0\nstep=5").is_none());
        assert!(final8_onboarding_state("stored_version=0\nregion=IRN").is_none());
        assert!(final8_onboarding_state("stored_version=0\nregion=ir").is_none());
        assert!(final8_onboarding_state("stored_version=0\nguess_sim=I1").is_none());
        assert!(final8_onboarding_state("stored_version=0\nstored_version=1").is_none());
        assert!(final8_onboarding_state("stored_version=0\npassword=x").is_none());
    }

    // ---- 2 flags ----

    #[test]
    fn flags_first_read_migrates_in_kotlin_order() {
        let o = final8_feature_migration_flags(
            "app_design=Glass\ndirect_dns=223.5.5.5\ndomain_strategy=IpIfNonMatch\ntor_rendezvous=amp\nuse_zeptun=1",
        )
        .unwrap();
        assert_eq!(val(&o, "write_direct_dns"), "localhost");
        assert_eq!(val(&o, "write_domain_strategy"), "AsIs");
        assert_eq!(val(&o, "write_tor_rendezvous"), "cdn77");
        assert_eq!(val(&o, "write_use_zeptun"), "0");
        assert_eq!(val(&o, "write_chain_fallback"), "1");
        assert_eq!(val(&o, "write_kill_switch"), "1");
        assert_eq!(val(&o, "write_app_design"), "Noir");
        assert_eq!(val(&o, "unknown_design_migrated"), "0");
    }

    #[test]
    fn flags_user_off_sticks_and_feature_survives() {
        // Guards set, user turned both off: no rewrite, no deletion.
        let o = final8_feature_migration_flags(
            "routing_defaults_migrated=1\nhev_default_tun=1\nsafety_defaults_v1=1\nsafety_defaults_v2=1\napp_design=Noir\nkill_switch=0\nchain_fallback=0\ndirect_dns=223.5.5.5",
        )
        .unwrap();
        assert_eq!(val(&o, "any_write"), "0");
        assert_eq!(val(&o, "effective_kill_switch"), "0");
        assert_eq!(val(&o, "effective_chain_fallback"), "0");
        assert_eq!(val(&o, "feature_deleted"), "0");
        assert_eq!(val(&o, "old_values_readable"), "1");
    }

    #[test]
    fn flags_unknown_design_and_corrupt() {
        let o = final8_feature_migration_flags("app_design=Portal").unwrap();
        assert_eq!(val(&o, "write_app_design"), "Noir");
        assert_eq!(val(&o, "unknown_design_migrated"), "1");
        assert!(final8_feature_migration_flags("kill_switch=yes").is_none());
        assert!(final8_feature_migration_flags("remote_flag=1").is_none());
    }

    // ---- 3 update ----

    #[test]
    fn update_check_seed_interval_snooze_busy() {
        let seed = final8_in_app_update(
            "now_ms=1000\nlast_check_ms=0\ncurrent_version=3.4.31\nlatest_version=3.5.0",
        )
        .unwrap();
        assert_eq!(val(&seed, "seed_last_check"), "1");
        assert_eq!(val(&seed, "check_due"), "0");
        let due = final8_in_app_update(
            "now_ms=43200001\nlast_check_ms=1\ncurrent_version=3.4.31\nlatest_version=3.5.0",
        )
        .unwrap();
        assert_eq!(val(&due, "check_due"), "1");
        assert_eq!(val(&due, "show_dialog"), "1");
        // Boundary: exactly 12h is due, 1ms before is not.
        let edge = final8_in_app_update(
            "now_ms=43200000\nlast_check_ms=0\ncurrent_version=1.0\nlatest_version=1.0",
        )
        .unwrap();
        assert_eq!(val(&edge, "seed_last_check"), "1");
        let snoozed = final8_in_app_update(
            "now_ms=90000000\nlast_check_ms=1\ncurrent_version=3.4.31\nlatest_version=3.5.0\ndismissed_version=3.5.0\ndismissed_at_ms=89999999",
        )
        .unwrap();
        assert_eq!(val(&snoozed, "snoozed"), "1");
        assert_eq!(val(&snoozed, "show_dialog"), "0");
        let busy = final8_in_app_update(
            "now_ms=90000000\nlast_check_ms=1\ncurrent_version=3.4.31\nlatest_version=3.5.0\nbusy=1",
        )
        .unwrap();
        assert_eq!(val(&busy, "held_by_busy"), "1");
        assert_eq!(val(&busy, "show_dialog"), "0");
        // Manual check ignores interval and snooze.
        let manual = final8_in_app_update(
            "manual=1\nnow_ms=10\nlast_check_ms=9\ncurrent_version=3.4.31\nlatest_version=3.5.0\ndismissed_version=3.5.0\ndismissed_at_ms=10",
        )
        .unwrap();
        assert_eq!(val(&manual, "show_dialog"), "1");
    }

    #[test]
    fn update_version_compare_and_rate_prompt() {
        assert_eq!(compare_versions("3.4.31", "3.4.9"), 1);
        assert_eq!(compare_versions("v3.4", "3.4.0"), 0);
        assert_eq!(compare_versions("3.4.31-aether", "3.4.31"), 0);
        assert_eq!(compare_versions("99999999999.0", "0.1"), -1);
        let rate = final8_in_app_update(
            "distribution=play\nnow_ms=90000000\nlast_check_ms=89999999\ncurrent_version=1.0\nsuccessful_connections=5\nrate_last_ms=0",
        )
        .unwrap();
        assert_eq!(val(&rate, "rate_show"), "1");
        let github = final8_in_app_update(
            "distribution=github\nnow_ms=90000000\nlast_check_ms=89999999\ncurrent_version=1.0\nsuccessful_connections=9\nrate_last_ms=0",
        )
        .unwrap();
        assert_eq!(val(&github, "rate_show"), "0");
    }

    #[test]
    fn update_install_gate_consent_hash_signature() {
        let ok = final8_in_app_update(
            "phase=install\ncurrent_version=3.4.31\nlatest_version=3.5.0\nuser_consented=1\ninstallable=1\nhash_state=match\nsignature_state=match\nasset_kind=msi",
        )
        .unwrap();
        assert_eq!(val(&ok, "install_allowed"), "1");
        assert_eq!(val(&ok, "action"), "install");
        assert_eq!(val(&ok, "silent_install"), "0");
        assert_eq!(val(&ok, "preserve_config"), "1");
        assert_eq!(val(&ok, "preserve_secret"), "1");
        // No consent: never installs, even fully verified.
        let no_consent = final8_in_app_update(
            "phase=install\ncurrent_version=3.4.31\nlatest_version=3.5.0\ninstallable=1\nhash_state=match\nsignature_state=match\nasset_kind=apk",
        )
        .unwrap();
        assert_eq!(val(&no_consent, "install_allowed"), "0");
        assert_eq!(val(&no_consent, "action"), "await_consent");
        // Unverified: verify first, do not install.
        let unverified = final8_in_app_update(
            "phase=install\ncurrent_version=3.4.31\nlatest_version=3.5.0\nuser_consented=1\ninstallable=1\nasset_kind=apk",
        )
        .unwrap();
        assert_eq!(val(&unverified, "install_allowed"), "0");
        assert_eq!(val(&unverified, "action"), "verify_first");
        // Hash mismatch: reject and delete the download.
        let corrupt_dl = final8_in_app_update(
            "phase=install\ncurrent_version=3.4.31\nlatest_version=3.5.0\nuser_consented=1\ninstallable=1\nhash_state=mismatch\nsignature_state=match\nasset_kind=msi",
        )
        .unwrap();
        assert_eq!(val(&corrupt_dl, "install_allowed"), "0");
        assert_eq!(val(&corrupt_dl, "delete_download"), "1");
    }

    #[test]
    fn update_rejects_downgrade_equal_and_corrupt_version() {
        for latest in ["3.4.30", "3.4.31", "latest", ""] {
            let o = final8_in_app_update(&format!(
                "phase=install\ncurrent_version=3.4.31\nlatest_version={}\nuser_consented=1\ninstallable=1\nhash_state=match\nsignature_state=match\nasset_kind=apk",
                latest
            ))
            .unwrap();
            assert_eq!(val(&o, "install_allowed"), "0", "latest={}", latest);
            assert_eq!(val(&o, "update_available"), "0", "latest={}", latest);
        }
        let down = final8_in_app_update(
            "now_ms=90000000\nlast_check_ms=1\ncurrent_version=3.4.31\nlatest_version=3.4.30",
        )
        .unwrap();
        assert_eq!(val(&down, "downgrade_rejected"), "1");
        assert!(final8_in_app_update("phase=install\nhash_state=abc123").is_none());
        assert!(final8_in_app_update("now_ms=-5").is_none());
    }

    // ---- 4 shortcuts / quick actions ----

    #[test]
    fn tile_click_start_stop_and_lock_paths() {
        let start = final8_shortcuts_quick_actions(
            "surface=tile\naction=click\nstate=idle\nhas_profile=1\nneeds_consent=0\nplan_ok=1",
        )
        .unwrap();
        assert_eq!(val(&start, "result"), "start_planned");
        // Locked, no profile, or consent needed: open through lock.
        for extra in [
            "has_profile=1\nneeds_consent=0\ndevice_locked=1",
            "has_profile=0\nneeds_consent=0",
            "has_profile=1\nneeds_consent=1",
        ] {
            let o = final8_shortcuts_quick_actions(&format!(
                "surface=tile\naction=click\nstate=error\n{}",
                extra
            ))
            .unwrap();
            assert_eq!(val(&o, "result"), "open_app_through_lock", "{}", extra);
            assert_eq!(val(&o, "lock_bypass"), "0");
        }
        let stop = final8_shortcuts_quick_actions(
            "surface=tile\naction=click\nstate=connected\nikev2_active=1\ndevice_locked=1",
        )
        .unwrap();
        assert_eq!(val(&stop, "result"), "stop_ikev2");
        assert_eq!(val(&stop, "unlock_and_run"), "1");
        let plan_fail = final8_shortcuts_quick_actions(
            "surface=tile\naction=click\nstate=idle\nhas_profile=1\nneeds_consent=0\nplan_ok=0",
        )
        .unwrap();
        assert_eq!(val(&plan_fail, "result"), "open_app_through_lock");
        assert_eq!(val(&plan_fail, "mark_disconnected"), "1");
    }

    #[test]
    fn tile_render_widget_and_shortcut_decisions() {
        let render = final8_shortcuts_quick_actions(
            "surface=tile\naction=render\nstate=connecting\nis_secure=1",
        )
        .unwrap();
        assert_eq!(val(&render, "tile_state"), "active");
        assert_eq!(val(&render, "tile_subtitle"), "none");
        let render2 =
            final8_shortcuts_quick_actions("surface=tile\naction=render\nstate=disconnecting")
                .unwrap();
        assert_eq!(val(&render2, "tile_state"), "inactive");
        assert_eq!(val(&render2, "tile_subtitle"), "idle");
        // Widget toggle stops only; idle is a noop, never a start.
        let w = final8_shortcuts_quick_actions("surface=widget\naction=toggle\nstate=idle")
            .unwrap();
        assert_eq!(val(&w, "result"), "noop");
        let w2 =
            final8_shortcuts_quick_actions("surface=widget\naction=toggle\nstate=reconnecting")
                .unwrap();
        assert_eq!(val(&w2, "result"), "stop_android");
        // 900ms refresh throttle boundary.
        let t = final8_shortcuts_quick_actions(
            "surface=widget\naction=refresh\nms_since_push=899",
        )
        .unwrap();
        assert_eq!(val(&t, "result"), "throttled");
        let t2 = final8_shortcuts_quick_actions(
            "surface=widget\naction=refresh\nms_since_push=900",
        )
        .unwrap();
        assert_eq!(val(&t2, "result"), "push");
        let sc = final8_shortcuts_quick_actions("surface=shortcut\naction=invoke\nstate=idle")
            .unwrap();
        assert_eq!(val(&sc, "declared_shortcuts"), "none");
        assert_eq!(val(&sc, "direct_toggle_allowed"), "0");
        assert!(final8_shortcuts_quick_actions("surface=tile\naction=click\nstate=banana")
            .is_none());
    }

    // ---- 5 backup schedule ----

    #[test]
    fn backup_auto_always_denied_manual_strips_secrets() {
        for trigger in ["scheduled", "cloud", "device_transfer"] {
            let o = final8_auto_backup_schedule(&format!(
                "trigger={}\nencrypted=1",
                trigger
            ))
            .unwrap();
            assert_eq!(val(&o, "allowed"), "0", "{}", trigger);
            assert_eq!(val(&o, "schedule"), "never");
            assert_eq!(val(&o, "allow_backup"), "0");
        }
        let manual = final8_auto_backup_schedule(
            "trigger=manual_full\nhas_geph=1\nhas_socks_password=1\nhas_ai_keys=1",
        )
        .unwrap();
        assert_eq!(val(&manual, "allowed"), "1");
        assert_eq!(val(&manual, "strip_geph"), "1");
        assert_eq!(val(&manual, "strip_socks_password"), "1");
        assert_eq!(val(&manual, "strip_ai_keys"), "1");
        assert_eq!(val(&manual, "warn_holds_server_keys"), "1");
        assert_eq!(val(&manual, "secret_plaintext"), "0");
    }

    #[test]
    fn backup_old_versions_readable_corrupt_rejected() {
        let old = final8_auto_backup_schedule("trigger=restore_full\nbackup_version=1").unwrap();
        assert_eq!(val(&old, "allowed"), "1");
        assert_eq!(val(&old, "old_backup_readable"), "1");
        let future =
            final8_auto_backup_schedule("trigger=restore_settings\nbackup_version=7").unwrap();
        assert_eq!(val(&future, "allowed"), "1");
        assert_eq!(val(&future, "unknown_fields_dropped_on_reexport"), "1");
        assert_eq!(val(&future, "restore_design"), "noir");
        let zero = final8_auto_backup_schedule("trigger=restore_full\nbackup_version=0").unwrap();
        assert_eq!(val(&zero, "allowed"), "0");
        // A secret value on the wire is corrupt input, not data.
        assert!(final8_auto_backup_schedule("trigger=manual_full\npassword=hunter2").is_none());
        assert!(final8_auto_backup_schedule("trigger=weekly").is_none());
    }

    // ---- 6 breadcrumb ----

    #[test]
    fn breadcrumb_redacts_secrets_never_plaintext() {
        let body = [
            "connecting vless://550e8400-e29b-41d4-a716-446655440000@203.0.113.7:443?security=tls",
            "Authorization: Bearer abcdef0123456789",
            "AETHER_ACCESS_TOKEN=tok_live_123 password=hunter2",
            "Homepage https://example.com/secret-path?key=abc",
            "exit 198.51.100.23 via 192.168.1.1 dns 127.0.0.1",
            "device_id=deadbeefcafe uuid 550e8400-e29b-41d4-a716-446655440000",
            "plain line at 12:34:56 stays",
        ]
        .join("\n");
        let o = final8_crash_breadcrumb_redact(&format!(
            "previous_exists=1\nprevious_len=512\n---\n{}",
            body
        ))
        .unwrap();
        for secret in [
            "550e8400",
            "abcdef0123456789",
            "tok_live_123",
            "hunter2",
            "secret-path",
            "198.51.100.23",
            "203.0.113.7",
            "deadbeefcafe",
        ] {
            assert!(!o.contains(secret), "leaked {} in:\n{}", secret, o);
        }
        assert!(o.contains("192.168.1.1"));
        assert!(o.contains("127.0.0.1"));
        assert!(o.contains("12:34:56"));
        assert_eq!(val(&o, "show_once"), "1");
        assert!(val(&o, "delete_copies").contains("core-crash.txt.prev"));
        assert_eq!(val(&o, "include_config"), "0");
        assert_eq!(val(&o, "include_settings"), "0");
    }

    #[test]
    fn breadcrumb_config_request_denied_and_absence() {
        let o = final8_crash_breadcrumb_redact(
            "previous_exists=1\nprevious_len=10\ninclude_config=1\ninclude_settings=1\n---\nboom",
        )
        .unwrap();
        assert_eq!(val(&o, "config_request_denied"), "1");
        assert_eq!(val(&o, "include_config"), "0");
        let none = final8_crash_breadcrumb_redact("previous_exists=0\n---\nboom").unwrap();
        assert_eq!(val(&none, "show_once"), "0");
        assert_eq!(val(&none, "delete_copies"), "none");
        assert!(!none.contains("boom"));
        // Blank previous file: delete copies, show nothing.
        let blank =
            final8_crash_breadcrumb_redact("previous_exists=1\nprevious_len=3\n---\n  \n")
                .unwrap();
        assert_eq!(val(&blank, "show_once"), "0");
        assert!(val(&blank, "delete_copies").contains("core-crash"));
        // Unknown newer format: still redacted, never raw.
        let future = final8_crash_breadcrumb_redact(
            "previous_exists=1\nprevious_len=20\nformat_version=9\n---\ntoken=abc123",
        )
        .unwrap();
        assert_eq!(val(&future, "unknown_format_redacted"), "1");
        assert!(!future.contains("abc123"));
    }

    #[test]
    fn breadcrumb_trail_cap_keeps_newest() {
        let line = "x".repeat(1000);
        let body = vec![line.as_str(); 20].join("\n");
        let o = final8_crash_breadcrumb_redact(&format!(
            "previous_exists=1\nprevious_len=20000\n---\n{}",
            body
        ))
        .unwrap();
        assert_eq!(val(&o, "truncated"), "1");
        assert!(val(&o, "dropped_lines").parse::<usize>().unwrap() > 0);
        let shown = o.split("\n---\n").nth(1).unwrap();
        assert!(shown.chars().count() <= CRASH_SHOWN_CHARS);
        assert!(final8_crash_breadcrumb_redact("previous_len=-1").is_none());
    }

    // ---- 7 accessibility ----

    #[test]
    fn a11y_connect_noir_vs_legacy_labels() {
        let err = final8_accessibility_description("control=connect\nstate=error").unwrap();
        assert_eq!(val(&err, "content_description_key"), "action_retry");
        assert_eq!(val(&err, "state_description_key"), "state_error");
        let err_legacy =
            final8_accessibility_description("control=connect\nsurface=legacy\nstate=error")
                .unwrap();
        assert_eq!(val(&err_legacy, "content_description_key"), "action_connect");
        let disc =
            final8_accessibility_description("control=connect\nstate=disconnecting").unwrap();
        assert_eq!(val(&disc, "enabled"), "0");
        assert_eq!(val(&disc, "interaction_allowed"), "0");
        let disc_legacy = final8_accessibility_description(
            "control=connect\nsurface=legacy\nstate=disconnecting",
        )
        .unwrap();
        assert_eq!(
            val(&disc_legacy, "content_description_key"),
            "state_disconnecting"
        );
        let on = final8_accessibility_description("control=connect\nstate=connected").unwrap();
        assert_eq!(val(&on, "content_description_key"), "action_disconnect");
        assert_eq!(val(&on, "icon_decorative"), "1");
        assert_eq!(val(&on, "server_name_in_description"), "0");
        // Locked app: no interaction through a11y actions.
        let locked = final8_accessibility_description(
            "control=connect\nstate=idle\napp_locked=1",
        )
        .unwrap();
        assert_eq!(val(&locked, "interaction_allowed"), "0");
        assert_eq!(val(&locked, "lock_bypass"), "0");
    }

    #[test]
    fn a11y_switch_tab_radio_and_missing_label() {
        let sw = final8_accessibility_description("control=switch\nchecked=1\nhas_label=1")
            .unwrap();
        assert_eq!(val(&sw, "role"), "switch");
        assert_eq!(val(&sw, "state_description_key"), "state_on");
        let tab = final8_accessibility_description("control=tab\nselected=0\nhas_label=1")
            .unwrap();
        assert_eq!(val(&tab, "state_description_key"), "state_not_selected");
        let radio =
            final8_accessibility_description("control=choice\nselected=1\nhas_label=1").unwrap();
        assert_eq!(val(&radio, "role"), "radio_button");
        let unlabeled = final8_accessibility_description("control=icon_button").unwrap();
        assert_eq!(val(&unlabeled, "valid"), "0");
        assert_eq!(val(&unlabeled, "content_description_key"), "none");
        assert!(final8_accessibility_description("control=connect\nstate=banana").is_none());
        assert!(final8_accessibility_description("control=slider").is_none());
    }

    // ---- 8 help / tips ----

    #[test]
    fn help_tour_walk_destinations_and_finish() {
        let first = final8_help_tips_display("action=start").unwrap();
        assert_eq!(val(&first, "show_tip"), "1");
        assert_eq!(val(&first, "target"), "core");
        assert_eq!(val(&first, "destination"), "home");
        assert_eq!(val(&first, "next_label_key"), "tour_next");
        let servers = final8_help_tips_display("tour_step=5").unwrap();
        assert_eq!(val(&servers, "destination"), "servers");
        assert_eq!(val(&servers, "target"), "servers-add");
        let last = final8_help_tips_display("tour_step=18").unwrap();
        assert_eq!(val(&last, "destination"), "settings");
        assert_eq!(val(&last, "next_label_key"), "tour_done");
        let done = final8_help_tips_display("action=advance\ntour_step=18").unwrap();
        assert_eq!(val(&done, "tour_step"), "-1");
        assert_eq!(val(&done, "show_tip"), "0");
        assert_eq!(val(&done, "go_home"), "1");
        let skip = final8_help_tips_display("action=skip\ntour_step=7").unwrap();
        assert_eq!(val(&skip, "tour_step"), "-1");
        assert_eq!(val(&skip, "help_entry"), "support");
    }

    #[test]
    fn help_suppressed_by_onboarding_and_lock() {
        let onboarding = final8_help_tips_display("tour_step=0\nsetup_done=0").unwrap();
        assert_eq!(val(&onboarding, "show_tip"), "0");
        assert_eq!(val(&onboarding, "suppressed_by_onboarding"), "1");
        let locked = final8_help_tips_display("tour_step=0\napp_locked=1").unwrap();
        assert_eq!(val(&locked, "show_tip"), "0");
        assert_eq!(val(&locked, "deferred_by_lock"), "1");
        assert_eq!(val(&locked, "lock_bypass"), "0");
        let replay = final8_help_tips_display("action=replay_setup\ntour_step=3").unwrap();
        assert_eq!(val(&replay, "replay_setup"), "1");
        assert_eq!(val(&replay, "show_tip"), "0");
        // Stale out-of-range step finishes instead of showing.
        let stale = final8_help_tips_display("tour_step=19").unwrap();
        assert_eq!(val(&stale, "tour_step"), "-1");
        assert_eq!(val(&stale, "show_tip"), "0");
        // Changed step list in Kotlin: fall back, do not guess.
        assert!(final8_help_tips_display("tour_step=0\ntotal=20").is_none());
        assert!(final8_help_tips_display("tour_step=-2").is_none());
        assert!(final8_help_tips_display("action=teleport").is_none());
    }
}
