//! Migration chunk B (data): pure decision rewrites for QR / backup /
//! subscription round-trips, imported config+settings validation,
//! subscription update + server selection, geo/domain/IP rules beyond
//! `RuleValidation`, and (LAST to wire) settings storage migration.
//!
//! NOT wired yet: this file is standalone (no `crate::` deps) so it can
//! be proven with `rustc --test migration15_data.rs`. Kotlin keeps the
//! fallback until equality (fixed/boundary/corrupt vectors below) and
//! a phone test pass. Network fetch and update *scheduling*
//! (`SubscriptionSchedule`, `SubscriptionAutoUpdate.runDue`, WorkManager
//! timing) stay Kotlin per the order update; only the pure decisions
//! around them live here.
//!
//! Wire format (same family as brain.rs): `key=value` lines for scalar
//! inputs, tab-separated record lines for lists. Values never carry
//! secrets: password/secret inputs are lengths or presence flags only.
//! Deterministic: maps are `BTreeMap`, iteration order is input order.
//!
//! Source map (Kotlin -> here):
//! - data/config/AppBackup.kt, domain/model/SettingsBackup.kt,
//!   crypto/BackupCrypto(.jvm).kt, ui/settings/SettingsScreen.kt
//!   `SettingsBackupGroup` -> envelope/scrub/sanitize/route decisions.
//! - data/config/ConfigRepository.kt `restoreBackup`, `importText`,
//!   `importPasted`, `importArchive`, `updateSubscription` decisions,
//!   `reusedIdentities`, `commitStaged`, `removeDuplicates`,
//!   `removeInvalid`/`keepAsValid`, `sortByTestResults`,
//!   `add/edit/renameSubscription`, `subscriptionUrlIn`, `soleUrlIn`,
//!   `resolveUa`, load migrations -> matching `*_plan`/`*_decision`.
//! - domain/config/SubscriptionHeaders.kt (+`SubscriptionSchedule`
//!   excluded: schedule stays Kotlin), Subscription.kt `used`/`isGeph`
//!   already in brain.rs and not duplicated.
//! - domain/config/AmneziaQr.kt + qr/QrScanActivity.kt -> QR chunks.
//! - domain/config/DeepLinkParser.kt `DeepLinkPreview` (parse itself
//!   is already brain.rs `deep_link_parse`).
//! - domain/config/GeoCodes.kt, RoutingMigration.kt,
//!   domain/model/RulesetItem.kt (`RulesetPresets`/`RoutingPresets`),
//!   domain/config/RulesetTransfer.kt -> geo/rule decisions.
//! - domain/model/AppSettings.kt enums/defaults/`UiScale`/
//!   `GeoFilesSource.forCountry`, data/settings/SettingsRepository.kt
//!   (Android) + desktop DesktopSettings.kt -> storage migration LAST.
//! - data/update/UpdateChecker.kt + ui/update/NudgeHost.kt -> upgrade
//!   decisions (fetch stays Kotlin).
//!
//! Deliberate divergence (order update, security): Kotlin
//! `AppBackup.read`/`SettingsBackup.read` restore settings verbatim,
//! so an OLD plaintext backup can resurrect `socksPassword`,
//! `torOwnBridges` and AI sealed keys that current exports strip.
//! `imported_settings_sanitize` always clears them. Everything else
//! mirrors Kotlin exactly, including its quirks (noted inline).

use std::collections::{BTreeMap, HashSet};

// ---------- wire helpers ----------

pub fn parse_kv(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

/// Repeated-key records: lines `key=field\tfield\t...` in input order.
fn records(input: &str, key: &str) -> Vec<Vec<String>> {
    input
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.split('\t').map(|f| f.to_string()).collect())
        .collect()
}

fn get<'a>(m: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    m.get(key).map(|s| s.as_str()).unwrap_or("")
}

fn flag(m: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(m.get(key).map(|s| s.as_str()), Some("1") | Some("true"))
}

fn kv_out(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn starts_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        && s.is_char_boundary(prefix.len())
}

fn take_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// ---------- base64 (standalone copy; dedupe vs brain.rs on wiring) ----------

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

/// Kotlin `Base64.withPadding(ABSENT_OPTIONAL)`: padding optional,
/// invalid characters and length % 4 == 1 are errors (not skipped).
pub fn base64_decode_strict(input: &str) -> Option<Vec<u8>> {
    let body = input.trim().trim_end_matches('=');
    if body.len() % 4 == 1 || body.bytes().any(|c| b64_val(c).is_none()) {
        return None;
    }
    let bytes = body.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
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

pub fn base64_url_encode_nopad(data: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHA[(n >> 18) as usize & 63] as char);
        out.push(ALPHA[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHA[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHA[n as usize & 63] as char);
        }
    }
    out
}

// ---------- backup envelope / scrub / sanitize ----------

pub const APP_BACKUP_MARK: &str = "zedsecureBackup";
pub const SETTINGS_BACKUP_MARK: &str = "zedsecureSettings";
pub const ENCRYPTED_BACKUP_MARK: &str = "zedsecureEncryptedBackup";
pub const BACKUP_VERSION: i64 = 1;
pub const BACKUP_MIN_PASSWORD_LEN: usize = 12;

/// Integer after `"mark":` (bare or quoted), mirroring AppBackup's
/// typed decode plus its `contentOrNull?.toIntOrNull()` salvage path.
fn mark_version(text: &str, mark: &str) -> Option<i64> {
    let needle = format!("\"{mark}\"");
    let at = text.find(&needle)? + needle.len();
    let rest = text[at..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse().ok()
}

/// Which restore route a picked file takes (SettingsScreen order:
/// encrypted -> password dialog; else AppBackup; else settings-only;
/// else invalid). Parse success itself stays with the JSON layer;
/// `fallbackRoute` is where Kotlin goes when that parse fails.
/// AppBackup requires version > 0; SettingsBackup only requires the
/// mark key + a `settings` body (version value unchecked: quirk kept).
pub fn backup_envelope_decision(text: &str) -> String {
    let encrypted = text.contains(&format!("\"{ENCRYPTED_BACKUP_MARK}\""));
    let app_version = mark_version(text, APP_BACKUP_MARK);
    let settings_mark = text.contains(&format!("\"{SETTINGS_BACKUP_MARK}\""));
    let has_settings = text.contains("\"settings\"");
    let (route, fallback) = if encrypted {
        ("encrypted_password", "invalid")
    } else if app_version.map(|v| v > 0).unwrap_or(false) {
        (
            "app_backup",
            if settings_mark && has_settings {
                "settings_only"
            } else {
                "invalid"
            },
        )
    } else if settings_mark && has_settings {
        ("settings_only", "invalid")
    } else {
        ("invalid", "invalid")
    };
    kv_out(&[
        ("route", route.into()),
        ("fallbackRoute", fallback.into()),
        (
            "appVersion",
            app_version.map(|v| v.to_string()).unwrap_or_default(),
        ),
        ("encrypted", (encrypted as u8).to_string()),
        ("settingsMark", (settings_mark as u8).to_string()),
        ("hasSettings", (has_settings as u8).to_string()),
        // Plaintext app/settings backups still restore (old files),
        // but only through the sanitizer below.
        (
            "plaintext",
            ((!encrypted && route != "invalid") as u8).to_string(),
        ),
    ])
}

/// Export-side scrub plan. AppBackup.export: Geph subs+profiles out,
/// `socksPassword=""`, whole `ai` reset, `activeId` only if non-null.
/// SettingsBackup.export: `socksPassword=""`, `torOwnBridges=""`,
/// `ai.sealedKeys` emptied (other AI fields kept).
/// Input kv: kind=app|settings, hasActiveId=0/1.
pub fn backup_export_scrub_plan(input: &str) -> String {
    let m = parse_kv(input);
    let app = get(&m, "kind") != "settings";
    kv_out(&[
        ("kind", if app { "app" } else { "settings" }.into()),
        (
            "mark",
            if app {
                APP_BACKUP_MARK
            } else {
                SETTINGS_BACKUP_MARK
            }
            .into(),
        ),
        ("version", BACKUP_VERSION.to_string()),
        (
            "fileName",
            if app {
                "zedsecure-backup.json"
            } else {
                "zedsecure-settings.json"
            }
            .into(),
        ),
        ("clearSocksPassword", "1".into()),
        ("clearTorOwnBridges", if app { "0" } else { "1" }.into()),
        ("resetAi", if app { "1" } else { "0" }.into()),
        ("clearAiSealedKeys", if app { "0" } else { "1" }.into()),
        ("excludeGeph", if app { "1" } else { "0" }.into()),
        (
            "includeActiveId",
            if app && flag(&m, "hasActiveId") {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
        // App backup export is always wrapped by BackupCrypto in UI.
        ("requiresEncryption", if app { "1" } else { "0" }.into()),
        ("minPasswordLength", BACKUP_MIN_PASSWORD_LEN.to_string()),
    ])
}

/// Password gate only (length in chars, as Kotlin `password.length`
/// / `CharArray.size` count UTF-16 units; astral chars count 2 there,
/// 1 here — caller passes the Kotlin length, never the password).
pub fn backup_password_decision(input: &str) -> String {
    let m = parse_kv(input);
    let len: i64 = get(&m, "passwordLength").parse().unwrap_or(0);
    kv_out(&[
        (
            "accepted",
            (len >= BACKUP_MIN_PASSWORD_LEN as i64)
                .then_some("1")
                .unwrap_or("0")
                .into(),
        ),
        ("minPasswordLength", BACKUP_MIN_PASSWORD_LEN.to_string()),
    ])
}

const ENUM_FIELDS: &[(&str, &[&str], &str)] = &[
    ("themeMode", &["System", "Light", "Dark"], "System"),
    (
        "colorStyle",
        &[
            "ZedSecure",
            "TonalSpot",
            "Vibrant",
            "Expressive",
            "Rainbow",
            "FruitSalad",
            "Fidelity",
            "Neutral",
            "Monochrome",
        ],
        "ZedSecure",
    ),
    ("colorContrast", &["Standard", "Medium", "High"], "Standard"),
    // appDesign handled separately: always Noir on restore.
    (
        "screenTransition",
        &[
            "Fade", "Slide", "Push", "Depth", "Elastic", "Curtain", "Flip",
        ],
        "Push",
    ),
    (
        "language",
        &[
            "System", "English", "Persian", "Chinese", "Russian", "Spanish",
        ],
        "System",
    ),
    (
        "routingMode",
        &["Global", "BypassLan", "BypassIran", "BypassLanAndIran"],
        "BypassLan",
    ),
    (
        "domainStrategy",
        &["AsIs", "IpIfNonMatch", "IpOnDemand"],
        "AsIs",
    ),
    (
        "logLevel",
        &["Debug", "Info", "Warning", "Error", "None"],
        "Warning",
    ),
    ("renderingMode", &["Auto", "Gpu", "Software"], "Auto"),
    ("runMode", &["Vpn", "ProxyOnly", "SystemProxy"], "Vpn"),
    (
        "hevTunLogLevel",
        &["Error", "Warn", "Info", "Debug"],
        "Warn",
    ),
    (
        "vpnBypassLan",
        &["FollowConfig", "Bypass", "NotBypass"],
        "FollowConfig",
    ),
    (
        "outboundDomainResolve",
        &["DoNotResolve", "ResolveAndAddToHosts", "ResolveAndReplace"],
        "ResolveAndAddToHosts",
    ),
    ("muxXudpQuic", &["Reject", "Allow", "Skip"], "Reject"),
    ("singBoxMuxProtocol", &["H2Mux", "SMux", "YaMux"], "H2Mux"),
    (
        "singBoxTunStack",
        &["Auto", "System", "GVisor", "Mixed"],
        "Auto",
    ),
    (
        "fragmentPackets",
        &["TlsHello", "OneOne", "OneTwo", "OneThree", "OneFive"],
        "TlsHello",
    ),
    (
        "geoFilesSource",
        &["FDeghy", "Loyalsoldier", "Runetfreedom"],
        "FDeghy",
    ),
];

/// Sanitize imported settings kv (from either backup kind, any age).
/// Secrets are cleared unconditionally — an old plaintext backup must
/// never resurrect them. Unknown keys pass through (Kotlin JSON uses
/// ignoreUnknownKeys+coerceInputValues); known enums fall back to the
/// AppSettings default when corrupt; Noir and lanShareAuth are forced
/// (SettingsRepository.read / SettingsBackup.read).
pub fn imported_settings_sanitize(input: &str) -> String {
    let mut m = parse_kv(input);
    for secret in [
        "socksPassword",
        "torOwnBridges",
        "aiSealedKeys",
        "ai_settings",
        "sealedKeys",
    ] {
        m.insert(secret.into(), String::new());
    }
    m.insert("appDesign".into(), "Noir".into());
    m.insert("lanShareAuth".into(), "1".into());
    for (key, allowed, default) in ENUM_FIELDS {
        if let Some(v) = m.get(*key) {
            if !allowed.contains(&v.as_str()) {
                m.insert(key.to_string(), default.to_string());
            }
        }
    }
    if let Some(v) = m.get("uiScale").cloned() {
        m.insert(
            "uiScale".into(),
            format_float(ui_scale_clamp(parse_float(&v))),
        );
    }
    if let Some(v) = m.get("autoSelectExcludedCountries").cloned() {
        m.insert(
            "autoSelectExcludedCountries".into(),
            excluded_countries_parse(&v).join(","),
        );
    }
    m.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_float(s: &str) -> f32 {
    match s.trim() {
        "NaN" => f32::NAN,
        "Infinity" | "+Infinity" => f32::INFINITY,
        "-Infinity" => f32::NEG_INFINITY,
        other => other.parse().unwrap_or(f32::NAN),
    }
}

fn format_float(v: f32) -> String {
    if v == v.trunc() && v.is_finite() {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
}

/// UiScale.clamp: NaN -> 1.0, else coerce into 0.5..=2.0.
pub fn ui_scale_clamp(value: f32) -> f32 {
    if value.is_nan() {
        1.0
    } else {
        value.clamp(0.5, 2.0)
    }
}

/// SettingsRepository read: split ',', trim, uppercase, keep len==2
/// (Kotlin `length` is UTF-16 units; country codes are ASCII here).
pub fn excluded_countries_parse(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_uppercase())
        .filter(|s| s.chars().count() == 2)
        .collect()
}

// ---------- QR (AmneziaQr + scan routing) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmneziaQrChunk {
    pub total: u8,
    pub index: u8,
    pub data: Vec<u8>,
}

/// AmneziaQr.chunk: urlsafe-base64 (standard alphabet tolerated),
/// header magic 1984 BE16, total/index bytes, BE32 length.
pub fn amnezia_qr_chunk(text: &str) -> Option<AmneziaQrChunk> {
    let normalized: String = text
        .trim()
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    let raw = base64_decode_strict(normalized.trim_end_matches('='))?;
    if raw.len() < 8 {
        return None;
    }
    let magic = ((raw[0] as u16) << 8) | raw[1] as u16;
    if magic != 1984 {
        return None;
    }
    let total = raw[2];
    let index = raw[3];
    let length = i32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if total == 0 || index >= total {
        return None;
    }
    if length < 0 || 8usize.checked_add(length as usize)? > raw.len() {
        return None;
    }
    Some(AmneziaQrChunk {
        total,
        index,
        data: raw[8..8 + length as usize].to_vec(),
    })
}

/// AmneziaQr.Assembler: a chunk with a different total resets the set;
/// same index overwrites; complete set re-encodes urlsafe-nopad.
#[derive(Debug, Default)]
pub struct AmneziaQrAssembler {
    frames: BTreeMap<u8, Vec<u8>>,
    total: u8,
}

impl AmneziaQrAssembler {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn received(&self) -> usize {
        self.frames.len()
    }
    pub fn expected(&self) -> u8 {
        self.total
    }
    pub fn reset(&mut self) {
        self.frames.clear();
        self.total = 0;
    }
    pub fn offer(&mut self, text: &str) -> Option<String> {
        let chunk = amnezia_qr_chunk(text)?;
        if chunk.total != self.total {
            self.frames.clear();
            self.total = chunk.total;
        }
        self.frames.insert(chunk.index, chunk.data);
        if self.frames.len() < self.total as usize {
            return None;
        }
        let mut body = Vec::new();
        for i in 0..self.total {
            body.extend_from_slice(self.frames.get(&i)?);
        }
        Some(base64_url_encode_nopad(&body))
    }
}

/// Scan routing (QrScanActivity + ServersScreen.importScanned):
/// Amnezia chunk -> assembler (progress until complete, then the
/// assembled text goes to importPasted); anything else -> importPasted
/// verbatim. Empty scan text still routes to importPasted in Kotlin
/// (which then errors "empty"); kept exact.
pub fn qr_payload_decision(text: &str) -> String {
    match amnezia_qr_chunk(text) {
        Some(c) => kv_out(&[
            ("route", "amnezia_chunk".into()),
            ("total", c.total.to_string()),
            ("index", c.index.to_string()),
        ]),
        None => kv_out(&[("route", "import_pasted".into())]),
    }
}

// ---------- backup restore merge (ConfigRepository.restoreBackup) ----------

/// Round-trip merge plan. Input records:
///   activeId=<id>            activeExists=0/1
///   existingSub=<id>\t<url>\t<kind>
///   existingProfile=<id>\t<hasPayload 0/1>\t<payload...>
///   incomingSub=<id>\t<url>\t<kind>
///   incomingProfile=<id>\t<subscriptionId>\t<locked>\t<isGeph>\t<hasPayload>\t<payload...>
/// Geph never restores (sealed secret is not in the backup). A sub
/// whose id or non-empty trimmed url already exists marks its id a
/// "present feed": its profiles are skipped (the live feed owns
/// them). Profile dedupe: same id, or same payload unless locked.
/// Orphan subscriptionId (not present after merge) is cleared.
/// Active is adopted only if currently missing and now resolvable.
pub fn restore_backup_plan(input: &str) -> String {
    let m = parse_kv(input);
    let mut sub_ids: HashSet<String> = HashSet::new();
    let mut sub_urls: HashSet<String> = HashSet::new();
    for r in records(input, "existingSub") {
        if let Some(id) = r.first() {
            sub_ids.insert(id.clone());
        }
        if let Some(url) = r.get(1) {
            let url = url.trim();
            if !url.is_empty() {
                sub_urls.insert(url.to_string());
            }
        }
    }
    let mut present_feeds: Vec<String> = Vec::new();
    let mut added_subs: Vec<String> = Vec::new();
    for r in records(input, "incomingSub") {
        let id = r.first().cloned().unwrap_or_default();
        let url = r.get(1).map(|s| s.trim().to_string()).unwrap_or_default();
        let is_geph = r.get(2).map(|s| s == "geph").unwrap_or(false);
        if is_geph {
            continue;
        }
        if sub_ids.contains(&id) {
            if !url.is_empty() {
                present_feeds.push(id);
            }
        } else if !url.is_empty() && sub_urls.contains(&url) {
            present_feeds.push(id);
        } else {
            added_subs.push(id.clone());
            sub_ids.insert(id);
            if !url.is_empty() {
                sub_urls.insert(url);
            }
        }
    }
    let present: HashSet<&str> = present_feeds.iter().map(|s| s.as_str()).collect();
    let mut ids: HashSet<String> = HashSet::new();
    let mut payloads: HashSet<String> = HashSet::new();
    for r in records(input, "existingProfile") {
        if let Some(id) = r.first() {
            ids.insert(id.clone());
        }
        if r.get(1).map(|s| s == "1").unwrap_or(false) {
            payloads.insert(r.get(2..).map(|f| f.join("\t")).unwrap_or_default());
        }
    }
    let mut added_profiles: Vec<(String, String)> = Vec::new();
    for r in records(input, "incomingProfile") {
        let id = r.first().cloned().unwrap_or_default();
        let sub_id = r.get(1).cloned().unwrap_or_default();
        let locked = r.get(2).map(|s| s == "1").unwrap_or(false);
        let is_geph = r.get(3).map(|s| s == "1").unwrap_or(false);
        let has_payload = r.get(4).map(|s| s == "1").unwrap_or(false);
        let payload = r.get(5..).map(|f| f.join("\t")).unwrap_or_default();
        if is_geph || present.contains(sub_id.as_str()) || ids.contains(&id) {
            continue;
        }
        if has_payload && !locked && payloads.contains(&payload) {
            continue;
        }
        let effective_sub = if sub_id.is_empty() || sub_ids.contains(&sub_id) {
            sub_id
        } else {
            String::new()
        };
        added_profiles.push((id.clone(), effective_sub));
        ids.insert(id);
        if has_payload {
            payloads.insert(payload);
        }
    }
    let active_id = get(&m, "activeId");
    let set_active =
        if !active_id.is_empty() && !flag(&m, "activeExists") && ids.contains(active_id) {
            active_id.to_string()
        } else {
            String::new()
        };
    let mut out = vec![
        format!("addedSubscriptions={}", added_subs.len()),
        format!("addedServers={}", added_profiles.len()),
    ];
    for id in &added_subs {
        out.push(format!("addSub={id}"));
    }
    for feed in &present_feeds {
        out.push(format!("presentFeed={feed}"));
    }
    for (id, sub) in &added_profiles {
        out.push(format!("addProfile={id}\t{sub}"));
    }
    out.push(format!("setActive={set_active}"));
    out.join("\n")
}

// ---------- imported payload classification ----------

fn is_format_char(c: char) -> bool {
    // Unicode category Cf (Kotlin CharCategory.FORMAT), common ranges.
    matches!(c,
        '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
        | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{13438}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}

pub fn without_format_chars(text: &str) -> String {
    text.chars().filter(|c| !is_format_char(*c)).collect()
}

/// ConfigRepository.subscriptionUrlIn: format chars stripped, single
/// token, https only (plain http never fetched). Quirk kept: a bare
/// "https://" passes here; the fetch layer fails it later.
pub fn subscription_url_in(text: &str) -> Option<String> {
    let t = without_format_chars(text);
    let t = t.trim();
    if t.is_empty() || t.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    if starts_ci(t, "https://") {
        Some(t.to_string())
    } else {
        None
    }
}

/// ConfigRepository.soleUrlIn: exactly one distinct http(s) URL in
/// the text (trailing punctuation trimmed, length > "https://").
pub fn sole_url_in(text: &str) -> Option<String> {
    let cleaned = without_format_chars(text);
    // ASCII case-insensitive search on the original bytes: a
    // to_lowercase() copy can change byte lengths (e.g. İ) and skew
    // indices into `cleaned`.
    let bytes = cleaned.as_bytes();
    let find_ci = |from: usize, needle: &[u8]| -> Option<usize> {
        if from >= bytes.len() || bytes.len() - from < needle.len() {
            return None;
        }
        (from..=bytes.len() - needle.len())
            .find(|&i| bytes[i..i + needle.len()].eq_ignore_ascii_case(needle))
    };
    let mut found: Vec<String> = Vec::new();
    let mut from = 0usize;
    while from < cleaned.len() {
        let next_http = find_ci(from, b"http://");
        let next_https = find_ci(from, b"https://");
        let start = match (next_http, next_https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        let mut end = start;
        for (i, c) in cleaned[start..].char_indices() {
            if c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '«' | '»') {
                break;
            }
            end = start + i + c.len_utf8();
        }
        let url = cleaned[start..end]
            .trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}', '،', '؛'])
            .to_string();
        if url.chars().count() > "https://".len() && !found.contains(&url) {
            found.push(url);
        }
        from = end.max(start + 1);
    }
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

fn is_amnezia_json(t: &str) -> bool {
    t.starts_with('{')
        && (t.contains("\"containers\"")
            || t.contains("\"api_key\"")
            || t.contains("\"auth_data\"")
            || t.contains("\"api_config\"")
            || (t.contains("\"hostName\"")
                && t.contains("\"userName\"")
                && t.contains("\"password\"")))
}

fn looks_like_base64(t: &str) -> bool {
    t.len() >= 8
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '='))
}

fn is_amnezia_blob(t: &str) -> bool {
    if starts_ci(t, "vpn://") || is_amnezia_json(t) || !looks_like_base64(t) {
        return false;
    }
    // Kotlin also zlib-inflates; plain-base64 JSON is the decidable
    // subset here. Compressed blobs classify as base64_body and the
    // Kotlin fallback keeps owning them until equality is proven.
    match base64_decode_strict(t).and_then(|b| String::from_utf8(b).ok()) {
        Some(decoded) => is_amnezia_json(decoded.trim()) || decoded.contains("Servers/serversList"),
        None => false,
    }
}

fn looks_like_wireguard_conf(t: &str) -> bool {
    let (mut iface, mut peer) = (false, false);
    for line in t.lines() {
        match line.trim().trim_matches('\u{feff}').to_lowercase().as_str() {
            "[interface]" => iface = true,
            "[peer]" => peer = true,
            _ => {}
        }
    }
    iface && peer
}

fn looks_like_clash(t: &str) -> bool {
    let body = t.strip_prefix('\u{feff}').unwrap_or(t);
    let head = body.trim_start();
    if head.starts_with('{') || head.starts_with('[') {
        return false;
    }
    // Regex (?m)^(proxies|Proxy)[ \t]*: plus no supported-link line
    // (link check stays with brain.rs supported_link on wiring).
    body.lines().any(|line| {
        let l = line.trim_end_matches([' ', '\t']);
        (l == "proxies:" || l == "Proxy:")
            || ((l.starts_with("proxies") || l.starts_with("Proxy"))
                && l.trim_start_matches("proxies")
                    .trim_start_matches("Proxy")
                    .trim_start_matches([' ', '\t'])
                    .starts_with(':'))
    })
}

/// importText route order (ConfigRepository.importText), as a pure
/// classifier. `ovpn`/`links` need the existing brain parsers, so
/// those routes are reported as candidates for the caller to confirm
/// with `ovpn_looks_like` / `subscription_links` before committing —
/// exactly the fallback discipline Kotlin uses today.
pub fn classify_import_payload(text: &str) -> String {
    let t = text.trim();
    let route = if t.is_empty() {
        "error_empty"
    } else if t.lines().map(|l| l.trim()).any(|l| starts_ci(l, "ssh://")) {
        "ssh_lines"
    } else if starts_ci(t, "zedsecure://") {
        "zed_link"
    } else if starts_ci(t, "snispoof://") {
        "snispoof_link"
    } else if starts_ci(t, "ssd://") {
        "ssd_subscription"
    } else if starts_ci(t, "vpn://") || is_amnezia_json(t) || is_amnezia_blob(t) {
        "amnezia"
    } else if looks_like_wireguard_conf(t) {
        "wireguard_conf"
    } else if looks_like_clash(t) {
        "clash_yaml"
    } else if t.starts_with('{') || t.starts_with('[') {
        "json_body"
    } else if looks_like_base64(t)
        && base64_decode_strict(t)
            .and_then(|b| String::from_utf8(b).ok())
            .map(|d| !d.trim().is_empty())
            .unwrap_or(false)
    {
        "base64_body"
    } else {
        "links_or_ovpn_candidate"
    };
    kv_out(&[("route", route.into())])
}

/// importPasted decision: sole https token first; else importText;
/// if that added nothing and found no duplicates, a sole embedded
/// URL is tried as a subscription (not kept if unreachable).
/// Input kv: text is raw (separate arg via dispatch), plus
/// importCount/importDuplicates from the attempted importText.
pub fn import_pasted_decision(text: &str, import_count: i64, import_duplicates: i64) -> String {
    if let Some(url) = subscription_url_in(text) {
        return kv_out(&[
            ("route", "subscription_url".into()),
            ("url", url),
            ("keepIfUnreachable", "1".into()),
        ]);
    }
    if import_count > 0 || import_duplicates > 0 {
        return kv_out(&[("route", "import_text_result".into())]);
    }
    match sole_url_in(text) {
        Some(url) => kv_out(&[
            ("route", "subscription_url".into()),
            ("url", url),
            ("keepIfUnreachable", "0".into()),
        ]),
        None => kv_out(&[("route", "import_text_result".into())]),
    }
}

/// Bodies tried by importText, in order: decoded-base64 body first
/// (if non-empty), then the trimmed text, de-duplicated. Sing-box
/// JSON is tried over all bodies, then custom JSON, then links.
pub fn import_bodies_plan(input: &str) -> String {
    let m = parse_kv(input);
    let trimmed = get(&m, "trimmed");
    let decoded = get(&m, "decoded").trim();
    let mut bodies: Vec<&str> = Vec::new();
    if !decoded.is_empty() {
        bodies.push(decoded);
    }
    if !bodies.contains(&trimmed) {
        bodies.push(trimmed);
    }
    let mut out = vec![format!("count={}", bodies.len())];
    for (i, b) in bodies.iter().enumerate() {
        out.push(format!("body{i}={b}"));
    }
    out.push("order=singbox_json,custom_json,links".into());
    out.join("\n")
}

/// Placement after a link import: manual imports prepend, feed
/// imports append; active adopts the first profile only if unset.
pub fn import_placement_decision(input: &str) -> String {
    let m = parse_kv(input);
    let manual = get(&m, "subscriptionId").is_empty();
    kv_out(&[
        (
            "placement",
            if manual {
                "fresh_before_current"
            } else {
                "current_before_fresh"
            }
            .into(),
        ),
        (
            "adoptActiveIfUnset",
            if get(&m, "activeId").is_empty() {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
    ])
}

/// presetFor: staging:/extra: prefixes strip (in that order) before
/// the subscription lookup; empty preset means no rewrite.
pub fn preset_subscription_id(subscription_id: &str) -> String {
    subscription_id
        .strip_prefix("staging:")
        .unwrap_or(subscription_id)
        .strip_prefix("extra:")
        .unwrap_or_else(|| {
            subscription_id
                .strip_prefix("staging:")
                .unwrap_or(subscription_id)
        })
        .to_string()
}

/// Archive import order: WireGuard confs are converted and imported
/// last as one batch; everything else runs in reverse entry order.
/// Records: entry=<name>\t<isOvpn>\t<looksWg>\t<looksOvpn>
pub fn archive_import_plan(input: &str) -> String {
    let entries = records(input, "entry");
    let mut out = Vec::new();
    let mut wg: Vec<String> = Vec::new();
    for r in entries.iter().rev() {
        let name = r.first().cloned().unwrap_or_default();
        let is_ovpn = r.get(1).map(|s| s == "1").unwrap_or(false);
        let looks_wg = r.get(2).map(|s| s == "1").unwrap_or(false);
        let looks_ovpn = r.get(3).map(|s| s == "1").unwrap_or(false);
        if !is_ovpn && looks_wg {
            wg.push(name);
        } else if is_ovpn || looks_ovpn {
            out.push(format!("step=ovpn\t{name}"));
        } else {
            out.push(format!("step=import_text\t{name}"));
        }
    }
    // Kotlin collects wg in forward order, imports as one batch last.
    wg.reverse();
    if !wg.is_empty() {
        out.push(format!("step=wireguard_batch\t{}", wg.join(",")));
    }
    if out.is_empty() {
        out.push("step=none".into());
    }
    out.join("\n")
}

/// DeepLinkPreview decisions that are pure text: subscription host
/// detail and the insecure-certificate warning regex
/// `(?i)(allowInsecure|allow_insecure|insecure|skip-cert-verify)[=:][ ]*(1|true)`.
pub fn deep_link_preview_decision(input: &str) -> String {
    let m = parse_kv(input);
    let text = get(&m, "text");
    let detail = if get(&m, "kind") == "subscription" {
        let after = text.split_once("://").map(|(_, r)| r).unwrap_or(text);
        let host = after
            .split('/')
            .next()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("");
        host.rsplit('@').next().unwrap_or("").to_string()
    } else {
        text.split("://").next().unwrap_or("").to_uppercase()
    };
    let lower = text.to_lowercase();
    let insecure = [
        "allowinsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
    ]
    .iter()
    .any(|key| {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(key) {
            let rest = &lower[from + pos + key.len()..];
            let rest = rest.strip_prefix(['=', ':']).unwrap_or("");
            let rest = rest.trim_start_matches(' ');
            if rest.starts_with('1') || rest.starts_with("true") {
                return true;
            }
            from += pos + key.len();
        }
        false
    });
    kv_out(&[
        ("detail", detail),
        ("insecure", (insecure as u8).to_string()),
    ])
}

// ---------- subscription headers / fields / update decisions ----------

fn parse_header_number(s: &str) -> Option<i64> {
    // Kotlin: toDoubleOrNull, finite-ish guard NaN/>=0/<Long.MAX, toLong.
    let v: f64 = s.trim().parse().ok()?;
    if v.is_nan() || v < 0.0 || v >= i64::MAX as f64 {
        return None;
    }
    Some(v as i64)
}

/// SubscriptionHeaders.parseUserInfo: `upload=..; download=..; total=..;
/// expire=..` (`,` also separates). total/expire must be > 0; expire
/// is seconds unless already >= 1e11 (then taken as millis).
pub fn subscription_userinfo_parse(value: &str) -> String {
    let mut fields: BTreeMap<String, i64> = BTreeMap::new();
    for part in value.split([';', ',']) {
        let Some(eq) = part.find('=') else { continue };
        if eq == 0 {
            continue;
        }
        let key = part[..eq].trim().to_lowercase();
        if let Some(n) = parse_header_number(&part[eq + 1..]) {
            fields.insert(key, n);
        }
    }
    let total = fields.get("total").copied().filter(|v| *v > 0);
    let expire = fields.get("expire").copied().filter(|v| *v > 0).map(|s| {
        if s >= 100_000_000_000 {
            s
        } else {
            s.saturating_mul(1000)
        }
    });
    let fmt = |v: Option<i64>| v.map(|n| n.to_string()).unwrap_or_default();
    kv_out(&[
        ("upload", fmt(fields.get("upload").copied())),
        ("download", fmt(fields.get("download").copied())),
        ("total", fmt(total)),
        ("expireAt", fmt(expire)),
    ])
}

/// SubscriptionHeaders.decodeTitle: `base64:` prefix, else latin-1
/// mojibake repair, whitespace collapsed, capped at 60 chars.
pub fn subscription_title_decode(value: &str) -> Option<String> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    let decoded = if starts_ci(raw, "base64:") {
        let payload = raw["base64:".len()..].trim();
        let bytes = base64_decode_strict(payload)?;
        String::from_utf8(bytes).ok()?
    } else if raw.chars().all(|c| (c as u32) < 256) && raw.chars().any(|c| (c as u32) >= 128) {
        let bytes: Vec<u8> = raw.chars().map(|c| c as u8).collect();
        match String::from_utf8(bytes) {
            Ok(s) if !s.contains('\u{fffd}') => s,
            _ => raw.to_string(),
        }
    } else {
        raw.to_string()
    };
    let collapsed = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    let capped = take_chars(&collapsed, 60);
    if capped.is_empty() {
        None
    } else {
        Some(capped)
    }
}

fn http_url_or_null(value: &str) -> Option<String> {
    let v = value.trim();
    if (starts_ci(v, "https://") || starts_ci(v, "http://"))
        && v.len() > "https://".len()
        && !v.chars().any(|c| c.is_whitespace())
    {
        Some(v.to_string())
    } else {
        None
    }
}

/// SubscriptionHeaders.parse. Input: header=<name>\t<value> records
/// (names matched trimmed+lowercased, last wins as in Kotlin map).
pub fn subscription_headers_parse(input: &str) -> String {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for r in records(input, "header") {
        if let (Some(k), Some(v)) = (r.first(), r.get(1)) {
            // 3.4.36 wire: values ride base64 (b64:) so tabs or
            // newlines in a header value cannot break framing.
            let value = match v.strip_prefix("b64:") {
                Some(enc) => base64_decode_strict(enc)
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default(),
                None => v.clone(),
            };
            by_name.insert(k.trim().to_lowercase(), value);
        }
    }
    let info = by_name
        .get("subscription-userinfo")
        .map(|v| parse_kv(&subscription_userinfo_parse(v)))
        .unwrap_or_default();
    let title = by_name
        .get("profile-title")
        .and_then(|v| subscription_title_decode(v));
    let interval = by_name.get("profile-update-interval").and_then(|v| {
        let n: f64 = v.trim().parse().ok()?;
        let n = n as i64;
        if n > 0 { Some(n.min(168)) } else { None }
    });
    let support = by_name.get("support-url").and_then(|v| http_url_or_null(v));
    let web = by_name
        .get("profile-web-page-url")
        .and_then(|v| http_url_or_null(v));
    let is_empty = ["upload", "download", "total", "expireAt"]
        .iter()
        .all(|k| get(&info, k).is_empty())
        && title.is_none()
        && interval.is_none()
        && support.is_none()
        && web.is_none();
    kv_out(&[
        ("upload", get(&info, "upload").into()),
        ("download", get(&info, "download").into()),
        ("total", get(&info, "total").into()),
        ("expireAt", get(&info, "expireAt").into()),
        ("title", title.unwrap_or_default()),
        (
            "updateIntervalHours",
            interval.map(|n| n.to_string()).unwrap_or_default(),
        ),
        ("supportUrl", support.unwrap_or_default()),
        ("webPageUrl", web.unwrap_or_default()),
        ("isEmpty", (is_empty as u8).to_string()),
    ])
}

/// Subscription.withMeta: title renames only an unnamed feed (blank
/// name or the url.take(40) placeholder); usage fields overwrite
/// wholesale (absent header clears the stored value: quirk kept).
pub fn subscription_with_meta_decision(input: &str) -> String {
    let m = parse_kv(input);
    let name = get(&m, "name");
    let url = get(&m, "url");
    let title = get(&m, "title");
    let unnamed = name.trim().is_empty() || name == take_chars(url, 40);
    kv_out(&[
        (
            "name",
            if unnamed && !title.is_empty() {
                title.into()
            } else {
                name.into()
            },
        ),
        ("upload", get(&m, "upload").into()),
        ("download", get(&m, "download").into()),
        ("total", get(&m, "total").into()),
        ("expireAt", get(&m, "expireAt").into()),
        ("title", title.into()),
        ("updateIntervalHours", get(&m, "updateIntervalHours").into()),
        ("supportUrl", get(&m, "supportUrl").into()),
        ("webPageUrl", get(&m, "webPageUrl").into()),
    ])
}

/// addSubscription / addGroup field normalization.
pub fn subscription_add_fields(input: &str) -> String {
    let m = parse_kv(input);
    if flag(&m, "group") {
        let name = get(&m, "name").trim();
        return kv_out(&[
            ("name", if name.is_empty() { "Group" } else { name }.into()),
            ("url", String::new()),
            ("userAgent", String::new()),
        ]);
    }
    let name = get(&m, "name");
    let url = get(&m, "url");
    let ua = get(&m, "userAgent").trim();
    kv_out(&[
        (
            "name",
            if name.trim().is_empty() {
                take_chars(url, 40)
            } else {
                name.into()
            },
        ),
        ("url", url.trim().into()),
        ("userAgent", ua.into()),
    ])
}

/// editSubscription / renameSubscription: blank rename is a no-op;
/// edit keeps old name if blank, never rewrites a Geph placeholder
/// url, blank UA clears, absent preset keeps the stored preset.
pub fn subscription_edit_fields(input: &str) -> String {
    let m = parse_kv(input);
    let new_name = get(&m, "newName").trim();
    let ua = get(&m, "userAgent").trim();
    let new_url = get(&m, "newUrl").trim();
    kv_out(&[
        (
            "name",
            if new_name.is_empty() {
                get(&m, "name").into()
            } else {
                new_name.into()
            },
        ),
        (
            "url",
            if flag(&m, "isGeph") || new_url.is_empty() {
                get(&m, "url").into()
            } else {
                new_url.into()
            },
        ),
        ("userAgent", ua.into()),
        (
            "preset",
            if flag(&m, "hasPreset") {
                get(&m, "preset").into()
            } else {
                get(&m, "oldPreset").into()
            },
        ),
        (
            "renameAccepted",
            if new_name.is_empty() { "0" } else { "1" }.into(),
        ),
    ])
}

/// Existing-subscription match on import: url equals ignore-case
/// (no trim: quirk kept). Records: sub=<id>\t<url>
pub fn subscription_existing_match(input: &str) -> String {
    let m = parse_kv(input);
    let url = get(&m, "url");
    let hit = records(input, "sub")
        .into_iter()
        .find(|r| {
            r.get(1)
                .map(|u| u.eq_ignore_ascii_case(url))
                .unwrap_or(false)
        })
        .and_then(|r| r.into_iter().next())
        .unwrap_or_default();
    kv_out(&[("existingId", hit)])
}

/// updateSubscription precheck (fetch itself stays Kotlin):
/// unknown -> error; Geph -> reinstall pin, never fetch; blank url
/// -> 0 (group); non-https -> fail closed; else fetch.
pub fn subscription_update_precheck(input: &str) -> String {
    let m = parse_kv(input);
    let action = if !flag(&m, "exists") {
        "error_unknown_subscription"
    } else if flag(&m, "isGeph") {
        "geph_reinstall"
    } else if get(&m, "url").trim().is_empty() {
        "noop_zero"
    } else if !starts_ci(get(&m, "url"), "https://") {
        "error_https_required"
    } else {
        "fetch"
    };
    kv_out(&[("action", action.into())])
}

pub const SING_BOX_UA: &str = "SFA (sing-box 1.14.4; language en_US)";
pub const SING_BOX_UA_VERSIONED: &str = "SFA/1.14.4 (612; sing-box 1.14.4; language en_US)";
pub const LEGACY_SING_BOX_UA: &str = "SFA/1.14.4 (sing-box 1.14.4)";
pub const V2RAYNG_UA_PREFIX: &str = "v2rayNG/";

/// resolveUa: trimmed custom UA, legacy sing-box UA upgraded,
/// else the v2rayNG default (version passed in, never hardcoded).
pub fn resolve_user_agent(input: &str) -> String {
    let m = parse_kv(input);
    let custom = get(&m, "userAgent").trim();
    let ua = if custom.is_empty() {
        get(&m, "defaultUa").to_string()
    } else if custom == LEGACY_SING_BOX_UA {
        SING_BOX_UA.to_string()
    } else {
        custom.to_string()
    };
    kv_out(&[("userAgent", ua)])
}

/// Fallback UA ladder when the first body imports 0 servers:
/// alt/default swap, then both sing-box UAs, primary excluded,
/// duplicate bodies skipped by the caller (seenBodies).
pub fn subscription_fallback_user_agents(input: &str) -> String {
    let m = parse_kv(input);
    let primary = get(&m, "primaryUa");
    let first = if primary.starts_with(V2RAYNG_UA_PREFIX) {
        get(&m, "altUa")
    } else {
        get(&m, "defaultUa")
    };
    let mut ladder: Vec<String> = Vec::new();
    for ua in [first, SING_BOX_UA, SING_BOX_UA_VERSIONED] {
        if ua != primary {
            ladder.push(ua.to_string());
        }
    }
    let mut out = vec![format!("count={}", ladder.len())];
    for (i, ua) in ladder.iter().enumerate() {
        out.push(format!("ua{i}={ua}"));
    }
    out.push(format!(
        "addMissingProtocols={}",
        primary.starts_with(V2RAYNG_UA_PREFIX) as u8
    ));
    out.join("\n")
}

/// updateAllSubscriptions candidates: enabled and not Geph.
/// (Due-ness is schedule: stays Kotlin.)
/// Records: sub=<id>\t<enabled>\t<kind>
pub fn subscription_update_all_candidates(input: &str) -> String {
    let ids: Vec<String> = records(input, "sub")
        .into_iter()
        .filter(|r| {
            r.get(1).map(|s| s == "1").unwrap_or(false)
                && r.get(2).map(|s| s != "geph").unwrap_or(true)
        })
        .filter_map(|r| r.into_iter().next())
        .collect();
    let mut out = vec![format!("count={}", ids.len())];
    for id in ids {
        out.push(format!("id={id}"));
    }
    out.join("\n")
}

/// SubscriptionAutoUpdate.afterUpdateOf + startTest/afterTest gates.
/// Input kv mirrors AppSettings fields + runtime flags.
pub fn subscription_after_update_plan(input: &str) -> String {
    let m = parse_kv(input);
    let test = flag(&m, "autoTestAfterUpdate");
    let start_test = test && !flag(&m, "pingRunning") && !flag(&m, "profilesEmpty");
    let remove_invalid = flag(&m, "autoRemoveInvalidAfterTest") && flag(&m, "anyReachable");
    kv_out(&[
        ("test", (test as u8).to_string()),
        ("startTest", (start_test as u8).to_string()),
        ("removeInvalid", (remove_invalid as u8).to_string()),
        ("sort", (flag(&m, "autoSortAfterTest") as u8).to_string()),
        ("concurrency", get(&m, "realPingConcurrency").into()),
        ("delayUrl", get(&m, "delayTestUrl").into()),
        (
            "detectCountry",
            (flag(&m, "detectServerLocation") as u8).to_string(),
        ),
        (
            "runDue",
            (flag(&m, "autoUpdateSubscriptions") as u8).to_string(),
        ),
    ])
}

// ---------- server selection / merge after update ----------

/// reusedIdentities: match fresh to previous by tier keys
/// (link payload, then name|address|port, then name), first previous
/// wins per key, each old id reused once. Records:
///   previous=<id>\t<name>\t<address>\t<port>\t<hasPayload>\t<payload>
///   fresh=<same>
///   taken=<id>   (repeatable)
/// Output: match=<freshId>\t<oldId or empty> per fresh, in order.
/// Caller copies id/addedAt/bytes from old, ping/country fresh-first.
pub fn reused_identities_plan(input: &str) -> String {
    fn keys(r: &[String]) -> Vec<Option<String>> {
        let name = r.get(1).cloned().unwrap_or_default();
        let address = r.get(2).cloned().unwrap_or_default();
        let port = r.get(3).cloned().unwrap_or_default();
        let payload = if r.get(4).map(|s| s == "1").unwrap_or(false) {
            Some(format!(
                "link:{}",
                r.get(5..).map(|f| f.join("\t")).unwrap_or_default()
            ))
        } else {
            None
        };
        vec![
            payload,
            Some(format!("ep:{name}|{address}|{port}")),
            Some(format!("name:{name}")),
        ]
    }
    let previous = records(input, "previous");
    let fresh = records(input, "fresh");
    if previous.is_empty() {
        return fresh
            .iter()
            .map(|r| format!("match={}\t", r.first().cloned().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join("\n");
    }
    let mut by_key: BTreeMap<String, String> = BTreeMap::new();
    for tier in 0..3 {
        for old in &previous {
            if let Some(Some(k)) = keys(old).get(tier) {
                by_key
                    .entry(k.clone())
                    .or_insert_with(|| old.first().cloned().unwrap_or_default());
            }
        }
    }
    let mut taken: HashSet<String> = records(input, "taken")
        .into_iter()
        .filter_map(|r| r.into_iter().next())
        .collect();
    // taken= lines are kv, not tab records; parse_kv keeps the last,
    // so also accept a comma list.
    let m = parse_kv(input);
    for id in get(&m, "takenIds").split(',').filter(|s| !s.is_empty()) {
        taken.insert(id.to_string());
    }
    let mut out = Vec::new();
    for p in &fresh {
        let fresh_id = p.first().cloned().unwrap_or_default();
        let matched = keys(p)
            .into_iter()
            .flatten()
            .filter_map(|k| by_key.get(&k).cloned())
            .find(|old_id| !taken.contains(old_id));
        if let Some(old_id) = &matched {
            taken.insert(old_id.clone());
        }
        out.push(format!("match={fresh_id}\t{}", matched.unwrap_or_default()));
    }
    out.join("\n")
}

/// commitStaged placement: staged profiles replace the old feed
/// members at the position of the first old member (counting only
/// non-staging rows before it), or append when there was none.
/// Records: profile=<id>\t<subscriptionId>; kv subscriptionId, stagingId.
pub fn commit_staged_plan(input: &str) -> String {
    let m = parse_kv(input);
    let sub = get(&m, "subscriptionId");
    let staging = get(&m, "stagingId");
    let profiles = records(input, "profile");
    let placed: Vec<String> = profiles
        .iter()
        .filter(|r| r.get(1).map(|s| s == staging).unwrap_or(false))
        .filter_map(|r| r.first().cloned())
        .collect();
    let rest: Vec<String> = profiles
        .iter()
        .filter(|r| r.get(1).map(|s| s != sub && s != staging).unwrap_or(true))
        .filter_map(|r| r.first().cloned())
        .collect();
    let anchor = profiles
        .iter()
        .position(|r| r.get(1).map(|s| s == sub).unwrap_or(false));
    let at = match anchor {
        None => rest.len(),
        Some(a) => profiles[..a]
            .iter()
            .filter(|r| r.get(1).map(|s| s != staging).unwrap_or(true))
            .count(),
    };
    let mut order: Vec<String> = Vec::new();
    order.extend_from_slice(&rest[..at.min(rest.len())]);
    order.extend(placed.iter().cloned());
    order.extend_from_slice(&rest[at.min(rest.len())..]);
    let mut out = vec![format!("at={at}"), format!("placed={}", placed.len())];
    for id in order {
        out.push(format!("id={id}"));
    }
    out.join("\n")
}

/// Active reselection after a subscription update (the `when` in
/// updateSubscription). Records: fresh=<id>\t<name>.
/// kv: previousActive, activeNow, previousActiveExists,
/// activeNowExists, previousActiveName, firstProfileId.
pub fn active_after_update_decision(input: &str) -> String {
    let m = parse_kv(input);
    let prev = get(&m, "previousActive");
    let now = get(&m, "activeNow");
    let set = if prev.is_empty() {
        String::new()
    } else if flag(&m, "previousActiveExists") {
        if now != prev {
            prev.to_string()
        } else {
            String::new()
        }
    } else if !now.is_empty() && now != prev && flag(&m, "activeNowExists") {
        String::new()
    } else {
        let name = get(&m, "previousActiveName");
        let fresh = records(input, "fresh");
        fresh
            .iter()
            .find(|r| r.get(1).map(|n| n == name).unwrap_or(false))
            .or_else(|| fresh.first())
            .and_then(|r| r.first().cloned())
            .unwrap_or_else(|| get(&m, "firstProfileId").to_string())
    };
    kv_out(&[("setActive", set)])
}

/// sortByTestResults: unlocked first, then best positive ping;
/// untested/failed (null or <= 0) last. Stable for ties.
/// Records: profile=<id>\t<locked>\t<lastPingMs or empty>
pub fn sort_by_test_results_plan(input: &str) -> String {
    let mut rows: Vec<(bool, i64, String)> = records(input, "profile")
        .into_iter()
        .map(|r| {
            let ping: i64 = r
                .get(2)
                .and_then(|s| s.parse().ok())
                .filter(|ms| *ms > 0)
                .unwrap_or(i64::MAX);
            (
                r.get(1).map(|s| s == "1").unwrap_or(false),
                ping,
                r.first().cloned().unwrap_or_default(),
            )
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    rows.iter()
        .map(|r| format!("id={}", r.2))
        .collect::<Vec<_>>()
        .join("\n")
}

/// removeDuplicates keeper choice: locked profiles always kept and
/// never claim a key; otherwise first wins, except the active
/// profile displaces an earlier keeper. Records:
/// profile=<id>\t<identityKey>\t<locked>; kv activeId.
pub fn remove_duplicates_plan(input: &str) -> String {
    let m = parse_kv(input);
    let active = get(&m, "activeId");
    let rows = records(input, "profile");
    let mut keeper: BTreeMap<String, usize> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        if r.get(2).map(|s| s == "1").unwrap_or(false) {
            continue;
        }
        let key = r.get(1).cloned().unwrap_or_default();
        let id = r.first().cloned().unwrap_or_default();
        match keeper.get(&key) {
            None => {
                keeper.insert(key, i);
            }
            Some(&held) => {
                let held_id = rows[held].first().cloned().unwrap_or_default();
                if id == active && held_id != active {
                    keeper.insert(key, i);
                }
            }
        }
    }
    let mut kept = Vec::new();
    let mut removed = 0usize;
    for (i, r) in rows.iter().enumerate() {
        let locked = r.get(2).map(|s| s == "1").unwrap_or(false);
        let key = r.get(1).cloned().unwrap_or_default();
        if locked || keeper.get(&key) == Some(&i) {
            kept.push(r.first().cloned().unwrap_or_default());
        } else {
            removed += 1;
        }
    }
    let mut out = vec![format!("removed={removed}")];
    for id in kept {
        out.push(format!("keep={id}"));
    }
    out.join("\n")
}

/// keepAsValid (removeInvalid): locked/managed/chain always kept;
/// plain profiles need a real address+port; negative ping is dead;
/// config-build success is passed in as a flag (builder stays put).
pub fn keep_as_valid_decision(input: &str) -> String {
    let m = parse_kv(input);
    let keep = if flag(&m, "isLocked") || flag(&m, "isManagedTunnel") || flag(&m, "isProxyChain") {
        true
    } else if !flag(&m, "isCustom")
        && !flag(&m, "isSingBoxConfig")
        && (get(&m, "address").trim().is_empty()
            || get(&m, "address") == "-"
            || get(&m, "port").parse::<i64>().unwrap_or(0) <= 0)
    {
        false
    } else if get(&m, "lastPingMs")
        .parse::<i64>()
        .map(|ms| ms < 0)
        .unwrap_or(false)
    {
        false
    } else {
        flag(&m, "configBuilds")
    };
    kv_out(&[("keep", (keep as u8).to_string())])
}

/// reorder: shown ids take the shown slots in new order, hidden
/// rows keep their places. Records: profile=<id>; shown=<id> lines
/// (comma list in kv `shownIds` also accepted).
pub fn reorder_plan(input: &str) -> String {
    let m = parse_kv(input);
    let current: Vec<String> = records(input, "profile")
        .into_iter()
        .filter_map(|r| r.into_iter().next())
        .collect();
    let mut shown: Vec<String> = records(input, "shown")
        .into_iter()
        .filter_map(|r| r.into_iter().next())
        .collect();
    if shown.is_empty() {
        shown = get(&m, "shownIds")
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
    }
    let shown_set: HashSet<&str> = shown.iter().map(|s| s.as_str()).collect();
    let mut new_shown = shown
        .iter()
        .filter(|id| current.contains(id))
        .cloned()
        .collect::<Vec<_>>()
        .into_iter();
    current
        .iter()
        .map(|id| {
            if shown_set.contains(id.as_str()) {
                if let Some(next) = new_shown.next() {
                    return format!("id={next}");
                }
            }
            format!("id={id}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------- geo / domain / IP rules beyond RuleValidation ----------

fn code_set(csv: &str) -> HashSet<String> {
    csv.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// GeoCodes.allowsDomain/allowsIp: only geosite:/geoip: entries are
/// gated, by uppercased code (`@attr` suffix stripped for sites,
/// leading `!` stripped for ips). Codes arrive as the dat-file sets.
/// kv: entry, siteCodes (csv), ipCodes (csv), hasCodes=0/1.
pub fn geo_code_gate_decision(input: &str) -> String {
    let m = parse_kv(input);
    if !flag(&m, "hasCodes") {
        return kv_out(&[("allowsDomain", "1".into()), ("allowsIp", "1".into())]);
    }
    let entry = get(&m, "entry").trim();
    let allows_domain = match entry.strip_prefix("geosite:") {
        None => true,
        Some(rest) => {
            let code = rest.split('@').next().unwrap_or("").trim().to_uppercase();
            code_set(get(&m, "siteCodes")).contains(&code)
        }
    };
    let bare = entry.trim_start_matches('!');
    let allows_ip = match bare.strip_prefix("geoip:") {
        None => true,
        Some(rest) => {
            let code = rest.trim_start_matches('!').trim().to_uppercase();
            code_set(get(&m, "ipCodes")).contains(&code)
        }
    };
    kv_out(&[
        ("allowsDomain", (allows_domain as u8).to_string()),
        ("allowsIp", (allows_ip as u8).to_string()),
    ])
}

fn is_geo_domain_entry(e: &str) -> bool {
    ["geosite:", "ext:", "ext-domain:", "ext-site:"]
        .iter()
        .any(|p| e.starts_with(p))
}

fn is_geo_ip_entry(e: &str) -> bool {
    let bare = e.trim_start_matches('!');
    ["geoip:", "ext:", "ext-ip:"]
        .iter()
        .any(|p| bare.starts_with(p))
}

/// RuleValidation.usableDomains/usableIps gating half: geo entries
/// drop when geo assets are absent, code-gated entries drop when the
/// code is missing. Entry *validity* (checkDomainEntry/checkIpEntry)
/// is already brain.rs; caller passes problem=1 to force-drop.
/// Records: domain=<entry>\t<problem>; ip=<entry>\t<problem>
/// kv: geoAssetsAvailable, hasCodes, siteCodes, ipCodes.
pub fn usable_rules_plan(input: &str) -> String {
    let m = parse_kv(input);
    let assets = flag(&m, "geoAssetsAvailable");
    let mut out = Vec::new();
    for r in records(input, "domain") {
        let e = r.first().cloned().unwrap_or_default();
        let problem = r.get(1).map(|s| s == "1").unwrap_or(false);
        let gate = geo_code_gate_decision(&format!(
            "entry={e}\nhasCodes={}\nsiteCodes={}\nipCodes={}",
            flag(&m, "hasCodes") as u8,
            get(&m, "siteCodes"),
            get(&m, "ipCodes")
        ));
        let allowed = get(&parse_kv(&gate), "allowsDomain") == "1";
        if !problem && (assets || !is_geo_domain_entry(&e)) && allowed {
            out.push(format!("domain={e}"));
        }
    }
    for r in records(input, "ip") {
        let e = r.first().cloned().unwrap_or_default();
        let problem = r.get(1).map(|s| s == "1").unwrap_or(false);
        let gate = geo_code_gate_decision(&format!(
            "entry={e}\nhasCodes={}\nsiteCodes={}\nipCodes={}",
            flag(&m, "hasCodes") as u8,
            get(&m, "siteCodes"),
            get(&m, "ipCodes")
        ));
        let allowed = get(&parse_kv(&gate), "allowsIp") == "1";
        if !problem && (assets || !is_geo_ip_entry(&e)) && allowed {
            out.push(format!("ip={e}"));
        }
    }
    out.join("\n")
}

/// GeoCodes.missingIn: enabled rulesets only, domains then ips per
/// rule, trimmed, de-duplicated in first-seen order.
/// Records: rule=<enabled>\t<domainCsv>\t<ipCsv>; kv codes as above.
pub fn missing_geo_codes_plan(input: &str) -> String {
    let m = parse_kv(input);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for r in records(input, "rule") {
        if r.get(0).map(|s| s != "1").unwrap_or(true) {
            continue;
        }
        let domains: Vec<&str> = r.get(1).map(|s| s.split(',').collect()).unwrap_or_default();
        let ips: Vec<&str> = r.get(2).map(|s| s.split(',').collect()).unwrap_or_default();
        for (entries, key) in [(domains, "allowsDomain"), (ips, "allowsIp")] {
            for e in entries {
                if e.is_empty() {
                    continue;
                }
                let gate = geo_code_gate_decision(&format!(
                    "entry={e}\nhasCodes=1\nsiteCodes={}\nipCodes={}",
                    get(&m, "siteCodes"),
                    get(&m, "ipCodes")
                ));
                if get(&parse_kv(&gate), key) != "1" {
                    let trimmed = e.trim().to_string();
                    if seen.insert(trimmed.clone()) {
                        out.push(format!("missing={trimmed}"));
                    }
                }
            }
        }
    }
    out.join("\n")
}

/// RoutingMigration.looksLikeAddress (legacy partition heuristic,
/// deliberately looser than RuleValidation.isAddressOrCidr).
pub fn looks_like_address(entry: &str) -> bool {
    if entry.starts_with("geoip:") {
        return true;
    }
    if entry.starts_with("geosite:") || entry.starts_with("domain:") {
        return false;
    }
    let host = entry.split('/').next().unwrap_or("");
    let v4 = host.chars().filter(|c| *c == '.').count() == 3
        && host.chars().all(|c| c.is_ascii_digit() || c == '.');
    let v6 = host.contains(':')
        && host.chars().all(|c| {
            c.is_ascii_digit() || c == ':' || ('a'..='f').contains(&c) || ('A'..='F').contains(&c)
        });
    v4 || v6
}

fn legacy_rules(raw: &str, tag: &str, remarks: &str, out: &mut Vec<String>) {
    let entries: Vec<String> = raw
        .split(['\n', ','])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    if entries.is_empty() {
        return;
    }
    let (ips, domains): (Vec<String>, Vec<String>) =
        entries.into_iter().partition(|e| looks_like_address(e));
    if !domains.is_empty() {
        out.push(format!(
            "rule=legacy-{tag}-domain\t{remarks}\t{tag}\t{}\t",
            domains.join(",")
        ));
    }
    if !ips.is_empty() {
        let label = if domains.is_empty() {
            remarks.to_string()
        } else {
            format!("{remarks} (IPs)")
        };
        out.push(format!(
            "rule=legacy-{tag}-ip\t{label}\t{tag}\t\t{}",
            ips.join(",")
        ));
    }
}

/// RoutingMigration.fromLegacy: block, then direct, then proxy;
/// domain rule before ip rule inside each. Output rule records:
/// rule=<id>\t<remarks>\t<outboundTag>\t<domainCsv>\t<ipCsv>
pub fn routing_from_legacy(block: &str, direct: &str, proxy: &str) -> String {
    let mut out = Vec::new();
    legacy_rules(block, "block", "Custom block", &mut out);
    legacy_rules(direct, "direct", "Custom direct", &mut out);
    legacy_rules(proxy, "proxy", "Custom proxy", &mut out);
    out.join("\n")
}

/// RoutingMigration.effectiveRulesets / seedIfFresh / matchGeoSource.
/// kv: routingMigrated, rulesetsEmpty, routingSeeded, region,
/// customProxyBlank, customDirectBlank, customBlockBlank,
/// geoSourceMatched, geoFilesSource, regionCode, country.
pub fn routing_migration_decision(input: &str) -> String {
    let m = parse_kv(input);
    let effective = if flag(&m, "routingMigrated") || !flag(&m, "rulesetsEmpty") {
        "stored"
    } else {
        "legacy"
    };
    let untouched = flag(&m, "rulesetsEmpty")
        && flag(&m, "customProxyBlank")
        && flag(&m, "customDirectBlank")
        && flag(&m, "customBlockBlank");
    let preset = match get(&m, "region").trim().to_uppercase().as_str() {
        "CN" => "ChinaWhitelist",
        "RU" => "RussiaWhitelist",
        _ => "IranWhitelist",
    };
    let seed = if flag(&m, "routingSeeded") {
        "none"
    } else if untouched {
        "seed_preset"
    } else {
        "mark_seeded_only"
    };
    let geo_source = if flag(&m, "geoSourceMatched") {
        String::new()
    } else if get(&m, "geoFilesSource") == "Runetfreedom" {
        "Runetfreedom".into()
    } else {
        let code = if get(&m, "regionCode").trim().is_empty() {
            get(&m, "country")
        } else {
            get(&m, "regionCode")
        };
        geo_files_source_for_country(code).to_string()
    };
    kv_out(&[
        ("effectiveRulesets", effective.into()),
        ("seed", seed.into()),
        ("seedPreset", preset.into()),
        (
            "routingSeededAfter",
            if flag(&m, "routingSeeded") || seed != "none" {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
        (
            "routingMigratedAfter",
            if untouched && seed == "seed_preset" {
                "1"
            } else if flag(&m, "routingMigrated") {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
        ("geoFilesSourceAfter", geo_source),
        (
            "geoSourceMatchedAfter",
            if flag(&m, "geoSourceMatched") || !get(&m, "geoFilesSource").is_empty() {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
    ])
}

/// GeoFilesSource.forCountry.
pub fn geo_files_source_for_country(code: &str) -> &'static str {
    match code.trim().to_uppercase().as_str() {
        "CN" => "Loyalsoldier",
        "RU" => "Runetfreedom",
        _ => "FDeghy",
    }
}

pub fn geo_files_source_repo(source: &str) -> &'static str {
    match source {
        "Loyalsoldier" => "Loyalsoldier/v2ray-rules-dat",
        "Runetfreedom" => "runetfreedom/russia-v2ray-rules-dat",
        _ => "FDeghy/Iran-v2ray-rules",
    }
}

/// RoutingPresets.regionDirectDns.
pub fn region_direct_dns(code: &str) -> String {
    let (name, address) = match code.trim().to_uppercase().as_str() {
        "IR" => ("Shecan", "178.22.122.100"),
        "CN" => ("AliDNS", "223.5.5.5"),
        "RU" => ("Yandex", "77.88.8.8"),
        _ => ("", ""),
    };
    kv_out(&[("name", name.into()), ("address", address.into())])
}

fn rule_line(
    remarks: &str,
    tag: &str,
    domain: &[&str],
    ip: &[String],
    port: &str,
    network: &str,
    protocol: &[&str],
) -> String {
    format!(
        "rule={remarks}\t{tag}\t{}\t{}\t{port}\t{network}\t{}",
        domain.join(","),
        ip.join(","),
        protocol.join(",")
    )
}

const CN_PUBLIC_DNS_IP: &[&str] = &[
    "223.5.5.5",
    "223.6.6.6",
    "2400:3200::1",
    "2400:3200:baba::1",
    "119.29.29.29",
    "1.12.12.12",
    "120.53.53.53",
    "2402:4e00::",
    "2402:4e00:1::",
    "180.76.76.76",
    "2400:da00::6666",
    "114.114.114.114",
    "114.114.115.115",
    "114.114.114.119",
    "114.114.115.119",
    "114.114.114.110",
    "114.114.115.110",
    "180.184.1.1",
    "180.184.2.2",
    "101.226.4.6",
    "218.30.118.6",
    "123.125.81.6",
    "140.207.198.6",
    "1.2.4.8",
    "210.2.4.8",
    "52.80.66.66",
    "117.50.22.22",
    "2400:7fc0:849e:200::4",
    "2404:c2c0:85d8:901::4",
    "117.50.10.10",
    "52.80.52.52",
    "2400:7fc0:849e:200::8",
    "2404:c2c0:85d8:901::8",
    "117.50.60.30",
    "52.80.60.30",
];
const CN_PUBLIC_DNS_DOMAIN: &[&str] = &[
    "domain:alidns.com",
    "domain:doh.pub",
    "domain:dot.pub",
    "domain:360.cn",
    "domain:onedns.net",
];
const OVERSEAS_DNS_IP: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "1.1.1.2",
    "1.0.0.2",
    "2606:4700:4700::1112",
    "2606:4700:4700::1002",
    "1.1.1.3",
    "1.0.0.3",
    "2606:4700:4700::1113",
    "2606:4700:4700::1003",
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "94.140.14.14",
    "94.140.15.15",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "94.140.14.15",
    "94.140.15.16",
    "2a10:50c0::bad1:ff",
    "2a10:50c0::bad2:ff",
    "94.140.14.140",
    "94.140.14.141",
    "2a10:50c0::1:ff",
    "2a10:50c0::2:ff",
    "208.67.222.222",
    "208.67.220.220",
    "2620:119:35::35",
    "2620:119:53::53",
    "208.67.222.123",
    "208.67.220.123",
    "2620:119:35::123",
    "2620:119:53::123",
    "9.9.9.9",
    "149.112.112.112",
    "2620:fe::9",
    "2620:fe::fe",
    "9.9.9.11",
    "149.112.112.11",
    "2620:fe::11",
    "2620:fe::fe:11",
    "9.9.9.10",
    "149.112.112.10",
    "2620:fe::10",
    "2620:fe::fe:10",
    "77.88.8.8",
    "77.88.8.1",
    "2a02:6b8::feed:0ff",
    "2a02:6b8:0:1::feed:0ff",
    "77.88.8.88",
    "77.88.8.2",
    "2a02:6b8::feed:bad",
    "2a02:6b8:0:1::feed:bad",
    "77.88.8.7",
    "77.88.8.3",
    "2a02:6b8::feed:a11",
    "2a02:6b8:0:1::feed:a11",
];
const OVERSEAS_DNS_DOMAIN: &[&str] = &[
    "domain:cloudflare-dns.com",
    "domain:one.one.one.one",
    "domain:dns.google",
    "domain:adguard-dns.com",
    "domain:opendns.com",
    "domain:umbrella.com",
    "domain:quad9.net",
    "domain:yandex.net",
];
pub const PRIVATE_RANGES: &[&str] = &[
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
    "fe80::/10",
];

fn strs(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// RoutingPresets.rules(type) + RulesetPresets named lists.
/// Output rule records as in routing_from_legacy (without id):
/// rule=<remarks>\t<tag>\t<domainCsv>\t<ipCsv>\t<port>\t<network>\t<protocolCsv>
pub fn routing_preset_rules(preset: &str) -> String {
    let block_udp = rule_line("Block UDP 443 (QUIC)", "block", &[], &[], "443", "udp", &[]);
    let lan_ip = rule_line(
        "Direct LAN IP",
        "direct",
        &[],
        &strs(&["geoip:private"]),
        "",
        "",
        &[],
    );
    let lan_domain = rule_line(
        "Direct LAN domains",
        "direct",
        &["geosite:private"],
        &[],
        "",
        "",
        &[],
    );
    let torrent = rule_line(
        "Bypass BitTorrent",
        "direct",
        &[],
        &[],
        "",
        "",
        &["bittorrent"],
    );
    let ads = rule_line(
        "Block ads",
        "block",
        &["geosite:category-ads-all"],
        &[],
        "",
        "",
        &[],
    );
    let rules: Vec<String> = match preset {
        "IranWhitelist" => vec![
            torrent,
            block_udp,
            ads,
            lan_ip,
            lan_domain,
            rule_line(
                "Bypass Iran domains",
                "direct",
                &["domain:ir", "geosite:category-ir"],
                &[],
                "",
                "",
                &[],
            ),
            rule_line(
                "Bypass Iran IP",
                "direct",
                &[],
                &strs(&["geoip:ir"]),
                "",
                "",
                &[],
            ),
        ],
        "RussiaWhitelist" => vec![
            torrent,
            block_udp,
            ads,
            lan_ip,
            lan_domain,
            rule_line(
                "Bypass Russia domains",
                "direct",
                &["geosite:category-ru"],
                &[],
                "",
                "",
                &[],
            ),
            rule_line(
                "Bypass Russia IP",
                "direct",
                &[],
                &strs(&["geoip:ru"]),
                "",
                "",
                &[],
            ),
        ],
        "Global" => vec![
            block_udp,
            lan_ip,
            lan_domain,
            rule_line(
                "Proxy everything else",
                "proxy",
                &[],
                &[],
                "0-65535",
                "",
                &[],
            ),
        ],
        "ChinaWhitelist" => vec![
            block_udp,
            rule_line(
                "Proxy Google",
                "proxy",
                &["geosite:google"],
                &[],
                "",
                "",
                &[],
            ),
            lan_ip,
            lan_domain,
            rule_line(
                "Bypass Chinese public DNS IP",
                "direct",
                &[],
                &strs(CN_PUBLIC_DNS_IP),
                "",
                "",
                &[],
            ),
            rule_line(
                "Bypass Chinese public DNS domains",
                "direct",
                CN_PUBLIC_DNS_DOMAIN,
                &[],
                "",
                "",
                &[],
            ),
            rule_line(
                "Bypass China IP",
                "direct",
                &[],
                &strs(&["geoip:cn"]),
                "",
                "",
                &[],
            ),
            rule_line(
                "Bypass China domains",
                "direct",
                &["geosite:cn"],
                &[],
                "",
                "",
                &[],
            ),
        ],
        "ChinaBlacklist" => vec![
            torrent,
            block_udp,
            rule_line(
                "Proxy Google",
                "proxy",
                &["geosite:google"],
                &[],
                "",
                "",
                &[],
            ),
            lan_ip,
            lan_domain,
            rule_line(
                "Proxy overseas public DNS IP",
                "proxy",
                &[],
                &strs(OVERSEAS_DNS_IP),
                "",
                "",
                &[],
            ),
            rule_line(
                "Proxy overseas public DNS domains",
                "proxy",
                OVERSEAS_DNS_DOMAIN,
                &[],
                "",
                "",
                &[],
            ),
            rule_line(
                "Proxy blocked services IP",
                "proxy",
                &[],
                &strs(&[
                    "geoip:facebook",
                    "geoip:fastly",
                    "geoip:google",
                    "geoip:netflix",
                    "geoip:telegram",
                    "geoip:twitter",
                ]),
                "",
                "",
                &[],
            ),
            rule_line(
                "Proxy GFW list",
                "proxy",
                &["geosite:gfw", "geosite:greatfire"],
                &[],
                "",
                "",
                &[],
            ),
            rule_line(
                "Everything else direct",
                "direct",
                &[],
                &[],
                "0-65535",
                "",
                &[],
            ),
        ],
        "blockAds" => vec![ads],
        "bypassLan" => vec![rule_line(
            "Bypass LAN",
            "direct",
            &[],
            &strs(&["geoip:private"]),
            "",
            "",
            &[],
        )],
        "bypassPrivate" => vec![rule_line(
            "Bypass private (no geo assets)",
            "direct",
            &[],
            &strs(PRIVATE_RANGES),
            "",
            "",
            &[],
        )],
        "bypassMainlandIran" => vec![
            rule_line(
                "Bypass Iran (domains)",
                "direct",
                &["geosite:category-ir"],
                &[],
                "",
                "",
                &[],
            ),
            rule_line(
                "Bypass Iran (IPs)",
                "direct",
                &[],
                &strs(&["geoip:ir"]),
                "",
                "",
                &[],
            ),
        ],
        "bypassMainlandChina" => vec![
            rule_line(
                "Bypass China (domains)",
                "direct",
                &["geosite:cn"],
                &[],
                "",
                "",
                &[],
            ),
            rule_line(
                "Bypass China (IPs)",
                "direct",
                &[],
                &strs(&["geoip:cn"]),
                "",
                "",
                &[],
            ),
        ],
        "blockBittorrent" => vec![rule_line(
            "Block BitTorrent",
            "block",
            &[],
            &[],
            "",
            "",
            &["bittorrent"],
        )],
        _ => Vec::new(),
    };
    rules.join("\n")
}

/// RoutingPresets.forRegion with RegionOptions flags (defaults all
/// on except proxyAll). kv: code, directLocal, blockAds, blockQuic,
/// directTorrent, proxyAll (absent = Kotlin default).
pub fn routing_for_region(input: &str) -> String {
    let m = parse_kv(input);
    let opt = |key: &str, default: bool| match m.get(key).map(|s| s.as_str()) {
        Some("1") | Some("true") => true,
        Some("0") | Some("false") => false,
        _ => default,
    };
    let direct_local = opt("directLocal", true);
    let block_ads = opt("blockAds", true);
    let block_quic = opt("blockQuic", true);
    let direct_torrent = opt("directTorrent", true);
    let proxy_all = opt("proxyAll", false);
    let cc_raw = get(&m, "code").trim().to_lowercase();
    let cc = if cc_raw.len() == 2 && cc_raw.chars().all(|c| c.is_ascii_lowercase()) {
        Some(cc_raw)
    } else {
        None
    };
    let mut out = Vec::new();
    if direct_torrent && !proxy_all {
        out.push(rule_line(
            "Bypass BitTorrent",
            "direct",
            &[],
            &[],
            "",
            "",
            &["bittorrent"],
        ));
    }
    if block_quic {
        out.push(rule_line(
            "Block UDP 443 (QUIC)",
            "block",
            &[],
            &[],
            "443",
            "udp",
            &[],
        ));
    }
    if block_ads {
        out.push(rule_line(
            "Block ads",
            "block",
            &["geosite:category-ads-all"],
            &[],
            "",
            "",
            &[],
        ));
    }
    out.push(rule_line(
        "Direct LAN IP",
        "direct",
        &[],
        &strs(&["geoip:private"]),
        "",
        "",
        &[],
    ));
    out.push(rule_line(
        "Direct LAN domains",
        "direct",
        &["geosite:private"],
        &[],
        "",
        "",
        &[],
    ));
    if proxy_all || cc.is_none() {
        out.push(rule_line(
            "Proxy everything else",
            "proxy",
            &[],
            &[],
            "0-65535",
            "",
            &[],
        ));
        return out.join("\n");
    }
    if !direct_local {
        return out.join("\n");
    }
    match cc.as_deref() {
        Some("ir") => {
            out.push(rule_line(
                "Bypass Iran domains",
                "direct",
                &["domain:ir", "geosite:category-ir"],
                &[],
                "",
                "",
                &[],
            ));
            out.push(rule_line(
                "Bypass Iran IP",
                "direct",
                &[],
                &strs(&["geoip:ir"]),
                "",
                "",
                &[],
            ));
        }
        Some("cn") => {
            out.push(rule_line(
                "Proxy Google",
                "proxy",
                &["geosite:google"],
                &[],
                "",
                "",
                &[],
            ));
            out.push(rule_line(
                "Bypass Chinese public DNS IP",
                "direct",
                &[],
                &strs(CN_PUBLIC_DNS_IP),
                "",
                "",
                &[],
            ));
            out.push(rule_line(
                "Bypass Chinese public DNS domains",
                "direct",
                CN_PUBLIC_DNS_DOMAIN,
                &[],
                "",
                "",
                &[],
            ));
            out.push(rule_line(
                "Bypass China IP",
                "direct",
                &[],
                &strs(&["geoip:cn"]),
                "",
                "",
                &[],
            ));
            out.push(rule_line(
                "Bypass China domains",
                "direct",
                &["geosite:cn"],
                &[],
                "",
                "",
                &[],
            ));
        }
        Some("ru") => {
            out.push(rule_line(
                "Bypass Russia domains",
                "direct",
                &["geosite:category-ru"],
                &[],
                "",
                "",
                &[],
            ));
            out.push(rule_line(
                "Bypass Russia IP",
                "direct",
                &[],
                &strs(&["geoip:ru"]),
                "",
                "",
                &[],
            ));
        }
        Some(other) => {
            let name = other.to_uppercase();
            out.push(rule_line(
                &format!("Bypass {name} domains"),
                "direct",
                &[&format!("domain:{other}")],
                &[],
                "",
                "",
                &[],
            ));
            out.push(rule_line(
                &format!("Bypass {name} IP"),
                "direct",
                &[],
                &strs(&[&format!("geoip:{other}")]),
                "",
                "",
                &[],
            ));
        }
        None => {}
    }
    out.join("\n")
}

/// RoutingPresets.apply: locked existing rules survive a preset.
pub fn routing_preset_apply_plan(input: &str) -> String {
    let mut out = Vec::new();
    for r in records(input, "existing") {
        if r.get(1).map(|s| s == "1").unwrap_or(false) {
            out.push(format!("keep={}", r.first().cloned().unwrap_or_default()));
        }
    }
    for r in records(input, "incoming") {
        out.push(format!("keep={}", r.first().cloned().unwrap_or_default()));
    }
    out.join("\n")
}

/// RulesetItem helpers: profile outbound tag, emptiness, network
/// applicability, transfer decode filtering (network types whitelist,
/// empty rules dropped, ids regenerated by caller).
pub fn ruleset_item_decision(input: &str) -> String {
    let m = parse_kv(input);
    let tag = get(&m, "outboundTag");
    let profile_id = tag
        .strip_prefix("profile:")
        .filter(|rest| !rest.trim().is_empty())
        .unwrap_or("");
    let is_empty = get(&m, "domain").is_empty()
        && get(&m, "ip").is_empty()
        && get(&m, "port").trim().is_empty()
        && get(&m, "network").trim().is_empty()
        && get(&m, "protocol").is_empty()
        && get(&m, "networkType").is_empty();
    let types: Vec<&str> = get(&m, "networkType")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let current = get(&m, "currentNetworkType");
    let applies = types.is_empty() || (!current.is_empty() && types.contains(&current));
    let filtered_types: Vec<&str> = types
        .into_iter()
        .filter(|t| ["wifi", "cellular", "ethernet", "other"].contains(t))
        .collect();
    kv_out(&[
        ("profileId", profile_id.into()),
        (
            "profileTag",
            if get(&m, "profileId").is_empty() {
                String::new()
            } else {
                format!("profile:{}", get(&m, "profileId"))
            },
        ),
        ("isEmpty", (is_empty as u8).to_string()),
        ("appliesOn", (applies as u8).to_string()),
        ("networkTypeFiltered", filtered_types.join(",")),
        ("transferKeep", if is_empty { "0" } else { "1" }.into()),
    ])
}

// ---------- upgrade decisions (UpdateChecker + NudgeHost) ----------

fn numeric_segments(v: &str) -> Vec<i64> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in v.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(cur.parse::<i64>().ok().filter(|v| *v <= i32::MAX as i64).unwrap_or(0));
            cur.clear();
        }
    }
    if !cur.is_empty() {
        out.push(cur.parse::<i64>().ok().filter(|v| *v <= i32::MAX as i64).unwrap_or(0));
    }
    out
}

/// UpdateChecker.compareVersions: numeric segments only, missing = 0.
pub fn compare_versions(a: &str, b: &str) -> i64 {
    let x = numeric_segments(a);
    let y = numeric_segments(b);
    for i in 0..x.len().max(y.len()) {
        let d = x
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&y.get(i).copied().unwrap_or(0));
        if d != std::cmp::Ordering::Equal {
            return match d {
                std::cmp::Ordering::Less => -1,
                _ => 1,
            };
        }
    }
    0
}

/// Version extracted from a release tag: first `\d+(\.\d+)+` run.
pub fn version_from_tag(tag: &str) -> Option<String> {
    let bytes: Vec<char> = tag.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut groups = 0;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            while i + 1 < bytes.len() && bytes[i] == '.' && bytes[i + 1].is_ascii_digit() {
                groups += 1;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if groups >= 1 {
                return Some(bytes[start..i].iter().collect());
            }
        } else {
            i += 1;
        }
    }
    None
}

/// APK asset choice: per-ABI names in ABI order (both brandings),
/// then universal; no ABIs -> no APK (caller falls back to html_url).
/// Records: asset=<name>\t<url>; kv version, abis (csv).
pub fn update_apk_asset_decision(input: &str) -> String {
    let m = parse_kv(input);
    let version = get(&m, "version");
    let abis: Vec<&str> = get(&m, "abis")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let assets: BTreeMap<String, String> = records(input, "asset")
        .into_iter()
        .filter_map(|r| Some((r.first()?.clone(), r.get(1)?.clone())))
        .collect();
    let mut candidates: Vec<String> = Vec::new();
    if !abis.is_empty() {
        for abi in &abis {
            candidates.push(format!("ZedSecure-Aether-{version}-{abi}.apk"));
        }
        for abi in &abis {
            candidates.push(format!("ZedSecure-{version}-{abi}.apk"));
        }
        candidates.push(format!("ZedSecure-{version}-universal.apk"));
    }
    let url = candidates
        .iter()
        .find_map(|name| assets.get(name).cloned())
        .unwrap_or_default();
    kv_out(&[("downloadUrl", url)])
}

fn strip_markdown_links(line: &str) -> String {
    // Regex \[([^\]]+)]\([^)]*\) -> $1
    let mut out = String::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' {
            if let Some(close) = chars[i..].iter().position(|c| *c == ']') {
                let after = i + close + 1;
                if after < chars.len() && chars[after] == '(' {
                    if let Some(end) = chars[after..].iter().position(|c| *c == ')') {
                        out.extend(&chars[i + 1..i + close]);
                        i = after + end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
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

/// UpdateChecker.releaseNotesFrom: the "### What's new" section,
/// markdown links/bold/code/tags stripped, bullets normalized.
pub fn release_notes_from(markdown: &str) -> String {
    const MARK: &str = "### What's new";
    let Some(start) = markdown.find(MARK) else {
        return String::new();
    };
    let section = &markdown[start + MARK.len()..];
    let section = section.split("\n<sub>").next().unwrap_or("");
    let section = section.split("\n### ").next().unwrap_or("");
    let lines: Vec<String> = section
        .lines()
        .map(|line| {
            let l = strip_markdown_links(line.trim())
                .replace("**", "")
                .replace('`', "");
            let l = strip_html_tags(&l);
            if let Some(rest) = l.strip_prefix("- ").or_else(|| l.strip_prefix("* ")) {
                format!("• {rest}")
            } else {
                l
            }
        })
        .collect();
    collapse_blank_lines(&lines.join("\n")).trim().to_string()
}

fn read_js_string(s: &str, start: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = start;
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
                let hex: String = chars
                    .get(i + 2..i + 6)
                    .map(|c| c.iter().collect())
                    .unwrap_or_default();
                if hex.len() == 4 {
                    if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
                out.push('u');
                i += 2;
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
            other => {
                out.push(other);
                i += 2;
            }
        }
    }
    out
}

fn html_to_plain_text(raw: &str) -> String {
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
    // <li ...> -> bullet (attribute form approximated)
    let mut cleaned = String::new();
    let lower = s.to_lowercase();
    let mut rest = s.as_str();
    let mut rest_lower = lower.as_str();
    while let Some(pos) = rest_lower.find("<li") {
        cleaned.push_str(&rest[..pos]);
        cleaned.push_str("• ");
        match rest[pos..].find('>') {
            Some(end) => {
                rest = &rest[pos + end + 1..];
                rest_lower = &rest_lower[pos + end + 1..];
            }
            None => {
                rest = "";
                break;
            }
        }
    }
    cleaned.push_str(rest);
    let s = strip_html_tags(&cleaned)
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    let s: Vec<String> = s
        .lines()
        .map(|l| l.trim_end_matches([' ', '\t']).to_string())
        .collect();
    collapse_blank_lines(&s.join("\n")).trim().to_string()
}

fn replace_ci(s: &str, from: &str, to: &str) -> String {
    let lower = s.to_lowercase();
    let mut out = String::new();
    let mut at = 0;
    while let Some(pos) = lower[at..].find(from) {
        out.push_str(&s[at..at + pos]);
        out.push_str(to);
        at += pos + from.len();
    }
    out.push_str(&s[at..]);
    out
}

/// UpdateChecker.parse (Play listing HTML): version anchor
/// `[[["<version>"]],[[[` then notes within an 8000-char window.
pub fn play_listing_parse(html: &str) -> String {
    let anchor = "[[[\"";
    let mut search_from = 0;
    let version = loop {
        let Some(pos) = html[search_from..].find(anchor) else {
            return "versionName=\nreleaseNotes=".to_string();
        };
        let start = search_from + pos + anchor.len();
        let rest = &html[start..];
        let Some(end) = rest.find("\"]],[[[") else {
            search_from = start;
            continue;
        };
        let candidate = &rest[..end];
        let valid = candidate.chars().count() <= 32
            && candidate
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            && candidate
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '));
        if valid {
            break (candidate.trim().to_string(), start + end + "\"]],[[[".len());
        }
        search_from = start;
    };
    let (name, from) = version;
    if name.is_empty() {
        return "versionName=\nreleaseNotes=".to_string();
    }
    let window_end = (from + 8000).min(html.len());
    let mut window_end = window_end;
    while window_end > from && !html.is_char_boundary(window_end) {
        window_end -= 1;
    }
    let window = &html[from..window_end];
    let notes_anchor = "[null,[null,\"";
    let notes = match window.find(notes_anchor) {
        None => String::new(),
        Some(at) => {
            let char_at = window[..at + notes_anchor.len()].chars().count();
            html_to_plain_text(&read_js_string(window, char_at))
        }
    };
    // releaseNotes is last: it may contain newlines (tail value).
    format!("versionName={name}\nreleaseNotes={notes}")
}

pub const UPDATE_CHECK_INTERVAL_MS: i64 = 12 * 60 * 60 * 1000;
pub const UPDATE_DISMISS_SNOOZE_MS: i64 = 24 * 60 * 60 * 1000;
pub const RATE_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;
pub const RATE_MIN_CONNECTIONS: i64 = 5;

/// NudgeHost gates. kv: nowMs, lastUpdateCheckMs, latestVersion,
/// currentVersion, dismissedUpdateVersion, dismissedUpdateAtMs,
/// distribution (PlayStore|GitHub), rateNeverAsk,
/// successfulConnections, ratePromptLastShownMs.
pub fn nudge_decision(input: &str) -> String {
    let m = parse_kv(input);
    let num = |k: &str| get(&m, k).parse::<i64>().unwrap_or(0);
    let now = num("nowMs");
    let last_check = num("lastUpdateCheckMs");
    let (stamp_only, check_due) = if last_check == 0 {
        (true, false)
    } else if now - last_check < UPDATE_CHECK_INTERVAL_MS {
        (false, false)
    } else {
        (false, true)
    };
    let newer = compare_versions(get(&m, "latestVersion"), get(&m, "currentVersion")) > 0;
    let snoozed = get(&m, "latestVersion") == get(&m, "dismissedUpdateVersion")
        && now - num("dismissedUpdateAtMs") < UPDATE_DISMISS_SNOOZE_MS;
    let show_update = check_due && newer && !snoozed;
    let show_rate = get(&m, "distribution") == "PlayStore"
        && !flag(&m, "rateNeverAsk")
        && num("successfulConnections") >= RATE_MIN_CONNECTIONS
        && now - num("ratePromptLastShownMs") >= RATE_INTERVAL_MS;
    kv_out(&[
        ("stampLastCheckOnly", (stamp_only as u8).to_string()),
        ("checkDue", (check_due as u8).to_string()),
        ("showUpdate", (show_update as u8).to_string()),
        ("snoozed", (snoozed as u8).to_string()),
        ("showRate", (show_rate as u8).to_string()),
    ])
}

// ---------- profile load migrations (ConfigRepository.loadProfiles) ----------

/// One-time profile migrations as per-profile decisions. kv flags:
/// aetherSafetyDone, aetherTlsDone, aetherEmptyExitDone (store keys),
/// isAether, name, isCrossChain, ech, logLevel, tlsVerify,
/// exitCountry, endpointBlank, teamBlank, usStateBlank,
/// subscriptionId. Output applies only when the store flag is unset;
/// caller sets the flag regardless (Kotlin sets it before mapping).
pub fn profile_load_migration_decision(input: &str) -> String {
    let m = parse_kv(input);
    let staging = get(&m, "subscriptionId").starts_with("staging:");
    let name = get(&m, "name");
    let renamed = if flag(&m, "isAether") && name == "WARP · Aether" {
        "Aether".to_string()
    } else if flag(&m, "isCrossChain") && name.starts_with("WARP · Aether via ") {
        format!("Aether via {}", &name["WARP · Aether via ".len()..])
    } else if flag(&m, "isCrossChain") && name.ends_with(" via WARP · Aether") {
        format!(
            "{} via Aether",
            &name[..name.len() - " via WARP · Aether".len()]
        )
    } else {
        name.to_string()
    };
    let safety_applies = !flag(&m, "aetherSafetyDone") && flag(&m, "isAether");
    let tls_applies = !flag(&m, "aetherTlsDone") && flag(&m, "isAether");
    let empty_exit = get(&m, "exitCountry").trim().to_uppercase() == "!IR"
        && flag(&m, "endpointBlank")
        && flag(&m, "teamBlank")
        && flag(&m, "usStateBlank");
    let exit_applies = !flag(&m, "aetherEmptyExitDone") && flag(&m, "isAether") && empty_exit;
    kv_out(&[
        ("dropStaging", (staging as u8).to_string()),
        ("name", renamed),
        (
            "ech",
            if safety_applies {
                "0".into()
            } else {
                get(&m, "ech").into()
            },
        ),
        (
            "logLevel",
            if safety_applies && get(&m, "logLevel") == "info" {
                "warn".into()
            } else {
                get(&m, "logLevel").into()
            },
        ),
        (
            "tlsVerify",
            if tls_applies {
                "1".into()
            } else {
                get(&m, "tlsVerify").into()
            },
        ),
        (
            "exitCountry",
            if exit_applies {
                String::new()
            } else {
                get(&m, "exitCountry").into()
            },
        ),
        (
            "setStoreFlags",
            [
                (!flag(&m, "aetherSafetyDone")).then_some("aether_safety_v1"),
                (!flag(&m, "aetherTlsDone")).then_some("aether_tls_verify_v2"),
                (!flag(&m, "aetherEmptyExitDone")).then_some("aether_empty_exit_v1"),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(","),
        ),
    ])
}

/// Corrupt-store salvage decision: keep the raw payload under the
/// *_unread key, salvage per-entry, never overwrite with empty.
/// kv: kind=profiles|subscriptions, decodeOk, entryCount, keptCount.
pub fn corrupt_store_decision(input: &str) -> String {
    let m = parse_kv(input);
    let ok = flag(&m, "decodeOk");
    kv_out(&[
        (
            "preserveRawKey",
            if ok {
                String::new()
            } else if get(&m, "kind") == "subscriptions" {
                "subscriptions_unread".into()
            } else {
                "profiles_unread".into()
            },
        ),
        (
            "action",
            if ok {
                "use_decoded"
            } else if get(&m, "kind") == "subscriptions" {
                "empty_after_preserve"
            } else {
                "salvage_entries"
            }
            .into(),
        ),
    ])
}

// ---------- settings storage migration (LAST to wire) ----------

/// Android SettingsRepository.read one-time migrations, as a put-plan.
/// Input kv is the stored prefs subset (absent = unset):
/// routing_defaults_migrated, direct_dns, domain_strategy,
/// tor_rendezvous, hev_default_tun, safety_defaults_v2, chain_fallback,
/// safety_defaults_v1, kill_switch, app_design.
/// Defaults: directDns=localhost (read override), domainStrategy=AsIs,
/// torSnowflakeRendezvous=cdn77. Safety defaults force ON once;
/// turning them off afterwards sticks (flag already set).
pub fn settings_storage_migration_plan(input: &str) -> String {
    let m = parse_kv(input);
    let mut puts: Vec<String> = Vec::new();
    if !flag(&m, "routing_defaults_migrated") {
        if get(&m, "direct_dns") == "223.5.5.5" {
            puts.push("put=direct_dns\tlocalhost".into());
        }
        if get(&m, "domain_strategy") == "IpIfNonMatch" {
            puts.push("put=domain_strategy\tAsIs".into());
        }
        if get(&m, "tor_rendezvous") == "amp" {
            puts.push("put=tor_rendezvous\tcdn77".into());
        }
        puts.push("put=routing_defaults_migrated\t1".into());
    }
    if !flag(&m, "hev_default_tun") {
        puts.push("put=use_zeptun\t0".into());
        puts.push("put=hev_default_tun\t1".into());
    }
    if !flag(&m, "safety_defaults_v2") {
        puts.push("put=chain_fallback\t1".into());
        puts.push("put=safety_defaults_v2\t1".into());
    }
    if !flag(&m, "safety_defaults_v1") {
        puts.push("put=kill_switch\t1".into());
        puts.push("put=safety_defaults_v1\t1".into());
    }
    if get(&m, "app_design") != "Noir" {
        puts.push("put=app_design\tNoir".into());
    }
    if puts.is_empty() {
        puts.push("put=".into());
    }
    puts.join("\n")
}

/// Desktop DesktopSettings.load migrations. kv: defaultsVersionOk
/// (routing_defaults_version=="3"), designVersionOk (=="bento"),
/// modeVersionOk (run_mode_version=="2"), hasStored, directDns,
/// geoFilesSource, domainStrategy, torSnowflakeRendezvous, appDesign,
/// designWasPortal, renderingMode, hadSoftwareRendering.
/// Desktop defaults differ: directDns=8.8.8.8, geo FDeghy.
pub fn desktop_settings_migration_plan(input: &str) -> String {
    let m = parse_kv(input);
    let mut out = Vec::new();
    let rendering = if get(&m, "renderingMode") == "Auto" && flag(&m, "hadSoftwareRendering") {
        "Software"
    } else {
        get(&m, "renderingMode")
    };
    out.push(format!("renderingMode={rendering}"));
    if !flag(&m, "defaultsVersionOk") && flag(&m, "hasStored") {
        if get(&m, "directDns") == "223.5.5.5" {
            out.push("set=directDns\t8.8.8.8".into());
        }
        if get(&m, "geoFilesSource") == "Loyalsoldier" {
            out.push("set=geoFilesSource\tFDeghy".into());
        }
        if get(&m, "domainStrategy") == "IpIfNonMatch" {
            out.push("set=domainStrategy\tAsIs".into());
        }
        if get(&m, "torSnowflakeRendezvous") == "amp" {
            out.push("set=torSnowflakeRendezvous\tcdn77".into());
        }
    }
    if !flag(&m, "defaultsVersionOk") {
        out.push("put=routing_defaults_version\t3".into());
    }
    if flag(&m, "hasStored") && !flag(&m, "designVersionOk") {
        if get(&m, "appDesign") != "Noir" || flag(&m, "designWasPortal") {
            out.push("set=appDesign\tNoir".into());
        }
        out.push("put=design_version\tbento".into());
    }
    if !flag(&m, "modeVersionOk") {
        out.push("set=runMode\tSystemProxy".into());
        out.push("put=run_mode_version\t2".into());
    } else if !flag(&m, "hasStored") {
        out.push("set=runMode\tSystemProxy".into());
    }
    out.join("\n")
}

/// SettingsRepository.update persist decision: ephemeral mode writes
/// only its own toggle; normal persist forces lan_share_auth=true
/// and removes the legacy real_origin_* keys.
pub fn settings_persist_decision(input: &str) -> String {
    let m = parse_kv(input);
    if flag(&m, "ephemeralMode") {
        kv_out(&[
            ("action", "ephemeral_toggle_only".into()),
            ("put", "ephemeral_mode=1".into()),
        ])
    } else {
        kv_out(&[
            ("action", "persist_all".into()),
            ("forceLanShareAuth", "1".into()),
            ("removeKeys", "real_origin_code,real_origin_label".into()),
        ])
    }
}

/// Stored-value decoding decisions (no secret values cross):
/// enum fallback, ARGB -1<->null, sealed-string reseal decision,
/// language tag, rulesets/routes JSON fallback, AI/bento/glass/noir
/// JSON fallback. kv carries presence/validity flags only.
pub fn settings_value_decode_decision(input: &str) -> String {
    let m = parse_kv(input);
    let enum_value = {
        let allowed: Vec<&str> = get(&m, "enumAllowed").split(',').collect();
        if allowed.contains(&get(&m, "enumValue")) {
            get(&m, "enumValue")
        } else {
            get(&m, "enumDefault")
        }
    };
    let argb = match get(&m, "argbStored").parse::<i64>() {
        Ok(-1) | Err(_) => String::new(),
        Ok(v) => v.to_string(),
    };
    let sealed = if !flag(&m, "sealedPresent") {
        "fallback"
    } else if !flag(&m, "sealedOpens") {
        "fallback"
    } else if !flag(&m, "sealedIsSealed") && flag(&m, "sealedNonEmpty") {
        "use_and_reseal"
    } else {
        "use"
    };
    let language_tag = match get(&m, "language") {
        "English" => "en",
        "Persian" => "fa",
        "Chinese" => "zh",
        "Russian" => "ru",
        "Spanish" => "es",
        _ => "",
    };
    kv_out(&[
        ("enumValue", enum_value.into()),
        ("argb", argb),
        (
            "argbStoredOut",
            if get(&m, "argbValue").is_empty() {
                "-1".into()
            } else {
                get(&m, "argbValue").into()
            },
        ),
        ("sealedAction", sealed.into()),
        ("languageTag", language_tag.into()),
        (
            "jsonAction",
            if flag(&m, "jsonPresent") && flag(&m, "jsonDecodes") {
                "use_decoded"
            } else {
                "use_default"
            }
            .into(),
        ),
        (
            "uiScale",
            format_float(ui_scale_clamp(parse_float(get(&m, "uiScale")))),
        ),
    ])
}

/// AppSettings derived flags + SettingsBridge.lanShare gate.
/// Password crosses as length only; LAN sharing is fail-closed
/// (auth mandatory, password >= 16 chars, username trimmed).
pub fn settings_derived_decision(input: &str) -> String {
    let m = parse_kv(input);
    let vpn = get(&m, "runMode") == "Vpn";
    let forced = vpn; // useHevTun is hardcoded true
    let pw_len: i64 = get(&m, "socksPasswordLength").parse().unwrap_or(0);
    let lan_share =
        flag(&m, "proxySharing") && !get(&m, "socksUsername").trim().is_empty() && pw_len >= 16;
    kv_out(&[
        ("useHevTun", "1".into()),
        ("isVpnMode", (vpn as u8).to_string()),
        ("localProxyForced", (forced as u8).to_string()),
        (
            "effectiveLocalProxy",
            ((flag(&m, "enableLocalProxy") || forced) as u8).to_string(),
        ),
        ("lanShare", (lan_share as u8).to_string()),
        (
            "lanShareUsername",
            if lan_share {
                get(&m, "socksUsername").trim().into()
            } else {
                String::new()
            },
        ),
        ("lanShareAuth", "1".into()),
    ])
}

// ---------- dispatch (for later brain_call wiring) ----------

/// Op names are `m15_*` so wiring cannot shadow existing brain ops.
/// Raw-text ops take the whole input as the payload; kv ops parse it.
/// Returns None for unknown ops (Kotlin fallback stays in charge).
pub fn migration15_call(op: &str, input: &str) -> Option<String> {
    Some(match op {
        "m15_backup_envelope" => backup_envelope_decision(input),
        "m15_backup_export_scrub" => backup_export_scrub_plan(input),
        "m15_backup_password" => backup_password_decision(input),
        "m15_imported_settings_sanitize" => imported_settings_sanitize(input),
        "m15_qr_payload" => qr_payload_decision(input),
        "m15_restore_backup_plan" => restore_backup_plan(input),
        "m15_classify_import" => classify_import_payload(input),
        "m15_subscription_url_in" => subscription_url_in(input).unwrap_or_default(),
        "m15_sole_url_in" => sole_url_in(input).unwrap_or_default(),
        "m15_import_bodies" => import_bodies_plan(input),
        "m15_import_placement" => import_placement_decision(input),
        "m15_preset_subscription_id" => preset_subscription_id(input.trim()),
        "m15_archive_import_plan" => archive_import_plan(input),
        "m15_deep_link_preview" => deep_link_preview_decision(input),
        "m15_subscription_userinfo" => subscription_userinfo_parse(input),
        "m15_subscription_title" => subscription_title_decode(input).unwrap_or_default(),
        "m15_subscription_headers" => subscription_headers_parse(input),
        "m15_subscription_with_meta" => subscription_with_meta_decision(input),
        "m15_subscription_add_fields" => subscription_add_fields(input),
        "m15_subscription_edit_fields" => subscription_edit_fields(input),
        "m15_subscription_existing_match" => subscription_existing_match(input),
        "m15_subscription_update_precheck" => subscription_update_precheck(input),
        "m15_resolve_user_agent" => resolve_user_agent(input),
        "m15_subscription_fallback_uas" => subscription_fallback_user_agents(input),
        "m15_subscription_update_all" => subscription_update_all_candidates(input),
        "m15_subscription_after_update" => subscription_after_update_plan(input),
        "m15_reused_identities" => reused_identities_plan(input),
        "m15_commit_staged" => commit_staged_plan(input),
        "m15_active_after_update" => active_after_update_decision(input),
        "m15_sort_by_test_results" => sort_by_test_results_plan(input),
        "m15_remove_duplicates" => remove_duplicates_plan(input),
        "m15_keep_as_valid" => keep_as_valid_decision(input),
        "m15_reorder" => reorder_plan(input),
        "m15_geo_code_gate" => geo_code_gate_decision(input),
        "m15_usable_rules" => usable_rules_plan(input),
        "m15_missing_geo_codes" => missing_geo_codes_plan(input),
        "m15_looks_like_address" => (looks_like_address(input.trim()) as u8).to_string(),
        "m15_routing_migration" => routing_migration_decision(input),
        "m15_geo_source_for_country" => geo_files_source_for_country(input.trim()).to_string(),
        "m15_region_direct_dns" => region_direct_dns(input.trim()),
        "m15_routing_preset_rules" => routing_preset_rules(input.trim()),
        "m15_routing_for_region" => routing_for_region(input),
        "m15_routing_preset_apply" => routing_preset_apply_plan(input),
        "m15_ruleset_item" => ruleset_item_decision(input),
        "m15_compare_versions" => {
            let m = parse_kv(input);
            compare_versions(get(&m, "a"), get(&m, "b")).to_string()
        }
        "m15_version_from_tag" => version_from_tag(input.trim()).unwrap_or_default(),
        "m15_update_apk_asset" => update_apk_asset_decision(input),
        "m15_release_notes" => release_notes_from(input),
        "m15_play_listing_parse" => play_listing_parse(input),
        "m15_nudge" => nudge_decision(input),
        "m15_profile_load_migration" => profile_load_migration_decision(input),
        "m15_corrupt_store" => corrupt_store_decision(input),
        "m15_settings_storage_migration" => settings_storage_migration_plan(input),
        "m15_desktop_settings_migration" => desktop_settings_migration_plan(input),
        "m15_settings_persist" => settings_persist_decision(input),
        "m15_settings_value_decode" => settings_value_decode_decision(input),
        "m15_settings_derived" => settings_derived_decision(input),
        "m15_import_pasted" => {
            // First line: importCount,importDuplicates; rest is text.
            let (head, text) = input.split_once('\n').unwrap_or((input, ""));
            let mut it = head.split(',');
            let count: i64 = it.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let dupes: i64 = it.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            import_pasted_decision(text, count, dupes)
        }
        "m15_routing_from_legacy" => {
            let mut parts = input.splitn(3, "\n@@\n");
            let block = parts.next().unwrap_or("");
            let direct = parts.next().unwrap_or("");
            let proxy = parts.next().unwrap_or("");
            routing_from_legacy(block, direct, proxy)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(s: &str) -> BTreeMap<String, String> {
        parse_kv(s)
    }

    // ----- backup envelope / scrub / sanitize (round-trip first) -----

    #[test]
    fn envelope_routes_fixed() {
        let enc = backup_envelope_decision(
            r#"{"zedsecureEncryptedBackup":1,"kdf":"PBKDF2-HMAC-SHA256","salt":"AA==","iv":"AA==","body":"AA=="}"#,
        );
        assert_eq!(get(&kv(&enc), "route"), "encrypted_password");
        let app = backup_envelope_decision(
            r#"{"zedsecureBackup":1,"settings":{},"subscriptions":[],"profiles":[]}"#,
        );
        assert_eq!(get(&kv(&app), "route"), "app_backup");
        assert_eq!(get(&kv(&app), "plaintext"), "1");
        let settings = backup_envelope_decision(r#"{"zedsecureSettings":1,"settings":{}}"#);
        assert_eq!(get(&kv(&settings), "route"), "settings_only");
    }

    #[test]
    fn envelope_boundary_and_corrupt() {
        // version 0 / negative / missing: AppBackup rejects.
        for text in [
            r#"{"zedsecureBackup":0,"settings":{}}"#,
            r#"{"zedsecureBackup":-2,"settings":{}}"#,
            r#"{"settings":{}}"#,
            "",
            "not json at all",
            r#"{"zedsecureBackup":"#,
        ] {
            assert_eq!(
                get(&kv(&backup_envelope_decision(text)), "route"),
                "invalid",
                "{text}"
            );
        }
        // Quoted version salvages (fallback contentOrNull path).
        let quoted = backup_envelope_decision(r#"{"zedsecureBackup":"2","settings":{}}"#);
        assert_eq!(get(&kv(&quoted), "route"), "app_backup");
        // Settings mark without settings body is invalid; version
        // value itself is unchecked by Kotlin (quirk).
        assert_eq!(
            get(
                &kv(&backup_envelope_decision(r#"{"zedsecureSettings":99}"#)),
                "route"
            ),
            "invalid"
        );
        assert_eq!(
            get(
                &kv(&backup_envelope_decision(
                    r#"{"zedsecureSettings":99,"settings":{}}"#
                )),
                "route"
            ),
            "settings_only"
        );
        // Corrupt app backup falls back to settings-only attempt.
        let both = backup_envelope_decision(
            r#"{"zedsecureBackup":1,"zedsecureSettings":1,"settings":{}}"#,
        );
        assert_eq!(get(&kv(&both), "fallbackRoute"), "settings_only");
    }

    #[test]
    fn export_scrub_plans() {
        let app = kv(&backup_export_scrub_plan("kind=app\nhasActiveId=1"));
        assert_eq!(get(&app, "excludeGeph"), "1");
        assert_eq!(get(&app, "resetAi"), "1");
        assert_eq!(get(&app, "includeActiveId"), "1");
        assert_eq!(get(&app, "requiresEncryption"), "1");
        let app_no_active = kv(&backup_export_scrub_plan("kind=app\nhasActiveId=0"));
        assert_eq!(get(&app_no_active, "includeActiveId"), "0");
        let settings = kv(&backup_export_scrub_plan("kind=settings"));
        assert_eq!(get(&settings, "clearTorOwnBridges"), "1");
        assert_eq!(get(&settings, "clearAiSealedKeys"), "1");
        assert_eq!(get(&settings, "resetAi"), "0");
    }

    #[test]
    fn old_plaintext_backup_secret_never_restored() {
        // An old backup carrying plaintext secrets: all cleared,
        // design forced Noir, valid fields preserved.
        let out = kv(&imported_settings_sanitize(
            "socksPassword=hunter2\ntorOwnBridges=obfs4 1.2.3.4:443\naiSealedKeys=abc\nappDesign=Glass\nthemeMode=Dark\nsocksUsername=lan\nuiScale=9",
        ));
        assert_eq!(get(&out, "socksPassword"), "");
        assert_eq!(get(&out, "torOwnBridges"), "");
        assert_eq!(get(&out, "aiSealedKeys"), "");
        assert_eq!(get(&out, "appDesign"), "Noir");
        assert_eq!(get(&out, "themeMode"), "Dark");
        assert_eq!(get(&out, "socksUsername"), "lan");
        assert_eq!(get(&out, "uiScale"), "2.0");
        assert_eq!(get(&out, "lanShareAuth"), "1");
    }

    #[test]
    fn sanitize_corrupt_enums_and_scale() {
        let out = kv(&imported_settings_sanitize(
            "themeMode=Neon\nrunMode=\nuiScale=NaN\nautoSelectExcludedCountries=ir, USA, cn ,x",
        ));
        assert_eq!(get(&out, "themeMode"), "System");
        assert_eq!(get(&out, "runMode"), "Vpn");
        assert_eq!(get(&out, "uiScale"), "1.0");
        assert_eq!(get(&out, "autoSelectExcludedCountries"), "IR,CN");
        assert_eq!(ui_scale_clamp(0.1), 0.5);
        assert_eq!(ui_scale_clamp(f32::INFINITY), 2.0);
    }

    #[test]
    fn backup_password_boundary() {
        assert_eq!(
            get(
                &kv(&backup_password_decision("passwordLength=11")),
                "accepted"
            ),
            "0"
        );
        assert_eq!(
            get(
                &kv(&backup_password_decision("passwordLength=12")),
                "accepted"
            ),
            "1"
        );
        assert_eq!(
            get(
                &kv(&backup_password_decision("passwordLength=abc")),
                "accepted"
            ),
            "0"
        );
    }

    // ----- restore merge round-trip -----

    #[test]
    fn restore_round_trip_dedupe_and_geph() {
        let plan = restore_backup_plan(
            "activeId=p9\nactiveExists=0\n\
             existingSub=s1\thttps://feed.example/sub\t\n\
             existingProfile=p1\t1\tvless://a\n\
             incomingSub=s1\thttps://feed.example/sub\t\n\
             incomingSub=s2\thttps://feed.example/sub\t\n\
             incomingSub=s3\thttps://new.example/sub\t\n\
             incomingSub=g1\t\tgeph\n\
             incomingProfile=p2\ts1\t0\t0\t1\tvless://b\n\
             incomingProfile=p3\ts3\t0\t0\t1\tvless://a\n\
             incomingProfile=p4\ts3\t1\t0\t1\tvless://a\n\
             incomingProfile=p5\tghost\t0\t0\t0\t\n\
             incomingProfile=p6\ts3\t0\t1\t1\tgeph://x\n\
             incomingProfile=p9\ts3\t0\t0\t1\tvless://z",
        );
        // s1 present feed, s2 same url present, s3 added, g1 geph out.
        assert!(plan.contains("addedSubscriptions=1"), "{plan}");
        assert!(plan.contains("addSub=s3"), "{plan}");
        assert!(plan.contains("presentFeed=s1"), "{plan}");
        assert!(plan.contains("presentFeed=s2"), "{plan}");
        // p2 skipped (present feed), p3 dup payload, p4 locked kept,
        // p5 orphan sub cleared, p6 geph out, p9 added + adopted.
        assert!(plan.contains("addedServers=3"), "{plan}");
        assert!(plan.contains("addProfile=p4\ts3"), "{plan}");
        assert!(plan.contains("addProfile=p5\t\n"), "{plan}");
        assert!(plan.contains("setActive=p9"), "{plan}");
    }

    #[test]
    fn restore_active_not_stolen_and_empty() {
        let plan = restore_backup_plan(
            "activeId=p1\nactiveExists=1\nexistingProfile=p1\t0\t\nincomingProfile=p1\t\t0\t0\t0\t",
        );
        assert!(plan.contains("addedServers=0"), "{plan}");
        assert!(
            plan.contains("setActive=\n") || plan.ends_with("setActive="),
            "{plan}"
        );
        let empty = restore_backup_plan("");
        assert!(empty.contains("addedSubscriptions=0"));
        assert!(empty.contains("addedServers=0"));
    }

    // ----- QR -----

    fn qr_chunk_text(total: u8, index: u8, data: &[u8]) -> String {
        let mut raw = vec![0x07, 0xc0, total, index];
        raw.extend_from_slice(&(data.len() as i32).to_be_bytes());
        raw.extend_from_slice(data);
        base64_url_encode_nopad(&raw)
    }

    #[test]
    fn amnezia_qr_round_trip_out_of_order_and_reset() {
        let mut asm = AmneziaQrAssembler::new();
        assert_eq!(asm.offer(&qr_chunk_text(2, 1, b"world")), None);
        assert_eq!(asm.received(), 1);
        assert_eq!(asm.expected(), 2);
        let whole = asm.offer(&qr_chunk_text(2, 0, b"hello ")).unwrap();
        assert_eq!(
            base64_decode_strict(&whole).unwrap(),
            b"hello world".to_vec()
        );
        // Different total resets the set.
        let mut asm2 = AmneziaQrAssembler::new();
        assert_eq!(asm2.offer(&qr_chunk_text(3, 0, b"a")), None);
        assert_eq!(asm2.offer(&qr_chunk_text(1, 0, b"solo")).is_some(), true);
        assert_eq!(asm2.expected(), 1);
    }

    #[test]
    fn amnezia_qr_corrupt() {
        assert!(amnezia_qr_chunk("!!!not-base64!!!").is_none());
        assert!(amnezia_qr_chunk(&qr_chunk_text(0, 0, b"x")).is_none());
        assert!(amnezia_qr_chunk(&qr_chunk_text(2, 2, b"x")).is_none());
        // Bad magic.
        let mut raw = vec![0x00, 0x01, 1, 0];
        raw.extend_from_slice(&1i32.to_be_bytes());
        raw.push(b'x');
        assert!(amnezia_qr_chunk(&base64_url_encode_nopad(&raw)).is_none());
        // Length overruns buffer.
        let mut raw = vec![0x07, 0xc0, 1, 0];
        raw.extend_from_slice(&99i32.to_be_bytes());
        raw.push(b'x');
        assert!(amnezia_qr_chunk(&base64_url_encode_nopad(&raw)).is_none());
        assert_eq!(
            get(&kv(&qr_payload_decision("vless://example")), "route"),
            "import_pasted"
        );
        assert_eq!(
            get(
                &kv(&qr_payload_decision(&qr_chunk_text(2, 0, b"a"))),
                "route"
            ),
            "amnezia_chunk"
        );
    }

    // ----- subscription payloads -----

    #[test]
    fn subscription_url_and_sole_url() {
        assert_eq!(
            subscription_url_in(" https://feed.example/sub "),
            Some("https://feed.example/sub".into())
        );
        assert_eq!(subscription_url_in("http://feed.example/sub"), None);
        assert_eq!(
            subscription_url_in("https://a.example https://b.example"),
            None
        );
        // Format chars (zero-width) are stripped before the check.
        assert_eq!(
            subscription_url_in("\u{200b}https://feed.example/sub"),
            Some("https://feed.example/sub".into())
        );
        assert_eq!(
            sole_url_in("see (https://feed.example/sub)."),
            Some("https://feed.example/sub".into())
        );
        assert_eq!(
            sole_url_in("https://a.example/x and https://b.example/y"),
            None
        );
        assert_eq!(
            sole_url_in("https://a.example/x https://a.example/x"),
            Some("https://a.example/x".into())
        );
        assert_eq!(sole_url_in("no links"), None);
    }

    #[test]
    fn import_pasted_routes() {
        let sub = kv(&import_pasted_decision("https://feed.example/sub", 0, 0));
        assert_eq!(get(&sub, "route"), "subscription_url");
        assert_eq!(get(&sub, "keepIfUnreachable"), "1");
        let kept = kv(&import_pasted_decision("vless://x", 1, 0));
        assert_eq!(get(&kept, "route"), "import_text_result");
        let dup = kv(&import_pasted_decision("vless://x", 0, 2));
        assert_eq!(get(&dup, "route"), "import_text_result");
        let embedded = kv(&import_pasted_decision(
            "get it: https://feed.example/sub !",
            0,
            0,
        ));
        assert_eq!(get(&embedded, "route"), "subscription_url");
        assert_eq!(get(&embedded, "keepIfUnreachable"), "0");
    }

    #[test]
    fn classify_import_order() {
        assert_eq!(
            get(&kv(&classify_import_payload("  ")), "route"),
            "error_empty"
        );
        assert_eq!(
            get(&kv(&classify_import_payload("ssh://u@h")), "route"),
            "ssh_lines"
        );
        assert_eq!(
            get(&kv(&classify_import_payload("zedsecure://abc")), "route"),
            "zed_link"
        );
        assert_eq!(
            get(&kv(&classify_import_payload("ssd://abc")), "route"),
            "ssd_subscription"
        );
        assert_eq!(
            get(&kv(&classify_import_payload("vpn://abc")), "route"),
            "amnezia"
        );
        assert_eq!(
            get(
                &kv(&classify_import_payload(r#"{"containers":[]}"#)),
                "route"
            ),
            "amnezia"
        );
        assert_eq!(
            get(
                &kv(&classify_import_payload(
                    "[Interface]\nPrivateKey=x\n[Peer]\nPublicKey=y"
                )),
                "route"
            ),
            "wireguard_conf"
        );
        assert_eq!(
            get(
                &kv(&classify_import_payload("proxies:\n  - name: a")),
                "route"
            ),
            "clash_yaml"
        );
        assert_eq!(
            get(
                &kv(&classify_import_payload(r#"{"outbounds":[]}"#)),
                "route"
            ),
            "json_body"
        );
    }

    #[test]
    fn headers_parse_fixed_boundary_corrupt() {
        let out = kv(&subscription_headers_parse(
            "header=Subscription-Userinfo\tupload=100; download=200.9; total=1000; expire=1893456000\n\
             header=profile-title\tbase64:TXkgRmVlZA==\n\
             header=profile-update-interval\t999\n\
             header=support-url\thttps://support.example\n\
             header=profile-web-page-url\tftp://nope",
        ));
        assert_eq!(get(&out, "upload"), "100");
        assert_eq!(get(&out, "download"), "200");
        assert_eq!(get(&out, "total"), "1000");
        assert_eq!(get(&out, "expireAt"), "1893456000000");
        assert_eq!(get(&out, "title"), "My Feed");
        assert_eq!(get(&out, "updateIntervalHours"), "168");
        assert_eq!(get(&out, "supportUrl"), "https://support.example");
        assert_eq!(get(&out, "webPageUrl"), "");
        assert_eq!(get(&out, "isEmpty"), "0");
        // Corrupt numbers dropped; zero total/expire cleared.
        let bad = kv(&subscription_userinfo_parse(
            "upload=-5; download=NaN; total=0; expire=0; junk; =7",
        ));
        assert_eq!(get(&bad, "upload"), "");
        assert_eq!(get(&bad, "total"), "");
        assert_eq!(get(&bad, "expireAt"), "");
        // Millis expire stays millis.
        let ms = kv(&subscription_userinfo_parse("expire=1893456000000"));
        assert_eq!(get(&ms, "expireAt"), "1893456000000");
        assert_eq!(
            subscription_title_decode("  spaced   title "),
            Some("spaced title".into())
        );
        assert_eq!(subscription_title_decode("base64:!!!"), None);
        assert_eq!(subscription_title_decode(""), None);
    }

    #[test]
    fn subscription_fields_and_precheck() {
        let add = kv(&subscription_add_fields(
            "name=\nurl=https://feed.example/very/long/path/that/goes/on/and/on\nuserAgent= Custom/1 ",
        ));
        assert_eq!(get(&add, "name").chars().count(), 40);
        assert_eq!(get(&add, "userAgent"), "Custom/1");
        let group = kv(&subscription_add_fields("group=1\nname= "));
        assert_eq!(get(&group, "name"), "Group");
        let edit = kv(&subscription_edit_fields(
            "name=Old\nnewName=\nurl=geph://placeholder\nnewUrl=https://evil.example\nisGeph=1",
        ));
        assert_eq!(get(&edit, "name"), "Old");
        assert_eq!(get(&edit, "url"), "geph://placeholder");
        assert_eq!(get(&edit, "renameAccepted"), "0");
        assert_eq!(
            get(
                &kv(&subscription_update_precheck(
                    "exists=1\nisGeph=0\nurl=http://x"
                )),
                "action"
            ),
            "error_https_required"
        );
        assert_eq!(
            get(
                &kv(&subscription_update_precheck("exists=1\nisGeph=1\nurl=")),
                "action"
            ),
            "geph_reinstall"
        );
        assert_eq!(
            get(
                &kv(&subscription_update_precheck("exists=1\nurl= ")),
                "action"
            ),
            "noop_zero"
        );
        assert_eq!(
            get(&kv(&subscription_update_precheck("exists=0")), "action"),
            "error_unknown_subscription"
        );
    }

    #[test]
    fn user_agent_ladder() {
        let resolved = kv(&resolve_user_agent(
            "userAgent=SFA/1.14.4 (sing-box 1.14.4)\ndefaultUa=v2rayNG/3.4.31",
        ));
        assert_eq!(get(&resolved, "userAgent"), SING_BOX_UA);
        let ladder = subscription_fallback_user_agents(
            "primaryUa=v2rayNG/3.4.31\ndefaultUa=v2rayNG/3.4.31\naltUa=ZedSecure/3.4.31",
        );
        assert!(ladder.contains("ua0=ZedSecure/3.4.31"), "{ladder}");
        assert!(ladder.contains("addMissingProtocols=1"), "{ladder}");
        let ladder2 = subscription_fallback_user_agents(
            "primaryUa=Custom/1\ndefaultUa=v2rayNG/3.4.31\naltUa=ZedSecure/3.4.31",
        );
        assert!(ladder2.contains("ua0=v2rayNG/3.4.31"), "{ladder2}");
        assert!(ladder2.contains("addMissingProtocols=0"), "{ladder2}");
    }

    #[test]
    fn with_meta_rename_rules() {
        let renamed = kv(&subscription_with_meta_decision(
            "name=https://feed.example/sub\nurl=https://feed.example/sub\ntitle=Feed Title",
        ));
        assert_eq!(get(&renamed, "name"), "Feed Title");
        let kept = kv(&subscription_with_meta_decision(
            "name=Mine\nurl=https://feed.example/sub\ntitle=Feed Title",
        ));
        assert_eq!(get(&kept, "name"), "Mine");
    }

    // ----- server selection -----

    #[test]
    fn reused_identities_tiers() {
        let plan = reused_identities_plan(
            "previous=o1\tAlpha\ta.example\t443\t1\tvless://a\n\
             previous=o2\tBeta\tb.example\t8443\t0\t\n\
             previous=o3\tGamma\tc.example\t443\t0\t\n\
             fresh=f1\tRenamed\tz.example\t1\t1\tvless://a\n\
             fresh=f2\tBeta\tb.example\t8443\t0\t\n\
             fresh=f3\tGamma\td.example\t2\t0\t\n\
             fresh=f4\tGamma\te.example\t3\t0\t",
        );
        assert!(plan.contains("match=f1\to1"), "{plan}");
        assert!(plan.contains("match=f2\to2"), "{plan}");
        assert!(plan.contains("match=f3\to3"), "{plan}");
        // o3 already taken by f3: f4 stays fresh.
        assert!(
            plan.contains("match=f4\t\n") || plan.ends_with("match=f4\t"),
            "{plan}"
        );
    }

    #[test]
    fn commit_staged_placement() {
        let plan = commit_staged_plan(
            "subscriptionId=s1\nstagingId=staging:s1\n\
             profile=a\t\nprofile=old1\ts1\nprofile=old2\ts1\nprofile=b\t\nprofile=new1\tstaging:s1",
        );
        let ids: Vec<&str> = plan.lines().filter(|l| l.starts_with("id=")).collect();
        assert_eq!(ids, vec!["id=a", "id=new1", "id=b"]);
        let append = commit_staged_plan(
            "subscriptionId=s1\nstagingId=staging:s1\nprofile=a\t\nprofile=new1\tstaging:s1",
        );
        assert!(append.contains("at=1"), "{append}");
    }

    #[test]
    fn active_after_update_branches() {
        // Previous active survived but something else got selected.
        let back = kv(&active_after_update_decision(
            "previousActive=p1\nactiveNow=p2\npreviousActiveExists=1\nactiveNowExists=1",
        ));
        assert_eq!(get(&back, "setActive"), "p1");
        // Previous active gone, fresh same-name wins.
        let fresh = kv(&active_after_update_decision(
            "previousActive=p1\nactiveNow=\npreviousActiveExists=0\nactiveNowExists=0\npreviousActiveName=Alpha\nfirstProfileId=x\nfresh=n1\tBeta\nfresh=n2\tAlpha",
        ));
        assert_eq!(get(&fresh, "setActive"), "n2");
        // No previous active: untouched.
        let none = kv(&active_after_update_decision(
            "previousActive=\nactiveNow=p2",
        ));
        assert_eq!(get(&none, "setActive"), "");
    }

    #[test]
    fn sort_dedupe_valid_reorder() {
        let sorted = sort_by_test_results_plan(
            "profile=a\t0\t300\nprofile=b\t1\t10\nprofile=c\t0\t\nprofile=d\t0\t100\nprofile=e\t0\t-1",
        );
        let ids: Vec<&str> = sorted.lines().collect();
        assert_eq!(ids, vec!["id=d", "id=a", "id=c", "id=e", "id=b"]);
        let dedupe = remove_duplicates_plan(
            "activeId=b\nprofile=a\tkey1\t0\nprofile=b\tkey1\t0\nprofile=c\tkey1\t1\nprofile=d\tkey2\t0",
        );
        assert!(dedupe.contains("removed=1"), "{dedupe}");
        assert!(dedupe.contains("keep=b"), "{dedupe}");
        assert!(dedupe.contains("keep=c"), "{dedupe}");
        assert_eq!(
            get(
                &kv(&keep_as_valid_decision(
                    "address=-\nport=443\nconfigBuilds=1"
                )),
                "keep"
            ),
            "0"
        );
        assert_eq!(
            get(
                &kv(&keep_as_valid_decision(
                    "isLocked=1\naddress=\nport=0\nconfigBuilds=0"
                )),
                "keep"
            ),
            "1"
        );
        assert_eq!(
            get(
                &kv(&keep_as_valid_decision(
                    "address=a.example\nport=443\nlastPingMs=-2\nconfigBuilds=1"
                )),
                "keep"
            ),
            "0"
        );
        let reordered = reorder_plan("profile=a\nprofile=b\nprofile=c\nshownIds=c,a");
        assert_eq!(reordered, "id=c\nid=b\nid=a");
    }

    // ----- geo / rules -----

    #[test]
    fn geo_gate_and_usable() {
        let gate = kv(&geo_code_gate_decision(
            "entry=geosite:CN@ads\nhasCodes=1\nsiteCodes=CN,IR\nipCodes=IR",
        ));
        assert_eq!(get(&gate, "allowsDomain"), "1");
        let gate2 = kv(&geo_code_gate_decision(
            "entry=!geoip:!private\nhasCodes=1\nsiteCodes=\nipCodes=PRIVATE",
        ));
        assert_eq!(get(&gate2, "allowsIp"), "1");
        let usable = usable_rules_plan(
            "geoAssetsAvailable=0\nhasCodes=1\nsiteCodes=CN\nipCodes=CN\n\
             domain=geosite:cn\t0\ndomain=example.com\t0\ndomain=bad\t1\n\
             ip=geoip:cn\t0\nip=1.2.3.0/24\t0",
        );
        assert!(!usable.contains("geosite:cn"), "{usable}");
        assert!(usable.contains("domain=example.com"), "{usable}");
        assert!(usable.contains("ip=1.2.3.0/24"), "{usable}");
        assert!(!usable.contains("geoip:cn"), "{usable}");
    }

    #[test]
    fn legacy_partition_and_migration() {
        let legacy = routing_from_legacy(
            "ads.example, 10.0.0.0/8\n# comment\ngeoip:private",
            "domain:ir",
            "",
        );
        assert!(
            legacy.contains("rule=legacy-block-domain\tCustom block\tblock\tads.example\t"),
            "{legacy}"
        );
        assert!(
            legacy
                .contains("legacy-block-ip\tCustom block (IPs)\tblock\t\t10.0.0.0/8,geoip:private"),
            "{legacy}"
        );
        assert!(legacy.contains("legacy-direct-domain"), "{legacy}");
        assert!(looks_like_address("2001:db8::1"));
        assert!(!looks_like_address("geosite:cn"));
        assert!(!looks_like_address("example.com"));
        let seed = kv(&routing_migration_decision(
            "routingSeeded=0\nregion=ru\nrulesetsEmpty=1\ncustomProxyBlank=1\ncustomDirectBlank=1\ncustomBlockBlank=1\ngeoFilesSource=Loyalsoldier\nregionCode=\ncountry=CN",
        ));
        assert_eq!(get(&seed, "seed"), "seed_preset");
        assert_eq!(get(&seed, "seedPreset"), "RussiaWhitelist");
        assert_eq!(get(&seed, "geoFilesSourceAfter"), "Loyalsoldier");
        // Runetfreedom is never overridden by matchGeoSource.
        let keep = kv(&routing_migration_decision(
            "geoFilesSource=Runetfreedom\nregionCode=IR",
        ));
        assert_eq!(get(&keep, "geoFilesSourceAfter"), "Runetfreedom");
    }

    #[test]
    fn presets_and_region() {
        let iran = routing_preset_rules("IranWhitelist");
        assert_eq!(iran.lines().count(), 7);
        assert!(iran.contains("geosite:category-ir"));
        let region = routing_for_region("code=DE");
        assert!(region.contains("Bypass DE domains"), "{region}");
        assert!(region.contains("geoip:de"), "{region}");
        let proxy_all = routing_for_region("code=IR\nproxyAll=1");
        assert!(proxy_all.contains("Proxy everything else"), "{proxy_all}");
        assert!(!proxy_all.contains("Bypass Iran"), "{proxy_all}");
        let no_local = routing_for_region("code=IR\ndirectLocal=0");
        assert!(!no_local.contains("Bypass Iran"), "{no_local}");
        assert_eq!(geo_files_source_for_country(" cn "), "Loyalsoldier");
        assert_eq!(geo_files_source_for_country(""), "FDeghy");
        let item = kv(&ruleset_item_decision(
            "outboundTag=profile:abc\ndomain=example.com\nnetworkType=wifi,bogus\ncurrentNetworkType=cellular",
        ));
        assert_eq!(get(&item, "profileId"), "abc");
        assert_eq!(get(&item, "appliesOn"), "0");
        assert_eq!(get(&item, "networkTypeFiltered"), "wifi");
    }

    // ----- upgrade -----

    #[test]
    fn versions_and_assets() {
        assert_eq!(compare_versions("3.4.31", "3.4.9"), 1);
        assert_eq!(compare_versions("v3.4", "3.4.0"), 0);
        assert_eq!(compare_versions("3.4.31-aether-rust", "3.4.31"), 0);
        assert_eq!(
            version_from_tag("v3.4.31-aether-rust"),
            Some("3.4.31".into())
        );
        assert_eq!(version_from_tag("release-7"), None);
        let asset = kv(&update_apk_asset_decision(
            "version=3.4.31\nabis=arm64-v8a,armeabi-v7a\n\
             asset=ZedSecure-3.4.31-arm64-v8a.apk\thttps://dl/old\n\
             asset=ZedSecure-Aether-3.4.31-armeabi-v7a.apk\thttps://dl/new\n\
             asset=ZedSecure-3.4.31-universal.apk\thttps://dl/uni",
        ));
        // Aether branding for any ABI beats old branding.
        assert_eq!(get(&asset, "downloadUrl"), "https://dl/new");
    }

    #[test]
    fn release_notes_and_play_parse() {
        let notes = release_notes_from(
            "intro\n### What's new\n- **Faster** [link](https://x) `code`\n* Second\n\n\n<sub>footer</sub>\n### Other",
        );
        assert_eq!(notes, "• Faster link code\n• Second");
        assert_eq!(release_notes_from("no section"), "");
        let html = "[[[\"3.4.31\"]],[[[ [null,[null,\"Line one<br>Line &amp; two\"]]]";
        let parsed = kv(&play_listing_parse(html));
        assert_eq!(get(&parsed, "versionName"), "3.4.31");
        assert!(play_listing_parse(html).contains("Line & two"));
        assert_eq!(get(&kv(&play_listing_parse("garbage")), "versionName"), "");
    }

    #[test]
    fn nudge_gates() {
        let first = kv(&nudge_decision("nowMs=1000\nlastUpdateCheckMs=0"));
        assert_eq!(get(&first, "stampLastCheckOnly"), "1");
        assert_eq!(get(&first, "checkDue"), "0");
        let due = kv(&nudge_decision(
            "nowMs=100000000\nlastUpdateCheckMs=1000\nlatestVersion=3.5.0\ncurrentVersion=3.4.31\ndismissedUpdateVersion=3.5.0\ndismissedUpdateAtMs=99900000",
        ));
        assert_eq!(get(&due, "checkDue"), "1");
        assert_eq!(get(&due, "snoozed"), "1");
        assert_eq!(get(&due, "showUpdate"), "0");
        let rate = kv(&nudge_decision(
            "nowMs=100000000\ndistribution=PlayStore\nsuccessfulConnections=5\nratePromptLastShownMs=0",
        ));
        assert_eq!(get(&rate, "showRate"), "1");
        let rate_github = kv(&nudge_decision(
            "nowMs=100000000\ndistribution=GitHub\nsuccessfulConnections=9",
        ));
        assert_eq!(get(&rate_github, "showRate"), "0");
    }

    // ----- settings storage (last) -----

    #[test]
    fn android_storage_migration_once() {
        let plan = settings_storage_migration_plan(
            "direct_dns=223.5.5.5\ndomain_strategy=IpIfNonMatch\ntor_rendezvous=amp\napp_design=Glass",
        );
        assert!(plan.contains("put=direct_dns\tlocalhost"), "{plan}");
        assert!(plan.contains("put=domain_strategy\tAsIs"), "{plan}");
        assert!(plan.contains("put=tor_rendezvous\tcdn77"), "{plan}");
        assert!(plan.contains("put=use_zeptun\t0"), "{plan}");
        assert!(plan.contains("put=chain_fallback\t1"), "{plan}");
        assert!(plan.contains("put=kill_switch\t1"), "{plan}");
        assert!(plan.contains("put=app_design\tNoir"), "{plan}");
        // Already migrated + user turned safety off: sticks.
        let done = settings_storage_migration_plan(
            "routing_defaults_migrated=1\nhev_default_tun=1\nsafety_defaults_v2=1\nsafety_defaults_v1=1\nkill_switch=0\nchain_fallback=0\napp_design=Noir",
        );
        assert_eq!(done, "put=");
        // Custom values are not legacy defaults: untouched.
        let custom = settings_storage_migration_plan(
            "direct_dns=9.9.9.9\ndomain_strategy=IpOnDemand\ntor_rendezvous=cdn77\napp_design=Noir",
        );
        assert!(!custom.contains("direct_dns\t"), "{custom}");
        assert!(custom.contains("routing_defaults_migrated"), "{custom}");
    }

    #[test]
    fn desktop_storage_migration() {
        let plan = desktop_settings_migration_plan(
            "hasStored=1\ndirectDns=223.5.5.5\ngeoFilesSource=Loyalsoldier\ndomainStrategy=IpIfNonMatch\ntorSnowflakeRendezvous=amp\nappDesign=Noir\ndesignWasPortal=1\nrenderingMode=Auto\nhadSoftwareRendering=1",
        );
        assert!(plan.contains("set=directDns\t8.8.8.8"), "{plan}");
        assert!(plan.contains("set=geoFilesSource\tFDeghy"), "{plan}");
        assert!(plan.contains("set=appDesign\tNoir"), "{plan}");
        assert!(plan.contains("set=runMode\tSystemProxy"), "{plan}");
        assert!(plan.contains("renderingMode=Software"), "{plan}");
        let fresh = desktop_settings_migration_plan("hasStored=0");
        assert!(fresh.contains("set=runMode\tSystemProxy"), "{fresh}");
    }

    #[test]
    fn persist_and_derived_and_decode() {
        assert_eq!(
            get(&kv(&settings_persist_decision("ephemeralMode=1")), "action"),
            "ephemeral_toggle_only"
        );
        let derived = kv(&settings_derived_decision(
            "runMode=Vpn\nenableLocalProxy=0\nproxySharing=1\nsocksUsername= lan \nsocksPasswordLength=15",
        ));
        assert_eq!(get(&derived, "effectiveLocalProxy"), "1");
        assert_eq!(get(&derived, "lanShare"), "0");
        let derived2 = kv(&settings_derived_decision(
            "runMode=ProxyOnly\nproxySharing=1\nsocksUsername=lan\nsocksPasswordLength=16",
        ));
        assert_eq!(get(&derived2, "lanShare"), "1");
        assert_eq!(get(&derived2, "localProxyForced"), "0");
        let decode = kv(&settings_value_decode_decision(
            "enumValue=Bogus\nenumAllowed=System,Dark\nenumDefault=System\nargbStored=-1\nsealedPresent=1\nsealedOpens=1\nsealedIsSealed=0\nsealedNonEmpty=1\nlanguage=Persian",
        ));
        assert_eq!(get(&decode, "enumValue"), "System");
        assert_eq!(get(&decode, "argb"), "");
        assert_eq!(get(&decode, "sealedAction"), "use_and_reseal");
        assert_eq!(get(&decode, "languageTag"), "fa");
    }

    #[test]
    fn profile_load_migrations() {
        let out = kv(&profile_load_migration_decision(
            "isAether=1\nname=WARP · Aether\nech=1\nlogLevel=info\ntlsVerify=0\nexitCountry=!IR\nendpointBlank=1\nteamBlank=1\nusStateBlank=1\nsubscriptionId=",
        ));
        assert_eq!(get(&out, "name"), "Aether");
        assert_eq!(get(&out, "ech"), "0");
        assert_eq!(get(&out, "logLevel"), "warn");
        assert_eq!(get(&out, "tlsVerify"), "1");
        assert_eq!(get(&out, "exitCountry"), "");
        // Explicit !IR with endpoint/team/state is kept; done flags stick.
        let kept = kv(&profile_load_migration_decision(
            "isAether=1\naetherSafetyDone=1\naetherTlsDone=1\naetherEmptyExitDone=1\nexitCountry=!IR\nendpointBlank=0\nteamBlank=1\nusStateBlank=1\nsubscriptionId=staging:s1",
        ));
        assert_eq!(get(&kept, "exitCountry"), "!IR");
        assert_eq!(get(&kept, "dropStaging"), "1");
        assert_eq!(get(&kept, "setStoreFlags"), "");
    }

    #[test]
    fn wired_3436_differential_corpus() {
        // 3.4.36 wired ops vs deleted Kotlin bodies.
        // compare_versions incl. Int-overflow segment -> 0 (Kotlin).
        assert_eq!(compare_versions("3.4.36", "3.4.35"), 1);
        assert_eq!(compare_versions("3.4", "3.4.0"), 0);
        assert_eq!(compare_versions("", "1"), -1);
        assert_eq!(compare_versions("v2", "v10"), -1);
        assert_eq!(compare_versions("9999999999", "1"), -1);
        assert_eq!(compare_versions("سلام", "خراب"), 0);
        // subscription_url_in: https only, no whitespace, format chars.
        assert_eq!(subscription_url_in(" https://a.b/c ").as_deref(), Some("https://a.b/c"));
        assert_eq!(subscription_url_in("http://a.b/c"), None);
        assert_eq!(subscription_url_in("https://a.b/c d"), None);
        assert_eq!(subscription_url_in("HTTPS://a.b"), Some("HTTPS://a.b".into()));
        assert_eq!(subscription_url_in(""), None);
        // sole_url_in: single distinct URL, trailing punctuation,
        // unicode before the URL must not skew indices.
        assert_eq!(
            sole_url_in("İİİ https://a.b/c.").as_deref(),
            Some("https://a.b/c")
        );
        assert_eq!(sole_url_in("https://a.b https://a.b").as_deref(), Some("https://a.b"));
        assert_eq!(sole_url_in("https://a.b https://c.d"), None);
        assert_eq!(sole_url_in("no url سلام"), None);
        assert_eq!(sole_url_in("https://"), None);
        // preset_subscription_id strip order.
        assert_eq!(preset_subscription_id("staging:extra:s1"), "s1");
        assert_eq!(preset_subscription_id("extra:s1"), "s1");
        assert_eq!(preset_subscription_id("s1"), "s1");
        // resolve_user_agent.
        let out = resolve_user_agent("userAgent=  \ndefaultUa=v2rayNG/1");
        assert!(out.contains("userAgent=v2rayNG/1"), "{out}");
        let out = resolve_user_agent(&format!("userAgent={LEGACY_SING_BOX_UA}\ndefaultUa=x"));
        assert!(out.contains(&format!("userAgent={SING_BOX_UA}")), "{out}");
        let out = resolve_user_agent("userAgent=Custom/1\ndefaultUa=x");
        assert!(out.contains("userAgent=Custom/1"), "{out}");
        // geo source / region DNS.
        assert_eq!(geo_files_source_for_country(" cn "), "Loyalsoldier");
        assert_eq!(geo_files_source_for_country("RU"), "Runetfreedom");
        assert_eq!(geo_files_source_for_country(""), "FDeghy");
        assert!(region_direct_dns("ir").contains("178.22.122.100"));
        assert!(region_direct_dns("XX").contains("name=\n") || region_direct_dns("XX").contains("name="));
        // remove_duplicates: locked kept, active displaces keeper.
        let out = remove_duplicates_plan(
            "activeId=2\nprofile=0\tk1\t0\nprofile=1\tk1\t1\nprofile=2\tk1\t0\nprofile=3\tk2\t0",
        );
        assert!(out.contains("removed=1"), "{out}");
        assert!(out.contains("keep=1") && out.contains("keep=2") && out.contains("keep=3"), "{out}");
        assert!(!out.contains("keep=0"), "{out}");
        // sort_by_test_results: locked last, ping asc, untested last.
        let out = sort_by_test_results_plan(
            "profile=0\t0\t50\nprofile=1\t1\t10\nprofile=2\t0\t\nprofile=3\t0\t20",
        );
        assert_eq!(out, "id=3\nid=0\nid=2\nid=1");
    }

    #[test]
    fn dispatch_unknown_op_falls_back() {
        assert!(migration15_call("m15_nope", "").is_none());
        assert!(migration15_call("m15_backup_envelope", "{}").is_some());
        let pasted =
            migration15_call("m15_import_pasted", "0,0\nhttps://feed.example/sub").unwrap();
        assert!(pasted.contains("subscription_url"), "{pasted}");
    }
}
