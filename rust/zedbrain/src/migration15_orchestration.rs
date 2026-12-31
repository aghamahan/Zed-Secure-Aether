//! Migration 1.5 chunk A: pure orchestration / exit / routing decisions.
//!
//! SHADOW ONLY. This module is deliberately not declared from `lib.rs`
//! yet and must not replace Kotlin behaviour until (a) event->effect
//! equality with the Kotlin implementation is proven and (b) the phone
//! test passes. Endpoint/geo/security/exit/split decisions are shadow
//! comparisons; orchestration is last and is an event->effect
//! simulation guarded by a rollback flag. If a stage fails, the next
//! stage must not start (see [`migration15_stage_gate`]).
//!
//! Source map (Kotlin is authoritative; no core/binary change):
//! - `app/.../core/ZedVpnService.kt`: onStartCommand, startActiveProfile,
//!   startTunnel, startAether, launchAether, relaunchAetherDirectly,
//!   tryGephFallback, onAetherStopped, finishConnected, stopEverything,
//!   onTunnelFailed, holdTraffic, networkCameBack, retryFromHold,
//!   applyAppRules, addLanAwareRoutes, shouldBypassLan, cross-chain.
//! - `app/.../core/StartPlanner.kt`: plan, planPerAppConfig,
//!   chainFallbackWrapper, buildCrossChainWrapper, buildOptions.
//! - `app/.../core/AetherController.kt`: start/stop, pumpLogs fail-fast,
//!   awaitReady, exitLocOk, startQualityProbe, parseEndpoint.
//! - `app/.../core/{AetherFailureSignal,AutoFallback,ChainFallback,
//!   AetherHandshakeGate,EndpointCache,PrivateDns,SecurityGuard,
//!   FlowGuard}.kt`.
//! - `shared/.../domain/config/{AetherProfile,UsStates,SettingsBridge,
//!   RoutingMigration}.kt`, `shared/.../domain/model/{AppSettings,
//!   RulesetItem}.kt`, `app/.../MainActivity.kt` (empty-split dialog).
//!
//! Wire format matches `brain.rs`: `key=value` lines in, deterministic
//! `key=value` lines out. No I/O, no clock, no randomness, no secrets:
//! callers pass observations (flags/counts/lengths) only.

use std::collections::BTreeMap;

// ---------------------------------------------------------------- kv --

pub fn parse_kv(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn flag(m: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(m.get(key).map(|s| s.as_str()), Some("1") | Some("true"))
}
fn text<'a>(m: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    m.get(key).map(|s| s.as_str()).unwrap_or("")
}
fn int(m: &BTreeMap<String, String>, key: &str) -> i64 {
    text(m, key).parse().unwrap_or(0)
}
fn float(m: &BTreeMap<String, String>, key: &str) -> f64 {
    text(m, key).parse().unwrap_or(0.0)
}
fn b(v: bool) -> &'static str {
    if v {
        "1"
    } else {
        "0"
    }
}
fn kv(pairs: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}
fn s(v: &str) -> String {
    v.to_string()
}

// ------------------------------------------------------- stage gate --
// Order update: endpoint/geo/security/exit/split shadow only;
// orchestration LAST; Kotlin fallback until equality + phone proven;
// stop the next stage if a stage fails; rollback flag forces Kotlin.

pub const MIGRATION15_STAGES: [&str; 6] = [
    "endpoint",
    "geo",
    "security",
    "exit",
    "split",
    "orchestration",
];

/// Inputs: stage, previousStageOk (1 for the first stage),
/// equalityProven, phoneProven, rollback.
/// Output never authorises replacing Kotlin for shadow stages; even
/// orchestration only becomes `apply` when every prior stage is ok,
/// equality and phone are proven, and rollback is off.
pub fn migration15_stage_gate(input: &str) -> String {
    let m = parse_kv(input);
    let stage = text(&m, "stage");
    let known = MIGRATION15_STAGES.contains(&stage);
    let prev_ok = flag(&m, "previousStageOk");
    let equality = flag(&m, "equalityProven");
    let phone = flag(&m, "phoneProven");
    let rollback = flag(&m, "rollback");
    let orchestration = stage == "orchestration";
    let (action, mode, apply) = if !known {
        ("stop_next_stage", "unknown_stage", false)
    } else if !prev_ok {
        // A failed stage stops the next one; do not skip ahead.
        ("stop_next_stage", "blocked_previous_stage_failed", false)
    } else if rollback {
        ("kotlin_fallback", "rollback", false)
    } else if !orchestration {
        ("shadow_compare", "shadow_only", false)
    } else if equality && phone {
        ("apply_effects", "orchestration", true)
    } else {
        ("simulate_effects", "orchestration_simulation_only", false)
    };
    kv(&[
        ("stage", s(stage)),
        ("action", s(action)),
        ("mode", s(mode)),
        ("applyRust", s(b(apply))),
        ("kotlinFallback", s(b(!apply))),
        ("stopNextStage", s(b(action == "stop_next_stage"))),
        ("rollback", s(b(rollback))),
    ])
}

// ---------------------------------------------------------- security --
// SecurityGuard.check / sensitiveFeaturesAllowed. Android probes stay
// in Kotlin; Rust receives only their boolean/string observations.

pub const EXPECTED_CERT_SHA256: &str =
    "12e2ae4d3afc7cb4db753305a1b459fe13424170be5c45f508551f164d79d925";
pub const PLAY_CERT_SHA256: &str =
    "4a54234609158a2cbb07b30f024751c236dbcf55242aed7b0fd1cd3a7d0d98ec";

/// Inputs: suPresent, rootArtifactPresent, testKeys, nativeRoot,
/// certSha256 (empty = unavailable), debuggable.
/// Reason order is exactly SecurityGuard.check's order.
pub fn security_guard_report(input: &str) -> String {
    let m = parse_kv(input);
    let mut reasons: Vec<&str> = Vec::new();
    let mut rooted = false;
    if flag(&m, "suPresent") {
        rooted = true;
        reasons.push("su binary present");
    }
    if flag(&m, "rootArtifactPresent") {
        rooted = true;
        reasons.push("root framework artifact present");
    }
    if flag(&m, "testKeys") {
        rooted = true;
        reasons.push("test-keys build");
    }
    if flag(&m, "nativeRoot") {
        rooted = true;
        reasons.push("native root check");
    }
    let mut tampered = false;
    let cert = text(&m, "certSha256");
    if cert.is_empty() {
        tampered = true;
        reasons.push("signing certificate unavailable");
    } else if !cert.eq_ignore_ascii_case(EXPECTED_CERT_SHA256)
        && !cert.eq_ignore_ascii_case(PLAY_CERT_SHA256)
    {
        tampered = true;
        reasons.push("signing certificate mismatch");
    }
    if flag(&m, "debuggable") {
        tampered = true;
        reasons.push("debuggable build");
    }
    let unsafe_ = rooted || tampered;
    kv(&[
        ("rooted", s(b(rooted))),
        ("tampered", s(b(tampered))),
        ("unsafe", s(b(unsafe_))),
        ("sensitiveFeaturesAllowed", s(b(!unsafe_))),
        ("reasons", reasons.join(";")),
    ])
}

// ------------------------------------------------------- private DNS --
// PrivateDns.manualHost/isActive + ZedVpnService.startTunnel gate +
// StartPlanner.buildOptions blockDotPort853. Networks are encoded as
// `vpn:internet:privateDnsActive:host` entries separated by `;`
// (host may be empty). manualHost does NOT require INTERNET;
// isActive does. Both skip VPN-transport networks; SDK < 28 = off.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkDns {
    pub vpn_transport: bool,
    pub internet: bool,
    pub private_dns_active: bool,
    pub host: String,
}

pub fn private_dns_manual_host(sdk: i64, networks: &[NetworkDns]) -> Option<String> {
    if sdk < 28 {
        return None;
    }
    networks
        .iter()
        .filter(|n| !n.vpn_transport && n.private_dns_active && !n.host.is_empty())
        .map(|n| n.host.clone())
        .next()
}

pub fn private_dns_is_active(sdk: i64, networks: &[NetworkDns]) -> bool {
    sdk >= 28
        && networks
            .iter()
            .any(|n| !n.vpn_transport && n.internet && n.private_dns_active)
}

fn parse_networks(raw: &str) -> Vec<NetworkDns> {
    raw.split(';')
        .filter(|e| !e.trim().is_empty())
        .map(|e| {
            let p: Vec<&str> = e.splitn(4, ':').collect();
            NetworkDns {
                vpn_transport: p.first().map(|v| *v == "1").unwrap_or(false),
                internet: p.get(1).map(|v| *v == "1").unwrap_or(false),
                private_dns_active: p.get(2).map(|v| *v == "1").unwrap_or(false),
                host: p.get(3).unwrap_or(&"").trim().to_string(),
            }
        })
        .collect()
}

/// Inputs: sdk, networks, proxyOnly, acknowledgedHost, carrier.
/// startTunnel: manual host unacknowledged (exact hostname) blocks
/// fail-closed from every entry; acknowledged proceeds and DoT/853 is
/// blocked in routing where the front applies (never for a carrier:
/// XrayJsonBuilder requires blockDotPort853 && !carrier).
pub fn private_dns_gate(input: &str) -> String {
    let m = parse_kv(input);
    let networks = parse_networks(text(&m, "networks"));
    let sdk = int(&m, "sdk");
    let active = private_dns_is_active(sdk, &networks);
    let host = private_dns_manual_host(sdk, &networks);
    let ack = text(&m, "acknowledgedHost");
    let proxy_only = flag(&m, "proxyOnly");
    let blocked = !proxy_only
        && active
        && match &host {
            Some(h) => ack != h.as_str(),
            // Automatic Private DNS has no hostname to acknowledge;
            // Rust-first gate blocks it fail-closed (3.4.52).
            None => true,
        };
    kv(&[
        ("active", s(b(active))),
        ("manualHost", host.clone().unwrap_or_default()),
        (
            "acknowledged",
            s(b(host.as_deref() == Some(ack) && !ack.is_empty())),
        ),
        (
            "action",
            s(if blocked {
                "block_fail_closed"
            } else {
                "allow"
            }),
        ),
        ("blockDotPort853", s(b(active && !flag(&m, "carrier")))),
    ])
}

// --------------------------------------------------------- exit policy --
// AetherProfile companion + ZedVpnService.startAether/relaunch gates.

pub fn normalize_exit(raw: &str) -> String {
    raw.trim().to_ascii_uppercase()
}
/// Explicit foreign policy: "!IR" or a 2-letter code other than IR.
/// (ZedVpnService foreignPolicy / relaunchAetherDirectly.)
pub fn is_foreign_policy(policy: &str) -> bool {
    let p = normalize_exit(policy);
    p == "!IR" || (p.len() == 2 && p != "IR")
}
/// lastAetherExitPolicy: strict US state collapses to US-STRICT.
pub fn last_aether_exit_policy(exit_country: &str, us_state_strict: bool) -> String {
    if us_state_strict && normalize_exit(exit_country) == "US" {
        "US-STRICT".to_string()
    } else {
        normalize_exit(exit_country)
    }
}
pub fn gool_nat64_country(exit_country: &str, protocol: &str, team_blank: bool) -> Option<String> {
    if !team_blank || (protocol != "masque" && protocol != "gool") {
        return None;
    }
    let exit = normalize_exit(exit_country);
    if ["US", "NL", "GB", "FI"].contains(&exit.as_str()) {
        Some(exit)
    } else {
        None
    }
}
pub fn not_ir_nat64_country(
    exit_country: &str,
    protocol: &str,
    team_blank: bool,
) -> Option<String> {
    if normalize_exit(exit_country) == "!IR" {
        gool_nat64_country("NL", protocol, team_blank)
    } else {
        None
    }
}
pub fn handshake_steerable(protocol: &str, transport: &str) -> bool {
    protocol != "wg" && transport != "h2"
}
pub fn probe_budget_ms(scan_mode: &str) -> i64 {
    (match scan_mode {
        "turbo" => 45_000,
        "thorough" => 180_000,
        "stealth" => 240_000,
        "ironclad" => 300_000,
        _ => 120_000,
    }) + 60_000
}
pub fn is_empty_config_with_default_exit(
    exit_country: &str,
    endpoint_blank: bool,
    team_blank: bool,
    us_state_blank: bool,
) -> bool {
    normalize_exit(exit_country) == "!IR" && endpoint_blank && team_blank && us_state_blank
}

/// AetherController.exitLocOk over up to 3 probe results (`locs` is a
/// comma list; empty entry = unreadable/null). A readable wrong loc
/// fails immediately; nulls retry; all null = fail closed. A policy
/// that is neither !IR nor 2 letters accepts any readable loc.
pub fn exit_loc_ok(policy: &str, locs: &[Option<String>]) -> bool {
    let policy = normalize_exit(policy);
    for (i, loc) in locs.iter().take(3).enumerate() {
        let ok = match loc {
            None => false,
            Some(l) if policy == "!IR" => normalize_exit(l) != "IR",
            Some(l) if policy.len() == 2 => normalize_exit(l) == policy,
            Some(_) => true,
        };
        if ok {
            return true;
        }
        if loc.is_some() {
            return false;
        }
        let _ = i;
    }
    false
}

/// ZedVpnService.startGeph exit proof: blank policy skips the proof;
/// otherwise first readable loc (up to 3 probes) must honour it:
/// !IR needs loc != IR, a country needs exact equality. Unknown = no.
pub fn geph_exit_proof_ok(policy: &str, locs: &[Option<String>]) -> bool {
    let policy = normalize_exit(policy);
    if policy.is_empty() {
        return true;
    }
    let loc = locs.iter().take(3).find_map(|l| l.as_ref());
    match loc {
        None => false,
        Some(l) if policy == "!IR" => normalize_exit(l) != "IR",
        Some(l) => normalize_exit(l) == policy,
    }
}

fn parse_locs(raw: &str) -> Vec<Option<String>> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(',')
        .map(|v| {
            let v = v.trim();
            if v.is_empty() || v == "?" {
                None
            } else {
                Some(v.to_string())
            }
        })
        .collect()
}

/// Inputs: exitCountry, protocol, transport, teamBlank, usStateStrict,
/// scanMode, endpointBlank, usStateBlank, locs.
pub fn exit_policy(input: &str) -> String {
    let m = parse_kv(input);
    let exit = text(&m, "exitCountry");
    let protocol = text(&m, "protocol");
    let team_blank = flag(&m, "teamBlank");
    let locs = parse_locs(text(&m, "locs"));
    kv(&[
        ("exitCountry", normalize_exit(exit)),
        ("foreignPolicy", s(b(is_foreign_policy(exit)))),
        (
            "lastAetherExitPolicy",
            last_aether_exit_policy(exit, flag(&m, "usStateStrict")),
        ),
        (
            "goolNat64Country",
            gool_nat64_country(exit, protocol, team_blank).unwrap_or_default(),
        ),
        (
            "notIrNat64Country",
            not_ir_nat64_country(exit, protocol, team_blank).unwrap_or_default(),
        ),
        (
            "handshakeSteerable",
            s(b(handshake_steerable(protocol, text(&m, "transport")))),
        ),
        (
            "probeBudgetMs",
            probe_budget_ms(text(&m, "scanMode")).to_string(),
        ),
        (
            "emptyConfigWithDefaultExit",
            s(b(is_empty_config_with_default_exit(
                exit,
                flag(&m, "endpointBlank"),
                team_blank,
                flag(&m, "usStateBlank"),
            ))),
        ),
        ("exitLocOk", s(b(exit_loc_ok(exit, &locs)))),
        ("gephExitProofOk", s(b(geph_exit_proof_ok(exit, &locs)))),
    ])
}

// ------------------------------------------------------------ US state --
// UsStates + UsStateExitPolicy (shared/.../config/UsStates.kt).
// Best-effort preference; non-US always rejects; strict fails closed.

pub struct UsState {
    pub code: &'static str,
    pub state_name: &'static str,
    pub city: &'static str,
    pub colos: &'static [&'static str],
}
pub const US_STATES: &[UsState] = &[
    UsState {
        code: "AK",
        state_name: "Alaska",
        city: "Anchorage",
        colos: &["ANC"],
    },
    UsState {
        code: "AL",
        state_name: "Alabama",
        city: "Birmingham",
        colos: &["BHM"],
    },
    UsState {
        code: "AR",
        state_name: "Arkansas",
        city: "Little Rock",
        colos: &["LIT"],
    },
    UsState {
        code: "AZ",
        state_name: "Arizona",
        city: "Phoenix",
        colos: &["PHX"],
    },
    UsState {
        code: "CA",
        state_name: "California",
        city: "Los Angeles",
        colos: &["LAX", "SFO", "SJC", "SAN"],
    },
    UsState {
        code: "CO",
        state_name: "Colorado",
        city: "Denver",
        colos: &["DEN"],
    },
    UsState {
        code: "FL",
        state_name: "Florida",
        city: "Miami",
        colos: &["MIA", "MCO", "TPA", "JAX"],
    },
    UsState {
        code: "GA",
        state_name: "Georgia",
        city: "Atlanta",
        colos: &["ATL"],
    },
    UsState {
        code: "HI",
        state_name: "Hawaii",
        city: "Honolulu",
        colos: &["HNL"],
    },
    UsState {
        code: "IA",
        state_name: "Iowa",
        city: "Des Moines",
        colos: &["DSM"],
    },
    UsState {
        code: "ID",
        state_name: "Idaho",
        city: "Boise",
        colos: &["BOI"],
    },
    UsState {
        code: "IL",
        state_name: "Illinois",
        city: "Chicago",
        colos: &["ORD"],
    },
    UsState {
        code: "IN",
        state_name: "Indiana",
        city: "Indianapolis",
        colos: &["IND"],
    },
    UsState {
        code: "KS",
        state_name: "Kansas",
        city: "Wichita",
        colos: &["ICT"],
    },
    UsState {
        code: "KY",
        state_name: "Kentucky",
        city: "Louisville",
        colos: &["SDF"],
    },
    UsState {
        code: "LA",
        state_name: "Louisiana",
        city: "New Orleans",
        colos: &["MSY"],
    },
    UsState {
        code: "MA",
        state_name: "Massachusetts",
        city: "Boston",
        colos: &["BOS"],
    },
    UsState {
        code: "MD",
        state_name: "Maryland",
        city: "Baltimore",
        colos: &["BWI"],
    },
    UsState {
        code: "MI",
        state_name: "Michigan",
        city: "Detroit",
        colos: &["DTW"],
    },
    UsState {
        code: "MN",
        state_name: "Minnesota",
        city: "Minneapolis",
        colos: &["MSP"],
    },
    UsState {
        code: "MO",
        state_name: "Missouri",
        city: "Kansas City",
        colos: &["MCI", "STL"],
    },
    UsState {
        code: "MS",
        state_name: "Mississippi",
        city: "Jackson",
        colos: &["JAN"],
    },
    UsState {
        code: "NC",
        state_name: "North Carolina",
        city: "Charlotte",
        colos: &["CLT"],
    },
    UsState {
        code: "NE",
        state_name: "Nebraska",
        city: "Omaha",
        colos: &["OMA"],
    },
    UsState {
        code: "NJ",
        state_name: "New Jersey",
        city: "Newark",
        colos: &["EWR"],
    },
    UsState {
        code: "NM",
        state_name: "New Mexico",
        city: "Albuquerque",
        colos: &["ABQ"],
    },
    UsState {
        code: "NV",
        state_name: "Nevada",
        city: "Las Vegas",
        colos: &["LAS", "RNO"],
    },
    UsState {
        code: "NY",
        state_name: "New York",
        city: "New York",
        colos: &["JFK", "LGA"],
    },
    UsState {
        code: "OH",
        state_name: "Ohio",
        city: "Columbus",
        colos: &["CMH"],
    },
    UsState {
        code: "OK",
        state_name: "Oklahoma",
        city: "Oklahoma City",
        colos: &["OKC", "TUL"],
    },
    UsState {
        code: "OR",
        state_name: "Oregon",
        city: "Portland",
        colos: &["PDX"],
    },
    UsState {
        code: "PA",
        state_name: "Pennsylvania",
        city: "Philadelphia",
        colos: &["PHL", "PIT"],
    },
    UsState {
        code: "SC",
        state_name: "South Carolina",
        city: "Charleston",
        colos: &["CHS"],
    },
    UsState {
        code: "TN",
        state_name: "Tennessee",
        city: "Nashville",
        colos: &["BNA", "MEM"],
    },
    UsState {
        code: "TX",
        state_name: "Texas",
        city: "Dallas",
        colos: &["DFW", "IAH", "AUS", "HOU"],
    },
    UsState {
        code: "UT",
        state_name: "Utah",
        city: "Salt Lake City",
        colos: &["SLC"],
    },
    UsState {
        code: "VA",
        state_name: "Virginia",
        city: "Ashburn",
        colos: &["IAD", "DCA", "RIC"],
    },
    UsState {
        code: "WA",
        state_name: "Washington",
        city: "Seattle",
        colos: &["SEA"],
    },
    UsState {
        code: "WI",
        state_name: "Wisconsin",
        city: "Milwaukee",
        colos: &["MKE"],
    },
];
const COLO_CITY: &[(&str, &str)] = &[
    ("ANC", "Anchorage"),
    ("BHM", "Birmingham"),
    ("LIT", "Little Rock"),
    ("PHX", "Phoenix"),
    ("LAX", "Los Angeles"),
    ("SFO", "San Francisco"),
    ("SJC", "San Jose"),
    ("SAN", "San Diego"),
    ("DEN", "Denver"),
    ("MIA", "Miami"),
    ("MCO", "Orlando"),
    ("TPA", "Tampa"),
    ("JAX", "Jacksonville"),
    ("ATL", "Atlanta"),
    ("HNL", "Honolulu"),
    ("DSM", "Des Moines"),
    ("BOI", "Boise"),
    ("ORD", "Chicago"),
    ("IND", "Indianapolis"),
    ("ICT", "Wichita"),
    ("SDF", "Louisville"),
    ("MSY", "New Orleans"),
    ("BOS", "Boston"),
    ("BWI", "Baltimore"),
    ("DTW", "Detroit"),
    ("MSP", "Minneapolis"),
    ("MCI", "Kansas City"),
    ("STL", "St. Louis"),
    ("JAN", "Jackson"),
    ("CLT", "Charlotte"),
    ("OMA", "Omaha"),
    ("EWR", "Newark"),
    ("ABQ", "Albuquerque"),
    ("LAS", "Las Vegas"),
    ("RNO", "Reno"),
    ("JFK", "New York"),
    ("LGA", "New York"),
    ("CMH", "Columbus"),
    ("OKC", "Oklahoma City"),
    ("TUL", "Tulsa"),
    ("PDX", "Portland"),
    ("PHL", "Philadelphia"),
    ("PIT", "Pittsburgh"),
    ("CHS", "Charleston"),
    ("BNA", "Nashville"),
    ("MEM", "Memphis"),
    ("DFW", "Dallas"),
    ("IAH", "Houston"),
    ("AUS", "Austin"),
    ("HOU", "Houston"),
    ("SLC", "Salt Lake City"),
    ("IAD", "Ashburn"),
    ("DCA", "Washington"),
    ("RIC", "Richmond"),
    ("SEA", "Seattle"),
    ("MKE", "Milwaukee"),
];

pub fn us_state_by_code(code: &str) -> Option<&'static UsState> {
    US_STATES
        .iter()
        .find(|st| st.code.eq_ignore_ascii_case(code.trim()))
}
pub fn colo_in_state(state_code: &str, colo: &str) -> bool {
    match us_state_by_code(state_code) {
        Some(st) => {
            let c = colo.trim().to_ascii_uppercase();
            !c.is_empty() && st.colos.contains(&c.as_str())
        }
        None => false,
    }
}
pub fn colo_label(colo: &str) -> String {
    let c = colo.trim().to_ascii_uppercase();
    if c.is_empty() {
        return "?".to_string();
    }
    let city = COLO_CITY.iter().find(|(k, _)| *k == c).map(|(_, v)| *v);
    match city {
        None => c,
        Some(city) => match US_STATES.iter().find(|st| st.colos.contains(&c.as_str())) {
            Some(st) => format!("{} — {} ({})", city, st.state_name, c),
            None => format!("{} ({})", city, c),
        },
    }
}

/// UsStateExitPolicy.decide, verbatim thresholds.
pub fn us_state_decide(
    state_code: &str,
    loc: &str,
    colo: &str,
    attempt: i64,
    other_us_seen: i64,
    max_attempts: i64,
    strict: bool,
) -> &'static str {
    let l = loc.trim().to_ascii_uppercase();
    if l.is_empty() {
        return "PROBE_AGAIN";
    }
    if l != "US" {
        return "REJECT_NON_US";
    }
    if colo_in_state(state_code, colo) {
        return "ACCEPT_MATCH";
    }
    if strict {
        return if attempt >= max_attempts {
            "REJECT_STATE_STRICT"
        } else {
            "RETRY_STATE"
        };
    }
    if other_us_seen >= 1 || attempt >= max_attempts {
        "ACCEPT_OTHER_US"
    } else {
        "RETRY_STATE"
    }
}

/// AetherController.awaitReady state-preference wrapper: state only
/// applies for exitCountry=US with a known state; maxAttempts is 1
/// (3.4.20 single attempt), trace re-probes are bounded at 3 / 25s.
/// Inputs: exitCountry, usState, usStateStrict, loc, colo, attempt,
/// otherUsSeen, traceProbes, traceElapsedMs, verifyExitLoc, exitLocOk.
pub fn us_state_preference(input: &str) -> String {
    let m = parse_kv(input);
    let state_raw = normalize_exit(text(&m, "usState"));
    let state = if normalize_exit(text(&m, "exitCountry")) == "US"
        && us_state_by_code(&state_raw).is_some()
    {
        state_raw
    } else {
        String::new()
    };
    if state.is_empty() {
        // No state preference: verifyExitLoc gate, then established.
        let fail = flag(&m, "verifyExitLoc") && !flag(&m, "exitLocOk");
        return kv(&[
            ("state", s("")),
            (
                "decision",
                s(if fail {
                    "FAIL_UNVERIFIED_EXIT"
                } else {
                    "ACCEPT"
                }),
            ),
            ("maxAttempts", s("1")),
            ("actualLabel", colo_label(text(&m, "colo"))),
        ]);
    }
    let max_attempts = 1;
    let decision = us_state_decide(
        &state,
        text(&m, "loc"),
        text(&m, "colo"),
        int(&m, "attempt"),
        int(&m, "otherUsSeen"),
        max_attempts,
        flag(&m, "usStateStrict"),
    );
    // awaitReady maps PROBE_AGAIN at maxAttempts to fail-closed, and
    // ACCEPT_* still passes the verifyExitLoc gate when armed.
    let action = match decision {
        "ACCEPT_MATCH" | "ACCEPT_OTHER_US" => {
            if flag(&m, "verifyExitLoc") && !flag(&m, "exitLocOk") {
                "FAIL_UNVERIFIED_EXIT"
            } else {
                "ACCEPT"
            }
        }
        "RETRY_STATE" => "RESTART_FOR_STATE",
        "PROBE_AGAIN" => {
            if int(&m, "attempt") < max_attempts {
                "RESTART_FOR_STATE"
            } else {
                "FAIL_UNVERIFIED_EXIT"
            }
        }
        other => other,
    };
    kv(&[
        ("state", state.clone()),
        (
            "wantedLabel",
            us_state_by_code(&state)
                .map(|st| format!("{} — {}", st.city, st.state_name))
                .unwrap_or_default(),
        ),
        ("decision", s(decision)),
        ("action", s(action)),
        ("maxAttempts", s("1")),
        ("maxTraceProbes", s("3")),
        ("traceProbeCapMs", s("25000")),
        (
            "reprobeSameTunnel",
            s(b(text(&m, "loc").trim().is_empty()
                && int(&m, "traceProbes") < 3
                && int(&m, "traceElapsedMs") < 25_000)),
        ),
        ("actualLabel", colo_label(text(&m, "colo"))),
        (
            "wantedReached",
            s(b(colo_in_state(&state, text(&m, "colo")))),
        ),
    ])
}

// ------------------------------------------------------- endpoint cache --
// EndpointCache + AetherController.parseEndpoint/startQualityProbe +
// ZedVpnService.launchAether pin/quality eligibility.

pub const ENDPOINT_TTL_MS: i64 = 24 * 60 * 60 * 1000;
pub const ENDPOINT_MAX_PIN_FAILURES: i64 = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct EndpointEntry {
    pub endpoint: String,
    pub protocol: String,
    pub transport: String,
    pub loss_ratio: f64,
    pub median_ping_ms: i64,
    pub measured_at_ms: i64,
    pub pin_failures: i64,
}

pub fn endpoint_is_fresh(e: &EndpointEntry, now_ms: i64) -> bool {
    let age = now_ms - e.measured_at_ms;
    (0..=ENDPOINT_TTL_MS).contains(&age) && e.pin_failures < ENDPOINT_MAX_PIN_FAILURES
}
/// Lower loss first (one 0.1 probe step of slack), then ping only on
/// a clear >10% win; ties keep the incumbent.
pub fn endpoint_better(candidate: &EndpointEntry, incumbent: Option<&EndpointEntry>) -> bool {
    match incumbent {
        None => true,
        Some(inc) => {
            if candidate.loss_ratio < inc.loss_ratio - 0.1 {
                return true;
            }
            if candidate.loss_ratio > inc.loss_ratio + 0.1 {
                return false;
            }
            (candidate.median_ping_ms as f64) < (inc.median_ping_ms as f64) * 0.9
        }
    }
}
pub fn endpoint_merge(
    incumbent: Option<&EndpointEntry>,
    measured: &EndpointEntry,
    now_ms: i64,
) -> EndpointEntry {
    let take_measured = match incumbent {
        None => true,
        Some(inc) => {
            !endpoint_is_fresh(inc, now_ms)
                || measured.endpoint == inc.endpoint
                || endpoint_better(measured, Some(inc))
        }
    };
    if take_measured {
        let mut m = measured.clone();
        m.pin_failures = 0;
        m
    } else {
        incumbent.unwrap().clone()
    }
}
/// One failure keeps the entry; the second invalidates it (None).
pub fn endpoint_on_pin_failure(e: &EndpointEntry) -> Option<EndpointEntry> {
    let mut next = e.clone();
    next.pin_failures += 1;
    if next.pin_failures < ENDPOINT_MAX_PIN_FAILURES {
        Some(next)
    } else {
        None
    }
}
/// Deterministic ping/loss ranking = folding EndpointCache.merge in
/// input order (the only ranking Kotlin performs; no invented sort).
pub fn endpoint_select(candidates: &[EndpointEntry], now_ms: i64) -> Option<EndpointEntry> {
    let mut best: Option<EndpointEntry> = None;
    for c in candidates {
        best = Some(endpoint_merge(best.as_ref(), c, now_ms));
    }
    best
}

/// AetherController.parseEndpoint: only a validated ip:port (or
/// [ipv6]:port) learned from the two core log patterns may be pinned.
pub fn parse_learned_endpoint(line: &str) -> Option<String> {
    let mut raw: Option<&str> = None;
    for pat in ["selected MASQUE gateway ", "using cloudflare edge "] {
        if let Some(i) = line.find(pat) {
            raw = line[i + pat.len()..].split_whitespace().next();
            break;
        }
    }
    let raw = raw?.trim().trim_end_matches(['.', ',', ')', ']']);
    let (host, port) = raw.rsplit_once(':')?;
    let port: i64 = port.parse().ok()?;
    if !(1..=65535).contains(&port) || port.to_string().len() > 5 {
        return None;
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        if v6.is_empty() || !v6.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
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

/// startQualityProbe summary: median is sorted[size/2] (upper median),
/// loss = failures / probes (10). No successful probe = no report.
pub fn quality_summary(rtts_ms: &[i64], failures: i64, probes: i64) -> Option<(f64, i64)> {
    if rtts_ms.is_empty() || probes <= 0 {
        return None;
    }
    let mut sorted = rtts_ms.to_vec();
    sorted.sort_unstable();
    Some((failures as f64 / probes as f64, sorted[sorted.len() / 2]))
}

fn entry_from(m: &BTreeMap<String, String>, prefix: &str) -> Option<EndpointEntry> {
    let endpoint = text(m, &format!("{}Endpoint", prefix));
    if endpoint.is_empty() {
        return None;
    }
    Some(EndpointEntry {
        endpoint: endpoint.to_string(),
        protocol: text(m, &format!("{}Protocol", prefix)).to_string(),
        transport: text(m, &format!("{}Transport", prefix)).to_string(),
        loss_ratio: float(m, &format!("{}LossRatio", prefix)),
        median_ping_ms: int(m, &format!("{}MedianPingMs", prefix)),
        measured_at_ms: int(m, &format!("{}MeasuredAtMs", prefix)),
        pin_failures: int(m, &format!("{}PinFailures", prefix)),
    })
}

/// Inputs: nowMs, incumbent*/candidate* entry fields, logLine,
/// rttsMs (comma list), qualityFailures, qualityProbes (default 10),
/// and launchAether eligibility: singleTunnel, suppressPin,
/// networkKindPresent, profileEndpointBlank, teamBlank,
/// profileProtocol, profileTransport.
pub fn endpoint_cache(input: &str) -> String {
    let m = parse_kv(input);
    let now = int(&m, "nowMs");
    let incumbent = entry_from(&m, "incumbent");
    let candidate = entry_from(&m, "candidate");
    let merged = candidate
        .as_ref()
        .map(|c| endpoint_merge(incumbent.as_ref(), c, now));
    let pin_failure = incumbent.as_ref().map(|e| endpoint_on_pin_failure(e));
    let rtts: Vec<i64> = text(&m, "rttsMs")
        .split(',')
        .filter_map(|v| v.trim().parse().ok())
        .collect();
    let probes = {
        let p = int(&m, "qualityProbes");
        if p > 0 {
            p
        } else {
            10
        }
    };
    let quality = quality_summary(&rtts, int(&m, "qualityFailures"), probes);
    // launchAether: pin only single-tunnel, unsuppressed, known
    // network kind, blank user endpoint, no team, fresh, same
    // protocol+transport. Quality learning: single-tunnel, known
    // network, no team (endpoint pin does not disable learning).
    let pin_eligible = flag(&m, "singleTunnel")
        && !flag(&m, "suppressPin")
        && flag(&m, "networkKindPresent")
        && flag(&m, "profileEndpointBlank")
        && flag(&m, "teamBlank")
        && incumbent
            .as_ref()
            .map(|e| {
                endpoint_is_fresh(e, now)
                    && e.protocol == text(&m, "profileProtocol")
                    && e.transport == text(&m, "profileTransport")
            })
            .unwrap_or(false);
    kv(&[
        (
            "incumbentFresh",
            s(b(incumbent
                .as_ref()
                .map(|e| endpoint_is_fresh(e, now))
                .unwrap_or(false))),
        ),
        (
            "candidateBetter",
            s(b(candidate
                .as_ref()
                .map(|c| endpoint_better(c, incumbent.as_ref()))
                .unwrap_or(false))),
        ),
        (
            "mergedEndpoint",
            merged
                .as_ref()
                .map(|e| e.endpoint.clone())
                .unwrap_or_default(),
        ),
        (
            "mergedPinFailures",
            merged
                .map(|e| e.pin_failures.to_string())
                .unwrap_or_default(),
        ),
        (
            "afterPinFailureEndpoint",
            pin_failure
                .clone()
                .flatten()
                .map(|e| e.endpoint)
                .unwrap_or_default(),
        ),
        ("pinInvalidated", s(b(matches!(pin_failure, Some(None))))),
        (
            "learnedEndpoint",
            parse_learned_endpoint(text(&m, "logLine")).unwrap_or_default(),
        ),
        (
            "qualityLossRatio",
            quality.map(|(l, _)| format!("{}", l)).unwrap_or_default(),
        ),
        (
            "qualityMedianPingMs",
            quality.map(|(_, p)| p.to_string()).unwrap_or_default(),
        ),
        ("pinEligible", s(b(pin_eligible))),
        (
            "qualityLearningEligible",
            s(b(flag(&m, "singleTunnel")
                && flag(&m, "networkKindPresent")
                && flag(&m, "teamBlank"))),
        ),
        ("ttlMs", ENDPOINT_TTL_MS.to_string()),
        ("maxPinFailures", ENDPOINT_MAX_PIN_FAILURES.to_string()),
    ])
}

// ------------------------------------------------------------ fail-fast --
// AetherFailureSignal + AetherController.pumpLogs counting.

pub fn failure_signal_classify(line: &str) -> Option<&'static str> {
    let l = line.to_ascii_lowercase();
    if l.contains("exit location") && l.contains("rejected") {
        Some("EXIT_REJECTED")
    } else if l.contains("tls pin") && l.contains("none of the keys") {
        Some("PIN_MISMATCH")
    } else if l.contains("bootstrap tunnel") && l.contains("upstream proxy refused") {
        Some("BOOTSTRAP_REFUSED")
    } else {
        None
    }
}
pub fn failure_signal_threshold(kind: &str, direct_relaunch: bool) -> i64 {
    match kind {
        "EXIT_REJECTED" => {
            if direct_relaunch {
                1
            } else {
                2
            }
        }
        "PIN_MISMATCH" => 3,
        "BOOTSTRAP_REFUSED" => 2,
        _ => 0,
    }
}
pub fn failure_signal_message(kind: &str) -> &'static str {
    match kind {
        "EXIT_REJECTED" => "Aether exit landed in the excluded country and was rejected by the exit policy; failing fast to auto-fallback instead of reconnecting forever",
        "PIN_MISMATCH" => "Aether gateway key matched none of the core TLS pins repeatedly; pinning stays enforced, failing fast to auto-fallback instead of reconnecting forever",
        "BOOTSTRAP_REFUSED" => "Aether bootstrap through the steering helper was refused repeatedly; ending steering early",
        _ => "",
    }
}

/// Inputs: line, generationCurrent, established, verifyExitLoc
/// (= direct relaunch), exitRejectedCount, pinMismatchCount,
/// bootstrapRefusedCount (counts BEFORE this line), handshakePresent,
/// steeringDeadCallbackPresent, steeringDeadAlreadyFired.
/// Only a current-generation, not-yet-established core counts lines.
/// Bootstrap-refused with a steering callback fires steering-dead
/// exactly once; an already-fired callback swallows the line (no
/// fail), exactly as pumpLogs does.
pub fn fail_fast(input: &str) -> String {
    let m = parse_kv(input);
    let kind = failure_signal_classify(text(&m, "line"));
    let counting = flag(&m, "generationCurrent") && !flag(&m, "established");
    let (count, threshold) = match kind {
        Some(k) if counting => {
            let before = match k {
                "EXIT_REJECTED" => int(&m, "exitRejectedCount"),
                "PIN_MISMATCH" => int(&m, "pinMismatchCount"),
                _ => int(&m, "bootstrapRefusedCount"),
            };
            (
                before + 1,
                failure_signal_threshold(k, flag(&m, "verifyExitLoc")),
            )
        }
        Some(k) => (0, failure_signal_threshold(k, flag(&m, "verifyExitLoc"))),
        None => (0, 0),
    };
    let terminal = counting && kind.is_some() && count >= threshold;
    let action = if !terminal {
        if counting && kind.is_some() {
            "count_and_wait"
        } else {
            "ignore"
        }
    } else if kind == Some("BOOTSTRAP_REFUSED")
        && flag(&m, "handshakePresent")
        && flag(&m, "steeringDeadCallbackPresent")
    {
        if flag(&m, "steeringDeadAlreadyFired") {
            "ignore_already_fired"
        } else {
            "steering_dead"
        }
    } else {
        "fail"
    };
    kv(&[
        ("kind", s(kind.unwrap_or(""))),
        ("count", count.to_string()),
        ("threshold", threshold.to_string()),
        ("action", s(action)),
        (
            "message",
            s(if terminal {
                failure_signal_message(kind.unwrap_or(""))
            } else {
                ""
            }),
        ),
    ])
}

// ------------------------------------------------------------- fallback --
// ChainFallback.decide + AutoFallback.next + tryGephFallback gate +
// onAetherStopped ordering. Never direct, never while established.

pub fn chain_fallback_decide(
    user_enabled: bool,
    explicit_cross_chain: bool,
    already_escalated: bool,
    user_stopped: bool,
    session_current: bool,
    established_once: bool,
    pairing_available: bool,
) -> &'static str {
    if user_enabled
        && !explicit_cross_chain
        && !already_escalated
        && !user_stopped
        && session_current
        && !established_once
        && pairing_available
    {
        "ESCALATE"
    } else {
        "SURFACE_ERROR"
    }
}

pub fn auto_fallback_next(
    current: &str,
    enabled: bool,
    user_stopped: bool,
    established_once: bool,
    psiphon_pairing: bool,
    geph_profile: bool,
    kill_switch_holding: bool,
) -> &'static str {
    if !enabled || user_stopped || established_once {
        return "GIVE_UP";
    }
    match current {
        "AETHER" => {
            if psiphon_pairing {
                "PSIPHON_CHAIN"
            } else if geph_profile && kill_switch_holding {
                "GEPH"
            } else {
                "GIVE_UP"
            }
        }
        "PSIPHON_CHAIN" => {
            if geph_profile && kill_switch_holding {
                "GEPH"
            } else {
                "GIVE_UP"
            }
        }
        _ => "GIVE_UP",
    }
}

/// tryGephFallback gate. Inputs: descriptorPresent, gephFallbackTried,
/// userStop, connected, chainFallbackEnabled, gephProfilePresent,
/// gephSecretPresent, lastAetherExitPolicy, gephExitCountry,
/// gephExitCity, gephExitHostname. `force` never bypasses the user
/// chain-fallback switch. US-STRICT cannot be honoured by Geph.
pub fn geph_fallback_gate(input: &str) -> String {
    let m = parse_kv(input);
    let policy = normalize_exit(text(&m, "lastAetherExitPolicy"));
    let blocked_reason = if !flag(&m, "descriptorPresent") {
        "no_holding_tun"
    } else if flag(&m, "gephFallbackTried") {
        "already_tried"
    } else if flag(&m, "userStop") {
        "user_stop"
    } else if flag(&m, "connected") {
        "connected"
    } else if !flag(&m, "chainFallbackEnabled") {
        "chain_fallback_disabled"
    } else if !flag(&m, "gephProfilePresent") {
        "no_geph_profile"
    } else if !flag(&m, "gephSecretPresent") {
        "no_geph_secret"
    } else if policy.starts_with("US-STRICT") {
        "us_strict_not_honourable"
    } else {
        ""
    };
    let allowed = blocked_reason.is_empty();
    let pinned = policy.len() == 2 || policy == "!IR";
    kv(&[
        ("allowed", s(b(allowed))),
        ("blockedReason", s(blocked_reason)),
        (
            "exitCountry",
            if policy.len() == 2 {
                policy.clone()
            } else if policy == "!IR" {
                s("NL")
            } else {
                s(text(&m, "gephExitCountry"))
            },
        ),
        (
            "exitCity",
            s(if pinned { "" } else { text(&m, "gephExitCity") }),
        ),
        (
            "exitHostname",
            s(if pinned {
                ""
            } else {
                text(&m, "gephExitHostname")
            }),
        ),
        ("exitPolicy", policy),
        // tryGephFallback arms the kill switch for the whole stage.
        ("killSwitchEnabled", s(b(allowed))),
        ("gephFallbackTried", s(b(allowed))),
    ])
}

/// onAetherStopped ordering: (1) pinned-endpoint relaunch once,
/// unpinned; (2) terminal/foreign policy -> Geph or fail-closed hold,
/// never the Psiphon chain; (3) chain escalation once; (4) Geph
/// stage; (5) onTunnelFailed. Inputs mirror the Kotlin guards.
pub fn aether_stopped_decision(input: &str) -> String {
    let m = parse_kv(input);
    let established = flag(&m, "establishedOnce");
    let session_current = flag(&m, "sessionCurrent");
    let user_stop = flag(&m, "userStop");
    let swapping = flag(&m, "swappingCore");
    let descriptor = flag(&m, "descriptorPresent");
    let terminal = text(&m, "reason").contains("excluded country");
    let policy = normalize_exit(text(&m, "lastAetherExitPolicy"));
    let foreign = policy == "!IR" || (policy.len() == 2 && policy != "IR");
    let pin_relaunch = !established
        && flag(&m, "pinnedEntryPresent")
        && flag(&m, "networkKindPresent")
        && !flag(&m, "pinRelaunched")
        && session_current
        && !user_stop
        && !swapping;
    let chain = chain_fallback_decide(
        flag(&m, "chainFallbackEnabled"),
        flag(&m, "explicitCrossChain"),
        flag(&m, "chainEscalated"),
        user_stop || swapping,
        session_current,
        established,
        flag(&m, "pairingAvailable"),
    );
    let stage = auto_fallback_next(
        if flag(&m, "chainEscalated") {
            "PSIPHON_CHAIN"
        } else {
            "AETHER"
        },
        flag(&m, "chainFallbackEnabled"),
        user_stop || swapping,
        established,
        flag(&m, "pairingAvailable"),
        flag(&m, "gephProfileAvailable"),
        descriptor,
    );
    let action = if pin_relaunch {
        "relaunch_unpinned_once"
    } else if !established && descriptor && (terminal || foreign) && !user_stop && !swapping {
        if flag(&m, "gephFallbackAllowed") {
            "geph_fallback"
        } else {
            "hold_fail_closed"
        }
    } else if !established && descriptor && chain == "ESCALATE" {
        "chain_escalate_psiphon_carrier"
    } else if !established && descriptor && stage == "GEPH" && flag(&m, "gephFallbackAllowed") {
        "geph_fallback"
    } else {
        "tunnel_failed"
    };
    kv(&[
        ("action", s(action)),
        ("terminalExitRejected", s(b(terminal))),
        ("foreignPolicy", s(b(foreign))),
        ("chainDecision", s(chain)),
        ("autoFallbackStage", s(stage)),
        (
            "killSwitchEnabled",
            s(b(
                action == "chain_escalate_psiphon_carrier" || action == "geph_fallback"
            )),
        ),
        ("suppressPin", s(b(action == "relaunch_unpinned_once"))),
    ])
}

// ------------------------------------------------------- routing/split --
// MainActivity.toggleConnection empty-split, ZedVpnService.applyAppRules
// / addLanAwareRoutes / shouldBypassLan, FlowGuard, SettingsBridge
// lanShare + carrier options, StartPlanner.planPerAppConfig.

/// Split on with zero apps must never connect silently: the dialog
/// offers pick-apps / disable-split-and-connect / cancel.
pub fn empty_split_gate(input: &str) -> String {
    let m = parse_kv(input);
    let empty = (flag(&m, "perAppProxyEnabled")
        && !flag(&m, "perAppBypassMode")
        && int(&m, "perAppPackageCount") == 0)
        || (flag(&m, "perAppConfigEnabled") && int(&m, "perAppConfigRouteCount") == 0);
    kv(&[
        ("emptySplit", s(b(empty))),
        (
            "action",
            s(if empty {
                "dialog_pick_disable_or_cancel"
            } else {
                "proceed"
            }),
        ),
    ])
}

/// applyAppRules: no split -> all apps except self (unless
/// selfInTunnel); bypass mode -> listed + self disallowed; allow
/// mode -> listed allowed, self only when selfInTunnel.
pub fn app_rules(input: &str) -> String {
    let m = parse_kv(input);
    let self_in_tunnel = flag(&m, "selfInTunnel");
    let split = flag(&m, "perAppProxyEnabled") && int(&m, "perAppPackageCount") > 0;
    let (mode, self_allowed) = if !split {
        ("all_except_self", self_in_tunnel)
    } else if flag(&m, "perAppBypassMode") {
        ("bypass_listed_plus_self", false)
    } else {
        ("allow_listed_only", self_in_tunnel)
    };
    kv(&[
        ("mode", s(mode)),
        ("selfAllowed", s(b(self_allowed))),
        ("selfDisallowed", s(b(!self_allowed))),
    ])
}

pub fn flow_guard_app_id(uid: i64) -> i64 {
    let app = uid.rem_euclid(100_000);
    if (20_000..=29_999).contains(&app) {
        app - 10_000
    } else {
        app
    }
}
/// FlowGuard.forApps + allowsUid. Inputs: perAppProxyEnabled,
/// perAppPackageCount, perAppBypassMode, resolvedAppCount (after
/// removing self), sdk, uid, selfUid, uidInAllowed, uidInDenied.
/// Invalid UID (-1) is denied; system resolvers 0/1051 and self pass.
pub fn flow_guard(input: &str) -> String {
    let m = parse_kv(input);
    let guard_present = flag(&m, "perAppProxyEnabled")
        && int(&m, "perAppPackageCount") > 0
        && int(&m, "sdk") >= 29
        && int(&m, "resolvedAppCount") > 0;
    let uid = int(&m, "uid");
    let allowed = if !guard_present {
        // No FlowGuard: hev carries everything the TUN captured.
        true
    } else if uid == -1 {
        false
    } else if uid == 0 || uid == 1051 {
        true
    } else if flow_guard_app_id(uid) == flow_guard_app_id(int(&m, "selfUid")) {
        true
    } else if flag(&m, "perAppBypassMode") {
        !flag(&m, "uidInDenied")
    } else {
        flag(&m, "uidInAllowed")
    };
    kv(&[
        ("guardPresent", s(b(guard_present))),
        (
            "mode",
            s(if flag(&m, "perAppBypassMode") {
                "denying"
            } else {
                "allowing"
            }),
        ),
        ("uidAllowed", s(b(allowed))),
        // Split on forces hev: zeptun cannot check app ownership.
        ("forceHevTun", s(b(guard_present))),
    ])
}

pub fn is_private_matcher(entry: &str) -> bool {
    matches!(
        entry,
        "geoip:private" | "geosite:private" | "192.168.0.0/16" | "10.0.0.0/8" | "172.16.0.0/12"
    )
}

/// shouldBypassLan + addLanAwareRoutes route plan.
/// Inputs: vpnBypassLan (Bypass|NotBypass|FollowConfig), kind,
/// configRoutesPrivateDirect, rulesetPrivateDirect (enabled direct
/// ruleset with a private domain/ip matcher), excludeIpPresent,
/// excludeRouteSupported (SDK>=33), splitRoutesPresent.
pub const LAN_BYPASS_ROUTES: [&str; 31] = [
    "0.0.0.0/5",
    "8.0.0.0/7",
    "11.0.0.0/8",
    "12.0.0.0/6",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/2",
    "128.0.0.0/3",
    "160.0.0.0/5",
    "168.0.0.0/6",
    "172.0.0.0/12",
    "172.32.0.0/11",
    "172.64.0.0/10",
    "172.128.0.0/9",
    "173.0.0.0/8",
    "174.0.0.0/7",
    "176.0.0.0/4",
    "192.0.0.0/9",
    "192.128.0.0/11",
    "192.160.0.0/13",
    "192.169.0.0/16",
    "192.170.0.0/15",
    "192.172.0.0/14",
    "192.176.0.0/12",
    "192.192.0.0/10",
    "193.0.0.0/8",
    "194.0.0.0/7",
    "196.0.0.0/6",
    "200.0.0.0/5",
    "208.0.0.0/4",
    "240.0.0.0/4",
];
pub fn lan_route_plan(input: &str) -> String {
    let m = parse_kv(input);
    let kind = text(&m, "kind");
    let bypass = match text(&m, "vpnBypassLan") {
        "Bypass" => true,
        "NotBypass" => false,
        _ => {
            if kind == "xray" || kind == "sni_spoof" {
                flag(&m, "configRoutesPrivateDirect")
            } else {
                flag(&m, "rulesetPrivateDirect")
            }
        }
    };
    let exclude = flag(&m, "excludeIpPresent");
    let (v4, v6) = if exclude && flag(&m, "excludeRouteSupported") {
        (
            if bypass {
                "lan_bypass_routes_excluding_edge"
            } else {
                "0.0.0.0/0_excluding_edge"
            },
            "::/0",
        )
    } else if !bypass && exclude && flag(&m, "splitRoutesPresent") {
        ("split_routes_excluding_edge", "::/0")
    } else if bypass {
        ("lan_bypass_routes", "2000::/3,fc00::/18")
    } else {
        ("0.0.0.0/0", "::/0")
    };
    kv(&[
        ("bypassLan", s(b(bypass))),
        ("ipv4Routes", s(v4)),
        ("ipv6Routes", s(v6)),
        // IPv6 is always captured in the TUN (tunneled or dropped),
        // even when the IPv6 setting is off: no v6 leak window.
        ("captureIpv6", s("1")),
        ("lanBypassRouteCount", LAN_BYPASS_ROUTES.len().to_string()),
    ])
}

/// SettingsBridge.lanShare (auth mandatory, password >= 16; only the
/// length crosses this boundary) + SecurityGuard sensitive gate as
/// applied by StartPlanner + carrier option stripping in buildOptions.
pub fn lan_share_gate(input: &str) -> String {
    let m = parse_kv(input);
    let share = flag(&m, "proxySharing")
        && flag(&m, "usernamePresent")
        && int(&m, "passwordLength") >= 16
        && flag(&m, "sensitiveFeaturesAllowed")
        && !flag(&m, "carrier");
    kv(&[
        ("lanShare", s(b(share))),
        ("authMandatory", s("1")),
        (
            "appendHttpProxy",
            s(b(flag(&m, "appendHttpProxy") && !flag(&m, "carrier"))),
        ),
    ])
}

/// RoutingMigration.effectiveRulesets + SettingsBridge routing flags
/// (Kotlin fallback values; brain.rs `routing_flags` already mirrors
/// bypassLan/bypassIran/fakeDns and stays authoritative when present).
pub fn routing_gate(input: &str) -> String {
    let m = parse_kv(input);
    let mode = text(&m, "routingMode");
    kv(&[
        (
            "useStoredRulesets",
            s(b(flag(&m, "routingMigrated") || int(&m, "rulesetCount") > 0)),
        ),
        (
            "useLegacyRulesets",
            s(b(
                !flag(&m, "routingMigrated") && int(&m, "rulesetCount") == 0
            )),
        ),
        (
            "bypassLan",
            s(b(mode == "BypassLan" || mode == "BypassLanAndIran")),
        ),
        (
            "bypassIran",
            s(b(mode == "BypassIran" || mode == "BypassLanAndIran")),
        ),
        (
            "fakeDns",
            s(b(flag(&m, "localDnsEnabled") && flag(&m, "fakeDnsEnabled"))),
        ),
    ])
}

/// StartPlanner.planPerAppConfig: per-app config routing is one
/// sing-box TUN, proxyOnly=false, strictRoute forced true, LAN only
/// when sensitive features are allowed; any unconvertible profile
/// fails the WHOLE start (fail-closed, no direct/default reroute).
/// Managed local cores: aether/psiphon/geph only, one per profile.
pub fn per_app_config_gate(input: &str) -> String {
    let m = parse_kv(input);
    let active = flag(&m, "perAppConfigEnabled") && int(&m, "perAppConfigRouteCount") > 0;
    let failed = active && (flag(&m, "anyProfileUnsupported") || flag(&m, "anyConversionFailed"));
    kv(&[
        ("active", s(b(active))),
        (
            "action",
            s(if !active {
                "normal_plan"
            } else if failed {
                "fail_whole_start"
            } else {
                "sing_box_tun"
            }),
        ),
        ("proxyOnly", s("0")),
        ("strictRoute", s(b(active))),
        ("ipv6Capture", s(b(active))),
        (
            "lanAllowed",
            s(b(active && flag(&m, "sensitiveFeaturesAllowed"))),
        ),
        ("directOutbound", s("0")),
    ])
}

// ------------------------------------------------------------- planner --
// StartPlanner.plan ordering + messageFor categories + cross-chain
// wrapper gates. Engine-kind/proxy-only already live in brain.rs;
// the Kotlin proxy-only fallback set is reproduced here because it
// differs from brain.rs (no sing_box/openconnect/cross_chain) and
// shadow comparison must surface that, not hide it.

pub const PLANNER_PROXY_ENGINES: [&str; 7] = [
    "psiphon",
    "aether",
    "dns_tunnel",
    "master_dns",
    "tor",
    "ssh",
    "geph",
];
pub fn planner_proxy_only_kotlin(allow: bool, run_mode: &str, kind: &str) -> bool {
    allow && run_mode == "ProxyOnly" && (kind == "xray" || PLANNER_PROXY_ENGINES.contains(&kind))
}

/// Inputs: profilePresent, perAppConfigEnabled, perAppConfigRouteCount,
/// ikev2, geph, gephSupported, kind, configBuildFailed, allowProxyOnly,
/// runMode. Order: null -> per-app -> ikev2 -> geph-missing -> build.
pub fn start_plan_gate(input: &str) -> String {
    let m = parse_kv(input);
    let action = if !flag(&m, "profilePresent") {
        "failure_select_config_first"
    } else if flag(&m, "perAppConfigEnabled") && int(&m, "perAppConfigRouteCount") > 0 {
        "plan_per_app_config"
    } else if flag(&m, "ikev2") {
        "ikev2"
    } else if flag(&m, "geph") && !flag(&m, "gephSupported") {
        "failure_geph_missing"
    } else if flag(&m, "configBuildFailed") {
        "failure_config"
    } else {
        "start"
    };
    kv(&[
        ("action", s(action)),
        (
            "proxyOnlyKotlin",
            s(b(action == "start"
                && planner_proxy_only_kotlin(
                    flag(&m, "allowProxyOnly"),
                    text(&m, "runMode"),
                    text(&m, "kind"),
                ))),
        ),
        (
            "resolveServers",
            s(b(text(&m, "kind") == "xray" && action == "start")),
        ),
    ])
}

/// StartPlanner.messageFor: exception category -> string resource key.
pub fn plan_failure_message(category: &str) -> &'static str {
    match category {
        "UnsupportedTransport" => "transport_unsupported",
        "ZsxLegacy" => "zsx_legacy",
        "ZsxExpired" => "zsx_expired",
        "ProxyChainMemberMissing" => "chain_member_missing",
        "CrossChainCarrier" => "crosschain_bad_carrier",
        "CrossChainDialer" => "crosschain_bad_dialer",
        "CrossChainUdpUnsupported" => "crosschain_udp_unsupported",
        "UdpHopUnsupported" => "chain_udp_hop_unsupported",
        "ServerlessNotFirst" => "chain_serverless_not_first",
        "ServerlessNoServer" => "chain_serverless_no_server",
        "ServerlessNoDirect" => "chain_serverless_no_direct",
        "GephNoSecret" => "geph_no_secret",
        "AutoSelectAllExcluded" => "auto_all_excluded",
        "AutoSelectNoMembers" => "auto_no_members",
        _ => "config_invalid",
    }
}

/// buildCrossChainWrapper gates: Geph is direct-only (never inner,
/// never carrier); Tor inner needs upstream-proxy support. Carrier
/// build options strip LAN + HTTP proxy append.
pub fn cross_chain_gate(input: &str) -> String {
    let m = parse_kv(input);
    let action = if flag(&m, "innerGeph") {
        "failure_crosschain_bad_dialer"
    } else if flag(&m, "outerGeph") {
        "failure_crosschain_bad_carrier"
    } else if flag(&m, "innerTor") && !flag(&m, "torUpstreamProxySupported") {
        "failure_crosschain_bad_dialer"
    } else {
        "build_wrapper"
    };
    kv(&[
        ("action", s(action)),
        ("carrierLan", s("0")),
        ("carrierAppendHttpProxy", s("0")),
        // chainFallbackWrapper is fixed: Aether inner, Psiphon outer.
        ("chainFallbackInnerKind", s("aether")),
        ("chainFallbackOuterKind", s("psiphon")),
    ])
}

// --------------------------------------------------------- aether route --
// ZedVpnService.startAether steering order + geph-steering failure
// next stage + relaunchAetherDirectly + handshake helper retry gate.

/// Inputs: exitCountry, protocol, transport, teamBlank,
/// upstreamPresent, steeringAttempt, gephSteeringAvailable
/// (supported + profile + secret + pinned profile valid).
pub fn aether_start_route(input: &str) -> String {
    let m = parse_kv(input);
    let exit = normalize_exit(text(&m, "exitCountry"));
    let protocol = text(&m, "protocol");
    let team_blank = flag(&m, "teamBlank");
    let upstream = flag(&m, "upstreamPresent");
    let attempt = int(&m, "steeringAttempt");
    let nat64 = if upstream {
        None
    } else {
        gool_nat64_country(&exit, protocol, team_blank)
    };
    let not_ir = if upstream {
        None
    } else {
        not_ir_nat64_country(&exit, protocol, team_blank)
    };
    let steer = !upstream
        && !exit.is_empty()
        && exit != "IR"
        && team_blank
        && handshake_steerable(protocol, text(&m, "transport"));
    let (action, launch_exit, verify, suppress_pin) = if let Some(c) = &nat64 {
        ("launch_gool_nat64", c.clone(), true, true)
    } else if let Some(c) = &not_ir {
        ("launch_gool_nat64_not_ir", c.clone(), true, true)
    } else if !steer {
        (
            "launch_direct",
            exit.clone(),
            false,
            flag(&m, "suppressPin"),
        )
    } else if attempt == 0 && (exit.len() == 2 || exit == "!IR") {
        if flag(&m, "gephSteeringAvailable") {
            (
                "geph_steering",
                if exit == "!IR" { s("NL") } else { exit.clone() },
                true,
                flag(&m, "suppressPin"),
            )
        } else {
            // No Geph steering: never the weak Psiphon gate, never
            // direct into a certain rejection. Hold fail-closed.
            (
                "hold_fail_closed",
                exit.clone(),
                true,
                flag(&m, "suppressPin"),
            )
        }
    } else {
        // steeringAttempt >= 1: Psiphon handshake helper stage.
        (
            "psiphon_handshake_helper",
            exit.clone(),
            true,
            flag(&m, "suppressPin"),
        )
    };
    kv(&[
        ("action", s(action)),
        ("launchExitCountry", launch_exit),
        ("verifyExitLoc", s(b(verify))),
        ("suppressPin", s(b(suppress_pin))),
        ("handshakeTimeoutMs", s("40000")),
        ("steeredWatchdogMs", s("40000")),
    ])
}

/// startGephSteering async failure: !IR + NAT64 -> gool NL; else Geph
/// full-tunnel fallback; else fail-closed hold. Success requires
/// ready AND loc proof (!IR: loc != IR; country: loc == pinned).
pub fn geph_steering_result(input: &str) -> String {
    let m = parse_kv(input);
    let policy = normalize_exit(text(&m, "exitPolicy"));
    let pinned = normalize_exit(text(&m, "pinnedCountry"));
    let loc = normalize_exit(text(&m, "loc"));
    let current = flag(&m, "sessionCurrent");
    let loc_ok = flag(&m, "ready")
        && if policy == "!IR" {
            !loc.is_empty() && loc != "IR"
        } else {
            loc == pinned
        };
    let action = if !current {
        "stop_helper_stale_session"
    } else if loc_ok {
        "launch_aether_steered"
    } else if policy == "!IR" && flag(&m, "notIrNat64Available") {
        "launch_gool_nat64_not_ir"
    } else if flag(&m, "gephFallbackAllowed") {
        "geph_fallback"
    } else {
        "hold_fail_closed"
    };
    kv(&[
        ("action", s(action)),
        ("locOk", s(b(loc_ok))),
        ("verifyExitLoc", s("1")),
    ])
}

/// relaunchAetherDirectly (watchdog / steering-dead): exactly once,
/// never when bridged/connected/stale/stopping; foreign policy goes
/// Geph (policy-pinned) or gool NL for !IR, else fail-closed hold —
/// never a direct foreign launch.
pub fn aether_direct_relaunch(input: &str) -> String {
    let m = parse_kv(input);
    let policy = normalize_exit(text(&m, "exitCountry"));
    let foreign = policy == "!IR" || (policy.len() == 2 && policy != "IR");
    let guards_ok = !flag(&m, "bridged")
        && !flag(&m, "connected")
        && flag(&m, "controllerCurrent")
        && !flag(&m, "sealed")
        && !flag(&m, "userStop")
        && !flag(&m, "swappingCore")
        && !flag(&m, "reconnecting")
        && !flag(&m, "directRelaunched");
    let action = if !guards_ok {
        "ignore"
    } else if foreign
        && !flag(&m, "notIrNat64Available")
        && flag(&m, "descriptorPresent")
        && flag(&m, "gephFallbackAllowed")
    {
        "geph_fallback"
    } else if foreign && !flag(&m, "notIrNat64Available") {
        "hold_fail_closed"
    } else if flag(&m, "notIrNat64Available") {
        "launch_gool_nat64_not_ir"
    } else {
        "launch_direct_verified"
    };
    kv(&[
        ("action", s(action)),
        ("directRelaunched", s(b(action != "ignore"))),
        ("verifyExitLoc", s("1")),
        (
            "suppressPin",
            s(b(
                action == "launch_gool_nat64_not_ir" || flag(&m, "suppressPin")
            )),
        ),
    ])
}

/// AetherHandshakeGate: first of steered/fallback consumes the gate
/// even when stale; only a current session actually launches.
pub fn handshake_gate(input: &str) -> String {
    let m = parse_kv(input);
    let already = flag(&m, "alreadyLaunched");
    let current = flag(&m, "sessionCurrent");
    let launch = !already && current;
    kv(&[
        ("launch", s(b(launch))),
        ("gateConsumed", s("1")),
        ("kind", s(if launch { text(&m, "kind") } else { "none" })),
    ])
}

/// Psiphon helper retryOrFallback: one fresh helper retry on attempt
/// 0 while current and unlaunched; otherwise the direct fallback
/// (exit-loc verified, pinning untouched).
pub fn handshake_helper_failure(input: &str) -> String {
    let m = parse_kv(input);
    let retry = int(&m, "steeringAttempt") == 0
        && flag(&m, "sessionCurrent")
        && !flag(&m, "gateLaunched")
        && !flag(&m, "alreadyRetried");
    kv(&[
        (
            "action",
            s(if retry {
                "retry_steering_helper_once"
            } else {
                "launch_fallback_direct_verified"
            }),
        ),
        ("nextSteeringAttempt", s(if retry { "1" } else { "0" })),
    ])
}

// ----------------------------------------------------------- kill switch --
// ZedVpnService.stopEverything / onTunnelFailed / holdTraffic /
// networkCameBack / retryFromHold pure decisions.

pub const RETRY_FIRST_MS: i64 = 3_000;
pub const RETRY_MAX_MS: i64 = 60_000;
pub const RECONNECT_ATTEMPT_MS: i64 = 150_000;
pub const STALE_ATTEMPT_MS: i64 = 8_000;
pub const NETWORK_SETTLE_MS: i64 = 1_500;
pub const TOR_BOOTSTRAP_TIMEOUT_MS: i64 = 120_000;

fn hold_condition(m: &BTreeMap<String, String>, kill_enabled: bool) -> bool {
    !flag(m, "proxyOnly")
        && kill_enabled
        && (flag(m, "connected") || flag(m, "reconnecting") || flag(m, "connectAttemptActive"))
}

/// stopEverything: a newer session owning the engines is never
/// stopped by the old one; chain/Geph stages force the kill switch;
/// a non-user stop while armed+active holds traffic instead.
pub fn stop_everything_decision(input: &str) -> String {
    let m = parse_kv(input);
    if !flag(&m, "ownsEngines") {
        return kv(&[
            ("action", s("ignore_newer_session_owns")),
            ("killSwitchEnabled", s(b(flag(&m, "killSwitchEnabled")))),
        ]);
    }
    let kill = flag(&m, "killSwitchEnabled")
        || flag(&m, "chainEscalated")
        || flag(&m, "gephFallbackTried");
    let hold = !flag(&m, "userStop") && hold_condition(&m, kill);
    kv(&[
        ("action", s(if hold { "hold_traffic" } else { "teardown" })),
        ("killSwitchEnabled", s(b(kill))),
        ("incrementStopRequests", s(b(!hold))),
    ])
}

/// onTunnelFailed: ignored on user stop / already holding / core
/// swap. Foreign policy, chain/Geph stages, or an unestablished
/// attempt with chain fallback enabled force the kill switch on —
/// a failed connect must never release traffic direct.
pub fn tunnel_failed_decision(input: &str) -> String {
    let m = parse_kv(input);
    if flag(&m, "userStop") || flag(&m, "killSwitchActive") || flag(&m, "swappingCore") {
        return kv(&[
            ("action", s("ignore")),
            ("killSwitchEnabled", s(b(flag(&m, "killSwitchEnabled")))),
        ]);
    }
    let policy = normalize_exit(text(&m, "lastAetherExitPolicy"));
    let foreign = policy == "!IR" || (policy.len() == 2 && policy != "IR");
    let kill = flag(&m, "killSwitchEnabled")
        || foreign
        || flag(&m, "chainEscalated")
        || flag(&m, "gephFallbackTried")
        || (!flag(&m, "connected")
            && flag(&m, "connectAttemptActive")
            && flag(&m, "chainFallbackEnabled"));
    let hold = hold_condition(&m, kill);
    kv(&[
        (
            "action",
            s(if hold {
                "hold_traffic"
            } else {
                "surface_error_and_stop"
            }),
        ),
        ("killSwitchEnabled", s(b(kill))),
        ("foreignPolicy", s(b(foreign))),
    ])
}

/// holdTraffic retry schedule: schedule current delay, then double
/// capped at RETRY_MAX_MS.
pub fn hold_retry_schedule(current_delay_ms: i64) -> (i64, i64) {
    (current_delay_ms, (current_delay_ms * 2).min(RETRY_MAX_MS))
}

/// networkCameBack + retryFromHold guards.
pub fn kill_switch_retry_decision(input: &str) -> String {
    let m = parse_kv(input);
    let event = text(&m, "event");
    let action = match event {
        "network_back" => {
            if flag(&m, "userStop") {
                "ignore"
            } else if flag(&m, "reconnecting") {
                if int(&m, "attemptRunningMs") < STALE_ATTEMPT_MS {
                    "ignore_attempt_fresh"
                } else {
                    "restart_stale_attempt"
                }
            } else if !flag(&m, "killSwitchActive") {
                "ignore"
            } else {
                "schedule_retry_settle"
            }
        }
        _ => {
            // retry_due
            if flag(&m, "userStop") || !flag(&m, "killSwitchActive") || flag(&m, "reconnecting") {
                "ignore"
            } else if flag(&m, "holdWatchPresent") && !flag(&m, "networkPresent") {
                "wait_for_network"
            } else if flag(&m, "aetherTerminalExitRejected")
                && flag(&m, "tunPresent")
                && flag(&m, "gephFallbackAllowed")
            {
                "geph_fallback_terminal_exit"
            } else {
                "replan_and_start"
            }
        }
    };
    let (delay, next) = hold_retry_schedule(int(&m, "retryDelayMs"));
    kv(&[
        ("action", s(action)),
        ("retryDelayMs", delay.to_string()),
        ("nextRetryDelayMs", next.to_string()),
        ("networkSettleMs", NETWORK_SETTLE_MS.to_string()),
        ("reconnectAttemptMs", RECONNECT_ATTEMPT_MS.to_string()),
        // retryFromHold resets one-shot stage guards per attempt.
        (
            "resetStageGuards",
            s(b(
                action == "replan_and_start" || action == "geph_fallback_terminal_exit"
            )),
        ),
    ])
}

// ------------------------------------------------------ orchestration --
// ZedVpnService event->effect simulation. LAST stage: effects are
// simulated, not applied, until equality + phone are proven and the
// rollback flag is off. Kotlin remains the executor meanwhile; on
// any mismatch the wiring must keep the Kotlin path (rollback=1).

#[derive(Clone, Debug, Default)]
pub struct OrchState {
    pub phase: String,
    pub user_stop: bool,
    pub sealed: bool,
    pub proxy_only: bool,
    pub kill_switch_enabled: bool,
    pub kill_switch_active: bool,
    pub connected: bool,
    pub reconnecting: bool,
    pub connect_attempt_active: bool,
    pub swapping_core: bool,
    pub chain_escalated: bool,
    pub geph_fallback_tried: bool,
    pub pin_relaunched: bool,
    pub direct_relaunched: bool,
    pub aether_terminal_exit_rejected: bool,
    pub start_mark: i64,
    pub stop_requests: i64,
    pub retry_delay_ms: i64,
}

impl OrchState {
    fn reset_session(&mut self) {
        // resetSessionState: stats/connected/connectAttempt/cross
        // kinds/one-shot guards. Kill-switch arming is the caller's.
        self.connected = false;
        self.connect_attempt_active = false;
        self.chain_escalated = false;
        self.geph_fallback_tried = false;
        self.pin_relaunched = false;
        self.aether_terminal_exit_rejected = false;
        self.direct_relaunched = false;
    }
    fn hold_traffic(&mut self, effects: &mut Vec<&'static str>) {
        // holdTraffic: killSwitchActive, not reconnecting/connected,
        // stop engines, holding TUN, error, watch + retry schedule.
        self.kill_switch_active = true;
        self.reconnecting = false;
        self.connected = false;
        self.phase = "holding".to_string();
        let (_, next) = hold_retry_schedule(self.retry_delay_ms);
        effects.extend([
            "stop_engines",
            "ensure_holding_tun",
            "surface_error",
            "watch_for_network",
            "schedule_retry",
        ]);
        self.retry_delay_ms = next;
    }
    fn stop_everything(&mut self, m: &BTreeMap<String, String>, effects: &mut Vec<&'static str>) {
        if !flag(m, "ownsEngines") && m.contains_key("ownsEngines") {
            effects.push("ignore_newer_session_owns");
            return;
        }
        if self.chain_escalated || self.geph_fallback_tried {
            self.kill_switch_enabled = true;
        }
        let hold = !self.user_stop
            && !self.proxy_only
            && self.kill_switch_enabled
            && (self.connected || self.reconnecting || self.connect_attempt_active);
        if hold {
            effects.push("ensure_holding_tun");
            self.hold_traffic(effects);
            return;
        }
        self.connect_attempt_active = false;
        self.stop_requests += 1;
        self.reconnecting = false;
        self.connected = false;
        self.phase = "stopped".to_string();
        effects.extend([
            "stop_hold_watch",
            "disconnected",
            "stop_foreground",
            "teardown_engines_and_tun",
        ]);
    }
    fn tunnel_failed(&mut self, m: &BTreeMap<String, String>, effects: &mut Vec<&'static str>) {
        if self.user_stop || self.kill_switch_active || self.swapping_core {
            effects.push("ignore_tunnel_failed");
            return;
        }
        let policy = normalize_exit(text(m, "lastAetherExitPolicy"));
        let foreign = policy == "!IR" || (policy.len() == 2 && policy != "IR");
        if foreign
            || self.chain_escalated
            || self.geph_fallback_tried
            || (!self.connected && self.connect_attempt_active && flag(m, "chainFallbackEnabled"))
        {
            self.kill_switch_enabled = true;
        }
        let hold = !self.proxy_only
            && self.kill_switch_enabled
            && (self.connected || self.reconnecting || self.connect_attempt_active);
        if hold {
            effects.push("ensure_holding_tun");
            self.hold_traffic(effects);
        } else {
            effects.push("surface_error");
            self.stop_everything(m, effects);
        }
    }
}

/// Simulate one orchestration event. State inputs use the field
/// names in the output; event context flags are read per event
/// (documented in the match arms). Output: next state, ordered
/// effects, and whether effects may be applied (never in shadow).
pub fn orchestration_simulate(input: &str) -> String {
    let m = parse_kv(input);
    let mut st = OrchState {
        phase: {
            let p = text(&m, "phase");
            if p.is_empty() {
                "idle".to_string()
            } else {
                p.to_string()
            }
        },
        user_stop: flag(&m, "userStop"),
        sealed: flag(&m, "sealed"),
        proxy_only: flag(&m, "proxyOnly"),
        kill_switch_enabled: flag(&m, "killSwitchEnabled"),
        kill_switch_active: flag(&m, "killSwitchActive"),
        connected: flag(&m, "connected"),
        reconnecting: flag(&m, "reconnecting"),
        connect_attempt_active: flag(&m, "connectAttemptActive"),
        swapping_core: flag(&m, "swappingCore"),
        chain_escalated: flag(&m, "chainEscalated"),
        geph_fallback_tried: flag(&m, "gephFallbackTried"),
        pin_relaunched: flag(&m, "pinRelaunched"),
        direct_relaunched: flag(&m, "directRelaunched"),
        aether_terminal_exit_rejected: flag(&m, "aetherTerminalExitRejected"),
        start_mark: int(&m, "startMark"),
        stop_requests: int(&m, "stopRequests"),
        retry_delay_ms: {
            let d = int(&m, "retryDelayMs");
            if d > 0 {
                d
            } else {
                RETRY_FIRST_MS
            }
        },
    };
    let event = text(&m, "event");
    let mut fx: Vec<&'static str> = Vec::new();
    match event {
        // startActiveProfile: already active/transitioning only
        // re-foregrounds; otherwise arm kill switch BEFORE planning.
        "start_active" => {
            if flag(&m, "stateActiveOrTransitioning") {
                fx.push("start_foreground");
            } else {
                st.reset_session();
                st.kill_switch_enabled = flag(&m, "settingsKillSwitch");
                st.user_stop = false;
                st.connect_attempt_active = true;
                st.proxy_only = false;
                st.start_mark = st.stop_requests;
                st.phase = "preparing".to_string();
                fx.extend([
                    "stop_ikev2_if_active",
                    "reset_session",
                    "arm_kill_switch",
                    "start_foreground",
                    "plan_active",
                ]);
            }
        }
        // onStartCommand CMD_START.
        "start_command" => {
            if flag(&m, "foregroundFailed") {
                st.phase = "stopped".to_string();
                fx.extend(["surface_error", "stop_self"]);
            } else if flag(&m, "configBlank") {
                st.phase = "stopped".to_string();
                fx.extend(["surface_error", "stop_foreground", "stop_self"]);
            } else {
                st.reset_session();
                st.kill_switch_enabled = flag(&m, "settingsKillSwitch");
                st.user_stop = false;
                st.proxy_only = flag(&m, "planProxyOnly");
                st.connect_attempt_active = !st.proxy_only;
                st.start_mark = st.stop_requests;
                st.phase = "preparing".to_string();
                fx.extend([
                    "stop_ikev2_if_active",
                    "reset_session",
                    "arm_kill_switch",
                    "start_foreground",
                    "await_teardown",
                    "stop_engines_if_present",
                    "start_tunnel",
                ]);
            }
        }
        // CMD_STOP / onRevoke: userStop first, then stopEverything
        // (which therefore tears down instead of holding).
        "stop_command" | "revoke" => {
            st.user_stop = true;
            st.stop_everything(&m, &mut fx);
        }
        // onDestroy: sealed, unconditional idempotent teardown.
        "destroy" => {
            st.sealed = true;
            st.connected = false;
            st.phase = "stopped".to_string();
            fx.extend([
                "disconnected_keep_error",
                "stop_hold_watch",
                "teardown_leftover",
                "cancel_scope",
            ]);
        }
        // startActiveProfile plan result; stale mark = ignore.
        "plan_result" => {
            if !flag(&m, "sessionCurrent") {
                fx.push("ignore_stale_plan");
            } else {
                match text(&m, "planKind") {
                    "start" => {
                        st.proxy_only = flag(&m, "planProxyOnly");
                        if !st.proxy_only && flag(&m, "vpnPermissionDenied") {
                            fx.push("surface_error");
                            st.stop_everything(&m, &mut fx);
                        } else {
                            st.phase = "connecting".to_string();
                            fx.extend(["on_starting", "start_tunnel"]);
                        }
                    }
                    _ => {
                        fx.push("surface_error");
                        st.stop_everything(&m, &mut fx);
                    }
                }
            }
        }
        // startTunnel gates, in Kotlin order.
        "start_tunnel" => {
            if !flag(&m, "teardownAwaited") {
                fx.push("log_previous_session_closing");
                st.hold_traffic(&mut fx);
            } else if st.sealed || !flag(&m, "sessionCurrent") {
                st.phase = "idle".to_string();
                fx.push("disconnected_keep_error");
            } else {
                st.kill_switch_enabled = flag(&m, "settingsKillSwitch");
                st.user_stop = false;
                st.kill_switch_active = false;
                st.connected = false;
                st.connect_attempt_active = !st.proxy_only;
                if flag(&m, "privateDnsBlocked") {
                    fx.push("surface_error_private_dns");
                    st.stop_everything(&m, &mut fx);
                } else if st.proxy_only && text(&m, "kind") == "xray" {
                    st.kill_switch_enabled = false;
                    st.phase = "connecting".to_string();
                    fx.push("start_proxy_only");
                } else if st.proxy_only && PLANNER_PROXY_ENGINES.contains(&text(&m, "kind")) {
                    st.kill_switch_enabled = false;
                    st.phase = "connecting".to_string();
                    fx.push("start_engine_proxy_only");
                } else if matches!(text(&m, "kind"), "openconnect" | "sing_box") {
                    st.proxy_only = false;
                    if !flag(&m, "holdingTunOk") {
                        fx.push("surface_error_no_interface");
                        st.stop_everything(&m, &mut fx);
                    } else {
                        st.phase = "connecting".to_string();
                        fx.extend(["ensure_holding_tun", "start_engine"]);
                    }
                } else if !flag(&m, "descriptorOk") {
                    st.proxy_only = false;
                    fx.push("surface_error_no_interface");
                    st.stop_everything(&m, &mut fx);
                } else {
                    st.proxy_only = false;
                    st.phase = "connecting".to_string();
                    fx.extend(["establish_tun", "start_engine"]);
                }
            }
        }
        "finish_connected" => {
            if st.sealed || !flag(&m, "sessionCurrent") {
                st.connected = false;
                st.phase = "stopped".to_string();
                fx.extend(["drop_late_start", "teardown_engines_and_tun"]);
            } else {
                st.connected = true;
                st.reconnecting = false;
                st.retry_delay_ms = RETRY_FIRST_MS;
                st.phase = "connected".to_string();
                fx.extend([
                    "stop_hold_watch",
                    "on_connected",
                    "start_stats",
                    "watch_network",
                ]);
            }
        }
        "tunnel_failed" => st.tunnel_failed(&m, &mut fx),
        "stop_everything" => st.stop_everything(&m, &mut fx),
        "hold_retry_due" | "network_back" => {
            let decision = kill_switch_retry_decision(&format!(
                "event={}\nuserStop={}\nkillSwitchActive={}\nreconnecting={}\nattemptRunningMs={}\nholdWatchPresent={}\nnetworkPresent={}\naetherTerminalExitRejected={}\ntunPresent={}\ngephFallbackAllowed={}\nretryDelayMs={}",
                if event == "network_back" { "network_back" } else { "retry_due" },
                b(st.user_stop),
                b(st.kill_switch_active),
                b(st.reconnecting),
                int(&m, "attemptRunningMs"),
                b(flag(&m, "holdWatchPresent")),
                b(flag(&m, "networkPresent")),
                b(st.aether_terminal_exit_rejected),
                b(flag(&m, "tunPresent")),
                b(flag(&m, "gephFallbackAllowed")),
                st.retry_delay_ms,
            ));
            let dm = parse_kv(&decision);
            match text(&dm, "action") {
                "schedule_retry_settle" => {
                    st.retry_delay_ms = RETRY_FIRST_MS;
                    fx.push("schedule_retry");
                }
                "restart_stale_attempt" => {
                    st.retry_delay_ms = RETRY_FIRST_MS;
                    st.tunnel_failed(&m, &mut fx);
                }
                "replan_and_start" | "geph_fallback_terminal_exit" => {
                    st.chain_escalated = false;
                    st.geph_fallback_tried = false;
                    st.pin_relaunched = false;
                    st.direct_relaunched = false;
                    st.reconnecting = true;
                    st.start_mark = st.stop_requests;
                    if text(&dm, "action") == "geph_fallback_terminal_exit" {
                        st.geph_fallback_tried = true;
                        st.kill_switch_enabled = true;
                        st.phase = "connecting".to_string();
                        fx.push("geph_fallback");
                    } else {
                        st.phase = "preparing".to_string();
                        fx.extend(["plan_active_no_proxy", "start_tunnel"]);
                    }
                }
                other => fx.push(match other {
                    "wait_for_network" => "wait_for_network",
                    "ignore_attempt_fresh" => "ignore_attempt_fresh",
                    _ => "ignore",
                }),
            }
        }
        // Steered watchdog (40s) and bootstrap-refused steering-dead
        // share relaunchAetherDirectly.
        "watchdog_timeout" | "steering_dead" => {
            let decision = aether_direct_relaunch(&format!(
                "bridged={}\nconnected={}\ncontrollerCurrent={}\nsealed={}\nuserStop={}\nswappingCore={}\nreconnecting={}\ndirectRelaunched={}\nexitCountry={}\nnotIrNat64Available={}\ndescriptorPresent={}\ngephFallbackAllowed={}\nsuppressPin={}",
                b(flag(&m, "bridged")),
                b(st.connected),
                b(flag(&m, "controllerCurrent")),
                b(st.sealed),
                b(st.user_stop),
                b(st.swapping_core),
                b(st.reconnecting),
                b(st.direct_relaunched),
                text(&m, "exitCountry"),
                b(flag(&m, "notIrNat64Available")),
                b(flag(&m, "descriptorPresent")),
                b(flag(&m, "gephFallbackAllowed")),
                b(flag(&m, "suppressPin")),
            ));
            let dm = parse_kv(&decision);
            match text(&dm, "action") {
                "ignore" => fx.push("ignore"),
                "geph_fallback" => {
                    st.direct_relaunched = true;
                    st.geph_fallback_tried = true;
                    st.kill_switch_enabled = true;
                    st.phase = "connecting".to_string();
                    fx.extend(["detach_controller", "stop_helpers", "geph_fallback"]);
                }
                "hold_fail_closed" => {
                    st.direct_relaunched = true;
                    fx.extend(["detach_controller", "stop_helpers"]);
                    st.tunnel_failed(&m, &mut fx);
                }
                _ => {
                    st.direct_relaunched = true;
                    st.phase = "connecting".to_string();
                    fx.extend([
                        "detach_controller",
                        "stop_helpers",
                        "launch_aether_verified",
                    ]);
                }
            }
        }
        "tor_deadline" => {
            if !flag(&m, "bridged") && flag(&m, "stateTransitioning") {
                st.tunnel_failed(&m, &mut fx);
            } else {
                fx.push("ignore");
            }
        }
        "reconnect_deadline" => {
            if st.reconnecting && !st.connected && !st.user_stop {
                st.tunnel_failed(&m, &mut fx);
            } else {
                fx.push("ignore");
            }
        }
        "cross_outer_ready" => {
            if int(&m, "carrierPort") > 0 {
                st.phase = "connecting".to_string();
                fx.push("start_cross_inner");
            } else if st.chain_escalated && flag(&m, "gephFallbackAllowed") {
                st.geph_fallback_tried = true;
                st.kill_switch_enabled = true;
                st.phase = "connecting".to_string();
                fx.push("geph_fallback");
            } else {
                fx.push("surface_error");
                st.stop_everything(&m, &mut fx);
            }
        }
        "cross_inner" => {
            if text(&m, "innerKind") == "geph" {
                fx.push("surface_error");
                st.stop_everything(&m, &mut fx);
            } else {
                st.phase = "connecting".to_string();
                fx.push("start_cross_inner_engine");
            }
        }
        "aether_stopped" => {
            let decision = aether_stopped_decision(input);
            let dm = parse_kv(&decision);
            if flag(&dm, "terminalExitRejected") {
                st.aether_terminal_exit_rejected = true;
            }
            match text(&dm, "action") {
                "relaunch_unpinned_once" => {
                    st.pin_relaunched = true;
                    st.phase = "connecting".to_string();
                    fx.push("relaunch_aether_unpinned");
                }
                "chain_escalate_psiphon_carrier" => {
                    st.chain_escalated = true;
                    st.kill_switch_enabled = true;
                    st.phase = "connecting".to_string();
                    fx.push("start_cross_chain");
                }
                "geph_fallback" => {
                    st.geph_fallback_tried = true;
                    st.kill_switch_enabled = true;
                    st.phase = "connecting".to_string();
                    fx.push("geph_fallback");
                }
                "hold_fail_closed" => st.tunnel_failed(&m, &mut fx),
                _ => st.tunnel_failed(&m, &mut fx),
            }
        }
        _ => fx.push("ignore_unknown_event"),
    }
    // Rollback/shadow guard: simulation until equality + phone.
    let apply = !flag(&m, "rollback")
        && flag(&m, "previousStageOk")
        && flag(&m, "equalityProven")
        && flag(&m, "phoneProven");
    kv(&[
        ("event", s(event)),
        ("phase", st.phase.clone()),
        ("userStop", s(b(st.user_stop))),
        ("sealed", s(b(st.sealed))),
        ("proxyOnly", s(b(st.proxy_only))),
        ("killSwitchEnabled", s(b(st.kill_switch_enabled))),
        ("killSwitchActive", s(b(st.kill_switch_active))),
        ("connected", s(b(st.connected))),
        ("reconnecting", s(b(st.reconnecting))),
        ("connectAttemptActive", s(b(st.connect_attempt_active))),
        ("swappingCore", s(b(st.swapping_core))),
        ("chainEscalated", s(b(st.chain_escalated))),
        ("gephFallbackTried", s(b(st.geph_fallback_tried))),
        ("pinRelaunched", s(b(st.pin_relaunched))),
        ("directRelaunched", s(b(st.direct_relaunched))),
        (
            "aetherTerminalExitRejected",
            s(b(st.aether_terminal_exit_rejected)),
        ),
        ("startMark", st.start_mark.to_string()),
        ("stopRequests", st.stop_requests.to_string()),
        ("retryDelayMs", st.retry_delay_ms.to_string()),
        ("effects", fx.join(",")),
        (
            "execution",
            s(if apply { "apply" } else { "simulation_only" }),
        ),
        ("applyEffects", s(b(apply))),
        ("kotlinFallback", s(b(!apply))),
        ("rollback", s(b(flag(&m, "rollback")))),
    ])
}

// ------------------------------------------------------------- dispatch --
// Future brain_call wiring (do NOT wire yet): declare the module in
// lib.rs and route these ops from brain::brain_call only behind the
// stage gate above, shadow-compare first, orchestration last.

pub fn migration15_call(op: &str, input: &str) -> Option<String> {
    Some(match op {
        "migration15_stage_gate" => migration15_stage_gate(input),
        "security_guard_report" => security_guard_report(input),
        "private_dns_gate" => private_dns_gate(input),
        "exit_policy" => exit_policy(input),
        "us_state_preference" => us_state_preference(input),
        "endpoint_cache" => endpoint_cache(input),
        "fail_fast" => fail_fast(input),
        "geph_fallback_gate" => geph_fallback_gate(input),
        "aether_stopped_decision" => aether_stopped_decision(input),
        "empty_split_gate" => empty_split_gate(input),
        "app_rules" => app_rules(input),
        "flow_guard" => flow_guard(input),
        "lan_route_plan" => lan_route_plan(input),
        "lan_share_gate" => lan_share_gate(input),
        "routing_gate" => routing_gate(input),
        "per_app_config_gate" => per_app_config_gate(input),
        "start_plan_gate" => start_plan_gate(input),
        "plan_failure_message" => plan_failure_message(input.trim()).to_string(),
        "cross_chain_gate" => cross_chain_gate(input),
        "aether_start_route" => aether_start_route(input),
        "geph_steering_result" => geph_steering_result(input),
        "aether_direct_relaunch" => aether_direct_relaunch(input),
        "handshake_gate" => handshake_gate(input),
        "handshake_helper_failure" => handshake_helper_failure(input),
        "stop_everything_decision" => stop_everything_decision(input),
        "tunnel_failed_decision" => tunnel_failed_decision(input),
        "kill_switch_retry_decision" => kill_switch_retry_decision(input),
        "orchestration_simulate" => orchestration_simulate(input),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(out: &str, key: &str) -> String {
        parse_kv(out).get(key).cloned().unwrap_or_default()
    }

    #[test]
    fn stage_gate_shadow_rollback_and_stop_next() {
        let shadow = migration15_stage_gate("stage=exit\npreviousStageOk=1\n");
        assert_eq!(get(&shadow, "action"), "shadow_compare");
        assert_eq!(get(&shadow, "kotlinFallback"), "1");
        let blocked = migration15_stage_gate("stage=split\npreviousStageOk=0\n");
        assert_eq!(get(&blocked, "action"), "stop_next_stage");
        let sim = migration15_stage_gate("stage=orchestration\npreviousStageOk=1\n");
        assert_eq!(get(&sim, "mode"), "orchestration_simulation_only");
        let rb = migration15_stage_gate(
            "stage=orchestration\npreviousStageOk=1\nequalityProven=1\nphoneProven=1\nrollback=1\n",
        );
        assert_eq!(get(&rb, "action"), "kotlin_fallback");
        let apply = migration15_stage_gate(
            "stage=orchestration\npreviousStageOk=1\nequalityProven=1\nphoneProven=1\n",
        );
        assert_eq!(get(&apply, "applyRust"), "1");
    }

    #[test]
    fn security_guard_exact_reasons() {
        let clean = security_guard_report(&format!("certSha256={}\n", EXPECTED_CERT_SHA256));
        assert_eq!(get(&clean, "unsafe"), "0");
        assert_eq!(get(&clean, "sensitiveFeaturesAllowed"), "1");
        let play =
            security_guard_report(&format!("certSha256={}\n", PLAY_CERT_SHA256.to_uppercase()));
        assert_eq!(get(&play, "tampered"), "0");
        let bad = security_guard_report("suPresent=1\ntestKeys=1\ndebuggable=1\n");
        assert_eq!(get(&bad, "rooted"), "1");
        assert_eq!(get(&bad, "tampered"), "1");
        assert_eq!(
            get(&bad, "reasons"),
            "su binary present;test-keys build;signing certificate unavailable;debuggable build"
        );
    }

    #[test]
    fn private_dns_manual_vs_active_and_ack() {
        // Manual host ignores INTERNET; isActive requires it; VPN skipped.
        let out = private_dns_gate(
            "sdk=34\nnetworks=1:1:1:vpn.example;0:0:1:dns.example\nacknowledgedHost=\n",
        );
        assert_eq!(get(&out, "manualHost"), "dns.example");
        assert_eq!(get(&out, "active"), "0");
        assert_eq!(get(&out, "action"), "allow");
        let blocked = private_dns_gate(
            "sdk=34\nnetworks=0:1:1:dns.example\nacknowledgedHost=other.example\n",
        );
        assert_eq!(get(&blocked, "action"), "block_fail_closed");
        assert_eq!(get(&blocked, "blockDotPort853"), "1");
        let acked = private_dns_gate(
            "sdk=34\nnetworks=0:1:1:dns.example\nacknowledgedHost=dns.example\ncarrier=1\n",
        );
        assert_eq!(get(&acked, "action"), "allow");
        assert_eq!(get(&acked, "blockDotPort853"), "0");
        let old = private_dns_gate("sdk=27\nnetworks=0:1:1:dns.example\n");
        assert_eq!(get(&old, "active"), "0");
        assert_eq!(get(&old, "manualHost"), "");
    }

    #[test]
    fn exit_policy_nat64_and_loc_proof() {
        assert_eq!(
            gool_nat64_country(" us ", "masque", true).as_deref(),
            Some("US")
        );
        assert_eq!(gool_nat64_country("US", "wg", true), None);
        assert_eq!(gool_nat64_country("US", "gool", false), None);
        assert_eq!(
            not_ir_nat64_country("!IR", "masque", true).as_deref(),
            Some("NL")
        );
        assert_eq!(probe_budget_ms("turbo"), 105_000);
        assert_eq!(probe_budget_ms("balanced"), 180_000);
        assert!(is_foreign_policy("!IR") && is_foreign_policy("DE"));
        assert!(!is_foreign_policy("IR") && !is_foreign_policy(""));
        assert_eq!(last_aether_exit_policy("US", true), "US-STRICT");
        assert!(exit_loc_ok("!IR", &[None, Some("NL".into())]));
        assert!(!exit_loc_ok("US", &[Some("IR".into()), Some("US".into())]));
        assert!(!exit_loc_ok("!IR", &[None, None, None]));
        assert!(geph_exit_proof_ok("", &[None]));
        assert!(!geph_exit_proof_ok("!IR", &[None, None, None]));
        assert!(geph_exit_proof_ok("DE", &[None, Some("DE".into())]));
    }

    #[test]
    fn us_state_preference_decisions() {
        assert_eq!(
            us_state_decide("GA", "US", "ATL", 1, 0, 1, false),
            "ACCEPT_MATCH"
        );
        assert_eq!(
            us_state_decide("GA", "US", "ORD", 1, 0, 1, false),
            "ACCEPT_OTHER_US"
        );
        assert_eq!(
            us_state_decide("GA", "US", "ORD", 1, 0, 3, false),
            "RETRY_STATE"
        );
        assert_eq!(
            us_state_decide("GA", "US", "ORD", 1, 1, 3, false),
            "ACCEPT_OTHER_US"
        );
        assert_eq!(
            us_state_decide("GA", "IR", "ATL", 1, 0, 3, false),
            "REJECT_NON_US"
        );
        assert_eq!(us_state_decide("GA", "", "", 1, 0, 3, false), "PROBE_AGAIN");
        assert_eq!(
            us_state_decide("GA", "US", "ORD", 3, 0, 3, true),
            "REJECT_STATE_STRICT"
        );
        assert_eq!(colo_label("ORD"), "Chicago — Illinois (ORD)");
        assert_eq!(colo_label("XXX"), "XXX");
        assert_eq!(colo_label(""), "?");
        let out = us_state_preference(
            "exitCountry=US\nusState=GA\nloc=US\ncolo=ORD\nattempt=1\notherUsSeen=0\n",
        );
        assert_eq!(get(&out, "action"), "ACCEPT");
        assert_eq!(get(&out, "wantedReached"), "0");
        let probe = us_state_preference("exitCountry=US\nusState=GA\nloc=\ncolo=\nattempt=1\n");
        assert_eq!(get(&probe, "action"), "FAIL_UNVERIFIED_EXIT");
    }

    fn entry(endpoint: &str, loss: f64, ping: i64) -> EndpointEntry {
        EndpointEntry {
            endpoint: endpoint.to_string(),
            protocol: "masque".to_string(),
            transport: "h3".to_string(),
            loss_ratio: loss,
            median_ping_ms: ping,
            measured_at_ms: 1_000,
            pin_failures: 0,
        }
    }

    #[test]
    fn endpoint_cache_ranking_freshness_pin() {
        let inc = entry("1.1.1.1:443", 0.2, 100);
        assert!(endpoint_is_fresh(&inc, 1_000 + ENDPOINT_TTL_MS));
        assert!(!endpoint_is_fresh(&inc, 1_001 + ENDPOINT_TTL_MS));
        assert!(!endpoint_is_fresh(&inc, 999));
        // Loss wins beyond one probe step; ping needs a clear win.
        assert!(endpoint_better(&entry("2.2.2.2:443", 0.0, 500), Some(&inc)));
        assert!(!endpoint_better(&entry("2.2.2.2:443", 0.4, 10), Some(&inc)));
        assert!(endpoint_better(&entry("2.2.2.2:443", 0.2, 89), Some(&inc)));
        assert!(!endpoint_better(&entry("2.2.2.2:443", 0.2, 90), Some(&inc)));
        let kept = endpoint_merge(Some(&inc), &entry("2.2.2.2:443", 0.2, 95), 2_000);
        assert_eq!(kept.endpoint, "1.1.1.1:443");
        let same = endpoint_merge(Some(&inc), &entry("1.1.1.1:443", 0.9, 900), 2_000);
        assert_eq!(same.loss_ratio, 0.9);
        let once = endpoint_on_pin_failure(&inc).unwrap();
        assert_eq!(once.pin_failures, 1);
        assert!(endpoint_on_pin_failure(&once).is_none());
        let selected = endpoint_select(
            &[
                entry("1.1.1.1:443", 0.2, 100),
                entry("2.2.2.2:443", 0.0, 300),
            ],
            2_000,
        )
        .unwrap();
        assert_eq!(selected.endpoint, "2.2.2.2:443");
    }

    #[test]
    fn endpoint_parse_and_quality() {
        assert_eq!(
            parse_learned_endpoint("selected MASQUE gateway 1.2.3.4:443.").as_deref(),
            Some("1.2.3.4:443")
        );
        assert_eq!(
            parse_learned_endpoint("using cloudflare edge [2606:4700::1]:8443").as_deref(),
            Some("[2606:4700::1]:8443")
        );
        assert_eq!(
            parse_learned_endpoint("selected MASQUE gateway 999.1.1.1:443"),
            None
        );
        assert_eq!(
            parse_learned_endpoint("selected MASQUE gateway host:443"),
            None
        );
        assert_eq!(parse_learned_endpoint("unrelated 1.2.3.4:443"), None);
        let (loss, median) = quality_summary(&[30, 10, 20, 40], 2, 10).unwrap();
        assert_eq!(loss, 0.2);
        assert_eq!(median, 30);
        assert!(quality_summary(&[], 10, 10).is_none());
    }

    #[test]
    fn fail_fast_thresholds_and_steering_dead_once() {
        let one =
            fail_fast("line=exit location IR rejected\ngenerationCurrent=1\nverifyExitLoc=1\n");
        assert_eq!(get(&one, "action"), "fail");
        let wait =
            fail_fast("line=exit location IR rejected\ngenerationCurrent=1\nexitRejectedCount=0\n");
        assert_eq!(get(&wait, "action"), "count_and_wait");
        assert_eq!(get(&wait, "threshold"), "2");
        let stale = fail_fast(
            "line=tls pin none of the keys matched\ngenerationCurrent=0\npinMismatchCount=9\n",
        );
        assert_eq!(get(&stale, "action"), "ignore");
        let dead = fail_fast(
            "line=bootstrap tunnel upstream proxy refused\ngenerationCurrent=1\nbootstrapRefusedCount=1\nhandshakePresent=1\nsteeringDeadCallbackPresent=1\n",
        );
        assert_eq!(get(&dead, "action"), "steering_dead");
        let again = fail_fast(
            "line=bootstrap tunnel upstream proxy refused\ngenerationCurrent=1\nbootstrapRefusedCount=2\nhandshakePresent=1\nsteeringDeadCallbackPresent=1\nsteeringDeadAlreadyFired=1\n",
        );
        assert_eq!(get(&again, "action"), "ignore_already_fired");
    }

    #[test]
    fn fallback_chain_and_geph_gates() {
        assert_eq!(
            chain_fallback_decide(true, false, false, false, true, false, true),
            "ESCALATE"
        );
        assert_eq!(
            chain_fallback_decide(true, false, true, false, true, false, true),
            "SURFACE_ERROR"
        );
        assert_eq!(
            auto_fallback_next("AETHER", true, false, false, false, true, true),
            "GEPH"
        );
        assert_eq!(
            auto_fallback_next("AETHER", true, false, true, true, true, true),
            "GIVE_UP"
        );
        assert_eq!(
            auto_fallback_next("GEPH", true, false, false, true, true, true),
            "GIVE_UP"
        );
        let strict = geph_fallback_gate(
            "descriptorPresent=1\nchainFallbackEnabled=1\ngephProfilePresent=1\ngephSecretPresent=1\nlastAetherExitPolicy=US-STRICT\n",
        );
        assert_eq!(get(&strict, "blockedReason"), "us_strict_not_honourable");
        let not_ir = geph_fallback_gate(
            "descriptorPresent=1\nchainFallbackEnabled=1\ngephProfilePresent=1\ngephSecretPresent=1\nlastAetherExitPolicy=!IR\ngephExitCity=X\n",
        );
        assert_eq!(get(&not_ir, "allowed"), "1");
        assert_eq!(get(&not_ir, "exitCountry"), "NL");
        assert_eq!(get(&not_ir, "exitCity"), "");
        let disabled =
            geph_fallback_gate("descriptorPresent=1\ngephProfilePresent=1\ngephSecretPresent=1\n");
        assert_eq!(get(&disabled, "blockedReason"), "chain_fallback_disabled");
    }

    #[test]
    fn aether_stopped_ordering() {
        let pin = aether_stopped_decision(
            "pinnedEntryPresent=1\nnetworkKindPresent=1\nsessionCurrent=1\ndescriptorPresent=1\n",
        );
        assert_eq!(get(&pin, "action"), "relaunch_unpinned_once");
        let foreign = aether_stopped_decision(
            "sessionCurrent=1\ndescriptorPresent=1\nlastAetherExitPolicy=DE\nchainFallbackEnabled=1\npairingAvailable=1\n",
        );
        assert_eq!(get(&foreign, "action"), "hold_fail_closed");
        let chain = aether_stopped_decision(
            "sessionCurrent=1\ndescriptorPresent=1\nchainFallbackEnabled=1\npairingAvailable=1\n",
        );
        assert_eq!(get(&chain, "action"), "chain_escalate_psiphon_carrier");
        let established = aether_stopped_decision(
            "establishedOnce=1\nsessionCurrent=1\ndescriptorPresent=1\nchainFallbackEnabled=1\npairingAvailable=1\n",
        );
        assert_eq!(get(&established, "action"), "tunnel_failed");
    }

    #[test]
    fn split_routing_and_flow_guard() {
        let empty = empty_split_gate("perAppProxyEnabled=1\nperAppPackageCount=0\n");
        assert_eq!(get(&empty, "emptySplit"), "1");
        let bypass_empty_ok =
            empty_split_gate("perAppProxyEnabled=1\nperAppBypassMode=1\nperAppPackageCount=0\n");
        assert_eq!(get(&bypass_empty_ok, "emptySplit"), "0");
        let allow = app_rules("perAppProxyEnabled=1\nperAppPackageCount=2\n");
        assert_eq!(get(&allow, "mode"), "allow_listed_only");
        assert_eq!(flow_guard_app_id(20_123), 10_123);
        assert_eq!(flow_guard_app_id(101_234), 1_234);
        let denied = flow_guard(
            "perAppProxyEnabled=1\nperAppPackageCount=1\nresolvedAppCount=1\nsdk=34\nuid=-1\nselfUid=10123\n",
        );
        assert_eq!(get(&denied, "uidAllowed"), "0");
        let resolver = flow_guard(
            "perAppProxyEnabled=1\nperAppPackageCount=1\nresolvedAppCount=1\nsdk=34\nuid=1051\nselfUid=10123\n",
        );
        assert_eq!(get(&resolver, "uidAllowed"), "1");
        let per_app = per_app_config_gate(
            "perAppConfigEnabled=1\nperAppConfigRouteCount=1\nanyProfileUnsupported=1\n",
        );
        assert_eq!(get(&per_app, "action"), "fail_whole_start");
        assert_eq!(get(&per_app, "directOutbound"), "0");
    }

    #[test]
    fn lan_and_share_gates() {
        let bypass = lan_route_plan("vpnBypassLan=Bypass\nkind=aether\n");
        assert_eq!(get(&bypass, "ipv4Routes"), "lan_bypass_routes");
        assert_eq!(get(&bypass, "ipv6Routes"), "2000::/3,fc00::/18");
        let follow =
            lan_route_plan("vpnBypassLan=FollowConfig\nkind=aether\nrulesetPrivateDirect=1\n");
        assert_eq!(get(&follow, "bypassLan"), "1");
        let full = lan_route_plan("vpnBypassLan=NotBypass\nkind=xray\n");
        assert_eq!(get(&full, "ipv4Routes"), "0.0.0.0/0");
        assert!(is_private_matcher("geoip:private"));
        assert!(!is_private_matcher("geoip:ir"));
        let weak = lan_share_gate(
            "proxySharing=1\nusernamePresent=1\npasswordLength=15\nsensitiveFeaturesAllowed=1\n",
        );
        assert_eq!(get(&weak, "lanShare"), "0");
        let ok = lan_share_gate(
            "proxySharing=1\nusernamePresent=1\npasswordLength=16\nsensitiveFeaturesAllowed=1\nappendHttpProxy=1\n",
        );
        assert_eq!(get(&ok, "lanShare"), "1");
        let carrier = lan_share_gate(
            "proxySharing=1\nusernamePresent=1\npasswordLength=16\nsensitiveFeaturesAllowed=1\ncarrier=1\nappendHttpProxy=1\n",
        );
        assert_eq!(get(&carrier, "lanShare"), "0");
        assert_eq!(get(&carrier, "appendHttpProxy"), "0");
    }

    #[test]
    fn planner_order_and_cross_chain() {
        let per_app_first = start_plan_gate(
            "profilePresent=1\nperAppConfigEnabled=1\nperAppConfigRouteCount=1\nikev2=1\nkind=sing_box\n",
        );
        assert_eq!(get(&per_app_first, "action"), "plan_per_app_config");
        let geph = start_plan_gate("profilePresent=1\ngeph=1\nkind=geph\n");
        assert_eq!(get(&geph, "action"), "failure_geph_missing");
        assert!(planner_proxy_only_kotlin(true, "ProxyOnly", "aether"));
        // Kotlin fallback excludes sing_box (brain.rs differs; shadow
        // comparison must report this rather than silently match).
        assert!(!planner_proxy_only_kotlin(true, "ProxyOnly", "sing_box"));
        assert_eq!(plan_failure_message("GephNoSecret"), "geph_no_secret");
        assert_eq!(plan_failure_message("whatever"), "config_invalid");
        let inner_geph = cross_chain_gate("innerGeph=1\n");
        assert_eq!(get(&inner_geph, "action"), "failure_crosschain_bad_dialer");
        let outer_geph = cross_chain_gate("outerGeph=1\n");
        assert_eq!(get(&outer_geph, "action"), "failure_crosschain_bad_carrier");
    }

    #[test]
    fn aether_route_steering_order() {
        let nat64 =
            aether_start_route("exitCountry=US\nprotocol=masque\ntransport=h3\nteamBlank=1\n");
        assert_eq!(get(&nat64, "action"), "launch_gool_nat64");
        assert_eq!(get(&nat64, "suppressPin"), "1");
        let not_ir =
            aether_start_route("exitCountry=!IR\nprotocol=masque\ntransport=h3\nteamBlank=1\n");
        assert_eq!(get(&not_ir, "action"), "launch_gool_nat64_not_ir");
        assert_eq!(get(&not_ir, "launchExitCountry"), "NL");
        let geph = aether_start_route(
            "exitCountry=DE\nprotocol=masque\ntransport=h3\nteamBlank=1\ngephSteeringAvailable=1\n",
        );
        assert_eq!(get(&geph, "action"), "geph_steering");
        let hold =
            aether_start_route("exitCountry=DE\nprotocol=masque\ntransport=h3\nteamBlank=1\n");
        assert_eq!(get(&hold, "action"), "hold_fail_closed");
        let retry = aether_start_route(
            "exitCountry=DE\nprotocol=masque\ntransport=h3\nteamBlank=1\nsteeringAttempt=1\n",
        );
        assert_eq!(get(&retry, "action"), "psiphon_handshake_helper");
        let plain =
            aether_start_route("exitCountry=\nprotocol=masque\ntransport=h3\nteamBlank=1\n");
        assert_eq!(get(&plain, "action"), "launch_direct");
        let wg = aether_start_route("exitCountry=DE\nprotocol=wg\ntransport=h3\nteamBlank=1\n");
        assert_eq!(get(&wg, "action"), "launch_direct");
    }

    #[test]
    fn handshake_gate_consumes_stale() {
        let stale = handshake_gate("kind=steered\nsessionCurrent=0\n");
        assert_eq!(get(&stale, "launch"), "0");
        assert_eq!(get(&stale, "gateConsumed"), "1");
        let retry = handshake_helper_failure("steeringAttempt=0\nsessionCurrent=1\n");
        assert_eq!(get(&retry, "action"), "retry_steering_helper_once");
        let fallback = handshake_helper_failure("steeringAttempt=1\nsessionCurrent=1\n");
        assert_eq!(get(&fallback, "action"), "launch_fallback_direct_verified");
    }

    #[test]
    fn kill_switch_decisions() {
        let hold = stop_everything_decision(
            "ownsEngines=1\nkillSwitchEnabled=1\nconnectAttemptActive=1\n",
        );
        assert_eq!(get(&hold, "action"), "hold_traffic");
        let user = stop_everything_decision(
            "ownsEngines=1\nuserStop=1\nkillSwitchEnabled=1\nconnected=1\n",
        );
        assert_eq!(get(&user, "action"), "teardown");
        let foreign = tunnel_failed_decision("connectAttemptActive=1\nlastAetherExitPolicy=!IR\n");
        assert_eq!(get(&foreign, "action"), "hold_traffic");
        assert_eq!(get(&foreign, "killSwitchEnabled"), "1");
        let proxy =
            tunnel_failed_decision("proxyOnly=1\nconnectAttemptActive=1\nkillSwitchEnabled=1\n");
        assert_eq!(get(&proxy, "action"), "surface_error_and_stop");
        let ignored = tunnel_failed_decision("killSwitchActive=1\nconnected=1\n");
        assert_eq!(get(&ignored, "action"), "ignore");
        assert_eq!(hold_retry_schedule(3_000), (3_000, 6_000));
        assert_eq!(hold_retry_schedule(40_000), (40_000, 60_000));
        let wait = kill_switch_retry_decision(
            "event=retry_due\nkillSwitchActive=1\nholdWatchPresent=1\nnetworkPresent=0\nretryDelayMs=3000\n",
        );
        assert_eq!(get(&wait, "action"), "wait_for_network");
    }

    #[test]
    fn orchestration_simulation_is_shadow_until_proven() {
        let out = orchestration_simulate(
            "event=start_active\nphase=idle\nsettingsKillSwitch=1\nstopRequests=7\n",
        );
        assert_eq!(get(&out, "phase"), "preparing");
        assert_eq!(get(&out, "killSwitchEnabled"), "1");
        assert_eq!(get(&out, "startMark"), "7");
        assert_eq!(get(&out, "execution"), "simulation_only");
        assert_eq!(get(&out, "applyEffects"), "0");
        assert!(get(&out, "effects").contains("plan_active"));
        let proven = orchestration_simulate(
            "event=start_active\nsettingsKillSwitch=1\npreviousStageOk=1\nequalityProven=1\nphoneProven=1\n",
        );
        assert_eq!(get(&proven, "applyEffects"), "1");
        let rollback = orchestration_simulate(
            "event=start_active\nsettingsKillSwitch=1\npreviousStageOk=1\nequalityProven=1\nphoneProven=1\nrollback=1\n",
        );
        assert_eq!(get(&rollback, "kotlinFallback"), "1");
    }

    #[test]
    fn orchestration_failure_holds_never_direct() {
        let out = orchestration_simulate(
            "event=tunnel_failed\nphase=connecting\nconnectAttemptActive=1\nchainFallbackEnabled=1\nretryDelayMs=3000\n",
        );
        assert_eq!(get(&out, "phase"), "holding");
        assert_eq!(get(&out, "killSwitchActive"), "1");
        assert_eq!(get(&out, "retryDelayMs"), "6000");
        assert!(get(&out, "effects").contains("ensure_holding_tun"));
        let stop = orchestration_simulate(
            "event=stop_command\nphase=connected\nconnected=1\nkillSwitchEnabled=1\nownsEngines=1\n",
        );
        assert_eq!(get(&stop, "phase"), "stopped");
        assert_eq!(get(&stop, "userStop"), "1");
        let stale_plan = orchestration_simulate(
            "event=plan_result\nphase=preparing\nplanKind=start\nsessionCurrent=0\n",
        );
        assert_eq!(get(&stale_plan, "effects"), "ignore_stale_plan");
        let dns = orchestration_simulate(
            "event=start_tunnel\nphase=preparing\nteardownAwaited=1\nsessionCurrent=1\nsettingsKillSwitch=1\nprivateDnsBlocked=1\nkind=aether\ndescriptorOk=1\n",
        );
        // Private-DNS block goes through stopEverything, which holds
        // because the kill switch is armed during a connect attempt.
        assert_eq!(get(&dns, "phase"), "holding");
    }

    #[test]
    fn dispatch_known_and_unknown_ops() {
        assert!(migration15_call("orchestration_simulate", "event=destroy\n").is_some());
        assert!(migration15_call("nope", "").is_none());
        assert_eq!(
            migration15_call("plan_failure_message", "GephNoSecret").as_deref(),
            Some("geph_no_secret")
        );
    }
}
