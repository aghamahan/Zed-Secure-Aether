//! Rust "brain" for the ZedSecure + Aether build.
//!
//! The Android UI and VpnService stay Kotlin (Compose / platform APIs),
//! but profile validation and construction of the Aether core's
//! environment live here so the logic is shared, testable and native.
//! Input and output are simple `key=value` lines to avoid a JSON
//! dependency in this small crate.

pub mod brain;

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};

fn parse(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn pick(map: &BTreeMap<String, String>, key: &str, allowed: &[&'static str], default: &'static str) -> &'static str {
    match map.get(key).map(|s| s.as_str()) {
        Some(v) if allowed.contains(&v) => allowed.iter().find(|a| **a == v).unwrap(),
        _ => default,
    }
}

fn flag(map: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(map.get(key).map(|s| s.as_str()), Some("1") | Some("true"))
}

/// Build the AETHER_* environment for the core from profile fields.
/// Returns `KEY=value` lines, or an empty string if required fields
/// (workDir, socksPort, httpPort) are missing/invalid.
pub fn build_aether_env(input: &str) -> String {
    let m = parse(input);
    let work_dir = match m.get("workDir") {
        Some(d) if d.starts_with('/') && !d.contains('\n') => d.clone(),
        _ => return String::new(),
    };
    let port = |key: &str| -> Option<u16> {
        m.get(key).and_then(|v| v.parse::<u16>().ok()).filter(|p| *p >= 1024)
    };
    let (socks_port, http_port) = match (port("socksPort"), port("httpPort")) {
        (Some(a), Some(b)) if a != b => (a, b),
        _ => return String::new(),
    };

    let protocol = pick(&m, "protocol", &["masque", "wg", "gool"], "masque");
    let transport = pick(&m, "transport", &["h3", "h2"], "h3");
    let scan = pick(
        &m,
        "scanMode",
        &["turbo", "balanced", "thorough", "stealth", "ironclad"],
        "balanced",
    );
    let noize = pick(&m, "noize", &["off", "light", "balanced", "aggressive"], "balanced");
    let ip = pick(&m, "ipVersion", &["v4", "v6", "dual"], "dual");
    let perf = pick(&m, "perfProfile", &["low", "medium", "high"], "medium");
    let log = pick(&m, "logLevel", &["error", "warn", "info", "debug"], "info");

    let mut out: Vec<(String, String)> = vec![
        ("AETHER_CONFIG".into(), format!("{work_dir}/aether.toml")),
        ("AETHER_WG_CONFIG".into(), format!("{work_dir}/aether-wg.toml")),
        ("AETHER_MASQUE_CONFIG".into(), format!("{work_dir}/aether-masque.toml")),
        ("AETHER_SOCKS".into(), format!("127.0.0.1:{socks_port}")),
        ("AETHER_HTTP_PROXY".into(), format!("127.0.0.1:{http_port}")),
        ("AETHER_PROTOCOL".into(), protocol.into()),
        ("AETHER_SCAN".into(), scan.into()),
        ("AETHER_NOIZE".into(), noize.into()),
        ("AETHER_IP".into(), ip.into()),
        ("AETHER_LOG_LEVEL".into(), log.into()),
        (
            "AETHER_QUICK_RECONNECT".into(),
            if flag(&m, "quickReconnect") { "1".into() } else { "0".into() },
        ),
        ("AETHER_PERF_PROFILE".into(), perf.into()),
    ];

    if protocol == "masque" && transport == "h2" {
        out.push(("AETHER_MASQUE_HTTP2".into(), "1".into()));
        if flag(&m, "fragment") {
            out.push(("AETHER_MASQUE_H2_FRAGMENT".into(), "1".into()));
        }
    }
    let push_opt = |key: &str, env: &str, out: &mut Vec<(String, String)>| {
        if let Some(v) = m.get(key) {
            if !v.is_empty() && !v.contains('\n') {
                out.push((env.into(), v.clone()));
            }
        }
    };
    push_opt("endpoint", "AETHER_PEER", &mut out);
    if protocol == "gool" {
        let outer = m.get("wiwOuterPeer").map(|s| !s.is_empty()).unwrap_or(false);
        let inner = m.get("wiwInnerPeer").map(|s| !s.is_empty()).unwrap_or(false);
        push_opt("wiwOuterPeer", "AETHER_WIW_OUTER_PEER", &mut out);
        push_opt("wiwInnerPeer", "AETHER_WIW_INNER_PEER", &mut out);
        if !outer && !inner {
            out.push(("AETHER_WIW_PEERS".into(), "auto".into()));
        }
    }
    push_opt("routeBlock", "AETHER_ROUTE_BLOCK", &mut out);
    push_opt("routeDirect", "AETHER_ROUTE_DIRECT", &mut out);
    if m.get("team").map(|s| !s.is_empty()).unwrap_or(false) {
        push_opt("team", "AETHER_TEAM", &mut out);
        push_opt("accessToken", "AETHER_ACCESS_TOKEN", &mut out);
        push_opt("accessClientId", "AETHER_ACCESS_CLIENT_ID", &mut out);
        push_opt("accessClientSecret", "AETHER_ACCESS_CLIENT_SECRET", &mut out);
        if flag(&m, "gatewayProxy") {
            out.push(("AETHER_GATEWAY".into(), "1".into()));
        }
    }
    if let Some(upstream) = port("upstreamSocksPort") {
        out.push(("AETHER_UPSTREAM".into(), format!("socks5://127.0.0.1:{upstream}")));
    }

    out.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---- Minimal JNI bridge (no external crates) ----
// JNINativeInterface indices: NewStringUTF=167, GetStringUTFChars=169,
// ReleaseStringUTFChars=170.
type JNIEnv = *mut *const usize;
type JObject = *mut c_void;
type JString = *mut c_void;

unsafe fn jni_fn(env: JNIEnv, index: usize) -> usize {
    let table = *env;
    *table.add(index)
}

#[no_mangle]
pub extern "system" fn Java_dev_cluvex_zedsecure_core_RustBrain_buildAetherEnv(
    env: JNIEnv,
    _this: JObject,
    input: JString,
) -> JString {
    unsafe {
        if env.is_null() || input.is_null() {
            return std::ptr::null_mut();
        }
        let get_chars: extern "system" fn(JNIEnv, JString, *mut u8) -> *const c_char =
            std::mem::transmute(jni_fn(env, 169));
        let release_chars: extern "system" fn(JNIEnv, JString, *const c_char) =
            std::mem::transmute(jni_fn(env, 170));
        let new_string: extern "system" fn(JNIEnv, *const c_char) -> JString =
            std::mem::transmute(jni_fn(env, 167));

        let chars = get_chars(env, input, std::ptr::null_mut());
        if chars.is_null() {
            return std::ptr::null_mut();
        }
        let text = CStr::from_ptr(chars).to_string_lossy().into_owned();
        release_chars(env, input, chars);

        let result = build_aether_env(&text);
        match CString::new(result) {
            Ok(c) => new_string(env, c.as_ptr()),
            Err(_) => std::ptr::null_mut(),
        }
    }
}

unsafe fn jni_read_string(env: JNIEnv, input: JString) -> Option<String> {
    if env.is_null() || input.is_null() {
        return None;
    }
    let get_chars: extern "system" fn(JNIEnv, JString, *mut u8) -> *const c_char =
        std::mem::transmute(jni_fn(env, 169));
    let release_chars: extern "system" fn(JNIEnv, JString, *const c_char) =
        std::mem::transmute(jni_fn(env, 170));
    let chars = get_chars(env, input, std::ptr::null_mut());
    if chars.is_null() {
        return None;
    }
    let text = CStr::from_ptr(chars).to_string_lossy().into_owned();
    release_chars(env, input, chars);
    Some(text)
}

unsafe fn jni_return_string(env: JNIEnv, result: Option<String>) -> JString {
    match result {
        Some(text) => {
            let new_string: extern "system" fn(JNIEnv, *const c_char) -> JString =
                std::mem::transmute(jni_fn(env, 167));
            match CString::new(text) {
                Ok(c) => new_string(env, c.as_ptr()),
                Err(_) => std::ptr::null_mut(),
            }
        }
        None => std::ptr::null_mut(),
    }
}

/// Generic brain dispatch used by the shared Kotlin layer
/// (dev.cluvex.zedsecure.platform.RustBrainBridge).
#[no_mangle]
pub extern "system" fn Java_dev_cluvex_zedsecure_platform_RustBrainBridge_brainCall(
    env: JNIEnv,
    _this: JObject,
    op: JString,
    input: JString,
) -> JString {
    unsafe {
        let op = match jni_read_string(env, op) {
            Some(o) => o,
            None => return std::ptr::null_mut(),
        };
        let input = jni_read_string(env, input).unwrap_or_default();
        jni_return_string(env, brain::brain_call(&op, &input))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> String {
        "workDir=/data/files/aether\nsocksPort=10820\nhttpPort=10821\nprotocol=masque\ntransport=h2\nfragment=1\nscanMode=stealth\nnoize=aggressive\nipVersion=v4\nperfProfile=low\nquickReconnect=1\nlogLevel=warn".into()
    }

    #[test]
    fn builds_masque_h2_env() {
        let env = build_aether_env(&base());
        assert!(env.contains("AETHER_SOCKS=127.0.0.1:10820"));
        assert!(env.contains("AETHER_MASQUE_HTTP2=1"));
        assert!(env.contains("AETHER_MASQUE_H2_FRAGMENT=1"));
        assert!(env.contains("AETHER_SCAN=stealth"));
        assert!(env.contains("AETHER_PERF_PROFILE=low"));
    }

    #[test]
    fn gool_defaults_to_auto_peers() {
        let env = build_aether_env(&base().replace("protocol=masque", "protocol=gool"));
        assert!(env.contains("AETHER_WIW_PEERS=auto"));
        assert!(!env.contains("AETHER_MASQUE_HTTP2"));
    }

    #[test]
    fn invalid_values_fall_back_and_bad_ports_reject() {
        let env = build_aether_env(&base().replace("scanMode=stealth", "scanMode=bogus"));
        assert!(env.contains("AETHER_SCAN=balanced"));
        assert!(build_aether_env("workDir=/x\nsocksPort=80\nhttpPort=10821").is_empty());
        assert!(build_aether_env("socksPort=10820\nhttpPort=10821").is_empty());
    }

    #[test]
    fn zero_trust_only_with_team() {
        let env = build_aether_env(&format!("{}\naccessToken=secret", base()));
        assert!(!env.contains("secret"));
        let env = build_aether_env(&format!("{}\nteam=acme\naccessToken=tok\ngatewayProxy=1", base()));
        assert!(env.contains("AETHER_TEAM=acme"));
        assert!(env.contains("AETHER_ACCESS_TOKEN=tok"));
        assert!(env.contains("AETHER_GATEWAY=1"));
    }
}
