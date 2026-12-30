//! Rust "brain" for the ZedSecure + Aether build.
//!
//! The Android UI and VpnService stay Kotlin (Compose / platform APIs),
//! but profile validation and construction of the Aether core's
//! environment live here so the logic is shared, testable and native.
//! Input and output are simple `key=value` lines to avoid a JSON
//! dependency in this small crate.

pub mod brain;
pub mod migration15_orchestration;
pub mod migration15_data;
pub mod migration15_controllers_ui;
pub mod migration15_extra12;
pub mod migration15_extra12b;
pub mod migration59_extra20;
pub mod migration67_final8;
pub mod migration67_dispatch;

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
fn zeroize(s: &mut String) {
    // Best-effort wipe without an external crate: volatile writes so
    // the compiler cannot elide them.
    for b in unsafe { s.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    s.clear();
}

pub fn build_aether_env(input: &str) -> String {
    let mut m = parse(input);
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
    // 3.4.17 gool+nat64 native exit (core help v2.5.0): explicit
    // exit in US/NL/GB/FI, default (not explicitly chosen) masque
    // or gool, no team, no upstream/handshake helper. The core
    // registers its WireGuard identity from inside WARP through
    // a public NAT64 there; no helper tunnel is involved.
    let exit_country_early = m
        .get("exitCountry")
        .map(|v| v.trim().to_ascii_uppercase())
        .filter(|v| {
            v == "!IR" || (v.len() == 2 && v.chars().all(|c| c.is_ascii_alphabetic()))
        });
    let nat64_country: Option<String> = exit_country_early.clone().filter(|code| {
        ["US", "NL", "GB", "FI"].contains(&code.as_str())
            // 3.4.25: explicit MASQUE is gool's carrier, not a
            // helper gate (mirror of AetherProfile.kt).
            && (protocol == "gool" || protocol == "masque")
            && m.get("team").map(|s| s.is_empty()).unwrap_or(true)
            && port("upstreamSocksPort").is_none()
            && port("handshakeSocksPort").is_none()
    });
    let protocol = if nat64_country.is_some() { "gool" } else { protocol };
    let transport = pick(&m, "transport", &["h3", "h2"], "h3");
    let scan = pick(
        &m,
        "scanMode",
        &["turbo", "balanced", "thorough", "stealth", "ironclad"],
        "balanced",
    );
    let noize = pick(&m, "noize", &["off", "light", "balanced", "aggressive"], "balanced");
    let ip = pick(&m, "ipVersion", &["v4", "v6", "dual"], "dual");
    let perf = pick(&m, "perfProfile", &["low", "medium", "high"], "low");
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
        // Pin the MASQUE gateway certificate: without this the core
        // logs "tls verification: disabled" and a middlebox could
        // impersonate the gateway and read the tunnel. Always on:
        // a stored profile or UI toggle must not be able to turn
        // pinning off. If Cloudflare rotates its key, the fix is a
        // core update carrying the new pin, not an insecure mode.
        ("AETHER_TLS_VERIFY".into(), "1".into()),
    ];
    if flag(&m, "ech") {
        // The profile's ECH switch used to go nowhere, so the core
        // always ran with the server name in cleartext. The key is
        // fetched over DoH by address, not plain UDP DNS, which is
        // filtered or poisoned on the networks this app targets; the
        // core is fail-closed if the lookup still fails, which is why
        // ECH stays opt-in in the profile.
        out.push(("AETHER_ECH".into(), "auto".into()));
        out.push((
            "AETHER_ECH_DNS".into(),
            "https://cloudflare-dns.com/dns-query@address=1.1.1.1".into(),
        ));
    }

    if protocol == "masque" && transport == "h2" {
        out.push(("AETHER_MASQUE_HTTP2".into(), "1".into()));
    }
    // Fragment env is emitted for every protocol/transport: the
    // core fragments the WARP API ClientHello whatever the tunnel
    // transport, and the MASQUE H2 hello when H2 is in use. H3/QUIC
    // and WireGuard have no TCP ClientHello to fragment.
    if true {
        if flag(&m, "fragment") {
            out.push(("AETHER_MASQUE_H2_FRAGMENT".into(), "1".into()));
            // ClientHello fragmentation (uTLS-style DPI desync):
            // firefox profile fragments smaller than chrome;
            // random alternates by process entropy. Values are
            // validated ranges, never free-form profile input.
            let profile = pick(&m, "utlsProfile", &["firefox", "chrome", "random"], "firefox");
            let firefox = match profile {
                "firefox" => true,
                "random" => std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos() % 2 == 0)
                    .unwrap_or(true),
                _ => false,
            };
            let (size, delay) = if firefox { ("4-12", "2-10") } else { ("8-24", "2-30") };
            out.push(("AETHER_MASQUE_H2_FRAGMENT_SIZE".into(), size.into()));
            out.push(("AETHER_MASQUE_H2_FRAGMENT_DELAY".into(), delay.into()));
        }
    }
    // ECH GREASE on by default: browser-like encrypted-ClientHello
    // noise so the handshake does not stand out.
    out.push(("AETHER_ENABLE_ECH_GREASE".into(), "1".into()));
    out.push(("AETHER_ENABLE_GREASE_SIGALGS".into(), "1".into()));
    let push_opt = |key: &str, env: &str, out: &mut Vec<(String, String)>| {
        if let Some(v) = m.get(key) {
            if !v.is_empty() && !v.contains('\n') {
                out.push((env.into(), v.clone()));
            }
        }
    };
    if nat64_country.is_none() {
        push_opt("endpoint", "AETHER_PEER", &mut out);
    }
    if let Some(code) = &nat64_country {
        out.push(("AETHER_NAT64".into(), code.clone()));
    }
    if protocol == "gool" && nat64_country.is_none() {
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
    // Exit-country policy: "!IR" (any country except Iran), a two-letter
    // country code, or empty for no policy. Anything else is dropped so a
    // corrupt profile cannot inject an arbitrary core setting.
    let exit_country = m
        .get("exitCountry")
        .map(|v| v.trim().to_ascii_uppercase())
        .filter(|v| {
            v == "!IR"
                || (v.len() == 2 && v.chars().all(|c| c.is_ascii_alphabetic()))
        });
    if let Some(code) = &exit_country {
        out.push(("AETHER_EXIT_LOC".into(), code.clone()));
    }
    // Handshake helper: a local Psiphon SOCKS proxy abroad, used only for
    // the HTTP/3 handshake so Cloudflare hands out the wanted exit. The
    // core rejects it with WireGuard, HTTP/2 and with an upstream proxy,
    // so it is only emitted when it can actually work, and it wins over
    // the upstream (the two cannot combine).
    let handshake = port("handshakeSocksPort").filter(|_| {
        nat64_country.is_none()
            && protocol != "wg"
            && transport != "h2"
            && exit_country.is_some()
    });
    if let Some(helper) = handshake {
        out.push((
            "AETHER_HANDSHAKE_VIA".into(),
            format!("socks5://127.0.0.1:{helper}"),
        ));
    } else if let Some(upstream) = port("upstreamSocksPort") {
        out.push(("AETHER_UPSTREAM".into(), format!("socks5://127.0.0.1:{upstream}")));
    }

    let joined = out
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");
    for (_, v) in m.iter_mut() {
        zeroize(v);
    }
    for (_, v) in out.iter_mut() {
        zeroize(v);
    }
    joined
}

// ---- Minimal JNI bridge (no external crates) ----
// JNINativeInterface indices: NewStringUTF=167, GetStringUTFChars=169,
// ReleaseStringUTFChars=170.
type JNIEnv = *mut *const usize;
type JObject = *mut c_void;
type JString = *mut c_void;

unsafe fn jni_fn(env: JNIEnv, index: usize) -> usize { unsafe {
    let table = *env;
    *table.add(index)
}}

#[unsafe(no_mangle)]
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

unsafe fn jni_read_string(env: JNIEnv, input: JString) -> Option<String> { unsafe {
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
}}

unsafe fn jni_return_string(env: JNIEnv, result: Option<String>) -> JString { unsafe {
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
}}

/// Generic brain dispatch used by the shared Kotlin layer
/// (dev.cluvex.zedsecure.platform.RustBrainBridge).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_cluvex_zedsecure_platform_RustBrainBridge_brainCall(
    env: JNIEnv,
    _this: JObject,
    op: JString,
    input: JString,
) -> JString {
    unsafe {
        // Coexistence (3.4.35): borrow the JNI UTF-8 buffers for the
        // whole dispatch instead of copying op+input into owned
        // Strings on every crossing. Lossy copy only when the
        // buffer is not valid UTF-8 (modified UTF-8 edge cases).
        if env.is_null() || op.is_null() {
            return std::ptr::null_mut();
        }
        let get_chars: extern "system" fn(JNIEnv, JString, *mut u8) -> *const c_char =
            std::mem::transmute(jni_fn(env, 169));
        let release_chars: extern "system" fn(JNIEnv, JString, *const c_char) =
            std::mem::transmute(jni_fn(env, 170));
        let op_chars = get_chars(env, op, std::ptr::null_mut());
        if op_chars.is_null() {
            return std::ptr::null_mut();
        }
        let in_chars = if input.is_null() {
            std::ptr::null()
        } else {
            get_chars(env, input, std::ptr::null_mut())
        };
        let op_cow = CStr::from_ptr(op_chars).to_string_lossy();
        let in_cow = if in_chars.is_null() {
            std::borrow::Cow::Borrowed("")
        } else {
            CStr::from_ptr(in_chars).to_string_lossy()
        };
        // Coexistence/safety (3.4.36): a Rust panic must never unwind
        // across JNI or kill the process; it becomes null, and every
        // caller treats null as fail-closed / neutral.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            brain::brain_call(&op_cow, &in_cow)
        }))
        .ok()
        .flatten();
        release_chars(env, op, op_chars);
        if !in_chars.is_null() {
            release_chars(env, input, in_chars);
        }
        jni_return_string(env, result)
    }
}

/// Native root check (3.4.0): repeated in Rust so hooking the
/// Kotlin layer alone does not bypass it.
pub fn native_root_check() -> bool {
    const PATHS: &[&str] = &[
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su",
        "/data/adb/magisk", "/data/adb/modules", "/sbin/.magisk",
        "/data/data/com.topjohnwu.magisk",
    ];
    PATHS.iter().any(|p| std::path::Path::new(p).exists())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_cluvex_zedsecure_core_RustBrain_nativeRootCheckImpl(
    _env: JNIEnv,
    _this: JObject,
) -> u8 {
    if native_root_check() { 1 } else { 0 }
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
        // Gateway certificate pinning is always on; ECH only when the
        // profile switch is set.
        assert!(env.contains("AETHER_TLS_VERIFY=1"));
        assert!(!env.contains("AETHER_ECH"));
        let env = build_aether_env(&format!("{}\nech=1", base()));
        assert!(env.contains("AETHER_ECH=auto"));
        assert!(env.contains("AETHER_ECH_DNS=https://cloudflare-dns.com/dns-query@address=1.1.1.1"));
        let env = build_aether_env(&format!("{}\ntlsVerify=0", base()));
        assert!(env.contains("AETHER_TLS_VERIFY=1"));
    }

    #[test]
    fn tls_verify_cannot_be_disabled() {
        for input in [
            base(),
            format!("{}\ntlsVerify=0", base()),
            format!("{}\ntlsVerify=false", base()),
            format!("{}\ntlsVerify=1", base()),
        ] {
            let env = build_aether_env(&input);
            assert!(env.contains("AETHER_TLS_VERIFY=1"), "{env}");
            assert!(!env.contains("AETHER_TLS_VERIFY=0"), "{env}");
        }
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
    fn exit_country_and_handshake_env() {
        // base() is HTTP/2: exit policy is emitted, handshake is not.
        let env = build_aether_env(&format!(
            "{}\nexitCountry=!ir\nhandshakeSocksPort=10830",
            base()
        ));
        assert!(env.contains("AETHER_EXIT_LOC=!IR"));
        assert!(!env.contains("AETHER_HANDSHAKE_VIA"));

        // HTTP/3 + a named country + helper: both, and no upstream.
        let env = build_aether_env(&format!(
            "{}\nexitCountry=de\nhandshakeSocksPort=10830\nupstreamSocksPort=10840",
            base().replace("transport=h2", "transport=h3")
        ));
        assert!(env.contains("AETHER_EXIT_LOC=DE"));
        assert!(env.contains("AETHER_HANDSHAKE_VIA=socks5://127.0.0.1:10830"));
        assert!(!env.contains("AETHER_UPSTREAM"));

        // WireGuard cannot handshake-steer; upstream still applies.
        let env = build_aether_env(&format!(
            "{}\nexitCountry=US\nhandshakeSocksPort=10830\nupstreamSocksPort=10840",
            base()
                .replace("transport=h2", "transport=h3")
                .replace("protocol=masque", "protocol=wg")
        ));
        assert!(env.contains("AETHER_EXIT_LOC=US"));
        assert!(!env.contains("AETHER_HANDSHAKE_VIA"));
        assert!(env.contains("AETHER_UPSTREAM=socks5://127.0.0.1:10840"));

        // Garbage policy is dropped, never passed through.
        let env = build_aether_env(&format!("{}\nexitCountry=DE;rm", base()));
        assert!(!env.contains("AETHER_EXIT_LOC"));
    }

    #[test]
    fn gool_nat64_native_exit() {
        // Default masque + explicit US: core gool+nat64, no helper.
        let env = build_aether_env(&format!("{}\nexitCountry=US", base()));
        assert!(env.contains("AETHER_PROTOCOL=gool"), "{env}");
        assert!(env.contains("AETHER_NAT64=US"), "{env}");
        assert!(env.contains("AETHER_EXIT_LOC=US"), "{env}");
        assert!(!env.contains("AETHER_HANDSHAKE_VIA"), "{env}");
        assert!(!env.contains("AETHER_WIW_PEERS"), "{env}");
        assert!(env.contains("AETHER_TLS_VERIFY=1"), "{env}");
        // 3.4.25: explicit masque still native NAT64, no helper.
        let env = build_aether_env(&format!(
            "{}\nexitCountry=US\nprotocolExplicit=1",
            base()
        ));
        assert!(env.contains("AETHER_PROTOCOL=gool"), "{env}");
        assert!(env.contains("AETHER_NAT64=US"), "{env}");
        // Empty config: plain direct, no nat64, no exit lock.
        let env = build_aether_env(&base());
        assert!(env.contains("AETHER_PROTOCOL=masque"), "{env}");
        assert!(!env.contains("AETHER_NAT64"), "{env}");
        assert!(!env.contains("AETHER_EXIT_LOC"), "{env}");
        // !IR and non-NAT64 countries keep steering policy only.
        let env = build_aether_env(&format!("{}\nexitCountry=!IR", base()));
        assert!(!env.contains("AETHER_NAT64"), "{env}");
        let env = build_aether_env(&format!("{}\nexitCountry=DE", base()));
        assert!(!env.contains("AETHER_NAT64"), "{env}");
        // Team / upstream stay out of the gool path.
        let env = build_aether_env(&format!(
            "{}\nexitCountry=US\nteam=acme",
            base()
        ));
        assert!(!env.contains("AETHER_NAT64"), "{env}");
        let env = build_aether_env(&format!(
            "{}\nexitCountry=US\nupstreamSocksPort=10840",
            base()
        ));
        assert!(!env.contains("AETHER_NAT64"), "{env}");
        assert!(env.contains("AETHER_UPSTREAM=socks5://127.0.0.1:10840"), "{env}");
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
