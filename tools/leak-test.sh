#!/usr/bin/env bash
# Static leak gates that can run in CI without a device. Device leak
# checks (DNS/IPv6/WebRTC/kill-switch on a real phone) remain manual:
# see SECURITY.md. This script never prints secrets.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

fail=0
check_absent() {
  local label="$1" pattern="$2"
  if grep -RInE "$pattern" app/src/main shared/src/commonMain desktop/src/main 2>/dev/null; then
    echo "FAIL: $label" >&2
    fail=1
  else
    echo "PASS: $label"
  fi
}

check_absent "no StrictHostKeyChecking=no" 'StrictHostKeyChecking", "no"|StrictHostKeyChecking=no'
check_absent "no cleartext enabled in manifest" 'usesCleartextTraffic="true"'
check_absent "no analytics/telemetry SDK markers" 'firebase|crashlytics|sentry|amplitude|mixpanel'
check_absent "no plaintext seal fallback" 'getOrDefault\(plain\)'

grep -q 'usesCleartextTraffic="false"' app/src/main/AndroidManifest.xml
grep -q 'allowBackup="false"' app/src/main/AndroidManifest.xml
grep -q 'networkSecurityConfig' app/src/main/AndroidManifest.xml
grep -q 'auth && username.isNotBlank() && password.length >= 16' \
  shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/XrayJsonBuilder.kt
echo "PASS: manifest and LAN fail-closed gates"

# 3.4.0 gates: SPKI pins, ephemeral, root/tamper, auto-fallback,
# encrypted backup must stay wired.
grep -q 'cloudflare-dns.com' app/src/main/res/xml/network_security_config.xml
grep -q 'api.cloudflareclient.com' app/src/main/res/xml/network_security_config.xml
grep -q '<pin digest="SHA-256">' app/src/main/res/xml/network_security_config.xml
grep -q 'object EphemeralMode' app/src/main/java/dev/cluvex/zedsecure/core/EphemeralMode.kt
grep -q 'object SecurityGuard' app/src/main/java/dev/cluvex/zedsecure/core/SecurityGuard.kt
grep -q 'nativeRootCheck' app/src/main/java/dev/cluvex/zedsecure/core/RustBrain.kt
grep -q 'object AutoFallback' app/src/main/java/dev/cluvex/zedsecure/core/AutoFallback.kt
grep -q 'chainFallbackEnabled: Boolean = true' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/model/AppSettings.kt
grep -q 'BackupCrypto' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/settings/SettingsScreen.kt
grep -q 'AETHER_TLS_VERIFY' rust/zedbrain/src/lib.rs
check_absent "no SkipCertVerify enable" 'SkipCertVerify.*true|InsecureSkipVerify'
echo "PASS: 3.4.0 security gates"

# 3.4.1 gates: fail-closed fallback chain + SOCKS-only probe +
# visual fallback indicator. Mid-chain engine death must hold.
grep -q 'onFallback' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/core/VpnManager.kt
grep -q 'state_fallback_blocked' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/noir/NoirHome.kt
grep -q 'VpnManager.onFallback("Psiphon")' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'VpnManager.onFallback("Geph")' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'chainEscalated || gephFallbackTried) killSwitchEnabled = true' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'InetSocketAddress("127.0.0.1", socksPort)' app/src/main/java/dev/cluvex/zedsecure/core/TunnelReadiness.kt
if grep -nE 'InetSocketAddress\((host|PROBE_HOST)' app/src/main/java/dev/cluvex/zedsecure/core/TunnelReadiness.kt; then
  echo "FAIL: direct connectivity probe in TunnelReadiness" >&2; fail=1
else
  echo "PASS: no direct connectivity probe in TunnelReadiness"
fi
echo "PASS: 3.4.1 fallback fail-closed gates"

# 3.4.2 gates: decisions + honest uTLS UI + portable settings.
if grep -RInE '"FRONTED-MEEK-CDN-(HTTP|QUIC)-OSSH"' shared/src/commonMain app/src/main 2>/dev/null; then
  echo "FAIL: unauthenticated HTTP/QUIC CDN in default protocols" >&2; fail=1
else
  echo "PASS: HTTP/QUIC CDN off by default"
fi
grep -q 'val ech: Boolean = false' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
# 3.4.11 supersedes the 3.4.2 gate: empty Aether config has no exit lock by default.
grep -q 'val exitCountry: String = EXIT_ANY,' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
grep -q 'aether_utls_note' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/servers/AetherSheet.kt
if grep -n 'to "Firefox"' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/servers/AetherSheet.kt; then
  echo "FAIL: Firefox profile claim in Aether UI" >&2; fail=1
else
  echo "PASS: no Firefox profile claim in Aether UI"
fi
grep -q 'mavenCentral()' settings.gradle.kts
grep -q 'if (local.exists())' settings.gradle.kts
grep -q 'SNYK_TOKEN' .github/workflows/security.yml
grep -q 'pb.environment()\["AETHER_TLS_VERIFY"\] = "1"' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
grep -q 'gephProfileAvailable = gephProfile != null' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'endpointIdentificationAlgorithm = "HTTPS"' app/src/main/java/dev/cluvex/zedsecure/core/TunnelReadiness.kt
echo "PASS: 3.4.2 decision gates"

# 3.4.5 gates: DeepSeek risks. Geo must fail closed, internal
# core ports unpredictable, Geph HTTP listener off.
if grep -n 'resolveHostAddress' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/data/net/GeoLookup.kt; then
  echo "FAIL: direct DNS resolve in GeoLookup" >&2; fail=1
else echo "PASS: no direct DNS resolve in GeoLookup"; fi
grep -q 'geo lookup blocked: VPN active without tunnel SOCKS' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/data/net/NetworkInfoRepository.kt
grep -q 'fun pickRandom' shared/src/jvmMain/kotlin/dev/cluvex/zedsecure/core/LocalPortPicker.kt
grep -q 'val httpPort = 0' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
echo "PASS: 3.4.5 DeepSeek-risk gates"

# 3.4.6 gate: trust-anchor default none = omit the env var.
# Literal "none" is parsed as a dotted ID and kills Aether.
if grep -RInE 'AETHER_TLS_TRUST_ANCHORS.*=.*"none"' app/src/main shared/src/commonMain rust 2>/dev/null; then
  echo "FAIL: AETHER_TLS_TRUST_ANCHORS set to literal none" >&2; fail=1
else echo "PASS: no literal none trust-anchor"; fi
grep -q 'pb.environment().remove("AETHER_TLS_TRUST_ANCHORS")' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
echo "PASS: 3.4.6 trust-anchor gate"

# 3.4.7 gates: steered Aether watchdog (helper tunnel can drop
# after established; direct relaunch exit-loc verified) and
# Psiphon noticeType log level (Info must not render as error).
grep -q 'AETHER_STEERED_WATCHDOG_MS' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'steered Aether did not establish' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'NOTICE_TYPE' app/src/main/java/dev/cluvex/zedsecure/core/LogcatTail.kt
echo "PASS: 3.4.7 steered-watchdog and notice-level gates"

# 3.4.8 gates: terminal Aether signals fail fast to auto-fallback;
# TLS pinning and exit policy must never be weakened instead.
grep -q 'object AetherFailureSignal' app/src/main/java/dev/cluvex/zedsecure/core/AetherFailureSignal.kt
grep -q 'AetherFailureSignal.classify' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
grep -q 'pb.environment()\["AETHER_TLS_VERIFY"\] = "1"' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
if grep -RInE 'AETHER_TLS_VERIFY[^0-9]*"0"' app/src/main shared/src/commonMain rust 2>/dev/null; then
  echo "FAIL: AETHER_TLS_VERIFY disabled" >&2; fail=1
else echo "PASS: AETHER_TLS_VERIFY never disabled"; fi
echo "PASS: 3.4.8 terminal-signal fail-fast gates"

# 3.4.9 gates: deterministic direct-exit fail-fast + early
# steering death must stay wired; pinning never weakened.
grep -q 'Kind.EXIT_REJECTED -> if (directRelaunch) 1 else 2' \
  app/src/main/java/dev/cluvex/zedsecure/core/AetherFailureSignal.kt
grep -q 'onSteeringDead' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
grep -q 'relaunchAetherDirectly' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
check_absent "no AETHER_TLS_VERIFY=0" 'AETHER_TLS_VERIFY.*=.*"0"|AETHER_TLS_VERIFY=0'
echo "PASS: 3.4.9 fail-fast gates"

# 3.4.10 gates: terminal exit rejection goes straight to Geph;
# reconnect/hold must not block fallback; pinning never weakened.
grep -q 'aetherTerminalExitRejected' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'tryGephFallback(descriptor, tunMtu, force = true)' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'fallback check chainEnabled' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
check_absent "no AETHER_TLS_VERIFY=0" 'AETHER_TLS_VERIFY.*=.*"0"|AETHER_TLS_VERIFY=0'
echo "PASS: 3.4.10 terminal-exit-to-Geph gates"

# 3.4.11 gates: empty/normal Aether config connects directly again;
# "!IR" is explicit opt-in only, never the silent default, and the
# one-time migration must stay wired. Pinning never weakened.
grep -q 'val exitCountry: String = EXIT_ANY,' \
  shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
grep -q 'isEmptyConfigWithDefaultExit' \
  shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
grep -q 'migrateAetherEmptyExit' \
  shared/src/commonMain/kotlin/dev/cluvex/zedsecure/data/config/ConfigRepository.kt
grep -q 'aether_empty_exit_v1' \
  shared/src/commonMain/kotlin/dev/cluvex/zedsecure/data/config/ConfigRepository.kt
grep -q 'EXIT_ANY_NOT_IR to' \
  shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/servers/AetherSheet.kt
check_absent "no AETHER_TLS_VERIFY=0" 'AETHER_TLS_VERIFY.*=.*"0"|AETHER_TLS_VERIFY=0'
echo "PASS: 3.4.11 empty-Aether direct-connect gates"

# 3.4.12 gates: standalone Psiphon auto mode must disable tactics;
# tactics override pool cap and force INPROXY-WEBRTC, no tunnel.
# 3.4.57: branches consolidated; one unconditional put covers all modes.
test "$(grep -c 'put("DisableTactics", true)' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PsiphonProfile.kt)" -ge 1
grep -q 'Tactics stay off in every branch' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PsiphonProfile.kt
echo "PASS: 3.4.12 psiphon tactics-off gates"

# 3.4.13 gates: flag from core-reported exit country (not geo-only),
# TUN MTU capped 1400 for hev cores, standalone Psiphon 2 tunnels.
grep -q 'onExitCountry' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/core/VpnManager.kt
grep -q 'onRegion = { region -> VpnManager.onExitCountry(region) }' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'coerceIn(1000, 1400)' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'tunnelPoolSize: Int = 1' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PsiphonProfile.kt
grep -q 'tunnelPoolSize = 1' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
echo "PASS: 3.4.13 speed/flag gates"

# 3.4.14 gates: single Psiphon tunnel again; CDN scan + CDN protocol
# only in explicit CDN mode; DisableTactics stays on in all modes.
grep -q 'if (mode(profile.mode) == MODE_CDN) putCdnFronting(profile)' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PsiphonProfile.kt
test "$(grep -c '"FRONTED-MEEK-CDN-OSSH"' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PsiphonProfile.kt)" -eq 1
test "$(grep -c 'put("DisableTactics", true)' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PsiphonProfile.kt)" -ge 1
echo "PASS: 3.4.14 psiphon single-tunnel/cdn-gate gates"

# 3.4.15 gates: Aether explicit-exit steering helper must not use
# plain SSH (connected then activation-dead on device) and must
# retry once before the deterministic-IR direct fallback; exit
# policy and TLS pinning never weakened.
grep -q 'val HELPER_PROTOCOLS' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PsiphonProfile.kt
grep -q 'limitProtocols = dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.HELPER_PROTOCOLS' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'retrying steering helper once' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
check_absent "no AETHER_TLS_VERIFY=0" 'AETHER_TLS_VERIFY.*=.*"0"|AETHER_TLS_VERIFY=0'
echo "PASS: 3.4.15 aether steering helper gates"

# 3.4.16 gates: Geph steering helper first (psiphon data plane dead
# on device), separate Geph stem/cache, exit-country verified through
# helper SOCKS; per-app config exits for Aether/Psiphon/Geph via local
# SOCKS cores with no direct outbound; Atlanta/Dallas/Chicago labels.
grep -q 'startGephSteering' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'stem = "helper"' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'loc != "IR"' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'localSocks' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/PerAppConfigRouting.kt
grep -q 'startPerAppLocalCores' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q '"Georgia", "Atlanta"' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/UsStates.kt
grep -q '"Texas", "Dallas"' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/UsStates.kt
grep -q '"Illinois", "Chicago"' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/UsStates.kt
check_absent "no AETHER_TLS_VERIFY=0" 'AETHER_TLS_VERIFY.*=.*"0"|AETHER_TLS_VERIFY=0'
echo "PASS: 3.4.16 geph-steering/per-app-exit/state gates"


# 3.4.17 gates: explicit NAT64-country exit (US/NL/GB/FI) runs the
# core gool+nat64 method with no helper; explicit MASQUE never
# overridden; screenshots blocked by default, user-selectable;
# per-app Aether/Psiphon cores keep separate work/data dirs.
grep -q 'NAT64_EXIT_COUNTRIES' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
grep -q 'AETHER_NAT64' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
grep -q 'AETHER_NAT64' rust/zedbrain/src/lib.rs
grep -q 'gool+nat64 native, no helper' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'protocolExplicit' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
grep -q 'allowScreenshots: Boolean = false' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/model/AppSettings.kt
grep -q 'applyScreenshotPolicy' app/src/main/java/dev/cluvex/zedsecure/MainActivity.kt
grep -q 'aether-perapp-' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'psiphon-perapp-' app/src/main/java/dev/cluvex/zedsecure/core/StartPlanner.kt
grep -q 'geph steering unavailable' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
check_absent "no AETHER_TLS_VERIFY=0" 'AETHER_TLS_VERIFY.*=.*"0"|AETHER_TLS_VERIFY=0'
check_absent "no AETHER_INSECURE enable" 'AETHER_INSECURE.*=.*"1"|AETHER_INSECURE=1'
echo "PASS: 3.4.17 gool-nat64/screenshot/per-app-dir gates"

# 3.4.18 gates: US state is a preference, healthy US exit in
# another state accepted and shown as-is; non-US always rejected;
# strict state opt-in fails closed; loc+colo atomic strict parse.
grep -q 'object UsStateExitPolicy' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/UsStates.kt
grep -q 'ACCEPT_OTHER_US' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/UsStates.kt
grep -q 'REJECT_NON_US' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/UsStates.kt
grep -q 'REJECT_STATE_STRICT' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/UsStates.kt
grep -q 'usStateStrict' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
grep -q 'exitTrace' app/src/main/java/dev/cluvex/zedsecure/core/TunnelReadiness.kt
grep -q 'keeping healthy US connection' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
check_absent "no AETHER_TLS_VERIFY=0" 'AETHER_TLS_VERIFY.*=.*"0"|AETHER_TLS_VERIFY=0'
echo "PASS: 3.4.18 us-state-preference gates"

# 3.4.22 gates: app-layer network security, no core changes.
grep -q 'local proxy auth: unparseable Xray config' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/LocalProxyAuth.kt
grep -q 'local proxy auth: no loopback sing-box inbound' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/LocalProxyAuth.kt
grep -q 'Holding TUN could not be established' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'traffic is NOT held' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'private_dns_host' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'Geph fallback blocked' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'sensitiveFeaturesAllowed(appContext)' app/src/main/java/dev/cluvex/zedsecure/core/StartPlanner.kt
grep -q 'signing certificate unavailable' app/src/main/java/dev/cluvex/zedsecure/core/SecurityGuard.kt
grep -q 'options.bypassLan) lanDomains' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/XrayJsonBuilder.kt
echo "PASS: 3.4.22 app-layer network security gates"

# 3.4.23 gates: native-core local listeners require the session
# token (Aether/Geph/Psiphon/DNS tunnel) or a private unix socket
# behind the authenticated proxy (Tor); unused HTTP listeners off.
grep -q 'AETHER_LOCAL_PROXY_PASS' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
grep -q 'remove("AETHER_HTTP_PROXY")' app/src/main/java/dev/cluvex/zedsecure/core/AetherController.kt
grep -q 'GEPH_LOCAL_PROXY_PASS' app/src/main/java/dev/cluvex/zedsecure/core/GephController.kt
grep -q 'LocalProxyPassword' app/src/main/java/dev/cluvex/zedsecure/core/PsiphonController.kt
grep -q 'DisableLocalHTTPProxy' app/src/main/java/dev/cluvex/zedsecure/core/PsiphonController.kt
grep -q 'listenAuth' app/src/main/java/dev/cluvex/zedsecure/core/DnsTunnelController.kt
grep -q 'SOCKS5_AUTH = true' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/MasterDnsProfile.kt
grep -q 'socksUnixPath' app/src/main/java/dev/cluvex/zedsecure/core/tor/TorController.kt
grep -q 'class AuthSocksProxy' app/src/main/java/dev/cluvex/zedsecure/core/AuthSocksProxy.kt
grep -q 'secureRandomToken(48)' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/LocalProxyAuth.kt
grep -q 'requireCurrent' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/LocalProxyAuth.kt
echo "PASS: 3.4.23 native-core local-auth gates"

# 3.4.24: !IR must not gate on the weak Psiphon helper.
grep -q 'notIrNat64Country' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
grep -q 'exitCountry == "!IR"' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'does not honor policy' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'chain fallback disabled by user' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'foreign relaunch held fail-closed' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'no psiphon chain' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'unavailable without Geph' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
if grep -q 'if (!force && !container.settingsRepository.settings.value.chainFallbackEnabled)' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt; then echo "FAIL: force bypasses chainFallbackEnabled"; fail=1; fi
echo "PASS: 3.4.24 !IR geph/nat64 gates"

# 3.4.25: NAT64 exits and !IR are core-native first, no helper gate;
# explicit MASQUE must not reintroduce the Geph/Psiphon gate.
if grep -q 'profile.protocolExplicit' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt && grep -A2 'fun goolNat64Country' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt | grep -q 'protocolExplicit'; then echo "FAIL: explicit MASQUE gates NAT64"; fail=1; fi
grep -q 'aether exit !IR: gool+nat64' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q '<string name="app_name">Z Security</string>' app/src/main/res/values/strings.xml
test -f app/src/main/res/drawable-nodpi/ic_z_security.png
echo "PASS: 3.4.25 native foreign exit + Z Security gates"

# 3.4.26: Aether internal clients (gool registration etc.) must dial
# own authenticated listeners with the session token, never bare;
# in-app brand marks are the exact Z Security artwork, never tinted.
aether_src="../psiphon-update/cores/vendor/aether/aether/src"
grep -q 'local_proxy_url' "$aether_src/socks.rs"
grep -q 'local_proxy_url("socks5h", through)' "$aether_src/modes/gool.rs"
grep -q 'local_proxy_url("socks5", outer_addr)' "$aether_src/handoff.rs"
if grep -RInE 'socks5h?://\{(through|outer_addr)\}' "$aether_src"; then
  echo "FAIL: bare internal socks URL to own authenticated listener" >&2; fail=1
fi
check_absent "no tinted glyph/mark brand icons" 'ic_zed_glyph|ic_zed_mark|ZedMark'
grep -q 'ic_z_security' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/noir/NoirHome.kt
grep -q 'ic_z_security' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/onboarding/Onboarding.kt
grep -q 'ic_z_security' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/noir/NoirToolsPages.kt
echo "PASS: 3.4.26 internal-auth + exact icon gates"

# 3.4.27: every shipped native may only DT_NEEDED system libraries
# or libraries packaged in the APK; PIE executables launched from
# nativeLibraryDir are system-only (libc++ must be static).  This
# gate runs on jniLibs here and must also run on the final APK:
#   python3 tools/dt-needed-gate.py <final.apk>
if ! python3 tools/dt-needed-gate.py app/src/main/jniLibs; then
  echo "FAIL: DT_NEEDED gate on jniLibs" >&2; fail=1
fi
echo "PASS: 3.4.27 DT_NEEDED gate"

# 3.4.28: audit-closure gates (GitHub main vs hardened tree).
check_absent "no plain-http subscription acceptance" 'startsWith\("http://", true\) \|\| it.startsWith\("https://"\)'
grep -q 'subscription URL must use https' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/data/config/ConfigRepository.kt
grep -q 'android:permission="android.permission.BIND_VPN_SERVICE"' app/src/main/AndroidManifest.xml
if grep -q '^-dontobfuscate' app/proguard-rules.pro; then echo "FAIL: dontobfuscate" >&2; fail=1; fi
if grep -q 'keepDebugSymbols' app/build.gradle.kts; then echo "FAIL: keepDebugSymbols" >&2; fail=1; fi
grep -q 'startLock.withLock { startTunnel(plan.configJson' app/src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt
grep -q 'hostFor(gen)' app/src/main/java/dev/cluvex/zedsecure/core/PsiphonController.kt
grep -q 'preview.insecure' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/ui/servers/DeepLinkImportHost.kt
echo "PASS: 3.4.28 audit-closure gates"

exit "$fail"
