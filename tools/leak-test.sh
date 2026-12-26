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
grep -q 'val exitCountry: String = EXIT_ANY_NOT_IR' shared/src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AetherProfile.kt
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

exit "$fail"
