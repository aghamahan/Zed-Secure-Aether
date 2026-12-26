# Security Policy — ZedSecure-Aether

Security is the top priority: connection security and app security
come before speed and convenience. This document states what is
implemented, what is not, and what still needs a real-device test.
No claim here is stronger than its evidence.

## Threat model

1. Layered censorship: DPI, DNS poisoning, TLS SNI filtering, TCP
   injection, TLS fingerprinting, throttling; methods differ by ISP.
2. Tracking and identification: no identity, location, or traffic
   pattern may leak.
3. Information leaks: real IP, DNS, connection timing, metadata,
   logs, crash reports, analytics.
4. Targeted malware: APKs from unknown sources, poisoned
   dependencies, supply-chain attacks.
5. Physical access: the phone may be inspected; keys and logs must
   be encrypted at rest.

## Implemented

- **No analytics, crash reporter, or telemetry SDK** is bundled.
- **Cleartext off**: `usesCleartextTraffic=false` plus a Network
  Security Config that trusts only system CAs; the only cleartext
  exception is `localhost`/`127.0.0.1` for local cores.
- **Backup off**: `allowBackup=false`, and cloud-backup and
  device-transfer rules exclude every domain.
- **Kill switch** is on by default, arms at connect-intent time, and
  turning it off in the UI requires explicit confirmation. It does
  not cover IKEv2 (system VPN), and proxy-only mode is an explicit
  user choice that releases traffic by design.
- **DNS/IPv6**: DNS servers are set on the TUN and IPv6 is captured
  (`::/0`) even when IPv6 is disabled in settings. Manual Private
  DNS (DoT) triggers a blocking warning before connecting, and DoT
  port 853 is blocked in tunnel routing where the routing front
  applies.
- **TLS**: Aether TLS verification/pinning is mandatory and cannot
  be disabled from the UI; `SkipCertVerify` is always rejected in
  the Psiphon core; subscription fetches over plain HTTP are
  rejected; the OpenConnect SSO WebView loads HTTPS only, with
  file/content access, geolocation, form/password saving, mixed
  content, and third-party cookies disabled.
- **SSH host keys**: `StrictHostKeyChecking=yes` with TOFU
  known-hosts stored in the encrypted key-value store.
- **At-rest encryption**: profiles, subscriptions, SSH host keys,
  local secrets, the LAN password, Tor bridges, and AI settings are
  sealed with AES-256-GCM under a non-exportable Android Keystore
  key (StrongBox requested when available, platform keystore as
  fallback). Legacy plaintext values migrate on first read; if
  sealing fails, writes fail closed instead of storing plaintext.
  The large-config handoff file is sealed, kept in
  `noBackupFilesDir`, and deleted after reading.
- **LAN sharing** is off by default. When enabled, authentication
  is mandatory with a password of at least 16 characters; a weak or
  missing password disables sharing (fail-closed in both the
  settings bridge and the config builders). Note: this overrides
  the earlier "leave LAN as it is" preference because an
  unauthenticated LAN proxy is an unacceptable leak.
- **Logs**: log lines are redacted (tokens, bearer headers, env/JSON
  secrets, URLs, IPs) before reaching logcat or the in-app log.
  Release builds write only warnings/errors to logcat. Core crash
  text is shown once through the redacting logger and deleted; no
  crash copy is retained.
- **Screen/clipboard**: `FLAG_SECURE` on the main and QR-scan
  activities blocks screenshots, recording, and recents thumbnails.
  Copied text is marked sensitive on Android 13+ and auto-cleared
  after 60 seconds if unchanged.
- **Deep links** require user confirmation before import; the
  `.zsx` file intent is narrowed to the vault format.
- **Release hardening**: R8 minify/shrink is on. Native cores are
  pinned by tag and verified against SHA256SUMS in
  `tools/get-cores.sh`. CI signing keys come from GitHub Secrets
  and are shredded after the build.

## Known limitations (honest list)

- **Keystore status (checked 2026-12-26, 3.4.2): the keystore has
  never been in the repository.** Evidence: the GitHub tree of
  `aghamahan/Zed-Secure-Aether` (1043 paths, not truncated) contains
  no `.jks`/`.keystore`/`.p12`/`keystore.properties`, and none of
  the 13 commits in history touched such a file. Therefore no BFG
  history purge is needed and none was run; running one would
  rewrite history for no benefit. `tools/purge-keystore-history.sh`
  is kept ready if that ever changes. What was once shared with a
  trusted peer was `keystore.properties` (passwords file), who
  reported not reading it; the keystore file itself was not in
  that share and is not proven leaked. Signing-key rotation has
  not been performed: it would break in-place updates (uninstall,
  data loss) and no external Secret Manager is available for
  better custody than the ignored local file (mode 600) plus
  GitHub Secrets, which CI reads and shreds after the build
  (`android-release.yml`, least-privilege secrets since 3.4.2).
  Rotation decision closed 3.4.3 (option A): do not rotate. The keystore has never been in git history, no leak is proven, and rotation would only break in-place updates and user data with no security benefit. `tools/purge-keystore-history.sh` is disabled. `.gitignore` covers
  `*.keystore`, `*.jks`, `*.p12`, `keystore.properties`, `.env*`.
- **SPKI pins**: NSC pins the two fixed Cloudflare endpoints;
  user-chosen endpoints rely on system CA + cleartext off.
- **uTLS/fronting/padding**: see CHANGELOG_SECURITY.md 3.4.1/3.4.2
  audit table. UI states this honestly since 3.4.2 (no Firefox
  profile claim; fragment size only). MASQUE/API use the core BoringSSL Chrome
  fingerprint; WireGuard has no TLS; no Go uTLS in Aether.
- **Auto-fallback** Aether → Psiphon → Geph is default-on and
  fail-closed (3.4.1); device proof still required.
- **WebRTC** cannot be disabled through a public WebView API; the
  SSO WebView is hardened as above and browser WebRTC relies on
  the TUN capturing UDP. Not proven on device.
- **Root/tamper detection** warns and closes sensitive features
  (3.4.0); a rooted device can still defeat at-rest encryption
  while the app is unlocked.
- **LAN rate limiting** is not implemented in the Xray/sing-box
  inbounds; mandatory ≥16-char auth is the current control.
- **SBOM** covers Maven components; native `.so` cores and the
  AAR are pinned by hash in `tools/cores.txt` but not yet listed
  in the SBOM. Gradle lockfile/verification metadata are absent.
- **cargo audit** is not installed in the build environment;
  `zedbrain` has zero external dependencies, and the Geph core
  (559 packages) still needs an audit run.
- **Device leak tests** (DNS/IPv6/WebRTC, kill-switch on core
  death, Private DNS effect, Geph registration/exits, heat/battery)
  require the owner's phone and are not claimed as passed.
  `tools/leak-test.sh` covers the static CI gates only.


- **NSC pins do not cover the native Aether process (3.4.3)**:
  Network Security Config SPKI pins apply only to Android Java
  networking. The native Aether process does not see NSC; its
  MASQUE pinning is enforced inside the Aether core itself
  (`AETHER_TLS_VERIFY=1`, mandatory, no UI off switch). NSC pins
  therefore must not be read as pinning Aether.
- **Local proxy authentication (3.4.3, Van-confirmed attack
  surface)**: the xray/sing-box local SOCKS/HTTP inbound now
  always requires a fresh random token per start
  (`LocalProxyAuth.begin()`, secure-random user+password), in
  every mode including proxy-only; the old opt-out toggle no
  longer disables it. UID control: per-app include/exclude mode
  (allowed-apps UI, `PerAppProxyScreen`) is enforced by
  `FlowGuard` via `ConnectivityManager.getConnectionOwnerUid`
  on the TUN path, and by `addAllowedApplication`/
  `addDisallowedApplication`; a loopback listener itself cannot
  see the caller UID, so the token is the control there.
  Residual: native-core loopback listeners that do not accept
  SOCKS credentials (Aether/Geph/Psiphon internal socks) remain
  reachable by a local app that finds the port; ports are
  loopback-only and not advertised, but this is not claimed
  closed. LAN sharing separately requires mandatory >=16-char
  auth.
- **TLS record padding is not configured (3.4.3)**: traffic
  shaping relies on Aether noize/opener settings, not TLS record
  padding. Padding was not enabled because the prebuilt core does
  not expose a verified padding control in this tree; values were
  not guessed.
- **Cert compression / ALPS / trust-anchor / server-padding stay
  off (3.4.3)**: these BoringSSL knobs are not exposed with
  verified values by the prebuilt Aether core in this tree.
  Enabling them with guessed values could break handshakes or
  make the fingerprint more distinctive, so they remain off and
  are documented here instead of claimed.
- **Baseline Profile (3.4.3)**: no app-specific Baseline Profile
  was generated; that requires macrobenchmark on a real device
  and was not faked. AndroidX library profiles still merge.
  Recorded as owner decision / not done, not claimed.


## Signing-key residual risk (owner decision, 3.4.3)

Decision (option A): do not rotate the signing key. Evidence:
the keystore has never been in git history (tree + all commits
checked 2026-12-26) and no leak is proven; only the passwords
file was once shared with a trusted peer who reported not
reading it. Residual risk accepted by this decision: if the
local keystore or its passwords were ever copied outside the
owner's control, an attacker could sign a malicious update that
Android would accept as this app. Mitigations in place:
keystore and passwords are gitignored, local files mode 600,
CI reads signing material from GitHub Secrets and shreds it
after the build, and the purge script is disabled so history
is not rewritten without cause. If evidence of keystore
exposure ever appears, rotation becomes mandatory despite
breaking in-place updates. This section records the owner's
decision; it is not reopened every release.

## NSC scope for native cores (3.4.3)

Network Security Config, including the SPKI pins for
`cloudflare-dns.com` and `api.cloudflareclient.com` (the WARP
API, leaf + intermediate backup pins with expiration), applies
only to Android Java networking in this app process. Native
cores (Aether, Psiphon, Geph, xray, sing-box) do not read NSC.
Their TLS is governed inside each core: Aether MASQUE pinning
is mandatory in-core (`AETHER_TLS_VERIFY=1`); Psiphon rejects
`SkipCertVerify`; WARP registration from Java
(`api.cloudflareclient.com`) is NSC-pinned, while the native
Aether WARP/MASQUE path relies on the core's own verification.
No NSC claim is made for native traffic.

## Artifact hashes

SHA-256 of published artifacts is recorded in each GitHub release
and in CHANGELOG_SECURITY.md. 3.3.9 APK: `0a37152953b0d85b0e7bb833c43ef27bd055de8a2e0ba8d12da91fa684795433`
and in `CHANGELOG_SECURITY.md`. Verify before installing.

## Reporting

Report vulnerabilities privately to the repository owner. Do not
open public issues with exploit details, secrets, or raw logs.
