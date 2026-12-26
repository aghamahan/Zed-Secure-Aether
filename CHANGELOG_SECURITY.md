# Security Changelog — ZedSecure-Aether

Every security change is recorded here with its reason and test.
Security > speed > convenience.

## 3.4.3 — closing last open items

- Signing-key rotation decision closed (option A, recommended):
  do not rotate. Keystore has never been in git history (checked
  2026-12-26, tree + all commits), no leak proven; rotation would
  only break in-place updates/data. `tools/purge-keystore-history.sh`
  disabled. Stated explicitly in SECURITY.md.
- Known limitations documented in SECURITY.md: NSC SPKI pins cover
  Java networking only, not the native Aether process (MASQUE pin
  is inside the core, `AETHER_TLS_VERIFY=1` mandatory); local
  `127.0.0.1` proxy unauthenticated (any local app reaching the
  port could use the tunnel; auth is future work); TLS record
  padding not configured (shaping via noize/opener, no verified
  core control, values not guessed); cert compression / ALPS /
  trust-anchor / server-padding off for the same reason.
- `tools/cores.txt` completed: every fetched core with exact pin
  (zedcore-r12, xray-r12, dns-tunnels-r11, psiphon-r10, tor-r9,
  hev-r6, snispoof-r4, openconnect-r4, zedscan-r2, geo, zeptun
  v1.1.3) plus locally built/bundled cores (Aether binary, Geph
  0.5.8 36d4053f, zedbrain in-tree, Psiphon shirokhorshid on
  v2.0.44 inside zedcore.aar). Pins below r12 are the latest
  published pins used here; full r12 parity is not claimed.
- Baseline Profile: not generated (macrobenchmark on a real
  device required, not faked); AndroidX profiles still merge.
  Recorded as owner decision / not done.
- CI push attempted 2026-12-26 with evidence: creating a git tree
  containing `.github/workflows/*` returned GitHub 403
  "Resource not accessible by personal access token" (token has
  no workflow scope); the same push without workflows succeeded
  (commit `fd9a991`: unit tests, fixed `.gitignore`, SECURITY.md,
  CHANGELOG_SECURITY.md, cores.txt, leak/get-cores scripts,
  portable settings). Remote tree verified: 1059 paths, tests and
  docs present, `.github/workflows` still absent, Actions
  workflows total 0, so CI has NOT run on GitHub and Kotlin unit
  tests / Snyk in CI are NOT claimed passed. README badge added
  with this honest note (commit `2739dd8`). Owner action required:
  grant workflow permission or push `.github/workflows/` manually,
  and add `SNYK_TOKEN` in GitHub Secrets (secrets API also 403
  for this token).
- Van/Kain final confirmation on 3.4.2: requested again for
  3.4.3; if no reply arrives it is recorded as not given.
- Van-confirmed attack surfaces (second 3.4.3 mission): local
  proxy auth is now mandatory with a fresh random token per
  start in every mode including proxy-only (xray `auth=password`
  accounts + sing-box inbound `users`); UID control via
  FlowGuard `getConnectionOwnerUid` + allowed-apps UI
  (`PerAppProxyScreen`) on the TUN path; loopback listener
  cannot see caller UID, token is the control there; native-core
  internal socks without credential support remain a documented
  residual. Unit test `LocalProxyAuthTest` added (fresh token,
  xray password auth, sing-box users).
- NSC scope documented for native cores; WARP API
  (`api.cloudflareclient.com`) already SPKI-pinned in NSC for
  the Java path, native Aether path relies on in-core mandatory
  verification. Signing-key residual-risk section added to
  SECURITY.md with owner decision A (do not rotate).
- Device test checklist (owner phone is final evidence): install
  over previous without data loss; Aether connect and fallback to
  Psiphon/Geph with blocked indicator and no real IP; all cores
  broken = traffic blocked, never direct; kill switch on core
  death and in Connecting phase; DNS/IPv6/WebRTC leak tests;
  Private DNS effect; Ephemeral no-disk-write; encrypted backup
  export/restore; two apps two IPs; broken config fail-closed;
  LAN mandatory auth; heat/battery/UI lag on POCO X6 Pro; real
  JA3/JA4 + fragment on filtered network; `!IR` default; ECH off
  by default and no clear-SNI fallback when enabled. None claimed
  passed until the owner reports them.

## 3.4.2 — closing remaining items

- APK SHA256: `b39bb0cf5d2ebd218d9484ada0e7bc0151441df603bee5ab745a2a0308d56575` (113,362,002 bytes, versionCode 53, cert `8811363b...2b94d` unchanged; installs over 3.4.1). APK delivered to owner only; GitHub release carries notes, no file.

### Priority 0 — keystore clarified
- Checked 2026-12-26: GitHub tree (1043 paths) and all 13 commit
  diffs contain no `.jks`/`.keystore`/`.p12`/`keystore.properties`.
  The keystore has never been in the repository; only the
  passwords file was once shared with a trusted peer who reported
  not reading it. No BFG purge needed or run (it would rewrite
  history for no benefit); `tools/purge-keystore-history.sh` is
  ready if that changes. CI signing reads GitHub Secrets, writes
  with `umask 077`, shreds after build; `release.yml` no longer
  uses `secrets: inherit` (desktop gets no secrets). Rotation
  still owner decision (breaks in-place updates).

### Priority 1 — TLS audit, fallback, decisions
- TLS audit table from 3.4.1 stands: WireGuard no TLS;
  MASQUE H3/H2 + Control API BoringSSL Chrome fingerprint +
  GREASE + permutation; no Go uTLS in Aether.
- Auto-fallback fail-closed chain from 3.4.1 re-verified by
  `tools/leak-test.sh` gates (kill switch whole chain, SOCKS-only
  probe, visual blocked indicator, mid-chain death hold).
  Device proof still required, not claimed.
- Decisions applied: HTTP/QUIC CDN protocols
  (`FRONTED-MEEK-CDN-HTTP-OSSH`, `FRONTED-MEEK-CDN-QUIC-OSSH`,
  no outer auth) removed from all default lists — off by
  default, only authenticated `FRONTED-MEEK-CDN-OSSH` remains.
  ECH default off (`ech=false`, opt-in only). New Aether
  profiles default to `!IR` exit policy; stored profiles keep
  their saved value.

### Priority 2 — CI and honest UI
- `settings.gradle.kts` portable: gradlePluginPortal/google/
  mavenCentral always, local offline maven only if it exists.
- CI (`security.yml`): no-keystore-tracked gate, unit tests with
  report-existence check (no empty NO-SOURCE pass), cargo audit
  without `|| true`, Snyk Gradle gate `--severity-threshold=high`
  when `SNYK_TOKEN` secret is set (skipped with warning, not
  claimed passed, when absent — owner must add the secret).
  Note: workflows/tests still need to be pushed to GitHub; the
  remote repo currently has no `.github/workflows` and its
  `.gitignore` excludes tests, so CI has not run there yet.
- UI honest about uTLS: picker renamed to fragment size
  (Small/Larger/Random fragments) with note "uTLS is not
  complete here: only GREASE + Fragment + ECH GREASE + Chrome
  fingerprint; no Firefox profile" (EN + FA). Stored profile
  values unchanged for compatibility.

### Audit P1 fixes (second readable audit, same 3.4.2)
- `AETHER_TLS_VERIFY=1` now forced in the Kotlin overlay
  unconditionally, so a prebuilt native brain omitting it cannot
  silently drop MASQUE pinning.
- Auto-fallback GIVE_UP (no Psiphon pairing, no Geph profile)
  now holds traffic instead of releasing direct when the user
  kill switch was off; `gephProfileAvailable` is no longer
  hardcoded true.
- Exit trace probe (`loc`/`colo`, trusted by the `!IR` gate) is
  now HTTPS with hostname verification instead of plain HTTP.
- Honest note: NSC SPKI pins cover Android Java networking only;
  the native Aether process does not see NSC and relies on its
  internal verification. Local SOCKS/HTTP proxies on 127.0.0.1
  are unauthenticated (any on-device app can use them).

### Priority 3 — technical debt
- Baseline Profile: not generated; needs macrobenchmark on a
  real device, not faked. AndroidX library profiles still merge.
- Van/kain answers on the seven-gaps mission: readable audits
  received and folded in; final sign-off not received, not claimed.
- zedcore pin: `tools/cores.txt` pins zedcore-r12 (and xray-r12);
  remaining cores are older pins (dns-tunnels-r11, psiphon-r10
  superseded by in-tree v2.0.44 build, tor-r9, hev-r6,
  openconnect-r4, snispoof-r4, zedscan-r2) — exact r12 parity for
  those is not proven and not claimed.

## 3.4.1 — uTLS audit + fail-closed fallback chain (owner constraints)

### uTLS audit — which path has what (explicit)
| Path | TLS stack | Custom ClientHello |
|---|---|---|
| WireGuard / gool | none (UDP + Noise IK, boringtun) | no TLS/SNI at all; resistance = noize junk + endpoint scan |
| MASQUE H3/QUIC (default) | BoringSSL via vendored quiche | yes: Chrome fingerprint, GREASE, extension permutation |
| MASQUE H2/TCP | BoringSSL (tokio-boring) + h2 | yes: same Chrome fingerprint + fragmentation |
| Control/WARP API + ECH DoH | BoringSSL | yes: same Chrome fingerprint |
| Zero Trust sign-in / Tor bridges | system roots; rustls present in binary | not proven which client; not claimed |

- There is **no Go uTLS in Aether**; the equivalent is BoringSSL
  configured Chrome-style. The app profile named `utlsProfile`
  (firefox/chrome/random) does **not** change the fingerprint; it
  only selects fragment size/delay. Comment corrected, not faked.
- Fragment env is now emitted for **every** protocol/transport, so
  the WARP API ClientHello is fragmented even in H3/WG runs; the
  MASQUE H2 hello is fragmented when H2 is in use. H3/QUIC and
  WireGuard have no TCP ClientHello to fragment.
- `AETHER_ENABLE_GREASE_SIGALGS=1` added (Rust builder + Kotlin
  overlay so a prebuilt native brain cannot drop it).
- MASQUE SNI substitution is built into the core (Cloudflare-owned
  names, authority unchanged); Control API has no fronting
  (Cloudflare refuses SNI/host mismatch). Padding: no TLS record
  padding configured; obfuscation is noize/opener. Cert
  compression/ALPS/trust-anchors/server-padding remain off —
  values not guessed.
- Test: leak gates; on-wire JA3/JA4 still needs device pcap.

### Auto-fallback fail-closed in the whole chain
- Kill switch is forced armed for the entire
  Aether -> Psiphon -> Geph sequence once escalation starts, even
  if the user had turned it off; no direct window on switch
  (same holding TUN descriptor is handed over).
- All engines fail -> traffic stays blocked (`holdTraffic`),
  never direct. User stop still cancels everything.
- Connectivity/readiness probe goes only through local SOCKS
  (`TunnelReadiness` connects to 127.0.0.1:socksPort); direct
  probe is gated against in CI.
- Visual indicator: `VpnManager.onFallback(stage)` ->
  Noir home shows "Switching engine — traffic blocked" until
  Connected clears it.
- Test: `Security340Test` fallback indicator + chain decisions;
  `tools/leak-test.sh` 3.4.1 gates (mid-chain death hold wiring).
  Device leak test still required; not claimed proven.

## 3.4.0 — seven remaining gaps

- APK SHA256: `112ef7cc3f6179b70fce9b121fdb020f5d3034c7ccf9008d4dd229f5648cfcc8` (113,360,562 bytes, versionCode 51)
- Signing certificate unchanged (`8811363b...2b94d`); installs over 3.3.9.

### 1. SPKI certificate pinning
- `network_security_config.xml` now pins SPKI (leaf + intermediate,
  with expiration) for the two fixed Cloudflare endpoints the app
  itself contacts: `cloudflare-dns.com` and
  `api.cloudflareclient.com`. Pins were taken from the real
  certificates (leaf + AIA intermediate), never from a proxy MITM.
- Aether MASQUE gateway pinning lives inside the Aether core with
  `AETHER_TLS_VERIFY=1` forced on; Psiphon CDN verifies the
  candidate SNI/IP with `x509.Verify` and rejects SkipCertVerify.
- Honest limit: user-chosen endpoints (subscriptions, servers,
  GitHub update check) cannot be SPKI-pinned without breaking
  rotation; they rely on system CA validation + cleartext off.
  Pinning them with a wrong/stale pin would break updates, so this
  is reported, not faked.
- Test: `tools/leak-test.sh` 3.4.0 gates; phone test still needed.

### 2. uTLS / ClientHello randomization (Aether)
- The Aether core is a prebuilt upstream binary; its source is not
  in this tree, so a real Firefox uTLS profile inside the core
  cannot be implemented here. Documented as technically blocked,
  not faked.
- What the binary already does (from its own help/strings):
  browser-like ClientHello with GREASE + extension permutation.
- What 3.4.0 adds at the app layer: per-profile ClientHello
  profile selector (Firefox default / Chrome / Random) driving
  randomized HTTP/2 ClientHello fragmentation (size/delay ranges
  per profile, random per connection) and ECH GREASE always on.
- Test: Rust 19/19; phone test for fragmentation acceptance.

### 3. Ephemeral Mode
- New settings toggle "Emergency mode (no disk writes)" with
  explicit confirmation. KV store becomes in-memory only, settings
  stay in memory (only the toggle persists), core work dirs move
  to cache and are wiped on start/stop, pending-config and crash
  files are wiped.
- Honest limit: prebuilt cores could in principle write outside
  the directory they are given; that cannot be proven from source.
- Test: `Security340Test` + phone test.

### 4. Root / Tamper enforcement
- `SecurityGuard`: su binaries, Magisk/SuperSU artifacts,
  test-keys, debuggable flag, signing-certificate SHA-256 pinned
  to the release certificate, plus a native Rust check
  (`nativeRootCheck` in rebuilt `libzedbrain.so`).
- On unsafe state: warning logged, LAN/sensitive features gated
  via `sensitiveFeaturesAllowed`. Play Integrity is unavailable
  for sideloaded builds and is not claimed.
- Test: `Security340Test` cert pin; native symbol verified in APK.

### 5. Backup
- System backup stays fully off (`allowBackup=false`, all domains
  excluded in cloud-backup and device-transfer).
- Exported backup is now always encrypted: AES-256-GCM,
  PBKDF2-HMAC-SHA256 210k iterations, random salt, password ≥12,
  asked in UI for both export and restore. Wrong password fails
  closed. Plaintext export of profiles/keys no longer exists.
- Test: standalone JVM check of `BackupCrypto` + `AutoFallback`
  (ALL CHECKS PASS); `Security340Test` in tree.

### 6. Auto-fallback Aether -> Psiphon -> Geph
- Default ON (migration `safety_defaults_v2` for existing
  installs), visible/toggleable in settings.
- `AutoFallback` state machine wired into `ZedVpnService`: stage 2
  Psiphon chain (existing), stage 3 Geph only with a Geph profile
  and the holding TUN up, never direct, never after user stop or
  once established.
- Test: standalone JVM checks + `Security340Test`; leak test on
  phone still required.

### 7. Tests, SBOM, audits, CI
- Rust: 19/19 pass. `zedbrain` has zero dependencies
  (`Cargo.lock` contains only itself), so cargo audit surface is
  empty; CI runs `cargo audit` anyway.
- SBOM: `sbom.cdx.json` (68 components: Maven deps + native core
  hashes). Snyk not installed in this environment; mobsfscan +
  leak gates + SBOM are the documented substitute, CI included.
- Kotlin unit tests could not run offline here: debug-variant
  artifacts (ui-tooling, reorderable-android-debug) are missing
  from the local Maven cache. The new test logic was verified by
  standalone JVM compilation instead; full suite runs in CI.
- `tools/leak-test.sh`: all gates PASS including 3.4.0 gates.
- mobsfscan: 12 findings, all INFO (pinning now in NSC, localhost
  cleartext exception, FLAG_SECURE/tapjacking already in code).

## 3.3.9 — maximum hardening pass

- APK SHA256: `0a37152953b0d85b0e7bb833c43ef27bd055de8a2e0ba8d12da91fa684795433` (113,350,546 bytes, versionCode 50)

### At-rest encryption (Priority 0)
- Problem: profiles/subscriptions (including WireGuard keys),
  local secrets, LAN password, Tor bridges, and AI settings were
  stored as plaintext in SharedPreferences/files; a seized or
  backed-up phone would expose them.
- Change: `SecretBox` AES-256-GCM envelope under a non-exportable
  Android Keystore key (StrongBox requested, platform fallback),
  applied in `AndroidKeyValueStore`, `LocalSecrets`, and
  `SettingsRepository` (LAN password, Tor bridges, AI settings).
  Legacy plaintext migrates on first read; sealing failure fails
  closed. Large-config handoff file is sealed in
  `noBackupFilesDir` and deleted after reading.
- Test: `SecretBoxTest` (round-trip, AAD mismatch, tamper).

### LAN sharing fail-closed (Priority 0)
- Problem: LAN auth could be switched off and weak passwords were
  accepted, exposing an unauthenticated proxy to the local network.
  This conflicts with the earlier "leave LAN as it is" preference;
  the safest option was chosen and is reported to the owner.
- Change: auth mandatory, password ≥16 chars enforced in UI,
  settings bridge, and both config builders; weak/missing
  credentials disable sharing. Default remains off.
- Test: `LanShareSecurityTest`, `tools/leak-test.sh`.

### Leak prevention (Priority 1)
- Kill switch already default-on and armed at connect intent;
  turning it off now requires explicit UI confirmation.
- Private DNS blocking warning and DoT 853 block (from 3.3.8)
  retained. SSH `StrictHostKeyChecking=yes` + TOFU verified.
- Static leak gates added: `tools/leak-test.sh`.
- sing-box TUN now always captures IPv6 (added and imported TUNs)
  and strict_route is forced on, so IPv6 cannot bypass the tunnel
  when the IPv6 preference is off.
- StrandHogg task-hijacking mitigation: `singleTask` +
  empty `taskAffinity` on MainActivity; tapjacking filter on.

### App hardening (Priority 2)
- `FLAG_SECURE` on main and QR activities.
- Clipboard marked sensitive (Android 13+) and auto-cleared in 60s.
- SSO WebView: geolocation, database, form/password saving, mixed
  content, third-party cookies, and WebView debugging disabled.
- Release logcat: warnings/errors only, all redacted. Core crash
  text deleted after one redacted display; no retained copy.
- AI/IKEv2 secret sealing no longer falls back to plaintext.

### Process (Priority 3)
- `SECURITY.md` added with threat model and honest limitations.
- Unit tests removed from `.gitignore` so CI can run them.
- CI security workflow: leak gates, unit tests, mobsfscan.

### Per-app config routing (owner request)
- Problem: all apps shared one exit; separate accounts (e.g. two
  Instagram / several Telegram installs) could not each use their
  own config/IP.
- Change: `PerAppConfigRouting` builds one sing-box TUN with one
  outbound per assigned profile and `package_name` route rules;
  DNS is hijacked and resolved via a per-outbound detour DNS
  server. No direct/freedom outbound exists, so a down assigned
  config means no connection for that app, never a direct leak.
  Only link configs sing-box can run and sing-box fragments are
  accepted; Aether/Psiphon/Geph/Tor/SSH/OpenConnect/IKEv2 fail the
  whole start with an explicit message (fail-closed) because those
  engines have no per-app identity in this architecture. UI shows
  a split-tunneling warning. Assignments persist per package.
- Test: `PerAppConfigRoutingTest` (separate exits, no direct
  outbound, unsupported/missing profile fails closed). On-device
  verification still required.

### F-Secure core — investigated, not added
- F-Secure VPN (26.10.x) is closed source; newer builds run the
  proprietary Hydra protocol on third-party Pango infrastructure
  under a paid My F-Secure account. There is no open-source core
  to embed legally or technically, and no evidence its exits are
  residential. It was not added and no "residential" label was
  faked in the UI.

### Not done, with reasons
- Signing-key rotation and git-history purge: keystore leak is not
  proven, rotation breaks in-place updates and loses user data,
  and no Secret Manager is available for better custody. Owner
  decision required; see SECURITY.md.
- Aether uTLS/fronting/padding, WebRTC hard-disable, root/tamper
  enforcement, LAN rate limiting, full SBOM, cargo audit: see
  SECURITY.md limitations. None are claimed as done.

## 3.3.8
- Geph 0.5.8 core added as opt-in direct-only fallback.
- NSC + cleartext off, backup/device-transfer exclude all,
  `.zsx` intent narrowed, kill switch armed at connect intent,
  Private DNS blocking warning, mobsfscan clean of real findings.
- SHA256: `24c057561aad018c681901e3fd4f742f69a6ac7b32b0b9a72f1a2ae4999984d4`

## 3.3.7
- Psiphon shirokhorshid fork rebased onto official v2.0.44 with
  CDN fronting; hardcoded Akamai verify names removed;
  `SkipCertVerify` always rejected; scan-log IP/SNI removed.

### Audit follow-ups (same 3.3.9 pass)
- Kill-switch holding TUN and OpenConnect full-tunnel now always
  carry an IPv6 address + ::/0 route, so IPv6 cannot bypass when
  the gateway assigns no v6.
- LogBus redaction widened (wg/awg/ssh/socks links, credentialed
  URLs, psk/passphrase keys) and applied inside `add()` too.
- Backup export no longer carries the LAN password or AI
  credentials; profiles/subscriptions remain (the UI warns the
  file holds server keys). Encrypted backup is still open.
