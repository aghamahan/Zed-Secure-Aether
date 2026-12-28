# ZedSecure-Aether (Fork)

> **این مخزن یک فورک / کار مشتق است.** بر پایه‌ی [ZedSecure](https://github.com/CluvexStudio/ZedSecure) ساخته شده و چند هسته‌ی اتصال شناخته‌شده را یکجا دارد. پروژه‌ی رسمی ZedSecure نیست و وابسته یا تأییدشده‌ی سازندگان هسته‌ها نیست.
>
> **This repository is a fork / derivative work** based on [ZedSecure](https://github.com/CluvexStudio/ZedSecure), integrating several well-known connection cores. It is not the official ZedSecure project and is not affiliated with or endorsed by the core authors.

## امنیت و اعتماد — Security and trust

امنیت اتصال و خود برنامه اولویت اول این فورک است، بالاتر از سرعت و راحتی. جزئیات عملیاتی روش‌های اتصال عمداً در اسناد عمومی نوشته نمی‌شود؛ این صفحه فقط کنترل‌های امنیتی کلی هر هسته را معرفی می‌کند.

### Aether

- هسته‌ی اتصال افزوده‌شده در این فورک؛ بررسی هویت اتصال اجباری است و خاموش نمی‌شود.
- انتخاب کشور خروجی توسط کاربر محترم شمرده می‌شود و خروجی غیر از انتخاب او پذیرفته نمی‌شود.
- کانفیگ خالی بدون قفل پنهان کار می‌کند و هیچ انتخابی بی‌سروصدا به کاربر تحمیل نمی‌شود.
- اتصال فقط وقتی «متصل» اعلام می‌شود که خروجی واقعاً بررسی شده باشد و خروجی واقعی به کاربر نشان داده می‌شود.

### Psiphon شیر و خورشید

- روی نسخه‌ی رسمی تازه‌ی هسته به‌روز شده و قابلیت‌های اتصال آن کامل نگه داشته شده است.
- احراز هویت اتصال سخت‌گیرانه‌تر شده و بررسی‌های ناامن حذف شده‌اند.
- سقف منابع و رفتار اتصال محدود و کنترل‌شده است تا گوشی سنگین و داغ نشود.
- اطلاعات حساس از لاگ‌ها پاک می‌شود.

### Geph

- به‌عنوان مسیر جایگزین جدا نگه داشته شده و با مسیرهای دیگر قاطی نمی‌شود.
- دسترسی مستقیم و دسترسی شبکه‌ی محلی به‌صورت پیش‌فرض بسته است.
- اطلاعات حساس آن رمزگذاری‌شده نگه داشته می‌شود و کانال کنترل آن از دسترس برنامه‌های دیگر دور است.

### sing-box / Xray

- اسپلیت‌تونل اختصاصی هر کانفیگ و هر پروتکل: هر کانفیگ مسیر و خروجی جدا دارد تا دو حساب یا دو برنامه با دو خروجی جدا قاطی نشوند.
- در اسپلیت‌تونل خروجی مستقیم وجود ندارد و خرابی یک مسیر یعنی وصل‌نشدن همان برنامه، نه نشت.
- پروکسی محلی احراز هویت اجباری دارد و فقط برنامه‌ی مجاز به آن می‌رسد.

### لایه‌ی برنامه

- **Fail-closed و kill-switch:** از لحظه‌ی قصد اتصال تا برقرارشدن تونل و در همه‌ی انتقال‌ها، ترافیک بیرون از تونل نمی‌رود.
- **رمزگذاری و احراز هویت:** داده‌ی حساس برنامه رمزگذاری‌شده نگه داشته می‌شود، اشتراک محلی پیش‌فرض خاموش است و احراز هویت اجباری دارد، و بکاپ خروجی همیشه رمزدار است.
- **حریم خصوصی:** لاگ‌ها پاک‌سازی می‌شوند، مسدودکردن اسکرین‌شات انتخابی و پیش‌فرض امن است، حالت Ephemeral وجود دارد و هشدار root/tamper داده می‌شود.
- **شبکه:** ترافیک رمزگذاری‌نشده‌ی برنامه بسته است، DNS و IPv6 داخل تونل نگه داشته می‌شوند و درباره‌ی تنظیمات DNS خصوصی به کاربر هشدار داده می‌شود.
- **صداقت:** نشت صفر مطلق ادعا نمی‌شود و هر قابلیتی که واقعاً پیاده نشده باشد در رابط کاربری هم ادعا نمی‌شود.

### تست و ممیزی

- گیت‌های خودکار بررسی نشت روی هر بیلد اجرا می‌شوند و باید همه PASS باشند.
- تست‌های واحد منطق اتصال و سیاست خروج اجرا می‌شوند.
- اسکن امنیتی خودکار روی کد انجام می‌شود.
- سند نهایی هر نسخه تست روی گوشی واقعی است، نه فقط تست خودکار.

## آخرین نسخه — Latest release: 3.4.20

[Releases](https://github.com/aghamahan/Zed-Secure-Aether/releases)

## Licenses

AGPL-3.0 (see [LICENSE](LICENSE)), same as upstream ZedSecure. Third-party components and their licenses are listed in [NOTICE](NOTICE).

## Note on this upload

This is a source snapshot: text sources only. Native binaries, geo data, fonts and images are not included; fetch cores from upstream releases to build. No signing keys, secrets or personal configs are included.

---

## What is ZedSecure?

ZedSecure is a VPN and proxy client for Android, Linux, Windows and macOS that ships with more than one
engine. When one route is blocked, the next one is already installed: Xray and sing-box for the
usual protocols, Psiphon and Tor for when nothing else connects, DNS tunnels for networks that let
little more than DNS through, and WireGuard, AmneziaWG, OpenConnect and IKEv2 for servers you
already run. Engines can be chained through each other, and one tap tests every server and moves
the connection to the fastest one.

<p align="center">
  <img src="docs/assets/showcase.png" width="100%" alt="ZedSecure: home, servers and settings">
</p>

## Engines

<p align="center">
  <a href="docs/assets/engines.mp4"><img src="docs/assets/engines-poster.png" width="100%" alt="Watch the ZedSecure-Aether film: engines, protocols and the fail-closed security layer (MP4, 1920×1080, 60 fps, 32s)"></a>
</p>

<p align="center">
  <a href="docs/assets/engines.mp4"><strong>▶ Watch the film — engines, protocols and the security layer</strong></a><br>
  MP4 · 1920×1080 · 60 fps · 32 seconds
</p>

| Engine | Carries |
|---|---|
| Xray | VLESS with Reality, Vision and XHTTP, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, AmneziaWG |
| sing-box | TUIC, Naive, AnyTLS, ShadowTLS, OpenVPN `.ovpn` files, and plain sing-box JSON |
| Psiphon | Psiphon's own network (Shir-o-Khorshid); no server of yours needed |
| Geph | Geph's own network as a separate fallback path; no server of yours needed |
| Tor | obfs4, Snowflake and Conjure bridges |
| DNS tunnels | DNSTT, VayDNS and MasterDNS, over UDP, TCP, DoT or DoH |
| OpenConnect | Cisco AnyConnect and compatible gateways |
| IKEv2 | the IPsec client built into Android |
| SSH | on its own, or through any of the above |
| Aether | Additional connection core added in this fork; no server of yours needed |

Android has all of them, including Aether and Geph. Linux, Windows and macOS carry Xray, sing-box, the DNS tunnels and SSH.

## Features

- Imports share links, subscriptions, Xray and sing-box JSON, `.ovpn`, Amnezia `vpn://` and QR codes
- Auto-select keeps the tunnel on the fastest server and fails over on its own
- Chains in both directions, for example Xray over Tor or Tor over Xray
- Per-app routing and a geoip/geosite rule editor
- Vault: share a config as a `.zsx` file that connects without showing it, with an optional password and expiry date
- Speed test, MTU finder, DNS resolver scanner and a live log
- Material 3 Expressive, light and dark, in English, Persian, Russian and Chinese

## Download

**Android:** [Google Play](https://play.google.com/store/apps/details?id=com.zedsecure.vpn), or the
APK for your device from [Releases](https://github.com/CluvexStudio/ZedSecure/releases/latest)
(`arm64-v8a` for almost every phone, `armeabi-v7a` for older ones, `x86` and `x86_64` for Intel tablets,
Chromebooks and emulators).

**Linux:** `.deb`, `.rpm`, `.AppImage` or `.tar.gz` for x86_64 or ARM64 from Releases. On Arch Linux, the community
package [`zedsecure-bin`](https://aur.archlinux.org/packages/zedsecure-bin) is in the AUR:
`yay -S zedsecure-bin`. On NixOS, `nix run github:CluvexStudio/ZedSecure`.

**Windows:** the `.msi` installer, or the portable `.zip`, for x64 or ARM64.

**macOS:** the `.dmg` for Apple Silicon or for Intel. The app is not notarized, so open it the
first time with right-click, then Open.

## Building

```sh
./tools/get-cores.sh android     # or linux, linux-arm64, windows, windows-arm64, macos-arm64, macos-x86_64
./gradlew :app:assembleRelease   # four APKs, one per ABI
./gradlew :desktop:packageDeb    # or packageRpm, packageMsi, packageDmg
```

Every engine is built in [ZedSecure-Cores](https://github.com/CluvexStudio/ZedSecure-Cores), one
workflow per engine, from the forks and exact commits in its `pins.txt`. [`tools/cores.txt`](tools/cores.txt)
names the build each release takes. Pushing a `v*` tag builds Android and every desktop system in CI
and puts them all in one release; Android and desktop share one version.

## Credits

The DNSTT and VayDNS modes of the DNS tunnel are built with the
[VayDNS](https://github.com/net2share/vaydns) library, a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/). The MasterDNS mode is a separate engine, credited below.


Versions before 3.0.9 used SlipNet's own engine, including its TCP transport, inside the core. Since 3.0.9, the engine is `zeddns`, written for this app. It has the same features, but with its own code.

ZedSecure also stands on [Xray-core](https://github.com/XTLS/Xray-core), [sing-box](https://github.com/SagerNet/sing-box), [Psiphon](https://github.com/Psiphon-Labs/psiphon-tunnel-core), [Tor](https://www.torproject.org/), [MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN), [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go), [OpenConnect](https://www.infradead.org/openconnect/), [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel), and [zeptun](https://github.com/Noisemux/zeptun). Their licences are in [NOTICE](NOTICE).

## License

[AGPL-3.0](LICENSE). The core also links sing-box, Psiphon and sing-openvpn, which are GPL-3.0;
section 13 of GPL-3.0 allows combining them with AGPL-3.0 code, and each keeps its own licence.
