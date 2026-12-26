# ZedSecure-Aether (Fork)

> **این مخزن یک فورک / کار مشتق است.** بر پایه‌ی [ZedSecure](https://github.com/CluvexStudio/ZedSecure) از CluvexStudio ساخته شده و هسته‌های [Aether](https://github.com/CluvexStudio/Aether)، Psiphon شیر و خورشید و [Geph](https://github.com/geph-official/geph5) را یکجا دارد. پروژه‌ی رسمی ZedSecure نیست و وابسته یا تأییدشده‌ی CluvexStudio، Cloudflare، Psiphon یا Geph نیست.
>
> **This repository is a fork / derivative work** based on [ZedSecure](https://github.com/CluvexStudio/ZedSecure) by CluvexStudio, integrating the [Aether](https://github.com/CluvexStudio/Aether) core, the Shir-o-Khorshid Psiphon fork and [Geph](https://github.com/geph-official/geph5). It is not the official ZedSecure project and is not affiliated with or endorsed by CluvexStudio, Cloudflare, Psiphon or Geph.

## آخرین نسخه — Latest release: 3.3.8

- دانلود از [Releases](https://github.com/aghamahan/Zed-Secure-Aether/releases/tag/v3.3.8-aether-rust): فایل `ZedSecure-Aether-3.3.8-arm64.apk` (فقط arm64-v8a، پکیج `com.zedsecure.vpn`، versionCode 49)
- حجم: 113,342,690 بایت — SHA-256: `24c057561aad018c681901e3fd4f742f69a6ac7b32b0b9a72f1a2ae4999984d4`
- گواهی امضا عین 3.3.7 است و روی نسخه‌ی قبلی بدون حذف داده نصب می‌شود. این APK محلی امضا شده؛ برای نصب روی اپ رسمی ZedSecure اول باید نسخه‌ی رسمی حذف شود.

## تمام تغییرات این فورک تا امروز — All fork changes so far

### هسته‌ها و موتورها — Engines
- **ZedSecure + Oblivion v8 + Aether:** هسته‌ی Aether (Rust، WARP: ‏MASQUE / WireGuard / WARP-in-WARP) به‌عنوان موتور قابل انتخاب، با تنظیمات پروفایل (ترنسپورت، اسکن endpoint، نویز، نسخه‌ی IP، پروفایل کارایی، endpoint ثابت، اتصال مجدد سریع، قوانین روتینگ، گزینه‌های Cloudflare Zero Trust و سطح لاگ). اتصال فقط بعد از پروب واقعی ترافیک از SOCKS محلی گزارش می‌شود.
- **مغز Rust ‏(`rust/zedbrain`):** پوسته و رابط Kotlin/Compose و VpnService می‌مانند و منطق به Rust منتقل شده: انتخاب هسته، پارس و طبقه‌بندی لینک و سابسکریپشن، هویت و حذف تکراری سرور، اعتبارسنجی قوانین روتینگ، سیاست DNS و تنظیمات، طبقه‌بندی خطای اتصال، سربار MTU، وضعیت AutoSelect، قالب‌بندی آمار و ترافیک و اعتبارسنجی پروفایل Aether. ساخت کانفیگ JSON هسته‌ها و ذخیره‌سازی هنوز Kotlin است و هسته‌های Go/C سر جایشان‌اند.
- **Psiphon شیر و خورشید روی v2.0.44:** فورک shirokhorshid با merge واقعی روی آخرین ریلیز رسمی Psiphon ‏(v2.0.44) به‌روز شد و **CDN fronting** کامل ماند (پروتکل‌های FRONTED-MEEK-CDN و کلیدهای override/scan). شش نام verify هاردکد Akamai حذف شد و حالا فقط SNI/IP خود کاندیدا با `x509.Verify` بررسی می‌شود؛ `SkipCertVerify` همیشه در validation رد می‌شود؛ IP/SNI از notice اسکن CDN حذف شد و telemetry قدیمی در هسته‌ی ادغام‌شده نیست.
- **Geph 0.5.8 (آخرین نسخه):** هسته‌ی `geph5-client` ‏0.5.8، MPL-2.0، بدون هیچ پچ، به‌عنوان fallback جدا و اختیاری و فقط direct (نه inner زنجیره، نه carrier، نه Over Aether). `allow_direct=false` و `allow_lan=false` اجباری، control فقط unix socket و پروکسی فقط loopback. حساب رایگان داخل اپ با proof-of-work یا چسباندن سکرت موجود؛ سکرت sealed ذخیره می‌شود و اگر seal نشود کل نصب رد می‌شود (بدون fallback متن ساده)، کانفیگ runtime owner-only در noBackupFilesDir و روی stop حذف می‌شود و سکرت از لاگ scrub دقیق می‌شود.

### رابط، حجم و کارایی — UI, size and performance
- **Noir-only:** طراحی‌های Bento و Glass و Pixel و Old فیزیکی حذف شدند و فقط Noir ماند؛ هیچ‌چیز از رابط Noir کم نشد و قطعه‌هایش به پوشه‌ی خودش منتقل شد. Onboarding با قطعات Noir بازنویسی شد.
- **R8 و shrink** روشن است و بیلد release با آن گرفته می‌شود؛ حجم APK نسبت به قبل به‌طور محسوس کمتر شد (3.3.6 حدود 14.6MB کمتر از 3.3.5).
- **کش endpoint و تک‌تونل:** کش lastconn هسته سر جایش ماند و کش اپ کلید شبکه (فقط NetworkKind) و رتبه‌بندی loss و پینگ را اضافه کرد؛ TTL دقیقاً 24 ساعت، سنجش کیفیت در پس‌زمینه با 10 پروب، پین فقط تک‌تونل و پین دستی کاربر همیشه برنده است. شکست اول pin یعنی relaunch بدون پین و شکست دوم یعنی ابطال کش و اسکن تازه.
- **زنجیره فقط fallback:** زنجیره (chain) پیش‌فرض خاموش است و فقط به‌عنوان fallback با تنظیم `chainFallbackEnabled` فعال می‌شود.

### امنیت اتصال و شبکه — Connection and network security
- **TLS pinning اجباری** برای Aether: تاگل خاموش‌کردن حذف شد، Rust و fallback کاتلین همیشه `AETHER_TLS_VERIFY=1` می‌فرستند و پروفایل قدیمی false با مهاجرت به true برمی‌گردد؛ سقوط خاموش به حالت ناامن نیست.
- **پاک‌سازی لاگ:** در خود `AppLog` و `LogBus.clean` سفت شد؛ Bearer کامل، نام‌های env، فرم JSON توکن، کل URL خط Homepage، throwable و لاگ خام هسته‌ها پاک‌سازی می‌شوند. هیچ secret یا لاگ خامی در این مخزن و ریلیزها منتشر نمی‌شود.
- **kill-switch و fail-closed:** از لحظه‌ی قصد اتصال (قبل از planning) مسلح می‌شود؛ شکست در فاز Connecting و مرگ پروسه‌ی هر هسته (Aether/Psiphon/Geph) ترافیک را نگه می‌دارد، نه رهاسازی مستقیم. fail-open هنگام شکست TUN نگه‌دارنده بسته شد و حالت hold صریح با retry آمد. strict-route و بستن نشت IPv6 روشن است و LAN دست نخورده ماند. در تنظیمات صریح نوشته شده kill-switch شامل IKEv2 ‏(VPN سیستمی) نمی‌شود.
- **سقف Psiphon ‏12/8:** ‏`ConnectionWorkerPoolSize=12` برای Psiphon اصلی و 8 برای helper دست‌دادن Aether، با `TunnelPoolSize=1`؛ helper اگر در 40 ثانیه تونل نسازد، Aether یک بار مستقیم launch می‌شود و fallback در لاگ صریح ثبت می‌شود.
- **بنر و دوبار استارت:** علت ریشه‌ای (جست‌وجوی ایالت آمریکا و ری‌استارت تونل) اصلاح شد؛ شمارنده‌ی خطا و health حین Connecting دیگر بنر الکی «اتصال ناموفق» نمی‌سازند و awaitReady گارد نسل session دارد.
- **NSC و cleartext:** ‏Network Security Config اضافه شد؛ `usesCleartextTraffic=false`، فقط trust-anchor سیستمی و استثنا فقط localhost/127.0.0.1. اشتراک `http://` در دیپ‌لینک رد می‌شود (فقط https) و WebView SSO فقط https با file/content access خاموش و mixed content ممنوع است.
- **backup و deep-link:** ‏`allowBackup=false` و هر پنج دامنه‌ی backup و device-transfer صریح exclude شدند تا توکن و کانفیگ و سکرت منتقل نشود. intent فایل `.zsx` باریک شد (application/octet-stream) و ایمپورت فقط با تأیید کاربر انجام می‌شود.
- **Private DNS:** هشدار مسدودکننده قبل از اتصال وقتی Private DNS دستی فعال است، به‌علاوه‌ی بلاک پورت 853 در روتینگ Xray؛ راهنمای داخل اپ می‌گوید Private DNS روی Automatic یا Off بماند.
- **تست نشت و ممیزی:** راهنمای تست نشت DNS/IPv6/WebRTC داخل اپ هست. **mobsfscan** روی سورس اجرا شد و یافته‌ی واقعی امنیتی صفر بود (همه‌ی موارد مثبت کاذب با سند) و سکرت هاردکد پیدا نشد. **Lint** کامل روی هر ریلیز اجرا می‌شود؛ خطاهای باقی‌مانده تقریباً همه ترجمه‌ی ناقص و NewApi قدیمی و منبع استفاده‌نشده‌اند و خطای امنیتی تازه‌ای نیست. تست Rust ‏(zedbrain) ‏19/19 پاس است و SBOM برای ریلیز ساخته می‌شود.

### صادقانه ثابت‌نشده — Honest limits
- ادعای «نشت صفر مطلق» نمی‌کنیم؛ سند نهایی تست روی گوشی کاربر است. بعضی نشت‌های اندروید حتی با lockdown می‌مانند و هیچ VPNی همه را نمی‌بندد.
- اگر کاربر kill-switch را خاموش کرده باشد یا در حالت proxy-only باشد، رهاسازی عمدی است؛ IKEv2 خارج از kill-switch است.
- HTTP/QUIC CDN سایفون احراز لایه‌ی بیرونی ندارند و به SSH داخلی تکیه می‌کنند. ECH پیش‌فرض خاموش ماند تا روی endpoint واقعی ثابت شود.
- Geph به شبکه و broker خودش وابسته است و سرعت رایگانش محدود است؛ اثرش بر گرما و باتری باید روی هر گوشی اندازه‌گیری شود.

## Licenses
AGPL-3.0 (see [LICENSE](LICENSE)), same as upstream ZedSecure and Aether. Third-party components and their licenses are listed in [NOTICE](NOTICE) (quiche BSD-2-Clause, boringtun BSD-3-Clause, hev MIT, Psiphon and sing-box GPL-3.0, Geph MPL-2.0, among others). "Aether" is a trademark of its owner; the name is used only to identify the core. Use of WARP / Zero Trust is subject to Cloudflare's terms.

## Note on this upload
This is a source snapshot: text sources only. Native binaries (`.so`, AAR), geo data, fonts and images are not included; fetch cores from upstream releases / [ZedSecure-Cores](https://github.com/CluvexStudio/ZedSecure-Cores), Aether and Geph releases to build. No signing keys, secrets or personal configs are included.

---

<p align="center">
  <img src="docs/assets/icon.png" width="104" alt="ZedSecure">
</p>

<h1 align="center">ZedSecure</h1>

<p align="center">Every way through, in one app.</p>

<p align="center">
  <a href="https://github.com/CluvexStudio/ZedSecure/releases/latest"><img src="https://img.shields.io/github/v/release/CluvexStudio/ZedSecure?style=flat-square&color=C7F24E&labelColor=15170B&label=release" alt="Latest release"></a>
  <a href="https://play.google.com/store/apps/details?id=com.zedsecure.vpn"><img src="https://img.shields.io/badge/Google%20Play-install-C7F24E?style=flat-square&labelColor=15170B" alt="Google Play"></a>
  <img src="https://img.shields.io/badge/Android%20%C2%B7%20Linux%20%C2%B7%20Windows%20%C2%B7%20macOS-C7F24E?style=flat-square&labelColor=15170B" alt="Android, Linux, Windows, macOS">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-C7F24E?style=flat-square&labelColor=15170B" alt="AGPL-3.0"></a>
</p>

<p align="center"><b>English</b> · <a href="README.fa.md">فارسی</a> · <a href="README.ja.md">日本語</a></p>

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

| Engine | Carries |
|---|---|
| Xray | VLESS with Reality, Vision and XHTTP, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, AmneziaWG |
| sing-box | TUIC, Naive, AnyTLS, ShadowTLS, OpenVPN `.ovpn` files, and plain sing-box JSON |
| Psiphon | Psiphon's own network; no server of yours needed |
| Tor | obfs4, Snowflake and Conjure bridges |
| DNS tunnels | DNSTT, VayDNS and MasterDNS, over UDP, TCP, DoT or DoH |
| OpenConnect | Cisco AnyConnect and compatible gateways |
| IKEv2 | the IPsec client built into Android |
| SSH | on its own, or through any of the above |
| Aether | MASQUE, WireGuard and WARP-in-WARP over Cloudflare WARP; no server of yours needed (added in this fork) |

Android has all of them, including Aether. Linux, Windows and macOS carry Xray, sing-box, the DNS tunnels and SSH.

## Features

- Imports share links, subscriptions, Xray and sing-box JSON, `.ovpn`, Amnezia `vpn://` and QR codes
- Auto-select keeps the tunnel on the fastest server and fails over on its own
- Chains in both directions, for example Xray over Tor or Tor over Xray
- Per-app routing, a geoip/geosite rule editor, and SNI spoofing on rooted devices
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

The main ideas of the tunnel come from [SlipNet](https://github.com/anonvector/SlipNet) by anonvector: DNS over plain TCP (VayDNS does not have this by itself), the fan-out and round-robin resolver modes with spread count, the DNS pool that picks the fastest resolvers on each connect, the global resolver override and prevent-DNS-fallback settings, and the design and text of the DNS and SSH settings.

Versions before 3.0.9 used SlipNet's own engine, including its TCP transport, inside the core. Since 3.0.9, the engine is `zeddns`, written for this app. It has the same features, but with its own code.

ZedSecure also stands on [Xray-core](https://github.com/XTLS/Xray-core), [sing-box](https://github.com/SagerNet/sing-box), [Psiphon](https://github.com/Psiphon-Labs/psiphon-tunnel-core), [Tor](https://www.torproject.org/), [MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN), [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go), [OpenConnect](https://www.infradead.org/openconnect/), [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel), and [zeptun](https://github.com/Noisemux/zeptun). Their licences are in [NOTICE](NOTICE).

## License

[AGPL-3.0](LICENSE). The core also links sing-box, Psiphon and sing-openvpn, which are GPL-3.0;
section 13 of GPL-3.0 allows combining them with AGPL-3.0 code, and each keeps its own licence.
