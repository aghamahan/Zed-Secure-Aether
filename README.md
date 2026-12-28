<p align="center">
  <img src="docs/assets/app-icon.jpg" width="220" alt="Z Security">
</p>

# Z Security

کلاینت VPN و پروکسی اندروید با چند هسته و پروتکل در یک برنامه؛ امنیت اتصال و خود برنامه اولویت اول است، بالاتر از سرعت و راحتی. این مخزن فورک [ZedSecure](https://github.com/CluvexStudio/ZedSecure) است و پروژه رسمی آن یا سازندگان هسته‌ها نیست.

Android VPN and proxy client with multiple cores and protocols in one app. Connection and app security come first, above speed and convenience. This repository is a fork of [ZedSecure](https://github.com/CluvexStudio/ZedSecure) and is not affiliated with or endorsed by the upstream project or core authors.

## پروتکل‌ها و هسته‌ها — Protocols and cores

| هسته / Core | پروتکل‌ها / Protocols |
|---|---|
| Aether | MASQUE، WireGuard و WARP-in-WARP |
| Xray | VLESS با Reality و Vision و XHTTP، VMess، Trojan، Shadowsocks، Hysteria2، WireGuard و AmneziaWG |
| sing-box | TUIC، Naive، AnyTLS، ShadowTLS، OpenVPN و JSON کامل sing-box |
| Psiphon | شبکه Psiphon شیر و خورشید، بدون سرور شخصی |
| Geph | شبکه Geph به‌عنوان مسیر جایگزین جدا، بدون سرور شخصی |
| Tor | obfs4، Snowflake و Conjure |
| DNS tunnels | DNSTT، VayDNS و MasterDNS روی UDP و TCP و DoT و DoH |
| OpenConnect | Cisco AnyConnect و درگاه‌های سازگار |
| IKEv2 | کلاینت IPsec داخلی اندروید |
| SSH | مستقل یا زنجیره‌ای از مسیرهای دیگر |

واردکردن لینک اشتراک، سابسکریپشن، JSON، فایل `.ovpn`، لینک Amnezia و QR؛ انتخاب خودکار سریع‌ترین مسیر؛ زنجیره‌کردن هسته‌ها؛ مسیریابی هر برنامه و قانون‌های geoip/geosite؛ تست سرعت و لاگ زنده.

## کارهای امنیتی انجام‌شده — Security work done

- **Fail-closed و kill-switch:** از لحظه قصد اتصال و در همه انتقال‌ها، ترافیک بیرون تونل نمی‌رود؛ خرابی مسیر یعنی توقف یا وصل‌نشدن، نه خروجی مستقیم.
- **احراز کانال‌های محلی:** پروکسی‌ها و کانال‌های داخلی هسته‌ها احراز اجباری دارند و برای برنامه‌های دیگر باز نیستند.
- **اسپلیت‌تونل اختصاصی:** هر کانفیگ و هر پروتکل مسیر و خروجی جدا دارد تا دو حساب یا دو برنامه با دو خروجی قاطی نشوند؛ اسپلیت روشن بدون برنامه انتخاب‌شده ساکت وصل نمی‌شود و از کاربر تصمیم می‌گیرد.
- **انتخاب خروجی محترم است:** کشور یا منطقه انتخابی کاربر دور زده نمی‌شود، خروجی واقعی بررسی و نشان داده می‌شود و کانفیگ خالی قفل پنهان ندارد.
- **رمزگذاری و حریم خصوصی:** داده حساس رمزگذاری‌شده نگه داشته می‌شود، بکاپ خروجی همیشه رمزدار است، اشتراک محلی پیش‌فرض خاموش و احرازدار است، لاگ‌ها پاک‌سازی می‌شوند و مسدودکردن اسکرین‌شات انتخابی با پیش‌فرض امن است.
- **شبکه و DNS:** ترافیک رمزگذاری‌نشده برنامه بسته است، DNS و IPv6 داخل تونل نگه داشته می‌شوند و درباره DNS خصوصی هشدار داده می‌شود.
- **هسته‌ها:** Aether و Psiphon و Geph و sing-box/Xray و Tor و DNS tunnel هرکدام جدا سخت‌سازی و ممیزی شدند؛ بررسی هویت اتصال اجباری است و خاموش نمی‌شود.
- **تست:** گیت‌های خودکار نشت، تست واحد منطق، اسکن کد و وابستگی‌ها و بررسی باینری‌های داخل APK روی هر بیلد اجرا می‌شوند؛ سند نهایی تست روی گوشی واقعی است.

## کارهایی که انجام نشده یا ادعا نمی‌شود — Not done / not claimed

- نشت صفر مطلق ادعا نمی‌شود و ممیزی مستقل شخص ثالث انجام نشده است.
- جزئیات عملیاتی روش‌های اتصال در اسناد عمومی نوشته نمی‌شود.
- قابلیتی که واقعاً پیاده نشده باشد در رابط کاربری ادعا نمی‌شود؛ محدودیت‌های باقی‌مانده در یادداشت هر ریلیز صادقانه گفته می‌شود.
- این نسخه فقط arm64 است و برای گوشی‌های arm64-v8a ساخته شده است.

## دانلود — Download

[Releases](https://github.com/aghamahan/Zed-Secure-Aether/releases)

تغییرات هر نسخه فقط در همان ریلیز نوشته می‌شود.

## Licenses

AGPL-3.0 (see [LICENSE](LICENSE)), same as upstream ZedSecure. Third-party components and their licenses are listed in [NOTICE](NOTICE). Unofficial fork, not affiliated with CluvexStudio or Cloudflare.
