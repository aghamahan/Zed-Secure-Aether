# ZedSecure-Aether (Fork)

## تغییرات

### 3.4.18
- Aether با `gool + NAT64` خود هسته برای US/NL/GB/FI، بدون helper.
- اسپلیت‌تونل اختصاصی هر کانفیگ و هر پروتکل؛ دو کانفیگ، دو خروج جدا.
- Atlanta / Dallas / Chicago به‌صورت ترجیح ایالت، گزینه «ایالت سخت‌گیر» و نمایش خروجی واقعی.
- اسکرین‌شات انتخابی در تنظیمات.
- امنیتی: TLS pinning اجباری؛ Connected فقط با خروجی ثابت‌شده و رد fail-closed خروجی غیر از کشور انتخابی؛ نگه‌داشتن ترافیک تا تصمیم خروجی و kill-switch در کل تلاش؛ پروب خروجی فقط داخل تونل؛ بدون خروجی direct در اسپلیت‌تونل.
- APK: `ZedSecure-Aether-3.4.18-arm64.apk`، SHA-256: `000b0e6efded72e7cb223f2019a052f92d526cdf87a2626c79bc4c4e7f677d9f`

### 3.4.14
- سایفون مستقل با یک تونل پایدار (`TunnelPoolSize=1`) و بدون رقابت dial اضافه.
- اسکن CDN و `FRONTED-MEEK-CDN-OSSH` فقط در مود صریح CDN؛ auto/direct بدون اسکن پس‌زمینه.
- پرچم کشور خروج سایفون از خود هسته، بدون وابستگی به geo؛ geo فقط داخل تونل و fail-closed.
- MTU سقف ۱۴۰۰ برای هر سه هسته، کانفیگ خالی Aether بدون قفل خروج و `!IR` انتخاب صریح، TLS pinning اجباری و گیت‌های نشت PASS.
- APK: `ZedSecure-Aether-3.4.14-arm64.apk`، SHA-256: `7000d2eab8726ed23681ae47af194c4dc2d9c3777e8886d1941a907c7aa04534`

## امنیت — دقیق و هسته‌به‌هسته — Security, per core

امنیت اتصال و خود برنامه اولویت اول این فورک است، بالاتر از سرعت و راحتی. اصل حاکم در همه‌ی مسیرها **fail-closed** است: هر جا تونل یا سیاست خروج ثابت نشده، ترافیک نگه داشته می‌شود و مستقیم رها نمی‌شود. ادعای «نشت صفر مطلق» نمی‌کنیم؛ محدودیت‌های واقعی در انتهای همین بخش صریح آمده‌اند.

### Aether (هسته‌ی اصلی این فورک، v2.5.0)
- خروج آمریکا، هلند، بریتانیا و فنلاند با روش خود هسته، `gool + NAT64`، مستقیم و بدون helper و بدون زنجیره‌کردن موتور دیگر.
- **TLS pinning اجباری** داخل هسته (`AETHER_TLS_VERIFY=1`)؛ تاگل خاموش‌کردن در رابط نیست و پروفایل قدیمیِ خاموش با مهاجرت به روشن برمی‌گردد. سقوط خاموش به حالت ناامن وجود ندارد.
- **سیاست خروج صریح:** کشور انتخابی کاربر با `verifyExitLoc` از داخل تونل بررسی می‌شود؛ خروجی کشور دیگر (از جمله ایران وقتی آمریکا انتخاب شده) fail-closed رد می‌شود و وضعیت Connected فقط با خروجی ثابت‌شده اعلام می‌شود. ترافیک تا تصمیم خروجی نگه داشته می‌شود.
- **کانفیگ خالی بدون قفل پنهان:** پروفایل تازه `EXIT_ANY` است و مستقیم وصل می‌شود؛ `!IR` و قفل کشور فقط با انتخاب صریح کاربر فعال می‌شوند.
- ایالت‌های آمریکا (Atlanta / Dallas / Chicago) ترجیح‌اند، نه قول قطعی؛ هسته فقط کشور می‌شناسد. خروجی واقعی همیشه صریح نمایش داده می‌شود و گزینه‌ی «ایالت سخت‌گیر» برای کسی که فقط همان شهر را می‌خواهد هست.
- پروب خروجی فقط از داخل تونل انجام می‌شود، هرگز مستقیم؛ geo و IP هم فقط از SOCKS احرازشده‌ی تونل گرفته می‌شوند و بدون آن fail-closed‌اند.

### Psiphon شیر و خورشید (v2.0.44)
- فورک shirokhorshid با merge واقعی روی ریلیز رسمی v2.0.44؛ CDN fronting کامل ماند.
- `DisableTactics=true` در هر سه مود، تا تاکتیکس سرور سقف اتصال و فهرست پروتکل ما را override نکند؛ سقف pool صریح (`ConnectionWorkerPoolSize=12`، `TunnelPoolSize=1`).
- اسکن CDN و `FRONTED-MEEK-CDN-OSSH` فقط در مود صریح CDN؛ در auto/direct اسکن پس‌زمینه‌ای نیست. HTTP/QUIC CDN بدون احراز لایه‌ی بیرونی از پیش‌فرض حذف شده‌اند.
- شش نام verify هاردکد Akamai حذف شد؛ فقط SNI/IP خود کاندیدا با `x509.Verify` بررسی می‌شود و `SkipCertVerify` همیشه در validation رد می‌شود. IP/SNI از notice اسکن CDN حذف شد و telemetry قدیمی در هسته‌ی ادغام‌شده نیست.
- پرچم کشور خروج از خود هسته خوانده می‌شود، نه از geo بیرون تونل.

### Geph5 (geph5-client 0.5.8)
- fallback جدا و اختیاری و فقط direct؛ نه حلقه‌ی زنجیره، نه حامل، نه Over Aether.
- `allow_direct=false` و `allow_lan=false` اجباری؛ control فقط unix socket و پروکسی فقط loopback؛ شنونده‌ی HTTP داخلی خاموش.
- سکرت حساب sealed ذخیره می‌شود و اگر seal نشود کل نصب رد می‌شود (بدون fallback متن ساده)؛ کانفیگ runtime owner-only در `noBackupFilesDir` و روی stop حذف می‌شود؛ سکرت از لاگ scrub دقیق می‌شود و در share/export/backup نیست.
- TUN قبل از استارت هسته برقرار است؛ مرگ پروسه در Connecting و Connected به kill-switch می‌رود، نه ترافیک مستقیم.

### sing-box / Xray و اسپلیت‌تونل هر کانفیگ
- **اسپلیت‌تونل اختصاصی هر کانفیگ و هر پروتکل:** لیست اپ‌ها به هویت همان کانفیگ گره خورده، نه یک تنظیم کلی؛ هر کانفیگ هسته و SOCKS و پوشه‌ی کاری جدا دارد، پس دو کانفیگ دو خروج و دو IP جدا می‌دهند و ترافیک یک حساب از IP کانفیگ دیگر نمی‌رود.
- هیچ خروجی direct در اسپلیت‌تونل نیست؛ هسته‌ی مرده یعنی همان اپ وصل نمی‌شود، نه نشت و نه IP کانفیگ دیگر. پروتکلی که تبدیل‌پذیر نیست با پیام روشن رد می‌شود، ساکت مستثنا نمی‌شود.
- DNS جدا برای هر خروجی؛ strict-route اجباری و capture ‏IPv6 همیشه.
- **احراز پروکسی محلی:** inbound محلی xray/sing-box در همه‌ی حالت‌ها توکن تصادفی تازه‌ی هر شروع می‌خواهد و کنترل UID اپ‌های مجاز اعمال می‌شود؛ اپ دیگر روی گوشی بدون توکن به پروکسی محلی نمی‌رسد.

### لایه‌ی اپ (همه‌ی هسته‌ها)
- **Kill-switch از لحظه‌ی قصد اتصال** مسلح می‌شود و در همه‌ی انتقال‌ها (Connecting، fallback بین موتورها، مرگ پروسه‌ی هسته) ترافیک را نگه می‌دارد؛ شکست همه‌ی هسته‌ها یعنی ترافیک مسدود، هرگز direct. خاموش‌کردنش تأیید صریح می‌خواهد. استثنای صریح: IKEv2 ‏(VPN سیستمی) و حالت proxy-only انتخاب خود کاربر است.
- **Auto-fallback fail-closed:** ‏Aether ← Psiphon ← Geph با kill-switch مسلح در کل زنجیره، probe فقط از SOCKS محلی و نشانگر «traffic blocked»؛ توقف کاربر کل زنجیره را لغو می‌کند.
- **DNS و IPv6:** DNS روی TUN ست می‌شود و IPv6 حتی با تنظیم خاموش capture می‌شود (`::/0`)؛ Private DNS دستی قبل از اتصال دیالوگ مسدودکننده دارد و پورت 853 در روتینگ بلاک است.
- **NSC و cleartext:** ‏`usesCleartextTraffic=false` و Network Security Config با trust فقط CA سیستمی و استثنا فقط localhost؛ اشتراک http رد می‌شود و WebView ورود فقط https با file/content access و mixed content و کوکی شخص ثالث خاموش.
- **SPKI pin** برای مقصدهای ثابت خود اپ (`cloudflare-dns.com` و `api.cloudflareclient.com`) با پین برگه و واسط و انقضا از گواهی واقعی.
- **رمزگذاری at-rest:** پروفایل‌ها، سابسکریپشن‌ها و کلیدهای WireGuard، سکرت‌های محلی، رمز LAN، بریج Tor و تنظیمات AI با AES-256-GCM و کلید غیرقابل‌استخراج Android Keystore (StrongBox درخواستی)؛ خطای seal یعنی fail-closed، نه ذخیره‌ی متن ساده.
- **LAN پیش‌فرض خاموش** و با احراز اجباری و رمز حداقل ۱۶ کاراکتر؛ رمز ضعیف یا خالی یعنی اشتراک ساخته نمی‌شود.
- **اسکرین‌شات انتخابی:** `FLAG_SECURE` پیش‌فرض مسدود است و کاربر در تنظیمات انتخاب می‌کند اجازه بدهد یا نه؛ اعمال فوری و هشدار امنیتی کنار گزینه. کلیپ‌بورد حساس بعد از ۶۰ ثانیه پاک می‌شود.
- **بکاپ:** بکاپ سیستمی و device-transfer کامل بسته؛ خروجی همیشه رمزدار (AES-256-GCM، ‏PBKDF2-HMAC-SHA256 با 210k دور، رمز حداقل ۱۲) و خروجی متن‌ساده حذف شده است.
- **Ephemeral:** حالت اضطراری بدون نوشتن روی حافظه، با تأیید صریح؛ تنظیمات حافظه‌ای و پوشه‌ی هسته‌ها در کش با wipe.
- **SecurityGuard:** چک root/Magisk/test-keys/debuggable، پین هش گواهی امضا و چک native در Rust؛ در حالت ناامن قابلیت حساس بسته می‌شود.
- **پاک‌سازی لاگ:** توکن، Bearer، سکرت‌های env/JSON، URL و IP قبل از logcat و لاگ داخل اپ redacted می‌شوند؛ لاگ release فقط هشدار/خطای پاک‌سازی‌شده است و هیچ secret یا لاگ خامی منتشر نمی‌شود.
- **لینک‌های داخل اپ** همه به همین مخزن‌اند؛ آپدیت از همین‌جا خوانده می‌شود. هیچ analytics یا crash reporter یا telemetry SDK باندل نشده است.
- **زنجیره‌ی تأمین:** هسته‌های native با تگ و هش پین شده‌اند (`tools/cores.txt`)، SBOM با 68 مؤلفه ساخته می‌شود و keystore با سند هرگز در git history نبوده است.

### تست‌ها و گیت‌ها (عدد واقعی)
- گیت‌های نشت `tools/leak-test.sh` در هر بیلد: همه PASS.
- تست Rust ‏(zedbrain): ‏20/20 پاس. ماتریس منطق gool: ‏13/13. ماتریس منطق ایالت آمریکا: 12/12.
- mobsfscan روی سورس: یافته‌ی واقعی امنیتی صفر، سکرت هاردکد پیدا نشد.
- بیلد release با R8؛ امضا و dex و diff با نسخه‌ی قبل قبل از تحویل چک می‌شود.

### محدودیت‌های واقعی (صادقانه)
- نشت صفر مطلق ادعا نمی‌شود؛ سند نهایی تست روی گوشی کاربر است.
- پین‌های NSC فقط شبکه‌ی جاوای اندروید را می‌گیرند و هسته‌های native را نمی‌گیرند؛ TLS هر هسته داخل خودش اداره می‌شود (Aether با pinning اجباری درون‌هسته‌ای، Psiphon با رد `SkipCertVerify`).
- سوکت داخلی هسته‌های native ‏(Aether/Psiphon/Geph) احراز SOCKS نمی‌پذیرند؛ پورت‌ها loopback-only و ephemeral و اعلام‌نشده‌اند، ولی اپ محلیِ اسکن‌کننده‌ی loopback بسته ادعا نمی‌شود.
- در مسیر gool، دروازه‌ی NAT64 عمومی متادیتای هاپ را می‌بیند؛ pinning اجباری و بررسی خروجی بعد از آن برقرار است.
- uTLS واقعی Firefox وجود ندارد؛ هسته‌ی آماده BoringSSL با اثر انگشت Chrome دارد و فقط fragment/GREASE تنظیم می‌شود. در رابط هم همین صریح نوشته شده است.
- CI هنوز روی گیت‌هاب اجرا نشده (توکن مجوز workflow ندارد)؛ تست واحد Kotlin و Snyk در CI پاس ادعا نمی‌شوند. Baseline Profile اختصاصی ساخته و جعل نشده است.


[![security CI](https://github.com/aghamahan/Zed-Secure-Aether/actions/workflows/security.yml/badge.svg)](https://github.com/aghamahan/Zed-Secure-Aether/actions/workflows/security.yml)

> CI note (3.4.4): workflows are ready in the local tree but the API token used for pushes has no `workflow` scope (GitHub returned 403 creating a tree containing `.github/workflows/*`), so CI has not run on GitHub yet and this badge has no run to show. Tests, fixed `.gitignore`, SECURITY.md and CHANGELOG_SECURITY.md were pushed in commit `fd9a991`. Owner action: grant workflow permission / push `.github/workflows/` and add `SNYK_TOKEN` secret.


> **این مخزن یک فورک / کار مشتق است.** بر پایه‌ی [ZedSecure](https://github.com/CluvexStudio/ZedSecure) از CluvexStudio ساخته شده و هسته‌های [Aether](https://github.com/CluvexStudio/Aether)، Psiphon شیر و خورشید و [Geph](https://github.com/geph-official/geph5) را یکجا دارد. پروژه‌ی رسمی ZedSecure نیست و وابسته یا تأییدشده‌ی CluvexStudio، Cloudflare، Psiphon یا Geph نیست.
>
> **This repository is a fork / derivative work** based on [ZedSecure](https://github.com/CluvexStudio/ZedSecure) by CluvexStudio, integrating the [Aether](https://github.com/CluvexStudio/Aether) core, the Shir-o-Khorshid Psiphon fork and [Geph](https://github.com/geph-official/geph5). It is not the official ZedSecure project and is not affiliated with or endorsed by CluvexStudio, Cloudflare, Psiphon or Geph.

## آخرین نسخه — Latest release: 3.4.18

- دانلود از [Releases](https://github.com/aghamahan/Zed-Secure-Aether/releases/tag/v3.4.18-aether-rust): فایل `ZedSecure-Aether-3.4.18-arm64.apk` (فقط arm64-v8a، پکیج `com.zedsecure.vpn`، versionCode 69)
- حجم: 114,508,017 بایت — SHA-256: `000b0e6efded72e7cb223f2019a052f92d526cdf87a2626c79bc4c4e7f677d9f`
- گواهی امضا عین نسخه‌های قبلی است و روی نسخه‌ی قبلی بدون حذف داده نصب می‌شود. این APK محلی امضا شده؛ برای نصب روی اپ رسمی ZedSecure اول باید نسخه‌ی رسمی حذف شود.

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
- **kill-switch و fail-closed:** از لحظه‌ی قصد اتصال (قبل از planning) مسلح می‌شود؛ شکست در فاز Connecting و مرگ پروسه‌ی هر هسته (Aether/Psiphon/Geph) ترافیک را نگه می‌دارد، نه رهاسازی مستقیم. fail-open هنگام شکست TUN نگه‌دارنده بسته شد و حالت hold صریح با retry آمد. strict-route و بستن نشت IPv6 روشن است. در تنظیمات صریح نوشته شده kill-switch شامل IKEv2 ‏(VPN سیستمی) نمی‌شود.
- **سقف Psiphon ‏12/8:** ‏`ConnectionWorkerPoolSize=12` برای Psiphon اصلی و 8 برای helper دست‌دادن Aether، با `TunnelPoolSize=1`؛ helper اگر در 40 ثانیه تونل نسازد، Aether یک بار مستقیم launch می‌شود و fallback در لاگ صریح ثبت می‌شود.
- **بنر و دوبار استارت:** علت ریشه‌ای (جست‌وجوی ایالت آمریکا و ری‌استارت تونل) اصلاح شد؛ شمارنده‌ی خطا و health حین Connecting دیگر بنر الکی «اتصال ناموفق» نمی‌سازند و awaitReady گارد نسل session دارد.
- **NSC و cleartext:** ‏Network Security Config اضافه شد؛ `usesCleartextTraffic=false`، فقط trust-anchor سیستمی و استثنا فقط localhost/127.0.0.1. اشتراک `http://` در دیپ‌لینک رد می‌شود (فقط https) و WebView SSO فقط https با file/content access خاموش و mixed content ممنوع است.
- **backup و deep-link:** ‏`allowBackup=false` و هر پنج دامنه‌ی backup و device-transfer صریح exclude شدند تا توکن و کانفیگ و سکرت منتقل نشود. intent فایل `.zsx` باریک شد (application/octet-stream) و ایمپورت فقط با تأیید کاربر انجام می‌شود.
- **Private DNS:** هشدار مسدودکننده قبل از اتصال وقتی Private DNS دستی فعال است، به‌علاوه‌ی بلاک پورت 853 در روتینگ Xray؛ راهنمای داخل اپ می‌گوید Private DNS روی Automatic یا Off بماند.
- **تست نشت و ممیزی:** راهنمای تست نشت DNS/IPv6/WebRTC داخل اپ هست. **mobsfscan** روی سورس اجرا شد و یافته‌ی واقعی امنیتی صفر بود (همه‌ی موارد مثبت کاذب با سند) و سکرت هاردکد پیدا نشد. **Lint** کامل روی هر ریلیز اجرا می‌شود؛ خطاهای باقی‌مانده تقریباً همه ترجمه‌ی ناقص و NewApi قدیمی و منبع استفاده‌نشده‌اند و خطای امنیتی تازه‌ای نیست. تست Rust ‏(zedbrain) ‏19/19 پاس است و SBOM برای ریلیز ساخته می‌شود.

### سخت‌سازی حداکثری 3.3.9 — Maximum hardening (3.3.9)
- **رمزگذاری داده‌ی حساس:** پروفایل‌ها و سابسکریپشن‌ها (از جمله کلید WireGuard)، سکرت‌های محلی، رمز LAN، بریج Tor و تنظیمات AI با AES-256-GCM و کلید غیرقابل‌استخراج Android Keystore (درخواست StrongBox) رمز می‌شوند؛ مهاجرت داده‌ی قدیمی و fail-closed در خطای seal و فایل کانفیگ تحویل به سرویس رمز شده و بعد از خواندن حذف می‌شود. خروجی بکاپ دیگر رمز LAN و اعتبارنامه‌ی AI را ندارد.
- **LAN fail-closed:** احراز هویت LAN اجباری و رمز حداقل ۱۶ کاراکتر در رابط، تنظیمات و هر دو سازنده‌ی کانفیگ؛ رمز ضعیف یا خالی یعنی اشتراک LAN ساخته نمی‌شود و پیش‌فرض خاموش است. صادقانه: rate limiting پیاده نشد و bind هنوز `0.0.0.0` است.
- **بستن نشت IPv6:** TUN ‏sing-box همیشه آدرس IPv6 و strict_route اجباری دارد؛ TUN نگه‌دارنده‌ی kill switch و OpenConnect در full-tunnel همیشه آدرس IPv6 و روت `::/0` دارند. kill switch پیش‌فرض روشن است و خاموش‌کردنش تأیید صریح می‌خواهد.
- **سخت‌سازی اپ:** `FLAG_SECURE` روی صفحه‌ی اصلی و اسکن QR، فیلتر tapjacking، singleTask و taskAffinity خالی ضد StrandHogg، کلیپ‌بورد حساس با پاک‌شدن ۶۰ ثانیه‌ای و WebView ورود OpenConnect سفت‌شده. لاگ release فقط هشدار/خطای پاک‌سازی‌شده، پاک‌سازی LogBus گسترده‌تر (wg/ssh/socks و psk/passphrase) و zeroize در Rust برای mapهای env ایتر.
- **لینک‌های داخل اپ:** همه به همین مخزن (`aghamahan/Zed-Secure-Aether`) رفتند؛ تلگرام و CluvexStudio فورک اصلی از داخل اپ حذف شد و بررسی آپدیت از همین مخزن می‌خواند.
- **کانفیگ جدا برای هر برنامه:** هر برنامه‌ی انتخاب‌شده با کانفیگ و آی‌پی خودش و بقیه با کانفیگ فعال، روی sing-box با قانون `package_name` و DNS جدا برای هر خروجی و بدون هیچ خروجی direct؛ کانفیگ خراب یعنی وصل‌نشدن همان برنامه، نه نشت مستقیم. محدودیت صریح: فقط کانفیگ لینکی قابل‌اجرا در sing-box و کانفیگ sing-box؛ Aether/Psiphon/Geph/Tor/SSH/OpenConnect/IKEv2 انتخاب شوند کل اتصال با پیام روشن رد می‌شود (fail-closed).
- **F-Secure اضافه نشد:** نسخه‌ی 26.10.1340779 متن‌باز نیست (Hydra اختصاصی روی Pango با حساب پولی My F-Secure) و سندی برای residential بودن خروجی‌ها نیست؛ برچسب residential جعل نشد.
- **فرآیند:** `SECURITY.md` و `CHANGELOG_SECURITY.md` و گیت `tools/leak-test.sh` (هر پنج گیت PASS) و workflow امنیتی CI؛ CI هنوز در گیت‌هاب اجرا نشده، تست واحد Kotlin آفلاین اجرا نشد و SBOM تازه و cargo audit و Snyk انجام نشدند. mobsfscan ‏3.3.9: ‏۱۲ نتیجه با ۲ خطای StrandHogg مثبت کاذب و ۱۰ note غیرامنیتی؛ Lint ‏519 خطا و 638 هشدار تقریباً همه قدیمی و بدون خطای امنیتی تازه.

### هفت شکاف 3.4.0 تا بستن موارد باز 3.4.2 — 3.4.0 to 3.4.2
- **SPKI pinning:** برای مقصدهای ثابت خود اپ (`cloudflare-dns.com` و `api.cloudflareclient.com`) پین برگه+واسط+انقضا از گواهی واقعی؛ پین MASQUE داخل هسته‌ی Aether با `AETHER_TLS_VERIFY=1` اجباری ماند. صادقانه: endpoint انتخابی کاربر و چک آپدیت گیت‌هاب قابل پین نیستند و روی CA سیستم + cleartext خاموش تکیه دارند؛ پین‌های NSC فقط شبکه‌ی جاوا را می‌گیرند و پروسه‌ی native آن را نمی‌بیند.
- **uTLS صادقانه:** هسته‌ی Aether باینری آماده است و سورسش در درخت نیست، پس پروفایل Firefox واقعی داخل هسته ممکن نیست و جعل نشد. هسته از قبل GREASE و extension permutation و اثر انگشت Chrome دارد؛ fragmentation تصادفی HTTP/2 و ECH GREASE همیشه روشن شد و در UI صریح نوشته شد «uTLS کامل نیست». audit هر مسیر: WireGuard هیچ TLS ندارد، MASQUE و کنترل API با BoringSSL اثر انگشت Chrome دارند و fragment روی HTTP/3 پیش‌فرض اعمال نمی‌شود چون ClientHello داخل QUIC است.
- **Ephemeral Mode:** تاگل «حالت اضطراری (بدون نوشتن روی حافظه)» با تأیید صریح؛ تنظیمات حافظه‌ای و پوشه‌ی هسته‌ها در کش با wipe. محدودیت: نوشتن احتمالی هسته‌ی باینری بیرون از پوشه‌ی داده‌شده از سورس قابل اثبات نیست.
- **Root/Tamper:** چک su/Magisk/test-keys/debuggable، پین هش گواهی امضا و چک native در Rust؛ در حالت ناامن قابلیت حساس بسته می‌شود. Play Integrity برای sideload در دسترس نیست و ادعا نشد.
- **بکاپ همیشه رمزدار:** خروجی متن‌ساده حذف شد؛ AES-256-GCM با PBKDF2-HMAC-SHA256 ‏(210k دور) و رمز حداقل ۱۲ کاراکتر.
- **Auto-fallback پیش‌فرض و fail-closed:** زنجیره‌ی Aether→Psiphon→Geph پیش‌فرض روشن و در تنظیمات قابل تغییر؛ kill switch در سراسر زنجیره مسلح، شکست همه‌ی هسته‌ها یعنی ترافیک مسدود و هرگز direct، probe فقط از SOCKS محلی و نشانگر بصری «traffic blocked».
- **تصمیم‌های 3.4.2:** HTTP/QUIC CDN بدون احراز لایه‌ی بیرونی از پیش‌فرض حذف شد و فقط CDN احرازشده ماند؛ ECH پیش‌فرض خاموش؛ پروفایل تازه‌ی Aether پیش‌فرض `!IR`؛ `settings.gradle.kts` قابل‌حمل؛ گیت‌های CI (keystore در گیت نباشد، تست واحد با چک گزارش، cargo audit، Snyk با secret) آماده شدند ولی CI هنوز روی گیت‌هاب اجرا نشده است.
- **keystore:** با سند ثابت شد keystore هرگز در git history نبوده؛ چرخش کلید انجام نشد چون نصب روی قبلی و داده را می‌شکند و نشت ثابت نشده است.
- **SBOM و تست‌ها:** SBOM با 68 مؤلفه، تست Rust ‏19/19 پاس، گیت‌های نشت PASS و mobsfscan بدون یافته‌ی واقعی امنیتی.

### 3.4.3 و 3.4.4 — احراز پروکسی محلی و رفع OOM بیلد
- **احراز اجباری پروکسی محلی:** توکن تصادفی تازه در هر شروع تونل در همه‌ی حالت‌ها از جمله proxy-only؛ xray با `auth=password` و sing-box با `users` روی inbound محلی و تاگل خاموش‌کردن دیگر اثر ندارد. کنترل UID با حالت اپ‌های مجاز/مستثنا و تست واحد `LocalProxyAuthTest`. باقی‌مانده‌ی صریح: سوکت داخلی هسته‌های native که احراز SOCKS نمی‌پذیرند (Aether/Geph/Psiphon) برای اپ محلیِ پیداکننده‌ی پورت دست‌یافتنی می‌مانند؛ loopback-only و اعلام‌نشده‌اند ولی بسته ادعا نمی‌شوند.
- **مستندسازی محدودیت‌ها:** محدودیت NSC برای هسته‌های native، TLS record padding تنظیم‌نشده و cert compression و ALPS و trust-anchor و server-padding خاموش با دلیل صریح در `SECURITY.md` ثبت شد؛ بخش «ریسک باقی‌مانده‌ی کلید امضا» و تکمیل `tools/cores.txt` با پین دقیق همه‌ی هسته‌ها.
- **رفع OOM بیلد (3.4.4):** علت واقعی قفل heap ‏512MB در اسکریپت بیلد و fork daemon تک‌مصرفه بود؛ heap ‏2g در `gradle.properties` و اسکریپت دقیقاً هم‌مقدار شد، `kotlin.daemon.jvmargs=-Xmx2g` و parallel و caching روشن و daemon قدیمی قبل از بیلد متوقف شد. APK ‏3.4.3 ساخته نشد و APK قدیمی به اسم تازه جا زده نشد؛ 3.4.4 تازه ساخته شد و گیت‌های نشت PASS شدند. lintVital فقط این بیلد کنار گذاشته شد و پاس ادعا نمی‌شود.


### 3.4.11 — کانفیگ خالی Aether و قفل خروج صریح
- **پیش‌فرض بدون قفل خروج:** پروفایل تازه‌ی Aether با `EXIT_ANY` ساخته می‌شود و کانفیگ خالی مستقیم با خود هسته‌ی Aether وصل می‌شود.
- **قفل خروج با انتخاب صریح:** `!IR` و قفل کشور با انتخاب صریح کاربر در صفحه‌ی کانفیگ فعال می‌شوند و steering و اجرای سیاست خروج سر جایشان است.
- **مهاجرت یک‌باره‌ی پروفایل:** کانفیگ خالی ذخیره‌شده به پیش‌فرض بدون قفل برمی‌گردد؛ قفل کشورهای دیگر دست نمی‌خورد.
- **تست و امنیت:** تست واحد `AetherEmptyConfigTest` اضافه شد، گیت‌های نشت PASS شدند و TLS pinning اجباری Aether برقرار ماند.

### صادقانه ثابت‌نشده — Honest limits
- ادعای «نشت صفر مطلق» نمی‌کنیم؛ سند نهایی تست روی گوشی کاربر است. بعضی نشت‌های اندروید حتی با lockdown می‌مانند و هیچ VPNی همه را نمی‌بندد.
- اگر کاربر kill-switch را خاموش کرده باشد یا در حالت proxy-only باشد، رهاسازی عمدی است؛ IKEv2 خارج از kill-switch است.
- HTTP/QUIC CDN سایفون از پیش‌فرض حذف شدند چون احراز لایه‌ی بیرونی ندارند و به SSH داخلی تکیه می‌کنند. ECH پیش‌فرض خاموش ماند تا روی endpoint واقعی ثابت شود.
- Geph به شبکه و broker خودش وابسته است و سرعت رایگانش محدود است؛ اثرش بر گرما و باتری باید روی هر گوشی اندازه‌گیری شود.
- چرخش کلید امضا انجام نشد، چون با سند ثابت شد keystore هرگز در git history نبوده و چرخش نصب روی قبلی و داده‌ی کاربر را می‌شکند. CI هنوز روی گیت‌هاب اجرا نشده (توکن مجوز workflow ندارد) و تست واحد Kotlin و Snyk در CI پاس ادعا نمی‌شوند؛ اقدام مالک: توکن با مجوز workflow یا پوش دستی و افزودن `SNYK_TOKEN`. Baseline Profile اختصاصی ساخته نشد و جعل نشد.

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

<!-- zedsecure-aether-changelog:start -->
## ZedSecure-Aether fork — تغییرات و مقایسه نسخه‌ها

| نسخه | تغییر اصلی |
|---|---|
| 3.3.6 | Noir-only، R8/shrink، کش endpoint، TLS pinning اجباری، پاک‌سازی لاگ، رفع بنر الکی و دوبار استارت، helper fallback |
| 3.3.7 | Psiphon شیر و خورشید روی رسمی v2.0.44، CDN fronting، حذف نام‌های verify هاردکد، رد SkipCertVerify، سقف تلاش 12/8 |
| 3.3.8 | Geph 0.5.8 fallback جدا، NSC و cleartext خاموش، backup/device-transfer بسته، kill switch از قصد اتصال، هشدار Private DNS |
| 3.3.9 | رمزگذاری at-rest با Android Keystore، LAN fail-closed با احراز اجباری، FLAG_SECURE، کانفیگ جدا برای هر برنامه، لینک‌های داخل اپ به همین مخزن |
| 3.4.0 | SPKI pinning مقصدهای ثابت، Ephemeral Mode، Root/Tamper در native، بکاپ همیشه رمزدار، auto-fallback پیش‌فرض Aether→Psiphon→Geph، SBOM |
| 3.4.1 | audit استک TLS هر مسیر Aether، fragment همه مسیرها، GREASE sigalgs، fallback fail-closed سراسری با probe فقط SOCKS محلی و نشانگر بصری ترافیک مسدود |
| 3.4.2 | روشن‌سازی keystore (هرگز در مخزن نبوده)، حذف HTTP/QUIC CDN از پیش‌فرض، ECH خاموش، پروفایل تازه `!IR`، settings قابل‌حمل، CI سخت‌گیرانه و Snyk، UI صادق uTLS بدون ادعای Firefox |
| 3.4.3 | احراز اجباری پروکسی محلی با توکن تصادفی و کنترل UID، مستندسازی محدودیت NSC و ریسک باقی‌مانده‌ی کلید، تکمیل پین هسته‌ها (APK ساخته نشد: OOM بیلد) |
| 3.4.4 | رفع OOM بیلد Release و ساخت APK تازه، گیت‌های نشت PASS |
| 3.4.11 | کانفیگ خالی Aether با پیش‌فرض بدون قفل خروج و اتصال مستقیم، قفل `!IR` با انتخاب صریح، مهاجرت یک‌باره‌ی پروفایل، تست واحد تازه |

مبنای فورک: ZedSecure + Oblivion v8 + هسته Aether (MASQUE/WireGuard) + مغز Rust + Psiphon شیر و خورشید + Geph. امنیت اتصال و خود برنامه اولویت مطلق است؛ نشت صفر مطلق ادعا نمی‌شود و سند نهایی تست روی گوشی است.
<!-- zedsecure-aether-changelog:end -->

## مقایسه نسخه‌ها و تمام تغییرات فورک (تا 3.4.11)

| نسخه | تغییر اصلی نسبت به قبلی | حجم APK |
|---|---|---|
| 3.3.6 | R8/shrink، فقط Noir، کش endpoint | 103,592,648 |
| 3.3.7 | Psiphon شیر و خورشید روی v2.0.44، CDN fronting، امنیت فوق‌سفت | 103,649,228 |
| 3.3.8 | Geph 0.5.8، NSC و cleartext=false، kill switch از قصد اتصال | 113,342,690 |
| 3.3.9 | رمزگذاری Keystore، LAN احراز اجباری، FLAG_SECURE، کانفیگ جدا برای هر برنامه | 113,350,546 |
| 3.4.0 | پین SPKI، Ephemeral، root/tamper native، بکاپ رمزدار، auto-fallback پیش‌فرض | 113,360,562 |
| 3.4.1 | audit uTLS، fragment همه مسیرها، fallback fail-closed در کل زنجیره | 113,361,294 |
| 3.4.2 | keystore روشن، حذف HTTP/QUIC CDN از پیش‌فرض، ECH خاموش، `!IR` پیش‌فرض، UI صادق uTLS | 113,362,002 |
| 3.4.3 | احراز پروکسی محلی و کنترل UID، مستندسازی محدودیت‌ها و پین هسته‌ها | — (APK ساخته نشد) |
| 3.4.4 | رفع OOM بیلد و APK تازه | 114,493,129 |
| 3.4.11 | کانفیگ خالی Aether مستقیم، قفل خروج صریح، مهاجرت پروفایل | 114,495,857 |

### تمام تغییرات فورک از ابتدا
- مبنا ZedSecure + Oblivion v8؛ معماری هیبریدی Kotlin + مغز Rust.
- هسته Aether با MASQUE/WireGuard، TLS pinning اجباری، ECH اختیاری fail-closed، کش endpoint.
- Psiphon شیر و خورشید روی رسمی v2.0.44 با CDN fronting و سقف تلاش 12/8.
- Geph 0.5.8 fallback جدا و direct-only با سکرت sealed.
- Noir-only و R8/shrink؛ لینک‌های داخل اپ همه به همین ریپو.
- NSC و cleartext=false، backup بسته و خروجی رمزدار، deep-link باریک، Private DNS مسدودکننده.
- رمزگذاری داده حساس با Android Keystore، LAN احراز اجباری، FLAG_SECURE، لاگ پاک‌سازی‌شده.
- کانفیگ جدا برای هر برنامه با آی‌پی جدا و fail-closed.
- پین SPKI، حالت اضطراری Ephemeral، root/tamper، SBOM و گیت‌های نشت CI.
- 3.4.1: audit uTLS صریح و auto-fallback fail-closed در کل زنجیره با نشانگر بصری.
- 3.4.2: keystore هرگز در مخزن نبوده، حذف HTTP/QUIC CDN از پیش‌فرض، ECH خاموش، `!IR` پیش‌فرض و UI صادق uTLS.
- 3.4.3: احراز اجباری پروکسی محلی با توکن تصادفی، کنترل UID، مستندسازی محدودیت NSC و تکمیل پین هسته‌ها.
- 3.4.4: رفع OOM بیلد Release و ساخت APK تازه با گیت‌های نشت PASS.
- 3.4.11: کانفیگ خالی Aether با پیش‌فرض بدون قفل خروج مستقیم وصل می‌شود؛ `!IR` انتخاب صریح کاربر است و مهاجرت یک‌باره‌ی پروفایل اضافه شد.
- لنترن و F-Secure اضافه نشدند؛ دلیلشان در گزارش‌های ریلیز آمده است.
