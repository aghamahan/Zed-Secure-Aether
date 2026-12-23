# گزارش ادغام ZedSecure + Oblivion/Aether

## خروجی

- APK: `ZedSecure-Aether-3.3.0-arm64.apk`
- اندازه: 251,152,513 بایت (240 مگابایت)
- SHA-256: `b2b132085ce66d8ca5c00a39f44c21266ac971b9a8276597ee7a2a2665a90a6a`
- پکیج: `com.zedsecure.vpn`، نسخه 3.3.0 (41)، minSdk 24، targetSdk 36، فقط arm64-v8a
- امضا: v2 و v3 تأیید شد (`apksigner verify`). کلید امضا محلی و تازه ساخته شده؛ اگر ZedSecure رسمی روی گوشی نصب است، به‌خاطر تفاوت امضا باید اول حذف شود.
- `allowBackup=false` از مانیفست اصلی حفظ شده و بیلد release است (debuggable نیست).

## مبنا: ZedSecure v3.3.0

همان کد و رابط کاربری ZedSecure v3.3.0 مبناست؛ طراحی جدید ساخته نشده و سیاه‌چاله‌ای در کار نیست. صفحه‌ها، پنج دیزاین، تب‌ها، سابسکریپشن، Vault، روتینگ، تنظیمات و هسته‌های قبلی (Xray، sing-box، Psiphon، Tor، DNS tunnel، MasterDNS، SSH، OpenConnect، IKEv2، SNI-spoof، ProxyChain و CrossChain) سر جایشان هستند. موجودی کامل در `~/workspace/vpn-merge-rust/INVENTORY_FA.md` است.

## افزوده از Oblivion v8 و هسته Aether

- خود هسته **Aether v2.5.0** (ریلیز رسمی CluvexStudio/Aether، فایل android-arm64، چک‌سام SHA-256 ریلیز بررسی شد) به‌عنوان هسته قابل انتخاب کنار بقیه اضافه شد: `libaether.so` به‌صورت پروسس جدا اجرا می‌شود، SOCKS5 محلی می‌دهد و از راه FrontCore به TUN اندروید وصل می‌شود؛ دقیقاً همان قرارداد Psiphon/Tor و همان مدل یکپارچه‌سازی Oblivion در اندروید.
- در منوی افزودن سرور (هر سه دیزاین اصلی، Glass و Noir) گزینه «WARP · Aether core» کنار WARP قبلی Xray آمد و ویرایش پروفایل هم دارد.
- تنظیمات پروفایل Aether: پروتکل MASQUE/WireGuard/WARP-in-WARP (gool)، حامل HTTP/3 یا HTTP/2، fragment روی HTTP/2، حالت اسکن endpoint (turbo/balanced/thorough/stealth/ironclad)، noize، نسخه IP، پروفایل عملکرد (کم = خنک‌ترین)، endpoint ثابت، پیرهای gool، quick-reconnect، قوانین route-block/route-direct، Zero Trust (تیم، توکن دسترسی، سرویس‌توکن، Gateway) و سطح لاگ.
- اتصال فقط بعد از probe واقعی ترافیک از SOCKS «وصل» اعلام می‌شود؛ بودجه probe بر اساس حالت اسکن است.
- Aether در CrossChain هم به‌عنوان outer و inner کار می‌کند (upstream از راه `AETHER_UPSTREAM`).
- از کد Dart/Kotlin و دارایی Oblivion کپی نشده؛ فقط هسته Aether گرفته و رابطش از نو نوشته شده، چون مجوز Oblivion تناقض داخلی دارد (LICENSE ریشه MIT، README می‌گوید CC BY-NC-SA 4.0).

## سهم Rust

- هسته Aether خودش Rust است (با quiche و boringtun).
- کتابخانه Rust تازه `rust/zedbrain` (libzedbrain.so) اعتبارسنجی پروفایل Aether و ساخت محیط `AETHER_*` را انجام می‌دهد و از راه JNI صدا زده می‌شود؛ ۴ تست خودکارش پاس شد. اگر لود نشود، مسیر Kotlin جایگزین است.
- رابط Compose و VpnService Kotlin مانده‌اند و هسته‌های Go/C (Xray، sing-box، Psiphon، Tor، hev و بقیه) جعل نشده‌اند که Rust شده باشند.
- برآورد سهم: Kotlin حدود ۳۰ تا ۴۰٪، Rust حدود ۲۰ تا ۳۵٪ (عمدتاً مسیر Aether)، Go حدود ۲۵ تا ۴۰٪، C/C++ حدود ۵ تا ۱۵٪، Dart صفر. این برآورد موجودی است، نه اندازه‌گیری باینری.

## مجوزها

- ZedSecure و Aether: AGPL-3.0 (Aether در NOTICE اضافه شد).
- quiche: BSD-2-Clause؛ boringtun: BSD-3-Clause؛ hev: MIT؛ Psiphon و sing-box: GPL-3.0.
- نام Aether علامت تجاری صاحبش است؛ استفاده از نام در رابط برای شناسایی هسته است و برند محصول نیست.
- استفاده از WARP و Zero Trust تابع شرایط Cloudflare است.

## کجا گیر کرده بود و چطور بسته شد

بیلد کامل در این محیط چند بار گیر کرد: شبکه Java از پروکسی رد نمی‌شد و وابستگی‌ها با اسکریپت پایتون در مخزن محلی جمع شدند؛ SDK 37 در دسترس نبود و compileSdk به 36 پایین آمد؛ پلتفرم android-36 نسخه ext19 بود و با نسخه پایه جایگزین شد؛ فایل‌های geo اصلی 404 دادند و geoip/geosite از Loyalsoldier/v2ray-rules-dat جایگزین شدند؛ سوکت localhost جاوا برای worker daemon ریست می‌شد و دو فایل Java دستی کامپایل شدند؛ حافظه 512 مگابایتی Gradle در dex merge کم آورد (OOM) و افزایش heap هم به‌خاطر همان مشکل سوکت ممکن نبود. در نهایت dex با d8 دستی ادغام و APK با zipalign و apksigner بسته و امضا شد. کد Kotlin هر دو ماژول shared و app کامل کامپایل شد.

## اصلاح نصب‌نشدن روی گوشی

نسخه اول روی POCO X6 Pro با خطای «برنامه نصب نشد» رد شد. علت: `resources.arsc` داخل APK با deflate فشرده شده بود و اندروید برای targetSdk 36 آن را رد می‌کند (`INSTALL_PARSE_FAILED_RESOURCES_ARSC_COMPRESSED`). همچنین ۱۲۱ ورودی اضافی از بازشدن AARها (پوشه‌های `commonMain/` و `unixMain/` و `zlibMain/` و مشابه) داخل APK مانده بود.

نسخه اصلاح‌شده: `ZedSecure-Aether-3.3.0-arm64-fixed.apk`

- اندازه: 251,758,929 بایت (حدود ۲۴۰ مگابایت)
- SHA-256: `05c5deb679aa60b95db439116fcaadec7cd8f9b7074946813160a6e6c5bbeeb2`
- `resources.arsc` بدون فشرده‌سازی (stored) و هم‌راستا شد؛ همه ۱۸ کتابخانه native هم stored و روی مرز 16KB هم‌راستا شدند (`zipalign -P 16`).
- ورودی‌های اضافی AAR حذف شدند؛ هیچ هسته یا قابلیتی حذف نشده است.
- با همان کلید محلی قبلی دوباره امضا شد؛ `apksigner verify` امضای v2 و v3 را تأیید کرد و `aapt2 dump badging` پکیج `com.zedsecure.vpn` نسخه 3.3.0 (41)، minSdk 24 و targetSdk 36 را نشان داد.
- نصب نسخه اصلاح‌شده روی گوشی هنوز تست نشده و تست نهایی با ماهان است. اگر ZedSecure رسمی نصب است، به‌خاطر تفاوت امضا باید اول حذف شود.

## محدودیت‌های صادقانه

- **روی گوشی تست نشده**؛ اولین تست واقعی با ماهان است. اتصال Aether و یک کانفیگ معمولی باید روی POCO X6 Pro بررسی شود.
- Minify/R8 خاموش است (در این محیط کامل نشد)؛ برای همین APK بزرگ است (240 مگابایت). بهینه‌سازی اندازه و R8 کار بعدی است.
- دیالوگ ورود کد ایمیلی Zero Trust در رابط نیست؛ مسیر stdin در کنترلر هست ولی صفحه ورود کد ساخته نشده. ورود با توکن و سرویس‌توکن از تنظیمات پروفایل ممکن است.
- گزینه ECH در پروفایل هست ولی در رابط نمایش داده نمی‌شود و متغیر محیطی‌اش ارسال نمی‌شود.
- حالت خنک جدا ساخته نشده؛ پروفایل عملکرد «کم» در Aether نزدیک‌ترین گزینه است و PowerPolicy خود ZedSecure سر جایش است.
- بازنویسی کامل مغز اپ به Rust انجام نشده؛ فقط بخش Aether و zedbrain راستی است و بقیه Kotlin مانده.

## اصلاح کرش هنگام ورود (fixed2)

نسخه fixed نصب شد ولی هنگام ورود فوراً کرش می‌کرد:
`NoClassDefFoundError: Lkotlin/jvm/internal/Intrinsics;` در `ZedSecureApp.attachBaseContext`.

علت: ادغام دستی dex در بیلد قبلی فقط dex کتابخانه‌های AAR و کد پروژه را آورده بود و dexهای jarهای ساده جا افتاده بودند. بررسی تعریف کلاس‌ها در سه dex نسخه fixed نشان داد هیچ کلاسی از `kotlin/*` و `kotlinx/coroutines` و `kotlinx/serialization` تعریف نشده بود؛ همچنین material-kolor و backdrop و jsch و zxing و go/Seq گمشده بودند (جمعاً ۷۹۴ نوع ارجاع‌شده غیرفریم‌ورکی بدون تعریف، عمدتاً همین‌ها و بخش‌هایی از bouncycastle و androidx.window).

اصلاح: بیلد واقعی Gradle (`:app:assembleRelease`) با heap دو گیگابایتی و هماهنگ‌کردن `org.gradle.jvmargs` با `GRADLE_OPTS` کامل شد؛ مشکل قبلی OOM در dex merge با حافظه ۵۱۲ مگابایتی بود. فقط تسک‌های lint و بررسی AAR ماژول shared کنار گذاشته شدند، چون چند POM در مخزن محلی نیست. خروجی Gradle دوباره بسته‌بندی شد تا `resources.arsc` و هر ۱۸ کتابخانه native بدون فشرده‌سازی (stored) و روی مرز 16KB هم‌راستا باشند و با همان کلید قبلی امضا شد.

خروجی جدید: `ZedSecure-Aether-3.3.0-arm64-fixed2.apk`

- اندازه: 255,913,824 بایت (حدود ۲۴۴ مگابایت)
- SHA-256: `72097528364095db98feb8eae049e0482a84244a680a1fe5a02991ea03f7bec8`
- چهار dex با مجموع ۳۷٬۳۸۲ کلاس تعریف‌شده یکتا (نسخه fixed: ‏۲۸٬۱۴۹ کلاس در سه dex).
- حضور تعریف این کلاس‌ها در dex نهایی با ابزار بررسی شد و همه حاضرند: `kotlin/jvm/internal/Intrinsics`، `kotlin/Unit`، `kotlin/collections/CollectionsKt`، `kotlinx/coroutines/CoroutineScope`، `kotlinx/coroutines/Dispatchers`، `kotlinx/serialization/json/Json`، `androidx/compose/runtime/Composer`، `androidx/compose/material3/MaterialTheme`، `androidx/activity/ComponentActivity`، `dev/cluvex/zedsecure/ZedSecureApp`، `com/materialkolor/PaletteStyle`، `com/kyant/backdrop/Backdrop`، `com/jcraft/jsch/JSch`، `com/google/zxing/MultiFormatReader` و `go/Seq`.
- ارجاع‌های بدون تعریف باقی‌مانده فقط ۸۶ نوع اختیاری‌اند: androidx.window extensions (توسط سازنده گوشی ارائه می‌شود)، com/sun و org/ietf و org/apache و org/newsclub (وابستگی اختیاری jsch)، org/xmlpull، org/slf4j و androidx/test.
- `apksigner verify`: امضای v2 و v3 تأیید شد؛ گواهی امضا دقیقاً همان کلید نسخه fixed است، پس روی همان نصب قبلی قابل ارتقاست.
- `zipalign -c -P 16` سالم؛ `aapt2 dump badging`: پکیج `com.zedsecure.vpn`، نسخه 3.3.0 (41)، minSdk 24، targetSdk 36؛ `allowBackup=false` و debuggable نیست.
- اجرای روی گوشی هنوز تست نشده و تست نهایی با ماهان است.

## مرحله بازنویسی مغز اپ به Rust (نسخه rust)

خروجی: `ZedSecure-Aether-3.3.0-arm64-rust.apk`

- اندازه: 256,127,015 بایت (حدود ۲۴۴ مگابایت)
- SHA-256: `3103be047b63048aaac86da249ac6defb250ead10ebb9046e49610650d3c467b`
- گواهی امضا دقیقاً همان کلید fixed2 است؛ روی نصب قبلی ماهان قابل ارتقاست و نیازی به حذف نیست.

### چه بخش‌هایی واقعاً به Rust منتقل شدند

کتابخانه `rust/zedbrain` از یک ماژول کوچک Aether به مغز منطقی اپ گسترش یافت
(`src/brain.rs`، حدود ۱۰۶۶ خط، به‌همراه پل JNI عمومی `brainCall`).
در اندروید این منطق‌ها از Rust اجرا می‌شوند و Kotlin فقط پوسته و fallback
دسکتاپ است:

- **انتخاب هسته و مسیر**: اولویت‌بندی نوع موتور پروفایل
  (CrossChain/Psiphon/Aether/DNS/MasterDNS/OpenConnect/IKEv2/Tor/SSH/
  SNI-spoof/sing-box/Xray) و تصمیم حالت ProxyOnly در StartPlanner.
- **پارس و طبقه‌بندی لینک و سابسکریپشن**: تشخیص لینک پشتیبانی‌شده
  (همه schemeهای پروتکل‌ها و sing-box، شامل فرم Hysteria1)، استخراج
  لینک‌های سابسکریپشن از متن مستقیم یا بدنه base64، percent-decode و
  base64-decode، تشخیص فایل WireGuard conf.
- **هویت و یکتاسازی سرور**: نرمال‌سازی لینک برای dedupe
  (`ServerIdentity.link`) شامل alias schemeها، حذف پارامترهای پیش‌فرض و
  remark، بازکردن userinfo ‏base64 در ss/socks/http و هویت vmess از JSON.
- **اعتبارسنجی قوانین روتینگ**: بررسی ورودی دامنه و IP، تشخیص
  geosite/geoip، آدرس و CIDR، و اعتبارسنجی پورت و بازه پورت.
- **سیاست DNS و تنظیمات**: پورت مؤثر پراکسی محلی و LAN با رد پورت‌های
  داخلی، DNS راه دور موتور (custom یا 8.8.8.8)، پرچم‌های روتینگ
  (bypass LAN/Iran و FakeDNS) و تجزیه متن قوانین سفارشی.
- **طبقه‌بندی خطای اتصال**: نگاشت متن خطای هسته‌ها به علت
  (Timeout/Certificate/Reality/Auth/DnsFailed و بقیه) با همان ترتیب قوانین قبلی.
- **محاسبه سربار MTU**: جدول سربار پروتکل/انتقال/TLS/IPv6.
- **وضعیت AutoSelect**: نگاشت فاز/سلامت/دلیل و انتخاب بهترین عضو.
- **قالب‌بندی آمار**: حجم ترافیک و مدت اتصال.
- **پروفایل Aether** (از مرحله قبل): اعتبارسنجی و ساخت محیط `AETHER_*`.

### تست‌ها و بررسی‌ها

- ۱۷ تست خودکار Rust پاس شد (۱۳ تست جدید مغز اپ + ۴ تست Aether)؛
  رفتارها با پیاده‌سازی قبلی Kotlin مقایسه و در تست‌ها قفل شدند.
- بیلد واقعی Gradle ‏(`:app:assembleRelease`) موفق شد؛ فقط تسک‌های lint و
  بررسی AAR ماژول shared به‌خاطر نبود چند POM در مخزن محلی کنار گذاشته شدند.
- خروجی دوباره بسته‌بندی شد: `resources.arsc` و هر ۱۸ کتابخانه native
  stored و روی مرز 16KB هم‌راستا؛ `zipalign -c -P 16` سالم.
- `apksigner verify`: امضای v2 و v3 تأیید شد و گواهی با fixed2 یکسان است.
- حضور کلاس‌ها در dex نهایی بررسی شد: `kotlin/jvm/internal/Intrinsics`،
  پل `RustBrainBridge` و `RustBrain`، ‏`kotlinx/coroutines/CoroutineScope`
  و `ZedSecureApp` حاضرند؛ نماد JNI ‏`brainCall` در `libzedbrain.so` هست.
- `aapt2`: پکیج `com.zedsecure.vpn`، نسخه 3.3.0 (41)، minSdk 24، targetSdk 36.

### چه بخش‌هایی هنوز Rust نیستند و چرا

- **رابط کاربری و VpnService ‏(Kotlin/Compose)**: پوسته اندروید است و
  انتقالش به Rust یعنی بازنویسی کل UI؛ در این مرحله دست نخورد تا قابلیت‌ها نشکنند.
- **ساخت کانفیگ JSON هسته‌ها** (`XrayJsonBuilder` و `SingBoxConvert` و
  بقیه سازنده‌ها) و **پارس کامل لینک به ServerConfig** هنوز Kotlin است؛
  این‌ها بزرگ‌ترین بخش منطقی باقی‌مانده‌اند و انتقال امن‌شان مرحله جدا می‌خواهد.
- **ذخیره‌سازی و مخزن پروفایل‌ها** (`ConfigRepository`) و تنظیمات DataStore
  Kotlin مانده‌اند؛ منطق تصمیم‌گیری‌شان (هویت، سابسکریپشن، سیاست) به Rust رفت.
- **هسته‌ها**: Xray و sing-box و Psiphon و DNSها Go و Tor و OpenConnect و
  hev سی‌اند؛ جعل نشده‌اند. Aether و zedbrain راستی‌اند.

پس ادعای «کامل Rust شد» نمی‌شود؛ مغز تصمیم‌گیری و منطق خالص اپ تا حد زیادی
به Rust منتقل و تست شد و باقی‌مانده دقیقاً بالا نوشته شده است.
نصب و اجرای روی گوشی با ماهان است.
