package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class LogSource { Xray, SingBox, Tor, Psiphon, Geph, DnsTunnel, MasterDns, Ssh, OpenConnect, Ikev2, SniSpoof, Tun, App }

data class LogEntry(val time: Long, val source: LogSource, val level: Char, val text: String)

object LogBus {
    // 1,000 lines is plenty for diagnosis; 3,000 made every append copy
    // a 3k list and every log-panel filter scan 3k rows on the main
    // thread, which showed up as UI lag while a core was chatty.
    private const val CAPACITY = 1_000

    private const val SLACK = 128

    private val _entries = MutableStateFlow<List<LogEntry>>(emptyList())
    val entries: StateFlow<List<LogEntry>> = _entries.asStateFlow()

    var source: ((active: Boolean) -> Unit)? = null

    private var watchers = 0

    private val _ownTags = MutableStateFlow<Set<String>>(emptySet())
    val ownTags: StateFlow<Set<String>> = _ownTags.asStateFlow()

    private val ansi = Regex("\u001B\\[[0-9;]*[A-Za-z]")

    private val legacy = Regex("^([VDIWEF])/([^:\\s]+):?\\s?(.*)$", RegexOption.DOT_MATCHES_ALL)

    fun noteOwnTag(tag: String) {
        if (tag !in _ownTags.value) _ownTags.update { it + tag }
    }

    // 3.4.37: tags repeat on every log line; cache the Rust decision
    // per tag (bounded) so the hot log path crosses JNI once per tag,
    // not once per line. Scrub (log_clean) still runs per line.
    private val sourceCache = HashMap<String, LogSource>()

    fun sourceOfTag(tag: String): LogSource {
        synchronized(sourceCache) { sourceCache[tag]?.let { return it } }
        // Rust brain first (brain.rs log_source_of_tag); the tag
        // rides base64 so it survives the bridge exactly. Any
        // malformed wire falls through to the Kotlin body below.
        val resolved = rustBrainCall("log_source_of_tag", wireEncode(tag))
            ?.let { name -> runCatching { LogSource.valueOf(name) }.getOrNull() }
            ?: sourceOfTagFallback(tag)
        synchronized(sourceCache) {
            if (sourceCache.size >= 128) sourceCache.clear()
            sourceCache[tag] = resolved
        }
        return resolved
    }

    private fun sourceOfTagFallback(tag: String): LogSource = when (tag) {
        "XrayController", "FrontCore", "CoreProbe", "CoreCrash", "GoLog", "xray", "Auto-select" -> LogSource.Xray
        "sing-box", "SingBoxEngine" -> LogSource.SingBox
        "Tor", "TorController" -> LogSource.Tor
        "Psiphon" -> LogSource.Psiphon
        "Geph" -> LogSource.Geph
        "DnsTunnel", "zeddns", "DesktopDns" -> LogSource.DnsTunnel
        "MasterDns", "MasterDnsController" -> LogSource.MasterDns
        "Ssh", "SSH" -> LogSource.Ssh
        "OpenConnect" -> LogSource.OpenConnect
        "Ikev2Controller", "Ikev2EventReceiver", "IKEv2" -> LogSource.Ikev2
        "SniSpoof" -> LogSource.SniSpoof
        "HevTunCore", "ZepTunCore", "tun" -> LogSource.Tun
        else -> LogSource.App
    }

    fun log(source: LogSource, level: Char, text: String, time: Long = currentTimeMillis()) {
        add(listOf(LogEntry(time, source, level, clean(text))))
    }

    fun append(line: String) {
        val m = legacy.find(line.trim())
        if (m == null) {
            log(LogSource.App, 'I', line)
            return
        }
        val (level, tag, rest) = m.destructured
        log(sourceOfTag(tag.trimEnd(':')), level.first(), rest.ifBlank { line })
    }

    fun add(newEntries: List<LogEntry>) {
        if (newEntries.isEmpty()) return
        // Defense in depth: clean here too, not only at call sites.
        val cleaned = newEntries.map { it.copy(text = clean(it.text)) }
        _entries.update { prev ->
            val incoming = cleaned.sortedBy { it.time }
            val merged = if (prev.isEmpty() || incoming.first().time >= prev.last().time) {
                prev + incoming
            } else {
                merge(prev, incoming)
            }
            if (merged.size > CAPACITY + SLACK) merged.subList(merged.size - CAPACITY, merged.size) else merged
        }
    }

    private fun merge(a: List<LogEntry>, b: List<LogEntry>): List<LogEntry> {
        val out = ArrayList<LogEntry>(a.size + b.size)
        var i = 0
        var j = 0
        while (i < a.size || j < b.size) {
            when {
                j >= b.size -> out += a[i++]
                i >= a.size -> out += b[j++]
                b[j].time < a[i].time -> out += b[j++]
                else -> out += a[i++]
            }
        }
        return out
    }

    // Key names may carry a prefix (AETHER_ACCESS_TOKEN=) or be
    // quoted JSON keys ("access_token":"..."). The key name stays
    // for diagnosis, the value does not.
    private val secretPair = Regex(
        "(?i)([A-Za-z0-9_-]*(?:access[_-]?token|client[_-]?secret|service[_-]?token|password|passwd|passphrase|private[_-]?key|secret[_-]?key|pre[_-]?shared[_-]?key|psk|authorization|api[_-]?key|secret|token|cookie|session[_-]?id)[A-Za-z0-9_-]*)(\\s*[\"']?\\s*[:=]\\s*[\"']?)(\\S+)",
    )

    private val secretSpacePair = Regex(
        "(?i)\\b(password|passwd|authorization|api[_-]?key)\\b(\\s+)(\\S+)",
    )

    private val shareLink = Regex(
        "(?i)\\b(vless|vmess|trojan|ss|hysteria2?|tuic|masque|zedlink|wg|awg|wireguard|ssh|socks5?|https?)://[^\\s@]+@\\S+|\\b(vless|vmess|trojan|ss|hysteria2?|tuic|masque|zedlink|wg|awg|wireguard)://\\S+",
    )

    // Psiphon notices are JSON with escaped slashes (https:\/\/...),
    // so the plain "://" check missed them and the Homepage secret
    // survived. Match both spellings.
    private val urlQuery = Regex("(?i)\\b(https?:(?:\\\\?/){2}[^\\s\"]+?)\\?[^\\s\"]*")

    // The Psiphon Homepage URL carries its secret in the path/query;
    // redact the whole URL, not just the query.
    private val homepageUrl = Regex("(?i)https?:(?:\\\\?/){2}[^\\s\"]+")

    private val uuid = Regex(
        "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b",
    )

    private val ipv4 = Regex("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b")

    private val bearer = Regex("(?i)\\b(Bearer)\\s+\\S+")

    // Full and compressed IPv6. Times (12:34:56) and MAC addresses
    // have too few groups / no "::" and are left alone.
    private val ipv6 = Regex(
        "(?i)\\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4})*::[0-9a-f]{0,4}(?::[0-9a-f]{0,4})*\\b" +
            "|\\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\\b",
    )

    private val deviceId = Regex(
        "(?i)\\b(device[_-]?id|device[_-]?identifier|android[_-]?id|aid|imei|meid|mac|ssid)\\b(\\s*[:=]\\s*|\\s+)(\\S+)",
    )

    /**
     * Strip ANSI and redact secrets before a line is stored or shown:
     * core output is raw, and a token or key a core prints must not sit
     * in the in-app log the user may share for support. The keyword
     * pre-check keeps the regexes off the hot path for ordinary lines.
     */
    fun clean(text: String): String {
        // Rust brain first (brain.rs log_clean); the text rides
        // base64 both ways so NUL / non-BMP log lines survive the
        // bridge exactly. An unpaired surrogate cannot ride UTF-8,
        // so it keeps the Kotlin body, as does any malformed wire.
        if (!hasUnpairedSurrogate(text)) {
            rustBrainCall("log_clean", wireEncode(text))?.let { wire ->
                wireDecode(wire)?.let { return it }
            }
        }
        return cleanFallback(text)
    }

    private fun cleanFallback(text: String): String {
        var out = ansi.replace(text, "").trimEnd()
        val lower = out.lowercase()
        // Bearer first: otherwise the pair regex eats the word
        // "Bearer" as the authorization value and leaves the token.
        if ("bearer" in lower) out = bearer.replace(out) { m -> "${m.groupValues[1]} •••" }
        if ("token" in lower || "secret" in lower || "password" in lower || "passwd" in lower ||
            "private" in lower || "authorization" in lower || "api" in lower ||
            "cookie" in lower || "session" in lower || "psk" in lower || "passphrase" in lower || "shared" in lower
        ) {
            out = secretPair.replace(out) { m -> "${m.groupValues[1]}${m.groupValues[2]}•••" }
            out = secretSpacePair.replace(out) { m -> "${m.groupValues[1]}${m.groupValues[2]}•••" }
        }
        if ("homepage" in lower) {
            // Any URL on a Homepage line is the secret-bearing one.
            out = homepageUrl.replace(out, "https://•••")
        }
        if ("://" in out || ":\\/\\/" in out) {
            out = shareLink.replace(out) { m -> "${m.groupValues[1].ifEmpty { m.groupValues[2] }}://•••" }
            // Homepage/diagnostic URLs carry secrets in the query.
            if ("?" in out) out = urlQuery.replace(out) { m -> "${m.groupValues[1]}?•••" }
        }
        if ("-" in out) out = uuid.replace(out, "•••")
        if (":" in out) {
            out = ipv6.replace(out) { m ->
                val v = m.value.lowercase()
                if (v == "::1" || v.startsWith("fe80:") || v.startsWith("fc") || v.startsWith("fd")) m.value else "•••"
            }
        }
        if ("device" in lower || "android" in lower || "aid" in lower || "imei" in lower || "meid" in lower || "mac" in lower || "ssid" in lower) {
            out = deviceId.replace(out) { m -> "${m.groupValues[1]}${m.groupValues[2]}•••" }
        }
        if ("." in out) {
            // Public IPs identify the user/exit; loopback and RFC1918
            // stay for local diagnosis.
            out = ipv4.replace(out) { m ->
                val a = m.groupValues[1].toInt()
                val b = m.groupValues[2].toInt()
                val local = a == 127 || a == 10 || (a == 192 && b == 168) ||
                    (a == 172 && b in 16..31) || a == 0
                if (local) m.value else "•••"
            }
        }
        return out
    }

    fun levelIn(text: String, fallback: Char = 'I'): Char {
        // Rust brain first (brain.rs log_level_in); the fallback
        // Char rides as its code, the text as base64, and the
        // result comes back as a Char code.
        rustBrainCall("log_level_in", "${fallback.code}\n${wireEncode(text)}")
            ?.toIntOrNull()
            ?.takeIf { it in 0..65535 }
            ?.let { return Char(it) }
        return levelInFallback(text, fallback)
    }

    private fun levelInFallback(text: String, fallback: Char = 'I'): Char {
        val t = text.uppercase()
        return when {
            "[ERROR]" in t || "[ERR]" in t || "ERROR[" in t || " ERROR " in t || "FATAL" in t || "PANIC" in t -> 'E'
            "[WARNING]" in t || "[WARN]" in t || "WARN[" in t || " WARN " in t -> 'W'
            "[DEBUG]" in t || "DEBUG[" in t || " DEBUG " in t -> 'D'
            else -> fallback
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun wireEncode(value: String): String =
        Base64.encode(value.encodeToByteArray())

    @OptIn(ExperimentalEncodingApi::class)
    private fun wireDecode(value: String): String? = try {
        Base64.decode(value).decodeToString()
    } catch (e: Exception) {
        null
    }

    private fun hasUnpairedSurrogate(text: String): Boolean {
        var i = 0
        while (i < text.length) {
            val c = text[i]
            when {
                c.isHighSurrogate() -> {
                    if (i + 1 >= text.length || !text[i + 1].isLowSurrogate()) return true
                    i += 2
                }
                c.isLowSurrogate() -> return true
                else -> i++
            }
        }
        return false
    }

    // Rust-first (3.4.36, op log_watchers): Rust decides the next
    // count and the source notification; Kotlin only applies it.
    // Null brain keeps the previous count and does not notify.
    private fun watcherEvent(event: String) {
        val out = rustBrainCall("log_watchers", "event=$event\nwatchers=$watchers") ?: return
        var next: Int? = null
        var notify = ""
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0) continue
            when (line.substring(0, i)) {
                "watchers" -> next = line.substring(i + 1).toIntOrNull()
                "notify" -> notify = line.substring(i + 1)
            }
        }
        watchers = next ?: return
        when (notify) {
            "active" -> source?.invoke(true)
            "inactive" -> source?.invoke(false)
        }
    }

    fun attach() = watcherEvent("attach")

    fun detach() = watcherEvent("detach")

    fun clear() {
        _entries.value = emptyList()
    }

    fun render(entry: LogEntry): String = "${clock(entry.time)} ${entry.level}/${entry.source.name}: ${entry.text}"

    fun clock(time: Long): String {
        val local = time + java.util.TimeZone.getDefault().getOffset(time)
        val day = ((local % 86_400_000L) + 86_400_000L) % 86_400_000L
        val h = day / 3_600_000L
        val m = day / 60_000L % 60
        val s = day / 1_000L % 60
        val ms = day % 1_000L
        return "${pad(h)}:${pad(m)}:${pad(s)}.${ms.toString().padStart(3, '0')}"
    }

    private fun pad(v: Long): String = v.toString().padStart(2, '0')

    fun snapshot(): String = _entries.value.joinToString("\n") { render(it) }

    // Rust-first (3.4.36, op log_recent_plan) decides the window;
    // negative count keeps the old takeLast IllegalArgumentException.
    fun recent(count: Int): List<String> {
        require(count >= 0) { "Requested element count $count is less than zero." }
        val entries = _entries.value
        val out = rustBrainCall("log_recent_plan", "size=${entries.size}\ncount=$count")
            ?: return emptyList()
        var start = entries.size
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i > 0 && line.substring(0, i) == "startIndex") {
                start = line.substring(i + 1).toIntOrNull() ?: entries.size
            }
        }
        return entries.subList(start.coerceIn(0, entries.size), entries.size).map { render(it) }
    }
}
