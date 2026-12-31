package dev.cluvex.zedsecure.data.update

import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.platform.httpGetViaSocks
import dev.cluvex.zedsecure.platform.httpJson
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

object PlayStore {
    const val PACKAGE = "com.zedsecure.vpn"

    const val MARKET_URL = "market://details?id=$PACKAGE"
    const val WEB_URL = "https://play.google.com/store/apps/details?id=$PACKAGE"

    fun listingUrl(lang: String): String = "$WEB_URL&hl=$lang"

    const val SIGNING_CERT_SHA256 = "4a54234609158a2cbb07b30f024751c236dbcf55242aed7b0fd1cd3a7d0d98ec"
}

enum class Distribution { PlayStore, GitHub }

object GitHubReleases {
    const val REPO = "aghamahan/Zed-Secure-Aether"

    const val PROJECT_URL = "https://github.com/$REPO"

    const val LATEST_URL = "$PROJECT_URL/releases/latest"

    const val LATEST_API = "https://api.github.com/repos/$REPO/releases/latest"
}

data class UpdateInfo(
    val versionName: String,
    val releaseNotes: String,
    val downloadUrl: String? = null,
    val assets: Map<String, String> = emptyMap(),
)

object UpdateChecker {
    private const val BROWSER_UA =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
            "Chrome/124.0.0.0 Safari/537.36"

    private val VERSION_ANCHOR = Regex("""\[\[\["([0-9][0-9A-Za-z._\- ]{0,31})"]],\[\[\[""")

    private const val NOTES_ANCHOR = "[null,[null,\""

    private const val NOTES_WINDOW = 8_000

    suspend fun fetchLatest(
        distribution: Distribution,
        abis: List<String>,
        socksPort: Int?,
        lang: String,
    ): UpdateInfo? = when (distribution) {
        Distribution.PlayStore -> fetchFromPlay(socksPort, lang)
        Distribution.GitHub -> fetchFromGitHub(abis, socksPort)
    }

    private suspend fun fetchFromGitHub(abis: List<String>, socksPort: Int?): UpdateInfo? = runCatching {
        val response = httpJson(
            method = "GET",
            url = GitHubReleases.LATEST_API,
            headers = mapOf(
                "Accept" to "application/vnd.github+json",
                "User-Agent" to AppInfo.userAgent,
                "X-GitHub-Api-Version" to "2022-11-28",
            ),
            body = null,
            connectTimeoutMs = 12_000,
            readTimeoutMs = 15_000,
            socksPort = socksPort,
        )
        if (response.code !in 200..299) return@runCatching null
        parseGitHubRelease(response.body, abis)
    }.getOrNull()

    private val releaseJson = Json { ignoreUnknownKeys = true; isLenient = true }

    fun parseGitHubRelease(body: String, abis: List<String>): UpdateInfo? {
        val root = releaseJson.parseToJsonElement(body) as? JsonObject ?: return null
        fun JsonObject.text(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val tag = root.text("tag_name") ?: return null
        // Rust-first (3.4.54, op m15_version_from_tag); null or
        // malformed brain reply falls back to the Kotlin regex.
        val version = rustBrainCall("m15_version_from_tag", tag)?.trim()
            ?.takeIf { it.matches(Regex("""\d+(?:\.\d+)+""")) && tag.contains(it) }
            ?: Regex("""\d+(?:\.\d+)+""").find(tag)?.value ?: return null
        val assets = (root["assets"] as? JsonArray).orEmpty().mapNotNull { element ->
            val asset = element as? JsonObject ?: return@mapNotNull null
            val name = asset.text("name") ?: return@mapNotNull null
            val url = asset.text("browser_download_url") ?: return@mapNotNull null
            name to url
        }.toMap()
        val candidates = if (abis.isEmpty()) emptyList() else {
            abis.map { "ZedSecure-Aether-$version-$it.apk" } +
                abis.map { "ZedSecure-$version-$it.apk" } +
                "ZedSecure-$version-universal.apk"
        }
        val kotlinApk = candidates.firstNotNullOfOrNull { assets[it] }
        // Rust-first (3.4.54, op m15_update_apk_asset); the reply
        // URL must be a candidate asset's URL with no higher
        // priority candidate present, else Kotlin decides. Asset
        // names/URLs are never logged.
        val apk = if (abis.any { it.isBlank() || it.any { c -> c == ',' || c == '\t' || c == '\n' || c == '\r' } }) {
            kotlinApk
        } else {
            val input = buildString {
                append("version=").append(version)
                append("\nabis=").append(abis.joinToString(","))
                assets.forEach { (name, url) ->
                    if (name.none { it == '\t' || it == '\n' || it == '\r' } &&
                        url.none { it == '\t' || it == '\n' || it == '\r' }
                    ) {
                        append("\nasset=").append(name).append('\t').append(url)
                    }
                }
            }
            val rustUrl = rustBrainCall("m15_update_apk_asset", input)
                ?.lineSequence()
                ?.firstOrNull { it.startsWith("downloadUrl=") }
                ?.substringAfter('=')
            when {
                rustUrl == null -> kotlinApk
                rustUrl.isEmpty() -> if (kotlinApk == null) null else kotlinApk
                rustUrl in assets.values && rustUrl == kotlinApk -> rustUrl
                else -> kotlinApk
            }
        }
        val kotlinNotes = releaseNotesFrom(root.text("body").orEmpty())
        val kotlinDownload = apk ?: root.text("html_url") ?: GitHubReleases.LATEST_URL
        // Rust-first (3.4.55, op extra12_update_parse, mode=github):
        // the public release JSON carries no secret. Null/malformed
        // wire, wire-unsafe ABIs, or any field disagreeing with the
        // Kotlin parse above (version, download URL, asset count,
        // notes) falls back to that Kotlin parse unchanged; the
        // assets map itself stays Kotlin-built either way.
        val rust = if (abis.any {
                it.isBlank() || it.any { c -> c == ',' || c == '\t' || c == '\n' || c == '\r' }
            }
        ) {
            null
        } else {
            rustBrainCall(
                "extra12_update_parse",
                "mode=github\nabis=${abis.joinToString(",")}\n---\n$body",
            )?.let { out ->
                val sep = out.indexOf("\n---\n")
                if (sep < 0) return@let null
                val head = out.substring(0, sep).split('\n')
                val notes = out.substring(sep + 5)
                val f = mutableMapOf<String, String>()
                for (line in head) {
                    val i = line.indexOf('=')
                    if (i <= 0 || f.put(line.substring(0, i), line.substring(i + 1)) != null) {
                        return@let null
                    }
                }
                if (f.keys != setOf("version", "downloadUrl", "assets", "updateAvailable") ||
                    f["version"] != version ||
                    f["downloadUrl"] != kotlinDownload ||
                    f["assets"]?.toIntOrNull() != assets.size ||
                    f["updateAvailable"] != "0" ||
                    notes != kotlinNotes
                ) {
                    null
                } else {
                    Triple(f.getValue("version"), notes, f.getValue("downloadUrl"))
                }
            }
        }
        return UpdateInfo(
            versionName = rust?.first ?: version,
            releaseNotes = rust?.second ?: kotlinNotes,
            downloadUrl = rust?.third ?: kotlinDownload,
            assets = assets,
        )
    }

    fun releaseNotesFrom(markdown: String): String {
        // Rust-first (3.4.54, op m15_release_notes); null brain, or
        // notes returned for a body with no What's-new section,
        // falls back to the Kotlin extraction below.
        rustBrainCall("m15_release_notes", markdown)?.let { notes ->
            if (markdown.contains(WHATS_NEW) || notes.isEmpty()) return notes
        }
        val start = markdown.indexOf(WHATS_NEW)
        if (start < 0) return ""
        val section = markdown.substring(start + WHATS_NEW.length).substringBefore("\n<sub>").substringBefore("\n### ")
        return section.lines()
            .map { line ->
                line.trim()
                    .replace(Regex("""\[([^\]]+)]\([^)]*\)"""), "$1")
                    .replace("**", "")
                    .replace("`", "")
                    .replace(Regex("<[^>]*>"), "")
                    .let { if (it.startsWith("- ") || it.startsWith("* ")) "• " + it.substring(2) else it }
            }
            .joinToString("\n")
            .replace(Regex("\n{3,}"), "\n\n")
            .trim()
    }

    private const val WHATS_NEW = "### What's new"

    private suspend fun fetchFromPlay(socksPort: Int?, lang: String): UpdateInfo? = runCatching {
        val html = httpGetViaSocks(
            url = PlayStore.listingUrl(lang),
            socksPort = socksPort,
            userAgent = BROWSER_UA,
            connectTimeoutMs = 12_000,
            readTimeoutMs = 15_000,
        )
        parse(html)
    }.getOrNull()

    internal fun parse(html: String): UpdateInfo? {
        val version = VERSION_ANCHOR.find(html)
        val kotlin = version?.let {
            val name = it.groupValues[1].trim()
            if (name.isBlank()) {
                null
            } else {
                val from = it.range.last + 1
                val window = html.substring(from, minOf(from + NOTES_WINDOW, html.length))
                val notesAt = window.indexOf(NOTES_ANCHOR)
                val notes = if (notesAt < 0) "" else {
                    htmlToPlainText(readJsString(window, notesAt + NOTES_ANCHOR.length))
                }
                UpdateInfo(versionName = name, releaseNotes = notes)
            }
        }
        // Rust-first (3.4.55, op m15_play_listing_parse): version
        // anchor plus notes in the following window; the public
        // listing HTML carries no secret. releaseNotes is the
        // tail field and may contain newlines. Null brain, a
        // malformed reply, or a version/notes pair disagreeing
        // with the Kotlin parse falls back to Kotlin (including
        // its null when no version anchor matched).
        val out = rustBrainCall("m15_play_listing_parse", html) ?: return kotlin
        val marker = "\nreleaseNotes="
        val at = out.indexOf(marker)
        if (at < 0 || !out.startsWith("versionName=")) return kotlin
        val rustName = out.substring("versionName=".length, at)
        val rustNotes = out.substring(at + marker.length)
        return if (kotlin != null && rustName == kotlin.versionName &&
            rustNotes == kotlin.releaseNotes
        ) {
            UpdateInfo(versionName = rustName, releaseNotes = rustNotes)
        } else {
            kotlin
        }
    }

    // Rust-first (3.4.36, op m15_compare_versions). Null brain
    // returns 0: no update is offered on an unproven comparison.
    fun compareVersions(a: String, b: String): Int =
        rustBrainCall("m15_compare_versions", "a=$a\nb=$b")?.toIntOrNull() ?: 0

    private fun readJsString(s: String, start: Int): String {
        val out = StringBuilder()
        var i = start
        while (i < s.length) {
            val c = s[i]
            if (c == '"') break
            if (c != '\\' || i + 1 >= s.length) {
                out.append(c)
                i++
                continue
            }
            when (val esc = s[i + 1]) {
                'u' -> {
                    val code = if (i + 6 <= s.length) s.substring(i + 2, i + 6).toIntOrNull(16) else null
                    if (code != null) {
                        out.append(code.toChar())
                        i += 6
                    } else {
                        out.append(esc)
                        i += 2
                    }
                }
                'n' -> { out.append('\n'); i += 2 }
                't' -> { out.append('\t'); i += 2 }
                'r' -> i += 2
                else -> { out.append(esc); i += 2 }
            }
        }
        return out.toString()
    }

    private fun htmlToPlainText(raw: String): String = raw
        .replace(Regex("(?i)<br\\s*/?>"), "\n")
        .replace(Regex("(?i)</(p|div|li)>"), "\n")
        .replace(Regex("(?i)<li[^>]*>"), "• ")
        .replace(Regex("<[^>]*>"), "")
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
        .replace(Regex("[ \t]+\n"), "\n")
        .replace(Regex("\n{3,}"), "\n\n")
        .trim()
}

object NudgePolicy {
    const val UPDATE_CHECK_INTERVAL_MS = 12L * 60 * 60 * 1000

    const val UPDATE_DISMISS_SNOOZE_MS = 24L * 60 * 60 * 1000

    const val RATE_INTERVAL_MS = 24L * 60 * 60 * 1000

    const val RATE_MIN_CONNECTIONS = 5
}
