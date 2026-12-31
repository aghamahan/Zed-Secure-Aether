package dev.cluvex.zedsecure.crypto

import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.rustBrainCall

data class ZsxMetadata(
    val passwordProtected: Boolean,
    val nameEn: String,
    val nameFa: String,
    val note: String,
    val createdAt: Long,
    val expiresAt: Long?,
) {
    val isExpired: Boolean
        get() = expiresAt != null && currentTimeMillis() > expiresAt
}

data class ZsxSealRequest(
    val configPayload: String,
    val nameEn: String,
    val nameFa: String,
    val note: String,
    val expiresAt: Long?,
    val password: String?,
)

sealed class ZsxException(message: String) : Exception(message)
class ZsxVersionException : ZsxException("Unsupported .zsx version")
class ZsxTamperException : ZsxException("File is corrupt or has been tampered with")
class ZsxWrongPasswordException : ZsxException("Incorrect password")
class ZsxExpiredException : ZsxException("This locked config has expired")
class ZsxPasswordRequiredException : ZsxException("A password is required")
class ZsxLegacyException : ZsxException("This locked config was made by an older version of ZedSecure")

fun zsxFileName(name: String): String {
    // Rust-first (3.4.54, op extra12b_zsx_file_name); non-ASCII
    // whitespace trims differently in Rust, so it stays in Kotlin.
    if (name.none { it.isWhitespace() && it.code > 127 }) {
        val out = rustBrainCall("extra12b_zsx_file_name", name)
        if (out != null && out.length in 5..52 && out.endsWith(".zsx") &&
            out.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it in "._-" }
        ) return out
    }
    val base = name.trim().ifBlank { "config" }
        .replace(Regex("[^A-Za-z0-9._-]"), "_")
        .take(48)
    return if (base.endsWith(".zsx")) base else "$base.zsx"
}
