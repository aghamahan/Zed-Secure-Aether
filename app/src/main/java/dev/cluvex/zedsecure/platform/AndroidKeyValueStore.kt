package dev.cluvex.zedsecure.platform

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.core.SecretBox
import dev.cluvex.zedsecure.platform.KeyValueStore
import java.io.File
import java.io.FileOutputStream

class AndroidKeyValueStore(context: Context, private val prefsName: String) : KeyValueStore {
    // Ephemeral mode: values live in this in-memory map only and
    // are never written to prefs or files.
    private val memory = mutableMapOf<String, String>()
    private val memoryInts = mutableMapOf<String, Int>()
    private val memoryBools = mutableMapOf<String, Boolean>()
    private val ephemeral get() = dev.cluvex.zedsecure.core.EphemeralMode.enabled
    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    private val dir = File(app.filesDir, "kv/$prefsName")

    override fun getString(key: String): String? {
        if (ephemeral) return memory[key]
        val stored = fileOf(key).takeIf { it.isFile }?.let { file ->
            runCatching { file.readText() }
                .onFailure { Log.w(TAG, "could not read a stored value from its file", it) }
                .getOrNull()
        } ?: prefs.getString(key, null) ?: return null
        val plain = runCatching { SecretBox.open(stored, aad(key)) }
            .onFailure { Log.e(TAG, "sealed stored value could not be opened", it) }
            .getOrNull() ?: return null
        if (!SecretBox.isSealed(stored)) {
            // One-time migration of legacy plaintext. If sealing fails,
            // keep serving this read but never write plaintext again;
            // the next putString fails closed.
            runCatching { putString(key, plain) }
                .onFailure { Log.e(TAG, "legacy stored value migration failed", it) }
        }
        return plain
    }

    override fun putString(key: String, value: String?) {
        if (ephemeral) {
            if (value == null) memory.remove(key) else memory[key] = value
            return
        }
        if (value == null) {
            remove(key)
            return
        }
        // Fail closed: profiles, subscriptions and keys must never be
        // persisted as plaintext if Android Keystore is unavailable.
        val sealed = SecretBox.seal(value, aad(key))
        if (sealed.length > LARGE) {
            if (writeFile(key, sealed)) {
                if (prefs.contains(key)) prefs.edit().remove(key).apply()
                return
            }
            error("could not persist sealed value")
        }
        fileOf(key).takeIf { it.exists() }?.delete()
        check(prefs.edit().putString(key, sealed).commit()) { "could not persist sealed value" }
    }

    private fun aad(key: String): String = "kv:$prefsName:$key"

    override fun getInt(key: String, default: Int): Int =
        if (ephemeral) memoryInts[key] ?: default else prefs.getInt(key, default)
    override fun putInt(key: String, value: Int) {
        if (ephemeral) memoryInts[key] = value else prefs.edit().putInt(key, value).apply()
    }
    override fun getBoolean(key: String, default: Boolean): Boolean =
        if (ephemeral) memoryBools[key] ?: default else prefs.getBoolean(key, default)
    override fun putBoolean(key: String, value: Boolean) {
        if (ephemeral) memoryBools[key] = value else prefs.edit().putBoolean(key, value).apply()
    }

    override fun remove(key: String) {
        if (ephemeral) { memory.remove(key); memoryInts.remove(key); memoryBools.remove(key); return }
        fileOf(key).takeIf { it.exists() }?.delete()
        prefs.edit().remove(key).apply()
    }

    private fun writeFile(key: String, value: String): Boolean = runCatching {
        if (!dir.isDirectory) dir.mkdirs()
        val target = fileOf(key)
        val tmp = File(dir, "${target.name}.tmp")
        FileOutputStream(tmp).use { out ->
            out.write(value.encodeToByteArray())
            out.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            target.delete()
            if (!tmp.renameTo(target)) {
                tmp.delete()
                return@runCatching false
            }
        }
        true
    }.getOrElse {
        Log.w(TAG, "could not write a sealed value to a file", it)
        false
    }

    private fun fileOf(key: String) = File(dir, key.replace(Regex("[^A-Za-z0-9._-]"), "_") + ".val")

    private companion object {
        const val TAG = "AndroidKeyValueStore"

        const val LARGE = 16 * 1024
    }
}
