package com.tronoxa.walletvault

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/** Interoperates with the existing Expo SecureStore PIN and persisted attempts. */
internal object NativePinVerification {
    private const val pin = "tronoxa.security.pin.v1"
    private const val attempts = "tronoxa.security.pin-attempts.v1"
    private const val bio = "tronoxa.security.biometrics.v1"
    data class Lock(val failed: Int, val until: Long)
    data class Policy(val digits: Int, val biometric: Boolean, val lock: Lock, val binding: String = "")
    data class Result(val ok: Boolean, val lock: Lock)

    private fun read(context: Context, id: String): String? {
        val bytes = NativeVaultBootstrap.protected(context, id) ?: return null
        return try { String(bytes, Charsets.UTF_8) } finally { bytes.fill(0) }
    }

    private fun readLock(context: Context): Lock {
        val raw = read(context, attempts) ?: return Lock(0, 0)
        val state = JSONObject(raw)
        return Lock(state.getInt("failed").coerceAtLeast(0), state.getLong("lockedUntil").coerceAtLeast(0L))
    }
    fun policy(context: Context): Policy {
        val record = JSONObject(read(context, pin) ?: throw ImportFailure(7))
        val enabled = read(context, bio) == "true"
        val binding = if (enabled) runCatching {
            val generation = read(context, "tronoxa.security.bio-generation.v2") ?: "legacy"
            val label = record.getString("salt") + ":" + generation
            MessageDigest.getInstance("SHA-256").digest(label.toByteArray()).joinToString("") {
                (it.toInt() and 255).toString(16).padStart(2, '0')
            }
        }.getOrDefault("") else ""
        return Policy(if (record.optInt("pinLength") == 6) 6 else 4, enabled, readLock(context), binding)
    }

    internal fun delayFor(failed: Int): Long = when {
        failed <= 0 -> 0
        failed == 5 -> 60_000
        failed == 10 -> 300_000
        failed == 15 -> 1_800_000
        failed >= 20 && failed % 5 == 0 -> 10_800_000
        else -> 2_000
    }

    @Synchronized fun reset(context: Context) {
        val prefs = context.getSharedPreferences("SecureStore", Context.MODE_PRIVATE)
        check(prefs.edit().remove("key_v1-$attempts").remove(attempts).commit())
    }

    private fun save(context: Context, lock: Lock) {
        val alias = "AES/GCM/NoPadding:key_v1:keystoreUnauthenticated"
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = ks.getKey(alias, null) as? SecretKey ?: KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build()); generateKey()
        }
        val payload = JSONObject().put("failed", lock.failed).put("lockedUntil", lock.until).toString().toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val row = JSONObject().put("scheme","aes").put("keystoreAlias","key_v1").put("usesKeystoreSuffix", true)
            .put("requireAuthentication",false).put("tlen",128).put("iv",Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .put("ct",Base64.encodeToString(cipher.doFinal(payload), Base64.NO_WRAP))
        val prefs = context.getSharedPreferences("SecureStore", Context.MODE_PRIVATE)
        check(prefs.edit().putString("key_v1-$attempts", row.toString()).remove(attempts).commit())
    }

    @Synchronized fun verify(context: Context, input: CharArray): Result {
        val state = readLock(context)
        if (state.until > System.currentTimeMillis()) return Result(false, state)
        val record = JSONObject(read(context, pin) ?: throw ImportFailure(7))
        val length = if (record.optInt("pinLength") == 6) 6 else 4
        if (input.size != length || input.any { it !in '0'..'9' }) return Result(false, state)
        val salt = Base64.decode(record.getString("salt"), Base64.DEFAULT)
        val expected = Base64.decode(record.getString("hash"), Base64.DEFAULT)
        check(expected.size == 32 && salt.size >= 8)
        val iterations = record.optInt("iterations", 2000)
        require(iterations in 1..10_000_000)
        val spec = PBEKeySpec(input, salt, iterations, 256)
        val verified = try {
            val candidate = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            try { MessageDigest.isEqual(expected, candidate) } finally { candidate.fill(0) }
        } finally { spec.clearPassword(); expected.fill(0); salt.fill(0) }
        if (verified) { reset(context); return Result(true, Lock(0, 0)) }
        val nextCount = Math.addExact(state.failed, 1)
        val next = Lock(nextCount, System.currentTimeMillis() + delayFor(nextCount))
        save(context, next)
        return Result(false, next)
    }
}
