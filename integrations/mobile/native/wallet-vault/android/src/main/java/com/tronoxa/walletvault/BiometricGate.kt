package com.tronoxa.walletvault

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

// This independent, per-use authorization key never wraps wallet material.
// Only an app PIN verification can provision it. A changed enrollment cannot
// recreate it on a routine PIN fallback. Re-enable in Settings to opt in again.
internal object BiometricGate {
    private const val PREFIX = "tronoxa.biometric.gate.v2."
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("tronoxa.bio.gate", Context.MODE_PRIVATE)
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun prepare(ctx: Context, id: String): Cipher? {
        if (Build.VERSION.SDK_INT < 24 || id.isEmpty() || prefs(ctx).getString("bound", null) != id) return null
        val key = store().getKey(PREFIX + id, null) as? SecretKey ?: return null
        return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    fun prove(cipher: Cipher): Boolean {
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return cipher.doFinal(challenge).size > challenge.size
    }

    fun bindAfterPin(ctx: Context, id: String) {
        if (Build.VERSION.SDK_INT < 24 || id.isEmpty()) return
        val settings = prefs(ctx)
        val old = settings.getString("bound", null)
        if (old == id) return
        val spec = KeyGenParameterSpec.Builder(PREFIX + id, KeyProperties.PURPOSE_ENCRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) {
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            spec.setUserAuthenticationValidityDurationSeconds(-1)
        }
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(spec.build())
            generateKey()
        }
        if (settings.edit().putString("bound", id).commit() && old != null && old.matches(Regex("[a-f0-9]{64}"))) {
            store().deleteEntry(PREFIX + old)
        }
    }
}
