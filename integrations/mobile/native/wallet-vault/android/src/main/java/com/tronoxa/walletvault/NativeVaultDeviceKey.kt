package com.tronoxa.walletvault

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.RandomAccessFile
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal object NativeVaultDeviceKey {
    private const val alias = "com.tronoxa.wallet.v3.wrap"
    private val domain = alias.toByteArray(Charsets.UTF_8)

    private fun wrappingKey(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        check(create)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            generateKey()
        }
    }

    @Synchronized
    fun <T> withKey(context: Context, create: Boolean, use: (File, ByteArray) -> T): T {
        vaultForeground.requireOpen(context)
        val dir = File(context.noBackupFilesDir, "WalletVaultV3")
        if (!dir.isDirectory) check(dir.mkdirs() || dir.isDirectory)
        return RandomAccessFile(File(dir, "device-key.lock"), "rw").use { lock ->
            lock.channel.lock().use {
                val file = AtomicFile(File(dir, "wrapped-key"))
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                val wrapped = try { file.readFully() } catch (missing: java.io.FileNotFoundException) {
                    check(create && !file.baseFile.exists() && !File(dir, "accounts.v3").exists())
                    val key = ByteArray(32).also(SecureRandom()::nextBytes)
                    val encrypted = try {
                        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey(true))
                        cipher.updateAAD(domain)
                        check(cipher.iv.size == 12)
                        cipher.iv + cipher.doFinal(key)
                    } finally { key.fill(0) }
                    val output = file.startWrite()
                    try {
                        output.write(encrypted)
                        file.finishWrite(output)
                    } catch (failure: Exception) {
                        file.failWrite(output)
                        throw failure
                    }
                    file.readFully()
                }
                check(wrapped.size == 12 + 32 + 16)
                cipher.init(Cipher.DECRYPT_MODE, wrappingKey(false), GCMParameterSpec(128, wrapped, 0, 12))
                cipher.updateAAD(domain)
                val raw = cipher.doFinal(wrapped, 12, wrapped.size - 12)
                try {
                    vaultForeground.requireOpen(context)
                    use(dir, raw)
                } finally { raw.fill(0) }
            }
        }
    }
}
