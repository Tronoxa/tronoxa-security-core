package com.tronoxa.walletvault

import android.content.Context
import android.content.pm.PackageManager
import java.io.Closeable
import java.util.Locale

/** Constructed only by JNI from a Rust-reviewed, immutable operation; never exported. */
internal class NativePreparedReview(private var handle: Long, private val display: ByteArray) : Closeable {

    fun summary(id: String, language: String) = TransactionSummary.parse(display, id, language)

    @Synchronized fun confirm(context: Context): String {
        check(handle != 0L)
        return NativeVaultDeviceKey.withKey(context, false) { dir, key ->
            val result = ByteArray(65)
            val status = NativeVaultBindings.confirmReview(handle, dir.absolutePath.cString(), key, result)
            if (status != 0) throw ImportFailure(status)
            result.joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 255) }
        }
    }

    @Synchronized override fun close() {
        if (handle != 0L) NativeVaultBindings.freeReview(handle)
        handle = 0
    }

    companion object {
        @Suppress("DEPRECATION")
        fun prepare(context: Context, id: String, kind: String, network: String, payload: String): NativePreparedReview {
            require(payload.length in 1..524288)
            val metadata = context.packageManager.getApplicationInfo(context.packageName, PackageManager.GET_META_DATA).metaData
            fun baked(key: String, fallback: String): String =
                if (metadata?.containsKey(key) == true) metadata.get(key)?.toString() ?: throw ImportFailure(1) else fallback
            val chain = when (kind) {
                "tronTransaction", "sponsorship" -> {
                    require(baked("com.tronoxa.walletvault.TRON_NETWORK", "mainnet") == network)
                    when (network) { "mainnet" -> 0; "nile" -> 3; "shasta" -> 4; else -> throw ImportFailure(1) }
                }
                "bscTransaction" -> {
                    require(metadata?.get("com.tronoxa.walletvault.BSC_CHAIN_ID")?.toString() == network)
                    when (network) { "56" -> 1; "97" -> 2; else -> throw ImportFailure(1) }
                }
                else -> throw ImportFailure(1)
            }
            val unsigned = if (kind == "sponsorship") payload.toByteArray() else {
                val hex = payload.removePrefix("0x")
                require(hex.isNotEmpty() && hex.length % 2 == 0 && hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' })
                ByteArray(hex.length / 2) { n -> ((hex[n*2].digitToInt(16) shl 4) or hex[n*2 + 1].digitToInt(16)).toByte() }
            }
            return NativeVaultDeviceKey.withKey(context, false) { dir, key ->
                NativeVaultBindings.prepareReview(dir.absolutePath.cString(), key, id.toByteArray(), chain, unsigned, kind == "sponsorship")
                    ?: throw ImportFailure(1)
            }
        }
    }
}
