package com.tronoxa.walletvault

import android.content.Context
import org.json.JSONObject
import org.json.JSONArray
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID

/** Store binary entry points. No Expo module or React properties expose this repository. */
object NativeAccountRepository {
    @JvmStatic val ownsWalletCatalog: Boolean get() = canOpenImportedWallets
    internal data class Catalog(val ids: List<String>, val activeId: String?)

    internal fun catalog(context: Context): Catalog = NativeVaultDeviceKey.withKey(context, false) { dir, key ->
        val bytes = NativeVaultBindings.catalog(dir.absolutePath.cString(), key) ?: throw ImportFailure(7)
        val doc = JSONObject(String(bytes, Charsets.UTF_8))
        val ids = doc.getJSONArray("walletIds")
        Catalog(List(ids.length()) { ids.getString(it) }, if (doc.isNull("activeWalletId")) null else doc.getString("activeWalletId"))
    }

    internal fun select(context: Context, id: String?) = NativeVaultDeviceKey.withKey(context, false) { dir, key ->
        val status = NativeVaultBindings.selectAccount(dir.absolutePath.cString(), key, id?.toByteArray(Charsets.UTF_8))
        if (status != 0) throw ImportFailure(status)
    }

    internal fun accounts(context: Context): Map<String, Any?> = NativeVaultDeviceKey.withKey(context, false) { dir, key ->
        val bytes = NativeVaultBindings.metadata(dir.absolutePath.cString(), key) ?: throw ImportFailure(7)
        bridgeObject(JSONObject(String(bytes, Charsets.UTF_8)))
    }

    private fun bridgeValue(value: Any): Any? = when (value) {
        JSONObject.NULL -> null
        is JSONObject -> bridgeObject(value)
        is JSONArray -> List(value.length()) { bridgeValue(value.get(it)) }
        else -> value
    }
    private fun bridgeObject(objectValue: JSONObject): Map<String, Any?> =
        objectValue.keys().asSequence().associateWith { bridgeValue(objectValue.get(it)) }

    internal fun change(context: Context, op: String, id: String, fields: JSONObject = JSONObject()) {
        val at = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())
        val command = fields.put("id", id).put("op", op).put("at", at).toString().toByteArray()
        NativeVaultDeviceKey.withKey(context, false) { dir, key ->
            val status = NativeVaultBindings.mutate(dir.absolutePath.cString(), key, command)
            if (status != 0) throw ImportFailure(status)
        }
    }

    internal fun add(context: Context, op: String, fields: JSONObject): String {
        NativeVaultBootstrap.requirePin(context)
        val id = UUID.randomUUID().toString()
        change(context, op, id, fields)
        return id
    }

    @JvmStatic
    fun activeTronAddress(context: Context, expectedId: String): String =
        NativeVaultDeviceKey.withKey(context, false) { dir, key ->
            val bytes = ByteArray(43)
            val status = NativeVaultBindings.activeTronAddress(dir.absolutePath.cString(), key,
                expectedId.toByteArray(Charsets.UTF_8), bytes)
            if (status != 0) throw ImportFailure(status)
            val length = bytes.indexOf(0.toByte())
            if (length != 34 && length != 42) throw ImportFailure(3)
            String(bytes, 0, length, Charsets.US_ASCII)
        }
}
