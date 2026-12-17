package com.tronoxa.walletvault

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteDatabaseCorruptException
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONObject
import android.util.AtomicFile
import java.io.File
import java.security.MessageDigest
import javax.crypto.Mac

/** The verified native vault becomes authoritative before retiring any legacy source. */
internal object NativeVaultBootstrap {
    private const val committed = "wallets.vault.ciphertext.v2"
    private const val pending = "wallets.vault.pending.v2"
    private const val keyName = "wallets.vault.key.v2"

    private fun envelopes(context: Context): Map<String, ByteArray> {
        val path = context.getDatabasePath("RKStorage")
        if (!path.exists()) return emptyMap()
        return SQLiteDatabase.openDatabase(path.path, null, SQLiteDatabase.OPEN_READONLY) {
            throw SQLiteDatabaseCorruptException()
        }.use { db ->
            db.rawQuery("SELECT key, value FROM catalystLocalStorage WHERE key IN (?,?)",
                arrayOf(committed, pending)).use { cursor ->
                buildMap { while (cursor.moveToNext()) put(cursor.getString(0), cursor.getString(1).toByteArray()) }
            }
        }
    }

    internal fun protected(context: Context, name: String): ByteArray? {
        val prefs = context.getSharedPreferences("SecureStore", Context.MODE_PRIVATE)
        val encoded = prefs.getString("key_v1-" + name, null) ?: prefs.getString(name, null) ?: return null
        return decode(encoded)
    }

    private fun decode(encoded: String): ByteArray {
        val row = JSONObject(encoded)
        check(!row.optBoolean("requireAuthentication"))
        val suffix = if (row.optBoolean("usesKeystoreSuffix")) ":keystoreUnauthenticated" else ""
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val tagBits = row.getInt("tlen")
        check(tagBits in 96..128)
        val key = when (row.getString("scheme")) {
            "aes" -> store.getKey("AES/GCM/NoPadding:key_v1" + suffix, null) as SecretKey
            "hybrid" -> {
                // Expo's legacy Android records wrap a per-item AES key with RSA.
                val rsa = Cipher.getInstance("RSA/None/PKCS1Padding")
                val privateKey = requireNotNull(store.getKey("RSA/None/PKCS1Padding:key_v1" + suffix, null))
                rsa.init(Cipher.DECRYPT_MODE, privateKey)
                val raw = rsa.doFinal(Base64.decode(row.getString("esk"), Base64.DEFAULT))
                try { SecretKeySpec(raw, "AES") } finally { raw.fill(0) }
            }
            else -> throw ImportFailure(3)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(tagBits, Base64.decode(row.getString("iv"), Base64.DEFAULT)))
        return cipher.doFinal(Base64.decode(row.getString("ct"), Base64.DEFAULT))
    }

    private fun legacyText(context: Context, name: String): String? {
        val bytes = protected(context, name) ?: return null
        return try { String(bytes, Charsets.UTF_8) } finally { bytes.fill(0) }
    }

    fun requirePin(context: Context) {
        val record = protected(context, "tronoxa.security.pin.v1") ?: throw ImportFailure(7)
        try { if (record.isEmpty()) throw ImportFailure(7) } finally { record.fill(0) }
    }

    private const val indexName = "wallets.index.v1"
    private const val activeName = "wallets.active.v1"
    private const val metaPrefix = "wallet.metadata."
    private const val secretPrefix = "wallet.secret."

    private fun sources(context: Context): Map<String, String> {
        val all = context.getSharedPreferences("SecureStore", Context.MODE_PRIVATE).all
        return all.filterKeys { key ->
            val id = key.removePrefix("key_v1-")
            id == keyName || id == indexName || id == activeName || id.startsWith(metaPrefix) || id.startsWith(secretPrefix)
        }.mapValues { (_, value) -> value as String }
    }

    private fun digest(value: ByteArray) = Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(value), Base64.NO_WRAP)
    private fun stamp(key: ByteArray, body: ByteArray) = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        update("tronoxa.legacy.retirement.v1\u0000".toByteArray())
        doFinal(body)
    }

    internal fun verifiedState(saved: ByteArray, key: ByteArray): JSONObject {
        check(saved.size > 32)
        val body = saved.copyOfRange(32, saved.size)
        check(MessageDigest.isEqual(stamp(key, body), saved.copyOfRange(0, 32)))
        return JSONObject(String(body, Charsets.UTF_8))
    }

    internal fun signedState(key: ByteArray, state: JSONObject): ByteArray {
        val body = state.toString().toByteArray()
        return stamp(key, body) + body
    }

    private fun readState(file: AtomicFile, key: ByteArray): JSONObject? {
        val saved = try { file.readFully() } catch (_: java.io.FileNotFoundException) { return null }
        return verifiedState(saved,key)
    }

    private fun record(file: AtomicFile, key: ByteArray, state: JSONObject) {
        val stream = file.startWrite()
        try {
            stream.write(signedState(key,state)); file.finishWrite(stream)
        } catch (e: Exception) { file.failWrite(stream); throw e }
    }

    private fun nativeOk(status: Int) { if (status != 0) throw ImportFailure(status) }

    @Synchronized fun prepare(context: Context): Map<String, Any> =
        NativeVaultDeviceKey.withKey(context, true) { dir, deviceKey ->
            val path = dir.absolutePath.cString()
            val file = AtomicFile(File(dir,"legacy-retirement.v1"))
            var state = readState(file,deviceKey)
            if (state == null) {
                val old = sources(context)
                val db = envelopes(context)
                val encoded = protected(context,keyName)
                val reinstalled = encoded != null && db.isEmpty()
                if (encoded != null) {
                    val key = try { Base64.decode(encoded,Base64.DEFAULT) } finally { encoded.fill(0) }
                    try {
                        require(key.size == 32)
                        if (db.isEmpty()) nativeOk(NativeVaultBindings.initialize(path,deviceKey))
                        else {
                            val primary = db[committed] ?: db.getValue(pending)
                            nativeOk(NativeVaultBindings.migrate(path,deviceKey,key,primary))
                            // A divergent secondary record might contain another recoverable wallet.
                            db[pending]?.takeUnless { it === primary }?.let {
                                nativeOk(NativeVaultBindings.migrate(path,deviceKey,key,it))
                            }
                        }
                        for (row in old.filterKeys { it.removePrefix("key_v1-") == keyName }.values) {
                            val bytes = decode(row)
                            try {
                                val other = Base64.decode(bytes,Base64.DEFAULT)
                                try { if (!MessageDigest.isEqual(key,other)) throw ImportFailure(8) } finally { other.fill(0) }
                            } finally { bytes.fill(0) }
                        }
                    } finally { key.fill(0) }
                } else {
                    // A pending ciphertext without its key cannot prove recovery of its contents.
                    if (db.isNotEmpty()) throw ImportFailure(8)
                    if (old.isEmpty()) nativeOk(NativeVaultBindings.initialize(path,deviceKey))
                    else {
                        val index = JSONArray(legacyText(context,indexName) ?: "[]")
                        val metadata = JSONObject()
                        val secrets = JSONObject()
                        for (i in 0 until index.length()) {
                            val id = index.getString(i)
                            metadata.put(id, JSONObject(requireNotNull(legacyText(context,metaPrefix+id))))
                        }
                        for (id in old.keys.map { it.removePrefix("key_v1-") }.filter { it.startsWith(secretPrefix) }.distinct()) {
                            secrets.put(id.removePrefix(secretPrefix),requireNotNull(legacyText(context,id)))
                        }
                        val doc = JSONObject().put("version",2).put("index",index).put("metadata",metadata).put("secrets",secrets)
                            .put("activeWalletId",legacyText(context,activeName) ?: JSONObject.NULL).toString().toByteArray()
                        try { nativeOk(NativeVaultBindings.migrateLegacy(path,deviceKey,doc)) } finally { doc.fill(0) }
                    }
                }
                val metadata = NativeVaultBindings.metadata(path,deviceKey) ?: throw ImportFailure(3)
                val accounts = JSONObject(String(metadata)).getJSONArray("wallets")
                val byId = (0 until accounts.length()).map { accounts.getJSONObject(it) }.associateBy { it.getString("id") }
                for ((stored,row) in old) {
                    val name = stored.removePrefix("key_v1-")
                    if (name == keyName) continue
                    val raw = decode(row)
                    try {
                        when {
                            name.startsWith(secretPrefix) -> nativeOk(NativeVaultBindings.verifyLegacySecret(
                                path,deviceKey,name.removePrefix(secretPrefix).toByteArray(),raw))
                            name.startsWith(metaPrefix) -> {
                                val legacy = JSONObject(String(raw))
                                val account = byId[name.removePrefix(metaPrefix)] ?: throw ImportFailure(8)
                                for (field in listOf("id","address","type","isWatchOnly")) {
                                    if (legacy.get(field) != account.get(field)) throw ImportFailure(8)
                                }
                                val oldBsc = legacy.optJSONObject("networkAddresses")?.optString("bsc")
                                val newBsc = account.optJSONObject("networkAddresses")?.optString("bsc")
                                if (!oldBsc.isNullOrEmpty() && !oldBsc.equals(newBsc,true)) throw ImportFailure(8)
                            }
                            name == indexName -> {
                                val ids = JSONArray(String(raw))
                                for (i in 0 until ids.length()) if (!byId.containsKey(ids.getString(i))) throw ImportFailure(8)
                            }
                        }
                    } finally { raw.fill(0) }
                }
                val dbHashes = JSONObject(db.mapValues { (_,v) -> digest(v) })
                val prefHashes = JSONObject(old.mapValues { (_,v) -> digest(v.toByteArray()) })
                state = JSONObject().put("phase","retiring").put("db",dbHashes).put("prefs",prefHashes)
                    .put("reinstalled",reinstalled).put("count",accounts.length())
                record(file,deviceKey,state)
            }
            // Reopen v3 before each resume; refuse to remove anything if it is missing or unreadable.
            if (NativeVaultBindings.catalog(path,deviceKey) == null) throw ImportFailure(3)
            var migrated = 0
            if (state.getString("phase") == "retiring") {
                val old = sources(context)
                val hashes = state.getJSONObject("prefs")
                for ((key,value) in old) if (hashes.optString(key) != digest(value.toByteArray())) throw ImportFailure(8)
                retireDb(context,state.getJSONObject("db"))
                val prefs = context.getSharedPreferences("SecureStore",Context.MODE_PRIVATE)
                val edit = prefs.edit()
                for ((key,value) in old) {
                    if (prefs.getString(key,null) != value) throw ImportFailure(8)
                    edit.remove(key)
                }
                check(edit.commit())
                if (sources(context).isNotEmpty() || envelopes(context).isNotEmpty()) throw ImportFailure(8)
                migrated = state.getInt("count")
                state = JSONObject().put("phase","ready").put("reinstalled",state.getBoolean("reinstalled"))
                record(file,deviceKey,state)
            } else check(state.getString("phase") == "ready")
            mapOf("reinstalled" to state.getBoolean("reinstalled"),"migratedWallets" to migrated)
        }

    private fun retireDb(context: Context, expected: JSONObject) {
        val file = context.getDatabasePath("RKStorage")
        if (!file.exists()) return
        SQLiteDatabase.openDatabase(file.path,null,SQLiteDatabase.OPEN_READWRITE) {
            throw SQLiteDatabaseCorruptException()
        }.use { db ->
            db.beginTransaction()
            try {
                db.rawQuery("SELECT key,value FROM catalystLocalStorage WHERE key IN (?,?)",arrayOf(committed,pending)).use { cursor ->
                    while (cursor.moveToNext()) {
                        val key = cursor.getString(0)
                        if (expected.optString(key) != digest(cursor.getString(1).toByteArray())) throw ImportFailure(8)
                    }
                }
                db.delete("catalystLocalStorage","key IN (?,?)",arrayOf(committed,pending))
                db.setTransactionSuccessful()
            } finally { db.endTransaction() }
        }
    }

    @Synchronized fun acknowledgeReinstall(context: Context) {
        NativeVaultDeviceKey.withKey(context,false) { dir,key ->
            val file = AtomicFile(File(dir,"legacy-retirement.v1"))
            val state = readState(file,key) ?: throw ImportFailure(7)
            check(state.getString("phase") == "ready")
            if (state.getBoolean("reinstalled")) record(file,key,state.put("reinstalled",false))
        }
    }
}
