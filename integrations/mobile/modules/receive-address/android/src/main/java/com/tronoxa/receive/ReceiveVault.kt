package com.tronoxa.receive

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.util.Base64
import android.util.JsonReader
import java.io.ByteArrayInputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/** Read the committed v2 record only. Bootstrap and legacy migration have run before Receive mounts. */
internal object ReceiveVault {
  private const val record = "wallets.vault.ciphertext.v2"
  private const val keyName = "wallets.vault.key.v2"
  private val tronAddress = Regex("T[1-9A-HJ-NP-Za-km-z]{33}")

  fun address(context: Context, walletId: String): String {
    val file = context.getDatabasePath("RKStorage")
    val db = SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY) {
      throw android.database.sqlite.SQLiteDatabaseCorruptException()
    }
    val envelope = db.use {
      it.rawQuery("SELECT value FROM catalystLocalStorage WHERE key = ?", arrayOf(record)).use { cursor ->
        check(cursor.moveToFirst())
        JSONObject(cursor.getString(0))
      }
    }
    val prefs = context.getSharedPreferences("SecureStore", Context.MODE_PRIVATE)
    val item = JSONObject(requireNotNull(prefs.getString("key_v1-" + keyName, null) ?: prefs.getString(keyName, null)))
    check(item.getString("scheme") == "aes" && !item.optBoolean("requireAuthentication"))
    val alias = "AES/GCM/NoPadding:key_v1" + if (item.optBoolean("usesKeystoreSuffix")) ":keystoreUnauthenticated" else ""
    val keystore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val wrappingKey = keystore.getKey(alias, null) as SecretKey
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    val bits = item.getInt("tlen")
    check(bits in 96..128)
    cipher.init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(bits, item.bytes("iv")))
    val encodedKey = cipher.doFinal(item.bytes("ct"))
    val key = try { Base64.decode(encodedKey, Base64.DEFAULT) } finally { encodedKey.fill(0) }
    val plain = try {
      check(key.size == 32 && envelope.getInt("version") == 2 && envelope.getString("algorithm") == "aes-256-gcm")
      val iv = envelope.bytes("iv")
      val tag = envelope.bytes("tag")
      check(iv.size == 12 && tag.size == 16)
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
      cipher.updateAAD("tronoxa-wallet-vault-v2".toByteArray())
      cipher.doFinal(envelope.bytes("ciphertext") + tag)
    } finally { key.fill(0) }
    return try {
      JsonReader(ByteArrayInputStream(plain).reader(Charsets.UTF_8)).use { readAddress(it, walletId) }
    } finally { plain.fill(0) }
  }

  private fun JSONObject.bytes(field: String) = Base64.decode(getString(field), Base64.DEFAULT)

  // Skip secrets and unrelated wallets without materializing their strings.
  private fun readAddress(reader: JsonReader, walletId: String): String {
    var version = 0
    var indexed = false
    var active = false
    var id: String? = null
    var address: String? = null
    reader.beginObject()
    while (reader.hasNext()) {
      when (reader.nextName()) {
        "version" -> version = reader.nextInt()
        "activeWalletId" -> {
          if (reader.peek() == android.util.JsonToken.NULL) reader.nextNull()
          else active = reader.nextString() == walletId
        }
        "index" -> {
          reader.beginArray()
          while (reader.hasNext()) if (reader.nextString() == walletId) indexed = true
          reader.endArray()
        }
        "metadata" -> {
          reader.beginObject()
          while (reader.hasNext()) {
            if (reader.nextName() != walletId) { reader.skipValue(); continue }
            reader.beginObject()
            while (reader.hasNext()) {
              when (reader.nextName()) {
                "id" -> id = reader.nextString()
                "address" -> address = reader.nextString()
                else -> reader.skipValue()
              }
            }
            reader.endObject()
          }
          reader.endObject()
        }
        else -> reader.skipValue()
      }
    }
    reader.endObject()
    check(version == 2 && indexed && active && id == walletId)
    return requireNotNull(address).also { check(tronAddress.matches(it)) }
  }
}
