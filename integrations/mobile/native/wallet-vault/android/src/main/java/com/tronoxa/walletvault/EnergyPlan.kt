package com.tronoxa.walletvault

import android.content.Context
import android.os.SystemClock
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.MediaType.Companion.toMediaType
import java.security.MessageDigest
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.json.JSONObject
import java.io.Closeable
import java.math.BigDecimal
import java.util.concurrent.TimeUnit

/** Foreground-only, one wallet, exact bytes, at most one payment then one transfer. */
internal class EnergyPlan(val number: Int, private val owner: String, val epoch: Long) : Closeable {
    private var payment: NativePreparedReview? = null
    private var transfer: NativePreparedReview? = null
    private var request = JSONObject()
    private lateinit var fields: JSONObject
    private var expires = 0L
    private var delegated = false
    private var sponsored = false
    private val deadline = SystemClock.elapsedRealtime() + 90_000
    @Volatile private var cancelled = false
    @Volatile private var authorized = false
    val finished get() = transfer == null

    fun stage(ctx: Context, input: String): TransactionSummary {
        require(number < 0 && input.length in 1..1_100_000)
        request = JSONObject(input)
        val language = WalletLabels.language(ctx)
        val main = NativePreparedReview.prepare(ctx, owner, "tronTransaction", "mainnet", request.getString("transfer"))
        transfer = main
        val summary = main.summary(owner, language)
        fields = requireNotNull(summary.compact)
        require(fields.getString("asset") == "TRC20" && summary.warning.isBlank())
        expires = minOf(fields.getLong("expires"), request.getLong("expires"))
        val kind = request.getString("kind")
        sponsored = request.optBoolean("sponsoredHandoff", false)
        require(!sponsored || kind == "sponsorship")
        if (kind == "delivered") return summary
        if (kind == "none") return summary.combined(null, "BURN_TRX", request.optJSONObject("rates"))
        val first = NativePreparedReview.prepare(ctx, owner, kind, network(kind), request.getString("payment"))
        payment = first
        val fee = first.summary(owner, language)
        require(fee.warning.isBlank())
        val pay = requireNotNull(fee.compact)
        val asset = pay.getString("asset")
        when (asset) {
            "sponsor" -> require(kind == "sponsorship" && pay.getString("recipient") == fields.getString("recipient") &&
                BigDecimal(pay.getString("amount")).compareTo(BigDecimal(fields.getString("amount"))) == 0)
            "TRX" -> require(kind == "tronTransaction")
            "BEP20" -> require(kind == "bscTransaction")
            else -> error("Invalid energy payment")
        }
        if (asset != "BEP20") expires = minOf(expires, pay.getLong("expires"))
        val label = if (asset == "sponsor") "0 TRX" else pay.getString("amount") +
            if (asset == "TRX") " TRX" else " USDT · BEP-20"
        delegated = asset == "TRX" || asset == "BEP20"
        if (delegated || sponsored) require(fields.getLong("expires") <= System.currentTimeMillis() + 300_000)
        return summary.combined(fee, label, request.optJSONObject("rates"))
    }

    fun valid() = !cancelled && SystemClock.elapsedRealtime() < deadline && System.currentTimeMillis() + 3000 < expires
    fun approve() { authorized = true }
    fun cancel() { cancelled = true }
    private fun network(kind: String) = if (kind == "bscTransaction") "56" else "mainnet"

    // Serialized on the signing worker. A failed check invalidates the whole plan.
    fun take(ctx: Context, wallet: String, kind: String, chain: String, raw: String, live: () -> Boolean): String {
        check(authorized && valid() && live() && wallet == owner && network(kind) == chain)
        if (sponsored) {
            check(kind == "sponsoredHandoff" && raw.startsWith("ds2.") && raw.length <= 8192)
            val first = requireNotNull(payment)
            payment = null
            val proof = first.use { it.confirm(ctx) }
            check(valid() && live())
            val second = requireNotNull(transfer)
            transfer = null
            val signature = second.use { it.confirm(ctx) }
            check(valid() && live())
            return sendSponsored(raw, "0x$proof", signature, live)
        }
        val paying = payment != null
        val handoff = delegated && !paying
        check(kind == if (paying) request.getString("kind") else if (handoff) "energyHandoff" else "tronTransaction")
        if (!handoff) check(raw == request.getString(if (paying) "payment" else "transfer"))
        if (!paying && !handoff && request.getString("kind") != "none") checkEnergy()
        check(valid() && live())
        val item = requireNotNull(if (paying) payment else transfer)
        if (paying) payment = null else transfer = null
        val value = item.use { it.confirm(ctx) }
        if (paying) expires = fields.getLong("expires")
        check(live() && !cancelled)
        if (handoff) {
            val result = deliver(raw, value)
            check(valid() && live())
            return result
        }
        return if (kind == "sponsorship") "0x$value" else value
    }

    // Same two prepared handles and one approval. Only the receipt leaves native code.
    private fun sendSponsored(token: String, proof: String, signature: String, live: () -> Boolean): String {
        val sponsor = JSONObject(request.getString("payment"))
        val key = sponsor.getString("requestId")
        require(sponsor.getString("network") == "mainnet" && sponsor.getString("walletId") == owner &&
            sponsor.getString("userWalletAddress") == fields.getString("sender") &&
            sponsor.getString("usdtRecipient") == fields.getString("recipient"))
        val raw = request.getString("transfer").lowercase()
        val hash = digest(raw)
        val payload = JSONObject()
        for (name in listOf("walletId","walletType","userWalletAddress","usdtRecipient","usdtAmount","expiresAt")) {
            payload.put(name, sponsor.get(name))
        }
        val body = payload.put("idempotencyKey",key).put("signature",proof)
            .put("raw",raw).put("transferSignature",signature).toString().toRequestBody("application/json".toMediaType())
        val req = Request.Builder().url("https://api.tronoxa.com/api/v1/free-energy/continuations")
            .header("X-Tronoxa-Device-Session",token).header("Cache-Control","no-store").post(body).build()
        check(valid() && live())
        sponsorHttp.newCall(req).execute().use { response ->
            check(response.code == 201)
            val ack = JSONObject(response.peekBody(4096).string())
            val id = ack.getString("orderId")
            check(ack.getBoolean("stored") && ack.getString("requestId") == key &&
                java.util.UUID.fromString(id).toString() == id && ack.getString("txID") == hash &&
                ack.getLong("expires") == fields.getLong("expires"))
            return "$id:$hash"
        }
    }

    private fun digest(raw: String): String = MessageDigest.getInstance("SHA-256")
        .digest(raw.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        .joinToString("") { "%02x".format(it) }

    // The signed USDT bytes go directly to the fixed origin, never to JS.
    // The payment broadcaster receives only a durable acknowledgement.
    private fun deliver(input: String, signature: String): String {
        require(input.length in 1..8192)
        val args = JSONObject(input)
        val id = args.getString("id")
        val paymentHash = args.getString("paymentHash")
        val token = args.getString("session")
        require(java.util.UUID.fromString(id).toString() == id && token.startsWith("ds2."))
        require(Regex("(0x)?[0-9a-f]{64}").matches(paymentHash))
        val raw = request.getString("transfer").lowercase()
        val hash = digest(raw)
        val body = JSONObject().put("raw",raw).put("signature",signature)
            .put("paymentHash",paymentHash).toString().toRequestBody("application/json".toMediaType())
        val req = Request.Builder().url("https://api.tronoxa.com/api/v1/energy-continuations/$id")
            .header("X-Tronoxa-Device-Session",token).header("Cache-Control","no-store").post(body).build()
        http.newCall(req).execute().use { response ->
            check(response.code == 201)
            val ack = JSONObject(response.peekBody(4096).string())
            check(ack.getBoolean("stored") && ack.getString("orderId") == id &&
                ack.getString("paymentHash") == paymentHash && ack.getString("txID") == hash &&
                ack.getLong("expires") == fields.getLong("expires"))
        }
        return hash
    }

    private fun checkEnergy() {
        val url = "https://api.tronoxa.com/api/v1/quotes/trc20".toHttpUrl().newBuilder()
        for (key in listOf("sender","recipient","amount","contract")) url.addQueryParameter(key, fields.getString(key))
        url.addQueryParameter("decimals","6")
        val req = Request.Builder().url(url.build()).header("Cache-Control","no-cache, no-store").build()
        http.newCall(req).execute().use { response ->
            check(response.code == 200)
            val result = JSONObject(response.peekBody(16384).string())
            val required = result.getLong("energyRequired")
            check(required > 0 && result.getLong("energyAvailable") >= required && result.getLong("energyToBurn") == 0L)
        }
    }

    override fun close() {
        cancel()
        payment?.close(); payment = null
        transfer?.close(); transfer = null
    }

    companion object {
        private val sponsorHttp by lazy { http.newBuilder().callTimeout(20, TimeUnit.SECONDS).build() }
        private val http by lazy {
            OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false).callTimeout(6, TimeUnit.SECONDS).build()
        }
    }
}
