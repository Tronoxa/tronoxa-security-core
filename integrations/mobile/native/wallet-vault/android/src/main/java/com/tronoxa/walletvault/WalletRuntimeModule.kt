package com.tronoxa.walletvault

import android.content.Context
import android.os.Handler
import android.os.Looper
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import org.json.JSONObject
import java.util.concurrent.Executors

class WalletRuntimeModule : Module() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    @Volatile private var energy: EnergyPlan? = null
    private var options: UsdtSheet? = null
    private var bepSheet: DirectTransferSheet? = null
    private var reviewing: EnergyPlan? = null
    private var reviewDialog: android.app.Dialog? = null
    private var authentication: NativeIdentityPrompt? = null
    @Volatile private var foreground = false
    @Volatile private var destroyed = false
    @Volatile private var epoch = 0L

    override fun definition() = ModuleDefinition {
        Name("TronoxaWalletRuntime")
        Constant("reportsSigningAuthorization") { true }
        Constant("nativeTransactionReview") { true }
        Constant("sponsoredHandoff") { true }
        Events("onSigningAuthorized", "onUsdtSheetAction")
        Constant("canOpenImportedWallets") { canOpenImportedWallets }
        OnCreate { main.post {
            val activity = appContext.currentActivity as? androidx.fragment.app.FragmentActivity
            if (activity?.lifecycle?.currentState?.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED) == true) {
                foreground = true; vaultForeground.resume(); walletDisclosure.foreground()
            }
        } }
        OnActivityEntersForeground { main.post {
            foreground = true; vaultForeground.resume(); walletDisclosure.foreground(); WalletSecretsView.appVisibility(true)
        } }
        OnActivityEntersBackground { main.post { background() } }
        OnActivityDestroys { main.post { background(); vaultForeground.close(); walletDisclosure.clear() } }
        OnDestroy {
            destroyed = true
            main.post { background(); vaultForeground.close(); walletDisclosure.clear() }
            main.post { worker.shutdown() }
        }

        AsyncFunction("bootstrap") { promise: Promise ->
            perform(promise) { NativeVaultBootstrap.prepare(it) }
        }
        AsyncFunction("acknowledgeReinstallCleanup") { promise: Promise ->
            perform(promise) { NativeVaultBootstrap.acknowledgeReinstall(it); null }
        }
        AsyncFunction("accounts") { promise: Promise -> perform(promise) { NativeAccountRepository.accounts(it) } }
        AsyncFunction("selectWallet") { id: String?, promise: Promise ->
            perform(promise) { NativeAccountRepository.select(it, id); null }
        }
        AsyncFunction("renameWallet") { id: String, name: String, promise: Promise ->
            perform(promise) { NativeAccountRepository.change(it, "rename", id, JSONObject().put("name",name)); null }
        }
        AsyncFunction("setDefaultWallet") { id: String, promise: Promise ->
            perform(promise) { NativeAccountRepository.change(it, "default", id); null }
        }
        AsyncFunction("deleteWallet") { id: String, promise: Promise ->
            perform(promise) { NativeAccountRepository.change(it, "delete", id); null }
        }
        AsyncFunction("createWallet") { name: String, words: Int, promise: Promise ->
            perform(promise) { NativeAccountRepository.add(it,"create",JSONObject().put("name",name).put("words",words)) }
        }
        AsyncFunction("deriveWallet") { sourceId: String, name: String, promise: Promise ->
            perform(promise) { NativeAccountRepository.add(it,"derive",JSONObject().put("name",name).put("sourceId",sourceId)) }
        }
        AsyncFunction("addWatchOnly") { name: String, tron: String, bsc: String?, promise: Promise ->
            perform(promise) { NativeAccountRepository.add(it,"watch",JSONObject().put("name",name).put("address",tron).put("bsc",bsc)) }
        }
        AsyncFunction("provisionBscAddress") { id: String, promise: Promise ->
            perform(promise) { ctx ->
                NativeAccountRepository.change(ctx,"provisionBsc",id)
                val wallets = NativeAccountRepository.accounts(ctx)["wallets"] as List<*>
                val account = wallets.filterIsInstance<Map<*, *>>().first { it["id"] == id }
                (account["networkAddresses"] as Map<*, *>)["bsc"] as String
            }
        }
        // No signing capability, disclosure grant or reusable credential is returned.
        AsyncFunction("authenticateApp") { promise: Promise ->
            authenticate("Confirm your identity") { result ->
                if (result == NativeAuth.UNAVAILABLE) reject(promise, "E_AUTH_UNAVAILABLE")
                else promise.resolve(result == NativeAuth.VERIFIED)
            }
        }
        AsyncFunction("authorizeDisclosure") { id: String, mode: String, reason: String, promise: Promise ->
            if (!canOpenImportedWallets) reject(promise, "E_WALLET_RUNTIME_UNAVAILABLE")
            else if (mode !in setOf("export","backup") || id.isEmpty()) reject(promise, "E_INVALID_REQUEST")
            else {
                authenticate(reason.ifBlank { "Confirm your identity" }) { result ->
                    if (result == NativeAuth.VERIFIED) runCatching { walletDisclosure.issue(id,mode) }.fold(promise::resolve) { reject(promise,"E_VERIFICATION_REQUIRED") }
                    else reject(promise, authError(result))
                }
            }
        }
        AsyncFunction("showUsdtOptions") { id: Int, state: String, promise: Promise ->
            main.post {
                val activity = appContext.currentActivity
                val existing = options
                if (id >= 0 || !canOpenImportedWallets || destroyed || !foreground || activity == null ||
                    activity.isFinishing || activity.isDestroyed || reviewDialog != null || authentication != null ||
                    (existing == null && !activity.hasWindowFocus()) ||
                    (existing != null && (existing.id != id || existing.activity !== activity))) {
                    reject(promise,"E_REVIEW_NOT_READY"); return@post
                }
                try {
                    require(state.toByteArray().size < 8192)
                    val preview = JSONObject(state)
                    val mode = preview.getString("mode")
                    require(mode in listOf("TRX_ENERGY","USDT_BSC_ENERGY","BURN_TRX"))
                    require(preview.getString("message").length <= 512)
                    val sheet = existing ?: UsdtSheet(activity,id) { action ->
                        sendEvent("onUsdtSheetAction",mapOf("sheetId" to id, "action" to action))
                    }
                    options = sheet
                    val summary = TransactionSummary.preview(WalletLabels.language(activity.applicationContext),
                        mode,preview.getJSONObject("rates"),sheet.last)
                    transactionReviewDialog(activity,summary,sheet=sheet,preview=preview) { }
                    promise.resolve(null)
                } catch (_: Exception) {
                    options?.close(); options = null
                    reject(promise,"E_REVIEW_NOT_READY")
                }
            }
        }
        AsyncFunction("cancelUsdtPlan") { number: Int, promise: Promise ->
            main.post {
                energy?.takeIf { it.number == number }?.let { clearPlan(it) }
                options?.takeIf { it.id == number }?.let {
                    it.close()
                    options = null
                    reviewing?.let { pending -> clearPlan(pending) }
                }
                promise.resolve(null)
            }
        }
        AsyncFunction("reviewUsdtPlan") { id: String, number: Int, input: String, promise: Promise ->
            main.post {
                if (!canOpenImportedWallets || destroyed || !foreground || authentication != null || energy != null || number >= 0) {
                    reject(promise, "E_AUTH_CANCELLED"); return@post
                }
                val plan = EnergyPlan(number, id, epoch)
                energy = plan
                worker.execute {
                    try {
                        val summary = plan.stage(context(),input)
                        val sheetId = JSONObject(input).let { if (it.has("sheetId")) it.getInt("sheetId") else null }
                        var selected: String? = null
                        main.post show@{
                            if (energy !== plan || !plan.valid() || destroyed || epoch != plan.epoch) {
                                clearPlan(plan); reject(promise, "E_AUTH_CANCELLED"); return@show
                            }
                            main.postDelayed({ if (energy === plan) clearPlan(plan) }, 90_000L)
                            authenticate(summary.title, summary, plan.epoch, { selected = it }, plan, sheetId) { result ->
                                if (energy === plan && result == NativeAuth.VERIFIED && plan.valid()) {
                                    plan.approve()
                                    promise.resolve("approved")
                                } else {
                                    clearPlan(plan)
                                    if (selected != null) promise.resolve(selected)
                                    else reject(promise,"E_AUTH_CANCELLED")
                                }
                            }
                        }
                    } catch (_: Exception) {
                        main.post { clearPlan(plan); reject(promise, "E_SIGNING_UNAVAILABLE") }
                    }
                }
            }
        }
        AsyncFunction("directTransferSheet") { number: Int, action: String, deadline: Double, names: String, promise: Promise ->
            main.post {
                val current = bepSheet
                val activity = appContext.currentActivity
                try {
                    if (action == "open") {
                        if (number <= 1_000_000_000 || names.length > 2048 || activity == null || !foreground ||
                            destroyed || !activity.hasWindowFocus() || current != null || authentication != null ||
                            options != null || energy != null || !canOpenImportedWallets) {
                            reject(promise,"E_WALLET_RUNTIME_UNAVAILABLE"); return@post
                        }
                        val panel = DirectTransferSheet(number,activity,JSONObject(names))
                        panel.signal = { action -> sendEvent("onUsdtSheetAction", mapOf("sheetId" to number,"action" to action)) }
                        bepSheet = panel
                        panel.open { if (bepSheet === panel) bepSheet = null }
                        promise.resolve(true)
                    } else if (current == null || current.id != number) promise.resolve(false)
                    else when (action) {
                        "close" -> { bepSheet = null; current.dialog.cancel(); promise.resolve(true) }
                        "arm" -> {
                            current.estimates = if (names.isEmpty()) JSONObject() else JSONObject(names)
                            current.estimates.keys().forEach { key ->
                                current.names.put(key, current.estimates.optString(key))
                            }
                            promise.resolve(foreground && current.activity === activity && current.arm(deadline))
                        }
                        "expired" -> promise.resolve(current.expired && current.dialog.isShowing)
                        else -> promise.resolve(false)
                    }
                } catch (_: Exception) {
                    if (bepSheet?.id == number) { bepSheet?.dialog?.cancel(); bepSheet = null }
                    reject(promise,"E_WALLET_RUNTIME_UNAVAILABLE")
                }
            }
        }
        AsyncFunction("reviewAndSign") { id: String, kind: String, network: String, payload: String, _: String, requestId: Int?, promise: Promise ->
            if (!canOpenImportedWallets || destroyed) reject(promise, "E_WALLET_RUNTIME_UNAVAILABLE")
            else {
                val originalEpoch = epoch
                worker.execute signing@{
                    if (requestId != null && requestId < 0) {
                        val plan = energy
                        if (plan == null || plan.number != requestId) {
                            reject(promise,"E_AUTH_CANCELLED"); return@signing
                        }
                        try {
                            val signed = plan.take(context(), id, kind, network, payload) {
                                energy === plan && epoch == plan.epoch && foreground && !destroyed
                            }
                            if (plan.finished) { plan.close(); main.post { if (energy === plan) energy = null } }
                            promise.resolve(signed)
                        } catch (_: Exception) {
                            plan.close(); main.post { if (energy === plan) energy = null }
                            reject(promise, "E_AUTH_CANCELLED")
                        }
                        return@signing
                    }
                    var prepared: NativePreparedReview? = null
                    try {
                        val ctx = context()
                        val review = NativePreparedReview.prepare(ctx,id,kind,network,payload)
                        prepared = review
                        val summary = review.summary(id, WalletLabels.language(ctx))
                        if (epoch != originalEpoch || !foreground || destroyed) throw ImportFailure(7)
                        authenticate(summary.title, summary, originalEpoch,
                            directId = requestId?.takeIf { it > 1_000_000_000 }) { result ->
                            if (result != NativeAuth.VERIFIED || epoch != originalEpoch || destroyed) {
                                review.close(); reject(promise,authError(result))
                            } else {
                                try {
                                    if (kind == "bscTransaction" && requestId != null) {
                                        sendEvent("onSigningAuthorized", mapOf("requestId" to requestId))
                                    }
                                    worker.execute {
                                        review.use {
                                            try {
                                                if (epoch != originalEpoch || !foreground || destroyed) throw ImportFailure(7)
                                                val signature = it.confirm(ctx)
                                                if (epoch != originalEpoch || !foreground || destroyed) throw ImportFailure(7)
                                                promise.resolve(if (kind == "sponsorship") "0x$signature" else signature)
                                            } catch (_: Exception) { reject(promise,"E_SIGNING_UNAVAILABLE") }
                                        }
                                    }
                                } catch (_: RuntimeException) {
                                    review.close()
                                    reject(promise,"E_SIGNING_UNAVAILABLE")
                                }
                            }
                        }
                    } catch (_: Exception) { prepared?.close(); reject(promise,"E_SIGNING_UNAVAILABLE") }
                }
            }
        }
    }

    private fun clearPlan(plan: EnergyPlan) {
        if (energy !== plan) return
        energy = null
        plan.cancel()
        if (reviewing === plan) {
            reviewing = null
            options?.invalidate()
        }
        reviewDialog?.cancel()
        authentication?.cancel()
        if (worker.isShutdown) plan.close() else worker.execute { plan.close() }
    }

    private fun background() {
        bepSheet?.dialog?.cancel()
        bepSheet = null
        energy?.let { clearPlan(it) }
        options?.close()
        options = null
        foreground = false; epoch++
        vaultForeground.pause()
        reviewDialog?.cancel()
        reviewDialog = null
        authentication?.cancel()
        walletDisclosure.background()
        WalletSecretsView.appVisibility(false)
    }

    private fun authError(result: NativeAuth) =
        if (result == NativeAuth.CANCELLED) "E_AUTH_CANCELLED" else "E_VERIFICATION_REQUIRED"

    private fun authenticate(title: String, summary: TransactionSummary? = null,
                             ticket: Long = epoch, choose: ((String) -> Unit)? = null, plan: EnergyPlan? = null, sheetId: Int? = null, directId: Int? = null, done: (NativeAuth) -> Unit) {
        main.post {
            val activity = appContext.currentActivity
            val sheet = options
            val direct = bepSheet
            if (directId != null && (direct == null || direct.id != directId || !direct.dialog.isShowing)) {
                done(NativeAuth.CANCELLED); return@post
            }
            val ready = if (direct != null) direct.id == directId && direct.activity === activity &&
                direct.dialog.isShowing && direct.release == null && sheet == null && plan == null &&
                summary?.direct != null && summary.warning.isBlank()
                else if (sheetId == null) sheet == null && activity?.hasWindowFocus() == true
                else sheet != null && sheet.id == sheetId && sheet.activity === activity && sheet.dialog.isShowing &&
                    plan != null && summary?.payment != null && summary.warning.isBlank()
            if (destroyed || ticket != epoch || activity == null || !foreground ||
                !ready || authentication != null || energy !== plan) { done(NativeAuth.UNAVAILABLE); return@post }
            val auth = NativeIdentityPrompt(activity,title) { result ->
                authentication = null
                done(if (!destroyed && ticket == epoch && foreground) result else NativeAuth.CANCELLED)
            }
            authentication = auth
            if (summary == null) {
                auth.start()
                return@post
            }
            try {
                if (direct != null) {
                    transactionReviewDialog(activity,summary,bep=direct) { accepted ->
                        if (authentication === auth) {
                            val same = bepSheet === direct
                            if (same && !direct.expired) bepSheet = null
                            if (accepted && same && !destroyed && ticket == epoch && foreground &&
                                appContext.currentActivity === activity && !activity.isFinishing && !activity.isDestroyed) {
                                auth.start()
                            } else auth.cancel()
                        }
                    }
                    return@post
                }
                if (sheet != null && plan != null) {
                    reviewing = plan
                    transactionReviewDialog(activity,summary,choose,sheet) { accepted ->
                        if (authentication === auth) {
                            reviewing = null
                            if (accepted && options === sheet && energy === plan && plan.valid() &&
                                !destroyed && ticket == epoch && foreground && appContext.currentActivity === activity &&
                                !activity.isFinishing && !activity.isDestroyed) auth.start()
                            else auth.cancel()
                        }
                    }
                    return@post
                }
                val dialog = transactionReviewDialog(activity, summary, choose) { accepted ->
                    if (authentication === auth) {
                        reviewDialog = null
                        if (accepted && !destroyed && ticket == epoch && foreground &&
                            appContext.currentActivity === activity && !activity.isFinishing && !activity.isDestroyed) {
                            auth.start()
                        } else auth.cancel()
                    }
                }
                reviewDialog = dialog
                dialog.show()
            } catch (_: RuntimeException) {
                reviewDialog = null
                auth.cancel()
            }
        }
    }

    private fun context(): Context = appContext.reactContext?.applicationContext ?: throw ImportFailure(7)
    private fun reject(promise: Promise, code: String) = promise.reject(code, code, null)

    private fun perform(promise: Promise, action: (Context) -> Any?) {
        if (!canOpenImportedWallets || destroyed) { reject(promise,"E_WALLET_RUNTIME_UNAVAILABLE"); return }
        worker.execute {
            try { promise.resolve(action(context())) }
            catch (e: Exception) {
                val code = when ((e as? ImportFailure)?.status) {
                    5 -> "E_DUPLICATE_ADDRESS"; 6 -> "E_DUPLICATE_NAME"; 8 -> "E_MIGRATION_CONFLICT"; else -> "E_WALLET_UNAVAILABLE"
                }
                reject(promise,code)
            }
        }
    }
}
