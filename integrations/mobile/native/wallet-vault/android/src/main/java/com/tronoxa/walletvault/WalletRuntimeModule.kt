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
    private var authentication: NativeIdentityPrompt? = null
    @Volatile private var foreground = false
    @Volatile private var destroyed = false
    @Volatile private var epoch = 0L

    override fun definition() = ModuleDefinition {
        Name("TronoxaWalletRuntime")
        Constant("reportsSigningAuthorization") { true }
        Events("onSigningAuthorized")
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
            worker.shutdown()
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
        AsyncFunction("reviewAndSign") { id: String, kind: String, network: String, payload: String, reason: String, requestId: Int?, promise: Promise ->
            if (!canOpenImportedWallets || destroyed) reject(promise, "E_WALLET_RUNTIME_UNAVAILABLE")
            else {
                val originalEpoch = epoch
                worker.execute {
                    var prepared: NativePreparedReview? = null
                    try {
                        val ctx = context()
                        val review = NativePreparedReview.prepare(ctx,id,kind,network,payload)
                        prepared = review
                        if (epoch != originalEpoch || !foreground || destroyed) throw ImportFailure(7)
                        authenticate(reason.ifBlank { "Confirm transaction" }) { result ->
                            if (result != NativeAuth.VERIFIED || epoch != originalEpoch || destroyed) {
                                review.close(); reject(promise,authError(result))
                            } else {
                                if (kind == "bscTransaction" && requestId != null) {
                                    sendEvent("onSigningAuthorized", mapOf("requestId" to requestId))
                                }
                                worker.execute {
                                    review.use {
                                        try {
                                            val signature = it.confirm(ctx)
                                            promise.resolve(if (kind == "sponsorship") "0x$signature" else signature)
                                        } catch (_: Exception) { reject(promise,"E_SIGNING_UNAVAILABLE") }
                                    }
                                }
                            }
                        }
                    } catch (_: Exception) { prepared?.close(); reject(promise,"E_SIGNING_UNAVAILABLE") }
                }
            }
        }
    }

    private fun background() {
        foreground = false; epoch++
        vaultForeground.pause()
        authentication?.cancel()
        walletDisclosure.background()
        WalletSecretsView.appVisibility(false)
    }

    private fun authError(result: NativeAuth) =
        if (result == NativeAuth.CANCELLED) "E_AUTH_CANCELLED" else "E_VERIFICATION_REQUIRED"

    private fun authenticate(title: String, done: (NativeAuth) -> Unit) {
        val ticket = epoch
        main.post {
            val activity = appContext.currentActivity
            if (destroyed || ticket != epoch || activity == null || !foreground ||
                !activity.hasWindowFocus() || authentication != null) { done(NativeAuth.UNAVAILABLE); return@post }
            val auth = NativeIdentityPrompt(activity,title) { result ->
                authentication = null
                done(if (!destroyed && ticket == epoch && foreground) result else NativeAuth.CANCELLED)
            }
            authentication = auth
            auth.start()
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
