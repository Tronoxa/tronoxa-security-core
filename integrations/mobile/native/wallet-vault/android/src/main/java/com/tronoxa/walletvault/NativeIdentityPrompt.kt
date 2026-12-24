package com.tronoxa.walletvault

import android.app.Activity
import android.app.Dialog
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputFilter
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.Executors
import kotlin.math.roundToInt

/** Main-thread state for a single authenticated user action. No JS-provided success path. */
internal enum class NativeAuth { VERIFIED, CANCELLED, UNAVAILABLE }

internal class NativeIdentityPrompt(private val activity: Activity, private val title: String,
    private val onVerified: (NativeAuth) -> Unit) {
    private val main = Handler(Looper.getMainLooper())
    private val application = activity.applicationContext
    private var finished = false
    private var prompt: BiometricPrompt? = null
    private var dialog: Dialog? = null
    private var pin: EditText? = null
    private var busy = false
    private var language = "en"
    private var timer: Runnable? = null

    fun start() {
        authentication.execute {
            val currentLanguage = WalletLabels.language(application)
            val policy = runCatching { NativePinVerification.policy(application) }.getOrNull()
            val cipher = if (policy?.biometric == true)
                runCatching { BiometricGate.prepare(application, policy.binding) }.getOrNull() else null
            main.post {
                if (finished) return@post
                language = currentLanguage
                if (activity.isFinishing || activity.isDestroyed || policy == null) { end(NativeAuth.UNAVAILABLE); return@post }
                val bio = activity as? FragmentActivity
                val available = policy.biometric && bio != null && BiometricManager.from(activity)
                    .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
                try {
                    if (available && cipher != null) showBiometric(policy, bio!!, cipher) else showForm(policy)
                } catch (_: RuntimeException) { end(NativeAuth.UNAVAILABLE) }
            }
        }
    }

    fun cancel() = end(NativeAuth.CANCELLED)

    private fun end(result: NativeAuth) {
        if (finished) return
        finished = true
        timer?.let(main::removeCallbacks)
        prompt?.cancelAuthentication()
        prompt = null
        pin?.text?.clear()
        dialog?.dismiss()
        onVerified(result)
    }

    private fun showBiometric(policy: NativePinVerification.Policy, host: FragmentActivity, cipher: javax.crypto.Cipher) {
        val biometric = BiometricPrompt(host, { action -> main.post(action) }, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (finished || prompt == null) return
                prompt = null
                authentication.execute {
                    val ok = runCatching {
                        check(result.cryptoObject?.cipher === cipher && BiometricGate.prove(cipher))
                        val current = NativePinVerification.policy(application)
                        check(current.biometric && current.binding == policy.binding)
                        NativePinVerification.reset(application)
                    }.isSuccess
                    main.post {
                        if (ok) end(NativeAuth.VERIFIED)
                        else if (!finished) runCatching { showForm(policy) }.onFailure { end(NativeAuth.UNAVAILABLE) }
                    }
                }
            }
            override fun onAuthenticationError(code: Int, message: CharSequence) {
                if (prompt == null) return
                prompt = null
                if (!finished) try { showForm(policy) } catch (_: RuntimeException) { end(NativeAuth.UNAVAILABLE) }
            }
        })
        prompt = biometric
        try { biometric.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(WalletLabels.text(language,title))
            .setNegativeButtonText(WalletLabels.text(language,"Use PIN")).setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build(),
            BiometricPrompt.CryptoObject(cipher))
        } catch (_: RuntimeException) { prompt = null; showForm(policy) }
    }

    private fun showForm(policy: NativePinVerification.Policy) {
        if (finished) return
        val old = dialog
        old?.setOnCancelListener(null)
        old?.dismiss()
        val dialog = Dialog(activity)
        dialog.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        this.dialog = dialog
        val dp = { v: Int -> (v * activity.resources.displayMetrics.density).roundToInt() }
        val white = Color.WHITE
        val blue = Color.rgb(46, 91, 255)
        fun rounded(fill: Int, radius: Int) = GradientDrawable().apply { setColor(fill); cornerRadius = dp(radius).toFloat() }
        fun label(s: String, size: Float) = TextView(activity).apply { text = s; textSize = size; gravity = Gravity.CENTER; setTextColor(Color.rgb(23,24,28)) }
        val content = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(white, 22)
            setPadding(dp(20), dp(20), dp(20), dp(20))
        }
        fun row(view: View, height: Int = -2) =
            content.addView(view, LinearLayout.LayoutParams(-1, height).apply { topMargin = dp(10) })
        val lock = ImageView(activity).apply {
            setImageResource(android.R.drawable.ic_lock_lock)
            setColorFilter(blue)
            setPadding(dp(13),dp(13),dp(13),dp(13))
            background = rounded(Color.rgb(238,242,255),26)
        }
        content.addView(lock,LinearLayout.LayoutParams(dp(52),dp(52)).apply { gravity = Gravity.CENTER_HORIZONTAL })
        row(label(WalletLabels.text(language,title), 20f))
        val field = EditText(activity).apply {
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            filters = arrayOf(InputFilter.LengthFilter(policy.digits))
            textSize = 22f; gravity = Gravity.CENTER; isSingleLine = true; isSaveEnabled = false
            if (Build.VERSION.SDK_INT >= 26) {
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                imeOptions = imeOptions or android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            }
            if (Build.VERSION.SDK_INT >= 29) importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO
        }
        pin = field
        val promptText = WalletLabels.text(language,"Enter your ${policy.digits}-digit TRONOXA PIN")
        row(label(promptText, 13f))
        val inputPanel = FrameLayout(activity)
        val boxes = LinearLayout(activity).apply { gravity = Gravity.CENTER }
        val dots = List(policy.digits) { index ->
            label("",18f).also { dot ->
                boxes.addView(dot,LinearLayout.LayoutParams(0,dp(52),1f).apply { if (index > 0) marginStart = dp(7) })
            }
        }
        inputPanel.addView(boxes,FrameLayout.LayoutParams(-1,dp(52)))
        field.alpha = 0f; field.isCursorVisible = false; field.contentDescription = promptText
        inputPanel.addView(field,FrameLayout.LayoutParams(-1,dp(52)))
        row(inputPanel)
        val status = label("", 12f).apply { setTextColor(Color.rgb(230,66,68)) }
        row(status)
        val confirm = Button(activity).apply { text = WalletLabels.text(language,"Confirm"); isAllCaps = false }
        var lockedUntil = policy.lock.until
        fun refresh() {
            val seconds = ((lockedUntil - System.currentTimeMillis() + 999L) / 1000L).coerceAtLeast(0)
            field.isEnabled = !busy && seconds == 0L
            for ((i,dot) in dots.withIndex()) {
                dot.text = if (i < field.length()) "●" else ""
                dot.background = rounded(if (field.isEnabled) white else Color.rgb(247,248,250),13).apply {
                    setStroke(dp(2),if (i == field.length() && field.isEnabled) blue else Color.rgb(217,221,229))
                }
            }
            if (seconds > 0) status.text = "Too many attempts. Try again in ${seconds}s."
            else if (lockedUntil != 0L) { lockedUntil = 0; status.text = "" }
            confirm.isEnabled = !busy && seconds == 0L && field.length() == policy.digits
            confirm.background = rounded(if (confirm.isEnabled) blue else Color.LTGRAY, 26)
            confirm.setTextColor(white)
        }
        fun submit() {
            if (!confirm.isEnabled || finished) return
            val chars = CharArray(field.length()).also { field.text.getChars(0, field.length(), it, 0) }
            field.text.clear(); busy = true; refresh()
            authentication.execute {
                val result = try { runCatching { NativePinVerification.verify(application, chars) }.getOrNull() }
                    finally { chars.fill('\u0000') }
                if (result?.ok == true && policy.biometric) runCatching {
                    val current = NativePinVerification.policy(application)
                    if (current.biometric && current.binding == policy.binding)
                        BiometricGate.bindAfterPin(application, current.binding)
                }
                main.post {
                    if (finished) return@post
                    busy = false
                    if (result == null) { end(NativeAuth.UNAVAILABLE); return@post }
                    if (result.ok) { end(NativeAuth.VERIFIED); return@post }
                    lockedUntil = result.lock.until
                    status.text = WalletLabels.text(language,"Incorrect PIN"); refresh()
                }
            }
        }
        confirm.setOnClickListener { submit() }
        field.setOnEditorActionListener { _, _, _ -> submit(); true }
        field.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = refresh()
            override fun afterTextChanged(value: Editable?) = Unit
        })
        row(confirm)
        row(Button(activity).apply {
            text = WalletLabels.text(language,"Cancel"); isAllCaps = false; setTextColor(blue)
            background = rounded(Color.TRANSPARENT,26).apply { setStroke(dp(1),blue) }
            setOnClickListener { cancel() }
        })
        dialog.setContentView(content)
        dialog.setOnCancelListener { cancel() }
        dialog.setCanceledOnTouchOutside(false)
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.show()
        dialog.window?.setLayout(activity.resources.displayMetrics.widthPixels - dp(44), WindowManager.LayoutParams.WRAP_CONTENT)
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        dialog.window?.setDimAmount(0.48f)
        dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
        refresh()
        if (field.isEnabled) field.requestFocus()
        timer?.let(main::removeCallbacks)
        timer = object : Runnable {
            override fun run() { if (!finished) { refresh(); main.postDelayed(this, 250) } }
        }.also { main.postDelayed(it, 250) }
    }

    private companion object { val authentication = Executors.newSingleThreadExecutor() }
}
