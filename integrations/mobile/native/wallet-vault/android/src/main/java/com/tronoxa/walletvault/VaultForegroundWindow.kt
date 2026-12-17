package com.tronoxa.walletvault

import android.app.KeyguardManager
import android.content.Context
import android.os.PowerManager
import android.os.SystemClock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Retains the existing three-minute window for work already in flight in the background. */
internal class VaultForegroundWindow(private val now: () -> Long = SystemClock::elapsedRealtime) {
    private val initialResume = CountDownLatch(1)
    private var away: Long? = null
    private var closed = false

    @Synchronized fun resume() { closed = false; away = null; initialResume.countDown() }
    @Synchronized fun pause() { if (away == null) away = now() }
    @Synchronized fun close() { closed = true }
    @Synchronized fun usable(): Boolean {
        val left = away
        return initialResume.count == 0L && !closed && (left == null || now() - left < 180_000L)
    }
    fun awaitFirstResume() {
        if (!initialResume.await(30,TimeUnit.SECONDS)) throw ImportFailure(7)
    }
    fun requireOpen(context: Context) {
        awaitFirstResume()
        val power = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        val lock = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (!power.isInteractive || lock.isKeyguardLocked) pause()
        if (!usable()) throw ImportFailure(7)
    }
}
internal val vaultForeground = VaultForegroundWindow()
