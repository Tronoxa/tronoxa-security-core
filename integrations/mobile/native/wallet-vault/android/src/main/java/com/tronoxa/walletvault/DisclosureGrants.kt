package com.tronoxa.walletvault

import android.os.SystemClock
import java.util.UUID

/** In-process bearer receipts. A backup receipt can never authorize an export or a signature. */
internal class DisclosureGrants(private val now: () -> Long = SystemClock::elapsedRealtime) {
    private data class Grant(val token: String, val id: String, val scope: String, var deadline: Long,
        var backupOwner: String? = null, var verifyOwner: String? = null, var advanced: Boolean = false)
    private var grant: Grant? = null
    private var suspendedAt: Long? = null

    @Synchronized fun foreground() {
        val left = suspendedAt
        if (left != null && now() - left >= 60_000L) grant = null
        suspendedAt = null
    }
    @Synchronized fun background() { if (suspendedAt == null) suspendedAt = now() }
    @Synchronized fun isForeground() = suspendedAt == null
    @Synchronized fun clear() { grant = null }

    @Synchronized fun issue(id: String, scope: String): String {
        require(id.isNotEmpty() && scope in setOf("export", "backup") && suspendedAt == null)
        val token = UUID.randomUUID().toString()
        grant = Grant(token, id, scope, now() + 180_000L)
        return token
    }

    @Synchronized fun authorize(token: String, id: String, mode: String, owner: String): Boolean {
        val g = grant ?: return false
        if (suspendedAt != null || token != g.token || id != g.id) return false
        when (mode) {
            "export", "backup" -> {
                if (g.scope != mode || (g.backupOwner != null && owner != g.backupOwner)) return false
                if (g.backupOwner == null && now() >= g.deadline) return false
                g.backupOwner = owner
            }
            "verify" -> {
                if (g.scope != "backup" || !g.advanced || (g.verifyOwner != null && owner != g.verifyOwner)) return false
                if (g.verifyOwner == null && now() >= g.deadline) return false
                g.verifyOwner = owner
            }
            else -> return false
        }
        return true
    }

    @Synchronized fun advance(token: String, id: String, owner: String): Boolean {
        if (!authorize(token, id, "backup", owner)) return false
        val g = grant ?: return false
        g.advanced = true
        g.verifyOwner = null
        g.deadline = now() + 180_000L
        return true
    }

    @Synchronized fun release(owner: String) {
        val g = grant ?: return
        if (g.verifyOwner == owner) { g.verifyOwner = null; g.advanced = false }
        if (g.backupOwner == owner && !g.advanced) grant = null
    }
}
internal val walletDisclosure = DisclosureGrants()
