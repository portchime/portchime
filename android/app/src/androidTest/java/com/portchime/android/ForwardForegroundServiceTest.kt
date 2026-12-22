package com.portchime.android

import android.app.Notification
import android.app.NotificationManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.portchime.android.service.ForwardForegroundService
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Route
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ForwardForegroundServiceTest {
    private fun waitUntil(timeoutMs: Long = 5_000, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return
            Thread.sleep(50)
        }
        assertTrue("Condition timed out after ${timeoutMs}ms", condition())
    }

    @Test
    fun foregroundServicePostsRedactedNotificationAndActualStopActionWorks() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val app = context.applicationContext as PortchimeApp
        val controller = app.controller
        val notifications = context.getSystemService(NotificationManager::class.java)

        // Ensure identity is ready and a demo host is paired.
        waitUntil { controller.uiState.value.identityStatus == IdentityStatus.Ready }
        if (controller.uiState.value.peers.none { it.label == "fgs-host" }) {
            controller.startPairing("demo:fgs-host", "fgs-host", "192.168.1.42")
            waitUntil { controller.uiState.value.pairState is PairUiState.Comparing }
            controller.confirmPairing(true)
            waitUntil { controller.uiState.value.peers.any { it.label == "fgs-host" } }
        }

        // Open a forward and verify the foreground notification with Stop action appears.
        val relay = Route.Relay("https://relay.example.com")
        controller.openForward("fgs-host", relay, "t3-code", "14773")
        waitUntil {
            controller.uiState.value.forwardPhase == ForwardPhase.Active &&
                controller.uiState.value.activeForward?.port == 14773 &&
                controller.uiState.value.connectionState == ConnectionState.Relayed
        }
        waitUntil {
            notifications.activeNotifications.any {
                it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
            }
        }
        val activeNotif = notifications.activeNotifications.first {
            it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
        }.notification
        assertEquals(Notification.VISIBILITY_PRIVATE, activeNotif.visibility)
        assertNotNull("Lock-screen public version must be redacted", activeNotif.publicVersion)
        val stopAction = activeNotif.actions?.firstOrNull { it.title?.toString() == "Stop" }
        assertNotNull("Foreground notification must expose a Stop action", stopAction)

        // Send the actual PendingIntent from the posted notification action.
        stopAction!!.actionIntent.send()
        waitUntil {
            controller.uiState.value.activeForward == null &&
                controller.uiState.value.forwardPhase == ForwardPhase.Idle &&
                controller.uiState.value.connectionState == ConnectionState.Offline
        }
        waitUntil {
            notifications.activeNotifications.none {
                it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
            }
        }

        // Open again and simulate live revocation; verify foreground service stops and notice shows.
        controller.openForward("fgs-host", relay, "t3-code", "14773")
        waitUntil {
            controller.uiState.value.forwardPhase == ForwardPhase.Active &&
                controller.uiState.value.activeForward?.port == 14773
        }
        waitUntil {
            notifications.activeNotifications.any {
                it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
            }
        }
        controller.simulateConnectionState(ConnectionState.Failed(Failure.Revoked))
        waitUntil {
            controller.uiState.value.activeForward == null &&
                controller.uiState.value.connectionState == ConnectionState.Failed(Failure.Revoked)
        }
        assertEquals(Failure.Revoked, controller.uiState.value.lastTerminationNotice?.failure)
        waitUntil {
            notifications.activeNotifications.none {
                it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
            }
        }

        // Cleanup demo peer and restore clean state.
        runBlocking {
            controller.restoreSimulatedGrants("fgs-host")
        }
        controller.removeLocalHost("fgs-host")
        waitUntil { controller.uiState.value.peers.none { it.label == "fgs-host" } }
        assertNull(controller.uiState.value.activeForward)
    }
}
