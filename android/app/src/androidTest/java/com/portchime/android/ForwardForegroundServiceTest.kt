package com.portchime.android

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import com.portchime.android.fake.FakePortchime
import com.portchime.android.service.ForwardForegroundService
import com.portchime.android.storage.AndroidKeystoreCipher
import com.portchime.android.storage.FilePeerStore
import com.portchime.android.storage.KeystoreIdentityStore
import com.portchime.android.storage.RoutePreferencesStore
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Route
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class ForwardForegroundServiceTest {
    // Android 13 and later hide the notification without this permission.
    @get:Rule
    val permission: GrantPermissionRule =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            GrantPermissionRule.grant(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            GrantPermissionRule.grant()
        }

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
        val notifications = context.getSystemService(NotificationManager::class.java)

        val testDir = File(context.cacheDir, "fgs-test-${System.nanoTime()}").apply { mkdirs() }
        val alias = "com.portchime.android.test.fgs.wrap.v1"
        val cipher = AndroidKeystoreCipher(alias).apply { runCatching { deleteKey() } }
        val fake = FakePortchime(stepDelayMs = 25L)
        val testController = PortchimeController(
            identityStore = KeystoreIdentityStore(File(testDir, "identity.bin"), cipher),
            peerStore = FilePeerStore(File(testDir, "peers.tsv")),
            routeStore = RoutePreferencesStore(File(testDir, "routes.properties")),
            client = fake,
            serviceLauncher = app.createServiceLauncher(),
        )
        val originalController = app.swapControllerForTest(testController)
        try {
            testController.initialize()
            waitUntil { testController.uiState.value.identityStatus == IdentityStatus.Ready }

            testController.startPairing("0745380261", "fgs-host", "192.168.1.42:52811")
            waitUntil { testController.uiState.value.pairState is PairUiState.Comparing }
            testController.confirmPairing(true)
            waitUntil { testController.uiState.value.peers.any { it.label == "fgs-host" } }

            // Open a forward and verify the foreground notification with Stop action appears.
            val relay = Route.Relay("https://relay.example.com")
            testController.openForward("fgs-host", relay, "t3-code", "14773")
            waitUntil {
                testController.uiState.value.forwardPhase == ForwardPhase.Active &&
                    testController.uiState.value.activeForward?.port == 14773 &&
                    testController.uiState.value.connectionState == ConnectionState.Relayed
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
                testController.uiState.value.activeForward == null &&
                    testController.uiState.value.forwardPhase == ForwardPhase.Idle &&
                    testController.uiState.value.connectionState == ConnectionState.Offline
            }
            waitUntil {
                notifications.activeNotifications.none {
                    it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
                }
            }

            // Open again and simulate live revocation; verify foreground service stops and notice shows.
            testController.openForward("fgs-host", relay, "t3-code", "14773")
            waitUntil {
                testController.uiState.value.forwardPhase == ForwardPhase.Active &&
                    testController.uiState.value.activeForward?.port == 14773
            }
            waitUntil {
                notifications.activeNotifications.any {
                    it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
                }
            }
            runBlocking { fake.simulateConnectionState(ConnectionState.Failed(Failure.Revoked)) }
            waitUntil {
                testController.uiState.value.activeForward == null &&
                    testController.uiState.value.connectionState == ConnectionState.Failed(Failure.Revoked)
            }
            assertEquals(Failure.Revoked, testController.uiState.value.lastTerminationNotice?.failure)
            waitUntil {
                notifications.activeNotifications.none {
                    it.id == ForwardForegroundService.FOREGROUND_NOTIFICATION_ID
                }
            }
            assertNull(testController.uiState.value.activeForward)
        } finally {
            testController.close()
            app.swapControllerForTest(originalController)
            runCatching { cipher.deleteKey() }
            testDir.deleteRecursively()
        }
    }
}
