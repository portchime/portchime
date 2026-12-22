package com.portchime.android

import android.Manifest
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.portchime.android.service.ForwardForegroundService
import com.portchime.android.ui.PortchimeRoot
import com.portchime.android.ui.PortchimeTheme
import com.portchime.client.Route

class MainActivity : ComponentActivity() {
    private data class PendingOpen(
        val host: String,
        val route: Route,
        val service: String,
        val portText: String,
    )

    private var pendingOpen: PendingOpen? = null

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        val controller = (application as PortchimeApp).controller
        val request = pendingOpen
        pendingOpen = null
        if (granted && request != null && areForwardNotificationsEnabled()) {
            controller.setNotificationBlockedMessage(null)
            controller.openForward(request.host, request.route, request.service, request.portText)
        } else {
            controller.setNotificationBlockedMessage(
                "Notifications must be allowed so Portchime can display a persistent Stop control while the forward runs in the background.",
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val controller = (application as PortchimeApp).controller

        setContent {
            PortchimeTheme {
                PortchimeRoot(
                    controller = controller,
                    onRequestOpenForward = { host, route, service, portText ->
                        openForwardWithNotificationCheck(controller, host, route, service, portText)
                    },
                    onOpenNotificationSettings = ::openNotificationSettings,
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        val controller = (application as PortchimeApp).controller
        controller.verifyIdentityIntegrity()
        if (areForwardNotificationsEnabled()) {
            controller.setNotificationBlockedMessage(null)
        }
    }

    private fun openForwardWithNotificationCheck(
        controller: PortchimeController,
        host: String,
        route: Route,
        service: String,
        portText: String,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                pendingOpen = PendingOpen(host, route, service, portText)
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }

        if (!areForwardNotificationsEnabled()) {
            controller.setNotificationBlockedMessage(
                "Portchime notifications or the Active port forward channel are disabled in Android settings. Enable them so the Stop control is visible while forwarding.",
            )
            return
        }

        controller.setNotificationBlockedMessage(null)
        controller.openForward(host, route, service, portText)
    }

    private fun areForwardNotificationsEnabled(): Boolean {
        if (!NotificationManagerCompat.from(this).areNotificationsEnabled()) {
            return false
        }
        val manager = getSystemService(NotificationManager::class.java) ?: return true
        val channel = manager.getNotificationChannel(ForwardForegroundService.CHANNEL_FORWARD)
        return channel == null || channel.importance != NotificationManager.IMPORTANCE_NONE
    }

    private fun openNotificationSettings() {
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
        }
        runCatching { startActivity(intent) }
    }
}
