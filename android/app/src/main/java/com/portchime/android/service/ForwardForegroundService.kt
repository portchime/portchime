package com.portchime.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.portchime.android.ForwardPhase
import com.portchime.android.MainActivity
import com.portchime.android.PortchimeApp
import com.portchime.android.PortchimeController
import com.portchime.android.R
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Forward
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Foreground service that keeps an open Portchime forward alive while the user switches to
 * another app (such as stock T3 Code) and exposes a persistent Stop control in the notification.
 *
 * Uses foregroundServiceType="specialUse" because Android 15 caps dataSync at six hours per
 * 24-hour window and Portchime does not use Bluetooth, USB, NFC, or CompanionDeviceManager.
 */
class ForwardForegroundService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var observerJob: Job? = null
    private var stopJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val controller = (application as PortchimeApp).controller
        when (intent?.action) {
            ACTION_STOP -> {
                val active = controller.uiState.value.activeForward
                if (active != null) {
                    val stoppingNotification = buildForwardNotification(
                        forward = active,
                        state = controller.uiState.value.connectionState,
                        phase = ForwardPhase.Stopping,
                        stopError = null,
                    )
                    ServiceCompat.startForeground(
                        this,
                        FOREGROUND_NOTIFICATION_ID,
                        stoppingNotification,
                        foregroundServiceType(),
                    )
                }
                stopJob?.cancel()
                stopJob = serviceScope.launch {
                    val stopped = controller.stopForwardAndAwait()
                    if (stopped) {
                        stopSelfCleanly()
                    } else {
                        val current = controller.uiState.value
                        val stillActive = current.activeForward
                        if (stillActive != null) {
                            updateNotification(
                                buildForwardNotification(
                                    forward = stillActive,
                                    state = current.connectionState,
                                    phase = current.forwardPhase,
                                    stopError = current.stopError,
                                ),
                            )
                        } else {
                            stopSelfCleanly()
                        }
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val uiState = controller.uiState.value
                val forward = uiState.activeForward ?: forwardFromIntent(intent)
                if (forward == null) {
                    stopSelfCleanly()
                    return START_NOT_STICKY
                }
                val notification = buildForwardNotification(
                    forward = forward,
                    state = uiState.connectionState,
                    phase = uiState.forwardPhase,
                    stopError = uiState.stopError,
                )
                ServiceCompat.startForeground(
                    this,
                    FOREGROUND_NOTIFICATION_ID,
                    notification,
                    foregroundServiceType(),
                )
                observeController(controller, initialForward = forward)
                return START_NOT_STICKY
            }
            else -> {
                stopSelfCleanly()
                return START_NOT_STICKY
            }
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        val controller = (application as? PortchimeApp)?.controller
        serviceScope.launch {
            controller?.stopForwardAndAwait()
            stopSelfCleanly()
        }
    }

    override fun onDestroy() {
        observerJob?.cancel()
        stopJob?.cancel()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun observeController(controller: PortchimeController, initialForward: Forward) {
        observerJob?.cancel()
        var lastKnownForward = initialForward
        observerJob = serviceScope.launch {
            controller.uiState.collect { uiState ->
                val active = uiState.activeForward
                if (active != null && uiState.forwardPhase != ForwardPhase.Idle) {
                    lastKnownForward = active
                    updateNotification(
                        buildForwardNotification(
                            forward = active,
                            state = uiState.connectionState,
                            phase = uiState.forwardPhase,
                            stopError = uiState.stopError,
                        ),
                    )
                    return@collect
                }
                when (val connection = uiState.connectionState) {
                    is ConnectionState.Failed -> {
                        postTerminationAlert(lastKnownForward, connection.reason)
                        stopSelfCleanly()
                    }
                    ConnectionState.Offline -> {
                        if (uiState.forwardPhase == ForwardPhase.Idle) {
                            stopSelfCleanly()
                        }
                    }
                    else -> Unit
                }
            }
        }
    }

    private fun stopSelfCleanly() {
        observerJob?.cancel()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureChannels() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val forwardChannel = NotificationChannel(
            CHANNEL_FORWARD,
            getString(R.string.forward_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.forward_channel_description)
            setShowBadge(false)
        }
        val alertChannel = NotificationChannel(
            CHANNEL_ALERT,
            getString(R.string.alert_channel_name),
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = getString(R.string.alert_channel_description)
        }
        manager.createNotificationChannel(forwardChannel)
        manager.createNotificationChannel(alertChannel)
    }

    private fun buildForwardNotification(
        forward: Forward,
        state: ConnectionState,
        phase: ForwardPhase,
        stopError: String?,
    ): Notification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ForwardForegroundService::class.java).apply {
                action = ACTION_STOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val statusLabel = when {
            phase == ForwardPhase.Stopping -> "Stopping..."
            stopError != null -> "Stop failed - retry"
            phase == ForwardPhase.Opening -> "Connecting"
            state == ConnectionState.Direct -> "Direct"
            state == ConnectionState.Relayed -> "Relayed"
            state == ConnectionState.Connecting -> "Connecting"
            state == ConnectionState.Offline -> "Stopped"
            state is ConnectionState.Failed -> "Failed"
            else -> "Active"
        }

        val publicNotification = NotificationCompat.Builder(this, CHANNEL_FORWARD)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle(getString(R.string.app_name))
            .setContentText("Port forward active")
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()

        // Keep lock-screen notification redacted via VISIBILITY_PRIVATE and publicVersion.
        return NotificationCompat.Builder(this, CHANNEL_FORWARD)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("${forward.service} on ${forward.host} ($statusLabel)")
            .setContentText("127.0.0.1:${forward.port}")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openAppIntent)
            .addAction(
                android.R.drawable.ic_media_pause,
                getString(R.string.action_stop),
                stopIntent,
            )
            .build()
    }

    private fun updateNotification(notification: Notification) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(FOREGROUND_NOTIFICATION_ID, notification)
    }

    private fun postTerminationAlert(forward: Forward, reason: Failure) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val openAppIntent = PendingIntent.getActivity(
            this,
            2,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val title = when (reason) {
            Failure.Revoked -> "Forward stopped - access revoked"
            Failure.DeviceRemoved -> "Forward stopped - phone removed"
            else -> "Forward stopped"
        }
        val body = PortchimeController.terminationMessage(forward.host, forward.service, reason)
        val publicAlert = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setContentTitle(getString(R.string.app_name))
            .setContentText("Forward stopped")
            .setAutoCancel(true)
            .build()
        val alert = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicAlert)
            .setAutoCancel(true)
            .setContentIntent(openAppIntent)
            .build()
        manager.notify(ALERT_NOTIFICATION_ID, alert)
    }

    private fun foregroundServiceType(): Int {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
    }

    private fun forwardFromIntent(intent: Intent): Forward? {
        val host = intent.getStringExtra(EXTRA_HOST) ?: return null
        val service = intent.getStringExtra(EXTRA_SERVICE) ?: return null
        val port = intent.getIntExtra(EXTRA_PORT, -1)
        if (port !in 1..65535) return null
        return Forward(host = host, service = service, port = port)
    }

    companion object {
        const val ACTION_START = "com.portchime.android.action.START_FORWARD"
        const val ACTION_STOP = "com.portchime.android.action.STOP_FORWARD"
        const val EXTRA_HOST = "host"
        const val EXTRA_SERVICE = "service"
        const val EXTRA_PORT = "port"

        const val CHANNEL_FORWARD = "portchime_forward"
        const val CHANNEL_ALERT = "portchime_alerts"
        const val FOREGROUND_NOTIFICATION_ID = 1001
        const val ALERT_NOTIFICATION_ID = 1002

        fun startIntent(context: Context, host: String, service: String, port: Int): Intent {
            return Intent(context, ForwardForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_HOST, host)
                putExtra(EXTRA_SERVICE, service)
                putExtra(EXTRA_PORT, port)
            }
        }
    }
}
