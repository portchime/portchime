package com.portchime.android

import android.app.Application
import android.content.Intent
import androidx.core.content.ContextCompat
import com.portchime.android.client.PortchimeBackend
import com.portchime.android.service.ForwardForegroundService
import com.portchime.android.storage.AndroidKeystoreCipher
import com.portchime.android.storage.FilePeerStore
import com.portchime.android.storage.KeystoreIdentityStore
import com.portchime.android.storage.RoutePreferencesStore
import com.portchime.client.Forward
import java.io.File

class PortchimeApp : Application() {
    lateinit var controller: PortchimeController
        private set

    override fun onCreate() {
        super.onCreate()
        PortchimeBackend.initialize(applicationContext)

        val storageDir = File(filesDir, "portchime")
        val identityStore = KeystoreIdentityStore(
            storageFile = File(storageDir, "identity.bin"),
            cipher = AndroidKeystoreCipher(),
        )
        val peerStore = FilePeerStore(File(storageDir, "peers.tsv"))
        val routeStore = RoutePreferencesStore(File(storageDir, "routes.properties"))
        val client = PortchimeBackend.createClient()

        val launcher = object : ForwardServiceLauncher {
            override fun startForwardService(forward: Forward) {
                val intent = ForwardForegroundService.startIntent(
                    context = applicationContext,
                    host = forward.host,
                    service = forward.service,
                    port = forward.port,
                )
                ContextCompat.startForegroundService(applicationContext, intent)
            }

            override fun stopForwardService() {
                applicationContext.stopService(
                    Intent(applicationContext, ForwardForegroundService::class.java),
                )
            }
        }

        controller = PortchimeController(
            identityStore = identityStore,
            peerStore = peerStore,
            routeStore = routeStore,
            client = client,
            serviceLauncher = launcher,
        )
        controller.initialize()
    }
}
