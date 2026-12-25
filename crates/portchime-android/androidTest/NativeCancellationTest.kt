package com.portchime.client

import androidx.test.platform.app.InstrumentationRegistry
import com.portchime.android.IdentityStatus
import com.portchime.android.PortchimeApp
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test

// Run in a disposable test process because the native client owns one identity.
class NativeCancellationTest {
    @Test
    fun cancellationInterruptsListAndOpenBeforeTheirNetworkTimeouts() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val app = context.applicationContext as PortchimeApp
        // Let the application finish installing its store before substituting the fixture.
        withTimeout(10000) {
            app.controller.uiState.first { it.identityStatus !is IdentityStatus.Loading }
        }
        val client = NativePortchime
        client.initialize(context)
        val peers = object : PeerStore {
            override fun load() = listOf(Peer("mac", "58" + "66".repeat(31)))
            override fun countAttempt() = error("Unexpected pairing")
            override fun save(peer: Peer) = error("Unexpected pairing")
        }
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        client.start(seed, peers)
        seed.fill(0)

        val local = InetAddress.getByName("127.0.0.1")
        val port = ServerSocket(0, 1, local).use { it.localPort }
        try {
            for (open in listOf(false, true, false)) {
                DatagramSocket(0, local).use { silent ->
                    val route = Route.Direct("127.0.0.1:${silent.localPort}")
                    val job = launch(Dispatchers.IO) {
                        if (open) client.open("mac", route, "web", port)
                        else client.services("mac", route)
                    }
                    // Only cancel after the native dial has actually started.
                    silent.soTimeout = 5000
                    silent.receive(DatagramPacket(ByteArray(1500), 1500))
                    withTimeout(3000) { job.cancelAndJoin() }
                    check(client.state.value == ConnectionState.Offline)
                    ServerSocket(port, 1, local).close()
                }
            }
        } finally {
            client.stop()
        }
    }
}
