package com.portchime.client

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import androidx.annotation.Keep
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

@Keep
internal class NativeFailure(message: String) : Exception(message)

@Keep
private class PairStore(private val peers: PeerStore, private val label: String) {
    fun accepts(key: String): Boolean = try {
        peers.load().none { (it.label == label) != (it.publicKey == key) }
    } catch (_: Exception) {
        false
    }

    fun save(key: String): Boolean = try {
        peers.save(Peer(label, key))
        true
    } catch (_: Exception) {
        false
    }
}

/** One application owns the identity and the default network callback for the life of the process. */
@Keep
object NativePortchime : Portchime {
    private val command = Mutex()
    private val stopping = Mutex()
    private val status = MutableStateFlow<ConnectionState>(ConnectionState.Offline)
    override val state = status.asStateFlow()
    private var store: PeerStore? = null
    private var initialized = false

    @Synchronized
    fun initialize(context: Context) {
        if (initialized) return
        val application = context.applicationContext
        NativeBridge.initialize(application)
        val manager = application.getSystemService(ConnectivityManager::class.java)
        manager.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = nativeNetworkChange()
            override fun onLost(network: Network) = nativeNetworkChange()
        })
        initialized = true
    }

    private suspend fun <T> execute(action: () -> T): T = withContext(Dispatchers.IO) {
        if (!command.tryLock()) throw PortchimeException(Failure.Busy)
        try {
            if (stopping.isLocked) throw PortchimeException(Failure.Busy)
            action()
        } catch (error: NativeFailure) {
            throw PortchimeException(Failure.valueOf(error.message!!))
        } finally {
            command.unlock()
        }
    }

    private fun peers() = store ?: throw PortchimeException(Failure.Storage)

    private fun pin(host: String): String {
        val saved = try {
            peers().load()
        } catch (_: Exception) {
            throw PortchimeException(Failure.Storage)
        }
        return saved.singleOrNull { it.label == host }?.publicKey
            ?: throw PortchimeException(Failure.DeviceRemoved)
    }

    private fun Route.address() = when (this) {
        is Route.Direct -> address
        is Route.Relay -> url
    }

    override suspend fun start(identity: ByteArray, peers: PeerStore) = execute {
        nativeStart(identity)
        store = peers
        status.value = ConnectionState.Offline
    }

    override suspend fun pair(invitation: String, label: String, hostIp: String) = execute {
        nativePair(invitation, label, hostIp, PairStore(peers(), label))
    }

    override suspend fun confirm(matches: Boolean) = execute { nativeConfirm(matches) }

    override suspend fun services(host: String, route: Route) = execute {
        nativeServices(pin(host), route.address(), route is Route.Relay)
            .lineSequence().filter { it.isNotEmpty() }.map(::Service).toList()
    }

    override suspend fun open(host: String, route: Route, service: String, port: Int) = execute {
        if (status.value != ConnectionState.Offline && status.value !is ConnectionState.Failed) {
            throw PortchimeException(Failure.Busy)
        }
        val key = pin(host)
        status.value = ConnectionState.Connecting
        try {
            nativeOpen(key, route.address(), route is Route.Relay, service, port)
            Forward(host, service, port)
        } catch (error: NativeFailure) {
            status.value = ConnectionState.Offline
            throw error
        }
    }

    // Offline is terminal for the foreground service. Keep showing Connecting
    // between attempts as long as the native worker still owns the port.
    private fun report(event: String): Boolean {
        status.value = when (event) {
            "Direct" -> ConnectionState.Direct
            "Relayed" -> ConnectionState.Relayed
            "Connecting" -> ConnectionState.Connecting
            else -> ConnectionState.Failed(Failure.valueOf(event))
        }
        return true
    }

    override suspend fun stop() = withContext(NonCancellable + Dispatchers.IO) {
        stopping.withLock {
            // An in-flight command holds the mutex until its native call returns.
            nativeInterrupt()
            command.withLock {
                nativeFinishStop()
                status.value = ConnectionState.Offline
            }
        }
    }

    private external fun nativeStart(identity: ByteArray)
    private external fun nativePair(invitation: String, label: String, hostIp: String, peers: PairStore): String
    private external fun nativeConfirm(matches: Boolean)
    private external fun nativeServices(pin: String, address: String, relay: Boolean): String
    private external fun nativeOpen(pin: String, address: String, relay: Boolean, service: String, port: Int)
    private external fun nativeInterrupt()
    private external fun nativeFinishStop()
    private external fun nativeNetworkChange()
}
