package com.portchime.client

import android.content.Context
import androidx.annotation.Keep
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

@Keep
internal class NativeFailure(message: String) : Exception(message)

@Keep
internal class PairStore(private val peers: PeerStore, private val label: String) {
    val interrupted = CompletableDeferred<Failure>()

    @Volatile
    var rejection: PortchimeException? = null
        private set

    fun attempt(): Boolean {
        rejection = try {
            val minutes = peers.countAttempt()
            if (minutes == 0) null else {
                val unit = if (minutes == 1) "minute" else "minutes"
                PortchimeException(
                    Failure.Limit,
                    "Three codes were used in the last 15 minutes. Try again in $minutes $unit.",
                )
            }
        } catch (_: Exception) {
            PortchimeException(Failure.Storage)
        }
        return rejection == null
    }

    fun ended(reason: String): Boolean = interrupted.complete(Failure.valueOf(reason))

    fun accepts(key: String): Boolean {
        rejection = try {
            val saved = peers.load()
            when {
                saved.any { it.label == label && it.publicKey != key } ->
                    PortchimeException(Failure.Conflict, "That name belongs to another Mac. Nothing was saved. Choose a new name and code.")
                saved.any { it.publicKey == key && it.label != label } ->
                    PortchimeException(Failure.Conflict, "This Mac is already paired. Nothing was saved. Use its saved name and a new code.")
                else -> null
            }
        } catch (_: Exception) {
            PortchimeException(Failure.Storage)
        }
        return rejection == null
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

    fun initialize(context: Context) = NativeBridge.initialize(context)

    private suspend fun <T> execute(retainsResource: Boolean = false, action: () -> T): T = command.withLock {
        if (stopping.isLocked) throw PortchimeException(Failure.Busy)
        var completed = false
        try {
            supervisorScope {
                val call = async(Dispatchers.IO) { action().also { completed = true } }
                try {
                    call.await()
                } catch (cancelled: CancellationException) {
                    // Signal before the scope joins its blocking JNI child.
                    nativeInterrupt()
                    throw cancelled
                }
            }
        } catch (cancelled: CancellationException) {
            withContext(NonCancellable + Dispatchers.IO) {
                // Cancellation can win the race to deliver a successful result.
                // A cancelled refresh must leave an existing forward alone.
                val release = retainsResource && completed
                nativeFinishStop(release)
                if (release) status.value = ConnectionState.Offline
            }
            throw cancelled
        } catch (error: NativeFailure) {
            throw PortchimeException(Failure.valueOf(error.message!!))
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

    override suspend fun pair(code: String, label: String, address: String) = execute(retainsResource = true) {
        val binding = PairStore(peers(), label)
        try {
            Comparison(nativePair(code, label, address, binding), binding.interrupted)
        } catch (error: NativeFailure) {
            throw binding.rejection ?: error
        }
    }

    override suspend fun confirm(matches: Boolean) = execute { nativeConfirm(matches) }

    override suspend fun services(host: String, route: Route) = execute {
        nativeServices(pin(host), route.address(), route is Route.Relay)
            .lineSequence().filter { it.isNotEmpty() }.map(::Service).toList()
    }

    override suspend fun open(host: String, route: Route, service: String, port: Int) = execute(retainsResource = true) {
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
                nativeFinishStop(true)
                status.value = ConnectionState.Offline
            }
        }
    }

    private external fun nativeStart(identity: ByteArray)
    private external fun nativePair(code: String, label: String, address: String, peers: PairStore): String
    private external fun nativeConfirm(matches: Boolean)
    private external fun nativeServices(pin: String, address: String, relay: Boolean): String
    private external fun nativeOpen(pin: String, address: String, relay: Boolean, service: String, port: Int)
    private external fun nativeInterrupt()
    private external fun nativeFinishStop(release: Boolean)
}
