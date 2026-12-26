package com.portchime.android.fake

import com.portchime.android.client.ClientValidation
import com.portchime.android.storage.KeystoreIdentityStore
import com.portchime.client.Comparison
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Forward
import com.portchime.client.Peer
import com.portchime.client.PeerStore
import com.portchime.client.Portchime
import com.portchime.client.PortchimeException
import com.portchime.client.Route
import com.portchime.client.Service
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.security.MessageDigest

enum class FakePairScenario {
    Normal,
    Expired,
    WrongCode,
    OtherCancelled,
    Unconfirmed,
    HostUnreachable,
}

data class FakeControlState(
    val pairScenario: FakePairScenario = FakePairScenario.Normal,
    val nextOpenFailure: Failure? = null,
    val nextListFailure: Failure? = null,
)

/**
 * In-memory fake implementation of Portchime for UI development and testing.
 *
 * Covers the edge cases that are hard to trigger on demand against a live host:
 * every ConnectionState, wrong codes, expired comparisons, revoked services,
 * removed devices, and forwards that fail to open.
 */
class FakePortchime(
    private val stepDelayMs: Long = 150L,
) : Portchime {
    private val mutex = Mutex()
    private val _state = MutableStateFlow<ConnectionState>(ConnectionState.Offline)
    override val state: StateFlow<ConnectionState> = _state.asStateFlow()

    private val _controls = MutableStateFlow(FakeControlState())
    val controls: StateFlow<FakeControlState> = _controls.asStateFlow()

    private var started = false
    private var peerStore: PeerStore? = null
    private var pendingPair: PendingPair? = null
    private var activeForward: Forward? = null
    private var nextStopFailure: Failure? = null

    private val hostServices = mutableMapOf<String, MutableList<String>>()
    private val revokedServices = mutableMapOf<String, MutableSet<String>>()
    private val removedHosts = mutableSetOf<String>()

    private data class PendingPair(
        val label: String,
        val publicKey: String,
        val interrupted: CompletableDeferred<Failure>,
        val scenario: FakePairScenario,
    )

    override suspend fun start(identity: ByteArray, peers: PeerStore) {
        if (identity.size != KeystoreIdentityStore.IDENTITY_SEED_BYTES || identity.all { it == 0.toByte() }) {
            throw PortchimeException(Failure.InvalidInput, "Identity must be 32 non-zero bytes.")
        }
        mutex.withLock {
            peerStore = peers
            pendingPair = null
            activeForward = null
            started = true
            _state.value = ConnectionState.Offline
            for (peer in peers.load()) {
                hostServices.putIfAbsent(peer.label, DEFAULT_SERVICES.toMutableList())
            }
        }
    }

    override suspend fun pair(code: String, label: String, address: String): Comparison {
        if (ClientValidation.pairingDigits(code) == null) throw PortchimeException(Failure.InvalidCode)
        if (!ClientValidation.isValidPairingLabel(label) || !ClientValidation.isValidDirectAddress(address)) {
            throw PortchimeException(Failure.InvalidInput)
        }
        if (stepDelayMs > 0) delay(stepDelayMs)

        return mutex.withLock {
            ensureStartedLocked()
            if (pendingPair != null) throw PortchimeException(Failure.Busy)
            val scenario = _controls.value.pairScenario
            if (scenario == FakePairScenario.HostUnreachable) throw PortchimeException(Failure.NotFound)
            val store = checkNotNull(peerStore)
            if (store.countAttempt() != 0) throw PortchimeException(Failure.Limit)
            if (scenario == FakePairScenario.WrongCode) throw PortchimeException(Failure.WrongCode)
            if (scenario == FakePairScenario.Expired) throw PortchimeException(Failure.Expired)
            val publicKey = sha256Hex(address.substringBeforeLast(':'))
            if (store.load().any { (it.label == label) != (it.publicKey == publicKey) }) {
                throw PortchimeException(Failure.Conflict)
            }
            val interrupted = CompletableDeferred<Failure>()
            pendingPair = PendingPair(label, publicKey, interrupted, scenario)
            Comparison("harbor walnut lantern", interrupted)
        }
    }

    suspend fun interruptComparison(reason: Failure) = mutex.withLock {
        val pending = checkNotNull(pendingPair)
        pendingPair = null
        pending.interrupted.complete(reason)
    }

    override suspend fun confirm(matches: Boolean) {
        val pending = mutex.withLock {
            ensureStartedLocked()
            pendingPair ?: throw PortchimeException(Failure.PairingFailed)
        }
        if (stepDelayMs > 0) delay(stepDelayMs)
        mutex.withLock {
            if (pendingPair !== pending) {
                val reason = if (pending.interrupted.isCompleted) pending.interrupted.await() else Failure.CancelledLate
                throw PortchimeException(reason)
            }
            pendingPair = null
            if (!matches) throw PortchimeException(Failure.Cancelled)
            if (pending.scenario == FakePairScenario.OtherCancelled) {
                throw PortchimeException(Failure.OtherCancelled)
            }
            checkNotNull(peerStore).save(Peer(pending.label, pending.publicKey))
            if (pending.scenario == FakePairScenario.Unconfirmed) throw PortchimeException(Failure.Unconfirmed)
            removedHosts.remove(pending.label)
            revokedServices.remove(pending.label)
            hostServices.putIfAbsent(pending.label, DEFAULT_SERVICES.toMutableList())
        }
    }

    override suspend fun services(host: String, route: Route): List<Service> {
        if (!ClientValidation.isValidRoute(route)) {
            throw PortchimeException(Failure.InvalidInput, invalidRouteMessage(route))
        }
        if (stepDelayMs > 0) delay(stepDelayMs)

        return mutex.withLock {
            ensureStartedLocked()
            requireSavedPeerLocked(host)
            if (host in removedHosts) {
                throw PortchimeException(
                    Failure.DeviceRemoved,
                    "This phone was removed from '$host'. Pair again to restore access.",
                )
            }
            val injected = _controls.value.nextListFailure
            if (injected != null) {
                _controls.value = _controls.value.copy(nextListFailure = null)
                throw failureException(injected, host, service = null)
            }
            val all = hostServices.getOrPut(host) { DEFAULT_SERVICES.toMutableList() }
            val revoked = revokedServices[host].orEmpty()
            all.filterNot { it in revoked }.map { Service(it) }
        }
    }

    override suspend fun open(host: String, route: Route, service: String, port: Int): Forward {
        if (!ClientValidation.isValidRoute(route)) {
            throw PortchimeException(Failure.InvalidInput, invalidRouteMessage(route))
        }
        if (port !in 1..65535) {
            throw PortchimeException(Failure.InvalidInput, "Choose a local port between 1 and 65535.")
        }
        if (service.isBlank()) {
            throw PortchimeException(Failure.InvalidInput, "Select a service to open.")
        }

        val initialFailure = mutex.withLock {
            ensureStartedLocked()
            requireSavedPeerLocked(host)
            _state.value = ConnectionState.Connecting
            if (host in removedHosts) {
                activeForward = null
                _state.value = ConnectionState.Offline
                return@withLock Failure.DeviceRemoved
            }
            val injected = _controls.value.nextOpenFailure
            if (injected != null) {
                _controls.value = _controls.value.copy(nextOpenFailure = null)
                activeForward = null
                _state.value = ConnectionState.Offline
                return@withLock injected
            }
            val all = hostServices.getOrPut(host) { DEFAULT_SERVICES.toMutableList() }
            val revoked = revokedServices[host].orEmpty()
            if (service in revoked || service !in all) {
                activeForward = null
                _state.value = ConnectionState.Offline
                return@withLock Failure.Revoked
            }
            null
        }

        if (initialFailure != null) {
            throw failureException(initialFailure, host, service)
        }

        if (stepDelayMs > 0) delay(stepDelayMs)

        return mutex.withLock {
            ensureStartedLocked()
            val forward = Forward(host = host, service = service, port = port)
            activeForward = forward
            _state.value = when (route) {
                is Route.Direct -> ConnectionState.Direct
                is Route.Relay -> ConnectionState.Relayed
            }
            forward
        }
    }

    override suspend fun stop() {
        mutex.withLock {
            val injectedStop = nextStopFailure
            if (injectedStop != null) {
                nextStopFailure = null
                throw PortchimeException(injectedStop, "Simulated teardown failure.")
            }
            pendingPair = null
            activeForward = null
            _state.value = ConnectionState.Offline
        }
    }

    fun setNextStopFailure(failure: Failure?) {
        nextStopFailure = failure
    }

    // --- Interactive test & demo controls (fake mode only) ---

    fun setPairScenario(scenario: FakePairScenario) {
        _controls.value = _controls.value.copy(pairScenario = scenario)
    }

    fun setNextOpenFailure(failure: Failure?) {
        _controls.value = _controls.value.copy(nextOpenFailure = failure)
    }

    fun setNextListFailure(failure: Failure?) {
        _controls.value = _controls.value.copy(nextListFailure = failure)
    }

    suspend fun simulateConnectionState(next: ConnectionState) {
        mutex.withLock {
            val current = activeForward
            when (next) {
                is ConnectionState.Failed -> {
                    if (current != null) {
                        when (next.reason) {
                            Failure.Revoked -> {
                                revokedServices.getOrPut(current.host) { mutableSetOf() }
                                    .add(current.service)
                            }
                            Failure.DeviceRemoved -> {
                                removedHosts.add(current.host)
                            }
                            else -> Unit
                        }
                    }
                    activeForward = null
                    _state.value = next
                }
                ConnectionState.Offline -> {
                    activeForward = null
                    _state.value = ConnectionState.Offline
                }
                ConnectionState.Connecting,
                ConnectionState.Direct,
                ConnectionState.Relayed -> {
                    if (current != null) {
                        _state.value = next
                    }
                }
            }
        }
    }

    suspend fun restoreSimulatedGrants(host: String) {
        mutex.withLock {
            removedHosts.remove(host)
            revokedServices.remove(host)
            hostServices[host] = DEFAULT_SERVICES.toMutableList()
        }
    }

    private fun ensureStartedLocked() {
        if (!started) {
            throw PortchimeException(Failure.Internal, "Portchime client has not been started.")
        }
    }

    private fun requireSavedPeerLocked(host: String) {
        val store = peerStore
            ?: throw PortchimeException(Failure.Internal, "Peer store is not initialized.")
        if (store.load().none { it.label == host }) {
            throw PortchimeException(
                Failure.InvalidInput,
                "Host '$host' is not paired on this phone.",
            )
        }
    }

    private fun invalidRouteMessage(route: Route): String = when (route) {
        is Route.Direct -> "Enter a numeric host IP and port (for example 192.168.1.42:4242)."
        is Route.Relay -> "Enter an explicit https:// relay URL."
    }

    private fun failureException(failure: Failure, host: String, service: String?): PortchimeException {
        val message = when (failure) {
            Failure.Revoked -> if (service != null) {
                "Access to '$service' on '$host' was revoked."
            } else {
                "Access on '$host' was revoked."
            }
            Failure.DeviceRemoved -> "This phone was removed from '$host'. Pair again to reconnect."
            Failure.PortInUse -> "That local loopback port is already in use by another app."
            Failure.Busy -> "Host '$host' is busy or reached its session limit."
            Failure.Unavailable -> "Could not reach '$host'. Check the route and network connection."
            else -> failure.name
        }
        return PortchimeException(failure, message)
    }

    companion object {
        val DEFAULT_SERVICES = listOf("t3-code", "web-preview", "docs-server")

        private fun sha256Hex(input: String): String {
            return MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }
    }
}
