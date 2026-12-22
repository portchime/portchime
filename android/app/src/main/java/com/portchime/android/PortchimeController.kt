package com.portchime.android

import com.portchime.android.client.ClientValidation
import com.portchime.android.fake.FakeControlState
import com.portchime.android.fake.FakePairScenario
import com.portchime.android.fake.FakePortchime
import com.portchime.android.storage.FilePeerStore
import com.portchime.android.storage.IdentityLoadResult
import com.portchime.android.storage.KeystoreIdentityStore
import com.portchime.android.storage.RoutePreferencesStore
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Forward
import com.portchime.client.Peer
import com.portchime.client.Portchime
import com.portchime.client.PortchimeException
import com.portchime.client.Route
import com.portchime.client.Service
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Arrays

interface ForwardServiceLauncher {
    fun startForwardService(forward: Forward)
    fun stopForwardService()
}

sealed interface IdentityStatus {
    data object Loading : IdentityStatus
    data object Ready : IdentityStatus
    data class KeyUnavailable(val reason: String) : IdentityStatus
}

sealed interface PairUiState {
    data object Idle : PairUiState
    data object Claiming : PairUiState
    data class Comparing(
        val label: String,
        val hostIp: String,
        val code: String,
    ) : PairUiState

    data class Confirming(
        val label: String,
        val code: String,
    ) : PairUiState

    data class Paired(
        val label: String,
        val hostIp: String,
    ) : PairUiState

    data class Error(
        val failure: Failure,
        val message: String,
    ) : PairUiState
}

sealed interface ServicesUiState {
    data object Idle : ServicesUiState
    data object Loading : ServicesUiState
    data class Loaded(val services: List<Service>) : ServicesUiState
    data class Error(val failure: Failure, val message: String) : ServicesUiState
}

data class ActionError(
    val failure: Failure,
    val message: String,
)

data class TerminationNotice(
    val host: String,
    val service: String,
    val failure: Failure,
    val message: String,
)

data class AppUiState(
    val identityStatus: IdentityStatus = IdentityStatus.Loading,
    val peers: List<Peer> = emptyList(),
    val savedRoutes: Map<String, Route> = emptyMap(),
    val connectionState: ConnectionState = ConnectionState.Offline,
    val activeForward: Forward? = null,
    val activeRoute: Route? = null,
    val lastTerminationNotice: TerminationNotice? = null,
    val pairState: PairUiState = PairUiState.Idle,
    val selectedHost: String? = null,
    val servicesState: ServicesUiState = ServicesUiState.Idle,
    val openingService: String? = null,
    val openError: ActionError? = null,
    val fakeControls: FakeControlState? = null,
)

/**
 * Coordinates the Portchime client, Keystore-wrapped identity, durable peers,
 * foreground service lifecycle, and Compose UI state.
 */
class PortchimeController(
    private val identityStore: KeystoreIdentityStore,
    private val peerStore: FilePeerStore,
    private val routeStore: RoutePreferencesStore,
    val client: Portchime,
    private val serviceLauncher: ForwardServiceLauncher,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
) {
    private val _uiState = MutableStateFlow(AppUiState())
    val uiState: StateFlow<AppUiState> = _uiState.asStateFlow()

    private var stateCollectorJob: Job? = null
    private var fakeControlsJob: Job? = null

    fun initialize() {
        startObservers()
        scope.launch {
            loadAndStartIdentity(reset = false)
        }
    }

    fun close() {
        stateCollectorJob?.cancel()
        fakeControlsJob?.cancel()
    }

    fun resetIdentityAndRestart() {
        scope.launch {
            withContext(ioDispatcher) {
                runCatching { client.stop() }
                peerStore.clear()
                routeStore.clear()
            }
            serviceLauncher.stopForwardService()
            _uiState.update {
                it.copy(
                    identityStatus = IdentityStatus.Loading,
                    peers = emptyList(),
                    savedRoutes = emptyMap(),
                    activeForward = null,
                    activeRoute = null,
                    lastTerminationNotice = null,
                    pairState = PairUiState.Idle,
                    selectedHost = null,
                    servicesState = ServicesUiState.Idle,
                    openError = null,
                )
            }
            loadAndStartIdentity(reset = true)
        }
    }

    fun selectHost(host: String?) {
        _uiState.update {
            it.copy(
                selectedHost = host,
                servicesState = ServicesUiState.Idle,
                openError = null,
            )
        }
    }

    fun savedRouteFor(host: String): Route? = routeStore.getRoute(host)

    fun savedPortFor(host: String, service: String): Int {
        return routeStore.getLocalPort(host, service) ?: DEFAULT_LOCAL_PORT
    }

    fun saveRoutePreference(host: String, route: Route) {
        routeStore.saveRoute(host, route)
        _uiState.update { state ->
            state.copy(savedRoutes = state.savedRoutes + (host to route))
        }
    }

    fun startPairing(invitation: String, label: String, hostIp: String) {
        val trimmedLabel = label.trim()
        val trimmedHostIp = hostIp.trim()
        if (_uiState.value.activeForward != null) {
            _uiState.update {
                it.copy(
                    pairState = PairUiState.Error(
                        Failure.Busy,
                        "Stop the active forward before pairing a new host.",
                    ),
                )
            }
            return
        }
        scope.launch {
            _uiState.update { it.copy(pairState = PairUiState.Claiming) }
            try {
                val code = withContext(ioDispatcher) {
                    client.pair(invitation = invitation, label = trimmedLabel, hostIp = trimmedHostIp)
                }
                _uiState.update {
                    it.copy(
                        pairState = PairUiState.Comparing(
                            label = trimmedLabel,
                            hostIp = trimmedHostIp,
                            code = code,
                        ),
                    )
                }
            } catch (e: PortchimeException) {
                _uiState.update {
                    it.copy(
                        pairState = PairUiState.Error(
                            failure = e.failure,
                            message = userMessage(e.failure, e.message),
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        pairState = PairUiState.Error(
                            failure = Failure.Internal,
                            message = "Could not start pairing.",
                        ),
                    )
                }
            }
        }
    }

    fun confirmPairing(matches: Boolean) {
        val current = _uiState.value.pairState as? PairUiState.Comparing ?: return
        scope.launch {
            _uiState.update {
                it.copy(pairState = PairUiState.Confirming(label = current.label, code = current.code))
            }
            try {
                withContext(ioDispatcher) {
                    client.confirm(matches)
                }
                if (!matches) {
                    _uiState.update {
                        it.copy(
                            pairState = PairUiState.Error(
                                failure = Failure.PairingFailed,
                                message = "Pairing declined because the codes did not match. No host was saved. Request a new invitation on your Mac.",
                            ),
                        )
                    }
                    return@launch
                }
                val peers = withContext(ioDispatcher) { peerStore.load() }
                val routes = loadRoutesForPeers(peers)
                _uiState.update {
                    it.copy(
                        peers = peers,
                        savedRoutes = routes,
                        pairState = PairUiState.Paired(label = current.label, hostIp = current.hostIp),
                    )
                }
            } catch (e: PortchimeException) {
                _uiState.update {
                    it.copy(
                        pairState = PairUiState.Error(
                            failure = e.failure,
                            message = userMessage(e.failure, e.message),
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        pairState = PairUiState.Error(
                            failure = Failure.Internal,
                            message = "Pairing did not complete.",
                        ),
                    )
                }
            }
        }
    }

    fun cancelPairing() {
        val shouldStop = _uiState.value.activeForward == null &&
            (_uiState.value.pairState is PairUiState.Claiming ||
                _uiState.value.pairState is PairUiState.Comparing ||
                _uiState.value.pairState is PairUiState.Confirming)
        _uiState.update { it.copy(pairState = PairUiState.Idle) }
        if (shouldStop) {
            scope.launch {
                withContext(ioDispatcher) {
                    runCatching { client.stop() }
                }
            }
        }
    }

    fun resetPairState() {
        _uiState.update { it.copy(pairState = PairUiState.Idle) }
    }

    fun loadServices(host: String, route: Route) {
        if (!ClientValidation.isValidRoute(route)) {
            val message = when (route) {
                is Route.Direct -> "Enter a numeric Mac IP and port (for example 192.168.1.42:4242)."
                is Route.Relay -> "Enter an explicit https:// relay URL."
            }
            _uiState.update {
                it.copy(servicesState = ServicesUiState.Error(Failure.InvalidInput, message))
            }
            return
        }
        saveRoutePreference(host, route)
        scope.launch {
            _uiState.update { it.copy(servicesState = ServicesUiState.Loading, openError = null) }
            try {
                val list = withContext(ioDispatcher) {
                    client.services(host, route)
                }
                _uiState.update {
                    it.copy(servicesState = ServicesUiState.Loaded(list))
                }
            } catch (e: PortchimeException) {
                _uiState.update {
                    it.copy(
                        servicesState = ServicesUiState.Error(
                            failure = e.failure,
                            message = userMessage(e.failure, e.message),
                        ),
                    )
                }
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        servicesState = ServicesUiState.Error(
                            failure = Failure.Internal,
                            message = "Could not load services.",
                        ),
                    )
                }
            }
        }
    }

    fun openForward(host: String, route: Route, service: String, portText: String) {
        if (!ClientValidation.isValidRoute(route)) {
            val message = when (route) {
                is Route.Direct -> "Enter a numeric Mac IP and port (for example 192.168.1.42:4242)."
                is Route.Relay -> "Enter an explicit https:// relay URL."
            }
            _uiState.update { it.copy(openError = ActionError(Failure.InvalidInput, message)) }
            return
        }
        val port = ClientValidation.parsePort(portText)
        if (port == null) {
            _uiState.update {
                it.copy(
                    openError = ActionError(
                        Failure.InvalidInput,
                        "Enter a local port between 1 and 65535.",
                    ),
                )
            }
            return
        }

        saveRoutePreference(host, route)
        routeStore.saveLocalPort(host, service, port)

        scope.launch {
            _uiState.update {
                it.copy(
                    openingService = service,
                    openError = null,
                    lastTerminationNotice = null,
                )
            }
            try {
                if (_uiState.value.activeForward != null) {
                    withContext(ioDispatcher) { client.stop() }
                    serviceLauncher.stopForwardService()
                }
                val forward = withContext(ioDispatcher) {
                    client.open(host = host, route = route, service = service, port = port)
                }
                _uiState.update {
                    it.copy(
                        activeForward = forward,
                        activeRoute = route,
                        openingService = null,
                        openError = null,
                    )
                }
                serviceLauncher.startForwardService(forward)
            } catch (e: PortchimeException) {
                _uiState.update {
                    it.copy(
                        activeForward = null,
                        activeRoute = null,
                        openingService = null,
                        openError = ActionError(
                            failure = e.failure,
                            message = userMessage(e.failure, e.message),
                        ),
                    )
                }
                serviceLauncher.stopForwardService()
            } catch (_: Exception) {
                _uiState.update {
                    it.copy(
                        activeForward = null,
                        activeRoute = null,
                        openingService = null,
                        openError = ActionError(
                            failure = Failure.Internal,
                            message = "Could not open forward for '$service'.",
                        ),
                    )
                }
                serviceLauncher.stopForwardService()
            }
        }
    }

    fun stopForward() {
        scope.launch {
            withContext(ioDispatcher) {
                runCatching { client.stop() }
            }
            _uiState.update {
                it.copy(
                    activeForward = null,
                    activeRoute = null,
                    openingService = null,
                    openError = null,
                )
            }
            serviceLauncher.stopForwardService()
        }
    }

    fun dismissTerminationNotice() {
        _uiState.update { it.copy(lastTerminationNotice = null) }
    }

    fun removeLocalHost(label: String) {
        scope.launch {
            val active = _uiState.value.activeForward
            if (active != null && active.host == label) {
                withContext(ioDispatcher) { runCatching { client.stop() } }
                serviceLauncher.stopForwardService()
            }
            val peers = withContext(ioDispatcher) {
                peerStore.remove(label)
                routeStore.removeHost(label)
                peerStore.load()
            }
            val routes = loadRoutesForPeers(peers)
            _uiState.update {
                it.copy(
                    peers = peers,
                    savedRoutes = routes,
                    activeForward = if (it.activeForward?.host == label) null else it.activeForward,
                    activeRoute = if (it.activeForward?.host == label) null else it.activeRoute,
                    selectedHost = if (it.selectedHost == label) null else it.selectedHost,
                    servicesState = if (it.selectedHost == label) ServicesUiState.Idle else it.servicesState,
                )
            }
        }
    }

    // --- Fake backend simulation hooks (no-op when using real Rust client) ---

    fun setFakePairScenario(scenario: FakePairScenario) {
        (client as? FakePortchime)?.setPairScenario(scenario)
    }

    fun setFakeNextOpenFailure(failure: Failure?) {
        (client as? FakePortchime)?.setNextOpenFailure(failure)
    }

    fun setFakeNextListFailure(failure: Failure?) {
        (client as? FakePortchime)?.setNextListFailure(failure)
    }

    fun simulateConnectionState(next: ConnectionState) {
        val fake = client as? FakePortchime ?: return
        scope.launch {
            withContext(ioDispatcher) {
                fake.simulateConnectionState(next)
            }
        }
    }

    fun restoreSimulatedGrants(host: String) {
        val fake = client as? FakePortchime ?: return
        scope.launch {
            withContext(ioDispatcher) {
                fake.restoreSimulatedGrants(host)
            }
            val route = routeStore.getRoute(host)
            if (route != null && _uiState.value.selectedHost == host) {
                loadServices(host, route)
            }
        }
    }

    private fun startObservers() {
        stateCollectorJob?.cancel()
        stateCollectorJob = scope.launch {
            client.state.collect { nextState ->
                var stopService = false
                _uiState.update { current ->
                    when (nextState) {
                        is ConnectionState.Failed -> {
                            stopService = true
                            val active = current.activeForward
                            val notice = if (active != null) {
                                TerminationNotice(
                                    host = active.host,
                                    service = active.service,
                                    failure = nextState.reason,
                                    message = terminationMessage(active.host, active.service, nextState.reason),
                                )
                            } else {
                                current.lastTerminationNotice
                            }
                            current.copy(
                                connectionState = nextState,
                                activeForward = null,
                                activeRoute = null,
                                lastTerminationNotice = notice,
                            )
                        }
                        ConnectionState.Offline -> {
                            if (current.activeForward != null) {
                                stopService = true
                            }
                            current.copy(
                                connectionState = nextState,
                                activeForward = null,
                                activeRoute = null,
                            )
                        }
                        else -> current.copy(connectionState = nextState)
                    }
                }
                if (stopService) {
                    serviceLauncher.stopForwardService()
                }
            }
        }

        fakeControlsJob?.cancel()
        val fake = client as? FakePortchime
        if (fake != null) {
            fakeControlsJob = scope.launch {
                fake.controls.collect { controls ->
                    _uiState.update { it.copy(fakeControls = controls) }
                }
            }
        }
    }

    private suspend fun loadAndStartIdentity(reset: Boolean) {
        val result = withContext(ioDispatcher) {
            if (reset) identityStore.resetAndCreate() else identityStore.loadOrCreate()
        }
        when (result) {
            is IdentityLoadResult.Unavailable -> {
                _uiState.update {
                    it.copy(
                        identityStatus = IdentityStatus.KeyUnavailable(result.reason),
                        activeForward = null,
                        activeRoute = null,
                    )
                }
            }
            is IdentityLoadResult.Ready -> {
                val seed = result.seed
                try {
                    val peers = withContext(ioDispatcher) {
                        client.start(seed, peerStore)
                        peerStore.load()
                    }
                    val routes = loadRoutesForPeers(peers)
                    _uiState.update {
                        it.copy(
                            identityStatus = IdentityStatus.Ready,
                            peers = peers,
                            savedRoutes = routes,
                        )
                    }
                } catch (e: PortchimeException) {
                    _uiState.update {
                        it.copy(
                            identityStatus = IdentityStatus.KeyUnavailable(
                                userMessage(e.failure, e.message),
                            ),
                        )
                    }
                } catch (_: Exception) {
                    _uiState.update {
                        it.copy(
                            identityStatus = IdentityStatus.KeyUnavailable(
                                "Could not initialize the Portchime client.",
                            ),
                        )
                    }
                } finally {
                    Arrays.fill(seed, 0)
                }
            }
        }
    }

    private fun loadRoutesForPeers(peers: List<Peer>): Map<String, Route> {
        val map = mutableMapOf<String, Route>()
        for (peer in peers) {
            val saved = routeStore.getRoute(peer.label)
            if (saved != null) {
                map[peer.label] = saved
            }
        }
        return map
    }

    companion object {
        const val DEFAULT_LOCAL_PORT = 13773

        fun userMessage(failure: Failure, raw: String?): String {
            if (!raw.isNullOrBlank() && raw != failure.name) {
                return raw
            }
            return when (failure) {
                Failure.InvalidInput -> "Check your input and try again."
                Failure.Expired -> "Invitation expired. Request a new invitation on your Mac."
                Failure.PairingFailed -> "Pairing failed. Check the comparison code and request a new invitation."
                Failure.Storage -> "Could not save local state. Check device storage and try again."
                Failure.Unavailable -> "Could not reach the host. Check your route and network connection."
                Failure.Revoked -> "Access to this service was revoked by the Mac."
                Failure.DeviceRemoved -> "This phone was removed by the Mac. Pair again to reconnect."
                Failure.PortInUse -> "That local loopback port is already in use. Choose another port."
                Failure.Busy -> "The host is busy or reached its session limit. Try again shortly."
                Failure.Internal -> "An internal client error occurred."
            }
        }

        fun terminationMessage(host: String, service: String, failure: Failure): String {
            return when (failure) {
                Failure.Revoked -> "Forward for '$service' on '$host' stopped because the Mac revoked access to this service."
                Failure.DeviceRemoved -> "Forward for '$service' on '$host' stopped because this phone was removed from '$host'. Pair again to restore access."
                Failure.Unavailable -> "Forward for '$service' on '$host' stopped because the host became unreachable."
                Failure.Busy -> "Forward for '$service' on '$host' stopped because the host reached its session limit."
                else -> "Forward for '$service' on '$host' stopped (${failure.name})."
            }
        }
    }
}
