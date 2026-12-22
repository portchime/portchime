package com.portchime.android

import com.portchime.android.client.ClientValidation
import com.portchime.android.fake.FakeControlState
import com.portchime.android.fake.FakePairScenario
import com.portchime.android.fake.FakePortchime
import com.portchime.android.storage.FilePeerStore
import com.portchime.android.storage.IdentityCheckResult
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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.Arrays

interface ForwardServiceLauncher {
    fun startForwardService(forward: Forward)
    fun stopForwardService()
}

sealed interface IdentityStatus {
    data object Loading : IdentityStatus
    data object Ready : IdentityStatus
    data class RecoverableError(val reason: String) : IdentityStatus
    data class KeyUnavailable(val reason: String) : IdentityStatus
}

enum class ForwardPhase {
    Idle,
    Opening,
    Active,
    Stopping,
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
    val forwardPhase: ForwardPhase = ForwardPhase.Idle,
    val activeForward: Forward? = null,
    val activeRoute: Route? = null,
    val isStopping: Boolean = false,
    val stopError: String? = null,
    val homeError: String? = null,
    val notificationBlockedMessage: String? = null,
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

    private val lifecycleMutex = Mutex()
    private var stateCollectorJob: Job? = null
    private var fakeControlsJob: Job? = null
    private var openJob: Job? = null
    private var pairJob: Job? = null
    private var servicesJob: Job? = null

    private var pairGeneration: Long = 0L
    private var servicesGeneration: Long = 0L

    fun initialize() {
        startObservers()
        scope.launch {
            lifecycleMutex.withLock {
                loadAndStartIdentityLocked(reset = false)
            }
        }
    }

    fun retryInitialize() {
        scope.launch {
            lifecycleMutex.withLock {
                _uiState.update { it.copy(identityStatus = IdentityStatus.Loading, homeError = null) }
                loadAndStartIdentityLocked(reset = false)
            }
        }
    }

    fun close() {
        stateCollectorJob?.cancel()
        fakeControlsJob?.cancel()
        openJob?.cancel()
        pairJob?.cancel()
        servicesJob?.cancel()
    }

    /**
     * Re-verifies that the wrapped identity and its Android Keystore key are still intact.
     * On confirmed key loss, tears down active client state and requires explicit re-enrollment.
     */
    fun verifyIdentityIntegrity() {
        if (_uiState.value.identityStatus != IdentityStatus.Ready) return
        scope.launch {
            val check = withContext(ioDispatcher) { identityStore.verifyAvailable() }
            when (check) {
                IdentityCheckResult.Available -> Unit
                is IdentityCheckResult.KeyLost -> handleKeyLoss(check.reason)
                is IdentityCheckResult.TemporaryError -> {
                    _uiState.update {
                        it.copy(identityStatus = IdentityStatus.RecoverableError(check.reason))
                    }
                }
            }
        }
    }

    fun resetIdentityAndRestart() {
        scope.launch {
            openJob?.cancelAndJoin()
            pairJob?.cancelAndJoin()
            servicesJob?.cancelAndJoin()
            lifecycleMutex.withLock {
                val teardownFailure = withContext(ioDispatcher) {
                    runCatching { client.stop() }.exceptionOrNull()
                }
                if (teardownFailure != null) {
                    _uiState.update {
                        it.copy(
                            identityStatus = IdentityStatus.RecoverableError(
                                "Could not stop the active client before resetting identity. Retry when ready.",
                            ),
                        )
                    }
                    return@withLock
                }
                serviceLauncher.stopForwardService()

                val clearError = withContext(ioDispatcher) {
                    runCatching {
                        peerStore.clear()
                        routeStore.clear()
                    }.exceptionOrNull()
                }
                if (clearError != null) {
                    _uiState.update {
                        it.copy(
                            identityStatus = IdentityStatus.RecoverableError(
                                clearError.message ?: "Could not clear saved peers before resetting identity.",
                            ),
                        )
                    }
                    return@withLock
                }

                _uiState.update {
                    it.copy(
                        identityStatus = IdentityStatus.Loading,
                        peers = emptyList(),
                        savedRoutes = emptyMap(),
                        forwardPhase = ForwardPhase.Idle,
                        activeForward = null,
                        activeRoute = null,
                        isStopping = false,
                        stopError = null,
                        homeError = null,
                        notificationBlockedMessage = null,
                        lastTerminationNotice = null,
                        pairState = PairUiState.Idle,
                        selectedHost = null,
                        servicesState = ServicesUiState.Idle,
                        openingService = null,
                        openError = null,
                    )
                }
                loadAndStartIdentityLocked(reset = true)
            }
        }
    }

    fun selectHost(host: String?) {
        servicesGeneration += 1
        servicesJob?.cancel()
        servicesJob = null
        _uiState.update {
            it.copy(
                selectedHost = host,
                servicesState = ServicesUiState.Idle,
                openError = null,
                notificationBlockedMessage = null,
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

    fun setNotificationBlockedMessage(message: String?) {
        _uiState.update { it.copy(notificationBlockedMessage = message) }
    }

    fun dismissHomeError() {
        _uiState.update { it.copy(homeError = null) }
    }

    fun startPairing(invitation: String, label: String, hostIp: String) {
        val trimmedLabel = label.trim()
        val trimmedHostIp = hostIp.trim()
        if (_uiState.value.forwardPhase != ForwardPhase.Idle) {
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
        val generation = ++pairGeneration
        pairJob?.cancel()
        pairJob = scope.launch {
            if (!ensureIdentityReadyForOperation()) return@launch
            _uiState.update { it.copy(pairState = PairUiState.Claiming) }
            try {
                val code = withContext(ioDispatcher) {
                    client.pair(invitation = invitation, label = trimmedLabel, hostIp = trimmedHostIp)
                }
                if (generation != pairGeneration) {
                    if (_uiState.value.forwardPhase == ForwardPhase.Idle) {
                        withContext(NonCancellable + ioDispatcher) { runCatching { client.stop() } }
                    }
                    return@launch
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
            } catch (e: CancellationException) {
                if (_uiState.value.forwardPhase == ForwardPhase.Idle) {
                    withContext(NonCancellable + ioDispatcher) { runCatching { client.stop() } }
                }
                throw e
            } catch (e: PortchimeException) {
                if (generation != pairGeneration) return@launch
                _uiState.update {
                    it.copy(
                        pairState = PairUiState.Error(
                            failure = e.failure,
                            message = userMessage(e.failure, e.message),
                        ),
                    )
                }
            } catch (_: Exception) {
                if (generation != pairGeneration) return@launch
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
        val generation = ++pairGeneration
        pairJob?.cancel()
        pairJob = scope.launch {
            if (!ensureIdentityReadyForOperation()) return@launch
            _uiState.update {
                it.copy(pairState = PairUiState.Confirming(label = current.label, code = current.code))
            }
            try {
                withContext(ioDispatcher) {
                    client.confirm(matches)
                }
                if (generation != pairGeneration) return@launch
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
            } catch (e: CancellationException) {
                throw e
            } catch (e: PortchimeException) {
                if (generation != pairGeneration) return@launch
                _uiState.update {
                    it.copy(
                        pairState = PairUiState.Error(
                            failure = e.failure,
                            message = userMessage(e.failure, e.message),
                        ),
                    )
                }
            } catch (_: Exception) {
                if (generation != pairGeneration) return@launch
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
        val hadPending = _uiState.value.forwardPhase == ForwardPhase.Idle &&
            (_uiState.value.pairState is PairUiState.Claiming ||
                _uiState.value.pairState is PairUiState.Comparing ||
                _uiState.value.pairState is PairUiState.Confirming)
        pairGeneration += 1
        pairJob?.cancel()
        pairJob = null
        _uiState.update { it.copy(pairState = PairUiState.Idle) }
        if (hadPending) {
            scope.launch {
                withContext(ioDispatcher) {
                    runCatching { client.stop() }
                }
            }
        }
    }

    fun resetPairState() {
        pairGeneration += 1
        pairJob?.cancel()
        pairJob = null
        _uiState.update { it.copy(pairState = PairUiState.Idle) }
    }

    fun loadServices(host: String, route: Route) {
        if (!ClientValidation.isValidRoute(route)) {
            val message = when (route) {
                is Route.Direct -> "Enter a numeric Mac IP and port (for example 192.168.1.42:4242 or [::1]:4242)."
                is Route.Relay -> "Enter an explicit https:// relay URL."
            }
            _uiState.update {
                it.copy(servicesState = ServicesUiState.Error(Failure.InvalidInput, message))
            }
            return
        }
        saveRoutePreference(host, route)
        val generation = ++servicesGeneration
        servicesJob?.cancel()
        servicesJob = scope.launch {
            if (!ensureIdentityReadyForOperation()) return@launch
            _uiState.update { it.copy(servicesState = ServicesUiState.Loading, openError = null) }
            try {
                val list = withContext(ioDispatcher) {
                    client.services(host, route)
                }
                if (generation != servicesGeneration || _uiState.value.selectedHost != host) {
                    return@launch
                }
                _uiState.update {
                    it.copy(servicesState = ServicesUiState.Loaded(list))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: PortchimeException) {
                if (generation != servicesGeneration || _uiState.value.selectedHost != host) {
                    return@launch
                }
                _uiState.update {
                    it.copy(
                        servicesState = ServicesUiState.Error(
                            failure = e.failure,
                            message = userMessage(e.failure, e.message),
                        ),
                    )
                }
            } catch (_: Exception) {
                if (generation != servicesGeneration || _uiState.value.selectedHost != host) {
                    return@launch
                }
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
                is Route.Direct -> "Enter a numeric Mac IP and port (for example 192.168.1.42:4242 or [::1]:4242)."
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
        if (_uiState.value.openingService != null || _uiState.value.isStopping) {
            return
        }

        saveRoutePreference(host, route)
        routeStore.saveLocalPort(host, service, port)

        val pendingForward = Forward(host = host, service = service, port = port)
        openJob = scope.launch {
            lifecycleMutex.withLock {
                if (!ensureIdentityReadyForOperation()) return@withLock

                if (_uiState.value.activeForward != null) {
                    val stoppedPrior = stopClientLocked()
                    if (!stoppedPrior) {
                        _uiState.update {
                            it.copy(
                                openError = ActionError(
                                    Failure.Internal,
                                    "Could not stop the previous forward before opening '$service'.",
                                ),
                            )
                        }
                        return@withLock
                    }
                }

                _uiState.update {
                    it.copy(
                        forwardPhase = ForwardPhase.Opening,
                        activeForward = pendingForward,
                        activeRoute = route,
                        connectionState = ConnectionState.Connecting,
                        openingService = service,
                        openError = null,
                        stopError = null,
                        notificationBlockedMessage = null,
                        lastTerminationNotice = null,
                    )
                }

                // Start the foreground service immediately from this visible user action so
                // backgrounding the app during a slow relay dial cannot reject service startup.
                try {
                    serviceLauncher.startForwardService(pendingForward)
                } catch (_: Exception) {
                    _uiState.update {
                        it.copy(
                            forwardPhase = ForwardPhase.Idle,
                            activeForward = null,
                            activeRoute = null,
                            connectionState = ConnectionState.Offline,
                            openingService = null,
                            openError = ActionError(
                                Failure.Unavailable,
                                "Could not start the foreground service needed to keep the forward running.",
                            ),
                        )
                    }
                    return@withLock
                }

                try {
                    val forward = withContext(ioDispatcher) {
                        client.open(host = host, route = route, service = service, port = port)
                    }
                    _uiState.update {
                        it.copy(
                            forwardPhase = ForwardPhase.Active,
                            activeForward = forward,
                            activeRoute = route,
                            connectionState = client.state.value,
                            openingService = null,
                            openError = null,
                        )
                    }
                } catch (e: CancellationException) {
                    withContext(NonCancellable + ioDispatcher) {
                        runCatching { client.stop() }
                    }
                    serviceLauncher.stopForwardService()
                    _uiState.update {
                        it.copy(
                            forwardPhase = ForwardPhase.Idle,
                            activeForward = null,
                            activeRoute = null,
                            connectionState = ConnectionState.Offline,
                            openingService = null,
                        )
                    }
                    throw e
                } catch (e: PortchimeException) {
                    withContext(NonCancellable + ioDispatcher) {
                        runCatching { client.stop() }
                    }
                    serviceLauncher.stopForwardService()
                    _uiState.update {
                        it.copy(
                            forwardPhase = ForwardPhase.Idle,
                            activeForward = null,
                            activeRoute = null,
                            connectionState = ConnectionState.Offline,
                            openingService = null,
                            openError = ActionError(
                                failure = e.failure,
                                message = userMessage(e.failure, e.message),
                            ),
                        )
                    }
                } catch (_: Exception) {
                    withContext(NonCancellable + ioDispatcher) {
                        runCatching { client.stop() }
                    }
                    serviceLauncher.stopForwardService()
                    _uiState.update {
                        it.copy(
                            forwardPhase = ForwardPhase.Idle,
                            activeForward = null,
                            activeRoute = null,
                            connectionState = ConnectionState.Offline,
                            openingService = null,
                            openError = ActionError(
                                failure = Failure.Internal,
                                message = "Could not open forward for '$service'.",
                            ),
                        )
                    }
                }
            }
        }
    }

    fun stopForward() {
        scope.launch {
            stopForwardAndAwait()
        }
    }

    /**
     * Cancels any in-flight open, awaits client teardown, and stops the foreground service only
     * once the client confirms listener release. Returns false if teardown threw an error.
     */
    suspend fun stopForwardAndAwait(): Boolean {
        val pendingOpen = openJob
        if (pendingOpen != null && pendingOpen.isActive) {
            pendingOpen.cancelAndJoin()
        }
        return lifecycleMutex.withLock {
            stopClientLocked()
        }
    }

    fun dismissTerminationNotice() {
        _uiState.update { it.copy(lastTerminationNotice = null) }
    }

    fun removeLocalHost(label: String) {
        scope.launch {
            val activeOpen = openJob
            if (activeOpen != null && activeOpen.isActive && _uiState.value.activeForward?.host == label) {
                activeOpen.cancelAndJoin()
            }
            lifecycleMutex.withLock {
                val active = _uiState.value.activeForward
                if (active != null && active.host == label) {
                    if (!stopClientLocked()) {
                        _uiState.update {
                            it.copy(homeError = "Could not stop the active forward for '$label' before removing it.")
                        }
                        return@withLock
                    }
                }
                val result = withContext(ioDispatcher) {
                    runCatching {
                        peerStore.remove(label)
                        routeStore.removeHost(label)
                        peerStore.load()
                    }
                }
                result.onSuccess { peers ->
                    val routes = loadRoutesForPeers(peers)
                    val clearingSelected = _uiState.value.selectedHost == label
                    if (clearingSelected) {
                        servicesGeneration += 1
                        servicesJob?.cancel()
                    }
                    _uiState.update {
                        it.copy(
                            peers = peers,
                            savedRoutes = routes,
                            homeError = null,
                            selectedHost = if (clearingSelected) null else it.selectedHost,
                            servicesState = if (clearingSelected) ServicesUiState.Idle else it.servicesState,
                        )
                    }
                }.onFailure { error ->
                    _uiState.update {
                        it.copy(homeError = error.message ?: "Could not remove '$label' from storage.")
                    }
                }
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

    private suspend fun stopClientLocked(): Boolean {
        _uiState.update {
            it.copy(
                forwardPhase = if (it.activeForward != null) ForwardPhase.Stopping else ForwardPhase.Idle,
                isStopping = true,
                stopError = null,
            )
        }
        return try {
            withContext(ioDispatcher) {
                client.stop()
            }
            _uiState.update {
                it.copy(
                    forwardPhase = ForwardPhase.Idle,
                    activeForward = null,
                    activeRoute = null,
                    connectionState = ConnectionState.Offline,
                    openingService = null,
                    isStopping = false,
                    stopError = null,
                    openError = null,
                )
            }
            serviceLauncher.stopForwardService()
            true
        } catch (e: PortchimeException) {
            _uiState.update {
                it.copy(
                    forwardPhase = if (it.activeForward != null) ForwardPhase.Active else ForwardPhase.Idle,
                    isStopping = false,
                    stopError = userMessage(e.failure, e.message) + " Tap Stop to retry.",
                )
            }
            false
        } catch (_: Exception) {
            _uiState.update {
                it.copy(
                    forwardPhase = if (it.activeForward != null) ForwardPhase.Active else ForwardPhase.Idle,
                    isStopping = false,
                    stopError = "Could not confirm that the local listener stopped. Tap Stop to retry.",
                )
            }
            false
        }
    }

    private suspend fun ensureIdentityReadyForOperation(): Boolean {
        val check = withContext(ioDispatcher) { identityStore.verifyAvailable() }
        return when (check) {
            IdentityCheckResult.Available -> true
            is IdentityCheckResult.KeyLost -> {
                handleKeyLoss(check.reason)
                false
            }
            is IdentityCheckResult.TemporaryError -> {
                _uiState.update {
                    it.copy(identityStatus = IdentityStatus.RecoverableError(check.reason))
                }
                false
            }
        }
    }

    private suspend fun handleKeyLoss(reason: String) {
        openJob?.cancel()
        pairJob?.cancel()
        servicesJob?.cancel()
        withContext(NonCancellable + ioDispatcher) {
            runCatching { client.stop() }
        }
        serviceLauncher.stopForwardService()
        _uiState.update {
            it.copy(
                identityStatus = IdentityStatus.KeyUnavailable(reason),
                forwardPhase = ForwardPhase.Idle,
                activeForward = null,
                activeRoute = null,
                connectionState = ConnectionState.Offline,
                openingService = null,
                isStopping = false,
                pairState = PairUiState.Idle,
            )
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
                                forwardPhase = ForwardPhase.Idle,
                                activeForward = null,
                                activeRoute = null,
                                openingService = null,
                                isStopping = false,
                                lastTerminationNotice = notice,
                            )
                        }
                        ConnectionState.Offline -> {
                            // Ignore the initial Offline value while openForward is still running
                            // or while stopClientLocked is explicitly coordinating teardown.
                            if (current.forwardPhase == ForwardPhase.Opening ||
                                current.forwardPhase == ForwardPhase.Stopping
                            ) {
                                current
                            } else {
                                if (current.activeForward != null) {
                                    stopService = true
                                }
                                current.copy(
                                    connectionState = nextState,
                                    forwardPhase = ForwardPhase.Idle,
                                    activeForward = null,
                                    activeRoute = null,
                                )
                            }
                        }
                        ConnectionState.Connecting,
                        ConnectionState.Direct,
                        ConnectionState.Relayed -> {
                            current.copy(connectionState = nextState)
                        }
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

    private suspend fun loadAndStartIdentityLocked(reset: Boolean) {
        val result = withContext(ioDispatcher) {
            if (reset) {
                identityStore.resetAndCreate()
            } else {
                identityStore.loadOrCreate(hasExistingPeers = peerStore.hasPersistedState())
            }
        }
        when (result) {
            is IdentityLoadResult.KeyLost -> {
                _uiState.update {
                    it.copy(
                        identityStatus = IdentityStatus.KeyUnavailable(result.reason),
                        forwardPhase = ForwardPhase.Idle,
                        activeForward = null,
                        activeRoute = null,
                    )
                }
            }
            is IdentityLoadResult.TemporaryError -> {
                _uiState.update {
                    it.copy(
                        identityStatus = IdentityStatus.RecoverableError(result.reason),
                        forwardPhase = ForwardPhase.Idle,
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
                            identityStatus = IdentityStatus.RecoverableError(
                                userMessage(e.failure, e.message),
                            ),
                        )
                    }
                } catch (_: Exception) {
                    _uiState.update {
                        it.copy(
                            identityStatus = IdentityStatus.RecoverableError(
                                "Could not initialize the Portchime client. Retry to try again.",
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
