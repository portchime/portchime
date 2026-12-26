package com.portchime.android

import com.portchime.android.client.ClientValidation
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
    data class Comparing(val label: String, val words: String) : PairUiState
    data class Confirming(val words: String, val cancelling: Boolean) : PairUiState
    data class Paired(val label: String) : PairUiState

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
    private var openJob: Job? = null
    private var pairJob: Job? = null
    private var pairCancelJob: Job? = null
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
        openJob?.cancel()
        pairJob?.cancel()
        pairCancelJob?.cancel()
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
            pairCancelJob?.join()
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

    fun startScannedPairing(text: String, label: String) {
        val code = text.substringBefore('/')
        val address = text.substringAfter('/', "")
        if (code.length != 10 || !ClientValidation.isValidDirectAddress(address)) {
            pairError(Failure.InvalidInput, "Scan the QR code shown by Portchime on your Mac.")
            return
        }
        startPairing(code, label, address)
    }

    fun startPairing(code: String, label: String, address: String) {
        when (_uiState.value.pairState) {
            PairUiState.Claiming, is PairUiState.Comparing, is PairUiState.Confirming -> return
            else -> Unit
        }
        if (_uiState.value.forwardPhase != ForwardPhase.Idle) {
            return pairError(Failure.Busy, "Stop the active forward before pairing a new host.")
        }
        val name = label.trim()
        if (!ClientValidation.isValidPairingLabel(name)) {
            return pairError(
                Failure.InvalidInput,
                "Enter a name for the Mac (1 to 32 letters, digits, hyphens, underscores, or periods). " +
                    "Enter the ten digits only in the code field.",
            )
        }
        val digits = ClientValidation.pairingDigits(code) ?: return pairError(Failure.InvalidCode)
        val destination = address.trim()
        if (!ClientValidation.isValidDirectAddress(destination)) {
            return pairError(Failure.InvalidInput, "Enter the address on your Mac, including the port.")
        }

        val generation = ++pairGeneration
        val priorCancel = pairCancelJob
        _uiState.update { it.copy(pairState = PairUiState.Claiming) }
        pairJob = scope.launch {
            priorCancel?.join()
            if (generation != pairGeneration || !ensureIdentityReadyForOperation()) return@launch
            try {
                val comparison = withContext(ioDispatcher) { client.pair(digits, name, destination) }
                if (generation != pairGeneration) return@launch
                _uiState.update { it.copy(pairState = PairUiState.Comparing(name, comparison.words)) }
                val reason = comparison.interrupted.await()
                if (generation == pairGeneration) pairError(reason)
            } catch (e: CancellationException) {
                throw e
            } catch (e: PortchimeException) {
                if (generation != pairGeneration) return@launch
                // Only the local store supplies details (a name conflict or the remaining wait).
                val detail = e.message.takeIf { e.failure == Failure.Conflict || e.failure == Failure.Limit }
                pairError(e.failure, detail)
            } catch (_: Exception) {
                if (generation == pairGeneration) pairError(Failure.PairingFailed)
            }
        }
    }

    fun confirmPairing(matches: Boolean) {
        val current = _uiState.value.pairState as? PairUiState.Comparing ?: return
        val generation = ++pairGeneration
        pairJob?.cancel()
        _uiState.update { it.copy(pairState = PairUiState.Confirming(current.words, cancelling = !matches)) }
        pairJob = scope.launch {
            if (matches && !ensureIdentityReadyForOperation()) return@launch
            if (generation != pairGeneration) return@launch
            if (matches && cancellingPairing()) return@launch pairError(Failure.Cancelled)
            val failure = try {
                withContext(ioDispatcher) { client.confirm(matches) }
                if (matches) null else Failure.Cancelled
            } catch (e: CancellationException) {
                throw e
            } catch (e: PortchimeException) {
                // Stop can hold the command lock or clear the pending vote before
                // confirm starts. Preserve the native outcome once the vote was sent.
                if (cancellingPairing() && (e.failure == Failure.Busy || e.failure == Failure.PairingFailed)) {
                    Failure.Cancelled
                } else {
                    e.failure
                }
            } catch (_: Exception) {
                Failure.PairingFailed
            }
            if (generation != pairGeneration) return@launch
            if (failure == null || failure == Failure.Unconfirmed) {
                // An absent receipt does not undo a successful local save.
                val reloaded = reloadPairedHosts()
                if (generation != pairGeneration) return@launch
                if (!reloaded && failure == null) {
                    return@launch pairError(Failure.Storage, "The Mac was paired. Reopen the app to reload saved hosts.")
                }
            }
            if (failure == null) {
                _uiState.update { it.copy(pairState = PairUiState.Paired(current.label)) }
            } else {
                pairError(failure)
            }
        }
    }

    private fun pairError(failure: Failure, message: String? = null) {
        _uiState.update { it.copy(pairState = PairUiState.Error(failure, userMessage(failure, message))) }
    }

    private suspend fun reloadPairedHosts(): Boolean {
        val peers = withContext(ioDispatcher) {
            runCatching { peerStore.load() }.getOrNull()
        } ?: return false
        val routes = loadRoutesForPeers(peers)
        _uiState.update { it.copy(peers = peers, savedRoutes = routes) }
        return true
    }

    private fun cancellingPairing(): Boolean =
        (_uiState.value.pairState as? PairUiState.Confirming)?.cancelling == true

    fun cancelPairing() {
        when (val current = _uiState.value.pairState) {
            is PairUiState.Comparing -> confirmPairing(false)
            is PairUiState.Confirming -> if (!current.cancelling) {
                _uiState.update { it.copy(pairState = current.copy(cancelling = true)) }
                // Let confirm report whether the Mac or the phone could already have saved.
                pairCancelJob = scope.launch {
                    withContext(ioDispatcher) { runCatching { client.stop() } }
                }
            }
            PairUiState.Claiming -> {
                resetPairState()
                pairError(Failure.Cancelled)
            }
            else -> Unit
        }
    }

    /**
     * Resets pairing UI state and cancels any pending comparison with the Mac so closing the
     * pairing screen while the Mac is still waiting does not leave the comparison hanging.
     *
     * Teardown is owned by a single sequential [pairCancelJob] that joins any cancelled
     * pairing coroutine before calling `client.stop()`, and reloads durable peers if the
     * user closed the screen during confirmation after a peer save may have committed.
     */
    fun resetPairState() {
        val state = _uiState.value
        val wasConfirming = state.pairState is PairUiState.Confirming
        val hadPending = state.forwardPhase == ForwardPhase.Idle &&
            (state.pairState is PairUiState.Claiming ||
                state.pairState is PairUiState.Comparing ||
                wasConfirming)
        pairGeneration += 1
        val cancelledJob = pairJob
        pairJob = null
        _uiState.update { it.copy(pairState = PairUiState.Idle) }
        if (hadPending || cancelledJob != null) {
            val previousCancel = pairCancelJob
            pairCancelJob = scope.launch {
                previousCancel?.join()
                cancelledJob?.cancelAndJoin()
                if (hadPending && _uiState.value.forwardPhase == ForwardPhase.Idle) {
                    withContext(NonCancellable + ioDispatcher) {
                        runCatching { client.stop() }
                    }
                }
                if (wasConfirming) {
                    withContext(NonCancellable) { reloadPairedHosts() }
                }
            }
        }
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
            pairCancelJob?.join()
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
                Failure.InvalidCode -> "That is not a valid code. Check the ten digits and try again."
                Failure.NotFound -> "Could not find the Mac. The code may have expired or already been used. Check the code, address, and Wi-Fi connection."
                Failure.Ambiguous -> "More than one device uses this code. Nothing was saved. Start again with a new code."
                Failure.WrongCode -> "The code did not match. Nothing was saved. Start again with a new code."
                Failure.Cancelled -> "Pairing cancelled. Nothing was saved."
                Failure.CancelledLate -> "Cancelled after you approved. Nothing was saved here, but the Mac may have saved this phone. Check its screen."
                Failure.OtherCancelled -> "The Mac cancelled pairing. Nothing was saved."
                Failure.Expired -> "The code expired. Nothing was saved. Start again with a new code."
                Failure.Limit -> "Three codes were used in the last 15 minutes. Try again in 15 minutes."
                Failure.Lost -> "The connection was lost. Nothing was saved. Start again with a new code."
                Failure.LostLate -> "The connection was lost after you approved. Nothing was saved here, but the Mac may have saved this phone. Pair again with the same names."
                Failure.Conflict -> "The Mac or its name conflicts with a saved host. Nothing was saved. Check the name and start again with a new code."
                Failure.NotSaved -> "Could not save the Mac, but it may have saved this phone. Check phone storage and pair again with the same names."
                Failure.OtherFailed -> "The Mac could not continue. Nothing was saved. Check its screen."
                Failure.Unconfirmed -> "This phone saved the Mac, but the Mac did not confirm. Check its screen. If it shows an error, pair again with the same names."
                Failure.PairingFailed -> "Pairing did not complete. Check the Mac and try again with a new code."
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
