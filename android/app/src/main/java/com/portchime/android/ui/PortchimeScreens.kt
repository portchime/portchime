package com.portchime.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.portchime.android.ActionError
import com.portchime.android.AppUiState
import com.portchime.android.ForwardPhase
import com.portchime.android.IdentityStatus
import com.portchime.android.PairUiState
import com.portchime.android.PortchimeController
import com.portchime.android.ServicesUiState
import com.portchime.android.TerminationNotice
import com.portchime.android.fake.FakeControlState
import com.portchime.android.fake.FakePairScenario
import com.portchime.android.fake.FakePortchime
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Forward
import com.portchime.client.Peer
import com.portchime.client.Route

enum class Screen {
    Home,
    Pair,
    HostServices,
}

@Composable
fun PortchimeRoot(
    controller: PortchimeController,
    onRequestOpenForward: (host: String, route: Route, service: String, portText: String) -> Unit,
    onOpenNotificationSettings: () -> Unit,
) {
    val uiState by controller.uiState.collectAsStateWithLifecycle()
    var screen by rememberSaveable { mutableStateOf(Screen.Home) }

    when (val identity = uiState.identityStatus) {
        IdentityStatus.Loading -> {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator()
                    Spacer(modifier = Modifier.height(12.dp))
                    Text("Unlocking client identity...")
                }
            }
        }
        is IdentityStatus.RecoverableError -> {
            IdentityErrorScreen(
                title = "Could not start Portchime",
                reason = identity.reason,
                allowRetry = true,
                onRetry = controller::retryInitialize,
                onResetIdentity = {
                    controller.resetIdentityAndRestart()
                    screen = Screen.Home
                },
            )
        }
        is IdentityStatus.KeyUnavailable -> {
            IdentityErrorScreen(
                title = "Client identity unavailable",
                reason = identity.reason,
                allowRetry = false,
                onRetry = {},
                onResetIdentity = {
                    controller.resetIdentityAndRestart()
                    screen = Screen.Home
                },
            )
        }
        IdentityStatus.Ready -> {
            when (screen) {
                Screen.Home -> HomeScreen(
                    state = uiState,
                    onPairClick = {
                        controller.resetPairState()
                        screen = Screen.Pair
                    },
                    onOpenHost = { host ->
                        controller.selectHost(host)
                        screen = Screen.HostServices
                    },
                    onRemoveHost = controller::removeLocalHost,
                    onStopForward = controller::stopForward,
                    onDismissNotice = controller::dismissTerminationNotice,
                    onDismissHomeError = controller::dismissHomeError,
                    onSimulateState = controller::simulateConnectionState,
                    onSetFakePairScenario = controller::setFakePairScenario,
                    onSetFakeOpenFailure = controller::setFakeNextOpenFailure,
                    onSetFakeListFailure = controller::setFakeNextListFailure,
                )
                Screen.Pair -> PairScreen(
                    pairState = uiState.pairState,
                    hasActiveForward = uiState.forwardPhase != ForwardPhase.Idle,
                    isFakeBackend = uiState.fakeControls != null,
                    onBack = {
                        controller.cancelPairing()
                        screen = Screen.Home
                    },
                    onStopForward = controller::stopForward,
                    onSubmitInvitation = { invitation, label, hostIp ->
                        controller.startPairing(invitation, label, hostIp)
                    },
                    onConfirm = controller::confirmPairing,
                    onOpenPairedHost = { label ->
                        controller.selectHost(label)
                        controller.resetPairState()
                        screen = Screen.HostServices
                    },
                    onTryAgain = controller::resetPairState,
                )
                Screen.HostServices -> {
                    val host = uiState.selectedHost
                    if (host == null) {
                        screen = Screen.Home
                    } else {
                        HostServicesScreen(
                            host = host,
                            state = uiState,
                            initialRoute = controller.savedRouteFor(host),
                            savedPortFor = { service -> controller.savedPortFor(host, service) },
                            onBack = {
                                controller.selectHost(null)
                                screen = Screen.Home
                            },
                            onLoadServices = { route -> controller.loadServices(host, route) },
                            onOpenService = { route, service, portText ->
                                onRequestOpenForward(host, route, service, portText)
                            },
                            onStopForward = controller::stopForward,
                            onOpenNotificationSettings = onOpenNotificationSettings,
                            onPairAgain = {
                                controller.resetPairState()
                                screen = Screen.Pair
                            },
                            onRestoreFakeGrants = { controller.restoreSimulatedGrants(host) },
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun IdentityErrorScreen(
    title: String,
    reason: String,
    allowRetry: Boolean,
    onRetry: () -> Unit,
    onResetIdentity: () -> Unit,
) {
    var confirmReset by remember { mutableStateOf(false) }

    Scaffold(
        topBar = { TopAppBar(title = { Text("Portchime") }) },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                ),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                    Text(
                        text = reason,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }
            if (allowRetry) {
                Button(
                    onClick = onRetry,
                    modifier = Modifier.testTag("retry_identity_button"),
                ) {
                    Text("Retry")
                }
                Text(
                    text = "If storage or Keystore cannot be recovered, you can explicitly reset the identity and pair again.",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(
                    onClick = { confirmReset = true },
                    modifier = Modifier.testTag("reset_identity_button"),
                ) {
                    Text("Reset identity and pair again")
                }
            } else {
                Text(
                    text = "Portchime will not silently generate a replacement key. Resetting clears saved hosts on this phone so you can pair again with a new identity.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Button(
                    onClick = { confirmReset = true },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                    ),
                    modifier = Modifier.testTag("reset_identity_button"),
                ) {
                    Text("Reset identity and pair again")
                }
            }
        }
    }

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Reset client identity?") },
            text = {
                Text("This removes the old identity and saved hosts on this phone. You will need to pair again with each Mac.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmReset = false
                        onResetIdentity()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Text("Reset")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeScreen(
    state: AppUiState,
    onPairClick: () -> Unit,
    onOpenHost: (String) -> Unit,
    onRemoveHost: (String) -> Unit,
    onStopForward: () -> Unit,
    onDismissNotice: () -> Unit,
    onDismissHomeError: () -> Unit,
    onSimulateState: (ConnectionState) -> Unit,
    onSetFakePairScenario: (FakePairScenario) -> Unit,
    onSetFakeOpenFailure: (Failure?) -> Unit,
    onSetFakeListFailure: (Failure?) -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Portchime") },
                actions = {
                    TextButton(
                        onClick = onPairClick,
                        modifier = Modifier.testTag("pair_mac_action"),
                    ) {
                        Text("Pair Mac")
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Spacer(modifier = Modifier.height(4.dp))
                ConnectionBannerCard(
                    activeForward = state.activeForward,
                    forwardPhase = state.forwardPhase,
                    connectionState = state.connectionState,
                    isStopping = state.isStopping,
                    stopError = state.stopError,
                    terminationNotice = state.lastTerminationNotice,
                    onStopForward = onStopForward,
                    onDismissNotice = onDismissNotice,
                )
            }

            if (state.homeError != null) {
                item {
                    ErrorCard(
                        title = "Action failed",
                        message = state.homeError,
                        tag = "home_error_card",
                        actionLabel = "Dismiss",
                        onAction = onDismissHomeError,
                    )
                }
            }

            item {
                Text(
                    text = "Paired hosts",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }

            if (state.peers.isEmpty()) {
                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "No Macs paired yet",
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Text(
                                text = "Pair on the same Wi-Fi as your Mac by scanning its invitation QR code. After pairing, you can reach your Mac directly or through a relay.",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Button(
                                onClick = onPairClick,
                                modifier = Modifier.testTag("empty_pair_button"),
                            ) {
                                Text("Pair a Mac")
                            }
                        }
                    }
                }
            } else {
                items(state.peers, key = { it.label }) { peer ->
                    HostCard(
                        peer = peer,
                        route = state.savedRoutes[peer.label],
                        isActiveHost = state.activeForward?.host == peer.label,
                        onOpen = { onOpenHost(peer.label) },
                        onRemove = { onRemoveHost(peer.label) },
                    )
                }
            }

            if (state.fakeControls != null) {
                item {
                    FakeSimulationCard(
                        controls = state.fakeControls,
                        hasActiveForward = state.forwardPhase == ForwardPhase.Active,
                        onSimulateState = onSimulateState,
                        onSetPairScenario = onSetFakePairScenario,
                        onSetOpenFailure = onSetFakeOpenFailure,
                        onSetListFailure = onSetFakeListFailure,
                    )
                }
            }

            item { Spacer(modifier = Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun ConnectionBannerCard(
    activeForward: Forward?,
    forwardPhase: ForwardPhase,
    connectionState: ConnectionState,
    isStopping: Boolean,
    stopError: String?,
    terminationNotice: TerminationNotice?,
    onStopForward: () -> Unit,
    onDismissNotice: () -> Unit,
) {
    val context = LocalContext.current

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("connection_status_card"),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (activeForward != null) {
                            "${activeForward.service} on ${activeForward.host}"
                        } else {
                            "No active forward"
                        },
                        style = MaterialTheme.typography.titleMedium,
                    )
                    ConnectionStatePill(state = connectionState)
                }
                if (activeForward != null) {
                    val endpoint = "127.0.0.1:${activeForward.port}"
                    Text(
                        text = when (forwardPhase) {
                            ForwardPhase.Opening -> "Opening local loopback address: $endpoint"
                            ForwardPhase.Stopping -> "Stopping forward on $endpoint..."
                            else -> "Local loopback address: $endpoint"
                        },
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.testTag("active_forward_address"),
                    )
                    if (stopError != null) {
                        Text(
                            text = stopError,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                            modifier = Modifier.testTag("stop_error_text"),
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                val manager = context.getSystemService(ClipboardManager::class.java)
                                manager?.setPrimaryClip(ClipData.newPlainText("Portchime address", endpoint))
                            },
                            enabled = forwardPhase == ForwardPhase.Active,
                        ) {
                            Text("Copy address")
                        }
                        Button(
                            onClick = onStopForward,
                            enabled = !isStopping,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                            ),
                            modifier = Modifier.testTag("stop_forward_button"),
                        ) {
                            Text(if (isStopping) "Stopping..." else "Stop")
                        }
                    }
                } else {
                    Text(
                        text = "Open a granted service on a paired host to start a local loopback forward.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }

        if (terminationNotice != null) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("termination_notice_card"),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = when (terminationNotice.failure) {
                            Failure.Revoked -> "Service access revoked"
                            Failure.DeviceRemoved -> "Phone removed from host"
                            else -> "Forward stopped"
                        },
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                    Text(
                        text = terminationNotice.message,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                    TextButton(onClick = onDismissNotice) {
                        Text("Dismiss")
                    }
                }
            }
        }
    }
}

@Composable
fun ConnectionStatePill(state: ConnectionState) {
    val (label, bg, fg) = when (state) {
        ConnectionState.Offline -> Triple("Offline", Color(0xFFE2E8F0), Color(0xFF1E293B))
        ConnectionState.Connecting -> Triple("Connecting", Color(0xFFFEF3C7), Color(0xFF92400E))
        ConnectionState.Direct -> Triple("Direct", Color(0xFFDCFCE7), Color(0xFF166534))
        ConnectionState.Relayed -> Triple("Relayed", Color(0xFFDBEAFE), Color(0xFF1E40AF))
        is ConnectionState.Failed -> {
            val text = when (state.reason) {
                Failure.Revoked -> "Revoked"
                Failure.DeviceRemoved -> "Removed"
                else -> "Failed"
            }
            Triple(text, Color(0xFFFEE2E2), Color(0xFF991B1B))
        }
    }
    Surface(
        color = bg,
        shape = RoundedCornerShape(999.dp),
    ) {
        Text(
            text = label,
            color = fg,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier
                .padding(horizontal = 10.dp, vertical = 4.dp)
                .testTag("connection_state_pill"),
        )
    }
}

@Composable
private fun HostCard(
    peer: Peer,
    route: Route?,
    isActiveHost: Boolean,
    onOpen: () -> Unit,
    onRemove: () -> Unit,
) {
    val routeSummary = when (route) {
        is Route.Direct -> "Direct: ${route.address}"
        is Route.Relay -> "Relay: ${route.url}"
        null -> "Route not configured yet"
    }
    val shortKey = if (peer.publicKey.length >= 16) {
        "${peer.publicKey.take(8)}...${peer.publicKey.takeLast(8)}"
    } else {
        peer.publicKey
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onOpen)
            .testTag("host_card_${peer.label}"),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = peer.label,
                    style = MaterialTheme.typography.titleMedium,
                )
                if (isActiveHost) {
                    Text(
                        text = "Active",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
            Text(
                text = routeSummary,
                style = MaterialTheme.typography.bodySmall,
            )
            Text(
                text = "Key: $shortKey",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TextButton(onClick = onRemove) {
                    Text("Remove")
                }
                Spacer(modifier = Modifier.width(4.dp))
                Button(onClick = onOpen) {
                    Text("Services")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun PairScreen(
    pairState: PairUiState,
    hasActiveForward: Boolean,
    isFakeBackend: Boolean,
    onBack: () -> Unit,
    onStopForward: () -> Unit,
    onSubmitInvitation: (invitation: String, label: String, hostIp: String) -> Unit,
    onConfirm: (Boolean) -> Unit,
    onOpenPairedHost: (label: String) -> Unit,
    onTryAgain: () -> Unit,
) {
    var label by rememberSaveable { mutableStateOf("laptop") }
    var hostIp by rememberSaveable { mutableStateOf("192.168.1.42") }
    // Keep private invitation text out of saved instance state and clear it on submit/back.
    var manualInvitation by remember { mutableStateOf("") }
    var useCamera by rememberSaveable { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Pair a Mac") },
                navigationIcon = {
                    TextButton(
                        onClick = {
                            manualInvitation = ""
                            onBack()
                        },
                    ) {
                        Text("Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (hasActiveForward) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                    ),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "Stop the active forward before pairing a new host.",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Button(onClick = onStopForward) {
                            Text("Stop active forward")
                        }
                    }
                }
            }

            when (pairState) {
                is PairUiState.Comparing -> {
                    ComparisonCard(
                        label = pairState.label,
                        code = pairState.code,
                        confirming = false,
                        onMatch = { onConfirm(true) },
                        onMismatch = { onConfirm(false) },
                        onCancel = {
                            manualInvitation = ""
                            onBack()
                        },
                    )
                }
                is PairUiState.Confirming -> {
                    ComparisonCard(
                        label = pairState.label,
                        code = pairState.code,
                        confirming = true,
                        onMatch = {},
                        onMismatch = {},
                        onCancel = {
                            manualInvitation = ""
                            onBack()
                        },
                    )
                }
                is PairUiState.Paired -> {
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("pair_success_card"),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "Paired with ${pairState.label}",
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Text(
                                text = "No services are granted yet. Run 'portchime grant' on your Mac, then configure the session route (Direct IP:port or Relay HTTPS URL) to list and forward services.",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Button(
                                onClick = { onOpenPairedHost(pairState.label) },
                                modifier = Modifier.testTag("open_paired_host_button"),
                            ) {
                                Text("Open ${pairState.label}")
                            }
                        }
                    }
                }
                is PairUiState.Claiming -> {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.padding(16.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            CircularProgressIndicator()
                            Text("Connecting to Mac and verifying invitation...")
                        }
                    }
                }
                is PairUiState.Idle,
                is PairUiState.Error -> {
                    if (pairState is PairUiState.Error) {
                        ErrorCard(
                            title = when (pairState.failure) {
                                Failure.Expired -> "Invitation expired"
                                Failure.PairingFailed -> "Pairing did not complete"
                                Failure.Storage -> "Storage conflict"
                                Failure.Unavailable -> "Host unreachable"
                                else -> "Pairing error"
                            },
                            message = pairState.message,
                            tag = "pair_error_card",
                        )
                    }

                    Text(
                        text = "Pair on the same Wi-Fi as your Mac. Run 'portchime pair invite --bind <Mac IP>' on your Mac, then scan the QR code or enter the invitation below.",
                        style = MaterialTheme.typography.bodyMedium,
                    )

                    OutlinedTextField(
                        value = label,
                        onValueChange = { label = it },
                        label = { Text("Host name (local label)") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("pair_label_input"),
                    )

                    OutlinedTextField(
                        value = hostIp,
                        onValueChange = { hostIp = it },
                        label = { Text("Expected Mac LAN IP") },
                        placeholder = { Text("192.168.1.42") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("pair_host_ip_input"),
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = useCamera,
                            onClick = { useCamera = true },
                            label = { Text("Scan QR code") },
                        )
                        FilterChip(
                            selected = !useCamera,
                            onClick = { useCamera = false },
                            label = { Text("Enter invitation") },
                        )
                    }

                    if (useCamera) {
                        QrScannerView(
                            onScanned = { scanned ->
                                useCamera = false
                                onSubmitInvitation(scanned, label, hostIp)
                            },
                        )
                    } else {
                        OutlinedTextField(
                            value = manualInvitation,
                            onValueChange = { manualInvitation = it },
                            label = { Text("Invitation code") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("pair_invitation_input"),
                        )
                        Button(
                            onClick = {
                                val submitted = manualInvitation
                                manualInvitation = ""
                                onTryAgain()
                                onSubmitInvitation(submitted, label, hostIp)
                            },
                            enabled = !hasActiveForward && manualInvitation.isNotBlank(),
                            modifier = Modifier.testTag("pair_submit_button"),
                        ) {
                            Text("Verify invitation")
                        }
                    }

                    if (isFakeBackend) {
                        HorizontalDivider()
                        Text(
                            text = "Simulated invitations (fake backend)",
                            style = MaterialTheme.typography.labelLarge,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = {
                                    onSubmitInvitation("demo:${label.trim().ifEmpty { "laptop" }}", label, hostIp)
                                },
                                modifier = Modifier.testTag("fake_invite_valid"),
                            ) {
                                Text("Valid QR")
                            }
                            OutlinedButton(
                                onClick = {
                                    onSubmitInvitation("${FakePortchime.PREFIX_EXPIRED}sample", label, hostIp)
                                },
                                modifier = Modifier.testTag("fake_invite_expired"),
                            ) {
                                Text("Expired QR")
                            }
                            OutlinedButton(
                                onClick = {
                                    onSubmitInvitation("${FakePortchime.PREFIX_MISMATCH}sample", label, hostIp)
                                },
                                modifier = Modifier.testTag("fake_invite_mismatch"),
                            ) {
                                Text("Remote mismatch")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ComparisonCard(
    label: String,
    code: String,
    confirming: Boolean,
    onMatch: () -> Unit,
    onMismatch: () -> Unit,
    onCancel: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("comparison_card"),
    ) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = "Compare codes on both screens",
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                text = "Run 'portchime pair approve' on '$label' and check that both screens show this exact code.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        MaterialTheme.colorScheme.primaryContainer,
                        RoundedCornerShape(12.dp),
                    )
                    .padding(vertical = 20.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = code,
                    fontSize = 32.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.testTag("comparison_code_text"),
                )
            }
            if (confirming) {
                CircularProgressIndicator()
                Text("Waiting for confirmation on both devices...")
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = onMismatch,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("codes_mismatch_button"),
                    ) {
                        Text("Codes do not match")
                    }
                    Button(
                        onClick = onMatch,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("codes_match_button"),
                    ) {
                        Text("Codes match")
                    }
                }
                TextButton(onClick = onCancel) {
                    Text("Cancel pairing")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HostServicesScreen(
    host: String,
    state: AppUiState,
    initialRoute: Route?,
    savedPortFor: (String) -> Int,
    onBack: () -> Unit,
    onLoadServices: (Route) -> Unit,
    onOpenService: (Route, String, String) -> Unit,
    onStopForward: () -> Unit,
    onOpenNotificationSettings: () -> Unit,
    onPairAgain: () -> Unit,
    onRestoreFakeGrants: () -> Unit,
) {
    var useRelay by rememberSaveable(host) {
        mutableStateOf(initialRoute is Route.Relay)
    }
    var directAddress by rememberSaveable(host) {
        mutableStateOf((initialRoute as? Route.Direct)?.address ?: "")
    }
    var relayUrl by rememberSaveable(host) {
        mutableStateOf((initialRoute as? Route.Relay)?.url ?: "")
    }

    val currentRoute = if (useRelay) {
        Route.Relay(relayUrl.trim())
    } else {
        Route.Direct(directAddress.trim())
    }
    val lifecycleBusy = state.openingService != null || state.isStopping

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(host) },
                navigationIcon = {
                    TextButton(onClick = onBack) {
                        Text("Back")
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Spacer(modifier = Modifier.height(4.dp))
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "Route to $host",
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = !useRelay,
                                onClick = { useRelay = false },
                                label = { Text("Direct") },
                                modifier = Modifier.testTag("route_direct_chip"),
                            )
                            FilterChip(
                                selected = useRelay,
                                onClick = { useRelay = true },
                                label = { Text("Relay") },
                                modifier = Modifier.testTag("route_relay_chip"),
                            )
                        }
                        if (!useRelay) {
                            OutlinedTextField(
                                value = directAddress,
                                onValueChange = { directAddress = it },
                                label = { Text("Mac session IP:port") },
                                placeholder = { Text("192.168.1.42:4242 or [::1]:4242") },
                                singleLine = true,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("route_direct_input"),
                            )
                        } else {
                            OutlinedTextField(
                                value = relayUrl,
                                onValueChange = { relayUrl = it },
                                label = { Text("Approved relay HTTPS URL") },
                                placeholder = { Text("https://relay.example.com") },
                                singleLine = true,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("route_relay_input"),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = { onLoadServices(currentRoute) },
                                modifier = Modifier.testTag("load_services_button"),
                            ) {
                                Text("Load services")
                            }
                            if (state.fakeControls != null) {
                                TextButton(onClick = onRestoreFakeGrants) {
                                    Text("Restore demo grants")
                                }
                            }
                        }
                    }
                }
            }

            if (state.activeForward != null) {
                item {
                    ConnectionBannerCard(
                        activeForward = state.activeForward,
                        forwardPhase = state.forwardPhase,
                        connectionState = state.connectionState,
                        isStopping = state.isStopping,
                        stopError = state.stopError,
                        terminationNotice = null,
                        onStopForward = onStopForward,
                        onDismissNotice = {},
                    )
                }
            }

            if (state.notificationBlockedMessage != null) {
                item {
                    ErrorCard(
                        title = "Notification permission required",
                        message = state.notificationBlockedMessage,
                        tag = "notification_blocked_card",
                        actionLabel = "Open notification settings",
                        onAction = onOpenNotificationSettings,
                    )
                }
            }

            if (state.openError != null) {
                item {
                    OpenErrorCard(
                        error = state.openError,
                        onPairAgain = onPairAgain,
                    )
                }
            }

            when (val services = state.servicesState) {
                ServicesUiState.Idle -> {
                    item {
                        Text(
                            text = "Enter your Mac's Direct session address or approved Relay URL above and tap Load services.",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
                ServicesUiState.Loading -> {
                    item {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            CircularProgressIndicator()
                            Text("Loading granted services...")
                        }
                    }
                }
                is ServicesUiState.Error -> {
                    item {
                        ErrorCard(
                            title = when (services.failure) {
                                Failure.DeviceRemoved -> "Phone removed from $host"
                                Failure.Revoked -> "Access revoked"
                                else -> "Could not list services"
                            },
                            message = services.message,
                            tag = "services_error_card",
                            actionLabel = if (services.failure == Failure.DeviceRemoved) "Pair again" else null,
                            onAction = if (services.failure == Failure.DeviceRemoved) onPairAgain else null,
                        )
                    }
                }
                is ServicesUiState.Loaded -> {
                    if (services.services.isEmpty()) {
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    text = "No services are currently granted to this phone on '$host'. Run 'portchime grant' on your Mac.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.padding(16.dp),
                                )
                            }
                        }
                    } else {
                        items(services.services, key = { it.name }) { service ->
                            val isOpen = state.forwardPhase == ForwardPhase.Active &&
                                state.activeForward?.host == host &&
                                state.activeForward.service == service.name
                            val isOpeningThis = state.openingService == service.name
                            ServiceRowCard(
                                serviceName = service.name,
                                initialPort = savedPortFor(service.name),
                                isOpen = isOpen,
                                isOpeningThis = isOpeningThis,
                                lifecycleBusy = lifecycleBusy,
                                onOpen = { portText ->
                                    onOpenService(currentRoute, service.name, portText)
                                },
                                onStop = onStopForward,
                            )
                        }
                    }
                }
            }

            item { Spacer(modifier = Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun ServiceRowCard(
    serviceName: String,
    initialPort: Int,
    isOpen: Boolean,
    isOpeningThis: Boolean,
    lifecycleBusy: Boolean,
    onOpen: (String) -> Unit,
    onStop: () -> Unit,
) {
    var portText by rememberSaveable(serviceName) { mutableStateOf(initialPort.toString()) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("service_card_$serviceName"),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = serviceName,
                style = MaterialTheme.typography.titleMedium,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                    label = { Text("127.0.0.1 port") },
                    singleLine = true,
                    enabled = !isOpen && !lifecycleBusy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("service_port_$serviceName"),
                )
                if (isOpen) {
                    Button(
                        onClick = onStop,
                        enabled = !lifecycleBusy,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                        ),
                        modifier = Modifier.testTag("service_stop_$serviceName"),
                    ) {
                        Text("Stop")
                    }
                } else {
                    Button(
                        onClick = { onOpen(portText) },
                        enabled = !lifecycleBusy,
                        modifier = Modifier.testTag("service_open_$serviceName"),
                    ) {
                        Text(if (isOpeningThis) "Opening..." else "Open")
                    }
                }
            }
        }
    }
}

@Composable
private fun OpenErrorCard(
    error: ActionError,
    onPairAgain: () -> Unit,
) {
    val title = when (error.failure) {
        Failure.PortInUse -> "Local port in use"
        Failure.Revoked -> "Service revoked"
        Failure.DeviceRemoved -> "Phone removed from host"
        Failure.Busy -> "Host busy"
        Failure.Unavailable -> "Host unreachable"
        else -> "Could not open forward"
    }
    ErrorCard(
        title = title,
        message = error.message,
        tag = "open_error_card",
        actionLabel = if (error.failure == Failure.DeviceRemoved) "Pair again" else null,
        onAction = if (error.failure == Failure.DeviceRemoved) onPairAgain else null,
    )
}

@Composable
private fun ErrorCard(
    title: String,
    message: String,
    tag: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    Card(
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
        ),
        modifier = Modifier
            .fillMaxWidth()
            .testTag(tag),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            if (actionLabel != null && onAction != null) {
                TextButton(onClick = onAction) {
                    Text(actionLabel)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FakeSimulationCard(
    controls: FakeControlState,
    hasActiveForward: Boolean,
    onSimulateState: (ConnectionState) -> Unit,
    onSetPairScenario: (FakePairScenario) -> Unit,
    onSetOpenFailure: (Failure?) -> Unit,
    onSetListFailure: (Failure?) -> Unit,
) {
    var expanded by rememberSaveable { mutableStateOf(false) }

    Card(
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant,
        ),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("fake_controls_card"),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Simulated backend controls",
                    style = MaterialTheme.typography.titleSmall,
                )
                TextButton(onClick = { expanded = !expanded }) {
                    Text(if (expanded) "Hide" else "Show")
                }
            }
            if (expanded) {
                Text(
                    text = "Live connection state (requires an open forward)",
                    style = MaterialTheme.typography.labelMedium,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        enabled = hasActiveForward,
                        onClick = { onSimulateState(ConnectionState.Connecting) },
                    ) { Text("Connecting") }
                    OutlinedButton(
                        enabled = hasActiveForward,
                        onClick = { onSimulateState(ConnectionState.Direct) },
                    ) { Text("Direct") }
                    OutlinedButton(
                        enabled = hasActiveForward,
                        onClick = { onSimulateState(ConnectionState.Relayed) },
                    ) { Text("Relayed") }
                    OutlinedButton(
                        enabled = hasActiveForward,
                        onClick = { onSimulateState(ConnectionState.Failed(Failure.Revoked)) },
                    ) { Text("Revoke service") }
                    OutlinedButton(
                        enabled = hasActiveForward,
                        onClick = { onSimulateState(ConnectionState.Failed(Failure.DeviceRemoved)) },
                    ) { Text("Remove device") }
                }

                HorizontalDivider()
                Text(
                    text = "Next open failure",
                    style = MaterialTheme.typography.labelMedium,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val options = listOf(
                        null to "None",
                        Failure.PortInUse to "Port in use",
                        Failure.Revoked to "Revoked",
                        Failure.DeviceRemoved to "Device removed",
                        Failure.Unavailable to "Unavailable",
                        Failure.Busy to "Busy",
                    )
                    for ((failure, title) in options) {
                        FilterChip(
                            selected = controls.nextOpenFailure == failure,
                            onClick = { onSetOpenFailure(failure) },
                            label = { Text(title) },
                        )
                    }
                }

                HorizontalDivider()
                Text(
                    text = "Next pairing outcome",
                    style = MaterialTheme.typography.labelMedium,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val pairOptions = listOf(
                        FakePairScenario.Normal to "Normal",
                        FakePairScenario.ExpiredOnScan to "Expired",
                        FakePairScenario.ExpiredOnConfirm to "Expire on confirm",
                        FakePairScenario.RemoteMismatch to "Remote mismatch",
                        FakePairScenario.HostUnreachable to "Unreachable",
                    )
                    for ((scenario, title) in pairOptions) {
                        FilterChip(
                            selected = controls.pairScenario == scenario,
                            onClick = { onSetPairScenario(scenario) },
                            label = { Text(title) },
                        )
                    }
                }

                HorizontalDivider()
                Text(
                    text = "Next service list failure",
                    style = MaterialTheme.typography.labelMedium,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val listOptions = listOf(
                        null to "None",
                        Failure.Unavailable to "Unavailable",
                        Failure.DeviceRemoved to "Device removed",
                        Failure.Busy to "Busy",
                    )
                    for ((failure, title) in listOptions) {
                        FilterChip(
                            selected = controls.nextListFailure == failure,
                            onClick = { onSetListFailure(failure) },
                            label = { Text(title) },
                        )
                    }
                }
            }
        }
    }
}
