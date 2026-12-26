package com.portchime.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalViewConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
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
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Forward
import com.portchime.client.Peer
import com.portchime.client.Route
import kotlinx.coroutines.delay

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
                )
                Screen.Pair -> PairScreen(
                    pairState = uiState.pairState,
                    hasActiveForward = uiState.forwardPhase != ForwardPhase.Idle,
                    onBack = {
                        controller.resetPairState()
                        screen = Screen.Home
                    },
                    onDisposeScreen = controller::resetPairState,
                    onStopForward = controller::stopForward,
                    onSubmit = controller::startPairing,
                    onScan = controller::startScannedPairing,
                    onCancel = controller::cancelPairing,
                    onConfirm = controller::confirmPairing,
                    onOpenPairedHost = { label ->
                        controller.selectHost(label)
                        controller.resetPairState()
                        screen = Screen.HostServices
                    },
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
                            onDismissNotice = controller::dismissTerminationNotice,
                            onOpenNotificationSettings = onOpenNotificationSettings,
                            onPairAgain = {
                                controller.resetPairState()
                                screen = Screen.Pair
                            },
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
                        Text("Pair a Mac")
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
                                text = "Pair on the same Wi-Fi as your Mac by scanning its QR code or entering its code and address. After pairing, you can reach your Mac directly or through a relay.",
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
            TerminationNoticeCard(
                notice = terminationNotice,
                onDismiss = onDismissNotice,
            )
        }
    }
}

@Composable
private fun TerminationNoticeCard(
    notice: TerminationNotice,
    onDismiss: () -> Unit,
) {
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
                text = when (notice.failure) {
                    Failure.Revoked -> "Service access revoked"
                    Failure.DeviceRemoved -> "Phone removed from host"
                    else -> "Forward stopped"
                },
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Text(
                text = notice.message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            TextButton(onClick = onDismiss) {
                Text("Dismiss")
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PairScreen(
    pairState: PairUiState,
    hasActiveForward: Boolean,
    onBack: () -> Unit,
    onDisposeScreen: () -> Unit,
    onStopForward: () -> Unit,
    onSubmit: (code: String, label: String, address: String) -> Unit,
    onScan: (text: String, label: String) -> Unit,
    onCancel: () -> Unit,
    onConfirm: (Boolean) -> Unit,
    onOpenPairedHost: (label: String) -> Unit,
) {
    var label by remember { mutableStateOf("") }
    val comparing = pairState is PairUiState.Comparing
    val pending = comparing || pairState is PairUiState.Confirming || pairState == PairUiState.Claiming
    val back = if (pending) onCancel else onBack
    BackHandler(onBack = back)
    val activity = LocalActivity.current
    DisposableEffect(activity) {
        onDispose {
            // The application still owns the comparison across a rotation.
            if (activity?.isChangingConfigurations != true) onDisposeScreen()
        }
    }

    val scroll = rememberScrollState()
    LaunchedEffect(pairState) { scroll.scrollTo(0) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Pair a Mac") },
                navigationIcon = {
                    if (!comparing && !(pairState is PairUiState.Confirming && pairState.cancelling)) {
                        TextButton(onClick = back) { Text(if (pending) "Cancel" else "Back") }
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(scroll)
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
                is PairUiState.Comparing -> ComparisonCard(pairState.words, null, onConfirm)
                is PairUiState.Confirming -> ComparisonCard(pairState.words, pairState.cancelling, onConfirm)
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
                                text = "Pairing shares nothing by itself. To allow a service, run this on your Mac (replace <service> with its name).",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Text("portchime grant phone <service>", fontFamily = FontFamily.Monospace)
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
                            Text("Connecting to the Mac...")
                        }
                    }
                }
                is PairUiState.Idle,
                is PairUiState.Error -> {
                    if (pairState is PairUiState.Error) {
                        ErrorCard(
                            title = if (pairState.failure == Failure.Storage) "Phone storage" else "Pairing did not complete",
                            message = pairState.message,
                            tag = "pair_error_card",
                        )
                    }
                    // Neither the fields nor their internal editing state should survive recreation.
                    CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
                        PairForm(label, { label = it }, !hasActiveForward, onSubmit, onScan)
                    }
                }
            }
        }
    }
}

@Composable
private fun PairForm(
    label: String,
    onLabelChange: (String) -> Unit,
    enabled: Boolean,
    onSubmit: (String, String, String) -> Unit,
    onScan: (String, String) -> Unit,
) {
    var code by remember { mutableStateOf("") }
    var address by remember { mutableStateOf("") }
    var useCamera by remember { mutableStateOf(false) }
    val focus = LocalFocusManager.current
    Text("On the same Wi-Fi, run this on your Mac.")
    Text("portchime pair invite phone --qr", fontFamily = FontFamily.Monospace)
    OutlinedTextField(
        value = label,
        onValueChange = onLabelChange,
        label = { Text("Name for the Mac") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth().testTag("pair_label_input"),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(
            selected = useCamera,
            enabled = enabled && label.isNotBlank(),
            onClick = {
                focus.clearFocus()
                code = ""
                useCamera = true
            },
            label = { Text("Scan QR code") },
        )
        FilterChip(
            selected = !useCamera,
            onClick = { useCamera = false },
            label = { Text("Enter code") },
        )
    }
    if (useCamera) {
        QrScannerView(
            onScanned = { text ->
                useCamera = false
                onScan(text, label)
            },
        )
    } else {
        OutlinedTextField(
            value = code,
            onValueChange = { code = it },
            label = { Text("Ten-digit code") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth().testTag("pair_code_input"),
        )
        OutlinedTextField(
            value = address,
            onValueChange = { address = it },
            label = { Text("Mac address and port") },
            placeholder = { Text("192.168.1.10:52811") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii),
            modifier = Modifier.fillMaxWidth().testTag("pair_address_input"),
        )
        Button(
            onClick = {
                focus.clearFocus()
                onSubmit(code, label, address)
            },
            enabled = enabled && label.isNotBlank() && code.isNotBlank() && address.isNotBlank(),
            modifier = Modifier.testTag("pair_submit_button"),
        ) {
            Text("Connect to Mac")
        }
    }
}

@Composable
private fun ComparisonCard(
    words: String,
    cancelling: Boolean?,
    onConfirm: (Boolean) -> Unit,
) {
    // A second tap on Connect must not vote on a comparison that just appeared.
    val doubleTapTimeout = LocalViewConfiguration.current.doubleTapTimeoutMillis
    var ready by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        delay(doubleTapTimeout)
        ready = true
    }

    Card(modifier = Modifier.fillMaxWidth().testTag("comparison_card")) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = "Compare all three words, in this order, with the other screen.",
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                text = words.replace(' ', '\n'),
                fontSize = 32.sp,
                lineHeight = 42.sp,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.primaryContainer, RoundedCornerShape(12.dp))
                    .padding(vertical = 20.dp)
                    .testTag("comparison_words"),
            )
            if (cancelling == null) {
                Text("If any word differs, cancel pairing.")
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedButton(
                        onClick = { onConfirm(false) },
                        enabled = ready,
                        modifier = Modifier.weight(1f).testTag("cancel_pair_button"),
                    ) { Text("Cancel") }
                    Button(
                        onClick = { onConfirm(true) },
                        enabled = ready,
                        modifier = Modifier.weight(1f).testTag("words_match_button"),
                    ) { Text("Words match") }
                }
            } else {
                Text(if (cancelling) "Cancelling pairing..." else "Approved here. Waiting for the Mac...")
                CircularProgressIndicator()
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
    onDismissNotice: () -> Unit,
    onOpenNotificationSettings: () -> Unit,
    onPairAgain: () -> Unit,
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

    BackHandler(onBack = onBack)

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
                        Button(
                            onClick = { onLoadServices(currentRoute) },
                            modifier = Modifier.testTag("load_services_button"),
                        ) {
                            Text("Load services")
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

            val hostNotice = state.lastTerminationNotice?.takeIf { it.host == host }
            if (hostNotice != null) {
                item {
                    TerminationNoticeCard(
                        notice = hostNotice,
                        onDismiss = onDismissNotice,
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
