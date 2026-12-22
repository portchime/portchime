package com.portchime.client

import kotlinx.coroutines.flow.StateFlow

data class Peer(val label: String, val publicKey: String)

interface PeerStore {
    fun load(): List<Peer>
    fun save(peer: Peer)
}

sealed interface Route {
    data class Direct(val address: String) : Route
    data class Relay(val url: String) : Route
}

data class Service(val name: String)

data class Forward(val host: String, val service: String, val port: Int)

enum class Failure {
    InvalidInput,
    Expired,
    PairingFailed,
    Storage,
    Unavailable,
    Revoked,
    DeviceRemoved,
    PortInUse,
    Busy,
    Internal,
}

class PortchimeException(
    val failure: Failure,
    message: String = failure.name,
) : Exception(message)

/**
 * State of the active forward.
 *
 * Recoverable path loss (such as sleep or switching networks) keeps the local
 * loopback listener bound and reports [Connecting] while reconnecting.
 * [Failed] is terminal and is emitted only after the client has closed the
 * loopback listener. [Offline] is emitted when no forward is open or after [Portchime.stop].
 */
sealed interface ConnectionState {
    data object Offline : ConnectionState
    data object Connecting : ConnectionState
    data object Direct : ConnectionState
    data object Relayed : ConnectionState
    data class Failed(val reason: Failure) : ConnectionState
}

interface Portchime {
    suspend fun start(identity: ByteArray, peers: PeerStore)
    suspend fun pair(invitation: String, label: String, hostIp: String): String
    suspend fun confirm(matches: Boolean)
    suspend fun services(host: String, route: Route): List<Service>
    suspend fun open(host: String, route: Route, service: String, port: Int): Forward
    val state: StateFlow<ConnectionState>
    suspend fun stop()
}
