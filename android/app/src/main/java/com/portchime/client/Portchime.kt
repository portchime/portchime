package com.portchime.client

import kotlinx.coroutines.Deferred
import kotlinx.coroutines.flow.StateFlow

data class Peer(val label: String, val publicKey: String)

interface PeerStore {
    fun load(): List<Peer>
    fun save(peer: Peer)

    /** Returns zero after committing the attempt, or the minutes until another is allowed. */
    fun countAttempt(): Int
}

sealed interface Route {
    data class Direct(val address: String) : Route
    data class Relay(val url: String) : Route
}

data class Service(val name: String)

data class Forward(val host: String, val service: String, val port: Int)

enum class Failure {
    InvalidInput,
    InvalidCode,
    NotFound,
    Ambiguous,
    WrongCode,
    Cancelled,
    CancelledLate,
    OtherCancelled,
    Expired,
    Limit,
    Lost,
    LostLate,
    Conflict,
    NotSaved,
    OtherFailed,
    Unconfirmed,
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

/** Only this attempt can interrupt its comparison while the user is deciding. */
class Comparison(val words: String, val interrupted: Deferred<Failure>)

interface Portchime {
    suspend fun start(identity: ByteArray, peers: PeerStore)
    suspend fun pair(code: String, label: String, address: String): Comparison
    suspend fun confirm(matches: Boolean)
    suspend fun services(host: String, route: Route): List<Service>
    suspend fun open(host: String, route: Route, service: String, port: Int): Forward
    val state: StateFlow<ConnectionState>
    suspend fun stop()
}
