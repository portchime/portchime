package com.portchime.android.storage

import com.portchime.android.client.ClientValidation
import com.portchime.client.Failure
import com.portchime.client.Peer
import com.portchime.client.PeerStore
import com.portchime.client.PortchimeException
import java.io.File
import java.io.IOException

/**
 * Synchronous, durable store for paired hosts.
 *
 * Uses a strict tab-separated format (label + tab + 64 lowercase hex public key) and atomic
 * fsync-and-rename commits because v1 pairing reports save success to the Mac only after
 * save() returns without error.
 */
class FilePeerStore(
    private val storageFile: File,
) : PeerStore {
    private val lock = Any()

    override fun load(): List<Peer> = synchronized(lock) {
        readLocked()
    }

    fun hasPersistedState(): Boolean = synchronized(lock) {
        if (!storageFile.exists()) {
            return false
        }
        try {
            readLocked().isNotEmpty()
        } catch (_: PortchimeException) {
            // An unreadable or malformed peer file still represents existing profile state.
            true
        }
    }

    override fun save(peer: Peer) = synchronized(lock) {
        if (!ClientValidation.isValidHostLabel(peer.label)) {
            throw PortchimeException(
                Failure.InvalidInput,
                "Host name must be 1 to 32 letters, digits, hyphens, underscores, or periods.",
            )
        }
        if (!ClientValidation.isValidPublicKeyHex(peer.publicKey)) {
            throw PortchimeException(
                Failure.InvalidInput,
                "Peer public key must be 64 lowercase hexadecimal characters.",
            )
        }

        val current = readLocked()
        val exactMatch = current.any { it.label == peer.label && it.publicKey == peer.publicKey }
        if (exactMatch) {
            return
        }
        if (current.any { it.label == peer.label }) {
            throw PortchimeException(
                Failure.Storage,
                "A different host is already saved under the name '${peer.label}'.",
            )
        }
        if (current.any { it.publicKey == peer.publicKey }) {
            throw PortchimeException(
                Failure.Storage,
                "This host is already paired under a different local name.",
            )
        }

        writeLocked(current + peer)
    }

    fun remove(label: String): Boolean = synchronized(lock) {
        val current = readLocked()
        val updated = current.filterNot { it.label == label }
        if (updated.size == current.size) {
            return false
        }
        writeLocked(updated)
        true
    }

    fun clear() = synchronized(lock) {
        if (storageFile.exists() && !storageFile.delete()) {
            throw PortchimeException(Failure.Storage, "Could not clear saved peers.")
        }
    }

    private fun readLocked(): List<Peer> {
        if (!storageFile.exists()) {
            return emptyList()
        }
        val lines = try {
            storageFile.readLines(Charsets.UTF_8)
        } catch (_: IOException) {
            throw PortchimeException(Failure.Storage, "Could not read saved peers.")
        }
        val peers = mutableListOf<Peer>()
        val seenLabels = hashSetOf<String>()
        val seenKeys = hashSetOf<String>()
        for ((index, line) in lines.withIndex()) {
            if (index == 0 && line == HEADER) {
                continue
            }
            if (line.isBlank()) {
                continue
            }
            val parts = line.split('\t')
            if (parts.size != 2) {
                throw PortchimeException(Failure.Storage, "Saved peer record is malformed.")
            }
            val label = parts[0]
            val key = parts[1]
            if (!ClientValidation.isValidHostLabel(label) ||
                !ClientValidation.isValidPublicKeyHex(key) ||
                !seenLabels.add(label) ||
                !seenKeys.add(key)
            ) {
                throw PortchimeException(Failure.Storage, "Saved peer store failed integrity checks.")
            }
            peers.add(Peer(label = label, publicKey = key))
        }
        return peers
    }

    private fun writeLocked(peers: List<Peer>) {
        val content = buildString {
            append(HEADER)
            append('\n')
            for (peer in peers) {
                append(peer.label)
                append('\t')
                append(peer.publicKey)
                append('\n')
            }
        }
        try {
            KeystoreIdentityStore.atomicWrite(storageFile, content.toByteArray(Charsets.UTF_8))
        } catch (_: IOException) {
            throw PortchimeException(Failure.Storage, "Could not commit paired host to storage.")
        }
    }

    companion object {
        private const val HEADER = "# portchime-peers-v1"
    }
}
