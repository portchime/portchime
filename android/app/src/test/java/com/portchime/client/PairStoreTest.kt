package com.portchime.client

import com.portchime.android.storage.FilePeerStore
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class PairStoreTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val mac = Peer("studio", "a".repeat(64))

    @Test
    fun attemptReturnsTrueOnlyAfterTheCountIsSavedAndReportsTheRemainingWait() {
        val file = File(folder.root, "peers.tsv")
        fun binding(at: Long) = PairStore(FilePeerStore(file) { at }, mac.label)
        repeat(3) { assertTrue(binding(1000).attempt()) }
        for ((at, wait) in listOf(1200L to "12 minutes", 1899L to "1 minute")) {
            val blocked = binding(at)
            assertFalse(blocked.attempt())
            assertEquals(Failure.Limit, blocked.rejection?.failure)
            assertEquals("Three codes were used in the last 15 minutes. Try again in $wait.", blocked.rejection?.message)
        }
        assertTrue(binding(1900).attempt())
    }

    @Test
    fun onlyAnExactRepeatCanReuseASavedNameOrKey() {
        val peers = FilePeerStore(File(folder.root, "peers.tsv"))
        val first = PairStore(peers, mac.label)
        assertTrue(first.accepts(mac.publicKey))
        assertTrue(peers.load().isEmpty())
        assertTrue(first.save(mac.publicKey))
        assertEquals(listOf(mac), peers.load())

        val repeat = PairStore(peers, mac.label)
        assertTrue(repeat.accepts(mac.publicKey))
        assertNull(repeat.rejection)
        assertTrue(repeat.save(mac.publicKey))
        for (conflict in listOf(mac.copy(label = "other"), mac.copy(publicKey = "b".repeat(64)))) {
            val binding = PairStore(peers, conflict.label)
            assertFalse(binding.accepts(conflict.publicKey))
            assertEquals(Failure.Conflict, binding.rejection?.failure)
        }
        assertEquals(listOf(mac), peers.load())
    }

    @Test
    fun storageErrorsRefuseTheAttemptAndNeverAcknowledgeAFailedSave() {
        val broken = object : PeerStore {
            override fun countAttempt(): Int = throw IOException()
            override fun load(): List<Peer> = throw IOException()
            override fun save(peer: Peer): Unit = throw IOException()
        }
        val binding = PairStore(broken, mac.label)
        assertFalse(binding.attempt())
        assertEquals(Failure.Storage, binding.rejection?.failure)
        assertFalse(binding.accepts(mac.publicKey))
        assertEquals(Failure.Storage, binding.rejection?.failure)
        assertFalse(binding.save(mac.publicKey))
    }

    @Test
    fun theFirstInterruptionBelongsOnlyToItsComparison() = runTest {
        val peers = FilePeerStore(File(folder.root, "peers.tsv"))
        val first = PairStore(peers, mac.label)
        val next = PairStore(peers, mac.label)
        assertTrue(first.ended("OtherCancelled"))
        assertFalse(first.ended("Lost"))
        assertEquals(Failure.OtherCancelled, first.interrupted.await())
        assertFalse(next.interrupted.isCompleted)
    }
}
