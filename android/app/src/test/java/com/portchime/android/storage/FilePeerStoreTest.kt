package com.portchime.android.storage

import com.portchime.client.Failure
import com.portchime.client.Peer
import com.portchime.client.PortchimeException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class FilePeerStoreTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val keyA = "a".repeat(64)
    private val keyB = "b".repeat(64)

    @Test
    fun threeAttemptsSurviveRestartAndExpireIndividually() {
        val file = File(tempFolder.root, "peers.tsv")
        fun attempt(at: Long) = FilePeerStore(file) { at }.countAttempt()
        assertEquals(0, attempt(1000))
        assertEquals(0, attempt(1100))
        assertEquals(0, attempt(1200))
        assertEquals(12, attempt(1200))
        assertEquals(1, attempt(1899))
        assertEquals(0, attempt(1900))
        assertEquals(2, attempt(1900))
        assertFalse(file.exists())
    }

    @Test
    fun settingTheClockBackRestartsTheWindowOnlyOnce() {
        val file = File(tempFolder.root, "peers.tsv")
        fun attempt(at: Long) = FilePeerStore(file) { at }.countAttempt()
        repeat(3) { assertEquals(0, attempt(86_400)) }
        assertEquals(15, attempt(0))
        assertEquals(5, attempt(600))
        assertEquals(0, attempt(900))
    }

    @Test
    fun damagedHistoryCountsAsThreeAttemptsForOneWindowEvenAfterRestart() {
        val history = File(tempFolder.root, "pairing-attempts")
        val peers = File(tempFolder.root, "peers.tsv")
        fun attempt(at: Long) = FilePeerStore(peers) { at }.countAttempt()
        for (damage in listOf(
            byteArrayOf(),
            "broken".toByteArray(),
            "900\n\n920".toByteArray(),
            "1\n2\n3\n4".toByteArray(),
            "9223372036854775808".toByteArray(),
            byteArrayOf(0xff.toByte()),
        )) {
            history.writeBytes(damage)
            assertEquals(15, attempt(1000))
            assertEquals(5, attempt(1600))
            assertEquals(1, attempt(1899))
            assertEquals(0, attempt(1900))
        }
    }

    @Test
    fun aReadErrorDoesNotReplaceTheHistory() {
        val history = tempFolder.newFolder("pairing-attempts")
        val store = FilePeerStore(File(tempFolder.root, "peers.tsv"))
        assertThrows(IOException::class.java) { store.countAttempt() }
        assertTrue(history.isDirectory)
    }

    @Test
    fun savesIdempotentlyAndRejectsConflicts() {
        val store = FilePeerStore(File(tempFolder.root, "peers.tsv"))
        assertEquals(emptyList<Peer>(), store.load())

        val laptop = Peer("laptop", keyA)
        store.save(laptop)
        store.save(laptop)
        assertEquals(listOf(laptop), store.load())

        val labelConflict = runCatching { store.save(Peer("laptop", keyB)) }.exceptionOrNull()
        assertTrue(labelConflict is PortchimeException)
        assertEquals(Failure.Storage, (labelConflict as PortchimeException).failure)

        val keyConflict = runCatching { store.save(Peer("studio", keyA)) }.exceptionOrNull()
        assertTrue(keyConflict is PortchimeException)
        assertEquals(Failure.Storage, (keyConflict as PortchimeException).failure)

        store.save(Peer("studio", keyB))
        assertEquals(2, store.load().size)
        assertTrue(store.remove("laptop"))
        assertFalse(store.remove("missing"))
        assertEquals(listOf(Peer("studio", keyB)), store.load())

        store.clear()
        assertEquals(emptyList<Peer>(), store.load())
    }

    @Test
    fun rejectsMalformedLabelsAndKeys() {
        val store = FilePeerStore(File(tempFolder.root, "peers.tsv"))
        for (bad in listOf(
            Peer("", keyA),
            Peer("bad label", keyA),
            Peer("laptop", "A".repeat(64)),
            Peer("laptop", "short"),
        )) {
            val error = runCatching { store.save(bad) }.exceptionOrNull()
            assertTrue(error is PortchimeException)
            assertEquals(Failure.InvalidInput, (error as PortchimeException).failure)
        }
    }
}
