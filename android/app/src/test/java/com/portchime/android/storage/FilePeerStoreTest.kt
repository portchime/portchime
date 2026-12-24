package com.portchime.android.storage

import com.portchime.client.Failure
import com.portchime.client.Peer
import com.portchime.client.PortchimeException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class FilePeerStoreTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val keyA = "a".repeat(64)
    private val keyB = "b".repeat(64)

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
