package com.portchime.android.storage

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeystoreIdentityStoreTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private class InMemoryAesGcmCipher : KeyWrappingCipher {
        private var key: SecretKey? = null
        private val random = SecureRandom()

        override fun keyExists(): Boolean = key != null

        override fun generateKey() {
            val generator = KeyGenerator.getInstance("AES")
            generator.init(256, random)
            key = generator.generateKey()
        }

        override fun deleteKey() {
            key = null
        }

        override fun encrypt(plaintext: ByteArray, aad: ByteArray): WrappedBytes {
            val active = key ?: throw GeneralSecurityException("Missing key")
            val iv = ByteArray(12).also { random.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, active, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            return WrappedBytes(iv = iv, ciphertext = cipher.doFinal(plaintext))
        }

        override fun decrypt(iv: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
            val active = key ?: throw GeneralSecurityException("Missing key")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, active, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            return cipher.doFinal(ciphertext)
        }
    }

    @Test
    fun createsAndReloadsIdenticalSeed() {
        val file = File(tempFolder.root, "identity.bin")
        val cipher = InMemoryAesGcmCipher()
        val store = KeystoreIdentityStore(file, cipher)

        val first = store.loadOrCreate(hasExistingPeers = false) as IdentityLoadResult.Ready
        assertTrue(first.createdNew)
        assertEquals(32, first.seed.size)
        assertTrue(file.exists())
        assertEquals(IdentityCheckResult.Available, store.verifyAvailable())

        val second = store.loadOrCreate(hasExistingPeers = false) as IdentityLoadResult.Ready
        assertFalse(second.createdNew)
        assertArrayEquals(first.seed, second.seed)
    }

    @Test
    fun missingWrappingKeyRefusesSilentReplacementAndIsDetectedByVerify() {
        val file = File(tempFolder.root, "identity.bin")
        val cipher = InMemoryAesGcmCipher()
        val store = KeystoreIdentityStore(file, cipher)

        val created = store.loadOrCreate(hasExistingPeers = false) as IdentityLoadResult.Ready
        val originalBlob = file.readBytes()

        cipher.deleteKey()

        assertTrue(store.verifyAvailable() is IdentityCheckResult.KeyLost)
        val result = store.loadOrCreate(hasExistingPeers = false)
        assertTrue(result is IdentityLoadResult.KeyLost)
        assertArrayEquals(originalBlob, file.readBytes())

        val reset = store.resetAndCreate() as IdentityLoadResult.Ready
        assertTrue(reset.createdNew)
        assertFalse(created.seed.contentEquals(reset.seed))
    }

    @Test
    fun missingIdentityFileWithExistingPeersOrKeyRefusesSilentCreation() {
        val file = File(tempFolder.root, "identity.bin")
        val cipher = InMemoryAesGcmCipher()
        val store = KeystoreIdentityStore(file, cipher)

        store.loadOrCreate(hasExistingPeers = false) as IdentityLoadResult.Ready
        assertTrue(file.delete())

        // Keystore key still exists while identity.bin is gone.
        assertTrue(store.loadOrCreate(hasExistingPeers = false) is IdentityLoadResult.KeyLost)
        assertFalse(file.exists())

        // Even if the key is gone too, existing peers must block silent creation.
        cipher.deleteKey()
        assertTrue(store.loadOrCreate(hasExistingPeers = true) is IdentityLoadResult.KeyLost)
        assertFalse(file.exists())
    }

    @Test
    fun tamperedCiphertextFailsAuthenticationWithoutReplacingFile() {
        val file = File(tempFolder.root, "identity.bin")
        val cipher = InMemoryAesGcmCipher()
        val store = KeystoreIdentityStore(file, cipher)

        store.loadOrCreate(hasExistingPeers = false) as IdentityLoadResult.Ready
        val tampered = file.readBytes()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
        file.writeBytes(tampered)

        val result = store.loadOrCreate(hasExistingPeers = false)
        assertTrue(result is IdentityLoadResult.KeyLost)
        assertArrayEquals(tampered, file.readBytes())
    }
}
