package com.portchime.android.storage

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class WrappedBytes(
    val iv: ByteArray,
    val ciphertext: ByteArray,
)

interface KeyWrappingCipher {
    fun keyExists(): Boolean
    fun generateKey()
    fun deleteKey()
    fun encrypt(plaintext: ByteArray, aad: ByteArray): WrappedBytes
    fun decrypt(iv: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray
}

class KeyUnavailableException(message: String, cause: Throwable? = null) :
    GeneralSecurityException(message, cause)

class AndroidKeystoreCipher(
    private val alias: String = DEFAULT_KEY_ALIAS,
) : KeyWrappingCipher {
    override fun keyExists(): Boolean {
        val store = loadKeyStore()
        return store.containsAlias(alias)
    }

    override fun generateKey() {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        generator.generateKey()
    }

    override fun deleteKey() {
        val store = loadKeyStore()
        if (store.containsAlias(alias)) {
            store.deleteEntry(alias)
        }
    }

    override fun encrypt(plaintext: ByteArray, aad: ByteArray): WrappedBytes {
        val key = requireKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext)
        return WrappedBytes(iv = cipher.iv.copyOf(), ciphertext = ciphertext)
    }

    override fun decrypt(iv: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        val key = requireKey()
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            return cipher.doFinal(ciphertext)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KeyUnavailableException("Android Keystore wrapping key was permanently invalidated", e)
        } catch (e: AEADBadTagException) {
            throw KeyUnavailableException("Wrapped identity failed authentication", e)
        }
    }

    private fun loadKeyStore(): KeyStore {
        return KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    private fun requireKey(): SecretKey {
        val key = loadKeyStore().getKey(alias, null) as? SecretKey
            ?: throw KeyUnavailableException("Keystore wrapping key missing")
        return key
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        const val DEFAULT_KEY_ALIAS = "com.portchime.android.identity.wrap.v1"
    }
}

sealed interface IdentityLoadResult {
    class Ready(
        val seed: ByteArray,
        val createdNew: Boolean,
    ) : IdentityLoadResult

    data class KeyLost(val reason: String) : IdentityLoadResult
    data class TemporaryError(val reason: String) : IdentityLoadResult
}

sealed interface IdentityCheckResult {
    data object Available : IdentityCheckResult
    data class KeyLost(val reason: String) : IdentityCheckResult
    data class TemporaryError(val reason: String) : IdentityCheckResult
}

/**
 * Persists the 32-byte client identity seed wrapped with an Android Keystore AES-256-GCM key.
 *
 * Auto-creation happens only for a genuinely empty profile (no wrapped identity file, no existing
 * Keystore wrapping key, and no saved peers). Missing files alongside existing state or lost
 * Keystore keys stop the client and require an explicit reset.
 */
class KeystoreIdentityStore(
    private val storageFile: File,
    private val cipher: KeyWrappingCipher,
    private val random: SecureRandom = SecureRandom(),
) {
    private val lock = Any()

    fun loadOrCreate(hasExistingPeers: Boolean = false): IdentityLoadResult = synchronized(lock) {
        if (storageFile.exists()) {
            return unwrapExisting()
        }
        val keyPresent = try {
            cipher.keyExists()
        } catch (_: Exception) {
            return IdentityLoadResult.TemporaryError(
                "Android Keystore is temporarily unavailable. Unlock your device and retry.",
            )
        }
        if (keyPresent || hasExistingPeers) {
            return IdentityLoadResult.KeyLost(
                "Stored identity data is missing while existing pairing data or a Keystore key is present. Reset the identity and pair again.",
            )
        }
        return createAndPersist()
    }

    fun verifyAvailable(): IdentityCheckResult = synchronized(lock) {
        if (!storageFile.exists()) {
            return IdentityCheckResult.KeyLost(
                "Stored identity file is missing. Portchime stopped to protect trust. Reset the identity and pair again.",
            )
        }
        return when (val result = unwrapExisting()) {
            is IdentityLoadResult.Ready -> {
                Arrays.fill(result.seed, 0)
                IdentityCheckResult.Available
            }
            is IdentityLoadResult.KeyLost -> IdentityCheckResult.KeyLost(result.reason)
            is IdentityLoadResult.TemporaryError -> IdentityCheckResult.TemporaryError(result.reason)
        }
    }

    fun resetAndCreate(): IdentityLoadResult = synchronized(lock) {
        if (storageFile.exists() && !storageFile.delete()) {
            return IdentityLoadResult.TemporaryError(
                "Could not remove the old wrapped identity file from app storage.",
            )
        }
        try {
            cipher.deleteKey()
        } catch (_: Exception) {
            return IdentityLoadResult.TemporaryError(
                "Could not clear the old Android Keystore wrapping key.",
            )
        }
        return createAndPersist()
    }

    private fun unwrapExisting(): IdentityLoadResult {
        val raw = try {
            storageFile.readBytes()
        } catch (_: IOException) {
            return IdentityLoadResult.TemporaryError(
                "Could not read the stored identity file. Check device storage and retry.",
            )
        }
        val envelope = parseEnvelope(raw)
            ?: return IdentityLoadResult.KeyLost(
                "Stored identity data is invalid. Reset the identity and pair again.",
            )
        val keyPresent = try {
            cipher.keyExists()
        } catch (_: Exception) {
            return IdentityLoadResult.TemporaryError(
                "Android Keystore is temporarily unavailable. Unlock your device and retry.",
            )
        }
        if (!keyPresent) {
            return IdentityLoadResult.KeyLost(
                "The Android Keystore wrapping key is missing. Portchime stopped to protect trust. Reset the identity and pair again.",
            )
        }
        val seed = try {
            cipher.decrypt(envelope.iv, envelope.ciphertext, IDENTITY_AAD)
        } catch (_: KeyUnavailableException) {
            return IdentityLoadResult.KeyLost(
                "Could not unwrap the stored identity with Android Keystore. Reset the identity and pair again.",
            )
        } catch (_: AEADBadTagException) {
            return IdentityLoadResult.KeyLost(
                "Stored identity failed authentication. Reset the identity and pair again.",
            )
        } catch (_: GeneralSecurityException) {
            return IdentityLoadResult.KeyLost(
                "Could not unwrap the stored identity with Android Keystore. Reset the identity and pair again.",
            )
        } catch (_: Exception) {
            return IdentityLoadResult.TemporaryError(
                "Android Keystore is temporarily unavailable. Unlock your device and retry.",
            )
        }
        if (seed.size != IDENTITY_SEED_BYTES || seed.all { it == 0.toByte() }) {
            Arrays.fill(seed, 0)
            return IdentityLoadResult.KeyLost(
                "Unwrapped identity failed validation. Reset the identity and pair again.",
            )
        }
        return IdentityLoadResult.Ready(seed = seed, createdNew = false)
    }

    private fun createAndPersist(): IdentityLoadResult {
        val seed = ByteArray(IDENTITY_SEED_BYTES)
        var succeeded = false
        try {
            do {
                random.nextBytes(seed)
            } while (seed.all { it == 0.toByte() })

            cipher.generateKey()
            val wrapped = cipher.encrypt(seed, IDENTITY_AAD)
            val encoded = encodeEnvelope(wrapped)
            atomicWrite(storageFile, encoded)
            succeeded = true
            return IdentityLoadResult.Ready(seed = seed, createdNew = true)
        } catch (_: Exception) {
            return IdentityLoadResult.TemporaryError(
                "Could not create a Keystore-protected client identity on this device.",
            )
        } finally {
            if (!succeeded) {
                Arrays.fill(seed, 0)
            }
        }
    }

    companion object {
        const val IDENTITY_SEED_BYTES = 32
        private const val ENVELOPE_VERSION: Byte = 1
        private const val MIN_IV_LENGTH = 12
        private const val MAX_IV_LENGTH = 32
        private const val MIN_GCM_CIPHERTEXT_LENGTH = IDENTITY_SEED_BYTES + 16
        private val IDENTITY_AAD = "com.portchime.android.identity.v1".toByteArray(Charsets.UTF_8)

        internal fun encodeEnvelope(wrapped: WrappedBytes): ByteArray {
            require(wrapped.iv.size in MIN_IV_LENGTH..MAX_IV_LENGTH) {
                "Unexpected IV length: ${wrapped.iv.size}"
            }
            val out = ByteArray(2 + wrapped.iv.size + wrapped.ciphertext.size)
            out[0] = ENVELOPE_VERSION
            out[1] = wrapped.iv.size.toByte()
            System.arraycopy(wrapped.iv, 0, out, 2, wrapped.iv.size)
            System.arraycopy(wrapped.ciphertext, 0, out, 2 + wrapped.iv.size, wrapped.ciphertext.size)
            return out
        }

        internal fun parseEnvelope(raw: ByteArray): WrappedBytes? {
            if (raw.size < 2 + MIN_IV_LENGTH + MIN_GCM_CIPHERTEXT_LENGTH) {
                return null
            }
            if (raw[0] != ENVELOPE_VERSION) {
                return null
            }
            val ivLen = raw[1].toInt() and 0xFF
            if (ivLen !in MIN_IV_LENGTH..MAX_IV_LENGTH) {
                return null
            }
            val cipherOffset = 2 + ivLen
            if (raw.size - cipherOffset < MIN_GCM_CIPHERTEXT_LENGTH) {
                return null
            }
            val iv = raw.copyOfRange(2, cipherOffset)
            val ciphertext = raw.copyOfRange(cipherOffset, raw.size)
            return WrappedBytes(iv = iv, ciphertext = ciphertext)
        }

        /**
         * Writes bytes to a unique temporary file in the target directory, fsyncs the file,
         * replaces the target atomically without unlinking the prior target first, and fsyncs
         * the parent directory so the rename is durable.
         */
        internal fun atomicWrite(target: File, bytes: ByteArray) {
            val parent = target.parentFile ?: File(".")
            if (!parent.exists() && !parent.mkdirs()) {
                throw IOException("Could not create storage directory")
            }
            val temp = File.createTempFile(".${target.name}.", ".tmp", parent)
            try {
                FileOutputStream(temp).use { stream ->
                    stream.write(bytes)
                    stream.flush()
                    stream.fd.sync()
                }
                try {
                    Files.move(
                        temp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE,
                    )
                } catch (_: AtomicMoveNotSupportedException) {
                    Files.move(
                        temp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                }
                syncDirectory(parent)
            } catch (e: IOException) {
                temp.delete()
                throw e
            }
        }

        private fun syncDirectory(directory: File) {
            try {
                FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { channel ->
                    channel.force(true)
                }
            } catch (_: IOException) {
                // Best-effort on filesystems that disallow read-only directory channels.
            }
        }
    }
}
