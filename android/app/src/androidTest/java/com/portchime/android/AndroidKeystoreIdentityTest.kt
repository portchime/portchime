package com.portchime.android

import android.content.pm.ApplicationInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.portchime.android.storage.AndroidKeystoreCipher
import com.portchime.android.storage.IdentityCheckResult
import com.portchime.android.storage.IdentityLoadResult
import com.portchime.android.storage.KeystoreIdentityStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class AndroidKeystoreIdentityTest {
    private val testAlias = "com.portchime.android.test.identity.wrap.v1"

    @After
    fun cleanup() {
        runCatching { AndroidKeystoreCipher(testAlias).deleteKey() }
    }

    @Test
    fun backupIsDisabledInManifest() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val allowBackup = (context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        assertFalse("android:allowBackup must be false", allowBackup)
    }

    @Test
    fun realAndroidKeystoreWrapsUnwrapsAndRefusesSilentResetOnKeyDeletion() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File(context.cacheDir, "test-identity-${System.nanoTime()}.bin")
        val cipher = AndroidKeystoreCipher(testAlias)
        cipher.deleteKey()
        val store = KeystoreIdentityStore(file, cipher)

        try {
            val first = store.loadOrCreate(hasExistingPeers = false) as IdentityLoadResult.Ready
            assertTrue(first.createdNew)
            assertEquals(32, first.seed.size)
            assertEquals(IdentityCheckResult.Available, store.verifyAvailable())

            val reloaded = store.loadOrCreate(hasExistingPeers = false) as IdentityLoadResult.Ready
            assertFalse(reloaded.createdNew)
            assertArrayEquals(first.seed, reloaded.seed)

            // Deleting the Keystore wrapping key must fail mid-process verify and block startup.
            cipher.deleteKey()
            assertTrue(store.verifyAvailable() is IdentityCheckResult.KeyLost)
            assertTrue(store.loadOrCreate(hasExistingPeers = false) is IdentityLoadResult.KeyLost)

            // Explicit reset creates a brand-new working identity.
            val reset = store.resetAndCreate() as IdentityLoadResult.Ready
            assertTrue(reset.createdNew)
            assertFalse(first.seed.contentEquals(reset.seed))
        } finally {
            file.delete()
        }
    }
}
