package com.portchime.android

import com.portchime.android.fake.FakePairScenario
import com.portchime.android.fake.FakePortchime
import com.portchime.android.storage.FilePeerStore
import com.portchime.android.storage.KeyWrappingCipher
import com.portchime.android.storage.KeystoreIdentityStore
import com.portchime.android.storage.RoutePreferencesStore
import com.portchime.android.storage.WrappedBytes
import com.portchime.client.Comparison
import com.portchime.client.ConnectionState
import com.portchime.client.Failure
import com.portchime.client.Forward
import com.portchime.client.Portchime
import com.portchime.client.PortchimeException
import com.portchime.client.Route
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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

@OptIn(ExperimentalCoroutinesApi::class)
class FakePortchimeAndControllerTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private class RecordingServiceLauncher : ForwardServiceLauncher {
        val started = mutableListOf<Forward>()
        var stopCount = 0
        var failNextStart = false

        override fun startForwardService(forward: Forward) {
            if (failNextStart) {
                failNextStart = false
                throw IllegalStateException("Foreground service start disallowed")
            }
            started.add(forward)
        }

        override fun stopForwardService() {
            stopCount += 1
        }
    }

    private class PendingClaim(private val client: Portchime) : Portchime by client {
        val claims = mutableListOf<String>()
        var firstCancelled = false
        var stopping = false
        val finishStop = CompletableDeferred<Unit>()

        override suspend fun pair(code: String, label: String, address: String): Comparison {
            claims.add(label)
            if (claims.size == 1) {
                try {
                    awaitCancellation()
                } finally {
                    firstCancelled = true
                }
            }
            return client.pair(code, label, address)
        }

        override suspend fun stop() {
            stopping = true
            finishStop.await()
            client.stop()
        }
    }

    private class TestCipher : KeyWrappingCipher {
        var onDecrypt: () -> Unit = {}
        private var key: SecretKey? = null
        private val random = SecureRandom()

        override fun keyExists(): Boolean = key != null
        override fun generateKey() {
            key = KeyGenerator.getInstance("AES").apply { init(256, random) }.generateKey()
        }

        override fun deleteKey() {
            key = null
        }

        override fun encrypt(plaintext: ByteArray, aad: ByteArray): WrappedBytes {
            val k = key ?: throw GeneralSecurityException("no key")
            val iv = ByteArray(12).also { random.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, k, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            return WrappedBytes(iv, cipher.doFinal(plaintext))
        }

        override fun decrypt(iv: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
            onDecrypt()
            val k = key ?: throw GeneralSecurityException("no key")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            return cipher.doFinal(ciphertext)
        }
    }

    private fun createController(
        testScope: TestScope,
        cipher: TestCipher = TestCipher(),
        launcher: RecordingServiceLauncher = RecordingServiceLauncher(),
        stepDelayMs: Long = 0L,
        directory: File = tempFolder.root,
        wrap: (Portchime) -> Portchime = { it },
    ): Triple<PortchimeController, FakePortchime, RecordingServiceLauncher> {
        val dispatcher = StandardTestDispatcher(testScope.testScheduler)
        val fake = FakePortchime(stepDelayMs = stepDelayMs)
        val controller = PortchimeController(
            identityStore = KeystoreIdentityStore(File(directory, "identity.bin"), cipher),
            peerStore = FilePeerStore(File(directory, "peers.tsv")),
            routeStore = RoutePreferencesStore(File(directory, "routes.properties")),
            client = wrap(fake),
            serviceLauncher = launcher,
            ioDispatcher = dispatcher,
            scope = testScope,
        )
        return Triple(controller, fake, launcher)
    }

    @Test
    fun localTyposAndFailedLookupsAreFreeButWrongAndCancelledCodesCount() = runTest {
        val (controller, fake, _) = createController(this)
        controller.initialize()
        advanceUntilIdle()
        fun expectError(failure: Failure) {
            advanceUntilIdle()
            val state = controller.uiState.value.pairState as PairUiState.Error
            assertEquals(failure, state.failure)
            assertFalse(state.message.contains("074538026"))
            assertTrue(controller.uiState.value.peers.isEmpty())
        }

        controller.startPairing("0745380262", "laptop", "192.168.1.42:52811")
        expectError(Failure.InvalidCode)
        controller.startPairing("0745380261", "laptop", "192.168.1.42")
        expectError(Failure.InvalidInput)
        controller.startScannedPairing("0745380261/192.168.1.42:52811/extra", "laptop")
        expectError(Failure.InvalidInput)
        for ((scenario, failure) in listOf(
            FakePairScenario.HostUnreachable to Failure.NotFound,
            FakePairScenario.WrongCode to Failure.WrongCode,
            FakePairScenario.Expired to Failure.Expired,
        )) {
            fake.setPairScenario(scenario)
            controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
            expectError(failure)
        }

        fake.setPairScenario(FakePairScenario.Normal)
        controller.startScannedPairing("0745380261/[::1]:52811", "laptop")
        advanceUntilIdle()
        val comparing = controller.uiState.value.pairState as PairUiState.Comparing
        assertEquals("harbor walnut lantern", comparing.words)
        controller.confirmPairing(false)
        expectError(Failure.Cancelled)
        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        expectError(Failure.Limit)
        controller.close()
    }

    @Test
    fun interruptionsDismissOnlyTheCurrentWordsAndLeaveTheForwardStateAlone() = runTest {
        val (controller, fake, launcher) = createController(this)
        controller.initialize()
        advanceUntilIdle()
        for (reason in listOf(Failure.OtherCancelled, Failure.Expired)) {
            controller.startScannedPairing("0745380261/192.168.1.42:52811", "laptop")
            advanceUntilIdle()
            fake.interruptComparison(reason)
            advanceUntilIdle()
            assertEquals(reason, (controller.uiState.value.pairState as PairUiState.Error).failure)
            assertTrue(controller.uiState.value.peers.isEmpty())
            assertEquals(ConnectionState.Offline, controller.uiState.value.connectionState)
            assertEquals(0, launcher.stopCount)
        }
        controller.startPairing("074 538 0261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        controller.confirmPairing(false)
        advanceUntilIdle()
        assertEquals(PairUiState.Paired("laptop"), controller.uiState.value.pairState)
        assertEquals(listOf("laptop"), controller.uiState.value.peers.map { it.label })
        controller.close()
    }

    @Test
    fun remoteCancellationAfterApprovalAndUnconfirmedSaveHaveDifferentResults() = runTest {
        val (controller, fake, _) = createController(this, stepDelayMs = 100)
        controller.initialize()
        advanceUntilIdle()
        for ((scenario, reason) in listOf(
            FakePairScenario.OtherCancelled to Failure.OtherCancelled,
            FakePairScenario.Unconfirmed to Failure.Unconfirmed,
        )) {
            fake.setPairScenario(scenario)
            controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
            advanceUntilIdle()
            val words = (controller.uiState.value.pairState as PairUiState.Comparing).words
            controller.confirmPairing(true)
            runCurrent()
            assertEquals(words, (controller.uiState.value.pairState as PairUiState.Confirming).words)
            advanceUntilIdle()
            assertEquals(reason, (controller.uiState.value.pairState as PairUiState.Error).failure)
            assertEquals(reason == Failure.Unconfirmed, controller.uiState.value.peers.isNotEmpty())
        }
        controller.close()
    }

    @Test
    fun cancellingDuringTheIdentityCheckSendsNoApproval() = runTest {
        val cipher = TestCipher()
        var confirmationSent = false
        val (controller, fake, _) = createController(this, cipher) { client ->
            object : Portchime by client {
                override suspend fun confirm(matches: Boolean) {
                    confirmationSent = matches
                    client.confirm(matches)
                }
            }
        }
        controller.initialize()
        advanceUntilIdle()
        controller.startScannedPairing("0745380261/192.168.1.42:52811", "laptop")
        advanceUntilIdle()
        cipher.onDecrypt = controller::cancelPairing
        controller.confirmPairing(true)
        advanceUntilIdle()

        val error = controller.uiState.value.pairState as PairUiState.Error
        assertEquals(Failure.Cancelled, error.failure)
        assertEquals("Pairing cancelled. Nothing was saved.", error.message)
        assertFalse(confirmationSent)
        assertTrue(runCatching { fake.confirm(true) }.exceptionOrNull() is PortchimeException)
        assertTrue(controller.uiState.value.peers.isEmpty())
        controller.close()
    }

    @Test
    fun cancellationRacingNativeConfirmationPreservesTheSaveOutcome() = runTest {
        for ((native, expected) in listOf(
            Failure.Busy to Failure.Cancelled,
            Failure.PairingFailed to Failure.Cancelled,
            Failure.CancelledLate to Failure.CancelledLate,
            Failure.LostLate to Failure.LostLate,
            Failure.NotSaved to Failure.NotSaved,
            Failure.Unconfirmed to Failure.Unconfirmed,
        )) {
            val entered = CompletableDeferred<Unit>()
            val stopped = CompletableDeferred<Unit>()
            val (controller, _, _) = createController(this, directory = tempFolder.newFolder()) { client ->
                object : Portchime by client {
                    override suspend fun confirm(matches: Boolean) {
                        entered.complete(Unit)
                        stopped.await()
                        throw PortchimeException(native)
                    }
                    override suspend fun stop() {
                        client.stop()
                        stopped.complete(Unit)
                    }
                }
            }
            controller.initialize()
            advanceUntilIdle()
            controller.startScannedPairing("0745380261/192.168.1.42:52811", "laptop")
            advanceUntilIdle()
            controller.confirmPairing(true)
            runCurrent()
            assertTrue(entered.isCompleted)
            controller.cancelPairing()
            advanceUntilIdle()
            val error = controller.uiState.value.pairState as PairUiState.Error
            assertEquals(expected, error.failure)
            if (native == Failure.LostLate) {
                assertTrue(error.message.contains("the Mac may have saved this phone"))
            }
            controller.close()
        }
    }

    @Test
    fun cancelWhileWaitingForTheMacWarnsThatItMayHaveSavedThePhone() = runTest {
        val (controller, _, _) = createController(this, stepDelayMs = 100)
        controller.initialize()
        advanceUntilIdle()
        controller.startScannedPairing("0745380261/192.168.1.42:52811", "laptop")
        advanceUntilIdle()
        controller.confirmPairing(true)
        runCurrent()
        controller.cancelPairing()
        advanceUntilIdle()
        val error = controller.uiState.value.pairState as PairUiState.Error
        assertEquals(Failure.CancelledLate, error.failure)
        assertTrue(error.message.contains("the Mac may have saved this phone"))
        assertTrue(controller.uiState.value.peers.isEmpty())
        controller.close()
    }

    @Test
    fun resetPairStateCancelsPendingComparisonOnClient() = runTest {
        val (controller, fake, _) = createController(this)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        assertTrue(controller.uiState.value.pairState is PairUiState.Comparing)

        // Closing the pair screen calls resetPairState(), which must cancel the pending
        // comparison on the client so the Mac stops waiting.
        controller.resetPairState()
        advanceUntilIdle()
        assertEquals(PairUiState.Idle, controller.uiState.value.pairState)

        val confirmAfterReset = runCatching { fake.confirm(true) }.exceptionOrNull()
        assertTrue(confirmAfterReset is PortchimeException)
        assertTrue(controller.uiState.value.peers.isEmpty())
        controller.close()
    }

    @Test
    fun cancelDuringClaimingThenImmediateRetryDoesNotInterruptReplacement() = runTest {
        lateinit var pending: PendingClaim
        val (controller, _, _) = createController(this) { PendingClaim(it).also { claim -> pending = claim } }
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "first", "192.168.1.42:52811")
        runCurrent()
        assertEquals(listOf("first"), pending.claims)
        controller.cancelPairing()
        controller.startPairing("0745380261", "second", "192.168.1.42:52811")
        advanceUntilIdle()

        try {
            assertTrue(pending.stopping)
            assertTrue(pending.firstCancelled)
            assertEquals(listOf("first"), pending.claims)
        } finally {
            pending.finishStop.complete(Unit)
        }
        advanceUntilIdle()
        assertEquals(listOf("first", "second"), pending.claims)
        val comparing = controller.uiState.value.pairState as PairUiState.Comparing
        assertEquals("second", comparing.label)
        controller.confirmPairing(true)
        advanceUntilIdle()
        assertEquals(listOf("second"), controller.uiState.value.peers.map { it.label })
        controller.close()
    }

    @Test
    fun closingDuringConfirmationReloadsCommittedPeer() = runTest {
        val (controller, fake, _) = createController(this, stepDelayMs = 100L)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        assertTrue(controller.uiState.value.pairState is PairUiState.Comparing)

        // Commit the peer directly before the confirming UI finishes, then dismiss screen.
        controller.confirmPairing(true)
        advanceTimeBy(30L)
        runCurrent()
        assertTrue(controller.uiState.value.pairState is PairUiState.Confirming)
        // Simulate peer store commit completing before screen dismissal.
        val committedPeer = com.portchime.client.Peer("laptop", "a".repeat(64))
        FilePeerStore(File(tempFolder.root, "peers.tsv")).save(committedPeer)

        controller.resetPairState()
        advanceUntilIdle()

        assertEquals(PairUiState.Idle, controller.uiState.value.pairState)
        assertEquals(listOf("laptop"), controller.uiState.value.peers.map { it.label })
        assertEquals(ConnectionState.Offline, fake.state.value)
        controller.close()
    }

    @Test
    fun forwardLifecycleCoversAllStatesRevocationDeviceRemovalAndOpenFailure() = runTest {
        val (controller, fake, launcher) = createController(this)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        advanceUntilIdle()

        val relay = Route.Relay("https://relay.example.com")
        controller.selectHost("laptop")
        controller.loadServices("laptop", relay)
        advanceUntilIdle()
        val loaded = controller.uiState.value.servicesState as ServicesUiState.Loaded
        assertTrue(loaded.services.any { it.name == "t3-code" })

        // Forward fails to open (port in use) -> foreground service is rolled back and stopped
        fake.setNextOpenFailure(Failure.PortInUse)
        controller.openForward("laptop", relay, "t3-code", "13773")
        advanceUntilIdle()
        assertNull(controller.uiState.value.activeForward)
        assertEquals(ForwardPhase.Idle, controller.uiState.value.forwardPhase)
        assertEquals(Failure.PortInUse, controller.uiState.value.openError?.failure)
        assertEquals(1, launcher.stopCount)

        // Open over relay succeeds and starts foreground service
        controller.openForward("laptop", relay, "t3-code", "13773")
        advanceUntilIdle()
        assertEquals(Forward("laptop", "t3-code", 13773), controller.uiState.value.activeForward)
        assertEquals(ForwardPhase.Active, controller.uiState.value.forwardPhase)
        assertEquals(ConnectionState.Relayed, controller.uiState.value.connectionState)

        // Transition across Connecting and Direct states without dropping active forward
        fake.simulateConnectionState(ConnectionState.Connecting)
        advanceUntilIdle()
        assertEquals(ConnectionState.Connecting, controller.uiState.value.connectionState)
        assertNotNull(controller.uiState.value.activeForward)

        fake.simulateConnectionState(ConnectionState.Direct)
        advanceUntilIdle()
        assertEquals(ConnectionState.Direct, controller.uiState.value.connectionState)

        // Live service revocation stops forward and surfaces Revoked notice
        fake.simulateConnectionState(ConnectionState.Failed(Failure.Revoked))
        advanceUntilIdle()
        assertNull(controller.uiState.value.activeForward)
        assertEquals(ConnectionState.Failed(Failure.Revoked), controller.uiState.value.connectionState)
        assertEquals(Failure.Revoked, controller.uiState.value.lastTerminationNotice?.failure)

        // Re-opening the revoked service fails with Revoked, while another service still opens
        controller.openForward("laptop", relay, "t3-code", "13773")
        advanceUntilIdle()
        assertEquals(Failure.Revoked, controller.uiState.value.openError?.failure)

        controller.openForward("laptop", Route.Direct("192.168.1.42:4242"), "web-preview", "18080")
        advanceUntilIdle()
        assertEquals(ConnectionState.Direct, controller.uiState.value.connectionState)
        assertEquals(Forward("laptop", "web-preview", 18080), controller.uiState.value.activeForward)

        // Live device removal surfaces DeviceRemoved and blocks subsequent service list
        fake.simulateConnectionState(ConnectionState.Failed(Failure.DeviceRemoved))
        advanceUntilIdle()
        assertNull(controller.uiState.value.activeForward)
        assertEquals(Failure.DeviceRemoved, controller.uiState.value.lastTerminationNotice?.failure)

        controller.loadServices("laptop", relay)
        advanceUntilIdle()
        assertEquals(Failure.DeviceRemoved, (controller.uiState.value.servicesState as ServicesUiState.Error).failure)
        controller.close()
    }

    @Test
    fun failedForegroundServiceStartAbortsBeforeOpeningClient() = runTest {
        val launcher = RecordingServiceLauncher()
        val (controller, fake, _) = createController(this, launcher = launcher)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        advanceUntilIdle()

        launcher.failNextStart = true
        controller.openForward("laptop", Route.Relay("https://relay.example.com"), "t3-code", "13773")
        advanceUntilIdle()

        assertNull(controller.uiState.value.activeForward)
        assertEquals(ForwardPhase.Idle, controller.uiState.value.forwardPhase)
        assertEquals(ConnectionState.Offline, fake.state.value)
        assertEquals(Failure.Unavailable, controller.uiState.value.openError?.failure)
        controller.close()
    }

    @Test
    fun stopDuringDelayedOpenCancelsAndNeverPublishesActiveForward() = runTest {
        val (controller, fake, launcher) = createController(this, stepDelayMs = 100L)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        advanceUntilIdle()

        controller.openForward("laptop", Route.Relay("https://relay.example.com"), "t3-code", "13773")
        advanceTimeBy(30L)
        runCurrent()
        assertEquals(ForwardPhase.Opening, controller.uiState.value.forwardPhase)

        // Stop while client.open is still suspended in flight
        val stopped = controller.stopForwardAndAwait()
        advanceUntilIdle()

        assertTrue(stopped)
        assertNull(controller.uiState.value.activeForward)
        assertEquals(ForwardPhase.Idle, controller.uiState.value.forwardPhase)
        assertEquals(ConnectionState.Offline, fake.state.value)
        assertTrue(launcher.stopCount >= 1)
        controller.close()
    }

    @Test
    fun failedClientStopSurfacesErrorAndPreservesActiveForward() = runTest {
        val (controller, fake, launcher) = createController(this)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        advanceUntilIdle()

        controller.openForward("laptop", Route.Relay("https://relay.example.com"), "t3-code", "13773")
        advanceUntilIdle()
        val stopsBefore = launcher.stopCount

        fake.setNextStopFailure(Failure.Internal)
        val firstAttempt = controller.stopForwardAndAwait()
        assertFalse(firstAttempt)
        assertNotNull(controller.uiState.value.activeForward)
        assertNotNull(controller.uiState.value.stopError)
        assertEquals(stopsBefore, launcher.stopCount)

        // Retrying stop succeeds and clears error + foreground service
        val retryAttempt = controller.stopForwardAndAwait()
        assertTrue(retryAttempt)
        assertNull(controller.uiState.value.activeForward)
        assertNull(controller.uiState.value.stopError)
        assertEquals(stopsBefore + 1, launcher.stopCount)
        controller.close()
    }

    @Test
    fun cancellingAClaimInterruptsTheCallAndStopsTheClient() = runTest {
        lateinit var pending: PendingClaim
        val (controller, _, _) = createController(this) { PendingClaim(it).also { claim -> pending = claim } }
        controller.initialize()
        advanceUntilIdle()
        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        runCurrent()
        assertEquals(listOf("laptop"), pending.claims)
        controller.cancelPairing()
        pending.finishStop.complete(Unit)
        advanceUntilIdle()
        assertTrue(pending.firstCancelled)
        assertTrue(pending.stopping)
        assertEquals(Failure.Cancelled, (controller.uiState.value.pairState as PairUiState.Error).failure)
        controller.close()
    }

    @Test
    fun switchingHostsDiscardsThePreviousServiceList() = runTest {
        val (controller, _, _) = createController(this, stepDelayMs = 100L)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "host-a", "192.168.1.42:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        advanceUntilIdle()
        controller.startPairing("0745380261", "host-b", "192.168.1.43:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        advanceUntilIdle()

        val relay = Route.Relay("https://relay.example.com")
        controller.selectHost("host-a")
        controller.loadServices("host-a", relay)
        advanceTimeBy(30L)
        runCurrent()

        // Switch to host-b before host-a's response finishes
        controller.selectHost("host-b")
        advanceUntilIdle()
        assertEquals("host-b", controller.uiState.value.selectedHost)
        assertEquals(ServicesUiState.Idle, controller.uiState.value.servicesState)
        controller.close()
    }

    @Test
    fun midProcessKeystoreDeletionStopsActiveForwardAndBlocksOperations() = runTest {
        val cipher = TestCipher()
        val (controller, fake, launcher) = createController(this, cipher = cipher)
        controller.initialize()
        advanceUntilIdle()

        controller.startPairing("0745380261", "laptop", "192.168.1.42:52811")
        advanceUntilIdle()
        controller.confirmPairing(true)
        advanceUntilIdle()

        controller.openForward("laptop", Route.Relay("https://relay.example.com"), "t3-code", "13773")
        advanceUntilIdle()
        assertNotNull(controller.uiState.value.activeForward)

        // Delete wrapping key while process is still alive and resume/check integrity
        cipher.deleteKey()
        controller.verifyIdentityIntegrity()
        advanceUntilIdle()

        assertTrue(controller.uiState.value.identityStatus is IdentityStatus.KeyUnavailable)
        assertNull(controller.uiState.value.activeForward)
        assertEquals(ConnectionState.Offline, fake.state.value)
        assertTrue(launcher.stopCount >= 1)

        // Explicit reset clears old peers and restores Ready state
        controller.resetIdentityAndRestart()
        advanceUntilIdle()
        assertEquals(IdentityStatus.Ready, controller.uiState.value.identityStatus)
        assertTrue(controller.uiState.value.peers.isEmpty())
        controller.close()
    }

    @Test
    fun corruptPeerStoreOffersRecoverableRetryInsteadOfForcedIdentityReset() = runTest {
        val cipher = TestCipher()
        val (first, _, _) = createController(this, cipher = cipher)
        first.initialize()
        advanceUntilIdle()
        first.close()

        // Corrupt peers.tsv while keeping identity.bin and Keystore key valid
        val peerFile = File(tempFolder.root, "peers.tsv")
        peerFile.writeText("not-a-valid-line\n")

        val (second, _, _) = createController(this, cipher = cipher)
        second.initialize()
        advanceUntilIdle()
        assertTrue(second.uiState.value.identityStatus is IdentityStatus.RecoverableError)

        // Repairing the file and retrying recovers without destroying the identity
        peerFile.delete()
        second.retryInitialize()
        advanceUntilIdle()
        assertEquals(IdentityStatus.Ready, second.uiState.value.identityStatus)
        second.close()
    }
}
