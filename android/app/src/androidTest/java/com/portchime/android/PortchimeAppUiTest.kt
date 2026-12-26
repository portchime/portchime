package com.portchime.android

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.portchime.android.fake.FakePairScenario
import com.portchime.android.fake.FakePortchime
import com.portchime.android.storage.AndroidKeystoreCipher
import com.portchime.android.storage.FilePeerStore
import com.portchime.android.storage.KeystoreIdentityStore
import com.portchime.android.storage.RoutePreferencesStore
import com.portchime.android.ui.PortchimeRoot
import com.portchime.android.ui.PortchimeTheme
import com.portchime.client.Failure
import com.portchime.client.Forward
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class PortchimeAppUiTest {
    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var testDir: File
    private lateinit var cipher: AndroidKeystoreCipher
    private lateinit var controller: PortchimeController
    private val fake = FakePortchime(stepDelayMs = 25L)

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        testDir = File(context.cacheDir, "ui-test-${System.nanoTime()}").apply { mkdirs() }
        cipher = AndroidKeystoreCipher("com.portchime.android.test.ui.wrap.v1").apply {
            runCatching { deleteKey() }
        }
        controller = PortchimeController(
            identityStore = KeystoreIdentityStore(File(testDir, "identity.bin"), cipher),
            peerStore = FilePeerStore(File(testDir, "peers.tsv")),
            routeStore = RoutePreferencesStore(File(testDir, "routes.properties")),
            client = fake,
            serviceLauncher = object : ForwardServiceLauncher {
                override fun startForwardService(forward: Forward) = Unit
                override fun stopForwardService() = Unit
            },
        )
        controller.initialize()
    }

    @After
    fun tearDown() {
        controller.close()
        runCatching { cipher.deleteKey() }
        testDir.deleteRecursively()
    }

    private fun showPairing(): StateRestorationTester {
        val restoration = StateRestorationTester(composeRule)
        restoration.setContent {
            PortchimeTheme {
                PortchimeRoot(
                    controller = controller,
                    onRequestOpenForward = { host, route, service, portText ->
                        controller.openForward(host, route, service, portText)
                    },
                    onOpenNotificationSettings = {},
                )
            }
        }

        composeRule.waitUntil(timeoutMillis = 10_000) {
            composeRule.onAllNodesWithTag("pair_mac_action").fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onNodeWithTag("pair_mac_action").assertTextContains("Pair a Mac").performClick()
        composeRule.onNodeWithText("portchime pair invite phone --qr").assertIsDisplayed()
        composeRule.onNodeWithTag("pair_label_input").performTextInput("laptop")
        return restoration
    }

    private fun submit(code: String = "0745380261") {
        composeRule.onNodeWithTag("pair_code_input").performTextReplacement(code)
        composeRule.onNodeWithTag("pair_address_input").performTextReplacement("192.168.1.42:52811")
        composeRule.onNodeWithTag("pair_submit_button").performScrollTo().performClick()
    }

    private fun waitForTag(tag: String) {
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test
    fun typoStaysEditableButDoesNotSurviveRecreation() {
        val restoration = showPairing()
        submit("0745380262")
        composeRule.onNodeWithText("Check the ten digits", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag("pair_code_input").assertTextContains("0745380262")
        restoration.emulateSavedInstanceStateRestore()
        composeRule.onNodeWithTag("pair_code_input").assertTextContains("")
        composeRule.onNodeWithTag("pair_submit_button").assertIsNotEnabled()
    }

    @Test
    fun wrongCodeRemoteCancellationAndExpiryDoNotSaveTheMac() {
        showPairing()
        fake.setPairScenario(FakePairScenario.WrongCode)
        submit()
        waitForTag("pair_error_card")
        composeRule.onNodeWithText("The code did not match", substring = true).assertIsDisplayed()
        fake.setPairScenario(FakePairScenario.Normal)
        for ((reason, text) in listOf(
            Failure.OtherCancelled to "The Mac cancelled pairing",
            Failure.Expired to "The code expired",
        )) {
            submit()
            waitForTag("comparison_words")
            runBlocking { fake.interruptComparison(reason) }
            waitForTag("pair_error_card")
            composeRule.onNodeWithText(text, substring = true).assertIsDisplayed()
            composeRule.onNodeWithTag("comparison_words").assertDoesNotExist()
            assertTrue(controller.uiState.value.peers.isEmpty())
        }
    }

    @Test
    fun comparisonRequiresANewTapAndCancelSavesNothing() {
        showPairing()
        composeRule.mainClock.autoAdvance = false
        try {
            submit()
            composeRule.waitUntil(timeoutMillis = 5_000) {
                controller.uiState.value.pairState is PairUiState.Comparing
            }
            composeRule.mainClock.advanceTimeByFrame()
            composeRule.onNodeWithTag("words_match_button").assertIsNotEnabled()
            composeRule.onNodeWithTag("cancel_pair_button").assertIsNotEnabled()
            composeRule.mainClock.advanceTimeBy(1000)
        } finally {
            composeRule.mainClock.autoAdvance = true
        }
        composeRule.onNodeWithTag("cancel_pair_button").assertIsEnabled().performClick()
        waitForTag("pair_error_card")
        composeRule.onNodeWithText("Pairing cancelled. Nothing was saved.").assertIsDisplayed()
        assertTrue(controller.uiState.value.peers.isEmpty())
    }

    @Test
    fun pairCompareListOpenAndStopFlowWorksEndToEnd() {
        showPairing()
        submit()
        waitForTag("comparison_words")
        composeRule.onNodeWithText("Compare all three words, in this order, with the other screen.").assertIsDisplayed()
        composeRule.onNodeWithTag("comparison_words").assertTextContains("harbor\nwalnut\nlantern")
        composeRule.mainClock.advanceTimeBy(1000)
        composeRule.onNodeWithTag("words_match_button").assertIsEnabled().performClick()
        waitForTag("open_paired_host_button")
        composeRule.onNodeWithText("Pairing shares nothing by itself.", substring = true).assertIsDisplayed()
        composeRule.onNodeWithText("portchime grant phone <service>").assertIsDisplayed()
        composeRule.onNodeWithTag("open_paired_host_button").performClick()

        composeRule.onNodeWithTag("route_relay_chip").performClick()
        composeRule.onNodeWithTag("route_relay_input").performTextInput("https://relay.example.com")
        composeRule.onNodeWithTag("load_services_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("service_open_t3-code").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("service_open_t3-code").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("active_forward_address").fetchSemanticsNodes().isNotEmpty() &&
                composeRule.onAllNodesWithTag("connection_state_pill").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.waitUntil(timeoutMillis = 5_000) {
            runCatching {
                composeRule.onNodeWithTag("connection_state_pill").assertTextContains("Relayed")
                true
            }.getOrDefault(false)
        }
        composeRule.onNodeWithTag("active_forward_address").assertTextContains("127.0.0.1:13773", substring = true)

        composeRule.onNodeWithTag("stop_forward_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("active_forward_address").fetchSemanticsNodes().isEmpty()
        }
    }
}
