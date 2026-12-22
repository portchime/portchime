package com.portchime.android

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.portchime.android.fake.FakePortchime
import com.portchime.android.storage.AndroidKeystoreCipher
import com.portchime.android.storage.FilePeerStore
import com.portchime.android.storage.KeystoreIdentityStore
import com.portchime.android.storage.RoutePreferencesStore
import com.portchime.android.ui.PortchimeRoot
import com.portchime.android.ui.PortchimeTheme
import com.portchime.client.Forward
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

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        testDir = File(context.cacheDir, "ui-test-${System.nanoTime()}").apply { mkdirs() }
        cipher = AndroidKeystoreCipher("com.portchime.android.test.ui.wrap.v1").apply {
            runCatching { deleteKey() }
        }
        val fake = FakePortchime(stepDelayMs = 25L)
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

    @Test
    fun pairCompareListOpenAndStopFlowWorksEndToEnd() {
        composeRule.setContent {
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

        // Open pairing screen and enter expected Mac LAN IP.
        composeRule.onNodeWithTag("pair_mac_action").performClick()
        composeRule.onNodeWithTag("pair_host_ip_input").performTextInput("192.168.1.42")

        // 1. Expired invitation surfaces an expired error.
        composeRule.onNodeWithTag("pair_invitation_input").performTextInput("${FakePortchime.PREFIX_EXPIRED}sample")
        composeRule.onNodeWithTag("pair_submit_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("pair_error_card").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Invitation expired").assertIsDisplayed()

        // 2. Codes that do not match decline without saving.
        composeRule.onNodeWithTag("pair_invitation_input").performTextInput("demo:laptop")
        composeRule.onNodeWithTag("pair_submit_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("comparison_code_text").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("codes_mismatch_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("pair_error_card").fetchSemanticsNodes().isNotEmpty()
        }

        // 3. Matching codes complete pairing and save the host.
        composeRule.onNodeWithTag("pair_invitation_input").performTextInput("demo:laptop")
        composeRule.onNodeWithTag("pair_submit_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("codes_match_button").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("codes_match_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("open_paired_host_button").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("open_paired_host_button").performClick()

        // 4. Switch to Relay route, enter an approved relay URL, load services, open t3-code.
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

        // 5. Stop the forward and verify it closes cleanly.
        composeRule.onNodeWithTag("stop_forward_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("active_forward_address").fetchSemanticsNodes().isEmpty()
        }
    }
}
