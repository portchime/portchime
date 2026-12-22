package com.portchime.android

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PortchimeAppUiTest {
    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun pairCompareListOpenAndStopFlowWorksEndToEnd() {
        // Wait for Keystore identity startup to finish.
        composeRule.waitUntil(timeoutMillis = 10_000) {
            composeRule.onAllNodesWithTag("pair_mac_action").fetchSemanticsNodes().isNotEmpty()
        }

        // Open pairing screen.
        composeRule.onNodeWithTag("pair_mac_action").performClick()

        // 1. Expired invitation surfaces an expired error.
        composeRule.onNodeWithTag("fake_invite_expired").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("pair_error_card").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Invitation expired").assertIsDisplayed()

        // 2. Codes that do not match decline without saving.
        composeRule.onNodeWithTag("fake_invite_valid").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("comparison_code_text").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("codes_mismatch_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("pair_error_card").fetchSemanticsNodes().isNotEmpty()
        }

        // 3. Matching codes complete pairing and save the host.
        composeRule.onNodeWithTag("fake_invite_valid").performClick()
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

        // Clean up the demo host so repeated test runs start cleanly.
        val app = composeRule.activity.application as PortchimeApp
        app.controller.removeLocalHost("laptop")
    }
}
