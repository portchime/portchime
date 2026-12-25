package com.portchime.android.client

import com.portchime.client.Route
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClientValidationTest {
    @Test
    fun pairingAcceptsOnlyLocalCodesWithTheCheckDigitAndKeepsLeadingZeros() {
        assertEquals("0745380261", ClientValidation.pairingDigits(" 074 538 0261 "))
        assertEquals("0740012349", ClientValidation.pairingDigits("0740012349"))
        assertEquals("0000000000", ClientValidation.pairingDigits("0000000000"))
        for (bad in listOf("0745380262", "074538026", "1000000008", "000000000０", "074-538-0261", "0745380261\n")) {
            assertNull(ClientValidation.pairingDigits(bad))
        }
        assertTrue(ClientValidation.isValidPairingLabel("studio-2"))
        assertFalse(ClientValidation.isValidPairingLabel("0745380261"))
        assertFalse(ClientValidation.isValidPairingLabel("074-538-0261"))
    }

    @Test
    fun validatesNumericIpsAndRoutesConsistentWithRustTransport() {
        assertTrue(ClientValidation.isValidNumericIp("192.168.1.42"))
        assertTrue(ClientValidation.isValidNumericIp("127.0.0.1"))
        assertTrue(ClientValidation.isValidNumericIp("::1"))
        assertTrue(ClientValidation.isValidNumericIp("fe80::1"))

        assertFalse(ClientValidation.isValidNumericIp("0.0.0.0"))
        assertFalse(ClientValidation.isValidNumericIp("255.255.255.255"))
        assertFalse(ClientValidation.isValidNumericIp("224.0.0.1"))
        assertFalse(ClientValidation.isValidNumericIp("239.255.255.250"))
        assertFalse(ClientValidation.isValidNumericIp("::"))
        assertFalse(ClientValidation.isValidNumericIp("ff02::1"))
        assertFalse(ClientValidation.isValidNumericIp("::ffff:127.0.0.1"))
        assertFalse(ClientValidation.isValidNumericIp("::ffff:7f00:1"))
        assertFalse(ClientValidation.isValidNumericIp("fe80::1%eth0"))
        assertFalse(ClientValidation.isValidNumericIp("macbook.local"))
        assertFalse(ClientValidation.isValidNumericIp("192.168.1.42:4242"))

        assertTrue(ClientValidation.isValidRoute(Route.Direct("192.168.1.42:4242")))
        assertTrue(ClientValidation.isValidRoute(Route.Direct("[::1]:4242")))
        assertFalse(ClientValidation.isValidRoute(Route.Direct("[192.168.1.42]:4242")))
        assertFalse(ClientValidation.isValidRoute(Route.Direct("192.168.1.42:0")))
        assertFalse(ClientValidation.isValidRoute(Route.Direct("224.0.0.1:4242")))
        assertFalse(ClientValidation.isValidRoute(Route.Direct("example.com:4242")))

        assertTrue(ClientValidation.isValidRoute(Route.Relay("https://relay.example.com")))
        assertFalse(ClientValidation.isValidRoute(Route.Relay("http://relay.example.com")))
        assertFalse(ClientValidation.isValidRoute(Route.Relay("https://user@relay.example.com")))

        assertEquals(13773, ClientValidation.parsePort("13773"))
        assertNull(ClientValidation.parsePort("0"))
        assertNull(ClientValidation.parsePort("65536"))
        assertNull(ClientValidation.parsePort("abc"))
    }
}
