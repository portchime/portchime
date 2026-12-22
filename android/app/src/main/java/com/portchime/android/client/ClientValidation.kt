package com.portchime.android.client

import com.portchime.client.Route
import java.net.URI

object ClientValidation {
    private val LABEL_REGEX = Regex("^[A-Za-z0-9._-]{1,32}$")
    private val PUBLIC_KEY_HEX_REGEX = Regex("^[0-9a-f]{64}$")
    private val IPV4_REGEX = Regex(
        "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$",
    )

    fun isValidHostLabel(label: String): Boolean = LABEL_REGEX.matches(label)

    fun isValidPublicKeyHex(hex: String): Boolean = PUBLIC_KEY_HEX_REGEX.matches(hex)

    fun isValidNumericIp(raw: String): Boolean {
        val ip = raw.trim()
        if (ip.isEmpty() || ip.any { it.isWhitespace() } || ip.contains('%')) {
            return false
        }
        if (IPV4_REGEX.matches(ip)) {
            return ip != "0.0.0.0"
        }
        return isValidNumericIpv6(ip)
    }

    fun isValidDirectAddress(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) {
            return false
        }
        val (host, portText) = if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close <= 1 || close + 2 > trimmed.length || trimmed[close + 1] != ':') {
                return false
            }
            trimmed.substring(1, close) to trimmed.substring(close + 2)
        } else {
            val colon = trimmed.lastIndexOf(':')
            if (colon <= 0 || colon != trimmed.indexOf(':')) {
                return false
            }
            trimmed.substring(0, colon) to trimmed.substring(colon + 1)
        }
        val port = parsePort(portText) ?: return false
        return port in 1..65535 && isValidNumericIp(host)
    }

    fun isValidRelayUrl(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) {
            return false
        }
        return try {
            val uri = URI(trimmed)
            uri.scheme.equals("https", ignoreCase = true) &&
                !uri.host.isNullOrBlank() &&
                uri.userInfo == null
        } catch (_: Exception) {
            false
        }
    }

    fun isValidRoute(route: Route): Boolean = when (route) {
        is Route.Direct -> isValidDirectAddress(route.address)
        is Route.Relay -> isValidRelayUrl(route.url)
    }

    fun parsePort(raw: String): Int? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || !trimmed.all { it.isDigit() }) {
            return null
        }
        return trimmed.toIntOrNull()?.takeIf { it in 1..65535 }
    }

    private fun isValidNumericIpv6(ip: String): Boolean {
        if (!ip.contains(':') || ip.contains('.') || ip.startsWith(":") && !ip.startsWith("::")) {
            return false
        }
        if (ip.endsWith(":") && !ip.endsWith("::")) {
            return false
        }
        val doubleColonSplit = ip.split("::")
        if (doubleColonSplit.size > 2) {
            return false
        }
        val left = if (doubleColonSplit[0].isEmpty()) emptyList() else doubleColonSplit[0].split(':')
        val right = if (doubleColonSplit.size == 2 && doubleColonSplit[1].isNotEmpty()) {
            doubleColonSplit[1].split(':')
        } else {
            emptyList()
        }
        val groups = left + right
        val validCount = if (doubleColonSplit.size == 2) {
            groups.size < 8
        } else {
            groups.size == 8
        }
        if (!validCount || groups.any { it.isEmpty() || it.length > 4 || !it.all { ch -> ch.isHexDigit() } }) {
            return false
        }
        // Reject unspecified :: address.
        val allZero = groups.all { it.all { ch -> ch == '0' } }
        return !allZero
    }

    private fun Char.isHexDigit(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
