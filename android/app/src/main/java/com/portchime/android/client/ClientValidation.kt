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

    fun isValidPairingLabel(label: String): Boolean {
        if (!isValidHostLabel(label)) return false
        // A misplaced code must never become a saved name, even with separators.
        val digits = label.filter { it.isDigit() }
        return label.any { it.isLetter() } || digits.length != 10 || !digits.startsWith('0')
    }

    /** Mirrors enrollment::code so a typo can be corrected without leaving the form. */
    fun pairingDigits(input: String): String? {
        if (input.length > 64) return null
        val digits = input.replace(" ", "")
        if (digits.length != 10 || digits[0] != '0' || digits.any { it !in '0'..'9' }) return null
        var sum = 0
        for ((index, digit) in digits.withIndex()) {
            val value = digit.digitToInt() * if (index % 2 == 0) 2 else 1
            sum += if (value > 9) value - 9 else value
        }
        return digits.takeIf { sum % 10 == 0 }
    }

    fun isValidPublicKeyHex(hex: String): Boolean = PUBLIC_KEY_HEX_REGEX.matches(hex)

    /**
     * Mirrors Rust `transport::valid_ip`: accepts numeric IPv4 or IPv6 addresses
     * while rejecting unspecified, multicast, IPv4 broadcast, scoped IPv6, and
     * IPv4-mapped IPv6 addresses.
     */
    fun isValidNumericIp(raw: String): Boolean {
        val ip = raw.trim()
        if (ip.isEmpty() || ip.any { it.isWhitespace() } || ip.contains('%')) {
            return false
        }
        if (IPV4_REGEX.matches(ip)) {
            val octets = ip.split('.').map { it.toInt() }
            val isUnspecified = octets.all { it == 0 }
            val isBroadcast = octets.all { it == 255 }
            val isMulticast = octets[0] in 224..239
            return !isUnspecified && !isBroadcast && !isMulticast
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
            val inner = trimmed.substring(1, close)
            if (!inner.contains(':')) {
                return false
            }
            inner to trimmed.substring(close + 2)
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
        if (!ip.contains(':') || ip.contains('.') || (ip.startsWith(":") && !ip.startsWith("::"))) {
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
        val rawGroups = left + right
        val validCount = if (doubleColonSplit.size == 2) {
            rawGroups.size < 8
        } else {
            rawGroups.size == 8
        }
        if (!validCount || rawGroups.any { it.isEmpty() || it.length > 4 || !it.all { ch -> ch.isHexDigit() } }) {
            return false
        }
        val missing = 8 - rawGroups.size
        val expanded = IntArray(8)
        var idx = 0
        for (group in left) {
            expanded[idx++] = group.toInt(16)
        }
        idx += missing
        for (group in right) {
            expanded[idx++] = group.toInt(16)
        }
        val isUnspecified = expanded.all { it == 0 }
        val isMulticast = (expanded[0] and 0xFF00) == 0xFF00
        val isIpv4Mapped = expanded[0] == 0 && expanded[1] == 0 && expanded[2] == 0 &&
            expanded[3] == 0 && expanded[4] == 0 && expanded[5] == 0xFFFF
        return !isUnspecified && !isMulticast && !isIpv4Mapped
    }

    private fun Char.isHexDigit(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
