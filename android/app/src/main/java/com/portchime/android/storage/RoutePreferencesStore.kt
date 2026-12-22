package com.portchime.android.storage

import com.portchime.client.Route
import java.io.File
import java.io.IOException
import java.util.Properties

/**
 * Stores per-host route preferences (Direct or Relay) and last-used loopback ports
 * separately from PeerStore. Never persists active forward state across process death.
 */
class RoutePreferencesStore(
    private val storageFile: File,
) {
    private val lock = Any()

    fun getRoute(host: String): Route? = synchronized(lock) {
        val props = loadProperties()
        val kind = props.getProperty("route.$host.kind") ?: return null
        val value = props.getProperty("route.$host.value") ?: return null
        when (kind) {
            KIND_DIRECT -> Route.Direct(value)
            KIND_RELAY -> Route.Relay(value)
            else -> null
        }
    }

    fun saveRoute(host: String, route: Route) = synchronized(lock) {
        val props = loadProperties()
        when (route) {
            is Route.Direct -> {
                props.setProperty("route.$host.kind", KIND_DIRECT)
                props.setProperty("route.$host.value", route.address)
            }
            is Route.Relay -> {
                props.setProperty("route.$host.kind", KIND_RELAY)
                props.setProperty("route.$host.value", route.url)
            }
        }
        saveProperties(props)
    }

    fun getLocalPort(host: String, service: String): Int? = synchronized(lock) {
        val props = loadProperties()
        props.getProperty("port.$host.$service")?.toIntOrNull()?.takeIf { it in 1..65535 }
    }

    fun saveLocalPort(host: String, service: String, port: Int) = synchronized(lock) {
        if (port !in 1..65535) return
        val props = loadProperties()
        props.setProperty("port.$host.$service", port.toString())
        saveProperties(props)
    }

    fun removeHost(host: String) = synchronized(lock) {
        val props = loadProperties()
        val toRemove = props.stringPropertyNames().filter {
            it == "route.$host.kind" || it == "route.$host.value" || it.startsWith("port.$host.")
        }
        if (toRemove.isEmpty()) return
        for (key in toRemove) {
            props.remove(key)
        }
        saveProperties(props)
    }

    fun clear() = synchronized(lock) {
        if (storageFile.exists()) {
            storageFile.delete()
        }
    }

    private fun loadProperties(): Properties {
        val props = Properties()
        if (!storageFile.exists()) {
            return props
        }
        try {
            storageFile.inputStream().use { props.load(it) }
        } catch (_: IOException) {
            return Properties()
        }
        return props
    }

    private fun saveProperties(props: Properties) {
        val out = java.io.ByteArrayOutputStream()
        props.store(out, "portchime-route-preferences-v1")
        try {
            KeystoreIdentityStore.atomicWrite(storageFile, out.toByteArray())
        } catch (_: IOException) {
            // Preferences are non-authoritative; ignore transient write errors.
        }
    }

    companion object {
        private const val KIND_DIRECT = "direct"
        private const val KIND_RELAY = "relay"
    }
}
