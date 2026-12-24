package com.portchime.android.client

import android.content.Context
import com.portchime.client.NativePortchime
import com.portchime.client.Portchime

/**
 * Integration boundary between the Android app and the Rust client library.
 */
object PortchimeBackend {
    fun initialize(applicationContext: Context) {
        NativePortchime.initialize(applicationContext)
    }

    fun createClient(): Portchime = NativePortchime
}
