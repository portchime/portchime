package com.portchime.android.client

import android.content.Context
import com.portchime.android.fake.FakePortchime
import com.portchime.client.Portchime

/**
 * Single integration seam between the Android app and the Portchime client implementation.
 *
 * When Stream E's native library is merged, initialize `NativeBridge.initialize(applicationContext)`
 * here and return the real `Portchime` implementation.
 */
object PortchimeBackend {
    fun initialize(applicationContext: Context) {
        // Hook for com.portchime.client.NativeBridge.initialize(applicationContext) once
        // crates/portchime-android is wired into this build.
        @Suppress("UNUSED_EXPRESSION")
        applicationContext
    }

    fun createClient(): Portchime = FakePortchime()
}
