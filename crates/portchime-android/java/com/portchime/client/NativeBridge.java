package com.portchime.client;

import android.content.Context;

public final class NativeBridge {
    static {
        System.loadLibrary("portchime_android");
    }

    private NativeBridge() {}

    /** Call from Application.onCreate before starting the first network worker. */
    public static void initialize(Context context) {
        install(context.getApplicationContext());
    }

    private static native void install(Context application);
}
