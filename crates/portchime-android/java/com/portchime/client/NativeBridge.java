package com.portchime.client;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;

public final class NativeBridge {
    static {
        System.loadLibrary("portchime_android");
    }

    private static boolean initialized;

    private NativeBridge() {}

    /** Call from Application.onCreate before starting the first network worker. */
    public static synchronized void initialize(Context context) {
        if (initialized) return;
        Context app = context.getApplicationContext();
        install(app);
        app.getSystemService(ConnectivityManager.class).registerDefaultNetworkCallback(
            new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) {
                    nativeNetworkChange(true);
                }

                @Override public void onLost(Network network) {
                    nativeNetworkChange(false);
                }
            }
        );
        initialized = true;
    }

    private static native void nativeNetworkChange(boolean available);
    private static native void install(Context application);
}
