package com.portchime.smoke;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;
import com.portchime.client.NativeBridge;

public final class Probe extends Instrumentation {
    public static final class App extends Application {
        @Override public void onCreate() {
            super.onCreate();
            NativeBridge.initialize(this);
        }
    }

    private static native void check(Context application);

    @Override public void onCreate(Bundle arguments) {
        start();
    }

    @Override public void onStart() {
        // Wait for Application.onCreate to return, then use the reference from a different thread.
        waitForIdleSync();
        Context application = getTargetContext().getApplicationContext();
        check(application);
        NativeBridge.initialize(application);
        check(application);
        finish(Activity.RESULT_OK, new Bundle());
    }
}
