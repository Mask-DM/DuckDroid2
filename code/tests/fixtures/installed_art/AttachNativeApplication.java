// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.app.Application;
import android.content.Context;

import org.duckdroid.OptionalFeature;

/** Exercise the APK's own class loader and ART before publication of the Application. */
public final class AttachNativeApplication extends Application {
    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        if (base.getClassLoader() != OptionalFeature.class.getClassLoader()) {
            throw new AssertionError("JNI class belongs to a different loader");
        }
        System.loadLibrary("jni_optional_class");
        int add = OptionalFeature.add(-7, 12);
        int sum = OptionalFeature.sum(140, -40);
        if (add != 5 || sum != 100) {
            throw new AssertionError("unexpected JNI results " + add + " and " + sum);
        }
        System.out.println("DUCK_ART_ATTACH_NATIVE_OK add=" + add + " sum=" + sum);
    }

    @Override
    public void onCreate() {
        throw new AssertionError("attach-only test reached onCreate");
    }
}
