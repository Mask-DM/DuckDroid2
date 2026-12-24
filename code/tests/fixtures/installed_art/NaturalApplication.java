// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.app.Application;
import android.content.Context;

import org.duckdroid.OptionalFeature;

public final class NaturalApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        Context base = getBaseContext();
        if (base == null || getApplicationContext() != this || base.getApplicationContext() != this) {
            throw new AssertionError("Application context identity mismatch");
        }
        if (base.getClassLoader() != OptionalFeature.class.getClassLoader()) {
            throw new AssertionError("JNI class belongs to a different loader");
        }

        System.loadLibrary("jni_optional_class");
        int add1 = OptionalFeature.add(-7, 12);
        int sum1 = OptionalFeature.sum(140, -40);
        int add2 = OptionalFeature.add(36, 6);
        int sum2 = OptionalFeature.sum(-9, -8);
        String results = "add1=" + add1 + " sum1=" + sum1 + " add2=" + add2 + " sum2=" + sum2;
        if (add1 != 5 || sum1 != 100 || add2 != 42 || sum2 != -17) {
            throw new AssertionError("Unexpected JNI results " + results);
        }
        System.out.println("DUCK_NATIVE_READY " + results);
    }
}
