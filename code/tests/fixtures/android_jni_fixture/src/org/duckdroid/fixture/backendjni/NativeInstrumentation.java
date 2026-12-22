// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.fixture.backendjni;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import java.util.Arrays;
import org.json.JSONObject;

public final class NativeInstrumentation extends Instrumentation {
    private static final String INPUT = "duckdroid-jni";
    private static final long[] EXPECTED = {1145324372L, 65542L, 579824032L};
    private String requestedLibrary;

    @Override
    public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        requestedLibrary = arguments == null
                ? NativeProbe.LIBRARY
                : arguments.getString("duckdroid_so", NativeProbe.LIBRARY);
        start();
    }

    @Override
    public void onStart() {
        Bundle result = new Bundle();
        int status = Activity.RESULT_CANCELED;
        try {
            if (!NativeProbe.LIBRARY.equals(requestedLibrary)) {
                throw new IllegalArgumentException("duckdroid_so must be " + NativeProbe.LIBRARY);
            }

            long[] nativeValues = NativeProbe.measure(INPUT);
            if (!Arrays.equals(EXPECTED, nativeValues)) {
                throw new IllegalStateException("unexpected native values " + Arrays.toString(nativeValues));
            }

            JSONObject receipt = new JSONObject()
                    .put("constructor", nativeValues[0])
                    .put("jni_on_load_version", nativeValues[1])
                    .put("input", INPUT)
                    .put("native_result", nativeValues[2])
                    .put("library", NativeProbe.LIBRARY)
                    .put("package", getTargetContext().getPackageName());
            result.putString("duckdroid_jni", receipt.toString());
            status = Activity.RESULT_OK;
        } catch (Exception | LinkageError error) {
            result.putString("duckdroid_jni_error", error.toString());
        }
        finish(status, result);
    }
}
