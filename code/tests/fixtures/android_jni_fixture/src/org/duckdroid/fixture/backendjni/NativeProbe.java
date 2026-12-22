// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.fixture.backendjni;

final class NativeProbe {
    static final String LIBRARY = "libduckjnifixture.so";

    static {
        System.loadLibrary("duckjnifixture");
    }

    private NativeProbe() {}

    static native long[] measure(String input);
}
