// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.fixture;

public class DexBase implements SubMarker {
    public int count;
    private static long seed;

    public int plus(int value) {
        return count + value;
    }

    public static native long hash(byte[] bytes, int length);
    public native String label(int index);
}

interface Marker {}
interface SubMarker extends Marker {}
