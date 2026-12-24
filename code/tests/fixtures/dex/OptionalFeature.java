// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid;

public class OptionalFeature {
    public static String message;
    public static final String CONSTANT = "constant";
    public static volatile String published;

    public static String getMessage() {
        return message;
    }

    public static native int add(int a, int b);
    public static native int sum(int a, int b);
}
