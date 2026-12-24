// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

public final class Counter {
    private int count;

    public synchronized int value() { return count; }

    public synchronized int add(int delta) {
        if (delta < 0) throw new IllegalArgumentException("Negative increment");
        count = Math.addExact(count, delta);
        return count;
    }
}
