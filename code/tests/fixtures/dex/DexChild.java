// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.fixture;

public class DexChild extends DexBase {
    public String title;
    private long sequence;
    private int length;
    private int foreign;

    public long getSequence() {
        return sequence;
    }

    public void setSequence(long value) {
        sequence = value;
    }

    public int getLength() {
        return length;
    }

    public void updateLength(String text) {
        length = text.length();
    }

    public int getForeign() {
        return foreign;
    }

    public void writeOther(DexChild other, int value) {
        other.foreign = value;
    }

    private native int scale(int value, int factor);
}
