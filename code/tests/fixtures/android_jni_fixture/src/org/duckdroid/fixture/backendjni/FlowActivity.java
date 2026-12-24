// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.fixture.backendjni;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class FlowActivity extends Activity {
    static final class State {
        long value;
    }

    private final State state = new State();
    private LinearLayout rows;
    private String token;
    private int index;
    private boolean awaiting;
    private boolean same;
    private long nativeBefore;
    private int nativeDelta;
    private long nativeAfter;

    private native long apply(State target, int delta);

    private void onNative(boolean identity, long before, int delta, long after) {
        if (!awaiting) throw new IllegalStateException("Unexpected JNI callback");
        awaiting = false;
        same = identity;
        nativeBefore = before;
        nativeDelta = delta;
        nativeAfter = after;
    }

    private void step(int delta) {
        ++index;
        long before = state.value;
        awaiting = true;
        long returned = apply(state, delta);
        if (awaiting) throw new IllegalStateException("Missing JNI callback");
        long after = state.value;
        System.out.println("DuckFlow/1 " + token + " " + index + " " + System.identityHashCode(state)
                + " " + before + " " + delta + " " + (same ? 1 : 0) + " " + nativeBefore
                + " " + nativeDelta + " " + nativeAfter + " " + returned + " " + after);

        boolean valid = same && before == nativeBefore && delta == nativeDelta
                && nativeAfter == before + delta && returned == nativeAfter && after == returned;
        label("#" + index + " = " + returned, 20, valid ? 0xff08745f : 0xffb82828);
    }

    private void label(String text, int size, int color) {
        TextView row = new TextView(this);
        row.setText(text);
        row.setTextSize(size);
        row.setTextColor(color);
        row.setTypeface(Typeface.MONOSPACE);
        row.setGravity(Gravity.CENTER);
        row.setMaxLines(1);
        int gap = Math.round(8 * getResources().getDisplayMetrics().density);
        row.setPadding(0, gap, 0, gap);
        rows.addView(row);
    }

    private static int[] parseSteps(String input) {
        if (input == null || input.length() > 71) return null;
        String[] parts = input.split(",", -1);
        if (parts.length > 6) return null;
        int[] steps = new int[parts.length];
        try {
            for (int i = 0; i < parts.length; ++i) {
                steps[i] = Integer.parseInt(parts[i]);
                if (!Integer.toString(steps[i]).equals(parts[i])) return null;
            }
        } catch (NumberFormatException error) {
            return null;
        }
        return steps;
    }

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        rows = new LinearLayout(this);
        rows.setGravity(Gravity.CENTER);
        rows.setOrientation(LinearLayout.VERTICAL);
        rows.setBackgroundColor(0xfff3f6fb);
        setContentView(rows);
        label("DuckDroid2   /   JNI", 17, 0xff1d469b);
        label("Java  →  ARM64  →  Java", 15, 0xff415271);

        token = getIntent().getStringExtra("dd_token");
        String input = getIntent().getStringExtra("dd_steps");
        if (token == null && input == null) {
            label("请通过 duck.py apk --jni-flow 启动", 14, 0xff415271);
            return;
        }
        int[] steps = parseSteps(input);
        if (token == null || !token.matches("[0-9a-f]{32}") || steps == null) {
            label("输入格式错误", 16, 0xffb82828);
            return;
        }

        System.loadLibrary("duckjnifixture");
        for (int delta : steps) step(delta);
    }
}
