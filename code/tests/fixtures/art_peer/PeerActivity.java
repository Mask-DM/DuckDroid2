// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Process;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class PeerActivity extends Activity {
    private Counter counter;
    private TextView number;
    private int displayed = -1;

    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            int value = counter.value();
            if (displayed != value) {
                displayed = value;
                number.setText(Integer.toString(value));
            }
            number.postDelayed(this, 200);
        }
    };

    private TextView label(String text, int size, int color) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setGravity(Gravity.CENTER);
        return view;
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        counter = ((PeerApplication) getApplication()).counter();
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setGravity(Gravity.CENTER);
        layout.setBackgroundColor(0xfff4f7fc);
        int gap = (int) (getResources().getDisplayMetrics().density * 22);
        TextView title = label("DuckDroid2   /   ART", 17, 0xff1b56aa);
        title.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        layout.addView(title);
        number = label("", 80, 0xff122340);
        number.setTypeface(Typeface.DEFAULT_BOLD);
        number.setPadding(0, gap, 0, gap);
        layout.addView(number);
        layout.addView(label("Application 中的计数器", 18, 0xff243d61));
        TextView pid = label("PID   " + Process.myPid(), 14, 0xff476385);
        pid.setPadding(0, gap / 2, 0, gap);
        layout.addView(pid);
        Button plus = new Button(this);
        plus.setText("在 Android 中加 1");
        plus.setTextColor(0xffffffff);
        plus.setBackgroundTintList(android.content.res.ColorStateList.valueOf(0xff1b56aa));
        plus.setPadding(gap, 0, gap, 0);
        plus.setOnClickListener(v -> counter.add(1));
        layout.addView(plus);
        setContentView(layout);
    }

    @Override protected void onResume() {
        super.onResume();
        refresh.run();
    }

    @Override protected void onPause() {
        number.removeCallbacks(refresh);
        super.onPause();
    }
}
