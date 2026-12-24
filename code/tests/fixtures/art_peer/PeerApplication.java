// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.app.Application;

public final class PeerApplication extends Application {
    private static PeerApplication instance;
    private final Counter counter = new Counter();

    @Override public void onCreate() {
        super.onCreate();
        instance = this;
        AppArtPeer.start(this);
    }

    public static PeerApplication current() { return instance; }
    public Counter counter() { return counter; }
}
