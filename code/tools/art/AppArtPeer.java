// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.app.Application;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;

import java.io.File;
import java.io.IOException;

/** Opt-in debug source for one app's main process. Never include in release builds. */
public final class AppArtPeer {
    private static final String TAG = "DuckArtPeer";
    private static final String SOCKET = "duck-art.sock";
    private static boolean started;

    private AppArtPeer() {}

    public static synchronized void start(Application app) {
        if ((app.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0
                || !app.getPackageName().equals(Application.getProcessName())) {
            throw new IllegalStateException("Expected the debug APK's default application process");
        }
        if (started) throw new IllegalStateException("ART peer already started");
        started = true;
        new Thread(() -> listen(app), TAG).start();
    }

    // A killed process can leave the filesystem entry behind. Never unlink a regular file.
    private static void removeStaleSocket(String path) throws ErrnoException, IOException {
        try {
            if (!OsConstants.S_ISSOCK(Os.lstat(path).st_mode)) {
                throw new IOException("ART socket path is occupied");
            }
            if (!new File(path).delete()) throw new IOException("Cannot remove stale ART socket");
        } catch (ErrnoException error) {
            if (error.errno != OsConstants.ENOENT) throw error;
        }
    }

    private static void listen(Application app) {
        String path = new File(app.getFilesDir(), SOCKET).getAbsolutePath();
        try (LocalSocket socket = new LocalSocket()) {
            removeStaleSocket(path);
            socket.bind(new LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM));
            // LocalServerSocket borrows the descriptor from the bound socket.
            LocalServerSocket server = new LocalServerSocket(socket.getFileDescriptor());
            SharedPreferences ids = app.getSharedPreferences("duck-art-peer", 0);
            Log.i(TAG, "Ready");
            while (true) {
                LocalSocket client = server.accept();
                try (LocalSocket connection = client) {
                    if (connection.getPeerCredentials().getUid() != Process.myUid()) continue;
                    connection.setSoTimeout(30000);
                    // Reserve a generation before exposing handles. Survives process death.
                    int generation = ids.getInt("generation", 0) + 1;
                    if (generation <= 0 || !ids.edit().putInt("generation", generation).commit()) {
                        throw new IOException("Cannot reserve an ART session");
                    }
                    ArtWorker.serveApplication(app, generation,
                            connection.getInputStream(), connection.getOutputStream());
                } catch (IOException | RuntimeException failure) {
                    Log.w(TAG, "ART session closed", failure);
                }
            }
        } catch (ErrnoException | IOException | RuntimeException failure) {
            Log.e(TAG, "ART peer unavailable", failure);
        }
    }
}
