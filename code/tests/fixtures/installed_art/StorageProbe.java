// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Process;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;

/** Run after package binding, before the Application exists, in a fresh installation. */
public final class StorageProbe {
    private StorageProbe() {}

    public static final class Session {
        private final Context context;

        private Session(Context context) {
            this.context = context;
        }

        public static Session create(Context context) {
            return new Session(context);
        }
    }

    public static final class Reader {
        private final Session session;

        public Reader(Session session) {
            this.session = session;
        }

        public String name() {
            return session.context.getPackageName();
        }
    }

    public static final class PackageState {
        private String name;
        private int ambiguous;
        private int conditional;
        private int foreign;

        public String getName() {
            return name;
        }

        public void init(Context context) {
            name = context.getPackageName();
        }

        public int getAmbiguous() {
            return ambiguous;
        }

        public void writeFirst() {
            ambiguous = 1;
        }

        public void writeSecond() {
            ambiguous = 2;
        }

        public int getConditional() {
            return conditional;
        }

        public void writeIfPresent(Context context) {
            if (context != null) conditional = 1;
        }

        public int getForeign() {
            return foreign;
        }

        public void writeOther(PackageState other) {
            other.foreign = 1;
        }
    }

    public static final class Ambiguous {
        public Ambiguous(Context context) {
            throw new AssertionError("An ambiguous constructor must not run");
        }

        public Ambiguous(Session session) {
            throw new AssertionError("An ambiguous constructor must not run");
        }
    }

    public static final class Cycle {
        public Cycle(Cycle dependency) {
            throw new AssertionError("A cyclic constructor must not run");
        }
    }

    public static File directory(Context context) {
        return context.getFilesDir();
    }

    public static int uid(Context context) {
        return context.getApplicationInfo().uid;
    }

    private static native String exchange(String path) throws IOException;

    public static String[] verify(Context context, File files, String packageName, int uid)
            throws IOException {
        if (context == null || context.getApplicationContext() != null
                || context.getClassLoader() != StorageProbe.class.getClassLoader()) {
            throw new IllegalStateException("Expected the bound package Context before Application creation");
        }
        ApplicationInfo info = context.getApplicationInfo();
        if (!context.getPackageName().equals(packageName) || !info.packageName.equals(packageName)) {
            throw new IllegalArgumentException("Package name differs from the bound package");
        }
        if (uid != info.uid || uid != Process.myUid()) {
            throw new IllegalArgumentException("UID differs from the package or process UID");
        }
        if (!context.getFilesDir().equals(files) || !new File(info.dataDir, "files").equals(files)
                || !files.isDirectory()) {
            throw new IllegalArgumentException("Expected the bound package's files directory");
        }

        byte[] identity = new byte[15];
        try (DataInputStream in = new DataInputStream(context.getAssets().open("identity.txt"))) {
            in.readFully(identity);
            if (in.read() != -1 || !"installed-arm64".equals(new String(identity, StandardCharsets.US_ASCII))) {
                throw new IOException("Unexpected contents of assets/identity.txt");
            }
        }

        System.loadLibrary("storage_probe");
        File target = new File(files, "storage-probe.txt");
        Files.write(target.toPath(), identity, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        String observed = exchange(target.getAbsolutePath());
        String result;
        try (DataInputStream in = new DataInputStream(new FileInputStream(target))) {
            byte[] bytes = new byte[identity.length];
            in.readFully(bytes);
            result = new String(bytes, StandardCharsets.US_ASCII);
            if (in.read() != -1 || !"INSTALLED-ARM64".equals(result)) {
                throw new IOException("Unexpected JNI writeback in the private file");
            }
        }
        return new String[] {target.getAbsolutePath(), packageName, Integer.toString(uid), observed, result};
    }
}
