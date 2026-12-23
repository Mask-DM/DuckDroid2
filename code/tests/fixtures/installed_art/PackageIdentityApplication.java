// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.Manifest;
import android.app.AppComponentFactory;
import android.app.ActivityManager;
import android.app.ApplicationStartInfo;
import android.app.AppOpsManager;
import android.app.Application;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.content.pm.VersionedPackage;
import android.database.ContentObserver;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Process;
import android.os.SystemClock;
import android.os.UserManager;
import android.security.NetworkSecurityPolicy;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.system.ErrnoException;
import android.system.Os;
import android.system.StructStat;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/** Protocol assertions for a signed APK in the single-installation ART test environment. */
public final class PackageIdentityApplication extends Application {
    /** Opt in with android:appComponentFactory="org.duckdroid.art.PackageIdentityApplication$Factory". */
    public static final class Factory extends AppComponentFactory {
        private static String packageName;
        private static Application application;

        @Override
        public ClassLoader instantiateClassLoader(ClassLoader loader, ApplicationInfo info) {
            if (packageName != null || info.packageName == null || loader != Factory.class.getClassLoader()
                    || !Factory.class.getName().equals(info.appComponentFactory)
                    || !PackageIdentityApplication.class.getName().equals(info.className)) {
                throw new AssertionError("unexpected factory class loader request");
            }
            packageName = info.packageName;
            return super.instantiateClassLoader(loader, info);
        }

        @Override
        public Application instantiateApplication(ClassLoader loader, String name)
                throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            if (packageName == null || application != null || loader != Factory.class.getClassLoader()
                    || !PackageIdentityApplication.class.getName().equals(name)) {
                throw new AssertionError("unexpected factory application request");
            }
            application = super.instantiateApplication(loader, name);
            return application;
        }
    }

    private static void checkProcessBinding(Context context) {
        long requestedElapsed = Process.getStartRequestedElapsedRealtime();
        long requestedUptime = Process.getStartRequestedUptimeMillis();
        long startedElapsed = Process.getStartElapsedRealtime();
        long startedUptime = Process.getStartUptimeMillis();
        boolean provider = Security.getProvider("AndroidNSSP") != null;
        boolean cleartext = NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted();
        // These fixture manifests use the application flag, without an XML policy.
        boolean declared = (context.getApplicationInfo().flags
                & ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0;
        String state = " requested=" + requestedElapsed + "/" + requestedUptime
                + " started=" + startedElapsed + "/" + startedUptime + " provider=" + provider
                + " cleartext=" + cleartext + " declared=" + declared;
        if (requestedElapsed <= 0 || requestedElapsed > startedElapsed
                || startedElapsed > SystemClock.elapsedRealtime()
                || requestedUptime <= 0 || requestedUptime > startedUptime
                || startedUptime > SystemClock.uptimeMillis()
                || !provider || cleartext != declared) {
            throw new AssertionError("inconsistent process binding" + state);
        }
        System.out.println("DUCK_ART_PROCESS_BINDING_OK" + state);
    }

    /** Opt in with android:name="org.duckdroid.art.PackageIdentityApplication$AttachAssets". */
    public static final class AttachAssets extends Application {
        private static AttachAssets instance;
        private Context attached;
        private boolean identityReported;

        private void checkContext(Context base, String packageName) {
            ApplicationInfo info = getApplicationInfo();
            if (getBaseContext() != base || info != base.getApplicationInfo()
                    || !packageName.equals(info.packageName)
                    || getClassLoader() != base.getClassLoader()
                    || getClassLoader() != AttachAssets.class.getClassLoader()
                    || getAssets() == null || getAssets() != base.getAssets()) {
                throw new AssertionError("inconsistent attached package context");
            }
        }

        @Override
        protected void attachBaseContext(Context base) {
            super.attachBaseContext(base);
            if (instance != null) throw new AssertionError("duplicate application attach");
            checkContext(base, super.getPackageName());
            checkProcessBinding(base);
            File directory = getDir("attach", MODE_PRIVATE);
            File dataDir = new File(base.getApplicationInfo().dataDir);
            if (!directory.isDirectory() || !getFilesDir().isDirectory()
                    || !directory.equals(new File(dataDir, "app_attach"))
                    || !getFilesDir().equals(new File(dataDir, "files"))) {
                throw new AssertionError("unexpected attach directory " + directory);
            }
            File marker = new File(directory, "attach.txt");
            boolean reopened = marker.exists();
            byte[] expected = "duckdroid-attach\n".getBytes(StandardCharsets.US_ASCII);
            byte[] data = new byte[expected.length];
            try {
                try (DataInputStream input = new DataInputStream(getAssets().open("attach.txt"))) {
                    input.readFully(data);
                    if (input.read() != -1 || !Arrays.equals(data, expected)) {
                        throw new AssertionError("unexpected attach asset");
                    }
                }
                // Preserve the first write so a later attach can detect damaged or stale data.
                if (!reopened) {
                    try (FileOutputStream output = new FileOutputStream(marker)) {
                        output.write(data);
                    }
                }
                try (DataInputStream input = new DataInputStream(new FileInputStream(marker))) {
                    input.readFully(data);
                    if (input.read() != -1 || !Arrays.equals(data, expected)) {
                        throw new AssertionError("unexpected attach file " + marker);
                    }
                }
            } catch (IOException failure) {
                throw new AssertionError(failure);
            }
            attached = base;
            instance = this;
            System.out.println("DUCK_ART_ATTACH_ASSET_OK dir=" + directory + " reopened=" + reopened
                    + " model=" + Build.MODEL + " brand=" + Build.BRAND + " sdk=" + Build.VERSION.SDK_INT);
        }

        @Override
        public synchronized String getPackageName() {
            String name = super.getPackageName();
            // LoadedApk publishes the Application only after newApplication returns.
            Context application = super.getApplicationContext();
            if (application != null) {
                if (application != this || instance != this || attached == null) {
                    throw new AssertionError("attached application identity changed");
                }
                checkContext(attached, name);
                if (!identityReported) {
                    identityReported = true;
                    System.out.println("DUCK_ART_ATTACH_IDENTITY_OK package=" + name);
                }
            }
            return name;
        }

        @Override
        public void onCreate() {
            throw new AssertionError("attach-only test reached onCreate");
        }
    }

    private Context attached;
    private boolean created;

    @Override
    protected void attachBaseContext(Context base) {
        if (attached != null) throw new AssertionError("duplicate application attach");
        if (Factory.class.getName().equals(base.getApplicationInfo().appComponentFactory)
                && (Factory.application != this || !base.getPackageName().equals(Factory.packageName)
                    || base.getClassLoader() != Factory.class.getClassLoader())) {
            throw new AssertionError("factory and attached application differ");
        }
        super.attachBaseContext(base);
        checkProcessBinding(base);
        checkUserPreferences();
        // Only the factory fixture declares the probe provider.
        if (Factory.application == this) checkContentObservers();
        attached = base;
    }

    private void checkUserPreferences() {
        UserManager users = getSystemService(UserManager.class);
        if (users == null || !users.isUserUnlocked() || !users.isUserRunning(Process.myUserHandle())) {
            throw new AssertionError("current user is not running and unlocked");
        }
        SharedPreferences state = getSharedPreferences("attach_state", MODE_PRIVATE);
        int previous = state.getInt("attach_count", 0);
        int current = Math.addExact(previous, 1);
        // A changed key with a live listener requires a post to ActivityThread's
        // main Handler. Wait only for the writer, never for a main-thread callback.
        SharedPreferences.OnSharedPreferenceChangeListener listener = (prefs, key) -> {
            if (android.os.Looper.myLooper() != getMainLooper()) {
                throw new AssertionError("preferences listener ran off the main thread");
            }
        };
        FutureTask<Boolean> write = new FutureTask<>(
                () -> state.edit().putInt("attach_count", current).commit());
        state.registerOnSharedPreferenceChangeListener(listener);
        boolean committed;
        try {
            new Thread(write, "preferences writer").start();
            committed = write.get(10, TimeUnit.SECONDS);
        } catch (Exception failure) {
            throw new AssertionError("background preferences commit failed", failure);
        } finally {
            state.unregisterOnSharedPreferenceChangeListener(listener);
        }
        if (previous < 0 || !committed || state.getInt("attach_count", -1) != current) {
            throw new AssertionError("failed to commit attach count after " + previous);
        }
        System.out.println("DUCK_ART_USER_PREFERENCES_OK previous=" + previous + " current=" + current);
    }

    private static final class ProbeObserver extends ContentObserver {
        private final boolean deliverSelf;
        private int count;
        private boolean self;
        private Uri changed;

        ProbeObserver(boolean deliverSelf) {
            super(null);
            this.deliverSelf = deliverSelf;
        }

        @Override
        public boolean deliverSelfNotifications() {
            return deliverSelf;
        }

        @Override
        public void onChange(boolean selfChange, Uri uri) {
            count++;
            self = selfChange;
            changed = uri;
        }

        void expect(int expected, boolean expectedSelf, Uri uri) {
            if (count != expected || self != expectedSelf || !Objects.equals(changed, uri)) {
                throw new AssertionError("unexpected content notification count=" + count
                        + " self=" + self + " uri=" + changed);
            }
        }
    }

    private void checkContentObservers() {
        ContentResolver resolver = getContentResolver();
        Uri parent = Uri.parse("content://" + getPackageName() + ".probe/items");
        Uri child = Uri.withAppendedPath(parent, "1");
        ProbeObserver exact = new ProbeObserver(false);
        ProbeObserver tree = new ProbeObserver(true);
        resolver.registerContentObserver(parent, true, tree);
        try {
            resolver.registerContentObserver(parent, false, exact);
            try {
                resolver.notifyChange(child, null, 0);
                exact.expect(0, false, null);
                tree.expect(1, false, child);
                resolver.notifyChange(parent, exact, 0);
                exact.expect(0, false, null);
                tree.expect(2, false, parent);
                resolver.notifyChange(parent, tree, 0);
                exact.expect(1, false, parent);
                tree.expect(3, true, parent);
            } finally {
                resolver.unregisterContentObserver(exact);
            }
            resolver.notifyChange(parent, null, 0);
            exact.expect(1, false, parent);
            tree.expect(4, false, parent);
        } finally {
            resolver.unregisterContentObserver(tree);
        }
        resolver.notifyChange(child, null, 0);
        tree.expect(4, false, parent);
        System.out.println("DUCK_ART_CONTENT_OBSERVER_OK");
    }

    private void checkDynamicShortcuts() {
        ShortcutManager manager = getSystemService(ShortcutManager.class);
        if (manager == null) throw new AssertionError("missing shortcut service");
        ComponentName activity = new ComponentName(this, getPackageName() + ".ShortcutActivity");
        ShortcutInfo first = new ShortcutInfo.Builder(this, "first").setActivity(activity)
                .setShortLabel("First").setIntent(new Intent(Intent.ACTION_VIEW).setComponent(activity)).build();
        ShortcutInfo second = new ShortcutInfo.Builder(this, "second").setActivity(activity)
                .setShortLabel("Second").setIntent(new Intent(Intent.ACTION_EDIT).setComponent(activity)).build();
        if (!manager.setDynamicShortcuts(Arrays.asList(first))) throw new AssertionError("set shortcuts failed");
        java.util.List<ShortcutInfo> snapshot = manager.getDynamicShortcuts();
        if (snapshot.size() != 1) throw new AssertionError("missing first shortcut");
        ShortcutInfo read = snapshot.get(0);
        if (read == first || first.isDynamic() || !read.isDynamic() || !"first".equals(read.getId())
                || !getPackageName().equals(read.getPackage()) || !activity.equals(read.getActivity())
                || !"First".contentEquals(read.getShortLabel()) || !activity.equals(read.getIntent().getComponent())
                || !Intent.ACTION_VIEW.equals(read.getIntent().getAction())
                || manager.getDynamicShortcuts().get(0) == read) {
            throw new AssertionError("incorrect shortcut data or shared shortcut object");
        }
        if (!manager.addDynamicShortcuts(Arrays.asList(second))
                || manager.getDynamicShortcuts().size() != 2 || snapshot.size() != 1) {
            throw new AssertionError("adding shortcut changed earlier snapshot");
        }
        manager.removeDynamicShortcuts(Arrays.asList("first"));
        java.util.List<ShortcutInfo> remaining = manager.getDynamicShortcuts();
        if (remaining.size() != 1 || !"second".equals(remaining.get(0).getId())
                || !remaining.get(0).isDynamic() || !"Second".contentEquals(remaining.get(0).getShortLabel())
                || !Intent.ACTION_EDIT.equals(remaining.get(0).getIntent().getAction()) || !read.isDynamic()) {
            throw new AssertionError("incorrect shortcut removal");
        }
        manager.removeAllDynamicShortcuts();
        if (!manager.getDynamicShortcuts().isEmpty()) throw new AssertionError("shortcuts not cleared");
        System.out.println("DUCK_ART_DYNAMIC_SHORTCUTS_OK");
    }

    @SuppressWarnings("deprecation")
    private void checkConnectivity() {
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        if (connectivity == null) throw new AssertionError("missing connectivity service");
        boolean granted = checkSelfPermission(Manifest.permission.ACCESS_NETWORK_STATE)
                == PackageManager.PERMISSION_GRANTED;
        if (granted) {
            if (connectivity.getActiveNetwork() != null || connectivity.getAllNetworks().length != 0
                    || connectivity.getActiveNetworkInfo() != null) {
                throw new AssertionError("unexpected network in the local-only guest");
            }
        } else {
            expectDenied("network state", connectivity::getActiveNetwork);
        }
        System.out.println("DUCK_ART_CONNECTIVITY_OK granted=" + granted);
    }

    private static void awaitBroadcastQueue(Handler handler) throws InterruptedException {
        CountDownLatch drained = new CountDownLatch(1);
        if (!handler.post(drained::countDown) || !drained.await(10, TimeUnit.SECONDS)) {
            throw new AssertionError("broadcast handler did not drain");
        }
    }

    private void checkStartHistory() {
        ActivityManager am = getSystemService(ActivityManager.class);
        java.util.List<ApplicationStartInfo> history = am.getHistoricalProcessStartReasons(1);
        if (history.size() != 1) throw new AssertionError("missing current process start");
        ApplicationStartInfo start = history.get(0);
        java.util.Map<Integer, Long> times = start.getStartupTimestamps();
        long launch = times.get(ApplicationStartInfo.START_TIMESTAMP_LAUNCH);
        long bind = times.get(ApplicationStartInfo.START_TIMESTAMP_BIND_APPLICATION);
        long create = times.get(ApplicationStartInfo.START_TIMESTAMP_APPLICATION_ONCREATE);
        if (start.getPid() != Process.myPid() || start.getRealUid() != Process.myUid()
                || start.getPackageUid() != Process.myUid()
                || !getProcessName().equals(start.getProcessName())
                || launch != TimeUnit.MILLISECONDS.toNanos(Process.getStartRequestedElapsedRealtime())
                || launch > bind || bind > create || create > SystemClock.elapsedRealtimeNanos()
                || times.containsKey(ApplicationStartInfo.START_TIMESTAMP_FIRST_FRAME)) {
            throw new AssertionError("inconsistent process start history");
        }
        System.out.println("DUCK_ART_CURRENT_START_OK");
    }

    private void checkAlarmListener(Handler handler) throws InterruptedException {
        android.app.AlarmManager alarms = getSystemService(android.app.AlarmManager.class);
        if (alarms == null) throw new AssertionError("missing alarm service");
        int type = android.app.AlarmManager.ELAPSED_REALTIME;
        CountDownLatch received = new CountDownLatch(1);
        int[] counts = new int[2];
        android.app.AlarmManager.OnAlarmListener cancelled = () -> counts[1]++;
        android.app.AlarmManager.OnAlarmListener active = () -> {
            if (Thread.currentThread() != handler.getLooper().getThread()) counts[1]++;
            counts[0]++;
            received.countDown();
        };
        long now = SystemClock.elapsedRealtime();
        try {
            alarms.setExact(type, now, "cancelled", cancelled, handler);
            alarms.cancel(cancelled);
            alarms.setExact(type, now + 60000, "replaced", active, handler);
            alarms.setExact(type, now, "active", active, handler);
            if (!received.await(30, TimeUnit.SECONDS)) throw new AssertionError("alarm timeout");
            awaitBroadcastQueue(handler);
            if (counts[0] != 1 || counts[1] != 0 || alarms.getNextAlarmClock() != null) {
                throw new AssertionError("unexpected listener alarm delivery");
            }
        } finally {
            alarms.cancel(active);
            alarms.cancel(cancelled);
        }
        System.out.println("DUCK_ART_ALARM_LISTENER_OK");
    }

    private void checkLocalBroadcasts() {
        String pkg = getPackageName();
        String action = pkg + ".LOCAL_PROBE";
        HandlerThread thread = new HandlerThread("broadcast-probe");
        class Receiver extends BroadcastReceiver {
            int count;
            boolean invalid;

            @Override
            public void onReceive(Context context, Intent intent) {
                count++;
                invalid |= Thread.currentThread() != thread || !action.equals(intent.getAction())
                        || !pkg.equals(intent.getPackage()) || !pkg.equals(context.getPackageName())
                        || intent.getIntExtra("probe", 0) != 1;
            }
        }
        Receiver receiver = new Receiver();
        thread.start();
        try {
            Handler handler = new Handler(thread.getLooper());
            checkAlarmListener(handler);
            IntentFilter filter = new IntentFilter(action);
            registerReceiver(receiver, filter, null, handler, RECEIVER_NOT_EXPORTED);
            try {
                registerReceiver(receiver, filter, null, handler, RECEIVER_NOT_EXPORTED);
                try {
                    registerReceiver(receiver, filter, null, handler,
                            RECEIVER_EXPORTED | RECEIVER_NOT_EXPORTED);
                    throw new AssertionError("conflicting receiver flags accepted");
                } catch (IllegalArgumentException expected) {
                    // A rejected registration must leave the existing receiver intact.
                }
                expectDenied("protected broadcast", () ->
                        sendBroadcast(new Intent(Intent.ACTION_BOOT_COMPLETED).setPackage(pkg)));
                sendBroadcast(new Intent(action + ".OTHER").setPackage(pkg));
                sendBroadcast(new Intent(action).setPackage(pkg).putExtra("probe", 1));
                awaitBroadcastQueue(handler);
                if (receiver.count != 1 || receiver.invalid) {
                    throw new AssertionError("unexpected broadcast delivery count=" + receiver.count);
                }
            } finally {
                unregisterReceiver(receiver);
            }
            sendBroadcast(new Intent(action).setPackage(pkg));
            awaitBroadcastQueue(handler);
            if (receiver.count != 1) throw new AssertionError("broadcast after unregister");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new AssertionError(interrupted);
        } finally {
            thread.quitSafely();
        }
        System.out.println("DUCK_ART_LOCAL_BROADCAST_OK");
    }

    private void checkFactory(ApplicationInfo app, ApplicationInfo pkg) {
        String declared = getApplicationInfo().appComponentFactory;
        if (attached == null || attached != getBaseContext() || created
                || !getPackageName().equals(app.packageName) || !getPackageName().equals(pkg.packageName)
                || !Objects.equals(declared, app.appComponentFactory)
                || !Objects.equals(declared, pkg.appComponentFactory)
                || Factory.class.getName().equals(declared) != (Factory.application == this)) {
            throw new AssertionError("inconsistent application factory or lifecycle");
        }
        created = true;
        System.out.println("DUCK_ART_FACTORY_PROBE_OK declared=" + declared
                + " custom=" + (Factory.application == this));
    }

    private void checkProviderIdentity(ComponentName component, ProviderInfo provider) {
        ApplicationInfo app = provider.applicationInfo;
        ApplicationInfo installed = getApplicationInfo();
        if (!component.getClassName().equals(provider.name) || !getPackageName().equals(provider.packageName)
                || app == null || !getPackageName().equals(app.packageName) || app.uid != Process.myUid()
                || !getPackageCodePath().equals(app.sourceDir) || !installed.dataDir.equals(app.dataDir)
                || !installed.nativeLibraryDir.equals(app.nativeLibraryDir)
                || !(getPackageName() + ".probe").equals(provider.authority) || !provider.isSyncable
                || provider.exported
                || provider.directBootAware) {
            throw new AssertionError("inconsistent installed provider");
        }
    }

    // Android 15 PackageManager.MATCH_FACTORY_ONLY is a System API absent from android.jar.
    private static final int MATCH_FACTORY_ONLY = 0x00200000;

    private interface PackageLookup {
        void run() throws PackageManager.NameNotFoundException;
    }

    private static void expectMissing(String description, PackageLookup lookup) {
        try {
            lookup.run();
            throw new AssertionError("unexpected match for " + description);
        } catch (PackageManager.NameNotFoundException expected) {
            // Verify how the public client interprets a negative Binder reply.
        }
    }

    /** Manifest variant for explicit component lookup, without launching a task. */
    public static final class ActivityQueries extends Application {
        @Override
        public void onCreate() {
            super.onCreate();
            PackageManager pm = getPackageManager();
            ComponentName target = new ComponentName(this, android.app.Activity.class);
            ComponentName alias = new ComponentName(this, getPackageName() + ".Alias");
            ComponentName disabled = new ComponentName(this, getPackageName() + ".Disabled");
            try {
                ActivityInfo activity = pm.getActivityInfo(target, PackageManager.GET_META_DATA);
                ApplicationInfo app = activity.applicationInfo;
                if (!target.getClassName().equals(activity.name)
                        || !getPackageName().equals(activity.packageName) || activity.exported
                        || app.uid != Process.myUid() || !getPackageCodePath().equals(app.sourceDir)
                        || !getApplicationInfo().dataDir.equals(app.dataDir)
                        || activity.metaData == null || !"value".equals(activity.metaData.getString("probe"))) {
                    throw new AssertionError("incorrect installed activity");
                }
                if (pm.getActivityInfo(target, 0).metaData != null
                        || pm.getActivityInfo(target, PackageManager.GET_META_DATA).metaData == null) {
                    throw new AssertionError("activity metadata flags leaked between queries");
                }
                ActivityInfo resolved = new Intent().setComponent(alias).resolveActivityInfo(
                        pm, PackageManager.MATCH_DIRECT_BOOT_UNAWARE);
                if (resolved == null || !alias.getClassName().equals(resolved.name)
                        || !target.getClassName().equals(resolved.targetActivity)) {
                    throw new AssertionError("incorrect activity alias");
                }
                expectMissing("disabled alias", () -> pm.getActivityInfo(disabled, 0));
                if (pm.getActivityInfo(disabled, PackageManager.MATCH_DISABLED_COMPONENTS).enabled) {
                    throw new AssertionError("disabled alias reported enabled");
                }
                expectMissing("direct boot activity", () -> pm.getActivityInfo(target,
                        PackageManager.MATCH_DIRECT_BOOT_AWARE));
                expectMissing("system activity", () -> pm.getActivityInfo(target,
                        PackageManager.MATCH_SYSTEM_ONLY));
                expectMissing("unknown activity", () -> pm.getActivityInfo(
                        new ComponentName(this, getPackageName() + ".Missing"), 0));
                expectMissing("foreign activity", () -> pm.getActivityInfo(
                        new ComponentName("org.duckdroid.missing", target.getClassName()), 0));
                expectMissing("activity as provider", () -> pm.getProviderInfo(target, 0));
            } catch (PackageManager.NameNotFoundException missing) {
                throw new AssertionError("declared activity missing", missing);
            }
            System.out.println("DUCK_ART_ACTIVITY_INFO_OK");
        }
    }

    private static void checkPackageQueries(PackageManager pm, PackageInfo installed)
            throws PackageManager.NameNotFoundException {
        String name = installed.packageName;
        long version = installed.getLongVersionCode();
        int uid = installed.applicationInfo.uid;
        // Ordinary packages have no version selection in Android 15 ComputerEngine.
        for (long requested : new long[] { PackageManager.VERSION_CODE_HIGHEST, version, version ^ 1L }) {
            PackageInfo result = pm.getPackageInfo(new VersionedPackage(name, requested), 0);
            if (!name.equals(result.packageName) || result.getLongVersionCode() != version
                    || result.applicationInfo.uid != uid) {
                throw new AssertionError("incorrect installed package for version " + requested);
            }
        }
        VersionedPackage key = new VersionedPackage(name, version);
        for (int flags : new int[] { PackageManager.MATCH_SYSTEM_ONLY, MATCH_FACTORY_ONLY }) {
            expectMissing("package flags=" + flags, () -> pm.getPackageInfo(name, flags));
            expectMissing("versioned flags=" + flags, () -> pm.getPackageInfo(key, flags));
        }
        expectMissing("unknown package", () -> pm.getPackageInfo(new VersionedPackage(name + ".absent", version), 0));
        expectMissing("system app", () -> pm.getApplicationInfo(name, PackageManager.MATCH_SYSTEM_ONLY));
        expectMissing("system UID", () -> pm.getPackageUid(name, PackageManager.MATCH_SYSTEM_ONLY));
        if (pm.getApplicationInfo(name, MATCH_FACTORY_ONLY).uid != uid
                || pm.getPackageUid(name, MATCH_FACTORY_ONLY) != uid) {
            throw new AssertionError("factory filter applied outside package queries");
        }
        System.out.println("DUCK_ART_PACKAGE_QUERIES_OK version=" + version);
    }

    // The custom-factory APK declares a provider for metadata queries only.
    private void checkProvider(PackageManager pm) throws PackageManager.NameNotFoundException {
        ComponentName component = new ComponentName(this, "android.content.SearchRecentSuggestionsProvider");
        ProviderInfo provider = pm.getProviderInfo(component, PackageManager.GET_META_DATA);
        checkProviderIdentity(component, provider);
        if (provider.metaData == null || !"v".equals(provider.metaData.getString("k"))) {
            throw new AssertionError("incorrect provider metadata");
        }
        ProviderInfo plain = pm.getProviderInfo(component, 0);
        checkProviderIdentity(component, plain);
        if (plain.metaData != null) {
            throw new AssertionError("provider metadata returned without GET_META_DATA");
        }
        String primary = getPackageName() + ".probe";
        String alias = getPackageName() + ".alias";
        ProviderInfo second = pm.resolveContentProvider(alias, PackageManager.GET_META_DATA);
        if (second == null || !(primary + ";" + alias).equals(second.authority) || second.isSyncable
                || !component.getClassName().equals(second.name) || !getPackageName().equals(second.packageName)
                || second.metaData == null || !"v".equals(second.metaData.getString("k"))) {
            throw new AssertionError("incorrect secondary authority");
        }
        ProviderInfo first = pm.resolveContentProvider(primary, 0);
        checkProviderIdentity(component, first);
        if (first.metaData != null || pm.resolveContentProvider(alias, 0).metaData != null
                || pm.resolveContentProvider(primary, PackageManager.MATCH_DIRECT_BOOT_AWARE) != null) {
            throw new AssertionError("provider flags not applied");
        }
        for (String absent : new String[] {primary + ".extra", alias.substring(1), primary + ";" + alias,
                getPackageName() + ".Probe", "org.duckdroid.missing"}) {
            if (pm.resolveContentProvider(absent, 0) != null) {
                throw new AssertionError("unexpected authority " + absent);
            }
        }
        checkProviderIdentity(component, pm.resolveContentProvider(primary, PackageManager.MATCH_DIRECT_BOOT_UNAWARE));
        expectMissing("direct boot provider", () -> pm.getProviderInfo(component, PackageManager.MATCH_DIRECT_BOOT_AWARE));
        expectMissing("system provider", () -> pm.getProviderInfo(component, PackageManager.MATCH_SYSTEM_ONLY));
        if (pm.resolveContentProvider(primary, PackageManager.MATCH_SYSTEM_ONLY) != null) {
            throw new AssertionError("system filter ignored for provider authority");
        }
        checkProviderIdentity(component, pm.getProviderInfo(component, MATCH_FACTORY_ONLY));
        checkProviderIdentity(component, pm.resolveContentProvider(primary, MATCH_FACTORY_ONLY));
        checkProviderIdentity(component, pm.getProviderInfo(component, PackageManager.MATCH_DIRECT_BOOT_UNAWARE));
        ProviderInfo[] providers = pm.getPackageInfo(getPackageName(), PackageManager.GET_PROVIDERS).providers;
        if (providers == null || providers.length != 1) throw new AssertionError("expected one provider");
        checkProviderIdentity(component, providers[0]);
        ComponentName missing = new ComponentName(this, getPackageName() + ".MissingProvider");
        expectMissing("unknown provider", () -> pm.getProviderInfo(missing, PackageManager.GET_META_DATA));
        System.out.println("DUCK_ART_PROVIDER_PROBE_OK");
    }

    private void checkProcessIdentity(int uid) {
        if (getApplicationInfo().uid != uid || Binder.getCallingUid() != uid
                || Os.getuid() != uid || Os.geteuid() != uid
                || Os.getgid() != uid || Os.getegid() != uid) {
            throw new AssertionError("inconsistent process credentials for uid=" + uid);
        }
        File marker = new File(getFilesDir(), "uid-probe");
        try {
            if (!marker.exists()) {
                try (DataOutputStream out = new DataOutputStream(new FileOutputStream(marker))) {
                    out.writeInt(uid);
                }
            }
            try (DataInputStream in = new DataInputStream(new FileInputStream(marker))) {
                if (in.readInt() != uid || in.read() != -1) {
                    throw new AssertionError("application UID changed across launches");
                }
            }
            StructStat stat = Os.stat(marker.getAbsolutePath());
            if (stat.st_uid != uid || stat.st_gid != uid) {
                throw new AssertionError("private file owner=" + stat.st_uid + ":" + stat.st_gid);
            }
            String ids = "\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid;
            boolean foundUid = false;
            boolean foundGid = false;
            try (BufferedReader status = new BufferedReader(new FileReader("/proc/self/status"))) {
                String line;
                while ((line = status.readLine()) != null) {
                    if (line.startsWith("Uid:")) foundUid = line.equals("Uid:" + ids);
                    if (line.startsWith("Gid:")) foundGid = line.equals("Gid:" + ids);
                }
            }
            if (!foundUid || !foundGid) {
                throw new AssertionError("inconsistent /proc/self/status for uid=" + uid);
            }
        } catch (IOException | ErrnoException failure) {
            throw new AssertionError(failure);
        }
    }

    private static void expectDenied(String operation, Runnable check) {
        try {
            check.run();
        } catch (SecurityException expected) {
            return;
        }
        throw new AssertionError("expected SecurityException for " + operation);
    }

    @SuppressWarnings("deprecation")
    private void checkAppOps(String name, int uid) {
        AppOpsManager ops = getSystemService(AppOpsManager.class);
        if (ops == null) throw new AssertionError("missing appops service");
        ops.checkPackage(uid, name);
        expectDenied("wrong UID", () -> ops.checkPackage(uid ^ 1, name));
        expectDenied("unknown package", () -> ops.checkPackage(uid, name + ".absent"));
        // A default app-op mode does not grant the dangerous permission.
        if (ops.unsafeCheckOpRawNoThrow(AppOpsManager.OPSTR_CAMERA, uid, name) != AppOpsManager.MODE_ALLOWED
                || checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_DENIED) {
            throw new AssertionError("camera permission and app-op must be independent");
        }
        String usage = AppOpsManager.OPSTR_GET_USAGE_STATS;
        if (ops.unsafeCheckOpRawNoThrow(usage, uid, name) != AppOpsManager.MODE_DEFAULT
                || ops.unsafeCheckOpNoThrow(usage, uid, name) != AppOpsManager.MODE_DEFAULT
                || ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, uid, name)
                        != AppOpsManager.MODE_ERRORED) {
            throw new AssertionError("unexpected default app-op mode");
        }
        expectDenied("mock location", () ->
                ops.unsafeCheckOp(AppOpsManager.OPSTR_MOCK_LOCATION, uid, name));
        expectDenied("restricted read", () ->
                ops.unsafeCheckOpRawNoThrow("android:access_restricted_settings", uid, name));

        // Android 15 applies the WRITE_SMS switch only to a verified package.
        String icc = "android:write_icc_sms";
        if (ops.unsafeCheckOpRawNoThrow(icc, uid, name) != AppOpsManager.MODE_IGNORED
                || ops.unsafeCheckOpRawNoThrow(icc, uid, name + ".absent") != AppOpsManager.MODE_ALLOWED) {
            throw new AssertionError("incorrect app-op switch resolution");
        }
        System.out.println("DUCK_ART_APP_OPS_PROBE_OK uid=" + uid);
    }

    private void checkPermissions(PackageManager pm, PackageInfo pkg)
            throws PackageManager.NameNotFoundException {
        String internet = Manifest.permission.INTERNET;
        String camera = Manifest.permission.CAMERA;
        String local = "org.duckdroid.art.permission.READ_FIXTURE";
        PermissionInfo definition = pm.getPermissionInfo(internet, 0);
        boolean instant = (definition.getProtectionFlags() & PermissionInfo.PROTECTION_FLAG_INSTANT) != 0;
        if (definition.getProtection() != PermissionInfo.PROTECTION_NORMAL
                || (definition.flags & PermissionInfo.FLAG_INSTALLED) == 0
                || instant != (getApplicationInfo().targetSdkVersion >= 26)
                || pm.getPermissionInfo(camera, 0).getProtection() != PermissionInfo.PROTECTION_DANGEROUS) {
            throw new AssertionError("unexpected platform permission definitions");
        }

        // The five baseline requests may include an additional network-state grant.
        String network = Manifest.permission.ACCESS_NETWORK_STATE;
        String[] permissions = { internet, camera, Manifest.permission.WRITE_SECURE_SETTINGS,
                "org.duckdroid.permission.MISSING", local, network, Manifest.permission.VIBRATE };
        String[] requested = pkg.requestedPermissions;
        int count = requested == null ? 0 : requested.length;
        boolean networkRequested = requested != null && Arrays.asList(requested).contains(network);
        if (count != 0 && (count != (networkRequested ? 6 : 5)
                || !pkg.packageName.equals(pm.getPermissionInfo(local, 0).packageName)
                || pkg.requestedPermissionsFlags == null
                || pkg.requestedPermissionsFlags.length != count)) {
            throw new AssertionError("unexpected requested permissions " + Arrays.toString(requested));
        }
        int granted = 0;
        for (String permission : permissions) {
            int index = count == 0 ? -1 : Arrays.asList(requested).indexOf(permission);
            boolean declared = count != 0 && !permission.equals(Manifest.permission.VIBRATE)
                    && (!permission.equals(network) || networkRequested);
            boolean allowed = declared && (permission.equals(internet) || permission.equals(local)
                    || permission.equals(network));
            int expected = allowed ? PackageManager.PERMISSION_GRANTED : PackageManager.PERMISSION_DENIED;
            boolean flagged = index >= 0 && (pkg.requestedPermissionsFlags[index]
                    & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
            if (declared != (index >= 0) || flagged != allowed
                    || pm.checkPermission(permission, pkg.packageName) != expected
                    || checkSelfPermission(permission) != expected) {
                throw new AssertionError("inconsistent permission " + permission);
            }
            if (flagged) granted++;
        }
        if (pm.checkPermission(internet, pkg.packageName + ".absent") != PackageManager.PERMISSION_DENIED) {
            throw new AssertionError("permission granted to unknown package");
        }
        // Give the MCP test an independent expectation for both APK manifests.
        try (FileOutputStream probe = openFileOutput("grant-count", MODE_PRIVATE)) {
            probe.write(granted);
        } catch (IOException failure) {
            throw new AssertionError(failure);
        }
        System.out.println("DUCK_ART_PERMISSION_PROBE_OK requested=" + count + " granted=" + granted);
    }

    private void checkStorage() {
        StorageManager manager = getSystemService(StorageManager.class);
        StorageVolume primary = manager.getPrimaryStorageVolume();
        File root = primary.getDirectory();
        File files = getExternalFilesDir(null);
        File cache = getExternalCacheDir();
        if (!primary.isPrimary() || !primary.isEmulated() || primary.isRemovable()
                || !Process.myUserHandle().equals(primary.getOwner())
                || !Environment.MEDIA_MOUNTED.equals(Environment.getExternalStorageState())
                || !new File(Environment.getStorageDirectory(), "emulated/0").equals(root)
                || !new File(root, "Android/data/" + getPackageName() + "/files").equals(files)
                || !new File(root, "Android/data/" + getPackageName() + "/cache").equals(cache)) {
            throw new AssertionError("inconsistent user 0 storage");
        }
        File marker = new File(files, "storage-probe");
        boolean reopened = marker.isFile();
        try {
            if (!reopened) {
                try (FileOutputStream output = new FileOutputStream(marker)) {
                    output.write(42);
                }
            }
            try (FileInputStream input = new FileInputStream(marker)) {
                if (input.read() != 42 || input.read() != -1) throw new AssertionError("storage contents");
            }
        } catch (IOException failure) {
            throw new AssertionError(failure);
        }
        System.out.println("DUCK_ART_STORAGE_PROBE_OK reopened=" + reopened);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        String name = getPackageName();
        int uid = Process.myUid();
        PackageManager pm = getPackageManager();
        try {
            PackageInfo pkg = pm.getPackageInfo(name, PackageManager.GET_PERMISSIONS);
            ApplicationInfo app = pm.getApplicationInfo(name, 0);
            checkFactory(app, pkg.applicationInfo);
            checkPackageQueries(pm, pkg);
            if (Factory.application == this) checkProvider(pm);
            if (pm.getPackageUid(name, 0) != uid || app.uid != uid || pkg.applicationInfo.uid != uid
                    || !Arrays.equals(pm.getPackagesForUid(uid), new String[] { name })
                    || !getPackageCodePath().equals(app.sourceDir)
                    || !getPackageResourcePath().equals(app.publicSourceDir)
                    || !getApplicationInfo().nativeLibraryDir.equals(app.nativeLibraryDir)
                    || !getApplicationInfo().dataDir.equals(app.dataDir)
                    || !getApplicationInfo().deviceProtectedDataDir.equals(app.deviceProtectedDataDir)) {
                throw new AssertionError("inconsistent installed application");
            }
            checkPermissions(pm, pkg);
        } catch (PackageManager.NameNotFoundException missing) {
            throw new AssertionError(missing);
        }

        checkAppOps(name, uid);
        checkProcessIdentity(uid);
        checkStorage();
        if (Factory.application == this) {
            checkDynamicShortcuts();
            checkConnectivity();
            checkStartHistory();
            if (pm.hasSystemFeature(name + ".missing_feature")) {
                throw new AssertionError("reported an undeclared feature");
            }
            System.out.println("DUCK_ART_FEATURE_PROBE webview=" + pm.hasSystemFeature("android.software.webview")
                    + " level1=" + pm.hasSystemFeature("android.hardware.vulkan.level", 1)
                    + " level2=" + pm.hasSystemFeature("android.hardware.vulkan.level", 2));
            checkLocalBroadcasts();
        }

        // No other installation is visible in this process, even for a neighboring UID.
        if (pm.getPackagesForUid(uid ^ 1) != null) {
            throw new AssertionError("package leaked into another UID");
        }
        try {
            pm.getPackageUid(name + ".absent", 0);
            throw new AssertionError("unexpected package");
        } catch (PackageManager.NameNotFoundException expected) {
            System.out.println("DUCK_ART_PACKAGE_IDENTITY_OK uid=" + uid);
        }
    }
}
