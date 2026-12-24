// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.app.AppOpsManager;
import android.app.Application;
import android.app.ApplicationStartInfo;
import android.app.Instrumentation;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ShortcutInfo;
import android.content.pm.VersionedPackage;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.graphics.ColorSpace;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.Environment;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Xml;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.xmlpull.v1.XmlPullParser;
import android.os.Handler;
import android.os.IBinder;
import android.os.IInterface;
import android.os.Looper;
import android.os.Parcel;
import android.os.Parcelable;
import android.os.Process;
import android.os.RemoteException;
import android.os.StrictMode;
import android.os.SystemClock;

import android.content.pm.Signature;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.lang.ref.WeakReference;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Objects;
import java.util.Map;

/**
 * Runs the Application of one installed APK inside a standalone ART process.
 *
 * <p>A raw {@code dalvikvm} process has no ActivityThread, no Context and no package
 * manager service. This entry point builds that application-process state from the
 * simulated installation and then lets the APK's own Application class attach, so the
 * target library is loaded by the same Java code that loads it on a device.
 */
public final class HostAppProcess {
    private HostAppProcess() {}

    private enum StartupBoundary { BIND, ATTACH, CREATE }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && "--serve-library".equals(args[0])) {
            ArtWorker.requireArm64Process();
            try (OutputStream replies = ArtWorker.openReplies()) {
                // Bare dalvikvm does not run AndroidRuntime.startReg. Register
                // framework natives before the first framework class initializer.
                System.load("/system/lib64/libduckframeworkjni.so");
                ArtWorker.serve(ArtWorker.newLoader(new File(args[1])), System.in, replies);
            }
            System.exit(0);
            return;
        }
        if (args.length == 1 && "--export-platform-permissions".equals(args[0])) {
            ArtWorker.requireArm64Process();
            System.load("/system/lib64/libduckframeworkjni.so");
            Looper.prepareMainLooper();
            PlatformPermissions.export();
            System.exit(0);
            return;
        }
        boolean discover = args.length == 9 && "--runtime-loaders".equals(args[8]);
        String mode = args.length == 8 || discover ? args[7] : "";
        boolean dexSession = !discover && (mode.equals("--serve-dex-attach") || mode.equals("--serve-dex-create"));
        StartupBoundary boundary = StartupBoundary.CREATE;
        if (!discover && mode.equals("--serve-bind")) {
            boundary = StartupBoundary.BIND;
        } else if (mode.equals("--serve-attach") || mode.equals("--serve-dex-attach")) {
            boundary = StartupBoundary.ATTACH;
        }
        // DEX sessions use the line protocol from the first reply. Only the internal
        // attach observer understands the binary startup checkpoints.
        boolean profile = mode.equals("--serve-attach") || mode.equals("--serve-profile");
        boolean serve = dexSession || boundary == StartupBoundary.BIND || profile || mode.equals("--serve");
        if (args.length != 7 && !serve) {
            throw new IllegalArgumentException(
                    "expected apk package dataDir deviceProtectedDataDir nativeLibraryDir applicationClass"
                            + " frameworkJniLibrary [--serve-bind | --serve-dex-attach | --serve-dex-create"
                            + " | (--serve|--serve-profile|--serve-attach)"
                            + " [--runtime-loaders]]");
        }
        if (serve) {
            ArtWorker.requireArm64Process();
        }
        boolean report = serve && !dexSession && boundary != StartupBoundary.BIND
                && Boolean.getBoolean("duckdroid.art.report");
        try (OutputStream replies = serve ? ArtWorker.openReplies() : null) {
            OutputStream events = profile || report ? replies : null;
            ArtWorker.Session session;
            try {
                try {
                    session = startApplication(args, serve, events, profile, discover, boundary, dexSession);
                } finally {
                    ServiceCall.close();
                }
            } catch (Throwable failure) {
                if (report) {
                    try {
                        reportStartupFailure(replies, failure);
                    } catch (Throwable ignored) {
                        // A failed diagnostic must never replace the startup exception.
                    }
                }
                throw failure;
            }
            if (boundary == StartupBoundary.BIND) {
                System.out.println("DUCK_ART_BIND_ONLY_OK");
            } else {
                checkpoint(events, boundary == StartupBoundary.ATTACH ? 'D' : 'O');
                if (boundary == StartupBoundary.CREATE) System.out.println("DUCK_ART_APPLICATION_ONCREATE_OK");
            }
            if (session != null) {
                ArtWorker.serve(session, System.in, replies, false);
            }
        }
        // Only the dedicated server owns the VM. Close the reply stream
        // before shutdown so application threads cannot keep a finished
        // session alive. Startup and transport failures still propagate.
        if (serve) System.exit(0);
    }

    private static ArtWorker.Session startApplication(String[] args, boolean serve,
            OutputStream events, boolean profile, boolean discover, StartupBoundary boundary, boolean dexSession)
            throws Exception {
        String apk = args[0];
        String packageName = args[1];
        String dataDir = args[2];
        String deviceProtectedDataDir = args[3];
        String nativeLibraryDir = args[4];
        String applicationClass = args[5];
        String frameworkJniLibrary = args[6];

        checkpoint(events, 'E');
        if (profile && events != null && System.getProperty("duckdroid.art.methodTrace") != null) {
            ServiceCall.open(events, args);
        }
        System.load(frameworkJniLibrary);
        // No AMS dispatch in standalone ART. The first point at which the
        // guest SystemClock is available is just after framework JNI registration.
        long requestedElapsed = SystemClock.elapsedRealtime();
        long requestedUptime = SystemClock.uptimeMillis();
        Looper.prepareMainLooper();
        checkpoint(events, 'J');
        System.out.println("DUCK_ART_FRAMEWORK_JNI_OK");

        checkBootClasses(new String[] { "android.app.SystemServiceRegistry",
                "android.net.ConnectivityFrameworkInitializer", "android.net.ConnectivityManager",
                "android.net.IConnectivityManager$Stub", "android.net.TetheringManager",
                "android.net.ITetheringConnector$Stub" });

        Class<?> threadClass = Class.forName("android.app.ActivityThread");
        Class<?> loadedApkClass = Class.forName("android.app.LoadedApk");
        Class<?> contextClass = Class.forName("android.app.ContextImpl");
        Class<?> bindDataClass = Class.forName("android.app.ActivityThread$AppBindData");
        if (!serve) {
            describeMembers(threadClass, loadedApkClass, contextClass, bindDataClass);
        }

        // PackageParser reads the split permissions through this service, so it has to
        // be in place before the APK is parsed.
        InstalledPermissions permissions = new InstalledPermissions();
        permissions.install(threadClass);
        // The signature verifier asks ServiceManager for platform_compat for the same reason,
        // the app context's resources ask for display and its permission check for activity.
        installPlatformCompat();
        installDisplayManager();
        CurrentStart start = new CurrentStart();
        installActivityManager(permissions, start);
        installServiceManager();
        checkpoint(events, 'S');

        // Cache only the unbound parse. Verification always reads the installed APK.
        Object parsed = PackageCache.load(apk, packageName, events);
        checkpoint(events, 'P');
        collectCertificates(parsed);
        checkpoint(events, 'V');
        ApplicationInfo installed = readApplicationInfo(parsed, apk, dataDir, deviceProtectedDataDir,
                nativeLibraryDir, applicationClass);
        ApplicationInfo info = processApplicationInfo(parsed, installed);
        if (!packageName.equals(info.packageName)) {
            throw new IllegalStateException("installed package is " + info.packageName
                    + ", not " + packageName);
        }

        final String declaredFactory = info.appComponentFactory;
        final String declaredApp = info.className;
        bindRuntime(info);
        Object thread = newActivityThread(threadClass);
        Class<?> compatClass = Class.forName("android.content.res.CompatibilityInfo");
        Object compat = compatClass.getField("DEFAULT_COMPATIBILITY_INFO").get(null);
        start.bindNs = SystemClock.elapsedRealtimeNanos();
        Map<Field, Object> bindingFields = new HashMap<>();
        Object bindData = bindApplication(threadClass, thread, bindDataClass, info, compatClass, compat,
                requestedElapsed, requestedUptime, bindingFields);
        System.out.println("DUCK_ART_ACTIVITY_THREAD_OK uid=" + Process.myUid()
                + " process=" + Process.myProcessName() + " appProcess=" + Application.getProcessName());

        String applicationName = profile && Boolean.getBoolean("duckdroid.art.lifecycle")
                ? diagnosticClassName(info.className == null ? Application.class.getName() : info.className)
                : null;
        // Observe initial package loading as a reference for later opens in attach.
        try (DexEvents dex = DexEvents.start(events, applicationName)) {
            Object loadedApk = newLoadedApk(threadClass, loadedApkClass, thread, info, compatClass, compat);
            bindingFields.put(setField(bindDataClass, bindData, "info", loadedApk), bindData);
            registerPackage(threadClass, thread, packageName, loadedApk);
            if (!serve) {
                describeLoadedApk(loadedApkClass, loadedApk);
            }
            System.out.println("DUCK_ART_LOADED_APK_OK");

            System.out.println("DUCK_ART_BOUND_APPLICATION_OK");

            // ActivityThread.handleBindApplication sets both policies before app code runs.
            StrictMode.class.getMethod("initThreadDefaults", ApplicationInfo.class).invoke(null, info);
            StrictMode.class.getMethod("initVmDefaults", ApplicationInfo.class).invoke(null, info);

            PackageManagerBinder manager = installPackageManager(threadClass, parsed, installed, permissions);
            String ops = "com.android.internal.app.IAppOpsService";
            installLocalService(Context.APP_OPS_SERVICE, ops, Class.forName(ops), new InstalledAppOps(installed));

            Context context = createAppContext(contextClass, threadClass, thread, loadedApkClass,
                    loadedApk);
            checkStorageContexts(context, dataDir, deviceProtectedDataDir);
            installUserManager(installed);
            installContentService();
            Object factory = reportComponentFactory(loadedApkClass, loadedApk, context, declaredFactory, events);
            permissions.bind(context, parsed, installed);
            String shortcut = "android.content.pm.IShortcutService";
            installLocalService(Context.SHORTCUT_SERVICE, shortcut, Class.forName(shortcut),
                    new InstalledShortcuts(permissions));
            String alarm = "android.app.IAlarmManager";
            installLocalService(Context.ALARM_SERVICE, alarm, Class.forName(alarm),
                    new InstalledAlarms(permissions));
            String connectivity = "android.net.IConnectivityManager";
            installLocalService(Context.CONNECTIVITY_SERVICE, connectivity,
                    Class.forName(connectivity), new InstalledConnectivity(permissions));
            Method currentPackageName = threadClass.getDeclaredMethod("currentPackageName");
            System.out.println("DUCK_ART_CONTEXT_OK package=" + context.getPackageName()
                    + " dataDir=" + context.getDataDir()
                    + " currentPackage=" + currentPackageName.invoke(null));

            ServiceCall.bind(permissions.definitions.keySet());
            ServiceCall.phase = "self_check";
            PackageInfo verified = checkPackageService(context, info);
            ServiceCall.phase = "framework";
            installLocalService("mount", "android.os.storage.IStorageManager",
                    Class.forName("android.os.storage.IStorageManager"), new InstalledStorage(context, installed));
            // AOSP 15 ActivityThread.handleBindApplication, ordinary process with no
            // instrumentation component, backup restrictions or provider list from AMS.
            Class.forName("android.security.net.config.NetworkSecurityConfigProvider")
                    .getMethod("install", Context.class).invoke(null, context);
            Instrumentation instrumentation = new Instrumentation();
            setField(threadClass, thread, "mInstrumentation", instrumentation);
            Method init = Instrumentation.class.getDeclaredMethod("basicInit", threadClass);
            init.setAccessible(true);
            init.invoke(instrumentation, thread);
            bindTemporaryDirectory(context);
            applyHeapLimit(info);
            if (applicationName != null) {
                writeFrame(events, 'G', applicationName.getBytes(StandardCharsets.US_ASCII));
                if (System.getProperty("duckdroid.art.methodTrace") != null) {
                    manager.audit = SigningAudit.prepare(events, verified, applicationName);
                }
            }
            checkpoint(events, 'C');
            if (boundary == StartupBoundary.BIND) {
                // The package loader is ready. No Application has been attached,
                // so the session must not publish the package Context as one.
                if (threadClass.getMethod("currentActivityThread").invoke(null) != thread
                        || !packageName.equals(currentPackageName.invoke(null))
                        || threadClass.getMethod("currentApplication").invoke(null) != null) {
                    throw new IllegalStateException("Unexpected process state before Application creation");
                }
                return new ArtWorker.Session(context.getClassLoader(), null, null, false, context, bindingFields);
            }

            StrictMode.ThreadPolicy saved = StrictMode.allowThreadDiskWrites();
            StrictMode.ThreadPolicy duringBind = StrictMode.getThreadPolicy();
            try (StartupTrace trace = StartupTrace.start(context, applicationName)) {
                ServiceCall.phase = "attach";
                Application application = makeApplication(loadedApkClass, loadedApk, events, profile, applicationName,
                        manager.audit);
                setField(threadClass, thread, "mInitialApplication", application);
                checkpoint(events, 'A');
                System.out.println("DUCK_ART_APPLICATION_ATTACHED=" + application.getClass().getName()
                        + " loader=" + application.getClass().getClassLoader());

                if (boundary == StartupBoundary.CREATE) {
                    ServiceCall.phase = "on_create";
                    instrumentation.onCreate(null);
                    ServiceCall create = new ServiceCall("android.app.Instrumentation.callApplicationOnCreate");
                    create.args(application);
                    try {
                        start.onCreateNs = SystemClock.elapsedRealtimeNanos();
                        instrumentation.callApplicationOnCreate(application);
                        create.returned(null);
                    } catch (Throwable failure) {
                        create.failed(failure);
                        if (!(failure instanceof Exception) || !instrumentation.onException(application, failure)) {
                            throw failure;
                        }
                    }
                }
                ServiceCall.phase = "session";
                if (dexSession) {
                    // LoadedApk creates a separate base ContextImpl for Application.attach.
                    // Compare their application identities, never the two ContextImpl objects.
                    if (threadClass.getMethod("currentApplication").invoke(null) != application
                            || context.getApplicationContext() != application) {
                        throw new IllegalStateException("ActivityThread and package Application disagree");
                    }
                    String stage = boundary == StartupBoundary.ATTACH ? "attach" : "create";
                    return ArtWorker.installedSession(context, application, factory, stage, declaredApp, declaredFactory);
                }
                return serve ? ArtWorker.applicationSession(application, context, discover) : null;
            } finally {
                // Apps targeting O-MR1 or newer may install their own policy at startup.
                if (info.targetSdkVersion < Build.VERSION_CODES.O_MR1
                        || StrictMode.getThreadPolicy().equals(duringBind)) {
                    StrictMode.setThreadPolicy(saved);
                }
            }
        }
    }

    // LoadedApk has initialized the package loader while creating ContextImpl.
    // Inspect the selected instance, without loading the declared class a second time.
    private static Object reportComponentFactory(Class<?> type, Object loadedApk, Context context,
            String declared, OutputStream events) throws Exception {
        Method getter = type.getDeclaredMethod("getAppFactory");
        getter.setAccessible(true);
        Object factory = getter.invoke(loadedApk);
        String selected = diagnosticClassName(factory.getClass().getName());
        String loader = diagnosticClassName(context.getClassLoader().getClass().getName());
        String manifest = declared == null ? "" : diagnosticClassName(declared);
        System.out.println("DUCK_ART_COMPONENT_FACTORY declared=" + manifest
                + " selected=" + selected + " classLoader=" + loader);
        if (events != null && Boolean.getBoolean("duckdroid.art.factory")) {
            byte[] payload = (manifest + "\t" + selected + "\t" + loader)
                    .getBytes(StandardCharsets.US_ASCII);
            writeFrame(events, 'F', payload);
        }
        return factory;
    }

    // One startup protocol per dedicated process. The output lock also
    // serializes Binder callbacks against the transition to ArtWorker.serve.
    private static final class ServiceCall {
        private static volatile OutputStream channel;
        private static volatile String phase = "framework";
        private static final Set<String> names = new HashSet<>();
        private static long next;
        private final String method;
        private final String stage = phase;
        private long id;

        static void open(OutputStream events, String[] args) {
            names.addAll(Arrays.asList(args).subList(0, 5));
            names.addAll(Arrays.asList("android", "package", "display", "activity", "appops",
                    "platform_compat", "permissionmgr", "mount", "user", "content", "alarm",
                    "connectivity", "shortcut", "arm64",
                    "android.permission.STATUS_BAR_SERVICE"));
            channel = events;
        }

        static void bind(Set<String> permissions) {
            OutputStream out = channel;
            if (out != null) {
                synchronized (out) {
                    names.addAll(permissions);
                }
            }
        }

        static void close() {
            OutputStream out = channel;
            if (out != null) {
                synchronized (out) {
                    channel = null;
                    names.clear();
                }
            }
        }

        ServiceCall(String method) {
            this.method = method;
        }

        void args(Object... values) {
            emit("call", values);
        }

        void returned(Object value) {
            emit("return", value);
        }

        void failed(Throwable failure) {
            emit("throw", failure);
        }

        private void emit(String event, Object value) {
            OutputStream out = channel;
            if (out == null) return;
            synchronized (out) {
                if (out != channel) return;
                try {
                    if ("call".equals(event)) id = ++next;
                    if (id == 0) return;
                    JSONObject data = new JSONObject().put("method", method).put("phase", stage)
                            .put("tid", Process.myTid()).put("event", event).put("call_id", id);
                    DexEvents.addContext(data);
                    String field;
                    if ("call".equals(event)) {
                        JSONArray args = new JSONArray();
                        if (value != null) {
                            for (Object arg : (Object[]) value) args.put(summary(arg));
                        }
                        data.put(field = "args", args);
                    } else if ("throw".equals(event)) {
                        data.put(field = "exception", failureClass((Throwable) value));
                    } else {
                        data.put(field = "result", summary(value));
                    }
                    byte[] bytes = data.toString().getBytes(StandardCharsets.UTF_8);
                    if (bytes.length > 4096) {
                        JSONObject limit = new JSONObject().put("omitted", "size_limit");
                        data.put(field, "call".equals(event) ? new JSONArray().put(limit) : limit);
                        bytes = data.toString().getBytes(StandardCharsets.UTF_8);
                    }
                    if (bytes.length > 4096) throw new java.io.IOException("oversized observation");
                    writeFrame(out, 'I', bytes);
                } catch (Exception failure) {
                    channel = null;
                    System.err.println("DUCK_ART_SERVICE_OBSERVATION_FAILED " + failureClass(failure));
                }
            }
        }

        // Do not invoke app getters, arbitrary toString, or signers while tracing.
        // Only text known from the installation and platform is eligible.
        private static Object summary(Object value) throws JSONException {
            if (value == null) return JSONObject.NULL;
            Class<?> type = value.getClass();
            if (type == Integer.class || type == Boolean.class || type == Long.class
                    || type == Short.class || type == Byte.class) return value;
            if (type == String.class) {
                String text = (String) value;
                if (text.length() <= 512 && names.contains(text)) return text;
                return new JSONObject().put("type", "java.lang.String").put("redacted", true);
            }
            JSONObject result = new JSONObject().put("type", type.getName())
                    .put("identity_hash", System.identityHashCode(value));
            if (type == PackageInfo.class) {
                PackageInfo info = (PackageInfo) value;
                result.put("package_name", summary(info.packageName))
                        .put("version_code", info.versionCode)
                        .put("signature_count", info.signatures == null ? 0 : info.signatures.length)
                        .put("has_signing_info", info.signingInfo != null);
                if (info.applicationInfo != null) result.put("application", summary(info.applicationInfo));
            } else if (type == ApplicationInfo.class) {
                ApplicationInfo info = (ApplicationInfo) value;
                result.put("package_name", summary(info.packageName)).put("uid", info.uid)
                        .put("target_sdk", info.targetSdkVersion).put("flags", info.flags)
                        .put("source_dir", summary(info.sourceDir)).put("data_dir", summary(info.dataDir))
                        .put("native_library_dir", summary(info.nativeLibraryDir));
            } else if (type.isArray()) {
                result.put("length", Array.getLength(value));
                if (type == String[].class && Array.getLength(value) <= 16) {
                    JSONArray items = new JSONArray();
                    for (String entry : (String[]) value) items.put(summary(entry));
                    result.put("items", items);
                }
            }
            return result;
        }
    }

    private static void writeFrame(OutputStream events, int tag, byte[] payload)
            throws java.io.IOException {
        synchronized (events) {
            DataOutputStream out = new DataOutputStream(events);
            out.writeByte(tag);
            out.writeInt(payload.length);
            out.write(payload);
            out.flush();
        }
    }

    private static native int nativeStartDexEvents(OutputStream sink, int fd);
    private static native int nativeStopDexEvents();
    private static native long nativeEnclosingOpenId();

    // The startup socket is private to this process. Share the same monitor
    // with the service and checkpoint writers for the lifetime of the callbacks.
    private static final class DexEvents implements AutoCloseable {
        private static volatile boolean active;

        // Sample the emitting thread. Binder dispatch can change threads,
        // so a nearby load in the host log does not establish nesting.
        static void addContext(JSONObject data) throws org.json.JSONException {
            if (!active) return;
            try {
                long open = nativeEnclosingOpenId();
                if (open >= 0) data.put("enclosing_open_id", open);
            } catch (UnsatisfiedLinkError missing) {
                active = false;
                System.err.println("DUCK_ART_SERVICE_LOAD_CONTEXT_UNAVAILABLE");
            }
        }

        static DexEvents start(OutputStream events, String applicationName) {
            if (events == null || applicationName == null
                    || System.getProperty("duckdroid.art.methodTrace") == null) return null;
            ServiceCall check = new ServiceCall("org.duckdroid.art.HostAppProcess.nativeStartDexEvents");
            check.args();
            android.os.ParcelFileDescriptor channel = null;
            try {
                channel = android.os.ParcelFileDescriptor.dup(((FileOutputStream) events).getFD());
                int status = nativeStartDexEvents(events, channel.getFd());
                check.returned(status);
                if (status == 0) {
                    active = true;
                    return new DexEvents();
                }
                System.err.println("DUCK_ART_DEX_EVENTS_UNAVAILABLE " + status);
            } catch (Exception | LinkageError failure) {
                check.failed(failure);
                System.err.println("DUCK_ART_DEX_EVENTS_FAILED " + failureClass(failure));
            } finally {
                if (channel != null) {
                    try {
                        channel.close();
                    } catch (java.io.IOException failure) {
                        System.err.println("DUCK_ART_DEX_CHANNEL_CLOSE_FAILED " + failureClass(failure));
                    }
                }
            }
            return null;
        }

        @Override public void close() {
            active = false;
            int status = nativeStopDexEvents();
            if (status != 0) System.err.println("DUCK_ART_DEX_EVENTS_STOP_FAILED " + status);
        }
    }

    // Android 15 Debug duplicates the descriptor. Unlink the private scratch
    // file before starting ART so no trace remains in the APK cache on exit.
    private static final class StartupTrace implements AutoCloseable {
        static StartupTrace start(Context context, String applicationName) {
            if (applicationName == null) return null;
            String filename = System.getProperty("duckdroid.art.methodTrace");
            if (filename == null) return null;
            try {
                if (!filename.matches("duck-art-[A-Za-z0-9]{6}[.]trace")) {
                    throw new IllegalArgumentException("invalid trace name");
                }
                File path = new File(context.getCacheDir(), filename);
                Method start = Debug.class.getDeclaredMethod("startMethodTracing", String.class,
                        java.io.FileDescriptor.class, int.class, int.class, boolean.class);
                java.io.FileDescriptor fd = Os.open(path.getPath(), OsConstants.O_WRONLY | OsConstants.O_NOFOLLOW, 0);
                try {
                    if (!path.delete()) throw new java.io.IOException("cannot unlink startup trace");
                    // Streaming v1, wall clock, real enter/exit/unwind events.
                    start.invoke(null, "application", fd, 0, 0x10, true);
                } finally {
                    try {
                        Os.close(fd);
                    } catch (android.system.ErrnoException failure) {
                        System.err.println("DUCK_ART_TRACE_CLOSE_FAILED " + failureClass(failure));
                    }
                }
                return new StartupTrace();
            } catch (Exception failure) {
                System.err.println("DUCK_ART_TRACE_START_FAILED " + failureClass(failure));
                return null;
            }
        }

        @Override public void close() {
            try {
                Debug.stopMethodTracing();
            } catch (RuntimeException failure) {
                System.err.println("DUCK_ART_TRACE_STOP_FAILED " + failureClass(failure));
            }
        }
    }

    private static String diagnosticClassName(String name) {
        if (name.isEmpty() || name.length() > 192) return "unknown";
        for (int i = 0; i < name.length(); ++i) {
            char c = name.charAt(i);
            if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
                    || c == '_' || c == '.' || c == '$')) return "unknown";
        }
        return name;
    }

    private static String failureClass(Throwable failure) {
        return diagnosticClassName(failure.getClass().getName());
    }

    private static void reportStartupFailure(OutputStream replies, Throwable failure)
            throws java.io.IOException {
        String record = "!" + failureClass(failure);
        if (failure.getClass() == InvocationTargetException.class) {
            Throwable target = ((InvocationTargetException) failure).getTargetException();
            if (target != null) record += "\t" + failureClass(target);
        }
        replies.write((record + "\n").getBytes(StandardCharsets.US_ASCII));
        replies.flush();
    }

    // The parent uses this prefix for failure attribution. Only profiling
    // also samples the Application thread and reports elapsed times.
    private static void checkpoint(OutputStream events, int marker) throws java.io.IOException {
        if (events != null) {
            synchronized (events) {
                events.write(marker);
                events.flush();
            }
        }
    }

    // AOSP 15 enters Application.attach inside Instrumentation.newApplication.
    // Only emit lifecycle flags from the owner stack. A frame disappearing
    // between samples does not tell us whether a method returned or threw.
    private static final class ApplicationProgress implements Runnable, AutoCloseable {
        private final Thread owner = Thread.currentThread();
        private final CountDownLatch finished = new CountDownLatch(1);
        private final OutputStream events;

        private final String applicationName;

        ApplicationProgress(OutputStream events, String applicationName) {
            this.events = events;
            this.applicationName = applicationName;
        }

        void start() {
            Thread observer = new Thread(this, "Application progress");
            observer.setDaemon(true);
            observer.start();
        }

        @Override public void run() {
            int reached = 0;
            try {
                // Older peers understand only the short B/N/T/L/M sequence.
                int limit = applicationName == null ? 5 : 768;
                for (int attempt = 0; attempt < limit; ++attempt) {
                    if (finished.await(600, TimeUnit.MILLISECONDS)) return;
                    int flags = observe(owner.getStackTrace());
                    int stage = (flags & 1) != 0 ? ((flags & 4) != 0 ? 3 : 2)
                            : (flags & 8) != 0 ? 1 : 0;
                    synchronized (this) {
                        if (finished.getCount() == 0) return;
                        if (stage > reached) {
                            if (stage == 1) checkpoint(events, 'N');
                            if (stage >= 2 && reached < 2) checkpoint(events, 'T');
                            if (stage == 3) checkpoint(events, 'L');
                            reached = stage;
                        }
                        if (applicationName != null) checkpoint(events, '0' + (flags & 7));
                        else if (stage == 3) return;
                    }
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } catch (java.io.IOException | SecurityException failure) {
                System.err.println("DUCK_ART_APPLICATION_OBSERVATION_FAILED " + failure.getClass().getName());
            }
        }

        private int observe(StackTraceElement[] stack) {
            int flags = 0;
            // Innermost frames first. Only report a load nested under Application.attach.
            for (StackTraceElement frame : stack) {
                String type = frame.getClassName();
                String method = frame.getMethodName();
                if (("java.lang.System".equals(type) && ("load".equals(method) || "loadLibrary".equals(method)))
                        || ("java.lang.Runtime".equals(type) && "nativeLoad".equals(method))) flags |= 4;
                if (type.equals(applicationName) && "attachBaseContext".equals(method)) flags |= 2;
                if ("android.app.Application".equals(type) && "attach".equals(method)) return flags | 1;
                if ("android.app.Instrumentation".equals(type) && "newApplication".equals(method)) flags |= 8;
            }
            return flags & 8;
        }

        @Override public synchronized void close() {
            finished.countDown();
        }
    }

    private static void checkBootClasses(String[] names) {
        for (String name : names) {
            try {
                Class<?> resolved = Class.forName(name, false, null);
                System.out.println("DUCK_ART_BOOT_CLASS_OK " + name + " loader="
                        + resolved.getClassLoader());
            } catch (Throwable failure) {
                System.out.println("DUCK_ART_BOOT_CLASS_FAIL " + name + " " + failure);
            }
        }
    }

    private static void describeMembers(Class<?> threadClass, Class<?> loadedApkClass,
            Class<?> contextClass, Class<?> bindDataClass) {
        for (Field field : threadClass.getDeclaredFields()) {
            if (field.getName().contains("Current") || field.getName().contains("Bound")
                    || field.getName().contains("Initial") || field.getName().contains("AllApp")
                    || field.getName().contains("Instrument") || field.getName().contains("PackageManager")) {
                System.out.println("DUCK_ART_MEMBER ActivityThread." + field.getName()
                        + " : " + field.getType().getName());
            }
        }
        for (Method method : threadClass.getDeclaredMethods()) {
            if (method.getName().startsWith("current") || method.getName().startsWith("setCurrent")
                    || method.getName().equals("getPackageManager")) {
                System.out.println("DUCK_ART_MEMBER ActivityThread." + method.getName()
                        + Arrays.toString(method.getParameterTypes()));
            }
        }
        for (Constructor<?> constructor : loadedApkClass.getDeclaredConstructors()) {
            System.out.println("DUCK_ART_MEMBER LoadedApk.<init>"
                    + Arrays.toString(constructor.getParameterTypes()));
        }
        for (Method method : loadedApkClass.getDeclaredMethods()) {
            if (method.getName().equals("makeApplicationInner") || method.getName().equals("getClassLoader")) {
                System.out.println("DUCK_ART_MEMBER LoadedApk." + method.getName()
                        + Arrays.toString(method.getParameterTypes()));
            }
        }
        for (Method method : contextClass.getDeclaredMethods()) {
            if (method.getName().equals("createAppContext")) {
                System.out.println("DUCK_ART_MEMBER ContextImpl." + method.getName()
                        + Arrays.toString(method.getParameterTypes()));
            }
        }
        for (Field field : bindDataClass.getDeclaredFields()) {
            System.out.println("DUCK_ART_MEMBER AppBindData." + field.getName() + " : "
                    + field.getType().getName());
        }
    }

    // The paths the class loader of an installed app is built from.
    private static void describeLoadedApk(Class<?> loadedApkClass, Object loadedApk) throws Exception {
        for (String name : new String[] { "mPackageName", "mAppDir", "mResDir", "mLibDir",
                "mDataDir", "mPackageDir", "mIncludeCode", "mBaseClassLoader", "mClassLoader" }) {
            try {
                Field field = loadedApkClass.getDeclaredField(name);
                field.setAccessible(true);
                System.out.println("DUCK_ART_LOADED_APK_FIELD " + name + "=" + field.get(loadedApk));
            } catch (NoSuchFieldException missing) {
                System.out.println("DUCK_ART_LOADED_APK_FIELD " + name + "=<absent>");
            }
        }
    }

    // Only the deployment parent owns the cache. No cache file or digest is
    // read from writable application data. The frame precedes the P checkpoint.
    private static final class PackageCache {
        private static final int MAX_BYTES = 4 * 1024 * 1024;

        static Object load(String apk, String name, OutputStream events) throws Exception {
            String mode = System.getProperty("duckdroid.art.packageCache");
            if (mode == null) return parseApk(apk);
            if (events == null) throw new IllegalStateException("missing package cache channel");
            if ("read".equals(mode)) {
                DataInputStream input = new DataInputStream(System.in);
                int length = input.readInt();
                if (length <= 0 || length > MAX_BYTES) {
                    throw new IllegalStateException("invalid installed package cache size");
                }
                byte[] encoded = new byte[length];
                input.readFully(encoded);
                Object restored = decode(encoded, apk, name);
                checkpoint(events, 'H');
                System.out.println("DUCK_ART_APK_PARSE source=cache bytes=" + length);
                return restored;
            }
            if (!"write".equals(mode)) throw new IllegalStateException("invalid package cache mode");
            Object parsed = parseApk(apk);
            byte[] encoded;
            try {
                checkPackage(parsed, apk, name);
                encoded = encode(parsed);
                Object restored = decode(encoded, apk, name);
                if (!Arrays.equals(encoded, encode(restored))) {
                    throw new IllegalStateException("package parcel changed after round trip");
                }
            } catch (ReflectiveOperationException | RuntimeException unsupported) {
                // A ROM without a lossless representation can still use the original parse.
                System.err.println("DUCK_ART_APK_PARSE source=archive cache=unsupported " + unsupported);
                return parsed;
            }
            writeFrame(events, 'Q', encoded);
            System.out.println("DUCK_ART_APK_PARSE source=archive bytes=" + encoded.length);
            return parsed;
        }

        private static void checkPackage(Object parsed, String apk, String name)
                throws ReflectiveOperationException {
            Class<?> type = parsed.getClass();
            ApplicationInfo info = (ApplicationInfo) type.getField("applicationInfo").get(parsed);
            // The legacy Parcelable omits isStub and does not preserve a complete
            // parent/child graph or the special preferred activity filter list.
            if (!name.equals(type.getField("packageName").get(parsed)) || !name.equals(info.packageName)
                    || !apk.equals(type.getField("baseCodePath").get(parsed))
                    || !apk.equals(type.getField("codePath").get(parsed))
                    || info.uid != -1 || type.getField("splitCodePaths").get(parsed) != null
                    || type.getField("parentPackage").get(parsed) != null
                    || type.getField("childPackages").get(parsed) != null
                    || type.getField("preferredActivityFilters").get(parsed) != null
                    || type.getField("isStub").getBoolean(parsed)) {
                throw new IllegalStateException("expected an unbound monolithic package");
            }
        }

        private static byte[] encode(Object parsed) {
            Parcel parcel = Parcel.obtain();
            try {
                ((Parcelable) parsed).writeToParcel(parcel, 0);
                if (parcel.dataSize() <= 0 || parcel.dataSize() > MAX_BYTES) {
                    throw new IllegalStateException("package parcel outside size limit");
                }
                return parcel.marshall();
            } finally {
                parcel.recycle();
            }
        }

        private static Object decode(byte[] encoded, String apk, String name)
                throws ReflectiveOperationException {
            Class<?> type = Class.forName("android.content.pm.PackageParser$Package");
            Parcelable.Creator<?> creator = (Parcelable.Creator<?>) type.getField("CREATOR").get(null);
            Parcel parcel = Parcel.obtain();
            try {
                parcel.unmarshall(encoded, 0, encoded.length);
                parcel.setDataPosition(0);
                Object parsed = creator.createFromParcel(parcel);
                parcel.enforceNoDataAvail();
                checkPackage(parsed, apk, name);
                return parsed;
            } finally {
                parcel.recycle();
            }
        }
    }

    private static Object parseApk(String apk) throws Exception {
        Class<?> parserClass = Class.forName("android.content.pm.PackageParser");
        Method parse = parserClass.getDeclaredMethod("parsePackage", File.class, int.class, boolean.class);
        parse.setAccessible(true);
        Object parser = Modifier.isStatic(parse.getModifiers()) ? null
                : parserClass.getDeclaredConstructor().newInstance();
        return parse.invoke(parser, new File(apk), 0, false);
    }

    private static void collectCertificates(Object parsed) throws Exception {
        Class<?> parserClass = Class.forName("android.content.pm.PackageParser");
        Method collect = parserClass.getDeclaredMethod("collectCertificates",
                Class.forName("android.content.pm.PackageParser$Package"), boolean.class);
        collect.setAccessible(true);
        Object target = Modifier.isStatic(collect.getModifiers()) ? null
                : parserClass.getDeclaredConstructor().newInstance();
        collect.invoke(target, parsed, false);
    }

    // Match ActivityThread.handleBindApplication before makeApplicationInner.
    // The selected policy stays within the heap ceiling supplied to ART.
    private static void applyHeapLimit(ApplicationInfo info) throws ReflectiveOperationException {
        boolean large = (info.flags & ApplicationInfo.FLAG_LARGE_HEAP) != 0;
        Class<?> type = Class.forName("dalvik.system.VMRuntime");
        Object runtime = type.getMethod("getRuntime").invoke(null);
        long previous = Runtime.getRuntime().maxMemory();
        type.getMethod(large ? "clearGrowthLimit" : "clampGrowthLimit").invoke(runtime);
        System.out.println("DUCK_ART_HEAP large=" + large + " before=" + previous
                + " max=" + Runtime.getRuntime().maxMemory());
    }

    // A standalone dalvikvm does not run RuntimeInit.applicationInit. Apply the
    // parsed target once, before creating the app class loader or Context.
    private static void bindRuntime(ApplicationInfo info) throws ReflectiveOperationException {
        Class<?> type = Class.forName("dalvik.system.VMRuntime");
        // ActivityThread binds both values before the app class loader can run code.
        type.getMethod("setProcessPackageName", String.class).invoke(null, info.packageName);
        type.getMethod("setProcessDataDirectory", String.class).invoke(null, info.dataDir);
        int targetSdk = info.targetSdkVersion;
        Object runtime = type.getMethod("getRuntime").invoke(null);
        type.getMethod("setTargetSdkVersion", int.class).invoke(runtime, targetSdk);
        int effective = (Integer) type.getMethod("getTargetSdkVersion").invoke(runtime);
        if (effective != targetSdk) {
            throw new IllegalStateException("ART target SDK " + effective
                    + " differs from the manifest target SDK " + targetSdk);
        }
        System.out.println("DUCK_ART_TARGET_SDK manifest=" + targetSdk + " runtime=" + effective);
    }

    // LoadedApk caches these paths at construction, before Application.attach.
    private static void checkStorageContexts(Context context, String dataDir, String deviceDir)
            throws ReflectiveOperationException {
        Context credential = (Context) Context.class.getMethod(
                "createCredentialProtectedStorageContext").invoke(context);
        Context device = context.createDeviceProtectedStorageContext();
        Method isCredential = Context.class.getMethod("isCredentialProtectedStorage");
        File selected = context.getDataDir();
        File de = device.getDataDir();
        File ce = credential.getDataDir();
        boolean selectedCe = (Boolean) isCredential.invoke(context);
        if (!new File(dataDir).equals(ce) || !new File(deviceDir).equals(de)
                || !selected.equals(new File(context.getApplicationInfo().dataDir))
                || !selected.equals(selectedCe ? ce : de)
                || selectedCe == context.isDeviceProtectedStorage()
                || !(Boolean) isCredential.invoke(credential) || credential.isDeviceProtectedStorage()
                || (Boolean) isCredential.invoke(device) || !device.isDeviceProtectedStorage()) {
            throw new IllegalStateException("inconsistent storage contexts for " + context.getPackageName()
                    + " selected=" + selected + " ce=" + ce + " de=" + de);
        }
        System.out.println("DUCK_ART_STORAGE_CONTEXT_OK selected=" + selected + " ce=" + ce + " de=" + de);
    }

    // The installation lease spans one running user. Its DE and CE roots are
    // mounted before binding and cannot transition during this ART session.
    private static void installUserManager(ApplicationInfo installed) throws Exception {
        final int user = installed.uid / 100000;
        final boolean running = installed.uid == Process.myUid()
                && new File(installed.deviceProtectedDataDir).isDirectory();
        final boolean unlocked = running && new File(credentialDirectory(installed)).isDirectory();
        if (!unlocked) {
            throw new IllegalStateException("installed user storage unavailable for user " + user);
        }
        String descriptor = "android.os.IUserManager";
        installLocalService(Context.USER_SERVICE, descriptor, Class.forName(descriptor),
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "isUserRunning":
                        case "isUserUnlocked":
                        case "isUserUnlockingOrUnlocked":
                            if ((int) args[0] != user) {
                                throw new SecurityException("cannot query another user from user " + user);
                            }
                            return method.getName().equals("isUserRunning") ? running : unlocked;
                        default:
                            return unsupportedServiceCall(method);
                    }
                });
    }

    private static String credentialDirectory(ApplicationInfo info) throws ReflectiveOperationException {
        return (String) ApplicationInfo.class.getField("credentialProtectedDataDir").get(info);
    }

    // The manifest's ApplicationInfo with the simulated installation's paths.
    private static ApplicationInfo readApplicationInfo(Object parsed, String apk, String dataDir,
            String deviceProtectedDataDir, String nativeLibraryDir, String applicationClass)
            throws Exception {
        Field field = parsed.getClass().getDeclaredField("applicationInfo");
        field.setAccessible(true);
        // Activity, service and provider records share this same object, including
        // after a Parcel restore. PackageCache has already saved its unbound bytes.
        ApplicationInfo info = (ApplicationInfo) field.get(parsed);
        info.sourceDir = apk;
        info.publicSourceDir = apk;
        info.nativeLibraryDir = nativeLibraryDir;
        // PackageAbiHelperImpl. The directory install uses <code>/lib/<isa>.
        setField(ApplicationInfo.class, info, "nativeLibraryRootDir", new File(nativeLibraryDir).getParent());
        setField(ApplicationInfo.class, info, "nativeLibraryRootRequiresIsa", true);
        setField(ApplicationInfo.class, info, "primaryCpuAbi",
                System.getProperty("duckdroid.art.primaryCpuAbi"));
        info.uid = Process.myUid();
        // Use the framework's volume and default-storage policy. LoadedApk takes
        // its own snapshots here, so later PackageManager replies cannot repair them.
        int user = (Integer) Class.forName("android.os.UserHandle").getMethod("myUserId").invoke(null);
        ApplicationInfo.class.getMethod("initForUser", int.class).invoke(info, user);
        if (info.uid != Process.myUid() || !dataDir.equals(credentialDirectory(info))
                || !deviceProtectedDataDir.equals(info.deviceProtectedDataDir)) {
            throw new IllegalStateException("framework storage paths or uid differ from the installation");
        }
        if (info.processName == null) {
            info.processName = info.packageName;
        }
        // LoadedApk selects the default locally. Keep an omitted name null for the
        // component factory and package service, except for a manual custom override.
        if (info.className == null && !Application.class.getName().equals(applicationClass)) {
            info.className = applicationClass;
        }
        return info;
    }

    private static String primaryCpuAbi(ApplicationInfo info) throws ReflectiveOperationException {
        return (String) ApplicationInfo.class.getField("primaryCpuAbi").get(info);
    }

    private static ApplicationInfo processApplicationInfo(Object parsed, ApplicationInfo installed)
            throws ReflectiveOperationException {
        Class<?> stateClass = Class.forName("android.content.pm.pkg.FrameworkPackageUserState");
        Object state = stateClass.getField("DEFAULT").get(null);
        Method generate = Class.forName("android.content.pm.PackageParser").getDeclaredMethod(
                "generateApplicationInfo", parsed.getClass(), int.class, stateClass, int.class);
        ApplicationInfo generated = (ApplicationInfo) generate.invoke(null, parsed, 0, state,
                installed.uid / 100000);
        if (generated == null || (generated.flags & ApplicationInfo.FLAG_INSTALLED) == 0) {
            throw new IllegalStateException("framework rejected installed application " + installed.packageName);
        }
        // PackageParser may return the package's own object. Reproduce the
        // bindApplication parcel boundary before LoadedApk caches any fields.
        Parcel parcel = Parcel.obtain();
        ApplicationInfo info;
        try {
            generated.writeToParcel(parcel, 0);
            parcel.setDataPosition(0);
            info = ApplicationInfo.CREATOR.createFromParcel(parcel);
        } finally {
            parcel.recycle();
        }
        Field sharedUserId = parsed.getClass().getDeclaredField("mSharedUserId");
        sharedUserId.setAccessible(true);
        System.out.println("DUCK_ART_APPLICATION_INFO package=" + info.packageName + " class="
                + info.className + " process=" + info.processName + " flags=0x"
                + Integer.toHexString(info.flags) + " targetSdk=" + info.targetSdkVersion
                + " minSdk=" + info.minSdkVersion + " theme=0x" + Integer.toHexString(info.theme)
                + " sharedUserId=" + sharedUserId.get(parsed) + " primaryCpuAbi=" + primaryCpuAbi(info));
        return info;
    }

    // handleBindApplication registers the LoadedApk in the thread's package cache.
    private static void registerPackage(Class<?> threadClass, Object thread, String packageName,
            Object loadedApk) throws Exception {
        Field field = threadClass.getDeclaredField("mPackages");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, WeakReference<Object>> packages = (Map<String, WeakReference<Object>>) field.get(thread);
        packages.put(packageName, new WeakReference<>(loadedApk));
    }

    private static Object newActivityThread(Class<?> threadClass) throws Exception {
        Constructor<?> constructor = threadClass.getDeclaredConstructor();
        constructor.setAccessible(true);
        Object thread = constructor.newInstance();
        setField(threadClass, null, "sCurrentActivityThread", thread);

        // ActivityThread.attach and main publish these before handleBindApplication.
        // RuntimeInit holds the application thread Binder, not the Application.
        IInterface applicationThread = (IInterface) threadClass.getMethod("getApplicationThread").invoke(thread);
        Class.forName("com.android.internal.os.RuntimeInit").getMethod("setApplicationObject", IBinder.class)
                .invoke(null, applicationThread.asBinder());
        Handler handler = (Handler) threadClass.getMethod("getHandler").invoke(thread);
        if (handler.getLooper() != Looper.getMainLooper()) {
            throw new IllegalStateException("ActivityThread is not bound to the main looper");
        }
        setField(threadClass, null, "sMainThreadHandler", handler);
        return thread;
    }

    private static Object newLoadedApk(Class<?> threadClass, Class<?> loadedApkClass, Object thread,
            ApplicationInfo info, Class<?> compatClass, Object compat) throws Exception {
        for (Constructor<?> candidate : loadedApkClass.getDeclaredConstructors()) {
            Class<?>[] types = candidate.getParameterTypes();
            if (types.length == 7 && types[0] == threadClass && types[1] == ApplicationInfo.class
                    && types[2] == compatClass && types[3] == ClassLoader.class
                    && types[4] == boolean.class && types[5] == boolean.class
                    && types[6] == boolean.class) {
                candidate.setAccessible(true);
                // includeCode: the app class loader carries the APK's dex files. Without it
                // LoadedApk builds a class loader with no code path. registerPackage stays
                // off: it asks the activity service to add a package dependency.
                return candidate.newInstance(thread, info, compat, null, false, true, false);
            }
        }
        throw new NoSuchMethodException("LoadedApk constructor not found");
    }

    private static Object bindApplication(Class<?> threadClass, Object thread, Class<?> bindDataClass,
            ApplicationInfo info, Class<?> compatClass, Object compat, long requestedElapsed,
            long requestedUptime, Map<Field, Object> bindingFields) throws ReflectiveOperationException {
        Process.class.getMethod("setStartTimes", long.class, long.class, long.class, long.class)
                .invoke(null, SystemClock.elapsedRealtime(), SystemClock.uptimeMillis(),
                        requestedElapsed, requestedUptime);
        Class<?> controllerClass = Class.forName("android.app.ConfigurationController");
        Constructor<?> controllerCtor = controllerClass.getDeclaredConstructor(
                Class.forName("android.app.ActivityThreadInternal"));
        controllerCtor.setAccessible(true);
        Object controller = controllerCtor.newInstance(thread);
        setField(threadClass, thread, "mConfigurationController", controller);

        // Standalone ART has system resources but no configuration transaction from AMS.
        Configuration config = new Configuration(Resources.getSystem().getConfiguration());
        Constructor<?> constructor = bindDataClass.getDeclaredConstructor();
        constructor.setAccessible(true);
        Object bindData = constructor.newInstance();
        setField(bindDataClass, bindData, "startRequestedElapsedTime", requestedElapsed);
        setField(bindDataClass, bindData, "startRequestedUptime", requestedUptime);
        // Keep only the package links installed by this bootstrap. A JNI
        // request cannot select another non-public member on the same class.
        bindingFields.put(setField(bindDataClass, bindData, "appInfo", info), bindData);
        bindingFields.put(setField(bindDataClass, bindData, "processName", info.processName), bindData);
        setField(bindDataClass, bindData, "config", config);
        setField(bindDataClass, bindData, "compatInfo", compat);
        bindingFields.put(setField(threadClass, thread, "mBoundApplication", bindData), thread);
        for (String name : new String[]{"setConfiguration", "setCompatConfiguration"}) {
            Method setter = controllerClass.getDeclaredMethod(name, Configuration.class);
            setter.setAccessible(true);
            setter.invoke(controller, config);
        }
        Object active = threadClass.getMethod("getConfiguration").invoke(thread);
        setField(threadClass, thread, "mConfiguration", active);
        setField(threadClass, thread, "mCompatibilityInfo", compat);
        // dalvikvm has no native AndroidRuntime to own setArgV0Native's argument block.
        // Bind only the managed process name, using the manifest's process selection.
        setField(Process.class, null, "sArgV0", info.processName);
        if (!info.processName.equals(Process.myProcessName())
                || !info.processName.equals(Application.getProcessName()) || !config.equals(active)) {
            throw new IllegalStateException("inconsistent ActivityThread binding for " + info.packageName);
        }
        Class<?> managerClass = Class.forName("android.app.ResourcesManager");
        Object resources = managerClass.getMethod("getInstance").invoke(null);
        synchronized (resources) {
            managerClass.getMethod("applyConfigurationToResources", Configuration.class, compatClass)
                    .invoke(resources, config, compat);
            setField(threadClass, thread, "mCurDefaultDisplayDpi", config.densityDpi);
            Method apply = controllerClass.getDeclaredMethod("applyCompatConfiguration");
            apply.setAccessible(true);
            apply.invoke(controller);
        }
        return bindData;
    }

    // The temporary-directory part of ActivityThread.setupGraphicsSupport.
    private static void bindTemporaryDirectory(Context context) {
        if ("android".equals(context.getPackageName())) return;
        StrictMode.ThreadPolicy saved = StrictMode.allowThreadDiskWrites();
        try {
            File cache = context.getCacheDir();
            if (cache == null) {
                System.err.println("DUCK_ART_TMPDIR_UNAVAILABLE missing cache directory");
                return;
            }
            String path = cache.getAbsolutePath();
            System.setProperty("java.io.tmpdir", path);
            try {
                Os.setenv("TMPDIR", path, true);
            } catch (android.system.ErrnoException failure) {
                System.err.println("DUCK_ART_TMPDIR_UNAVAILABLE " + failure);
            }
            System.out.println("DUCK_ART_TEMP_DIRECTORY java.io.tmpdir=" + System.getProperty("java.io.tmpdir")
                    + " TMPDIR=" + Os.getenv("TMPDIR"));
        } finally {
            StrictMode.setThreadPolicy(saved);
        }
    }

    private static Field setField(Class<?> owner, Object target, String name, Object value)
            throws ReflectiveOperationException {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
        return field;
    }

    private static Context createAppContext(Class<?> contextClass, Class<?> threadClass,
            Object thread, Class<?> loadedApkClass, Object loadedApk) throws Exception {
        Method create = contextClass.getDeclaredMethod("createAppContext", threadClass,
                loadedApkClass);
        create.setAccessible(true);
        return (Context) create.invoke(null, thread, loadedApk);
    }

    // Validate the client side too: server-side PackageInfo generation does
    // not establish that the Proxy decoded its Parcelable reply correctly.
    private static PackageInfo checkPackageService(Context context, ApplicationInfo installed)
            throws PackageManager.NameNotFoundException, ReflectiveOperationException {
        PackageManager manager = context.getPackageManager();
        int flags = PackageManager.GET_SIGNATURES | PackageManager.GET_SIGNING_CERTIFICATES;
        ServiceCall check = new ServiceCall("android.app.ApplicationPackageManager.getPackageInfo");
        check.args(installed.packageName, flags);
        PackageInfo result;
        try {
            result = manager.getPackageInfo(installed.packageName, flags);
            check.returned(result);
        } catch (Throwable failure) {
            check.failed(failure);
            throw failure;
        }
        ApplicationInfo application = result.applicationInfo;
        int uid = manager.getPackageUid(installed.packageName, 0);
        String[] packages = manager.getPackagesForUid(uid);
        if (!installed.packageName.equals(result.packageName) || application == null
                || uid != installed.uid || packages == null || packages.length != 1
                || !installed.packageName.equals(packages[0])
                || application.uid != Process.myUid()
                || (application.flags & installed.flags & ApplicationInfo.FLAG_INSTALLED) == 0
                || !Objects.equals(primaryCpuAbi(application), primaryCpuAbi(installed))
                || application.targetSdkVersion != installed.targetSdkVersion
                || !Objects.equals(application.className, installed.className)
                || !Objects.equals(application.appComponentFactory, installed.appComponentFactory)
                || !installed.sourceDir.equals(application.sourceDir)
                || !installed.publicSourceDir.equals(application.publicSourceDir)
                || !installed.dataDir.equals(application.dataDir)
                || !credentialDirectory(installed).equals(credentialDirectory(application))
                || !installed.deviceProtectedDataDir.equals(application.deviceProtectedDataDir)
                || !installed.nativeLibraryDir.equals(application.nativeLibraryDir)
                || result.signatures == null || result.signatures.length == 0
                || result.signingInfo == null
                || result.signingInfo.getApkContentsSigners().length == 0) {
            throw new IllegalStateException("package service reply does not match staged installation");
        }
        System.out.println("DUCK_ART_PACKAGE_CLIENT_OK package=" + result.packageName
                + " uid=" + uid + " packagesForUid=" + Arrays.toString(packages)
                + " signatures=" + result.signatures.length
                + " currentSigners=" + result.signingInfo.getApkContentsSigners().length
                + " primaryCpuAbi=" + primaryCpuAbi(application));
        return result;
    }

    private static Application makeApplication(Class<?> loadedApkClass, Object loadedApk,
            OutputStream events, boolean profile, String applicationName, SigningAudit audit) throws Exception {
        // The framework entry point shares the package's cached Application.
        // Passing null leaves onCreate to the caller after mInitialApplication is set.
        Method make = loadedApkClass.getDeclaredMethod("makeApplicationInner", boolean.class,
                Instrumentation.class);
        make.setAccessible(true);
        Application application;
        try (ApplicationProgress progress = profile ? new ApplicationProgress(events, applicationName) : null) {
            checkpoint(events, 'B');
            if (progress != null) progress.start();
            if (audit != null) audit.active = true;
            ServiceCall call = new ServiceCall("android.app.LoadedApk.makeApplicationInner");
            call.args(false, null);
            try {
                application = (Application) make.invoke(loadedApk, false, null);
                call.returned(application);
            } catch (Throwable failure) {
                call.failed(failure instanceof InvocationTargetException && failure.getCause() != null
                        ? failure.getCause() : failure);
                throw failure;
            } finally {
                if (audit != null) audit.finish();
            }
        }
        checkpoint(events, 'M');
        return application;
    }

    // The installed package as the framework's own PackageParser read it from the staged
    // APK, with the simulated installation's paths.
    private static PackageInfo readPackageInfo(Object parsed, ApplicationInfo info, long flags,
            Set<String> granted) throws Exception {
        // ComputerEngine.updateFlags supplies both modes for the unlocked user
        // unless the caller explicitly chose a Direct Boot visibility filter.
        final int modes = PackageManager.MATCH_DIRECT_BOOT_AWARE
                | PackageManager.MATCH_DIRECT_BOOT_UNAWARE;
        if ((flags & modes) == 0) flags |= modes;
        Class<?> stateClass = Class.forName("android.content.pm.pkg.FrameworkPackageUserState");
        Object state = stateClass.getField("DEFAULT").get(null);
        Method generate = Class.forName("android.content.pm.PackageParser").getDeclaredMethod(
                "generatePackageInfo", parsed.getClass(), int[].class, int.class, long.class,
                long.class, Set.class, stateClass, int.class);
        long installedAt = new File(info.sourceDir).lastModified();
        PackageInfo result = (PackageInfo) generate.invoke(null, parsed, null, (int) flags,
                installedAt, installedAt, granted, state, info.uid / 100000);
        if (result == null) {
            // PackageParser.Package.isMatch filters non-system apps. Let the
            // Binder client interpret this miss for the API it called.
            if ((flags & PackageManager.MATCH_SYSTEM_ONLY) != 0
                    && (info.flags & ApplicationInfo.FLAG_SYSTEM) == 0) return null;
            throw new IllegalStateException("framework rejected installed package " + info.packageName);
        }
        System.out.println("DUCK_ART_PACKAGE_INFO_OK versionCode=" + result.versionCode
                + " versionName=" + result.versionName + " flags=" + Long.toHexString(flags)
                + " signatures=" + (result.signatures == null ? 0 : result.signatures.length)
                + " signingInfo=" + (result.signingInfo != null)
                + " installTimeSource=stagedApkMtime");
        return result;
    }

    // Establish the baseline from the framework client's decoded self-check
    // before ART tracing. During attachment, compare the service's legacy array
    // using Signature.equals. Do not call toByteArray on behalf of the caller.
    private static final class SigningAudit {
        private final OutputStream events;
        private final String applicationName;
        private final Signature[] legacy;
        private int count;
        private volatile boolean active;

        private SigningAudit(OutputStream events, String applicationName, Signature[] legacy) {
            this.events = events;
            this.applicationName = applicationName;
            this.legacy = legacy.clone();
        }

        static SigningAudit prepare(OutputStream events, PackageInfo verified, String applicationName)
                throws java.io.IOException {
            Signature[] legacy = verified.signatures;
            Signature[] current = verified.signingInfo.getApkContentsSigners();
            ByteBuffer packet = ByteBuffer.allocate(136);
            packet.putInt(legacy.length).putInt(current.length);
            try {
                MessageDigest sha = MessageDigest.getInstance("SHA-256");
                digest(packet, sha.digest(legacy[0].toByteArray()));
                digest(packet, sha.digest(current[0].toByteArray()));
            } catch (java.security.NoSuchAlgorithmException failure) {
                System.err.println("DUCK_ART_SIGNING_AUDIT_UNAVAILABLE " + failureClass(failure));
                return null;
            }
            writeFrame(events, 'K', packet.array());
            return new SigningAudit(events, applicationName, legacy);
        }

        private static void digest(ByteBuffer packet, byte[] bytes) {
            for (byte b : bytes) {
                packet.put((byte) Character.forDigit((b >>> 4) & 15, 16));
                packet.put((byte) Character.forDigit(b & 15, 16));
            }
        }

        void finish() {
            synchronized (events) {
                active = false;
            }
        }

        void reply(PackageInfo result, long flags, boolean versioned) {
            if (!active || (flags & (PackageManager.GET_SIGNATURES
                    | PackageManager.GET_SIGNING_CERTIFICATES)) == 0) return;
            synchronized (events) {
                if (!active || count >= 64) return;
                try {
                    int bits = versioned ? 16 : 0;
                    if (result.signingInfo != null) bits |= 1;
                    if (Arrays.equals(legacy, result.signatures)) bits |= 2;
                    for (StackTraceElement frame : Thread.currentThread().getStackTrace()) {
                        String owner = frame.getClassName();
                        String method = frame.getMethodName();
                        if (applicationName.equals(owner) && "attachBaseContext".equals(method)) bits |= 4;
                        if ("android.app.ApplicationPackageManager".equals(owner)
                                && "getPackageInfo".equals(method)) bits |= 8;
                        if ("android.app.Application".equals(owner) && "attach".equals(method)) bits |= 32;
                    }
                    byte[] record = ByteBuffer.allocate(10).putInt((int) flags)
                            .putInt(result.signatures == null ? 0 : result.signatures.length)
                            .put((byte) bits).put((byte) 1).array();
                    writeFrame(events, 'Q', record);
                    count++;
                } catch (java.io.IOException | RuntimeException failure) {
                    active = false;
                    System.err.println("DUCK_ART_SIGNING_AUDIT_FAILED " + failureClass(failure));
                }
            }
        }
    }

    // Parcel.enforceInterface installs the inbound StrictMode mask, including
    // PENALTY_GATHER. Local Binder.transact can run on the caller's own thread.
    private abstract static class LocalServiceBinder extends Binder {
        @Override
        protected final boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            StrictMode.ThreadPolicy caller = StrictMode.getThreadPolicy();
            try {
                return dispatchTransaction(code, data, reply, flags);
            } finally {
                StrictMode.setThreadPolicy(caller);
            }
        }

        protected boolean dispatchTransaction(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            return super.onTransact(code, data, reply, flags);
        }
    }

    // Keep the concrete AOSP Stub$Proxy at the JNI boundary. A Java dynamic
    // proxy implements the interface, but is not a receiver for method IDs
    // obtained from that framework class.
    private static final class PackageManagerBinder extends LocalServiceBinder {
        private static final String DESCRIPTOR = "android.content.pm.IPackageManager";
        private final Map<Integer, String> transactions = new HashMap<>();
        private volatile SigningAudit audit;
        private final Object signingDetails;
        private Map<String, Integer> declaredFeatures;
        private final Object parsed;
        private final ApplicationInfo info;
        private final InstalledPermissions permissions;
        private final int matchFactoryOnly = PackageManager.class.getField("MATCH_FACTORY_ONLY").getInt(null);

        PackageManagerBinder(Object parsed, ApplicationInfo info, InstalledPermissions permissions)
                throws Exception {
            this.permissions = permissions;
            this.parsed = parsed;
            signingDetails = parsed.getClass().getField("mSigningDetails").get(parsed);
            this.info = info;
            // A null local interface makes Stub.asInterface use the ROM's Proxy.
            attachInterface(null, DESCRIPTOR);
            Class<?> stub = Class.forName(DESCRIPTOR + "$Stub");
            for (String name : new String[] { "getPackageInfo", "getPackageInfoVersioned",
                    "getApplicationInfo", "getActivityInfo", "getProviderInfo", "resolveContentProvider",
                    "getPackageUid", "getPackagesForUid", "notifyDexLoad", "hasSystemFeature",
                    "hasSigningCertificate", "hasUidSigningCertificate", "checkSignatures",
                    "checkUidSignatures" }) {
                Field transaction = stub.getDeclaredField("TRANSACTION_" + name);
                transaction.setAccessible(true);
                transactions.put(transaction.getInt(null), name);
            }
        }

        // Read the deployed SystemConfig declarations once. A feature declaration
        // does not imply that the corresponding hardware service is running.
        private synchronized boolean hasSystemFeature(String name, int version) {
            if (declaredFeatures == null) {
                try {
                    declaredFeatures = readFeatures();
                } catch (Exception failure) {
                    throw new IllegalStateException("cannot load Android feature declarations", failure);
                }
            }
            Integer available = declaredFeatures.get(name);
            return available != null && available >= version;
        }

        private static Map<String, Integer> readFeatures() throws Exception {
            boolean lowRam = (boolean) android.app.ActivityManager.class
                    .getMethod("isLowRamDeviceStatic").invoke(null);
            List<File> dirs = new ArrayList<>();
            for (String partition : new String[] { "system", "vendor", "odm", "oem", "product", "system_ext" }) {
                dirs.add(new File("/" + partition + "/etc/sysconfig"));
                dirs.add(new File("/" + partition + "/etc/permissions"));
            }
            File[] modules = new File("/apex").listFiles();
            if (modules == null) throw new IllegalStateException("cannot list /apex");
            for (File module : modules) {
                if (!module.getName().contains("@") && module.isDirectory()) {
                    dirs.add(new File(module, "etc/permissions"));
                }
            }
            Map<String, Integer> features = new HashMap<>();
            Set<String> unavailable = new HashSet<>();
            for (File dir : dirs) {
                if (!dir.exists()) continue;
                File[] files = dir.listFiles((parent, name) -> name.endsWith(".xml"));
                if (files == null) throw new IllegalStateException("cannot list " + dir);
                for (File file : files) {
                    if (!file.isFile()) {
                        System.err.println("DUCK_ART_FEATURE_XML_UNAVAILABLE " + file);
                        continue;
                    }
                    try (FileInputStream input = new FileInputStream(file)) {
                        XmlPullParser parser = Xml.newPullParser();
                        parser.setInput(input, "UTF-8");
                        for (int event = parser.next(); event != XmlPullParser.END_DOCUMENT; event = parser.next()) {
                            if (event != XmlPullParser.START_TAG) continue;
                            String tag = parser.getName();
                            if (parser.getDepth() == 1 && !"permissions".equals(tag) && !"config".equals(tag)) {
                                throw new IllegalArgumentException("invalid root " + tag);
                            }
                            if (parser.getDepth() != 2 || (!"feature".equals(tag)
                                    && !"unavailable-feature".equals(tag))) continue;
                            String key = parser.getAttributeValue(null, "name");
                            if (key == null || key.isEmpty()) throw new IllegalArgumentException("missing feature name");
                            if ("unavailable-feature".equals(tag)) {
                                unavailable.add(key);
                            } else if (!lowRam || !"true".equals(parser.getAttributeValue(null, "notLowRam"))) {
                                String value = parser.getAttributeValue(null, "version");
                                features.merge(key, value == null ? 0 : Integer.parseInt(value), Math::max);
                            }
                        }
                    } catch (Exception failure) {
                        throw new IllegalStateException("cannot read " + file, failure);
                    }
                }
            }
            features.keySet().removeAll(unavailable);
            System.out.println("DUCK_ART_FEATURES source=xml count=" + features.size()
                    + " excluded=" + unavailable.size() + " lowRam=" + lowRam);
            return features;
        }

        private PackageInfo packageInfo(String packageName, long flags, int userId, boolean packageQuery) {
            if (!info.packageName.equals(packageName) || userId != info.uid / 100000) {
                return null;
            }
            if ((flags & ~0xffffffffL) != 0) {
                throw new UnsupportedOperationException("package query flags " + Long.toHexString(flags));
            }
            // ComputerEngine.getPackageInfoInternalBody applies the factory
            // filter only to package queries. This installation has no factory copy.
            if (packageQuery && (flags & matchFactoryOnly) != 0
                    && (info.flags & ApplicationInfo.FLAG_SYSTEM) == 0) return null;
            try {
                return readPackageInfo(parsed, info, flags, permissions.granted);
            } catch (RuntimeException failure) {
                throw failure;
            } catch (Exception failure) {
                throw new IllegalStateException("cannot read the installed package", failure);
            }
        }

        // ComputerEngine resolves signature queries by appId in the caller's user.
        // This package service exposes one verified installation and no shared UIDs.
        private Object signingDetailsFor(Object identity) {
            boolean visible = identity instanceof Integer
                    ? (Integer) identity % 100000 == info.uid % 100000
                    : info.packageName.equals(identity);
            return visible ? signingDetails : null;
        }

        // Use the ROM's verified PackageParser.SigningDetails, including its lineage
        // and multi-signer rules. A missing platform method is a framework error.
        private static boolean signingPredicate(Object details, String method, Class<?> parameter,
                Object argument) {
            try {
                return (boolean) details.getClass().getMethod(method, parameter).invoke(details, argument);
            } catch (InvocationTargetException failure) {
                Throwable cause = failure.getCause();
                if (cause instanceof RuntimeException) throw (RuntimeException) cause;
                if (cause instanceof Error) throw (Error) cause;
                throw new IllegalStateException("signing query failed: " + method, cause);
            } catch (ReflectiveOperationException failure) {
                throw new IllegalStateException("missing signing query: " + method, failure);
            }
        }

        private boolean hasCertificate(Object identity, byte[] certificate, int type) {
            Object details = signingDetailsFor(identity);
            if (details == null) return false;
            switch (type) {
                case PackageManager.CERT_INPUT_RAW_X509:
                    return signingPredicate(details, "hasCertificate", byte[].class, certificate);
                case PackageManager.CERT_INPUT_SHA256:
                    return signingPredicate(details, "hasSha256Certificate", byte[].class, certificate);
                default:
                    return false;
            }
        }

        private int checkSignatures(Object first, Object second, int userId) {
            if (userId < 0) throw new IllegalArgumentException("negative user ID");
            if (userId != info.uid / 100000) {
                throw new SecurityException("cross-user signature query");
            }
            Object left = signingDetailsFor(first);
            Object right = signingDetailsFor(second);
            if (left == null || right == null) return PackageManager.SIGNATURE_UNKNOWN_PACKAGE;
            return signingPredicate(left, "signaturesMatchExactly", left.getClass(), right)
                    ? PackageManager.SIGNATURE_MATCH : PackageManager.SIGNATURE_NO_MATCH;
        }

        private ActivityInfo findActivity(ComponentName component, long flags, int userId) {
            if (component == null) return null;
            PackageInfo installed = packageInfo(component.getPackageName(),
                    flags | PackageManager.GET_ACTIVITIES, userId, false);
            if (installed == null || installed.activities == null) return null;
            for (ActivityInfo activity : installed.activities) {
                // Aliases have their own component name and retain targetActivity.
                if (component.getClassName().equals(activity.name)) return activity;
            }
            return null;
        }

        // PackageParser may share a ProviderInfo with the parsed package. Only change
        // a copy. ComponentResolver registers a syncable provider's first authority
        // separately and marks the remaining authorities as non-syncable.
        private static ProviderInfo providerView(ProviderInfo source, long flags, boolean secondary) {
            int split = source.authority == null ? -1 : source.authority.indexOf(';');
            boolean separate = source.isSyncable && split >= 0;
            boolean hideMetadata = source.metaData != null && (flags & PackageManager.GET_META_DATA) == 0;
            if (!separate && !hideMetadata) return source;
            ProviderInfo result = new ProviderInfo(source);
            if (hideMetadata) result.metaData = null;
            if (separate) {
                if (secondary) result.isSyncable = false;
                else result.authority = source.authority.substring(0, split);
            }
            return result;
        }

        private ProviderInfo findProvider(ComponentName component, String authority, long flags, int userId) {
            if (component == null && (authority == null || authority.isEmpty())) return null;
            String pkg = component == null ? info.packageName : component.getPackageName();
            PackageInfo installed = packageInfo(pkg, flags | PackageManager.GET_PROVIDERS, userId, false);
            if (installed == null || installed.providers == null) return null;
            for (ProviderInfo provider : installed.providers) {
                if (component != null) {
                    if (component.getClassName().equals(provider.name)) return providerView(provider, flags, false);
                } else if (provider.authority != null) {
                    String[] names = provider.authority.split(";");
                    for (int i = 0; i < names.length; i++) {
                        if (authority.equals(names[i])) return providerView(provider, flags, i != 0);
                    }
                }
            }
            return null;
        }

        @Override
        protected boolean dispatchTransaction(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            if (code < IBinder.FIRST_CALL_TRANSACTION || code > IBinder.LAST_CALL_TRANSACTION) {
                return super.dispatchTransaction(code, data, reply, flags);
            }
            data.enforceInterface(DESCRIPTOR);
            String name = transactions.get(code);
            if (name == null) {
                System.err.println("DUCK_ART_SERVICE_UNSUPPORTED descriptor=" + DESCRIPTOR
                        + " transaction=" + code + " flags=" + flags);
                throw new UnsupportedOperationException(DESCRIPTOR + " transaction " + code);
            }
            ServiceCall call = new ServiceCall(DESCRIPTOR + "." + name);
            try {
                return dispatch(name, data, reply, call);
            } catch (Throwable failure) {
                call.failed(failure);
                throw failure;
            }
        }

        private boolean dispatch(String name, Parcel data, Parcel reply, ServiceCall call) {
            if (name.equals("hasSystemFeature")) {
                String feature = data.readString();
                int version = data.readInt();
                data.enforceNoDataAvail();
                call.args(feature, version);
                boolean available = hasSystemFeature(feature, version);
                reply.writeNoException();
                reply.writeBoolean(available);
                call.returned(available);
                return true;
            }
            if (name.equals("hasSigningCertificate") || name.equals("hasUidSigningCertificate")) {
                Object identity = name.equals("hasUidSigningCertificate") ? data.readInt() : data.readString();
                byte[] certificate = data.createByteArray();
                int type = data.readInt();
                data.enforceNoDataAvail();
                call.args(identity, certificate, type);
                boolean present = hasCertificate(identity, certificate, type);
                reply.writeNoException();
                reply.writeBoolean(present);
                call.returned(present);
                return true;
            }
            if (name.equals("checkSignatures") || name.equals("checkUidSignatures")) {
                boolean byUid = name.equals("checkUidSignatures");
                Object first = byUid ? data.readInt() : data.readString();
                Object second = byUid ? data.readInt() : data.readString();
                int userId = byUid ? info.uid / 100000 : data.readInt();
                data.enforceNoDataAvail();
                if (byUid) call.args(first, second);
                else call.args(first, second, userId);
                int result = checkSignatures(first, second, userId);
                reply.writeNoException();
                reply.writeInt(result);
                call.returned(result);
                return true;
            }
            if (name.equals("getPackagesForUid")) {
                int uid = data.readInt();
                data.enforceNoDataAvail();
                call.args(uid);
                // One installation is visible to this process. The full UID includes the user.
                String[] packages = uid == info.uid ? new String[] { info.packageName } : null;
                System.out.println("DUCK_ART_PM_CALL=" + name + " uid=" + uid
                        + " packages=" + Arrays.toString(packages));
                reply.writeNoException();
                reply.writeStringArray(packages);
                call.returned(packages);
                return true;
            }
            boolean byAuthority = name.equals("resolveContentProvider");
            boolean byActivity = name.equals("getActivityInfo");
            if (byActivity || byAuthority || name.equals("getProviderInfo")) {
                ComponentName component = byAuthority ? null : data.readTypedObject(ComponentName.CREATOR);
                String authority = byAuthority ? data.readString() : null;
                long queryFlags = data.readLong();
                int userId = data.readInt();
                data.enforceNoDataAvail();
                call.args(byAuthority ? authority : component, queryFlags, userId);
                Parcelable match = byActivity
                        ? findActivity(component, queryFlags, userId)
                        : findProvider(component, authority, queryFlags, userId);
                reply.writeNoException();
                reply.writeTypedObject(match, Parcelable.PARCELABLE_WRITE_RETURN_VALUE);
                call.returned(match);
                return true;
            }
            if (name.equals("notifyDexLoad")) {
                String packageName = data.readString();
                // AIDL encodes this map as a count and pairs of Strings, not
                // Parcel.writeMap's type-tagged key/value representation.
                int count = data.readInt();
                if (count < -1 || count > data.dataAvail() / 8) {
                    throw new IllegalArgumentException("invalid DEX context count " + count);
                }
                Map<String, String> contexts = count == -1 ? null : new HashMap<>();
                for (int index = 0; index < count; ++index) {
                    contexts.put(data.readString(), data.readString());
                }
                String isa = data.readString();
                data.enforceNoDataAvail();
                call.args(packageName, contexts, isa);
                if (!info.packageName.equals(packageName) || !"arm64".equals(isa)) {
                    throw new IllegalArgumentException(
                            "DEX notification identity does not match installed package");
                }
                System.out.println("DUCK_ART_PM_CALL=" + name + " package=" + packageName
                        + " contexts=" + contexts + " isa=" + isa);
                System.out.println("DUCK_ART_DEX_NOTIFICATION recordedInTrace=true"
                        + " backgroundOptimization=unavailable");
                call.returned(null);
                // This AIDL method is oneway and has no reply Parcel.
                return true;
            }

            // ComputerEngine only uses the version to select a static shared
            // library. This installation exposes one ordinary package by name.
            VersionedPackage versioned = name.equals("getPackageInfoVersioned")
                    ? data.readTypedObject(VersionedPackage.CREATOR) : null;
            String packageName = name.equals("getPackageInfoVersioned")
                    ? (versioned == null ? null : versioned.getPackageName()) : data.readString();
            long queryFlags = data.readLong();
            int userId = data.readInt();
            data.enforceNoDataAvail();
            call.args(versioned == null ? packageName : versioned, queryFlags, userId);
            System.out.println("DUCK_ART_PM_CALL=" + name + " package=" + packageName
                    + " flags=" + Long.toHexString(queryFlags) + " user=" + userId);
            boolean packageQuery = name.equals("getPackageInfo") || name.equals("getPackageInfoVersioned");
            PackageInfo result = packageInfo(packageName, queryFlags, userId, packageQuery);
            reply.writeNoException();
            if (name.equals("getApplicationInfo")) {
                ApplicationInfo application = result == null ? null : result.applicationInfo;
                reply.writeTypedObject(application, Parcelable.PARCELABLE_WRITE_RETURN_VALUE);
                call.returned(application);
            } else if (name.equals("getPackageUid")) {
                int uid = result == null ? -1 : result.applicationInfo.uid;
                reply.writeInt(uid);
                call.returned(uid);
            } else {
                if (result != null && result.providers != null) {
                    for (int i = 0; i < result.providers.length; i++) {
                        result.providers[i] = providerView(result.providers[i], queryFlags, false);
                    }
                }
                reply.writeTypedObject(result, Parcelable.PARCELABLE_WRITE_RETURN_VALUE);
                if (audit != null && result != null) audit.reply(result, queryFlags, versioned != null);
                call.returned(result);
            }
            return true;
        }
    }

    // This process owns one writable installation. Let the ROM derive the user
    // path, primary/removable flags, storage UUID and description from VolumeInfo.
    private static final class InstalledStorage implements InvocationHandler {
        private final Context context;
        private final String packageName;
        private final int user;
        private final Class<?> volume = Class.forName("android.os.storage.VolumeInfo");
        private final Constructor<?> create = volume.getConstructor(String.class, int.class,
                Class.forName("android.os.storage.DiskInfo"), String.class);
        private final Method build = volume.getMethod("buildStorageVolume", Context.class,
                int.class, boolean.class);
        private final File base = new File(Environment.getStorageDirectory(), "emulated");
        private final File directory;
        private final int forWrite = StorageManager.class.getField("FLAG_FOR_WRITE").getInt(null);

        InstalledStorage(Context context, ApplicationInfo info) throws Exception {
            this.context = context;
            packageName = info.packageName;
            user = info.uid / 100000;
            directory = new File(base, Integer.toString(user));
            // Earlier installations have no external directory. Create it inside
            // the guest write root only after the installation has been opened.
            if (!directory.isDirectory() && !directory.mkdirs()) {
                throw new IllegalStateException("cannot prepare external storage " + directory);
            }
        }

        private int constant(String name) throws ReflectiveOperationException {
            return volume.getField(name).getInt(null);
        }

        private Object describe(boolean external) throws ReflectiveOperationException {
            File root = external ? directory : Environment.getDataDirectory();
            String id = external ? volume.getField("ID_EMULATED_INTERNAL").get(null) + ";" + user
                    : (String) volume.getField("ID_PRIVATE_INTERNAL").get(null);
            Object result = create.newInstance(id, constant(external ? "TYPE_EMULATED" : "TYPE_PRIVATE"),
                    null, null);
            volume.getField("path").set(result, (external ? base : root).getPath());
            boolean readable = root.isDirectory() && root.canRead();
            boolean writable = readable && root.canWrite();
            volume.getField("state").setInt(result, constant(!readable ? "STATE_UNMOUNTED"
                    : writable ? "STATE_MOUNTED" : "STATE_MOUNTED_READ_ONLY"));
            if (external) {
                volume.getField("mountUserId").setInt(result, user);
                volume.getField("mountFlags").setInt(result, constant("MOUNT_FLAG_PRIMARY")
                        | (readable ? constant("MOUNT_FLAG_VISIBLE_FOR_READ") : 0)
                        | (writable ? constant("MOUNT_FLAG_VISIBLE_FOR_WRITE") : 0));
            }
            return result;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            switch (method.getName()) {
                case "getVolumes":
                    // StorageManager.findPrivateForEmulated resolves the private backing
                    // volume here while VolumeInfo.buildStorageVolume is executing.
                    if ((int) args[0] != 0) return unsupportedServiceCall(method);
                    Object volumes = Array.newInstance(volume, 2);
                    Array.set(volumes, 0, describe(false));
                    Array.set(volumes, 1, describe(true));
                    return volumes;
                case "getVolumeList":
                    if ((int) args[0] != user || !packageName.equals(args[1])) {
                        throw new SecurityException("storage query outside the current installation");
                    }
                    int flags = (int) args[2];
                    Object primary = describe(true);
                    String predicate = (flags & forWrite) != 0 ? "isVisibleForWrite" : "isVisibleForUser";
                    if (!(boolean) volume.getMethod(predicate, int.class).invoke(primary, user)) {
                        return new StorageVolume[0];
                    }
                    StorageVolume value = (StorageVolume) build.invoke(primary, context, user, false);
                    System.out.println("DUCK_ART_STORAGE_VOLUME user=" + user + " flags=" + flags
                            + " directory=" + value.getDirectory() + " state=" + value.getState());
                    return new StorageVolume[] { value };
                default:
                    return unsupportedServiceCall(method);
            }
        }
    }

    // Like the AOSP package cache, the parcel is disposable and only valid for
    // the exact framework build. The deployment manifest binds it to that ROM.
    private static final class PlatformPermissions {
        private static final String MAGIC = "DDPERM01";
        private static final int MAX_BYTES = 8 * 1024 * 1024;
        private static final int MAX_COUNT = 65535;
        private static final File TABLE = new File("/system/framework/duck-permissions.bin");

        private static PermissionInfo[] parse(PackageManager manager) {
            PackageInfo platform = manager.getPackageArchiveInfo(
                    "/system/framework/framework-res.apk", PackageManager.GET_PERMISSIONS);
            if (platform == null || !"android".equals(platform.packageName)
                    || platform.permissions == null || platform.permissions.length == 0
                    || platform.permissions.length > MAX_COUNT) {
                throw new IllegalStateException("missing or invalid framework-res permission definitions");
            }
            return platform.permissions;
        }

        private static void register(PermissionInfo[] entries, Map<String, PermissionInfo> definitions) {
            for (PermissionInfo permission : entries) {
                if (permission == null || permission.name == null || permission.name.isEmpty()
                        || !"android".equals(permission.packageName)
                        || definitions.put(permission.name, permission) != null) {
                    throw new IllegalStateException("invalid or duplicate platform permission " + permission);
                }
            }
        }

        private static byte[] encode(PermissionInfo[] permissions) {
            Parcel parcel = Parcel.obtain();
            try {
                parcel.writeTypedArray(permissions, 0);
                if (parcel.dataSize() <= 0 || parcel.dataSize() > MAX_BYTES) {
                    throw new IllegalStateException("invalid platform permissions parcel size");
                }
                return parcel.marshall();
            } finally {
                parcel.recycle();
            }
        }

        private static PermissionInfo[] read(File file) throws Exception {
            int count;
            byte[] bytes;
            try (DataInputStream in = new DataInputStream(new FileInputStream(file))) {
                byte[] magic = new byte[MAGIC.length()];
                in.readFully(magic);
                count = in.readInt();
                int size = in.readInt();
                if (!Arrays.equals(magic, MAGIC.getBytes(StandardCharsets.US_ASCII))
                        || count < 1 || count > MAX_COUNT || size < 1 || size > MAX_BYTES) {
                    throw new IllegalStateException("invalid platform permissions header");
                }
                bytes = new byte[size];
                in.readFully(bytes);
                if (in.read() != -1) throw new IllegalStateException("trailing platform permissions");
            }
            Parcel parcel = Parcel.obtain();
            try {
                parcel.unmarshall(bytes, 0, bytes.length);
                parcel.setDataPosition(0);
                PermissionInfo[] entries = new PermissionInfo[count];
                parcel.readTypedArray(entries, PermissionInfo.CREATOR);
                parcel.enforceNoDataAvail();
                return entries;
            } finally {
                parcel.recycle();
            }
        }

        static void export() throws Exception {
            if (!Process.isApplicationUid(Process.myUid())) {
                throw new IllegalStateException("platform permission export requires an application UID");
            }
            // Android 15's archive parser requires neither a bound Application
            // nor a package service. Do not invent a feature list for other ROMs.
            Constructor<?> create = Class.forName("android.app.ApplicationPackageManager")
                    .getDeclaredConstructor(Class.forName("android.app.ContextImpl"),
                            Class.forName("android.content.pm.IPackageManager"));
            create.setAccessible(true);
            PackageManager manager = (PackageManager) create.newInstance(null, null);
            PermissionInfo[] permissions = parse(manager);
            byte[] bytes = encode(permissions);
            File output = new File("/data/local/tmp", TABLE.getName());
            try (DataOutputStream out = new DataOutputStream(new FileOutputStream(output))) {
                out.writeBytes(MAGIC);
                out.writeInt(permissions.length);
                out.writeInt(bytes.length);
                out.write(bytes);
            }
            PermissionInfo[] restored = read(output);
            register(restored, new HashMap<>());
            if (!Arrays.equals(bytes, encode(restored))) {
                throw new IllegalStateException("platform permission round trip mismatch");
            }
            System.out.println("DUCK_ART_PERMISSION_EXPORT uid=" + Process.myUid()
                    + " count=" + restored.length + " bytes=" + bytes.length);
        }

        static void load(Context context, Map<String, PermissionInfo> definitions) throws Exception {
            boolean deployed = TABLE.exists();
            register(deployed ? read(TABLE) : parse(context.getPackageManager()), definitions);
            System.out.println("DUCK_ART_PLATFORM_PERMISSIONS source=" + (deployed ? "deployment" : "archive")
                    + " count=" + definitions.size());
        }
    }

    // One primary-user installation, without pre-existing grants or runtime consent.
    // The parser needs the split policy before the installed Context can be created.
    private static final class InstalledPermissions implements InvocationHandler {
        private final List<Object> split = readSplitPermissions();
        private final String defaultDevice = (String) Class.forName(
                "android.companion.virtual.VirtualDeviceManager")
                .getField("PERSISTENT_DEVICE_ID_DEFAULT").get(null);
        private final Map<String, PermissionInfo> definitions = new HashMap<>();
        private final Set<String> granted = new HashSet<>();
        private String packageName;
        private int installedUid = -1;
        private int targetSdk;

        InstalledPermissions() throws Exception {}

        void install(Class<?> threadClass) throws Exception {
            String descriptor = "android.permission.IPermissionManager";
            Object service = installLocalService("permissionmgr", descriptor,
                    Class.forName(descriptor), this);
            setField(threadClass, null, "sPermissionManager", service);
        }

        void bind(Context context, Object parsed, ApplicationInfo info) throws Exception {
            PlatformPermissions.load(context, definitions);
            int platformCount = definitions.size();
            // A permission tree reserves a namespace but defines no permission.
            // Do not replace a platform definition with one from the APK.
            List<?> declared = (List<?>) parsed.getClass().getField("permissions").get(parsed);
            for (Object entry : declared) {
                Class<?> type = entry.getClass();
                if (type.getField("tree").getBoolean(entry)) continue;
                PermissionInfo permission = (PermissionInfo) type.getField("info").get(entry);
                if (permission.name == null || permission.name.isEmpty()
                        || !info.packageName.equals(permission.packageName)
                        || definitions.putIfAbsent(permission.name, permission) != null) {
                    throw new IllegalStateException("invalid or conflicting permission " + permission.name);
                }
            }
            @SuppressWarnings("unchecked")
            List<String> requested = (List<String>) parsed.getClass()
                    .getField("requestedPermissions").get(parsed);
            for (String name : requested) {
                PermissionInfo definition = definitions.get(name);
                if (definition != null && definition.getProtection() == PermissionInfo.PROTECTION_NORMAL) {
                    granted.add(name);
                }
            }
            // ApplicationInfo is visible to the app and mutable. Retain only the
            // installed identity, as AppOps does.
            installedUid = info.uid;
            targetSdk = info.targetSdkVersion;
            packageName = info.packageName;
            System.out.println("DUCK_ART_INSTALL_PERMISSIONS uid=" + installedUid
                    + " platform=" + platformCount + " application=" + (definitions.size() - platformCount)
                    + " requested=" + requested.size()
                    + " granted=" + granted.size());
        }

        // PermissionService.generatePermissionInfo for a registered definition, flags zero.
        @SuppressWarnings("deprecation")
        private PermissionInfo permissionInfo(String name, String caller) {
            PermissionInfo definition = definitions.get(name);
            if (definition == null) return null;
            PermissionInfo result = new PermissionInfo(definition);
            result.flags |= PermissionInfo.FLAG_INSTALLED;
            result.metaData = null;
            if (packageName != null && packageName.equals(caller) && targetSdk < Build.VERSION_CODES.O
                    && result.getProtection() != PermissionInfo.PROTECTION_SIGNATURE) {
                result.protectionLevel = result.getProtection();
            }
            return result;
        }

        int checkUid(int uid, String name, int device) {
            return packageName != null && uid == installedUid && device == Context.DEVICE_ID_DEFAULT
                    && granted.contains(name) ? PackageManager.PERMISSION_GRANTED
                    : PackageManager.PERMISSION_DENIED;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            String name = method.getName();
            System.out.println("DUCK_ART_PERM_CALL=" + name + Arrays.toString(method.getParameterTypes()));
            switch (name) {
                case "getSplitPermissions":
                    return split;
                case "checkPermission":
                    if (packageName == null || !packageName.equals(args[0])
                            || !defaultDevice.equals(args[2]) || (int) args[3] != installedUid / 100000) {
                        return PackageManager.PERMISSION_DENIED;
                    }
                    return checkUid(installedUid, (String) args[1], Context.DEVICE_ID_DEFAULT);
                case "checkUidPermission":
                    return checkUid((int) args[0], (String) args[1], (int) args[2]);
                case "getPermissionInfo":
                    if ((int) args[2] != 0) return unsupportedServiceCall(method);
                    return permissionInfo((String) args[0], (String) args[1]);
                default:
                    return unsupportedServiceCall(method);
            }
        }
    }

    // Read-only AppOpsService subset for a newly installed package. No UID or
    // package overrides are present. The ROM owns operation IDs, switches and modes.
    private static final class InstalledAppOps implements InvocationHandler {
        private final int uid;
        private final String packageName;
        private final int count = (int) AppOpsManager.class.getMethod("getNumOps").invoke(null);
        private final Method restricted = AppOpsManager.class.getMethod("opRestrictsRead", int.class);
        private final Method opSwitch = AppOpsManager.class.getMethod("opToSwitch", int.class);
        private final Method defaultMode = AppOpsManager.class.getMethod("opToDefaultMode", int.class);

        InstalledAppOps(ApplicationInfo info) throws Exception {
            uid = info.uid;
            packageName = info.packageName;
        }

        private boolean owns(int id, String name) {
            return uid == id && packageName.equals(name);
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            int device = Context.DEVICE_ID_DEFAULT;
            System.out.println("DUCK_ART_APP_OPS_CALL=" + name);
            switch (name) {
                case "checkPackage":
                    return owns((int) args[0], (String) Objects.requireNonNull(args[1]))
                            ? AppOpsManager.MODE_ALLOWED : AppOpsManager.MODE_ERRORED;
                case "checkOperationForDevice":
                case "checkOperationRawForDevice":
                    device = (int) args[args.length - 1];
                    break;
                case "checkOperation":
                case "checkOperationRaw":
                    break;
                default:
                    return unsupportedServiceCall(method);
            }
            int op = (int) args[0];
            if (op < 0 || op >= count) throw new IllegalArgumentException("Bad operation #" + op);
            // This installation has no privileged AppOps management grants.
            if ((boolean) restricted.invoke(null, op)) {
                throw new SecurityException("restricted AppOps query " + op);
            }
            if (device != Context.DEVICE_ID_DEFAULT) return AppOpsManager.MODE_IGNORED;
            if (owns((int) args[1], (String) args[2])) op = (int) opSwitch.invoke(null, op);
            return defaultMode.invoke(null, op);
        }
    }

    private static List<Object> readSplitPermissions() throws Exception {
        File directory = new File("/system/etc/permissions");
        File platform = new File(directory, "platform.xml");
        if (!platform.isFile()) {
            throw new IllegalStateException("missing Android permission policy " + platform);
        }
        File[] files = directory.listFiles((dir, name) -> name.endsWith(".xml"));
        if (files == null) {
            throw new IllegalStateException("cannot list Android permission policy " + directory);
        }
        Arrays.sort(files);
        Constructor<?> constructor = Class.forName(
                "android.content.pm.permission.SplitPermissionInfoParcelable")
                .getConstructor(String.class, List.class, int.class);
        List<Object> permissions = new ArrayList<>();
        for (File file : files) {
            try (FileInputStream stream = new FileInputStream(file)) {
                XmlPullParser parser = Xml.newPullParser();
                parser.setInput(stream, "UTF-8");
                String split = null;
                List<String> targets = new ArrayList<>();
                int targetSdk = Build.VERSION_CODES.CUR_DEVELOPMENT + 1;
                for (int event = parser.next(); event != XmlPullParser.END_DOCUMENT;
                        event = parser.next()) {
                    if (event == XmlPullParser.START_TAG
                            && parser.getName().equals("split-permission")) {
                        split = parser.getAttributeValue(null, "name");
                        String sdk = parser.getAttributeValue(null, "targetSdk");
                        targetSdk = sdk == null ? Build.VERSION_CODES.CUR_DEVELOPMENT + 1
                                : Integer.parseInt(sdk);
                        targets = new ArrayList<>();
                    } else if (event == XmlPullParser.START_TAG && split != null
                            && parser.getName().equals("new-permission")) {
                        String permission = parser.getAttributeValue(null, "name");
                        if (permission == null) {
                            throw new IllegalStateException("missing split permission name in " + file);
                        }
                        targets.add(permission);
                    } else if (event == XmlPullParser.END_TAG
                            && parser.getName().equals("split-permission")) {
                        if (split == null) {
                            throw new IllegalStateException("missing split permission name in " + file);
                        }
                        if (!targets.isEmpty()) {
                            permissions.add(constructor.newInstance(split, targets, targetSdk));
                        }
                        split = null;
                    }
                }
            }
        }
        System.out.println("DUCK_ART_SPLIT_PERMISSIONS_OK count=" + permissions.size()
                + " source=" + directory);
        return permissions;
    }

    private static Object unsupportedServiceCall(Method method) {
        throw new UnsupportedOperationException("service method is unavailable: "
                + method.getDeclaringClass().getName() + "." + method.getName()
                + Arrays.toString(method.getParameterTypes()));
    }

    // The framework cache and the local context manager share the same service objects.
    @SuppressWarnings("unchecked")
    private static Map<String, IBinder> serviceCache() throws Exception {
        Field cache = Class.forName("android.os.ServiceManager").getDeclaredField("sCache");
        cache.setAccessible(true);
        return (Map<String, IBinder>) cache.get(null);
    }

    private static void installServiceCache(String name, IBinder binder) throws Exception {
        serviceCache().put(name, binder);
        System.out.println("DUCK_ART_SERVICE_CACHED " + name + " -> " + binder);
    }

    // The process hosts the service manager: handle 0 is answered by a local object
    // that serves the services in the framework's cache, and a looper thread runs
    // the transactions that arrive for it.
    private static void installServiceManager() throws Exception {
        ServiceManagerBinder manager = new ServiceManagerBinder(serviceCache());
        if (!nativeBecomeContextManager(manager)) {
            throw new IllegalStateException("cannot become the binder context manager");
        }
        Method join = Class.forName("com.android.internal.os.BinderInternal").getDeclaredMethod("joinThreadPool");
        join.setAccessible(true);
        Thread looper = new Thread(() -> {
            try {
                join.invoke(null);
            } catch (Exception failure) {
                System.out.println("DUCK_ART_BINDER_LOOPER_FAILED " + failure);
            }
        }, "binder-looper");
        looper.setDaemon(true);
        looper.start();
        System.out.println("DUCK_ART_CONTEXT_MANAGER_OK");
    }

    private static native boolean nativeBecomeContextManager(Binder contextObject);

    // The object that answers handle 0, as the service manager of a device does.
    private static final class ServiceManagerBinder extends LocalServiceBinder {
        private final Map<String, IBinder> services;

        ServiceManagerBinder(Map<String, IBinder> services) {
            this.services = services;
        }

        @Override
        protected boolean dispatchTransaction(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            switch (code) {
                case 1: // IServiceManager.getService
                case 2: // IServiceManager.checkService
                {
                    data.enforceInterface("android.os.IServiceManager");
                    String name = data.readString();
                    ServiceCall call = new ServiceCall(code == 1
                            ? "android.os.IServiceManager.getService" : "android.os.IServiceManager.checkService");
                    call.args(name);
                    try {
                        IBinder service = services.get(name);
                        System.out.println("DUCK_ART_SERVICE_MANAGER_LOOKUP " + name + " -> " + service);
                        reply.writeNoException();
                        reply.writeStrongBinder(service);
                        call.returned(service);
                        return true;
                    } catch (Throwable failure) {
                        call.failed(failure);
                        throw failure;
                    }
                }
                case 3: // IServiceManager.addService(String, IBinder, boolean, int)
                {
                    data.enforceInterface("android.os.IServiceManager");
                    String name = data.readString();
                    IBinder service = data.readStrongBinder();
                    data.readBoolean();
                    data.readInt();
                    services.put(name, service);
                    reply.writeNoException();
                    return true;
                }
                case 4: // IServiceManager.listServices(int)
                {
                    data.enforceInterface("android.os.IServiceManager");
                    data.readInt();
                    reply.writeNoException();
                    reply.writeStringArray(services.keySet().toArray(new String[0]));
                    return true;
                }
                default:
                    return super.dispatchTransaction(code, data, reply, flags);
            }
        }
    }

    // A framework service as a local object: the binder carries the interface, so
    // Stub.asInterface() hands out the proxy instead of a driver-backed one.
    private static Object installLocalService(String name, String descriptor, Class<?> serviceClass,
            InvocationHandler handler) throws Exception {
        final Binder binder = new Binder();
        Object service = Proxy.newProxyInstance(HostAppProcess.class.getClassLoader(),
                new Class<?>[] { serviceClass }, (proxy, method, arguments) -> {
                    ServiceCall call = new ServiceCall(descriptor + "." + method.getName());
                    call.args(arguments);
                    try {
                        Object result;
                        if (method.getName().equals("queryLocalInterface")) result = proxy;
                        else if (method.getName().equals("asBinder")) result = binder;
                        else result = handler.invoke(proxy, method, arguments);
                        call.returned(result);
                        return result;
                    } catch (Throwable failure) {
                        call.failed(failure);
                        throw failure;
                    }
                });
        binder.attachInterface((IInterface) service, descriptor);
        installServiceCache(name, binder);
        return service;
    }

    // platform_compat (Context.PLATFORM_COMPAT_SERVICE) as a local object. The parser only
    // asks whether a deferred parse error applies to the app, and the framework's own rule
    // for that question without a platform compat service is
    // ParseInput.DeferredError.getTargetSdkForChange: the error is enforced when the app's
    // targetSdk is above the gate of its change.
    private static void installPlatformCompat() throws Exception {
        final Method gateForChange = Class
                .forName("android.content.pm.parsing.result.ParseInput$DeferredError")
                .getDeclaredMethod("getTargetSdkForChange", long.class);
        gateForChange.setAccessible(true);
        installLocalService("platform_compat", "com.android.internal.compat.IPlatformCompat",
                Class.forName("com.android.internal.compat.IPlatformCompat"),
                (proxy, method, arguments) -> {
                    if (method.getName().equals("isChangeEnabled") && arguments != null
                            && arguments.length == 2 && arguments[1] instanceof ApplicationInfo) {
                        long changeId = (Long) arguments[0];
                        ApplicationInfo appInfo = (ApplicationInfo) arguments[1];
                        int gate = (Integer) gateForChange.invoke(null, changeId);
                        boolean enabled = gate != -1 && appInfo.targetSdkVersion > gate;
                        System.out.println("DUCK_ART_COMPAT_CALL=isChangeEnabled changeId=" + changeId
                                + " package=" + appInfo.packageName + " targetSdk="
                                + appInfo.targetSdkVersion + " gateSdk=" + gate + " enabled=" + enabled);
                        return enabled;
                    }
                    System.out.println("DUCK_ART_COMPAT_CALL=" + method.getName()
                            + Arrays.toString(method.getParameterTypes()));
                    return unsupportedServiceCall(method);
                });
    }

    // This runtime only provides Unix-domain sockets. Query both guest IP
    // families before reporting an empty network set. A new transport or a
    // probe failure needs explicit handling, never an assumed offline result.
    private static final class InstalledConnectivity implements InvocationHandler {
        private final InstalledPermissions app;
        private boolean checked;

        InstalledConnectivity(InstalledPermissions app) {
            this.app = app;
        }

        private static void requireUnavailable(int family) {
            java.io.FileDescriptor fd;
            try {
                fd = Os.socket(family, OsConstants.SOCK_DGRAM, 0);
            } catch (ErrnoException failure) {
                if (failure.errno == OsConstants.EAFNOSUPPORT || failure.errno == OsConstants.ENOSYS) {
                    System.out.println("DUCK_ART_IP_FAMILY_UNAVAILABLE family=" + family
                            + " errno=" + failure.errno);
                    return;
                }
                throw new IllegalStateException("guest IP socket probe failed", failure);
            }
            try {
                Os.close(fd);
            } catch (ErrnoException failure) {
                throw new IllegalStateException("closing guest IP socket failed", failure);
            }
            throw new UnsupportedOperationException("IP sockets require a network backend");
        }

        private synchronized void checkTransport() {
            if (checked) return;
            requireUnavailable(OsConstants.AF_INET);
            requireUnavailable(OsConstants.AF_INET6);
            checked = true;
        }

        @Override public Object invoke(Object proxy, Method method, Object[] args) {
            switch (method.getName()) {
                case "getActiveNetwork":
                case "getActiveNetworkInfo":
                case "getAllNetworks":
                case "getLinkProperties":
                case "getNetworkCapabilities":
                    if (app.checkUid(Process.myUid(), android.Manifest.permission.ACCESS_NETWORK_STATE,
                            Context.DEVICE_ID_DEFAULT) != PackageManager.PERMISSION_GRANTED) {
                        throw new SecurityException("ACCESS_NETWORK_STATE required");
                    }
                    if (method.getName().equals("getNetworkCapabilities")
                            && !app.packageName.equals(args[1])) {
                        throw new SecurityException("network query outside the installed package");
                    }
                    checkTransport();
                    return method.getName().equals("getAllNetworks") ? new android.net.Network[0] : null;
                default:
                    return unsupportedServiceCall(method);
            }
        }
    }

    // One running process is visible to this UID. No activity was launched
    // and no previous process history or first-frame event is available.
    private static final class CurrentStart {
        private volatile long bindNs;
        private volatile long onCreateNs;

        Object query(Method method, Object[] args, InstalledPermissions app) throws Exception {
            String pkg = (String) args[0];
            if ((int) args[2] != 0 || app.installedUid != Process.myUid()
                    || (pkg != null && !pkg.isEmpty() && !pkg.equals(app.packageName))) {
                throw new SecurityException("start history is limited to the current installation");
            }
            if ((int) args[1] < 0) throw new IllegalArgumentException("negative start history limit");
            Class<ApplicationStartInfo> type = ApplicationStartInfo.class;
            ApplicationStartInfo start = type.getConstructor().newInstance();
            type.getMethod("setPid", int.class).invoke(start, Process.myPid());
            type.getMethod("setRealUid", int.class).invoke(start, Process.myUid());
            type.getMethod("setPackageUid", int.class).invoke(start, app.installedUid);
            type.getMethod("setDefiningUid", int.class).invoke(start, app.installedUid);
            type.getMethod("setPackageName", String.class).invoke(start, app.packageName);
            type.getMethod("setProcessName", String.class).invoke(start, Process.myProcessName());
            type.getMethod("setReason", int.class).invoke(start, ApplicationStartInfo.START_REASON_OTHER);
            type.getMethod("setStartupState", int.class).invoke(start, ApplicationStartInfo.STARTUP_STATE_STARTED);
            type.getMethod("setStartType", int.class).invoke(start, ApplicationStartInfo.START_TYPE_COLD);
            Method add = type.getMethod("addStartupTimestamp", int.class, long.class);
            add.invoke(start, ApplicationStartInfo.START_TIMESTAMP_LAUNCH,
                    TimeUnit.MILLISECONDS.toNanos(Process.getStartRequestedElapsedRealtime()));
            add.invoke(start, ApplicationStartInfo.START_TIMESTAMP_BIND_APPLICATION, bindNs);
            long create = onCreateNs;
            if (create != 0) add.invoke(start, ApplicationStartInfo.START_TIMESTAMP_APPLICATION_ONCREATE, create);
            return method.getReturnType().getConstructor(List.class)
                    .newInstance(java.util.Collections.singletonList(start));
        }
    }

    private static void installActivityManager(InstalledPermissions permissions, CurrentStart start)
            throws Exception {
        LocalBroadcasts broadcasts = new LocalBroadcasts(permissions);
        installLocalService("activity", "android.app.IActivityManager",
                Class.forName("android.app.IActivityManager"),
                (proxy, method, arguments) -> {
                    String name = method.getName();
                    if (name.equals("getHistoricalProcessStartReasons")) {
                        return start.query(method, arguments, permissions);
                    }
                    if (name.equals("registerReceiverWithFeature")) return broadcasts.register(arguments);
                    if (name.equals("unregisterReceiver")) {
                        broadcasts.unregister(arguments[0]);
                        return null;
                    }
                    if (name.equals("broadcastIntentWithFeature")) return broadcasts.send(arguments);
                    if (!name.equals("checkPermission") && !name.equals("checkPermissionForDevice")) {
                        return unsupportedServiceCall(method);
                    }
                    int device = name.equals("checkPermissionForDevice")
                            ? (int) arguments[3] : Context.DEVICE_ID_DEFAULT;
                    int result = permissions.checkUid((int) arguments[2], (String) arguments[0], device);
                    System.out.println("DUCK_ART_ACTIVITY_CALL=" + name
                            + " permission=" + arguments[0] + " -> " + result);
                    return result;
                });
    }

    // This process owns one installed application. Keep the registration alive
    // for the lifetime of its Binder and deliver through LoadedApk, which posts
    // the callback to the Handler chosen by the registering Context.
    private static final class LocalBroadcasts {
        private final InstalledPermissions app;
        private final Map<IBinder, List<IntentFilter>> filters = new java.util.IdentityHashMap<>();
        private Set<String> protectedActions;

        LocalBroadcasts(InstalledPermissions app) {
            this.app = app;
        }

        private synchronized boolean isProtected(String action) throws Exception {
            if (protectedActions == null) {
                android.content.res.AssetManager assets = Resources.getSystem().getAssets();
                int cookie = (int) assets.getClass().getMethod("findCookieForPath", String.class)
                        .invoke(assets, "/system/framework/framework-res.apk");
                if (cookie <= 0) throw new IllegalStateException("missing framework-res assets");
                Set<String> actions = new HashSet<>();
                try (android.content.res.XmlResourceParser xml =
                        assets.openXmlResourceParser(cookie, "AndroidManifest.xml")) {
                    for (int event = xml.next(); event != XmlPullParser.END_DOCUMENT; event = xml.next()) {
                        if (event != XmlPullParser.START_TAG || xml.getDepth() != 2
                                || !"protected-broadcast".equals(xml.getName())) continue;
                        String name = xml.getAttributeValue("http://schemas.android.com/apk/res/android", "name");
                        if (name == null || name.isEmpty()) {
                            throw new IllegalStateException("missing protected broadcast name");
                        }
                        actions.add(name);
                    }
                }
                if (actions.isEmpty()) throw new IllegalStateException("no protected broadcasts");
                protectedActions = actions;
            }
            return protectedActions.contains(action);
        }

        private static IBinder transport(Object receiver) {
            if (!(receiver instanceof Binder) || ((IInterface) receiver).asBinder() != receiver) {
                throw new UnsupportedOperationException("only local broadcast receivers are supported");
            }
            return (IBinder) receiver;
        }

        private void checkUser(int user) {
            if (user != 0 || app.installedUid != Process.myUid()) {
                throw new SecurityException("broadcast outside the installed user");
            }
        }

        Intent register(Object[] args) throws Exception {
            checkUser((int) args[7]);
            if (!app.packageName.equals(args[1])) throw new SecurityException("wrong receiver package");
            IntentFilter filter = new IntentFilter((IntentFilter) args[5]);
            int flags = (int) args[8];
            int exported = flags & (Context.RECEIVER_EXPORTED | Context.RECEIVER_NOT_EXPORTED);
            if (exported == (Context.RECEIVER_EXPORTED | Context.RECEIVER_NOT_EXPORTED)
                    || ((flags & Context.RECEIVER_VISIBLE_TO_INSTANT_APPS) != 0
                    && exported == Context.RECEIVER_NOT_EXPORTED)) {
                throw new IllegalArgumentException("conflicting receiver export flags");
            }
            if (args[6] != null || (flags & ~(Context.RECEIVER_EXPORTED
                    | Context.RECEIVER_NOT_EXPORTED | Context.RECEIVER_VISIBLE_TO_INSTANT_APPS)) != 0) {
                throw new UnsupportedOperationException("receiver permission or flags not supported");
            }
            // No sticky broadcasts are published in this runtime. A null receiver
            // is a query only and must never add a registration.
            if (args[4] == null) return null;
            if (app.targetSdk >= 34 && exported == 0) {
                for (int i = 0; i < filter.countActions(); i++) {
                    if (!isProtected(filter.getAction(i))) {
                        throw new SecurityException("RECEIVER_EXPORTED or RECEIVER_NOT_EXPORTED required");
                    }
                }
            }
            IBinder receiver = transport(args[4]);
            synchronized (filters) {
                List<IntentFilter> entries = filters.computeIfAbsent(receiver, k -> new ArrayList<>());
                for (IntentFilter existing : entries) {
                    if ((boolean) IntentFilter.class.getMethod("filterEquals", IntentFilter.class,
                            IntentFilter.class).invoke(null, existing, filter)) return null;
                }
                entries.add(filter);
            }
            return null;
        }

        void unregister(Object receiver) {
            IBinder binder = transport(receiver);
            synchronized (filters) {
                if (filters.remove(binder) == null) throw new IllegalArgumentException("unknown receiver");
            }
        }

        int send(Object[] args) throws Throwable {
            checkUser((int) args[15]);
            Intent intent = (Intent) args[2];
            if (args[4] != null || args[8] != null || args[9] != null || args[10] != null
                    || (int) args[11] != -1 || args[12] != null || (boolean) args[13]
                    || (boolean) args[14] || intent.getComponent() != null || intent.getSelector() != null
                    || (intent.getPackage() != null && !app.packageName.equals(intent.getPackage()))) {
                throw new UnsupportedOperationException("expected an ordinary process-local dynamic broadcast");
            }
            if (isProtected(intent.getAction())) {
                throw new SecurityException("application cannot send a protected broadcast");
            }
            List<IBinder> matches = new ArrayList<>();
            synchronized (filters) {
                for (Map.Entry<IBinder, List<IntentFilter>> entry : filters.entrySet()) {
                    for (IntentFilter filter : entry.getValue()) {
                        if (filter.match(intent.getAction(), (String) args[3], intent.getScheme(),
                                intent.getData(), intent.getCategories(), "DuckDroid") >= 0) {
                            matches.add(entry.getKey());
                            break;
                        }
                    }
                }
            }
            for (IBinder receiver : matches) {
                // The raw seven-argument Binder entry logs a framework error.
                // Match ActivityThread's local, unordered, assume-delivered path.
                Method deliver = receiver.getClass().getMethod("performReceive", Intent.class,
                        int.class, String.class, Bundle.class, boolean.class, boolean.class,
                        boolean.class, int.class, int.class, String.class);
                deliver.setAccessible(true);
                try {
                    deliver.invoke(receiver, new Intent(intent), args[5], args[6], args[7],
                            false, false, true, 0, -1, null);
                } catch (InvocationTargetException failure) {
                    throw failure.getCause();
                }
            }
            System.out.println("DUCK_ART_LOCAL_BROADCAST_DISPATCH receivers=" + matches.size());
            return 0; // ActivityManager.BROADCAST_SUCCESS counts submission, not callbacks.
        }
    }

    // There is no launcher in this process. Keep only dynamic records for
    // the bound package. Parcel copies isolate the service from caller edits.
    private static final class InstalledShortcuts implements InvocationHandler {
        private final InstalledPermissions app;
        private final Map<String, ShortcutInfo> dynamic = new java.util.LinkedHashMap<>();
        private final int dynamicFlag = ShortcutInfo.class.getField("FLAG_DYNAMIC").getInt(null);
        private final Method setFlags = ShortcutInfo.class.getMethod("replaceFlags", int.class);

        InstalledShortcuts(InstalledPermissions app) throws ReflectiveOperationException {
            this.app = app;
        }

        private static ShortcutInfo copy(ShortcutInfo value) {
            Parcel parcel = Parcel.obtain();
            try {
                value.writeToParcel(parcel, 0);
                parcel.setDataPosition(0);
                return ShortcutInfo.CREATOR.createFromParcel(parcel);
            } finally {
                parcel.recycle();
            }
        }

        private void checkOwner(Object pkg, Object user) {
            if (!app.packageName.equals(pkg) || (int) user != 0 || app.installedUid != Process.myUid()) {
                throw new SecurityException("shortcut outside the installed package");
            }
        }

        @Override public synchronized Object invoke(Object proxy, Method method, Object[] args)
                throws ReflectiveOperationException {
            switch (method.getName()) {
                case "setDynamicShortcuts":
                case "addDynamicShortcuts": {
                    checkOwner(args[0], args[2]);
                    List<?> values = (List<?>) args[1].getClass().getMethod("getList").invoke(args[1]);
                    Map<String, ShortcutInfo> batch = new java.util.LinkedHashMap<>();
                    for (Object value : values) {
                        ShortcutInfo item = copy((ShortcutInfo) value);
                        if (!app.packageName.equals(item.getPackage())
                                || !Process.myUserHandle().equals(item.getUserHandle())
                                || (item.getActivity() != null
                                && !app.packageName.equals(item.getActivity().getPackageName()))) {
                            throw new SecurityException("shortcut belongs to another installation");
                        }
                        if (item.getId().isEmpty() || android.text.TextUtils.isEmpty(item.getShortLabel())
                                || item.getIntent() == null || !item.isEnabled()) {
                            throw new IllegalArgumentException("invalid dynamic shortcut");
                        }
                        setFlags.invoke(item, dynamicFlag);
                        batch.put(item.getId(), item);
                    }
                    if (method.getName().equals("setDynamicShortcuts")) dynamic.clear();
                    dynamic.putAll(batch);
                    return true;
                }
                case "getShortcuts": {
                    checkOwner(args[0], args[2]);
                    if ((int) args[1] != android.content.pm.ShortcutManager.FLAG_MATCH_DYNAMIC) {
                        return unsupportedServiceCall(method);
                    }
                    List<ShortcutInfo> result = new ArrayList<>();
                    for (ShortcutInfo item : dynamic.values()) result.add(copy(item));
                    return method.getReturnType().getConstructor(List.class).newInstance(result);
                }
                case "removeDynamicShortcuts":
                    checkOwner(args[0], args[2]);
                    for (Object id : (List<?>) args[1]) dynamic.remove(id);
                    return null;
                case "removeAllDynamicShortcuts":
                    checkOwner(args[0], args[1]);
                    dynamic.clear();
                    return null;
                default:
                    return unsupportedServiceCall(method);
            }
        }
    }

    // Direct listeners belong to this process. No kernel wakeups, idle policy,
    // PendingIntent delivery or cross-process alarm-clock state are available.
    private static final class InstalledAlarms implements InvocationHandler {
        private final InstalledPermissions app;
        private final Class<?> completion;
        private final Method doAlarm;
        private final Map<Binder, Alarm> pending = new java.util.IdentityHashMap<>();
        private java.util.concurrent.ScheduledThreadPoolExecutor timer;

        InstalledAlarms(InstalledPermissions app) throws ReflectiveOperationException {
            this.app = app;
            completion = Class.forName("android.app.IAlarmCompleteListener");
            doAlarm = Class.forName("android.app.IAlarmListener").getMethod("doAlarm", completion);
        }

        private java.util.concurrent.ScheduledThreadPoolExecutor timer() {
            if (timer == null) {
                timer = new java.util.concurrent.ScheduledThreadPoolExecutor(1, runnable -> {
                    Thread thread = new Thread(runnable, "duck-alarm");
                    thread.setDaemon(true);
                    return thread;
                });
                timer.setRemoveOnCancelPolicy(true);
                timer.setKeepAliveTime(30, TimeUnit.SECONDS);
                timer.allowCoreThreadTimeOut(true);
            }
            return timer;
        }

        private final class Alarm implements Runnable {
            final Binder listener;
            java.util.concurrent.ScheduledFuture<?> future;

            Alarm(Binder listener) {
                this.listener = listener;
            }

            @Override public void run() {
                synchronized (InstalledAlarms.this) {
                    if (pending.get(listener) != this) return;
                    pending.remove(listener);
                }
                // Delivery is asynchronous even after doAlarm returns. Give each
                // dispatch its own completion so a late reply cannot clear a new alarm.
                Binder binder = new Binder();
                java.util.concurrent.ScheduledFuture<?> timeout = timer.schedule(
                        () -> System.err.println("DUCK_ART_ALARM_COMPLETION_TIMEOUT"),
                        5, TimeUnit.SECONDS);
                try {
                    IInterface callback = (IInterface) Proxy.newProxyInstance(
                            HostAppProcess.class.getClassLoader(), new Class<?>[] { completion },
                            (proxy, method, args) -> {
                                if (method.getName().equals("asBinder")) return binder;
                                if (!method.getName().equals("alarmComplete")) {
                                    return unsupportedServiceCall(method);
                                }
                                if (args[0] != listener) throw new SecurityException("wrong alarm listener");
                                if (timeout.cancel(false)) System.out.println("DUCK_ART_ALARM_COMPLETE");
                                return null;
                            });
                    binder.attachInterface(callback, completion.getName());
                    doAlarm.invoke(listener, callback);
                } catch (ReflectiveOperationException | RuntimeException failure) {
                    timeout.cancel(false);
                    System.err.println("DUCK_ART_ALARM_DELIVERY_FAILED");
                    failure.printStackTrace(System.err);
                }
            }
        }

        private void checkPackage(Object name) {
            if (!app.packageName.equals(name)) throw new SecurityException("alarm for another package");
        }

        @Override public synchronized Object invoke(Object proxy, Method method, Object[] args) {
            if (app.installedUid != Process.myUid() || app.packageName == null) {
                throw new SecurityException("alarm outside the installed user");
            }
            switch (method.getName()) {
                case "set": {
                    checkPackage(args[0]);
                    int type = (int) args[1];
                    if (type < android.app.AlarmManager.RTC_WAKEUP
                            || type > android.app.AlarmManager.ELAPSED_REALTIME) {
                        throw new IllegalArgumentException("invalid alarm type " + type);
                    }
                    if ((long) args[4] != 0 && args[7] != null) {
                        throw new IllegalArgumentException("repeating alarm listener");
                    }
                    if ((type != android.app.AlarmManager.ELAPSED_REALTIME && type != android.app.AlarmManager.RTC)
                            || (int) args[5] != 0 || args[6] != null || !(args[7] instanceof Binder)
                            || args[9] != null || args[10] != null) return unsupportedServiceCall(method);
                    Binder listener = (Binder) args[7];
                    if (((IInterface) listener).asBinder() != listener) return unsupportedServiceCall(method);
                    if (pending.size() >= 500) throw new IllegalStateException("alarm limit reached");
                    // Use the earliest time in the window and Android 15's default
                    // minimum futurity for application UIDs. RTC is sampled at set time.
                    long now = type == android.app.AlarmManager.RTC
                            ? System.currentTimeMillis() : SystemClock.elapsedRealtime();
                    long delay = Math.max(5000L, Math.max(0L, (long) args[2]) - now);
                    Alarm alarm = new Alarm(listener);
                    alarm.future = timer().schedule(alarm, delay, TimeUnit.MILLISECONDS);
                    Alarm previous = pending.put(listener, alarm);
                    if (previous != null) previous.future.cancel(false);
                    return null;
                }
                case "remove": {
                    if (args[0] != null || !(args[1] instanceof Binder)) return unsupportedServiceCall(method);
                    Alarm alarm = pending.remove(args[1]);
                    if (alarm != null) alarm.future.cancel(false);
                    return null;
                }
                case "removeAll":
                    checkPackage(args[0]);
                    for (Alarm alarm : pending.values()) alarm.future.cancel(false);
                    pending.clear();
                    return null;
                case "getNextAlarmClock":
                    if ((int) args[0] != 0) throw new SecurityException("alarm for another user");
                    // Only setAlarmClock registers an AlarmClockInfo. Direct listeners never do.
                    return null;
                case "getNextWakeFromIdleTime":
                    // No supported registration carries FLAG_WAKE_FROM_IDLE.
                    return Long.MAX_VALUE;
                default:
                    return unsupportedServiceCall(method);
            }
        }
    }

    private static void installContentService() throws Exception {
        String descriptor = "android.content.IContentService";
        Method onChangeEtc = Class.forName("android.database.IContentObserver").getMethod(
                "onChangeEtc", boolean.class, Uri[].class, int.class, int.class);
        installLocalService("content", descriptor, Class.forName(descriptor),
                new LocalContentService(onChangeEtc));
        System.out.println("DUCK_ART_CONTENT_PROFILE=process_local user=0"
                + " providerAccessChecks=unavailable backgroundDelay=unavailable sync=unavailable");
    }

    // ContentResolver passes ContentObserver.Transport, a local IContentObserver.Stub.
    // Calling its AIDL method preserves the framework's Handler and target SDK dispatch.
    private static final class LocalContentService implements InvocationHandler {
        private final Method onChangeEtc;
        private final List<Registration> registrations = new ArrayList<>();

        LocalContentService(Method onChangeEtc) {
            this.onChangeEtc = onChangeEtc;
        }

        private static final class Registration {
            final Binder observer;
            final String authority;
            final List<String> path;
            final boolean descendants;

            Registration(Binder observer, Uri uri, boolean descendants) {
                this.observer = observer;
                this.authority = uri.getAuthority();
                this.path = uri.getPathSegments();
                this.descendants = descendants;
            }

            boolean matches(Uri change, int flags) {
                if (!authority.equals(change.getAuthority())) return false;
                List<String> changed = change.getPathSegments();
                int common = Math.min(path.size(), changed.size());
                for (int i = 0; i < common; i++) {
                    if (!path.get(i).equals(changed.get(i))) return false;
                }
                // ContentService.ObserverNode visits the entire subtree below a changed URI.
                // Only registrations strictly above it require notifyForDescendants.
                if (path.size() < changed.size()) return descendants;
                return !descendants || (flags & ContentResolver.NOTIFY_SKIP_NOTIFY_FOR_DESCENDANTS) == 0;
            }
        }

        private static Binder transport(Object observer) {
            if (observer == null) throw new IllegalArgumentException("missing content observer");
            if (!(observer instanceof Binder) || ((IInterface) observer).asBinder() != observer) {
                throw new UnsupportedOperationException("only local content observers are supported");
            }
            return (Binder) observer;
        }

        private static void checkUser(int user) {
            if (user != 0) throw new SecurityException("content observers require user 0");
        }

        private static void checkUri(Uri uri) {
            if (uri == null || !ContentResolver.SCHEME_CONTENT.equals(uri.getScheme())
                    || uri.getAuthority() == null || uri.getAuthority().isEmpty()) {
                throw new IllegalArgumentException("expected a content URI with an authority");
            }
            // ContentResolver separates the user ID before calling IContentService.
            if (uri.getAuthority().indexOf('@') >= 0) {
                throw new SecurityException("unexpected user in content authority");
            }
        }

        @Override public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            switch (method.getName()) {
                case "registerContentObserver": {
                    Uri uri = (Uri) args[0];
                    checkUser((int) args[3]);
                    checkUri(uri);
                    Registration entry = new Registration(transport(args[2]), uri, (boolean) args[1]);
                    synchronized (registrations) {
                        registrations.add(entry);
                    }
                    return null;
                }
                case "unregisterContentObserver": {
                    Binder observer = transport(args[0]);
                    synchronized (registrations) {
                        registrations.removeIf(entry -> entry.observer == observer);
                    }
                    return null;
                }
                case "notifyChange":
                    notifyObservers((Uri[]) args[0], args[1] == null ? null : transport(args[1]),
                            (boolean) args[2], (int) args[3], (int) args[4]);
                    return null;
                default:
                    return unsupportedServiceCall(method);
            }
        }

        private void notifyObservers(Uri[] uris, Binder sender, boolean deliverSelf, int flags,
                int user) throws Throwable {
            checkUser(user);
            if (uris == null) throw new IllegalArgumentException("missing content URIs");
            for (Uri uri : uris) checkUri(uri);
            if ((flags & ContentResolver.NOTIFY_SYNC_TO_NETWORK) != 0) {
                System.err.println("DUCK_ART_CONTENT_SYNC_UNAVAILABLE localDispatch=true");
            }
            // As in ObserverCollector, batch once per transport and retain each matching URI.
            Map<Binder, List<Uri>> batches = new java.util.IdentityHashMap<>();
            synchronized (registrations) {
                for (Uri uri : uris) {
                    for (Registration entry : registrations) {
                        if (entry.observer == sender && !deliverSelf) continue;
                        if (entry.matches(uri, flags)) {
                            batches.computeIfAbsent(entry.observer, key -> new ArrayList<>()).add(uri);
                        }
                    }
                }
            }
            // A synchronous callback can unregister itself or notify again.
            for (Map.Entry<Binder, List<Uri>> batch : batches.entrySet()) {
                Binder observer = batch.getKey();
                try {
                    onChangeEtc.invoke(observer, observer == sender, batch.getValue().toArray(new Uri[0]),
                            flags, user);
                } catch (InvocationTargetException e) {
                    if (!(e.getCause() instanceof RemoteException)) throw e.getCause();
                    System.err.println("DUCK_ART_CONTENT_CALLBACK_FAILED RemoteException");
                }
            }
        }
    }

    // display (Context.DISPLAY_SERVICE) as a local object. This world has no display
    // device, so the service reports no display and the framework falls back to its
    // default metrics.
    private static void installDisplayManager() throws Exception {
        System.out.println("DUCK_ART_DISPLAY_PROFILE=headless preferredColorSpace=SRGB overlays=unavailable");
        installLocalService("display", "android.hardware.display.IDisplayManager",
                Class.forName("android.hardware.display.IDisplayManager"),
                (proxy, method, arguments) -> {
                    String name = method.getName();
                    Object result;
                    if (name.equals("getPreferredWideGamutColorSpaceId")) {
                        result = ColorSpace.get(ColorSpace.Named.SRGB).getId();
                    } else if (name.equals("getDisplayInfo") || name.equals("getOverlaySupport")) {
                        result = null;
                    } else if (name.equals("getDisplayIds")) {
                        result = new int[0];
                    } else {
                        result = unsupportedServiceCall(method);
                    }
                    System.out.println("DUCK_ART_DISPLAY_CALL=" + name
                            + Arrays.toString(method.getParameterTypes()) + " -> "
                            + (result instanceof int[] ? Arrays.toString((int[]) result) : result));
                    return result;
                });
    }

    // The same Binder endpoint backs both ActivityThread's cache and service
    // lookup. The ROM owns the Proxy and both sides use its AIDL wire format.
    private static PackageManagerBinder installPackageManager(Class<?> threadClass, Object parsed, ApplicationInfo info,
            InstalledPermissions permissions) throws Exception {
        PackageManagerBinder binder = new PackageManagerBinder(parsed, info, permissions);
        Class<?> stub = Class.forName("android.content.pm.IPackageManager$Stub");
        Method asInterface = stub.getDeclaredMethod("asInterface", IBinder.class);
        Object service = asInterface.invoke(null, binder);
        String expected = "android.content.pm.IPackageManager$Stub$Proxy";
        if (!service.getClass().getName().equals(expected)) {
            throw new IllegalStateException("unexpected package service " + service.getClass());
        }
        installServiceCache("package", binder);
        setField(threadClass, null, "sPackageManager", service);
        System.out.println("DUCK_ART_PACKAGE_SERVICE_OK class=" + service.getClass().getName());
        return binder;
    }
}
