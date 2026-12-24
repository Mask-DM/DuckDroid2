// SPDX-License-Identifier: GPL-2.0-only
package org.duckdroid.art;

import android.app.AppComponentFactory;
import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.StrictMode;

import java.util.Objects;

/** Android 15 probe for an ordinary, non-system APK without per-process overrides. */
public final class BindingDefaultsFactory extends AppComponentFactory {
    private ApplicationInfo loaderInfo;
    private Application application;

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader loader, ApplicationInfo info) {
        loaderInfo = info;
        return super.instantiateClassLoader(loader, info);
    }

    @Override
    public Application instantiateApplication(ClassLoader loader, String name)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        String declared = loaderInfo.name;
        String expected = declared == null ? Application.class.getName() : declared;
        boolean metadata = Objects.equals(loaderInfo.className, declared);
        boolean selected = expected.equals(name);
        System.out.println("DUCK_BIND_FACTORY declared=" + declared + " className="
                + loaderInfo.className + " selected=" + name);
        checkDefaults(loaderInfo, "factory");
        if (!metadata || !selected) throw new AssertionError("Application name selection");
        if (application != null) throw new AssertionError("Repeated Application creation");
        // A factory may choose a concrete subclass of the manifest type.
        String concrete = Declared.class.getName().equals(name) ? Lifecycle.class.getName() : name;
        application = super.instantiateApplication(loader, concrete);
        if (application.getBaseContext() != null) throw new AssertionError("Already attached in factory");
        return application;
    }

    public static String stage(Context context, Application app, Lifecycle lifecycle,
            AppComponentFactory factory, BindingDefaultsFactory selected) {
        if (factory != selected || selected.application != app || app != lifecycle) {
            throw new AssertionError("Factory or Application identity mismatch");
        }
        // LoadedApk creates a second ContextImpl for Application.attach.
        Context base = app.getBaseContext();
        if (base == null || context == base || context == app
                || context.getApplicationContext() != app || base.getApplicationContext() != app
                || app.getApplicationContext() != app || context.getClassLoader() != app.getClassLoader()) {
            throw new AssertionError("Package and Application contexts disagree");
        }
        return lifecycle.stage;
    }

    public BindingDefaultsFactory selected(Declared app) {
        if (app != application || app.getApplicationContext() != app) {
            throw new AssertionError("Expected the factory's attached Application");
        }
        return this;
    }

    private static void checkDefaults(ApplicationInfo info, String stage) {
        StrictMode.ThreadPolicy.Builder thread = new StrictMode.ThreadPolicy.Builder();
        StrictMode.VmPolicy.Builder vm = new StrictMode.VmPolicy.Builder();
        if (info.targetSdkVersion >= 11) thread.detectNetwork().penaltyDeathOnNetwork();
        if (info.targetSdkVersion >= 24) vm.detectFileUriExposure().penaltyDeathOnFileUriExposure();
        // Compare this platform's own policy renderings without network or file URI traffic.
        boolean threadMatches = thread.build().toString().equals(StrictMode.getThreadPolicy().toString());
        boolean vmMatches = vm.build().toString().equals(StrictMode.getVmPolicy().toString());
        System.out.println("DUCK_BIND_POLICY stage=" + stage + " target=" + info.targetSdkVersion
                + " thread=" + threadMatches + " vm=" + vmMatches);
        if (!threadMatches || !vmMatches) throw new AssertionError("StrictMode defaults at " + stage);
    }

    public static class Declared extends Application {}

    public static final class Lifecycle extends Declared {
        private String stage;

        @Override
        protected void attachBaseContext(Context base) {
            if (stage != null || base.getApplicationContext() != null) {
                throw new AssertionError("Unexpected state before attach");
            }
            super.attachBaseContext(base);
            checkDefaults(getApplicationInfo(), "attach");
            stage = "attach";
        }

        @Override
        public void onCreate() {
            if (!"attach".equals(stage)) throw new AssertionError("Unexpected onCreate order");
            super.onCreate();
            checkDefaults(getApplicationInfo(), "create");
            StrictMode.ThreadPolicy saved = StrictMode.getThreadPolicy();
            StrictMode.ThreadPolicy custom = new StrictMode.ThreadPolicy.Builder(saved)
                    .detectCustomSlowCalls().penaltyLog().build();
            try {
                StrictMode.setThreadPolicy(custom);
                ApplicationInfo installed = getPackageManager().getApplicationInfo(getPackageName(), 0);
                if (!custom.toString().equals(StrictMode.getThreadPolicy().toString())) {
                    throw new AssertionError("PackageManager changed the caller's thread policy");
                }
                if (!Objects.equals(getApplicationInfo().className, installed.className)
                        || !(Lifecycle.class.getName().equals(installed.className)
                                || Declared.class.getName().equals(installed.className))) {
                    throw new AssertionError("PackageManager lost the declared class");
                }
            } catch (PackageManager.NameNotFoundException error) {
                throw new AssertionError(error);
            } finally {
                StrictMode.setThreadPolicy(saved);
            }
            stage = "create";
            System.out.println("DUCK_BIND_LIFECYCLE_OK");
        }
    }
}
