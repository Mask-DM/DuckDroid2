# Android ART worker

> **The native guest targets Android 15 ARM64 (API 35).** Build DuckDroid2
> against the AOSP 15 source tree. The bionic subset alone cannot launch ART.
> For standalone DEX on x86_64 Linux, see the [optional ART launcher](#try-x86_64-art-for-standalone-dex).
> The ARM64 ART commands require matching AOSP user-space libraries, ART,
> boot JARs and framework resources. A full ROM image is unnecessary.
> The signed Probe APK exercises installed Application startup on an Android 15 ARM64 system image.
> This check covers a headless process with the services described below.
>
> `AOSP15_ROOT` names the source tree. `AOSP_ROOT` below names a staged guest
> filesystem populated from the build outputs. Keep these directories separate.

By default, `ArtWorker` runs against one test DEX, JAR, or APK in an existing Android
API 26+ ARM64 environment. The standalone worker uses one `DexClassLoader`
by default. The optional `--context-dex PATH` adds a sibling loader.
Use `--runtime-loaders` to discover standard DEX loaders from returned
objects in the standalone worker or in installed Application mode.
The [installed APK mode](#run-an-installed-apks-application-on-the-host)
uses the application's class loader and provides its Context. Class metadata lookup covers the selected input and Android's
boot class loader so application classes retain their framework superclasses.
The worker invokes public constructors and methods and reads public fields
using normal Java reflection access. Class and member lookup leave class initialization to the
first read or invocation. JNI metadata queries also cover declarations that
cannot be invoked or read through the protocol below.

## Start an ARM64 executable on the host

Run `dalvikvm64` inside a DuckDroid2 user-mode instance. Prepare a directory
with the ARM64 user-space files from one Android 15 build, including the ART,
Runtime, I18N, Statsd and TZData APEX trees, their system dependencies, and the
boot class path. Preserve guest symlinks inside the mounted tree. Generate or
supply the Android linker configuration for `/apex/com.android.art/bin` and
pass its host filename using `--linker-config`. Library resolution uses the
selected section's guest search paths and links.

If guest code starts a real Android shell, also provide `sh`, `toybox`, and
`toolbox` from the same AOSP build, preserving its symlinks for
command aliases. The linker
configuration supplied to the runtime must cover both the ART executable's
section and the global section used by system executables. Prepare these files or filesystem layers manually.
Guest `execve` preserves `argv[0]` while resolving the executable path.
See the [process and signal handlers](../../src/runtime/svc/handlers/thread_handlers.cpp).

```sh
art=/apex/com.android.art
build/duckemu_worker --exec "$art/bin/dalvikvm64" \
  --filesystem-root "$AOSP_ROOT" --filesystem-write-root "$ART_STATE" \
  --linker-config "$AOSP_ROOT/linkerconfig/com.android.art/ld.config.txt" \
  --property-file "$AOSP_ROOT/system/build.prop" --trace "$TRACE_FILE" \
  --exec-env "BOOTCLASSPATH=$BOOTCLASSPATH" \
  --exec-env "ANDROID_ROOT=/system" --exec-env "ANDROID_ART_ROOT=$art" \
  --exec-env "ANDROID_DATA=/data" --exec-env "ANDROID_I18N_ROOT=/apex/com.android.i18n" \
  --exec-env "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata" \
  -- -Xint -Xms4m -Xmx64m -Xtarget-sdk-version:35 \
  -XX:ParallelGCThreads=1 -XX:ConcGCThreads=1 \
  -Xnoimage-dex2oat "-Xbootclasspath:$BOOTCLASSPATH" \
  -Ximage:/system/framework/boot.art -cp /data/local/tmp/classes.dex Main
```

Use `-- -help` for a quick ELF startup check. The DEX and its class name
above are examples. To load an APK, add `--apk-install /work/install/install.json`
and pass that record's `source_dir` to the Java entry point. The worker mounts
the staged code and writable app data. Omit `--filesystem-write-root` to use
the data root from the record. A `DexClassLoader` can resolve classes from the
original APK in the same ART process, and the Java entry point controls which
application code runs.

When all lower filesystem roots, including the DEX inputs, remain unchanged
until shutdown, add `--mmap-immutable-roots` to `build/duckemu_worker --exec`
before the `--` separator. The worker maps eligible files privately so that
unused pages of system JARs and data files need no anonymous copy. Keep
the writable state separate. Do not truncate or modify these inputs while
they are mapped. Truncation can cause a host `SIGBUS`. Leave this option off
for mutable inputs. It is independent of `--art-on-demand` in the parent.

`--store-commit-block N` (16 or 32) selects the ARM64 store commit block size
of the cores measured so far. 16, the default, keeps the first Q of an `STP Q`
whose second Q reaches a page that denies writes, as on a Cortex-A510
(`0xd46`); 32 discards both, as on a Cortex-A710 (`0xd47`). AdvSIMD
multi-structure stores (`ST1`-`ST4`) commit in blocks of the same size. The
signal, `si_addr`, `si_code` and the registers are identical; only the bytes
kept before the fault differ. The option applies to `--exec`, `--init-so`,
`--installed-art`, `--supervisor` and `--instance`. Child instances and nested
ART processes inherit the selected size. To migrate an older command that
used `--stp-q-pair-commit`, pass `--store-commit-block 32`. This also selects
32-byte blocks for multi-structure stores. Use matching Worker versions
when specifying `--instance-exec`.

`--exclusive-monitor a510|a710` selects the ARM64 local exclusive monitor
independently of `--store-commit-block`. With `a510` (the default), an
ordinary guest store to the same 64-byte block clears the reservation.
With `a710`, these stores leave the reservation in place. Child instances
and the ART child started by `--installed-art` inherit the selected policy.

`-Xmx64m` limits the guest Java heap. Native libraries, boot images and the
engine's memory also contribute to the host process RSS. For an owned JNI
fixture targeting Android 15, `-Xtarget-sdk-version:35` selects the platform's
API 35 native-library policy.

## Run the ART worker

Build `ArtWorker.java` and `Probe.java` separately with JDK 21, Android SDK
`android.jar`, and D8. Keep the resulting DEX files separate so that the
`Probe` class is defined by the worker's input loader.
On class initialization the probe writes `DUCK_ART_PROBE_STDOUT` directly
to file descriptor 1. Check that it appears once per initialized definition on stderr and that the
JNI exercise still gets its own reply.

```powershell
$api = Join-Path $env:ANDROID_HOME 'platforms/android-35/android.jar'
$d8 = Join-Path $env:ANDROID_HOME 'build-tools/35.0.0/lib/d8.jar'
$work = Join-Path $env:TEMP ('duckdroid-art-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$work/worker", "$work/probe", "$work/classes" | Out-Null
javac --release 8 -classpath $api -d "$work/classes" ArtWorker.java Probe.java
$workerClasses = @(Get-ChildItem "$work/classes/org/duckdroid/art" -Filter 'ArtWorker*.class' | ForEach-Object FullName)
java -cp $d8 com.android.tools.r8.D8 --min-api 26 --lib $api --output "$work/worker" @workerClasses
$probeClasses = @(Get-ChildItem "$work/classes/org/duckdroid/art" -Filter 'Probe*.class' | ForEach-Object FullName)
java -cp $d8 com.android.tools.r8.D8 --min-api 26 --lib $api --output "$work/probe" @probeClasses
```

After copying the two files into a dedicated test directory on the device,
start the process with the worker DEX in `CLASSPATH` and the probe DEX as
the only argument.

```sh
CLASSPATH=/data/local/tmp/duck-art/worker.dex app_process /system/bin org.duckdroid.art.ArtWorker /data/local/tmp/duck-art/probe.dex
```

From DuckDroid2, pass the command as an argument vector to `jni::startArtProcess`
and attach the returned backend with `RuntimeInstance::installManagedCode`
before loading a library. JNI `FindClass` and `GetStaticMethodID` can then
resolve classes and static methods from that DEX. The ARM64 SO runs in the
DuckDroid2 instance, and the worker executes the Java method in ART.

## Try x86_64 ART for standalone DEX

On x86_64 Linux, the optional `host_x86_64.py` launcher runs Android 15
`dalvikvm64` directly. DuckDroid2 still executes the ARM64 target library.
Both JNI helpers use the worker ABI. This path uses the existing stdio
protocol and requires no changes to the engine, Android device or system services.

Use a trusted test DEX. The worker runs native host code, can observe x86_64
architecture values and is not a security boundary. It has no installed package,
Application instance, Binder services or live Android property service. A DEX calling
`System.loadLibrary` cannot load an ARM64 binary into this process. Ordinary
registered JNI callbacks can reach the ARM64 guest through the helper.
The compact library list covers the fixture. Other Java APIs can require
additional runtime files or services.

Use Python 3.11+, debugfs, util-linux with unprivileged user namespaces, and
GNU chroot at `/usr/sbin/chroot`. Prepare a fresh path on a Linux filesystem.
Supply the original [API 35 default x86_64 revision 2 SDK archive](https://dl.google.com/android/repository/sys-img/android/x86_64-35_r02.zip)
under the applicable Android SDK license. Preparation verifies the archive's
SHA-256 before using its partition offsets and needs about 1.2 GiB free for
temporary extraction and the result. It downloads nothing. The archive and
temporary images are unnecessary at runtime.

From the repository root, set `SDK_ZIP` to the archive, `DEX_DIR` to the
directory with the separate `worker/classes.dex` and `probe/classes.dex`
built [above](#run-the-art-worker), and `NDK_BIN` to the NDK LLVM bin directory.
Set `AOSP15_ROOT` to the Android 15 source directory used for the native
build. Start with a fresh build directory. The integration fixture is
available only with tests enabled.

```sh
export PATH="$PATH:/usr/sbin"  # debugfs
cmake -S code -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDUCKEMU_AOSP15_ROOT="$AOSP15_ROOT" -DDUCKEMU_BUILD_TESTS=ON
cmake --build build --target 05_jni_art --parallel 1
tool=code/tools/art/host_x86_64.py
root="$PWD/build/art-x86_64"
dd=/data/local/tmp/dd
python3 "$tool" prepare "$SDK_ZIP" "$root"
install -m444 "$DEX_DIR/worker/classes.dex" "$root$dd/worker.dex"
install -m444 "$DEX_DIR/probe/classes.dex" "$root$dd/probe.dex"
"$NDK_BIN/clang" --target=x86_64-linux-android35 -shared -fPIC -O2 \
  -fvisibility=hidden -Wall -Wextra -Werror -Wl,-z,max-page-size=16384 \
  -Wl,-soname,libduck_art_bridge.so -o "$root$dd/libduck_art_bridge.so" \
  code/tools/art/native_bridge.c
build/tests/05_jni_art --art-on-demand --core-only -- \
  python3 "$tool" run "$root" --native-bridge "$dd/libduck_art_bridge.so" "$dd/probe.dex"
```

The launcher mounts a read-only root and private procfs in temporary namespaces.
It selects interpreter mode without a precompiled boot image and passes
`--host-x86_64` only to standalone `ArtWorker.main`. The default ARM64 entry
and installed Application checks stay in effect elsewhere. By default, the linker uses
a local search path with public libraries restricted to libc, libdl, libm and
liblog. Initialization errors and missing classes propagate to the caller.

Expect `05_jni_art: OK`, `native_callbacks=112`, and `mixed_callback_args=32`.
The value 112 is the return value of `Probe.callbacks` (70 + 42).
`art_requests` is sampled after the five timed calls, before the callback test.
The fixture option `--core-only` requires a missing `android/app/Application`.
It checks native declarations in `Probe$Declarations` including overloads that
remain usable when `android.location.LocationManager` is absent.
To check its superclass, prepare another fresh root with `--framework` appended
to the prepare command and omit `--core-only` from the fixture. This adds
`framework.jar` for class lookup. Use the ARM64 installed path for a real
Application and Context. To test a DEX without callbacks, omit the helper
build and the `--native-bridge PATH` pair.

To use the signed [Probe APK](#check-an-installed-application-and-its-arm64-library)
as a DEX source, copy it to `"$root$dd/probe.apk"` with mode 444, pass
`"$dd/probe.apk"` in place of `"$dd/probe.dex"`, and put `--fixture PATH`
before `--art-on-demand` to select the ARM64 library extracted from the APK.
This loads classes without installing the application or running its lifecycle.

For standalone initialization, the normal worker can launch the same process.
Use a DEX containing the classes your target actually queries. For a strict
positive test with `libjni_art_construct.so`, compile `Probe.java` and
`code/tests/fixtures/dex/DexBase.java` together into a separate
`construct.dex` and place it at `"$root$dd/construct.dex"` with mode 444.
Include all generated classes, including `Marker` and `SubMarker`.

```sh
cmake --build build --target duckemu_worker jni_art_construct --parallel 1
LIBRARY="$PWD/build/tests/so-runtime/libjni_art_construct.so"
build/duckemu_worker --init-so --app org.duckdroid.art --library "$LIBRARY" \
  --strict-jni --art-on-demand --art-worker "$PWD/$tool" \
  --art-worker-arg run --art-worker-arg "$root" \
  --art-worker-arg --native-bridge --art-worker-arg "$dd/libduck_art_bridge.so" \
  --art-worker-arg "$dd/construct.dex"
```

Expect `jni_diagnostics=0`, `art_starts=1` and `art_requests=22`.
Using `probe.dex` alone here fails at `FindClass` for `org/duckdroid/fixture/DexBase`.
Using `libjni_art_fixture.so` with `probe.dex` deliberately triggers two class
lookup diagnostics and three registration diagnostics and fails strict validation.

### Register framework JNI on x86_64

Use this mode for standalone code that reads Android properties or initializes
`Build`. Set `PROPERTY_FILE` to an Android 15 property file, such as the
`system/build.prop` used by the ARM64 worker. Keep the variables and core
root from the previous example. Preparation also requires GNU `readelf`.
Use a new directory for each snapshot.

```sh
cmake --build build --target duckemu_worker 05_jni_art --parallel 1
jni_root="$PWD/build/art-x86_64-jni"
python3 "$tool" prepare "$SDK_ZIP" "$jni_root" \
  --framework-jni "$PWD/build/duckemu_worker" "$PROPERTY_FILE"
install -m444 "$root$dd/worker.dex" "$root$dd/probe.dex" \
  "$root$dd/libduck_art_bridge.so" "$jni_root$dd/"
"$NDK_BIN/clang++" --target=x86_64-linux-android35 -shared -fPIC -O2 \
  -nostdlib++ -fvisibility=hidden -Wall -Wextra -Werror -Wl,--no-undefined \
  -Wl,-z,max-page-size=16384 -Wl,-soname,libduckframeworkjni.so \
  -o "$jni_root$dd/libduckframeworkjni.so" code/tools/art/host_app/framework_jni.cpp -ldl
build/tests/05_jni_art --art-on-demand --framework-jni -- \
  python3 "$tool" run "$jni_root" --native-bridge "$dd/libduck_art_bridge.so" "$dd/probe.dex"
```

Choose either `--framework` for class lookup or `--framework-jni WORKER PROPERTY_FILE`
for class lookup and native registration. The latter adds the SDK's
`libandroid_runtime.so` to the public libraries and extracts its dependencies.
The launcher detects this root on `run`. Before reading `Build`, the helper
calls `AndroidRuntime::startReg`. Expect `framework natives registered`
and `05_jni_art: OK`. The fixture verifies `SystemProperties.get("ro.build.version.sdk")`
and `Build.VERSION.SDK_INT` against API 35. The standalone process has no
application Context. Use the ARM64 installed entry for the application lifecycle.

Preparation calls `duckemu_worker --export-art-properties FILE DIR`. The
worker applies the file over the default device profile, checks the resulting
SDK version and publishes three read-only bionic property files in a new
directory. Keys omitted by the file retain any profile defaults. Pass the
same file to `--init-so --property-file` when comparing the two runtimes.
Regenerate the snapshot after changing the input. Prepare and run as the
same Linux user and primary group. For bionic ownership checks the JNI mode
maps this user and group to UID and GID zero inside the private user namespace.
Code in that process can observe those IDs.

## Run the ARM64 JNI fixture locally

The opt-in integration fixture exercises the ELF constructor, `JNI_OnLoad`,
registration and a later JNI call in one session. Use the Android 15 ARM64
root and boot class path described above. Place the two DEX outputs under
`$INPUT_ROOT/data/local/tmp/dd/` as `worker.dex` and `probe.dex`. Make
both files read-only. Use a separate empty writable directory for `$ART_STATE`.
From the build tree's parent directory on Linux, run

```sh
cmake --build build --target 05_jni_art duckemu_worker --parallel 1
art=/apex/com.android.art
build/tests/05_jni_art -- build/duckemu_worker --exec "$art/bin/dalvikvm64" \
  --filesystem-root "$INPUT_ROOT" --filesystem-root "$AOSP_ROOT" \
  --filesystem-write-root "$ART_STATE" --init-timeout-us 90000000 \
  --linker-config "$AOSP_ROOT/linkerconfig/com.android.art/ld.config.txt" \
  --property-file "$AOSP_ROOT/system/build.prop" \
  --exec-env "BOOTCLASSPATH=$BOOTCLASSPATH" \
  --exec-env "ANDROID_ROOT=/system" --exec-env "ANDROID_ART_ROOT=$art" \
  --exec-env "ANDROID_DATA=/data" --exec-env "ANDROID_I18N_ROOT=/apex/com.android.i18n" \
  --exec-env "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata" \
  -- -Xint -Xms4m -Xmx64m -Xtarget-sdk-version:35 \
  -XX:ParallelGCThreads=1 -XX:ConcGCThreads=1 \
  -Xnoimage-dex2oat "-Xbootclasspath:$BOOTCLASSPATH" \
  -Ximage:/system/framework/boot.art -cp /data/local/tmp/dd/worker.dex \
  org.duckdroid.art.ArtWorker /data/local/tmp/dd/probe.dex
```

To start ART on the first request from the fixture, insert `--art-on-demand`
before the `--` separator. Both modes check five further calls with different
inputs, a single worker start and stable imported class and object counts.
The test prints the elapsed time for those five calls in microseconds.
In `JNI_OnLoad` the SO uses one `File.getAbsolutePath` method ID on
a File constructed through JNI and a File returned by a Java factory.
It passes the former to Java and checks the original identity on return.
Java verifies aliases in maps created on both sides of the JNI boundary.
The SO checks `HashMap(-1)` for `IllegalArgumentException` and constructs
another map after clearing the exception. It also creates a two-part
File path, adds that File twice to an ArrayList and checks that a HashSet
built from the list contains the single original File.
It checks the direct parents and interface conversions of HashMap,
ArrayList and HashSet, including the path from LinkedHashMap through
HashMap to AbstractMap. It calls AbstractList.get on the live ArrayList,
uses the inherited HashSet.containsAll method and stores the list in
an AbstractList array.
The SO passes all eight primitive wrappers through a Java HashMap and
checks reference identity and values, including negative zero and a NaN
payload. It checks a reflected integer method result and a reflected float
field through the same map. Before importing any target member IDs,
the fixture looks up Probe.maxHeapBytes, invokes it, inspects List.get(int)
and reads Probe.FIELD_NUMBER. It also checks a missing overload, the
Runnable.run declaration, direct interfaces and reflected exceptions.
The fixture also issues a private static void call through
`CallStaticVoidMethodV` and reads its effect through a private instance
method. It checks an exception and its message, clears it, then calls
the same method again. A package-private method receives a byte array.
Both startup modes share a 90-second initialization budget, including the
guest call that executes these checks inside JNI_OnLoad.
Rebuild `probe.dex` and `libjni_art_fixture.so` together.
Standalone DEX execution does not install an APK, bind an Application
or supply an application Context. The Java worker still needs the
matching ART libraries and boot classes.

The standalone fixture checks all three JNI NewObject variants, reference
identity, dispatch through a base method ID, ThrowNew, a reflected exception
and its cause, recovery after ExceptionClear and an uncaught native exit.
The fixture also checks primitive arrays across chunk boundaries, shared
references, arrays retained by a map, final writeback and exceptional returns.
It calls methods on Class mirrors and checks a cyclic Object[], an int[][] with a
shared row and a Probe[] modified before an exception.
The fixture expects five diagnostics. Three come from deliberately invalid
registrations. Two come from `FindClass` lookups for an absent class and
its array. Each lookup must leave a `ClassNotFoundException` pending.
After `ExceptionClear`, the saved exception reference must still return
the dotted component name from `getMessage()`.
The default SO is `so-runtime/libjni_art_fixture.so` beside the test executable.
Use `--fixture FILE` before the optional `--art-on-demand` to select a relocated
copy. Rebuild the helper DEX, probe DEX or signed probe APK, and native
fixture together with the host runtime.

The expected results are `JNI_OnLoad=0x00010006 registered=15 exercise(21)=70` and
`05_jni_art: OK`. During preparation the bridge uses its caller's shared
[initialization deadline](#initialization-deadline). On normal shutdown the active worker
has up to 15 seconds after EOF to release its mappings and exit. Transport
failure outside initialization normally uses a 5-second grace period. The
bridge then sends SIGTERM and allows 3 seconds before SIGKILL. A request
timeout, a failed handshake during initialization or a timed-out preparation
skips the EOF grace period and allows 100 ms between SIGTERM and SIGKILL.
The bridge reaps the child before returning.

For a device run, copy the same two DEX files to the paths below on a
running Android device.

```sh
cmake --build build --target 05_jni_art --parallel 1
build/tests/05_jni_art -- adb -s DEVICE_SERIAL shell -T env \
  CLASSPATH=/data/local/tmp/duck-art/worker.dex app_process /system/bin \
  org.duckdroid.art.ArtWorker /data/local/tmp/duck-art/probe.dex
```

### Run synchronous Java to native callbacks

Build the optional helper with an Android NDK compiler for the ART process.
From the repository root, set `NDK_BIN` to the LLVM toolchain binary directory.
Use the same dedicated directory as the two read-only DEX files above.

```sh
"$NDK_BIN/clang" --target=aarch64-linux-android35 -shared -fPIC -O2 \
  -fvisibility=hidden -Wall -Wextra -Werror -Wl,-z,max-page-size=16384 \
  -Wl,-soname,libduck_art_bridge.so -o build/libduck_art_bridge.so \
  code/tools/art/native_bridge.c
adb -s DEVICE_SERIAL push build/libduck_art_bridge.so /data/local/tmp/duck-art/
adb -s DEVICE_SERIAL shell chmod 555 /data/local/tmp/duck-art/libduck_art_bridge.so
build/tests/05_jni_art --art-on-demand --stress-objects -- \
  adb -s DEVICE_SERIAL shell -T env CLASSPATH=/data/local/tmp/duck-art/worker.dex \
  app_process /system/bin org.duckdroid.art.ArtWorker \
  --native-bridge /data/local/tmp/duck-art/libduck_art_bridge.so \
  /data/local/tmp/duck-art/probe.dex
```

The callback exercise prints `mixed_callback_args=32` after checking both
register banks, interleaved stack arguments, a receiver alias, null,
negative zero, a NaN payload and a signed byte result. It also checks
rejection of FastNative and CriticalNative bindings. The result
`native_callbacks=112` includes checks for receiver
identity across an instance callback, Class and null returns, native array
creation, mutation and an exception from a void callback. The stress run
checks `stress_result=4097`, including references that survive multiple
collections. Its counters measure live, peak and released mappings in this
session. Remove only the three files you staged when finished.

### Verify two independent input class loaders

Use the same DEX as both inputs to check isolation without changing the
class bytes. Run this command before removing the test directory.

```sh
build/tests/05_jni_art -- \
  adb -s DEVICE_SERIAL shell -T env CLASSPATH=/data/local/tmp/duck-art/worker.dex \
  app_process /system/bin org.duckdroid.art.ArtWorker \
  --native-bridge /data/local/tmp/duck-art/libduck_art_bridge.so \
  --context-dex /data/local/tmp/duck-art/probe.dex /data/local/tmp/duck-art/probe.dex
```

Look for `loader_scopes=2 scoped_registered=16`. Omitting the helper and
its flag checks both loaders without native callbacks and prints
`loader_scopes=2 scoped_registered=15`. Both runs check different static
field values, method IDs, constructors, array types and real loader
objects. With the bridge, the same method name in each class exercises
different native code and verifies that `FindClass` follows the active
native declaration and restores the caller's scope.

### Verify runtime class loaders

Pass the raw probe DEX as the last argument. The probe creates a
`DexClassLoader` and a `PathClassLoader` that delegates to it. The child
is observed before its parent. A separate `InMemoryDexClassLoader`
defines the same class from a byte buffer. An `Object` field exposes
that second definition through a real instance.

```sh
build/tests/05_jni_art -- \
  adb -s DEVICE_SERIAL shell -T env CLASSPATH=/data/local/tmp/duck-art/worker.dex \
  app_process /system/bin org.duckdroid.art.ArtWorker \
  --native-bridge /data/local/tmp/duck-art/libduck_art_bridge.so \
  --runtime-loaders /data/local/tmp/duck-art/probe.dex
```

Expect `dynamic_loaders=3 dynamic_registered=16` and rows for loaders
3, 4 and 5. Loader 4 delegates to 3. The last native binding belongs to
5. Without the bridge the expected registration count is 15. To check
both options together, put `--context-dex PATH` after `--runtime-loaders`.
The context test then uses the last bridge slot.

## Verify an installed library on an ARM64 device

The [ADB tool](../adb/android_so_initialize.py) checks the instrumentation
receipt issued by a cooperating Android package. It requires an exact device
serial, the declared instrumentation runner and the library filename. It
records the device properties, command output, and validated initialization
receipt in a new output directory. Adding `--host-apk` requests installation.
The [ARM64 JNI fixture](../../tests/fixtures/android_jni_fixture/README.md)
documents the receipt format. This check covers initialization on the device
only. It does not establish a live Application session in the host runtime.

```sh
python3 -B code/tools/adb/android_so_initialize.py --adb "$ADB" --serial "$SERIAL" \
  --package "$PACKAGE" --runner "$RUNNER" --library "$LIBRARY" --output-dir "$EVIDENCE"
```

## Direct ARM64 SO initialization

Use `--init-so` with the ARM64 library and the same filesystem roots used for
the APK's simulated installation. `--app` supplies the guest process name.
The worker loads Bionic and the target SO and runs its constructors and exported
`JNI_OnLoad`. A return value of -1 reports `JNI_ERR`. Other unrecognized values
report an unsupported JNI version. Both fail initialization. `--trace` captures guest system calls and `DUCKEMU_JNI_TRACE=1`
logs JNI calls, successful `jni-bind` signatures and field reads. A successful
object call or field read that returns a null reference includes
`returned_null=true`. Primitive zero, a lookup miss and an exception do
not carry this marker. A null return alone does not fail strict JNI.

For a standalone SO, pass `--init-so --app PACKAGE --library PATH --dex-loader SOURCE --strict-jni`.
Use a regular host file containing a standard DEX or an APK, JAR or ZIP with
a top-level `classes.dex`. With an install record the supplemental loader
delegates to the installed base APK. The worker verifies the first DEX
before initialization and checks additional entries on demand. This option
accepts one source and cannot be combined with an ART worker.

For standalone use without `--apk-install` or ART, add `--filesystem-root ROM`.
The boot loader (ID 0) resolves each archive separately on the first matching
lookup. It reads `android/` and `com/android/internal/` declarations from
`system/framework/framework.jar` and `dalvik/system/` declarations from
`apex/com.android.art/javalib/core-libart.jar`. Each source uses the first
match in read-only root order. Missing files leave delegation intact. A corrupt
match fails the lookup. The writable layer is excluded.

Public Android framework classes may provide read-only public static final
String constants from the DEX encoded static values. Explicit properties take
precedence. A direct store to the field in the class initializer excludes it
from constant lookup. No initializer runs. The standalone DEX loader keeps
its local `java/lang/ClassLoader` identity. To check both sources
with the bundled multidex fixture and an Android 15 system root, run

```sh
build/tests/jni_world_test --boot-root "$ROM"
```

To check the superclass chain on the host, set `ROM` to the Android 15 root.
`DEX` can be a single standard DEX file. Set `APPLICATION_SUBCLASS` to the
slash-separated internal name of a class in that file that directly extends
`android/app/Application`, such as `org/example/ExampleApp`.

```sh
build/tests/jni_world_test --framework-jar "$ROM/system/framework/framework.jar" "$DEX" "$APPLICATION_SUBCLASS"
```

For an additional field check, append a property file with nonempty
`ro.product.model` and decimal `ro.build.version.sdk` to the host test.
The standalone worker reads these values through `--property-file` when the
ROM declares the matching static fields. See the [JNI contract](../../../docs/runtime-contract.md#apk-类声明与-jni-注册)
for the available properties. No device profile defaults populate Java fields.

For a standalone static String snapshot, append `--dex-string CLASS FIELD VALUE`
to the worker command. Supply one value per field. The DEX must declare a
public static no-argument String method consisting solely of `sget-object`
of that same-class field and `return-object` of the same register. The host
rejects synchronized methods and exception handlers. It materializes a single
String per supplied field on first access. Paths also need a filesystem root.
Keep sensitive values out of command lines and traces. To test identity and
read-only behavior, append `FIELD READER VALUE` after the property file in the
host test, using a field and method on `APPLICATION_SUBCLASS`.

A standalone DEX loader also retains explicit JNI writes to its own plain
static String fields. A stored null differs from a field with no known value.
Fields bound by `--dex-string` remain read-only. Final and volatile fields,
other loaders and installation-backed sources are excluded. The host does
not run class initializers or write back to the input file.

For a standalone worker, `--bind-snapshot LOG` reads one trusted Android 15
bind-only log from the same installation. Verify its provenance before use.
The four ordered process, binding, context and completion markers must agree
with `--app`. The guest uses the recorded UID for both UID and GID. Only the
recorded thread identity and package name are available. Add
`--dex-context CLASS FIELD` for a verified static Context reader when the log
also records the returned package Context and one initial arm64 base APK path.
By default the two Context queries return the package name and code path.
For an offline query against this package, add `--verified-archive FILE`.
Generate the trusted record with the bundled `mcp/VerifiedArchive.java` and
Android SDK Build Tools 35.0.0 before launching the worker. This requires an
OpenSSL 3 Crypto build and the original base APK and primary DEX. Only flags
0 and GET_SIGNATURES are supported for this single-signer, unrotated package.
The caller must mount any requested file separately. These read-only snapshots
carry no Binder connection, service implementation or live Java heap.
See the [runtime contract](../../../docs/runtime-contract.md) for input limits.

With `--init-so --apk-install RECORD` and no ART worker, the host verifies
standard DEX entries in the staged base APK using Android 15 libdexfile.

The worker counts distinct verified DEX entries and imported classes from
the base APK and explicit source in `dex_files` and `dex_classes`. It reports
the corresponding ROM counts separately in `framework_dex_files` and
`framework_classes`. Only imported public `java.*` declarations from libcore
count toward `boot_api_classes`. The public class table may omit hidden parents.
Direct superclass queries on table-only classes require ART. No Java code
runs through this metadata reader. A configured ART worker owns all remote
lookups, including failed ones. See the [JNI contract](../../../docs/runtime-contract.md#apk-类声明与-jni-注册).

```sh
DUCKEMU_JNI_TRACE=1 build/duckemu_worker --init-so \
  --app PACKAGE --library /work/target.so --rom-libc /work/android/lib64/bootstrap/libc.so \
  --library-path /work/android/lib64/bootstrap --library-path /work/android/lib64 \
  --filesystem-root /work/install/code --filesystem-root /work/android-root \
  --filesystem-write-root /work/install/state --trace /work/init.svc.tsv
```

For `--init-so`, a configured worker starts and verifies `java/lang/Object`
before library loading by default. Add `--art-on-demand` to postpone both
steps until the first valid request to that backend. A library that needs only
local JNI operations can finish with `art_state=deferred art_starts=0 art_requests=0`.
In that case the command has never run. A failed startup or closed connection
is terminal for that session.

## Initialization events

Add `--init-monitor DIR` to one `--init-so` invocation. Use an existing,
writable host directory outside all read-only and writable guest roots.
The option is off by default. Each invocation creates a private
`art-XXXXXX.tsv` (mode 0600) and prints its basename as
`init-so: monitor=...` on stderr. From the project root with an Android 15
userland and test fixtures built in `build`, run

```sh
logs=$(mktemp -d)
build/duckemu_worker --init-so --app org.duckdroid.deadline \
  --library "$PWD/build/tests/so-runtime/libinit_budget.so" \
  --rom-libc "$PWD/build/aosp15/userland/system/lib64/bootstrap/libc.so" \
  --strict-jni --init-monitor "$logs"
awk -F '\t' 'NR == 1 || $7 == "init" || $7 == "startup"' "$logs"/*.tsv
```

The parent writes `source=init`. With `--installed-art`, its nested ART process
appends `source=worker` events to the same file. An external `--art-worker`
provides no internal events through this option. Use `source` and `seq`
together. A phase can recur when control returns from ART. The last
`init/finish` reports the initialization outcome (`ok`, `failed`, or `timeout`).
Absence of that record means the file does not establish an outcome.
The log covers framework events and can affect timing and disk usage.
Reported write failures cause a nonzero exit even if initialization succeeded.
Use `--trace FILE` separately for the syscall trace.

## Initialization deadline

For all three `--init-so` modes, `--init-timeout-us N` is one positive
decimal budget in microseconds (default 120000000). The host starts a
steady clock before runtime creation. Loading libc, dependencies, the target,
guest constructors, ART requests, `JNI_OnLoad` and validation share its
deadline. Each guest call, including a constructor or a JNI entry point, can
use the remaining budget. Repeated calls, partial replies and startup markers
never restart it. A worker may finish earlier on an error. Socket waits longer
than the range of a single poll are split against the same deadline.

The first ART request during initialization logs `art-worker: first_request
caller=...` on stderr. The caller is the phase interrupted by the request.
A root lookup can fail with a missing class, an unexpected parent or an
invalid reply. For unrelated reply lines the error includes the length in
bytes after stripping the terminator. The parent rejects that session without
printing the line or reading ahead for a different reply.

The worker prints the phase, `elapsed_us` and `remaining_us` to stderr at
startup and major stage boundaries. `phase=cleanup` precedes destruction of
a created runtime. The last line identifies the final execution phase,
`status=ok|failed|timeout`, error and `cleanup_us`. Only success produces
`initialized` on stdout. A blocking host operation can delay a deadline check.
Cleanup is measured separately and can extend the process wall time.

C++ callers can choose `ArtStartup::Verified` or `ArtStartup::OnDemand` when
calling `jni::startArtProcess`. The API default, `ArtStartup::Immediate`,
starts the command without checking the root class. Pass the same
`std::shared_ptr<runtime::Initialization>` to that function and
`RuntimeConfig::initialization`. Set `RuntimeConfig::default_timeout_us` to
allow a cold start inside a guest call. Call `finish()` once at the end
of preparation and discard the instance on failure or timeout. The
`05_jni_art` fixture includes its first registered JNI call in a 90-second
budget. A live runtime has its own invocation policy. With no active preparation,
the ART bridge uses `first_request_timeout_us` (positive microseconds, default
120000000) for a cold request and 15 seconds for each subsequent request.
The first request timer starts at the first protocol exchange, so an idle
deferred instance consumes none of it.

MCP `dd_case_prepare` takes `init_timeout_us` as a positive decimal or
hexadecimal string. It returns `initialization` on success and
`error.detail.initialization` on preparation failure. Both carry `phase`,
`status`, `elapsed_us`, `remaining_us` and `cleanup_us`. A timeout returns
`INIT_TIMEOUT` and leaves the world available for another attempt. A live
instance stays open on success, so cleanup is zero. Custom cases should pass
`CasePreparation::initialization()` to their runtime and ART adapter.
The server can reject a late result from a synchronous extension but cannot
interrupt arbitrary blocking extension code.

With `DUCKEMU_BUILD_TESTS=ON`, run `ctest --test-dir build -R '^(09_call_timeout|initialization_timeout)$' --output-on-failure`
with Python 3 and the ARM64 bootstrap libc configured. The integration test
uses an ARM64 library with three short constructors, a nonresponding child
for transport timeout tests and the production MCP server with a missing
installation record. The separate `demo` tests use only the test registry.

An ART process is optional for native-only libraries. Registered worker plugins
can also pass the same ART options to `--instance` or `--supervisor`.

## Worker protocol

Public static fields and public fields of objects returned by the worker can be
read. Public static and instance methods accept
primitive values, copied UTF-16 strings, nulls, existing session object
references, Class mirrors, primitive arrays and reference arrays. The worker reuses each
object's ID while its mapping is active.

For an imported class, a JNI method lookup that finds no callable Java method
also checks the exact `native` declaration. A matching static or instance
declaration yields a method ID even before registration. The `native` and
`bind` requests resolve the signature in the declaring class loader and check
the return type and native flag. If the parameter match has a different
return type, the worker enumerates declarations to handle DEX methods that
differ only by return type. A missing type during this fallback yields
`missing`. Ordinary Java method invocation keeps its existing lookup rules.
`RegisterNatives`
reuses this ID or imports the declaration directly, then binds the guest
address. A lookup alone leaves the method unbound. An error from the worker
faults the session. See the [JNI environment](../../src/runtime/jni/env/jni_state.cpp).

The worker holds up to 4096 simultaneous object mappings per session.
A full table rejects new construction before invoking the constructor.
At outer JNI entries the host traces thread references, pending exceptions,
the context, class loaders, reference fields, guest object arrays and local
collection references. Weak globals remain roots until explicitly deleted.
Collection runs after another 256 mappings, sooner at capacity or when a
handle has retired and arrays are mapped. A `release\tID...` message
retires up to 256 mappings. The worker validates all IDs before removal.
An unknown or repeated ID fails the batch. The host reclaims records only
after `ok`. Java fields can still retain an object, which will receive a
new ID if returned later. IDs never repeat within a session.

`array-new\tTAG\tLENGTH` allocates an array. Its reply and ordinary array
results use `ok\tarray:ID:TAG:LENGTH`. Pass it back as `object:ID`.
Tags are `Z B C S I J F D`. Length counts elements. Each array is limited
to 1 MiB. `array-read\tID\tOFFSET\tSIZE` returns `ok\tHEX` and
`array-write\tID\tOFFSET\tHEX` returns `ok`. Lengths, IDs, offsets and
sizes are hexadecimal. Transfers use little-endian bytes in nonempty,
element-aligned chunks of at most 2048 bytes. A boolean byte is 00 or 01.
The host uploads changed chunks before Java calls, constructors, field
reads and retirement. It downloads live arrays on Java return, including
thrown results. The transfer directions reverse around native callbacks.
Class mirrors travel as `class:TYPE` in both directions. TYPE is the
complete JVM descriptor, including `V` for void, `I` for int,
`Ljava/lang/String;` for String and `[[I` for int[][]. Both sides resolve
the represented type in the session's loader scope. Class mirrors reuse
the local class object. A `java/lang/Class` instance call can use a Class
token as the receiver. For example, invoking `getComponentType()` on
`class:[[I` returns `ok\tclass:[I`. ART's `Class.isAssignableFrom` checks
interface assignments when the local hierarchy lacks interface metadata.
When `--context-dex PATH` is supplied as separate arguments before the
primary input, the standalone worker sets the session thread's context
loader to a sibling of the primary loader. Both delegate to the worker's
loader. Scoped `class` queries use `0:` for bootstrap definitions, `1:` for
the primary input and `2:` for the context input. A different defining
loader yields `missing`. For other requests and results the context input
uses `2:` before the owner name or complete descriptor. Examples include
`class:2:Lpkg/Type;`, `object:1:2:pkg/Type` and `refs:3:2:[Lpkg/Type;:1`.
Unqualified names use the primary loader and its parent delegation.
JNI signatures and names in the guest never include a prefix. Ordinary
single-input workers reject qualified names. With `--runtime-loaders`, the
worker discovers exact `DexClassLoader`, `PathClassLoader` and
`InMemoryDexClassLoader` instances by identity when exporting a class,
instance, array, exception or loader. Unknown subclasses and chains that
would exceed 32 dynamic loaders return `unsupported`. IDs are assigned
parent first, from 3 through 34. They remain valid for the session.
The worker's own loader is folded into the host bootstrap scope. Worker
implementation classes remain private. ID 2 stays reserved when the
context option is absent.

`loader-info\tID` returns `ok\tPARENT\tTYPE` for a discovered dynamic
loader or `missing` for an unassigned ID. Loader IDs are canonical decimal
integers. TYPE is a slash-separated class name. Use the same prefixes
as for the context input, e.g. `class:3:Lpkg/Type;`. A loader object uses
`loader:ID:OID:TYPE`, where ID is the represented loader and OID is its
hexadecimal object handle. Pass it back as `object:OID`. The loader object
itself has a bootstrap-defined class.

Use `refs-new\tTYPE\tLENGTH` for an array whose component is a reference.
The response is `ok\trefs:ID:TYPE:LENGTH`. TYPE is the full array type
such as `[Ljava/lang/Object;` or `[[B`. The length and element indices
are hexadecimal with at most 4096 elements per reference array.
`refs-read\tID\tINDEX` returns `ok\tVALUE` with the ordinary result
encoding. `refs-write\tID\tINDEX\tVALUE` accepts the ordinary argument
encoding and returns `ok`. For example, to store an Object[] in itself,
pass `object:1` to index 0 of array 1. Each array has an identity before
the host traverses its elements iteratively. Shared rows and cyclic
references retain their identity. Strings still travel by value. The host
uploads changed elements and reads live arrays one element per request.
All nested arrays and ordinary mapped objects share the session limit.

A standalone `ArtWorker` accepts `--native-bridge /absolute/helper.so`
before the DEX path. Supply the flag as its own argument in the host command.
The helper binds ordinary public static and instance JNI methods declared
in public input classes. Each method accepts up to 32 declared parameters.
Primitives `Z B C S I J F D`, objects and arrays can be mixed, with any
of those result types or void. The bridge saves integer and floating-point
registers separately. After JNIEnv and the receiver or class, AArch64
has six general argument registers and x86_64 SysV has four. Both have
eight floating-point registers. Spilled arguments use eight-byte stack
slots in declaration order. Floats and doubles use raw hexadecimal bits. The Android 15 bridge
checks `Executable.accessFlags` before binding. An inaccessible field,
FastNative or CriticalNative prevents binding. Calls from other threads
are unsupported.

`bind\tOWNER\tNAME\tSIGNATURE\tSLOT` selects one of 16 slots. While
waiting for an ART result the host can receive `callback\tSLOT` followed
by tab-separated values in result encoding. For instance methods the first
value is the receiver, followed by the declared arguments. The host executes
the registered guest method and sends `resume\tSLOT\tok\tVALUE` using
argument encoding, `0` for void, or `resume\tSLOT\tthrown\tID` to rethrow
the same Throwable. The complete message must fit the 8 KiB line limit.
Synchronous reentry on the session thread shares the enclosing deadline
and allows up to eight nested callbacks. Unsupported bindings produce a
warning and keep only the host registration. No guest address crosses this
channel.

On a method or constructor exception, `thrown` carries the original Throwable
ID and runtime class. JNI sets the calling thread's pending exception.
The guest can get the object with `ExceptionOccurred`, clear the pending
state, then call methods on the same object. When the local Method.invoke
adapter invokes an imported Java method it uses ART to wrap a thrown target
in InvocationTargetException. An exception still pending at JNI_OnLoad
or a host-initiated registered native return faults the session. Malformed
responses, access failures and legacy `error` responses remain request
failures. Use matching worker and runtime versions.

Each request and reply is one UTF-8 line. Use tabs where the table shows
`\t`. The primitive arguments and return values use bare hexadecimal.
Signed integer results are sign-extended to 64 bits. Float and double
use their raw 32-bit and 64-bit representations. Boolean uses 0 or 1,
and a void call returns 0.

| Request example | Reply |
| --- | --- |
| `class\torg/duckdroid/art/Probe` | `ok\tjava/lang/Object` |
| `method\torg/duckdroid/art/Probe\tevaluate\t(I)I` | `ok` |
| `call\torg/duckdroid/art/Probe\tevaluate\t(I)I\ta` | `ok\t25` |
| `construct\torg/duckdroid/art/Probe\t(ILorg/duckdroid/art/Probe;)V\t11\tnull` | `ok\tobject:1:org/duckdroid/art/Probe` for a new session |
| `call\torg/duckdroid/art/Probe\tevaluate\t(I)I\tffffffff` | `thrown\tobject:2:java/lang/IllegalArgumentException` after that constructor |
| `context` | `ok\tobject:ID:CLASS` for the session's Application or archive Context, or `ok\tnull` |
| `package-context` | `ok\tobject:ID:android/app/ContextImpl` for the original package Context, or `ok\tnull` |
| `instance-method\tandroid/content/Context\tgetPackageName\t()Ljava/lang/String;` | `ok` |
| `instance-call\tandroid/content/Context\tgetPackageName\t()Ljava/lang/String;\t1` | `ok\tstring:...` |
| `field\tandroid/os/Build$VERSION\tSDK_INT\tI` | `ok` |
| `read-field\tandroid/os/Build$VERSION\tSDK_INT\tI` | `ok\t23` on API 35 |
| `instance-field\tandroid/content/pm/ApplicationInfo\tuid\tI` | `ok` |
| `read-instance-field\tandroid/content/pm/ApplicationInfo\tuid\tI\t2` | `ok\tHEX_UID`, when object 2 is the ApplicationInfo |

A String argument or reply has the payload `string:hex`, using four hexadecimal
digits per UTF-16 code unit with a limit of 2045 units. The payload `null`
represents a Java null. Object results have the form `object:id:class`, and
object arguments use `object:id`. An ordinary object receiver uses the bare hex ID.
An exact `native` request takes a class, name and
JNI signature, and replies with `ok\tstatic`, `ok\tinstance` or `missing`.

The `quit` request finishes the session after queued requests, without a reply.
The dedicated `ArtWorker.main` exits the VM after the protocol returns
normally on `quit` or EOF. Embedded `serve` callers keep control of their
process. For initialization sessions the parent prints an `art-worker:`
line on stderr when reaping a started child. `shutdown` records the last
action (`eof`, `sigterm` or `sigkill`). `exit_code` and `signal` describe
the observed wait status. An exit code of -1 means there was no normal
exit code. `wait_us` measures only the child wait. The encompassing
`cleanup_us` also covers destruction of the runtime instance.

Each ART session keeps up to 16 recently used public Method objects, keyed by
defining loader, class name, method name and JNI signature. The
worker checks access and call kind on every request. It never caches results,
receivers or lookup failures in this method cache. Each invocation still
executes Java code with the supplied arguments.

Absent classes or signatures return `missing`. A method lookup matches the
complete descriptor, including arrays. The wrong call kind and native
methods return `unsupported`, with two exceptions for native methods.
The worker supports the public platform reflection entries described below.
An installed bind-only session also supports the boot class's static
`com.android.internal.os.BinderInternal.getContextObject()Landroid/os/IBinder;`.
The ROM implementation resolves handle zero. The local service manager and
package service keep their Binder object identities. The method grant does
not include other BinderInternal methods or reflective native invocations.
When public method lookup misses on a class defined by an input loader,
`method` and `instance-method` also check that class's own declarations.
The complete descriptor and static modifier must match. For an ordinary
non-public Java method declared by that input class, `call` and
`instance-call` execute the method in ART. The worker uses a fresh Method
for each such request and restores its access flag on return or exception.
It keeps these declarations out of the public method cache and the exported
object table. Lookup alone never runs the method. A non-private, non-final
instance declaration requires a receiver of exactly the requested class.
This prevents dispatch to an unchecked override. Boot and worker classes
keep public-only lookup. Native targets, constructor access, field reads
and the reflection checks below use their own rules.
Field lookup checks non-public declarations by name, type and static modifier
along the application superclass chain. Reads remain public-only.
An `instance-method` query for `<init>` checks constructors declared by the
selected input class and public constructors of boot classes. A `construct`
request supplies the owner, a complete signature ending in `)V` and its
arguments. Invocation requires a public class and public constructor.
With an ART worker configured, NewObject, NewObjectA and NewObjectV
delegate construction of imported classes and the bootstrap types
`java.io.File`, `java.util.HashMap`, `java.util.HashSet` and
`java.util.ArrayList` plus the eight primitive wrappers to ART.
An existing local constructor ID can be
looked up without starting ART. The first construction can start it.
Additional public constructor overloads require a matching ART declaration.
An error never retries construction locally. Without ART, existing local
constructors still apply. Local objects already created stay local and
cannot be passed by reference to an ART collection.
The owner type must match exactly. The returned
ID must be newer than all IDs known at entry, including when the constructor
publishes the new object during a nested callback. Strings travel by value.
Raw AllocObject on imported classes and calling `<init>` as an instance
method are unsupported.

### Collection hierarchy

For HashMap, ArrayList and HashSet, the first JNI request that needs
the superclass chain can start ART. The host uses the existing `class`
request in bootstrap scope and validates the chain to Object before
caching it in the current JavaWorld. Errors do not populate the cache.
Existing local method IDs stay valid. Public methods missing from the
local declarations are looked up by owner and signature in ART.
Constructors are always looked up on the exact class. Interface checks
use `Class.isAssignableFrom`. Without ART, the local declarations provide
only a partial hierarchy.

### Primitive wrappers

With ART configured, an exact `Wrapper.valueOf(primitive)` call uses
the Java factory, which may return an existing object. For instance,
a `Boolean.valueOf(true)` result can be compared to `Boolean.TRUE`
while both references are live. The worker supplies both Boolean
constants as read-only fields. The host retains primitive `TYPE` mirrors.
Getters such as `intValue()` read the value through its owning runtime.
Without ART the local wrapper model stores the value without reproducing
libcore's cache. Existing local objects stay local.

### Declared members

On imported classes and locally declared `java.*` classes, the paired
runtime and worker query ART using the actual Class mirror. JNI does not
need to import the target member ID first. `getDeclaredMethod` accepts a
name and a Class array, with null for no parameters. `getDeclaredField`
takes a name. The plural forms return non-null arrays, including empty
arrays for classes without those declarations. Missing members throw
NoSuchMethodException or NoSuchFieldException. `getInterfaces` returns the
direct interface mirrors. A Method or Field reference keeps its ART identity
while live, independently of the loader of its declaring class.

Some public reflection methods are native on Android 15. The worker
supports Class.getDeclaredField and Class.getDeclaredFields, Method.invoke,
Field.get and the eight primitive field getters. ART performs the actual
boxing, conversion, access checks and exception wrapping. Native targets
and members with access checks disabled cannot be invoked or read via
these reflection entries. No native field setter is enabled. Java object
and reference array limits apply. Without ART, local adapters enumerate
registered declarations and require exact wrapper types for primitive
parameters. Rebuild both `worker.dex` and `duck-host.jar` when updating
ArtWorker.java.

## Run an installed APK's Application on the host

Use `duckemu_worker --installed-art BOOTCLASSPATH_FILE --apk-install INSTALL_JSON`
to run an Application inside Android 15 ARM64 ART. The install record must
specify user 0 and an integer `uid` in 10000..19999, including for deferred
startup. Regenerate standalone records missing this field in a fresh
directory with `apk_install.py`. Rebuild the helper JAR with the worker.

Before binding the package, the launcher registers the application thread
Binder with RuntimeInit and publishes ActivityThread's own main Handler.
The synchronous worker does not run a continuous main Looper. Posting a
notification does not establish delivery of its callback.

The entry point registers the
real framework JNI methods, parses the staged APK and its signing certificates,
and creates `ActivityThread`, `LoadedApk`, `Instrumentation` and
`ContextImpl`. The APK's own `Application.attachBaseContext` runs through
`LoadedApk.makeApplicationInner(false, null)`. The ordinary process path uses the lifecycle call order in
[Android 15 ActivityThread](https://android.googlesource.com/platform/frameworks/base/+/cc8bb19595c661f5cf42f330457000e643c67d1b/core/java/android/app/ActivityThread.java#7192)
and [LoadedApk](https://android.googlesource.com/platform/frameworks/base/+/cc8bb19595c661f5cf42f330457000e643c67d1b/core/java/android/app/LoadedApk.java#1401).
It calls `Instrumentation.basicInit`, applies the startup disk policy, sets
`mInitialApplication` after attach, then calls `Instrumentation.onCreate(null)`
and `callApplicationOnCreate`. The [attach entry](#attach-an-application-before-oncreate)
opens the session directly after setting `mInitialApplication` and skips both
onCreate calls. Unhandled exceptions retain their original
type in the startup receipt. There is no provider list from ActivityManager
or custom instrumentation component. The helper JAR must match this source.

When the manifest omits `android:name`, `ApplicationInfo.className` stays null
in the component factory and package service. For an ordinary app without a
process override, `LoadedApk` selects `android.app.Application` at instantiation.
After creating `LoadedApk`, the helper runs the ROM's
[StrictMode defaults](https://android.googlesource.com/platform/frameworks/base/+/cc8bb19595c661f5cf42f330457000e643c67d1b/core/java/android/os/StrictMode.java#1474)
for the installed target SDK before creating the package Context. Local
package and service manager transactions restore the caller's thread policy
on return, including exceptional exits.

Before constructing `LoadedApk`, the helper calls `ApplicationInfo.initForUser`
for the current Android user and checks the UID and both data directories
against the installation record. It binds the package name, default data
directory and target SDK to `VMRuntime` before creating the app class loader.
`DUCK_ART_STORAGE_CONTEXT_OK` reports the selected, credential-encrypted (CE)
and device-encrypted (DE) directories read through Android Context APIs
after their storage flags have been checked. The marker precedes Application
attachment. The package client also checks both paths after Binder decoding.

The helper uses `PackageParser.generateApplicationInfo` with the installed
user state. A Parcel round trip separates the process snapshot from the
package service before class loading. The worker supplies the primary ABI
only for an indexed standard native library. A target under assets alone
does not select an ABI. Both `DUCK_ART_APPLICATION_INFO` and
`DUCK_ART_PACKAGE_CLIENT_OK` include the primary ABI.

The bind-only, attach and application entries call Android 15 `Process.setStartTimes`.
There is no ActivityManagerService request timestamp in standalone ART.
The helper captures the guest elapsed and uptime clocks after framework JNI
registration for the request fields in AppBindData and Process. It samples
both clocks again at application binding. The request interval excludes
standalone VM startup. Before Instrumentation initialization the helper
calls the platform `NetworkSecurityConfigProvider.install(context)`.
Installation errors propagate to the caller. The library entry skips both steps.

The standalone process initializes the framework configuration controller
from system resources. No system-server display configuration is available.
It binds both Java process name APIs to the manifest process. The native
argument block is unchanged. Before attach, `DUCK_ART_TEMP_DIRECTORY`
reports `java.io.tmpdir` and `TMPDIR` after selecting the app cache directory.
Check for `DUCK_ART_TMPDIR_UNAVAILABLE` if that directory is missing or
setting the environment variable fails.

The manifest's `android:appComponentFactory` stays on the parsed
`ApplicationInfo`. Android creates the factory and invokes its loader and
Application hooks. The helper reads the selected instance through
`LoadedApk.getAppFactory()` after Context creation. The log marker is
`DUCK_ART_COMPONENT_FACTORY`. The package client also verifies the declared
name on the application's package service response. Keep AndroidX code on
the APK class path. Android may select its default factory when a declared
class is unavailable. A selected factory provides no proof of a completed
Application launch.

Use `--runtime-loaders` with `--installed-art` to enable discovery after
`onCreate()`. Rebuild the helper JAR and host tools together. Before serving,
the worker compares `Application.getClassLoader()` with the loader of the
original package Context from the same `LoadedApk`. A mismatch or an
unsupported loader class fails startup. Loader 1 represents that package
loader even when the Application class itself comes from the boot loader.
The companion flags `--context-dex` and `--native-bridge` belong to standalone
workers. Installed discovery cannot be combined with `--art-dex-only`.
On `quit` or EOF, the dedicated Application server closes its reply stream
and calls `System.exit(0)`. Startup and transport exceptions propagate.
Embedded callers keep ownership of their VM.

`host_app/framework_jni.cpp` uses Android 15's real `sp<T>`, `IBinder`,
`BBinder`, `ProcessState` and `IPCThreadState` declarations. Build it against
the headers and ARM64 shared libraries from the same AOSP release. Both
`IBinder` and `ProcessState` inherit `RefBase` virtually. The compiler performs
their reference-count pointer conversions.
`IPCThreadState::setTheContextObject` is an instance method.

Compile `host_app/HostAppProcess.java` and `ArtWorker.java` together with
Android platform 35, JDK 21 (`--release 8`) and D8 (`--min-api 26`). Include all
generated classes, including nested classes. Keep `Probe.java` in the APK.
Package the resulting helper `classes.dex` uncompressed in a JAR with its data
at a four-byte-aligned ZIP offset, so ART can map it directly and boot-class-path
resource lookup can open the entry. Stage its DEX at `/system/framework/duck-host.jar` and the native helper at
`/system/lib64/libduckframeworkjni.so` in a separate filesystem root.
Supply one line of colon-separated absolute guest JAR paths in boot order.
The worker appends the helper JAR to both `BOOTCLASSPATH` and ART's explicit
`-Xbootclasspath:` argument. Empty entries and an explicit helper path fail
validation. The boot class loader loads this framework helper
through the exported system namespace. `LoadedApk` supplies the APK's separate
application class loader.

Use the same Android 15 platform release for framework JNI and Binder
headers. The helper imports the declaration of `ibinderForJavaObject` from
`frameworks/base/core/jni/android_util_Binder.h`. The `14` in the C++ symbol
`_ZN7android14AndroidRuntime7mJavaVME` is the length of `AndroidRuntime`.

Build both ARM64 objects from `code/tools/art` with Clang and an NDK sysroot.
Use the matching Android 15 source checkout for `$AOSP15_ROOT`, including
`art/openjdkjvmti/include/jvmti.h`. [dex_events.cpp](host_app/dex_events.cpp)
and [dex_values.hpp](host_app/dex_values.hpp) implement the Java Virtual
Machine Tool Interface (JVMTI) callbacks in the same JNI library.
Linking additionally requires the matching ARM64 platform libraries
under `$AOSP_ROOT/system/lib64`. Create `$OUTPUT` first.

~~~sh
clang++ --target=aarch64-linux-android35 --sysroot="$NDK_SYSROOT" \
  -isystem "$NDK_SYSROOT/usr/include/c++/v1" -std=c++20 -fPIC -fno-rtti -fno-exceptions \
  -I "$AOSP15_ROOT/frameworks/native/libs/binder/include" \
  -I "$AOSP15_ROOT/system/core/libutils/binder/include" \
  -I "$AOSP15_ROOT/system/core/libutils/include" -I "$AOSP15_ROOT/system/libbase/include" \
  -I "$AOSP15_ROOT/system/logging/liblog/include" \
  -I "$AOSP15_ROOT/frameworks/native/libs/nativebase/include" \
  -I "$AOSP15_ROOT/system/core/libcutils/include" -I "$AOSP15_ROOT/frameworks/base/core/jni" \
  -c host_app/framework_jni.cpp -o "$OUTPUT/framework_jni.o"

clang++ --target=aarch64-linux-android35 --sysroot="$NDK_SYSROOT" \
  -std=c++20 -fPIC -fno-rtti -fno-exceptions -O2 \
  -I "$AOSP15_ROOT/art/openjdkjvmti/include" \
  -c host_app/dex_events.cpp -o "$OUTPUT/dex_events.o"

clang++ --target=aarch64-linux-android35 --sysroot="$NDK_SYSROOT" \
  -shared -fuse-ld=lld -nostdlib -Wl,-z,defs "$OUTPUT/framework_jni.o" "$OUTPUT/dex_events.o" \
  -Wl,--no-as-needed "$AOSP_ROOT/system/lib64/libbinder.so" \
  "$AOSP_ROOT/system/lib64/libutils.so" "$AOSP_ROOT/system/lib64/libandroid_runtime.so" \
  "$AOSP_ROOT/apex/com.android.runtime/lib64/bionic/libc.so" \
  "$AOSP_ROOT/apex/com.android.runtime/lib64/bionic/libdl.so" \
  -o "$OUTPUT/libduckframeworkjni.so"
~~~

Use the matching worker, helper JAR and native library. Create a fresh
deployment after rebuilding either helper. For startup tracing the ART
partition must supply `/apex/com.android.art/lib64/libopenjdkjvmti.so`.
The worker loads the plugin through ART. The helper requests JVMTI 1.2
through `JavaVM::GetEnv`. The deployment manifest checks the helper
files but does not check the plugin separately.

### Use the installed Application from DEX

Use the [binding fixture](../../tests/fixtures/installed_art/BindingDefaultsFactory.java)
with target SDK 35. Include the outer class and all nested classes in the signed APK.
Set `android:appComponentFactory` to `org.duckdroid.art.BindingDefaultsFactory`.
Set `android:name` to `org.duckdroid.art.BindingDefaultsFactory$Lifecycle`
for direct construction, or to `org.duckdroid.art.BindingDefaultsFactory$Declared`
to exercise a factory that returns a subclass. Set `LIFECYCLE_APK` to the APK path.

```sh
factory='org.duckdroid.art.BindingDefaultsFactory'
probe='stage(Landroid/content/Context;Landroid/app/Application;Lorg/duckdroid/art/BindingDefaultsFactory$Lifecycle;Landroid/app/AppComponentFactory;Lorg/duckdroid/art/BindingDefaultsFactory;)Ljava/lang/String;'
for phase in attach create; do
  python3 build/duck.py dex "$LIFECYCLE_APK" --android-env "$ANDROID_ENV" \
    --bind --application "$phase" --auto --call "$factory.$probe"
done
```

Expect `result` to match the phase. The fixture checks that the factory created
the injected Application exactly once. It also checks that the original package
Context and the separate base Context used during attach resolve to that same
Application. In both variants the selected type is `BindingDefaultsFactory$Lifecycle`.
Omitting `--application` must fail automatic resolution of the Application.

For a factory selection control, keep the same DEX, signer and
`BindingDefaultsFactory$Lifecycle` application. Build a second APK whose
`android:appComponentFactory` names a missing class such as
`org.duckdroid.art.AbsentFactory`. Run both with `--bind --application create --auto`
and `--call 'org.duckdroid.art.BindingDefaultsFactory$Lifecycle.getApplicationContext()Landroid/content/Context;'`.
Check that `returned_application` is true for both. The missing-class APK
should report the declared name and the selected `android.app.AppComponentFactory`
separately. The factory-specific `stage` probe requires the custom factory.

The standalone worker option `--art-dex-application attach|create` requires
`--installed-art`. It uses the package loader, Android 15's
`LoadedApk.makeApplicationInner(false, null)` and the installed factory.
The create stage also calls `Instrumentation.callApplicationOnCreate`.
The host verifies the current Application in ActivityThread and the package
Context before serving any requests. No provider list is supplied by AMS.

These sessions use the line protocol from the first reply. The timed internal
`--art-attach-only` channel keeps its separate startup records. In the DEX
session, `context` returns the Application, `package-context` the original
ContextImpl, and `component-factory` the selected factory. `application-state`
returns the phase and the two declared class names separated by tabs. An
empty name means that the package omitted the declaration. Only the live
object replies identify the actual classes.

### Bind an installed package before creating its Application

Use `duckemu_worker --installed-art ... --art-bind-only` for an ARM64 ART session
after package binding and before `LoadedApk.makeApplicationInner`. This option
also works with `--init-so`. Supply the matching helper JAR, installed APK,
Android filesystem roots, property file and linker config. A library run
requires the matching `--rom-libc`. Use `--art-on-demand` to start the Java
peer at the first remote request during native initialization. If there is
no such request, the peer stays deferred.

HostAppProcess parses the package, verifies its certificates, binds
`ActivityThread`, creates the package Context, and initializes Instrumentation.
It verifies the current thread and package and checks that
`ActivityThread.currentApplication()` is null before serving requests through
the package loader. The success marker is `DUCK_ART_BIND_ONLY_OK`. The ART
`context` request returns null. Use `package-context` for the original
`ContextImpl`. Invoke public methods through `android/content/Context`
with the returned object ID. For example, when the ID is 1, send
`instance-call\tandroid/content/Context\tgetPackageName\t()Ljava/lang/String;\t1`
using tab separators. This session cannot resume into attach or
onCreate. Creating the package loader can run code from an AppComponentFactory.

Only this mode makes four additional instance fields readable through
`instance-field` and `read-instance-field`. They are
`ActivityThread.mBoundApplication` and its `AppBindData` fields `appInfo`,
`processName` and `info`. The session uses the exact Field handles saved
when the framework initialized the package. A read requires the original
receiver, declaring class and descriptor. These handles are not exported.
No field writes or general access to non-public framework members are provided.

The worker uses the ordinary request handshake without Application startup
frames. Check stderr for initialization diagnostics. This command-line mode
is exclusive with `--art-dex-only`, `--art-startup-timing`, `--runtime-loaders`
and the internal MCP startup channel. The MCP library entry retains its
independent DEX loader and does not bind an ActivityThread.

### Verify DEX arguments and private storage

Build a signed APK with package `org.duckdroid.storage`, min SDK 26, target SDK 35,
no custom Application and `android:extractNativeLibs="true"`. Compile
[StorageProbe.java](../../tests/fixtures/installed_art/StorageProbe.java) with
API 35, JDK 21 (`--release 8`) and D8 (`--min-api 26`). Compile
[storage_probe.c](../../tests/fixtures/installed_art/storage_probe.c) with
the NDK ARM64 Clang driver for API 26 using `-std=c11 -fPIC -shared -O2
-Wl,-soname,libstorage_probe.so`. Package the library as
`lib/arm64-v8a/libstorage_probe.so` and the 15 ASCII bytes `installed-arm64`
as `assets/identity.txt` without a newline. Align and sign with a local test key.
Include [Probe.java](Probe.java) in the DEX for the optional bind protocol check.

Use [the bound DEX command](../../../README.md#用模拟安装生成对象和参数) with this APK.
The Java entry checks the package class loader, absence of an Application,
directory and UID. It writes the asset into a new private file. The ARM64
library opens that path again and writes uppercase bytes, which Java reads back.
The returned string array contains the private path, package, decimal UID,
`installed-arm64` and `INSTALLED-ARM64`. The file exists only in this installation.

Include all nested `StorageProbe$*.class` files when running D8. The
[automatic argument example](../../../README.md#自动生成接收者和参数) uses
`StorageProbe$Reader` and `StorageProbe$Session`. In standalone mode, call
`toString()Ljava/lang/String;` on `StorageProbe$Ambiguous` and `StorageProbe$Cycle`
with `--auto`. Expect exit 1 with two constructor candidates and a cyclic
dependency respectively. An `AssertionError` means a constructor ran in error.

The tab-separated `method-kind` operation takes the same class, member and
descriptor as `method`. A successful lookup reports `static` or `instance`.
`object-sources` takes a class name and returns `ok` followed by zero or more
sorted tab-separated declarations. Each is `<init>` or a supported factory name
with its descriptor, or the field name `INSTANCE`. Only public input classes
are eligible for constructor, field or method selection. For Application and
AppComponentFactory types, including subclasses, the only source is
`@application` or `@factory` when the session instance is assignable. The
worker reports `@unavailable` when no such instance exists. It inspects
declarations without reading static fields or invoking any of the candidates. The CLI checks the entire automatic
dependency tree before it evaluates any expression.

The [field initialization example](../../../README.md#调用-getter-前初始化字段)
uses `StorageProbe$PackageState`. Compare `getName` with `--bind --auto`
and `--bind --init-field`. The first returns null. The second invokes
`init(Context)` and returns the package name. For `getAmbiguous`, `getConditional`
and `getForeign`, require a nonzero exit without running either method.

The CLI runs `duckemu_worker --dex-field-flow FILE OWNER NAME DESCRIPTOR`
in the same isolation configuration as ART, using the staged file. This
metadata operation returns JSON and runs no input code. The owner is a JNI
internal name. DEX indexes start at 1, field indexes at 0. A write with
a nonempty `rejected` reason is still counted when deciding ambiguity.
The supported getter is a typed `iget` followed by a matching return of the
same register. Writers must store the sole parameter or a no-argument
virtual or interface call result on that parameter, then return void.
A write must address the original receiver register. No direct field
modification or reflection access to private fields is needed.

For intermediate method results the line protocol accepts `retain-call` and
`instance-retain-call` with the same arguments as `call` and `instance-call`.
The ART session exports non-null reference results by identity, including
strings. Class mirrors still use descriptors. The ordinary call operations
continue to return strings by value. The receiver must be an instance of the
requested owner, including for inherited methods.

### Check an installed application and its ARM64 library

Run these commands from the repository root in Bash. The test APK has package
`org.duckdroid.art`, min SDK 26, target SDK 35, the default Application,
`android:extractNativeLibs="true"` and a DEX built from [Probe.java](Probe.java).
Use `cmake --build build --target 05_jni_art duckemu_worker --parallel 1`
to generate the two test libraries. Package `build/tests/so-runtime/libjni_art_context.so`
and `libjni_art_fixture.so` under `lib/arm64-v8a/`, and the 15 ASCII bytes
`installed-arm64` in `assets/identity.txt` without a newline. Align and sign the
APK with a local test key before staging it.

`HELPER_ROOT` supplies the helper files above and any missing permissions XML
and linker configuration from the same Android 15 build. Set `ART_LINKER_CONFIG`
to the host path of the complete ART linker configuration. Use a fresh
`INSTALL_DIR` and the full boot class path from that build.

~~~bash
python3 -B code/tools/mcp/apk_install.py --apk "$APK" --aapt "$AAPT" --output "$INSTALL_DIR"
record="$INSTALL_DIR/install.json"
art=(build/duckemu_worker --installed-art "$BOOTCLASSPATH_FILE" --apk-install "$record"
     --filesystem-root "$HELPER_ROOT" --filesystem-root "$AOSP_ROOT"
     --linker-config "$ART_LINKER_CONFIG" --property-file "$AOSP_ROOT/system/build.prop"
     --low-memory --mmap-immutable-roots --init-timeout-us 90000000)
python3 -B code/tools/mcp/apk_install_test.py --check-art "${art[@]}" --art-bind-only
build/tests/05_jni_art --installed-package org.duckdroid.art --art-on-demand -- "${art[@]}" --art-bind-only
python3 -B code/tools/mcp/apk_install_test.py --check-art "${art[@]}"
python3 -B code/tools/mcp/apk_install_test.py --check-art "${art[@]}" --runtime-loaders --art-startup-timing

"${art[@]}" --init-so --rom-libc "$AOSP_ROOT/apex/com.android.runtime/lib64/bionic/libc.so" \
  --library libjni_art_context.so --strict-jni --art-on-demand
so=$(python3 -c 'import json,sys
print(next(x["host_path"] for x in json.load(open(sys.argv[1]))["native_libraries"]
           if x["name"] == "libjni_art_context.so"))' "$record")
probe=(build/tests/05_jni_art --installed-package org.duckdroid.art --context-so "$so")
"${probe[@]}" -- "${art[@]}" --art-startup-timing
"${probe[@]}" --art-on-demand -- "${art[@]}" --art-startup-timing
"${probe[@]}" --art-on-demand -- "${art[@]}" --art-startup-timing --art-attach-only
"${probe[@]}" --art-on-demand --context-after-load -- "${art[@]}" --art-startup-timing --runtime-loaders
~~~

For a separate Android 15 binding check, compile
[`BindingDefaultsFactory.java`](../../tests/fixtures/installed_art/BindingDefaultsFactory.java)
with SDK 35 and include all nested classes in a signed, non-system APK. Declare
`android:appComponentFactory="org.duckdroid.art.BindingDefaultsFactory"` on
`application` with no per-process overrides. Use a fresh install for each row.

| Target SDK | Application `android:name` | Expected `className` | Selected class |
| --- | --- | --- | --- |
| 30 | omitted | null | `android.app.Application` |
| 30 | `android.app.Application` | declared name | declared name |
| 35 or 23 | `org.duckdroid.art.BindingDefaultsFactory$Lifecycle` | declared name | declared name |

Run `printf 'context\npackage-context\nquit\n' | "${art[@]}"` with the new record.
Expect `DUCK_BIND_FACTORY`, `DUCK_BIND_POLICY` with `thread=true vm=true` and
`DUCK_ART_APPLICATION_ONCREATE_OK`. The custom class also checks both policies
at attach and onCreate, installs a distinct thread policy around
`getApplicationInfo` and prints `DUCK_BIND_LIFECYCLE_OK` after verification.
The fixture compares the policy masks printed by Android 15. It sends no
network traffic and shares no file URI.

To exercise separate identities, compile the following class into a signed
fixture with `android:name=".SeparateContextApplication"` and stage it in
a fresh directory. Run `--check-installed-art` with `--runtime-loaders` as
shown below. Expect distinct `object_id` and `context_object_id`, one package
loader and three imported objects. Use the unmodified Probe for `--check-art`
and the JNI fixture, which check the default Application's shared identity.

~~~java
package org.duckdroid.art;
public final class SeparateContextApplication extends android.app.Application {
    @Override public android.content.Context getApplicationContext() {
        return getBaseContext();
    }
}
~~~

For a loader identity negative test, compile this class into a separate
signed fixture and set `android:name=".OtherLoaderApplication"` on its
`application` element. Stage it in a fresh directory. Use the new record and run
`"${art[@]}" --runtime-loaders --art-startup-timing </dev/null`. Expect `Application and package class loaders differ`, a nonzero
exit and no completed startup marker. Both objects are standard loaders.

~~~java
package org.duckdroid.art;
public final class OtherLoaderApplication extends android.app.Application {
    private ClassLoader alternate;
    @Override public void onCreate() {
        super.onCreate();
        alternate = new dalvik.system.PathClassLoader(getPackageCodePath(), super.getClassLoader());
    }
    @Override public ClassLoader getClassLoader() {
        return alternate == null ? super.getClassLoader() : alternate;
    }
}
~~~

For a target SDK control, rebuild and sign the same test APK with target SDK 30,
stage it in a fresh directory and update the install record in the command.
Use `--check-art --expect-target-sdk 30` before the worker executable. The
expected value belongs to the test and does not configure the worker.

To check the Java heap, build a second signed Probe with
`android:largeHeap="true"`. Use the same DEX and a fresh installation for
each manifest. Point `--property-file` at a copy of the system properties
with the matching build's heap properties included. For a 192 MiB growth limit
and 512 MiB maximum, add `--expect-max-heap-mib 192` for the ordinary Probe
or `--expect-max-heap-mib 512` for the large-heap Probe after `--check-art`
and before the worker path. Include `--expect-growth-limit-mib 192`
in both tests to check the initial limit. This adds one reply from
`Probe.maxHeapBytes()` after `Application.onCreate`. The test also verifies
the flag, the order of the startup messages and the limit before Application
creation. These expected values only control assertions.

For a single-signer installation, use `--check-art --signing-cert` with
the current signer's public X.509 certificate in binary DER format. Obtain
it independently from the verified APK. Pass the manifest target SDK and
use bind mode. For example, given a target SDK of 35 and the worker command
above, run

~~~sh
python3 -B code/tools/mcp/apk_install_test.py --check-art --signing-cert "$SIGNER_DER" \
  --expect-target-sdk 35 "${art[@]}" --art-bind-only
~~~

This check uses the installed package Context before Application creation.
It compares every byte of the current signer and tests both package and UID
overloads with raw certificates, SHA-256 digests, altered inputs, an unknown
type and unknown identities. The check uses no Probe methods. Allow sufficient
worker startup time for package verification with `--init-timeout-us`.
The signing check gives the worker process up to 300 seconds.

Both bind-only checks query the context manager twice and use the ROM's
`IServiceManager` to look up activity, package and an absent service. They
check the Android 15 `IPackageManager.getPackageInfo(String, long, int)`
descriptor, reject the old int-flags descriptor and request `GET_SIGNATURES`
through the package proxy.

With `--art-bind-only` the default Probe test checks 83 replies, including retained string
identity, an invalid receiver for an inherited method, stable
ActivityThread and AppBindData identities, the installed data directory, invalid
receivers and unavailable fields. It checks the package Context while
`context` and `getApplicationContext()` remain null. The C++ bind-only check
verifies the package name, UID, APK path and object identity without loading
an SO. The same
`libjni_art_context.so` command with `--art-bind-only` should fail because
the fixture explicitly requires a non-null Application.

The default protocol test checks the runtime target before Context creation and
154 replies including the Context's target SDK, object identity, package and
storage paths, asset bytes, EOF, DEX calls, call kinds, errors, declaration
lookups for fields, constructors, non-public methods and array signatures,
and repeated lookups across more than 16 methods. It verifies that a fresh
reflected Method for a private target retains its Java access checks.
Both lifecycle tests compare the thread's Application to the Context handle.
All three modes compare the install UID to both ApplicationInfo and
Process.myUid(), require a null ApplicationInfo.className for the unmodified
Probe, verify the Binder identity and check that ActivityThread's
Handler uses the main Looper. They check package cache hits and misses, the paths and
ApplicationInfo on LoadedApk, and the loader of the Probe class. They also
query the original package Context twice, release its handle, reject the
stale handle and obtain a fresh handle for the same session.
After Application creation, the base ContextImpl must refer back to the
same Application, ApplicationInfo and class loader.
With `--runtime-loaders` the test checks 164 replies. It also checks signer counts
and completion of `Application.onCreate`. The strict run expects
`jni_on_load=0x00010006 jni_diagnostics=0 jni_registered=1`. The installed C++ probe
uses a 240-second initialization budget. It checks immediate startup and
deferred startup with a Context query first. The attach probe supplies the
internal report channel and requires the `attach_session_ready` checkpoint
before `onCreate`. The last command defers the first ART request until
`JNI_OnLoad`. The last mode requires both `--context-so` and `--art-on-demand`.
It checks zero starts and requests before loading, one start after loading,
and the package, process UID, APK path shape and repeated Context identity.
The first request log must name `target.JNI_OnLoad` in this mode.

Each run checks `exercise(21)=70`, then `exercise(i)=3*i+7` for i from 0 to 4.
Native entry frames release local references on return. The test checks live
handles and imported objects separately. A negative input must surface
`IllegalArgumentException` and prevent further calls. The other library,
`libjni_art_fixture.so`, must fail strict validation even with a valid version.

With the optional worker flag `--art-startup-timing`, `startup_us` lists the
nine intervals from worker startup through handshake. The probe has no
separate Context import timestamp. `first_call_us` measures the full interval
from initialization through the known answer. `elapsed_us` covers the five
subsequent calls. For cold comparisons launch a fresh process and restore
the same initial writable state with the server stopped between runs.

### Check libraries from multiple installations

Stage each APK once with `apk_install.py` into a separate directory. Use
`--case` once per installation record and ARM64 library name. This argument
accepts a basename listed in `native_libraries`. An APK asset is outside that
list. To check a separate local ELF file, pass its path directly to the
worker's `--library` option and retain the same installation record. The test entry
point starts a fresh `--init-so --strict-jni` worker for each selection, in
order. It uses the worker's initialization deadline and preserves the writable
data directory for each installation. Keep other users of these directories
stopped during a run.

~~~bash
python3 -B code/tools/mcp/apk_install_test.py --check-libraries \
  --case "$FIRST_DIR/install.json" "$FIRST_SO" \
  --case "$SECOND_DIR/install.json" "$SECOND_SO" \
  -- build/duckemu_worker --rom-libc "$AOSP_ROOT/apex/com.android.runtime/lib64/bionic/libc.so" \
  --installed-art "$BOOTCLASSPATH_FILE" --art-on-demand --art-dex-only \
  --filesystem-root "$HELPER_ROOT" --filesystem-root "$AOSP_ROOT" \
  --linker-config "$ART_LINKER_CONFIG" --property-file "$AOSP_ROOT/system/build.prop" \
  --low-memory --mmap-immutable-roots --init-timeout-us 90000000
~~~

The command writes one JSON object per case to stdout and streams diagnostics
to stderr. The exit code is 0 when every case passes, 1 for a failed check or
launch, and 2 for invalid arguments. A failed library does not stop later
checks. `jni_on_load=absent` means the library initialized without that entry
point. Check a known JNI result separately to verify a post-load call.

Each row retains `passed` for strict initialization and adds
`acceptance.scope=strict_initialization` and `acceptance.levels` (L1 through
L8). Values are `passed`, `failed`, `not_run`, `not_applicable` or
`insufficient`. A missing entry point explicitly reported as `absent`
makes L4 inapplicable. An ambiguous handshake caller leaves the target
stages unconfirmed. L5 through L8 remain untested by this command. Check a
required method binding and its result using the calling test above.

The optional `initialization` object describes the worker's terminal report.
It includes `phase`, `status` (`ok`, `failed` or `timeout`), `error`, and integer
`elapsed_us`, `remaining_us` and `cleanup_us`. For a
handshake failure, `initialization.art_caller` and `initialization.pending_stage`
identify the interrupted phase and the first unobserved completion when
their diagnostic lines are present and unambiguous. In Application mode
the optional `initialization.application_progress` reports the last Application
event described under [Startup timing](#startup-timing).
These fields do not establish a JNI return. For a
strict JNI failure, `initialization.jni` retains the reported `jni_on_load`,
`jni_diagnostics` and `jni_registered` as strings when available. The row
still has `passed=false`.

The optional `initialization.jni_requests` record contains `total`, `omitted`
and up to four failure `entries`. Each entry identifies the JNI operation,
slot, thread, class, member, signature, reason and `loader_id` when known.
If FindClass cannot finish resolution, for example when the ART handshake
fails, the event kind is `class-resolution-failed` with reason `resolution-error`.
A `missing-class` event with reason `managed-miss` or `dex-miss` records a
completed lookup with no matching class. Consult the failure phase for the cause.
A lookup uses the requesting loader. An invalid class handle has no known
loader. The `truncated` flag covers clipping and UTF-8 replacement. The
reader omits incomplete or inconsistent summaries. Check `jni_diagnostics`
and the worker exit status for the actual acceptance result.

For a failed or timed out ART handshake or request, a single complete
shutdown record adds `initialization.art_shutdown`. Its `action` (`eof`,
`sigterm` or `sigkill`) describes the cleanup attempt. The observed
`exit_code` (`-1` if unavailable), `signal` (`0` if none reported) and
`wait_us` describe the child process separately. A nonzero exit with one
preceding guest execution failure can also include `guest_error`, the
Unicorn error name. This diagnostic does not identify the cause of the
failure. It leaves the transport error and pass criteria unchanged.

A failed or timed out initialization can include [fault metadata](#terminal-memory-faults)
in `initialization.fault`. A built-in ART handshake or request uses a
separate child report. The parent writes `art-worker: fault=` followed by JSON,
or `art-worker: fault_report=` and the report state. A local runtime failure
uses `init-so: fault=`. The reader rejects duplicate or incomplete records.
External `--art-worker` commands keep their existing argument list and protocol.

The reader uses complete records in the final 16 KiB of stderr. Missing or
incomplete records leave the corresponding fields absent. This can happen
when installation lookup fails before the worker starts initialization.
Use `worker_exit` and the live stderr stream to investigate those cases.

Use `--art-dex-only` with `--installed-art` and `--init-so` for libraries that
only need classes from the installed APK and the boot class path. The worker
passes the guest APK path to `ArtWorker` and creates no Application. A Context
request returns null. Omit `--art-dex-only` to use the default Application
mode. The two modes never switch implicitly. Both require the installed ART
inputs above. With `--art-on-demand`, no ART process starts until needed.

For an extracted library, dependency resolution checks the caller's directory
and configured paths before Android's public libraries. The system fallback
requires a matching ARM64 entry in the same mount's `system/etc/public.libraries.txt`.
It accepts same-name files in `/system/lib64` and links into the active
runtime APEX's Bionic directory. Other APEX providers require export metadata.
For `extractNativeLibs=false`, run `apk_install.py` to index the original
uncompressed, 4096-byte-aligned ARM64 members. Recreate older installations
that lack `header_offset`, `size` or `crc32` in `native_libraries`. Use a
fresh output directory to keep existing data intact. The runtime build
requires zlib development headers and the library (`ZLIB::ZLIB`).

`--init-so --apk-install` accepts a member name or the exact `guest_path`
in the installation record. The loader checks the local ZIP header, member
name, bounds, alignment and CRC against the installation record. It reads
only the selected ELF into memory and resolves same-directory dependencies
from that index. The guest module path remains
`/data/app/.../base.apk!/lib/arm64-v8a/libexample.so`. There is no extra
extracted SO or whole-APK buffer. The ELF loader owns a buffer for each
member it reads. This path supports ZIP32 and the installed base APK.
It does not implement a general archive filesystem, split APKs or the full
Android namespace API. The install record and its roots must be trusted.
CRC checks detect mismatched content and cannot authenticate the APK.

### Initialize a selected library through MCP

Build `duckemu_mcp` and `duckemu_worker` into the same directory. For a reusable
[Android deployment](../mcp/README.md), start with `--android-env DIR` and supply
either `apk` or `installation_id` in `dd_case_prepare`. The default
`entry=library` also requires `library`.
Use `dd_installation_list` to discover previously installed APKs. Reopening by
ID verifies the installed files and retains the writable data directory.
The server fixes the system roots and uses a 360-second first ART request budget.

~~~jsonl
{"name":"dd_case_prepare","arguments":{"case":"installed_art","world":"lib","apk":"/work/example.apk","library":"libexample.so"}}
{"name":"dd_case_run","arguments":{"world":"lib","include_acceptance":true}}
{"name":"dd_case_overview","arguments":{"world":"lib","include_java":true,"include_fault":true,"include_acceptance":true}}
{"name":"dd_case_destroy","arguments":{"world":"lib"}}
~~~

The default `entry=library` loads libc and the selected target in the server
runtime. A request that needs the Java backend starts ART with the installed
APK's DEX and the boot class path. The matching HostAppProcess helper uses
AndroidRuntime.startReg for framework JNI registration in this peer. Deploy
the updated helper JAR and executables together. The peer does not bind an
ActivityThread or an application Context. With no such request, ART stays deferred.
The library entry never starts the Application or switches to its lifecycle.
It returns `application_ready=false` and rejects `dd_application_context`
with `NOT_EXPOSED`.

A basename selects only a standard ARM64 library. The exact member
`lib/arm64-v8a/libexample.so` also works. To select an asset, specify the exact
member `assets/libexample.so` directly under `assets/`. The selected entry must
be unique, an unencrypted ZIP32 member containing an ARM64 shared ELF, stored
or deflated, with an uncompressed size of at most 128 MiB. The runtime reads
it from the installed APK at `<source_dir>!/assets/libexample.so`. It stays
outside the installed library list and search path. No basename lookup
discovers assets.

Read `library_initialized`, `jni_on_load_version`, `jni_registered` and
`jni_diagnostics` from the run. The `java_demand` summary groups requests by
operation and reply outcome. The issues preview retains the first seven and
the latest non-OK reply with one-based request numbers and member metadata.
A separate data_requests preview covers up to 16 calls, constructions and
field reads with an OK protocol tag. Explicit null replies carry the
returned_null flag. Neither preview records arguments or
return values. The total excludes local JNI work and ART
handshakes. On success, `art_requests` equals `total + art_starts`. If
initialization fails, inspect `error.detail.step` and the request counters.
Use `include_fault=true` to recover `library_result` from the overview before
destroying the world. Acceptance uses scope `library` with
`library_initialization` and `context_identity=not_run`.

To check the default entry and then reopen the installation by ID, run

~~~bash
python3 -B code/tests/integration/initialization_timeout.py --check-installed-art \
  --entry library --cycles 2 --apk "$APK" --library "$LIBRARY" \
  build/duckemu_mcp --android-env "$ENV_DIR"
~~~

### Attach an Application before onCreate

With `--android-env DIR`, set `"entry":"attach"` in `dd_case_prepare` to let
the APK use its own package Context in `attachBaseContext`. Optionally supply
`library` to validate a standard ARM64 library or an exact asset member.
The APK controls loading and any writes to its data directory. HostAppProcess
uses the declared component factory through LoadedApk, sets the initial
Application and opens a session without calling either onCreate callback.
The result reports `application_attached=true` and `application_ready=false`.
Use `dd_application_context` for subsequent queries in that session.
Deploy a matching helper JAR. An older helper rejects `--serve-attach`.

For both `attach` and `application`, omitting `library` keeps installation
checks in place and returns JSON `null` in `installation.target`. An empty
string or explicit `null` is invalid. Selecting a member leaves the native
library layout and search path unchanged. With `--android-env`, the integration
check below takes `--apk` for both `--entry attach` and `--entry application`.
You can omit `--library` for either entry.

Both PackageIdentityApplication fixtures check the process timestamps and the AndroidNSSP
provider inside `attachBaseContext`. Use `android:usesCleartextTraffic="false"`
and `"true"` in separate manifests without a network security XML resource.
Expect `DUCK_ART_PROCESS_BINDING_OK` with ordered timestamps and matching
policy and manifest flags. This check does not open a connection.

To exercise native registration **during** attach, compile
`code/tests/fixtures/installed_art/AttachNativeApplication.java` together
with `code/tests/fixtures/dex/OptionalFeature.java` for API 35. Use
`org.duckdroid.art.AttachNativeApplication` as the application class with
the default factory and `android:extractNativeLibs="true"`. Build the
`jni_optional_class` target and sign a test APK containing
`lib/arm64-v8a/libjni_optional_class.so`. The application calls
`System.loadLibrary` from its own class loader. The library registers
two methods and calls both in JNI_OnLoad. The application then verifies
both methods again with different inputs and emits
`DUCK_ART_ATTACH_NATIVE_OK add=5 sum=100`. Its onCreate throws.

~~~bash
python3 -B code/tests/integration/initialization_timeout.py --check-installed-art \
  --entry attach --cycles 1 --apk "$APK" \
  build/duckemu_mcp --android-env "$ENV_DIR"
~~~

For a negative control, package the same library only under
`assets/libjni_optional_class.so`. Use that exact member in
`dd_case_prepare` with `entry=attach`. Selecting an asset does not add
it to the native library search path. Check that the application reports
`UnsatisfiedLinkError` during attach and no Context is accepted.

For a signed test APK, use the nested Application
`org.duckdroid.art.PackageIdentityApplication$AttachAssets` from the installed
ART fixture with the default component factory. Include `assets/attach.txt`
containing the ASCII text `duckdroid-attach` followed by one LF and the
ARM64 test library at `assets/libjni_art_context.so`. Start with a fresh
installation. The fixture reads that asset, writes the private file only
if absent, reopens it and checks the bytes. After Android publishes the
Application, package-name queries check the saved instance, base Context,
ApplicationInfo, assets and class loader. The first successful check emits
`DUCK_ART_ATTACH_IDENTITY_OK` once per process. Its onCreate throws.

~~~bash
python3 code/tests/integration/initialization_timeout.py --check-installed-art \
  --entry attach --cycles 2 --apk "$APK" --library assets/libjni_art_context.so \
  build/duckemu_mcp --android-env "$ENV_DIR"
~~~

Deployment mode records the [framework event timeline](#framework-event-timeline)
and [Java calls and ART method events](#art-method-tracing) by default for
attachment. These records use separate files under `$ENV_DIR/analysis/` unless
the server owner specifies a different directory for the timeline.

### Inspect an installed Application through MCP

For an Android deployment, explicitly set `"entry":"application"` in
`dd_case_prepare`. This entry starts the Application and verifies its Context.
If supplied, `library` must select a standard ARM64 library. The application
controls loading. The fixed-installation `--installed-art` server
continues to use its configured Application and does not accept `entry`.

For a fixed APK, use
the standalone worker options from the Bash array above, without its first
element. The server owner supplies these arguments at startup. An MCP
request cannot change the worker command, APK or mounted roots.

~~~bash
cmake --build build --target duckemu_mcp duckemu_worker --parallel 1
build/duckemu_mcp "${art[@]:1}" --art-startup-timing --runtime-loaders
~~~

With discovery enabled, `dd_case_overview` with `include_java=true` includes
`java.application` after a successful import. Compare `loader_object_id` to
the primary row's `object_id` in `java.class_loaders`. The attached Application's
`object_id`, its `context_object_id` and the loader object ID are session handles.
`class_name` and `defining_loader` describe the attached Application and its
defining scope. A snapshot makes no ART requests.

Use either `--installed-art` with its worker options or `--android-env DIR`
last to expose `installed_art`. The bare server has no cases. Each service
supports one live `installed_art` world. A second is refused with
`CASE_FAILED` and step `installation_busy`. Release the first world before
reusing the installation. This also applies after a failed launch.

For a fixed APK, send the following `tools/call` parameters in order. To run them as a file,
save one JSON object per line and use
`build/duckemu_mcp --calls "$REQUESTS" "${art[@]:1}"`.

~~~jsonl
{"name":"dd_case_prepare","arguments":{"case":"installed_art","world":"app","history_memory_bytes":"0"}}
{"name":"dd_case_overview","arguments":{"world":"app","include_java":true,"include_host_memory":true}}
{"name":"dd_case_run","arguments":{"world":"app","include_acceptance":true}}
{"name":"dd_application_context","arguments":{"world":"app"}}
{"name":"dd_application_context","arguments":{"world":"app"}}
{"name":"dd_case_overview","arguments":{"world":"app","include_java":true,"include_host_memory":true}}
{"name":"dd_case_destroy","arguments":{"world":"app"}}
~~~

Preparation creates a runtime with deferred ART and no mapped application SO.
The response includes `art_first_request_timeout_us`, the cold request budget
from the service's `--init-timeout-us N` (positive decimal microseconds,
default 120000000). Leading zeroes are decimal. The service passes the same
value to the child. The tool argument `dd_case_prepare.init_timeout_us`
applies only to preparation. The accepted preparation budget is returned in
`initialization.timeout_us` (on failure, `error.detail.initialization.timeout_us`
once preparation has begun). The installed case also reports
`art_startup_timing` and `fault_report=pending` before launching a child.
A later `dd_case_run` starts the cold request.
The first overview leaves the worker unstarted. Run requests the Application
twice and compares identities. Its `first_context_us` includes child startup
and framework initialization. `repeat_context_us` measures the second lookup
in the same session. A run consumes the entry even on an ART failure. The
second run returns `ALREADY_RUN`. A failed Application launch automatically
reports available startup diagnostics in `dd_case_run.error.detail`. Retrieve
them again with `dd_case_overview` and `include_fault=true` before destroying
the world. The original worker stderr can contain additional framework logs.
This Application entry checks startup and process lifetime only. Use the JNI
fixture above for native initialization and registered calls. The `syscalls` summary carries
`scope=mcp_instance_only`. Counts and `clean` apply only to the recorded
server-side runtime activity. The ART worker has a separate runtime, so
a zero count and `clean=true` can accompany a failed Application launch.

On `dd_case_run` and `dd_case_overview`, set `include_acceptance` to true
to read `acceptance`. A failed run with `CASE_FAILED` carries it under
`error.detail`. Other cases return null when requested. Omit the flag for
the default response. Scope `application_context` reports `context_identity`
as `not_run`, `passed` or `failed`. Success leaves L7 `insufficient` because
identity alone does not verify DEX, assets and signing information. A
stopped Application session reports L7 `failed`. L1 through L6 and L8
remain `not_run`. With `include_java`, overview also reports live JNI
`local_refs`, `global_refs` and `weak_global_refs` in the server runtime.
Imported Java objects and ART process memory have separate counters.
`java.class_loaders` lists the parent, source, loader type, exported
object ID, class count, live imported objects and native registrations
for each known scope. Unscoped sessions return an empty array.
`peak_imported_objects` and `released_objects` cover the session.

`dd_application_context` is available only for the Application entry of
`installed_art`. Pass the prepared `world` (default `emu`). Each call verifies the
Application and reads `getPackageName()`, `getPackageCodePath()` and
`getApplicationInfo()` from the live Context. The runtime compares the first
two results with the corresponding fields in ApplicationInfo and verifies the
UID against `Process.myUid()`. An Android deployment also checks the package
name, UID and all five paths against the installation. An installation mismatch
reports `step=verify_installation`, `field`, `expected` and `actual`.

The response contains `world`, `same_context`, `package_name`, `uid`,
`source_dir`, `public_source_dir`, `data_dir`, `device_protected_data_dir`,
`native_library_dir` and `lookup_us`. The elapsed time includes string
conversion and excludes MCP serialization. A normal lookup takes 13 ART
requests, including the release of the temporary ApplicationInfo ID. With
`--runtime-loaders`, the lookup also resolves `getApplicationContext()` and
checks the package loader, for 15 requests when both roles share one object
or 16 with a separate Context. A pre-existing JNI alias retains its ID and
skips the release. Application overrides can execute during these calls.

To check one permission on the same live receiver, add a `permission` string,
for example `"permission":"android.permission.CAMERA"`. It must contain 1 to 1024
UTF-8 bytes without ASCII controls, spaces or DEL. The call adds one ART request
for `Context.checkSelfPermission(String)`. Only this form returns
`permission_check` with the original `name` and a boolean `granted`.
A denial is a successful query. A Java exception or unexpected return value
fails the lookup.

With `provider_authority`, the same Context supplies the PackageManager for
`resolveContentProvider(String, 0)`. Pass one bare authority of 1 to 1024
UTF-8 bytes without ASCII controls, space, DEL or `;@:/?#`. The optional
`provider_info` field is null for a miss or contains `package_name`, `name`
and the returned `authority`. A match normally adds six ART requests and
a miss adds three, including one batch release of temporary IDs. Existing
JNI aliases remain live. This option can be combined with `permission`.

An unrun instance returns `NOT_RUN`. Another case returns `NOT_EXPOSED`.
A failed lookup returns `CASE_FAILED` and consumes this session's ability to
query the Application. After a failed run or query, further reads return
`INSTANCE_STOPPED`. Destroy the instance before preparing a new one. A
destroyed world returns `NO_INSTANCE`.

#### Framework event timeline

The standalone `duck.py apk` command accepts `--diagnose-exit` with
`--android-env` and a fresh `--log-dir`. It writes worker events to
`runtime.tsv` and prints an `exit_diagnostics` object even for guest
termination. The launcher checks stream continuity and correlates a local
signal with the worker's termination report. It leaves the trigger unknown.
If a valid stream ends without the worker result, its state stays
`incomplete`. The launcher reports the row count and, when available,
`main_pending` for the initial main thread's last deferred call with no
matching completion. A corrupt or discontinuous stream is excluded.
The child summary follows the sender's most recent direct fork across exec
images until the first stop request, child outcome or sender signal.
A later exec event during teardown is reported separately as `exec_after_stop`.
`other_main_reads` counts completed reads by other main-image threads up
to the group stop. Positive byte totals are grouped by descriptor source.
No ordering between different threads establishes a data dependency.

With `--android-env`, each prepared world gets a private
`$ENV_DIR/analysis/art-XXXXXX.tsv` by default. The prepare response and
ordinary overview include `monitor.directory="analysis"` and `monitor.file`.
Use `--art-monitor DIR` to select an existing writable directory outside
all guest roots. In this case the response omits the directory name.
For fixed installations (`--installed-art`), monitoring requires this option.

~~~bash
mkdir -p "$RUN_LOGS"
build/duckemu_mcp "${art[@]:1}" --art-monitor "$RUN_LOGS"
~~~

`dd_case_prepare` returns `monitor.file`, a unique basename in that directory.
Use `tail -f "$RUN_LOGS/$FILE"` while the first request is outstanding.
A file creation failure stops preparation at `art_monitor`. The service never
accepts an output path in tool arguments. Files are created with mode 0600
and retained after destroy. Use matching server and worker builds.

Consult `monitor` on a successful run, `error.detail.monitor` on a failed run
or `dd_case_overview`. Fixed-installation overviews require `include_fault=true`.
The scope is `framework_events`. The timeline covers the ART worker and
server checkpoints. For a deployed library, set `library_monitor=true`
during preparation to include the native instance and its fork and exec
images under `source=mcp`. This disables implicit child trace files.
`mcp_images` and `mcp_syscalls` then count images and completed system
calls across that tree. The separate `mcp_instance_only` summary still
covers the main instance only. A library may complete without starting ART.
`deferred` precedes launch, `active` awaits the worker report and `reported`
means the server received the final counters. `incomplete` covers missing
counters (including early input errors), invalid receipts and detected write
errors. Check `input_error`, `fault_report`, `mcp_write_errno` and
`worker_write_errno` where present. Do not interpret missing counts as zero.
`mcp_rows` is a snapshot at response time. Later queries can add rows.
`worker.rows` counts attempted rows through teardown, `images` includes
fork and exec images, and `syscalls`, `errors`, `degraded` and `unsupported`
count published system calls across those images. An errno can coincide
with any support level. A failed call may be an expected probe.

The TSV columns are `source seq mono_us image pid tid category operation status value related`.
Use file order for the combined stream and `source` plus `seq` for references.
Each writer numbers rows from 1. `mono_us` uses the host monotonic clock.
A checkpoint records receipt by the server. Concurrent callbacks may arrive
in a different order from guest issue order. Zero denotes an unavailable
guest identity. Image 1 is the main executable. An exec can reuse a PID.

| Category | What the row records |
| --- | --- |
| `session`, `art`, `startup`, `worker` | Context operations, transport, accepted startup markers, guest execution result, host wait status and fault receipt. |
| `process` | Image creation with parent PID, fork or exec with target PID and image, child status with PID, and thread group stop with exit code or signal. |
| `thread`, `memory` | Thread transitions carry the creator TID (zero for the main thread of each image) and event ID. A completed timer wait publishes `runnable` before its deferred SVC result. Memory operations carry the byte count when available. |
| `loader` | Top-level IFUNC resolution. For `ifunc`, value counts committed slots and related gives the plan size. For `ifunc_readback`, value counts matching slots and related gives the number written. |
| `module`, `library` | Module events and their IDs. Match `soname` and `mapped` by image and ID to compare the ELF name and the mapped SO basename. Virtual modules lack file mappings. Mapping precedes linking and initialization. |
| `dlopen_request`, `dlopen_stage`, `dlopen_candidate`, `dlopen_needed`, `dlopen` | Guest load requests, stage transitions, search results, dependencies and final outcomes. See [Dynamic load diagnostics](#dynamic-load-diagnostics). |
| `dlopen_scope`, `dlopen_owner`, `dlopen_link` | Namespace selection, registered candidates and direct links. The value is an image-local namespace ID. |
| `jni` | JNI diagnostic events. |
| `app_path` | [Application paths](#application-paths) with a run-local name number and operation. |
| `app_lookup` | Failed named lookups and selected access errors. The category and name number match the preceding `app_path` row. |
| `app_file` | [Application file I/O](#application-file-io) with a path category, outcome and operation-specific value or errno. |
| `app_transfer` | Effective byte count requested for a read or write when known. Join with the preceding `app_file` row for the actual result. |
| `vfs` | Missed lookup reported by the handler. The path prefix selects an area, such as `app_data` or `app_install`. Match the related issue sequence to the system call. The area alone cannot establish ownership or prove a required file is absent. |
| `svc_pending` | Deferred call before completion. `timed` or `untimed` describes the scheduler deadline at this observation. Match `image` and `related` to a later `svc` row. A missing completion alone cannot prove deadlock. |
| `svc` | Completed system call name, support level, positive errno or zero, and per-image issue sequence. Host calls and unknown traps have generic names. Pending calls may never publish a completion. |
| `wait_result` | Signed wait4 result, mode (`poll` or `blocking`) and requested PID in `related` (zero for a nonpositive selector). |
| `pipe` | Run-local pipe inode in `value` at creation, suspension or completion. Match `source`, `image` and `related` to the issuing call. |
| `write_result` | Signed pipe write or writev result. Match the corresponding `pipe` row in the same source and image by `related`. |
| `read_result` | Signed read or pread64 result outside the app path classes. Status identifies the descriptor source when available. Join the issue sequence in `related` with `svc` in the same image. |
| `svc_option` | Selected ABI classes for socket creation, Unix peers, signal dispositions, memory advice and prctl gaps. Join with the `svc` row on `image` and `related`. |
| `android_log` | Guest log writer receipt. Operation names the buffer or `discarded`. Status is the priority, `binary` or `unknown`. Value counts accepted payload bytes without the 11-byte header. Join on `image` and `related`. |
| `signal` | Successful supported local request, signal number and target PID for `kill` or TID for `tkill` and `tgkill`. |

A nonempty top-level IFUNC plan reports `started` and one of `completed`,
`stopped`, `exited` or `failed`. Resolvers run in order. Each normal return
writes the address plus its relocation addend before the next call, using
the remaining scheduling quantum. A stop with no group exit cancels an
outstanding call. Only committed slots are read back when monitoring is
enabled. The readback row is omitted for zero writes. `matched` requires
the whole plan to match and `incomplete` includes partial execution or
unreadable slots. This checks storage against actual return values. It
does not independently establish which implementation the resolver should
select. Nested guest `dlopen` calls have separate diagnostics.

For `process/exec`, `preparing` marks submission of a replacement image.
`ready` marks the successful transition and `rejected` marks a failed
candidate that never entered. The old image emits these events with the PID
and candidate image ID. A pending transition at the time of a signal cannot
establish why the signal was sent. `process/child_signal` records the sender,
signal number and target PID only when starting to stop a live direct child.
A zero-signal probe or an already finished child does not produce this row.

A `wait_result` of zero for a nonblocking wait means no matching child
status was ready. A positive result identifies a child. Check the outcome
separately to distinguish a stop from exit or signal termination.
`read_result` uses negative errno on failure. Classified reads use
`app_file` with a positive errno on failure. A successful zero-byte
read alone cannot distinguish EOF from a zero-length request. The read
source is captured at descriptor lookup before blocking. Pipe, socket,
event, timer, stdio and directory have distinct classes. Other descriptions
use the device kind or guest path prefix (`proc`, `sys`, `device`, `system`)
and fall back to `file`. For entries under `/proc`, a fixed set of common
leaf names produces subcategories such as `proc_maps` and `proc_status`.
These classes do not identify the task, original path spelling, data
contents or the code consuming the bytes. Other proc files remain `proc`.
Missing descriptions remain `unclassified`. Only
names classified by the application I/O rules use `app_file`.

A `process` row with operation `wait4` records the raw Linux wait status
in `value` and the child PID in `related` after the parent receives a status
word. The `tid` is the original waiter, including when the call blocked.
A null output pointer, an unsuccessful copy or a poll without a
result emits no such row. A `stopped` child remains waitable after resume.
A `reaped` status is terminal and can include a runtime error exit.
For an already traced child, `PTRACE_O_TRACEEXEC` applies to the next and
subsequent successful execs until cleared or detached. The stop changes
from `0x57f` to `0x4057f`. The SIGCHLD notification still reports SIGTRAP.

`last_local_signal_request.worker_seq` indexes the last such main-image
request with an explicit target. A signal request alone does not establish
termination. For example, the scheduler can publish `group_stop` before the
calling thread publishes its syscall completion. Compare the result with
`guest_signal` and independently check `art_shutdown` for the host outcome.
An exit code alone cannot identify the sender or the guest's reason.

Recording is unsampled for the subscribed events, even with
`history_memory_bytes="0"`. The TSV uses synchronous append writes without
a total file size cap. Budget for disk space, path tracking and timing effects. A short write can leave
a partial line. The monitor omits raw arguments, paths, addresses, symbol
names and buffers. It does not capture every instruction, private decision,
JNI call or library unload. Other diagnostic channels have their own policies.

#### Application paths

A monitored V7 or later worker reports `monitor.app_paths` at teardown. On a failed
run, look under `error.detail.monitor`. For a fixed installation use
`dd_case_overview` with `include_fault=true`. V4 through V6 reports omit this object. Check the
monitor state before interpreting counts.

| Field | Meaning |
| --- | --- |
| `records` | Attempted `app_path` rows, including both sides of an eligible rename. |
| `unnumbered` | Rows with value zero when no ID could be assigned. Never group these together. |
| `unique_paths` | Distinct numbered names published across all images in the run. |
| `misses` | Numbered name lookups that also reported a missing path. |
| `paths_with_misses` | Distinct numbered names with at least one such miss. |
| `pending_paths` | Names without a qualifying success after their latest miss. |
| `first_pending_worker_seq` | Smallest Worker `seq` among those latest `app_path` misses. Omitted when none remain. |
| `pending_by_reason` | V8 and later count each name by its latest unresolved miss. All four counts add up to `pending_paths`. V7 omits the field. |

Find that Worker row in the TSV. Select `app_path` rows with the same
positive `value` to follow that normalized guest name across images. For
each operation, join `svc`, `vfs`, `app_lookup` and any `app_file` row on `image` and
`related`. Read the positive errno or zero from `svc.value`. The same
system call may produce several rows. Count it once.

`operation` uses the [file categories](#application-file-io) below.
`status` normally names the syscall. A successful `openat` with both
`O_CREAT` and `O_EXCL` uses `create_exclusive`. A plain `openat` does
not say whether a new file was created. Renames label the two names
`rename_from` and `rename_to`. A missing side gets the suffix `_missing`
according to the VFS lookup result. A missing parent can also cause this.
Empty-name descriptor checks use `stat_fd` or `access_fd`.

V8 and later write an `app_lookup` row after each numbered miss. Read its `status`
to see which part of the lookup failed. The VFS uses the original path walk
and keeps the syscall errno. If all layers miss, an unresolved link target
takes priority over a missing leaf, which takes priority over a missing parent.

| Status | Evidence |
| --- | --- |
| `missing_leaf` | The parent was reached and the final name was missing. |
| `missing_parent` | A directory component was missing, including in a parent-only lookup for creation. |
| `link_target_missing` | A component introduced by a symbolic link was missing. A missing child after a resolved directory link is classified separately. |
| `unknown` | The lookup reported absence without identifying a component, for example a whiteout. |

For single-name operations the same row can report `read_only`, `access_denied`,
`not_directory` or `symlink_loop`. These errors neither add nor clear pending
misses. A failed rename only identifies a missing operand when its lookup
establishes which side failed. A later lookup could see different contents.

A successful named `openat`, `mkdirat`, `newfstatat`, `faccessat`,
`faccessat2`, `readlinkat`, `fchmodat` or rename destination clears the
pending observation for that name. Completion order determines the result.
A later miss starts a new pending observation. A read through an existing
descriptor can succeed after unlink and does not clear a miss. A pending
name alone does not establish a missing dependency or explain termination.

The Worker holds one in-memory entry per distinct normalized application
path until the monitor is destroyed. The new rows and counters contain no
path strings. Separate verbose traces may still contain paths. The names
are lexical. Different links to one inode may get different numbers and
a reused name keeps its number. Descriptor operations use the name at open,
including after duplication or rename. Counts exclude other prefixes,
calls rejected before path classification and loader-internal host reads.
An application category cannot identify the caller.

#### Application file I/O

In the TSV, match an `app_file` row to its `svc` completion using the
same `image` and `related` (the per-image issue sequence). The two rows
have different `seq` values. A missed lookup can also have a `vfs` row.
Count the system call once. These extra rows do not change syscall totals.

| Guest operation | Success status | Success `value` | Failure status |
| --- | --- | --- | --- |
| `openat` | `opened` | 0 | `open_failed` |
| `read` | `read` | Bytes returned, including zero at EOF | `read_failed` |
| `pread64` | `pread` | Bytes returned, including zero at EOF | `pread_failed` |
| `write` | `write` | Bytes written | `write_failed` |
| `pwrite64` | `pwrite` | Bytes written | `pwrite_failed` |
| `writev` | `writev` | Bytes written across all segments | `writev_failed` |
| `lseek` | `seek` | Resulting absolute file position | `seek_failed` |
| `ftruncate` | `truncated` | Requested file length | `truncate_failed` |
| `fsync`, `fdatasync` | `synced` | 0 | `sync_failed` |
| `close` | `closed` | 0 | `close_failed` |
| File-backed `mmap` | `mapped` | Requested length in bytes | `map_failed` |

Failures carry a positive errno. A mapping can overlap another mapping.
Its length does not measure bytes read, pages touched or resident memory.

For reads and writes with a known length, the next row is `app_transfer`.
Its `value` is the request in bytes after the per-call limit of `0x7ffff000`,
summed over all segments for `writev`. A successful call is `complete` if it
transferred this many bytes and `short` if it transferred fewer. EOF can
produce a short read. A rejected call has status `failed`. Rejections before
the length is known, such as an unreadable vector table, omit the transfer row.

A monitored V9 or later worker reports `monitor.app_writes` at teardown. It counts
`calls` to the three write operations on classified paths, including
`failed` calls and successful `short_writes`. The sum `written_bytes`
includes partial writes and may count overwritten bytes more than once.
When either kind of incomplete write occurs, `first_incomplete_worker_seq`
points to its first `app_file` row. Older reports omit this object.

For a traced application SO mapping, a positive `value` on the `library`
row with status `mapped` identifies the same normalized name as `app_path`
in this worker. Zero indicates no association. The `related` field on both
`library` rows remains the module ID. Match it within the same image to
compare the mapped basename with the ELF SONAME. A name may be reused
after replacement. Verify file contents separately when identity matters.

`operation` classifies the guest path. Under `/data/app/`, a `base.apk`
leaf is `base_apk`. Under that prefix and `/data/user/`, `/data/user_de/`
or `/data/data/`, other `.apk`, `.so` and `.dex` suffixes give `apk`,
`so` and `dex`. Remaining paths give `app_install` under `/data/app/`
and `app_data` elsewhere within those prefixes.

Open failures use a normalized name when available. Descriptor operations
use the path held by the open file description. Calls rejected before
classification, anonymous mappings and loader-internal host reads have
no `app_file` row. The row contains no path, descriptor, address or file
contents. Categories do not establish the file owner, the calling library,
or whether the application consumed the expected data.

#### System call options

The optional `svc_option` row carries a fixed classification in `status`.
Read the result and positive errno from the original `svc` row. Each
completion still counts only once. Gap references point to the completion.

| Operation | Status | Value |
|---|---|---|
| `rt_sigaction` with a decoded action and valid signal number | `query`, `default`, `ignore` or `handler` | Signal number (1–64) |
| `socket` | `AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK` or `other` | Stream 1, datagram 2, raw 3, sequenced packet 5 or unknown 0, after removing close-on-exec and nonblocking flags |
| `connect` with a reported path miss | `log_writer`, `log_reader`, `log_control`, `resolver`, `zygote`, `dev_socket` or `other` | 0 |
| Successful `connect` to the guest log writer | `log_writer` | 0 |
| Failed `clock_gettime` or a negative clock ID | `clock_id` | Signed 32-bit clock ID, with no output address |
| Failed `madvise` or any `MADV_FREE`, `MADV_WIPEONFORK` or `MADV_KEEPONFORK` request | Known advice name, `invalid_minus_one` for a signed int of -1, or `other` | 0 |
| Degraded or unsupported `prctl` | Known option from the guest ABI table or `other` | 0 |

A signal row describes the request. Check the completion for errors.
Copying the old action out can fail after installing the new action.
A handler registration alone does not establish delivery or invocation.
No handler address, mask or signal frame is recorded in this row.

The peer category only identifies the requested system pathname.
It does not establish why the guest stopped. No user-supplied endpoint
name, option value, address or message body is copied to these rows.

#### System call gaps

A monitored V6 or later worker returns `monitor.syscall_gaps` in its final report.
Read it from `error.detail.monitor` on a failed run or from `monitor` on
`dd_case_overview` (add `include_fault=true` for fixed installations).
Earlier receipts omit the field.

Each entry in `entries` groups one system call `number` and `status`
(`unsupported` or `degraded`). It includes `name`, `count`, `first_worker_seq`
and `last_worker_seq`. Look up those sequence numbers in the TSV with
`source=worker` and `category=svc`. The `related` column uses a separate
event sequence. The first 16 distinct pairs retain their counters in order
of first observation. Calls for additional pairs increment `omitted_calls`.
The sum of entry counts and omitted calls equals `worker.unsupported` plus
`worker.degraded`. A supported call returning an errno contributes to
`worker.errors` only among these counters. Check the surrounding events to
assess whether a gap affected the application.

#### Dynamic load diagnostics

After the monitored worker reports, `monitor.dlopen.requests` counts calls
entering the guest dynamic loading service, including main-program handles.
`failures` counts calls returning an error. A process can terminate during
a call, so subtracting failures from requests can overstate successes.
Older receipts without these fields omit `monitor.dlopen`.

For a failure, use `first_failed_request_seq` or `last_failed_request_seq` to
find the Worker request in the TSV. These two IDs follow failure completion
order. A constructor can start another request and finish later than that
nested call. `last_failed_stage` and `last_failed_depth` describe the last
failure across all images. Inspect each request separately before drawing
conclusions about a particular SO. For example, set `REQUEST` to a reported
sequence and `FILE` to the full path of the monitor file.

~~~bash
awk -F '\t' -v id="$REQUEST" 'NR==1 || ($1=="worker" && (($7=="dlopen_request" && $2==id) || ($7~/^dlopen/ && $11==id)))' "$FILE"
~~~

- `dlopen_request` records the basename of a requested SO and its form
  (`name`, `absolute`, `relative` or `main`). Its Worker sequence is the
  request ID. Subsequent load rows carry that ID in `related`. Stage, candidate,
  dependency and terminal rows use `value` for the dependency depth, with zero
  for the original request.
- `dlopen_candidate` records resolver results, reuse, namespace denials or
  a skipped relative path. Multiple candidates can be tried. The file
  resolver's `not-found` means it returned no eligible file for that attempt.
  A later candidate can still succeed. A registered filename with a
  different ELF name produces `registered_file / different_soname` if
  visible, or `different_soname_not_visible` if it is also outside the
  current namespace's visible modules. An exact ELF name outside that set
  produces `soname / not_visible`. A later `registered_file / reused`
  confirms reuse by mapped filename. An `ambiguous` result means that
  more than one visible module matched and no handle was selected.
- `dlopen_needed` identifies a dependency by its SO basename when available.
  Follow the rows at its depth to see how far loading progressed.
- `dlopen_stage` with `entered` shows the active step. On failure a second
  stage row carries the returned error and the innermost failing depth.
  `lookup` covers name or path resolution. `namespace_access` records an
  exhausted search in which at least one resolved candidate was denied.
  The other stages are `request`, `read`, `parse`, `map`, `tls`, `dependency`,
  `relocate`, `phdr`, `ifunc` and `constructor`.
- `dlopen` holds the terminal result. Filter out `ok` when counting failures.
  A successful handle can refer to an existing module. The call does not
  establish that JNI initialization or application startup succeeded.

The monitor omits raw paths, namespace names, error messages and symbol
names. An earlier failed request cannot establish the reason for a later
termination.

##### Namespace lookup

From V10, `monitor.dlopen.last_failed_lookup` is present when the last
failed request ended in `lookup` or `namespace_access` with a recorded
namespace selection. It describes the innermost failed lookup, including
a failing dependency. A later successful request preserves this evidence.
A later failure without a namespace lookup clears it. Earlier report
versions omit the object.

| Field | Meaning |
| --- | --- |
| `scope_worker_seq` | Worker sequence of the corresponding `dlopen_scope` row. |
| `namespace_id` | Initial namespace for that lookup. |
| `hidden_candidates` | Count of `dlopen_owner` rows with status `not_visible`. The same module can be checked more than once. |
| `links_checked` | Direct links considered, including skipped links. |
| `links_searched` | Direct links followed. Zero with a positive checked count means all considered links filtered this name. |

Use the same image and request ID when reading these three row types in
order. Their `value` is an opaque namespace number scoped to this image.
Never use it as a guest handle or compare it across runs.

- `dlopen_scope` begins a namespace search. Its operation is `explicit`
  for a supplied namespace handle, `caller` for a calling module,
  `anonymous` or `default` for fallback selection, or `dependency` for a
  DT_NEEDED edge. The status is `default`, `regular` or `class_loader`,
  with isolated variants `isolated_default`, `isolated` and
  `isolated_class_loader`. A dependency starts its own scope at the depth
  of its lookup stage. Host-only searches have no scope row.
- `dlopen_link` identifies the target of each direct link checked after
  local lookup. The loader searches an `all` or `listed` target and skips
  an `unlisted` target. Each `searched` row selects the space for the
  following candidates. A `skipped` row does not select it.
- `dlopen_owner` identifies the primary namespace of a registered
  `soname` or `registered_file` candidate. Zero means that no primary
  namespace ID is available. Its status is `local`, `inherited` or
  `not_visible` relative to the space being searched. A visible filename
  still has to satisfy the filename reuse rules. Check the subsequent
  candidate and terminal results before concluding that reuse succeeded.

#### Reopening a mapped filename

Both linker entry points reject unknown mode bits through `dlerror()`.
`RTLD_NOLOAD` only finds a visible loaded image, including through direct
namespace links. It never maps a new image. In executable mode the linker
passes the original guest stack's `argc`, `argv` and `envp` to both
`DT_INIT` and `DT_INIT_ARRAY`, including libraries opened after startup.
Library-only mode has no executable stack and passes zeroes.

With Android linker namespaces configured, an explicit guest path goes
through overlay and namespace checks. Without that configuration, paths
use host resolution. Both modes compare the open file's device and inode. Renaming a
library or reaching it through a hard link keeps the handle. Replacing it
with a different file at the same path leaves the old handle valid and
requires a separate load. For an APK, reuse also requires the same indexed
member. A path lookup with `RTLD_NOLOAD` checks identity without parsing
a new ELF or running constructors.

DuckDroid2 supports a bare `dlopen` request for the filename of an
already loaded library, even if its ELF `DT_SONAME` differs. For example,
after loading `/app/lib/feature_arm64.so` with SONAME `libfeature.so`,
a caller may reopen `feature_arm64.so` once the file is no longer in the
search path. This compatibility rule works with monitoring on or off.

- The usual SONAME, path and namespace link resolution takes precedence.
  Only an exhausted search with no denied candidate or other resolver
  error permits filename reuse. Errors reading or loading a found file
  are returned to the caller.
- Match the last component of the canonical guest path, or the mapped
  path when there is no guest identity. Only one fully loaded, nonvirtual
  module may match. The module must be local or explicitly inherited.
  A namespace link does not export alternate filenames.
- Return the existing handle without repeating relocation or constructors.
  The registered SONAME remains unchanged. Paths, forced loads and
  `DT_NEEDED` resolution skip this additional lookup.

#### Terminal memory faults

On `CASE_FAILED`, inspect `dd_case_run`'s `error.detail`. To read the saved
record again before destroying the world, call `dd_case_overview` with
`{"world":"app","include_fault":true}`. The option defaults to false.
The query neither starts ART nor resumes the guest. A failed installed
Application session reports `takes_calls=false`. Destroying it drops its record.

`fault` is null when no terminal memory fault was captured. Otherwise
`source` identifies `runtime` or `art_worker`. `tid`, `pc`, `uc_error`, `access`,
`address` and `size` describe the failed backend access. A split instruction
can report a subaccess, such as one byte of a cross-page store. Addresses
are hex strings and sizes are bytes. `checked_address` is the first address
checked on the problematic page, or the last part checked. `runtime_perms` and
`backend_perms` use read/write/execute bits 1/2/4. Zero is a mapped page
with no permissions. Null means absent or unknown. Check `mapping` first.

| `mapping` | Observation |
|---|---|
| `unmapped` | Neither map covers the checked address. |
| `backend_missing`, `runtime_missing` | Only the other map covers it. |
| `permission_mismatch` | Both maps cover it with different permission bits. |
| `access_denied` | Both have the same permissions and deny this access. |
| `consistent` | Both maps allow the whole access. The local check cannot explain the failure. |
| `unavailable` | Missing mirror, unsupported alias, invalid range or query failure. |

Only `consistent` triggers a full coverage and permissions comparison for
the faulting CPU. `mirror` is then `match`, `mismatch` or `unavailable`.
Other results use `not_run`. This check does not compare bytes, TLB entries
or host pointers. A missing mapping alone cannot identify the cause.

For built-in ART, `fault_report` starts as `pending`. A failed process
launch reports `unavailable` in MCP without an `art_shutdown` record.
When the reporting channel is available, the child can send
one packet via a private nonblocking Unix socket. V1 uses 88 bytes. V2 adds
one 64-bit word for the guest termination signal (1 through 64).
With an identified local SIGKILL, V11 appends six 64-bit words to V2
(144 bytes total) and monitored V12 appends them to V10 (1104 bytes total).
They carry the call kind (1 for kill, 2 for tkill, 3 for tgkill), guest
sender PID and TID, target PID and TID, and an exec forwarding bit.
An absent target argument uses UINT64_MAX. Zero is a distinct kill target.
Older formats still decode without a source. Use matching binaries because
an older receiver rejects newer packet versions.

`received`
indicates a fault, `none` confirms no memory fault, `missing` no packet, `invalid` a rejected
packet and `unavailable` no channel. A reaped worker adds `art_shutdown`
with the action, observed exit code, signal and wait time. Neither a timeout
nor a connection error alone produces a memory fault. No guest payload is
sent through this channel.

#### Startup failure diagnostics

For an installed application, inspect `dd_case_run` at
`error.detail.input_error`. Before destroying the instance, query
`dd_case_overview` with `include_fault=true` to read back the same
`input_error`. The worker reports the first observed input failure before
guest execution. Preparing the instance does not open the files.

| `option` | `reason` | Check |
|---|---|---|
| `--apk-install` | `open_failed`, `read_failed`, `invalid_record` | File accessibility, JSON, user 0, application UID, ABI and installed paths |
| `--installed-art` | `open_failed`, `read_failed`, `invalid_boot_class_path` | A single line of absolute guest paths, without the helper JAR |
| `--property-file` | `read_failed`, `invalid_properties` | Readable `name=value` file. If provided, `ro.build.version.sdk` must equal `35` |
| `--linker-config` | `read_failed`, `no_matching_directory`, `invalid_configuration`, `unsupported_variable` | Readability and directory selection for the executable, section and namespace definitions, path variables |
| `--filesystem-root` | `dalvikvm64_unresolved` | VFS resolution of `/apex/com.android.art/bin/dalvikvm64` across the supplied roots |

`open_failed` includes `errno` when the system provides it. For example,
`{"option":"--apk-install","reason":"open_failed","errno":2}` identifies
an open failure with `ENOENT`. `no_matching_directory` means the file
was read but no `dir.*` entry matched the guest executable directory.
The runtime reports `ErrorCode::NoMatchingDirectory` for that case.
An absent `input_error` means no such failure was reported.

An input failure uses a separate 24-byte packet on the same channel.
The three 64-bit words carry the tag `0x44444603`, an
[issue identifier](../../src/runtime/jni/world/art_process.hpp) and a
system error number (zero when absent). The packet contains no paths,
file contents or stderr. A valid input report yields `fault_report=none`
and `fault=null`. The request still fails. `art_shutdown` records the
independent worker exit status. A pending Java stage does not prove that
the guest entered it.

Use matching builds of the worker, MCP server and `duck-host.jar`. In the
built-in Application mode, the parent receives eight main checkpoints plus
the call and return markers for `LoadedApk.makeApplicationInner` without requiring
a timing flag or a sampling thread. An older helper that
sends its normal handshake directly supplies no default stage information.
The standalone worker keeps its existing stdout protocol. External workers
and DEX-only runs do not participate in the Application startup protocol.

| Optional field | Evidence |
|---|---|
| `component_factory` | Selected factory and loader snapshot, also returned on successful `dd_case_run`. See [MCP fields](../mcp/README.md#application-组件工厂). |
| `pending_stage` | First stage with no observed completion. An incomplete `application_attach` also covers construction and setting the initial Application. |
| `guest_signal` | A validated guest signal from the worker. An exit code of 137 alone never sets it. |
| `guest_signal_source` | A validated terminal syscall, when known. Reported in both `dd_case_run` error details and `dd_case_overview` with `include_fault=true`. |
| `java_exception` | Type of a Throwable that escaped the Java startup method before the service loop. The original Throwable is rethrown. |
| `java_cause` | Direct target type of an exact `InvocationTargetException` wrapper. |
| `application_progress` | Latest Application checkpoint received during a failed handshake. The optional timing flag also enables main-thread observations. |
| `java_stack` | Main-thread stack samples during Application creation. See [Startup timing](#startup-timing). |
| `java_history` | Per-instance Java history files and write status in deployment mode. |
| `art_method_trace` | [ART method event counts](#art-method-tracing) for the startup window, enabled by default for deployed Application entries. |

For example, a guest SIGKILL before attach completes can yield
`pending_stage=application_attach`, `guest_signal=9`, `fault_report=none`,
`art_shutdown.exit_code=137` and `art_shutdown.signal=0`. The last field
describes the host process. These values establish the termination mechanism.
Check `guest_signal_source` for the effective `syscall`, `sender_pid`,
`sender_tid` and the original `target_pid` or `target_tid` arguments.
`via_exec` identifies a result propagated through a replacement executable.
A child reported by wait4 does not terminate its parent. All these IDs
belong to the guest. An absent source leaves attribution open.
The request alone cannot identify the component or condition that led to it.

Only the first handshake accepts a Java failure record after the first
checkpoint and before the final `D` or `O`. Each type uses at most 192
ASCII letters, digits, dots, underscores or dollar signs. Java reports unsupported names as
`unknown`. Exception messages and stack traces stay out of the record.
Missing records leave fields absent. Causes can include failures before
Java entry, exceptions handled within the application, other threads and
process termination before a record can be sent. The timeout result takes
precedence when the request expires. The library check also exposes these
fields under `initialization` when complete parent records are available.

#### Installed package cache

Only the format 2 deployment parent enables this private extension. It keeps
one host-side Parcel per installation. A cold worker uses the ROM's
`PackageParser.Package.writeToParcel` and `CREATOR` before collecting
certificates. It checks the package name, code paths and unbound UID, then
compares the round-trip bytes. Stub packages, parent or child packages,
preferred activity filters and split packages are excluded. Unrepresentable
objects keep the original parse and emit `cache=unsupported`.

On a write, an optional `Q` between `S` and `P` carries an unsigned big-endian
32-bit length followed by a binary payload of 1 byte to 4 MiB.
On a read the parent sends that length and payload before the first class
request. The helper confirms restoration with `H` between `S` and `P`.
The frame shares the handshake deadline. The ordinary reply limit stays at
8 KiB. A malformed frame or a missing read acknowledgement fails the
handshake. The helper reports `DUCK_ART_APK_PARSE source=archive` or
`source=cache`. Both paths call `collectCertificates(parsed, false)` before
binding fresh Application and Context objects.

After `V` and before `C`, a matching built-in parent can request a single
`F` frame via `duckdroid.art.factory`. Its big-endian 32-bit length precedes
up to 578 bytes. It contains only the declared factory (empty when absent),
selected factory and Context class loader names, separated by two tabs.
Names use the Java failure record character and size limits. The parent
accepts helpers without this frame and keeps the original startup deadline.

#### Startup timing

Use matching builds of the parent, worker and helper JAR. The deployed
`attach` and `application` entries enable timing. For fixed installations,
`--art-startup-timing` selects `--serve-profile`. The worker prefixes its
first handshake reply with `EJSPVCAD` for attach or `EJSPVCAO` for the full
lifecycle. Ordinary standalone `--serve` starts no observer thread.

Between `C` and `A`, the helper sends `B` before the call to
`LoadedApk.makeApplicationInner` and `M` on normal return. Optional progress
markers follow the order `N`, `T`, `L` within that call. If one sample first
establishes both attachment and loading, `T` precedes `L`. Each progress
marker can occur at most once. The attach entry requires the `B` and `M`
pair. A legacy full-lifecycle peer may omit the entire pair. Once `B`
arrives, a missing `M` before `A` fails the handshake.

For a single SO, add `--art-startup-timing` to the installed Application
command, for example

~~~bash
"${art[@]}" --init-so --rom-libc "$AOSP_ROOT/apex/com.android.runtime/lib64/bionic/libc.so" \
  --library libjni_art_context.so --strict-jni --art-on-demand --art-startup-timing
~~~

The parent consumes the prefix and writes `art-worker: stage=... duration_us=...`
to stderr at the end of initialization. It measures from child launch through
`art_handshake`. If verification is incomplete, `art-worker: pending_stage=...`
identifies the next checkpoint. A deferred worker that never starts emits no
timings. DEX-only mode has no Application checkpoints and rejects this flag.
The deadlines and the success record on stdout are unchanged.

The host timestamps checkpoint arrivals with a monotonic clock. Scheduling,
I/O and diagnostics contribute to these intervals. Several checkpoints can
arrive in one read. They share the first response deadline.

On success `dd_case_run.startup_us` contains the following consecutive
intervals in microseconds. Their sum equals `first_context_us`.

| Field | End of interval |
|---|---|
| `worker_to_java` | HostAppProcess enters Java main and accepts its arguments |
| `framework_jni` | Framework JNI loaded and main Looper prepared |
| `framework_services` | Boot classes, permissions and service setup complete |
| `apk_parse` | The APK parse or cache restore completes, including any write-side round trip |
| `collect_certificates` | Signing certificates collected with verification enabled |
| `context_setup` | ActivityThread, LoadedApk, Context and package service checks complete |
| `application_attach` | LoadedApk returned the Application and the initial instance was set |
| `attach_session_ready` | Attach entry only. The Application session was created before onCreate |
| `application_on_create` | Full lifecycle only. HostAppProcess returns from startup after onCreate and session setup |
| `art_handshake` | Host verifies java/lang/Object |
| `context_import` | First Application reference imported into JavaWorld |

On failure during the first lookup, `error.detail.startup_us` contains only
completed intervals. `error.detail.pending_stage` names the first interval
without an observed completion. The optional `application_progress` field in
the same object, or in the successful timed result, gives the latest Application
event. An untimed handshake failure can also include this field. Use
`dd_case_overview` with `include_fault=true` before destroying a stopped instance
to read it again. Single-library initialization writes the same field on stderr.
It is separate from `startup_us` and adds no timing interval.

Timed MCP lookups retain their startup fields for both successful and failed
instances. Request `dd_case_overview` with `include_fault=true` after the first
lookup. `startup_elapsed_us` measures that lookup until it returns, including
any synchronous shutdown on failure. On success it equals `first_context_us`.
Re-reading the overview never extends this measurement.

When the worker sends Application detail, `application_checkpoints` contains
up to six entries in receipt order. Each has a `progress` name from the table,
a `source` of `checkpoint` or `stack_sample`, and an `offset_us` from the
start of the first lookup. Offsets can tie. They are already included in the
elapsed time. No entries are inferred for missing samples or older helpers.
The field is absent before the lookup, without timing, or without detail.

| Event | Evidence |
|---|---|
| `make_application_started` | HostAppProcess resolved the method and reached the call site immediately before invoking LoadedApk.makeApplicationInner. |
| `new_application_observed` | A sample found Instrumentation.newApplication on the main thread. This method covers both construction and attachment. |
| `attach_observed` | A sample found Application.attach on the main thread. Its return has not been confirmed by this observation. |
| `library_load_observed` | A single main-thread sample found System.load, System.loadLibrary or Runtime.nativeLoad inside Application.attach. The sample identifies neither the library nor a JNI return. |
| `make_application_returned` | LoadedApk.makeApplicationInner returned. Setting mInitialApplication has no completion marker yet. |
| `initial_application_set` | The write to ActivityThread.mInitialApplication completed. Check `attach_session_ready` or `application_on_create` for the requested boundary. |

The optional `G` frame between `V` and `C` identifies the declared Application
for extended observations. It contains an unsigned 32-bit big-endian length
and the ASCII class name, with the same diagnostic limits as `java_exception`.
With `G`, the observer waits 600 ms between attempts, up to 768 attempts
while the call is in progress. It continues after `L`. Only between `B`
and `M` may the helper send repeated ASCII sample digits. The parent rejects
sample digits without `G`.

| Digit | Frames in the same main-thread sample |
|---|---|
| `0` | No `Application.attach` frame observed |
| `1` | `Application.attach` |
| `3` | Attach and the declared Application's `attachBaseContext` |
| `5` | Attach and a nested library load |
| `7` | Attach, the declared `attachBaseContext` and a nested library load |

After `G`, `java_stack.application_class` identifies the declared class.
`flags` is a string with one digit per sample, in receipt order. Its length
equals `samples`. The overlapping counts `attach_samples`,
`declared_attach_samples` and `load_samples` count digits with bits 0, 1
and 2 set, respectively. For example, `"073"` records three samples, two
with attach, two with the declared callback and one with a load. A nonzero
digit requires a preceding `T`, and a load digit requires `L`.
`limit_reached` indicates receipt of all 768 samples. Without `G`, the
`java_stack` field is absent.

A short call can fall between samples. A frame that disappears could have
returned or unwound. A missing `M` leaves the return of
`makeApplicationInner` unconfirmed. Sampling can affect scheduling and
shares the original startup deadline.

#### ART method tracing

A deployment server creates Java history during `dd_case_prepare`. Select
`entry=attach` or `entry=application` for service calls,
[DEX callback values](#dex-callback-values), [VM events](#vm-events) and ART method events.
Both entries enable startup tracing by default.

~~~bash
build/duckemu_mcp --android-env "$ENV_DIR"
~~~

The option group is
`--android-env DIR [--art-monitor DIR] [--no-art-method-trace]`. A trailing
`--art-method-trace` explicitly selects the default. The negative switch
disables startup service events, signing observations, JVMTI callbacks
(including the `vm` stream) and ART method tracing. Stack samples and the separate framework event
monitor remain enabled. All three deployment entries record exchanges sent to ART,
including the `library` entry, which has no Application startup window.

For a traced Application, `dd_case_prepare` returns `art_method_trace=true`. The
helper starts Android 15 method tracing before Application creation and
stops it on leaving startup. The full lifecycle includes onCreate in this
window. The server creates a private file in the app cache. The helper
opens it and unlinks its name before tracing. The server reads the retained
descriptor with a 16 MiB read limit. Larger files retain the decoded prefix with
`input_truncated=true`. Tracing can add CPU, memory and I/O costs.

Read `art_method_trace` in the run result or `error.detail`. Use
`dd_case_overview` with `include_fault=true` to inspect a retained instance.
Check `state` before interpreting counts. The first three states below
carry only `state`. The decoder supplies `records` and `methods` for the rest.

| State | Meaning |
|---|---|
| `deferred` | Startup has not run. |
| `unavailable` | The trace source was empty. |
| `read_failed` | Trace reading or cleanup failed. |
| `incomplete` | The stream ended before a valid final summary. |
| `overflow` | ART reported data overflow. |
| `invalid` | A packet or stream invariant failed validation. |
| `unsupported` | The trace version is unsupported. |
| `complete` | The stream ended with a valid summary reporting no overflow. |

For an incomplete decode, `stream_end.offset` counts fully consumed bytes and `trailing_bytes` counts the unread tail of the supplied prefix. The `reason` is `missing_summary` at a packet boundary, `partial_header` for a short file header, `partial_packet` before the packet type is known, or `partial_thread`, `partial_method`, `partial_event` or `partial_summary` for an identified packet. If a complete event exists, `last_thread_id` and `last_clock_us` identify the last one in file order. Check `input_truncated` separately for the host read limit.

`records` counts decoded method events across all threads, including
unlisted methods. Each row in `methods` has a `method` name and counts of
`entered`, `returned` (normal exit) and `unwound` (exception unwind).
The [decoder](../../src/mcp/art_method_trace.hpp) matches exact signatures
for `LoadedApk.makeApplicationInner`, `Instrumentation.newApplication`,
`Application.attach`, the declared Application's `attachBaseContext`,
`System.load`, `System.loadLibrary`, `Runtime.nativeLoad`,
`Instrumentation.callApplicationOnCreate` and the declared Application's
`onCreate`. Only matches with observed events appear. An inherited method
may be recorded under its declaring superclass and omitted from the list.
The summary excludes arguments, return values and thread names.

The same filter counts the PackageInfoFlags overload of
ApplicationPackageManager.getPackageInfo(String, PackageInfoFlags),
Signature.toByteArray, Signature.toCharsString, SigningInfo.getApkContentsSigners
and SigningInfo.getSigningCertificateHistory. The int overload delegates to
the counted overload on Android 15. Calls from framework code also contribute.

With tracing enabled, the helper hashes the first legacy and current signer
certificates from the decoded self-check before starting ART tracing.
The `package_signing.client_check` counts describe the two lists independently.
During makeApplicationInner the service reports up to 64 signed package
replies under `package_signing.attach_replies`. It compares the ordered legacy
array using Signature.equals after writing the reply. No certificate bytes
are sent. Caller-side caching can skip a transaction. These observations
do not establish that a caller inspected or accepted a specific signature.

The counts are aggregate events. They cannot pair a particular entry with
an exit or identify which library a call loaded. Abrupt termination can
discard pending per-thread buffers. Absent events in an interrupted trace
leave method outcomes unknown. Even a complete trace only describes the
recording window. Check lifecycle markers and the Context query separately.

Every deployed `dd_case_overview` includes `java_history` without requiring
`include_fault`. Use `dd_java_history` before destroying the instance, even after a failed
run. It reads saved rows without executing guest code. The tool is available
with `--android-env`. The default world is `emu`. The following requests read the first page of each stream from a prepared Application world.

~~~jsonl
{"name":"dd_java_history","arguments":{"world":"app","stream":"calls","offset":"0","count":"64"}}
{"name":"dd_java_history","arguments":{"world":"app","stream":"methods","offset":"0","count":"128"}}
{"name":"dd_java_history","arguments":{"world":"app","stream":"vm","offset":"0","count":"64"}}
{"name":"dd_java_history","arguments":{"world":"app","stream":"runtime","offset":"0","count":"128"}}
{"name":"dd_java_history","arguments":{"world":"app","stream":"vm","before":"end","count":"16"}}
~~~

`calls` is the default stream. Pass `offset` and `count` as strings. The
defaults are `"0"` and `"64"`. Each page returns at most 256 rows within
a 256 KiB read window. Reuse `next_offset` as a byte cursor in the same
stream and world. A null cursor marks the current end. An offset inside a
row is invalid. The page's `source` is the selected file's summary.

For any stream, pass `before="end"` to read the last page. Pass its
`previous_before` as `before` to read older rows until the cursor is null.
The decimal byte cursor excludes the indicated row. Rows stay in file
order. Omit `offset` when using `before`. The tail skips an unfinished
last line and reports its size as `trailing_bytes` when present.
If earlier data exists and the window cannot identify a complete row,
the request fails with `CASE_FAILED`.

Merge `calls` and `vm` in a single world by `receive_seq`. The host numbers
successful appends to those two streams together from one. Gaps before
receipt or dropped rows do not consume numbers. This order cannot resolve
concurrent guest execution. TSV streams have independent clocks and IDs.

The `calls.pairing` summary groups archived rows under `service`, `dex`
and `jni`. Each group lists `entered`, `returned`, `thrown`, `errors`,
`unmatched_count`, `unmatched_exits` and `evicted`. Matching uses the phase,
ID, thread and method, plus the signature and context IDs when both rows
include them. Each group tracks up to 512 pending entries. `unmatched`
shows the eight most recent entries at most. Use `seq` for full names.
Evicted entries still count as unmatched. Lost or invalid rows, eviction,
duplicate live IDs and orphan exits set `pairing_incomplete`. Check the
aggregate flag too, as a malformed packet may have no recognizable phase.
A pending call can still be in progress.

* `calls` returns JSON objects. Pair `call` with `return`, `throw` or
  `error` by `phase` and `call_id`. The host adds `seq`, `elapsed_us` relative
  to history creation and `mono_us` from its monotonic clock on receipt.
  Startup service records cover local proxies,
  decoded package transactions, service lookups and selected framework
  boundaries. For services the phase identifies when a call began. It cannot identify
  the caller. Arguments and results include safe metadata and selected
  scalar values. Unrecognized strings are redacted. Object identity hashes
  can collide. A service reply cannot establish what the client used.
* `phase=dex` in `calls` identifies the [JVMTI callback values](#dex-callback-values).
* `phase=jni` identifies host protocol exchanges. Here `tid=0` means the
  thread ID was unavailable. Arguments describe the operation, argument
  count and optional signature and receiver ID. Results include a protocol
  status and may include a boolean, null or object ID. A successful protocol
  tag precedes payload validation. JNI operations handled locally produce
  no exchange.
* `methods` returns tab-separated strings and a separate `header`. The
  decoder writes every decoded event, including methods outside the count
  summary, after the first Context lookup ends. Rows contain `seq`,
  `thread_id`, `event` (`enter`, `return` or `unwind`), `clock_us`,
  `thread_cpu_us` (empty for single-clock traces), `method_id`, `class`,
  `method` and `signature`. Symbols use `%HH` escapes. Sequence reflects
  buffer flush order. The ART thread identifier can differ from the guest
  TID. ART events carry no argument or return values. A missing method
  stream yields `NOT_EXPOSED`.
* `vm` returns JSON objects for [class preparation, exceptions and DEX
  or native library opens](#vm-events). It is available whenever the
  `methods` stream is configured.
* `runtime` pages the [framework event timeline](#framework-event-timeline)
  in `monitor.file`. It returns TSV rows with a separate `header` and the
  file name and byte count in `source.file` and `source.bytes`. Look up
  nearby `calls` and `vm` records using the shared host clock `mono_us`. Receipt
  latency, buffering and concurrent activity can change the order. Proximity
  alone cannot attribute a file operation to a particular Java method.

`java_history` names the files in `$ENV_DIR/analysis/`. This private
directory must belong to the server user and exclude group and other
access. The server creates it when absent. Files survive instance
destruction and may be read directly or removed by their owner. Each
instance has a JSONL call log capped at 16 MiB. Traced startup adds a
TSV method log capped at 128 MiB and a separate private `vm-*.jsonl`
file capped at 16 MiB. Check `invalid_packets` and the per-file
`rows`, `bytes`, `limit_bytes`, `dropped`, `capped` and `write_errno`
fields. A complete ART trace can still have a truncated TSV export.

#### DEX callback values

During traced startup the worker passes `-Xplugin:libopenjdkjvmti.so` to
ART. Loading this plugin can make the VM Java-debuggable and deoptimize
the boot image. See AOSP 15 `art/openjdkjvmti/deopt_manager.cc`,
`DeoptManager::FinishSetup`. Loading and callbacks can change scheduling,
memory use and execution time. Plugin load failure may precede the Java
entry point. Neither ART trace completeness nor the presence of a helper
JAR confirms that callbacks were available.

Before constructing LoadedApk the helper requests method entry, method exit,
exception events and local-variable access. Observation lasts through the startup window,
including `onCreate` only for the Application entry. Query
`dd_java_history` with `stream="calls"` and filter returned rows by
`phase="dex"`. This selects methods whose declaring classes have a
non-bootstrap loader. Dependency code and methods declared as native
may appear. Bootstrap methods, earlier calls and observer reentry are excluded.

Use `method` and `signature` to distinguish overloads. Special bytes use
`%HH` escapes. Within this phase, pair events by `call_id`. A nonzero
`parent_call_id` refers to the nearest tracked enclosing call on the same
thread. Intermediate unobserved calls can exist. Zero means there was no
tracked parent. The observer tracks up to 512 nested frames per thread.
A missing exit leaves the outcome unknown.

`MethodEntry` reads up to six explicit arguments from incoming DEX
registers. The receiver is excluded. `MethodExit` reads the normal return
value using the declared return type. On exceptional exit, the event is
`throw` with `exception.unavailable="unwind"`. No exception object or
return value is supplied. Check `unavailable` and any `jvmti_error` before
interpreting a slot or result.

| Java value | Representation in `args` or `result` |
|---|---|
| Null reference, void return | JSON `null`, or `{"type":"void"}` for void |
| Boolean, byte, short, int, char | JSON boolean or number. A char is an unsigned UTF-16 code unit. |
| Long | `type="long"` and a signed decimal string in `decimal` |
| Float or double | `type`, hexadecimal `bits` and a `decimal` string |
| Non-null reference | Class descriptor where available, `identity_hash` or `hash_error`, and `length` for strings and arrays. String lengths use UTF-16 code units. |

The JVMTI native method flag is in `native`. A string of up to 192 ASCII code
units can include `value` for an installation or data path or a shared library
basename matching the fileText allowlist. Keep these logs private.
Other string contents and array elements are omitted. Hashes can
collide. These records do not describe every field access, allocation or
native instruction.

When the methods file is enabled, inspect `java_history.dex.observer`.
`not_observed` means no observer initialization report has arrived.
`requested` indicates that the start request was recorded. Its zero reply
sets `enabled`. A nonzero reply or exception sets `unavailable`.
This tracks initialization only. The `entered`, `returned` and `unwound`
counts cover DEX events successfully appended to the calls file.
`unavailable_results` counts normal returns whose `result` contains an
`unavailable` marker. Missing callbacks or unwritten rows can leave gaps
even with zero unavailable results.

#### VM events

For a traced `attach` or `application` world, read `dd_java_history` with
`stream="vm"`. The [JVMTI observer](host_app/dex_events.cpp) records only
event metadata in this stream. It omits paths, file and buffer contents,
return text and exception messages. The observation window begins before
creating LoadedApk. Count any initial package opens separately from those
within Application methods. The ART method TSV starts later.
Requesting `vm` without a method stream yields `NOT_EXPOSED`.

Rows carry `phase="vm"`, `event`, `tid`, `parent_call_id`, a stream-local
`seq`, shared `receive_seq` and host receipt times `elapsed_us` and `mono_us`. A positive
`parent_call_id` points to the innermost active tracked DEX call on that
thread. Look up the corresponding `phase="dex"` and `call_id` in `calls`.
Zero means no such parent was recorded. This link can span unobserved
framework calls.

| `event` | Metadata and interpretation |
| --- | --- |
| `class_prepare` | `class` is the binary class name. `loader_hash` is the identity hash of its non-bootstrap defining loader. Hashes can collide. Prepared classes can include dependencies and generated proxies. Preparation does not establish class initialization. |
| `exception` | `exception` gives the type. `method` and `signature` identify the throwing method. `predicted_catch` reports whether ART found a potential Java handler. |
| `exception_catch` | ART reported entry into a Java handler. The row names the exception type and the handling method and signature. A handler can rethrow. |
| `dex_open` and `dex_exit` | Entry and exit of `dalvik.system.DexFile.openDexFileNative` or `dalvik.system.DexFile.openInMemoryDexFilesNative` on Android 15. |
| `native_load` and `native_exit` | Entry and exit of `java.lang.Runtime.nativeLoad`. The observer records only the return category, including when a non-null string is returned. |

For each of the two entry and exit pairs, match the positive `open_id`
within the same world and event family. Check `method` and `signature`.
On exit, `outcome` is `returned` for a non-null reference, `null` for a
normal null return or `throw` for an exceptional exit. A missing exit
leaves the result unknown. These categories describe the individual
method exit only.

A positive `enclosing_open_id` links a DEX method, service event, class
preparation or exception to the innermost observed load on that thread.
For a load's own entry and exit, it identifies the outer load. Resolve
it against `open_id` and `tid` in the same world's VM stream. Nesting
does not prove a direct call. Service events sample the emitting thread
independently at each event. The observer never propagates this metadata
across Binder threads. Zero means no observed enclosing ID was available.
The field may be absent outside the observation window, in older packets,
or when the service cannot query the observer.

At a load entry with a tracked parent, `parent_dex_pc` may identify that
Java frame's location in 16-bit DEX code units from the method's first
instruction. AOSP 15 `art/openjdkjvmti/ti_stack.cc` supplies this location.
Only the first matching method ID among the top 32 frames is considered.
Native parents and missing locations omit the field. Zero is a valid PC.
Use the parent's class, method and signature with the matching DEX. A
source line can span multiple instructions and a method can span many lines.

The VM summary tracks up to 512 outstanding entries. `unmatched_count`
counts entries without a matched exit and `unmatched` shows up to eight
newest first with their VM sequence and IDs. `unmatched_exits` counts
exits without a matching entry. The host checks the event family, thread,
ID, parent, method and signature, plus the enclosing ID when present on
both rows. Older rows without context remain readable. Eviction, duplicate
outstanding IDs, orphan exits, dropped VM rows and rejected VM or
unclassifiable packets set `pairing_incomplete`. `evicted` counts entries removed from the table.
They remain in `unmatched_count`. An outstanding entry alone leaves this flag unchanged.
A false flag only describes pairing of received rows. It cannot prove
the target emitted all callbacks or finished an outstanding call.

For a ClassNotFoundException from BaseDexClassLoader.findClass(String), the
observer checks the incoming argument slot at the throw site. The optional
`lookup_class` is recorded only if it contains a string of 1 to 256 ASCII
letters, digits, underscores, periods or dollar signs. Optimized frames
can lose or reuse registers. This value describes the observed slot.

An exception can be thrown and handled in the same frame. A single
exception can also unwind multiple methods. AOSP 15
`art/openjdkjvmti/events.cc`, `FindCatchMethodsFromThrow`, skips
intervening native frames when predicting a Java handler. Neither value
of `predicted_catch` establishes whether a handler ran. The `exception`
event and the `throw` records in `calls` have no one-to-one mapping.

Both exception events may report their own `dex_pc` in 16-bit DEX code
units, including zero. Native and unknown locations omit this field.
The observer records no throwable identity. Thread and type alone cannot
pair throws with catches. Android 15 ART requires full deoptimization
for `ExceptionCatch` in `art/openjdkjvmti/events.cc`, which can affect
timing. Redeploy the updated host helper to enable these observations.
Use `--no-art-method-trace` for a control without the VM stream.

Both `java_history.vm` and the VM page’s `source` include the file summary
and a row count named for each of the seven events. Check observer status, write errors and dropped
rows before interpreting zero counts. Opens and prepared classes have
no one-to-one mapping. An individual observation or its absence cannot
establish or rule out decryption, loading or execution of a particular DEX.

#### Service memory budget and idle timeout

Configure these optional **service** flags before `--installed-art`. Values are
positive decimal integers. Omitting a flag disables that limit. For example,
this starts with a 640 MiB service budget, a 400 MiB allowance for starting a
deferred ART process and a two-minute idle timeout. Choose the allowance from
measurements of the same workload. These numbers are examples.

~~~bash
build/duckemu_mcp --max-host-rss-bytes 671088640 --art-reserve-bytes 419430400 \
  --idle-timeout-ms 120000 "${art[@]:1}" --art-startup-timing
~~~

* `--max-host-rss-bytes` checks current RSS before `dd_case_prepare`,
  `dd_case_run` and `dd_call`. Preparation checks again before returning
  success. An excess rolls back only the newly prepared world and its
  address-book entries. A refusal reports `HOST_MEMORY_LIMIT` with
  `detail.phase`, `detail.max_host_rss_bytes`, `detail.reserve_bytes` and
  `detail.host_memory`. A failed post-check includes `detail.rolled_back`.
  If a required RSS value is missing the operation fails with
  `HOST_MEMORY_UNAVAILABLE`. Inspection and explicit destruction stay available.
* `--art-reserve-bytes` requires a budget at least as large as the allowance.
  A run or call on a deferred world must have this much headroom before it
  starts. The allowance is a prediction. No memory is allocated or reserved
  by the OS. Without the flag the check uses only the current RSS. A running
  operation can exceed the budget. Already executed calls retain their state.
  This is admission control and does not impose a kernel memory limit.
* `--idle-timeout-ms` accepts up to 2147483647. A successful tool request
  with a world parameter in its schema renews that world's deadline on
  completion, including the default `emu` world. Ping, listing worlds,
  failed requests and references inside expressions do not renew it. The
  stdio loop releases expired worlds between requests and while waiting for
  input, even during a partial line. A running request is never interrupted.
  Serialized requests and ART shutdown may delay release. Expiry has the
  same effect as `dd_case_destroy`, including loss of unsaved world-local
  data. The service logs the released world on stderr. A later lookup
  returns `NO_INSTANCE`. The installation on disk remains intact.

#### Process memory and protocol check

`include_host_memory` defaults to false. Use `dd_case_list` to inspect the
whole service even without a live world, or `dd_case_overview` to include
the selected world's ART state. Both sample MCP and every known direct
local ART process once per PID. Sampling sends no ART request. A custom
launcher may have a local transport process for a remote device. Only the
local processes are measured.

~~~jsonl
{"name":"dd_case_list","arguments":{"include_host_memory":true}}
~~~

| Response | Meaning |
|---|---|
| `host_memory.mcp` | Process hosting all worlds. Count this PID only once across worlds. |
| `host_memory.art_workers` | All observed local ART workers across worlds, one entry per PID. |
| `host_memory.process_count` | Number of distinct processes including MCP. |
| `host_memory.total_rss_bytes`, `host_memory.total_pss_bytes` | Per-metric sum or `null` if any contributing process lacks the metric. Admission samples only RSS. |
| `host_memory.limits` | Configured `max_host_rss_bytes`, `art_reserve_bytes` and `idle_timeout_ms`. Zero means disabled. |
| `host_memory.art_worker` | Overview only. Selected world's direct local worker or `null`. Already counted in the total. |
| `host_memory.art_state` | Overview only. ART transport state when configured. An open connection alone cannot establish liveness. |
| `pid`, `rss_bytes`, `peak_rss_bytes`, `pss_bytes` | Linux PID, current RSS, high-water RSS and proportional set size for that process. |
| `unavailable` | Names of proc files with missing measurements. Their missing fields are `null`. |

The service reads `VmRSS` and `VmHWM` from `/proc/<pid>/status` and `Pss`
from `smaps_rollup`. These are separate samples. Values are converted from
KiB to bytes. RSS may include shared pages in both processes. The existing
`include_memory` reports tracked runtime backing pages separately. Avoid
adding these to process RSS. Service idle expiry and memory admission are
independent of the startup deadline.

Run the optional protocol check from the repository root after stopping
any other service using this installation. The default is two cycles.
For a longer check use a positive `--cycles` before the server command.

~~~bash
python3 -B code/tests/integration/initialization_timeout.py --check-installed-art --cycles 32 build/duckemu_mcp "${art[@]:1}" --art-startup-timing --runtime-loaders
~~~

Each cycle checks one run, three identity lookups, destruction, an empty
live list and rejection of a subsequent lookup. The final `resource_cycles`
record holds Linux snapshots before creation, after the lookups and after
destruction. Review descriptor and thread counts against this service's
baseline. Missing process files are reported in `unavailable`. The
`memory` and `java` fields belong to the active world and are null once
destroyed. For 32 cycles, set aside the first four and compare medians in
four consecutive groups of seven. Record any sustained growth separately
and repeat under the same conditions before attributing a leak.

### Runtime contract

The worker reads the install record once and passes its resolved mounts and
guest paths to ART. This mode supports Android user 0 and ARM64. It checks
the APK path, private directories and the extracted library selected by name.
It supplies its own executable and environment. Combining it with `--exec`,
`--exec-env` or a custom `--art-worker` is a usage error. The preset uses
interpreter mode, a default 4–64 MiB Java heap and bootstrap VM argument
`-Xtarget-sdk-version:35`. Both installed modes validate the optional
`ro.build.version.sdk` property against this build target before guest startup.
This check covers the declared platform version only. It cannot verify the
ABI of individual libraries or the contents of the boot JARs.
In Application mode, the framework parses the APK or restores its unbound package from the deployment cache.
Before creating the app class loader, `HostAppProcess` applies the parsed
`ApplicationInfo.targetSdkVersion` through `VMRuntime.setTargetSdkVersion`.
It validates the runtime readback and the package service reply. The
`DUCK_ART_TARGET_SDK` line on stderr records the manifest and runtime values.
A missing runtime API or a mismatched value fails startup. DEX-only mode
does not perform this Application binding step. With `--init-so`
the parent forwards both memory flags to the child when specified. Deferred
startup occurs on the first managed request. See the
[initialization deadline](#initialization-deadline) for the distinction
between a single SO, a deferred MCP session and subsequent live calls.

In installed Application mode the worker reads these settings from the
explicit `--property-file`. It does not merge vendor files automatically.
Each nonempty value forms one ART argument. ART validates the value.

| Platform property | ART option | Absent or empty |
|---|---|---|
| `dalvik.vm.heapstartsize` | `-Xms` | `4m` |
| `dalvik.vm.heapsize` | `-Xmx` | `64m` |
| `dalvik.vm.heapgrowthlimit` | `-XX:HeapGrowthLimit=` | omitted |
| `dalvik.vm.heapminfree` | `-XX:HeapMinFree=` | omitted |
| `dalvik.vm.heapmaxfree` | `-XX:HeapMaxFree=` | omitted |
| `dalvik.vm.heaptargetutilization` | `-XX:HeapTargetUtilization=` | omitted |

For [MCP deployments](../mcp/README.md#art-属性), the deployment tool
prepares `art-runtime.prop` from the system file and ordered partition
overrides of these six keys and `ro.dalvik.vm.enable_uffd_gc`. The latter
is a guest property, not a guarantee of kernel userfaultfd support.
The MCP service selects the verified file for the worker. Older manifests
without this entry use the system file alone.

Before creating the Application, `HostAppProcess` calls `clearGrowthLimit`
when `FLAG_LARGE_HEAP` is set and `clampGrowthLimit` otherwise. The
`DUCK_ART_HEAP` line reports `Runtime.maxMemory()` in bytes before and after
the call. It measures the guest Java heap limit. Host RSS and native memory
are separate. DEX-only workers keep the 4–64 MiB preset.

`RuntimeInstance::resolveApplicationContext()` returns an object in the active
JavaWorld. Repeated lookups in the same session retain its identity. Access
can start deferred ART. A standalone DEX session with a null Context returns
`NotFound`. A metadata-only instance uses its local install Context. A faulted
instance rejects the request with `InvalidArgument`.

`RuntimeInstance::resolvePackageContext()` requests the original package
Context from ART. This can start a deferred session. The object stays rooted
in JavaWorld independently of the Application. A session without the object
returns `NotFound`, including a metadata-only instance. Every managed backend
must implement `packageContext()`. A backend error faults the instance and
subsequent calls return `InvalidArgument`. Use matching builds of the runtime,
worker DEX and installed helper JAR.

For a manual one-shot launch with `--exec`, append the helper to both boot
paths yourself. `org.duckdroid.art.HostAppProcess` takes seven arguments in order.

1. The installed APK's guest path.
2. Package name.
3. Credential-encrypted data directory.
4. Device-encrypted data directory.
5. ARM64 native-library directory.
6. Application class fallback for an omitted manifest name. Use
   `android.app.Application` to preserve null metadata. A different class
   explicitly overrides the fallback in this manual entry.
7. `/system/lib64/libduckframeworkjni.so`.

The eighth argument selects `--serve`, `--serve-profile` for startup timing
or `--serve-attach` for the deployed attach entry. The helper serves requests
through the application's class loader after the selected lifecycle boundary.
Both dedicated Java workers duplicate the original output descriptor for
protocol replies before loading application code. They direct
Java standard output and guest writes to fd 1 to stderr. This also protects
startup checkpoints. The embedded `ArtWorker.serve` API leaves the caller's
descriptors unchanged. Rebuild the helper JAR or worker DEX for this behavior.

The guest root also needs Android 15's complete boot class path, including
mainline APEX JARs, `framework-res.apk`, a linker namespace for each APEX and
`/system/etc/permissions/*.xml`. Split-permission records come from those XML
files using Android 15's target-SDK rule. Missing `platform.xml` is an error.

The local context manager runs a Binder looper. The package service exposes
Android 15's concrete `IPackageManager$Stub$Proxy`; a local Binder endpoint
implements its Parcel contract. Transaction codes come from the selected Android build's
`Stub.TRANSACTION_*` fields. Both the ActivityThread cache and ServiceManager
cache refer to this endpoint. Package queries use the framework's
`PackageParser.generatePackageInfo` with the requested low 32-bit flags and the
staged archive's verified signing details; higher flag bits are explicitly
unsupported. Package information lookups for another package or user return
not-found results.

`PackageManager.hasSigningCertificate` delegates raw X.509 and SHA-256
membership checks to the verified installation's ROM signing details.
An unknown identity or input type returns false. The ROM checks signing
history for one signer and rejects individual certificates for multi-signer
packages. `checkSignatures` compares the resolved signers and returns
`SIGNATURE_UNKNOWN_PACKAGE` when either identity is unavailable, even when
two unknown names are equal. This service exposes only one installation.
Both UID overloads look up the appId in the caller's user as in Android 15
ComputerEngine. They do not establish that another user has the app installed.
The name-based signature comparison rejects cross-user requests.

For `getActivityInfo`, the local package service requests `GET_ACTIVITIES`
from the ROM's PackageParser and matches the exact component name in that
installation. An activity alias retains its own name and its
`targetActivity`. The caller's metadata, enabled-state and Direct Boot
filters apply. A miss becomes `PackageManager.NameNotFoundException` in
the public client. An explicit `Intent.resolveActivityInfo` can use this
lookup. Implicit intent resolution and task launch are separate operations.
The installed ART process has no `activity_task` service to dispatch
`Context.startActivity` or schedule Activity lifecycle callbacks.

For `getProviderInfo` and `resolveContentProvider`, the Binder endpoint
passes the package, user ID and flags including `GET_PROVIDERS` to the same
PackageParser query. The first method matches the component name. The second
matches a single, case-sensitive entry in the semicolon-separated authority
list and returns null on a miss. As in Android 15 ComponentResolver, a
syncable provider exposes only the first authority on component and primary
lookups. Its other authorities resolve to a non-syncable view with the full
list. Only `GET_META_DATA` exposes initializer metadata such as AndroidX
Startup entries. The unlocked user sees both Direct Boot modes by default.
Explicit match filters are preserved. Neither query starts a provider.
For the installed ordinary package, Android 15 resolves `VersionedPackage`
by name even for a different requested version. Static shared library
version selection is outside this model. `MATCH_SYSTEM_ONLY` filters out
the installed user app. `MATCH_FACTORY_ONLY` filters package queries only.
Package installation times
use the staged APK's modification time. `notifyDexLoad` accepts Android 15's
oneway string-map encoding; it records DEX notifications without background
optimization. Unknown package transactions log their descriptor, code and flags
before throwing `UnsupportedOperationException`. Oneway transactions have no
exception reply channel.

The Java helper builds against Android platform 35. Its bootstrap checks the
concrete Proxy type and issues `getPackageInfo` with both signature flags,
`getPackageUid` and `getPackagesForUid` through the framework client. It checks
the process UID, staged code/data/library paths, both signer arrays and the
round trip from package to UID and back before logging `DUCK_ART_PACKAGE_CLIENT_OK`.
The reverse query accepts a single integer through the ROM's Binder proxy.
It returns the one visible package for the installed process UID and null
for an unknown UID. Only the current installation participates. In a deployed
environment each installation receives a persistent user 0 UID from 10000 to
19999. Each standalone user 0 installation has its own single-package
address space and receives UID 10000.
The service has no shared-UID membership list, SDK sandbox mapping or cross-user
permission service.

The Android 15 deployment tool runs `duckemu_worker --export-platform-permissions`
with the boot class path file, the helper and system roots, the linker config,
the property file and a disposable write root. This mode accepts no APK.
It starts ART with an ordinary application UID and calls the ROM's
`getPackageArchiveInfo` with `GET_PERMISSIONS` on `framework-res.apk`.
A successful export round-trips all platform definitions through
`PermissionInfo.CREATOR`. The deployment manifest binds the generated table
to the selected ROM, boot JARs, helper and partition feature flags.
The Parcel payload is build-specific. Regenerate it on deployment.

After creating the Context and before loading the Application, the helper
loads `/system/framework/duck-permissions.bin` from the helper layer.
`DUCK_ART_PLATFORM_PERMISSIONS` identifies the source and count. A standalone
launch without this table reads the archive with the current Context.
A malformed table is an error. The helper registers definitions from the current APK,
excluding permission trees. A name conflict fails startup. It grants requested
permissions whose base protection is `PROTECTION_NORMAL`, including those
with additional flags.
The parser's request list includes applicable split permissions.
`DUCK_ART_INSTALL_PERMISSIONS` records the UID and the numbers of definitions,
requests and grants. A missing platform definition set fails startup.
The local `permissionmgr` supports split queries, permission metadata with
flags zero, and package and UID checks. Permission metadata copies carry
`FLAG_INSTALLED`. For apps targeting API levels below 26, non-signature
permissions expose only their base protection level. The activity service and the package
client's `requestedPermissionsFlags` share this grant set. Before binding,
UID checks deny access. These rules cover a fresh install on the default device
for user 0. There is no consent history, signature policy or cross-package grant.

The local `appops` service checks package ownership and implements the ordinary
and raw operation checks, including their device variants. With no overrides,
a matching package uses the default mode of the ROM's switch operation.
An unrecognized package uses the original operation's default. A restricted
read throws `SecurityException`. The service has no operation accounting,
overrides, listeners or virtual device state. An allowed mode alone does not
grant a permission or demonstrate access to a resource.

To test the client inside a signed APK, compile
`code/tests/fixtures/installed_art/PackageIdentityApplication.java` with
`Probe.java` for Android 35. Pass all compiled classes to D8, including
`PackageIdentityApplication$Factory.class` even when the manifest does not
declare a factory. In the APK manifest, set
`android:name="org.duckdroid.art.PackageIdentityApplication"` on the
`application` element. Keep the test Application out of the boot JAR.
During attach this fixture registers a SharedPreferences listener and
commits an incremented value from a background thread. Expect
`DUCK_ART_USER_PREFERENCES_OK` before `DUCK_ART_APPLICATION_ONCREATE_OK`.
The test waits only for the commit.

For a separate Activity lookup check, package the same compiled classes
using this API 35 manifest variant in `org.duckdroid.art`.

~~~xml
<application android:name="org.duckdroid.art.PackageIdentityApplication$ActivityQueries">
    <activity android:name="android.app.Activity" android:exported="false">
        <meta-data android:name="probe" android:value="value"/>
    </activity>
    <activity-alias android:name=".Alias" android:targetActivity="android.app.Activity"
        android:exported="false"/>
    <activity-alias android:name=".Disabled" android:targetActivity="android.app.Activity"
        android:enabled="false" android:exported="false"/>
</application>
~~~

Install this APK into a fresh directory with `apk_install.py`, run the
installed ART worker and send `context` followed by `quit` on separate
lines. Check stderr for `DUCK_ART_ACTIVITY_INFO_OK` and
`DUCK_ART_APPLICATION_ONCREATE_OK`. The context reply must identify
`PackageIdentityApplication$ActivityQueries`. The test checks the installed
UID and paths, toggles metadata, resolves an explicit alias and exercises
disabled, Direct Boot, system-only, foreign, missing and wrong-component-type
lookups. It does not instantiate an Activity.

For the component factory check, add an API 35 variant using this declaration
and provider metadata. The provider is only queried.

~~~xml
<application android:name="org.duckdroid.art.PackageIdentityApplication"
    android:appComponentFactory="org.duckdroid.art.PackageIdentityApplication$Factory">
    <provider android:name="android.content.SearchRecentSuggestionsProvider"
        android:authorities="org.duckdroid.art.probe;org.duckdroid.art.alias"
        android:syncable="true" android:exported="false">
        <meta-data android:name="k" android:value="v"/>
    </provider>
</application>
~~~

The test checks the installed user's running and unlocked state before opening
credential-protected preferences. Run the Application twice using the same
installation. Each new process reads the previous `attach_count` and commits
one increment. For a fresh installation, expect `DUCK_ART_USER_PREFERENCES_OK`
with `previous=0 current=1` and then `previous=1 current=2`. The integration
check also verifies the persisted integer in `shared_prefs/attach_state.xml`.

The custom factory variant checks local content notifications for exact paths,
descendants, self changes and unregistration. Expect `DUCK_ART_CONTENT_OBSERVER_OK`.
This uses the Android observer transport in one process without starting a
provider or sending a sync request. Provider access checks, notifications to
other processes and background delivery delays are unavailable.

Expect `DUCK_ART_FACTORY_PROBE_OK` with `custom=true` and
`DUCK_ART_PROVIDER_PROBE_OK`. Compare variants that omit the factory,
name a missing class, and bundle the real AndroidX Core library and
declare `androidx.core.app.CoreComponentFactory`. Read back the selection
through MCP after each launch, including a package-cache hit.

Build one APK targeting API 25 with no permissions. In a second APK targeting
API 35, declare `org.duckdroid.art.permission.READ_FIXTURE` with protection
level `normal`. Request it along with `android.permission.INTERNET`,
`android.permission.CAMERA`, `android.permission.WRITE_SECURE_SETTINGS` and
`org.duckdroid.permission.MISSING`. Run the installed ART integration check
with each APK. The fixture compares PackageInfo flags, PackageManager and
Context decisions, keeping `VIBRATE` as an unrequested control. It writes the
verified grant count as one byte to `getFilesDir()/grant-count` for
comparison with the live MCP response. It also checks AppOps ownership,
switches, restricted reads and the independent camera permission and mode.
Look for `DUCK_ART_PERMISSION_PROBE_OK` and `DUCK_ART_APP_OPS_PROBE_OK`.
Its `onCreate` verifies
the package and paths, UID lookups in both directions, an unknown UID and
an unknown package through `Context.getPackageManager()`. It prints
`DUCK_ART_PACKAGE_IDENTITY_OK` on success. The same fixture reads the primary
storage volume and external files and cache directories. It writes one byte
to `files/storage-probe` on the first run and reads it back across launches.
The fixture also checks the local Binder caller, real and effective UID and
GID, all four ID columns in `/proc/self/status` and the owner of a private
file. It stores the UID as a big-endian integer in `getFilesDir()/uid-probe`
and compares it on subsequent launches. The deployment test reads these files
from the writable tree and compares the private value with `installation.uid`.
The `DUCK_ART_PACKAGE_QUERIES_OK` marker covers versioned lookups and
system and factory filters through the public framework client. Oneway
string maps and malformed Parcel failures still need dedicated protocol tests.
The package query check does not establish that an input library's
`JNI_OnLoad`, Application attach or subsequent native call has completed.

The local `mount` service implements `IStorageManager.getVolumes(0)` and
`getVolumeList` for the current package and user. It describes the writable
guest `/data` directory and primary emulated volume with the ROM's `VolumeInfo`.
The framework resolves its private backing volume through `StorageManager`
and calls `VolumeInfo.buildStorageVolume` to construct the public object.
Readability, writability and directory existence are checked in the guest.
There is one visible volume. List flags can only select from this volume.
The service has no vold daemon, shared media across installations, secondary
users, removable disks, or full storage permission and AppOps policy.
The service uses the local interface, without exercising cross-process storage
Parcel transport. Unimplemented storage operations still report errors.

The local activity service exposes one current-process start record built
from the bound application identity and the guest startup clocks. The
onCreate timestamp is added only when that callback is entered. This process
has no first-frame event or persisted startup history.

Use the custom factory fixture to exercise local Android services. Supply a
running HandlerThread for broadcasts and alarm callbacks. The main thread
reads Worker requests and does not continuously drain its message queue.
Ordinary dynamic broadcasts are matched against copied IntentFilters.
Protected actions are read from the platform resource manifest. Other
system packages, cross-process delivery, permission broadcasts, ordered
delivery and sticky state are outside this model. The alarm service accepts
non-wakeup one-shot RTC and elapsed-time listeners, with a five-second
minimum delay and completion callbacks. It has no PendingIntent delivery,
repeating schedules, wakeups or idle policy. RTC is converted at submission.
Check DUCK_ART_CURRENT_START_OK, DUCK_ART_ALARM_LISTENER_OK,
DUCK_ART_ALARM_COMPLETE and DUCK_ART_LOCAL_BROADCAST_OK.

Build an additional copy of the five-permission factory fixture with
android.permission.ACCESS_NETWORK_STATE. The original expects a permission
error and the additional copy checks the empty guest network set. The local
connectivity service verifies that IPv4 and IPv6 datagram sockets are both
unavailable before reporting an empty set. Other probe errors and available
IP sockets require explicit handling. This does not supply connectivity,
network callbacks or network selection.

The shortcut service stores dynamic shortcuts for the bound package until
the process exits. It copies Android ShortcutInfo objects using Parcel.
Check DUCK_ART_DYNAMIC_SHORTCUTS_OK for set, add, read, remove and clear
operations and caller isolation. There is no launcher, pinning, manifest
shortcut lookup, persistent icon store, rate limiting or check that a
declared activity can be launched.

PackageManager.hasSystemFeature reads platform and APEX XML declarations
using version, low-RAM and exclusion rules. Missing links are reported.
No runtime-derived or SKU-specific features are added. Compare the
DUCK_ART_FEATURE_PROBE values to the deployed XML files. A declaration
alone does not establish that a device or service is usable.

The current driver supports one address space and local Binder objects, with
the limitations documented in `BinderState`. The display service explicitly
reports a headless profile with sRGB and no display or overlay capability.
Other unimplemented service methods throw `UnsupportedOperationException`.

For a synchronous ARM64 access fault, the scheduler checks both memory views.
An unmapped page or a denied access can dispatch an unblocked, registered
`SIGSEGV` handler on the affected guest thread. If the guest mapping permits
the access but the page lies wholly beyond the mapped file's current EOF,
the scheduler can dispatch `SIGBUS` with `BUS_ADRERR`. For writable-layer
files, guest writes and truncations update mappings in the same address
space. A completed ordinary RAM store or runtime copy marks a private page
even if the bytes did not change. Changes from another
process or the host do not propagate automatically.
The signal action and alternate stack are independent of the host signal state. A normal
`rt_sigreturn` resumes at the saved PC, so an unchanged frame retries the
same access. A handler registered in ART does not guarantee recovery.

The supported frame has the ARM64 GPRs, NZCV, FPSIMD, `siginfo_t`, signal mask
and alternate stack. This path supports one active fault frame per thread.
A second fault inside the handler, an invalid frame, a mapping disagreement
or an already unwound nested call cannot resume through this path. Other
bus faults, SVE/SME context and general asynchronous signal delivery are
unsupported. See the [runtime contract](../../../docs/runtime-contract.md)
and `ctest --test-dir build -R '^(04c_syscalls|10a_vfs_contract)$' --output-on-failure`.

Application attach and `onCreate` remain dependent on the APIs each APK uses.
A successful APK class lookup alone covers class resolution.
