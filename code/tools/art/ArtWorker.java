package org.duckdroid.art;

import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import dalvik.system.DexClassLoader;
import dalvik.system.InMemoryDexClassLoader;
import dalvik.system.PathClassLoader;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.lang.invoke.MethodType;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;

public final class ArtWorker {
    private static final String VALUE_DESCRIPTOR = "\\[{0,255}(?:[ZBCSIJFD]|L[^;:\\[().\\t\\r\\n]+;)";
    private static final Pattern CALLABLE_METHOD =
            Pattern.compile("\\((?:" + VALUE_DESCRIPTOR + ")*\\)(?:V|" + VALUE_DESCRIPTOR + ")");
    private static final Pattern READABLE_FIELD = Pattern.compile(VALUE_DESCRIPTOR);
    private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]{1,16}");
    private static final String HEX_DIGITS = "0123456789abcdef";
    private static final String STRING_PREFIX = "string:";
    private static final String OBJECT_PREFIX = "object:";
    private static final String CLASS_PREFIX = "class:";
    private static final int MAX_REFERENCE_ELEMENTS = 4096;
    private static final int MAX_LINE_BYTES = 8192;
    private static final int MAX_ARRAY_BYTES = 1 << 20;
    private static final int ARRAY_CHUNK_BYTES = 2048;
    private static final int MAX_STRING_CODE_UNITS = 2045;
    private static final int MAX_OBJECTS = 4096;

    private ArtWorker() {}

    public static void main(String[] args) throws Exception {
        boolean host = args.length > 0 && "--host-x86_64".equals(args[0]);
        boolean framework = host && args.length > 1 && "--framework-jni".equals(args[1]);
        int start = framework ? 2 : host ? 1 : 0;
        boolean bridge = args.length >= start + 3 && "--native-bridge".equals(args[start]);
        int first = bridge ? start + 2 : start;
        boolean discover = args.length > first && "--runtime-loaders".equals(args[first]);
        if (discover) ++first;
        boolean scoped = args.length == first + 3 && "--context-dex".equals(args[first]);
        if (!scoped && args.length != first + 1) {
            throw new IllegalArgumentException(
                    "Expected [--host-x86_64 [--framework-jni]] [--native-bridge /path/helper.so] [--runtime-loaders] [--context-dex DEX_OR_APK] DEX_OR_APK");
        }
        if (host) {
            if (!"x86_64".equals(System.getProperty("os.arch"))
                    || !"x86_64".equals(Os.uname().machine)) {
                throw new UnsupportedOperationException("x86_64 ART process required");
            }
        } else {
            requireArm64Process();
            if (Build.VERSION.SDK_INT < 26) {
                throw new UnsupportedOperationException("Android API 26 or newer required");
            }
        }
        // Core ART has android.system.Os but no framework ParcelFileDescriptor.
        // FileOutputStream(FileDescriptor) borrows the descriptor.
        FileDescriptor fd = host ? Os.dup(FileDescriptor.out) : null;
        try (OutputStream replies = host ? redirectReplies(new FileOutputStream(fd)) : openReplies()) {
            if (framework) {
                // Register AndroidRuntime before the first initialization of Build.
                System.load("/data/local/tmp/dd/libduckframeworkjni.so");
                if (Build.VERSION.SDK_INT != 35) {
                    throw new IllegalStateException("Expected Android 15 framework properties");
                }
            }
            if (bridge) {
                File helper = new File(args[start + 1]);
                if (!helper.isAbsolute() || !helper.isFile()) {
                    throw new IllegalArgumentException("Expected absolute native bridge library path");
                }
                System.load(helper.getCanonicalPath());
            }
            ClassLoader primary = newLoader(new File(args[args.length - 1]));
            ClassLoader sibling = scoped ? newLoader(new File(args[first + 1])) : null;
            if (scoped) Thread.currentThread().setContextClassLoader(sibling);
            serve(new Session(primary, null, sibling, discover), System.in, replies, bridge);
        } finally {
            if (fd != null && fd.valid()) Os.close(fd);
        }
        // This main owns a dedicated VM. End it after all replies are flushed,
        // without waiting on application threads during dalvikvm teardown.
        // Embedded callers of serve() retain ownership of their process.
        System.exit(0);
    }

    // Only dedicated worker processes may change fd 1. System.setOut alone
    // leaves native writes and previously opened streams on the protocol socket.
    static OutputStream openReplies() throws IOException, ErrnoException {
        return redirectReplies(new ParcelFileDescriptor.AutoCloseOutputStream(
                ParcelFileDescriptor.dup(FileDescriptor.out)));
    }

    private static OutputStream redirectReplies(OutputStream replies) throws IOException, ErrnoException {
        try {
            Os.dup2(FileDescriptor.err, OsConstants.STDOUT_FILENO);
            System.setOut(System.err);
            return replies;
        } catch (ErrnoException | RuntimeException failure) {
            replies.close();
            throw failure;
        }
    }

    static void requireArm64Process() {
        String architecture = System.getProperty("os.arch");
        if (!"aarch64".equals(architecture) || !Process.is64Bit()) {
            throw new UnsupportedOperationException(
                    "ARM64 ART process required (os.arch=" + architecture + ")");
        }
    }

    static DexClassLoader newLoader(File file) throws IOException {
        return newLoader(file, null);
    }

    static DexClassLoader newLoader(File file, String nativeSearchPath) throws IOException {
        File input = file.getCanonicalFile();
        if (!input.isFile() || input.getPath().indexOf(File.pathSeparatorChar) >= 0) {
            throw new IllegalArgumentException("Expected a single local DEX, JAR, or APK file");
        }
        return new DexClassLoader(input.getPath(), null, nativeSearchPath, ArtWorker.class.getClassLoader());
    }

    static void serve(ClassLoader loader, InputStream input, OutputStream output) throws IOException {
        serve(loader, input, output, null);
    }

    static void serve(ClassLoader loader, InputStream input, OutputStream output, Object context)
            throws IOException {
        serve(new Session(loader, context, null, false), input, output, false);
    }

    static Session applicationSession(android.app.Application application,
            android.content.Context packageContext, boolean discover) {
        ClassLoader primary = application.getClassLoader();
        if (discover) {
            // Application can override getClassLoader(). Use the independent
            // ContextImpl created from the same LoadedApk as the authority.
            if (primary != packageContext.getClassLoader()) {
                throw new IllegalStateException("Application and package class loaders differ");
            }
            if (!Loaders.supported(primary)) {
                throw new UnsupportedOperationException("Unsupported Application class loader");
            }
        }
        return new Session(primary, application, null, discover, packageContext, java.util.Collections.emptyMap());
    }

    static Session installedSession(android.content.Context context, android.app.Application app,
            Object factory, String stage, String declaredApp, String declaredFactory) {
        String state = stage + "\t" + (declaredApp == null ? "" : declaredApp)
                + "\t" + (declaredFactory == null ? "" : declaredFactory);
        if (state.indexOf('\r') >= 0 || state.indexOf('\n') >= 0 || state.split("\t", -1).length != 3
                || state.getBytes(StandardCharsets.UTF_8).length + 3 > MAX_LINE_BYTES) {
            throw new IllegalArgumentException("Invalid installed component names");
        }
        return new Session(context.getClassLoader(), app, null, false, context,
                java.util.Collections.emptyMap(), factory, state);
    }

    // An installed debug peer may outlive many client connections. Keep IDs disjoint
    // even after reconnecting and obtaining the same object in a new session.
    static void serveApplication(android.app.Application app, int generation,
            InputStream input, OutputStream output) throws IOException {
        if (generation <= 0) throw new IllegalArgumentException("Invalid ART session generation");
        Session session = applicationSession(app, app.getBaseContext(), false);
        session.nextObjectId = ((long) generation << 32) | 1L;
        session.lastObjectId = ((long) generation << 32) | 0xffffffffL;
        serve(session, input, output, false);
    }

    private static final ThreadLocal<Channel> ACTIVE_BRIDGE = new ThreadLocal<>();

    private static native boolean bindNative(Class<?> owner, String name, String signature, int slot);

    // Only the thread serving this synchronous request owns the reply stream.
    private static Channel activeBridge() {
        Channel channel = ACTIVE_BRIDGE.get();
        if (channel == null) {
            throw new UnsupportedOperationException("Native callback outside the ART session thread");
        }
        return channel;
    }

    private static long nativeCallback(int slot, Object target, long[] bits, Object[] refs)
            throws Throwable {
        return (Long) activeBridge().callback(slot, target, bits, refs);
    }

    private static Object nativeObjectCallback(int slot, Object target, long[] bits, Object[] refs)
            throws Throwable {
        return activeBridge().callback(slot, target, bits, refs);
    }

    static void serve(Session session, InputStream input, OutputStream output,
                              boolean bridge) throws IOException {
        Channel channel = new Channel(session, input, output);
        if (bridge) ACTIVE_BRIDGE.set(channel);
        try {
            String line;
            while ((line = channel.requests.readLine()) != null && !line.equals("quit")) {
                channel.process(line);
            }
        } finally {
            if (bridge) ACTIVE_BRIDGE.remove();
        }
    }

    private static final class Channel {
        final Session session;
        final BufferedReader requests;
        final BufferedWriter replies;
        final Method[] bindings = new Method[16];

        Channel(Session session, InputStream input, OutputStream output) {
            this.session = session;
            requests = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8));
            replies = new BufferedWriter(new OutputStreamWriter(output, StandardCharsets.UTF_8));
        }

        void send(String line) throws IOException {
            replies.write(line);
            replies.newLine();
            replies.flush();
        }

        void process(String line) throws IOException {
            String response;
            try {
                response = session.dispatch(line.split("\\t", -1));
            } catch (ReflectiveOperationException | RuntimeException | LinkageError error) {
                response = failure(error);
            }
            send(response);
        }

        // The optimization annotations have CLASS retention. ART 15 copies
        // ArtMethod::GetAccessFlags() into Executable (mirror/executable.cc).
        // The two native-only bits come from libdexfile/dex/modifiers.h.
        private static boolean ordinaryJni(Method method) {
            final int fastNative = 0x00080000;
            final int criticalNative = 0x00100000;
            try {
                Field accessFlags = Executable.class.getDeclaredField("accessFlags");
                accessFlags.setAccessible(true);
                int flags = accessFlags.getInt(method);
                return Modifier.isNative(flags) && (flags & (fastNative | criticalNative)) == 0;
            } catch (ReflectiveOperationException | SecurityException unavailable) {
                // Never guess whether the VM will pass a JNIEnv and receiver.
                return false;
            }
        }

        String bind(String[] fields) {
            Class<?> type = session.loaders.owner(fields[1]);
            if (type == null || !session.inputClass(type) || !Modifier.isPublic(type.getModifiers())) {
                return "unsupported";
            }
            String signature = fields[3];
            long index = readHex(fields[4]);
            if (index < 0 || index >= bindings.length || bindings[(int) index] != null) {
                throw new IllegalArgumentException("Invalid native callback slot");
            }
            Method method = declaredNative(type, fields[2], signature);
            if (method == null) return "missing";
            if (!Modifier.isPublic(method.getModifiers()) || !ordinaryJni(method)) return "unsupported";
            for (Method existing : bindings) {
                if (method.equals(existing)) throw new IllegalArgumentException("Method already bound");
            }
            if (!bindNative(type, method.getName(), signature, (int) index)) return "unsupported";
            bindings[(int) index] = method;
            return "ok";
        }

        private String reference(Object value) {
            String encoded = session.valueResponse(Object.class, value);
            if (!encoded.startsWith("ok\t")) {
                throw new UnsupportedOperationException("Unsupported native callback reference");
            }
            return encoded.substring(3);
        }

        Object callback(int slot, Object target, long[] bits, Object[] refs) throws Throwable {
            Method method = bindings[slot];
            if (method == null) throw new UnsatisfiedLinkError("Unbound callback slot");
            String id = Integer.toHexString(slot);
            StringBuilder message = new StringBuilder("callback\t").append(id);
            if (!Modifier.isStatic(method.getModifiers())) {
                if (!method.getDeclaringClass().isInstance(target)) {
                    throw new IllegalArgumentException("Invalid native callback receiver");
                }
                message.append('\t').append(reference(target));
            }
            Class<?>[] params = method.getParameterTypes();
            for (int i = 0; i < params.length; ++i) {
                message.append('\t').append(params[i].isPrimitive()
                        ? Long.toHexString(bits[i]) : reference(refs[i]));
            }
            String request = message.toString();
            if (request.getBytes(StandardCharsets.UTF_8).length > MAX_LINE_BYTES) {
                throw new IllegalArgumentException("Native callback exceeds the ART request limit");
            }
            send(request);
            // A guest callback can itself enter Java. Serve those requests on
            // the same stream until this stack frame receives its return.
            for (;;) {
                String line = requests.readLine();
                if (line == null || line.equals("quit")) throw new IOException("ART callback disconnected");
                if (!line.startsWith("resume\t")) {
                    process(line);
                    continue;
                }
                String[] fields = line.split("\\t", -1);
                if (fields.length != 4 || !fields[1].equals(id)) {
                    throw new IOException("Mismatched native callback return");
                }
                if (fields[2].equals("ok")) {
                    Class<?> result = method.getReturnType();
                    if (!result.isPrimitive()) return session.argument(result, fields[3]);
                    long resultBits = readHex(fields[3]);
                    if (result == void.class && resultBits != 0) throw new IOException("Invalid void callback return");
                    return resultBits;
                }
                if (fields[2].equals("thrown")) {
                    Object value = session.objectById(fields[3]);
                    if (value instanceof Throwable) throw (Throwable) value;
                }
                throw new IOException("Invalid native callback return");
            }
        }
    }

    // One-dimensional primitive arrays use the guest's little-endian memory
    // representation. Byte offsets and chunk sizes must cover complete elements.
    private enum PrimitiveArray {
        Z(boolean.class, 1), B(byte.class, 1), C(char.class, 2), S(short.class, 2),
        I(int.class, 4), J(long.class, 8), F(float.class, 4), D(double.class, 8);

        final Class<?> component;
        final int width;

        PrimitiveArray(Class<?> component, int width) {
            this.component = component;
            this.width = width;
        }

        static PrimitiveArray of(Object array) {
            Class<?> component = array.getClass().getComponentType();
            if (component == null || !component.isPrimitive()) {
                throw new IllegalArgumentException("Expected a primitive array");
            }
            return valueOf(typeDescriptor(component));
        }

        int length(String hex) {
            long count = readHex(hex);
            if (count < 0 || count > MAX_ARRAY_BYTES / width) {
                throw new IllegalArgumentException("Array exceeds the transfer limit");
            }
            return (int) count;
        }

        String transfer(Object array, String position, String payload, boolean write) {
            long offset = readHex(position);
            long size = write ? payload.length() / 2 : readHex(payload);
            long limit = (long) Array.getLength(array) * width;
            if (limit > MAX_ARRAY_BYTES || offset < 0 || size <= 0 || size > ARRAY_CHUNK_BYTES
                    || offset > limit - size || offset % width != 0 || size % width != 0
                    || (write && payload.length() != size * 2)) {
                throw new IllegalArgumentException("Invalid primitive array range");
            }
            int start = (int) offset / width;
            int count = (int) size / width;
            byte[] raw = new byte[(int) size];
            if (write) {
                // Validate the entire chunk before modifying the Java array.
                for (int i = 0; i < raw.length; i++) {
                    int hi = Character.digit(payload.charAt(i * 2), 16);
                    int lo = Character.digit(payload.charAt(i * 2 + 1), 16);
                    if (hi < 0 || lo < 0 || (this == Z && (hi != 0 || lo > 1))) {
                        throw new IllegalArgumentException("Invalid array data");
                    }
                    raw[i] = (byte) ((hi << 4) | lo);
                }
            }
            ByteBuffer bytes = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
            switch (this) {
                case Z:
                    boolean[] flags = (boolean[]) array;
                    for (int i = 0; i < count; i++) {
                        if (write) flags[start + i] = raw[i] != 0;
                        else raw[i] = (byte) (flags[start + i] ? 1 : 0);
                    }
                    break;
                case B:
                    if (write) bytes.get((byte[]) array, start, count);
                    else bytes.put((byte[]) array, start, count);
                    break;
                case C:
                    if (write) bytes.asCharBuffer().get((char[]) array, start, count);
                    else bytes.asCharBuffer().put((char[]) array, start, count);
                    break;
                case S:
                    if (write) bytes.asShortBuffer().get((short[]) array, start, count);
                    else bytes.asShortBuffer().put((short[]) array, start, count);
                    break;
                case I:
                    if (write) bytes.asIntBuffer().get((int[]) array, start, count);
                    else bytes.asIntBuffer().put((int[]) array, start, count);
                    break;
                case J:
                    if (write) bytes.asLongBuffer().get((long[]) array, start, count);
                    else bytes.asLongBuffer().put((long[]) array, start, count);
                    break;
                case F:
                    if (write) bytes.asFloatBuffer().get((float[]) array, start, count);
                    else bytes.asFloatBuffer().put((float[]) array, start, count);
                    break;
                case D:
                    if (write) bytes.asDoubleBuffer().get((double[]) array, start, count);
                    else bytes.asDoubleBuffer().put((double[]) array, start, count);
                    break;
            }
            if (write) return "ok";
            StringBuilder reply = new StringBuilder(3 + raw.length * 2).append("ok\t");
            for (byte value : raw) {
                reply.append(HEX_DIGITS.charAt((value & 255) >>> 4)).append(HEX_DIGITS.charAt(value & 15));
            }
            return reply.toString();
        }
    }

    private static final class ObjectLimitException extends IllegalStateException {}

    // Loader IDs live for the session, independently of exported object handles.
    // The worker itself is outside the guest namespace. Children of its loader
    // inherit the bootstrap scope in the host's class resolution model.
    private static final class Loaders {
        private static final int FIRST_DYNAMIC = 3;
        private static final int MAX_DYNAMIC = 32;
        private final IdentityHashMap<ClassLoader, Integer> ids = new IdentityHashMap<>();
        private final ClassLoader[] entries;
        private int next = FIRST_DYNAMIC;
        final boolean discover;

        Loaders(ClassLoader primary, ClassLoader sibling, boolean discover) {
            this.discover = discover;
            entries = new ClassLoader[FIRST_DYNAMIC + (discover ? MAX_DYNAMIC : 0)];
            entries[0] = Object.class.getClassLoader();
            entries[1] = primary;
            ids.put(primary, 1);
            if (sibling != null) {
                entries[2] = sibling;
                ids.put(sibling, 2);
            }
        }

        private int known(ClassLoader source) {
            if (source == null || source == entries[0]) return 0;
            Integer id = ids.get(source);
            if (id != null) return id;
            return source == ArtWorker.class.getClassLoader() ? 0 : -1;
        }

        private static boolean supported(ClassLoader loader) {
            if (loader == null) return false;
            Class<?> kind = loader.getClass();
            return kind == DexClassLoader.class || kind == PathClassLoader.class
                    || kind == InMemoryDexClassLoader.class;
        }

        private int register(ClassLoader source) {
            int id = known(source);
            if (id >= 0 || !discover) return id;
            // Check the entire unknown chain and available capacity before
            // publishing IDs. Only these exact classes use the expected
            // delegation policy. A subclass may override loadClass.
            ClassLoader[] pending = new ClassLoader[entries.length - next];
            int count = 0;
            while (id < 0) {
                if (count == pending.length || !supported(source)) {
                    return -1;
                }
                pending[count++] = source;
                source = source.getParent();
                id = known(source);
            }
            while (count != 0) {
                ClassLoader child = pending[--count];
                id = next++;
                entries[id] = child;
                ids.put(child, id);
            }
            return id;
        }

        private static int parseId(String text) {
            try {
                int id = Integer.parseInt(text);
                if (id >= 0 && Integer.toString(id).equals(text)) return id;
            } catch (NumberFormatException invalid) {
                // Use the same error for malformed, overflowing and noncanonical IDs.
            }
            throw new IllegalArgumentException("Invalid class loader ID");
        }

        String info(String text) {
            if (!discover) return "unsupported";
            int id = parseId(text);
            if (id < FIRST_DYNAMIC || id >= next) return "missing";
            ClassLoader source = entries[id];
            return "ok\t" + known(source.getParent()) + "\t" + source.getClass().getName().replace('.', '/');
        }

        // Qualified lookups must match the defining loader even when parent
        // delegation finds a class with the same binary name.
        Class<?> owner(String name) {
            int split = name.indexOf(':');
            if (split < 0) return loadClass(entries[1], name);
            if ((!discover && entries[2] == null) || split == name.length() - 1
                    || name.indexOf(':', split + 1) >= 0) {
                throw new IllegalArgumentException("Invalid loader-qualified class name");
            }
            int id = parseId(name.substring(0, split));
            if (id >= next || (id != 0 && entries[id] == null)) {
                throw new IllegalArgumentException("Unknown class loader");
            }
            ClassLoader source = entries[id];
            Class<?> type = loadClass(source, name.substring(split + 1));
            return type != null && type.getClassLoader() == source ? type : null;
        }

        String qualify(Class<?> type, String name) {
            Integer id = ids.get(type.getClassLoader());
            return id != null && id >= 2 ? id + ":" + name : name;
        }
    }

    static final class Session {
        private final Loaders loaders;
        private final Object context;
        // Package binding creates this ContextImpl before the Application exists.
        private final android.content.Context packageContext;
        private final Object componentFactory;
        private final String applicationState;
        // Only the host can supply these field handles and their exact receivers.
        private final Map<Field, Object> bindingFields;
        private final Map<Object, Long> ids = new IdentityHashMap<>();
        private final Map<Long, Object> objects = new HashMap<>();
        // Never let a stale wire handle alias a later allocation.
        private long nextObjectId = 1;
        private long lastObjectId = -1L;
        // Include the defining loader in the key and bound metadata independently of object IDs.
        private final Map<String, Method> methods = new LinkedHashMap<String, Method>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Method> eldest) {
                return size() > 16;
            }
        };

        Session(ClassLoader loader, Object context, ClassLoader sibling, boolean discover) {
            this(loader, context, sibling, discover, null, java.util.Collections.emptyMap());
        }

        Session(ClassLoader loader, Object context, ClassLoader sibling, boolean discover,
                android.content.Context packageContext, Map<Field, Object> bindingFields) {
            this(loader, context, sibling, discover, packageContext, bindingFields, null, null);
        }

        private Session(ClassLoader loader, Object context, ClassLoader sibling, boolean discover,
                android.content.Context packageContext, Map<Field, Object> bindingFields,
                Object componentFactory, String applicationState) {
            this.componentFactory = componentFactory;
            this.applicationState = applicationState;
            this.loaders = new Loaders(loader, sibling, discover);
            this.context = context;
            this.packageContext = packageContext;
            this.bindingFields = bindingFields;
        }

        private boolean inputClass(Class<?> type) {
            return loaders.ids.containsKey(type.getClassLoader());
        }

        private boolean availableClass(Class<?> type) {
            return type != null && (inputClass(type)
                    || type.getClassLoader() == Object.class.getClassLoader()
                    || (context != null && type == context.getClass()));
        }

        // Resolve the represented type without triggering class initialization.
        // Compare the complete descriptor so that aliases and binary names cannot
        // be mistaken for canonical JNI names from the session's class loader.
        private Class<?> representedType(String descriptor) {
            if (descriptor.equals("V")) return void.class;
            String plain = descriptor.substring(descriptor.indexOf(':') + 1);
            if (!READABLE_FIELD.matcher(plain).matches()) {
                throw new IllegalArgumentException("Invalid class descriptor");
            }
            if (descriptor.length() == 1) return PrimitiveArray.valueOf(descriptor).component;
            Class<?> type = loaders.owner(descriptor);
            if (type == null || !representable(type)
                    || !loaders.qualify(type, typeDescriptor(type)).equals(descriptor)) {
                throw new IllegalArgumentException("Class unavailable in this ART session");
            }
            return type;
        }

        private boolean representable(Class<?> type) {
            while (type.isArray()) type = type.getComponentType();
            return type.isPrimitive() || inputClass(type)
                    || type.getClassLoader() == Object.class.getClassLoader();
        }

        // Keep actual inputs in this loader. JNI still executes the original methods.
        private final Map<Object, String> libraryInputs = new IdentityHashMap<>();

        private String bindLibraryInputs(String[] fields) throws ReflectiveOperationException {
            if (packageContext == null || context != null || !libraryInputs.isEmpty()) return "unsupported";
            Class<?> owner = loaders.owner(fields[1]);
            if (owner == null || !inputClass(owner)) return "missing";
            File file = new File(fields[5]);
            if ((!fields[3].equals("-") || !fields[4].equals("-"))
                    && (!file.isAbsolute() || !file.isFile() || file.getParent() == null)) {
                return "error\tlibrary file unavailable";
            }
            Object[] values = {packageContext, file.getPath(), file.getParent()};
            String[] sources = {"context", "path", "directory"};
            Map<Field, Integer> targets = new LinkedHashMap<>();
            for (int i = 0; i < values.length; i++) {
                if (fields[2 + i].equals("-")) continue;
                Field field = owner.getDeclaredField(fields[2 + i]);
                int flags = field.getModifiers();
                if (!Modifier.isStatic(flags) || Modifier.isFinal(flags) || field.isSynthetic()
                        || field.getType() != (i == 0 ? android.content.Context.class : String.class)
                        || targets.put(field, i) != null) {
                    return "error\tinvalid library input field: " + sources[i];
                }
            }
            if (targets.isEmpty()) return "unsupported";
            // Class initialization may have supplied a value. Validate all destinations first.
            for (Map.Entry<Field, Integer> entry : targets.entrySet()) {
                Field field = entry.getKey();
                field.setAccessible(true);
                if (field.get(null) != null) return "error\tlibrary input already initialized: " + sources[entry.getValue()];
            }
            for (Map.Entry<Field, Integer> entry : targets.entrySet()) {
                int i = entry.getValue();
                Field field = entry.getKey();
                field.set(null, values[i]);
                if (field.get(null) != values[i]) return "error\tlibrary input readback failed: " + sources[i];
                libraryInputs.put(values[i], sources[i]);
            }
            return "ok";
        }

        String dispatch(String[] fields) throws ReflectiveOperationException {
            String operation = fields[0];
            if (operation.equals("library-inputs") && fields.length == 6) return bindLibraryInputs(fields);
            if (operation.equals("loader-info") && fields.length == 2) return loaders.info(fields[1]);
            if (operation.equals("release")) {
                if (fields.length < 2 || fields.length > 257) {
                    throw new IllegalArgumentException("Invalid ART release batch");
                }
                // Validate the full batch before touching either identity map.
                java.util.HashSet<Long> retiring = new java.util.HashSet<>();
                for (int i = 1; i < fields.length; ++i) {
                    long id = readHex(fields[i]);
                    if (!objects.containsKey(id) || !retiring.add(id)) {
                        throw new IllegalArgumentException("Unknown or repeated ART object ID");
                    }
                }
                for (Long id : retiring) {
                    ids.remove(objects.remove(id));
                }
                return "ok";
            }
            if ((operation.equals("class") || operation.equals("input-class")) && fields.length == 2) {
                Class<?> type = loaders.owner(fields[1]);
                if (!availableClass(type)) {
                    return "missing";
                }
                if (operation.equals("input-class")) {
                    return inputClass(type) ? "ok" : "not-input";
                }
                Class<?> parent = type.getSuperclass();
                return "ok\t" + (parent == null ? "" : parent.getName().replace('.', '/'));
            }
            if (operation.equals("object-sources") && fields.length == 2) {
                return objectSources(loaders.owner(fields[1]));
            }
            if (operation.equals("context") && fields.length == 1) {
                return valueResponse(Object.class, context);
            }
            if (operation.equals("application-state") && fields.length == 1 && applicationState != null) {
                return "ok\t" + applicationState;
            }
            if (operation.equals("component-factory") && fields.length == 1 && componentFactory != null) {
                return valueResponse(Object.class, componentFactory);
            }
            if (operation.equals("package-context") && fields.length == 1) {
                return valueResponse(Object.class, packageContext);
            }
            if (operation.equals("bind") && fields.length == 5) {
                Channel channel = ACTIVE_BRIDGE.get();
                return channel == null ? "unsupported" : channel.bind(fields);
            }
            if (operation.equals("native") && fields.length == 4) {
                Class<?> type = loaders.owner(fields[1]);
                if (type == null || !inputClass(type)) return "missing";
                Method method = declaredNative(type, fields[2], fields[3]);
                if (method == null) return "missing";
                return Modifier.isStatic(method.getModifiers()) ? "ok\tstatic" : "ok\tinstance";
            }
            if ((operation.equals("field") || operation.equals("read-field")) && fields.length == 4) {
                return field(fields, false, operation.equals("read-field"));
            }
            if (operation.equals("instance-field") && fields.length == 4) {
                return field(fields, true, false);
            }
            if (operation.equals("read-instance-field") && fields.length == 5) {
                return field(fields, true, true);
            }
            if (operation.equals("refs-new") && fields.length == 3) {
                Class<?> array = representedType(fields[1]);
                long length = readHex(fields[2]);
                if (!array.isArray() || array.getComponentType().isPrimitive()
                        || length < 0 || length > MAX_REFERENCE_ELEMENTS) {
                    throw new IllegalArgumentException("Invalid reference array type or length");
                }
                if (objects.size() >= MAX_OBJECTS) throw new ObjectLimitException();
                return objectResponse("ok\t", Array.newInstance(array.getComponentType(), (int) length));
            }
            if ((operation.equals("refs-read") && fields.length == 3)
                    || (operation.equals("refs-write") && fields.length == 4)) {
                Object value = objectById(fields[1]);
                long index = readHex(fields[2]);
                if (!(value instanceof Object[]) || index < 0 || index >= ((Object[]) value).length) {
                    throw new IllegalArgumentException("Invalid reference array index or type");
                }
                Object[] array = (Object[]) value;
                Class<?> component = array.getClass().getComponentType();
                if (operation.equals("refs-read")) return valueResponse(component, array[(int) index]);
                array[(int) index] = argument(component, fields[3]);
                return "ok";
            }
            if (operation.equals("array-new") && fields.length == 3) {
                PrimitiveArray kind = PrimitiveArray.valueOf(fields[1]);
                int length = kind.length(fields[2]);
                if (objects.size() >= MAX_OBJECTS) throw new ObjectLimitException();
                return objectResponse("ok\t", Array.newInstance(kind.component, length));
            }
            if ((operation.equals("array-read") || operation.equals("array-write")) && fields.length == 4) {
                Object array = objectById(fields[1]);
                return PrimitiveArray.of(array).transfer(array, fields[2], fields[3], operation.equals("array-write"));
            }
            if (operation.equals("construct") && fields.length >= 3) {
                return construct(fields);
            }
            if (operation.equals("method") || operation.equals("method-kind")
                    || operation.equals("call") || operation.equals("retain-call")
                    || operation.equals("instance-method") || operation.equals("instance-call")
                    || operation.equals("instance-retain-call")) {
                return method(fields, operation.startsWith("instance-"), operation.endsWith("call"));
            }
            throw new IllegalArgumentException("Invalid operation or field count");
        }

        private String field(String[] fields, boolean instance, boolean read) throws IllegalAccessException {
            if (!READABLE_FIELD.matcher(fields[3]).matches()) {
                return "unsupported";
            }
            Class<?> type = loaders.owner(fields[1]);
            if (!availableClass(type)) {
                return "missing";
            }
            if (instance && !bindingFields.isEmpty()) {
                for (Map.Entry<Field, Object> entry : bindingFields.entrySet()) {
                    Field field = entry.getKey();
                    if (field.getDeclaringClass() != type || !matchesField(field, fields, true)) continue;
                    if (!read) return "ok";
                    Object receiver = objectById(fields[4]);
                    if (receiver != entry.getValue()) return "missing";
                    return valueResponse(field.getType(), field.get(receiver));
                }
            }
            for (Field field : type.getFields()) {
                if (matchesField(field, fields, instance)) {
                    if (!read) {
                        return "ok";
                    }
                    Object receiver = instance ? objectById(fields[4]) : null;
                    return valueResponse(field.getType(), field.get(receiver));
                }
            }
            // JNI field IDs describe declarations. Only inspect application metadata
            // here. Other framework fields retain public access rules.
            if (!read) {
                for (Class<?> owner = type; owner != null && inputClass(owner);
                        owner = owner.getSuperclass()) {
                    for (Field field : owner.getDeclaredFields()) {
                        if (matchesField(field, fields, instance)) {
                            return "ok";
                        }
                    }
                }
            }
            return "missing";
        }

        private static boolean matchesField(Field field, String[] fields, boolean instance) {
            return field.getName().equals(fields[2]) && Modifier.isStatic(field.getModifiers()) != instance
                    && typeDescriptor(field.getType()).equals(fields[3]);
        }

        // Describe declarations only. Reading INSTANCE here would run the class initializer.
        private String objectSources(Class<?> type) {
            if (type == null) return "missing";
            // A public zero-argument constructor cannot recreate either framework-owned
            // instance. Walk superclasses by name so core-only workers need no framework.
            for (Class<?> parent = type; parent != null; parent = parent.getSuperclass()) {
                if (parent.getName().equals("android.app.Application")) {
                    return applicationState != null && type.isInstance(context) ? "ok\t@application" : "ok\t@unavailable";
                }
                if (parent.getName().equals("android.app.AppComponentFactory")) {
                    return type.isInstance(componentFactory) ? "ok\t@factory" : "ok\t@unavailable";
                }
            }
            int flags = type.getModifiers();
            if (!inputClass(type) || !Modifier.isPublic(flags)) return "ok";
            TreeSet<String> sources = new TreeSet<>();
            if (!Modifier.isAbstract(flags) && !type.isInterface()) {
                for (Constructor<?> ctor : type.getConstructors()) {
                    if (!ctor.isSynthetic()) sources.add("<init>" + methodDescriptor(ctor));
                }
            }
            for (Field field : type.getDeclaredFields()) {
                int mods = field.getModifiers();
                if (field.getName().equals("INSTANCE") && Modifier.isPublic(mods)
                        && Modifier.isStatic(mods) && Modifier.isFinal(mods) && field.getType() == type) {
                    sources.add("INSTANCE");
                }
            }
            for (Method factory : type.getDeclaredMethods()) {
                String name = factory.getName();
                int mods = factory.getModifiers();
                if ((name.equals("getInstance") || name.equals("newInstance") || name.equals("create"))
                        && Modifier.isPublic(mods) && Modifier.isStatic(mods) && !Modifier.isNative(mods)
                        && !factory.isSynthetic() && !factory.isBridge() && factory.getReturnType() == type) {
                    sources.add(name + methodDescriptor(factory));
                }
            }
            StringBuilder result = new StringBuilder("ok");
            for (String source : sources) {
                if (source.indexOf('\t') >= 0 || source.indexOf('\r') >= 0 || source.indexOf('\n') >= 0) {
                    return "unsupported";
                }
                result.append('\t').append(source);
                if (result.length() > MAX_LINE_BYTES) return "unsupported";
            }
            String reply = result.toString();
            return reply.getBytes(StandardCharsets.UTF_8).length <= MAX_LINE_BYTES ? reply : "unsupported";
        }

        private Constructor<?> findConstructor(Class<?> type, String signature) {
            // Constructors are not inherited and never appear in getMethods().
            Constructor<?>[] candidates = inputClass(type)
                    ? type.getDeclaredConstructors() : type.getConstructors();
            for (Constructor<?> constructor : candidates) {
                if (methodDescriptor(constructor).equals(signature)) {
                    return constructor;
                }
            }
            return null;
        }

        private String construct(String[] fields) throws ReflectiveOperationException {
            String signature = fields[2];
            if (!signature.endsWith(")V") || !CALLABLE_METHOD.matcher(signature).matches()) {
                return "unsupported";
            }
            Class<?> type = loaders.owner(fields[1]);
            if (!availableClass(type)) {
                return "missing";
            }
            // Strings travel by value and Class mirrors need their represented type.
            if (type == String.class || type == Class.class) {
                return "unsupported";
            }
            Constructor<?> constructor = findConstructor(type, signature);
            if (constructor == null) {
                return "missing";
            }
            // Declaration lookup can see private constructors. Invocation cannot.
            if (!Modifier.isPublic(type.getModifiers()) || !Modifier.isPublic(constructor.getModifiers())) {
                throw new IllegalAccessException();
            }
            return invokeTarget(constructor, null, fields, 3);
        }

        // ART implements parts of the public reflection API in native code.
        // The method cache still matches the exact descriptor and call kind.
        private static boolean reflectionEntry(Method method) {
            Class<?> owner = method.getDeclaringClass();
            String name = method.getName();
            if (owner == Class.class) {
                return name.equals("getDeclaredField") || name.equals("getDeclaredFields");
            }
            if (owner == Method.class) return name.equals("invoke");
            if (owner != Field.class) return false;
            switch (name) {
                case "get": case "getBoolean": case "getByte": case "getChar": case "getShort":
                case "getInt": case "getLong": case "getFloat": case "getDouble":
                    return true;
                default:
                    return false;
            }
        }

        // Only installed bind sessions have the local context manager and no Application.
        // Call the boot class's registered ROM implementation, never an APK native declaration.
        private boolean binderContextEntry(Method method) {
            Class<?> owner = method.getDeclaringClass();
            return packageContext != null && context == null
                    && owner.getClassLoader() == Object.class.getClassLoader()
                    && owner.getName().equals("com.android.internal.os.BinderInternal")
                    && method.getName().equals("getContextObject")
                    && Modifier.isStatic(method.getModifiers())
                    && methodDescriptor(method).equals("()Landroid/os/IBinder;");
        }

        private String method(String[] fields, boolean instance, boolean invoke)
                throws ReflectiveOperationException {
            if (fields.length < 4 || (!invoke && fields.length != 4)) {
                throw new IllegalArgumentException("Invalid operation or field count");
            }
            String signature = fields[3];
            // Metadata lookup needs the exact declaration even when invocation
            // is outside the worker's supported signatures.
            if (invoke && !CALLABLE_METHOD.matcher(signature).matches()) {
                return "unsupported";
            }
            Class<?> type = loaders.owner(fields[1]);
            if (!availableClass(type)) {
                return "missing";
            }
            if (fields[2].equals("<init>")) {
                if (invoke || !instance) {
                    return "unsupported";
                }
                return findConstructor(type, signature) == null ? "missing" : "ok";
            }
            // Tabs delimit protocol fields. Always check class access above and call kind below.
            String key = loaders.qualify(type, type.getName()) + '\t' + fields[2] + '\t' + signature;
            Method method = methods.get(key);
            boolean declaredOnly = false;
            if (method == null) {
                method = findMethod(type.getMethods(), fields[2], signature);
                if (method != null) {
                    methods.put(key, method);
                } else {
                    // JNI resolves application declarations independently of Java
                    // visibility. Never extend this to boot or helper classes.
                    ClassLoader loader = type.getClassLoader();
                    if (!inputClass(type) || loader == null || loader == Object.class.getClassLoader()
                            || loader == ArtWorker.class.getClassLoader()) return "missing";
                    method = findMethod(type.getDeclaredMethods(), fields[2], signature);
                    if (method == null) return "missing";
                    declaredOnly = true;
                }
            }
            int modifiers = method.getModifiers();
            if (Modifier.isNative(modifiers) && !reflectionEntry(method) && !binderContextEntry(method)) {
                return "unsupported";
            }
            if (fields[0].equals("method-kind")) {
                return Modifier.isStatic(modifiers) ? "ok\tstatic" : "ok\tinstance";
            }
            if (Modifier.isStatic(modifiers) == instance) return "unsupported";
            if (!invoke) {
                return "ok";
            }

            if (instance && fields.length < 5) {
                throw new IllegalArgumentException("Missing instance receiver");
            }
            Object receiver = null;
            if (instance) {
                receiver = type == Class.class && fields[4].startsWith(CLASS_PREFIX)
                        ? argument(type, fields[4]) : objectById(fields[4]);
                // Method.invoke only checks the declaring class, which may be Object.
                // Enforce the requested owner even for inherited public methods.
                if (!type.isInstance(receiver)) return "unsupported";
            }
            if (declaredOnly) {
                // Virtual dispatch on a subclass could reach an unchecked native
                // override. Private and final methods have a fixed target.
                if (instance && receiver.getClass() != type && !Modifier.isPrivate(modifiers)
                        && !Modifier.isFinal(modifiers)) return "unsupported";
                // Use only the fresh declaration. It never enters the public
                // cache or the guest's table of reflected objects.
                method.setAccessible(true);
                try {
                    return invokeTarget(method, receiver, fields, instance ? 5 : 4);
                } finally {
                    method.setAccessible(false);
                }
            }
            // An imported member is metadata, not permission to execute a
            // native target or override normal Java member access checks.
            if (reflectionEntry(method)) {
                if (receiver instanceof Method && Modifier.isNative(((Method) receiver).getModifiers())) {
                    return "unsupported";
                }
                if (receiver instanceof java.lang.reflect.AccessibleObject
                        && ((java.lang.reflect.AccessibleObject) receiver).isAccessible()) {
                    return "unsupported";
                }
            }
            return invokeTarget(method, receiver, fields, instance ? 5 : 4);
        }

        private String invokeTarget(Executable target, Object receiver, String[] fields, int firstArgument)
                throws ReflectiveOperationException {
            Class<?>[] parameters = target.getParameterTypes();
            if (fields.length != firstArgument + parameters.length) {
                throw new IllegalArgumentException("Argument count does not match descriptor");
            }
            Object[] arguments = new Object[parameters.length];
            for (int index = 0; index < parameters.length; index++) {
                arguments[index] = argument(parameters[index], fields[index + firstArgument]);
            }
            // Only exceptions raised by executing the target belong to JNI.
            // Argument, access and response encoding failures stay protocol errors.
            // Constructors always require a new ID. Avoid side effects when it cannot be published.
            if (target instanceof Constructor<?> && objects.size() == MAX_OBJECTS) {
                throw new ObjectLimitException();
            }
            Object result;
            try {
                result = target instanceof Method ? ((Method) target).invoke(receiver, arguments)
                        : ((Constructor<?>) target).newInstance(arguments);
            } catch (InvocationTargetException error) {
                return objectResponse("thrown\t", error.getCause());
            } catch (ExceptionInInitializerError | AssertionError error) {
                return objectResponse("thrown\t", error);
            }
            if (!(target instanceof Method)) return objectResponse("ok\t", result);
            if (result != null && !libraryInputs.isEmpty() && libraryInputs.containsKey(result)) {
                System.err.println("DUCK_ART_LIBRARY_INPUT_RETURN " + libraryInputs.get(result));
            }
            Class<?> output = ((Method) target).getReturnType();
            // Intermediate references stay in this heap, including Strings. Serializing
            // them back as arguments would lose object identity and impose a wire limit.
            if (fields[0].endsWith("retain-call") && result != null && !output.isPrimitive()) {
                return objectResponse("ok\t", result);
            }
            return valueResponse(output, result);
        }

        private Object argument(Class<?> type, String encoded) {
            if (type.isPrimitive()) {
                return readPrimitive(typeDescriptor(type).charAt(0), encoded);
            }
            if (encoded.equals("null")) {
                return null;
            }
            Object value;
            if (encoded.startsWith(STRING_PREFIX)) {
                value = readString(encoded.substring(STRING_PREFIX.length()));
            } else if (encoded.startsWith(OBJECT_PREFIX)) {
                value = objectById(encoded.substring(OBJECT_PREFIX.length()));
            } else if (encoded.startsWith(CLASS_PREFIX)) {
                value = representedType(encoded.substring(CLASS_PREFIX.length()));
            } else {
                throw new IllegalArgumentException("Expected a reference argument");
            }
            if (!type.isInstance(value)) {
                throw new IllegalArgumentException("Reference does not match descriptor");
            }
            return value;
        }

        private Object objectById(String encoded) {
            Object value = objects.get(readHex(encoded));
            if (value == null) {
                throw new IllegalArgumentException("Unknown ART object ID");
            }
            return value;
        }

        private String valueResponse(Class<?> type, Object value) {
            if (type.isPrimitive()) {
                return "ok\t" + Long.toUnsignedString(resultBits(typeDescriptor(type).charAt(0), value), 16);
            }
            if (value == null) {
                return "ok\tnull";
            }
            if (value instanceof String) {
                return stringResponse((String) value);
            }
            return objectResponse("ok\t", value);
        }

        private String objectResponse(String prefix, Object value) {
            Class<?> actual = value.getClass();
            if (value instanceof Class<?>) {
                Class<?> represented = (Class<?>) value;
                if (loaders.discover && loaders.register(represented.getClassLoader()) < 0) return "unsupported";
                if (!representable(represented)) return "unsupported";
                String descriptor = loaders.qualify(represented, typeDescriptor(represented));
                if (representedType(descriptor) != represented) return "unsupported";
                return prefix + CLASS_PREFIX + descriptor;
            }
            Long id = ids.get(value);
            if (id == null && (objects.size() == MAX_OBJECTS || nextObjectId == 0)) {
                throw new ObjectLimitException();
            }
            int loaderId = 0;
            if (loaders.discover) {
                if (value instanceof ClassLoader) {
                    loaderId = loaders.register((ClassLoader) value);
                    if (loaderId < 0) return "unsupported";
                } else if (loaders.register(actual.getClassLoader()) < 0) {
                    return "unsupported";
                }
            }
            if (actual.isArray()) {
                int limit = actual.getComponentType().isPrimitive()
                        ? MAX_ARRAY_BYTES / PrimitiveArray.of(value).width : MAX_REFERENCE_ELEMENTS;
                if (Array.getLength(value) > limit || !representable(actual)) return "unsupported";
            } else if (value != componentFactory && !availableClass(actual)) {
                return "unsupported";
            }
            if (id == null) {
                id = nextObjectId;
                nextObjectId = id == lastObjectId ? 0 : id + 1;
                ids.put(value, id);
                objects.put(id, value);
            }
            if (loaderId > 0) {
                return prefix + "loader:" + loaderId + ":" + Long.toUnsignedString(id, 16)
                        + ":" + actual.getName().replace('.', '/');
            }
            if (value instanceof Object[]) {
                return prefix + "refs:" + Long.toUnsignedString(id, 16) + ":"
                        + loaders.qualify(actual, typeDescriptor(actual)) + ":" + Integer.toHexString(((Object[]) value).length);
            }
            if (actual.isArray()) {
                return prefix + "array:" + Long.toUnsignedString(id, 16) + ":"
                        + typeDescriptor(actual.getComponentType()) + ":" + Integer.toHexString(Array.getLength(value));
            }
            return prefix + OBJECT_PREFIX + Long.toUnsignedString(id, 16) + ":"
                    + loaders.qualify(actual, actual.getName().replace('.', '/'));
        }
    }

    private static Method declaredNative(Class<?> type, String name, String signature) {
        // ART resolves every declared method's parameter types when enumerating
        // methods. A missing optional API must not hide an unrelated declaration.
        if (!CALLABLE_METHOD.matcher(signature).matches()) return null;
        try {
            MethodType requested = MethodType.fromMethodDescriptorString(signature, type.getClassLoader());
            Method method = type.getDeclaredMethod(name, requested.parameterArray());
            if (method.getReturnType() != requested.returnType()) {
                // DEX can overload on the return type alone. Only this ambiguous
                // case requires enumeration, which may encounter an absent API.
                try {
                    method = findMethod(type.getDeclaredMethods(), name, signature);
                } catch (NoClassDefFoundError unavailable) {
                    return null;
                }
            }
            return method != null && Modifier.isNative(method.getModifiers()) ? method : null;
        } catch (NoSuchMethodException | TypeNotPresentException | IllegalArgumentException missing) {
            return null;
        }
    }

    private static String methodDescriptor(Executable method) {
        StringBuilder descriptor = new StringBuilder("(");
        for (Class<?> parameter : method.getParameterTypes()) {
            descriptor.append(typeDescriptor(parameter));
        }
        Class<?> result = method instanceof Method ? ((Method) method).getReturnType() : void.class;
        return descriptor.append(')').append(typeDescriptor(result)).toString();
    }

    private static String typeDescriptor(Class<?> type) {
        String name = type.getName();
        switch (name) {
            case "boolean": return "Z";
            case "byte": return "B";
            case "char": return "C";
            case "short": return "S";
            case "int": return "I";
            case "long": return "J";
            case "float": return "F";
            case "double": return "D";
            case "void": return "V";
            default:
                String binaryName = name.replace('.', '/');
                return type.isArray() ? binaryName : "L" + binaryName + ";";
        }
    }

    private static String stringResponse(String result) {
        if (result.length() > MAX_STRING_CODE_UNITS) {
            throw new IllegalArgumentException("String result exceeds the ART response limit");
        }
        String prefix = "ok\t" + STRING_PREFIX;
        StringBuilder response = new StringBuilder(prefix.length() + 4 * result.length()).append(prefix);
        for (int index = 0; index < result.length(); index++) {
            char unit = result.charAt(index);
            response.append(HEX_DIGITS.charAt(unit >>> 12))
                    .append(HEX_DIGITS.charAt((unit >>> 8) & 0xf))
                    .append(HEX_DIGITS.charAt((unit >>> 4) & 0xf))
                    .append(HEX_DIGITS.charAt(unit & 0xf));
        }
        return response.toString();
    }

    private static String readString(String hex) {
        int length = hex.length() / 4;
        if (hex.length() % 4 != 0 || length > MAX_STRING_CODE_UNITS) {
            throw new IllegalArgumentException("Invalid string argument length");
        }
        char[] units = new char[length];
        for (int index = 0; index < length; index++) {
            int unit = 0;
            for (int digit = 0; digit < 4; digit++) {
                int value = Character.digit(hex.charAt(index * 4 + digit), 16);
                if (value < 0) {
                    throw new IllegalArgumentException("Invalid string argument code unit");
                }
                unit = (unit << 4) | value;
            }
            units[index] = (char) unit;
        }
        return new String(units);
    }

    private static Class<?> loadClass(ClassLoader loader, String descriptor) {
        String name = descriptor;
        if (name.startsWith("L") && name.endsWith(";")) {
            name = name.substring(1, name.length() - 1);
        }
        try {
            return Class.forName(name.replace('/', '.'), false, loader);
        } catch (ClassNotFoundException missing) {
            return null;
        }
    }

    private static Method findMethod(Method[] candidates, String name, String signature) {
        for (Method method : candidates) {
            if (method.getName().equals(name) && methodDescriptor(method).equals(signature)) {
                return method;
            }
        }
        return null;
    }

    private static long readHex(String argument) {
        if (!HEX.matcher(argument).matches()) {
            throw new IllegalArgumentException("Expected one to sixteen hexadecimal digits");
        }
        return Long.parseUnsignedLong(argument, 16);
    }

    private static Object readPrimitive(char type, String argument) {
        long bits = readHex(argument);
        switch (type) {
            case 'Z': return (bits & 0xff) != 0;
            case 'B': return (byte) bits;
            case 'C': return (char) bits;
            case 'S': return (short) bits;
            case 'I': return (int) bits;
            case 'J': return bits;
            case 'F': return Float.intBitsToFloat((int) bits);
            case 'D': return Double.longBitsToDouble(bits);
            default: throw new IllegalArgumentException("Invalid argument descriptor");
        }
    }

    private static long resultBits(char type, Object result) {
        switch (type) {
            case 'Z': return (Boolean) result ? 1 : 0;
            case 'C': return (Character) result;
            case 'F': return Integer.toUnsignedLong(Float.floatToRawIntBits((Float) result));
            case 'D': return Double.doubleToRawLongBits((Double) result);
            case 'V': return 0;
            default: return ((Number) result).longValue();
        }
    }

    private static String failure(Throwable error) {
        return "error\t" + error.getClass().getName();
    }
}

