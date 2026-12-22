package org.duckdroid.art;

public final class Probe {
    // This bypasses System.out. The first Java call must still get its
    // own protocol reply, with this line arriving on stderr.
    static {
        byte[] marker = "DUCK_ART_PROBE_STDOUT\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        try {
            if (android.system.Os.write(java.io.FileDescriptor.out, marker, 0, marker.length) != marker.length) {
                throw new AssertionError("short probe write");
            }
        } catch (android.system.ErrnoException | java.io.InterruptedIOException failure) {
            throw new ExceptionInInitializerError(failure);
        }
    }

    public static final int FIELD_NUMBER = -19;
    public static final String FIELD_TEXT = "F\0\uD83D\uDE00";
    private static final Probe SHARED = new Probe();

    public final int instanceNumber;
    public final String instanceText = "instance";
    public final Probe related;

    // The core-only worker cannot resolve LocationManager. Its absence must
    // not prevent native lookup of the other overloads in this class.
    public static final class Declarations {
        public static native int choose(int value);
        public native int choose(Probe[][] objects, int[][] values);
        private native int choose(android.location.LocationManager manager);
    }

    private Probe() {
        instanceNumber = -23;
        related = null;
    }

    public Probe(int number, Probe related) {
        if (number < 0) {
            throw new IllegalArgumentException("number must be nonnegative");
        }
        instanceNumber = number;
        this.related = related;
    }

    @Override
    public String toString() {
        return "Probe(" + instanceNumber + ")";
    }

    public void fail() {
        throw new IllegalArgumentException("reflected failure");
    }

    private static int hiddenTotal;

    private static void recordHidden(int delta, String label) {
        if (!"sample".equals(label)) {
            throw new IllegalArgumentException("unexpected label");
        }
        hiddenTotal += delta;
    }

    private int hiddenValue(int bias) {
        return instanceNumber + hiddenTotal + bias;
    }

    int countBytes(byte[] input) {
        return input == null ? 0 : input.length;
    }

    public static long maxHeapBytes() {
        return Runtime.getRuntime().maxMemory();
    }

    public static int evaluate(int input) {
        if (input < 0) {
            throw new IllegalArgumentException("input must be nonnegative");
        }
        return input * 3 + 7;
    }

    public static String text(int sample) {
        if (sample == 0) {
            return null;
        }
        if (sample == 1) {
            return "";
        }
        return "A\0\uD83D\uDE00Z";
    }

    public static int textScore(String value) {
        return "X\0Y".equals(value) ? 63 : -1;
    }

    public static java.io.File runtimeFile(String leaf) {
        return new java.io.File("/data/local/tmp", leaf);
    }

    public static java.util.HashMap<String, Object> runtimeMap(java.io.File file) {
        java.util.HashMap<String, Object> values = new java.util.HashMap<>();
        values.put("file", file);
        return values;
    }

    public static boolean containsAlias(java.util.HashMap<String, Object> values) {
        return values.get("file") != null && values.get("file") == values.get("alias");
    }

    public static Probe shared() {
        return SHARED;
    }

    public Probe match(Object other) {
        return this == other ? this : null;
    }

    public static byte[] editBytes(byte[] bytes, byte[] alias) {
        if (bytes != alias) throw new AssertionError("array identity");
        if (bytes == null) return null;
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] != (byte) (29 * i + (i >>> 8))) {
                throw new AssertionError("array upload at " + i);
            }
            alias[i] ^= 0xa5;
        }
        return bytes;
    }

    public static byte[] copyBytes(byte[] bytes) {
        byte[] copy = bytes.clone();
        copy[copy.length - 1] ^= 1;
        return copy;
    }

    public static void failBytes(byte[] bytes) {
        if (bytes[8192] != 37) throw new AssertionError("guest edit lost");
        bytes[8192] = -23;
        throw new IllegalArgumentException("array edited");
    }

    public static void mixWords(int[] words, long[] wide) {
        if (words.length != 3 || words[0] != 0x01020304 || words[1] != 0x89abcdef ||
                words[2] != Integer.MIN_VALUE || wide.length != 3 || wide[0] != 0x0123456789abcdefL ||
                wide[1] != 0xfedcba9876543210L || wide[2] != Long.MIN_VALUE) {
            throw new AssertionError("word upload");
        }
        words[1] = (int) (wide[1] >>> 32);
        wide[0] = ((long) words[2] << 32) | (words[0] & 0xffffffffL);
    }

    public static final Class<?> PROBE_TYPE = Probe.class;

    public static CharSequence[] names(CharSequence[] values) {
        if (!"abc".contentEquals(values[0])) throw new AssertionError("CharSequence upload");
        String original = values[0].toString();
        values[0] = "xyz";
        return new String[] {original};
    }

    public static Class<?>[] types(Class<?> type, Class<?>[] mirrors) {
        if (type != Probe.class || mirrors.length != 4 || mirrors[0] != int.class ||
                mirrors[1] != String.class || mirrors[2] != int[][].class || mirrors[3] != null) {
            throw new AssertionError("class mirror upload");
        }
        mirrors[0] = void.class;
        mirrors[1] = type;
        mirrors[3] = Probe[][].class;
        return mirrors;
    }

    public static Object[] editGraph(Object[] roots, int[][] grid) {
        if (roots.length != 4 || roots[0] != roots || roots[1] != grid ||
                !"guest".equals(roots[2]) || roots[3] != null || grid.length != 2 ||
                grid[0] != grid[1] || grid[0][0] != 17) {
            throw new AssertionError("reference graph upload");
        }
        grid[0][0] = 19;
        grid[1] = new int[] {23};
        roots[2] = null;
        roots[3] = "java";
        Object[] result = {null, roots, new Probe[] {SHARED, null}, grid[1]};
        result[0] = result;
        return result;
    }

    public static void failReferences(Probe[] values) {
        if (values[0] != SHARED || values[1] != SHARED) throw new AssertionError("reference alias");
        values[0] = null;
        throw new IllegalArgumentException("references edited");
    }

    public static final float NEGATIVE_ZERO = -0.0f;

    public static double typedResult(float f, int n, Object value, double bits) {
        if (Float.floatToRawIntBits(f) != 0x80000000 || n != -13 || value != Probe.class) {
            throw new AssertionError("typed argument");
        }
        return bits;
    }

    public static int scopeNumber;
    public static ClassLoader runtimeChild;
    public static Object runtimeInstance;

    public static void setup(String dexPath) throws ReflectiveOperationException, java.io.IOException {
        ClassLoader parent = Probe.class.getClassLoader().getParent();
        ClassLoader first = new dalvik.system.DexClassLoader(dexPath, null, null, parent);
        runtimeChild = new dalvik.system.PathClassLoader(dexPath, first);
        byte[] dex = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(dexPath));
        ClassLoader second = new dalvik.system.InMemoryDexClassLoader(java.nio.ByteBuffer.wrap(dex), parent);
        Class<?> delegated = runtimeChild.loadClass(Probe.class.getName());
        Class<?> other = second.loadClass(Probe.class.getName());
        if (delegated.getClassLoader() != first || other.getClassLoader() != second) {
            throw new AssertionError("unexpected runtime loader delegation");
        }
        runtimeInstance = other.getMethod("shared").invoke(null);
    }

    public static Class<?> contextType() throws ClassNotFoundException {
        return Class.forName(Probe.class.getName(), false, Thread.currentThread().getContextClassLoader());
    }

    public static int scope(int number) {
        if (number != 0) scopeNumber = number;
        return scopeNumber;
    }

    public static Probe[] checkScope(ClassLoader loader, Class<?> type, Probe[] values, int expected) {
        boolean context = loader == Thread.currentThread().getContextClassLoader();
        if (loader != Probe.class.getClassLoader() || type != Probe.class ||
                values.getClass() != Probe[].class || values.length != 1 ||
                values[0].instanceNumber != scopeNumber || scopeNumber != expected || context != (expected == 29)) {
            throw new AssertionError("class loader identity");
        }
        return values;
    }

    public static int callExercise(int number) {
        return exercise(number);
    }

    public static native int runLoaders(int flags);
    // These declarations exercise rejection only. Invoking them through
    // the ordinary JNI ABI would be invalid.
    @dalvik.annotation.optimization.FastNative
    public static native int fastOnly(int input);
    @dalvik.annotation.optimization.CriticalNative
    public static native int criticalOnly(int input);

    public static native int runCallbacks();
    public static native int pair(int a, int b);
    public static native long wide(long value);
    public native double mixed(boolean z, float zero, byte b, double d1, char c, float f2,
            short s, double d3, int i, float f4, long j, double d5, int stacked, float f6,
            double d7, float f8, Probe alias, double payload, byte sb, float f10, long sj,
            double d11, char sc, short ss, boolean sz, Object empty, float f12, long minimumLong,
            int minimumInt, double d13, float f14, double d15);
    public static native float floatBits(double zero, float value);
    public static native byte narrow(boolean z, byte b, short s, char c);
    public static native int editWindow();
    public native Probe editReferences(Probe owner, Probe[] values);
    public static native Class<?> echoType(Class<?> type);
    public static native Object[] createReferences();
    public static native int referenceLength(Object[] values);
    public static native void updateReferences(Object[] values);
    public static byte[] window;
    public static Probe published;

    public Probe(byte[] bytes) {
        instanceNumber = 42;
        related = null;
        published = this;
        window = bytes;
        bytes[0] = 41;
        if (editWindow() != 41 || bytes[0] != 42) throw new AssertionError("constructor callback");
        window = null;
    }

    public static byte[] keepBytes() {
        window = new byte[] {3};
        return window;
    }

    public static int retainedValue() {
        int value = window[0];
        window = null;
        return value;
    }

    public static void editPrimitives(boolean[] z, char[] c, short[] s, float[] f, double[] d) {
        if (!z[0] || c[0] != 0xff21 || s[0] != -257 || Float.floatToRawIntBits(f[0]) != 0x80000000 ||
                Double.doubleToRawLongBits(d[0]) != 0x7ff8000000001234L) {
            throw new AssertionError("primitive input");
        }
        z[0] = false;
        c[0] = 0x1234;
        s[0] = Short.MIN_VALUE;
        f[0] = Float.intBitsToFloat(0x7fc01234);
        d[0] = -0.0;
    }

    private static void checkMixedCallbacks() {
        long payload = 0x7ff8000000001234L;
        double result = SHARED.mixed(true, -0.0f, (byte) -113, 1.25, '\uff21', 2.5f,
                (short) -257, -3.75, 0x89abcdef, -4.25f, 0x8123456789abcdefL, 5.5, 0x13579bdf,
                6.75f, -7.25, 8.5f, SHARED, Double.longBitsToDouble(payload), (byte) -101, -10.75f,
                0x76543210fedcba98L, 11.125, '\ufe10', (short) -22001, false, null, 12.5f,
                Long.MIN_VALUE, Integer.MIN_VALUE, -13.0, 14.25f, -15.5);
        if (Double.doubleToRawLongBits(result) != payload) {
            throw new AssertionError("mixed callback result " + result);
        }
        if (Float.floatToRawIntBits(floatBits(-0.0, -0.0f)) != 0x80000000 ||
                Float.floatToRawIntBits(floatBits(-0.0, Float.intBitsToFloat(0x7fc01234))) != 0x7fc01234) {
            throw new AssertionError("float callback bits");
        }
        if (narrow(true, (byte) -17, Short.MIN_VALUE, Character.MAX_VALUE) != -17) {
            throw new AssertionError("narrow callback result");
        }
    }

    private static void checkReferenceCallbacks() {
        Probe[] values = {SHARED, null};
        if (SHARED.editReferences(SHARED, values) != SHARED || values[1] != SHARED) {
            throw new AssertionError("instance callback identity");
        }
        if (echoType(int.class) != int.class || echoType(Probe[].class) != Probe[].class ||
                echoType(null) != null) {
            throw new AssertionError("class callback");
        }
        Object[] created = createReferences();
        if (created == null || created.length != 3 || created[0] != created ||
                created[1] != Probe.class || created[2] != null || referenceLength(created) != 3) {
            throw new AssertionError("native array result");
        }
        updateReferences(created);
        if (created[2] != SHARED) throw new AssertionError("callback writeback");
        try {
            updateReferences(null);
            throw new AssertionError("missing reference callback exception");
        } catch (IllegalArgumentException expected) {
            if (!"missing array".equals(expected.getMessage())) throw expected;
        }
    }

    public static int callbacks(byte[] bytes) {
        window = bytes;
        try {
            bytes[0] = 41;
            if (editWindow() != 41 || bytes[0] != 42) throw new AssertionError("callback array");
            if (pair(-11, 23) != -34 || wide(0x8123456789abcdefL) != 0x8123456776543210L) {
                throw new AssertionError("callback scalar ABI");
            }
            try {
                exercise(-1);
                throw new AssertionError("missing callback exception");
            } catch (IllegalArgumentException expected) {
                if (!"input must be nonnegative".equals(expected.getMessage())) throw expected;
            }
            checkMixedCallbacks();
            checkReferenceCallbacks();
            return exercise(21) + bytes[0];
        } finally {
            window = null;
        }
    }

    public static native int stressObjects(int count);

    public static native int exercise(int input);
}

