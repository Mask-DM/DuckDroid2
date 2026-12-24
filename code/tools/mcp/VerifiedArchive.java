// SPDX-License-Identifier: GPL-2.0-only
// Source-file helper for JDK 17+ and Android SDK Build Tools 35.0.0.
// The binary XML, ZIP and signed-data readers are version-specific apksig APIs.
import com.android.apksig.ApkVerifier;
import com.android.apksig.apk.ApkUtils;
import com.android.apksig.internal.apk.AndroidBinXmlParser;
import com.android.apksig.internal.apk.v2.V2SchemeConstants;
import com.android.apksig.internal.apk.v3.V3SchemeConstants;
import com.android.apksig.internal.zip.CentralDirectoryRecord;
import com.android.apksig.internal.zip.LocalFileRecord;
import com.android.apksig.internal.zip.ZipUtils;
import com.android.apksig.util.DataSinks;
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;

import static com.android.apksig.internal.apk.ApkSigningBlockUtilsLite.findApkSignatureSchemeBlock;
import static com.android.apksig.internal.apk.ApkSigningBlockUtilsLite.getLengthPrefixedSlice;

public final class VerifiedArchive {
    private static final HexFormat HEX = HexFormat.of();

    private static void require(boolean condition, String message) {
        if (!condition) throw new IllegalArgumentException(message);
    }

    private static String manifest(ByteBuffer bytes) throws Exception {
        AndroidBinXmlParser xml = new AndroidBinXmlParser(bytes);
        String name = null;
        String version = null;
        boolean root = false;
        while (xml.next() != AndroidBinXmlParser.EVENT_END_DOCUMENT) {
            if (xml.getEventType() != AndroidBinXmlParser.EVENT_START_ELEMENT) continue;
            require(!xml.getName().equals("uses-split"), "split dependency");
            if (xml.getDepth() != 1) continue;
            require(!root && xml.getName().equals("manifest") && xml.getNamespace().isEmpty(),
                    "invalid manifest root");
            root = true;
            for (int i = 0; i < xml.getAttributeCount(); i++) {
                String key = xml.getAttributeName(i);
                int id = xml.getAttributeNameResourceId(i);
                require(!key.equals("split") && !key.equals("configForSplit")
                        && !key.equals("requiredSplitTypes") && !key.equals("splitTypes")
                        && !key.equals("isFeatureSplit") && !key.equals("isSplitRequired"),
                        "split metadata unsupported");
                require(!key.equals("versionCodeMajor") && id != 0x01010576, "versionCodeMajor");
                if (key.equals("package")) {
                    require(name == null && xml.getAttributeNamespace(i).isEmpty()
                            && xml.getAttributeValueType(i) == AndroidBinXmlParser.VALUE_TYPE_STRING,
                            "invalid package attribute");
                    name = xml.getAttributeStringValue(i);
                } else if (id == 0x0101021b) { // android.R.attr.versionCode
                    require(version == null && xml.getAttributeValueType(i) == AndroidBinXmlParser.VALUE_TYPE_INT,
                            "invalid versionCode");
                    version = Integer.toUnsignedString(xml.getAttributeIntValue(i));
                }
            }
        }
        require(name != null && name.length() <= 223
                && name.matches("android|[A-Za-z][A-Za-z0-9_]*(?:[.][A-Za-z][A-Za-z0-9_]*)+"),
                "missing or invalid package");
        require(version != null, "missing versionCode");
        return name + " " + version;
    }

    private static String dexDigest(DataSource apk, ApkUtils.ZipSections zip, long blockOffset) throws Exception {
        CentralDirectoryRecord dex = null;
        int manifests = 0;
        for (CentralDirectoryRecord file : ZipUtils.parseZipCentralDirectory(apk, zip)) {
            String name = file.getName();
            if (name.equals(ApkUtils.ANDROID_MANIFEST_ZIP_ENTRY_NAME)) manifests++;
            if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                require(dex == null && name.equals("classes.dex"), "expected one root classes.dex");
                dex = file;
            }
        }
        require(manifests == 1, "expected one AndroidManifest.xml");
        require(dex != null && dex.getUncompressedSize() > 0, "missing or empty classes.dex");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        LocalFileRecord.outputUncompressedData(apk, dex, blockOffset, DataSinks.asDataSink(digest));
        return HEX.formatHex(digest.digest());
    }

    private static long certificateOffset(ApkUtils.ApkSigningBlock block, int scheme, byte[] verified)
            throws Exception {
        // The slices share only the signing block. Keep the full APK out of the Java heap.
        long size = block.getContents().size();
        require(size > 0 && size <= 16 * 1024 * 1024, "unsupported signing block size");
        byte[] bytes = new byte[(int) size];
        ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        block.getContents().copyTo(0, bytes.length, data);
        data.flip();
        ByteBuffer signers = getLengthPrefixedSlice(findApkSignatureSchemeBlock(data, scheme));
        ByteBuffer signer = getLengthPrefixedSlice(signers);
        require(!signers.hasRemaining(), "multiple signers");
        ByteBuffer signed = getLengthPrefixedSlice(signer);
        getLengthPrefixedSlice(signed); // Content digests precede the certificate sequence.
        ByteBuffer certificates = getLengthPrefixedSlice(signed);
        ByteBuffer leaf = getLengthPrefixedSlice(certificates);
        require(leaf.array() == bytes && leaf.equals(ByteBuffer.wrap(verified)), "signer certificate mismatch");
        return block.getStartOffset() + leaf.arrayOffset() + leaf.position();
    }

    private static String verify(Path path) throws Exception {
        BasicFileAttributes before = Files.readAttributes(path, BasicFileAttributes.class);
        require(before.isRegularFile() && before.size() > 0, "expected a regular APK file");
        try (FileChannel channel = FileChannel.open(path)) {
            return verify(path, before, DataSources.asDataSource(channel));
        }
    }

    private static String verify(Path path, BasicFileAttributes before, DataSource apk) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        apk.feed(0, apk.size(), DataSinks.asDataSink(digest));
        byte[] hash = digest.digest();
        ApkVerifier.Result result = new ApkVerifier.Builder(apk)
                .setMinCheckedPlatformVersion(35).setMaxCheckedPlatformVersion(35).build().verify();
        require(result.isVerified() && (result.isVerifiedUsingV2Scheme() || result.isVerifiedUsingV3Scheme()
                || result.isVerifiedUsingV31Scheme()), "APK verification failed or unsupported scheme");
        require(result.getSignerCertificates().size() == 1, "expected one verified signer");
        require(result.getSigningCertificateLineage() == null, "certificate rotation");
        int scheme = result.isVerifiedUsingV31Scheme() ? V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID
                : result.isVerifiedUsingV3Scheme() ? V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID
                : V2SchemeConstants.APK_SIGNATURE_SCHEME_V2_BLOCK_ID;
        byte[] der = result.getSignerCertificates().get(0).getEncoded();
        ApkUtils.ZipSections zip = ApkUtils.findZipSections(apk);
        ApkUtils.ApkSigningBlock block = ApkUtils.findApkSigningBlock(apk, zip);
        require(der.length > 0 && der.length <= 65536, "unsupported certificate size");
        long offset = certificateOffset(block, scheme, der);
        String dex = dexDigest(apk, zip, block.getStartOffset());
        String identity = manifest(ApkUtils.getAndroidManifest(apk));

        try (FileChannel current = FileChannel.open(path)) {
            require(current.size() == before.size(), "APK size changed");
            DataSources.asDataSource(current).feed(0, before.size(), DataSinks.asDataSink(digest));
        }
        BasicFileAttributes after = Files.readAttributes(path, BasicFileAttributes.class);
        require(before.size() == after.size() && before.lastModifiedTime().equals(after.lastModifiedTime())
                && Objects.equals(before.fileKey(), after.fileKey()) && MessageDigest.isEqual(hash, digest.digest()),
                "APK changed during verification");
        return "DUCK_VERIFIED_APK_V1 " + identity + " " + HEX.formatHex(hash) + " " + dex
                + " " + offset + " " + der.length + " " + HEX.formatHex(digest.digest(der));
    }

    public static void main(String[] args) {
        if (args.length != 1 || args[0].isEmpty()) {
            System.err.println("Usage: java -cp apksigner.jar VerifiedArchive.java BASE.apk");
            System.exit(2);
        }
        try {
            String line = verify(Path.of(args[0]));
            System.out.write((line + "\n").getBytes(StandardCharsets.US_ASCII));
            if (System.out.checkError()) throw new java.io.IOException("cannot write verification record");
        } catch (Exception failure) {
            System.err.println("VerifiedArchive failed: " + failure.getMessage());
            System.exit(1);
        }
    }
}
