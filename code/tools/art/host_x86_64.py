#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Optional standalone Android 15 ART worker for x86_64 Linux."""
import argparse
import hashlib
import io
import os
import re
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

# Only this SDK archive has the partition layout and file set used below.
SDK_SHA256 = "6dd7de33e63ef105cf2fabea6badda1dbe7665c96d8908e5f6e1407e63ff4556"
SYSTEM_OFFSET, SYSTEM_LENGTH = 3145728, 913612800
ART = "/apex/com.android.art"
ICU = "/apex/com.android.i18n"
RUNTIME = "/apex/com.android.runtime"
DATA = "/data/local/tmp/dd"
FRAMEWORK = "/system/framework/framework.jar"
JARS = "core-oj core-libart okhttp bouncycastle apache-xml".split()
LIBS = {
    "art": """libandroidio libart libartbase libartpalette libbase libc++ libdexfile
              libexpat libjavacore liblz4 liblzma libnativebridge libnativehelper
              libnativeloader libopenjdk libopenjdkjvm libprofile libsigchain libunwindstack""",
    "i18n": "libicu libicu_jni libicui18n libicuuc",
    "os.statsd": "libstatspull libstatssocket",
    "runtime": "bionic/libc bionic/libdl bionic/libdl_android bionic/libm",
    "system": """heapprofd_client_api libapexsupport libartpalette-system libbinder libbinder_ndk
                 libcgrouprc libcutils libdebugstore_cxx liblog libnetd_client libpackagelistparser
                 libpcre2 libprocessgroup libprocinfo libselinux libtombstoned_client libutils
                 libvndksupport libz""",
}
FILES = {
    "art": ["bin/dalvikvm64", *[f"javalib/{jar}.jar" for jar in JARS]],
    "runtime": ["bin/linker64"],
    "i18n": ["etc/icu/icudt75l.dat", "javalib/core-icu4j.jar"],
    "conscrypt": ["javalib/conscrypt.jar"],
    "tzdata": ["etc/tz/tz_version", "etc/tz/tzdata",
               *[f"etc/tz/versioned/8/icu/{name}.res" for name in
                 ("metaZones", "timezoneTypes", "windowsZones", "zoneinfo64")]],
    "os.statsd": [],
}


def dump(image, dest, names):
    # debugfs can return success even when a dump command failed.
    for name in names:
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
    commands = "".join(f"dump /{name} {name}\n" for name in names)
    subprocess.run(["debugfs", "-f", "-", image], cwd=dest, text=True,
                   input=commands, stdout=subprocess.DEVNULL, check=True)
    for name in names:
        path = dest / name
        if not path.stat().st_size:
            raise ValueError(f"empty SDK file {name}")
        path.chmod(0o555 if name.startswith("bin/") else 0o444)


def framework_libraries(system, root):
    # libhwui also opens libandroid.so at runtime for HardwareBuffer.
    # Only inspect files from the pinned SDK. Never execute them at prepare time.
    needed = {"libandroid_runtime.so", "libandroid.so"}
    present = {library.name for library in root.rglob("*.so")}
    while missing := sorted(needed - present):
        names = ["system/lib64/" + name for name in missing]
        dump(system, root, names)
        present.update(missing)
        dynamic = subprocess.check_output(["readelf", "-dW", *names], cwd=root,
                                          env={**os.environ, "LC_ALL": "C"}, text=True)
        dependencies = re.findall(r"\(NEEDED\).*?\[([\w.+@-]+\.so)\]", dynamic)
        if not dependencies or len(dependencies) != dynamic.count("(NEEDED)"):
            raise ValueError("unrecognized readelf dependency list for framework JNI")
        needed.update(dependencies)


def extract(archive, work, root, framework, jni):
    system = work / "system.img"
    with archive.open("rb") as src:
        if hashlib.file_digest(src, "sha256").hexdigest() != SDK_SHA256:
            raise ValueError("expected the original x86_64-35_r02.zip (SHA-256 mismatch)")
        with ZipFile(src) as sdk, sdk.open("x86_64/system.img") as image, system.open("wb") as out:
            image.seek(SYSTEM_OFFSET)
            left = SYSTEM_LENGTH
            while left:
                block = image.read(min(left, 1 << 20))
                if not block:
                    raise ValueError("truncated system partition")
                out.write(block)
                left -= len(block)
    packages = {name: f"system/apex/com.android.{name}." +
                ("capex" if name in ("art", "conscrypt") else "apex") for name in FILES}
    dump(system, work, list(packages.values()))
    files = [f"system/lib64/{name}.so" for name in LIBS["system"].split()]
    if framework or jni:
        files.append(FRAMEWORK[1:])
    dump(system, root, files)
    for name, package in packages.items():
        payload = work / "payload.img"
        with ZipFile(work / package) as apex:
            if package.endswith(".capex"):
                with ZipFile(io.BytesIO(apex.read("original_apex"))) as inner:
                    payload.write_bytes(inner.read("apex_payload.img"))
            else:
                payload.write_bytes(apex.read("apex_payload.img"))
        libs = [f"lib64/{lib}.so" for lib in LIBS.get(name, "").split()]
        if jni and name == "i18n":
            libs.append("lib64/libandroidicu.so")
        dump(payload, root / ("apex/com.android." + name), FILES[name] + libs)
    if jni:
        framework_libraries(system, root)


def prepare(args):
    dest = args.root.absolute()
    if dest.exists() or dest.is_symlink():
        raise ValueError(f"destination already exists: {dest}")
    if args.framework_jni:
        worker, properties = (path.resolve(strict=True) for path in args.framework_jni)
        if not worker.is_file() or not os.access(worker, os.X_OK) or not properties.is_file():
            raise ValueError("expected an executable worker and a regular property file")
    with tempfile.TemporaryDirectory(dir=dest.parent) as directory:
        work = Path(directory).absolute()
        root = work / "root"
        extract(args.archive, work, root, args.framework, args.framework_jni)
        for name in ("proc", "dev", "system/bin", "system/etc", "system/framework",
                     "linkerconfig", "data/dalvik-cache", DATA[1:]):
            (root / name).mkdir(parents=True, exist_ok=True)
        for name in ("null", "zero", "urandom", "random"):
            (root / "dev" / name).touch()
        (root / "system/bin/linker64").symlink_to(RUNTIME + "/bin/linker64")
        public = ["libc.so", "libdl.so", "libm.so", "liblog.so"]
        if args.framework_jni:
            subprocess.run([worker, "--export-art-properties", properties, root / "dev/__properties__"],
                           check=True)
            public.append("libandroid_runtime.so")
        (root / "system/etc/public.libraries.txt").write_text("\n".join(public) + "\n")
        paths = ":".join([ART + "/lib64", RUNTIME + "/lib64/bionic", ICU + "/lib64",
                          "/apex/com.android.os.statsd/lib64", "/system/lib64"])
        config = [f"dir.art = {ART}/bin", "[art]",
                  "additional.namespaces = com_android_art,com_android_i18n,com_android_conscrypt",
                  "namespace.default.visible = true", f"namespace.default.search.paths = {paths}"]
        for name in ("art", "i18n", "conscrypt"):
            ns = "namespace.com_android_" + name
            config.extend([ns + ".visible = true", ns + ".isolated = true",
                           ns + ".links = default", ns + ".link.default.allow_all_shared_libs = true"])
        (root / "linkerconfig/ld.config.txt").write_text("\n".join(config) + "\n")
        root.rename(dest)


def run(args):
    root = args.root.resolve(strict=True)
    jars = [f"{ART}/javalib/{jar}.jar" for jar in JARS]
    jars.extend([ICU + "/javalib/core-icu4j.jar", "/apex/com.android.conscrypt/javalib/conscrypt.jar"])
    if (root / FRAMEWORK[1:]).is_file():
        jars.append(FRAMEWORK)
    flags = ["--host-x86_64"]
    user_map = "--map-current-user"
    properties = root / "dev/__properties__"
    runtime = root / "system/lib64/libandroid_runtime.so"
    helper = root / DATA[1:] / "libduckframeworkjni.so"
    if properties.exists() or runtime.exists() or helper.exists():
        if not runtime.is_file() or FRAMEWORK not in jars or not properties.is_dir():
            raise ValueError("incomplete framework JNI root")
        if not helper.is_file():
            raise ValueError(f"missing framework JNI helper: {helper}")
        # Bionic accepts only root-owned areas. Map the invoking user to UID/GID
        # zero inside the private namespace, without changing ownership on disk.
        for name in ("property_info", "properties_serial", "u:object_r:default_prop:s0"):
            area = (properties / name).lstat()
            if (not stat.S_ISREG(area.st_mode) or not area.st_size or area.st_mode & 0o222
                    or (area.st_uid, area.st_gid) != (os.getuid(), os.getgid())):
                raise ValueError(f"expected read-only properties prepared by this user: {name}")
        user_map = "--map-root-user"
        flags.append("--framework-jni")
    cp = ":".join(jars)
    # Keep fd 0 and fd 1 for the existing ART protocol. Only mount inside
    # private namespaces. Pass all user paths as positional arguments.
    mount = """
        mount --bind "$1" "$1"
        mount -o remount,bind,ro "$1"
        mount --bind /proc "$1/proc"
        for f in null zero urandom random; do mount --bind "/dev/$f" "$1/dev/$f"; done
        shift
        exec env -i "$@"
    """
    os.execvp("unshare", ["unshare", user_map, "--keep-caps", "-mnipf",
              "--kill-child", "--mount-proc", "sh", "-ec", mount, "art", str(root),
              "PATH=/system/bin", "ANDROID_ROOT=/system", "ANDROID_DATA=/data",
              "ANDROID_ART_ROOT=" + ART, "ANDROID_RUNTIME_ROOT=" + RUNTIME,
              "ANDROID_I18N_ROOT=" + ICU, "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
              "BOOTCLASSPATH=" + cp, "/usr/sbin/chroot", str(root), ART + "/bin/dalvikvm64",
              "-Xint", "-Xms4m", "-Xmx64m", "-Xtarget-sdk-version:35", "-XX:ParallelGCThreads=1",
              "-XX:ConcGCThreads=1", "-Xnoimage-dex2oat", "-Xbootclasspath:" + cp,
              "-Ximage:/system/framework/boot.art", "-cp", DATA + "/worker.dex",
              "org.duckdroid.art.ArtWorker", *flags, *args.worker_args])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    init = commands.add_parser("prepare")
    init.add_argument("archive", type=Path)
    init.add_argument("root", type=Path)
    mode = init.add_mutually_exclusive_group()
    mode.add_argument("--framework", action="store_true", help="include framework.jar for class lookup")
    mode.add_argument("--framework-jni", nargs=2, type=Path, metavar=("WORKER", "PROPERTY_FILE"),
                      help="include AndroidRuntime JNI and export the worker's bionic property areas")
    init.set_defaults(action=prepare)
    start = commands.add_parser("run")
    start.add_argument("root", type=Path)
    start.add_argument("worker_args", nargs=argparse.REMAINDER)
    start.set_defaults(action=run)
    options = parser.parse_args()
    if options.action == run and not options.worker_args:
        start.error("expected a guest DEX path")
    try:
        options.action(options)
    except (OSError, ValueError, KeyError, BadZipFile, subprocess.CalledProcessError) as error:
        print(f"host ART: {error}", file=sys.stderr)
        sys.exit(1)
