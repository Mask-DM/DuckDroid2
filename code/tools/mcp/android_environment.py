# SPDX-License-Identifier: GPL-2.0-only
"""Deploy the immutable Android partitions separately from each APK's writable data."""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath


PARTITIONS = ("system", "apex", "linkerconfig", "system_ext", "product", "vendor", "odm",
              "system_dlkm", "vendor_dlkm", "odm_dlkm", "bin", "etc")
HELPERS = ("system/framework/duck-host.jar", "system/lib64/libduckframeworkjni.so")
LINKER = "/linkerconfig/com.android.art/ld.config.txt"
VM = "/apex/com.android.art/bin/dalvikvm64"
PLATFORM_PERMISSIONS = "/system/framework/duck-permissions.bin"
PERMISSION_HEADER = struct.Struct(">8sII")
EXPORT_TIMEOUT_SECONDS = 360
ART_PROPERTIES = "art-runtime.prop"
ART_KEYS = frozenset(("dalvik.vm.heapstartsize", "dalvik.vm.heapsize", "dalvik.vm.heapgrowthlimit",
                      "dalvik.vm.heapminfree", "dalvik.vm.heapmaxfree", "dalvik.vm.heaptargetutilization",
                      "ro.dalvik.vm.enable_uffd_gc"))


def guest_file(root, name, *, optional=False, regular_leaf=False):
    """Follow absolute Android symlinks relative to the guest root, never the host /."""
    current = root
    pending = list(reversed(PurePosixPath(name).parts))
    hops = 0
    while pending:
        part = pending.pop()
        if part == "/":
            current = root
        elif part == "..":
            if current == root:
                raise ValueError(f"guest link escapes the system root: {name}")
            current = current.parent
        else:
            current /= part
            if current.is_symlink():
                hops += 1
                if hops > 40:
                    raise ValueError(f"too many guest links: {name}")
                if not pending:
                    if regular_leaf:
                        raise ValueError(f"expected a regular file for {name}")
                    optional = False  # A present file link must resolve to a real input.
                pending.extend(reversed(PurePosixPath(os.readlink(current)).parts))
            elif optional and not current.exists():
                return None
            elif pending and not current.is_dir():
                raise ValueError(f"missing guest directory for {name}")
    if not current.is_file() or not current.stat().st_size:
        raise ValueError(f"missing or empty guest file: {name}")
    return current


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as data:
        for chunk in iter(lambda: data.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _art_properties(root, record):
    """Use init's static partition order for ART, keeping other system properties intact."""
    sources = []
    overrides = {}
    base = guest_file(root, "/system/build.prop").read_bytes()
    sources.append("/system/build.prop")


    def include(name, sdk_key=None):
        path = guest_file(root, name, optional=True, regular_leaf=True)
        if path is None:
            return False, None
        data = path.read_bytes()
        sources.append(name)
        record["sha256"][name] = hashlib.sha256(data).hexdigest()
        sdk = None
        for number, raw in enumerate(data.decode("utf-8").split("\n"), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.split(None, 1)[0] == "import":
                raise ValueError(f"{name}:{number}: property imports are unsupported")
            key, equals, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if key not in ART_KEYS and key != sdk_key:
                continue
            if not equals or "\0" in value or "\r" in value:
                raise ValueError(f"{name}:{number}: invalid property {key}")
            if key == sdk_key:
                sdk = value
            else:
                overrides[key] = value
        return True, sdk

    def partition(name, legacy_sdk):
        # init/property_service.cpp: canonical since S, otherwise gate both
        # legacy paths using the last SDK assignment in those two files.
        found, _ = include(f"/{name}/etc/build.prop")
        if found:
            return
        key = f"ro.{name}.build.version.sdk"
        sdk = None
        for filename in ("default.prop", "build.prop"):
            _, value = include(f"/{name}/{filename}", key)
            if value is not None:
                sdk = value
        if sdk is not None and (not sdk.isascii() or not sdk.isdecimal() or int(sdk) > legacy_sdk):
            raise ValueError(f"unsupported legacy property layout for {name}: {key}={sdk}")

    partition("system_ext", 30)
    for name in ("/system_dlkm/etc/build.prop", "/vendor/default.prop", "/vendor/build.prop",
                 "/vendor_dlkm/etc/build.prop", "/odm_dlkm/etc/build.prop"):
        include(name)
    partition("odm", 28)
    partition("product", 30)
    if overrides:
        if not base.endswith(b"\n"):
            base += b"\n"
        base += "".join(f"{k}={v}\n" for k, v in sorted(overrides.items())).encode("utf-8")
    record["system"]["art_property_sources"] = sources
    record["art_runtime_sha256"] = hashlib.sha256(base).hexdigest()
    return base


def linker_config(root):
    # Android chooses per-executable configs. DuckDroid2 consumes one file,
    # with every directory selector preceding the first namespace section.
    prefixes, sections = [], []
    for name in (LINKER, "/linkerconfig/ld.config.txt"):
        lines = guest_file(root, name).read_text().splitlines()
        first = next((i for i, line in enumerate(lines) if line.strip().startswith("[")), None)
        if first is None:
            raise ValueError(f"missing linker section in {name}")
        required = "/apex/com.android.art/bin" if name == LINKER else "/system"
        if not any(line.startswith("dir.") and line.partition("=")[2].strip().rstrip("/") in
                   (required, required + "/bin") for line in lines[:first]):
            raise ValueError(f"{name} does not cover {required}")
        prefixes.extend(lines[:first])
        sections.extend(lines[first:])
    return "\n".join(prefixes + sections) + "\n"


def inspect_environment(root, helper, boot):
    for directory in (root, helper):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(f"not a deployment directory: {directory}")
    if guest_file(root, PLATFORM_PERMISSIONS, optional=True) is not None:
        raise ValueError(f"ROM conflicts with the deployment helper: {PLATFORM_PERMISSIONS}")
    props = guest_file(root, "/system/build.prop")
    if props != root / "system/build.prop":
        raise ValueError("worker requires /system/build.prop to be a regular file")
    values = dict(line.split("=", 1) for line in props.read_text().splitlines()
                  if "=" in line and not line.startswith("#"))
    if values.get("ro.build.version.sdk") != "35":
        raise ValueError("expected Android 15 ro.build.version.sdk=35 in /system/build.prop")
    if "ro.product.cpu.abi" in values and values["ro.product.cpu.abi"] != "arm64-v8a":
        raise ValueError("ro.product.cpu.abi is not arm64-v8a")
    if boot.is_symlink() or not boot.is_file():
        raise ValueError("missing bootclasspath.txt")
    lines = boot.read_text().splitlines()
    if len(lines) != 1:
        raise ValueError("expected one BOOTCLASSPATH line")
    jars = lines[0].split(":")
    if len(set(jars)) != len(jars):
        raise ValueError("duplicate BOOTCLASSPATH entry")
    for required in ("/apex/com.android.art/javalib/core-oj.jar", "/system/framework/framework.jar"):
        if required not in jars:
            raise ValueError(f"missing BOOTCLASSPATH entry: {required}")
    for item in jars:
        path = PurePosixPath(item)
        if (not item.startswith(("/apex/", "/system/", "/system_ext/", "/product/"))
                or ".." in path.parts or item != str(path) or path.suffix != ".jar"
                or item == "/" + HELPERS[0]):
            raise ValueError(f"invalid BOOTCLASSPATH entry: {item!r}")
    files = {name: guest_file(root, name) for name in (
        "/system/build.prop", "/system/framework/framework-res.apk", LINKER, "/linkerconfig/ld.config.txt", VM,
        "/apex/com.android.art/lib64/libart.so", "/apex/com.android.runtime/lib64/bionic/libc.so",
        "/system/bin/linker64", "/system/bin/idmap2", "/system/lib64/libandroidfw.so",
        "/system/lib64/libandroid_runtime.so", *jars)}
    for item in HELPERS:
        path = guest_file(helper, "/" + item)
        if path != helper / item:
            raise ValueError(f"helper must be a regular file: {item}")
        files["/" + item] = path
    for name, path in files.items():
        executable = name in (VM, "/system/bin/linker64", "/system/bin/idmap2")
        if executable and not os.access(path, os.X_OK):
            raise ValueError(f"missing execute permission: {name}")
        if executable or name.endswith(".so"):
            with path.open("rb") as data:
                header = data.read(20)
            if (header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\xb7\x00"):
                raise ValueError(f"expected ARM64 ELF: {name}")
    resources = "/system/framework/framework-res.apk"
    for name in [*jars, "/" + HELPERS[0], resources]:
        required = ("AndroidManifest.xml", "resources.arsc") if name == resources else ("classes.dex",)
        try:
            with zipfile.ZipFile(files[name]) as archive:
                for entry in required:
                    if entry not in archive.namelist() or not archive.getinfo(entry).file_size:
                        raise ValueError(f"missing or empty {entry} in {name}")
        except zipfile.BadZipFile as error:
            raise ValueError(f"invalid Android archive {name}: {error}") from error
    summary = dict(api=35, abi="arm64-v8a", build_id=values.get("ro.build.id"),
                   android_root="/system", art_root="/apex/com.android.art", android_data="/data",
                   executable=VM, linker_config=LINKER, boot_jars=len(jars))
    return dict(system=summary, sha256={name: digest(path) for name, path in files.items()},
                boot_sha256=digest(boot))


def _flag_hashes(root):
    # PackageParser2 consults per-partition Android 15 feature flags. Absence is
    # significant: adding a previously missing input must invalidate the table.
    result = {}
    for partition in ("system", "system_ext", "product", "vendor"):
        name = f"/{partition}/etc/aconfig_flags.pb"
        path = guest_file(root, name, optional=True)
        if path is not None:
            result[name] = digest(path)
    return result


def _permission_table(path):
    if not path.is_file() or path.resolve() != path.absolute():
        raise ValueError(f"missing or invalid platform permission table: {path}")
    with path.open("rb") as stream:
        header = stream.read(PERMISSION_HEADER.size)
        if len(header) != PERMISSION_HEADER.size:
            raise ValueError(f"truncated platform permission header: {path}")
        magic, count, size = PERMISSION_HEADER.unpack(header)
        if magic != b"DDPERM01" or not 1 <= count <= 65535 or not 1 <= size <= 8 * 1024 * 1024:
            raise ValueError(f"invalid platform permission header: {path}")
        data = stream.read(size + 1)
        if len(data) != size:
            raise ValueError(f"incorrect platform permission payload length: {path}")
    return header + data


def inspect_platform_permissions(root, helper):
    data = _permission_table(helper / PLATFORM_PERMISSIONS[1:])
    return {PLATFORM_PERMISSIONS: hashlib.sha256(data).hexdigest(), **_flag_hashes(root)}


def _export_platform_permissions(worker, target, state):
    # Use a separate writable root. Only the validated table enters the deployment.
    (state / "data/local/tmp").mkdir(parents=True)
    (state / "data/resource-cache").mkdir(mode=0o771)
    (state / "data/resource-cache").chmod(0o771)
    command = [str(worker), "--export-platform-permissions", str(target / "bootclasspath.txt"),
               "--filesystem-root", str(target / "host-app"), "--filesystem-root", str(target / "root"),
               "--filesystem-write-root", str(state), "--low-memory", "--mmap-immutable-roots",
               "--linker-config", str(target / "ld.config.txt"),
               "--property-file", str(target / ART_PROPERTIES),
               "--init-timeout-us", str(EXPORT_TIMEOUT_SECONDS * 1_000_000)]
    with tempfile.TemporaryFile(dir=state.parent) as log:
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=EXPORT_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            failure = f"worker timed out after {EXPORT_TIMEOUT_SECONDS} seconds"
        else:
            if result.returncode:
                failure = f"worker exited with code {result.returncode}"
            else:
                try:
                    return _permission_table(state / "data/local/tmp/duck-permissions.bin")
                except ValueError as error:
                    failure = str(error)
        log.seek(max(0, log.seek(0, os.SEEK_END) - 4096))
        detail = log.read().decode("utf-8", errors="replace").strip()
        raise ValueError(f"platform permission export failed: {failure}" + (f": {detail}" if detail else ""))


def check_environment(directory):
    directory = directory.resolve(strict=True)
    manifest = directory / "environment.json"
    apps = directory / "apps"
    if manifest.is_symlink() or not manifest.is_file() or apps.is_symlink() or not apps.is_dir():
        raise ValueError("incomplete deployment: expected environment.json and apps/")
    saved = json.loads(manifest.read_text(encoding="utf-8"))
    version = saved.get("format") if isinstance(saved, dict) else None
    if type(version) is not int or version not in (1, 2) or not isinstance(saved.get("aapt"), str):
        raise ValueError("invalid Android deployment record")
    aapt = saved["aapt"]
    if not os.path.isabs(aapt) or shutil.which(aapt) != aapt:
        raise ValueError(f"unavailable aapt: {aapt}")
    merged = directory / "ld.config.txt"
    if (merged.is_symlink() or not merged.is_file()
            or merged.read_text() != linker_config(directory / "root")):
        raise ValueError("deployed ld.config.txt does not match the Android linker configurations")
    root, helper = directory / "root", directory / "host-app"
    actual = inspect_environment(root, helper, directory / "bootclasspath.txt")
    if version == 2:
        actual["sha256"].update(inspect_platform_permissions(root, helper))
    elif os.path.lexists(helper / PLATFORM_PERMISSIONS[1:]):
        raise ValueError("unregistered platform permission table in format 1 deployment")
    # Old deployments never used a sidecar. Never select a file merely
    # because it happens to exist next to an older manifest.
    runtime = directory / ART_PROPERTIES
    if version == 2 and "art_runtime_sha256" in saved:
        expected = _art_properties(root, actual)
        if runtime.is_symlink() or not runtime.is_file() or runtime.read_bytes() != expected:
            raise ValueError(f"missing or inconsistent deployed {ART_PROPERTIES}")
    elif os.path.lexists(runtime):
        raise ValueError(f"unregistered {ART_PROPERTIES}")
    if saved != dict(actual, format=version, aapt=aapt):
        hashes = saved.get("sha256")
        if isinstance(hashes, dict):
            for name in sorted(hashes.keys() | actual["sha256"].keys()):
                if hashes.get(name) != actual["sha256"].get(name):
                    raise ValueError(f"deployed Android input differs from environment.json: {name}")
        raise ValueError("deployed Android inputs changed, verify environment.json")
    return actual["system"], aapt


def deploy_environment(system_root, helper, boot, output, aapt, *, worker=None):
    root, helper, boot = (path.resolve(strict=True) for path in (system_root, helper, boot))
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"deployment already exists: {output}")
    output = output.resolve()
    if output.is_relative_to(root) or output.is_relative_to(helper):
        raise ValueError("choose a deployment outside the input trees")
    executable = shutil.which(aapt)
    if not executable:
        raise ValueError(f"unavailable aapt: {aapt}")
    worker = (Path(__file__).resolve().parents[1] / "duckemu_worker"
              if worker is None else Path(worker).absolute())
    if not worker.is_file() or not os.access(worker, os.X_OK):
        raise ValueError(f"unavailable duckemu_worker: {worker}")
    source = inspect_environment(root, helper, boot)
    source["sha256"].update(_flag_hashes(root))
    properties = _art_properties(root, source)
    merged = linker_config(root)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".duckdroid-system-", dir=output.parent) as temp:
        target = Path(temp) / "environment"
        (target / "root").mkdir(parents=True)
        for name in PARTITIONS:
            src, dst = root / name, target / "root" / name
            if src.is_symlink():
                dst.symlink_to(os.readlink(src))
            elif src.is_dir():
                shutil.copytree(src, dst, symlinks=True)
        for name in HELPERS:
            dest = target / "host-app" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(helper / name, dest)
        shutil.copyfile(boot, target / "bootclasspath.txt")
        (target / "ld.config.txt").write_text(merged)
        runtime = target / ART_PROPERTIES
        runtime.write_bytes(properties)
        runtime.chmod(0o444)
        (target / "apps").mkdir(mode=0o700)
        data = _export_platform_permissions(worker, target, Path(temp) / "state")
        table = target / "host-app" / PLATFORM_PERMISSIONS[1:]
        table.write_bytes(data)
        table.chmod(0o444)
        source["sha256"][PLATFORM_PERMISSIONS] = hashlib.sha256(data).hexdigest()
        record = dict(source, format=2, aapt=str(Path(executable).absolute()))
        (target / "environment.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        summary, _ = check_environment(target)
        if output.exists() or output.is_symlink():
            raise FileExistsError(f"deployment already exists: {output}")
        target.rename(output)
    return summary
