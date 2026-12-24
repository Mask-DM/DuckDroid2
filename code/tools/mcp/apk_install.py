#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Stage one ARM64 APK installation for DuckDroid2's guest VFS."""

import argparse
import base64
import copy
import hashlib
import heapq
import json
import os
import re
import secrets
import shutil
import stat
import struct
import sys
import tempfile
import zipfile
import zlib
from contextlib import ExitStack, contextmanager
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from android_environment import check_environment, deploy_environment, digest as file_digest, guest_file
from apk_manifest import read_manifest
from apk_module import ELF_MACHINE_AARCH64, extract_entry


ABI = "arm64-v8a"
INSTRUCTION_SET = "arm64"
PAGE_SIZE = 4096
EXTERNAL_DATA = PurePosixPath("storage/emulated/0/Android/data")
EXTERNAL_SUBDIRS = ("files", "cache")
LIBRARY_NAME = r"lib[a-zA-Z0-9_+.,=-]*\.so"
NATIVE_LIBRARY = re.compile(rf"lib/([a-zA-Z0-9_-]+)/({LIBRARY_NAME})")
ASSET_LIBRARY = re.compile(rf"assets/({LIBRARY_NAME})")
MAX_ASSET_BYTES = 128 * 1024 * 1024
LOCAL_HEADER = struct.Struct("<4s22xHH")
INSTALLATION_ID = re.compile(r"[0-9a-f]{64}")
# Android 15 android.os.Process, primary user only.
APPLICATION_UIDS = range(10000, 20000)
LIST_PAGE_SIZE = 16
# Keep even a full page below the 1 MiB helper response limit.
LIBRARY_LIST_BYTES = 32 * 1024


def install_token():
    return base64.urlsafe_b64encode(secrets.token_bytes(16)).decode("ascii")


def guest_path(relative):
    return "/" + relative.as_posix()


def stage_path(root, relative):
    return root.joinpath(*relative.parts)


def native_entries(archive, *, require_abi=True):
    selected = {}
    declared_abis = set()
    for entry in archive.infolist():
        match = NATIVE_LIBRARY.fullmatch(entry.filename)
        if match is None:
            continue
        abi, name = match.groups()
        declared_abis.add(abi)
        if abi != ABI:
            continue
        if name in selected:
            raise ValueError(f"APK contains duplicate entries for {entry.filename!r}")
        selected[name] = entry
    if require_abi and declared_abis and not selected:
        raise ValueError(f"APK has no {ABI} native libraries (found {', '.join(sorted(declared_abis))})")
    return selected


def check_embedded_library(archive, package_file, entry):
    if entry.compress_type != zipfile.ZIP_STORED or entry.compress_size != entry.file_size:
        raise ValueError(f"{entry.filename!r} must be stored when extractNativeLibs=false")
    with archive.open(entry):
        pass
    package_file.seek(entry.header_offset)
    signature, name_size, extra_size = LOCAL_HEADER.unpack(package_file.read(LOCAL_HEADER.size))
    data_offset = entry.header_offset + LOCAL_HEADER.size + name_size + extra_size
    if signature != b"PK\x03\x04" or data_offset % PAGE_SIZE:
        raise ValueError(f"{entry.filename!r} must be {PAGE_SIZE}-byte aligned when extractNativeLibs=false")
    if entry.file_size > 0xffffffff or entry.header_offset > 0xffffffff:
        raise ValueError(f"{entry.filename!r} exceeds the supported ZIP32 member range")
    return {"header_offset": entry.header_offset, "size": entry.file_size, "crc32": entry.CRC}


def check_elf_header(header, file_size, name):
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01" or
            struct.unpack_from("<HHI", header, 16) != (3, ELF_MACHINE_AARCH64, 1)):
        raise ValueError(f"expected an ARM64 ELF shared object: {name}")
    phoff, = struct.unpack_from("<Q", header, 32)
    size, stride, count = struct.unpack_from("<HHH", header, 52)
    if size != 64 or stride != 56 or not count or phoff < 64 or phoff + count * stride > file_size:
        raise ValueError(f"invalid program headers: {name}")


def check_target(archive, entry, *, asset=False):
    # Check the selected ABI and program header extent before publishing any paths.
    # Dynamic linking and JNI initialization remain the worker's responsibility.
    checked = entry
    if asset:
        if entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError(f"expected an unencrypted stored or deflated asset: {entry.filename}")
        if entry.file_size > MAX_ASSET_BYTES:
            raise ValueError(f"asset exceeds 128 MiB: {entry.filename}")
        if not 0 <= entry.header_offset <= 0xffffffff or not 0 <= entry.compress_size <= 0xffffffff:
            raise ValueError(f"asset exceeds the supported ZIP32 member range: {entry.filename}")
        if entry.compress_type == zipfile.ZIP_STORED and entry.compress_size != entry.file_size:
            raise ValueError(f"stored length mismatch: {entry.filename}")
        # As in extract_entry, permit one extra byte to detect an understated length.
        checked = copy.copy(entry)
        checked.file_size += 1
    with archive.open(checked) as stream:
        header = stream.read(64)
        check_elf_header(header, entry.file_size, entry.filename)
        # Consume the selected entry for its CRC before publishing any paths.
        if asset or entry.compress_type == zipfile.ZIP_STORED:
            length = len(header)
            while chunk := stream.read(65536):
                length += len(chunk)
            if length != entry.file_size:
                raise ValueError(f"uncompressed length mismatch: {entry.filename}")


def installation_record(staged, output, code, package, extract, user, *, target, reuse=False):
    source = code / "base.apk"
    library_dir = code / "lib" / INSTRUCTION_SET
    code_root = staged / "code"
    base_target = stage_path(code_root, source)
    installed_libraries = []
    with base_target.open("rb") as package_file, zipfile.ZipFile(package_file) as archive:
        if sum(entry.filename == "AndroidManifest.xml" for entry in archive.infolist()) != 1:
            raise ValueError("APK must contain exactly one AndroidManifest.xml")
        asset = target is not None and target["apk_member"].startswith("assets/")
        libraries = native_entries(archive, require_abi=not asset)
        if asset:
            # Only the per-request receipt carries this member. It is never
            # installed as a native library or added to a search directory.
            member = target["apk_member"]
            matches = [e for e in archive.infolist() if e.filename == member]
            if len(matches) != 1 or matches[0].orig_filename != member:
                raise ValueError(f"APK must contain exactly one {member!r}")
            entry = matches[0]
            check_target(archive, entry, asset=True)
            target.update(guest_path=f"{guest_path(source)}!/{member}", size=entry.file_size,
                          crc32=entry.CRC, header_offset=entry.header_offset,
                          compressed_size=entry.compress_size, method=entry.compress_type)
        elif target is not None:
            entry = libraries.get(target["name"])
            if entry is None:
                raise ValueError(f"APK has no {ABI} library named {target['name']!r}")
            check_target(archive, entry)
        if libraries:
            if reuse:
                checked_directory(code_root, library_dir)
            else:
                stage_path(code_root, library_dir).mkdir(parents=True)
        for name, entry in libraries.items():
            if extract:
                library = library_dir / name
                dest = stage_path(code_root, library)
                if reuse:
                    if dest.is_symlink() or not dest.is_file():
                        raise ValueError(f"invalid installed library: {name}")
                    with archive.open(entry) as source_file, dest.open("rb") as installed:
                        while chunk := source_file.read(65536):
                            if chunk != installed.read(len(chunk)):
                                raise ValueError(f"installed library differs from APK: {name}")
                        if installed.read(1):
                            raise ValueError(f"installed library differs from APK: {name}")
                else:
                    extract_entry(archive, entry, dest)
                    dest.chmod(0o755)
                installed_libraries.append({
                    "name": name,
                    "apk_member": entry.filename,
                    "guest_path": guest_path(library),
                    "host_path": str(stage_path(output / "code", library)),
                })
            else:
                location = check_embedded_library(archive, package_file, entry)
                installed_libraries.append({
                    "name": name,
                    "apk_member": entry.filename,
                    "guest_path": f"{guest_path(source)}!/{entry.filename}",
                    **location,
                })

    ce = PurePosixPath("data", "user", str(user), package)
    de = PurePosixPath("data", "user_de", str(user), package)
    return {
        "package": package,
        "user": user,
        "abi": ABI,
        "extract_native_libs": extract,
        "source_dir": guest_path(source),
        "public_source_dir": guest_path(source),
        "host_apk": str(stage_path(output / "code", source)),
        "data_dir": guest_path(ce),
        "files_dir": guest_path(ce / "files"),
        "cache_dir": guest_path(ce / "cache"),
        "code_cache_dir": guest_path(ce / "code_cache"),
        "no_backup_dir": guest_path(ce / "no_backup"),
        "device_protected_data_dir": guest_path(de),
        "native_library_dir": guest_path(library_dir),
        "native_libraries": installed_libraries,
        "filesystem_roots": [str(output / "code")],
        "filesystem_write_root": str(output / "state"),
        "library_search_paths": (
            [str(stage_path(output / "code", library_dir))] if extract and installed_libraries else []
        ),
    }


def install_apk(apk, output, aapt, user=0, *, target=None, digest=None, scratch=None):
    if user < 0:
        raise ValueError("invalid Android user ID")
    apk = apk.resolve(strict=True)
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"installation path already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".duckdroid-apk-", dir=scratch or output.parent) as temp:
        staged = Path(temp) / "install"
        staged.mkdir()
        base = staged / "base.apk"
        shutil.copyfile(apk, base)
        package, extract = read_manifest(base, aapt)

        code = PurePosixPath("data", "app", f"~~{install_token()}",
                             f"{package}-{install_token()}")
        source = code / "base.apk"
        code_root = staged / "code"
        base_target = stage_path(code_root, source)
        base_target.parent.mkdir(parents=True)
        base.rename(base_target)
        base_target.chmod(0o644)

        config = installation_record(staged, output, code, package, extract, user, target=target)
        if digest is not None:
            if file_digest(base_target) != digest:
                raise ValueError("APK changed during installation")
            config["uid"] = application_uid(output)
        elif user == 0:
            # A standalone installation owns a separate, single-package world.
            config["uid"] = APPLICATION_UIDS.start
        ce = PurePosixPath(config["data_dir"].lstrip("/"))
        de = PurePosixPath(config["device_protected_data_dir"].lstrip("/"))
        state_root = staged / "state"
        # init.rc creates this before the framework invokes idmap2.
        resource_cache = state_root / "data/resource-cache"
        resource_cache.mkdir(mode=0o771, parents=True)
        resource_cache.chmod(0o771)
        # Android's isolated user 0 layout aliases /data/user/0 to /data/data.
        # Keep the link relative so host file operations stay inside state/.
        if user == 0:
            ce = PurePosixPath("data", "data", package)
            alias = state_root / "data/user/0"
            alias.parent.mkdir(parents=True)
            alias.symlink_to("../data", target_is_directory=True)
            external = state_root / EXTERNAL_DATA / package
            external.mkdir(mode=0o700, parents=True)
            for name in EXTERNAL_SUBDIRS:
                (external / name).mkdir(mode=0o700)
        for directory in (ce, de):
            app_data = stage_path(state_root, directory)
            app_data.mkdir(mode=0o700, parents=True)
            for name in ("files", "cache", "code_cache", "no_backup"):
                (app_data / name).mkdir(mode=0o700)

        (staged / "install.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        if output.exists() or output.is_symlink():
            raise FileExistsError(f"installation path already exists: {output}")
        staged.rename(output)
    return config


def checked_directory(root, relative):
    for part in relative.parts:
        root = root / part
        if root.is_symlink() or not root.is_dir():
            raise ValueError(f"invalid installation directory: {part}")
    return root


def read_record(output):
    if output.is_symlink() or not output.is_dir():
        raise ValueError("missing or invalid installation directory")
    record = output / "install.json"
    if record.is_symlink() or not record.is_file():
        raise ValueError("missing or invalid install.json")
    saved = json.loads(record.read_text(encoding="utf-8"))
    if not isinstance(saved, dict):
        raise ValueError("invalid install.json")
    if "uid" in saved and (type(saved["uid"]) is not int or saved["uid"] not in APPLICATION_UIDS):
        raise ValueError("invalid application UID")
    return saved


def application_uid(output, current=None):
    # The server holds the apps directory lease through publication. Never
    # allocate from a partial index, even if another APK's payload is offline.
    used = set()
    for item in output.parent.iterdir():
        if item == output or not INSTALLATION_ID.fullmatch(item.name):
            continue
        try:
            uid = read_record(item).get("uid")
        except (OSError, ValueError, RecursionError):
            raise ValueError(f"cannot verify application UID for installation {item.name}") from None
        if uid is None:
            continue
        if uid == current or uid in used:
            raise ValueError("duplicate application UID")
        used.add(uid)
    if current is not None:
        return current
    for uid in APPLICATION_UIDS:
        if uid not in used:
            return uid
    raise ValueError("application UID range exhausted")


class InstallationBusy(ValueError):
    """Another runtime holds the installation during an update."""


@contextmanager
def installation_update(output, *, locked):
    # Reopening by ID already holds the installation lease. An APK-path
    # request only learns the ID here and must also exclude an active owner.
    with ExitStack() as stack:
        fd = os.open(output, os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        if not locked:
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise InstallationBusy("installation is busy") from None
        yield fd


def assign_legacy_uid(output, config, *, locked):
    with installation_update(output, locked=locked):
        with tempfile.TemporaryDirectory(prefix=".uid-", dir=output) as temp:
            record = Path(temp) / "install.json"
            record.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
            record.replace(output / "install.json")


def installed_files(output):
    saved = read_record(output)
    # Never resolve a host path from a saved record. The random Android
    # installation tokens and the assigned UID come from installation state.
    source = saved.get("source_dir")
    token = r"[A-Za-z0-9_-]{22}=="
    if not isinstance(source, str) or not re.fullmatch(
            rf"/data/app/~~{token}/[A-Za-z0-9_.]{{1,223}}-{token}/base\.apk", source):
        raise ValueError("invalid installed source_dir")
    code = PurePosixPath(source[1:]).parent
    code_dir = checked_directory(output, PurePosixPath("code") / code)
    base = code_dir / "base.apk"
    if base.is_symlink() or not base.is_file():
        raise ValueError("missing or invalid installed APK")
    return saved, code, base


def installation_summary(output):
    # Listing reads metadata only. Opening an ID always performs the full checks below.
    saved, code, _ = installed_files(output)
    package = saved.get("package")
    extract = saved.get("extract_native_libs")
    libs = saved.get("native_libraries")
    if (not isinstance(package, str) or not code.name.startswith(package + "-")
            or saved.get("abi") != ABI or type(saved.get("user")) is not int or saved["user"] != 0
            or not isinstance(extract, bool) or not isinstance(libs, list)):
        raise ValueError("invalid package metadata")
    names = set()
    for item in libs:
        member = item.get("apk_member") if isinstance(item, dict) else None
        match = NATIVE_LIBRARY.fullmatch(member) if isinstance(member, str) else None
        if not match or match[1] != ABI or match[2] != item.get("name") or match[2] in names:
            raise ValueError("invalid library metadata")
        names.add(match[2])
    listed = []
    remaining = LIBRARY_LIST_BYTES
    for name in sorted(names):
        remaining -= len(name) + 12  # ASCII library names plus JSON delimiters and indentation.
        if remaining < 0:
            break
        listed.append(name)
    return dict(id=output.name, package=package, abi=ABI, user=0, uid=saved.get("uid"), source_dir=saved["source_dir"],
                extract_native_libs=extract, libraries=listed, library_count=len(names),
                libraries_truncated=len(names) != len(listed))


def list_installations(apps, after_id=None):
    if after_id is not None and not INSTALLATION_ID.fullmatch(after_id):
        raise ValueError("invalid after_id")
    if apps.is_symlink() or not apps.is_dir():
        raise ValueError("invalid apps directory")
    # Only completed publications have a digest as their directory name.
    ids = heapq.nsmallest(LIST_PAGE_SIZE + 1, (item.name for item in apps.iterdir()
                          if INSTALLATION_ID.fullmatch(item.name) and item.name > (after_id or "")))
    rows, invalid = [], []
    for digest in ids[:LIST_PAGE_SIZE]:
        try:
            rows.append(installation_summary(apps / digest))
        except (OSError, ValueError, RecursionError):
            # JSON and filesystem exceptions may contain host paths or file contents.
            invalid.append(dict(id=digest, error="invalid installation metadata or missing files"))
    return dict(installations=rows, invalid=invalid, verification="metadata_only",
                next_after=ids[LIST_PAGE_SIZE - 1] if len(ids) > LIST_PAGE_SIZE else None)


def check_external_data(output, package):
    # APK-based reuse can precede the per-installation lock. Pin each parent
    # while checking it and leave missing paths for the locked application.
    with ExitStack() as opened:
        def directory(name, parent=None):
            try:
                fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=parent)
            except NotADirectoryError as error:
                raise ValueError(f"invalid external storage directory: {name}") from error
            opened.callback(os.close, fd)
            return fd

        parent = directory("state", directory(output))
        for part in (*EXTERNAL_DATA.parts, package):
            try:
                parent = directory(part, parent)
            except FileNotFoundError:
                return
        for name in EXTERNAL_SUBDIRS:
            try:
                directory(name, parent)
            except FileNotFoundError:
                continue


def reuse_install(output, aapt, target, digest):
    saved, code, base = installed_files(output)
    if file_digest(base) != digest:
        raise ValueError("installed APK differs from requested APK")
    package, extract = read_manifest(base, aapt)
    if not code.name.startswith(package + "-"):
        raise ValueError("installed directory does not match package")
    expected = installation_record(output, output, code, package, extract, 0, target=target, reuse=True)
    if "uid" in saved:
        expected["uid"] = saved["uid"]
    if json.dumps(saved, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("install.json differs from the installed APK")
    root = output / "code"
    files = {str(path) for path in code.parents if path.parts}
    files.update((str(code), str(code / "base.apk")))
    if expected["native_libraries"]:
        files.update((str(code / "lib"), str(code / "lib" / INSTRUCTION_SET)))
    if extract:
        files.update(item["guest_path"][1:] for item in expected["native_libraries"])
    if files != {item.relative_to(root).as_posix() for item in root.rglob("*")}:
        raise ValueError("unexpected installed code directory contents")
    for actual in (PurePosixPath("data", "data", package),
                   PurePosixPath(expected["device_protected_data_dir"][1:])):
        state = checked_directory(output, "state" / actual)
        for subdir in ("files", "cache", "code_cache", "no_backup"):
            path = state / subdir
            if path.is_symlink() or (path.exists() and not path.is_dir()):
                raise ValueError(f"invalid application data directory: {subdir}")
    checked_directory(output, PurePosixPath("state/data/resource-cache"))
    alias = checked_directory(output, PurePosixPath("state/data/user")) / "0"
    if not alias.is_symlink() or os.readlink(alias) != "../data":
        raise ValueError("invalid user 0 data alias")
    check_external_data(output, package)
    return expected


def copy_private_asset(output, config, target, relative, *, locked):
    directory, name = relative.split("/")
    data = PurePosixPath("data", "data", config["package"])
    with installation_update(output, locked=locked) as root, ExitStack() as stack:
        def descend(parent, part):
            try:
                fd = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            except NotADirectoryError as error:
                raise ValueError(f"invalid asset directory: {part}") from error
            stack.callback(os.close, fd)
            return fd

        def regular(parent, leaf):
            try:
                fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            except OSError as error:
                raise ValueError(f"cannot open private file: {leaf}") from error
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f"expected a private regular file: {leaf}")
            return stack.enter_context(os.fdopen(fd, "rb", closefd=False))

        code = descend(root, "code")
        for part in PurePosixPath(config["source_dir"]).parent.parts[1:]:
            code = descend(code, part)
        archive = stack.enter_context(zipfile.ZipFile(regular(code, "base.apk")))
        try:
            entry = archive.getinfo(target["apk_member"])
        except KeyError as error:
            raise ValueError("selected asset disappeared during staging") from error
        if (entry.header_offset != target["header_offset"] or entry.file_size != target["size"]
                or entry.CRC != target["crc32"] or entry.compress_type != target["method"]
                or entry.compress_size != target["compressed_size"]):
            raise ValueError("selected asset changed during staging")

        parent = descend(root, "state")
        for part in data.parts:
            parent = descend(parent, part)
        try:
            os.mkdir(directory, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        dest = descend(parent, directory)
        # Publish complete bytes without replacing an existing file, even on a race.
        with tempfile.TemporaryDirectory(prefix=".asset-", dir=f"/proc/self/fd/{root}") as temp:
            image = Path(temp) / name
            extract_entry(archive, entry, image)
            image.chmod(0o600)
            try:
                os.link(image, name, dst_dir_fd=dest)
            except FileExistsError:
                existing = regular(dest, name)
                with image.open("rb") as source:
                    while chunk := source.read(65536):
                        if existing.read(len(chunk)) != chunk:
                            raise ValueError("private copy differs from selected asset")
                    if existing.read(1):
                        raise ValueError("private copy differs from selected asset")
    return guest_path(data / directory / name)


def stage_target(apk: Path | None, apps: Path, aapt: str, library: str | None, *,
                 installation_id=None, scratch=None, asset_copy=None) -> dict:
    """Stage or reuse one installation under the caller's exclusive apps lease."""
    if (apk is None) == (installation_id is None):
        raise ValueError("provide exactly one of apk or installation_id")
    if installation_id is not None and not INSTALLATION_ID.fullmatch(installation_id):
        raise ValueError("invalid installation_id")
    if apk is not None and not apk.is_file():
        raise ValueError("expected a regular APK file")
    # Application startup can use the package without selecting a native entry point.
    target = None
    if library is not None:
        member = library if "/" in library else f"lib/{ABI}/{library}"
        asset = ASSET_LIBRARY.fullmatch(member)
        match = NATIVE_LIBRARY.fullmatch(member)
        if not asset and (not match or match[1] != ABI):
            raise ValueError(f"expected a library name or exact lib/{ABI}/ or assets/ library member")
        target = {"name": asset[1] if asset else match[2], "apk_member": member}
    if asset_copy is not None:
        if target is None or not asset:
            raise ValueError("asset_copy requires an explicit assets/ library")
        if (not isinstance(asset_copy, str) or not re.fullmatch(rf"[A-Za-z0-9_.-]{{1,255}}/{LIBRARY_NAME}", asset_copy)
                or asset_copy.startswith(("./", "../")) or len(asset_copy.split("/")[1]) > 255):
            raise ValueError("asset_copy must be DIR/libNAME.so")
    if apps.is_symlink() or not apps.is_dir():
        raise ValueError("invalid apps directory")
    digest = installation_id if apk is None else file_digest(apk)
    output = apps.resolve(strict=True) / digest
    if output.is_symlink():
        raise ValueError("installation must not be a symlink")
    reused = output.exists()
    if not reused and apk is None:
        raise ValueError("installation not found")
    if reused:
        config = reuse_install(output, aapt, target, digest)
        uid = application_uid(output, config.get("uid"))
        if "uid" not in config:
            config["uid"] = uid
            assign_legacy_uid(output, config, locked=installation_id is not None)
    else:
        config = install_apk(apk, output, aapt, target=target, digest=digest, scratch=scratch)
    if target is not None and not asset:
        selected = next(item for item in config["native_libraries"] if item["name"] == target["name"])
        target["guest_path"] = selected["guest_path"]
    if asset_copy is not None:
        target["private_copy"] = copy_private_asset(output, config, target, asset_copy,
                                                    locked=installation_id is not None)
    public = ("package", "user", "uid", "abi", "extract_native_libs", "source_dir", "public_source_dir",
              "data_dir", "device_protected_data_dir", "native_library_dir", "files_dir", "cache_dir",
              "code_cache_dir", "no_backup_dir")
    return {**{key: config[key] for key in public}, "id": digest, "reused": reused, "target": target}


class PackageCacheInputs(NamedTuple):
    manifest_digest: str
    policies: list[tuple[str, str]]
    deployed_files: list[str]


def package_cache_inputs(environment):
    """Bind the deployed parser and all XML inputs read by HostAppProcess.readSplitPermissions."""
    environment = environment.resolve(strict=True)
    manifest = (environment / "environment.json").read_bytes()
    record = json.loads(manifest)
    if record["format"] != 2:
        return None
    root = environment / "root"
    directory = root / "system/etc/permissions"
    if directory.resolve(strict=True) != directory:
        raise ValueError("expected a deployed system permissions directory")
    names = sorted(item.name for item in directory.iterdir() if item.name.endswith(".xml"))
    if "platform.xml" not in names:
        raise ValueError("missing Android permission policy platform.xml")
    policies = [(name, file_digest(guest_file(root, f"/system/etc/permissions/{name}"))) for name in names]
    return PackageCacheInputs(hashlib.sha256(manifest).hexdigest(), policies, sorted(record["sha256"]))


def check_parse_overlays(state, deployed_files, receipt):
    # The VFS checks the write root first. Do not associate a parse of a
    # shadowed APK or policy with the digest of its immutable counterpart.
    for guest in (receipt["source_dir"], "/system/etc/permissions", *deployed_files):
        path = state
        for part in PurePosixPath(guest).parts[1:]:
            path /= part
            if path.is_symlink():
                raise ValueError(f"writable link shadows package input: {guest}")
            if not path.exists():
                break
            if not path.is_dir():
                raise ValueError(f"writable entry shadows package input: {guest}")
        else:
            raise ValueError(f"writable directory shadows package input: {guest}")


def package_cache_key(inputs, receipt):
    identity = {field: receipt[field] for field in ("id", "package", "uid", "source_dir")}
    parser_inputs = (inputs.manifest_digest, inputs.policies)
    encoded = json.dumps([parser_inputs, identity], sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def main():
    commands = ("deploy", "check", "list", "stage")
    command = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] in commands else "install"
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="Use deploy, check or list with --help for Android 15 environments.")
    if command in ("deploy", "install"):
        parser.add_argument("--output", type=Path, required=True, help="new directory")
        parser.add_argument("--aapt", default=os.environ.get("DUCKDROID_AAPT", "aapt"),
                            help="classic Android SDK aapt executable")
    else:
        parser.add_argument("--environment", type=Path, required=True)
    if command == "deploy":
        parser.add_argument("--system-root", type=Path, required=True)
        parser.add_argument("--host-app", type=Path, required=True)
        parser.add_argument("--bootclasspath", type=Path, required=True)
        parser.add_argument("--worker", type=Path,
                            help="ART export worker (default: duckemu_worker next to the mcp directory)")
    if command == "install":
        parser.add_argument("--apk", type=Path, required=True, help="single base APK")
        parser.add_argument("--user", type=int, default=0, help="Android user ID (default: 0)")
    if command == "list":
        parser.add_argument("--after-id", help="exclusive SHA-256 cursor from next_after")
    if command == "stage":
        source = parser.add_mutually_exclusive_group(required=True)
        source.add_argument("--apk", type=Path)
        source.add_argument("--installation-id")
        parser.add_argument("--library", help="optional native target for this request")
        parser.add_argument("--asset-copy", metavar="DIR/libNAME.so", help="copy the selected asset under package data")
        parser.add_argument("--scratch", type=Path)
    args = parser.parse_args(sys.argv[1:] if command == "install" else sys.argv[2:])
    try:
        if command == "install":
            config = install_apk(args.apk, args.output, args.aapt, args.user)
        elif command == "deploy":
            config = deploy_environment(args.system_root, args.host_app, args.bootclasspath,
                                        args.output, args.aapt, worker=args.worker)
        else:
            config, aapt = check_environment(args.environment)
            apps = args.environment / "apps"
            if command == "list":
                config = list_installations(apps, args.after_id)
            elif command == "stage":
                if args.apk is not None:
                    if (args.scratch is None or args.scratch.parent != apps
                            or not args.scratch.name.startswith(".prepare-")
                            or args.scratch.is_symlink() or not args.scratch.is_dir()):
                        raise ValueError("invalid installation staging directory")
                elif args.scratch is not None:
                    raise ValueError("cannot stage files when reopening an installation")
                inputs = package_cache_inputs(args.environment)
                config = stage_target(args.apk, apps, aapt, args.library,
                                      installation_id=args.installation_id, scratch=args.scratch,
                                      asset_copy=args.asset_copy)
                if inputs is not None:
                    if config["reused"]:
                        check_parse_overlays(apps / config["id"] / "state", inputs.deployed_files, config)
                    config["package_cache_key"] = package_cache_key(inputs, config)
    except InstallationBusy as error:
        print(json.dumps({"error": str(error), "step": "installation_busy"}))
        return 1
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error, struct.error) as error:
        if command in ("stage", "check", "list"):
            print(json.dumps({"error": str(error)}))
        else:
            print(f"apk_install: {error}", file=sys.stderr)
        return 1
    print(json.dumps(config, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
