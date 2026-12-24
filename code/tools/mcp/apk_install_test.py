#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import warnings
import zipfile
from pathlib import Path

from apk_install import (APPLICATION_UIDS, LIST_PAGE_SIZE, check_target, install_apk, list_installations, package_cache_inputs,
                         package_cache_key, stage_target)


PACKAGE = "org.duckdroid.installprobe"
MEMBER = "lib/arm64-v8a/libinstallprobe.so"
MULTIDEX = Path(__file__).resolve().parents[2] / "tests/fixtures/dex/multidex.zip"
SDK_FIXTURE = """#!/usr/bin/env python3
import sys
import zipfile

assert sys.argv[1:3] == ["dump", "xmltree"]
assert sys.argv[4:] == ["AndroidManifest.xml"]
with zipfile.ZipFile(sys.argv[3]) as apk:
    value = apk.read("AndroidManifest.xml")
print("N: android=http://schemas.android.com/apk/res/android")
print("  E: manifest (line=1)")
print('    A: package="org.duckdroid.installprobe" (Raw: "org.duckdroid.installprobe")')
print("    E: application (line=2)")
if value != b"default":
    print("      A: android:extractNativeLibs(0x010104ea)=(type 0x12)" + (
        "0xffffffff" if value == b"true" else "0x0"))
"""


def make_apk(path, elf, manifest, *, stored=False, aligned=False, abi="arm64-v8a", extra=()):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as package:
        libraries = [("libinstallprobe.so", elf)] if elf is not None else []
        for name, library in libraries + [(item.name, item) for item in extra]:
            entry = zipfile.ZipInfo(f"lib/{abi}/{name}")
            entry.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
            if aligned:
                padding = (-package.fp.tell() - 30 - len(entry.filename) - 4) % 4096
                entry.extra = struct.pack("<HH", 0xCAFE, padding) + bytes(padding)
            with library.open("rb") as source, package.open(entry, "w") as destination:
                shutil.copyfileobj(source, destination, length=64 * 1024)
        package.writestr("AndroidManifest.xml", manifest)
        with zipfile.ZipFile(MULTIDEX) as fixture:
            package.writestr("classes.dex", fixture.read("classes.dex"), compress_type=zipfile.ZIP_STORED)
        package.writestr("resources.arsc", b"test fixture for APK member placement")
        package.writestr("assets/libinstallprobe.so", b"asset is not an installed SO")


def expect_rejected(apk, output, aapt, diagnostic):
    try:
        install_apk(apk, output, aapt)
    except ValueError as error:
        assert diagnostic in str(error), str(error)
    else:
        raise AssertionError("invalid APK was staged")
    assert not output.exists()


def expect_storage(output, config, user):
    ce = f"/data/user/{user}/{PACKAGE}"
    de = f"/data/user_de/{user}/{PACKAGE}"
    assert config["data_dir"] == ce
    assert config["device_protected_data_dir"] == de
    assert config["public_source_dir"] == config["source_dir"]
    state = output / "state"
    for name in ("files", "cache", "code_cache", "no_backup"):
        assert config[f"{name}_dir"] == f"{ce}/{name}"
        assert (state / ce.lstrip("/") / name).is_dir()
        assert (state / de.lstrip("/") / name).is_dir()
    if user == 0:
        external = state / "storage/emulated/0/Android/data" / PACKAGE
        for name in ("files", "cache"):
            path = external / name
            assert path.is_dir() and not path.is_symlink()
            assert not path.samefile(state / ce.lstrip("/") / name)
    else:
        assert not (state / "storage").exists()


CONSTRUCT_OWNER = "org/duckdroid/fixture/DexBase"
CONSTRUCT_CASES = {
    # Second response and expected failure. The first successful object has ID 1.
    "construct-ok": (f"ok\tobject:2:{CONSTRUCT_OWNER}", None),
    "construct-zero": (f"ok\tobject:0:{CONSTRUCT_OWNER}", "invalid ART worker reply"),
    "construct-null": ("ok\tnull", "ART constructor did not return an object"),
    "construct-type": ("ok\tobject:2:java/lang/Object", "ART constructor returned a different class"),
    "construct-reused": (f"ok\tobject:1:{CONSTRUCT_OWNER}", "ART constructor reused an object ID"),
    "construct-uncaught": ("thrown\tobject:2:java/lang/Throwable", "uncaught Java exception: java.lang.Throwable"),
    "construct-nonthrowable": (f"thrown\tobject:2:{CONSTRUCT_OWNER}", "ART exception is not a Throwable"),
    "construct-malformed": ("thrown\tobject:2:", "invalid ART worker reply"),
    "construct-unscoped": (f"ok\tobject:2:3:{CONSTRUCT_OWNER}", "invalid ART worker reply"),
    "construct-no-loaders": ("ok\tloader:3:2:dalvik/system/DexClassLoader", "invalid ART worker reply"),
    "construct-legacy": ("error\tjava.lang.IllegalArgumentException", "ART worker: java.lang.IllegalArgumentException"),
}


# A dynamic throw makes the host consult the defining loader before
# publishing the exception. Invalid metadata must fail that same request.
LOADER_INFO_FAILURES = {
    "loader-parent-self": "ok\t3\tdalvik/system/DexClassLoader",
    "loader-parent-forward": "ok\t4\tdalvik/system/DexClassLoader",
    "loader-parent-no-context": "ok\t2\tdalvik/system/DexClassLoader",
    "loader-parent-padding": "ok\t01\tdalvik/system/DexClassLoader",
    "loader-parent-type": "ok\t0\tjava/lang/ClassLoader",
    "loader-missing": "missing",
}
LOADER_CASES = {
    "loader-id-zero": ("ok\tloader:0:2:dalvik/system/DexClassLoader", "invalid ART worker reply"),
    "loader-id-limit": ("ok\tloader:35:2:dalvik/system/PathClassLoader", "invalid ART worker reply"),
    "loader-bad-type": ("ok\tloader:3:2:java/lang/String", "invalid ART worker reply"),
    "loader-bad-object": ("ok\tloader:3:0:dalvik/system/DexClassLoader", "invalid ART worker reply"),
    "loader-class-padding": ("ok\tclass:03:Ljava/lang/String;", "invalid ART worker reply"),
    "loader-class-primitive": ("ok\tclass:3:[[I", "invalid ART worker reply"),
    "loader-refs-no-context": ("ok\trefs:2:2:[Ljava/lang/Class;:4", "invalid ART worker reply"),
    "loader-wrong-owner": (f"ok\tobject:2:3:{CONSTRUCT_OWNER}", "ART constructor returned a different class"),
    **{name: ("thrown\tobject:2:3:org/duckdroid/fixture/Failure",
              "ART runtime loader missing" if reply == "missing" else "invalid ART worker reply")
       for name, reply in LOADER_INFO_FAILURES.items()},
}


MIRROR_METHOD = "org/duckdroid/art/Probe\ttypes\t(Ljava/lang/Class;[Ljava/lang/Class;)[Ljava/lang/Class;"
ARRAY_EXCHANGES = (
    ("class\torg/duckdroid/art/Probe", "ok\tjava/lang/Object"),
    ("method\torg/duckdroid/art/Probe\teditBytes\t([B[B)[B", "ok"),
    ("array-new\tB\t2", "ok\tarray:10:B:2"),
    ("array-write\t10\t0\t001d", "ok"),
    ("call\torg/duckdroid/art/Probe\teditBytes\t([B[B)[B\tobject:10\tobject:10", "ok\tarray:10:B:2"),
    ("array-read\t10\t0\t2", "ok\ta5b8"),
    ("release\t1\t2\t10", "ok"),
    (f"method\t{MIRROR_METHOD}", "ok"),
    ("refs-new\t[Ljava/lang/Class;\t4", "ok\trefs:11:[Ljava/lang/Class;:4"),
    ("refs-write\t11\t0\tclass:I", "ok"),
    ("refs-write\t11\t1\tclass:Ljava/lang/String;", "ok"),
    ("refs-write\t11\t2\tclass:[[I", "ok"),
    (f"call\t{MIRROR_METHOD}\tclass:Lorg/duckdroid/art/Probe;\tobject:11", "ok\trefs:11:[Ljava/lang/Class;:4"),
    ("refs-read\t11\t0", "ok\tclass:V"),
    ("refs-read\t11\t1", "ok\tclass:Lorg/duckdroid/art/Probe;"),
    ("refs-read\t11\t2", "ok\tclass:[[I"),
    ("refs-read\t11\t3", "ok\tclass:[[Lorg/duckdroid/art/Probe;"),
)
ARRAY_FAILURES = {
    # Operation, replacement response and expected worker error.
    "array-zero": ("array-new", "ok\tarray:0:B:2", "invalid ART worker reply"),
    "array-length": ("array-new", "ok\tarray:10:B:3", "invalid ART worker reply"),
    "array-reused": ("array-new", "ok\tarray:1:B:2", "invalid new ART array identity"),
    "array-write-ack": ("array-write", "ok\t2", "invalid ART worker reply"),
    "array-result-type": ("call", "ok\tarray:10:I:2", "ART array does not match the declared result type"),
    "array-result-length": ("call", "ok\tarray:10:B:3", "ART array changed type or length"),
    "array-short": ("array-read", "ok\ta5", "invalid ART worker reply"),
    "array-hex": ("array-read", "ok\ta5zz", "invalid ART worker reply"),
    "release-ack": ("release", "ok\t3", "invalid ART worker reply"),
    "refs-zero": ("refs-new", "ok\trefs:0:[Ljava/lang/Class;:4", "invalid ART worker reply"),
    "refs-length": ("refs-new", "ok\trefs:11:[Ljava/lang/Class;:3", "invalid ART worker reply"),
    "refs-primitive": ("refs-new", "ok\trefs:11:[I:4", "invalid ART worker reply"),
    "refs-write-ack": ("refs-write", "ok\t0", "invalid ART worker reply"),
    "refs-bits": ("refs-read", "ok\t1", "invalid ART worker reply"),
    "refs-mirror-type": ("refs-read", "ok\tclass:[V", "invalid ART worker reply"),
    "refs-mirror-name": ("refs-read", "ok\tclass:Ljava.lang.String;", "invalid ART worker reply"),
    "refs-incompatible": ("refs-read", "ok\tstring:0061", "incompatible array element"),
    "release-error": ("release", "error\trelease refused", "ART worker: release refused"),
}


def metadata_exchange(scenario):
    # A bounded protocol test. All arithmetic runs in the ARM64 library.
    if scenario == "invalid-root":
        assert sys.stdin.readline().rstrip("\n") == "class\tjava/lang/Object"
        print("ok\tjava/lang/Other", flush=True)
        return
    construction = LOADER_CASES.get(scenario) or CONSTRUCT_CASES.get(
        "construct-ok" if scenario in ARRAY_FAILURES else scenario)
    owner = CONSTRUCT_OWNER if construction else "org/duckdroid/OptionalFeature"
    exchanges = [("class\tjava/lang/Object", "ok\t")]
    if scenario in LOADER_CASES:
        exchanges.extend([(f"class\t0:{owner}", "missing"), (f"class\t1:{owner}", "ok\tjava/lang/Object")])
    else:
        exchanges.append((f"class\t{owner}", "missing" if scenario == "missing" else "ok\tjava/lang/Object"))
    if construction:
        construct = f"construct\t{owner}\t()V"
        exchanges.extend([(f"instance-method\t{owner}\t<init>\t()V", "ok"),
                          (construct, f"ok\tobject:1:{owner}"),
                          (construct, construction[0])])
        if scenario in LOADER_INFO_FAILURES:
            exchanges.append(("loader-info\t3", LOADER_INFO_FAILURES[scenario]))
        if construction[1] is None:
            fault, replacement, _ = ARRAY_FAILURES.get(scenario, (None, None, None))
            # The worker synchronizes aliased arrays before checking the returned type.
            last = "array-read" if fault == "call" else fault
            for request, reply in ARRAY_EXCHANGES:
                operation = request.partition("\t")[0]
                exchanges.append((request, replacement if operation == fault else reply))
                if operation == last:
                    break
    elif scenario == "missing":
        # Only the final JNI lookup miss constructs a pending exception.
        error = "java/lang/ClassNotFoundException"
        ctor = "(Ljava/lang/String;)V"
        message = owner.replace("/", ".").encode("utf-16-be").hex()
        exchanges.extend([(f"class\t{error}", "ok\tjava/lang/ReflectiveOperationException"),
                          ("class\tjava/lang/ReflectiveOperationException", "ok\tjava/lang/Exception"),
                          ("class\tjava/lang/Exception", "ok\tjava/lang/Throwable"),
                          ("class\tjava/lang/Throwable", "ok\tjava/lang/Object"),
                          (f"instance-method\t{error}\t<init>\t{ctor}", "ok"),
                          (f"construct\t{error}\t{ctor}\tstring:{message}", f"ok\tobject:1:{error}")])
    else:
        replies = {"registered": "ok\tstatic", "wrong-kind": "ok\tinstance",
                   "no-declaration": "missing", "fault": "error\tmetadata unavailable"}
        exchanges.extend([(f"method\t{owner}\tadd\t(II)I", "unsupported"),
                          (f"native\t{owner}\tadd\t(II)I", replies[scenario])])
        if scenario == "registered":
            exchanges.append((f"native\t{owner}\tsum\t(II)I", "ok\tstatic"))
    for request, reply in exchanges:
        received = sys.stdin.readline().rstrip("\n")
        assert received == request, (received, request)
        print(reply, flush=True)
    # A thrown response can require resolving the root exception type.
    if scenario == "construct-uncaught":
        assert sys.stdin.readline().rstrip("\n") == "class\tjava/lang/Throwable"
        print("ok\tjava/lang/Object", flush=True)
    elif scenario == "construct-nonthrowable":
        extra = sys.stdin.readline()
        if extra:
            assert extra.rstrip("\n") == "class\tjava/lang/Throwable", extra
            print("ok\tjava/lang/Object", flush=True)


def art_shutdown(lines):
    """Keep the requested action separate from the waitpid result and guest diagnostic."""
    records = [i for i, line in enumerate(lines) if line.startswith("art-worker: shutdown=")]
    if len(records) != 1:
        return None
    index = records[0]
    event = re.fullmatch(
        r"art-worker: shutdown=(eof|sigterm|sigkill) exit_code=(-1|[0-9]{1,3}) "
        r"signal=([0-9]{1,2}) wait_us=([0-9]{1,20})", lines[index])
    if not event:
        return None
    action, code, signal, wait = event.groups()
    result = dict(action=action, exit_code=int(code), signal=int(signal), wait_us=int(wait))
    if result["exit_code"] > 255 or result["signal"] > 64 or (result["signal"] and result["exit_code"] != -1):
        return None

    faults = [i for i, line in enumerate(lines) if line.startswith("exec: guest execution failed ")]
    if len(faults) == 1 and faults[0] < index and result["exit_code"] > 0:
        fault = re.fullmatch(
            r"exec: guest execution failed tid=[0-9]+ pc=0x[0-9a-fA-F]+: uc_emu_start: "
            r".+ \((UC_ERR_[A-Z0-9_]{1,48})\)", lines[faults[0]])
        if fault:
            result["guest_error"] = fault[1]
    return result


def memory_fault(lines, source):
    """Accept one complete metadata record. Never infer a fault from guest log text."""
    prefix = "art-worker: fault=" if source == "art_worker" else "init-so: fault="
    records = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    if len(records) != 1 or len(records[0]) > 1024:
        return None
    try:
        pairs = json.loads(records[0], object_pairs_hook=list)
        if not records[0].startswith("{") or len(pairs) != 12:
            return None
        item = dict(pairs)
    except (ValueError, TypeError, RecursionError):
        return None
    fields = {"source", "uc_error", "access", "address", "pc", "checked_address", "tid", "size",
              "runtime_perms", "backend_perms", "mapping", "mirror"}
    if item.keys() != fields or item["source"] != source:
        return None
    if any(not isinstance(item[key], str) or not re.fullmatch(r"0x[0-9a-f]{1,16}", item[key])
           for key in ("pc", "address", "checked_address")):
        return None
    if any(type(item[key]) is not int or not 0 <= item[key] < 2**32 for key in ("tid", "size")):
        return None
    if any(item[key] is not None and (type(item[key]) is not int or not 0 <= item[key] <= 7)
           for key in ("runtime_perms", "backend_perms")):
        return None
    offset = int(item["checked_address"], 16) - int(item["address"], 16)
    if not item["tid"] or not 0 <= offset < max(1, item["size"]):
        return None
    if item["access"] not in ("read", "write", "fetch") or item["uc_error"] not in (
            f"UC_ERR_{item['access'].upper()}_{reason}" for reason in ("UNMAPPED", "PROT")):
        return None
    if item["mapping"] not in ("unavailable", "unmapped", "backend_missing", "runtime_missing",
                               "permission_mismatch", "access_denied", "consistent"):
        return None
    if item["mirror"] not in ("not_run", "match", "mismatch", "unavailable"):
        return None
    return item


def startup_diagnostics(lines, report):
    """Read complete parent records after shutdown, independently of the host exit code."""
    def field(name, pattern):
        prefix = f"art-worker: {name}="
        values = [line[len(prefix):] for line in lines if line.startswith(prefix)]
        if len(values) == 1 and re.fullmatch(pattern, values[0]):
            return values[0]
        return None

    if report.get("fault_report") in ("none", "received"):
        signal = field("guest_signal", r"[1-9][0-9]?")
        if signal and int(signal) <= 64:
            report["guest_signal"] = int(signal)
    if report["phase"] == "art-handshake" and "pending_stage" in report:
        name = r"[A-Za-z0-9_.$]{1,192}"
        outer = field("java_exception", name)
        if outer:
            report["java_exception"] = outer
            if outer == "java.lang.reflect.InvocationTargetException" and (cause := field("java_cause", name)):
                report["java_cause"] = cause


def jni_requests(lines, report):
    """Only accept the bounded worker summary between matching cleanup and final status."""
    prefix = "init-so: jni_requests="
    if len(lines) < 3 or not lines[-2].startswith(prefix) or any(line.startswith(prefix) for line in lines[:-2]):
        return None
    cleanup = (f"init-so: phase=cleanup after={report['phase']} elapsed_us={report['elapsed_us']} "
               f"remaining_us={report['remaining_us']}")
    payload = lines[-2][len(prefix):]
    if cleanup not in lines[:-2] or len(payload) > 4096 or not payload.isascii():
        return None

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JNI field")
        return result

    def unsigned(n, bits=64):
        return type(n) is int and 0 <= n < 2**bits

    try:
        item = json.loads(payload, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return None
    if not isinstance(item, dict) or item.keys() != {"total", "omitted", "entries"}:
        return None
    total, omitted, entries = item["total"], item["omitted"], item["entries"]
    if not unsigned(total) or not unsigned(omitted) or not isinstance(entries, list):
        return None
    if len(entries) > 4 or len(entries) + omitted != total:
        return None
    if "jni" in report and report["jni"]["jni_diagnostics"] != str(total):
        return None
    limits = {"class": 128, "name": 96, "signature": 160, "reason": 48}
    fields = set(limits) | {"kind", "slot", "tid", "operation", "loader_id", "truncated"}
    for event in entries:
        if not isinstance(event, dict) or event.keys() != fields:
            return None
        if event["kind"] not in ("missing-class", "missing-method", "missing-field",
                                 "unsupported-function", "registration-failed", "class-resolution-failed"):
            return None
        if not unsigned(event["slot"], 32) or not unsigned(event["tid"], 32):
            return None
        if event["loader_id"] is not None and not unsigned(event["loader_id"]):
            return None
        if type(event["truncated"]) is not bool or not isinstance(event["operation"], str):
            return None
        if not re.fullmatch(r"[A-Za-z0-9_]{1,64}|\?", event["operation"]):
            return None
        for key, limit in limits.items():
            value = event[key]
            if not isinstance(value, str) or len(value) > limit or re.search(r"[\ud800-\udfff]", value):
                return None
    return item


def initialization_report(tail):
    """Extract only complete worker records. Other output remains diagnostic text."""
    lines = tail.decode("utf-8", errors="replace").splitlines()
    if not lines:
        return None
    end = re.fullmatch(
        r"init-so: phase=(\S+) error=(.*) status=(ok|timeout|failed) "
        r"elapsed_us=(\d{1,20}) remaining_us=(\d{1,20}) cleanup_us=(\d{1,20})", lines[-1])
    if not end:
        return None
    phase, error, status, elapsed, remaining, cleanup = end.groups()
    report = dict(phase=phase, status=status, error=error, elapsed_us=int(elapsed),
                  remaining_us=int(remaining), cleanup_us=int(cleanup))
    if status != "ok" and phase in ("art-handshake", "art-request"):
        if shutdown := art_shutdown(lines[:-1]):
            report["art_shutdown"] = shutdown
            states = [line for line in lines[:-1] if line.startswith("art-worker: fault_report=")]
            if not states and (fault := memory_fault(lines[:-1], "art_worker")):
                if shutdown.get("guest_error", fault["uc_error"]) == fault["uc_error"]:
                    report["fault"] = fault
                    report["fault_report"] = "received"
            elif len(states) == 1 and not any(line.startswith("art-worker: fault=") for line in lines):
                state = re.fullmatch(r"art-worker: fault_report=(missing|invalid|unavailable|none)", states[0])
                if state:
                    report["fault_report"] = state[1]
    if status != "ok" and "fault" not in report and (fault := memory_fault(lines[:-1], "runtime")):
        report["fault"] = fault
    # Diagnostics can be interleaved with application output and truncated
    # to the tail. Only attribute a handshake to one complete, known stage.
    if phase == "art-handshake":
        callers = [line for line in lines[:-1] if line.startswith("art-worker: first_request ")]
        if len(callers) == 1:
            caller = re.fullmatch(
                r"art-worker: first_request caller=(art|(?:libc|target)\.(?:constructor|JNI_OnLoad))", callers[0])
            if caller:
                report["art_caller"] = caller[1]
        pending = [line for line in lines[:-1] if line.startswith("art-worker: pending_stage=")]
        if len(pending) == 1 and (stage := re.fullmatch(r"art-worker: pending_stage=([a-z_]{1,48})", pending[0])):
            report["pending_stage"] = stage[1]
        progress = [line for line in lines[:-1] if line.startswith("art-worker: application_progress=")]
        if len(progress) == 1 and "pending_stage" in report:
            event = re.fullmatch(
                r"art-worker: application_progress=(make_application_started|new_application_observed|"
                r"attach_observed|library_load_observed|make_application_returned|initial_application_set)", progress[0])
            if event:
                report["application_progress"] = event[1]
    if "art_shutdown" in report:
        offset = next(i for i, line in enumerate(lines) if line.startswith("art-worker: shutdown="))
        startup_diagnostics(lines[offset + 1:-1], report)
    if status != "ok" and error == "strict-jni":
        records = [line for line in lines[:-1] if line.startswith("init-so: phase=target error=strict-jni ")]
        if len(records) == 1:
            strict = re.fullmatch(
                r"init-so: phase=target error=strict-jni jni_on_load=(0x[0-9a-fA-F]+|absent) "
                r"jni_diagnostics=(\d+) jni_registered=(\d+)"
                r"(?: art_state=.*| dex_files=(\d+) dex_classes=(\d+) boot_api_classes=(\d+))?", records[0])
            if strict:
                report["jni"] = dict(zip(("jni_on_load", "jni_diagnostics", "jni_registered"),
                                         strict.groups()[:3]))
                if strict.group(4) is not None:
                    report["jni"].update(zip(("dex_files", "dex_classes", "boot_api_classes"),
                                             strict.groups()[3:]))
    if requests := jni_requests(lines, report):
        report["jni_requests"] = requests
    return report


def library_acceptance(row):
    """Report only what this single --init-so process can establish."""
    levels = {f"L{level}": "not_run" for level in range(1, 9)}
    report = row.get("initialization", {})
    phase = report.get("phase")
    if phase == "art-handshake":
        phase = report.get("art_caller")

    # A single initialization never checks a required binding or calls it.
    # A count from RegisterNatives does not identify the required method.
    if row["passed"] or report.get("error") == "strict-jni":
        levels.update(L1="passed", L2="passed", L3="passed")
        # Strict validation counts diagnostics from constructors too. Its
        # failure alone cannot establish that this library has JNI_OnLoad.
        jni = row["result"] if row["passed"] else report.get("jni", {})
        if "jni_on_load" not in jni:
            levels["L4"] = "insufficient"
        elif jni["jni_on_load"] == "absent":
            levels["L4"] = "not_applicable"
        else:
            levels["L4"] = "passed" if row["passed"] else "failed"
    elif phase in ("module-range", "validate"):
        levels.update(L1="passed", L2="passed", L3="passed", L4="insufficient")
    elif phase in ("target.relocation", "target.constructor", "target.JNI_OnLoad"):
        failed = ("target.relocation", "target.constructor", "target.JNI_OnLoad").index(phase) + 2
        for level in range(1, failed):
            levels[f"L{level}"] = "passed"
        levels[f"L{failed}"] = "failed"
    elif phase == "target.dependencies":
        # Graph loading also resolves symbols. Its error need not be a missing ELF.
        levels.update(L1="insufficient", L2="insufficient")
    elif phase not in ("runtime", "art", "libc", "libc.dependencies", "libc.relocation",
                       "libc.constructor", "libc.JNI_OnLoad"):
        # Only a known pre-target phase establishes that the target did not run.
        levels.update(L1="insufficient", L2="insufficient", L3="insufficient", L4="insufficient")
    return {"scope": "strict_initialization", "levels": levels}


def run_library(command):
    # Drain stderr continuously without buffering an entire ART session. A
    # separate file for stdout prevents a full pipe from blocking the worker.
    with tempfile.TemporaryFile() as output, subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.PIPE) as process:
        tail = bytearray()
        limit = 16 * 1024
        while chunk := process.stderr.read1(8192):
            sys.stderr.buffer.write(chunk)
            sys.stderr.buffer.flush()
            tail.extend(chunk)
            # One extra byte distinguishes a complete tail from a truncated one.
            del tail[:-(limit + 1)]
        if len(tail) > limit:
            _, _, tail = tail.partition(b"\n")
        code = process.wait()
        output.seek(0)
        return code, output.read().decode("utf-8", errors="replace"), initialization_report(tail)


def check_libraries(argv):
    """Run only explicitly selected APK libraries, one worker at a time."""
    parser = argparse.ArgumentParser(prog="apk_install_test.py --check-libraries", allow_abbrev=False)
    parser.add_argument("--case", action="append", nargs=2, required=True, metavar=("INSTALL_JSON", "LIBRARY"))
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- WORKER --rom-libc FILE [options]")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or "--rom-libc" not in command[1:-1]:
        parser.error("supply -- WORKER --rom-libc FILE and common worker options")
    if any(flag in command for flag in ("--apk-install", "--library", "--", "--exec", "--instance", "--supervisor")):
        parser.error("use --case for the installation and library, with common initialization options only")
    for _, library in args.case:
        if not library.endswith(".so") or "/" in library or "\\" in library:
            parser.error("--case requires a library name ending in .so, without a path")

    failed = False
    for record, library in args.case:
        print(f"checking {record} {library}", file=sys.stderr, flush=True)
        try:
            code, stdout, report = run_library(
                [*command, "--init-so", "--strict-jni", "--apk-install", record, "--library", library])
        except OSError as error:
            print(f"cannot run worker: {error}", file=sys.stderr)
            return 1
        row = {"install": record, "library": library, "worker_exit": code}
        if report is not None:
            row["initialization"] = report
        lines = stdout.splitlines()
        if code == 0 and len(lines) == 1 and lines[0].startswith("initialized "):
            row["result"] = dict(part.split("=", 1) for part in lines[0].split()[1:] if "=" in part)
        if stdout and "result" not in row:
            print(stdout, file=sys.stderr, end="")
        values = row.get("result", {})
        if values and report and "jni_requests" in report:
            if values.get("jni_diagnostics") != str(report["jni_requests"]["total"]):
                del report["jni_requests"]
        passed = (values.get("jni_diagnostics") == "0" and bool(values.get("jni_on_load"))
                  and (report is None or report["status"] == "ok"))
        row["passed"] = passed
        row["acceptance"] = library_acceptance(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
        if code == 2:
            return 2
        failed |= not passed
    return int(failed)


def binder_context_queries(first, package):
    """Use handle zero through the ROM's IServiceManager proxy in an installed bind session."""
    binder, proxy, activity = (format(first + i, "x") for i in range(3))
    owner = "com/android/internal/os/BinderInternal"
    entry = f"{owner}\tgetContextObject\t()Landroid/os/IBinder;"
    # The installed process owns handle zero. Local Binder objects retain their
    # identity when the transaction is handled in the same process.
    host = "org/duckdroid/art/HostAppProcess"
    endpoint = f"ok\tobject:{binder}:{host}$ServiceManagerBinder"
    pm, remote, info, signatures = (format(first + i, "x") for i in range(3, 7))
    interface = "android/content/pm/IPackageManager"
    query = f"{interface}$Stub$Proxy\tgetPackageInfo\t(Ljava/lang/String;"
    result = ")Landroid/content/pm/PackageInfo;"
    client = "android/os/IServiceManager"
    check = f"instance-call\t{client}\tcheckService\t(Ljava/lang/String;)Landroid/os/IBinder;\t{proxy}\tstring:"
    return [
        ("method\t" + entry, "ok"),
        ("method-kind\t" + entry, "ok\tstatic"),
        ("instance-method\t" + entry, "unsupported"),
        (f"method\t{owner}\tgetContextObject\t()Ljava/lang/Object;", "missing"),
        (f"method\t{owner}\tjoinThreadPool\t()V", "unsupported"),
        ("call\t" + entry, endpoint),
        ("call\t" + entry, endpoint),
        (f"call\tandroid/os/ServiceManagerNative\tasInterface\t(Landroid/os/IBinder;)L{client};\tobject:{binder}",
         f"ok\tobject:{proxy}:android/os/ServiceManagerProxy"),
        (f"instance-call\t{client}\tasBinder\t()Landroid/os/IBinder;\t{proxy}", endpoint),
        (check + "activity".encode("utf-16-be").hex(), f"ok\tobject:{activity}:android/os/Binder"),
        (check + "duck.absent".encode("utf-16-be").hex(), "ok\tnull"),
        (check + "package".encode("utf-16-be").hex(), f"ok\tobject:{pm}:{host}$PackageManagerBinder"),
        (f"call\t{interface}$Stub\tasInterface\t(Landroid/os/IBinder;)L{interface};\tobject:{pm}",
         f"ok\tobject:{remote}:{interface}$Stub$Proxy"),
        (f"instance-method\t{query}II{result}", "missing"),
        (f"instance-method\t{query}JI{result}", "ok"),
        (f"instance-call\t{query}JI{result}\t{remote}\tstring:{package.encode('utf-16-be').hex()}\t40\t0",
         f"ok\tobject:{info}:android/content/pm/PackageInfo"),
        (f"read-instance-field\tandroid/content/pm/PackageInfo\tsignatures\t[Landroid/content/pm/Signature;\t{info}",
         f"ok\trefs:{signatures}:[Landroid/content/pm/Signature;:1"),
    ]


def signing_queries(config, certificate):
    """Compare the single current signer with independently verified DER through the ROM client."""
    queries = []

    def expect(line, result=None):
        queries.append((line, "ok" if result is None else "ok\t" + result))

    def text(name):
        return "string:" + name.encode("utf-16-be").hex()

    package = text(config["package"])
    uid = format(config["uid"], "x")
    manager = "instance-call\tandroid/content/pm/PackageManager\t"
    signer = "android/content/pm/Signature"
    expect("context", "null")
    expect("package-context", "object:1:android/app/ContextImpl")
    expect("instance-call\tandroid/content/Context\tgetPackageManager\t()Landroid/content/pm/PackageManager;\t1",
           "object:2:android/app/ApplicationPackageManager")
    expect(manager + "getPackageInfo\t(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;\t2\t"
           + package + "\t8000000", "object:3:android/content/pm/PackageInfo")
    expect("read-instance-field\tandroid/content/pm/PackageInfo\tsigningInfo\tLandroid/content/pm/SigningInfo;\t3",
           "object:4:android/content/pm/SigningInfo")
    expect(f"instance-call\tandroid/content/pm/SigningInfo\tgetApkContentsSigners\t()[L{signer};\t4",
           f"refs:5:[L{signer};:1")
    expect("refs-read\t5\t0", f"object:6:{signer}")
    expect(f"instance-call\t{signer}\ttoByteArray\t()[B\t6", f"array:7:B:{len(certificate):x}")
    for offset in range(0, len(certificate), 2048):
        chunk = certificate[offset:offset + 2048]
        expect(f"array-read\t7\t{offset:x}\t{len(chunk):x}", chunk.hex())
    digest = hashlib.sha256(certificate).digest()
    expect("array-new\tB\t20", "array:8:B:20")
    expect("array-write\t8\t0\t" + digest.hex())

    targets = [("Ljava/lang/String;", package, text(config["package"] + ".unknown")),
               ("I", uid, format(config["uid"] + 1, "x"))]
    for kind, known, missing in targets:
        compare = manager + f"checkSignatures\t({kind}{kind})I\t2\t"
        expect(compare + known + "\t" + known, "0")
        for a, b in [(known, missing), (missing, known), (missing, missing)]:
            expect(compare + a + "\t" + b, "fffffffffffffffc")
        has = manager + f"hasSigningCertificate\t({kind}[BI)Z\t2\t"
        for handle, form in [("7", "0"), ("8", "1")]:
            arg = f"\tobject:{handle}\t{form}"
            expect(has + known + arg, "1")
            expect(has + missing + arg, "0")
        expect(has + known + "\tobject:7\t2", "0")
    # AOSP 15 looks up the appId in the caller's user for these two UID APIs.
    same_app = format(config["uid"] + 100000, "x")
    expect(manager + f"checkSignatures\t(II)I\t2\t{uid}\t{same_app}", "0")
    expect(manager + f"hasSigningCertificate\t(I[BI)Z\t2\t{same_app}\tobject:8\t1", "1")
    # Mutate only the two caller-owned copies, never the APK or the service's signers.
    for handle, form, value in [("7", "0", certificate), ("8", "1", digest)]:
        expect(f"array-write\t{handle}\t0\t{value[0] ^ 1:02x}")
        for kind, known, _ in targets:
            expect(manager + f"hasSigningCertificate\t({kind}[BI)Z\t2\t{known}\tobject:{handle}\t{form}", "0")
    return queries


def check_installed_art(command, expected_sdk, expected_heap_mib, expected_growth_mib, certificate=None):
    """Android 15 protocol checks for the Probe or an installed single-signer APK."""
    record = Path(command[command.index("--apk-install") + 1])
    config = json.loads(record.read_text())
    if type(config.get("uid")) is not int or config["uid"] not in APPLICATION_UIDS:
        sys.exit(f"{record}: expected an application UID, regenerate the install record with apk_install.py")
    if certificate is not None:
        queries = signing_queries(config, certificate)
        queries.extend(binder_context_queries(9, config["package"]))
        verify_art_replies(command, queries, expected_sdk, expected_heap_mib, expected_growth_mib, timeout=300)
        print(f"installed signer: {len(certificate)} bytes, sha256={hashlib.sha256(certificate).hexdigest()}")
        return
    queries = []

    def text(value):
        return "string:" + value.encode("utf-16-be").hex()

    def request(line, expected):
        queries.append((line, "ok\t" + expected))

    def context(method, result, descriptor="java/lang/String", handle="1"):
        request(f"instance-call\tandroid/content/Context\t{method}\t()L{descriptor};\t{handle}", result)

    thread = "android/app/ActivityThread"
    info = "android/content/pm/ApplicationInfo"
    loaded = "android/app/LoadedApk"
    probe = "org/duckdroid/art/Probe"
    path_loader = "dalvik/system/PathClassLoader"

    def application_info(handle):
        uid = format(config["uid"], "x")
        request(f"read-instance-field\t{info}\tuid\tI\t{handle}", uid)
        request("call\tandroid/os/Process\tmyUid\t()I", uid)
        request(f"read-instance-field\t{info}\ttargetSdkVersion\tI\t{handle}", format(expected_sdk, "x"))
        # The signed Probe omits android:name, even when LoadedApk creates an Application.
        request(f"read-instance-field\t{info}\tclassName\tLjava/lang/String;\t{handle}", "null")
        for field, key in (("packageName", "package"), ("sourceDir", "source_dir"),
                           ("publicSourceDir", "public_source_dir"), ("dataDir", "data_dir"),
                           ("deviceProtectedDataDir", "device_protected_data_dir"),
                           ("nativeLibraryDir", "native_library_dir")):
            request(f"read-instance-field\t{info}\t{field}\tLjava/lang/String;\t{handle}", text(config[key]))

    def loaded_package(thread_id, package_id, info_id, loader):
        # Read the existing code package without populating the cache on a miss.
        peek = f"instance-call\t{thread}\tpeekPackageInfo\t(Ljava/lang/String;Z)L{loaded};\t{thread_id}\t"
        request(peek + text(config["package"]) + "\t1", f"object:{package_id}:{loaded}")
        request(peek + text(config["package"] + ".absent") + "\t1", "null")
        for method, key in (("getPackageName", "package"), ("getAppDir", "source_dir"),
                            ("getDataDir", "data_dir"), ("getLibDir", "native_library_dir")):
            request(f"instance-call\t{loaded}\t{method}\t()Ljava/lang/String;\t{package_id}", text(config[key]))
        request(f"instance-call\t{loaded}\tgetApplicationInfo\t()L{info};\t{package_id}", f"object:{info_id}:{info}")
        request(f"instance-call\t{loaded}\tgetClassLoader\t()Ljava/lang/ClassLoader;\t{package_id}", loader)
        request(f"instance-call\tjava/lang/Class\tgetClassLoader\t()Ljava/lang/ClassLoader;\tclass:L{probe};", loader)

    def activity_thread(handle, application):
        for _ in range(2):
            request(f"call\t{thread}\tcurrentActivityThread\t()L{thread};", f"object:{handle}:{thread}")
        request(f"instance-call\t{thread}\tgetApplication\t()Landroid/app/Application;\t{handle}", application)
        request(f"call\t{thread}\tcurrentApplication\t()Landroid/app/Application;", application)
        request(f"call\t{thread}\tcurrentPackageName\t()Ljava/lang/String;", text(config["package"]))

    def process_bindings(thread_id, first):
        binder, handler, looper = (format(first + i, "x") for i in range(3))
        app_thread = thread + "$ApplicationThread"
        endpoint = f"object:{binder}:{app_thread}"
        request(f"instance-call\t{thread}\tgetApplicationThread\t()L{app_thread};\t{thread_id}", endpoint)
        request("call\tcom/android/internal/os/RuntimeInit\tgetApplicationObject\t()Landroid/os/IBinder;", endpoint)
        request(f"instance-call\t{thread}\tgetHandler\t()Landroid/os/Handler;\t{thread_id}",
                f"object:{handler}:{thread}$H")
        main = f"object:{looper}:android/os/Looper"
        request(f"instance-call\tandroid/os/Handler\tgetLooper\t()Landroid/os/Looper;\t{handler}", main)
        request("call\tandroid/os/Looper\tgetMainLooper\t()Landroid/os/Looper;", main)

    def package_context(handle, application, info_id, loader):
        # The original package ContextImpl predates the Application's base Context.
        # Invoke its public API through Context, since ContextImpl is not public.
        original = f"object:{handle}:android/app/ContextImpl"
        request("package-context", original)
        context("getPackageName", text(config["package"]), handle=handle)
        context("getApplicationInfo", f"object:{info_id}:{info}", info, handle)
        context("getClassLoader", loader, "java/lang/ClassLoader", handle)
        context("getApplicationContext", application, "android/content/Context", handle)
        request("package-context", original)
        request("context", application)
        # Releasing the wire handle leaves the session's package Context intact.
        queries.append((f"release\t{handle}", "ok"))
        queries.append((f"instance-call\tandroid/content/Context\tgetPackageName\t()Ljava/lang/String;\t{handle}",
                        "error\tjava.lang.IllegalArgumentException"))
        fresh = format(int(handle, 16) + 1, "x")
        request("package-context", f"object:{fresh}:android/app/ContextImpl")
        context("getApplicationContext", application, "android/content/Context", fresh)

    data = thread + "$AppBindData"
    binding = f"{thread}\tmBoundApplication\tL{data};"
    if "--art-bind-only" in command:
        request("class\tjava/lang/Object", "")
        request("context", "null")
        activity_thread("1", "null")
        queries.append((f"instance-field\t{binding}", "ok"))
        for _ in range(2):
            request(f"read-instance-field\t{binding}\t1", f"object:2:{data}")
        request(f"read-instance-field\t{data}\tappInfo\tL{info};\t2", f"object:3:{info}")
        application_info("3")
        request(f"read-instance-field\t{data}\tprocessName\tLjava/lang/String;\t2", text(config["package"]))
        request(f"read-instance-field\t{data}\tinfo\tL{loaded};\t2", f"object:4:{loaded}")
        loader = f"object:5:{path_loader}"
        loaded_package("1", "4", "3", loader)
        queries.extend([
            (f"field\t{binding}", "missing"),
            (f"instance-field\t{thread}\tmBoundApplication\tLjava/lang/Object;", "missing"),
            (f"read-instance-field\t{binding}\t2", "missing"),
            (f"instance-field\t{thread}\tmInitialApplication\tLandroid/app/Application;", "missing"),
            (f"instance-field\t{data}\tconfig\tLandroid/content/res/Configuration;", "missing"),
            ("instance-field\tjava/lang/Integer\tvalue\tI", "missing"),
        ])
        request(f"method-kind\t{probe}\tevaluate\t(I)I", "static")
        request(f"method-kind\t{probe}\ttoString\t()Ljava/lang/String;", "instance")
        request(f"object-sources\t{probe}", f"<init>(IL{probe};)V\t<init>([B)V")
        queries.extend([
            (f"method-kind\t{probe}$Declarations\tchoose\t(I)I", "unsupported"),
            (f"method-kind\t{probe}\tevaluate\t()I", "missing"),
            ("object-sources\tjava/lang/String", "ok"),
        ])
        request(f"call\t{probe}\tevaluate\t(I)I\t15", "46")
        request(f"call\t{thread}\tcurrentApplication\t()Landroid/app/Application;", "null")
        request("context", "null")
        if expected_heap_mib is not None:
            request(f"call\t{probe}\tmaxHeapBytes\t()J", format(expected_heap_mib << 20, "x"))
        package_context("6", "null", "3", loader)
        process_bindings("1", 8)
        # String.toString returns the same String. Retention must preserve this
        # identity, while a sibling class inheriting Object.toString must reject it.
        request(f"retain-call\t{probe}\ttext\t(I)Ljava/lang/String;\t2", "object:b:java/lang/String")
        request("instance-retain-call\tjava/lang/String\ttoString\t()Ljava/lang/String;\tb",
                "object:b:java/lang/String")
        queries.append((f"instance-call\t{probe}$Declarations\ttoString\t()Ljava/lang/String;\tb",
                        "unsupported"))
        queries.extend(binder_context_queries(12, config["package"]))
        verify_art_replies(command, queries, expected_sdk, expected_heap_mib, expected_growth_mib)
        return

    app = "object:1:android/app/Application"
    request("class\tjava/lang/Object", "")
    request("context", app)
    request("context", app)
    context("getApplicationContext", app, "android/content/Context")
    for method, key in (("getPackageName", "package"), ("getPackageCodePath", "source_dir"),
                        ("getPackageResourcePath", "public_source_dir")):
        context(method, text(config[key]))
    context("getApplicationInfo", "object:2:" + info, info)
    application_info("2")
    dirs = (("getDataDir", "data_dir"), ("getFilesDir", "files_dir"), ("getCacheDir", "cache_dir"),
            ("getCodeCacheDir", "code_cache_dir"), ("getNoBackupFilesDir", "no_backup_dir"))
    for handle, (method, key) in enumerate(dirs, 3):
        context(method, f"object:{handle}:java/io/File", "java/io/File")
        request(f"instance-call\tjava/io/File\tgetPath\t()Ljava/lang/String;\t{handle}", text(config[key]))
    assets = "android/content/res/AssetManager"
    context("getAssets", "object:8:" + assets, assets)
    request(f"instance-call\t{assets}\topen\t(Ljava/lang/String;)Ljava/io/InputStream;\t8\t"
            + text("identity.txt"), "object:9:" + assets + "$AssetInputStream")
    for byte in b"installed-arm64":
        request("instance-call\tjava/io/InputStream\tread\t()I\t9", format(byte, "x"))
    request("instance-call\tjava/io/InputStream\tread\t()I\t9", "ffffffffffffffff")
    request("instance-call\tjava/io/InputStream\tclose\t()V\t9", "0")
    # Hits must invoke with fresh arguments and enforce the original call kind.
    # Non-public field reads and constructor calls remain unavailable.
    shared = f"{probe}\tSHARED\tL{probe};"
    queries.extend([
        (f"instance-method\t{probe}\t<init>\t()V", "ok"),
        (f"instance-method\t{probe}\t<init>\t(J)V", "missing"),
        (f"method\t{probe}\t<init>\t()V", "unsupported"),
        (f"instance-call\t{probe}\t<init>\t()V\t1", "unsupported"),
        (f"field\t{shared}", "ok"),
        (f"field\t{probe}\tSHARED\tJ", "missing"),
        (f"instance-field\t{shared}", "missing"),
        (f"read-field\t{shared}", "missing"),
        ("instance-field\tjava/lang/Integer\tvalue\tI", "missing"),
        ("instance-method\tjava/lang/Object\tfinalize\t()V", "missing"),
        ("instance-call\tjava/lang/Object\tfinalize\t()V\t1", "missing"),
        (f"instance-method\t{probe}\tfinalize\t()V", "missing"),
        ("instance-method\tjava/io/InputStream\tread\t([B)I", "ok"),
        ("instance-method\tjava/io/InputStream\tread\t([I)I", "missing"),
        ("method\tjava/io/InputStream\tread\t([B)I", "unsupported"),
        ("instance-call\tjava/io/InputStream\tread\t([B)I\t9\t0", "error\tjava.lang.IllegalArgumentException"),
    ])
    evaluate = f"{probe}\tevaluate\t(I)I"
    request(f"call\t{evaluate}\t15", "46")
    request(f"call\t{evaluate}\ta", "25")
    queries.extend([
        (f"instance-method\t{evaluate}", "unsupported"),
        (f"method\t{probe}\tevaluate\t(J)I", "missing"),
        (f"method\t{probe}\texercise\t(I)I", "unsupported"),
        (f"call\t{probe}\texercise\t(I)I\t15", "unsupported"),
        (f"call\t{evaluate}\tffffffff", "thrown\tobject:a:java/lang/IllegalArgumentException"),
        (f"construct\t{probe}\t()V", "error\tjava.lang.IllegalAccessException"),
    ])
    message = "instance-call\tjava/lang/Throwable\tgetMessage\t()Ljava/lang/String;"
    request(message + "\ta", text("input must be nonnegative"))
    construct = f"construct\t{probe}\t(IL{probe};)V"
    request(construct + "\t11\tnull", f"object:b:{probe}")
    record_hidden = f"{probe}\trecordHidden\t(ILjava/lang/String;)V"
    hidden_value = f"{probe}\thiddenValue\t(I)I"
    package_method = f"{probe}\tcountBytes\t([B)I"
    label = text("sample")
    queries.extend([
        (f"method\t{record_hidden}", "ok"),
        (f"method\t{record_hidden}", "ok"),
        (f"instance-method\t{record_hidden}", "unsupported"),
        (f"instance-call\t{record_hidden}\tb\t4\t{label}", "unsupported"),
        (f"method\t{probe}\trecordHidden\t(ILjava/lang/String;)I", "missing"),
        (f"instance-method\t{hidden_value}", "ok"),
        (f"call\t{hidden_value}\t2", "unsupported"),
        (f"instance-method\t{package_method}", "ok"),
        (f"method\t{package_method}", "unsupported"),
        (f"instance-method\t{probe}\tcountBytes\t([B)J", "missing"),
        (f"instance-method\t{probe}\tcountBytes\t([I)I", "missing"),
    ])
    request(f"instance-call\t{package_method}\tb\tnull", "0")
    # Receiver b contains 17. Only the two successful void calls may change the total.
    request(f"instance-call\t{hidden_value}\tb\t2", "13")
    request(f"call\t{record_hidden}\t4\t{label}", "0")
    request(f"instance-call\t{hidden_value}\tb\t2", "17")
    request(construct + "\t11\tobject:b", f"object:c:{probe}")
    request(f"read-instance-field\t{probe}\trelated\tL{probe};\tc", f"object:b:{probe}")
    queries.append((construct + "\tffffffff\tnull", "thrown\tobject:d:java/lang/IllegalArgumentException"))
    request(message + "\td", text("number must be nonnegative"))
    # Exceed one session's method cache with the same method names on different classes.
    for owner in ("Integer", "Long", "Float", "Double"):
        for name, kind in (("intValue", "I"), ("longValue", "J"), ("floatValue", "F"), ("doubleValue", "D")):
            queries.append((f"instance-method\tjava/lang/{owner}\t{name}\t(){kind}", "ok"))
    request(f"call\t{evaluate}\t15", "46")
    context("getPackageName", text(config["package"]))
    discover = "--runtime-loaders" in command
    loader = f"loader:1:e:{path_loader}" if discover else f"object:e:{path_loader}"
    context("getClassLoader", loader, "java/lang/ClassLoader")
    if discover:
        request(f"class\t1:{probe}", "java/lang/Object")
        queries.extend([(f"class\t0:{probe}", "missing"), ("class\t1:android/app/Application", "missing")])
        # Construct a child through Android's public API in this Application.
        # Loading Probe delegates to the package, never to a second definition.
        request(f"construct\t{path_loader}\t(Ljava/lang/String;Ljava/lang/ClassLoader;)V\t"
                + text(config["source_dir"]) + "\tobject:e", f"loader:3:f:{path_loader}")
        request("loader-info\t3", f"1\t{path_loader}")
        request("instance-call\tjava/lang/ClassLoader\tgetParent\t()Ljava/lang/ClassLoader;\tf", loader)
        request("instance-call\tjava/lang/ClassLoader\tloadClass\t(Ljava/lang/String;)Ljava/lang/Class;\tf\t"
                + text(probe.replace("/", ".")), f"class:L{probe};")
        queries.extend([(f"class\t3:{probe}", "missing"), ("loader-info\t4", "missing")])
        context("getClassLoader", loader, "java/lang/ClassLoader")
    if expected_heap_mib is not None:
        # Probe reads its own heap limit after Application.onCreate.
        request(f"call\t{probe}\tmaxHeapBytes\t()J", format(expected_heap_mib << 20, "x"))

    # The package loader is e. Only loader discovery exports a child as f.
    start = 0x10 if discover else 0xf
    thrown, params, member, thread_id, package_id, base, package = (format(start + i, "x") for i in range(7))
    queries.append((f"call\t{record_hidden}\t8\tnull",
                    f"thrown\tobject:{thrown}:java/lang/IllegalArgumentException"))
    request(message + "\t" + thrown, text("unexpected label"))
    request(f"call\t{record_hidden}\t5\t{label}", "0")
    request(f"instance-call\t{hidden_value}\tb\t2", "1c")

    # A fresh Method from Class.getDeclaredMethod must retain Java access checks.
    request("refs-new\t[Ljava/lang/Class;\t1", f"refs:{params}:[Ljava/lang/Class;:1")
    queries.append((f"refs-write\t{params}\t0\tclass:I", "ok"))
    request("instance-call\tjava/lang/Class\tgetDeclaredMethod\t"
            "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"
            f"\tclass:L{probe};\t{text('hiddenValue')}\tobject:{params}",
            f"object:{member}:java/lang/reflect/Method")
    request(f"instance-call\tjava/lang/reflect/Method\tisAccessible\t()Z\t{member}", "0")

    activity_thread(thread_id, app)
    loaded_package(thread_id, package_id, "2", loader)
    request("instance-call\tandroid/content/ContextWrapper\tgetBaseContext\t()Landroid/content/Context;\t1",
            f"object:{base}:android/app/ContextImpl")
    context("getApplicationContext", app, "android/content/Context", base)
    context("getApplicationInfo", "object:2:" + info, info, base)
    context("getClassLoader", loader, "java/lang/ClassLoader", base)
    queries.append((f"instance-field\t{binding}", "missing"))
    package_context(package, app, "2", loader)
    process_bindings(thread_id, int(package, 16) + 2)
    verify_art_replies(command, queries, expected_sdk, expected_heap_mib, expected_growth_mib)


def verify_art_replies(command, queries, expected_sdk, expected_heap_mib, expected_growth_mib, *, timeout=120):
    result = subprocess.run(command, input="".join(q + "\n" for q, _ in queries) + "quit\n",
                            capture_output=True, text=True, timeout=timeout)
    assert result.returncode == 0, result.stderr
    replies = result.stdout.splitlines()
    if "--art-startup-timing" in command:
        # Startup checkpoints precede the first protocol line. Frame samples
        # are optional. A native load observation always includes attach.
        progress = re.match(r"^EJSPVCBN?(?:TL?)?MAO", replies[0]) if replies else None
        assert progress, (result.stdout, result.stderr)
        replies[0] = replies[0][progress.end():]
    assert len(replies) == len(queries), (result.stdout, result.stderr)
    for (query, expected), actual in zip(queries, replies):
        assert actual == expected, (query, expected, actual)
    marker = f"DUCK_ART_TARGET_SDK manifest={expected_sdk} runtime={expected_sdk}"
    assert result.stderr.splitlines().count(marker) == 1, result.stderr
    assert result.stderr.index(marker) < result.stderr.index("DUCK_ART_CONTEXT_OK"), result.stderr
    assert "signatures=1 currentSigners=1" in result.stderr, result.stderr
    bound = "--art-bind-only" in command
    endpoint = "DUCK_ART_BIND_ONLY_OK" if bound else "DUCK_ART_APPLICATION_ATTACHED="
    assert result.stderr.count(endpoint) == 1, result.stderr
    assert result.stderr.index("DUCK_ART_CONTEXT_OK") < result.stderr.index(endpoint), result.stderr
    assert ("DUCK_ART_APPLICATION_ONCREATE_OK" in result.stderr) == (not bound), result.stderr
    if bound:
        assert "DUCK_ART_APPLICATION_ATTACHED=" not in result.stderr, result.stderr
    else:
        assert "DUCK_ART_BIND_ONLY_OK" not in result.stderr, result.stderr
    if expected_heap_mib is not None:
        heap = re.findall(r"^DUCK_ART_HEAP large=(true|false) before=(\d+) max=(\d+)$",
                          result.stderr, re.MULTILINE)
        flags = re.findall(r"^DUCK_ART_APPLICATION_INFO .* flags=0x([0-9a-f]+) ",
                           result.stderr, re.MULTILINE)
        assert len(heap) == len(flags) == 1, result.stderr
        large, before, maximum = heap[0]
        # ApplicationInfo.FLAG_LARGE_HEAP is bit 20 in the framework flags.
        assert (large == "true") == bool(int(flags[0], 16) & (1 << 20)), result.stderr
        assert (result.stderr.index("DUCK_ART_CONTEXT_OK") < result.stderr.index("DUCK_ART_HEAP ")
                < result.stderr.index(endpoint)), result.stderr
        if expected_growth_mib is not None:
            assert int(before) == expected_growth_mib << 20, (expected_growth_mib, heap[0])
        assert int(maximum) == expected_heap_mib << 20, (expected_heap_mib, heap[0])
        print(f"installed heap: large={large} before={before} max={maximum}")
    print(f"installed ART: {len(replies)} replies verified")


def expect_art_options(command, output):
    # The install-only test does not need an Android image. A deferred backend
    # with no Java requests must leave ART unstarted.
    bcp = output / "bootclasspath.txt"
    bcp.write_bytes(b"/system/framework/framework.jar\r\n")
    options = ["--installed-art", str(bcp), "--filesystem-root", str(output / "code"),
               "--linker-config", str(output / "ld.config.txt"), "--property-file", str(output / "build.prop")]
    args = command + options + ["--art-on-demand"]
    props = output / "build.prop"
    props.write_text("ro.build.version.sdk=34\n")
    bind = ["--art-bind-only"]
    for extra in ([], ["--art-dex-only"], bind):
        result = subprocess.run(args + extra, capture_output=True, text=True, timeout=10)
        assert result.returncode == 1 and "requires ro.build.version.sdk=35" in result.stderr, result
    props.write_text("ro.build.version.sdk=35\n")
    result = subprocess.run(args, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "art_state=deferred art_starts=0" in result.stdout, result
    loaders = ["--runtime-loaders"]
    for flags in (["--art-startup-timing"], loaders, loaders + ["--art-startup-timing"]):
        deferred = subprocess.run(args + flags, capture_output=True, text=True, timeout=10)
        assert deferred.returncode == 0 and "art_state=deferred art_starts=0" in deferred.stdout, deferred
        assert "art-worker:" not in deferred.stderr, deferred
    repeated = subprocess.run(args + loaders * 2, capture_output=True, text=True, timeout=10)
    assert repeated.returncode == 2 and "repeated --runtime-loaders" in repeated.stderr, repeated
    dex = ["--art-dex-only"]
    result = subprocess.run(args + dex, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "art_state=deferred art_starts=0" in result.stdout, result
    assert "mode=dex-only application_context=unavailable" in result.stderr, result
    result = subprocess.run(args + bind, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "art_state=deferred art_starts=0" in result.stdout, result
    assert "mode=bind-only application_context=unavailable" in result.stderr, result
    assert "DUCK_ART_BIND_ONLY_OK" not in result.stderr, result
    repeated = subprocess.run(args + bind * 2, capture_output=True, text=True, timeout=10)
    assert repeated.returncode == 2 and "repeated --art-bind-only" in repeated.stderr, repeated
    for invalid in (command + bind, args + bind + dex, args + bind + loaders,
                    args + bind + ["--art-startup-timing"], args + bind + ["--art-attach-only"],
                    command + dex, [command[0], *options, *dex], args + dex + ["--art-startup-timing"],
                    command + loaders, args + dex + loaders):
        result = subprocess.run(invalid, capture_output=True, text=True, timeout=10)
        assert result.returncode == 2 and "requires" in result.stderr, result
    for extra in (["--art-worker", "other"], ["--exec", "/bin/other"], ["--exec-env", "OTHER=x"]):
        result = subprocess.run(args + extra, capture_output=True, text=True, timeout=10)
        assert result.returncode == 2 and "--installed-art requires" in result.stderr, result
    config = json.loads((output / "install.json").read_text())
    invalid = output / "inconsistent.json"
    rejected = args.copy()
    rejected[rejected.index("--apk-install") + 1] = str(invalid)
    invalid.write_text(json.dumps({k: v for k, v in config.items() if k != "uid"}))
    check = subprocess.run([sys.executable, "-B", __file__, "--check-art", *rejected],
                           capture_output=True, text=True, timeout=10)
    assert check.returncode == 1 and "application UID" in check.stderr and "Traceback" not in check.stderr, check
    for extra in ([], dex, bind):
        result = subprocess.run(rejected + extra, capture_output=True, text=True, timeout=10)
        assert result.returncode == 1 and "application UID" in result.stderr and not result.stdout, result
    for changes, cause in (({"user": 1}, "Android user 0"), ({"host_apk": "other"}, "host_apk"),
                           ({"files_dir": "/other"}, "inconsistent"),
                           ({"native_libraries": [dict(config["native_libraries"][0], guest_path="/other")]},
                            "extracted library")):
        invalid.write_text(json.dumps(dict(config, **changes)))
        result = subprocess.run(rejected, capture_output=True, text=True, timeout=10)
        assert result.returncode == 1 and cause in result.stderr and not result.stdout, result
    for content in ("", "/first\n/second", "relative", "/first:", "/system/framework/duck-host.jar"):
        bcp.write_text(content)
        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
        assert result.returncode == 1 and "boot" in result.stderr and not result.stdout, result


def expect_library_acceptance():
    def check(row, *expected):
        states = expected + ("not_run",) * (8 - len(expected))
        levels = {f"L{i}": value for i, value in enumerate(states, 1)}
        assert library_acceptance(row)["levels"] == levels, (row, levels)

    def failure(lines):
        report = initialization_report(lines)
        return {"passed": False, "initialization": report} if report else {"passed": False}

    timeout = (b"init-so: phase=art-handshake error=deadline exceeded status=timeout "
               b"elapsed_us=20 remaining_us=0 cleanup_us=1")
    marker = b"art-worker: first_request caller=target.constructor\n"
    for logs in (b"", timeout[:-4], timeout, marker * 2 + timeout,
                 timeout.replace(b"art-handshake", b"art-request"),
                 timeout.replace(b"art-handshake", b"target"),
                 timeout.replace(b"art-handshake", b"target.unknown")):
        check(failure(logs), *("insufficient",) * 4)
    check(failure(timeout.replace(b"art-handshake", b"libc.constructor")))
    check(failure(timeout.replace(b"art-handshake", b"target.dependencies")), "insufficient", "insufficient")
    check(failure(timeout.replace(b"art-handshake", b"target.relocation")), "passed", "failed")
    for stage, done in ((b"constructor", 2), (b"JNI_OnLoad", 3)):
        expected = ("passed",) * done + ("failed",)
        check(failure(timeout.replace(b"art-handshake", b"target." + stage)), *expected)
        check(failure(marker.replace(b"constructor", stage) + timeout), *expected)

    for phase in (b"module-range", b"validate"):
        check(failure(timeout.replace(b"art-handshake", phase)), "passed", "passed", "passed", "insufficient")

    end = (b"init-so: phase=validate error=strict-jni status=failed "
           b"elapsed_us=20 remaining_us=5 cleanup_us=1")
    entry = (b"init-so: phase=target error=strict-jni jni_on_load=0x00010006 "
             b"jni_diagnostics=1 jni_registered=2\n")
    absent = entry.replace(b"0x00010006", b"absent")
    for lines, state in ((entry, "failed"), (absent, "not_applicable"),
                         (b"", "insufficient"), (entry + absent, "insufficient")):
        check(failure(lines + end), "passed", "passed", "passed", state)
    check(failure(entry + end.replace(b"failed", b"timeout")), "passed", "passed", "passed", "failed")
    check(dict(passed=True, result=dict(jni_on_load="0x00010006", jni_registered="2")), *("passed",) * 4)

    cleanup = b"init-so: phase=cleanup after=validate elapsed_us=20 remaining_us=5\n"
    event = {"kind": "missing-method", "class": "org/example/Probe", "name": "sum",
             "signature": "(II)I", "slot": 113, "operation": "GetStaticMethodID", "tid": 1,
             "reason": "", "loader_id": 0, "truncated": False}
    prefix = b"init-so: jni_requests="

    def packet(**changes):
        data = dict(total=1, omitted=0, entries=[event])
        data.update(changes)
        return prefix + json.dumps(data).encode() + b"\n"

    record = packet()
    log = entry + cleanup + record + end
    assert initialization_report(log)["jni_requests"]["entries"] == [event]
    preview = dict(event, name="截断\ufffd\n", truncated=True, loader_id=None)
    clipped = packet(total=9, omitted=5, entries=[preview] * 4)
    ok = end.replace(b"error=strict-jni status=failed", b"error=none status=ok")
    summary = initialization_report(cleanup + clipped + ok)["jni_requests"]
    assert summary["omitted"] == 5 and summary["entries"] == [preview] * 4
    for malformed in (record + end, cleanup + record + b"guest text\n" + end, log + b"\ntrailing",
                      cleanup + record + record + end, entry + cleanup + clipped + end,
                      cleanup + packet(total=5, entries=[event] * 5) + end,
                      cleanup + packet(total=1, omitted=1) + end, cleanup + packet(total=True) + end,
                      log.replace(b'"slot": 113', b'"slot": 113, "slot": 113'),
                      log.replace(b'"name": "sum"', b'"name": "\\ud800"'),
                      log.replace(b'"sum"', b'"\xff"'), log.replace(b'}]}\n', b'}]\n'),
                      log.replace(b'"sum"', b'"' + b"x" * 97 + b'"'),
                      log.replace(b'"loader_id": 0', b'"loader_id": -1'),
                      log.replace(b'"tid": 1', b'"tid": true'), log.replace(b'"slot": 113', b'"slot": null'),
                      log.replace(b'missing-method', b'unknown'), log.replace(b'after=validate', b'after=runtime')):
        assert "jni_requests" not in (initialization_report(malformed) or {}), malformed


def expect_worker_install(worker, libc, output, optional_class):
    command = [worker, "--init-so", "--apk-install", str(output / "install.json"),
               "--library", "libinstallprobe.so", "--rom-libc", libc]
    result = subprocess.run(command + ["--strict-jni"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert f"phase=runtime app={PACKAGE}" in result.stderr
    assert "initialized base=" in result.stdout
    assert "jni_on_load=absent jni_diagnostics=0 jni_registered=0 dex_files=0" in result.stdout

    expect_art_options(command, output)

    batch = [sys.executable, "-B", __file__, "--check-libraries"]
    good = ["--case", str(output / "install.json"), "libinstallprobe.so"]
    common = ["--", worker, "--rom-libc", libc]
    for cases, status in ((good, 0), (good[:-1] + ["absent.so"] + good, 1),
                          (good[:-1] + ["../libinstallprobe.so"], 2),
                          (good + ["--case", "unread", "bad"], 2)):
        result = subprocess.run(batch + cases + common, capture_output=True, text=True, timeout=10)
        assert result.returncode == status, result
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        if status == 2:
            assert not rows, result
        else:
            assert [row["passed"] for row in rows] == ([True] if status == 0 else [False, True]), result
            assert rows[-1]["result"]["jni_on_load"] == "absent", result
            assert rows[-1]["acceptance"] == dict(scope="strict_initialization", levels=dict(
                L1="passed", L2="passed", L3="passed", L4="not_applicable", L5="not_run",
                L6="not_run", L7="not_run", L8="not_run")), rows
            report = rows[-1]["initialization"]
            assert report["phase"] == "validate" and report["status"] == "ok", result
            assert report["jni_requests"] == dict(total=0, omitted=0, entries=[]), result
            assert all(isinstance(report[k], int) for k in ("elapsed_us", "remaining_us", "cleanup_us"))
            if status == 1:
                assert "initialization" not in rows[0] and "result" not in rows[0], result
                assert rows[0]["acceptance"]["levels"]["L1"] == "insufficient", rows

    timeout = (b"init-so: phase=art-handshake error=ART worker request timed out status=timeout "
               b"elapsed_us=45000000 remaining_us=45000000 cleanup_us=35")
    assert initialization_report(timeout) == dict(
        phase="art-handshake", error="ART worker request timed out", status="timeout",
        elapsed_us=45000000, remaining_us=45000000, cleanup_us=35)
    marker = b"art-worker: first_request caller=target.constructor\n"
    assert initialization_report(marker + timeout)["art_caller"] == "target.constructor"
    assert "art_caller" not in initialization_report(marker * 2 + timeout)
    assert "art_caller" not in initialization_report(marker.replace(b"target.", b"x.") + timeout)
    pending = b"art-worker: pending_stage=application_attach\n"
    assert initialization_report(marker + pending + timeout)["pending_stage"] == "application_attach"
    assert "pending_stage" not in initialization_report(pending * 2 + timeout)
    observed = b"art-worker: application_progress=attach_observed\n"
    assert initialization_report(observed + pending + timeout)["application_progress"] == "attach_observed"
    for name in ("library_load_observed", "make_application_started", "make_application_returned"):
        line = observed.replace(b"attach_observed", name.encode())
        assert initialization_report(line + pending + timeout)["application_progress"] == name
    for malformed in (observed * 2, observed.replace(b"attach_observed", b"unknown")):
        assert "application_progress" not in initialization_report(malformed + pending + timeout)
    assert "application_progress" not in initialization_report(observed + timeout)
    stopped = b"art-worker: shutdown=sigterm exit_code=-1 signal=15 wait_us=20400\n"
    assert initialization_report(stopped + timeout)["art_shutdown"] == dict(
        action="sigterm", exit_code=-1, signal=15, wait_us=20400)
    failed = timeout.replace(b"status=timeout", b"status=failed").replace(b"request timed out", b"read reply failed")
    exited = b"art-worker: shutdown=eof exit_code=1 signal=0 wait_us=44\n"
    host137 = exited.replace(b"exit_code=1 ", b"exit_code=137 ")
    no_fault = b"art-worker: fault_report=none\n"
    killed = b"art-worker: guest_signal=9\n"
    assert initialization_report(host137 + killed + no_fault + failed)["guest_signal"] == 9
    for invalid in (b"", killed * 2, killed.replace(b"9", b"0"), killed.replace(b"9", b"65")):
        assert "guest_signal" not in initialization_report(host137 + invalid + no_fault + failed)
    assert "guest_signal" not in initialization_report(killed + host137 + no_fault + failed)
    assert "guest_signal" not in initialization_report(host137 + killed + failed)
    reflection = b"art-worker: java_exception=java.lang.reflect.InvocationTargetException\n"
    cause = b"art-worker: java_cause=java.io.IOException\n"
    java = initialization_report(exited + pending + reflection + cause + failed)
    assert java["java_cause"] == "java.io.IOException" and java["java_exception"].endswith("TargetException")
    for extra in (b"", reflection * 2, reflection.replace(b"java.lang", b"private message")):
        invalid = initialization_report(exited + pending + extra + cause + failed)
        assert "java_exception" not in invalid and "java_cause" not in invalid
    fault = b"exec: guest execution failed tid=1 pc=0x80: uc_emu_start: Invalid memory read (UC_ERR_READ_UNMAPPED)\n"
    assert initialization_report(fault + exited + failed)["art_shutdown"] == dict(
        action="eof", exit_code=1, signal=0, wait_us=44, guest_error="UC_ERR_READ_UNMAPPED")
    sample = dict(source="art_worker", access="read", address="0x18", checked_address="0x18", size=8,
                  uc_error="UC_ERR_READ_UNMAPPED", tid=1, pc="0x80", mapping="unmapped",
                  runtime_perms=None, backend_perms=None, mirror="not_run")
    packet = b"art-worker: fault=" + json.dumps(sample).encode() + b"\n"
    assert initialization_report(fault + exited + packet + failed)["fault"] == sample
    missing = b"art-worker: fault_report=missing\n"
    assert initialization_report(stopped + missing + timeout)["fault_report"] == "missing"
    for malformed in (packet * 2, packet[:-2] + b"\n", packet + missing, packet.replace(b"0x80", b"-1"),
                      packet.replace(b'"size": 8', b'"size": true'), packet.replace(b"read", b"write"),
                      packet.replace(b"null", b"9"), packet.replace(b"{", b'{"pc":"0x80",')):
        assert "fault" not in initialization_report(exited + malformed + failed)
    local = packet.replace(b"art-worker", b"init-so").replace(b"art_worker", b"runtime")
    assert initialization_report(local + failed.replace(b"art-handshake", b"target"))["fault"]["source"] == "runtime"
    deadline = initialization_report(local + timeout.replace(b"art-handshake", b"target"))
    assert deadline["status"] == "timeout" and deadline["fault"]["source"] == "runtime"
    assert "fault" not in initialization_report(local + failed.replace(b"status=failed", b"status=ok"))
    # A requested signal can race a process exit. Trust the observed status.
    raced = exited.replace(b"eof", b"sigterm")
    request = failed.replace(b"art-handshake", b"art-request")
    assert initialization_report(raced + request)["art_shutdown"]["exit_code"] == 1
    for invalid in (exited * 2, exited.replace(b"code=1", b"code=256"), exited.replace(b"signal=0", b"signal=9"),
                    stopped.replace(b"signal=15", b"signal=65"), exited[:-2] + b"!\n"):
        assert "art_shutdown" not in initialization_report(invalid + failed)
    for logs in (fault * 2 + exited, exited + fault, fault + stopped, fault[1:] + exited):
        assert "guest_error" not in initialization_report(logs + failed)["art_shutdown"]
    assert "art_shutdown" not in initialization_report(exited + failed.replace(b"art-handshake", b"target"))
    assert "art_shutdown" not in initialization_report(exited + failed.replace(b"status=failed", b"status=ok"))
    assert initialization_report(timeout[:-5]) is None
    assert initialization_report(timeout + b"\ntrailing text") is None

    def init_command(library):
        return [worker, "--init-so", "--apk-install", str(output / "install.json"),
                "--library", str(library), "--rom-libc", libc]

    # Verify both policies with the same ARM64 callback and a real failed lookup.
    optional = init_command(optional_class)

    for mode in ("--instance", "--supervisor"):
        result = subprocess.run([worker, mode, "--low-memory"], capture_output=True, text=True)
        assert result.returncode == 2 and "--low-memory requires --exec or --init-so" in result.stderr, result
    compact = subprocess.run(command + ["--low-memory", "--strict-jni"], capture_output=True, text=True)
    if "--low-memory requires glibc with M_ARENA_MAX" in compact.stderr:
        assert compact.returncode == 1, compact
    else:
        assert compact.returncode == 0 and "jni_on_load=absent jni_diagnostics=0" in compact.stdout, compact

    mapped = ["--mmap-immutable-roots"]
    for args in (["--instance"], ["--supervisor"], ["--init-so"]):
        result = subprocess.run([worker, *args, *mapped], capture_output=True, text=True)
        assert result.returncode == 2 and "--mmap-immutable-roots requires" in result.stderr, result
    result = subprocess.run(command + mapped + ["--strict-jni"], capture_output=True, text=True)
    assert result.returncode == 0 and "initialized base=" in result.stdout, result
    lazy = ["--art-on-demand"]
    unavailable = ["--art-worker", str(output / "missing-art-executable")]
    result = subprocess.run(command + lazy, capture_output=True, text=True)
    assert result.returncode == 2 and "--art-on-demand requires" in result.stderr, result
    result = subprocess.run([worker, "--instance"] + unavailable + lazy, capture_output=True, text=True)
    assert result.returncode == 2 and "--art-on-demand requires --init-so" in result.stderr, result
    result = subprocess.run(command + unavailable + lazy + ["--init-timeout-us", "0"],
                            capture_output=True, text=True)
    assert result.returncode == 2 and "positive --init-timeout-us" in result.stderr, result
    result = subprocess.run(command + unavailable, capture_output=True, text=True)
    assert result.returncode == 1 and "phase=art error=" in result.stderr, result
    result = subprocess.run(command + unavailable + lazy, capture_output=True, text=True)
    assert result.returncode == 0 and "art_state=deferred art_starts=0 art_requests=0" in result.stdout, result
    result = subprocess.run(optional + unavailable + lazy, capture_output=True, text=True)
    assert result.returncode == 1 and "ART worker start" in result.stderr, result
    assert "initialized" not in result.stdout and "managed-miss" not in result.stderr, result
    start_failed = result

    def metadata_run(scenario, extra=(), command=optional):
        flags = ["--art-worker-arg", "--runtime-loaders"] if scenario in LOADER_CASES else []
        return subprocess.run(command + list(extra) + ["--strict-jni", "--art-worker", sys.executable,
                              "--art-worker-arg", "-B", "--art-worker-arg", __file__,
                              "--art-worker-arg", "--metadata-exchange", "--art-worker-arg", scenario, *flags],
                              capture_output=True, text=True, timeout=20)

    construct = init_command(Path(optional_class).with_name("libjni_art_construct.so"))
    for scenario, case in {**CONSTRUCT_CASES, **ARRAY_FAILURES, **LOADER_CASES}.items():
        error = case[-1]
        result = metadata_run(scenario, command=construct)
        report = initialization_report(result.stderr.encode())
        assert report and "Traceback" not in result.stderr, (scenario, result)
        if error is None:
            assert result.returncode == 0 and report["status"] == "ok", result
            assert "jni_on_load=0x00010006 jni_diagnostics=0" in result.stdout, result
            assert f"art_requests={5 + len(ARRAY_EXCHANGES)}" in result.stdout.split(), result
            assert "art-worker: shutdown=eof exit_code=0 signal=0" in result.stderr, result
        else:
            assert result.returncode == 1 and not result.stdout and report["status"] == "failed", (scenario, result)
            assert error in report["error"], (scenario, result)
            if scenario.startswith("release-"):
                assert report["jni_requests"]["entries"][0]["reason"] == "managed-release-failed", result

    result = metadata_run("registered")
    assert "art-worker: shutdown=eof exit_code=0 signal=0 wait_us=" in result.stderr, result
    assert result.returncode == 0 and "jni_on_load=0x00010006 jni_diagnostics=0 jni_registered=2" in result.stdout, result
    assert "art_state=open art_starts=1 art_requests=5" in result.stdout, result
    deferred = metadata_run("registered", lazy)
    assert deferred.returncode == 0 and "jni_registered=2" in deferred.stdout, deferred
    assert "art_state=open art_starts=1 art_requests=5" in deferred.stdout, deferred
    rejected = metadata_run("invalid-root", lazy)
    assert rejected.returncode == 1, rejected
    report = initialization_report(rejected.stderr.encode())
    assert report["error"] == "ART worker reported a parent for java/lang/Object", rejected
    assert report["art_caller"] == "target.JNI_OnLoad", rejected
    assert "managed-miss" not in rejected.stderr, rejected
    for failed in (start_failed, rejected):
        # The peer failed before it could answer whether this class exists.
        failure = initialization_report(failed.stderr.encode())
        lookup = failure["jni_requests"]["entries"][0]
        assert (lookup["kind"], lookup["operation"], lookup["class"], lookup["reason"]) == (
            "class-resolution-failed", "FindClass", "org/duckdroid/OptionalFeature", "resolution-error"), failure
        assert "missing-class class=org/duckdroid/OptionalFeature" not in failed.stderr, failed
    for scenario in ("wrong-kind", "no-declaration"):
        result = metadata_run(scenario)
        assert result.returncode == 1 and "missing-method" in result.stderr, result
        assert "name=add signature=(II)I" in result.stderr and "JNI_OnLoad returned -1 (JNI_ERR)" in result.stderr, result
        missing = initialization_report(result.stderr.encode())["jni_requests"]["entries"][0]
        assert (missing["kind"], missing["operation"], missing["name"], missing["signature"]) == (
            "missing-method", "GetStaticMethodID", "add", "(II)I"), result
    result = metadata_run("fault")
    assert result.returncode == 1 and "metadata unavailable" in result.stderr, result
    summary = "jni_on_load=0x00010006 jni_diagnostics=2 jni_registered=0"
    result = subprocess.run(optional, capture_output=True, text=True)
    assert result.returncode == 0 and summary in result.stdout, result
    assert "missing-class class=org/duckdroid/OptionalFeature" in result.stderr
    assert "operation=FindClass reason=dex-miss" in result.stderr, result
    assert initialization_report(result.stderr.encode())["jni_requests"]["total"] == 2, result
    local = subprocess.run([worker, "--init-so", "--app", PACKAGE, "--library", optional_class,
                            "--rom-libc", libc], capture_output=True, text=True, timeout=10)
    assert local.returncode == 0 and "operation=FindClass reason=local-only" in local.stderr, local
    assert "registration-failed class= name= signature=" in result.stderr, result
    assert "operation=RegisterNatives reason=null-class" in result.stderr, result
    result = metadata_run("missing")
    assert result.returncode == 1 and "error=strict-jni " + summary in result.stderr, result
    assert "operation=FindClass reason=managed-miss" in result.stderr, result
    result = subprocess.run(optional + ["--strict-jni"], capture_output=True, text=True)
    assert result.returncode == 1 and "error=strict-jni " + summary in result.stderr, result
    assert "initialized" not in result.stdout
    result = subprocess.run([worker, "--exec", "/bin/probe", "--strict-jni"],
                            capture_output=True, text=True)
    assert result.returncode == 2 and "--strict-jni requires --init-so" in result.stderr

    result = subprocess.run(command + ["--app", "org.duckdroid.other"], capture_output=True, text=True)
    assert result.returncode == 1 and "does not match the installed package" in result.stderr
    assert "phase=runtime" not in result.stderr


def expect_strict_report(worker, libc, output):
    batch = [sys.executable, "-B", __file__, "--check-libraries",
             "--case", str(output / "install.json"), "libinstallprobe.so",
             "--", worker, "--rom-libc", libc]
    result = subprocess.run(batch, capture_output=True, text=True, timeout=10)
    assert result.returncode == 1 and "error=strict-jni" in result.stderr, result
    row = json.loads(result.stdout)
    assert not row["passed"] and "result" not in row and row["worker_exit"] == 1, row
    levels = row["acceptance"]["levels"]
    assert levels["L4"] == "failed" and levels["L5"] == levels["L6"] == "not_run", row
    report = row["initialization"]
    assert (report["phase"], report["status"], report["error"]) == ("validate", "failed", "strict-jni"), row
    requests = report["jni_requests"]
    assert requests["total"] == 2 and requests["omitted"] == 0, row
    missing, registration = requests["entries"]
    assert (missing["kind"], missing["class"], missing["operation"], missing["slot"], missing["reason"]) == (
        "missing-class", "org/duckdroid/OptionalFeature", "FindClass", 6, "dex-miss"), row
    assert missing["loader_id"] == 1 and not missing["truncated"], row
    assert (registration["kind"], registration["operation"], registration["reason"]) == (
        "registration-failed", "RegisterNatives", "null-class"), row
    assert registration["tid"] == missing["tid"] > 0 and registration["loader_id"] is None, row
    assert report["jni"] == dict(jni_on_load="0x00010006", jni_diagnostics="2", jni_registered="0",
                                 dex_files="1", dex_classes="0", boot_api_classes="0"), row


def expect_field_flow(worker, secondary, invalid):
    child = "org/duckdroid/fixture/DexChild"

    def inspect(source, name, desc, problem=None):
        result = subprocess.run([worker, "--dex-field-flow", source, child, name, desc],
                                capture_output=True, text=True, timeout=10)
        if problem:
            assert result.returncode == 1 and problem in result.stderr and not result.stdout, result
            return
        assert result.returncode == 0, result
        return json.loads(result.stdout)

    for source, index in ((MULTIDEX, 2), (secondary, 1)):
        sequence = inspect(source, "getSequence", "()J")
        assert sequence["dex_index"] == index and sequence["type"] == "J", sequence
        assert sequence["field"] == "sequence" and sequence["writes"] == [
            dict(name="setSequence", signature="(J)V", pc=0, source="arg[0]", rejected="")], sequence
        length = inspect(source, "getLength", "()I")
        assert length["field"] == "length" and length["writes"] == [
            dict(name="updateLength", signature="(Ljava/lang/String;)V", pc=4,
                 source="Ljava/lang/String;->length()I", rejected="")], length
        foreign = inspect(source, "getForeign", "()I")
        assert foreign["writes"][0]["rejected"] == "write is not directly on this", foreign
        inspect(source, "getSequence", "()I", "expected a public no-argument getter")
    inspect(invalid, "getLength", "()I", "Bad checksum")


def expect_dex_loader(worker, libc, work, library):
    installed = [worker, "--init-so", "--strict-jni", "--apk-install", str(work / "strict/install.json"),
                 "--library", "libinstallprobe.so", "--rom-libc", libc]
    direct = [worker, "--init-so", "--strict-jni", "--app", PACKAGE, "--library", library, "--rom-libc", libc]

    def run(command, source):
        return subprocess.run([*command, "--dex-loader", str(source)], capture_output=True, text=True, timeout=10)

    # Only the second DEX defines OptionalFeature. The first can be opened
    # successfully, but cannot satisfy this request or either native binding.
    primary, secondary = work / "primary.dex", work / "补充 classes2.dex"
    with zipfile.ZipFile(MULTIDEX) as package:
        primary.write_bytes(package.read("classes.dex"))
        secondary.write_bytes(package.read("classes2.dex"))
    for command, loader in ((installed, 2), (direct, 1)):
        failed = run(command, primary)
        assert failed.returncode == 1 and "error=strict-jni" in failed.stderr, failed
        missing, registration = initialization_report(failed.stderr.encode())["jni_requests"]["entries"]
        assert missing["reason"] == "dex-miss" and missing["loader_id"] == loader, failed
        assert registration["reason"] == "null-class" and registration["loader_id"] is None, failed
        for source in (MULTIDEX, secondary):
            result = run(command, source)
            assert result.returncode == 0 and "jni_diagnostics=0 jni_registered=2" in result.stdout, result
            assert initialization_report(result.stderr.encode())["jni_requests"]["total"] == 0, result

    invalid = work / "invalid.dex"
    data = secondary.read_bytes()
    invalid.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    expect_field_flow(worker, secondary, invalid)
    no_classes = work / "assets.zip"
    with zipfile.ZipFile(no_classes, "w") as archive:
        archive.writestr("assets/classes.dex", data)
    for source, reason in ((work / "missing.dex", "cannot open supplemental DEX source"),
                           (work, "expected a regular file"), (invalid, "Bad checksum"),
                           (no_classes, "missing classes.dex")):
        result = run(installed, source)
        assert result.returncode == 1 and reason in result.stderr and not result.stdout, result
        assert "phase=target" not in result.stderr and "reason=dex-miss" not in result.stderr, result

    for command in ([worker, "--exec", "/probe"], installed + ["--installed-art", "unused"],
                    direct + ["--art-worker", sys.executable]):
        result = run(command, MULTIDEX)
        assert result.returncode == 2 and "--dex-loader" in result.stderr, result
    for command, source in ((direct, ""), (direct + ["--dex-loader", str(primary)], secondary)):
        result = run(command, source)
        assert result.returncode == 2 and "phase=runtime" not in result.stderr, result


def expect_multidex(worker, libc, sdk, work, library):
    # The ARM64 callback resolves both IDs, registers both methods, then
    # calls them via JNI and requires the two independent answers 42 and 17.
    with zipfile.ZipFile(MULTIDEX) as fixture:
        secondary = fixture.read("classes2.dex")
    for variant, name, payload, problem in (
            ("complete", "classes2.dex", secondary, None),
            ("gap", "classes3.dex", secondary, "missing classes2.dex"),
            ("checksum", "classes2.dex", secondary[:-1] + bytes([secondary[-1] ^ 1]), "Bad checksum"),
            ("truncated", "classes2.dex", secondary[:90], "aligned standard DEX header"),
            ("crc", "classes2.dex", secondary, "ZIP CRC32 mismatch")):
        apk = work / (variant + ".apk")
        make_apk(apk, library, b"default")
        with zipfile.ZipFile(apk, "a", compression=zipfile.ZIP_DEFLATED) as package:
            package.writestr(name, payload)
        if variant == "crc":
            with zipfile.ZipFile(apk) as package:
                primary = package.read("classes.dex")
            data = apk.read_bytes()
            assert data.count(primary) == 1
            apk.write_bytes(data.replace(primary, primary[:-1] + bytes([primary[-1] ^ 1])))
        output = work / variant
        install_apk(apk, output, str(sdk))
        command = [worker, "--init-so", "--strict-jni", "--apk-install", str(output / "install.json"),
                   "--library", "libinstallprobe.so", "--rom-libc", libc]
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        if problem is None:
            assert result.returncode == 0 and "jni_diagnostics=0 jni_registered=2" in result.stdout, result
            assert "dex_files=2 dex_classes=1 boot_api_classes=0" in result.stdout, result
        else:
            assert result.returncode == 1 and problem in result.stderr, result
            assert "initialized" not in result.stdout and "reason=dex-miss" not in result.stderr, result


def expect_embedded(probe, worker, libc, output, config):
    record = output / "install.json"
    lib = config["native_libraries"][0]
    assert not config["extract_native_libs"] and "host_path" not in lib

    # Use the bytes written by zipfile, independent of the install.json index.
    apk = Path(config["host_apk"])
    raw = apk.read_bytes()
    offsets = []
    with zipfile.ZipFile(apk) as archive:
        for member in (MEMBER, "lib/arm64-v8a/libdev.so"):
            assert archive.getinfo(member).compress_type == zipfile.ZIP_STORED
            payload = archive.read(member)
            assert raw.count(payload) == 1
            offsets.append(raw.index(payload))
            assert offsets[-1] % 4096 == 0
        asset = archive.getinfo("assets/libinstallprobe.so")
        assert asset.compress_type == zipfile.ZIP_DEFLATED
    assert 0 < offsets[0] < offsets[1]
    subprocess.run([probe, str(output), config["source_dir"], *map(str, offsets)], check=True, timeout=10)
    if worker is None:
        return

    def check(name, error=None, before_runtime=False):
        command = [worker, "--init-so", "--apk-install", str(record), "--rom-libc", libc,
                   "--strict-jni", "--library", name]
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        if error is None:
            assert result.returncode == 0 and "jni_on_load=absent" in result.stdout, result
            assert f"path={lib['guest_path']}" in result.stderr, result
        else:
            assert result.returncode == 1 and error in result.stderr and not result.stdout, result
            assert ("phase=runtime" not in result.stderr) == before_runtime, result

    check(lib["name"])
    check(lib["guest_path"])
    check("libabsent.so", "no ARM64 library", True)
    invalid = "invalid embedded library index"
    asset_index = dict(apk_member=asset.filename, guest_path=f"{config['source_dir']}!/{asset.filename}",
                       header_offset=asset.header_offset, size=asset.file_size, crc32=asset.CRC)
    for edits, error in ((asset_index, invalid), ({"guest_path": "/other"}, invalid), ({"size": -1}, invalid),
                         ({"header_offset": 1 << 32}, invalid), ({"crc32": None}, invalid),
                         ({"header_offset": 0xffffffff}, "truncated local header"),
                         ({"size": lib["size"] + 1}, "local header size or CRC mismatch")):
        record.write_text(json.dumps(dict(config, native_libraries=[dict(lib, **edits)])))
        check(lib["name"], error, error == invalid)
    record.write_text(json.dumps(config))
    with apk.open("r+b") as package:
        for offset, error in ((8, "stored ZIP member"), (30, "member name mismatch"),
                              (offsets[0], "payload or CRC mismatch")):
            package.seek(offset)
            byte = package.read(1)
            package.seek(offset)
            package.write(bytes([byte[0] ^ 1]))
            package.flush()
            check(lib["name"], error)
            package.seek(offset)
            package.write(byte)
            package.flush()
    check(lib["name"])


def cache_stage(output, *source, expected=0, library=MEMBER):
    from io import StringIO
    from unittest.mock import patch

    import apk_install as installer

    argv = ["apk_install.py", "stage", "--environment", str(output), *source]
    if library is not None:
        argv.extend(["--library", library])
    with patch.object(sys, "argv", argv), patch.object(sys, "stdout", StringIO()) as response:
        assert installer.main() == expected, response.getvalue()
        return json.loads(response.getvalue())


def expect_package_cache_key(work, output, elf):
    apk = work / "package-identity.apk"
    make_apk(apk, elf, b"default")
    scratch = output / "apps/.prepare-cache"
    scratch.mkdir()
    source = ["--apk", str(apk), "--scratch", str(scratch)]
    policies = output / "root/system/etc/permissions"
    policies.mkdir()
    assert "platform.xml" in cache_stage(output, *source, expected=1)["error"]
    assert list((output / "apps").iterdir()) == [scratch]
    (policies / "platform.xml").write_bytes(b"<permissions/>")
    first = cache_stage(output, *source)
    key = first.pop("package_cache_key")
    assert re.fullmatch("[0-9a-f]{64}", key)
    source = ["--installation-id", first["id"]]
    assert cache_stage(output, *source) == dict(first, reused=True, package_cache_key=key)
    assert cache_stage(output, *source, library=None) == dict(first, target=None, reused=True, package_cache_key=key)
    assert "expected a library" in cache_stage(output, *source, library="", expected=1)["error"]
    assert "package_cache_key" not in (output / "apps" / first["id"] / "install.json").read_text()
    assert "package_cache_key" not in json.dumps(list_installations(output / "apps"))

    state = output / "apps" / first["id"] / "state"
    shadow = state / first["source_dir"][1:]
    shadow.parent.mkdir(parents=True)
    shadow.write_bytes(b"shadow")
    assert "shadows package input" in cache_stage(output, *source, expected=1)["error"]
    shadow.unlink()
    policy = state / "system/etc/permissions"
    policy.parent.mkdir(parents=True)
    policy.symlink_to(policies)
    assert "shadows package input" in cache_stage(output, *source, expected=1)["error"]
    policy.unlink()
    assert cache_stage(output, *source)["package_cache_key"] == key
    inputs = package_cache_inputs(output)
    for field, value in (("uid", first["uid"] + 1), ("id", "a" * 64),
                         ("package", "org.duckdroid.other"), ("source_dir", "/data/app/other/base.apk")):
        assert package_cache_key(inputs, {**first, field: value}) != key
    assert package_cache_key(inputs, dict(first, target={})) == key

    xml = policies / "extra.xml"
    xml.write_bytes(b"<permissions/>")
    extra = package_cache_inputs(output)
    assert extra != inputs
    xml.write_bytes(b"<permissions></permissions>")
    changed = package_cache_inputs(output)
    assert changed != extra
    renamed = xml.rename(policies / "renamed.xml")
    assert package_cache_inputs(output) != changed
    renamed.rename(policies / "ignored.txt")
    assert package_cache_inputs(output) == inputs
    manifest = output / "environment.json"
    original = manifest.read_bytes()
    manifest.write_bytes(original + b"\n")
    assert cache_stage(output, *source)["package_cache_key"] != key
    manifest.write_bytes(original)
    return first["id"]


def expect_permission_cache(work, aapt, elf):
    from unittest.mock import patch

    import android_environment as env

    root, helper = work / "partitions", work / "host-app"
    boot, output = work / "bootclasspath.txt", work / "系统 部署"
    boot.write_text("/system/framework/framework.jar\n")
    for item in env.HELPERS:
        path = helper / item
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"helper")
    flags = Path("etc/aconfig_flags.pb")
    (root / "system" / flags.parent).mkdir(parents=True)
    (root / "system" / flags).write_bytes(b"original")
    system = "/system/build.prop"
    original = "# system defaults\nro.build.version.sdk=35\nro.build.id=probe\ndalvik.vm.heapsize=64m\n"
    (root / system[1:]).write_text(original)
    table = Path("system/framework/duck-permissions.bin")

    def packet(count=1, payload=b"data"):
        return struct.pack(">8sII", b"DDPERM01", count, len(payload)) + payload

    valid = packet()

    def reject(action, *args):
        try:
            action(*args)
        except ValueError as error:
            return str(error)
        raise AssertionError(f"{action.__name__} accepted invalid deployment inputs")

    def inspect(partitions, *_):
        props = env.guest_file(partitions, system)
        return dict(system={"api": 35}, sha256={system: env.digest(props)})

    def deploy(data, destination=output):
        def export(command, **kwargs):
            runtime = Path(command[command.index("--property-file") + 1])
            assert runtime.name == "art-runtime.prop" and runtime.is_file()
            assert runtime.stat().st_mode & 0o222 == 0
            if isinstance(data, subprocess.TimeoutExpired):
                raise data
            if data is None:
                kwargs["stdout"].write(b"export diagnostic")
                return subprocess.CompletedProcess(command, 1)
            write_root = Path(command[command.index("--filesystem-write-root") + 1])
            (write_root / "data/local/tmp" / table.name).write_bytes(data)
            return subprocess.CompletedProcess(command, 0)

        with patch.object(subprocess, "run", export):
            return env.deploy_environment(root, helper, boot, destination, aapt, worker=Path(sys.executable))

    # Isolate the deployment transaction and file checks. Real Parcel contents
    # and Android framework inputs are exercised in the installed ART check.
    with patch.object(env, "inspect_environment", inspect), \
            patch.object(env, "linker_config", lambda _: "[system]\n"):
        assert "export diagnostic" in reject(deploy, None)
        assert "timed out" in reject(deploy, subprocess.TimeoutExpired("worker", 1))
        for data in (b"", b"?" + valid[1:], valid[:8], valid[:-1], valid + b"x",
                     packet(0), packet(65536), packet(payload=b"")):
            assert "platform permission export" in reject(deploy, data)
            assert not output.exists() and not list(work.glob(".duckdroid-system-*"))

        summary = deploy(valid)
        manifest = output / "environment.json"
        cache = output / "host-app" / table
        assert json.loads(manifest.read_text())["format"] == 2
        assert cache.read_bytes() == valid and env.check_environment(output) == (summary, aapt)
        generated = output / "art-runtime.prop"
        assert generated.is_file() and generated.read_text().startswith(original)
        assert summary["art_property_sources"] == [system]
        added = output / "root/vendor/build.prop"
        added.parent.mkdir(exist_ok=True)
        added.write_text("dalvik.vm.heapsize=128m\n")
        reject(env.check_environment, output)
        added.unlink()
        assert env.check_environment(output) == (summary, aapt)
        for partition in ("system", "system_ext", "product", "vendor"):
            path = output / "root" / partition / flags
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"modified")
            reject(env.check_environment, output)
            path.unlink()
            if partition == "system":
                reject(env.check_environment, output)
                path.write_bytes(b"original")
        assert env.check_environment(output) == (summary, aapt)

        installed = expect_package_cache_key(work, output, elf)
        assert not cache.stat().st_mode & 0o222
        cache.chmod(0o644)
        cache.write_bytes(valid[:-1] + b"X")
        reject(env.check_environment, output)
        cache.unlink()
        reject(env.check_environment, output)

        # Both older deployment formats use system/build.prop alone.
        legacy = inspect(output / "root")
        for version in (2, 1):
            hashes = legacy["sha256"].copy()
            if version == 2:
                cache.write_bytes(valid)
                hashes.update(env.inspect_platform_permissions(output / "root", output / "host-app"))
            manifest.write_text(json.dumps(dict(legacy, format=version, aapt=aapt, sha256=hashes)))
            reject(env.check_environment, output)
            generated.unlink()
            assert env.check_environment(output) == (legacy["system"], aapt)
            if version == 2:
                cache.unlink()
                generated.write_text(original)
        assert "package_cache_key" not in cache_stage(output, "--installation-id", installed)
        cache.write_bytes(valid)
        reject(env.check_environment, output)

        optional = ["/system_ext/etc/build.prop", "/system_dlkm/etc/build.prop",
                    "/vendor/default.prop", "/vendor/build.prop", "/vendor_dlkm/etc/build.prop",
                    "/odm_dlkm/etc/build.prop", "/odm/etc/build.prop", "/product/etc/build.prop"]
        for name in reversed(optional):
            path = root / name[1:]
            path.parent.mkdir(parents=True, exist_ok=True)
            heap = "256m" if name == "/product/etc/build.prop" else "128m"
            gc = "ro.dalvik.vm.enable_uffd_gc=true\n" if name == "/vendor/build.prop" else ""
            path.write_text(f"ro.build.id=partition\ndalvik.vm.heapsize={heap}\n{gc}")
        merged = work / "partitioned"
        summary = deploy(valid, merged)
        assert summary["art_property_sources"] == [system, *optional]
        generated = merged / "art-runtime.prop"
        text = generated.read_text()
        assert text.startswith(original)
        values = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
        assert values == {"ro.build.version.sdk": "35", "ro.build.id": "probe",
                          "dalvik.vm.heapsize": "256m", "ro.dalvik.vm.enable_uffd_gc": "true"}

        # A source still matters if its value is overridden or only a comment changed.
        for path in [generated, *(merged / "root" / name[1:] for name in optional)]:
            saved = path.rename(path.with_suffix(".saved"))
            reject(env.check_environment, merged)
            path.symlink_to(saved.name)
            reject(env.check_environment, merged)
            path.unlink()
            path.write_bytes(saved.read_bytes() + b"# changed\n")
            reject(env.check_environment, merged)
            saved.replace(path)
        assert env.check_environment(merged) == (summary, aapt)

        # Android 15 reads legacy default.prop then build.prop only if the
        # canonical location is absent and the partition SDK permits it.
        legacy_root = work / "legacy-props"
        (legacy_root / "system").mkdir(parents=True)
        (legacy_root / "system/build.prop").write_text(original.rstrip())
        for name, limit in (("product", 30), ("odm", 28), ("system_ext", 30)):
            part = legacy_root / name
            part.mkdir()
            default = part / "default.prop"
            version = f"ro.{name}.build.version.sdk"
            default.write_text(f"{version}={limit + 1}\ndalvik.vm.heapsize=96m\n")
            build = part / "build.prop"
            build.write_text(f"{version}={limit}\ndalvik.vm.heapsize=128m\n")
            record = inspect(legacy_root)
            assert env._art_properties(legacy_root, record).endswith(b"\ndalvik.vm.heapsize=128m\n")
            assert record["system"]["art_property_sources"] == [
                system, f"/{name}/default.prop", f"/{name}/build.prop"]
            for bad in (limit + 1, "invalid"):
                build.write_text(f"{version}={bad}\n")
                assert "legacy property layout" in reject(env._art_properties, legacy_root, inspect(legacy_root))
            canonical = part / "etc/build.prop"
            canonical.parent.mkdir()
            canonical.write_text("import /vendor/build.prop\n")
            assert "imports are unsupported" in reject(env._art_properties, legacy_root, inspect(legacy_root))
            canonical.write_text("dalvik.vm.heapsize=256m\n")
            record = inspect(legacy_root)
            assert env._art_properties(legacy_root, record).endswith(b"\ndalvik.vm.heapsize=256m\n")
            assert record["system"]["art_property_sources"] == [system, f"/{name}/etc/build.prop"]
            shutil.rmtree(part)

    (root / table).parent.mkdir(parents=True)
    (root / table).write_bytes(valid)
    assert "ROM conflicts" in reject(env.inspect_environment, root, helper, boot)


def expect_application_stage(work, elf, aapt):
    apps = work / "application installs"
    apps.mkdir()
    apk = work / "application.apk"
    second = work / "libcompanion.so"
    shutil.copyfile(elf, second)
    for native, extract in ((False, True), (True, True), (True, False)):
        make_apk(apk, elf if native else None, b"default" if extract else b"false",
                 stored=not extract, aligned=not extract, extra=[second] if native else [])
        info = stage_target(apk, apps, aapt, None)
        assert not info["reused"] and info["target"] is None
        record = apps / info["id"] / "install.json"
        saved = record.read_bytes()
        config = json.loads(saved)
        assert "target" not in config and config["uid"] == info["uid"]
        names = ["libinstallprobe.so", second.name] if native else []
        assert [item["name"] for item in config["native_libraries"]] == names
        assert bool(config["library_search_paths"]) == (native and extract)
        listed = next(item for item in list_installations(apps)["installations"] if item["id"] == info["id"])
        assert listed["libraries"] == sorted(names) and listed["library_count"] == len(names)
        apk.unlink()
        assert stage_target(None, apps, aapt, None, installation_id=info["id"]) == dict(info, reused=True)
        if native:
            selected = stage_target(None, apps, aapt, second.name, installation_id=info["id"])
            assert selected["target"]["guest_path"] == config["native_libraries"][1]["guest_path"]
        assert record.read_bytes() == saved


def expect_stage_target(work, elf, aapt):
    apps = work / "部署 应用"
    apps.mkdir()
    apk = work / "本地 APK.apk"
    second = work / "libother.so"
    shutil.copyfile(elf, second)
    name = "libinstallprobe.so"

    def reject(target, message, *, installation_id=None, from_apk=True):
        before = set(apps.iterdir())
        try:
            stage_target(apk if from_apk else None, apps, aapt, target, installation_id=installation_id)
        except ValueError as error:
            assert message in str(error), error
        else:
            raise AssertionError("invalid target was accepted")
        assert set(apps.iterdir()) == before

    empty = dict(installations=[], invalid=[], verification="metadata_only", next_after=None)
    assert list_installations(apps) == empty
    absent = "0" * 64
    reject(name, "installation not found", installation_id=absent, from_apk=False)
    reject(name, "exactly one", from_apk=False)
    reject(name, "exactly one", installation_id=absent)
    for wrong_id in ("A" * 64, "../bad", "", "a" * 63):
        reject(name, "invalid installation_id", installation_id=wrong_id, from_apk=False)
    make_apk(apk, elf, b"default", extra=[second])
    for wrong in ("", "../libinstallprobe.so", "assets/../libinstallprobe.so", "assets/lib/other.so",
                  "/assets/libother.so", "assets//libother.so", "assets/other.so", "lib/x86/libinstallprobe.so"):
        reject(wrong, "expected a library")
    reject("assets/libinstallprobe.so", "ARM64 ELF")
    reject("assets/libother.so", "exactly one")
    reject("libmissing.so", "no arm64-v8a library")
    invalid = work / "wrong-abi.so"
    data = bytearray(elf.read_bytes())
    struct.pack_into("<H", data, 18, 62)  # EM_X86_64 under an ARM64 member name.
    invalid.write_bytes(data)
    make_apk(apk, invalid, b"default")
    reject(name, "ARM64 ELF")
    make_apk(apk, elf, b"false")
    reject(name, "must be stored")
    reject(None, "must be stored")
    make_apk(apk, elf, b"default", abi="x86_64")
    reject(None, "no arm64-v8a")

    for extract in (True, False):
        make_apk(apk, elf, b"default" if extract else b"false", stored=not extract, aligned=not extract,
                 extra=[second])
        info = stage_target(apk, apps, aapt, MEMBER)
        assert not info["reused"] and info["id"] == hashlib.sha256(apk.read_bytes()).hexdigest()
        assert not ({"host_apk", "filesystem_roots", "native_libraries"} & info.keys())
        expected = info["native_library_dir"] + "/" + name if extract else info["source_dir"] + "!/" + MEMBER
        assert info["target"] == dict(name=name, apk_member=MEMBER, guest_path=expected)
        output = apps / info["id"]
        record = output / "install.json"
        config = json.loads(record.read_text())
        expect_storage(output, config, 0)
        assert config["uid"] == info["uid"] == (10000 if extract else 10001)
        marker = output / "state" / info["files_dir"][1:] / "marker"
        marker.write_text("kept")
        # Metadata checks are read-only. Migration is permitted only on a
        # validated open and must preserve the original paths and app data.
        for bad in (None, True, "10000", 10000.0, 9999, 20000):
            record.write_text(json.dumps(dict(config, uid=bad)))
            reject(name, "invalid application UID")
            assert list_installations(apps)["invalid"][0]["id"] == info["id"]
        if not extract:
            record.write_text(json.dumps(dict(config, uid=10000)))
            reject(name, "duplicate application UID")
        old = config.copy()
        del old["uid"]
        record.write_text(json.dumps(old))
        entry = next(row for row in list_installations(apps)["installations"] if row["id"] == info["id"])
        assert entry["uid"] is None
        reject("libmissing.so", "no arm64-v8a library")
        fd = os.open(output, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            reject(name, "installation is busy")
        finally:
            os.close(fd)
        assert json.loads(record.read_text()) == old
        migrated = (stage_target(apk, apps, aapt, name) if extract else
                    stage_target(None, apps, aapt, name, installation_id=info["id"]))
        assert migrated == dict(info, reused=True) and json.loads(record.read_text()) == config
        assert marker.read_text() == "kept"
        storage = output / "state/storage"
        external = storage / "emulated/0/Android/data" / PACKAGE
        external_marker = external / "files/marker"
        assert not external_marker.exists()
        external_marker.write_text(info["id"])
        (external / "cache/marker").write_text("cache")
        alias = output / "state/data/user/0"
        legacy = output / "state/data/data"
        resource_cache = output / "state/data/resource-cache"
        assert resource_cache.is_dir() and (resource_cache.stat().st_mode & 0o777) == 0o771
        assert alias.is_symlink() and not legacy.is_symlink()
        assert marker.samefile(legacy / info["package"] / "files/marker")
        alias.unlink()
        alias.symlink_to("../user_de")
        reject(name, "invalid user 0 data alias")
        alias.unlink()
        alias.symlink_to("../data")
        if extract:
            # Legacy installations have no storage tree. Neither entry point
            # may recreate it during validation or rewrite the installation.
            original = record.read_bytes()
            saved = output / "saved-storage"
            storage.rename(saved)
            assert stage_target(apk, apps, aapt, name) == dict(info, reused=True)
            assert not storage.exists()
            assert stage_target(None, apps, aapt, name, installation_id=info["id"]) == dict(info, reused=True)
            assert not storage.exists() and record.read_bytes() == original
            saved.rename(storage)

            middle = storage / "emulated/0/Android"
            middle.rename(saved)
            middle.symlink_to(saved, target_is_directory=True)
            reject(name, "invalid external storage directory")
            middle.unlink()
            saved.rename(middle)

            # A missing sibling must not mask a link or file in the other path.
            files, cache = external / "files", external / "cache"
            files.rename(saved)
            cache.rename(output / "saved-cache")
            cache.symlink_to(saved, target_is_directory=True)
            reject(name, "invalid external storage directory", installation_id=info["id"], from_apk=False)
            cache.unlink()
            cache.write_text("not a directory")
            reject(name, "invalid external storage directory")
            cache.unlink()
            (output / "saved-cache").rename(cache)
            assert stage_target(apk, apps, aapt, name) == dict(info, reused=True)
            assert not files.exists() and record.read_bytes() == original
            saved.rename(files)
        assert stage_target(apk, apps, aapt, name) == dict(info, reused=True)
        other = stage_target(apk, apps, aapt, second.name)
        assert other["reused"] and other["target"]["name"] == second.name
        assert other["source_dir"] == info["source_dir"] and marker.read_text() == "kept"
        reject("libmissing.so", "no arm64-v8a library")
        # Reopen without the source file. Both native library layouts use the same receipt.
        apk.unlink()
        installed = info["id"]
        assert stage_target(None, apps, aapt, MEMBER, installation_id=installed) == dict(info, reused=True)
        assert stage_target(None, apps, aapt, second.name, installation_id=installed) == other
        assert external_marker.read_text() == installed
        assert (external / "cache/marker").read_text() == "cache"
        assert marker.read_text() == "kept"
        reject("libmissing.so", "no arm64-v8a library", installation_id=installed, from_apk=False)
        summary = next(item for item in list_installations(apps)["installations"] if item["id"] == installed)
        assert summary == dict(id=installed, package=PACKAGE, user=0, uid=info["uid"], abi="arm64-v8a",
                               source_dir=info["source_dir"], extract_native_libs=extract,
                               libraries=sorted((name, second.name)), library_count=2, libraries_truncated=False)
        assert str(work) not in json.dumps(summary, ensure_ascii=False)
        # A large list is explicitly partial. Keep the digest cursor usable.
        names = [f"lib{n:04d}_" + "a" * 160 + ".so" for n in range(256)]
        many = [dict(name=lib, apk_member=f"lib/arm64-v8a/{lib}") for lib in names]
        record.write_text(json.dumps(dict(config, native_libraries=many)))
        partial = next(item for item in list_installations(apps)["installations"] if item["id"] == installed)
        assert partial["libraries_truncated"] and partial["library_count"] == len(names)
        count = len(partial["libraries"])
        assert 0 < count < len(names) and partial["libraries"] == names[:count]
        record.write_text(json.dumps(dict(config, host_apk=str(apk))))
        reject(name, "install.json differs", installation_id=installed, from_apk=False)
        record.write_text(json.dumps(config))
        if extract:
            library = Path(config["native_libraries"][0]["host_path"])
            library.write_bytes(b"broken")
            reject(name, "library differs", installation_id=installed, from_apk=False)
            reject(None, "library differs", installation_id=installed, from_apk=False)
            library.unlink()
            library.symlink_to(elf)
            reject(name, "invalid installed library", installation_id=installed, from_apk=False)
        else:
            assert not list((output / "code" / info["native_library_dir"][1:]).iterdir())
            Path(config["host_apk"]).write_bytes(b"broken")
            reject(name, "installed APK differs", installation_id=installed, from_apk=False)
        assert marker.read_text() == "kept"

    # The first two installs have damaged payloads. They remain metadata entries
    # until opening verifies their contents. Bad metadata is isolated per ID.
    before = list_installations(apps)
    assert len(before["installations"]) == 2 and not before["invalid"]
    (apps / ".prepare-ignored").mkdir()
    broken = [f"{i:064x}" for i in range(LIST_PAGE_SIZE)]
    for key in broken[:-1]:
        path = apps / key
        path.mkdir()
        (path / "install.json").write_text("{")
    (apps / broken[-1]).symlink_to(output, target_is_directory=True)
    first = list_installations(apps)
    assert [row["id"] for row in first["invalid"]] == broken and not first["installations"]
    assert first["next_after"] == broken[-1] and str(work) not in json.dumps(first, ensure_ascii=False)
    assert list_installations(apps, first["next_after"]) == before
    assert list_installations(apps, "f" * 64) == empty


def expect_asset_target(work, elf, aapt):
    apps = work / "asset installations"
    apps.mkdir()
    apk = work / "assets.apk"
    companion = work / "libasset.so"
    shutil.copyfile(elf, companion)
    member = "assets/" + companion.name
    payload = elf.read_bytes()

    def reject(target, message):
        before = set(apps.iterdir())
        try:
            stage_target(apk, apps, aapt, target)
        except (ValueError, zipfile.BadZipFile) as error:
            assert message in str(error), error
        else:
            raise AssertionError("invalid asset was accepted")
        assert set(apps.iterdir()) == before

    # A second, non-ELF asset in make_apk must not interfere. A native library
    # with the same basename remains selectable independently by name.
    for native, method in ((True, zipfile.ZIP_DEFLATED), (False, zipfile.ZIP_STORED)):
        make_apk(apk, None, b"default", extra=[companion] if native else [])
        with zipfile.ZipFile(apk, "a") as archive:
            archive.writestr(member, payload, compress_type=method)
            entry = archive.getinfo(member)
        info = stage_target(apk, apps, aapt, member)
        assert not info["reused"]
        assert info["target"] == dict(name=companion.name, apk_member=member,
                                      guest_path=info["source_dir"] + "!/" + member,
                                      size=len(payload), crc32=entry.CRC, header_offset=entry.header_offset,
                                      compressed_size=entry.compress_size, method=method)
        directory = apps / info["id"]
        record = directory / "install.json"
        saved = record.read_bytes()
        config = json.loads(saved)
        libraries = [companion.name] if native else []
        assert [x["name"] for x in config["native_libraries"]] == libraries
        assert member not in saved.decode() and not list((directory / "code").rglob("assets"))
        listed = next(x for x in list_installations(apps)["installations"] if x["id"] == info["id"])
        assert listed["libraries"] == libraries and listed["library_count"] == len(libraries)
        assert stage_target(None, apps, aapt, member, installation_id=info["id"]) == dict(info, reused=True)
        assert stage_target(apk, apps, aapt, member) == dict(info, reused=True)
        relative = ".libs/libprivate.so"
        copied = stage_target(None, apps, aapt, member, installation_id=info["id"], asset_copy=relative)
        private = f"/data/data/{info['package']}/{relative}"
        assert copied["target"] == dict(info["target"], private_copy=private)
        file = directory / "state" / private.lstrip("/")
        assert file.read_bytes() == payload
        assert stage_target(apk, apps, aapt, member, asset_copy=relative) == copied
        for invalid in ("../libx.so", "/libx.so", "nested/dir/libx.so", "dir/x.so"):
            try:
                stage_target(apk, apps, aapt, member, asset_copy=invalid)
            except ValueError as error:
                assert "asset_copy" in str(error), error
            else:
                raise AssertionError(invalid)
        file.write_bytes(b"reserved")
        try:
            stage_target(apk, apps, aapt, member, asset_copy=relative)
        except ValueError as error:
            assert "private copy differs" in str(error), error
        else:
            raise AssertionError("conflicting asset accepted")
        assert file.read_bytes() == b"reserved"
        if native:
            other = stage_target(apk, apps, aapt, companion.name)
            assert other["target"]["apk_member"] == "lib/arm64-v8a/" + companion.name
            assert set(other["target"]) == {"name", "apk_member", "guest_path"}
        else:
            reject(companion.name, "no arm64-v8a library")
            assert not config["library_search_paths"]
        assert record.read_bytes() == saved

    # Reject unsupported ZIP metadata before opening a potentially large stream.
    with zipfile.ZipFile(apk) as archive:
        for field, value, error in (("header_offset", 1 << 32, "ZIP32"),
                                    ("compress_size", 1 << 32, "ZIP32"),
                                    ("file_size", 128 * 1024 * 1024 + 1, "128 MiB"),
                                    ("flag_bits", 1, "unencrypted"),
                                    ("compress_type", zipfile.ZIP_BZIP2, "stored or deflated")):
            entry = zipfile.ZipInfo(member)
            entry.header_offset = 0
            setattr(entry, field, value)
            try:
                check_target(archive, entry, asset=True)
            except ValueError as problem:
                assert error in str(problem), problem
            else:
                raise AssertionError(field)

    with warnings.catch_warnings(), zipfile.ZipFile(apk, "a") as archive:
        warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
        archive.writestr(member, payload)
    reject(member, "exactly one")
    wrong = bytearray(payload)
    struct.pack_into("<H", wrong, 18, 62)
    make_apk(apk, None, b"default")
    with zipfile.ZipFile(apk, "a") as archive:
        archive.writestr(member, wrong)
    reject(member, "ARM64 ELF")

    make_apk(apk, None, b"default")
    with zipfile.ZipFile(apk, "a") as archive:
        archive.writestr(member, payload, compress_type=zipfile.ZIP_DEFLATED)
    damaged = bytearray(apk.read_bytes())
    # Change the central-directory checksum but leave the compressed payload valid.
    directory = damaged.rindex(b"PK\x01\x02")
    assert damaged[directory + 46:].startswith(member.encode())
    damaged[directory + 16] ^= 1
    apk.write_bytes(damaged)
    reject(member, "CRC")


def main(probe, elf, worker=None, libc=None, optional_class=None):
    expect_library_acceptance()
    with tempfile.TemporaryDirectory(prefix="duckdroid-install-test-") as temp:
        work = Path(temp)
        sdk = work / "aapt"
        sdk.write_text(SDK_FIXTURE, encoding="utf-8")
        sdk.chmod(0o755)
        expect_permission_cache(work, str(sdk), elf)
        expect_application_stage(work, elf, str(sdk))
        expect_stage_target(work, elf, str(sdk))
        expect_asset_target(work, elf, str(sdk))
        apk = work / "fixture.apk"
        output = work / "installed"
        make_apk(apk, elf, b"default")
        launcher = Path(__file__).with_name("apk_install.py")
        args = (sys.executable, "-B", str(launcher), "--apk", str(apk), "--output",
                str(output), "--aapt", str(sdk))
        config = json.loads(subprocess.check_output(args, text=True))
        assert config == json.loads((output / "install.json").read_text())
        assert config["package"] == PACKAGE and config["extract_native_libs"]
        assert config["uid"] == 10000
        expect_storage(output, config, 0)
        assert (output / "state" / "data" / "data" / PACKAGE / "files").is_dir()
        assert Path(config["host_apk"]).read_bytes() == apk.read_bytes()
        assert Path(config["native_libraries"][0]["host_path"]).read_bytes() == elf.read_bytes()
        assert len(config["native_libraries"]) == 1 and not (output / "code" / "assets").exists()
        assert subprocess.run(args, capture_output=True).returncode == 1
        subprocess.run([probe, str(output), config["source_dir"]], check=True)
        if worker is not None:
            expect_worker_install(worker, libc, output, optional_class)

            # Exercise strict failure via a real installed member, as required by --case.
            make_apk(apk, Path(optional_class), b"default")
            install_apk(apk, work / "strict", str(sdk))
            expect_strict_report(worker, libc, work / "strict")
            expect_dex_loader(worker, libc, work, optional_class)
            expect_multidex(worker, libc, sdk, work, Path(optional_class))

        # libdev.so has a page-sized BSS in addition to its file-backed segments.
        make_apk(apk, elf, b"false", stored=True, aligned=True, extra=[elf.with_name("libdev.so")])
        embedded = install_apk(apk, work / "embedded", str(sdk), user=10)
        embedded_dir = work / "embedded" / "code" / embedded["native_library_dir"].lstrip("/")
        assert embedded_dir.is_dir() and not list(embedded_dir.iterdir())
        assert embedded["native_libraries"][0]["guest_path"] == f"{embedded['source_dir']}!/{MEMBER}"
        assert not embedded["library_search_paths"]
        expect_embedded(probe, worker, libc, work / "embedded", embedded)
        assert not list(embedded_dir.iterdir())
        if worker is not None:
            # The caller has DT_NEEDED libb.so. Neither member has a host SO path.
            make_apk(apk, elf.with_name("libdlcaller.so"), b"false", stored=True, aligned=True,
                     extra=[elf.with_name("libb.so")])
            pair = install_apk(apk, work / "pair", str(sdk))
            assert len(pair["native_libraries"]) == 2 and not pair["library_search_paths"]
            command = [worker, "--init-so", "--strict-jni", "--apk-install",
                       str(work / "pair" / "install.json"), "--rom-libc", libc, "--library", "libinstallprobe.so"]
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            assert result.returncode == 0 and "initialized base=" in result.stdout, result
            pair["native_libraries"].pop()
            (work / "pair" / "install.json").write_text(json.dumps(pair))
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            assert result.returncode == 1 and "cannot find libb.so" in result.stderr, result
        assert "uid" not in embedded
        expect_storage(work / "embedded", embedded, 10)
        assert not (work / "embedded" / "state" / "data" / "data").exists()

        make_apk(apk, elf, b"false", stored=True)
        expect_rejected(apk, work / "unaligned", str(sdk), "aligned")
        make_apk(apk, elf, b"false")
        expect_rejected(apk, work / "compressed", str(sdk), "stored")
        make_apk(apk, elf, b"true", abi="x86_64")
        expect_rejected(apk, work / "unavailable-abi", str(sdk), "no arm64-v8a")

        make_apk(apk, None, b"true")
        managed = install_apk(apk, work / "managed-only", str(sdk))
        assert managed["uid"] == 10000 and not managed["native_libraries"]
        expect_storage(work / "managed-only", managed, 0)
        assert not (work / "managed-only" / "code" / managed["native_library_dir"].lstrip("/")).exists()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check-libraries"]:
        sys.exit(check_libraries(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "--check-art":
        parser = argparse.ArgumentParser(prog=f"{sys.argv[0]} --check-art")
        parser.add_argument("--signing-cert", type=Path, metavar="DER",
                            help="check single-signer package APIs in bind mode using a verified DER certificate")
        parser.add_argument("--expect-target-sdk", type=int, default=35)
        parser.add_argument("--expect-max-heap-mib", type=int)
        parser.add_argument("--expect-growth-limit-mib", type=int)
        parser.add_argument("command", nargs=argparse.REMAINDER, metavar="WORKER")
        options = parser.parse_args(sys.argv[2:])
        if not 1 <= options.expect_target_sdk <= 0x7fffffff:
            parser.error("expected a positive target SDK in the signed 32-bit range")
        if options.expect_max_heap_mib is not None and options.expect_max_heap_mib <= 0:
            parser.error("expected a positive maximum heap size in MiB")
        if options.expect_growth_limit_mib is not None and (
                options.expect_max_heap_mib is None
                or not 0 < options.expect_growth_limit_mib <= options.expect_max_heap_mib):
            parser.error("expected a positive growth limit at most --expect-max-heap-mib")
        if any(flag not in options.command[:-1] for flag in ("--apk-install", "--installed-art")):
            parser.error("expected WORKER --installed-art BCP --apk-install RECORD ...")
        certificate = None
        if options.signing_cert is not None:
            if "--art-bind-only" not in options.command:
                parser.error("--signing-cert requires --art-bind-only")
            try:
                with options.signing_cert.open("rb") as stream:
                    certificate = stream.read((1 << 20) + 1)
            except OSError as error:
                parser.error(str(error))
            if not 0 < len(certificate) <= 1 << 20:
                parser.error("expected a certificate between 1 and 1048576 bytes")
        check_installed_art(options.command, options.expect_target_sdk,
                            options.expect_max_heap_mib, options.expect_growth_limit_mib, certificate)
    elif sys.argv[1] == "--metadata-exchange":
        metadata_exchange(sys.argv[2])
    else:
        main(sys.argv[1], Path(sys.argv[2]), *sys.argv[3:])
