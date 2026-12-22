#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Initialize an APK library through its declared on-device ART instrumentation."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from zipfile import BadZipFile, ZipFile


RESULT_PREFIX = "INSTRUMENTATION_RESULT: duckdroid_jni="
LIBRARY_NAME = re.compile(r"lib[A-Za-z0-9_.+-]+[.]so")
PACKAGE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
RUNNER_NAME = re.compile(r"[.A-Za-z_$][A-Za-z0-9_.$]*")
PACKAGE_LINE = re.compile(r"(?m)^package: name='([^']+)'")
FINAL_CODE = re.compile(r"(?m)^INSTRUMENTATION_CODE: (-?[0-9]+)$")


def write_result(path, result):
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class InitializationError(RuntimeError):
    pass


class Progress:
    def __init__(self, directory):
        self.path = directory / "progress.json"
        self.started = time.monotonic()
        self.latest = {}
        self.package = None
        with self.path.open("x", encoding="utf-8") as stream:
            json.dump({"stage": "starting"}, stream)

    def report(self, stage, **details):
        if self.package is not None:
            details.setdefault("package", self.package)
        self.latest = dict(stage=stage, updated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                           elapsed_seconds=round(time.monotonic() - self.started, 2), **details)
        line = json.dumps(self.latest, ensure_ascii=False)
        temporary = self.path.with_suffix(".json.tmp")
        temporary.write_text(line + "\n", encoding="utf-8")
        temporary.replace(self.path)
        print(line, flush=True)


def initialization_receipt(reply, package, library):
    if (reply.get("exit_code") != 0 or reply.get("output_truncated") or
            reply.get("instrumentation_code") != -1):
        raise InitializationError("Android instrumentation did not report a complete successful result")
    results = [line[len(RESULT_PREFIX):] for line in reply["output"].splitlines()
               if line.startswith(RESULT_PREFIX)]
    if len(results) != 1:
        raise InitializationError("Android returned no unique duckdroid_jni result")
    value = json.loads(results[0])
    if not isinstance(value, dict) or value.get("package") != package or value.get("library") != library:
        raise InitializationError("Instrumentation result does not identify the selected package and library")
    version = value.get("jni_on_load_version")
    if "jni_on_load_version" not in value or (version is not None and (type(version) is not int or version <= 0)):
        raise InitializationError("Instrumentation must report the JNI_OnLoad version or explicit null")
    if type(value.get("constructor")) is not int or value["constructor"] <= 0:
        raise InitializationError("Instrumentation did not report positive library constructor evidence")
    return value


def local_apk_target(args, run_command):
    with ZipFile(args.host_apk) as apk:
        library = f"lib/arm64-v8a/{args.library}"
        if apk.namelist().count(library) != 1:
            raise InitializationError(f"APK needs one exact entry {library}")
    result = run_command([args.aapt, "dump", "badging", str(args.host_apk)])
    match = PACKAGE_LINE.search(result.stdout)
    if result.returncode or match is None:
        raise InitializationError(f"Unable to identify the APK package: {result.stdout.strip()}")
    package = match[1]
    if not PACKAGE_NAME.fullmatch(package) or (args.package is not None and package != args.package):
        raise InitializationError("The supplied package does not match the APK")
    args.package = package
    write_result(args.output_dir / "apk-inspection.json", {
        "package": package, "native_libraries": [{"abi": "arm64-v8a", "path": library}],
    })


def initialize_over_adb(args, progress):
    deadline = time.monotonic() + args.timeout if args.timeout is not None else None

    def run_command(command):
        limit = args.response_timeout if deadline is None else min(args.response_timeout, deadline - time.monotonic())
        if limit <= 0:
            raise InitializationError("Android initialization timed out")
        return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              encoding="utf-8", errors="replace", timeout=limit, check=False)

    def adb(*command):
        return run_command([str(args.adb), "-s", args.serial, *command])

    def getprop(name):
        result = adb("shell", "getprop", name)
        if result.returncode != 0:
            raise InitializationError(f"Unable to read Android device property {name}: {result.stdout.strip()}")
        return result.stdout.strip()

    if args.host_apk is not None:
        local_apk_target(args, run_command)
    progress.package = args.package
    progress.report("so_selected", library=args.library, runner=args.runner, backend="adb")
    abis = getprop("ro.product.cpu.abilist").split(",")
    if "arm64-v8a" not in abis:
        raise InitializationError(f"The selected Android device does not support arm64-v8a ({','.join(abis)})")
    sdk = getprop("ro.build.version.sdk")
    device = {"serial": args.serial, "sdk": sdk, "abis": abis}
    write_result(args.output_dir / "android-device.json", device)
    progress.report("device_ready", sdk=sdk, backend="adb")
    if args.host_apk is not None:
        progress.report("installing_apk", backend="adb")
        install = adb("install", str(args.host_apk))
        installed = install.returncode == 0 and "Success" in install.stdout.splitlines()
        write_result(args.output_dir / "apk-install-receipt.json", {
            "installed": installed, "exit_code": install.returncode, "output": install.stdout,
        })
        if not installed:
            raise InitializationError(f"Android Package Manager did not confirm installation: {install.stdout.strip()}")
        progress.report("apk_install_completed", installed=True, backend="adb")

    progress.report("running_instrumentation", backend="adb", runner=args.runner)
    result = adb("shell", "am", "instrument", "-w", "-r", "-e", "duckdroid_so", args.library,
                 f"{args.package}/{args.runner}")
    codes = FINAL_CODE.findall(result.stdout)
    failed = any(line.startswith(("INSTRUMENTATION_FAILED:", "INSTRUMENTATION_ABORTED:"))
                 for line in result.stdout.splitlines())
    reply = {
        "exit_code": result.returncode,
        "instrumentation_code": int(codes[0]) if len(codes) == 1 and not failed else None,
        "output": result.stdout,
    }
    write_result(args.output_dir / "instrumentation.json", reply)
    evidence = initialization_receipt(reply, args.package, args.library)
    write_result(args.output_dir / "so-initialization.json", {
        "verified": True,
        "source": "app_instrumentation",
        "runner": args.runner,
        "backend": "adb",
        "android_sdk": sdk,
        "evidence": evidence,
    })
    progress.report("so_initialized", library=args.library, backend="adb", android_sdk=sdk)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--adb", required=True, help="adb executable")
    parser.add_argument("--serial", required=True, help="exact adb device serial")
    parser.add_argument("--aapt", default=os.environ.get("DUCKDROID_AAPT", "aapt"),
                        help="aapt executable for checking a local APK before installing over adb")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--host-apk", type=Path, help="inspect and install this APK before initialization")
    parser.add_argument("--package", help="installed package name, or assert the APK's package")
    parser.add_argument("--runner", required=True, help="declared Android instrumentation class")
    parser.add_argument("--library", required=True, help="target ARM64 lib*.so filename")
    parser.add_argument("--response-timeout", type=float, default=120)
    parser.add_argument("--timeout", type=float, help="optional whole-run wall timeout in seconds")
    args = parser.parse_args()
    if not args.adb.strip() or not args.serial.strip():
        parser.error("--adb and --serial cannot be blank")
    if args.host_apk is None and not args.package:
        parser.error("supply either --host-apk or --package")
    if not LIBRARY_NAME.fullmatch(args.library):
        parser.error("--library must be a lib*.so filename")
    if (args.package and not PACKAGE_NAME.fullmatch(args.package)) or not RUNNER_NAME.fullmatch(args.runner):
        parser.error("invalid Android package or instrumentation class name")
    for duration in (args.response_timeout, args.timeout):
        if duration is not None and (not math.isfinite(duration) or duration <= 0):
            parser.error("timeouts must be positive finite seconds")
    return args


def main():
    args = arguments()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    filenames = ("android-device.json", "apk-inspection.json", "apk-install-receipt.json", "instrumentation.json",
                 "so-initialization.json", "progress.json")
    if any((args.output_dir / name).exists() for name in filenames):
        raise InitializationError("The output directory already contains Android initialization evidence")
    progress = Progress(args.output_dir)
    try:
        initialize_over_adb(args, progress)
    except (InitializationError, OSError, ValueError, BadZipFile, subprocess.TimeoutExpired) as error:
        progress.report("failed", error=str(error), last_observation=progress.latest)
        raise
    progress.report("passed", library=args.library)


if __name__ == "__main__":
    try:
        main()
    except (InitializationError, OSError, ValueError, BadZipFile, subprocess.TimeoutExpired) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
