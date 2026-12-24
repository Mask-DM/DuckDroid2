# SPDX-License-Identifier: GPL-2.0-only
"""Manage one explicitly named local Android Virtual Device through its console."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import time


DEFAULT_API = 35


def add_api_option(parser):
    def api(text):
        if not re.fullmatch(r"[1-9][0-9]{0,2}", text):
            raise argparse.ArgumentTypeError("Expected a positive Android API level")
        return int(text)

    parser.add_argument("--require-api", type=api, metavar="LEVEL",
                        help=f"Require Android API level before start or observation (default {DEFAULT_API})")


def read_platform(run, required=None):
    """Read the running image, not the APK target SDK or the hardware profile."""
    def prop(key):
        return run("shell", "getprop", key)

    sdk = prop("ro.build.version.sdk")
    if not re.fullmatch(r"[1-9][0-9]{0,2}", sdk):
        raise RuntimeError("Cannot verify running Android API level")
    if required is not None and int(sdk) != required:
        raise RuntimeError(f"Expected Android API {required}, running API {sdk}")
    release = prop("ro.build.version.release")
    page = run("shell", "getconf", "PAGE_SIZE")
    patch = prop("ro.build.version.security_patch")
    kernel = run("shell", "uname", "-r")
    abis = prop("ro.product.cpu.abilist")
    bridge = prop("ro.dalvik.vm.native.bridge")
    image = prop("ro.build.fingerprint")
    if (not release or not re.fullmatch(r"[1-9][0-9]{2,5}", page) or int(page) & (int(page) - 1)
            or not kernel or not abis or not image):
        raise RuntimeError("Cannot verify emulator system image or page size")
    return dict(api=int(sdk), release=release, page_size=int(page), security_patch=patch,
                kernel=kernel, abis=abis.split(","), native_bridge=bridge, fingerprint=image)


def _serial(value):
    if (not re.fullmatch(r"emulator-[0-9]{4}", value)
            or int(value[-4:]) not in range(5554, 5683, 2)):
        raise argparse.ArgumentTypeError("Expected emulator-PORT, even port 5554..5682")
    return value


def _avd(value):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", value):
        raise argparse.ArgumentTypeError("Expected an AVD name")
    return value


def add_parser(sub):
    emulator = sub.add_parser("emulator", help="Manage a named local AVD")
    commands = emulator.add_subparsers(dest="operation", required=True)
    for operation in ("start", "status", "stop"):
        parser = commands.add_parser(operation)
        parser.add_argument("--serial", required=True, type=_serial)
        parser.add_argument("--avd", required=True, type=_avd)
        parser.add_argument("--adb", help="Path to adb")
        parser.add_argument("--timeout", type=int, default=120, help="Total timeout in seconds")
        if operation == "start":
            add_api_option(parser)
            parser.add_argument("--avd-home", type=Path, help="Directory containing AVD .ini files")
            parser.add_argument("--emulator", help="Path to Android emulator")
            parser.add_argument("--headless", action="store_true", help="Disable the emulator window")


def _tool(override, directory, name):
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if override or not sdk:
        return override or name
    return str(Path(sdk) / directory / (name + (".exe" if os.name == "nt" else "")))


def _start(args):
    env = os.environ.copy()
    directory = args.avd_home or env.get("ANDROID_AVD_HOME")
    if directory:
        home = Path(directory).resolve(strict=True)
        descriptor = home / (args.avd + ".ini")
        if not descriptor.is_file():
            raise RuntimeError("AVD configuration missing from selected AVD directory")
        target = re.search(r"(?m)^target[ \t]*=[ \t]*android-([0-9]+)\b", descriptor.read_text("utf-8-sig"))
        required = args.require_api or DEFAULT_API
        if target and int(target[1]) != required:
            raise RuntimeError(f"Expected Android API {required}, selected AVD targets API {target[1]}")
        env["ANDROID_AVD_HOME"] = str(home)
    command = [_tool(args.emulator, "emulator", "emulator"), "-avd", args.avd,
               "-port", args.serial[-4:], "-read-only", "-no-snapshot", "-no-audio",
               "-no-boot-anim", "-no-sim", "-gpu", "swiftshader", "-cores", "3",
               "-memory", "2560", "-camera-front", "none", "-camera-back", "none"]
    if args.headless:
        command.append("-no-window")
    flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    return subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, creationflags=flags, start_new_session=os.name != "nt")


def execute(args, report):
    """Never substitute a default device. The AVD name must match before shell or stop."""
    deadline = time.monotonic() + args.timeout
    adb = _tool(args.adb, "platform-tools", "adb")
    report.update(operation=args.operation, avd=args.avd, serial=args.serial)

    def run(*parts):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(f"Emulator {args.operation} timed out")
        try:
            result = subprocess.run([adb, "-s", args.serial, *parts], stdin=subprocess.DEVNULL,
                                    capture_output=True, encoding="utf-8", errors="replace",
                                    timeout=remaining)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Emulator {args.operation} timed out") from None
        if result.returncode:
            # Only a missing transport means stopped. A broken adb must not permit a start.
            if parts == ("get-state",):
                if f"device '{args.serial}' not found" in result.stderr:
                    return "absent"
                if "device offline" in result.stderr:
                    return "offline"
            raise RuntimeError(f"ADB {parts[0]} failed for selected emulator")
        return result.stdout.strip()

    def check_name():
        lines = run("emu", "avd", "name").split()
        if lines != [args.avd, "OK"]:
            raise RuntimeError("AVD name mismatch or invalid console reply")

    def inspect():
        check_name()
        if run("shell", "getprop", "sys.boot_completed") != "1":
            return False
        mode = run("shell", "cmd", "connectivity", "airplane-mode")
        wifi = run("shell", "settings", "get", "global", "wifi_on")
        if mode not in ("enabled", "disabled") or wifi not in ("0", "1", "2", "3"):
            raise RuntimeError("Cannot verify emulator network settings")
        required = (args.require_api or DEFAULT_API) if args.operation == "start" else None
        platform = read_platform(run, required)
        report.update(running=True, boot_completed=True, airplane_mode=mode, wifi_on=int(wifi),
                      offline=mode == "enabled" and wifi == "0", platform=platform,
                      abis=platform["abis"], native_bridge=platform["native_bridge"],
                      fingerprint=platform["fingerprint"])
        return True

    state = run("get-state")
    if args.operation == "stop":
        if state == "absent":
            raise RuntimeError("Selected emulator is not running")
        check_name()
        if not run("emu", "kill").startswith("OK"):
            raise RuntimeError("Emulator console did not acknowledge shutdown")
        while run("get-state") != "absent":
            time.sleep(0.3)
        report.update(running=False)
        return
    if args.operation == "start":
        if state != "absent":
            raise RuntimeError("Selected emulator port already in use")
        child = _start(args)
        report.update(read_only=True, headless=args.headless)
        try:
            while True:
                if child.poll() is not None:
                    raise RuntimeError(f"Emulator exited before boot (exit {child.returncode})")
                if run("get-state") == "device" and inspect():
                    return
                time.sleep(0.5)
        except BaseException:
            if child.poll() is None:
                child.terminate()
            raise
    elif state == "absent":
        report.update(running=False)
        return
    elif not inspect():
        raise RuntimeError("Selected AVD has not completed boot")
