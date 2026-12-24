# SPDX-License-Identifier: GPL-2.0-only
"""Launch a local APK through Android's launcher intent. This does not verify JNI."""

import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import time


_PACKAGE = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+")
_CLASS = re.compile(r"\.?[a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z_$][a-zA-Z0-9_$]*)*")
# Android 15 dumps the single top ActivityRecord. Filter on the device so Intent
# extras, app directories and unrelated configuration never enter the result.
_TOP = ("dumpsys activity top-resumed | grep -E "
        "'^(ACTIVITY MANAGER TOP-RESUMED|packageName=|launchedFromUid=|app=|mActivityComponent=|state=)'")


def _class_name(package, name):
    if not _CLASS.fullmatch(name):
        raise RuntimeError("Invalid Activity class name")
    if name.startswith("."):
        return package + name
    return name if "." in name else package + "." + name


def _foreground(snapshot, package, user):
    # Bind pid to this Activity rather than assuming it runs in the main process.
    component = re.search(r"(?m)^mActivityComponent=([^/\s]+)/(\S+)", snapshot)
    process = re.search(r"(?m)^app=ProcessRecord\{\S+ ([1-9][0-9]*):", snapshot)
    if (not snapshot.startswith("ACTIVITY MANAGER TOP-RESUMED")
            or not re.search(rf"(?m)^packageName={re.escape(package)}\s", snapshot)
            or not re.search(rf"(?m)^launchedFromUid=.* userId={user}\b", snapshot)
            or not re.search(r"(?m)^state=RESUMED\b", snapshot)
            or not component or component[1] != package or not process):
        return None
    return _class_name(package, component[2]), int(process[1])


def launch(apk: Path, *, serial: str, adb: str, aapt: str, timeout: int,
           require_debuggable: bool = False, observation=None) -> dict:
    """Install without replacement or reuse an identical base APK for the current user.

    timeout covers the whole operation in seconds. elapsed_ms starts at am start
    and ends at the first verified foreground snapshot, including ADB overhead.
    """
    if not isinstance(serial, str) or not re.fullmatch(r"(?!-)[^\s\x00]+", serial):
        raise RuntimeError("An explicit device serial is required")
    if type(timeout) is not int or timeout <= 0:
        raise RuntimeError("Activity timeout must be a positive number of seconds")
    if not adb or not aapt:
        raise RuntimeError("Both adb and aapt are required")
    deadline = time.monotonic() + timeout

    def run(stage, *command, cwd=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(f"{stage} timed out")
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    encoding="utf-8", errors="replace", timeout=remaining, cwd=cwd)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{stage} timed out") from None
        except (OSError, ValueError):
            raise RuntimeError(f"Unable to execute {stage}") from None
        # Never include a command line, device serial, or raw service output in errors.
        if result.returncode:
            code = re.search(r"\bINSTALL_(?:FAILED|PARSE_FAILED)_[A-Z0-9_]+\b",
                             result.stdout + "\n" + result.stderr)
            detail = f" ({code[0]})" if code else ""
            raise RuntimeError(f"{stage} failed{detail}")
        return result.stdout.strip()

    def run_apk(stage, tool, *args):
        windows = os.name == "nt" or tool.lower().endswith(".exe")
        if windows and not str(apk).isascii():
            # Classic Windows aapt can reject Unicode paths even under WSL.
            # Use a relative ASCII argument without modifying the source directory.
            if os.path.dirname(tool):
                tool = os.path.abspath(tool)
            if apk.name.isascii() and not apk.name.startswith("-"):
                return run(stage, tool, *args, apk.name, cwd=apk.parent)
            with tempfile.TemporaryDirectory(prefix="duck-apk-path-") as temp:
                shutil.copyfile(apk, Path(temp) / "base.apk")
                return run(stage, tool, *args, "base.apk", cwd=temp)
        name = str(apk)
        if os.name != "nt" and windows:
            name = run("Windows path conversion", "wslpath", "-w", name)
        return run(stage, tool, *args, name)

    def shell(stage, *args):
        return run(stage, adb, "-s", serial, "shell", *args)

    try:
        apk = apk.resolve(strict=True)
        digest = hashlib.sha256()
        with apk.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except (OSError, ValueError):
        raise RuntimeError("Cannot read the local APK") from None

    badging = run_apk("aapt dump badging", aapt, "dump", "badging")
    if require_debuggable and "application-debuggable" not in badging.splitlines():
        raise RuntimeError("ART peer requires a debuggable APK")
    packages = re.findall(r"(?m)^package: name='([^']+)'", badging)
    launchers = re.findall(r"(?m)^launchable-activity: name='([^']+)'", badging)
    if len(packages) != 1 or not _PACKAGE.fullmatch(packages[0]) or len(launchers) != 1:
        raise RuntimeError("APK must declare one identifiable package and launcher Activity")
    package = packages[0]
    launcher = _class_name(package, launchers[0])
    if observation:
        observation.check_apk(package, launcher, badging)
    user = shell("Android user query", "am", "get-current-user")
    if not re.fullmatch(r"[0-9]+", user):
        raise RuntimeError("Cannot determine the current Android user")

    if require_debuggable and user != "0":
        raise RuntimeError("ART peer requires Android user 0")

    # Include retained packages. Even on a race, -R disables Package Manager's
    # default replacement behavior. Do not retry an install failure as an update.
    listing = shell("Package query", "pm", "list", "packages", "-u", "--user", user, package)
    if any(not line.startswith("package:") for line in listing.splitlines()):
        raise RuntimeError("Unrecognized package list")
    installation = "reused"
    if "package:" + package not in listing.splitlines():
        receipt = run_apk("APK installation", adb, "-s", serial, "install", "-R", "--user", user)
        if "Success" not in receipt.splitlines():
            raise RuntimeError("Package Manager did not confirm installation")
        installation = "installed"

    paths = shell("Installed APK lookup", "pm", "path", "--user", user, package)
    bases = re.findall(r"(?m)^package:(/\S+/base\.apk)$", paths)
    if len(bases) != 1:
        raise RuntimeError("Cannot identify a unique installed base.apk")
    remote = shell("Installed APK hash", "sha256sum", shlex.quote(bases[0]))
    if remote.split() != [digest.hexdigest(), bases[0]]:
        raise RuntimeError("Installed base.apk SHA-256 differs or cannot be verified")

    if observation:
        observation.report.update(package=package, installation=installation, sha256=digest.hexdigest())
    flags = observation.before_start(shell, package, user, bases[0]) if observation else []
    started = time.monotonic()
    result = shell("Activity launch", "am", "start", "-W", *flags, "--user", user,
                   "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
                   "-n", shlex.quote(package + "/" + launcher))
    if re.findall(r"(?m)^Status:[ \t]*(\S+)", result) != ["ok"]:
        raise RuntimeError("am start -W did not report a successful launch")
    for attempt in range(3):
        if attempt:
            time.sleep(min(0.15, max(0, deadline - time.monotonic())))
        snapshot = shell("Foreground Activity query", _TOP)
        foreground = _foreground(snapshot, package, user)
        if foreground:
            activity, pid = foreground
            if observation:
                state = re.search(r"(?m)^LaunchState:\s*(\w+)", result)
                observation.report["launch_state"] = state[1] if state else "unknown"
            return dict(package=package, launcher=launcher, activity=activity, pid=pid,
                        elapsed_ms=round((time.monotonic() - started) * 1000),
                        installation=installation, sha256=digest.hexdigest())
    for controller in ("com.android.permissioncontroller", "com.google.android.permissioncontroller"):
        top = _foreground(snapshot, controller, user)
        if top and top[0].endswith(".GrantPermissionsActivity"):
            raise RuntimeError("Android permission dialog is in front. App foreground unverified")
    raise RuntimeError("Cannot verify a resumed Activity and PID for the selected package and user")
