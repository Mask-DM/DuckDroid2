# SPDX-License-Identifier: GPL-2.0-only
"""Use the APK's opt-in debug ART endpoint from a Linux ARM64 guest worker."""

import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


# One short independent probe on either side of the worker's own session.
_PROBE = (b"class\tjava/lang/Object\ncontext\npackage-context\n"
          b"call\tandroid/os/Process\tmyPid\t()I\nquit\n")


def transport_command(adb, serial, package):
    return [adb, "-s", serial, "shell", "-T", "run-as", package,
            "/system/bin/toybox", "nc", "-U", "files/duck-art.sock"]


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise RuntimeError("ART peer deadline expired")
    return seconds


def _probe(transport, pid, deadline):
    try:
        result = subprocess.run(transport, input=_PROBE, capture_output=True,
                                timeout=min(10, _remaining(deadline)))
    except subprocess.TimeoutExpired:
        raise RuntimeError("ART peer probe timed out") from None
    lines = result.stdout.decode("utf-8").splitlines()
    if result.returncode or len(lines) != 4 or lines[0] != "ok\t":
        raise RuntimeError("No ART peer reply. Check AppArtPeer.start, run-as and toybox nc -U")
    app = re.fullmatch(r"ok\tobject:([1-9a-f][0-9a-f]{8,15}):([^\s:]+)", lines[1])
    base = re.fullmatch(r"ok\tobject:([1-9a-f][0-9a-f]{8,15}):([^\s:]+)", lines[2])
    if not app or not base or app[1] == base[1] or app[1][:-8] != base[1][:-8]:
        raise RuntimeError("Invalid application and base context handles")
    if lines[3] != f"ok\t{pid:x}":
        raise RuntimeError("ART peer PID differs from the foreground Activity")
    return app[2].replace("/", "."), int(app[1][:-8], 16)


def _receipt(stdout, stderr):
    initialized = re.fullmatch(
        rb"initialized base=0x[0-9a-f]+ span=0x[0-9a-f]+ jni_on_load=(0x[0-9a-f]{8}) "
        rb"jni_diagnostics=0 jni_registered=([0-9]+) art_state=open art_starts=1 art_requests=([0-9]+)\n",
        stdout)
    if not initialized or int(initialized[3]) <= 1:
        raise RuntimeError("Expected JNI_OnLoad and ART requests beyond the handshake")
    if not re.search(rb"(?m)^art-worker: shutdown=eof exit_code=0 signal=0 wait_us=[0-9]+$", stderr):
        raise RuntimeError("ART transport did not close cleanly")
    return dict(jni_on_load=initialized[1].decode(), jni_diagnostics=0,
                jni_registered=int(initialized[2]), art_requests=int(initialized[3]))


def _run(command, deadline):
    credentials = {}
    if os.geteuid() == 0:
        import pwd
        user = pwd.getpwnam("nobody")
        credentials.update(user=user.pw_uid, group=user.pw_gid, extra_groups=[])
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True, **credentials) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=_remaining(deadline))
        except (subprocess.TimeoutExpired, RuntimeError, KeyboardInterrupt) as error:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            if isinstance(error, KeyboardInterrupt):
                raise
            raise RuntimeError("ARM64 worker timed out") from None
        if proc.returncode:
            stage = re.findall(rb"(?m)^init-so: phase=([a-z-]+)", stderr)
            name = stage[-1].decode() if stage else "startup"
            raise RuntimeError(f"ARM64 worker failed during {name} (exit {proc.returncode})")
        return _receipt(stdout, stderr)


def initialize(args, worker: Path, report: dict):
    """The APK owns Java state. Only the local worker loads the requested .so."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("--peer-so requires Linux or WSL and a Linux duckemu_worker")
    from .activity import launch
    from apk_install import check_elf_header
    from android_environment import digest

    library = args.peer_so.resolve(strict=True)
    if not worker.is_file() or not os.access(worker, os.X_OK):
        raise RuntimeError("Missing executable duckemu_worker next to duck.py")
    if not library.is_file():
        raise RuntimeError("Expected a local ARM64 shared library")
    with library.open("rb") as stream:
        check_elf_header(stream.read(64), library.stat().st_size, library.name)
    report["library_sha256"] = digest(library)
    adb = args.adb or "adb"
    deadline = time.monotonic() + args.timeout
    report.update(launch(args.apk, serial=args.serial, adb=adb, aapt=args.aapt or "aapt",
                         timeout=args.timeout, require_debuggable=True))
    report["activity_started"] = True
    transport = transport_command(adb, args.serial, report["package"])
    app, generation = _probe(transport, report["pid"], deadline)
    report["application"] = app

    command = [worker, "--init-so", "--strict-jni", "--app", report["package"],
               "--library", library, "--init-timeout-us", str(int(_remaining(deadline) * 1000000)),
               "--art-worker", adb]
    for arg in transport[1:]:
        command.extend(["--art-worker-arg", arg])
    start = time.monotonic()
    report.update(_run(command, deadline))
    report["worker_ms"] = round((time.monotonic() - start) * 1000)
    current, after = _probe(transport, report["pid"], deadline)
    if current != app or after <= generation + 1:
        raise RuntimeError("ART peer changed or no distinct worker session was observed")
    report["peer_verified"] = True
