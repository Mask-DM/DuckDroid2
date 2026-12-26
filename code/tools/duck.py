#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Manage standalone SO cases, run DEX methods, observe APKs or inspect instruction and KTR traces."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib


HERE = Path(__file__).resolve().parent
REQUESTS = (
    b"context\npackage-context\n"
    b"instance-call\tandroid/content/Context\tgetPackageName\t()Ljava/lang/String;\t1\n"
    b"call\tandroid/app/ActivityThread\tcurrentApplication\t()Landroid/app/Application;\nquit\n"
)


def verify_application(replies, package):
    """The first context returned by this fresh worker must be the current Application."""
    lines = replies.splitlines()
    if len(lines) != 4:
        raise RuntimeError("Expected four ART replies")
    first = re.fullmatch(r"EJSPVCBN?(?:TL?)?MAO(ok\tobject:1:([^\s:]+))", lines[0])
    if not first or lines[3] != first[1]:
        raise RuntimeError("Application identity or startup progress mismatch")
    if lines[1] != "ok\tobject:2:android/app/ContextImpl":
        raise RuntimeError("Missing original package ContextImpl")
    if lines[2] != "ok\tstring:" + package.encode("utf-16-be").hex():
        raise RuntimeError("Application.getPackageName() differs from the manifest")
    return first[2].replace("/", ".")


def isolated_command(state):
    """Require a private network namespace. Never run an APK as host root."""
    command = ["unshare", "-n", "--"]
    if os.geteuid() == 0:
        import pwd
        user = pwd.getpwnam("nobody")
        for path in (state, *state.rglob("*")):
            os.chown(path, user.pw_uid, user.pw_gid, follow_symlinks=False)
        # setpriv execs in place to keep the worker in our timeout process group.
        command.extend(["setpriv", f"--reuid={user.pw_uid}", f"--regid={user.pw_gid}",
                        "--clear-groups", "--no-new-privs", "--"])
    else:
        command = ["unshare", "--map-current-user", "--net", "--"]
    return command + ["env", "-i", "PATH=/usr/bin:/bin:/usr/sbin", "LANG=C.UTF-8"]


def run_worker(command, cwd, logs, timeout, *, monitor_fd=None):
    descriptors = ()
    if monitor_fd is not None:
        descriptors = (monitor_fd,)
        command = [*command, "--art-monitor-fd", str(monitor_fd)]
    with (logs / "replies.txt").open("xb") as replies, (logs / "worker.log").open("xb") as log:
        with subprocess.Popen(command, cwd=cwd, start_new_session=True, pass_fds=descriptors,
                              stdin=subprocess.PIPE, stdout=replies, stderr=log) as child:
            try:
                child.communicate(REQUESTS, timeout=timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
                if isinstance(error, KeyboardInterrupt):
                    raise
                raise RuntimeError("ART worker timed out") from None
            return child.returncode


def read_result(logs, report, expect):
    finished = False
    found = False
    reason = None
    termination = None
    with (logs / "worker.log").open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            line = line.rstrip("\r\n")
            finished |= line == "DUCK_ART_APPLICATION_ONCREATE_OK"
            found |= line == expect
            if line.startswith(("Exception in thread ", "Caused by: ", "worker:",
                                "unshare:", "setpriv:", "env:", "exec:")):
                reason = line[:400]
            if re.fullmatch(r"exec: guest terminated by signal [0-9]+", line):
                termination = line
    if expect is not None:
        report["expected_line_observed"] = found
    with (logs / "replies.txt").open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise RuntimeError("Oversized ART replies")
    replies = raw.decode("utf-8")
    report["progress"] = re.match("[A-Z]*", replies)[0][:32]
    if report["worker_exit"] or not finished:
        raise RuntimeError(termination or reason or "Missing Application.onCreate completion")
    app = verify_application(replies, report["package"])
    report.update(application=app, application_verified=True)
    if expect is not None and not found:
        raise RuntimeError("Expected output line was not observed")


def run_art(args, report):
    dex_session = args.action == "dex"
    if not dex_session:
        report.update(backend="duckdroid-art", activity_started=False, application_verified=False)
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Use Linux or WSL for the ARM64 ART backend")
    sys.path.insert(0, str(HERE / "mcp"))
    from android_environment import ART_PROPERTIES, check_environment, digest
    from apk_install import install_apk

    env = args.android_env.resolve(strict=True)
    platform, aapt = check_environment(env)
    if dex_session:
        report.update(backend="arm64-art", api=platform["api"], abi=platform["abi"])
    apk = (args.input if dex_session else args.apk).resolve(strict=True)
    report["sha256"] = digest(apk)
    with tempfile.TemporaryDirectory(prefix="duck-apk-") as temp:
        root = Path(temp).resolve()
        root.chmod(0o711)
        if not dex_session:
            logs = root / "logs" if args.log_dir is None else args.log_dir.resolve()
            logs.mkdir(mode=0o700, parents=True, exist_ok=False)
            if args.log_dir is not None:
                report["logs"] = str(logs)
        install = root / "install"
        config = install_apk(apk, install, aapt, digest=report["sha256"])
        report["package"] = config["package"]
        worker = root / "duckemu_worker"
        shutil.copyfile(HERE / worker.name, worker)
        worker.chmod(0o555)
        # Keep the validated deployment intact. Only this run sees the selected helper.
        overlay = root / "overlay"
        jar = Path("system/framework/duck-host.jar")
        helper = args.helper_jar or HERE / "host-app" / jar
        if args.helper_jar is None and not helper.exists():
            helper = env / "host-app" / jar
        (overlay / jar.parent).mkdir(parents=True)
        shutil.copyfile(helper, overlay / jar)
        report["helper_sha256"] = digest(overlay / jar)
        props = overlay / "system/build.prop"
        shutil.copyfile(env / "root/system/build.prop", props)
        if (env / ART_PROPERTIES).is_file():
            props = root / ART_PROPERTIES
            shutil.copyfile(env / ART_PROPERTIES, props)
            props.chmod(0o444)
        # Account for restrictive umasks without touching the shared environment.
        for tree in (overlay, install / "code"):
            tree.chmod(0o755)
            for path in tree.rglob("*"):
                if path.is_dir():
                    path.chmod(0o755)
        (overlay / jar).chmod(0o444)
        (overlay / "system/build.prop").chmod(0o444)
        (install / "install.json").chmod(0o444)
        install.chmod(0o711)
        command = isolated_command(install / "state") + [worker]
        if dex_session and args.init_field:
            from apk_install import installed_files
            from art import dex
            _, _, base = installed_files(install)
            dex.prepare_field(args, report, command, base)
        command += [
            "--installed-art", env / "bootclasspath.txt",
            "--apk-install", install / "install.json",
            "--filesystem-root", overlay, "--filesystem-root", env / "host-app",
            "--filesystem-root", env / "root", "--linker-config", env / "ld.config.txt",
            "--property-file", props, "--low-memory", "--mmap-immutable-roots",
            "--init-timeout-us", str(args.timeout * 1000000),
        ]
        if dex_session:
            from art import dex
            command.extend(["--art-dex-application", args.application] if args.application else ["--art-bind-only"])
            dex.run_bound(args, report, root, command, config)
            return
        command.append("--art-startup-timing")
        if args.diagnose_exit:
            from art import exit_diagnostics
            with exit_diagnostics.timeline(logs) as fd:
                try:
                    report["worker_exit"] = run_worker(command, root, logs, args.timeout, monitor_fd=fd)
                finally:
                    report["exit_diagnostics"] = exit_diagnostics.summarize(logs)
        else:
            report["worker_exit"] = run_worker(command, root, logs, args.timeout)
        read_result(logs, report, args.expect_line)
        if args.diagnose_exit and report["exit_diagnostics"]["state"] != "recorded":
            raise RuntimeError("Incomplete ART exit diagnostics")


def execute(args, report):
    if args.action == "case":
        from case_workspace import execute as execute_case
        mask = os.umask(0o077)
        try:
            execute_case(args, report, HERE, isolated_command)
        finally:
            os.umask(mask)
    elif args.action == "trace":
        import insn_report
        report["operation"] = args.operation
        if args.operation == "summary":
            report.update(insn_report.summary(args.directory))
        else:
            report.update(insn_report.compare(args.left, args.right, writes=args.writes,
                                              registers=args.register, show_values=args.show_values,
                                              by_thread=args.by_thread))
    elif args.action == "compare":
        from adb import compare
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        report["observation_dir"] = str(args.out)
        if args.jni_parity:
            compare.parity(args.baseline, args.observed, report)
        else:
            compare.compare(args.baseline, args.observed, report, method=args.expect_method, delta=args.expect_delta)
    elif args.action == "dex" and args.bind:
        run_art(args, report)
    elif args.action == "dex":
        from art import dex
        dex.run(args, report, HERE, isolated_command)
    elif args.action == "emulator":
        from adb import emulator
        emulator.execute(args, report)
    elif args.action == "apk":
        if args.observe is not None:
            from adb.observe import Observation
            args.observe.mkdir(mode=0o700, parents=True, exist_ok=False)
            report["observation_dir"] = str(args.observe)
            Observation(args, report).run()
        elif args.serial is None:
            run_art(args, report)
        elif args.peer_so is not None:
            from adb.art_peer import initialize
            sys.path.insert(0, str(HERE / "mcp"))
            report.update(backend="android-art-peer", peer_verified=False)
            initialize(args, HERE / "duckemu_worker", report)
        else:
            from adb.activity import launch
            report["backend"] = "android-activity"
            report.update(launch(args.apk, serial=args.serial, adb=args.adb or "adb",
                                 aapt=args.aapt or "aapt", timeout=args.timeout))
            report["activity_started"] = True
    else:
        from trace_viewer import cortex
        options = dict(cli=args.cli, timeout=args.timeout)
        report.update(cortex.summary(args.input, **options) if args.action == "stats"
                      else cortex.compare(args.input, args.other, **options))


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    from adb import compare, emulator, observe
    from art import dex
    import case_workspace
    case_workspace.add_parser(sub)
    dex.add_parser(sub)
    compare.add_parser(sub)
    emulator.add_parser(sub)
    apk = sub.add_parser("apk", help="Start an Application or launch an Activity on Android")
    apk.add_argument("apk", type=Path)
    backend = apk.add_mutually_exclusive_group(required=True)
    backend.add_argument("--android-env", type=Path, help="Deployed Android 15 root (Linux)")
    backend.add_argument("--serial", help="Explicit Android serial (installs if absent)")
    apk.add_argument("--adb", help="Path to adb for --serial")
    apk.add_argument("--aapt", help="Path to aapt for --serial")
    apk.add_argument("--peer-so", type=Path, help="Initialize a local ARM64 SO with a debug APK's ART")
    apk.add_argument("--diagnose-exit", action="store_true",
                     help="Record framework events in --log-dir and summarize guest termination")
    apk.add_argument("--helper-jar", type=Path, help="ART helper override")
    apk.add_argument("--expect-line", help="Require an exact ART worker line or observed Android System.out line")
    apk.add_argument("--log-dir", type=Path, help="New directory for ART log and replies")
    apk.add_argument("--timeout", type=int, default=300, help="Worker or Android timeout in seconds")
    observe.add_options(apk)
    trace = sub.add_parser("trace", help="Inspect offline ARM64 instruction logs")
    commands = trace.add_subparsers(dest="operation", required=True)
    summary = commands.add_parser("summary", help="Count instructions, branches and the ten hottest offsets")
    summary.add_argument("directory", type=Path, help="Directory containing exactly one of code.log or code.log.gz")
    diff = commands.add_parser("diff", help="Compare relative offsets in recorded order")
    diff.add_argument("left", type=Path, help="First directory containing exactly one of code.log or code.log.gz")
    diff.add_argument("right", type=Path, help="Second directory containing exactly one of code.log or code.log.gz")
    diff.add_argument("--by-thread", action="store_true",
                      help="Match numeric TIDs and compare within each thread, using threads.tsv[.gz]")
    values = diff.add_mutually_exclusive_group()
    values.add_argument("--writes", action="store_true", help="Also compare all recorded register writes")
    values.add_argument("--register", action="append", default=[], metavar="NAME",
                        help="Also compare writes to X0-X28, W0-W30, FP, LR or SP (repeatable)")
    diff.add_argument("--show-values", action="store_true",
                      help="Show first changed writes in hex and check BL/BLR link values against PC+4 "
                           "(requires --register)")
    for name, description in (("stats", "Summarize a KTR"), ("diff", "Compare two KTRs")):
        trace = sub.add_parser(name, help=description)
        trace.add_argument("input", type=Path)
        if name == "diff":
            trace.add_argument("other", type=Path)
        trace.add_argument("--cli", required=True, help="Path to Cortex CLI")
        trace.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args(argv)
    if args.action == "case":
        return args
    if args.action == "trace":
        if args.operation == "diff":
            from insn_report import selected_registers
            try:
                selected_registers(args.writes, args.register, args.show_values)
            except ValueError as error:
                parser.error(str(error))
        return args
    if args.action == "compare":
        compare.validate(args, parser)
        return args
    if args.action == "dex" and args.timeout is None:
        args.timeout = 300 if args.bind else 120
    if not 1 <= args.timeout <= 3600:
        parser.error("--timeout must be between 1 and 3600 seconds")
    if args.action == "dex":
        dex.validate(args, parser)
    if args.action == "apk":
        observe.validate(args, parser)
        if args.diagnose_exit and (args.android_env is None or args.log_dir is None):
            parser.error("--diagnose-exit requires --android-env and --log-dir")
        if args.peer_so is not None and args.serial is None:
            parser.error("--peer-so requires --serial")
        if args.android_env is not None and (args.adb is not None or args.aapt is not None):
            parser.error("--adb and --aapt require --serial")
        if args.serial is not None:
            if args.log_dir is not None or args.helper_jar is not None:
                parser.error("--log-dir and --helper-jar require --android-env")
            if args.expect_line is not None and args.observe is None:
                parser.error("--expect-line requires --android-env or --observe")
        if args.expect_line is not None and (not args.expect_line or "\n" in args.expect_line
                                            or "\r" in args.expect_line):
            parser.error("--expect-line requires one nonempty line")
    return args


def main(argv=None):
    args = arguments(argv)
    start = time.monotonic()
    report = dict(ok=False, action=args.action)
    try:
        execute(args, report)
        report["ok"] = True
    except (OSError, ValueError, RuntimeError, KeyError, ImportError,
            zipfile.BadZipFile, zlib.error, struct.error) as error:
        report.update(ok=False, error=str(error)[:512])
    report["total_ms"] = round((time.monotonic() - start) * 1000)
    if "observation_dir" in report:
        try:
            from adb.compare import save
            save(Path(report["observation_dir"]), report)
        except (OSError, ImportError, ValueError) as error:
            report.update(ok=False, error=f"Could not write observation report: {error}")
        if isinstance(report.get("methods"), list):
            report.pop("methods")
        elif "methods" in report:
            report["methods"].pop("events", None)
        report.pop("library_events", None)
    print(json.dumps(report, ensure_ascii=args.action != "case"))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main())
