# SPDX-License-Identifier: GPL-2.0-only
"""Observe a single Android launch without clearing logs or forwarding JNI."""

from pathlib import Path
import hashlib
import re
import secrets
import subprocess
import sys
import time

from . import activity, emulator, jni_flow, method_trace

_LIBRARY = r"lib[A-Za-z0-9_+.-]+\.so"
_CLASS = r"[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*"
_LOG = re.compile(r"^\s*(\d+)\.(\d{6})\s+(\d+)\s+(\d+)\s+[VDIWEF]\s+"
                  r"(nativeloader|System\.out)\s*: (.*)$")
_LOAD = re.compile(r"Load (\S+) using .+?: (ok|dlopen failed: .*|failed.*)$")
_MAX_TRACE = 32 * 1024 * 1024


def add_options(apk):
    group = apk.add_argument_group("Android observation")
    group.add_argument("--device-fixture", action="store_true",
                       help="Run only the debug --jni-flow fixture on a native Android 15 ARM64 device")
    emulator.add_api_option(group)
    group.add_argument("--observe", type=Path, metavar="DIR",
                       help="New directory for the JSON and offline HTML reports")
    group.add_argument("--compare-idle", action="store_true",
                       help="Record an idle window then an equal interaction window in the same process")
    group.add_argument("--expect-delta", type=int, help="With --compare-idle, require this signed change")
    group.add_argument("--cold", action="store_true",
                       help="Force-stop this verified APK before opening it (loses unsaved state)")
    trace = group.add_mutually_exclusive_group()
    trace.add_argument("--record-seconds", type=int, metavar="N",
                       help="Record ART interaction for N seconds once foregrounded")
    trace.add_argument("--methods", action="store_true",
                       help="Ask ART to profile a cold launch until idle; saves startup.trace")
    trace.add_argument("--jni-flow", nargs="+", type=int, metavar="DELTA",
                       help="Verify 1..6 signed int32 changes in the debug ARM64 JNI fixture at cold launch")
    group.add_argument("--class-prefix", help="Java namespace for the ART timeline (default: APK id)")
    group.add_argument("--expect-method", metavar="CLASS.METHOD",
                       help="Require a completed app method in the ART timeline")
    group.add_argument("--expect-count", type=int, help="Require exactly N normal returns for --expect-method")
    group.add_argument("--expect-library", metavar="LIB.so",
                       help="Require a successful load of this installed app library")


def validate(args, parser):
    if args.device_fixture:
        if (args.jni_flow is None or args.observe is None or args.peer_so is not None
                or args.require_api not in (None, 35)
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]*", args.serial or "")
                or args.serial.startswith("emulator-")):
            parser.error("--device-fixture requires --serial DEVICE --observe DIR --jni-flow on API 35")
    if args.jni_flow is not None:
        if not jni_flow.valid_inputs(args.jni_flow):
            parser.error("--jni-flow takes 1..6 signed 32-bit integers")
        if any(flag is not None for flag in (args.expect_line, args.class_prefix, args.expect_library,
                                              args.expect_method, args.expect_count)):
            parser.error("--jni-flow uses its own methods, library, receipts and namespace")
        args.methods = True
    if args.compare_idle:
        from . import compare
        if not args.record_seconds or args.timeout <= 2 * args.record_seconds:
            parser.error("--compare-idle needs --record-seconds and time for both recordings")
        if args.expect_library is not None or args.expect_count is not None or args.expect_line is not None:
            parser.error("--compare-idle accepts --expect-method plus --expect-delta for the pair")
        compare.validate(args, parser)
    elif args.expect_delta is not None:
        parser.error("--expect-delta requires --compare-idle")
    if args.expect_count is not None and (not args.expect_method or args.expect_count <= 0):
        parser.error("--expect-count requires --expect-method and a positive count")
    if args.record_seconds is not None and not 1 <= args.record_seconds < args.timeout:
        parser.error("--record-seconds must be positive and less than --timeout")
    if args.observe is None:
        checks = (args.require_api, args.class_prefix, args.expect_method, args.expect_library)
        if args.cold or args.methods or args.record_seconds or any(x is not None for x in checks):
            parser.error("Observation flags require --observe DIR")
        return
    if not args.device_fixture and (not re.fullmatch(r"emulator-[0-9]+", args.serial or "")
                                    or args.peer_so is not None):
        parser.error("--observe requires --serial emulator-PORT without --peer-so")
    if args.expect_library is not None and not re.fullmatch(_LIBRARY, args.expect_library):
        parser.error("--expect-library requires one libNAME.so filename")
    for key in ("class_prefix", "expect_method"):
        value = getattr(args, key)
        if key == "expect_method" and args.compare_idle:
            continue
        if value is not None and (not (args.methods or args.record_seconds) or not re.fullmatch(_CLASS, value, re.ASCII)):
            parser.error(f"--{key.replace('_', '-')} requires --methods or --record-seconds and a Java name")
    if args.expect_method and "." not in args.expect_method:
        parser.error("--expect-method requires CLASS.METHOD")


def _micros(timestamp):
    if not re.fullmatch(r"[0-9]+\.[0-9]{6}", timestamp):
        raise RuntimeError("Device clock does not provide microseconds")
    return int(timestamp.replace(".", ""))


def parse_logs(text, pid, since, base, expected, *, flow=None):
    """Keep only loader metadata and explicitly requested output or fixture receipts."""
    events = []
    matched = False
    directory = base.rsplit("/", 1)[0] + "/"
    start = _micros(since)
    for line in text.splitlines():
        m = _LOG.fullmatch(line)
        if not m or int(m[3]) != pid:
            continue
        delta = int(m[1] + m[2]) - start
        if delta < 0:
            continue
        if m[5] == "System.out":
            if flow is not None and int(m[4]) == pid:
                jni_flow.capture(flow, m[6])
            matched |= m[6] == expected
            continue
        load = _LOAD.fullmatch(m[6])
        if not load:
            continue
        name = load[1].rsplit("/", 1)[-1]
        if not re.fullmatch(_LIBRARY, name):
            continue
        events.append(dict(name=name, status="ok" if load[2] == "ok" else "failed",
                           app_library=load[1].startswith(directory), tid=int(m[4]), relative_us=delta))
    return events, matched


class Observation:
    def __init__(self, args, report):
        self.args = args
        self.report = report
        self.adb = [args.adb or "adb", "-s", args.serial]
        self.deadline = time.monotonic() + args.timeout
        self.remote = None

    def command(self, *parts, binary=False, cleanup=False):
        remaining = 5 if cleanup else self.deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("Observation deadline expired")
        try:
            p = subprocess.run([*self.adb, *parts], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=remaining)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Observation timed out during {parts[0]}") from None
        if p.returncode:
            raise RuntimeError(f"Observation failed during adb {parts[0]}")
        if binary:
            return p.stdout
        text = p.stdout.decode("utf-8", errors="replace")
        return text if parts[0] == "logcat" else text.strip()

    def check_apk(self, package, launcher, badging):
        if self.args.jni_flow is not None and (
                package != jni_flow.PACKAGE or launcher != jni_flow.ACTIVITY
                or "application-debuggable" not in badging.splitlines()):
            raise RuntimeError("--jni-flow requires the DuckDroid2 debuggable JNI fixture APK")

    def before_start(self, shell, package, user, base):
        self.user = user
        self.base = base
        self.report.update(package=package, cold_requested=self.args.cold)
        info = shell("APK ABI", f"dumpsys package {package} | grep -E '^[[:space:]]+primaryCpuAbi='")
        abi = re.fullmatch(r"primaryCpuAbi=([a-zA-Z0-9_-]+)", info)
        if not abi:
            raise RuntimeError("Cannot verify installed package ABI")
        self.report["abi"] = abi[1]
        flags = ["-S"] if self.args.cold else []
        if self.args.methods:
            self.report["trace_mode"] = "startup"
            if not self.args.cold and shell("Process query", f"pidof {package} || [ $? = 1 ]"):
                raise RuntimeError("ART startup profiling requires a fresh process; close the app or use --cold")
            self.remote = "/data/local/tmp/duck-" + secrets.token_hex(16) + ".trace"
            flags += ["-P", self.remote]
            if self.args.jni_flow is not None:
                flags.append("--streaming")
                self.report["streaming_requested"] = True
        if self.args.jni_flow is not None:
            flags += jni_flow.launch(self.report, self.args.jni_flow)
        self.since = shell("Device launch clock", "date", "+%s.%6N")
        _micros(self.since)
        return flags

    def _record(self):
        # Bind both profile commands to the verified Android user and foreground PID.
        self._foreground()
        seconds = self.args.record_seconds
        if self.deadline - time.monotonic() <= seconds:
            raise RuntimeError("Not enough time left for the requested interaction window")
        pid = str(self.report["pid"])
        target = ["--user", self.user, pid]
        self.report.update(trace_mode="interaction", record_seconds=seconds)
        self.remote = "/data/local/tmp/duck-" + secrets.token_hex(16) + ".trace"
        if self.report.get("phase"):
            self.since = self.command("shell", "date", "+%s.%6N")
            _micros(self.since)
        start = self.command("shell", "am", "profile", "start", *target, self.remote)
        if "Error" in start or "Exception" in start:
            raise RuntimeError("Android refused profiling this process")
        try:
            message = (f"Baseline PID {pid} for {seconds}s. Leave the app idle."
                       if self.report.get("phase") == "baseline"
                       else f"Recording PID {pid} for {seconds}s. Interact with the app now.")
            print(message, file=sys.stderr, flush=True)
            time.sleep(seconds)
        finally:
            stop = self.command("shell", "am", "profile", "stop", *target, cleanup=True)
            if "Error" in stop or "Exception" in stop:
                raise RuntimeError("Android could not finish the method recording")

    def _trace(self):
        # -P stops automatically at idle. Never stop a device-wide profiling session.
        last_size = 0
        while True:
            size = self.command("shell", "stat", "-c", "%s", self.remote)
            if not size.isdigit() or int(size) > _MAX_TRACE:
                raise RuntimeError("Missing or oversized ART method trace")
            if int(size) and int(size) == last_size:
                # ART can pause between stream flushes before the final tables arrive.
                if (not self.report.get("streaming_requested")
                        or self.command("shell", "tail", "-c", "5", self.remote) == "*end"):
                    break
            last_size = int(size)
            if time.monotonic() >= self.deadline:
                raise RuntimeError("ART trace did not finish before timeout")
            time.sleep(0.2)
        data = self.command("exec-out", "cat", self.remote, binary=True)
        if len(data) != last_size:
            raise RuntimeError("ART trace length changed during transfer")
        prefix = self.args.class_prefix or self.report["package"]
        parsed = method_trace.parse(data, prefix, with_parents=self.args.jni_flow is not None)
        if self.report.get("streaming_requested") and not parsed.get("streaming"):
            raise RuntimeError("Android did not provide the requested streaming ART trace")
        if parsed["pid"] != self.report["pid"]:
            raise RuntimeError("ART trace PID differs from foreground Activity")
        self.report.update(methods=parsed, class_prefix=prefix, trace_sha256=hashlib.sha256(data).hexdigest())
        name = self.report["trace_mode"] + ".trace"
        with (self.args.observe / self.report.get("phase", "") / name).open("xb") as stream:
            stream.write(data)
        if parsed["overflow"]:
            raise RuntimeError("ART trace buffer overflow, method evidence is incomplete")

    def _foreground(self):
        snapshot = self.command("shell", activity._TOP)
        top = activity._foreground(snapshot, self.report["package"], self.user)
        if not top or top[1] != self.report["pid"]:
            raise RuntimeError("Foreground package, user or process changed during observation")
        self.report["final_activity"] = top[0]

    def _logs(self):
        pid = self.report["pid"]
        tags = ["nativeloader:D"]
        flow = self.report.get("jni_flow")
        if self.args.expect_line is not None or flow is not None:
            tags.append("System.out:I")
        raw = self.command("logcat", "-b", "main", "-d", f"--pid={pid}", "-T", self.since,
                           "-v", "threadtime,epoch,usec", *tags, "*:S")
        events, matched = parse_logs(raw, pid, self.since, self.base, self.args.expect_line, flow=flow)
        self.report["library_events"] = events
        self.report["loaded_app_libraries"] = sorted({e["name"] for e in events
                                                      if e["app_library"] and e["status"] == "ok"})
        if self.args.expect_line is not None:
            self.report["expected_line_observed"] = matched
            if matched:
                self.report["observed_line"] = self.args.expect_line

    def _cleanup(self):
        if self.remote:
            self.command("shell", "rm", "-f", self.remote, cleanup=True)
            self.remote = None

    def _collect(self):
        if self.args.record_seconds:
            self._record()
        self._logs()
        if self.args.methods or self.args.record_seconds:
            self._trace()
        self._foreground()
        self.report["same_process"] = True

    def _pair(self):
        from . import compare
        args, output = self.args, self.report
        launch = {k: v for k, v in output.items() if k not in ("observation_dir", "ok")}
        try:
            for phase in ("baseline", "observed"):
                directory = args.observe / phase
                directory.mkdir(mode=0o700)
                self.report = dict(launch, phase=phase, observation_dir=phase)
                self._collect()
                self._cleanup()
                self.report["ok"] = True
                compare.save(directory, self.report)
        finally:
            self.report = output
        compare.compare(args.observe / "baseline", args.observe / "observed", output,
                        method=args.expect_method, delta=args.expect_delta)

    def _platform(self):
        args = self.args
        report = self.report
        if args.device_fixture:
            platform = emulator.read_platform(self.command, 35)
            if (not jni_flow.native_arm64(platform)
                    or self.command("shell", "uname", "-m") != "aarch64"
                    or any(self.command("shell", "getprop", key) not in ("", "0")
                           for key in ("ro.kernel.qemu", "ro.boot.qemu"))):
                raise RuntimeError("Expected a native Android 15 ARM64 test device")
            report["device_fixture"] = True
        else:
            avd = self.command("emu", "avd", "name").split()
            if len(avd) != 2 or avd[1] != "OK":
                raise RuntimeError("Cannot verify emulator console")
            report["avd"] = avd[0]
            platform = emulator.read_platform(self.command, args.require_api or emulator.DEFAULT_API)
        report.update(platform=platform, fingerprint=platform["fingerprint"], native_bridge=platform["native_bridge"])

    def run(self):
        args = self.args
        report = self.report
        report.update(backend="android-observe", activity_started=False)
        self._platform()
        try:
            report.update(activity.launch(args.apk, serial=args.serial, adb=self.adb[0],
                                          aapt=args.aapt or "aapt", timeout=args.timeout,
                                          observation=self))
            report["activity_started"] = True
            if (args.cold or args.methods) and report["launch_state"] != "COLD":
                raise RuntimeError("Android did not report a cold launch")
            if args.compare_idle:
                self._pair()
                return
            self._collect()
            if args.jni_flow is not None:
                xml = self.command("exec-out", "uiautomator", "dump", "/dev/tty")
                report["jni_flow"]["ui"] = jni_flow.screen_rows(xml)
                self._foreground()
                jni_flow.verify(report)
            if args.expect_library:
                report["expected_library"] = args.expect_library
            if args.expect_library and args.expect_library not in report["loaded_app_libraries"]:
                raise RuntimeError(f"No successful app load of {args.expect_library} in this launch")
            if args.expect_line is not None and not report["expected_line_observed"]:
                raise RuntimeError("Expected System.out line not observed in this launch")
            if args.expect_method:
                matches = sum(e["status"] == "return" and e["class"] + "." + e["method"] == args.expect_method
                              for e in report["methods"]["events"])
                report.update(expected_method=args.expect_method, completed_calls=matches)
                if args.expect_count:
                    report["required_calls"] = args.expect_count
                    if report["methods"]["truncated"] or report["methods"]["unmatched_exits"]:
                        raise RuntimeError("Cannot check exact count with partial method evidence")
                    if matches != args.expect_count:
                        raise RuntimeError(f"Expected {args.expect_count} returns but observed {matches}")
                if not matches:
                    raise RuntimeError("Expected completed method missing from retained ART events")
        finally:
            self._cleanup()
