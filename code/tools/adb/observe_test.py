# SPDX-License-Identifier: GPL-2.0-only
"""Host-only checks for one launch, including stale evidence and failure handling."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import duck
from adb import observe

PID = 51
PKG = "org.example.app"
BASE = "/data/app/random/org.example.app-h/base.apk"
SINCE = "1780000100.009100"
STAMP = "1780000100.009125"
LOAD = f"{STAMP} 51 72 D nativeloader: Load {BASE}!/lib/arm64-v8a/libprobe.so using class loader ns x: ok"
ANSWER = f"{STAMP} 51 51 I System.out: sum=42"
FLAGS = ["apk", "sample.apk", "--serial", "emulator-5592", "--timeout", "10"]


class ObserveTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dest = Path(temp.name) / "观测 结果"
        self.options = FLAGS + ["--observe", str(self.dest)]

    def test_pid_clock_tag_and_literal_message(self):
        text = "\n".join([LOAD.replace(" 51 ", " 61 "), ANSWER.replace(" 51 ", " 52 "),
                          ANSWER.replace(STAMP, "1780000100.009099"),
                          ANSWER.replace("System.out", "other"), ANSWER + "1", LOAD])
        libs, hit = observe.parse_logs(text, PID, SINCE, BASE, "sum=42")
        self.assertFalse(hit)
        self.assertEqual(libs, [dict(name="libprobe.so", status="ok",
                                     tid=72, app_library=True, relative_us=25)])
        self.assertTrue(observe.parse_logs(ANSWER, PID, SINCE, BASE, "sum=42")[1])

    def test_wrong_origin_and_failed_dlopen(self):
        system = LOAD.replace(BASE, "/apex/elsewhere.jar")
        bad = LOAD.replace(": ok", ": dlopen failed: message not for report")
        item = observe.Observation(duck.arguments(self.options), dict(pid=PID))
        item.since = SINCE
        item.base = BASE
        with patch.object(item, "command", return_value=system + "\n" + bad):
            item._logs()
        self.assertEqual(item.report["loaded_app_libraries"], [])
        self.assertEqual(item.report["library_events"][1]["status"], "failed")
        self.assertNotIn("message not for report", str(item.report))

    def test_bad_arguments(self):
        for flags in (FLAGS + ["--require-api", "35"], self.options + ["--require-api", "0"],
                      FLAGS + ["--methods"], FLAGS + ["--cold"],
                      self.options + ["--record-seconds", "10"],
                      self.options + ["--expect-library", "../libprobe.so"],
                      self.options + ["--methods", "--record-seconds", "2"],
                      self.options + ["--expect-method", "org.Example.add"],
                      self.options + ["--expect-count", "2"],
                      self.options + ["--peer-so", "a.so"],
                      ["apk", "x", "--serial", "phone", "--observe", "trace"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    duck.arguments(flags)
                self.assertEqual(error.exception.code, 2)

    def test_wrong_api_stops_before_install_or_cold_start(self):
        item = observe.Observation(duck.arguments(self.options + ["--cold"]), {})
        with patch.object(item, "command", side_effect=["Example\nOK", "36"]), \
             patch.object(observe.activity, "launch") as launch, \
             self.assertRaisesRegex(RuntimeError, "Expected Android API 35, running API 36"):
            item.run()
        launch.assert_not_called()

    def test_device_option_is_explicit_and_exclusive_to_fixture(self):
        base = ["apk", "fixture.apk", "--serial", "phone", "--device-fixture"]
        dest = ["--observe", str(self.dest)]
        flow = ["--jni-flow", "0"]
        for args in (base, base + dest, base + flow, base + dest + flow + ["--require-api", "34"],
                     self.options + flow + ["--device-fixture"], base + dest + ["--methods"],
                     base[:-1] + dest + flow, base + dest + flow + ["--peer-so", "x.so"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                duck.arguments(args)

    def test_device_platform_before_install_and_no_console(self):
        args = duck.arguments(["apk", "fixture.apk", "--serial", "phone", "--device-fixture",
                               "--observe", str(self.dest), "--jni-flow", "7", "-2"])
        item = observe.Observation(args, {})
        replies = ["35", "15", "4096", "2026-05-01", "5.10", "arm64-v8a,armeabi-v7a",
                   "0", "image", "aarch64", "", "0"]
        with patch.object(item, "command", side_effect=replies) as call:
            item._platform()
        self.assertNotIn("avd", item.report)
        self.assertTrue(item.report["device_fixture"])
        self.assertEqual(item.report["platform"]["api"], 35)
        self.assertTrue(all(c.args[0] == "shell" for c in call.call_args_list))
        for index, invalid in [(0, "36"), (1, "14"), (5, "x86_64,arm64-v8a"), (6, "bridge"),
                               (8, "x86_64"), (9, "1"), (10, "1")]:
            wrong = replies.copy()
            wrong[index] = invalid
            item = observe.Observation(args, {})
            with self.subTest(index=index), patch.object(item, "command", side_effect=wrong), \
                 patch.object(observe.activity, "launch") as launch, self.assertRaises(RuntimeError):
                item.run()
            launch.assert_not_called()

    def test_stream_waits_for_summary_even_when_size_is_stable(self):
        args = duck.arguments(self.options + ["--jni-flow", "0"])
        item = observe.Observation(args, dict(pid=PID))
        with patch.object(observe.secrets, "token_hex", return_value="a" * 32):
            shell = Mock(side_effect=["primaryCpuAbi=arm64-v8a", "", SINCE])
            flags = item.before_start(shell, PKG, "0", BASE)
        self.assertEqual(flags[:3], ["-P", item.remote, "--streaming"])
        self.dest.mkdir()
        replies = ["2", "2", "partial", "5", "5", "*end", b"trace"]
        with patch.object(item, "command", side_effect=replies) as command, patch.object(observe.time, "sleep"), \
             patch.object(observe.method_trace, "parse", return_value=dict(pid=PID, streaming=True, overflow=False)):
            item._trace()
        self.assertEqual(command.call_args_list[2].args, ("shell", "tail", "-c", "5", item.remote))
        self.assertEqual((self.dest / "startup.trace").read_bytes(), b"trace")

    def test_non_streaming_reply_cannot_pass_streaming_request(self):
        item = observe.Observation(duck.arguments(self.options + ["--jni-flow", "0"]),
                                   dict(pid=PID, package=PKG, streaming_requested=True))
        item.remote = "trace"
        with patch.object(item, "command", side_effect=["3", "3", "*end", b"raw"]), \
             patch.object(observe.time, "sleep"), \
             patch.object(observe.method_trace, "parse", return_value=dict(pid=PID)), \
             self.assertRaisesRegex(RuntimeError, "streaming ART trace"):
            item._trace()
        self.assertFalse(self.dest.exists())

    def test_pid_mismatch_does_not_retain_foreign_trace(self):
        item = observe.Observation(duck.arguments(self.options + ["--methods"]), {"pid": PID})
        item.report.update(package=PKG, trace_mode="startup")
        item.remote = "from-device"
        self.dest.mkdir()
        with patch.object(item, "command", side_effect=["3", "3", b"raw"]), \
             patch.object(observe.time, "sleep"), \
             patch.object(observe.method_trace, "parse", return_value={"pid": 42}), \
             self.assertRaisesRegex(RuntimeError, "PID"):
            item._trace()
        self.assertFalse(any(self.dest.iterdir()))

    def test_profiler_stopped_on_interruption(self):
        item = observe.Observation(duck.arguments(self.options + ["--record-seconds", "1"]), {"pid": PID})
        item.user = "0"
        item.remote = "/data/local/tmp/duck-test.trace"
        with contextlib.redirect_stderr(io.StringIO()), patch.object(item, "_foreground"), \
             patch.object(item, "command", return_value="") as call, \
             patch.object(observe.time, "sleep", side_effect=KeyboardInterrupt), \
             self.assertRaises(KeyboardInterrupt):
            item._record()
        call.assert_called_with("shell", "am", "profile", "stop", "--user", "0", "51", cleanup=True)

    def test_launch_reports_failure_and_does_not_reuse_directory(self):
        with patch.object(observe.Observation, "command", return_value="No console") as call, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(duck.main(self.options), 1)
            saved = (self.dest / "summary.json").read_bytes()
            self.assertIn("emulator console", json.loads(saved)["error"])
            self.assertIn("检查失败", (self.dest / "report.html").read_text(encoding="utf-8"))
            self.assertEqual(duck.main(self.options), 1)
            self.assertEqual(call.call_count, 1)
            self.assertEqual((self.dest / "summary.json").read_bytes(), saved)
            self.assertEqual(len(out.getvalue().splitlines()), 2)

    def test_only_completed_calls_count_and_truncation_never_passes(self):
        args = duck.arguments(self.options + ["--methods", "--expect-method", "org.sample.add",
                                              "--expect-count", "1"])
        event = dict(method="add", status="return")
        event["class"] = "org.sample"
        report = dict(launch_state="COLD", pid=PID, package=PKG)
        item = observe.Observation(args, report)
        report["methods"] = dict(events=[event, dict(event, status="unwind")],
                                 truncated=False, unmatched_exits=0)
        with patch.object(item, "command", return_value="Example\nOK"), \
             patch.object(observe.emulator, "read_platform", return_value=dict(fingerprint="img", native_bridge="")), \
             patch.object(observe.activity, "launch", return_value={}), \
             patch.object(item, "_trace"), patch.object(item, "_logs"), patch.object(item, "_foreground"):
            item.run()
            self.assertEqual(report["completed_calls"], 1)
            report["methods"]["truncated"] = True
            with self.assertRaisesRegex(RuntimeError, "partial"):
                item.run()


if __name__ == "__main__":
    unittest.main()
