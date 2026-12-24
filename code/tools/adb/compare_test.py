# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end offline ART comparison with generated trace files and exact signatures."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import duck
from adb import compare, jni_flow, method_trace, observe
from adb.method_trace_test import trace


APP = "example.app"
NAME = "example.app.Foo.work()V"


def capture(root, calls, **changes):
    root.mkdir()
    rows = []
    for index in range(calls):
        rows += [(1, 0, 2 * index + 1), (1, 1, 2 * index + 2)]
    # Background noise does not belong to the app namespace.
    rows += [(1, 8, 9999), (1, 9, 10000)]
    data = trace(rows, clock="wall")
    meta = dict(ok=True, backend="android-observe", package=APP, activity="example.app.Entry",
                sha256="a"*64, abi="arm64-v8a", fingerprint="image", native_bridge="bridge",
                class_prefix=APP, trace_mode="interaction", record_seconds=8, pid=511,
                same_process=True, loaded_app_libraries=[], methods=method_trace.parse(data, APP))
    meta.update(changes)
    (root / "summary.json").write_text(json.dumps(meta), encoding="utf-8")
    (root / "interaction.trace").write_bytes(data)


class ParityTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "双端 对照"
        self.avd, self.phone = self.root / "avd", self.root / "phone"
        self.record(self.avd)
        self.record(self.phone)

    def record(self, path, delta=7):
        # The same nested calls, but independent launch tokens, timestamps and objects.
        device = path == self.phone
        path.mkdir(parents=True, exist_ok=True)
        data = trace([(1, entry, t + int(device)) for t, entry in enumerate((24, 28, 32, 33, 29, 25))],
                     clock="wall")
        activity = jni_flow.ACTIVITY
        keys = (f"0x18\t{activity}\tstep\t(I)V\tFlow.java\n"
                f"0x1c\t{activity}\tapply\t(L{activity.replace('.', '/')}$State;I)J\tFlow.java\n"
                f"0x20\t{activity}\tonNative\t(ZJIJ)V\tFlow.java\n")
        data = data.replace(b"*end\n", keys.encode() + b"*end\n")
        (path / "startup.trace").write_bytes(data)
        platform = dict(api=35, release="15", page_size=4096, fingerprint=path.name,
                        native_bridge="0" if device else "libndk_translation.so",
                        abis=["arm64-v8a"] if device else ["x86_64", "arm64-v8a"])
        flow = dict(inputs=[delta], token=("2" if device else "1") * 32, ui=[f"#1 = {delta}"],
                    receipts=[f"1 {100 + device} 0 {delta} 1 0 {delta} {delta} {delta} {delta}"])
        item = dict(ok=True, backend="android-observe", package=jni_flow.PACKAGE,
                    activity=activity, final_activity=activity, activity_started=True, abi="arm64-v8a",
                    native_bridge=platform["native_bridge"], fingerprint=path.name, platform=platform,
                    trace_mode="startup", launch_state="COLD", same_process=True, pid=511,
                    class_prefix=jni_flow.PACKAGE, loaded_app_libraries=[jni_flow.LIBRARY], sha256="a"*64,
                    trace_sha256=hashlib.sha256(data).hexdigest(), jni_flow=flow,
                    methods=method_trace.parse(data, jni_flow.PACKAGE, with_parents=True))
        item.update(dict(device_fixture=True) if device else dict(avd="TestAvd"))
        jni_flow.verify(item)
        (path / "summary.json").write_text(json.dumps(item), encoding="utf-8")
        return item

    def test_two_independent_recordings_and_strict_default(self):
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            compare.compare(self.avd, self.phone, {})
        out = self.root / "result"
        args = ["compare", str(self.avd), str(self.phone), "--out", str(out), "--jni-parity"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(duck.main(args), 0)
            self.assertEqual(duck.main(args), 1)
        result = json.loads((out / "summary.json").read_text("utf-8"))
        self.assertTrue(result["ok"])
        self.assertEqual(result["backend"], "android-jni-parity")
        self.assertEqual(result["observed"]["rows"][0]["returned"], 7)
        self.assertIn("跨设备 JNI 对照", (out / "report.html").read_text("utf-8"))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            duck.arguments(args + ["--expect-method", NAME, "--expect-delta", "0"])
        self.assertEqual(error.exception.code, 2)

    def test_reject_reversed_sources_unequal_inputs_and_damaged_files(self):
        with self.assertRaisesRegex(ValueError, "First observation"):
            compare.parity(self.phone, self.avd, {})
        self.record(self.phone, delta=-2)
        with self.assertRaisesRegex(ValueError, "input sequences"):
            compare.parity(self.avd, self.phone, {})
        item = self.record(self.phone)
        file = self.phone / "summary.json"
        for case in (dict(sha256="b"*64), dict(device_fixture=False), dict(platform=dict(item["platform"], api=36)),
                     dict(jni_flow=dict(item["jni_flow"], token="1"*32)),
                     dict(jni_flow=dict(item["jni_flow"], rows=[]))):
            file.write_text(json.dumps(dict(item, **case)), encoding="utf-8")
            with self.subTest(case=case), self.assertRaises(ValueError):
                compare.parity(self.avd, self.phone, {})
        del item["trace_sha256"]
        file.write_text(json.dumps(item), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "trace hashes"):
            compare.parity(self.avd, self.phone, {})
        self.record(self.phone)
        (self.phone / "startup.trace").write_bytes(b"broken")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            compare.parity(self.avd, self.phone, {})


class CompareTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "中文 目录"
        self.root.mkdir()
        self.a, self.b = self.root / "before", self.root / "after"
        capture(self.a, 0)
        capture(self.b, 2)

    def cli(self, *options):
        flags = ["compare", str(self.a), str(self.b), "--out", str(self.root / "out"), *options]
        with contextlib.redirect_stdout(io.StringIO()) as receipt:
            status = duck.main(flags)
        return status, json.loads(receipt.getvalue())

    def test_interactive_report_and_non_overwrite(self):
        status, receipt = self.cli("--expect-method", NAME, "--expect-delta", "2")
        self.assertEqual((status, receipt["actual_delta"], receipt["changed"]), (0, 2, 1))
        dest = self.root / "out"
        report = json.loads((dest / "summary.json").read_text("utf-8"))
        self.assertEqual(report["methods"][0]["observed"]["return"], 2)
        self.assertEqual(report["methods"][0]["baseline"]["return"], 0)
        html = dest / "report.html"
        self.assertIn(NAME, html.read_text("utf-8"))
        before = html.read_bytes()
        self.assertEqual(self.cli()[0], 1)
        self.assertEqual(html.read_bytes(), before)

    def test_wrong_expectation_does_not_hide_counts(self):
        status, receipt = self.cli("--expect-method", NAME, "--expect-delta", "1")
        self.assertEqual((status, receipt["actual_delta"]), (1, 2))
        self.assertIn("检查失败", (self.root / "out/report.html").read_text("utf-8"))

    def test_wrong_signature_must_not_pass_zero(self):
        with self.assertRaisesRegex(ValueError, "signature"):
            compare.compare(self.a, self.b, {}, method="example.app.Foo.work(I)V", delta=0)

    def test_reverse_and_more_than_display_limit(self):
        large = self.root / "large"
        capture(large, 2002)
        report = {}
        compare.compare(large, self.b, report, method=NAME, delta=-2000)
        self.assertEqual(report["actual_delta"], -2000)

    def test_changed_identity_or_invalid_window_is_rejected(self):
        for key, value in (("pid", 800), ("record_seconds", 7), ("record_seconds", True),
                           ("abi", "x86_64"), ("fingerprint", "different"),
                           ("sha256", "f"*64), ("package", "other"), ("ok", False),
                           ("native_bridge", "0"), ("trace_sha256", "e"*64),
                           ("class_prefix", "other.app"), ("same_process", False)):
            with self.subTest(key=key):
                folder = self.root / key / str(value)
                folder.parent.mkdir(exist_ok=True)
                capture(folder, 1, **{key: value})
                with self.assertRaises(ValueError):
                    compare.compare(folder, self.b, {})

    def test_no_native_bridge_is_distinct_from_missing_metadata(self):
        for directory in (self.a, self.b):
            path = directory / "summary.json"
            meta = json.loads(path.read_text("utf-8"))
            meta["native_bridge"] = ""
            path.write_text(json.dumps(meta), encoding="utf-8")
        compare.compare(self.a, self.b, {}, method=NAME, delta=2)
        del meta["native_bridge"]
        path.write_text(json.dumps(meta), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "identity"):
            compare.compare(self.a, self.b, {})

    def test_matching_build_with_different_page_sizes_is_rejected(self):
        for path, size in ((self.a, 4096), (self.b, 16384)):
            summary = path / "summary.json"
            meta = json.loads(summary.read_text("utf-8"))
            meta["platform"] = dict(api=35, page_size=size, fingerprint="image",
                                    native_bridge="bridge", abis=["arm64-v8a"])
            summary.write_text(json.dumps(meta), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "platform metadata"):
            compare.compare(self.a, self.b, {})

    def test_invalid_platform_is_rejected_even_with_an_older_peer(self):
        path = self.a / "summary.json"
        meta = json.loads(path.read_text("utf-8"))
        platform = dict(api=35, page_size=4096, fingerprint="image", native_bridge="bridge", abis=["arm64-v8a"])
        for value in ([], dict(platform, abis=None), dict(platform, fingerprint="other"), dict(platform, api=True)):
            with self.subTest(value=value):
                path.write_text(json.dumps(dict(meta, platform=value)), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "Invalid Android platform"):
                    compare.compare(self.a, self.b, {})
        path.write_text(json.dumps(dict(meta, platform=platform)), encoding="utf-8")
        report = {}
        compare.compare(self.a, self.b, report)
        self.assertNotIn("platform", report)

    def test_unverified_jni_table_cannot_be_used_as_a_baseline(self):
        path = self.a / "summary.json"
        meta = json.loads(path.read_text("utf-8"))
        meta["jni_flow"] = {"verified": True}
        path.write_text(json.dumps(meta), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "JNI flow"):
            compare.compare(self.a, self.b, {})

    def test_replaced_file_same_pid_and_duplicate_inputs(self):
        with self.assertRaisesRegex(ValueError, "same trace"):
            compare.compare(self.a, self.a, {})
        (self.b / "interaction.trace").write_bytes((self.a / "interaction.trace").read_bytes())
        with self.assertRaisesRegex(ValueError, "summary"):
            compare.compare(self.a, self.b, {})

    def test_second_pid_mismatch_preserves_only_verified_baseline(self):
        out = self.root / "pair"
        options = ["apk", "sample.apk", "--serial", "emulator-5592", "--observe", str(out),
                   "--compare-idle", "--record-seconds", "1"]
        data = (self.b / "interaction.trace").read_bytes()
        inputs = iter([data, data.replace(b"pid=511", b"pid=512")])
        started, removed = [], []

        def launch(*args, observation, **kwargs):
            observation.user = "0"
            observation.base = "/data/app/example/base.apk"
            return dict(package=APP, pid=511, activity=APP + ".Entry", sha256="a"*64,
                        abi="arm64-v8a", fingerprint="image", native_bridge="bridge")

        def adb(*args, **kwargs):
            if args[0] == "emu":
                return "Example\nOK"
            if args[:2] == ("shell", "date"):
                return "1780000100.009100"
            if args[:4] == ("shell", "am", "profile", "start"):
                started.append(args[-1])
            if args[:2] == ("shell", "rm"):
                removed.append(args[-1])
            if args[:2] == ("shell", "stat"):
                return str(len(data))
            if kwargs.get("binary"):
                return next(inputs)
            return ""

        with patch.object(observe.Observation, "command", side_effect=adb), \
             patch.object(observe.emulator, "read_platform", return_value=dict(fingerprint="image", native_bridge="bridge")), \
             patch.object(observe.activity, "launch", side_effect=launch), \
             patch.object(observe.Observation, "_foreground"), patch.object(observe.time, "sleep"), \
             contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(duck.main(options), 1)
        result = json.loads((out / "summary.json").read_text("utf-8"))
        self.assertFalse(result["ok"])
        self.assertIn("PID", result["error"])
        self.assertEqual(len(set(started)), 2)
        self.assertEqual(started, removed)
        self.assertEqual((out / "baseline/interaction.trace").read_bytes(), data)
        self.assertTrue(json.loads((out / "baseline/summary.json").read_text("utf-8"))["ok"])
        self.assertFalse(any((out / "observed").iterdir()))

    def test_option_dependencies(self):
        live = ["apk", "m.apk", "--serial", "emulator-5592", "--observe", "r"]
        for options in [live + ["--compare-idle"], live + ["--expect-delta", "1"],
                        live + ["--compare-idle", "--record-seconds", "5", "--timeout", "10"],
                        live + ["--compare-idle", "--record-seconds", "5", "--expect-line", "ok"],
                        ["compare", "a", "b", "--out", "r", "--expect-method", NAME],
                        ["compare", "a", "b", "--out", "r", "--expect-method", "foo", "--expect-delta", "1"]]:
            with self.subTest(flags=options), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    duck.arguments(options)
                self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
