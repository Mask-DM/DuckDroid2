# SPDX-License-Identifier: GPL-2.0-only
"""Host checks for the debug APK's JNI receipt, UI, and matching ART records."""

import contextlib
import io
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import duck
from adb import jni_flow, observe
from adb.jni_flow import ACTIVITY, LIBRARY, PACKAGE


APK = ["apk", "fixture.apk", "--serial", "emulator-5592"]
FLAGS = APK + ["--observe", "output", "--jni-flow"]
FIRST = "1 17 0 -3 1 0 -3 -3 -3 -3"
SECOND = "2 17 -3 -2147483648 1 -3 -2147483648 -2147483651 -2147483651 -2147483651"


def report():
    def event(name, signature, parent):
        return {"class": ACTIVITY, "method": name, "signature": signature,
                "thread_id": 1, "status": "return", "parent": parent}

    events = [event("onCreate", "(Landroid/os/Bundle;)V", None)]
    for start in (2, 5):
        events.extend([event("step", "(I)V", 1),
                       event("apply", "(Lorg/duckdroid/fixture/backendjni/FlowActivity$State;I)J", start),
                       event("onNative", "(ZJIJ)V", start + 1)])
    return dict(package=PACKAGE, activity=ACTIVITY, final_activity=ACTIVITY,
                abi="arm64-v8a", loaded_app_libraries=[LIBRARY],
                methods=dict(events=events, truncated=False, overflow=False, unmatched_exits=0),
                jni_flow=dict(inputs=[-3, -2147483648], receipts=[FIRST, SECOND], ui=["#1 = -3", "#2 = -2147483651"]))


class JniFlowTest(unittest.TestCase):
    def test_cli_integer_bounds_and_mode(self):
        args = duck.arguments(FLAGS + "-2147483648 2147483647 0 -1 1 1".split())
        self.assertTrue(args.methods)
        self.assertEqual(args.jni_flow, [-2147483648, 2147483647, 0, -1, 1, 1])
        self.assertTrue(duck.arguments(FLAGS + ["0", "--cold"]).cold)
        bad = [FLAGS, APK + ["--jni-flow", "1"], FLAGS + ["0"] * 7]
        bad += [FLAGS + [value] for value in ("-2147483649", "2147483648", "1.2")]
        bad += [FLAGS + ["1"] + option.split() for option in (
            "--methods", "--record-seconds 1", "--compare-idle", "--expect-delta 0",
            "--expect-method x.y.run", "--expect-count 1", "--expect-library libx.so",
            "--class-prefix x.y", "--expect-line ok", "--peer-so libx.so")]
        for argv in bad:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    duck.arguments(argv)
                self.assertEqual(error.exception.code, 2)

    def test_only_debug_fixture(self):
        item = observe.Observation(duck.arguments(FLAGS + ["0"]), {})
        debug = "application-debuggable"
        item.check_apk(PACKAGE, ACTIVITY, debug)
        for apk in [(PACKAGE + ".other", ACTIVITY, debug), (PACKAGE, ACTIVITY + "2", debug),
                    (PACKAGE, ACTIVITY, ""), (PACKAGE, ACTIVITY, debug + "-other")]:
            with self.subTest(apk=apk), self.assertRaises(RuntimeError):
                item.check_apk(*apk)

    def test_logs_bound_to_launch_and_main_thread(self):
        data = {}
        args = jni_flow.launch(data, [-3])
        flow = data["jni_flow"]
        token = flow["token"]
        self.assertRegex(token, "^[0-9a-f]{32}$")
        self.assertEqual(args, ["--es", "dd_token", token, "--es", "dd_steps", "-3"])
        line = f"100.100000 51 51 I System.out: DuckFlow/1 {token} {FIRST}"

        def parse(*lines):
            observe.parse_logs("\n".join(lines), 51, "100.100000", "/data/app/p/base.apk", None, flow=flow)

        parse(line.replace("100.100000", "100.099999"), line.replace("51 51", "52 51"),
              line.replace("51 51", "51 52"), line.replace(token, token + "f"),
              line.replace("System.out", "other"), line)
        self.assertEqual(flow["receipts"], [FIRST])
        with self.assertRaisesRegex(ValueError, "extra"):
            parse(line)
        flow["receipts"].clear()
        for bad in (FIRST + " 0", FIRST[:-3], FIRST.replace("17", "nan")):
            with self.subTest(payload=bad), self.assertRaisesRegex(ValueError, "Malformed"):
                parse(line.replace(FIRST, bad))
        self.assertFalse(flow["receipts"])

    def test_screen_filters_and_rejects_incomplete_or_unsafe_xml(self):
        node = f'<node package="{PACKAGE}" class="android.widget.TextView" text="#1 = -3"/>'
        nodes = [node, node.replace(PACKAGE, "other"), node.replace("TextView", "Button"),
                 node.replace("#1 = -3", "private"), node.replace("#1 = -3", "#2 = 0")]
        raw = "<hierarchy>" + "".join(nodes) + "</hierarchy>\nUI hierarchy dumped to /dev/tty"
        self.assertEqual(jni_flow.screen_rows(raw), ["#1 = -3", "#2 = 0"])
        for malformed in ("<hierarchy>", "<hierarchy><node></hierarchy>", "<!DOCTYPE hierarchy>" + raw):
            with self.subTest(xml=malformed), self.assertRaises(ValueError):
                jni_flow.screen_rows(malformed)

    def test_wide_sum_and_same_object_required_even_if_all_values_match(self):
        data = report()
        flow = data["jni_flow"]
        jni_flow.verify(data)
        self.assertTrue(flow["verified"])
        self.assertEqual(flow["rows"][1]["expected"], -2147483651)
        self.assertEqual([row["art_events"] for row in flow["rows"]], [[2, 3, 4], [5, 6, 7]])
        flow["receipts"][1] = SECOND.replace(" 1 ", " 0 ")
        with self.assertRaisesRegex(ValueError, "Step 2: same"):
            jni_flow.verify(data)
        self.assertFalse(flow["verified"])
        self.assertIs(flow["rows"][1]["same"], False)

    def test_every_receipt_field_and_screen_checked(self):
        for i, key in enumerate(("index", "identity", "java_before", "java_delta", "IsSameObject",
                                 "native_before", "native_delta", "native_after", "returned", "java_after")):
            data = report()
            fields = SECOND.split()
            fields[i] = "99"
            data["jni_flow"]["receipts"][1] = " ".join(fields)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                jni_flow.verify(data)
        for change in (dict(receipts=[FIRST]), dict(receipts=[FIRST, FIRST]), dict(ui=["#1 = -3"]),
                       dict(ui=["#1 = -3", "#2 = 0"]), dict(ui=report()["jni_flow"]["ui"] + ["#3 = 0"])):
            data = report()
            data["jni_flow"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                jni_flow.verify(data)

    def test_recheck_validates_saved_evidence_and_rebuilds_rows(self):
        data = dict(report(), trace_mode="startup")
        flow = data["jni_flow"]
        flow["token"] = "a" * 32
        jni_flow.verify(data)
        jni_flow.recheck(data)
        for change in (dict(verified=False), dict(token="a"), dict(inputs=[True, -2147483648]),
                       dict(receipts=[FIRST, None]), dict(ui=[]), dict(rows=[])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                jni_flow.recheck(dict(data, jni_flow={**flow, **change}))
        flow["rows"][1]["expected"] = 0
        with self.assertRaisesRegex(ValueError, "differs"):
            jni_flow.recheck(data)

    def test_requires_order_thread_nesting_and_each_normal_return(self):
        for change in (dict(thread_id=2), dict(parent=5), dict(signature="()V"),
                       {"class": "other.Activity"}, dict(status="unwind"), dict(status="incomplete")):
            data = report()
            data["methods"]["events"][-1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                jni_flow.verify(data)
        data = report()
        events = data["methods"]["events"]
        events[-1], events[-2] = events[-2], events[-1]
        with self.assertRaises(ValueError):
            jni_flow.verify(data)

    def test_requires_complete_art_and_foreground_library_evidence(self):
        for change in (dict(truncated=True), dict(overflow=True), dict(unmatched_exits=1),
                       dict(events=report()["methods"]["events"][:-1])):
            data = report()
            data["methods"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                jni_flow.verify(data)
        for change in (dict(package="other"), dict(activity="other"), dict(final_activity="other"),
                       dict(abi="x86_64"), dict(loaded_app_libraries=["libother.so"])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                jni_flow.verify({**report(), **change})


if __name__ == "__main__":
    unittest.main()
