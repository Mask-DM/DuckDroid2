# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic ART traces for classic and streaming layouts."""

import struct
import unittest

import method_trace


def trace(rows, clock="dual", overflow=False):
    dual = clock == "dual"
    version = 3 if dual else 2
    summary = (
        f"*version\n{version}\n"
        f"clock={clock}\nvm=art\npid=511\n"
        f"data-file-overflow={str(overflow).lower()}\n"
        f"elapsed-time-usec=25000\nnum-method-calls={len(rows)}\n"
        "*threads\n1\tmain\n2\tsensitiveName\n*methods\n"
        "0\texample.app.Foo\twork\t()V\tPrivate.java\n"
        "0x4\tjava.lang.System\tloadLibrary\t(Ljava/lang/String;)V\tSystem.java\n"
        "0x8\texample.application.Hidden\tsecret\t()V\tHidden.java\n"
        "0xc\tjava.lang.Runtime\tnativeLoad\t()V\tRuntime.java\n"
        "0x10\texample.app.Foo\twork\t(I)V\tPrivate.java\n"
        "0x14\texample.app.Foo\twork\t()V\tOther.java\n"
        "*end\n"
    ).encode()
    header = struct.pack("<4sHHQH14x", b"SLOW", version, 32, 123456, 14 if dual else 0)
    record = struct.Struct("<HIII" if dual else "<HII")
    return summary + header + b"".join(record.pack(*row) for row in rows)


class StreamingTraceTest(unittest.TestCase):
    def setUp(self):
        def declare(line):
            return struct.pack("<HBH", 0, 1, len(line)) + line

        outer = b"0\texample.app.Foo\twork\t()V\tPrivate.java\n"
        inner = b"0x4\texample.app.Foo\tcall\t(I)V\tPrivate.java\n"
        self.header = struct.pack("<4sHHQH14x", b"SLOW", 0xF3, 32, 123456, 14)
        self.thread = struct.pack("<HBHH", 0, 2, 1, 6) + b"worker"
        self.method = declare(outer)
        self.events = (struct.pack("<HIII", 1, 0, 3, 10) + declare(inner)
                       + struct.pack("<HIII", 1, 4, 4, 11) + struct.pack("<HIII", 1, 5, 5, 13)
                       + struct.pack("<HIII", 1, 1, 6, 15))
        # The final table can list method declarations in a different order.
        summary = (b"*version\n3\nclock=dual\nvm=art\npid=511\ndata-file-overflow=false\n"
                   b"elapsed-time-usec=25000\n*threads\n*methods\n" + inner + outer + b"*end\n")
        self.trailer = struct.pack("<HBI", 0, 3, len(summary)) + summary
        self.data = self.header + self.thread + self.method + self.events + self.trailer

    def test_streaming_declarations_and_nested_calls(self):
        counts = {}
        result = method_trace.parse(self.data, "example.app", counts=counts, with_parents=True)
        self.assertIs(result["streaming"], True)
        self.assertEqual((result["version"], result["pid"], result["records"]), (3, 511, 4))
        self.assertEqual([(e["method"], e["parent"], e["duration_us"], e["status"]) for e in result["events"]],
                         [("work", None, 5, "return"), ("call", 1, 2, "return")])
        self.assertEqual(counts[("example.app.Foo", "call", "(I)V")]["return"], 1)
        self.assertNotIn("worker", str(result))
        self.assertNotIn("Private.java", str(result))

    def test_reject_every_truncated_prefix(self):
        for size in range(len(self.data)):
            with self.subTest(size=size), self.assertRaises(ValueError):
                method_trace.parse(self.data[:size], "example.app")

    def test_reject_invalid_stream_headers_and_inconsistent_tables(self):
        data = self.data
        for bad in (data.replace(b"SLOW\xf3", b"SLOW\xf4"), data[:16] + b"\x0a" + data[17:],
                    data.replace(self.thread, self.thread * 2), data.replace(self.method, self.method * 2),
                    data.replace(self.thread, b""), data.replace(self.method, b""),
                    data.replace(self.thread, b"\0\0\x04" + self.thread),
                    data.replace(self.method, b"\0\0\x01\xff\xff"),
                    data.replace(self.trailer, self.trailer.replace(b"work", b"fake")),
                    data.replace(self.trailer, self.trailer[:3] + b"\xff" * 4 + self.trailer[7:]),
                    data + b"\0"):
            counts = {}
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                method_trace.parse(bad, "example.app", counts=counts)
            self.assertEqual(counts, {})


class MethodTraceTest(unittest.TestCase):
    def read(self, rows, clock="dual", overflow=False):
        return method_trace.parse(trace(rows, clock, overflow), "example.app")

    def test_dual_recursion_and_unwind(self):
        result = self.read([(1, 0, 5, 20), (1, 0, 8, 26), (1, 2, 12, 33),
                            (1, 1, 19, 41), (2, 4, 1, 9), (2, 12, 3, 15),
                            (2, 13, 10, 24), (2, 5, 11, 29)])
        self.assertEqual((result["pid"], result["records"], result["elapsed_us"]), (511, 8, 25000))
        self.assertEqual(result["matched_calls"], 4)
        self.assertEqual([(e["thread_id"], e["method"], e["start_us"], e["duration_us"],
                           e["cpu_duration_us"], e["status"]) for e in result["events"]], [
            (2, "loadLibrary", 9, 20, 10, "return"), (2, "nativeLoad", 15, 9, 7, "return"),
            (1, "work", 20, 21, 14, "return"), (1, "work", 26, 7, 4, "unwind")])
        self.assertEqual(result["events"][0]["signature"], "(Ljava/lang/String;)V")
        self.assertEqual(result["events"][2]["class"], "example.app.Foo")
        self.assertEqual(result["unmatched_exits"], 0)

    def test_boundaries_and_privacy(self):
        result = self.read([(1, 1, 0), (1, 8, 1), (1, 9, 2), (2, 0, 3)], "wall", True)
        self.assertTrue(result["overflow"])
        self.assertFalse(result["truncated"])
        self.assertEqual(result["unmatched_exits"], 1)
        self.assertEqual(result["matched_calls"], 1)
        event, = result["events"]
        self.assertEqual(event["status"], "incomplete")
        self.assertIsNone(event["duration_us"])
        self.assertNotIn("cpu_start_us", event)
        for private in ("sensitiveName", "secret", "Hidden", "Private.java"):
            self.assertNotIn(private, str(result))

    def test_thread_cpu_independent_clocks(self):
        result = self.read([(2, 0, 2), (1, 0, 80), (2, 1, 3), (1, 1, 87)], "thread-cpu")
        self.assertEqual([e["duration_us"] for e in result["events"]], [7, 1])
        self.assertEqual(result["clock_regressions"], 0)

    def test_backward_wall_clock_inside_unrelated_method(self):
        result = self.read([(1, 0, 0, 100), (1, 8, 1, 105), (1, 9, 2, 10),
                            (1, 1, 4, 150), (1, 0, 8, 152), (1, 1, 9, 155)])
        self.assertEqual(result["clock_regressions"], 1)
        first, second = result["events"]
        self.assertIsNone(first["duration_us"])
        self.assertEqual(first["cpu_duration_us"], 4)
        self.assertEqual(second["duration_us"], 3)

    def test_limit_keeps_closing_record_of_outer_call(self):
        rows = [(1, 0, i) for i in range(2001)]
        rows += [(1, 1, 2001 + i) for i in range(2001)]
        result = self.read(rows, "wall")
        self.assertTrue(result["truncated"])
        self.assertFalse(result["overflow"])
        self.assertEqual(result["matched_calls"], 2001)
        self.assertEqual(len(result["events"]), 2000)
        self.assertEqual(result["unmatched_exits"], 0)
        self.assertEqual(result["events"][0]["duration_us"], 4001)
        self.assertEqual(result["events"][-1]["duration_us"], 3)

    def test_counts_cover_truncated_recursion_and_new_methods(self):
        rows = [(1, 0, i) for i in range(2001)]
        rows += [(1, 2, 2001), (2, 16, 2002), (2, 17, 2003),
                 (2, 4, 2004), (2, 8, 2005), (2, 9, 2006), (2, 5, 2007)]
        rows += [(1, 1, 2008 + i) for i in range(1999)]
        data = trace(rows, "wall")
        counts = {}
        result = method_trace.parse(data, "example.app", counts=counts)
        self.assertEqual(result, method_trace.parse(data, "example.app"))
        self.assertTrue(result["truncated"])
        self.assertEqual(counts, {
            ("example.app.Foo", "work", "()V"): {"return": 1999, "unwind": 1, "incomplete": 1},
            ("example.app.Foo", "work", "(I)V"): {"return": 1, "unwind": 0, "incomplete": 0},
            ("java.lang.System", "loadLibrary", "(Ljava/lang/String;)V"):
                {"return": 1, "unwind": 0, "incomplete": 0}})
        self.assertEqual(sum(sum(v.values()) for v in counts.values()), result["matched_calls"])

    def test_counts_match_by_thread_and_method_id_then_aggregate_by_signature(self):
        # The overloaded method's exit cannot close a different frame or thread.
        data = trace([(1, 0, 1, 1), (2, 16, 1, 1), (1, 17, 2, 2), (2, 1, 2, 2),
                      (1, 1, 3, 3), (1, 20, 4, 4), (1, 22, 5, 5)])
        counts = {}
        result = method_trace.parse(data, "example.app", counts=counts)
        self.assertEqual(result["unmatched_exits"], 2)
        self.assertEqual(counts, {
            ("example.app.Foo", "work", "()V"): {"return": 1, "unwind": 1, "incomplete": 0},
            ("example.app.Foo", "work", "(I)V"): {"return": 0, "unwind": 0, "incomplete": 1}})

    def test_counts_publish_only_after_successful_parse(self):
        data = trace([(1, 0, 1), (1, 1, 2), (1, 3, 3)], "thread-cpu")
        counts = {}
        with self.assertRaisesRegex(ValueError, "action"):
            method_trace.parse(data, "example.app", counts=counts)
        self.assertEqual(counts, {})
        with self.assertRaisesRegex(ValueError, "empty"):
            method_trace.parse(trace([]), "example.app", counts={"existing": 1})

    def test_retained_parent_indices_follow_threads_and_final_sort(self):
        # Two batches, a recursive frame and an unselected intermediate caller.
        rows = [(1, 0, 10), (1, 8, 12), (1, 0, 13), (1, 1, 14), (1, 9, 15), (1, 1, 16),
                (2, 4, 5), (2, 12, 11), (2, 13, 17), (2, 5, 18)]
        data = trace(rows, "wall")
        plain = method_trace.parse(data, "example.app")
        linked = method_trace.parse(data, "example.app", with_parents=True)
        self.assertEqual([e.pop("parent") for e in linked["events"]], [None, None, 1, 2])
        self.assertEqual(linked, plain)

    def test_clock_reversal_does_not_change_parentage(self):
        data = trace([(1, 0, 9), (1, 4, 4), (1, 5, 5), (1, 1, 11)], "wall")
        result = method_trace.parse(data, "example.app", with_parents=True)
        self.assertEqual(result["clock_regressions"], 1)
        self.assertEqual([e["parent"] for e in result["events"]], [None, 1])
        self.assertIsNone(result["events"][0]["duration_us"])

    def test_malformed_data(self):
        data = trace([(1, 0, 1, 2), (1, 1, 2, 4)])
        for bad in (b"", b"SLOW", data[:20], data[:-29], data[:-14], data[:-1], data + b" ",
                    data.replace(b"pid=511", b"pid=x"), data.replace(b"pid=511", b"pid=511\npid=2"),
                    data.replace(b"clock=dual", b"clock=wall"), data.replace(b"vm=art", b"vm=x"),
                    data.replace(b"0x4", b"0x0"), data.replace(b"0x4", b"0x3"),
                    data.replace(b"*methods", b"*bogus"), data.replace(b"SLOW", b"none"),
                    data.replace(b"SLOW\x03", b"SLOW\x02"), data.replace(b"\x0e\x00", b"\x0f\x00"),
                    trace([(1, 3, 0, 0)]), trace([(1, 48, 0, 0)]), trace([(3, 0, 0, 0)])):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                method_trace.parse(bad, "example.app")
        with self.assertRaises(ValueError):
            method_trace.parse(data, "")


if __name__ == "__main__":
    unittest.main()
