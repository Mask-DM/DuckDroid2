# SPDX-License-Identifier: GPL-2.0-only
"""Application verification is independent of an optional application-owned receipt."""

import contextlib
import gzip
import io
import json
from pathlib import Path
import tempfile
import unittest

import duck
from art import dex, exit_diagnostics


PACKAGE = "org.example.probe"
APP = "ok\tobject:1:org/example/RealApp"
PROGRESS = "EJSPVCBMAO"
REPLIES = "\n".join((
    PROGRESS + APP, "ok\tobject:2:android/app/ContextImpl",
    "ok\tstring:" + PACKAGE.encode("utf-16-be").hex(), APP, "",
))
DONE = "DUCK_ART_APPLICATION_ONCREATE_OK\n"


class DuckTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.logs = Path(tmp.name)
        self.report = dict(package=PACKAGE, worker_exit=0, application_verified=False)

    def read(self, replies=REPLIES, log=DONE, expect=None):
        (self.logs / "replies.txt").write_bytes(replies.encode())
        (self.logs / "worker.log").write_bytes(log.encode())
        duck.read_result(self.logs, self.report, expect)

    def test_current_application(self):
        for markers in (PROGRESS, "EJSPVCBNMAO", "EJSPVCBTMAO", "EJSPVCBNTLMAO"):
            self.read(REPLIES.replace(PROGRESS, markers), "receipt=42\n" + DONE, "receipt=42")
            self.assertTrue(self.report["application_verified"])
            self.assertEqual(self.report["progress"], markers)
            self.assertEqual(self.report["application"], "org.example.RealApp")
            self.assertTrue(self.report["expected_line_observed"])

    def test_identity_mismatch(self):
        for bad in (REPLIES.replace(PROGRESS, ""), REPLIES.replace("object:1", "object:3", 1),
                    REPLIES.replace("ContextImpl", "Application"), REPLIES.replace("string:", "string:0"),
                    REPLIES.replace("MAO", "MAD"), REPLIES + "ok\n", ""):
            with self.subTest(replies=bad), self.assertRaises(RuntimeError):
                self.read(bad)
            self.assertFalse(self.report["application_verified"])

    def test_receipt_does_not_substitute_for_oncreate(self):
        with self.assertRaisesRegex(RuntimeError, "onCreate"):
            self.read(log="receipt=42\n", expect="receipt=42")
        self.assertFalse(self.report["application_verified"])

    def test_partial_line_does_not_match(self):
        with self.assertRaisesRegex(RuntimeError, "Expected output"):
            self.read(log="receipt=420\n" + DONE, expect="receipt=42")
        self.assertTrue(self.report["application_verified"])
        self.assertFalse(self.report["expected_line_observed"])

    def test_failure_despite_replies(self):
        self.report["worker_exit"] = 1
        with self.assertRaisesRegex(RuntimeError, "UnsatisfiedLinkError"):
            self.read(log=DONE + 'Exception in thread "main" java.lang.UnsatisfiedLinkError\n')
        self.assertFalse(self.report["application_verified"])

    def test_termination(self):
        self.report["worker_exit"] = 137
        with self.assertRaisesRegex(RuntimeError, "signal 9"):
            self.read("EJSPVCBT", "exec: guest terminated by signal 9\ninternal detail\n")
        self.assertEqual(self.report["progress"], "EJSPVCBT")

    def test_namespace_denied(self):
        self.report["worker_exit"] = 1
        with self.assertRaisesRegex(RuntimeError, "unshare:"):
            self.read("", "unshare: Operation not permitted")

    def test_limit_is_in_bytes(self):
        with self.assertRaisesRegex(RuntimeError, "Oversized"):
            self.read("界" * 21846)

    def test_invalid_backends_and_options(self):
        serial = ["--serial", "emulator-1234"]
        env = ["--android-env", "root"]
        for flags in ([], serial + env, env + ["--peer-so", "probe.so"],
                      serial + ["--expect-line", "app"], env + ["--adb", "adb"],
                      serial + ["--timeout", "0"], env + ["--expect-line", "\na"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    duck.arguments(["apk", "app.apk"] + flags)
                self.assertEqual(error.exception.code, 2)


class InstructionTraceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.left = Path(tmp.name) / "左 边"
        self.right = Path(tmp.name) / "right"
        self.left.mkdir()
        self.right.mkdir()

    @staticmethod
    def row(index=0, offset=0, asm="nop", writes="{}", *, base=0x1000, note="{}"):
        return (f'{index:x}\t0x{base + offset:<12x}\t0x{offset:<8x}\t"{asm}"\t'
                f'{"{}":<28}\t{writes:<28}\t{note}\n')

    def report(self, *args, expected=0):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = duck.main(["trace", *map(str, args)])
        self.assertEqual(result, expected, stdout.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertIs(report["ok"], expected == 0)
        self.assertEqual(report["action"], "trace")
        return report

    def test_summary(self):
        body = [(12, "b.ne #0x1008"), (8, "bic x0, x0, x1")] * 6
        body += [(16, "blr x8"), (20, "cbz w3, #0x1018"), (24, "tbz w3, #0, #0x101c"),
                 (28, "ret"), (32, ".word 0x12345678")]
        note = json.dumps(dict(syscall="getpid", args=["0x0"] * 6))
        data = "".join(self.row(i, off, asm) for i, (off, asm) in enumerate(body))
        (self.left / "code.log").write_text(data + self.row(len(body), 36, "svc #0", note=note))
        report = self.report("summary", self.left)
        self.assertEqual(report["instructions"], 18)
        self.assertEqual(report["unique_offsets"], 8)
        self.assertEqual(report["branches"], 10)
        self.assertEqual(report["hot_offsets"][:2], [dict(offset="0x8", count=6), dict(offset="0xc", count=6)])
        self.assertEqual(report["hot_branches"][0], dict(offset="0xc", count=6))

    def test_offset_and_length(self):
        left, right = self.left / "code.log", self.right / "code.log"
        left.write_text(self.row() + self.row(1, 4))
        right.write_text(self.row(base=0x2000) + self.row(1, 4, base=0x2000))
        same = self.report("diff", self.left, self.right)
        self.assertTrue(same["equal"])
        self.assertIsNone(same["first_difference"])
        right.write_text(self.row() + self.row(1, 8) + self.row(2, 12))
        result = self.report("diff", self.left, self.right)
        self.assertFalse(result["equal"])
        self.assertEqual((result["left_instructions"], result["right_instructions"]), (2, 3))
        self.assertEqual(result["first_difference"], dict(index=1, kind="offset", left_offset="0x4",
                                                        right_offset="0x8"))
        details = ("--register", "X1", "--show-values")
        self.assertEqual(self.report("diff", self.left, self.right, *details)["first_difference"],
                         result["first_difference"])
        right.write_text(self.row())
        for a, b, x, y in ((self.left, self.right, "0x4", None), (self.right, self.left, None, "0x4")):
            report = self.report("diff", a, b, "--writes")
            self.assertEqual(report["first_difference"], dict(index=1, kind="length", left_offset=x, right_offset=y))
            self.assertEqual(self.report("diff", a, b, *details)["first_difference"], report["first_difference"])

    def threaded(self, directory, rows, compressed=False):
        code, markers = [], []
        previous = None
        for index, (tid, offset, writes) in enumerate(rows):
            if tid != previous:
                markers.append(f"{index:x}\t{tid:#x}\n")
                previous = tid
            code.append(self.row(index, offset, writes=json.dumps(writes), base=0))
        for name, lines in (("code.log", code), ("threads.tsv", markers)):
            data = "".join(lines).encode("ascii")
            if compressed:
                (directory / (name + ".gz")).write_bytes(gzip.compress(data))
            else:
                (directory / name).write_bytes(data)

    def test_thread_order_and_registers(self):
        # A resumes after B on the left, while B runs to completion first on the right.
        a, b = 0, 0xffffffff
        first = (a, 0, {"W2": "0x1"})
        other = (b, (1 << 64) - 4, {"W2": "0x21"})
        self.threaded(self.left, (first, other, (a, 8, {"W2": "0x0", "X0": "0x54321"})))
        self.threaded(self.right, (other, (a, 0, {"W2": "0x01"}), (a, 8, {})), True)
        args = ("diff", self.left, self.right)
        default = self.report(*args)
        report = self.report(*args, "--by-thread")
        self.assertTrue(report["equal"])
        self.assertEqual(report["global_first_difference"], default["first_difference"])
        self.assertEqual(report["first_schedule_difference"], dict(index=0, left_tid=a, right_tid=b))
        self.assertEqual((report["global_offset_differences"], report["schedule_differences"]), (2, 2))
        self.assertEqual([t["tid"] for t in report["threads"]], [a, b])
        self.assertIsNone(report["threads"][0]["write_differences"])
        writes = self.report(*args, "--by-thread", "--writes")
        self.assertFalse(writes["equal"])
        self.assertNotIn("0x54321", json.dumps(writes))
        self.assertEqual(writes["threads"][0]["write_differences"], 1)
        self.assertEqual(writes["threads"][0]["first_difference"]["registers"], ["W2", "X0"])
        selected = self.report(*args, "--by-thread", "--register", "w2", "--show-values")
        self.assertTrue(selected["threads"][1]["equal"])
        self.assertEqual(selected["threads"][0]["first_difference"], dict(
            index=1, left_index=2, right_index=2, kind="writes", left_offset="0x8", right_offset="0x8",
            registers=["W2"], values={"W2": {"left": "0x0", "right": None}}))

    def test_thread_lengths_and_global_order(self):
        self.threaded(self.left, [(1, 0, {}), (2, 4, {}), (1, 8, {})])
        self.threaded(self.right, [(1, 0, {}), (1, 4, {}), (3, 8, {})])
        for x, y, missing in ((self.left, self.right, "right_index"), (self.right, self.left, "left_index")):
            report = self.report("diff", x, y, "--by-thread")
            self.assertFalse(report["equal"])
            self.assertIsNone(report["global_first_difference"])
            a, b, c = report["threads"]
            self.assertEqual(a["offset_differences"], 1)
            self.assertEqual(a["first_difference"]["index"], 1)
            self.assertEqual({a["first_difference"][f"{side}_index"] for side in ("left", "right")}, {1, 2})
            self.assertEqual(b["first_difference"]["kind"], "length")
            self.assertIsNone(b["first_difference"][missing])
            self.assertEqual((a["unpaired"], b["unpaired"], c["unpaired"]), (0, 1, 1))

    def test_thread_queue_and_long_switches(self):
        from unittest.mock import patch
        # A small persistent lag should never spill already paired rows.
        block = [(9, 4, {"X1": "0x12"})] * 18000
        other = [(11, 8, {})] * 16
        self.threaded(self.left, block + other)
        self.threaded(self.right, other + block + [(12, 12, {})], True)
        with patch("insn_report._THREAD_BLOCK", len(other) + 1), \
                patch("sqlite3.connect", side_effect=AssertionError("unexpected spill")):
            report = self.report("diff", self.left, self.right, "--writes", "--by-thread")
            reverse = self.report("diff", self.right, self.left, "--writes", "--by-thread")
        self.assertEqual(reverse["threads"][2]["first_difference"]["left_index"], 18016)
        a, b, c = report["threads"]
        self.assertTrue(a["equal"] and b["equal"])
        self.assertEqual(c["first_difference"]["right_index"], 18016)
        self.assertEqual(c["unpaired"], 1)
        self.assertEqual((report["left_instructions"], report["right_instructions"]), (18016, 18017))

    def test_thread_spill(self):
        import sqlite3
        from unittest.mock import patch
        first = [(1, i * 4, {"X1": hex(i)}) for i in range(11)]
        other = [(2, 8, {})] * 10
        self.threaded(self.left, first + other)
        self.threaded(self.right, other + first[:7] + [(1, 28, {})] + first[8:-1], True)
        args = ("--by-thread", "--register", "X1", "--show-values")
        with patch("insn_report._THREAD_BLOCK", 3):
            for a, b, left, right in ((self.left, self.right, 7, 17), (self.right, self.left, 17, 7)):
                thread, second = self.report("diff", a, b, *args)["threads"]
                self.assertTrue(second["equal"])
                self.assertEqual((thread["write_differences"], thread["unpaired"]), (1, 1))
                diff = thread["first_difference"]
                self.assertEqual((diff["index"], diff["left_index"], diff["right_index"]), (7, left, right))
                self.assertEqual(diff["values"]["X1"], dict(left="0x7" if left == 7 else None,
                                                           right="0x7" if right == 7 else None))
            with patch("sqlite3.connect", side_effect=sqlite3.OperationalError("no space")):
                error = self.report("diff", self.left, self.right, *args, expected=1)
                self.assertIn("no space", error["error"])

    def test_invalid_thread_table(self):
        self.threaded(self.left, [(1, 4, {}), (2, 12, {})])
        self.threaded(self.right, [(2, 8, {}), (3, 16, {})], True)
        table = self.left / "threads.tsv"
        valid = table.read_bytes()
        args = ("diff", self.left, self.right, "--by-thread")
        table.unlink()
        self.assertIn("threads.tsv", self.report(*args, expected=1)["error"])
        for tail in (b"", b"1\t0x0\n", b"0\t0x100000000\n", b"0\t0x1", b"0\t1\n", b"0\t0x1\n0\t0x2\n",
                     b"0\t0x1\n1\t0x1\n", b"0\t0x1\n2\t0x2\n", valid + b"0\t0x3\n"):
            table.write_bytes(tail)
            self.assertIn("threads.tsv", self.report(*args, expected=1)["error"])
        table.write_bytes(valid)
        extra = self.left / "threads.tsv.gz"
        extra.write_bytes(gzip.compress(valid))
        self.assertIn("exactly one", self.report(*args, expected=1)["error"])
        table.unlink()
        self.assertIn("compression", self.report(*args, expected=1)["error"])
        extra.unlink()
        table.write_bytes(valid)
        for name in ("threads.tsv.gz", "code.log.gz"):
            path = self.right / name
            saved = path.read_bytes()
            path.write_bytes(saved[:-2])
            self.assertIn(name, self.report(*args, expected=1)["error"])
            path.write_bytes(saved)

    def test_register_filter_api(self):
        import insn_report
        for flags in (dict(registers=["Q0"]), dict(writes=True, registers=["X1"]), dict(show_values=True)):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                insn_report.compare(self.left, self.right, **flags)
        self.assertEqual(insn_report.selected_registers(False, ["x1", "X1"], True), {"X1"})

    def test_call_lr_observations(self):
        args = ("diff", self.left, self.right, "--register", "lr")
        key = "call_lr_matches_pc_plus_4"
        left, right = self.left / "code.log", self.right / "code.log"
        left.write_text(self.row(offset=8, asm="blr x9", writes='{"LR":"0x100c"}'))
        right.write_text(self.row(offset=8, asm="bl #0x2080", writes='{"LR":"0x2020"}', base=0x2000))
        self.assertNotIn(key, self.report(*args)["first_difference"])
        shown = self.report(*args, "--show-values")["first_difference"]
        self.assertEqual(shown["values"]["LR"], dict(left="0x100c", right="0x2020"))
        self.assertEqual(shown[key], dict(left=True, right=False))

        # Relocation changes the raw write even when both observations match.
        right.write_text(self.row(offset=8, asm="bl #0x2080", writes='{"LR":"0x200c"}', base=0x2000))
        self.assertEqual(self.report(*args, "--show-values")["first_difference"][key],
                         dict(left=True, right=True))
        left.write_text(self.row(asm="bl #0x10", writes='{"LR":"0x0"}', base=0xfffffffffffffffc))
        right.write_text(self.row(asm="blr x9"))
        self.assertEqual(self.report(*args, "--show-values")["first_difference"][key],
                         dict(left=True, right=None))
        left.write_text(self.row(asm="mov x30, x9", writes='{"LR":"0x1004"}'))
        self.assertNotIn(key, self.report(*args, "--show-values")["first_difference"])

    def test_threaded_call_lr_observations(self):
        from unittest.mock import patch
        (self.left / "threads.tsv").write_text("0\t0x1\n1\t0x2\n")
        (self.right / "threads.tsv").write_text("0\t0x2\n1\t0x1\n")
        (self.left / "code.log").write_text(
            self.row(0, 0, "blr x9", '{"LR":"0x1020"}') + self.row(1, 4, "bl #0x1100", '{"LR":"0x1008"}'))
        (self.right / "code.log").write_text(
            self.row(0, 4, "blr x9", '{"LR":"0x1030"}') + self.row(1, 0, "bl #0x1100", '{"LR":"0x1024"}'))
        with patch("insn_report._THREAD_BLOCK", 1):
            result = self.report("diff", self.left, self.right, "--by-thread", "--register", "LR", "--show-values")
        key = "call_lr_matches_pc_plus_4"
        self.assertNotIn(key, result["global_first_difference"])
        self.assertEqual([thread["first_difference"][key] for thread in result["threads"]],
                         [dict(left=False, right=False), dict(left=True, right=False)])

    def test_register_writes(self):
        (self.left / "code.log").write_text(self.row(writes='{"X0":"0x7101","W1":"0x1","SP":"0x0"}'))
        (self.right / "code.log").write_text(self.row(writes='{"W1":"0x01","X0":"0x7102"}'))
        args = ("diff", self.left, self.right)
        self.assertTrue(self.report(*args)["equal"])
        self.assertTrue(self.report(*args, "--register", "w1")["equal"])
        result = self.report(*args, "--register", "W1", "--register", "x0")
        self.assertEqual(result["first_difference"], dict(index=0, kind="writes", left_offset="0x0",
                                                        right_offset="0x0", registers=["X0"]))
        result = self.report(*args, "--writes")
        self.assertEqual(result["first_difference"]["registers"], ["SP", "X0"])
        self.assertNotIn("0x7101", json.dumps(result))

        shown = self.report(*args, "--show-values", "--register", "sp", "--register", "W1")
        self.assertEqual(shown["first_difference"]["values"], {"SP": {"left": "0x0", "right": None}})
        self.assertNotIn("0x7101", json.dumps(shown))
        self.assertIsNone(self.report(*args, "--show-values", "--register", "W1")["first_difference"])

    def test_selected_values_gzip(self):
        (self.left / "code.log").write_text(self.row(writes='{"X0":"0xffffffffffffffff"}'))
        right = self.right / "code.log.gz"
        with gzip.open(right, "wt") as out:
            out.write(self.row(writes='{"X0":"0x01","W3":"0x0"}'))
        args = ("diff", self.left, self.right, "--register", "X0", "--register", "W3", "--show-values")
        shown = self.report(*args)
        self.assertEqual(shown["first_difference"]["values"], {
            "X0": {"left": "0xffffffffffffffff", "right": "0x1"},
            "W3": {"left": None, "right": "0x0"},
        })
        # Even a useful first difference does not make a truncated trace valid.
        right.write_bytes(right.read_bytes()[:-4])
        bad = self.report(*args, expected=1)
        self.assertNotIn("first_difference", bad)

    def test_bad_input(self):
        self.report("summary", self.left, expected=1)
        good = self.row()
        for bad in ("", good[:-1], good + "\n", good + self.row(2), good + self.row(1, 4, base=0x2000),
                    self.row(offset=3), good.replace("\t", " ", 1), self.row(asm=""), self.row(asm="a" * 4096),
                    self.row(writes='{"W1":"0x100000000"}'), self.row(writes='{"X1":"0x1","X1":"0x1"}'),
                    self.row(writes='{"Q0":"0x0"}'), self.row(writes="[]"), self.row(note="{")):
            with self.subTest(length=len(bad)):
                (self.left / "code.log").write_text(bad)
                self.assertIn("code.log", self.report("summary", self.left, expected=1)["error"])

    def test_gzip_summary_and_diff(self):
        data = self.row(asm="ret") + self.row(1, 8, writes='{"X1":"0x2"}')
        (self.left / "code.log").write_text(data)
        compressed = self.right / "code.log.gz"
        compressed.write_bytes(gzip.compress(data.encode()))
        result = self.report("summary", self.right)
        self.assertEqual((result["instructions"], result["branches"]), (2, 1))
        self.assertTrue(self.report("diff", self.left, self.right, "--writes")["equal"])
        compressed.write_bytes(gzip.compress(data.replace("0x2", "0x3").encode()))
        diff = self.report("diff", self.right, self.left, "--register", "X1")["first_difference"]
        self.assertEqual((diff["index"], diff["kind"], diff["registers"]), (1, "writes", ["X1"]))
        self.assertEqual(list(self.right.iterdir()), [compressed])

    def test_ambiguous_log(self):
        for path in (self.left, self.right):
            (path / "code.log").write_text(self.row())
        (self.right / "code.log.gz").write_bytes(gzip.compress(self.row().encode()))
        for args in (("summary", self.right), ("diff", self.left, self.right)):
            self.assertIn("exactly one", self.report(*args, expected=1)["error"])

    def test_bad_gzip(self):
        code = self.left / "code.log.gz"
        valid = gzip.compress(self.row().encode(), mtime=0)
        # A reserved deflate block type, a corrupt CRC and a truncated footer.
        bad_block = valid[:10] + b"\x07" + valid[11:]
        bad_crc = valid[:-8] + bytes([valid[-8] ^ 1]) + valid[-7:]
        for bad in (b"bad header", bad_block, bad_crc, valid[:-1], gzip.compress(b""),
                    gzip.compress(self.row(asm="a" * 4096).encode()), gzip.compress(self.row(2).encode())):
            with self.subTest(length=len(bad)):
                code.write_bytes(bad)
                self.assertIn("code.log.gz", self.report("summary", self.left, expected=1)["error"])
        code.write_bytes(bad_crc)
        (self.right / "code.log.gz").write_bytes(gzip.compress(self.row(offset=4).encode()))
        # An early difference must not hide a bad trailer or misattribute its filename.
        for a, b in ((self.left, self.right), (self.right, self.left)):
            self.assertIn(str(code), self.report("diff", a, b, expected=1)["error"])

    def test_validate_past_difference(self):
        (self.left / "code.log").write_text(self.row())
        for data in ("", self.row(offset=8) + self.row(1) + "truncated"):
            (self.right / "code.log").write_text(data)
            self.report("diff", self.left, self.right, expected=1)

    def test_long_summary(self):
        unique = 262_145
        last = 4 * (unique - 1)
        with (self.left / "code.log").open("w") as stream:
            for index in range(unique):
                stream.write(self.row(index, 4 * index, "ret" if index == 0 else "nop"))
            for index, offset in enumerate((0, last, last), unique):
                stream.write(self.row(index, offset, "ret"))
        report = self.report("summary", self.left)
        self.assertEqual(report["instructions"], unique + 3)
        self.assertEqual(report["unique_offsets"], unique)
        self.assertEqual(report["branches"], 4)
        self.assertEqual(report["hot_offsets"],
                         [dict(offset=hex(last), count=3), dict(offset="0x0", count=2)] +
                         [dict(offset=hex(i * 4), count=1) for i in range(1, 9)])
        self.assertEqual(report["hot_branches"],
                         [dict(offset="0x0", count=2), dict(offset=hex(last), count=2)])
        self.assertEqual(list(self.left.iterdir()), [self.left / "code.log"])

    def test_summary_spill_boundaries(self):
        from unittest.mock import patch
        peak = (1 << 64) - 4
        data = "".join(self.row(i, off, "ret", base=0) for i, off in enumerate((peak, 4, peak, 4)))
        code = self.left / "code.log"
        code.write_text(data)
        with patch("insn_report._BATCH_OFFSETS", 1):
            report = self.report("summary", self.left)
            self.assertEqual(report["hot_offsets"], [dict(offset="0x4", count=2), dict(offset=hex(peak), count=2)])
            self.assertEqual(report["hot_branches"], report["hot_offsets"])
            self.assertEqual(report["unique_offsets"], 2)
            code.write_text(data + "truncated")
            self.assertIn("line 5", self.report("summary", self.left, expected=1)["error"])

    def test_summary_storage_error(self):
        import sqlite3
        from unittest.mock import patch
        (self.left / "code.log").write_text(self.row() + self.row(1, 4))
        limited = sqlite3.connect("")
        self.addCleanup(limited.close)
        limited.execute("PRAGMA max_page_count = 1")
        with patch("insn_report._BATCH_OFFSETS", 1), patch("sqlite3.connect", return_value=limited):
            self.assertIn("SQLite", self.report("summary", self.left, expected=1)["error"])
        with self.assertRaises(sqlite3.ProgrammingError):
            limited.execute("SELECT 1")

    def test_usage(self):
        for flags in (["--register", "Q0"], ["--writes", "--register", "X0"],
                      ["--show-values"], ["--writes", "--show-values"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    duck.arguments(["trace", "diff", "left", "right", *flags])
                self.assertEqual(error.exception.code, 2)


class ExitDiagnosticsTest(unittest.TestCase):
    # Shortened monitor stream. Keep the child stop separate from the main
    # group stop, which can precede the sender's syscall completion.
    source = ("exec: guest terminated by signal 9\n"
              "exec: guest_signal_source syscall=tgkill sender_pid=1 sender_tid=2 "
              "via_exec=0 target_pid=1 target_tid=2\n")
    rows = (
        "0 0 0 worker start observed 0 0",
        "0 0 0 worker execute started 0 0",
        "1 1 2 process fork created 3 2",
        "1 1 2 svc wait4 supported 0 1",
        "1 1 2 wait_result wait4 poll 0 3",
        "1 1 2 svc nanosleep supported 0 2",
        "2 3 3 process exec preparing 3 4",
        "4 3 3 svc openat supported 2 1",
        "1 1 2 process child_signal stopping 9 3",
        "2 3 0 process group_stop signaled 9 0",
        "2 3 3 process exec rejected 3 4",
        "1 1 2 svc kill supported 0 3",
        "1 1 0 process child signaled 9 3",
        "1 1 2 svc wait4 supported 0 4",
        "1 1 2 wait_result wait4 blocking 3 3",
        "1 1 4 svc read supported 0 5",
        "1 1 4 read_result read pipe 1 5",
        "1 1 0 process group_stop signaled 9 0",
        "1 1 2 svc tgkill supported 0 6",
        "1 1 2 signal tgkill accepted 9 2",
        "0 0 0 worker execute signaled 9 0",
    )

    def replay(self, rows=rows, source=source, gap=False):
        with tempfile.TemporaryDirectory() as directory:
            logs = Path(directory)
            (logs / "worker.log").write_text(source)
            with exit_diagnostics.timeline(logs):
                with (logs / "runtime.tsv").open("a") as stream:
                    for i, row in enumerate(rows, 1):
                        seq = i + (gap and i > 2)
                        stream.write(f"worker\t{seq}\t{i}\t" + row.replace(" ", "\t") + "\n")
            return exit_diagnostics.summarize(logs)

    def test_child_wait(self):
        result = self.replay()
        self.assertEqual(result["trigger"], "unknown")
        self.assertEqual(result["sender_reads"]["completed"], 0)
        self.assertEqual(result["sender_wait4"]["counts"], dict(empty=1, ready=1))
        child = result["last_sender_child"]
        self.assertEqual(child["last_exec"]["status"], "preparing")
        self.assertEqual(child["exec_after_stop"]["status"], "rejected")
        self.assertEqual(result["other_main_reads"]["positive_bytes"], {"pipe": 1})
        self.assertEqual(child["errors"], {"openat": 1})
        self.assertEqual(child["empty_polls"], 1)
        self.assertLess(child["last_empty_seq"], child["stop_request"]["seq"])
        self.assertLess(child["outcome"]["seq"], child["wait_return"]["seq"])
        self.assertEqual(child["wait_return"]["pid"], 3)
        self.assertLess(child["wait_return"]["seq"], result["group_stop_seq"])
        self.assertLess(result["group_stop_seq"], result["signal_seq"])

    def test_read_scope_and_stop_boundary(self):
        reads = ("1 1 4 svc read supported 0 33", "1 1 4 read_result read proc_maps 1 33")
        # Reads from another image may share the PID, TID and issue number.
        other = tuple("5" + row[1:] for row in reads)
        result = self.replay(self.rows[:-4] + reads + other + self.rows[-4:-3] + reads + self.rows[-3:])
        self.assertEqual(result["other_main_reads"]["positive_bytes"], {"pipe": 1, "proc_maps": 1})
        self.assertEqual(result["other_main_reads"]["completed"], 2)
        self.assertEqual(result["sender_reads"]["completed"], 0)

    def test_wait_any_identifies_only_positive_return(self):
        rows = [row[:-1] + "0" if "wait_result" in row else row for row in self.rows]
        child = self.replay(rows)["last_sender_child"]
        self.assertEqual(child["empty_polls"], 0)
        self.assertEqual(child["wait_return"]["pid"], child["pid"])
        self.assertIsNone(child["wait_return"]["requested"])

    def test_legacy_missing_results(self):
        omitted = ("wait_result", "child_signal", "process exec", "read_result")
        result = self.replay([r for r in self.rows if all(field not in r for field in omitted)])
        self.assertIsNone(result["other_main_reads"]["positive_bytes"])
        self.assertIsNone(result["sender_wait4"]["counts"])
        self.assertIsNone(result["last_sender_child"]["empty_polls"])
        self.assertNotIn("stop_request", result["last_sender_child"])

    def test_read_results(self):
        rows = ("1 1 2 svc read supported 0 7", "1 1 2 read_result read unclassified 24 7",
                "1 1 2 svc read supported 0 8", "1 1 2 read_result read unclassified 0 8",
                "1 1 2 svc pread64 supported 9 9", "1 1 2 app_file app_data pread_failed 9 9",
                "1 1 2 svc read supported 11 10", "1 1 2 read_result read unclassified -11 10")

        def reads(extra):
            return self.replay(self.rows[:2] + extra + self.rows[2:])["sender_reads"]

        result = reads(rows)
        self.assertEqual(result["counts"], dict(positive=1, zero=1, failed=2))
        self.assertEqual(result["recent"][2]["call"], "pread64")
        self.assertEqual([r["bytes"] for r in result["recent"]], [24, 0, None, None])
        self.assertEqual([r["errno"] for r in result["recent"]], [None, None, 9, 11])
        self.assertIsNone(reads(rows[:-1])["counts"])

    def test_unconfirmed(self):
        for source in ("", self.source * 2, self.source.replace("via_exec=0", "via_exec=1"),
                       self.source.replace("target_pid=1", "target_pid=4"),
                       self.source.replace("target_tid=2", "target_tid=4")):
            with self.subTest(source=source):
                self.assertEqual(self.replay(source=source)["attribution"], "unconfirmed")
        for missing in ("1 1 0 process group_stop", "signal tgkill"):
            result = self.replay([r for r in self.rows if missing not in r])
            self.assertEqual(result["attribution"], "unconfirmed")

    def test_pending_on_incomplete_timeline(self):
        rows = self.rows[:1] + ("1 1 1 svc_pending futex untimed 0 12",
                               "2 1 1 svc futex supported 0 12",
                               "1 1 2 svc futex supported 0 12",
                               "1 1 1 svc futex supported 0 11")
        result = self.replay(rows, source="")
        self.assertEqual(result["state"], "incomplete")
        self.assertEqual(result["rows"], len(rows))
        self.assertEqual(result["main_pending"], dict(seq=2, pid=1, tid=1, issue=12,
                                                      call="futex", deadline="untimed"))
        self.assertNotIn("main_pending", self.replay(rows + ("1 1 1 svc futex supported 0 12",)))
        self.assertNotIn("main_pending", self.replay(rows, gap=True))

    def test_incomplete(self):
        for rows in ((), self.rows[:-1], self.rows[1:], self.rows + self.rows[-1:]):
            self.assertEqual(self.replay(rows)["state"], "incomplete")
        self.assertEqual(self.replay(gap=True)["state"], "incomplete")

    def test_arguments(self):
        cmd = ["apk", "input.apk", "--diagnose-exit"]
        for flags in (["--android-env", "root"], ["--serial", "device", "--log-dir", "run"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    duck.arguments(cmd + flags)
                self.assertEqual(error.exception.code, 2)
        self.assertTrue(duck.arguments(cmd + ["--android-env", "root", "--log-dir", "run"]).diagnose_exit)


class DexArgumentsTest(unittest.TestCase):
    command = ["dex", "app.dex", "--android-env", "root", "--call"]

    def reject(self, *options, apk=False):
        command = ["dex", "app.apk", *self.command[2:]] if apk else self.command
        with self.subTest(options=options), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                duck.arguments(command + list(options))
            self.assertEqual(error.exception.code, 2)

    def test_static_calls(self):
        for options in (["pkg.Type.run()V"],
                        ["pkg.Type$Nested.map-abc(Ljava/lang/String;)I", "--args", "[null]"],
                        ["pkg.Type.sum(II)I", "--args", "[-2147483648,2147483647]"]):
            with self.subTest(options=options):
                self.assertEqual(duck.arguments(self.command + options).action, "dex")

    def test_construct_and_invoke(self):
        options = ["pkg.Type.add(I)I", "--args", "[7]", "--constructor", "(I)V", "--ctor-args", "[3]"]
        self.assertEqual(duck.arguments(self.command + options).action, "dex")

    def test_object_argument(self):
        value = {"new": "pkg.Type(I)V", "args": [4]}
        call = "pkg.Container.put(Lpkg/Type;)V"
        options = [call, "--args", json.dumps([value])]
        args = duck.arguments(self.command + options)
        self.assertEqual(args.parameters[0][1].owner, "pkg/Type")
        for bad in ({"new": "pkg.Type(I)V"}, {"new": "pkg.Type()I"},
                    {"new": "pkg.Type()V", "ignored": True}, {"new": 12}, {}):
            self.reject(call, "--args", json.dumps([bad]))
        self.reject("pkg.Type.run()V", "--ctor-args", "[]")

    def test_bound_context_and_named_value(self):
        call = "pkg.Reader.load(Landroid/content/Context;Ljava/io/File;I)V"
        args = duck.arguments(["dex", "app.apk", "--android-env", "root", "--bind", "--call", call,
                               "--let", 'dir={"call":"android.content.Context.getFilesDir()Ljava/io/File;",'
                                        '"on":"context"}',
                               "--args", '[{"ref":"context"},{"ref":"dir"},'
                                         '{"call":"pkg.Reader.uid(Landroid/content/Context;)I",'
                                         '"args":[{"ref":"context"}]}]'])
        self.assertTrue(args.bind)
        self.assertEqual(args.timeout, 300)
        self.assertEqual(args.bindings[0][1].on, "context")
        self.assertEqual(args.parameters[1][1].name, "dir")
        self.assertEqual(args.parameters[2][1].params[0][1].name, "context")
        self.reject(call, "--bind")
        self.reject("pkg.Reader.load(Landroid/content/Context;)V", "--args", '[{"ref":"context"}]')

    def test_application_references(self):
        method = ".read(Landroid/app/Application;Landroid/app/AppComponentFactory;)V"
        for phase, receiver, owner in (("attach", "application", "pkg.App"),
                                       ("create", "factory", "pkg.Factory")):
            with self.subTest(phase=phase):
                args = duck.arguments(["dex", "app.apk", "--android-env", "root", "--bind",
                                       "--application", phase, "--on", receiver, "--call", owner + method,
                                       "--let", 'alias={"ref":"factory"}',
                                       "--args", '[{"ref":"application"},{"ref":"alias"}]'])
                self.assertEqual(args.application, phase)
                self.assertEqual(args.receiver.name, receiver)
                self.assertEqual(args.bindings[0][1].name, "factory")
                self.assertEqual([value.name for _, value in args.parameters], ["application", "alias"])

    def test_application_options_require_explicit_lifecycle(self):
        call = "pkg.T.run()V"
        self.reject(call, "--bind", "--application", "attach")
        self.reject(call, "--application", "create", apk=True)
        self.reject(call, "--bind", "--application", "unknown", apk=True)
        for phase in ("attach", "create"):
            self.reject(call, "--bind", "--application", phase, "--plan", apk=True)
        for name in ("application", "factory"):
            self.reject(call, "--bind", "--on", name, apk=True)
            self.reject(call, "--bind", "--application", "attach", "--let",
                        name + '={"ref":"context"}', apk=True)

    def test_instance_factory_and_reused_receiver(self):
        args = duck.arguments(self.command + ["pkg.Type.combine(Lpkg/Type;)I",
            "--let", 'x={"call":"pkg.Type.create()Lpkg/Type;"}',
            "--let", 'alias={"ref":"x"}', "--on", "alias", "--args", '[{"ref":"x"}]'])
        self.assertEqual(args.timeout, 120)
        self.assertEqual(args.receiver.name, "alias")
        self.assertEqual(args.bindings[1][1].name, "x")
        self.assertTrue(dex._has_call(args.bindings))
        self.assertFalse(dex._has_call(args.parameters))

    def test_explicit_auto_slots(self):
        call = "pkg.Type.run(Ljava/lang/String;)V"
        self.reject(call, "--args", '[{"auto":true}]')
        for value in ('[]', '[{"auto":1}]', '[{"auto":true,"ref":"x"}]', '[{"auto":false}]'):
            self.reject(call, "--auto", "--args", value)
        args = duck.arguments(self.command + [call, "--auto"])
        self.assertIs(args.parameters[0][1], dex._AUTO)

    def test_reject_invalid_sources_before_execution(self):
        call = "pkg.Type.accept(I)V"
        for value in ({"call": "pkg.Type.voidResult()V"}, {"call": "pkg.Type.wide()J"},
                      {"ref": "unknown"}, {"call": "pkg.Type.f()I", "on": "missing"},
                      {"call": "pkg.Type.f()I", "ref": "x"}, {"call": 3}):
            self.reject(call, "--args", json.dumps([value]))
        for entry in ('context={"new":"pkg.Type()V"}', 'x={"ref":"x"}', 'x={"ref":"later"}',
                      'x={"call":"pkg.Type.f()V"}', '0={"new":"pkg.Type()V"}'):
            self.reject("pkg.Type.go()V", "--let", entry)
        ctor = 'x={"new":"pkg.Type()V"}'
        self.reject("pkg.Type.go()V", "--let", ctor, "--let", ctor)
        self.reject("pkg.Type.go()V", "--let", ctor, "--on", "x", "--constructor", "()V")
        self.reject("pkg.Type.go()V", "--let", 'n={"call":"pkg.Type.count()I"}', "--on", "n")

    def test_request_size_before_constructor(self):
        pair = "(Ljava/lang/String;Ljava/lang/String;)V"
        large = json.dumps(["a" * 1024, "b" * 1024])
        self.reject("pkg.Type.write" + pair, "--constructor", "()V", "--args", large)
        self.reject("pkg.Type.run()V", "--constructor", pair, "--ctor-args", large)
        self.reject("pkg.Type.run([Ljava/lang/String;)V", "--args", json.dumps([["z" * 2045]]))

    def test_invalid_descriptors(self):
        for call in ("pkg.Type.run", "pkg.Type.run(V)V", "pkg.Type.run()II",
                     "pkg.Type.run()Ljava/lang/String", "pkg.Type.run()[V"):
            self.reject(call)
        self.reject("pkg.Type.run()V", "--constructor", "()I")

    def test_field_options(self):
        getter = "pkg.T.read()I"
        self.reject(getter, "--init-args", "[1]")
        self.reject(getter, "--init-field", "--let", 't={"new":"pkg.T()V"}', "--on", "t")
        self.reject("pkg.T.read()V", "--init-field")
        self.reject("pkg.T.read(I)I", "--init-field")
        for values in ("[]", "null", "[1,2]", "{{"):
            self.reject(getter, "--init-field", "--init-args", values)

    def test_bad_values_and_arity(self):
        for value in ("[", "7", "[]", "[1,2]", "[2147483648]", "[-2147483649]", "[true]"):
            self.reject("pkg.Type.add(I)I", "--args", value)
        self.reject("pkg.Type.add(I)I")
        for value in ("{}", "[]", "[128]", "[-129]"):
            self.reject("pkg.Type.run()V", "--constructor", "(B)V", "--ctor-args", value)


class DexSourceTest(unittest.TestCase):
    def args(self, *options):
        return duck.arguments(["dex", "app.apk", "--android-env", "root", "--call", *options])

    def test_recursive_sources_and_explicit_arguments(self):
        args = self.args("pkg.Reader.read(Landroid/content/res/Resources;I)V", "--bind", "--auto",
                         "--args", '[{"auto":true},17]')
        replies = {
            ("method-kind", *args.target): "instance",
            ("object-sources", "pkg/Reader"): "<init>(Lpkg/Session;)V",
            ("object-sources", "pkg/Session"): "create(Landroid/content/Context;)Lpkg/Session;",
            ("instance-method", "android/content/Context", "getResources",
             "()Landroid/content/res/Resources;"): "",
        }
        report = {}
        receiver, params, _ = dex._plan(lambda *key: replies[key], args, report)
        factory = receiver.params[0][1]
        self.assertEqual(factory.target[1], "create")
        self.assertEqual(factory.params[0][1].name, "context")
        self.assertEqual(params[0][1].on, "context")
        self.assertEqual(params[1], ("I", "11"))
        self.assertEqual([s["slot"] for s in report["plan"]],
                         ["receiver", "receiver.<init>[0]", "receiver.<init>[0].create[0]", "arg[0]"])

    def test_reject_before_any_execution(self):
        for source, error in [("", "no automatic source"), ("<init>(Lpkg/T;)V", "cyclic"),
                              ("<init>()V\tINSTANCE", "ambiguous"), ("<init>(I)V", "explicit value"),
                              ("create()Lpkg/X;", "invalid ART object source"),
                              ("<init>(Landroid/content/Context;)V", "requires --bind")]:
            args = self.args("pkg.T.run()V", "--auto", "--let", 'x={"new":"pkg.X()V"}')
            log = io.BytesIO()
            replies = ("ok\nok\tinstance\nok\t" + source + "\n").encode()
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, error):
                dex._invoke(args, self.worker(log, replies), {})
            self.assertEqual(log.getvalue().splitlines(), [
                b"input-class\tpkg/T", b"method-kind\tpkg/T\trun\t()V", b"object-sources\tpkg/T"])

    @staticmethod
    def worker(log, replies):
        return type("Worker", (), dict(stdin=log, stdout=io.BytesIO(replies)))()

    def test_plan_does_not_read_singleton_or_run_let(self):
        args = self.args("pkg.T.run()V", "--plan", "--let", 'x={"new":"pkg.X()V"}')
        log, report = io.BytesIO(), {}
        dex._invoke(args, self.worker(log, b"ok\nok\tinstance\nok\tINSTANCE\n"), report)
        self.assertTrue(report["plan_only"])
        self.assertEqual(report["plan"][0]["source"], "INSTANCE")
        self.assertEqual(len(log.getvalue().splitlines()), 3)

    @staticmethod
    def bound_replies(application, *results):
        replies = ("object:2:android/app/ContextImpl", application,
                   "string:" + PACKAGE.encode("utf-16-be").hex(), *results)
        return "".join("ok" + ("\t" + value if value else "") + "\n" for value in replies).encode()

    def test_bound_preview_keeps_package_without_application(self):
        args = self.args("pkg.T.read(Landroid/content/Context;)V", "--bind", "--plan")
        log, report = io.BytesIO(), {"package": PACKAGE}
        replies = self.bound_replies("null", "", "static")
        dex._invoke(args, self.worker(log, replies), report)
        self.assertTrue(report["plan_only"])
        self.assertFalse(report["application_created"])
        self.assertEqual(report["plan"][0]["source"], "context")
        self.assertEqual(log.getvalue().splitlines()[-1],
                         b"method-kind\tpkg/T\tread\t(Landroid/content/Context;)V")

    def test_lifecycle_handles_and_default_components(self):
        call = "pkg.T.choose(Landroid/app/Application;Landroid/app/AppComponentFactory;)Ljava/lang/Object;"
        for stage, declared, app, factory, return_app in [
                ("attach", "pkg.App\tpkg.Factory", "pkg/SelectedApp", "pkg/Factory", True),
                ("create", "\t", "android/app/Application", "android/app/AppComponentFactory", False)]:
            with self.subTest(stage=stage):
                args = self.args(call, "--bind", "--application", stage, "--args",
                                 '[{"ref":"application"},{"ref":"factory"}]')
                application, component = "object:1:" + app, "object:3:" + factory
                log, report = io.BytesIO(), {"package": PACKAGE}
                replies = self.bound_replies(application, stage + "\t" + declared, component, "", "",
                                             application if return_app else component)
                result = dex._invoke(args, self.worker(log, replies), report)
                self.assertTrue(report["application_verified"])
                self.assertEqual(report["application_stage"], stage)
                self.assertIs(report["on_create_completed"], stage == "create")
                self.assertEqual([report["declared_application"], report["declared_component_factory"]],
                                 [value or None for value in declared.split("\t")])
                self.assertEqual(report["application"], app.replace("/", "."))
                self.assertEqual(report["component_factory"], factory.replace("/", "."))
                self.assertEqual(result["type"], report["application" if return_app else "component_factory"])
                self.assertIs(report["returned_application"], return_app)
                self.assertIs(report["returned_component_factory"], not return_app)
                self.assertFalse(report["returned_package_context"])
                commands = log.getvalue().splitlines()
                self.assertEqual(commands[3:5], [b"application-state", b"component-factory"])
                self.assertEqual(commands[-1].decode().split("\t"), ["call", *args.target, "object:1", "object:3"])

    def test_session_failure_logs_do_not_publish_objects(self):
        report = {"application_verified": False}
        marker = "DUCK_ART_COMPONENT_FACTORY declared=pkg.Factory selected=pkg.Factory classLoader=loader"
        header = ("unrelated app output\n" + marker + "\nDUCK_ART_APPLICATION_ONCREATE_OK\n").encode()
        detail = ["exec: guest terminated by signal 9", "exec: guest_signal_source syscall=tgkill"]
        dex._startup_diagnostics(header, detail, report)
        self.assertEqual(report, {"application_verified": False, "guest_signal": 9,
                                  "guest_signal_source": "syscall=tgkill",
                                  "startup_log": [marker, "DUCK_ART_APPLICATION_ONCREATE_OK"]})

    def test_lifecycle_mismatch_stops_before_target(self):
        args = self.args("pkg.T.run()V", "--bind", "--application", "attach")
        for stage, app, factory in [("create", "1", "3"), ("attach", "1", "1"),
                                    ("attach", "2", "3"), ("attach", "1", "2")]:
            with self.subTest(stage=stage, app=app, factory=factory):
                log, report = io.BytesIO(), {"package": PACKAGE}
                replies = self.bound_replies(f"object:{app}:pkg/App", stage + "\tpkg.App\tpkg.Factory",
                                             f"object:{factory}:pkg/Factory", "", "", "0")
                error = "lifecycle stage" if stage == "create" else "repeated"
                with self.assertRaisesRegex(RuntimeError, error):
                    dex._invoke(args, self.worker(log, replies), report)
                self.assertFalse(report.get("application_verified"))
                self.assertNotIn(b"input-class", log.getvalue())

    def test_lifecycle_sources_use_verified_session_references(self):
        call = ("pkg.App.inspect(Landroid/app/Application;Lpkg/App;Landroid/app/AppComponentFactory;"
                "Lpkg/Factory;Landroid/content/Context;)V")
        args = self.args(call, "--bind", "--application", "attach", "--auto")
        replies = {
            ("method-kind", *args.target): "instance",
            ("object-sources", "pkg/App"): "@application",
            ("object-sources", "android/app/Application"): "@application",
            ("object-sources", "android/app/AppComponentFactory"): "@factory",
            ("object-sources", "pkg/Factory"): "@factory",
        }
        report = {"application_verified": True}
        receiver, params, _ = dex._plan(lambda *key: replies[key], args, report)
        expected = ["application", "application", "application", "factory", "factory", "context"]
        self.assertEqual([receiver, *(v for _, v in params)], [dex._Reference(name) for name in expected])
        self.assertEqual([s["source"] for s in report["plan"]], expected)

    def test_lifecycle_sources_require_matching_verified_instance(self):
        for source, options, verified in [
                ("@application", [], True), ("@factory", [], True),
                ("@application", ["--application", "attach"], False),
                ("@factory", ["--application", "create"], False),
                ("@unavailable", ["--application", "create"], True)]:
            args = self.args("pkg.T.run()V", "--bind", "--auto", *options)
            replies = {("method-kind", *args.target): "instance", ("object-sources", "pkg/T"): source}
            error = "matching live instance" if source == "@unavailable" else "missing verified lifecycle objects"
            with self.subTest(source=source, options=options), self.assertRaisesRegex(ValueError, error):
                dex._plan(lambda *key: replies[key], args, {"application_verified": verified})

    def test_live_singleton_and_null_factory(self):
        args = self.args("pkg.T.run()I", "--auto")
        log = io.BytesIO()
        replies = b"ok\nok\tinstance\nok\tINSTANCE\nok\tobject:b:pkg/T\nok\t15\n"
        self.assertEqual(dex._invoke(args, self.worker(log, replies), {}), 21)
        self.assertIn(b"read-field\tpkg/T\tINSTANCE\tLpkg/T;\ninstance-call\tpkg/T\trun\t()I\tb\n",
                      log.getvalue())
        for source, prefix in ((b"INSTANCE", b""), (b"getInstance()Lpkg/T;", b"ok\nok\n")):
            log = io.BytesIO()
            replies = b"ok\nok\tinstance\nok\t" + source + b"\n" + prefix + b"ok\tnull\n"
            with self.subTest(source=source), self.assertRaisesRegex(RuntimeError, "returned null"):
                dex._invoke(args, self.worker(log, replies), {})
            self.assertNotIn(b"instance-call", log.getvalue())

    def test_explicit_receiver_and_null_preserved(self):
        args = self.args("pkg.T.run(Ljava/lang/String;)V", "--auto",
                         "--constructor", "()V", "--args", "[null]")
        receiver, params, _ = dex._plan(lambda *key: "instance", args, {})
        self.assertEqual(receiver, args.receiver)
        self.assertEqual(params[0][1], "null")
        with self.assertRaisesRegex(ValueError, "static method"):
            dex._plan(lambda *key: "static", args, {})

    def test_field_writer_selection(self):
        args = self.args("pkg.T.read()I", "--init-field", "--init-args", "[17]")
        site = dict(name="load", signature="(I)V", source="arg[0]", rejected="")
        flow = dict(field="value", type="I", writes=[site])
        self.assertEqual(dex._field_writer(args, flow), (("pkg/T", "load", "(I)V"), [("I", "11")]))
        for writes, problem in (([], "No direct writer"), ([site, dict(site, name="init")], "Ambiguous"),
                                ([dict(site, rejected="wrong receiver")], "wrong receiver"),
                                ([dict(site, signature="(I)I")], "Invalid DEX field writer")):
            with self.subTest(writes=writes), self.assertRaisesRegex(ValueError, problem):
                dex._field_writer(args, dict(flow, writes=writes))
        args = self.args("pkg.T.read()F", "--init-field", "--init-args", "[1e100]")
        with self.assertRaisesRegex(ValueError, "Invalid --init-args"):
            dex._field_writer(args, dict(flow, type="F", writes=[dict(site, signature="(F)V")]))

    def test_field_writer_same_receiver_and_object_identity(self):
        for returned, same in (("c", True), ("cc", False)):
            args = self.args("pkg.T.read()Lpkg/V;", "--init-field")
            args.initializer = (("pkg/T", "fill", "(Lpkg/V;)V"), [("Lpkg/V;", dex._AUTO)])
            log, report = io.BytesIO(), {}
            responses = (b"ok\nok\tinstance\nok\t<init>()V\nok\nok\t<init>()V\n"
                         b"ok\nok\tobject:b:pkg/T\nok\nok\tobject:c:pkg/V\nok\t0\n"
                         + f"ok\tobject:{returned}:pkg/V\n".encode())
            with self.subTest(returned=returned):
                self.assertEqual(dex._invoke(args, self.worker(log, responses), report), {"type": "pkg.V"})
                self.assertEqual(report["plan"][1]["slot"], "writer.fill[0]")
                self.assertTrue(report["writer_completed"])
                self.assertIs(report["same_object_as_writer_arg"], same)
                self.assertEqual(log.getvalue().splitlines()[-2:], [
                    b"instance-call\tpkg/T\tfill\t(Lpkg/V;)V\tb\tobject:c",
                    b"instance-call\tpkg/T\tread\t()Lpkg/V;\tb"])

    def test_field_plan_stops_before_constructor_and_writer(self):
        args = self.args("pkg.T.read()I", "--init-field", "--plan", "--init-args", "[7]")
        args.initializer = (("pkg/T", "fill", "(I)V"), [("I", "7")])
        log, report = io.BytesIO(), {}
        dex._invoke(args, self.worker(log, b"ok\nok\tinstance\nok\t<init>()V\nok\n"), report)
        self.assertTrue(report["plan_only"])
        self.assertNotIn("writer_completed", report)
        self.assertEqual(log.getvalue().splitlines()[-1], b"instance-method\tpkg/T\tfill\t(I)V")

    def test_field_writer_failure_stops_before_getter(self):
        args = self.args("pkg.T.read()I", "--init-field", "--init-args", "[7]")
        args.initializer = (("pkg/T", "fill", "(I)V"), [("I", "7")])
        log, report = io.BytesIO(), {}
        replies = (b"ok\nok\tinstance\nok\t<init>()V\nok\nok\nok\tobject:b:pkg/T\n"
                   b"thrown\tobject:c:java/lang/IllegalArgumentException\n")
        with self.assertRaisesRegex(RuntimeError, "IllegalArgumentException"):
            dex._invoke(args, self.worker(log, replies), report)
        self.assertNotIn("writer_completed", report)
        self.assertEqual(log.getvalue().splitlines()[-1], b"instance-call\tpkg/T\tfill\t(I)V\tb\t7")

    def test_field_requires_concrete_constructor(self):
        args = self.args("pkg.T.read()I", "--init-field")
        args.initializer = (("pkg/T", "fill", "(I)V"), [("I", dex._AUTO)])
        for factory in ("INSTANCE", "create()Lpkg/T;"):
            with self.subTest(factory=factory), self.assertRaisesRegex(ValueError, "exact class constructor"):
                dex._plan(lambda op, *rest: "instance" if op == "method-kind" else factory, args, {})

    def test_limit_branching_and_depth(self):
        args = self.args("pkg.T.run()V", "--auto")
        for count in (1, 16):
            def lookup(op, owner, *unused):
                if op == "method-kind":
                    return "instance"
                level = int(owner[5:] or 0)
                child = f"Lpkg/T{level+1};" * count if level < (20 if count == 1 else 2) else ""
                return f"<init>({child})V"
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "limit exceeded"):
                dex._plan(lookup, args, {})


class DexProtocolTest(unittest.TestCase):
    def test_malformed_results(self):
        for kind, reply in (("I", "f" * 17), ("V", "1"), ("[I", "array:1:S:1"),
                            ("Ljava/lang/Object;", "object:"),
                            ("Ljava/lang/String;", "string:123")):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                dex._result(None, kind, reply)
        with self.assertRaises(ValueError):
            dex._new_array(lambda *parts: "array:1:I:3", "array", "I", 4)

    def test_value_decoding(self):
        self.assertEqual(dex._result(None, "I", "ffffffff"), -1)
        self.assertEqual(dex._result(None, "Ljava/lang/String;", "string:d83dde00"), "\U0001F600")
        self.assertIsNone(dex._result(None, "Ljava/lang/Object;", "null"))
        self.assertEqual(dex._result(None, "Ljava/lang/Object;", "object:1:pkg/Type"),
                         {"type": "pkg.Type"})


if __name__ == "__main__":
    unittest.main()
