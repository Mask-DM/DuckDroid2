# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the scalar VM comparison and the packaged instruction trace CLI."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ScalarTraceTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="标量 算术 ")
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name).resolve()
        self.output = self.root / "指令 记录"

    def invoke(self, *command, expected=0):
        result = subprocess.run(command, cwd=self.root, capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual(result.returncode, expected, result)
        return result

    def trace(self, operation, *args):
        result = self.invoke(sys.executable, "-B", DUCK, "trace", operation, *args)
        report = json.loads(result.stdout)
        self.assertIs(report["ok"], True, report)
        self.assertEqual(report["operation"], operation)
        return report

    def test_arguments(self):
        self.invoke(COMPARE)
        for args in (("--trace-dir",), ("--trace-dir", "relative"), ("--unknown", self.output)):
            with self.subTest(args=args):
                self.invoke(COMPARE, *args, expected=2)
        self.assertFalse(list(self.root.iterdir()))
        self.output.mkdir()
        self.invoke(COMPARE, "--trace-dir", self.output, expected=1)
        self.assertFalse(list(self.output.iterdir()))

    def check_sequence(self, directory, values):
        report = self.trace("summary", directory)
        self.assertEqual(report["instructions"], 34)
        self.assertEqual(report["unique_offsets"], 9)
        self.assertEqual(report["branches"], 8)
        with insn_report._open(directory) as stream:
            rows = list(insn_report._rows(stream))
        # The trace uses module offsets. Let the linker choose the function's entry.
        entry = rows[0][0]
        order = [0, 1] + [2, 3, 4, 5, 6] * len(values) + [7, 8]
        mnemonics = ("mov", "cbz", "sub", "ldrsh", "add", "strh", "cbnz", "sxtw", "ret")
        self.assertEqual([row[0] for row in rows], [entry + 4 * i for i in order])
        self.assertEqual([row[1] for row in rows], [mnemonics[i] for i in order])
        self.assertEqual(report["hot_branches"][0], dict(offset=hex(entry + 24), count=len(values)))

        total = 0
        for step, value in enumerate(reversed(values)):
            total += value
            load = 3 + 5 * step
            with self.subTest(directory=directory.name, step=step):
                self.assertEqual(rows[load][2]["W3"], value & 0xffffffff)
                self.assertEqual(rows[load + 1][2]["W2"], total & 0xffffffff)
        self.assertEqual(rows[-2][2]["X0"], total)
        return entry

    def check_model(self, directory):
        # Compiler versions can change the native loop. The word sequence is fixed.
        report = self.trace("summary", directory)
        with insn_report._open(directory) as stream:
            mnemonics = [row[1] for row in insn_report._rows(stream)]
        self.assertEqual(len(mnemonics), report["instructions"])
        self.assertEqual(mnemonics[-1], "ret")
        words = [0, 5, 11, 18, 22, 28, 32] * 6 + [0, 35]
        rows = (directory / "steps.tsv").read_text().splitlines()
        self.assertEqual(rows[0], "step\tarm_word\thost_word")
        self.assertEqual(rows[1:], [f"{i}\t{word}\t{word}" for i, word in enumerate(words)])

    def test_trace(self):
        self.invoke(COMPARE, "--trace-dir", self.output)
        mixed, changed = self.output / "mixed", self.output / "changed"
        entry = self.check_sequence(mixed, [3, 0, 1, -1, 32767, -32768])
        self.assertEqual(self.check_sequence(changed, [3, 0, 1, -1, 32767, -32767]), entry)

        for name in ("model-mixed", "model-changed"):
            self.check_model(self.output / name)

        path = self.trace("diff", mixed, changed)
        self.assertIs(path["equal"], True)
        self.assertIsNone(path["first_difference"])
        for register, index in (("W3", 3), ("W2", 4)):
            with self.subTest(register=register):
                diff = self.trace("diff", mixed, changed, "--register", register)
                self.assertIs(diff["equal"], False)
                offset = hex(entry + 4 * index)
                self.assertEqual(diff["first_difference"], {
                    "index": index, "kind": "writes", "registers": [register],
                    "left_offset": offset, "right_offset": offset,
                })
                aligned = self.trace("diff", mixed, changed, "--by-thread", "--register", register)
                self.assertEqual(aligned["schedule_differences"], 0)
                self.assertEqual(aligned["global_first_difference"], diff["first_difference"])
                thread, = aligned["threads"]
                self.assertEqual(thread["first_difference"], dict(diff["first_difference"],
                                                                  left_index=index, right_index=index))
                self.assertEqual(thread["write_differences"], 1 if register == "W3" else 6)
                detail = self.trace("diff", mixed, changed, "--register", register, "--show-values")
                self.assertEqual(detail["first_difference"]["values"], {
                    register: {"left": "0xffff8000", "right": "0xffff8001"}
                })

        # An identical rerun could overwrite files with identical contents.
        def snapshot():
            return {p.relative_to(self.output): (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
                    for p in self.output.rglob("*") if p.is_file()}

        saved = snapshot()
        self.invoke(COMPARE, "--trace-dir", self.output, expected=1)
        self.assertEqual(snapshot(), saved)


if __name__ == "__main__":
    if len(sys.argv) != 3 or not all(Path(arg).is_absolute() for arg in sys.argv[1:]):
        print("usage: trace_checks.py /absolute/path/to/compare /absolute/path/to/duck.py", file=sys.stderr)
        sys.exit(2)
    COMPARE, DUCK = map(Path, sys.argv[1:])
    sys.path.insert(0, str(DUCK.parent))
    import insn_report
    unittest.main(argv=sys.argv[:1])
