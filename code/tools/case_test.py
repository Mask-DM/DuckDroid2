# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the built case CLI, including its real ARM64 initialization worker."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import case_runner


class InstructionTraceTest(unittest.TestCase):
    def test_ranges(self):
        for options in ({}, dict(limit=1), dict(limit=1_000_000, offset=0, size=4)):
            case_runner.validate_insn_trace(options)
        for options in (None, False, [], dict(path="elsewhere"), dict(limit=True), dict(limit=0),
                        dict(limit=1_000_001), dict(limit=1.5), dict(offset=4), dict(size=4),
                        dict(offset=False, size=4), dict(offset=0, size="4"), dict(offset=-4, size=4),
                        dict(offset=2, size=4), dict(offset=0, size=0), dict(offset=0, size=6),
                        dict(offset=(1 << 64) - 4, size=4)):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "insn_trace"):
                case_runner.validate_insn_trace(options)

    def test_incomplete_output(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for name in ("code.log", "rw.log", "threads.tsv"):
                (folder / name).touch()
            with self.assertRaisesRegex(RuntimeError, "bl.log"):
                case_runner.read_insn_trace(folder, dict(limit=1))
            (folder / "bl.log").touch()
            (folder / "threads.tsv").write_bytes(b"0\t0x1\n")
            with self.assertRaisesRegex(RuntimeError, "disagree"):
                case_runner.read_insn_trace(folder, dict(limit=1))
            code = folder / "code.log"
            code.write_bytes(b"0\t0x100\t0x0\t\"nop\"\t{}\t{}\t")
            with self.assertRaisesRegex(RuntimeError, "Incomplete"):
                case_runner.read_insn_trace(folder, dict(limit=1))
            code.write_bytes((code.read_bytes() + b"\n") * 2)
            with self.assertRaisesRegex(RuntimeError, "exceeds"):
                case_runner.read_insn_trace(folder, dict(limit=1))


class CaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The worker drops privileges. Exercise a deployed kit without opening
        # the original build directory or its ancestors to other users.
        temp = tempfile.TemporaryDirectory(prefix="duck-case-", dir="/tmp")
        cls.addClassCleanup(temp.cleanup)
        cls.parent = Path(temp.name)
        cls.parent.chmod(0o711)
        kit = cls.parent / "kit"
        kit.mkdir()
        for name in ("duck.py", "case_workspace.py", "case_runner.py", "duckemu_worker"):
            shutil.copy2(DUCK.parent / name, kit / name)
        for name in ("aosp15/userland", "adb", "art", "trace_viewer", "mcp"):
            shutil.copytree(DUCK.parent / name, kit / name)
        cls.duck = kit / "duck.py"
        cls.liblog = kit / "aosp15/userland/system/lib64/liblog.so"

    def setUp(self):
        self.base = self.parent / self.id()
        self.base.mkdir()
        self.base.chmod(0o711)
        self.root = self.base / "任务 工作区"
        self.cli(self.base, "setup", self.root)

    def cli(self, cwd, *args, expected=0):
        result = subprocess.run([sys.executable, "-B", self.duck, "case", *args], cwd=cwd,
                                capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual(result.returncode, expected, result)
        if expected == 2:
            self.assertIn("usage:", result.stderr)
            self.assertFalse(result.stdout)
            return
        try:
            report = json.loads(result.stdout)
        except ValueError:
            self.fail(f"Expected one JSON response: {result}")
        self.assertIsInstance(report, dict)
        self.assertIs(report.get("ok"), expected == 0, report)
        if expected:
            self.assertTrue(report.get("error"), report)
        return report

    def new(self, name, *flags):
        self.cli(self.root, "new", name, *flags)
        case = self.root / name
        for directory in ("inputs", "runs", "reports"):
            self.assertTrue((case / directory).is_dir(), directory)
        for file in ("case.json", "AGENTS.md"):
            self.assertTrue((case / file).is_file(), file)
        return case

    def test_setup_boundaries(self):
        source = self.base / "source"
        (source / "code/tools").mkdir(parents=True)
        (source / "code/CMakeLists.txt").touch()
        (source / "code/tools/duck.py").touch()
        build = self.base / "build"
        build.mkdir()
        (build / "CMakeCache.txt").touch()
        empty = self.base / "empty"
        empty.mkdir()
        for target in (empty, self.root, self.root / "nested", source / "cases", build / "cases"):
            with self.subTest(target=target):
                before = set(self.base.rglob("*"))
                self.cli(self.base, "setup", target, expected=1)
                self.assertEqual(set(self.base.rglob("*")), before)

    def test_scope_and_names(self):
        self.cli(self.root, "new", expected=2)
        case = self.new("示例 一")
        saved = (case / "case.json").read_bytes()
        before = set(self.base.rglob("*"))
        for name in (case.name, "child/name", "../escape", str(self.base / "absolute"), ".", ".."):
            with self.subTest(name=name):
                self.cli(self.root, "new", name, "--demo", expected=1)
        for cwd in (self.base, case):
            self.cli(cwd, "new", "wrong", expected=1)
        for cwd in (self.base, self.root, case / "inputs"):
            for action in ("check", "run"):
                self.cli(cwd, action, expected=1)
        self.cli(case, "remove", case.name, expected=1)
        self.assertEqual((case / "case.json").read_bytes(), saved)
        self.assertEqual(set(self.base.rglob("*")), before)

    def test_library_boundary(self):
        case = self.new("普通")
        self.cli(case, "check", expected=1)
        config = case / "case.json"
        original = json.loads(config.read_text(encoding="utf-8"))
        inside = case / "inputs/liblog.so"
        outside = case / "outside.so"
        shutil.copyfile(self.liblog, inside)
        shutil.copyfile(inside, outside)
        (case / "inputs/link.so").symlink_to(outside)

        def configure(library, **extra):
            config.write_text(json.dumps(dict(original, library=library, **extra)), encoding="utf-8")

        configure(inside.name)
        self.cli(case, "check")
        for invalid in (str(inside), "../outside.so", "link.so", "missing.so"):
            with self.subTest(library=invalid):
                configure(invalid)
                self.cli(case, "check", expected=1)
        configure(inside.name, unknown_option=True)
        self.cli(case, "check", expected=1)
        self.assertFalse(list((case / "runs").iterdir()))

    def test_run_rejects_invalid_dex(self):
        case = self.new("invalid-dex")
        config = case / "case.json"
        settings = json.loads(config.read_text(encoding="utf-8"))
        library = case / "inputs/liblog.so"
        shutil.copyfile(self.liblog, library)
        dex = case / "inputs/broken.dex"
        dex.write_bytes(b"invalid DEX data")
        settings.update(library=library.name, dex_loader=dex.name)
        config.write_text(json.dumps(settings), encoding="utf-8")
        self.cli(case, "check")
        report = self.cli(case, "run", expected=1)
        run = Path(report["run_dir"])
        self.assertEqual(run.resolve().parent, case / "runs")
        result = json.loads((run / "result.json").read_bytes())
        self.assertIs(result["ok"], False)
        self.assertNotEqual(result["worker_exit"], 0)
        self.assertIn(b"dex", (run / "stderr.log").read_bytes().lower())
        self.assertNotIn(b"initialized ", (run / "stdout.log").read_bytes())

    def test_shared_and_nested_inputs(self):
        shared = self.base / "shared"
        shared.mkdir()
        shutil.copyfile(self.liblog, shared / "liblog.so")
        self.root = self.base / "another root"
        self.cli(self.base, "setup", self.root, "--shared", shared)
        case = self.new("shared")
        config = case / "case.json"
        settings = json.loads(config.read_bytes())
        settings.update(library="@shared/liblog.so")
        config.write_text(json.dumps(settings), encoding="utf-8")
        self.cli(case, "check")
        settings["library"] = "@shared/../kit/liblog.so"
        config.write_text(json.dumps(settings), encoding="utf-8")
        self.cli(case, "check", expected=1)
        shared.rename(case / "inputs/shared")
        self.cli(self.root, "remove", case.name, expected=1)
        self.assertTrue((case / "inputs/shared/liblog.so").is_file())
        (case / "inputs/shared").rename(shared)
        (case / "inputs/CMakeCache.txt").touch()
        self.cli(self.root, "remove", case.name, expected=1)

    def test_manifest_constraints(self):
        case = self.new("options", "--demo")
        path = case / "case.json"
        data = json.loads(path.read_bytes())
        (case / "inputs/fixture.dex").touch()
        item = ["org/example/Item", "label", ""]
        for extra in (dict(timeout=True), dict(immutable_roots=True), dict(jni_trace="false"),
                      dict(state_dirs=["../outside"]), dict(verified_archive="fixture.dex"),
                      dict(insn_trace={"directory": "../outside"}), dict(insn_trace={"size": 4}),
                      dict(dex_loader="fixture.dex", dex_strings=[item, item]),
                      dict(dex_loader="fixture.dex", dex_strings=[["bad.name", "f", "s"]])):
            path.write_text(json.dumps(dict(data, **extra)), encoding="utf-8")
            self.cli(case, "check", expected=1)
        self.assertFalse(list((case / "runs").iterdir()))

    def test_demo_runs_are_independent(self):
        case = self.new("内置 示例", "--demo")
        self.cli(case, "check")
        runs = {}
        for _ in range(2):
            report = self.cli(case, "run")
            run = Path(report["run_dir"])
            self.assertTrue(run.is_absolute())
            self.assertEqual(run.resolve().parent, case / "runs")
            self.assertNotIn(run, runs)
            self.assertTrue((run / "state").is_dir())
            self.assertFalse((run / "insn").exists())
            self.assertNotIn("insn_trace", report)
            self.assertTrue((run / "stderr.log").is_file())
            stdout = (run / "stdout.log").read_text(encoding="utf-8")
            self.assertIn("initialized ", stdout)
            self.assertIn("jni_diagnostics=0 ", stdout)
            traces = list((run / "monitor").glob("*.tsv"))
            self.assertEqual(len(traces), 1)
            last = traces[0].read_text(encoding="utf-8").splitlines()[-1]
            self.assertEqual(last.split("\t")[6:9], ["init", "finish", "ok"])
            runs[run] = (run / "result.json").read_bytes()
            self.assertIs(json.loads(runs[run])["ok"], True)
        for run, saved in runs.items():
            self.assertEqual((run / "result.json").read_bytes(), saved)

    def test_instruction_trace(self):
        case = self.new("指令 记录", "--demo")
        manifest = case / "case.json"
        settings = json.loads(manifest.read_bytes())

        def run(options, expected=0):
            manifest.write_text(json.dumps(dict(settings, insn_trace=options)), encoding="utf-8")
            self.cli(case, "check")
            report = self.cli(case, "run", expected=expected)
            folder = Path(report["run_dir"])
            saved = json.loads((folder / "result.json").read_bytes())
            trace = report["insn_trace"]
            self.assertEqual(trace, saved["insn_trace"])
            self.assertEqual(Path(trace["path"]), folder / "insn/code.log")
            self.assertEqual(trace["limit"], options.get("limit", 10_000))
            monitor = (folder / "monitor").stat()
            insn = (folder / "insn").stat()
            self.assertEqual((insn.st_mode, insn.st_uid, insn.st_gid),
                             (monitor.st_mode, monitor.st_uid, monitor.st_gid))
            return report

        cache = (DUCK.parent / "CMakeCache.txt").read_text(encoding="utf-8")
        if "DUCKEMU_ENABLE_TRACE:BOOL=OFF" in cache:
            report = run({}, expected=1)
            self.assertNotEqual(report["worker_exit"], 0)
            self.assertIn("DUCKEMU_ENABLE_TRACE=ON", (Path(report["run_dir"]) / "stderr.log").read_text())
            return

        # OptionalFeature lives in the second DEX. Without it JNI_OnLoad still
        # returns JNI 1.6, while strict validation must reject the run.
        library = DUCK.parent / "tests/so-runtime/libjni_optional_class.so"
        dex = Path(__file__).resolve().parents[1] / "tests/fixtures/dex/multidex.zip"
        for source in (library, dex):
            shutil.copyfile(source, case / "inputs" / source.name)
        settings.update(library=library.name, dex_loader=dex.name)
        capped = run(dict(limit=2))
        self.assertEqual(capped["jni_registered"], 2)
        self.assertEqual(capped["jni_diagnostics"], 0)
        trace = capped["insn_trace"]
        self.assertEqual(trace["lines"], 2)
        self.assertTrue(trace["has_records"] and trace["limit_reached"])
        code = Path(trace["path"])
        first, _ = code.read_bytes().splitlines()
        offset = int(first.split(b"\t")[2], 16)
        selected = run(dict(offset=offset, size=4))["insn_trace"]
        self.assertTrue(selected["has_records"])
        self.assertFalse(selected["limit_reached"])
        rows = Path(selected["path"]).read_bytes().splitlines()
        self.assertEqual(len(rows), selected["lines"])
        self.assertEqual({int(row.split(b"\t")[2], 16) for row in rows}, {offset})

        # The first ELF header word belongs to the SO but cannot execute.
        empty = run(dict(offset=0, size=4))["insn_trace"]
        self.assertEqual(empty["lines"], 0)
        self.assertFalse(empty["has_records"] or empty["limit_reached"])
        outside = run(dict(offset=1 << 40, size=4), expected=1)
        self.assertNotEqual(outside["worker_exit"], 0)
        self.assertIn("error", outside["insn_trace"])
        self.assertNotIn("lines", outside["insn_trace"])

        del settings["dex_loader"]
        rejected = run({}, expected=1)
        self.assertEqual(rejected["jni_on_load"], "0x00010006")
        self.assertGreater(rejected["jni_diagnostics"], 0)
        self.assertTrue(rejected["insn_trace"]["has_records"])
        self.assertEqual(self.cli(case, "status")["result"]["insn_trace"], rejected["insn_trace"])

    def test_remove_preview_and_confirm(self):
        case = self.new("删除 这一例")
        sibling = self.new("保留")
        keep = sibling / "inputs/keep.txt"
        keep.write_bytes(b"keep")
        preview = self.cli(self.root, "remove", case.name)
        token = preview["confirm"]
        self.assertIsInstance(token, str)
        self.assertTrue(token)
        self.assertTrue((case / "case.json").is_file())
        self.cli(self.root, "remove", case.name, "--confirm", token + "x", expected=1)
        self.cli(self.root, "remove", sibling.name, "--confirm", token, expected=1)
        changed = case / "inputs/changed.txt"
        changed.write_bytes(b"first")
        preview = self.cli(self.root, "remove", case.name)
        changed.write_bytes(b"second version")
        self.cli(self.root, "remove", case.name, "--confirm", preview["confirm"], expected=1)
        self.assertEqual(changed.read_bytes(), b"second version")
        token = self.cli(self.root, "remove", case.name)["confirm"]
        self.assertNotEqual(token, preview["confirm"])
        self.cli(self.root, "remove", case.name, "--confirm", token)
        self.assertFalse(case.exists())
        self.assertEqual(keep.read_bytes(), b"keep")
        self.assertTrue((sibling / "case.json").is_file())

    def test_remove_rejects_rename_and_symlink(self):
        case = self.new("original")
        token = self.cli(self.root, "remove", case.name)["confirm"]
        renamed = case.rename(self.root / "renamed")
        self.cli(self.root, "remove", renamed.name, "--confirm", token, expected=1)
        case.symlink_to(renamed, target_is_directory=True)
        self.cli(self.root, "remove", case.name, expected=1)
        self.cli(self.root, "remove", case.name, "--confirm", token, expected=1)
        self.assertTrue(case.is_symlink())
        self.assertTrue((renamed / "case.json").is_file())


if __name__ == "__main__":
    if len(sys.argv) < 2 or not Path(sys.argv[1]).is_absolute():
        print("usage: case_test.py /absolute/build/duck.py", file=sys.stderr)
        sys.exit(2)
    DUCK = Path(sys.argv.pop(1))
    unittest.main()
