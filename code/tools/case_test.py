# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the built case CLI, including its real ARM64 initialization worker."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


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
