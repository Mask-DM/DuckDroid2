# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the built case CLI, including its real ARM64 initialization worker."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

import case_runner
import jni_diagnostics


class InstructionTraceTest(unittest.TestCase):
    @staticmethod
    def record(index):
        offset = 4 * index
        return f'{index:x}\t{0x1000 + offset:#x}\t{offset:#x}\t"nop"\t{{}}\t{{}}\t{{}}\n'.encode("ascii")

    def test_ranges(self):
        for options in ({}, dict(limit=0), dict(limit=1), dict(limit=1_000_001, offset=0, size=4),
                        dict(limit=(1 << 64) - 1), dict(compression="gzip")):
            case_runner.validate_insn_trace(options)
        for options in (None, False, [], dict(path="elsewhere"), dict(limit=True), dict(limit=False),
                        dict(limit=-1), dict(limit=1 << 64), dict(limit=1.5), dict(limit="0"),
                        dict(limit=None), dict(compression=True), dict(compression=None),
                        dict(compression=""), dict(compression="GZIP"), dict(compression="zip"),
                        dict(offset=4), dict(size=4),
                        dict(offset=False, size=4), dict(offset=0, size="4"), dict(offset=-4, size=4),
                        dict(offset=2, size=4), dict(offset=0, size=0), dict(offset=0, size=6),
                        dict(offset=(1 << 64) - 4, size=4)):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "insn_trace"):
                case_runner.validate_insn_trace(options)

    def test_unlimited_output(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for name in ("code.log", "rw.log", "bl.log", "threads.tsv"):
                (folder / name).touch()
            trace = dict(limit=0)
            case_runner.read_insn_trace(folder, trace)
            self.assertEqual(trace, dict(limit=0, lines=0, has_records=False, limit_reached=False))
            (folder / "threads.tsv").write_bytes(b"0\t0x1\n")
            with (folder / "code.log").open("wb") as stream:
                for index in range(10_001):
                    stream.write(self.record(index))
            case_runner.read_insn_trace(folder, trace)
            self.assertEqual(trace, dict(limit=0, lines=10_001, has_records=True, limit_reached=False))

    def test_gzip_output(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for name in ("code.log", "rw.log", "bl.log", "threads.tsv"):
                (folder / (name + ".gz")).write_bytes(gzip.compress(b""))
            trace = dict(limit=1, compression="gzip")
            case_runner.read_insn_trace(folder, trace)
            self.assertEqual(trace["lines"], 0)
            self.assertFalse(trace["has_records"] or trace["limit_reached"])
            code = folder / "code.log.gz"
            code.write_bytes(gzip.compress(self.record(0)))
            with self.assertRaisesRegex(RuntimeError, "disagree"):
                case_runner.read_insn_trace(folder, trace)
            (folder / "threads.tsv.gz").write_bytes(gzip.compress(b"0\t0x1\n"))
            case_runner.read_insn_trace(folder, trace)
            self.assertEqual(trace["lines"], 1)
            self.assertTrue(trace["has_records"] and trace["limit_reached"])
            code.write_bytes(gzip.compress(self.record(0)[:-1]))
            with self.assertRaisesRegex(RuntimeError, "Incomplete"):
                case_runner.read_insn_trace(folder, trace)

    def test_gzip_damage(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            files = {"code.log": self.record(0), "threads.tsv": b"0\t0x1\n", "bl.log": b"", "rw.log": b""}
            for name, data in files.items():
                (folder / (name + ".gz")).write_bytes(gzip.compress(data))
            for name in files:
                path = folder / (name + ".gz")
                original = path.read_bytes()
                bad_crc = original[:-8] + bytes([original[-8] ^ 1]) + original[-7:]
                for damaged in (b"", b"not gzip", original[:-1], bad_crc):
                    with self.subTest(name=name, size=len(damaged)):
                        path.write_bytes(damaged)
                        with self.assertRaisesRegex(RuntimeError, "gzip stream"):
                            case_runner.read_insn_trace(folder, dict(limit=0, compression="gzip"))
                path.write_bytes(original)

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
            code.write_bytes(self.record(0)[:-1])
            with self.assertRaisesRegex(RuntimeError, "Incomplete"):
                case_runner.read_insn_trace(folder, dict(limit=1))
            code.write_bytes(self.record(0) + self.record(1))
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
        for name in ("duck.py", "case_workspace.py", "case_runner.py", "jni_diagnostics.py", "duckemu_worker"):
            shutil.copy2(DUCK.parent / name, kit / name)
        for name in ("aosp15/userland", "adb", "art", "trace_viewer", "mcp", ".agents/skills/duckdroid2-analysis"):
            shutil.copytree(DUCK.parent / name, kit / name)
        cls.duck = kit / "duck.py"
        cls.liblog = kit / "aosp15/userland/system/lib64/liblog.so"

    def setUp(self):
        self.base = self.parent / self.id()
        self.base.mkdir()
        self.base.chmod(0o711)
        self.root = self.base / "任务 工作区"
        self.cli(self.base, "setup", self.root)

    def cli(self, cwd, *args, expected=0, preexec_fn=None):
        result = subprocess.run([sys.executable, "-B", self.duck, "case", *args], cwd=cwd,
                                capture_output=True, encoding="utf-8", timeout=30, preexec_fn=preexec_fn)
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

    def test_skill_follows_current_kit(self):
        case = self.new("分析 任务")
        relative = Path(".agents/skills/duckdroid2-analysis")
        skill = self.duck.parent / relative
        entry = skill / "SKILL.md"
        for name in ("SKILL.md", "references/evidence.md", "agents/openai.yaml"):
            self.assertTrue((skill / name).is_file(), name)
        self.assertEqual(self.cli(case, "status")["analysis_skill"], str(entry))
        original = (case / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn(str(entry), original)
        self.assertFalse((case / ".agents").exists())

        # A tools-only kit must neither advertise the previous kit nor rewrite an existing case.
        other = self.base / "工具 套件"
        shutil.copytree(self.duck.parent, other, ignore=shutil.ignore_patterns(".agents", "aosp15", "duckemu_worker"))
        self.duck = other / "duck.py"
        self.assertNotIn("analysis_skill", self.cli(case, "status"))
        other_case = self.new("普通任务")
        self.assertNotIn("SKILL.md", (other_case / "AGENTS.md").read_text(encoding="utf-8"))
        shutil.copytree(skill, other / relative)
        self.assertEqual(self.cli(case, "status")["analysis_skill"], str(other / relative / "SKILL.md"))
        self.assertEqual((case / "AGENTS.md").read_text(encoding="utf-8"), original)
        self.assertFalse(list((case / "runs").iterdir()))

    def test_status_distinguishes_current_inputs_from_history(self):
        case = self.new("交接 演示", "--demo")
        manifest = case / "case.json"
        config = json.loads(manifest.read_bytes())
        self.assertEqual(self.cli(case, "status")["comparison"]["state"], "no_run")
        first = self.cli(case, "run")
        folder = Path(first["run_dir"])
        saved = (folder / "result.json").read_bytes()
        # A reformat does not change the manifest. A plain query does not hash large files.
        manifest.write_text(json.dumps(config, sort_keys=True))
        status = self.cli(case, "status")
        self.assertEqual(status["selected"], first["run_dir"])
        self.assertEqual(status["comparison"]["state"], "not_verified")
        self.assertIsNone(status["comparison"]["changed_inputs"])
        same = self.cli(case, "status", "--verify-inputs")
        self.assertEqual(same["comparison"]["state"], "match")
        self.assertEqual(same["comparison"]["changed_inputs"], [])

        manifest.write_text(json.dumps(dict(config, timeout=121)))
        changed = self.cli(case, "status")
        self.assertTrue(changed["result"]["ok"])
        self.assertEqual(changed["comparison"]["state"], "different")
        self.assertEqual(changed["comparison"]["changed_fields"], ["timeout"])
        check = self.cli(case, "status", "--verify-inputs")
        self.assertEqual(check["comparison"]["changed_inputs"], [])
        self.assertEqual(check["comparison"]["state"], "different")

        # Two valid platform libraries can occupy the same case path at different times.
        lib = case / "inputs/platform.so"
        shutil.copyfile(self.liblog, lib)
        manifest.write_text(json.dumps(dict(config, library=lib.name)))
        newer = self.cli(case, "run")
        shutil.copyfile(self.liblog.with_name("libz.so"), lib)
        actual = self.cli(case, "status", "--verify-inputs")
        self.assertTrue(actual["result"]["ok"])
        self.assertEqual(actual["comparison"]["changed_fields"], [])
        self.assertEqual(actual["comparison"]["changed_inputs"], ["library"])
        self.assertEqual(actual["comparison"]["state"], "different")
        selected = self.cli(case, "status", "--run-id", folder.name, "--verify-inputs")
        self.assertEqual(selected["latest"], newer["run_dir"])
        self.assertEqual(selected["selected"], selected["result"]["run_dir"])
        self.assertEqual(selected["selected"], str(folder))
        self.assertEqual(selected["comparison"]["changed_fields"], ["library"])
        self.assertEqual((folder / "result.json").read_bytes(), saved)
        self.assertEqual(len(list((case / "runs").iterdir())), 2)

    def test_status_incomplete_and_unavailable_evidence(self):
        case = self.new("保留记录", "--demo")
        folder = Path(self.cli(case, "run")["run_dir"])
        saved = folder / "result.json"
        result = json.loads(saved.read_bytes())
        args = ("status", "--verify-inputs")
        (case / "runs/notes.txt").write_text("not a run")
        status = self.cli(case, *args)
        self.assertEqual((status["runs"], status["latest"]), (1, str(folder)))
        self.assertEqual(status["ignored_entries"], 1)
        pending = case / "runs/99991231T235959.000000Z"
        pending.mkdir()
        missing = self.cli(case, *args)
        self.assertIsNone(missing["result"])
        self.assertEqual(missing["latest"], str(pending))
        self.assertEqual(missing["comparison"]["state"], "incomplete")
        specific = (*args, "--run-id", folder.name)
        self.assertEqual(self.cli(case, *specific)["comparison"]["state"], "match")
        self.cli(case, "status", "--run-id", expected=2)
        self.cli(case, "status", "--run-id", "../" + folder.name, expected=2)
        self.cli(case, "status", "--run-id", "20000101T000000.000000Z", expected=1)
        (pending / "result.json").symlink_to(saved)
        self.cli(case, *args, expected=1)
        (pending / "result.json").unlink()
        pending.rmdir()
        pending.symlink_to(folder, target_is_directory=True)
        self.cli(case, *args, expected=1)
        pending.unlink()
        saved.write_text(json.dumps(dict(result, run_dir=str(pending))))
        self.cli(case, *args, expected=1)
        for bad in (dict(finish="failed"), dict(worker_exit=1), dict(jni_diagnostics=2), dict(worker_exit=False)):
            saved.write_text(json.dumps(dict(result, **bad)))
            self.cli(case, *args, expected=1)
            self.cli(case, "jni", folder.name, expected=1)
        for bad in ({}, {"library": "0" * 64}, dict(result["inputs"], worker=1)):
            saved.write_text(json.dumps(dict(result, inputs=bad)))
            comparison = self.cli(case, *args)["comparison"]
            self.assertEqual(comparison["state"], "unavailable")
            self.assertIn("recorded_inputs", comparison["unavailable"])
        saved.write_text(json.dumps(result))
        (folder / "case.json").unlink()
        comparison = self.cli(case, *args)["comparison"]
        self.assertEqual(comparison["state"], "unavailable")
        self.assertIn("run_manifest", comparison["unavailable"])
        self.assertIsNone(comparison["changed_fields"])
        (case / "case.json").write_text("{")
        comparison = self.cli(case, *args)["comparison"]
        self.assertIn("current_manifest", comparison["unavailable"])

    def test_status_missing_input_keeps_result(self):
        case = self.new("缺文件", "--demo")
        manifest = case / "case.json"
        lib = case / "inputs/renamed.so"
        shutil.copyfile(self.liblog, lib)
        config = dict(json.loads(manifest.read_bytes()), library=lib.name, jni_trace=True)
        manifest.write_text(json.dumps(config))
        result = self.cli(case, "run")
        lib.unlink()
        status = self.cli(case, "status", "--verify-inputs")
        self.assertEqual(status["result"]["run_dir"], result["run_dir"])
        self.assertTrue(status["result"]["ok"])
        self.assertEqual(status["comparison"]["state"], "unavailable")
        self.assertEqual(status["comparison"]["unavailable"], ["current_inputs"])
        self.assertIsNone(status["comparison"]["changed_inputs"])
        manifest.write_text(json.dumps(dict(config, jni_trace=1)))
        # JSON booleans and integer fields must not compare equal.
        changed = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual(changed["state"], "different")
        self.assertEqual(changed["changed_fields"], ["jni_trace"])
        self.assertIn("current_inputs", changed["unavailable"])
        self.assertFalse(lib.exists())

    def test_dependency_directories_track_current_inputs(self):
        case = self.new("目录 依赖", "--demo")
        manifest = case / "case.json"
        config = json.loads(manifest.read_bytes())
        libs = case / "inputs/libs"
        (libs / "nested").mkdir(parents=True)
        (libs / "a.so").write_bytes(b"alpha")
        (libs / "nested/b.so").write_bytes(b"beta")
        outside = case / "inputs/unrelated.txt"
        outside.write_bytes(b"outside")
        manifest.write_text(json.dumps(dict(config, dependency_dirs=["libs"])))

        checked = self.cli(case, "check")
        [summary] = checked["dependencies"]["directories"]
        self.assertEqual((summary["name"], summary["entries"], summary["bytes"]), ("libs", 3, 9))
        self.assertRegex(summary["digest"], "[0-9a-f]{64}")

        first = self.cli(case, "run")
        folder = Path(first["run_dir"])
        recorded = first["directory_inputs"]
        snapshot = folder / "dependencies.json"
        self.assertEqual(recorded["snapshot"], "dependencies.json")
        self.assertEqual(recorded["digest"], hashlib.sha256(snapshot.read_bytes()).hexdigest())
        same = self.cli(case, "status", "--verify-inputs")
        self.assertEqual(same["comparison"]["state"], "match")
        self.assertEqual(same["comparison"]["changed_directories"], [])

        # Undeclared files under inputs/ do not enter the comparison.
        outside.write_bytes(b"changed outside")
        (case / "inputs/other").mkdir()
        (case / "inputs/other/c.txt").write_bytes(b"other")
        self.assertEqual(self.cli(case, "status", "--verify-inputs")["comparison"]["state"], "match")

        (libs / "a.so").write_bytes(b"ALPHA")
        status = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual(status["state"], "different")
        self.assertEqual(status["changed_fields"], [])
        self.assertEqual(status["changed_directories"],
                         [dict(directory="libs", path="a.so", change="changed")])
        (libs / "new.so").write_bytes(b"new")
        (libs / "nested/b.so").unlink()
        status = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual(status["state"], "different")
        self.assertEqual(status["changed_directories"], [
            dict(directory="libs", path="a.so", change="changed"),
            dict(directory="libs", path="nested/b.so", change="removed"),
            dict(directory="libs", path="new.so", change="added"),
        ])
        (libs / "a.so").write_bytes(b"alpha")
        (libs / "new.so").unlink()
        (libs / "nested/b.so").write_bytes(b"beta")
        self.assertEqual(self.cli(case, "status", "--verify-inputs")["comparison"]["state"], "match")

        # A missing or unreadable declared directory keeps the history readable.
        saved = (folder / "result.json").read_bytes()
        moved = case / "inputs/libs-moved"
        libs.rename(moved)
        missing = self.cli(case, "status", "--verify-inputs")
        self.assertTrue(missing["result"]["ok"])
        self.assertEqual(missing["comparison"]["state"], "unavailable")
        self.assertEqual(missing["comparison"]["unavailable"], ["current_directories"])
        self.assertIsNone(missing["comparison"]["changed_directories"])
        self.assertEqual((folder / "result.json").read_bytes(), saved)
        moved.rename(libs)

        fifo = libs / "pipe"
        os.mkfifo(fifo)
        try:
            self.cli(case, "check", expected=1)
            status = self.cli(case, "status", "--verify-inputs")["comparison"]
            self.assertEqual(status["state"], "unavailable")
            self.assertEqual(status["unavailable"], ["current_directories"])
        finally:
            fifo.unlink()
        if os.geteuid() != 0:
            libs.chmod(0)
            try:
                self.cli(case, "check", expected=1)
            finally:
                libs.chmod(0o755)

        elsewhere = case / "inputs/elsewhere"
        libs.rename(elsewhere)
        libs.symlink_to(elsewhere, target_is_directory=True)
        try:
            self.cli(case, "check", expected=1)
            status = self.cli(case, "status", "--verify-inputs")["comparison"]
            self.assertEqual((status["state"], status["unavailable"]),
                             ("unavailable", ["current_directories"]))
        finally:
            libs.unlink()
            elsewhere.rename(libs)

        # Records without a valid saved snapshot cannot report a match.
        snapshot_bytes = snapshot.read_bytes()
        result = json.loads(saved)
        (folder / "result.json").write_text(json.dumps({k: v for k, v in result.items()
                                                         if k != "directory_inputs"}), encoding="utf-8")
        status = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual((status["state"], status["unavailable"]),
                         ("unavailable", ["recorded_directories"]))
        self.assertIsNone(status["changed_directories"])
        (folder / "result.json").write_bytes(saved)
        snapshot.unlink()
        status = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual((status["state"], status["unavailable"]),
                         ("unavailable", ["recorded_directories"]))
        snapshot.write_bytes(b"{")
        status = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual((status["state"], status["unavailable"]),
                         ("unavailable", ["recorded_directories"]))
        tampered = json.loads(snapshot_bytes)
        tampered["directories"][0]["entries"]["a.so"][2] = "0" * 64
        snapshot.write_text(json.dumps(tampered), encoding="utf-8")
        status = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual((status["state"], status["unavailable"]),
                         ("unavailable", ["recorded_directories"]))
        snapshot.write_bytes(snapshot_bytes)
        self.assertEqual(self.cli(case, "status", "--verify-inputs")["comparison"]["state"], "match")

        for bad in ("libs", [1], ["/abs"], ["../x"], ["."], ["libs\n"], ["libs", "libs"],
                    ["libs", "libs/nested"]):
            manifest.write_text(json.dumps(dict(config, dependency_dirs=bad)), encoding="utf-8")
            self.cli(case, "check", expected=1)
        manifest.write_text(json.dumps(dict(config, dependency_dirs=["libs"])), encoding="utf-8")
        self.cli(case, "check")
        self.assertEqual(len(list((case / "runs").iterdir())), 1)

    def dependency_demo(self):
        case = self.new("目录 快照", "--demo")
        folder = case / "inputs/A"
        folder.mkdir()
        (folder / "one").write_bytes(b"1")
        manifest = case / "case.json"
        config = dict(json.loads(manifest.read_bytes()), dependency_dirs=["A"])
        manifest.write_text(json.dumps(config))
        return case

    def test_brief_status_selects_history_without_changing_it(self):
        case = self.dependency_demo()
        args = ("status", "--brief")
        blank = self.cli(case, *args)
        self.assertEqual(blank["comparison"]["state"], "no_run")
        self.assertIsNone(blank["result"])
        folder = Path(self.cli(case, "run")["run_dir"])
        saved = folder / "result.json"
        original = saved.read_bytes()
        pending = case / "runs/99991231T235959.000000Z"
        pending.mkdir()
        incomplete = self.cli(case, *args)
        self.assertEqual(incomplete["comparison"]["state"], "incomplete")
        self.assertIsNone(incomplete["result"])
        pick = (*args, "--run-id", folder.name)
        matched = self.cli(case, *pick)
        full = self.cli(case, "status", "--verify-inputs", "--run-id", folder.name)
        for key in ("case_dir", "kit", "analysis_skill", "selected", "latest", "comparison"):
            self.assertEqual(matched[key], full[key])
        self.assertTrue(matched["result"]["ok"])
        self.assertNotIn("inputs", matched["result"])
        self.assertEqual(matched["comparison"]["state"], "match")
        self.assertEqual(saved.read_bytes(), original)
        self.assertEqual(set((case / "runs").iterdir()), {pending, folder})

        # A valid historical failure is independent of today's input match.
        saved.write_text(json.dumps(dict(json.loads(original), ok=False, worker_exit=1, finish="failed")))
        failed = self.cli(case, *pick)
        self.assertEqual(failed["comparison"]["state"], "match")
        self.assertFalse(failed["result"]["ok"])
        self.assertNotEqual(failed["next_check"], matched["next_check"])
        self.cli(case, *args, "--run-id", "20000101T000000.000000Z", expected=1)

    def test_brief_preserves_partial_differences_and_counts(self):
        case = self.dependency_demo()
        manifest = case / "case.json"
        (case / "inputs/B").mkdir()
        manifest.write_text(json.dumps(dict(json.loads(manifest.read_bytes()), dependency_dirs=["A", "B"])))
        folder = Path(self.cli(case, "run")["run_dir"])
        (case / "inputs/B").rmdir()
        missing = self.cli(case, "status", "--brief")
        self.assertEqual(missing["comparison"]["state"], "unavailable")
        self.assertEqual(missing["comparison"]["directory_scope"]["unreadable"], ["B"])
        for i in range(8):
            (case / "inputs/A" / str(i)).touch()
        brief = self.cli(case, "status", "--brief")
        full = self.cli(case, "status", "--run-id", folder.name, "--verify-inputs")["comparison"]
        comparison = brief["comparison"]
        self.assertEqual(comparison["state"], "different")
        self.assertEqual(comparison["unavailable"], ["current_directories"])
        self.assertEqual(comparison["directory_scope"]["compared"], ["A"])
        self.assertEqual(len(full["changed_directories"]), 8)
        self.assertNotIn("omitted", full)
        self.assertEqual(comparison["changed_directories"], full["changed_directories"][:3])
        self.assertEqual(comparison["omitted"], {"changed_directories": 5})
        self.assertIn(folder.name, brief["next_check"])

    def test_dependency_partial_comparison(self):
        case = self.dependency_demo()
        manifest = case / "case.json"
        config = json.loads(manifest.read_bytes())
        a, b = case / "inputs/A/one", case / "inputs/B"
        b.mkdir()
        self.cli(case, "run")
        a.write_bytes(b"2")
        manifest.write_text(json.dumps(dict(config, dependency_dirs=["A", "B"])))

        def check_change(fields):
            comparison = self.cli(case, "status", "--verify-inputs")["comparison"]
            self.assertEqual(comparison["state"], "different")
            self.assertEqual(comparison["changed_fields"], fields)
            self.assertEqual(comparison["changed_directories"],
                             [dict(directory="A", path="one", change="changed")])
            self.assertEqual(comparison["directory_scope"]["compared"], ["A"])
            return comparison

        with self.subTest(scope="added"):
            added = check_change(["dependency_dirs"])
            self.assertEqual(added["directory_scope"]["added"], ["B"])
            self.assertNotIn("recorded_directories", added["unavailable"])

        self.cli(case, "run")
        a.write_bytes(b"3")
        b.rmdir()
        with self.subTest(scope="missing"):
            self.assertIn("current_directories", check_change([])["unavailable"])

        manifest.write_text(json.dumps(config))
        with self.subTest(scope="removed"):
            removed = check_change(["dependency_dirs"])
            self.assertEqual(removed["directory_scope"]["removed"], ["B"])
            self.assertEqual(removed["unavailable"], [])

    def test_dependency_metadata_requires_exact_types_and_scope(self):
        case = self.dependency_demo()
        folder = Path(self.cli(case, "run")["run_dir"])
        result = folder / "result.json"
        original = json.loads(result.read_bytes())
        record = original["directory_inputs"]
        [entry] = record["directories"]
        self.assertEqual((entry["entries"], entry["bytes"]), (1, 1))

        def reject(metadata):
            result.write_text(json.dumps(dict(original, directory_inputs=metadata)))
            comparison = self.cli(case, "status", "--verify-inputs")["comparison"]
            self.assertEqual(comparison["state"], "unavailable")
            self.assertIn("recorded_directories", comparison["unavailable"])
            self.assertIsNone(comparison["changed_directories"])

        for entries in ([dict(entry, entries=True)], [dict(entry, bytes=1.0)],
                        [dict(entry, entries=2)], [], [entry, dict(entry, name="B")]):
            with self.subTest(entries=entries):
                reject(dict(record, directories=entries))

        # A matching file digest alone cannot establish a valid manifest or version.
        snapshot = folder / "dependencies.json"
        payload = json.loads(snapshot.read_bytes())
        [directory] = payload["directories"]
        for change in (dict(version=True), dict(directories=[directory, dict(directory, name="B")])):
            with self.subTest(snapshot=list(change)):
                data = json.dumps(dict(payload, **change)).encode("utf-8")
                snapshot.write_bytes(data)
                reject(dict(record, digest=hashlib.sha256(data).hexdigest()))

    def test_dependency_write_failure_keeps_previous_run(self):
        import errno
        import resource

        case = self.dependency_demo()
        previous = self.cli(case, "run")["run_dir"]
        for n in range(55):
            (case / "inputs/A" / str(n)).touch()
        self.cli(case, "check")

        def limit_file_size():
            resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))

        failure = self.cli(case, "run", expected=1, preexec_fn=limit_file_size)
        self.assertIn(os.strerror(errno.EFBIG), failure["error"])
        self.assertEqual(list((case / "runs").iterdir()), [Path(previous)])
        self.assertEqual(self.cli(case, "status")["selected"], previous)

    def test_dependency_filename_encoding(self):
        case = self.dependency_demo()
        (case / "inputs/A/中文 文件").touch()
        self.cli(case, "run")
        (case / "inputs/A" / os.fsdecode(b"\xff")).touch()
        with self.subTest(command="check"):
            failure = self.cli(case, "check", expected=1)
            self.assertIn("UTF-8", failure["error"])
        with self.subTest(command="status"):
            comparison = self.cli(case, "status", "--verify-inputs")["comparison"]
            self.assertEqual(comparison["state"], "unavailable")
            self.assertIn("current_directories", comparison["unavailable"])

    def test_dependency_guidance(self):
        case = self.new("使用说明", "--demo")
        help_text = subprocess.check_output([sys.executable, "-B", self.duck, "case", "status", "--help"],
                                            cwd=case, encoding="utf-8", timeout=30)
        for source, text in (("help", help_text), ("AGENTS.md", (case / "AGENTS.md").read_text(encoding="utf-8"))):
            with self.subTest(source=source):
                self.assertIn("dependency_dirs", text)
                self.assertIn("--brief", text)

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
        status = self.cli(case, "status", "--verify-inputs")
        self.assertEqual(status["comparison"]["state"], "match")
        self.assertIs(status["result"]["ok"], False)

    def test_shared_and_nested_inputs(self):
        shared = self.base / "shared"
        shared.mkdir()
        shutil.copyfile(self.liblog, shared / "liblog.so")
        (shared / "assets").mkdir()
        assets = shared / "assets/data.bin"
        assets.write_bytes(b"one")
        self.root = self.base / "another root"
        self.cli(self.base, "setup", self.root, "--shared", shared)
        case = self.new("shared")
        config = case / "case.json"
        settings = json.loads(config.read_bytes())
        settings.update(library="@shared/liblog.so", dependency_dirs=["@shared/assets"])
        config.write_text(json.dumps(settings), encoding="utf-8")
        self.cli(case, "check")
        self.cli(case, "run")
        self.assertEqual(self.cli(case, "status", "--verify-inputs")["comparison"]["state"], "match")
        assets.write_bytes(b"two")
        changed = self.cli(case, "status", "--verify-inputs")["comparison"]
        self.assertEqual(changed["state"], "different")
        self.assertEqual(changed["changed_directories"],
                         [dict(directory="@shared/assets", path="data.bin", change="changed")])
        assets.write_bytes(b"one")
        self.assertEqual(self.cli(case, "status", "--verify-inputs")["comparison"]["state"], "match")
        settings["library"] = "@shared/../kit/liblog.so"
        config.write_text(json.dumps(settings), encoding="utf-8")
        self.cli(case, "check", expected=1)
        shared.rename(case / "inputs/shared")
        settings["library"] = "@shared/liblog.so"
        config.write_text(json.dumps(settings), encoding="utf-8")
        self.assertEqual(self.cli(case, "status", "--verify-inputs")["comparison"]["state"], "unavailable")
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
                      dict(insn_trace={"compression": "zip"}),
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

    def test_jni_exception_trace(self):
        case = self.new("异常跟踪", "--demo")
        manifest = case / "case.json"
        settings = json.loads(manifest.read_bytes())
        library = DUCK.parent / "tests/so-runtime/libjni_optional_class.so"
        shutil.copyfile(library, case / "inputs" / library.name)
        # Only classes2.dex declares OptionalFeature. Use the real first
        # DEX to exercise the loader's failed lookup and exception state.
        source = Path(__file__).resolve().parents[1] / "tests/fixtures/dex/multidex.zip"
        with zipfile.ZipFile(source) as archive:
            (case / "inputs/classes.dex").write_bytes(archive.read("classes.dex"))
        settings.update(library=library.name, dex_loader="classes.dex")
        for trace in (False, True):
            manifest.write_text(json.dumps(dict(settings, jni_trace=trace)), encoding="utf-8")
            result = self.cli(case, "run", expected=1)
            self.assertEqual(result["jni_on_load"], "0x00010006")
            self.assertEqual(result["jni_registered"], 0)
            self.assertEqual(result["jni_diagnostics"], 2)
            log = (Path(result["run_dir"]) / "stderr.log").read_text()
            events = [line for line in log.splitlines() if line.startswith("jni-exception ")]
            self.assertEqual(events, [
                "jni-exception tid=1 operation=FindClass before=0 after=1",
                "jni-exception tid=1 operation=ExceptionClear before=1 after=0",
                "jni-exception tid=1 operation=ExceptionClear before=0 after=0",
            ] if trace else [])

            saved = Path(result["run_dir"]) / "result.json"
            before = saved.read_bytes()
            report = self.cli(case, "jni", saved.parent.name)
            self.assertFalse(report["run_ok"])
            self.assertEqual(report["jni_diagnostics"], 2)
            self.assertEqual([x["operation"] for x in report["groups"]], ["FindClass", "RegisterNatives"])
            self.assertIs(report["exception_trace_observed"], trace)
            self.assertEqual(len(report["exception_events"]), len(events))
            self.assertEqual(saved.read_bytes(), before)

    def test_jni_evidence_validation(self):
        case = self.new("读取 已有记录", "--demo")
        completed = self.cli(case, "run")
        folder = Path(completed["run_dir"])
        self.cli(case, "jni", expected=2)
        args = ("jni", folder.name)
        empty = self.cli(case, *args)
        self.assertTrue(empty["run_ok"])
        self.assertEqual(empty["groups"], [])
        self.assertFalse(empty["exception_trace_observed"])
        for invalid in ("../" + folder.name, "latest", "000", "runs/" + folder.name):
            self.cli(case, "jni", invalid, expected=1)
        link = case / "runs/20250101T000000.000001Z"
        link.symlink_to(folder, target_is_directory=True)
        self.cli(case, "jni", link.name, expected=1)
        log = folder / "stderr.log"
        data = log.read_bytes()
        for broken in (b"", data[:-1], b"jni-exception tid=1 operation=ExceptionCheck before=? after=0\n" + data,
                       b"jni: missing-class class=x name= signature= slot=6 tid=2\n" + data):
            log.write_bytes(broken)
            self.cli(case, *args, expected=1)
        log.unlink()
        log.symlink_to(folder / "stdout.log")
        self.cli(case, *args, expected=1)

    def test_jni_interrupted_initialization(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            result = dict(run_dir=temp, ok=False, finish="failed", worker_exit=1)
            cleanup = "init-so: phase=cleanup after=target.JNI_OnLoad elapsed_us=12 remaining_us=34\n"
            summary = 'init-so: jni_requests={"total":0,"entries":[],"omitted":0}\n'
            end = ("init-so: phase=target.JNI_OnLoad error=guest execution failed status=failed "
                   "elapsed_us=12 remaining_us=34 cleanup_us=5\n")
            log = folder / "stderr.log"
            log.write_text(cleanup + summary + end)
            report = jni_diagnostics.jni_evidence(folder, result)
            self.assertFalse(report["run_ok"])
            self.assertEqual(report["phase"], "target.JNI_OnLoad")
            self.assertIsNone(report["jni_on_load"])
            self.assertEqual((report["count_source"], report["jni_diagnostics"]), ("jni_requests.total", 0))
            for bad in (dict(ok=True, jni_diagnostics=0), dict(jni_diagnostics=1), dict(jni_diagnostics=False)):
                with self.assertRaises(ValueError):
                    jni_diagnostics.jni_evidence(folder, dict(result, **bad))
            for bad in ("", summary, cleanup, summary + cleanup, cleanup + summary * 2,
                        cleanup.replace("12", "11") + summary, cleanup + summary + "unrelated\n",
                        cleanup + summary.replace("0", "true"), cleanup + summary.replace("0", "1", 1),
                        cleanup + summary.replace('{"total"', '{"total":0,"total"')):
                log.write_text(bad + end)
                with self.assertRaises(ValueError):
                    jni_diagnostics.jni_evidence(folder, result)

    def test_jni_group_counts(self):
        # Keep operation and reason in the key. A normal null result is not a failure.
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            field = ("jni: missing-field class=Example name=f signature=I slot=100 tid=2 "
                     "operation=GetIntField reason=class-mismatch\n")
            data = ("jni-call tid=2 Example.empty()Ljava/lang/Object;() = 0x0 returned_null=true\n"
                    "jni-field-type tid=2 operation=GetIntField owner=Base receiver=Example\n")
            data += field + field.replace("class-mismatch", "type-mismatch") + field
            data += "init-so: phase=validate error=strict-jni status=failed elapsed_us=1 remaining_us=1 cleanup_us=1\n"
            (folder / "stderr.log").write_text(data)
            result = dict(run_dir=temp, ok=False, finish="failed", jni_diagnostics=3)
            summary = jni_diagnostics.jni_evidence(folder, result)
            a, b = summary["groups"]
            self.assertEqual((a["count"], a["first_line"], a["last_line"], b["count"]), (2, 3, 5, 1))
            self.assertEqual(summary["field_types"][0]["owner"], "Base")
            for invalid in (dict(run_dir=temp + "/copy"), dict(jni_diagnostics=None), dict(finish="ok")):
                with self.assertRaises(ValueError):
                    jni_diagnostics.jni_evidence(folder, dict(result, **invalid))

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
            if "compression" in options:
                self.assertEqual(trace["compression"], "gzip")
                self.assertEqual(Path(trace["path"]), folder / "insn/code.log.gz")
            else:
                self.assertNotIn("compression", trace)
                self.assertEqual(Path(trace["path"]), folder / "insn/code.log")
            self.assertEqual(trace["limit"], options.get("limit", 0))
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
        for options in ({}, dict(limit=0), dict(limit=(1 << 64) - 1)):
            with self.subTest(options=options):
                trace = run(options)["insn_trace"]
                self.assertGreater(trace["lines"], 2)
                self.assertIs(trace["limit_reached"], False)

        capped = run(dict(limit=2))
        self.assertEqual(capped["jni_registered"], 2)
        self.assertEqual(capped["jni_diagnostics"], 0)
        trace = capped["insn_trace"]
        self.assertEqual(trace["lines"], 2)
        self.assertTrue(trace["has_records"] and trace["limit_reached"])
        code = Path(trace["path"])
        first, _ = code.read_bytes().splitlines()
        offset = int(first.split(b"\t")[2], 16)
        compressed = run(dict(limit=2, compression="gzip"))["insn_trace"]
        self.assertEqual(compressed["lines"], 2)
        self.assertTrue(compressed["has_records"] and compressed["limit_reached"])
        compressed_code = Path(compressed["path"])
        self.assertEqual({p.name for p in compressed_code.parent.iterdir()},
                         {"code.log.gz", "threads.tsv.gz", "bl.log.gz", "rw.log.gz"})
        with gzip.open(compressed_code, "rb") as stream:
            self.assertEqual(int(stream.readline().split(b"\t")[2], 16), offset)

        selected = run(dict(offset=offset, size=4))["insn_trace"]
        self.assertTrue(selected["has_records"])
        self.assertFalse(selected["limit_reached"])
        rows = Path(selected["path"]).read_bytes().splitlines()
        self.assertEqual(len(rows), selected["lines"])
        self.assertEqual({int(row.split(b"\t")[2], 16) for row in rows}, {offset})

        # The first ELF header word belongs to the SO but cannot execute.
        for options in (dict(offset=0, size=4), dict(offset=0, size=4, compression="gzip")):
            empty = run(options)["insn_trace"]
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
