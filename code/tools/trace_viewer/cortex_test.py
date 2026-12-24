# SPDX-License-Identifier: GPL-2.0-only
"""Offline Cortex API contract tests. No trace files or installed CLI are required."""

import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

if __package__:
    from . import cortex
else:
    import cortex


def response(command, data, **fields):
    message = dict(schema_version=1, command=command, ok=True, data=data, items=["private"])
    message.update(fields)
    return subprocess.CompletedProcess([], 0, json.dumps(message).encode(), b"private")


COUNTS = dict(instruction_steps="13", indexed_steps="14", threads=1)
PROFILE = dict(changed="0", unchanged="2", unmatched=0)
PATH = dict(result="equal", matched="14")


class CortexTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.left = Path(folder.name) / "算术 sample.ktr"
        self.right = self.left.with_name("second.ktr")
        self.left.touch()
        self.right.touch()
        runner = patch.object(cortex.subprocess, "run")
        self.run_cli = runner.start()
        self.addCleanup(runner.stop)

    def test_summary_counts_and_missing_accounting(self):
        check = dict(verdict="pass", capture_integrity="unknown",
                     counts=COUNTS,
                     capture=dict(lossless="unknown", meta=None, accounting=None))
        self.run_cli.side_effect = [response("check", check), response("stats", {"selected_calls": "2"})]
        result = cortex.summary(self.left, cli="cortex", timeout=10)
        self.assertEqual(result, dict(verdict="pass", capture_integrity="unknown", lossless="unknown",
                                      instruction_steps=13, indexed_steps=14, threads=1, calls=2,
                                      dropped_records=None, record_errors=None))
        for call, subcommand in zip(self.run_cli.call_args_list, (["check", str(self.left), "--level", "full"],
                                                                 ["stats", str(self.left), "--group", "thread"])):
            self.assertEqual(call.args[0], ["cortex", "--api", "1", *subcommand, "--output", "summary"])

    def test_compare_omits_raw_items_and_path_details(self):
        self.run_cli.side_effect = [
            response("diff", PROFILE),
            response("diff", dict(PATH, match_basis="image_offset",
                                  confidence="inferred", previous="private")),
        ]
        result = cortex.compare(self.left, self.right, cli="cortex", timeout=10)
        self.assertEqual(result, dict(changed=0, unchanged=2, unmatched=0, path_result="equal",
                                      matched_steps=14, match_basis="image_offset", confidence="inferred"))
        for call, mode in zip(self.run_cli.call_args_list, ("profile", "path")):
            self.assertEqual(call.args[0], ["cortex", "--api", "1", "diff", str(self.left),
                                           "--other", str(self.right), "--mode", mode, "--output", "summary"])

    def test_reject_missing_or_wrong_type_before_query(self):
        wrong_type = self.left.with_suffix(".txt")
        wrong_type.touch()
        for path in (self.left.with_name("missing.ktr"), wrong_type, self.left.parent):
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                cortex.compare(self.left, path, cli="cortex", timeout=10)
        self.run_cli.assert_not_called()

    def test_reject_bad_response_without_echoing_payload(self):
        for reply in (response("check", {"verdict": "fail"}), response("stats", {}),
                      response("check", {}, schema_version=2), response("check", []),
                      response("check", {}, ok=False, error={"code": "CORRUPT_INPUT", "message": "private"}),
                      subprocess.CompletedProcess([], 3, b"private", b"private")):
            self.run_cli.reset_mock()
            self.run_cli.return_value = reply
            with self.subTest(reply=reply), self.assertRaises(RuntimeError) as caught:
                cortex.summary(self.left, cli="cortex", timeout=10)
            self.assertNotIn("private", str(caught.exception))
            self.run_cli.assert_called_once()

    def test_summary_requires_verdict_and_core_counts(self):
        valid = dict(verdict="pass", counts=COUNTS, capture={})
        stats = dict(selected_calls=2)
        for check in (dict(counts=COUNTS, capture={}), dict(valid, verdict=" "),
                      dict(valid, verdict=False), dict(valid, counts={}),
                      *(dict(valid, counts=dict(COUNTS, **{key: None})) for key in COUNTS)):
            self.run_cli.side_effect = [response("check", check), response("stats", stats)]
            with self.subTest(check=check), self.assertRaises(RuntimeError):
                cortex.summary(self.left, cli="cortex", timeout=10)
        for incomplete in ({}, dict(selected_calls=None)):
            self.run_cli.side_effect = [response("check", valid), response("stats", incomplete)]
            with self.subTest(stats=incomplete), self.assertRaises(RuntimeError):
                cortex.summary(self.left, cli="cortex", timeout=10)

    def test_compare_requires_both_results(self):
        for profile, path in (({}, PATH), (PROFILE, {}), (PROFILE, dict(matched=0)),
                              (PROFILE, dict(result="equal")), (PROFILE, dict(PATH, result="")),
                              *((dict(PROFILE, **{key: None}), PATH) for key in PROFILE)):
            self.run_cli.side_effect = [response("diff", profile), response("diff", path)]
            with self.subTest(profile=profile, path=path), self.assertRaises(RuntimeError):
                cortex.compare(self.left, self.right, cli="cortex", timeout=10)

    def test_reject_invalid_counts(self):
        for invalid in (False, -1, "1.5", "oops"):
            self.run_cli.side_effect = [response("diff", dict(PROFILE, changed=invalid)), response("diff", PATH)]
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                cortex.compare(self.left, self.right, cli="cortex", timeout=10)

    def test_timeout_covers_both_queries(self):
        self.run_cli.return_value = response("diff", PROFILE)
        with patch.object(cortex, "monotonic", side_effect=[100, 101, 110]):
            with self.assertRaisesRegex(RuntimeError, "timeout"):
                cortex.compare(self.left, self.right, cli="cortex", timeout=10)
        self.run_cli.assert_called_once()
        self.assertEqual(self.run_cli.call_args.kwargs["timeout"], 9)

    @unittest.skipIf(os.name == "nt", "Windows paths are already native")
    def test_wsl_translation_preserves_spaces(self):
        name = r"C:\traces\sample one.ktr"
        self.run_cli.side_effect = [
            subprocess.CompletedProcess([], 0, (name + "\r\n").encode(), b""),
            response("check", dict(verdict="pass", counts=COUNTS,
                                   capture=dict(meta={"dropped_records": "0"}, accounting={"record_errors": "0"}))),
            response("stats", dict(selected_calls=0)),
        ]
        result = cortex.summary(self.left, cli="cortex.exe", timeout=10)
        self.assertEqual((result["dropped_records"], result["record_errors"]), (0, 0))
        self.assertEqual(result["calls"], 0)
        self.assertIsNone(result["lossless"])
        translate, check, stats = self.run_cli.call_args_list
        self.assertEqual(translate.args[0], ["wslpath", "-w", str(self.left)])
        self.assertEqual((check.args[0][4], stats.args[0][4]), (name, name))


if __name__ == "__main__":
    unittest.main()
