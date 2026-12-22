#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

import android_so_initialize as so
from android_so_initialize import InitializationError, RESULT_PREFIX, initialization_receipt


PACKAGE = "org.example.fixture"
LIBRARY = "libfixture.so"
ARM64_PATH = f"lib/arm64-v8a/{LIBRARY}"


def evidence(**changes):
    return {"package": PACKAGE, "library": LIBRARY, "jni_on_load_version": 0x10006,
            "constructor": 42} | changes


def reply(payload):
    return {"exit_code": 0, "instrumentation_code": -1,
            "output": RESULT_PREFIX + json.dumps(payload) + "\nINSTRUMENTATION_CODE: -1\n"}


class ReceiptTest(unittest.TestCase):
    def test_accepts_explicit_null_version(self):
        payload = evidence(jni_on_load_version=None)
        self.assertEqual(initialization_receipt(reply(payload), PACKAGE, LIBRARY), payload)

    def test_rejects_invalid_version_or_constructor(self):
        for field in ("constructor", "jni_on_load_version"):
            for invalid in (0, -1, True, "1"):
                with self.subTest(field=field, invalid=invalid), self.assertRaises(InitializationError):
                    initialization_receipt(reply(evidence(**{field: invalid})), PACKAGE, LIBRARY)

    def test_rejects_a_receipt_for_another_package_or_library(self):
        for payload in (evidence(package=f"{PACKAGE}.other"), evidence(library="libfixture_extra.so")):
            with self.subTest(payload=payload), self.assertRaisesRegex(InitializationError, "selected package and library"):
                initialization_receipt(reply(payload), PACKAGE, LIBRARY)

    def test_rejects_failure_or_truncation_even_with_a_matching_payload(self):
        for change in ({"instrumentation_code": 0}, {"instrumentation_code": None},
                       {"output_truncated": True}):
            with self.subTest(change=change), self.assertRaisesRegex(InitializationError, "complete successful result"):
                initialization_receipt(reply(evidence()) | change, PACKAGE, LIBRARY)

    def test_requires_one_exact_result_line(self):
        valid = reply(evidence())
        output = valid["output"]
        for invalid_output in ("shell echo: " + output, output + output):
            with self.subTest(output=invalid_output), self.assertRaisesRegex(InitializationError, "no unique"):
                initialization_receipt(valid | {"output": invalid_output}, PACKAGE, LIBRARY)

class AdbInitializationTest(unittest.TestCase):
    def setUp(self):
        output = TemporaryDirectory()
        self.addCleanup(output.cleanup)
        self.root = Path(output.name)
        self.output = self.root / "results"
        self.adb_path = str(self.root / "standalone adb")
        self.serial = "fixture-device:5555"
        self.runner = ".FixtureInstrumentation"
        self.aapt = str(self.root / "fixture aapt")
        self.commands = Mock()

    def adb(self, *args):
        return [self.adb_path, "-s", self.serial, *args]

    def launch(self, *options):
        argv = ["android_so_initialize.py", "--adb", self.adb_path, "--output-dir", str(self.output),
                "--runner", self.runner, "--library", LIBRARY, *options]
        with (patch.object(so.sys, "argv", argv), patch.object(so.subprocess, "run", self.commands),
              redirect_stdout(StringIO()), redirect_stderr(StringIO())):
            so.main()

    def instrument(self):
        return self.adb("shell", "am", "instrument", "-w", "-r", "-e", "duckdroid_so", LIBRARY,
                        f"{PACKAGE}/{self.runner}")

    def ready_responses(self):
        return [CompletedProcess([], 0, stdout="armeabi-v7a,arm64-v8a\n"),
                CompletedProcess([], 0, stdout="35\n")]

    def ready_commands(self):
        return [self.adb("shell", "getprop", "ro.product.cpu.abilist"),
                self.adb("shell", "getprop", "ro.build.version.sdk")]

    def assert_commands(self, expected):
        self.assertEqual([execution.args[0] for execution in self.commands.call_args_list], expected)

    def read(self, filename):
        return json.loads((self.output / filename).read_text(encoding="utf-8"))

    def make_apk(self, entry=ARM64_PATH):
        path = self.root / "fixture input.apk"
        with ZipFile(path, "w") as archive:
            archive.writestr(entry, b"synthetic test member")
        return path

    def test_runs_selected_adb_device_for_an_installed_package(self):
        payload = evidence()
        self.commands.side_effect = [*self.ready_responses(),
                                     CompletedProcess([], 0, stdout=reply(payload)["output"])]

        self.launch("--serial", self.serial, "--package", PACKAGE)

        self.assert_commands([*self.ready_commands(), self.instrument()])
        self.assertEqual(self.read("android-device.json"),
                         {"serial": self.serial, "sdk": "35", "abis": ["armeabi-v7a", "arm64-v8a"]})
        self.assertEqual(self.read("so-initialization.json"), {
            "verified": True, "source": "app_instrumentation", "backend": "adb", "android_sdk": "35",
            "runner": self.runner, "evidence": payload,
        })
        self.assertEqual(self.read("progress.json")["stage"], "passed")

    def test_inspects_and_installs_the_exact_arm64_apk(self):
        apk = self.make_apk()
        inspect = [self.aapt, "dump", "badging", str(apk)]
        self.commands.side_effect = [
            CompletedProcess([], 0, stdout=f"package: name='{PACKAGE}' versionCode='1'\n"),
            *self.ready_responses(), CompletedProcess([], 0, stdout="Performing Streamed Install\nSuccess\n"),
            CompletedProcess([], 0, stdout=reply(evidence())["output"]),
        ]

        self.launch("--serial", self.serial, "--aapt", self.aapt, "--host-apk", str(apk))

        self.assert_commands([inspect, *self.ready_commands(), self.adb("install", str(apk)), self.instrument()])
        self.assertEqual(self.read("apk-inspection.json"), {
            "package": PACKAGE, "native_libraries": [{"abi": "arm64-v8a", "path": ARM64_PATH}],
        })
        self.assertIs(self.read("apk-install-receipt.json")["installed"], True)
        self.assertEqual(self.read("so-initialization.json")["evidence"]["package"], PACKAGE)

    def test_rejects_apk_without_exact_arm64_library_before_adb(self):
        apk = self.make_apk(f"lib/armeabi-v7a/{LIBRARY}")

        with self.assertRaisesRegex(InitializationError, "one exact entry"):
            self.launch("--serial", self.serial, "--aapt", self.aapt, "--host-apk", str(apk))

        self.commands.assert_not_called()
        self.assertEqual(self.read("progress.json")["stage"], "failed")

    def test_requires_explicit_device_and_excludes_local_guest_arguments(self):
        for options in ((), ("--serial", self.serial, "--", "mock-mcp"),
                        ("--serial", self.serial, "--profile", "not-used.json")):
            with self.subTest(options=options), self.assertRaises(SystemExit) as error:
                self.launch("--package", PACKAGE, *options)
            self.assertEqual(error.exception.code, 2)
        self.commands.assert_not_called()

    def test_rejects_invalid_timeouts_before_adb(self):
        for option in ("--response-timeout", "--timeout"):
            for value in ("-1", "0", "inf", "nan"):
                with self.subTest(option=option, value=value), self.assertRaises(SystemExit) as error:
                    self.launch("--serial", self.serial, "--package", PACKAGE, option, value)
                self.assertEqual(error.exception.code, 2)
        self.commands.assert_not_called()

    def test_response_timeout_preserves_stage_and_error(self):
        failure = TimeoutExpired(self.instrument(), 3)
        self.commands.side_effect = [*self.ready_responses(), failure]
        with self.assertRaises(TimeoutExpired):
            self.launch("--serial", self.serial, "--package", PACKAGE, "--response-timeout", "3")
        self.assertEqual(self.commands.call_args.kwargs["timeout"], 3)
        progress = self.read("progress.json")
        self.assertEqual(progress["stage"], "failed")
        self.assertEqual(progress["last_observation"]["stage"], "running_instrumentation")
        self.assertEqual(progress["error"], str(failure))
        self.assertFalse((self.output / "so-initialization.json").exists())

    def test_exhausted_total_timeout_stops_before_next_command(self):
        self.commands.side_effect = self.ready_responses()
        with patch.object(so.time, "monotonic", side_effect=lambda: 3 * self.commands.call_count):
            with self.assertRaisesRegex(InitializationError, "timed out"):
                self.launch("--serial", self.serial, "--package", PACKAGE, "--timeout", "3")
        self.assert_commands(self.ready_commands()[:1])
        self.assertEqual(self.commands.call_args.kwargs["timeout"], 3)
        self.assertEqual(self.read("progress.json")["stage"], "failed")

    def test_reports_device_command_error(self):
        self.commands.return_value = CompletedProcess([], 1, stdout="error: device offline\n")
        with self.assertRaisesRegex(InitializationError, "device offline"):
            self.launch("--serial", self.serial, "--package", PACKAGE)
        self.assert_commands(self.ready_commands()[:1])
        self.assertIn("device offline", self.read("progress.json")["error"])

    def test_stops_on_unsupported_device_abi(self):
        self.commands.return_value = CompletedProcess([], 0, stdout="x86_64,arm64-v8a_other\n")

        with self.assertRaisesRegex(InitializationError, "does not support arm64-v8a"):
            self.launch("--serial", self.serial, "--package", PACKAGE)

        self.assert_commands(self.ready_commands()[:1])
        self.assertFalse((self.output / "so-initialization.json").exists())

    def test_install_requires_a_success_line(self):
        apk = self.make_apk()
        inspect = [self.aapt, "dump", "badging", str(apk)]
        self.commands.side_effect = [
            CompletedProcess([], 0, stdout=f"package: name='{PACKAGE}'\n"),
            *self.ready_responses(), CompletedProcess([], 0, stdout="Success? No usable install receipt\n"),
        ]

        with self.assertRaisesRegex(InitializationError, "did not confirm installation"):
            self.launch("--serial", self.serial, "--aapt", self.aapt, "--host-apk", str(apk))

        self.assert_commands([inspect, *self.ready_commands(), self.adb("install", str(apk))])
        self.assertIs(self.read("apk-install-receipt.json")["installed"], False)
        self.assertFalse((self.output / "so-initialization.json").exists())

    def test_keeps_failed_instrumentation_evidence_without_verification(self):
        output = reply(evidence())["output"]
        failures = [
            (1, output), (0, output.replace("CODE: -1", "CODE: 0")),
            (0, output.replace("INSTRUMENTATION_CODE: -1\n", "")),
            (0, output + "INSTRUMENTATION_CODE: -1\n"),
            (0, output + "INSTRUMENTATION_FAILED: misleading finish code\n"),
            (0, output + "INSTRUMENTATION_ABORTED: misleading finish code\n"),
        ]
        for index, (exit_code, stdout) in enumerate(failures):
            with self.subTest(exit_code=exit_code, stdout=stdout):
                self.output = self.root / f"failed-{index}"
                self.commands.reset_mock()
                self.commands.side_effect = [*self.ready_responses(),
                                             CompletedProcess([], exit_code, stdout=stdout)]
                with self.assertRaisesRegex(InitializationError, "complete successful result"):
                    self.launch("--serial", self.serial, "--package", PACKAGE)

                self.assert_commands([*self.ready_commands(), self.instrument()])
                self.assertEqual(self.read("instrumentation.json")["output"], stdout)
                self.assertEqual(self.read("progress.json")["stage"], "failed")
                self.assertFalse((self.output / "so-initialization.json").exists())


if __name__ == "__main__":
    unittest.main()
