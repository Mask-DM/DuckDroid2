# SPDX-License-Identifier: GPL-2.0-only
"""Host-only AVD lifecycle tests. No emulator process or adb server is started."""

import argparse
import contextlib
import io
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

if __package__:
    from . import emulator
else:
    import emulator


SERIAL = "emulator-5592"
ABSENT = subprocess.CompletedProcess([], 1, "", f"error: device '{SERIAL}' not found\n")
OFFLINE = subprocess.CompletedProcess([], 1, "", "error: device offline\n")
NAME = "TestDevice\r\r\nOK\r\r\n"
READY = [NAME, "1", "enabled", "0", "35", "15", "4096", "2024-09-05", "6.6.50",
         "x86_64,arm64-v8a", "libndk_translation.so", "test/image"]


class EmulatorTest(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"ANDROID_AVD_HOME": ""})
        env.start()
        self.addCleanup(env.stop)
        self.parser = argparse.ArgumentParser()
        emulator.add_parser(self.parser.add_subparsers(dest="action", required=True))
        self.run_adb = self.patch(emulator.subprocess, "run")
        self.popen = self.patch(emulator.subprocess, "Popen")
        self.child = self.popen.return_value
        self.child.poll.return_value = None
        self.patch(emulator.time, "sleep")

    def patch(self, obj, name):
        stub = patch.object(obj, name)
        self.addCleanup(stub.stop)
        return stub.start()

    def args(self, op, *extra, serial=SERIAL, avd="TestDevice"):
        return self.parser.parse_args(["emulator", op, "--avd", avd, "--serial", serial,
                                       "--adb", "adb", *extra])

    def run_op(self, args, *replies):
        self.run_adb.side_effect = [subprocess.CompletedProcess([], 0, line, "")
                                    if isinstance(line, str) else line for line in replies]
        report = {}
        emulator.execute(args, report)
        return report

    def commands(self):
        commands = [c.args[0] for c in self.run_adb.call_args_list]
        self.assertTrue(all(c[:3] == ["adb", "-s", SERIAL] for c in commands))
        return [c[3:] for c in commands]

    def test_reject_invalid_serial_or_avd(self):
        for serial, name in (("phone-1234", "lab"), ("emulator-5591", "lab"),
                             ("emulator-0000", "lab"), (SERIAL, "../lab"), (SERIAL, "-wipe-data")):
            with self.subTest(serial=serial, name=name), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    self.args("stop", serial=serial, avd=name)
                self.assertEqual(exc.exception.code, 2)
        self.run_adb.assert_not_called()

    def test_start_read_only_and_wait_for_boot(self):
        with TemporaryDirectory() as root:
            home = Path(root) / "模拟 器"
            home.mkdir()
            (home / "TestDevice.ini").write_text("target=android-35\n", encoding="utf-8")
            args = self.args("start", "--avd-home", str(home), "--emulator", "emu", "--headless")
            result = self.run_op(args, ABSENT, ABSENT, OFFLINE, "device", NAME, "",
                                 "device", *READY)
            cmd = self.popen.call_args.args[0]
            self.assertEqual(cmd[:5], ["emu", "-avd", "TestDevice", "-port", "5592"])
            self.assertTrue({"-read-only", "-no-snapshot", "-no-window"}.issubset(cmd))
            self.assertEqual(self.popen.call_args.kwargs["env"]["ANDROID_AVD_HOME"], str(home.resolve()))
        self.assertTrue(result["running"] and result["boot_completed"] and result["offline"])
        self.assertEqual(result["abis"], ["x86_64", "arm64-v8a"])
        self.assertEqual(result["native_bridge"], "libndk_translation.so")
        self.assertNotIn(["emu", "kill"], self.commands())
        self.assertEqual(result["platform"]["api"], 35)
        self.assertEqual(result["platform"]["release"], "15")
        self.assertEqual(result["platform"]["page_size"], 4096)
        self.assertEqual(result["platform"]["kernel"], "6.6.50")

    def test_different_target_fails_before_spawning(self):
        with TemporaryDirectory() as root:
            (Path(root) / "TestDevice.ini").write_text("target=android-36\n", encoding="utf-8")
            os.environ["ANDROID_AVD_HOME"] = root
            with self.assertRaisesRegex(RuntimeError, "targets API 36"):
                self.run_op(self.args("start"), ABSENT)
        self.popen.assert_not_called()

    def test_runtime_api_and_page_size_must_be_verified(self):
        with self.assertRaisesRegex(RuntimeError, "running API 34"):
            self.run_op(self.args("start"), ABSENT, "device", *READY[:4], "34")
        self.child.terminate.assert_called_once()
        with self.assertRaisesRegex(RuntimeError, "page size"):
            self.run_op(self.args("status"), "device", *READY[:6], "4095", *READY[7:])
        result = self.run_op(self.args("start", "--require-api", "34"), ABSENT, "device",
                             *READY[:4], "34", "14", *READY[6:])
        self.assertEqual(result["platform"]["api"], 34)

    def test_start_never_reuses_existing_or_treats_broken_adb_as_absent(self):
        for state in ("device", OFFLINE, subprocess.CompletedProcess([], 1, "", "server down")):
            with self.subTest(state=state), self.assertRaises(RuntimeError):
                self.run_op(self.args("start"), state)
        self.popen.assert_not_called()

    def test_boot_timeout_terminates_only_owned_process(self):
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            self.run_op(self.args("start"), ABSENT, subprocess.TimeoutExpired(["adb"], 1))
        self.child.terminate.assert_called_once()
        self.assertNotIn(["emu", "kill"], self.commands())

    def test_reject_incomplete_metadata_after_boot(self):
        with self.assertRaisesRegex(RuntimeError, "network settings"):
            self.run_op(self.args("start"), ABSENT, "device", NAME, "1", "unknown", *READY[3:])
        self.child.terminate.assert_called_once()

    def test_boot_fails_if_emulator_exits(self):
        self.child.poll.return_value = 1
        self.child.returncode = 1
        with self.assertRaisesRegex(RuntimeError, "exited"):
            self.run_op(self.args("start"), ABSENT)
        self.child.terminate.assert_not_called()

    def test_status_does_not_toggle_network(self):
        self.assertFalse(self.run_op(self.args("status"), ABSENT)["running"])
        result = self.run_op(self.args("status"), "device", NAME, "1", "disabled", "1", *READY[4:])
        self.assertFalse(result["offline"])
        self.assertEqual(result["wifi_on"], 1)
        self.assertFalse(any("put" in args or "enable" in args for args in self.commands()))
        self.popen.assert_not_called()

    def test_wrong_avd_cannot_receive_shell_or_stop(self):
        for op in ("status", "stop"):
            with self.subTest(op=op), self.assertRaisesRegex(RuntimeError, "AVD name"):
                self.run_op(self.args(op), "device", "TestDevice2\nOK")
        self.assertEqual(self.commands(), [["get-state"], ["emu", "avd", "name"]] * 2)

    def test_stop_requires_acknowledgement_and_disconnect(self):
        with self.assertRaisesRegex(RuntimeError, "acknowledge"):
            self.run_op(self.args("stop"), "device", NAME, "KO: rejected")
        self.run_adb.reset_mock()
        result = self.run_op(self.args("stop"), "device", NAME, "OK: killing emulator\nOK",
                             "device", OFFLINE, ABSENT)
        self.assertFalse(result["running"])
        self.assertEqual(self.commands(), [["get-state"], ["emu", "avd", "name"],
                                           ["emu", "kill"]] + [["get-state"]] * 3)


if __name__ == "__main__":
    unittest.main()
