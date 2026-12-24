# SPDX-License-Identifier: GPL-2.0-only
"""Host-only launch contract tests. No Android tools or real APKs are used."""

import hashlib
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

if __package__:
    from . import activity
else:
    import activity


APK = b"local fixture"
PACKAGE = "org.example.demo"
SERIAL = "device-private"
BASE = "/data/app/~~a-b==/org.example.demo-XyZ==/base.apk"
BADGING = f"package: name='{PACKAGE}' versionCode='1'\nlaunchable-activity: name='.Entry' label='Demo'"
LIST = f"package:{PACKAGE}"
PATH = f"package:{BASE}\npackage:/data/app/split_config.en.apk"
HASH = f"{hashlib.sha256(APK).hexdigest()}  {BASE}"
START = "Status: ok\nLaunchState: COLD\nActivity: org.example.demo/.Entry\nComplete"
TOP = f"""ACTIVITY MANAGER TOP-RESUMED (dumpsys activity top-resumed)
packageName={PACKAGE} processName={PACKAGE}:ui
launchedFromUid=2000 launchedFromPackage=com.android.shell launchedFromFeature=null userId=10
app=ProcessRecord{{33becf0 1343:{PACKAGE}:ui/u10a184}}
mActivityComponent={PACKAGE}/.Home
state=RESUMED delayedResume=false finishing=false
"""


def reply(text, code=0, error=""):
    return subprocess.CompletedProcess([], code, text, error)


class LaunchTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.apk = Path(directory.name).resolve() / "演示 app.apk"
        self.apk.write_bytes(APK)
        runner = patch.object(activity.subprocess, "run")
        self.run_command = runner.start()
        self.addCleanup(runner.stop)
        sleep = patch.object(activity.time, "sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def launch(self, *answers, serial=SERIAL, peer=False):
        self.run_command.reset_mock()
        self.run_command.side_effect = [reply(s) if isinstance(s, str) else s for s in answers]
        return activity.launch(self.apk, serial=serial, adb="adb", aapt="aapt", timeout=10,
                               require_debuggable=peer)

    def apk_argument(self):
        return "base.apk" if os.name == "nt" else str(self.apk)

    def test_windows_aapt_gets_relative_ascii_path(self):
        def check(argv, **options):
            self.assertEqual(argv[-1], "base.apk")
            self.assertEqual((Path(options["cwd"]) / "base.apk").read_bytes(), APK)
            return reply("invalid")
        self.run_command.side_effect = check
        with self.assertRaisesRegex(RuntimeError, "launcher"):
            activity.launch(self.apk, serial=SERIAL, adb="adb", aapt="aapt.exe", timeout=10)
        self.assertFalse(Path(self.run_command.call_args.kwargs["cwd"]).exists())
        self.assertEqual(self.apk.read_bytes(), APK)

    def commands(self):
        return [call.args[0] for call in self.run_command.call_args_list]

    def test_reuse_and_same_package_transition(self):
        result = self.launch(BADGING, "10", LIST, PATH, HASH, START, TOP)
        self.assertEqual(result, dict(package=PACKAGE, launcher=PACKAGE + ".Entry",
                                      activity=PACKAGE + ".Home", pid=1343, installation="reused",
                                      elapsed_ms=result["elapsed_ms"], sha256=hashlib.sha256(APK).hexdigest()))
        self.assertGreaterEqual(result["elapsed_ms"], 0)
        commands = self.commands()
        self.assertEqual(commands[0], ("aapt", "dump", "badging", self.apk_argument()))
        self.assertTrue(all(cmd[:4] == ("adb", "-s", SERIAL, "shell") for cmd in commands[1:]))
        self.assertEqual(commands[4][4:], ("sha256sum", f"'{BASE}'"))
        self.assertEqual(commands[5][4:], ("am", "start", "-W", "--user", "10",
                                           "-a", "android.intent.action.MAIN",
                                           "-c", "android.intent.category.LAUNCHER",
                                           "-n", PACKAGE + "/" + PACKAGE + ".Entry"))
        self.assertIn("dumpsys activity top-resumed", commands[6][4])

    def test_new_install_verifies_base_and_quotes_nested_launcher(self):
        result = self.launch(BADGING.replace(".Entry", ".Entry$Alias"), "10", LIST + ".other",
                             "Performing Streamed Install\nSuccess", PATH, HASH, START, "", TOP)
        self.assertEqual(result["installation"], "installed")
        self.assertEqual(self.commands()[3], ("adb", "-s", SERIAL, "install", "-R", "--user",
                                              "10", self.apk_argument()))
        self.assertEqual(self.commands()[6][-1], f"'{PACKAGE}/{PACKAGE}.Entry$Alias'")

    def test_verified_install_survives_later_launch_failure(self):
        observation = Mock(report={})
        observation.before_start.side_effect = RuntimeError("blocked before launch")
        self.run_command.side_effect = list(map(reply, (BADGING, "10", "", "Success", PATH, HASH)))
        with self.assertRaisesRegex(RuntimeError, "blocked before launch"):
            activity.launch(self.apk, serial=SERIAL, adb="adb", aapt="aapt", timeout=10, observation=observation)
        self.assertEqual(observation.report, dict(installation="installed", package=PACKAGE,
                                                  sha256=hashlib.sha256(APK).hexdigest()))

    def test_no_overwrite_even_if_package_appears_during_install(self):
        failure = reply("", 1, f"{SERIAL}: Failure [INSTALL_FAILED_ALREADY_EXISTS]")
        with self.assertRaisesRegex(RuntimeError, "INSTALL_FAILED_ALREADY_EXISTS") as caught:
            self.launch(BADGING, "10", "", failure)
        self.assertNotIn(SERIAL, str(caught.exception))
        self.assertEqual(len(self.commands()), 4)

    def test_mismatch_does_not_install_or_start(self):
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            self.launch(BADGING, "10", LIST, PATH, "0" * 64 + "  " + BASE)
        self.assertEqual(len(self.commands()), 5)
        self.assertTrue(all("install" not in cmd and "start" not in cmd for cmd in self.commands()))

    def test_reject_invalid_input_before_adb(self):
        with self.assertRaisesRegex(RuntimeError, "serial"):
            self.launch(serial="")
        self.run_command.assert_not_called()
        for badging in (BADGING.splitlines()[0], BADGING.replace(".Entry", ".Entry;exit")):
            with self.subTest(badging=badging), self.assertRaises(RuntimeError):
                self.launch(badging)
            self.assertEqual(len(self.commands()), 1)

    def test_peer_checks_before_install(self):
        with self.assertRaisesRegex(RuntimeError, "debuggable"):
            self.launch(BADGING, peer=True)
        self.assertEqual(len(self.commands()), 1)
        with self.assertRaisesRegex(RuntimeError, "user 0"):
            self.launch(BADGING + "\napplication-debuggable", "10", peer=True)
        self.assertEqual(len(self.commands()), 2)

    def test_query_failure_is_not_an_absent_package(self):
        for failure in (reply("", 1, SERIAL), "Error: unknown option"):
            with self.subTest(failure=failure), self.assertRaises(RuntimeError):
                self.launch(BADGING, "10", failure)
            self.assertEqual(len(self.commands()), 3)

    def test_reject_start_failure_or_unverified_foreground(self):
        with self.assertRaisesRegex(RuntimeError, "am start"):
            self.launch(BADGING, "10", LIST, PATH, HASH, "Status: timeout")
        for invalid in (TOP.replace(PACKAGE, PACKAGE + ".other"), TOP.replace("1343:", "0:"),
                        TOP.replace("RESUMED delayed", "PAUSED delayed"), TOP.replace("userId=10", "userId=0"),
                        TOP.replace("mActivityComponent=" + PACKAGE, "mActivityComponent=org.example.other")):
            with self.subTest(snapshot=invalid), self.assertRaisesRegex(RuntimeError, "PID"):
                self.launch(BADGING, "10", LIST, PATH, HASH, START, invalid, invalid, invalid)

    def test_permission_prompt_is_not_foreground_success(self):
        prompt = TOP.replace(PACKAGE, "com.google.android.permissioncontroller").replace(
            ".Home", "com.android.permissioncontroller.permission.ui.GrantPermissionsActivity")
        with self.assertRaisesRegex(RuntimeError, "permission dialog"):
            self.launch(BADGING, "10", LIST, PATH, HASH, START, prompt, prompt, prompt)
        self.assertEqual(len(self.commands()), 9)

    def test_timeout_redacts_command(self):
        with self.assertRaisesRegex(RuntimeError, "timed out") as caught:
            self.launch(BADGING, subprocess.TimeoutExpired(["adb", "-s", SERIAL], 1))
        self.assertNotIn(SERIAL, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
