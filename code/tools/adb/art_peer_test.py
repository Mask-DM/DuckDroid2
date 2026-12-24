# SPDX-License-Identifier: GPL-2.0-only
"""Host checks for the debug ART protocol. Device checks are opt-in."""

import subprocess
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import art_peer
else:
    import art_peer


PROBE = (b"ok\t\r\nok\tobject:100000001:org/example/App\r\n"
         b"ok\tobject:100000002:android/app/ContextImpl\r\nok\tb99\r\n")
INITIALIZED = (b"initialized base=0x60180000 span=0x3000 jni_on_load=0x00010006 "
               b"jni_diagnostics=0 jni_registered=0 art_state=open art_starts=1 art_requests=26\n")
SHUTDOWN = b"art-worker: shutdown=eof exit_code=0 signal=0 wait_us=10181\n"


class PeerTest(unittest.TestCase):
    def probe(self, data=PROBE, rc=0):
        result = subprocess.CompletedProcess([], rc, data, b"")
        with patch.object(subprocess, "run", return_value=result):
            return art_peer._probe(["adb"], 2969, time.monotonic() + 5)

    def test_handles_and_pid(self):
        for data in (PROBE, PROBE.replace(b"\r\n", b"\n")):
            self.assertEqual(self.probe(data), ("org.example.App", 1))

    def test_no_missing_or_inconsistent_peer(self):
        for data in (b"", PROBE.replace(b"\t\r", b"\r"), PROBE.replace(b"b99", b"b98"),
                     PROBE.replace(b"100000002", b"100000001"), PROBE.replace(b"100000002", b"200000002"),
                     PROBE.replace(b"100000001", b"1"), PROBE + b"ok\n"):
            with self.subTest(data=data), self.assertRaises(RuntimeError):
                self.probe(data)
        with self.assertRaises(RuntimeError):
            self.probe(rc=1)

    def test_deadline(self):
        with patch.object(subprocess, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "deadline"):
                art_peer._probe(["adb"], 2969, time.monotonic() - 1)
            run.assert_not_called()

    def test_initialized(self):
        self.assertEqual(art_peer._receipt(INITIALIZED, SHUTDOWN),
                         dict(jni_on_load="0x00010006", jni_diagnostics=0, jni_registered=0, art_requests=26))

    def test_reject_absent_jni_or_handshake_only(self):
        for bad in (INITIALIZED.replace(b"0x00010006", b"absent"),
                    INITIALIZED.replace(b"requests=26", b"requests=1"),
                    INITIALIZED.replace(b"diagnostics=0", b"diagnostics=1"),
                    INITIALIZED.replace(b"starts=1", b"starts=2"), INITIALIZED * 2):
            with self.subTest(output=bad), self.assertRaises(RuntimeError):
                art_peer._receipt(bad, SHUTDOWN)

    def test_bad_transport_exit(self):
        for end in (b"", SHUTDOWN.replace(b"eof", b"kill"), SHUTDOWN.replace(b"code=0", b"code=1")):
            with self.subTest(end=end), self.assertRaises(RuntimeError):
                art_peer._receipt(INITIALIZED, end)


if __name__ == "__main__":
    unittest.main()
