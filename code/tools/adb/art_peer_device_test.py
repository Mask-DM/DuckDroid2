# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in protocol check for the already foregrounded debug peer on an emulator."""

from contextlib import contextmanager
import os
import re
import subprocess
from threading import Timer
import unittest

if __package__:
    from . import activity, art_peer
else:
    import activity, art_peer


SERIAL = os.environ.get("DUCK_ART_PEER_SERIAL", "")
ADB = os.environ.get("DUCK_ART_PEER_ADB", "adb")
PACKAGE = "org.duckdroid.peer"
APP = "org/duckdroid/art/PeerApplication"
COUNTER = "org/duckdroid/art/Counter"
INVALID_HANDLE = "error\tjava.lang.IllegalArgumentException"


@unittest.skipUnless(re.fullmatch(r"emulator-[0-9]+", SERIAL),
                     "Set DUCK_ART_PEER_SERIAL to emulator-N with the debug peer in front")
class ArtPeerDeviceTest(unittest.TestCase):
    shell = (ADB, "-s", SERIAL, "shell", "-T")

    def foreground_pid(self):
        result = subprocess.run([*self.shell, activity._TOP], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, "Cannot query the foreground Activity")
        # run-as without --user connects to the primary user's private socket.
        top = activity._foreground(result.stdout.decode("utf-8"), PACKAGE, "0")
        self.assertIsNotNone(top, "Expected the debug peer in the foreground for Android user 0")
        self.assertEqual(top[0], "org.duckdroid.art.PeerActivity")
        return top[1]

    @contextmanager
    def connection(self):
        command = art_peer.transport_command(ADB, SERIAL, PACKAGE)
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as child:
            # Bound blocking pipe reads on both Windows and Linux, including a stalled handshake.
            timer = Timer(20, child.kill)
            timer.start()

            def request(*fields):
                child.stdin.write(("\t".join(fields) + "\n").encode("ascii"))
                child.stdin.flush()
                line = child.stdout.readline(8195)
                self.assertTrue(line.endswith(b"\n"), f"No complete ART reply for {fields[0]}")
                # Keep the handshake's trailing tab when adb.exe emits CRLF.
                return line.rstrip(b"\r\n").decode("ascii")

            try:
                self.assertEqual(request("class", "java/lang/Object"), "ok\t")
                yield request
                tail, _ = child.communicate(b"quit\n")
                self.assertEqual(child.returncode, 0, "ADB peer connection did not exit cleanly")
                self.assertEqual(tail, b"", "Unexpected output after quit")
            finally:
                timer.cancel()
                if child.poll() is None:
                    child.kill()

    def handle(self, reply, kind, status="ok"):
        match = re.fullmatch(rf"{status}\tobject:([1-9a-f][0-9a-f]{{0,15}}):{re.escape(kind)}", reply)
        self.assertIsNotNone(match, f"Expected {status} {kind}, got {reply!r}")
        return match[1]

    def objects(self, request):
        app = self.handle(request("context"), APP)
        current = request("call", APP, "current", f"()L{APP};")
        self.assertEqual(self.handle(current, APP), app)
        get_counter = ("instance-call", APP, "counter", f"()L{COUNTER};", app)
        counter = self.handle(request(*get_counter), COUNTER)
        self.assertNotEqual(counter, app)
        self.assertEqual(self.handle(request(*get_counter), COUNTER), counter)
        return app, counter

    def test_identity_exceptions_release_and_reconnect(self):
        pid = self.foreground_pid()
        value = ("instance-call", COUNTER, "value", "()I")
        add = ("instance-call", COUNTER, "add", "(I)I")
        with self.connection() as request:
            app, counter = self.objects(request)
            before = request(*value, counter)
            self.assertRegex(before, r"^ok\t[0-9a-f]{1,8}$")
            self.assertEqual(request(*add, counter, "0"), before)
            thrown = self.handle(request(*add, counter, "ffffffff"),
                                 "java/lang/IllegalArgumentException", "thrown")
            self.assertNotIn(thrown, (app, counter))
            self.assertEqual(request(*value, counter), before)

            self.assertEqual(request("release", counter), "ok")
            self.assertEqual(request(*value, counter), INVALID_HANDLE)
            same_app, renewed = self.objects(request)
            self.assertEqual(same_app, app)
            self.assertNotEqual(renewed, counter)
            self.assertEqual(request(*value, renewed), before)

        # Allocate the same objects first. A peer that restarts numbering at 1
        # could otherwise reject a stale handle merely because its table is empty.
        with self.connection() as request:
            new_app, new_counter = self.objects(request)
            self.assertTrue({new_app, new_counter}.isdisjoint({app, counter, thrown, renewed}))
            self.assertEqual(request("instance-call", APP, "counter", f"()L{COUNTER};", app),
                             INVALID_HANDLE)
            self.assertEqual(request(*value, counter), INVALID_HANDLE)
            self.assertEqual(request(*value, renewed), INVALID_HANDLE)
            self.assertEqual(request(*value, new_counter), before)
        self.assertEqual(self.foreground_pid(), pid)
