#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the APK launcher against duckemu_mcp and the repository's liba.so."""

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
import zlib
from pathlib import Path


LAUNCHER = Path(__file__).with_name("apk_module.py")
MEMBER = "lib/arm64-v8a/liba.so"
ASSET_MEMBER = "assets/native/liba.so"
OTHER_MEMBER = "lib/arm64-v8a/libb.so"
CALLS = [
    {"name": "dd_fact_list", "arguments": {}},
    {"name": "dd_addr", "arguments": {"ref": "liba.so!a_entry"}},
    {"name": "dd_read", "arguments": {"addr": "liba.so!a_entry", "as": "bytes", "count": "16"}},
]


def reply_payloads(lines):
    return [json.loads(line)["result"]["structuredContent"] for line in lines.splitlines()]


class ApkModuleTest(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.apk = directory / "owned fixture.apk"
        self.temp = directory / "temp"
        self.temp.mkdir()
        self.calls = directory / "calls.jsonl"
        self.calls.write_text("".join(json.dumps(call) + "\n" for call in CALLS), encoding="utf-8")

    def make_apk(self, compression, *, member=MEMBER, duplicate=False):
        with zipfile.ZipFile(self.apk, "w", compression=compression) as archive:
            archive.write(fixture, member)
            archive.writestr(OTHER_MEMBER, b"unused")
            if duplicate:
                with warnings.catch_warnings(action="ignore", category=UserWarning):
                    archive.write(fixture, member)

    def invoke(self, *args, member=MEMBER, message=None, mcp=None):
        result = subprocess.run(
            [sys.executable, "-B", str(LAUNCHER), "--mcp", str(mcp or server), "--apk", str(self.apk),
             "--member", member, *args], text=True, input=message or "", capture_output=True,
            env={**os.environ, "TMPDIR": str(self.temp), "TEMP": str(self.temp), "TMP": str(self.temp)},
            timeout=30,
        )
        self.assertEqual(list(self.temp.iterdir()), [])
        return result

    def assert_module_source(self, facts, member):
        # dd_addr displays a shortened label. Only the module fact preserves
        # the exact APK path and member, including a long or multibyte prefix.
        self.assertEqual(
            [(m["world"], m["name"], m["source"]) for m in facts["modules"]],
            [("file", "liba.so", f"{self.apk.absolute()}!/{member}")],
        )

    def reject(self, error, *, code=1, **options):
        result = self.invoke(**options)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(error, result.stderr)

    def test_stored_stdio_matches_original_module_and_ignores_other_data(self):
        self.make_apk(zipfile.ZIP_STORED)
        # The unrelated member has a bad CRC. The chosen one is still readable.
        with zipfile.ZipFile(self.apk) as archive:
            offset = archive.getinfo(OTHER_MEMBER).header_offset
        contents = bytearray(self.apk.read_bytes())
        name_size, extra_size = struct.unpack_from("<HH", contents, offset + 26)
        contents[offset + 30 + name_size + extra_size] ^= 1
        self.apk.write_bytes(contents)

        add = {"name": "dd_fact_set", "arguments": {
            "kind": "module", "world": "file", "name": "liba.so", "base": "0x0",
            "source": "original fixture", "file": str(fixture),
        }}

        def requests(calls):
            return "".join(json.dumps({"id": i, "jsonrpc": "2.0", "method": "tools/call",
                                       "params": call}) + "\n"
                           for i, call in enumerate(calls, 1))

        direct = subprocess.run([str(server)], text=True, input=requests([add, *CALLS]),
                                capture_output=True, timeout=30, check=True)
        result = self.invoke(message=requests(CALLS))
        self.assertEqual(result.returncode, 0, result.stderr)
        facts, address, read = reply_payloads(result.stdout)
        _, _, expected_address, expected_read = reply_payloads(direct.stdout)
        self.assertEqual(address["offset"], expected_address["offset"])
        self.assertEqual(address["worlds"]["file"]["symbol"], "a_entry")
        self.assertEqual(address["hint"]["first_bytes"], expected_address["hint"]["first_bytes"])
        self.assertEqual(read["rows"], expected_read["rows"])
        self.assert_module_source(facts, MEMBER)

    def test_deflated_batch(self):
        self.make_apk(zipfile.ZIP_DEFLATED)
        result = self.invoke("--calls", str(self.calls))
        self.assertEqual(result.returncode, 0, result.stderr)
        facts, address, read = [json.loads(line) for line in result.stdout.splitlines()]
        self.assert_module_source(facts["result"], MEMBER)
        self.assertEqual(address["result"]["worlds"]["file"]["symbol"], "a_entry")
        self.assertEqual(read["result"]["size"], 16)

    def test_loads_an_explicit_asset_member(self):
        self.apk = self.apk.with_name("owned fixture with a long path for an explicit asset member.apk")
        self.make_apk(zipfile.ZIP_DEFLATED, member=ASSET_MEMBER)
        result = self.invoke("--calls", str(self.calls), member=ASSET_MEMBER)
        self.assertEqual(result.returncode, 0, result.stderr)
        facts, address, read = [json.loads(line)["result"] for line in result.stdout.splitlines()]
        self.assertEqual(address["worlds"]["file"]["symbol"], "a_entry")
        self.assert_module_source(facts, ASSET_MEMBER)
        self.assertEqual(read["size"], 16)
        self.reject("exact relative ZIP path", code=2, member="assets/../native/liba.so")

    def test_rejects_x86_64_asset_before_starting_mcp(self):
        contents = bytearray(fixture.read_bytes())
        struct.pack_into("<H", contents, 18, 62)  # EM_X86_64
        with zipfile.ZipFile(self.apk, "w") as archive:
            archive.writestr(ASSET_MEMBER, contents)
        self.reject("ARM64 ELF required", member=ASSET_MEMBER, mcp=self.apk.parent / "missing-mcp")

    def test_absent_duplicate_and_nonstandard_path(self):
        self.make_apk(zipfile.ZIP_STORED)
        self.reject("does not contain", member="lib/arm64-v8a/libabsent.so")
        self.reject("exact relative ZIP path", code=2, member="lib/../liba.so")
        self.make_apk(zipfile.ZIP_STORED, duplicate=True)
        self.reject("duplicate entries")

    def test_rejects_bad_crc(self):
        self.make_apk(zipfile.ZIP_STORED)
        contents = bytearray(self.apk.read_bytes())
        name_size, extra_size = struct.unpack_from("<HH", contents, 26)
        contents[30 + name_size + extra_size] ^= 1
        self.apk.write_bytes(contents)
        self.reject("Bad CRC-32")

    def test_rejects_wrong_deflated_length_even_with_matching_prefix_crc(self):
        fixture_bytes = fixture.read_bytes()
        for difference in (-1, 1):
            with self.subTest(difference=difference):
                self.make_apk(zipfile.ZIP_DEFLATED)
                contents = bytearray(self.apk.read_bytes())
                central = contents.index(b"PK\x01\x02")
                declared_size = len(fixture_bytes) + difference
                struct.pack_into("<I", contents, central + 24, declared_size)
                struct.pack_into("<I", contents, central + 16, zlib.crc32(fixture_bytes[:declared_size]))
                self.apk.write_bytes(contents)
                self.reject("uncompressed length mismatch" if difference > 0 else "Bad CRC-32")

    def test_cleans_up_after_static_mcp_rejects_the_elf(self):
        with zipfile.ZipFile(self.apk, "w") as archive:
            archive.writestr(MEMBER, b"not an ELF")
        self.reject("NOT_ELF", code=2)

    def test_missing_apk_or_mcp_executable_is_a_runtime_failure(self):
        self.reject(self.apk.name)
        self.make_apk(zipfile.ZIP_STORED)
        self.reject("missing-mcp", mcp=self.apk.parent / "missing-mcp")

    def test_passes_through_static_mcp_batch_failure(self):
        self.make_apk(zipfile.ZIP_STORED)
        self.calls.write_text('{"name":"unknown_tool"}\n', encoding="utf-8")
        result = self.invoke("--calls", str(self.calls))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(json.loads(result.stdout)["isError"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path)
    parser.add_argument("liba_fixture", type=Path)
    args, remaining = parser.parse_known_args()
    server, fixture = args.server.resolve(), args.liba_fixture.resolve()
    unittest.main(argv=[sys.argv[0], *remaining])
