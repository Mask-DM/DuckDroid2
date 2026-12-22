#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the static MCP with one explicitly selected APK library registered."""

import argparse
import copy
import json
import signal
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path


CHUNK_SIZE = 64 * 1024
ELF_MACHINE_AARCH64 = 183


def extract_entry(archive, entry, path):
    member = entry.filename
    if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ValueError(f"{member!r} must be stored or deflated")
    if entry.compress_type == zipfile.ZIP_STORED and entry.compress_size != entry.file_size:
        raise ValueError(f"stored length mismatch for {member!r}")

    # ZipExtFile normally stops at the declared size. Allow one extra byte
    # so a short declared size cannot hide overlong output with a valid CRC prefix.
    checked = copy.copy(entry)
    checked.file_size += 1
    written = 0
    with archive.open(checked) as source, path.open("xb") as output:
        while chunk := source.read(CHUNK_SIZE):
            written += len(chunk)
            if written > entry.file_size:
                raise ValueError(f"uncompressed length mismatch for {member!r}")
            output.write(chunk)
    if written != entry.file_size:
        raise ValueError(f"uncompressed length mismatch for {member!r}")


def extract_member(apk, member, path):
    with zipfile.ZipFile(apk) as archive:
        matches = [entry for entry in archive.infolist() if entry.filename == member]
        if len(matches) != 1:
            if not matches:
                raise ValueError(f"APK does not contain {member!r}")
            raise ValueError(f"APK contains duplicate entries for {member!r}")
        extract_entry(archive, matches[0], path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True, help="host APK file")
    parser.add_argument("--member", required=True, help="exact relative ZIP path ending in .so")
    parser.add_argument("--mcp", required=True, help="path to duckemu_mcp or duckemu_mcp_bare")
    parser.add_argument("--calls", type=Path, help="optional duckemu_mcp JSONL calls file")
    args = parser.parse_args()
    if (not args.member.endswith(".so")
            or {"", ".", ".."}.intersection(args.member.split("/"))
            or any(ord(char) < 0x20 or char == "\\" for char in args.member)):
        parser.error("--member must be an exact relative ZIP path ending in .so")

    try:
        with tempfile.TemporaryDirectory(prefix="duckdroid-apk-module-") as temp:
            directory = Path(temp)
            image = directory / "module.so"
            extract_member(args.apk, args.member, image)
            with image.open("rb") as library:
                elf_header = library.read(20)
            if len(elf_header) == 20 and elf_header[:4] == b"\x7fELF":
                elf_arch = int.from_bytes(elf_header[18:20], "little")
                if elf_header[4:6] != b"\x02\x01" or elf_arch != ELF_MACHINE_AARCH64:
                    raise ValueError(f"ARM64 ELF required for {args.member!r}")
            facts = directory / "facts.json"
            facts.write_text(json.dumps({"modules": [{
                "world": "file",
                "name": args.member.rsplit("/", 1)[1],
                "base": "0x0",
                "file": str(image),
                "source": f"{args.apk.absolute()}!/{args.member}",
            }]}), encoding="utf-8")

            command = [args.mcp, "--facts", str(facts)]
            if args.calls is not None:
                command.extend(("--calls", str(args.calls)))
            result = subprocess.run(command, check=False)
            return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, zlib.error) as error:
        print(f"apk_module: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def terminate(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    sys.exit(main())
