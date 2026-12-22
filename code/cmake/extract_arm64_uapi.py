# SPDX-License-Identifier: GPL-2.0-only
"""Emit one ordered syscall and errno table from Clang's Android arm64 -dM output."""

import argparse
from pathlib import Path
import re


def extract(text):
    macros = dict(re.findall(r"^#define (\w+) (.+)$", text, re.MULTILINE))
    if macros.get("__aarch64__") != "1" or macros.get("__LP64__") != "1":
        raise ValueError("expected ARM64 LP64 UAPI")

    # ARM64 exports names like __NR_newfstatat via __NR3264_fstatat.
    # Errno aliases such as EWOULDBLOCK use the same one-level indirection.
    def number(key):
        value = macros.get(key, "")
        value = macros.get(value, value)
        if not value.isdecimal():
            raise ValueError(f"missing or unsupported UAPI definition for {key}: {value!r}")
        return int(value)

    # The generated arm64 unistd_64.h has no __NR_syscalls sentinel.
    limit = number("__NR_syscalls") if "__NR_syscalls" in macros else 1 << 31
    calls = {}
    errors = []
    for key in sorted(macros):
        if key in ("__NR_arch_specific_syscall", "__NR_syscalls"):
            continue  # Reserved range marker and count, not callable entries.
        if key.startswith("__NR_"):
            nr = number(key)
            name = key[5:]
            if nr >= limit or nr in calls:
                raise ValueError(f"out-of-range or ambiguous syscall {key}={nr}")
            calls[nr] = name
        elif re.fullmatch(r"E[A-Z0-9]+", key):
            errors.append(f"DUCKEMU_ERRNO(k{key.capitalize()}, {number(key)})")
    if not calls or not errors:
        raise ValueError("missing UAPI syscalls or errno definitions")

    lines = ["// Generated from bionic ARM64 asm/unistd.h and asm/errno.h."]
    for nr, name in sorted(calls.items()):
        symbol = "".join(part.capitalize() for part in name.split("_"))
        lines.append(f'DUCKEMU_SYSCALL(kSys{symbol}, {nr}, "{name}")')
    return "\n".join(lines + errors) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("macros", type=Path)
    parser.add_argument("table", type=Path)
    args = parser.parse_args()
    try:
        args.table.write_text(extract(args.macros.read_text(encoding="utf-8")), encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{args.macros}: {exc}\n")
