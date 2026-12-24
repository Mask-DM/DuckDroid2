# SPDX-License-Identifier: GPL-2.0-only
"""Offline summaries and comparisons of the ARM64 instruction writer's code.log."""

from collections import Counter
import heapq
from itertools import zip_longest
import json
import re


# See insn_trace.cpp (kMaxLine) and insn_decode.cpp (mapRegister).
_MAX_LINE = 4096
_MAX_OFFSETS = 262144
REGISTERS = {"SP", "FP", "LR"} | {f"X{i}" for i in range(29)} | {f"W{i}" for i in range(31)}
_HEX = re.compile(r"0x[0-9a-fA-F]{1,16}")
_BRANCH = re.compile(r"b|blr?|br|bl?ra[ab]z?|ret(?:aa|ab)?|eret(?:aa|ab)?|[ct]bn?z|"
                     r"bc?\.(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al|nv)")


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def _object(text):
    obj = json.loads(text, object_pairs_hook=_unique)
    if not isinstance(obj, dict):
        raise ValueError("expected an object")
    return obj


def _number(text):
    if not isinstance(text, str) or not _HEX.fullmatch(text):
        raise ValueError("invalid hexadecimal value")
    return int(text, 16)


def _registers(text):
    values = _object(text)
    if len(values) > 8 or not values.keys() <= REGISTERS:
        raise ValueError("invalid register set")
    for name, raw in values.items():
        value = _number(raw)
        if name.startswith("W") and value > 0xffffffff:
            raise ValueError("invalid 32-bit register value")
        values[name] = value
    return values


def _note(text):
    note = _object(text)
    if not note:
        return
    if note.keys() == {"host", "args"}:
        _number(note["host"])
    elif (note.keys() != {"syscall", "args"} or not isinstance(note["syscall"], str)
          or not note["syscall"]):
        raise ValueError("invalid SVC note")
    if not isinstance(note["args"], list) or len(note["args"]) != 6:
        raise ValueError("invalid SVC arguments")
    for arg in note["args"]:
        _number(arg)


def _open(directory):
    path = directory / "code.log"
    if not path.is_file():
        raise ValueError(f"Expected a regular file at {path}")
    return path.open("rb")


def _rows(stream):
    base = None
    index = 0
    while line := stream.readline(_MAX_LINE + 1):
        try:
            if len(line) > _MAX_LINE or not line.endswith(b"\n"):
                raise ValueError("truncated or oversized line")
            seq, pc, offset, asm, reads, writes, note = line[:-1].decode("ascii").split("\t")
            if not re.fullmatch(r"[0-9a-fA-F]{1,16}", seq) or int(seq, 16) != index:
                raise ValueError("unexpected instruction index")
            pc, offset = _number(pc.rstrip(" ")), _number(offset.rstrip(" "))
            if base is None:
                base = pc - offset
            if pc % 4 or offset % 4 or base < 0 or pc - offset != base:
                raise ValueError("misaligned or inconsistent PC and offset")
            instruction = re.fullmatch(r'"([a-zA-Z.][a-zA-Z0-9_.]*)(?: [^"]*)?"', asm)
            if not instruction or not asm.isprintable():
                raise ValueError("invalid instruction text")
            _registers(reads)
            writes = _registers(writes)
            _note(note)
        except (ValueError, RecursionError) as error:
            raise ValueError(f"{stream.name} line {index + 1}: {error}") from None
        yield offset, instruction[1].lower(), writes
        index += 1
    if not index:
        raise ValueError(f"Empty trace: {stream.name}")


def _hot(counts):
    top = heapq.nsmallest(10, counts, key=lambda offset: (-counts[offset], offset))
    return [dict(offset=hex(offset), count=counts[offset]) for offset in top]


def summary(directory):
    hits, branches = Counter(), Counter()
    with _open(directory) as stream:
        for offset, mnemonic, _ in _rows(stream):
            hits[offset] += 1
            if len(hits) > _MAX_OFFSETS:
                raise ValueError(f"Trace exceeds {_MAX_OFFSETS} distinct offsets")
            if _BRANCH.fullmatch(mnemonic):
                branches[offset] += 1
    return dict(instructions=sum(hits.values()), unique_offsets=len(hits), branches=sum(branches.values()),
                hot_offsets=_hot(hits), hot_branches=_hot(branches))


def compare(left, right, *, writes=False, registers=()):
    selected = set(registers)
    first = None
    left_count = right_count = 0
    with _open(left) as a, _open(right) as b:
        for index, (x, y) in enumerate(zip_longest(_rows(a), _rows(b))):
            left_count += x is not None
            right_count += y is not None
            # Validate both files through EOF even after a difference.
            if first is not None:
                continue
            if x is None or y is None:
                kind = "length"
            elif x[0] != y[0]:
                kind = "offset"
            elif writes or selected:
                names = selected or (x[2].keys() | y[2].keys())
                changed = sorted(name for name in names if x[2].get(name) != y[2].get(name))
                if not changed:
                    continue
                kind = "writes"
            else:
                continue
            first = dict(index=index, kind=kind, left_offset=hex(x[0]) if x else None,
                         right_offset=hex(y[0]) if y else None)
            if kind == "writes":
                first["registers"] = changed
    return dict(equal=first is None, first_difference=first, left_instructions=left_count,
                right_instructions=right_count, writes=writes, registers=sorted(selected))
