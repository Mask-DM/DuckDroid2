# SPDX-License-Identifier: GPL-2.0-only
"""Offline summaries and comparisons of the ARM64 instruction writer's code.log or code.log.gz."""

from collections import Counter, deque
from contextlib import closing, contextmanager, ExitStack
import gzip
import heapq
from functools import lru_cache
from itertools import zip_longest
import json
import re
import zlib


# See insn_trace.cpp (kMaxLine) and insn_decode.cpp (mapRegister).
_MAX_LINE = 4096
_BATCH_OFFSETS = 65_536
_THREAD_BLOCK = 1024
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
    if text.rstrip(" ") == "{}":
        return {}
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


def _open(directory, name="code.log"):
    candidates = (directory / name, directory / (name + ".gz"))
    files = [path for path in candidates if path.exists() or path.is_symlink()]
    if len(files) != 1:
        raise ValueError(f"Expected exactly one of {name} or {name}.gz in {directory}")
    path = files[0]
    if not path.is_file():
        raise ValueError(f"Expected a regular file at {path}")
    return gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")


def _lines(stream, limit):
    index = 0
    while True:
        try:
            line = stream.readline(limit + 1)
        except (EOFError, gzip.BadGzipFile, zlib.error) as error:
            raise ValueError(f"Invalid gzip trace {stream.name}: {error}") from None
        if not line:
            break
        index += 1
        if len(line) > limit or not line.endswith(b"\n"):
            raise ValueError(f"{stream.name} line {index}: truncated or oversized line")
        yield line
    if not index:
        raise ValueError(f"Empty trace: {stream.name}")


def _rows(stream):
    # The same instruction and operands often recur in a loop. Cache only
    # validated fields for this file, never the sequence or thread ownership.
    registers = lru_cache(maxsize=4096)(_registers)

    @lru_cache(maxsize=4096)
    def parse(body):
        pc, offset, asm, reads, writes, note = body[:-1].decode("ascii").split("\t")
        pc, offset = _number(pc.rstrip(" ")), _number(offset.rstrip(" "))
        instruction = re.fullmatch(r'"([a-zA-Z.][a-zA-Z0-9_.]*)(?: [^"]*)?"', asm)
        if not instruction or not asm.isprintable():
            raise ValueError("invalid instruction text")
        registers(reads)
        values = registers(writes)
        _note(note)
        return pc, offset, instruction[1].lower(), values

    base = None
    for index, line in enumerate(_lines(stream, _MAX_LINE)):
        try:
            seq, _, body = line.partition(b"\t")
            if not re.fullmatch(rb"[0-9a-fA-F]{1,16}", seq) or int(seq, 16) != index:
                raise ValueError("unexpected instruction index")
            pc, offset, mnemonic, writes = parse(body)
            if base is None:
                base = pc - offset
            if pc % 4 or offset % 4 or base < 0 or pc - offset != base:
                raise ValueError("misaligned or inconsistent PC and offset")
        except (ValueError, RecursionError) as error:
            raise ValueError(f"{stream.name} line {index + 1}: {error}") from None
        yield offset, mnemonic, writes, pc


def _hot(counts):
    top = heapq.nsmallest(10, counts, key=lambda offset: (-counts[offset], offset))
    return [dict(offset=hex(offset), count=counts[offset]) for offset in top]


@contextmanager
def _database():
    import sqlite3
    try:
        # An empty filename gives this connection a private, auto-deleted database.
        with closing(sqlite3.connect("")) as db:
            db.execute("PRAGMA cache_size = -2048")
            yield db
    except sqlite3.Error as error:
        raise RuntimeError(f"Temporary SQLite trace storage failed: {error}") from error


def _merge(db, hits, branches):
    # Aligned unsigned byte offsets fit SQLite's signed integer as word indices.
    db.executemany("INSERT INTO counts VALUES (?, ?, ?) ON CONFLICT(word) DO UPDATE SET "
                   "hits = hits + excluded.hits, branches = branches + excluded.branches",
                   ((offset // 4, count, branches[offset]) for offset, count in hits.items()))
    hits.clear()
    branches.clear()


def summary(directory):
    hits, branches = Counter(), Counter()
    db = None
    with _open(directory) as stream, ExitStack() as stack:
        for offset, mnemonic, _, _ in _rows(stream):
            if len(hits) >= _BATCH_OFFSETS and offset not in hits:
                if db is None:
                    db = stack.enter_context(_database())
                    db.execute("CREATE TABLE counts (word INTEGER PRIMARY KEY, hits INTEGER, branches INTEGER)")
                _merge(db, hits, branches)
            hits[offset] += 1
            if _BRANCH.fullmatch(mnemonic):
                branches[offset] += 1
        if db is None:
            return dict(instructions=sum(hits.values()), unique_offsets=len(hits), branches=sum(branches.values()),
                        hot_offsets=_hot(hits), hot_branches=_hot(branches))
        _merge(db, hits, branches)

        def top(column):
            rows = db.execute(f"SELECT word, {column} FROM counts WHERE {column} > 0 "
                              f"ORDER BY {column} DESC, word LIMIT 10")
            return [dict(offset=hex(word * 4), count=count) for word, count in rows]

        total, unique, branch_count = db.execute("SELECT sum(hits), count(*), sum(branches) FROM counts").fetchone()
        return dict(instructions=total, unique_offsets=unique, branches=branch_count,
                    hot_offsets=top("hits"), hot_branches=top("branches"))


def selected_registers(writes, registers, show_values):
    selected = {name.upper() for name in registers}
    if not selected <= REGISTERS:
        raise ValueError("--register expects X0-X28, W0-W30, FP, LR or SP")
    if writes and selected:
        raise ValueError("--writes and --register are mutually exclusive")
    if show_values and not selected:
        raise ValueError("--show-values requires at least one --register")
    return selected


def _call_lr_matches(row):
    _, mnemonic, values, pc = row
    if mnemonic in ("bl", "blr") and "LR" in values:
        return values["LR"] == (pc + 4) % (1 << 64)
    return None


def _difference(index, x, y, writes, selected, show_values):
    if x is None or y is None:
        kind = "length"
    elif x[0] != y[0]:
        kind = "offset"
    elif writes or selected:
        names = selected or (x[2].keys() | y[2].keys())
        changed = sorted(name for name in names if x[2].get(name) != y[2].get(name))
        if not changed:
            return None
        kind = "writes"
    else:
        return None
    first = dict(index=index, kind=kind, left_offset=hex(x[0]) if x else None,
                 right_offset=hex(y[0]) if y else None)
    if kind == "writes":
        first["registers"] = changed
        if show_values:
            # An absent write is distinct from a recorded zero.
            first["values"] = {
                name: {"left": hex(x[2][name]) if name in x[2] else None,
                       "right": hex(y[2][name]) if name in y[2] else None}
                for name in changed
            }
            if "LR" in changed:
                left, right = _call_lr_matches(x), _call_lr_matches(y)
                if left is not None or right is not None:
                    first["call_lr_matches_pc_plus_4"] = dict(left=left, right=right)
    return first


def _switches(stream):
    previous = tid = None
    for number, line in enumerate(_lines(stream, 28), 1):
        match = re.fullmatch(rb"([0-9a-fA-F]{1,16})\t0x([0-9a-fA-F]{1,8})\n", line)
        if not match:
            raise ValueError(f"{stream.name} line {number}: invalid thread marker")
        index, current = (int(value, 16) for value in match.groups())
        if (previous is None and index != 0) or (previous is not None and index <= previous) or tid == current:
            raise ValueError(f"{stream.name} line {number}: inconsistent thread switch")
        previous, tid = index, current
        yield index, tid


def _thread_rows(code, table):
    switches = _switches(table)
    marker = next(switches)
    for index, row in enumerate(_rows(code)):
        if marker and index == marker[0]:
            tid = marker[1]
            marker = next(switches, None)
        yield tid, row
    if marker:
        raise ValueError(f"{table.name}: switch beyond instruction trace at {marker[0]}")


class _Aligned:
    """Compare matching ordinals, retaining only the unmatched suffix of the leading side."""

    def __init__(self, tid, flags, storage):
        self.tid = tid
        self.storage = storage
        self.flags = flags
        self.counts = [0, 0]
        self.offset_differences = 0
        self.write_differences = 0
        self.first = None
        self.tail, self.head = deque(), deque()
        self.read_block = self.next_block = 0

    def pair(self, x, y, left_index, right_index):
        writes, selected, show_values = self.flags
        if x[0] != y[0]:
            self.offset_differences += 1
        elif writes and x[2] != y[2]:
            self.write_differences += 1
        elif selected and any(x[2].get(k) != y[2].get(k) for k in selected):
            self.write_differences += 1
        else:
            return
        if self.first is None:
            self.first = _difference(min(self.counts), x, y, writes, selected, show_values)
            self.first.update(left_index=left_index, right_index=right_index)

    def pop(self):
        if not self.head and self.read_block < self.next_block:
            db = self.storage()
            key = (self.tid, self.read_block)
            data, = db.execute("SELECT data FROM pending WHERE tid=? AND block=?", key).fetchone()
            db.execute("DELETE FROM pending WHERE tid=? AND block=?", key)
            self.read_block += 1
            self.head.extend(json.loads(data))
        return (self.head or self.tail).popleft()

    def accept(self, side, index, row):
        if self.counts[side] >= self.counts[1 - side]:
            writes, selected, show_values = self.flags
            values = row[2] if writes else {k: row[2][k] for k in selected if k in row[2]}
            # Only selected call observations need the original PC across a scheduling gap.
            keep_lr = show_values and "LR" in values
            mnemonic, pc = (row[1], row[3]) if keep_lr else (None, None)
            self.tail.append((index, (row[0], mnemonic, values, pc)))
            if len(self.tail) == _THREAD_BLOCK:
                self.storage().execute("INSERT INTO pending VALUES (?,?,?)",
                                       (self.tid, self.next_block, json.dumps(list(self.tail))))
                self.next_block += 1
                self.tail.clear()
        else:
            other_index, other = self.pop()
            if side == 0:
                self.pair(row, other, index, other_index)
            else:
                self.pair(other, row, other_index, index)
        self.counts[side] += 1

    def result(self):
        left, right = self.counts
        if left != right and self.first is None:
            index, row = self.pop()
            self.first = _difference(min(self.counts), row if left > right else None,
                                     row if right > left else None, *self.flags)
            self.first.update(left_index=index if left > right else None,
                              right_index=index if right > left else None)
        return dict(tid=self.tid, left_instructions=left, right_instructions=right,
                    offset_differences=self.offset_differences, unpaired=abs(left - right),
                    write_differences=self.write_differences if self.flags[0] or self.flags[1] else None,
                    first_difference=self.first, equal=self.first is None)


def _by_thread(left, right, flags):
    streams = {}
    schedule = global_first = None
    schedule_changes = global_offsets = 0
    with ExitStack() as stack:
        # Only unmatched instructions need buffering. A small persistent lag
        # stays in memory. Larger backlogs share one private database and
        # release consumed blocks, even if the two sides never catch up.
        @lru_cache(maxsize=1)
        def storage():
            db = stack.enter_context(_database())
            db.execute("CREATE TABLE pending (tid INTEGER, block INTEGER, data TEXT, "
                       "PRIMARY KEY (tid, block)) WITHOUT ROWID")
            return db

        def rows(directory):
            code = stack.enter_context(_open(directory))
            table = stack.enter_context(_open(directory, "threads.tsv"))
            if str(code.name).endswith(".gz") != str(table.name).endswith(".gz"):
                raise ValueError(f"Mixed thread and instruction compression in {directory}")
            return _thread_rows(code, table)

        for i, ((a, x), (b, y)) in enumerate(zip_longest(rows(left), rows(right), fillvalue=(None, None))):
            for tid in (a, b):
                if tid is not None and tid not in streams:
                    streams[tid] = _Aligned(tid, flags, storage)
            if a != b:
                schedule_changes += 1
                if schedule is None:
                    schedule = dict(index=i, left_tid=a, right_tid=b)
            if x and y and x[0] != y[0]:
                global_offsets += 1
            if global_first is None:
                global_first = _difference(i, x, y, *flags)
            if a == b:
                group = streams[a]
                left_count, right_count = group.counts
                if left_count == right_count:
                    group.pair(x, y, i, i)
                    group.counts[0] += 1
                    group.counts[1] += 1
                else:
                    # Consume before appending so a constant lag one below
                    # the block size never crosses the spill threshold.
                    lagging = int(left_count > right_count)
                    group.accept(lagging, i, y if lagging else x)
                    group.accept(1 - lagging, i, x if lagging else y)
            else:
                if x is not None:
                    streams[a].accept(0, i, x)
                if y is not None:
                    streams[b].accept(1, i, y)
        results = [streams[tid].result() for tid in sorted(streams)]
    return dict(by_thread=True, equal=all(t["equal"] for t in results), threads=results,
                left_instructions=sum(t["left_instructions"] for t in results),
                right_instructions=sum(t["right_instructions"] for t in results),
                global_first_difference=global_first, global_offset_differences=global_offsets,
                first_schedule_difference=schedule, schedule_differences=schedule_changes,
                writes=flags[0], registers=sorted(flags[1]))


def compare(left, right, *, writes=False, registers=(), show_values=False, by_thread=False):
    selected = selected_registers(writes, registers, show_values)
    if by_thread:
        return _by_thread(left, right, (writes, selected, show_values))
    first = None
    left_count = right_count = 0
    with _open(left) as a, _open(right) as b:
        for index, (x, y) in enumerate(zip_longest(_rows(a), _rows(b))):
            left_count += x is not None
            right_count += y is not None
            # Validate both files through EOF even after a difference.
            if first is None:
                first = _difference(index, x, y, writes, selected, show_values)
    return dict(equal=first is None, first_difference=first, left_instructions=left_count,
                right_instructions=right_count, writes=writes, registers=sorted(selected))
