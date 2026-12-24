# SPDX-License-Identifier: GPL-2.0-only
"""Read ART's classic method traces, including dual-clock streams (runtime/trace.cc, format V1)."""

import re
import struct


_MAX_EVENTS = 2000
_LOADERS = {
    "java.lang.System": {"load", "loadLibrary"},
    "java.lang.Runtime": {"load", "load0", "loadLibrary", "loadLibrary0", "nativeLoad"},
}


def _number(value):
    if not value.isdigit():
        raise ValueError("Invalid ART trace number")
    return int(value)


def _parse_keys(header, package, *, stream_count=None):
    meta, threads_start, tables = header.partition(b"\n*threads\n")
    # In a stream, thread declarations precede the footer and its thread table is empty.
    if stream_count is not None:
        threads, methods_start, rows = tables.partition(b"*methods\n")
        if threads:
            raise ValueError("Expected empty ART stream summary thread table")
    else:
        threads, methods_start, rows = tables.partition(b"\n*methods\n")
    lines = meta.split(b"\n")
    if (not threads_start or not methods_start or len(lines) < 2
            or lines[0] != b"*version" or lines[1] not in (b"2", b"3")):
        raise ValueError("Expected an ART v2 or v3 trace")
    fields = {}
    for line in lines[2:]:
        key, sep, value = line.partition(b"=")
        if not sep or not key or key in fields:
            raise ValueError("Invalid ART trace metadata")
        fields[key] = value
    version = int(lines[1])
    clock = fields.get(b"clock", b"").decode("ascii")
    overflow = fields.get(b"data-file-overflow")
    if (fields.get(b"vm") != b"art" or overflow not in (b"true", b"false")
            or clock not in (("dual",) if version == 3 else ("wall", "thread-cpu"))):
        raise ValueError("Invalid ART trace clock, VM or overflow flag")
    if stream_count is not None and (version != 3 or b"num-method-calls" in fields):
        raise ValueError("Invalid ART streaming summary")
    result = dict(version=version, clock=clock, overflow=overflow == b"true",
                  pid=_number(fields.get(b"pid", b"")),
                  elapsed_us=_number(fields.get(b"elapsed-time-usec", b"")),
                  records=stream_count if stream_count is not None else _number(fields.get(b"num-method-calls", b"")))
    if not result["pid"]:
        raise ValueError("Invalid ART trace PID")

    # ART encodes trace-local thread indices, not Linux TIDs. Do not export names.
    ids = set()
    for line in threads.splitlines():
        key, sep, _ = line.partition(b"\t")
        tid = _number(key)
        if not sep or not 0 < tid <= 65535 or tid in ids:
            raise ValueError("Invalid ART trace thread table")
        ids.add(tid)
    methods = {}
    for line in rows.splitlines():
        parts = line.split(b"\t", 4)
        if (len(parts) != 5 or not all(parts[1:4])
                or not re.fullmatch(rb"0|0x[0-9a-fA-F]{1,8}", parts[0])):
            raise ValueError("Invalid ART trace method table")
        mid = int(parts[0], 16)
        if mid & 3 or mid in methods:
            raise ValueError("Invalid ART trace method ID")
        cls, name, sig = (item.decode("utf-8", "replace") for item in parts[1:4])
        keep = cls.startswith(package + ".") or name in _LOADERS.get(cls, ())
        methods[mid] = {"class": cls, "method": name, "signature": sig} if keep else None
    return result, ids, methods


def _stream(data, package):
    """ART format V1 interleaves thread and method declarations with events."""
    record = struct.Struct("<HIII")
    if len(data) < 32:
        raise ValueError("Truncated ART stream header")
    magic, version, pos, _, size = struct.unpack_from("<4sHHQH", data)
    if magic != b"SLOW" or version != 0xF3 or pos != 32 or size != record.size:
        raise ValueError("Expected a dual-clock ART v3 stream")
    threads, lines = set(), set()
    events = bytearray()
    while pos + 3 <= len(data):
        if data[pos] or data[pos + 1]:
            # Copy contiguous event blocks together. Metadata records use thread zero.
            start = pos
            while pos + record.size <= len(data) and (data[pos] or data[pos + 1]):
                pos += record.size
            if start == pos:
                raise ValueError("Truncated ART stream event")
            events.extend(memoryview(data)[start:pos])
            continue
        op = data[pos + 2]
        pos += 3
        if op == 1 and pos + 2 <= len(data):
            length = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            line = data[pos:pos + length]
            if not line.endswith(b"\n") or b"\n" in line[:-1] or line[:-1] in lines:
                raise ValueError("Invalid or repeated ART stream method")
            lines.add(line[:-1])
            pos += length
        elif op == 2 and pos + 4 <= len(data):
            tid, length = struct.unpack_from("<HH", data, pos)
            if not tid or tid in threads:
                raise ValueError("Invalid or repeated ART stream thread")
            threads.add(tid)
            pos += 4 + length
        elif op == 3 and pos + 4 <= len(data):
            length = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            marker = b"\n*end\n"
            if pos + length != len(data) or not data.endswith(marker):
                raise ValueError("Invalid ART stream summary length")
            header = data[pos:-len(marker)]
            result, _, methods = _parse_keys(header, package, stream_count=len(events) // record.size)
            if set(header.partition(b"\n*methods\n")[2].splitlines()) != lines:
                raise ValueError("ART streaming tables disagree with the summary")
            result["streaming"] = True
            return result, threads, methods, record, memoryview(events)
        else:
            raise ValueError("Invalid ART stream opcode or length")
    raise ValueError("Missing ART stream summary")


def _classic(data, package):
    marker = b"\n*end\n"
    end = data.find(marker)
    if end < 0:
        raise ValueError("Missing ART trace summary")
    result, ids, methods = _parse_keys(data[:end], package)
    binary = memoryview(data)[end + len(marker):]
    if len(binary) < 32:
        raise ValueError("Truncated ART binary header")
    magic, version, offset, _, size = struct.unpack_from("<4sHHQH", binary)
    dual = version == 3
    record = struct.Struct("<HIII" if dual else "<HII")
    if (magic != b"SLOW" or version != result["version"] or offset != 32
            or (dual and size != record.size)):
        raise ValueError("Invalid ART binary header")
    if len(binary) - offset != result["records"] * record.size:
        raise ValueError("ART trace length does not match its record count")
    return result, ids, methods, record, binary[offset:]


def parse(data: bytes, package: str, *, counts: dict | None = None,
          with_parents: bool = False) -> dict:
    """Extract package and loader calls. Durations are inclusive, in microseconds.

    package is a Java namespace, which can differ from the APK id. With two
    clocks start_us/duration_us use wall time; cpu_* is local to each thread.
    The trace has no method flags, arguments, or return values.

    An optional empty counts dict receives all matched calls by (class, method,
    signature) and exit status, independent of the displayed event limit.
    with_parents adds one-based indices of the nearest retained caller in
    this thread. Unselected classes are absent from the filtered stack.
    """
    if counts is not None and (not isinstance(counts, dict) or counts):
        raise ValueError("Method counts must be an empty dict")
    if not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", package):
        raise ValueError("Expected a Java package prefix")
    decode = _stream if data.startswith(b"SLOW") else _classic
    result, ids, methods, record, events_data = decode(data, package)
    dual = result["version"] == 3

    # Publish only after validating the complete stream, including its last record.
    totals = {}
    events = []
    matched = unmatched = regressions = 0
    stacks = {tid: [] for tid in ids}
    last = {}
    epochs = {tid: 0 for tid in ids}
    # Per-thread buffers may be written in batches. Pair before sorting,
    # including recursive calls and calls crossing a clock discontinuity.
    for row in record.iter_unpack(events_data):
        tid, code, timestamp = row[0], row[1], row[-1]
        mid, action = code & ~3, code & 3
        if tid not in ids or mid not in methods or action == 3:
            raise ValueError("Invalid thread, method or action in ART trace record")
        if timestamp < last.get(tid, 0):
            regressions += 1
            epochs[tid] += 1
        last[tid] = timestamp
        method = methods[mid]
        if method is None:
            continue
        stack = stacks[tid]
        if counts is not None:
            identity = method["class"], method["method"], method["signature"]
        if action == 0:
            matched += 1
            if counts is not None:
                if identity not in totals:
                    totals[identity] = {"return": 0, "unwind": 0, "incomplete": 0}
                totals[identity]["incomplete"] += 1
            call = None
            if matched <= _MAX_EVENTS:
                call = dict(method, thread_id=tid, start_us=timestamp,
                            duration_us=None, status="incomplete")
                if dual:
                    call.update(cpu_start_us=row[2], cpu_duration_us=None)
                if with_parents:
                    call["parent"] = stack[-1][2] if stack else None
                events.append(call)
            # Even an omitted recursive call must consume its own exit.
            stack.append((mid, epochs[tid], call))
        elif not stack or stack[-1][0] != mid:
            unmatched += 1
        else:
            _, epoch, call = stack.pop()
            status = "return" if action == 1 else "unwind"
            if counts is not None:
                totals[identity]["incomplete"] -= 1
                totals[identity][status] += 1
            if call is None:
                continue
            call["status"] = status
            if epoch == epochs[tid]:
                call["duration_us"] = timestamp - call["start_us"]
            if dual and row[2] >= call["cpu_start_us"]:
                call["cpu_duration_us"] = row[2] - call["cpu_start_us"]

    # With thread-local clocks, or a backward wall jump, only per-thread
    # order is meaningful. Stable sorting preserves entry order within ties.
    key = "thread_id" if result["clock"] == "thread-cpu" or regressions else "start_us"
    events.sort(key=lambda event: event[key])
    if with_parents:
        positions = {id(event): index for index, event in enumerate(events, 1)}
        for event in events:
            event["parent"] = positions.get(id(event["parent"]))
    result.update(events=events, matched_calls=matched, unmatched_exits=unmatched,
                  truncated=matched > _MAX_EVENTS, clock_regressions=regressions)
    if counts is not None:
        counts.update(totals)
    return result
