# SPDX-License-Identifier: GPL-2.0-only
"""Correlate the standalone worker's termination report with its framework events."""

from collections import Counter, deque
from contextlib import contextmanager
import os
import re


_HEADER = b"source\tseq\tmono_us\timage\tpid\ttid\tcategory\toperation\tstatus\tvalue\trelated\n"
_SOURCE = re.compile(r"exec: guest_signal_source syscall=(kill|tkill|tgkill) sender_pid=(\d+) "
                     r"sender_tid=(\d+) via_exec=([01])(?: target_pid=(\d+))?(?: target_tid=(\d+))?")


@contextmanager
def timeline(logs):
    fd = os.open(logs / "runtime.tsv", os.O_CREAT | os.O_EXCL | os.O_APPEND | os.O_WRONLY, 0o600)
    if fd <= 2:
        # Popen replaces standard streams. Reserve a separate monitor fd.
        try:
            import fcntl
            replacement = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
        finally:
            os.close(fd)
        fd = replacement
    with os.fdopen(fd, "wb") as output:
        output.write(_HEADER)
        output.flush()
        yield fd


def _termination(logs):
    # The log also carries guest stderr. Only accept one adjacent terminal pair,
    # then check it against the worker-owned timeline before attributing a signal.
    previous = None
    pair = None
    with (logs / "worker.log").open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            source = _SOURCE.fullmatch(line.rstrip("\r\n"))
            if previous and source:
                if pair:
                    return None
                call, pid, tid, via_exec, target_pid, target_tid = source.groups()
                pair = dict(syscall=call, pid=int(pid), tid=int(tid), signal=int(previous[1]),
                            via_exec=via_exec == "1", target_pid=int(target_pid) if target_pid else None,
                            target_tid=int(target_tid) if target_tid else None)
            previous = re.fullmatch(r"exec: guest terminated by signal (\d+)", line.rstrip("\r\n"))
    return pair


def _rows(logs):
    last_time = 0
    with (logs / "runtime.tsv").open("rb") as stream:
        if stream.readline(512) != _HEADER:
            raise ValueError("timeline header mismatch")
        for seq, line in enumerate(iter(lambda: stream.readline(512), b""), 1):
            fields = line.rstrip(b"\n").decode("ascii").split("\t")
            if len(fields) != 11 or not line.endswith(b"\n") or fields[0] != "worker":
                raise ValueError("invalid timeline row")
            _, number, time, image, pid, tid, category, op, status, value, related = fields
            if int(number) != seq or int(time) < last_time:
                raise ValueError("timeline sequence or clock mismatch")
            last_time = int(time)
            if seq == 1 and (category, op, status) != ("worker", "start", "observed"):
                raise ValueError("missing worker start")
            yield seq, int(image), int(pid), int(tid), category, op, status, int(value), int(related)


class _Io:
    def __init__(self):
        self.calls = dict.fromkeys(("openat", "read", "pread64", "mmap", "wait4", "nanosleep"), 0)
        self.errors = Counter()
        self.reads = Counter()
        self.positive_bytes = Counter()
        self.recent = deque(maxlen=8)

    def observe(self, seq, image, tid, category, op, status, value, related):
        if category == "svc" and op in self.calls:
            self.calls[op] += 1
            if value:
                self.errors[op] += 1
        elif category == "read_result" or (category == "app_file" and status in (
                "read", "pread", "read_failed", "pread_failed")):
            failed = value < 0 if category == "read_result" else status.endswith("_failed")
            kind = "failed" if failed else "zero" if value == 0 else "positive"
            self.reads[kind] += 1
            call = op if category == "read_result" else "pread64" if status.startswith("pread") else "read"
            area = op if category == "app_file" else status
            if kind == "positive":
                self.positive_bytes[area] += value
            self.recent.append(dict(seq=seq, image=image, tid=tid, issue=related, call=call, area=area,
                                    result=kind, errno=abs(value) if failed else None,
                                    bytes=None if failed else value))

    def summary(self):
        total = self.calls["read"] + self.calls["pread64"]
        recorded = sum(self.reads.values())
        return dict(completed=total, results=recorded, recent=list(self.recent),
                    counts=dict(self.reads) if recorded == total else None,
                    positive_bytes=dict(self.positive_bytes) if recorded == total else None)


def _scan(logs, source):
    # Only link the initial image to its sender. An exec can reuse both IDs.
    local = (source and not source["via_exec"] and source["pid"] and source["tid"]
             and (source["syscall"] == "tkill" or source["target_pid"] == source["pid"]))
    terminal = stop = accepted = child = child_io = None
    sender, peers = _Io(), _Io()
    waits = Counter()
    main_pending = None
    seq = 0
    for seq, image, pid, tid, category, op, status, value, related in _rows(logs):
        if terminal:
            raise ValueError("trailing rows after worker result")
        if category == "worker" and op == "execute" and status != "started":
            terminal = dict(seq=seq, status=status, value=value)
        # Keep evidence from the initial main thread even when the host
        # times out before the worker can report a terminal event.
        if image == 1 and pid and tid == pid:
            if category == "svc_pending":
                main_pending = dict(seq=seq, pid=pid, tid=tid, issue=related, call=op, deadline=status)
            elif category == "svc" and main_pending and related == main_pending["issue"]:
                main_pending = None
        if not local or accepted:
            continue
        if child and pid == child["pid"] and "outcome" not in child:
            stopping = "stop_request" in child
            if not stopping:
                child_io.observe(seq, image, tid, category, op, status, value, related)
            if category == "process" and op == "exec":
                # Teardown can reject an exec candidate after the stop. Keep
                # it separate from observations available before the request.
                key = "exec_after_stop" if stopping else "last_exec"
                child[key] = dict(seq=seq, image=image, candidate=related, status=status)
            continue
        if image != 1 or pid != source["pid"]:
            continue
        if category == "process":
            if op == "group_stop" and status == "signaled" and value == source["signal"]:
                stop = seq
            if op == "child" and child and related == child["pid"]:
                child["outcome"] = dict(seq=seq, status=status, value=value)
        if tid != source["tid"]:
            if not stop:
                peers.observe(seq, image, tid, category, op, status, value, related)
            continue
        sender.observe(seq, image, tid, category, op, status, value, related)
        if category == "signal" and status == "accepted" and op == source["syscall"]:
            target = source["target_pid" if op == "kill" else "target_tid"]
            if value == source["signal"] and related == target and stop:
                accepted = seq
        elif category == "wait_result" and op == "wait4":
            kind = "error" if value < 0 else "ready" if value else "empty"
            waits[kind] += 1
            if child and value == child["pid"]:
                child["wait_return"] = dict(seq=seq, mode=status, pid=value, requested=related or None)
            elif (child and related == child["pid"] and status == "poll" and value == 0
                  and "stop_request" not in child):
                child["empty_polls"] += 1
                child.setdefault("first_empty_seq", seq)
                child["last_empty_seq"] = seq
        elif category == "process" and op == "fork" and status == "created":
            child = dict(seq=seq, pid=value, image=related, empty_polls=0)
            child_io = _Io()
        elif category == "process" and op == "child_signal" and child and related == child["pid"]:
            child["stop_request"] = dict(seq=seq, signal=value)

    if not terminal:
        partial = dict(state="incomplete", error="missing final worker event", rows=seq)
        if main_pending:
            partial["main_pending"] = main_pending
        return partial
    report = dict(state="recorded", rows=terminal["seq"], terminal=terminal, trigger="unknown")
    if terminal["status"] != "signaled":
        return report
    if not local or not accepted or terminal["value"] != source["signal"]:
        report["attribution"] = "unconfirmed"
        return report
    complete = sum(waits.values()) == sender.calls["wait4"]
    if child:
        if not complete:
            child["empty_polls"] = None
        child.update(calls=child_io.calls, errors=dict(child_io.errors), reads=child_io.summary())
    report.update(attribution="main_image", source=source, group_stop_seq=stop, signal_seq=accepted,
                  sender_calls=sender.calls, sender_errors=dict(sender.errors), sender_reads=sender.summary(),
                  last_sender_child=child, other_main_reads=peers.summary())
    report["sender_wait4"] = dict(completed=sender.calls["wait4"], results=sum(waits.values()),
                                  counts=dict(waits) if complete else None)
    return report


def summarize(logs):
    try:
        return _scan(logs, _termination(logs))
    except (OSError, ValueError) as exc:
        return dict(state="incomplete", error=str(exc)[:200])
