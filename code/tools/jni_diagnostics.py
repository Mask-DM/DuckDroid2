# SPDX-License-Identifier: GPL-2.0-only
"""Validate worker summaries and read completed standalone JNI diagnostics."""

import json
import re


def jni_requests(lines, report):
    """Only accept the bounded worker summary between matching cleanup and final status."""
    prefix = "init-so: jni_requests="
    if len(lines) < 3 or not lines[-2].startswith(prefix) or any(line.startswith(prefix) for line in lines[:-2]):
        return None
    cleanup = (f"init-so: phase=cleanup after={report['phase']} elapsed_us={report['elapsed_us']} "
               f"remaining_us={report['remaining_us']}")
    payload = lines[-2][len(prefix):]
    if cleanup not in lines[:-2] or len(payload) > 4096 or not payload.isascii():
        return None

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JNI field")
        return result

    def unsigned(n, bits=64):
        return type(n) is int and 0 <= n < 2**bits

    try:
        item = json.loads(payload, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return None
    if not isinstance(item, dict) or item.keys() != {"total", "omitted", "entries"}:
        return None
    total, omitted, entries = item["total"], item["omitted"], item["entries"]
    if not unsigned(total) or not unsigned(omitted) or not isinstance(entries, list):
        return None
    if len(entries) > 4 or len(entries) + omitted != total:
        return None
    if "jni" in report and report["jni"]["jni_diagnostics"] != str(total):
        return None
    limits = {"class": 128, "name": 96, "signature": 160, "reason": 48}
    fields = set(limits) | {"kind", "slot", "tid", "operation", "loader_id", "truncated"}
    for event in entries:
        if not isinstance(event, dict) or event.keys() != fields:
            return None
        if event["kind"] not in ("missing-class", "missing-method", "missing-field",
                                 "unsupported-function", "registration-failed", "class-resolution-failed"):
            return None
        if not unsigned(event["slot"], 32) or not unsigned(event["tid"], 32):
            return None
        if event["loader_id"] is not None and not unsigned(event["loader_id"]):
            return None
        if type(event["truncated"]) is not bool or not isinstance(event["operation"], str):
            return None
        if not re.fullmatch(r"[A-Za-z0-9_]{1,64}|\?", event["operation"]):
            return None
        for key, limit in limits.items():
            value = event[key]
            if not isinstance(value, str) or len(value) > limit or re.search(r"[\ud800-\udfff]", value):
                return None
    return item


# Match worker diagnostics only. A successful JNI call returning null is not a failure.
_JNI_EVENT = re.compile(
    r"jni: (?P<kind>[a-z-]+) class=(?P<class>.*?) name=(?P<name>.*?) signature=(?P<signature>.*?) "
    r"slot=(?P<slot>[0-9]+) tid=(?P<tid>[0-9]+)(?: operation=(?P<operation>[A-Za-z0-9_?]+) "
    r"reason=(?P<reason>[a-z0-9-]+))?")
_EXCEPTION = re.compile(r"jni-exception tid=(?P<tid>[0-9]+) operation=(?P<operation>[A-Za-z0-9_?]+) "
                        r"before=(?P<before>[01]) after=(?P<after>[01])")
_FIELD_TYPE = re.compile(r"jni-field-type tid=(?P<tid>[0-9]+) operation=(?P<operation>[A-Za-z0-9_?]+) "
                         r"owner=(?P<owner>.*?) receiver=(?P<receiver>.*)")


def validate_run_result(folder, result):
    """A success record must agree with the standalone worker's completion fields."""
    if result.get("run_dir") != str(folder) or type(result.get("ok")) is not bool:
        raise ValueError("Run identity or status mismatch")
    if result["ok"] and (result.get("finish") != "ok" or
                         any(type(result.get(k)) is not int or result[k] != 0
                             for k in ("jni_diagnostics", "worker_exit"))):
        raise ValueError("Inconsistent successful run in result.json")


def jni_evidence(folder, result):
    """Summarize an existing standalone execution. Never infer a cause from adjacent log lines."""
    validate_run_result(folder, result)
    expected = result.get("jni_diagnostics")
    has_count = "jni_diagnostics" in result
    if has_count and (type(expected) is not int or expected < 0):
        raise ValueError("Invalid JNI diagnostic count in result.json")
    log = folder / "stderr.log"
    if log.is_symlink() or not log.is_file():
        raise ValueError("Expected a local stderr.log")
    diagnostics, exceptions, fields = {}, {}, {}
    total = 0
    previous = last = cleanup = summary = ""
    with log.open(encoding="utf-8", errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            if line.startswith("init-so: phase=cleanup "):
                if cleanup:
                    raise ValueError("Duplicate worker cleanup")
                cleanup = line
            if line.startswith("init-so: jni_requests="):
                if summary or not cleanup:
                    raise ValueError("Duplicate or misplaced JNI summary")
                summary = line
            previous, last = last, line
            if line.startswith("jni: ") and " class=" in line and " name=" in line:
                pattern, groups = _JNI_EVENT, diagnostics
                total += 1
            elif line.startswith("jni-exception "):
                pattern, groups = _EXCEPTION, exceptions
            elif line.startswith("jni-field-type "):
                pattern, groups = _FIELD_TYPE, fields
            else:
                continue
            match = pattern.fullmatch(line.removesuffix("\n"))
            if not match or not line.endswith("\n") or "\ufffd" in line:
                raise ValueError(f"Invalid JNI record at stderr.log line {number}")
            item = match.groupdict()
            for name in ("tid", "slot", "before", "after"):
                if name in item:
                    item[name] = int(item[name])
            key = tuple(item.values())
            if key not in groups:
                groups[key] = dict(item, first_line=number, count=0)
            groups[key]["count"] += 1
            groups[key]["last_line"] = number
    finish = re.fullmatch(r"init-so: phase=(\S+) error=.* status=(ok|failed|timeout) elapsed_us=([0-9]{1,20}) "
                          r"remaining_us=([0-9]{1,20}) cleanup_us=[0-9]{1,20}\n", last)
    if not finish or finish[2] != result.get("finish"):
        raise ValueError("Missing or inconsistent final worker status in stderr.log")
    if summary:
        state = dict(phase=finish[1], elapsed_us=int(finish[3]), remaining_us=int(finish[4]))
        requests = jni_requests([x.rstrip("\n") for x in (cleanup, summary, last)], state)
        if previous != summary or requests is None or (has_count and expected != requests["total"]):
            raise ValueError("Invalid or inconsistent worker JNI summary")
        expected = requests["total"]
    if expected is None:
        raise ValueError("No verified JNI diagnostic count")
    if total != expected:
        raise ValueError(f"JNI count mismatch: stderr.log has {total}, expected {expected}")
    return dict(run_dir=str(folder), run_ok=result["ok"], finish=finish[2], phase=finish[1],
                count_source="result.json" if has_count else "jni_requests.total",
                jni_on_load=result.get("jni_on_load"),
                jni_registered=result.get("jni_registered"), jni_diagnostics=total,
                groups=list(diagnostics.values()), field_types=list(fields.values()),
                exception_events=list(exceptions.values()), exception_trace_observed=bool(exceptions))
