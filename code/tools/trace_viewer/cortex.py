# SPDX-License-Identifier: GPL-2.0-only
"""Read-only Cortex API 1 summaries. Each operation shares one timeout in seconds."""

import json
import os
from pathlib import Path
import subprocess
from time import monotonic


def _run(argv, deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise RuntimeError("Cortex timeout")
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=remaining)
    except subprocess.TimeoutExpired:
        raise RuntimeError("Cortex timeout") from None
    except (OSError, ValueError) as error:
        raise RuntimeError(f"Cannot run {Path(argv[0]).name}: {error}") from error


def _input(path, cli, deadline):
    if path.suffix.lower() != ".ktr" or not path.is_file():
        raise RuntimeError(f"Expected a .ktr file: {path}")
    path = path.absolute()
    if os.name != "nt" and cli.lower().endswith(".exe"):
        result = _run(["wslpath", "-w", str(path)], deadline)
        if result.returncode or not result.stdout.strip():
            raise RuntimeError("Cannot translate KTR path for Windows Cortex")
        return os.fsdecode(result.stdout).rstrip("\r\n")
    return str(path)


def _query(cli, deadline, command, *args):
    result = _run([cli, "--api", "1", command, *args, "--output", "summary"], deadline)
    try:
        reply = json.loads(result.stdout)
    except ValueError:
        raise RuntimeError(f"Cortex {command} did not return JSON (exit {result.returncode})") from None
    if not isinstance(reply, dict) or reply.get("schema_version") != 1 or reply.get("command") != command:
        raise RuntimeError(f"Unexpected Cortex {command} response")
    if result.returncode or reply.get("ok") is not True:
        error = reply.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        raise RuntimeError(f"Cortex {command} failed (exit {result.returncode}, {code})")
    return _object(reply.get("data"), command)


def _object(value, name):
    if not isinstance(value, dict):
        raise RuntimeError(f"Invalid Cortex {name} data")
    return value


def _label(data, key, *, optional=False):
    value = data.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value.strip():
        raise RuntimeError(f"Missing or invalid Cortex {key}")
    return value


def _count(data, key, *, optional=False):
    # API 1 serializes 64-bit counts as decimal strings. Older captures lack some counters.
    value = data.get(key)
    if value is None and optional:
        return None
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and len(value) <= 20 and value.isascii() and value.isdecimal():
        return int(value)
    raise RuntimeError(f"Missing or invalid Cortex counter {key}")


def summary(path: Path, *, cli: str, timeout: int) -> dict:
    """Check one capture and count calls across all threads. Optional capture counters may be unknown."""
    deadline = monotonic() + timeout
    source = _input(path, cli, deadline)
    check = _query(cli, deadline, "check", source, "--level", "full")
    verdict = _label(check, "verdict")
    if verdict == "fail":
        raise RuntimeError("Cortex integrity check failed")
    counts = _object(check.get("counts"), "counts")
    capture = _object(check.get("capture"), "capture")
    meta = _object(capture.get("meta") or {}, "meta")
    accounting = _object(capture.get("accounting") or {}, "accounting")
    result = {
        "verdict": verdict,
        "capture_integrity": _label(check, "capture_integrity", optional=True),
        "lossless": _label(capture, "lossless", optional=True),
        "instruction_steps": _count(counts, "instruction_steps"),
        "indexed_steps": _count(counts, "indexed_steps"),
        "threads": _count(counts, "threads"),
        "dropped_records": _count(meta, "dropped_records", optional=True),
        "record_errors": _count(accounting, "record_errors", optional=True),
    }
    stats = _query(cli, deadline, "stats", source, "--group", "thread")
    result["calls"] = _count(stats, "selected_calls")
    return result


def compare(left: Path, right: Path, *, cli: str, timeout: int) -> dict:
    """Compare function profiles and paths. Cortex must be able to choose a thread on each side."""
    deadline = monotonic() + timeout
    inputs = (_input(left, cli, deadline), "--other", _input(right, cli, deadline))
    profile = _query(cli, deadline, "diff", *inputs, "--mode", "profile")
    counts = {key: _count(profile, key) for key in ("changed", "unchanged", "unmatched")}
    path = _query(cli, deadline, "diff", *inputs, "--mode", "path")
    return {
        **counts,
        "path_result": _label(path, "result"),
        "matched_steps": _count(path, "matched"),
        "match_basis": _label(path, "match_basis", optional=True),
        "confidence": _label(path, "confidence", optional=True),
    }
