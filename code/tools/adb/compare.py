# SPDX-License-Identifier: GPL-2.0-only
"""Reparse two local ART observations for method counts or JNI fixture parity."""

import hashlib
import json
from pathlib import Path
import re

from . import jni_flow, method_trace
from .observe import _MAX_TRACE


_IDENTITY = ("package", "sha256", "abi", "class_prefix", "fingerprint", "native_bridge",
             "trace_mode", "activity")
_ZERO = {"return": 0, "unwind": 0, "incomplete": 0}


def add_parser(sub):
    command = sub.add_parser("compare", help="Compare two recorded ART observation directories")
    command.add_argument("baseline", type=Path)
    command.add_argument("observed", type=Path)
    command.add_argument("--out", required=True, type=Path, help="New output directory")
    command.add_argument("--jni-parity", action="store_true",
                         help="Check the same JNI fixture on a translated AVD and a native ARM64 device")
    command.add_argument("--expect-method", help="Exact class.method and JVM descriptor, e.g. a.b.C.add(II)I")
    command.add_argument("--expect-delta", type=int, help="Expected change in successful exits, observed minus baseline")


def validate(args, parser):
    if (args.action == "compare" and args.jni_parity
            and (args.expect_method is not None or args.expect_delta is not None)):
        parser.error("--jni-parity compares fixture values, not method counts")
    if (args.expect_method is None) != (args.expect_delta is None):
        parser.error("--expect-method and --expect-delta must be supplied together")
    if args.expect_method is not None and not re.fullmatch(r"[^()\s]+\.[^().\s]+\([^()\s]*\)[^()\s]+", args.expect_method):
        parser.error("Expected a full method name with its signature, e.g. a.b.C.add(II)I")


def _read(path, limit):
    if not path.is_file():
        raise ValueError(f"Missing {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Oversized {path.name}")
    return data


def _load(root):
    meta = json.loads(_read(root / "summary.json", 16 * 1024 * 1024))
    if (not isinstance(meta, dict) or meta.get("backend") != "android-observe"
            or meta.get("ok") is not True or meta.get("same_process") is not True):
        raise ValueError("Expected a successful foreground observation")
    # Android may return an empty ro.dalvik.vm.native.bridge on a native-only image.
    if any(not isinstance(meta.get(key), str) or (not meta[key] and key != "native_bridge")
           for key in _IDENTITY):
        raise ValueError("Missing observation identity")
    if "platform" in meta:
        platform = meta["platform"]
        if (not isinstance(platform, dict)
                or any(platform.get(key) != meta[key] for key in ("fingerprint", "native_bridge"))
                or not isinstance(platform.get("abis"), list) or not platform["abis"]
                or not all(isinstance(abi, str) and abi for abi in platform["abis"])
                or any(type(platform.get(key)) is not int or platform[key] <= 0 for key in ("api", "page_size"))):
            raise ValueError("Invalid Android platform metadata")
    mode = meta["trace_mode"]
    if mode not in ("startup", "interaction") or not re.fullmatch("[0-9a-f]{64}", meta["sha256"]):
        raise ValueError("Invalid trace mode or APK hash")
    window = meta.get("record_seconds")
    if mode == "interaction":
        if type(window) is not int or not 0 < window < 3600:
            raise ValueError("Invalid interaction window")
    elif window is not None or meta.get("launch_state") != "COLD":
        raise ValueError("Expected a cold startup")
    libs = meta.get("loaded_app_libraries")
    if not isinstance(libs, list) or not all(isinstance(name, str) for name in libs):
        raise ValueError("Missing library observations")
    data = _read(root / (mode + ".trace"), _MAX_TRACE)
    digest = hashlib.sha256(data).hexdigest()
    if meta.get("trace_sha256", digest) != digest:
        raise ValueError("Trace SHA-256 mismatch")
    counts = {}
    trace = method_trace.parse(data, meta["class_prefix"], counts=counts,
                               with_parents="jni_flow" in meta)
    if trace["overflow"] or trace["unmatched_exits"]:
        raise ValueError("Cannot compare an overflowed trace or unmatched method exits")
    if (type(meta.get("pid")) is not int or meta["pid"] != trace["pid"]
            or meta.get("methods") != trace):
        raise ValueError("Original trace does not match the recorded method summary or foreground PID")
    if "jni_flow" in meta:
        jni_flow.recheck(meta)
    view = {key: trace[key] for key in ("pid", "records", "matched_calls", "clock_regressions", "elapsed_us")}
    view.update(record_seconds=window, trace_sha256=digest)
    return meta, view, counts


def compare(baseline, observed, report, *, method=None, delta=None):
    """Compare recorded evidence, never infer process identity from PID equality."""
    left, before, a = _load(baseline)
    right, after, b = _load(observed)
    for field in _IDENTITY:
        if left[field] != right[field]:
            raise ValueError(f"Incompatible observations: {field} differs")
    if "platform" in left and "platform" in right:
        if left["platform"] != right["platform"]:
            raise ValueError("Incompatible Android platform metadata")
        report["platform"] = left["platform"]
    if before["record_seconds"] != after["record_seconds"]:
        raise ValueError("Different requested interaction windows")
    if before["trace_sha256"] == after["trace_sha256"]:
        raise ValueError("Both inputs contain the same trace")
    rows = []
    for key in sorted(a.keys() | b.keys()):
        old, new = a.get(key, _ZERO), b.get(key, _ZERO)
        rows.append({"class": key[0], "method": key[1], "signature": key[2],
                     "baseline": old, "observed": new, "changed": old != new,
                     "delta": new["return"] - old["return"]})
    report.update({key: left[key] for key in _IDENTITY})
    report.update(backend="android-compare", baseline=before, observed=after, methods=rows,
                  same_pid=before["pid"] == after["pid"], changed=sum(row["changed"] for row in rows),
                  method_count=len(rows), libraries=dict(baseline=left["loaded_app_libraries"],
                                                         observed=right["loaded_app_libraries"]))
    if method is not None:
        report.update(expected_method=method, expected_delta=delta)
        matches = [r for r in rows if r["class"] + "." + r["method"] + r["signature"] == method]
        if len(matches) != 1:
            raise ValueError("Requested method signature was not uniquely observed")
        actual = matches[0]["delta"]
        report.update(actual_delta=actual)
        if actual != delta:
            raise ValueError(f"Expected {delta:+d} normal returns relative to baseline, observed {actual:+d}")


def parity(baseline, observed, report):
    """Check each trace against the requested arithmetic before matching inputs."""
    sim, phone = (_load(path)[0] for path in (baseline, observed))
    for item in (sim, phone):
        if ("jni_flow" not in item or "trace_sha256" not in item or "platform" not in item
                or item["class_prefix"] != jni_flow.PACKAGE or item.get("activity_started") is not True):
            raise ValueError("Expected two complete JNI fixture recordings with platform and trace hashes")
    platform = sim["platform"]
    if (not isinstance(sim.get("avd"), str) or not sim["avd"] or sim.get("device_fixture")
            or platform["api"] != 35 or platform.get("release") != "15"
            or platform["abis"][0] != "x86_64" or "arm64-v8a" not in platform["abis"]
            or platform["native_bridge"] in ("", "0")):
        raise ValueError("First observation must be an Android 15 x86_64 AVD with ARM64 translation")
    if (phone.get("device_fixture") is not True or "avd" in phone
            or not jni_flow.native_arm64(phone["platform"])):
        raise ValueError("Second observation must be an Android 15 native ARM64 device fixture")
    if sim["sha256"] != phone["sha256"]:
        raise ValueError("JNI fixture APK hashes differ")
    left, right = sim["jni_flow"], phone["jni_flow"]
    if (sim["trace_sha256"] == phone["trace_sha256"] or left["token"] == right["token"]
            or sim["fingerprint"] == phone["fingerprint"]):
        raise ValueError("Expected independent launches on distinct system images")
    if left["inputs"] != right["inputs"]:
        raise ValueError("JNI input sequences differ")

    # recheck() already verified every value against the same inputs, including
    # Java, JNI, IsSameObject, the callback and the screen. IDs are process-local.
    def side(item):
        return dict(platform=item["platform"], avd=item.get("avd"), pid=item["pid"],
                    trace_sha256=item["trace_sha256"], rows=item["jni_flow"]["rows"])

    report.update(backend="android-jni-parity", package=sim["package"], abi=sim["abi"],
                  sha256=sim["sha256"], inputs=left["inputs"], baseline=side(sim), observed=side(phone))


def save(directory, report):
    from .observation_html import render, render_comparison, render_parity
    if report.get("backend") == "android-jni-parity":
        html = render_parity(report)
    else:
        html = render_comparison(report) if isinstance(report.get("methods"), list) else render(report)
    with (directory / "report.html").open("x", encoding="utf-8") as stream:
        stream.write(html)
    with (directory / "summary.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
