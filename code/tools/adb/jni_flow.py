# SPDX-License-Identifier: GPL-2.0-only
"""Cross-check the opt-in ARM64 flow fixture against the requested inputs and ART."""

import re
import secrets
from xml.etree import ElementTree


PACKAGE = "org.duckdroid.fixture.backendjni"
ACTIVITY = PACKAGE + ".FlowActivity"
LIBRARY = "libduckjnifixture.so"
_SIGNED = r"-?(?:0|[1-9][0-9]{0,18})"
_FIELDS = ("index", "identity", "java_before", "java_delta", "same", "native_before",
           "native_delta", "native_after", "returned", "java_after")
_METHODS = {
    ("step", "(I)V"): "trace_steps",
    ("apply", "(Lorg/duckdroid/fixture/backendjni/FlowActivity$State;I)J"): "trace_native",
    ("onNative", "(ZJIJ)V"): "trace_callbacks",
}


def native_arm64(platform):
    return (platform.get("api") == 35 and platform.get("release") == "15"
            and platform.get("abis", [])[:1] == ["arm64-v8a"]
            and platform.get("native_bridge") in ("", "0"))


def valid_inputs(inputs):
    return (isinstance(inputs, list) and 1 <= len(inputs) <= 6
            and all(type(n) is int and -(1 << 31) <= n < 1 << 31 for n in inputs))


def launch(report, inputs):
    token = secrets.token_hex(16)
    report["jni_flow"] = dict(inputs=inputs, token=token, receipts=[], rows=[], verified=False)
    return ["--es", "dd_token", token, "--es", "dd_steps", ",".join(map(str, inputs))]


def capture(flow, message):
    """Called only for System.out from the launching process's main thread."""
    prefix = "DuckFlow/1 " + flow["token"] + " "
    if not message.startswith(prefix):
        return
    _append_receipt(flow, message[len(prefix):])


def _append_receipt(flow, payload):
    if not isinstance(payload, str) or not re.fullmatch(" ".join([_SIGNED] * len(_FIELDS)), payload):
        raise ValueError("Malformed JNI receipt for this launch")
    if len(flow["receipts"]) >= len(flow["inputs"]):
        raise ValueError("Unexpected extra JNI receipt")
    flow["receipts"].append(payload)


def screen_rows(raw):
    # uiautomator appends its status text after the XML document. Do not save
    # XML or text from the rest of the screen.
    xml, end, _ = raw.partition("</hierarchy>")
    if not end or len(xml) > 1024 * 1024 or "<!" in xml:
        raise ValueError("Missing or invalid UI hierarchy")
    try:
        root = ElementTree.fromstring(xml + end)
    except ElementTree.ParseError:
        raise ValueError("Invalid UI hierarchy") from None
    return [node.get("text") for node in root.iter("node")
            if node.get("package") == PACKAGE and node.get("class") == "android.widget.TextView"
            and re.fullmatch(r"#[1-6] = " + _SIGNED, node.get("text", ""))]


def _check_art(flow, methods):
    if methods["truncated"] or methods["overflow"] or methods["unmatched_exits"]:
        raise ValueError("Cannot correlate partial ART method evidence")
    calls = []
    threads = set()
    for position, event in enumerate(methods["events"], 1):
        key = _METHODS.get((event["method"], event["signature"]))
        if key and event["class"] == ACTIVITY:
            if event["status"] != "return":
                raise ValueError(f"ART did not record normal return of {event['method']}")
            threads.add(event["thread_id"])
            calls.append((key, position, event["parent"]))
    order = list(_METHODS.values())
    names = [call[0] for call in calls]
    for key in order:
        flow[key] = names.count(key)
    if len(threads) != 1 or names != order * len(flow["inputs"]):
        raise ValueError("ART step / apply / onNative order, count or thread differs from the request")
    groups = []
    for start in range(0, len(calls), 3):
        step, apply, callback = calls[start:start + 3]
        if apply[2] != step[1] or callback[2] != apply[1]:
            raise ValueError(f"Step {len(groups) + 1}: ART calls are not nested step / apply / onNative")
        groups.append([step[1], apply[1], callback[1]])
    return groups


def verify(report):
    flow = report["jni_flow"]
    flow.update(rows=[], verified=False)
    if (report["package"] != PACKAGE or report["activity"] != ACTIVITY
            or report["final_activity"] != ACTIVITY or report["abi"] != "arm64-v8a"
            or LIBRARY not in report["loaded_app_libraries"]):
        raise ValueError("Expected the foreground ARM64 fixture and its successful library load")
    groups = _check_art(flow, report["methods"])
    inputs, receipts, ui = flow["inputs"], flow["receipts"], flow["ui"]
    if len(receipts) != len(inputs):
        raise ValueError(f"Expected {len(inputs)} JNI receipts, observed {len(receipts)}")
    before = 0
    for index, (delta, payload) in enumerate(zip(inputs, receipts), 1):
        values = list(map(int, payload.split(" ")))
        row = dict(zip(_FIELDS, values, strict=True))
        if row["same"] not in (0, 1):
            raise ValueError(f"Step {index}: invalid IsSameObject flag")
        row["same"] = bool(row["same"])
        result = before + delta
        row.update(expected=result, screen=ui[index - 1] if index <= len(ui) else "",
                   art_events=groups[index - 1])
        flow["rows"].append(row)
        checks = dict(index=index, identity=flow["rows"][0]["identity"], java_before=before,
                      java_delta=delta, same=True, native_before=before, native_delta=delta,
                      native_after=result, returned=result, java_after=result, screen=f"#{index} = {result}")
        for key, expected in checks.items():
            if row[key] != expected:
                raise ValueError(f"Step {index}: {key} expected {expected}, observed {row[key]}")
        before = result
    if len(ui) != len(inputs):
        raise ValueError(f"Expected {len(inputs)} displayed results, observed {len(ui)}")
    flow["verified"] = True


def recheck(report):
    """Rebuild the table from the retained numeric receipts and UI lines after ART reparse."""
    saved = report["jni_flow"]
    if (not isinstance(saved, dict) or not valid_inputs(saved.get("inputs"))
            or not isinstance(saved.get("token"), str) or not re.fullmatch("[0-9a-f]{32}", saved["token"])
            or not isinstance(saved.get("receipts"), list) or not isinstance(saved.get("ui"), list)
            or saved.get("verified") is not True or report["trace_mode"] != "startup"):
        raise ValueError("Invalid saved JNI flow")
    flow = dict(inputs=saved["inputs"], token=saved["token"], receipts=[], ui=saved["ui"])
    for payload in saved["receipts"]:
        _append_receipt(flow, payload)
    verify(dict(report, jni_flow=flow))
    if flow != saved:
        raise ValueError("Saved JNI flow differs from the evidence")
