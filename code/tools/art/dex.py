# SPDX-License-Identifier: GPL-2.0-only
"""Invoke DEX methods in one ARM64 ART session, optionally bound to a simulated APK installation."""

import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
from typing import NamedTuple
import zipfile


_NAME = r"[^./;\s\[\]():<>\\\x00]+"
_TYPE = re.compile(r"\[{0,255}(?:[ZBCSIJFD]|L" + _NAME + r"(?:/" + _NAME + r")*;)")
_FORMAT = dict(Z="?", B="b", C="H", S="h", I="i", J="q", F="f", D="d")
_STRING = "Ljava/lang/String;"
_CONTEXT = "Landroid/content/Context;"
_APPLICATION = "Landroid/app/Application;"
_FACTORY = "Landroid/app/AppComponentFactory;"
_CONTEXT_GETTERS = {
    "Landroid/content/pm/ApplicationInfo;": "getApplicationInfo",
    "Landroid/content/pm/PackageManager;": "getPackageManager",
    "Landroid/content/res/AssetManager;": "getAssets",
    "Landroid/content/res/Resources;": "getResources",
    "Landroid/content/ContentResolver;": "getContentResolver",
    "Ljava/lang/ClassLoader;": "getClassLoader",
}
_AUTO = object()
_HANDLE = r"[1-9a-f][0-9a-f]{0,15}"
_MAX_HANDLE = "f" * 16


def add_parser(sub):
    parser = sub.add_parser("dex", help="Call a method in DEX, APK or DEX JAR on standalone ARM64 ART")
    parser.add_argument("input", type=Path)
    parser.add_argument("--android-env", type=Path, required=True, help="Android 15 ARM64 runtime root")
    parser.add_argument("--helper-jar", type=Path, help="Override duck-host.jar with --serve-library support")
    parser.add_argument("--call", required=True, metavar="CLASS.METHOD(DESCRIPTOR)RETURN")
    parser.add_argument("--args", help="Method arguments as a JSON array")
    parser.add_argument("--auto", action="store_true",
                        help='Resolve receiver and omitted arguments or {"auto":true} slots from ART')
    parser.add_argument("--plan", action="store_true",
                        help="Plan automatic sources without evaluating bindings, producers or the target")
    parser.add_argument("--init-field", action="store_true",
                        help="Find and invoke a single direct field writer before an instance getter")
    parser.add_argument("--init-args", help="Arguments for the inferred field writer as a JSON array")
    parser.add_argument("--bind", action="store_true", help="Simulate APK installation and bind its package Context")
    parser.add_argument("--application", choices=("attach", "create"),
                        help="With --bind, attach the installed Application or also run its onCreate before the call")
    parser.add_argument("--let", metavar="NAME=JSON", action="append", default=[],
                        help="Evaluate once in ART, then refer to the result by name")
    receiver = parser.add_mutually_exclusive_group()
    receiver.add_argument("--on", help="Use a named object as the target receiver")
    receiver.add_argument("--constructor", help="Create a receiver using this constructor descriptor")
    parser.add_argument("--ctor-args", help="Constructor arguments as a JSON array")
    parser.add_argument("--timeout", type=int, help="Worker timeout in seconds (120, or 300 with --bind)")


def _pack(kind, value):
    if kind == "Z":
        valid = type(value) is bool
    elif kind in ("F", "D"):
        valid = type(value) in (int, float) and math.isfinite(value)
    else:
        valid = type(value) is int
    if not valid:
        raise ValueError(f"Invalid JSON argument for {kind}")
    return struct.pack("<" + _FORMAT[kind], value)


class _Constructor(NamedTuple):
    owner: str
    signature: str
    params: list


class _Call(NamedTuple):
    target: tuple
    params: list
    on: str | None
    required: bool = False


class _Singleton(NamedTuple):
    owner: str


class _Reference(NamedTuple):
    name: str


def _constructor(owner, signature, args, names):
    if not all(re.fullmatch(_NAME, part) for part in owner.split(".")) or not signature.endswith(")V"):
        raise ValueError("Expected a class name and a constructor descriptor returning V")
    request = _Constructor(owner.replace(".", "/"), signature, _parameters(signature, args, names))
    _preflight(("construct", request.owner, signature), request.params)
    return request


def _target(call):
    if isinstance(call, str):
        head, sep, rest = call.partition("(")
        owner, _, method = head.rpartition(".")
        if sep and all(re.fullmatch(_NAME, n) for n in [*owner.split("."), method]):
            return owner.replace(".", "/"), method, "(" + rest
    raise ValueError("Expected a dotted class name and a method with its exact descriptor")


def _reference(name, names):
    if not isinstance(name, str) or name not in names:
        raise ValueError("Unknown reference (use --bind for context, --application for application/factory or a previous --let)")
    return names[name]


def _producer(value, names):
    if not isinstance(value, dict):
        raise ValueError("Expected a new, call or ref expression")
    if value.keys() == {"ref"}:
        return _reference(value["ref"], names), _Reference(value["ref"])
    if isinstance(value.get("new"), str) and not value.keys() - {"new", "args"}:
        owner, sep, rest = value["new"].partition("(")
        ctor = _constructor(owner, sep + rest, value.get("args", []), names)
        return "L" + ctor.owner + ";", ctor
    if "call" not in value or value.keys() - {"call", "args", "on"}:
        raise ValueError("Expected a new, call or ref expression")
    target = _target(value["call"])
    params = _parameters(target[2], value.get("args", []), names)
    result = target[2].split(")")[1]
    if result == "V":
        raise ValueError("A void method cannot supply an argument")
    on = value.get("on")
    if "on" in value:
        if not _reference(on, names).startswith("L"):
            raise ValueError("Instance method requires an object reference")
        _preflight(("instance-retain-call", *target, _MAX_HANDLE), params)
    else:
        _preflight(("retain-call", *target), params)
    return result, _Call(target, params, on)


def _encode(kind, value, names):
    if isinstance(value, dict):
        supplied, request = _producer(value, names)
        # Object subtyping is checked by ART against the live receiver and arguments.
        if kind != supplied and (kind in _FORMAT or supplied in _FORMAT):
            raise ValueError(f"Cannot pass {supplied} to {kind}")
        return request
    if kind in _FORMAT:
        return format(int.from_bytes(_pack(kind, value), "little"), "x")
    if value is None:
        return "null"
    if kind.startswith("L") and isinstance(value, str):
        raw = value.encode("utf-16-be", "surrogatepass")
        if len(raw) > 4090:
            raise ValueError("String exceeds 2045 UTF-16 units")
        return "string:" + raw.hex()
    if kind == "[" + _STRING and isinstance(value, list) and len(value) <= 4096:
        return [_encode(_STRING, item, names) for item in value]
    if kind.startswith("[") and kind[1:] in _FORMAT and isinstance(value, list):
        if len(value) * struct.calcsize("<" + _FORMAT[kind[1]]) <= 1 << 20:
            return b"".join(_pack(kind[1], item) for item in value)
    raise ValueError(f"Unsupported or oversized argument for {kind}")


def _parameter_types(signature):
    params, sep, result = signature.partition(")")
    if not sep or not params.startswith("(") or (result != "V" and not _TYPE.fullmatch(result)):
        raise ValueError("Invalid method descriptor")
    types = _TYPE.findall(params[1:])
    if "".join(types) != params[1:]:
        raise ValueError("Invalid parameter descriptor")
    return types


def _parameters(signature, args, names, auto=False):
    types = _parameter_types(signature)
    if args is _AUTO:
        return [(kind, _AUTO) for kind in types]
    if not isinstance(args, list) or len(args) != len(types):
        raise ValueError(f"Expected a JSON array with {len(types)} arguments")
    return [(t, _AUTO if auto and isinstance(v, dict) and v.keys() == {"auto"} and v["auto"] is True
             else _encode(t, v, names)) for t, v in zip(types, args)]


def _request(*parts):
    line = "\t".join(parts).encode("utf-8")
    if len(line) > 8192:
        raise ValueError("ART request exceeds 8192 bytes")
    return line + b"\n"


def _preflight(target, params):
    # Bound complete wire requests before running a potentially stateful constructor.
    encoded = []
    for _, value in params:
        if isinstance(value, list):
            for index, item in enumerate(value):
                _request("refs-write", _MAX_HANDLE, format(index, "x"),
                         item if isinstance(item, str) else "object:" + _MAX_HANDLE)
        encoded.append(value if isinstance(value, str) else "object:" + _MAX_HANDLE)
    _request(*target, *encoded)


def validate(args, parser):
    if args.bind and args.input.suffix.lower() != ".apk":
        parser.error("--bind requires an APK")
    if args.application and not args.bind:
        parser.error("--application requires --bind")
    if args.application and args.plan:
        parser.error("--application executes app code and cannot be combined with --plan")
    if args.ctor_args is not None and args.constructor is None:
        parser.error("--ctor-args requires --constructor")
    if args.init_args is not None and not args.init_field:
        parser.error("--init-args requires --init-field")
    if args.init_field and args.on is not None:
        parser.error("--init-field requires a freshly constructed receiver, not --on")
    args.auto = args.auto or args.plan or args.init_field
    args.initializer = None
    names = {"context": _CONTEXT} if args.bind else {}
    if args.application:
        names.update(application=_APPLICATION, factory=_FACTORY)
    args.bindings = []
    try:
        for entry in args.let:
            name, sep, expr = entry.partition("=")
            if not sep or not name.isidentifier() or name == "context" or name in names:
                raise ValueError("--let expects a unique NAME=JSON without replacing built-in references")
            names[name], request = _producer(json.loads(expr), names)
            args.bindings.append((name, request))
        args.target = _target(args.call)
        values = json.loads(args.args) if args.args is not None else (_AUTO if args.auto else [])
        args.parameters = _parameters(args.target[2], values, names, args.auto)
        if args.init_field:
            if args.parameters or args.target[2] == "()V":
                raise ValueError("--init-field requires a no-argument getter with a return value")
            args.init_values = json.loads(args.init_args) if args.init_args is not None else _AUTO
            if args.init_values is not _AUTO and (not isinstance(args.init_values, list) or len(args.init_values) != 1):
                raise ValueError("--init-args expects a JSON array with one argument")
            args.names = names
        args.receiver = None
        if args.on is not None:
            if not _reference(args.on, names).startswith("L"):
                raise ValueError("--on requires an object")
            args.receiver = _Reference(args.on)
        elif args.constructor is not None:
            values = json.loads(args.ctor_args) if args.ctor_args is not None else []
            args.receiver = _constructor(args.target[0].replace("/", "."), args.constructor, values, names)
        if args.receiver is None:
            _preflight(("call", *args.target), args.parameters)
        else:
            _preflight(("instance-call", *args.target, _MAX_HANDLE), args.parameters)
    except (ValueError, struct.error, OverflowError, RecursionError) as error:
        parser.error(str(error))


def _field_writer(args, flow):
    if flow["type"] != args.target[2][2:] or not isinstance(flow["writes"], list):
        raise ValueError("Inconsistent DEX field metadata")
    writes = flow["writes"]
    if not writes:
        raise ValueError(f"No direct writer for field {flow['field']}")
    if len(writes) != 1:
        raise ValueError(f"Ambiguous writes to {flow['field']}: " +
                         ", ".join(site["name"] + site["signature"] for site in writes))
    site = writes[0]
    if site["rejected"]:
        raise ValueError(f"{site['name']}: {site['rejected']}")
    name, desc = site["name"], site["signature"]
    if (not re.fullmatch(_NAME, name) or not desc.endswith(")V")
            or len(_parameter_types(desc)) != 1 or not site["source"]):
        raise ValueError("Invalid DEX field writer")
    try:
        params = _parameters(desc, args.init_values, args.names, auto=True)
    except (OverflowError, RecursionError, struct.error) as error:
        raise ValueError(f"Invalid --init-args: {error}") from None
    target = (args.target[0], name, desc)
    _preflight(("instance-call", *target, _MAX_HANDLE), params)
    return target, params


def prepare_field(args, report, worker, source):
    # Use the same isolated worker and staged bytes that the ART session sees.
    try:
        result = subprocess.run([*worker, "--dex-field-flow", source, *args.target],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError("DEX field inspection timed out") from None
    if result.returncode:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(message[:512] or f"DEX field inspection failed (exit {result.returncode})")
    try:
        flow = json.loads(result.stdout)
        report["field_flow"] = flow
        args.initializer = _field_writer(args, flow)
    except (KeyError, TypeError, IndexError, json.JSONDecodeError):
        raise RuntimeError("Invalid DEX field inspection response") from None


def _plan(send, args, report):
    """Resolve declarations first. Cache metadata only, never constructed instances."""
    steps = []
    report.update(plan_only=args.plan, plan=steps)
    mode = send("method-kind", *args.target)
    if mode not in ("static", "instance"):
        raise ValueError("Invalid ART method kind")
    report["method_kind"] = mode
    sources = {}

    def resolve(kind, slot, path=()):
        if len(path) >= 16 or len(steps) >= 128:
            raise ValueError(f"{slot}: automatic dependency limit exceeded")
        step = {"slot": slot, "type": kind}
        steps.append(step)
        if kind in path:
            raise ValueError(f"{slot}: cyclic dependency on {kind}")
        if kind == _CONTEXT or kind in _CONTEXT_GETTERS:
            if not args.bind:
                raise ValueError(f"{slot}: {kind} requires --bind or an explicit argument")
            if kind == _CONTEXT:
                step["source"] = "context"
                return _Reference("context")
            target = (_CONTEXT[1:-1], _CONTEXT_GETTERS[kind], "()" + kind)
            send("instance-method", *target)
            step["source"] = "context." + target[1] + target[2]
            return _Call(target, [], "context", required=True)
        if not kind.startswith("L") or kind == _STRING:
            raise ValueError(f"{slot}: explicit value required for {kind}")
        owner = kind[1:-1]
        if owner not in sources:
            raw = send("object-sources", owner)
            sources[owner] = raw.split("\t") if raw else []
        choices = sources[owner]
        if not choices:
            raise ValueError(f"{slot}: no automatic source for {kind}")
        if len(choices) != 1:
            step["candidates"] = choices
            raise ValueError(f"{slot}: ambiguous sources for {kind}: {', '.join(choices)}")
        source = choices[0]
        if source == "@unavailable":
            raise ValueError(f"{slot}: {kind} requires a matching live instance from --bind --application")
        if source in ("@application", "@factory"):
            if not args.application or not report.get("application_verified"):
                raise ValueError(f"{slot}: missing verified lifecycle objects")
            step["source"] = source[1:]
            return _Reference(source[1:])
        step["source"] = source
        if source == "INSTANCE":
            _request("read-field", owner, "INSTANCE", kind)
            return _Singleton(owner)
        name, sep, rest = source.partition("(")
        signature = sep + rest
        types = _parameter_types(signature)
        result = signature.split(")")[1]
        ctor = name == "<init>" and result == "V"
        if not ctor and (name not in ("create", "newInstance", "getInstance") or result != kind):
            raise ValueError(f"{slot}: invalid ART object source")
        params = [(t, resolve(t, f"{slot}.{name}[{i}]", path + (kind,))) for i, t in enumerate(types)]
        if ctor:
            _preflight(("construct", owner, signature), params)
            return _Constructor(owner, signature, params)
        target = (owner, name, signature)
        _preflight(("retain-call", *target), params)
        return _Call(target, params, None, required=True)

    receiver = args.receiver
    if mode == "static" and receiver is not None:
        raise ValueError("A static method cannot have a receiver")
    if mode == "instance" and receiver is None:
        receiver = resolve("L" + args.target[0] + ";", "receiver")
    params = [(t, resolve(t, f"arg[{i}]") if v is _AUTO else v)
              for i, (t, v) in enumerate(args.parameters)]
    if receiver is not None:
        _preflight(("instance-call", *args.target, _MAX_HANDLE), params)
    initializer = None
    if args.init_field:
        if args.initializer is None or mode != "instance":
            raise ValueError("Missing instance field plan")
        # A factory or an existing reference could dispatch the getter to a subclass.
        if not isinstance(receiver, _Constructor):
            raise ValueError("--init-field requires the exact class constructor")
        if args.receiver is not None:
            choices = send("object-sources", receiver.owner).split("\t")
            if "<init>" + receiver.signature not in choices:
                raise ValueError("Expected a public non-synthetic constructor for --init-field")
        writer, inputs = args.initializer
        send("instance-method", *writer)
        inputs = [(t, resolve(t, f"writer.{writer[1]}[{i}]") if v is _AUTO else v)
                  for i, (t, v) in enumerate(inputs)]
        initializer = (writer, inputs)
    return receiver, params, initializer


def _new_array(send, operation, kind, length):
    count = format(length, "x")
    reply = send(operation + "-new", kind, count)
    match = re.fullmatch(operation + ":(" + _HANDLE + "):" + re.escape(kind) + ":" + count, reply)
    if not match:
        raise ValueError("Invalid ART array allocation reply")
    return match[1]


def _handle(value, owner):
    if owner == "java/lang/Class" and value.startswith("class:"):
        return value
    match = re.fullmatch("object:(" + _HANDLE + ")", value)
    if not match:
        raise RuntimeError("Expected a live object receiver")
    return match[1]


def _evaluate(send, request, values):
    if isinstance(request, _Reference):
        return values[request.name]
    if isinstance(request, _Constructor):
        send("input-class", request.owner)
        obj = send("construct", request.owner, request.signature, *_arguments(send, request.params, values))
        info = re.fullmatch("object:(" + _HANDLE + "):" + re.escape(request.owner), obj)
        if not info:
            raise RuntimeError("Constructor did not return the requested type")
        return "object:" + info[1]
    if isinstance(request, _Singleton):
        reply = send("read-field", request.owner, "INSTANCE", "L" + request.owner + ";")
        return _retained(reply, request.owner + ".INSTANCE")
    owner, method, desc = request.target
    if request.on is None:
        send("input-class", owner)
        send("method", owner, method, desc)
        command = ("retain-call", owner, method, desc)
    else:
        receiver = _handle(values[request.on], owner)
        send("instance-method", owner, method, desc)
        command = ("instance-retain-call", owner, method, desc, receiver)
    reply = send(*command, *_arguments(send, request.params, values))
    if desc.split(")")[1] in _FORMAT:
        if not re.fullmatch("[0-9a-f]{1,16}", reply):
            raise ValueError("Invalid ART primitive result")
        return reply
    return _retained(reply, owner + "." + method if request.required else None)


def _retained(reply, required):
    if required and reply == "null":
        raise RuntimeError(f"Automatic source {required} returned null")
    if reply in ("null", "class:V") or (reply.startswith("class:") and _TYPE.fullmatch(reply[6:])):
        return reply
    match = re.fullmatch("(?:object|array|refs):(" + _HANDLE + "):.+", reply)
    if not match:
        raise ValueError("Invalid retained ART reference")
    return "object:" + match[1]


def _arguments(send, params, values):
    for kind, value in params:
        if isinstance(value, str):
            yield value
        elif isinstance(value, (_Constructor, _Reference, _Call, _Singleton)):
            yield _evaluate(send, value, values)
        elif isinstance(value, bytes):
            width = struct.calcsize("<" + _FORMAT[kind[1]])
            handle = _new_array(send, "array", kind[1], len(value) // width)
            for i in range(0, len(value), 2048):
                send("array-write", handle, format(i, "x"), value[i:i+2048].hex())
            yield "object:" + handle
        else:
            handle = _new_array(send, "refs", kind, len(value))
            for i, item in enumerate(value):
                text = item if isinstance(item, str) else _evaluate(send, item, values)
                send("refs-write", handle, format(i, "x"), text)
            yield "object:" + handle


def _number(value):
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    return value


def _result(send, kind, value):
    if kind == "V":
        if value != "0":
            raise ValueError("Invalid void result")
        return None
    if kind in _FORMAT:
        fmt = "<" + _FORMAT[kind]
        if not re.fullmatch(r"[0-9a-f]{1,16}", value):
            raise ValueError("Invalid ART primitive result")
        raw = int(value, 16).to_bytes(8, "little")
        return _number(struct.unpack_from(fmt, raw)[0])
    if value == "null":
        return None
    if not kind.startswith("[") and re.fullmatch(r"string:(?:[0-9a-f]{4})*", value):
        return bytes.fromhex(value[7:]).decode("utf-16-be", "surrogatepass")
    if kind == _STRING:
        raise ValueError("Invalid ART string result")
    if value.startswith("array:"):
        _, handle, element, count = value.split(":")
        if not re.fullmatch(_HANDLE, handle) or element not in _FORMAT or (kind.startswith("[") and kind != "[" + element):
            raise ValueError("Invalid ART array type or handle")
        fmt = "<" + _FORMAT[element]
        size = int(count, 16) * struct.calcsize(fmt)
        if not 0 <= size <= 1 << 20:
            raise ValueError("Invalid ART array length")
        raw = b"".join(bytes.fromhex(send("array-read", handle, format(i, "x"),
                                          format(min(2048, size - i), "x"))) for i in range(0, size, 2048))
        if len(raw) != size:
            raise ValueError("Incomplete array reply")
        return [_number(x) for (x,) in struct.iter_unpack(fmt, raw)]
    if value.startswith("refs:"):
        _, handle, array, count = value.split(":")
        if not re.fullmatch(_HANDLE, handle) or not array.startswith("[") or not _TYPE.fullmatch(array):
            raise ValueError("Invalid ART reference array type or handle")
        length = int(count, 16)
        if not 0 <= length <= 4096:
            raise ValueError("Invalid ART reference array length")
        if array == "[" + _STRING:
            return [_result(send, _STRING, send("refs-read", handle, format(i, "x"))) for i in range(length)]
        return {"type": array, "length": length}
    # Session handles expire at shutdown. Do not present one as a reusable object.
    match = re.fullmatch("object:" + _HANDLE + ":(" + _NAME + "(?:/" + _NAME + ")*)", value)
    if match and not kind.startswith("["):
        return {"type": match[1].replace("/", ".")}
    if value.startswith("class:") and (value[6:] == "V" or _TYPE.fullmatch(value[6:])):
        return {"class_descriptor": value[6:]}
    raise ValueError("Unexpected ART result")


def _lifecycle(send, args, report, values, application):
    fields = send("application-state").split("\t")
    if len(fields) != 3 or fields[0] != args.application:
        raise RuntimeError("Unexpected Application lifecycle stage")
    for declared in fields[1:]:
        if declared and not all(re.fullmatch(_NAME, part) for part in declared.split(".")):
            raise RuntimeError("Invalid declared component name")
    factory = send("component-factory")
    for name, response in (("application", application), ("factory", factory)):
        match = re.fullmatch("object:(" + _HANDLE + "):(" + _NAME + "(?:/" + _NAME + ")*)", response)
        if not match or "object:" + match[1] in values.values():
            raise RuntimeError(f"Invalid or repeated {name} handle")
        values[name] = "object:" + match[1]
        report["application" if name == "application" else "component_factory"] = match[2].replace("/", ".")
    report.update(application_stage=fields[0], declared_application=fields[1] or None,
                  declared_component_factory=fields[2] or None, application_verified=True,
                  application_created=True, on_create_completed=fields[0] == "create")


def _invoke(args, proc, report):
    def send(*parts):
        proc.stdin.write(_request(*parts))
        proc.stdin.flush()
        raw = proc.stdout.readline(8194)
        if not raw.endswith(b"\n") or len(raw) > 8193:
            raise RuntimeError("Incomplete or oversized ART reply")
        status, _, value = raw[:-1].decode("utf-8").partition("\t")
        if status != "ok":
            raise RuntimeError(f"{parts[0]}: {status} {value}".rstrip())
        return value

    values = {}
    if args.bind:
        package = send("package-context")
        info = re.fullmatch("object:(" + _HANDLE + "):android/app/ContextImpl", package)
        if not info:
            raise RuntimeError("Missing installed package ContextImpl")
        application = send("context")
        if not args.application and application != "null":
            raise RuntimeError("Expected a bound package before Application creation")
        values["context"] = "object:" + info[1]
        name = send("instance-call", "android/content/Context", "getPackageName", "()" + _STRING, info[1])
        if _result(send, _STRING, name) != report["package"]:
            raise RuntimeError("Package Context does not match the installed APK")
        report["package_context"] = "android.app.ContextImpl"
        if args.application:
            _lifecycle(send, args, report, values, application)
        else:
            report["application_created"] = False

    owner, method, desc = args.target
    send("input-class", owner)
    receiver, params, initializer = args.receiver, args.parameters, None
    if args.auto:
        receiver, params, initializer = _plan(send, args, report)
        if args.plan:
            return
    else:
        send("method" if receiver is None else "instance-method", owner, method, desc)
    for name, request in args.bindings:
        values[name] = _evaluate(send, request, values)
    writer_arg = None
    if receiver is None:
        target = ["call", owner, method, desc]
    else:
        receiver = _handle(_evaluate(send, receiver, values), owner)
        if initializer:
            writer, inputs = initializer
            writer_arg, = _arguments(send, inputs, values)
            reply = send("instance-call", *writer, receiver, writer_arg)
            _result(send, "V", reply)
            report["writer_completed"] = True
        target = ["instance-call", owner, method, desc, receiver]
    reply = send(*target, *_arguments(send, params, values))
    if writer_arg and writer_arg.startswith("object:") and reply.startswith("object:"):
        report["same_object_as_writer_arg"] = reply.startswith(writer_arg + ":")
    if args.bind and reply.startswith("object:"):
        report["returned_package_context"] = reply == package
        if args.application:
            report["returned_application"] = reply == application
            report["returned_component_factory"] = reply.startswith(values["factory"] + ":")
    return _result(send, desc.rsplit(")", 1)[1], reply)


def _startup_diagnostics(header, details, report):
    """Keep bounded launch diagnostics separate from verified protocol replies."""
    markers = []
    for line in header.decode("utf-8", "replace").splitlines():
        if line.startswith(("DUCK_ART_APPLICATION_INFO ", "DUCK_ART_COMPONENT_FACTORY ",
                            "DUCK_ART_CONTEXT_OK ", "DUCK_ART_APPLICATION_ATTACHED=",
                            "DUCK_ART_APPLICATION_ONCREATE_OK")):
            markers.append(line[:384])
            if len(markers) == 5:
                break
    if markers:
        report["startup_log"] = markers
    for line in details:
        signal_match = re.fullmatch(r"exec: guest terminated by signal ([1-9][0-9]{0,2})", line)
        if signal_match:
            report["guest_signal"] = int(signal_match[1])
        elif line.startswith("exec: guest_signal_source "):
            report["guest_signal_source"] = line[len("exec: guest_signal_source "):][:240]


def _session(command, cwd, args, report):
    with tempfile.TemporaryFile(dir=cwd) as log, subprocess.Popen(
            command, cwd=cwd, start_new_session=True, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=log) as proc:
        def stop():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        timer = threading.Timer(args.timeout, stop)
        timer.start()
        try:
            result = _invoke(args, proc, report)
            extra, _ = proc.communicate(b"quit\n")
            if proc.returncode != 0 or extra:
                raise RuntimeError(f"Unexpected ART shutdown (exit {proc.returncode})")
            if not args.plan:
                report["result"] = result
        except (RuntimeError, BrokenPipeError) as error:
            tail = os.pread(log.fileno(), 8192, max(0, os.fstat(log.fileno()).st_size - 8192))
            detail = [line for line in tail.decode("utf-8", "replace").splitlines()
                      if line.startswith(("exec:", "worker:", "unshare:", "setpriv:", "Exception in thread ", "Caused by:"))]
            if args.application and not report.get("application_verified"):
                _startup_diagnostics(os.pread(log.fileno(), 65536, 0), detail, report)
                if proc.poll() is not None:
                    report["worker_exit"] = proc.returncode
            if not timer.is_alive():
                raise RuntimeError("ARM64 ART worker timed out") from None
            if "guest_signal" in report:
                raise RuntimeError(f"Guest terminated by signal {report['guest_signal']} before Application verification") from None
            if detail:
                raise RuntimeError(f"{error} ({detail[-1][:240]})") from None
            if report.get("worker_exit"):
                raise RuntimeError(f"ART exited before Application verification (exit {proc.returncode})") from None
            raise
        finally:
            timer.cancel()
            timer.join()
            if proc.poll() is None:
                stop()
                proc.wait()


def _has_call(value):
    if isinstance(value, _Call):
        return True
    return isinstance(value, (tuple, list)) and any(_has_call(x) for x in value)


def check_helper(path, args):
    required = [b"input-class", b"--serve-bind" if args.bind else b"--serve-library"]
    if args.application:
        required.extend([b"--serve-dex-" + args.application.encode(), b"component-factory", b"application-state"])
    if args.auto:
        required.extend([b"method-kind", b"object-sources", b"@unavailable"])
    if args.auto or args.on or _has_call((args.bindings, args.parameters, args.receiver)):
        required.append(b"instance-retain-call")
    with zipfile.ZipFile(path) as archive:
        code = archive.read("classes.dex") if "classes.dex" in archive.namelist() else b""
        if any(marker not in code for marker in required):
            raise RuntimeError("Rebuild duck-host.jar with the current ArtWorker and HostAppProcess")


def run_bound(args, report, root, command, config):
    check_helper(root / "overlay/system/framework/duck-host.jar", args)
    if args.application:
        report.update(application_requested=args.application, application_verified=False)
    report.update(call=args.call, constructor=args.constructor, bind_only=not args.application,
                  installation={k: config[k] for k in ("uid", "source_dir", "data_dir",
                                "device_protected_data_dir", "native_library_dir", "files_dir")})
    _session(command, root, args, report)


def run(args, report, here, isolate):
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Use Linux or WSL for Android 15 ARM64 ART")
    sys.path.insert(0, str(here / "mcp"))
    from android_environment import ART_PROPERTIES, check_environment, digest

    env = args.android_env.resolve(strict=True)
    platform, _ = check_environment(env)
    source = args.input.resolve(strict=True)
    ext = source.suffix.lower()
    if ext not in (".dex", ".apk", ".jar") or not source.is_file():
        raise ValueError("Expected a DEX, APK or DEX JAR file")
    jar = "system/framework/duck-host.jar"
    helper = args.helper_jar or here / "host-app" / jar
    if args.helper_jar is None and not helper.exists():
        helper = env / "host-app" / jar
    report.update(backend="arm64-art", api=platform["api"], abi=platform["abi"],
                  call=args.call, constructor=args.constructor)
    with tempfile.TemporaryDirectory(prefix="duck-dex-") as temp:
        root = Path(temp)
        root.chmod(0o711)
        overlay, state = root / "overlay", root / "state"
        state.mkdir()
        worker = root / "duckemu_worker"
        target = "data/local/tmp/dd/input" + ext
        for src, dest in [(here / worker.name, worker), (helper, overlay / jar),
                          (source, overlay / target), (env / "root/system/build.prop", overlay / "system/build.prop")]:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            dest.chmod(0o555 if dest == worker else 0o444)
        for folder in (overlay, *overlay.rglob("*")):
            if folder.is_dir():
                folder.chmod(0o755)
        report.update(sha256=digest(overlay / target), helper_sha256=digest(overlay / jar))
        check_helper(overlay / jar, args)
        props = env / ART_PROPERTIES
        if not props.is_file():
            props = overlay / "system/build.prop"
        bcp = (env / "bootclasspath.txt").read_text().strip() + ":/" + jar
        command = isolate(state) + [worker]
        if args.init_field:
            prepare_field(args, report, command, overlay / target)
        command += [
            "--exec", platform["executable"], "--filesystem-root", overlay,
            "--filesystem-root", env / "host-app", "--filesystem-root", env / "root",
            "--filesystem-write-root", state, "--linker-config", env / "ld.config.txt",
            "--property-file", props, "--low-memory", "--mmap-immutable-roots",
            "--init-timeout-us", str(args.timeout * 1000000),
        ]
        for setting in ["BOOTCLASSPATH=" + bcp, "ANDROID_ROOT=/system", "ANDROID_ART_ROOT=/apex/com.android.art",
                        "ANDROID_DATA=/data", "ANDROID_I18N_ROOT=/apex/com.android.i18n",
                        "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata"]:
            command.extend(["--exec-env", setting])
        command.extend(["--", "-Xint", "-Xms4m", "-Xmx64m", "-Xtarget-sdk-version:35",
                        "-XX:ParallelGCThreads=1", "-XX:ConcGCThreads=1", "-Xnoimage-dex2oat",
                        "-Xbootclasspath:" + bcp, "-Ximage:/system/framework/boot.art", "-cp", "/" + jar,
                        "org.duckdroid.art.HostAppProcess", "--serve-library", "/" + target])
        _session(command, root, args, report)
