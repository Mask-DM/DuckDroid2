# SPDX-License-Identifier: GPL-2.0-only
"""Translate a case input manifest to the existing strict, standalone worker."""

from contextlib import contextmanager
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import time
import zlib


FILES = ("library", "rom_libc", "dex_loader", "property_file", "bind_snapshot", "verified_archive")
DIRECTORIES = ("library_paths", "filesystem_roots")
OPTIONS = set(FILES + DIRECTORIES) | {
    "package", "timeout", "dex_strings", "dex_context", "state_dirs", "jni_trace", "immutable_roots",
    "insn_trace", "dependency_dirs",
}
DEFAULT_INSN_LIMIT = 0
DEPENDENCY_SNAPSHOT = "dependencies.json"


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(part)
    return sha.hexdigest()


def text(value, field):
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ValueError(f"Expected a nonempty single line in {field}")
    return value


def relative(value, field):
    if ("\\" in value or ":" in value or any(p in ("", ".", "..") for p in value.split("/"))):
        raise ValueError(f"{field} must be a relative path without traversal: {value}")
    return Path(value)


def sequence(config, field):
    values = config.get(field, [])
    if not isinstance(values, list):
        raise ValueError(f"{field} must be an array")
    return values


def check_name_encoding(name):
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"Dependency filename must be UTF-8: {ascii(name)}") from None


def dependency_specs(config):
    """Validate declared directory scopes without touching the filesystem."""
    specs = []
    for value in sequence(config, "dependency_dirs"):
        spec = text(value, "dependency_dirs")
        if spec.startswith("@") and not spec.startswith("@shared/"):
            raise ValueError(f"Unsupported dependency_dirs prefix: {spec}")
        relative(spec[len("@shared/"):] if spec.startswith("@shared/") else spec, "dependency_dirs")
        check_name_encoding(spec)
        specs.append(spec)
    names = set(specs)
    if len(names) != len(specs):
        raise ValueError("Duplicate dependency directory")
    for name in specs:
        if any(str(parent) in names for parent in Path(name).parents):
            raise ValueError(f"Overlapping dependency directories: {name}")
    return specs


def dependency_directory(base, spec, shared):
    if spec.startswith("@shared/"):
        if not shared:
            raise ValueError("This root has no configured shared inputs")
        path = shared / spec[len("@shared/"):]
    else:
        path = base / spec
    if path.resolve(strict=True) != path:
        raise ValueError(f"Linked dependency directory not allowed: {spec}")
    if not path.is_dir():
        raise ValueError(f"Expected a directory: {path}")
    return path


def digest_entries(entries):
    payload = json.dumps(entries, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def snapshot_directory(path):
    entries = {}
    total = 0

    def fail(error):
        raise error

    for directory, dirs, names in os.walk(path, onerror=fail, followlinks=False):
        current = Path(directory)
        relative_dir = current.relative_to(path)
        dirs.sort()
        names.sort()
        for name in dirs:
            check_name_encoding(name)
            item = current / name
            if stat.S_ISLNK(item.lstat().st_mode):
                raise ValueError(f"Linked entry in dependency directory: {item}")
            entries[(relative_dir / name).as_posix()] = ["dir", 0, ""]
        for name in names:
            check_name_encoding(name)
            item = current / name
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"Linked entry in dependency directory: {item}")
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"Unsupported entry in dependency directory: {item}")
            entries[(relative_dir / name).as_posix()] = ["file", info.st_size, digest(item)]
            total += info.st_size
    return entries, total


def dependency_snapshot(base, config, shared, *, unreadable=None):
    """Only status may collect unreadable names and continue with other directories."""
    directories = []
    seen = set()
    for spec in dependency_specs(config):
        try:
            path = dependency_directory(base, spec, shared)
            info = path.stat()
            identity = info.st_dev, info.st_ino
            if identity in seen:
                raise ValueError(f"Duplicate dependency directory: {spec}")
            seen.add(identity)
            entries, total = snapshot_directory(path)
        except (OSError, ValueError, RuntimeError):
            if unreadable is None:
                raise
            unreadable.append(spec)
            continue
        directories.append(dict(name=spec, entries=entries, bytes=total, digest=digest_entries(entries)))
    return directories


def snapshot_payload(directories):
    payload = json.dumps(dict(version=1, directories=directories), ensure_ascii=True,
                         sort_keys=True, separators=(",", ":")) + "\n"
    return payload.encode("ascii")


def read_dependency_snapshot(folder, result, required):
    """Verify the snapshot saved with a run and return per-directory entries."""
    recorded = result.get("directory_inputs")
    if (not isinstance(recorded, dict) or recorded.keys() != {"snapshot", "digest", "directories"}
            or recorded["snapshot"] != DEPENDENCY_SNAPSHOT
            or not isinstance(recorded["digest"], str)
            or not re.fullmatch("[0-9a-f]{64}", recorded["digest"])):
        raise ValueError("Missing or invalid recorded directory metadata")
    path = folder / DEPENDENCY_SNAPSHOT
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing recorded dependency snapshot")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != recorded["digest"]:
        raise ValueError("Recorded dependency snapshot digest mismatch")

    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("Duplicate key in dependency snapshot")
        return fields

    payload = json.loads(data.decode("ascii"), object_pairs_hook=unique_fields)
    if (not isinstance(payload, dict) or payload.keys() != {"version", "directories"}
            or type(payload["version"]) is not int or payload["version"] != 1
            or not isinstance(payload["directories"], list)):
        raise ValueError("Invalid dependency snapshot")
    stored = {}
    summaries = {}
    for item in payload["directories"]:
        if (not isinstance(item, dict) or item.keys() != {"name", "entries", "bytes", "digest"}
                or not isinstance(item["name"], str) or not isinstance(item["entries"], dict)
                or type(item["bytes"]) is not int or item["bytes"] < 0
                or item["digest"] != digest_entries(item["entries"])):
            raise ValueError("Invalid dependency snapshot directory")
        if item["name"] in stored:
            raise ValueError("Duplicate dependency snapshot directory")
        total = 0
        for key, entry in item["entries"].items():
            if (not isinstance(key, str) or not isinstance(entry, list) or len(entry) != 3
                    or entry[0] not in ("file", "dir") or type(entry[1]) is not int or entry[1] < 0
                    or not isinstance(entry[2], str)):
                raise ValueError("Invalid dependency snapshot entry")
            check_name_encoding(key)
            if entry[0] == "dir" and (entry[1] != 0 or entry[2] != ""):
                raise ValueError("Invalid dependency snapshot entry")
            if entry[0] == "file":
                if not re.fullmatch("[0-9a-f]{64}", entry[2]):
                    raise ValueError("Invalid dependency snapshot entry")
                total += entry[1]
        if total != item["bytes"]:
            raise ValueError("Dependency snapshot byte count mismatch")
        stored[item["name"]] = item["entries"]
        summaries[item["name"]] = dict(name=item["name"], entries=len(item["entries"]),
                                       bytes=item["bytes"], digest=item["digest"])
    recorded_directories = recorded["directories"]
    if not isinstance(recorded_directories, list):
        raise ValueError("Invalid recorded directory metadata")
    recorded_map = {}
    for item in recorded_directories:
        if (not isinstance(item, dict) or item.keys() != {"name", "entries", "bytes", "digest"}
                or not isinstance(item["name"], str) or type(item["entries"]) is not int
                or type(item["bytes"]) is not int):
            raise ValueError("Invalid recorded directory metadata")
        if item["name"] in recorded_map:
            raise ValueError("Duplicate recorded directory metadata")
        recorded_map[item["name"]] = item
    # Verify the entire historical scope before comparing any common directories.
    if len(stored) != len(required) or stored.keys() != set(required):
        raise ValueError("Dependency snapshot disagrees with the run manifest")
    if recorded_map != summaries:
        raise ValueError("Recorded directory metadata disagrees with snapshot")
    return stored


def compare_directory_snapshots(previous, current, names):
    changed = []
    for name in names:
        old, new = previous[name], current[name]
        for path in sorted(old.keys() | new.keys()):
            if path not in old:
                change = "added"
            elif path not in new:
                change = "removed"
            elif old[path] != new[path]:
                change = "changed"
            else:
                continue
            changed.append(dict(directory=name, path=path, change=change))
    return changed


def validate_insn_trace(options):
    if not isinstance(options, dict) or options.keys() - {"limit", "offset", "size", "compression"}:
        raise ValueError("insn_trace must be an object with only limit, offset, size and compression")
    if "compression" in options and options["compression"] != "gzip":
        raise ValueError("insn_trace.compression must be gzip or omitted")
    limit = options.get("limit", DEFAULT_INSN_LIMIT)
    if type(limit) is not int or not 0 <= limit < (1 << 64):
        raise ValueError("insn_trace.limit must be an unsigned 64-bit integer (0 for unlimited)")
    if "offset" in options or "size" in options:
        offset, size = options.get("offset"), options.get("size")
        if (type(offset) is not int or type(size) is not int or offset < 0 or size <= 0
                or offset % 4 or size % 4 or offset + size >= (1 << 64)):
            raise ValueError("insn_trace requires a 4-byte aligned offset and positive size within uint64")


def prepare(base, config, kit, shared):
    if extra := set(config) - OPTIONS:
        raise ValueError("Unknown fields in case.json: " + ", ".join(sorted(extra)))
    package = text(config.get("package"), "package")
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)*", package):
        raise ValueError("Invalid package in case.json")
    timeout = config.get("timeout", 120)
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise ValueError("timeout must be an integer from 1 to 3600 seconds")
    for flag in ("jni_trace", "immutable_roots"):
        if type(config.get(flag, False)) is not bool:
            raise ValueError(f"{flag} must be a boolean")
    if "insn_trace" in config:
        validate_insn_trace(config["insn_trace"])
    worker = kit / "duckemu_worker"
    platform = kit / "aosp15/userland/system/lib64"
    if not worker.is_file() or not os.access(worker, os.X_OK):
        raise ValueError(f"Use duck.py from a built kit containing {worker}")
    if "rom_libc" not in config and not (platform / "bootstrap/libc.so").is_file():
        raise ValueError("Missing bundled platform libc.so")
    hashes = {"worker": digest(worker)}

    def resolve(value, field, directory=False):
        name = text(value, field)
        root = base
        if name == "@platform/liblog.so" and field == "library":
            root = platform
            name = "liblog.so"
        elif name.startswith("@shared/"):
            if not shared:
                raise ValueError("This root has no configured shared inputs")
            root = shared
            name = name[len("@shared/"):]
        path = root / relative(name, field)
        if path.resolve(strict=True) != path:
            raise ValueError(f"Linked input not allowed: {value}")
        if directory:
            if not path.is_dir():
                raise ValueError(f"Expected a directory: {path}")
        else:
            if not path.is_file():
                raise ValueError(f"Expected a regular file: {path}")
            if field in ("library", "rom_libc"):
                with path.open("rb") as stream:
                    header = stream.read(64)
                if len(header) != 64 or header[:6] != b"\x7fELF\x02\x01" or header[16:20] != b"\x03\0\xb7\0":
                    raise ValueError(f"Expected a little-endian ARM64 ELF shared object: {path}")
            hashes[field] = digest(path)
        return str(path)

    command = [str(worker), "--init-so", "--strict-jni", "--app", package, "--low-memory",
               "--init-timeout-us", str(timeout * 1_000_000)]
    if config.get("immutable_roots"):
        if not config.get("filesystem_roots"):
            raise ValueError("immutable_roots requires filesystem_roots")
        command.append("--mmap-immutable-roots")
    for key in FILES:
        if key == "library" or key in config:
            command.extend(("--" + key.replace("_", "-"), resolve(config.get(key), key)))
    for key in DIRECTORIES:
        for item in sequence(config, key):
            command.extend(("--" + key[:-1].replace("_", "-"), resolve(item, key, True)))
    for field, needs in (("dex_strings", "dex_loader"), ("bind_snapshot", "dex_loader"),
                         ("dex_context", "bind_snapshot"), ("verified_archive", "dex_context")):
        if field in config and needs not in config:
            raise ValueError(f"{field} requires {needs}")
    specs = [("--dex-string", entry, 3) for entry in sequence(config, "dex_strings")]
    if "dex_context" in config:
        specs.append(("--dex-context", config["dex_context"], 2))
    targets = set()
    for flag, values, count in specs:
        if not isinstance(values, list) or len(values) != count:
            raise ValueError(f"Expected {count} strings for {flag}")
        owner, field = (text(v, flag) for v in values[:2])
        if any(not re.fullmatch(r"[a-zA-Z0-9_$ \x80-\U0010ffff-]+", part)
               for part in [*owner.split("/"), field]):
            raise ValueError(f"Use a JNI internal class and field for {flag}")
        if (owner, field) in targets:
            raise ValueError(f"Duplicate DEX field: {owner}.{field}")
        targets.add((owner, field))
        command.extend((flag, owner, field))
        if count == 3:
            value = values[2]
            if not isinstance(value, str) or "\0" in value:
                raise ValueError("Expected a DEX string without NUL")
            command.append(value)
    for directory in sequence(config, "state_dirs"):
        relative(text(directory, "state_dirs"), "state_dirs")
    dependency_specs(config)
    return command, hashes


@contextmanager
def _trace_stream(path):
    with path.open("rb") as raw:
        if path.suffix != ".gz":
            yield raw
            return
        # gzip accepts a file with no members. Even an empty trace needs a valid member.
        if not raw.peek(1):
            raise RuntimeError(f"Missing gzip stream in {path}")
        try:
            with gzip.open(raw, "rb") as stream:
                yield stream
        except (gzip.BadGzipFile, EOFError, zlib.error) as error:
            raise RuntimeError(f"Invalid gzip stream in {path}: {error}") from error


def read_insn_trace(folder, trace):
    if folder.is_symlink():
        raise RuntimeError(f"Linked instruction trace directory: {folder}")
    suffix = ".gz" if trace.get("compression") == "gzip" else ""
    files = {name: folder / (name + suffix) for name in ("code.log", "rw.log", "bl.log", "threads.tsv")}
    for path in files.values():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"Missing or invalid instruction trace output: {path}")
    limit = trace["limit"]
    lines = 0
    with _trace_stream(files["code.log"]) as stream:
        # The writer uses a 4096-byte buffer and seven tab-separated fields.
        while line := stream.readline(4096):
            if not line.endswith(b"\n") or line.count(b"\t") != 6:
                raise RuntimeError("Incomplete instruction record in code.log")
            lines += 1
            if limit and lines > limit:
                raise RuntimeError("Instruction trace exceeds its requested limit")
    # threads.tsv records thread transitions, not one row per instruction.
    side_files = ("threads.tsv", "rw.log", "bl.log") if suffix else ("threads.tsv",)
    for name in side_files:
        with _trace_stream(files[name]) as stream:
            if name == "threads.tsv" and bool(lines) != bool(stream.read(1)):
                raise RuntimeError("Instruction and thread trace outputs disagree")
            if suffix:
                # Reading to EOF checks the gzip trailer even for data we don't parse.
                while stream.read(64 * 1024):
                    pass
    trace.update(lines=lines, has_records=lines > 0, limit_reached=limit > 0 and lines == limit)


def summarize(folder, result):
    # The SO may return a valid JNI version before strict validation rejects the run.
    success_line = False
    for filename in ("stdout.log", "stderr.log"):
        with (folder / filename).open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if line.startswith(("initialized base=", "init-so: phase=target error=strict-jni ")):
                    fields = dict(re.findall(r"(jni_on_load|jni_registered|jni_diagnostics)=(\S+)", line))
                    if len(fields) == 3:
                        result.update(jni_on_load=fields["jni_on_load"], jni_registered=int(fields["jni_registered"]),
                                      jni_diagnostics=int(fields["jni_diagnostics"]))
                        success_line = filename == "stdout.log" and line.startswith("initialized base=")
    files = list((folder / "monitor").glob("*.tsv"))
    if len(files) == 1:
        with files[0].open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                row = line.rstrip().split("\t")
                if len(row) >= 9 and row[0] == "init" and row[6:8] == ["init", "finish"]:
                    result["finish"] = row[8]
    if "insn_trace" in result:
        trace = result["insn_trace"]
        try:
            read_insn_trace(folder / "insn", trace)
        except (OSError, RuntimeError) as error:
            trace["error"] = str(error)[:512]
            if result["worker_exit"] == 0:
                raise
        if result["worker_exit"] != 0 and not result.get("jni_diagnostics"):
            raise RuntimeError(f"Worker failed with instruction tracing requested. See {folder / 'stderr.log'}")
    if result["worker_exit"] != 0 or not success_line or result.get("jni_diagnostics") != 0:
        raise RuntimeError(f"Worker did not pass strict initialization. See {folder / 'stderr.log'}")
    if result.get("finish") != "ok":
        raise RuntimeError("Missing successful init/finish in monitor output")


def run(runs, config, command, report, isolated_command, save, dependencies=None):
    folder = runs / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    start = time.monotonic()
    result = dict(ok=False, run_dir=str(folder), inputs=report["inputs"], worker_exit=None,
                  strict_jni=True, kit=str(Path(command[0]).parent))
    # Only publish a selectable run after both input records have been written.
    # The caller holds the case lock, so another CLI cannot claim this ID.
    with tempfile.TemporaryDirectory(dir=runs, prefix=".pending-") as pending:
        staged = Path(pending)
        save(staged / "case.json", config)
        if dependencies is not None:
            data = snapshot_payload(dependencies)
            (staged / DEPENDENCY_SNAPSHOT).write_bytes(data)
            result["directory_inputs"] = dict(
                snapshot=DEPENDENCY_SNAPSHOT, digest=hashlib.sha256(data).hexdigest(),
                directories=[dict(name=item["name"], entries=len(item["entries"]), bytes=item["bytes"],
                                  digest=item["digest"]) for item in dependencies])
        if os.geteuid() == 0:
            staged.chmod(0o711)
        if os.path.lexists(folder):
            raise FileExistsError(f"Run already exists: {folder}")
        staged.rename(folder)
    try:
        state, monitor = folder / "state", folder / "monitor"
        state.mkdir(mode=0o700)
        outputs = [monitor]
        if "insn_trace" in config:
            options = config["insn_trace"]
            limit = options.get("limit", DEFAULT_INSN_LIMIT)
            insn = folder / "insn"
            outputs.append(insn)
            command += ["--insn-trace", str(insn), "--insn-limit", str(limit)]
            if "offset" in options:
                command += ["--insn-offset", str(options["offset"]), "--insn-size", str(options["size"])]
            if options.get("compression") == "gzip":
                command.append("--insn-gzip")
                result["insn_trace"] = dict(path=str(insn / "code.log.gz"), limit=limit, compression="gzip")
            else:
                result["insn_trace"] = dict(path=str(insn / "code.log"), limit=limit)
        for output in outputs:
            output.mkdir(mode=0o700)
        for directory in config.get("state_dirs", []):
            (state / directory).mkdir(parents=True, exist_ok=True)
        prefix = isolated_command(state)
        if os.geteuid() == 0:
            owner = state.stat()
            for output in outputs:
                os.chown(output, owner.st_uid, owner.st_gid)
        # Keep the worker and its descendants in one disposable PID namespace.
        prefix[1:1] = ["--pid", "--fork", "--kill-child=KILL"]
        if config.get("jni_trace"):
            prefix.append("DUCKEMU_JNI_TRACE=1")
        command += ["--filesystem-write-root", str(state), "--init-monitor", str(monitor)]
        with (folder / "stdout.log").open("xb") as out, (folder / "stderr.log").open("xb") as err:
            with subprocess.Popen(prefix + command, cwd=folder, start_new_session=True, stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=err) as child:
                try:
                    result["worker_exit"] = child.wait(timeout=config.get("timeout", 120) + 10)
                except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    result["worker_exit"] = child.wait()
                    raise RuntimeError("Worker interrupted" if isinstance(error, KeyboardInterrupt)
                                       else "Worker exceeded outer time limit") from None
        summarize(folder, result)
        result["ok"] = True
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        result["error"] = str(error)[:512]
        raise
    finally:
        result["elapsed_ms"] = round((time.monotonic() - start) * 1000)
        save(folder / "result.json", result)
        report.update(result)
