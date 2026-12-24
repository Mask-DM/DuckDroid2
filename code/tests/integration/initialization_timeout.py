# SPDX-License-Identifier: GPL-2.0-only
"""Check preparation deadlines, host admission and idle expiry on real worker and MCP processes."""

import argparse
from contextlib import contextmanager
import errno
import gzip
import heapq
import itertools
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from xml.etree import ElementTree


def invoke_init(worker, libc, library, budget, *options, preexec_fn=None):
    command = [worker, "--init-so", "--app", "org.duckdroid.deadline",
               "--rom-libc", libc, "--library", library, "--strict-jni",
               "--init-timeout-us", str(budget), *options]
    return subprocess.run(command, capture_output=True, text=True, timeout=5, preexec_fn=preexec_fn)


def run_worker(worker, libc, library, budget, *options, expected=1, invalid_option=None):
    result = invoke_init(worker, libc, library, budget, *options)
    assert result.returncode == expected, result
    assert ("initialized " in result.stdout) == (expected == 0), result
    if expected == 2:
        assert invalid_option and invalid_option in result.stderr, result
        return
    matches = re.findall(r"init-so: phase=(\S+) error=(.+) status=(\w+) elapsed_us=(\d+) "
                         r"remaining_us=(\d+) cleanup_us=(\d+)", result.stderr)
    assert len(matches) == 1, result
    assert re.search(r"phase=cleanup after=\S+ elapsed_us=\d+ remaining_us=\d+", result.stderr), result
    phase, error, status, elapsed, remaining, cleanup = matches[0]
    assert (error == "none") == (expected == 0), result
    assert int(cleanup) < 2000000, result
    if status == "timeout":
        assert int(remaining) == 0 and int(elapsed) >= budget, result
        if phase == "art-handshake":
            caller = "target.JNI_OnLoad" if "--art-on-demand" in options else "art"
            assert f"art-worker: first_request caller={caller}\n" in result.stderr, result
            # The child in check_worker ignores SIGTERM and must be reaped.
            assert "art-worker: shutdown=sigkill exit_code=-1 signal=9 wait_us=" in result.stderr, result
    else:
        assert int(remaining) > 0 and int(elapsed) < budget, result
    if "--init-monitor" in options:
        check_init_events(Path(options[options.index("--init-monitor") + 1]), result.stderr, phase, status)
    print("worker", phase, status, elapsed, remaining, cleanup)
    return phase, status, result.stdout


def check_init_events(directory, stderr, phase, status):
    names = re.findall(r"^init-so: monitor=(art-[a-zA-Z0-9]{6}\.tsv)$", stderr, re.MULTILINE)
    assert len(names) == 1, stderr
    trace = directory / names[0]
    assert trace.stat().st_mode & 0o777 == 0o600
    header, *lines = trace.read_text().splitlines()
    assert header == "source\tseq\tmono_us\timage\tpid\ttid\tcategory\toperation\tstatus\tvalue\trelated"
    rows = [line.split("\t") for line in lines]
    for seq, row in enumerate(rows, 1):
        assert len(row) == 11 and row[:2] == ["init", str(seq)], row
    assert rows and rows[-1][6:9] == ["init", "finish", status], rows[-1:]
    stages = [r[7] for r in rows[:-1] if r[6] == "init" and r[8] == "enter"]
    required = ["runtime", "libc", "target", "target.dependencies"]
    if status == "ok":
        required += ["target.constructor", "target.JNI_OnLoad", "validate"]
    assert [s for s in stages if s in required] == required and stages[-1] == phase, stages


def check_init_monitor(worker, libc, library):
    with tempfile.TemporaryDirectory(prefix="初始化 监测 ") as directory:
        root = Path(directory)
        logs = root / "logs"
        logs.mkdir()
        option = "--init-monitor"
        args = worker, libc, library, 3000000
        for flags in ([option], [option, logs] * 2):
            run_worker(*args, *flags, expected=2, invalid_option=option)
        result = subprocess.run([worker, "--exec", "/unused", "--filesystem-root", root, option, logs],
                                capture_output=True, text=True, timeout=5)
        assert result.returncode == 2 and option in result.stderr, result
        guest = root / "guest"
        guest.mkdir()
        alias = root / "alias"
        alias.symlink_to(guest, target_is_directory=True)
        for flags in ([option, root / "missing"], ["--filesystem-root", root, option, logs],
                      ["--filesystem-write-root", guest, option, alias]):
            result = invoke_init(*args, *flags)
            assert result.returncode == 1 and "init-so: monitor=" not in result.stderr, result
        assert set(root.iterdir()) == {logs, guest, alias}
        assert not list(logs.iterdir()) and not list(guest.iterdir())

        phase, status, output = run_worker(*args, option, logs, expected=0)
        assert (phase, status) == ("validate", "ok") and "jni_on_load=0x00010006" in output, output
        first, = logs.iterdir()
        saved = first.read_bytes()
        phase, status, _ = run_worker(worker, libc, library + ".missing", 3000000, option, logs)
        assert (phase, status) == ("target.dependencies", "failed")
        phase, status, _ = run_worker(worker, libc, library, 250000, option, logs)
        assert (phase, status) == ("target.constructor", "timeout")
        assert len(list(logs.iterdir())) == 3 and first.read_bytes() == saved


def check_instruction_output(worker, libc, library):
    with tempfile.TemporaryDirectory(prefix="初始化 指令 ") as directory:
        root = Path(directory)
        args = worker, libc, library, 3000000
        option = "--insn-trace"
        for flags in ([option], [option, root] * 2, ["--insn-limit", "1"], ["--insn-gzip"],
                      [option, root, "--insn-gzip", "--insn-gzip"],
                      [option, root, "--insn-limit", "-1"], [option, root, "--insn-limit", str(2**64)],
                      [option, root, "--insn-offset", "0"], [option, root, "--insn-size", "12"],
                      [option, root, "--insn-limit", "1", "--insn-limit", "2"],
                      [option, root, "--insn-offset", "2", "--insn-size", "4"],
                      [option, root, "--insn-offset", str(2**64-4), "--insn-size", "4"]):
            run_worker(*args, *flags, expected=2, invalid_option="--insn-")
        out = root / "out"
        out.mkdir()
        for flags in ([option, root], [option, out, "--filesystem-root", root]):
            result = invoke_init(*args, *flags)
            assert result.returncode == 1 and "--insn-trace" in result.stderr, result
        assert not list(out.iterdir())
        if "DUCKEMU_ENABLE_TRACE:BOOL=OFF" in (Path(worker).parent / "CMakeCache.txt").read_text():
            result = invoke_init(*args, option, out)
            assert result.returncode == 1 and "DUCKEMU_ENABLE_TRACE=ON" in result.stderr, result
            return

        # Each of the three fixture constructors makes one nanosleep syscall.
        # Confirm these are visible before JNI_OnLoad and remain distinct from the SVC log.
        svc = root / "calls.ktr"
        _, _, output = run_worker(*args, option, out, "--trace", svc, expected=0)
        assert "jni_on_load=0x00010006" in output and svc.stat().st_size
        code = (out / "code.log").read_bytes()
        notes = [json.loads(line.split(b"\t")[6]) for line in code.splitlines()]
        assert len(notes) > 10000
        assert sum(row.get("syscall") == "nanosleep" for row in notes) == 3
        result = invoke_init(*args, option, out)
        assert result.returncode == 1 and (out / "code.log").read_bytes() == code, result

        # Both zero and the default capture the whole load. An explicit
        # positive budget may exceed the old one-million instruction cap.
        for value in (0, 1000001, 2**64-1):
            other = root / str(value)
            other.mkdir()
            run_worker(*args, option, other, "--insn-limit", str(value), expected=0)
            assert (other / "code.log").read_bytes() == code

        bounded = root / "bounded"
        bounded.mkdir()
        run_worker(*args, option, bounded, "--insn-limit", "10000", expected=0)
        assert (bounded / "code.log").read_bytes() == b"".join(code.splitlines(keepends=True)[:10000])

        compressed = root / "compressed"
        compressed.mkdir()
        run_worker(*args, option, compressed, "--insn-gzip", expected=0)
        for name in ('code.log', 'bl.log', 'rw.log', 'threads.tsv'):
            with gzip.open(compressed / (name + '.gz'), 'rb') as stream:
                assert stream.read() == (out / name).read_bytes(), name

        # Trigger a real final flush failure without filling the host disk.
        def restrict_output():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (16, 16))

        limited = root / "limited"
        limited.mkdir()
        result = invoke_init(*args, option, limited, preexec_fn=restrict_output)
        assert result.returncode == 1 and "instruction trace output incomplete" in result.stderr, result
        assert "initialized " not in result.stdout and (limited / "code.log").stat().st_size <= 16
        limited_gz = root / "limited_gz"
        limited_gz.mkdir()
        result = invoke_init(*args, option, limited_gz, "--insn-gzip", preexec_fn=restrict_output)
        assert result.returncode == 1 and "instruction trace output incomplete" in result.stderr, result


def check_bundled_runtime(worker, libc):
    # A relocated executable must use its own platform or an explicit override.
    command = ["--init-so", "--app", "org.duckdroid.platform", "--library",
               str(Path(libc).parent.parent / "liblog.so")]
    def run(executable, *options):
        return subprocess.run([executable, *command, *options], capture_output=True, text=True, timeout=10)

    ok = run(worker)
    assert ok.returncode == 0 and "initialized " in ok.stdout, ok
    with tempfile.TemporaryDirectory(prefix="平台 路径 ") as directory:
        other = shutil.copy2(worker, directory)
        missing = run(other, "--library-path", str(Path(libc).parent))
        assert missing.returncode == 1 and "missing bundled AOSP 15 libc" in missing.stderr, missing
        explicit = run(other, "--rom-libc", libc, "--library-path", str(Path(libc).parent))
        assert explicit.returncode == 0 and "initialized " in explicit.stdout, explicit
        bad = run(worker, "--rom-libc", str(Path(directory) / "absent.so"))
        assert bad.returncode == 1 and "libc.dependencies" in bad.stderr, bad


def check_art_properties(worker):
    with tempfile.TemporaryDirectory(prefix="ART 属性 ") as directory:
        root = Path(directory)
        source, target = root / "build.prop", root / "__properties__"

        def export(status, *args):
            result = subprocess.run([worker, "--export-art-properties", *args],
                                    capture_output=True, text=True, timeout=5)
            assert result.returncode == status, result
            if status:
                assert "worker" in result.stderr, result

        for args in ([], [source], ["", target], [source, ""], [source, "--exec"], [source, target, "--init-so"]):
            export(2, *args)
        export(1, source, target)
        for text in ("broken", "ro.bad..name=value", "ro.build.version.sdk=35\nro.build.version.sdk=34"):
            source.write_text(text)
            export(1, source, target)
            assert set(root.iterdir()) == {source}

        source.write_text("ro.test.fixture=host-art-property\n")
        export(0, source, target)
        areas = {path.name: path.read_bytes() for path in target.iterdir()}
        context = "u:object_r:default_prop:s0"
        assert set(areas) == {"property_info", "properties_serial", context}
        assert all((target / name).stat().st_mode & 0o777 == 0o444 for name in areas)
        assert context.encode() in areas["property_info"] and areas["properties_serial"]
        assert b"ro.build.version.sdk\0" in areas[context] and b"host-art-property\0" in areas[context]

        source.write_text("ro.build.version.sdk=34\nro.build.version.sdk=35\n")
        export(1, source, target)
        assert (target / context).read_bytes() == areas[context]
        empty = root / "existing"
        empty.mkdir()
        export(1, source, empty)
        assert not list(empty.iterdir())
        link = root / "link"
        link.symlink_to("absent")
        export(1, source, link)
        assert link.is_symlink() and set(root.iterdir()) == {source, target, empty, link}
        export(0, source, root / "reordered")


def check_worker(worker, libc, library, java_library):
    for bad in (0, -1, 2**64, "1x"):
        run_worker(worker, libc, library, bad, expected=2, invalid_option="--init-timeout-us")
    # strtoull accepted the negative forms as 16 and 32 via unsigned wrap.
    for bad in ("", "0", "48", "16x", "+16", " 32", str(16 - 2**64), str(32 - 2**64), str(2**64)):
        run_worker(worker, libc, library, 3000000, "--store-commit-block", bad,
                   expected=2, invalid_option="--store-commit-block needs")
    usage = subprocess.run([worker, "--init-so"], capture_output=True, text=True, timeout=5)
    assert usage.returncode == 2 and "--exclusive-monitor a510|a710" in usage.stderr, usage
    run_worker(worker, libc, library, 3000000, "--exclusive-monitor", expected=2,
               invalid_option="--exclusive-monitor needs a value")
    for bad in ("", "A510", "a510 ", " a710", "a710x", "16", "32", "a720"):
        run_worker(worker, libc, library, 3000000, "--exclusive-monitor", bad,
                   expected=2, invalid_option="--exclusive-monitor needs a510 or a710")
    phase, status, _ = run_worker(worker, libc, library + ".missing", 3000000)
    assert (phase, status) == ("target.dependencies", "failed")
    for options in ([], ["--art-worker", library + ".unused", "--art-on-demand"]):
        phase, status, _ = run_worker(worker, libc, library, 250000, *options)
        assert (phase, status) == ("target.constructor", "timeout")
        budget = 3000000 if options else 2**64 - 1
        # Select the monitor independently of the store commit block size.
        _, status, output = run_worker(worker, libc, library, budget, *options,
                                       "--store-commit-block", "32" if options else "16",
                                       "--exclusive-monitor", "a510" if options else "a710", expected=0)
        assert status == "ok" and "jni_on_load=0x00010006" in output, output
        if options:
            assert "art_state=deferred art_starts=0 art_requests=0" in output, output

    check_init_monitor(worker, libc, library)
    check_instruction_output(worker, libc, library)

    # A silent child that ignores SIGTERM exercises both handshake paths
    # and forces the worker to reap it before returning its timeout.
    child = ("import os, pathlib, signal, sys, time\n"
             "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
             "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
             "time.sleep(10)")
    for deferred in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            pid = Path(directory) / "pid"
            args = ["--art-worker", sys.executable]
            for arg in ("-c", child, str(pid)):
                args.extend(["--art-worker-arg", arg])
            if deferred:
                args.append("--art-on-demand")
            phase, status, _ = run_worker(worker, libc, java_library, 400000, *args)
            assert (phase, status) == ("art-handshake", "timeout")
            try:
                os.kill(int(pid.read_text()), 0)
            except ProcessLookupError:
                continue
            raise AssertionError("unreaped ART child")


def mcp_request(process, request_id, method, **params):
    request = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    process.stdin.write(json.dumps(request) + "\n")
    process.stdin.flush()
    response = json.loads(process.stdout.readline())
    assert response["id"] == request_id and "result" in response, response
    return response["result"]


@contextmanager
def mcp_session(command, *, stderr=None):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=stderr, text=True) as process:
        def call(name, **arguments):
            result = mcp_request(process, next(ids), "tools/call", name=name, arguments=arguments)
            return result["structuredContent"]

        ids = itertools.count(1)
        try:
            yield process, call
        finally:
            process.stdin.close()
            try:
                assert process.wait(timeout=12) == 0
            except subprocess.TimeoutExpired:
                process.kill()
                raise


def check_mcp(server):
    with mcp_session([server]) as (process, call):
        prepare = {"case": "demo_vm", "world": "budget"}
        bad = call("dd_case_prepare", **prepare, init_timeout_us="0")
        assert bad["error"]["code"] == "BAD_ARGUMENT", bad
        failure = call("dd_case_prepare", **prepare, init_timeout_us="1")["error"]
        assert failure["code"] == "INIT_TIMEOUT", failure
        timing = failure["detail"]["initialization"]
        assert timing["status"] == "timeout" and timing["remaining_us"] == 0, timing
        assert timing["timeout_us"] == 1, timing
        assert timing["phase"] and timing["elapsed_us"] >= 1 and timing["cleanup_us"] >= 0, timing
        print("MCP", failure)
        assert call("dd_case_list")["live"] == []
        ready = call("dd_case_prepare", **prepare, init_timeout_us="0x40000")
        timing = ready["initialization"]
        assert timing["status"] == "ok" and timing["remaining_us"] > 0, timing
        assert timing["timeout_us"] == 0x40000, timing
        assert timing["phase"] == "register" and timing["cleanup_us"] == 0, timing
        print("MCP", timing)
        # The same world must remain callable after the preparation deadline.
        time.sleep(0.3)
        run = call("dd_case_run", world="budget")
        assert run["clean"] and run["return_value"] == "0x1", run
        overview = call("dd_case_overview", world="budget", include_memory=True)
        assert overview["memory"]["engine_count"] == 1 and "host_memory" not in overview, overview
        overview = call("dd_case_overview", world="budget", include_host_memory=True)
        assert "memory" not in overview and "java" not in overview, overview
        host = overview["host_memory"]
        assert host["art_worker"] is None and host["mcp"]["pid"] == process.pid, host
        assert host["mcp"]["rss_bytes"] > 0 and host["mcp"]["peak_rss_bytes"] > 0, host
        if host["mcp"]["pss_bytes"] is None:
            assert "smaps_rollup" in host["mcp"]["unavailable"], host
        else:
            assert host["mcp"]["pss_bytes"] > 0, host
        # No descriptors for procfs. The existing stdio connection remains usable.
        limits = resource.prlimit(process.pid, resource.RLIMIT_NOFILE)
        resource.prlimit(process.pid, resource.RLIMIT_NOFILE, (0, limits[1]))
        try:
            missing = call("dd_case_overview", world="budget", include_host_memory=True)["host_memory"]["mcp"]
        finally:
            resource.prlimit(process.pid, resource.RLIMIT_NOFILE, limits)
        assert missing["unavailable"] == ["status", "smaps_rollup"], missing
        assert all(missing[k] is None for k in ("rss_bytes", "peak_rss_bytes", "pss_bytes")), missing
        assert call("dd_case_destroy", world="budget")["live"] == []
        assert call("dd_case_list")["live"] == []


def check_service_limits(command):
    server = command[0]
    budget = "--max-host-rss-bytes"
    reserve = "--art-reserve-bytes"
    idle = "--idle-timeout-ms"
    for flags in ([budget, "0"], [budget, "-1"], [budget, str(1 << 64)],
                  [budget, "8", budget, "9"], [idle, "2147483648"], [idle, "0"],
                  [idle, "1s"], [reserve, "4"], [budget, "3", reserve, "4"]):
        result = subprocess.run([server, *flags], input="", capture_output=True, text=True, timeout=3)
        assert result.returncode == 2 and "usage:" in result.stderr, result

    with mcp_session([server, budget, "1"]) as (process, call):
        failure = call("dd_case_prepare", case="demo_vm")["error"]
        assert failure["code"] == "HOST_MEMORY_LIMIT", failure
        assert failure["detail"]["phase"] == "before_prepare"
        assert failure["detail"]["host_memory"]["total_rss_bytes"] > 1
        assert call("dd_case_list")["live"] == []
        assert call("dd_case_run")["error"]["code"] == "NO_INSTANCE"

    # Calibrate against a fresh service on this build rather than assuming
    # an absolute cost for the loader, sanitizer or native allocator.
    with mcp_session([server]) as (_, call):
        initial = call("dd_case_list", include_host_memory=True)["host_memory"]["total_rss_bytes"]
        assert call("dd_case_prepare", case="demo_vm")["world"] == "emu"
        loaded = call("dd_case_list", include_host_memory=True)["host_memory"]["total_rss_bytes"]
        assert loaded > initial
        call("dd_case_destroy")
    with mcp_session([server, budget, str((loaded + initial) // 2)]) as (_, call):
        failure = call("dd_case_prepare", case="demo_vm")["error"]
        assert failure["code"] == "HOST_MEMORY_LIMIT", failure
        assert failure["detail"]["phase"] == "after_prepare" and failure["detail"]["rolled_back"]
        assert call("dd_case_list")["live"] == []
        assert call("dd_case_overview")["error"]["code"] == "NO_INSTANCE"

    # The first world fits. Set a reserve equal to the entire budget so a
    # deferred ART start cannot fit, even on a very small host process.
    high = str(1 << 36)
    with mcp_session([server, budget, high, reserve, high, *command[1:]]) as (process, call):
        assert call("dd_case_prepare", case="installed_art")["art_state"] == "deferred"
        assert call("dd_case_prepare", case="demo_vm", world="second")["world"] == "second"
        assert call("dd_application_context", world="second")["error"]["code"] == "NOT_EXPOSED"
        assert call("dd_case_run", world="second")["return_value"] == "0x1"
        host = call("dd_case_list", include_host_memory=True)["host_memory"]
        assert host["process_count"] == 1 and host["art_workers"] == [], host
        assert host["total_rss_bytes"] == host["mcp"]["rss_bytes"] > 0, host
        assert host["total_pss_bytes"] == host["mcp"]["pss_bytes"]
        assert host["limits"]["art_reserve_bytes"] == int(high)
        failure = call("dd_case_run")["error"]
        assert failure["code"] == "HOST_MEMORY_LIMIT" and failure["detail"]["phase"] == "before_run", failure
        overview = call("dd_case_overview", include_java=True)
        assert overview["java"]["art_starts"] == 0 and overview["java"]["art_requests"] == 0
        descriptors = resource.prlimit(process.pid, resource.RLIMIT_NOFILE)
        resource.prlimit(process.pid, resource.RLIMIT_NOFILE, (0, descriptors[1]))
        try:
            missing = call("dd_case_list", include_host_memory=True)["host_memory"]
            denied = call("dd_case_prepare", case="demo_vm", world="third")["error"]
        finally:
            resource.prlimit(process.pid, resource.RLIMIT_NOFILE, descriptors)
        assert missing["total_rss_bytes"] is None and missing["total_pss_bytes"] is None
        assert denied["code"] == "HOST_MEMORY_UNAVAILABLE" and denied["detail"]["phase"] == "before_prepare"
        assert call("dd_case_destroy", world="second")["live"] == ["emu"]
        assert call("dd_case_destroy")["live"] == []

    with mcp_session([server, idle, "650"]) as (process, call):
        assert call("dd_case_prepare", case="demo_vm", world="old")["world"] == "old"
        assert call("dd_case_prepare", case="demo_vm")["world"] == "emu"
        time.sleep(0.4)
        assert call("dd_case_overview")["world"] == "emu"
        # Listing worlds is passive. Only the explicit overview above renews emu.
        assert len(call("dd_case_list")["live"]) == 2
        time.sleep(0.4)
        assert call("dd_case_list")["live"] == ["emu"]
        assert call("dd_case_overview", world="old")["error"]["code"] == "NO_INSTANCE"
        assert call("dd_case_prepare", case="demo_vm", world="old")["world"] == "old"
        assert call("dd_case_destroy", world="old")["live"] == ["emu"]
        assert call("dd_case_destroy")["live"] == []

    # No complete request arrives while the deadline passes. A partial line
    # must neither pin the instance nor be lost when the timer fires.
    with tempfile.TemporaryFile() as events, mcp_session([server, idle, "250"], stderr=events) as (process, call):
        assert call("dd_case_prepare", case="demo_vm")["world"] == "emu"
        process.stdin.write('{"jsonrpc":"2.0","id":99,')
        process.stdin.flush()
        deadline = time.monotonic() + 3
        while b'idle timeout, released world="emu"' not in os.pread(events.fileno(), 4096, 0):
            assert time.monotonic() < deadline, "no idle release during partial input"
            time.sleep(0.02)
        process.stdin.write('"method":"ping"}\n')
        process.stdin.flush()
        reply = json.loads(process.stdout.readline())
        assert reply["id"] == 99 and "result" in reply, reply
        assert call("dd_case_list")["live"] == []


def process_resources(pid):
    """Sample an idle protocol boundary. Only a complete child list proves absence."""
    root = Path("/proc") / str(pid)
    sample = dict(pid=pid, rss_bytes=None, pss_bytes=None, maps=None,
                  threads=None, fds=None, children=None, unavailable={})
    for item in ("smaps_rollup", "maps", "fd", "task"):
        try:
            path = root / item
            if item == "smaps_rollup":
                for line in path.read_text().splitlines():
                    if line.startswith(("Rss:", "Pss:")):
                        key, value, unit = line.split()
                        assert unit == "kB", line
                        sample[key[:-1].lower() + "_bytes"] = int(value) * 1024
            elif item == "maps":
                with path.open("rb") as lines:
                    sample["maps"] = sum(1 for _ in lines)
            elif item == "fd":
                sample["fds"] = len(list(path.iterdir()))
            else:
                tasks = list(path.iterdir())
                sample["threads"] = len(tasks)
                sample["children"] = sorted({int(child) for task in tasks
                                             for child in (task / "children").read_text().split()})
        except OSError as error:
            sample["unavailable"][item] = str(error)
    return sample


def resource_snapshot(response):
    host = response["host_memory"]
    # The selected worker also appears in art_workers. Do not add it twice.
    service = process_resources(host["mcp"]["pid"])
    pids = {worker["pid"] for worker in host["art_workers"]}
    if service["children"] is not None:
        assert set(service["children"]) == pids, (service, host)
    assert host["process_count"] == len(pids) + 1, host
    workers = [process_resources(pid) for pid in sorted(pids)]
    return {"mcp": service, "art_workers": workers,
            "host_memory": host, "memory": response.get("memory"),
            "java": response.get("java")}


def check_installation_tools(process, deployed):
    tools = mcp_request(process, "installation-tools", "tools/list")["tools"]
    schemas = {t["name"]: t["inputSchema"] for t in tools}
    assert ("dd_installation_list" in schemas) == deployed
    assert ("dd_java_history" in schemas) == deployed
    if deployed:
        assert set(schemas["dd_java_history"]["properties"]) == {"world", "stream", "offset", "before", "count"}
    if "dd_application_context" in schemas:
        context = schemas["dd_application_context"]
        for field in ("permission", "provider_authority"):
            assert context["properties"][field]["type"] == "string", context
            assert field not in context["required"]
    prepare = schemas["dd_case_prepare"]
    fields = prepare["properties"]
    assert ("installation_id" in fields) == deployed, fields
    assert ("library_inputs" in fields) == deployed, fields
    assert ("library_monitor" in fields) == deployed, fields
    if deployed:
        assert fields["library_monitor"]["type"] == "boolean" and "library_monitor" not in prepare["required"]
        inputs = fields["library_inputs"]
        assert inputs["type"] == "object" and inputs["required"] == ["class"], inputs
        assert set(inputs["properties"]) == {"class", "context", "path", "directory", "asset_copy"}, inputs
    for name in ("entry", "library_context"):
        assert (name in fields) == deployed, fields
        if deployed:
            assert fields[name]["type"] == "string" and name not in prepare["required"], prepare


def installation_index(call):
    installed, invalid = {}, set()
    page = call("dd_installation_list")
    cursor = ""
    while True:
        for entry in page["installations"]:
            key = entry["id"]
            assert re.fullmatch("[0-9a-f]{64}", key) and key not in installed, entry
            assert not {"host_apk", "filesystem_roots", "filesystem_write_root"} & entry.keys()
            installed[key] = entry
        for entry in page["invalid"]:
            assert entry["error"] and entry["id"] not in invalid, entry
            invalid.add(entry["id"])
        if page["next_after"] is None:
            assert invalid.isdisjoint(installed)
            return installed, invalid
        assert page["next_after"] > cursor, page
        cursor = page["next_after"]
        page = call("dd_installation_list", after_id=cursor)


def check_live_installation(context, install):
    assert context["same_context"] and context["package_name"] == install["package"], context
    assert type(context["uid"]) is int and context["uid"] >= 0, context
    if "uid" in install:
        assert context["uid"] == install["uid"], (context, install["uid"])
    assert type(context["is_device_protected_storage"]) is bool, context
    assert context["credential_protected_data_dir"] == install["data_dir"], context
    selected = "device_protected_data_dir" if context["is_device_protected_storage"] else "data_dir"
    assert context["data_dir"] == install[selected], context
    for field in ("source_dir", "public_source_dir", "device_protected_data_dir", "native_library_dir"):
        assert context[field] == install[field], (field, context, install[field])


def check_deployed_monitor(command, ready, pending, brief, *, native=False):
    monitor = ready["monitor"]
    assert pending["monitor"] == brief["monitor"] == monitor
    assert monitor["state"] == "deferred" and monitor["scope"] == "framework_events", monitor
    assert re.fullmatch(r"art-[a-zA-Z0-9]{6}\.tsv", monitor["file"]), monitor
    if "--art-monitor" in command:
        directory = Path(command[command.index("--art-monitor") + 1])
        assert "directory" not in monitor, monitor
    else:
        assert monitor["directory"] == "analysis", monitor
        directory = Path(command[2]) / monitor["directory"]
    trace = directory / monitor["file"]
    assert trace.stat().st_mode & 0o777 == 0o600
    with trace.open() as rows:
        assert rows.readline().startswith("source\tseq\tmono_us\t")
        assert rows.readline().split("\t")[6:9] == ["session", "prepare", "deferred"]
        if native:
            assert monitor["mcp_images"] == 1 and monitor["mcp_syscalls"] == 0, monitor
            rest = [row.split("\t") for row in rows]
            assert len(rest) + 1 == monitor["mcp_rows"] and all(r[0] == "mcp" for r in rest)
            assert any(r[6:9] == ["process", "image", "created"] for r in rest)
        else:
            assert "mcp_images" not in monitor and "mcp_syscalls" not in monitor
            assert rows.readline() == ""
    return trace


def check_library_monitor(trace, started, snapshots):
    # Child processes may publish more rows between two successful overviews.
    images = syscalls = index = 0
    worker = False
    with trace.open() as rows:
        next(rows)
        for row in rows:
            fields = row.split("\t")
            if fields[0] == "worker":
                worker = True
                continue
            assert fields[0] == "mcp", fields
            images += fields[6:9] == ["process", "image", "created"]
            syscalls += fields[6] == "svc" and fields[7] not in ("host", "trap")
            while index < len(snapshots) and int(fields[1]) == snapshots[index]["mcp_rows"]:
                monitor = snapshots[index]
                assert (monitor["mcp_images"], monitor["mcp_syscalls"]) == (images, syscalls), monitor
                index += 1
            if index == len(snapshots) and worker and started:
                break
    assert worker == bool(started) and index == len(snapshots), (worker, index, snapshots)


def check_library_progress(run, context):
    assert run["library_context"] == context and run["application_ready"] is False, run
    if "library_inputs_bound" in run:
        assert context == "bind" and type(run["library_inputs_bound"]) is bool, run
        assert run["library_inputs_bound"] == (run.get("step") not in ("library_inputs", "libc")), run
    counts = run["target_constructors"]
    assert type(counts["completed"]) is type(counts["planned"]) is int, counts
    assert 0 <= counts["completed"] <= counts["planned"], counts
    state, result = run["jni_on_load"], run["jni_on_load_result"]
    assert state in ("not_reached", "not_found", "requested", "returned"), run
    if state == "returned":
        assert type(result) is int and -(1 << 31) <= result < (1 << 31), run
    else:
        assert result is None, run
    if state != "not_reached":
        assert counts["completed"] == counts["planned"], counts
    if run["native_load_succeeded"] is True:
        assert state in ("not_found", "returned"), run
        assert run["jni_on_load_version"] == result and result in (None, 0x10002, 0x10004, 0x10006), run
    else:
        assert run["native_load_succeeded"] is False and run["library_initialized"] is False, run
        assert "jni_on_load_version" not in run, run


def check_library(command, *, cycles, apk, installation_id, library, library_context=None):
    """Run the selected SO first, then reopen the same installation by ID."""
    world = "library"
    prepare = {"case": "installed_art", "world": world, "library": library}
    expected_context = "none" if library_context is None else library_context
    query = {"world": world, "include_java": True, "include_host_memory": True,
             "include_fault": True, "include_acceptance": True}
    acceptance = dict(scope="library", library_initialization="not_run", context_identity="not_run")
    application_fields = {"installed_context", "same_context", "first_context_us", "repeat_context_us",
                          "application_progress", "application_checkpoints", "startup_us", "startup_elapsed_us",
                          "java_stack", "art_method_trace", "package_signing"}
    with mcp_session(command) as (process, call):
        check_installation_tools(process, True)
        existing, invalid = installation_index(call)
        source = {"apk": apk} if apk else {"installation_id": installation_id}
        for unsupported in (None, True, 1, "", "Library", "library ", "unknown"):
            refused = call("dd_case_prepare", **prepare, **source, entry=unsupported)
            assert refused["error"]["code"] == "BAD_ARGUMENT", refused
        for unsupported in (None, True, 1, "", "Bind", "bind ", "unknown"):
            refused = call("dd_case_prepare", **prepare, **source, library_context=unsupported)
            assert refused["error"]["code"] == "BAD_ARGUMENT", refused
        for unsupported in (None, 0, 1, "true", [], {}):
            refused = call("dd_case_prepare", **prepare, **source, library_monitor=unsupported)
            assert refused["error"]["code"] == "BAD_ARGUMENT", refused
        names = {"class": "example.Inputs", "context": "base"}
        for inputs in (None, "base", {}, {"class": "example.Inputs"}, dict(names, context=1),
                       dict(names, path="base"), dict(names, unknown="foo"), dict(names, asset_copy="dir/libx.so")):
            refused = call("dd_case_prepare", **prepare, **source, library_context="bind", library_inputs=inputs)
            assert refused["error"]["code"] == "BAD_ARGUMENT", refused
        assert call("dd_case_prepare", **prepare, **source, library_inputs=names)["error"]["code"] == "BAD_ARGUMENT"
        for entry in ("attach", "application"):
            refused = call("dd_case_prepare", **prepare, **source, entry=entry, library_monitor=True)
            assert refused["error"]["code"] == "BAD_ARGUMENT", refused
            for context in ("none", "bind"):
                refused = call("dd_case_prepare", case="installed_art", world=world, **source,
                               entry=entry, library_context=context)
                assert refused["error"]["code"] == "BAD_ARGUMENT", refused
        assert call("dd_case_list")["live"] == []
        assert installation_index(call) == (existing, invalid)
        for cycle in range(1, cycles + 1):
            # Exercise defaults on first use and explicit values on reopen.
            if library_context is not None or cycle > 1:
                prepare["library_context"] = expected_context
            if cycle > 1:
                prepare["library_monitor"] = True
            ready = call("dd_case_prepare", **prepare, **source, history_memory_bytes="0")
            assert ready["entry"] == "library" and ready["art_state"] == "deferred", ready
            assert ready["library_context"] == expected_context, ready
            assert ready["art_startup_timing"] is False, ready
            receipt = ready["installation"]
            assert receipt["target"]["name"] == Path(library).name, receipt
            if "/" in library:
                assert receipt["target"]["apk_member"] == library, receipt
            if "installation_id" in source:
                assert receipt["id"] == source["installation_id"] and receipt["reused"], receipt
            pending = call("dd_case_overview", **query)
            trace = check_deployed_monitor(command, ready, pending, call("dd_case_overview", world=world),
                                           native=cycle > 1)
            assert pending["entry"] == "library" and "library_result" not in pending, pending
            assert pending["library_context"] == expected_context, pending
            assert pending["acceptance"] == acceptance, pending
            assert pending["java"]["art_starts"] == pending["java"]["art_requests"] == 0, pending
            assert pending["host_memory"]["art_worker"] is None and process_resources(process.pid)["children"] == []
            assert not application_fields.intersection(pending), pending
            run = call("dd_case_run", world=world, include_acceptance=True)
            detail = run.get("error", {}).get("detail", run)
            if detail.get("entry") == "library":
                check_library_progress(detail, expected_context)
            assert "error" not in run and run["entry"] == "library", run
            assert run["library"] == receipt["target"]["name"], run
            assert run["library_initialized"] is True and run["native_load_succeeded"] is True, run
            assert all(type(run[k]) is int and run[k] >= 0
                       for k in ("jni_registered", "jni_diagnostics", "art_starts", "art_requests")), run
            assert run["jni_requests"]["total"] == run["jni_diagnostics"] == 0, run
            demand = run["java_demand"]
            history = run["java_history"]
            check_call_pairing(history)
            # Compare committed exchanges to the independent ART request counters.
            if not history["calls"]["dropped"] and not history["invalid_packets"]:
                jni = history["calls"]["pairing"]["jni"]
                assert jni["entered"] == demand["total"] and jni["thrown"] == demand["thrown"], jni
                assert jni["returned"] == demand["ok"] + demand["missing"], jni
                assert jni["errors"] == sum(demand[k] for k in (
                    "unsupported", "errors", "transport_failures", "invalid_replies")), jni
                assert not jni["pairing_incomplete"] and not jni["unmatched_count"], jni
            ops = demand["operations"]
            outcomes = ("ok", "missing", "unsupported", "thrown", "errors", "transport_failures", "invalid_replies")
            assert all(type(n) is int and n > 0 for n in ops.values()), demand
            assert all(type(demand[k]) is int and demand[k] >= 0 for k in ("total", *outcomes)), demand
            assert demand["total"] == sum(ops.values()) == sum(demand[k] for k in outcomes), demand
            assert len(demand["issues"]) + demand["omitted_issues"] == demand["total"] - demand["ok"], demand
            assert len(demand["issues"]) <= 8 and len(demand["data_requests"]) <= 16, demand
            assert len(demand["data_requests"]) + demand["omitted_data_requests"] <= demand["ok"], demand
            for item in demand["issues"] + demand["data_requests"]:
                if "returned_null" in item:
                    assert item["returned_null"] is True and item["outcome"] == "ok", item
                assert set(item) - {"returned_null"} == {
                    "class", "operation", "member", "signature", "outcome", "sequence"}, item
                assert 1 <= item["sequence"] <= demand["total"] and item["operation"] in ops, item
            assert run["art_starts"] == int(demand["total"] > 0), run
            # Each actual ART start adds one handshake outside the per-operation counts.
            assert run["art_requests"] == demand["total"] + run["art_starts"], run
            if run["art_starts"]:
                assert run["art_state"] == "open" and demand["first_operation"] in ops, run
            else:
                assert run["art_state"] == "deferred" and demand["first_operation"] is demand["first_class"] is None, run
            active = call("dd_case_overview", **query)
            assert not application_fields.intersection(run) and not application_fields.intersection(active), active
            assert active["acceptance"] == run["acceptance"] == dict(acceptance, library_initialization="passed"), run
            state = "active" if run["art_starts"] else "deferred"
            assert run["monitor"]["state"] == active["monitor"]["state"] == state, active
            brief = call("dd_case_overview", world=world)["monitor"]
            assert active["monitor"]["file"] == trace.name
            if cycle > 1:
                snapshots = [run["monitor"], active["monitor"], brief]
                assert all(item["file"] == trace.name and item["state"] == state and
                           item["scope"] == "framework_events" for item in snapshots), snapshots
            else:
                snapshots = []
                assert brief == active["monitor"], brief
            assert active["library_context"] == expected_context, active
            retained = active["library_result"]
            check_library_progress(retained, expected_context)
            assert not application_fields.intersection(retained), retained
            assert all(run[k] == v for k, v in retained.items()) and retained["java_demand"] == demand, active
            java = active["java"]
            assert "application" not in java and java["registered_natives"] == run["jni_registered"], java
            assert all(java[k] == run[k] for k in ("art_state", "art_starts", "art_requests")), active
            assert len(resource_snapshot(active)["art_workers"]) == run["art_starts"], active
            assert call("dd_application_context", world=world)["error"]["code"] == "NOT_EXPOSED"
            assert call("dd_case_run", world=world)["error"]["code"] == "ALREADY_RUN"
            again = call("dd_case_overview", **query)
            assert all(again[k] == active[k] for k in ("java", "library_result", "acceptance")), again
            assert call("dd_case_destroy", world=world)["live"] == []
            check_library_monitor(trace, run["art_starts"], snapshots)
            assert process_resources(process.pid)["children"] == []
            print(json.dumps({"cycle": cycle, "installation": receipt, "run": run, "java": java}), flush=True)
            source = {"installation_id": receipt["id"], "entry": "library"}


def check_signing_evidence(observed, overview, tracing):
    assert observed.get("package_signing") == overview.get("package_signing")
    if not tracing:
        assert "package_signing" not in observed
        return
    if "package_signing" not in observed:
        assert "application_progress" not in observed, observed
        return
    signing = observed["package_signing"]
    client = signing["client_check"]
    for kind in ("legacy", "current"):
        assert client[kind + "_count"] > 0
        assert re.fullmatch("[0-9a-f]{64}", client["first_" + kind + "_sha256"])
    replies = signing["attach_replies"]
    assert len(replies) <= 64 and signing["limit_reached"] is (len(replies) == 64)
    for reply in replies:
        assert reply["flags"] & 0x08000040 and reply["signature_count"] >= 0, reply
        assert reply["method"] in ("getPackageInfo", "getPackageInfoVersioned")
        assert ("legacy_matches_client" in reply) == bool(reply["flags"] & 0x40), reply
        if reply.get("legacy_matches_client"):
            assert reply["signature_count"] == client["legacy_count"]
        for key in ("has_signing_info", "package_manager_frame", "attach_frame", "declared_attach_frame"):
            assert type(reply[key]) is bool, reply


def check_call_pairing(history):
    calls = history["calls"]
    pairs = calls["pairing"]
    rows = 0
    for source in ("service", "dex", "jni"):
        group = pairs[source]
        exits = group["returned"] + group["thrown"] + group["errors"]
        rows += group["entered"] + exits
        assert group["entered"] - exits == group["unmatched_count"] - group["unmatched_exits"], group
        assert len(group["unmatched"]) == min(8, group["unmatched_count"] - group["evicted"]), group
        for item in group["unmatched"]:
            assert 1 <= item["seq"] <= calls["rows"] and item["call_id"] > 0, item
            assert item["seq"] <= item["receive_seq"] <= calls["rows"] + history.get("vm", {}).get("rows", 0)
            assert not {"args", "exception", "result"}.intersection(item), item
        if group["evicted"] or group["unmatched_exits"]:
            assert group["pairing_incomplete"] and pairs["pairing_incomplete"], pairs
    assert rows == calls["rows"], calls
    if "dex" in history:
        dex = history["dex"]
        assert pairs["dex"]["entered"] == dex["entered"] and pairs["dex"]["returned"] == dex["returned"]
        assert pairs["dex"]["thrown"] == dex["unwound"]


def check_fixture_exceptions(call, world, history, fixture):
    def rows(stream):
        offset = "0"
        while offset is not None:
            page = call("dd_java_history", world=world, stream=stream, offset=offset, count="128")
            yield from page["rows"]
            offset = page["next_offset"]

    handler = fixture.replace("/", ".") + ".expectMissing"
    observed = catches = count = 0
    for count, row in enumerate(heapq.merge(rows("calls"), rows("vm"), key=lambda r: r["receive_seq"]), 1):
        assert row["receive_seq"] == count, row
        if row["event"] == "exception_catch":
            catches += 1
            assert "predicted_catch" not in row
            if row["method"] == handler:
                assert row["exception"] == "android.content.pm.PackageManager$NameNotFoundException", row
                assert 0 <= row["dex_pc"] < 2**32 - 1, row
                observed += 1
    assert count == history["calls"]["rows"] + history["vm"]["rows"]
    assert catches == history["vm"]["exception_catch"]
    # Seven negative package lookups are unconditional. Provider probes are optional.
    assert observed >= 7, (observed, history["vm"])


def check_application(command, *, expect_failure, cycles=2, apk=None, library=None, attach_only=False):
    deployed = command[1] == "--android-env"
    mode = "attach" if attach_only else "application"
    scope = "application_attach" if attach_only else "application_context"
    asset = library is not None and library.startswith("assets/")
    timed = deployed or "--art-startup-timing" in command
    tracing = deployed and "--no-art-method-trace" not in command
    loaders = deployed or "--runtime-loaders" in command
    budget = 360_000_000 if deployed else 120_000_000
    if "--init-timeout-us" in command:
        budget = int(command[command.index("--init-timeout-us") + 1])
    stages = ("worker_to_java", "framework_jni", "framework_services", "apk_parse",
              "collect_certificates", "context_setup", "application_attach",
              "attach_session_ready" if attach_only else "application_on_create", "art_handshake", "context_import")
    if not expect_failure and not deployed:
        install = json.loads(Path(command[command.index("--apk-install") + 1]).read_text())
    with mcp_session(command) as (process, call):
        world = "application"
        prepare = {"case": "installed_art", "world": world}
        query = {"world": world, "include_java": True, "include_host_memory": True,
                 "include_memory": True, "include_fault": True, "include_acceptance": True}
        proc = Path("/proc") / str(process.pid)
        check_installation_tools(process, deployed)
        cases = [c for c in call("dd_case_list")["cases"] if c["name"] == "installed_art"]
        assert len(cases) == 1, cases
        case = cases[0]
        if deployed:
            assert set(case["prepare"]) == {"apk", "installation_id", "library", "library_context",
                                            "library_inputs", "library_monitor", "entry"}, case
            prepare["entry"] = mode
            assert case["environment"]["api"] == 35, case
            assert call("dd_installation_list", after_id="../invalid")["error"]["code"] == "BAD_ARGUMENT"
            existing, invalid = installation_index(call)
            # Never try to open an unrelated installation in a populated environment.
            occupied = set(existing) | invalid
            candidates = (f"{n:064x}" for n in range(len(occupied) + 1))
            absent = next(key for key in candidates if key not in occupied)
            for args in ({}, {"library": "libmissing.so"}, {"apk": apk, "installation_id": absent},
                         {"installation_id": "../invalid"}, {"installation_id": "0" * 63},
                         {"installation_id": "g" * 64}, {"apk": apk, "library": ""},
                         {"apk": apk, "library": None}, {"apk": apk, "library": "libbad\0.so"}):
                refused = call("dd_case_prepare", **prepare, **args)
                assert refused["error"]["code"] == "BAD_ARGUMENT", refused
            for args in ({}, {"entry": "library"}):
                refused = call("dd_case_prepare", case="installed_art", world=world, apk=apk, **args)
                assert refused["error"]["code"] == "BAD_ARGUMENT", refused
            missing = call("dd_case_prepare", **prepare, installation_id=absent)["error"]
            assert missing["code"] == "CASE_FAILED" and missing["detail"]["step"] == "stage", missing
            prepare["apk"] = apk
            if library is not None:
                prepare["library"] = library
            refused = call("dd_case_prepare", **dict(prepare, entry="application", library="assets/libmissing.so"))
            assert refused["error"]["code"] == "BAD_ARGUMENT", refused
            for target in ("../libmissing.so", "lib/armeabi-v7a/libmissing.so"):
                refused = call("dd_case_prepare", **dict(prepare, library=target))
                assert refused["error"]["detail"]["step"] == "stage", refused
            expired = call("dd_case_prepare", **prepare, init_timeout_us="1")
            assert expired["error"]["code"] == "INIT_TIMEOUT", expired
            assert installation_index(call) == (existing, invalid)
            assert process_resources(process.pid)["children"] == []
        assert call("dd_case_list")["live"] == []
        descriptors = len(list((proc / "fd").iterdir()))
        records = []
        stored_bytes = None
        previous_attach_count = None
        saved_marker = None
        for cycle in range(1, cycles + 1):
            before = resource_snapshot(call("dd_case_list", include_host_memory=True))
            assert before["mcp"]["children"] == [], before
            ready = call("dd_case_prepare", **prepare, history_memory_bytes="0")
            assert ready.get("art_state") == "deferred", ready
            if deployed:
                assert ready["entry"] == mode, ready
                receipt = ready["installation"]
                assert type(receipt["uid"]) is int and 10000 <= receipt["uid"] <= 19999, receipt
                assert all(item.get("uid") != receipt["uid"] for key, item in existing.items()
                           if key != receipt["id"]), receipt
                assert ready["environment"] == case["environment"], ready
                assert not {"host_apk", "filesystem_roots", "filesystem_write_root", "package_cache_key"} & receipt.keys()
                assert receipt["source_dir"].startswith("/data/app/~~") and receipt["source_dir"].endswith("/base.apk")
                assert receipt["data_dir"] == "/data/user/0/" + receipt["package"]
                assert receipt["device_protected_data_dir"] == "/data/user_de/0/" + receipt["package"]
                if library is None:
                    assert receipt["target"] is None, receipt
                else:
                    assert receipt["target"]["name"] == Path(library).name and "host_path" not in receipt["target"]
                    if asset:
                        assert receipt["target"]["apk_member"] == library, receipt
                        expected = receipt["source_dir"] + "!/" + library
                    elif receipt["extract_native_libs"]:
                        expected = receipt["native_library_dir"] + "/" + Path(library).name
                    else:
                        expected = receipt["source_dir"] + "!/lib/arm64-v8a/" + Path(library).name
                    assert receipt["target"]["guest_path"] == expected
                if cycle == 1:
                    assert receipt["reused"] == (receipt["id"] in existing), receipt
                else:
                    assert receipt == dict(install, reused=True), receipt
                install = receipt
                print(json.dumps({"installation": receipt, "environment": ready["environment"]}), flush=True)
            assert ready["art_first_request_timeout_us"] == budget, ready
            assert ready["initialization"]["timeout_us"] == 120_000_000, ready
            assert ready["fault_report"] == "pending" and ready["art_startup_timing"] is timed, ready
            blocked = call("dd_case_prepare", case="installed_art", world="other")["error"]
            assert blocked["detail"]["step"] == "installation_busy", blocked
            assert call("dd_application_context", world=world)["error"]["code"] == "NOT_RUN"
            pending = call("dd_case_overview", **query)
            assert pending["syscalls"]["scope"] == "mcp_instance_only", pending
            assert pending["fault"] is None and pending["fault_report"] == "pending", pending
            if tracing:
                assert ready["art_method_trace"] is True, ready
                assert pending["art_method_trace"] == {"state": "deferred"}, pending
            else:
                assert "art_method_trace" not in ready and "art_method_trace" not in pending
            brief = call("dd_case_overview", world=world)
            if deployed:
                monitor_trace = check_deployed_monitor(command, ready, pending, brief)
                runtime = call("dd_java_history", world=world, stream="runtime", count="1")
                assert runtime["source"]["file"] == monitor_trace.name
                assert runtime["rows"][0].split("\t")[6:9] == ["session", "prepare", "deferred"]
                assert runtime["next_offset"] is None
                assert brief["java_history"] == ready["java_history"] == pending["java_history"]
                assert brief["java_history"]["calls"]["rows"] == 0
                check_call_pairing(brief["java_history"])
                assert ("methods" in brief["java_history"]) is tracing
                assert ("vm" in brief["java_history"]) is tracing
                vm = call("dd_java_history", world=world, stream="vm")
                if tracing:
                    assert vm["rows"] == [] and vm["source"] == brief["java_history"]["vm"]
                    assert vm["source"]["unmatched"] == [] and not vm["source"]["pairing_incomplete"]
                    assert vm["source"]["unmatched_count"] == vm["source"]["unmatched_exits"] == 0
                else:
                    assert vm["error"]["code"] == "NOT_EXPOSED", vm
                assert call("dd_java_history", world=world)["rows"] == []
                for args in ({"offset": "1"}, {"count": "0"}, {"count": "257"}, {"stream": "unknown"},
                             {"offset": "0", "before": "end"}, {"before": "-1"}, {"before": "0x1"}):
                    assert call("dd_java_history", world=world, **args)["error"]["code"] == "BAD_ARGUMENT"
            assert "input_error" not in pending and "input_error" not in brief
            assert "art_shutdown" not in pending and "fault" not in brief and "acceptance" not in brief
            levels = {f"L{level}": "not_run" for level in range(1, 9)}
            assert pending["acceptance"] == dict(scope=scope, context_identity="not_run", levels=levels)
            assert pending["java"]["art_starts"] == pending["java"]["art_requests"] == 0, pending
            scopes = pending["java"]["class_loaders"]
            assert [row["source"] for row in scopes] == (["boot", "primary"] if loaders else []), scopes
            assert all(row["object_id"] is None for row in scopes), scopes
            assert pending["host_memory"]["art_worker"] is None and process_resources(process.pid)["children"] == []
            assert call("dd_case_run", world=world, max_dispatch="1")["error"]["code"] == "BAD_ARGUMENT"
            run = call("dd_case_run", world=world, include_acceptance=True)
            overview = call("dd_case_overview", **query)
            assert overview["syscalls"]["scope"] == "mcp_instance_only", overview
            if not expect_failure:
                assert "error" not in run, run
            observed = run["error"]["detail"] if expect_failure else run
            startup = {"startup_us", "startup_elapsed_us", "application_progress", "application_checkpoints",
                       "pending_stage", "java_stack", "package_signing"}
            if deployed:
                assert observed["monitor"] == overview["monitor"] == call("dd_case_overview", world=world)["monitor"]
                assert observed["monitor"]["file"] == monitor_trace.name
                history = observed["java_history"]
                assert history == overview["java_history"] and history["invalid_packets"] == 0, history
                check_call_pairing(history)
                page = call("dd_java_history", world=world, count="1")
                assert page["source"] == history["calls"] and page["rows"][0]["seq"] == 1, page
                assert page["rows"][0]["event"] == "call", page
                assert page["rows"][0]["receive_seq"] == 1
                for stream in (("calls", "runtime", "methods", "vm") if tracing else ("calls", "runtime")):
                    tail = call("dd_java_history", world=world, stream=stream, before="end", count="1")
                    assert tail["next_offset"] is None and not tail.get("trailing_bytes"), tail
                    if stream == "runtime":
                        assert len(tail["rows"]) == 1, tail
                        last_line = (tail["rows"][0] + "\n").encode()
                        with monitor_trace.open("rb") as rows:
                            rows.seek(tail["source"]["bytes"] - len(last_line))
                            assert rows.read(len(last_line)) == last_line
                    else:
                        total = history[stream]["rows"]
                        assert len(tail["rows"]) == min(1, total), tail
                        assert (tail["previous_before"] is not None) == (total > 1), tail
                        if stream != "methods" and total:
                            assert tail["rows"][0]["seq"] == total
                    if tail["previous_before"] is not None:
                        prior = call("dd_java_history", world=world, stream=stream,
                                     before=tail["previous_before"], count="1")
                        assert len(prior["rows"]) == 1 and prior["next_offset"] == tail["previous_before"], prior
                assert page["rows"][0]["mono_us"] >= page["rows"][0]["elapsed_us"]
                if tracing:
                    assert history["dex"]["observer"] in ("enabled", "requested", "unavailable", "not_observed")
                    if not expect_failure:
                        assert history["dex"]["observer"] == "enabled", history
                if page["next_offset"]:
                    more = call("dd_java_history", world=world, offset=page["next_offset"], count="1")
                    assert more["rows"][0]["seq"] == 2, more
                if tracing:
                    vm = call("dd_java_history", world=world, stream="vm", count="1")
                    stats = history["vm"]
                    assert vm["source"] == stats and vm["invalid_packets"] == 0, vm
                    kinds = ("class_prepare", "exception", "exception_catch", "dex_open", "dex_exit", "native_load", "native_exit")
                    assert stats["rows"] == sum(stats[k] for k in kinds)
                    assert len(stats["unmatched"]) == min(8, stats["unmatched_count"] - stats["evicted"])
                    assert stats["unmatched_count"] - stats["unmatched_exits"] == (
                        stats["dex_open"] + stats["native_load"] - stats["dex_exit"] - stats["native_exit"])
                    for pending_load in stats["unmatched"]:
                        assert pending_load["event"] in ("native_load", "dex_open")
                        assert 1 <= pending_load["seq"] <= stats["rows"] and pending_load["open_id"] > 0
                        if "parent_dex_pc" in pending_load:
                            assert pending_load["parent_call_id"] > 0 and pending_load["parent_dex_pc"] >= 0
                    if stats["rows"]:
                        first = vm["rows"][0]
                        assert first["phase"] == "vm" and first["seq"] == 1 and first["event"] in kinds
                        assert first["mono_us"] >= first["elapsed_us"] and first["parent_call_id"] >= 0
                        assert call("dd_java_history", world=world, stream="vm", offset="1")["error"]["code"] == "BAD_ARGUMENT"
                    art = call("dd_java_history", world=world, stream="methods", count="1")
                    assert art["source"] == history["methods"], art
                    if art["rows"]:
                        assert len(art["rows"][0].split("\t")) == len(art["header"].split("\t")) == 9
            check_signing_evidence(observed, overview, tracing)
            assert ("art_method_trace" in observed) is tracing
            assert overview.get("art_method_trace") == observed.get("art_method_trace")
            if tracing:
                assert observed["art_method_trace"]["state"] != "deferred"
                state = Path(command[2]) / "apps" / install["id"] / "state"
                assert not list(state.rglob("duck-art-*.trace"))
            if "java_stack" in observed:
                stack = observed["java_stack"]
                flags = stack["flags"]
                assert set(flags) <= set("01357") and stack["samples"] == len(flags) <= 768, stack
                assert stack["limit_reached"] is (len(flags) == 768)
                assert stack["attach_samples"] == len(flags) - flags.count("0")
                assert stack["declared_attach_samples"] == flags.count("3") + flags.count("7")
                assert stack["load_samples"] == flags.count("5") + flags.count("7")
            assert not startup.intersection(pending) and not startup.intersection(brief)
            assert {k: observed[k] for k in startup.intersection(observed)} == {
                k: overview[k] for k in startup.intersection(overview)}, (observed, overview)
            if timed:
                elapsed = observed["startup_elapsed_us"]
                assert type(elapsed) is int and elapsed >= sum(observed["startup_us"].values())
            else:
                assert not startup.intersection(observed), observed
            assert not startup.intersection(call("dd_case_overview", world=world))
            assert observed["acceptance"] == overview["acceptance"] == dict(
                scope=scope, context_identity="failed" if expect_failure else "passed",
                levels=dict(levels, L7="failed" if expect_failure else "insufficient")), run
            host, java = overview["host_memory"], overview["java"]
            assert host["mcp"]["pid"] == process.pid and java["art_starts"] == 1, overview
            assert all(type(java[key]) is int and java[key] >= 0
                       for key in ("local_refs", "global_refs", "weak_global_refs")), java
            if expect_failure:
                detail = run["error"]["detail"]
                for key in ("guest_signal", "guest_signal_source", "java_exception", "java_cause", "component_factory"):
                    assert key not in detail and key not in overview, (key, detail, overview)
                assert detail["step"] == "application_context", run
                # Missing installation record: real worker exits before executing guest code.
                assert overview["takes_calls"] is False, overview
                assert detail["fault"] is overview["fault"] is None, run
                assert detail["fault_report"] == overview["fault_report"] == "none", run
                assert detail["input_error"] == overview["input_error"] == dict(
                    option="--apk-install", reason="open_failed", errno=errno.ENOENT), run
                shutdown = detail["art_shutdown"]
                assert shutdown == overview["art_shutdown"] and shutdown["exit_code"] == 1, shutdown
                assert shutdown["signal"] == 0 and shutdown["wait_us"] >= 0, shutdown
                if timed:
                    assert detail["pending_stage"] == stages[0] and detail["startup_us"] == {}, detail
                    assert not {"application_progress", "application_checkpoints"}.intersection(detail), detail
                else:
                    assert "startup_us" not in detail and "pending_stage" not in detail
                assert call("dd_application_context", world=world)["error"]["code"] == "INSTANCE_STOPPED"
                assert host["art_state"] == java["art_state"] == "closed", overview
                assert host["art_worker"] is None, overview
            else:
                assert run["syscalls"]["scope"] == "mcp_instance_only", run
                assert "input_error" not in run and "input_error" not in overview
                assert overview["takes_calls"] is True, overview
                assert overview["fault"] is None and overview["fault_report"] == "pending", overview
                assert "art_shutdown" not in overview, overview
                assert run["application_ready"] is (not attach_only) and run["same_context"], run
                if attach_only:
                    assert run["entry"] == "attach" and run["application_attached"] is True, run
                    assert not {"library_initialized", "library_result"}.intersection(run), run
                factory = run.get("component_factory")
                assert factory == overview.get("component_factory"), (run, overview)
                if factory is not None:
                    assert factory["class_loader"] and factory["selected"], factory
                    if factory["selection"] == "declared":
                        assert factory["selected"] == factory["declared"], factory
                    elif factory["selection"] in ("default", "fallback"):
                        assert factory["selected"] == "android.app.AppComponentFactory", factory
                        assert (factory["declared"] is None) == (factory["selection"] == "default"), factory
                    else:
                        assert factory["selection"] in ("unknown", "other"), factory
                if deployed:
                    check_live_installation(run["installed_context"], install)
                    cache = run.get("package_cache")
                    if stored_bytes is not None:
                        assert cache == dict(initial="available", status="hit", bytes=stored_bytes), cache
                    if cache is not None:
                        assert cache["initial"] in ("missing", "stale", "corrupt", "available"), cache
                        assert cache["status"] in ("stored", "hit", "unsupported"), cache
                        if cache["status"] in ("stored", "hit"):
                            stored_bytes = cache["bytes"]
                            assert 0 < stored_bytes <= 4 * 1024 * 1024, cache
                            assert (cache["initial"] == "available") == (cache["status"] == "hit"), cache
                if timed:
                    timing = run["startup_us"]
                    assert set(timing) == set(stages) and "pending_stage" not in run, run
                    assert all(type(us) is int and us >= 0 for us in timing.values()), timing
                    assert sum(timing.values()) == elapsed == run["first_context_us"], run
                    checkpoints = run["application_checkpoints"]
                    names = [item["progress"] for item in checkpoints]
                    assert names[0] == "make_application_started" and names[-2:] == [
                        "make_application_returned", "initial_application_set"], checkpoints
                    assert run["application_progress"] == names[-1]
                    samples = ("new_application_observed", "attach_observed", "library_load_observed")
                    assert names[1:-2] == [name for name in samples if name in names], checkpoints
                    assert samples[2] not in names or samples[1] in names, checkpoints
                    offset = sum(timing[stage] for stage in stages[:6])
                    for item in checkpoints:
                        expected = "stack_sample" if item["progress"] in samples else "checkpoint"
                        assert item["source"] == expected and type(item["offset_us"]) is int, item
                        assert offset <= item["offset_us"], checkpoints
                        offset = item["offset_us"]
                    assert offset == sum(timing[stage] for stage in stages[:7]), checkpoints
                else:
                    assert "startup_us" not in run and "application_progress" not in run, run
                assert host["art_state"] == java["art_state"] == "open", overview
                expected_grants = None
                distinct = loaders and java["application"]["context_object_id"] != java["application"]["object_id"]
                objects = 1 + int(loaders) + int(distinct)
                assert java["imported_objects"] == objects and java["art_requests"] >= 3, overview
                if loaders:
                    boot, primary = java["class_loaders"][:2]
                    assert boot["id"] == 0 and boot["objects"] >= 1, java
                    assert primary["id"] == 1 and primary["parent"] == 0 and primary["object_id"], java
                    assert primary["type"] and sum(row["objects"] for row in java["class_loaders"]) == objects, java
                    application = java["application"]
                    assert application["object_id"] and application["class_name"] and application["context_object_id"], java
                    fixture = "org/duckdroid/art/PackageIdentityApplication"
                    if attach_only and application["class_name"] == fixture + "$AttachAssets":
                        if tracing:
                            app_class = application["class_name"].replace("/", ".")
                            assert run["java_stack"]["application_class"] == app_class
                            trace = run["art_method_trace"]
                            assert trace["state"] == "complete" and trace["records"] > 0, trace
                            methods = {m["method"]: m for m in trace["methods"]}
                            for name in ("android.app.Application.attach", app_class + ".attachBaseContext"):
                                assert methods.get(name) == dict(method=name, entered=1, returned=1, unwound=0), trace
                            assert app_class + ".onCreate" not in methods, trace
                        # The APK creates this file from its own asset in attachBaseContext.
                        # Its onCreate throws. Reopening by ID must preserve the original write.
                        state = Path(command[2]) / "apps" / install["id"] / "state"
                        marker = state / run["installed_context"]["data_dir"][1:] / "app_attach/attach.txt"
                        assert marker.read_bytes() == b"duckdroid-attach\n", marker
                        info = marker.stat()
                        identity = (info.st_dev, info.st_ino, info.st_mtime_ns)
                        if saved_marker is not None:
                            assert identity == saved_marker, (identity, saved_marker)
                        saved_marker = identity
                    if deployed and not attach_only and application["class_name"] == fixture:
                        if tracing:
                            check_fixture_exceptions(call, world, history, fixture)
                        if cache is not None:
                            assert cache["status"] in ("stored", "hit"), cache
                        state = Path(command[2]) / "apps" / install["id"] / "state"
                        private = state / run["installed_context"]["data_dir"][1:] / "files/uid-probe"
                        assert private.read_bytes() == install["uid"].to_bytes(4, "big")
                        preferences = private.parent.parent / "shared_prefs/attach_state.xml"
                        counter = ElementTree.parse(preferences).find("./int[@name='attach_count']")
                        assert counter is not None, preferences
                        current = int(counter.attrib["value"])
                        assert current > 0 and (previous_attach_count is None or current == previous_attach_count + 1)
                        previous_attach_count = current
                        print(json.dumps({"persisted_attach_count": current}), flush=True)
                        count = (private.parent / "grant-count").read_bytes()
                        assert count in (b"\x00", b"\x02", b"\x03"), count
                        expected_grants = ({"android.permission.INTERNET", "org.duckdroid.art.permission.READ_FIXTURE"}
                                           if count != b"\x00" else set())
                        if count == b"\x03":
                            expected_grants.add("android.permission.ACCESS_NETWORK_STATE")
                        external = state / "storage/emulated/0/Android/data" / install["package"]
                        assert (external / "files/storage-probe").read_bytes() == b"*"
                        assert (external / "cache").is_dir()
                    assert primary["object_id"] not in (application["object_id"], application["context_object_id"]), java
                    assert application["loader_object_id"] == primary["object_id"], java
                    assert application["defining_loader"] in {row["id"] for row in java["class_loaders"]}, java
                child = host["art_worker"]
                assert host["process_count"] == 2 and host["art_workers"] == [child], host
                assert host["total_rss_bytes"] == host["mcp"]["rss_bytes"] + child["rss_bytes"]
                if child["pss_bytes"] is not None and host["mcp"]["pss_bytes"] is not None:
                    assert host["total_pss_bytes"] == host["mcp"]["pss_bytes"] + child["pss_bytes"]
                assert child["rss_bytes"] > 0 and child["peak_rss_bytes"] > 0, host
                assert child["pss_bytes"] is not None or "smaps_rollup" in child["unavailable"], host
            print(json.dumps({"run": run, "host_memory": host, "java": java}), flush=True)
            assert call("dd_case_run", world=world)["error"]["code"] == "ALREADY_RUN"
            assert call("dd_case_overview", **query)["java"] == java
            active = overview
            if not expect_failure:
                for index in range(1, 4):
                    result = call("dd_application_context", world=world)
                    assert result["world"] == world and "permission_check" not in result, result
                    assert "provider_info" not in result, result
                    check_live_installation(result, install)
                    if deployed:
                        assert result["uid"] == run["installed_context"]["uid"], result
                    assert type(result["lookup_us"]) is int and result["lookup_us"] >= 0, result
                    active = call("dd_case_overview", **query)
                    assert active["host_memory"]["art_worker"]["pid"] == child["pid"], active
                    # A scoped lookup also verifies the Application and its loader.
                    # ApplicationInfo, eight fields, Process.myUid, temporary ID release and Context storage mode.
                    per_lookup = (5 + int(distinct) if loaders else 3) + 12
                    requests = java["art_requests"] + index * per_lookup
                    assert active["java"] == dict(java, art_requests=requests), active
                    print(json.dumps({"context": result, "java": active["java"]}), flush=True)
                if deployed:
                    # Reuse the same managed receiver. Checking one permission adds
                    # one request to the normal lookup and imports no JNI references.
                    for permission in ("android.permission.INTERNET", "android.permission.CAMERA",
                                       "android.permission.ACCESS_NETWORK_STATE",
                                       "org.duckdroid.permission.MISSING", "org.duckdroid.art.permission.READ_FIXTURE"):
                        result = call("dd_application_context", world=world, permission=permission)
                        check_live_installation(result, install)
                        check = result["permission_check"]
                        assert check["name"] == permission and type(check["granted"]) is bool, check
                        if expected_grants is not None:
                            assert check["granted"] == (permission in expected_grants), check
                        active = call("dd_case_overview", **query)
                        requests += per_lookup + 1
                        assert active["java"] == dict(java, art_requests=requests), active
                        assert active["host_memory"]["art_worker"]["pid"] == child["pid"], active
                        print(json.dumps({"permission_check": check}), flush=True)
                    if expected_grants is not None and factory and factory["selected"] == (
                            "org.duckdroid.art.PackageIdentityApplication$Factory"):
                        pkg = install["package"]
                        primary, alias = pkg + ".probe", pkg + ".alias"
                        # Repeat the primary after a miss and a secondary lookup. The
                        # provider and manager share a single release request.
                        for target, resolved in ((primary, primary), (alias, primary + ";" + alias),
                                                 (primary + ".absent", None), (primary, primary)):
                            args = {"provider_authority": target}
                            if target == alias:
                                args["permission"] = "android.permission.INTERNET"
                            result = call("dd_application_context", world=world, **args)
                            check_live_installation(result, install)
                            expected = None if resolved is None else {
                                "package_name": pkg, "name": "android.content.SearchRecentSuggestionsProvider",
                                "authority": resolved}
                            assert result["provider_info"] == expected, result
                            if "permission" in args:
                                assert result["permission_check"] == {
                                    "name": args["permission"], "granted": args["permission"] in expected_grants}, result
                            else:
                                assert "permission_check" not in result, result
                            active = call("dd_case_overview", **query)
                            requests += per_lookup + (6 if resolved else 3) + int("permission" in args)
                            assert active["java"] == dict(java, art_requests=requests), active
                            assert active["host_memory"]["art_worker"]["pid"] == child["pid"], active
                            print(json.dumps({"provider_authority": target, "provider_info": expected,
                                              "java": active["java"]}), flush=True)
            running = resource_snapshot(active)
            assert running["mcp"]["children"] == ([] if expect_failure else [child["pid"]]), running
            assert call("dd_case_destroy", world=world)["live"] == []
            assert call("dd_application_context", world=world)["error"]["code"] == "NO_INSTANCE"
            assert call("dd_case_overview", **query)["error"]["code"] == "NO_INSTANCE"
            if deployed:
                with monitor_trace.open() as rows:
                    assert any(row.startswith("worker\t") for row in rows)
            if deployed and cycle == 1:
                # Verify discovery and reuse after releasing the original lease. Later
                # cycles run the Application in the original server using only its ID.
                with mcp_session(command) as (_, reopen):
                    entries, rejected = installation_index(reopen)
                    assert rejected == invalid and set(entries) == (set(existing) | {install["id"]})
                    entry = entries[install["id"]]
                    for field in ("package", "abi", "user", "uid", "source_dir"):
                        assert entry[field] == install[field], entry
                    assert isinstance(entry["libraries"], list), entry
                    assert entry["libraries_truncated"] == (entry["library_count"] > len(entry["libraries"])), entry
                    if library is not None and not asset and not entry["libraries_truncated"]:
                        assert install["target"]["name"] in entry["libraries"], entry
                    del prepare["apk"]
                    prepare["installation_id"] = entry["id"]
                    reopened = reopen("dd_case_prepare", **prepare)
                    assert reopened["art_state"] == "deferred", reopened
                    assert reopened["installation"] == dict(install, reused=True), reopened
                    assert reopen("dd_case_destroy", world=world)["live"] == []
            after = resource_snapshot(call("dd_case_list", include_host_memory=True))
            record = {"cycle": cycle, "before": before, "active": running, "after": after}
            records.append(record)
            assert after["mcp"]["children"] == [], record
            assert after["mcp"]["fds"] == descriptors, record
            assert after["mcp"]["threads"] == records[0]["before"]["mcp"]["threads"], record
    print(json.dumps({"resource_cycles": records}), flush=True)


def missing_install(server, directory):
    missing = str(Path(directory) / "missing")
    return [server, "--installed-art", missing, "--apk-install", missing,
            "--filesystem-root", directory, "--linker-config", missing, "--property-file", missing]


def check_art_inputs(server):
    """Exercise the first failed input on the real worker, before guest execution."""
    with tempfile.TemporaryDirectory() as empty:
        root = Path(empty)
        state = root / "state"
        state.mkdir()
        install, boot, props, linker = (root / name for name in ("install.json", "boot", "build.prop", "ld.config"))
        command = [server, "--installed-art", str(boot), "--apk-install", str(install),
                   "--filesystem-root", empty, "--linker-config", str(linker), "--property-file", str(props)]
        with mcp_session(command + ["--art-monitor", str(root / "absent")]) as (_, call):
            rejected = call("dd_case_prepare", case="installed_art")["error"]
            assert rejected["code"] == "CASE_FAILED" and rejected["detail"]["step"] == "art_monitor", rejected
            assert call("dd_case_list")["live"] == []
        logs = root / "monitor files"
        logs.mkdir()
        names = set()
        with mcp_session(command + ["--art-monitor", str(logs)]) as (_, call):
            def failure(option, reason, **extra):
                ready = call("dd_case_prepare", case="installed_art")
                assert ready["art_state"] == "deferred" and "input_error" not in ready, ready
                monitor = ready["monitor"]
                name = monitor["file"]
                assert Path(name).name == name and name not in names, monitor
                names.add(name)
                trace = logs / name
                assert monitor["state"] == "deferred" and monitor["mcp_rows"] == 1, monitor
                assert trace.stat().st_mode & 0o777 == 0o600
                assert len(trace.read_text().splitlines()) == 2
                error = call("dd_case_run")["error"]
                detail = error["detail"]
                overview = call("dd_case_overview", include_fault=True)
                assert overview["syscalls"]["scope"] == "mcp_instance_only", overview
                assert error["code"] == "CASE_FAILED" and empty not in json.dumps(error), error
                assert option in error["message"] and reason in error["message"], error
                assert detail["input_error"] == overview["input_error"] == dict(
                    option=option, reason=reason, **extra), error
                plain = call("dd_case_overview")
                assert "input_error" not in plain and "monitor" not in plain, plain
                observed = overview["monitor"]
                assert observed == detail["monitor"] and observed["file"] == name, observed
                assert observed["state"] == "incomplete" and "worker" not in observed, observed
                assert "last_local_signal_request" not in observed, observed
                lines = trace.read_text().splitlines()
                assert empty not in "\n".join(lines)
                rows = [line.split("\t") for line in lines[1:]]
                assert all(len(row) == 11 for row in rows)
                assert [int(r[1]) for r in rows if r[0] == "mcp"] == list(range(1, observed["mcp_rows"] + 1))
                assert any(r[0] == "worker" and r[6:9] == ["worker", "start", "observed"] for r in rows)
                assert any(r[0] == "mcp" and r[6:9] == ["art", "input", reason] for r in rows)
                assert not any(r[6] in {"svc", "signal"} for r in rows)
                for record in (detail, overview):
                    assert record["fault"] is None and record["fault_report"] == "none", record
                    assert "guest_signal" not in record and "guest_signal_source" not in record, record
                    assert "java_exception" not in record, record
                    assert record["art_shutdown"]["exit_code"] == 1, record
                assert overview["takes_calls"] is False, overview
                assert call("dd_case_destroy")["live"] == []

            failure("--apk-install", "open_failed", errno=errno.ENOENT)
            install.mkdir()
            failure("--apk-install", "read_failed")
            install.rmdir()
            for invalid in ("{", "{}"):
                install.write_text(invalid)
                failure("--apk-install", "invalid_record")
            package = "org.example.inputs"
            source = f"/data/app/{package}/base.apk"
            record = dict(
                package=package, abi="arm64-v8a", user=0, source_dir=source, host_apk=str(root / source[1:]),
                data_dir=f"/data/user/0/{package}", device_protected_data_dir=f"/data/user_de/0/{package}",
                native_library_dir=f"/data/app/{package}/lib/arm64", filesystem_roots=[empty],
                filesystem_write_root=str(state), library_search_paths=[])
            install.write_text(json.dumps(record))
            failure("--apk-install", "invalid_record")
            record["uid"] = 10000
            for uid in (None, True, 9999, 20000, "10000", 10000.0, (1 << 32) + 10000):
                install.write_text(json.dumps(dict(record, uid=uid)))
                failure("--apk-install", "invalid_record")
            install.write_text(json.dumps(dict(record, user=1, uid=10000)))
            failure("--apk-install", "invalid_record")
            library = dict(name="libsample.so", apk_member="lib/arm64-v8a/libsample.so")
            for index in (None, {}, "bad", [{}], [dict(library, name=42)],
                          [dict(library, apk_member="assets/libsample.so")],
                          [library, dict(library, apk_member="lib/x86/libsample.so")],
                          [dict(name="lib/other.so", apk_member="lib/arm64-v8a/lib/other.so")]):
                install.write_text(json.dumps(dict(record, native_libraries=index)))
                failure("--apk-install", "invalid_record")
            for index in ([], [library]):
                install.write_text(json.dumps(dict(record, native_libraries=index)))
                failure("--installed-art", "open_failed", errno=errno.ENOENT)
            for uid in (10000, 19999):
                install.write_text(json.dumps(dict(record, uid=uid)))
                failure("--installed-art", "open_failed", errno=errno.ENOENT)
            install.write_text(json.dumps(record))
            failure("--installed-art", "open_failed", errno=errno.ENOENT)
            boot.mkdir()
            failure("--installed-art", "read_failed")
            boot.rmdir()
            boot.write_text("relative.jar\n")
            failure("--installed-art", "invalid_boot_class_path")
            boot.write_text("/system/framework/core.jar\n")
            failure("--property-file", "read_failed")
            props.mkdir()
            failure("--property-file", "read_failed")
            props.rmdir()
            props.write_text("invalid\n")
            failure("--property-file", "invalid_properties")
            # A platform override must match the compiled ABI. This is independent of the APK's target SDK.
            props.write_text("ro.build.version.sdk=34\n")
            failure("--property-file", "invalid_properties")
            # An empty property file is valid. A directory was not.
            props.write_text("")
            failure("--linker-config", "read_failed")
            linker.write_text("dir.system = /system/bin\n[system]\n")
            failure("--linker-config", "no_matching_directory")
            section = "dir.art = /apex/com.android.art/bin\n"
            linker.write_text(section)
            failure("--linker-config", "invalid_configuration")
            section += "[art]\nnamespace.default.search.paths = "
            linker.write_text(section + "/system/$UNKNOWN\n")
            failure("--linker-config", "unsupported_variable")
            props.write_text("ro.build.version.sdk=35\n")
            linker.write_text(section + "/system/lib64\n")
            failure("--filesystem-root", "dalvikvm64_unresolved")


def check_empty_registry(worker, server, bare):
    check_art_inputs(server)
    for executable in (server, bare):
        with mcp_session([executable]) as (process, call):
            check_installation_tools(process, False)
            listed = call("dd_case_list")
            assert listed["cases"] == [] and listed["live"] == [], listed
    with tempfile.TemporaryDirectory() as empty:
        command = missing_install(server, empty)
        result = subprocess.run([bare, *command[1:]], input="", capture_output=True, text=True, timeout=3)
        assert result.returncode == 2 and "--installed-art" not in result.stderr, result
        with mcp_session(command) as (process, call):
            check_installation_tools(process, False)
            assert [case["name"] for case in call("dd_case_list")["cases"]] == ["installed_art"]
            for entry in ("library", "application"):
                refused = call("dd_case_prepare", case="installed_art", entry=entry)
                assert refused["error"]["code"] == "BAD_ARGUMENT", refused
            ready = call("dd_case_prepare", case="installed_art")
            assert ready["art_state"] == "deferred" and "monitor" not in ready, ready
            for invalid in (None, True, 1, "", "bad name", "\n", "a\0b", "a" * 1025, "名" * 342):
                for field in ("permission", "provider_authority"):
                    refused = call("dd_application_context", **{field: invalid})
                    assert refused["error"]["code"] == "BAD_ARGUMENT", refused
            for invalid in ("a;b", "content://a", "0@a", "a/b", "a?b", "a#b", "a:b", "a\x7fb"):
                refused = call("dd_application_context", provider_authority=invalid)
                assert refused["error"]["code"] == "BAD_ARGUMENT", refused
            for field in ("permission", "provider_authority"):
                for valid in ("org.duckdroid.example", "a" * 1024, "名" * 341 + "a"):
                    refused = call("dd_application_context", **{field: valid})
                    assert refused["error"]["code"] == "NOT_RUN", refused
            assert call("dd_case_destroy")["live"] == []

    # A worker with no plugins must fail on the real framed instance channel.
    client, child = socket.socketpair()
    with client, child:
        client.settimeout(5)
        result = subprocess.run([worker, "--instance", "--ipc-fd", str(child.fileno()),
                                 "--instance-id", "unconfigured", "--app", "unconfigured",
                                 "--library", "/missing.so", "--rom-libc", "/missing-libc.so"],
                                pass_fds=(child.fileno(),), capture_output=True, timeout=5)
        child.close()
        assert result.returncode == 1, result
        size = int.from_bytes(client.recv(4, socket.MSG_WAITALL), "big")
        assert 0 < size < 4096, size
        failure = json.loads(client.recv(size, socket.MSG_WAITALL))
        assert failure["type"] == "failed" and failure["code"] == "INIT_FAILED", failure
        assert "unknown app 'unconfigured'" in failure["message"], failure


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--empty-registry":
        check_empty_registry(*sys.argv[2:])
        sys.exit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--demo":
        check_mcp(sys.argv[2])
        with tempfile.TemporaryDirectory() as directory:
            check_service_limits(missing_install(sys.argv[2], directory))
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == "--check-installed-art":
        parser = argparse.ArgumentParser(prog="initialization_timeout.py --check-installed-art", allow_abbrev=False)
        parser.add_argument("--cycles", type=int, default=2)
        parser.add_argument("--entry", choices=("library", "attach", "application"), default="application")
        source = parser.add_mutually_exclusive_group()
        source.add_argument("--apk")
        source.add_argument("--installation-id")
        parser.add_argument("--library")
        parser.add_argument("--library-context", choices=("none", "bind"))
        parser.add_argument("command", nargs=argparse.REMAINDER, metavar="SERVER OPTIONS")
        args = parser.parse_args(sys.argv[2:])
        if args.cycles < 1 or len(args.command) < 3 or args.command[1] not in ("--installed-art", "--android-env"):
            parser.error("expected a positive cycle count and SERVER --installed-art FILE ... or SERVER --android-env DIR")
        deployed = args.command[1] == "--android-env"
        if args.entry == "library":
            if not deployed or not args.library or not (args.apk or args.installation_id):
                parser.error("--entry library requires --android-env, --library and either --apk or --installation-id")
            check_library(args.command, cycles=args.cycles, apk=args.apk, installation_id=args.installation_id,
                          library=args.library, library_context=args.library_context)
        else:
            if args.library_context is not None:
                parser.error("--library-context requires --entry library")
            if args.installation_id is not None:
                parser.error("--installation-id requires --entry library")
            if deployed != bool(args.apk) or (not deployed and args.library is not None) or args.library == "":
                parser.error("--android-env expects --apk [--library NAME] before SERVER, --installed-art takes neither")
            if args.entry == "attach" and not deployed:
                parser.error("--entry attach requires --android-env")
            check_application(args.command, expect_failure=False, cycles=args.cycles, apk=args.apk,
                              library=args.library, attach_only=args.entry == "attach")
        sys.exit(0)
    check_bundled_runtime(sys.argv[1], sys.argv[2])
    check_art_properties(sys.argv[1])
    # Keep slow host-mounted ROM reads out of the constructor timing case.
    with tempfile.TemporaryDirectory() as directory:
        for library in Path(sys.argv[2]).parent.glob("*.so"):
            shutil.copyfile(library, Path(directory) / library.name)
        check_worker(sys.argv[1], Path(directory) / "libc.so", sys.argv[3], sys.argv[4])
    # A missing record fails in the real child, only on the first request.
    with tempfile.TemporaryDirectory() as empty:
        # A platform export owns its boot command and never consumes an APK.
        export = ["--export-platform-permissions", empty, "--filesystem-root", empty,
                  "--filesystem-write-root", empty, "--property-file", empty, "--linker-config", empty]
        for options in (export[:4], export + export[:2], export + ["--installed-art", empty],
                        export + ["--apk-install", empty], export + ["--exec", "/other"],
                        export + ["--exec-env", "KEY=value"], export + ["--init-so"],
                        export + ["--runtime-loaders"], export + ["--art-app-uid", "10000"],
                        export + ["--art-package-cache", "write"], export + ["--art-package-cache", "unknown"]):
            result = subprocess.run([sys.argv[1], *options], capture_output=True, timeout=3)
            assert result.returncode == 2, (options, result)
        command = missing_install(sys.argv[5], empty)
        for extra in ([], ["--art-monitor", empty], ["--art-method-trace"], ["--no-art-method-trace"],
                      ["--art-monitor", empty, "--no-art-method-trace"],
                      ["--art-monitor", empty, "--art-method-trace"]):
            result = subprocess.run([sys.argv[5], "--android-env", empty, *extra], input="", text=True,
                                    capture_output=True, timeout=5)
            assert result.returncode == 1 and "incomplete deployment" in result.stderr and not result.stdout, result
        for extra in (["--art-monitor"], ["--art-monitor", ""], ["--art-monitor", "--other"],
                      ["--art-monitor", empty] * 2, ["--art-attach-only"], ["--art-method-trace"] * 2,
                      ["--no-art-method-trace", "--art-method-trace"], ["--art-method-trace", "--art-monitor", empty]):
            result = subprocess.run([sys.argv[5], "--android-env", empty, *extra], input="", text=True,
                                    capture_output=True, timeout=3)
            assert result.returncode == 2 and "usage:" in result.stderr, result
        for name in ("../invalid", "duck-art-123/56.trace", "duck-art-abc123.trace"):
            result = subprocess.run([sys.argv[1], *command[1:], "--art-method-trace-file", name], input="",
                                    capture_output=True, text=True, timeout=3)
            assert result.returncode == 2 and "--art-method-trace-file" in result.stderr, result
        for extra in ([], ["--art-startup-timing"], ["--art-attach-only"]):
            result = subprocess.run([sys.argv[1], *command[1:], "--art-attach-only", *extra], input="",
                                    capture_output=True, text=True, timeout=3)
            assert result.returncode == 2 and "--art-attach-only" in result.stderr, result
        for phase in ("attach", "create"):
            result = subprocess.run([sys.argv[1], *command[1:], "--art-dex-application", phase],
                                    input="", capture_output=True, text=True, timeout=3)
            assert result.returncode == 1 and "cannot open install record" in result.stderr, result
        option = "--art-dex-application"
        for extra, reason in ((["bad"], option), (["attach", option, "create"], option),
                              (["create", "--art-bind-only"], option), (["attach", "--art-startup-timing"], option),
                              (["create", "--art-attach-only"], option), (["attach", "--runtime-loaders"], option),
                              (["create", "--art-dex-only"], "--art-dex-only"),
                              (["attach", "--art-package-cache", "read"], "ART package cache")):
            result = subprocess.run([sys.argv[1], *command[1:], option, *extra],
                                    input="", capture_output=True, text=True, timeout=3)
            assert result.returncode == 2 and reason in result.stderr, result
        invalid = [["--init-timeout-us", value] for value in ("-1", "0", "1s", "0x10", str(2**64))]
        for extra in [["--exec", "/other"], ["--art-report-fd", "3"], ["--art-monitor-fd", "3"],
                      ["--art-monitor"], ["--art-monitor", ""], ["--art-monitor", empty] * 2,
                      ["--runtime-loaders"] * 2, ["--runtime-loaders", "--art-dex-only"], *invalid]:
            result = subprocess.run(command + extra, input="", capture_output=True, text=True, timeout=3)
            assert result.returncode == 2 and "usage:" in result.stderr, result
        check_application(command, expect_failure=True)
        # Parse decimal leading zeroes consistently in the server and child.
        check_application(command + ["--init-timeout-us", "0090000000", "--art-startup-timing"], expect_failure=True)
        check_application(command + ["--runtime-loaders", "--art-startup-timing"], expect_failure=True)
        for options in ([], command[1:] + ["--init-so", "--art-dex-only"]):
            for flag in ("--art-startup-timing", "--runtime-loaders"):
                result = subprocess.run([sys.argv[1], *options, flag],
                                        input="", capture_output=True, text=True, timeout=3)
                assert result.returncode == 2 and "requires --installed-art in Application mode" in result.stderr, result
