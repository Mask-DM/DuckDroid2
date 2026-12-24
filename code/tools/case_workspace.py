# SPDX-License-Identifier: GPL-2.0-only
"""A task root contains direct child cases. Only setup accepts an output path."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys

ROOT = ".duckdroid-root.json"
CASE = ".duckdroid-case.json"
DIRS = ("inputs", "runs", "reports")
RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}\.[0-9]{6}Z")


def run_id(value):
    if not RUN_ID.fullmatch(value):
        raise ValueError("Expected a run ID from the current case")
    return value


def add_parser(sub):
    case = sub.add_parser("case", help="Manage standalone SO cases outside the framework (Linux/WSL)")
    actions = case.add_subparsers(dest="operation", required=True)
    setup = actions.add_parser("setup", help="Create a new, dedicated task root")
    setup.add_argument("root", type=Path, help="Absolute new directory, with an existing parent")
    setup.add_argument("--shared", type=Path, help="Separate, existing read-only input directory")
    new = actions.add_parser("new", help="From the task root, create one case")
    new.add_argument("name")
    new.add_argument("--demo", action="store_true", help="Use the bundled ARM64 liblog.so")
    actions.add_parser("check", help="Validate the current case without running it")
    actions.add_parser("run", help="Initialize the SO once in a fresh run directory")
    status = actions.add_parser("status", help="Compare the current manifest with one saved run without executing it")
    status.add_argument("--run-id", type=run_id, help="Select an existing run ID instead of the latest run")
    status.add_argument("--verify-inputs", action="store_true",
                        help="Verify worker, explicit input files and declared dependency_dirs")
    status.add_argument("--brief", action="store_true",
                        help="Compact read-only summary and next check (implies --verify-inputs)")
    jni = actions.add_parser("jni", help="Summarize JNI diagnostics and observed exception states from one run")
    jni.add_argument("run_id", help="Run directory name within this case, e.g. 20250101T120000.000000Z")
    remove = actions.add_parser("remove", help="From the task root, preview removal of one case")
    remove.add_argument("name")
    remove.add_argument("--confirm", help="Confirm the exact preview, including inputs and reports")


def save(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise ValueError(f"Expected a local JSON file at {path}. Check your working directory.")

    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"Duplicate key in {path.name}: {key}")
            result[key] = value
        return result

    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError(f"Expected an object in {path}")
    return data


def identity(path):
    info = path.stat()
    return dict(path=str(path), device=info.st_dev, inode=info.st_ino)


def checked_dir(path):
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError(f"Expected an absolute, unlinked directory: {path}")
    return path


def check_location(path):
    for folder in (path, *path.parents):
        if ((folder / "CMakeCache.txt").exists() or (folder / "duckemu_worker").exists()
                or (folder / "code/tools/duck.py").exists() or (folder / ROOT).exists()
                or (folder / CASE).exists() or (folder / ".git").exists()):
            raise ValueError(f"Place the task root outside checkouts, builds, kits and other cases: {folder}")


def setup(path, shared, cli):
    if not path.is_absolute() or not path.name or path.name in (".", ".."):
        raise ValueError("Use an absolute path to a new directory")
    checked_dir(path.parent)
    check_location(path.parent)
    if shared:
        checked_dir(shared)
        if shared.parent == shared:
            raise ValueError("Select a dedicated shared input directory")
        if path.is_relative_to(shared) or shared.is_relative_to(path):
            raise ValueError("Shared inputs and task root must be disjoint")
        check_location(shared)
    path.mkdir(mode=0o711)
    try:
        if os.geteuid() == 0:
            path.chmod(0o711)
        save(path / ROOT, dict(version=1, root=identity(path), shared=identity(shared) if shared else None))
        (path / "AGENTS.md").write_text(
            "# DuckDroid2 任务根目录\n\n"
            "本目录只管理案例。进入用户指定的直接子目录后先读其中的 AGENTS.md。"
            "未指定新任务时不创建目录。保留旧案例，不自动清理。"
            "只有用户明确指定案例并要求删除时才可确认删除。\n\n"
            f"新建案例使用 `python3 -B {shlex.quote(str(cli))} case new '案例名'`。\n", encoding="utf-8")
        (path / ROOT).chmod(0o600)
    except OSError:
        for name in (ROOT, "AGENTS.md"):
            (path / name).unlink(missing_ok=True)
        path.rmdir()
        raise


def case_path(root, name):
    if not re.fullmatch(r"[\w][\w .-]{0,95}", name) or name.endswith((" ", ".")):
        raise ValueError("Use a single case name, starting with a letter, digit or underscore")
    return root / name


def analysis_skill(kit):
    entry = kit / ".agents/skills/duckdroid2-analysis/SKILL.md"
    return entry if entry.is_file() else None


def create(path, demo, cli):
    path.mkdir(mode=0o711)
    try:
        if os.geteuid() == 0:
            path.chmod(0o711)
        for name in DIRS:
            (path / name).mkdir(mode=0o700)
            if os.geteuid() == 0 and name != "reports":
                (path / name).chmod(0o711)
        save(path / CASE, dict(version=1, case=identity(path), root=identity(path.parent)))
        save(path / "case.json", dict(package="org.duckdroid.platform" if demo else "org.example.app",
                                      library="@platform/liblog.so" if demo else "target.so", timeout=120))
        command = "python3 -B " + shlex.quote(str(cli)) + " case"
        skill = analysis_skill(cli.parent)
        guidance = (f"分析证据时可读取 `{skill}`。切换套件后以当前 case status 的 analysis_skill 为准。\n\n"
                    if skill else "")
        (path / "AGENTS.md").write_text(
            f"# 当前案例　{path.name}\n\n"
            f"唯一工作目录为 `{path}`。先核对 pwd，再读 case.json 和 reports/ 下的结论。"
            "不要更改工作目录标识、重新 setup、另建同名任务或自动选择其他目录。\n\n"
            f"{guidance}"
            "1. 在本目录执行 `" + command + " status --brief`。指定历史记录时追加 `--run-id 运行编号`。"
            "先核对 case_dir、kit 和 selected。分别报告查询 ok、comparison.state、历史 result.ok。"
            "核对范围仅含清单、Worker、显式文件和 dependency_dirs 声明的目录。"
            "同时保留已知差异与 comparison.unavailable。comparison.omitted 非空时按 next_check 查看完整明细。"
            "只读交接不执行 run，不改清单，不切换记录。\n"
            "2. 原始输入放 inputs/，外部共享输入只读。根据已有证据更新 case.json。"
            "不要启动 APK、模拟器或额外服务，不伪造对象、返回值或方法体。\n"
            "3. 需要新执行时，依次执行 `" + command + " check` 和 `" + command + " run`。"
            "每次只改一个条件。保留 runs/ 中的原始记录，结论写入 reports/。\n"
            "4. 需要指令记录时，使用支持跟踪的套件并在 case.json 中设置 insn_trace。"
            "省略 limit 或设为 0 时不限条数，可用正整数限制条数。"
            "用同一 duck.py 的 trace summary 或 trace diff 读取 runs/本次时间戳/insn，"
            "核对记录范围和上限，不提交原始轨迹。\n"
            "5. 分开记录 JNI_OnLoad 返回、严格验收、后续调用和未验证项。"
            "发现框架缺陷时，在 reports/ 写中性复现条件和预期，明确获准后在独立源码会话修复。"
            "本工作区不改框架、构建、其他案例或共享数据，不提交私有材料，不自行删除案例。\n",
            encoding="utf-8")
    except OSError:
        shutil.rmtree(path)
        raise


@contextmanager
def locked(path):
    import fcntl
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"Case is in use: {path}") from None
        yield
    finally:
        os.close(fd)


def preview(path, shared):
    # A change between preview and confirmation (including a new run) invalidates the token.
    digest = hashlib.sha256()
    size = files = 0
    with Path("/proc/self/mountinfo").open(encoding="utf-8", errors="surrogateescape") as mounts:
        for line in mounts:
            mount = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4]))
            if mount.is_relative_to(path):
                raise ValueError(f"Refusing removal across a mount at {mount}")

    def fail(error):
        raise error

    for directory, dirs, names in os.walk(path, onerror=fail):
        dirs.sort()
        current = Path(directory)
        if shared and identity(current)["inode"] == shared["inode"] and current.stat().st_dev == shared["device"]:
            raise ValueError(f"Refusing removal of shared inputs: {current}")
        protected = {ROOT, ".git", "CMakeCache.txt", "duckemu_worker"}
        if current != path:
            protected.add(CASE)
        if protected.intersection(dirs + names) or (current / "code/tools/duck.py").exists():
            raise ValueError(f"Refusing removal with a nested project: {current}")
        for name in ["", *dirs, *sorted(names)]:
            item = current / name
            info = item.lstat()
            if item.is_symlink():
                raise ValueError(f"Refusing removal with a symlink: {item}")
            digest.update(repr((str(item), info.st_ino, info.st_size, info.st_ctime_ns)).encode())
            if name and name not in dirs:
                size += info.st_size
                files += 1
    return dict(files=files, bytes=size, confirm=digest.hexdigest()[:20])


def shared_inputs(root, marker):
    shared = marker.get("shared")
    if shared:
        if not isinstance(shared, dict) or not isinstance(shared.get("path"), str):
            raise ValueError("Invalid shared input location")
        selected = checked_dir(Path(shared["path"]))
        if identity(selected) != shared or selected.is_relative_to(root) or root.is_relative_to(selected):
            raise ValueError("Shared input identity mismatch")
        return selected
    return None


def compare_dependencies(path, folder, result, marker, current, previous, unavailable):
    """Validate history against its own manifest before comparing the common scope."""
    from case_runner import (compare_directory_snapshots, dependency_snapshot, dependency_specs,
                             read_dependency_snapshot)

    try:
        old = set(dependency_specs(previous))
        if not old and "directory_inputs" in result:
            raise ValueError("Unexpected directory metadata")
        stored = read_dependency_snapshot(folder, result, old) if old else {}
    except (OSError, ValueError, RuntimeError):
        unavailable.append("recorded_directories")
        return None, None
    try:
        new = set(dependency_specs(current))
    except ValueError:
        unavailable.append("current_directories")
        return None, None
    if not old and not new:
        return None, None

    scope = dict(added=sorted(new - old), removed=sorted(old - new), compared=[], unreadable=[])
    if not new:
        return None, scope
    shared = None
    if any(name.startswith("@shared/") for name in new):
        try:
            shared = shared_inputs(path.parent, marker)
        except (OSError, ValueError, RuntimeError):
            # The scanner reports each unavailable shared directory and still checks local ones.
            shared = None
    snapshots = dependency_snapshot(path / "inputs", current, shared, unreadable=scope["unreadable"])
    if scope["unreadable"]:
        unavailable.append("current_directories")
    actual = {item["name"]: item["entries"] for item in snapshots}
    scope["compared"] = sorted(old & actual.keys())
    if not scope["compared"]:
        return None, scope
    return compare_directory_snapshots(stored, actual, scope["compared"]), scope


def compare_run(path, folder, result, kit, marker, verify_inputs):
    from case_runner import FILES, prepare

    unavailable = []

    def manifest(directory, name):
        try:
            return read(directory / "case.json")
        except (OSError, ValueError, RuntimeError):
            unavailable.append(name)
            return None

    current = manifest(path, "current_manifest")
    previous = manifest(folder, "run_manifest")
    fields = inputs = directories = scope = None
    if current is not None and previous is not None:
        # JSON type matters (in Python, True == 1). Ignore object order and whitespace.
        fields = sorted(k for k in current.keys() | previous.keys()
                        if k not in current or k not in previous or
                        json.dumps(current[k], sort_keys=True) != json.dumps(previous[k], sort_keys=True))
    if verify_inputs and current is not None and previous is not None:
        recorded = result.get("inputs")
        expected = {"worker", "library"} | (set(FILES) & previous.keys())
        if (not isinstance(recorded, dict) or recorded.keys() != expected or
                any(not isinstance(v, str) or not re.fullmatch("[0-9a-f]{64}", v) for v in recorded.values())):
            unavailable.append("recorded_inputs")
        else:
            try:
                _, actual = prepare(path / "inputs", current, kit, shared_inputs(path.parent, marker))
            except (OSError, ValueError, RuntimeError):
                # Keep the old result readable without echoing the current configuration.
                unavailable.append("current_inputs")
            else:
                inputs = sorted(k for k in actual.keys() | recorded.keys() if actual.get(k) != recorded.get(k))
        directories, scope = compare_dependencies(path, folder, result, marker, current, previous, unavailable)
    if fields or inputs or directories:
        state = "different"
    elif unavailable:
        state = "unavailable"
    elif inputs is None:
        state = "not_verified"
    else:
        state = "match"
    comparison = dict(state=state, changed_fields=fields, changed_inputs=inputs,
                      changed_directories=directories, unavailable=unavailable)
    if scope is not None:
        comparison["directory_scope"] = scope
    return comparison


def brief_status(report):
    """Project the verified result. Never select a different run or hide missing evidence."""
    comparison = report["comparison"]
    result = report["result"]
    if result is not None:
        keys = ("ok", "finish", "worker_exit", "jni_on_load", "jni_registered", "jni_diagnostics")
        report["result"] = {key: result[key] for key in keys if key in result}

    omitted = {}
    limit = 3
    for prefix, fields in (("", comparison), ("directory_scope.", comparison.get("directory_scope", {}))):
        for key, values in fields.items():
            if key != "unavailable" and isinstance(values, list) and len(values) > limit:
                omitted[prefix + key] = len(values) - limit
                fields[key] = values[:limit]
    if omitted:
        comparison["omitted"] = omitted

    state = comparison["state"]
    if state == "no_run":
        hint = "没有历史运行。仅核对当前 case.json 与已有报告。"
    elif state == "incomplete":
        hint = "所选记录缺少 result.json。保留该编号，不能判定原运行结果。"
    elif state == "different":
        hint = "对照当前与所选运行的 case.json 及输入差异。历史结果仅适用于所选记录。"
    elif state == "unavailable":
        hint = "按 unavailable 核对所选记录和当前输入，不能判定一致。"
    elif not result["ok"]:
        hint = "输入在核对范围内一致，原运行失败。查看所选运行的 result.json 和 stderr.log。"
    else:
        hint = "所选历史运行通过。引用所选编号、核对范围和 result.json，不推断当前执行结果。"
    if state == "different" and comparison["unavailable"]:
        hint += "另有未核对项，保留已知差异。"
    if omitted:
        ident = Path(report["selected"]).name
        hint += f"有省略项。用 case status --verify-inputs --run-id {ident} 查看完整明细。"
    report["next_check"] = hint


def case_status(args, report, path, kit, marker):
    from jni_diagnostics import validate_run_result

    entries = list((path / "runs").iterdir())
    runs = [entry for entry in entries if RUN_ID.fullmatch(entry.name)]
    latest = max(runs, default=None)
    selected = path / "runs" / args.run_id if args.run_id is not None else latest
    report.update(runs=len(runs), ignored_entries=len(entries) - len(runs),
                  latest=str(latest) if latest else None, selected=None, result=None)
    skill = analysis_skill(kit)
    if skill:
        report["analysis_skill"] = str(skill)
    if selected is None:
        report["comparison"] = dict(state="no_run")
        return
    folder = checked_dir(selected)
    report["selected"] = str(folder)
    saved = folder / "result.json"
    if not saved.exists() and not saved.is_symlink():
        report["comparison"] = dict(state="incomplete")
        return
    result = read(saved)
    validate_run_result(folder, result)
    report.update(result=result, comparison=compare_run(path, folder, result, kit, marker,
                                                        args.verify_inputs or args.brief))


def execute(args, report, kit, isolated_command):
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Use Linux or WSL for case workspaces")
    from case_runner import dependency_snapshot, prepare, run
    operation = args.operation
    report.update(operation=operation, kit=str(kit))
    cli = kit / "duck.py"
    if operation == "setup":
        setup(args.root, args.shared, cli)
        report.update(root=str(args.root))
        return
    manage = operation in ("new", "remove")
    cwd = Path.cwd()
    root = cwd if manage else cwd.parent
    marker = read(root / ROOT)
    if marker.get("version") != 1 or marker.get("root") != identity(root):
        raise ValueError(f"Task root identity mismatch: {root}")
    path = case_path(root, args.name if manage else cwd.name)
    report.update(root=str(root), case_dir=str(path))
    if operation == "new":
        create(path, args.demo, cli)
        return
    checked_dir(path)
    with locked(path):
        if read(path / CASE) != dict(version=1, case=identity(path), root=identity(root)):
            raise ValueError(f"Case identity mismatch: {path}")
        if operation == "remove":
            plan = preview(path, marker.get("shared"))
            report.update(plan, removed=False)
            if args.confirm is not None:
                if args.confirm != plan["confirm"]:
                    raise ValueError("Confirmation differs or data changed. Review a fresh preview.")
                if not shutil.rmtree.avoids_symlink_attacks:
                    raise RuntimeError("This platform lacks safe directory removal")
                if read(path / CASE).get("case") != identity(path):
                    raise ValueError("Case changed during preview")
                shutil.rmtree(path)
                report["removed"] = True
            return
        for name in DIRS:
            checked_dir(path / name)
        if operation == "jni":
            from jni_diagnostics import jni_evidence
            folder = checked_dir(path / "runs" / run_id(args.run_id))
            report.update(jni_evidence(folder, read(folder / "result.json")))
            return
        if operation == "status":
            case_status(args, report, path, kit, marker)
            if args.brief:
                brief_status(report)
            return
        shared = shared_inputs(root, marker)
        config = read(path / "case.json")
        command, inputs = prepare(path / "inputs", config, kit, shared)
        report.update(inputs=inputs)
        dependencies = dependency_snapshot(path / "inputs", config, shared) if config.get("dependency_dirs") else None
        if dependencies is not None:
            report["dependencies"] = dict(directories=[
                dict(name=item["name"], entries=len(item["entries"]), bytes=item["bytes"], digest=item["digest"])
                for item in dependencies])
        if operation == "run":
            run(path / "runs", config, command, report, isolated_command, save, dependencies)
