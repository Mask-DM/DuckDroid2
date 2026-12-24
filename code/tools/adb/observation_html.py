# SPDX-License-Identifier: GPL-2.0-only
"""Self-contained HTML reports for Android launches and paired observations."""

from base64 import b64encode
from hashlib import sha256
from html import escape


_STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f2f5fa;color:#192c46;font:15px/1.6 system-ui,"Microsoft YaHei",sans-serif}
main{max-width:1210px;margin:auto;padding:32px 3%}header,section{padding:24px;border-radius:14px;overflow-wrap:anywhere}
header{background:#132c47;color:#fff;border-top:4px solid #2ac4b1}section{background:white;border:1px solid #dce4ed;margin-top:18px}
small,th,p,dt{font-size:13px;color:#50647c}header small,dt{color:#afcbe1}header small{letter-spacing:2px}
h1,h2,p,dl{margin:0 0 10px}h1{font:600 clamp(20px,3vw,30px) monospace;margin-top:10px}h2{font-size:19px}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;border-top:1px solid #45607b;padding-top:12px}
dd{margin:0;font-weight:600}code,td{font:13px/1.6 ui-monospace,Consolas,monospace}header code{color:#d5e5f4}
em{font:600 12px/1.7 system-ui,sans-serif;display:inline-block;padding:2px 10px;border-radius:8px;max-width:100%}
.good{background:#d7f7ef;color:#006052}.bad{background:#ffe7dc;color:#982f14}.idle{background:#edf1f7;color:#405976}
header em{float:right}pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:12px 0 0;padding:12px;background:#f1f6fa}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;min-width:550px;text-align:left;font-variant-numeric:tabular-nums}
th,td{padding:10px;border-bottom:1px solid #e6ecf3}th{background:#f4f7fb;font-weight:500;white-space:nowrap}
td:first-child{min-width:190px;max-width:390px}tr:hover{background:#f4faf9}td small{display:block;font-size:12px}
.num{text-align:right;white-space:nowrap}.axis{width:32%;min-width:170px}.track{position:relative;height:14px;background:#eaf0f7;
background-image:repeating-linear-gradient(90deg,#cad6e4 0 1px,transparent 1px 25%)}
.track i{position:absolute;height:100%;min-width:3px;background:#137982;border-radius:2px}
.track .bad{background:#c05525}.track .idle{background:#657a92}footer{padding:18px 4px;color:#4d627a;font-size:13px}
@media(max-width:580px){main{padding:12px}header,section{padding:16px}header em{float:none;margin-right:10px}header small{display:block}}
@media print{.scroll{overflow:visible}main{padding:0}tr{break-inside:avoid}body{print-color-adjust:exact}}
"""


def _e(value):
    return "—" if value is None else escape(str(value))


def _ms(us):
    return "—" if us is None else f"{us / 1000:,.3f}"


def _table(headings, rows):
    columns = "".join(f"<th>{title}</th>" for title in headings)
    return f'<div class="scroll"><table><thead><tr>{columns}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


def _platform(platform):
    if not platform:
        return ""
    abis = " · ".join(_e(abi) for abi in platform.get("abis", [])) or "—"
    return f"""<section style="padding:14px 20px"><h2>系统信息　Android {_e(platform.get("release"))} · API {_e(platform.get("api"))}</h2>
<p>内存页 {_e(platform.get("page_size"))} 字节　安全补丁 {_e(platform.get("security_patch"))}　
系统 ABI <code>{abis}</code>　Native Bridge <code>{_e(platform.get("native_bridge") or None)}</code></p>
<details><summary style="cursor:pointer">内核与系统指纹</summary>
<code>{_e(platform.get("kernel"))}</code><br><code>{_e(platform.get("fingerprint"))}</code></details></section>"""


def _timeline(methods, *, anchors=False):
    if not methods:
        return "<p>本次没有 ART 方法记录。</p>"
    cpu = methods.get("clock") == "thread-cpu"
    regressions = methods.get("clock_regressions", 0)
    text = ("每个线程按自己的 CPU 时间单独缩放，不能跨线程比较起点。" if cpu else
            "横轴从 ART 开始记录时起，按经过时间排列。")
    events = methods.get("events") or []
    if regressions:
        text = "按线程保留记录顺序。条形只比较可用耗时，横轴从零到最长匹配耗时。"
    scales = {}
    for item in events:
        key = item["thread_id"] if cpu and not regressions else None
        end = (0 if regressions else item["start_us"]) + (item["duration_us"] or 0)
        scales[key] = max(scales.get(key, 0), end, 1)
    rows = []
    labels = {"return": ("good", "返回"), "unwind": ("bad", "异常展开"), "incomplete": ("idle", "未见退出")}
    for position, item in enumerate(events, 1):
        tid, start, duration = item["thread_id"], item["start_us"], item["duration_us"]
        kind, status = labels.get(item.get("status"), ("idle", "未知"))
        unit = 100 / scales[tid if cpu and not regressions else None]
        left = 0 if regressions else start * unit
        style = f"left:min({left:.5f}%,calc(100% - 3px));width:{(duration or 0) * unit:.5f}%"
        cpu_value = f'<td class="num">{_ms(item.get("cpu_duration_us"))}</td>' if methods.get("clock") == "dual" else ""
        anchor = f' id="art-event-{position}"' if anchors else ""
        rows.append(f"""<tr{anchor}><td><strong>{_e(item.get('method'))}</strong> {_e(item.get('signature'))}
<small>{_e(item.get('class'))}</small></td><td>#{_e(tid)}</td><td class="num">{_ms(start)}</td>
<td class="axis"><div class="track"><i class="{kind}" style="{style}"></i></div></td>
<td class="num">{_ms(duration)}</td>{cpu_value}<td><em class="{kind}">{status}</em></td></tr>""")
    note = (f'ART v{_e(methods.get("version"))} · {_e(methods.get("clock"))} · PID {_e(methods.get("pid"))}'
            f' · 记录 {_e(methods.get("records"))} 条 · 匹配 {_e(methods.get("matched_calls"))} 次 · 展示 {len(rows)} 次')
    warnings = []
    if regressions:
        kind = "线程 CPU 计时" if cpu else "相对墙钟"
        warnings.append(f'{kind}回退 {_e(regressions)} 次，跨回退区间的耗时无法计算')
    if methods.get("overflow"):
        warnings.append("ART 缓冲区溢出")
    if methods.get("truncated"):
        warnings.append("展示条数已截断")
    if methods.get("unmatched_exits"):
        warnings.append(f'{_e(methods["unmatched_exits"])} 条退出记录缺少匹配入口')
    alert = f'<p><em class="bad">{" · ".join(warnings)}</em></p>' if warnings else ""
    columns = ["方法与签名", "逻辑线程", "起点 ms", "耗时对比" if regressions else "相对位置", "耗时 ms"]
    if methods.get("clock") == "dual":
        columns.append("线程 CPU ms")
    body = _table([*columns, "结束状态"], rows) if rows else "<p>未匹配到方法。</p>"
    return (f"<p>{note}</p>{alert}<p>{text}短调用和缺失耗时以最小宽度标识，数值列显示记录值。</p>"
            f"{body}<p>方法返回仅说明观测到正常退出，具体返回值需由应用另行验证。记录过程会影响耗时。</p>")


_FLOW_STYLE = """
.flow h2,.flow .counts{display:flex;align-items:center;flex-wrap:wrap;gap:8px 20px}
.flow h2{justify-content:space-between}.flow .counts{background:#eff6f9;border-radius:8px;padding:10px 14px}
.flow strong{color:#123b58}.flow .counts strong{margin-left:6px}.flow td{white-space:nowrap}
.flow td:first-child{min-width:145px}.flow td.native{background:#f0faf7;color:#006052}
.flow .scroll{margin:14px 0}.flow details{font-size:13px;color:#50647c}.flow summary{cursor:pointer}
.flow pre{color:#192c46}.flow code{font-weight:600}.flow a{color:#07578e;text-underline-offset:3px}
tr[id^="art-event-"]{scroll-margin-top:16vh}
tr[id^="art-event-"]:target{background:#fff3cc;outline:2px solid #ad6a00;outline-offset:-2px}
"""


_FLOW_METHODS = (("step", "trace_steps"), ("apply", "trace_native"), ("onNative", "trace_callbacks"))


def _flow_row(row, event_count):
    links = ""
    positions = row.get("art_events")
    if (isinstance(positions, list) and len(positions) == len(_FLOW_METHODS)
            and all(type(pos) is int and 0 < pos <= event_count for pos in positions)):
        chain = " → ".join(f'<a href="#art-event-{pos}">{name}</a>'
                           for (name, _), pos in zip(_FLOW_METHODS, positions))
        links = f"<small>{chain}</small>"
    same = row.get("same")
    label = ('<em class="good">同一对象</em>' if same is True else
             '<em class="bad">不同对象</em>' if same is False else '<em class="idle">未确认</em>')
    return f"""<tr><td><strong>#{_e(row.get("index"))}</strong> {label}
<small>hash {_e(row.get("identity"))}</small>{links}</td>
<td>前值 {_e(row.get("java_before"))}<small>增量 {_e(row.get("java_delta"))}</small></td>
<td class="native">{_e(row.get("native_before"))} → {_e(row.get("native_after"))}
<small>增量 {_e(row.get("native_delta"))}</small></td>
<td>返回 {_e(row.get("returned"))}<small>字段 {_e(row.get("java_after"))}</small></td>
<td><strong>{_e(row.get("expected"))}</strong></td><td>{_e(row.get("screen") or None)}</td></tr>"""


def _jni_flow(flow, event_count):
    badge = ('<em class="good">核验通过</em>' if flow.get("verified") is True
             else '<em class="bad">未通过核验</em>')
    inputs = " · ".join(_e(value) for value in flow.get("inputs") or []) or "—"
    counts = "".join(f'<span><code>{name}</code><strong>{_e(flow.get(key))}</strong></span>'
                     for name, key in _FLOW_METHODS)
    rows = flow.get("rows") or []
    columns = ("调用 · IsSameObject", "Java 调用前", "JNI 读取 → 写后读回", "Java 调用后", "主机预期", "界面文本")
    body = (_table(columns, (_flow_row(row, event_count) for row in rows))
            if rows else "<p>没有可展示的调用回执。</p>")
    ui = ""
    if flow.get("ui"):
        lines = "\n".join(_e(line) for line in flow["ui"])
        ui = f"<details><summary>查看采集的界面文本</summary><pre>{lines}</pre></details>"
    return f"""<section class="flow"><h2>Java 与 JNI 数据核验 {badge}</h2>
<p>请求增量　<code>{inputs}</code></p>
<p class="counts">ART 方法计数 {counts}</p>
{body}<p>每步用 <code>IsSameObject</code> 比较传入对象与 Activity 持有的对象。
<code>identityHashCode</code> 仅供参考，哈希相同不能证明对象相同。</p>
<p>每步要求同一 ART 线程内有 <code>step → apply → onNative</code> 的嵌套记录，缺少任一项即核验失败。
点击方法名可跳转到对应的时间线记录。参数和字段值来自调试示例的回执，单凭计数不能推断参数。</p>
{ui}</section>"""


def render(report: dict) -> str:
    """Render the selected evidence only. Never include a raw log or arbitrary HTML."""
    ok = report.get("ok")
    badge = ('<em class="good">检查通过</em>' if ok is True else
             '<em class="bad">检查失败</em>' if ok is False else '<em class="idle">未判定</em>')
    title = (f'交互分析 · {_e(report["record_seconds"])} 秒' if report.get("trace_mode") == "interaction"
             else "启动分析")
    if report.get("phase"):
        label = "空闲基线" if report["phase"] == "baseline" else "交互观察"
        title = f'{label} · {_e(report["record_seconds"])} 秒'
    anchor = "本轮开始录制" if report.get("phase") else "am start"
    metadata = ("<div><dt>真机</dt><dd>原生 ARM64</dd></div>" if report.get("device_fixture") is True
                else f'<div><dt>模拟器</dt><dd>{_e(report.get("avd"))}</dd></div>')
    fields = (("进程 PID", "pid"), ("应用 ABI", "abi"), ("启动状态", "launch_state"),
              ("启动观测耗时 ms", "elapsed_ms"), ("Native Bridge", "native_bridge"))
    metadata += "".join(f"<div><dt>{name}</dt><dd>{_e(report.get(key))}</dd></div>" for name, key in fields)
    error = f'<section><h2>检查未完成</h2><pre>{_e(report["error"])}</pre></section>' if report.get("error") else ""
    methods = report.get("methods") or {}
    flow = ""
    if report.get("jni_flow") is not None:
        flow = _jni_flow(report["jni_flow"], len(methods.get("events") or []))
    style = _STYLE + _FLOW_STYLE if flow else _STYLE
    receipt = ""
    if report.get("expected_line_observed") is True:
        receipt = f'<section><h2>应用输出匹配</h2><pre>{_e(report.get("observed_line"))}</pre></section>'
    elif report.get("expected_line_observed") is False:
        receipt = '<section><h2>应用输出</h2><p>未观测到指定的完整输出行。</p></section>'
    if report.get("expected_method"):
        receipt += (f'<section><h2>指定方法</h2><code>{_e(report["expected_method"])}</code>'
                    f' · 观测到 {_e(report.get("completed_calls"))} 次正常返回</section>')
    rows = []
    for lib in report.get("library_events") or []:
        kind, label = {"ok": ("good", "成功"), "failed": ("bad", "失败")}.get(lib.get("status"), ("idle", "未知"))
        source = "应用安装目录" if lib.get("app_library") else "其他来源"
        rows.append(f"""<tr><td>{_e(lib.get("name"))}</td><td>{source}</td><td>{_e(lib.get("tid"))}</td>
<td>{_ms(lib.get("relative_us"))}</td><td><em class="{kind}">{label}</em></td></tr>""")
    loader = _table(("共享库", "来源", "系统 TID", "相对时间 ms", "加载结果"), rows) if rows else "<p>未观测到库加载记录。</p>"
    phase = ("仅记录应用进入前台后的交互。启动期间的库加载和这些方法采用不同的起点。"
             if report.get("trace_mode") == "interaction" else "")
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>DuckDroid2 · {_e(report.get("package"))}</title><style>{style}</style></head><body><main>
<header>{badge}<small>DuckDroid2 / Android {title}</small><h1>{_e(report.get("package"))}</h1>
<div>{_e(report.get("activity"))}</div><dl>{metadata}</dl><code>APK SHA-256 · {_e(report.get("sha256"))}</code></header>{_platform(report.get("platform"))}
{error}{flow}{receipt}<section><h2>原生库加载 · nativeloader</h2>
<p>相对时间从{anchor}前读取的设备时钟算起。此处可能包含系统库，加载成功不能证明某个方法已执行。</p>{loader}</section>
<section><h2>ART 方法时间线</h2><p>{phase}</p>{_timeline(methods, anchors=bool(flow))}</section>
<footer>两组记录的起点不同，ART 逻辑线程号与系统 TID 不能直接对应。此报告未采集 ARM64 指令轨迹。</footer>
</main></body></html>"""


_COMPARE_STYLE = """
.panel{display:grid;grid-template-columns:1fr 1fr;gap:16px}.panel section{min-width:0}
.plus{color:#007265}.base{color:#435bb6}.minus{color:#884027}.panel h2{font-size:17px}
.sheet{border-bottom:1px solid #dee5ef;padding-bottom:8px;margin-bottom:10px}.panel code{font-size:12px}
[data-side]{border-left:4px solid #137982}[data-side=baseline]{border-color:#526ac2}
summary,button,select,input[type=checkbox]{cursor:pointer}summary{padding:4px 0}
summary strong{font-size:14px}td details code{display:block;padding:8px;background:#edf2f8}
.track{height:9px;background:#ebeff5;border-radius:3px}.track+.track{margin-top:5px}
.track:first-child i{background:#526ac2}.axis{min-width:105px;width:21%}
.tools{display:flex;gap:14px;align-items:center;flex-wrap:wrap;padding:8px 0 16px}
.tools[hidden]{display:none}input,select,button{font:inherit;color:inherit;background:#fff;border:1px solid #bccbdc;
border-radius:7px;padding:6px 10px;min-width:0}input[type=search]{flex:1 1 225px}button:hover{background:#edf2f8}
output{font-size:13px;color:#50647c}td:first-child{width:43%}td small{overflow-wrap:anywhere}
@media(max-width:680px){.panel{display:block}.tools{gap:8px}input[type=search]{flex-basis:100%}}
@media print{.tools{display:none}}
"""

_FILTER = """
const tools = document.querySelector(".tools");
if (tools) {
  const rows = Array.from(document.querySelectorAll("tbody tr"));
  const apply = () => {
    const query = document.querySelector("#query").value.trim().toLowerCase();
    const only = document.querySelector("#changes").checked;
    const state = document.querySelector("#state").value;
    let count = 0;
    for (const row of rows) {
      const flags = row.dataset.flags.split(" ");
      row.hidden = (only && !flags.includes("changed")) || (state && !flags.includes(state)) ||
        !row.querySelector("code").textContent.toLowerCase().includes(query);
      if (!row.hidden) count++;
    }
    document.querySelector("output").textContent = "显示 " + count + " / " + rows.length + " 个方法";
    document.querySelector("#empty").hidden = count !== 0;
  };
  tools.addEventListener("input", apply);
  tools.addEventListener("reset", () => setTimeout(apply, 0));
  tools.addEventListener("submit", event => event.preventDefault());
  tools.hidden = false;
  apply();
}
"""


def _window(report, side, label):
    data = report[side]
    libs = report["libraries"][side]
    seconds = data["record_seconds"]
    window = f'请求录制 {_e(seconds)} 秒' if seconds is not None else '启动至应用空闲'
    if data.get("elapsed_us") is not None:
        window += f' · 轨迹头时长 {_ms(data["elapsed_us"])} ms'
    library_list = " · ".join(_e(name) for name in libs) or "未观测到成功加载记录"
    return f"""<section data-side="{side}"><h2>{label} · PID {_e(data["pid"])}</h2>
<div class="sheet">{window}<br>ART 记录 {_e(data["records"])} 条 · 匹配 {_e(data["matched_calls"])} 次</div>
<p>应用库加载 · <code>{library_list}</code></p>
<details><summary>轨迹校验信息</summary><p>线程内计时回退 {_e(data["clock_regressions"])} 次</p>
<code>SHA-256 · {_e(data["trace_sha256"])}</code></details></section>"""


def _method_row(item, scale):
    before, after = item["baseline"], item["observed"]
    delta = item["delta"]
    flags = ["changed"] if item["changed"] else []
    kind = "plus" if delta > 0 else "minus" if delta < 0 else "idle"
    flags.append(kind)
    for state in ("unwind", "incomplete"):
        if before[state] or after[state]:
            flags.append(state)
    badge = ""
    if any(before.values()) != any(after.values()):
        side = "observed" if any(after.values()) else "baseline"
        flags.append(side)
        badge = '<em class="idle">仅观察轮记录</em>' if side == "observed" else '<em class="idle">仅基线轮记录</em>'
    if "unwind" in flags:
        badge += '<em class="bad">异常展开</em>'
    if "incomplete" in flags:
        badge += '<em class="idle">未见退出</em>'
    name, cls, sig = (_e(item[k]) for k in ("method", "class", "signature"))
    bars = "".join('<div class="track">' +
                   (f'<i style="width:{count * 100 / scale:.5f}%"></i>' if count else "") + '</div>'
                   for count in (before["return"], after["return"]))
    return f"""<tr data-flags="{' '.join(flags)}"><td><details>
<summary><strong>{name}</strong> {sig} {badge}<small>{cls}</small></summary>
<code>{cls}.{name}{sig}</code><small>基线 → 观察</small>
正常返回 {_e(before["return"])} → {_e(after["return"])}<br>
异常展开 {_e(before["unwind"])} → {_e(after["unwind"])}<br>
未见退出 {_e(before["incomplete"])} → {_e(after["incomplete"])}</details></td>
<td class="num base">{_e(before["return"])}</td><td class="axis" aria-hidden="true">{bars}</td>
<td class="num plus">{_e(after["return"])}</td><td class="num {kind}"><strong>{delta:+d}</strong></td></tr>"""


def render_comparison(report: dict) -> str:
    """Compare trace-local counts, with fixed, hash-allowed offline filtering."""
    digest = b64encode(sha256(_FILTER.encode("utf-8")).digest()).decode("ascii")
    items = sorted(report["methods"], key=lambda item: (not item["changed"], -abs(item["delta"])))
    scale = max([1] + [row[k]["return"] for row in items for k in ("baseline", "observed")])
    badge = '<em class="good">检查通过</em>' if report["ok"] else '<em class="bad">检查失败</em>'
    mode = "交互录制" if report["trace_mode"] == "interaction" else "冷启动"
    pid = "相同" if report["same_pid"] else "不同"
    check = ""
    if report.get("expected_method"):
        check = (f'<section><h2>指定方法检查</h2><code>{_e(report["expected_method"])}</code>'
                 f'<p>正常返回次数 · 预期变化 {_e(report["expected_delta"])} · 实际变化 {_e(report.get("actual_delta"))}</p></section>')
    if report.get("error"):
        check += f'<section><h2>检查失败</h2><pre>{_e(report["error"])}</pre></section>'
    body = "<p>两轮均未匹配到方法。</p>"
    if items:
        body = """<form class="tools" hidden><input type="search" id="query" placeholder="搜索类、方法或签名" aria-label="搜索类、方法或签名">
<label><input type="checkbox" id="changes"> 仅变化</label>
<select id="state" aria-label="按记录状态筛选"><option value="">全部状态</option>
<option value="observed">仅观察轮记录</option><option value="baseline">仅基线轮记录</option>
<option value="plus">返回增多</option><option value="minus">返回减少</option>
<option value="idle">返回次数相同</option><option value="unwind">有异常展开</option>
<option value="incomplete">有未见退出记录</option></select>
<button type="reset">重置</button><output aria-live="polite"></output></form>"""
        body += _table(["方法与签名", "基线", "返回次数对照", "观察", "净差"],
                       (_method_row(item, scale) for item in items))
        body += '<p id="empty" hidden>没有符合筛选条件的方法，请重置后重试。</p>'
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>DuckDroid2 · 方法对照 · {_e(report["package"])}</title><style>{_STYLE}{_COMPARE_STYLE}</style></head>
<body><main><header>{badge}<small>DuckDroid2 / ART 方法对照</small><h1>{_e(report["package"])}</h1>
<dl><div><dt>录制方式</dt><dd>{mode}</dd></div><div><dt>应用 ABI</dt><dd>{_e(report["abi"])}</dd></div>
<div><dt>Java 前缀</dt><dd>{_e(report["class_prefix"])}</dd></div>
<div><dt>PID 号码</dt><dd>{pid}</dd></div><div><dt>有变化的方法</dt><dd>{_e(report["changed"])} / {len(items)}</dd></div></dl>
<code>APK SHA-256 · {_e(report["sha256"])}</code></header>{_platform(report.get("platform"))}
<div class="panel">{_window(report, "baseline", "基线")}{_window(report, "observed", "观察")}</div>
{check}<section><h2>正常返回次数</h2>
<p>上方蓝条为基线，下方绿条为观察，统一按最大次数缩放。净差等于观察减去基线。点击方法名可展开两轮明细。</p>
<p>按完整类名、方法名和签名匹配。正常返回、异常展开或未见退出次数不同均计为变化。</p>
{body}</section><footer>此处仅统计两个窗口内的记录。次数差不能说明因果、返回值或指令耗时。PID 号码相同不能证明进程未重启。轨迹头时长取自 ART 元数据，可能受时钟回退影响。未记录到库加载时，库可能已加载。</footer>
</main><script>{_FILTER}</script></body></html>"""


_PARITY_STYLE = """
table{table-layout:fixed;min-width:0}th{white-space:normal}th:first-child{width:22%}
th[scope=row]{background:none}td{vertical-align:top}td strong,td small{display:block}
thead th:nth-child(2){border-top:3px solid #526ac2}thead th:nth-child(3){border-top:3px solid #137982}
.different{background:#fff8ed}.different th{color:#884027}summary{cursor:pointer;margin-top:14px}
@media(max-width:580px){td,th{font-size:12px;padding:8px 4px}th:first-child{width:20%}dl{grid-template-columns:1fr}}
"""


def _parity_values(row):
    events = " → ".join(_e(pos) for pos in row["art_events"])
    return f"""<td><strong>JNI {_e(row['native_before'])} → {_e(row['native_after'])}</strong>
Java {_e(row['java_before'])} → {_e(row['java_after'])}<br>返回 {_e(row['returned'])}
<br>屏幕 {_e(row['screen'])}<small>ART {events}</small></td>"""


def render_parity(report: dict) -> str:
    """Show only rechecked JNI fixture values and trace-local positions."""
    if report.get("ok") is not True:
        return render(report)
    sim, phone = report["baseline"], report["observed"]
    headings = ("模拟器 · 翻译执行", "真机 · 原生执行")
    steps = []
    for index, (delta, left, right) in enumerate(zip(report["inputs"], sim["rows"], phone["rows"], strict=True), 1):
        steps.append(f'<tr><th scope="row">第 {index} 步<br>增量 {_e(delta)}<br>预期 {_e(left["expected"])}</th>'
                     f'{_parity_values(left)}{_parity_values(right)}</tr>')

    environment = []
    for title, key in (("Android", "release"), ("API", "api"), ("内存页（字节）", "page_size"),
                       ("系统 ABI", "abis"), ("Native Bridge", "native_bridge"), ("安全补丁", "security_patch"),
                       ("内核", "kernel"), ("系统指纹", "fingerprint")):
        a, b = (side["platform"].get(key) for side in (sim, phone))
        mark = ' class="different"' if a != b else ""
        if mark:
            title += "<br><small>有差异</small>"
        if key == "abis":
            a, b = " · ".join(a or []), " · ".join(b or [])
        environment.append(f'<tr{mark}><th scope="row">{title}</th><td>{_e(a or None)}</td><td>{_e(b or None)}</td></tr>')
    inputs = " · ".join(_e(n) for n in report["inputs"])
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>DuckDroid2 · 跨设备 JNI 对照</title><style>{_STYLE}{_PARITY_STYLE}</style></head>
<body><main><header><em class="good">{len(steps)} 步结果一致</em><small>DuckDroid2 / 跨设备 JNI 对照</small>
<h1>{_e(report["package"])}</h1><dl><div><dt>应用 ABI</dt><dd>{_e(report["abi"])}</dd></div>
<div><dt>请求增量</dt><dd>{inputs}</dd></div><div><dt>模拟器</dt><dd>{_e(sim["avd"])}</dd></div></dl>
<code>APK SHA-256 · {_e(report["sha256"])}</code></header>
<section><h2>逐步核对</h2><p>两端在各自进程内通过 <code>IsSameObject</code> 核对传入对象。
每步的 <code>step → apply → onNative</code> 在同一线程内嵌套并正常返回。ART 序号对应各自报告的方法时间线。</p>
{_table(("输入与预期", *headings), steps)}
<p>读写值与返回值来自调试样例的回执，屏幕值来自界面文本。预期值由主机按输入依次累加。</p></section>
<section><h2>系统环境</h2><p>浅橙色标出两端不同的系统属性。</p>{_table(("属性", *headings), environment)}
<details><summary>原始 ART 轨迹 SHA-256</summary>
<p>模拟器 · PID {_e(sim["pid"])}</p><code>{_e(sim["trace_sha256"])}</code>
<p>真机 · PID {_e(phone["pid"])}</p><code>{_e(phone["trace_sha256"])}</code></details></section>
<footer>结果仅适用于本次样例和输入，不比较跨进程对象编号或耗时，不能据此推断其他应用在两端行为一致。</footer>
</main></body></html>"""
