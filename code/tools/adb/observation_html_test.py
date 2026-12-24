# SPDX-License-Identifier: GPL-2.0-only
"""HTML rendering of local, pre-selected Android observations."""

from base64 import b64encode
from hashlib import sha256
import unittest

if __package__:
    from .observation_html import render, render_comparison, render_parity
else:
    from observation_html import render, render_comparison, render_parity


def event(**options):
    data = {"class": "org.example.Activity", "method": "onCreate", "signature": "()V",
            "thread_id": 1, "start_us": 50, "duration_us": 8, "status": "return"}
    return {**data, **options}


class ReportTest(unittest.TestCase):
    def test_no_evidence(self):
        page = render({})
        for message in ("未判定", "没有 ART 方法记录", "未观测到库加载记录"):
            self.assertIn(message, page)
        self.assertNotIn("检查通过", page)

    def test_escape_and_omit_unrequested_fields(self):
        text = """<img src="x" onerror='alert(1)'>&"""
        page = render({"ok": False, "error": text, "package": text, "activity": text, "raw_log": "private",
                       "observed_line": "private", "expected_line_observed": False,
                       "library_events": [{"name": text, "status": "failed", "tid": text}],
                       "methods": {"events": [event(signature=text, method=text)]}})
        self.assertIn("检查失败", page)
        self.assertIn("&lt;img src=&quot;x&quot; onerror=&#x27;alert(1)&#x27;&gt;&amp;", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("<script", page)
        self.assertNotIn("private", page)

    def test_jni_flow_matches_java_jni_and_screen(self):
        row = dict(index=2, identity=1000000007, java_before=7, java_delta=-2, same=True,
                   native_before=7, native_delta=-2, native_after=5, returned=5, java_after=5,
                   expected=5, screen="#2 = 5")
        flow = dict(verified=True, rows=[row], inputs=[7, -2], ui=["#1 = 7", "#2 = 5"],
                    trace_steps=2, trace_callbacks=2, trace_native=2)
        page = render({"ok": True, "jni_flow": flow})
        for item in ("核验通过", "7 · -2", "同一对象", "hash 1000000007", "前值 7", "增量 -2",
                     "7 → 5", "返回 5", "字段 5", "<strong>5</strong>", "#2 = 5", "IsSameObject",
                     "identityHashCode", "step</code><strong>2", "onNative</code><strong>2",
                     "apply</code><strong>2", "同一 ART 线程", "step → apply → onNative",
                     "缺少任一项即核验失败", "单凭计数不能推断参数"):
            self.assertIn(item, page)
        self.assertLess(page.index("Java 与 JNI"), page.index("原生库加载"))
        self.assertNotIn(".flow", render({}))

    def test_jni_flow_links_use_one_based_timeline_positions(self):
        methods = {"events": [event(), event(method="step"), event(method="apply"),
                              event(), event(method="onNative")]}
        positions = [2, 3, 5]
        flow = {"rows": [{"index": 1, "art_events": positions}, {"index": 2}]}
        page = render({"jni_flow": flow, "methods": methods})
        self.assertIn(":target", page)
        self.assertEqual(page.count('href="#art-event-'), 3)
        for name, pos in zip(("step", "apply", "onNative"), positions):
            self.assertIn(f'href="#art-event-{pos}">{name}</a>', page)
            self.assertIn(f'<tr id="art-event-{pos}"><td><strong>{name}</strong>', page)
        self.assertNotIn('id="art-event-', render({"methods": methods}))
        for bad in ([2, 3, 0], [2, 3, 6], [2, 3], [True, 3, 5], [2, '3" onclick="bad()', 5]):
            flow["rows"][0]["art_events"] = bad
            self.assertNotIn('href="#art-event-', render({"jni_flow": flow, "methods": methods}))

    def test_partial_jni_flow_and_escaped_ui(self):
        bad = "<script>bad()</script>"
        row = dict(index=1, same=False, screen="", identity=bad, java_delta=bad)
        flow = dict(verified=False, rows=[row], inputs=[bad], ui=[bad], extra="private")
        page = render({"ok": False, "error": "mismatch", "jni_flow": flow})
        self.assertLess(page.index("mismatch"), page.index("Java 与 JNI"))
        for item in ("未通过核验", "不同对象", "apply</code><strong>—", "<td>—</td>"):
            self.assertIn(item, page)
        self.assertIn("&lt;script&gt;", page)
        for item in ("<script", "private", "核验通过"):
            self.assertNotIn(item, page)
        self.assertIn("没有可展示的调用回执", render({"jni_flow": {"rows": []}}))

    def test_timing_and_incomplete_data(self):
        page = render({"ok": True, "expected_line_observed": True, "observed_line": "ok < 5",
                       "library_events": [{"name": "libdemo.so", "status": "ok", "tid": 80, "relative_us": 2050}],
                       "methods": {"clock": "dual", "elapsed_us": 100, "overflow": True,
                                   "unmatched_exits": 2, "truncated": True,
                                   "events": [event(), event(duration_us=0, status="unwind"),
                                              event(start_us=100, duration_us=None, status="incomplete")]}})
        for item in ("ok &lt; 5", "libdemo.so", "2.050", "#1", "0.008", "0.000", "50.00000%",
                     "异常展开", "未见退出", "缓冲区溢出", "展示条数已截断", "2 条退出记录"):
            self.assertIn(item, page)

    def test_clock_regression_and_library_origin(self):
        page = render({"expected_method": "p.test", "completed_calls": 1,
                       "library_events": [{"name": "app.so", "app_library": True}, {"name": "libx.so"}],
                       "methods": {"clock": "dual", "clock_regressions": 1,
                                   "events": [event(method="first", cpu_duration_us=7),
                                              event(method="last", start_us=2, duration_us=None)]}})
        for label in ("墙钟回退 1 次", "耗时对比", "0.007", "应用安装目录", "其他来源", "1 次正常返回"):
            self.assertIn(label, page)
        self.assertLess(page.index("first</strong>"), page.index("last</strong>"))

    def test_thread_clocks_independent(self):
        page = render({"methods": {"clock": "thread-cpu", "elapsed_us": 500, "events": [
            event(start_us=10, duration_us=10), event(thread_id=2, start_us=75, duration_us=25)]}})
        self.assertIn("单独缩放", page)
        self.assertIn("width:50.00000%", page)
        self.assertIn("width:25.00000%", page)


def comparison_row(name, before, after, *, signature="()V", unwind=0, incomplete=0):
    return {"class": "org.example.Activity", "method": name, "signature": signature,
            "baseline": {"return": before, "unwind": 0, "incomplete": 0},
            "observed": {"return": after, "unwind": unwind, "incomplete": incomplete},
            "delta": after - before, "changed": before != after or bool(unwind + incomplete)}


def comparison(*items):
    data = {"pid": 123, "record_seconds": 8, "records": 2345, "matched_calls": 7, "elapsed_us": 8_100_010,
            "clock_regressions": 1, "trace_sha256": "1" * 64}
    return {"ok": True, "package": "org.example", "sha256": "0" * 64, "abi": "arm64-v8a",
            "class_prefix": "org.example", "trace_mode": "interaction", "same_pid": True,
            "baseline": data, "observed": dict(data, trace_sha256="2" * 64),
            "changed": sum(item["changed"] for item in items), "methods": list(items),
            "libraries": {"baseline": [], "observed": ["libsample.so"]}}


class PlatformTest(unittest.TestCase):
    def test_native_device_header(self):
        page = render(dict(device_fixture=True, serial="hidden-device"))
        self.assertIn("<dt>真机</dt><dd>原生 ARM64</dd>", page)
        self.assertNotIn("<dt>模拟器</dt>", page)
        self.assertNotIn("hidden-device", page)

    def test_platform_after_header_on_both_reports(self):
        platform = dict(release="15", api=35, page_size=4096, security_patch="2025-06-01",
                        kernel="6.6.50-android15", abis=["x86_64", "arm64-v8a"],
                        native_bridge="libndk_translation.so", fingerprint="test/image:15/build")
        for renderer, data in ((render, {}), (render_comparison, comparison())):
            with self.subTest(renderer=renderer.__name__):
                previous = renderer(data)
                self.assertNotIn("系统信息", previous)
                self.assertEqual(renderer(dict(data, platform=None)), previous)
                page = renderer(dict(data, platform=platform))
                start = page.index("</header>") + len("</header>")
                end = page.index("</section>", start) + len("</section>")
                self.assertEqual(page[:start] + page[end:], previous)
                for item in ("系统信息", "Android 15", "API 35", "内存页 4096 字节", "2025-06-01",
                             "x86_64 · arm64-v8a", "libndk_translation.so", "6.6.50-android15", "test/image:15/build"):
                    self.assertIn(item, page[start:end])

    def test_platform_escapes_text_and_omits_unselected_data(self):
        value = '<img src="x">&'
        platform = dict(release=value, api=value, page_size=value, security_patch=value,
                        kernel=value, abis=[value], native_bridge=value, fingerprint=value,
                        serial="unselected")
        for page in (render(dict(platform=platform)), render_comparison(dict(comparison(), platform=platform))):
            self.assertEqual(page.count("&lt;img src=&quot;x&quot;&gt;&amp;"), 8)
            self.assertNotIn("<img", page)
            self.assertNotIn("unselected", page)


class ParityTest(unittest.TestCase):
    def setUp(self):
        env = dict(release="15", api=35, page_size=4096, security_patch="2024-09-05", kernel="6.6.50",
                   abis=["x86_64", "arm64-v8a"], native_bridge="libndk_translation.so", fingerprint="google/emu")
        row = dict(java_before=0, java_after=-7, native_before=0, native_after=-7, returned=-7, expected=-7,
                   screen="#1 = -7", art_events=[2, 4, 5], identity=12345678)
        device = dict(env, abis=["arm64-v8a"], native_bridge="0", fingerprint="test/phone",
                      security_patch="2026-05-01", kernel="5.10.236")
        self.data = dict(ok=True, package="org.example", abi="arm64-v8a", sha256="a"*64, inputs=[-7],
                         baseline=dict(platform=env, rows=[row], avd="TestAVD", pid=123, trace_sha256="b"*64),
                         observed=dict(platform=device, rows=[dict(row, art_events=[6, 7, 8], identity=87654321)],
                                       avd=None, pid=321, trace_sha256="c"*64))

    def test_steps_and_environment_differences(self):
        page = render_parity(self.data)
        for item in ("1 步结果一致", "增量 -7", "预期 -7", "ART 2 → 4 → 5", "ART 6 → 7 → 8", "IsSameObject",
                     "step → apply → onNative", "TestAVD", "PID 123", "PID 321", "x86_64 · arm64-v8a",
                     "libndk_translation.so", "2026-05-01", "5.10.236", "google/emu", "test/phone",
                     "a"*64, "b"*64, "c"*64, "仅适用于本次样例", "不比较跨进程对象编号或耗时"):
            self.assertIn(item, page)
        for item in ("Java 0 → -7", "JNI 0 → -7", "返回 -7", "屏幕 #1 = -7"):
            self.assertEqual(page.count(item), 2)
        self.assertEqual(page.count('class="different"'), 5)
        for private in ("12345678", "87654321"):
            self.assertNotIn(private, page)

    def test_untrusted_text_and_failed_checks(self):
        payload = '<img src="x">&'
        self.data["observed"]["platform"].update(fingerprint=payload, serial="private")
        self.data["baseline"]["rows"][0]["screen"] = payload
        page = render_parity(self.data)
        self.assertEqual(page.count("&lt;img src=&quot;x&quot;&gt;&amp;"), 2)
        for bad in ("<img", "<script", "private"):
            self.assertNotIn(bad, page)
        page = render_parity(dict(ok=False, error="incompatible builds"))
        self.assertIn("incompatible builds", page)
        self.assertNotIn("结果一致", page)


class CompareTest(unittest.TestCase):
    def test_deltas_breakdown_and_display_order(self):
        report = comparison(comparison_row("same", 1, 1), comparison_row("less", 2, 1),
                            comparison_row("more", 0, 4), comparison_row("same", 1, 1,
                                           signature="(II)I", unwind=1, incomplete=2))
        before = report["methods"].copy()
        page = render_comparison(report)
        self.assertEqual(before, report["methods"])
        for item in ("3 / 4", "PID 123", "8,100.010 ms", "changed plus observed", "请求录制 8 秒", "libsample.so", "width:25.00000%",
                     "+4", "-1", "异常展开 0 → 1", "未见退出 0 → 2", "changed idle unwind incomplete"):
            self.assertIn(item, page)
        self.assertLess(page.index("more</strong>"), page.index("less</strong>"))
        self.assertLess(page.index("same(II)I"), page.index("same()V"))

    def test_static_filter_script_and_escape(self):
        text = '</script><img src="x" onerror="alert(1)">'
        report = comparison(comparison_row(text, 2, 0))
        report.update(ok=False, expected_method=text, expected_delta=2, actual_delta=-2, error=text,
                      libraries={"baseline": [text], "observed": []}, package=text)
        page = render_comparison(report)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;/script&gt;&lt;img", page)
        self.assertIn("实际变化 -2", page)
        self.assertIn("检查失败", page)
        self.assertEqual(page.count("</script>"), 1)
        script = page.split("<script>")[1].split("</script>")[0]
        self.assertEqual(script, render_comparison(comparison()).split("<script>")[1].split("</script>")[0])
        digest = b64encode(sha256(script.encode("utf-8")).digest()).decode("ascii")
        self.assertIn(f"script-src 'sha256-{digest}'", page)
        self.assertNotIn("innerHTML", script)
        self.assertNotIn("script src=", page)

    def test_empty_and_unchanged(self):
        report = comparison()
        report["trace_mode"] = "startup"
        for side in ("baseline", "observed"):
            report[side]["record_seconds"] = None
        page = render_comparison(report)
        self.assertIn("启动至应用空闲", page)
        self.assertIn("两轮均未匹配到方法", page)
        self.assertNotIn("请求录制", page)
        page = render_comparison(comparison(comparison_row("still", 5, 5)))
        self.assertIn("0 / 1", page)
        self.assertIn("still()V", page)
        self.assertIn("仅变化", page)
        self.assertIn("没有符合筛选条件", page)


if __name__ == "__main__":
    unittest.main()
