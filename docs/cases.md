# 独立运行 ARM64 SO

目标是让一个 Android 15 ARM64 库在独立的地址空间中完成加载、构造和适用的 JNI 初始化。只提供实际请求的数据。`case run` 不启动 APK、Application、ART Worker 或外部模拟器。需要真实 Java 方法体或系统服务时，先记录未满足的请求，再单独决定是否扩展框架。

## 选对工作目录

| 所在目录 | 在这里做什么 | 保留方式 |
|---|---|---|
| 源码仓库 | 修改通用实现、测试、文档 | Git 版本管理 |
| 仓库外的构建目录 | 编译和 CTest，按版本生成运行套件 | 可以重新构建 |
| 运行套件 | 提供 `duck.py`、Worker、平台库和本指南 | 按版本保留，分析任务只读 |
| 共享输入目录（可选） | 按系统构建版本存放只读库和 JAR | 与任何单例的删除互不影响 |
| 任务根目录 | 创建案例，预览与确认删除 | 每个案例占一个直接子目录 |
| 当前案例目录 | 配置、检查、运行、写结论 | 默认保留，用户决定何时删除 |

用 AI 时只打开本次的案例目录。先读 `AGENTS.md` 和 `reports/`。工具会检查当前目录及创建时的身份，拒绝自动向上搜索、进入同名副本或覆盖原目录。目录规则约束这里列出的命令。对任意编辑器和 shell，需要另外设置写权限或限制工作区。

## 只准备一次

已收到运行套件时直接从校验开始。自行构建需要 Linux x86_64 或 WSL、Python 3.10+、util-linux，以及项目 README 列出的构建依赖。将 `SRC` 和 `AOSP15_ROOT` 指向源码仓库和 Android 15 源码树的绝对路径。下例的 `BASE` 由使用者选在仓库外。推荐 Linux 文件系统。

```sh
BASE="/srv/duckdroid2"
BUILD="$BASE/build-standalone"
KIT="$BASE/standalone"
ROOT="$BASE/cases"
cmake -S "$SRC/code" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDUCKEMU_AOSP15_ROOT="$AOSP15_ROOT" -DDUCKEMU_BUILD_TESTS=ON -DDUCKEMU_ENABLE_TRACE=ON
cmake --build "$BUILD" --parallel 4
ctest --test-dir "$BUILD" --output-on-failure
cmake --install "$BUILD" --component Standalone --prefix "$KIT"
```

示例开启指令跟踪，需要 pkg-config 和 Capstone 5 或更高版本的开发文件。使用动态链接时，运行机器还需要匹配的共享库。省略 `-DDUCKEMU_ENABLE_TRACE=ON` 的全新构建默认关闭该功能，仍可使用普通初始化和离线分析。

`BASE` 可换成自己可写的普通目录。安装只接受新目录。升级时先选择另一个版本目录并分别验证。`SHA256SUMS` 用于检查文件一致性，套件来源需由使用者确认。Worker 使用独立网络与 PID 命名空间。以 root 运行命令时，Worker 降权到 nobody，套件及任务目录的各级父目录须允许其通行，选中的只读文件须可读。普通账号需允许非特权用户命名空间。不要为解决权限问题放开私有主目录，也不要关闭隔离。

```sh
(cd "$KIT" && sha256sum -c --quiet SHA256SUMS)
DUCK="$KIT/duck.py"
python3 -B "$DUCK" case setup "$ROOT"
```

`ROOT` 必须是绝对新路径且父目录已经存在。需要共享输入时，在首次 setup 后面加 `--shared "$BASE/shared"`，选择一个与任务根分开的已有目录。之后在清单中用 `@shared/系统版本/相对路径`。已有任务根直接使用，勿重复 setup。复制或重命名目录后原标识不再适用。迁移时在新根新建案例，拷贝原始输入、配置和需要保留的报告，勿复制目录标识。

## 用真实平台库验证入口

```sh
cd "$ROOT"
python3 -B "$DUCK" case new "平台 日志库" --demo
cd "平台 日志库"
python3 -B "$DUCK" case check
python3 -B "$DUCK" case run
python3 -B "$DUCK" case status
```

`--demo` 选择随套件构建的 ARM64 `liblog.so`。成功时 `worker_exit=0`、`jni_on_load=absent`、`jni_diagnostics=0`、`finish=ok`。此库没有 `JNI_OnLoad`，只验证加载、构造、监控与退出。再次 run 得到全新的目录。状态查询、输入核对与原执行各自有独立的结果。

## 接手已有案例

在指定案例中使用选定套件。Flash 或上下文有限的客户端先读取简报。省略编号时默认选择最近一次运行。用户指定编号时，从第一条查询开始就传 `--run-id`。下例的编号须替换为本案例 `runs/` 下的实际目录名。

```sh
RUN_ID=20250101T120000.000000Z
python3 -B "$DUCK" case status --brief --run-id "$RUN_ID"
```

`--brief` 自动执行 `--verify-inputs` 的核对。它保留套件、案例和所选运行路径，`result` 只列已有的执行状态、退出码、JNI 返回和计数。`next_check` 给出下一项只读核对建议。变化列表及 `directory_scope` 中的每个列表最多展示 3 项，`comparison.omitted` 按字段名给出省略数量。`unavailable` 始终完整保留。简报不限制跟踪采集，不截断原始记录，也不降低目录校验范围。

假设 `changed_directories` 显示 3 项，`comparison.omitted` 中的 `changed_directories` 为 5，代表已确认 8 项路径变化。需要完整列表或原始摘要时保持套件和所选编号一致，使用以下命令。

```sh
python3 -B "$DUCK" case status --verify-inputs --run-id "$RUN_ID"
```

先检查 `case_dir`、`kit` 和 `selected`。`latest` 始终指按编号排序最后的运行，`result` 和 `comparison` 属于 `selected`。`runs` 只统计符合运行编号格式的条目，其他条目数见 `ignored_entries`。指定记录缺失、路径为符号链接、结果目录不符或成功状态与退出码、结束状态、JNI 诊断冲突时，命令报错，不自动换用其他记录。

| `comparison.state` | 已核实的范围 | AI 应如何处理 |
|---|---|---|
| `no_run` | 没有运行记录 | 仅能描述当前资料 |
| `incomplete` | 所选目录没有 `result.json` | 保留该次记录，不能判定通过或失败 |
| `different` | 清单或文件内容至少一处有差异 | 先列变化项，原结论只适用于所选记录 |
| `not_verified` | 两份清单一致，文件内容未核对 | 需要关联当前输入时追加 `--verify-inputs` |
| `unavailable` | 无法完成核对且没有已知差异 | 查看 `unavailable`，当前输入缺失时用 `case check` 查明原因 |
| `match` | 清单、Worker、显式文件和已声明目录依赖一致 | 另查原结果与未声明的目录依赖，注明使用的是历史记录 |

默认只按 JSON 字段比较两份 `case.json`，忽略排版和对象键顺序，保留类型、数组顺序和省略字段的差异。`--verify-inputs` 复用 `case check` 校验和摘要计算。`changed_fields` 与 `changed_inputs` 只列变化的顶层字段名和文件角色，`changed_directories` 列出声明目录内变化的相对路径（见[声明目录依赖](#声明目录依赖)），`[]` 表示比较后未见差异，`null` 表示该项没有比较。即使已有差异，`unavailable` 仍列出无法核对的部分，包括当前或历史清单（`current_manifest`、`run_manifest`）、当前或已记录的文件摘要（`current_inputs`、`recorded_inputs`）以及当前或已记录的目录快照（`current_directories`、`recorded_directories`）。没有结果时 `comparison` 只提供 `state`。

`ok` 和退出码 0 表示查询完成。`result.ok` 仅描述原运行，`result=null` 表示没有结果。`match` 也可能对应一次失败的运行。未声明的目录树、隐式平台依赖、工具脚本和运行时行为未做等价性检查。查询不会执行库、追加运行或更改案例。

## 换成自己的 SO

```sh
cd "$ROOT"
python3 -B "$DUCK" case new "我的样本"
cd "我的样本"
```

把实际库放在 `inputs/target.so`，编辑 `case.json`，使用真实包名。初次只配置已经知道的条件。

```json
{
  "package": "org.example.app",
  "library": "target.so",
  "timeout": 120
}
```

```sh
python3 -B "$DUCK" case check
python3 -B "$DUCK" case run
python3 -B "$DUCK" case status
```

`check` 检查清单、路径、文件及基本 ELF 头，并报告 Worker 和显式输入文件的 SHA-256；声明了 `dependency_dirs` 时同时报告目录快照统计。未声明目录树的内容、实际 DEX 解析、动态依赖、降权后的访问和 JNI 行为需要运行验证。文件路径以 `inputs/` 为基准，禁止宿主绝对路径、符号链接和 `..`。`@platform/liblog.so` 仅供演示。字段名、取值和路径由程序校验，不接受额外的命令行片段。`timeout` 单位为秒，范围 1 至 3600。

## 读取一次运行的 JNI 诊断

在当前案例目录，将 `RUN_ID` 设为 `runs/` 中选定的目录名。下面的命令只读该运行实例，既可用于成功记录，也可用于已结束的失败记录。

```sh
RUN_ID=20250101T120000.000000Z
python3 -B "$DUCK" case jni "$RUN_ID"
```

- `ok` 表示读取和校验成功。`run_ok`、`phase`、`finish` 是该次运行的结果。`jni_on_load` 或 `jni_registered` 为 `null` 时，结果文件没有给出对应值。
- `groups` 按诊断类别、类、成员名、签名、槽号、线程、操作和原因分组。`count` 是次数，`first_line`、`last_line` 是 `stderr.log` 从 1 开始的行号。正常返回空引用不增加诊断。
- `count_source` 优先使用 `result.json` 中的计数。提前失败且缺少此字段时，用清理阶段和结束状态核对 Worker 的 `jni_requests.total`。有摘要时同时检查其格式和计数。来源不一致、缺失计数或日志缺少结束行时查询失败。
- 需要核实异常处理时，在下一次运行前将 `case.json` 的 `jni_trace` 设为 `true`。`exception_events` 中 `before` 和 `after` 表示调用前后的待处理异常状态，1 表示有异常。`field_types` 记录字段类型归属不匹配时的声明类和接收者类。`exception_trace_observed=false` 只表示日志中没有这类事件。请回到同一线程的原始行核对先后顺序，分组无法证明因果关系。日志可能包含敏感信息，请留在案例目录。

## 怎样按需补环境

先看 `stderr.log` 的首个偏差，确认调用者接下来如何处理。每次只变更一个条件，比较新旧 `runs/` 目录中的 `case.json`、`result.json` 和监控事件。没有可靠输入时保留错误。

| 现象 | 先查什么 | 可采用的清单字段及边界 |
|---|---|---|
| libc 或目标库加载失败 | 阶段、库名、ABI、必要符号 | `library_paths` 为有序目录数组。显式 `rom_libc` 会取代默认平台路径，须配套同一系统版本的依赖 |
| 文件或目录操作失败 | 实际客体路径、打开标志、ENOENT、ENOTDIR、EROFS | `filesystem_roots` 按顺序挂载到客体根。`state_dirs` 在新的可写层创建相对目录。mkdir 时检查可写父目录，勿用空文件掩盖读取失败 |
| 找不到应用类 | 类加载器、真实 class_def、异常是否清除 | `dex_loader` 限一个原始标准 DEX 或含连续顶层 classes*.dex 的归档。解析失败和类不存在分别记录 |
| 找不到系统声明 | Android 构建、类名前缀、首个匹配文件 | 在只读根提供 `system/framework/framework.jar` 和按需使用的 `apex/com.android.art/javalib/core-libart.jar`。每份分别取首个匹配项。损坏时修原始输入 |
| 缺设备属性、静态字段 | 字段类型、访问标志、常量是否在 DEX 中、是否已被客体写入 | `property_file` 提供已核实的属性。`dex_strings` 为若干 `[类, 字段, 字符串]`，仅适用已验证的直接静态字符串读取。避免敏感值 |
| 缺包身份或 Context | 同一包和系统的完整绑定顺序、唯一基础包路径、Context 返回记录 | 在 `dex_loader` 基础上追加 `bind_snapshot`。有证据时才加 `dex_context`，值为 `[类, 字段]`。类名采用 JNI 内部形式 |
| 查询本包信息 | 同一原包、原始主 DEX、签名验证记录与实际路径 | `verified_archive` 依赖 `dex_context`，值是 SDK 离线验证产生的事实数据文件。需 OpenSSL 3 Crypto。原包按绑定路径放入只读根 |
| 方法有声明却不能执行 | missing-body、static-mismatch、invalid-receiver、字段接收者类型 | 声明不提供 Java 方法体或系统服务。停止受影响的验收项，记录缺失契约。禁止伪造服务、对象或成功结果 |
| 等待或超时 | 线程事件顺序、等待对象和剩余预算 | 有进展再调整 timeout。`jni_trace` 可设为 true 记录 JNI 请求。`immutable_roots` 只在存在只读根且整个运行期间文件不可变时开启 |

例如，确认确实请求应用 DEX、系统类及某个可写父目录后，可以逐项扩展到以下配置。对应的文件与目录须提前准备。

```json
{
  "package": "org.example.app",
  "library": "target.so",
  "dex_loader": "classes.dex",
  "filesystem_roots": ["android15"],
  "state_dirs": ["data/data/org.example.app"],
  "jni_trace": true,
  "timeout": 120
}
```

`inputs/android15/system/framework/framework.jar` 在客体中对应 `/system/framework/framework.jar`。清单中的字段快照提供字符串，字符串所指的文件仍需挂载。只读根和库搜索目录默认不做整树摘要；需要核对其中部分目录时，用 `dependency_dirs` 声明具体子目录，其余未声明部分仍需另行保存版本清单。

## 声明目录依赖

`library_paths`、`filesystem_roots` 等目录字段只校验目录存在，不记录目录树内容。需要核对其中一部分文件时，在 `case.json` 顶层加入 `dependency_dirs`，只声明真正影响本次判断的子目录：

```json
{
  "package": "org.example.app",
  "library": "target.so",
  "dependency_dirs": ["libs", "@shared/rom15/system/framework"]
}
```

- 每项为 `inputs/` 下的相对目录，`@shared/` 前缀指向共享输入目录。禁止绝对路径、`..`、符号链接、重复或相互包含的目录。该字段只在宿主侧核对，不向 Worker 传参。
- `case check` 扫描声明目录，输出 `dependencies.directories` 中的名称、条目数、字节数与摘要。缺失、不可读、符号链接、特殊文件或不能按 UTF-8 解码的文件名都会使检查失败。
- `case run` 在临时目录写入 `case.json` 和 `dependencies.json`，两者写入完成后才以运行编号发布目录。扫描或写入快照失败时，不会新增可选运行。发布后的执行失败保留原始记录。快照包含相对路径、类型、大小和内容摘要，`result.json` 的 `directory_inputs` 记录快照文件、整体摘要和目录统计。
- `case status --verify-inputs` 先依据历史清单校验快照与统计的类型、目录集合和摘要。历史快照缺失或不一致时，`unavailable` 包含 `recorded_directories`，不使用该快照计算变化。没有声明目录的旧记录照常可读。
- 两份清单可读、目录声明与历史快照校验成功，且至少一份清单声明了目录时，`directory_scope` 中的 `added` 和 `removed` 表示两次声明范围的增减，`compared` 列出共同且已核对的目录，`unreadable` 列出当前无法读取或未通过检查的目录。当前目录无法核对时另报 `current_directories`。已知差异优先保留，`different` 可以伴随非空的 `unavailable`。
- `changed_directories` 每项含 `directory`、`path` 和 `change`（`added`、`removed`、`changed`）。`[]` 表示已核对的目录没有路径变化，`null` 表示未比较任何目录。只修改声明范围外且未作为显式输入的文件不会改变结果。新增目录声明本身不会被误报成历史快照丢失。
- 声明目录会逐文件计算 SHA-256，只声明确实需要的子目录，不要直接指向整套系统树。`match` 仍只覆盖已声明的范围。

## 如何读结果

每次运行写到 `runs/UTC时间/`。`state/` 为一次性客体写层，`monitor/` 是独立的初始化事件，`stdout.log` 与 `stderr.log` 是原始输出。`case.json` 和 `result.json` 保留本次条件和结果。命令退出码 0 表示本次操作成功，1 表示失败，2 表示用法错误。输入检查未通过时不会启动 Worker。

1. 先核对 `worker_exit`，再核对 `jni_on_load`。缺少这个字段表示没有获得该项返回证据。`absent` 表示没有该入口。
2. `jni_registered` 是累计数量，仍需核对每次注册的返回。`jni_diagnostics` 包括客体随后处理的异常。严格模式下非零会使验收失败，即使已经返回有效 JNI 版本。
3. 核对监控同一来源的序号和 `init/finish`，缺少结束记录不能确认完整结束。初始化不覆盖后续方法调用。
4. 把目的、输入来源、第一次偏差、单变量对照、结论及剩余问题写入 `reports/`。遇到通用框架缺陷，在另一个源码会话用可分发的最小用例验证。新套件先跑 demo，再用原案例对照。不要将案例复制进框架。

## AI 分析技能

在选定案例中按[接手已有案例](#接手已有案例)核对所选记录。需要简报时执行 `python3 -B "$DUCK" case status --brief`，指定记录时加 `--run-id`。返回的 `analysis_skill` 是当前套件下 `.agents/skills/duckdroid2-analysis/SKILL.md` 的绝对路径，可交给 AI 只读使用。套件不带该文件时省略此字段。新案例的 `AGENTS.md` 也指向创建时的技能，切换套件后以当前查询为准。旧案例不需要重新创建，状态查询不会改写案例或触发运行。

可直接要求 AI “读取 `analysis_skill` 指向的技能，只核对我指定的两次运行。先列出哪些条件相同，再找一条能区分两种解释的证据。报告实际观察、反例和剩余未知。” 已启用技能发现的环境也可用 `$duckdroid2-analysis`。技能复用 `duck.py`，没有第二套执行命令。

## 跟踪和比较指令

省略 `insn_trace` 时关闭指令记录。使用带跟踪的套件，在 `case.json` 顶层加入 `"insn_trace": {}` 即可开启。省略 `limit` 或设为 `0` 时不限条数，长时间运行前请确认磁盘空间。需要压缩时用 `"insn_trace": {"compression": "gzip"}`，四个文件会追加 `.gz` 扩展名，分析命令按行解压，无需另存副本。压缩不会限制指令数。`timeout` 仍然约束客体初始化时间。Worker 退出后，运行器会读取全部指令，并校验压缩文件的尾部，等待时间随轨迹长度增长。只有在需要短采样时，才用 `"insn_trace": {"limit": 2048}` 最多记录 2048 条。`limit` 只接受 0 至 18446744073709551615 的整数。

缩小范围时，在对象内同时提供 `offset` 和 `size`，分别为相对目标模块基址的字节偏移和字节数。两者都按 4 字节对齐，偏移非负，长度为正。先用 `case check` 检查字段。构建能力和实际映射范围在 `case run` 时验证。

```sh
python3 -B "$DUCK" case check
python3 -B "$DUCK" case run
# 用两次实际生成的目录名替换这两个时间戳
LEFT=runs/第一次时间戳/insn
RIGHT=runs/第二次时间戳/insn
python3 -B "$DUCK" trace summary "$LEFT"
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT"
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --register W0 --register X1
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --register W0 --show-values
```

每次先看 `result.json` 的 Worker 结束状态，再看 `insn_trace` 的 `path`、`lines`、`has_records` 和 `limit_reached`。`lines` 为零表示没有记录到所选范围内的指令。`limit` 为 0 表示不限条数，此时 `limit_reached` 始终为 `false`。达到正数上限时只停止记录，客体继续执行。条数恰好等于上限也会设置 `limit_reached`，仅凭它无法确定还有多少条未记录。初始化失败时可能留下部分轨迹，文件写入失败或被强制中止时不能把文件视为完整记录。

离线命令读取 `insn/code.log` 或 `insn/code.log.gz`，参数传它的父目录。两者同时存在时拒绝自动选择。长轨迹需要留出足够的运行时间和磁盘空间。请在 Worker 结束后核对 gzip 文件尾和 `result.json`，写入中的 gzip 流可能尚未结束。`summary` 统计指令条数、不同偏移数和热点。`branches` 统计分支类指令的出现次数，包含调用和返回，条件分支即使没有跳转也会计入。不同偏移超过 65536 个时，使用 Python 标准库 SQLite 的私有临时数据库分批合并精确计数，结束时自动清理。临时磁盘用量随不同偏移数增长，无法写入时命令失败。`diff` 按记录顺序对比模块内偏移，`--writes` 还对比所有已记录的寄存器写入，或用可重复的 `--register` 指定寄存器。`W0` 与 `X0` 区分。`first_difference.index` 从零开始，类别为 `offset`、`writes` 或 `length`。比较成功时退出码为 0，有无差异看 `equal`。空文件、格式错误、单行超过 4096 字节或读取失败返回 1，用法错误返回 2。

默认只报告发生差异的寄存器名。需要核实算术结果时，加 `--register W0 --show-values`。首个差异为 `writes` 时，`first_difference.values.W0.left` 和 `right` 给出该条指令写入的十六进制值。`null` 表示这一侧没有记录到写入，`"0x0"` 表示写入了零。仅列出显式选择且有差异的寄存器。`--show-values` 必须配合 `--register`，不能配合 `--writes`。首个差异为偏移或长度时没有 `values`。源码仓库 `docs/scalar-vm.md` 提供可复跑的数组运算示例。

用 `--register LR --show-values` 比较链接寄存器时，若首处写入差异包含 `LR`，且至少一侧在 `BL` 或 `BLR` 行记录了 `LR` 写入，差异对象会附带 `call_lr_matches_pc_plus_4`。`left` 和 `right` 分别表示采样值是否等于该侧的 `PC + 4`（按 64 位回绕）。不适用或未记录写入的一侧为 `null`。两侧加载基址不同时，原值可以不同且两侧均为 `true`。`false` 只说明采样值不符，需结合采样时机和 `bl.log` 核对。分线程比较沿用相同规则，差异计数始终按原始值计算。

`reads` 按原日志展示。核对旧记录时留意位域指令的目的寄存器旧值。例如 `lsl w8, w9, #1` 只用 `W9` 计算结果，旧记录可能还列出 `W8`。`lsl w8, w8, #1` 确实读取 `W8`。对于 `CSEL`，还要结合条件判断哪个输入被选中。

比较前自行核对库摘要、跟踪范围、线程顺序和上限。默认按全局序号配对。工具不校正寄存器里的指针，也不从相同偏移推断指令编码相同。只观察到了同一段前缀时，结论只覆盖这段前缀。原始记录可能含私有数据，留在当前案例。另有 `threads.tsv` 记录线程切换，`bl.log` 记录调用指令解析出的区间外目标，`rw.log` 记录访存快照。检查执行是否连续时，按同一线程核对分支、返回的目标和下一条可见 PC。`BR` 和 `RET` 等指令也可能离开区间，不能用调用条数代替全部跨区间转移次数。一条指令可对应多个事件，应按序号合并核对。范围外写入不在其中，历史日志还可能将每条指令截断到八个事件。记录范围和文件语义详见源码仓库的 `docs/runtime-contract.md`。

例如，调用方传入一个指针和长度 32，随后在缓冲区末尾写入零。先核对 `rw.log` 里该次存储的地址和宽度。若附带快照只覆盖末尾 16 字节，就只能核对这 16 字节的内容。记录复制长度、观察到实际写入和验证全部内容是三项独立的检查。

## 按线程比较

两次运行中同一线程的步骤可能相同，线程之间的穿插顺序却不同。例如左侧依次为 A0、B0、A1，右侧为 B0、A0、A1。按全局序号会把 A0 和 B0 配对。加 `--by-thread` 后，工具在两侧依次比较 A0 和 A0、A1 和 A1、B0 和 B0。先确认同一数值 TID 在两次运行中的角色可比。工具不会自动识别角色、重映射 TID 或区分复用同一编号的线程。

```sh
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --by-thread
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --by-thread --writes
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --by-thread --register W0 --show-values
```

| 需要判断什么 | 读取哪些字段 |
|---|---|
| 全局顺序何时不同 | `first_schedule_difference` 给出首个线程号不同的全局序号及两侧 TID。`schedule_differences` 统计对应位置的线程号不同或单侧缺行的条数。实际线程切换次数另从各自切换表统计 |
| 原来逐行比较会看到什么 | `global_first_difference` 与同参数的默认比较一致。`global_offset_differences` 只计两侧都有记录且偏移不同的位置 |
| 对齐后是否仍有差异 | `equal` 表示本次选定的比较项在所有同号线程内均一致。`threads` 按 TID 升序列出各自的 `left_instructions`、`right_instructions`、偏移不同条数 `offset_differences` 和单侧多出的条数 `unpaired` |
| 写入从哪里开始不同 | `write_differences` 只统计同偏移且所选写入有差异的指令条数。未开启写入比较时为 `null`。每线程的 `first_difference.index` 是线程内序号，`left_index` 与 `right_index` 是两侧原始全局序号，缺行一侧为 `null`。所有序号从零起算 |

此模式要求每个目录都有 `threads.tsv` 或 `threads.tsv.gz`，压缩方式与该目录的指令文件相同。两侧目录可使用不同压缩方式。切换表必须从序号零开始，标记严格递增且不能超出指令范围。每个后续标记必须切换到不同的 TID。小幅错位只缓存尚未配对的记录。积压达到整块时使用私有临时 SQLite 数据库，已消费的块可复用，结束时自动清理。临时空间不足会报错。两侧文件均检查至末尾，格式检查无法识别所有整行缺失，仍需核对运行清单。

## 保留或删除

保留无需操作。删除从任务根进行。先看下列命令返回的 `case_dir`、`files`、`bytes` 和 `confirm`。

```sh
cd "$ROOT"
python3 -B "$DUCK" case remove "平台 日志库"
```

只有明确要永久删除本例的输入、所有运行和报告时才执行 `python3 -B "$DUCK" case remove "平台 日志库" --confirm "本次预览返回的确认码"`。内容变化后重新预览。忙碌、身份不符、链接或挂载点等情况会拒绝删除。运行套件、共享输入和相邻案例不随本例删除。确认码用于避免误操作，不能替代用户的删除授权。
