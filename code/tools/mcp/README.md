# MCP 的 Android 15 部署与模拟安装

## 部署系统

在 Linux x86-64 或 WSL 中使用同一构建目录的 `duckemu_mcp`、`duckemu_worker` 和 `mcp/`，需要 Python 3.10 以上和 Android SDK 经典版 `aapt`。将 `BIN` 设为构建目录或运行包根目录。部署目录应位于支持符号链接、文件锁和执行权限的 Linux 文件系统，且独立于输入目录。

| 变量 | 输入 |
| --- | --- |
| `SYSTEM_ROOT` | Android 15 ARM64 用户态根目录，保留 `system`、展开的 `apex`、`linkerconfig`、配套分区及符号链接 |
| `HOST_APP` | 框架辅助模块根目录，运行包提供 `$BIN/host-app`，包含 `system/framework/duck-host.jar` 和 `system/lib64/libduckframeworkjni.so` |
| `BCP` | 同一系统的单行 BOOTCLASSPATH 文件，以冒号分隔客体绝对路径，不含变量名 |
| `AAPT` | 经典版 `aapt` 可执行文件，WSL 也可指定已挂载的 Windows `aapt.exe` |
| `ENV_DIR` | 首次部署时尚不存在的目录，应用安装后保持目录位置不变 |

~~~sh
python3 -B "$BIN/mcp/apk_install.py" deploy --system-root "$SYSTEM_ROOT" \
  --host-app "$HOST_APP" --bootclasspath "$BCP" --aapt "$AAPT" --output "$ENV_DIR"
python3 -B "$BIN/mcp/apk_install.py" check --environment "$ENV_DIR"
"$BIN/duckemu_mcp" --android-env "$ENV_DIR"
~~~

`deploy` 一次性复制用户态分区和辅助模块，在同一文件系统内校验后发布目录。输入须包含当前系统生成的 `/linkerconfig/ld.config.txt`、`/linkerconfig/com.android.art/ld.config.txt`。宿主合并两份配置的选择规则与命名空间，供 ART 和系统可执行文件使用。客体保留原配置。启动服务和准备应用时按 `environment.json` 核对版本、关键 ELF、框架资源、引导 JAR、配置及辅助模块的摘要。校验限于清单所列文件。请保持系统树只读，升级时使用新的部署目录。

挂接和完整 Application 入口的默认方法观测依赖同版 ART 的 `/apex/com.android.art/lib64/libopenjdkjvmti.so` 及配套的 `duck-host.jar`、`libduckframeworkjni.so`。部署清单未单独校验此插件。插件加载失败可能在进入 Java 前中断启动。

### ART 属性

新部署从 `/system/build.prop` 开始，按 Android 15 `PropertyLoadBootDefaults` 的静态分区顺序读取 `system_ext`、`system_dlkm`、`vendor`、`vendor_dlkm`、`odm_dlkm`、`odm`、`product`。保留系统文件，只追加六项 [ART 堆参数](../art/README.md#runtime-contract)和 `ro.dalvik.vm.enable_uffd_gc` 在其余分区中的最终赋值。同名属性由后读到的值覆盖。没有附加值时沿用系统文件。

`system_ext`、`odm`、`product` 优先读取 `etc/build.prop`。缺失时依次检查 `default.prop`、`build.prop`，仅支持未指定分区 SDK 或 SDK 分别不超过 30、28、30 的旧布局。附加属性文件必须为普通文件，包含 `import` 指令时部署失败。这里只处理静态文件，不执行完整的 init 属性服务、SELinux 权限判定或运行期属性更新。

`deploy` 在部署根目录生成只读的 `art-runtime.prop`，供平台权限导出与已安装应用使用。格式 2 的 `environment.json` 用 `system.art_property_sources` 记录来源顺序，`sha256` 记录来源摘要，`art_runtime_sha256` 记录生成文件摘要。`check` 重新计算文件内容并核对清单。旧格式 1 和没有上述字段的格式 2 继续只读 `root/system/build.prop`，如出现未登记的 `art-runtime.prop` 则校验失败。要应用分区参数，请部署到新目录。

### 平台权限定义

`deploy` 会启动运行包中的 `duckemu_worker`，用部署目录内的 Android 15 ART 解析 `framework-res.apk`。执行源码目录下的脚本时，使用 `--worker "$BIN/duckemu_worker"` 指定同一版本的 Worker。导出不需要 APK 或网络，首次部署需要等待 ART 完成。导出限时 360 秒，失败时保留错误原因并清理临时目录。目标目录必须尚不存在。

格式 2 的 `environment.json` 将 `host-app/system/framework/duck-permissions.bin`、实际存在的四个分区配置文件 `/{system,system_ext,product,vendor}/etc/aconfig_flags.pb` 与 ROM、启动 JAR 和辅助模块一起校验。权限表由部署工具生成，请勿放进系统输入树。表缺失、损坏或分区配置增删改时，`check`、服务启动和准备应用会报错。更换 ROM 或辅助模块时，请从同一套输入重新部署到新目录。

格式 1 的已有环境可继续使用，不能直接向其中复制权限表。当前辅助模块在没有预生成表时从应用 Context 解析系统归档，日志为 `DUCK_ART_PLATFORM_PERMISSIONS source=archive`。使用部署表时为 `source=deployment`。旧辅助模块的日志和能力以其自身版本为准。

## 由模型发起安装

首次安装时，向 `dd_case_prepare` 传入基础 APK 的宿主路径 `apk`。WSL 下可传入 `E:/Apps/示例.apk` 这样的 Windows 路径。重开时用 `installation_id` 替代 `apk`。

| `entry` | `library` | 加载方式 |
| --- | --- | --- |
| `library`（默认） | 必填，标准库或精确的 `assets/` 成员 | 框架初始化指定库 |
| `attach` | 可省略，指定时接受标准库或精确的 `assets/` 成员 | 应用自行加载，挂接后跳过 `onCreate()` |
| `application` | 可省略，指定时仅接受标准库 | 应用自行加载，框架调用 `onCreate()` |

使用 `attach` 或 `application` 时，省略 `library` 仍会执行安装校验，响应中的 `installation.target` 为 JSON `null`。传入 `library` 时会校验指定成员，空字符串和 `null` 均为无效参数。选库不改变原生库布局或搜索路径。

以下示例使用默认入口，每行是一次 `tools/call` 的 `params`。

~~~jsonl
{"name":"dd_case_list","arguments":{}}
{"name":"dd_case_prepare","arguments":{"case":"installed_art","world":"lib","apk":"/work/示例.apk","library":"libexample.so"}}
{"name":"dd_case_run","arguments":{"world":"lib","include_acceptance":true}}
{"name":"dd_case_overview","arguments":{"world":"lib","include_java":true,"include_fault":true,"include_acceptance":true}}
{"name":"dd_case_destroy","arguments":{"world":"lib"}}
~~~

`dd_case_prepare` 完成安装即可读取 `installation`，此时 `art_state=deferred`。只查路径时可直接销毁运行实例。每个运行实例只执行一次 `dd_case_run`。换目标或入口前请先销毁，再按安装 ID 准备。

### 分页查看 Java 记录

`--android-env` 模式在 `dd_case_prepare` 时为每个运行实例创建独立记录。查看准备响应中的 `java_history` 即可知道文件名和容量。运行后可从 `dd_case_run` 的响应或 `error.detail` 读取更新后的摘要，也可以直接用 `dd_case_overview` 复查，无需请求故障信息。读取记录不会启动 ART 或执行客体代码。

在上例销毁 `lib` 前，可执行第一条请求。其余请求适用于下文的 `ctx` 挂接实例，须在销毁该实例前执行。

~~~jsonl
{"name":"dd_java_history","arguments":{"world":"lib","stream":"calls","count":"64"}}
{"name":"dd_java_history","arguments":{"world":"ctx","stream":"calls","offset":"0","count":"64"}}
{"name":"dd_java_history","arguments":{"world":"ctx","stream":"methods","count":"128"}}
{"name":"dd_java_history","arguments":{"world":"ctx","stream":"vm","count":"64"}}
{"name":"dd_java_history","arguments":{"world":"ctx","stream":"runtime","count":"128"}}
{"name":"dd_java_history","arguments":{"world":"ctx","stream":"vm","before":"end","count":"16"}}
~~~

`world` 默认是 `emu`。`stream` 默认是 `calls`。`offset` 和 `count` 均用字符串表示，默认分别是 `"0"` 和 `"64"`。每页最多 256 行，读取窗口为 256 KiB。将响应里的 `next_offset` 原样传给同一实例、同一记录流的下一次请求。它是字节位置，必须落在行边界。`null` 表示已读到当前记录末尾。页内 `source` 提供所选文件的摘要。

四种流都可以从末尾查询。先传 `before="end"`，再把响应的 `previous_before` 原样传给 `before`，直到它为 `null`。十进制字节游标不包含游标所在行。每页仍按文件顺序返回。`before` 与 `offset` 互斥。末页跳过未换行的残片并返回 `trailing_bytes`。若读取窗口内无法确定任何完整行且窗口之前还有记录，返回 `CASE_FAILED`。

| `stream` | `rows` 中的内容 | 适用入口 |
| --- | --- | --- |
| `calls` | JSON 对象，含流内序号 `seq`、宿主接收序号 `receive_seq`、相对于建档的时间 `elapsed_us`、宿主接收时间 `mono_us`、阶段或来源 `phase`、线程 `tid`、调用号 `call_id`、方法 `method` 和事件 `event` | 所有部署入口 |
| `methods` | 制表符分隔的 ART 方法事件字符串，列名见同页 `header`。每条记录包含类名、方法名和签名，不含实参和返回值 | 默认用于 `attach` 和 `application`。没有该流时返回 `NOT_EXPOSED` |
| `vm` | JSON 对象，记录类准备、异常抛出、进入 Java 捕获处理器以及 DEX 打开和原生库加载方法的进入与退出 | 与 `methods` 同时提供。没有该流时返回 `NOT_EXPOSED` |
| `runtime` | `monitor.file` 中的框架事件 TSV 行，`header` 单独返回。文件名和读取时的字节数见 `source.file` 与 `source.bytes` | 所有部署入口 |

在 `calls` 中用 `phase` 和 `call_id` 配对同一次调用。`call` 含 `args`，`return` 含 `result`，`throw` 记录异常，`error` 表示后端请求失败。只看到调用时不能推断返回值。`framework`、`self_check`、`attach`、`on_create`、`session` 描述调用开始时的阶段。服务端写回的值和客户端实际使用的值应分别核对。`jni` 记录宿主与 ART 的协议交互，`tid=0` 表示未提供线程号。请求只有操作、参数数量和可报告的成员信息，响应按可用范围列出状态、空值、布尔值、对象编号等。`status=ok` 仅表示收到相应协议标签。

`java_history.calls.pairing` 分为 `service`（服务调用）、`dex`（方法事件）和 `jni`（ART 协议交互）。各组分别统计 `entered`、`returned`、`thrown`、`errors`。配对时还核对线程、方法和双方都有的签名及上下文编号。`unmatched` 按进入顺序从新到旧列出最多八项。用 `seq` 回查完整行，过长的阶段名和方法名会从摘要省略。

每组最多跟踪 512 个未结束调用。`unmatched_count` 包含已从配对表淘汰的 `evicted` 项。`unmatched_exits` 统计找不到对应进入的退出事件。收到重复的活动编号、无效记录、孤立退出或发生丢弃、淘汰时，检查组内和总表的 `pairing_incomplete`。无法分类的记录影响总表。尚未退出的调用可以仍在执行，单凭未配对记录无法判定异常或终止原因。

要查应用方法的返回值，请在 `stream=calls` 的响应行中筛选 `phase=dex`。这类行来自 Java 虚拟机工具接口（JVMTI），按方法声明类的加载器筛选，包含由非引导类加载器加载的库代码。用 `method` 和 `signature` 区分重载，按 `call_id` 配对。非零 `parent_call_id` 指向同一线程上最近的受观察调用，中间可能有未记录的系统方法。该编号不能关联服务调用或 ART 方法 TSV。

`args` 最多记录六个显式参数。返回值 `result` 区分 `null`、`{"type":"void"}`、基本类型和对象摘要。`long` 的十进制值是字符串，浮点数还保留位模式。引用提供可取得的类型、身份哈希和字符串或数组长度。对于限定在安装与数据目录内的短 ASCII 路径以及共享库文件名，额外保留 `value`。其余字符串和数组元素不写入。`native` 记录虚拟机报告的原生方法标志。`throw` 表示异常展开，不含异常对象。`unavailable` 说明某项数据无法取得。

在准备、运行、失败详情和普通概览中核对 `java_history.dex`。有 `methods` 流时才提供此对象。`observer` 从 `not_observed` 变为 `requested`，收到初始化结果后为 `enabled` 或 `unavailable`。`entered`、`returned`、`unwound` 分别统计写入成功的 DEX 调用、正常返回、异常展开。`unavailable_results` 是 `result` 中含 `unavailable` 的返回记录数。初始化成功不保证事件完整。

查询 `stream=vm` 时，每行都有 `phase=vm`、`event`、`tid`、`parent_call_id`、`seq`、`elapsed_us` 和 `mono_us`。非零 `parent_call_id` 对应同一线程当时最内层的受观察 DEX 调用，可在 `calls` 中按 `phase=dex` 和 `call_id` 查找。零表示没有记录到这样的调用。`seq` 仅在流内编号。按 `receive_seq` 合并同一运行实例的 `calls` 和 `vm`，可得到宿主保存两种记录的顺序。序号连续只说明已写入记录的顺序连续，无法排除传输前丢失或写入失败。

| `event` | 如何解读 |
| --- | --- |
| `class_prepare` | `class` 是非引导类加载器所定义类的二进制名，可能来自应用、依赖库或动态代理。`loader_hash` 是定义加载器的身份哈希，可能重合。类已准备不代表已执行初始化。 |
| `exception` | `exception` 是抛出的异常类型，`method` 和 `signature` 标识抛出位置所属方法。`predicted_catch` 表示 ART 是否预测到兼容的 Java 捕获位置。它不能确认异常是否实际被捕获。可选的 `lookup_class` 是 `BaseDexClassLoader.findClass(String)` 抛出类查找异常时，从参数寄存器读到的类名。 |
| `exception_catch` | ART 报告进入 Java 捕获处理器。`exception` 是异常类型，`method` 和 `signature` 标识处理方法。该事件不含 `predicted_catch` 或 `lookup_class`。 |
| `dex_open` | 进入 `dalvik.system.DexFile.openDexFileNative` 或 `openInMemoryDexFilesNative`。查看 `method` 和 `signature`，用正整数 `open_id` 查找对应的 `dex_exit`。 |
| `dex_exit` | `outcome` 为 `returned` 表示返回非空引用，`null` 表示返回空引用，`throw` 表示异常退出。缺少退出记录时结果未知。 |
| `native_load`、`native_exit` | `java.lang.Runtime.nativeLoad` 的进入与退出。同样按 `open_id` 配对，`outcome` 沿用上述含义。`null` 表示正常返回空引用，`returned` 只表示返回非空引用，不记录返回文本。 |

抛出和捕获事件的可选 `dex_pc` 标识各自方法内的 DEX 位置，以 16 位代码单元计数，0 有效。原生帧和未知位置省略该字段。事件不含异常对象标识，不能仅凭线程和类型逐一配对。进入处理器后仍可能再次抛出。使用包含该回调的 `libduckframeworkjni.so` 重新部署后才能观察捕获事件，旧部署的计数为零不能证明没有捕获。

`java_history.vm` 和 `vm` 页内的 `source` 在文件摘要中分别给出 `class_prepare`、`exception`、`exception_catch`、`dex_open`、`dex_exit`、`native_load`、`native_exit` 的记录条数。观察从创建 LoadedApk 之前开始。将初次装载与挂接期间的打开事件分开统计。此流只记录启动窗口内的事件元数据，不采集加载路径、文件内容、返回文本或异常消息。打开调用与类准备之间没有一一对应关系。单条事件或某个计数为零都不足以确认或排除特定 DEX 的解密、装载或执行。

定位一次缺少返回的加载时，先查 `java_history.vm.unmatched`。它按进入顺序从新到旧列出最近八项，`unmatched_count` 为未配对进入总数，`unmatched_exits` 为未配对退出总数。`evicted` 是已从进入记录表淘汰的数量，计入 `unmatched_count`。若 `pairing_incomplete=true`，请同时检查无效包、丢弃行、重复编号与配对容量。正在运行的实例也可以有未配对进入。

1. 用 `tid` 和 `parent_call_id` 在 `calls` 中找同线程 `phase=dex` 的上层调用。加载入口可选的 `parent_dex_pc` 指向该方法的 DEX 指令位置，以 16 位代码单元计数，零是有效位置。
2. 用同线程的正整数 `enclosing_open_id` 关联 `vm` 中的 `open_id`。DEX 方法、服务调用、类准备和异常均可带此字段。嵌套加载的进入和退出指向外层加载。
3. 正值只说明事件发生在同线程的加载期间，不能证明直接调用。零表示没有可用的外层加载编号。字段缺失时保留未知，不按相邻时间或相同父调用推断。

服务端在 `$ENV_DIR/analysis/` 下保留每次准备的 `java-XXXXXX.jsonl`。启用方法跟踪时另有同名 `.tsv` 和独立的 `vm-*.jsonl`。目录自动创建，已有目录须归当前服务用户所有且不允许组或其他用户访问。销毁实例后仍可直接读取文件，MCP 不再提供该实例的分页查询。请按需清理已结束实例的记录。

`java_history.calls` 和 `java_history.vm` 各限 16 MiB，`java_history.methods` 限 128 MiB。各文件摘要提供 `file`、`rows`、`bytes`、`limit_bytes`、`capped`、`dropped` 和 `write_errno`。另查 `java_history.invalid_packets` 核对无效事件包数量。达到容量上限、写入失败或客体提前退出时，保留下来的记录可能不完整。

### 按需初始化单个目标库

`--android-env` 下省略 `entry` 等同于 `"entry":"library"`。服务在同一运行实例中加载系统 libc 和指定目标，按需解析依赖并执行库的初始化逻辑。首次需要 Java 后端时才启动 ART。配套的 `duck-host.jar` 通过 Android 15 的 `AndroidRuntime.startReg` 注册框架 JNI，使用引导类路径和安装 APK 的 DEX。更换辅助模块后须用同一版本的运行包重新部署到新目录。没有后端请求时 `art_starts` 和 `art_requests` 都是 0。该入口不执行 Application 的创建、挂接或 `onCreate()`，不会在缺少数据时切换入口。`dd_application_context` 返回 `NOT_EXPOSED`。

仅 `entry=library` 接受 `library_context`，准备、执行和故障详情记录选中的模式。

- `none` 为默认值，仅使用引导类路径和安装 APK 的 DEX，不创建 ActivityThread 或包 Context。
- `bind` 在首次启动 ART 时额外创建 ActivityThread、绑定信息和包 Context。此时 `ActivityThread.currentApplication()` 仍为空。由应用自身在挂接时写入的字段和创建的文件不会自动出现。没有 Java 请求时，两种模式都不启动 ART。

在 `dd_case_prepare` 中设置 `"library_monitor": true` 可把单库所在的原生运行实例及其派生进程接入同一个 `art-XXXXXX.tsv`，也可经 `dd_java_history` 的 `stream=runtime` 读取。仅 `entry=library` 接受此布尔选项，默认关闭。开启后不再自动创建子进程的原始系统调用日志，`processes[].trace_paths` 可以为空。监控会增加同步写入开销，时间敏感的结果应与关闭监控的运行对照。

单库的记录使用 `source=mcp`，独立 ART 后端使用 `source=worker`。两边的 PID、映像编号和管道编号可能重复。原生监控开启时，`monitor.mcp_images` 和 `monitor.mcp_syscalls` 分别统计本地映像和已发布的系统调用，含派生进程。`dd_syscalls` 仍只提供主实例的历史。按[运行时契约](../../../docs/runtime-contract.md#java-挂接采样与方法跟踪)关联管道创建、挂起、读写结果和进程回收。

| `library` 示例 | 查找范围 |
| --- | --- |
| `libexample.so` 或 `lib/arm64-v8a/libexample.so` | 仅匹配标准 ARM64 库目录。裸名不会搜索 assets。 |
| `assets/libexample.so` | 仅匹配基础 APK 的 `assets/` 直接子文件。须使用完整成员名，不扫描子目录。 |

assets 目标须为唯一的 ARM64 ELF 共享库，使用 ZIP32、未加密、无压缩或 Deflate 压缩，解压后最多 128 MiB。运行时只读访问已安装的 `base.apk` 中的指定成员。该成员不会复制进原生库目录、加入搜索路径或列入 `dd_installation_list` 的库名列表。安装响应中 `target.name` 只含文件名，`target.apk_member` 保留精确成员路径。

- `target_constructors.planned` 为本次收集到的目标库构造回调数，`completed` 只计正常完成的回调。两者均排除依赖库。回调数可能与 ELF 初始化数组槽数不同。
- `jni_on_load` 的 `not_reached` 表示未到入口查找阶段，`not_found` 表示未找到入口，`requested` 表示已请求调用但未取得正常结果，`returned` 表示取得了返回值。仅 `returned` 时 `jni_on_load_result` 为有符号整数，含 `JNI_ERR` 的 `-1`。其余情况为 `null`，包括调用以未处理的 Java 异常结束。
- `native_load_succeeded` 表示目标加载操作成功，包括对已返回 JNI 版本的检查。成功时才提供 `jni_on_load_version`。`library_initialized=true` 表示目标加载和严格 JNI 检查通过。`application_ready=false` 表明没有启动应用。`jni_on_load_version` 为库返回的版本，没有该入口时为 `null`。`jni_registered` 统计注册的 Native 方法数。
- `java_demand` 统计本次实际发往 ART 后端的操作，`operations` 按操作分组，`first_operation` 和 `first_class` 记录首个请求及可报告的类名。没有请求时两者均为 `null`。`total` 等于各操作次数之和，也等于 `ok`、`missing`、`unsupported`、`thrown`、`errors`、`transport_failures`、`invalid_replies` 之和。成功会话的 `art_requests` 另计每次 ART 启动的一次握手。仅在本地完成的 JNI 操作不计入后端请求。
- `java_demand.data_requests` 保留前 16 项得到 ok 响应的方法调用、构造和字段读取的成员信息。省略数见 `java_demand.omitted_data_requests`。ok 仅表示协议响应标签。显式空引用另带 `returned_null=true`，不记录具体值。
- `java_demand.issues` 按响应顺序保留非 ok 请求的序号、操作、可报告的类名、成员、签名和结果类型。序号按请求发出顺序从 1 开始，不含握手。超过 8 项时保留前 7 项和最新一项，省略数见 `java_demand.omitted_issues`。预览不包含实参、对象 ID 或返回值。协议返回 missing、thrown 或 error 需结合最终加载结果解释，单独的查询未命中不能确定终止原因。
- `jni_diagnostics` 和 `jni_requests` 描述严格 JNI 诊断。初始化失败时查看 `error.detail.step` 的 `libc`、`target` 或 `validate`，并核对失败详情。销毁前用 `dd_case_overview` 加 `include_fault=true` 复查 `library_result`。加 `include_acceptance=true` 查看 `acceptance.library_initialization`，此入口的 `context_identity` 始终为 `not_run`。

### 给单库提供 Java 输入

当原始 Java 方法读取由调用方准备的静态字段时，在 `dd_case_prepare` 中声明字段名。先确认字段的实际来源和类型。以下示例假设 APK 自身声明了 `example.Inputs`，含三个初始为空的静态字段。

~~~json
{
  "case": "installed_art",
  "entry": "library",
  "apk": "/work/示例.apk",
  "library": "assets/libexample.so",
  "library_context": "bind",
  "library_inputs": {
    "class": "example.Inputs",
    "context": "base",
    "path": "fileName",
    "directory": "parent",
    "asset_copy": "libs/libexample.so"
  }
}
~~~

`class` 使用点分二进制类名，嵌套类保留 `$`。三个字段名至少指定一个，不能重复。类名和字段名只接受 ASCII 字母、数字、下划线和 `$`，点仅用于类名分隔。字段必须由该类声明、静态、非 final、非合成，执行类初始化后值仍为 null。绑定会修改本次会话的字段。getter 的实际逻辑和返回值由原始 DEX 决定。

| 输入 | 字段声明类型 | 来源 |
|---|---|---|
| `context` | `android.content.Context` | 当前会话绑定的包 Context |
| `path` | `java.lang.String` | 选定文件的客体路径 |
| `directory` | `java.lang.String` | 同一文件的父目录 |

`path` 和 `directory` 需要 Java 可见的普通文件。对于 assets 成员，显式给出 `asset_copy`，格式为单层目录和库文件名 `DIR/libNAME.so`。准备阶段把已验证的同一成员复制到应用私有数据目录，返回 `installation.target.private_copy`。已有副本必须为独占、内容相同的普通文件。副本随安装保留，不覆盖冲突文件，不加入库搜索路径。宿主从原 APK 成员加载目标。仅提供 Context 时省略 `asset_copy`。存放在 APK 内的标准库暂不支持文件路径输入。

指定输入会在目标加载前启动 ART。在 `dd_case_run` 返回或 `error.detail` 中核对 `library_inputs_bound`。字段检查和回读成功时该值为 true，JNI 初始化结果另见 `jni_on_load_result`。输入失败时 `step=library_inputs`，该实例不再尝试载入目标。记录中的 `library-inputs` 是框架发起的一次准备请求。原始 Java 方法返回同一输入引用时，工作进程的标准错误流会记录 `DUCK_ART_LIBRARY_INPUT_RETURN` 与来源，不输出值。

### 只挂接 Application

应用需要在 `attachBaseContext()` 内访问 APK 和私有目录时，选用 `entry=attach`。先将配套的工具和 `duck-host.jar` 部署到新目录。下例只传 APK，不指定目标库。

~~~jsonl
{"name":"dd_case_prepare","arguments":{"case":"installed_art","world":"ctx","apk":"/work/示例.apk","entry":"attach"}}
{"name":"dd_case_run","arguments":{"world":"ctx","include_acceptance":true}}
{"name":"dd_application_context","arguments":{"world":"ctx"}}
{"name":"dd_case_overview","arguments":{"world":"ctx","include_java":true,"include_fault":true}}
{"name":"dd_case_destroy","arguments":{"world":"ctx"}}
~~~

如需校验 APK 中的指定成员，可在准备请求中加入 `"library":"assets/libexample.so"`。运行时由 Android 15 的 `LoadedApk` 和组件工厂创建 Application，应用在挂接期间可以使用传入的 Context 读取 `getAssets()`、`getFilesDir()` 和 `getDir()`。框架不预写应用的私有文件，不额外装载选中的库，也不调用 `Instrumentation.onCreate()` 或 `Application.onCreate()`。只在 `onCreate()` 中执行的逻辑需要另选 `entry=application`。挂接入口每次重新解析 APK，不使用 `package.cache`。

成功时 `application_attached=true`、`application_ready=false`、`same_context=true`。请求验收结果时，`acceptance.scope=application_attach`，身份通过只说明 Context 重复查询一致且与安装记录相符。目标库是否执行、文件是否写入须分别核实。挂接中途失败时，先读取 `error.detail` 和概览，随后销毁实例。按 `installation_id` 重开会保留已写入的应用数据。

部署模式默认在 `$ENV_DIR/analysis/art-XXXXXX.tsv` 中保留 [ART Worker 文件操作](../art/README.md#application-file-io) 等框架事件。准备和普通概览返回 `monitor.directory="analysis"` 及 `monitor.file`。在 `--android-env "$ENV_DIR"` 后加 `--art-monitor "$LOG_DIR"` 可改用已有的可写目录，响应仅提供文件名，不回传宿主路径。文件在实例销毁后保留，没有总大小上限。

启用运行监控后，`scheduler / execution_wait_us` 记录宿主线程在客体调度循环中请求执行锁至取得锁的时间。用 `image`、`pid` 和 `tid` 确认线程。`status=first` 为该线程首次取得执行锁，之后只记录等待至少 100 毫秒的轮次，标为 `slow`。`value` 的单位为微秒，使用宿主单调时钟。计时不含客体系统调用的睡眠、拿锁后的退出回收及客体执行时间。线程可能在取得锁后发现停止请求，因此该记录不能证明客体已执行指令。尚未取得锁的等待没有完成记录。

在 `source=worker` 的记录中按同一 `image` 和 `related` 关联 `svc`、`app_path`、`app_file` 和 `app_transfer`。按路径编号核对已分类文件的打开、读写、关闭及目录创建。成功的排他创建标记为 `create_exclusive`。普通 `openat` 成功不能证明新建了文件。日志保留操作结果和字节数，不含原始文件内容。通过 `dd_java_history` 的 `stream=runtime` 分页读取。这份记录独立于 `scope=mcp_instance_only` 的系统调用摘要。

`runtime`、`calls` 和 `vm` 的 `mono_us` 使用同一宿主单调时钟，可按微秒值查找相邻事件。`calls` 和 `vm` 均以宿主收到事件的时间为准。协议传输、缓冲和并发会影响顺序，不能仅靠时间相邻判断哪个方法发起了文件操作。ART 的 `clock_us` 使用单独的时钟。

### 显式启动 Application

需要框架调用应用的 `onCreate()` 时，在 `dd_case_prepare` 中选择 `entry=application`。如需校验标准库，可在准备请求中加入 `"library":"libexample.so"`。应用实际加载了哪些库须另查运行记录。`entry` 仅适用于 `--android-env`，固定安装的 `--installed-art` 仍按其原有配置启动。

~~~jsonl
{"name":"dd_case_prepare","arguments":{"case":"installed_art","world":"app","apk":"/work/示例.apk","entry":"application"}}
{"name":"dd_case_run","arguments":{"world":"app","include_acceptance":true}}
{"name":"dd_application_context","arguments":{"world":"app"}}
{"name":"dd_case_destroy","arguments":{"world":"app"}}
~~~

以下身份、权限、Provider 和启动记录查询均适用于挂接和完整 Application 入口。请在销毁运行实例前完成查询。

### 启动后核对身份与路径

`dd_case_run.installed_context` 与 `dd_application_context` 从运行中的 Android Context 和 ApplicationInfo 读取下列信息。后续查询可再次核对当前值。

| 响应字段 | 核对方式 |
| --- | --- |
| `package_name`、`source_dir` | 分别核对 Context 的包名、代码路径与 ApplicationInfo 中的字段。 |
| `uid` | 核对 `ApplicationInfo.uid` 与 `Process.myUid()`，在部署模式下还须与 `installation.uid` 相等。启动时 Android PackageManager 客户端还会按包名查 UID，再按 UID 反查当前包。 |
| `public_source_dir`、`credential_protected_data_dir`、`device_protected_data_dir`、`native_library_dir` | 从 ApplicationInfo 读取。部署模式下核对安装记录的公开路径、凭据加密目录（CE）、设备加密目录（DE）及原生库目录。 |
| `data_dir`、`is_device_protected_storage` | 当前 ApplicationInfo 的默认目录必须与 Context 的存储模式相符。模式为真时取 DE，为假时取 CE。安装回执的 `installation.data_dir` 始终表示 CE。 |

安装字段不一致时返回 `CASE_FAILED`，`error.detail` 包含 `step=verify_installation`、`field`、`expected` 和 `actual`。失败后销毁运行实例再处理。每个进程仅能反查当前安装的包，未知 UID 返回 `null`。请用 `installation_id` 重新打开应用。

运行包与系统部署目录需要使用配套的 `host-app`。更新 Java 辅助模块时请用新运行包中的 `host-app` 和同版本系统输入重新部署到独立目录并检查清单。已有安装记录包含宿主绝对路径，不能直接迁移到不同的安装根目录。

### 查询当前应用的权限

在 `dd_case_run` 成功后，给 `dd_application_context` 传入一个权限名。省略时响应中没有 `permission_check`。

~~~json
{"name":"dd_application_context","arguments":{"world":"app","permission":"android.permission.INTERNET"}}
~~~

如果当前应用声明了 `INTERNET` 并按平台普通权限获准，原响应中会增加 `"permission_check":{"name":"android.permission.INTERNET","granted":true}`。值来自同一个 Context 的 `checkSelfPermission`，应用可以重写该方法。拒绝时 `granted=false`，调用异常或结果无效时返回 `CASE_FAILED`。权限名须为非空字符串，最多 1024 个 UTF-8 字节，不能含 ASCII 空格、控制字符或 DEL。参数无效时返回 `BAD_ARGUMENT`。

应用启动时，将平台权限定义与当前 APK 声明的权限及有效请求列表结合，按用户 0、默认设备、新安装普通应用处理。只授予已请求的普通权限，其定义来自平台或当前 APK。没有用户授权记录、签名授权或设备策略。应用可查询 AppOps（应用操作管理）的包归属和默认模式。`MODE_ALLOWED` 与权限获准是两项独立结果，两者都不能证明硬件或网络可用。

### 按 authority 查询当前安装的 Provider

在 `dd_case_run` 成功后，可以单独传入一个 Provider 的 `authority`，也可以同时查询权限。

~~~json
{"name":"dd_application_context","arguments":{"world":"app","provider_authority":"org.duckdroid.art.probe"}}
~~~

运行时调用当前 Context 的 `getPackageManager().resolveContentProvider(authority, 0)`。命中时，响应增加 `provider_info`，内容为 `ProviderInfo` 中的包名、组件类名和 authority。例如下方结果来自带自定义组件工厂的测试包。

~~~json
{"provider_info":{"package_name":"org.duckdroid.art","name":"android.content.SearchRecentSuggestionsProvider","authority":"org.duckdroid.art.probe"}}
~~~

参数为单个名称，区分大小写，长度为 1 至 1024 个 UTF-8 字节。不能含 ASCII 空格、控制字符、DEL 或 `;@:/?#`。传入 URI、用户前缀或多个名称会返回 `BAD_ARGUMENT`。返回对象的 `authority` 可以包含以分号分隔的多个名称。未命中返回 `provider_info: null`，省略参数时响应中没有此字段。Java 调用异常或返回类型错误会使本次查询失败，后续查询返回 `INSTANCE_STOPPED`。此查询不启动 Provider，也不读取其内容。

### 回读 Application 启动记录

`--android-env` 的挂接和完整 Application 入口默认启用启动计时。独立的 `--installed-art` 模式可加 `--art-startup-timing`。在 `dd_case_run` 的成功响应或失败响应的 `error.detail` 内查看以下字段。首次 Context 查询结束后、销毁运行实例前，可重复读取相同记录。

~~~json
{"name":"dd_case_overview","arguments":{"world":"app","include_fault":true}}
~~~

| 字段 | 读取方式 |
|---|---|
| `startup_us` | 已完成阶段各自的耗时。失败时用 `pending_stage` 查看下一项未确认完成的阶段。 |
| `startup_elapsed_us` | 从首次 Context 查询开始到该次调用返回的宿主时间，单位为微秒。成功时等于 `first_context_us`。失败时可能包含等待和退出清理。 |
| `application_checkpoints` | 按接收顺序排列，最多 6 项。每项包含 `progress`、`source` 和相对首次查询起点的 `offset_us`。没有收到明细时省略。 |
| `application_progress` | 最后一项进度。未启用计时时，握手失败也可能保留此字段。 |
| `java_stack` | 当前辅助程序上报的声明类名和有序栈采样。未收到类名时省略。 |
| `java_history` | 运行实例的 [Java 记录](#分页查看-java-记录) 文件、写入状态及可用的 DEX 和 VM 事件统计。 |
| `monitor` | ART Worker 框架事件文件、状态和已收到的计数。 |
| `art_method_trace` | 启动期间的 ART 方法计数摘要。先核对 `state` 再解释各项计数。 |
| `package_signing` | 启用方法跟踪时，分开记录框架自检与挂接期间写入回复 Parcel 的签名信息。 |

`source=checkpoint` 表示框架调用边界，`source=stack_sample` 表示采样时发现对应栈帧。一次采样可能同时确认 `attach_observed` 和 `library_load_observed`。两条记录的接收时间可以相同，不能由此推算加载耗时或确定终止原因。短调用可能完全没有采样记录。偏移量已包含在首次查询耗时内，不应再相加。

`java_stack.flags` 每个字符对应一次主线程采样。`0` 表示未见 `Application.attach`，`1` 表示可见该方法，`3` 还包含声明类的 `attachBaseContext`，`5` 还包含加载库调用，`7` 表示三者都在栈上。采样每隔约 600 毫秒一次，最多 768 次。首次看到加载库调用后继续采样，直到应用创建调用结束或达到上限。连续两次采样之间可能发生多次调用。

部署模式下 `attach` 和 `application` 默认启用 [ART 方法跟踪](../art/README.md#art-method-tracing)。跟踪会增加内存和 I/O 开销，加载 JVMTI 插件可能改变 ART 的调试状态和执行时序。若需关闭，使用 `duckemu_mcp --android-env "$ENV_DIR" [--art-monitor "$LOG_DIR"] --no-art-method-trace`。这也会关闭 JVMTI 观察（包括 `vm` 流）、启动阶段的服务应答记录与签名观测。发往 ART 的协议交互、`java_stack` 采样和 `monitor` 仍保留。末尾的 `--art-method-trace` 可显式选择默认行为。

在 `dd_case_run` 成功响应或 `error.detail` 读取 `art_method_trace`，也可用 `dd_case_overview(include_fault=true)` 复查。运行前状态为 `deferred`。`complete` 表示收到了完整的跟踪文件尾，`incomplete` 表示记录中断。`methods` 按方法分别统计进入、正常返回和异常展开次数。计数跨线程聚合，不能将某次返回绑定到特定文件。客体中断时，未刷出的事件无法恢复。即使记录完整，也需要独立核验 Context 和应用写入的文件。

解码中断时用 `art_method_trace.stream_end` 区分整包结束但缺少摘要和包内截断。核对 `input_truncated` 及 `java_history.methods` 的写入状态。字段定义见[运行时约定](../../../docs/runtime-contract.md)。

方法跟踪开启时，`package_signing.client_check` 来自框架自检经 IPackageManager 代理解码的 PackageInfo。`first_legacy_sha256` 和 `first_current_sha256` 分别是旧版列表和当前签名者列表中首张证书的 SHA-256。对单签名 APK 可用 `apksigner verify --print-certs` 独立核对当前证书。证书摘要和 APK 文件摘要是两个不同的值。若签名发生轮换，旧版列表可能反映历史证书。

`attach_replies` 仅包含创建 Application 期间服务端写入回复的签名查询。原始 `flags` 为十进制，64 请求 `signatures`，134217728 请求 `signingInfo`。`legacy_matches_client` 比较整个旧版签名数组的顺序和证书内容。三个 `*_frame` 字段报告当前 Binder 调用线程上实际可见的栈帧。最多保留 64 条，达到上限时 `limit_reached=true`。应用可能使用缓存，查询记录也不能证明客户端已经读取、比较或接受了证书。未收到自检摘要时省略整个字段。

`initial_application_set` 表示已设置初始 Application。挂接入口随后记录 `startup_us.attach_session_ready`，它表示挂接后的会话已建立。完整 Application 入口确认 `onCreate` 是否返回还要查看 `startup_us.application_on_create`。该阶段也包含返回后建立会话的工作。

### Application 组件工厂

Android 15 的 `PackageParser` 解析 `android:appComponentFactory`。`LoadedApk` 创建应用类加载器和工厂，`Instrumentation` 通过工厂创建 Application。AndroidX 等应用依赖来自 APK 的类路径。框架不向系统引导类路径注入这些类。

`dd_case_run` 成功时读取 `component_factory`，失败时读取 `error.detail.component_factory`。销毁前可用 `dd_case_overview(include_fault=true)` 复核。字段描述创建应用 Context 后、创建 Application 前的状态。

| 字段 | 含义 |
|---|---|
| `declared` | Android 从清单解析出的完整工厂类名，未声明时为 `null` |
| `selected` | 当前 `LoadedApk.getAppFactory()` 返回对象的实际类名 |
| `class_loader` | 应用 Context 的类加载器类型 |
| `selection` | `declared` 表示类名一致，`default` 表示未声明并使用系统默认工厂，`fallback` 表示声明了其他类但当前选用系统默认工厂，`other` 表示其他差异，`unknown` 表示诊断类名无法表示 |

启动尚未到达该阶段或辅助模块未上报时，响应省略整个字段。工厂选择记录不能证明 Application 构造、挂接或 `onCreate` 已完成。

当前安装可通过 `PackageManager.getProviderInfo` 按组件名查询，或通过 `PackageManager.resolveContentProvider` 按单个 authority 查询清单中的 Provider 信息，携带 `GET_META_DATA` 可读取 AndroidX Startup 等组件的元数据。用户 0 按已解锁处理。未指定 Direct Boot 匹配标志时，组件查询同时包含两种模式。显式指定时保留原筛选条件。查询不启动 Provider。环境没有 ActivityManager 下发的 Provider 安装列表。

### 客体终止诊断

`dd_case_run` 失败时读取 `error.detail`。销毁前执行 `dd_case_overview` 并设置 `include_fault=true` 可复核同一份记录。

- `guest_signal` 来自 Worker 的客体结束报告。`art_shutdown` 描述宿主对 Worker 的回收。普通退出 137、宿主收到信号 9 和客体收到信号 9 分开记录。
- `guest_signal_source` 仅在调度器确认并保存本地终止请求时出现。`syscall` 为 `kill`、`tkill` 或 `tgkill`，`sender_pid` 和 `sender_tid` 为发起请求的客体进程与线程。按原始参数提供 `target_pid`、`target_tid`。目标进程 0 保留原值，当前实现只投递至当前客体进程。
- `via_exec=true` 表示结束状态从替换后的执行映像转发。监视器的 `last_local_signal_request` 单独描述已观察到的请求，不能依靠最近一条请求推断终止来源。旧版报告和来源未知时省略来源字段。

### 安装路径

| 安装响应 | 客体路径或用途 |
| --- | --- |
| `source_dir`、`public_source_dir` | `/data/app/~~<随机值>/<包名>-<随机值>/base.apk` |
| `native_library_dir` | 同一安装目录下的 `lib/arm64` |
| `target.guest_path`（标准库） | 解包时为 `lib/arm64/<库名>` 所在的绝对路径。禁用解包时为 `<source_dir>!/lib/arm64-v8a/<库名>`，要求条目按 4 KiB 对齐且无压缩 |
| `target.guest_path`（assets 目标） | `<source_dir>!/assets/libexample.so`，其中 `source_dir` 指向当前安装的 `base.apk` |
| `data_dir`、`device_protected_data_dir` | `/data/user/0/<包名>`、`/data/user_de/0/<包名>`，前者也可以从 `/data/data/<包名>` 访问 |
| 应用专属外部目录 | `/storage/emulated/0/Android/data/<包名>/files` 和同级 `cache`，位于该安装的可写目录中。 |
| `uid` | 用户 0 的普通应用 UID，客体进程的主 GID 使用同一数值。 |
| `id`、`reused` | APK 内容的 SHA-256 和是否复用现有安装。宿主记录位于 `$ENV_DIR/apps/<id>/install.json` |

每个部署环境独立分配 UID。服务持有 `apps` 目录锁时，读取已有安装记录，从 10000 到 19999 选择最小可用值并随安装发布。同一安装换库、销毁运行实例或重启 MCP 后保留该值。同包名的不同 APK 内容各自分配。旧记录在列表中显示 `uid=null`，首次通过安装校验后原子替换 `install.json`，保留路径和数据。记录不可读、UID 越界或重复时，准备失败。分配范围耗尽时仍可打开已有 UID 的安装。

用户 0 的新安装会在可写目录中建立应用专属外部目录。打开旧安装时校验已存在的目录。启动应用时在客体内创建缺失的卷根目录，应用请求专属目录时由 Android Context 按需建立。`mount` 支持当前应用和用户的卷列表查询，卷对象由 Android 15 的 `VolumeInfo.buildStorageVolume` 创建。不同安装之间不共享此卷。当前没有 vold、完整的 AppOps 权限策略或可移除介质。

每个 MCP 进程同时只支持一个 `installed_art` 地址空间（world）。同一安装在进程间独占，争用返回 `installation_busy`。准备默认预算 120 秒，冷启动 ART 首次请求预算 360 秒。销毁运行实例会释放进程和锁，保留代码及可写数据。相同 APK 使用相同路径和状态，可改选库。内容变化产生独立安装，同包名也不会自动迁移数据。复用时检查记录、APK、库和目录结构，校验失败保留已有数据。

**范围**　仅支持用户 0 和单个基础 APK。可选标准 ARM64 库，或由库入口和挂接入口显式指定一个 assets 目标。指定的成员不存在、ABI 不符或 ZIP 不符合装载条件时，准备失败。`assets/` 下由应用自行管理的文件不自动迁入原生库目录。模拟安装不会写入手机，也不启动完整系统。没有全局包管理数据库、共享 UID、完整补充组、SELinux 或加密存储服务。`--android-env` 参数组放在最后，与固定安装的 `--installed-art` 互斥。

## 按安装 ID 重新打开

启动 `--android-env` 服务后，可以先调用 `dd_installation_list`。列表不创建运行实例，不启动 ART。使用列表中的安装 ID 即可重开，无需再次提供原始 APK 文件。下例使用完整 Application 入口。

~~~jsonl
{"name":"dd_installation_list","arguments":{}}
{"name":"dd_case_prepare","arguments":{"case":"installed_art","world":"app","installation_id":"<从列表中选择的 id>","entry":"application"}}
{"name":"dd_case_run","arguments":{"world":"app","include_acceptance":true}}
{"name":"dd_case_destroy","arguments":{"world":"app"}}
~~~

`dd_case_prepare` 的 `apk` 和 `installation_id` 必须且只能传一个。仅默认的 `library` 入口要求指定目标库。首次安装传 `apk`，再次打开可以使用上次返回的 `installation.id`，也可通过列表选择。ID 为 APK 内容的 64 位小写十六进制 SHA-256。同一包名可能有多个版本，请按 ID 区分。

| 列表字段 | 使用方法 |
| --- | --- |
| `installations` | 每条返回 `id`、`package`、`source_dir`、`user`、`uid`、`abi`、`extract_native_libs`、`libraries`、`library_count` 和 `libraries_truncated`。可选择已安装应用中的其他库。 |
| `verification` | `metadata_only` 表示读取安装记录、检查路径结构和已安装的 base.apk 是否存在。此处不检查其他安装的 UID 冲突，也不检查目标库内容。 |
| `invalid` | 无法读取或结构无效的条目单独返回 `id` 与 `error`，其余记录仍可列举。不会自动删除或重建损坏的安装。 |
| `next_after` | 按 ID 升序每页最多 16 条，包含无效条目。下一次传 `after_id` 等于本次的 `next_after`，返回 `null` 时结束。分页期间如果安装发生变化，可从第一页重新读取。 |

库名按名称排序。单条记录使用 32 KiB 的库名列表预算，超出时 `libraries_truncated=true`，`library_count` 仍为完整数量。可以直接传入已知的完整库名。也可在命令行运行 `python3 -B "$BIN/mcp/apk_install.py" list --environment "$ENV_DIR"`，用 `--after-id` 翻页。

按 ID 打开会锁定已有安装，重新计算已安装 APK 的 SHA-256，核对 AndroidManifest.xml、安装记录、原生库与数据目录。成功时 `reused=true`，原应用数据保留。参数错误返回 `BAD_ARGUMENT`。合法但不存在的 ID 和安装校验失败会报告 `CASE_FAILED`、`step=stage`，不会创建新的安装。占用中的安装可列举，独占打开时返回 `step=installation_busy`。固定 APK 模式和静态模式不提供此工具。

## 重开时复用 APK 解析结果

仅格式 2 环境的 Application 入口使用此缓存。库入口和挂接入口不读写 `package.cache`。`dd_case_prepare` 仍延迟启动 ART。`dd_case_run` 调用 Android 15 的 `PackageParser`，首次运行会尝试保存尚未绑定 UID、数据路径和签名的解析对象。只有证书验证、Application 启动及 Context 身份核对均成功后，宿主才发布 `apps/<id>/package.cache`。换目标库或重启服务后仍可复用。

运行成功时查看 `package_cache`。`initial` 表示准备时的状态，`status` 表示本次运行结果，`bytes` 是 Parcel 载荷大小。`installation.reused` 只说明是否复用安装目录。

| 字段 | 取值 | 含义 |
| --- | --- | --- |
| `initial` | `missing`、`stale`、`corrupt` | 无文件、输入已变化或文件长度、格式、校验值无效。重新解析 APK。 |
| `initial` | `available` | 已取得与安装及系统输入匹配的缓存。 |
| `status` | `stored` | 解析、还原及重编码检查通过，宿主已保存。 |
| `status` | `hit` | 本次由 Android 从 Parcel 还原解析对象，重新验证证书并创建当前进程的对象。 |
| `status` | `unsupported` | 辅助模块没有提供可复用的对象。此次启动使用原始解析结果。 |
| `status` | `write_failed` | 应用校验通过，宿主未能确认缓存写入完成。请检查安装目录及可用空间。 |

每次重开都要核对 APK、原生库和安装记录。显式指定 `library` 时还会校验目标成员。缓存绑定环境清单、系统拆分权限 XML、APK 内容、包名、UID 和源路径。缓存文件只供宿主读写，不挂载进客体。拒绝将链接、目录或特殊文件用作缓存，返回 `CASE_FAILED` 和 `step=package_cache`。上层可写目录遮蔽已校验的输入时，准备在 `stage` 失败。

缓存可在销毁运行实例后按安装单独删除。CRC-32 用于检查意外损坏，部署目录及安装记录须由可信宿主管理。已通过文件校验的载荷若无法在 ART 中还原，本次启动会失败。格式 1、固定安装和直接 Worker 命令沿用每次解析流程，不提供此字段。

## 静态 MCP

已知 SO 文件可直接用 `dd_fact_set` 登记为 `file` 模块。SO 位于 APK 内时，可先用 `unzip -Z1 /work/owned.apk` 列出条目，再将目标条目的完整路径传给启动器。该操作无需启动 Android。

```sh
python3 code/tools/mcp/apk_module.py \
  --mcp ./build/duckemu_mcp \
  --apk /work/owned.apk \
  --member lib/arm64-v8a/liba.so
```

以上命令可作为 MCP 客户端的 stdio 服务入口。启动后可用 `dd_fact_list` 查看登记结果，再用 `dd_addr {"ref":"liba.so!a_entry"}` 和 `dd_read {"addr":"liba.so!a_entry","as":"bytes","count":"16"}` 检查符号、文件偏移和字节。地址属于 `file`，模块基址为零。已有的批量 JSONL 用法可通过 `--calls /work/calls.jsonl` 传给同一静态 MCP。

启动器只流式展开明确选定的一个 ZIP 条目，支持普通存储和 DEFLATE，并检查 CRC 和解压长度。系统临时目录中的 SO 和登记文件随命令结束清理。静态 MCP 使用原有 ELF64 解析器，进程内存仍随选定 SO 的大小变化。该流程可独立于 Android 客体运行。

启动器的退出码为 `0` 成功、`1` 运行失败、`2` 用法错误。打开 APK 失败、找不到选定条目、校验失败或无法启动 MCP 属于运行失败。MCP 启动后沿用它自己的退出码。
