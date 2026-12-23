# DuckDroid2

DuckDroid2 是运行在 **x86_64 Linux** 上的 Android 15 ARM64 用户态模拟执行框架。它用 C++ 和项目内维护的 Unicorn ARM64 引擎执行原生代码，支持装载 ELF、调用 JNI、从 APK 安装记录创建运行实例，以及通过 MCP 查询调用结果和错误。

| 运行方式 | 需要准备的输入 |
|---|---|
| 初始化 ARM64 共享库 | 本地 AOSP 15 源码树。构建会生成 bionic 和配套用户态库 |
| 校验 JNI 注册声明 | 以上构建产物和包含对应类的 DEX、APK 或 JAR |
| 在独立 DEX 上执行 Java | 配套的 [x86_64 ART](code/tools/art/README.md#try-x86_64-art-for-standalone-dex) 和引导类路径 |
| 创建 Android 应用的 Application | APK 安装记录、匹配的 ARM64 ART、系统框架、属性和链接器配置 |

**使用范围**　原生客体为 Android 15 ARM64（API 35）。仓库包含引擎、运行时、工具和测试源码。AOSP 源码、Android 系统镜像与私有应用均需自行准备。若只想验证基本执行，可以在[构建](#构建)后直接运行生成的 liblog.so，无需挂载系统镜像。

[构建与运行](#构建) · [运行测试](#测试) · [目录说明](docs/目录说明.md) · [运行时契约](docs/runtime-contract.md) · [依赖与许可](THIRD_PARTY_NOTICES.md)

## 选择入口

| 需求 | 入口 | 能确认的结果 |
|---|---|---|
| 查询 ELF 或 APK 内的 SO | [静态 MCP](code/tools/mcp/README.md) | 文件身份、符号、偏移、字节 |
| SO 通过 JNI 读取 Java 运行时数据 | [独立 ART 与 DEX](code/tools/art/README.md#run-the-arm64-jni-fixture-locally) | 由 SO 发起方法调用和字段读取，核对 Java 对象身份、返回值和修改结果。无需应用安装记录 |
| 单独初始化 SO | [duckemu_worker --init-so](code/tools/art/README.md#direct-arm64-so-initialization) | 加载、依赖、构造函数和适用的 JNI 初始化结果 |
| 部署系统后模拟安装 APK | [MCP 安装入口](code/tools/mcp/README.md) | Android 路径、所选库（如有）、复用状态、Application 身份 |
| 在创建 Application 前绑定已安装包 | [`duckemu_worker --installed-art --art-bind-only`](code/tools/art/README.md#bind-an-installed-package-before-creating-its-application) | 可查询原始包 `ContextImpl`、包加载器和 ActivityThread。此时尚无 Application |
| 按 APK 声明启动 Application | [duckemu_mcp --installed-art](code/tools/art/README.md#inspect-an-installed-application-through-mcp) | 可按运行实例查询进度、异常、Context、执行故障及资源占用 |
| 启动用户态可执行文件 | [duckemu_worker --exec](code/tools/art/README.md#start-an-arm64-executable-on-the-host) | 客体进程的执行和结束状态 |
| 核对配合测试的真机应用 | [ADB 初始化工具](code/tools/adb/android_so_initialize.py) | 由应用声明的 Instrumentation 返回的指定库初始化回执 |

客体修改沙箱文件权限时，宿主需支持 `openat2` 并提供 `/proc/self/fd`。具体范围见[文件权限、文件锁与描述符探测](docs/runtime-contract.md#文件权限文件锁与描述符探测)。

普通 SO 初始化可使用配套的 bionic，按目标依赖补充搜索路径和文件系统。需要 Android Runtime（ART）的目标还需匹配的引导类路径、系统库、属性和链接配置。完整 Android 内核、虚拟硬件和桌面不在本工程中。

## 构建

需要 Linux（开发头文件须提供 `linux/openat2.h` 和 `SYS_openat2`）、CMake 3.20 以上、支持 C++20 的编译器、支持 `--require-defined` 的 GNU ld、Ninja、zlib、Protobuf 编译器与开发库、nlohmann/json 3.11 以上。源码包含 [ARM64 引擎](code/third_party/unicorn/README.md)。请使用空构建目录，避免旧的可执行文件残留。源码和构建目录可以包含中文和普通空格，请用双引号包裹路径。内置 QEMU 配置脚本拒绝控制字符和冒号。使用 GCC 或 Clang 构建 Release 时，宿主诊断中的项目、AOSP 和构建目录前缀分别映射为 `/duckemu`、`/aosp` 和 `/build`。

### Android 15 源码构建

将 `AOSP15_ROOT` 指向 AOSP 15 源码根目录。可按[参考构建使用的组件版本](docs/aosp15-revisions.txt)核对本地源码。使用配套的离线源码包时，在解压根目录执行 `export AOSP15_ROOT="$PWD/aosp15"`。版本和校验值见包内 `aosp15/REVISION` 与 `aosp15/SHA256SUMS`，可执行 `(cd aosp15 && sha256sum -c --quiet SHA256SUMS)` 核对。

参考组合为 Android 15 API 35，ARM64。`bionic`、`system/core`、`build/make`、`external/{arm-optimized-routines,gwp_asan,llvm-libc,scudo,zlib}` 使用 `android-15.0.0_r36`。`system/{logging,libbase}`、`external/{libcxx,libcxxabi,compiler-rt}`、`libnativehelper` 和 `frameworks/native` 来自 `android-15.0.0_r3`。`frameworks/base` 使用 `android-15.0.0_r5`。宿主 DEX 校验器使用 `art` 的 `android-platform-15.0.0_r8` 和 `libcore` 的 `android-platform-15.0.0_r4`。`toolchain/llvm-project` 下保留 LLVM `libunwind` 的源码及 compiler-rt 的两个 sanitizer 声明头。必须使用与布局探针匹配的 bionic。精简源树还需保留 `bionic/libc/private/CFIShadow.h` 与 `bionic/linker/linker_cfi.cpp`，用于生成控制流完整性检查（CFI）的影子表。

构建使用 Clang、LLD、llvm-ar、llvm-ifs（支持 llvm-ifs-18）、Python 3，测试还需要 llvm-objcopy。参考工具链为 LLVM 18。CMake 从指定的 `Android.bp` 读取本目标的源码、编译选项和符号脚本，直接调用交叉工具链。配置不联网，无需导入设备镜像或预编译的 Android 系统库。切换源树时使用新构建目录。

```sh
cmake -S code -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDUCKEMU_AOSP15_ROOT="$AOSP15_ROOT"
cmake --build build --parallel 4
```

也可以仅设置环境变量 `AOSP15_ROOT`。省略两者或使用旧用户态路径选项时配置失败。源码版本由调用方管理。编译器检查目标架构、API 和布局，无法代替版本清单。

| 构建文件 | 用途 |
|---|---|
| `build/aosp15/duckemu_aosp15.hpp` 和 `duckemu_arm64_uapi.inc` | 目标编译器生成的布局、系统调用号、名称与错误码 |
| `build/aosp15/libduckemu_bionic15.a` | ARM64 链接输入，含线程身份、errno、系统调用包装器 |
| `build/aosp15/libduckemu_async_safe.so` | AOSP 低层日志库，供启动阶段的独立检查使用 |
| `build/aosp15/userland/system/lib64/bootstrap/` | `libc.so`、`libm.so`、`libdl.so`、`libdl_android.so` |
| `build/aosp15/userland/system/lib64/` | `libc++.so`、`libstdc++.so`、`liblog.so`、`libz.so`、`libandroid.so`、`libjnigraphics.so`、`libGLESv2.so` |

无显示环境下，`libandroid.so` 提供 9 个窗口入口，`libjnigraphics.so` 提供 6 个位图入口，`libGLESv2.so` 使用原生 ARM64 分发代码。它们支持只需解析这些依赖的程序。没有配置 EGL 上下文，纹理分发可沿 AOSP 空槽路径返回，不产生渲染结果。访问实际 Surface、HWUI 位图服务或 EGL 连接时，框架报告 `Unsupported` 和具体符号。参见[接口边界](docs/runtime-contract.md#无显示环境下的原生接口)。

普通 SO 初始化默认从 Worker 旁的 `aosp15/userland` 选择平台库。以下命令初始化本次构建的日志库及其依赖。

```sh
logs=$(mktemp -d)
./build/duckemu_worker --init-so --app org.duckdroid.platform \
  --library "$PWD/build/aosp15/userland/system/lib64/liblog.so" \
  --strict-jni --init-monitor "$logs"
awk -F '\t' 'NR == 1 || $7 == "init"' "$logs"/*.tsv
```

成功时命令退出码为 0，标准输出包含 `initialized`。日志最后一行的阶段和状态为 `finish`、`ok`。可省略 [`--init-monitor`](code/tools/art/README.md#initialization-events) 关闭事件记录。

安装记录中的 `source_dir` 必须能在首个只读根目录中解析。使用 `--init-so --apk-install` 时，宿主按需用 AOSP `libdexfile` 校验 `base.apk` 中的 DEX。独立 SO 可以用 `--dex-loader` 指定配套的 DEX 或含 DEX 的 APK、JAR、ZIP。在 `--apk-install` 下提供此参数时，先向基础 APK 委托。该参数仅适用于无 ART 的 `--init-so`，每次限一个来源。

```sh
build/duckemu_worker --init-so --strict-jni --app "$PACKAGE" \
  --library "$SO" --dex-loader "$DEX_OR_APK"
```

`dex_files` 统计各加载器已验证的 DEX 条目，`dex_classes` 和 `boot_api_classes` 分别统计引入的 DEX 类和 libcore 公开类。初始化诊断 `jni_requests` 提供类名、成员、签名、线程和加载器。`DUCKEMU_JNI_TRACE=1` 可记录注册签名，并用 `returned_null=true` 标明成功返回空引用的 Java 调用和字段读取。见[声明解析范围](docs/runtime-contract.md#apk-类声明与-jni-注册)。

独立 x86_64 ART 默认使用 7 个引导 JAR。准备阶段可加 `--framework` 解析框架类，或使用 [`--framework-jni`](code/tools/art/README.md#register-framework-jni-on-x86_64) 加载 Android 15 框架原生方法并导出只读属性快照。两种模式均不创建应用 Context。需要应用生命周期时使用 ARM64 安装态入口。

启用配套的 [ART Worker](code/tools/art/README.md#run-the-art-worker) 后，JNI 可以在 ART 中构造导入类以及 `File`、`HashMap`、`HashSet`、`ArrayList` 的实例。这三个集合类的父类由 ART 按需提供。SO 可以通过父类方法 ID 访问同一个 Java 集合，也可以查找继承的公开方法。八种基本类型的包装类支持在 ART 中构造和调用 `valueOf`。SO 可以将包装对象存入 Java 集合，并用 `IsSameObject` 核对仍然有效的引用。对 ART 导入的类及 `java.*` 类，SO 可以在取得方法或字段 ID 之前调用 `Class.getDeclaredMethod`、`getDeclaredMethods`、`getDeclaredField` 或 `getDeclaredFields`。返回的 Java 反射对象可用于读取元数据、调用公开 Java 方法和读取公开字段。框架按 JNI 引用的可达性释放对象映射。支持传递 `Class` 镜像、基本类型数组、引用数组以及 Java 异常。独立 Worker 可加载 JNI 回调库，让 Java 同步调用已注册的静态或实例 Native 方法，普通 ARM64 JNI 签名允许最多 32 个显式参数，可混合整数、浮点、对象和数组。可选的 `--context-dex PATH` 让两个独立的 `DexClassLoader` 分别加载同名类。独立 Worker 和 `--installed-art` 的 Application 模式都可启用 `--runtime-loaders`，从返回对象发现运行时创建的标准 DEX 加载器。应用启动后，框架核对 `Application` 与包 Context 的加载器身份。通过 `dd_case_overview` 设置 `include_java=true` 可查看 `java.application` 和 `java.class_loaders`，区分 Application 类的定义加载器与包加载器。见[对象与异常的范围](docs/runtime-contract.md#art-对象与异常)和 [ARM64 集成测试](code/tools/art/README.md#run-the-arm64-jni-fixture-locally)。

用绝对路径传入单独的 `--library`。对已安装 APK，可用 `--apk-install "$INSTALL_DIR/install.json" --library libexample.so` 替代 `--app` 和库路径。`--library-path` 补充依赖目录。显式指定 `--rom-libc` 时，由调用方提供匹配的依赖及搜索路径。`--exec` 继续使用挂载和搜索路径。`--installed-art --init-so` 需要匹配 ART 的显式 `--rom-libc`。C++ 嵌入方通过 `RuntimeConfig::library_search_paths` 指定库目录。

`libdl` 将加载请求交给当前运行实例。框架提供 `ld-android.so` 的链接器回调和 `libduckemu_platform.so` 的私有服务入口。`aosp-link/ld-android.elf` 与 `aosp-link/platform.elf` 仅在链接时使用，不装入客体目录。详见[源码构建契约](docs/runtime-contract.md#android-15-源码构建)与[日志订阅](docs/runtime-contract.md#客体-unix-套接字与-android-日志)。

默认生成 `duckemu_worker`、`duckemu_mcp` 和 `duckemu_system`。MCP 按自身所在目录查找 worker，部署时将两者和同级的 `mcp/` 辅助模块放在一起。`duckemu_system` 是通过 Unix 域套接字分派请求的实例网关。

| 可选项 | 使用方式 |
|---|---|
| 仅静态分析的 MCP | `cmake --build build --target duckemu_mcp_bare` |
| 离线查看系统调用记录 | `cmake --build build --target trace_viewer` |
| 严格编译 | 配置时加 `-DDUCKEMU_WARNINGS_AS_ERRORS=ON` |
| 指令轨迹 | 加 `-DDUCKEMU_ENABLE_TRACE=ON`，需 Capstone 5 以上及 pkg-config |
| GDB 远程调试支持 | 加 `-DDUCKEMU_ENABLE_DEBUG=ON`，调用方须使用运行时调试接口 |

## 从文件到运行实例

启动 `duckemu_mcp --android-env "$ENV_DIR"` 前，先按 [Android 15 部署流程](code/tools/mcp/README.md) 准备可复用的 ARM64 系统树。部署时由 ROM 的 ART 解析平台权限定义，之后各应用复用同一份只读表。由 MCP 客户端向 `dd_case_prepare` 传入基础 APK，服务在本地模拟安装，返回客体路径和该安装的 `installation.uid`。再次使用时，可先调用 `dd_installation_list`，再用 `installation_id` 替代 `apk`。重新打开只依赖已部署的系统和安装目录，原始 APK 可以移走。

默认入口 `entry=library` 要求传入 `library`。`dd_case_run` 加载选中的 SO，并运行其初始化逻辑。首次需要 Java 后端时才启动 ART，使用引导类路径和安装 APK 的 DEX。无需创建 Application。可按库名或完整的 `lib/arm64-v8a/libexample.so` 选择标准库，或按精确路径 `assets/libexample.so` 只读加载单个 ARM64 ELF。通过 `java_demand` 核对实际请求及结果，失败时查看 `error.detail`。

需要应用在 `attachBaseContext()` 中自行读资源、创建私有目录和加载文件时，在部署模式下选择 [`entry=attach`](code/tools/mcp/README.md#只挂接-application)。框架将包 Context 交给清单中的 Application，挂接成功后保留同一个 ART 会话，跳过 `onCreate()`。可省略 `library`，也可指定标准库或精确的 `assets/` 成员供准备阶段校验。

需要 Application 生命周期时，在部署模式的 `dd_case_prepare` 中显式传入 `"entry":"application"`。可省略 `library`，指定时仅接受标准库。此时 `dd_case_run` 启动应用并核对真实 Context 的包名、UID 和路径，目标 SO 是否由应用加载须另查运行记录。格式 2 部署在校验成功后保存 APK 解析结果，`package_cache.status` 显示保存或命中状态。重开仍由 Android 验证证书。

挂接和完整 Application 入口均由应用自行加载库。省略 `library` 时仍执行安装校验，准备响应中的 `installation.target` 为 `null`。两个入口都支持用 `dd_application_context` 查询身份、权限或 Provider。

直接打开文件或使用 [APK 条目选择工具](code/tools/mcp/README.md) 进行静态查询。需要安装上下文时，用 `apk_install.py` 将原包准备到新的本地目录，得到 `install.json` 及挂载文件。该操作不安装到手机。用户 0 的独立安装使用客体应用 UID 10000。使用 `--installed-art` 时，缺少 `uid` 的独立安装记录会被拒绝。请用下方命令在新目录生成记录，并配套更新 Worker 和 `duck-host.jar`。

```sh
python3 -B code/tools/mcp/apk_install.py --apk "$APK" --output "$INSTALL_DIR" --aapt "$AAPT"
```

在另行备齐 AOSP 15 ARM64 的 ART、系统库、框架及配置后，按 [应用启动说明](code/tools/art/README.md#run-an-installed-apks-application-on-the-host) 配置 `--installed-art`。通过 `dd_case_list` 检查用例，使用 `dd_case_prepare` 准备运行实例。`art_state=deferred` 表示尚未启动 ART。使用 `dd_case_run` 触发执行，`dd_case_overview` 查询，结束时使用 `dd_case_destroy` 销毁。

当 `dd_case_run` 失败时，核对 `error.detail.step`，ART 输入错误还可查看 `error.detail.input_error`。使用 `dd_case_overview` 并设置 `include_fault=true` 可在销毁前复查。字段存在时可按 [ART 启动诊断](code/tools/art/README.md#startup-failure-diagnostics)核对对应输入。

通过 [Application 组件工厂](code/tools/mcp/README.md#application-组件工厂) 核对清单声明和 `LoadedApk` 实际选用的工厂。若客体因信号 9 终止，可按 [客体终止诊断](code/tools/mcp/README.md#客体终止诊断) 查看 `guest_signal_source`。仅有退出码 137 时无法判定信号来源。

若 `pending_stage=application_attach`，查看 [`application_progress`](code/tools/art/README.md#startup-timing) 区分框架到达 `makeApplication` 调用点、调用返回和初始实例设置完成。开启 `--art-startup-timing` 后，`library_load_observed` 表示在同一次主线程采样中看到 `Application.attach` 内的系统加载库调用。具体库的加载结果需另查加载记录，采样无法确认 JNI 返回。

部署模式 `duckemu_mcp --android-env "$ENV_DIR"` 在准备运行实例时默认建立 [Java 调用记录](code/tools/mcp/README.md#分页查看-java-记录)。`dd_java_history` 可在运行失败后、销毁实例前分页读取 `calls` 中的参数和应答摘要。用 `before="end"` 读取最后一页，再把 `previous_before` 传给 `before` 读取更早的事件。文件保留在 `$ENV_DIR/analysis/`。`library` 入口只记录实际转发给 ART 的请求，完全在本地处理的 JNI 操作不进入该记录。

`entry=attach` 和 `entry=application` 默认记录框架服务调用，并通过 Java 虚拟机工具接口（JVMTI）观察启动期间由非引导类加载器加载的类的方法。先查 `java_history.dex.observer`，再在 `stream=calls` 中筛选 `phase=dex`。按 `call_id` 配对参数和退出结果。基本类型保留值，非空引用只保留对象摘要。只有进入记录时，返回结果未知。

按 `receive_seq` 合并同一实例的 `calls` 和 `vm` 可还原宿主接收顺序。

同一观察窗口内，`stream=vm` 分别记录非引导类的准备、Java 异常的抛出和进入捕获处理器的事件，也记录两个 `DexFile` 原生打开方法及 `Runtime.nativeLoad` 的进入与退出。用 `open_id` 配对对应方法的进入和退出，用非零 `parent_call_id` 关联 `calls` 中受观察的 DEX 调用。通过 `enclosing_open_id` 判断同线程的 Java 或服务调用是否发生在加载期间。用 `java_history.vm.unmatched` 定位缺少退出记录的加载，若有 `parent_dex_pc` 可核对上层方法的指令位置。详见 [VM 事件](code/tools/art/README.md#vm-events)。单项事件无法证明或排除特定 DEX 的解密或装载。

[ART 方法事件](code/tools/art/README.md#art-method-tracing) 使用单独的 `stream=methods`，记录进入、正常退出和异常展开，不包含值。先核对 `art_method_trace.state` 和各流丢弃计数。进程中断时未写出的事件无法恢复。观察可能改变 ART 调试状态和执行时序。加 `--no-art-method-trace` 可关闭 JVMTI 观察、启动服务应答、签名观测和 ART 方法跟踪，仍保留 `java_stack` 栈采样和文件操作日志。

MCP 系统调用摘要中的 `scope=mcp_instance_only` 表示只统计当前服务端运行实例。独立 ART Worker 的系统调用不在其中，`clean=true` 不能证明应用环境完整。

部署模式默认在 `$ENV_DIR/analysis/` 下创建独立的 `art-XXXXXX.tsv`，记录 ART Worker 的[框架事件](code/tools/art/README.md#framework-event-timeline)。`dd_case_prepare` 和普通 `dd_case_overview` 返回 `monitor.file` 和状态。可用 `--art-monitor DIR` 指定已有可写目录。固定安装模式 `--installed-art` 仍须显式指定此选项。运行失败时从 `error.detail.monitor` 核对信号请求、线程组结束状态和 Worker 回执。记录文件在实例销毁后保留，大小没有固定上限。

在 [`monitor.app_paths`](code/tools/art/README.md#application-paths) 中查看应用目录里有多少个名称在最后一次未命中后仍未观察到成功查询。查看 `pending_by_reason` 可区分父目录缺失、末级名称缺失、解析链接目标时缺失和位置未知。按 `first_pending_worker_seq` 找到 TSV 中的 `app_path` 行，查看紧随其后的 `app_lookup` 原因，再按正整数 `value` 筛选同名操作。编号仅在本次运行实例内有效，未命中可能是可选探测。

用 `dd_java_history` 的 `stream=runtime` 分页查询监控 TSV，按宿主单调时钟 `mono_us` 查找相邻的 `calls` 和 `vm` 事件。协议传输有延迟，时间相邻不能确定调用关系。在 TSV 里筛选 [`app_file`](code/tools/art/README.md#application-file-io)，在 `source=worker` 中用同一 `image` 和 `related` 关联 `svc`。可以分别核对打开、读写、定位、截断、同步、映射和关闭结果。用相邻的 `app_transfer` 对照请求长度和实际传输字节数。短读可能来自文件末尾。查看 `monitor.app_writes` 中的失败、短写和实际写入字节数，按可选的 `first_incomplete_worker_seq` 定位第一次失败或短写。

要确认加载器映射了哪个应用目录下的 SO，在 `library` 的 `mapped` 行读取文件名和非零 `value`，用这个编号查同一运行实例的 `app_path`。按同一 `image` 和 `related` 查对应的 `soname`。名称编号无法证明文件内容一致，也无法证明哪个 SO 发起了读写。

部署模式可从 `dd_case_overview` 的 `monitor` 或运行失败的 `error.detail.monitor` 读取 [系统调用缺口](code/tools/art/README.md#system-call-gaps)。`syscall_gaps.entries` 按调用号和支持状态列出次数、首次与末次 Worker 序号。先用序号核对事件，再判断缺失能力是否影响启动。普通的错误返回单独计数。

查询 [动态加载诊断](code/tools/art/README.md#dynamic-load-diagnostics) 时，`monitor.dlopen` 提供请求数、失败数、首末失败请求序号、最后一次失败的阶段与依赖深度。按请求序号核对候选结果和最终 `dlopen` 行。单个候选未命中后仍可能加载成功，统计失败时应排除终态为 `ok` 的请求。

最后一次加载失败发生在命名空间查找时，查看 `monitor.dlopen.last_failed_lookup`。按 `scope_worker_seq` 找到 `dlopen_scope`，看该次查找如何选择命名空间。沿同一请求检查 `dlopen_owner` 的候选归属和 `dlopen_link` 的直接链接。三种记录的 `value` 都是映像内的匿名编号。不可见候选可能随后在其他允许查找的空间中命中，编号也不能跨运行实例比较。

客体用显式路径调用 `dlopen` 时，指向同一文件的硬链接和改名后的路径可以复用原模块。原路径换成不同文件后，`RTLD_NOLOAD` 不会误取旧句柄。详见[运行时契约](docs/runtime-contract.md)。

成功的 `RTLD_NOLOAD` 也需要配对 `dlclose`。模块不再被其他引用或依赖保留时，框架执行 ELF 析构函数并回收映射。动态线程局部存储（TLS）的槽位可复用。线程仍有待执行的析构函数时，对应加载组继续驻留。静态 TLS 和 JNI 回调等边界见[动态库的引用和卸载](docs/runtime-contract.md#动态库的引用和卸载)。

客体只传文件名调用 `dlopen` 时，框架保留原有的 ELF 库名（`DT_SONAME`）匹配和文件搜索顺序。正常查找未命中，且当前命名空间内只有一个可见的已加载模块使用该文件名时，框架复用原句柄。可在同一请求中核对 `registered_file / reused` 和 `dlopen / ok`。显式路径、强制加载和 `DT_NEEDED` 依赖解析均不采用这条补充规则。详见[文件名复用条件](code/tools/art/README.md#reopening-a-mapped-filename)。

目标 SO 的自然执行须核对运行路径、文件哈希和库内指令执行证据。原包持续运行还须确认 `Application.attach` 和 `onCreate()` 完成，并验证同一运行实例的后续响应。具体标准见[分层验收](docs/runtime-contract.md#初始化分层验收)。性能比较以相同执行结果为前提。

## 扩展边界

- 正式 MCP 默认没有内置用例。`--android-env` 与 `--installed-art` 各自注册 `installed_art`，两者互斥，静态版均不支持。
- 通过 `-DDUCKEMU_SAMPLE_DIRS="/path/to/extension"` 显式载入外部 CMake 工程。多个绝对路径用分号隔开。MCP 扩展按 [CMake 定义](code/CMakeLists.txt) 提供 `DUCKEMU_MCP_CASES`、`DUCKEMU_MCP_CASE_SOURCES` 和 `DUCKEMU_MCP_CASE_LIBS`。
- 需要网关分派特定应用请求时，外部工程须定义 `duckemu_user_registry` 并实现 [make_app_plugin](code/src/worker/app/app_plugin.hpp)。未配置插件的实例请求返回 `INIT_FAILED` 和应用标识。通用 SO 初始化、可执行文件和已安装应用启动不依赖此插件。
- 真机工具要求目标应用声明匹配的 Instrumentation，并提供包含包名、库名及结果的回执。`--host-apk` 会发起安装，仅核对已安装应用时使用 `--package`。参数见 `python3 -B code/tools/adb/android_so_initialize.py --help`。

## 测试

测试默认关闭。用下列命令在独立目录构建并执行全部已注册测试。

```sh
cmake -S code -B build-check -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDUCKEMU_AOSP15_ROOT="$AOSP15_ROOT" -DDUCKEMU_BUILD_TESTS=ON
cmake --build build-check --parallel 4
ctest --test-dir build-check --output-on-failure
```

`android_userland` 标记使用平台动态库的测试。执行 `ctest --test-dir build -R aosp15_headless --output-on-failure` 可单独验证原生接口和服务边界。`ctest --test-dir build -R 'jni_world_test|10g_apk_install_userland' --output-on-failure` 检查 DEX 声明、异常输入及 ARM64 方法注册和调用。额外的媒体、显示与 Android 框架依赖需另外提供。必需的 `DT_NEEDED` 依赖缺失会导致加载失败。

`demo` 为测试专用用例。`empty_registry` 在未配置外部扩展时通过真实 MCP 和 Worker 进程核对空注册表、延迟准备和错误响应。ADB 工具单元测试不连接设备。完整应用验收还需按应用准备 ART 和其他输入。

## 范围与限制

系统调用的支持情况、近似行为和缺失项见[运行时契约](docs/runtime-contract.md)。[目录说明](docs/目录说明.md)列出各模块和入口。单次初始化、命令成功退出或进程存活均不能单独证明目标应用持续运行。

## 许可证

Copyright (C) 2026 DuckDroid2 contributors.

DuckDroid2 以 **GPL-2.0-only** 发布，完整文本见 [LICENSE](LICENSE)。

默认构建会静态链接 Unicorn Engine（GPL-2.0-only），因此分发包含 Unicorn 的二进制时，
整体按 GPLv2 处理。第三方依赖清单见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
