# DuckDroid2 运行时契约

> 运行边界是目标进程及其依赖的 Android 用户态文件。可预部署系统分区和展开的 APEX，按应用隔离可写数据。内核启动、虚拟硬件和桌面均不属于执行链。真机可用于取得独立对照结果。

## Android 15 源码构建

[构建配置](../code/cmake/Aosp15.cmake)使用一个 AOSP 根目录、Clang 的 ARM64 Android API 35 目标和编译器资源头。启动命令见 [README](../README.md#android-15-源码构建)。核心 bionic 使用 `android-15.0.0_r36`。其他模块的版本见构建说明。构建时不下载依赖，未调用完整 Soong 产品构建。缺失的源码、无法表示的位域布局和目标架构不符都会使构建失败。

[布局探针](../code/cmake/bionic_layout.cpp)从目标头文件取得线程控制块、`pthread_internal_t`、`libc_shared_globals`、静态 TLS、程序头、`android_dlextinfo`、属性记录以及 `stat`、`statfs`、`flock` 的大小及成员偏移。私有的 `cached_pid_` 为 31 位位域，[提取步骤](../code/cmake/ExtractBionicLayout.cmake)核对 Clang 记录的位范围和相邻 `vforked_` 的位置。宿主程序按生成结果建立客体线程和链接器共享区。页大小、线程映射分区和模块容量仍由 DuckDroid2 管理。当前使用 4 KiB 客体页。共享库静态 TLS 支持 `p_vaddr % p_align`，超过一页的对齐请求返回不支持。可执行文件的 local-exec TLS 和 16 KiB 页尚未覆盖。

[系统调用表](../code/cmake/Aosp15Syscalls.cmake)从 ARM64 的 `asm/unistd.h` 和 `asm/errno.h` 读取名称、数值和别名。r36 的 `asm/unistd_64.h` 直接列出调用号。调用名称和后端实现分别核对，例如 `mseal` 的编号为 462，当前没有处理器，返回 `ENOSYS`。

[平台库构建](../code/cmake/Aosp15Libc.cmake)按模块选择 ARM64 源码，生成 Android 身份表、系统调用包装器和版本脚本。`libc_fortify` 沿用上游的 `-U_FORTIFY_SOURCE`，避免检查函数递归调用自身。分配、锁、线程库、属性读取和字符串处理由客体执行。框架负责 VFS、内存、线程调度和系统调用响应。[日志库](../code/cmake/Aosp15Log.cmake)通过 `logdw` 写入框架。日志接口的返回值与后端实际收到的数据报分别验证。

[动态链接接口](../code/cmake/Aosp15Dl.cmake)按各自的版本脚本生成 `libdl.so` 和 `libdl_android.so`。框架从 `linker.generic.map` 取得 `__loader_*` 名单，按实例管理链接状态。调用尚未实现的入口时，后端记录 `Unsupported` 和 `-ENOSYS`，本次调用返回包含符号的错误。嵌套调用保留内层失败。`dlvsym` 指定版本时返回空指针并设置可读取一次的 `dlerror`。必需库或强引用符号缺失时加载失败。`RuntimeConfig` 已移除 `enable_test_import_stubs`，嵌入端需同步重编译。

[CFI 影子表](../code/src/runtime/instance/cfi_shadow.cpp)使用 AOSP 15 的 `CFIShadow.h` 和 `linker_cfi.cpp` 中的编码逻辑。常规加载按至少 256 KiB 对齐。进程加载真实 `libdl.so` 并首次发现导出的 `__cfi_check` 时，为 48 位客体地址建立 2 GiB 稀疏只读映射，登记已加载模块并通过 `__cfi_init` 发布地址。后续模块在构造函数执行前登记。检查函数须在本模块可执行段内并按 4 KiB 对齐。无该导出的库使用 AOSP 的非插桩标记。冲突和偏移溢出会报错。未登记区域保持无效，`__loader_cfi_fail` 尚未实现。分叉和内存快照可能扫描整段映射，虚拟映射大小与实际驻留内存分开统计。

`android_get_LD_LIBRARY_PATH` 按配置顺序返回默认命名空间已展开的 `search.paths`，路径之间用冒号分隔。空列表不写入，未配置默认命名空间时返回 `Unsupported`。缓冲区过短或不可写时，运行实例报告 `EmulationFault`，不会写出部分结果。该错误路径未复现 bionic 的进程中止信号。派生进程执行新文件时仍需所选链接器配置覆盖该文件所在目录。

[APS2 解析](../code/cmake/Aosp15Linker.cmake)从 bionic 的 SLEB128 和重定位迭代器生成构建目录副本。框架对计数、分组、移位与符号索引设边界，单个 ELF 的格式错误返回给调用方。上游源码目录保持原状。

[宿主属性区](../code/cmake/Aosp15Properties.cmake)直接编译 bionic `prop_area.cpp` 和 `prop_info.cpp`。构建目录内的副本将内存区可用容量设为 `PA_SIZE - sizeof(prop_area)`，并把旧读取接口错误消息的长度显式声明为 `uint32_t` 以匹配 libc++ `atomic_init`。属性名分段、树插入、空间分配及长值存储由 bionic 完成。无法识别修改位置则构建失败。宿主与客体的公开记录布局须一致。宿主只链接内存构造路径，Android 文件访问和日志代码不进入该对象。

[属性路由](../code/cmake/Aosp15PropertyInfo.cmake)编译 `system/core/property_service` 的 `BuildTrie`。所有名称仍指向同一个上下文，类型为 `default`。系统属性表、设备配置和 `/dev/__properties__` 文件由框架管理。不支持多上下文权限策略或在线属性服务。空属性名分段、名称中嵌入 NUL 及无效上下文返回 `InvalidArgument`。属性区容量不足返回 `OutOfMemory`。

| 验收路径 | 范围 |
|---|---|
| `aosp15_bionic` | 用同一份源码编译的 ARM64 函数校验线程标识、管道读写、错误码、共享全局区、静态与动态模块记录、动态槽位复用与回滚后的状态。验证使用 bionic 自身的 TLS 段读取和线程指针计算。 |
| `aosp15_exec` | Worker 按 `DT_NEEDED` 加载日志库。ARM64 入口检查 `fstat`、`fstatfs`、`/dev/zero` 跨页读取、写保护、日志传输长度和退出状态。 |
| `aosp15_constructor_args` | 对照可执行程序入口栈，分别核对启动依赖库和后续 `dlopen` 的 `DT_INIT`、`DT_INIT_ARRAY` 调用顺序、次数和三个参数。 |
| `aosp15_headless` | ARM64 客体验证位图参数、OpenGL ES 空 TLS 分发、符号作用域及服务调用的参数和失败事件。 |
| `aosp15_log` | 通过源编译的 `dlopen`、`dlsym`、`dlerror` 发送日志，核对事件、监控、截断、移除监听器和异常处理。 |
| `aosp15_properties` | 用 AOSP 解析器检查上下文路由、输入边界和容量不足。 |
| `aosp15_property_reader` | 原生 `libc.so` 构造函数初始化属性区，通过 `__system_property_*` 检查序列号、枚举、回调、短值、空值、长值与缺失项。 |
| `aosp15_signals`、`aosp15_loader` | 仅覆盖无需完整用户态库的信号和加载器检查。原测试保留完整依赖。 |
| `android_userland` | 覆盖真实动态库装载、分配器、线程、文件系统、日志、属性和安装上下文。 |

`libduckemu_bionic15.a` 是交叉编译的静态归档，不提供 `libc.so` 的动态链接契约。系统调用入口由 bionic 的 `tools/gensyscalls.py` 根据 `SYSCALLS.TXT` 生成，客体系统调用仍由 DuckDroid2 调度。生成入口数量不能作为系统调用覆盖率。普通 `--init-so` 使用 Worker 同目录的 `aosp15/userland`，缺少平台库时显式报告失败。`--installed-art` 另需 ART、引导类路径、框架和属性配置。原包验收要分别核实实际 SO 加载、后续执行和应用响应。

### 无显示环境下的原生接口

| 客体库 | AOSP 源码与执行边界 |
|---|---|
| [libandroid.so](../code/cmake/Aosp15Android.cmake) | 在构建目录组合 `native_window_jni.cpp` 的 `ANativeWindow_fromSurface` 与 `ANativeWindow.cpp` 中的原生窗口操作。保留查询、引用计数和缓冲区操作的原始函数体。转换 Java Surface 时需要 `android_view_Surface_getNativeWindow`。未构建反向转换、资产管理器、传感器等其他接口。 |
| [libjnigraphics.so](../code/cmake/Aosp15Bitmap.cmake) | 直接编译 `bitmap.cpp` 的 `AndroidBitmap_*`，包括空参数和压缩质量检查。需要 HWUI 对象、像素或编码服务的请求到达 `ABitmap_*`。未编译 `AImageDecoder_*`。 |
| [libGLESv2.so](../code/cmake/Aosp15Gles.cmake) | 直接编译 `GLES2/gl2.cpp`。ARM64 分发器读取 bionic 的 `TLS_SLOT_OPENGL_API`。槽位为空时按 AOSP 分支返回。`glGetString` 等 6 个查询需要 `egl_get_connection`。无 EGL 上下文、驱动或帧输出。 |

[平台入口表](../code/cmake/Aosp15Platform.cmake)同时生成 LLVM 链接接口描述和框架回调表。三个客体库使用 `-z defs` 严格链接。私有依赖 `libduckemu_platform.so` 由当前运行实例解析，公开 API 仍由真实客体 ELF 提供。只有直接声明该依赖的模块可以在重定位时使用这张表。它不会通过 `dlsym` 或其他模块的传递依赖补齐未定义符号。

在缺少服务的情况下，调用私有入口会停止本次客体调用，向调用方返回含符号名的 `Unsupported`。后端通过 `SvcEvent` 记录入口名、线程、前六个参数寄存器、`Unsupported` 和 `-ENOSYS`，不构造 Java 对象或图形连接。空 TLS 分发在客体内部完成，不产生服务事件。通过初始化不能证明已解码、绘制或展示图像。

## 与 unidbg 的比较标准

目标是在真实目标上减少手工适配，提高失败定位能力，并在执行结果一致的前提下降低资源占用。每组记录框架版本、原始 APK 和 SO 的哈希、ABI、Android 版本、入口、输入、预期结果的独立来源、机器配置和重复次数。分开记录直接调用和应用自然启动。某一侧缺少可比路径时单列说明。

| 顺序 | 验收问题 | 记录依据 |
|---|---|---|
| 1 | 指定 SO 自然执行了吗？ | 核对原文件与实际映射的身份，记录自然调用路径上库内指令的执行位置、结果或可核对的副作用。只有映射、构造函数或 JNI 初始化记录时，后续调用仍待验证。 |
| 2 | 运行实例能继续响应吗？ | 挂接入口须核对 `Application.attach` 及同一运行实例的后续请求与响应。完整应用入口还须核对 `onCreate()`。单独报告重复运行与销毁情况。 |
| 3 | 需要多少手工适配？ | 分列通用依赖的文件数与字节数、目标专用的代码和配置、未支持与近似行为。禁止用假返回值或替代库补齐验收。 |
| 4 | 失败能否定位？ | 每次只改变一项输入。核对框架主动报告的首个失败项、实际错误、最后完成阶段与结束状态。未采集到原因时标为未知。 |
| 5 | 等价结果下资源开销如何？ | 分别测量同机冷启动与稳定请求的耗时、吞吐量、进程集合的 RSS、PSS 和销毁后占用。保留测量次数和原始分布。 |

未通过适用的执行验收时，资源数据只作诊断。固定内存上限、较早退出或减少实际工作量均不能作为低内存优化的证据。比较结论只适用于有对照数据的版本、目标和路径。

## 三态定义

系统调用处理器用 `SyscallContext::degrade(reason)` 标记已知的语义缺口。缺少处理器时，分派器标为 Unsupported。检查实际运行时，保留 `svc.log` 的返回值和 `note` 列，并核对目标是否依赖该行为。

| 状态 | svc.log note | 含义 | 接入时怎么处理 |
| --- | --- | --- | --- |
| **Supported** | `{}` | 本次有处理器且没有显式降级记录 | 核对相应输入、返回值、写回内容与后续状态 |
| **Degraded** | `{"degraded":1,"reason":"..."}` | 返回值看似正常，但已知的效果被跳过；目标可能因此走回退路径 | 看目标输出是否依赖它：不依赖就冻结并记录；依赖就补最小语义 |
| **Unsupported** | `{"unsupported":1,...}` | 没有任何 handler，返回 `ENOSYS` | 同上；涉及网络/进程/信号投递的，升级为设计决策，不顺手实现 |

`duckemu_worker --trace` 输出失败时，标准错误的 `svc_trace=incomplete` 记录路径、首次错误、已刷新条数和原执行状态。原状态为 0 时工具返回 1，非零状态保留。使用 `trace_viewer summary <文件>` 统计，使用 `trace_viewer list <文件> --degraded` 查看显式降级项。未标注降级的调用仍需独立验证。

## 初始化分层验收

每层单独报告通过、失败、未执行或不适用，并给出证据、耗时与失败原因。前置阶段失败后，未执行的阶段保留未执行状态。

| 层级 | 通过标准 |
|---|---|
| L1 ELF 加载 | ELF 映射与必要依赖加载完成 |
| L2 动态链接 | 必要符号已解析，重定位完成 |
| L3 构造函数 | 必要的构造函数均正常返回 |
| L4 JNI_OnLoad | 入口存在时正常返回有效 JNI 版本，并检查 JNI 诊断。入口缺失时标记不适用 |
| L5 JNI 绑定 | 所需方法已通过动态注册或静态绑定解析 |
| L6 实际调用 | 初始化后至少一次真实 JNI 调用得到可独立核对的结果 |
| L7 环境一致性 | 所依赖的安装信息、文件、签名、资源、类加载器、对象和应用上下文一致 |
| L8 稳定性 | 重复运行的关键结果一致，运行实例可正常销毁，相关资源可回收 |

纯原生库将无关的 JNI 阶段标为不适用。带 Java 依赖的目标须通过所有适用的前置检查、L6 和所需的 L7 检查。严格模式出现 JNI 诊断错误时，保留返回值并报告失败。

## Android 15 模拟安装

[环境部署与实例操作](../code/tools/mcp/README.md)将只读系统树、框架辅助模块和每份 APK 的可写数据分开。按照 AOSP `PackageManagerServiceUtils.getNextCodePath` 的目录规则生成两段独立的 16 字节 URL 安全 Base64 随机值。`arm64-v8a` 是 APK 中的 ABI 目录，`arm64` 是 `PackageAbiHelperImpl` 按指令集选择的解包目录。宿主按 APK 内容摘要选择安装记录，客体使用安装路径。保留 `/data/user/0` 指向 `/data/data` 的别名方向，宿主使用相对链接 `../data`。文件读写共用同一目录，链接文本及挂载元数据未复现完整设备。

部署模式按安装 ID 保存用户 0 的客体 UID。范围取自 Android 15 `frameworks/base/core/java/android/os/Process.java` 中的 `FIRST_APPLICATION_UID` 和 `LAST_APPLICATION_UID`。分配策略属于本框架，同包名的不同内容可分别安装。`dd_case_prepare` 将安装响应中的 UID 交给运行实例，Worker 从安装记录读取同一值。`--installed-art --init-so` 将已校验的 UID 传给延迟启动的 ART 子进程。独立安装的用户 0 在单应用地址空间中使用 UID 10000。所有 `--installed-art` 入口在启动前核对安装记录的用户和 UID，缺失、类型错误或越界都会返回 `--apk-install` 的 `invalid_record`。纯原生入口仍可读取无 UID 的安装记录。

客体 UID 和主 GID 进入 `DeviceProfile`，供系统调用、辅助向量、`/proc/self/status`、文件属主及 Binder 使用。仅核对应用自己的文件属主。只读系统文件的属主、补充组和跨进程权限边界没有完整实现。应用身份不改变宿主用户。

### 已部署实例的执行入口

在 `--android-env` 下，`dd_case_prepare` 必须从 `apk` 和 `installation_id` 中选择一个。显式选择 `entry=attach` 或 `entry=application` 时可省略 `library`，准备阶段仍执行安装校验，响应中的 `installation.target` 为 JSON `null`。显式传入 `library` 时须通过目标成员校验，空字符串和 `null` 均无效。两个应用入口均由 APK 自行加载库，选库不影响原生库布局或搜索路径。

默认入口 `entry=library` 要求传入 `library`。准备时核对安装记录并建立运行实例，保留延迟启动的 Java 后端。`dd_case_run` 在同一运行实例内加载系统 libc 和目标库。首次需要 Java 后端时才启动 ART，使用系统引导类路径和安装 APK 的 DEX。仅库入口接受 `library_context`。默认 `none` 使用 DEX 环境，`bind` 在首次启动 ART 时额外绑定安装包，建立 ActivityThread 和包 Context，停在创建 Application 之前。两种模式均不运行 Application 生命周期，也不导入 Application 引用。`dd_application_context` 返回 `NOT_EXPOSED`。

在 `library_context=bind` 下显式指定 `library_inputs` 时，框架在 libc 成功后、加载目标库前向同一 ART 会话发送一次 `library-inputs` 请求。该请求计入 `java_demand`。仅允许在输入类中为尚为空的非 final 静态 Context 或 String 字段提供包 Context、实际库文件路径或父目录。类初始化可能执行应用代码。失败时报告 `step=library_inputs` 并停止，目标库尚未由宿主加载。只有准备阶段显式请求 `asset_copy` 时才复制一个已验证的 assets 成员，副本保留在安装的私有目录内。

安装托管代码后端后，`fork` 子进程可在独立地址空间继续执行原生代码。父进程保留原 ART 会话和引用。子进程及其在 `exec` 前再次创建的子进程没有父进程的对象表，若通过继承的 `JNIEnv` 或 `JavaVM` 调用 JNI，则该次执行以 `Unsupported` 结束。成功 `exec` 创建新运行实例，不继承原来的 ART 连接。使用自定义 Java 环境安装器、已发生本地 JNI 调用且没有托管后端、存在自定义宿主回调等情况仍可能导致 `fork` 失败。

标准库可传裸名或完整的 `lib/arm64-v8a/libexample.so`。库入口和挂接入口接受 `assets/libexample.so` 这样的精确成员路径，限 `assets/` 直接子文件。只读访问已安装的原始 APK。该名称必须唯一，条目须为未加密 ZIP32、无压缩或 Deflate、解压后最多 128 MiB 的 ARM64 ELF 共享库。客体路径为 `<source_dir>!/assets/libexample.so`。选中的 assets 成员仅在本次目标记录中出现，不进入已安装原生库索引或库搜索目录。裸名不会触发 assets 搜索。

`java_demand.operations` 记录发往 ART 的操作次数。`total` 等于操作次数之和，也等于 `ok`、`missing`、`unsupported`、`thrown`、`errors`、`transport_failures`、`invalid_replies` 七类结果之和。首个请求的操作和可报告的类名记在 `first_operation` 与 `first_class`。成功时每次启动有一次额外握手，`art_requests = java_demand.total + art_starts`。本地 JNI 处理不计入该总数。

目标库加载成功、严格 JNI 诊断数为零、后端未关闭且实例可继续调用，才返回 `library_initialized=true`。无论 ART 是否启动，`application_ready=false`。失败时 `error.detail.step` 区分 `libc`、`target` 和 `validate`。`dd_case_overview(include_fault=true)` 可复查 `library_result`。此入口的验收范围是 `library`，不对应用身份作出通过结论。

部署模式的 `entry=attach` 通过 `LoadedApk.makeApplicationInner(false, null)` 将包 Context 交给应用，设置 `ActivityThread.mInitialApplication` 后直接建立会话。挂接期间由 APK 决定如何使用资源、私有目录和原生库。框架不预写 assets 到私有目录，不显式装载选中库。挂接及身份核对成功时返回 `application_attached=true`、`application_ready=false` 和 `same_context=true`。验收范围为 `application_attach`，不报告库初始化结果。挂接入口的最后一个启动标记为 D，对应 `attach_session_ready`。完整 Application 入口要求 O，对应 `application_on_create`。两种标记不可混用。

部署模式的 `entry=application` 在指定 `library` 时只接受标准库。它运行清单中的 Application 并检查 Context，不显式初始化选中的 SO。固定安装的 `--installed-art` 保留原配置，不接受该入口参数。

挂接和完整 Application 入口在构造 `LoadedApk` 前调用 Android 15 的 `ApplicationInfo.initForUser`，校验进程 UID、凭据加密存储（CE）和设备加密存储（DE）目录与安装记录一致。创建应用类加载器前，`VMRuntime` 接收包名、默认数据目录和目标 SDK。创建 Context 后，框架分别检查默认、CE 和 DE 上下文的 `getDataDir()` 及存储标志。日志中的 `DUCK_ART_STORAGE_CONTEXT_OK` 只确认这三组路径与标志一致。包管理服务返回的 `ApplicationInfo` 还须通过客户端的目录校验。

查询应用身份时，读取 `ApplicationInfo.credentialProtectedDataDir`、`deviceProtectedDataDir`、`dataDir` 和 `Context.isDeviceProtectedStorage()`。仅当默认目录与当前存储类型对应的路径一致，并且 CE 和 DE 分别匹配安装记录时通过校验。声明 `directBootAware` 本身不决定默认目录。安装记录中 `data_dir` 的含义固定为 CE，运行中的 Context 使用 `data_dir` 表示实际选定的默认目录。

在挂接前，`user` 本地服务核对应用 UID 和 CE、DE 两个目录。当前仅支持已启动且存储已挂载的用户 0。缺少目录会中止绑定。当前用户可查询 `isUserRunning`、`isUserUnlocked` 和 `isUserUnlockingOrUnlocked`。跨用户查询抛出 `SecurityException`。安装期间没有锁屏、解锁或用户切换过程。首次打开 CE 中的 `SharedPreferences` 仍经过 Android 的 `ContextImpl` 用户状态检查，XML 由 `SharedPreferencesImpl` 在应用私有目录中读写。

`content` 本地服务只处理用户 0 在同一 ART 进程内注册、注销和通知观察者的请求。`content://` URI 按 authority 和路径段匹配，支持子树、自身通知与 `NOTIFY_SKIP_NOTIFY_FOR_DESCENDANTS`。匹配后按观察者分组，锁外调用 Android 的 `IContentObserver.onChangeEtc`。进程退出后注册失效。这里未实现 Provider 实例访问、Provider 访问授权、跨进程通知、后台延迟与网络同步。带同步标志的请求仍在进程内分发，另输出 `DUCK_ART_CONTENT_SYNC_UNAVAILABLE`。其他服务方法显式报告不支持。

单个 ART 进程可查询当前应用的启动信息。`activity` 依据当前进程的 UID、PID、进程名、请求时刻和绑定时刻生成独立的 ApplicationStartInfo。进入 Application.onCreate 时再记录该阶段的时间。记录限定在本次进程内，启动类型为冷启动，触发来源为 OTHER。这里没有桌面启动意图、首帧或跨进程历史。

动态广播仅支持当前应用在用户 0 内的普通通知。注册时复制 IntentFilter，投递时按 action、类型、URI 和类别匹配，同一接收器匹配多个过滤器时只提交一次。受保护 action 取自 framework-res.apk 的 AndroidManifest.xml。未合并其他系统应用的受保护 action，未实现权限广播、有序广播、粘性状态、静态接收器或跨进程分发。广播和闹钟的回调使用 Android 客户端选择的 Handler。独立 ART 的主线程运行 Worker 请求循环，默认主线程的消息队列没有持续消费。需要实际异步回调时传入运行中的 HandlerThread 所属的 Handler。

`alarm` 处理本包的非唤醒单次监听器，支持 ELAPSED_REALTIME、RTC、替换、取消和完成通知。RTC 在提交时按当前墙钟折算，最小延迟为 5 秒。不会跟踪后续墙钟变化。没有 PendingIntent、重复定时、唤醒、空闲策略、跨进程持久化或精确闹钟授权策略。普通监听器不会生成 AlarmClockInfo。

`shortcut` 在当前进程内保存本包的动态快捷方式。支持设置、追加、查询、按 ID 删除及清空。使用 Android 的 ShortcutInfo 和 Parcel 隔离写入对象与读取结果。进程结束后记录失效。没有桌面进程、固定或清单快捷方式、发布限流、图标持久化和 Activity 可启动性校验。

`connectivity` 查询先核对 ACCESS_NETWORK_STATE。客体没有 IP 网络后端时，首次获准的查询会尝试分别创建 IPv4 和 IPv6 数据报套接字，不发包。仅当两种地址族都明确不可用时，当前网络、网络信息、能力和链路属性查询返回空，网络列表为空数组。发现可用套接字或其他错误时显式失败。未提供网络传输、网络回调、代理或网络切换。

`package` 的 hasSystemFeature 读取部署目录中各分区和 APEX 的特性 XML。按名称取最大版本，应用 notLowRam 和 unavailable-feature 条件。缺失的链接目标会输出 DUCK_ART_FEATURE_XML_UNAVAILABLE。未合成运行期推导的特性或加载设备 SKU 子目录。静态特性声明不能证明相应设备或服务可用。

安装记录中的 `abi` 指定运行环境。只有 `native_libraries` 含标准 ARM64 库时，Worker 才把该 ABI 传给 Android 的 `ApplicationInfo.primaryCpuAbi`。是否解压不影响这项选择。只有资源文件、空库列表或无该字段的旧记录保留空值。使用 [PackageParser.generateApplicationInfo](https://android.googlesource.com/platform/frameworks/base/+/cc8bb19595c661f5cf42f330457000e643c67d1b/core/java/android/content/pm/PackageParser.java#8029) 生成已安装用户的视图，经 `Parcel` 把进程侧数据和包管理服务的解析对象分开。创建加载器前和包管理客户端解码后均检查安装状态。

挂接和完整 Application 入口在绑定进程时调用 Android 15 的 `Process.setStartTimes`。独立 ART 没有 ActivityManagerService 下发的启动请求时间。框架 JNI 注册完成时首次读取客体 `SystemClock`，把这组读数写入 `AppBindData` 和 `Process` 的请求时间。开始绑定 `ActivityThread` 时再次读取经过时间和运行时间，作为启动时间。请求时间不含启动独立虚拟机的耗时。

应用 Context 创建后，两个入口都在初始化 Instrumentation 前调用系统的 `NetworkSecurityConfigProvider.install(context)`。应用的网络安全配置由 Android 框架读取。安装失败会中止启动。此步骤不创建网络连接。库入口不绑定应用进程。

普通应用以系统资源的配置初始化 `ActivityThread` 的配置控制器，并通过资源管理器应用普通配置和默认兼容配置。独立 ART 没有系统服务下发的设备配置。进程名来自清单，绑定到 `Application.getProcessName()` 和 `Process.myProcessName()` 对应的 Java 状态。独立 `dalvikvm64` 未创建原生 `AndroidRuntime`，此步骤不改写原生参数块或内核线程名。

挂接前按 [ActivityThread.setupGraphicsSupport](https://android.googlesource.com/platform/frameworks/base/+/cc8bb19595c661f5cf42f330457000e643c67d1b/core/java/android/app/ActivityThread.java#7119) 的目录逻辑，用 `Context.getCacheDir()` 设置 `java.io.tmpdir` 和 `TMPDIR`。可从 `DUCK_ART_TEMP_DIRECTORY` 读取两个实际值。缓存目录为空或设置环境变量失败时输出 `DUCK_ART_TMPDIR_UNAVAILABLE`。这些记录均不能证明应用挂接已返回。

### Java 挂接采样与方法跟踪

部署方式支持 `duckemu_mcp --android-env DIR [--art-monitor DIR] [--no-art-method-trace]`。`dd_case_prepare` 在执行客体代码前为当前运行实例创建 `JavaHistory`。`library`、`attach` 和 `application` 都记录实际发往 ART 的协议交互。挂接和完整 Application 入口默认额外记录启动阶段的服务应答、签名、DEX 方法参数与返回值、VM 事件元数据以及 ART 方法事件。末尾的 `--art-method-trace` 显式选择默认行为。`--no-art-method-trace` 关闭这些附加记录，仍保留主线程栈采样、协议交互和框架事件监控。观察沿用首次握手的超时预算。

部署模式默认在 `analysis/` 创建 `art-XXXXXX.tsv`。准备、运行、失败详情和普通 `dd_case_overview` 提供 `monitor.file`、`monitor.directory="analysis"` 和记录状态。若指定已有可写目录 `--art-monitor DIR`，日志写入该目录，响应省略目录路径。固定安装模式 `--installed-art` 须显式启用此选项，查概览时设 `include_fault=true`。创建监控文件失败时准备在 `step=art_monitor` 停止。

`monitor.scope=framework_events`。用 `source` 和 `seq` 标识记录，按 `source=worker`、`image` 和 `related` 将 `svc` 与应用路径及文件操作关联。名称用运行实例内的编号表示。普通 `openat` 成功无法区分新建与打开已有文件，成功的排他创建用 `create_exclusive` 表示。阻塞后尚未完成的调用可能没有记录。MCP 本地系统调用摘要仍为 `mcp_instance_only`。监控 TSV 同步追加，独立于 Java 记录的容量限制，大小没有固定上限。实例销毁后保留文件。

部署单库可在准备时设置 `library_monitor=true`。监控文件中的 `source=mcp` 会包含本地运行实例及其 fork、exec 映像，`source=worker` 仍为独立的 ART 后端。默认关闭。仅监控元数据时不自动生成子进程原始系统调用日志。开启后按以下规则核对管道和等待。

- `pipe` 行的 `value` 是运行实例及派生进程共享的虚拟管道 inode。成功的 `pipe2`、已识别管道的 `read`、`write` 和 `writev` 使用同一编号，跨描述符复制和映像替换保留。不同来源或不同运行之间不能用编号关联。
- `pipe` 行的 `pending` 表示调用挂起，`complete` 表示已发布结果，可能是错误。按 `source`、`image`、`related` 关联 `svc`、`read_result` 或 `write_result`。这里的 `related` 是映像内的调用发起序号。结果行的 `value` 为返回字节数或负错误码。确认读取长度大于零后才能将返回 0 解读为 EOF。挂起后未见完成行无法推定返回值。
- `wait_result` 的 `related` 是请求的正 PID，未选定正 PID 时为 0。非阻塞查询返回 0 表示当时没有可报告的匹配状态。回收状态另见 `process/wait4/reaped`，仅在写回状态指针时记录。
- `mono_us` 是宿主记录事件的单调时间。发布顺序可能不同于调用发起顺序。按管道编号和调用序号核对读写，不能单凭时间间隔判定因果关系。挂起和结果记录均不保存管道载荷。

`thread/created` 的 `value` 为创建线程的 TID。每个进程映像的主线程填 0。用 `process/image` 核对父进程号，用 `process/fork` 核对调用线程和子进程号。定时等待实际阻塞后，若到期使系统调用完成，依次发布 `thread/blocked`、`thread/runnable` 和对应的 `svc` 结果。到期后仍需等待时不发布可运行事件。

启用运行监控后，`scheduler / execution_wait_us` 记录宿主线程在客体调度循环中请求执行锁至取得锁的时间。用 `image`、`pid` 和 `tid` 确认线程。`status=first` 为该线程首次取得执行锁，之后只记录等待至少 100 毫秒的轮次，标为 `slow`。`value` 的单位为微秒，使用宿主单调时钟。计时不含客体系统调用的睡眠、拿锁后的退出回收及客体执行时间。线程可能在取得锁后发现停止请求，因此该记录不能证明客体已执行指令。尚未取得锁的等待没有完成记录。

`scheduler / futex_wait` 记录同一地址空间（world）内已入队的 futex 等待。等待字的值与另一线程的 TID 相同，且等待地址等于该线程登记的退出清零地址时，`status=clear_tid`，`value` 为该线程号。其他情况记作 `unmatched` 和 0。记录不含原始地址或任意等待字。该匹配仅描述入队时的状态。判断何时解除等待需对照同一运行实例内的 `thread` 和 `svc_pending` 记录。调度器顶层调用超时后，在请求各线程停止之前记录 `scheduler / call_timeout / stop_requested`。之后的退出事件不能单独证明线程自然完成。

部署模式的 `dd_java_history(stream="runtime")` 读取当前实例的 `monitor.file`。与 `methods` 一样，`rows` 是 TSV 字符串，`header` 单独返回，`next_offset` 为本流的字节游标或 `null`。`source` 含 `file` 和获取文件快照时的 `bytes`。`runtime`、`calls` 和 `vm` 的 `mono_us` 均使用宿主单调时钟，可查找相邻事件。协议传输延迟、缓冲和并发可能影响记录顺序，不能据此断定调用关系。

四种流均可指定 `before="end"` 读取末页，将响应的 `previous_before` 作为 `before` 读取上一页。十进制字节游标指向的行不计入该页，`null` 表示没有更早的完整行。每页按文件顺序返回，`offset` 和 `before` 互斥。末页跳过无换行符的尾部残片，以页级 `trailing_bytes` 报告字节数。此值独立于 ART 二进制方法流的解码结果。

`receive_seq` 从 1 开始，仅为成功写入的两种 JSONL 记录编号。它表示宿主接收并保存的顺序，无法还原所有客体线程的执行顺序。检查丢弃计数、写入错误和观察器状态后再解释记录缺口。TSV 的序号不参与合并。

宿主在部署目录的 `analysis/` 下创建私有文件，`calls` 和 `vm` 各使用独立的 JSONL 文件，`methods` 使用 TSV。只在启用 `methods` 时创建 `vm-*.jsonl`。目录创建模式为 0700，文件创建模式为 0600。目录不能是符号链接，所有者须为服务有效用户，组和其他用户不能有访问权限。无法建立文件时准备失败，`step=java_history`。`calls` 和 `vm` 各限 16 MiB，`methods` 限 128 MiB。`rows` 不含 TSV 表头，`bytes` 包含表头。若再写一个记录或一批方法事件会超过上限，保留已有内容并设置 `capped`。`dropped` 统计未写入的行数，`write_errno` 记录写入错误。销毁实例关闭文件描述符并保留文件。部署服务通过 [`dd_java_history`](../code/tools/mcp/README.md#分页查看-java-记录) 分页读取当前实例已写入的完整行，包括失败后保留的实例。

服务调用、DEX 方法和 VM 事件在启动协议的 `E` 之后、最后的 `D`、`O` 或异常回复之前，以 `I` 帧与其他检查点交错发送。每帧含 4 字节大端长度和最多 4096 字节 UTF-8 JSON，载荷不允许原始 CR、LF 或 NUL。接收端校验事件结构，`invalid_packets` 统计被拒绝的事件包。宿主写入流内序号 `seq`、同一实例的 `calls` 与 `vm` 共用的 `receive_seq`、收到事件时的 `mono_us` 和从记录创建到接收事件的 `elapsed_us`。在 `calls` 中使用阶段和 `call_id` 关联调用与结果。服务记录只包括已观测到的代理调用、已解码的包管理事务、服务查询及选定的框架边界。`identity_hash` 可能重复，无法保证对象唯一。未识别的字符串标记 `redacted`，超长摘要标记 `omitted=size_limit`。

启用启动方法跟踪时，Worker 通过 `-Xplugin:libopenjdkjvmti.so` 加载与 Android 15 ART 匹配的 Java 虚拟机工具接口（JVMTI）插件。插件在 ART 初始化时可能将运行时设为可调试状态，并对引导映像执行反优化，见 AOSP 15 `art/openjdkjvmti/deopt_manager.cc` 的 `DeoptManager::FinishSetup`。启用回调可能改变执行时序。部署校验不保证插件可加载。插件加载失败时可能尚未执行 Java 入口。

[辅助库](../code/tools/art/host_app/dex_events.cpp) 在构造 LoadedApk 之前请求方法进入、退出、异常事件和访问局部变量的能力。观察持续到本次启动窗口结束。`phase=dex` 只观察声明类由非引导类加载器加载的方法，可能包含依赖库和声明为 native 的方法。按 `call_id` 配对。非零 `parent_call_id` 表示当前线程最近的受观察上层调用，零表示无已记录的上层帧。中间的引导类方法被跳过。方法名和签名中特殊字节使用 `%HH`。回调内部重入不重复记录，每线程最多跟踪 512 层。

`MethodEntry` 按 DEX 入参寄存器读取最多六个显式参数，忽略隐式接收者。`MethodExit` 正常退出时按声明的返回类型解析 `jvalue`，异常退出写 `event=throw` 和 `exception.unavailable="unwind"`，没有可用返回值。基本类型、空引用、对象摘要和不可用标记见[返回值编码](../code/tools/art/README.md#dex-callback-values)。身份哈希可能冲突，无法据此建立确定的对象生命周期。观察不到的值不能用默认值替代。

有方法流时，`java_history.dex.observer` 记录 `nativeStartDexEvents` 的观测状态。尚未收到初始化事件为 `not_observed`，收到请求为 `requested`，返回零为 `enabled`，返回非零或发生异常为 `unavailable`。`entered`、`returned`、`unwound` 只统计已经成功写入调用文件的 DEX 事件。`unavailable_results` 统计 `result` 中含 `unavailable` 的正常退出记录。无回调、符号过长、进程提前退出和写入错误都可能使记录不完整。仅凭初始化成功或计数为零无法断定覆盖完整。

同一启动窗口的 `dd_java_history(stream="vm")` 返回事件元数据。`java_history.vm` 和该页 `source` 包含文件摘要以及与以下七种 `event` 同名的行数统计。未启用 `methods` 时查询 `vm` 返回 `NOT_EXPOSED`。每行的 `phase` 固定为 `vm`，`tid` 和 `parent_call_id` 为非负整数。非零 `parent_call_id` 引用同线程最内层活跃的受观察 DEX 调用，对应 `calls` 的 `phase=dex` 和 `call_id`。零表示未记录到此类调用。`seq` 在本流独立编号，`elapsed_us` 和 `mono_us` 采用宿主接收时间。

| `event` | 字段及语义 |
| --- | --- |
| `class_prepare` | `class` 为非引导类加载器所定义类的二进制名，`loader_hash` 为定义加载器的整数身份哈希，可能冲突。类准备事件也可能涉及依赖库和动态代理，无法据此确认类初始化已完成。 |
| `exception` | `exception` 为异常类型字符串，`method` 和 `signature` 为抛出位置所属方法及签名。布尔值 `predicted_catch` 表示 ART 是否找到可能的 Java 捕获位置。仅当 `BaseDexClassLoader.findClass(String)` 抛出 `ClassNotFoundException` 且参数寄存器仍可读时，才尝试记录 `lookup_class`。只保留不超过 256 个 ASCII 字符的名称，允许字母、数字、下划线、点和美元符号。 |
| `exception_catch` | ART 报告进入 Java 捕获处理器。`exception` 是异常类型，`method` 和 `signature` 标识处理方法。该事件不含 `predicted_catch` 或 `lookup_class`。 |
| `dex_open`、`dex_exit` | Android 15 `dalvik.system.DexFile.openDexFileNative` 和 `openInMemoryDexFilesNative` 的进入与退出。 |
| `native_load`、`native_exit` | `java.lang.Runtime.nativeLoad` 的进入与退出。 |

两组进入、退出事件都有 `method`、`signature` 和正整数 `open_id`。同一运行实例内按事件组和 `open_id` 配对。退出额外包含 `outcome`，取值为 `returned`（正常返回非空引用）、`null`（正常返回空引用）或 `throw`（异常退出）。未观察到退出时结果未知。`vm` 不保存路径、文件或缓冲区内容、返回文本和异常消息。单项观察或未观察到某事件均不足以确认或排除特定 DEX 的解密、装载或执行。

`calls` 和 `vm` 的可选字段 `enclosing_open_id` 为非负整数，正值引用同一线程最内层受观察的加载，零表示未取得外层加载编号。加载进入、退出使用同一外层编号。服务调用逐事件读取发送线程的状态，不跨线程传播。未启用、观测不可用或旧版协议可以省略该字段。只有带非零 `parent_call_id` 的加载进入可以附加 `parent_dex_pc`，取值为 32 位无符号整数。它表示上层方法的 DEX 指令位置，单位为 16 位代码单元，详见 [VM 事件](../code/tools/art/README.md#vm-events)。

`java_history.vm` 和 VM 页的 `source` 提供 `unmatched_count`、`unmatched`、`unmatched_exits` 及 `pairing_incomplete`。接收端仅配对成功写入的记录，核对事件组、编号、线程、父调用、方法及签名。双方都有外层加载编号时还要求它们一致。最多保留 512 个待配对项，超过时最早一项仅计入总数。列表按 VM 进入序号倒序，最多八条。超限、重复的待配对编号、未配对退出、VM 丢行、无效的 VM 包或无法分类的包均将完整性标志 `pairing_incomplete` 设为真。仍未返回的进入单独存在时不改变该标志。标志为假也不能保证观测端已发送全部事件。

AOSP 15 `art/openjdkjvmti/events.cc` 的 `FindCatchMethodsFromThrow` 预测捕获位置时跳过中间的原生帧。`predicted_catch` 的两种取值均无法证明异常是否实际被捕获。同一帧可以抛出并处理异常，单个异常也可能引起多层展开，`vm` 中的 `exception` 与 `calls` 中的 `throw` 不能按顺序逐一配对。

`exception` 和 `exception_catch` 可带各自的 `dex_pc`，按 DEX 的 16 位代码单元计数。0 是有效位置。原生方法、未知位置或查询失败时省略。记录不含异常对象标识，同线程同类型的两条事件不足以确定是同一对象。进入处理器也无法证明后续正常返回。Android 15 ART 在订阅 `ExceptionCatch` 时要求完整反优化，可能改变运行开销和时序。关闭 ART 方法跟踪时不订阅此事件。

`phase=jni` 的记录由宿主在协议请求发出前和应答返回后生成，`tid=0`，调用编号与 Java 服务侧独立。`args` 只含操作名、参数数量和可用的签名、接收对象编号。`result.status` 反映协议状态，先于各操作的类型校验与对象导入。字符串内容不进入应答摘要。完全在本地处理的 JNI 操作没有对应的后端记录。

启动协议在 `V` 与 `C` 之间可发送一次 `G` 帧，后接 4 字节大端无符号长度和清单声明的 Application 类名。名称按诊断规则限制在 192 字节以内，无法表示时为 `unknown`。仅收到 `G` 后才允许在 `B` 与 `M` 之间重复发送 ASCII 数字 `0`、`1`、`3`、`5`、`7`。第 0 位表示 `Application.attach`，第 1 位表示声明类的 `attachBaseContext`，第 2 位表示挂接内的库加载调用。数字 `0` 表示该次未观察到挂接栈帧。扩展采样每次等待 600 毫秒，在调用结束前最多尝试 768 次，收到库加载进度标记 `L` 后继续采样。

收到 `G` 后，`java_stack.application_class` 表示声明类，`flags` 按接收顺序保存数字字符串，每次采样一个字符，长度为 `samples`。`attach_samples`、`declared_attach_samples` 和 `load_samples` 分别统计包含挂接、声明类回调和库加载的样本数，同一次可以计入多项。`limit_reached=true` 表示已收到 768 次采样。未收到 `G` 时省略 `java_stack`。

用 `application_checkpoints` 核对一次性进度标记。非零采样必须在挂接标记 `T` 之后，含库加载的采样还必须在 `L` 之后。短调用可能落在采样间隙。栈帧消失不能区分正常返回与异常退出。只有收到 `M` 才能通过握手确认 `LoadedApk.makeApplicationInner` 已返回。

默认配置下，挂接或完整 Application 入口的 `dd_case_prepare` 返回 `art_method_trace=true`。库入口跳过跟踪。检查运行响应或 `error.detail` 中的 `art_method_trace` 对象。销毁前可用 `dd_case_overview(include_fault=true)` 复查。Android 15 在创建 Application 前开始记录，在离开启动流程时停止。挂接入口跳过框架的 `onCreate()` 调用。宿主通过保留的文件描述符读取应用缓存目录内的临时文件，读取上限为 16 MiB。

| `state` | 可确认的范围 |
| --- | --- |
| `deferred` | 尚未运行。 |
| `unavailable` | 未读到跟踪数据。 |
| `read_failed` | 读取或清理失败。 |
| `incomplete` | 未读到完整的结束摘要。 |
| `overflow` | ART 报告数据溢出。 |
| `invalid` | 数据格式校验失败。 |
| `unsupported` | 不支持该跟踪版本。 |
| `complete` | 结束摘要有效且未报告溢出。 |

`deferred`、`unavailable` 和 `read_failed` 仅返回 `state`。原文件超过 16 MiB 时只解码前 16 MiB，额外返回 `input_truncated=true`。其余状态下，`records` 统计已解析的全部方法事件。`methods` 仅列出[指定签名](../code/src/mcp/art_method_trace.hpp)中有事件的生命周期、加载、包信息和签名方法。每项包含方法名 `method`、进入次数 `entered`、正常返回次数 `returned` 和因异常展开栈帧的次数 `unwound`。这些是跨线程计数，无法配对某一次调用的进入与返回，也不包含参数和返回值。进程中断时，ART 可能丢失尚未写出的线程缓冲区。此时不能根据缺失的事件判断方法是否执行或返回。`complete` 仅表示跟踪流完整，不能证明整个 DEX 已执行或挂接成功。

方法流在解码时中断，`art_method_trace.stream_end` 记录第一个未完成包的起始字节偏移 `offset` 和剩余字节数 `trailing_bytes`。`reason=missing_summary` 表示前缀结束在完整包边界，缺少最终摘要。`partial_header` 表示流头不完整，`partial_packet` 表示尚无法识别包类型。`partial_thread`、`partial_method`、`partial_event`、`partial_summary` 分别表示线程定义、方法定义、方法事件和结束摘要不完整。读到过完整事件时，`last_thread_id` 和 `last_clock_us` 对应文件顺序的最后一条事件。若 `input_truncated=true`，以上信息只描述读入的前缀。

`java_history.methods` 的 TSV 逐条记录已解码的 `enter`、`return` 和 `unwind`，包含汇总表以外的方法。`seq` 表示 ART 线程缓冲区刷入文件的顺序。`thread_id` 为 ART 编码，不保证和客体 TID 一致。`clock_us` 使用跟踪时钟，双时钟格式另有 `thread_cpu_us`。符号中的特殊字节用 `%HH` 转义。方法流不含参数或返回值。即使 `art_method_trace.state=complete`，仍需独立核对 TSV 的写入状态。

启用方法跟踪时，声明类名帧 `G` 后可跟一次 `K` 帧。载荷包含两个大端 32 位计数和两个 64 字节小写十六进制 SHA-256，分别取自客户端自检的 `PackageInfo.signatures` 和当前签名者列表的第一项。只在 `K` 已收到、`B` 和 `M` 之间接受签名应答帧 `Q`。此时的 `Q` 和 `P` 之前的包缓存帧按阶段区分。两个帧均使用 4 字节大端长度前缀。

应答载荷由请求标志、签名数量、状态字节和版本字节 1 组成。前两项为 32 位大端整数。状态字节的第 0 至 5 位依次表示存在 signingInfo、旧版数组与自检结果一致、可见声明类的 attachBaseContext、可见 ApplicationPackageManager.getPackageInfo、版本化查询、可见 Application.attach。只保留前 64 条写入 Parcel 的签名应答。客户端缓存命中不会产生服务端应答。见 [MCP 的签名核对说明](../code/tools/mcp/README.md)。

### 平台权限与应用解析

`apk_install.py deploy` 调用 `duckemu_worker --export-platform-permissions BOOTCLASSPATH_FILE`，复用安装模式的虚拟机启动配置，在独立临时写根内以用户 0 的 `FIRST_APPLICATION_UID` 启动 ART。该进程不安装应用，不分配持久 UID。Android 15 `AconfigFlags.java` 为系统 UID 增加配置来源，因此导出使用普通应用 UID。`HostAppProcess.PlatformPermissions` 经 ROM 的 `ApplicationPackageManager` 调用 `getPackageArchiveInfo` 解析 `/system/framework/framework-res.apk`。导出阶段没有应用 Context 和包管理服务，若 ROM 需要向服务查询额外特性，导出会失败。

只读表头为 8 字节 ASCII `DDPERM01`，接着是两个大端 32 位无符号整数，分别表示定义条数和载荷字节数。载荷为当前 ROM 通过 `Parcel.writeTypedArray` 写入的 `PermissionInfo[]`，仅在同一组部署输入下有效。最多 65535 条、8 MiB。导出时反序列化、检查定义并重新编码，字节必须一致。格式 2 清单记录表和配置输入的 SHA-256。宿主负责核对清单、表头及长度。客体拒绝无效条数、重复定义、非平台包名与尾随数据。表内不含应用请求、UID、授权或 AppOps 状态。

格式 2 部署仅在 Application 入口的 `dd_case_prepare` 中按安装独占读取 `package.cache`。文件由 ASCII `DDPKG001`、64 位小写十六进制缓存键、1 字节至 4 MiB 的 Parcel 和大端 CRC-32 组成。CRC 覆盖前三项，用于检查意外损坏。缓存键取部署清单摘要、按文件名排序的 `/system/etc/permissions/*.xml` 名称和内容摘要、安装 ID、包名、UID 及 `source_dir` 的 SHA-256。可写层不得遮蔽这些输入。缓存留在可信宿主的安装目录，独立于 `code` 和 `state`。

首次解析只保存绑定前的 `PackageParser.Package`。启动握手可在 `S` 与 `P` 之间传输二进制帧或还原确认，沿用原请求期限。`apk_parse` 统计本次解析及序列化检查或还原耗时。`collect_certificates` 始终执行 Android 的真实验证。启动成功并校验 Context 身份后，宿主在同一目录原子发布，释放传输缓冲区。失败不会发布候选数据。缓存无法表示的对象与旧辅助模块可继续按原流程启动，状态见[安装接口](../code/tools/mcp/README.md#重开时复用-apk-解析结果)。

安装权限在 `ContextImpl` 建立后、创建 Application 前绑定。平台定义取自部署表。无表的独立运行或格式 1 环境通过当前 Context 解析系统归档。当前只支持用户 0、默认设备的新安装普通应用，按 `AppIdPermissionPolicy.kt` 中普通权限的安装规则取平台及当前 APK 的 `PROTECTION_NORMAL` 定义与 APK 有效请求列表的交集。权限树仅保留命名空间，不当作权限授予。定义重名时启动失败。`getPermissionInfo` 仅支持零查询标志，按 `PermissionService.kt` 返回带 `FLAG_INSTALLED` 的副本。调用应用的目标 SDK 低于 26 时，非签名权限只显示基础保护等级。`PackageParser.generatePackageInfo` 的 `requestedPermissionsFlags`、`IPermissionManager` 的包名与 UID 查询、`IActivityManager` 的权限检查共享此集合。未绑定时 UID 检查返回拒绝。未实现运行时授权、签名匹配、角色、其他包定义的权限及历史状态迁移。

`InstalledAppOps` 使用 ROM 的 `AppOpsManager` 查询操作范围、读取限制、关联开关与默认模式。`checkPackage` 核对本次安装的 UID 和包名。默认设备上的普通和 raw 检查按无覆盖记录处理，匹配本包时取关联开关的默认模式，其他包取原操作默认模式。受限读取抛出 `SecurityException`。当前未实现操作记账、模式写入、监听、虚拟设备或跨包状态。权限和操作模式独立，不能从其中一项推导另一项。

AOSP `system/core/rootdir/init.rc` 指定 `/data/resource-cache` 权限为 `0771`。框架从 `OverlayConfig` 调用 `androidfw/PosixUtils.cpp` 的 `ExecuteBinary` 时，子进程执行 `setgid(getgid())` 和 `setuid(getuid())`，再启动系统的 `/system/bin/idmap2`。客体真实、有效、保存的 ID 共用同一个配置值。仅接受恢复当前 ID，保留值 `UINT32_MAX` 返回 `EINVAL`，其他变更返回 `EPERM`。不修改宿主凭据，不实现特权身份转换或系统级用户管理。Android 15 `frameworks/base/cmds/idmap2/libidmap2/FileUtils.cpp` 的 `UidHasWriteAccessToPath` 仅允许 root 和 system 向该缓存目录写入映射。普通应用启动成功不证明系统资源覆盖层已就绪。验证资源映射时需要检查生成文件及其读取记录。

## APK 类声明与 JNI 注册

`--init-so --apk-install` 在没有 ART Worker 的情况下，按 VFS 路径规则从安装记录首个只读根目录解析 `source_dir`。JNI 先复用当前 JavaWorld 环境的声明，再查 `libcore/api/current.txt` 中的 `java.*` 普通类和 APK 根目录中的标准 DEX。显式 `--art-worker` 或 `--installed-art` 使用其自身的类加载器，启动或请求失败会原样传播。未指定任何类来源的普通 `--app` 只查本地声明。

`--dex-loader PATH` 为 `--init-so` 增加一个明确的宿主文件来源。可以使用单个标准 DEX，也可使用根目录含 `classes.dex` 的 APK、ZIP 或 JAR。普通 JVM `.class` 文件不在解析范围内。参数限一次，与 `--art-worker`、`--installed-art` 互斥。加入前检查常规文件、归档目录和主 DEX，校验失败会在目标初始化之前终止。后续 DEX 按需校验。

独立使用 `--init-so --app PACKAGE --dex-loader DEX --filesystem-root ROM` 且未指定 `--apk-install` 或 ART 时，引导加载器（ID 0）可以从只读根查找系统类声明。已登记的本地类及既有 `java.*` 公开类表保持原有优先级。各来源仅在首次查询相应命名空间时解析。

| 未命中的类名前缀 | 相对只读根的归档路径 |
|---|---|
| `android/`、`com/android/internal/` | `system/framework/framework.jar` |
| `dalvik/system/` | `apex/com.android.art/javalib/core-libart.jar` |

每个归档独立按参数顺序选择首个匹配的只读根，不查询可写层。缺档时继续原有委派。已选文件损坏时报告错误，不改用下一根。宿主按需读取 DEX 的类及成员声明。该路径只覆盖引导类路径的一部分，不执行 Java 代码。

加载器的类型声明与实例数据分开处理。普通独立 DEX 对应的本地对象保持 `java/lang/ClassLoader` 身份。导入子类声明不会改变已有对象的类型，也不提供运行时实例字段值。可以使用 `jni_world_test --boot-root ROM` 配合上述两个归档检查类层级、字段描述符、接收对象类型和两份归档的独立查询。

独立模式查询 `framework.jar` 中 `android/` 公开类的 `public static final String` 字段时，优先使用显式提供的属性值。没有显式输入时，只接受声明类 DEX 静态值数组中对应位置明确编码的字符串。数组省略的项、非字符串项和本类 `<clinit>` 有直接赋值指令的字段均不按常量提供。首次读取后保留同一字段的对象身份，拒绝写入。不会把应用 DEX 中的同名字段作为系统输入，也不执行初始化器或推断间接写入。取得服务名称不代表已有服务实例或查询权限。

独立 SO 的 `--property-file` 还可为 ROM 声明的 `android.os.Build` 只读静态字段提供数据。`PRODUCT`、`DEVICE`、`MANUFACTURER`、`BRAND` 和 `MODEL` 分别使用 `ro.product.name`、`ro.product.device`、`ro.product.manufacturer`、`ro.product.brand` 和 `ro.product.model`。`VERSION.SDK_INT` 使用 `ro.build.version.sdk` 的十进制 32 位有符号整数，`VERSION.RELEASE` 使用 `ro.build.version.release`。同一份文件同时用于 bionic。只有显式非空值生效，字段名、声明类及类型必须匹配。分区属性的选择由数据提供方完成。宿主不把设备配置的默认值补入 Java 字段，不运行类初始化器。未提供值、整数格式错误或尝试写入均会报错。

独立入口使用 `--property-file` 时，ROM 中声明的 `SystemProperties.get(String)` 查询 bionic 使用的属性表，包含设备配置和文件覆盖值。Android 15 对缺失键和空值均返回空字符串。未支持双参数版本。该模式的 `Process.isIsolated()` 按当前客体 UID 对 100000 取余，判断是否位于应用 zygote 隔离段 90000–98999 或隔离进程段 99000–99999。其他进程查询不由此推断。

`--bind-snapshot LOG` 可提供一份来自同一安装和 ROM 的可信 `HostAppProcess` 日志。限普通文件，大小为 1 字节至 1 MiB，支持 LF 和 CRLF，不接受 NUL。必须依次含唯一的 `DUCK_ART_ACTIVITY_THREAD_OK`、`DUCK_ART_BOUND_APPLICATION_OK`、`DUCK_ART_CONTEXT_OK`、`DUCK_ART_BIND_ONLY_OK`。进程、应用进程、包名和当前包均须匹配 `--app`。不接收已记录 Application 附着或创建的日志。调用方须自行核对来源与摘要，格式检查无法鉴别日志真伪。

宿主按安装态入口的规则，将记录的 UID 用作客体 UID 和 GID，不改变宿主凭据。ROM 声明必须匹配。独立运行实例以只读引用表示绑定阶段确认的 `ActivityThread` 身份，`currentActivityThread()` 和 `sCurrentActivityThread` 共用该引用。包名来自 `currentPackage`。不复用其他实例的 JNI 地址。

如需读取包 Context，可另传一次 `--dex-context CLASS FIELD`。绑定期间必须有唯一的同包 `notifyDexLoad` 记录，包含 arm64 初始加载器的单个 `/data/app/.../包名-.../base.apk=PCL[]`，并在绑定完成后有 `DUCK_ART_LIBRARY_INPUT_RETURN context`。调用方负责核验对应的原始 DEX、静态字段和安装路径。宿主校验静态 `android.content.Context` 字段和直接读取方法，同类、指令及访问约束与下文字符串规则相同。只读引用限该包的 `ContextImpl`，支持读取 `getPackageCodePath()` 和 `getPackageName()`。后者与 `currentPackageName()` 共用已记录的包名。代码路径只是一项数据，文件内容仍需按需挂载。该功能不启动 Application，不恢复 Java 堆、Binder 或包管理服务。未记录的实例字段和未实现的方法保留诊断。

独立入口可重复指定 `--dex-string CLASS FIELD VALUE`。`CLASS` 是显式 DEX 中声明字段的类的斜杠内部名。`FIELD` 必须是该类实际声明的静态 `String` 字段。`VALUE` 是调用方提供的字段快照，允许空字符串。调用方应保留输入来源，不要将敏感值放入命令行或日志。每个类和字段组合只允许一次。安装记录与 ART 模式不接受这一参数。

宿主在初始化 SO 之前验证该字段和至少一个直接读取方法。读取方法必须是本类公开、静态、无参数、无同步和异常处理的 `String` 方法，全部指令为 `sget-object` 读取指定字段并以 `return-object` 返回同一寄存器。第一次取值时创建字符串，同一运行实例的字段读取和这些方法共用同一对象。快照只读，不执行类初始化器，不推断字段写入来源或模拟后续写入。其他方法仍需独立实现。设置路径字符串不会自动挂载文件。

独立 DEX 模式可在运行实例内保存客体经 `SetStaticObjectField` 实际写入的静态 `String`。字段必须由独立输入加载器定义，且未标记为 `final` 或 `volatile`。仅接受已有内容的 Java 字符串引用或显式的 `null`。重复赋值替换上一次的值，读取时保留对象身份。未写入且没有显式输入的字段仍报告数据不可用。此操作不执行类初始化器，不修改归档或 DEX，也不生成 Java 方法体。

`--dex-string` 绑定在首次读取前后均保持只读。系统字段、其他 DEX 加载器的字段、安装态和 ART 后端不使用这条写入路径。

Worker 的 `framework_classes` 和 `framework_dex_files` 分别合计两个系统归档引入的类及已校验的不同 DEX 条目。`boot_api_classes` 只统计从 libcore 公开 API 表引入的类。`dex_classes` 和 `dex_files` 只统计基础 APK 与显式 DEX 来源。

[宿主构建](../code/cmake/Aosp15Dex.cmake)从 AOSP 的 `DexFileLoader::OpenCommon` 提取内存加载路径，保留 `dex::Verify` 和校验和检查。编译时省去未使用格式化宏依赖的头文件。ZIP 由 Android 源树的 minizip 读取，按 `classes.dex`、`classes2.dex` 至 `classesN.dex` 查找。重复编号、缺号、加密、未知压缩方式、CRC32 错误或 DEX 校验失败会终止解析。每个条目只接受一个标准 DEX，暂不支持 CompactDex 或多头容器。宿主上限为 1,048,576 个 ZIP 条目、256 个 DEX、每个 DEX 解压后 128 MiB、合计 1 GiB。

每个 DEX 加载器最多保留一份当前 DEX 的字节，已扫描文件保留类描述符哈希。哈希仅用于排除未命中，命中后要重新核对真实 `class_def`。再次读取已释放的文件时重新校验。类型引用不构成定义。框架不会自行搜索拆分 APK、嵌套 JAR 或进程中动态出现的数据。

### 独立包查询

`--verified-archive FILE` 限 Android 15 独立 `--init-so --app PACKAGE --dex-loader DEX`，并要求提供同一安装的 `--bind-snapshot LOG` 和 `--dex-context CLASS FIELD`。CMake 配置时需要 OpenSSL 3 的 Crypto 开发文件。缺少依赖的构建拒绝该参数。准备阶段使用 JDK 17 或更高版本和 Android SDK Build Tools 35.0.0 的 `apksigner.jar`。下例的 `APK` 是原始单包，`FACTS` 指向新的私有文件。只在命令成功后使用输出。

```bash
java -Xmx128m -cp "$BUILD_TOOLS/lib/apksigner.jar" code/tools/mcp/VerifiedArchive.java "$APK" > "$FACTS"
```

该助手通过 SDK 的 `ApkVerifier` 在 API 35 下验签，核对签名块中实际的证书字节并读取清单和主 DEX。支持 v2、v3 系列的单个签名者，仅接受无轮换记录、无拆分元数据、根目录单个 `classes.dex`、有普通 `versionCode` 且未指定 `versionCodeMajor` 的包。签名块上限 16 MiB，证书上限 64 KiB。使用了该 SDK 版本的内部读取接口，升级工具需重新核对。准备过程不会执行包内代码。

事实数据文件仅限本地可信助手的原始输出。单行 `DUCK_VERIFIED_APK_V1` 记录包名、版本号、包和主 DEX 的 SHA-256、证书的文件偏移与长度、证书 SHA-256。文件本身没有独立认证。Worker 不重新执行 SDK 验签，使用前要保护输入文件及只读根，避免其他写入方替换文件。Worker 检查包名、文件范围及三项摘要，拒绝被可写层遮挡的基础包。把原始 APK 按绑定记录中的绝对路径挂载在只读根内，将解出的原始主 DEX 用作 `--dex-loader`。不要将事实数据文件放入客体挂载目录。

该选项为绑定的 `ContextImpl.getPackageManager()` 提供只读的归档查询。只支持本包 `getPackageInfo(String, int)` 的 0 和 `GET_SIGNATURES` 两种标志。已提供的字段为 `packageName`、`versionCode` 和 `signatures`。标志为 0 时后者为空引用，使用 `GET_SIGNATURES` 时每次生成独立数组。`Signature.hashCode()` 依照 Android 15 对实际证书编码执行 Java 字节数组散列。其他包、请求标志、字段和方法未提供，均按缺失能力报告。此路径不涉及完整安装状态、系统服务连接或 Java 堆恢复。

### 对象、类加载器与线程

- 每个运行实例独立编号。`0` 为引导作用域。使用安装记录时，基础 APK 为 `1`，显式补充的来源为 `2`。独立 `--app` 只加一个来源时，该来源为 `1`。初始 `FindClass` 使用选定的最外层加载器，注册方法执行期间使用声明类的加载器，返回时恢复原作用域。线程没有活动 Native 调用上下文时使用实例默认值。
- `JavaWorld::addDexLoader(path, parent)` 注册独立来源并返回 ID，默认父级为引导作用域。`installSupplement` 将新加载器选为默认值。类名和定义加载器共同决定类身份，继承、接口、数组和成员使用对应的类对象。`loadClass` 查已定义类并向父级委托，`findClass` 只查当前来源。普通引导类的 `Class.getClassLoader()` 返回共享的 `BootClassLoader`，基本类型返回 `null`。未登记的加载器接收者不支持类查找。
- 本地 `Class.forName(String)` 只解析类型，不执行类初始化。显式 DEX 来源不执行通用 Java 方法体或构造应用对象。可用的只读字段限于上文列出的系统常量、属性和显式快照。需要完整的 Java 执行语义时，应使用配套 ART。宿主模型不推断 ART 内部加载器的 ID。
- `JNIEnv`、局部引用和待处理异常随客体线程隔离。全局引用允许跨线程。嵌套 Native 调用拥有自己的局部引用帧。正常返回时将对象结果提升至调用方，有待处理异常时丢弃返回值。`ThrowNew` 调用对应的异常构造函数，缺实现或构造失败时返回 `JNI_ERR`。`ExceptionDescribe` 记录线程和类型并保留异常，未调用 Java 的 `printStackTrace`。线程退出或分离时释放线程状态。
- 独立 DEX 加载器的 `FindClass` 对有效的普通类名或对象数组元素类名确认未命中时，记录诊断并在请求线程保留 `ClassNotFoundException`。消息采用点分隔类名，支持 `getMessage()`、检查、获取和清除异常。宿主仅实现这部分异常状态，未生成 Java 堆栈。解析失败不产生此类缺失异常。非引导 DEX 加载器的 `findClass(String)` 也可使用斜杠内部名，限当前来源，仍校验名称结构。
- 接入 ART 时，`FindClass` 最终未找到普通类或对象数组的元素类，会记录缺类诊断。框架调用 ART 的 `ClassNotFoundException(String)` 构造函数，消息为点分隔的类名。`ExceptionOccurred` 返回局部引用，`ExceptionCheck` 可重复查询，`ExceptionClear` 清除待处理状态。异常的堆栈和原因链不保证与设备上的原始查找异常相同。构造函数自身抛出的异常保留为待处理异常。解析构造函数或桥接调用失败时记录 `lookup-exception-failed`。加载器内部探测、仅有本地声明的环境、格式错误的数组描述符和成员查找不自动构造该异常。清除异常不会撤销严格 JNI 诊断。
- 对 ART 导入的类，`GetMethodID` 和 `GetStaticMethodID` 在方法名非空、描述符有效、普通方法与 Native 声明查询都明确未命中时返回 0，并通过当前 ART 会话构造 `NoSuchMethodError(String)`。JNI 保留线程已有的待处理异常。内部 `resolveMethod` 探测、后端返回 `unsupported`、传输失败和本地声明缺失均不会触发这项异常构造。诊断仍保留缺失事件。字段查找尚未实现对应的 `NoSuchFieldError`。
- 字段访问诊断保留已解析的名称、签名和操作。查找时区分空类、错误引用和未声明字段。读写时先检查字段 ID，再检查接收者、静态属性、值类型和声明类。可用 [05_jni_env](../code/tests/integration/05_jni_env.cpp) 核对错误分类和正常读取。

### ART 对象与异常

启用匹配的 [ArtWorker](../code/tools/art/README.md#worker-protocol) 后，`NewObject`、`NewObjectV`、`NewObjectA` 对 ART 导入的类、基本类型包装类和下列文件与集合类使用 `construct` 请求。输入是目标类、返回类型为 `V` 的完整构造签名以及实际参数。ART 执行可访问的公开构造函数。JavaWorld 校验返回的运行时类、非零 ID 和 ID 唯一性后创建客体引用。单独对导入类执行 `AllocObject` 不受支持。只加载 DEX 声明无法执行构造函数。

`java.io.File` 和基本类型包装类使用 `Construction::ArtWhenConfigured`。`java.util.HashMap`、`java.util.HashSet` 和 `java.util.ArrayList` 使用 `Construction::ArtWithHierarchy`。已有构造方法的 `GetMethodID` 仅查本地元数据。配置了按需启动的 ART 时，第一次构造即可启动后端。未在本地声明的公开构造重载由 ART 按声明类和完整签名查找，构造方法不继承。

对这三个集合类，`GetSuperclass`、需要沿父类链查找的类型判断以及本地未声明的普通方法查询都可以触发 ART 请求。JavaWorld 从引导类加载器取得直接父类，校验到 `Object` 的继承链后在当前地址空间（world）内缓存结果。接口目标由 ART 的 `Class.isAssignableFrom` 判断。缺失类型、循环继承或通信错误会报告给调用方，失败的父类关系不进入缓存。已有本地方法 ID 和字段声明保持有效。

例如，SO 可以用 `AbstractList.get(int)` 的方法 ID 从 ART 中的 `ArrayList` 取出原对象，也可以在 `HashSet` 上查找继承的公开方法 `containsAll(Collection)`。`IsInstanceOf`、实例方法接收者检查和引用数组写入共用这条父类链。该机制不枚举所有继承成员，也不为本地对象创建 ART 引用。

例如，SO 可以通过 `NewObject` 创建一个 `File`，将它传入 Java 方法，再从返回的 `HashMap` 取回。只要原引用仍有效，`IsSameObject` 可核对对象身份。传入 ART 集合的键和值同样需要能传给 Java。字符串按值传递，往返后不保证引用相同。只有本地表示的普通对象会报告 `guest JNI object has no ART reference`。读取 `File` 路径使用公开方法，ART 不开放私有字段 `path`。

`Boolean`、`Byte`、`Character`、`Short`、`Integer`、`Long`、`Float` 和 `Double` 各自的 `valueOf(基本类型)` 在配置 ART 后调用 libcore。`NewObject` 的构造结果必须是新对象，`valueOf` 则可以返回同一会话内已有的对象。是否共享引用由 Java 决定。公开静态字段 `Boolean.TRUE`、`Boolean.FALSE` 可通过 ART 读取，写入不受支持。包装类的 `TYPE` 仍指向对应的基本类型类镜像。

对 ART 导入的类和本地声明的 `java.*` 类，`Class.getDeclaredMethods()`、`getDeclaredFields()` 和 `getDeclaredMethod(String, Class[])` 使用实际类镜像向 ART 查询。`getDeclaredField(String)` 通过已配置的 Worker 查找。无需预先向 JNI 登记目标成员。`Class.getInterfaces()` 返回直接接口的 `Class[]`。反射查询使用对应类加载器。声明类可在独立加载器中，`Method` 和 `Field` 的运行时类型仍由引导类加载器定义。

返回的 `Method` 和 `Field` 由 Java 持有。`Method.invoke`、`Field.get` 及基本类型读取方法由 ART 执行，装箱和参数转换遵循 Java 反射语义。缺少指定成员时返回相应的 `NoSuchMethodException` 或 `NoSuchFieldException`。目标方法抛出的异常通过 `InvocationTargetException.getCause()` 取得。通信错误、空成员或错误返回类型会报告失败。Worker 不支持通过反射执行 Native 目标、写入字段或使用已关闭访问检查的成员进行调用和读取。测试使用正常的公开成员访问。

无 ART、仅 DEX 声明和仅由本地环境提供的非 `java.*` 类仍通过本地反射处理已登记成员。本地 `Method.invoke` 和 `Field.get` 对基本类型结果使用同一组 `valueOf` 方法。参数要求类型匹配的非空包装对象，不支持自动拓宽转换。单加载器没有提供声明类的加载器 ID 时，基本类型仍可使用引导类镜像。

没有配置 ART 时，文件类、集合类和包装类使用本地实现。本地装箱只保存数值，不模拟 Java 的包装对象缓存。已创建的本地对象不会迁移。已选择 ART 的构造发生异常或通信错误时，直接报告结果，框架不再尝试本地构造。

只需要 DEX 方法和 Java 对象时，使用[独立 ART Worker](../code/tools/art/README.md#run-the-arm64-jni-fixture-locally)。`--art-on-demand` 将启动推迟至首个需要后端的请求。此路径需要匹配的 ART 用户态文件和引导类路径，无需模拟安装、解析应用权限或启动 Application。调用依赖应用生命周期、服务或资源时，单独的 DEX 输入无法提供这些数据。

使用 ART 时，`GetMethodID` 和 `GetStaticMethodID` 先查公开方法。公开方法未命中时，Worker 还会检查输入类加载器所定义的当前类自身声明，核对名称、完整 JNI 签名和静态标志。对输入类自身声明的非公开普通 Java 方法，查询仅返回方法 ID，调用由 ART 执行。Worker 为单次调用获取独立的 Method，调用结束或抛出异常后恢复访问标志。该对象不进入公开方法缓存，也不作为反射对象导出。非 private 且非 final 的非公开实例方法要求接收者类型与请求类完全一致，避免分派到未经核对的子类重写。引导类和 Worker 自身的非公开方法不在此范围。构造函数、字段读取和 Java 反射调用保留原有访问检查。应用 Native 方法使用独立的声明与注册流程。仅绑定安装包的会话还支持引导类 `BinderInternal.getContextObject()` 的无参静态调用，由 ROM 返回本进程的服务管理器 Binder。包服务的 `IPackageManager.getPackageInfo(String, long, int)` 按 Android 15 的方法描述符解析，旧的 `int flags` 描述符不会被改写。

JNI 方法 ID 可以由本地对象和同类的 ART 对象共用。JavaWorld 根据本次接收对象的归属选择执行端。ART 返回的普通对象使用原会话中的对象 ID 调用 Java 实例方法。仅复用已确认的方法声明，每次调用都重新取得结果。查询失败、Java 抛出的异常和传输错误按各自路径返回，不读取本地对象的缺省状态。`Object` 的本地身份操作和已登记的类加载器查找保留原有规则。

同名本地实例字段用于 ART 接收对象时，由后端检查可读性并取值。本地声明不能赋予对 Java 私有字段的访问权限。真实 `java.io.File` 的路径可用 `getAbsolutePath()` 取得。此路径不为本地类补充未声明的字段，不支持写入 ART 字段。没有对应 ART 引用的普通本地对象不能作为 Java 对象参数直接传入。

同一会话中的普通对象由 ART 持有，字段和方法返回同一对象时复用其 ID。持有该对象的客体可以使用局部引用、全局引用和 `IsSameObject`，也可以把引用传回 ART。通过本地父类的方法 ID 调用已导入的子类实例时，优先分派到 ART 可调用的公开方法。字符串按 UTF-16 值传输。

一个会话可同时保留 4,096 个对象映射，包括数组和异常。每新增约 256 个映射后，或存在数组映射且 JNI 引用已退役时，JavaWorld 在下一个最外层 JNI 入口检查可达性。检查范围包括各线程局部引用、全局引用、待处理异常、应用上下文、类加载器、静态字段、可达对象的字段、客体对象数组和已接入的集合引用。当前没有弱引用清除通知，弱全局引用按强引用保留到显式删除。每次 `release` 最多提交 256 个 ID，收到成功响应后再回收客体记录和数组存储。旧 ID 不再使用。Java 仍可通过自身字段持有原对象。

`JavaUsage` 的 `imported_objects`、`peak_imported_objects` 和 `released_objects` 分别记录当前映射数、峰值和累计释放数。这些计数只描述会话映射，无法据此判断 Java 堆或进程内存占用。未导入的本地对象不属于这项回收机制。

`Class` 镜像通过 JVM 类型描述符传输。JavaWorld 按类加载器中的已有类型解析镜像。例如 `I` 对应 `int.class`，`Ljava/lang/String;` 对应 `String.class`，`[[I` 对应 `int[][].class`。类镜像复用 JNI 的类对象，不占用普通对象映射配额。对本地未实现的可调用 `Class` 实例方法可直接以镜像为接收者。例如 `int[][].class.getComponentType()` 返回 `int[].class`。仅从父类关系无法判断的接口赋值通过 ART 的 `Class.isAssignableFrom` 校验。`Class.getClassLoader()` 对可表示的非基本类型从 ART 取得实际对象，能将该对象作为方法参数传回 ART。

独立 Worker 可在主输入前传入 `--context-dex PATH`，在服务线程设置第二个 `DexClassLoader` 为上下文类加载器。两个输入共享 Worker 的父加载器。宿主分开记录引导类、主输入、上下文输入，编号依次为 0、1、2。初始 `FindClass` 使用主输入，注册的 Native 方法按声明类切换作用域，退出后恢复。类镜像、构造、字段、方法、实例、引用数组及回调按定义加载器区分同名类。未指定加载器选项时保留单输入协议。

独立 Worker 的 `--runtime-loaders` 可单独使用，也可放在 `--context-dex` 之前。运行中收到 `Class` 镜像、实例、数组、异常或加载器对象时，Worker 根据实际 Java 对象身份登记定义加载器及其父链。支持类型恰为 `DexClassLoader`、`PathClassLoader`、`InMemoryDexClassLoader` 的对象。自定义子类、其他未知委托策略和超额父链返回 `unsupported`。此模式不扫描全部已加载类，也不改变应用的加载器。

`--installed-art` 的 Application 模式也接受 `--runtime-loaders`，可搭配 `--art-startup-timing`，不兼容 `--art-dex-only`。包加载器编号为 1。`onCreate()` 返回后，`HostAppProcess` 核对应用暴露的加载器与同一 `LoadedApk` 创建的 `ContextImpl` 所用加载器是否为同一个受支持的对象。身份不符或类型不支持会使启动失败。宿主验证启动对象是 Application，`getApplicationContext()` 返回的对象是 Context。两者可以是同一对象，也可以是共用包加载器的两个对象。两个角色及包加载器的身份在同一会话中必须稳定，宿主保留对应的对象引用。`dd_application_context` 从返回的 Context 读取包名、代码路径和 ApplicationInfo，核对进程 UID，并释放临时对象。通常每次查询共用对象时发出 15 条 ART 请求，分开时 16 条，未启用加载器时 13 条。已有 JNI 引用持有同一 ApplicationInfo 时省去一次释放。

传入 `permission` 时，运行时用同一 Context 额外调用一次 `checkSelfPermission(String)`。`ArtWorker` 对 Java `int` 做符号扩展。只有 `0` 和 `UINT64_MAX` 分别映射为 `permission_check.granted` 的真与假。异常、后端错误及其他编码使本次查询失败。未传入权限时响应中没有 `permission_check`。

传入 `provider_authority` 时，运行时用同一 Context 的 PackageManager 调用 `resolveContentProvider(String, 0)`。可同时传入 `permission`，先查询权限。响应只在请求查询时包含 `provider_info`。未命中为 `null`，命中时从返回对象读取 `packageName`、`name`、`authority`，分别输出为 `package_name`、`name`、`authority`。临时对象按 ID 去重并批量释放，已有 JNI 引用仍然有效。通常命中增加 6 条 ART 请求，未命中增加 3 条。Java 异常、字段类型错误和释放错误都使查询失败。查询与释放同时失败时保留两项错误。

此模式下成功导入应用对象后，`java.application` 给出 `object_id`、`class_name`、`defining_loader`、`context_object_id` 和 `loader_object_id`。`object_id` 和 `class_name` 描述启动的 Application，`context_object_id` 是实际返回的 Context 的对象编号。`defining_loader` 是应用类所在的作用域编号，`loader_object_id` 是包加载器对象编号，对应 `java.class_loaders` 中编号 1 的 `object_id`。例如默认 `android.app.Application` 的定义加载器为 0，包内类仍可由编号 1 的 `PathClassLoader` 定义。仅获得加载器对象不足以证明应用初始化成功。

动态编号为 3 至 34，按父级在先的顺序分配。未配置上下文输入时保留编号 2。父级 0 表示宿主的引导作用域，Worker 自身加载器也按此作用域处理，Worker 的私有类不作为输入类导入。每个会话最多登记 32 个动态加载器，会话结束时释放。传回的加载器对象另有 ART 对象编号，JavaWorld 将其作为存活根。加载器对象的 Java 类型属于引导作用域，和它所代表的加载器分开统计。

`dd_case_overview` 设置 `include_java=true` 时，`java.class_loaders` 按加载器编号返回统计。`id` 和 `parent` 为作用域编号，根的 `parent` 为 `null`。`source` 取 `boot`、`primary`、`context`、`dynamic` 或 `dex`。`type` 为已知的加载器类型名，未知时为空串。`object_id` 为已导入的加载器对象编号，未取得时为 `null`。`classes` 包含该作用域已记录的类和数组，含本地声明，`objects` 按实际类型的定义加载器统计当前存活的 ART 对象映射，`registered_natives` 按声明类统计。仅有本地声明或传统单输入 ART 时返回空数组。查询统计不会触发 ART 启动或类加载。

构造参数、方法参数、结果和字段读取支持基本类型数组、引用数组与多维数组。单个基本类型数组最多 1 MiB，按小端字节传输，每块最多 2,048 字节。单个引用数组最多 4,096 个元素。多维数组的每一层使用独立的数组映射，例如 `int[][]` 通过引用数组指向各个 `int[]`。各层仍共同受会话对象上限约束。

同步时先为数组建立映射，再逐项解析引用，可保留重复引用和环。进入 ART 前上传变动的元素和字节块，正常返回或抛出 Java 异常后读取存活数组。客体回调的同步方向相反。释放前先写回未同步的修改。引用数组逐元素读回，每个元素需要一次协议往返。字符串按值传输，无法凭其内容证明两个 Java String 实例的身份相同。

独立 `ArtWorker` 用 `--native-bridge` 显式加载匹配的 JNI 回调库。支持输入类加载器公开类的公开静态和实例 Native 方法，使用普通 JNI 调用约定。实例接收者或静态方法的类对象独立于签名中的参数。允许 0 至 32 个显式参数，支持 `Z B C S I J F D`、对象及数组混合，返回类型还可为 `V`。引用仍受上述 ART 映射和字符串传值规则限制。

- 按 AAPCS64 分配寄存器。`x0`、`x1` 分别存放 `JNIEnv*` 和类或实例，整数与引用使用 `x2…x7`，浮点值使用 `s0…s7` 或 `d0…d7`。两组独立计数，各自溢出的值按声明顺序共享栈，栈指针保持 16 字节对齐。浮点结果取自 `s0` 或 `d0`。
- `Call*Method` 和 `Call*MethodV` 按 C 可变参数规则接收提升为 `double` 的 `float`。`Call*MethodA` 使用 `jvalue` 数组。普通 JNI 回调按原始位传输浮点值。
- 宿主 `RuntimeInstance::callRegisteredNativeArgs` 接受按声明顺序排列的 `std::span<const uint64_t>`，只调用静态注册方法。引用参数传客体对象地址，浮点参数使用 IEEE 754 原始位。输入槽位不足返回 `InvalidArgument`，超过 32 个声明参数返回 `Unsupported`。原有 `callRegisteredNative` 保留八个输入槽位。

每会话最多 16 个绑定，限同线程同步调用，最多嵌套 8 层，共用外层请求截止时间。每条协议消息最多 8 KiB。回调中的待处理 ART 异常由 Java 重新抛出。桥按 Android 15 的 `Executable.accessFlags` 核验普通 JNI 调用约定。无法读取标志或遇到 `FastNative`、`CriticalNative` 时拒绝桥接。异步线程未接入。启动参数、消息和测试见 [ART Worker](../code/tools/art/README.md#worker-protocol)。

方法或构造函数执行抛出的异常通过 `thrown` 响应回传。JavaWorld 校验 `Throwable` 类型并在调用线程保留待处理异常。`ExceptionOccurred` 返回可用的异常引用，清除待处理状态后仍可调用该对象。对已导入方法的本地 `Method.invoke` 调用由 ART 构造 `InvocationTargetException`，通过 `getCause()` 可取回原异常。异常未清除就返回宿主发起的 `JNI_OnLoad` 或已注册 Native 入口时，运行实例报告异常类并停止接受调用。协议格式错误、访问失败及旧版 `error` 响应按请求失败处理。

### 解析结果与诊断

- `FindClass` 解析父类和引用数组，DEX 接口按需解析继承关系。缺少直接声明时记录 `dex-miss`。无法确定的接口关系会显式报告错误。公开类层级可省略隐藏父类，JNI 对仅有 API 签名的类调用 `GetSuperclass` 返回 `Unsupported`。需要精确的引导类关系时应使用配套 ART。
- `Method.getParameterTypes`、`Method.getReturnType` 和 `Field.getType` 通过声明类的加载器解析签名中的类型。`getDeclaredMethod` 按参数类身份匹配。缺少类型定义时报告失败。
- `GetMethodID` 和 `GetFieldID` 读取类型、签名和静态标志。`RegisterNatives` 对 DEX 成员要求匹配名称、完整签名及 `ACC_NATIVE`，并保留已取得的方法 ID。声明不会执行 Java 方法、运行类初始化、构造对象或生成字段值。调用无实现的方法有 JNI 诊断，读取或写入这类字段及分配对象会报告 `Unsupported`。
- `dex_files` 按加载器累加成功校验过的 DEX 条目数，`dex_classes`、`boot_api_classes` 统计引入当前地址空间的两类声明。计数通过 `JavaUsage`、Worker 初始化结果和适用的 MCP `include_java` 返回。`imported_classes` 继续表示 ART 引入的类。`DUCKEMU_JNI_TRACE=1` 在每次成功注册后输出 `jni-bind`、线程号和请求签名。注册数量不能证明特定方法已成功执行。
- 开启 JNI 跟踪后，`jni-call` 和 `jni-field-get` 的对象结果为空时附带 `returned_null=true`。原始类型零值、方法未命中及抛出异常不带该标记。正常空引用不会产生额外的严格 JNI 诊断。方法查找或调用失败时，结合 `slot`、`reason` 和已知签名区分成员缺失、无效方法 ID、静态属性或返回类型不匹配。
- `DUCKEMU_JNI_TRACE=1` 时，属于当前线程的有效 `JNIEnv` 在调用前后均可用，且待处理异常状态改变时，记录 `jni-exception`。检查、取得、描述或清除异常的操作也记录状态未改变的调用。`before` 和 `after` 是布尔值，不能标识异常对象。字段访问出现 `class-mismatch` 时另记 `jni-field-type` 的 `owner` 和 `receiver`。附加观测不计入诊断，清除异常不会冲销历史诊断。独立案例可通过 [case jni](cases.md#读取一次运行的-jni-诊断) 复核。

Worker 在运行实例销毁后、结束状态前向标准错误写入一条 `init-so: jni_requests=` JSON。`total` 为失败事件数，`entries` 最多保留前 4 条，长度预算为 3,800 字节，`omitted` 表示省略数量。`class`、`name`、`signature`、`reason` 的原始上限分别是 128、96、160、48 字节。发生截断或无效编码替换时 `truncated` 为真。`loader_id` 在类查找失败时标识发起查找的加载器，在已知目标类的成员查找失败时标识目标类的定义加载器。未知值为 `null`。空类导致的注册失败没有可核实的定义加载器。

`FindClass` 因解析器错误或 ART 会话中断未能完成查询时，事件类型为 `class-resolution-failed`，原因为 `resolution-error`。此时不能断言类不存在。`missing-class` 配合 `managed-miss` 或 `dex-miss` 表示查找完成且未命中。两类事件均计入严格 JNI 诊断。

单库命令可加 [`--init-monitor DIR`](../code/tools/art/README.md#initialization-events)，默认关闭。宿主目录须已存在、可写且在全部客体文件根目录之外。每次新建权限为 0600 的 `art-XXXXXX.tsv`，标准错误输出文件名。单库主进程的 `source` 为 `init`，`--installed-art` 启动的内部 ART 子进程为 `worker`，分别从 1 编号。外部 `--art-worker` 仅记录主进程可见的事件。阶段返回后允许再次出现，销毁完成后的 `init/finish` 记录初始化结束状态。没有结束行时无法判定结果。检测到日志写入失败时命令返回 1。日志写入会占用时间和磁盘空间。

批量入口 `apk_install_test.py --check-libraries` 校验摘要后写入 `initialization.jni_requests`。未创建运行实例或没有完整记录时可缺少该字段。仅凭字段缺失无法断定诊断为零。严格模式仍依据完整诊断数判定。

[多 DEX 测试数据](../code/tests/fixtures/dex/README.md)可从 Java 源码复建。`jni_world_test` 覆盖同名类、接口、数组、成员和导入失败重试。`ref_table_test` 使用两组客体线程标识检查引用及异常隔离，并验证嵌套调用进入与返回。`10g_apk_install_userland` 通过 Worker 运行 ARM64 `JNI_OnLoad`，调用已绑定的方法并检查结果。

## Android 15 应用目标 SDK

应用启动时，[HostAppProcess](../code/tools/art/host_app/HostAppProcess.java) 解析已安装 APK，在创建应用类加载器和 Context 前将清单中的目标 SDK 传给 ART，通过 `VMRuntime` 回读并核对包管理器的响应。启动参数 `-Xtarget-sdk-version:35` 只用于引导阶段。`--installed-art` 的各入口都要求显式提供的 `ro.build.version.sdk` 等于 35。未指定该属性时使用默认设备值。DEX-only 路径不绑定 Application。

普通安装态应用省略 `android:name` 时，组件工厂和包管理器看到的 `ApplicationInfo.className` 为空。没有进程级覆盖时，`LoadedApk` 在创建实例时选用 `android.app.Application`。创建包 Context 前，启动器用系统的 `StrictMode.initThreadDefaults` 和 `initVmDefaults` 设置策略。包管理器和服务管理器的本地 Binder 事务在返回或抛出异常时恢复调用线程原有的策略。[绑定测试](../code/tests/fixtures/installed_art/BindingDefaultsFactory.java)核对应用类选择、线程策略和虚拟机策略，覆盖目标 SDK 23、30 和 35。

命令行的 [`--installed-art --art-bind-only`](../code/tools/art/README.md#bind-an-installed-package-before-creating-its-application) 在创建包 Context 和初始化 Instrumentation 后提供 Java 会话。它核对当前 ActivityThread、包名和空 Application，使用包加载器解析类。`context` 返回空引用。该入口不调用 `makeApplicationInner`、`attachBaseContext` 和 `onCreate`。创建包加载器仍可能执行清单指定的 AppComponentFactory。与 `--init-so --art-on-demand` 合用时，首次远程请求才触发绑定。没有远程请求时，参数日志只能证明选择了模式，实际完成标志为 `DUCK_ART_BIND_ONLY_OK`。MCP 的 `entry=library` 仍独立加载 DEX。

安装态 ART 的 `package-context` 请求返回绑定时创建的原始 `ContextImpl`。C++ 的 `RuntimeInstance::resolvePackageContext()` 可触发延迟启动，成功时返回当前 JavaWorld 的对象地址。运行实例在回收时保留这个对象，重复查询校验对象身份。启用运行时加载器后还会核对包加载器。所有托管后端都必须实现 `packageContext()`。没有绑定包的会话和仅有安装元数据的实例查询时返回 `NotFound`。后端查询失败时，运行实例返回原始错误并进入故障状态，后续调用返回 `InvalidArgument`。

安装态启动器在绑定包前将 `ActivityThread.getApplicationThread().asBinder()` 交给 `RuntimeInit`，将同一 ActivityThread 的 Handler 发布为 `sMainThreadHandler` 并核对主 Looper。后台线程在挂接期间提交带监听器的 SharedPreferences 变更时可向该 Handler 投递通知。会话同步处理请求，没有运行完整的主线程消息循环，不能保证已投递的回调执行。

仅绑定时，包 Context 可以查询包名和 ApplicationInfo，`getApplicationContext()` 与 `ActivityThread.currentApplication()` 均为空。应用创建后仍可单独取得原始包 Context。`resolveApplicationContext()`、`readApplicationIdentity()` 和应用自己的静态字段保持各自的语义。仅绑定会话查询包 Context 不触发后续生命周期回调。

仅该绑定入口允许读取框架初始化时保存的四个实例字段，即 `ActivityThread.mBoundApplication` 和 `AppBindData` 的 `appInfo`、`processName`、`info`。按声明类、字段名、类型和实例标志核对。读取要求接收对象与写入该字段时的对象相同，返回当次字段值。保留的 Field 不作为反射对象提供给客体。未增加字段写入能力。

[虚拟链接器](../code/src/runtime/loader/virtual_modules/virtual_modules.cpp) 独立保存每个进程的目标 SDK。参照 `bionic/linker/linker_sdk_versions.cpp`，平台初值和设置 0 后的值均取构建目标 API 35。写入后调用 libc 在共享全局区登记的回调。fork 复制当时的值，后续写入保持独立。目标 SDK 低于 30 时，尚未实现 Android 链接器按属性调整文件描述符检查器 fdsan 错误级别的行为。本实现不覆盖所有依赖目标 SDK 的兼容性规则。

[04d_dlopen](../code/tests/integration/04d_dlopen.cpp) 的 `--source-only` 路径经 AOSP 包装器验证初值、写入 30、设置 0 和读回 35。完整库路径另行验证依赖库查找、命名空间和运行实例隔离。

### ELF 初始化与动态加载标志

具有可执行程序入口栈的进程以该栈的 `argc`、`argv`、`envp` 调用启动及动态加载的构造函数。进程复制保留客体地址。仅加载库的模式没有程序入口栈，三个参数为零。

裸库名先按 SONAME 查询当前命名空间和允许该名称的直接链接中已经加载的模块，找不到时再按相同的可见性规则查找文件。当前命名空间中已加载的匹配项优先。直接链接不转授其他链接的可见性。含 `/` 的客体请求按路径解析。

配置 Android 链接器命名空间后，显式客体路径先经过文件系统可见性和命名空间检查。对普通 SO，加载器按已打开文件的设备号和 inode 复用当前命名空间内或显式继承的模块。硬链接和改名保留身份，原路径换成新文件后，即使字节和 `DT_SONAME` 相同也会加载独立的映像。旧句柄仍然指向原模块。可写层删除或改名产生的白障对可执行文件查找同样生效。裸库名按加载顺序命中首个可见的 SONAME。

APK 内嵌库和显式资产还要匹配同一安装索引中的同一条目。不同名称指向相同 ZIP 头时，新名称仍须通过成员校验。未配置链接器命名空间时，显式路径按宿主路径解析。宿主 `RuntimeInstance::loadLibrary` 对不同路径的普通文件保留按 SONAME 合并的兼容行为。见 [04d_dlopen](../code/tests/integration/04d_dlopen.cpp) 和 [10g_apk_install](../code/tests/integration/10g_apk_install.cpp)。

`dlopen` 和 `android_dlopen_ext` 按 Android 15 的 `dlfcn.h` 检查普通标志位，未知位导致空句柄和可由 `dlerror()` 读取的错误。`RTLD_NOLOAD` 仅复用当前调用方可见且已映射的库。磁盘上存在同名文件不会触发新映射或构造函数。成功的 `RTLD_NOLOAD` 与普通打开一样获得一次客体引用。

普通符号和线程局部存储（TLS）重定位使用 ELF 版本表。未指定版本的查找跳过非默认定义，显式 `dlvsym` 未实现。间接函数（IFUNC）的 `R_AARCH64_ABS64` 延迟回写保留重定位加数。映射、依赖查找或重定位失败时撤销本次增加的模块、待执行队列、映射和 TLS 布局，保留已加载依赖。模块图提交后，IFUNC 解析或回写、控制流完整性（CFI）表发布或构造函数执行失败会使运行实例进入故障状态。宿主加载入口保留原错误，客体加载入口以 `EmulationFault` 或 `Timeout` 停止执行。进入客体代码后的外部副作用不在回滚范围内。

`installed_art` 的单库入口保留安装包的库搜索路径，通过 `RuntimeConfig.exec_linker_config` 指定部署中的 `ld.config.txt`。仅在 `execve` 创建新映像时，按解析符号链接后的客体可执行文件路径选择配置段。单独的 `fork` 不切换命名空间。该项为空时沿用原有 `linker_config`。见 [10f_process_signals](../code/tests/integration/10f_process_signals.cpp) 的动态依赖和 `dlopen` 对照。

配置 `RuntimeConfig.linker_config` 时，`$SDK_VER` 默认使用编译目标 API。所选段启用 `enable.target.sdk.version = true` 后，通过客体文件系统读取可执行文件同目录的 `.version`。文件缺失时沿用默认值，内容须为正整数，读取上限为一页。其他读取错误和非法值中止初始化。`$VNDK_VER` 与 `$VNDK_APEX_VER` 取自 `ro.vndk.version`，例如版本 34 对应 `-34` 与 `v34`，缺失、空值和 `current` 对应空后缀。参见 [04d_dlopen](../code/tests/integration/04d_dlopen.cpp)。

### 动态库的引用和卸载

客体每次成功调用 `dlopen` 或 `android_dlopen_ext` 都应配对一次 `dlclose`。`dlopen(NULL)` 单独计数。无效句柄、已没有客体引用的句柄或不支持的卸载请求返回 `-1`，错误可用 `dlerror()` 读取一次。成功关闭返回 `0`。同一模块有多个打开引用时，关闭其中一个不会执行析构。

[加载器](../code/src/runtime/loader/module_loader.cpp) 从仍打开或固定驻留的模块出发，沿 `DT_NEEDED` 和实际重定位关系保留可达模块。重定位绑定的符号提供方不因此进入 `dlsym(handle, ...)` 的查找范围。宿主 `loadLibrary` 的根模块、虚拟模块、`libc.so`、`libdl.so` 和带有 `DF_1_NODELETE` 或已成功使用 `RTLD_NODELETE` 打开的模块保持驻留。全局符号查找沿用框架现有的命名空间规则。

最后一次关闭使模块失去全部引用时，[运行实例](../code/src/runtime/instance/runtime_instance.cpp) 在映射仍有效时先处理使用方，再处理依赖。每个模块逆序调用 `DT_FINI_ARRAY` 的有效项，然后调用 `DT_FINI`。之后清除控制流完整性检查（CFI）表项，回收段映射和单独分配的程序头表，移除句柄。预留地址恢复为 `PROT_NONE`。卸载后的 `RTLD_NOLOAD` 查找失败，普通打开重新装载并运行构造函数。

调用方应在关闭前结束对库内代码和数据的访问，注销信号处理函数等回调。框架不扫描其他线程的返回地址或所有客体函数指针。以下边界适用于本实现。

- 启动时分配静态 TLS 的模块不能卸载。静态 TLS、TLS 模块表正忙或该地址范围仍有本地 JNI 注册时，显式关闭若会触发卸载，则返回失败并保留原引用。
- 动态 TLS 使用 [Android 15 的模块表规则](https://github.com/aosp-mirror/platform_bionic/blob/8d67ca893c1523eb926b9080dbe4e2ffd2a27ba1/linker/linker_tls.cpp#L47-L96)。注销清空槽位，注册时复用空槽并递增代数。框架的 64 个槽位包含静态模块。`dlsym` 和 TLSDESC 检查代数后访问线程的动态线程向量（DTV）。客体 libc 在更新 DTV 或线程退出时回收旧数据块。加载器在卸载或重定位回滚时回收请求模块的 TLSDESC 参数页。
- bionic 登记线程局部析构函数后，加载器按 DSO 地址计数并保留加载组。最后一个显式句柄关闭后，`RTLD_NOLOAD` 仍可命中。线程退出时客体 libc 逆序调用析构函数，回调返回后才减少引用。最后一个引用释放才允许卸载。`fork` 复制模块引用状态，子进程只恢复调用线程。其他线程登记的引用可能导致子进程延长驻留。
- 在客体加载、符号解析或 `dl_iterate_phdr` 回调中允许仅减少引用的关闭，拒绝触发卸载的请求。析构期间拒绝嵌套打开和关闭。
- 析构开始后若客体执行失败、出现新的悬空 JNI 绑定风险或解除映射失败，实例进入故障状态。不会重试已执行的析构。这里的卸载覆盖客体显式关闭和最后一个线程局部析构引用的释放，不包含进程退出时遍历全部析构函数或由虚拟机调用 `JNI_OnUnload`。

使用 `ctest --test-dir build -R '^(04d_dlopen|04n_tls_dtv|10f_process_signals|aosp15_bionic|aosp15_loader|elf_image_test|jni_world_test)$' --output-on-failure` 检查[动态库生命周期](../code/tests/integration/04d_dlopen.cpp)、[跨线程重载](../code/tests/integration/04n_tls_dtv.cpp)、进程复制、ELF 元数据和本地 JNI 地址范围。

## Android 15 应用堆上限

`--installed-art` 按[堆参数表](../code/tools/art/README.md#runtime-contract)读取 `--property-file` 中的六项 `dalvik.vm.heap*` 属性。需由调用方提供与所选 Android 用户态库匹配的属性文件。未提供初始值和最大值时分别使用 4 MiB 和 64 MiB。DEX-only 保留这两个预设值。

通过 `--android-env` 使用[新部署](../code/tools/mcp/README.md#art-属性)时，平台权限导出、应用入口和库入口使用同一份经校验的 `art-runtime.prop`。其中保留系统属性，按 Android 15 静态分区顺序合入六项堆参数和 `ro.dalvik.vm.enable_uffd_gc`。旧部署保持系统文件输入。GC 属性的取值不能证明内核支持 `userfaultfd` 或 ART 选择了某种收集器。

创建 Application 前，`HostAppProcess` 对声明 `android:largeHeap="true"` 的应用调用 `VMRuntime.clearGrowthLimit()`，对普通应用调用 `clampGrowthLimit()`。`DUCK_ART_HEAP` 输出策略标志及调用前后的 `Runtime.maxMemory()` 字节数。大堆仍受 ART 最大堆容量约束。此读数不能用来估算宿主常驻内存或客体原生内存。

## ARM64 工作目录和实时时间

客体工作目录固定为 `/`。原始 `getcwd` 写入斜杠和终止空字节，成功返回字节数 2。缓冲区过短返回 `ERANGE`，不可写返回 `EFAULT`。bionic 的 `getcwd` 成功时返回传入的缓冲区地址。参见 [内核 getcwd](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/fs/d_path.c#395) 和 [04c_syscalls](../code/tests/integration/04c_syscalls.cpp)。

`gettimeofday` 的两个输出均可省略。`timeval` 依次写入 64 位秒和微秒，`timezone` 使用两个 32 位整数，当前均为零。写入前检查客体权限。后续字段不可写时返回 `EFAULT`，先前已写入的字段保留。参见 [内核 gettimeofday](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/kernel/time/time.c#140) 和 [10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp)。

## CPU 时间

`clock_gettime` 支持固定的线程和进程 CPU 时钟，以及 Android 15 bionic 将本线程 TID 或本进程 PID 编入的 `CPUCLOCK_SCHED` 时钟。目标 0 表示自身。进程时钟查询也接受调用线程的 TID。`clock_getres` 仅实现上述 CPU 时钟，分辨率按内核规则为 1 纳秒，可传空输出指针。校验进程时钟分辨率时只接受 0 或本进程 PID。其他线程和进程的编码目标返回 `EINVAL`。未实现跨线程计时、`CPUCLOCK_PROF`、`CPUCLOCK_VIRT` 或其他时钟的分辨率查询。参见 [bionic 编码](https://android.googlesource.com/platform/bionic/+/android-15.0.0_r36/libc/bionic/pthread_getcpuclockid.cpp#35)、[内核目标校验](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/kernel/time/posix-cpu-timers.c#57)和 [04c_syscalls](../code/tests/integration/04c_syscalls.cpp)。

`clock_gettime(CLOCK_THREAD_CPUTIME_ID)` 读取当前客体线程在执行器中累计消耗的宿主线程 CPU 时间。`CLOCK_PROCESS_CPUTIME_ID` 包含同一客体进程所有线程的累计值，保留已退出线程的消耗。两者都计入正在执行的片段。同步回调和系统调用处理的 CPU 开销计入当前片段，嵌套执行只记一次。调度器等待、宿主其他线程的 CPU 时间和注入时钟推进的休眠时长不计入。

进程创建后从零累计，`exec` 在创建新映像时继承进程和调用线程的计数。CPU 时钟与墙钟和单调钟的注入值相互独立。数值与宿主负载和执行器开销有关，无法保证重复运行相同，也不能用于推算真机耗时。宿主无法可靠计量时返回 `EIO`，结果缓冲区不可写时返回 `EFAULT`。边界检查见 [runtime_clock_test](../code/tests/unit/runtime/runtime_clock_test.cpp) 和 [04c_syscalls](../code/tests/integration/04c_syscalls.cpp)。

## 线程名与匿名映射名称

`prctl` 的选项按低 32 位解释。`PR_SET_NAME` 更新当前线程的名称，最多保存 15 字节。`PR_GET_NAME` 写回含结尾空字节的 16 字节缓冲区。使用原始 ARM64 系统调用时，文件系统的读写、关闭、复制、状态查询和套接字操作同样取描述符低 32 位。

`PR_SET_VMA` 只接受完整 64 位操作数为 0 的 `PR_SET_VMA_ANON_NAME`。地址须按页对齐，长度向上取整到页，长度为零时不改变映射。空指针清名，空字符串产生 `[anon:]`。名称最多 79 字节，只允许可打印 ASCII，并排除美元符、左右方括号、反斜杠和反引号。非法名称或操作返回 `EINVAL`，不可读的名称返回 `EFAULT`。

遇到地址空洞时，范围内已映射的匿名片段仍可被更新，调用返回 `ENOMEM`。遇到普通客体文件映射时返回 `EBADF`，已完成的更新保留。文件映射的判定与宿主使用直接映射或私有复制无关。未区分不同内核版本的共享匿名映射命名行为。验证见 [10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp) 和 [memory_test](../code/tests/unit/runtime/memory_test.cpp)。

## ARM64 地址回调和指令跟踪

[Unicorn 后端](../code/src/runtime/backend/unicorn/unicorn_backend.cpp) 要求地址位于可执行区间且按 4 字节对齐，空回调返回参数错误。同一地址的订阅按注册顺序调用，分别维护命中次数。各 CPU 为同一地址共享一个底层注册。仅首个订阅和最后一次取消会改变该地址的底层注册。新 CPU 会安装当前订阅。某个 CPU 无法完成注册时，撤销该地址已完成的注册，保留其他地址的订阅。

地址回调在指令前执行。回调内不能增删订阅、启动或停止跟踪、递归调用客体函数。`HookContext::requestStop()` 请求暂停后，同一地址的其他订阅仍可收到通知。本次未执行的指令不占用跟踪条数。恢复执行后，只有在指令实际到达且 PC 未被改写时才写入对应的指令记录。这不保证后续发生异常的指令已经提交。

地址回调始终编入后端。逐指令跟踪需要 Capstone 5 和构建选项 `DUCKEMU_ENABLE_TRACE=ON`，与 Worker 的 `--trace` 系统调用记录相互独立。默认构建用 `08_address_hook` 检查订阅行为，开启跟踪后还可运行 `08_insn_trace`、`08_insn_trace_threads` 和 `insn_decode_test`。引擎的回调缓存、停止地址和嵌套调用约定见 [Unicorn ARM64 引擎](../code/third_party/unicorn/README.md)。

在独立 SO 初始化时，Worker 可用 `--insn-trace EMPTY_DIR [--insn-gzip] [--insn-limit N] [--insn-offset N --insn-size N]`，见[案例指南](cases.md#跟踪和比较指令)。使用专门的空目录，和客体根目录分开。省略 `--insn-limit` 或传入 0 时，记录到加载结束，不限制条数。正整数只用于按需采样。`--insn-gzip` 通过 zlib 流式压缩四个文件，逐个关闭并检查返回状态。记录格式与未压缩时相同。初始化超时和磁盘写入失败仍可提前结束记录。`RuntimeInstance::loadLibraryWithTrace` 在目标模块建立映射、执行重定位与 IFUNC 解析后，构造函数执行前开始记录。以该模块基址计算偏移，只采集选定区间内的指令。加载和适用的 JNI 初始化结束或失败时关闭记录。写入或关闭失败会使该调用失败。达到条数上限后将已经生成的记录从用户态缓冲区写出，停止采集，在外层执行返回时撤下对应 CPU 的跟踪回调。

`code.log` 为七列制表符分隔记录，依次为十六进制序号、PC、模块内偏移、反汇编、读寄存器、写寄存器和附注。寄存器记录只涉及支持的通用寄存器，不含完整 SIMD 状态。整数比较别名 `CMP`、`CMN`、`TST` 的显式寄存器操作数均作为读取记录。条件标志不在通用寄存器写入表中。

整数位域指令 `SBFM`、`UBFM` 及其别名（如立即数 `LSL`、`LSR`、`ASR` 和 `UXTB`）覆盖整个目的寄存器。`lsl w8, w9, #1` 只读 `W9`，写 `W8`。`lsl w8, w8, #1` 仍读写 `W8`。`BFI`、`BFXIL` 和 `MOVK` 保留旧值的部分位，仍记录目的寄存器读取。普通 `RET` 省略寄存器时读取 `LR`。`RET X9` 只读 `X9`，`RET X29` 只读 `FP`。零寄存器不在记录集合中。离线查询保留归档里的原始读写集合，旧日志可能额外记录位域覆盖指令的目的寄存器旧值。

同一执行引擎下次触发观察范围内的指令回调时，记录器采样上一条待写入指令的寄存器写入值。执行引擎停止时也会完成待写入的记录。`BL`、`BLR` 调用范围外的代码后，采样时的 `LR` 可能已经被后续调用改写。采样值等于 `PC + 4` 也不能证明中间没有改写或恢复。`trace diff` 保留原始采样值，核对方法见[工作指南](cases.md)。

`threads.tsv` 记录首条指令和每次线程切换，每行依次为无前缀的十六进制全局指令序号、一个制表符、带 `0x` 前缀的 32 位线程号和换行。首条序号为零，每条标记从该行指定的序号起生效，直到下一条标记前。线程恢复时接续原有的线程内序号。离线配对与限制见[按线程比较](cases.md#按线程比较)。文件本身无法证明客体完成了初始化。

`bl.log` 只记录观察范围内的调用指令在执行前可解析的区间外目标。解码器识别 `BL`、`BLR`、`BLRAA`、`BLRAAZ`、`BLRAB` 和 `BLRABZ`。原始目标为零时跳过。记录器用目标的低 48 位判断是否落在半开区间 `[begin, end)` 内，区间外才写入原始目标，并尝试在掩码后的地址读取快照。调用记录本身无法证明目标已执行或调用已返回。

普通跳转和返回（例如 `B`、`BR` 和 `RET`）不会写入 `bl.log`。例如，`BL` 先到区间内的过程链接表（PLT）入口，入口再用 `BR` 转到区间外，两条指令都不会产生调用记录。即使文件为空，也可能有未观察到的执行。

`rw.log` 按回调顺序记录范围内指令的访存。每个执行引擎复用一份缓冲区，输出当前指令时写出该指令收到的全部读写事件。指令条数限制按指令计数，最后一条指令的事件也会完整写出。例如 `LD4`、`ST4` 的四寄存器 .16B 交错形式分别产生 64 次单字节读、写。历史文件可能只保留每条指令的前八次访存，不能从缺失记录推断没有访问。

范围外代码的写入不会归给调用者。调用返回后可以观察到新的读取结果，即使日志中没有对应写入。每个事件附带的字节来自输出时的内存快照，邻近字节不能用来确定本次访问的宽度或写入者。

[Unicorn 翻译缓存](../code/third_party/unicorn/qemu/accel/tcg/translate-all.c)按宿主内存的重叠范围处理代码失效。虚拟地址请求会先按客体页拆分。传入 `invalidate_host_range` 的宿主范围在同一页内，且所有 RAM 块按客体页对齐时，引擎可复用完整遍历得到的该页映射列表。每个槽最多保存 4 项，超过容量、宿主范围跨页或存在错位映射时遍历全部内存块。新增或移除 RAM 块会清除列表的有效标记。每次请求仍按本次字节范围逐个处理全部重叠映射。

DuckDroid2 对普通内存中的 ARM64 独占访存、原子读改写和有序访存按 16 字节检查边界。访问起点在块内的偏移加上访问总字节数大于 16 时，整条指令在检查页权限和独占状态之前触发 `SIGBUS`（`BUS_ADRALN`）。成对指令按两个寄存器的总宽度计算。普通 `LDR`、`STR` 不受此检查影响。`SVC #0` 清空本地独占状态，因此在 `LDXR` 与 `STXR` 之间执行系统调用会使后续对齐的独占写失败。该行为以已测 ARM64 核心为依据，未改变客体 HWCAP，也未验证多核间的内存顺序。

Worker 的 `--exclusive-monitor a510|a710` 和嵌入配置 `RuntimeConfig::device.exclusive_monitor` 控制串行 ARM64 普通 RAM 的本地独占监视器。它与 `--store-commit-block` 独立。默认 `a510` 对应实测的 CPU part `0xd46`。在独占读之后，只要普通客体写入与预留的 64 字节对齐块有交集，预留就失效，包括同值写和改回原值。`a710` 对应实测的 `0xd47`，这些普通客体写入保留预留。配置固定在引擎创建时，运行期间不跟随宿主线程迁移。

在两种配置下，下一次独占读替换预留。独占写可在同一 64 字节块内改用其他偏移。匿名区顶字节不同的地址必须指向相同 RAM 后备，写入和回调使用独占写指令提供的地址。独占写正常完成时，无论成功或失败都消耗预留。执行 `CLREX` 或进入 `SVC` 会清空预留。宿主回调在保存外层寄存器之前完成清理，内层客体和调用方均不能复用之前的预留。见 `09_sched_yield` 的嵌套调用和线程切换测试。

同一 fork/exec 进程族共享一个客体 CPU。线程恢复执行时，只要期间有其他客体线程取得执行权，即使目标内存未写入、被写回相同值或修改后恢复，之前的独占状态也失效。若仅时间片到期且同一线程直接续跑，则保留独占状态。同步故障信号处理函数不能继承被中断的独占状态。通过 `rt_sigreturn` 返回时，`SVC #0` 也会清除处理函数建立的独占状态。该规则依赖当前串行调度，不覆盖并行执行器或宿主直接写入共享内存。

嵌入方通过 [`RuntimeConfig::device.store_commit_block_bytes`](../code/src/runtime/device/device_profile.hpp) 设置 ARM64 存储提交块大小。Worker 的 `--exec`、`--init-so`、`--installed-art`、`--supervisor` 和 `--instance` 均支持 `--store-commit-block 16`（默认）或 `--store-commit-block 32`。同一运行实例的所有引擎在创建时固定使用同一值，宿主线程迁移不会改变该值。Worker 的无符号数值参数只接受无符号十进制数字串，拒绝符号、空白和溢出值。

对普通 RAM 中从可写页跨入不可写页的存储，设起点到页尾有 `i` 个字节、块大小为 `C`。AdvSIMD 多结构存储（`ST1`–`ST4`）保留 `C × ⌊i / C⌋` 字节。`STP Q` 和 `STNP Q` 在 16 字节模式下分别提交两个 Q，在 32 字节模式下作为一块提交。单个 Q 自身跨入不可写页时整个 Q 都不写入。

单元素形式的 AdvSIMD 存储从每个寄存器选取一个元素。`ST2` 成对提交，`ST3` 先提交前两个元素，再提交第三个。`ST4` 四个元素一起提交，但四个 64 位元素在 16 字节模式下分两对提交。故障保留此前已完成的组，基址不写回。

两种配置下，测试中的后页故障地址均为后页首字节，未映射和权限不足分别对应 `SEGV_MAPERR` 和 `SEGV_ACCERR`。故障时不写回基址。多结构加载读完全部元素才更新目的寄存器。预检对共享文件页、MMIO 和回调参数的处理见 [Unicorn 引擎说明](../code/third_party/unicorn/README.md)。集成回归见 [04c_syscalls](../code/tests/integration/04c_syscalls.cpp) 的 `checkStpQPairCommit` 与 `checkNeonStructCommit`。

## ARM64 映射权限和进程继承

`mmap` 按字节检查偏移的页对齐，匿名映射也适用。文件映射使用文件描述符的低 32 位。偏移不对齐优先返回 `EINVAL`，偏移对齐但描述符无效返回 `EBADF`。长度为零返回 `EINVAL`，向上对齐溢出返回 `ENOMEM`。参见 [bionic 系统调用表](https://android.googlesource.com/platform/bionic/+/android-15.0.0_r3/libc/SYSCALLS.TXT#190) 和 [ARM64 sys_mmap](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/arch/arm64/kernel/sys.c#21)。

`mprotect` 保留原始 64 位权限字。对非空范围，未声明的权限位返回 `EINVAL`，校验失败时保留原有权限。`PROT_SEM` 合法，当前映射均不支持增长标志。起点未映射时，若范围内有后续映射，`PROT_GROWSDOWN` 返回 `EINVAL`，`PROT_GROWSUP` 返回 `ENOMEM`。默认设备未声明 BTI 和 MTE。显式声明相应能力后，相关请求只应用读、写、执行权限，监控标为降级。执行器未实施分支目标识别或内存标记检查。参见 [ARM64 权限校验](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/arch/arm64/include/asm/mman.h#38) 和 [04c_syscalls](../code/tests/integration/04c_syscalls.cpp)。

客体 `mprotect` 通过参数校验后，按地址顺序修改权限。遇到首个空洞返回 `ENOMEM`，给只读打开的共享文件映射加写权限返回 `EACCES`。错误位置之前连续且允许修改的页已经生效，出错位置及之后的映射保持原状。权限查询、客体访存和 `/proc/self/maps` 均反映已生效的范围。内部 `RuntimeMemory::protect` 仍对传入范围整体校验并提交。参见 [10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp) 和 [mapping_transaction_test](../code/tests/unit/runtime/mapping_transaction_test.cpp)。

`mincore` 按[内核的分段查询规则](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/mm/mincore.c#232)逐段处理。宿主页与客体页均为 4096 字节时，匿名页的驻留位来自对应宿主映射。每个客体页写入一个字节，检查输出区的写权限，遇到空洞保留前面已写入的结果。普通查询在宿主页大小不匹配时返回 `ENOSYS`。对文件的独立副本只测量副本的驻留状态。直接映射的只读根文件统一采用内核的受限文件掩码，每页返回 1，不暴露宿主页缓存状态。这两类文件查询均标记为降级，未实现逐文件的权限判定。参见 [10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp)。

`MADV_FREE` 将私有匿名页交给宿主内核延迟回收。成功后页面可能仍可读到原值，重新写入取消该页的回收提示。客体共享映射和文件映射返回 `EINVAL`，也包括宿主以匿名内存保存的文件副本。`MADV_DONTNEED` 对私有匿名页立即放弃原内容。两种请求跨空洞时继续处理已映射部分，最后返回 `ENOMEM`。若途中遇到拒绝该请求的映射，则在该处停止，保留已生效部分并返回相应错误。验证见 [10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp)。

`MADV_WIPEONFORK` 标记私有匿名页。分叉时子进程保留权限和标记，被标记页以零页起始，父进程原数据保持不变。`MADV_KEEPONFORK` 取消指定范围的标记。跨空洞时更新已映射部分并返回 `ENOMEM`。普通复制和快照恢复保留内容。对客体 `mmap` 的共享或文件映射，设置标记返回 `EINVAL`。加载器将文件页与完整的匿名 BSS 页分开。参见 Android 15 内核 [madvise](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/mm/madvise.c#1127)、[fork](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/kernel/fork.c#734) 和 [10f_process_signals](../code/tests/integration/10f_process_signals.cpp)。

`mmap` 校验映射类型。`MAP_FIXED_NOREPLACE` 遇到已有映射时返回 `EEXIST`，不移动或覆盖原映射。动态进程文件和进程快照文件不接受直接映射。私有文件页执行 `MADV_DONTNEED` 时按原文件对象和偏移恢复，映射可以跨描述符关闭、路径替换和区间分割继续使用。

对宿主普通文件和静态文件，`mmap` 按文件长度（EOF）和映射偏移确定可访问的页。最后一个不足整页的部分初始补零，已有共享写入时按下文的末页规则处理。后续整页保留映射和原有权限。通过指令对齐检查后访问这些整页时，若映射权限允许该操作，客体指令触发 `SIGBUS`（`BUS_ADRERR`）。若权限本身不允许，则触发 `SIGSEGV`（`SEGV_ACCERR`）。`mprotect` 只改变权限，`MAP_FIXED` 替换区间后按新映射判断。

同一客体进程树内，客体通过 `ftruncate` 或带 `O_TRUNC` 的 `openat` 截断可写层普通文件后，按设备号和 inode 更新映射。通过 `write`、`pwrite64` 和 `writev` 写入时，按实际写入范围更新未被私有写修改的副本。只读描述符上的 `ftruncate` 返回 `EINVAL`，成功截断不移动文件位置。截断移除的整页失去私有修改，重新扩展时补零。仍保留的末页若有私有修改，则保留整页内容，直到 `MADV_DONTNEED` 重新取值。

可写层的私有映射用独立副本实现。CPU 完成普通 RAM 存储或运行时写入客体内存后，按页记录私有写入。同值写入和写后恢复原值仍保留私有页。标记随地址空间复制和内存快照保留，分段映射与地址别名共享同一后备页的标记。私有写标记在父子地址空间（world）中分别维护。参见 [10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp) 的 `checkFileResize`。

可写层普通文件的 `MAP_SHARED` 保留打开时的权限。直接申请共享写或用 `mprotect` 增加写权限时，只读描述符返回 `EACCES`。可读写描述符使用独立的宿主文件描述，按映射偏移写入原 inode。`O_APPEND`、后续 `F_SETFL`、关闭描述符、复用编号及路径替换均不改变写入位置。运行时通过宿主 `/proc/self/fd` 重新打开持有的对象，若失败则映射失败。不可写根和静态文件不获得写权限。

Unicorn 在填充快表（TLB）时选出可写共享文件页。存储通过地址和权限检查后，`uc_set_ram_store_handler` 注册的回调接收内存序字节并负责实际写入。此时写入尚未提交，普通写观察回调不能用来判断提交成功。宿主写入成功的字节立即更新进程树内相同设备号和 inode 的共享映射及未分离的私有页。系统调用向客体内存复制数据时走相同路径。若宿主只写入部分数据，仅传播已写入部分并报错。CPU 遇到写回错误会停止本次执行并报告宿主错误。

末页越过 EOF 的写入不主动扩展文件。加载可写层普通 ELF 时，初始只读文件页可见同一文件活跃映射在 EOF 之后的页内数据。链接器补零的可写段末页保留自己的副本，执行 `MADV_DONTNEED` 后重新读取共享数据。保留覆盖末页的共享映射或尚未分离的私有页时，新映射和 `MADV_DONTNEED` 可以读回这些字节。客体扩大文件时，新增范围内未被本次写入覆盖的末页数据随之可读。截短文件时清除保留页在新 EOF 之后的共享数据。`msync(MS_SYNC)` 对涉及的可写层普通文件执行宿主 `fsync`，同步范围覆盖末页时清除 EOF 后的共享数据。该行为按测试设备上的普通文件建模。`MS_ASYNC` 不等待落盘。

同一根运行实例及其通过 `fork`、`exec` 创建的映像共用一把公平执行锁。每次仅一个客体线程执行，正常调度轮次和阻塞等待会让出执行权。文件写入方即使已解除自己的映射，也会更新其他成员的相应映射。各地址空间各自保留权限、私有页和 Unicorn 引擎。调整文件长度或修改可执行页时，通知映射所属的引擎。映射拆分、替换、成员加入或退出会使最近一次写入的别名缓存失效。嵌套客体回调期间不切换线程，不支持在回调内忙等同一进程树的其他线程。停止时会先通知后代中断执行，再等待执行锁。

分叉或恢复内存快照时直接复制内存映像，复制本身不会回写文件。独立根实例、单独恢复的快照和宿主直接写入不参与进程树内同步。外部文件长度变化与本地记录不符时共享写入报错。末页的共享映射和未分离私有页全部移除后，没有独立缓存保留 EOF 后的数据。未实现 `MADV_REMOVE` 的文件打洞。验证见 [10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp) 的 `checkSharedFileWrites`、[10f_process_signals](../code/tests/integration/10f_process_signals.cpp) 的 `checkForkSharedFile` 和 `checkNestedChildShutdown` 及 [runtime_memory_test](../code/tests/unit/runtime/memory_test.cpp) 的 `runSharedFileImages`、`runDelegatedRamStore`。

`brk` 在 1 MiB 的客体堆范围内按页增长和收缩。收回完整页面后重新增长时该页清零，同页内收缩保留原页。越界或增长冲突时保持原地址。

## ARM64 事件轮询

`eventfd2`、`timerfd_create` 和 `epoll_create1` 的 `F_GETFL` 均报告 `O_RDWR`。前两者支持 `O_NONBLOCK`，同一打开文件描述的副本共享该状态。三者的 `O_CLOEXEC` 都设置当前描述符的 `FD_CLOEXEC`。`dup` 清除副本的该标志，`F_DUPFD_CLOEXEC` 设置副本的该标志。成功替换进程映像时关闭带标志的描述符。参见 [04g_event_loop](../code/tests/integration/04g_event_loop.cpp) 和 [10f_process_signals](../code/tests/integration/10f_process_signals.cpp) 中跨 `execve` 读取事件计数器的测试。

`epoll_event` 每项占 16 字节。`events` 位于偏移 0，64 位 `data` 位于偏移 8。`epoll_ctl` 添加或修改注册时检查输入结构是否可读，删除时忽略该指针。`epoll_pwait` 在就绪时逐项写回两个字段，保留中间的填充字节。首项写入失败返回 `EFAULT`，后续项写入失败返回此前已完成的项数。

`epoll` 按描述符编号和打开文件描述共同区分注册。编号复用不会转移注册，保留别名时旧对象仍可就绪。支持 `EPOLLONESHOT` 与已建模事件的 `EPOLLET`。普通文件注册返回 `EPERM`。`pselect6` 分别统计各就绪集合的位数，超时时清空输出。`ppoll`、`pselect6` 和 `epoll_pwait` 逐次检查关注的定时器，重设或消耗到期事件后继续按调用者截止时间等待。

`timerfd_settime` 返回原设置并清除之前未读的到期次数。阻塞读取 `eventfd` 和 `timerfd` 时由调度器挂起客体线程。管道两端共享 inode。最后一个读端关闭后写端报告 `POLLERR`，写入返回 `EPIPE`，未追加投递 `SIGPIPE`。

同一进程树中通过 `fork` 或 `exec` 继承描述符的运行实例共享事件通知。等待方登记后重查一次就绪状态，在自己的调度器上完成读取和轮询。退出时释放最后一个管道写端也会唤醒等待方。无关描述符活动可能触发额外复查。跨进程树传递描述符、嵌套 epoll 与完整阻塞写语义不在此范围内。

`/dev/binder` 的轮询按等待线程的定向命令和有资格领取的进程工作判断可读。查询不消耗命令。非阻塞读取空队列返回 `EAGAIN`，读取缓冲区不足或复制失败时保留未交付的命令。`BINDER_THREAD_EXIT` 结束该线程的 Binder 参与状态。见 [04c_bionic](../code/tests/integration/04c_bionic.cpp) 和 [Android common kernel 的 binder_poll](https://android.googlesource.com/kernel/common/+/8f90953c578d4685cfb005db6a4770ad7aee6b24/drivers/android/binder.c#5613)。当前实现限于进程内事务，未覆盖初次 `looper_need_return`、`BR_NOOP`、未读事务完整资源回收和跨进程 Binder。

布局以 Android 15 [bionic 头文件](https://android.googlesource.com/platform/bionic/+/android-15.0.0_r36/libc/include/bits/epoll_event.h#48)为准。参见[内核输出规则](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/fs/eventpoll.c#1771)和 [04g_event_loop](../code/tests/integration/04g_event_loop.cpp)。

## 客体 Unix 套接字与 Android 日志

在客体 VFS 内创建 `AF_UNIX` 的 `SOCK_DGRAM` 或 `SOCK_STREAM` 描述符。每个端点拥有独立的 inode，`dup` 和继承的描述符共享状态。支持 `SOCK_NONBLOCK`、`SOCK_CLOEXEC`、`F_GETFL`、`F_SETFL`、`fstat`、`fstatfs`、`/proc/self/fd`、未绑定的 `getsockname` 以及 `SOL_SOCKET` 下的 `SO_TYPE`、`SO_DOMAIN`、`SO_PROTOCOL` 和 `SO_ERROR`。可写就绪只表示本地状态，不能据此判断存在对端。

`connect` 只解析给定长度内的客体地址。文件系统路径进入客体 VFS 查询，缺失时保留查找错误。普通文件或没有监听者的抽象地址返回 `ECONNREFUSED`。挂载目录中的套接字不转发到宿主。数据报套接字上的 `AF_UNSPEC` 断开对端，副本同步生效。

客体 `/dev/socket/logdw` 接收 Unix 数据报。`getpeername` 返回连接地址。一次 `write` 或 `writev` 提交一条数据报，任一非空片段不可读时整条失败。[报头探针](../code/cmake/log_layout.c)从 AOSP 15 `private/android_logger.h` 和 `private/android_filesystem_config.h` 读取字段和限制。按 `system/logging/logd/LogListener.cpp` 的报文格式接收 11 字节头和最多 4068 字节负载。超长报文标记截断，成功发送时仍返回原始传输长度。空负载、无效缓冲区编号、内核及安全日志、logd 自身消息不入库。套接字发送成功不保证日志入库。

`libduckemu_async_safe.so` 编译自 `bionic/libc/async_safe/async_safe_log.cpp`，只导出 `async_safe_write_log`。该独立组件的 `connect` 与 `clock_gettime` 在库内绑定 bionic 系统调用包装器，未接入 netd 或 vDSO。运行实例可在宿主 C++ 后端注册[日志监听器](../code/src/runtime/observer/semantic/android_log_event.hpp)。

```cpp
// instance 是已有的 RuntimeInstance，订阅期间计数器由调用方持有。
std::uint64_t accepted_bytes = 0;
const auto id = instance.addAndroidLogListener([&](const auto& event) {
    accepted_bytes += event.payload.size();
});
// 在此执行客体调用，结束后移除订阅。
instance.removeAndroidLogListener(id);
```

`uid`、`pid` 和完整的 `sender_tid` 来自框架。`tid` 是报头中的 16 位线程号，`sec`、`nsec` 为客体发送时间。`id` 标识缓冲区，`payload` 含接收到的原始字节，可能含终止符或二进制数据。`svc_seq` 关联同一执行实例内的系统调用，`sequence` 是共享日志缓冲区的接收顺序。进程树只保留最近一条有效记录。监听器作用于本运行实例，子进程的独立事件总线不会继承订阅。

回调同步运行在模拟线程，禁止重入运行时。异步处理须在回调内复制所需数据。订阅无历史重放。普通监控仅保留元数据，`logdw` 写入不额外生成数据预览。当前未提供通用套接字绑定、队列背压、日志读取、控制、安全日志授权或完整 logd 过滤。完整的 `liblog.so` 写入另由 [04c_bionic](../code/tests/integration/04c_bionic.cpp) 检查。

未连接时 `getpeername` 和发送请求返回 `ENOTCONN`。空向量写入返回 0。流式读取非零长度数据返回 `EINVAL`，非阻塞数据报读取返回 `EAGAIN`，阻塞数据报读取未实现，返回 `ENOSYS`。边界与错误码见 [10e_vfs_dirfd](../code/tests/integration/10e_vfs_dirfd.cpp)。

## 信号设置与继承

`rt_sigaction` 按客体进程保存信号 1 到 64 的处置方式。线程共享同一份设置。查询会写回登记的处理器、支持的标志、恢复入口和掩码。设置 `SIGKILL` 或 `SIGSTOP` 返回 `EINVAL`。先检查信号集大小，再读入新设置，最后校验信号编号。改为显式忽略或恢复默认忽略（`SIGCHLD`、`SIGCONT`、`SIGURG`、`SIGWINCH`）时，清除进程及各线程已排队的同种信号。登记成功只说明保存了设置，各类递送限制见下表。

`rt_sigprocmask` 按线程管理屏蔽字，过滤不可屏蔽的信号。解除屏蔽时，若当前处置为显式忽略或默认忽略，调度器丢弃调用线程私有队列和进程共享队列中的同号信号。其他线程的私有队列不变。两项接口的信号集大小均为 8 字节，输入读取失败时不更新。有效更新先于旧值写回，输出地址不可写时返回 `EFAULT` 并保留更新。

`rt_sigpending` 取调用线程私有队列和进程共享队列的并集，与当前线程屏蔽字相交，不消耗信号。可读取低地址端的 0 至 8 个字节。长度为零时不访问缓冲区，长度超过 8 返回 `EINVAL`，输出区不可写返回 `EFAULT`。参见 [内核 do_sigpending](https://android.googlesource.com/kernel/common/+/38d13289ab4876d6bfe77c8777b0e9279af0db79/kernel/signal.c#3240)。

`rt_sigtimedwait` 先查线程私有队列，再查进程共享队列。每个队列中优先选择等待集合内的 `SIGILL`、`SIGTRAP`、`SIGBUS`、`SIGFPE`、`SIGSEGV` 和 `SIGSYS`，组内按信号编号升序，同号保持排队顺序。超时时间按 `timespec64` 验证，合法的超长等待按内核 `ktime_set` 规则饱和到 `KTIME_MAX`。已有信号可以立即出队。

`rt_sigtimedwait` 读取信号集和超时时间时检查客体读权限，写回 `siginfo_t` 时检查写权限。输入失败时信号仍在队列中，输出失败时信号已经出队。

对普通未被跟踪的子进程，显式忽略 `SIGCHLD` 和设置 `SA_NOCLDWAIT` 均使退出状态自动回收。前者不发退出通知，后者单独使用时仍可通过阻塞信号和 `rt_sigtimedwait` 收到退出通知。`SA_NOCLDSTOP` 抑制停止通知，`wait4` 仍能观察状态变化。

对于已受父进程跟踪的子进程，`PTRACE_SETOPTIONS` 仅支持清空选项和设置 `PTRACE_O_TRACEEXEC`。设置要求子进程处于跟踪停止状态。成功设置后，后续成功的 `exec` 由父进程通过 `wait4` 读到 `0x4057f`，未设置或清空后为 `0x57f`。无效选项返回 `EINVAL` 并保留原设置。两种停止都通过 `SIGCHLD` 报告 `CLD_TRAPPED` 和 `SIGTRAP`。

`rt_sigsuspend` 暂时替换调用线程的屏蔽字。目前只有 `SIGCHLD` 可以中断等待。单参数处理器运行时合并临时屏蔽字和处理器掩码，除非指定 `SA_NODEFER`，还会屏蔽当前信号。`SA_RESETHAND` 在调用前恢复默认处置。处理器返回时恢复等待前的屏蔽字。要求 `SA_SIGINFO`、`SA_RESTORER` 或 `SA_ONSTACK` 的自定义子进程处理器返回 `ENOSYS`。

`fork` 复制处置方式和调用线程的屏蔽字，子进程的待处理信号队列从空开始。`exec` 失败时保留原队列。成功时在构造函数结束后、ELF 入口执行前，将调用线程的待处理信号及进程共享信号分别交给新映像。新映像的构造函数还不能读取旧队列。`exec` 保留忽略状态与调用线程的屏蔽字，清除旧处理器、处置标志和处理器掩码，新映像使用独立的备用栈状态。验证见 [10f_process_signals](../code/tests/integration/10f_process_signals.cpp)。

## ARM64 同步内存故障

[线程调度器](../code/src/runtime/threads/fault_signal.cpp) 对当前线程未屏蔽的 `SIGSEGV` 和 `SIGBUS` 使用运行实例内已登记的处理器。客体与后端一致认定的未映射访问对应 `SEGV_MAPERR`，权限不符对应 `SEGV_ACCERR`。`SIGBUS` 包括上述 ARM64 对齐故障和映射权限允许的整页文件越界。前者的故障地址为访问起点，后者为首个越界页内的故障地址。未登记、忽略、被屏蔽、映射视图不一致或已展开的嵌套调用仍进入原有终止路径。

`sigaltstack` 按线程管理备用栈。递送时检查整段信号帧可写，按 `SA_ONSTACK` 选择栈，在处理过程中合并原掩码与登记掩码。`rt_sigreturn` 只接受本线程本次递送的帧，读取上下文并恢复寄存器、掩码和备用栈。处理器不改变上下文时，客体重试产生故障的指令。故障地址不会由调度器自动分配。

同步处理器内再次发生故障时，按当时的信号掩码和处理器登记状态判断能否递送。默认屏蔽正在处理的信号。`SA_NODEFER` 取消自动屏蔽，显式 `sa_mask` 仍然生效。若线程已在备用栈上，内层帧从当前 SP 向下分配。备用栈空间不足时报告内层故障。

每个线程按后进先出的顺序保存活动帧的地址、故障和返回事件。进程复制时，子进程继承调用线程的整组活动帧，随后独立返回。`rt_sigreturn` 仅恢复最内层帧，成功后发布一次事件，结果取该帧恢复的 X0。无效帧保留该层的原始故障信息。宿主调用发生非局部返回并抵达返回哨点时清除残留记录。

使用 SP 作为访存基址时，执行器在计算偏移和访问页面前检查原 SP 是否按 16 字节对齐。未对齐时递送 `SIGBUS/BUS_ADRALN`，不访问目标内存，不更新基址或目的寄存器。此时 `si_addr` 使用原 SP，`uc_mcontext.fault_address` 为零。对于数据访问故障，`uc_mcontext.fault_address` 使用去除顶字节标签的地址。`SA_EXPOSE_TAGBITS` 只影响 `si_addr`，地址范围受运行实例所映射的别名限制。

在实测的 Cortex-A510 和 Cortex-A710 上，LSE（Large System Extensions）原子读改写跨越 16 字节边界时，`SIGBUS/BUS_ADRALN` 信号帧的 ESR 为 `0x92000021`，写方向位 `WnR` 为 0。此规则包括 `CAS`、`CASP`、`SWP` 和 `STADD` 等别名。有序存储 `STLR` 跨界时仍为 `0x92000061`。运行时使用后端的对齐故障记录区分二者。对齐访问的页故障按实际失败的访问阶段编码，禁用页或未映射页上的读改写在读取时失败，只读页上的读改写在写入时失败。读改写标记仅用于执行进程内的信号帧。跨进程故障诊断沿用后端错误分类，`access=write` 也可能表示读改写对齐故障。

信号帧包含通用寄存器、NZCV、FPSIMD 和异常综合寄存器记录（`esr_context`）。记录顺序为 FPSIMD、ESR、终止符。返回时校验记录头和终止符，允许在 FPSIMD 后直接终止。ESR 只供读取，修改其值不会改变恢复的执行状态。取指和数据中止按 4 KiB 末级页建模，区分无映射或不可访问的页、已有访问权限但拒绝本次操作的页及对齐错误。SP 对齐错误的 ESR 采用实测 Android 15、5.10 内核的符号扩展形式。该模型未模拟实际硬件页表层级、按需填页或每种内核的异常编码。

SVE、SME 和其他扩展上下文未实现。其他原因引起的总线错误、通用异步递送和跨进程发送信号不在该路径的支持范围内。

[04c_syscalls](../code/tests/integration/04c_syscalls.cpp) 使用真实 bionic 登记处理器。在备用栈和普通栈检查已知数据页的权限恢复、写入重试、向量、标志、掩码和信号栈状态。屏蔽信号的对照用例保留原始写保护错误。`checkNestedFaults` 还覆盖异号嵌套、同号重入、逐层改写 X0 和 Q31、返回事件顺序、显式屏蔽、单次处理器、备用栈不足、无效内层 PC、ESR 记录长度和终止符校验。

[10a_vfs_contract](../code/tests/integration/10a_vfs_contract.cpp) 通过 ARM64 读写指令检查同址有序访存与普通访存的故障优先级、文件尾页、整页越界、跨页访问、权限变化、固定地址替换及非零文件偏移。处理器校验信号编号、错误码、`si_addr` 和 `uc_mcontext.fault_address`，再跳过触发故障的单条指令。

## 客体进程的信号终止

`kill` 指向自身或当前进程组、`tkill` 或 `tgkill` 指向本进程有效线程时，`SIGKILL` 终止当前客体的整个线程组。线程号不存在时返回 `ESRCH`。信号 0 只检查目标是否存在。进程组中的其他进程和宿主进程不参与递送。

父进程可以用正数 PID 对直接子进程调用 `kill(pid, 0)` 和 `kill(pid, SIGKILL)`。前者检查存在性，后者请求终止子进程，包括替换后的执行映像。子进程退出后由原有的 `SIGCHLD` 和 `wait4` 路径报告状态。已退出但尚未回收的子进程仍可查询，追加信号不会改变其结束状态。已回收的子进程返回 `ESRCH`。不支持向任意进程或其他进程的指定线程递送信号。

`RuntimeInstance::CallResult.termination_signal` 在信号终止时记录信号编号，其余情况为 0。信号终止时 `exit_code` 按 128 加信号编号报告。使用 `--exec` 时，worker 向标准错误输出终止信号。客体父进程能通过 `wait4` 和 `SIGCHLD` 区分下列情况。

| 结束方式 | `exit_code` | `termination_signal` | `wait4` 原始状态 | `si_code` | `si_status` |
|---|---:|---:|---:|---|---:|
| `SIGKILL` | 137 | 9 | `0x0009` | `CLD_KILLED` | 9 |
| `exit_group(137)` | 137 | 0 | `0x8900` | `CLD_EXITED` | 137 |

当调度器接受导致线程组结束的客体 `SIGKILL` 请求时，`CallResult.guest_signal_source` 与结束状态一同记录系统调用、发送进程和线程，以及调用指定的目标。缺省的参数与 `kill(0, SIGKILL)` 中的 0 有区别。通过 `exec` 替换映像传回的来源带有 `via_exec=true`。父进程通过 `wait4` 回收子进程时不会继承其来源。没有对应请求时不提供来源。

[04c_syscalls](../code/tests/integration/04c_syscalls.cpp) 检查三种系统调用、信号 0、无效线程和终止后的运行实例。[10f_process_signals](../code/tests/integration/10f_process_signals.cpp) 通过客体子进程检查结束状态与回收，并检查在 `dl_iterate_phdr` 的回调中终止线程组后不再调用下一次回调。C++ 调用方使用新版 `CallResult` 时需要重新编译。

## 文件权限、文件锁与描述符探测

- `fchmodat(dirfd, path, mode)` 修改可写沙箱中已存在的目录或单链接普通文件。只允许普通权限位，拒绝特殊权限、沙箱根目录和跨挂载解析。只读层返回 `EROFS`。宿主通过 `openat2` 固定节点，再通过 `/proc/self/fd` 更新权限。打开目录的条目保持快照，已打开的可写层目录通过描述符读取当前模式和变更时间。
- `flock` 按设备号和 inode 区分文件，锁归属打开文件描述（open file description）。普通文件和目录支持共享锁、排他锁、解锁和转换。非阻塞冲突返回 `EAGAIN`，阻塞冲突交给客体调度器等待并重新竞争。转换会先释放原锁。关闭最后一个引用时释放锁。
- 同一客体进程树共享锁表。独立运行实例互不影响，宿主进程的文件锁不参与竞争。复制和继承的描述符共享锁，`O_CLOEXEC` 在成功替换镜像时过滤对应描述符。回归覆盖描述符表继承和单线程镜像替换。多线程 `exec` 时旧线程的等待操作仍可能持有引用。
- `getsockopt` 对未打开的描述符返回 `EBADF`，对已知的非套接字返回 `ENOTSOCK`。两个错误分支均不访问客体选项缓冲区。Unix 套接字支持的选项见[客体 Unix 套接字与 Android 日志](#客体-unix-套接字与-android-日志)。

[10c_vfs_open_description](../code/tests/integration/10c_vfs_open_description.cpp) 检查锁冲突、唤醒和描述符继承。[10e_vfs_dirfd](../code/tests/integration/10e_vfs_dirfd.cpp) 检查权限更新、沙箱边界与描述符探测。

## 当前 Degraded（代码里显式标记）

| syscall / 分支 | reason | 跳过的语义 |
| --- | --- | --- |
| `rt_sigaction`，登记 SIGCHLD | `SIGCHLD handlers require rt_sigsuspend and must return without blocking` | 子进程处理器必须在等待中执行并直接返回 |
| `rt_sigaction`，登记 SIGBUS | `SIGBUS delivery is limited to ARM64 alignment faults and whole file pages beyond the mapped EOF` | 支持上述 ARM64 对齐故障和整页越过映射文件末尾的同步故障 |
| 可写层文件修改影响已有映射 | `file mapping updates are local to the address space` | 仅同步当前地址空间 |
| `rt_sigaction`，登记其余非 SIGSEGV 信号 | `signal disposition is stored without general asynchronous delivery` | 已保存处置方式，尚未实现通用异步递送 |
| `kill(0, SIGKILL)` | `SIGKILL for process group zero reaches only the current guest process` | 仅终止当前运行实例，未实现对同组其他进程的递送 |
| `kill`、`tkill`、`tgkill` 的降级分支 | `general asynchronous or cross-process signals are not delivered` | 当前运行实例的部分阻塞信号可排队，跨进程仅支持上文的直接子进程操作 |
| `clone` 的不支持标志组合 | `clone flags are not implemented for this process model` | 有限的进程创建与共享内存的线程创建分别处理，详见[线程系统调用](../code/src/runtime/svc/handlers/thread_handlers.cpp) |
| `wait4` 指定 `WUNTRACED` 或 `WCONTINUED` | `wait4 accepts WUNTRACED/WCONTINUED; only ptrace stops currently generate non-exit status` | 除退出状态外，仅报告 ptrace 停止事件 |
| 宿主同步回调中的嵌套客体调用需要挂起线程 | `blocking syscall in a host-owned nested guest call is not supported` | 调度器无法恢复被挂起的内层调用。需要挂起时返回 `-EDEADLK`，可立即完成的调用保留原结果。只有到达指定返回地址才读取回调返回值 |
| `futex` `WAIT_BITSET`/`WAKE_BITSET`，mask ≠ `0xffffffff` | `futex bitset mask is ignored` | 等待队列不按 bit 匹配；mask 全 1（bionic condvar 的常见值）视为完整实现 |
| `fchmodat` | `fchmodat requires a host capable of pinning a sandbox inode` | 宿主缺失 `openat2` 或描述符路径时返回 `ENOSYS` |
| `flock` | `flock is supported on regular files and directories only` | 其他类型返回 `ENOSYS` |
| `flock` | `blocking flock in a host-owned nested guest call is not supported` | 宿主嵌套调用中需要阻塞时返回 `EDEADLK` |
| `fcntl` `F_GETLK`/`F_SETLK`/`F_SETLKW` | `file locks are not modelled` | 未模拟字节范围锁，`GETLK` 总是报告未加锁 |
| `fcntl` `F_SETFL` | `fcntl F_SETFL flags are not tracked for this descriptor kind` | 宿主普通文件、管道、Unix 套接字、Binder、eventfd 和 timerfd 允许修改 `O_NONBLOCK` 与 `O_APPEND`，其他类型未实现更新 |
| `prctl` 未建模的选项 | `prctl option is accepted but not modelled` | 包括 `PR_GET_NO_NEW_PRIVS`、`PR_GET_SECCOMP`。返回 0 不能说明已模拟相应状态 |
| `PR_SET_SECCOMP` | `seccomp enforcement is not implemented` | 未实现过滤，返回 `EINVAL` |
| `getppid`，父进程号为 0 | `there is no parent process: answered 0` | 返回调度器提供的父进程号，仅为 0 时标记降级 |
| `set_robust_list` | `robust futex list is not modelled` | 注册被接受，线程退出时不按 robust list 唤醒/置位 |

## 当前 Unsupported（主要家族）

以下是"没有 handler，直接 ENOSYS"的典型条目；实际以 `svc.log` 为准。

- **网络与本地通信**　上述范围之外的 `socket` 与连接传输，以及 `bind`、`listen`、`accept`、`sendto`、`recvfrom`、
  `setsockopt`、`shutdown`。
- **io 变体**　`readv`、`preadv`、`pwritev`、`sendfile`、`splice`、
  `tee`。`pread64`/`pwrite64` 已实现（M10）。
- **futex 其他操作**　PI 和 `FUTEX_WAKE_OP`。

## 部分支持的请求

- [futex 移队](../code/src/runtime/svc/handlers/thread_handlers.cpp#L244-L290)支持 `FUTEX_REQUEUE`、`FUTEX_CMP_REQUEUE`。比较不符返回 `EAGAIN`，指定 `FUTEX_CLOCK_REALTIME` 返回 `ENOSYS`。[等待队列](../code/src/runtime/threads/scheduler.cpp#L2075-L2109)以当前调度器内的客体地址为键，不能跨运行实例移队。
- [ioctl](../code/src/runtime/svc/handlers/fs_handlers.cpp#L1585-L1645) 对未知描述符返回 `EBADF`。Binder 描述符有版本查询、读写及线程退出等专用处理。未识别的 Binder 请求和其余已打开描述符的请求返回 `ENOTTY`。

## 客体进程的映射、描述符和线程

同一运行实例及其所有子孙进程共用任务编号分配器，`execve` 保留该分配器。独立根实例之间不共享。初始主线程编号由配置决定，`duckemu_worker --exec` 将它设为进程号。后续分配跳过初始进程号、主线程号、父进程号和进程组号，在该树的生命周期内不复用。线程优先使用低于 10000 的编号，随后和进程共用高段。分配超过有符号 32 位上限返回 `EAGAIN`。这里未模拟内核的编号循环或系统级上限。

`CLONE_PARENT_SETTID` 和 `CLONE_CHILD_SETTID` 分别写入父、子地址空间中可写的 32 位字段。写入地址不可用时，已创建的任务仍可运行和回收。线程退出时，仅在同一地址空间还有其他存活线程时，才按写权限清零 `clear_child_tid` 指定的字段并唤醒等待者。成功替换映像后旧线程不再执行，也不再向旧映射写入退出标记。

`execve` 接受空的 `argv` 和 `envp` 指针。缺少参数时，新栈的 `argc` 为 1，`argv[0]` 是空字符串，`AT_EXECFN` 保留调用时传入的路径。空环境不会注入默认变量。非空但不可读的参数或环境表返回 `EFAULT`。见 [10_task_tree](../code/tests/fixtures/blobs/10_task_tree.c)。

`/proc/self` 指向客体 PID，`/proc/thread-self` 指向 `<pid>/task/<tid>`。
打开文件时确定目标线程。`task` 只列调度器中存活的线程，退出后重新查找返回 `ENOENT`。
`maps`、`fd`、`fdinfo`、`task` 取自当前运行实例，文件根中的旧记录不能覆盖它们。
文件根仍可显式提供进程级 `status` 等其他文件，这类文件使用根中的静态内容。

- `maps` 按地址区间列出权限和私有或共享标记。经客体文件描述符建立的映射记录
  `mmap` 时的客体路径、文件偏移、设备号和 inode。分割映射会调整后段偏移，
  关闭或复用描述符不改变已记录的映射。路径中的换行显示为 `\012`。
  可写层普通文件按持有的对象更新名称，重命名后跟随新路径，删除后附加 ` (deleted)`。
  加载器按打开文件的描述符保存装载时的设备号和 inode。能解析到客体路径且段内偏移与文件页内偏移相同的 ELF 显示对应文件和页偏移。
  对于已安装 APK 内页对齐的未压缩原生库，`dladdr` 与 `dl_iterate_phdr` 使用成员路径，`maps` 显示 APK 路径，文件偏移包含成员起点。
  显式资产和无法映射到客体路径的宿主输入不附加文件身份。段首不满一页时保留同页文件前缀，即使 `p_filesz` 为零。没有 BSS 的只读段保留 ELF 文件范围内的尾页数据，可写段尾部补零。文件页之后的完整 BSS 页显示为 `[anon:.bss]`。
  可读 `PT_LOAD` 覆盖完整程序头表时，`dlpi_phdr` 指向映像内的表，其他情况使用单独的只读副本，加载回滚仅单独释放副本。
  加载器与内存映射共用同一只读文件对象，分割后的映射保留对应偏移。可写层的模块改名或删除后，`maps` 跟随原文件对象，`dladdr` 仍使用加载时的模块名。
  对文件页执行 `MADV_DONTNEED` 会丢弃私有修改并读回原文件内容，包含加载时由链接器补零的可写段末页。重定位和构造函数不会重新执行。完整匿名 BSS 页恢复为零。
  APK 内直接加载的库以成员数据终点为读取上限，末页不足部分补零。上述回读只覆盖具有文件身份的映射，显式资产、未解析到客体路径的输入和非同余页不适用。
  验证见 [04d_dlopen](../code/tests/integration/04d_dlopen.cpp) 与 [10g_apk_install](../code/tests/integration/10g_apk_install.cpp)。
  共享标记不表示支持可写文件的跨进程写回。
- `fd`、`fdinfo` 和 `task` 在首次枚举和回零后重新取值，连续短读使用同一份列表。
  `fd/N` 支持 `readlinkat` 和跟随或不跟随末级链接的 `newfstatat`。
  已打开且允许读取的宿主普通文件支持经该链接只读重开，创建独立游标。
  仅在宿主内部通过持有的文件描述符定位对象，宿主必须提供 `/proc/self/fd`。
  写入、目录和特殊对象不支持经此入口重开。标准输入输出的原始编号按运行时约定保留，
  从它们复制出的普通编号可以关闭和复用。
- `fdinfo/N` 报告共享文件位置、客体 `F_GETFL` 与该编号的 `FD_CLOEXEC` 合成的八进制标志、
  inode 和可定位时的客体挂载编号。未实现各设备专用扩展字段。
  动态 `status` 的 `FDSize` 表示逻辑描述符表容量，初始 64，按二的幂扩容，关闭编号不缩小。
  其余固定内存统计不能作为本机或客体的实测峰值。
- 动态进程文件的 `st_size` 为 0，按实际读取结果判断 EOF。
  顺序短读保留同一份内容，`lseek(fd, 0, SEEK_SET)` 后重取。
  `pread64` 从偏移 0 开始独立读取，不移动共享游标。
  `maps`、`status` 和 `fdinfo` 不接受 `SEEK_END`。
- `fork` 跨实例继承的动态描述符固定内容和目录序列，来源与接收者共享游标。
  `exec` 候选映像按打开文件描述取得动态内容快照，保留别名之间的共享游标，排除 `FD_CLOEXEC`。
  替换失败时，原实例的动态生成器和游标仍有效。需要新实例实时数据时重新打开路径。
- 映像替换在入口前失败时销毁候选实例。调度器下次取得执行锁时回收已结束的失败替换线程和子进程宿主线程。
  `processes()` 保留结束状态和轨迹路径，`retained_images` 与 `joinable_workers` 分别表示进程记录持有的实例与宿主线程句柄数量。

可用 `ctest --test-dir build -R '04c_vfs|04k_readlink|10[a-e]_vfs|10f_process_signals|runtime_memory_test' --output-on-failure`
验证以上路径。集成用例需要 Android 15 ARM64 用户态。

## VFS 语义（M10）

固定的命名空间：`/` = `OverlayFs(upper=可写沙箱, lower=只读宿主根…)`，
`/proc` = `ProcFs`（进程映射、描述符和线程取自运行实例，其他项优先使用显式快照），`/dev`、`/dev/__properties__`
= 合成只读挂载。匹配按 guest 路径最长前缀。

- **覆盖层**：读按 upper → lower 顺序；变更只落 upper。
  - 对仅下层可见的名称删除或重命名，返回 `EROFS`。删除和重命名处理末级链接本身。
  - `mkdirat` 在可见父目录内检查末级名称。已有同名节点返回 `EEXIST`，仅下层可见的
    父目录不接受创建，返回 `EROFS`。父目录缺失返回 `ENOENT`，父节点为普通文件返回
    `ENOTDIR`。该操作不会自动在上层补建目录。
  - 删除 upper 且 lower 同名 → 记录实例内内存白障，lower 副本不再出现；
    实例回收 = 换进程，白障不持久化。
  - 跨挂载 `renameat` → `EXDEV`；同挂载 rename 不改变 `st_ino`。
  - `O_CREAT` 新建普通文件时要求父目录在客体中可见。缺失父目录返回 `ENOENT`，
    中间节点为普通文件返回 `ENOTDIR`。仅在下层可见的父目录沿用上层目录复制策略。
  - `O_CREAT | O_EXCL` 检查可见名称，已有节点返回 `EEXIST`。白障隐藏的名称允许重建。
    只读打开已有普通文件且未指定 `O_TRUNC` 时，`O_CREAT` 不创建上层副本。
  - 仅下层可见的普通文件在带 `O_CREAT` 的写入或截断请求下，先检查所有者权限，
    再在上层同目录临时文件中保留原文件的普通权限位和内容。`O_TRUNC` 只保留权限位。
    复制按块进行，使用 `renameat2(RENAME_NOREPLACE)` 发布。复制不保留原 inode、
    时间戳或扩展属性。直接写下层文件而未指定 `O_CREAT`，或试图复制下层末级
    符号链接以写入，均返回 `EROFS`。
- **读取设备**。`read` 和 `pread64` 从 `/dev/zero`、`/dev/random`、`/dev/urandom`
  读取时只复制目标缓冲区开头连续可写的部分。首字节不可写时返回 `EFAULT`。
  `/dev/null` 直接返回文件末尾。上述四个设备不累积读取偏移，合法 `lseek` 返回 0。
- **普通文件传输**。宿主普通文件、内存文件和静态文件的 `read`、`pread64` 检查客体目标页的写权限。
  宿主普通文件的 `write`、`pwrite64`、`writev` 检查来源页的读权限。首字节无法复制时返回
  `EFAULT`，顺序读写位置保持不变。读到文件末尾时可以直接返回 0。遇到后续
  不可访问的页时返回已传输的字节数。定位读写不移动共享位置，负偏移在查找描述符前返回 `EINVAL`。
  `writev` 在写入前读取全部向量描述并检查长度，按顺序复制各段数据。
  每次调用的总传输上限为 `0x7ffff000` 字节。
- 路径中的 `.`、`..` 和末尾分隔符要求前面的目录可访问。缺失组件返回 `ENOENT`，普通文件返回 `ENOTDIR`。遇到 `..` 按符号链接目标取父目录。可写层目录改名后，原 `dirfd` 仍可查找子项。
- **普通文件偏移**。宿主普通文件由同一打开文件描述维护顺序读写和 `lseek` 的位置。
  `dup` 共享位置，独立打开各自维护位置。`O_APPEND` 写入后的位置跟随实际写入末尾，
  `SEEK_END` 读取当前文件长度，`ftruncate` 不移动当前位置。
- **身份**：宿主节点用宿主 `st_dev/st_ino`；合成节点用
  `hash64(mount_id, guest_path)`。`getdents64` 的 `d_ino` 与随后
  `fstatat` 的 `st_ino` 一致。符号链接自身的 inode 以 `AT_SYMLINK_NOFOLLOW` 查询。
- **目录**　普通目录在打开时固定条目，动态进程目录在开始枚举时取值。
  `getdents64` 的 `d_off = index+1`；部分 buffer 不消费未写出的条目；
  首条放不下 → `EINVAL`；EOF → 0；`lseek(fd, 0, SEEK_SET)` 复位；
  `dup` 共享游标。子挂载点（`/proc`、`/dev`、`/dev/__properties__`）会
  出现在父目录列表里。
- **目录描述符**。`*at` 按有符号 32 位整数读取 `dirfd`，`AT_FDCWD` 指向 `/`。
  相对路径使用非目录 fd 返回 `ENOTDIR`，无效 fd 返回 `EBADF`。`..` 在根处夹断。
  `newfstatat` 和 `faccessat2` 的 `AT_EMPTY_PATH` 可以查询打开的描述符或当前目录。
  只读层目录打开后，即使同名可写目录出现，原描述符仍拒绝 `W_OK`。
- **ARM64 文件标志**。`O_DIRECTORY`、`O_NOFOLLOW`、`O_DIRECT`、`O_LARGEFILE`
  分别为 `0x4000`、`0x8000`、`0x10000`、`0x20000`。普通打开使用 `O_NOFOLLOW`
  时遇到末级符号链接返回 `ELOOP`，`O_CREAT | O_EXCL` 遇到已有链接返回 `EEXIST`。
  `O_DIRECT` 成功打开仍使用缓冲 I/O，标记 `degraded`。解码 `O_TMPFILE` 组合
  不代表支持创建匿名文件。暂不支持沿悬空链接创建目标文件。
- **文件权限**。沙箱按客体 `umask` 创建文件和目录，保留 `0000`。
  非 root 客体查找路径需要沿途目录的所有者执行位，修改目录项需要父目录写入和执行位。
  打开已有文件检查所有者读写位。该模型没有覆盖完整的 Linux ACL、能力或 SELinux 规则。
- **普通挂载上的符号链接**。`readlinkat` 按原样读取链接中保存的文本，允许悬空目标，
  按缓冲区长度截断，末尾不写 NUL。输入目录中的链接应使用客体路径布局。
  普通文件返回 `EINVAL`。`newfstatat` 和 `faccessat2` 带 `AT_SYMLINK_NOFOLLOW`
  时检查末级链接本身，下层只读链接不允许 `W_OK`。合成挂载上的这两类查询仍跟随链接，
  标记 `degraded`。路径预处理会按词法归一化 `..` 和末尾斜杠，混合符号链接时与 Linux
  逐分量解析的结果可能不同。
- **stdio**：0/1/2 是描述符表里的永久条目；`close(0/1/2)` 返回 0 但不丢弃，
  `dup(1)` 共享宿主 stdout，`F_GETFL` 返回真实访问模式与 `O_APPEND`。
- **错误保真**：后端在入口只翻译一次 errno，可写 open 不再折叠成 `EACCES`；
  `ENOENT/EISDIR/EROFS/EEXIST/EXDEV` 都可区分。`renameat2` 已支持 flags=0
  的形式（现代 bionic 的 `rename(3)` 会用到）。

## 线程优先级与资源限制

每个运行实例在同一时刻只允许一个宿主线程执行客体代码。普通线程、信号处理和宿主接口按请求执行锁的入队顺序取得执行权。当前持有者在回调中可以递归进入，最外层释放后才轮到下一位。刚用完执行预算的线程重新申请时排在已有等待者之后。尚未入队的线程没有预留位置，长时间运行的单轮仍会延迟其他线程。该规则约束交接顺序，不保证固定的等待时长或多核并行。参见 [09_sched_yield](../code/tests/integration/09_sched_yield.cpp)。

`getpriority` 和 `setpriority` 支持 `PRIO_PROCESS`。`who=0` 表示当前线程，
其他值按当前运行实例中的存活 TID 查询。未知或已退出的线程返回 `ESRCH`。
`PRIO_PGRP` 与 `PRIO_USER` 尚未支持。ARM64 原始系统调用返回 `20 - nice`。
`/proc/self/stat` 和 `/proc/thread-self/stat` 的第 18、19 字段分别为 `20 + nice` 和 `nice`。
创建线程、复制进程及替换进程映像时继承调用线程的 nice 值。

客体初始 nice 为 0，`RLIMIT_NICE` 软硬限制固定为 0。降低 nice 值以提高优先级会返回
`EACCES`。成功设置会按 nice 调整客体下一轮普通执行的基本块预算，标记 `degraded`。
宿主线程优先级保持不变。嵌套调用不使用该预算，调度结果与 Linux 公平调度器可能不同。
`getrlimit` 和 `prlimit64` 还可以查询已配置的固定栈大小。编号超出 ARM64 资源表时返回 `EINVAL`。表内未建模资源默认返回无限大，
资源限制更新不持久化时标记 `degraded`。

## 由运行实例配置或固定环境决定的返回值

- [`getppid()`](../code/src/runtime/svc/handlers/misc_handlers.cpp#L36-L44) 读取调度器的父进程号，缺少父进程时返回 0 并标记降级。
- [`sched_getaffinity()`](../code/src/runtime/svc/handlers/misc_handlers.cpp#L223-L252) 根据 `DeviceProfile.cpu_count` 从最低位起构造掩码，接受 PID 0 或当前进程号。未模拟每个线程单独设置的亲和性。
- [`getcwd()`](../code/src/runtime/svc/handlers/misc_handlers.cpp#L800-L807) 的工作目录固定为 `/`。

## 线程退出与回收

客体线程进入 `Exited` 后即从存活数中排除。`/proc/self/status` 和注入时钟下的单线程
休眠判断都使用该计数。子线程先从等待队列移除并通知退出监听器。监听器返回后，
[调度器](../code/src/runtime/threads/scheduler.cpp) 持有执行锁，依次释放 JNI 局部引用和
JNIEnv 槽位，按需清零 `CHILD_CLEARTID` 并唤醒等待者，最后登记完成的线程 ID。

下一个通过 `lockExecution()` 取得执行锁的宿主线程按 ID 从线程表中取出已完成的子线程，
释放线程表锁后等待其宿主线程结束，注销引擎并销毁线程对象。没有待回收项时跳过线程表。
客体和宿主都不再发起操作时，最后完成的子线程可以保留至下次取得执行锁或运行实例销毁。
停止请求生效后由 `stop()` 接管剩余线程，在执行锁和线程表锁之外等待宿主线程结束。

启用内存访问诊断时，所有已回收子线程合计保留至多一个诊断环形缓冲区容量的未读事件，
按回收顺序保留。`drainDiagnostics()` 先取出这些事件，再读取仍在线程表中的缓冲区。
累计丢弃数 `droppedDiagnostics()` 包含子线程原有的丢弃数和回收时超出容量的事件，读取后不清零。

`RuntimeInstance::memoryUsage()` 与 MCP `dd_case_overview` 的 `include_memory=true` 返回
当前地址空间（world）的 `engine_count`，MCP 字段路径为 `memory.engine_count`。
该值取自 [Unicorn 后端](../code/src/runtime/backend/unicorn/unicorn_backend.cpp) 的映射同步列表。
退出监听器尚未返回时，客体存活数可能已下降而引擎仍在列表中。主线程与一个已完成回收的子线程
对应的预期计数为 1。该计数不表示引擎占用的字节数。

验收覆盖[反复创建与等待](../code/tests/integration/03_pthread_join.cpp)、
[退出监听、诊断和并发停止](../code/tests/integration/09_sched_yield.cpp)及
[MCP 协议交互](../code/tests/integration/initialization_timeout.py)。

## 接入新目标的固定流程

1. 跑一次目标，产出 `svc.log`。
2. 提取 `"unsupported":1` 与 `"degraded":1` 两类。
3. 每条按三态表处理：
   - 结果无关 → 冻结为当前行为，写进本文件的对应表；
   - 结果相关、代价小 → 补最小语义，并把标记去掉；
   - 涉及网络/进程/信号投递/抢占 → 单独设计，不在接入 PR 里顺手做。
4. 在回归测试中检查关键系统调用的 `SvcSupport`，并保留运行实例的结束状态与原始错误。
