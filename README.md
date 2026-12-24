# DuckDroid2

DuckDroid2 是运行在 **x86_64 Linux** 上的 Android 15 ARM64 用户态模拟执行框架。它用 C++ 和项目内维护的 Unicorn ARM64 引擎执行原生代码，支持装载 ELF、调用 JNI、从 APK 安装记录创建运行实例，以及通过 MCP 查询调用结果和错误。

| 运行方式 | 需要准备的输入 |
|---|---|
| [从指令轨迹还原标量 VM 的 C 语义](docs/scalar-vm.md) | 单独运行需要 C17 编译器。完整对照使用框架、两个自编 ARM64 SO 和可选的指令跟踪 |
| [按线程比较两份指令轨迹](docs/cases.md#按线程比较) | 两份已经结束的指令记录和各自的线程切换表。支持明文与 gzip |
| [独立初始化 ARM64 SO](docs/cases.md) | 一套已构建的 Worker 和平台库。初次验证可用内置 liblog.so |
| 校验 JNI 注册声明 | 以上构建产物和包含对应类的 DEX、APK 或 JAR |
| 直接调用 APK、DEX 或 JAR 中的方法 | [ARM64 ART 与独立执行入口](#独立执行-dex-方法) |
| 用 x86_64 ART 执行独立 DEX | 配套的 [x86_64 ART](code/tools/art/README.md#try-x86_64-art-for-standalone-dex) 和引导类路径 |
| 创建 Android 应用的 Application | APK 安装记录、匹配的 ARM64 ART、系统框架、属性和链接器配置 |

**使用范围**　原生客体为 Android 15 ARM64（API 35）。仓库包含引擎、运行时、工具和测试源码。AOSP 源码、Android 系统镜像与私有应用均需自行准备。若只想验证基本执行，可以在[构建](#构建)后直接运行生成的 liblog.so，无需挂载系统镜像。

[独立 SO 工作指南](docs/cases.md) · [构建与运行](#构建) · [运行测试](#测试) · [目录说明](docs/目录说明.md) · [运行时契约](docs/runtime-contract.md) · [依赖与许可](THIRD_PARTY_NOTICES.md)

## AI 分析技能

[`$duckdroid2-analysis`](.agents/skills/duckdroid2-analysis/SKILL.md) 帮助 AI 把问题转成可验证的预测。它区分框架、依赖与目标程序，指导选择静态检查、动态观测或单变量实验，并给出[可运行的反例](.agents/skills/duckdroid2-analysis/references/evidence.md)。例如可以请 AI “用 `$duckdroid2-analysis` 核对两个运行实例的输入和结束状态。若执行路径相同，找出数据首次不同的位置，并说明哪些结论还不能成立。”

构建目录和 Standalone 套件携带同一份技能。只打开案例时，在该目录用当前套件执行 `python3 -B "$KIT/duck.py" case status --brief`，从 `analysis_skill` 读取入口路径。用 `--run-id` 选择已有记录。简报会核对输入，保留已知变化和缺失项。`comparison.state` 表示比较结果，`result.ok` 描述所选历史执行。完整明细使用 `case status --verify-inputs` 并指定相同编号。无需把案例放进仓库。详见[案例工作指南](docs/cases.md#ai-分析技能)。

## 实战　同一串 VM 指令为什么得到两个结果

[可运行的 C 源码](code/tests/scalar_vm/)包括标量解释器、三段算术程序和相应的普通 C 写法。用同一个条件槽执行选择和分支，初始高位改变时，VM 仍执行相同的四步，返回值却会从 `0` 变成 `1`。数组示例展示如何定位第一条写入不同数值的 ARM64 指令。

[实战指南](docs/scalar-vm.md)从一条 C17 编译命令开始。完整示例把还原的 C 编成 ARM64 SO，由 DuckDroid2 加载执行，逐步对照宿主 C，并用独立编写的汇编库核对 313 组输入。适合从[接手清单](docs/scalar-vm.md#ai-接手清单)继续分析。

## 第一次运行独立 SO

准备好[独立运行套件](docs/cases.md#只准备一次)之后，把运行套件和任务目录分开。下例使用 `$KIT` 中的命令，`$ROOT` 是准备新建的任务根目录的绝对路径。如果已经初始化过任务根，直接从 `cd` 开始。

```sh
python3 -B "$KIT/duck.py" case setup "$ROOT"
cd "$ROOT"
python3 -B "$KIT/duck.py" case new "平台日志库" --demo
cd "平台日志库"
python3 -B "$KIT/duck.py" case check
python3 -B "$KIT/duck.py" case run
```

这个示例会实际加载并初始化 ARM64 `liblog.so`。输出应包含 `"ok": true` 和 `"jni_on_load": "absent"`。用自己的 SO 时省略 `--demo`，在新案例中放置输入并配置 `case.json`。每次运行保留一份独立记录。AI 分析任务从案例目录开始，框架开发从源码仓库开始。

[按需补环境](docs/cases.md#怎样按需补环境) · [核对结果](docs/cases.md#如何读结果) · [跟踪和比较指令](docs/cases.md#跟踪和比较指令) · [保留或删除](docs/cases.md#保留或删除) · [框架维护](AGENTS.md)

## 选择入口

| 需求 | 入口 | 能确认的结果 |
|---|---|---|
| 执行指定类的方法 | [duck.py dex](#独立执行-dex-方法) | 构造对象、传递参数、执行指定重载并读取返回值或异常 |
| 分析模拟器应用 | [启动与交互](#在模拟器中分析应用启动与交互) | 模拟器管理、库加载记录、ART 方法进入与退出、空闲与交互对照、应用回执 |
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

## 独立执行 DEX 方法

Linux 或 WSL 下使用 Python 3.10 以上版本和[已部署的 Android 15 ARM64 环境](code/tools/mcp/README.md)。`duck.py dex` 在一次新的 ARM64 ART 会话中加载一个 APK、原始 DEX 或含 DEX 的 JAR。默认仅将文件用作类路径。添加 `--bind` 后会为 APK 模拟安装。这两种模式都不连接设备，工具也不会主动启动 Activity 或调用 Application 生命周期。目标方法、构造器和类初始化器会实际执行，请使用可信输入。与应用启动入口一样，宿主需要支持网络命名空间和可执行的临时目录。

设置 `ANDROID_ENV` 指向部署根目录，`INPUT` 指向包含示例类的文件。按编译后的类名、方法名、参数和返回类型选择重载。Java、Kotlin 等语言编译出的类使用同一套 DEX 描述符。以下命令分别调用静态方法、带构造参数的实例方法，以及接收另一个实例的方法。

```sh
python3 build/duck.py dex "$INPUT" --android-env "$ANDROID_ENV" \
  --call 'sample.Text.convert(Ljava/lang/String;)Ljava/lang/String;' --args '["ABC"]'

python3 build/duck.py dex "$INPUT" --android-env "$ANDROID_ENV" \
  --call 'sample.Balance.add(I)I' --constructor '(I)V' --ctor-args '[11]' --args '[-7]'

python3 build/duck.py dex "$INPUT" --android-env "$ANDROID_ENV" \
  --call 'sample.Balance.add(Lsample/Balance;)I' --constructor '(I)V' --ctor-args '[11]' \
  --args '[{"new":"sample.Balance(I)V","args":[4]}]'
```

- `--args` 和 `--ctor-args` 都是 JSON 数组。支持基本类型、字符串、空引用、一维基本类型数组和 `String[]`。`char` 用 UTF-16 码元的整数值表示。传一个 `int[]` 可写 `--args '[[1,2,3]]'`。每条编码后的请求最多 8192 字节。基本类型数组分块传输，上限 1 MiB。引用数组上限 4096 个元素。
- 手动模式下，省略 `--constructor` 和 `--on` 时调用静态方法。使用 `new` 或 `--constructor` 时需要输入文件中公开类的公开构造器。`new` 可嵌套，省略 `args` 表示无参数。每次构造都产生新对象。ART 检查引用类型是否匹配。目标类须来自输入文件，可调用继承的公开方法。
- 每次调用输出一行 JSON。退出码 0 表示正常返回，`result` 为返回值，`void` 和空引用都输出 `null`，由描述符区分。普通对象只报告实际类型，会话退出后引用失效。其他引用数组只报告类型与长度。浮点非有限值以字符串表示。
- 参数错误退出码为 2。运行错误退出码为 1，含 `missing`、`not-input`、`unsupported`、`thrown` 和超时等原因。独立类路径模式的 `--timeout` 默认 120 秒。此入口不直接调用输入类的 native 声明。独立类路径模式不会提供安装态 Context、资源、动态下载的类、登录状态或应用原生库。方法本身依赖的初始化、文件和服务仍须满足。

### 用模拟安装生成对象和参数

需要包信息、资源或应用私有目录时，对可信 APK 加 `--bind`。命令先模拟安装，按安装记录挂载只读代码和可写数据目录，再用 Android 15 的包加载器执行指定方法。绑定阶段会解析和验证 APK，可能执行 `AppComponentFactory` 的代码，在创建 `Application` 之前停止。默认超时为 300 秒。每条命令使用独立安装，结束后回收其中的文件和对象。

下例让 Java 自己从安装环境取包名、目录和 UID。测试包的构建要求见[安装态 ART 测试](code/tools/art/README.md#verify-dex-arguments-and-private-storage)。

```sh
python3 build/duck.py dex "$STORAGE_APK" --android-env "$ANDROID_ENV" --bind \
  --let 'files={"call":"org.duckdroid.art.StorageProbe.directory(Landroid/content/Context;)Ljava/io/File;","args":[{"ref":"context"}]}' \
  --let 'pkg={"on":"context","call":"android.content.Context.getPackageName()Ljava/lang/String;"}' \
  --let 'uid={"call":"org.duckdroid.art.StorageProbe.uid(Landroid/content/Context;)I","args":[{"ref":"context"}]}' \
  --call 'org.duckdroid.art.StorageProbe.verify(Landroid/content/Context;Ljava/io/File;Ljava/lang/String;I)[Ljava/lang/String;' \
  --args '[{"ref":"context"},{"ref":"files"},{"ref":"pkg"},{"ref":"uid"}]'
```

- `{"ref":"context"}` 只在 `--bind` 下可用，指向包的 `ContextImpl`。只使用 `--bind` 时，`getApplicationContext()` 仍为空。安装记录的 `data_dir` 是凭据保护目录，选择设备保护存储的应用以实际 Context 返回的目录为准。
- `--let 名称=JSON` 按顺序执行一次构造或方法调用。`{"ref":"名称"}` 复用结果。只允许引用已经定义的名称，引用对象留在同一个 ART 会话内。可以直接在参数和构造参数里嵌套 `call`、`new` 和 `ref`。
- `call` 默认调用输入类的静态方法。指定 `"on":"名称"` 可在已有对象上调用实例方法，包括通过公开的框架类型调用 Context 方法。中间方法必须有返回值。使用 `--on 名称` 将已有对象作为最终方法的接收者，与 `--constructor` 互斥。最终类仍须来自输入。
- 类型、方法、依赖或接收者不满足要求时会报错。Java 返回的空引用保留为空。手动模式由调用方选择生成参数的方法及其顺序。
- `--bind` 使用安装记录提供 APK 资源与随包的 ARM64 库。应用可通过自己的 Java 代码调用 JNI。资产文件保持在 APK 内，只有应用实际执行的逻辑才能把它们写到数据目录。

### 使用安装包的 Application 和组件工厂

`--bind` 默认停在创建 Application 之前。若目标依赖已经绑定的 Application，在同一条命令中显式选择停止阶段。两个阶段都会执行 APK 的启动代码，均不能与 `--plan` 同用。

| 参数 | 调用目标方法前的状态 |
| --- | --- |
| `--bind` | 包 Context 已绑定，尚未创建 Application |
| `--bind --application attach` | 工厂已创建 Application，完成 `attachBaseContext` 并发布当前实例 |
| `--bind --application create` | 在 attach 的基础上完成 `Instrumentation.callApplicationOnCreate` |

下例使用[自定义工厂测试 APK](code/tools/art/README.md#use-the-installed-application-from-dex)。`selected` 是工厂的实例方法，参数为应用声明的基类。第一条命令让 ART 自动选取接收者和参数，第二条显式引用两个对象。

```sh
method='org.duckdroid.art.BindingDefaultsFactory.selected(Lorg/duckdroid/art/BindingDefaultsFactory$Declared;)Lorg/duckdroid/art/BindingDefaultsFactory;'
python3 build/duck.py dex "$LIFECYCLE_APK" --android-env "$ANDROID_ENV" --bind \
  --application attach --auto --call "$method"
python3 build/duck.py dex "$LIFECYCLE_APK" --android-env "$ANDROID_ENV" --bind \
  --application create --on factory --call "$method" --args '[{"ref":"application"}]'
```

- `context` 始终指向绑定阶段的包 Context。`application` 和 `factory` 分别指向该次启动的 Application 和 `LoadedApk` 选用的 `AppComponentFactory`。这些引用仅在当前命令内有效。
- `--auto` 遇到这两个框架类或其子类时，按 ART 的类型检查复用实际实例。缺少对应对象或类型不兼容时停止。需要把 Application 传给声明为 `Context` 的参数时，显式使用 `{"ref":"application"}`。
- `declared_application` 和 `declared_component_factory` 记录包声明，未声明时为 `null`。`application` 和 `component_factory` 记录实际类型。工厂可以返回声明类的子类。`application_verified` 表示已核对当前 Application、包 Context 取得的 Application、请求阶段及会话句柄。返回普通对象时，`returned_application` 和 `returned_component_factory` 表示是否返回同一实例。
- 这里使用独立 ART，没有 AMS 下发的 ContentProvider 列表、Activity 启动和完整主线程消息循环。`on_create_completed` 仅表示框架已完成该回调。启动失败时不继续执行目标方法。`startup_log` 只摘录进程输出中的部分启动标记，不能据此认定对象已通过核验。

### 自动生成接收者和参数

`--plan` 只查询目标声明和自动参数的来源。`--auto` 用同样的规则规划，然后执行。下面的例子使用上述测试 APK。第一次查看依赖，第二次由 ART 提供包 Context，调用 `Session.create(Context)`，再用此对象构造 `Reader` 并执行 `name()`。预期返回 `org.duckdroid.storage`。

```sh
python3 build/duck.py dex "$STORAGE_APK" --android-env "$ANDROID_ENV" --bind --plan \
  --call 'org.duckdroid.art.StorageProbe$Reader.name()Ljava/lang/String;'

python3 build/duck.py dex "$STORAGE_APK" --android-env "$ANDROID_ENV" --bind --auto \
  --call 'org.duckdroid.art.StorageProbe$Reader.name()Ljava/lang/String;'
```

- 选定方法签名后，ART 区分静态和实例调用。省略 `--args` 表示自动解析所有目标参数。混合传参时写全数组，例如 `--args '[{"auto":true},7]'` 自动解析第一个参数，第二个使用整数 7。显式 `null` 保留为空。`--on` 或 `--constructor` 指定接收者时，保留手动选择。`--let`、`--ctor-args` 及嵌套表达式仍按原规则传参。
- `--bind` 可以直接提供 `Context`，也可用它的公开方法获取 `ApplicationInfo`、`PackageManager`、`AssetManager`、`Resources`、`ContentResolver` 和 `ClassLoader`。按精确声明类型匹配。文件路径、字符串、基本类型、数组等由调用者给定值或写出生成值的表达式。
- 对输入文件中的公开类，候选包括公开的非合成构造器、同类声明且返回类型相同的公开静态工厂 `create`、`getInstance`、`newInstance` 和同类型 `public static final INSTANCE` 字段。工厂排除 native、合成和桥接方法。每个自动参数只接受唯一候选，按其签名递归解析依赖。重复构造会产生不同对象，要求复用时请用 `--let` 和 `ref`。
- `plan` 列出每个自动参数的位置、类型和来源。找不到来源、同时存在多个候选、循环依赖、深度超过 16 层或总数超过 128 个自动参数时，命令在求值前报错。选择有歧义时可按 `candidates` 显式指定构造器或工厂。自动来源运行时返回空引用也会报错。
- `--plan` 成功时 `plan_only` 为 `true` 且没有 `result`。它仍启动 ART，`--bind` 仍执行模拟安装和包绑定，可能运行 `AppComponentFactory`。它不执行 `--let`、选中的构造器、工厂或目标方法，也不读取 `INSTANCE` 的值。预览只验证自动来源的声明，无法证明手动表达式有效或业务初始化已完成。实际调用会运行相关类的初始化代码，业务状态和外部服务仍需有明确来源。

### 调用 getter 前初始化字段

当目标方法直接返回自身的私有实例字段时，`--init-field` 可根据 DEX 中的读写指令寻找写入方法。此选项包含 `--auto`。单独使用 `--auto` 仍只解析接收者和参数。建议先加 `--plan` 检查写入路径，再决定是否执行。

```sh
python3 build/duck.py dex "$STORAGE_APK" --android-env "$ANDROID_ENV" --bind \
  --init-field --plan --call 'org.duckdroid.art.StorageProbe$PackageState.getName()Ljava/lang/String;'

python3 build/duck.py dex "$STORAGE_APK" --android-env "$ANDROID_ENV" --bind \
  --init-field --call 'org.duckdroid.art.StorageProbe$PackageState.getName()Ljava/lang/String;'
```

示例类新建时 `name` 为空。工具在已暂存的 APK 中查到唯一写入点 `init(Context)`，自动提供包 Context。ART 在同一实例上执行 `init` 和 `getName`，预期返回 `org.duckdroid.storage`。不带 `--init-field` 的对照调用使用 `--auto`，预期返回 `null`。

- `field_flow` 记录 DEX 序号、字段名、字段编号、类型和同一类中直接写入此字段的指令。`writes` 中的 `pc` 以方法开头为零点，单位为 16 位 DEX 代码单元。`source` 为 `arg[0]` 表示直接保存首个参数，方法描述符表示先对参数调用无参方法，再保存其结果。
- 目标必须是公开类自己声明的公开无参实例 getter，直接返回 `this` 的私有字段。接收者必须通过该类的公开非合成构造器创建，有多个构造器时可用 `--constructor` 指定。此模式不接受 `--on`、工厂或单例作为目标接收者。
- 只执行符合上述两种指令形式的公开单参数 `void` 实例方法。用 `--init-args '[37]'` 提供写入方法所需的值，也可以用 `ref`、`new` 或 `call` 表达式。省略时使用自动解析规则。缺少所需的数值或字符串会报错。
- 零个或多个直接写入点、构造器写入、对其他对象的写入、条件分支和委托属性都会阻止自动执行。分析范围仅限同类的直接字段访问。反射、JNI、跨类调用和外部业务状态可能另有影响。唯一写入点不足以证明应用本来会执行该方法。
- `writer_completed` 为 `true` 表示写入方法正常返回。写入抛异常时不再调用 getter。写入参数和 getter 返回值都有普通 ART 对象句柄时，`same_object_as_writer_arg` 报告二者是否为同一对象。字符串按值返回时没有该标记。

### 准备独立执行所用的辅助 JAR

使用与源码匹配的 `ArtWorker` 和 `HostAppProcess`。升级后请重新构建辅助 JAR，`--auto` 会检查当前版本的生命周期对象解析协议。优先使用 `--helper-jar`，其次使用构建目录的 `host-app/system/framework/duck-host.jar`，最后检查部署目录中的同名文件。部署环境需带有配套的 [libduckframeworkjni.so](code/tools/art/README.md)。重新构建时，使用 JDK 21，将 `ANDROID_JAR` 指向 API 35 的 `android.jar`，将 `BUILD_TOOLS` 指向 SDK Build Tools 目录。

```sh
(
  set -eu
  stage=$(mktemp -d)
  trap 'rm -rf -- "$stage"' EXIT
  out=build/host-app/system/framework
  mkdir -p "$stage/classes" "$stage/dex" "$out"
  javac --release 8 -encoding UTF-8 -classpath "$ANDROID_JAR" -d "$stage/classes" \
    code/tools/art/ArtWorker.java code/tools/art/host_app/HostAppProcess.java
  java -cp "$BUILD_TOOLS/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 \
    --lib "$ANDROID_JAR" --output "$stage/dex" "$stage"/classes/org/duckdroid/art/*.class
  jar --create --file "$stage/host.jar" --no-compress -C "$stage/dex" classes.dex
  "$BUILD_TOOLS/zipalign" -f 4 "$stage/host.jar" "$out/duck-host.jar"
)
```

## 从 APK 启动

构建目录中的 `duck.py` 使用 Python 3.10 以上版本的标准库。每次启动显式选择一个后端。工具向标准输出写一行 JSON。退出码 0 表示完成所选检查，1 表示运行或检查失败，2 表示参数错误。应用可能在到达某个界面、收到事件或获取数据后才调用特定的原生方法。应单独核对该方法产生的结果。

### 让 Android 启动桌面入口

```sh
python3 build/duck.py apk "$APK" --serial "$SERIAL" --adb "$ADB" --aapt "$AAPT"
```

使用 Android SDK 的 adb 和 aapt。仅支持可由 aapt 识别单个桌面入口的基础 APK。命令检查指定设备当前用户的安装情况，缺包时用 `install -R` 禁止覆盖，已有包时核对已安装的 `base.apk` 和输入文件的 SHA-256。不会清数据或自动处理权限。该路径在设备现有网络环境中运行，隔离测试请使用专用的离线模拟器。运行后会保留安装和应用数据。

成功要求 `am start -W` 返回成功，随后在 `dumpsys activity top-resumed` 读到当前用户和目标包的前台 Activity、RESUMED 状态与有效 PID。支持同包跳转。Android 系统须支持相应的命令和输出格式。已运行的任务可能被带回前台，`activity_started` 表示本次启动请求及前台采样通过。它不保证冷启动、后续存活或 JNI 已执行。若 Android 权限框挡住前台，工具报告失败并保留弹窗。

### 在模拟器中分析应用启动与交互

使用 Python 3.10+ 和 SDK 中的 emulator、adb、aapt。以下命令在可执行文件位于 PATH、AVD 已创建的环境运行。也可通过 `--emulator`、`--adb`、`--aapt` 指定完整路径。当前基线为 Android 15（API 35），实测使用 `system-images;android-35;google_apis;x86_64` 修订版 9，构建号 `AE3A.240806.043/12960925`，类型为 userdebug。该镜像使用 `libndk_translation.so` 运行 arm64-v8a 库，支持标准 ART 方法记录。与 ARM64 真机对照时，请同时核对内核、系统补丁、页大小和 ABI。

`emulator start` 和 `apk --observe` 默认要求 API 35，可用 `--require-api LEVEL` 显式指定。启动时若通过 `--avd-home` 或 `ANDROID_AVD_HOME` 指定目录，工具先检查 AVD 描述文件中的 Android 目标版本（若有）。启动完成后和观测安装应用前，工具读取运行系统的 `ro.build.version.sdk`，版本不符即停止该操作。`status` 可查询实际版本。

```sh
AVD=DuckDroid15
python3 build/duck.py emulator start --serial "$SERIAL" --avd "$AVD" --avd-home "$AVD_HOME" --require-api 35
python3 build/duck.py emulator status --serial "$SERIAL" --avd "$AVD"
python3 build/duck.py apk "$APK" --serial "$SERIAL" --observe "$NEW_DIR" --cold --methods
python3 build/duck.py apk "$APK" --serial "$SERIAL" --observe "$OTHER_NEW_DIR" --record-seconds 10
python3 build/duck.py emulator stop --serial "$SERIAL" --avd "$AVD"
```

模拟器管理要求显式指定相符的名称和端口，如 `emulator-5592`。仅启动只读、不保存快照的运行实例，默认显示窗口，`--headless` 隐藏窗口。使用已有 AVD 数据作为初始状态，关机后不保留本次应用修改。status 返回开机状态、ABI、Native Bridge 与镜像版本。`offline` 只表示飞行模式开启且 Wi-Fi 设置为 0，不保证所有网络通道都被隔离。stop 会关闭指定实例。

`--observe DIR` 使用全新目录，保留应用的实际启动流程，沿用基础 APK 和前台校验。它不需要应用提供 ART 调试端，也不启动 Unicorn。默认只检查本次启动范围内的 nativeloader 日志和前台状态。`--cold` 在验证已装包哈希后强制停止这个应用再启动，未保存的状态会丢失。没有该参数时不主动停止应用。

| 可选检查 | 判断依据 |
|---|---|
| `--expect-library libdemo.so` | 本次设备时间窗口、前台 PID 和安装目录内的 nativeloader 成功记录。缺少日志无法推断未加载 |
| `--expect-line 'READY'` | 上述 PID 和窗口中完整的一条 System.out 内容。仅保存指定且确实匹配的行 |
| `--methods` | Android 报告冷启动，`am start -P` 从启动记录到空闲。若应用已存在，请先正常关闭或显式指定 `--cold` |
| `--record-seconds N` | 前台确认后对该用户及进程运行 `am profile`，在 stderr 打印 Recording PID 后进行交互。只录制这段时间的方法，互斥于 `--methods` |
| `--class-prefix org.example` | Java 命名空间，默认使用 APK 包名。ART 记录还保留部分系统库加载方法 |
| `--expect-method org.example.Main.test` | 展示范围内该类和方法名至少有一次正常退出。多个重载合并，签名可在报告中区分 |
| `--expect-count N` | 配合上一项校验正常退出次数，要求 N 为正整数。展示截断或匹配出口缺少入口时拒绝精确计数 |

每次观测写出 `summary.json` 和本地可读的 `report.html`。启用方法记录时另存原始 `startup.trace` 或 `interaction.trace`。轨迹包含目标进程的方法表和线程信息，请按项目数据要求管理。支持非流式 ART v2/v3 和双时钟 ART v3 流式格式（文件头版本 0xF3），原始文件上限 32 MiB。进程不一致、文件不完整、缓冲区溢出、缺少断言证据或系统拒绝操作时失败。独占测试模拟器使用，避免与其他性能分析工具并发。仅删除本次申请的设备端轨迹文件，不清空日志。

方法时间线按线程配对进入与退出，保留最多 2000 次匹配调用，异常展开与未完成单独显示。发生时钟回退时保留线程内顺序，不计算跨回退区间的墙钟耗时。逻辑线程编号与 Linux TID 不同。ART 记录会影响运行开销，可能省略部分方法，不提供参数值、返回值或原生指令轨迹。已有库不一定在交互期间重复加载。界面操作的结果需由界面或明确的测试回执独立验证。

### 对照空闲与操作时的 ART 方法

在已启动的测试模拟器上，选择一个新目录。收到 `Baseline PID` 提示后保持空闲，收到 `Recording PID` 再操作。两轮请求相同的录制秒数，超时须给启动、传输和两轮采集留足时间。每轮核对前台包、用户和 PID，并分别保留 `baseline/` 和 `observed/` 的轨迹与报告。目录顶部的 `report.html` 可搜索方法和筛选“仅观察轮记录”。

```sh
python3 build/duck.py apk "$APK" --serial "$SERIAL" --observe "$PAIR" --record-seconds 9 --compare-idle --timeout 60
python3 build/duck.py compare "$PAIR/baseline" "$PAIR/observed" --out "$NEW_DIR"
```

`compare` 离线重读两份成功观测的原始轨迹，校验 PID、方法摘要和已记录的轨迹 SHA-256。两份观测的包名、APK SHA-256、ABI、系统指纹、Native Bridge、前台起始 Activity、类前缀、录制方式及请求时长须一致。若两份报告均包含 `platform`，其中的系统信息也须完全一致。与缺少该字段的旧报告对照时，只核对已有的公共字段，不会补写系统信息。独立采集允许不同 PID。拒绝重复轨迹、缓冲区溢出和匹配方法缺少入口的退出记录。

两种对照命令都可以加 `--expect-method 'org.example.Counter.add(I)I' --expect-delta 2`。按类名、方法名和 JVM 描述符区分重载，统计完整轨迹中的正常返回次数，净差为观察轮减去基线轮。两轮都未观测到该签名时，即使预期为零也会失败。异常展开、未见退出另列。对照模式不接受单次观测的 `--expect-count`、`--expect-library` 或 `--expect-line`。检查失败返回 1，用法错误返回 2，成功返回 0。

定时任务、测量开销、初始状态和实际录制时长均可能影响计数。可在不点击时重复相同的界面读取，再把两次观察轮交给 `compare`。次数差需要结合应用输出和独立对照解释。

### 逐次核对 Java、JNI 和屏幕值

使用[可调试的 ARM64 JNI 示例](code/tests/fixtures/android_jni_fixture/README.md)。模拟器支持该 ABI 且能记录 ART 冷启动轨迹时，以下命令让同一个 Activity 持有的对象先后接收 4 个增量。

```sh
python3 build/duck.py apk fixture.apk --serial "$SERIAL" --observe "$NEW_DIR" --cold --jni-flow 7 -2 0 37
```

`--jni-flow` 接受 1 到 6 个有符号 32 位十进制整数，按 64 位累加，示例应显示 7、5、5、42。它自动启用 `am start -P FILE --streaming`，独占方法、类前缀、库与回执检查。显式 `--cold` 会停止已核对的示例应用并丢失其未保存的状态。首次运行可省略。APK 须符合该调试示例的包名、入口和回执约定。

在 Android 15 上，非流式记录即使显示 `data-file-overflow=false`，也可能在单线程缓冲区填满时停止监听，导致应用已给出结果但轨迹缺少后半段。可对照 AOSP [TraceWriter 刷新缓冲区](https://android.googlesource.com/platform/art/+/refs/tags/android-15.0.0_r1/runtime/trace.cc#1459)。JNI 样例在两端都请求流式记录，等到文件大小稳定并出现终止标记后才传输。解析器按实际事件计数，校验线程编号、方法声明、末尾方法表、摘要长度与 PID。不支持流式格式或轨迹不完整时检查失败。普通 `--methods` 和 `--record-seconds` 仍按原有格式采集。

在 `report.html` 中点击某一步的 `step`、`apply`、`onNative` 可跳至对应的 ART 事件。通过要求同一线程内三层嵌套且均正常退出、加载指定应用库、JNI 对象相同、各步输入输出与屏幕文字和主机计算一致。参数及读写值来自示例主动上报，ART 提供方法证据。此功能无法直接提取任意应用的 JNI 数据或原生指令。`compare` 可重新校验两份成功记录，比较的是方法返回次数。

### 在 Android 15 模拟器和 ARM64 真机上对照 JNI 示例

将相同的示例 APK 分别用于已启动的 Android 15 x86_64 模拟器和解锁的 Android 15 ARM64 测试机，明确指定两台设备的序列号。两次运行都需要能读取前台状态、ART 启动记录、nativeloader 和 System.out 日志及样例的屏幕文本。以下命令假设 adb、aapt 在 PATH 内，三个输出目录均未创建。

```sh
python3 build/duck.py apk fixture.apk --serial "$AVD_SERIAL" --observe "$SIM_DIR" --jni-flow 7 -2 0 37
python3 build/duck.py apk fixture.apk --serial "$PHONE_SERIAL" --observe "$PHONE_DIR" --device-fixture --jni-flow 7 -2 0 37
python3 build/duck.py compare "$SIM_DIR" "$PHONE_DIR" --jni-parity --out "$RESULT_DIR"
```

`--device-fixture` 只与 `--jni-flow` 一起使用。它检查 API 35、Android 15、ARM64 主 ABI、内核架构、Native Bridge 和 QEMU 属性。这些检查用于发现配置错误，不能认证设备身份。工具核对示例包名、入口和 debuggable 标记，缺包时安装，已有包时要求 SHA-256 一致。运行结束后保留应用，不自动解锁、授权或修改系统设置。示例已在运行时，确认可丢弃其未保存状态后再加 `--cold`。

`--jni-parity` 要求第一份来自支持 ARM64 翻译的模拟器，第二份来自真机样例入口。两侧必须使用相同 APK 和相同输入，并保留独立的启动标识及轨迹哈希。工具离线重读原始 ART 轨迹，逐侧重算每步的预期值，核对调用嵌套、对象、Java 和 JNI 字段、返回值及屏幕文本。报告分列两端的系统信息和每步结果。跨进程不比较对象编号、PID 或耗时。任何一侧缺少证据均无法通过，缺少加载日志本身不能证明库加载失败。普通 `compare` 仍要求同一系统环境。

### 用调试 APK 的 ART 初始化宿主机上的 ARM64 库

```sh
python3 build/duck.py apk ArtPeer.apk --serial "$SERIAL" --adb "$ADB" --aapt "$AAPT" \
  --peer-so build/tests/so-runtime/libjni_art_peer.so --timeout 30
```

Android 正常启动调试 APK。Linux 或 WSL 上的 `duckemu_worker` 在 Unicorn 中加载本地 ARM64 ELF，执行严格 JNI 初始化。应用进程中的 ART 负责解析受支持的 Java 请求，原始 Java 对象留在应用内。该模式使用构建附带的 bionic 和用户态库，不需要 `--android-env`。它不会把 SO 上传到设备，也不会接管 APK 自己的 `System.loadLibrary`。

**接入要求**　只在自己控制的调试构建中加入 [ArtWorker.java](code/tools/art/ArtWorker.java) 和 [AppArtPeer.java](code/tools/art/AppArtPeer.java)，保留包名，使用 API 28 以上。在默认进程的 `Application.onCreate()` 完成所需对象的创建后调用一次 `org.duckdroid.art.AppArtPeer.start(this)`。不要在发布包中包含调试端。调试端允许同 UID 客户端调用应用方法，应仅在受控的调试环境中使用。要求 Android 用户 0、默认进程中的前台 Activity、可用的 `run-as` 和 `toybox nc -U`。以 root 从 Linux 启动时，执行器降为 nobody，工具、依赖库和 SO 路径须允许该用户访问。

**通信与生命周期**　调试端只在应用的 files 目录创建 Unix 套接字，检查客户端 UID，串行处理连接。每条连接使用独立对象表。释放后或连接结束后丢弃旧编号。高 32 位记录持久化的连接代数，低 32 位在本次连接内递增。清除数据或重新安装后代数可能重置，编号不得跨连接保留。调用在后台线程执行，不能假设持有 UI 线程的 Looper 或 ThreadLocal 数据。关闭连接不撤销已执行的应用操作。超时后重试前应检查应用状态。

**结果**　工具检查输入 ELF、APK 调试标志、安装哈希和前台 Activity。在 worker 前后核验 Application、底层 Context、PID 和连接代数。要求 worker 返回成功、存在 JNI_OnLoad、严格 JNI 诊断为零、握手之外还有 ART 请求且传输正常关闭。`peer_verified` 表示这些检查通过。`art_requests` 含握手与元数据查询，无法据此推断某个业务方法的返回值。`worker_ms` 包含启动 worker、JNI 初始化、通信和退出，`total_ms` 还包括文件检查、ADB 和前后核验。两者均不含 Android 模拟器开机时间。此模式只执行库初始化，不支持将任意应用的 Java 调用自动转入 Unicorn，也不会共享进程指针、系统文件或已有账号。

**演示与验证**　[调试 APK 源码](code/tests/fixtures/art_peer/) 在 Activity 显示 Application 持有的计数器。使用 JDK 21 的 `javac --release 8`、Android 35 的 android.jar、D8 `--min-api 28` 编译该目录三个 Java 文件和上述两个调试端文件。用 aapt2 链接该目录中的清单，加入 classes.dex 后用 zipalign 和 apksigner 对齐、签名。APK 不含原生库。开启 `DUCKEMU_BUILD_TESTS` 后构建目标 `jni_art_peer` 得到 [测试库](code/tests/fixtures/so/jni_art_peer.c)。每次成功执行会给同一个计数器加 7，并验证负数异常和异常后的状态。示例前台时可另外执行协议测试，默认不访问任何设备。

```sh
DUCK_ART_PEER_SERIAL="$SERIAL" DUCK_ART_PEER_ADB="$ADB" \
  python3 -B -m unittest discover -s code/tools/adb -p art_peer_device_test.py -v
```

### 在 ARM64 客体启动 Application

```sh
python3 build/duck.py apk "$APK" --android-env "$ENV_DIR" --log-dir "$RUN_DIR"
```

在 Linux 使用已[部署的 Android 15 环境](code/tools/mcp/README.md)。运行需要 util-linux 的网络命名空间支持，以 root 调用时还需要 setpriv 和 nobody。普通用户需要内核允许用户命名空间。临时目录须位于可执行的 Linux 文件系统上。工具校验部署记录，每次创建独立的安装目录，禁用客体外部网络，退出时清理临时数据。该设置不提供恶意代码的安全隔离保证。启动辅助 JAR 按显式 `--helper-jar`、构建目录 `host-app/system/framework/duck-host.jar`、部署环境对应文件的顺序选择。应使用[与 worker 匹配的辅助组件](code/tools/art/README.md)，结果中的 `helper_sha256` 标识本次选择。

APK 决定何时加载库。检查要求 worker 正常退出、Application.onCreate 返回、包名与清单一致、包 ContextImpl 可查询并且 ActivityThread.currentApplication() 与应用对象身份相同。通过后立刻退出。此模式不启动 Activity，不提供窗口和用户交互。可选 `--log-dir` 必须指向尚不存在的目录，保存 worker.log 与 replies.txt，可能包含应用输出。默认超时为 300 秒，`--timeout` 范围 1 至 3600 秒，独立模式从启动 worker 开始计时，设备模式覆盖安装检查和启动。

需要核对独立 ARM64 启动过程的退出原因时，给上面的命令加上 `--diagnose-exit`，保留 `--log-dir`。运行目录会增加 `runtime.tsv`，命令的 JSON 输出包含 `exit_diagnostics`。启动未通过时仍返回非零退出码。

- 先看 `state` 和 `attribution`。时间线缺行、截断或缺少结束事件时为 `incomplete`。只有主映像的终止来源、线程组结束、对应信号请求和 worker 结果吻合，才列出发送线程。无法对应时为 `unconfirmed`。
- `sender_calls` 和 `sender_errors` 统计选定的已完成调用及其中返回错误的次数。`sender_reads` 只统计 `read` 和 `pread64`，列出最近八条结果。正数是传输字节数，零表示未传输字节。`other_main_reads` 单独统计主映像其他线程在线程组终止前完成的读取。`positive_bytes` 按来源汇总实际读到的字节数。文件打开、映射和 Java 对象访问不计入读取。
- `sender_wait4` 统计实际返回结果。`last_sender_child` 跟踪该线程最近创建的直接子进程。子进程的调用统计截止到首次终止请求或结束。`last_exec` 保留此前的最后一次映像切换事件，终止请求之后的切换事件另记为 `exec_after_stop`。按事件序号回查子进程的程序映像切换、定向轮询、终止请求、结束状态和等待返回值。等待其他子进程的调用不会计入此处的定向轮询。缺失结果时计数可能为 `null`。
- `trigger=unknown` 表示没有证据证明哪个值决定了分支。时间顺序和调用次数无法单独证明因果关系。监控会影响时序，文件大小没有上限。字段和限制见[框架事件时间线](code/tools/art/README.md#framework-event-timeline)。

使用 [NaturalApplication](code/tests/fixtures/installed_art/NaturalApplication.java) 验证应用自己加载 ARM64 库并调用 JNI。把 [NaturalManifest.xml](code/tests/fixtures/installed_art/NaturalManifest.xml) 作为 AndroidManifest.xml，将该类与 [OptionalFeature](code/tests/fixtures/dex/OptionalFeature.java) 编译到同一 classes.dex，打包构建产物 `build/tests/so-runtime/libjni_optional_class.so` 至 `lib/arm64-v8a/`，对齐并签名。省略这个库构建的同包名负例应在 onCreate 失败。以下参数检查此示例打印的整行输出，它只证明具体字符串出现过。

```sh
python3 build/duck.py apk NaturalProbe.apk --android-env "$ENV_DIR" \
  --expect-line 'DUCK_NATIVE_READY add1=5 sum1=100 add2=42 sum2=-17'
```

### 查看已有 KTR 文件

```sh
python3 build/duck.py stats "$LEFT" --cli "$CORTEX"
python3 build/duck.py diff "$LEFT" "$RIGHT" --cli "$CORTEX"
```

可选的 Cortex CLI 需支持 API 1。stats 做完整性检查和计数，diff 汇总函数和路径差异，路径不同时仍可正常完成比较。缺少可选计数时保留 null，unknown 不代表零丢失。未自动采集或选择多线程记录中的线程。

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
  --library "$SO" --dex-loader "$DEX_OR_APK" --filesystem-root "$ROM"
```

上例中的 `--filesystem-root "$ROM"` 可选，指向 Android 15 只读根目录。未使用 `--apk-install` 或 ART 时，宿主按只读根顺序选择首个 `system/framework/framework.jar`，不查可写层。引导加载器（ID 0）首次需要解析未定义的 `android/` 或 `com/android/internal/` 类型时才校验并读取其中的类和成员声明。文件缺失时沿用原有查找规则，发现损坏时报错。此功能只覆盖部分引导类路径，不执行 Java 代码。

独立入口可用 `--property-file` 提供 ROM 中 `Build` 的部分只读属性。可重复传入 `--dex-string CLASS FIELD VALUE`，为配套 DEX 中有直接读取方法的静态字符串字段提供只读快照。只有经校验的两条指令直接读取方法能使用它。参数和跟踪日志中只应使用非敏感值。路径字符串指向的文件仍需通过只读根挂载。

同包的 Android 15 绑定日志可通过 `--bind-snapshot LOG` 提供客体 UID、绑定时的线程身份和包名。只有日志包含包 Context 的返回记录和唯一基础包路径时，才可另加 `--dex-context CLASS FIELD`。两项参数仅适用于独立 `--init-so --app PACKAGE --dex-loader DEX`。输入格式、直接读取方法、支持范围及失败条件见[运行时契约](docs/runtime-contract.md#apk-类声明与-jni-注册)。只读引用不连接服务管理器。

需要查询原包元数据时，可在绑定 Context 后提供 `--verified-archive FILE`。先用 [VerifiedArchive.java](code/tools/mcp/VerifiedArchive.java) 和 Android SDK Build Tools 35.0.0 离线验证原始 APK。Worker 按绑定路径读取同一只读归档，核对其与独立 DEX 的摘要。该选项需要构建时找到 OpenSSL 3 Crypto。支持范围和生成命令见[独立包查询](docs/runtime-contract.md#独立包查询)。

Worker 用 `dex_files` 和 `dex_classes` 统计应用侧已校验的 DEX 条目和已引入的类，用 `framework_dex_files` 和 `framework_classes` 单独统计 ROM 框架的对应数量。`boot_api_classes` 只统计从 libcore 公开 API 表引入的类。

初始化诊断 `jni_requests` 提供类名、成员、签名、线程和加载器。`DUCKEMU_JNI_TRACE=1` 可记录注册签名，并用 `returned_null=true` 标明成功返回空引用的 Java 调用和字段读取。见[声明解析范围](docs/runtime-contract.md#apk-类声明与-jni-注册)。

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

默认入口 `entry=library` 要求传入 `library`。`dd_case_run` 加载选中的 SO，并运行其初始化逻辑。首次需要 Java 后端时才启动 ART，使用引导类路径和安装 APK 的 DEX。默认 `library_context=none`。需要包信息时可显式传入 `"library_context":"bind"`，由 ART 建立 ActivityThread 和包 Context。两种方式都不会调用 Application 的挂接逻辑。可按库名或完整的 `lib/arm64-v8a/libexample.so` 选择标准库，或按精确路径 `assets/libexample.so` 只读加载单个 ARM64 ELF。通过 `java_demand` 核对实际请求及结果，失败时查看 `error.detail`。

如果库依赖 APK 类中尚未赋值的静态字段，可用 [`library_inputs`](code/tools/mcp/README.md#给单库提供-java-输入) 指定包 Context、库文件路径或父目录的目标字段。此时 ART 在加载目标库前启动，字段只在本次会话中赋值。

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

测试默认关闭。用下列命令在独立目录构建并执行全部已注册测试。[标量 VM 实战](docs/scalar-vm.md)可用 `ctest --test-dir build-check -L scalar_vm --output-on-failure` 单独验证。开启 `DUCKEMU_ENABLE_TRACE` 后还会执行轨迹验收。

```sh
cmake -S code -B build-check -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDUCKEMU_AOSP15_ROOT="$AOSP15_ROOT" -DDUCKEMU_BUILD_TESTS=ON
cmake --build build-check --parallel 4
ctest --test-dir build-check --output-on-failure
```

`android_userland` 标记使用平台动态库的测试。执行 `ctest --test-dir build-check -R aosp15_headless --output-on-failure` 可单独验证原生接口和服务边界。`ctest --test-dir build-check -R 'jni_world_test|10g_apk_install_userland' --output-on-failure` 检查 DEX 声明、异常输入及 ARM64 方法注册和调用。额外的媒体、显示与 Android 框架依赖需另外提供。必需的 `DT_NEEDED` 依赖缺失会导致加载失败。

`demo` 为测试专用用例。`empty_registry` 在未配置外部扩展时通过真实 MCP 和 Worker 进程核对空注册表、延迟准备和错误响应。ADB 工具单元测试不连接设备。完整应用验收还需按应用准备 ART 和其他输入。

## 范围与限制

系统调用的支持情况、近似行为和缺失项见[运行时契约](docs/runtime-contract.md)。[目录说明](docs/目录说明.md)列出各模块和入口。单次初始化、命令成功退出或进程存活均不能单独证明目标应用持续运行。

## 许可证

Copyright (C) 2026 DuckDroid2 contributors.

DuckDroid2 以 **GPL-2.0-only** 发布，完整文本见 [LICENSE](LICENSE)。

默认构建会静态链接 Unicorn Engine（GPL-2.0-only），因此分发包含 Unicorn 的二进制时，
整体按 GPLv2 处理。第三方依赖清单见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
