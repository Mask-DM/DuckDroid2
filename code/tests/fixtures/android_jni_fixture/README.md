# Android ARM64 JNI 验收夹具

夹具使用同一个 Android 包承载 Instrumentation 和目标 DEX。原生初始化检查可直接通过 Instrumentation 运行。ART 从 `NativeProbe` 的类初始化执行 `System.loadLibrary("duckjnifixture")`。Android 动态链接器先运行 SO 构造器。`JNI_OnLoad` 确认构造状态，通过 JNI 1.6 获取 `JNIEnv`，注册 `measure(String)`，然后返回 JNI 1.6。Java 发起一次普通 JNI 调用，native 对此 ASCII 输入的 JNI Modified UTF-8 字节计算 FNV-1a 32 位哈希。Instrumentation 比较构造状态、JNI 版本和哈希三个返回值。

## 构建并签名

使用 Windows PowerShell、JDK 21、Android SDK Platform 35、Build Tools 37.0.0 和 Android NDK。将 `DUCKDROID_JNI_KEY_PASS` 设为外部测试密钥库的密码。从夹具目录运行脚本，并提供新的输出目录。更新已安装的这份夹具时沿用它的签名密钥。

```powershell
$fixtureBuild = @{
    SdkRoot = (Read-Host 'Android SDK 根目录')
    NdkRoot = (Read-Host 'Android NDK 根目录')
    JdkRoot = (Read-Host 'JDK 21 根目录')
    Keystore = (Read-Host '外部测试密钥库文件路径')
    KeyAlias = (Read-Host '测试签名密钥别名')
    OutputDirectory = (Read-Host '新的输出目录路径')
}
.\build.ps1 @fixtureBuild
```

脚本使用 AAPT2、javac、D8、NDK Clang、zipalign 和 APKSigner 生成并核对 `fixture.apk`。输出目录也有未剥离符号的 ARM64 SO，可用来检查 `DT_INIT_ARRAY` 和 JNI 符号。密钥库和生成产物存放在仓库外。

## 安装与运行

在 Android ARM64 上通过包管理器安装 `fixture.apk`。在 Android shell 中运行以下命令。省略 `duckdroid_so` 参数时使用同一个固定库名。

```sh
am instrument -w -r -e duckdroid_so libduckjnifixture.so \
  org.duckdroid.fixture.backendjni/.NativeInstrumentation
```

验收需要同一次运行输出这一行回执和最终完成码。下面是预期格式。

```text
INSTRUMENTATION_RESULT: duckdroid_jni={"constructor":1145324372,"jni_on_load_version":65542,"input":"duckdroid-jni","native_result":579824032,"library":"libduckjnifixture.so","package":"org.duckdroid.fixture.backendjni"}
INSTRUMENTATION_CODE: -1
```

若传入其他库名，夹具在尝试装载前返回 `duckdroid_jni_error`，完成码为 `0`。JNI 装载或结果验证失败也使用这个错误字段。

## 逐步检查对象读写

这个 APK 同时有调试入口 `.FlowActivity`。在专用 Android 模拟器上通过框架启动，系统应允许 `am start -P`、`logcat` 和 `uiautomator dump /dev/tty`。不加参数直接打开只会显示启动说明。使用构建输出的 `duck.py`，将 adb 和 aapt 放入 PATH 或指定其路径。

```sh
python3 build/duck.py apk fixture.apk --serial emulator-5592 --cold --observe "$RUN" --jni-flow 7 -2 0 37
```

每次冷启动新建一个 `State`，其 `long value` 初始为 0。接收 1 到 6 个 int32 增量。`--cold` 会停止已核对的应用，无此选项时应用进程必须尚未运行。输出目录必须不存在。成功返回 0，执行或检查失败返回 1，用法错误返回 2。

| 层次 | 观测及核对 |
|---|---|
| Java | `step(int)` 读取字段，传入 Activity 的 `final State`，记录 `apply` 返回值和调用后字段 |
| ARM64 JNI | `IsSameObject` 比较入参与从 Activity 取回的字段引用。读取 `long`、加上有符号增量、写回并读回，通过 `onNative(boolean,long,int,long)` 将结果回调 Java |
| ART | 在同一个逻辑线程内按匹配方法的栈确认 `step → apply → onNative` 的父子关系和正常退出。原始轨迹缺少某一层时检查失败。父索引从 1 开始，对应已筛选并排序的事件，非目标方法没有出现在栈中 |
| 主机与界面 | 按请求独立累计增量，核对 Java 与 JNI 的每个数值。读取目标包的结果 TextView，逐项核对 `#1 = 7` 等文字。只保存筛选后的文本 |

启动参数使用 `dd_token`（32 位小写十六进制字符串）和 `dd_steps`（十进制整数，以逗号分隔）。每步在主线程输出一行 `DuckFlow/1 <token> <index> <identity> <java_before> <java_delta> <same> <native_before> <native_delta> <native_after> <returned> <java_after>`。`index` 从 1 开始，`same` 是 JNI 比较结果 0 或 1。`identity` 是 Java 的 `identityHashCode`，不同进程里可能出现相同的值，不单独用于证明身份。

工具只接收本次启动时间窗口、目标 PID 及主线程、匹配令牌的数字回执。令牌用来关联日志，不能证明 APK 身份。`summary.json` 下的 `jni_flow` 含请求、数字回执、屏幕文本和逐步核对表。`startup.trace` 保存原始方法轨迹。`compare` 离线重读 ART 并根据已保存的回执和界面文本复算，不访问模拟器。屏幕与回执均来自该调试应用，离线复算只验证留存数据的一致性。

### 同值异对象反例

在测试副本中仅将 `apply(state, delta)` 换成 `apply(new State(), delta)`，重新构建并在独立的空白模拟器实例里使用 `--jni-flow 0`。两版都显示 `#1 = 0`。测试副本的 `IsSameObject` 应为假，第一步核验失败，仍可打开报告检查该行和三层方法。已安装 APK 的 SHA-256 不相符时启动器会拒绝运行。
