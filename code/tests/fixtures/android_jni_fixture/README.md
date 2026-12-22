# Android ARM64 JNI 验收夹具

夹具使用同一个 Android 包承载 Instrumentation 和目标 DEX。运行无需 Activity。ART 从 `NativeProbe` 的类初始化执行 `System.loadLibrary("duckjnifixture")`。Android 动态链接器先运行 SO 构造器。`JNI_OnLoad` 确认构造状态，通过 JNI 1.6 获取 `JNIEnv`，注册 `measure(String)`，然后返回 JNI 1.6。Java 发起一次普通 JNI 调用，native 对输入字符串的 UTF-8 字节计算 FNV-1a 32 位哈希。Instrumentation 比较构造状态、JNI 版本和哈希三个返回值。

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
