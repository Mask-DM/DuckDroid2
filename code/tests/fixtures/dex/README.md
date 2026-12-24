# 多 DEX 类声明测试数据

`multidex.zip` 用于验证跨 DEX 的继承、接口、方法、字段和 JNI 注册声明。两个 DEX 均为 039 版。每个类都有公开的 `<init>()V`，native 方法只有声明。

| ZIP 条目 | 存储方式 | 类定义 | 父类 |
|---|---|---|---|
| `classes.dex` | Stored | `org/duckdroid/fixture/DexBase` | `java/lang/Object` |
| `classes2.dex` | Deflate | `org/duckdroid/fixture/DexChild` | `org/duckdroid/fixture/DexBase` |
| `classes2.dex` | Deflate | `org/duckdroid/OptionalFeature` | `java/lang/Object` |

- `classes.dex` 还定义同包非公开接口 `Marker` 和 `SubMarker extends Marker`。`DexBase` 实现 `SubMarker`，`DexChild` 继承该接口关系。
- `DexBase` 声明实例字段 `count:I`、私有静态字段 `seed:J`、实例方法 `plus(I)I`、静态 native 方法 `hash([BI)J` 和实例 native 方法 `label(I)Ljava/lang/String;`。
- `DexChild` 声明实例字段 `title:Ljava/lang/String;` 和私有实例 native 方法 `scale(II)I`。`classes2.dex` 引用了 `DexBase`，只有 `classes.dex` 定义该类。`plus` 是普通 Java 方法，不能作为 native 声明注册。
- `DexChild` 的三个私有字段用于验证实例字段的数据流。
  - `getSequence()J` 和 `setSequence(J)V` 直接读写 `sequence:J`，覆盖宽寄存器参数和返回值。
  - `getLength()I` 读取 `length:I`，`updateLength(Ljava/lang/String;)V` 将 `text.length()` 的返回值写入该字段。
  - `getForeign()I` 读取当前实例的 `foreign:I`，`writeOther(Lorg/duckdroid/fixture/DexChild;I)V` 写入参数对象的字段，不能据此推定当前实例已赋值。
- `OptionalFeature` 声明静态 native 方法 `add(II)I` 和 `sum(II)I`，与 [JNI 注册测试](../so/jni_optional_class.c) 的方法表一致。
- `OptionalFeature.message` 是普通静态字符串，`getMessage()` 直接读取该字段。用于核对独立 DEX 的实际写入与显式只读输入。`CONSTANT` 和 `published` 分别覆盖 `final` 和 `volatile` 字段的拒写路径。

## 复现

使用 JDK 21.0.6、Android SDK Build Tools 36.0.0（D8 8.10.9-dev）、Python 3.12 和 zlib 1.3。设置 `JAVA_HOME` 和 `ANDROID_HOME` 指向 JDK 和 SDK 的根目录。在本目录执行以下命令，目标为 Android 15 API 35。WSL 中可使用已挂载的 Windows JDK 和 SDK，环境变量填入挂载后的 Linux 路径。

```sh
python3 - <<'PY'
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

jdk = Path(os.environ["JAVA_HOME"]) / "bin"
d8 = Path(os.environ["ANDROID_HOME"]) / "build-tools/36.0.0/lib/d8.jar"
wsl = os.name == "posix" and (jdk / "javac.exe").exists()

def argument(path):
    if wsl:
        return subprocess.check_output(["wslpath", "-w", path.resolve()], text=True).strip()
    return str(path.resolve())

def run(tool, *args):
    binary = jdk / (tool + ".exe" if wsl else tool)
    subprocess.run([binary, *args], check=True, stdin=subprocess.DEVNULL)

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    classes = root / "classes"
    classes.mkdir()
    run("javac", "--release", "17", "-g:none", "-encoding", "UTF-8", "-d", argument(classes),
        *(argument(Path(f + ".java")) for f in ["DexBase", "DexChild", "OptionalFeature"]))
    entries = [
        ("classes.dex", zipfile.ZIP_STORED, ["fixture/DexBase", "fixture/Marker", "fixture/SubMarker"]),
        ("classes2.dex", zipfile.ZIP_DEFLATED, ["fixture/DexChild", "OptionalFeature"]),
    ]
    archive = root / "multidex.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for name, method, inputs in entries:
            out = root / ("out-" + Path(name).stem)
            out.mkdir()
            extra = ["--classpath", argument(classes)] if name == "classes2.dex" else []
            run("java", "-cp", argument(d8), "com.android.tools.r8.D8", "--release",
                "--min-api", "35", "--output", argument(out), *extra,
                *(argument(classes / "org/duckdroid" / (cls + ".class")) for cls in inputs))
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, (out / "classes.dex").read_bytes(), compress_type=method, compresslevel=9)
    data = archive.read_bytes()
    print(hashlib.sha256(data).hexdigest())
    fixture = Path("multidex.zip")
    if fixture.exists() and fixture.read_bytes() != data:
        raise SystemExit("Rebuilt ZIP differs from the checked-in fixture")
    if not fixture.exists():
        fixture.write_bytes(data)
PY
```

预期 SHA-256 为 `b6aedc7863a3e89d0f74953e35e49ac7c22e9fb06407900a3d2edea69125e749`。常规 C++ 回归直接读取随附 ZIP，无需 JDK 或 Android SDK。
