# 第三方依赖与许可

DuckDroid2 本体以 GPL-2.0-only 发布，完整文本见 [LICENSE](LICENSE)。
下面是随仓库或构建一起使用的第三方组件。

## Unicorn Engine

DuckDroid2 在 [code/third_party/unicorn](code/third_party/unicorn/README.md) 直接维护 ARM64 执行引擎，静态链接到 `duckemu_runtime`。源码基于 [Unicorn Engine 7c5db94191de](https://github.com/unicorn-engine/unicorn/tree/7c5db94191defc1e04a4f66f4eb1220903cba837)，由项目继续维护内存管理、映射接口、构建逻辑与 ARM64 回归。

- [Unicorn 许可](code/third_party/unicorn/COPYING)、[作者](code/third_party/unicorn/AUTHORS.TXT)和[贡献者](code/third_party/unicorn/CREDITS.TXT)
- [QEMU 许可说明](code/third_party/unicorn/qemu/LICENSE)、[COPYING](code/third_party/unicorn/qemu/COPYING) 和 [COPYING.LIB](code/third_party/unicorn/qemu/COPYING.LIB)
- [COPYING.LGPL2](code/third_party/unicorn/COPYING.LGPL2) 和 [COPYING_GLIB](code/third_party/unicorn/COPYING_GLIB)

## Android Open Source Project

构建从 `DUCKEMU_AOSP15_ROOT` 指向的本地 AOSP 15 源树读取以下组件。仓库只保存接入代码与构建规则。

- `bionic` 的 libc、libm、libdl、libstdc++、linker 和工具提供用户态代码、ELF 解析和符号定义。各模块的 `NOTICE` 和文件头保留上游许可。
- `system/core`、`system/libbase`、`system/logging`、`build/make` 和 `libnativehelper` 提供属性序列化、日志、构建工具及 JNI 声明。许可见各模块的 `NOTICE` 和文件头。
- `external/arm-optimized-routines`、`external/llvm-libc`、`external/compiler-rt`、`external/scudo`、`external/gwp_asan`、`external/libcxx`、`external/libcxxabi` 和 LLVM `libunwind` 提供数学、内存、编译器运行时、分配器和 C++ 支持。[参考构建](docs/aosp15-revisions.txt)使用 NDK r27 的两份 Clang 18 sanitizer 声明头。对应的 `LICENSE`、`LICENSE.TXT`、`NOTICE` 或源码文件头列出适用条款。
- `frameworks/base`、`frameworks/native` 提供窗口、位图、OpenGL ES 分发代码及头文件。构建目录中的窗口编译单元来自 `native_window_jni.cpp` 和 `ANativeWindow.cpp`。许可见各目录的 `NOTICE`、`opengl/include/MODULE_LICENSE_MIT` 及文件头。
- `external/zlib` 提供 ARM64 压缩库及宿主 APK 读取所用的 `contrib/minizip`。许可见 `external/zlib/LICENSE` 和 `contrib/minizip/unzip.h`。构建禁用解密。
- `art/libdexfile`、`art/libartbase`、`system/libbase` 和 `system/logging` 用于宿主 DEX 校验及声明解析，`libcore/api/current.txt` 提供公开类签名。许可见 `art/NOTICE`、`libcore/LICENSE`、`libcore/NOTICE` 和各源码文件头。构建目录中的内存加载代码从 ART 源码提取，宏头文件省略未用的格式化头文件。
- 属性区和 APS2 解析器在构建目录内生成适配副本，保留原始文件头。如另有配套离线源码包，其中的 `aosp15/REVISION` 和 `aosp15/SHA256SUMS` 记录具体版本与文件摘要。

## 宿主构建依赖

系统提供的 zlib、Protobuf 开发库及 protoc 用于宿主压缩、消息和协议处理。启用 `DUCKEMU_ENABLE_TRACE` 时额外需要 Capstone 5 或以上版本和 pkg-config。这些组件不随本仓库分发。具体构建条件见 [code/CMakeLists.txt](code/CMakeLists.txt)。

## nlohmann/json

- 许可：MIT
- 用途：M7 的 UDS 消息编解码；通过系统包引入，不随仓库分发
- 说明：MIT 与 GPLv2 兼容

其他系统库（pthread、libstdc++ 等）按其各自许可使用，不随仓库分发。
