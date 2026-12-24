# 从 ARM64 指令轨迹到可运行的 C

`9 < 4` 为假。把这个比较结果放到同一个槽里，先做一次条件选择，再做一次条件分支，两次判断会一致吗？

这个例子能得到 `0`、`1`、`2` 三种计数。关键在于比较只写低 32 位，选择读取 64 位，分支读取低 32 位。下面可以单独运行 C，再把同一份 C 编成 ARM64 SO，交给 DuckDroid2 执行。所有输入都是固定的算术测试数据。

## 先用 C17 复跑

在源码仓库根目录的 Linux 终端执行。只需 C17 编译器和数学库，无需 Android 运行环境。`OUT` 指向新建的临时工作目录，可按需保留。

```sh
SRC="$PWD"
DEMO="$SRC/code/tests/scalar_vm"
OUT=$(mktemp -d /tmp/duck-scalar.XXXXXXXX)
cc -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror \
  "$DEMO/scalar_vm.c" "$DEMO/example_run.c" "$DEMO/scalar_checks.c" \
  -lm -o "$OUT/scalar_vm_checks"
"$OUT/scalar_vm_checks"
```

最后一行为 `host assertions passed=248`。这是断言执行次数，其中包含错误输入和边界条件。失败会给出断言和所在行，即使在 Release 构建中也会执行检查。

[scalar_vm.c](../code/tests/scalar_vm/scalar_vm.c) 是还原的解释器子集。[examples.h](../code/tests/scalar_vm/examples.h) 把自编的指令序列和化简后的普通 C 放在一起，适合从 `decisions` 和 `plain_decisions` 开始读。参考函数只对各自注明的输入范围成立。

| 带符号比较 | 条件槽初值 | 比较写入后 | 选择结果 | 分支是否加一 | 返回值 | VM 字偏移 |
|---|---|---|---|---|---|---|
| `9 < 4` | `0` | `0` | 0 | 否 | 0 | `0 6 13 24` |
| `9 < 4` | `0xffffffff` | `0` | 0 | 否 | 0 | `0 6 13 24` |
| `9 < 4` | `0x100000000` | `0x100000000` | 1 | 否 | 1 | `0 6 13 24` |
| `4 < 9` | `0x100000000` | `0x100000001` | 1 | 是 | 2 | `0 6 13 18 24` |

前两行检验低位被覆盖，第一行和第三行只差第 32 位。若把条件统一写成一个 C 布尔变量，第三行就无法解释。对这段固定程序，可直接写成下面的函数。

```c
static inline unsigned plain_decisions(int64_t a, int64_t b, uint64_t seed) {
    if (a < b) return 2;
    return (seed >> 32) != 0;
}
```

## 在 DuckDroid2 里跑两个 ARM64 SO

沿用上面的变量。按 [Linux 构建依赖](../README.md#构建)准备工具链和 AOSP 15 源码，设置 `AOSP15_ROOT`。跟踪还需要 Capstone 5 以上和 pkg-config。只验证算术时可以将 `DUCKEMU_ENABLE_TRACE` 设为 `OFF`，此时注册两个测试，跳过下文的轨迹命令。示例从源码构建，Standalone 套件携带分析技能、运行工具和平台库，示例二进制在源码构建目录生成。

```sh
BUILD="$OUT/build"
cmake -S "$SRC/code" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDUCKEMU_AOSP15_ROOT="$AOSP15_ROOT" -DDUCKEMU_BUILD_TESTS=ON \
  -DDUCKEMU_ENABLE_TRACE=ON
cmake --build "$BUILD" --parallel 4 --target scalar_vm_checks scalar_vm_compare
ctest --test-dir "$BUILD" -L scalar_vm --output-on-failure
```

开启跟踪后应有 `scalar_vm_host`、`scalar_vm_arm64` 和 `scalar_vm_trace` 三项。[compare.cpp](../code/tests/scalar_vm/compare.cpp) 通过 `RuntimeInstance` 加载以下两个库，查找导出符号，写入输入，调用函数并读回结果。无需启动 APK 或连接设备。

- `libscalar_model.so` 由同一份解释器和 [example_run.c](../code/tests/scalar_vm/example_run.c) 交叉编译。`run_example` 接收固定程序编号和一份不含宿主指针的记录。检查宿主和客体返回状态、结果类型、值、槽、缓冲区、步数和每一步的字偏移。两端共享实现，这一层主要检验跨架构执行和数据传递。
- `libscalar_arithmetic.so` 来自独立编写的 [arithmetic.S](../code/tests/scalar_vm/arithmetic.S)。它直接计算结果。普通 C 和固定已知答案用于检查语义。数组比较覆盖完整 32 字节，包括输入两侧的未用字节。

| 程序 | 输入组数 | 可以区分的行为 |
|---|---:|---|
| `sum_to` | 25 | `n=0..24`。VM 通过两个 PHI 节点从不同前驱取值并递增，汇编从 `n` 倒序累加。结果为 `n(n+1)/2`，VM 共 `6+7n` 步 |
| `decisions` | 24 | 6 对有符号整数与 4 个初始槽值组合。含相等、负数和 64 位上下界 |
| `suffix16` | 264 | 8 种数组模式。对齐起点有 17 种长度，偏移 1 字节时有 16 种长度。检查符号扩展、累加、窄写回和空数组 |

313 组指同一批输入。每组有多种执行方式，统计一次。公开仓库可复跑这些中性用例。表中 24 组组合条件和 264 组数组输入也用于本地原库对照。原始二进制、地址、调用环境和轨迹保留在独立案例。这里的两份 SO 均由仓库内源码生成。

## 找到第一处数据差异

`--trace-dir` 需要一个尚不存在的绝对路径，其父目录必须已存在。重复执行时另选新目录。测试程序无参数时只执行对照。下面两组输入只相差最后一个元素的低字节。

```sh
TRACE="$OUT/arrays"
DUCK="$BUILD/duck.py"
"$BUILD/tests/scalar_vm/scalar_vm_compare" --trace-dir "$TRACE"
A="$TRACE/mixed"
B="$TRACE/changed"
python3 -B "$DUCK" trace summary "$A"
python3 -B "$DUCK" trace diff "$A" "$B"
python3 -B "$DUCK" trace diff "$A" "$B" --register W3 --show-values
python3 -B "$DUCK" trace diff "$A" "$B" --register W2 --show-values
```

| 目录 | 初始有符号 16 位数组 | 写回后按有符号 16 位读取 | 返回的 32 位和 |
|---|---|---|---:|
| `mixed` | `[3, 0, 1, -1, 32767, -32768]` | `[2, -1, -1, -2, -1, -32768]` | 2 |
| `changed` | `[3, 0, 1, -1, 32767, -32767]` | `[3, 0, 0, -1, 0, -32767]` | 3 |

汇编从末尾向前处理元素。两份轨迹各有 34 条指令、9 个不同偏移、8 条分支类记录。按偏移比较，`equal` 为 `true`。选择寄存器后，`first_difference.index` 从零开始计算。

| 寄存器 | 首次写入不同值的序号 | 指令 | 左侧 | 右侧 |
|---|---:|---|---|---|
| `W3` | 3 | `ldrsh` 读半字并符号扩展 | `0xffff8000` | `0xffff8001` |
| `W2` | 4 | `add` 累加 | `0xffff8000` | `0xffff8001` |

`strh` 只写低 16 位。16 个 `-32768` 的总和为 `-524288`，第一个元素写回后为零。只读数组首元素会丢失返回值的高位。对照检查也覆盖所有中间的符号扩展和累加值，见 [trace_checks.py](../code/tests/scalar_vm/trace_checks.py)。

### 观察解释器

```sh
M="$TRACE/model-mixed"
N="$TRACE/model-changed"
head "$M/steps.tsv"
python3 -B "$DUCK" trace summary "$M"
python3 -B "$DUCK" trace diff "$M" "$N"
python3 -B "$DUCK" trace diff "$M" "$N" --writes
```

`model-mixed/steps.tsv` 的 `arm_word` 和 `host_word` 来自两端 C 解释器各自记录的字偏移。每轮为 `0 5 11 18 22 28 32`，对应检查剩余个数、递减、计算地址、读、加、写和回跳。六轮之后是 `0 35`，合计 44 步。`code.log` 记录模块内执行的 ARM64 指令。解释器生成的指令数、模块内偏移和寄存器分配会随编译器变化。用 `--writes` 找到实际寄存器后，再指定 `--register` 和 `--show-values` 核对这一对记录。两个模块的偏移不能互相对齐。

示例对每次指定调用启用模块内跟踪，不设置指令条数上限。`scalar_vm_buffer` 的 `budget` 是 C 解释器的执行步数预算，保护调用者提供的位置数组。两者互相独立。对于 16 个元素，预算 113 时所有写回已完成，停在返回指令的字偏移 35，结果缓冲区仍保留原值。预算 114 时才返回结果。

## C 模型的范围

[scalar_vm.h](../code/tests/scalar_vm/scalar_vm.h) 说明输入、结果和内存所有权。程序以 32 位字为单位，标签表保存字偏移。每个槽占 24 字节。`value` 保存位模式，`flag` 单独存放。返回标签 `10..13` 对应四种整数宽度，`20` 和 `30` 对应 binary32 和 binary64。单精度返回只改结果低 32 位。

| 操作码 | 已建模的范围 |
|---|---|
| `2 3 28` | 标量二元运算、部分转换和整数比较。部分运算只更新低 32 位，无符号除余读取全槽。`3` 的子操作 `0` 以目标宽度低六位生成掩码，宽度 64 时得到零 |
| `10 11 12 16 29` | 返回、分支、switch、PHI 和条件选择。PHI 根据前驱选择来源，重复匹配保留第一项。switch 和分支对前驱状态的影响不同 |
| `19 20 43 44` | 单一小端缓冲区内的局部分配、读取、标量索引寻址和写回。按有效长度检查读写。分配位置由模型决定，只比较最终字节，不模拟系统分配器和中间写入 |

`VM_OK` 同时允许程序执行到末尾，此时 `tag=0`。需要返回值的测试必须同时检查标签。`VM_BOUNDS` 指输入或内存范围错误，`VM_BAD_PHI` 指前驱选择失败，`VM_LIMIT` 指步数用尽。失败保留之前的写入。未知操作、外部调用 `34` 和超出支持范围的转换返回 `VM_UNSUPPORTED`。浮点算术、数值转换和浮点返回路径拒绝非有限值。浮点路径假设 IEEE 754 和最近偶数舍入，窄化前绝对值超过 `FLT_MAX` 会直接拒绝。可运行范围限于这 12 类指令中实现的形式。没有通用二进制转 C 功能。

## AI 接手清单

通用验证方法见 [DuckDroid2 分析技能](../.agents/skills/duckdroid2-analysis/SKILL.md)。以下步骤适用于本页的自编算术程序。

1. **确认目录与证据。** 复跑本页使用仓库外的 `OUT`。处理实际任务时定位用户指定的案例，读本例约定，核对输入摘要、构建版本、模块和执行边界。按[独立 SO 工作指南](cases.md)管理环境和输出。
2. **写出能推翻猜测的输入。** 先写普通 C 的已知答案，再构造只改一个量的反例。例如只改条件槽高位，或者只改数组最后一个字节。列出期望返回值、哪些字节会改变、哪些必须保持不变。
3. **把路径和数据分别核对。** 先检查运行结束状态及完整性，再比较 VM 位置、模块偏移和寄存器写入。若偏移相同但结果不同，定位首次不同的读、计算或写回。区别零值、未记录的写入和没有返回。
4. **只补已证实的依赖。** 对照实际缺少的动态库、符号或数据来源。错误路径能被程序自行处理时，先观察返回和后续调用。没有依据的返回值或环境数据不能作为通过条件。
5. **保留最小回归。** 通用语义放在 C 模型，固定程序和已知答案放在示例。先跑 `scalar_vm_host`，再跑 ARM64 与轨迹测试。报告首处差异、已覆盖输入和未支持行为。实际案例的输入、轨迹和报告留在本地。
