# DuckDroid2 的 Unicorn ARM64 引擎

本目录由 DuckDroid2 主仓库直接跟踪。维护引擎时直接修改这里的 C 源码、头文件和回归用例。来源、作者与许可见[第三方声明](../../../THIRD_PARTY_NOTICES.md)。

## 模块边界

- [公开接口](include/unicorn/unicorn.h) 与 [uc.c](uc.c) 定义批量映射、内存权限及区间操作。单地址查询 `uc_mem_region_at` 返回含末字节的区间和权限。未映射时 `mapped=false`，区间字段清零。权限值零的映射仍有 `mapped=true`。查询不访问客体内容，也不分配完整区域数组。调用方持有宿主后备内存。批量操作失败时可能已提交一部分映射，调用方需按接口契约检查实际状态。
- [内存布局](qemu/softmmu/memory.c) 和 [地址分派](qemu/exec.c) 维护单个引擎的内存视图。多个引擎与地址空间（world）间的同步由 [DuckDroid2 后端](../../src/runtime/backend/unicorn/unicorn_backend.cpp) 负责。
- 客体仅构建 AArch64。公共入口 `uc.c` 引用其他架构的声明头文件，执行代码只包含 ARM 目标。TCG 的宿主代码生成器随编译主机选择。

## RAM 读权限

[地址转换缓存](qemu/accel/tcg/cputlb.c)只允许设置 `UC_PROT_READ` 的 RAM 页通过快速路径读取。不能读取的页每次访问都要检查权限。[uc_mem_protect](uc.c) 撤销读权限时刷新缓存，包括写权限保持不变的情形。[mapping_transaction_test](../../tests/unit/runtime/mapping_transaction_test.cpp) 的 `repeatedReadPermissions` 检查连续加载、权限撤销与恢复，`filePageGuards` 检查文件末尾之外整页的权限、地址别名和映射回滚。

## ARM64 执行和故障语义

取指用当前地址翻译选定的 RAM 偏移登记翻译块。撤销执行权限、释放可执行 RAM 或恢复内存快照时，按实际后备区间使相关翻译块失效。复用 RAM 偏移的映射重新取指。

`uc_mem_write` 和客体普通存储会使写入区间内的翻译块失效，包括与可执行映射部分重叠的可写视图。若通过宿主指针直接修改字节，调用方须调用 `uc_ctl_remove_cache`，范围使用客体虚拟地址且不含结束地址。小范围逐页解析并跳过无法取指的页。大范围使全部缓存块失效。客体缓存维护指令的时序和多引擎同步不由这项规则定义。

保存在 CPU 快照中的 `FPSR` 或 `FPCR` 沿用对应 CPU 模型的半精度浮点能力。宿主通过 `uc_mem_write` 改写内存快照中的只读页时，写入时临时调整新复制页的宿主写权限。

普通读写回调与缺页、权限故障回调返回后，重新查询当前页的翻译、后备和权限。同一次子访问仅通知同一类回调一次。回调返回成功时仍需实际补齐映射并授予相应权限。取指期间才建立的临时翻译块缺少物理页登记，不能进入跳转缓存或建立直接跳转链。

在初始化前调用 `uc_ctl_set_arm64_android_atomics(uc, 1)` 启用 DuckDroid2 的用户态原子访存行为。独立使用 Unicorn 时默认关闭。仅接受 0 或 1。该设置与普通存储的提交块大小独立。

- 对已实现的 ARM64 独占、原子读改写和有序读写指令，在检查独占状态和页权限之前按整条指令的宽度检查 16 字节边界。跨界时返回 `UC_ERR_READ_UNALIGNED` 或 `UC_ERR_WRITE_UNALIGNED`，读改写计为写。此时 PC 仍指向原指令，没有数据访问回调，也没有写回。
- `uc_ctl_get_arm64_alignment_fault(uc, &address, &bytes)` 返回访问起点（`uint64_t`）和总字节数（`uint32_t`）。只在本次对齐故障退出后、下次启动前读取。没有记录或输出指针为空时返回 `UC_ERR_ARG`。
- `uc_ctl_get_arm64_alignment_fault_ex(uc, &address, &bytes, &rmw)` 追加 `int` 输出。`CAS`、`CASP`、`SWP` 和其他 LSE 原子读改写（含 `STADD` 等别名）跨界时 `rmw` 为 1。有序读写与独占读写为 0。两个接口共用同一条记录，输出指针均须有效。读改写仍返回 `UC_ERR_WRITE_UNALIGNED`。生成信号帧时应使用扩展接口区分读改写与纯写入。
- `SVC #0` 在进入回调前清空本地独占状态。将执行拆成多次 `uc_emu_start` 本身会保留该状态。见 `test_arm64_atomic_boundary` 和 `test_arm64_svc_exclusive`。
- 在已初始化且已停止的 ARM64 引擎上调用 `uc_ctl(uc, UC_CTL_ARM64_CLEAR_EXCLUSIVE)` 可清除本地独占状态，不改变 PC、通用寄存器或内存。调用方在切换客体执行上下文时使用。未初始化或正在执行的引擎返回 `UC_ERR_ARG`。

在 ARM64 引擎初始化前调用 `uc_ctl_set_arm64_sp_alignment(uc, 1)` 可开启 SP 基址对齐检查。此选项只接受 0 或 1。独立使用 Unicorn 时默认关闭，DuckDroid2 创建引擎时开启。使用 SP 作访存基址时检查原 SP 的低四位，检查发生在地址偏移、页权限检查和访问之前。失败时返回 `UC_ERR_SP_UNALIGNED`，PC 保留在当前指令，SP 可通过 `UC_ARM64_REG_SP` 读取。此时没有数据访问或基址写回，`uc_ctl_get_arm64_alignment_fault` 仅适用于上面的数据对齐故障。见 `test_arm64_sp_alignment`。

普通 RAM 的跨页标量存储在逐字节提交前检查后页。W、X、S、D 的成对存储及单个 Q 存储在提交前检查后半段。单个 Q（`str q`、`st1 {v0.16b}`）自身跨入不可写页时，整个 Q 都不写入。

在 `uc_open` 后、初始化引擎前调用 `uc_ctl_set_arm64_store_commit_block(uc, 32)` 可选择 32 字节提交块。默认值为 16，其他值返回 `UC_ERR_ARG`。块大小按已测设备的普通 RAM 行为建模。

| 指令 | 16 字节块 | 32 字节块 |
| --- | --- | --- |
| `STP Q`、`STNP Q` | 两个 Q 分别提交。若第一个 Q 完全可写，第二个 Q 遇到故障，保留前 16 字节 | 写第一个 Q 之前预检第二个 Q，故障时两个 Q 都不提交 |
| AdvSIMD 多结构 `ST1`–`ST4` | 从指令起始地址每 16 字节检查一次 | 从指令起始地址每 32 字节检查一次 |

单元素形式只访问每个向量寄存器中指定的一个元素（lane）。在已测的普通 RAM 上，单元素 `ST2` 将两个元素一起提交，`ST3` 将前两个元素一起提交，第三个元素单独提交。`ST4` 将四个元素一起提交，唯有四个 64 位元素在块大小为 16 时分两组提交。单元素 `ST1` 和 `ST3` 的最后一个元素沿用标量跨页检查。见 `test_arm64_lane_store_fault` 和 `test_arm64_lane_load_retry`。

多结构存储的最后一块可以短于块大小。只保留完全可写的前缀块。预检仅在块跨页且首页可解析为带 `UC_PROT_WRITE` 的 RAM 时进行，包括经 `write_marker` 委托给 `ram_store` 的共享文件页。首页未映射、不可写或属于 MMIO 时，按原访问顺序处理。

- `STP Q` 的第二个 Q 整体在后页时，预检按 8 字节报告，值为该 Q 的第一个访存半部。第二个 Q 自身跨页时，报告首个禁止字节的值和 1 字节宽度。
- 多结构和单元素成组存储的跨页块预检按 1 字节、值 0 报告。块起点恰在页边界时，常规路径按首个元素报告。这里的宽度和值属于后端回调参数。
- 向量成对加载及多结构加载（`LD1`–`LD4`、`LD1R`–`LD4R` 与单 lane 形式）读完全部元素才更新目的寄存器。发生同步故障时不更新基址。

块大小 16 和 32 分别对应已测 Cortex-A510（`0xd46`）和 Cortex-A710（`0xd47`）的跨页故障结果。适用范围不含设备内存、原子读改写指令和未验证的处理器。见 [ARM64 回归](tests/unit/test_arm64.c) 中的 `test_arm64_store_commit`、`test_arm64_store_commit_pair`、`test_arm64_neon_struct_commit` 和 `test_arm64_neon_struct_wrap`。

`uc_set_ram_write_marker` 在地址转换时解析当前物理页的可选写入标记。标记与 RAM 后备的生命周期相同，调用方在解除映射前必须保留标记。只在 CPU 的 RAM 存储实际提交后置位。宿主直接调用 `uc_mem_write` 不会置位。DuckDroid2 的 `RuntimeMemory::write` 独立处理运行时的内存复制。跨页故障、允许回调恢复映射、未安装回调时的错误状态见 [ARM64 测试](tests/unit/test_arm64.c)。

ARM64 的 LSE（Large System Extensions）指令 `LDSMAX`、`LDSMIN` 及其仅存储别名 `STSMAX`、`STSMIN` 按访问位宽进行有符号比较。写回目的寄存器的旧值按原位宽零扩展。写保护故障发生时，PC 留在故障指令，旧值不提前写入目的寄存器。解除保护后可重试。见 `test_arm64_lse_minmax` 和 `test_arm64_lse_fault_retry`。这些测试覆盖串行执行的结果，不验证多核并发与内存顺序。

## 本地独占监视器

在引擎初始化前调用 `uc_ctl_set_arm64_exclusive_monitor(uc, profile)` 选择串行执行的行为。未知值和初始化后的设置均返回 `UC_ERR_ARG`。独占写因预留失效而失败时不发送写通知，也不置位私有页标记。

| 配置 | 判断独占写是否可提交 |
| --- | --- |
| `UC_ARM64_EXCLUSIVE_DEFAULT` | 独立使用 Unicorn 时的默认值。要求原地址和当前值均与独占读一致，无法识别中间发生的同值写 |
| `UC_ARM64_EXCLUSIVE_A510` | DuckDroid2 默认值。按 64 字节对齐块预留，普通客体写入与其有交集时清空，含同值写与跨入该块的非对齐写 |
| `UC_ARM64_EXCLUSIVE_A710` | 按同样的 64 字节范围预留，普通客体写入保留预留 |

两种处理器配置使用独占写自身的地址。若仅顶字节不同，还需检查两块确实指向相同 RAM 后备。独占写正常返回后清空预留。写保护故障解决后可重新执行原指令。宿主 `uc_mem_write` 写入预留范围或移除相应映射会清空预留，内部拆分时撤销整个映射也适用。所有 `SVC` 在进入回调前清空预留。仅停止并继续执行会保留预留。见 `test_arm64_exclusive_monitor`。

以上处理器配置适用于单引擎串行普通 RAM 访问。嵌入方直接写宿主指针、另一个引擎的写入、设备内存、并行执行和跨核顺序均不在这一保证内。

## 回调、计数和停止地址

- `uc_hook_add` 的地址范围包含首尾，起点大于终点表示匹配全部地址。代码、块、系统指令和操作码观察的增删按虚拟地址合并，下一次执行或请求缓存时生效。多个改动跨度较大时，首尾之间未直接修改的块也可能重译。新增观察不保证覆盖已进入的翻译块剩余指令。
- 代码与块通知按当前订阅列表分发。回调注销后，同一块的后续通知不再调用它。组合掩码共享一个句柄。具体的系统指令和操作码回调仍由对应译码器选择。请求缓存时不要求先进入执行循环。
- 翻译块按是否启用指令预算、是否存在读写观察分开复用。指令计数先于用户代码回调。跨页跳转也受预算约束。不同组合可能保留各自的译码。每个引擎的虚拟页索引有 256 个指针槽，缓存块复用临时块原有的指针字段。
- `until` 或多停止点集合改变时，清理包含相关地址的翻译块，覆盖入口处立即停止及块尾合成的停止指令。多停止点模式忽略 `until`。
- 原生 `uc_emu_start` 的各层分别维护计数和定时器。内层结束时可立即查询 `UC_QUERY_TIMEOUT`，外层返回后查询外层结果。外层超时也会中断子调用。超时参数以微秒传入，无法换算为 64 位纳秒时返回 `UC_ERR_ARG`。寄存器仍由调用方用上下文接口保存和恢复。框架的地址回调不支持递归调用客体函数。
- [回归用例](tests/unit/test_arm64.c) 覆盖热块上增删回调、同块注销、组合访存观察、计数切换、嵌套计数及超时、停止点变化和宿主别名写入。框架的独占写检查见 [runtime_memory_test](../../tests/unit/runtime/memory_test.cpp)。

## 设备内存映射

[物理区段表](qemu/exec.c)使用页表项可编码的区段序号。[I/O 地址转换缓存](qemu/accel/tcg/cputlb.c)将 `section_index` 和客体地址偏移分开保存。4 KiB 客体页下的区段序号 4095、4096 都应正确分派到设备，局部解除映射后仍可访问保留页。回归入口为 [runtime_memory_test](../../tests/unit/runtime/memory_test.cpp) 的 `runRendererMmio`。

64 位构建的 `CPUIOTLBEntry` 为 16 字节。非整页映射的子页表每项占 4 字节。物理页表指针有 26 位，保留值 `PHYS_MAP_NODE_NIL` 不可分配给区段。达到这个上限时，分派表构建器会报告错误并终止进程。该上限未做实测。

## 构建与验收

在 DuckDroid2 根目录运行以下命令。项目的 [CMake 入口](../../cmake/Unicorn.cmake) 选择引擎源码、配置 AArch64 和校验接口。引擎目录不作为独立发行包构建。

```bash
cmake -S code -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j1 --target unicorn_arm64_test unicorn_spike runtime_memory_test mapping_transaction_test 08_address_hook
ctest --test-dir build -R '^(unicorn_arm64_test|m0_probes|runtime_memory_test|mapping_transaction_test|08_address_hook)$' --output-on-failure
```

修改接口时同步检查 [C++ 调用约定](../../cmake/unicorn_api.cpp) 和 [ARM64 回归](tests/unit/test_arm64.c)。运行时改动还需执行[项目验收](../../../README.md#测试)。在没有 Git 元数据的源码目录中也应能编译，缺少必要文件时配置必须失败。
