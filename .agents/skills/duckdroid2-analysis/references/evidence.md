# 证据核对与复现实验

## 判断独立 SO 的结束状态

先看对应运行实例的 `case.json`、`result.json` 和 `stderr.log`。`case status` 的顶层 `ok` 说明状态查询是否成功，最近执行看 `result.ok`。未运行或未生成结果时不要补写成功或失败。

| 观测 | 能确认的范围 | 下一项能改变结论的检查 |
|---|---|---|
| 目标库被加载 | 该映像进入加载流程 | 查看构造、`jni_on_load`、`jni_registered`、`strict_jni`、`jni_diagnostics`、`finish` 和 `worker_exit` |
| 缺类、方法或字段 | 此次查询没有得到声明 | 核实对应版本的真实输入、调用方是否清理异常、是否继续到目标结果。只补已证实需要且有来源的数据 |
| 线程未观察到返回 | 记录中该帧未闭合 | 检查截断、退出、清理时序、阻塞到可运行及对应调用完成。宿主执行锁等待与客体阻塞分开统计 |
| 某个库名未出现 | 对应记录类型未见该名字 | 判断当前记录能否标识内存映像或实际执行者，不按名称缺失断定代码未执行 |

一条诊断可以重复出现。不要把次数换算为失败调用数。禁止用假对象、固定成功返回或关闭严格模式证明环境完整。确有不同平台或配置可比时，只改变待验证的一项，保留实际未满足的条件。

## 比较两份指令记录

`LEFT`、`RIGHT` 指向两个已选定实例的 `insn/` 目录。核对目标库和依赖摘要、输入差异、采集起点与区间、运行结束状态、`lines`、`has_records`、`limit_reached`。`limit=0` 表示条数不限，仍可能超时或中止。文件损坏或不完整时标明受影响范围。只有裸轨迹时，`summary` 无法证明进程成功或记录未截断，结论限定于已读部分。

```sh
python3 -B "$DUCK" trace summary "$LEFT"
python3 -B "$DUCK" trace summary "$RIGHT"
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT"
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --writes
```

- `trace diff` 退出码 0 表示成功比较。读取 `equal` 与从零起算的 `first_difference.index`。`code.log`、`rw.log` 和 `bl.log` 的指令序号是十六进制，JSON 的 `index` 是十进制数。例如原始序号 `a` 对应索引 10。默认逐条比较模块内偏移。`--writes` 增查已记录的寄存器写入，不能覆盖内存和外部效果。对具体寄存器使用 `--register`，需要核对数值时配合 `--show-values`。`null` 表示未记录写入，`0x0` 表示写入零。
- 先检查 `threads.tsv`。切换点给出指令序号和线程，调度不同可能破坏全局逐行对齐。拿相同线程角色、相同调用层次的事件比较。不能直接拼接监视器序号和指令序号。压缩记录文件名带 `.gz`。
- 若已独立核实入口、分发、退出标记，按线程维护帧栈。进入子帧时暂停父帧计数，返回后恢复。用自身分发数排序看重复工作，用子帧数和外调窗口排序看调用组织。相同有序位置和操作编号只说明控制序列相同。缺标记时保留未知，避免把推断出的帧数当实测。
- `bl.log` 中跨范围调用事件按指令序号关联当前线程与最内层帧。附带的内存行不计调用。每个已验证的外调窗口分别统计零条、一条、多条以及无法归属的事件。调用指令、完成标记、写回、可见副作用分别取证。框架的 `trace summary` 和 `trace diff` 本身不重建 VM 帧。

## 检验 C 语义

明确比较输入域、位宽、符号、地址单位、返回类型和允许修改的状态。把未知操作、截断、越界、未观察到返回与合法的空结果分开。按步骤比较，先报告第一处偏差。共享同一份 C 的宿主与 ARM64 构建能检查跨架构一致性。语义正确性另需独立实现、已知答案或目标程序的实际观测。

例如合流操作按前驱选择来源。若 1,000 次中有 999 次选择第二项，固定选第二项的错误规则也有 99.9% 命中率。构造选择其他项的输入，用前驱预测位置，再用实际写入的来源验证。对保持原值的情况还要核对写入次数。没有出现的分支单列为未覆盖。

## 可复现实验　偏移相同能否证明结果相同

仅需公开示例。`BUILD` 指向在仓库外配置、开启测试和指令跟踪的构建目录。示例需要源码构建产物，独立套件用户可直接使用已有的两份轨迹。构建配置见源码仓库 `docs/scalar-vm.md`。

```sh
cmake --build "$BUILD" --target scalar_vm_compare scalar_vm_checks
ctest --test-dir "$BUILD" -L scalar_vm --output-on-failure
OUT=$(mktemp -d /tmp/duck-evidence.XXXXXXXX)
"$BUILD/tests/scalar_vm/scalar_vm_compare" --trace-dir "$OUT/arrays"
DUCK="$BUILD/duck.py"
LEFT="$OUT/arrays/mixed"
RIGHT="$OUT/arrays/changed"
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT"
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --register W3 --show-values
python3 -B "$DUCK" trace diff "$LEFT" "$RIGHT" --register W2 --show-values
```

两组自编输入只改变末元素的一个字节。若只比较偏移就能证明值相同，后两次比较也应相同。实际预期为两侧各 34 条，偏移相同，`W3` 在索引 3 首次不同，`W2` 在索引 4 首次不同。前者是读入值的差异，后者才是累加结果差异。两侧执行一次写入也不代表各自的内容已经变化，应比较写入前后的字节。具体寄存器和序号只适用于这份汇编示例。
