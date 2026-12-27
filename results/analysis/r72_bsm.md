# Round 72 — FR60 Bit Search Module（BSM）四寄存器模型

> 基线：`d3ba3e7`（Round 71）；本轮改 `d300_disp.c`/`d300_disp.h`/`nikon_d300.c`（默认关）、新增探针与文档，快速验证全绿，按约定未跑全量 `gate_all.sh`。单智能体串行完成。
> 外部来源：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Infineon/Fujitsu FR60 MB91460/MB91470/480 Series Hardware Manual「Bit Search Module」（Ch.8 REALOS-RELATED HARDWARE / Ch.28 Bit Search），并核对 MB91460A/MB91460K 数据手册内存映射与 MB91460 Series FR60 User Manual Ch.28 §5.1–5.3 执行样例；四寄存器地址与编码均取自一手手册。

## 1. 依据与架构边界

本轮把此前 `d300_disp.c` 中「从 frbox 证据链搬来的 0x3F4 写位图 / 0x3FC 读前导零」替身，正式锚定为 FR60 Bit Search Module 的一手规格，并补齐其另外两个检测通道与 BSD1 保存/恢复语义。四寄存器布局（与 MB91460A / MB91460K 数据手册 `0003F0_H..0003FC_H` 内存映射一致）：

| 地址 | 寄存器 | 访问 | 语义 |
|---|---|---|---|
| `0x3F0` | BSD0 | W | 0 检测：从 MSB(bit31) 找首个 0 的位置，全 1 → 32 |
| `0x3F4` | BSD1 | R/W | 写 = 1 检测（从 MSB 找首个 1 的位置，全 0 → 32）；读 = BSD1 内部状态保存/恢复（中断上下文保存恢复用） |
| `0x3F8` | BSDC | W | 变化点检测：从 MSB 找首个相邻位变化位置，无变化 → 32，不返回 0 |
| `0x3FC` | BSRR | R | 检测结果寄存器（只读，写无效；读最近一次检测结果，从 MSB 起 0..31，未检出 32） |

**关键锚定**：BSD1 的 1 检测 = `clz32(data)`，与既有 `d300_prio_of()` 及固件实测 `0x50800000→1`、`0x80000000→0`、`0x00000001→31`、`0→32` 逐条一致，也与手册 1 检测样例 `0x20000000→2`、`0x01234567→7`、`0x0003FFFF→14`、`0x00000001→31`、`0x00000000→32` 逐条一致；0 检测 `clz32(~data)` 与手册样例 `0xFFFFF000→20`、`0xF849E0AA→5`、`0x8002AAAA→1`、`0xFFFFFFFF→32` 一致。这说明既有「优先级编码器替身」实质上就是 BSM 的 BSD1→BSRR 通道，本轮为其补上了一手规格依据与完整检测模式。

**架构边界（如实记）**：手册要求 32 位字访问，D300 固件按字节/半字访问 `0x3F0..0x3FF`；本模型沿用 R71 的字节视图口径，按写入窗口组装 32 位检测字，未做真机硅级测定。BSDC 变化点检测的逐条手册样例因资料中表格混排未逐字确证，采用保守文字口径 `(data ^ (data>>1)) & 0x7FFFFFFF` 取最高变化位（屏蔽 bit31 以免全 1/全 0 误报，且保证不返回 0），仅对「无变化→32」与确定性非恒真做断言，未把未经确证的样例写成硬证据。BSM 的四寄存器共享单一检测结果锁存（与手册「读最近一次写入的检测结果、不区分检测类型」一致）。

## 2. C 侧实现（`qemu-fr/hw/fr/d300_disp.c`、`d300_disp.h`、`nikon_d300.c`）

新增默认关模型 `D300_A_BSM=1`（默认 0），与 `D300_A_DISPATCH=1` 互斥（两者都映射 `0x3F4..0x3FF`，不能同时建）：

- 纯函数 `d300_bsm_detect_zero(data)` = `clz32(~data)`、`d300_bsm_detect_one(data)` = `clz32(data)`、`d300_bsm_detect_change(data)` = `clz32((data ^ (data>>1)) & 0x7FFFFFFF)`（diff=0 返回 32）。
- `D300Bsm` 状态含 `result`、`saved`（BSD1 读回保存/恢复）、`bsd0/bsd1/bsdc_latch` 与计数；`d300_bsm_read` 分区处理 BSD1(4..7) 读回 `saved`、BSRR(12..15) 读回 `result`、BSD0/BSDC 读回未定义 0；`d300_bsm_write` 按大端字节视图组装 32 位字，写 BSD0/BSD1/BSDC 触发对应检测并更新 `result`，写 BSRR 无效；输出 `FR-BSM: BSD<0|1|C> data=0x.. → BSRR=<n>` 诊断行。
- `d300_bsm_reset` 置 `result=32`（复位未检出）并清保存/锁存/计数；`d300_add_bsm` 在 `get_system_memory()` 的 `0x3F0` 建 16 字节 IO 窗口并注册复位回调。
- `nikon_d300.c` 的 `d300_a_init`：`D300_A_BSM=1` 时调 `d300_add_bsm(machine)`，否则 `D300_A_DISPATCH=1` 时调原 `d300_add_disp`；默认均不建，逐字节零改动，既有 71 维 gate 行为不动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 两旋钮 `D300_A_BSM`、`D300_A_BSM_SELFTEST`。

## 3. 验证结果

- 新增 `qemu-fr/tools/probe_r72_bsm.py` **16 PASS / 0 FAIL**：静态 9（14 处 C 锚点、互斥接线、中英 env 文档、外部汇总引用、纯函数重放 13 条手册样例 0 失配、BSD0/BSD1/BSDC 三组非恒真对照、BSD1 与 `clz32` 口径一致）+ 动态 7（真实 `d300-a` QEMU 开 `D300_A_BSM=1 D300_A_BSM_SELFTEST=1`，经真实 MMIO 读写函数重放 13 条样例，逐条解析 `FR-BSM-TEST` 与手册期望表一致、BSD0/BSD1 输出多值非恒定、默认关组 0 条 `FR-BSM` 行零回归）。
- `D300_A_BSM_SELFTEST=1` 为设备级/模型级自检（经真实 MMIO 读写函数调用、跑完复位恢复状态），非客户机自然驱动；因固件启动期不访问 `0x3F0..0x3FF`，这是确定性可复现的模型级验证口径（见 [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §7「测试夹具、替身与观测口径」）。
- 机器可读产物：`results/analysis/artifacts/r72_bsm/r72_bsm.json`。
- 快速验证全绿：`wsl_build.sh -Werror` 全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r68_uart_bgr_timing.py` 10/10、`probe_r70_bgr_oversample.py` 8/8、`probe_r71_uart_fbyte_trig.py` 13/13；`audit_assertions.py` 243 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` `device_vars=189`（+2 新旋钮已入文档）/ `undocumented_device=31` 不增；`check_upload_rules.py` 两条上传硬性规定 PASS。

## 4. 与 R68–R71 的区别

R68 是 BGR 分频、R70 是异步过采样下限（动 UART BGR/波特率路径），R69 是第三方独立 FR 实现交叉校验，R71 是 FR80 UART 接收 FIFO 相等匹配；本轮首次落到 FR60 REALOS-related hardware 的 Bit Search Module，把 `d300_disp.c` 长期以「替身」存在的 `0x3F4`→`0x3FC` 判据升级为有一手规格支撑的完整四寄存器模型，并补齐 0 检测与变化点检测。

## 5. 仍开放边界

- 手册 32 位字访问到 D300 字节/半字访问的字节视图映射依固件口径推定，未做真机硅级测定（同 R68/R70/R71 的一手手册参照模型层）。
- BSDC 变化点检测逐条手册样例未逐字确证，采用保守文字口径，仅断言无变化与确定性边界；BSD1 读回保存/恢复语义按手册实现但未做客户机中断上下文切换的动态闭环。
- 固件自然调度路径是否真正读写 `0x3F0..0x3FF` 仍未在真实启动序列中捕获到（启动期无访问），因此 BSM 与 RealOS 调度器的自然耦合仍属 P1/P2 开放缺口。
- 复现：`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r72_bsm.py`。
