# Round 74 — FR60 Delayed Interrupt Module（DICR/DLYI）

> 基线：`a0dad49`（Round 73）；本轮新增 `d300_dim.c/.h`、改 `meson.build`、`nikon_d300.c`（默认关）、新增探针与文档，快速验证全绿，按约定未跑全量 `gate_all.sh`。单智能体串行完成。
> 外部来源：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Fujitsu/Infineon FR60 Hardware Manual Ch.11 §11.1「RealOS-Related Hardware / Delayed Interrupt Module」、MB91460 Series FR60 User Manual Ch.27「Delayed Interrupt」、AN205265「FR, MB91460, Delayed Interrupt」§2.2–2.3；寄存器地址、位定义与级别选择均取自一手手册。

## 1. 依据与架构边界

FR60 的延迟中断模块（Delayed Interrupt Module）是 RealOS 相关的软件触发硬件中断，专用于 RTOS 任务切换；此前仓库把 `0x44` 当作「请求调度寄存器」的假设（KI#42 / [`docs/03-frbox.md`](../../docs/03-frbox.md) §7.7 / [`known-issues-history.md`](../../docs/archive/known-issues-history.md) #42），本轮正式锚定到一手规格：

- **DICR（Delayed Interrupt Control Register）**：FR60 Hardware Manual Ch.11 地址 `0x44`（MB91460 Ch.27 记为 `0x38`，D300 固件实测指向 `0x44`，故锚定 `0x44`）。bit0 `DLYI` 初始 0；读 0=无延迟中断请求、1=已产生请求；写 0=清除请求、1=产生请求；bit[7:1] 未定义，手册要求写 0、写它们不影响操作（本模型读回 0）。
- **向量与优先级**：固定中断请求 `#63`（vec `0x3F`），无中断请求使能位；因为主要用于任务切换，优先级应最低（其它中断先于它受理），`fr_request_irq` 已按「级别号最小 + ILM 允许」仲裁，本模型按选定级别直接投递即可表达「延迟」。
- **不自清**：AN205265 §2.2 与 MB91460 Ch.27 §8 明确 DLYI 不能由硬件自动清除，必须在 ISR 中由软件写 0 释放，否则 ISR 会被再次调用。
- **级别源与 REALOS 兼容位**：默认取 ICR23（`0x457`）；当 `0x0C03` 的 `IOS[0]`=1 时改取 ICR47（`0x46F`，即 vec `0x3F` 自身 ICR）。ICR 写规则沿用 Round 73 口径 `max(raw & 0x1F, 16)`，31=禁用。

**固件实测锚定**：`0x0FECEC ldi:8 #1,r13` / `0x0FECF0 dmovb @0x44` 写 1 请求调度、固件从不读它（只写不读的硬件寄存器）；vec `0x3F` → `0x000FE776` 调度器；客户机自然写 `ICR23(0x457)=0x1F`、`ICR47(0x46F)=0x1E`，随后 `0x44=1` 投递 vec `0x3F`（级 `0x1E`=30，最低可编程级），并在 ISR 中写 `0x44=0` 软件清除——与 IOS[0]=1 时取 ICR47 的一手规格逐条吻合。

**架构边界（如实记）**：与 `D300_A_DISPATCH=1` 同映射 `0x44` 故互斥；未建 MB91460 Ch.27 的 `0x38` 别名（D300 证据指向 `0x44`）；IOS 仅建模 bit0，其余位读回 0；`D300_A_DIM_IOS=1` 是 REALOS 兼容位复位预置的模型旋钮（FR60 手册复位值 IOS[0]=0），未做真机硅级测定；默认不建窗口，默认路径逐字节零改动。

## 2. C 侧实现（`qemu-fr/hw/fr/d300_dim.c/.h`、`nikon_d300.c`、`meson.build`）

新增默认关模型 `D300_A_DIM=1`（仅 A 侧 `-M d300-a`），默认不建四个 1 字节窗口：

- 纯函数 `d300_dim_dlyi_store(raw)` = `raw & 1`、`d300_dim_icr_store(raw)` = `max(raw & 0x1F, 16)`、`d300_dim_level(icr23, icr47, ios0)` = `icr_store(ios0 ? icr47 : icr23)`、`d300_dim_enabled(level)` = `level != 31`。
- 四个 1 字节 MMIO：`0x044` DICR、`0x457` ICR23、`0x46F` ICR47、`0xC03` IOS[0]；DICR 写 1 时经 `fr_request_irq(env, 0x3F, level)` 投递（31 禁用时不投递并计 `rejects`），写 0 经 `fr_cancel_irq` 撤销；IOS/ICR 变化时若 DLYI 仍置位则按新级别同步重算投递，输出 `FR-DIM` 诊断行。
- `D300_A_DIM_IOS=1`：复位时预置 IOS[0]=1（默认 0 遵循手册复位态）。`D300_A_DIM_SELFTEST=1` 经真实 MMIO 读写函数重放 12 条手册/固件样例，输出 `FR-DIM-TEST ... PASS|FAIL` 后复位恢复（设备级自检，非客户机自然驱动口径）。
- `nikon_d300.c` 的 `d300_a_init` 按 `D300_A_DIM` 调 `d300_add_dim(machine, &cpu->env)`，并与 `D300_A_DISPATCH` 互斥；`meson.build` 纳入 `d300_dim.c`；同步 `device-env-vars.md(.en.md)` 三旋钮。

## 3. 验证结果

- 新增 `qemu-fr/tools/probe_r74_dim.py` **23 PASS / 0 FAIL**：静态 12（C 锚点、头文件四寄存器与 vec、默认关接线与互斥、meson/中英 env 文档、纯函数重放 12 条手册/固件样例 0 失配、DICR 掩码/ICR 钳位/IOS 级别源切换三组非恒真与反事实）；动态真实 `d300-a` QEMU 11：
  - `D300_A_DIM=1 D300_A_DIM_SELFTEST=1`：12 条 `FR-DIM-TEST` 逐条与手册/固件期望表一致，含 `0xFE→0x00`、`0x0F→0x10`、`0xFF→0x01` 与软件清除样例证明非恒真；
  - `D300_A_DIM=1 D300_A_DIM_IOS=1`：客户机自然写 ICR23=0x1F、ICR47=0x1E，`0x44=1` 按 ICR47=0x1E 以 level 30 投递 vec `0x3F`，随后 `0x44=0` 软件清除（raise/clear 非恒真），逐条校验时序 level 一致性；
  - `D300_A_DIM=1`（默认 IOS=0）反事实：ICR23=0x1F 时 `0x44=1` 不投递（disabled），证明 IOS[0] 级别源切换确实生效；
  - 默认关组 0 条 `FR-DIM` 行，零回归。
- 机器可读产物：`results/analysis/artifacts/r74_dim/r74_dim.json`。
- 快速验证全绿：`wsl_build.sh -Werror` 全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22；`audit_assertions.py` 245 个探针 0 FAIL / 75 条既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 不增未登记项；`check_upload_rules.py` 两条上传硬性规定 PASS。

## 4. 与 R68–R73 的区别

R68/R70 是 UART BGR 分频与过采样下限、R69 是第三方交叉校验、R71 是 FR80 UART FIFO 相等匹配、R72 是 FR60 Bit Search Module、R73 是 FR60 ICR 中断控制寄存器；本轮首次落到 FR60 Ch.11/Ch.27 的 Delayed Interrupt Module，把固件长期使用的 `0x44` 请求调度替身（KI#42）锚定为一手 DICR/DLYI 规格，并补齐 DLYI 读回/软件清除、IOS[0] 级别源（ICR23/ICR47）与真实 vec `0x3F` 投递联动。

## 5. 仍开放边界

- IOS 寄存器仅建模 bit0，其余位读回 0；`D300_A_DIM_IOS=1` 为 REALOS 兼容复位预置的模型旋钮，真机上 IOS[0] 的置位来源（Boot/RealOS 初始化）尚未定位，未做硅级测定。
- `0x44` 与 `D300_A_DISPATCH` 互斥，两者未同时建模；MB91460 Ch.27 的 `0x38` 别名未建；延迟中断与 `fr_request_irq` 仲裁的「同级/更高优先级挂起时推迟」由既有级别仲裁表达，未建独立的 DIM 延迟队列。
- 复现：`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r74_dim.py`。
