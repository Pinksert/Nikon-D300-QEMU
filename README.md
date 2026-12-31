# Nikon D300 固件模拟器 · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-当前文档-red?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-README-blue?style=for-the-badge" alt="English"></a>
</p>

> **唯一运行时为 QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）**，模拟 Nikon D300 A/B 两段大端固件（`-M d300-a` / `-M d300-b`）。早期纯 Python 实现 `emu/frbox` 仅保留为**只读 Oracle**，用于生成黄金快照与校验基准。

| 维度 | 现状（2026-12-31） |
| --- | --- |
| 指令与语义 | 168/168 编码覆盖；A/B 黄金快照 **35/35 逐位一致**；检查点 **13/13**；逐条 PC 序列零差异 |
| 固件升级链路 | 无 ROM 替身整链跑通（`0x17AC50` → 记录区落盘 → 主升级 → 改写镜像），故障/掉电/负路径/时序 profile 均有回归 |
| 屏显与操作 | 180 个真实固件上下文 640×480 8bpp 屏幕；Web 控制台 + live-cmd 菜单映射（71 状态 / 768 绑定）；[屏幕画廊](results/analysis/ui_gallery.html) |
| 双机 IPC 与协议 | A↔B 确认为 **1 字节全双工 SPI 移位寄存器**；`cmd 0x02` 双固件自然通过（零合成字节），`d300_ab_bridge.py --spi-duplex` 持续供时钟并动态闭环 B 侧 TX 与 A 侧门控 |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71/71 通过，0 SKIP，0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`）；`audit_assertions.py` 审计 **427 个探针文件 0 FAIL** |
| P1（A↔B 真实 IPC 与 A 侧启动链） | **仍 OPEN**。已闭合多个中间门与勘误旧口径，当前开放缺口收敛为 6 组外部触发源（详见下节与 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §一.1） |
| P2 外设与默认关模型 | FR60/FR80 手册锚定的 UART 位时序/FIFO/溢出、DIM↔ICR、Reload Timer（`D300_B_TICK48`）、FRT_BE、SER560 等模型均**默认关**，不影响黄金路径；清单见 [`device-env-vars.md`](qemu-fr/docs/device-env-vars.md) |
| 构建基线、CI 与提速 | QEMU 锁定 `v8.2.9`（`327f76f`），[`.github/workflows/qemu-fr-build.yml`](.github/workflows/qemu-fr-build.yml) 以 `-Werror` 构建；`gate_all.sh` 支持并行/缓存/分层过滤，12 核实测 `GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s 71/71 全绿**（串行 ~1642 s） |

## 目录

1. [项目定位与硬约定](#项目定位与硬约定)
2. [当前状态](#当前状态)
3. [快速开始](#快速开始)
4. [机器模型与目录结构](#机器模型与目录结构)
5. [移植阶段与实测状态](#移植阶段与实测状态)
6. [自然启动与常用调试属性](#自然启动与常用调试属性)
7. [关键逆向结论](#关键逆向结论)
8. [文档索引](#文档索引)
9. [合规与延伸阅读](#合规与延伸阅读)

## 项目定位与硬约定

| 项 | 内容 |
| --- | --- |
| 目标架构 | Fujitsu FR30/FR60，**大端序**，16 / 32 / 48 位变长指令 |
| 运行时 | QEMU 8.2.x + `--target-list=fr-softmmu`（产物 `qemu-system-fr`） |
| 机器模型 | `d300-a`（IO 协处理器，512KB+2）、`d300-b`（主控，7MB 固件；`D300_FLASH=1` 时整颗 8MB flash 可写模型） |
| 解码与语义 | `tools/gen_decodetree.py` 将 GNU binutils `fr30.cpu` 自动转为 16/32/48 三棵 decodetree；逐条对齐 Oracle `fr_emu` |
| 工程边界 | **`qemu-fr/` 是产品，`emu/` 是量具，`tests/golden/` 是刻度**（不改 QEMU 核心代码，通过脚本幂等注入） |

三条硬性约定（2026-12-06 起生效）：

1. **QEMU 是唯一运行时**：必须由 `qemu-system-fr` 跑到同一 PC 且 **35 个字段逐位一致**才算通过。
2. **黄金数据由 Oracle 产出**：`emu/frbox` 只生成 `qemu-fr/tests/golden/*.json`，不参与对外功能。
3. **不侵入 QEMU 核心**：全部改动集中在 `qemu-fr/target/fr/`、`qemu-fr/hw/fr/`、`qemu-fr/configs/`。

> **证据边界（避免把“一致”当“正确”）**：Oracle 与 QEMU 部分口径曾对齐修到同一手册解释（如 5 处指令语义及 `PrioEncoder`/`dev_serial` 部分复位值，见 [`device-acceptance.md`](qemu-fr/docs/device-acceptance.md) §5.5）。这些点的 `35/35` 只证明“两侧一致”（共模契约），独立规格证据须来自手册定向测试（`oracle_sem_test.py`）与带反向对照的器件 gate。`D300_TIMER_TICK`、`D300_TICK_INJECT`、`evtat-set` 等属仿真测试桩；新探针须过恒真审计 `audit_assertions.py`（观测列 INFO、硬断言需独立判据），`gate_all.sh` 按 `SPEC/PARITY/BASELINE/STUB` 分层计数。

## 当前状态

### P1 开放缺口（6 组，均指向上游真实外部源，P1 未宣称自然打通）

1. **Task 1 G6 `wai_flg(1,0x4000,2)` 与 `/install` 链上游**：全镜像 3 处 `flag1 0x4000` 写者纯底座全 0（R219 勘误 R170 `0xAF6B6` 非自然写者）；G6→`0x8C712` 是唯一通过 `stacd` 门的 `/install` 启动通道（R217）。
2. **A UART0 `0x60..0x67` 的 `"SS"` 握手装配**：默认关 `D300_A_UART0_IRQ=1`→`vec 0x1B` 接线已补（R229），外部 `"SS"` 可触发 ISR `0x080BD4`，但槽 `[0x3F048]` 被开机回调 `0x88A96` 占据，与 `[0x3FE6A]` bit3/bit5 形成**三节点自锁**（R231/R232），`0x899A0` 装 `0x89B60` 未到达。
3. **`[0x560].bit3` 与 A-vec `0x25` 的自然来源/对端器件**（R189）；**A-vec `0x11` 外设请求线**（`ICR01` 已自然使能，R201/R202）。
4. **writer1 / Task 9 / Task 2 协议链外部门**：writer1 `flag1/flag10` 外门与 `wai_flg(10,0x4400,2)` 非主阻塞（R198/R205/R207），主阻在外部分派输入；Task 9 `sel==3` 唯一武装站点 `0x8A62E`（`0x8A5CC`/`0xE3CE4` "ES" 描述符）纯底座 0 命中（R215/R218）；4 处 `sta_tsk(2,0)` 全 0，其分派索引 `[0x41A5E]` 取自 UART3 RX 首字节 `[0x41952]` 但自然帧不含 k=7/8/9 索引（R223/R230）。
5. **KI#191 真机递增频率**：B `0x48/0x4E` 已锁定为 FR 16-bit Reload Timer ch.0，真机输入时钟未证，`D300_B_TICK48_PERIOD_US` 默认 5000 us 仅为模型参数（R196）。
6. **`[0xB1].bit6` 外部锁存位与一次性 vec `0x3E` FRT IRQ 时序**：bit6 全镜像 0 置位点，且自然 bit4 置位晚于唯一 ISR ≈2.46e9 步（R209/R211）。

### 近期要点与里程碑

- **P2 FR60 BSM 变化点与 BSD1 保存/恢复一致性确证（R248）**：依 AN205373 §2.2–§3.1 与 MB91460 手册 Ch.28 §5.3，将 `d300_bsm_detect_change` 按手册字面从 MSB 逐位对扫描首个 0→1/1→0 变化位（位置 1..31，无变化=32），新增默认关 `D300_A_BSM_CONFORM=1`（须配 `D300_A_BSM=1`）11 项设备级一致性自检：8 条 BSDC 向量、AN205373 §3.1 三模式样例、ISR 打断后 BSD1 保存/恢复、非平凡恢复及 BSRR/BSD1 大端字节视图；探针 **22 PASS**，默认关/仅开 BSM 均 0 条 CONFORM 行且既有 R72 13 条自检不变；见 [`r248_bsm_change_restore_conform.md`](results/analysis/r248_bsm_change_restore_conform.md)。
- **P2 UART1 CSIO/FBYTE 帧预算与 SCK 脉冲模型（R245）**：在 R102 单帧位串模型之上新增默认关 `D300_A_UART_SYNC_SCK=1`（仅 A-CPU UART1），按 `FCR1:FSEL` 选 TX FIFO 与对应 `FCR0:FE1/FE2`/`FBYTE1/FBYTE2` 计算帧预算（FIFO 禁能 1 帧、使能取 FBYTE 0..255 帧），结合 5/6/7/8/9 位宽输出 `pulses=frames*bits`/`edges=pulses*2`，从属/非 mode2/非法宽度为 0；另提供显式 `SCR:MS`+`SMR:SCKE` 主从配对纯函数校验。C 自检 16/16 PASS，真实 d300-a 自然 TDR 写 38 条 `SYNC-SCK` 逐字段重放 0 失配、默认关 0 行且 legacy TX 保留，探针 **14 PASS**；见 [`r245_uart1_sync_sck_fbyte.md`](results/analysis/r245_uart1_sync_sck_fbyte.md)。
- **P2 UART1 FRIIE 连续接收空闲时间线模型（R242）**：在 R82 瞬时谓词上新增默认关 `D300_A_UART_FRIIE_TIMELINE=1`（仅 A-CPU UART1），跨 RX/RDR/FCR/SCR 事件维护粘滞 RDRF、7/8 时钟空闲边界与 `RIE && RDRF` 中断线；空 FIFO 读清位并重启计数、非空读保持、FCR 禁能/清除归零。C 纯函数自检 18/18 PASS，真实 d300-a 注入 48 字节 49 条时间线事件不变量 0 失配，默认关 0 条时间线行且 legacy RX 保留，探针 **14 PASS**，不改数据路径/IRQ；见 [`r242_uart1_friie_event_timeline.md`](results/analysis/r242_uart1_friie_event_timeline.md)。
- **P1 Task 1 `0x81622` 卡点写者归属闭合（R235）**：全镜像 7 处 `set_flg(4,0x2000)` 写者全部属 Task 6 私有代码（4 处主循环 + 3 处私有 callee，无回调槽 4B 指针），`flag4 0x2000` 在 `mode=2` OR 语义下不能满足 Task 6 `0xA7FC6 wai_flg(4,0x780,2)`；标准底座 40 s 证 Task 6 入口 `0xA6A30`=1、等待 `0xA7FC6`=1、7 写者全 0，Task 1 `0x81622`=1/`0x81624`=0；R146 默认关诊断反事实仅 `0xA6CAA`=1 并释放 `0x81624`，P1 仍 OPEN，见 [`r235_flag4_2000_writer_task6_gate_closure.md`](results/analysis/r235_flag4_2000_writer_task6_gate_closure.md)。
- **P1 Task 1 内部链推进与 R225 勘误（R234）**：`flag3.0x2000` 经邮箱 1（`0x8179C`）→ Task 5 `0x0A63E2` 自然置位，Task 1 `0x81490 wai_flg(3,0x2000,2)` **实际自然返回**（挂 `int` 后返回点 `0x81492` 实证；R225 挂 `0x81490` 只测进入，且下游 `0x81366` 未到源于 `0x81400` 内部后续卡点）；唤醒后新精确卡点定位在 **`0x81622 wai_flg(4,0x2000,2)`**（flag4 `0x2000` 7 处字面量写者已由 R235 闭合为 Task 6 私有路径、标准底座全 0 命中），P1 仍 OPEN，见 [`r234_task5_mailbox1_flag3_wakeup_downstream.md`](results/analysis/r234_task5_mailbox1_flag3_wakeup_downstream.md)。
- **Task 6 `0x780` 外部三源收敛与 vec `0x3E` 双半段勘误（R237）**：Task 6 `0xA7FC6 wai_flg(4,0x780,2)` 掩码含 `0x780` 的 9 处写点中，醒后写点 `0xA8158` 已证非首次唤醒源，且 `[0x3F07C]`/`[0x3F020]`/`[0x3F0E4]` 三槽在 `40 s` 内常驻已装回调指针（`0xA93AE`/`0xA9560`/`0xA92E8`），排除槽未武装假设。断点纯收敛于 `vec 0x25`（`0x080DDA`）、`vec 0x11`（`0x0809F0`）中断线与 `[0xB1]` 外部锁存位 bit6/bit7（bit4/bit5 已自然置位而 bit6/bit7 恒 0）；并细化勘误 vec `0x3E` ISR `0x08129C` 两个半段：`0x50` 门调 `[0x3F0E0]`（底座动态装 `0xAE08A`），`0xA0` 门才调 `[0x3F0E4]`（装 `0xA92E8`），P1 仍 OPEN，见 [`r237_task6_780_producers_slot_arming_and_gates.md`](results/analysis/r237_task6_780_producers_slot_arming_and_gates.md)。
- **Task 1 一次性引导使命完成与 writer1 主循环激活（R241）**：查明 R240 遇到的 `[0x3F0EA].bit3` 置位门属槽 1 `cmd1` 回调的特殊 `AA AA AA` 模式分支（正常 B 版本 `'111'` 按 R192 预期走清位分支，不注入 `AA AA AA`）；Task 1 在 `0x8199A` 返回后随即执行 **`sys_ext_tsk`（`0x813F6`）正常退出**，其引导使命已完成。同时 `0x8199A` 拉起的 Task 10（`stacd=0`）和 Task 9（`stacd=0x101` → `sel=1`）真实运行，使 writer1 循环 `0xADE7E` 内的 **`flag10 0x2800` 与 `flag10 0x4400` 等待从之前的 0 唤醒变为数百次反复入睡唤醒**（不开 `LATCH` 反事实仍为 0）；R205 休眠的 `0xB57F8` 及其间接写者链被调用并实际置上 `[0x44C90].bit1`（`stw` 抓到 `0x12`/`0x72` 与写者 PC `0xB6A72`），writer1 随之冲过 `bit1` 门走到 `sel` 分支（因当前 `sel=1` 走 `0xADFC6` 而非 `sel==0` 的 `0xADFC2`）。Task 2 的其余启动通道（`0x880FA`/`0x89A5C`/`0x89BD4`）与入口 `0x89632` 仍未启动，P1 仍 OPEN，见 [`r241_bootstrap_exit_writer1_flag10_bit1_activation.md`](results/analysis/r241_bootstrap_exit_writer1_flag10_bit1_activation.md)。
- **Task 2 正常启动三门闭环与 SPI 双向静止根因（R243）**：把正常模式下其余三处 `sys_sta_tsk(2,0)` 精确定位到 SPI 命令分派与 UART0 解铃机制——`0x880FA`（由 C01 子表槽 8 `0x9EBE0` 调用，对应 SPI 命令字 `[0x41A5E]=0x0E`）、`0x89A5C`（槽 9 `0x89A26`，对应命令字 `0x1F` 且要求缓冲偏移 2/3 为 `"SS"`）和 `0x89BD4`（UART0 解析器 `0x89B60`；固件把 UART0 槽从自锁状态切到 `0x89B60` 的函数 `0x899A0` 只在收到 `'G'`（`[0x3F5CC]=0x47` 且 `[0x3FE6A].bit3=1`）时被调用）。在当前诊断模型 + 外部 UART1 晚期字节底座下，B 只向 A 发了命令 `0x01`/`0x07`/`0x05`/`0x09`，上述 handler 与 Task 2 入口 `0x89632` 全部未执行。上游根因被追到双侧：A 侧 SPI 发送 Task 8 在 `slp_tsk` 里等 `wup_tsk(8)`，而全镜像 3 处 `wup_tsk(8)` 写者中只有 `0xAD39A` 活跃且在同运行步数轴刚过半（比值 0.504）就停发，Task 8 耗尽预存唤醒后永久睡眠，A 只发空闲 `0x00` 填充；B 侧 IPC 任务的 `twai_flg(3,0x74,2,timeout=0x64)` 反复拿不到干净的 `0x10` 结果，周期性地进入 `st=0x14`（`0x12E53E`）重同步脉冲循环而不再发后续命令。P1 仍 OPEN，见 [`r243_task2_normal_start_gates_spi_t8_quiescence.md`](results/analysis/r243_task2_normal_start_gates_spi_t8_quiescence.md)。
- **Task 8 一次性重启闭环与 SPI 双向停流根因（R244，更正 R243 模型）**：证明 R243 看到的「Task 8 停发」并非常驻循环任务在 `slp_tsk` 里睡死——Task 8（tid 8，ROM 任务表 `0xFE020` 起第 8 条记录 `0xFE0E4` 入口 `0xACC32`）是一次性任务，`0xACE4A` 是无循环回边的直线子程序，每轮 `slp_tsk` 一次醒来后就由固件自己 `0xAD5EA(2)` 关闭 UART3 RX 回调槽 `[0x3F078]` 并经 `0xACDB8` `sys_ext_tsk` 退出（同运行 `进入:醒来:退出 = 29:29:29`）。Task 8 靠 `sta_tsk(8,0)` 重启（全镜像字面量仅 `0xACB2C`/`0xACC16` 两处）：重启定时器 `0xACAFE` 一直活到窗口末端（最晚步比 0.993），但末态 `[0x41A56]` 的 bit7/bit6 重启位都已为 0（`0x0A`），能预装 bit7 的 TX 回调 `0xACBDA` 又随 UART3 TX 停流不再执行。由于桥接默认只在 A 发 UART3 字节时才回送字节（`vec 0x24` 链实测零丢中断，五项计数同为 311），A 停发后 B 的 CTR5C 也收不到字节，B 的三段 IPC 交换长期卡在 stage 1 `twai_flg` 超时进 `st=0x14`（持续到 B 时钟 98.8%），而 B 的 stage 1 发送字节生产函数全程只返回 0。桥接 `miso_fifo` / `spi_clock_ms` 反事实同样打不开 cmd `0x0E`/`0x1F`（详见 [`r244_task8_oneshot_restart_and_ipc_quiescence.md`](results/analysis/r244_task8_oneshot_restart_and_ipc_quiescence.md)）。
- **B 侧永不发 `cmd 0x0E`/`0x1F` 的命令槽选择与队列枯竭闭环（R246）**：查明 B 的 70 项命令描述表 `0x1BC020` 与 A 的 SPI 命令字节 `[0x41A5E]` 同一编号空间（`cmd 0x0E`/`0x1F` 即本表 slot 14/31），而决定 B 执行哪个命令槽的变量 `slot_idx`（`[0x9F58DA82]`）唯一选定写点 `0x12E242` 只有两个来源：B 刚从 A 收到的字节 `R`（`<0x46` 非 0），或 `R=0` 时回退 B 自己刚发的字节 `T`。实测 B 的 stage 1 发送字节队列 `0x9F58D500` 只在启动最初 **0.43%** 步数里预装入队 10 次，5 个主 ROM 运行期入队调用点 40 秒全 0；队列在步数比 0.295 处排回空表自指，消费者 `0x12E0F8` 却一直活到 99.6% 步数轴空转。由于 `T` 恒为 0、A 回的 `R` 也从不取 `0x0E`/`0x1F`，B 的 `slot_idx` 写入（25 次，与 stage 2 成功、stage 3 kick 1:1:1）从不含这两条命令（stage 3 的 `0x1F` 专用分支与两条命令完成回调全 0，而 B 主 IPC 循环调用点活到 99.7%）（详见 [`r246_b_cmd_slot_selector_queue_starvation.md`](results/analysis/r246_b_cmd_slot_selector_queue_starvation.md)）。
- **A UART3 TX 中断饥饿与桥接 `spi` 锁存构成的跨机循环互等死锁（R247）**：查明 R246 看到的 B 不发 `cmd 0x0E`/`0x1F` 的直接上游是整条 A↔B 命令字节链在早期就停摆了。链路活着时零丢字节（A 的 UART3 TDR 写次数与 B 的 CTR5C 排干字节数严格相等 `479=479`/`365=365`，`vec 0x1B` 与 ISR 1:1）。纠正一个反汇编表象：TX 自清回调 `0xACBDA` 每次执行会把回调槽 `[0x3F028]` **清成 0**（`0xAD58E` 的 `r4=2` 分支无视 `r6` 直接写 0），不会自动装新回调。动态 `stw` 与 `reglog` 同运行抓到终态「孤立武装」：恢复定时器回调 `0xAD4F4` 在最后一次 `sta_tsk(8,0)` 重启 Task 8 之后醒来，最后一次执行把 `0xACBDA` 重新装进 `[0x3F028]` 并重启轮询定时器 `0xACAFE`，但**此后再也没有 TX 中断（`vec 0x13`）来调用 `0xACBDA`**——`0xACAFE` 空转到 99.6% 时钟轴也等不到 bit7 置位。原因是 QEMU UART 模型只在收到 RX 字节排干时才给 TX 中断定时器上弦，而 Task 8 退出前主动关了 UART3 RX（`SCR=0x90` 清 RX 中断位、`[0x3F078]=0`），桥接在 `spi` 阶段又只锁存 B 的字节而不主动推给 A，形成「A 等 TX 中断要 RX 字节、B 的字节等 A 先发才放行」的循环死锁。桥接主动补拍（`spi_clock_ms=20` 推送 235 拍）也救不回（详见 [`r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md`](results/analysis/r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md)）。
- **监督定时器 `0xACAFE` 末段恢复的输入门拒绝与单槽定时器抢占（R249）**：解释 R244/R247 留下的「重启监督定时器 `0xACAFE` 一直活到 99% 以上时钟轴、却不再 `sta_tsk(8,0)` 拉起 Task 8」之谜。查明 A 侧这组协议定时器全部**共用同一个硬件定时器和唯一回调槽 `[0x3F040]`**：`vec 0x19` 中断 77 次、包装器 `0x80B78` 77 次、两个实际执行的回调 `0xACAFE`(75)+`0xAD4F4`(2) 严格 1:1:1（零丢中断）；`0xAD67C` 装填 API 被调 815 次（385 次取消 + 430 次装填）与 `stw` 槽写逐笔 1:1。其中周期 3 回调 `0xAD430` 被写进槽 352 次却**执行 0 次**（每次都在下次定时中断前被后续取消或短周期重装覆盖）。而末段 `0xACAFE` 的 46 次轮询**全部**检测到挂起工作并进入恢复分支，却 46/46 全卡在第一道内门：要求字节 `[0x06]` 的 bit3 等于 `1`，实测 `r4` 全为 `0`。`stw` 证明 `[0x06]` 只是 QEMU 里无设备模型覆盖的普通 RAM，从启动后 0.92% 步比被清成 `0x00` 后再无一次写入（bit3 从未写过 1），而固件读它的指令跑了 584 次到 99.6% 步比——这条特殊恢复路径在纯 RAM 卡 `0` 的模型下从逻辑上不可达（详见 [`r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md`](results/analysis/r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md)）。
- **低 4K 寄存器真身与 `vec 0x13` 中断源身份闭环（R250，更正 R249 物理归属与 R244/R247 向量标签）**：对照 FR60 一手手册与固件启动代码证实：QEMU 当普通 RAM 读写的字节 `[0x06]` 实际是 GPIO 数据寄存器 **`PDR6`**（`0x406`=`DDR6` 启动值为 `0x92`），`0xAD56C` 读取的 bit3（`P63`）是**外部输入引脚**——真机上它的电平只能由外部硬件给，CPU 自己写 RAM 改不了它（所以 R249 卡的第一内门本质是 QEMU 缺 GPIO 模型与外部引脚驱动，而非固件少写一个变量）。同时 `0x40/0x41/0x43` 是外部中断控制器的 `EIRR0`/`ENIR0`/`ELVR0`，`vec 0x13`（槽 `0x3F028`、回调 `0xACBDA`/`0xAD212`）其实是**外部中断引脚 `INT3`**，不是 UART3 TX 中断！QEMU 里之所以有 `vec 0x13` 中断，全靠桥接硬编码开启的两个合成定时器替身（UART3 TX 定时器替身 + 最多 6 发的 `TICK2` 定时器替身）：同运行实测 `479+6=485` 次中断受理分毫不差，而 `EIRR0`（`0x40`）从未被硬件置位、`INT1`/`INT2`（`vec 0x11/12`）中断全为 0。一旦反事实关掉 UART3 TX 替身，`vec 0x13` 只剩 6 发脉冲，喂字节回调 `0xAD212` 直接归零，B 侧进度从 508 掉到 153。另外周期 Tick 钩子 `0xA9656` 每轮都在测 `PDR6` bit1（`P61`）以决定是否 `sta_tsk(6,0)` 重启 Task 6，7,221 次测到步比 100% 处仍全因 `P61=0` 跳过重启（详见 [`r250_pdr6_gpio_and_int3_external_irq_model_gap.md`](results/analysis/r250_pdr6_gpio_and_int3_external_irq_model_gap.md)）。
- **FR60 GPIO 端口 6/B 与外部中断寄存器默认关模型（R251，P1 §1 模型底座）**：依据 FR60 MB91301 Ch.5 Fig.5.2-1/I/O Map Table A-1、MB91260B p.119–120、AN205262 Table 2-3、AN205264 Table 1，新增默认关 `D300_A_EXTINT=1`（A 侧）映射 `PDR6/DDR6/PFR6`、`PDRB/DDRB/PFRB` 与 `EIRR0/ENIR0/ELVR0`：PDR 读按 DDR 逐位选择输出锁存值或外部引脚采样（`PDR6=0x02/DDR6=0x92/PFR6=0x64` 启动态下 `P63=0/1` 读回 `0x02/0x0A`），ELVR0 16 位大端半字按 `LB:LA` 四模式触发，EIRR0 W0C、ENIR0 门控 `INT0..INT7`；`D300_A_EXTINT_SELFTEST=1` 经真实 MMIO 读写执行 17 条设备级自检并输出 `FR-EXTINT-TEST`，默认关/仅开 SELFTEST 无该行，真实 `d300-a` 启动日志观测到 6 个端口寄存器首写（`02/92/64/08/08/02`）。未接自然板级信号源、不注入伪中断，静态引脚旋钮 `D300_A_EXTINT_P6/_PB/_INT` 仅作诊断；P1 §1 仍 OPEN（探针 23 PASS，详见 [`r251_extint_gpio_model.md`](results/analysis/r251_extint_gpio_model.md)）。
- **`P63` 外部引脚电平对 A 侧 UART3 字节链的门控实证与命令源回显枯竭（R252，纯只读取证）**：在 R251 的 `D300_A_EXTINT=1` 模型上做只差 `P63` 一个比特的外部引脚电平实验——外部 `P63` 为高时，固件读输入脚压过 PDR 锁存写，A 的 UART3 发送字节**严格为 0**、`0xAD212` 发送回调 0 次进入、B 侧卡在启动第 9 字节；外部 `P63` 为低时 `0xAD212` 346 次全部过门发字节。同时用 QEMU 真实位掩码闭包了 `INT3` 配置状态机 `0xAD58E`（模式 2 把槽清 0 而非装传入的哑函数指针）和双回调差异：持续 `INT3` 脉冲反事实（`TICK2` 充当脉冲源、关 UART3 TX 定时器替身）能把 A 的 UART3 链与 B 的收字节处理一路救活到 98% 时钟轴以上，但固件自己在步比 0.615 后再不重装 `0xAD212`（Task 8 本体却仍重启到 0.994），且 A 的下一命令字取自刚收到的 UART3 首字节（40% 步比后全为 `0x00`），两端互等对方先给非零命令、`cmd 0x0E`/`0x1F` 与 Task 2 仍全 0（详见 [`r252_int3_pin_gate_and_cmd_source_starvation.md`](results/analysis/r252_int3_pin_gate_and_cmd_source_starvation.md)）。
- **默认关外部 INT 引脚方波驱动 `D300_A_EXTINT_DRV` 与 Task 4 命令位图生产者饥饿闭环（R253）**：在 R251 的 `d300_extint.c` 内落地默认关引脚激励驱动（每次电平翻转只走 `EIRR0`/`ENIR0`/`ELVR0` 真实状态机，绝不绕过 `ENIR0` 直接注入中断，自检 17/17 契约不变、未改 `nikon_d300.c`）。同时关掉 `UART3_TX_IRQ` 和 `TICK2` 两个 `vec 0x13` 定时器替身后，纯 INT3 引脚方波使 `vec 0x13` 受理、`0x80A6A` 包装器分发与 `0x80A70` 真回调次数**严格 1:1:1**（657 与 1,327 两组）且**空槽落哑为 0**（对比 `TICK2` 的 98.64% 落哑），链路活到 99% 步比、A 发字节与 B 收字节严格 1:1 守恒（`b_count` 最高 1,505）。但 cmd `0x0E`/`0x1F` 与 Task 2 入口仍全 0：`stw` 证明本地命令位图 `0x3F8C6` 的生产者写位在步比 0.62 后全部停止、消费清位后保持全 0，而 Task 8 命令挑选器 `0xACDC0` 一直空转到 0.9998；位图生产者批调度器 `0x9DAAA`（18 个子调用）只被 Task 4 主循环调用 4 次，而 Task 4 末代同运行卡在 `0x8EB7A wai_flg(7,0x2000,2)`（5 次 `int` 进入仅 4 次返回）永远回不到循环去叫批调度器（详见 [`r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md`](results/analysis/r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md)）。
- **默认关独立 P6 定时器 `D300_A_EXTINT_DRV_P6_HALF_US` 与 INT2 两阶段回调 `P62` 相反相位门控（R254）**：在 `d300_extint.c` 新增默认关独立 `QEMUTimer`（须 `D300_A_EXTINT=1`、`D300_A_EXTINT_DRV=1` 且 `P6_MASK!=0`；`>0` 时按半周期 `1..1000000` µs 只翻 `ext_pins6`，不触 `int_pins`/IRQ；默认 0 沿用 R253 同步路径、17 项自检契约不变、未改 `nikon_d300.c`）。静态闭包 A 固件 `0x8E60A`/`0x8E780`/`0x8E87E`/`0x8E91A` 的 `PDR6` bit2 门控：`P62=1` 才配置 INT2（清 `ENIR0` bit2→写 `ELVR0`→清 `EIRR0` bit2→装槽 `[0x3F024]=0x8E87E`→置 `ENIR0` bit2），第一段回调 `0x8E87E` 在 `P62=1` 提前返回、`P62=0` 才清 `ENIR0` 并装 `[0x3F024]=0x8E91A`，第二段 `0x8E91A` 在 `P62=1` 才经 `0x8E954` 置 `flag7 0x2000`；四组 40 s bridge 中 `P6_MASK=0` 反事实下 `0x8E60A=7` 但 `0x8E780`/`0x8E87E`/`vec 0x12` 全 0，`P6_MASK=0x04`+初始 `P62=1`+1 s 半周期使 `0x8E780=4`、`0x8E87E=1`、`vec 0x12=1`，但 `0x8E91A`/`0x8E954`/`0x8E958` 仍全 0（探针 **11 PASS**，详见 [`r254_extint_p6_gate_and_int2_callback_phase.md`](results/analysis/r254_extint_p6_gate_and_int2_callback_phase.md)）。
- **晚期外部 UART1 字节的 FCR0 窗口损耗闭环与 Task 4 唤醒次数因果验证（R255）**：在 R253 纯 INT3 引脚驱动底座下，查明 Task 4 卡在 `0x8EB7A wai_flg(7,0x2000,2)` 的直接外部字节原因：外部 socket 发来的字节 **100% 进入 QEMU UART1 模型**（收字节数严格 `14+2*late_pairs`）、模型发出的 RX IRQ **100% 被 CPU 受理**（`raise == 受理`），但每次 `vec 0x23` 到达时 FCR0(`0x8F`) 的 FIFO 使能位 `FE1` 都必为 1——早期回调 `0xA6938` 消费完早期 7 对后把 FCR0 写 `0x00` 关窗，而桥接前 2 对晚期字节撞进关闭间隙（FIFO 计数涨到 1..4 不触发中断），随后被唯一武装函数 `0x8EBA0`（仅 `0xEB7A` 链内 `0x8EB52` 调用）的 `0x8EBBE` 写 `0x0C` FCL 清 FIFO 冲刷掉。剩余落在 `0x8EC06` 写 `0x01` 开窗口里的字节对才经槽 `0x3F074` 回调 `0x8ED40`（每次自写 FCR0=0 关窗）→消抖回调 `0x8ECCC`（自清两槽）→ writer B `0x8ECFE` 各唤醒 Task 4 一次；第 5 次重装时 FCR0 与槽其实都已就绪，但 6 对外部字节已耗尽。外部参数反事实证实因果：推迟至 13s 发 8 对时 0 字节落在关窗期、8/8 对触发 `vec 0x23`（总 15 次，FCR0 值分布 `{0x0F:7, 0x01:8}`）、Task 4 醒 8 次、`0x9DAAA` 8 次；加密发 12 对时有效晚期 IRQ 与唤醒/`0x9DAAA` 均达 11 次。但即便跑到 11 轮批调度，cmd `0x0E`/`0x1F` 与 Task 2 入口仍全 0、位图仍被消费清成全 0 而 picker 空转到 0.99883（探针 **14 PASS**，详见 [`r255_uart1_fcr0_window_late_rx_loss.md`](results/analysis/r255_uart1_fcr0_window_late_rx_loss.md)）。
- **cmd `0x0E`/`0x1F` 会话重启环解码与 `0x8E6C4` 加和校验门的外部有效帧因果验证（R259，零 C/H 模型改动）**：解开 `cmd 0x0E`（`0x9EBE0`）、`cmd 0x1F`（`0x89A26`）、Task 2（`0x89632`）与 Task 6（`0xA6A30`）的真实架构——`0x9EBE0` 三处调 `0x880CA` 把 `[0x3F9A3]` 映射进 `[0x3F5D4]` 并 `sta_tsk(2,0)` 重启 Task 2；Task 2 循环调 ASCII 命令表分发器 `0x898AA` 并经 `0x8966E` 调 `0x880FE`（两次 `sta_tsk(6,3/4)`+`wai_flg(0x2000)` 串行驱动一次性 Task 6 的 `0xA6AFC`/`0xA6BBE` `set_flg(4,0x2000)`），随后按 `[0x3F5D4]` 分派，其 bit2 支路经 `0x887A8`→`0x889E0`→`0x8884A(1)`→`0x888A2` **独立置位图 bit14**（绕开 `0x9EAF2`）；`0x89A26` 则是查命令缓冲 `0x41952` `'S'` 头 / `0x89AD2` ASCII 命令表的解析入队器。自然断链定位到 Task 1 启动一次性门 `0x8155A` 测 `[0x3F7B5]` bit3：默认 `0x55 0x57` 字节通不过 `0x8E6C4` 加和校验（`0x8E6F8` 置 `[0x3F7C9]` 0x84 错误位）使 `0x8E83C` 拒拷帧至 `0x3FDF6`。通过桥接外部 UART1 socket 发送带合法加和校验的外部帧（14B 载荷 `0x08`+校验 `0x98`），`T6A` **8/8 组**同运行依次执行 `sta_tsk(6,3)`（`0x81C7C`）与其后 `wai_flg` 返回点（`0x81C90`），且 `[0x3F0EB]` bit2 置位均早于 `sta_tsk(6,3)` 约 1 亿步；`all0` 全零有效帧（校验同样合法、仅 bit3=0）与默认字节两组负对照全 0（探针 **14 PASS**，详见 [`r259_checksum_valid_uart1_frames_task1_task6_gate.md`](results/analysis/r259_checksum_valid_uart1_frames_task1_task6_gate.md)）。
- **Task 1 双等待后段与 Task 6 mode4 真实推进（R260，纯只读）**：承接 R259，静态闭包 `0x81BF4` 在 `sta_tsk(6,3)` 后两次 `wai_flg`（`0x81C8E` flag4 0x2000；`0x81C9C` flag9 0x1B），返回点 `0x81C9E` 后 `0x81CA4` 置 `[0x3F0EC]` bit7，并经 `0x81D62`/`0x81DD6` 汇合到 `0x81D28` 返回；Task 1 `0x8138A`→`0x813BC` 进入 `0x820DE`，`0x8211C sta_tsk(6,4)` 后顺序等待 flag4 0x2000/flag9 0x80/flag3 0x2000，Task 6 mode3/mode4 在 `0xA6AFC`/`0xA6BBE` 执行 `set_flg(4,0x2000)`。真实 QEMU 12 组串行 15 s（bridge `a_uart1_preload_pause` 在 CPU 放行前送达首帧 + 每 2 ms 一帧的 `all8` 合法校验帧）：四个正例组各 2/2 命中本组三个采样 PC（`0x81C7C→0x81C90→0x81C9E`、`0x81D62/0x81DD6/0x81D28`、`0x8138A/0x813BC/0x8211C`、`0xA6AFC/0xA6BBE/0x8216A`），`stw [0x3F0EC]` 见 `0x80`；同参 `all0` 负对照 2/2 全 0 且 `rx80>0`，12 组均物理守恒 `0<rx80<=脚本总字节`；但 `0x888A2`、`cmd 0x0E`（`0x9EBE0`）与 Task 2（`0x89632`）仍全 0，P1 仍 OPEN（探针 **16 PASS**，详见 [`r260_task1_post_wait_chain_task6_mode4_dispatch.md`](results/analysis/r260_task1_post_wait_chain_task6_mode4_dispatch.md)）。
- **`0x820DE` 第三段等待后分支与 `0x8C940` 重启 Task 4 mode3（R261，纯只读，叠加于并发 R262 提交之后）**：承接 R260 下一步①，静态闭包 `0x8216A` 返回后 `0x8216E btstl #1` 测 `[0x3F0EA]` bit1 经 `0x82170 bne` 短路到 `0x821C2`；fallthrough 取 `[0x3F7B5]` bit3、写 `[0x3F410]` 并测 `[0x3F0EB]` bit2 后才走 Task 7 路径，汇合后两次 `call:d` `0x8C940`（`r4=0` 清 flag1 `0x8000` 并以 `stacd=0x8803` 启动 Task 4 mode3、`r4=1` 等待 flag1 `0x8000`），Task 4 入口 `0x8C486` 末次 `r4=0x8803` 且 `[0x3FF5F]=8`；可达性闭包 `0x888A2` 仅经 `0x88192→0x887A8` 从 `0x880FE` bit2 可达，`0x820DE`/`0x8C940` 结构上到不了。真实 QEMU 8 组串行（`post`/`task4` 各 2×22 s，`bound`/`neg` 各 2×15 s）：`post` 2/2 命中 `0x8216A→0x821C2` 且 `0x8C942` 的 `r4` 依次 0/1、`stw [0x3F0EA]` 见 bit1；`task4` 2/2 命中 `0x8C94E`/`0x8C96A`/`0x8C486(r4=0x8803)` 且 `0x8C94C` 写 `[0x3FF5F]=8`；`all0` 负对照 2/2 全 0 且 `rx80>0`，8 组物理字节守恒；`0x888A2`/`0x9EBE0`/`0x89632` 仍全 0，Task 4 mode3 退出→`0x821D2`→`0x813D4` 受 Task 5 对 `[0x3F074]` 槽竞争影响仅作探索性边界，P1 仍 OPEN（探针 **15 PASS**，详见 [`r261_task1_post_820de_c940_task4_mode3_sleep.md`](results/analysis/r261_task1_post_820de_c940_task4_mode3_sleep.md)）。
- **`cmd 0x0D` RX 帧契约、B 侧生产者门闭包与 bit14→Task 2 链路衔接（R262，纯只读，零 C/H 改动）**：承接 R258 上游问题与 R260 下游链，未写客户机 RAM、未向真实 QEMU 注入帧（并发让号 R261 顺延 R262）。B 侧 `cmd 0x0D` 1B payload `0x9F58D44E`（表 `0x1BC020` entry 13）的 6 个修改点均经通用槽 poster `0x12E6F8(r4=0x0D)` 请求槽（cmd 13 槽标志 `0x9F58D5AD`）；其中仅 mode 状态机 `0x17AC50` 的 mode 1/4（产 `0x80`）与 mode 2（产 `0x40`）能满足 A 侧 `0x9EAF2` 的 `0xC0` 掩码，mode 3 与默认支路不产；`0x17AC50` 全 ROM 仅 2 处 4 B 指针引用，被包装函数 `0x21CB2C`/`0x248D66` 的指针等式门（`0x9F5BCF40`/`0x9F5BDA70`）与描述符表 `0x272488` 内 4 个 `(1,0x6075,1/3)` 表项封闭约束。A 侧真实 ROM 交错 Oracle 证明：须 `[0x41A5C]=0`、首字节 `0x0D` 且全帧加和 `==0xFF` 才选中 mode 2 且不置抑制位（`0x41A56` bit3）；合法帧（`0D 01 80 71`/`0D 01 40 B1`/`0D 03 80 00 00 6F`）经 `rem` 倒数归零在 `0xAD39A` 唤醒后依次执行 `0xAD030`（`0x41B0E=p`、`0x3F8D1` bit5）→`0xA1C40`（`0x3F9A2=p`、`0x3F8ED` bit5）→`0x9EAF2` 置 `0x3F8C7` bit14；`payload=0` 合法帧虽同样过 `0xAD030`/`0xA1C40` 却不置 bit14。R60 只改首字节 `[0D 03 31 31 31 68]` 因校验和不为 `0xFF` 置 `0x41A56=0x09` 而被 `0xACC8C` 的 bit3 门拦在 `0xAD030` 之外。`cmd 0x0D` 回调 `0x880AC` 三组输入均 0 次 OS SVC；`sta_tsk(2,0)`（`0x880FA`）属于 `0x0E` 链 `0x880CA`，印证 cmd 13→bit14→cmd `0x0E` 跨命令桥接。自然 60 s 串行基线（`miso_fifo=False`）`b_count=765`，`0xAD0B0`/`0xAD0CA` 各 30 次、23 种命令不含 13 且写位与 `r4` 全一致，`0x9EB62` 命中 0，P1 仍 OPEN（探针 **14 PASS**，详见 [`r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.md`](results/analysis/r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.md)）。
- **`0x272488` 表项真实派发源、UI context 行表与指针等式门身份（R263，纯只读，零 C/H 改动）**：承接 R262 下一步①。`0x272488` 并非独立表，而是 boot 从 ROM `0x26F534` 整块复制到 SDRAM `0x9F5AF7D8`（长度 `0x11C48`）的 1290 项×12 B 大动作表中的索引 914–993 段；运行时映射 `0x272488 -> 0x9F5B272C`，全 ROM `0x272488`/`0x9F5B272C` 立即数引用均为 0，仅 `0x9F5AFC54` 基址有 210 处引用。资源块扫描 187 个有效静态 UI context，仅两个 2 行 context 命中 4 个目标表项：screen 267 的 C1 `0x9F5BCF20`（行表 `0x9F5BCF40`，row0=975→`0x21CB2C`、row1=974→`0x21CB2C`）与 screen 261 的 C2 `0x9F5BDA50`（行表 `0x9F5BDA70`，row0=960→`0x248D66`、row1=961→`0x248D66`）；负对照 screen 216 对话框行 879..888 全指 `0x24A4E6`。`0x9F5BCF40`/`0x9F5BDA70` 实为 context 的行描述符表基址（`C+0x1C`）：两包装函数按 `rowptr=u32[C+0x1C]+((extsh(u16[C+0x0E])+extsh(u16[C+0x0C]))<<4)` 与目标行表基址做指针等式比较，仅 row0（`S=0`、`flag=3`）通过并调 `0x17AC50`，row1（`S=1`、`flag=1`）被 `bne` 短路。真实 QEMU B-only 启动 HMP `pmemsave` 逐字节确认 4 个 SDRAM 区域等于 ROM；自然 12 s×2 中 `stw [0x9F5A3118]` 仅 boot PC `0x40384` 写 0，`reglog` 仅同 PC 命中而两包装函数 0 命中，P1 仍 OPEN（探针 **12 PASS**，详见 [`r263_ui_action_dispatch_source_and_gate_identity.md`](results/analysis/r263_ui_action_dispatch_source_and_gate_identity.md)）。
- **mode 字节 `[0x9F59F8B8]` 全写者与 mode 1/2/3/4 自然进入审计（R264，纯只读，零 C/H 改动）**：承接 R263 下一步①。全 ROM 4 B 立即数引用 9 处，6 个直接写者分别写 `0`（`0x17A61A`/`0x17A6C2`）、`1`/`2`/`3`/`4`（`0x17B852`/`0x17B8AC`/`0x17B964`/`0x17BA4C`），另有 1 个取地址返回器 `0x17A868` 与 2 个读取点；写 0 的 `0x17A60E`/`0x17A6B6` 唯一入口分别挂在 screen 266 init `0x21C1D8` 与 screen 260 init `0x2484FA`，后续经 `0x17BA58` wildcard 匹配 `B300????.BIN`/`A300????.BIN`/`S???????.BIN`/`_WT4????.BIN` 与 `[0x9F59F90A+0x14]` size 门控选择 mode 1/2/3/4。真实 QEMU B-only 自然 12 s×4 组中 `stw [0x9F59F8B8]` 均恰 1 行（PC `0x40384` boot 清零循环、old=0/new=0、steps=49235），screen 260/266 init 与 6 写者 PC 的 `reglog` 全 0 命中（同组 `0x40384` 正对照命中），P1 仍 OPEN（探针 **14 PASS**，见 [`r264_mode_byte_writers_and_natural_entry_paths.md`](results/analysis/r264_mode_byte_writers_and_natural_entry_paths.md)）。
- **命令表 entry 13（cmd `0x0D`）与 bit13/`[0x41B0E]` 上游闭包（R258，纯只读）**：`0xAD030` 在 `0xAD0A8` 延迟槽以 `[0x41A5E]` 作 r4 调 `0xAD0B0`，仅 cmd `0x0D` 置 `[0x3F8D1]` bit5；命令表 `0xE6908` 80 项中 entry 13 唯一 `dst=0x41B0E`（`payload_len=1`），全镜像仅 `0xA1C48` 读点，故 `[0x41B0E]` 是 cmd `0x0D` 的 1B payload 槽而非独立共享块/DMA；entry 14（cmd `0x0E`）占 `0x41B0F..0x41B11` 3B，两者正好构成宽 stw 未写的 4B 缺口。真实 QEMU 90 s（`b_count=881`）`0xAD0B0`/`0xAD0CA` 各 30 次、`0xA1C40` 14 次；r4 集合 23 个命令不含 13/14/31，30 对 `0xAD0CA` 与 r4 推导完全一致且无 `(0x3F8D1,0x20)`；`0x41B0E` 非启动写 0 次。纯函数反事实：仅 cmd `0x0D` 且首 payload 含 bit6/7（0x40/0x80）才经 `0xA1C40` 与 `0x9EAF2` Path A 置 bit14，payload=0/0x3F 或 count=0 均不置位（探针 **13 PASS**，详见 [r258_cmd0d_table_entry_bit13_gate_closure.md](results/analysis/r258_cmd0d_table_entry_bit13_gate_closure.md)）。
- **位图索引 14（cmd `0x0E`）与索引 31（cmd `0x1F`）生产者门审计（R257，纯只读）**：`0x9DAAA` 顺序 18 个条件 producer 后尾调 `0x9EAF2`（自然 11 批中两者 11==11 成对、`r4` 恒 0）；bit14 直接置位者仅 `0x888A2`/`0x9EB62`/`0x9EBD6`，但 `0x9EAF2` 两条路径均卡死——Path A 需 `[0x3F9A2]` bit7/6 + `[0x3F8ED]` bit5，Path B 需 `[0x3F9A2]` bit4 + `[0x3F8FA]` bit4；实测 `0x3F9A2`/`0x3F8FA` 除启动初始化 0 写且 `0x3F8ED` bit5 恒 0；`0x3F9A2` 唯一来源 `0xA1C40` 需 `[0x3F8D1]` bit5，而该位需 `0xAD0B0` 位索引 13，自然运行 `0xAD0CA` 仅写索引 `{8,9,11,12}` 非空子集；bit31 在线性反汇编直接写者中无置位者（`0x3F8C9` 仅 6 个 `bor*` 写 bit24–29，掩码 `{0x01,0x02,0x04,0x08,0x10,0x20}`），自然运行 bit7 零写（探针 **10 PASS**，详见 [`r257_bitmap_bit14_bit31_producer_gate_audit.md`](results/analysis/r257_bitmap_bit14_bit31_producer_gate_audit.md)）。
- **非 FIFO `SCR.RIE` UART1 接收模型与因果 INT2/`P62` 握手响应器补齐，writer A `0x8E954 set_flg(7,0x2000)` 首次在 INT2 ISR 中自然执行（R256，线性叠加于本地并发提交 R257 `ffc1ca4f` 之后）**：查明 R254/R255 中 writer A 不可达的两层根因：① 固件 `0x8E6FE`/`0x8E87E`/`0x8E958` 路径刻意不走 FIFO（`0x8E6FE` 不写 `FCR0` 使能位），而是开 `SCR.RIE(0x10)` 后用 `0x8E958` 逐字节读 RDR （只有 `0x8E9C6` 能在不覆写槽 `0x3F024`、不改 `ELVR0` 的情况下重开 `ENIR0` bit2）；QEMU UART1 原先只在 `FCR0.FE`/`FBYTE` 满足时发 `vec 0x23`，从不为 `reg_size=16` 维护 `SSR.RDRF`、读 RDR 不清 `rx_pending_irq`、不看 `SCR.RIE`。② `0x8E60A` 武装后立刻启动 200 µs D592 超时，自由方波 `HALF_US>=200 µs` 必被超时回调 `0x8E9CA` 抢先把 `ENIR0` bit2 清 0，而降低半周期后的自由 `P62` 相位抽签仍令 writer A 命中率仅约 10–20%。本轮新增两个**默认关**模型：`D300_A_UART_RIE_RX=1`（仅 UART1、仅非 FIFO 窗口按手册 Table 24-12 `RIE && (RDRF|PE|FRE|ORE)` 触发并维护 `RDRF`/读 RDR 清挂起，FIFO 路径完全不变）与 `D300_A_EXTINT_HS=1`（监测自身 `ENIR0` bit2 `0→1` 写，用虚拟时钟 `+10/+20 µs` 两步只驱外部引脚 `P62`/`INT2`：`ELVR0` mode 3 给 `P62=0` 下 INT2 下降沿，mode 2 给 `P62=1` 下 INT2 上升沿；不直调 `fr_request_irq`、不写 RAM/槽/flag），并给桥接加默认 1 零改动的 `a_uart1_late_burst` 连续字节流参数。在 `LATCH=1` + 两默认关模型 + 外部 UART1 socket 字节下：双因子消融（仅 `HS` 或仅 `RIE_RX`）writer A 与 `0x8E91A` 严格全 0；开启后 `act_A` 5 组中 **4 组命中 writer A**（`0x8E91A` 7 次、`0x8E954` 6 次，全部参数精确为 `r4=7/r5=0x2000/r12=0xFFFFFFD0` 且 `PSR IPL=0x1A`，每次命中后都执行了 Task 4 正常退出块 `0x8C5EC`）；同插桩 `act_E` 4 组中 writer B `0x8EB7A` 返回 `0x8EB7C` 与批调度 `0x9DAAA` 从对照组 0 跃升至各 **419** 次，其中命中 writer A 的两组分别有 130 和 144 次全部发生在首次 writer A 之后。但 `cmd 0x0E`(`0x9EBE0`)/`0x1F`(`0x89A26`)/Task 2(`0x89632`) 仍全 0（与并发 R257 的 bit14/31 生产者门审计互为上下游印证），P1 仍 OPEN（探针 **14 PASS**，详见 [`r256_uart1_rie_nonfifo_rx_and_int2_handshake.md`](results/analysis/r256_uart1_rie_nonfifo_rx_and_int2_handshake.md)）。
- **Task 1⇄Task 4 门铃闭合与首次进入 `0x8199A`（R240）**：解开 R239 末尾 `0x8C79C wai_flg(1,0x8000,2)` 卡点——`0x8C712(0)` 会先清 `flag1 0x8000` 再以 `stacd=0xFE01` 启动第 3 代 Task 4 并立即返回，`0x8C712(1)` 再等它完成；前两代 Task 4 发的信号被清掉，第 3 代 Task 4 在 `/install` 函数 `0x8EB2C` 内卡在 `0x8EB7A wai_flg(7,0x2000,2)`。根因是 UART1 RX 回调槽 `[0x3F074]` 切到消抖回调 `0x8ED40` 时，桥接默认的早期 7 对字节早已发完；`0x8ECA8` 开好 UART1 接收后必须再收到外部 UART1 字节才能经 `vec 0x23`→`0x8ED40`→`0x12` 消抖定时器 `0x8ECCC`→`set_flg(7,0x2000)` 闭环。用桥接外部 UART1 socket 补发晚期字节（`a_uart1_late_pairs`）后，在不 `LATCH` 则全 0 的反事实对照下，固件自己驱动 Task 4 醒来并发出 `flag1 0x8000`，**Task 1 首次醒到 `0x8199A` 并实际执行 `sys_sta_tsk(10,0)` 与 `sys_sta_tsk(9,0x101)`**，随后被 `[0x3F0EA].bit3==0` 门挡在 `sys_sta_tsk(2,0)`（`0x819D2`）之外。外部字节与诊断 FRT 模型均非自然真机来源，P1 仍 OPEN，见 [`r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md`](results/analysis/r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md)。
- **FRT latch 契约模型落地与 Task 1 越 G6 推进（R239）**：落地默认关子模式 `D300_A_FRT_BE_LATCH=1`（须与 `D300_A_FRT_BE=1` 同开，不设 `LATCH` 时旧行为完全不变），补建 `0xA8` 与 `0xB1` MMIO，按软件使能与 16-bit 比较匹配置硬件 pending 位（通道 A 置 `0xB1` bit6、通道 B 置 bit7）并请求 `vec 0x3E`，由固件 ISR 自行 `bandh` 清位应答（`stw` 直接看到 `0xa2`/`0x51` 读出值被清成不含 bit6/bit7 的回写值）。模型本身不写任何 flag/槽：全部由固件回调 `0xA92E8`→`0xA9616`→`0xA95F2` 与 Task 6 私有代码推进，使 Task 6 `0xA7FC6` 睡 2 醒 2、执行 `set_flg(4,0x2000)` 写者 `0xA6CAA`，Task 1 随之醒过 `0x81622`、走完整个 `0x81400` 函数返回入口，并继续越过 **G6 `0x8195E`**（`sta_tsk(7,0x11)` 启动 Task 7），最新卡点精确下移到 **`0x8C79C wai_flg(1,0x8000,2)`**（唯一 `flag1 0x8000` 写者 `0x8C600` 的上游为 `0x8C5BE wai_flg(6,0x80,2)`）。真机 FRT 时钟频率仍未证，P1 仍 OPEN，见 [`r239_frtbe_latch_model_task1_post_g6_advance.md`](results/analysis/r239_frtbe_latch_model_task1_post_g6_advance.md)。
- **FRT 双比较通道与 `0xB1` 锁存契约、R208 `FRT_BE` 模型契约错误（R238）**：闭合 `[0xB1]` 在 FRT 中断中的真实角色——它是通道 A（比较寄存器 `0xA8`、软件使能 bit4 `0x10`、硬件 pending bit6 `0x40`）与通道 B（比较寄存器 `0xAA`、软件使能 bit5 `0x20`、硬件 pending bit7 `0x80`）共用的 MMIO 状态/控制字节，ISR `0x08129C` 在调回调前自行清 bit6/bit7；固件只写软件位、从不置 bit6/bit7，但 QEMU 未给 `0xB1` 建 MMIO 模型。审计出 R208 `FRT_BE` 三处模型契约错误：武装位错看比较值低字节 `0xAB` 的 bit5（注释误称 `0xA7FA8` 写 `0xAB`，`stw` 实证写的是 `0xB1`）、漏建 `0xA8`/`0xB1`、匹配后既不置 `0xB1` 事件位又自解除武装——首次能触发纯因 `0x271` 低字节 `0x71` 恰含 `0x20`。同时证明 Half B `0xA92E8`→`0xA9616` 链自身即可产 `0x100`/`0x200` 满足 Task 6 `0x780` OR 唤醒（无需 `vec 0x25`/`vec 0x11` 同时满足），但无硬件 bit7 反事实下第 2 拍不唤醒，P1 仍 OPEN，见 [`r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md`](results/analysis/r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md)。
- **代码与工具质量修复（最新提交）**：修复 R233 `rxfifo_ovf` 模型 FCLx/FE 复位未清空 `rxfifo_st`（探针 **15 PASS**，见 [`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md)），并进一步加固该诊断模型：单次非阻塞轮询排空上限 256 字节（防绕过 `rx_buf` 上限后独占主循环）、抽出 `d300_a_uart_rxfifo_ovf_on_ssr_write` 双向同步 `regs[0].bit3` 与内部粘滞 ORE；`check_upload_rules.py` 修复空 pending 误报缺 README，并改用 `argparse` 严格校验 `--mode`（缺参/非法值返回退出码 2 而非抛 `IndexError` 或静默回退）。应用 R262 审查补丁（`fix_r262_review_findings.patch`）：`d300_extint.c` 删除 `d300_extint_reg_read` 不可达清零循环与未用变量，`D300_A_EXTINT_HS` 启动改为直接置位 `s->int_pins |= 0x04`（不再调用 `d300_extint_set_int_pins` 触发 ELVR0 全通道采样，避免未配置通道在电平模式下误锁存 EIRR0）；`nikon_d300.c` 的 `d300_a_uart_rie_rx_refresh_rdrf` 与读 RDR 刷新路径补 `d300_uart_fcr_rx_enabled` 门（RX FIFO 使能时不再覆写 `SSR.RDRF`，与 `D300_A_UART_RIE_RX` 非 FIFO 文档契约一致），并简化读路径内恒真的 `a == u->dr_off` 条件；WSL `-Werror` 重编通过，回归 `probe_r256` **14/14 PASS**、`probe_r242` **14/14 PASS**、`probe_r233` **15/15 PASS**；另将 `emu/frbox/btick.py`、`dev_ctrl40.py` 按 `.gitattributes` 规范化为 LF（原索引遗留 CRLF，checkout 后恒显示已修改）。进一步修复 `d300_extint.c` 的 EIRR0 W0C 清位后未重采样缺陷：写 EIRR0 后统一调用 `d300_extint_sample_levels`，电平触发通道在引脚持续有效时立即重新锁存（无需等待下次跳变或写 ELVR0），边沿通道保持清除；自检第 6/9 项同步改为验证该语义，WSL 重编通过、`probe_r251` **23 PASS**；`strtok` 4 处（`nikon_d300.c:1265/1270`、`target/fr/helper.c:1735/1745`）复核均在单线程局部缓冲区解析中，当前安全未改动；`nikon_d300.c`（5028 行）与 `helper.c`（2360 行）已按模块拆分（`split_d300_all_modules.patch`）：`nikon_d300.c` 5028→1347 行，拆出 `d300_a_uart.c`（1894）、`d300_a_frt_be.c`（234）、`d300_a_misc_devs.c`（413）、`d300_a_rlt50.c`（381）、`d300_b_tick48.c`（176）、`d300_clk_misc.c`（432）及对应 `.h`；`target/fr/helper.c` 2360→1744 行，拆出 `fr_live_cmd.c`（417）、`fr_irq.c`（251）；两处 `meson.build` 注册新模块。为保持历史探针源码锚点可用，新增 `qemu-fr/tools/fr_src_view.py`（`read_source()` 对基准路径返回基准+拆分模块拼接文本），92 个探针/工具共 96 处读取切换为 `read_source()`。WSL `-Werror` 重编通过；回归 `probe_r251` **23 PASS**、`probe_r242` **14/14**、`probe_r233` **15/15**、`probe_r256` **14/14**、`test_live_cmd.py` **6/6**、`probe_acpu_uarts.py` **7/7**。再应用 `split_d300_flash_and_ui.patch`：`d300_flash.c` 拆出 `d300_flash_cfg.c`（266 行）与 `d300_flash_internal.h`，`d300_ui.c` 拆出 `d300_ui_draw.c`（335 行）、`d300_ui_dump.c`（88 行）与 `d300_ui_internal.h`（`meson.build` 同步注册）；`fr_src_view.py` 扩展这两组组合视图（含内部头），`probe_r47_reconcile_static.py`、`hw_edge_test.py` 改走 `read_source()`；WSL `-Werror` 重编通过，回归 `probe_r47` 242 PASS/0 FAIL、`hw_edge_test` 23/23 ALL PASS、`probe_flash_model` 98 PASS、`check_phase1` 全过。再应用 `split_d300_c_all_modules.patch`（累计补丁，基线 8e277904；保留 2582b98d EIRR0 W0C 重采样修复与既有探针兼容改造）完成二次拆分：`d300_a_uart.c` 1894→1247（拆出 `d300_a_uart_diag.c` 683）、`d300_cf.c` 1141→899（拆出 `d300_cf_ata.c` 134 + `d300_cf_internal.h` 136）、`d300_extint.c` 922→687（拆出 `d300_extint_selftest.c` 161 + `d300_extint_internal.h` 99）、`d300_lcd.c` 1298→297（拆出 `d300_lcd_dispdone.c` 1024）、`d300_ser50.c` 1147→956（拆出 `d300_ser50_stats.c` 68 + `d300_ser50_internal.h` 142）、`helper.c` 1744→1169（拆出 `fr_debug.c` 587），两处 `meson.build` 同步注册；`fr_src_view.py` 扩展 5 组组合视图并更新 15 个工具读取。WSL `-Werror` 重编通过；回归 r251 23 PASS、r242 14/14、r233 15/15、`probe_cf` 52 PASS、`probe_ser50_baud_timing` 8/8、`hw_edge_test` 23/23、`check_phase1` 全过；r256 静态 S1–S5 与 D1–D5/D7–D9 通过，D6 为已知时序敏感项（writer A 命中 1–2/5，函数级比对逻辑等价）。再应用 `split_d300_py_modules.patch` 与 `split_d300_py_extra.patch` 拆分 Python 大模块：`d300_ab_bridge.py` 647 行（拆出 `d300_ab_proto.py` 577）、`emu/frbox/machine.py` 697（拆出 `machine_hooks.py` 460）、`emu/frbox/monitor.py` 452（拆出 `monitor_kernel_cmds.py` 612）、`ui_gallery_pages.py` 786（拆出 `ui_gallery_data.py` 357）、`emu/fr_emu.py` 830（拆出 `fr_emu_mem.py` 187）、`ctrl4_diff.py` 481（拆出 `ctrl4_diff_cases.py` 531）；`fr_src_view.py` 增加 6 组 Python 组合视图，26 个探针/工具读取切换为 `read_source()`。验证：新模块导入烟雾全过、`d300_ab_bridge.py --spi-selftest` **30/30**、`probe_r47` **242 PASS/0 FAIL**、`ctrl4_diff.py --cases 2` **8/8 一致**、`ui_gallery_pages.py` 重建 180 张正常（产物无差异）。
- **默认关模型规格化（P2）**：R185 `D300_B_TICK48`、R190/R199/R206/R212 UART TX/RX 虚拟时钟与 FIFO 绑定、R233 `D300_A_UART_RXFIFO_OVF` 均带 `_SELFTEST` 与默认关零改动反事实，详情见 [`results/analysis/README.md`](results/analysis/README.md)。
- **历史勘误集中说明**：`0x31×3` 为 B 真实 C01 版本 `"111"`（R192 勘误，非阻塞）；A UART1 vec `0x23` 纯底座自然 7 次，真正休眠的是 `/install` 链（R214 勘误 R188/R195）；R220 的 vec `0x19` 78 次来自桥接默认 RLT50 合成周期而非自然源（R221 勘误）。

| 近期轮次 | 一句话结论 | 专题报告 |
| --- | --- | --- |
| R264 | 纯只读零 C/H 承接 R263 下一步①：`0x9F59F8B8` 全 ROM 9 处 4 B 引用含 6 直接写者（0/0/1/2/3/4）与 1 取地址返回器；写 0 的 `0x17A60E`/`0x17A6B6` 仅由 screen 266 init `0x21C1D8` / screen 260 init `0x2484FA` 引用，经 wildcard `B300/A300/S/_WT4` 与 `[0x9F59F90A+0x14]` 门控进入 mode 1/2/3/4；B-only 自然 12 s×4 组 `stw [0x9F59F8B8]` 均仅 1 行 PC `0x40384` boot 清零 old=0/new=0（49235 步），screen init 与 6 写者 0 命中（同组正对照命中），P1 仍 OPEN（14 PASS） | [`r264_mode_byte_writers_and_natural_entry_paths.md`](results/analysis/r264_mode_byte_writers_and_natural_entry_paths.md) |
| R263 | 纯只读零 C/H 承接 R262 下一步①：`0x272488` 实为 boot 复制大表（1290×12 B）索引 914–993 段（`0x272488 -> 0x9F5B272C`，仅 `0x9F5AFC54` 有 210 处引用）；187 个有效静态 UI context 中仅 screen 267/C1（行表 `0x9F5BCF40`，row0/1=975/974→`0x21CB2C`）与 screen 261/C2（行表 `0x9F5BDA70`，row0/1=960/961→`0x248D66`）命中；指针等式门实比 context 行表基址 `C+0x1C`，row0（S=0、flag=3）通过调 `0x17AC50`、row1（S=1、flag=1）被 `bne` 短路；B 启动 HMP dump 4 区域等于 ROM，自然 12 s×2 仅 boot 写 `[0x9F5A3118]`=0、两包装函数 0 命中，P1 仍 OPEN（12 PASS） | [`r263_ui_action_dispatch_source_and_gate_identity.md`](results/analysis/r263_ui_action_dispatch_source_and_gate_identity.md) |
| R261 | 纯只读承接 R260（叠加于并发 R262 之后）：`0x820DE` 第三段等待后 `[0x3F0EA]` bit1 短路到 `0x821C2`，两次 `0x8C940`（r4=0 启动/r4=1 等待）使 Task 4 以 `stacd=0x8803` 进入 mode3 且 `[0x3FF5F]=8`；`0x888A2` 仅从 `0x880FE` bit2→`0x887A8` 到达，结构上不可达；8 组串行（post/task4 各 2×22 s）正例 2/2、`all0` 对照 2/2 全 0、物理守恒；`0x888A2`/`0x9EBE0`/`0x89632` 仍 0，Task 4 mode3 退出受 Task 5 槽竞争仅作探索边界，P1 OPEN（15 PASS） | [`r261_task1_post_820de_c940_task4_mode3_sleep.md`](results/analysis/r261_task1_post_820de_c940_task4_mode3_sleep.md) |
| R262 | 纯只读零 C/H 闭包 `cmd 0x0D` 双端门：B 侧 `0x9F58D44E` 6 个写点均走 `0x12E6F8(r4=0x0D)`，仅 `0x17AC50` mode 1/4 产 `0x80`、mode 2 产 `0x40` 过 A 侧 `0xC0` 门，上游受 `0x9F5BCF40`/`0x9F5BDA70` 等式门与 `0x272488` 表 4 个 `(1,0x6075,1/3)` 项约束；A 侧真实 ROM Oracle 证 `[0x41A5C]=0`+合法加和 `0xFF` 帧才能经 `0xAD030`→`0xA1C40`→`0x9EAF2` 置 `0x3F8C7` bit14（`payload=0` 不置；R60 仅改首字节 `[0D 03 31 31 31 68]` 因 `fl56=0x09` bit3 抑制失败），且 `sta_tsk(2,0)` 属 `0x0E` 链 `0x880CA` 而非 cmd 13 回调 `0x880AC`；自然基线 `0xAD0B0` 30 次无 13、bit13/bit14 无写，P1 仍 OPEN（14 PASS） | [`r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.md`](results/analysis/r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.md) |
| R260 | 纯只读承接 R259：Task 1 `sta_tsk(6,3)` 后双等待（flag4 0x2000 / flag9 0x1B）返回并置 `[0x3F0EC]` bit7，`0x81D62`/`0x81DD6`→`0x81D28` 深路径真实运行；`0x8138A`→`0x813BC` 进入 `0x820DE` 并 `0x8211C sta_tsk(6,4)`，Task 6 mode3/mode4 `0xA6AFC`/`0xA6BBE` 两处 `set_flg(4,0x2000)` 与第三等待返回 `0x8216A` 均命中；12 组串行 15 s 下正例 2/2 重复命中、`all0` 对照 2/2 全 0、物理字节守恒；`0x888A2`/`0x9EBE0`/`0x89632` 仍 0，P1 仍 OPEN（16 PASS） | [`r260_task1_post_wait_chain_task6_mode4_dispatch.md`](results/analysis/r260_task1_post_wait_chain_task6_mode4_dispatch.md) |
| R253 | 默认关 `D300_A_EXTINT_DRV` 引脚方波模型落地并闭环残余命令源饥饿：关全部 `vec 0x13` 定时器替身后纯引脚边沿经 `EIRR0/ENIR0` 使中断 1:1:1 达真回调且 0 空槽落哑、链路 1:1 守恒活到 >0.98 步比（`b_count` 最高 1,505）；`stw` 证命令位图生产者在 0.62 步比后枯竭全 0 而 picker 空转，上游 18 函数批调度器仅由 Task 4 调 4 次，Task 4 末代卡死 `wai_flg(7,0x2000)`（14 PASS） | [`r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md`](results/analysis/r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md) |
| R256 | 默认关补齐 UART1 非 FIFO `SCR.RIE` RX 模型（`D300_A_UART_RIE_RX`）与事件节拍 INT2/`P62` 握手响应器（`D300_A_EXTINT_HS`，只驱引脚经既有 `EIRR0`/`ELVR0`/`ENIR0` 产生中断）：静态闭环 `0x8E6FE`/`0x8E958`/`0x8E87E`/`0x8E91A` 四相状态机与 200 µs D592 抢跑根因；双因子消融全 0，开启后 writer A `0x8E954 set_flg(7,0x2000)` 在 IPL `0x1A` 下多次自然执行（5 组中 4 组命中），`0x8EB7A` 返回与 `0x9DAAA` 批调度升至百次级，但 `cmd 0x0E`/`0x1F`/Task 2 仍 0（14 PASS） | [`r256_uart1_rie_nonfifo_rx_and_int2_handshake.md`](results/analysis/r256_uart1_rie_nonfifo_rx_and_int2_handshake.md) |
| R257 | 纯只读审计位图 bit14（cmd `0x0E`）与 bit31（cmd `0x1F`）生产者门：`0x9DAAA` 18 条件 producer + 尾调 `0x9EAF2`，自然 11 批中成对且 `r4=0`；`0x9EAF2` Path A/B 因 `0x3F9A2`/`0x3F8FA` 0 写与 `0x3F8ED` bit5 恒 0 均不通，上游 `0x3F8D1` bit5 需位索引 13 而 `0xAD0CA` 仅写 `{8,9,11,12}`；`0x3F8C9` 直接写者仅 bit24–29、无 bit31 置位者，自然运行 bit7 零写（10 PASS） | [`r257_bitmap_bit14_bit31_producer_gate_audit.md`](results/analysis/r257_bitmap_bit14_bit31_producer_gate_audit.md) |
| R259 | 纯外部校验帧驱动启动链推进：解码 cmd `0x0E`/`0x1F`→`0x880CA`→`sta_tsk(2,0)` Task 2→`0x880FE`→Task 6 会话重启环与独立 bit14 支路 `0x888A2`；定位 Task 1 `0x8155A` bit3 启动门断在默认哑字节通不过 `0x8E6C4` 加和校验；外部 socket 发合法加和帧（`0x08` 载荷+`0x98` 校验）使 `T6A` 8/8 组执行 `sta_tsk(6,3)` 并返回，而默认字节与全零有效帧双负对照全 0；cmd `0x0E`/`0x1F`/Task 2 仍全 0，P1 仍 OPEN（14 PASS） | [`r259_checksum_valid_uart1_frames_task1_task6_gate.md`](results/analysis/r259_checksum_valid_uart1_frames_task1_task6_gate.md) |
| R258 | 纯只读闭包 bit13/`[0x41B0E]` 上游：`0xAD0B0` 以 `[0x41A5E]` 为位索引，仅 cmd `0x0D` 置 `[0x3F8D1]` bit5；`0xE6908` entry 13 是 `[0x41B0E]` 唯一 1B payload 写者，与 entry 14（`0x41B0F..0x41B11`）对应自然宽 stw 未写缺口；90 s 运行 `0xAD0B0`/`0xAD0CA` 30 次无索引 13、`0x41B0E` 非启动写 0，纯函数反事实须 cmd `0x0D`+payload bit6/7 才置 bit14（13 PASS） | [r258_cmd0d_table_entry_bit13_gate_closure.md](results/analysis/r258_cmd0d_table_entry_bit13_gate_closure.md) |
| R255 | 纯只读闭环晚期 UART1 外部字节在 FCR0 窗口中的损耗：socket 字节零丢失、RX IRQ 零 CPU 丢弃、每次 `vec 0x23` 均发生在 `FCR0.FE1=1`；早期回调 `0xA6938` 写 `FCR0=0` 关窗使前 2 对晚期字节被 `0x8EBA0` 的 FCL 冲刷，仅 4 对有效唤醒 Task 4 4 次后字节源耗尽卡第 5 次 `wai_flg`；推迟/加密外部字节对可将 Task 4 唤醒与 `0x9DAAA` 批次推到 8/11 次，但 cmd `0x0E`/`0x1F` 与 Task 2 仍全 0（14 PASS） | [`r255_uart1_fcr0_window_late_rx_loss.md`](results/analysis/r255_uart1_fcr0_window_late_rx_loss.md) |
| R254 | 默认关独立 P6 定时器 `D300_A_EXTINT_DRV_P6_HALF_US` 落地并闭包 INT2 两阶段回调 `P62` 相反相位门控：`P62=1` 才配 `0x8E780`、`0x8E87E` 在 `P62=1` 早返回而 `P62=0` 才装 `0x8E91A`、`0x8E91A` 需 `P62=1` 才置 `flag7 0x2000`；反事实 `P6_MASK=0` 下 `0x8E780/0x8E87E/vec 0x12` 全 0，独立 P6 模型推进到 `0x8E780=4`/`0x8E87E=1`/`vec 0x12=1`，但 `0x8E91A/0x8E954/0x8E958` 仍 0（11 PASS） | [`r254_extint_p6_gate_and_int2_callback_phase.md`](results/analysis/r254_extint_p6_gate_and_int2_callback_phase.md) |
| R252 | `P63` 外部引脚单比特门控实证：R251 `EXTINT` 模型下 `P63=1` 使 A UART3 TX 严格 0 字节、`0xAD212` 0 次；闭包 `0xAD58E` 三模式（mode2 清槽写 0 无视 `r6`）与 `PB3`/`P63` 原语；持续 `TICK2` `INT3` 脉冲反事实救活 A/B 字节链至 >0.97 步比但暴露 98.64% 空槽落哑与末端命令源 `[0x41952]` 全 0 回显饥饿，`cmd 0x0E`/`0x1F`/Task 2 仍 0（14 PASS） | [`r252_int3_pin_gate_and_cmd_source_starvation.md`](results/analysis/r252_int3_pin_gate_and_cmd_source_starvation.md) |
| R251 | 默认关 `D300_A_EXTINT=1` 落地 FR60 低页 GPIO 端口 6/B（`PDR6/DDR6/PFR6`、`PDRB/DDRB/PFRB`）与外部中断 `EIRR0/ENIR0/ELVR0` 模型：PDR 读按 DDR 逐位选择锁存/外部引脚（启动态 `P63=0/1→0x02/0x0A`），ELVR0 大端四模式、EIRR0 W0C、ENIR0 门控；17 条真实 MMIO 设备自检全 PASS，真实 `d300-a` 启动观测 6 个端口首写 `02/92/64/08/08/02`，默认关/仅 SELFTEST 0 行；不接自然信号源、不注入中断，P1 仍 OPEN（23 PASS） | [`r251_extint_gpio_model.md`](results/analysis/r251_extint_gpio_model.md) |
| R250 | 手册+固件+`stw`/`dumpmem` 闭环低 4K 身份与 `vec 0x13` 替身源：`[0x06]`=`PDR6` 且 bit3 `P63` 为外部输入脚（`DDR6=0x92`）；`0x40/0x41/0x43`=`EIRR0/ENIR0/ELVR0`，更正 `vec 0x13` 为外部中断 `INT3` 而非 UART3 TX，实测 `vec 0x13` 100% 来自 UART3 TX/TICK2 两合成替身（`479+6=485`）；关替身反事实 `0xAD212` 归零、B `b_count` 508→153；Tick 钩子 7221 次测 `P61=0` 不启 `sta_tsk(6,0)`（14 PASS） | [`r250_pdr6_gpio_and_int3_external_irq_model_gap.md`](results/analysis/r250_pdr6_gpio_and_int3_external_irq_model_gap.md) |
| R249 | 闭环 `0xACAFE` 末段空转原因：bit7==0 轮询 46/46 有挂起工作进恢复分支但 46/46 被拒于第一内门 `[0x06].bit3==1`（`r4` 全 0，`0x06` 为无设备覆盖纯 RAM 且 0.92% 步比后恒 `0x00`）；定时链 77==77==75+2 零丢失、槽写与装填 1:1，`0xAD430` 装 352 次周期 3 却 0 次执行（单定时器抢占）（14 PASS） | [`r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md`](results/analysis/r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md) |
| R248 | 默认关 `D300_A_BSM_CONFORM=1` 依 AN205373 确证 BSDC 双向变化点扫描、BSD1 保存/恢复与 BSRR/BSD1 大端字节视图；11 项设备级自检、探针 22 PASS | [`r248_bsm_change_restore_conform.md`](results/analysis/r248_bsm_change_restore_conform.md) |
| R247 | 闭环 A UART3 TX 停摆与桥接 `spi` 锁存的跨机循环死锁：活跃期字节/中断零丢失；纠正 `0xACBDA` 是自清 `[0x3F028]` 而非装 `0xAD74C`；`stw`+`reglog` 证明恢复定时器 `0xAD4F4` 在最后重启 Task 8 后孤立武装 `0xACBDA` 等不到的 TX IRQ；`spi_clock_ms=20` 主动补拍反事实仍早停（14 PASS） | [`r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md`](results/analysis/r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md) |
| R246 | 闭环 B 侧不发 `cmd 0x0E`/`0x1F` 的末段机制：B 命令表 `0x1BC020` 与 A 命令字节同编号，`slot_idx` 由 A 回字节或 B 自发字节选定；B 槽队列仅启动 0.43% 入队后枯竭成空表（5 个运行期入队点全 0），`slot_idx` 25 次选定不含 `0x0E`/`0x1F`、两条命令完成回调全 0（14 PASS） | [`r246_b_cmd_slot_selector_queue_starvation.md`](results/analysis/r246_b_cmd_slot_selector_queue_starvation.md) |
| R245 | 默认关 `D300_A_UART_SYNC_SCK=1` UART1 CSIO/FBYTE 帧预算与 SCK 脉冲/双沿诊断：FSEL→TX FIFO/FE/FBYTE、5–9 位宽、显式 SCR:MS 配对；16/16 自检、14 PASS | [`r245_uart1_sync_sck_fbyte.md`](results/analysis/r245_uart1_sync_sck_fbyte.md) |
| R244 | 更正 R243 Task 8 永睡模型：Task 8（`0xACC32`）为一次性任务，29 次激活均醒来并 `ext_tsk`（29/29/29），静止因重启 bit7 接力断开；`vec 0x24` 零丢中断、`[0x3F078]` 固件自关；B 卡 stage 1 `twai_flg` 超时且发送字节恒 0（14 PASS） | [`r244_task8_oneshot_restart_and_ipc_quiescence.md`](results/analysis/r244_task8_oneshot_restart_and_ipc_quiescence.md) |
| R243 | 闭合 Task 2 三条正常 `sta_tsk(2,0)` 门控（SPI cmd `0x0E`/`0x1F` 与 UART0 `'G'`→`0x89B60` 解铃）；查明上游 A 侧 Task 8 因唯一活跃 `wup_tsk(8)` 源停发而永睡、B 卡 `st=1`/`st=0x14` 超时重试环（14 PASS） | [`r243_task2_normal_start_gates_spi_t8_quiescence.md`](results/analysis/r243_task2_normal_start_gates_spi_t8_quiescence.md) |
| R242 | 默认关 `D300_A_UART_FRIIE_TIMELINE=1` UART1 FRIIE 连续事件时间线：粘滞 RDRF/7–8 时钟/空读清位/FCR 复位；18/18 自检、14 PASS | [`r242_uart1_friie_event_timeline.md`](results/analysis/r242_uart1_friie_event_timeline.md) |
| R235 | 闭合 `flag4 0x2000` 7 写者归属 Task 6 私有代码（无回调槽指针），标准底座 40 s 全 0、诊断反事实仅 `0xA6CAA` 命中（10 PASS） | [`r235_flag4_2000_writer_task6_gate_closure.md`](results/analysis/r235_flag4_2000_writer_task6_gate_closure.md) |
| R241 | 澄清 `[0x3F0EA].bit3` 特殊模式属性并证 Task 1 `sys_ext_tsk` 正常退出；新拉起 Task 10/Task 9 使 writer1 `flag10` 等待高频唤醒并冲过 `[0x44C90].bit1` 门（14 PASS） | [`r241_bootstrap_exit_writer1_flag10_bit1_activation.md`](results/analysis/r241_bootstrap_exit_writer1_flag10_bit1_activation.md) |
| R240 | 闭合 Task 1⇄Task 4 门铃与 UART1 换槽/消抖时序链：外部晚期 UART1 字节+latch 模型下 Task 1 首次到达 `0x8199A` 并执行 `sta_tsk(10,0)`/`sta_tsk(9,0x101)`，新门 `[0x3F0EA].bit3`（14 PASS） | [`r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md`](results/analysis/r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md) |
| R239 | 默认关 `D300_A_FRT_BE_LATCH=1` 双通道 pending/应答契约落地：Task 6 `0x780` 唤醒、Task 1 走完 `0x81400` 并越过 G6，新卡点 `0x8C79C wai_flg(1,0x8000,2)`（14 PASS） | [`r239_frtbe_latch_model_task1_post_g6_advance.md`](results/analysis/r239_frtbe_latch_model_task1_post_g6_advance.md) |
| R238 | 定性 `[0xB1]` 为 FRT 通道 A/B 状态控制字节（bit6/bit7 为硬件 pending、ISR 自清）；查出 R208 `FRT_BE` 武装位错挂 `0xAB` 且不写事件位（14 PASS） | [`r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md`](results/analysis/r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md) |
| R237 | Task 6 `0x780` 全部 9 写点归属与槽预装常驻排除；上游纯收敛 vec `0x25`/`vec 0x11`/`[0xB1]` bit6/bit7（14 PASS） | [`r237_task6_780_producers_slot_arming_and_gates.md`](results/analysis/r237_task6_780_producers_slot_arming_and_gates.md) |
| R236 | 闭合 Task 5 `slp_tsk` 7 次睡眠唤醒链；证桥接默认 `D300_A_D592=1` 才是唤醒源，关之 Task 5/Task 1 均不醒（14 PASS） | [`r236_task5_slp_tsk_d592_timer_source.md`](results/analysis/r236_task5_slp_tsk_d592_timer_source.md) |
| R234 | 勘误 R225：`0x81490` 经 Task 5 邮箱转发自然唤醒返回（`0x81492` 实证），新卡点 `0x81622 wai_flg(4,0x2000,2)`（14 PASS） | [`r234_task5_mailbox1_flag3_wakeup_downstream.md`](results/analysis/r234_task5_mailbox1_flag3_wakeup_downstream.md) |
| R233 | 默认关 `D300_A_UART_RXFIFO_OVF=1` UART1 RX FIFO 64B 排队/溢出/ORE 模型（15 PASS） | [`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md) |
| R232 | 穷举 `[0x3F048]` 全 6 写点与开机回调 `0x88A96` 双路消费，确认自锁完整（5 PASS） | [`r232_uart0_boot_cb_88a96_slot_writer_enum.md`](results/analysis/r232_uart0_boot_cb_88a96_slot_writer_enum.md) |
| R231 | 闭合 `[0x3F048]` 与 `[0x3FE6A]` bit5/bit3/`'G'` 三节点自锁闭环（6 PASS） | [`r231_uart0_slot_selflock_3fe6a_closure.md`](results/analysis/r231_uart0_slot_selflock_3fe6a_closure.md) |
| R230 | 闭合分派索引 `[0x41A5E]` 4 处 `stb` 写者与 UART3 RX 首字节直连（14 PASS） | [`r230_41a5e_idx_writer_closure.md`](results/analysis/r230_41a5e_idx_writer_closure.md) |
| R229 | 落地默认关 `D300_A_UART0_IRQ=1`→vec `0x1B` 接线与外部 `"SS"` 注入对照（8 PASS） | [`r229_uart0_irq_vec1b_external_ss_closure.md`](results/analysis/r229_uart0_irq_vec1b_external_ss_closure.md) |
| R228–R225 | UART0/UART3 建模差异审计；核验 4 处 `sta_tsk(2,0)`、Task 1 `0x8133A` 的 `wai_flg(3,0x2000,2)`（R234 勘误：已唤醒返回，真卡点移至 `0x81622`） | [`results/analysis/README.md`](results/analysis/README.md) |
| R223 / R218 | 闭合 `sta_tsk(2,0)` 回调分派器 `[0x3F15C]`/`0xE6908` 与 `0xE3CE4` "ES" 描述符激活链 | [`r223_task2_sta_dispatch_closure.md`](results/analysis/r223_task2_sta_dispatch_closure.md)、[`r218_e3ce0_dispatcher_activation.md`](results/analysis/r218_e3ce0_dispatcher_activation.md) |
| R219–R221 | `flag1 0x4000` 3 写者纯底座全 0（勘误 R170）；`0xAD430` 槽窗口；R221 证 vec `0x19` 来自诊断 RLT50 | [`r221_vec19_rlt50_diagnostic_source_erratum.md`](results/analysis/r221_vec19_rlt50_diagnostic_source_erratum.md) |

**文档分工与每轮整理（README 不随轮次膨胀）**：README 只维护概览状态、使用说明与入口；活跃问题与勘误见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)，逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)（早期记录已归档至 `docs/archive/`，索引见 [`docs/README.md`](docs/README.md)），全部 **411 篇**专题报告索引见 [`results/analysis/README.md`](results/analysis/README.md)（逐轮索引为 `round-index-r28-r198.md` 与 `round-index-r199-r222.md`，主索引另留最近轮次速查）。定时任务每轮按 [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) 整理文档并运行 `audit_docs.py`（活跃文档 ≤100 KB、0 断链），**不跑全量 `gate_all.sh`**。

## 快速开始

### 1. 构建（WSL2 / Linux，建议在 ext4 文件系统上编译）

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # 浅克隆 QEMU v8.2.9，注入 fr-softmmu 目标并以 ninja -Werror 构建
bash tools/wsl_smoke.sh           # A 段烟雾测试
```

> 无桌面/容器构建用 `bash tools/wsl_build.sh --headless`；从 Windows Git Bash 调 `wsl.exe` 先执行 `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`。手动构建步骤与踩坑见 [qemu-fr/README.md](qemu-fr/README.md)、[`BUILD.md`](BUILD.md)。

### 2. 启动可操作 Web 界面

**Windows 一键启动**：双击根目录 [start-d300.bat](start-d300.bat)（在 WSL 后台启动 `d300-b` VNC + live-cmd 会话并打开 `http://127.0.0.1:8765/`）；`start-d300.bat 2` 换显示号，`start-d300.bat stop` 停止。

**手动启动（双终端）**：

```bash
# 终端 1（WSL）：真实固件 + VNC + live-cmd 操作通道
bash qemu-fr/tools/run-ui.sh --op --n 1
# 终端 2（Windows 或 WSL；浏览器模式不依赖 Pillow）
python qemu-fr/tools/d300_view.py --op --port 5901
# 浏览器打开 http://127.0.0.1:8765/
```

- **菜单操作机制**：`playlist` 后按 `MENU` 进入相机菜单，`↑/↓` 选择、`OK`/`▶` 进入、`BACK`/`◀`/`MENU` 退出。按键是 `SCREEN` 伪命令切换固件真实菜单上下文并触发固件自身重绘（**非物理按键事件注入**，像素由固件绘制）；映射在 `qemu-fr/tools/op_keymap.json`（71 状态 / 768 绑定，说明书对照见 [`menu_pdf_check.md`](results/analysis/menu_pdf_check.md)）。
- **相机 HUD**：点「相机 HUD」、按 `Tab` 或访问 `?hud=1` 叠加 30 键相机/镜头模拟面板（曝光、EV100、白平衡、AF、闪光、4 款镜头预设等）；关闭后固件画面逐像素不变。

### 3. 运行验收与静态审计

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B 黄金快照 35/35 逐位比对
bash tools/parity_checkpoints.sh    # 沿途 13 个检查点回归
bash tools/parity_mnem.sh           # 指令分布验收（A 45/45, B 55/55）
bash tools/parity_audit.sh          # 未映射读 / 未实现指令审计
bash tools/gate_all.sh              # 71 维全量验收（可用 GATE_JOBS/GATE_INNER_JOBS 并行提速）
python3 tools/audit_assertions.py tools   # 探针恒真断言静态审计
python3 tools/audit_docs.py         # 文档断链 / 体积 / 标题审计
python3 tools/check_upload_rules.py --mode head  # 上传规则校验（同步 README + 禁本地路径）
```

## 机器模型与目录结构

| 项目 | `d300-a` | `d300-b` |
| --- | --- | --- |
| 角色 | IO 协处理器 | 主控 |
| 固件 | `A3000111.bin`（524,290 字节） | `B3000111.bin`（7MB；仓库另含修改版 1.12B `B3000112.bin`） |
| ROM | `0x00080000` 起 512KB+2 | `0x00040000` 起 7MB（`D300_FLASH=1` 时整颗 8MB 可写模型，含上 1MB 记录区 `0x740000..0x840000`） |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| 额外窗口 | — | `0x68000000` 内核对象区、`0x9F800000` 任务栈区、`0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| 复位入口 | `0x000FC000` | `0x00040000` |
| 黄金基准 | 43,445 步 @ `0x000FE50C` | 191,519 步 @ `0x000407D8` |

```text
Nikon-D300-QEMU/
├── qemu-fr/                 # 核心：QEMU fr-softmmu 目标（唯一运行时）
│   ├── target/fr/           # CPU / TCG 翻译 / helper（Round 265 拆出 fr_live_cmd.c、fr_irq.c）/ 自动生成 decodetree
│   ├── hw/fr/               # nikon_d300.c + Round 265 拆出的 d300_a_uart/d300_a_frt_be/d300_a_misc_devs/d300_a_rlt50/d300_b_tick48/d300_clk_misc 与 ui/cam/lcd/expeed/ser50/dual60/disp 等
│   ├── configs/             # targets 与 devices 配置
│   ├── tools/               # 构建、差分、探针、UI 与 Web 控制台脚本（清单见 docs/tools-inventory.md）
│   ├── tests/golden/        # Oracle 产出的黄金快照（d300-a / d300-b）
│   └── docs/                # 工程与逆向专题文档（含 device-env-vars.md / tools-inventory.md）
├── emu/                     # 历史原型 / 只读 Oracle（fr30.cpu, fr_emu.py, frbox/）
├── data/                    # 固件镜像与资料（firmware-archive/ 收藏 D300 v1.02–v1.11 全版本固件）
├── docs/                    # 跨阶段专题、规范与逐轮进展日志（progress-log.md）及历史归档
├── results/                 # 417 篇专题报告、屏幕画廊与探测产物（analysis/、ptp/、realos/ 等）
├── start-d300.bat           # Windows 一键启动脚本
├── KNOWN_ISSUES.md          # 已知问题与 P1/P2 缺口清单
└── BUILD.md                 # 当前构建入口 + 早期 Python 线历史说明
```

## 移植阶段与实测状态

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **1 骨架** | `fr-softmmu` 目标、寄存器模型、三棵 decodetree、`-M d300-a/b` 映射、`-Werror` 编译 | **已完成**（零警告） |
| **2 语义** | 延迟槽、CCR、换栈、EIT 及全部 168 条编码 | **已完成**：A 43,445 步、B 191,519 步 **35/35 逐位一致**；检查点 **13/13**；指令分布 A **45/45**、B **55/55**；逐条 PC 序列零差异 |
| **3 外设** | ROM 只读、中断注入、调度器、串口、dual60、CF/IDE + FR30 DMAC、EXPEED、LCD、Flash | **进行中**：主链路有定向回归（中断 12/12、CF/IDE+DMAC 52 项、FAT32 64 项、升级 12 项、Flash 98 项、按键 84 项等）；`gate_all.sh` **71 维全绿（0 SKIP / 0 失败）**；A↔B 高阶协议命令的完整自然闭环仍见 P1 |
| **4 屏显** | `d300-ui` 菜单文本/帮助表 + `vram` 真帧缓冲镜像 + Web 控制台 + 相机 HUD | **已完成**：6/6 菜单文本与 Oracle 0 差异、79 条帮助链接；`0x1FB206` 渲染 **180 个真实上下文** 640×480 8bpp 屏幕 |

性能参考：关闭 `-d` / `trace-insn` 时 B 段约 **4M 步/秒**（日志写盘是造成早期“3–4M 步上限”的原因）。

## 自然启动与常用调试属性

### 推荐自然启动组合（`d300-b`，18/29 任务）

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

10M 步内可由 `qemu-fr/tools/probe_natural_boot_18.sh` 验证：`FR-SER50` ch0 收 `0x2000` 并读回事件字节 `0x6B000034→0x01`、`FR-DUAL60` 双通道初始化 `+0x100→0x8C`、`FR-DISP` 调度 ≥1100 次（实测 1,133 次）、内核 RAM 18 个任务活跃。

### 常用调试属性（不改 QEMU 核心）

```bash
-global fr-cpu.dump-at=0x000fe50c        # 到达指定 PC 导出 35 字段快照并退出
-global fr-cpu.dump-at-step=20000        # 按已执行指令数停机
-global fr-cpu.trace-insn=2000           # 输出逐指令 "step pc" 轨迹（需 -d/-D 日志文件）
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc 仅在已执行步数 ≥ N 后触发
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # 多步串行调用（; 分隔）
```

> **全部外设环境变量（`D300_*` 默认全关，保证 35/35 黄金路径不变）**与完整调试属性见 [`device-env-vars.md`](qemu-fr/docs/device-env-vars.md)（[English](qemu-fr/docs/device-env-vars.en.md)）；完整工具清单见 [`tools-inventory.md`](qemu-fr/docs/tools-inventory.md)。

## 关键逆向结论

### 显示子系统与帧缓冲（`0x40040000` / `0x9F3E2B20`）

- **早期启动不主动画帧**：10M 步自然启动内 CPU 不往 `0x9F3E2B20` 写 640×480 帧缓冲；调用 UI 入口 `0x1FB206` 配合真实上下文（已扫出 180 个）运行 12M 步后，固件写入真实 640×480 8bpp 画面，`d300-ui` `vram` 模式可直接镜像。
- 显示控制器由 `0x14C07E` 写 270 笔 / 266 个地址初始化（`+0x14/+0x16` = 640×480）；`reglog` 需配合 `-d unimp -D` 输出。详见 [`display-controller.md`](qemu-fr/docs/display-controller.md)。

### CF/IDE 控制器与 FR30 片上 DMAC（`0x60000000` + `0x0DC0`）

- D300 只有**一个 CF 卡槽**（`0x60000000`，`0x4000` B，`D300_CF_IMG` 挂载；`0x61000000` 为未接线第二窗口，恒报空槽 `+0x100=0x80`）；状态寄存器 `+0x103` W1C、使能 `+0x10A` bit0（→ vec `0x2C`），ATA taskfile 在 `+0x2000..+0x200E`（I/O 别名 `+0x0200`）。
- 片上 DMAC 通道在 `0x0DC0`/`0x0DE0`（每通道 `0x20` B），完成置 TC `0x2000` + `+0x103` bit5 并请求 `vec 0x3C`/`0x3D`。`D300_CF` 默认关闭。

### 真机 PTP 探测（Bootloader 边界）

设备自报 PTP 1.0 **44 命令 / 13 事件 / 21 属性**（与 `0x16BC7E` 构造函数遍历一致）；静态表 `0x1CADB0`（16 条）不在能力表内、真机直接 stall；无读内存命令，故 Bootloader 区 `0x0–0x3FFFF` 无法经 USB-PTP 读取。详见 [`ptp_probe_report.md`](results/ptp/ptp_probe_report.md)。

## 文档索引

| 位置 | 放什么 | 从哪里开始看 |
| --- | --- | --- |
| [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | 当前基线、P1/P2 活跃缺口与历史勘误 | §一.1 P1 主链与开放子项 |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | 工程交接、环境变量全表、工具清单与逆向专题 | [`device-env-vars.md`](qemu-fr/docs/device-env-vars.md) · [`tools-inventory.md`](qemu-fr/docs/tools-inventory.md) · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | 跨阶段专题、上传规定与逐轮进展日志（含 `archive/` 归档） | [`progress-log.md`](docs/progress-log.md) · [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md)（每次上传必改 README + 禁本地路径） |
| [`results/analysis/`](results/analysis/README.md) | **417 篇专题报告**、主题索引 + [屏幕画廊](results/analysis/ui_gallery.html)（243 张 PNG）+ `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) |
| [`results/`](results/README.md) / 根目录 | 真机 PTP 探测与 RealOS 统计；构建与固件说明 | [`BUILD.md`](BUILD.md) · [`data/README.md`](data/README.md) · [`emu/NOTICE.md`](emu/NOTICE.md) |

## 合规与延伸阅读

- `data/B3000112.bin` 为 **D300 1.12B 修改版固件**（64GB FAT32 修复 v3，SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`），发布页：[D300 1.12b - 64GB FAT32 patch v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)；说明见 [data/README.md](data/README.md)。
- `data/A3000111.bin`、`data/B3000111.bin` 为尼康固件镜像（提交 `8cdb101` 引入，仅用于兼容性分析，对外分发前须移除）；`data/*.bin` 仅供本地 QEMU 探针与回归研究，不提供分发许可保证。`emu/fr30.cpu`、`emu/fr30-opc.c` 来自 GNU binutils（GPLv3，见 [emu/NOTICE.md](emu/NOTICE.md)）。
- 延伸阅读：[qemu-fr/README.md](qemu-fr/README.md)（阶段 1/2 细节）· [`display-controller.md`](qemu-fr/docs/display-controller.md) · [`gate-and-boot-stub.md`](qemu-fr/docs/gate-and-boot-stub.md) · [`d300-open-source-references.md`](docs/d300-open-source-references.md)（外部开源参考汇总）。
