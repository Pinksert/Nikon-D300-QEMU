# Nikon D300 固件模拟器 · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-当前文档-red?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-README-blue?style=for-the-badge" alt="English"></a>
</p>

> **唯一运行时为 QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）**，支持 Nikon D300 A/B 两段大端序固件（`-M d300-a` / `-M d300-b`）。早期纯 Python 实现 `emu/frbox` 仅保留为**只读 Oracle**，用于生成黄金快照与校验基准。

| 维度 | 现状（2026-12-30，Round 197，接续 R196/R195/R194/R193/R192/R191/R190/R189/R188/R186/R184/R185） |
| --- | --- |
| 指令与语义 | 168/168 编码覆盖；A/B 黄金快照 **35/35 逐位一致**；检查点 **13/13**；逐条 PC 序列零差异 |
| 固件升级链路 | 无 ROM 替身整链跑通（`0x17AC50` → 记录区落盘 → 主升级 → 改写镜像），故障/掉电/负路径/时序 profile 均有回归 |
| 屏显与操作 | 180 个真实固件上下文 640×480 8bpp 屏幕；Web 控制台 + live-cmd 菜单映射（71 状态 / 768 绑定）；[屏幕画廊](results/analysis/ui_gallery.html) |
| 双机 IPC 与协议 | A↔B 确认为 **1 字节全双工 SPI 移位寄存器**；`cmd 0x02` 双固件自然通过（零合成字节，`D300_A_UART3_TX_ANY_RX=1`）；已作为 `--spi-duplex` 合入 `d300_ab_bridge.py` 并持续供时钟，B 侧 TX poll/响应与 A 侧长度门/校验门均动态闭环 |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维中 71 通过，0 SKIP，0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`）；`audit_assertions.py` 审计 **359 个已提交探针 0 FAIL / 76 条既有 WARN** |
| 复位与兼容性 | A 侧 `D300_A_D592` / `D300_A_D582` / `D300_A_DMA208` 补齐 `qemu_register_reset`（取消定时器/挂起 IRQ 并清 `regs`/`pending`/`fired`）；`probe_r147` 修复 Python 3.11 f-string 语法（全仓 0 处 PEP 701 嵌套） |
| 代码审查与 B tick 模型 | R185 完成全代码静态/针对性审查（494 个 `.py` 编译 0 失败、130/130 `.sh` `bash -n` 通过、C 危险函数 0 命中、`-Werror` 编译通过、`probe_reset_devices.py` 26/26 PASS），修复 `audit_boundaries.py` 跨盘 `--json` 崩溃、补齐 `D300_GDB_TIMEOUT` 等文档、加固 `GATE_CACHE`（补 `emu/*.py` 哈希 + 原子 `mv` 写入）并清理死代码/无效转义（详见 [`code_review_r185_all.md`](results/analysis/code_review_r185_all.md)）。新增默认关 B 侧低页 `0x48..0x4F` 最小周期事件源模型 `D300_B_TICK48`（固件写 `[0x4E]=0x1B` 武装、ISR 写 `0x1A` 应答不拆周期、写 `0x00` 停表、自带复位；默认关不建窗口逐字节不变；周期为显式模型参数默认 5000 us，KI#191 真机频率/身份未证，详见 [`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)） |
| P1 联动前沿 | `[0x456D7]` 纠正为 `stacd & 0x0F` 四路分派（`==4→set_flg(6,0x80)`、`0xB→0x40`、`1→0x100`、`2→0x20`、全不等旁路），唯一立即数武装点 `0x0AC9AA sta_tsk(7,0x24)` 自然执行 `0xAA160 set_flg(6,0x80)`（2/2 复现），Task1 `0x8193C`（`0x11`）只走 `0x100`；Task4 `0x8C562`/`0x8C600` 第 3 次写仍依赖 R159 延迟 UART1 注入（[`r173_task7_flag6_80_stacd_gate.md`](results/analysis/r173_task7_flag6_80_stacd_gate.md)）。R174 收敛 `flag6 0x1000` 自然生产者为 `0x08144E`/`0x0AA1EA`，Task4 两次调 `0xAC930` 清除 bit7=`0x80` 保留 bit12（R176 纠正） 再经 `0xAC996 pol_flg` 武装 `0x0AC9AA`（[`r174_flag6_1000_producer_gate.md`](results/analysis/r174_flag6_1000_producer_gate.md)）；R175 纠正 `0xAC930` 的 `btsth` 掩码为 `0x10/0x20/0x80` 并证 `[0x3FAF0/1]`/`[0x3F7A1]` 恒 0、非硬件锁存，`pol_flg` 分支自然可达（[`r175_ac930_gate_masks_writers.md`](results/analysis/r175_ac930_gate_masks_writers.md)）；R176 纠正 `clr_flg` 为保留掩码（`flg & clrptn`），`0xAC942` 是全镜像唯一 `flag6 0x80` 清除点，剩余自然缺口收敛为清除后由 `0xAA160` 重武装的脉冲窗口（[`r176_flag6_80_clear_rearm_pulse.md`](results/analysis/r176_flag6_80_clear_rearm_pulse.md)）；R177 以 flag6 模式字 `0x45C90` 单运行 stw 闭合清除→重武装脉冲，证 bit7 置位后长窗持续为 1 并补齐 TA_CLR 整体清零路径（[`r177_flag6_mode_word_pulse.md`](results/analysis/r177_flag6_mode_word_pulse.md)）；R178 并列量化 `flag6 0x80` 长窗与 `flag7 0x2000` 缺失，把 Task1 后续链的中间门全闭环、唯一自然阻塞收敛为安装后 UART1 RX 后续字节自然源（[`r178_flag6_80_vs_flag7_2000_task4_gate.md`](results/analysis/r178_flag6_80_vs_flag7_2000_task4_gate.md)）；R180 证 B 侧 vec `0x18` 固件配置完整、唯一自然阻塞为 QEMU B 模型硬件定时器缺口（[`r180_b_vec18_icr08_source_audit.md`](results/analysis/r180_b_vec18_icr08_source_audit.md)）；R181 新增默认关 `fr-cpu.reglog-on-pc2` 双 PC 采样属性，4/4 同运行 `0xAC942`→`0xAA160` 顺序稳定并互证内核 `0xFEDD6/0xFEEA4/0xFED42` 写序列（[`r181_flag6_80_same_run_rearm.md`](results/analysis/r181_flag6_80_same_run_rearm.md)）；R182 精炼 Task6/vec `0x25` 缺口为 `[0x560]` bit3 外部置位源（`0xA93AE` 须 `&0x08` 才置 `flag4 0x400`，A 固件无 bit3/bit4 置位者，[`r182_a_560_bit3_vec25_gate.md`](results/analysis/r182_a_560_bit3_vec25_gate.md)）；R183 纠正 R153 把 `0xAEBC4`/`0xAEC84`/`0xAED1E` 称为「flag10 `0x4400` 投递分支」：全镜像实为 5 处并列 `wai_flg(10,0x4400,2)` 等待者，RealOS `mode=2` 为 OR 等待，`0xAF648 0x4000` 3/3 自然满足、`0xAF7B6 0x0400` 为清零后独立第二窗，两窗互斥且从无 `0x4400` 同时置位，排除 AND 共存假设并把 writer1 缺口收敛至上游 `[0x44C92]` bit7 / `[0x3F3FE]` bit1 门（[`r183_writer1_flag10_4400_or_wait.md`](results/analysis/r183_writer1_flag10_4400_or_wait.md)）；R184 以默认关 `fr-cpu.reglog-on-pc3` 完成 writer1 三门同运行采样：静态闭包与 60 s×3 证 `[0x44C90]` bit1 无置位写者、运行期恒 0，`[0x3F3FE]` bit1 setter `0xAF376`/`0xAF76A` 本次 3/3 未触发使 `0xADEDE` 门失败、`0xADEE8` 全 0，writer1 自然阻塞收敛为两层（[`r184_writer1_gate_bit1_44c90_audit.md`](results/analysis/r184_writer1_gate_bit1_44c90_audit.md)）；R185 落地默认关 B 侧 `0x48/0x4E` MMIO 契约周期模型 `D300_B_TICK48`（勘误 R180：ISR `0x04047A dmovh dir9=0x27` 实为写 `[0x4E]=0x1A` MMIO 应答而非「无应答」，且补引 V54 `dev_tick18` 与 `fr-cpu.tick-every` 既有设施），不开 `D300_TIMER_TICK`/`D300_CF` 即可由固件写 `0x1B` 自然驱动 `vec 0x18`→ISR `0x1A` 应答→64 位 tick 计数递增→Task17 `0x019EAA6` `cmd09`（探针 9 PASS / 0 FAIL，周期为模型参数，KI#191 真机器件/频率仍 OPEN，见 [`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)）与全代码审查（[`code_review_r185_all.md`](results/analysis/code_review_r185_all.md)）；R170 确认 G6 自然写者 `0xAF6B6` 与 `0x81960→0x8C79C`；R191 裁决 R153/R184 关于 `[0x3F3FE]` bit1 的冲突：g4b 底座 60 s×3 中 1/3 自然出现 `0xAF376` 置位→`0xAF432` 清零脉冲，但 8,094 次 `0xADEDA` 检查点 bit1 全 0 且 3/3 `0xAF648 flag10 0x4000` 早于脉冲，R153 13 次脉冲为强诊断底座产物（`0xADED0` 0 命中），前门阻塞性质由「无自然写者」修正为「稀疏脉冲与检查窗错开」（[`r191_writer1_3f3fe_bit1_pulse_window.md`](results/analysis/r191_writer1_3f3fe_bit1_pulse_window.md)） |
| P2 外设边界 | DIM `IOS[0]`↔ICR vec `0x3F` 级别源交叉联动（默认关 `D300_A_DIM_ICR_LINK=1`/`D300_A_DIM_ICR_LINK_SELFTEST=1`，须配 `D300_A_DIM=1`+`D300_ICR=1`+`D300_ICU_ICR_LEVELS=1`）：4 条 live 样例（ICR23=23/ICR47=30/禁用/0x0F→16）+ 自然固件 IOS=1/0 与关闭 LINK 对照全 PASS（[`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)） |
| 验收提速 | `gate_all.sh` 保持 `GATE_JOBS=1`/`GATE_INNER_JOBS=1` 与原 71 维顺序/判据兼容，支持 `SKIP_SLOW`、`GATE_TIER_FILTER`、逐维耗时、`GATE_SLOWEST (Top 10)`、LPT Top 10 优先派发与默认关 `GATE_FAIL_FAST`/`GATE_CACHE`/`GATE_DIFF_FILTER`（`GATE_CACHE` 键含 QEMU+固件+全部 `tools` 脚本+`emu/*.py` 与 `emu/frbox/*.py`+`D300_*` 环境变量+命令行，缓存文件经 `mv` 原子写入，已实测改单个 `.py` 即失效、同命令二次调用命中）。已消除 `fw_full`/`fw_faults` 固定 socket 冲突并用进程组/自身 cmdline 检查替代 4 处全局 QEMU 进程数断言，移除 `flock` 互斥；按键三探针接入 `GATE_INNER_JOBS` 内层并发池（独立端口+临时目录，跨进程端口分配加文件锁）。12 核实测：`GATE_JOBS=12` **328 s / 71 全绿**、`GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s / 71 全绿**（较前 396 s 提速 23%、较串行 ~1642 s 约 5.4×；（`GATE_INNER_JOBS=3` 过订阅出现 flaky）。R186 从 `d300_gate_opt_bundle_a0d5531.zip` 选择性合入非冲突项：`多上下文真实屏幕` 入并行池、`OUTER_JOBS=ceil(GATE_JOBS/GATE_INNER_JOBS)` 外层折算、`wait -n` 即时补位、`GATE_DIFF_FILTER=1` 底层改动回退全量、`GATE_LPT_ORDER` 补 `固件升级负路径`；拒绝与后续决策相反的 `run_guard` 回退、`fw_full` `flock` 与 `GATE_BASE_HASH` 缩窄（见 [`r186_gate_opt_bundle_selective_adoption.md`](results/analysis/r186_gate_opt_bundle_selective_adoption.md)） |
| 持续维护 | 无限次定时任务（每 1 小时）按 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §六 定向推进 P1 单缺口取证、文档/基线同步与闸门优化静态核验（**不跑全量 `gate_all.sh`**），通过 `audit_assertions.py`/`audit_boundaries.py`/`check_upload_rules.py` 后同步 README 并提交推送至 GitHub |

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

> **证据边界（避免把“一致”当“正确”）**：Oracle 与 QEMU 并非在所有细节上独立——历史上若干次把两侧一起修到同一手册口径（如 5 处指令语义），个别设备细节也以 Oracle 对齐 QEMU（`PrioEncoder` 的复位值/逐字节实时编码、`dev_serial` 的 SSR 复位 0x00；见 `qemu-fr/docs/device-acceptance.md` §5.5 与 `disp_regs_diff.py` 的 `*` 标记）。这些点的 `35/35` 或差分全绿只能说明“两侧一致”（共模契约），不能当独立规格证据；独立证据以手册定向测试（`oracle_sem_test.py` 等）与带反向对照的器件 gate 为准。黄金快照是回归刻度，不是规格证明；`D300_TIMER_TICK`、`D300_TICK_INJECT`、`evtat-set` 等是仿真测试桩。所有新探针通过恒真审计（`audit_assertions.py`）：观测记录列为 INFO，硬断言须有独立判据；`gate_all.sh` 按 `SPEC/PARITY/BASELINE/STUB` 分层计数。

## 当前状态

**最新提交**：Round 197（P1 §1 `D300_B_TICK48=1` 下 writer1 脉冲与检查点窗口对照）——移除合成 `D300_TIMER_TICK`/`D300_CF`，90 s × 2 tick48 + 90 s × 2 legacy + 5 s 默认关，11,413 次 `0xADEDA` 检查点与 `[0x3F3FE].bit1=1` 脉冲窗重合数恒为 0，B 侧节拍未使脉冲前移对齐；`probe_r197_writer1_btick48_pulse_window.py` **7 PASS / 0 FAIL**，见 [`r197_writer1_btick48_pulse_window.md`](results/analysis/r197_writer1_btick48_pulse_window.md)。

**前序提交**：Round 196（KI#191 / P1 静态定性）——B 侧 `0x48/0x4E` 器件身份锁定为 FR 系列 16-bit Reload Timer ch.0（`0x48`=TMRLR0=`0x80E8`/33000、`0x4E`=TMCSR0，`0x1B` 启动/`0x1A` ISR 应答/`0x00` 停表，与 vec 0x18、ICR08 `0x448=0x12`、向量偏移 `0x39C` 一致）；启动代码区 6 处 `dmovh dir9=0x24/0x27` 一手复核一致。**真机输入时钟/周期仍未证，保持 `D300_B_TICK48` 默认关 + 显式 `_PERIOD_US=5000` 模型参数**。见 [`r196_ki191_reload_timer_ch0_identity.md`](results/analysis/r196_ki191_reload_timer_ch0_identity.md)。

**前序提交**：Round 195（2026-12-30，P1 §1 `0x8ED40` 回调协议定性与 R188/R191/R189 补充核验）——探针 **7 PASS / 0 FAIL** 证 `0x8ED40` 无字节级状态机、不读 RDR、`0x55 0x57` 仅诊断触发字节；安装 `0x8EC2A` 后追加同一对 `55 57` 即走完 `0x080D8A→0x8ED40→0x8ECFE→flag7 0x2000`。R188 缺口收敛为「安装后自然 vec `0x23` 事件」，R191 `[0x44C90]` 33 处引用审计确认 bit1 无固件写者，R189 `0x560..0x567` 修正为字节级串行主控外设窗口（不新增猜测性 C 模型）。见 [`r195_uart1_rx_callback_protocol.md`](results/analysis/r195_uart1_rx_callback_protocol.md)。

**前序提交**：Round 194（2026-12-30，P1 §1 `0x82E2A` 回调三出口与 `flag9 0x100` 自然写者核验，并登记 R192 勘误）——全镜像 `set_flg(9,0x100)` 恰 10 处；`0x82F1A bra cc=0,*12` 无条件跳过 `0x82F1C..0x82F26`，该两处写点为不可达死码；60 s × 2 + 5 s 对照证自然链经中间出口 `0x82F08→0x82F12` 写 `flag9 0x100`（+662/+216/+216 步），早退 `0x82E46` 0 命中，`[0x455EE]` 402 笔功能写。`probe_r194_82e2a_flag9_100_exits.py` **7 PASS / 0 FAIL**，见 [`r194_82e2a_flag9_100_exits.md`](results/analysis/r194_82e2a_flag9_100_exits.md)。同轮勘误 R192：`0x31×3` 为 B 真实 C01 版本回复 `"111"`（Ver.1.11），非 P1 阻塞。

**前序提交**：Round 193（2026-12-30，P1 §1 `[0x6]` bit2 / `[0x3F7C9]` bit7 双门与 `[0x3FDF6]` 源块拷贝可达性）——全镜像 `ldi:20 #0x6` 25 处中 24 处紧随 `btst*` 只读、1 处 `0xA7F1A` 作纯函数 `0xA9A3C` 参数，0 处固件置 `[0x6].bit2`；`0x8E646 btstl u4=4` 与 `0x8E694/0x8E848 btsth u4=8` 构成双门。60 s × 2 + 5 s 对照：`[0x6]` 仅写 `0x0`/`0x2`、0 笔置 bit2，`0x8E646` 自然求值 3/3/2 次而拷贝块 `0x8E698`/间接门 `0x8E848` 全 0 命中；`[0x6].bit2` 归入外部/硬件写入位，不凭猜测新增器件。`probe_r193_6_bit2_3f7c9_gate.py` **8 PASS / 0 FAIL**，见 [`r193_6_bit2_3f7c9_gate.md`](results/analysis/r193_6_bit2_3f7c9_gate.md)。

**前序提交**：Round 192（2026-12-30，P1 §1 `[0x41A66..0x41A68]` 0xAA 握手三字节与 slot1 双分支动态核验）——承接 R20/R139，`cmd1 -> slot1(0x82572)` 连查三字节 `0xAA`：真支置 `[0x3F0EA].bit3`/`[0x3F5D4].bit7` + `flag9 0x2000`，假支清两位 + `flag9 0x4000`。全镜像 `#0x41A66..68` 仅 4 处只读/转存引用、0 处直接写 `0xAA`。60 s × 2 + 5 s 默认关对照实证：三字节自然写 `0x31 0x31 0x31`（ASCII `'1'`），随后 +243 步 `0x82572`、+23 步 `0x825C6` 全部落入假支，真支 `0x825AC` 全窗 0 命中；**勘误：R194 复核证 `0x31×3` 是 B 真实 C01 版本回复 `"111"`（Ver.1.11），走假支 `flag9 0x4000` 属预期行为，非 P1 阻塞，不得硬塞 `0xAA AA AA`。**`probe_r192_41a66_aa_handshake_branch.py` **8 PASS / 0 FAIL**，见 [`r192_41a66_aa_handshake_branch.md`](results/analysis/r192_41a66_aa_handshake_branch.md)。

**前序提交**：Round 190（2026-12-30，P2 §4 FR80 UART1 自主逐位 TX 虚拟时钟定时引擎）——新增默认关 `D300_A_UART_WAVE_TIMING=1`，把 Round 84 逐位 NRZ 波形按 BGR 位周期 `bit_ns=round(1e9/bps)` 合并为连续电平段，以独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)` 在段边界推进并输出 `WAVE-TIMING PLAN/SEG/END`（含停止位持续时长与 `due/now`）；16 MHz 自然 UART1 TDR 写 2/2 帧定时完成且 0 失配，8 MHz 反事实 `bit_ns=2000`（2×），默认关 0 条定时日志。`probe_r190_uart_wave_timing.py` **27 PASS / 0 FAIL**，见 [`r190_uart_wave_timing.md`](results/analysis/r190_uart_wave_timing.md)。

**前序提交**：Round 191（2026-12-30，P1 §1 writer1 前门 `[0x3F3FE]` bit1 脉冲与检查点时序窗口收敛，裁决 R153/R184 冲突）——全镜像 `#0x3F3FE` 恰 11 处引用，bit1 置位点仅 `0xAF376`/`0xAF76A`、清零 4 处、测试 `0xADE2C`/`0xADEDE`，`0x9C958`/`0x9C992` 仅切换 bit2 保留 bit1（解释 R184 所见 `{0,4}`）。60 s × 3 g4b 底座下 1/3 自然出现 `0xAF376 0→2`→`0xAF432 2→0`（~0.895M 步窗），但 8,094 次 `0xADEDA` 检查点 bit1 全 0，3/3 `0xAF648 set_flg(10,0x4000)` 均早于该脉冲；R153 强诊断底座 28 s 精确复现 13 次置位/12 次清零但 `0xADED0` 0 命中。前门性质由「bit1 无自然写者」修正为「稀疏自然脉冲与 OR 等待/检查窗错开」，下游 `[0x44C90]` bit1 无自然置位写者（R184）不变。`probe_r191_writer1_3f3fe_bit1_pulse_window.py` **11 PASS / 0 FAIL**，见 [`r191_writer1_3f3fe_bit1_pulse_window.md`](results/analysis/r191_writer1_3f3fe_bit1_pulse_window.md)。

**更早提交**：Round 189（2026-12-30，P1 §1 A 侧 vec `0x25`/`[0x560]` bit3 硬件源契约与现有器件覆盖审计）——静态闭合：A 向量 `0x0FFF68=0x080DDA` 经槽 `0x3F07C` 调 `0xA93AE`，后者以 `[0x560]&0x08` 为门才 `set_flg(4,0x400)`；ICR `0x455(vec 0x25)=0x17`，唯一发 vec `0x25` 的 `d300_lcd.c:dispdone` 仅接 B CPU；A 低页 8 个 MMIO 窗口均不覆盖 `0x560`（普通 RAM）。动态 40 s × 2 + 5 s 对照：`[0x560]` 仅开机 `0xA822E` 写 `0x80`、0 笔置 bit3、vec `0x25` ISR 0 命中。所需契约 = A-RAM `[0x560]|=0x08` + A-vec `0x25`(level `0x17`)，不得凭猜测新增器件。`probe_r189_a_vec25_560_bit3_contract.py` **10 PASS / 0 FAIL**，见 [`r189_a_vec25_560_bit3_contract.md`](results/analysis/r189_a_vec25_560_bit3_contract.md)。

**前序提交**：Round 188（2026-12-30，P1 §1 安装后 UART1 RX 自然源的 A 侧 TX 排除与桥接单向注入定位）——承接 R178/R159，只读取证证明：桥接 `serve_u1()` 固定发送 7 对 `55 57`（14 B，`t_acc+1.0..2.2 s`）且从不 `recv()`；A UART1（`0x00080`）在 `D300_A_UART_TX_LOG=1` 的 60 s × 2 纯底座全窗 TDR 写 **0 笔**，排除「A 自发 TX→对端应答」闭环。`vec 0x23` ISR 7 次全早于 `0x8EC2A` 安装（+475.5M/+489.0M 步），安装后 0 次自然 RX；第一自然阻塞收敛为「外部 UART1 对端设备安装后新 RX 字节源」。`probe_r188_uart1_natural_source_closure.py` **10 PASS / 0 FAIL**；底座含 g4b 诊断，非自然打通。见 [`r188_uart1_natural_source_closure.md`](results/analysis/r188_uart1_natural_source_closure.md)。

**前序提交**：Round 186（2026-12-30，选择性合入 `d300_gate_opt_bundle_a0d5531.zip`）——基于 R174 旧补丁逐项比对当前基线，采纳 5 项（`多上下文真实屏幕` 入并行池、`OUTER_JOBS` 折算、`wait -n`、`GATE_DIFF_FILTER` 底层改动回退、`GATE_LPT_ORDER` 补 `固件升级负路径`），拒绝与 R169/R170/R185 明确决策冲突的 3 项（`run_guard` 回退、`fw_full` `flock`、`GATE_BASE_HASH` 缩窄）。定向实测：`bash -n` PASS；BASELINE 5/5 PASS（119.0 s 多上下文真实屏幕在并行池无冲突）、PARITY 6 通过 + 2 `SKIP_SLOW` + 二次调用 6/6 `CACHED PASS`（0 条 `DIFF_FILTER` SKIP）；`OUTER_JOBS` 5/5、`DIFF_FILTER` 回退 8/8 纯函数复核通过。未跑全量 `gate_all.sh`，不改 12 核与 C/H。详见 [`r186_gate_opt_bundle_selective_adoption.md`](results/analysis/r186_gate_opt_bundle_selective_adoption.md)。

**前序提交**：Round 184（2026-12-30，接续于 Round 185 之后归档）——P1 §1 writer1 门字节 `[0x44C90]` bit1 三门并行审计：新增默认关第三寄存器采样属性 `fr-cpu.reglog-on-pc3`（默认 0 不生成额外 TCG），全镜像静态闭包证 `[0x44C90]` bit1 无置位写者、`[0x3F3FE]` bit1 静态 setter `0xAF376`/`0xAF76A`，60 s × 3 同运行 `stw` + 三 PC 采样证 `[0x44C90]` bit1 全程恒 0、`[0x3F3FE]` bit1 本次 3/3 未置位致 `0xADEDE` 门失败、`0xADEE8` 3/3 0 命中，writer1 自然阻塞分两层（`0xADEDE` 前门 + `0xADF36` 下游门）。`probe_r184_writer1_gate_bit1_44c90_audit.py` **14 PASS / 0 FAIL**，`audit_assertions.py` 350 探针 0 FAIL / 76 既有 WARN。详见 [`r184_writer1_gate_bit1_44c90_audit.md`](results/analysis/r184_writer1_gate_bit1_44c90_audit.md)。

**更早提交**：Round 185（2026-12-30）——补齐 B 侧低页 `0x48/0x4E` 默认关周期事件源模型 `D300_B_TICK48`（勘误 R180 ISR `[0x4E]=0x1A` MMIO 应答与既有设施遗漏）并完成全代码审查：固件自然写 `[0x4E]=0x1B` 驱动 `vec 0x18`，不开 `D300_TIMER_TICK`/`D300_CF` 下 `0x040A44` 采样打满 64、ISR `0x1A` 应答在采样窗内达 999 个不同步数、64 位 tick 计数由固件 PC 自然写入、`cmd09` 点 `0x019EAA6` 于 step `5,409,810` 命中；`probe_r185_b_tick48_vec18_model.py` **9 PASS / 0 FAIL**，`probe_reset_devices.py` **26/26 PASS**，`audit_assertions.py` 350 个已提交探针 0 FAIL / 76 既有 WARN，`audit_boundaries.py` `undocumented_device` 33→32（当前工作树余 32 个全为历史 R21–R41 探针旋钮）。KI#191 真机 tick 器件身份/频率仍 OPEN，A↔B 自然 IPC 仍未闭环。详见 [`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md) 与 [`code_review_r185_all.md`](results/analysis/code_review_r185_all.md)。

更早提交 Round 183（2026-12-30）——P1 §1 writer1 `wai_flg(10,0x4400,2)` 的 RealOS OR 等待语义与五处并列等待者纠正：`emu/fr_emu.py` 全镜像解码 + `d300_itron_flg.c`/`emu/frbox/itron.py` 一手口径证 `mode=2` 为 OR 等待、全镜像 `wai_flg(10,0x4400,2)` 恰 5 处（`0xADEF6`/`0xAEC6A`/`0xAED10`/`0xAEDE6`/`0xB8010`），纠正 R153「三个潜在投递分支」误判；60 s × 3 同运行双 PC（`reglog-on-pc`/`reglog-on-pc2`）+ flag10 模式字 `0x45CD0` stw 证 `0xAF648 set_flg(10,0x4000)` 3/3 自然满足（~97M 步长窗），`0xAF7B6 set_flg(10,0x0400)` 在清零后 ~37M 步构成互斥第二窗，3/3 从无 `0x4000+0x0400` 同时置位，排除 AND 共存假设并把 writer1 缺口收敛至 `[0x44C92]` bit7 / `[0x3F3FE]` bit1 上游门。`probe_r183_writer1_flag10_4400_or_wait.py` **9 PASS / 0 FAIL**，见 [`r183_writer1_flag10_4400_or_wait.md`](results/analysis/r183_writer1_flag10_4400_or_wait.md)。前序 Round 182（Task6/vec `0x25` `[0x560]` bit3 门静态收窄，8 PASS）、Round 181（默认关 `reglog-on-pc2` 双 PC 同运行 `flag6 0x80` 清除→重武装顺序，11 PASS）、Round 180（B 侧 vec `0x18` ICR08 自然源审计，9 PASS）。

**更早 Round 172 / 171 / 170 / 169**：Round 172 DIM `IOS[0]`↔ICR vec `0x3F` 默认关联动（26 PASS，[`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)）；Round 171 ICR 挂起请求重仲裁纯函数化（16 PASS，[`r171_icr_pending_rearb.md`](results/analysis/r171_icr_pending_rearb.md)）；Round 170 `D300_A_DMA208_DELAY_US` 证伪 writer1 相位假说、G6 自然写者 `0xAF6B6` 与 Task1 `0x81960→0x8C79C`（11 PASS，[`r170_dma208_delay_writer1_phase.md`](results/analysis/r170_dma208_delay_writer1_phase.md)）；Round 169（2026-12-30）——P2 §4 Flash 型号：SST39VF6401B 官方 Device ID `0x236D` 默认关模型选项（`D300_FLASH_SST_ID_6401B=1`，仅默认 SST profile）：`0x90` 读 ID 与 CFI `0x02..0x03` 镜像从沿用 `00BF/234A` 切到手册 DS20005008B/C Table 3 `00BF/236D`，厂商高 16 位/其它 CFI 字节/时序/命令集不变；与 Spansion profile 同开时 Spansion 优先。`probe_r169_flash_sst_id_6401b.py` **10 PASS / 0 FAIL**，既有 `probe_flash_model.py` 98/98 零回归，见 [`r169_flash_sst_id_6401b.md`](results/analysis/r169_flash_sst_id_6401b.md)。

**更早 Round 167**（2026-12-30）——FR60 DIM `DICR 0x38` 别名默认关模型选项（`D300_A_DIM_ALIAS38=1`，须配 `D300_A_DIM=1`）：`d300_dim.c/.h` 新增 `D300_DIM_DICR38 0x00000038U` 与条件 `dicr38_iomem`，与 `0x44` 共用同一状态/`d300_dim_byte_ops`/IRQ 路径；真实 `address_space` 自检两向回环 PASS（写 `0x38=1`→读 `0x44`/`0x38=1`；写 `0x44=0`→读两址=0）；未设别名时 0 条 `FR-DIM-ALIAS`、原 12 条 `FR-DIM-TEST` 与 `probe_r74_dim.py` 23/23 零回归。`probe_r167_dim_alias38.py` **12 PASS / 0 FAIL**（静态 7 + 动态 5），见 [`r167_dim_alias38.md`](results/analysis/r167_dim_alias38.md)。

**更早 Round 164（2026-12-30）**：`D300_A_D582` 日志降噪可观测性开关（默认关 `D300_A_D582_LOG_QUIET=1`，须配 `D300_A_D582=1`）：`D300AD582` 新增 `bool log_quiet`，仅 `timer_cb` 的 `FR-A-D582` `LOG_UNIMP` 受控，触发/定时器/IRQ/寄存器语义零改动；`probe_r164_d582_log_quiet_observability.py` **8 PASS / 0 FAIL**（10 s 三组对照默认日志 3118/ISR 3118、`QUIET=1` 日志 0/ISR 3180、`QUIET=0` 日志 3127/ISR 3127）。详见 [`r164_d582_log_quiet_observability.md`](results/analysis/r164_d582_log_quiet_observability.md)。

**更早 Round 163（2026-12-30）**：`D300_A_D582` 重武装/日志洪泛只读评估：C 模型 `D300AD582` 仅 `pending`、无 `fired/armed` 锁存，`timer_cb` 只清 pending/置 `regs[5]` bit0/请求 vec `0x1D` 并打 `FR-A-D582` `LOG_UNIMP`，不调用 `update/timer_mod`；固件 vec `0x1D` ISR `0x080C24`→槽 `0x3F050` handler `0x0AE08A`（state2）→`0xAE0FE call 0xAF4A6`→`0xAE100` 把 `0xAE08A` 写回槽，`0xAF558..0xAF570` 逐事件写 `[0x582]`/`[0x585]=0x10` 重武装，`0xAF5E2` 清除块（`0xAF600/0xAF612` 清 `0x585`/槽）随后又被 state2 重写；10 s、11 运行（9 开 + 2 关对照，并发 4）日志 2642–2850 条、`0x080C24` 2660 与日志 1:1、`0xAF568` 2723、`0xAF570` 2680、`0xAF600` 2691、`0xAF612` 2698、`0xAE0FE` 2678、`0xAE11E` 2649，D582 关对照 `0x080C24=0`/日志 0/`0xAF570=4`；结论为固件重武装环形成的有限爆发（非模型 pending 自环），不可当作自然双固件联动打通。静态 6 + 动态 8 + 汇总 1，`probe_r163_d582_rearm_and_log_flood_evaluation.py` **15 PASS / 0 FAIL**。详见 [`r163_d582_rearm_and_log_flood_evaluation.md`](results/analysis/r163_d582_rearm_and_log_flood_evaluation.md)。

**更早 Round 162（2026-12-30）**：A 侧 Task6 全部 10 个 `sys_sta_tsk(6,*)` 启动点审计（stacd=0/1/2/3/4；stacd=1 仅 `0x822A2/0x8A850`，stacd=2 仅 `0x816D2/0x81AB2/0x8A87E`）：Task1 `0x81400` Path B 在 `0x816D2` 发 `sta_tsk(6,2)` 并在 `0x816D8` 置 `[0x45571]` bit7=`0x80`，使 `0x81A2C` 内受 `btsth #8` 门控的后备 `0x81AB2` 恒被 `bne→0x81AC8` 跳过；Task2 命令表 index 14 `"GE"`（`0xE3D04→0x8A838`）是 `clr_flg(4,~0x2000)→0x8A850 sta_tsk(6,1)→wai_flg(4,0x2000,2)→clr_flg→0x8A87E sta_tsk(6,2)→wai_flg(4,0x2000,2)` 顺序启动器，但 Task2 入口 `0x89632` 在 90 s 内 0 命中。90 s、20 运行（13 baseline reglog + 1 stw + 6 诊断 reglog，并发 6；全部 `phase=spi`/`error=None`，`b_count=1124–1184`）；静态 7 + 动态 7 + 汇总 1，`probe_r162_task6_all_sta_tsk_sites_and_task2_ge_handler.py` **15 PASS / 0 FAIL**。详见 [`r162_task6_all_sta_tsk_sites_and_task2_ge_handler.md`](results/analysis/r162_task6_all_sta_tsk_sites_and_task2_ge_handler.md)。

**更早 Round 161（2026-12-30）**：追出 Task6 `stacd=1` 启动上游：Task1 入口 `0x8133A` 在 `0x8135C cmp #0,r8` 闸门（本配置 r8=0）后于 `0x81360 call→0x81400`；`0x81400` 初始化 flag 后于 `0x8145A..0x81462` 以 `r4=1/r5=0xC/r6=0x8225E` 调 `0x81744`，写 `[0x417F0]=0xC`、`[0x417EC]=0x8225E`、`[0x3F404]|=2`；`0x80588`（字表 `0xFFF50`）经 `0x80602 btstl #2` 调 `0x8223A` 递减倒计时，归零后调度 `0x8225E→(10)0x82278 set_flg(9,0x400)→(8)0x82298/0x822A2 sta_tsk(6,1)→(30)0x822B6 set_flg(9,0x200)`；随后 Task6 入口 `0xA6A30` r4=1 并阻塞 `0xA7FC6 wai_flg(4,0x780,2)`，Task1 后期 `0x816D2 sta_tsk(6,2)` 返回 `r12=0xFFFFFFC1`（E_OBJ）。90 s、12 运行（10 reglog + 2 stw，并发 6；全部 `phase=spi`/`error=None`，`b_count=1124–1148`）；静态 7 + 动态 14 + 汇总 1，`probe_r161_task1_boot_timer_chain_spawns_task6_stacd1.py` **22 PASS / 0 FAIL**。详见 [`r161_task1_boot_timer_chain_spawns_task6_stacd1.md`](results/analysis/r161_task1_boot_timer_chain_spawns_task6_stacd1.md)。

**更早 Round 160（2026-12-30）**：在去掉 setflg-on-pc=0x81720 的 g4b（D300_A_D582=1）配置下重新取证 G4b `0x81720 wai_flg(4,0x800,2)` 自然性：静态 7 + 动态 13（D0..D12）+ 汇总 1，`probe_r160_task6_stacd1_blocks_g4b_case2.py` **21 PASS / 0 FAIL**；90 s、12 运行（10 reglog + 2 stw，并发 6；全部 `phase=spi`/`error=None`，`b_count=1126–1133`）。核心发现：Task6 早在 step≈1.3e8 由 `0x822A2 sys_sta_tsk(6,1)` 启动（入口 `0xA6A30` r4=1），走 case1 后永久阻塞于 `0xA7FC6 wai_flg(4,0x780,2)`；后期 Task1 `0x816D2 sta_tsk(6,2)` 返回 `r12=0xFFFFFFC1`（E_OBJ，`0x816D4` 命中 1 次），Task6 case2 路径 `0xA6CB2`/`0xA6CC4`/`0xA6CDC`/`0xA6D16` 全部 0 命中（从未进入 `0xA89EE`），Task1 停在 `0x81720`；stw flag4 pattern `0x45C70` 全程无 `0x800` 置位（仅 `0x2000` 于 step 2,362,983,396 由其他写者置入），stw `0x45571` 见 `0x816D8` 置 `0x80`。详见 [`r160_task6_stacd1_blocks_g4b_case2.md`](results/analysis/r160_task6_stacd1_blocks_g4b_case2.md)。

**更早 Round 159（2026-12-30）**：桥接器新增默认关诊断注入口 `a_uart1_late_pairs=0`（`d300_ab_bridge.py`，默认零改动，未改 QEMU C 模型/默认 env），验证「0x8ECA8 之后补送 A UART1 RX 字节」可让 writer B（`0x8ED40→0x8EC34(0x12,0x8ECCC)`→vec `0x1E`→`0x8ECCC`→`0x8ECFE set_flg(7,0x2000)`）首次自然跑通：90 s、20 运行（4 基线 + 14 延迟注入 reglog + 2 stw，并发 6），基线 `0x8ECFE`/`0x8ED40`/`0x8199A` 全 0、`0x8C600=2`；延迟 15 对字节时 `0x8ED40`/`0x8ECFE`/`0x8EB9E`/`0x96AA4`/`0x8C562` 各 15，vec `0x23` 22（7+15）、UART1 RX IRQ 22，stw flag7 `0x45CA0` 见 `0xFED42` 置 `0x2000` 15 次与 `0xFEDD6` 清 15 次；Task4 从 `0x8EB7A` 返回后 1 次走到 `0x8C5EC→0x8C600 set_flg(1,0x8000)`（`0x8C600` 3 次=开机 2+延迟 1，stw flag1 `0x45C40` 见 `0x4220→0xC220`），Task1 从 `0x8C79C` 返回（仅 1 次）并走完 `0x81972→0x81980 wai_flg(9,0x100,2)→0x81984→0x81996`、`0x8136C call 0x8199A`（`0x8199A`/`0x819DE` 各 1）、`0x81378`/`0x813D6` 各 1，最终 `0x813F2 int 0xEB sys_ext_tsk` 自终止（`0x813FE ret=0`）；writer C 仍 0 命中，`0x8C562` 15 次中仅 1 次继续到 `0x8C5EC`。`probe_r159_flag7_2000_late_uart1_unlock.py` **15 PASS / 0 FAIL**（静态 6 + 动态 8 + 汇总 1）。详见 [`r159_flag7_2000_late_uart1_unlock.md`](results/analysis/r159_flag7_2000_late_uart1_unlock.md)。

**更早 Round 158（2026-12-30）**：只读取证 `flag7 0x2000` 三个自然写者（`0x8E954`/`0x8ECFE`/`0x8ED3C`）的触发条件（不改模型/默认路径）：三者都是槽回调——vec `0x12` ISR `0x080A22` 读槽 `0x3F024`（链 `0x8E87E→0x8E91A`，QEMU 无器件请求 vec `0x12`）、vec `0x1E` ISR `0x080C52` 经 `[0x595]` bit0 门控读槽 `0x3F054`（链 `0x8ED40→0x8ECCC` 与 `0x8ED02→0x8ED16→0x8ED2A`）、vec `0x23` ISR `0x080D8A` 读槽 `0x3F074`；writer 尾部先清自身槽再 `set_flg(7,0x2000)`。Task4 `0x8EB2C`：`0x8EB52→0x8EBA0` 把 `0x8ED40` 装入 `[0x3F074]`、`0x8EB6A→0x8EC34` 把 `0x8ECA8` 装入 `[0x3F054]` 后在 `0x8EB7A wai_flg(7,0x2000,2)` 阻塞。动态（g4b+D582，70 s，12 运行，并发 5）：`0x8EC2A` 实写 `[0x3F074] 0→0x8ED40`（step 3,146,632,123），`0x8EB7A` 命中 1（step 3,146,632,235，+112 步，r5=7/r6=0x2000/r7=2）；同运行 7 次 vec `0x23`（UART1 RX，最大 step 2,720,681,233）与 7 次 vec `0x1E` 全在安装前，安装后仅 1 次 vec `0x1E` 把槽 `0x3F054=0x8ECA8` 调走，安装后 0 次 vec `0x23`；`0x8ED40`/`0x8ECFE`/`0x8ED3C`/`0x8E954` 全 0，vec `0x12` 受理 0；`0x8EC34` 只被调 1 次（r5=0x8ECA8）。结论：writer B 自然触发需「`0x8EC2A` 之后来 vec `0x23`（装 `0x8ECCC` 到 `0x3F054`）+ 再来 vec `0x1E`」，writer C 需 `0x8EB7A` 返回后再 3 次 vec `0x1E`，writer A 需 vec `0x12` 器件源；当前缺事件源时序而非固件分支。gap3 量化：70 s `FR-A-D582` 2647 行=vec `0x1D` 受理 2647，`FR-A-D592` 8 行=vec `0x1E` 8。`probe_r158_flag7_2000_writer_triggers.py` **15 PASS / 0 FAIL**（静态 6 + 动态 8 + 汇总 1）。详见 [`r158_flag7_2000_writer_triggers.md`](results/analysis/r158_flag7_2000_writer_triggers.md)。

**更早 Round 157（2026-12-29）**：定位并补齐 A 侧低页 DMA 完成模型缺口（默认关 `D300_A_DMA208=1`，不改默认路径）：`0x80CB6` 是向量表 `0xFFF78`/vec `0x21` 的 ISR，`0x80CBE` 为 ISR 内 `[0x3F064]` 槽分发段；`0xAF79C` 读 `[0x20D]&7==3` 经 `0xAF7B6` 发 flag10 `0x0400`；全镜像 `[0x20D]` 立即数引用仅 `0x80CD0`/`0xAF79E`，无固件写完成码 3 的点；QEMU 原 `d300-a.mmio` 将 `0x000–0xFFF` 当普通 RAM、无 vec `0x21` 事件源。新增 `D300ADma208`（0x208–0x20F，8B 大端，0x208.bit7 启动后 0.2 ms 置 `[0x20D]|=0x0B` 并请求 vec `0x21` lvl 0x10，`fired` 锁存、0x208.bit7 清 0 时撤销定时器/IRQ）。动态（g4b+D582，70 s，10 运行：2 off + 8 on，并发 5）：off 2/2 零事件；on 5/8 触发 `FR-A-DMA208 status=0x1b` 与 `受理中断 vec=0x21→0x00080cb6`；stw 捕获 `0xAF3E0` `[0x208]` `0x18→0x98`、`0xAF42C` 清 `[0x20C]` 前旧字 `0x041b0002`（`[0x20D]=0x1B`）→0；`0xAF7B6` 命中 2 次（`r4=0xA/r5=0x400/r12低8位0xD0`）真实发出 flag10 `0x0400`；非零槽 ISR 经 `bra` 延迟槽跳过 `0x80CD4 bandl`，状态保留到 `0xAF3E4` 清理。writer1 仍 `0xADEE2` 32 次失败支路、`0xADFC2=0`，未解锁；bit1 窗口仅约 5.4k 步（启动→清理 +5404）。边界：0.2 ms/固定 lvl 0x10 为诊断模型，5/8 on 触发稀疏，仍依赖 g4b+D582 诊断，非自然打通；无 poke、无 B 侧伪造。全部 10 运行 `phase=spi`/`b_count=944–948`。`probe_r157_dma208_vec21_completion.py` **13 PASS / 0 FAIL**（静态 6 + 动态 6 + 汇总 1）。详见 [`r157_dma208_vec21_completion.md`](results/analysis/r157_dma208_vec21_completion.md)。

**更早 Round 154（2026-12-29）**：附件 `d300_g6_d582_patch_bundle.zip` 的默认关 `D300_A_D582`（A `0x580–0x58F` / vec `0x1D`，对称于 R13 `D300_A_D592`）正式落入 `qemu-fr/hw/fr/nikon_d300.c`（仅修正注释中寄存器偏移 `0x583(regs[3])`/`0x585(regs[5])`，触发/定时语义保持补丁原样；默认关、不改默认 env/基线）。① 静态：`D300AD582` 16 B MMIO priority 3、触发 `regs[3]&3==3 && regs[5]&0x10`、0.2 ms 后置 `regs[5]` bit0 并请求 vec `0x1D` level `0x10`；ISR `0x080C24` 清 `[0x585]` bit0 后调用槽 `0x3F050`（`0xAE08A`）；`0xAE13A` 置 `[0x44C92]` bit6、`0xAE156` 置 `[0x3F404]` bit7，writer2 守卫 `0x8062A`/入口 `0x8062E`。② 动态（25 运行=17 g4b + 3 staged + 5 off；g4b/staged 50 s、off 25 s、并发 4；全部 `phase=spi`/`error=None`，`b_count=534–764`）：`D300_A_D582=1` 时 `0x80C24`/`0xAE13A`/`0xAE156` 各 16（reglog 上限）、`FR-A-D582` 2589–2854 条；writer2 `0x8062A`/`0x8062E` 各 16 首次自然进入；`setflg-on-pc=0x81720` 诊断投 flag4 `0x800` 后 Task1 命中 `0x81720`/`0x81732`/`0x8195E`/`0x81960` 各 1，在 `0x8196E` 第二次调用 `0x8C712` 后停（`0x81970=0`，未到 `0x8199A`/`0x819DE`/`0x8136C`）。writer1 `0xADEDA=16` 但 `0xADEE8`/`0xADFC2` 与 flag10 `0x4400` 三投递点 `0xAEBC4`/`0xAEC84`/`0xAED1E` 仍全 0；默认关 off 对照 `FR-A-D582=0`、`0x8062E`/`0xADEDA`/`0x80C24`/`0xAE13A` 全 0 且既有 `0x8195E=1`；staged+D582 卡 G4b（`0x81720=1`/`0x81732=0`/`0x8195E=0`）。③ 边界：D582 触发位保留导致约 2.6k–2.9k 次/50 s 中断洪泛（本轮未改模型语义，待评估边沿/arm 清除条件）；Task1 越过 G6 依赖 `setflg-on-pc=0x81720` 诊断，非全自然打通。`probe_r154_d582_vec1d_g6_writer2.py` **13 PASS / 0 FAIL**（静态 5 + 动态 7 + 汇总 1）。详见 [`r154_d582_vec1d_g6_writer2.md`](results/analysis/r154_d582_vec1d_g6_writer2.md)。

**前次 Round 148/143/142/141/139/138/137/136/135（2026-12-29）**：Round 148 在 R147 G1 上加既有默认关 `D300_CF=1`+`D300_TIMER_TICK=1`，B Task17 越过 `0x1391F0 sys_dly_tsk(1)` 后自然发 cmd09，A G4/G5 解除，Task1 推进到新阻塞 G6 `0x8195E wai_flg(1,0x4000,2)`（24 PASS，[`r148_btick_task17_cmd09_g4_818c4.md`](results/analysis/r148_btick_task17_cmd09_g4_818c4.md)）；Round 143 纯只读双固件联动补证（槽 `0x3F0E4` 唯一调用者为 A vec `0x3E` ISR `0x8129C`/`0x812F0`，缺 vec `0x3E` 与 `[0xB1]` 事件源，**11 PASS / 0 FAIL**，详见 [`r143_vec3e_slot3f0e4_dispatcher.md`](results/analysis/r143_vec3e_slot3f0e4_dispatcher.md)）；Round 142 完成双固件联动勘误（A 侧 flag4 写者回调槽归属、B 侧 `0x12E4C8` 非永久等待，**15 PASS / 0 FAIL**，详见 [`r142_flag4_writer_callback_semantics.md`](results/analysis/r142_flag4_writer_callback_semantics.md)）；Round 141 沿 `0x8133A` 复核任务表偏移与 Task1/Task6 阻塞（`0x81622`/`0xA7FC6`，`18 PASS`；其“全部排在 `0xA7FC6` 之后/Task6 自身锁死”已按 R142 勘误）；Round 139 对附件 §9 做只读取证（`0xACD18 btstl #8` 测 `[0x3F0EA].bit3`、`0xACD10 btsth #8,r9` 测 `[0x3F5D4].bit7`；零旋钮 38 s 实际走 `0xACCF2→0xACD02→0xACDAA→sys_ext_tsk→0xADEC8 wai_flg(0xA,0x2800,2)`，其 B 永久等待 `0x12E4C8` 已按 R142 勘误；`[0x3F5D4].bit7` 与 `[0x3F0EA].bit3` 由 `0x825AE/0x825AC` 配对置位，计数属 `{231/216/2, 250/236/4}` 双稳态；**10 PASS / 0 FAIL**，详见 [`r139_a_exit_gate_3f0ea.md`](results/analysis/r139_a_exit_gate_3f0ea.md)，EA bit7 置位点结论已按 R140 更正）；Round 138 将 stage-1 两项“去旋钮化”以默认关开关落地（`D300_A_UART3_MODE2_TX_ACK=1`、`D300_CTR5C_SPI_GATE_NATURAL=1`；`probe_r138_zero_knob_stage1.py` **10 PASS**，详见 [`r138_zero_knob_stage1.md`](results/analysis/r138_zero_knob_stage1.md)）；Round 137 复核附件 B 侧 `cmd 0x09` 发送链与 `[0x9F59705A]` 写者（**15 PASS**，[`r137_cmd09_enqueue_705a.md`](results/analysis/r137_cmd09_enqueue_705a.md)）；Round 136 定位 Task1 状态 1/0x10 须状态 0 宿主 `0x081400` 先返回（**18 PASS**，[`r136_task1_state_activation.md`](results/analysis/r136_task1_state_activation.md)）；Round 135 定位消费者 A 阻塞在 `0x081700 wai_flg(9,0x800,2)`（**14 PASS**，[`r135_9dc94_return_81700_gate.md`](results/analysis/r135_9dc94_return_81700_gate.md)）。

**外部参考清单补充（2026-12-29）**：在 [`docs/d300-open-source-references.md`](docs/d300-open-source-references.md) 增补 6 条尚未收录的公开项目/资料——`marcuslow/D3-Manual-focus-Epic`、`ioelectro/fujitsu-dev`、`davidgfb/NikonHacker`、`noahengelking/nikon-d7500-firmware-notes`、`AL-255/Awesome-Camera-Hacking`、apertus Lens Mounts Wiki——按同代 EXPEED 1/FR 双固件、Softune 官方模拟器、NikonHacker B 固件归档、离线校验工程、相机逆向索引与 F 卡口协议线索归入第一至第三梯队，并同步 §5 速查表；均为待选、未落地，不改变已借鉴清单与 71 维 gate 行为。同时修复文档一致性扫描问题：更正 Ghidra `FujitsuFR` 为手动安装第三方模块（非主线内置）、拆分 §4.5 粘连表格行、更新 §4.5 锚点/基线说明、修复 `docs/03-frbox.md` 历史死链与旧仓库名、统一 README 目录树仓库名为 `Nikon-D300-QEMU/`、移除参考文档顶部占位符表述。

**文档整理（2026-12-29）**：精简 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)（462 行 / 157.9 KB → 397 行 / 57.4 KB）：§一.1 的 Round 48–136 逐轮明细与旧「最近提交」长记录移入 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)（整理前原文快照，逐字保留、仅改写相对链接前缀）；活跃开放项收敛为 7 条可选点子项，基线表压缩为单行摘要，修正断言审计计数（307 探针 / 75 WARN）、边界审计计数（`device_vars=261`/`undocumented_device=35`）与专题报告计数（297 篇 / `artifacts/` `r3_*`–`r144_*`）。

**docs/ 目录整理（2026-12-29）**：重建 [`docs/README.md`](docs/README.md) 为「活跃文档 / 历史归档 / 相关入口」索引；`b3000112-diff-audit.md` 合并入 [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) 附录 A，`NO_LOCAL_PATHS.md` 合并入 [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md)「规定 2 完整口径」，`expeed-blocker.md` 与 `transition-plan.md` 合并为 [`docs/archive/early-design-notes.md`](docs/archive/early-design-notes.md)；同步更新进度日志、数据说明与脚本引用。

**文档分工（README 不随轮次膨胀）**：本文件只维护当前状态与入口，不逐轮追加长段落；活跃问题与验证边界见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)，Round 2–162 逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)，逐轮取证明细见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) 与 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)。

## 快速开始

### 1. 构建（WSL2 / Linux，建议在 ext4 文件系统上编译）

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # <QEMU_SRC> 缺失时浅克隆 v8.2.9，注入目标并 ninja -Werror 构建
bash tools/wsl_smoke.sh           # A 段烟雾测试
```

> 从 Windows Git Bash 调用 `wsl.exe` 时，需先执行 `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`。编译踩坑与等价手动步骤见 [qemu-fr/README.md](qemu-fr/README.md)。

### 2. 启动可操作 Web 界面

**Windows 一键启动**：双击根目录 [start-d300.bat](start-d300.bat)（自动在 WSL 后台启动 `d300-b` VNC + live-cmd 会话，并在浏览器打开 `http://127.0.0.1:8765/`）；`start-d300.bat 2` 换显示号 2，`start-d300.bat stop` 停止会话。

**手动启动（双终端）**：

```bash
# 终端 1（WSL）：真实固件 + VNC + live-cmd 操作通道
bash qemu-fr/tools/run-ui.sh --op --n 1
# 终端 2（Windows 或 WSL；浏览器模式不依赖 Pillow）
python qemu-fr/tools/d300_view.py --op --port 5901
# 浏览器打开 http://127.0.0.1:8765/
```

- **真实菜单操作**：`playlist` 按 `MENU` → 相机菜单根屏 → `↑/↓` 选菜单、`OK`/`▶` 进入、`BACK`/`◀`/`MENU` 退出。映射规则在 `qemu-fr/tools/op_keymap.json`（71 状态 / 768 绑定），经 `fr-cpu.live-cmd-file` 原子注入；对照说明书 PDF p.24–28 见 [`results/analysis/menu_pdf_check.md`](results/analysis/menu_pdf_check.md)。
- **机制说明（避免误解）**：按键由 `SCREEN` 伪命令切换固件真实菜单上下文并触发固件重绘，**不是**向固件注入物理按键事件；画面是固件绘制函数生成的像素，不是重建图。
- **相机与镜头模拟 HUD**：点工具栏「相机 HUD」、按 `Tab` 或访问 `?hud=1`，叠加 30 键相机/镜头模拟面板（曝光三要素、EV100、白平衡、AF、闪光、Live View、4 款镜头预设等）；关闭后固件画面逐像素不变。

### 3. 运行验收

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B 黄金快照 35/35 逐位比对
bash tools/parity_checkpoints.sh    # 沿途 13 个检查点回归
bash tools/parity_mnem.sh           # 指令分布验收（A 45/45, B 55/55）
bash tools/parity_audit.sh          # 未映射读 / 未实现指令审计
bash tools/gate_all.sh              # 71 维全量验收；任一行 rc!=0 或输出 FAIL 时最后退出非 0
python3 tools/audit_assertions.py tools  # 探针恒真断言静态审计
```

## 机器模型与目录结构

| 项目 | `d300-a` | `d300-b` |
| --- | --- | --- |
| 角色 | IO 协处理器 | 主控 |
| 固件 | `A3000111.bin`（524,290 字节） | `B3000111.bin`（7MB；仓库另含 1.12B 修改版 `B3000112.bin`） |
| ROM | `0x00080000` 起 512KB+2 | `0x00040000` 起 7MB（`D300_FLASH=1` 时同芯片 8MB 可写模型，含上 1MB 记录区 `0x740000..0x840000`） |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| 额外窗口 | — | `0x68000000` 内核对象区、`0x9F800000` 任务栈区、`0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| 复位入口 | `0x000FC000` | `0x00040000` |
| 黄金基准 | 43,445 步 @ `0x000FE50C` | 191,519 步 @ `0x000407D8` |

```text
Nikon-D300-QEMU/
├── qemu-fr/                 # 核心：QEMU fr-softmmu 目标（唯一运行时）
│   ├── target/fr/           # CPU / TCG 翻译 / helper / 自动生成 decodetree
│   ├── hw/fr/               # nikon_d300.c 与外设模型（ui/cam/lcd/expeed/ser50/dual60/disp 等）
│   ├── configs/             # targets 与 devices 配置
│   ├── tools/               # 构建、差分、探针、UI 与 Web 控制台脚本（清单见 docs/tools-inventory.md）
│   ├── tests/golden/        # Oracle 产出的黄金快照（d300-a / d300-b）
│   └── docs/                # 工程与逆向专题文档（含 device-env-vars.md / tools-inventory.md）
├── emu/                     # 历史原型 / 只读 Oracle（fr30.cpu, fr_emu.py, frbox/）
├── data/                    # 固件镜像与资料（firmware-archive/ 收藏 D300 v1.02–v1.11 全版本固件）
├── docs/                    # 阶段文档、升级链归档与 Round 2–50 进展日志（progress-log.md）
├── results/                 # 351 篇专题报告、屏幕画廊与探测产物（analysis/、ptp/、realos/ 等）
├── start-d300.bat           # Windows 一键启动脚本
├── KNOWN_ISSUES.md          # 已知问题清单
└── BUILD.md                 # 当前构建入口 + 早期 Python 线历史说明
```

## 移植阶段与实测状态

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **1 骨架** | `fr-softmmu` 目标、寄存器模型、三棵 decodetree、`-M d300-a/b` 映射、`-Werror` 编译 | **已完成**（Debian 13 / gcc 14.2.0 / QEMU 8.2.0 零警告） |
| **2 语义** | 延迟槽、CCR、换栈、EIT 及全部 168 条编码 | **已完成**：A 段 43,445 步、B 段 191,519 步 **35/35 逐位一致**；检查点 **13/13**；指令分布 A **45/45**、B **55/55**；逐条 PC 序列零差异；覆盖总账 **168/168（100.0%）** |
| **3 外设** | ROM 只读、中断注入、调度器、串口、dual60、CF/IDE 控制器 + FR30 片上 DMAC、EXPEED 位串行、LCD 寄存器、Flash 模型 | **进行中**：主要链路均有定向回归（中断注入 12/12、CF/IDE+DMAC 52 项、FAT32 挂载 64 项、升级全流程 12 项、Flash 命令/时序 98 项、按键矩阵 84 项等）；`gate_all.sh` **71 维全绿（0 SKIP / 0 失败）** |
| **4 屏显** | `d300-ui` 菜单重建与帮助表 + `vram` 真帧缓冲镜像 + Web 控制台 + 相机 HUD | **已完成**：6/6 菜单文本与 Oracle 0 差异；79 条固件帮助链接；调用 `0x1FB206` 已渲染并验证 **180 个真实上下文** 640×480 8bpp 屏幕；live-cmd 端到端菜单操作与相机 HUD 回归全绿 |

性能参考：关闭 `-d` / `trace-insn` 时，B 段约 **4M 步/秒**（此前文档中的“3–4M 步上限”仅源于日志写盘开销）。

## 自然启动与常用调试属性

### 推荐自然启动组合（`d300-b`，18/29 任务）

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

在 10M 步内可通过 `qemu-fr/tools/probe_natural_boot_18.sh` 验证：`FR-SER50` ch0 接收 `0x2000` 并读回事件字节 `0x6B000034→0x01`、`FR-DUAL60` 双通道初始化且 `+0x100→0x8C`、`FR-DISP` 调度 ≥1100 次（实测 1,133 次）、内核 RAM 中 18 个任务活跃。

### 常用调试属性（不改 QEMU 核心）

```bash
-global fr-cpu.dump-at=0x000fe50c        # 到达指定 PC 时导出 35 字段快照并退出
-global fr-cpu.dump-at-step=20000        # 按已执行指令数停机
-global fr-cpu.trace-insn=2000           # 输出逐指令 "step pc" 轨迹
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc 仅在已执行步数 ≥ N 后才触发
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # 多步串行调用（; 分隔）
```

> **全部外设环境变量（`D300_*`，默认全关保证 35/35 黄金路径不变）**与完整调试属性见 [`qemu-fr/docs/device-env-vars.md`](qemu-fr/docs/device-env-vars.md)（[English](qemu-fr/docs/device-env-vars.en.md)），按 Flash/显示 DMA/CF 卡/串口 EXPEED/按键复位分类；**完整工具清单**见 [`qemu-fr/docs/tools-inventory.md`](qemu-fr/docs/tools-inventory.md)（[English](qemu-fr/docs/tools-inventory.en.md)）。

## 关键逆向结论

### 显示子系统与帧缓冲（`0x40040000` / `0x9F3E2B20`）

- **早期启动阶段不画帧**：10M 步自然启动内（不调用 UI 绘制函数），CPU 不会往 SDRAM 或 `0x9F3E2B20` 写入 640×480 帧缓冲；`0x40020000`（DMA）仅被写入 4 个 0。
- **调用 UI 入口即可渲染真实像素**：经 `0x1FB206` 配合真实上下文 `C`（如 `0x9F5BDD30`、`0x9F5B6ED0` 及扫出的 **180 个上下文**）调用 12M 步后，固件将真实 640×480 8bpp 菜单画面写入 **`0x9F3E2B20`**，`d300-ui` 的 `vram` 模式可直接镜像显示并支持实时操作。
- **显示控制器初始化**：`0x14C07E` 向 `0x40040000` 写入 270 笔 / 266 个地址（`+0x14/+0x16` = 640×480 等）；`d300_lcd.c` 在 `D300_LCD=1` 时记录并回读这些寄存器。位串行通路 `0x70000000`（EXPEED 通道 A/B）与 `0x50000000` 均为命令通道，`reg 0x26` 属心跳查询。
- **避坑**：`reglog` 需配合 `-d unimp -D` 才输出；`d300_watch` 已修复 `valid.max_access_size=4`。详见 [`display-controller.md`](qemu-fr/docs/display-controller.md)。

### CF/IDE 控制器与 FR30 片上 DMAC（`0x60000000` / `0x61000000` + `0x0DC0` / `0x0DE0`）

- **单一 CF 卡槽**：D300 实际只有 **一个** CompactFlash 卡槽（Type I/II），对应 `0x60000000`（`0x4000` B，可挂 `D300_CF_IMG`）；`0x61000000` 是同一控制器第二 MMIO 窗口、D300 未接线，模型恒报空槽（`+0x100` 读回 `0x80`）。槽位控制/状态兼容 `dual60`：`+0x100` 默认 `0x2C`、`+0x103` CF IRQ 状态（**W1C**，bit2 完成 / bit3 CD 变化）、`+0x10A` bit0 IRQ 使能（→ `vec 0x2C`）。
- **ATA taskfile**：Memory 模式 `+0x2000..+0x2007`（DATA/ERR/SECCNT/LBA0-2/DEVHEAD/CMD-STAT）与 `+0x200E`，I/O 模式别名 `+0x0200..+0x0207`；支持 `0xEC` IDENTIFY、`0x20/0x21` READ、`0x30/0x31` WRITE 等，未知命令返回 `ERR|ABRT`。只读模式（`D300_CF_RW=0`）写命令直接 `ERR|ABRT`（状态 `0x51`）。
- **FR30 片上 DMAC**：`0x0DC0`（卡槽）/ `0x0DE0`（无卡第二通道），每通道 `0x20` B：`+0x00` 方向/模式（`0x0123` 读 / `0x0213` 写）、`+0x04` 控制兼启动（bit15 使能，完成后自清）、`+0x08` 外设端口、`+0x0C` SDRAM 地址、`+0x18` 字节数；完成 `+0x02` u16 置 `0x2000`（TC OK），并置 `+0x103` bit5 `0x20` + `vec 0x3C`/`0x3D`。`D300_CF` 默认关闭，不影响 35/35 黄金路径。

### 真机 PTP 探测（Bootloader 边界）

见 [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md)：设备使用 PTP 1.0（PIMA 15740:2000）编号，自报 **44 条命令 / 13 个事件 / 21 个属性**（与构造函数 `0x16BC7E` 遍历结果逐条同序一致）；静态表 `0x1CADB0`（16 条）不在能力表内、真机传输层直接 stall；全空间未发现读内存命令，因此 `0x00000000–0x0003FFFF` Bootloader 无法通过 USB-PTP 读取。权限门 `0x9F59EE68` 追踪见 [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md)。

## 文档索引

| 位置 | 放什么 | 从哪里开始看 |
| --- | --- | --- |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | 工程交接与逆向专题（含 [环境变量全表](qemu-fr/docs/device-env-vars.md)、[工具清单](qemu-fr/docs/tools-inventory.md)、显示控制器、设备验收、RealOS 调度长文） | [`code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9 逐轮交接 · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | 跨阶段专题、规范与 [`progress-log.md`](docs/progress-log.md)（Round 2–191 逐轮进展日志）+ 历史归档（索引见 [`docs/README.md`](docs/README.md)） | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md)（CF 文件 I/O + 固件升级检测链 + 附录 A `B3000112`/`B3000111` 全量 diff 审计） · [`natural-boot-cf-trace.md`](docs/natural-boot-cf-trace.md)（自然启动到 CF 卡检/挂载） · [`ghidra-reconstruction.md`](docs/ghidra-reconstruction.md)（仓库外 `<WORKSPACE>/gh\` 的 Ghidra 11.3.2 重建映射：FR 基址 `0x80000`/`0x40000`、11 个持久项目、函数表与模拟器锚点对照） · [`d300-open-source-references.md`](docs/d300-open-source-references.md)（外部开源参考：三梯队、按缺口速查、已集成/明确排除项） · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md)（**强制规定**：每次上传必须同步更新 README + 全仓禁止本地路径，提交前跑 `check_upload_rules.py` 校验；含完整本地路径口径） |
| [`results/analysis/`](results/analysis/README.md) | **351 篇专题报告** + [屏幕画廊](results/analysis/ui_gallery.html)（180 张真实固件屏，三语）+ `screens/`（243 张 PNG）+ `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) 主题索引 |
| [`results/`](results/README.md) | 真机 PTP 探测、RealOS 活跃统计、历史 `frbox/` 存档 | [`results/README.md`](results/README.md) |
| 根目录 | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 已知问题 · [`BUILD.md`](BUILD.md) 构建入口与历史 · [`data/README.md`](data/README.md) 固件说明 · [`emu/NOTICE.md`](emu/NOTICE.md) 许可证 | — |

## 合规与延伸阅读

- `data/B3000112.bin` 为 **D300 1.12B 修改版固件**（64GB FAT32 修复 v3，SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`），发布与下载见 **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**；说明见 [data/README.md](data/README.md)。
- `data/A3000111.bin`、`data/B3000111.bin` 为尼康公司固件镜像（当前仓库历史中已包含，提交 8cdb101），仅用于兼容性分析；如需对外分发请先移除；`emu/fr30.cpu` 与 `emu/fr30-opc.c` 来自 GNU binutils（GPLv3，见 [emu/NOTICE.md](emu/NOTICE.md)）。`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 延伸文档：[qemu-fr/README.md](qemu-fr/README.md)（阶段 1/2 工程细节）· [qemu-fr/docs/README.md](qemu-fr/docs/README.md)（工程专题索引）· [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [d300-open-source-references.md](docs/d300-open-source-references.md)（可完善本模拟器的外部开源项目汇总）· [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md)。
