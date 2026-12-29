# Known Issues

> 2026-12-29 整理：本文件只维护**当前**仍开放的已知问题、精简基线与高频方法论陷阱；§一.1 的 Round 48–136 逐轮明细与旧「最近提交」长记录已移入 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)（整理前原文快照，逐字保留、仅改写相对链接前缀）。更早的 Round 17–65 明细见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md)，Round 1–17 全文快照见 [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md)，原 KI#1–#422 台账见 [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指上述归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2026-12-29）

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 上传规范 | 两条硬性规定（2026-12-27 起强制）：① 每次上传必须同步更新 `README.md` 当前状态段；② 全仓禁止本地主机路径（客户机 `A:\` 与 `$HOME/d300work` 可移植变量豁免）。统一由 `check_upload_rules.py` 校验 | [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；Round 55/56/62 全量 71/71，Round 64 合并复跑 71/71） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：325 个探针 0 FAIL / 77 条既有 WARN**；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **315 篇**（`results/analysis/*.md`，不含该目录 README）+ `screens/` 243 张 PNG + `artifacts/`（`r3_*`–`r161_*`） | [`results/analysis/README.md`](results/analysis/README.md) |
| 最近提交 | **最新提交**：Round 161（2026-12-30）——追出 Task6 stacd=1 启动上游（90 s、12 运行、并发 6；静态 7 + 动态 14 + 汇总 1，`probe_r161_task1_boot_timer_chain_spawns_task6_stacd1.py` **22 PASS / 0 FAIL**）：Task1 0x81360→0x81400→0x81744 调度 0x8225E（`[0x417EC]` 回调链 0x8225E→0x82278→0x82298→0x822B6，`[0x417F0]` 倒计时 0xC/10/8/30），0x822A2 sta_tsk(6,1) 启动 Task6 stacd=1；后期 Task1 0x816D2 sta_tsk(6,2) 返回 E_OBJ（0x816D4 r12=0xFFFFFFC1）。 |
| 前序提交 | Round 160（`06e6b63`；去掉 setflg-on-pc=0x81720 诊断 Task6 stacd=1 占用致 sta_tsk(6,2)=E_OBJ、case2 0 命中，21 PASS） · Round 159（`4c62ba8`；默认关延迟 UART1 注入口打通 writer B，Task1 越过 0x8C79C 并自终止，15 PASS） · Round 158（`eea0d65`；flag7 0x2000 三写者触发条件定位，15 PASS） · Round 157（`9b310e1`；默认关 `D300_A_DMA208` 补齐 DMA 完成侧，vec `0x21`→`0xAF7B6` flag10 `0x0400` 首次实跑，13 PASS） · Round 153（`d9f35cc`；`0xAF6F0` 清 bit7 归因纠正与 writer1 门链反事实，12 PASS） · Round 152（`bd8bae0`；staged evtat 首次到 G6 与 bit7 瞬态，13 PASS） · Round 151（`4b05cf4`；`[0xB1]` bit6 外部事件锁存位与诊断 ch0 回调链，13 PASS） · Round 150（`64f9143`；`0xAD74C` 模式选择器与回调/ISR 全链，20 PASS） · Round 149（`b5dcb73`；G6 `flag1 0x4000` 三写者前置门：共同守卫 `[0x458D9]` `btsth u4=14` 掩码 0xE0 放行；写者1 `0xADED0` 因 `[0x44C92]` bit7=0 回环；写者2 `0x8062A` 因 `[0x3F404]` bit7=0 恒跳过；写者3 上游 `0xB57F8` 在写者1 下游且 `[0x458F0]` bit7=0，18 PASS） · Round 148（`2dc46a5`；B Task17 `0x1391F0 sys_dly_tsk(1)` 因无内核 tick 阻塞，既有默认关 `D300_CF=1`+`D300_TIMER_TICK=1` 下 cmd09 入队、A G4/G5 解除，Task1 推进到 G6 `0x8195E wai_flg(1,0x4000,2)`，24 PASS；`flag1 0x4000` 写者条件留待 R149） · Round 147（`b8c123a`；`flag9 0x1000` 由真实 B cmd05/`0x82618` 在 46 s 长窗自然置位，Task1 越过 G2/G3 到达 G4 `0x81700 wai_flg(9,0x800,2)`，13 PASS） · Round 146（`82508bb`；`flag4 0x100/0x200` 两轮诊断唤醒驱动 `0xA6CAA set_flg(4,0x2000)`，Task1 越过 `0x81622` 并在 5 s 窗到 `0x81654 wai_flg(9,0x1000,2)`，**15 PASS**；`flag9 0x1000` 写者由 R147 补证） · Round 145（`39ea121`；`[0xBE]` 增量轮询/`[0x06]` bit1 门反事实：Task6 唤醒后改槽 `0xA95F2`、`clr_flg(~0x200)` 并卡 `0xA8FC6 wai_flg(4,0x200,0)`，20 PASS） · Round 144（`8ad8f77`；合成 vec `0x3E` 推进到槽 `0x3F0E4=0xA9616` 后卡 `[0xBE]` 轮询环，12 PASS） · Round 143（`52a59fb`；纯只读双固件联动补证：槽 `0x3F0E4` 唯一调用者为 vec `0x3E` ISR `0x8129C`/`0x812F0`，缺 vec `0x3E`/`[0xB1]` 事件源，11 PASS） · Round 142（`07e817e`；双固件联动勘误：A 侧 flag4 写者回调槽归属、B 侧 `0x12E4C8` 非永久等待，`15 PASS`；`r22_flag4_560.md` 已按 R143 补 vec0x3E 勘误） · Round 141（`5cc5edb`；沿 `0x8133A` 复核 Task1/Task6 flag4 阻塞与任务表偏移，`18 PASS`；其“全部排在 `0xA7FC6` 之后/Task6 自身锁死”已按 R142 勘误） · Round 140（对附件 §9.4 只读 `12 PASS`；其 `0x8157C` 阻塞结论已按 R141 更正为 wait 已返回、实际阻塞 `0x81622`） · Round 139（对附件 §9 只读取证，`10 PASS`；EA bit7 置位点结论已按 R140 更正，B 永久等待 `0x12E4C8` 已按 R142 更正） · Round 138（`26dbb6a`；两默认关开关 `D300_A_UART3_MODE2_TX_ACK`/`D300_CTR5C_SPI_GATE_NATURAL` 落地，`10 PASS`；R139 补记其 `250/236/4` 为双稳态可观测） | [`docs/progress-log.md`](docs/progress-log.md)、[`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md) |

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

- **已建立的物理链路与协议模型**：A↔B 实为 1 字节全双工 SPI 移位寄存器（Clock 0 `A->02/B->01`、Clock 10 `A->00/B->~01=FE`、`0x01+0xFE=0xFF`）；`d300_ab_bridge.py --spi-duplex` 与 CTR5C 帧口/逐字节模式、A-CPU UART3（`0x90..0x97`/vec `0x24`）配置模型均已落地。统一帧契约为 11 字节 `X 00×9 Y`、`frame[9]==0x00`、`X+Y==0xFF`；`D300_A_IPC_RESP_FIRST`/`_LOG` 提供默认关帧重映射可观测性。命令表 A `0x0E6908` 80 项 / B `0x1BC020` 70 项经消息目录核对为 **0 unknown IPC messages**（MATCH 59 / DIFF·SPEC 11）。见 [`r50_spi_duplex.md`](results/analysis/r50_spi_duplex.md)、[`r58_checksum_unify.md`](results/analysis/r58_checksum_unify.md)、[`r98_ipc_msgcat.md`](results/analysis/r98_ipc_msgcat.md)。
- **方案 B 下已自然推进的链路**：Round 123 起 `[0x41A5E]` 在方案 B 自然走到 cmd `07/29/05/45/0B`，cmd 0x07/0x05 双边 AND 握手完成（`[0x3F0EA]` 0x00→0x10→0x30、`[0x3F0EB]` 终值默认 `(v&0x83)|0x68`），Task1 G2 门自然放行（`0x081656` 命中 1 次）；cmd 0x05/0x07 载荷逐字节落入 A 表 `a_p2`（`0x0AD716` memcpy）。Round 125–128 还原 `0x0A1798` 唯一上游 `0x0988E0→0x098924→0x0A156C` 与 Task5 重启式生命周期；Round 131 确认 `0x82E2A` 唯一调用点 `0x08169E/0x0816A2`、含 3 处 `sys_set_flg(9,0x100)`，方案 B 下经 `0x82F14` 出口；Round 133 完成 `[0x3F0EA]/[0x3F0EB]` 自然写者；Round 134 定位 `[0x3FDF6]` 流缓冲唯一间接写者 `0x08E83C`。逐轮细节见 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md) §A。
- **当前阻塞（最新实证）**：
  - **纯默认 / 零旋钮**：Task1 状态 0 宿主 `0x081400` 可自然通过 `0x81490(3,0x2000,2)`、`0x8157C(9,0x400,2)`、`0x815C6(9,0xE000,2)`（R141 零旋钮 10 s：`0x8157E` 命中 1 次证明 `0x8157C` wait 已返回，更正 R140 误判），最终停在 `0x081622 wai_flg(4,0x2000,2)`（`0x81622` 1 次、`0x81624` 0 次）；分发器返回点 `0x81362` 仍为 0 次，`[0x3F40C]` 无任何非零写；Task6 `0xA6A30` 先停在 `0xA7FC6 wai_flg(4,0x780,2)`（`0xA7FC8` 0 次）。**R142 更正**：Task6 的 9 处 `0x780` 写者中 8 处位于注册回调槽函数（`0x3F0E4/0x3F07C/0x3F020`，可由 vec `0x11/0x25`/共享派发器独立调用）、仅 `0xA8158` 为本地函数 `0xA8024`；7 处 `0x2000` 写者中 5 处数值上在 `0xA7FC6` 之前。零旋钮 10 s 抽查回调入口/本地函数/写者均 0 命中 → 不是 Task6 顺序自锁，而是外部回调/ISR 事件源未到达。
  - **方案 B**：42 s 下 `0x81362` 仍 0 次、状态 1 站点 `0x82384` 与状态 0x10 站点 `0x84EB6` 均 0 次；阻挡点为 `0x081700 wai_flg(9,0x800,2)`。flag9 `0x800` 全镜像唯一立即数形态写者为回调 slot4 `0x08261C`（先自清 `[0x3F16C]` 再 `0x08262E set_flg(9,0x800)`）；分发器 `0x0AD112` 由 `[0x41A5E]×12+0x0E6908` 的 slot 查回调表，cmd 0x09 对应 slot4，但方案 B 42 s 恰 14 条命令 `[01,02,04,18,03,11,15,2c,01,07,29,05,45,0b]` 无 09。见 [`r135_9dc94_return_81700_gate.md`](results/analysis/r135_9dc94_return_81700_gate.md)。
  - **状态 1/0x10 激活面**：6 处 `sys_sta_tsk(1,·)` 落入 5 宿主 `0x82334/0x84900/0x85958/0x86CAA/0x86CFE`；`0x82334` 由周期派发器 `[0x3F40C]` bit1（`0x80836 btstl #2`）、`0x84900` 由 bit5（`0x80860 btsth #2`）门控，`0x84900` 尾跳 `0x84BCC` 按 `r8`/`[0x45575]` 选三宿主；所有站点均须状态 0 宿主 `0x081400` 先返回。状态 0 宿主含 11 处 `wai_flg`：`0x81490(3,0x2000,2)`、`0x8157C(9,0x400,2)`、`0x8159E(9,0x40100,0)`、`0x815C6(9,0xE000,2)`、`0x81622(4,0x2000,2)`（G1）、`0x81654(9,0x1000,2)`（G2）、`0x81680(9,0x100,2)`（G3）、`0x81700(9,0x800,2)`、`0x81720(4,0x800,2)`、`0x81732(9,0x200,2)`、`0x818B8(9,0x60,2)`。见 [`r136_task1_state_activation.md`](results/analysis/r136_task1_state_activation.md)。
  - **B 侧 cmd 0x09 发送链（Round 137 附件核验）**：`0x19EA1E` 两处 `0x12E6F8` 入队（`0x19EAA6` 延迟槽 `r4=9` → cmd 0x09；`0x19EB5E` 延迟槽 `r4=0xB` → cmd 0x0B，条件为 `[0x9F5A321D]` 变化），调用者 ldi PC `0x1383A6/0x1384FC`、真实 call PC `0x1383AC/0x138502`；`0x208A22` 5 处 ldi PC `0x20F8DE/0x21D60C/0x21F5AC/0x228E8A/0x228EAE`、call PC 均 +6；`[0x9F59705A]` 10 处附件地址为 ldi 操作数字段（指令 PC+2），真实 PC `0x12EE16/0x138230/0x1382F6/0x138642/0x21810A/0x21812E/0x2182E4/0x218374/0x218522/0x242C94`，5 处直接字节写全清 0、其余只读；方案 B 38 s 阳性对照 `0x12E6F8` 6 次无 r4=9，`0x19EA1E/0x208A22` 均 0，stw 705A 三轮仅开机 `0x40384` 4B 零写 → 705A 非零门非 38 s 窗口阻塞。见 [`r137_cmd09_enqueue_705a.md`](results/analysis/r137_cmd09_enqueue_705a.md)。
  - **stage-1 去旋钮化与 payload5[21]（Round 138 附件）**：两项提案已以默认关开关 `D300_A_UART3_MODE2_TX_ACK` / `D300_CTR5C_SPI_GATE_NATURAL` 等价落地（旧 `D300_A_UART3_TX_ZERO_ACK` / `D300_CTR5C_TX_IRQ_SPI_GATE` 保留，后者显式 `=0` 为 opt-out）；38 s 裸跑无 evtat/无旧旋钮 D0 `65/27/cmd02=2` → D1 两开关 `231/216/cmd02=2`（D2 opt-out `99/34/cmd02=2`），附件声称 `250/236/4` 未复现。payload5[21]=`0x9F58D4BD` 全镜像 21 处引用，属性表 `0x1CB28C={0x9F5B53C1,0x187DA0,0x187E96}`，`0x12DE90`/`0x187E32`/`0x187E42` 为 `ldi:32` 指令 PC（附件列为操作数地址 +2），`0x187E4A` 掩码 `0xFFFFFF3F`；该 G1 模式门源字节受 B 侧属性 setter/getter 与上下文状态影响，且 Round 124 实测自然 P5[21]=`0x00`。见 [`r138_zero_knob_stage1.md`](results/analysis/r138_zero_knob_stage1.md)。
  - **A 侧退出路径与 `[0x3F0EA]`/`[0x3F5D4]` 双门控（Round 139 附件 §9 核验）**：纠正附件位测试/路径误判——`0xACD18 btstl #8,r0` 掩码 `0x08` 测 `[0x3F0EA].bit3`（非 bit7）；bit7 检查是 `0xACD10 btsth #8,r9` 对 `[0x3F5D4]`（其前 `0xACCAC/ACCB0` 先测 `[0x3F5D4]` bit6/bit7 才进入 `0xACD10`）；`0xACD14` 才载入 `[0x3F0EA]`。零旋钮 38 s `0xACD14` **0 命中**、`0xACD02` 8 次：实际走 `0xACCF2 beq 0xACD02`（`[0x3F8C6..0x3F8CE]` 五半字全零）`→ 0xACD02 call 0xAD67C(0xACAFE,2) → 0xACD0E bra 0xACDAA → 0xACDB8 sys_ext_tsk → 0xACDBA → 0xADEC8 wai_flg(0xA,0x2800,2)`，B 停在 `0x12E4C8 wai_flg(3,2)`（`r5=3,r6=2`；**R142 勘误**：10 s、B `reglog-max=128` 下 `0x12E4C8` 返回 16 次、`0x12FE50 set_flg(3,2)` 命中 43 次、`0x12FE20` 0 次，B 非永久等待，旧 16 次为 cap16 饱和）。`[0x3F5D4].bit7` 与 `[0x3F0EA].bit3` 为配对位：`[0x41A66..0x41A68]` 三字节全 `0xAA` 时 `0x825AE borh #8,r10`/`0x825AC borl #8,r8` 同时置位并 `sys_set_flg(9,0x2000)`；否则 `0x825C8/0x825C6` 同时清零并 `sys_set_flg(9,0x4000)`。零旋钮 38 s 对 `[0x3F0EA]` 仅见 0x8257E/0x825C6/0x825E0/0x82600 四次写（无 0x825AC、bit3/bit7 无置位；Round 140 更正静态结论：全镜像 EA bit7 另有 `0x81AD4/0x82374/0x823A8` 三处 setter），对 `[0x3F5D4]` 仅开机零写与 0x825C8 清零（无 0x825AE）→ 上游 `0x41A66..68` 从未三字节全 0xAA 是真实前置缺口。38 s 计数可停于 `231/216/2` 或 `250/236/4`（新开关/旧旋钮均可观测），计数不能区分开关来源。见 [`r139_a_exit_gate_3f0ea.md`](results/analysis/r139_a_exit_gate_3f0ea.md)。
  - **Task1 重启链与 `0x8157C` 截断（Round 140 附件 §9.4 核验；R141 更正阻塞点）**：`0x82346 btstl #8,r0` 掩码 `0x08` 测 `[0x3F7B5].bit3`（非 bit7）；`0x8234A btstl #4,r8` 掩码 `0x04` 测 `[0x3F0EA].bit2`（非 bit6）；任一非零 `bne 0x82388`，两路径分别经 `0x82374`/`0x823A8 borh #8,r8` 置 EA bit7、路径 A `0x82372 borh #8,r0` 置 EB bit7，并清 EB bit0（`bandl #0xE`）与 3F40C bit1（`bandl #0xD`），再 `sys_sta_tsk(1,1)`。全镜像 EA bit7 直接置位 3 处：`0x81AD4`（`0x81A2C`←唯一调用 `0x81374 call:d`，经 `0x81A32 ldi #0x3F0EA,r9`）、`0x82374`、`0x823A8`；R139 的 9 个直接站点漏掉这 3 处。`0x8199A` 先 `sys_sta_tsk(10,0)` 再 `sys_sta_tsk(9,0x101)`，`0x819C6 btstl #8,r8`（EA bit3）为 0 跳 `0x819D4` 跳过 `sys_sta_tsk(2,0)`；`0x819D8 borl #2,r0` 作用 r0=EA+1=`0x3F0EB` bit1、`0x819DC borl #1,r8` 作用 r8=`0x3F0EB` bit0，`0x819E2` 才作用 `0x3F40C` bit1；`0x3F0EC` 全镜像仅 `0x81C9E/0x81ED6/0xA146E` 三处引用，不涉及 `0x8199A`。零旋钮 38 s：`0x8133A` 早期命中 **1 次**（`r4=0`），`0x81360 call 0x81400` 后 D1 命中 `0x8157C wai_flg(9,0x400,2)`（1 次，`r5=9/r6=0x400/r7=2`；R141 已证 `0x8157E` 命中 1 次、该 wait 返回且在 `0x81622` 才真正阻塞），返回点 `0x81362` **0 命中** → 上游后续 `0x81366/0x8136A/0x8136C/0x81374` 与 `0x8199A/0x81A2C` 均不可达；`0x80832` 64 拍门命中 16 次（阳性），但 `[0x3F40C]` 无 bit1 置位（仅 `0x80518` 开机零写与 `0x826EC 0→0`），`0x8083A` 0 命中，`0x82334` 唯一立即数引用 `0x8083A` 永不调用。见 [`r140_task1_restart_ea_bit7.md`](results/analysis/r140_task1_restart_ea_bit7.md)。
  - **Task1/Task6 `flag4` 阻塞与 R142 回调语义勘误**：任务表 `13×0x1C @0xFE004`：Task1 记录 `k=1 @0xFE020`（`entry=0x8133A,stack=0x462EC,TCB=0x45A28,f4=0x00020004,f6=0`；`0x80000000 @0xFE01C` 属 `k=0` 记录），Task6 记录 `k=6 @0xFE0AC`（`entry=0xA6A30,stack=0x467D0,TCB=0x45B04,f4=0x00070004`；`0xFE0A0` 是 `k=5 f4=0x00060004`）。零旋钮 10 s 只读 `reglog`：Task1 已通过 `0x81492/0x81544/0x81590/0x815C8/0x825D6/0x8157E` 各 1 次，停在 **`0x81622 wai_flg(4,0x2000,2)`**（1 次，`r5=4/r6=0x2000/r7=2/r12=-46`；`0x81624` 0 次）；Task6 入口 `0xA6A30` 1 次，停在 **`0xA7FC6 wai_flg(4,0x780,2)`**（1 次，`r5=4/r6=0x780/r7=2`；`0xA7FC8` 0 次）。全镜像立即数 `sys_set_flg(4,0x2000)` 恰 7 处 call PC `0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400/0xA8EB8/0xA9170`（ldi r5=call−8 `0xA6AF4/0xA6BB6/0xA6CA2/0xA6CD4/0xA73F8/0xA8EB0/0xA9168`），全部位于 Task6 区段 `[0xA6A30,0xA9A4E)`；其中 5 处（`0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400`）数值上在 `0xA7FC6` 之前、仅 `0xA8EB8/0xA9170` 在后，`0xA7326` 的 4 个直接调用点 `0xA7294/0xA72A2/0xA7774/0xA779A` 与 `0xA8DEC` 的调用点 `0xA6DC2` 也均 `<0xA7FC6`。含 `0x780` 位的 9 处 flag4 立即数写者：`0xA8158(0x200)`、`0xA93A6(0x100)`、`0xA93FA(0x400)`、`0xA9444(0x400)`、`0xA9474(0x80)`、`0xA953E(0x80)`、`0xA9612(0x200)`、`0xA9636(0x200)`、`0xA9652(0x200)`；**R142 勘误**：8/9 位于已注册回调槽函数（`0xA92E8/0xA95F2/0xA9616→0x3F0E4`；`0xA93AE→0x3F07C`，vec `0x25=0x80DDA` 读槽间接 call；`0xA963A→0x3F020`，vec `0x11=0x809F0` 读槽间接 call），仅 `0xA8158`（`0xA8024` 本地，无大端指针/立即数引用）非槽回调；区外唯一 flag4 立即数写者 `0xD9810` 只置 `0x8000` 不交 `0x780`。零旋钮 10 s 动态：A `0xA7FC6=1`，回调入口 `0xA93AE/0xA92E8/0xA95F2`、本地 `0xA8024`、写者 `0xA7400/0xA8EB8` 全 0 命中。B 侧（R142）：含 bit1 的 flag3 立即数 `set_flg` 仅 `0x12FE44(0x6,包装 0x12FE20)` 与 `0x12FE50(0x2,包装 0x12FE48)`；B vec `0x20(0xEFF7C=0x12FE54)` 读 `[0x9F58DA85]` 查表 `0x1BC480`（`0x12FE12/14/20/48`）：status `2→set_flg(3,6)`、`3→set_flg(3,2)`；10 s、`reglog-max=128`：B `0x12E4C8` 返回 16 次、`0x12FE50` 命中 43 次（>旧 cap16）、`0x12FE20` 0 次 → B 非永久等待。见 [`r142_flag4_writer_callback_semantics.md`](results/analysis/r142_flag4_writer_callback_semantics.md)、[`r141_task1_task6_flag4_deadlock.md`](results/analysis/r141_task1_task6_flag4_deadlock.md)。
  - **共享槽 `0x3F0E4` 派发者定位（Round 143）**：槽 `0x3F0E4` 的 3 个 flag4 `0x780` 回调（`0xA92E8/0xA95F2/0xA9616`）唯一调用者是 **A vec `0x3E` ISR `0x8129C`**：向量表 `0xFFC00+(255−0x3E)×4=0xFFF04` 值 `0x0008129C`（`stm0 @0x8129C / stm1 @0x8129E … reti @0x81300`；相邻 vec `0x3D`=`0xFFF08`→`0x00081236`）。ISR 内 `0x812A6 ldi 0x3F0E0,r4`、`0x812AA ldi 0x3F0E4,r8`、`0x812AE ldi 0xB1,r0`，以 `[0xB1]` 的 `btsth` 位测试为门：第一分支 `0x812C4 ld r0,[r4] + 0x812CC call @r0` 调槽 `0x3F0E0`，第二分支 `0x812D2 ldi 0xB1,r0 + 0x812D6 btsth + 0x812E8 ld r0,[r8] + 0x812F0 call @r0` 调槽 `0x3F0E4`。全镜像立即数 `0x3F0E4` 引用 15 处（`0x812AA/0xA7F7E/0xA80EC/0xA8138/0xA8184/0xA8F76/0xA931C/0xA9396/0xA93C4/0xA9578/0xA9602/0xA9626/0xF37C6/0xF87D2/0xFB7C6`），仅 `0x812AA` 后接同寄存器 `ld+call`，其余 14 处均为 `st/stb/sth` 写者 → `0x812F0` 是 `0x3F0E4` 唯一间接 `call` 消费点。QEMU `qemu-fr/hw/fr/*.c` 扫描无 `fr_request_irq(...,0x3E)` 字面量请求、无 vec `0x3E` 宏；模型无 vec `0x3E` 事件源与 `0xB1` DirectPage 模型（R22 候选向量清单漏列 vec `0x3E`，已补勘误）。零旋钮 10 s 只读 reglog：A `0x8129C/0x812F0/0x812D2/0x812CC` 全 **0 命中**；同轮 B `0x12E4C8` 返回 **14 次**（另一轮 16 次，均 `>=2`），阳性对照 A `0xA7FC6` **1 次**（`r5=4/r6=0x780/r7=2/r12=-46`）→ `0x3F0E4` 回调不是未注册，而是 vec `0x3E` 事件从未到达，B vec20/status3 循环仍在跑。见 [`r143_vec3e_slot3f0e4_dispatcher.md`](results/analysis/r143_vec3e_slot3f0e4_dispatcher.md)。
  - **vec `0x3E` 诊断反事实与 `[0xB1]`/`[0xBE]` 位语义（Round 144）**：静态解码 ISR `0x8129C` 双通道门：ch0（槽 `0x3F0E0`）`0x812B2 btsth #4`(bit6=0x40)+`0x812BA btsth #1`(bit4=0x10)→`0x812C2 bandh #11`(keep 0xBF 清 bit6)+`0x812CC call`，否则 `0x812B4/0x812BC beq→0x812D2`；ch1（槽 `0x3F0E4`）`0x812D6 btsth #8`(bit7=0x80)+`0x812DE btsth #2`(bit5=0x20)→`0x812E6 bandh #7`(keep 0x7F 清 bit7)+`0x812F0 call`，否则 `0x812D8/0x812E0 beq→0x812F6`。已盘点 `[0xB1]` RMW 站点（init `0xA8290/0xA8296/0xA829A`、cb_SH `0xA930C/0xA9312/0xA9330/0xA9336/0xA938E/0xA9392`、cb25 `0xA93D4/0xA93DA`、cb11 `0xA9570/0xA9574/0xA95FA/0xA95FE`）中，唯一置位是 cb_SH `0xA9330 borh #2`(bit5)/`0xA9336 borl #2`(bit1)，bit7 只见清除（init `0xA8290`、ISR `0x812E6`）→ `[0xB1].bit7` 外部事件状态、bit5 使能；boot `0x22` 等待 bit7。仅用既有默认关诊断开关（`inject-on-pc=0xCE136` 单次、`inject-on-pc-vec=0x3E`、`inject-level=0x1E`、`inject-set-addr=0xB0`、`inject-set-mask=0x00A0`，A/B 双机零旋钮 5 s）：阴性（不置 bit7）`vec0x3E` 受理 1 次但 `0x812F0` **0**、桥 `phase=spi b_count=123 xfers=110 cmd02=2`；阳性日志 `0x000000b0: 0x0022 -> 0x00a2`、`0x8129C=1`、`0x812F0=1`（`r0=0xA92E8/r4=0x3F0E0/r8=0x3F0E4`）、回调 `0xA92E8=1`、`0xA9320=1`（`r0=0xA9616/r12=0x3F0E4/r8=0xBE/r10=0x560`）写槽 `0x3F0E4=0xA9616`，随后 `0xA9348 lduh [0xBE]` 轮询环（回边 `0xA9354 blt→0xA9348`）在 `reglog-max=64` 下饱和 **64** 次，桥 `phase=c01 b_count=1 xfers=0`；基线无注入 `0xA9348=0`、桥 `phase=spi b_count=127 xfers=114 cmd02=2`；`0xA93A6/0xA9616/0xA7FC8` 均 0 命中 → 合成事件只推进到槽改写，下一阻塞点=`[0xBE]` 16 位硬件输入无模型/语义；本轮为诊断反事实、非自然模型、未改 C/H。见 [`r144_vec3e_counterfactual_b1_be.md`](results/analysis/r144_vec3e_counterfactual_b1_be.md)。
  - **`[0xBE]` 增量轮询、`[0x06]` bit1 门与 Task6 唤醒反事实（Round 145）**：静态解码 `[0xBE]` 轮询是相对 `r4` 快照增量：`0xA9338 lduh [0xBE]->r4`、`0xA933A lduh -> r0`、`0xA933C sub r4,r0`、`0xA9342 and 0xFFFF`、`0xA9344 cmp #2`、`0xA9346 bge->0xA9356` 跳过轮询；否则 `0xA9348 lduh [0xBE]->r0`/`0xA934A sub`/`0xA934C ldi 0xFFFF`/`0xA9350 and`/`0xA9352 cmp #2`/`0xA9354 blt->0xA9348` 自旋；`0xA9322 lduh [0xBE]->r13` + `0xA9324 ldi 0x7A2` + `0xA9328 add` 为旁路拷贝。出环后 `0xA9356 ldi #6,r0`、`0xA935A btstl u4=2,ri=0`（u4 直接作掩码 0x02 测 `[0x06]` **bit1**，非 R144 报告所写 bit2）、`0xA935C bne->0xA938A`：清 B1 bit5/bit1（`0xA938E bandh #13`/`0xA9392 bandl #13`）、清槽 `0x3F0E4=0`（`0xA9396 ldi 0x3F0E4,r12`/`0xA939A st`）、`0xA93A6 int 0x40`=set_flg(4,0x100)，`0xA93A8 ld`/`0xA93AA ldm1`/`0xA93AC ret`；为 0 时 `0xA935E..0xA9386 bra:d->0xA93A8` 无 int、不置 flag4。Task6 被 0x100 唤醒后的静态路径：`0xA7FC8 st`（`0xA7FC6` 返回点）→`0xA7FD0 beq->0xA800A`→`call 0xA8022`（测 0x100、r4=0x7A2、`0xA8044 ldi 0xA8F58,r12`/`0xA8048 call`）→`0xA8F72 ldi 0xA95F2,r0`/`0xA8F76 ldi 0x3F0E4,r12`/`0xA8F7A st` 改槽→`0xA8F7E ldi32 0xFFFFFDFF,r5`/`0xA8F84 ldi8 0xD1,r12`/`0xA8F88 int 0x40`=clr_flg(4,~0x200) 只保留 0x200→`0xA8FC6 int 0xD2`=wai_flg(4,0x200,0)，下一 PC `0xA8FC8`。动态 A/B 双机零旋钮 5 s + 既有默认关诊断开关（合成 vec0x3E 固定 `inject-on-pc=0xCE136`/vec0x3E/level0x1E/`inject-set-addr=0xB0`/mask0x00A0；反事实 `fr-cpu.poke-on-pc=0x0A9338`/`poke-set=BE:0002,06:0200`/`poke-max=1`）：D0 基线 `0xA9348=0` 桥 spi；D1 仅 vec0x3E+B1 时 `0xA9348` 饱和 64、phase=c01 b_count=1；D2a–c 仅 `[0xBE]|=2` 时 `0xA9356=1`（r0=6/r4=0/r8=0xBE）但 `0xA938A=0`、`0xA7FC8=0`、桥 spi b_count=128；D3a–h `[0xBE]|=2`+`[0x06]|=0x02` 时 `0xA9356=1`→`0xA938A=1`→`0xA93A6=1`（r4=4/r5=0x100）→`0xA7FC8=1`（r5=4/r6=0x780/r7=2）→`0xA8FC6=1`（r5=4/r6=0x200/r7=0）而 `0xA8FC8`/`0xA6AFC`/`0x81624` 均 0；D4a/b 边界 `[0xBE]|=1`（增量 1<2）即使 `[0x06]|=0x02` 仍 `0xA9348` 饱和 16、`0xA9356=0`、phase=c01。结论：`[0xBE]` 增量 ≥2 可出环，`[0x06]` bit1=1 才走 `0xA93A6 set_flg(4,0x100)` 分支并唤醒 Task6，Task6 随后推进到 `0xA8FC6 wai_flg(4,0x200,0)` 永久阻塞；`[0xBE]`/`[0x06]` 真实硬件来源仍未建模；本轮诊断反事实、未改 C/H、非自然打通。见 [`r145_be_delta_poll_exit_task6_wake.md`](results/analysis/r145_be_delta_poll_exit_task6_wake.md)。
  - **`flag4 0x100/0x200` 两轮唤醒与 Task1 越过 `0x81622`（Round 146）**：静态 `0xA7F10` 每轮先 `0xA7F6C..0xA7F78 clr_flg(4,0xFFFFF87F)` 清 `flag4 0x780` 位并 `0xA7F7A..0xA7F82` 把槽 `0x3F0E4` 重置为 `0xA92E8`，再 `0xA7FC6 wai_flg(4,0x780,2)`；返回后 `0xA7FD0` 测 `0x80` 位，为 0 走 `0xA800A call 0xA8022`，`0x100` 分支经 `0xA8044/0xA8048 call 0xA8F58` 写槽 `0xA95F2`、`0xA8F88 clr_flg(4,0xFFFFFDFF)` 只留 `0x200`、`0xA8FC6 wai_flg(4,0x200,0)`；槽回调 `0xA95F2` 在 `0xA9606` 清槽并 `0xA9612 int 0x40=set_flg(4,0x200)`，ISR `0x8129C` 在 `0x812E8/0x812EE/0x812F0` 读 B1 条件并间接 call。仅用既有默认关诊断开关（A 侧 `fr-cpu.setflg-on-pc=0x0A7FC6`/`setflg-id=4`/`setflg-bits=0x100` + `fr-cpu.inject-on-pc=0x0A8FC4`/`inject-on-pc-vec=0x3E`/`inject-level=0x1E`/`inject-set-addr=0xB0`/`inject-set-mask=0x00A0`；无 poke；A/B 双机零旋钮 5 s）：`set_flg(4,0x100)` 2 次、vec `0x3E` 注入/受理各 2 次、`0xA95F2` 2 次；Task6 经 `0xA6BF2→0xA6C02→0xA6C28→0xA6C50→0xA6C88→0xA6C96→0xA6CAA`，在 `0xA6CAA` 以 `r4=4/r5=0x2000/r12=0xFFFFFFD0` 执行 `set_flg(4,0x2000)`（其余 6 处 `0xA6AFC/0xA6BBE/0xA6CDC/0xA7400/0xA8EB8/0xA9170` 均 0 命中）；Task1 `0x81624` 命中 1 次（`r5=4/r6=0x2000/r7=2`）越过原阻塞，基线无开关 0 次；随后停在下一等待 **`0x81654 wai_flg(9,0x1000,2)`**（1 次，`r5=9/r6=0x1000/r7=2`，下一 PC `0x81656` 0 命中，桥 `phase=spi b_count=133 xfers=120`）。`probe_r146_flag4_200_task1_unblock.py` **15 PASS / 0 FAIL**（静态/纯函数 5 + 动态 9 + 汇总 1）；诊断反事实、未改 C/H/环境变量/自然 RAM，非自然打通；`flag4 0x100/0x200` 与 `flag9 0x1000` 自然事件源仍未建模。见 [`r146_flag4_200_task1_unblock.md`](results/analysis/r146_flag4_200_task1_unblock.md)。
  - **G6 `flag1 0x4000` 三个写者前置门（Round 149）**：共同守卫 `[0x458D9]` 的 `btsth u4=14` 真实掩码 `(14<<4)&0xFF=0xE0`（bits5–7），运行期 `[0x458D9]=0x04` → `&0xE0=0` 放行（纠正此前把 u4 当掩码 `0x0E`/bits1–3 的初读）。写者1 `0xADFC2`：`0xAD7A0 call→0xADE7E` 入口 1 次；循环体 `0xADEB6` 7 次、门槛 `0xADED2` 6 次、回环 `0xAE05E` 6 次；`0xADED0 btsth u4=8,@[0x44C92]` 测 bit7，`[0x44C92]=0x02` → 每次 `0xADED4 r12=0xAE05E` 回环，`0xADF62`/`0xADF74`/`0xADFB4`/`0xADFC2` 均 0 命中；`[0x44C92]` bit7 唯一直接置位者 `0xB81B6`（`0xB81BA borh u4=8`）及其调用点 `0xDEC6C`/`0xDED02` 均 0 命中。写者2 `0xAF6B6`（函数 `0xAF64C`）：唯一直接调用点 `0x8062E` 被 `0x8062A btsth u4=8,@r10`（`r10=0x3F404`，`[0x3F404]=0x00`）恒跳过（`0x805D6=4`/`0x8062A=16`/`0x8062E=0`/`0x80634=16`）；即使调用，`0xAF65E/0xAF664` 比较 `[0x45900]` 与 `[0x3F755]=0x02` 不等会在 `0xAF666` 早退。写者3 `0xB6664`（函数 `0xB65E4`）：唯一直接调用点 `0xB5818` 位于 `0xB57F8`，而 `0xB57F8` 直接调用点仅 `0xADF30`/`0xAE010`（都在写者1 后段，被 `0xADED0` 门挡）；函数入口 `0xB65F8 btsth u4=8,@[0x458F0]` 测 bit7，`[0x458F0]=0x00` → `0xB6670` 清 `[0x45902]=0` 早退。`probe_r149_g6_writer_gates_44c92_3f404_458f0.py` **18 PASS / 0 FAIL**（静态 8 + 动态 9 + 汇总 1）；诊断反事实、非自然打通；下一步查 `[0x44C92]` bit7（setter `0xB81B6` 上游 `0xDEC6C`/`0xDED02`）、`[0x3F404]` bit7（候选 setter `0xAE156`）、`[0x458F0]` bit7（候选 setter `0xB6560`）。见 [`r149_g6_writer_gates_44c92_3f404_458f0.md`](results/analysis/r149_g6_writer_gates_44c92_3f404_458f0.md)。
  - **G6 三写者门位的共同上游 `0xAD74C` 模式选择器与回调 `0xAE08A`/ISR `0x812A6`（Round 150）**：模式选择器 `0xAD74C` 由 `r4` 写 `[0x458D9]` 后以 `0xAD78C ldub`/`0xAD78E lsr 5` 取高 3 位分派：0/1→`0xAD7A0 → 0xADE7E`，2→`0xB7F6E`，3→`0xAEBAA`（`[0x3F4CA]` 索引表 `0xE6CC8`：idx0=`0xAEBC4`/1=`0xAEC84`/2=`0xB57F8`/3=`0xB5F2C`/4=`0xB6B4C`/5=`0xB6D66`/6=`0xAED1E`/7=`0xAF922`）；`0xAE08A` 高 nibble=2 经 `0xAF4A6` 置 `[0x44C92]` bit7/`[0x458F0]` bit0，高 nibble=3 经 `0xAE13A` 置 `[0x44C92]` bit6/`[0x3F404]` bit7；`0xB5F2C` 在 `0xB6560` 置 `[0x458F0]` bit7 受 `[0x45928]` bit15 与结构体计数门控；写者1 经 `0xAF436` 把 `0xAE08A` 注册到 `[0x3F0E0]`，ISR `0x812A6` 先测 `[0xB1]` bit6/bit4 才 `0x812CC call`；另一条 `[0x44C92]` bit7 路径 `0xDE9F0 → 0xDEA56 → 0xDEBCE → 0xB81B6` 受 `[0x3F761]` bits2/3、`[0x3F79F]` bit3、`[0x3FAF1]` bit5 门控。动态 15 s：`0xAD758=1`（`r4=0x1`）、`0xAD790 r0=0x0` 只进 `0xAD7A0`；`0xAD798/0xAD79C/0xAD7AC`、`0xAEBAA`/`0xAEBC4`/`0xAEC84`/`0xAED1E`/`0xB5F2C`、`0xAE08A`/`0xAF4A6`/`0xAF4CC`、`0xDE9F0`/`0xDEA56`/`0xDEBCE`/`0xDEC6C` 全 0；`0xAF436=7`（首命中 `r4=0xAE08A`）、`0xAE4B8=6`、`0xAF6E8=6`；ISR `0x812A6=2`（steps `149770205/149771515`，均早于首次 `0xAF436` step `2727122095`）、`0x812CC=0`、`0x81336=5`；转储 `[0x458D9]=0x04`、`[0x458DE]=0x00`、`[0x458F0]=0x00`/`[0x458F1]=0x08`、`[0x3F404]=0x00`/`[0x3F407]=0x80`、`[0x3F4CA]=0x00`、`[0x44C90..93]=0x20/0x00/0x02/0x08`、`[0x44CDE]=0x0007`、`[0x3F0E0]=0x000AE08A`、`[0xB0]=0x00`/`[0xB1]=0x11`（bit6=0）、`[0x3F761]=0x00`/`[0x3F79F]=0x00`/`[0x3FAF1]=0x00`。`probe_r150_mode_gate_ad74c_callback_3f0e0.py` **20 PASS / 0 FAIL**（静态 9 + 动态 10 + 汇总 1）；诊断反事实、非自然打通；下一步查 `0xAD74C` 参数来源、ISR `0x812A6` 触发源与 `[0xB1]` bit6/bit4 置位条件。见 [`r150_mode_gate_ad74c_callback_3f0e0.md`](results/analysis/r150_mode_gate_ad74c_callback_3f0e0.md)。
  - **`[0xB1]` bit6 是固件不可置位的外部事件锁存位；诊断 ch0 事件驱动 ISR→`0xAE08A`→`0xAF4A6`（Round 151）**：A3000111.bin 解码 233,072 条指令，立即数 `0xB1` 引用 35 处（34 组、50 条位测试/RMW、31 条 RMW），置位位仅 `{0,1,4}`、清位 `{0..7}`，**`borh/beorh u4=4`（置 bit6）0 条**；`ldi 0xB0 + mov/add u4=1` 间接访问 7 处全为清位；`0xAF436`/`0xE1B94`/`0xAF476` 与 ISR `0x812C2` 都只清 ch0 bit6，与 ch1 bit7 对称，bit4/bit5 为固件武装使能位。动态（15 s，26 运行，桥全 `phase=spi`）：`inject-on-pc=0x0ADEB6` + vec `0x3E` + `[0xB1]` bit6/bit4 后 `0xAF436=7`（首 `r4=0xAE08A`）、`0x812A6=7`、`0x812CC`/`0xAE08A`/`0xAE0B2`/`0xAE0C2`/`0xAE0F6`/`0xAF4A6`/`0xAF4CC`/`0xAF4D2` 全 7；转储 `[0x3F0E0]=0x000AE08A`、`[0x44C90..93]=0x20/0x00/0x02/0x04`→`0x30/0x08/0x81/0x04`（`[0x44C92]` bit7=1）、`[0xB1]=0x73`、`[0x458F0]=0x01`/`[0x458F1]=0x08`；基线 G1 下 `0x812A6=2`（早期）、`0x812CC`/`0xAE08A`/`0xAF4A6` 全 0。G6 三写者/`0x8195E`/`0x81624` 仍 0，诊断反事实、非自然打通；下一步查 `[0xB1]` bit6 外部硬件源与 ch0 回调/Task6 第二 wait 同窗组合。`probe_r151_b1_bit6_event_isr_callback.py` **13 PASS / 0 FAIL**（静态 4 + 动态 8 + 汇总 1）。见 [`r151_b1_bit6_event_isr_callback.md`](results/analysis/r151_b1_bit6_event_isr_callback.md)。
  - **staged evtat 把 Task1 首次推到 G6 `0x8195E` 后仍阻塞；ch0 回调置 `[0x44C92]` bit7 是瞬态，被 writer1 状态 `0x70` 覆盖（Round 152）**：静态 `0x8170E btsth u4=8` 测 `[0x45571]` bit3；G4b `0x81720=wai_flg(4,0x800,2)` 静态唯一写者 `0xA6D0E ldi20 0x800` + `0xA6D16 int 0x40`（Task6 `0xA6CAA` 之后）；G5 `0x81732=wai_flg(9,0x200,2)`；G6 `0x8195E=wai_flg(1,0x4000,2)`；writer1 循环 `0xADEA4/0xADEA8/0xADEAC call 0xAF436` 在 `0xADEB6` 前，`0xADED0` 测 `[0x44C92]` bit7、`0xADEDA` 测 `[0x3F3FE]` bit1；`0xAF3E4` 把 `[0x44C90]` 高 nibble 写 `0x70` 并清低字节。动态（25 s，并发 4，30 运行，桥全 `phase=spi`）：`evtat-set=0:4:2000,C0000000:4:800` 后 `0x81624`/`0x81654`/`0x81700`/`0x81702`/`0x81720`/`0x81732`/`0x81742`/`0x8195E` 各 1（Task1 首次到 G6）；`0x81960`/`0x8199A`/`0x819DE`/`0x8136C`、G6 三写者 `0xADFC2`/`0xAF6B6`/`0xB6664`、`0xADEDA` 全 0；`0xAF3E4`=11、`0xADEB6`=14、`0xADED0`=11、`0x812A6`=12、`0xAE08A`=12、`0xAF4A6`=12；转储 `[0x44C90..93]` 从 `0xAE0A6` 的 `20/00/00/08`（高 nibble=2）到 `0xAF4D4` 的 `30/08/81/08`（高 nibble=3、`[0x44C92]` bit7=1），再到 `0xADED0` 的 `70/00/00/08`（高 nibble=7、bit7=0），证明回调 bit7 置位瞬态被 `0xAF3E4` 写 `0x70` 覆盖；仅投 `0x2000` 卡 G4b（`0x81720=1`/`0x81732=0`/`0x8195E=0`），无 evtat 卡 G1（`0x81624=0`）。诊断反事实、非自然打通；下一步查 `0xAF3E4` 写 `0x70` 与 `0xAF4CC` 置 bit7 的调用顺序/条件、G6 三写者上游与 `[0x45571]` bit3 自然置位源。`probe_r152_evtat_task1_g6_writer1_bit7_transient.py` **13 PASS / 0 FAIL**（静态 4 + 动态 8 + 汇总 1）。见 [`r152_evtat_task1_g6_writer1_bit7_transient.md`](results/analysis/r152_evtat_task1_g6_writer1_bit7_transient.md)。
  - **纠正 R152 的清零归因：`0xAF6F0` 才是 `[0x44C92]` bit7 真实清零点；writer1 完整门链反事实首次推进到 `0xADFC2 set_flg(1,0x4000)`（Round 153）**：`0xAF6C8` 以 `[0x458FF]`（初值 `0xFA`）递减计数，归零后 `0xAF6E4 btsth u4=1` 测 `[0x44C91]` bit4；bit4=0 走 `0xAF6E8 call 0xAF3E4`、`0xAF6EA call:d 0xAF5E2`、`0xAF6F0 bandh u4=7` 清 `[0x44C92]` bit7；bit4=1 走 `0xAF718`（flag1 `0x200`）跳过。`0xAF3E4` 只写 `[0x44C90]` 高 nibble `0x70`，`0xAF432 bandl u4=0xd` 清 `[0x3F3FE]` bit1；`0xAF4CC borh u4=8` 置 `[0x44C92]` bit7、`0xAF376 borl u4=2` 置 `[0x3F3FE]` bit1。writer1 门链：`0xADED0`（bit7）→ `0xADEDA/0xADEDE`（`[0x3F3FE]` bit1）→ `0xADEE8..0xADEF6 wai_flg(10,0x4400,2)` → `0xADEFA/0xADEFE`（`[0x44C92]` bit6）→ `0xADF36 btstl u4=2`（`[0x44C90]` bit1）→ `0xADF80 btstl u4=2`（`[0x3F0EA]` bit1）→ `0xADFBA/0xADFC2 set_flg(1,0x4000)`；flag10 `0x4400` 三个潜在投递点 `0xAEBC4`/`0xAEC84`/`0xAED1E`。动态（28 s，并发 4，28 运行，桥全 `phase=spi`/`error=None`，`b_count=521–564`）：基线 `0xAF6E8`/`0xAF6F0`/`0xAF432`/`0xAF372`/`0xADED0`=12/12/12/13/12，`0xADEDA`/`0xADEE8`/`0xADFC2` 与 `0xAEBC4`/`0xAEC84`/`0xAED1E` 全 0；STW 实测 [0x44C92] `0xAF4CC` 01→81 13 次、`0xAF6F0` 80→00 12 次、`0xAF3E4` 写 0 次，[0x3F3FE] `0xAF376` 00→02 13 次、`0xAF432` 02→00 12 次。全量反事实 `0xADEDA`/`0xADEE8`/`0xADF08`/`0xADF36`/`0xADF3A`/`0xADF62`/`0xADF80`/`0xADFBA`/`0xADFC2`/`0xAE082` 各 1，`0xADFC2` 首命中 `r4=1`/`r5=0x4000`/`r12=0xFFFFFFD0`；对照去掉 flag10 `0x4400` 时 `0xADEE8=1`/`0xADF08=0`，缺 `[0x44C90]` bit1/`[0x3F0EA]` bit1 时 `0xADF3A=0`，仅在 `0xAF434` 恢复 bit7/bit1 时 `0xADEDA=0`。诊断反事实（`poke-on-pc=0xAF6F2` 四组 RAM 恢复 + 合成 flag10 `0x4400`）、非自然打通；下一步查 `0xAEBC4`/`0xAEC84`/`0xAED1E` 调用条件、`[0x44C92]` bit6 / `[0x44C90]` bit1 / `[0x3F0EA]` bit1 自然来源与 `0xAF6C8` 调度周期。`probe_r153_writer1_gate_chain_af6f0_bit7_clear.py` **12 PASS / 0 FAIL**（静态 4 + 动态 7 + 汇总 1）。见 [`r153_writer1_gate_chain_af6f0_bit7_clear.md`](results/analysis/r153_writer1_gate_chain_af6f0_bit7_clear.md)。
  - **Task6 stacd=1 的启动源就是 Task1 自身启动阶段：0x81360→0x81400→0x81744 调度延迟回调链，0x80588/0x8223A 定时分发到 0x82298/0x822A2 sta_tsk(6,1)（Round 161）**：Task1 入口 0x8133A 在 0x8135C cmp #0,r8 / 0x8135E bne→0x81378 后（本配置 r8=0）于 0x81360 call→0x81400；0x81400 先 clr_flg(4,~0x2000)/set_flg(2,0x4000)/set_flg(6,0x1000)/set_flg(9,4)，再 0x8145A r4=1/r5=0xC/r6=0x8225E、0x81462 call→0x81744；0x81744 写 [0x417F0]=0xC、[0x417EC]=0x8225E、[0x3F404]|=2；0x80588（字表 0xFFF50）0x80602 btstl #2 后 0x80606→0x8223A，0x8223A 递减 [0x417F0]，归零后取 [0x417EC] call r0；回调链 0x8225E（先 call 0xCF4AA）→delay 10→0x82278 set_flg(9,0x400)→delay 8→0x82298/0x822A2 sta_tsk(6,1)→delay 30→0x822B6 set_flg(9,0x200)。动态 12 个 90 s 运行（10 reglog + 2 stw，并发 6；全部 phase=spi/error=None，b_count=1124–1148）：0x81360 1（step 42,376，r8=0/r5=2）；0x81462 1（step 42,563，r4=1/r5=0xC/r6=0x8225E）；0x8225E 1（53,592,693）；0x82284 1（95,572,912，r4=9/r5=0x400）；0x82298 1（136,436,723）；0x822A2 1（141,289,769，r4=6/r5=1/r12 low=0xE9）；0x822C0 1（290,513,545，r4=9/r5=0x200）；0xA6A30 1（139,770,053，r4=1）；0x816D2 1（2,403,032,795，r4=6/r5=2）；0x816D4 1（2,455,418,999，r12=0xFFFFFFC1 E_OBJ）；stw [0x417EC..0x417F4) 见 0x81750 写 [0x417F0] 0→0xC、0x81756 写 [0x417EC] 0→0x8225E 及后续 0x82278/0x82298/0x822B6 指针；stw flag9 0x45CC0 见 0xFED42 置 0x4→0x404（step 103,367,298）→0x604（step 293,586,552）。边界：只读取证未修复；0x81AB2/0x8A87E/0x8A850 未单独打点；未跑全量 gate_all.sh。见 [`r161_task1_boot_timer_chain_spawns_task6_stacd1.md`](results/analysis/r161_task1_boot_timer_chain_spawns_task6_stacd1.md)。
  - **去掉 setflg-on-pc=0x81720 后 G4b 的真实前置阻断：Task6 已被 stacd=1 占用，sta_tsk(6,2) 返回 E_OBJ，case2 从未执行（Round 160）**：g4b+D582 配置剔除 `setflg-on-pc/id/bits` 后 90 s、12 运行（10 reglog + 2 stw，并发 6；全部 `phase=spi`/`error=None`，`b_count=1126–1133`）。reglog：`0x822A2` 命中 1（r4=6/r5=1/r12 low=0xE9，step 131,029,202）→ Task6 入口 `0xA6A30` 命中 1 且 **r4=1**（step 141,277,715）→ `0xA7FC6` 命中 1（r5=4/r6=0x780/r7=2/r12 low=0xD2，step 144,724,154，永久等待）；后期 `0x816D2` 命中 1（r4=6/r5=2/r12 low=0xE9，step 2,857,410,019），返回点 `0x816D4` 命中 1 且 **r12=0xFFFFFFC1（E_OBJ）**（step 2,784,375,550）→ `0xA6CB2`/`0xA6CC4`/`0xA6CDC`/`0xA6D16` **全 0 命中**（Task6 从未进入 case2，也未调用 `0xA89EE`，故不是卡在 0xA89EE 的 7 个短轮询循环）；`0x81720` 命中 1（r5=4/r6=0x800/r7=2/r12 low=0xD2，step 2,641,453,706）；stw flag4 pattern `0x45C70` 无任何 `0x800` 置位（仅 `0xFED42 old=0→new=0x2000` @ step 2,362,983,396）；stw `0x45571` 由 `0x816D8 old=0→new=0x80` @ step 2,515,885,922。静态 7 项：任务表 task1/task6 记录、Task1 `0x816D2 sta_tsk(6,2)`、G4b `0x81720 wai_flg(4,0x800,2)`、Task6 入口 cmp #3→#4→#1→#2 分发、case2 `0xA6CC0 0xA89EE/0xA6CC4 call→0xA6CDC set_flg(4,0x2000)→0xA6D0A chg_pri(6,1)→0xA6D16 set_flg(4,0x800)`、`[0xA89EE,0xA8DEB)` 0 处 int #0x40、`sta_tsk(6,1)` 仅 `0x822A2`/`0x8A850` 与 `sta_tsk(6,2)` 仅 `0x816D2`/`0x81AB2`/`0x8A87E`。边界：只读取证，未修复；`0x8A850`/`0x81AB2`/`0x8A87E` 未单独打点；未跑全量 `gate_all.sh`。`probe_r160_task6_stacd1_blocks_g4b_case2.py` **21 PASS / 0 FAIL**（静态 7 + 动态 13 + 汇总 1）。见 [`r161_task1_boot_timer_chain_spawns_task6_stacd1.md`](results/analysis/r161_task1_boot_timer_chain_spawns_task6_stacd1.md)、[`r160_task6_stacd1_blocks_g4b_case2.md`](results/analysis/r160_task6_stacd1_blocks_g4b_case2.md)。
  - **0x8ECA8 之后补送 A UART1 RX 字节 → writer B（`0x8ECCC→0x8ECFE`）首次自然置位 flag7 `0x2000`（Round 159）**：桥接器 `d300_ab_bridge.py` 新增默认关诊断参数 `a_uart1_late_pairs=0`/`a_uart1_late_start_s=40.0`/`a_uart1_late_period_s=2.0`（默认零改动，未改 QEMU C 模型/默认 env；`env_a` 默认本就含 `D300_A_D592=1`/`D300_A_UART1_IRQ=1`）。90 s、20 运行（4 基线 + 14 延迟注入 reglog + 2 stw，并发 6；全部 `phase=spi`/`error=None`，`b_count=836–1136`）：基线 `0x8ECFE=0`、`0x8ED40=0`、`0x8C600=2`、`0x8199A=0`、vec `0x23` 7；延迟 15 对字节后 `0x8ED40=15`、`0x8ECFE=15`、`0x8EB9E=15`、`0x96AA4=15`、`0x8C562=15`（r5=6/r6=0x80/r7=2），vec `0x23` 22 与 UART1 RX IRQ 22，stw `0x45CA0` 见 `0xFED42` 置 `0x2000` 15 次、`0xFEDD6` 清 15 次；`0x8C5EC`/`0x8C600`/`0x8C60A` 各 3（开机 2+延迟 1，`0x8C600` 第 3 次 r4=1/r5=0x8000），stw `0x45C40` 延迟窗口见 `0x4220→0xC220`；Task1 `0x8C79C=1`（仅原始等待）、`0x8199A=1`、`0x819DE=1`、`0x81378=1`、`0x813D6=1`、`0x813F2=1`（r12=0xEB，sys_ext_tsk），`0x813FE ret=0` → Task1 越过第二次 `0x8C712` 等待、走完主函数`0x8133A` 并自终止。边界：延迟字节为桥接器事件时序诊断注入，writer C（`0x8ED3C`）仍 0 命中，`0x8C562` 15 次中仅 1 次继续到 `0x8C5EC`（flag6 `0x80` 供方待查）；未跑全量 `gate_all.sh`。`probe_r159_flag7_2000_late_uart1_unlock.py` **15 PASS / 0 FAIL**（静态 6 + 动态 8 + 汇总 1）。见 [`r159_flag7_2000_late_uart1_unlock.md`](results/analysis/r159_flag7_2000_late_uart1_unlock.md)。
  - **`flag7 0x2000` 三个自然写者的触发条件定位（Round 158）**：`0x8E954`/`0x8ECFE`/`0x8ED3C` 都是「槽回调」而非任务内联代码：vec `0x12` ISR `0x080A22` 读槽 `0x3F024`（链 `0x8E87E→0x8E91A`）、vec `0x1E` ISR `0x080C52` 经 `[0x595]` bit0 门控读槽 `0x3F054`（链 `0x8ED40→0x8ECCC`、`0x8ED02→0x8ED16→0x8ED2A`）、vec `0x23` ISR `0x080D8A` 读槽 `0x3F074`；writer 尾部先清自身槽再 `set_flg(7,0x2000)`。Task4 `0x8EB2C` 的 `0x8EB52→0x8EBA0` 把 `0x8ED40` 装入 `[0x3F074]`、`0x8EB6A→0x8EC34` 把 `0x8ECA8` 装入 `[0x3F054]` 后阻塞 `0x8EB7A wai_flg(7,0x2000,2)`。动态（g4b+D582，70 s，12 运行，并发 5）：`0x8EC2A` 实写 `[0x3F074] 0→0x8ED40`（step 3,146,632,123），`0x8EB7A` 命中 1（+112 步，r5=7/r6=0x2000/r7=2）；同运行 7 次 vec `0x23`（最大 step 2,720,681,233）与 7 次 vec `0x1E` 都早于安装，安装后仅 1 次 vec `0x1E` 派发槽 `0x3F054=0x8ECA8`，安装后 0 次 vec `0x23`；`0x8ED40`/`0x8ECFE`/`0x8ED3C`/`0x8E954` 全 0、vec `0x12` 受理 0、`0x8EC34` 只被调 1 次（r5=0x8ECA8）；全 12 运行 `phase=spi`/`b_count=946–956`。结论：writer B 自然触发需「`0x8EC2A` 之后来 vec `0x23`（装 `0x8ECCC` 到 `0x3F054`）+ 来 vec `0x1E`」，writer C 需 `0x8EB7A` 返回后 3 次 vec `0x1E`，writer A 需 vec `0x12` 器件源（QEMU 无）；缺的是事件源时序而非固件分支。gap3：70 s `FR-A-D582` 2647 行 = vec `0x1D` 2647、`FR-A-D592` 8 行 = vec `0x1E` 8；`flag4 0x800` 自然源仍未找到。`probe_r158_flag7_2000_writer_triggers.py` **15 PASS / 0 FAIL**（静态 6 + 动态 8 + 汇总 1）。见 [`r158_flag7_2000_writer_triggers.md`](results/analysis/r158_flag7_2000_writer_triggers.md)。
  - **Task4(0xFE01) 自己停在 `0x8EB7A wai_flg(7,0x2000,2)`，Task1 第二次 `0x8C712` 等 flag1 `0x8000` 的供方未闭环（Round 155）**：`0x8C712(r4=0)` 长路径 `0x8C77C clr_flg(1,0xFFFF7FFF)` 为 AND 掩码语义，清除 flag1 `0x8000` 后 `0x8C788 sta_tsk(4,0xFE01)` 启动 Task4；Task4 `0x8C486` 3 次激活（r4 `0x8082/0x8085/0xFE01`）中仅前两次到 `0x8C5EC/0x8C600 set_flg(1,0x8000)`（各 2 次）；第 3 次 `0xFE01` 经 `0x0988E0`/`0x0A156C` 链与 helper 到 `0x8EB2C`，`0x8EB48 wai_flg(2,0x4000,3)` 通过后 `0x8EB60 clr_flg(7,0xFFFFDFFF)` 清 flag7 `0x2000`，随即阻塞在 `0x8EB7A wai_flg(7,0x2000,2)`（`0x8EB9E=0`）；flag7 `0x2000` 三静态写者 `0x8E954`/`0x8ECFE`/`0x8ED3C` 在 50 s g4b 窗口全 0 命中，非侵入 stw `0x45CA0` 全程无 `0x2000`；故 Task1 停 `0x8C79C wai_flg(1,0x8000,2)`（`0x81970=0`），stw `0x45C40` 证实等待时 flag1 bit15=0。沿用 R154 g4b 配置（含 `D300_A_D582=1` 与 `setflg-on-pc=0x81720` 诊断），未改模型/env、未 poke；`probe_r155_task4_fe01_flag7_2000_blocker.py` **14 PASS / 0 FAIL**（静态 5 + 动态 8 + 汇总 1）。见 [`r155_task4_fe01_flag7_2000_blocker.md`](results/analysis/r155_task4_fe01_flag7_2000_blocker.md)。
  - **默认关 `D300_A_D582` 接通 A 侧 `0x580–0x58F` / vec `0x1D`；G6 writer2 首次自然进入，Task1 诊断越过 G6 后停第二次 `0x8C712`（Round 154）**：附件 `d300_g6_d582_patch_bundle.zip` 的默认关模型落入 `qemu-fr/hw/fr/nikon_d300.c`（`D300AD582` 16 B MMIO priority 3、触发 `regs[3]&3==3 && regs[5]&0x10`、0.2 ms 置 `regs[5]` bit0 并请求 vec `0x1D` level `0x10`；仅修正注释寄存器偏移 `0x583(regs[3])`/`0x585(regs[5])`，触发/定时语义保持补丁原样；默认关）。静态：`vec 0x1D` ISR `0x080C24` 清 `[0x585]` bit0 后调用槽 `0x3F050`（`0xAE08A`）；`0xAF558`/`0xB809E`/`0xDD40C` 写 `[0x583]`/`[0x585]`；`0xAE08A` 高 nibble==3 经 `0xAE13A` 置 `[0x44C92]` bit6、`0xAE156` 置 `[0x3F404]` bit7，writer2 `0x8062A` 测 bit7 后 `0x8062E` 调写者2。动态（25 运行=17 g4b + 3 staged + 5 off；g4b/staged 50 s、off 25 s、并发 4；桥全 `phase=spi`/`error=None`，`b_count=534–764`）：`D300_A_D582=1` 时 `0x80C24`/`0xAE13A`/`0xAE156` 各 16（上限）、`FR-A-D582` 日志 2589–2854 条（首行 `vec 0x1D raised regs[5]=0x11`）；writer2 `0x8062A`/`0x8062E` 各 16 首次自然进入；`setflg-on-pc=0x81720` 投 flag4 `0x800` 后 Task1 `0x81720`/`0x81732`/`0x8195E`/`0x81960` 各 1，`0x8196E` 第二次调用 `0x8C712` 后 `0x81970=0`（新阻塞点在 `0x8C712` 内部）；writer1 `0xADEDA=16` 但 `0xADEE8`/`0xADFC2` 与 flag10 `0x4400` 三点 `0xAEBC4`/`0xAEC84`/`0xAED1E` 仍全 0。默认关 off 25 s `FR-A-D582=0`、`0x80C24`/`0xAE13A`/`0x8062E`/`0xADEDA` 全 0 且既有 `0x8195E=1`；D582+staged 卡 G4b（`0x81720=1`/`0x81732=0`/`0x8195E=0`）。边界：触发位保留导致约 2.6k–2.9k 次/50 s 中断洪泛（本轮未改模型语义，待评估边沿/arm 清除条件）；Task1 越过 G6 依赖 `setflg-on-pc=0x81720` 诊断，非全自然打通；`probe_r154_d582_vec1d_g6_writer2.py` **13 PASS / 0 FAIL**（静态 5 + 动态 7 + 汇总 1）。见 [`r154_d582_vec1d_g6_writer2.md`](results/analysis/r154_d582_vec1d_g6_writer2.md)。
  - **B 内核 tick 饥饿解除后的 cmd09→G4/G5→新阻塞 G6 `0x8195E wai_flg(1,0x4000,2)`（Round 148）**：B Task17 入口 `0x137B12`/循环头 `0x137B60`，循环前 `0x137B56 ldi #0x139138,r12`/`0x137B5C call:d` → 帧内 `0x1391EC ldi:8 #0xAB,r12`/`0x1391EE extsb`/`0x1391F0 int 0x40`=sys_dly_tsk(1)，B 默认无 tick 永久阻塞（15 s 对照 `0x1391F2=0`）。在 R147 A 诊断 G1 上加入既有默认关 `D300_CF=1`+`D300_TIMER_TICK=1`（`MS=2`/`VEC=0x18`/`LVL=0x08`/`MAX=0`）：B `0x1391F2=1`、`0x137B60`≥16、`0x19EA1E` 分支 `0x19EAA6` cmd09 call:d=1、`0x12E6F8` 入队 r4 序列 `[1,7,41,5,69,11,16,18,9,18,18]`；A 槽4 `0x8262E`=1（r4=9/r5=0x800）自然置 flag9 0x800 → G4 `0x81700`/`0x81702` 返回、可选门 `0x81720`=1、G5 `0x81732`=1、`0x81742` ret=1 返回 `0x81362`/`0x8136A` 调 `0x818C4`。`0x818C4` 内前置等待通过后停在**新阻塞 G6 `0x8195E wai_flg(1,0x4000,2)`**（r5=1/r6=0x4000/r7=2；下一 PC `0x81960=0`），未到 `0x8136C`/`0x8199A`/`0x819DE`，`[0x3F40C]` bit1 未置位；全镜像 flag1 0x4000 直接写者 `0xADFC2`/`0xAF6B6`/`0xB6664` 动态 0 命中；`0x8C712`/`0x8C79C` 未到达。`probe_r148_btick_task17_cmd09_g4_818c4.py` **24 PASS / 0 FAIL**（静态 7 + 动态 16 + 汇总 1）；诊断反事实、非自然打通；下一步查三个 flag1 0x4000 写者条件及自然 tick 源。见 [`r148_btick_task17_cmd09_g4_818c4.md`](results/analysis/r148_btick_task17_cmd09_g4_818c4.md)。
  - **`flag9 0x1000` 自然写者 `cmd07/05` 与 Task1 推进到 G4 `0x81700 wai_flg(9,0x800,2)`（Round 147）**：静态全镜像 `sys_set_flg(9,0x1000)` 恰两处：`0x825F8`（槽2回调 `0x825DC`，`cmd0x07`：`0x825E0 borh #1,r4` 置 `[0x3F0EA]` bit4、`0x825E4/0x825E8` 清 `[0x3F164]`、`0x825EA btsth #2,r4` 测 bit5，已置位才 `0x825EE..0x825F8` 写 flag）与 `0x82618`（槽3回调 `0x825FC`，`cmd0x05`：`0x82600 borh #2,r4` 置 bit5、`0x82604/0x82608` 清 `[0x3F168]`、`0x8260A btsth #1,r4` 测 bit4，已置位才 `0x8260E..0x82618` 写 flag）；槽表 `0x3F15C`（`0xAD14E/0xAD156/0xAD15E/0xAD166` 安装 slot1=`0x82572`/slot2=`0x825DC`/slot3=`0x825FC`/slot4=`0x8261C`）与 80×12B 命令表 `0x0E6908` 唯一映射 `cmd0x07→slot2`、`cmd0x05→slot3`、`cmd0x09→slot4`；全镜像唯一 `sys_set_flg(9,0x800)` 写者 `0x8262E` 在 slot4 回调 `0x8261C`（`0x82624 r4=9`/`0x82626 r5=0x800`/`0x8262A r12=0xD0`/`0x8262E int 0x40`）。沿用 R146 同一默认关诊断 G1（`setflg-on-pc=0x0A7FC6`/`setflg-id=4`/`setflg-bits=0x100` + `inject-on-pc=0x0A8FC4`/`vec=0x3E`/`level=0x1E`/`set-addr=0xB0`/`set-mask=0x00A0`；不改 C/H、不新增环境变量、不写自然 RAM、不伪造外设事件）把窗口延长到 46 s：D0 5 s `0x82618=0`（`phase=spi b_count=29 xfers=22`）；D1 46 s `0x82618=1`（`r4=9/r5=0x1000/r12=0xD0/r13=0xC`，`[0x3F0EA..3F0ED]=30 68 00 00`）→ 真实 B `cmd07→cmd05` 自然置 `flag9 0x1000`；D2 46 s `0x81656=1`（`r5=9/r6=0x1000/r7=2`）→ `0x81654` 返回；D3 46 s `0x81682=1`（`r5=9/r6=0x100/r7=2`）→ `0x81680` G3 `flag9 0x100` 已自然满足；D4 46 s `0x81700=1`（`r5=9/r6=0x800/r7=2/r12=0xFFFFFFD2`）→ 新阻塞 **G4 `wai_flg(9,0x800,2)`**；D5 46 s `0x81702=0`（G4 未返回）；D6 46 s 唯一写者 `0x8262E=0`（46 s 自然命令序列未发 `cmd0x09`；`phase=spi b_count=356/375`）。`probe_r147_flag9_1000_cmd05_g4_81700.py` **13 PASS / 0 FAIL**（静态/纯函数 5 + 动态 7 + 汇总 1）；仅沿用 R146 诊断 G1、非自然打通；G2/G3 已由真实 A/B 运行自然发生；下一步缺口=B 侧 `cmd0x09` 发送条件（`0x1383A6/0x1384FC`/`0x19EA1E`）与 `flag4 0x100/0x200` 自然来源。见 [`r147_flag9_1000_cmd05_g4_81700.md`](results/analysis/r147_flag9_1000_cmd05_g4_81700.md)。
  - **`[0x3FDF6]` 源块**：唯一间接写者 `0x08E83C`（经 `[0x3FF94]`，调用点 `0x08E60A`）被同函数 `[0x3F7C9].bit7` 门关闭——`0x8E646 btstl #4,[0x6]` 测得 `mem[0x6].bit2=0` → `0x8E692` 置 bit7=0x80 → `0x8E696 bne` 跳过拷贝；且源区 `0x3FD50..0x3FD5F` 全零。即使放行仍需源区非零。见 [`r134_3fdf6_stream_source.md`](results/analysis/r134_3fdf6_stream_source.md)。
  - **`0x82E2A` 与 flag9 `0x100`**：方案 B 下走 `0x82F14` 出口，`[0x3F0EA..ED]=00 68 00 00`；其余出口 `0x82E54`（早退）/`0x82F04`/`0x82F1C` 触发条件与 flag9 `0x100` 自然来源仍未闭合。见 [`r131_82e2a_branch_path.md`](results/analysis/r131_82e2a_branch_path.md)。
  - **Task6/Task8 与 B tid8**：A Task8 TCB `0x45B30` 休眠；两路创建回调 `0x0ACAFE`/`0x0ACBDA` 与 `sys_sta_tsk(8)` 站点 `0x0ACB28`/`0x0ACC12`、入口 `0x0ACC32` 在自然启动与两组长 trace 均 0 命中。Task6 flag4 `0x2000` 的全镜像 7 处 `set_flg(4,0x2000)` 自然 0 命中（R142 更正：5 处地址在 `0xA7FC6` 之前；9 处 `0x780` 写者 8/9 在回调槽函数，见 [`r142_flag4_writer_callback_semantics.md`](results/analysis/r142_flag4_writer_callback_semantics.md)）。B tid8 仍 dormant，`0x40070000` 最小模型缺口。见 [`r65_task1_flag4_bit3.md`](results/analysis/r65_task1_flag4_bit3.md)、[`r23_a_task8_trigger.md`](results/analysis/r23_a_task8_trigger.md)、[`r23_dev700.md`](results/analysis/r23_dev700.md)。
  - **B 侧帧重映射边界**：`D300_A_IPC_RESP_FIRST`/`_LOG` 仅在 SPI 桥稳态生效，CTR 桥不生效，两桥不宜强行统一；B 侧协议栈帧重映射边界仍未落实。
- **本轮可直接选点的开放子项**：
  1. ~~纯默认 `0x8157C wai_flg(9,0x400,2)` 的 flag9 `0x400` 自然写者/事件源~~（**Round 141 澄清**：该 wait 在零旋钮 10 s 内经 `0x8157E` 1 次自然返回，不是阻塞点；真正阻塞点为 `0x81622 wai_flg(4,0x2000,2)`，见子项 10）。
  2. 方案 B B→A 命令帧 `0x09` 自然到达或其他 flag9 `0x800` 来源（使 `0x08261C` 执行并越过 `0x081700`）；（**R147**：在 R146 诊断 G1 + 46 s 链上已动态到达 `0x81700`，`0x81702` 与唯一写者 `0x8262E` 均 0 命中、自然序列无 `cmd0x09`，确认当前链在 G4 等 `cmd0x09`）；此后 `0x081680`/`0x0818B8` wait 门（Round 137 已排除 705A 置位门作为 38 s 窗口阻塞；Round 138 证明两 stage-1 开关仅 opt-in 时把裸跑 `b_count` 65→231，但 cmd09 仍未自然出现且 P5[21]=0，转查到达 `0x1384D6`/`0x1383A6` 入口、`0x19EA1E` 内 `[0x9F58D098]&8`/tick 超时条件及 B 侧 P5[21] 属性上下文）。 （**R148**：在 R147 G1 上加既有默认关 `D300_CF=1`+`D300_TIMER_TICK=1` 后，B Task17 恢复、`0x19EAA6` cmd09 入队、A `0x8262E` 自然置 `flag9 0x800`，G4 与 G5 均返回，`0x81400` 返回 Task1 后进入 `0x818C4`，新阻塞为 G6 `0x8195E wai_flg(1,0x4000,2)`；`0x81960=0`，三个 flag1 0x4000 写者 `0xADFC2`/`0xAF6B6`/`0xB6664` 15 s 窗口全 0 命中）。；**R149**：三写者拆到前置门——共同守卫 `[0x458D9]`&0xE0=0 放行；写者1 状态机在 `0xADED0` 因 `[0x44C92]` bit7=0 回环；写者2 在 `0x8062A` 因 `[0x3F404]` bit7=0 恒跳过 `0x8062E`；写者3 上游 `0xB57F8` 在写者1 下游且 `[0x458F0]` bit7=0；**R150**：追到共同上游 `0xAD74C`——动态 `r4=1` 写 `[0x458D9]=0x04`（高 3 位=0）只走 `0xAD7A0`，模式 2/3 与 `0xAEBAA` 表分派器及 `0xAE08A`/`0xAF4A6`/`0xAE13A` 链全 0 命中；`0xAF436` 已把 `0xAE08A` 注册到 `[0x3F0E0]` 但 ISR `0x812A6` 仅早期 2 次且 `[0xB1]` bit6=0，`0x812CC` 0 命中；`0xDE9F0` 路径被 `[0x3F761]` bits2/3=0 首门挡住；**R151**：`[0xB1]` bit6 静态无固件 setter（直接 35 处/间接 7 处均无置 bit6），属外部事件锁存位；诊断注入 `0xADEB6` vec `0x3E` + `[0xB1]` bit6/bit4 后 ISR `0x812A6` 7 次、`0xAE08A`/`0xAF4A6` 链 7 次并置 `[0x44C92]` bit7=1/`[0x458F0]` bit0=1，但 Task1 仍停 G1、G6 三写者仍 0，非自然打通；**R152**：staged evtat `0:4:2000,C0000000:4:800` 首次把 Task1 推到 G6 `0x8195E`，`0x81960`/`0x8199A`/`0x819DE`/`0x8136C` 与 G6 三写者仍全 0；转储证明 ch0 回调的 `[0x44C92]` bit7=1 瞬态被 `0xAF3E4` 写 `0x70` 状态覆盖，writer1 `0xADEDA` 仍不进，非自然打通；**R153**：纠正 bit7 清零归因——真正清零点为 `0xAF6F0`（由 `0xAF6C8` 计数归零路径 `0xAF6E8` 触发），不是 `0xAF3E4`；writer1 完整门链（bit7→`[0x3F3FE]` bit1→flag10 `0x4400`→`[0x44C92]` bit6→`[0x44C90]` bit1→`[0x3F0EA]` bit1→`0xADFC2`）在 `0xAF6F2` 四组 RAM 恢复 + 合成 flag10 `0x4400` 反事实下首次执行到 `0xADFC2 set_flg(1,0x4000)`，自然基线 flag10 三个投递函数仍全 0，非自然打通；**R154**：默认关 `D300_A_D582` 接通 A 侧 `0x580–0x58F`/vec `0x1D`，`0x80C24` ISR 与 `0xAE13A`/`0xAE156` 命中，G6 writer2 `0x8062A`/`0x8062E` 首次自然进入（各 16）；`setflg-on-pc=0x81720` 诊断投 flag4 `0x800` 后 Task1 越过 G4b/G5/G6 到 `0x81960`，并在 `0x8196E` 第二次调用 `0x8C712` 后停止（`0x81970=0`，新阻塞点在 `0x8C712` 内部）；writer1 `0xADEDA=16` 但 `0xADEE8`/`0xADFC2` 与 flag10 `0x4400` 三投递点仍 0；默认关对照零回归，D582 触发位保留导致约 2.6k–2.9k 次/50 s 重武装日志，非全自然打通；**R155**：`0x8C712(r4=0)` 长路径 `0x8C77C clr_flg(1,0xFFFF7FFF)` AND 掩码清 flag1 `0x8000` 后 `0x8C788 sta_tsk(4,0xFE01)` 启动 Task4；Task4 第 3 次激活 `0xFE01`（`0x8C486` r4 序列 `0x8082/0x8085/0xFE01`）未到 `0x8C5EC/0x8C600`（各 2 次），而是经 `0x8E134`/`0x8EB2C` 停在 `0x8EB7A wai_flg(7,0x2000,2)`（前序 `0x8EB60 clr_flg(7,0xFFFFDFFF)` 已清 flag7 `0x2000`；三写者 `0x8E954`/`0x8ECFE`/`0x8ED3C` 50 s g4b 全 0，stw `0x45CA0` 无 `0x2000`），故 Task1 `0x8C79C wai_flg(1,0x8000,2)` 无第 3 次 `set_flg(1,0x8000)`，`0x81970=0`，非自然打通；**R156**：交接包纠错（`0xAEBC4/0xAEC84/0xAED1E` 为 `wai_flg(0xA,0x4400,2)` 等待者而非 flag10 `0x4400` 投递点，真发送点仅 `0xAF648`/`0xAF6AA`/`0xAF7B6`）；静态确认 D582 双槽路径（状态 0/1 `0xAE08A`、状态 2 `0xB8066→0xB81CC→0xAF372→set_flg(0xA,0x800)`）与 `0xAF372→[0x3F3FE]` bit1、`[0x3F064]=0xAF79C`、`[0x45900]=5`、`[0x208]` bit7；70 s g4b+D582 动态 `0x80C24>=1`、Task9 仅走 `0xAD7A0`（`0xB81CC=0`）、`0xAF750→0xAF372` 实际执行并使 bit1 脉冲 `0→2→0`、`0xAF648/0xAF6AA` 各 1、`[0x20D]&7` 始终 0（专项 90 s 仅 `0x18→0x00`）、`0x80CBE/0xAF79C=0`、writer1 `0xADEE8=0` 仍走 `0xADEE2` 失败支路；沿用 g4b 诊断，非自然打通；**R157**：定位 vec `0x21` ISR 为 `0x080CB6`（向量表 `0xFFF78`），`0x80CBE` 为 ISR 内 `[0x3F064]` 槽分发段；`[0x20D]` 立即数引用仅 `0x80CD0`/`0xAF79E`，固件无写完成码 3 的点；QEMU 原 `0x000–0xFFF` 为普通 RAM 且无 vec `0x21` 事件源。新增默认关 `D300_A_DMA208=1`（0x208–0x20F，0.2 ms 置 `[0x20D]|=0x0B` 并请求 vec `0x21` lvl 0x10，fired 锁存/清 0 撤销）。70 s g4b+D582 10 运行：off 2/2 零事件、on 5/8 触发 `FR-A-DMA208 status=0x1b` 与 `受理中断 vec=0x21→0x00080cb6`、stw 见 `0xAF3E0` `0x18→0x98` 与 `0xAF42C` 清 `[0x20C]` 旧字 `0x041b0002`（`[0x20D]=0x1B`）→0、`0xAF7B6` 命中 2 次（r4=0xA/r5=0x400/r12低8位0xD0）；非零槽 ISR 经 bra 延迟槽跳过 `0x80CD4 bandl`，状态保留到 `0xAF3E4` 清理；writer1 仍 `0xADEE2` 32 次、`0xADFC2=0`，bit1 窗口仅约 5.4k 步；全部 phase=spi，非自然打通
  3. 状态 0 宿主返回后的状态 1/0x10 路径：五宿主内部位门（`0x85958`/`0x86CAA`/`0x86CFE`）与 `[0x3F40C]` bit1/bit5 后续自然置位链（Round 140：bit1 唯一直接 setter `0x819DE/0x819E2` 位于 `0x81400` 返回后的 `0x8136C/0x813B4` 路径；38 s `0x80832` 命中 16 次但 bit1 从未置位、`0x8083A` 0 命中；Round 141 更正：`0x81400` 在 `0x81622 wai_flg(4,0x2000,2)` 阻塞，故状态 1/0x10 仍不可达）。
  4. `0x82E2A` 其余出口（`0x82E54`/`0x82F04`/`0x82F1C`）与 flag9 `0x100` 自然来源。
  5. `[0x3FDF6]` 源块：自然事件源令 `mem[0x6].bit2=1` 且 syscall 返回 `r4=0`（另需源区 `0x3FD50..` 非零填充）或其他上游写者。
  6. A Task8 / B tid8、Task6 flag4 `0x2000`/`0x780` 的自然或动态外设事件源（Round 142 勘误：7 处 `set_flg(4,0x2000)` 中 5 处在 `0xA7FC6` 之前；9 处 `0x780` 写者中 8 处位于回调槽函数 `0x3F0E4/0x3F07C/0x3F020`（`0xA92E8/0xA95F2/0xA9616/0xA93AE/0xA963A`）、可由 vec `0x11/0x25`/共享派发器独立调用，仅 `0xA8158` 为本地 `0xA8024`；后续应查槽派发器 `0x3F0E4` 调用者（R143 已定位为 vec `0x3E` ISR `0x8129C`/`0x812F0`；R144 追加解码位门：ch0=bit6&bit4→清 bit6 调 `0x3F0E0`、ch1=bit7&bit5→清 bit7 调 `0x3F0E4`，固件不置 bit7、bit5 为使能，诊断合成 vec0x3E 后 cb_SH 先写槽 `0xA9616` 随即卡 `0xA9348` 读 `[0xBE]` 轮询环 64 饱和；R145 追加：该轮询为相对 r4 快照增量 ≥2（`0xA9346 bge`/`0xA9354 blt`），出环 `0xA935A btstl #2` 实为 `[0x06]&0x02`（bit1，非 bit2）；为 0 走回退无 int，为 1 走 `0xA938A` 清 B1 bit5/1+清槽 3F0E4+`0xA93A6 set_flg(4,0x100)`；诊断补 `[0xBE]|=2`+`[0x06]|=2` 后 Task6 `0xA7FC8`→`0xA800A`→`0xA8022`→`0xA8F58` 改槽 `0xA95F2`/`clr_flg(~0x200)` 并卡 `0xA8FC6 wai_flg(4,0x200,0)`，`0xA6AFC`/`0x81624` 仍 0）与 vec `0x11/0x25` 事件源；B 侧 vec `0x20/0x12FE50 set_flg(3,2)` 10 s 命中 43 次、`0x12E4C8` 返回 16 次，B 非永久等待）。
  7. B 侧协议栈/双桥帧重映射边界验证。
  8. Round 139 新定位：`[0x41A66..0x41A68]` 三字节写者与 38 s 内不能全为 `0xAA` 的原因（决定 `0x825AC/0x825AE` 是否置位 `[0x3F0EA].bit3`/`[0x3F5D4].bit7`，进而决定 A 是否进入 `0xACD14` 门控而非 `0xACCF2→0xACD02` 旁路），以及五半字 `[0x3F8C6..0x3F8CE]` 全零的上游事件源。
  9. Round 140/141 新定位：状态 0 宿主 `0x81400` 在 `0x81622 wai_flg(4,0x2000,2)` 真正阻塞（此前已过 `0x8157C`），其后 `0x81654/0x81680/0x81700/0x81720/0x81732/0x818B8` 与 `0x81A2C/0x81AD4`、`0x82334/0x82374/0x823A8` 两条 EA bit7 setter 链均在 `0x81400` 返回后不可达；R146 诊断反事实下 Task1 已可被 `0xA6CAA set_flg(4,0x2000)` 唤醒越过 `0x81624` 并到达新等待 `0x81654 wai_flg(9,0x1000,2)`（自然零旋钮仍阻塞在 `0x81622`）；R147 46 s 长窗下 `0x81654` 被真实 B `cmd05`/`0x82618` 自然 `set_flg(9,0x1000)` 唤醒（`0x81656=1`），`0x81680` G3 也自然满足（`0x81682=1`），Task1 已推进到新阻塞 G4 `0x81700 wai_flg(9,0x800,2)`（`0x81702=0`）。；R148 补：加既有 B tick 诊断后 G4 `0x81700`/`0x81702` 返回、G5 `0x81732` 返回、`0x81742` ret 返回 Task1，`0x8136A` 调 `0x818C4` 后停在新阻塞 G6 `0x8195E wai_flg(1,0x4000,2)`（`0x81960=0`，`0x8136C`/`0x8199A`/`0x819DE` 均 0）。；R149 补：G6 三写者前置门已拆——`[0x458D9]` 守卫放行，卡点分别为 `[0x44C92]` bit7=0（写者1）、`[0x3F404]` bit7=0+入口比较不等（写者2）、写者1 下游+`[0x458F0]` bit7=0（写者3）。；R150 补：共同上游 `0xAD74C` 运行期参数 `r4=1` → `[0x458D9]=0x04` 高 3 位=0 只进 `0xAD7A0`；`0xAEBAA`/`0xAE08A`/`0xAF4A6`/`0xAE13A` 全未执行；`[0x3F0E0]=0x000AE08A` 已注册但 ISR `0x812A6` 早于注册仅 2 次、`0x812CC=0`、`[0xB1]=0x11` bit6=0
  10. Round 141/142 新定位：Task6 `0xA6A30` 为何走到 `0xA7FC6 wai_flg(4,0x780,2)`；是否存在动态/间接（非立即数）flag4 `0x780` 写者；`0xD9810 set_flg(4,0x8000)` 所属任务及与 flag4 高位的可能链路；`0x8133A` 入口只自然进入 1 次（`r4=0`）的触发源；B 侧 `0x12E4C8` 第 16 次返回后的去向、B `[0x9F58DA85]` status=2/3 的驱动来源与 A/B 回调事件联动；R143/R144：vec `0x3E`/`[0xB1]` 位语义（R144 已解码位门与 bit7 外部事件/bit5 使能；诊断合成后 cb_SH 改写槽 `0xA9616` 并卡 `0xA9348` 读 `[0xBE]` 轮询环）；`[0xBE]` 16 位输入语义/`[0x06]` bit1（R145 精确化：`0xA935A btstl #2` 掩码 0x02 测 bit1）/ `0x560` 簇是否同 IP；R145 已证 `[0xBE]` 增量 ≥2 出环、`[0x06]` bit1 经 `0xA93A6 set_flg(4,0x100)` 唤醒 Task6 至 `0xA8FC6 wai_flg(4,0x200,0)`；R146 已用默认关 `setflg-on-pc=0x0A7FC6`（`flag4 0x100`）+ `inject-on-pc=0x0A8FC4`（vec `0x3E`）连续两轮喂通槽 `0xA95F2` 置 `flag4 0x200`，驱动 Task6 落至 `0xA6CAA set_flg(4,0x2000)` 并唤醒 Task1 越过 `0x81622`；R147 已在 46 s 长窗用真实 B `cmd07→cmd05` 在 `0x825FC`/`0x82618` 自然写 `flag9 0x1000`（`[0x3F0EA]` 0x10→0x30），Task1 `0x81656`/`0x81682` 各 1（越过 G2 与 G3），到达新阻塞 G4 `0x81700 wai_flg(9,0x800,2)`（`0x81702=0`；唯一写者 `0x8262E`/slot4 `cmd0x09`=0）；下一步缺口=B 侧 `cmd0x09` 发送条件（`0x1383A6/0x1384FC`/`0x19EA1E`）与 `flag4 0x100/0x200` 自然来源。；R148 补：B Task17 被 `0x1391F0 sys_dly_tsk(1)` 阻塞因默认无内核 tick，既有默认关 `D300_CF=1`+`D300_TIMER_TICK=1` 下 `0x1391F2` 返回、`0x137B60` 循环、`0x19EAA6` cmd09 入队、A G4/G5 自然解除；新阻塞 G6 `0x8195E wai_flg(1,0x4000,2)`，下一步缺口=`0xADFC2`/`0xAF6B6`/`0xB6664` 三个 flag1 0x4000 写者条件与自然 tick 源。；R149 补：`[0x44C92]` bit7 唯一 setter `0xB81B6`（调用点 `0xDEC6C`/`0xDED02`）本轮 0 命中，`[0x3F404]` bit7 候选 setter `0xAE156`、`[0x458F0]` bit7 候选 setter `0xB6560` 为下一步。；R150 补：`0xAD74C` 模式选择器参数 `r4=1` 写 `[0x458D9]=0x04` 高 3 位=0，仅进 `0xAD7A0` 写者1；`0xAEBAA` 分派器与 handler `0xAEBC4`/`0xAEC84`/`0xAED1E`/`0xB5F2C`、`0xAE08A`/`0xAF4A6`/`0xAE13A` 均 0 命中；`0xAF436` 已注册 `0xAE08A` 到 `[0x3F0E0]`，但 ISR `0x812A6` 仅早于注册 2 次且 `[0xB1]` bit6=0，`0x812CC` 0 命中；`0xDE9F0` 被 `[0x3F761]` bits2/3=0 首门挡住；**R151 补**：`[0xB1]` bit6 在固件中无直接/间接置位者，是外部事件锁存位；诊断合成 ch0 事件后 ISR `0x812A6`→`0xAE08A`→`0xAF4A6` 链 7 次打通并置 `[0x44C92]` bit7/`[0x458F0]` bit0，但 Task1 仍在 G1、`0x8195E`/G6 三写者仍 0；下一步查 `[0xB1]` bit6 外部硬件源与 ch0 回调/Task6 第二 wait 同窗组合；**R152 补**：两级 evtat 把 Task1 首次推到 G6 `0x8195E`（`0x81960` 仍 0）；`0xAF4D4` 转储 `[0x44C92]` bit7=1 但 `0xADED0` 已回 `0x70/0x00/0x00/0x08`（bit7=0），`0xAF3E4` 写 `0x70` 覆盖了回调置位；下一步查调用顺序与 G6 三写者上游；**R153**：`0xAF3E4` 不直接清 bit7，真实清零点为 `0xAF6F0`（`0xAF6C8` 计数归零 → `0xAF6E8` 支路）；writer1 门链补全到 `0xADFC2`，仅在 `0xAF6F2` 四组 RAM 恢复 + 合成 flag10 `0x4400` 反事实下命中 `0xADFC2`（`r4=1/r5=0x4000/r12=0xFFFFFFD0`），自然基线 flag10 三个投递函数全 0；下一步改查 `0xAEBC4`/`0xAEC84`/`0xAED1E` 调用条件与 `[0x44C92]` bit6 / `[0x44C90]` bit1 / `[0x3F0EA]` bit1 自然写者
- **一手与专项报告**：关键链见 [`r160_task6_stacd1_blocks_g4b_case2.md`](results/analysis/r160_task6_stacd1_blocks_g4b_case2.md)、[`r159_flag7_2000_late_uart1_unlock.md`](results/analysis/r159_flag7_2000_late_uart1_unlock.md)、[`r158_flag7_2000_writer_triggers.md`](results/analysis/r158_flag7_2000_writer_triggers.md)、[`r154_d582_vec1d_g6_writer2.md`](results/analysis/r154_d582_vec1d_g6_writer2.md)、[`r153_writer1_gate_chain_af6f0_bit7_clear.md`](results/analysis/r153_writer1_gate_chain_af6f0_bit7_clear.md)、[`r152_evtat_task1_g6_writer1_bit7_transient.md`](results/analysis/r152_evtat_task1_g6_writer1_bit7_transient.md)、[`r151_b1_bit6_event_isr_callback.md`](results/analysis/r151_b1_bit6_event_isr_callback.md)、[`r150_mode_gate_ad74c_callback_3f0e0.md`](results/analysis/r150_mode_gate_ad74c_callback_3f0e0.md)、[`r149_g6_writer_gates_44c92_3f404_458f0.md`](results/analysis/r149_g6_writer_gates_44c92_3f404_458f0.md)、[`r148_btick_task17_cmd09_g4_818c4.md`](results/analysis/r148_btick_task17_cmd09_g4_818c4.md)、[`r147_flag9_1000_cmd05_g4_81700.md`](results/analysis/r147_flag9_1000_cmd05_g4_81700.md)、[`r146_flag4_200_task1_unblock.md`](results/analysis/r146_flag4_200_task1_unblock.md)、[`r145_be_delta_poll_exit_task6_wake.md`](results/analysis/r145_be_delta_poll_exit_task6_wake.md)、[`r144_vec3e_counterfactual_b1_be.md`](results/analysis/r144_vec3e_counterfactual_b1_be.md)、[`r143_vec3e_slot3f0e4_dispatcher.md`](results/analysis/r143_vec3e_slot3f0e4_dispatcher.md)、[`r142_flag4_writer_callback_semantics.md`](results/analysis/r142_flag4_writer_callback_semantics.md)、[`r141_task1_task6_flag4_deadlock.md`](results/analysis/r141_task1_task6_flag4_deadlock.md)、[`r140_task1_restart_ea_bit7.md`](results/analysis/r140_task1_restart_ea_bit7.md)、[`r139_a_exit_gate_3f0ea.md`](results/analysis/r139_a_exit_gate_3f0ea.md)、[`r138_zero_knob_stage1.md`](results/analysis/r138_zero_knob_stage1.md)、[`r137_cmd09_enqueue_705a.md`](results/analysis/r137_cmd09_enqueue_705a.md)、[`r136_task1_state_activation.md`](results/analysis/r136_task1_state_activation.md)、[`r135_9dc94_return_81700_gate.md`](results/analysis/r135_9dc94_return_81700_gate.md)、[`r134_3fdf6_stream_source.md`](results/analysis/r134_3fdf6_stream_source.md)、[`r133_3f0ea_3f0eb_writers.md`](results/analysis/r133_3f0ea_3f0eb_writers.md)、[`r101_cmd03_fullchain.md`](results/analysis/r101_cmd03_fullchain.md)、[`r98_ipc_msgcat.md`](results/analysis/r98_ipc_msgcat.md)、[`d300_ab_ipc_static_audit.md`](results/analysis/d300_ab_ipc_static_audit.md)、[`ctr5c_ipc_byte_mode.md`](results/analysis/ctr5c_ipc_byte_mode.md)。


### 2. `[OPEN]` 物理按键到菜单导航仍阻塞（P1）

- 物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 `DEE1/DEA4` 逐键复算一致；
  按 OK（线 `0x02`）得 `DEA4=0x04000000`；但事件环状态机 `0x137ED4`/`0x1382BE`、入队
  `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、
  `C=0`、FB0 全零 md5 不变；按 OK 仍无界面变化（matrix 84/84、nav2 15/15 回归不变）。
- `sem14` 对象存在但无等待者（boot `0x408F4` 已建，空等待队列、count=0）；任务 7
  `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码而非栈数据。
- **即时闸门**：状态机 A 入口两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)；运行期
  T19(TCB `0x68000454`)、T22(TCB `0x680004D8`) 的 `TCB+8` 均为 `0x00000010`（dormant），
  挡住状态机 A。四个门控字节 `C61C/D4DC/5AAE/705A` 在启动与按键期间无非零写；Round 137 进一步确认 705A 全镜像 10 处 `ldi:32` 引用（5 处直接字节写全清 0，另 5 处只读），方案 B 38 s `stw` 仅开机 `0x40384` 4B 零写，相邻 7059 写者 `0x1FC94A` 与 `0x242CB6` 的 `[r10]=0x9F595AAC` 均不写 705A。
- 逐轮明细（R18–R30 全表/收帧链/tid8/dev700/A106B/锚块，及后续 dev700 派发复核）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §B；专题报告见 [`key_physical_nav.md`](results/analysis/key_physical_nav.md)、[`r23_dev700.md`](results/analysis/r23_dev700.md)、[`r22_key_flag12.md`](results/analysis/r22_key_flag12.md) 等。

### 3. `[OPEN]` 辅助 DMA 通道只有设备级/模型级验证，运行期未自然驱动（P1）

- `d300_lcd.c` 辅助 DMA 块已补真实固件写序列：aux3 `+0x06` bit `0x8000` 武装 + `+0x02`
  bit `0x4000` GO（`0x4020/0x40A0`）触发；aux1/aux2 `+0x02` `0x4000/0x4004` 触发；保留
  `+0x00` 非 0 写回退（仅旧探针兼容）。
- 回归：`probe_aux_dma_writers.py` **13 PASS + 2 INFO**、`probe_aux_dma_semantics.py`
  **9 PASS + 10 INFO**、`probe_vec25_delay_dma.py` **56 PASS**；R2 自然路径
  `probe_aux_dma_round2.py` **5 PASS + 21 INFO**（12 条链 PC reglog 0/12）。
- **静态可达性（R2，`tools/reach.py --to`，28 任务根）**：aux3 链 5 PC 对全部任务根静态不可达；
  aux1/2 链经任务 2（`0x1200AC`）与任务 4（`0x126454`）函数级可达，`0x14DDE6` 不可达。
- **自然触发尝试**：boot+CF、配方 A（事件 `0x00400000`）、配方 B（事件 `0x00080000`）三场景，
  辅助块 Wa 日志只有启动期零写者留痕，无武装位/GO 命令写；描述符 RAM
  `0x9E6C4900..+0x22100` 非零字 0 条。
- 逐轮明细（R18–R30 描述符/命令字/回调表/维度表/门控对象与跨机型对照）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §C；专题报告见 [`aux_dma_semantics.md`](results/analysis/aux_dma_semantics.md)、[`r21_aux_desc3.md`](results/analysis/r21_aux_desc3.md)、[`r30_aux_obj_release.md`](results/analysis/r30_aux_obj_release.md) 等。

### 4. `[OPEN]` 外设时序与硬件细节仍是近似模型（P2）

- **串口（SER50/UART）**：已有寄存器/位边沿/事件与应答桩，A-CPU UART0/1/3 有 7/7 回归
  （UART3 4 字节逐字节 vec `0x24` IRQ）；`D300_SER50_BAUD=1` 为默认关的模型级位时序层，
  `probe_ser50_baud_timing.py` **8/8 PASS**。Round 68 依据外部汇总文档第一梯队 Infineon
  FR60 硬件手册 `b=Φ/(v+1)` 一手公式，把 A-CPU UART BGR 落地为默认关的分频时序模型
  （`D300_A_UART_BGR_TIMING=1`/`D300_A_UART_CLK_HZ`，实测 UART0/1/3 BGR
  `0x1457`/`0x000f`/`0x0031` 纳入 10 位帧时长驱动 RX/TX 定时器，`probe_r68_uart_bgr_timing.py`
  **10 PASS / 0 FAIL**，见 [`r68_uart_bgr_timing.md`](results/analysis/r68_uart_bgr_timing.md)）。Round 70 补异步过采样下限门控（`D300_A_UART_BGR_OVERSAMPLE`/`D300_A_UART_BGR_MIN_V`，`probe_r70_bgr_oversample.py` **8 PASS / 0 FAIL**）。Round 71 依据同 CPU 家族 FR80 MB91610 Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7–24.4.9 / §24.5 Table 24-12，为 A-CPU UART1（`0x00080..0x0008F`）接收 FIFO 触发级补默认关相等匹配模型（`D300_A_UART_FIFO_FBYTE=1`，FCR1(+0x0e) FSEL 选 FIFO/FBYTE、FCR0(+0x0f) FE 门控，判 `cnt==target` 而非 `>=`；固件 `0x0008e=0x04`/`0x0008c=0x02`/`0x0008f=0x0f` 与 `thresh=2` 对齐；`probe_r71_uart_fbyte_trig.py` **13 PASS / 0 FAIL**，含 5 字节突发 `match=ne` 不触发 IRQ 的反事实，见 [`r71_uart_fbyte_trig.md`](results/analysis/r71_uart_fbyte_trig.md)）。
  Round 92–94 依据同手册 Ch.24 §24.4.7 FCR1:FSEL / §24.4.8 FCR0:FE/FCL / Table 24-9 落地 UART 双 FIFO 独立物理缓冲（`d300_uart_dualfifo.c/.h`，`D300_A_UART_DUALFIFO=1`，FIFO1/FIFO2 各 64 字节环形缓冲，自检 9 组，见 [`r92_uart_dualfifo.md`](results/analysis/r92_uart_dualfifo.md)）；Round 95 补全 TX 侧独立发送调度（Ch.24 §24.4.7 FCR1:FDRQ/FTIE、§24.5 Table 24-12、§24.21.10 Table 24-46，新增 6 纯函数 + `D300UartDfTxPolicy`，TDR 写按选中 TX FIFO 的 FEx 门控入队、移位启动出队、FDRQ=选中 TX FIFO 使能且非空、发送中断=FTIE&&FDRQ、`d300_uart_df_tx_cleared_on_fcr0` 联合 fcr0+fcr1 门控，自检 9→16 组；`probe_r95_uart_tx_sched.py` **17 PASS / 0 FAIL**，真实 `d300-a` UART1 EEPROM 自然 `05 00` 流量下全部 `DUALFIFO-STATE` 行经独立 Python 状态机逐行重放 0 失配、默认关 0 行，见 [`r95_uart_tx_sched.md`](results/analysis/r95_uart_tx_sched.md)）。
  **仍开放**：Round 84/85 已以逐位逻辑电平引擎覆盖 TX/RX 起始/停止/校验/反相/位序与 PE/FRE 误码检测，Round 95 已补全 TX 侧双 FIFO 调度与 FDRQ/FTIE 策略推导，但脱离虚拟时钟的自主逐位电压/边沿定时引擎与真机停止位级时序仍未建模、TX FIFO 未与真实移位寄存器电压/边沿绑定；位周期与 Φ 是模型旋钮，
  D300 真机 Φ 未测定、分频公式未做硅级验证；稀疏边沿下看门狗可误报。
- **SER50 固件引用核对**：`B3000111.bin` 共 93 处 `ldi:32` 引用 `0x50000000..0x50000020` /
  `0x50000100..0x50000110`，无标准异步 UART 波特率分频寄存器证据，维持 `D300_SER50_BAUD_HZ`
  为显式模型旋钮。
- **显示/DMA 完成延迟**：`D300_DISP_DONE_DELAY_US`/`D300_DISP_DMA_DELAY_US` 是虚拟时钟定时器
  近似，忙中重装/写 0 取消/reset 取消已验证，不等于真实硬件总线时序。
- **CTR5C 节拍**：1ms 轮询 + 200us 字节间隔是模型节拍，不是波特率级时序。
- **EXPEED**：`0x70000000` 段与位串行/端口影子有模型和取证；真实 EXPEED 芯片内部状态机/像素
  管线未做硅级建模，B↔EXPEED 硬件对话仍是替身/近似。
- **Flash 型号**：固件只核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；Spansion profile 为
  可配置器件假设（默认关）。
- **Bit Search Module（BSM）**：Round 72 依据 FR60 MB91460/91470/480 手册 Bit Search
  Module 章（Ch.8/Ch.28），把 `d300_disp.c` 既有 `0x3F4`→`0x3FC` 优先级编码器替身锚定为
  BSD1(1 检测=`clz32(data)`)→BSRR 一手规格，并补齐 `0x3F0 BSD0`(0 检测=`clz32(~data)`)、
  `0x3F8 BSDC`(变化点检测)与 BSD1 读回保存/恢复语义（默认关 `D300_A_BSM=1`，与
  `D300_A_DISPATCH` 互斥；`D300_A_BSM_SELFTEST=1` 经真实 MMIO 读写函数重放 13 条手册样例）；
  `probe_r72_bsm.py` **16 PASS / 0 FAIL**，见 [`r72_bsm.md`](results/analysis/r72_bsm.md)。
  **仍开放**：字节视图口径（手册 32 位字访问 vs D300 字节/半字访问）与 BSDC 逐条样例未
  逐字确证、未做真机硅级测定；固件启动期未自然访问 `0x3F0..0x3FF`，BSM 与 RealOS 调度器
  的自然耦合未闭环。
- **Interrupt Control Register（ICR）**：Round 73 依据 FR60 MB91460 Ch.24 §4.1 /
  MB91470/480 Ch.6 / AN205263 §2.5.3 Table 7，落地 B 侧 `0x440..0x47F` ICR00–ICR63
  默认关寄存器级观测/钳位模型（`D300_ICR=1`，ICRnn=vec 16+nn，`max(raw&0x1F,16)` 钳位
  <16 级别、写 `0x0F`→`0x10`，复位 `0x1F` 禁用；`D300_ICR_SELFTEST=1` 经真实 MMIO 重放
  10 条样例）；固件实测 `0x448`/`0x455`/`0x457`/`0x467`/`0x468` 全部命中，
  `probe_r73_icr.py` **22 PASS / 0 FAIL**，见 [`r73_icr.md`](results/analysis/r73_icr.md)。
  **仍开放**：默认仍不接管 `fr_request_irq` 仲裁；bit[7:5] 读回 0、未做真机硅级测定。
  Round 75 依据 AN205263 §2.1.1.1 / §2.3 Table 1（外设中断级别由对应 ICRxx 决定，
  16=最高可编程、31=禁用，vec≥16），经 `fr_set_icr_level_hook()` 把 ICR 接到
  `fr_request_irq`（默认关 `D300_ICR=1` + `D300_ICU_ICR_LEVELS=1`）：vec 16..79
  的设备请求级别由 ICR 当前值动态覆盖、ICR=`0x1F` 不锁存，保留向量透传；
  `D300_ICU_LOG=1` 输出 `FR-ICU`，`D300_ICU_ICR_LEVELS_SELFTEST=1` 重放 10 条
  样例（`probe_r75_icu_levels.py` **21 PASS / 0 FAIL**，见
  [`r75_icu_levels.md`](results/analysis/r75_icu_levels.md)）。客户机自然写
  `ICR08(0x448)=0x1A`→vec `0x18` 覆盖 level 26、`ICR47(0x46F)=0x1E`→vec `0x3F`
  覆盖 level 30，复位态 `0x1F` 禁用；未开联动反事实 0 条 `FR-ICU`。
  **仍开放**：ICR 改写时不对已挂起请求重仲裁、未与 DIM `IOS[0]` 级别源交叉联动、
  未做真机硅级测定。
- **Delayed Interrupt Module（DICR/DLYI）**：Round 74 依据 FR60 Hardware Manual
  Ch.11 §11.1 / MB91460 Ch.27 / AN205265 §2.2–2.3，把 KI#42 的 `0x44` 请求调度
  替身正式锚定为 Delayed Interrupt Control Register（默认关 `D300_A_DIM=1`）：
  `0x44` DICR bit0 DLYI（bit[7:1] 未定义读回 0，写 1 产生 vec `0x3F` 请求、
  写 0 由软件清除且不自清）、`0x0C03` IOS[0] 选择级别源（0→ICR23 `0x457`、
  1→ICR47 `0x46F`，钳位 `max(raw&0x1F,16)`、31 禁用）；`D300_A_DIM_IOS=1`
  预置 IOS[0]=1 复现客户机自然 `ICR47=0x1E` → `0x44=1` level 30 投递 → `0x44=0`
  清除链，`D300_A_DIM_SELFTEST=1` 重放 12 条手册样例（`probe_r74_dim.py`
  **23 PASS / 0 FAIL**，见 [`r74_dim.md`](results/analysis/r74_dim.md)）。
  **仍开放**：IOS[0] 真机置位来源未定位、D300_A_DISPATCH 互斥未同时建模、
  `0x38` 别名未建、未建独立 DIM 延迟队列、未做硅级测定。
- **EIT 向量表取址（TBR + 3FC_H − 4×vct）**：Round 76 依据 FR60 MB91460 User
  Manual Ch.6 §6 / Ch.24 §4.2 / MB91470/480 Ch.3 §3.7.6，经
  `fr_set_vec_addr_hook()` 把 `fr_eit_ex()` 取址锚定为默认关一手规格
  （`D300_TBR_VEC=1`：1KB 向量区、每项 4B、`vctadr = TBR + (3FC_H − 4×vct)`、
  加法低 2 位恒清 00；`D300_TBR_VEC_FIXED=1` 额外启用手册「改写 TBR 后
  vec #0/#1 固定 `0x000FFFFC`/`0x000FFFF8`」；`_LOG=1` 输出 `FR-TBR`、
  `_SELFTEST=1` 经真实钩子+地址空间读重放 14 条手册/固件/反事实样例）。
  B/A 固件向量表锚点独立转储核对一致，`probe_r76_tbr_vectors.py`
  **25 PASS / 0 FAIL**，默认 NULL 钩子逐字节零改动（见
  [`r76_tbr_vectors.md`](results/analysis/r76_tbr_vectors.md)）。
  **仍开放**：真机硅级 TBR 重定位未测定；D300 B 侧 TBR=`0x000EFC00` 属芯片
  固化基址，故 `_FIXED=1` 默认不套用 vec #0/#1 固定地址规则。
- **A-CPU UART SSR 接收溢出 ORE / REC 误码清除**：Round 77 依据 FR80 MB91610
  Hardware Manual Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，
  在 `d300_uart_ore.c/.h` 以 5 纯函数落地默认关一手规格（`D300_A_UART_ORE=1`：
  REC(bit7) 写 1 清 PE/FRE/ORE(`0x38`)、读恒 0；RDRF(bit2) 读 RDR〔FIFO 空〕清；
  ORE(bit3) 在 RDRF=1 又来新字节时置 1；接收中断 `RIE=1 && (RDRF|PE|FRE|ORE)`；
  `_LOG=1` 输出 `ORE-SSR rx/rec/rdr`，`_SELFTEST=1` 在 `d300_a_init()` 一次性
  重放 12 条手册样例），`nikon_d300.c` 仅在 `u->ssr_ore` 时调用新纯函数，
  默认逐字节零改动。真实 `d300-a` QEMU 18 条 `ORE-SSR` 事件按三个 UART 初值
  逐行时序重放 0 失配，首字节 `ore=0` 后续 `rdrf_was=1 ore=1` 非恒真，
  `probe_r77_uart_ssr_ore.py` **22 PASS / 0 FAIL**（见
  [`r77_uart_ssr_ore.md`](results/analysis/r77_uart_ssr_ore.md)）。
  **PE/FRE 逐位波形误码检测已由 Round 85 闭环**（见下文 Round 85 条目）；
  **仍开放**：真实线上逐位电压/边沿级误码激励与真机硅级测定；客户机自然 REC 清已置位
  ORE 的时序受 ISR/socket 竞争，由 12 条纯函数自检确定性覆盖，不以偶发时序充数。
- **A-CPU UART SSR 发送侧 TDRE/TBI 状态机**：Round 78 依据 FR80 MB91610
  Hardware Manual Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3
  Fig.24-16·17 / §24.5 Table 24-12，在 `d300_uart_tx.c/.h` 以 6 纯函数落地
  默认关一手规格（`D300_A_UART_TX=1`：写 TDR 清 TDRE/TBI 与发送中断请求、
  一帧后移位启动置 TDRE=1、TDRE=1 且总线空闲置 TBI=1、UPCL=1 同时置位、
  发送中断 `TDRE && TIE`、空闲中断 `TBI && TBIE`），`nikon_d300.c` 仅在
  `u->ssr_tx` 时调用并按既有 `d300_a_uart_frame_ns()` 排定一帧时刻，默认逐字节
  零改动。14 条手册样例与真实 `d300-a` QEMU 18 条 `TX-SSR` 事件按三个 UART
  初值逐行时序重放 0 失配，`probe_r78_uart_tx_tdre_tbi.py` **20 PASS / 0 FAIL**
  （见 [`r78_uart_tx_tdre_tbi.md`](results/analysis/r78_uart_tx_tdre_tbi.md)）。
  **仍开放**：自主逐位 TX 波形引擎与停止位级时序、真机硅级测定；
  `SCR:UPCL`/`TIE`/`TBIE` 字节视图位偏移沿用固件实测而未照搬手册强行接管，
  由纯函数与 14 条自检确定性覆盖。
- **A-CPU UART ESCR/SMR 帧格式解码**：Round 79 依据 FR80 MB91610 Hardware
  Manual Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-20·21
  与 AN99218 §2.2，在 `d300_uart_fmt.c/.h` 以 6 纯函数落地默认关一手规格
  （`D300_A_UART_FRAME_FMT=1`：ESCR:L2L1L0 数据位宽 8/5/6/7/9、停止位
  `1+SMR:SBL+2*ESCR:ESBL` 1..4 位、`PEN` 仅 mode 0 有效且 `P` 选偶/奇校验、
  帧长 7..15 位），`nikon_d300.c` 仅 UART1 以推导帧位数替代原硬编码 10 位帧
  计算 BGR 帧时长，默认逐字节零改动。20 条手册样例与真实 `d300-a` QEMU 全部
  `FRAME-FMT` 行按纯函数重放 0 失配，客户机 `SMR=0x4F`/`ESCR=0x00` 解码
  10 位帧且 `frame_ns=10000` 一致，`probe_r79_uart_frame_fmt.py`
  **21 PASS / 0 FAIL**（见 [`r79_uart_frame_fmt.md`](results/analysis/r79_uart_frame_fmt.md)）。
  **仍开放**：`INV` 反相 NRZ 与 `BDS` MSB/LSB first 未落到逐位波形引擎；
  Φ 真机未测定、未做硅级测定；仅 UART1 接入帧格式推导。
- **A-CPU UART FCR0/FCR1 FIFO 清零与使能控制**：Round 80 依据 FR80 MB91610
  Hardware Manual Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12，在
  `d300_uart_fcr.c/.h` 以 6 纯函数落地默认关一手规格（`D300_A_UART_FCR_CTRL=1`：
  `FCR1:FSEL` 选当前 RX FIFO，0→FIFO2/`FE2(0x02)`/`FCL2(0x08)`，
  1→FIFO1/`FE1(0x01)`/`FCL1(0x04)`；仅选中 FIFO 的 `FEx=0` 禁能并清挂起中断、
  `FCLx=1` 清 RX 缓冲，另一 FIFO 的 `FCLx` 写 1 不清当前 RX），闭环 Round 71
  §5 的 FCR0 控制位边界；`nikon_d300.c` 仅 UART1 FCR0 写路径调用新纯函数，
  默认逐字节零改动。20 条手册/固件样例与真实 `d300-a` QEMU 全部 `FCR-CTRL`
  行按纯函数重放 0 失配，客户机自然 `+0x0008f=0x0c/0x0d/0x0f` 解码 `fe/en`
  非恒真且恒带 FCL 清零（`clr=0` 由 `fw_04_clr_fsel0_no` 等反事实样例覆盖），
  `probe_r80_uart_fcr_ctrl.py` **21 PASS / 0 FAIL**（见
  [`r80_uart_fcr_ctrl.md`](results/analysis/r80_uart_fcr_ctrl.md)）。
  **仍开放**：双 FIFO 独立物理缓冲未建（仍单一 `rx_buf`），
  `FSET`/`FLD`/`FLST` 重传与 `FCR1:FRIIE` 8 时钟接收空闲中断、
  `FTIE`/`FDRQ`/`FLSTE` 未建模；字节视图映射依固件推定、未做真机硅级测定。
- **A-CPU UART SMR 工作模式/时钟/位序解码**：Round 81 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.2 Table 24-6，在 `d300_uart_smr.c/.h` 以 6 纯函数落地默认关一手规格（`D300_A_UART_SMR_MODE=1`：MD2MD1MD0 解码 mode 0/1/2/4，3/5/6/7 禁止；同步类 mode 2/4；BDS 仅 mode 2 时钟同步下 1=MSB first，异步 mode 0/1 固定 LSB first；SCKE 仅 mode 2 输出时钟；SOE 独立于模式），闭环 Round 79 §4 模式/位序解码边界；`nikon_d300.c` 仅 UART1 SMR 写路径输出 `SMR-MODE` 诊断，默认逐字节零改动。30 条手册样例与真实 `d300-a` QEMU 全部 `SMR-MODE` 行按纯函数重放 0 失配，客户机自然 `SMR=0x4F` 解码 `mode=2/valid=1/sync=1/msb=1/clk=1/oe=1`，`probe_r81_uart_smr_mode.py` **19 PASS / 0 FAIL**（见 [`r81_uart_smr_mode.md`](results/analysis/r81_uart_smr_mode.md)）。
  **仍开放**：BDS/SCKE 未落到逐位波形引擎；mode 2 主从切换、mode 4 I²C 总线仲裁与真机硅级测定未做。
- **A-CPU UART FCR1:FRIIE 8 时钟接收空闲检测**：Round 82 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.7 FCR1 / §24.14.2 / §24.21.11 Table 24-47，在 `d300_uart_frii.c/.h` 以 7 纯函数落地默认关一手规格（`D300_A_UART_FRIIE=1`：FRIIE=1 且 `rx_cnt<FBYTE_RX`、空闲 ≥8 波特率时钟置 `SSR:RDRF`；相等匹配 `rx_cnt==target` 亦置 RDRF；接收中断 `RIE=1 && RDRF`；8 时钟计数中读 RDR 或选中 RX FIFO 禁能清 0 重计），闭环 Round 71/80 §4/§5 的 FRIIE 空闲触发边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 FCR/FBYTE 写路径输出 `FRII-STATE` 诊断、读 RDR/FCR0 写命中清 0 重计，默认 `frii==0` 逐字节零改动、无新定时器/伪造 IRQ。29 条手册样例与真实 `d300-a` QEMU 全部 114 条 `FRII-STATE` 行按纯函数重放 0 失配，`idle` 多值非恒真，`probe_r82_uart_frii_idle.py` **21 PASS / 0 FAIL**（见 [`r82_uart_frii_idle.md`](results/analysis/r82_uart_frii_idle.md)）。
  **仍开放**：客户机自然启动 `FCR1=0x04`（FRIIE=0）无自然空闲触发事件源，仍为纯函数/诊断层验证；空闲时钟由虚拟时钟与 `d300_a_uart_bps()` 推导、非硅级波特率时钟计数；SCR:RIE 位偏移沿用固件实测、未做真机硅级测定。
- **A-CPU UART FCR0:FSET/FLD/FLST 与 FCR1:FLSTE/FDRQ/FTIE/FSEL 发送 FIFO 重传控制**：Round 83 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 / §24.21.10 Table 24-46，在 `d300_uart_rtx.c/.h` 以 11 纯函数落地默认关一手规格（`D300_A_UART_RTX=1`：`FSEL=0→TX=FIFO1/1→FIFO2` 与 RX 编号相反；`FSET(bit4)=1` 保存发送 FIFO 读指针、写 0 无效果；`FLSTE=1` 且写指针命中 FSET 保存点时写 FIFO 置 `FLST(bit6)=1`〔重传数据丢失，覆盖保存点〕；`FLD(bit5)=1` 且 `FLST=0`、TX FIFO 禁能时重载读指针以重发；`FLST` 由写 1 到 `FCR0:FLST` 或按 `FSEL` 复位对应 TX FIFO 的 `FCLx` 清 0；发送 FIFO 中断 `FTIE && FDRQ`），闭环 Round 80/82 §4/§5 的 FSET/FLD/FLST 重传语义边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 FCR/TDR 写与发送移位启动路径推进 6 位环形指针快照、`_LOG=1` 输出 `RTX-STATE`、`_SELFTEST=1` 重放 38 条手册样例，默认 `rtx==0` 逐字节零改动、无新定时器/伪造 IRQ。38 条手册样例与真实 `d300-a` QEMU 全部 160 条 `RTX-STATE` 行（`fcr`/`fcr0`/`tdr`）按纯函数+状态机重放 0 失配，`fcr0` 多值、`fe_on` 非恒真，`probe_r83_uart_rtx.py` **23 PASS / 0 FAIL**（见 [`r83_uart_rtx.md`](results/analysis/r83_uart_rtx.md)）。
  **仍开放**：客户机自然启动 `FCR0:FSET/FLD/FLST` 与 `FCR1:FTIE/FLSTE` 写位恒 0，重传丢失/指针重载无自然事件源，仍为纯函数/诊断层验证；FCR1/FCR0 双 FIFO 独立物理缓冲未建（仍单一 `rx_buf`），指针为 6 位环形诊断快照而非硅级 FIFO 深度；字节视图映射依固件推定、未做真机硅级测定。
- **A-CPU UART 逐位 TX NRZ 波形引擎（起始/停止/反相/位序）**：Round 84 依据 FR80 MB91610 Hardware Manual Ch.24 §24.5.3 Fig.24-16/24-17（逐位发送时序）、§24.4.2 Table 24-6（SMR:MD/BDS 位序）、§24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）、§24.6 Fig.24-21（NRZ / inverted NRZ），在 `d300_uart_wave.c/.h` 以 9 纯函数落地默认关一手规格（`D300_A_UART_WAVE=1`：空闲/停止位 mark=1、起始位 space=0、`ESCR:INV=1` 整体反相；数据位宽 8/5/6/7/9，异步固定 LSB first、仅同步 mode 2 且 `BDS=1` 为 MSB first；`PEN` 偶/奇校验、停止位数 `1+SBL+2*ESBL` 1..4、帧长 7..15），闭环 Round 78/79/81 §4 的「自主逐位 TX 波形引擎与停止位级时序 / INV 与 BDS 落波形」边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）TDR 写路径输出 `WAVE-STATE` 诊断行，`_SELFTEST=1` 重放 8 条手册波形样例，默认 `wave==0` 逐字节零改动、无新定时器/伪造 IRQ。8 条手册样例与真实 `d300-a` QEMU 全部 50 条 `WAVE-STATE` 行（`smr=0x4F`/`escr=0x00`、`len=10`、`data=[0x00,0x03,0x05]`、波形串 3 种非恒真）按独立 Python 逐位波形纯函数重放 0 失配，`probe_r84_uart_wave.py` **21 PASS / 0 FAIL**（见 [`r84_uart_wave.md`](results/analysis/r84_uart_wave.md)）。
  **仍开放**：客户机自然启动 `ESCR:INV=0`、`PEN=0`、`SMR=0x4F`（mode 2 同步、`BDS=1`）固定，反相 NRZ、异步 mode 0/1、奇偶校验、5/6/7/9 位数据与 2/3/4 停止位无自然事件源，仍为纯函数/诊断层验证；本引擎输出逐位 0/1 逻辑电平序列而非硅级电压/边沿定时波形，Φ 真机未测定、未做硅级测定。
- **A-CPU UART 逐位 RX NRZ 波形采样与 PE/FRE 误码检测引擎**：Round 85 依据 FR80 MB91610 Hardware Manual Ch.24 §24.5.1 Fig.24-13 / §24.4.3 Table 24-7 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21 / §24.5 Table 24-12，在 `d300_uart_rxwave.c/.h` 以 7 纯函数落地默认关一手规格（`D300_A_UART_RXWAVE=1`：按 `ESCR:INV` 去反相，起始位非 space 或任一停止位非 mark 置 `FRE(0x10)`，仅 mode 0 且 `PEN=1` 时按数据位重算偶/奇校验不符置 `PE(0x20)`，按 SMR 位序重组数据位，SSR 更新组合 Round 77 `d300_uart_ore_on_rx()` 的 ORE/RDRF/REC 语义），闭环 Round 77 §4「PE/FRE 逐位波形级误码注入」边界并与 Round 84 逐位 TX 引擎构成收发两端逐位逻辑电平规格；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 RX 字节路径按当前 `SMR`/`ESCR`/接收字节经 Round 84 `d300_uart_wave_bit()` 生成自洽 NRZ 位序列并输出 `RXWAVE-STATE` 诊断，`_SELFTEST=1` 重放 14 条手册样例，默认 `rxwave==0` 逐字节零改动、无新定时器/伪造 IRQ。14 条手册样例与真实 `d300-a` QEMU 经 UART1 AF_UNIX 注入的全部 9 条 `RXWAVE-STATE` 行按独立逐位采样纯函数重放 0 失配，`data_dist=[0,1,3,5,85,126,129,170,255]`、`ssr_in=0x80`（REC 读恒 0）非恒真，`probe_r85_uart_rxwave.py` **20 PASS / 0 FAIL**（见 [`r85_uart_rxwave.md`](results/analysis/r85_uart_rxwave.md)）。
  **仍开放**：诊断位序列由当前 `SMR`/`ESCR` 与接收字节自洽生成，真实线上 PE/FRE 误码注入需外部逐位电压/线级故障激励，仍为纯函数/诊断层验证；输出逐位 0/1 逻辑电平而非硅级电压/边沿定时波形，Φ 真机未测定、未做硅级测定。
- **A-CPU UART SCR 控制位解码与中断使能聚合**：Round 86 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4 Table 24-3（UART 位分配，SCR 占高字节 bit15..8）/ §24.4.1·§24.13.1 Table 24-18（UPCL/RIE/TIE/TBIE/RXE/TXE 位名与读写语义）/ §24.4.3 Table 24-7·§24.5 Table 24-12，在 `d300_uart_scr.c/.h` 以 9 纯函数落地默认关一手规格（`D300_A_UART_SCR=1`：高字节视图 `UPCL(bit7)`/`RIE(bit4)`/`TIE(bit3)`/`TBIE(bit2)`/`RXE(bit1)`/`TXE(bit0)`；接收中断 `RIE && (RDRF|PE|FRE|ORE)`、发送中断 `TIE && TDRE`、总线空闲中断 `TBIE && TBI`），闭环 Round 77/78/82/83 反复遗留的「SCR:RIE/TIE/TBIE/UPCL 字节视图位偏移沿用固件实测、未照搬手册强行接管」边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 `SCR(+2)` 写路径 `_LOG=1` 输出 `SCR-STATE` 诊断，`_SELFTEST=1` 重放 16 条手册样例，仅诊断输出、不接管既有中断仲裁/定时器/IRQ，默认 `scr==0` 逐字节零改动。16 条手册样例与真实 `d300-a` QEMU 自然 UART1 `SCR(+2)` 写产生的全部 7 条 `SCR-STATE` 行（scr 6 值 `[0x20,0x80,0xA0,0xB0,0xB2,0xB3]`、ssr `0x00/0x80`、flags `0x00/0x01/0x09/0x0B/0x0F` 非恒真）按独立纯函数重放 0 失配，`probe_r86_uart_scr.py` **18 PASS / 0 FAIL**（见 [`r86_uart_scr.md`](results/analysis/r86_uart_scr.md)）。
  **仍开放**：本模型为手册口径的纯函数解码与中断使能聚合诊断层，不接管现有中断仲裁；客户机自然 `SCR` 含 `UPCL=1` 与 `RIE/TIE/TBIE` 组合，字节视图位偏移仍沿用固件实测、未做真机硅级测定。
- **A-CPU UART 时钟同步 mode 2 位串行移位编解码与 SCKE/SOE/BDS 门控**：Round 102 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.5.2，在 `d300_uart_sync.c/.h` 以 7 纯函数落地默认关时钟同步 mode 2 位串行移位编解码（`D300_A_UART_SYNC=1`，`_LOG=1` 输出 `SYNC-STATE`，`_SELFTEST=1` 重放 19 条手册/固件样例）：mode 2 帧仅含 5..9 位数据（无起始/停止/校验，区别于 R84/85 异步 NRZ 帧），位序由 BDS 决定（MSB/LSB first，0xB4 非回文区分）、极性由 ESCR:INV 决定、SCKE=1 主控输出 SCK 脉冲数=帧位数、SCKE=0 从属外部时钟、SOE 仅门控 TX 引脚不门控接收解码；闭环 R81/R84「BDS/SCKE 未落到逐位波形引擎、mode 2 主从切换未建模」边界，服务 P1 §1 A↔B IPC 链路语义（客户机 UART1 `SMR=0x4F` 即 mode 2 主控同步）。`nikon_d300.c` 仅 UART1 TDR 写路径输出诊断，默认 `sync==0` 逐字节零改动、无新定时器/IRQ。19 条手册/固件样例 + 真实 `d300-a` QEMU 2 条 `SYNC-STATE`（`smr=0x4F`/`escr=0x00`/`role=1`/`bits=8`/`sck=8`/`data=[0x00,0x05]`、2 种位串）按独立 Python 纯函数重放 0 失配，默认关 0 行，`probe_r102_uart_sync_mode2.py` **20 PASS / 0 FAIL**（见 [`r102_uart_sync_mode2.md`](results/analysis/r102_uart_sync_mode2.md)）。**仍开放**：客户机自然 `SMR=0x4F`/`ESCR=0x00` 固定，BDS=0/INV=1/从属 SCKE=0/5–9 位宽度由手册样例确定性覆盖；输出逐位逻辑电平而非硅级电压/边沿波形，Φ 真机未测定；mode 2 主从切换与 mode 4 I²C 总线仲裁自然事件源未建；UART3（A↔B IPC 链路）SMR 字节视图仍沿用固件实测。同轮遇错闭环修复 Round 89 给 `d300_tbr.c` 日志加 `tx=%d` 却未同步 `probe_r76_tbr_vectors.py` 正则的历史回归（R76 由 23/25 恢复 25/25）。
- **A 侧 RLT50 TMCSR 位定义与 CSL 时钟分频**：Round 88 依据 FR80 MB91610 Hardware Manual（Spec. # 002-04478 Rev.*A）Ch.20「16-bit Reload Timer」§20.1 / §20.4.1 TMCSR Figure 20-2 / §20.6 Interval Timer Mode，在 `d300_rlt_csr.c/.h` 以 10 纯函数落地默认关一手规格（`D300_A_RLT_CSR=1` / `D300_A_RLT_CLK_HZ` 默认 16MHz / `_SELFTEST`）：bit0 TRG / bit1 CNTE / bit2 UF(W0C) / bit3 INTE / bit4 RELD / bit11..9 CSL2..0（interval `000..101`→PCLK/2^(CSL+1)=2/4/8/16/32/64，`110/111` 外部/级联），`tick_ns=(TMRLR+1)*div*1e9/Φ`；固件 `0x0AD684..0x0AD6E4` RMW 末值 `TMCSR=0x0B`（INTE|CNTE|TRG、CSL=0、RELD=0 one-shot，TRG 自清后 `0x0A`）与 R24 替身口径一致；仅诊断输出、不接管定时器/不伪造 IRQ，默认逐字节零改动。20 条手册/固件/反事实样例与真实 `d300-a` QEMU 三组 Φ 旋钮（16M/24M/8MHz）诊断行按独立纯函数重放 0 失配、`tick_ns` 125/83/250ns 精确缩放非恒定，默认关 0 行，`probe_r88_rlt_csr.py` **20 PASS / 0 FAIL**（见 [`r88_rlt_csr.md`](results/analysis/r88_rlt_csr.md)）。**Round 100 承接落地**：依据同手册 Ch.20 §20.1/§20.4.1/§20.6，在 `d300_rlt_uf.c/.h` 以 5 纯函数接下溢 UF 标志(W0C)、one-shot 清 CNTE / reload 重装、中断=`INTE && UF` 与 CSL 分频到期周期到真实 RLT50 到期路径（默认关 `D300_A_RLT_UF=1`，`_UF_SELFTEST=1` 经真实写/到期回调重放，独立 QEMUTimer + `env=NULL` 影子不污染客户机 CPU）：one-shot `0x0A→0x0C`、reload `0x1A→0x1E`、W0C `0x0008` 清 UF、CSL=0→781250ns vs CSL=5→25000000ns（32 倍）、Φ 16M/24M/8MHz 下 arm_ns 781250/520833/1562500 精确缩放，18 条手册样例 + 真实 QEMU 全部 `RLT-UF` 行按独立 Python 状态机重放 0 失配，默认关 0 行，`probe_r100_rlt_uf.py` **26 PASS / 0 FAIL**（见 [`r100_rlt_uf.md`](results/analysis/r100_rlt_uf.md)）。**仍开放**：Φ 真机未测定、分频公式与 UF/RELD 状态机未做硅级测定；客户机自然启动仅触发初始化清零写（`TMCSR=0x0000`），武装态 `0x0B` / reload 态下溢与重装由设备级自检重放经真实写/到期回调确定性覆盖、非自然上游事件；`TRGM` 触发与 `GATE` 外部门控引脚硅级电气时序未建模。
- 详见 [`ser50_baud_timing.md`](results/analysis/ser50_baud_timing.md)。

### 5. `[OPEN]` Flash/升级链路剩余的验证边界（P2）

- 已覆盖：整颗 8MB flash 模型、无替身整体 `0x17AC50` 升级、SST/Spansion profile、故障/掉电/
  负路径（全流程 12/12、Spansion 15/15、Spansion ac50 28/28、SST/Spansion faults 均 5/5、
  negative 80/80、Flash 98/98；已全部恢复为硬断言）。
- **已定位的 Spansion 故障回归根因**：`probe_fw_update_faults.py` 原默认 `timeout_s=25.0`
  偏短，7MB 编程尾声被截断，表现为停在 `0x9F58C27C` 的“偶发失败”；叠加 `d300_flash.c`
  的 JEDEC DQ7# 取反修复与覆写前恢复保护，`timeout_s` 调至 60s 后连续 2 轮 5/5 PASS（`RC=0`，
  `pc=0x9f58bf88`，`warns=0`）。SST 默认 5/5、Flash 98/98、长忙 13/13 均通过。
- **R2 补充**：失败路径有限重试、`svc -8/-7` 为临界区锁/解锁非错误码；上 1MB 记录区全 0xFF、
  无旧固件整份回拷（`probe_fw_failure_rollback.py` 6/6）；长忙 0.5s/60us 按虚拟时钟到期落盘
  （`probe_flash_longbusy.py` 13/13）；CIS tuple 0x22 默认关替身（d442 正/负对照 28/28）。
- **仍未验证（保留 OPEN）**：① 真机 CF 卡是否含 `0x22` tuple 未做硬件读取；② 真机失败后
  错误记录区/坏块表/UI 上报与固件回滚逻辑未建模（“不写记录区、不回拷”目前仅模型侧断言）；
  ③ 64s 级整片擦除端到端未跑。
- 详见 [`flash_upgrade_round2.md`](results/analysis/flash_upgrade_round2.md)、
  [`spansion_fw_update_faults.md`](results/analysis/spansion_fw_update_faults.md)、
  [`d442_event22_chain.md`](results/analysis/d442_event22_chain.md)。

### 6. `[OPEN]` RealOS 自然启动仍未覆盖全部任务/路径（P2）

- 推荐自然启动组合为 **18/29 任务**运行（17 等待态 + 空闲 Task 29）。
  `probe_natural_boot_tasks.py` **9 PASS / 0 FAIL / 1 INFO**。
- `alive=18`：任务 1,2,3,4,5,6,7,9,10,11,16,17,20,21,26,27,28,29；`dormant=11`（入口命中 0）：
  **8,12,13,14,15,18,19,22,23,24,25**。
- 等待态阻塞对象：flag6 族 T4/T6/T9/T10/T11/T27/T28；flag3 T5/T17/T26；flag5 T3、flag8 T1、
  flag12 T7、flag17 T16、flag14 T20；信号量 T2=sem21、T21=sem24。
- **两条模型缺口（代码级证据）**：① flag6 显示/采集族无生产者：全 ROM 实扫
  `sys_set_flg(6, ...)` 共 68 处，自然启动均未命中；置位 flag6 的 ISR `0x1E/0x1F/0x27`
  自然启动 0 受理。② 显示队列生产端缺失：T24 活动队列唯一入队站点 `0x198B88` 0 命中；
  vec `0x2B/0x37/0x38` 全 0 受理。
- **SER50 `0x50000104` bit4/bit5 边沿模型**：默认关 `D300_SER50_STS104_IRQ=1`（配
  `_EDGE_BIT`/`_EDGE_MS`/`_LVL`）实现 bit4/bit5 上升沿请求 vec `0x1E/0x1F`、下降沿撤销；
  `probe_r4_ser50_edge.py` 15 PASS、`probe_r5_ser50_bit3.py` 9 PASS（`EDGE_MS=151` 避开 tick
  整点，避免同级抢占假阴性；C=`0x08`、D=`0x04`）。**边界**：STUB 刺激不是自然事件；
  `C61C` bit5/7、`0x9F58C747`、`0x9F58C610` 未由器件侧写出，不声称 flag6 已置位或任务已唤醒。
- **dormant 启动站点已定位**：T8=`0x170866`、T18=`0x17306A`、T19=`0x1963AE`、T22=`0x242B92`、
  T23=`0x1F4E32/0x1F51FA/0x1F5468`、T24=`0x1985B2`、T25=`0x19600E`；T12–T15 由表驱动启动器
  `0x130B2C` 批量拉起（`0x1BD070=[12,13]`、`0x1BD068=[14,15]`）。历史 V90–V104 的 frbox
  任务图谱/表驱动启动结论在归档中；QEMU 侧仍需逐个用真实外设事件打通，不能用“门控字节可见/
  探针可达”代替自然事件链验证。
- 详见 [`natural_boot_tasks_round2.md`](results/analysis/natural_boot_tasks_round2.md)、
  [`r3_dormant_sites.md`](results/analysis/r3_dormant_sites.md)、
  [`r3_b_flag6.md`](results/analysis/r3_b_flag6.md)、
  [`r4_ser50_edge.md`](results/analysis/r4_ser50_edge.md)、
  [`r5_ser50_bit3.md`](results/analysis/r5_ser50_bit3.md)。

### 7. `[BOUNDARY]` 测试夹具、替身与观测口径（不冒充规格证明）

- **共模契约**：Oracle↔QEMU 的 35/35 逐位一致包含历史上两侧一起修到同一手册口径的设备细节
  （如 `PrioEncoder`、`dev_serial` SSR），只能说明一致，不等于独立规格证据；独立证据以手册
  定向测试与带反向对照的器件 gate 为准。
- **替身/夹具**：`D300_FW_PEER`/`D300_FW_DEV`/`D300_DEV5C`、`D300_CF_CIS22`、
  `D300_DUAL60_STATUS`、`D300_EVT`、`D300_CTR5C_SOCK`、`D300_DISP_DONE_IRQ`、
  `D300_DISP_DONE_DELAY_US`、`D300_SER50_BAUD*`、`D300_A_D592`/`D300_A_D582`、`D300_A_TICK2`、
  `D300_A_XFER524`/`D300_A_XFER534` 等均为可配置夹具/模型入口；`evtat-set`、`D300_TIMER_TICK`、
  `D300_TICK_INJECT` 等是测试桩。完整环境变量/桩入口清点见
  `results/analysis/artifacts/boundary_audit_round2.json` 与
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)；未文档化项以
  `tools/audit_boundaries.py` 为准（当前实测 `device_vars=263`/`undocumented_device=35`，其中早期既有未文档化探针 `D300_R5_EXTRA_SCEN` 仍计入）。这些夹具在结论中仍一律带条件限定，不计入独立规格证据。
  当前 `audit_assertions.py` 覆盖 **325 个探针**（0 FAIL / 77 条既有 WARN）；逐轮审计计数枚举（R23–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **319 个 `.py` 探针 PASS，0 FAIL / 77 条既有 WARN**，
  WARN 为清理/轮询/误报等待复核）；`audit_assertions_selftest.py` 以 13 条坏样例 + 7 条合法样例做
  负/正对照；不得再以恒真记录充数。
- **屏幕证据**：180 个上下文/画廊像素用于回归与展示，不代表固件全部约 7MB 代码路径已覆盖；
  早期“覆盖率 0.144%”是 frbox 20M 步采样，已作废且不可作为当前度量。
- **模型自证与替身**：`+0x00` 旧辅助 DMA 触发、CTR5C 整帧/逐字节人工注入帧、`d300_ab_bridge.py` 的 `[CODEC/SKELETON]`、`D300_A_TICK2` vec 0x3F 坏槽跑飞路径都不是自然固件往返/自然事件证明；`D300_A_AF`/`D300_A_XFER524`/`D300_A_XFER534`/`D300_B_DEV700`/`D300_A_RLT50`/`D300_B_STAT6500`/`D300_A_IPC_RESP_FIRST`/`D300_A_IPC_RESP_LOG`/`D300_A_RLT_CSR` 等均为默认关的模式近似/观测替身或诊断激励，须在结论中带条件限定，不充自然启动或真机证明。R50–R65 中改 C/H 的轮次仅涉及默认关开关（R50 `D300_A_UART3_TX_ANY_RX`、R62 `D300_A_IPC_RESP_FIRST`、R64 `D300_A_IPC_RESP_LOG`）并重编验证默认路径逐位一致；其余轮次未改 C/H、默认路径零改动。逐轮诊断激励与替身清单（R18–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。

### 8. `[WONTFIX]` 范围外/结构性限制

- 只针对 Nikon D300（A/B 两段 FR 芯片）；其他机型/镜头/EXPEED 真机行为不保证。
- D700 官方 v1.01/v1.02 固件是**明文**大端 FR 固件（不是密文），已补充归档到
  `D300-64GB-FAT32-analysis` 的 `firmware/` 目录并完成 64 GB FAT32 前后版本对比；旧台账
  “D700 固件解不出来/仍是密文”的结论已作废（仅 D300S 官方包是 XOR 容器）。
- 不提供版权固件分发许可保证；`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与
  回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 不承诺周期精确/硅级时序；所有外设延迟、引脚电气特性、模拟成像链路均未完整建模。
- Round 2 边界核对：§一.8 四条均未发现代码/文档越界承诺；旧 D700 密文/覆盖率 0.144%/QEMU
  跑不了等过期声明只存在于历史归档或已校准说明中（详见
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)）。

---

## 二、关键历史结论索引（已修复/已校准，详情见归档）

| 主题 | 当前结论 | 当前证据 |
|---|---|---|
| 运行时迁移 | 早期 NikonEmulator 5 处上游补丁与 frbox 线均已退场；QEMU `qemu-fr` 是唯一运行时 | `README.md`、归档 |
| D700 固件 | 官方 v1.01/v1.02 为明文 FR（非密文）；已归档于 `D300-64GB-FAT32-analysis/firmware/`，用于 64 GB FAT32 before/after 静态对比 | [`D300-64GB-FAT32-analysis`](https://github.com/Pinksert/D300-64GB-FAT32-analysis/tree/main/firmware) |
| 指令语义 | 168/168 编码、A/B 黄金快照 35/35、检查点 13/13 | `README.md`、`gate_all.sh` |
| UI/帧缓冲 | 已映射 VRAM/FB0 并导出 180 个真实屏幕；旧“像素未接上”作废 | `ui_framebuffer.md`、`ui_gallery.html` |
| CF/Flash/升级 | 整颗 8MB 模型 + 真实 `0x17AC50`/记录区/主升级闭环；Spansion profile 可用（默认关） | `fw_update_ac50_context.md`、`spansion_*.md`、`cf-fw-update-chain.md` |
| 显示/DMA 自然入口 | vec 0x25/0x27、屏 261 回调、延迟/忙中重装/reset 已回归 | `ac50_vec25_natural_entry.md`、`vec25_delay_aux_screen261.md` |
| 按键矩阵 | 7 根输入线 + mode2 + ROM 键码表 84/84；收敛到 T19/T22 dormant、T7 flag12 闸门与 `0x40070000` 缺口，自然导航仍阻塞（见 §1.2） | `key_matrix_full.md`、`key_physical_nav*.md`、`r23_dev700.md` |
| B-CPU IPC/EVT | CTR5C 整帧/逐字节 RX/TX、EVT `0x60/0x61`、11 字节帧与消息目录 0 unknown 已回归；自然全链仍需外设事件源（见 §1.1） | `ctr5c_ipc_byte_mode.md`、`d300_ab_ipc_static_audit.md`、`r98_ipc_msgcat.md` |
| A 侧 Task1 调度链 | R18 放行 `XFER524/534`；R19–R67 定位到 G1/G2/G3 `wai_flg` 与回调表；R123–R137 已推进到方案 B G2 自然放行、状态 0 宿主 `0x081400` 阻塞，最新缺口见 §1.1 | `r19_task1_after534.md`、`r66_task1_flag9_gates.md`、`r123_b2a_frame_align.md`、`r137_cmd09_enqueue_705a.md`、`r136_task1_state_activation.md` |
| Task6 flag4/回调槽 | `[0x560]` bit3 无固件/模型写者、低 4K 候选端口仍无旁证；证据不足不落默认关器件，自然事件源缺口见 §1.1 | `r18_flag4_source.md`、`r22_flag4_560.md`、`r65_task1_flag4_bit3.md` |
| 辅助 DMA | 三块窗口/状态位/W1C/vec27 与 aux3/aux1/2 写序列已建模；运行期自然驱动未闭环（见 §1.3） | `aux_dma_semantics.md`、`r21_aux_desc3.md`、`r30_aux_obj_release.md` |
| 物理按键自然基线 | R19–R25 收敛到 tid8 dormant、`0x40070000` 最小模型缺口、A106B 仅 0/1 直接写者；见 §1.2 | `r23_dev700.md`、`r23_a106b.md`、`r22_key_flag12.md` |
| 串口位时序 | SER50 默认关的模型级位时序层（边沿/计数/虚拟时间戳/停滞锁存），8/8 PASS；非自主逐位波形（见 §1.4） | `ser50_baud_timing.md` |
| Flash 失败/长忙 | 失败路径无记录落盘/无回拷 6/6、长忙虚拟时钟 13/13、CIS22 边界复核（见 §1.5） | `flash_upgrade_round2.md` |
| 29 任务状态 | 11 个 dormant 任务逐项溯源（8/12/13/14/15/18/19/22/23/24/25），flag6/显示队列两条模型缺口 | `natural_boot_tasks_round2.md` |
| 断言与边界审计 | 当前 **325 个探针 0 FAIL / 77 条既有 WARN**；`audit_boundaries.py` 实测 `device_vars=263`/`undocumented_device=35` | `test_tautology_audit.md`、`boundary_audit_round2.md` |
| A↔B 全双工 SPI / IPC 应答链 | R50 确认 1B 全双工 SPI 与 `0x01+0xFE=0xFF`；R55–R65 闭环命令调度、`[0x41A5E]` 装载优先级与 bit3→cmd 0x03 静态全链；R98–R136 推进到自然方案 B 链，当前缺口见 §1.1 | `r50_spi_duplex.md`、`r58_checksum_unify.md`、`r65_task1_flag4_bit3.md`、`r101_cmd03_fullchain.md` |
| frbox 历史 | V1–V104（KI#1–#422）任务/flag/工具链结论保留在归档；当前实现以 QEMU 口径为准 | `docs/archive/known-issues-history.md` |


## 三、高频方法论陷阱（保留自历史台账，避免重踩）

1. **CPU 地址 ≠ 文件偏移**：B 段基址 `0x40000`、A 段基址 `0x80000`；读固件文件先减基址。
2. **FR 位操作立即数是掩码，不是位号**：`BANDL #0xD` 只清 bit1、`BTSTL #0x4` 测 bit2；
   `BORH`/`BTSTH` 高半字节掩码为 `(u4<<4)&0xFF`（如 `BORH #0x1` 置 bit4、`BTSTH #0x2` 测 bit5，
   R67 `[0x3F0EA]` 双边握手）；看到 `#N` 先按掩码算，别当位号。
3. **μITRON 参数顺序两套**：`wai_flg`/`twai_flg` 的 flag 号在 **R5**（R6=等待模式、R7=等模式、
   R4=输出指针）；`set_flg`/`clr_flg` 的 flag 号在 **R4**（R5=位模式）。混用会读出假 flag 号。
4. **“没执行” ≠ “不存在”**：否定结论前必须全固件静态扫描；运行时没命中可能只是 ISR/任务没跑。
5. **覆盖率上界不能写死**：按文件实际长度计算；常数 `0xC0000` 曾把 `0x12xxxx` 大片代码排除。
6. **中断向量表倒序**：`TBR + (255 - n) * 4`（B 侧 TBR=0xEFC00，A 侧 TBR=0xFFC00，改错会
   读到非法入口）；正序查会得到无关 ISR。
7. **文字区被读 ≠ 界面变化**：校验必须看事件环/帧缓冲/ISR 命中，不要用“读到了帮助文本”当渲染证据。
8. **CPU 探针插在指令之后**：改“下一条要读的寄存器”要往前挪一条；PC 计数遇到延迟槽会
   出现“11 次 vs 0 次”类假差异。
9. **设备窗口重叠是静默的**：后注册窗口会覆盖邻居；改地址窗口前先查现有 MemoryRegion。
10. **“射箭画靶子”**：`check(..., True)`、`or True`、模型自定入口自证都不算自然行为验证；
    报告里必须明确区分 SPEC/PARITY/BASELINE/STUB 和观测 INFO。
11. **硬件/工具代码同源**：Oracle 与 QEMU 共模契约不能当独立规格；核心结论要给独立静态/手册证据。
12. **trace 窗口不够长会制造假阴性**：R16 用 10M trace 误判 Task1 未续跑，R17 扩到 40M 后推翻；
    报告零命中前必须确认 trace 未截断，并优先用只读长窗口/对照组复核。
13. **内核 RAM 挂字节 watch 会破坏启动**：把 B 侧内核 RAM 词 `0x68000970` 挂进 `D300_WATCH`
    的 1 字节影子窗口会截断早期内核写，boot 在 ~191k 步 `reti PC=0` 后卡死（R18-C 单地址
    bisect 定位）；内核 RAM 用 GDB 只读快照，勿挂 watch。
14. **诊断钩子是“指令执行后”语义**：`translate.c fr_tr_translate_insn` 把 `dumpmem/reglog/pslog/splog/poke`
    等 helper 的 `gen_helper_*` 放在 `decode_insnN()` 之后，`-global fr-cpu.poke-on-pc=<PC>` 的清位发生在该 PC 指令
    执行完之后（对 `btstl`/`bne` 类判定来不及）；要影响某条指令，锚到它的**前一条普通指令**；分支延迟槽 PC 上的
    poke 不触发（R26-A 实测 `0x0ACC8A` groups=0，`0x0ACC84` 有效）。
15. **`D300_WATCH` 覆盖 SDRAM 破坏双机 socket 时序**：向 SDRAM/MMIO 挂字节 watch 会把它变成 MMIO 回调、拖慢 B 侧并破坏双机时序（R54 实测 `phase=c01 b_count=1`）；A 侧无侵入采样改用 QEMU `-global fr-cpu.reglog-on-pc=<PC>`（只读打印 r0..r15，零内存覆盖、零时序扰动，R55）。
16. **`call:d` 参数由延迟槽决定**：QEMU `trans_callrd`（RP=pc+4）/`fr_jump_to(delay=true)` 下先执行 call+2 延迟槽再跳转，`call:d` 传入的 r4 由**延迟槽**决定而非前序指令；仅前向扫 16 字节会漏检延迟槽致误判（R57 修正 R52）。
17. **两条状态链去耦合**：A 侧 MOSI 首字节链（`[0x41A5F]`/`[0x41A5C]`→`[0x4184E]`→UART3 TX DMA）与帧元数据链（`[0x41A5D]`→`[0x41A5E]`→`0x0ACEF2`）独立；仅改 B→A 应答帧首字节不能让 MOSI 发 `cmd 0x03`（R61）。
---

## 四、数据与产物现状

`data/` 目录：

| 文件 | 大小 | 说明 |
|---|---:|---|
| `B3000112.bin` | 7,340,032 B | D300 1.12B 修改版固件（64GB FAT32 修复 v3），QEMU 探针与闸门主要镜像；权威发布见 [d300-112b-v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)，仓库内副本 SHA-256 与 release 一致 |
| `B3000111.bin` | 7,340,032 B | 官方 D300 B 段 1.11B 固件，兼容性分析与差分审计 |
| `A3000111.bin` | 524,290 B | 官方 D300 A 段固件，A-CPU 与 A↔B IPC 静态审计 |
| `d300_b.asm` | 37,393 B | 局部反汇编资料 |
| `realos-systemcalls.properties` | 6,102 B | RealOS 系统调用编号表 |
| `README.md` | 1,305 B | 数据来源与校验说明 |

`results/analysis/` 当前含 **292 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r138_*`
子目录）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。


## 五、历史归档与引用

- [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)：2026-12-29
  整理迁出的 §一.1 Round 48–136 逐轮记录与旧「最近提交」长记录（整理前原文快照，逐字保留、仅改写相对链接前缀）。
- [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md)：2026-12-27
  整理迁出的逐轮原始取证明细（§A–§D 为 R17–R30 内联明细，§E 为 Round 28–65 补充记录），逐字保留。
- [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md)：2026-12-24
  整理前 `KNOWN_ISSUES.md` 全文快照（含 Round 1–17 原始长记录、旧基线与旧 §1.1 全部细节）。
- [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)：原
  `KNOWN_ISSUES.md` 2026-12-22 整理前全文（KI#1–#422，含 `03-frbox.md` 引用与历史重复条目）。
- 旧文档里的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 指向上述归档；当前活跃问题以本文件为准。
- 相关入口：[`README.md`](README.md) · [`docs/progress-log.md`](docs/progress-log.md) ·
  [`qemu-fr/docs/`](qemu-fr/docs/README.md) · [`results/analysis/README.md`](results/analysis/README.md) ·
  [`docs/README.md`](docs/README.md)。
