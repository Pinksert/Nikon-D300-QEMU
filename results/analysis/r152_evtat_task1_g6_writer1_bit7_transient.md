# Round 152：staged evtat 把 Task1 首次推到 G6 `0x8195E` 后仍阻塞；ch0 回调置 `[0x44C92]` bit7 是瞬态，被 writer1 状态 `0x70` 覆盖

> 探针：`qemu-fr/tools/probe_r152_evtat_task1_g6_writer1_bit7_transient.py`，**13 PASS / 0 FAIL**（静态 4 + 动态 8 + 汇总 1）。
> 工件：`results/analysis/artifacts/r152_evtat_task1_g6_writer1_bit7_transient/r152_evtat_task1_g6_writer1_bit7_transient.json`。
> 类型：静态取证 + 既有默认关诊断开关反事实（不改 C/H、不新增环境变量、不写 RAM、不伪造 B 侧交互；只读 `reglog-on-pc`/`dumpmem`）；明确为诊断反事实，**不是自然打通**。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R151 证明 ch0 ISR `0x812A6` 的入口要求 `[0xB1]` bit6（外部事件锁存位）与 bit4 同时为 1，合成一次 ch0 事件可驱动 `0xAE08A → 0xAF4A6` 置 `[0x44C92]` bit7 / `[0x458F0]` bit0 各 7 次；但 R151 的注入点 `0xADEB6` 与 Task6 第一 wait 组合只让 Task1 停在 G1 `0x81624`，没有走到 G4b/G5/G6。

本轮回答三个问题：
1. 用两级事件表（`evtat-set`：先 flag4 `0x2000`，延迟步再投 flag4 `0x800`）能否让 Task1 依次通过 G1、G2、G4、G4b、G5 并首次到达 G6 `0x8195E`？
2. 到达 G6 后，G6 等待 `0x81960`、后续 `0x8199A`/`0x819DE`/`0x8136C` 以及 G6 三写者 `0xADFC2`/`0xAF6B6`/`0xB6664` 是否被唤醒/执行？
3. writer1 的 `[0x44C92]` bit7 检查点 `0xADED0` 为什么在 ch0 回调已置 bit7 后仍不进入 `0xADEDA` 分支？

## 2. 静态结论

### 2.1 Task1 链路上的等待门与静态写者

- G1 `0x81654 int`（返回点 `0x81624 st` 之前）在 staged evtat 的首事件后放行；G2 在 `0x81700 int → 0x81702 st` 返回。
- `0x8170E btsth u4=8` 测 `[0x45571]` bit3；为 1 时走 `0x81714 ldi8 4,r5`、`0x81716 ldi20 0x800,r6`、`0x81720 int 0x40` = `wai_flg(4,0x800,2)`（G4b）。全镜像静态唯一 `set_flg(4,0x800)` 写者为 `0xA6D0E ldi20 0x800,r5` + `0xA6D16 int 0x40`，位于 Task6 `0xA6CAA` 之后；本轮 Task6 未走到那里，G4b 只能靠第二级 evtat 事件放行。
- G5 `0x81724 ldi20 0x200,r6`、`0x8172C ldi8 9,r5`、`0x81732 int` = `wai_flg(9,0x200,2)`，返回点 `0x81742 ret`；静态 `0x822C0` 早期命中一次置 flag9 `0x200`，因此 G5 自然放行。
- G6 `0x81950 ldi20 0x4000,r6`、`0x81958 ldi8 1,r5`、`0x8195A ldi8 2,r7`、`0x8195E int` = `wai_flg(1,0x4000,2)`；返回点 `0x81960 st`；置位/分支在 `0x8199A st`、`0x819DE ldi:20`、`0x8136C call`。

### 2.2 writer1 循环与 `0x44C90` 状态块

- `0xADEA4 ldi r4=0xAE08A`、`0xADEA8 ldi r12=0xAF436`、`0xADEAC call:d`（调用注册函数）在 `0xADEB6` 循环入口之前。
- `0xADEB6` wait flag10 `0x2800` 后，`0xADED0 btsth u4=8` 检查 `[0x44C92]` bit7；`0xADEDA ldi20 0x3F3FE`、`0xADEDE btstl u4=2` 检查 `[0x3F3FE]` bit1；bit7=1 且 bit1=1 才走 `0xADEE8` 后续 wait flag10 `0x4400` 路径。
- `0x44C90` 状态块写者/引用包括 `0xAD7C6`、`0xADE84`、`0xAE094`、`0xAE13A`、`0xAF436`、`0xAF476`、`0xAF4A8` 等；`0xAF3E4`（由 `0xADE30 ldi r12=0xAF3E4; call` 调用）执行 `ldi 0x44C90,r0; st; ldub; and ~0x30; or 0x70; stb`，把高 nibble 写成 `0x70` 并清低字节；`0xAF4CC borh u4=8` 置 `[0x44C92]` bit7、`0xAF4D2 borl u4=1` 置 `[0x458F0]` bit0；`0xAE08A` 入口按高 nibble==2 分支、`0xAE104` 按高 nibble==3 分支、`0xAE13A` 置高 nibble `0x60`。

## 3. 动态核验（25 s；默认关诊断反事实；并发 4）

配置：A 侧 `setflg-on-pc=0x0A7FC6` id4 bits `0x100`；`evtat-on-pc=0x0ADEB6` `evtat-set=0:4:2000,C0000000:4:800`；`inject-on-pc=0x0ADEB6` vec `0x3E` level `0x1E` `inject-set-addr=0xB0` `inject-set-mask=0x0050`；B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`/`MS=2`/`VEC=0x18`/`LVL=0x08`/`MAX=0`。本轮共 **30 个运行**（22 main reg + 3 one 对照 + 2 noevt 对照 + 3 dump），全部保持桥 `phase=spi`、`error=None`；main 组 `b_count=534–536`，one 组 `534`，noevt 组 `421`，dump 组 `534–540`。

| 用例 | 目标 | 命中/采样 | 关键判定 | 桥 |
| --- | --- | --- | --- | --- |
| C1 Task1 推进到 G6 | A `0x81624`/`0x81654`/`0x81700`/`0x81702`/`0x81720`/`0x81732`/`0x81742`/`0x8195E` | 1/1/1/1/1/1/1/1 | 首次依次越过 G1、G2、G4、G4b、G5，到达 G6 wait `0x8195E` | 均 `spi` |
| C2 G6 仍阻塞 | A `0x81960`/`0x8199A`/`0x819DE`/`0x8136C`；`0xADEDA`/`0xADFC2`/`0xAF6B6`/`0xB6664` | 全 0 | G6 返回与后续置位/调用未执行；writer1 bit7 分支与 G6 三写者全 0 | 均 `spi` |
| C3 writer1 与回调活跃 | A `0xAF3E4`/`0xADEB6`/`0xADED0`；`0x812A6`/`0xAE08A`/`0xAF4A6` | 11/14/11；12/12/12 | writer1 循环与 ch0 回调链在后期窗口持续执行 | 均 `spi` |
| C4 evtat 排程日志 | `0xADEB6` 处两次 `FR-EVTAT` 投递 | 各 1 次 | 步 0 投 `set_flg(4,0x2000)`；步 `0xC0000000` 投 `set_flg(4,0x800)`；全部运行 `phase=spi` | 均 `spi` |
| C5 两级事件必要性对照 | one（仅 `0:4:2000`，无 `0x800`）与 noevt | one `0x81720=1`、`0x81732=0`、`0x8195E=0`；noevt `0x81624=0`、`0x8195E=0` | 无第二事件卡在 G4b；无 evtat 卡在 G1 | 均 `spi` |
| M1 回调入口状态 | 0xAE0A6 首命中转储 `0x44C90..93` | steps `3,242,396,373`；`20/00/00/08` | 高 nibble=2（`0xAE08A` 入口分支） | `b_count=534` |
| M2 回调置位瞬间 | 0xAF4D4 首命中转储 `0x44C90..93` | steps `3,368,165,269`；`30/08/81/08` | 高 nibble=3，`[0x44C92]` bit7=1，`[0x458F0]` bit0=1 | `b_count=540` |
| M3 writer1 检查点 | 0xADED0 首命中转储 `0x44C90..93` | steps `3,392,473,777`；`70/00/00/08` | 高 nibble=7，`[0x44C92]` bit7=0（回调置位瞬态被覆盖/清零） | `b_count=540` |

关键观察：

1. **两级 evtat 首次把 Task1 推到 G6**：首事件 `0x2000` 唤醒 G1/G2/G4，`0x8170E` 判定 `[0x45571]` bit3 为 1 后进入 G4b `0x81720`；延迟步 `0xC0000000` 投递 `0x800` 才放行 G4b，随后 G5 由早期 `0x822C0` 置的 flag9 `0x200` 放行，Task1 首次命中 G6 `0x8195E`（`wai_flg(1,0x4000,2)`）；返回点 `0x81960` 及后续 `0x8199A`/`0x819DE`/`0x8136C` 全 0。
2. **G6 三写者仍全 0**：`0xADFC2`（writer1 的 flag1 `0x4000` 写者）、`0xAF6B6`、`0xB6664` 全部 0 命中，因此没有任何固件路径在轮询中置 flag1 `0x4000`。
3. **writer1 bit7 检查门不开的直接证据**：同一 main 配置下，`0xAF4D4` 转储 `[0x44C92]=0x81`（bit7=1，回调确实置位），但 `0xADED0` 转储 `[0x44C90..93]=0x70/0x00/0x00/0x08`（bit7=0，高 nibble=7），`0xADEDA` 0 命中。`0xADEB6` 每次循环前 `0xADEAC` 调 `0xAF436` 注册，随后 `0xAF3E4` 把高 nibble 写成 `0x70` 并清低字节，覆盖了 `0xAF4CC` 的 bit7 置位；writer1 的 bit7 检查因此始终看到 0。

## 4. 对既有结论的推进与边界

- **R151 → R152**：
  - R151 的 ch0 注入点组合只能让 Task1 停 G1；R152 用 `evtat-set=0:4:2000,C0000000:4:800` 在 `0xADEB6` 补足延迟 flag4 `0x800`，实测把 Task1 从 G1 一路推进到 G6 `0x8195E`（G1/G2/G4/G4b/G5 各返回点均 1）。这首次证明 G6 之前各等待门的条件完整，当前自然阻塞已收敛到 G6 的 flag1 `0x4000`。
  - R151 证明 `0xAF4CC` 能置 `[0x44C92]` bit7；R152 进一步发现该 bit7 在 writer1 检查点 `0xADED0` 前已被 `0xAF3E4` 的清零/写 `0x70` 状态覆盖（M2→M3），因此即使 ch0 回调每轮执行 12 次，writer1 的 bit7 分支 `0xADEDA` 仍不进。这解释了为什么 G6 三写者全 0 不只是“Task1 没到 G6”，writer1 自身门也被状态写覆盖锁死。
- **可继续追查的候选（尚未验证）**：
  - `0xAF3E4` 写 `0x70` 与 `0xAF4A6`/`0xAF4CC` 置 bit7 的调用顺序/条件：若能在 writer1 检查前保持 bit7=1，需要定位哪条路径设置高 nibble 或跳过 `0xAF3E4`；当前静态/动态均未见自然改写调用序。
  - G6 三写者 `0xADFC2`/`0xAF6B6`/`0xB6664` 的上游入口与 flag1 `0x4000` 的自然置位条件；Task1 已证明能到 G6，后续只需任一写者命中。
  - `0x8170E` 测 `[0x45571]` bit3（G4b 分支）的自然置位源；本反事实中它已为 1，但未确认自然运行是否同样为 1。
- **边界**：仅使用既有默认关诊断属性（`setflg-on-pc`、`evtat-on-pc`/`evtat-set`、`inject-on-pc`/`inject-on-pc-vec`/`inject-level`/`inject-set-addr`/`inject-set-mask`、B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`），不改 C/H、不新增环境变量、不写 RAM、不伪造 B 侧交互；只读 `reglog-on-pc`/`dumpmem`。`evtat-set` 的 `0xC0000000` 是步阈值，第二步事件是诊断排程而非自然外设事件；`D300_CF=1` 同时启用 CF/IDE 与 DMAC 模型可能有副作用，周期 tick 为既有默认关诊断源；25 s 观察窗不能排除更长窗口内自然事件出现。**不能宣称自然双固件联动已打通**；`[0xB1]` bit6 自然硬件源与 flag1 `0x4000` 自然写者仍未建模。

## 5. 验证与边界

| 项 | 结果 |
| --- | --- |
| `probe_r152_evtat_task1_g6_writer1_bit7_transient.py` | **13 PASS / 0 FAIL**（静态 4 + 动态 8 + 汇总 1） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | 以本轮实际运行结果为准 |
| `d300_ab_bridge.py --spi-selftest` | 以本轮实际运行结果为准 |
| `d300_ab_bridge.py --spi-duplex` 默认 | 以本轮实际运行结果为准 |
| `probe_acpu_uarts.py` | 以本轮实际运行结果为准 |
| `probe_r111_tx_irq_spi_gate.py` | 以本轮实际运行结果为准 |
| `audit_assertions.py qemu-fr/tools` | 以本轮实际运行结果为准 |
| `audit_boundaries.py` | 以本轮实际运行结果为准 |
| 上传规则 `check_upload_rules.py` / `--mode head` | PASS（normal/head 均 PASS） |

诚实边界：30 个运行桥均保持 `phase=spi`、`error=None`（main `b_count=534–536`、one 534、noevt 421、dump 534–540）；观察窗只覆盖 25 s，不能排除更长窗口自然 flag1 `0x4000` 写者或 `0xAF3E4` 状态覆盖顺序变化的可能。
