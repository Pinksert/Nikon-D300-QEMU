# Round 144（P1 §1）双固件联动反事实：合成 vec `0x3E` 后 `0x3F0E4` 回调可用，但立即卡在 `[0xBE]` 轮询环

- **类型**：静态/纯函数取证 + **默认关诊断开关**反事实（不改 C/H、不新增环境变量、默认路径逐字节零改动）。仅使用 QEMU 既有诊断属性 `fr-cpu.inject-on-pc` / `inject-on-pc-vec` / `inject-level` / `inject-set-addr` / `inject-set-mask` / `reglog-max`；A/B 双机固定零旋钮 `D300_A_UART3_MODE2_TX_ACK=1` + `D300_CTR5C_SPI_GATE_NATURAL=1`，`runtime_b=5 s`。
- **证据口径**：**诊断反事实**（人为在 A `0xCE136` 单次投 vec `0x3E` 并置 `[0xB1] bit7`），**不是** QEMU 自然外设模型，不计入自然打通；默认运行路径零改动。
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1）——承接 Round 143「`0x3F0E4` 唯一调用者是 vec `0x3E` ISR `0x8129C`，但缺 vec `0x3E`/`[0xB1]` 事件源」。
- **探针**：`qemu-fr/tools/probe_r144_vec3e_counterfactual_b1_be.py`（静态/纯函数 4 + 动态 7 + 汇总 1 = **12 PASS / 0 FAIL**）。
- **工件**：`results/analysis/artifacts/r144_vec3e_counterfactual_b1_be/r144_vec3e_counterfactual_b1_be.json`。

## 1. 结论

1. **门语义精确化**：vec `0x3E` ISR `0x8129C` 是双通道门——
   - 通道 0（槽 `0x3F0E0`）：`0x812B2 btsth #4`→bit6(0x40) 与 `0x812BA btsth #1`→bit4(0x10) 同时为 1，才执行 `0x812C2 bandh #11`（保留 `0xBF`，清 bit6）+ `0x812CC call @r0`；否则跳 `0x812D2`。
   - 通道 1（槽 `0x3F0E4`）：`0x812D6 btsth #8`→bit7(0x80) 与 `0x812DE btsth #2`→bit5(0x20) 同时为 1，才执行 `0x812E6 bandh #7`（保留 `0x7F`，清 bit7）+ `0x812F0 call @r0`；否则跳 `0x812F6` 返回。
2. **`[0xB1]` 位角色**：已盘点 RMW 站点中，初始化 `0xA8270` 会清 bit7/bit5/bit1（`0xA8290 bandh #7`、`0xA8296 bandh #13`、`0xA829A bandl #13`），cb_SH `0xA92E8` 会清/置 bit5/bit1（`0xA930C/0xA9312/0xA9330/0xA9336/0xA938E/0xA9392`），cb25/cb11 只清 bit5/bit1；**没有任何已盘点固件站点置 bit7**。因此 `[0xB1].bit7` 是外部硬件事件状态位，`[0xB1].bit5` 是使能位；boot 快照 `0x22`（bit5=1、bit1=1、bit7=0）正停在“使能已开、等待硬件 bit7”的状态。
3. **合成 vec `0x3E` 事件证明 R143 链路是活的**：在 `I=1` 的 A 侧锚点 `0xCE136` 用既有诊断开关投一次 vec `0x3E`，并把 16 位大端 `0xB0` 处 OR `0x00A0`（即 `[0xB1] 0x22→0xA2`，置 bit7|bit5）：
   - `0x8129C`（ISR 入口）1 命中；
   - `0x812F0`（槽 `0x3F0E4` 间接 `call`）1 命中，`r0=0xA92E8/r4=0x3F0E0/r8=0x3F0E4`；
   - 回调入口 `0xA92E8` 1 命中（`r0=0xA92E8`）；
   - `0xA9320` 1 命中：`r0=0xA9616/r12=0x3F0E4/r8=0xBE/r9=0xB0/r10=0x560/r11=0x45625` → 回调先用 `0xA9318 ldi 0xA9616` + `0xA931C ldi 0x3F0E4` + `0xA9320 st` 把槽改写为 `0xA9616`。
   - **阴性对照**：同一 vec `0x3E` 受理 1 次但不置 `[0xB1] bit7` 时，`[0xB1]=0x22` 门不过，`0x812F0` **0 命中**，桥保持 `phase=spi b_count=123 xfers=110 cmd02=2` → 门控确实是必要条件。
4. **下一阻塞点提前暴露：`[0xBE]` 轮询自旋**：`0xA9320` 之后回调立即进入 `0xA9348 lduh r0,[r8=0xBE]` → `0xA934A sub` → `0xA934C ldi 0xFFFF` → `0xA9350 and` → `0xA9352 cmp` → `0xA9354 blt → 0xA9348` 的轮询环（阈值常量 `0xA9356 ldi #6` 在其后）。QEMU 不建模 `[0xBE]`（读回恒 0/影子 RAM），环永不退出：`0xA9348` 在 `reglog-max=64` 下饱和命中 **64 次**（每次 `r8=0xBE/r13=0x7A2/r4=0`），同轮桥退化为 `phase=c01 b_count=1 xfers=0`，CPU 不再推进 A/B 字节流。基线无注入时 `0xA9348` **0 命中**、桥 `phase=spi b_count=127 xfers=114 cmd02=2`。
5. **边界**：单次合成 vec `0x3E` 只能把链推进到槽改写 `0x3F0E4=0xA9616` 并卡在 `[0xBE]`；没有到达 `0xA93A6 set_flg(4,0x100)`、后续回调 `0xA9616` 或 Task6 返回点 `0xA7FC8`（均 0 命中），Task1 `flag4 0x2000` 更未解锁。QEMU 需要先具备 `[0xBE]` 的硬件数据/状态语义，才谈得上让 cb_SH 退出并继续状态机；本轮没有伪造 `[0xBE]` 值、没有改 C/H。

## 2. 静态/纯函数核验（4 PASS）

- **S0 双通道门**：`0x812B2 btsth u4=4`→`btsth_mask=0x40`、`0x812BA btsth u4=1`→`0x10`、`0x812C2 bandh u4=11`→`bandh_keep=0xBF`（清 `0x40`）、`0x812CC call ri=0`；`0x812B4/0x812BC beq` 目标均 `0x812D2`。第二分支 `0x812D6 btsth u4=8`→`0x80`、`0x812DE btsth u4=2`→`0x20`、`0x812E6 bandh u4=7`→`keep=0x7F`（清 `0x80`）、`0x812F0 call ri=0`；`0x812D8/0x812E0 beq` 与 `0x812F2 bra` 目标均 `0x812F6`。两分支前均 `ldi 0xB1,r0`。
- **S1 回调内路径**：`0xA92EC ldi 190(0xBE),r8`；`0xA9318 ldi 0xA9616,r0`、`0xA931C ldi 0x3F0E4,r12`、`0xA9320 st [r12]`；`0xA9348 lduh r0,[r8]`、`0xA934A sub`、`0xA934C ldi 0xFFFF`、`0xA9350 and`、`0xA9352 cmp`、`0xA9354 blt`（回边目标 `0xA9348`）、`0xA9356 ldi #6,r0`、`0xA935A btstl [0x06] #2`；返回 `0xA93A8 ld` / `0xA93AA ldm1`。
- **S2 `[0xB1]` RMW 盘点**：15 个站点全部字段复核通过（init `0xA8290/0xA8296/0xA829A`；cb_SH `0xA930C/0xA9312/0xA9330/0xA9336/0xA938E/0xA9392`；cb25 `0xA93D4/0xA93DA`；cb11 `0xA9570/0xA9574/0xA95FA/0xA95FE`）。置位操作仅 `0xA9330 borh u4=2`（bit5）与 `0xA9336 borl u4=2`（bit1）；`bandh #7` 在 `0xA8290`（init）与 ISR `0x812E6` 均清 bit7；无置 bit7 站点。
- **S3 纯函数**：`btsth_mask(4/1/8/2)=0x40/0x10/0x80/0x20`；`bandh_keep(11/7/13)=0xBF/0x7F/0xDF`；`borh_mask(2)=0x20`；`gate_flags(0x22)` ch0/ch1 均假、`gate_flags(0xA2)` ch1 真/ch0 假；16 位大端 OR `poke_le16_hi_byte(0xB0,0x0022,0x00A0)=(0x00A2,0xA2)`，mask 0 时保持 `(0x0022,0x22)`。

## 3. 动态反事实（零旋钮 A/B 双机，runtime_b=5 s，既有诊断开关默认关；只读 reglog）

固定 A 侧诊断参数：`inject-on-pc=0x0CE136`（一次命中、`ps=0x001f0030`，I=1、ILM=0x1F）、`inject-on-pc-vec=0x3E`、`inject-level=0x1E`；阳性组加 `inject-set-addr=0xB0`、`inject-set-mask=0x00A0`。所有 `reglog` 均为只读挂点；阴性/基线组未开启任何 bit 置位。

| 用例 | 组别/挂点 | 观测（本轮） | 结论 |
|---|---|---|---|
| D0 | 阴性：vec `0x3E` 单次受理但不置 B1 bit7；挂 `0x812F0` | `ack vec0x3E=1`（`ret=0x000CE138→0x0008129C`），事件位日志 0，`0x812F0` **0**，`phase=spi b_count=123 xfers=110 cmd02=2` | 仅受理 vec `0x3E` 不足以触发槽；bit7 门必要 |
| D1 | 阳性：`0xB0 |= 0x00A0`；挂 `0x8129C` | 事件位日志 `0x000000b0: 0x0022 -> 0x00a2`；`0x8129C` **1**（`ps=0x1e0000`；`r0=0,r4=0x48,r8=0x524,r11=0x527`） | `[0xB1]` 置 bit7/bit5 + vec `0x3E` 进入 ISR |
| D2 | 阳性；挂 `0x812F0` | **1**，`r0=0xA92E8 r4=0x3F0E0 r8=0x3F0E4 r9=0x40118 r10=0x42328 r12=0x526` | ISR 第二分支读槽 `0x3F0E4` 并调入 `0xA92E8` |
| D3 | 阳性；挂 `0xA92E8` | **1**，`r0=0xA92E8 r4=0x3F0E0 r8=0x3F0E4 r15=0x4611C` | 回调入口命中，R143 的 ISR→槽→回调链可用 |
| D4 | 阳性；挂 `0xA9320` | **1**，`r0=0xA9616 r8=0xBE r9=0xB0 r10=0x560 r11=0x45625 r12=0x3F0E4` | 回调先写槽 `0x3F0E4=0xA9616`，随后准备轮询 `[0xBE]` |
| D5 | 阳性；挂 `0xA9348`，`reglog-max=64` | **64**（饱和），恒 `r8=0xBE r13=0x7A2 r4=0 r5=0x406 r12=0x3F0E4`；`phase=c01 b_count=1 xfers=0` | 回调在 `[0xBE]` 自旋环原地打转，A/B 字节流停止 |
| D6 | 基线：无任何注入；挂 `0xA9348` | **0**，`phase=spi b_count=127 xfers=114 cmd02=2` | 自旋环与 c01 停滞均由合成 vec `0x3E` 事件引入 |

- 阳性组同一轮中 `0xA93A6`（`set_flg(4,0x100)`）、`0xA9616`（下一回调入口）、`0xA7FC8`（Task6 `wai_flg(4,0x780)` 返回点）均为 **0 命中**（5 s 窗口，`reglog-max=16`）；事件后 CPU 停在 D5 的 `[0xBE]` 环中，未进入后续 flag4 `0x780` 置位与 Task6 唤醒。
- 所有动态证据为**诊断反事实**；未改 C/H、未新增/改写环境变量、未写入自然 RAM（`inject-set` 仅在诊断开关开启时按既有 `fr_poke_st16` 路径置位）、未把合成事件宣称为自然外设行为。

## 4. 既有条目更新与后续开放项

- **R143 进展**：R143 只证明“槽 `0x3F0E4` 回调未被执行、缺 vec `0x3E` 事件源”。R144 进一步证明：缺的确实是事件源与 `[0xB1].bit7` 外部状态；补上诊断事件后 ISR→`0x812F0`→`0xA92E8`→`0xA9320` 槽改写整条链真实可执行。
- **KNOWN_ISSUES §一.1 更新方向**：新增 R144 实证 bullet；子项 6/10 增补“`[0xB1]` 位语义：ch0=bit6&bit4→清 bit6 调 `0x3F0E0`，ch1=bit7&bit5→清 bit7 调 `0x3F0E4`；固件不置 bit7、bit5 为 cb_SH 置位的使能；合成 vec0x3E 后回调 `0xA92E8` 先写槽 `0xA9616`，随后卡在 `0xA9348` 读 `[0xBE]` 轮询环（64 饱和）”。
- **后续子项**：`[0xBE]` 16 位输入的硬件语义/数值范围与写入方（同属 `0x560` 簇？），`[0x06] bit2`（`0xA935A btstl #2`）在自旋退出路径的角色，以及 `0xA93A6 set_flg(4,0x100)`/`0xA9616`/`0x3F07C`（vec `0x25`）如何拼齐 Task6 `flag4 0x780`。这些需真机寄存器/FR30 手册或 B 侧驱动证据，仍按“默认关、零回归、不伪造自然模型”推进。