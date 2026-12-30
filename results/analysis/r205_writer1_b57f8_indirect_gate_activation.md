# Round 205：`[0x44C90].bit1` 间接写者链 `0xB57F8→0xB6984` 门控激活与 `0xAF372` 三调用点可达性取证

基线：`Pinksert/Nikon-D300-QEMU` main @ `10e5770`（Round 204 后）。
方法：`emu/fr_dis.py` 静态反汇编 + 定向 QEMU/reglog/stw 只读取证；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke，不宣称自然打通**。

## 1. 选点与问题

R203 勘误确认 `[0x44C90].bit1` 存在 4 处真实固件置位点 `0xB6A4C/0xB6A5A/0xB6A72/0xB6AA8`（位于 `0xB5846 call @r12=0xB6984` 间接调用体内，`0xB5848 btstl #2 @r9` 消费），但运行期 bit1 恒 0 且 `0xAE564 bandl #D` 持续清零。R205 进一步回答两个尚未闭合的问题：

1. 是什么门控使 `0xB5846→0xB6984` 间接写者链在自然启动中休眠？三重门字节本身是否被置位阻挡？
2. `[0x3F3FE].bit1` 的三个 `0xAF372` 调用点 `0xAF0BE`/`0xAF5D8`/`0xAF750` 中，哪一个（若有）在自然链中真实可达？

## 2. 静态解码（S1–S6，12 PASS 中 6 项静态）

| 门 | 指令与分支 | 通过条件 |
|---|---|---|
| `0xB57F8` 入口门 | `0xB5800 ldi #0x44C90,r9`；`0xB580C mov r9,r0`；`0xB580E add #3,r0`；`0xB5810 btsth #0x8,r0`（掩码 `0x80`，测 `[0x44C93].bit7`）；`0xB5812 bne cc=3,*190 → 0xB58D2` | `[0x44C93].bit7 == 0`（非零则整链绕过） |
| 内门 1 | `0xB581E ldi #0x458F0,r0`；`0xB5822 btsth #0x8,r0`；`0xB5824 bne → 0xB58CA` | `[0x458F0].bit7 == 0` |
| 内门 2 | `0xB5826 ldi #0x458F1,r0`；`0xB582A btsth #0x8,r0`；`0xB582C bne:d → 0xB5860` | `[0x458F1].bit7 == 0` |
| 写者调用 | `0xB5840 ldi #0,r4`；`0xB5842 ldi #0xB6984,r12`；`0xB5846 call r12`；`0xB5848 btstl #0x2,r9` | 三门全 0 时才调 callee 并消费 `[0x44C90].bit1` |

- **两处直接调用者**（S3）：全镜像仅 `0xADF34` 与 `0xAE014`，均为 `ldi:20 #0xB57F8,r12; call r12`；callee `0xB6984` 序言 `0xB698A ldi #0x44C90,r5` 与 4 处 `borl #2 @r5`（与 R203 一致）。
- **`0xAF372` 三调用点本地门**（S4）：
  - `0xAF0BE`：属 `0x8D392 call @r12→0xAF30A` 尾块（R203），前置 `0xAF0B2 btsth #0x4 @(r8+2)`；
  - `0xAF5D8`：在 `0xAF476` 内，`0xAF5CC ldi #0x583,r0` + `0xAF5D0 borl #0x1,r0` + `0xAF5D4 btstl #0x8,r10`，仅 `[r10].bit3 == 0` 时调用；
  - `0xAF750`：同在 `0xAF476` 内，`0xAF736 ldi #0x44CFC,r4` + `0xAF73A ldi #0x3F404,r5` + `0xAF73E btsth #0x4,r5`（测 `[0x3F404]` 掩码 `0x40`）解锁，`[0x44CFC]` 递减到 0 后 `0xAF74E bandh #0xB,r5` → `call 0xAF372`。
- **纯函数真值表**（S5）：`([0x44C93],[0x458F0],[0x458F1])` 三 bit7 的 8 种组合仅 `(0,0,0)` 放行 `0xB5846`，非恒真。
- **调用者上游归属**（S6，本轮关键静态闭合）：`0xADF34` 与 `0xAE014` 均位于 **`0xADEE8 wai_flg(10,0x4400,2)` 下游**（`0xADF34` 另经 `0xADF1C btsth #8 @(r0)` 与 `0xADF22 btsth #1 @r10` 双门，`0xAE014` 经 `0xADFF0 btsth #1 @r10`）。因此在 writer1 OR 等待未解锁前，`0xB5846→0xB6984` 间接 bit1 写者链不可能激活。

## 3. 定向动态实测（`probe_r205_writer1_b57f8_indirect_gate_activation.py`：**12 PASS / 0 FAIL**）

底座：`g4b` + `D300_A_D582=1` + `D300_A_DMA208=1` + `D300_A_DMA208_DELAY_US=20000` + B `D300_B_TICK48=1`（移除合成 `D300_TIMER_TICK`/`D300_CF`）；75 s × 4 + 5 s 默认关对照，全部 `phase=spi` / `error=None`，`b_count=572/572/572/572/155`。

| 运行 | stw 窗口 / 自然值集合 | 三 PC reglog 命中 |
|---|---|---|
| `r205_b57f8` | `0x458F0..0x458F1`：`[0x458F0]∈{0x0,0x1}`（149 笔）、`[0x458F1]∈{0x0,0x8}`（151 笔） | `0xB57F8`/`0xB5846`/`0xB6984` = **0 / 0 / 0** |
| `r205_callers` | `0x44C90..0x44C93`：`[0x44C90]∈{0,0x10,0x20,0x30,0x40,0x60}`（bit1 恒 0）、`[0x44C93]∈{0,0x4,0x8}`（62 笔） | `0xADF34`/`0xAE014`/`0xB5810` = **0 / 0 / 0** |
| `r205_af372_a` | `0x44CFC..0x44CFD`：`[0x44CFC]∈{0,0x3,0x4}`（300 笔，`0xAE0E4`/`0xAF746` 自然递减） | `0xAF0BE`/`0xAF5D8`/`0xAF750` = **0 / 0 / 1**（step `3,870,635,708`） |
| `r205_af372_b` | 同上（2928 笔） | **0 / 0 / 0**（稀疏事件，单轮不保证必现） |
| `r205_off5` | 默认关 5 s | `reglog=0`、`stw=0`（排除开机自触发） |

### 关键新结论
1. **`0xB57F8` 三重门字节本身不阻塞**：全窗 `[0x44C93]`/`[0x458F0]`/`[0x458F1]` 的自然写从未置 bit7（`0x80`），三门均处于放行态；`0xB5846→0xB6984` 休眠的**唯一**原因是其两处调用者 `0xADF34`/`0xAE014` 位于被阻塞的 `0xADEE8 wai_flg(10,0x4400,2)` 下游、运行期 0 命中。故 `[0x44C90].bit1` 恒 0 是 writer1 OR 等待未解锁的**后果**，而非其独立根因；不得凭猜强置 bit1 或伪造调用。
2. **`0xAF750` 是 `[0x3F3FE].bit1` 脉冲的自然上游之一**：两次 75 s 中自然命中 1 次，且 `[0x44CFC]` 由 `0xAE0E4` 写 `4`、`0xAF746` 递减至 `0` 后经 `0xAF74E`/`0xAF750` 调 `0xAF372` 置 `[0x3F3FE].bit1`。这解释了 R191/R197 观测到的稀疏自然脉冲的固件入口；另两处 `0xAF0BE`/`0xAF5D8` 全 0 命中。
3. 与 R198（`[0x44C92].bit7` 外门自然满足）和 R203（静态间接写者存在、运行期休眠）合起来，writer1 两层阻塞的因果优先级进一步明确：`0xADEE8 wai_flg(10,0x4400,2)` 未解锁 → 下游 `0xB57F8` 不激活 → `[0x44C90].bit1` 恒 0；`0xAF750` 的自然稀疏脉冲又与 `0xADEDA` 检查点错开。

## 4. 复现与边界

```bash
python3 -u qemu-fr/tools/probe_r205_writer1_b57f8_indirect_gate_activation.py
```

- 机器可读工件：`results/analysis/artifacts/r205_writer1_b57f8_indirect_gate_activation/r205_writer1_b57f8_indirect_gate_activation.json`（37 KB，含静态解码窗口、四组运行汇总与样本）。
- 边界：纯只读取证，底座含 `g4b` 诊断；未修改 C/H/默认 env、未新增器件模型、未跑全量 `gate_all.sh`，**不宣称 P1 自然打通**。`0xAF750` 为稀疏事件，断言按两次运行聚合 >=1 判断（单次 0 命中属正常抖动）。
