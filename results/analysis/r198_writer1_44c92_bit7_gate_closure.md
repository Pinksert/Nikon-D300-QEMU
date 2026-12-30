# Round 198（P1 §1）：writer1 外门 `[0x44C92]` bit7 静态闭包与同运行门时序取证

## 1. 选点与结论摘要

承接 R183（5 处并列 `wai_flg(10,0x4400,2)` 等待者）、R184（三门并行审计）、
R191（前门 `[0x3F3FE]` bit1 脉冲窗错开）、R197（真实 B tick 模型下 bit1 脉冲窗对照），
本轮闭合 writer1 **最外层门 `[0x44C92]` bit7**（`0xADED0 btsth #8`）的完整静态闭包，
并在 R185 `D300_B_TICK48=1` 自然 tick 底座上验证其同运行门状态。

| 结论 | 证据 |
|---|---|
| `[0x44C92].bit7` 是全镜像 5 处 `wai_flg(10,0x4400,2)` 并列等待者的**共同外门** | 5 处 `btsth #8`（`0xADED0`/`0xAEC58`/`0xAECFE`/`0xAEDD4`/`0xB7FFE`）与 R183 的 5 处等待（`0xADEF6`/`0xAEC6A`/`0xAED10`/`0xAEDE6`/`0xB8010`）1:1 匹配 |
| 静态闭包：置位 2 处、清零 6 处、测试 5 处 | 基本块内地址寄存器前向跟踪（FR60 ABI caller-saved `r0..r5` 在调用/系统调用后失效，`ret` 全清），按 `insns-impl.c` `borh #8=0x80` / `bandh #7=0x7F` / `btsth #8=0x80` 分类 |
| **bit7 外门自然满足、不是 writer1 阻塞** | 90 s `stw 0x44C92`：`0xAF4CC` 置位 2,499 次、`0xAE55C` 清零 2,498 次；`0xADED0` 求值 2,750 次，全部 2,750 次 `0xADEDA` 检查点 bit7=1（100% 放行） |
| 动态活跃写者纠正 | 活跃置位者 `0xAF4CC`（属 `0xAF4A6`←`0xAE0FA` D582 状态回调），活跃清零者 **`0xAE55C`**（基址 `0xAE4CA ldi:20 #0x44C90,r10` +2），并非静态闭包中另一清零点 `0xAF6F0` |
| R191/R197「脉冲窗与检查窗错开」在延长窗口后仍成立 | 90 s × 3 中 `0xAF376` 自然 bit1 脉冲 1 次，全部 8,009 次 `0xADEDA` 检查点 bit1=0；与 R197 独立实现交叉互证 |

`probe_r198_writer1_44c92_bit7_gate_closure.py` **12 PASS / 0 FAIL**（静态 5 + 动态 6 + 汇总 1）。
不改 C/H/默认 env，不写自然 RAM、不伪造 IRQ/flag；底座含 g4b 诊断，非自然打通。

## 2. 静态闭包（S1–S5）

按 `qemu-fr/target/fr/insns-impl.c`：`bandl` 掩码 `u4|0xF0`、`bandh` 掩码 `(u4<<4)|0x0F`、
`borh`/`btsth` 掩码 `(u4<<4)&0xFF`。因此 `borh #8`=OR `0x80`、`bandh #7`=AND `0x7F`、
`btsth #8`=TEST `0x80`。纯函数重放 `0x40→0xC0` 放行、`→0x40` 不放行（非恒真）。

| 类别 | PC | 指令 / 地址来源 |
|---|---|---|
| 置位 bit7（2 处） | `0xAF4CC` | `borh #8, @r0`（`0xAF436` 中 `#0x44C90,r6` +2；`0xAF4A6` 唯一调用者 `0xAE0FA`） |
| | `0xB81BA` | `borh #8, @r0`（`0xB81B6 ldi:20 #0x44C92,r0`） |
| 清零 bit7（6 处） | `0xAD996` | `bandh #7`（`0xAD7C6 #0x44C90,r8` +2） |
| | `0xAE55C` | `bandh #7`（`0xAE4CA #0x44C90,r10` +2；**动态活跃**） |
| | `0xAF070` | `bandh #7`（`0xAEFFC #0x44C90,r8` +2） |
| | `0xAF0DE` | `bandh #7`（同上基址 +2） |
| | `0xAF6F0` | `bandh #7`（`0xAF6D2 #0x44C90,r8` +2；属 `0xAF5E2`←`0xADE20`/`0xAE09E`/`0xB81CE`） |
| | `0xB6B42` | `bandh #7`（`0xB698A #0x44C90,r5` +2） |
| 测试 bit7（5 处） | `0xADED0` / `0xAEC58` / `0xAECFE` / `0xAEDD4` / `0xB7FFE` | `btsth #8`，各自紧随 `#0x4400` 与 `int #0x40`（`0xADEF6`/`0xAEC6A`/`0xAED10`/`0xAEDE6`/`0xB8010`） |

`0xAF436` 中的 `0xAF45C borh #8` 实际作用于 `0x3F407`（`0xAF458 ldi:20 #0x3F407,r0`），
`0xAD7FC`/`0xAE156` 同属 `0x3F407` 而非 `[0x44C92]`，由地址寄存器前向跟踪排除。

## 3. 动态同运行实测（D1–D6）

底座：A 侧 g4b + `D300_A_D582=1` + `D300_A_DMA208=1` + `D300_A_DMA208_DELAY_US=20000`；
B 侧 `D300_B_TICK48=1`（无 `D300_TIMER_TICK`/`D300_CF`）或 legacy tick；
`fr-cpu.reglog-on-pc{1,2,3}` 采样 `0xADEDA`/`0xADED0`/`0xAF376`（`reglog-max=100000`），
非扰动 `stw-addr` 分别监视 `0x44C92`（len=1）与 `0x3F3FE`（len=2），`stw-max=20000`。
B 侧 `reglog-on-pc=0x19EAA6` 独立确认 cmd09 自然发出。

| 运行 | B 底座 | 时长 | `b_count` | B cmd09 | `stw` | bit 置位/清零（PC） | `0xADED0` 求值 / `0xADEDA` 检查点 | 检查点 bit 命中 |
|---|---|---|---|---|---|---|---|---|
| `tick48_92` | `D300_B_TICK48=1` | 90 s | 628 | 1 | 19,999（cap） | 2,499 / 2,498（`0xAF4CC` / `0xAE55C`） | 2,750 / 2,750 | **bit7=1：2,750/2,750** |
| `tick48_3f` | `D300_B_TICK48=1` | 90 s | 628 | 1 | 5,653 | 1 / 1（`0xAF376` / `0xAF432`） | 2,864 / 2,863 | bit1=1：0/2,863 |
| `g4b_long_3f` | legacy `D300_CF`/`TIMER_TICK` | 90 s | 1,181 | 1 | 5,650 | 0 / 0 | 2,853 / 2,853 | bit1=1：0/2,853 |
| `off` | `D300_B_TICK48=1` 默认关 | 5 s | 155 | — | 0 | — | — | `FR: REG=0` / `FR-STW=0` |

`tick48_3f` 唯一 bit1 脉冲由 `0xAF376` 自然置位（步 2,888,636,926），
与 2,863 次 `0xADEDA` 检查点不相交；与 R197（4 × 90 s、11,413 次检查点 0 重合）
独立实现互证。全 3 次 90 s 运行 `phase=spi`/`error=None`。

## 4. 边界与下一动作

- **已排除**：`[0x44C92].bit7` 无自然写者、bit7 门关闭导致 writer1 阻塞、以及
  `0xAF6F0` 是唯一活跃 bit7 清零者三项假设。
- **仍 OPEN**：writer1 前门 `[0x3F3FE].bit1` 脉冲与 `0xADEDA` 检查点相位对齐，
  以及下游 `[0x44C90].bit1` 无自然置位写者（R184）。R196 已按一手 FR60 Reload Timer ch.0
  口径闭合 KI#191 真机时基器件身份，频率参数边界见该报告。
- **下一动作**：沿 `0xAF376` 上游 `0xAF372` 三调用点（`0xAF0BE`/`0xAF5D8`/`0xAF750`）
  的门控 `0xAF342` 与 `0xAF648 flag10 0x4000` 等待窗的因果耦合量化，
  判定脉冲能否在自然调度下被推入 `0xADEDA` 检查时刻；禁止合成 IRQ/flag 冒充自然打通。

工件：[`r198_writer1_44c92_bit7_gate_closure.json`](artifacts/r198_writer1_44c92_bit7_gate_closure/r198_writer1_44c92_bit7_gate_closure.json) ·
探针：[`probe_r198_writer1_44c92_bit7_gate_closure.py`](../../qemu-fr/tools/probe_r198_writer1_44c92_bit7_gate_closure.py)
