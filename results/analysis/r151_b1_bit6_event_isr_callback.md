# Round 151：`[0xB1]` bit6 是固件不可置位的外部事件锁存位；诊断合成 ch0 事件后 ISR `0x812A6` → 回调 `0xAE08A` → `0xAF4A6` 链执行 7 次并置 `[0x44C92]` bit7 / `[0x458F0]` bit0

> 探针：`qemu-fr/tools/probe_r151_b1_bit6_event_isr_callback.py`，**13 PASS / 0 FAIL**（静态 4 + 动态 8 + 汇总 1）。
> 工件：`results/analysis/artifacts/r151_b1_bit6_event_isr_callback/r151_b1_bit6_event_isr_callback.json`。
> 类型：静态穷举取证 + 既有默认关诊断开关反事实（不改 C/H、不新增环境变量、不写 RAM、不伪造 B 侧交互；只读 `reglog-on-pc`/`dumpmem`）；明确为诊断反事实，**不是自然打通**。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R150 已把 R149 三道 G6 写者门位追到共同上游：写者1 状态机（`0xAD74C` 参数 `r4=1` → `0xAD7A0 → 0xADE7E`）运行，`0xAF436` 把回调 `0xAE08A` 注册进 `[0x3F0E0]`；但 ISR `0x812A6` 的 ch0 回调分支要求 `[0xB1]` 的 bit6 与 bit4 同时为 1（`0x812B2 btsth u4=4`、`0x812BA btsth u4=1`），而 R150 动态 `[0xB1]=0x11`（bit6=0），ISR 只在注册前的早期命中 2 次，`0x812CC`/`0xAE08A`/`0xAF4A6` 全 0。

本轮回答两个问题：
1. 固件里是否存在把 `[0xB1]` bit6 置 1 的写者？
2. 如果注册之后出现一次 `[0xB1]` bit6+bit4 的 ch0 事件，ISR → 回调 → `0xAF4A6` 的置位链路能否完整跑通？

## 2. 静态结论

### 2.1 `[0xB1]` 直接立即数引用：35 处，RMW 只会清位或置 bit0/1/4

- A3000111.bin 共解码 **233,072** 条指令；立即数 `0xB1` 引用 **35** 处，其中 **34** 组（紧随其后的位测试/RMW 指令共 **50** 条）确实以该寄存器为地址访问 `[0xB1]`；`0xAAA62` 仅把 `0xB1` 作为 syscall 参数常量写入缓冲，不访问 `[0xB1]`。
- 直接 RMW 共 **31** 条（其余为 `btsth/btstl` 只读测试）：
  - 置位操作只出现 `borh u4=1`（mask `0x10`，bit4）、`borl u4=1`（bit0）、`borl u4=2`（bit1）；**从未出现 `borh u4=4` / `beorh u4=4`（mask `0x40`，bit6）**；
  - 清位操作出现 `bandh u4=11`（mask `0xBF`，清 bit6）、`bandh u4=13`（清 bit5）、`bandh u4=7`（清 bit7）、`bandh u4=14`（清 bit4）、`bandl u4=13`（清 bit1）、`bandl u4=14`（清 bit0），覆盖 bit0–7。
- 代表写者：`0xAF436` 在 `0xAF46A ldi 0xB1,r0` 后 `0xAF46E bandh u4=11` 清 bit6、`0xAF470 borh u4=1` 置 bit4、`0xAF472 borl u4=1` 置 bit0；`0xE1B94` 在 `0xE1B98/9A/9C` 清 bit4/bit0/bit6，`0xE1BC6/BC8` 置 bit0/bit4；`0xAF476` 清理路径在 `0xAF490/92/94` 清 bit0/4/6；ch1 槽控制例程 `0xF37BA`/`0xF87C6`/`0xFB7BA` 只清 bit5/bit1/bit7，最多置 bit1。

### 2.2 `ldi 0xB0` + `mov/add u4=1` 间接 `[0xB1]` 访问：7 处，全部只清位

- 以 `0xB0` 为基址、`mov rX,r0; add u4=1` 得到 `0xB1` 后做 RMW 的函数共 **7** 处（`0xA8F5C`、`0xA92F0`、`0xA9568`、`0xA95F2`、`0xA9616` 等）。
- 全部为 `bandh`/`bandl` 清位（bit7=`0xA8F64 bandh u4=7`、bit5=`0xA8F6A`/`0xA930C`/`0xA9570`/`0xA95FA`/`0xA961E bandh u4=13`、bit1=`0xA8F70`/`0xA9312 bandl u4=13` 等），**无任何置 bit6 指令**。

### 2.3 语义结论：bit6 与 bit7 对称，是外部事件锁存位

- ch0（槽 `[0x3F0E0]`）：ISR `0x812A6` 先测 `[0xB1]` bit6（`0x812B2 btsth u4=4`）→ bit4（`0x812BA btsth u4=1`）→ `0x812C2 bandh u4=11` 清 bit6 → `0x812CC call r0`；注册函数 `0xAF436`/`0xE1B94` 都 **清 bit6、置 bit4/bit0** 来武装通道。
- ch1（槽 `[0x3F0E4]`）：ISR `0x812D6 btsth u4=8` 测 bit7 → `0x812DE btsth u4=2` 测 bit5 → `0x812E6 bandh u4=7` 清 bit7 → `0x812F0 call r0`；`0xF37BA`/`0xF87C6`/`0xFB7BA` 都 **清 bit7、置 bit5/bit1** 来武装通道。
- 即：`[0xB1]` bit4/bit5 是固件可写的通道使能位，bit6/bit7 是固件只清不置的外部事件位。R150 缺失的“注册后 ISR”不能从任何固件写者获得 bit6，只能来自未建模的外设/硬件事件源。

## 3. 动态核验（15 s；默认关诊断反事实；并发 4）

只读 `reglog-on-pc`（`reglog-max=16`）与 `dumpmem`（`dumpmem-after=2e9` 只取后期命中）；A/B 零旋钮为 `D300_A_UART3_MODE2_TX_ACK=1` / `D300_CTR5C_SPI_GATE_NATURAL=1`。本轮共 26 个运行（17 个因果组 reg + 4 个基线组 reg + 5 个 dump），全部保持桥 `phase=spi`；因果组 `b_count` 327–329，基线组 444–446。

- **因果组 C**（`setflg-on-pc=0x0A7FC6` flag4 `0x780` + `inject-on-pc=0x0ADEB6` vec `0x3E` level `0x1E` `inject-set-addr=0xB0` `inject-set-mask=0x0050` + B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`）：`0xADEB6` 是写者1 循环入口（`0xADEAC call 0xAF436` 之后），每条 `0xADEB6` 指令后注入一次 vec `0x3E`，并把 `[0xB1]` bit6+bit4 同时置 1；`setflg` 只让 Task6 走过第一 wait，Task1 仍停 G1（保持桥 `phase=spi` 与因果链可控）。
- **基线组 B**：R147 G1 原样（`setflg 0xA7FC6 0x100` + `inject-on-pc=0xA8FC4` vec `0x3E` `inject-set-mask=0x00A0`，只置 ch1 bit7/bit5）。

| 用例 | 目标 | 命中 | 关键采样/判定 | 桥 |
| --- | --- | --- | --- | --- |
| C1 注册与事件入口 | A `0xAF436`/`0xADEB6`/`0x812A6`/`0x812B2` | 7/7/7/7 | `0xAF436` 首命中 `r4=0xAE08A`；ISR 首命中 >2.7e9（与 AF436 同为注册后 7 循环窗口；基线早期 ≈1.41e8） | 均 `spi` |
| C2 回调链 | A `0x812CC`/`0xAE08A`/`0xAE0B2`/`0xAE0C2`/`0xAE0F6`/`0xAF4A6`/`0xAF4CC`/`0xAF4D2` | 7/7/7/7/7/7/7/7 | `0x812CC` 首命中 `r0=0xAE08A`；回调高 nibble=2 分支与 AF4A6 置位全部执行 | 均 `spi` |
| C3 下游边界 | A `0xADFC2`/`0xAF6B6`/`0xB6664`/`0x8195E`/`0x81624` | 全 0 | G6 写者、G6 wait、G1 返回后均未到达 | 均 `spi` |
| C4 基线 R147 G1 | A `0x812A6`/`0x812CC`/`0xAE08A`/`0xAF4A6` | 2/0/0/0 | ISR steps `140906615/140907925`（均 <1e9，基线早期），回调链全 0 | 均 `spi` |
| M1 回调入口转储 | 0xAE08A 处转储 `0x3F0E0` / `0x44C80` | — | `[0x3F0E0]=0x000AE08A`；`[0x44C90..93]=0x20/0x00/0x02/0x04`（高 nibble=2、bit3/bit0=0，bit7=0/bit1=1） | `b_count=329` |
| M2 ISR 入口 `[0xB1]` | 0x812B2 处转储 `0xB0` | — | `[0xB0]=0x00`、`[0xB1]=0x73`（bit6=1、bit4=1） | `b_count=327` |
| M3 回调后状态 | 0xAF4D4 处转储 `0x44C80` | — | `[0x44C90..93]=0x30/0x08/0x81/0x04`（高 nibble=3、`[0x44C92]` bit7=1） | `b_count=327` |
| M4 回调后 458F0 | 0xAF4D4 处转储 `0x458C0` | — | `[0x458F0]=0x01`/`[0x458F1]=0x08`（bit0=1） | `b_count=327` |

关键观察：

1. **静态无 bit6 写者**：直接 `[0xB1]` 与 `0xB0+1` 间接访问合起来 38 个 RMW 中，置位集合仅 `{0,1,4}`，无 `borh/beorh u4=4`；注册/清理/ISR 全部只清 bit6。因此 `[0xB1] bit6=0` 不是某条固件初始化遗漏，而是该位只能由外部事件硬件置位。
2. **因果组把 R150 断点整体接通**：注入点 `0xADEB6` 位于写者1 `0xAF436` 注册之后，合成的 vec `0x3E` + `[0xB1]` bit6/bit4 使 ISR `0x812A6` 在后期窗口命中 7 次（基线只有早期 2 次），`0x812CC` 以 `r0=0xAE08A` 调回调 7 次；`0xAE08A` 入口状态高 nibble=2，走 `0xAE0B2→0xAE0C2→0xAE0F6` 调 `0xAF4A6` 7 次；`0xAF4A6` 写状态 `0x30`、`0xAF4CC` 置 `[0x44C92] bit7`、`0xAF4D2` 置 `[0x458F0] bit0`，转储 M3/M4 实测为 `0x81` 与 `0x01`。
3. **只推进到 ch0 回调置位，未恢复 Task1/G6**：C 组没有让 Task6 通过第二 wait / Task1 离开 G1，因此 `0x81624`/`0x8195E` 与 G6 三写者 `0xADFC2`/`0xAF6B6`/`0xB6664` 均 0；本轮不宣称“协议第二轮任务已恢复”。

## 4. 对既有结论的推进与边界

- **R150 → R151**：R150 证明 `[0x3F0E0]=0xAE08A` 已注册但 ISR 只在早期 2 次进入、`[0xB1] bit6=0`、`0x812CC/0xAE08A/0xAF4A6` 全 0；R151 进一步：
  - 穷举所有直接/间接 `[0xB1]` 写者，证明固件不存在置 bit6 的指令；`[0xB1]` bit6 与 ch1 bit7 对称，属外部事件锁存位，bit4/bit5 为固件武装的通道使能；
  - 在诊断反事实中把“注册后一次 ch0 事件（bit6+bit4）”注入 `0xADEB6`，实测 ISR 后续 7 次完整执行并驱动 `0xAE08A → 0xAF4A6 → [0x44C92] bit7=1 / [0x458F0] bit0=1`；基线 G1 同窗口链 0 次。这证明 R150 的断点确实是 `[0xB1] bit6` 事件缺失，而不是 `0xAE08A`/`0xAF4A6` 内部逻辑或回调槽注册问题。
- **可继续追查的候选（尚未验证）**：
  - `[0xB1]` bit6 对应的外部硬件事件源/MMIO 侧置位路径（固件无写者，需定位 QEMU 外设模型缺口或真机外设事件）；
  - 如何把“ch0 回调置位”与“Task6 第二 wait（flag4 `0x200`）/ Task1 放行”在同一窗口自然组合（本轮两者互斥：保留早期 G1 注入只能走 ch1，改成 ch0 注入则 Task6 停在 `0xA8FC6`、Task1 停在 G1）；
  - `0xAF4A6` 置 `[0x44C92] bit7` 后 G6 写者 `0xADFC2` 的下游执行仍待 Task1 到达 G6 后验证。
- **边界**：仅使用既有默认关诊断属性（`setflg-on-pc`、`inject-on-pc`/`inject-on-pc-vec`/`inject-level`/`inject-set-addr`/`inject-set-mask`、B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`），不改 C/H、不新增环境变量、不写 RAM、不伪造 B 侧交互；只读 `reglog-on-pc`/`dumpmem`。`D300_CF=1` 同时启用 CF/IDE 与 DMAC 模型可能有副作用，周期 tick 为既有默认关诊断源、不等于已证真机自然 tick 源；15 s 观察窗不能排除更长窗口内自然事件出现。**不能宣称自然双固件联动已打通**；`[0xB1]` bit6/bit7 自然硬件源仍未建模。

## 5. 验证与边界

| 项 | 结果 |
| --- | --- |
| `probe_r151_b1_bit6_event_isr_callback.py` | **13 PASS / 0 FAIL**（静态 4 + 动态 8 + 汇总 1） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | PASS（QEMU 8.2.9，无 C 改动，ninja 8/8 完成） |
| `d300_ab_bridge.py --spi-selftest` | 30/30 PASS |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`phase=spi b_count=56 xfers=25 cmd02_windows=2`，稳态 0xFF） |
| `probe_acpu_uarts.py` | 7/7 PASS |
| `probe_r111_tx_irq_spi_gate.py` | 11 PASS / 0 FAIL |
| `audit_assertions.py qemu-fr/tools` | PASS（315 个探针 0 FAIL，WARN 以实际审计结果为准；本轮探针无新增 WARN） |
| `audit_boundaries.py` | env_total=593 / device_vars=261 / undocumented=87（device 35 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | 以本轮实际运行结果为准 |

诚实边界：所有动态均为既有默认关诊断开关反事实，不是自然外设事件；26 个运行桥均保持 `phase=spi`（因果组 `b_count` 327–329、基线组 444–446）；观察窗只覆盖 15 s，不能排除更长窗口自然 `[0xB1]` bit6 事件或 Task1/G6 状态变化的可能。
