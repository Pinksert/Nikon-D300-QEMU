# Round 158：`flag7 0x2000` 三个自然写者的触发条件定位（vec `0x12`/`0x1E`/`0x23` 槽回调与时间线错位）

> 探针：`qemu-fr/tools/probe_r158_flag7_2000_writer_triggers.py`，**15 PASS / 0 FAIL**（静态 6 + 动态 8 + 汇总 1；12 个 70 s 运行）。
> 工件：`results/analysis/artifacts/r158_flag7_2000_writer_triggers/r158_flag7_2000_writer_triggers.json`。
> 模型改动：无（本轮只读取证，未新增/修改 QEMU 模型，不改默认路径）。
> 类型：静态反汇编 + R154 `g4b` / `D300_A_D582=1` 70 s 动态取证（含 `stw` 槽窗口与 `reglog` 计数）；未做 RAM poke、未伪造 B 侧字节，未跑全量 `gate_all.sh`。

## 1. 背景与问题

R155/R157 把零旋钮 A 侧主线收敛到 Task4（`0xFE01`）永久阻塞在 `0x8EB7A wai_flg(7,0x2000,2)`。全镜像只有 3 处 `set_flg(7,0x2000)`：`0x8E954`、`0x8ECFE`、`0x8ED3C`，50–70 s 运行中全部 0 命中。本轮回答：

1. 这三个 writer 是普通任务内代码还是别的机制（定时器/中断回调）？各自通过什么入口被调用？
2. Task4 在 `0x8EB2C` 之后到底有没有把回调装进槽位？装的是谁？装完为什么没被执行？
3. 三个 writer 各自「自然触发」需要什么事件？当前 QEMU/固件运行里缺的是哪一环？
4. 顺带量化 gap 3：`D300_A_D582` 重武装导致的 `FR-A-D582` 日志洪泛规模。

## 2. 静态核验

### 2.1 三个 writer 都是「槽回调」，由三个向量 ISR 派发

| 向量 | ISR 入口 | 派发槽 | 门控 | 回调链 | 对应 writer |
| --- | --- | --- | --- | --- | --- |
| vec `0x12` | `0x080A22` | `[0x3F024]` | 无 | `0x8E87E`（装 `0x8E91A`）→`0x8E91A` | **`0x8E954`** |
| vec `0x1E` | `0x080C52` | `[0x3F054]` | `[0x595]` bit0（`0x80C60 ldi 0x595` / `0x80C64 btstl #1`） | `0x8ED40`→`0x8ECCC` / `0x8ED02`→`0x8ED16`→`0x8ED2A` | **`0x8ECFE`** / **`0x8ED3C`** |
| vec `0x23` | `0x080D8A` | `[0x3F074]` | 无 | `0x8E958` / `0x8ED40`（Task4 安装） | 无直接 writer（是 writer B 的前置跳） |

- 三个 ISR 都是同构派发器：`ldi 槽 → ld → 判空 → call 槽函数`（`0x80A2C/0x80A3E`、`0x80C5C/0x80C76`、`0x80D92/0x80DA0`）。
- 三个 writer 函数本体（`0x8E91A..0x8E956`、`0x8ECCC..0x8ED00`、`0x8ED2A..0x8ED3E`）都在尾部先写 0 清掉自己所在的槽、再 `ldi8 r4=7 / ldi20 r5=0x2000 / ldi8 r12=0xD0 / int #0x40`（`sys_set_flg(7,0x2000)`）后 `ret`：**一次性自注销回调**。
  - `0x8E954` writer A：清 `[0x3F024]` + `[0x3F074]`；
  - `0x8ECFE` writer B：清 `[0x3F074]` + `[0x3F054]`；
  - `0x8ED3C` writer C：清 `[0x3F054]`。

### 2.2 槽注册点与 `0x8EC34` helper

- 直接写槽：`0x8E768→[0x3F074]=0x8E958`、`0x8E7B0→[0x3F024]=0x8E87E`、`0x8E7F4→[0x3F054]=0x8E9CA`、`0x8E8F4→[0x3F024]=0x8E91A`（writer A 的上一跳）、`0x8EC22→[0x3F074]=0x8ED40`。
- `0x8EC34` 是「装 `0x3F054` 槽 + 武装 `0x590` 器件」helper：`0x8EC34 ldi 0x590,r6`，`0x8EC4A ldi 0x3F054,r12`，`0x8EC4E st r12,r5`（把回调 `r5` 写入 `[0x3F054]`）。
- 四次 `call 0x8EC34`：`0x8ED6A`（`r5=0x8ECCC` = writer B）、`0x8EC8C`（`r5=0x8ED02`）、`0x8ED10`（`r5=0x8ED16`）、`0x8ED24`（`r5=0x8ED2A` = writer C）。

### 2.3 Task4 `0x8EB2C` 的真实路径（两段等待）

1. `0x8EB52 call 0x8EBA0` → `0x8EC22/0x8EC2A` 把 **`0x8ED40` 装入 `[0x3F074]`**（vec `0x23` 派发槽）；
2. `0x8EB66 ldi20 r5=0x8ECA8` + `0x8EB6A call 0x8EC34` → 把 **`0x8ECA8` 装入 `[0x3F054]`**（vec `0x1E` 派发槽，`0x595` 门控）并武装 `0x590` 器件；
3. `0x8EB7A wai_flg(7,0x2000,2)` 永久阻塞；
4. 若返回：`0x8EB8A call 0x8EC6C` 再 `clr_flg(7,~0x2000)`（`0x8EC76/0x8EC82`）、`0x8EC8C call 0x8EC34(r5=0x8ED02)`、`0x8EC9E` 第二次 `wai_flg(7,0x2000,2)`。

### 2.4 QEMU 侧事件源

- `hw/fr` 中没有任何 `fr_request_irq(...,0x12,...)`：**vec `0x12` 无器件源** → writer A 的整条 `0x3F024/0x3F024` 槽链在现模型里永远不会被触发。
- vec `0x1E` 由 `d300_a_d592_timer_cb` 请求（`nikon_d300.c:2651`，D592 器件，桥接器 A 侧默认 env 已注入 `D300_A_D592=1`）；
- vec `0x23` 由 UART1 RX 请求（`uart1->rx_vec = 0x23u`，`nikon_d300.c:3129`）。

## 3. 动态验证（70 s；R154 `g4b` + `D300_A_D582=1`；并发 5；共 12 个运行）

配置沿用 R157 底座（`setflg-on-pc=0x81720`、`inject-on-pc=0x0ADEB6` vec `0x3E`、`evtat-set=0:4:2000`）；`slotwin` 运行加 `stw-addr=0x3F020 -len=0x60 -max=60000`（max 取 60000 避免被 `[0x3F050]` 高频槽写截断，实测 9304 条），其余运行用各自 `reglog` PC。桥接器 A 侧默认 env 含 `D300_A_D592=1`、`D300_A_UART1=1/IRQ=1`。

| 用例 | 运行 / 目标 | 关键结果 |
| --- | --- | --- |
| D1 安装与阻塞 | `slotwin`（`0x8EB7A`+槽窗）、`inst74`（`0x8EC22`+`stw 0x3F074`）、`eba0`（`0x8EBA0`） | `0x8EBA0` 命中 1；`0x8EC2A` 写 `[0x3F074] 0x0→0x8ED40`（`inst74` 1 条）；`0x8EB7A` 命中 1：`r5=7/r6=0x2000/r7=2/r12=0xFFFFFFD2`，step `3,146,632,235`（安装 step `3,146,632,123`，**仅隔 112 步**） |
| D2 时间线错位 | `slotwin` 同运行内比较 `vec_steps` 与安装 step | 7 次 vec `0x23` 全部 `< 安装 step`（最大 `2,720,681,233`）；vec `0x1E` 共 8 次 = 7 次在安装前 + **安装后仅 1 次**（来自 `0x8EB6A→0x8EC34` 武装 `0x590` 器件，发生在 `0x8EB7A` 阻塞前后）；**安装后 0 次 vec `0x23`** → `[0x3F074]=0x8ED40` 永远得不到派发 |
| D3 槽占用快照 | `slotwin` 槽窗非零写 | `[0x3F054]`：Task5 `0xA6504→0xA6A1A` ×7 次，最后 `0x8EC4E→0x8ECA8`；**无 `0x8ECCC/0x8ED02/0x8ED16/0x8ED2A`**。`[0x3F074]`：`0xA67E4→0xA6938` ×7 次，最后 `0x8EC2A→0x8ED40`。`[0x3F024]` 全程无非零写（0 条） |
| D4 writer 链全程 0 命中 | `cb_8ed40`、`writer_8ecfe`、`writer_8ed3c`、`writer_8e954` 各 1 运行 | `0x8ED40`=0、`0x8ECFE`=0、`0x8ED3C`=0、`0x8E954`=0 |
| D5 ISR 计数与受理一致 | `isr_80d8a`、`isr_80c52`、`isr_80a22` | vec `0x23` ISR `0x80D8A` 命中=受理=7；vec `0x1E` ISR `0x80C52` 命中=受理=8；vec `0x12` ISR `0x80A22` 命中=受理=**0** |
| D6 D582 洪泛量化（gap 3） | `slotwin` 日志 | `FR-A-D582` 行数 **2647** = vec `0x1D` 受理数 **2647**（70 s，约 37 条/秒墙钟；`b_count=946`）；`FR-A-D592` 8 行 = vec `0x1E` 受理 8。固件每轮重写 `0x583/0x585` 都会重新武装 D582 并发起一次 vec `0x1D`，属诊断底座固有高频事件 |
| D7 运行健康度 | 全部 12 运行 | 全部 `phase=spi`、`error=None`，`b_count=946–956` |
| D8 安装后那次 vec `0x1E` 的去向 | `cb_8eca8`、`helper_8ec34` | `0x8ECA8` 命中 1（被 `0x080C52` 经槽 `0x3F054` 调走），不是 writer 链节点；`0x8EC34` 全程只被调 **1 次**且 `r5=0x8ECA8`（来自 `0x8EB6A`），从未来自 `0x8ED40` 的 `0x8ECCC` |

**时间线（`slotwin`）**：vec `0x23` ×7 分布 step `1.20B–2.67B` → `0x8EC2A` 装 `[0x3F074]=0x8ED40` step `3,146,632,123` → `0x8EB7A` 阻塞 step `3,146,632,235`（+112）→ 最后一次 vec `0x1E`（D592 由 `0x8EB6A` 武装）把槽 `0x3F054=0x8ECA8` 调走，之后系统在 `0x8EB7A` 静止。

## 4. 三个主缺口的本轮结论

### 4.1 gap 1：`flag7 0x2000` 自然写者的触发条件（本轮主攻，已定位）

- **writer B `0x8ECFE`**（最接近可达）自然触发条件 = ① `0x8EC2A` 已装 `[0x3F074]=0x8ED40` **之后**再来一次 **vec `0x23`**（UART1 RX 中断）→ `0x080D8A` 调到 `0x8ED40` → `0x8ED40` 调 `0x8EC34(r4=0x12, r5=0x8ECCC)` 把 `0x8ECCC` 装入 `[0x3F054]`；② 之后再来一次 **vec `0x1E`**（`0x595` bit0 门控，D592 事件）→ `0x080C52` 调到 `0x8ECCC` → `0x8ECFE` 清槽并 `set_flg(7,0x2000)`。当前缺的是①：vec `0x23` 只在启动期（1.2B–2.67B 步）拍发 7 次，安装发生在 3.07B 步，之后无 UART1 RX 事件。
- **writer C `0x8ED3C`**：要等 `0x8EB7A` 返回后 `0x8EC6C` 走第二段（`0x8EC34` 装 `0x8ED02` 到槽 `0x3F054`），再由 **3 次连续 vec `0x1E`** 依次推进 `0x8ED02→0x8ED16→0x8ED2A`；前置依赖 writer B 先解除第一次等待。
- **writer A `0x8E954`**：依赖 vec `0x12` 的 `0x3F024` 槽两跳（`0x8E87E→0x8E91A`）；**QEMU 的 `hw/fr` 无任何器件请求 vec `0x12`**，现模型下不可达（需硬件事件源，非固件侧可补）。
- 因此「自然触发条件」不是某个缺失的固件分支，而是 **事件源时序**：`vec 0x23`（UART1 RX）必须晚于 `0x8EC2A`；`vec 0x1E`（D592/`0x590` 器件）必须在 `0x8ED40` 装槽之后；`vec 0x12` 需新器件源。三者当前都不满足。

### 4.2 gap 2：DMA 完成侧与 bit1 脉冲（R157 已收口，本轮未改）

- `D300_A_DMA208` 默认关模型已补齐完成侧（`[0x20D]` 状态 + vec `0x21` ISR `0x080CB6`→`[0x3F064]=0xAF79C`→`0xAF7B6` flag10 `0x0400`）；本轮 `g4b` 配置未开该模型，未引入回归。剩余为 `[0x3F3FE]` bit1 约 5.4k 步窗口与 writer1 调度相位错位（R157 结论不变）。

### 4.3 gap 3：G4b `flag4 0x800` 与 D582 洪泛（本轮只量化，不改默认）

- `g4b` 的 `flag4 0x800` 自然来源仍未找到（仍依赖 `setflg-on-pc=0x81720`）；
- `D300_A_D582=1` 的洪泛量：70 s 运行 `FR-A-D582` **2647 行 = vec `0x1D` 受理 2647 次**（每轮固件重写 `0x583/0x585` 即重武装并请求一次），`FR-A-D592` 仅 8 行；该洪泛来自诊断底座的高频重武装，不是本轮链路的必需写者，后续可考虑加节流/采样开关（本轮未改代码，保持默认关与零回归）。

## 5. 边界与未决

1. 本轮结论全部建立在 **R154 `g4b` + `D300_A_D582=1` 诊断底座** 上；`D300_A_D592=1` 与 `D300_A_UART1*` 由桥接器 A 侧默认 env 注入，非本轮新增。
2. writer B 的「①vec `0x23` 晚于 `0x8EC2A`」是由 `0x8ED40` 静态指令序列（`0x8ED66 ldi 0x8ECCC` + `0x8ED6A call 0x8EC34`）与槽写语义推断的，未做注入/反事实运行（现有 `inject-on-pc` 为单点，不能同时保留 `0xADEB6` vec `0x3E` 与新增 vec `0x23`）；`0x8EC34` 的槽写语义由 `0x8EC4A/0x8EC4E` 与 D3 的 `0x8EC4E→0x8ECA8` 实写互证。
3. 未跑全量 `gate_all.sh`；未做 RAM poke、未伪造 B 侧字节。

## 6. 验证

| 项 | 结果 |
| --- | --- |
| `probe_r158_flag7_2000_writer_triggers.py` | **15 PASS / 0 FAIL**（静态 6 + 动态 8 + 汇总 1；12 个 70 s 运行） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | PASS（无模型改动，确认基线可构建） |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`b_count=56 xfers=25 cmd02_windows=2`） |
| `probe_acpu_uarts.py` | **7/7 PASS** |
| `probe_r111_tx_irq_spi_gate.py` | **11 PASS / 0 FAIL** |
| `audit_assertions.py qemu-fr/tools` | PASS（**322** 探针无恒真断言，77 WARN 待人工复核） |
| `audit_boundaries.py` | `env_total=595` / `device_vars=263` / `undocumented=87`（device 35 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | PASS（normal/head 均 PASS） |