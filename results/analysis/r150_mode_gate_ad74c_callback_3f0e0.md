# Round 150：G6 三个写者门位的共同上游——模式选择器 `0xAD74C` 取 `[0x458D9]` 高 3 位=0 只进写者1；回调 `0xAE08A` 虽注册到 `[0x3F0E0]`，但 ISR `0x812A6` 仅早期命中 2 次且 `[0xB1]` bit6=0

> 探针：`qemu-fr/tools/probe_r150_mode_gate_ad74c_callback_3f0e0.py`，**20 PASS / 0 FAIL**（静态 9 + 动态 10 + 汇总 1）。
> 工件：`results/analysis/artifacts/r150_mode_gate_ad74c_callback_3f0e0/r150_mode_gate_ad74c_callback_3f0e0.json`。
> 类型：静态取证 + 既有默认关诊断开关组合反事实（沿用 R147 的 A 侧诊断 G1 + B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`，不改 C/H、不新增环境变量、不写 RAM、不伪造外部事件；只读 `reglog-on-pc`/`dumpmem`）；明确为诊断反事实，**不是自然打通**。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R149 把 G6 `0x8195E wai_flg(1,0x4000,2)` 的三个直接写者拆到三道上游门：

- 写者1 `0xADFC2` 的状态机已真实运行（`0xADE7E=1`、`0xADEB6=7`），被 `0xADED0` 的 `[0x44C92] bit7=0` 挡在回环；
- 写者2 `0xAF6B6` 的唯一调用点 `0x8062E` 被 `0x8062A` 的 `[0x3F404] bit7=0` 恒跳过；
- 写者3 `0xB6664` 位于写者1 下游，入口又有 `0x458F0 bit7=0` 门。

本轮把这三道门继续追到更上游的共同状态机与回调链：`0xAD74C` 模式选择器、`0xAEBAA` handler 分派器、`0xAE08A` 回调、`0xAF4A6`/`0xAE13A`/`0xB5F2C` 置位路径，以及 ISR `0x812A6` 的回调调用门。

## 2. 静态结论

### 2.1 模式选择器 `0xAD74C`：`[0x458D9]` 高 3 位决定走哪条写者链

- `0xAD74C` 先由参数 `r4` 改写 `[0x458D9]` 的高 3 位（bits5–7）与低位（含 `0xAD7C0` 子调用），随后 `0xAD78C ldub [0x458D9]` / `0xAD78E lsr u4=5` 取高 3 位分派：
  - 值 0 或 1 → `0xAD790/0xAD794 beq → 0xAD7A0 call rel12=878 → 0xADE7E`（仅写者1 状态机）；
  - 值 2 → `0xAD798 beq → 0xAD7A4 ldi 0xB7F6E`；
  - 值 3 → `0xAD79C beq → 0xAD7AC ldi 0xAEBAA`（`[0x3F4CA]` 表分派器）；
  - 其他 → `0xAD79E bra → 0xAD7B2 ldi 0xAEE00`（公共尾部）。
- `0xAD74C` 以 `ldi r12` 间接传给多个调用点的 `r6` 回调（引用点 `0xACBF2`、`0xACD44`、`0xACD58`、`0xAD22C`、`0xAD38E`、`0xAD3EC`、`0xAD418`、`0xAD44A`、`0xAD4DC`、`0xAD550`）。

### 2.2 `0xAEBAA` handler 分派器：`[0x3F4CA]` 索引表 `0xE6CC8`

- `0xAEBAA` 读取 `[0x3F4CA]`，减 `0x20` 后左移 2 索引表 `0xE6CC8` 并 `call r0`；表前 8 项：
  `idx0=0xAEBC4`、`idx1=0xAEC84`、`idx2=0xB57F8`、`idx3=0xB5F2C`、`idx4=0xB6B4C`、`idx5=0xB6D66`、`idx6=0xAED1E`、`idx7=0xAF922`。
- handler `0xAEBC4`/`0xAEC84`/`0xAED1E` 分别在 `0xAEC3C`/`0xAECE4`/`0xAEDB6` 调 `0xAE08A`，并在 `0xAEC78`/`0xAEDF4` 调 `0xB5F2C`；另 `0xB8020 call` 也调 `0xB5F2C`。

### 2.3 `0xAE08A` 状态机与两路门位

- 入口先调 `0xAF476`、`0xAF5E2`，再读 `[0x44C90]` 高 nibble：
  - 高 nibble=2：要求 `[0x44C90]` bit3=0（`0xAE0B2 btstl u4=8`）、bit0=0（`0xAE0B6 btstl u4=1`）、`[0x458DE] bit7=0`（`0xAE0BA/0xAE0BE btsth u4=8`）；读 u16 `[0x44CDE]` 与 `0x7A1` 比较（`0xAE0C2..0xAE0CA`）。>= 路径置 `[0x44C90] bit3`（`0xAE0E8 borl u4=8`）与 `[0x3F404] bit6`（`0xAE0EE borh u4=4`）；< 路径清 bit3（`0xAE0F4 bandl u4=7`）；两路汇合 `0xAE0F6 ldi r0=0xAE08A`、`0xAE0FA ldi r12=0xAF4A6`、`0xAE0FE call:d`、`0xAE100 st [0x3F050]`。
  - 高 nibble=3：`0xAE10C..0xAE11A` 写 `[0x44C90]` 为低 nibble|`0x60`；`0xAE124 bandh u4=7` 清 `[0x3F407]` bit7；`0xAE126 call rel12=9 → 0xAE13A`；随后 `0xAE128..0xAE132 int` 即 `set_flg(10,0x800)`。
- `0xAF4A6`：`0xAF4C6 stb` 把 `[0x44C90]` 写成 `(旧低 nibble)|0x30`；`0xAF4CC borh u4=8` 置 `[0x44C92] bit7`；`0xAF4D2 borl u4=1` 置 `[0x458F0] bit0`；还用 `[0x44CDE]` 计算时序并写 `[0x44C91]`/`[0x44CFC]` 等。
- `0xAE13A`：`0xAE14C stb` 把 `[0x44C90]` 写 `0x60`；`0xAE150 borh u4=4` 置 `[0x44C92] bit6`；`0xAE152 ldi 0x3F404`、`0xAE156 borh u4=8` 置 `[0x3F404] bit7`。

### 2.4 `0xB5F2C`（`[0x458F0]` bit7 setter）与写者3 入口门

- `0xB6560 borh u4=8` 置 `[0x458F0] bit7`，但受数据计数门：`0xB64D4 ldi 0x45928` / `0xB64D8 btstl u4=15` 若置位则跳 `0xB65B4` 清 bit7（`0xB65B8 bandh u4=7`）；否则比较结构体计数，`0xB652A bgt → 0xB655C` 置 bit7，其他路径 `0xB6546 bge`/`0xB655A bge` 跳过 bit7。bit6=`0xB657C borh u4=4`、bit5=`0xB6596 borh u4=2`、bit1=`0xB65B0 borh u4=1`。
- 写者3 函数 `0xB65E4` 入口仍先在 `0xB65F8 btsth u4=8` 测 `[0x458F0]` bit7，失败 `0xB65FA beq → 0xB6670`。

### 2.5 回调注册链与 ISR 门

- 写者1 入口 `0xADE7E` 内 `0xADEA4 ldi r4=0xAE08A`、`0xADEA8 ldi r12=0xAF436`、`0xADEAC call:d`；`0xAF436` 在 `0xAF45E ldi r12=0x3F0E0`、`0xAF462 st r4,[r12]` 把 `0xAE08A` 注册到 `[0x3F0E0]`，同时写 `[0x458FF]=0xFA`、置 `[0x3F407] bit7`、置 `[0x44C90]` 高 nibble `0x20`。
- ISR `0x812A6` 读取 `[0x3F0E0]`/`[0x3F0E4]`，先测 `[0xB1]`：`0x812B2 btsth u4=4`（mask `0x40`，bit6）与 `0x812BA btsth u4=1`（mask `0x10`，bit4），通过后 `0x812C2 bandh u4=11` 清 bit6、`0x812CA ld`、`0x812CC call r0` 才调用回调；否则 `0x81336` 默认路径。

### 2.6 写者1 循环的状态重置与另一条 `[0x44C92]` bit7 路径

- `0xADE7E` 经 `0xAF436` 置状态 `0x20`；循环 `0xADEB6` 若 `[0x44C92] bit7=0` → `0xAE05E` 先置 `[0x44C93] bit3`（`&0xF3|0x08`）并 `call 0xAE4B8`；`0xAE4B8` 在 `0xAE4DC` 写 `[0x44C90]` 高 nibble=`0x10`，若 `[0x458DE] bit7=0`/`[0x44C90] bit0=0` 走 `0xAE528` 分支；`0xAE078 btstl u4=8,@r8` 测 `[0x44C90] bit3`，为 0 则 `0xAE07C ldi 0xADEB6 jmp` 回循环。另一路 `0x80700` 调 `0xAF6C8 → 0xAF6E8 → 0xAF3E4`（清 `[0x3F404] bit7` 并写 `[0x44C90]` 高 nibble=`0x70`），使状态在 `0x20/0x10/0x70` 间循环但永不进 `0x30`。
- `0xDE9F0` 是 `[0x44C92] bit7` 的另一条路径：入口受 `[0x3F755]`（+12=`0x3F761`）bits2/3、`[0x3F79F]` bit3、`[0x3FAF1]` bit5 门控；`0xDEA22 ldi 0x458CD` / `ldub` / `cmp u4=8` / `bnc:d → 0xDEA44`；`0xDEA56 call:d rel12=187 → 0xDEBCE`；`0xDEBCE` 在 `0xDEC6C/0xDEC70` 与 `0xDED02/0xDED06` 调 `0xB81B6`（`0xB81BA borh u4=8` 置 `[0x44C92]` bit7）。`0xDE9F0` 调用者为 `0xDE29E` 与 `0xE0D66`。

## 3. 动态核验（15 s；R147 G1 + `D300_CF=1`/`D300_TIMER_TICK=1`；并发 4）

只读 `reglog-on-pc`（`reglog-max=16`）与 `0x8195E` 处 `dumpmem`；A/B 零旋钮为 `D300_A_UART3_MODE2_TX_ACK=1` / `D300_CTR5C_SPI_GATE_NATURAL=1`。本轮共 36 个运行（28 个 reg + 8 个 dump），全部保持桥 `phase=spi`，`b_count` 为 442–457。

| 用例 | 目标 | 命中 | 关键采样/判定 | 桥 |
| --- | --- | --- | --- | --- |
| D0 模式参数写入 | A `0xAD758` | 1 | 首命中 `r4=0x1` | `b_count=444` |
| D0 取高 3 位 | A `0xAD78C` / `0xAD790` | 1 / 1 | `0xAD790 r0=0x0`（`[0x458D9]>>5=0`） | `b_count=444` |
| D0 模式 2/3 分支 | A `0xAD798` / `0xAD79C` | 0 / 0 | 未进入模式 2/3 | `b_count=444` |
| D0 写者1 入口/分派器 | A `0xAD7A0` / `0xAD7AC` | 1 / 0 | 只走 `0xAD7A0 → 0xADE7E` | `b_count=444/444` |
| D1 `0xAEBAA` 及 handler | A `0xAEBAA`/`0xAEBC4`/`0xAEC84`/`0xAED1E`/`0xB5F2C` | 0/0/0/0/0 | 模式 3 链路完全未执行 | 均 `spi` |
| D2 `0xAE08A` 链 | A `0xAE08A`/`0xAE0A6`/`0xAE126`/`0xAE156`/`0xAF4A6`/`0xAF4CC` | 全 0 | 两路置位路径均未执行 | 均 `spi` |
| D3 回调注册与循环 | A `0xAF436` / `0xAE4B8` / `0xAF6E8` | 7 / 6 / 6 | `0xAF436` 首命中 `r4=0xAE08A`；状态在 `0x20/0x10/0x70` 回转 | `b_count=446/444/444` |
| D4 ISR | A `0x812A6` / `0x812CC` / `0x81336` | 2 / 0 / 5 | ISR 两次均在首次 `0xAF436` 注册之前；未走回调 | `b_count=444/446/444` |
| D5 `0xDE9F0` 另一路 | A `0xDE9F0`/`0xDEA56`/`0xDEBCE`/`0xDEC6C` | 全 0 | 另一条 `[0x44C92]` bit7 路径未执行 | 均 `spi` |
| M1 状态与模式 | 转储 `0x458C0`/`0x3F4C0`/`0x3F400` | — | `[0x458D9]=0x04`（bits5-7=0）；`[0x458DE]=0x00`；`[0x458F0]=0x00`/`[0x458F1]=0x08`；`[0x3F404]=0x00`/`[0x3F407]=0x80`；`[0x3F4CA]=0x00` | `b_count=442/442/442` |
| M2 `0x44C90` 状态/计时 | 转储 `0x44C80` | — | `[0x44C90..93]=0x20/0x00/0x02/0x08`（高 nibble=2 非 3，bit7=0）；`[0x44CDC]=0x00`，`[0x44CDE]=0x0007`（<0x7A1） | `b_count=442` |
| M3 回调槽与 `[0xB1]` | 转储 `0x3F0E0`/`0xB0` | — | `[0x3F0E0]=0x000AE08A`（已注册）；`[0xB0]=0x00`、`[0xB1]=0x11`（bit6=0） | `b_count=442/463` |
| M4 `0xDE9F0` 门位 | 转储 `0x3F750`/`0x3FAE0` | — | `[0x3F755]=0x02`；`[0x3F761]=0x00`（bits2/3=0）；`[0x3F79F]=0x00`（bit3=0）；`[0x3FAF1]=0x00`（bit5=0） | `b_count=442/444` |

关键观察：

1. **`0xAD74C` 实际只收到参数 `r4=1`**：`0xAD758` 命中 1 次、`r4=0x1`；`0xAD78C` 读 `[0x458D9]=0x04` 后 `lsr 5` 得 `r0=0`，`0xAD790` 命中 1 次并走 `0xAD7A0`。`0xAD798`/`0xAD79C`/`0xAD7AC` 全 0 命中，模式 2（`0xB7F6E`）与模式 3（`0xAEBAA` 表分派器）在本窗口从未进入。
2. **模式 3 整条 handler 链 0 命中**：`0xAEBAA`、表项 `0xAEBC4`/`0xAEC84`/`0xAED1E`/`0xB5F2C` 以及 `0xAE08A` 内部的 `0xAE0A6`/`0xAE126`/`0xAE156`、`0xAF4A6`/`0xAF4CC` 全 0。因此 R149 三道门位 `[0x44C92] bit7`、`[0x3F404] bit7`、`[0x458F0] bit7` 的动态候选置位路径没有执行。
3. **回调确实注册，但 ISR 没有在注册后执行**：`0xAF436` 命中 7 次且首命中 `r4=0xAE08A`，转储 `[0x3F0E0]=0x000AE08A` 证明注册成功；但 `0x812A6` 仅命中 2 次（steps `149770205/149771515`），全部早于首次 `0xAF436`（step `2727122095`）；`0x812CC` 0 命中、默认路径 `0x81336` 5 次；转储 `[0xB1]=0x11`，`0x812B2 btsth u4=4` 测 bit6=0 不通过。因此即使回调槽已填好，ISR 回调分支在本窗口未运行。
4. **写者1 回环保持状态 `0x20/0x10/0x70`**：`0xAE4B8=6`、`0xAF6E8=6`，转储 `[0x44C90..93]=0x20/0x00/0x02/0x08`，高 nibble=2 而非 3；`[0x44CDE]=0x0007`（本轮观测值，远小于 `0x7A1` 阈值），`0xAE08A` 本体的高 nibble=2 比较路径也未运行。
5. **另一条 `[0x44C92] bit7` 路径也被首门挡住**：`0xDE9F0`/`0xDEA56`/`0xDEBCE`/`0xDEC6C` 全 0 命中；转储 `[0x3F761]` bits2/3=0、`[0x3F79F]` bit3=0、`[0x3FAF1]` bit5=0，`0xDE9F0` 入口首门即不通过。

## 4. 对既有结论的推进与边界

- **R149 → R150**：R149 只定位了三道门位（`[0x44C92] bit7`、`[0x3F404] bit7`、`[0x458F0] bit7`）及其直接候选；R150 把它们追到共同上游：
  - 模式选择器 `0xAD74C` 在运行期参数 `r4=1` 下把 `[0x458D9]` 置为 `0x04`（高 3 位=0），分派到 `0xAD7A0 → 0xADE7E` 只运行写者1 状态机；模式 3 的 `0xAEBAA` 表分派器及其 `0xAEBC4`/`0xAEC84`/`0xAED1E`/`0xB5F2C` handler 与 `0xAE08A`/`0xAF4A6`/`0xAE13A` 置位链全未进入。
  - 写者1 确实调用 `0xAF436` 把 `0xAE08A` 注册进 `[0x3F0E0]`，但 ISR `0x812A6` 只在早期（早于注册）执行 2 次，且 `[0xB1] bit6=0`，`0x812CC` 回调调用 0 次。
  - 另一条 `[0x44C92] bit7` 路径 `0xDE9F0` 被 `[0x3F761]` bits2/3=0、`[0x3F79F]` bit3=0、`[0x3FAF1]` bit5=0 首门挡住。
- **可继续追查的静态/动态候选（尚未验证）**：
  - `0xAD74C` 的参数来源与调用者链路（怎样从 `r4=1` 变为使高 3 位=2/3 的值）；
  - ISR `0x812A6` 的触发源与 `[0xB1]` bit6/bit4 的置位条件（注册后为何不再进入 ISR）；
  - `0xAF436` 置 `[0x458FF]=0xFA`、`[0x3F407] bit7`、`[0x44C90]` 高 nibble `0x20` 与循环 `0xAE4B8`/`0xAF6E8` 的交互。
- **边界**：沿用 R147 A 诊断 G1 + 既有默认关 `D300_CF=1`/`D300_TIMER_TICK=1` 的反事实诊断组合，不改 C/H、不新增环境变量、不写 RAM、不伪造外部事件；只读 `reglog-on-pc`/`dumpmem`。`D300_CF=1` 同时启用 CF/IDE 与 DMAC 模型可能有副作用，周期 tick 为既有默认关诊断源、不等于已证真机自然 tick 源；15 s 观察窗不能排除更长窗口内 `0xAD74C` 收到其他参数或 ISR 再次触发的可能。**不能宣称自然双固件联动已打通**；`flag4` 与 vec `0x3E` 等自然硬件源仍未建模。

## 5. 验证与边界

| 项 | 结果 |
| --- | --- |
| `probe_r150_mode_gate_ad74c_callback_3f0e0.py` | **20 PASS / 0 FAIL**（静态 9 + 动态 10 + 汇总 1） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | PASS（QEMU 8.2.9，无 C 改动，ninja 8/8 完成） |
| `d300_ab_bridge.py --spi-selftest` | 30/30 PASS |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`phase=spi b_count=56 xfers=25 cmd02_windows=2`，稳态 0xFF） |
| `probe_acpu_uarts.py` | 7/7 PASS |
| `probe_r111_tx_irq_spi_gate.py` | 11 PASS / 0 FAIL |
| `audit_assertions.py qemu-fr/tools` | PASS（314 个探针 0 FAIL / 77 条 WARN，本轮探针无新增 WARN） |
| `audit_boundaries.py` | env_total=593 / device_vars=261 / undocumented=87（device 35 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | normal PASS（176 变更文件 0 本地路径）/ head PASS（9 变更文件 0 本地路径） |

诚实边界：所有动态均为既有默认关诊断开关反事实（R147 G1 + `D300_CF=1`/`D300_TIMER_TICK=1`），不是自然外设事件；15 s 窗口内 36 个运行桥均保持 `phase=spi`，`b_count` 为 442–457；观察窗只覆盖 15 s，不能排除更长窗口模式选择器或 ISR 状态变化的可能。