# Round 224（P1 §1）：Task 1 G6 `flag1 0x4000` 第三写者 `0xB6664` 与 `[0x458F0].bit7` 门控上游闭包

- **轮次**：Round 224（2026-12-30；累计 224 轮）
- **针对 KNOWN_ISSUES**：§一 P1 §1 Task 1 G6 `flag1 0x4000` —— 第三写者 `0xB6664`（`0xB65E4`）/ `[0x458F0].bit7` 门控闭包
- **方法**：纯只读取证；不改 C/H/默认 env、不写 RAM、不伪造 IRQ/flag/poke；未跑全量 `gate_all.sh`
- **探针**：`qemu-fr/tools/probe_r224_flag1_4000_third_writer_bit7_gate_closure.py` **14 PASS / 0 FAIL**
- **artifact**：`results/analysis/artifacts/r224_flag1_4000_third_writer_bit7_gate_closure/r224_flag1_4000_third_writer_bit7_gate_closure.json`

## 1. 静态闭包（§一 P1 §1）

### 1.1 `[0x458F0]` 全镜像引用与位写者分类

- 全镜像 `ldi:20 #0x458F0` 恰 **23 处**：`0xAF4CE`、`0xAF6F2`、`0xB581E`、`0xB5F1E`、`0xB655C`、`0xB6578`、`0xB6592`、`0xB65AC`、`0xB65B4`、`0xB65F4`、`0xB667E`、`0xB6986`、`0xB7F78`、`0xB80EC`、`0xB87E8`、`0xB8B3E`、`0xBAEB6`、`0xBB89A`、`0xBF258`、`0xBF2F2`、`0xBF30A`、`0xBF47A`、`0xBF6F4`。
- 分类：**9 个引用点 / 11 条直接位写指令**、**10 处直接位读**、**4 处指针传递只读**（`0xB6986`→`r4`、`0xB7F78`→`r11`、`0xBB89A`→`r9`、`0xBF6F4`→`r12`，均在后续仅 `btst*`/`ldub` 读）；无普通 `st/stb` 直接写 `[0x458F0]`。

| 写者 PC | 指令（立即数掩码按 `fr_emu.py` 语义） | 掩码 | 效果 |
| --- | --- | --- | --- |
| `0xAF4D2` | `borl #1` | `0x01` | 置 bit0 |
| `0xAF6F6` | `bandl #0xE` | `0xFE` | 清 bit0 |
| `0xB5F22` | `bandl #7` | `0xF7` | 清 bit3（保留 bit7） |
| `0xB5F24` | `bandh #0` | `0x0F` | 清 bits4..7（含 bit7） |
| `0xB6560` | `borh #8` | `0x80` | **置 bit7（全镜像唯一）** |
| `0xB657C` | `borh #4` | `0x40` | 置 bit6 |
| `0xB6596` | `borh #2` | `0x20` | 置 bit5 |
| `0xB65B0` | `borh #1` | `0x10` | 置 bit4 |
| `0xB65B8` | `bandh #7` | `0x7F` | 清 bit7 |
| `0xB80F0` | `bandl #7` | `0xF7` | 清 bit3 |
| `0xB80F2` | `bandh #0` | `0x0F` | 清 bits4..7（含 bit7） |

- `[0x458F0].bit7` 静态置位点唯一为 **`0xB6560 borh #8`**；清 bit7 仅 **`0xB5F24` / `0xB65B8` / `0xB80F2`**。

### 1.2 `0xB5F2C` / `0xB57F8` / `0xB65E4` 引用闭包

- `0xB6560` 位于 **`0xB5F2C`** 函数体内（入口 `stm1`，终点 `0xB65E2 ret`，范围 `0xB5F2C..0xB65E2`）。
- `0xB5F2C` 全镜像引用：
  - 直接调用点 5 处：`0xAEC74`、`0xAEDF0`、`0xB801C`、`0xB5816`、`0xB58D4`；
  - 原始 4B 表项 1 处：`0xE6CD4`（函数表 `0xE6CC8` idx3）。
- `0xB57F8` 全镜像引用：直接调用点 `0xADF30`、`0xAE010` + 原始 4B 表项 `0xE6CD0`（函数表 idx2）。
- `0xB57F8` 入口先测 `[0x44C93].bit7`（`0xB580C r9=0x44C90; 0xB580E add #3 → 0x44C93; 0xB5810 btsth #8`）：
  - 为 1 → `0xB5812 bne` 跳 `0xB58D2`，绕过 `0xB5814/0xB5816/0xB5818`；
  - 为 0 → 顺序 `call 0xB5952`（`0xB5814`）→ `call 0xB5F2C`（`0xB5816`）→ `call 0xB65E4`（`0xB5818`/`0xB581C`），**之后**才在 `0xB581E/0xB5822` 测 `[0x458F0].bit7`。
- `0xB65E4` 全镜像唯一引用 `0xB5818`（无原始 4B 表项）。

### 1.3 `0xB65E4` 门控与 `0xB6664 set_flg(1,0x4000)` 路径

- `0xB65F8 btsth #8,[0x458F0]`：bit7==0 → `0xB65FA beq` 到 `0xB6670`，写 `[0x45902]=0` 后 `0xB6674 ret`。
- bit7==1 → 主体：
  1. `0xB6610 ldub [0x458F1]`；`0xB6612 lsl2 #0xA` + `0xB6614 lsr2 #0xD` = `mode5 = byte>>3`；`cmp #4`/`cmp #3` 分别走 `0xB6668`/`0xB666C`（只改 `[0x458F1]` 后返回，不置 flag）；
  2. 其余 `mode5` 写入 `[0x458F1].bit2` 后测 `0xB6624 btsth #0xE,[0x458D9]`（掩码 `0xE0`，sel bits5..7）：非 0 直接 `ret`；
  3. `[0x45902]` 增 1 并回写（`0xB6628..0xB662C`），新值 `<10`（`0xB6632 blt`）返回；
  4. `>=10` 才到 `0xB6664 int #0x40`（`r12=0xD0,r4=1,r5=0x4000` = `sys_set_flg(1,0x4000)`）。

纯函数 `_b6664_gate(c7, mode_byte, d9, count_before)` 真值表（非恒真）：

| 向量 | 结果 |
| --- | --- |
| base `(0x80, 0x00, 0x00, 9)` | True |
| bit7=0 | False |
| `mode_byte=0x18/0x20`（`mode5=3/4`） | False |
| `mode_byte=0x10/0x28`（边界） | True |
| `d9=0x20/0x40/0x80`（sel 非 0） | False |
| `count_before=8` / `0xFF` 回绕到 0 | False |
| `count_before=9` | True |

### 1.4 函数表分派与外部调用者上游

- `0xAEBAA` 以 `idx=(0x20-[0x3F4CA])<<2` 索引 `0xE6CC8` 起 **32 项**函数表：
  - `mode=0x20 → idx0 → 0xAEBc4`；
  - `mode=0x1E → idx2 → 0xB57F8`；
  - `mode=0x1D → idx3 → 0xB5F2C`。
- `mode=0x1E/0x1D` 均不在 R218 的 `0x8A5CC` 唯一 arm 门 `0x20<=mode<=0x3F` 内，不能作为 `0x20..0x3F` 下的自然入口。
- 5 处外部直接调用点均在 `wai_flg(10,0x4400,2)`（`r12=0xD2,r5=0xA,r6=0x4400,r7=2`）下游：
  - `0xADF30`（及同函数分支 `0xAE010`）在 `0xADEE8` 的 `0xADEF6 int #0x40` 之后；
  - `0xAEC74` 在 `0xAEC60 ldi #0x4400,r6` + `0xAEC6A int` 之后；
  - `0xAEDF0` 在 `0xAEDDC ldi #0x4400,r6` + `0xAEDE6 int` 之后；
  - `0xB801C` 在 `0xB8006 ldi #0x4400,r6` + `0xB8010 int` 之后。

## 2. 真实底座动态对照（纯底座，无 g4b 注入）

底座：`D300_A_D582=1 + D300_A_DMA208=1 + D300_B_TICK48=1 + D300_A_FRT_BE=1 + D300_A_SER560=1`；40 s × 3 + 5 s 全默认关对照。

| 标签 | 时长 | phase/error | b_count | 目标 PC 命中 | `[0x458F0]` stw |
| --- | --- | --- | --- | --- | --- |
| `r224_chain` | 40 s | spi/None | 331 | `0xB57F8`=0、`0xB5F2C`=0、`0xB65E4`=0 | 值恒 `0x0`；写者 `{0x80518, 0xAF6F6}` |
| `r224_writer` | 40 s | spi/None | 328 | `0xB6560`=0、`0xB6664`=0、正对照 `0xAF6F6`=18 | 值恒 `0x0`；写者 `{0x80518, 0xAF6F6}` |
| `r224_callers` | 40 s | spi/None | 395 | `0xADF30`=0、`0xAEC74`=0、`0xB801C`=0 | 值恒 `0x0` |
| `r224_off` | 5 s | spi/None | 177 | `0xB57F8`=0、`0xB5F2C`=0、`0xB65E4`=0 | 值恒 `0x0` |

- 三组 40 s 均自然触发 `FR-A-FRTBE: vec 0x3E`（每组 1 条日志）。
- 正对照 `0xAF6F6`（`bandl #0xE`）在 40 s 内自然命中 18 次，且 stw 写者只含开机 `0x80518` 与该点，证明 `[0x458F0]` 运行期恒 0、bit7 从未被置位，`0xB6560` 与 `0xB6664` 整链未到达。

## 3. 结论与边界

- `flag1 0x4000` 第三写者 `0xB6664`（`0xB65E4`）静态可达路径完整闭合：仅由 `0xB57F8` 正常分支 `0xB5818` 调用；入口受 `[0x458F0].bit7` 门控；bit7 唯一静态置位点 `0xB6560` 位于 `0xB5F2C`，而 `0xB5F2C` 外部调用者 `/ 表项` 均在 `0x4400` 等待下游或 `0x8A5CC` arm 门之外。
- 纯底座下 `0xB57F8`/`0xB5F2C`/`0xB65E4`/`0xB6560`/`0xB6664` 全 0，`[0x458F0]` 恒 0；与 R219 的 3 处 `flag1 0x4000` 写者 0 命中、R221 的 vec `0x19` RLT50 合成源勘误一致，G6 等待对象在纯底座确实饥饿。
- 不推断真机上游 flag10 `0x4400`/`0x800` 自然源、不伪造 flag/IRQ/poke；P1 仍 **OPEN**。下一步按 `[0x44C93].bit7` 与 `flag10 0x4400` 窗口源继续定位自然上游。

## 4. 复现

```bash
python3 -u qemu-fr/tools/probe_r224_flag1_4000_third_writer_bit7_gate_closure.py
# RESULT 14/14 PASS -> results/analysis/artifacts/r224_flag1_4000_third_writer_bit7_gate_closure/r224_flag1_4000_third_writer_bit7_gate_closure.json
```
