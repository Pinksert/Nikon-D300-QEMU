# Round 265 — screen 261/267 选择/初始化链与 UI 上下文全局 `[0x9F5A3118]` 写者审计

- **日期**：2026-12-31
- **轮次 / 条目**：Round 265；`KNOWN_ISSUES.md` §一.1（P1，承接 R264 下一步①：screen 261/267 的 `0x24895E`/`0x248980`/`0x21C752`/`0x21C774` 与 `[0x9F5A3118]` 运行期写者）
- **边界**：纯只读审计，零 C/H 改动、零新增设备环境变量、零客户机 RAM/IRQ/flag/帧注入；真实 QEMU 仅做 B-only 自然启动的 HMP `pmemsave`、`reglog-on-pc` 与 `stw` 只读观测。非自然打通，P1 §1 仍 `[OPEN]`。
- **探针**：`qemu-fr/tools/probe_r265_screen261_267_selection_init_and_context_writers.py`（17 PASS / 0 FAIL）
- **机器产物**：`results/analysis/artifacts/r265_screen261_267_selection_init_and_context_writers/r265_screen261_267_selection_init_and_context_writers.json`

## 结论摘要

1. **screen 261/267 的 init/step 仅由方法表引用**：方法表表项 261 @ROM `0x274264` = `{0xC0000000, 0x24895E, 0x248980}`，267 @`0x2742AC` = `{0xC0000000, 0x21C752, 0x21C774}`；四个函数的全 ROM 4 B 引用各仅 1 处，恰为表项 `+4`/`+8` 字段（`0x274268`/`0x27426C`/`0x2742B0`/`0x2742B4`）。
2. **init 261/267 同为“默认选中 row1”**：`0x24895E` 读 context `C2` 的行表基址字段（`0x9F5BDA6C` → `0x9F5BDA70`），计算 `SUB 0x9F5BDA80 - rowtbl = 0x10`、`LSR #4 = 1`，经 `ret:d` 延迟槽 `STH r1,r0` 写 `u16[C+0x0C]=1`；`0x21C752` 对 `C1` 同构（`0x9F5BCF3C` → `0x9F5BCF40`，`0x9F5BCF50 - rowtbl = 0x10`，同样写 `u16[C+0x0C]=1`）。
3. **默认 row1 与动作门 fail-closed 相冲突**：R263 两动作包装函数的门为 `rowptr == 行表基址`，而 `rowptr = u32[C+0x1C] + ((extsh(u16[C+0x0E]) + extsh(u16[C+0x0C])) << 4)`；初始 cursor `u16[C+0x0C]=0` 时仅 row0（`S=0`）通过，init 写入 `1` 后 `rowptr=行表+0x10` 被 `bne` 短路，故默认选中 row1 是 fail-closed 状态。
4. **screen 260/266 的 row1 是到 261/267 的唯一静态选择边**：父 260 的 row1 `0x9F5BDA40`（动作 959 @表项 `0x2726A4`，cb `0x24891A`）在 `rowptr==0x9F5BDA40` 时调 `0x23C772`，取 `row->word3 = 0x9F5BDA50` 写入全局 C，即 screen 261 的 context `C2`；父 266 的 row1 `0x9F5BCF90`（动作 973 @`0x27274C`，cb `0x21C70C`）同样经 `0x23C772` 写入 `row->word3 = 0x9F5BCF20`，即 screen 267 的 context `C1`。两回调的 else 支路不同：261 回调用 `u32[C+0x14]`，267 回调用 `u32[0x9F595ABC]`。
5. **`C1`/`C2` 的引用只有 3 处**：`C1` 仅在 `0x27CC70` 与 `0x27CCF8`，`C2` 仅在 `0x27D7A8`；`0x27CCF8`/`0x27D7A8` 分别是父 266/260 的 row1 `word3`，`0x27CC70` 是 `C1` row0 指向的 descriptor `0x9F5BCF00` 的 `+0x14` 字段（该 descriptor `screen=0xFFFF,rowtbl=0,parent=C1` 不是有效 screen context，不构成额外选择边）。
6. **`[0x9F5A3118]` 全 ROM 引用 741 处、直线 store 写者 89 处**：741 处全部解码为 `ldi:32 #0x9F5A3118`（0 bad），涉及 10 个目的寄存器；按分支/调用/返回截断的直线窗口得 89 个独立 store 站点（65 个紧邻 store、21 个先 load 再写、3 个其它序列）。关键站点包括 screen shell 事件分支 `0x1FB5D8`、事件消费路径 `0x209160`、setter 示例 `0x2480D0`、源 `r9` setter `0x1847D4`；两 init 函数范围内无全局 store。
7. **真实 QEMU B-only 自然启动只见 boot 清零 0→0**：启动 HMP 导出 `[0x9F5A3118]=00000000`，`C1`/`C2`/`C260`/`C266`/`0x9F5BCF00` 共 5 区域逐字节等于 ROM。4 组 12 s（`screen_init`、`screen_step`、`row3_callbacks`、`row3_helper`）每组以 `0x40384` 为正对照 + 2 个目标 PC，结果 `reglog` 均仅 `{0x40384}` 恰 1 行，init/step、两父回调、`0x23C772` 与 shell `0x1FB2A4` 全 0 命中；`stw [0x9F5A3118]` 每组恰 1 行 `PC=0x40384,size=4,old=0,new=0,steps=38411`，4 组一致。
8. **下一步**：R264 候选①已闭环；剩余上游候选是 screen 260/266 的自然选择源（为非零 mode 写者提供入口），以及 `[0x9F5A3118]` 89 个运行期静态写者中可由外设/事件自然触发的首个站点（如 `0x1FB5D8`/`0x209160`）的事件源追踪。

## 静态证据（S1–S6）

| 类别 | 地址 / 值 | 说明 |
| --- | --- | --- |
| screen 方法表 | 261 @`0x274264`、267 @`0x2742AC`、260 @`0x274258`、266 @`0x2742A0` | 12 B/项；261/267 表项 `{0xC0000000, init, step}` |
| 函数引用唯一性 | `0x24895E→@0x274268`、`0x248980→@0x27426C`、`0x21C752→@0x2742B0`、`0x21C774→@0x2742B4` | 各 1 处 4 B 引用 |
| context 头 | `C1=0x9F5BCF20`（267，parent `0x9F5BCFA0`，行表 `0x9F5BCF40`）；`C2=0x9F5BDA50`（261，parent `0x9F5BD9C0`，行表 `0x9F5BDA70`） | 头 32 B：`+0xC` cursor_lo、`+0xE` cursor_hi、`+0x12` screen、`+0x14` parent、`+0x1C` rowtbl |
| init 261 | `0x24895E..0x24897E`：`ldi32 0x9F5BDA6C` → `ld rowtbl` → `ldi32 0x9F5BDA80` → `sub` → `mov` → `ld C` → `lsr #4` → `ldi8 #0xC,r13` → `ret:d` / `sth r1,r0` | 写 `u16[C+0x0C]=1`（默认 row1） |
| init 267 | `0x21C752..0x21C772`：同上换用 `0x9F5BCF3C`/`0x9F5BCF50` | 写 `u16[C+0x0C]=1`（默认 row1） |
| 父 260 row1 | `0x9F5BDA40` words `0xFFFF03BE,0xFFFF0000,0x000103BF,0x9F5BDA50`；动作 959 @`0x2726A4`=`(0x16076,0x10000,0x24891A)` | 回调相等门比较 `0x9F5BDA40` |
| 父 266 row1 | `0x9F5BCF90` words `0xFFFF0089,0x40990000,0x000103CD,0x9F5BCF20`；动作 973 @`0x27274C`=`(0x16076,0x10000,0x21C70C)` | 回调相等门比较 `0x9F5BCF90` |
| row-word3 载入器 | `0x23C772`：`S=u16[C+0x0E]+u16[C+0x0C]`，`rowptr=u32[C+0x1C]+(S<<4)`，读 `u32[rowptr+0xC]` 并经 `ret:d` 延迟槽 `st` 写全局 C | 260 row1→C2(screen 261)，266 row1→C1(screen 267) |
| C1/C2 引用 | `C1: 0x27CC70, 0x27CCF8`；`C2: 0x27D7A8` | `0x27CC70` 属 descriptor `0x9F5BCF00` 的 `+0x14`（`screen=0xFFFF,rowtbl=0`），非选择边 |
| 全局写者 census | `[0x9F5A3118]` 741 处 `ldi:32` → 89 直线 store（65 step0 / 21 RMW / 3 其它），10 目的寄存器 `r3..r12` | 关键站点 `0x1FB5D8`、`0x209160`、`0x2480D0`、`0x1847D4` |
| step 特性 | `0x248980`/`0x21C774` 首条均 `stm1`，表外无 4 B 引用；`0x21C774..0x21CA00` 20 个直接 call 中 `0x17A868` 出现 2 次（`0x21C7A0`/`0x21C9F6`，即 R264 mode 字取址器） | step 261 无此调用 |

## 纯函数核验（P1–P5，均带正反例、非恒真）

- **P1 `parse_context_header`**：解析 `C260`/`C2`/`C266`/`C1` 头，screen 分别为 260/261/266/267、两目标 context 行数 `u8/A=2`；16 B 截断与 `None` 返回 `None`。
- **P2 `init_cursor_value`**：`fr_sub32(0x9F5BDA80,0x9F5BDA70)=0x10`；`0x9F5BDA80-0x9F5BDA70` 右移 4 得 1；同址差 0 得 0；反向 `0x9F5BDA70-0x9F5BDA80` 低 16 位为 `0xFFFF`（证明减法方向非恒真）；`C1`/`C2` 实参均得 1。
- **P3 `action_gate_passes`/`cursor_row_pointer`**：初始 cursor 0 时 row0 门 `True`，init 后 cursor 1 时 `False`；`cursor_lo=0xFFFF` 负偏移不通过；`cursor_lo=1` 指针为 `rowtbl+0x10`，`cursor_lo=1,cursor_hi=0xFFFF` 抵消回 row0（符号扩展语义）。
- **P4 `screen_method_entry`**：261/267/260 表项精确匹配，负数与越界索引返回 `None`。
- **P5 `resolve_selection`**：父 260/266 row1 的 `word3` 分别解析为 261/267，全零与 12 B 截断输入返回 `None`。

## 动态实测（D1–D6，真实 QEMU B-only 自然启动）

- **D1 boot dump**：HMP `pmemsave` 导出 `[0x9F5A3118]=00000000`；64 B `C1`/`C2`/`C260`/`C266` 与 32 B `0x9F5BCF00` 全部逐字节等于 ROM；同运行 `reglog` 正对照 `0x40384` 命中。
- **D2–D5 四组 12 s 自然运行**（每组 `reglog-on-pc` 3 个：boot 正对照 + 2 目标）：
  - `screen_init = {0x40384, 0x24895E, 0x21C752}`：仅 `{0x40384}` 1 行，两 init 0 命中；
  - `screen_step = {0x40384, 0x248980, 0x21C774}`：仅 `{0x40384}` 1 行，两 step 0 命中；
  - `row3_callbacks = {0x40384, 0x24891A, 0x21C70C}`：仅 `{0x40384}` 1 行，两父回调 0 命中；
  - `row3_helper = {0x40384, 0x23C772, 0x1FB2A4}`：仅 `{0x40384}` 1 行，row-word3 载入器与 shell 0 命中。
- **D6 `stw [0x9F5A3118]`**：四组各恰 1 行，均为 `PC=0x40384, addr=0x9F5A3118, size=4, old=0, new=0`，`steps=38411` 四组唯一且 >0。结论限定为默认 B-only 自然启动 12 s 窗口：唯一自然写是 boot 清零 0→0，无运行期 context 切换、无 261/267 init/step 入口。

## 验证与复核

- `bash qemu-fr/tools/wsl_build.sh`（QEMU 8.2.9，`-Werror`）：见本轮快速验证记录。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`；`--spi-duplex`；`probe_acpu_uarts.py`；相关前序探针（`probe_r264_*`、`probe_r263_*`）。
- `python3 qemu-fr/tools/probe_r265_screen261_267_selection_init_and_context_writers.py`：**17 PASS / 0 FAIL**。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`、`audit_boundaries.py`、`audit_docs.py` 与上传规则闸门结果见 `docs/progress-log.md` 对应 Round 265 条目。
- 未运行全量 `gate_all.sh`。

## 边界与后续

- 本轮为纯只读审计：没有为 screen 261/267 新增自然事件源，也没有修改 C/H 或默认路径；不能据此声称 UI 菜单导航、A↔B 联动或 P1 主链已打通。
- P1 §1 保持 `[OPEN]`。下一步候选：① 追 screen 260/266 的上游选择源，为非零 mode 写者寻找自然入口；② 在 `[0x9F5A3118]` 的 89 个直线写者中从事件/外设可达性筛选首个自然可触发站点（如 shell `0x1FB5D8` 的 `0x4000000` event 分支或 `0x209160` 的 `0x207FC0` 事件消费路径）并审计其上游事件源。
