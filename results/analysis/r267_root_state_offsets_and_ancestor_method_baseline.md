# Round 267 — 根状态块 `0x9F595AAC` 偏移语义复核、`0x246618` 三行门与祖先方法自然基线

- **日期**：2026-12-31
- **轮次 / 条目**：Round 267；[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §一.1（P1，纯只读独立复核 R266 根菜单链，修正草稿对 `0x21E81E` 安装站点的 r13 偏移寻址误读，并补 root/214/257/260/266 方法入口自然基线）
- **边界**：零 C/H 改动、零新增设备环境变量、零客户机 RAM/IRQ/flag/帧注入；不发起屏幕切换；`-M d300-b` 自然 B-only（`D300_DISPATCH=1, D300_EVT=1, D300_DONE=1`）10 s×8 组严格串行；P1 §1 仍 `[OPEN]`。
- **探针**：`qemu-fr/tools/probe_r267_root_state_offsets_and_ancestor_method_baseline.py`（**21 PASS / 0 FAIL**）
- **机器产物**：[`artifacts/r267_root_state_offsets_and_ancestor_method_baseline/r267_root_state_offsets_and_ancestor_method_baseline.json`](artifacts/r267_root_state_offsets_and_ancestor_method_baseline/r267_root_state_offsets_and_ancestor_method_baseline.json)

## 结论摘要

1. **根状态块是四个地址，不是单一槽**：`0x21E81E` 先把基址 `0x9F595AAC` 装入 `r5`，后续写操作依赖 FR60 的 `r13` 位移前缀。`0x21E830 ldi8 #16,r13` + `0x21E832 st` 写入 `[0x9F595AAC+0x10] = [0x9F595ABC] = R192(P266)`；`0x21E836 ldi8 #20,r13` + `0x21E838 sth` 写 `[0x9F595AC0]=0`（u16）；`0x21E842 ldi8 #22,r13` + `0x21E854 stb` 写 `[0x9F595AC2]` 的种类字节。R266 并发报告写的根指针 `[0x9F595ABC]` 正确；草稿曾把 `st` 视作偏移 0 而误以为写 `[0x9F595AAC]`，本轮以偏移语义修正。安装站点唯一调用点是 `0x178832 ldi32 0x21E81E` + `0x178838 call:d`。
2. **enter helper `0x217436` 与安装站点共用基址块**：入口 `0x217436..` 前四条 `ldi32` 为 `C266`、`0x9F595AAC`(r2)、`0x9F5BD740`、`0x9F5A3118`；随后 `0x217460 ldi8 #4,r13` + `0x217462 ldub` 从该基址块 `+4`（`0x9F595AB0`）读字节用于后续表选择。即根状态块不是单字段，`0x21E81E` 只初始化其中 `+0x10/+0x14/+0x16` 三个字段。
3. **`0x246618` 是三行门，不是单一 row0 门**：按 `S=sext16(u16[C+0x0E])+sext16(u16[C+0x0C])`、`rowptr=u32[C+0x1C]+(S<<4)`，依次比较 `0x9F5BD860`（`+0`，row0，`0x246650`）、`0x9F5BD870`（`+0x10`，row1，`0x24670a`）、`0x9F5BD880`（`+0x20`，row2，`0x24674e`）。row2 相等时 `0x246752 ldi32 0x23C772` + `call` 写 `C=P260`；row1 分支写固定 `0x9F5BCDF0`/`0x9F5BDAD0`；row0 分支含 `0x23C772`+`0x19B822` 及后续多分支。此与 R266 报告 Path B `GP260 row2` 放行结论一致，并修正草稿“仅 row0 通过”的截断读法。
4. **选择链/方法表/引用与自然基线**：`P266` 两条唯一 `word3` 链、6 个动作表项、`192/214/257/260/261/266/267` 方法表项、`C266` 3 引用（唯一代码 `0x217436`）、`C260` 2 数据引用、`R192` 29 引用（7 代码）全部复验通过。真实 QEMU boot 导出 `[0x9F5A3118]=0`、`[0x9F595AAC]=0x04000000`、`[0x9F595ABC]=0`（不是 R192），`R192` 64B 等于 ROM blob；8 组 10 s 自然运行对 root/214/257/260/266 init+step、`0x217426`/`0x246618`/`0x247DC6`/`0x217436`、`0x178838`/`0x21E832` 全部 0 命中（每组 boot 正对照 `0x40384` 恰 1 行）；8 组 `stw [0x9F5A3118]` 各恰 1 行 `PC=0x40384 old=new=0` 且步骤数一致。

## 根状态块布局（S6 + D1）

| 地址 | 相对基址 | 含义 | 写站点 / 观测 |
| --- | --- | --- | --- |
| `0x9F595AAC` | `+0x00` | 根状态块基址（首字 boot 为 `0x04000000`） | `0x21E81E` 装入 `r5`；`0x21743c` 装入 helper `r2` |
| `0x9F595ABC` | `+0x10` | 根 context 指针槽 `[0x9F595ABC]` | `r13=16` + `0x21E832 st` 写 `R192`；boot 实测 0 |
| `0x9F595AC0` | `+0x14` | 零值 u16 槽 | `r13=20` + `0x21E838 sth` 写 0 |
| `0x9F595AC2` | `+0x16` | 种类字节槽（按 `cmp #0, r4` 分支） | `r13=22` + `0x21E854 stb`（R266 O2 实测 `r4=0→6`、非 0→7） |
| `0x9F595AB0` | `+0x04` | enter helper 读取的字节 | `0x217460 r13=4` + `0x217462 ldub` |

安装站点指令序列（解码锚点）：`0x21E81E ldi32 0x9F595AAC,r5` → `0x21E824 ldi32 R192,r6` → `0x21E82A ldi32 0x9F5BCFC0,r7` → `0x21E830 ldi8 #16,r13` → `0x21E832 st r6,[r5+r13]` → `0x21E836 ldi8 #20,r13` → `0x21E838 sth r0,[r5+r13]` → `0x21E842 ldi8 #22,r13` → `0x21E854 stb r7,[r5+r13]`。唯一调用点 `0x178832/0x178838` 在自然 10 s 内 0 命中。

## `0x246618` 三行比较（P3 + S4）

| 行 | `rowptr` | 比较 PC | 命中后分支 |
| --- | --- | --- | --- |
| row0 | `0x9F5BD860`（base） | `0x246650` | 进入 `0x246654` `0x23C772` + `0x19B822` 多分支路径（R266 Oracle：落 `0x9F5BDC70`） |
| row1 | `0x9F5BD870`（base+0x10） | `0x24670a` | 写固定 `0x9F5BDC70`/`0x9F5BDAD0` 候选之一（经 `0x19B822` 判定） |
| row2 | `0x9F5BD880`（base+0x20） | `0x24674e` | `0x246752 ldi32 0x23C772` + `call` 写 `C=P260` |

纯函数验证 `cursor_lo=0/1/2` 分别命中三个比较目标、错行不命中、`lo=1,hi=0xFFFF` 符号抵消回 row0；静态解码确认三条 `cmp` 与 `0x246654`/`0x246752` 两处 `0x23C772` 立即数。

## 动态自然基线与验证

- D1 boot HMP `pmemsave`：`[0x9F5A3118]=0`；`[0x9F595AAC]=0x04000000`；`[0x9F595ABC]=0`；`rootstate[0x10:0x18] == rootptr[0:8]`；`R192` 64B 与 ROM 逐字节一致；`reglog` 仅 `0x40384`。
- D2–D9（8 组 10 s，每组 boot 正对照）：root/214/257/260/266 方法 init/step、`0x217426`/`0x246618`、`0x247DC6`/`0x217436`、`0x178838`/`0x21E832` 全部 0 命中，仅 boot `0x40384` 恰 1 行。
- D10：8 组 `stw [0x9F5A3118]` 各恰 1 行，`PC=0x40384,size=4,old=0,new=0`，各组 `steps` 一致。
- 本探针 **21 PASS / 0 FAIL**；`--spi-selftest` **30/30 PASS**；`--spi-duplex` PASS；`probe_acpu_uarts.py` PASS；`probe_r263` 12/12、`probe_r264` 14/14、`probe_r265` 17/17；`audit_assertions.py` 434 文件 0 FAIL / 76 既有 WARN；`audit_boundaries.py` 计数不变；`audit_docs.py` 0 断链；未改 C/H 无须重编；未跑全量 `gate_all.sh`。

## 边界与后续

- 本报告只复核/补充已有根菜单链静态和自然基线证据，不把自然 0 命中表述为已打通；P1 §1 仍 `[OPEN]`。
- 后续仍按 R266 候选推进：① `0x9F58D442` bit5(`0x20`) 生产者与 `0x96 sys_pol_flg` 实参/返回；② `0x17AE04` CF 文件门与 `0x9F59F90A` 文件名来源；③ `0x178838` 所在函数上游未自然调用条件与 `0x138C72` 事件环入队断点。
