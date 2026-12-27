# R66：闭环 A Task1 启动链剩余门控序列，精确定位第二道阻塞点 `0x081654 wai_flg(9,0x1000)` 及其上游写者

- 日期：2026-12-27
- 基线：HEAD `2c0ed1c`（Round 65）
- 探针：`qemu-fr/tools/probe_r66_task1_flag9_gates.py`（**21 PASS / 0 FAIL**；静态 12、动态 9）
- 产物：`results/analysis/artifacts/r66_task1_flag9_gates/r66_task1_flag9_gates.json`
- 固件：`data/A3000111.bin`（基址 `0x80000`，大端）；反汇编 `emu/fr_dis.py`（`disasm_addr`）
- 动态：WSL Debian 真实双机 QEMU（`~/qemu/build-fr/qemu-system-fr`，`SpiDuplexBridge` / `reglog-on-pc` 无侵入采样 + `setflg-on-pc` 真实 syscall 分级诊断），未改 C/H、默认路径零改动；按用户约定未跑全量 `gate_all.sh`

## 1. 结论先行

1. **静态闭环 Task1 启动链全部剩余等待门（90 条关键指令字逐条核验）**：系统调用约定 `r5=flgid`、`r6=waiptn/bits`、`r7=mode`、`r12=svc号`、`r4=返回值`；三道 `wai_flg(mode=2)` 门串联：
   - **G1** `0x081622 int #0x40` = `wai_flg(4, 0x2000, 2)`，返回点 `0x081624 st r4,r13`（R65 已定位）；
   - **G2** `0x081654 int #0x40` = `wai_flg(9, 0x1000, 2)`，返回点 `0x081656 st r4,r13`；
   - **G3** `0x081680 int #0x40` = `wai_flg(9, 0x0100, 2)`，返回点 `0x081682 st r4,r13`。
   门间含 `0x081626/0x08162A` bit2/bit8 分支、3 次 helper call（`0x9FB98`/`0x9DB9A`/`0xA0E8E`）、`0x081660 bandl #0xD,r10`、`0x8C818` 两次调用；门后 `0x081684 clr_flg(9, ~0x100)` → `0x081692 set_flg(1, 0x200)` → `0x08169E call 0x82E2A` → `0x0816A4 mov r8,r0` → `0x0816DA btstl #0x2,r8` / `0x0816DE btstl #0x8,r8`（命中即跳过）→ `0x0816E2 call:d 0x09DC94`（R65 闭环的 bit3 置位入口）。
2. **上游写者全镜像普查**：`set_flg(4,0x2000)` 恰 7 处（R65 口径的 `int #0x40` 站点 `0x0A6AFC` 等，全在 Task6/Task7 事件模块）；G2 上游 `set_flg(9,0x1000)` 恰 **2 处** `0x0825F8`/`0x082618`（由 `0x0825DC`/`0x0825FC` 两个短函数置 `[0x3F0EA]` bit0/bit1 后 `btsth #0x2`/`#0x1` 判 bit5/bit4 触发）；G3 上游 `set_flg(9,0x0100)` 恰 10 处，全在 `0x0826C8..0x08701A` 的帧/回调处理簇。全镜像 `wai_flg(9,...)` 恰 24 处，G2/G3 均 mode=2。
3. **真实双机动态定位**：natural 下 G1 `0x081622` 命中 1、`0x081624` 0（R65 复核），G2/G3/bit3 入口 `0x081654`/`0x081680`/`0x0816E2` 与 G2 上游 `0x0825F8`/`0x082618` 全 0 命中，双机 c01 与 cmd02 窗口正常（`win=2`）。
4. **坐实 R65「单一事件不足」的确切原因**：分级诊断仅用 `setflg-on-pc=0x081622 / setflg-id=4 / setflg-bits=0x2000`（真实 `sys_set_flg`、不覆写 SDRAM）投递 G1 事件后，`0x081624`/`0x081626`/`0x081636` 解除 G1 并推进，但**精确停在 G2**——`0x081654` 命中 1 次且 `r5=9, r6=0x1000, r7=2, r12=0xFFFFFFD2`（`wai_flg(9,0x1000,mode=2)`），`0x081656` 0 命中，G3/bit3 入口仍 0、A 未发 Clock 0（`spi_xfers=0`）。故 R65 反事实未达 `cmd 0x03` 并非"事件无效"，而是 G1 之后还有 G2 `wai_flg(9,0x1000)` 这道门；其上游 `set_flg(9,0x1000)` natural 无写入，与 A Task8 / 外设事件源缺口同源。
5. **方法学边界（如实记录，不作自然证明）**：`evtat-on-pc=0x080588`（vec 0x2B timer ISR）有序投递 3 道门事件（`1000:4:2000,2000:9:1000,3000:9:100`）时，日志确认 3 条 `FR-EVTAT` 排程投出，但 `fr_eit` 在中断上下文嵌套破坏 Task1 派发（`0x081622`/`0x081624` 0 命中），故不伪造上游触发。

## 2. 关键地址表

| 项 | 值 | 说明 |
|---|---|---|
| G1 | `0x081622 int #0x40` | `wai_flg(4,0x2000,2)`，返回点 `0x081624`，上游 7 处 `0x0A6A..0x0A91` |
| G2 | `0x081654 int #0x40` | `wai_flg(9,0x1000,2)`，返回点 `0x081656`，上游恰 `0x0825F8`/`0x082618` |
| G3 | `0x081680 int #0x40` | `wai_flg(9,0x0100,2)`，返回点 `0x081682`，上游 10 处 `0x0826C8..0x08701A` |
| G2 上游置位函数 | `0x0825DC` / `0x0825FC` | `[0x3F0EA]|=0x01`/`0x02` 后 `btsth #0x2`/`#0x1` → `set_flg(9,0x1000)` |
| 门后分支 | `0x0816DA`/`0x0816DE` | `btstl #0x2`/`#0x8,r8` 命中跳过 `0x0816E2`（r8 来自 `0x08169E call 0x82E2A`） |
| bit3 置位入口 | `0x0816E2 call:d 0x09DC94` | R65 静态闭环的 `[0x3F8C6]` bit3 → `cmd 0x03` 链 |

## 3. 复现

```bash
cd ~/d300repo && PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/probe_r66_task1_flag9_gates.py
```

## 4. 验证与边界

- 探针 21 PASS / 0 FAIL；`py_compile` OK；`audit_assertions.py qemu-fr/tools` 235 探针 0 FAIL / 75 既有 WARN（无新增）；`audit_boundaries.py` `device_vars=182` / `undocumented_device=31` 不变；`--spi-selftest` 20/20；`--spi-duplex` 默认回归 PASS；文档相对链接 0 broken。按用户约定未跑全量 `gate_all.sh`。
- 未改 C/H、默认路径零改动；分级反事实 `setflg-on-pc` 与边界 `evtat-on-pc` 仅作诊断，不代表真实 D300 硬件时序或自然启动路径。
- 遗留：A 侧 flag4 `0x2000` 与 flag9 `0x1000`/`0x100` 外设事件源自然建模（含 `0x3F0EA` bit4/bit5 上游触发与 `0x82E2A` 条件分支），以及 G3 之后到 bit3 自然置位 → `cmd 0x03`；A Task8 / B tid8 自然外设事件源缺口（R22/R23/R25/R45）；帧重映射落实 B 侧协议栈/双桥边界。
