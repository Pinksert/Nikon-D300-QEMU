# R65：闭环 `[0x3F8C6]` bit3 → MOSI `cmd 0x03` 全链，精确定位 A Task1 启动链首个阻塞点 `0x081622 wai_flg(4,0x2000)`

- 日期：2026-12-27
- 基线：HEAD `50a0141`（Round 64 全量 gate 71/71 补记）
- 探针：`qemu-fr/tools/probe_r65_task1_flag4_bit3.py`（**20 PASS / 0 FAIL**；静态 8、动态 12）
- 产物：`results/analysis/artifacts/r65_task1_flag4_bit3/r65_task1_flag4_bit3.json`
- 固件：`data/A3000111.bin`（基址 `0x80000`，大端）；反汇编 `emu/fr_dis.py`（`disasm_addr`）
- 动态：WSL Debian 真实双机 QEMU（`~/qemu/build-fr/qemu-system-fr`，`SpiDuplexBridge` / `reglog-on-pc` 无侵入采样 + `setflg-on-pc` 真实 syscall 诊断），未改 C/H、默认路径零改动；按用户约定未跑全量 `gate_all.sh`

## 1. 结论先行

1. **静态唯一闭环 bit3 → MOSI `cmd 0x03` 全链**（41 条关键指令字逐条核验）：
   - `0x09DF96 borl #0x8, r0`（`r0=0x3F8C6`）置位位图 `0x3F8C6` bit3；
   - `0x0ACDE6..0x0ACE44` 位图扫描：10 字节 × 8 位（`r7=0..9`、`r5=0..7`，`r4=r7*8+r5` 为位序号），`0x0ACE00 btstl #0x1,[FP-1]` 命中位时 `0x0ACE06 mul` 使 `r4 *= 12` → `0x0ACE08 r6=0xE6908` 命令表 → `0x0ACE1C stb r3,r4` 即 `[0x41A5C] <- r4`；bit3 ⇒ `r4=3` ⇒ `[0x41A5C]=3`；
   - `0x0ACE3E ldub r3,r0` 读 `[0x41A5C]` → `0x0ACE44 stb r12,r0` 即 `[0x4184E] <- r0`（UART3 TX DMA 首字节源，承接 R61）⇒ `[0x4184E]=3` ⇒ MOSI 首字节 `0x03`；
   - 命令表 `0x0E6908 + 12*3 = 0x0E692C = 14 00 1e 00 00 03 f9 04 00 04 1b 59`（cmd 0x03 元数据，与 idx=2 `06 00 0a 00` 对应 cmd 0x02 并列）。
2. **bit3 置位函数的唯一静态调用边**：全 A 镜像 `ldi:20 #0x9DC94` 仅 1 处 `0x0816E2`，紧随 `0x0816E6 call:d r12`（延迟槽 `0x0816E8 ldi:8 #1,r4` ⇒ `r4=1`）。进入 `0x09DC94`（`btstl #0x8,[0x3F8C6]`：bit3 为 1 则 `jmp 0x09DF9E(ret)` 早退；bit3 为 0 则 `beq *6` 落入 `0x09DCA2` 同步函数），到 `0x09DEAE cmp #0x0,r4` / `0x09DEB0 bne cc=3,*224` 因 `r4=1≠0` **旁路 19 字段比较链**，直达 `0x09DF92` → `0x09DF96 borl #8`（bit3 置位）→ `0x09DF9E ret`。故 R63/R64 所述「`0x09DD..0x09DF` bit3 置位函数族从未被调用」的入口锁在 `0x0816E2`，且由 `r4=1` 保证只要进入即置位 bit3。
3. **真实双机动态精确定位首个阻塞点 `0x081622`**：natural 下 Task1 启动链 `0x081604`（`r0=r1=0x4000`、`r6=0xE000`、`r8=0x3F0EA`，前级 `wai_flg(9,0xE000)` 返回 `0x4000`）、`0x08160C`（`r12=0x9DB48`，bit2 置位 helper 调用，R63 已观测）、`0x081610`、`0x081614`（`r0=0x3F255`，bit2 helper 尾写）各命中 1 次，`0x081622` 命中 1 次且 `r5=4, r6=0x2000, r7=2, r12=0xFFFFFFD2` ⇒ `svc 0xD2 = wai_flg(flgid=4, waiptn=0x2000, mode=2)`；**紧随其后的 `0x081624 st r4,r13` 命中 0 次** —— Task1 永久阻塞在此，与 R6 `Task1 TCB 0x459FC` 等待 `0x2000` 的历史观测一致。下游 `0x0816E2`/`0x09DC94`/`0x09DEAE`/`0x09DF96` 全 0 命中，`0x0ACE44` 无 `r0=3`，MOSI 恒 `cmd 0x02`。
4. **上游事件源静态普查**：A 镜像 `set_flg(4,0x2000)`（`ldi:8 #0x4,r4` + `ldi:20 #0x2000,r5` + `ldi:8 #0xD0,r12` + `int #0x40`）恰 **7 处**，全部位于 `0x0A6A..0x0A91`（Task6/Task7 事件处理模块）：`0x0A6AF2`、`0x0A6BB4`、`0x0A6CA0`、`0x0A6CD2`、`0x0A73F6`、`0x0A8EAE`、`0x0A9166`。动态抽样 `0x0A6AF8`/`0x0A73FC` 命中 0 次；R7 已证 Task6 本身等待 `wai_flg(4,0x780)` 全 0 命中，形成完整因果链：**A 侧 flag4 外设事件源缺口 → Task1 阻塞 `0x081622` → bit3 不置位 → `[0x41A5C]`/`[0x4184E]` 不为 3 → 无自然 `cmd 0x03`**。
5. **诊断反事实（真实 syscall，非自然证明）**：QEMU 自带 `setflg-on-pc=0x081622 / setflg-id=4 / setflg-bits=0x2000` 经 `fr_eit(env,0x40,...)` 投递真实 `sys_set_flg(4,0x2000)`（不覆写 SDRAM），日志确认 `FR: 投事件 set_flg(4, 0x00002000)`，`0x081624`/`0x081626`/`0x08162E`/`0x081636` 解除阻塞并推进；但 `0x0816E2`/`0x09DF96` 仍 0 命中、A 未发 Clock 0（`spi_xfers=[]`、`b_count=8`），说明单一 flag4 bit0x2000 只是整条启动链的第一道门，不足以驱动到 `cmd 0x03`；如实记为边界，不伪造上游触发。

## 2. 关键地址表

| 项 | 值 | 说明 |
|---|---|---|
| bit3 置位 | `0x09DF96 borl #0x8,r0` | `r0=0x3F8C6`；入口 `0x09DC94`，唯一调用边 `0x0816E2`+`0x0816E6 call:d` |
| 位图扫描 → 命令号 | `0x0ACDE6..0x0ACE1C` | `r4=3` ⇒ `[0x41A5C]=3` |
| 命令号 → TX 首字节 | `0x0ACE3E`/`0x0ACE44` | `[0x41A5C]`→`[0x4184E]`（承接 R61） |
| 命令表 idx=3 | `0x0E692C` | `14 00 1e 00 ...` |
| Task1 首个阻塞门 | `0x081622 int #0x40` | `svc 0xD2 = wai_flg(4, 0x2000, mode=2)` |
| 阻塞后首条指令 | `0x081624 st r4,r13` | natural 0 命中，反事实 ≥1 命中 |
| `set_flg(4,0x2000)` 站点 | 7 处 `0x0A6A..0x0A91` | Task6/Task7 事件模块，natural 0 命中 |
| 任务 TCB 等待字 | `0x459FC` 等待 `0x2000` | R6 历史观测，与本轮 `0x081622` 一致 |

## 3. 复现

```bash
# WSL Debian 真实 QEMU 全量（natural + 反事实诊断）
cd ~/d300repo && PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/probe_r65_task1_flag4_bit3.py
```

## 4. 验证与边界

- 探针 20 PASS / 0 FAIL；`py_compile` OK；`audit_assertions.py qemu-fr/tools` 234 探针 0 FAIL / 75 既有 WARN（无新增）；`audit_boundaries.py` `device_vars=182` / `undocumented_device=31` 不变；`--spi-selftest` 20/20；`--spi-duplex` 默认回归 PASS；文档相对链接 0 broken。按用户约定未跑全量 `gate_all.sh`。
- 未改 C/H、默认路径零改动；反事实 `setflg-on-pc` 仅作诊断，不代表真实 D300 硬件时序或自然启动路径。
- 遗留：A 侧 flag4 外设事件源（含 `0x2000` 与 Task6 等待的 `0x780`）自然建模，以及其后 Task1 启动链剩余门控 → 位图 bit3 自然置位 → `cmd 0x03`；A Task8 / B tid8 自然外设事件源缺口（R22/R23/R25/R45）与帧重映射落实 B 侧协议栈/双桥边界继续挂账。
