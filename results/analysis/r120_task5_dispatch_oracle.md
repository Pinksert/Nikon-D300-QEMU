# Round 120 — Task5 派发链 `btsth #0x8,[r14-6]` 内存字节门实证 + `FrInstructionSet` 第三方语义 oracle（P1 §1）

> 日期：2026-12-29 ｜ 主线：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」→ G1 上游 `0x0988E0→0x0A156C` 模式刷新链入口
> 外部一手来源（本轮实际使用并在 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 标注）：`simeonpilgrim/nikon-firmware-tools` 的 `Java/Emulator/src/main/com/nikonhacker/disassembly/fr/FrInstructionSet.java`（文件 commit `d15a4430769c7c5736d8a55faca51584c78d36c8`，2020-10-24，154871 字节）
> 改动性质：**无 C/H 改动、不新增环境变量、默认路径逐字节零改动、不伪造上游事件**（纯取证轮）
> 验证：`probe_r120_task5_dispatch_oracle.py` → **12 PASS / 0 FAIL**（静态 8 + 动态 4）

## 1. 选点与承接

Round 119 收尾时把 P1 §1 的 G1 上游缺口写成两条：①「`0x0A156C` 只被求值一次且早于 `[0x3F8D0]` bit5 置起」；②「Task5 `0x08C486` 内掩码 `0x80` 消息位的自然来源」。Round 119 当时的结论还写着「`0x0988E0` 与 `0x08C486` 各命中 1 次（bit5 置起后无二次进入）」，并把 `0x08C4B0` 门判读为「门假」。

本轮从 `0x08C486` 的指令序列重新读起，发现 Round 117–119 对 `btstl/btsth` 的操作数口径有一处系统性误读：**`btstl/btsth #u4, rX` 测的是内存地址 `rX` 处的字节，不是寄存器值 `rX`**。这一条同时被外部独立实现（`FrInstructionSet.java`：`context.memory.loadUnsigned8(context.cpuState.getReg(statement.ri_rs_fs))`）与 QEMU `qemu-fr/target/fr/insns-impl.c`（`fr_bit_test`：`tcg_gen_mov_i32(addr, cpu_r[ri]); fr_do_ld_to(t, 1, addr); andi t, mask`）确认；`emu/fr_emu.py:567-568` 同样是 `a = r[g("ri")]; old = m.rd(a, 1, pc)`。

## 2. 外部一手来源：`FrInstructionSet.java` 位操作语义 oracle

文件：`Java/Emulator/src/main/com/nikonhacker/disassembly/fr/FrInstructionSet.java`（raw：`https://raw.githubusercontent.com/simeonpilgrim/nikon-firmware-tools/main/Java/Emulator/src/main/com/nikonhacker/disassembly/fr/FrInstructionSet.java`）
固化向量：`results/analysis/artifacts/r120_task5_dispatch_oracle/fr_instruction_set_oracle.json`（8 条指令的 opcode / 行号 / 掩码公式 / Java 原句）。

| 指令 | opcode | Java 行号 | 掩码口径 | 语义 |
|---|---|---|---|---|
| `BANDL #u4,@Ri` | 0x8000 | 778–788 | `u4 \| 0xF0` | `[Ri] &= (0xF0 + u4)`，不动 NZVC |
| `BANDH #u4,@Ri` | 0x8100 | 789–799 | `(u4<<4) \| 0x0F` | `[Ri] &= ((u4<<4) + 0x0F)`，不动 NZVC |
| `BTSTL #u4,@Ri` | 0x8800 | 852–862 | `u4` | `t=[Ri]&u4; N=0; Z=(t==0)` |
| `BTSTH #u4,@Ri` | 0x8900 | 864–874 | `u4<<4` | `t=[Ri]&(u4<<4); N=(t&0x80)>>7; Z=(t==0)` |
| `BORL #u4,@Ri` | 0x9000 | 906–916 | `u4` | `[Ri] \|= u4`，不动 NZVC |
| `BORH #u4,@Ri` | 0x9100 | 917–927 | `u4<<4` | `[Ri] \|= (u4<<4)`，不动 NZVC |
| `BEORL #u4,@Ri` | 0x9800 | 1177–1187 | `u4` | `[Ri] ^= u4`，不动 NZVC |
| `BEORH #u4,@Ri` | 0x9900 | 1188–1198 | `u4<<4` | `[Ri] ^= (u4<<4)`，不动 NZVC |

三方（Java oracle / `emu/fr_emu.py:556-578` / `qemu-fr/target/fr/insns-impl.c` 的 `trans_bandl..trans_btsth`）逐项比对结果：

- 掩码网格 8 指令 × 16 个 `u4` = **128/128 一致**（`bandl` 补 0xF0、`bandh` 补 0x0F、其余 `h` 结尾左移 4 位）；
- `btstl/btsth` 的 N/Z：2 × 16 × 256 = **8192 组一致**；
- `band/bor/beor` 写回值：6 × 16 × 256 = **24576 组一致**；
- 反事实（非恒真）：`btsth #0x2` 掩码 `0x20` 时 `[byte]=0x20 → Z=0`、`[byte]=0x00 → Z=1`；`btsth #0x8` 掩码 `0x80` 时 `[byte]=0x80 → N=1`、`0x7F → N=0`；`bandl #0xD` on `0xFF → 0xFD`、`bandh #0xD` on `0xFF → 0xDF`、`bandl #0x0` on `0xFF → 0xF0`；
- 三份源码里对应实现行均在（`fr_emu.py` 的 `bandh/bandl` 特判、`insns-impl.c` 的 8 个 `trans_*` 与 `fr_do_ld_to(t, 1, addr)` 字节读），oracle JSON 的 8 个 opcode 与固件解码基址（`TABLE.decode`）一致。

> 意义：Round 118 的「4 位立即数是掩码」口径此前只有本仓库 `fr_emu.py` 与 GNU CGEN 两条（且互为来源）；本轮首次用**独立第三方实现**把它固化成可复现 oracle，同时补上 Round 117–119 漏掉的「操作数是 `@Ri` 指向的**内存字节**」这半句。

## 3. 静态：Task5 入口 `0x08C486` 的派发链是「`[r14-6]` 字节位」派发

`0x08C486` 前缀（26 字节，`8fe017810f038b489b3aff5f5fd8c3f082088be0a5b08980f36f`）：

```
0x08C486 stm1 {r13,r14,r15} / st dr1 / enter #12
0x08C48C mov  r4, r8            ; r8 = 入口实参
0x08C48E ldi:20 #0x3FF5F, r10
0x08C492 sth  #-6, r8
0x08C494 ldi:8  #0x3F, r0
0x08C496 and    r0, r8          ; r8 = 实参 & 0x3F（6 位命令码/索引）
0x08C498 mov    r14, r0         ; r0 = r14
0x08C49A add2   #-5, r0         ; r0 = r14 - 5
0x08C49C btsth  #0x8, r0        ; 测 [r14-5] bit7 → bne:d 跳 0x08C57C
```

主派发段（每个门形如 `mov r14,r0; add2 #-6,r0; btst* #u4,r0; beq; ldi r12,#target; call r12`）：

| 门 PC | 指令 | 掩码 | 真时调用目标 | 语义 |
|---|---|---|---|---|
| `0x08C4A6` | `btstl #0x1` | 0x01 | `call *360`（相对） | `[r14-6].bit0` |
| `0x08C4B0` | `btsth #0x8` | 0x80 | `0x0988E0` | `[r14-6].bit7` → 模式刷新链 `0x0988E0→0x098924→0x0A156C` |
| `0x08C4BE` | `btsth #0x4` | 0x40 | `0x0A4848` | `[r14-6].bit6` |
| `0x08C4CC` | `btsth #0x2` | 0x20 | `0x091576` | `[r14-6].bit5` |
| `0x08C4E0` | `btsth #0x1` | 0x10 | `0x08ED70` | `[r14-6].bit4` |
| `0x08C4EE` | `btstl #0x8` | 0x08 | `0x091F32` | `[r14-6].bit3` |
| `0x08C4FC` | `btstl #0x4` | 0x04 | `0x0AC930` | `[r14-6].bit2` |
| `0x08C53E` | `btstl #0x2` | 0x02 | `0x09DAAA` | `[r14-6].bit1` |

第二处 `0x0988E0` 调用点 `0x08C5C2..0x08C5CE = 8be0 a5a0 8980 e203 9b9c88e0 971c`（`mov r14,r0; add2 #-6,r0; btsth #0x8,r0; beq; ldi #0x988E0,r12; call r12`），与 `0x08C4B0` 同掩码同目标，仍是**同一条 `[r14-6]` 字节的 bit7**。

## 4. 纯默认动态观测（35 s，零诊断旋钮：`watch_a=None`、`b_tx_irq_spi_gate=False`）

| 观测 | 结果 |
|---|---|
| `fr-cpu.reglog-on-pc=0x08C486` | 命中 1 次，入口 `r4=0x00008082`、`r14=0x00000000` |
| `fr-cpu.reglog-on-pc=0x0988E0` | 命中 ≥1 次，`r12=0x000988E0`（全镜像仅 `0x08C4B4`/`0x08C5CA` 两处 `ldi r12` 来源）、`r14=0x0004663C`、`r0=0x00046636 = r14-6` |
| `fr-cpu.dumpmem-on-pc=0x08C5C6`（转储 `0x46630` +16） | `+000 00 00 00 02 00 00 80 82 00 00 00 00 00 00 00 00` → **`[0x46636]=0x80`** |
| `fr-cpu.reglog-on-pc=0x0A156C` | 命中 ≥1 次，`r12=0x000A156C` → `0x0988E0→0x098924→0x0A156C` 刷新链在纯默认下自然进入 |

即：`0x08C5C6` 处 `r14=0x0004663C` → `r0=0x46636` 是**地址**，被 `btsth #0x8` 读出的字节是 `0x80` → `0x80 & 0x80 = 0x80 ≠ 0` → Z=0 → `beq` **不跳** → 落入 `0x08C5CA ldi r12,#0x0988E0; call r12`。这与观察到 `0x0988E0` 命中相互印证。

口径反事实（纯函数）：对同一样本 `r0=0x46636`、`[0x46636]=0x80`，
- Round 117–119 的「值口径」`bool(r0 & 0x80)` = **False**（会误判门假）；
- 正确的「内存口径」`bool([r0] & 0x80)` = **True**。
两种口径可判别、非恒同；`gate_mem(0x46636, mem=0x7F)` 又回到 False，说明断言不是恒真。

## 5. 结论（对 Round 117–119 的两处更正）

1. **口径更正**：`btstl/btsth #u4, rX` 是**内存字节**测试（`[rX] & mask`）。Round 117–119 把 `0x08C4B0`/`0x08C5C6` 的「门」读成对 `r0 = r14-6` 这个**值**做位测试，得出「`r14-6=0x46636`，`& 0x80 == 0`，门假」——这是误读。按内存口径，纯默认 35 s 下 `[0x46636]=0x80`（bit7=1），门为真。
2. **链路更正**：Round 119「`0x0988E0`/`0x08C486` 各命中 1 次（bit5 置起后无二次进入）」的证据本身成立（各 1 次），但因果不是「门假所以没进」，而是 **Task5 的 bit7 消息门在纯默认下为真、`0x0988E0→0x098924→0x0A156C` 自然进入过一次**。缺口因此收敛为：**`0x0A156C` 的这一次求值发生在 `0x0A179E btsth #0x2,[0x3F8D0]` 门（bit5=0x20）为假时**（Round 119 同运行内实测门早于 `[0x3F8D0]` 首次非零写），而此后 `[0x46636]` bit7 不再为 1（或 Task5 不再走该分支）→ 无第二次 `0x0988E0` 调用。
3. **观测窗口**：`0x08C486`/`0x0988E0`/`0x0A156C` 等点在 25 s 窗口处于边界（同一探针 25 s 时有的轮次 0 命中、有的 1 命中），**35 s 纯默认窗口下 4/4 稳定命中**；后续涉及 Task5 后段的观测统一用 35 s。

## 6. 仍开放

- 让 `0x0A156C` 在 `[0x3F8D0].bit5=1` **之后**再次自然求值：定位 `[0x46636]`（及其邻域 `[0x46637]=0x82`）的写者/清位者，或定位 Task5 循环再次置位 bit7 的条件；`[0x41AAF]` 高 2 位=3 的合法填充源仍开放。
- B→A `cmd 0x05/0x07` 逐帧语义对齐；G1 门后 `0x081624`/MOSI `cmd 0x03/0x2C` 仍 0（Round 120 未改）。
- P2 §4 剩余边界（Φ 真机、串口自主逐位波形停止位、FCR/FSR/BSM/ICR 剩余边界、Flash 型号、按键/显示 DMA 延迟）、§2 按键到菜单导航、§3 辅助 DMA 运行期自然驱动。

## 7. 复现与产物

- 探针：`qemu-fr/tools/probe_r120_task5_dispatch_oracle.py`（静态 8 + 动态 4，动态为 4 次 35 s 纯默认双机，约 160 s）
- 固化 oracle：`results/analysis/artifacts/r120_task5_dispatch_oracle/fr_instruction_set_oracle.json`
- 探针产物：`results/analysis/artifacts/r120_task5_dispatch_oracle/r120_task5_dispatch_oracle.json`
- 命令（WSL，仓库根）：`cd qemu-fr/tools && TMPDIR=/tmp python3 probe_r120_task5_dispatch_oracle.py` → `RESULT: 12 PASS / 0 FAIL`