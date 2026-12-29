# Round 140（P1 §1）Task1 重启链 `[0x3F0EA]` bit7 / `[0x3F40C]` bit1 复核与上游 `0x8157C` 截断定位

- **类型**：纯取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造外设事件）；只读沿用既有 `fr-cpu.stw-*` 与 `fr-cpu.reglog-on-pc`。
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）——对应用户新附件 `b_cmd09_and_rombase_analysis.md` §9.4「`[0x3F0EA]` bit7 与 A 侧 task 1 完整重启链」，并更正 Round 139 的 `[0x3F0EA]` bit7 静态结论。
- **探针**：`qemu-fr/tools/probe_r140_task1_restart_ea_bit7.py`（静态/纯函数 6 + 动态 6，共 **12 PASS / 0 FAIL**）。
- **工件**：`results/analysis/artifacts/r140_task1_restart_ea_bit7/r140_task1_restart_ea_bit7.json`。

> **Round 141 勘误（保留原文以便追溯）**：本轮 D1 仅挂 `0x8157C` 即推断「停在 0x8157C」过早；Round 141 零旋钮 10 s 只读 `reglog 0x8157E`（`0x8157C` 下一 PC）命中 1 次，说明 `0x8157C wai_flg(9,0x400,2)` 已返回。Task1 状态 0 宿主真正的永久阻塞点是更后面的 `0x81622 wai_flg(4,0x2000,2)`（`0x81622` 1 次、`0x81624` 0 次），并且 Task6 在 `0xA7FC6 wai_flg(4,0x780,2)` 先行阻塞形成 flag4 双端死锁，详见 [`r141_task1_task6_flag4_deadlock.md`](r141_task1_task6_flag4_deadlock.md)。本文下方「0x8157C 截断/阻塞」表述均按此更正；`0x81362` 0 命中、`0x81400` 未返回、`0x80832/0x8083A/0x3F40C` 等其余观测仍有效。

## 1. 结论

附件 §9.4 给出 `0x82374/0x823A8` 置 `[0x3F0EA]|=0x80` 并 `sys_sta_tsk(1,1)` 的链，并称链上游 `0x8133A→0x8136C/0x813B4` 未到达。本轮独立反汇编与真实 A/B 双机 38 s 只读观测确认/纠正如下：

1. **位测试标签再次误读（复刻 `emu/fr_emu.py` 掩码语义）**：
   - `0x82346 btstl #8,r0` 是掩码 `0x08`，测试 `r0=0x3F7B5` 的 **bit3**，不是 bit7；
   - `0x8234A btstl #4,r8` 是掩码 `0x04`，测试 `r8=0x3F0EA` 的 **bit2**，不是 bit6；
   - 任一非零均 `bne 0x82388`；两条路径分别经 `0x82374 borh #8,r8`（路径 A）或 `0x823A8 borh #8,r8`（路径 B）置 `[0x3F0EA].bit7`，同时 `0x82372 borh #8,r0` 置 `[0x3F0EB].bit7`（仅路径 A）、清 `[0x3F0EB].bit0`（`0x82378 bandl #0xE` / `0x823AC bandl #0xE`，掩码 `0xFE`）与 `[0x3F40C].bit1`（`0x8237A/0x823AE bandl #0xD`，掩码 `0xFD`），再 `0x82384/0x823B8 int #0x40`（`r4=1,r5=1,r12=0xE9=-23=sys_sta_tsk(1,1)`）。
2. **Round 139「`[0x3F0EA]` 无 bit7 置位点」需更正**：全镜像 `ldi:20 #0x3F0EA` 52 处引用中，`[0x3F0EA]` bit7 直接置位点有 **3 处**：
   - `0x81AD4 borh #8,r9`（`0x81A32 ldi #0x3F0EA,r9`，函数 `0x81A2C`，唯一调用者 `0x81374 call:d`）；
   - `0x82374 borh #8,r8`（`0x8233A ldi #0x3F0EA,r8`，函数 `0x82334`）；
   - `0x823A8 borh #8,r8`（同函数路径 B）。
   附件 §9.4 只列了后两处，漏掉 `0x81AD4`；R139 的 S4 仅扫描「紧随 `ldi:20 #0x3F0EA` 的 9 个位写站点」，只覆盖 bit0–bit5 与清 bit7 的 `0x81F44`，未覆盖这 3 处经寄存器保留/分支路径的 bit7 setter。零旋钮 38 s 内该 3 处仍全部 0 命中，bit7 实际未置位。
3. **`0x8199A` 字节目标纠正**：
   - `0x8199E ldi #0x3F0EA,r8`；开头先 `0x819A4 ldi #10,r4; 0x819A6 ldi #0,r5; 0x819A8 ldi #0xE9,r12; 0x819AC int #0x40` = `sys_sta_tsk(10,0)`（附件漏记），随后 `0x819AE/0x819B0/0x819B8` 才 `sys_sta_tsk(9,0x101)`；接着调 `0x8C7A8`、`0x8BB70`；
   - `0x819C6 btstl #8,r8` 测 EA bit3（掩码 `0x08`）；为 0 时 `0x819C8 beq 0x819D4` 跳过 `0x819CA..0x819D2 sys_sta_tsk(2,0)`，两条路都汇入 `0x819D4`；
   - `0x819D4 mov r8→r0; 0x819D6 add #1,r0` 得 `r0=0x3F0EB`；`0x819D8 borl #2,r0` 置 **`[0x3F0EB]` bit1**（掩码 `0x02`）；
   - `0x819DA add #1,r8` 得 `r8=0x3F0EB`；`0x819DC borl #1,r8` 置 **`[0x3F0EB]` bit0**（掩码 `0x01`）；
   - `0x819DE ldi #0x3F40C,r0; 0x819E2 borl #2,r0` 才置 **`[0x3F40C]` bit1**。
   附件称 `[0x3F0EC]|=0x01` 不成立：`0x3F0EC` 全镜像只有 `0x81C9E/0x81ED6/0xA146E` 三处引用，均不在 `0x8199A`。
4. **上游实际卡点**：附件称 `0x8133A → 0x8136C/0x813B4` 未到达，本轮动态进一步定位为：
   - 零旋钮 38 s 内 `0x8133A` 并非 0 命中，而是早期进入 **1 次**（`r4=0`，状态 0；`0x81340 mov r4→r8`）；`0x8134A borl #8,r0` 实际作用 `r0=0x3F0EB`（置 EB bit3，不是 EA）；
   - 状态 0 首个调用 `0x81360 call 0x81400`（Task1 状态 0 宿主），进入后命中 `0x8157C wai_flg(9,0x400,2)`（D1 命中 1 次，`r5=9/r6=0x400/r7=2/r12=0xFFFFFFD2=-46`）；Round 141 已更正：该 wait 随后经 `0x8157E` 返回，真正永久阻塞点在 `0x81622 wai_flg(4,0x2000,2)`（见顶部勘误与 r141 报告）；
   - 因此 `0x81362` 返回点 **0 命中**（D2），`0x81366/0x8136A/0x8136C/0x81374` 及 `0x8199A/0x81A2C/0x81AD4` 均不可达；附件方向正确，但真正前置阻塞是 `0x8157C` 的 flag9 `0x400` 等待，而不是 `0x819DE` 未写或 `0x82334` 未执行。
5. **周期门控与 `[0x3F40C]`**：`0x80824..0x80830` 每 64 拍门后 `0x80832` 确实自然命中 **16 次**（D3 阳性对照）；`0x80836 btstl #2,r0` 测 `[0x3F40C].bit1`，零旋钮 38 s 对 `[0x3F40C]` 只有开机 `0x80518` 4B 零写与 `0x826EC old=0/new=0`，**bit1 从未置位**（D0）；故 `0x80838 beq 0x80840` 跳过 `0x8083A ldi #0x82334`，`0x8083A` 0 命中（D4），`0x82334/0x82374/0x823A8` 不可达；`0x82334` 全镜像唯一立即数引用即 `0x8083A`。
6. **计数双稳态**：零旋钮 38 s 观测仍落于 `{231/216/2, 250/236/4}`，只作记录，不作开关来源判据；本轮不改 C/H、不新增环境变量、不伪造事件；未跑全量 `gate_all.sh`。

## 2. 附件 §9.4 / R139 与独立反汇编逐项对照

| 原说法 | 本轮核验 | 判据 |
|---|---|---|
| `0x82346 btstl #8` 测 bit7 | 不成立：掩码 `0x08` 测 `[0x3F7B5].bit3` | S1/S5 `bitop_mask("btstl",8)=0x08` |
| `0x8234A btstl #4` 测 bit6 | 不成立：掩码 `0x04` 测 `[0x3F0EA].bit2` | S1/S5 `bitop_mask("btstl",4)=0x04` |
| `0x82374/0x823A8` 置 EA bit7 并 `sys_sta_tsk(1,1)` | 成立；且两条路径都清 EB bit0 与 3F40C bit1 | S1：`0x82378/0x8237A` 与 `0x823AC/0x823AE`，`0x82384/0x823B8 int #0x40` |
| EA bit7 置位点仅 `0x82374/0x823A8`（R139 也称无 bit7 置位） | 不完整：还有 `0x81AD4 borh #8,r9`（`0x81A2C`←`0x81374`） | S3/S4：3 处精确匹配，`0x81A2C` 直接调用者仅 `0x81374` |
| `0x8199A` 置 `[0x3F0EB]|=0x02`、`[0x3F0EC]|=0x01`、`[0x3F40C]|=0x02` | 部分不成立：`0x819D8`/`0x819DC` 实际置 `[0x3F0EB]` bit1/bit0；`0x819E2` 置 `[0x3F40C]` bit1；不涉及 `0x3F0EC` | S2/S5：`r0=EA+1=EB`、`r8=EA+1=EB`；3F0EC 仅 3 处无关引用 |
| 上游 `0x8133A→0x8136C/0x813B4` 未到达 | 方向正确，但 `0x8133A` 实际早期命中 1 次（`r4=0`）；`0x81360 call 0x81400` 后停在 `0x8157C wai_flg(9,0x400,2)`，`0x81362` 0 命中 | D0/D1/D2；`0x81360` 唯一目标 `0x81400` |
| `0x3F40C` bit1 唯一直接写 `0x819DE` | 成立；但 `0x819DE` 因上游阻断 0 命中，`0x8083A` 0 命中 | S4：`0x82334` 唯一立即数引用 `0x8083A`；D0/D4 |
| 64 拍门 `0x8083A` | `0x80832` 阳性命中 16 次，`0x80836 btstl #2` 后 `0x80838 beq` 总跳过 `0x8083A` | D3/D4；S4 分支目标 |

## 3. 静态/纯函数核验（6 PASS）

- **S0**：`A3000111.bin` ROM base `0x80000` 线性解码 **233072** 条；`ldi:20 #0x3F0EA` 52 处引用。
- **S1 `0x82334`**：`0x8233A ldi #0x3F0EA,r8`、`0x8233E ldi #0x3F40C,r9`、`0x82342 ldi #0x3F7B5,r0`；`0x82346 btstl #8,r0`（0x08）→`0x82348 bne 0x82388`；`0x8234A btstl #4,r8`（0x04）→`0x8234C bne 0x82388`；路径 A `0x8234E call 0x823C2`、`0x82354 call 0x82450`、`0x8235C ldi #0xEC,r12`（-20=`sys_ref_tsk`）、比较状态 `0x10`、`0x82372 borh #8,r0`（EB bit7）、`0x82374 borh #8,r8`（EA bit7）、清 EB bit0 / 3F40C bit1、`sys_sta_tsk(1,1)`；路径 B `0x82388 call 0x82450`、`0x823A6 bandh #7,r0`（清 EB bit7）、`0x823A8 borh #8,r8`（EA bit7）、清 EB bit0 / 3F40C bit1、同一 `sys_sta_tsk(1,1)`；两路径汇合 `0x823BA`。
- **S2 `0x8199A`**：见结论第 3 条；`0x819C8 beq 0x819D4`；`0x819E2 borl #2,r0` 作用 `0x3F40C`；`0x3F0EC` 仅 `0x81C9E/0x81ED6/0xA146E` 三处引用。
- **S3 `0x8133A` 与 `0x81A2C`**：`0x81340 mov r4→r8`；`0x81342 ldi #0x3F0EA,r9`；`0x8134A borl #8,r0` 置 EB bit3；`0x81350 bge 0x813E2`；`0x8135E bne 0x81378`；`0x81360 call 0x81400`；`0x81366 btstl #4,r0`（0x04）测 EB bit2 → 非零 `0x81374 call:d 0x81A2C`，为零 `0x8136A call 0x818C4 → 0x8136C call 0x8199A → 0x8136E call:d 0x819EA`；状态 1 路径 `0x8137C→0x81AE2`、`0x81384→0x81B0C`、`0x81388→0x81B2A`、`0x813B4→0x8199A`、`0x813B6→0x819EA`；`0x8199A` 直接调用者仅 `0x8136C/0x813B4`，`0x81A2C` 直接调用者仅 `0x81374`；`0x81A2C` 中 `0x81A32 ldi #0x3F0EA,r9`、`0x81A36 ldi #0x45571,r10`、`0x81A98 btsth #8,r10`、`0x81AC6 borh #8,r10`、`0x81AD2 bandh #7,r0`（清 EB bit7）、`0x81AD4 borh #8,r9`（EA bit7）、`0x81AD8 bandl #0xE,r9`（清 EB bit0）、`0x81AE0 ret`。
- **S4 EA bit7 与周期门**：EA bit7 置位精确 3 处 `0x81AD4/0x82374/0x823A8`；R139 的 9 个直接位写站点掩码列表中无 `bor*` 且 mask&0x80 的项（清 bit7 的 `0x81F44 bandh #7=0x7F` 除外）；`0x80824..0x80830` 每 64 拍门 `bne 0x8087A`；`0x80832 ldi #0x3F40C,r0`；`0x80836 btstl #2`（0x02）→`0x80838 beq 0x80840`；`0x8083A ldi #0x82334,r12`；`0x82334` 全镜像唯一立即数引用 `0x8083A`；`0x819DE/0x819E2` 唯一直接置 3F40C bit1。
- **S5 纯函数**：`bitop_mask` 9 个掩码（`btstl #8=0x08`、`btstl #4=0x04`、`borh #8=0x80`、`bandl #0xE=0xFE`、`bandl #0xD=0xFD`、`bandh #7=0x7F`、`borl #2=0x02`、`borl #1=0x01`）；`task1_restart_route` 证明仅 bit3(3F7B5)/bit2(EA) 选路径，bit7/bit6 不触发 `0x82388`，且仅 `status==0x10` 才置 EA/EB bit7 并 `sys_sta_tsk(1,1)`；`state0_dispatch_route` 证明 EB bit2 才转 `0x81A2C`、bit3 不转；`setter_map_8199a` 证明 `0x819D8/DC` 目标 `0x3F0EB` 非 `0x3F0EC`；`svc8(0xE9)=-23`、`svc8(0xEC)=-20`、`svc8(0xD2)=-46` 非恒真。

## 4. 动态核验（真实 A/B 双机，38 s ×5，只读）

固定使用零旋钮新开关 `D300_A_UART3_MODE2_TX_ACK=1` + `D300_CTR5C_SPI_GATE_NATURAL=1`，`phase=spi`，38 s 计数均在双稳态集合内：

| 用例 | A 只读挂点/写监控 | 观测结果 |
|---|---|---|
| D0 | `reglog 0x8133A` + `stw 0x3F40C len1 max128` | `0x8133A` **1 次**（`r4=0`，早期状态 0 入口）；`[0x3F40C]` 仅 `0x80518` 开机 4B 零写与 `0x826EC old=0/new=0`，无 bit1(0x02) 置位、`0x819DE` 0 命中；计数观测 `231/216/2` |
| D1 | `reglog 0x8157C` | `0x8157C` **1 次**（`r5=9/r6=0x400/r7=2/r12=0xFFFFFFD2=-46`）；Round 141 更正：下一 PC `0x8157E` 命中 1 次，该 wait 已返回，非永久阻塞点（真正阻塞 `0x81622`）；计数 `231/216/2` |
| D2 | `reglog 0x81362` | **0 命中** → `0x81400` 未返回，`0x81366/0x8136A/0x8136C/0x81374` 与 `0x8199A/0x81A2C` 全不可达；计数 `231/216/2` |
| D3 | `reglog 0x80832`（阳性对照） | **16 次** → 64 拍门自然到达 `[0x3F40C]` 位测试；计数 `231/216/2` |
| D4 | `reglog 0x8083A` | **0 命中** → bit1 分支总被 `0x80838 beq` 跳过，`0x82334/0x82374/0x823A8` 不可达；计数 `250/236/4` |

动态证据见 JSON 的 `d0`..`d4` 与 `summary`；D1/D3 为阳性对照，D2/D4 的 0 命中因此不是探针恒假。

## 5. 对后续选点的含义

- 附件 §9.4 的 Task1 重启链（`0x819DE → [0x3F40C].bit1 → 0x8083A → 0x82334 → 0x82374/0x823A8 → [0x3F0EA].bit7 → sys_sta_tsk(1,1)`）不是当前 38 s 窗口的阻塞点；它完全位于状态 0 宿主 `0x81400` 返回之后，而 `0x81400` 已停在 **`0x8157C wai_flg(9,0x400,2)`**。
- 下一步最直接的 P1 选点仍是 `KNOWN_ISSUES.md` §一.1 开放子项 1：取证 `flag9 0x400` 的自然写者/事件源（决定 `0x8157C` 是否放行，进而决定 `0x81362`、`0x81366`、`0x8199A/0x81A2C` 与 `0x82334` 是否可达）。
- R139 的「EA 无 bit7 置位点」仅在其 9 个直接紧随 `ldi` 站点范围内成立；全镜像静态结论以本轮 3 处 setter 为准，R139 报告/探针已加勘误注记。

## 6. 快速验证

- 探针：`probe_r140_task1_restart_ea_bit7.py` **12 PASS / 0 FAIL**（静态/纯函数 6 + 动态 6；D0 `231/216/2`、D1 `231/216/2`、D2 `231/216/2`、D3 `231/216/2`、D4 `250/236/4`）。
- 编译：`bash tools/wsl_build.sh`（-Werror）PASS（无 C/H 改动，增量确认）。
- 快速回归：`python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest` **30/30 PASS**；`--spi-duplex` 默认 PASS（`alive=True phase=spi b_count=56 xfers=25 cmd02_windows=2`）；`probe_acpu_uarts.py` **7/7 PASS**；`probe_r111_tx_irq_spi_gate.py` **11 PASS / 0 FAIL**。
- 审计：`audit_assertions.py qemu-fr/tools` **PASS：304 个探针文件 0 FAIL / 75 条既有 WARN**；`audit_boundaries.py` `env_total=593`/`device_vars=261`/`undocumented=87`/`undocumented_device=35`/`undocumented_tooling=52`（与 Round 139 一致，未新增环境变量）。
- 文档相对链接：本轮触碰的 README/README.en/KNOWN_ISSUES/docs·README/results·analysis·README/r139/r140 报告链接 0 缺失。
- 未跑全量 `gate_all.sh`。