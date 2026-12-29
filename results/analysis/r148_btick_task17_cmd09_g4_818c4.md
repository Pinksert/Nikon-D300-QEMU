# Round 148：B 内核 tick 饥饿是 `cmd 0x09` 之前的真正根因——既有 tick 诊断下 Task17 恢复、G4/G5 自然解除，Task1 推进到新阻塞 `0x8195E wai_flg(1,0x4000,2)`

> 探针：`qemu-fr/tools/probe_r148_btick_task17_cmd09_g4_818c4.py`，**24 PASS / 0 FAIL**（静态 7 + 动态 16 + 汇总 1）。
> 工件：`results/analysis/artifacts/r148_btick_task17_cmd09_g4_818c4/r148_btick_task17_cmd09_g4_818c4.json`。
> 类型：静态取证 + 既有默认关诊断开关组合反事实（R147 的 A 侧诊断 G1 + B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`，不改 C/H、不新增环境变量、不写 RAM、不伪造外部事件）；明确为诊断反事实，**不是自然打通**。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R147 已证真实 B `cmd 0x07 -> cmd 0x05` 自然置 `flag9 0x1000`，Task1 越过 G2 `0x81654`、G3 `0x81680` 后停在 G4 `0x81700 wai_flg(9,0x800,2)`；其唯一写者 `0x8262E` 属于槽4 `cmd 0x09`，但 46 s 自然命令序列始终未出现 `cmd 0x09`。R147 把问题留给 B 侧：`cmd 0x09` 发送条件未建模，`0x19EA1E` 守卫与 tick 超时是候选。

本轮先追 Task17（入口 `0x137B12`，循环头 `0x137B60`）为何不运行到 cmd09 分支，结果发现：**Task17 没有死在状态机守卫，而是死在无内核 tick 的 `sys_dly_tsk(1)`**。随后用既有默认关开关给 B 补上周期 tick，检验整条 `Task17 -> cmd09 -> A flag9 0x800 -> Task1 G4/G5 -> 0x818C4` 联动链。

## 2. 静态结论

### 2.1 B Task17 入口后的 `sys_dly_tsk(1)` 永久等待

- Task17 入口 `0x137B12`；在进入 `0x137B60` 主循环前，`0x137B56 ldi:32 #0x139138,r12`、`0x137B5C call:d r12` 调用 `0x139138`。
- `0x139138` 帧内：`0x1391EC ldi:8 #0xAB,r12`、`0x1391EE extsb`、`0x1391F0 int 0x40`（`sys_dly_tsk(1)`），下一 PC `0x1391F2 nop`。
- B 默认 env 不含 `D300_TIMER_TICK`，内核无周期 tick，延迟任务不返回：基线 15 s 下 `0x1391F2=0`，Task17 永不回到 `0x137B60`，也永不进入 `0x19EA1E` 的 cmd09 分支。

### 2.2 B 侧周期 tick 诊断来源（既有默认关开关）

- QEMU `qemu-fr/hw/fr/d300_cf.c` 在 `D300_TIMER_TICK=1` 时创建周期 timer，默认 `vec 0x18`、`lvl 0x08`，回调 `fr_request_irq(env, vec, lvl)`；`D300_TIMER_MS=2` 为周期，`D300_TIMER_MAX=0` 为不限次数。
- `qemu-fr/hw/fr/nikon_d300.c` 的 `d300_b_init` 仅在 `D300_CF=1` 时 `d300_add_cf` 并配置串口桥；因此本轮在 `watch_b` 中加入既有默认关组合：`D300_CF=1`、`D300_TIMER_TICK=1`、`D300_TIMER_MS=2`、`D300_TIMER_VEC=0x18`、`D300_TIMER_LVL=0x08`、`D300_TIMER_MAX=0`。
- 边界：`D300_CF=1` 同时创建 CF/IDE 与 DMAC 窗口，可能有副作用；这是**默认关诊断 tick 源**，不能宣称已证明真机自然硬件 tick 的完整来源。

### 2.3 B cmd09 分支静态

- 分支入口 `0x19EA1E stm1`；早退守卫 `0x19EA3C btsth #8,[0x9F58D098]`、`0x19EA3E beq`；tick 差阈值 `0x19EA5A ldi:8 #0x32,r1`。
- `0x19EAA6 call:d r12`、延迟槽 `0x19EAA8 ldi:8 #9,r4` 调用入队函数 `0x12E6F8`（入口 `0x12E6F8 st`），即 **cmd09 enqueue**。

### 2.4 A Task1 G4/G5 解除与 `0x818C4` 内新等待 G6

- G4 `0x81700 int 0x40`（`wai_flg(9,0x800,2)`）返回 `0x81702 st`；可选门 `0x8170E btsth #8`、`0x81720 wai_flg(4,0x800,2)`；G5 `0x81730 extsb`、`0x81732 int 0x40`（`wai_flg(9,0x200,2)`）；`0x81742 ret` 返回 `0x81400` 调用者。
- 全镜像 `flag9 0x800` 唯一直接写者 `0x8262E`（槽4/cmd09，`r4=9,r5=0x800,r12=0xD0`）；`flag9 0x200` 唯一直接写者 `0x822C0`（`0x822B6 ldi8 9,r4`、`0x822B8 ldi20 0x200,r5`、`0x822BC ldi8 0xD0,r12`、`0x822C0 int`）。
- Task1 返回 `0x81362 mov r9->r0` -> `0x81368 bne` -> `0x8136A call +684` 调 `0x818C4`；其返回后 `0x8136C call +790` 调 `0x8199A`，最终 `0x819DE ldi 0x3F40C,r0` / `0x819E2 borl #2,r0` 置 `[0x3F40C] |= 0x02`。
- `0x818C4` 内依次等待：`0x818EA`（flag9 0x100）、`0x81910`（flag9 0x10000）、`0x81930`（flag6 0x1000）、`0x8194C`（flag6 0x100）；随后 `0x81950 ldi20 0x4000,r6`、`0x81954 ldi8 0xD2,r12`、`0x81958 ldi8 1,r5`、`0x8195A ldi8 2,r7`、`0x8195C extsb`、`0x8195E int 0x40` = **`wai_flg(1,0x4000,2)`**，下一 PC `0x81960 st`。
- `0x81960` 之后才 `0x81962 ldi20 0x8C712,r12` / `0x81966 call:d`（r4=0 分支；再 `0x8196E` r4=1 进入 `0x8C79C wai_flg(1,0x8000,2)`）。因此 G6 在 `0x8C712` 之前。
- 全镜像 `flag1 0x4000` 直接写者恰 **3 处**：`0xADFC2`、`0xAF6B6`、`0xB6664`；`flag1 0x8000` 唯一写者 `0x8C600`（属于后续 `0x8C79C` 等待，本轮未到达）。

## 3. 动态核验（15 s；无 tick 对照 + R147 G1 + `D300_CF=1`/`D300_TIMER_TICK=1`；并发 4）

只读 `reglog-on-pc`；A/B 零旋钮为 `D300_A_UART3_MODE2_TX_ACK=1` / `D300_CTR5C_SPI_GATE_NATURAL=1`。

| 用例 | 目标 | 命中 | 关键采样/判定 | 桥 |
| --- | --- | --- | --- | --- |
| D0 对照无 tick | B `0x1391F2` | 0 | Task17 仍停在 `0x1391F0 dly_tsk(1)` | `phase=spi b_count=375` |
| D1 dly 返回 | B `0x1391F2` | 1 | 有 tick 后 `dly_tsk(1)` 返回 | `phase=spi b_count=446` |
| D2 Task17 循环 | B `0x137B60` | 16（封顶） | Task17 主循环真实运行 | `phase=spi b_count=444` |
| D3 cmd09 分支 | B `0x19EAA6` | 1 | call:d 0x12E6F8，延迟槽 r4=9 | `phase=spi b_count=444` |
| D4 cmd09 入队 | B `0x12E6F8` | 11 | r4 序列 `[1,7,41,5,69,11,16,18,9,18,18]` 含 9 | `phase=spi b_count=446` |
| D5 flag9 0x800 写者 | A `0x8262E` | 1 | `r4=9 r5=0x800 r12=0xFFFFFFD0` | `phase=spi b_count=442` |
| D6 G4 等待点 | A `0x81700` | 1 | `r5=9 r6=0x800 r7=2` | `phase=spi b_count=446` |
| D7 G4 返回 | A `0x81702` | 1 | G4 已被真实 B cmd09 解除 | `phase=spi b_count=444` |
| D8 可选门 | A `0x81720` | 1 | `r5=4 r6=0x800`，进入并返回 | `phase=spi b_count=444` |
| D9 G5 等待点 | A `0x81732` | 1 | `r6=0x200 r7=2`，G5 已解除 | `phase=spi b_count=444` |
| D10 0x81400 返回 | A `0x81742` | 1 | `ret` 执行，返回 Task1 | `phase=spi b_count=444` |
| D11 Task1 返回链 | A `0x8136A`/`0x8136C`/`0x8199A`/`0x819DE` | 1/0/0/0 | 调 `0x818C4`，但尚未置 `[0x3F40C]|=2` | 均为 `spi` |
| D12 0x818C4 入口 | A `0x818C4` | 1 | Task1 进入 `0x818C4` | `phase=spi b_count=444` |
| D13 G6 等待点 | A `0x8195E` | 1 | `r5=1 r6=0x4000 r7=2 r12=0xFFFFFFD2` | `phase=spi b_count=444` |
| D14 G6 未返回 | A `0x81960` | 0 | `wai_flg(1,0x4000,2)` 未返回 | `phase=spi b_count=454` |
| D15 flag1 0x4000 写者 | A `0xADFC2`/`0xAF6B6`/`0xB6664` | 0/0/0 | 15 s 内无写者唤醒 G6 | `phase=spi b_count≈444-446` |

关键观察：

1. **无 tick 与有 tick 的差别只在 B 内核调度**：D0 无 tick 时 `0x1391F2=0`；D1 加入既有默认关 `D300_CF=1 + D300_TIMER_TICK=1` 后 `0x1391F2=1`，随后 D2 `0x137B60` 立即循环 ≥16 次。这证明 R147 的「B 不发 cmd09」首先不是 A 侧问题，而是 **B Task17 被 `dly_tsk(1)` 永久阻塞**。
2. **真实 B 固件代码自然产生 cmd09**：D3 `0x19EAA6=1` 命中 cmd09 分支；D4 入队 `r4=9` 位于序列第 9 项。未改写 B 代码/状态，只补 tick 源。
3. **G4 与 G5 均被真实 B 命令自然解除**：D5 `0x8262E` 命中并置 `flag9 0x800`；D6/D7 证 G4 返回；D8 证可选门进入并返回；D9 证 G5 `flag9 0x200` 返回；D10 `0x81742 ret` 证 `0x81400` 结束返回。
4. **新阻塞 G6 = `0x8195E wai_flg(1,0x4000,2)`**：D11 `0x8136A=1`、`0x8136C=0`、`0x8199A=0`、`0x819DE=0`（`[0x3F40C]` 仍无 bit1）；D12 证进入 `0x818C4`；D13 证正在 `0x8195E` 等待 flag1 0x4000；D14 `0x81960=0` 证未返回；D15 三个直接写者 15 s 全 0 命中。由此 R148 发现的新阻塞不是此前怀疑的 `0x8C79C wai_flg(1,0x8000,2)`，`0x8C712` 还未被调用。

## 4. 对既有结论的推进与边界

- **R137/R147 → R148**：R147 把「B 侧 cmd09 发送条件」列为缺口，候选为 `0x19EA1E` 守卫/`tick` 超时；R148 进一步区分出 `0x19EA1E` 之前还有 Task17 的 `sys_dly_tsk(1)`（`0x1391F0`）——无内核 tick 时 Task17 连循环头 `0x137B60` 都回不到。补既有默认关周期 tick 后，B 的 cmd09 enqueue、A 的 `set_flg(9,0x800)`、G4、可选 `flag4 0x800` 门、G5、`0x81400` ret 均自然连续发生，Task1 进入 `0x818C4`。
- **新阻塞 G6**：`0x818C4` 内前四个等待（flag9 0x100、flag9 0x10000、flag6 0x1000、flag6 0x100）均通过（`0x8195E=1` 证明执行到此），停在 `0x8195E wai_flg(1,0x4000,2)`；三个 `flag1 0x4000` 直接写者 `0xADFC2`/`0xAF6B6`/`0xB6664` 在 15 s 窗口全未触发。下一轮应优先查这三个写者的上位调用条件与自然事件源，而不是 `0x8C79C`。
- **边界**：本轮是 R147 的 A 诊断 G1 + 既有默认关 `D300_CF=1`/`D300_TIMER_TICK=1` 的**反事实诊断组合**，不改 C/H、不新增环境变量、不写 RAM、不伪造外部事件；但 `D300_CF=1` 同时启用 CF/IDE 与 DMAC 模型（可能副作用），周期 tick 的 vec `0x18`/lvl `0x08` 是 QEMU 既有默认参数，不代表已证真机自然 tick 源。不能宣称自然双固件联动已打通；`flag4 0x100/0x200` 与 `[0xBE]/[0x06]`、vec `0x3E` 的自然硬件源仍未建模；G6 的 `flag1 0x4000` 自然写者条件未建模。
- **后续开放项**：① 静态追踪 `0xADFC2`/`0xAF6B6`/`0xB6664` 所属函数与 `wai_flg(1,0x4000,2)` 的语义（哪一端在什么条件下 set）；② 若继续诊断反事实，可在同一 tick 组合上单独 `setflg`/`inject` 探查 G6，但需另立配置，避免与 R147 G1 属性冲突；③ 继续核验自然 tick 源与 `D300_CF=1` 副作用，争取去掉 B tick 诊断依赖。

## 5. 验证与边界

| 项 | 结果 |
| --- | --- |
| `probe_r148_btick_task17_cmd09_g4_818c4.py` | **24 PASS / 0 FAIL**（静态 7 + 动态 16 + 汇总 1） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | **PASS**（无 C 改动，configure+ninja 完成） |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` 默认 | **PASS**（`phase=spi b_count=56 xfers=25 cmd02_windows=2`） |
| `probe_acpu_uarts.py` | **7/7 PASS** |
| `probe_r111_tx_irq_spi_gate.py` | **11 PASS / 0 FAIL** |
| `audit_assertions.py qemu-fr/tools` | **PASS：312 个探针 0 FAIL / 75 条 WARN** |
| `audit_boundaries.py` | `env_total=593` / `device_vars=261` / `undocumented=87` / `undocumented_device=35` / `undocumented_tooling=52`（与 R145–R147 一致） |
| 上传规则 `check_upload_rules.py` / `--mode head` | **PASS**（规定1/规定2 均 PASS；head 扫描 9 个变更文件 0 处本地路径） |

诚实边界：所有动态均为既有默认关诊断开关反事实（R147 G1 + `D300_CF=1`/`D300_TIMER_TICK=1`），不是自然外设事件；15 s 窗口内 D1–D15 的 `b_count` 为 442–454，桥均保持 `phase=spi`；观察窗只覆盖 15 s，不能排除更长窗口 `flag1 0x4000` 的三个写者自发出现的可能。