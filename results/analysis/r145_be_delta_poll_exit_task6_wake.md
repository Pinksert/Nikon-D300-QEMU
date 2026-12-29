# Round 145（P1 §1）双固件联动反事实续：`[0xBE]` 增量轮询出环与 `[0x06] bit1` 门，Task6 被唤醒后卡在 `flag4 0x200`

- **类型**：静态/纯函数取证 + **默认关诊断开关**反事实（不改 C/H、不新增环境变量、不写自然 RAM、默认路径逐字节零改动）。仅使用 QEMU 既有诊断属性 `fr-cpu.inject-on-pc` / `inject-on-pc-vec` / `inject-level` / `inject-set-addr` / `inject-set-mask`，以及本轮新增使用的既有默认关诊断属性 `fr-cpu.poke-on-pc` / `poke-set` / `poke-max`；A/B 双机固定零旋钮 `D300_A_UART3_MODE2_TX_ACK=1` + `D300_CTR5C_SPI_GATE_NATURAL=1`，`runtime_b=5 s`。
- **证据口径**：**诊断反事实**（在合成 vec `0x3E` 回调的 `0xA9338` 快照之后，由既有 `poke-on-pc` 路径向 `[0xBE]`/`[0x06]` 做 16 位大端 OR），**不是** QEMU 自然外设模型，不计入自然打通；默认运行路径零改动。
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1）——承接 Round 144「cb_SH `0xA92E8` 写槽 `0x3F0E4=0xA9616` 后卡在 `0xA9348 lduh [0xBE]` 轮询环」。
- **探针**：`qemu-fr/tools/probe_r145_be_delta_poll_exit_task6_wake.py`（静态/纯函数 4 + 动态 15 + 汇总 1 = **20 PASS / 0 FAIL**）。
- **工件**：`results/analysis/artifacts/r145_be_delta_poll_exit_task6_wake/r145_be_delta_poll_exit_task6_wake.json`。

## 1. 结论

1. **`[0xBE]` 轮询不是“等非零”，而是“等相对快照的增量 ≥ 2”**：
   - `0xA9338 lduh [r8=0xBE] -> r4` 保存快照；`0xA933A lduh [0xBE] -> r0`、`0xA933C sub rj=4,ri=0`（`r0=r0-r4`）、`0xA933E ldi 0xFFFF,r1`、`0xA9342 and`、`0xA9344 cmp #2,r0`、`0xA9346 bge -> 0xA9356`（差值 ≥2 跳过轮询）。
   - 否则进入 `0xA9348 lduh [0xBE]->r0` → `0xA934A sub r4,r0` → `0xA934C ldi 0xFFFF` → `0xA9350 and` → `0xA9352 cmp #2` → `0xA9354 blt -> 0xA9348` 的原地自旋；因此 `[0xBE]` 增量 0 或 1 都不能出环，只有增量 ≥2 才出环。
   - `0xA9322 lduh [0xBE]->r13` 是另一份旁路拷贝，随后 `0xA9324 ldi 0x7A2,r1` + `0xA9328 add r1,r13` 得到 `r13=[0xBE]+0x7A2`，与轮询阈值判定独立。
2. **出环后的分支条件是 `[0x06] bit1`（不是 bit2）——对 R144 报告表述的精确化**：
   - `0xA9356 ldi #6,r0`；`0xA935A btstl u4=2,ri=0`。按 `fr_bit_test` 语义，`btstl` 的立即数 `u4` 直接作为掩码（mask=`0x02`），因此测试的是字节 `[0x06]` 的 **bit1**（`[0x06]&0x02`），而不是 R144 报告曾写的“bit2”。本轮静态检查 `btstl_mask(2)=0x02` 与动态两种 `[0x06]` 值（不置 / 置 `0x02`）均验证该结论。
   - `[0x06]&0x02 != 0`：`0xA935C bne -> 0xA938A`；随后 `0xA938A mov rj=9->r0`、`0xA938E bandh #13` 清 `[0xB1]` bit5、`0xA9392 bandl #13` 清 `[0xB1]` bit1、`0xA9396 ldi 0x3F0E4,r12` + `0xA939A st` 清槽 `0x3F0E4=0`、`0xA939C ldi8 4,r4` + `0xA939E ldi 0x100,r5` + `0xA93A2/A4 ldi8 0xD0,extsb`、`0xA93A6 int #0x40`（`set_flg(4,0x100)`），最后 `0xA93A8 ld` / `0xA93AA ldm1` / `0xA93AC ret`。
   - `[0x06]&0x02 == 0`：走 `0xA935E..0xA9386 bra:d -> 0xA93A8`（delay slot `0xA9388 stb`），该段没有 `int`、不写 flag4，直接返回，因而无法唤醒 Task6。
3. **`[0xBE]` 增量出环但 `[0x06] bit1=0` 只走空回退**：只 poke `[0xBE]|=2` 时，`0xA9356` 1 命中（`r0=6/r4=0/r8=0xBE`）出环；但 `0xA938A`（set_flg 分支）0 命中、Task6 返回点 `0xA7FC8` 0 命中，桥保持 `phase=spi b_count=128`，说明这仍不足以唤醒 Task6。
4. **补上 `[0x06] bit1` 后可把 Task6 从 `0xA7FC6` 唤醒并推进到 `0xA8FC6`**：
   - 合成 vec `0x3E` + `[0xBE]|=2` + `[0x06]|=0x02` 时：`0xA9356`→`0xA938A`→`0xA93A6`（`r4=4/r5=0x100`，即 `set_flg(4,0x100)`）依次 1 命中；Task6 的 `0xA7FC6 wai_flg(4,0x780,2)` 返回点 `0xA7FC8` 1 命中（`r5=4/r6=0x780/r7=2`）。
   - Task6 随后按静态路径 `0xA7FD0 beq -> 0xA800A -> call 0xA8022`（测 `0x100`、`r4=0x7A2`、`call 0xA8F58`）：`0xA8F72 ldi 0xA95F2,r0` + `0xA8F76 ldi 0x3F0E4,r12` + `0xA8F7A st` 把槽改写为 `0xA95F2`；`0xA8F7E ldi 0xFFFFFDFF,r5` + `0xA8F84 ldi8 0xD1,r12` + `0xA8F88 int #0x40` 即 `clr_flg(4,~0x200)`（只保留 `0x200`）；`0xA8FBA/BC/C0/C2/C6` 设置 `wai_flg(4,0x200,mode=0)`，下一 PC 为 `0xA8FC8`。
   - 干净反事实运行中 `0xA8FC6` **1 命中，`r5=4/r6=0x200/r7=0`**；而下一 PC `0xA8FC8` 为 0 命中，说明 Task6 永久阻塞在新的 `wai_flg(4,0x200,0)`，不再向前。
5. **下一阻塞点与未闭环路径**：`0xA6AFC`（Task6 首处 `set_flg(4,0x2000)`）0 命中、Task1 `0x81624` 仍 0 命中、`0xA8FC8` 0 命中；因此 Task6 卡在 `flag4 0x200`，尚未执行任何 `set_flg(4,0x2000)`，Task1 的 `flag4 0x2000` 继续等待。后续需要第二次 vec `0x3E` 触发槽中回调 `0xA95F2`（或等价的 `0xA9616`）置 `flag4 0x200`，才能让 Task6 继续走到 `set_flg(4,0x2000)`；本轮未实现也未伪造该第二次事件源。
6. **边界与口径**：`[0xBE]`（16 位大端 `0xBE/0xBF`）与 `[0x06] bit1` 的真实硬件/另一固件来源仍未建模；本轮只证明“回调状态机在正确输入下能走到哪一步”，不宣称自然双固件联动已打通、不改 C/H、不写自然 RAM。诊断 `poke-on-pc` 仅在开启默认关属性时有效，基线/默认路径零改动。

## 2. 静态/纯函数核验（4 PASS）

- **S0 `[0xBE]` 增量轮询**：`0xA9322 lduh rj=8,ri=13`、`0xA9324 ldi 0x7A2,r1`、`0xA9328 add rj=1,ri=13`；`0xA9338 lduh rj=8,ri=4`、`0xA933A lduh rj=8,ri=0`、`0xA933C sub rj=4,ri=0`、`0xA933E ldi 0xFFFF,r1`、`0xA9342 and`、`0xA9344 cmp u4=2,ri=0`、`0xA9346 bge -> 0xA9356`；`0xA9348 lduh rj=8,ri=0`、`0xA934A sub rj=4,ri=0`、`0xA934C ldi 0xFFFF,r1`、`0xA9350 and`、`0xA9352 cmp u4=2,ri=0`、`0xA9354 blt -> 0xA9348`。
- **S1 出环分支**：`0xA9356 ldi #6,r0`、`0xA935A btstl u4=2,ri=0`、`0xA935C bne -> 0xA938A`；分支内 `0xA938A mov rj=9,ri=0`、`0xA938E bandh u4=13,ri=0`、`0xA9392 bandl u4=13,ri=9`、`0xA9394 ldi8 0,r0`、`0xA9396 ldi 0x3F0E4,r12`、`0xA939A st rj=12,ri=0`、`0xA939C ldi8 4,r4`、`0xA939E ldi 0x100,r5`、`0xA93A2 ldi8 0xD0,r12`、`0xA93A4 extsb`、`0xA93A6 int u8=64`、`0xA93A8 ld`、`0xA93AA ldm1`、`0xA93AC ret`；回退 `0xA9386 bra:d -> 0xA93A8` 且 `0xA935E..0xA9384` 内无 `int`。
- **S2 Task6 后续路径**：`0xA7FB8 ldi 0x780,r6`、`0xA7FC0 ldi8 4,r5`、`0xA7FC2 ldi8 2,r7`、`0xA7FC6 int u8=64`、`0xA7FC8 st rj=4,ri=13`、`0xA7FD0 beq -> 0xA800A`；`0xA800A call:d -> 0xA8022`；`0xA8036 ldi 0x100,r1`、`0xA803A and`、`0xA8040 ldi 0x7A2,r4`、`0xA8044 ldi 0xA8F58,r12`、`0xA8048 call:d ri=12`；`0xA8F72 ldi 0xA95F2,r0`、`0xA8F76 ldi 0x3F0E4,r12`、`0xA8F7A st`、`0xA8F7C ldi8 4,r4`、`0xA8F7E ldi32 0xFFFFFDFF,r5`、`0xA8F84 ldi8 0xD1,r12`、`0xA8F88 int u8=64`；`0xA8FBA ldi8 4,r5`、`0xA8FBC ldi 0x200,r6`、`0xA8FC0 ldi8 0,r7`、`0xA8FC2 ldi8 0xD2,r12`、`0xA8FC6 int u8=64`、`0xA8FC8 st rj=4,ri=13`。
- **S3 纯函数**：`btstl_mask(2)=0x02`（`0x00/0x04` 不过、`0x02` 过）；`be_delta(base=0,val)`：`0/1` 不出环、`2/3` 出环；`after_clr_keep_mask(0xFFFFFDFF)=0x200`。

## 3. 动态反事实（零旋钮 A/B 双机，runtime_b=5 s，既有诊断开关默认关；只读 reglog）

固定 A 侧合成事件参数：`inject-on-pc=0x0CE136`、`inject-on-pc-vec=0x3E`、`inject-level=0x1E`、`inject-set-addr=0xB0`、`inject-set-mask=0x00A0`（置 `[0xB1] bit7|bit5`）。反事实增量使用 `poke-on-pc=0x0A9338`（在 `0xA9338` 读完基线后修改）、`poke-max=1`，组格式 `BE:MMMM,06:0200`。

| 用例 | 组别/挂点 | 观测（本轮） | 结论 |
|---|---|---|---|
| D0 | 基线：无注入、无 poke；挂 `0xA9348` | 0 命中，`phase=spi b_count=126 xfers=113`（另一轮 93/82），无 poke 日志 | 自旋环确由合成事件引入 |
| D1 | 复现 R144：仅 vec `0x3E`+B1；挂 `0xA9348`，`reglog-max=64` | 饱和 64，恒 `r8=0xBE r4=0`，`phase=c01 b_count=1` | 无 `[0xBE]` 增量仍原地自旋、桥停 |
| D2a | vec+B1 + `[0xBE]|=2`（不置 `[0x06]`）；挂 `0xA9356` | 1 命中，`r0=6/r4=0/r8=0xBE`；`poke-set 1 组 pc=0x000a9338`；`phase=spi b_count=128` | 增量 ≥2 可出环 |
| D2b | 同 D2a；挂 `0xA938A` | 0 命中，`phase=spi` | `[0x06] bit1=0` 不走 set_flg 分支 |
| D2c | 同 D2a；挂 `0xA7FC8` | 0 命中，`phase=spi` | Task6 未被唤醒 |
| D3a | vec+B1 + `[0xBE]|=2` + `[0x06]|=0x02`；挂 `0xA9356` | 1 命中；`poke-set 2 组`；`phase=spi`（b_count=34） | 出环 |
| D3b | 同 D3a；挂 `0xA938A` | 1 命中 | `[0x06]&0x02!=0` 进入 set_flg 分支 |
| D3c | 同 D3a；挂 `0xA93A6` | 1 命中，`r4=4/r5=0x100`，`phase=spi` | 确认 `set_flg(4,0x100)` |
| D3d | 同 D3a；挂 `0xA7FC8` | 1 命中，`r5=4/r6=0x780/r7=2`，`phase=spi`（b_count=29） | Task6 的 `wai_flg(4,0x780,2)` 返回 |
| D3e | 同 D3a；挂 `0xA8FC6` | 1 命中，`r5=4/r6=0x200/r7=0`，`phase=spi`（b_count=128） | Task6 改槽为 `0xA95F2` 后等 `flag4 0x200` |
| D3f | 同 D3a；挂 `0xA8FC8` | 0 命中，`phase=spi` | Task6 卡在 `wai_flg(4,0x200,0)` |
| D3g | 同 D3a；挂 `0xA6AFC` | 0 命中，`phase=spi` | 未执行 `set_flg(4,0x2000)` |
| D3h | 同 D3a；挂 `0x081624` | 0 命中，`phase=spi` | Task1 仍卡 `flag4 0x2000` |
| D4a | 边界：vec+B1 + `[0xBE]|=1`（增量 1）+ `[0x06]|=0x02`；挂 `0xA9348`，`reglog-max=16` | 饱和 16，恒 `r8=0xBE r4=0`，`phase=c01 b_count=1` | 增量 1<2 不出环，即使 `[0x06] bit1=1` |
| D4b | 同 D4a；挂 `0xA9356` | 0 命中，`phase=c01` | 阈值边界确认 |

- 基线 `phase=spi` 的 `b_count/xfers` 随 5 s 窗口略有波动（`b_count` 93–128、`xfers` 82–115），但均远大于 c01 停滞态的 `b_count=1/xfers=0`；D3a/D3d 中 `phase=spi` 且 b_count=34/29 说明 bridge 仍在 SPI 会话内短暂切换后恢复。
- 所有动态证据均为**诊断反事实**；未改 C/H、未新增/改写环境变量、未写自然 RAM（`poke` 仅在默认光属性开启时按既有 `fr_poke_st16` 路径对快照后地址 OR）、未把合成事件宣称为自然外设/另一固件行为。

## 4. 既有条目更新与后续开放项

- **对 R144 报告的勘误/精确化**：R144 第 1.5/§4 把 `0xA935A btstl #2` 记作 `[0x06] bit2`；本轮按 `btstl u4` 作为位掩码确认应为 **`[0x06] bit1`（mask=0x02）**，R145 起以此为准。
- **KNOWN_ISSUES §一.1 更新方向**：新增 R145 实证 bullet；子项 6/10 补“`[0xBE]` 轮询为相对 `r4` 快照增量 ≥2（`0xA9338` 快照、`0xA9346 bge`/`0xA9354 blt`）；出环后 `0xA935A btstl #2` 实为 `[0x06]&0x02`（bit1）；为 0 走回退无 int，为 1 走 `0xA938A` 清 B1 bit5/1+清槽 `0x3F0E4`+`0xA93A6 set_flg(4,0x100)`；Task6 被 `0x100` 唤醒后 `0xA7FC8→0xA800A→0xA8022→0xA8F58` 把槽改 `0xA95F2`、`clr_flg(~0x200)` 并卡 `0xA8FC6 wai_flg(4,0x200,0)`；`0xA6AFC/0x81624` 仍 0”。
- **后续子项**：`[0xBE]` 与 `[0x06] bit1` 的真实硬件/另一固件写入来源建模；第二次 vec `0x3E` 事件触发槽 `0xA95F2`（或 `0xA9616`）置 `flag4 0x200`，Task6 恢复后怎样写 `set_flg(4,0x2000)` 解锁 Task1 `0x81622`。这些仍需真机寄存器/FR30 手册或 B 侧驱动证据，保持默认关、零回归、不伪造自然模型。