# Round 173（P1 §1）：Task7 `[0x456D7]`=`stacd & 0x0F` 四路分派与 `flag6 0x80` 自然写者链

## 1. 选点与结论摘要

承接 R170 把 Task1 第一自然阻塞收敛为 `0x8C79C wai_flg(1,0x8000,2)` ←
`0x8C600 set_flg(1,0x8000)` ← Task4 `0x8C562 wai_flg(6,0x80,2)`。本轮用
`emu/fr_emu.py` 全镜像静态解码 + 既有默认关诊断底座的定向 QEMU 双机运行，
闭环 Task7 侧的 `flag6 0x80` 供方链，并**纠正 `KNOWN_ISSUES.md` 旧表述的分派方向**：

| 旧表述 | 本轮实证 |
|---|---|
| `0xAA140..0xAA154` 把 `[0x456D7]` 与 `{4,0xB,1,2}` 比较、全不等才置 `flag6 0x80` | 实为 **四路 `beq` 分派**：`==4→set_flg(6,0x80)`、`==0xB→0x40`、`==1→0x100`、`==2→0x20`；四者全不等时 `bra 0xAA188` / `bra:d 0xAC4A0` 跳过、不置位 |
| `[0x456D7]=stacd` 门 ∉ `{1,2,4,0xB}` 放行 | Task7 入口 `0xA9A8A` 写的是 **`stacd & 0x0F`**；恰 `==4` 才置 `0x80`，而 Task1 `0x8193C` 的 `stacd=0x11` 得 `1` → 走 `0x100` 支路 |

**核心结论**：全镜像 `sys_sta_tsk(7,*)` 共 15 处（13 处立即数 `stacd` + 2 处 `r5=0x40+r6` 计算），
立即数中唯一 `(stacd & 0x0F)==4` 的站点为 `0x0AC9AA`（`sta_tsk(7,0x24)`，受
`0xAC996 pol_flg(6,0x1000,3)` 返回 `r4==0` 门控）；该链在 R170 底座下**自然执行**
`0x0AC9AA → [0x456D7]=4 → 0xAA160 set_flg(6,0x80) → 0xA9B74 清 [0x456D7]=0 → sys_ext_tsk`。
Task4 `0x8C562 wai_flg(6,0x80,2)` 与 `0x8C600 set_flg(1,0x8000)` 仍只在 R159
延迟 UART1 注入（补足 `flag7 0x2000`）后才到达，故第一自然阻塞下移至 `flag7 0x2000`
时序窗口与 `flag6 0x80` 在长窗内的持久性/再武装。

## 2. 静态全镜像解码（`data/A3000111.bin`，base `0x80000`，233,072 条指令）

1. **`[0x456D7]` 全镜像恰 22 处 `ldi:20` 引用，仅 2 处直接写**：
   - Task7 入口 `0xA9A4E`：`0xA9A82 ldi:8 #15,r0` → `0xA9A84 and r0,r4`（`r4=stacd&0x0F`）
     → `0xA9A86 ldi:20 #0x456D7,r12` → `0xA9A8A stb [r12],r4`；
   - Task7 退出 `0xA9B74 stb [r12],r0`（前序 `0xA9B6E ldi:8 #0,r0` 清 0，随后
     `0xA9B82 int #0x40` = `sys_ext_tsk` 终止 Task7）。
   - 其余 20 处均为只读（`0xAADCA` 把读出的值转存到 `[r4]`）。
2. **四路分派**（`0xAA140..0xAA160` 与 `0xAC454..0xAC476`，`beq` 目标经 `rel9` 实算）：
   `[0x456D7]==4 → 0xAA160 / 0xAC476 set_flg(6,0x80)`；`==0xB → 0x40`；
   `==1 → 0x100`；`==2 → 0x20`；全不等 `0xAA156 bra → 0xAA188` /
   `0xAC46A bra:d → 0xAC4A0 pol_flg(6,0x1000,2)`，均不置 `0x80`。
3. **15 处 `sys_sta_tsk(7,stacd)` 的 `(stacd & 0x0F)` 映射**：
   - `0x0AC9AA`：`0x24 → 4`（**唯一立即数武装点**）；
   - `0x8193C`/`0x81FBC`/`0x820A2`：`0x11 → 1`；`0x821AE`/`0x82210`：`0x31 → 1`；
     `0x0DE304`/`0x0DF0DE`：`1 → 1`；`0x0DEC44`/`0x0E0D9E`：`6 → 6`；
     `0x0DB8D0`：`0xD04B → 0xB`；`0x0E0F48`：`0xC04B → 0xB`；`0x0E3120`：`0x2B → 0xB`；
   - `0x088970`/`0x08A8C4`：`r5 = 0x40 + r6`（计算型，静态不约束低 4 位）。
4. **`0x0AC9AA` 上游门**：`0xAC992 ldi:8 #150,r12`（-106=`sys_pol_flg`）、
   `0xAC996 int #0x40`（`r5=6/r6=0x1000/r7=3`），`0xAC99E cmp #0,r4` +
   `0xAC9A0 bne:d → 0xAC9B0` 跳过；仅 `r4==0` 落入延迟槽后的
   `0xAC9A2 ldi:8 #7,r4` / `0xAC9A4 ldi:8 #36,r5` / `0xAC9A8 ldi:8 #233,r12` /
   `0xAC9AA int #0x40`（`sta_tsk(7,0x24)`）。
5. **下游链**：`0xA9B60 call 0xA9FDE`（`0xA9FDE` 内含 `0xAA160` `set_flg(6,0x80)`）
   → 返回 `0xA9B74` 清 `[0x456D7]=0`；Task4 `0x8C562 wai_flg(6,0x80,2)` →
   `0x8C5F4 chg_pri(4,1)` → `0x8C600 set_flg(1,0x8000)`；Task1 `0x8C79C wai_flg(1,0x8000,2)`。

## 3. 动态定向核验（`probe_r173_task7_flag6_80_stacd_gate.py`：**14 PASS / 0 FAIL**）

工件：`results/analysis/artifacts/r173_task7_flag6_80_stacd_gate/r173_task7_flag6_80_stacd_gate.json`。

底座沿用 R170：A 侧 g4b（`setflg-on-pc=0x81720` / `inject-on-pc=0x0ADEB6` 等既有默认关诊断）
+ `D300_A_D582=1` + `D300_A_DMA208=1` + `D300_A_DMA208_DELAY_US=20000`，B 侧
`D300_CF=1`/`D300_TIMER_TICK=1`；60 s × 10 运行（并发 4，全部 `phase=spi`/`error=None`，
`b_count=852–860`），唯一的差异组为 R159 桥接器默认关 `a_uart1_late_pairs=8`
（延迟 UART1 RX 注入）。未改 C/H、未新增环境变量、未写自然 RAM、未伪造 IRQ/flag。

- **D1（2/2 独立复现）**：`reg_pc=0xAA160` + `stw-addr=0x456D7`，`0xA9A8A` 依次写
  `0→1`、`0→4`，`0xA9B74` 依次清 `1→0`、`4→0`；`0xAA160` 命中
  `r0=4/r4=6/r5=0x80/r12=0xFFFFFFD0`，紧接 `0xA9B74` 清 `4→0`（两轮均 +194 步：
  3,162,752,100→3,162,752,294；3,128,835,252→3,128,835,446）。
- **D2**：`reg_pc=0x0AC9AA` 命中 `r4=7/r5=0x24/r12=0xFFFFFFE9`（step 3,192,580,093）。
- **D3**：`reg_pc=0x8193C` + `stw [0x456D7]` 命中 `r4=7/r5=0x11/r12=0xFFFFFFE9`
  （step 3,178,845,999），+377 步 `0xA9A8A` 写 `0→1`（step 3,178,846,376）。
- **D4**：`reg_pc=0xAA17A` 命中 `r0=1/r4=6/r5=0x100/r12=0xFFFFFFD0`，
  证实 `stacd=0x11` 经 `[0x456D7]=1` 置 `flag6 0x100` 而非 `0x80`。
- **D5**：`reg_pc=0x8C562` 在延迟 UART1 注入下命中 8 次（step 2.9358e10–2.9847e10，
  均 `r5=6/r6=0x80/r7=2/r12=0xFFFFFFD2`），无注入 0 次。
- **D6**：`reg_pc=0x8C600` 延迟注入 3 次（前两次开机 2,533,627,264 / 2,696,991,023，
  第 3 次 29,555,146,341，均 `r4=1/r5=0x8000`），无注入仅 2 次；
  `0x8C79C` 延迟注入命中 1 次（step 3,358,273,932，`r5=1/r6=0x8000/r7=2`）。

## 4. 边界与下一步

- **性质**：静态全镜像解码为独立一手取证；动态链在 R170/g4b + D582 + DMA208 诊断底座下
  自然发生（`0x0AC9AA`/`0xAA160`/`0x8193C`/`0xAA17A` 均无合成 flag/IRQ/poke），
  但底座本身含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6`，**不是自然双固件打通**；
  `a_uart1_late_pairs` 为 R159 桥接器延迟注入，仅用于暴露 `flag7 0x2000` 时序窗口。
- **仍开放**：`0x0AC9AA` 上游 `pol_flg(6,0x1000,3)` 返回 `r4==0` 的自然条件与
  `flag6 0x1000` 生产链；`0xAA160` 自然置 `flag6 0x80`（~3.16e9 步）到 Task4
  `0x8C562`（~2.94e10 步）之间 `flag6` 模式字的持久性/再武装未单独 stw 追踪；
  R159 延迟 UART1 字节的自然硬件等价源；2 处计算型 `sta_tsk(7,0x40+r6)` 的动态 `stacd`；
  B 侧 vec `0x18` 自然 tick 源、writer1 `0xADEE8`/`0xADFC2`、Task6 `0xA7FC6` 唤醒源。
- **已排除假设**：本轮排除了“Task7 `flag6 0x80` 写者全 0 / 缺自然写者”以及旧
  “`[0x456D7]` ∉ `{1,2,4,0xB}` 才置 `0x80`”的门控方向；也排除了“Task1 `0x8193C`
  的 `stacd=0x11` 能武装 `0x80`”（实测走 `0x100`）。
- 未跑全量 `gate_all.sh`；未改 C/H、默认 env 与硬件模型。
