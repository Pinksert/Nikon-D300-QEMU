# Round 175（P1 §1）：`0xAC930` 门控掩码纠正与 `[0x3FAF0/1]`/`[0x3F7A0/1]` 写者取证

## 1. 选点与结论摘要

承接 R174 留下的 `[0x3FAF1].bit1`/`[0x3FAF0].bit2`/`[0x3F7A1].bit8` 门字节自然源问题。
本轮以静态解码（含 QEMU 翻译器实现核对）+ R174 底座非扰动写监视（`stw`）
取得两项结论，并**纠正 R174 对门控方向与掩码位号的表述**：

| 项 | R174 表述 | R175 实证纠正 |
|---|---|---|
| 三处 `btsth` 掩码 | 读作 `.bit1`/`.bit2`/`.bit8` | `btsth` 的 `u4` 是高半字节**掩码** `(u4<<4)&0xFF`（QEMU `trans_btsth`、`emu/fr_emu.py`），实际为 `[0x3FAF1]&0x10`、`[0x3FAF0]&0x20`、`[0x3F7A1]&0x80` |
| 放行条件 | 模糊写作「经三字节汇入 `pol_flg`」 | `[0x3F7A1]&0x80 == 0` 时 `0xAC980 beq` 进入 `0xAC986 pol_flg(6,0x1000,3)`；若 `&0x80 != 0` 则 `0xAC982 brad` 跳过 `pol_flg`（延迟槽 `r4=1`，不放行）。`[0x3FAF1]&0x10 == 0` 时旁路 `[0x3FAF0]` 检查；仅在 `&0x10 != 0` 且 `[0x3FAF0]&0x20 != 0` 时提前不放行 |
| 门字节自然源 | 待查硬件源 | 60 s 底座下 `[0x3FAF0..0x3FAF1]` 仅开机 `0x80518` 写 `0→0`、恒 `0x00`；`[0x3F7A1]` 仅 `0x09BA34/3A/40/46/9A/9E` 写 `0→0`、恒 `0x00`；邻字节 `[0x3F7A0]` 由 `0x091A60`→`0x09B4DA`→`0x09B758` 活动写 `0→0x20→0xA0→0xA4`。三处门在底座下均取值 0，**不是外部硬件事件锁存阻塞** |

**核心结论**：`0xAC930` 的 `pol_flg` 分支在 R174 底座下无条件可达，真正决定
`0x0AC9AA sta_tsk(7,0x24)` 是否放行的是 `flag6 0x1000` 模式字（R174 已证
自然生产者 `0x08144E`/`0x0AA1EA`、清零点 `0xAC942`）与 `pol_flg` 的 AND+清位语义。
P1 剩余自然阻塞进一步收敛到 `flag6 0x80` 长窗持久性/再武装与
`flag7 0x2000` 自然硬件源（R159 延迟 UART1 注入等价源）。

## 2. 静态精确布尔式

1. **掩码语义**（`qemu-fr/target/fr/insns-impl.c`）：
   `trans_btsth` 调用 `fr_bit_test(ctx, a->ri, (uint32_t)((a->u4 << 4) & 0xFF))`，
   `trans_btstl` 用 `(uint32_t)a->u4`；`fr_bit_test` 仅读 1 字节并置 Z 标志，不修改内存。
   因此 `0xAC96E btsth #1`→`0x10`、`0xAC976 btsth #2`→`0x20`、`0xAC97E btsth #8`→`0x80`。
2. **分支链**：
   ```
   0xAC968 r4 = 0
   0xAC96A/0xAC96E  btsth #1, @[0x3FAF1]   ; mask 0x10
   0xAC970 beq → 0xAC97A                   ; 0x10 == 0 旁路 [0x3FAF0]
   0xAC972/0xAC976  btsth #2, @[0x3FAF0]   ; mask 0x20
   0xAC978 bne → 0xAC982                   ; 0x20 != 0 跳至延迟槽 r4=1，不放行
   0xAC97A/0xAC97E  btsth #8, @[0x3F7A1]   ; mask 0x80
   0xAC980 beq → 0xAC986                   ; 0x80 == 0 → pol_flg(6,0x1000,3)
   0xAC982 brad → 0xAC9A0（QEMU pc+4 基准），延迟槽 0xAC984 r4=1 → 不放行
   0xAC986..0xAC996  pol_flg(6,0x1000,3) → 0xAC99E cmp #0,r4 →
   0xAC9A0 bne:d → 0xAC9B2（返回 1）；r4==0 → 0xAC9A2/0xAC9AA sta_tsk(7,0x24)
   ```
   即进入 `pol_flg` 的必要条件为 `([0x3FAF1]&0x10 == 0) || ([0x3FAF0]&0x20 == 0)`，
   且 **`[0x3F7A1]&0x80 == 0`**。
3. **固件 RMW 写者**：FR 的 `bandh`/`bandl`/`borh`/`borl` 自身即读-改-写内存（`@Ri`），
   故写监视归因到这些 PC。`[0x3F7A1]` 邻域写者 `0x09BA34 bandh #0xD` /
   `0x09BA3A bandh #0xE` / `0x09BA40 bandl #0xD` / `0x09BA46 bandl #0xE` /
   `0x09BA9A bandl #7` / `0x09BA9E bandl #0xB`；`[0x3F7A0]` 写者 `0x091A60 borh #2` /
   `0x09B4DA borh #8` / `0x09B758 borl #4`；`[0x3FAF0]` 写者 `0x0907A2 bandl #0xD`。
   另 `0x08E2B4/B8/BE` 对 `[0x3F7A1]` 测 `0x80` 且仅 `borl #8`（低半字节 `0x08`），不改 `0x80`。
4. **INFO（只读 Oracle 差异）**：QEMU `trans_brad` 目标为 `pc_next + 2 + rel9*2`（即 `pc+4+rel9*2`），
   `0xAC982 brad rel9=13` 得 `0xAC9A0`；只读 Oracle `emu/fr_emu.py` 用 `pc+2+rel9*2` 得 `0xAC99E`，
   存在 2 字节常量偏差。QEMU 为唯一运行时，该差异不影响动态结论，记录供后续 Oracle 核对。

## 3. 动态定向核验（`probe_r175_ac930_gate_masks_writers.py`：**10 PASS / 0 FAIL**）

工件：`results/analysis/artifacts/r175_ac930_gate_masks_writers/r175_ac930_gate_masks_writers.json`。

底座沿用 R174（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
60 s × 4 运行（并发 4，全部 `phase=spi`/`error=None`，`b_count=854–905`），
未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

- **D1**：两次 `[0x3FAF0..0x3FAF1]` 写监视均仅 13,222 步 `0x80518` 写 `0→0`，两字节全窗恒 `0x00`。
- **D2**：在此恒 0 条件下 `0xAC9AA`（step 3,136,227,309，`r4=7/r5=0x24`）与
  `0x8C500`（step 3,193,382,740，`r12=0xAC930`）均自然命中。
- **D3**：两次 `[0x3F7A0..0x3F7A1]` 写监视中 `[0x3F7A1]` 仅 6 次 `0→0`
  （`0x09BA34/3A/40/46/9A/9E`），恒 `0x00` → `[0x3F7A1]&0x80 == 0` 恒成立。
- **D4**：邻字节 `[0x3F7A0]` 由 `0x091A60`→`0x09B4DA`→`0x09B758` 写 `0→0x20→0xA0→0xA4`
  （step 3,121,982,471 / 3,121,983,050 / 3,121,983,137），与 `[0x3F7A1]` 恒 0 分离。
- **D5**：`0xAC996 pol_flg(6,0x1000,3)`（step 3,121,989,118，`r5=6/r6=0x1000/r7=3/r12=-106`）
  与 `0xAC9AA`（step 3,322,020,349）在门字节恒 0 下自然命中。

## 4. 边界与下一步

- **性质**：静态分支/掩码/写者解码与 QEMU 翻译器实现互证；动态写监视为非扰动一手观测，
  但底座含 g4b 诊断（`setflg-on-pc=0x81720`、`inject-on-pc=0x0ADEB6`），**不是自然双固件打通**。
- **仍开放**：`flag6 0x80` 在 ~3.16e9→~2.94e10 步长窗的持久性/再武装（本轮与 R174 已确认
  `0xAC942 clr_flg(6,0xFFFFFF7F)` 清除 bit7（R176 纠正），但尚无逐次模式字追踪）；
  `flag7 0x2000` 自然硬件等价源（当前仅 R159 延迟 UART1 注入可达）；
  `[0x3F7A0]` 活动写 `0→0xA4` 与 `[0x3F7A1]` 恒 0 的上游语义；
  B 侧 vec `0x18` 自然 tick 源、writer1 `0xADEE8`/`0xADFC2`、Task6 `0xA7FC6` 唤醒源。
- **已排除假设**：本轮排除“三处门字节为自然硬件事件锁存阻塞 `sta_tsk(7,0x24)`”以及
  R174 的位号解读（`.bit1/.bit2/.bit8`）；并确认 `[0x3FAF0/1]` 与 `[0x3F7A1]` 在底座下恒 0。
- 已同步纠正 `KNOWN_ISSUES.md` 与 [`r174_flag6_1000_producer_gate.md`](r174_flag6_1000_producer_gate.md) 中的门控表述。
- 未跑全量 `gate_all.sh`；未改 C/H、默认 env 与硬件模型。
