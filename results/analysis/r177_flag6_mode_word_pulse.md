# Round 177（P1 §1）：`flag6` 模式字 `0x45C90` 单运行脉冲序列与内核写点归属

## 1. 选点与结论摘要

承接 R176 遗留的“`0xAC942` 清除 `flag6 0x80` 后 `0xAA160` 重武装脉冲与
`0x8C562` 等待窗口的**同运行内时序**”。R176 只能跨运行比较步数，且两次采集中
`0xAC942` 与 `0xAA160` 先后关系相反。本轮用 RealOS Oracle 一手定位的
flag6 控制块（`results/frbox/realos-objects.txt`：flag6 CB `0x045C88`，
`+0x08` 位模式字 **`0x045C90`**，初值 `0x00001000`）做单运行非扰动写监视
（`stw-addr=0x45C90, stw-len=4`），同时 `reglog` 采样应用侧调用点，直接闭合脉冲序列：

| 内核写点 | 解码 | 归属 |
|---|---|---|
| `0xFED42 st disp10=2,r5` | `r5 = old \| pattern` 写回 `+0x08` | `set_flg` / 等待释放 OR 置位 |
| `0xFEDD6 st disp10=2,r5` | `r5 = old & clrptn` 写回 `+0x08` | `clr_flg` 保留掩码（与 `0xAC942` reglog 近邻 +49 步） |
| `0xFEE48` / `0xFEEA4 st disp10=2,r9(r9=0)` | 模式字整体清零 | `pol_flg`/`wai_flg` 的 TA_CLR（mode&1），与 `0xAC996 pol_flg(6,0x1000,3)` 近邻 +151/+102 步 |

**核心结论**：

1. 单运行内 `flag6` 模式字 `0x45C90` 的完整演化捕获为 15 条核心写（另有 3 条 BSS 清 0），
   开机 `0 → 0x1000`（`0x08144E`）→ 两轮 `0xFEDD6`（clr 保留掩码，bit7 与 bit12 均未变时呈等值写）
   与 `0xFEE48`/`0xFEEA4` TA_CLR 整体清零 → `0 → 0x200 → 0x300 → 0x1300`
   → **bit7 置位 `0x200 → 0x280`**（`0xAA160 set_flg(6,0x80)`，reglog 命中后 +49 步）
   → `0x280 → 0x1280`（`0x0AA1EA set_flg(6,0x1000)`，+157 步）。
2. **`flag6 0x80` 的清除来源需补充**：R176 所述“全镜像唯一清除者 `0xAC942`”仅对
   `clr_flg` 服务成立；内核 TA_CLR（`0xFEE48`/`0xFEEA4`，`pol_flg`/`wai_flg` 的 mode&1）
   也会整体清零模式字（若 bit7 已置位则一并清除）。
3. **长窗持久性得到同运行一手解释**：实测两次 `0xFEDD6` 与两次 TA_CLR 清零
   均发生在 bit7 置位（`0x200→0x280`）之前，bit7 置位后仅追加 `0x1000`
   （`0x280→0x1280`）而**无 bit7 清除**，故 `flag6 0x80` 自 ~4.6398e9 /
   ~4.6705e9 步起持续保持到 60 s 运行结束。P1 剩余自然阻塞仍为 Task4
   `0x8C562` 所需的 `flag7 0x2000` 自然硬件源（当前仅 R159 延迟 UART1 注入可达）。

## 2. 静态核验

- **S1**：`results/frbox/realos-objects.txt` §3 一手表给出 flag6 CB `0x045C88`、
  `+0x08` 位模式 `0x00001000`、回指 `0x000FE1D4`；模式字地址 `0x045C88 + 8 = 0x045C90`。
- **S2**：A 固件内核写点 `0xFED42` / `0xFEDD6`（`st disp10=2,ri=5`）与
  `0xFEE48` / `0xFEEA4`（`st disp10=2,ri=9`）解码一致。

## 3. 动态定向核验（`probe_r177_flag6_mode_word_pulse.py`：**8 PASS / 0 FAIL**）

工件：`results/analysis/artifacts/r177_flag6_mode_word_pulse/r177_flag6_mode_word_pulse.json`。

底座沿用 R173–R176（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
60 s × 2 运行（并发 2，全部 `phase=spi`/`error=None`，`b_count=856–858`），
未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

- **D1/D2（同运行脉冲与持久性）**：两次运行均完整捕获 `0→0x1000`（step 44,423）、
  `0xFEE48 0x1000→0`、`0xFEEA4 0x1300→0`、`0xFED42 0x200→0x280`（唯一 bit7 置位）、
  `0xFED42 0x280→0x1280`，且 bit7 置位发生在全部清零写之后、之后 0 次 bit7 清除。
- **D3（clr_flg 归属）**：`pulse_clr` 的 `0xAC942` reglog 命中
  （step 4,636,663,868，`r4=6/r5=0xFFFFFF7F/r12=0xFFFFFFD1`）后 +49 步
  `0xFEDD6 0x1300→0x1300`、+151 步 `0xFEEA4 0x1300→0`。
- **D4（set_flg 归属）**：`pulse_set` 的 `0xAA160` reglog 命中
  （step 4,670,539,323，`r4=6/r5=0x80/r12=0xFFFFFFD0`）后 +49 步
  `0xFED42 0x200→0x280`、+157 步 `0xFED42 0x280→0x1280`。

## 4. 边界与下一步

- **性质**：Oracle 控制块地址与内核写点静态互证；动态 `stw` 为非扰动一手观测，
  底座含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6`，**不是自然双固件打通**。
- **已同步纠正/深化**：`KNOWN_ISSUES.md` 与 R176 报告中关于“唯一清除者”的口径补充
  TA_CLR 整体清零路径，并用同运行位模式字序列解释 `flag6 0x80` 长窗持久性。
- **仍开放**：`0x8C562 wai_flg(6,0x80,2)` 在 `flag6 0x80` 已持续为 1 的长窗内
  仍只在 R159 延迟 UART1 注入下到达的原因（需查 Task4 激活路径 `0x8C524/0x8C528`
  与 `0x8EB7A wai_flg(7,0x2000,2)` 前置门槛的自然时序）；`flag7 0x2000` 自然硬件源；
  B 侧 vec `0x18` 自然 tick 源、writer1 `0xADEE8`/`0xADFC2`、Task6 `0xA7FC6` 唤醒源。
- 未跑全量 `gate_all.sh`；未改 C/H、默认 env 与硬件模型。
