# Round 176（P1 §1）：`clr_flg` 保留掩码语义纠正与 `flag6 0x80` 清除/重武装脉冲

## 1. 选点与结论摘要

承接 R173–R175 的“`flag6 0x80` 长窗持久性/再武装”缺口。核对 QEMU
`qemu-fr/target/fr/d300_itron_flg.c` 后发现 **R174/R175 与 `KNOWN_ISSUES.md`
存在一处 `clr_flg` 掩码语义写反的错误**，本轮予以纠正并给出全镜像唯一性证明：

| 项 | R174/R175 旧表述（错误） | R176 实证纠正 |
|---|---|---|
| `clr_flg(6, clrptn)` 语义 | 把 `clrptn` 当作“要清除的位” | `d300_itron_flg_clr` 为 `flg & clrptn`（**保留掩码**：1 保留、0 清除），而 `set_flg` 为 `flg \| setptn` |
| `0xAC942 clr_flg(6,0xFFFFFF7F)` | “清 bit12 保留 bit7=`0x80`” | **清除 `flag6 0x80`（bit7）、保留 bit12=`0x1000`** 及其余位；它是全镜像 `clr_flg` 服务中唯一清除 `flag6 0x80` 的站点（R177 补充：内核 TA_CLR 整体清零亦可清除已置的 bit7） |

全镜像一手统计（svc `-48`=`set_flg`、svc `-47`=`clr_flg`，r4=6）：

| 位 | 置位站点 | 清除站点 |
|---|---|---|
| `0x80`（bit7） | 恰 2 处：`0xAA160`、`0xAC476`（R173 Task7 `[0x456D7]==4` 四路分派） | `clr_flg` 恰 1 处：`0xAC942`（Task4 两次调用 `0xAC930` 的入口）；另 TA_CLR 可整体清零（R177） |
| `0x1000`（bit12） | 恰 4 处：`0x08144E`、`0x0AA1EA`、`0x0AC4EA`、`0x0AC51A`（R174） | 恰 3 处：`0x088962`/`0x08A8B6`（mask `0xDF`）、`0x0AB1F2`（mask `0xFE`） |

**核心结论**：P1 的“`flag6 0x80` 持久性”实为**清除→重武装脉冲窗口的竞争**：
Task4 在 `0x8C500`/`0x8C586` 调用 `0xAC930` 时，`0xAC942` 清掉 `flag6 0x80`；
此后必须由 Task7 `0xAA160`（或 `0xAC476`）重新置 `0x80`，Task4
`0x8C562 wai_flg(6,0x80,2)` 才可能返回并执行 `0x8C600 set_flg(1,0x8000)`。
而 Task7 的再武装需 `0xAC996 pol_flg(6,0x1000,3)`（RealOS OR 等待 + 满足时清
`waiptn` 位，返回 `r4==0` 表示条件满足）在 `flag6 0x1000` 由 `0x08144E`/
`0x0AA1EA` 再次置位后成功。`flag6 0x1000` 的三处清除者在 60 s 底座下均 0 命中，
故 `0x1000` 的重复置位主要与 `pol_flg` 的 TA_CLR 消费及 `0xAC942` 保留 bit12 有关。

## 2. 动态定向核验（`probe_r176_flag6_80_clear_rearm_pulse.py`：**10 PASS / 0 FAIL**）

工件：`results/analysis/artifacts/r176_flag6_80_clear_rearm_pulse/r176_flag6_80_clear_rearm_pulse.json`。

底座沿用 R173–R175（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
60 s × 8 运行（并发 4，全部 `phase=spi`/`error=None`，`b_count=846–867`），
未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

- **D1**：唯一清除者 `0xAC942` 命中 1 次（step 3,080,441,087，
  `r4=6/r5=0xFFFFFF7F/r12=0xFFFFFFD1`）。
- **D2**：`0xAA160 set_flg(6,0x80)` 命中 1 次（step 3,021,283,586，
  `r4=6/r5=0x80/r12=0xFFFFFFD0`）。
- **D3**：第二写者 `0xAC476`、Task4 等待 `0x8C562` 与三处 `0x1000` 清除者
  （`0x088962`/`0x08A8B6`/`0x0AB1F2`）均 0 命中。
- **D4**：`0x8C600 set_flg(1,0x8000)` 开机自然命中 2 次（step 2,414,450,965 /
  2,620,317,912，均 `r4=1/r5=0x8000`）。

**跨运行顺序波动（INFO）**：预备采集轮中 `0xAC942`（step 3,123,101,743）
在 `0xAA160`（step 3,127,184,875）之前 +4,083,132 步；正式轮中顺序相反，
`0xAA160`（3,021,283,586）在 `0xAC942`（3,080,441,087）之前。因此清除与重武装
的先后关系随任务调度变化，正是 `0x8C562` 等待窗口不稳定的直接原因，
不应把单次跨运行步数顺序当作固定不变量。

## 3. 边界与下一步

- **性质**：静态语义与全镜像唯一性由 QEMU 源码 + 指令解码互证；动态为 R173–R175
  诊断底座下的非扰动 `reglog` 采样，底座含 `setflg-on-pc=0x81720` 与
  `inject-on-pc=0x0ADEB6`，**不是自然双固件打通**。
- **已同步纠正**：`KNOWN_ISSUES.md`、`README.md` / `README.en.md`、
  `results/analysis/README.md`、`docs/progress-log.md` 及 R174/R175 报告中
  所有“清 bit12 保留 bit7”的反向表述。
- **仍开放**：`0x8C562` 所需 `flag6 0x80` 在 `0xAC942` 清除后的自然重武装时序
  （需在同一运行内同时观察 `0xAC942` 与 `0xAA160` 的相对顺序与 `flag6` 模式字）；
  `flag7 0x2000` 自然硬件等价源（当前仅 R159 延迟 UART1 注入可达，R158 已闭环
  三槽回调触发条件）；B 侧 vec `0x18` 自然 tick 源、writer1 `0xADEE8`/`0xADFC2`、
  Task6 `0xA7FC6` 唤醒源。
- **已排除假设**：本轮排除“`0xAC942` 保留 `flag6 0x80`”以及“`0x80` 存在多处
  清除者”的旧理解；确认 `flag6 0x80` 清除源唯一且三处 `0x1000` 清除者在底座下未触发。
- 未跑全量 `gate_all.sh`；未改 C/H、默认 env 与硬件模型。
