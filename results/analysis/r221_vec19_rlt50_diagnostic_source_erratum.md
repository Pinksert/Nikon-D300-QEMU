# Round 221（P1 §1）：vec `0x19` 触发源归因与 R220「自然命中」措辞勘误

- **日期**：2026-12-30
- **性质**：纯只读取证（仅切换诊断模型开关做对照，不改 C/H、不写自然 RAM、不伪造 IRQ/flag），P1 仍 OPEN
- **探针**：`qemu-fr/tools/probe_r221_vec19_rlt50_diagnostic_source_erratum.py`（**6 PASS / 0 FAIL**）
- **工件**：`results/analysis/artifacts/r221_vec19_rlt50_diagnostic_source_erratum/r221_vec19_rlt50_diagnostic_source_erratum.json`
- **承接**：R220 共享槽 `[0x3F040]` 与 `0xAD430` 窗口互斥闭包

## 1. 选点与勘误要点

R220 将桥接纯底座下 78 次 vec `0x19` ISR `0x080B78` 记为「自然命中」。本轮查明这 78 次中断**全部由桥接器默认开启的诊断 RLT50 模型以 500 ms 固定周期合成**，不是固件/真机自然事件。因此 R220 的窗口交叉统计结论仍成立，但「自然」限定须作废：在当前底座下，`0xAD430`（含 `0xADFC2 set_flg(1,0x4000)`）没有自然 vec `0x19` 源。

## 2. 静态证据

| 位置 | 事实 |
|---|---|
| `qemu-fr/tools/d300_ab_bridge.py:854` | A 侧默认环境硬编码 `D300_A_RLT50="1"`、`D300_A_RLT50_DELAY_US="500000"`（500 ms）；`watch_a` 可覆盖 |
| `qemu-fr/hw/fr/nikon_d300.c:393,419,475,495,713` | RLT50 `0x0050..0x0057` 模型，`s->vec` 默认 `0x19`、`s->level=0x10`，到期经 `fr_request_irq(s->env,s->vec,s->level)` 投递并打 `FR-A-RLT50: TMRLR=... fire #N → vec=0x19` |
| A 向量表 `0xFFF98` | 全 256 项中 `0x19 → 0x080B78` 唯一；`0x080B78` 全镜像 0 处直接 call/分支引用，仅能由该中断向量到达 |
| ICR `[0x449]` | `0x1A` 使能（R220） |

## 3. 定向动态对照（40 s RLT50 开 vs 关 + 5 s 对照）

| 指标 | RLT50 开（R220/桥接默认） | `watch_a` 关 `D300_A_RLT50=0` | 5 s RLT50 开 |
|---|---|---|---|
| `FR-A-RLT50 ... fire → vec=0x19` | **79** | **0** | **9** |
| `FR: 受理中断 vec=0x19 -> 0x080B78` | **79** | **0** | **9** |
| `0x080B92` reglog | **79** | **0** | **9** |
| `0xAD430` / `0xADFC2` reglog | 0 / 0 | 0 / 0 | 0 / 0 |
| `[0x3F040]` 写入次数 / 值集 | 465 / `{0,0xACAFE,0xAD430,0xAD4F4}` | 11 / `{0,0xACAFE}` | 339 / `{0,0xACAFE,0xAD430}` |
| `0xAD430` 窗口数 / 窗内 ISR | 175 / **0** | 0 / 0 | 153 / **0** |
| B→A 流量 `b_count` | 331 | **9** | 177 |

三组均 `phase=spi`/`error=None` 且 40 s 两组自然触发 FRT_BE vec `0x3E`。关闭 RLT50 后 vec `0x19` 与 `0xAD430`/`0xADFC2` 全部归零，同时 A↔B 流量由 331 跌至 9，说明桥接默认诊断 RLT50 同时承担了驱动 A 侧周期事件的作用。

## 4. 结论与边界

R220 的共享槽窗口互斥机制得以保留，但其 78 次 vec `0x19` 计数应改称「桥接默认诊断 RLT50（500 ms）产生的合成中断」。真实 FR 16-bit Reload Timer ch.0 的输入频率/周期（KI#191，`[0x48]=TMRLR0`、`[0x4E]=TMCSR0`）仍未证，真机是否以此频率触发 vec `0x19` 并让 `0xAD430` 与 `0xACAFE`/`0xAD4F4` 窗口重合亦未证。不外推、不伪造 IRQ/flag，P1 仍 OPEN；未跑全量 `gate_all.sh`。
