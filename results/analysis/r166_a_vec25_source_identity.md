# Round 166：A 侧 vec `0x25` 来源收敛——ICR21=0x1A、Task6 软件队列消费端与 B 侧显示完成模型排除

**探针**：`qemu-fr/tools/probe_r166_a_vec25_source_identity.py`（静态 7 + 动态 6 + 汇总 1 = **14 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r166_a_vec25_source_identity/r166_a_vec25_source_identity.json`
**改动文件**：无 C/H 改动（只读取证 + 既有默认关诊断反事实；默认路径逐字节零改动）。新增探针、报告与工件，并同步六份状态文档。
**一手依据**：`docs/d300-open-source-references.md` §1 第一梯队 FR60 MB91460/91470/480 硬件手册 Ch.6/Ch.24（ICR00–ICR63 与向量级别）、FR80 MB91610 Hardware Manual Ch.24（UART 中断向量/用户外设中断），以及同仓库 B 侧 `ac50_vec25_natural_entry.md`（B 侧 vec 0x25 显示完成事件，0x042AD2）；TOPPERS/ASP µITRON 事件标志/任务队列语义仅作 `wai_flg`/`set_flg` 对照。

## §1 背景与选点

R165 已证明 A 侧 Task6 case1 的 `0xA7FC6 wai_flg(4,0x780,2)` 可由 vec `0x25` 槽回调 `0xA93AE` 的 `0xA9444 set_flg(4,0x400)` 唤醒，但 QEMU/bridge 默认 A 侧 IRQ 源不含 `0x25`。本轮继续追查 vec `0x25` 的来源：核对 A 固件 ICR 表、向量表与 A/B 同号向量差异、槽回调的访存性质，以及既有默认关 `D300_DISP_DONE_IRQ` 模型是否可能为 A 产生 vec `0x25`。

## §2 静态检查（7/7 PASS）

| 编号 | 结论 |
|---|---|
| S1 | A 固件 0x801F0 起展开初始化 **48 个 ICR（0x440..0x46F，vec 0x10..0x3F）**，0x470..0x47F 未写保持复位；ICR21(`0x455`, vec `0x25`)=`0x1A`，与 UART1 vec `0x23`(`0x453`)=`0x1A`、UART3 vec `0x24`(`0x454`)=`0x1A` 同级，`0x448`(vec18)=`0x1A`，vec `0x27`(`0x457`)=`0x1F` 禁用 |
| S2 | A3000111 vec `0x25` 槽 `[0xFFF68]=0x80DDA`（在 `0x80DE2 ldi 0x3F07C` 取槽、`0x80DF0 call`）；B3000111 同号槽 `[0xEFF68]=0x042AD2`（B 显示/OSD/EDMA 状态 ISR）——**A/B 同号不同源** |
| S3 | `0xA93AE` 全程无外设 MMIO 立即数（无 `0x60..0x9F` UART、无 `0x400xxxxx` 窗口）；立即数只落在 A 低页 `[0x560]`、Task6 队列 `0x4561C..0x45658`、槽 `0x3F0E4/0x3F020`、syscall 参数与代码目标 |
| S4 | 全 A 镜像 `ldi:20` 引用 `0x560` 恰 5 处：`0xA81A8/0xA8274/0xA92F4/0xA93B8/0xA9560` |
| S5 | `0xA81A6` 注册路径在 `0xA822C/A822E` 写 `[0x560]=0x80`（`ldi #0x80`+`stb @r4`），在 `0xA8230/A8234` 写 `[0x561]=0x00` |
| S6 | `0xA93AE` 在 `0xA93E2 ldub @r5`（`r5=0x560`）→`0xA93E4 ldi #0xEF`→`0xA93E6 and`（清 bit4=`0x10`）→`0xA93E8 stb @r5`→`0xA93EA btstl #8`（测 bit3） |
| S7 | `d300_add_dispdone` 只在 `d300_b_init` 之后的源码行调用（`a_init < b_init < call`），A 侧初始化不建 `0x40060000` 显示完成模型 |

## §3 动态对照（5 个 90 s 运行并行，并发 5；g4b 配置 + `D300_A_D582=1` 且剔除 `setflg-on-pc/id/bits`；全部 `phase=spi`/`error=None`）

- **D0**：5 个运行全部 `phase=spi`、`error=None`。
- **D1**：baseline `reglog 0x80DDA=0`；`stw [0x560..0x561]` 去重后仅两条写：`0xA822E` 写 `[0x560]=0x80`、`0xA8234` 写 `[0x561]=0x00`；无 bit4(`0x10`) 置位。
- **D2**：baseline `0x80DDA=0`；`stw [0x4561C..+8]` 13 条事件全部为 Task6 初始化字段：`0xA6FE0`→`[0x4561F]=0x10`、`0xA7A82`→`[0x45622]=0x1`、`0xA7A8E`→`[0x45623]=0x7`，其余为零写；`[0x4561D]` 仅有初始化零写、无任何非零写，无 vec25 消费动作。
- **D3**：`D300_TIMER2_VEC=0x25` 单次诊断注入下 `0x80DDA=1`；`stw [0x560..0x561]` 与 baseline 完全一致（`0xA93AE` 以 `0x80 & 0xEF = 0x80` 写回不改值）→ vec25 入口消费 `[0x560]` 但不制造 bit4。
- **D4**：vec25 注入后 `stw [0x4561C..+8]` 在 baseline 13 条初始化事件之外恰新增 3 条消费写：`0xA829C` `[0x4561D] 0→0x10`、`0xA82C4` `[0x4561D] 0x10→0`、`0xA9982` `[0x4561F] 0x10→0x10`。
- **D5**：A 侧显式 `D300_DISP_DONE_IRQ=1 + D300_DISP_DONE_LOG=1` 90 s：`0x80DDA=0`，`FR-DISPDONE`/`vec=0x25`/`vec=0x27` 日志 0 行 → B 侧显示完成模型不为 A 产生 vec25。

## §4 结论边界与下一步

- **结论**：A 侧 vec `0x25` 在固件中按普通用户外设中断配置（ICR21=0x1A，级别 26，与相邻 UART1/3 同级），但 A 固件向量表 `0x80DDA` 与 B 侧同号显示 ISR `0x042AD2` 是两条独立路径；A 槽回调 `0xA93AE` 不读写任何设备 MMIO，只消费 `[0x560]`/Task6 队列 `0x4561C..0x45658` 并发 `set_flg(4,0x400)`。现有默认关 `D300_DISP_DONE_IRQ` 仅接在 `d300_b_init`，在 A 侧打开也 0 vec25。因此 A vec `0x25` 不是 B 侧显示完成模型，也不属于当前已建模的 A 侧 UART1/3、D582、D592、DMA208、RLT50、TICK/TICK2、DISPATCH 等源。
- **边界**：本轮未改 C/H、未新增默认开关、未写自然 RAM；`D300_TIMER2_VEC=0x25` 为显式定时器诊断注入，非 A vec `0x25` 自然器件源，不代表自然双固件联动打通；A vec `0x25` 真实硬件源仍未定位。未跑全量 `gate_all.sh`。
- **下一步**：继续沿 A 低页 `[0x560]`/Task6 队列 `0x4561C..` 的生产者（`0xA92F4`/`0xA8274` 两条注册/清理路径与动态写入者）及 A 未建模外设中断线定位 vec `0x25` 源；另一并行主线是 Task4 `0x8EB7A` 的 flag7 `0x2000` 三个静态写者（`0x8E954/0x8ECFE/0x8ED3C`）与 G4b 自然门链。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r166_a_vec25_source_identity.py  # 14 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
bash qemu-fr/tools/wsl_build.sh
```