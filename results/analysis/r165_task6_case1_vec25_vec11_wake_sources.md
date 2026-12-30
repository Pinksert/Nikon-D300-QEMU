# Round 165：A 侧 Task6 case1 `0xA7FC6` 唤醒候选——vec `0x25` / vec `0x11` 回调槽注册与反事实验证

**探针**：`qemu-fr/tools/probe_r165_task6_case1_vec25_vec11_wake_sources.py`（静态 7 + 动态 7 + 汇总 1 = **15 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r165_task6_case1_vec25_vec11_wake_sources/r165_task6_case1_vec25_vec11_wake_sources.json`
**改动文件**：无 C/H 改动（纯只读取证 + 既有默认关诊断反事实；默认路径逐字节零改动）。新增探针、报告与工件，并同步六份状态文档。
**一手依据**：`docs/d300-open-source-references.md` §1 第一梯队 Infineon FR60 MB91470/480 硬件手册 Ch.6/Ch.24/Ch.15 中断向量与槽位分发语义、TOPPERS/ASP µITRON 事件标志等待语义（`wai_flg` 位掩码/等待模式），以及同 CPU 家族 FR80 MB91610 手册 Ch.24 UART/定时器中断章节；外部来源仅作中断向量表/事件标志语义参照，不引入新模型假设。

## §1 背景与选点

R162 已确认自然运行中 Task6 由 Task1 的启动定时链以 `stacd=1` 启动（`0x822A2 sta_tsk(6,1)`），并非 `stacd=2` 的 case2 路径；R160/161 进一步证明去掉 `setflg-on-pc=0x81720` 诊断后 Task6 进入 case1 分支并阻塞在 **`0xA7FC6 wai_flg(4,0x780,2)`**。因此本轮针对 P1「A 侧 Task6 case1 `0xA7FC6` 自然唤醒源」这一子缺口，完整核查 `flag4 0x780` 等待的两个候选回调槽 `vec 0x25`（`[0x3F07C]`）与 `vec 0x11`（`[0x3F020]`）的注册、写者、默认事件源与反事实证明。

本轮不修改 QEMU 设备模型、不新增环境变量、不写 RAM；仅以既有 `reglog` / `stw` 与 `D300_TIMER2_VEC` 定时器诊断开关做对照。

## §2 静态检查（7/7 PASS）

| 编号 | 结论 |
|---|---|
| S1 | Task6 `0xA7F52 call 0xA81A6`；`0xA81A6` 在 `0xA8218/1C/20` 写 `[0x3F07C]=0xA93AE`（vec `0x25` 槽），在 `0xA8222/26/2A` 写 `[0x3F020]=0xA9560`（vec `0x11` 槽） |
| S2 | 向量表 `[0xFFF68]=0x80DDA`（vec `0x25` ISR，从 `[0x3F07C]` 取回调并在 `0x80DF0 call`）、`[0xFFFB8]=0x809F0`（vec `0x11` ISR，从 `[0x3F020]` 取回调并在 `0x80A0C call`） |
| S3 | `0xA93AE` 含 4 个 `flag4` 写者：`set_flg(4,0x400)`@`0xA93FA`/`0xA9444`、`set_flg(4,0x80)`@`0xA9474`/`0xA953E`（均 `r4=4`、`r12=0xD0`、`int #0x40`） |
| S4 | vec `0x11` 初始 handler `0xA9560` 全程无 `set_flg`（仅清 `[0x3F0E4]`/`[0x3F020]`，内部调用 `0xA940E` 恢复槽）；`0xA963A` 清 `[0x3F020]` 后 `set_flg(4,0x200)`@`0xA9652` |
| S5 | Task6 `0x80` 分支（`0xA8022`）装 `[0x3F0E4]=0xA9616`（`0xA80E8..0xA80F0`）与 `[0x3F020]=0xA963A`（`0xA8108..0xA810C`）；`0xA9616` 清槽后 `set_flg(4,0x200)`@`0xA9636` |
| S6 | QEMU/bridge 默认 A 侧 IRQ 源清单：tick `0x2B`、tick2 `0x13`、RLT `0x19`、UART1 `0x23`、UART3_RX `0x24`、D582 `0x1D`、D592 `0x1E`、DMA208 `0x21`，均非 `0x11`/`0x25` |
| S7 | `0xA93AE` 全镜像唯一立即数引用 = `0xA8218`（Task6 注册）；`0xA9560` 引用 = `0xA8222`（Task6 注册）与 `0xA940E`（`0xA93AE` 内恢复 `[0x3F020]`） |

## §3 动态对照（17 个 90 s 运行，并发 6；g4b 配置 + `D300_A_D582=1` 且剔除 `setflg-on-pc/id/bits`；全部 `phase=spi`/`error=None`）

- **D0**：17 个运行全部 `phase=spi`、`error=None`（7 baseline reglog + 2 stw + 5 反事实 vec `0x25` + 3 反事实 vec `0x11`）。
- **D1**：baseline `0xA7F52=1`、`0xA7FC6=1`、`0xA7FC8=0` → Task6 确实完成槽注册并阻塞在 `0xA7FC6 wai_flg(4,0x780,2)`。
- **D2**：baseline 90 s 内 `0x80DDA=0`、`0x809F0=0`、`0xA93AE=0`、`0xA9560=0` → 自然运行无 vec `0x25`/vec `0x11` 受理，也无对应回调执行。
- **D3**：`stw [0x3F07C]` 唯一非零写者 = `0xA8220`（`0→0xA93AE`，step 128,180,251）、`stw [0x3F020]` 唯一非零写者 = `0xA822A`（`0→0xA9560`，step 124,528,412）；两者开机前另有 `0x80518` 的 `0→0` 零写，baseline 此后无清除写者（槽保持已注册）。
- **D4**：反事实 `D300_TIMER2_VEC=0x25`（`D300_TIMER2_MS=6000, MAX=1, LVL=0x10`）单次注入下 `0x80DDA=1`、`0xA93AE=1`、`0xA9444=1`，`0xA9444` 现场 `r4=4/r5=0x400/r12=0xFFFFFFD0` → ISR 槽调用进入 `0xA93AE` 的 `set_flg(4,0x400)` 分支。
- **D5**：vec `0x25` 注入下 `0xA9474=0`（未走 `0x80` 分支），`0xA7FC8=1` 且现场 `r5=4/r6=0x780/r7=2`（`wai_flg` 返回现场）→ `flag4 0x400` 唤醒 `0xA7FC6`，Task6 离开 `0x780` 等待；baseline 同 PC 为 0。
- **D6**：反事实 `D300_TIMER2_VEC=0x11` 单次注入下 `0x809F0=1`、`0xA9560=1`、`0xA7FC8=0` → vec `0x11` 初始 handler `0xA9560` 被执行但不置 `flag4 0x200`，Task6 仍不离开等待。

## §4 结论边界与下一步

- **结论**：Task6 case1 的 `0xA7FC6 wai_flg(4,0x780,2)` 在 `vec 0x25` 事件到达时可由 `0xA93AE` 的 `0xA9444 set_flg(4,0x400)` 自然唤醒（`0xA7FC8` 返回，`r6=0x780`），而 `vec 0x11` 的初始 handler `0xA9560` 本身不置位、不能唤醒该等待。自然 90 s 窗口内两个向量都没有事件到达（`0x80DDA`/`0x809F0` 均 0），槽在 Task6 注册后一直保持 `0xA93AE`/`0xA9560`。
- **边界**：`D300_TIMER2_VEC=0x25`/`0x11` 是显式定时器诊断注入（单次虚拟定时器事件），不是自然外设事件源；本轮未改 QEMU 模型，未新增/修改默认开关，未写自然 RAM，故不代表双固件联动已自然打通；`0x11`/`0x25` 的真实器件中断源仍未定位。该结果仅证明「若硬件送来这两个向量之一，固件侧路径可达/不可达」，并把 `flag4 0x780` 的下一个自然事件源目标收敛到 vec `0x25`（而非 vec `0x11`）。未跑全量 `gate_all.sh`。
- **下一步**：定位 vec `0x25` 的外设/器件源（或判断其是否由 B 侧命令/事件经已建模外设链产生）；同时继续检查 `0x8C712` 第二次等待与 Task4 `0x8EB7A` 门链（R155/R158/R159 遗留）。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r165_task6_case1_vec25_vec11_wake_sources.py  # 15 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
bash qemu-fr/tools/wsl_build.sh
```