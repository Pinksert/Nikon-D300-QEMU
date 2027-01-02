# Round 327：FRT_BE vec 0x3E 双回调槽 `[0x3F0E0]`/`[0x3F0E4]` 区分与 R208 槽位误读纠正（只读）

基线：`Pinksert/Nikon-D300-QEMU` main @ `102043ee`（Round 326 后）。
方法：`emu/fr_dis.py`/`emu/fr_emu.py` 静态解码 + 既有默认关诊断（g4b，仅作对照）+ 只读 reglog/watch；**未改 C/H、未新增环境变量、未注入 RAM/flag/IRQ/帧，不宣称自然打通或 A↔B 已闭环**。

## 1. 选点与一手规格依据

承接 R326 对 `[0x3F050]`/`0xAE08A` 上游链的纠正与 R208 的 FRT_BE 接入记录，复核 vec `0x3E` ISR `0x8129C` 的两段回调槽分派。一手规格依据：

- Infineon FR60/FR80 硬件手册（[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队）：EIT 向量表、中断请求/优先级、FR 位操作与 `ld/st` 大端语义；回调槽是固件表项（非硬件寄存器），其组织与调用遵循 FR 指令流。
- TOPPERS/ASP µITRON 语义：回调/任务唤醒入口的显式函数指针与状态机控制流。

## 2. 静态与纯函数（S1–S5 PASS）

- **S1（全 ROM ldi:20 扫描）**：`0xAE08A` 恰 6 处引用——`0xADEA4`、`0xAEB5C`（两处经 `0xAF436` 安装到 `[0x3F0E0]`）、`0xAE0F6`（写 `[0x3F050]` 自身回调）、`0xAEC38`、`0xAECE0`、`0xAEDB2`（三处直接调用）；`0x3F0E0` 恰 4 处（派发 `0x812A6`、安装 `0xAF45E`、清槽 `0xAF498`、通用写 `0xE1B9E`）；`0xA92E8` 仅开机 `0xA7F7A` 一处；`0x3F0E4` 同时被派发 `0x812AA` 与开机 `0xA7F7E` 引用。
- **S2（vec 0x3E 两段分派）**：`0x8129C` 第一段 `0x812A6 ldi #0x3F0E0,r4` → `0x812B2 btsth #4`（B1 掩码 0x40）与 `0x812BA btsth #1`（掩码 0x10）→ `0x812C4 ld r4,r0` → `0x812CC call r0`；第二段 `0x812AA ldi #0x3F0E4,r8` → B1 bit7/bit5 → `0x812E8 ld r8,r0` → `0x812F0 call r0`。**R208 报告把第一段 `0x812CC call` 写成读取 `[0x3F0E4]`，实际读取的是 `[0x3F0E0]`**，属两槽混读。
- **S3（安装/清理/开机）**：`0xAF436` 路径 `0xAF462 st r12,r4` 将 r4 写入 `[0x3F0E0]`，`0xAF49C st r12,r0` 清槽；`0xE1BA2` 为通用写点；开机 `0xA7F7A/0xA7F7E/0xA7F82` 只把 `0x0A92E8` 写入 `[0x3F0E4]`，与 `[0x3F0E0]` 无静态交叉写。
- **S4（`0xAE08A` 安装与直接调用）**：两条安装路径 `0xADEAC call:d 0xAF436`（延迟槽 `0xADEAE ldi #2,r5`）与 `0xAEB64 lduh [0x44CEA],r5`→`0xAEB66 ldi #0xAF436,r12`→`0xAEB6A call r12`；三条直接调用 `0xAEC3C call r12`、`0xAECE4 call r12`、`0xAEDB6 call:d r12`（延迟槽 `0xAEDB8 stb r9,r0`）。
- **S5（纯函数/反事实）**：`frtbe_dispatch(b1,slot)` 模型：B1 缺 bit6 → `skip_bit6`；缺 bit4 → `skip_bit4`；双门通过且槽空 → `fallback`；槽非空 → `call:<目标>`。六组输入五种输出，断言随门控位与槽值变化而非恒真。

## 3. 动态只读对照（D1–D3 PASS）

底座均为 A `D300_A_D582=1`、`D300_A_DMA208=1`、`D300_A_DMA208_DELAY_US=20000`，B `ZERO_W_B` 去 `D300_TIMER_TICK/D300_CF` 后加 `D300_B_TICK48=1`；只读 reglog（3 PC）与 4 字节 watch（`D300_WATCH_LEN=4`），各 45 s。g4b 仅为既有默认关诊断对照。

| 运行 | 配置 | reglog 命中 | watch（完整 4 字节字） | 结论 |
| --- | --- | --- | --- | --- |
| D1 | clean，watch `0x3F0E0` | `0x8129C=0`、`0x812B6=0`、`0x812BE=0` | 23 条字事件：`0x000AE08A` 22 条（PC `0xAF462`）、0 值 1 条（开机 `0x80518`）；无 `0xAF49C` 清槽 | 纯净路径**已安装** `[0x3F0E0]=0x000AE08A`，但 vec 0x3E ISR 从未进入，缺口在中断事件而非槽未装 |
| D2 | g4b，watch `0x3F0E0` | `0x8129C=2588`、`0x812B6=2588`、`0x812BE=2588` | 5177 条字事件：`0x000AE08A` 2588 条（`0xAF462`）、0 值 2589 条（含 `0xAF49C` 清槽）；无 `0x000A92E8` | g4b 补 B1 bit6/bit4 门控，第一段反复调用 `[0x3F0E0]=0xAE08A` 并清槽 |
| D3 | g4b，watch `0x3F0E4` | `0x8129C=2762`、`0x812BE=2762`、`0x812F0=0` | 2 条字事件：0 值 1 条（`0x80518`）、`0x000A92E8` 1 条（`0xA7F82`）；无 `0xAE08A` 写，第二段调用 PC `0x812F0=0` | `[0x3F0E4]` 保持开机回调 `0x0A92E8`，**证伪 R208「g4b 改写 `[0x3F0E4]=0xAE08A`」** |

三组均 `phase=spi`、`error=None`（B 计数分别 349/526/526）。D1 与 D2 构成反事实：同一纯净底座下 `[0x3F0E0]` 已反复写入 `0x000AE08A`，却无 `0x8129C`；g4b 只改变 ISR 进入与 B1 门控后，`0x8129C`/`0x812B6`/`0x812BE` 同步达到 2588；D3 则证明 g4b 没有触碰第二槽。

## 4. 勘误与边界

1. **R208 槽位勘误**：R208 S2 只检查了 `0x812AA #0x3F0E4` 与 `0x812CC call r0` 同时存在，误把它们拼成同一路径；实际 `0x812CC` 使用 `r4=0x3F0E0`，`0x812E8/0x812F0` 才使用 `r8=0x3F0E4`。R208 关于 FRT_BE 最小模型契约（`[0xAA]/[0xBE]`、vec 0x3E）仍有效，但“g4b 改写 `[0x3F0E4]`”结论撤回。
2. **自然缺口缩小**：纯底座下 Task1 G6 上游不是 `0xAE08A` 回调安装缺失（clean 已安装 22 次），而是 FRT_BE vec 0x3E 中断从未进入 `0x8129C`；与 R209/R211 的 `[0xB1].bit6` 外部锁存/一次性 IRQ 时序边界一致。既有默认关 `D300_A_FRT_BE` 模型仅作硬件契约验证（R208），不视为自然源。
3. **不宣称打通**：g4b 诊断链可达 `[0x3F0E0]` → `0xAE08A` 不等于自然握手；P1 §一.1 仍 `[OPEN]`，A↔B 自然 IPC 未打通。静态仅覆盖全镜像 ldi:20 与所列锚点，动态仅覆盖 45 s 窗口。

## 5. 复现

```bash
python3 -u qemu-fr/tools/probe_r327_frtbe_two_slot_dispatch_correction.py
```

- 工件：`results/analysis/artifacts/r327_frtbe_two_slot_dispatch_correction/r327_frtbe_two_slot_dispatch_correction.json`（8 PASS / 0 FAIL）；
- 无 C/H 改动，继承 R322–R326 的 `-Werror` 构建与 SPI 快速项基线；未跑全量 `gate_all.sh`。
