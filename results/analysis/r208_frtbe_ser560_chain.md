# Round 208：默认关 `D300_A_FRT_BE` 最小自由运行/比较匹配模型与 `D300_A_SER560` 串联验证

基线：`Pinksert/Nikon-D300-QEMU` main @ `3eb6da0`（Round 207 后）。
方法：`emu/fr_dis.py` 静态解码 + 默认关 QEMU 设备模型 + 定向 reglog/stw 只读取证；**未改既有 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke，不宣称自然打通或真机时钟已证**。

## 1. 用户启动顺序复核与模型落地

按用户给出的启动顺序逐条反汇编核实：
- `0x0A7F7A..0x0A7F82`：`[0x3F0E4] = 0x0A92E8`（vec `0x3E` 回调槽）；
- `0x0A7F98..0x0A7FB4`：`0xA7F98 dmovh #190` 读 `[0xBE]`、`0xA7F9E lduh [0x41834]`、`0xA7FA2 dmovh #170` 写 `[0xAA] = [0xBE] + [0x41834]`（开机取值 `0x271`），`0xA7FA8 borh #0x2 @[0xAB]` 置启动位（`0x20`）、`0xA7FAC borl #0x2 @[0xB1]` 置 `[0xB1].bit1`（`0x02`，故 `[0xB1]=0x22`）；
- `0x0A7FC6`：`wai_flg(4, 0x780, 2)`；
- `ICR[0x46E]`（vec `0x3E`）开机初始化为 `0x1A`（level 26，使能）；A 向量槽 `0x0FFF04 = 0x08129C`。

据此在 `qemu-fr/hw/fr/nikon_d300.c` 紧邻 R200 `D300ASer560` 落地默认关 `D300_A_FRT_BE=1` 最小模型：
- 两个 2 字节高优先级（prio 3）大端窗口 `[0xAA..0xAB]`（比较寄存器）与 `[0xBE..0xBF]`（自由运行计数器），不遮蔽相邻 `0xAF`/`0xB0` 等既有窗口；
- `[0xAB].bit5`（`0x20`，即 `0xA7FA8`/`0xA9330` 的 `borh #0x2`）置位时武装虚拟时钟周期定时器（默认 `D300_A_FRT_BE_PERIOD_US=1000`，钳位 `1..1000000`），清零则停表；
- 到期 `[0xBE]` 16-bit 递增，若 `armed && (cnt & 0x1FFF) == (cmp & 0x1FFF)` 则清 `armed` 并 `fr_request_irq(env, D300_A_FRT_BE_VEC=0x3E, D300_A_FRT_BE_LVL=0x1A)`；
- 自带 `qemu_register_reset`，复位不调用 `fr_cancel_irq`（共享向量安全）；默认关不建窗口、逐字节零改动。新增 5 个旋钮 `D300_A_FRT_BE` / `_PERIOD_US` / `_VEC` / `_LVL` / `_LOG` 已登记中英文 env 文档。

## 2. 定向动态实测（`probe_r208_frtbe_ser560_chain.py`：**10 PASS / 0 FAIL**）

底座：`D300_A_D582=1` + `D300_A_DMA208=1` + `D300_A_DMA208_DELAY_US=20000` + B `D300_B_TICK48=1`；40 s × 4 + 5 s 默认关对照，全部 `phase=spi` / `error=None`。

| 运行 | g4b 注入 | 模型开关 | `FR-A-FRTBE: vec` | 三 PC reglog 命中 | `[0xB1]` / `[0xAA]` / `[0x560]` 自然写 |
|---|---|---|---|---|---|
| `r208_g4b` | 开 | FRT_BE + SER560 | `#1 cnt=0x0271 cmp=0x0271` | `0x08129C`=2734、`0x0A92E8`=0、`0x080DDA`=0 | `[0x560]` 开机 20 笔；g4b 注入改写 `[0x3F0E4]=0xAE08A` |
| `r208_clean` | **关**（纯底座） | FRT_BE + SER560 | `#1 cnt=0x0271 cmp=0x0271` | `0x08129C`=**1**、`0x0A92E8`=0、`0x0A93AE`=0 | `[0xB1]∈{0x0,0x20,0x22,0x32,0x33}`（59 笔，从未含 `0x50`） |
| `r208_frt_only` | 关 | 仅 FRT_BE | `#1 cnt=0x0271 cmp=0x0271` | `0x08129C`=**1**、`0x0A92E8`=0、`0x0A7FC6`=1 | `[0xAA]=0x271`（`0xA7FA2`），Task6 等待点自然到达 |
| `r208_ser_only` | 关 | 仅 SER560 | 0 | 三 PC 全 0 | `[0x560]` 开机 20 笔，无 `[0x566]` TX |
| `r208_off` | 关 | 全关 | 0 | 三 PC 全 0 | `[0xAA]=0x271` 仅固件开机写 |

## 3. 关键结论与下一步缺口

1. **FRT_BE 模型契约成立**：开机写 `[0xAA]=0x271` 并置 `[0xAB].bit5` 后，虚拟时钟计数至 `cnt=0x0271` 比较匹配，自然请求 A `vec 0x3E`；在**纯底座（无 g4b 注入）**下 A CPU 受理该请求，vec `0x3E` ISR `0x08129C` 命中 1 次。默认关对照 0 banner / 0 IRQ / 0 ISR。
2. **`vec 0x3E → 0x0A92E8` 下一环仍被门控，未自然打通**：`0x0812B2 btsth #0x4 @[0xB1]`（掩码 `0x40`）与 `0x0812BA btsth #0x1 @[0xB1]`（掩码 `0x10`）须同时为 1 才执行 `0x0812CC call [0x3F0E4]`；纯底座开机 `0xA7FAC borl #0x2 @[0xB1]` 仅置 `[0xB1]=0x22`（bit1/bit5），**从未出现 `0x40|0x10=0x50`**，故 `0x0A92E8` 0 命中、`[0x566]` 首笔 TX 与后续 `vec 0x25`/`flag4 0x80` 链未触发。g4b 诊断底座虽经 `fr-cpu.inject-set-addr=0xB0 / inject-set-mask=0x0050` 补上 `0x50`，但它同时把 `[0x3F0E4]` 改写为 `0xAE08A`，仍不调用 `0x0A92E8`。
3. **下一步**：定位真机自然置 `[0xB1].bit4/bit6` 的上游（并确认 `[0x3F0E4]` 槽保持 `0x0A92E8`），在此之前不凭猜强置该门或宣称 P1 打通。周期 `1000 us` 仅为模型参数，真机 FRT 输入时钟未证。

## 4. 复现与合规

```bash
ninja -C "$HOME/qemu/build-fr" -j12 qemu-system-fr
python3 -u qemu-fr/tools/probe_r208_frtbe_ser560_chain.py
```

- 工件：`results/analysis/artifacts/r208_frtbe_ser560_chain/r208_frtbe_ser560_chain.json`；
- 编译：`-Werror` 0 告警；`probe_reset_devices.py` 26/26 PASS；未跑全量 `gate_all.sh`。
