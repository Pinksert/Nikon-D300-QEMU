# Round 110：B-CPU SPI 突发字节覆盖根因与方案 A 轻量 FIFO 修复（P1 §1）

> 日期：2026-12-28
> 基线：Round 106–109（`004fad7`）
> 来源：`r117_zack1_trace` UART3 时序取证 + 用户定位的 `d300_ctr5c.c` 自时钟根因
> 性质：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」；桥接器默认关修复、零回归

## 1. 根因（承接 r117_zack1_trace）

`D300_A_UART3_TX_ZERO_ACK=1` 下，A-CPU 在 `C8/00 00/00 00/FE` 帧之后回 `0x01/0x00/0x01` 并主动复位 UART3（`wr 0x92=0x91/0x90`、`0x90=0x82`），并非 B-CPU 算错数据或缺少 `vec=0x13` 中断，而是**桥接层突发字节覆盖**：

- `d300_ctr5c.c` 自时钟 `tx_timer` 在 `D300_CTR5C_TX_IRQ=1` 且 `st >= 8 && st != 0x14` 时无条件 `timer_mod(+200000ns)`，回调 `ctr5c_tx_done_cb` 再抬 `vec=0x1B`，使 B 在 `st=0x08` 后不等 A 的 SPI 时钟连发 7 字节 `03 31 31 31 68 00 00`（B→A cmd 0x01 载荷尾部）。
- `d300_ab_bridge.py` 的 spi 阶段只有单字节 `sr.miso_latch = byte & 0xFF`、无 FIFO，7 个突发字节相互覆盖，末字节 `0x00` 胜出；A 读到 `0x00` 后 B 又回到 `st=0x00→0x01` 再发 `0x00/0x01`，形成 A 端 `00/01 00/00 00/01` 交替并触发主动中止。
- `D300_CTR5C_TX_IRQ=0` 反事实：B 卡在 `phase=c01, xfers=0, b_count=2`，证明 c01 握手依赖 `tx_timer`，不能一刀切关闭（故不采纳「全局关 TX_IRQ」）。

## 2. 方案 A 落地（默认关、零回归）

在 `d300_ab_bridge.py` 增加可选轻量 FIFO 开关 `miso_fifo=False`：
- `SpiDuplexShiftRegister(..., miso_fifo=False)` 新增 `self.miso_q = deque()` 与 `pop_miso()`；`on_b_byte` 在 spi 阶段入队并同步 `miso_latch = 队首`，`clock()` 按先入先出取字节。
- `SpiDuplexBridge(..., miso_fifo=False)` 把开关传入 `SpiDuplexShiftRegister`，`serve_ctr` 入队、`serve_u3` / 主动时钟分支 `pop_miso()` 消费，**默认 False 完全沿用原单字节覆盖语义、逐字节零改动**。
- `--spi-selftest` 由 24 → 30 条，新增 6 条 FIFO 纯逻辑断言（单字节 latch 覆盖反事实 + 7 突发字节保序交付）。

## 3. 验证结果（探针 [`probe_r110_miso_fifo.py`](../../qemu-fr/tools/probe_r110_miso_fifo.py) 12 PASS / 0 FAIL）

真实双机 G1+G2 + `D300_A_UART3_TX_ZERO_ACK=1`（`runtime_b=25.0s`）A/B 对照：

| 指标 | `miso_fifo=False`（基线） | `miso_fifo=True`（方案 A） |
|---|---|---|
| `b_count` / `xfers` | 206 / 149 | **375 / 179** |
| MISO 尾段形态 | `...fe 01 00 01 00 01 00 01`（覆盖交替） | **`03 31 31 31 68 00 00 00 01 03 31 31 31 68 00 00`**（完整 B→A cmd 0x01 载荷） |
| A-CPU 主动复位次数 | 36 | **21**（减少 15） |
| B→A `0x12E6A2`（`list_unlink`） | 0 | 0（仍开放） |
| MOSI 含 `cmd 0x03`/`0x2C` | True / True | False / False（命令序列改变） |

**结论**：方案 A 消除了「B 突发字节被覆盖成 00/01 交替」这一具体症状，MISO 上首次完整送达 B→A `cmd 0x01` 载荷 `01 03 31 31 31 68 00 00`，转发量显著提升、A-CPU 复位下降。

## 4. 诚实边界与仍开放

- FIFO 模式仍为桥接器诊断层开关，不是模拟器 C/H 的自然行为；`0x12E6A2`（`list_unlink`）出队仍 0，B→A `cmd 0x05`/`0x07` 尚未经 MISO 自然闭环，不宣称 IPC 已打通。
- FIFO 开启后 MOSI 不再出现 `cmd 0x03`/`0x2C`（命令序列随 A 侧时序改变），需后续评估方案 B（仅 spi 阶段停自时钟、改由 A 的 SPI RX 字节驱动 B 的 `vec=0x1B` 移位，更贴近真机）以同时保住 cmd 0x03+ 与 B→A 出队。
- `d300_ctr5c.c` 自时钟 `tx_timer` 本身未改动（c01 握手依赖它）。

## 5. 复现命令

```bash
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/probe_r110_miso_fifo.py
python3 qemu-fr/tools/check_upload_rules.py
```
