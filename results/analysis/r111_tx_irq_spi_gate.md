# Round 111：方案 B——spi 阶段停 CTR5C 自时钟、由 A 的 SPI RX 逐拍驱动（P1 §1）

> 日期：2026-12-28
> 基线：Round 110（`4bdff71`）
> 承接：Round 110 方案 A（桥接器 FIFO）与 r117_zack1_trace 根因定位
> 性质：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」；默认关、零回归

## 1. 动机与方案

Round 110 方案 A（`miso_fifo=True`）消除了 B 突发字节被覆盖成 `00/01` 交替的症状、MISO 首次完整送达 B→A cmd 0x01 载荷，但 MOSI 失去 `cmd 0x03`/`0x2C`。本轮落地用户提出的**方案 B（更贴真机）**：保留 c01 阶段的 `tx_timer` 自时钟，进入 spi 供时钟阶段后停自时钟，改由 A 的每次 SPI RX 字节逐拍驱动 B 的 vec `0x1B` 移位，从源头消除突发、无需 FIFO。

### 阶段分界的确定
先抓 B 侧 `b.log` 的 `IPC RX byte`/`IPC TX byte` 交织时序：c01 阶段 B 用自时钟连发 8 字节 C01 握手 `01 03 31 31 31 68 00 00`（`st=0x01→0x08..0x0d`），期间 A 已回 SPI 字节（`rx_bytes>0`），因此 **`rx_bytes` 不能作分界**。改用 B 实际 `send()` 成功字节数 `tx_bytes_sent`：

- `d300_ctr5c.c` 新增 `bool tx_irq_spi_gate`、`uint32_t tx_bytes_sent`（`send()==1` 时递增、reset 清零），默认关 `D300_CTR5C_TX_IRQ_SPI_GATE=0`；
- `ctr5c_tx_done_cb` 与 TX 写路径的自时钟重武装均加门控 `!(tx_irq_spi_gate && tx_bytes_sent >= 8)`：c01 前 8 字节自时钟发完，其后停自时钟，B 的 vec `0x1B` 由 `ctr5c_feed_next_byte`（随 A 的 RX 字节）逐拍驱动；
- `d300_ab_bridge.py` 新增 `b_tx_irq_spi_gate=False` 传参，开启时向 B 侧 `env_b` 注入 `D300_CTR5C_TX_IRQ_SPI_GATE=1`。

首版用 `rx_bytes>0` 作门控致 c01 被掐断、B 卡 `b=2/xfers=0`（与 `TX_IRQ=0` 反事实同构），据此改用 `tx_bytes_sent>=8` 后 c01 保真。

## 2. 验证结果（探针 [`probe_r111_tx_irq_spi_gate.py`](../../qemu-fr/tools/probe_r111_tx_irq_spi_gate.py)）

真实双机 G1+G2 + `D300_A_UART3_TX_ZERO_ACK=1`（`runtime_b=25.0s`）四组对照：

| 方案 | `b_count` / `xfers` | MOSI `cmd 0x03`/`0x2C` | MISO 完整 B→A `01 03 31 31 31 68 00 00` | A-CPU 复位 | B→A `0x12E6A2` |
|---|---|---|---|---|---|
| base（均无） | 206 / 149 | True / True | False（00/01 交替） | 36 | 0 |
| 方案 A（FIFO） | 463 / 179 | False / False | **True** | 21 | 0 |
| **方案 B（SPI_GATE）** | 375 / **355** | **True / True** | **True** | 54 | 0 |
| A+B | 114 / 104 | False / False | True | 18 | 0 |

**关键结论**：方案 B 同时保住 MOSI `cmd 0x03`/`0x2C` 与 MISO 完整 B→A cmd 0x01 载荷，且 `xfers` 149→355（大幅提升），是方案 A 无法做到的互补收益。探针静态 4 + 动态 7 = **11 PASS / 0 FAIL**，`--spi-selftest` 30/30、r110 12/12 无回归。

## 3. 诚实边界与仍开放

- 方案 B 的 A-CPU 复位次数升至 54（高于 base 36），`0x12E6A2`（`list_unlink`）出队仍 0；A+B 组合反而退步（b=114/xfers=104）。
- 两个方案从不同角度缓解突发覆盖，但均**未自然打通 B→A 出队闭环**，不宣称 IPC 已打通；后续需定位 A-CPU 为何仍主动复位 UART3、以及 `0x12E1EC` 仲裁后 `0x12E6A2` 的自然触发条件。
- 旋钮默认关、不改变任何既有基线；`d300_ctr5c.c` 自时钟逻辑仅在 `D300_CTR5C_TX_IRQ_SPI_GATE=1` 时改变。

## 4. 复现命令

```bash
python3 qemu-fr/tools/probe_r111_tx_irq_spi_gate.py
python3 qemu-fr/tools/probe_r110_miso_fifo.py
python3 qemu-fr/tools/check_upload_rules.py
```
