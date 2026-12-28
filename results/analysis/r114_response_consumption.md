# Round 114：A 侧自然消费 B→A 应答闭环——方案 B 独特同时具备出队与校验门命中（P1 §1）

- **基线**：Round 113（`fde09d7`）
- **探针**：`qemu-fr/tools/probe_r114_response_consumption.py`（**8 PASS / 0 FAIL**，静态 2 + 动态 6）
- **产物**：`results/analysis/artifacts/r114_response_consumption/r114_response_consumption.json`
- **范围**：只做真实双机三组对照与 A 侧默认关诊断观测，未改 C/H、不新增环境变量、默认路径逐字节零改动、不伪造上游事件。

## 1. 选点

Round 113 已用精确 PC 观测纠正「出队 0」假阴性，实证方案 B 下 `0x12E6A2` 自然出队 6 次、B→A 应答闭环打通。本轮进一步验证 **A 侧是否真正消费了这些应答帧**：把 A 侧两个默认关诊断层 `D300_A_UART3_FRAME=1`（11 字节滑窗 `X 00×9 Y` 校验门）与 `D300_A_UART3_RXGATE=1`（固件 `[0x41848]` 长度门 + `[0x41A63]` 校验门 RAM 状态机）叠加到方案 B 上，做 base / 方案 A / 方案 B 三组对照。

## 2. 三组对照（真实双机，G1+G2 + `D300_A_UART3_TX_ZERO_ACK=1`，`runtime_b=25s`）

| 场景 | `b`/`xfers` | B→A `0x12E6A2` 出队 | `IPC3-FRAME` 行 / `gate=1` | `len_pass=1` | `cksum_pass=1` | `0x0AD316` 命中 |
|---|---|---|---|---|---|---|
| base | 206 / 149 | 0 | 147 / 1 | 8 | 0 | 10 |
| 方案 A（FIFO） | 375 / 179 | 0 | 177 / 0 | 6 | 27 | 8 |
| **方案 B（SPI_GATE）** | 375 / 355 | **6** | **353 / 1** | **16** | 17 | **12** |

- **方案 B 是唯一同时具备 B→A 出队（6 次）与 A 侧最高长度门通过（16 次）、`0x0AD316` 校验点命中（12 次）的场景**；A 侧 `IPC3-RXGATE` 363 行、`IPC3-FRAME` 353 行，证明应答字节流被 A 侧 UART3 RX 逐字节接收并进入固件校验链。
- 自然出现通过契约帧 **`01 00×9 FE`**（`IPC3-FRAME frame=01000000000000000000fe gate=1 pass=1`，`01+FE=0xFF`），即 Round 50/58/104 所述 B→A 契约帧在方案 B 下自然成立。
- `0x0AD316` 校验点精确 PC 命中 12 次，`r0=0x00000001`（帧首载荷），`r1=0x0000000a`（长度 10），`r8=0x0004184a`/`r9=0x0004184c`（固件长度/累加 RAM 地址）——与 Round 105 RAM 状态机模型锚点一致。

## 3. 机制与诚实边界

- **机制**：方案 B 的逐拍 SPI 时钟驱动让 B 的 `vec=0x1B` 移位与 A 的 RX 节拍对齐，使 B→A 出队帧经 MISO 送达 A，并被 A 侧 UART3 长度门/校验门自然消费；方案 A（FIFO）虽保住 MISO 完整性但出队链未成立（`cksum_pass=27` 来自不同帧对齐），base 突发覆盖导致校验门 `cksum_pass=0`。
- **诚实边界**：`gate=1` 契约帧在 base 亦出现 1 次，非方案 B 独有；A 侧 18 个 UART3 复位簇仍由 RLT50 500ms 超时臂触发；`SPI_GATE`/`TX_ZERO_ACK` 仍为默认关诊断旋钮（非自然外设源）。B→A 应答已被 A 校验门消费，但是否令 Task1/Task6 全链自然收敛、精确 cmd 0x03+ 与 cmd 0x05/0x07 逐帧语义对齐，仍待验证。

## 4. 验证与仍开放

- `probe_r114_response_consumption.py` 8 PASS / 0 FAIL；本轮未改 C/H，`-Werror` 无需重编，默认路径零回归；按约定普通轮次（114 < 123）未跑全量 `gate_all.sh`。
- **仍开放（P1 §1 唯一后续方向）**：让 `SPI_GATE`/`TX_ZERO_ACK` 的自然事件源成立，并验证 A `0x0AD316` 校验门通过后 Task1 G1/G2/G3 与 `0x09DF96` bit3 链能否在无 `evtat` 注入下自然收敛；B→A cmd 0x05/0x07 逐帧语义与 MISO 落点精确对齐。
