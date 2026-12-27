# Round 58：统一双桥 0xFF/0xFE 应答校验约定（全双工 SPI 桥补齐）

> 承接 R56 遗留「串口 CTR 桥与全双工 SPI 桥 `0xFF`/`0xFE` 校验约定统一（涉及 `nikon_d300.c` 与 71 维 gate 影响评估）」。本轮不改 C/H、不动默认 `--smoke-secs` 路径，在 `qemu-fr/tools/d300_ab_bridge.py` 抽出双桥共用的校验约定 API，让**全双工 SPI 桥**补齐帧构造/校验/观测能力，`SpiDuplexShiftRegister` 与串口 CTR 桥重映射共用同一约定，并在真实 QEMU 上证明两桥最终命中同一 A 侧 `0xFF` 校验门。新增 `probe_r58_checksum_unify.py`（**20 PASS / 0 FAIL**，Windows 静态 11 + WSL 真实 QEMU 动态 9）。

## 1. 固件侧的统一校验约定（静态闭环）

| 侧 | 站点 | 语义 |
| --- | --- | --- |
| A 长度门 | `0x0AD304..0x0AD314` | `count == len + [0x41848] - 1`；`[0x41848]` 初值 2，仅当 `count==len`（`frame[9]`）字节为 `0x00` 时保持 2，门限 `9+2-1=10` 在第 11 字节命中 |
| A 校验门 | `0x0AD316 ldub [0x41A63],r0`；`0x0AD318 ldi:8 #0xFF,r1`；`0x0AD31A cmp r1,r0`；`0x0AD31C beq 0x0AD35C`；`0x0AD322 borl #0x9,r10` | 累加和 `[0x41A63] == 0xFF` 通过；否则 `[0x41A56] |= 0x09` 触发 RLT50 重试 |
| B 校验 | `0x12F84C ldi:8 #0xFF,r1`；`0x12F84E cmp r1,r0` | B 侧累加和同样期望 `0xFF` |
| B 反码 | `0x12F8C0 add2 #-1,r12`（`r12=0xFF`）；`0x12F8C2 eor r12,r4`；`0x12F8C4 extub r4` | 应答末字节 `~c7c`（8 位取反） |

因此两桥的应答帧必须满足统一契约：**11 字节 `X 00×9 Y`，`frame[9]==0x00`，`X + Y == 0xFF`**（A 侧 `0xFF` 与 B 侧 `~c7c` 的协议恒等式 `cmd_b + ~cmd_b == 0xFF`）。

## 2. 桥接层落地：两桥共用一套 API

`d300_ab_bridge.py` 新增模块级统一约定（纯逻辑、无 socket）：

- `A_CHECKSUM_TARGET = 0xFF`、`IPC_RESPONSE_FRAME_LEN = 11`、`IPC_EXT_LEN_BYTE_IDX = 9`；
- `b_complement(cmd_b)`：B 侧 `0x12F8C2 eor` 的 8 位取反；
- `ipc_checksum_identity(cmd_b)`：恒等式 `cmd_b + ~cmd_b == 0xFF`；
- `build_ipc_response_frame(collision_byte)`：按统一约定构造 `X 00×9 (~X)`；
- `verify_ipc_response_frame(frame)`：校验长度 11、`frame[9]==0`、首末字节和 `0xFF`，返回结构化 `{ok, sum_first_last, ext_len_byte, reasons, ...}`。

全双工 SPI 桥 `SpiDuplexShiftRegister` 改为复用上述约定：
- `CMD02_MISO_EXPECT = build_ipc_response_frame(0x01)`（值不变 `01 00×9 FE`）；
- `checksum_identity` 委托 `ipc_checksum_identity`，新增 `verify_miso_frame()`；
- `spi_duplex_selftest` 由 12 项扩充到 **20/20 PASS**，新增 8 条统一约定断言（含自然 10B 帧 `00×9 FE` 被三重拒绝）；
- `SpiDuplexBridge.run()` 对每窗口 MISO 应用统一校验，返回 `checksum_frames`；`--spi-duplex` 输出新增 `A/B CHECKSUM-UNIFY` 观测行，默认行为与 PASS 判定零改动。

| 桥 | 碰撞字节 X | 应答末字节 Y | 统一帧 | 首末和 |
| --- | --- | --- | --- | --- |
| 全双工 SPI 桥（R50/R53） | `0x01`（Clock 0 碰撞） | `~0x01=0xFE` | `01 00×9 FE` | `0xFF` |
| 串口 CTR 桥（R56 重映射） | `0x00` | `~0x00=0xFF` | `00×10 FF` | `0xFF` |
| 串口 CTR 桥（自然，被拒） | — | `0xFE` | `00×9 FE`（10 B） | 长度/扩展长度/和三重失配 |

## 3. 动态取证（真实双机 QEMU，`reglog-on-pc=0x0AD316` 无侵入）

| 桥 | 关键动态证据 | 校验门 `0x0AD316` 寄存器 |
| --- | --- | --- |
| 全双工 SPI 桥 | 2 个 cmd02 窗口（首窗流水线填充期 sum=1，稳态窗 sum=255）；稳态 MISO `01 00×9 FE` 通过统一校验 | 命中 `r0=0xFF r1=0x0A r4=0xFE`，`r9=0x4184C r10=0x41A63 r11=0x41848 r12=0x41844` |
| 串口 CTR 桥（`FE→00+FF`，subst=2） | 重映射帧 `00×10 FF` 通过同一统一校验 | 命中 `r0=0xFF r1=0x0A r4=0xFF`，`r9=0x4184C r10=0x41A63 r11=0x41848 r12=0x41844` |

两桥校验门寄存器锚点完全一致（`r0=0xFF`、`r1=0x0A`、`r9/r10/r11/r12` 全为扩展长度链），仅应答末字节 `r4` 因碰撞字节 X 不同而为 `0xFE`（SPI）与 `0xFF`（CTR）——精确印证「同一 `0xFF` 校验约定、不同碰撞字节」。两桥统一到同一 A 侧 `0x0AD316` 校验门，R56 遗留闭环。

## 4. 定案与遗留

- **不改 C/H**：统一放在桥接工具层，`nikon_d300.c` 的 CTR5C 字节模型与默认 `--smoke-secs` 路径（gate 第 107 行 STUB 维度）零改动，故对既有 71 维 gate 无影响；按用户约定本轮未跑全量 gate。
- **全双工 SPI 桥 0xFF/0xFE 已补齐**：从原本孤立 `checksum_identity` 升级为与串口 CTR 桥共用的完整帧构造/校验/观测约定，默认 `--spi-duplex` 路径稳定输出 `steady_0xFF=True`。
- **仍遗留**：A 侧 `cmd 0x03+` 应答链在打通 `cmd 0x02` 验收后的推进（两桥已均能满足 cmd 0x02 应答验收，命令号后续推进属 A 侧协议状态）。

## 5. 验证

- `probe_r58_checksum_unify.py` **20 PASS / 0 FAIL**（Windows 静态 11/11、WSL Debian 真实 QEMU 全量 20/20）；`py_compile` OK
- `d300_ab_bridge.py --spi-selftest` **20/20 PASS**；`--spi-duplex` 默认回归 PASS（`b_count=56 xfers=25 cmd02_windows=2 steady_0xFF=True`）
- `audit_assertions.py` **227 探针 0 FAIL / 75 既有 WARN**（新探针与改动无新增 WARN）
- `audit_boundaries.py` `device_vars=180` / `undocumented_device=31` 不变
- 工件：`results/analysis/artifacts/r58_checksum_unify/r58_checksum_unify.json`
