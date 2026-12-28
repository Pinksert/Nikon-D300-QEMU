# Round 103：A-CPU UART3（A↔B IPC 链路）寄存器配置与 11 字节帧契约解码（P1 §1 / 服务 P2 §4）

> 日期：2026-12-28
> 基线：Round 102（`0a00008`）
> 性质：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」主线，闭环 Round 102 遗留的「UART3（A↔B IPC 链路）SMR 字节视图仍沿用固件实测」边界；默认路径零改动、不伪造上游事件

## 1. 核心结论

Round 71–102 的 FR80 MB91610 精细模型全部只接在 **UART1**（`0x80..0x8F`，`reg_size>=16`，EEPROM 链路 vec `0x23`），而 A↔B IPC 的**真实物理端口是 UART3**（`0x90..0x97`，vec `0x24`）。本轮首次把 UART3 寄存器配置锚定到同 CPU 家族一手规格，并对照 Round 50/51/53/56/58 已确证的 1 字节全双工 SPI 统一 11 字节帧契约：

| 规格点（FR80 MB91610 Ch.24） | 本轮模型（`d300_uart3_ipc.c/.h`，6 纯函数） | 客户机自然值 |
|---|---|---|
| §24.4.2 Table 24-6 `MD2MD1MD0=010` + `SCKE` | role：1=mode2 主控（输出 SCK）/0=从属/-1=非 mode2 | `SMR=0x43` → role=1 |
| §24.4.4 Table 24-8 `ESCR:L2L1L0` | mode2 帧位数 = 仅数据位 5/6/7/8/9，非法宽度 0 | `ESCR=0x80` → 8 位 |
| §24.4.8 BGR `b = Φ/(v+1)` | v=0 停计数器返回 0，否则 `Φ/(v+1)` | `BGR=0x0031`(v=49) → 320000 bps |
| §24.4.1·§24.13.1 Table 24-18 `SCR` | 紧凑编码 bit0=UPCL/bit1=RXE/bit2=TXE/bit3=RIE/bit4=TIE/bit5=TBIE | `SCR=0x83` → `0x07`（UPCL\|RXE\|TXE） |
| Round 50/58 统一 11 字节帧契约 | `X 00×9 Y`（`frame[1..9]==0` 含 `frame[9]==0`、`X+Y==0xFF`） | `01 00×9 FE` → cksum=1 |

**意义**：UART3 的 `SMR=0x43` 恰为 FR80 时钟同步 mode 2 主控（`SCKE=1`、`SOE=1`、`BDS=0` LSB first），与 P1 §1 已实证的「1B 全双工 SPI 移位寄存器、主控持续供时钟」物理链路口径自洽；`SCR=0x83` 仅使能 RXE/TXE 与 UPCL（RIE/TIE/TBIE=0），说明 UART3 的字节流由固件轮询/逐字节 vec `0x24` 驱动而非 SCR 中断位。本轮把这一链路端口的寄存器配置从「固件实测字节视图」提升为可验证的一手规格纯函数层，服务 P1 §1 A↔B IPC 主线，且不接管任何 UART3 中断/定时器、不伪造上游事件。

## 2. 与既有模型的关系与诚实边界

- 与 Round 102 互补而非重复：R102 在 UART1（EEPROM）TDR 写路径落地 mode 2 逐位移位编解码；本轮在 UART3（A↔B IPC 链路）配置写路径落地寄存器配置解码 + 11 字节帧契约核验。
- 默认关 `D300_A_UART3_IPC=1` 且 `_IPC_LOG=1` 才在 UART3（`base==0x90`）配置写路径输出 `IPC3-CFG` 诊断；`_IPC_SELFTEST=1` 经真实纯函数重放 20 条手册/固件/反事实样例；默认 `uart3_ipc==0` 逐字节零改动、无新定时器/IRQ、不接管中断仲裁。
- 客户机自然启动 UART3 写序列的 `SMR` 取 `00/40/42/43`、`BGR` 取 `0000/0031`（初始化→配置过程，非恒真），终态 `SMR=0x43`/`ESCR=0x80`/`SCR=0x83`/`BGR=0x0031`；从属 SCKE=0、异步 mode0、mode4 I²C、5/9 位宽、非法宽度、BGR=0、SCR 中断使能组合与 11 字节帧正反事实由 20 条自检样例确定性覆盖。
- 诊断层不触碰 A↔B IPC 的 Task8 自然激活、flag4/flag9 自然外设事件源或 B 侧应答链；Φ 真机未测定、未做硅级测定。

## 3. 验证结果

- 探针 [`probe_r103_uart3_ipc.py`](../../qemu-fr/tools/probe_r103_uart3_ipc.py) **19 PASS / 0 FAIL**（静态 12 + 动态 7），artifact `results/analysis/artifacts/r103_uart3_ipc/r103_uart3_ipc.json`。
- 动态真实 `d300-a` QEMU：20 条 `FR-UART3-IPC-TEST` 全 PASS 且按独立 Python 规格重放 0 失配；客户机自然写 UART3 配置寄存器产生 16 条 `IPC3-CFG`（`SMR` 4 值、`BGR` 2 值，终态 `SMR=0x43`/`role=1`/`bits=8`/`bps=320000`/`flags=0x07`）全部按独立纯函数重放 0 失配；默认关组 0 条 `IPC3-CFG`。
- `wsl_build.sh -Werror` 全绿；`--spi-selftest` 24/24、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`probe_r71..r102` 全 0 FAIL、`audit_assertions.py` 268 探针 0 FAIL/75 既有 WARN、`audit_boundaries.py` `device_vars=251`/`undocumented_device=35` 不增；按约定普通轮次不跑全量 `gate_all.sh`（103 < 123）。

## 4. 仍开放（P1 §1 / P2 §4 后续方向）

1. P1 §1 A Task8 `0x0ACC9C` 自然激活、G1 flag4 `0x2000` 与 G2 `[0x3F0EA]` bit4/bit5 双边握手自然外设事件源，以及 B 侧对 `0x03`/`0x04`/`0x18`/`0x2c` 的自然应答闭环；
2. UART3 字节级 IPC 帧接收与 `0x0AD316` 校验门的运行期自然联动；
3. 自主逐位电压/边沿定时引擎、真机 Φ 测定与硅级停止位级时序。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO> && python3 qemu-fr/tools/probe_r103_uart3_ipc.py'
python3 qemu-fr/tools/check_upload_rules.py
```
