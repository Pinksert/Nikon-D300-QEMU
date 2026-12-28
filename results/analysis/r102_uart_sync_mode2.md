# Round 102：FR80 UART 时钟同步 mode 2 位串行移位编解码与 SCKE/SOE/BDS 门控（P2 §4 / 服务 P1 §1）

> 日期：2026-12-28
> 基线：Round 101（`23bd018`）
> 性质：KNOWN_ISSUES.md §4「外设时序与硬件细节仍是近似模型（P2）」主线，闭环 Round 81/84 反复留空的「BDS/SCKE 未落到逐位波形引擎、mode 2 主从切换未建模」边界；直接服务 P1 §1 A↔B IPC 链路语义，默认路径零改动、不伪造上游事件

## 1. 核心结论

承接 Round 79（ESCR/SMR 帧格式）、Round 81（SMR 工作模式/时钟/位序解码）、Round 84/85（异步 NRZ 逐位 TX/RX 波形引擎），把客户机 UART1 自然写入的 `SMR=0x4F`（`MD=010` mode 2 时钟同步、`BDS=1` MSB first、`SCKE=1` 主控时钟输出、`SOE=1` 输出使能）落到**时钟同步 mode 2 位串行移位编解码**：

| 规格点（FR80 MB91610 Ch.24） | 本轮模型（`d300_uart_sync.c/.h`，7 纯函数） |
|---|---|
| §24.4.2 Table 24-6 `MD2MD1MD0=010` | 仅 mode 2 构成时钟同步帧；mode 0/1 异步与 mode 4 I²C 返回 0 |
| §24.5.2 时钟同步模式无起始/停止/校验位 | 帧位数 = 仅数据位 5/6/7/8/9（ESCR:L2L1L0），区别于 R84 的 7..15 位异步帧 |
| §24.4.2 Table 24-6 `BDS` 位序 | 仅 mode 2 下 1=MSB first、0=LSB first（0xB4 非回文数据上明确产生 `10110100` vs `00101101`） |
| §24.4.4 Table 24-8 `ESCR:INV` 反相 NRZ | 逐位极性翻转，采样端正确去极性 |
| §24.4.2 Table 24-6 `SCKE` 时钟输出 | 主控（SCKE=1）输出 SCK 脉冲数 = 帧位数；从属（SCKE=0）外部时钟、SCK 输出 0 |
| §24.4.2 Table 24-6 `SOE` 输出使能 | 仅门控 TX 引脚，不门控接收移位采样 |

**意义**：P1 §1 A↔B 已实证为 1 字节全双工 SPI 移位寄存器，而客户机 UART1 的 `SMR=0x4F` 恰为 FR80 时钟同步 mode 2（主控输出 SCK、MSB first、8 位数据）。本轮以一手规格把「同步帧 = 8 个 SCK 脉冲 + 8 位数据、无起始/停止位」这一链路位级口径锚定到可验证的纯函数层，闭环 R81/R84 的位序/时钟输出未落波形边界。

## 2. 与既有模型的关系与诚实边界

- 与 Round 84/85 互补而非重复：R84/85 处理异步 NRZ 帧（起始 space=0、停止 mark=1、校验、1..4 停止位），本轮处理同步 mode 2 帧（无起始/停止/校验，SCK 主控节拍）。
- 默认关 `D300_A_UART_SYNC=1` 才在 UART1（`reg_size>=16`）TDR 写路径输出 `SYNC-STATE` 诊断；`_SYNC_SELFTEST=1` 经真实纯函数重放 19 条手册/固件样例；默认 `sync==0` 逐字节零改动、无新定时器/IRQ、不接管中断仲裁。
- 客户机自然启动 `SMR=0x4F`/`ESCR=0x00` 固定，BDS=0、INV=1、从属 SCKE=0、5/6/7/9 位与非法宽度由 19 条手册样例确定性覆盖；输出逐位 0/1 逻辑电平而非硅级电压/边沿定时波形，Φ 真机未测定、未做硅级测定。
- UART3（A↔B IPC 实际链路）的 SMR 字节视图仍沿用固件实测，本轮只在 UART1 接线，不伪造 A↔B 自然同步事件。

## 3. 验证结果

- 探针 [`probe_r102_uart_sync_mode2.py`](../../qemu-fr/tools/probe_r102_uart_sync_mode2.py) **20 PASS / 0 FAIL**（静态 9 + 动态 11），artifact `results/analysis/artifacts/r102_uart_sync_mode2/r102_uart_sync_mode2.json`。
- 动态真实 `d300-a` QEMU：19 条 `FR-UART-SYNC-TEST` 全 PASS 且往返解码一致；客户机自然写 UART1 TDR 产生 2 条 `SYNC-STATE`（`smr=0x4F`/`escr=0x00`、`role=1`/`active=1`/`bits=8`/`sck=8`、`data=[0x00,0x05]`、位串 `00000000`/`00000101` 均按独立 Python 纯函数重放 0 失配、data/seq 多值非恒真）；默认关组 0 条 `SYNC-STATE`。
- `wsl_build.sh -Werror` 全绿；`--spi-selftest` 24/24、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`audit_assertions.py` 267 探针 0 FAIL/75 既有 WARN、`audit_boundaries.py` `device_vars=248`/`undocumented_device=35` 不增；按约定普通轮次不跑全量 `gate_all.sh`（102 < 123）。

## 4. 仍开放（P2 §4 / P1 §1 后续方向）

1. 自主逐位电压/边沿定时引擎与真机 Φ 测定、硅级停止位级时序；
2. mode 2 主从切换与 mode 4 I²C 总线仲裁的自然事件源；
3. P1 §1 G1 flag4 `0x2000`、G2 cmd5/cmd7 双边握手自然外设事件源，以及 B 侧对 `0x03`/`0x04`/`0x18`/`0x2c` 的自然应答闭环。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO> && python3 qemu-fr/tools/probe_r102_uart_sync_mode2.py'
python3 qemu-fr/tools/check_upload_rules.py
```
