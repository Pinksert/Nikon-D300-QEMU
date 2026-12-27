# Round 64：C 侧帧重映射可观测性增强 + CLI 接入，25s 长窗复核 R63

> 承接 R62（帧重映射落实到 `nikon_d300.c` 的 `D300_A_IPC_RESP_FIRST`）与 R63（修正 bit3 上游归因、实测双桥边界）。本轮为 C 侧帧重映射补默认关的映射帧日志与计数，并接入主桥接 CLI，使验证 C 侧映射不再依赖侵入式 `reglog-on-pc`；另用 25s 长窗复核 R63 对位图 bit3 函数族的归因。新增 `probe_r64_ipc_remap_log.py`（**10 PASS / 0 FAIL**）。改 `nikon_d300.c` 与 `d300_ab_bridge.py`，默认路径零改动。

## 1. C 侧映射日志与计数（`nikon_d300.c`，默认关）

| 位置 | 实现 |
| --- | --- |
| `D300AUart`（`:1103`） | 新增 `int ipc_resp_log`、`uint32_t ipc_resp_frames`（默认 0） |
| `d300_a_uart_ipc_remap()`（`:1136`） | 帧末 `0xFE→~X'` 时 `ipc_resp_frames++`；仅 `ipc_resp_log!=0` 打印 `IPC-REMAP frame#N 0x01->X' 0xFE->~X' (X'+Y'=0xFF)` |
| `d300_a_uart_reset()` | 复位 `ipc_resp_frames=0`（`ipc_resp_log`/`ipc_resp_x` 为配置、不随复位清） |
| `d300_a_init()`（`:1672`） | 读 `D300_A_IPC_RESP_LOG` 设置 `uart3->ipc_resp_log`，武装日志行含 `log=%d` |

验证 C 侧映射从「须挂 `reglog-on-pc=0x0ACF0C` 读 `[0x41A5E]`」升级为「`D300_A_IPC_RESP_LOG=1` 直接读 `IPC-REMAP frame#N` 计数」，不扰动 A 侧任何时序；默认关（`ipc_resp_x==0` 或 `ipc_resp_log==0`）逐字节零改动。

## 2. 主桥接 CLI 接入（`d300_ab_bridge.py`）

- `--spi-response-first=0xNN`（`int(s,0)` 解析，1..255）：透传 `D300_A_IPC_RESP_FIRST`；
- `--spi-response-log`：透传 `D300_A_IPC_RESP_LOG=1`；
- `--spi-duplex` 输出追加 `A/B IPC-REMAP: env=... frames=N first=...` 行；
- 默认 `None/False`：`--spi-duplex` 行为与 R58/R62 完全一致。

实测 `FWB=data/B3000111.bin python3 d300_ab_bridge.py --spi-duplex --spi-response-first=0x03 --spi-response-log`：`IPC-REMAP frame#1 0x01->0x03 0xfe->0xfc (X'+Y'=0xFF)`、`cmd02_windows=2`、`steady_0xFF=True`、`PASS [SPI-DUPLEX]`。

## 3. 25s 长窗复核 R63 归因

| 采样点 | 语义 | 11s（R63） | 25s（R64） |
| --- | --- | --- | --- |
| `0x09DF8E` | bit3 置位条件比较 | 0 命中 | **0 命中** |
| `0x09DF96` | bit3 置位 `borl #8` | 0 命中 | **0 命中** |
| `0x09DB90` | bit2 置位 `borl #4` | 1 次 | **1 次** |

R63 结论在时间维度稳固：`0x09DD..0x09DF` 位图置位函数族在 cmd 0x02 交互期间从未被调用，与运行窗长短无关；`[0x41A5C]=3` 的自然上游缺口仍需真实外设事件源。

## 4. 验证

- `probe_r64_ipc_remap_log.py` **10 PASS / 0 FAIL**（静态 2、动态 8；真实双机 QEMU 全量）；`py_compile` OK
- `ninja qemu-system-fr` 编译通过；`--spi-selftest` 20/20、`--spi-duplex` 默认回归 PASS、`--spi-response-first=0x03 --spi-response-log` 透传 PASS（`frames=1`、`cmd02_windows=2`、`steady_0xFF=True`）
- `audit_assertions.py` **233 探针 0 FAIL / 75 既有 WARN**（无新增）、`audit_boundaries.py` `undocumented_device=31` 不变、`device_vars` 180→182（R62 新增 `D300_A_IPC_RESP_FIRST` 与 R64 新增 `D300_A_IPC_RESP_LOG`，均已在 `device-env-vars.md(.en.md)` 文档化，未文档化设备夹具数不变）

## 5. 全量 gate 结论

实跑 `bash qemu-fr/tools/gate_all.sh`（WSL Debian `/home/poohfch/qemu/build-fr/qemu-system-fr`，约 26 分钟）：**71 维中 70 通过，1 失败（0 SKIP）**。唯一失败为 `D442 事件22自然链` 报 `rc=2`「已有 qemu-system-fr 进程在运行（不杀既有进程）」——系 13:30 定时任务并发启动 QEMU 与全量 gate 撞车所致，与 R64 的 C 改动无关；确认无残留进程后单独复跑 `probe_d442_event22_chain.py` **28/28 PASS**，合并结论为 **71/71 全绿**。其余 70 维全通过，含涉及本次改动的 `A-CPU UART 模型` 7/7、`A/B 双 CPU 桥接`、`B-CPU IPC帧口/逐字节RX` 17/17、`单指令差分` 2624/2624、`覆盖总账` 168/168（100%）、`恒真断言审计` **233 探针 0 FAIL / 75 既有 WARN**（无新增）、`多上下文真实屏幕`（180 md5）实跑未 SKIP。`D300_A_IPC_RESP_FIRST`/`D300_A_IPC_RESP_LOG` 默认关，默认路径逐字节零改动，71 维零回归。
