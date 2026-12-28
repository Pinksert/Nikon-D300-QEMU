# Round 104：UART3 字节级 IPC 帧滑窗与 `0x0AD316` 校验门运行期自然联动（P1 §1）

> 日期：2026-12-28
> 基线：Round 103（`3215fbc`）
> 性质：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」主线，闭环 Round 103 遗留的「UART3 字节级 IPC 帧接收与 `0x0AD316` 校验门运行期自然联动」；默认路径零改动、不伪造上游事件

## 1. 核心结论

Round 103 把 UART3（`0x90..0x97`，vec `0x24`）寄存器配置与 11 字节帧契约锚定到 FR80 MB91610 一手规格，但校验门仍在配置写路径静态判定。本轮依据同手册 Ch.24 §24.4.2 Table 24-6（`MD2MD1MD0=010` 时钟同步、每 SCK 采样 1 字节）、§24.5.1 Fig.24-13（SCK 边沿逐字节采样）、§24.5 Table 24-12（RX 中断条件），在 UART3 **逐字节 RX 路径**落地 11 字节滑动窗口与 `0x0AD316` 校验门运行期聚合模型（`d300_uart3_frame.c/.h`，4 纯函数，默认关 `D300_A_UART3_FRAME=1`）：

| 规格/契约点 | 本轮模型（纯函数） | 客户机自然证据 |
|---|---|---|
| Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13：SCK 逐字节采样 | `d300_uart3_frame_push()` 每 RX 字节推进 1 字节，满 11 字节窗口左移 1 字节 | 真实双机自然 RX 字节流 23 个完整窗口 |
| Round 50/58 统一帧 `X 00×9 Y` | `d300_uart3_frame_gate()`：`1`=通过（`frame[1..9]` 全 0 含 `frame[9]==0` 且 `X+Y==0xFF`）、`0`=中间非零、`-1`=互补校验失败 | 窗口 21 出现 `01 00×9 FE`、`gate=1`，与 `0x0AD316` 通过点帧契约一致 |
| 运行期校验门统计 | `frames`/`pass`/`fail` 累计计数，`IPC3-FRAME` 逐窗诊断 | 23 窗中 `pass=1`、`fail=22`，`gate∈{0,1}` 非恒真、首字节 6 值非恒真 |

**意义**：把 `0x0AD316` 校验门从「静态帧契约核验」推进到「真实双机自然 SPI 字节流逐窗判定」，逐行与独立 Python 滑窗+校验门纯函数重放 0 失配；c01 协商期字节流产生 22 个中间非零窗口（`gate=0`）、稳态应答帧产生 1 个通过窗口（`gate=1`），证明模型非恒真且忠实反映真实 RX 字节序。服务 P1 §1 A↔B IPC 主线，不接管 UART3 寄存器/定时器/IRQ、不改客户机内存、不伪造上游事件。

## 2. 与既有模型的关系与诚实边界

- 与 Round 103 互补而非重复：R103 在 UART3 配置写路径解码 `SMR/ESCR/SCR/BGR` 与静态帧契约；本轮在 `d300_a_uart_rx_poll()` 的逐字节 RX 路径（经 `d300_a_uart_ipc_remap()` 之后，即客户机实际收到的字节）聚合 11 字节滑动窗口并判定 `0x0AD316` 校验门。
- 默认关 `D300_A_UART3_FRAME=1` 且 `_FRAME_LOG=1` 才在 UART3（`base==0x90`）输出 `IPC3-FRAME`；`_FRAME_SELFTEST=1` 经真实纯函数重放 10 条帧契约样例 + 1 组连续滑窗样例；默认 `uart3_frame==0` 逐字节零改动、无新定时器/IRQ、不接管中断仲裁。
- 滑窗以 11 字节为周期连续推进，故与固件实际帧边界在未对齐时会出现中间非零窗口（本轮 22/23 为 c01 协商/流水线填充期窗口，仅 1 个对齐通过），这是诊断窗口而非固件 RX 缓冲状态机；不宣称驱动 `[0x41848]` 长度计数器或 `[0x41A56]` 累加器。
- 诊断层不触碰 A Task8 自然激活、G1 flag4 `0x2000` 与 G2 `[0x3F0EA]` bit4/bit5 双边握手自然外设事件源；Φ 真机未测定、未做硅级电压/边沿测定。

## 3. 验证结果

- 探针 [`probe_r104_uart3_frame.py`](../../qemu-fr/tools/probe_r104_uart3_frame.py) **18 PASS / 0 FAIL**（静态 9 + 动态 9），artifact `results/analysis/artifacts/r104_uart3_frame/r104_uart3_frame.json`。
- 动态真实 QEMU：10 条 `FR-UART3-FRAME-TEST` 样例逐条 PASS 且与独立 Python 规格 0 失配；连续滑窗样例 `frames=12 pass=2 fail=10 PASS`；真实双机 `--spi-duplex` 自然 RX 字节流产生 23 条 `IPC3-FRAME`（23 窗独立滑窗+校验门重放 0 失配，`gate∈{0,1}`、首字节 6 值 `00/01/03/31/32/67`）；默认关 + `_FRAME_LOG=1` 同刺激 0 条 `IPC3-FRAME`。
- `wsl_build.sh -Werror` 全绿；`--spi-selftest` 24/24、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`probe_r71..r103` 全 0 FAIL、`audit_assertions.py` 269 探针 0 FAIL/75 既有 WARN、`audit_boundaries.py` `device_vars=254`/`undocumented_device=35`（本轮 +3 环境变量、无未文档化设备变量）、改动文档相对链接 0 broken；按约定普通轮次不跑全量 `gate_all.sh`（104 < 123）。

## 4. 仍开放（P1 §1 / P2 §4 后续方向）

1. A Task8 `0x0ACC9C` 自然激活、G1 flag4 `0x2000` 与 G2 `[0x3F0EA]` bit4/bit5 双边握手自然外设事件源，以及 B 侧对 `0x03`/`0x04`/`0x18`/`0x2c` 的自然应答闭环；
2. UART3 字节级 RX 帧与固件 `[0x41848]`/`[0x41A56]` 运行期 RAM 状态的自然联动（本轮仅诊断窗口，不宣称接管固件缓冲状态机）；
3. 自主逐位电压/边沿定时引擎、真机 Φ 测定与硅级停止位级时序。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO>/qemu-fr && python3 tools/probe_r104_uart3_frame.py'
python3 qemu-fr/tools/check_upload_rules.py
```
