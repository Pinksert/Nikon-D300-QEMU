# Round 105：UART3 长度门 `0x0AD304..0x0AD314` 与校验门 RAM 状态机绑定（P1 §1）

> 日期：2026-12-28
> 基线：Round 104（`9edaf1d`）
> 性质：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」主线，闭环 Round 104 遗留的「滑窗未与固件 `[0x41848]` 长度计数 / `[0x41A56]` 累加器 RAM 状态绑定」；默认路径零改动、不伪造上游事件

## 1. 核心结论

Round 104 在 UART3（`0x90..0x97`，vec `0x24`）逐字节 RX 路径落地 11 字节滑动窗口，但其诊断窗口未绑定固件真实的 RAM 长度计数与累加器状态。本轮依据 FR80 MB91610 一手规格 Ch.24 §24.4.2 Table 24-6（`MD2MD1MD0=010` 时钟同步、每 SCK 采样 1 字节）、§24.5.1 Fig.24-13、§24.5 Table 24-12，并把 Round 49 静态反汇编确认的 A 侧固件接收门控段（`0x0ACFEE..0x0AD442`）锚定为纯函数状态机，在 UART3 RX 逐字节路径**只读观测客户机 RAM**（`0x41844` len、`0x41848` 长度计数、`0x4184A` 接收计数、`0x41A63` 累加和、`0x41A56` 门控/重试标志），落地 `d300_uart3_rxgate.c/.h`（7 纯函数，默认关 `D300_A_UART3_RXGATE=1`）：

| 固件站点（R49 静态反汇编） | 本轮模型（纯函数） | 客户机自然证据 / 反事实 |
|---|---|---|
| `0x0ACFEE..0x0ACFF4` `[0x41848]=0x0002` 初始化 | 初值旋钮，`d300_uart3_rxgate_len_target()` = `len + [0x41848] - 1`（16 位环绕） | 自然流 `[0x41848]` 取 `0000/0002/0003/0005` 非恒真（`0x0002` 为固件初值） |
| `0x0AD2E4..0x0AD2F6` `count==len` 末字节加进 `[0x41848]` | `d300_uart3_rxgate_last_add()`：`0x0002+FE=0x0100`、`+FF=0x0101`、`+00=0x0002` | 纯函数样例确定性覆盖末字节累加（`fw_natural_fe`/`last_add_fe`/`last_add_ff`） |
| `0x0AD304..0x0AD314` 长度门 `target = len + [0x41848] - 1` 与 `count` 相等匹配 | `d300_uart3_rxgate_len_pass()` + `d300_uart3_rxgate_eval()`：`0`=长度门未通过 | 自然流 `len∈{0,3,9}`、`count∈{0..7, ...}`、`eval∈{0,1}` 非恒真，33 条逐行重放 0 失配 |
| `0x0AD316..0x0AD322` 校验门 `[0x41A63]==0xFF`，否则 `[0x41A56]|=0x09` | `d300_uart3_rxgate_cksum_pass()` + `d300_uart3_rxgate_fail_bits()` | `synth_ff` eval=2（通过）、`synth_fe` eval=1（失败置 `0x09`）、`fail_timeout` 置 `0x0C` |
| `0x0AD43A..0x0AD442` RLT50 2.5s 重试 `[0x41A56]|=0x0C` | `d300_uart3_rxgate_fail_bits(..., timeout=true)` | `fail_both` `0x20→0x2D`、`fail_cksum` `0x20→0x29`、`fail_timeout` `0x20→0x2C` |

**意义**：把 R49 的静态长度门/校验门语义从「合成帧反事实」推进到「真实双机自然 RX 字节流运行期只读客户机 RAM 状态绑定」，逐行按独立 Python 纯函数重放 `target`/`len_pass`/`cksum_pass`/`eval`/`last_add` 0 失配；自然 SPI 双机下 `[0x41848]` 保持小值、未触发末字节 `0x0100/0x0101` 累加（与 R49 CTR 桥自然 FE 响应不同），末字节累加到 `0x0100/0x0101` 由纯函数样例确定性覆盖，不伪造上游事件。服务 P1 §1 A↔B IPC 主线。

## 2. 与既有模型的关系与诚实边界

- 与 Round 104 互补而非重复：R104 在 `d300_a_uart_rx_poll()` 做纯字节级 11 字节滑动窗口与 `X 00×9 Y` 互补校验门；本轮在同一 RX 路径只读客户机 RAM 的 5 个固件变量，按 `0x0AD304..0x0AD322` 固件口径重放长度门+校验门组合判定，二者共同构成「字节流→固件 RAM 状态」的可观测链。
- 默认关 `D300_A_UART3_RXGATE=1` 且 `_RXGATE_LOG=1` 才在 UART3（`base==0x90`）输出 `IPC3-RXGATE`；`_RXGATE_SELFTEST=1` 经真实纯函数重放 10 条长度门/校验门样例 + 7 条末字节累加/失败位置位样例；默认 `uart3_rxgate==0` 逐字节零改动、无新定时器/IRQ、不接管中断仲裁。
- RAM 读取使用 `address_space_read(&address_space_memory, ...)`（大端 16 位组装），**只读**、不改客户机内存；诊断行在 `d300_a_uart_rx_poll()` 每收到 1 字节时采样一次，反映该时刻固件 RAM 快照，可能与固件 ISR 处理存在 1 字节级相位差，故逐行核验的是纯函数关系而非断言某个特定字节必然命中校验门。
- 本轮不接管固件 ISR、不写 `[0x41848]`/`[0x41A56]`、不驱动 A Task8 自然激活、G1 flag4 `0x2000` 与 G2 `[0x3F0EA]` bit4/bit5 双边握手自然外设事件源；Φ 真机未测定、未做硅级电压/边沿测定。

## 3. 验证结果

- 探针 [`probe_r105_uart3_rxgate.py`](../../qemu-fr/tools/probe_r105_uart3_rxgate.py) **19 PASS / 0 FAIL**（静态 9 + 动态 10），artifact `results/analysis/artifacts/r105_uart3_rxgate/r105_uart3_rxgate.json`。
- 动态真实 QEMU：10 条 `FR-UART3-RXGATE-TEST` eval 样例 + 7 条 aux 样例逐条 PASS 且与独立 Python 规格 0 失配；真实双机 `--spi-duplex` 自然 RX 字节流产生 33 条 `IPC3-RXGATE`（逐行纯函数重放 0 失配，`w41848∈{0000,0002,0003,0005}`、`count∈{0..7,...}`、`accum∈{0..5}`、`eval∈{0,1}`、`len∈{0,3,9}` 非恒真）；默认关 + `_RXGATE_LOG=1` 同刺激 0 条 `IPC3-RXGATE`。
- `wsl_build.sh -Werror` 全绿；`--spi-selftest` 24/24、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`probe_r103_uart3_ipc.py` 19/19、`probe_r104_uart3_frame.py` 18/18、`audit_assertions.py` 270 探针 0 FAIL/75 既有 WARN、`audit_boundaries.py` `device_vars=257`/`undocumented_device=35`（本轮 +3 环境变量、无未文档化设备变量）、改动文档相对链接 0 broken；按约定普通轮次不跑全量 `gate_all.sh`（105 < 123）。

## 4. 仍开放（P1 §1 / P2 §4 后续方向）

1. A Task8 `0x0ACC9C` 自然激活、G1 flag4 `0x2000` 与 G2 `[0x3F0EA]` bit4/bit5 双边握手自然外设事件源，以及 B 侧对 `0x03`/`0x04`/`0x18`/`0x2c` 的自然应答闭环；
2. `[0x41848]` 长度门目标 264/265 与正常 10 字节响应长度口径不一致的固件本意（R49 遗留），需结合真机或其它固件版本核对；
3. 自主逐位电压/边沿定时引擎、真机 Φ 测定与硅级停止位级时序。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO>/qemu-fr && python3 tools/probe_r105_uart3_rxgate.py'
python3 qemu-fr/tools/check_upload_rules.py
```
