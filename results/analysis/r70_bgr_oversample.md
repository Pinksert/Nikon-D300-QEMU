# Round 70 — FR60 异步过采样下限门控（R68 BGR 分频模型规范化补强）

> 基线：`8f648ee`（Round 69）；本轮改 `nikon_d300.c`（默认关）、新增探针与文档，快速验证全绿，按约定未跑全量 `gate_all.sh`。
> 外部来源：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队「Infineon FR60 MB91470/480 硬件手册」Ch.15 / Ch.32 与 §5「P2 外设时序近似 / UART BGR」速查行；一手规格 AN205225 §2.3.6、MB91460 FR60 User Manual Ch.32。

## 1. 依据与架构边界

FR60 手册对异步模式的 BGR 重载值给出过采样下限：

- **AN205225 §2.3.6**（FR/CY91460 USART Application Notes）：外时钟 CLKP 16/20/24/25/48 MHz 下，分频比范围 `5..32768`（最小分频比 5，即重载值 `v >= 4`）；
- **MB91460 FR60 User Manual §6.1**：因 RX 过采样滤波器，建议最小分频比 4（重载值 `v >= 3`）；异步模式需 `v >= 4`（5× 内部过采样）。

两处口径略有差异（v≥3 或 v≥4），默认取更保守的 `v >= 4`，并允许通过 `D300_A_UART_BGR_MIN_V` 在 1..65535 内配置。`v=0` 仍表示重载计数器停止（R68 语义不变）。

**架构边界**：FR60 与 D300 的 FR80 同指令族但片内外设地址需逐一核对，本轮只引入手册的过采样下限规则，寄存器布局仍沿用 D300 固件实测布局，Φ 仍为显式模型旋钮 `D300_A_UART_CLK_HZ`（真机未测定）。

## 2. C 侧实现（`qemu-fr/hw/fr/nikon_d300.c`）

在 R68 的 `D300AUart` BGR 分频模型上补默认关门控：

- 新增字段 `int bgr_oversample`、`uint32_t bgr_min_v`，由 `d300_a_uart_add()` 解析 `D300_A_UART_BGR_OVERSAMPLE`（默认 0）、`D300_A_UART_BGR_MIN_V`（默认 4，范围 1..65535）。
- 新增纯函数 `d300_a_uart_bgr_oversample_ok(u, v)`：默认关（`bgr_oversample==0`）或 `v==0` 恒返回 true；启用时要求 `v >= bgr_min_v`。
- `d300_a_uart_bps()` 增加 `!d300_a_uart_bgr_oversample_ok(u, v)` 判据：非法时返回 0，调用方回退固定定时器时长（10000ns/2000000ns），与 `v==0` 停计数器区分。
- `BGR-TIMING` 日志行尾追加 `oversample=ok|invalid`（位于既有 `(FR60 b=Phi/(v+1))` 之后，对 R68 探针正则向后兼容）。

**零回归保证**：`bgr_oversample=0`（默认）时 `oversample_ok` 恒 true，R68 分频模型逐字节零改动；`bgr_timing=0`（默认）时整条 BGR-TIMING 日志与定时器路径均不触发。

## 3. 验证结果

- `probe_r70_bgr_oversample.py`：**8 PASS / 0 FAIL**（静态 4：8 处 C 锚点、环境变量文档、外部手册来源、纯函数 8 组边界；动态 4：真实 `d300-a` QEMU 三组对照）。
  - 16MHz 开下限（`MIN_V=4`）：固件 UART0 `0x1457`(5207)、UART1 `0x000f`(15)、UART3 `0x0031`(49) 全部 `oversample=ok`，bps=3072/1000000/320000、frame_ns=3255208/10000/31250 与 R68 一致。
  - 反事实 `MIN_V=6000`（高于固件全部 BGR）：同一固件 BGR 全 `oversample=invalid`、bps=0、frame_ns=0，回退固定定时器——证明门控真实生效而非恒真断言。
  - 默认关组：0 条 BGR-TIMING，原 `BGR = 0x0031 (49)` 日志完好。
- `ninja -C "$QEMU_SRC/build-fr" qemu-system-fr`（`-Werror`）全绿零告警；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r68_uart_bgr_timing.py` 10/10、`check_local_paths.py` PASS。
- `audit_assertions.py` 240 探针 0 FAIL / 75 既有 WARN（新探针无新增 WARN）、`audit_boundaries.py` device_vars=186（+2 为本轮两旋钮，已入文档）/ undocumented_device=31。

## 4. 仍开放边界

- `D300_A_UART_BGR_MIN_V` 默认 4 依据 AN205225 最小分频比 5；MB91460 建议值 v≥3 的差异以可配置旋钮覆盖，未在 D300 真机硅级测定。
- FR60 手册 FCR/FSR 的 RXL 触发级编码与 D300 A 侧 UART 私有布局（`+0x0c` 直接字节阈值）存在差异，未照搬，保持既有 `probe_acpu_uarts.py` 回归语义。
- 复现：`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r70_bgr_oversample.py`。
