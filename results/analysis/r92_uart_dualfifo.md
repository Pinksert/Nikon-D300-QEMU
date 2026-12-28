# Round 92–94：FR80 UART 双 FIFO 独立物理缓冲、RLT50 OUTL/GATE/TMO 语义与 C01 载荷解码

> 日期：2026-12-28
> 基线：Round 91（`2a972a1`）
> 性质：外部改进补丁落地，默认路径逐字节零改动、不破坏既有 71 维 gate

## 1. 组成与一手依据

本轮落地一组三项改进，依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）：

### 1.1 UART 双 FIFO 独立物理缓冲（`d300_uart_dualfifo.c/.h`，Round 92）

Ch.24 §24.4.7 FCR1:FSEL / §24.4.8 FCR0:FE1/FE2/FCL1/FCL2 / Table 24-9：
- `FSEL=0` → TX=FIFO1、RX=FIFO2；`FSEL=1` → TX=FIFO2、RX=FIFO1；
- FCR0 的 `FE1/FE2`（bit0/bit1）独立使能对应 FIFO（0 禁用并清空），`FCL1/FCL2`（bit2/bit3）独立清除对应 FIFO；
- 两组 64 字节独立环形缓冲（`D300UartDfRing`），纯函数实现 `reset_all`/`clear`/`rx_id`/`tx_id`/`count`/`push`/`pop`/`apply_fcr0`/`selftest`。

在 `nikon_d300.c` 的 `D300AUart` 新增 `dualfifo`/`df`，仅 UART1（`reg_size>=16`）启用时：`rx_count`、`rx_poll` 入队、`read` 出队、`write(+0x0f)` FCR0 清除全部走新缓冲路径；`D300_A_UART_DUALFIFO_LOG=1` 输出 `FR-A-UART: DUALFIFO-STATE` 行，`D300_A_UART_DUALFIFO_SELFTEST=1` 重放 9 组样例。默认关（`dualfifo==0`）逐字节沿用原单 `rx_buf[]`，零改动。

### 1.2 RLT50 TMCSR OUTL/GATE/TMO 语义（Round 94）

`d300_rlt_csr.c/.h` 新增纯函数 `d300_rlt_outl`（bit5）/`d300_rlt_gate`（bit8）/`d300_rlt_tmo_level`（one-shot `RELD=0` 计数中反相、reload `RELD=1` 随 `toggled` 翻转）/`d300_rlt_count_allowed`（`CNTE=1` 且 `!GATE` 或 `gate_pin_high`），并在 `d300_rlt_csr_selfcheck` 补 13 条断言。`RLT-CSR` 诊断行尾追加 `outl=%d gate=%d tmo=%d`，保持对 R88 探针的向后兼容。

### 1.3 B-CPU C01 载荷解码（Round 94，`d300_ab_bridge.py`）

新增纯函数 `decode_c01_payload(raw)`：识别 `0x01 0x03` 头，提取 A-CPU slot1 处理函数 `0x082572` 与 `[0xAA,0xAA,0xAA]` 比对的 3 字节版本/状态字段；只读、不改桥接流量。`--spi-selftest` 新增 4 条断言（B 真实固件版本 `01 03 31 31 31`→`'111'` 且≠`0xAA`、正对照 `AA AA AA`、截短帧负对照、重映射互补和恒为 `0xFF`）；`--spi-trace-c01` 配合 `--spi-duplex` 打印解码摘要，`c01_decode` 入结果字典。

## 2. 验证结果

- `bash tools/wsl_build.sh`（`-Werror`）：`d300_rlt_csr.c`、`d300_uart_dualfifo.c`、`nikon_d300.c` 重编 + 链接全绿。
- 三处自检全 PASS：`FR-RLT-CSR-TEST PASS (fails=0)`（含 OUTL/GATE/TMO 新断言）、`FR-UART-DUALFIFO-TEST PASS (fails=0)`（9 组路由/隔离/清除/溢出/回绕/非法 id）、`--spi-selftest` **24/24 PASS**（新增 4 条 C01 解码断言）。
- 快速验证全绿：`--spi-duplex` 默认 PASS、`probe_r88_rlt_csr.py` 20/20、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_natural_fat32.py` 64 项、`probe_cf.py` 52 项；`audit_assertions.py` 259 探针 0 FAIL / 75 既有 WARN；全仓 `py_compile` 404 个 `.py` 0 语法错误。
- 新增 3 个双 FIFO 旋钮已入 `qemu-fr/docs/device-env-vars.md(.en.md)`，`audit_boundaries.py` `device_vars=240` / `undocumented_device=35`（不增）；`check_local_paths.py` 1637 文件 0 处本地路径。
- 按约定普通轮次不跑全量 `gate_all.sh`（92 < 123）。

## 3. 仍开放边界

- 双 FIFO 仅 `reg_size>=16` 的 UART1 启用，TX 侧 FIFO 独立发送调度未建模（`apply_fcr0` 的 `fcr1` 参数保留给未来 TX/RX 策略门控）；RLT50 `GATE` 引脚电平由诊断参数传入，未接真实外部引脚；C01 解码为只读离线辅助，未与 A-CPU slot1 中断处理动态联动。
- 以上均为默认关、一手规格参照模型层，未做真机硅级测定。

## 4. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO>/qemu-fr && bash tools/wsl_build.sh'
wsl.exe bash -lc 'cd <REPO>/qemu-fr && QEMU=<QEMU_BUILD>/qemu-system-fr python3 tools/d300_ab_bridge.py --spi-selftest'
wsl.exe bash -lc 'cd <REPO>/qemu-fr && D300_A_UART=1 D300_A_UART1=1 D300_A_UART_DUALFIFO=1 D300_A_UART_DUALFIFO_SELFTEST=1 <QEMU_BUILD>/qemu-system-fr -M d300-a -nographic -monitor none -serial none -d unimp -D /tmp/df.log -bios <REPO>/data/A3000111.bin'
python3 qemu-fr/tools/check_upload_rules.py
```
