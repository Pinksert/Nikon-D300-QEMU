# Round 228（P1 §1）：QEMU A 侧双串口建模完整度差异与 `0x60..0x67` 16-bit `dmovh` 宽度兼容性审计

- **日期**：2026-12-30
- **性质**：纯只读取证（静态代码审计 + 既有默认关开关 `D300_A_UART` 对照），不改 C/H、不写自然 RAM、不注入 IRQ/flag/parser 输入，P1 仍 OPEN
- **探针**：`qemu-fr/tools/probe_r228_uart0_vs_uart3_model_completeness_audit.py`（**6 PASS / 0 FAIL**）
- **工件**：`results/analysis/artifacts/r228_uart0_vs_uart3_model_completeness_audit/r228_uart0_vs_uart3_model_completeness_audit.json`
- **代码基线**：`git diff --stat e2b5d5b HEAD -- qemu-fr/hw/fr/ qemu-fr/target/fr/` 为空（用户所列代码位置与当前 HEAD 逐字一致）

## 1. 静态核验

| 维度 | `0x90..0x97`（`vec 0x24`） | `0x60..0x67`（`vec 0x1B`） |
|---|---|---|
| 注册 | `D300_A_UART3=1` → 保存 `uart3`，`tdre_ready=1`/`SSR.TDRE=1` | `D300_A_UART=1` → `d300_a_uart_add(0x00060,8,7,"d300-a.uart60","D300_A_UART_SOCK")` **返回值丢弃**，无 `uart0` 变量、无 `D300_A_UART0_IRQ` |
| RX IRQ | `D300_A_UART3_IRQ=1` → `rx_vec=0x24`、`rx_lvl=1`、`rx_timer` | **无** |
| TX IRQ | `D300_A_UART3_TX_IRQ=1` → `tx_vec` 默认 `0x13`/`tx_lvl=1`，可经 `getenv("D300_A_UART3_TX_VEC"/"_LVL")` 覆写 | **无** |
| 诊断模块 | `d300_uart3_ipc.c`/`d300_uart3_frame.c`/`d300_uart3_rxgate.c`（仅 `base==0x00090u`），`getenv("D300_A_IPC_RESP_FIRST")` + 3 套 `*_SELFTEST` | **无** |
| `D300_EVT` | — | 位于 B 侧 `d300_b_init`（`d300_add_evt` + `d300_evt.c`，配合 `-global fr-cpu.inject-vec=0x1B` 的注入替身），非 A 侧 UART0 自然建模 |

**16-bit `dmovh` 宽度兼容性（确认无问题）**：`d300_a_uart_ops` 为 `.valid = { .min_access_size = 1, .max_access_size = 2 }` + `.endianness = DEVICE_BIG_ENDIAN`，`d300_a_uart_read/write` 按 `for (i=0; i<size; ...)` 逐字节大端处理；固件 `dmovh #100`（`@0x64` BGR 写：`0x088A44` 写 `0x1457`、`0x0899BE` 写 `0x0A2B`）与 `dmovh #102`（`@0x66..67`：`0x089B74`/`0x089C04` 读，`extub r4` 取 `dr_off=7` 即 `[0x97]` RDR）均合法。读路径在 `a == dr_off` 时先 poll/弹出 RDR 到 `u->regs[a]`，再执行 `v = (v << 8) | u->regs[a]`，故 2 字节大端读的低字节正是新鲜 RDR。

## 2. 动态对照（6 PASS / 0 FAIL，10 s × 2）

- **默认底座**：vec `0x24` 自然受理 >100 次（与 R227 的 `0x0AD28E`/`[0x41952]` 闭环一致），无 `FR-A-UART[0x00060]` 行（UART0 未建）。
- **`D300_A_UART=1`（既有开关，无 IRQ 注入）**：unimp 实见 `FR-A-UART[0x00060]: reset`、`wr 0x00064 = 0x14`、`wr 0x00065 = 0x57`、**`BGR = 0x1457 (5207)`**，证明 16-bit `dmovh #100` 已逐字节正确写入；但 `0x899A0`（握手/BGR `0x0A2B`/装 `0x89B60`）、vec `0x1B` ISR `0x080BD4` 与 `FR: 受理中断 vec=0x1B` 全 0 → **缺的是 IRQ 接线，而非 MMIO 宽度**。

## 3. 结论与边界

用户的完整度对比与两点实验前提均核实：现成可测路径是 `0x90..0x97`（`vec 0x24` + `0x0AD28E → [0x41952]`），而 `0x60..0x67` 若要实验需先保存 `uart0` 指针并新增默认关 `D300_A_UART0_IRQ=1` 绑定 `rx_vec=0x1B`；16-bit `dmovh` 宽度本身已兼容，无需额外改造读/写宽度。本轮未修改 C/H、未添加旋钮、未注入 vec `0x1B` 或 `"SS"`/`"ES"` 帧，P1 仍 OPEN；未跑全量 `gate_all.sh`。
