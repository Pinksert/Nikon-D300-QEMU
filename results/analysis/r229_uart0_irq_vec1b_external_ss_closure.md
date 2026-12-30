# Round 229（P1 §1）：A UART0 `D300_A_UART0_IRQ=1` 接线落地与 vec `0x1B` 外部 `"SS"` 注入派发缺口

- **日期**：2026-12-30
- **性质**：静态代码核验 + 定向动态取证；不改 C 行为逻辑（仅同步用户提供的默认关接线改动），不写自然 RAM、不合成 flag/IRQ/poke；外部 AF_UNIX socket 仅注入真实串口字节 `"SS"`，P1 仍 OPEN
- **探针**：`qemu-fr/tools/probe_r229_uart0_irq_vec1b_external_ss_closure.py`（**8 PASS / 0 FAIL**）
- **工件**：`results/analysis/artifacts/r229_uart0_irq_vec1b_external_ss_closure/r229_uart0_irq_vec1b_external_ss_closure.json`
- **编译**：`python3 tools/install_into_qemu.py $HOME/qemu && ninja -C $HOME/qemu/build-fr qemu-system-fr` → `[3/3]` 0 警告 0 错误，`strings` 含 `D300_A_UART0_IRQ`

## 1. 静态核验

### 1.1 `nikon_d300.c` 改动（默认关零影响）

- `D300AUart *uart0 = NULL;`，`D300_A_UART=1` 时 `uart0 = d300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK");` 保存返回值。
- `if (uart0 && d300_env_on("D300_A_UART0_IRQ"))` 绑定 `env = &cpu->env`、`rx_vec = 0x1Bu`、`rx_lvl = 1u`，创建虚拟时钟 `d300_a_uart_rx_cb` 并于 500000 ns 后武装；回调每 50000 ns 重武装。
- `d300_a_uart_rx_cb` 对 `reg_size < 16` 分支：`u->env && (u->regs[0x02] & 0x02u) && !u->rx_pending_irq` 且 `d300_a_uart_rx_count(u) > 0` → `u->regs[0] |= 0x04u`（RDRF）、`qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x00060]: raise RX IRQ vec=0x1b lvl=1 (cnt=%d)")` 并 `fr_request_irq(u->env, 0x1B, 1)`。纯函数 `_uart0_irq_required` 真值表非恒真。

### 1.2 16-bit `dmovh` 位宽兼容性（确认无需改造）

- `d300_a_uart_ops` 为 `.valid = { .min_access_size = 1, .max_access_size = 2 }` + `DEVICE_BIG_ENDIAN`，`d300_a_uart_read/write` 逐字节大端循环。
- `0x64`（BGR，`off=4,size=2`）：写后 `if (off <= 5 && (off + size) >= 6)` 合并 `u->bgr`；`0x66..0x67`（`off=6,size=2, dr_off=7`）：读时 `a=6` 取高字节、`a=7` 命中 `dr_off` 先 poll/弹出 RDR 再拼为 `(regs[6] << 8) | regs[7]`；写时 `a=7` 命中 `dr_off` 发送低字节，与 `uart3`（`0x90`, `reg_size=8`, `dr_off=7`）完全一致。
- 固件侧：`0x088A44`/`0x0899BE` `dmovh #100`（`@0x64` BGR 写 `0x1457`/`0x0A2B`），`0x089B74`/`0x089C04` `dmovh #102`（`@0x66..67` 读 RDR，`extub` 取低字节）。

### 1.3 vec `0x1B` 派发与当前槽位身份

- 向量表 `0x0FFF90 → 0x080BD4`（ICR `[0x44B]=0x1A`，`0x08024E`/`0x0F8264` 两处初始化）；ISR `0x080BDC #0x3F048,r4` → `0x080BE2 ld r4,r0` → `0x080BEA call r0` 按槽派发，零值走 `0x081336`。
- 纯底座槽 `[0x3F048]` 仅取 `{0, 0x88A96}`；`0x88A96` 是开机 UART ch.0 复位回调（`0x088A98 dmovh #102`、`0x088AA2 stb r1,r0` 写 `[0x3F110]`），**不解析 `"SS"`**。
- `"SS"` 握手 RX ISR `0x89B60`（含 `sta_tsk(2,0)` #4 `0x89BD4`）由 `0x899A0` 装入 `[0x3F048]`；`0x89BEA` 由 `0x89850` 装入。

## 2. 定向动态取证（8 PASS / 0 FAIL，3 组 20 s 对照）

| 组 | 开关与输入 | vec `0x1B` 受理 | `0x080BD4` / `0x899A0` / `0x89B60` | `[0x3F048]` |
|---|---|---|---|---|
| A | `D300_A_UART=1` 无 `D300_A_UART0_IRQ` | 0 | 0 / 0 / 0 | 仅开机写 |
| B | + `D300_A_UART0_IRQ=1` 无注入 | 0 | 0 / 0 / 0 | 仅开机写 |
| C | + 外部 AF_UNIX 注入 `"SS"` | **2** | **2** / 0 / 0 | `{0, 0x88A96}` |

- A/B/C 均 `phase=spi`、`error=None`、B→A 流量 >100；A/B/C 实见 `FR-A-UART[0x00060]: wr 0x00064 = 0x14` / `0x00065 = 0x57` / `BGR = 0x1457 (5207)`，证明 16-bit `dmovh` 逐字节写入正确。
- C 组实见 `FR-A-UART[0x00060]: raise RX IRQ vec=0x1b lvl=1 (cnt=2)` 与 `(cnt=1)`，`FR: 受理中断 vec=0x1B lvl=1 → 0x00080bd4` 2 次（steps `2868858429`/`2868858507`）——**新接线已成功把外部串口字节变成 A-CPU vec `0x1B` 中断**。
- 但 C 组 `[0x3F048]` 全量写仍仅 `{0, 0x88A96}`，`0x899A0`/`0x89B60` 全 0：注入的 `"SS"` 被 `0x080BEA call r0` 派发给开机回调 `0x88A96`，握手路径 `0x89B60 → 0x89BD4 sta_tsk(2,0)` 仍不可达。

## 3. 结论与边界

用户提供的 C 改动、编译与 16-bit `dmovh` 位宽判断全部核实；`D300_A_UART0_IRQ=1`（默认关）已在 QEMU 侧补齐 A UART0 → vec `0x1B` 的真实 IRQ 接线。用户在 3 s 窗口未见 `0x89B60` 命中的原因现已精确定位：**并非 IRQ 未触发，而是 `[0x3F048]` 尚未由 `0x899A0` 装入手握手 ISR `0x89B60`，vec `0x1B` 触发时派发到开机回调 `0x88A96`**。

下一步真实缺口收敛为 `0x899A0`（`0x89850` 同）装配链与上游状态源；本轮不外推 `0x899A0` 上游、不伪造槽值/flag/IRQ、`"SS"` 仅为外部对端串口帧注入实验，P1 仍 OPEN；未跑全量 `gate_all.sh`。
