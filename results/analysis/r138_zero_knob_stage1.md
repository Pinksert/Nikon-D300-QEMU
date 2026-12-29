# Round 138：stage-1「去旋钮化」两提案以默认关开关落地 + payload5[21] 属性链复核

> 对应 `KNOWN_ISSUES.md` §一.1（P1：A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
> 探针：`qemu-fr/tools/probe_r138_zero_knob_stage1.py`（**10 PASS / 0 FAIL**）。
> 工件：`results/analysis/artifacts/r138_zero_knob_stage1/r138_zero_knob_stage1.json`。
> 基线：`a329c7c`（Round 137）；本轮提交为 Round 138。

## 1. 摘要

用户附件 `d300_r136_zero_knob_and_cmd09_bundle.zip` 提供两份“去旋钮化”stage-1 补丁及一份分析文档，要求直接改成默认自然行为。按仓库长期硬约束「默认关、零回归」，本轮**不照搬默认切换**（照搬还会删除旧环境变量引用并破坏 `probe_r111_tx_irq_spi_gate.py` 的静态断言），而是把两提案等价落为两个**默认关显式环境变量**，旧变量与默认路径逐字节保留：

| 附件提案 | 本轮默认关开关 | 行为（仅显式开启时） |
| --- | --- | --- |
| 01 `nikon_d300.c`：UART3 mode 2 每个 TDR 写（含 `0x00`）都置 `tx_ack_pending` | `D300_A_UART3_MODE2_TX_ACK=1` | `(regs[3] & 0xE0) == 0x40`（SMR:MD2..0=010b）时，任意字节（含 `0x00`）置 ACK；旧 `D300_A_UART3_TX_ZERO_ACK` 与默认分支原位保留 |
| 02 `d300_ctr5c.c`：`D300_CTR5C_TX_IRQ_SPI_GATE` 未设置时默认开启 SPI 门控 | `D300_CTR5C_SPI_GATE_NATURAL=1` | 旧 `D300_CTR5C_TX_IRQ_SPI_GATE` 未设置或为空时置 `tx_irq_spi_gate=true`；旧变量显式设值（含 `=0`）始终优先，作为 opt-out |

同时独立复核了附件新增的 `payload5[21]`（`0x9F58D4BD`）属性链静态证据，并纠正了附件对指令 PC/操作数地址的混用；附件前段关于 `0x9F59705A` 的分类与 Round 137 实证冲突，以 Round 137 结论为准（5 处直接写全为清 0，非“非定值写者”）。

## 2. 实现与默认关保护

### 2.1 `qemu-fr/hw/fr/nikon_d300.c`

UART3 TDR 写路径在旧判定前插入显式开关分支：

```c
if (d300_env_on("D300_A_UART3_MODE2_TX_ACK")
    && (u->regs[3] & 0xE0u) == 0x40u) {
    u->tx_ack_pending = 1;
} else if (b != 0x00u) {
    u->tx_ack_pending = 1;
} else if (d300_env_on("D300_A_UART3_TX_ZERO_ACK")) {
    /* 旧 Round 109 语义原样保留 */
}
```

- 未设置新变量时，逐字节等价于 Round 137 默认路径。
- 仅为 mode 2（`SMR[7:5]=010b`）放行 `0x00` 字节；mode 0/1/4 的 `0x00` 仍不置 ACK。
- 保留旧 `c01_zero_skipped` 逻辑，既有 Round 109–124 探针的 `W_ZACK` 语义与静态断言不变。

### 2.2 `qemu-fr/hw/fr/d300_ctr5c.c`

```c
ctr5c_sock.tx_irq_spi_gate = d300_env_on("D300_CTR5C_TX_IRQ_SPI_GATE");
if (!ctr5c_sock.tx_irq_spi_gate
    && d300_env_on("D300_CTR5C_SPI_GATE_NATURAL")) {
    const char *sg = getenv("D300_CTR5C_TX_IRQ_SPI_GATE");
    if (sg == NULL || *sg == '\0') {
        ctr5c_sock.tx_irq_spi_gate = true;
    }
}
```

- 旧赋值原句保留，使 `probe_r111_tx_irq_spi_gate.py` 的字符串静态断言不失效。
- 新变量未开时默认行为零改动；显式 `D300_CTR5C_TX_IRQ_SPI_GATE=0` 即使同时开启新变量也不会被覆盖。

双语文档 `qemu-fr/docs/device-env-vars.md` 与 `device-env-vars.en.md` 已补两行说明；旧 `D300_A_UART3_TX_ZERO_ACK` 与 `D300_CTR5C_TX_IRQ_SPI_GATE` 条目保留。

## 3. 静态与纯函数复核

- **S0/S1 源码门控**：新 UART3 分支严格位于旧 `b!=0`/`ZERO_ACK` 之前且受 `d300_env_on` 门控；CTR5C natural 分支仅在旧 env 缺失/为空时置 true；未出现附件那种无条件 `if (b != 0x00u || (u->regs[3] & 0xE0u) == 0x40u)` 默认切换。
- **S2/S3 文档与旧探针兼容**：中英环境变量文档均记录两新开关并保留两旧开关；`probe_r111` 两条静态字符串断言仍成立。
- **S4 payload5[21] 属性链（B3000111，ROM base `0x40000`）**：
  - `0x9F58D4BD` 全镜像字节序列 **21 处**，与附件“21 处 u32 引用”一致。
  - 属性表项 `0x1CB28C` 12 字节 = `9f5b53c1 00187da0 00187e96`，即 `{0x9F5B53C1, 0x187DA0(setter), 0x187E96(getter)}`。
  - `0x9F5B53C1` 全镜像 **2 处**（`0x187DA2` 的 ldi 操作数 + 表项），`0x9F59EE6C` **165 处**。
  - `0x12DE90`、`0x187E32`、`0x187E42` 均为 `ldi:32 #0x9F58D4BD`；附件列的 `0x12DE92`/`0x187E34`/`0x187E44` 是**操作数字段地址（指令 PC+2）**，与 Round 137 同类修正一致。`0x12DE96` 后接 `ldub`/`lsr #6`/`cmp #3`；`0x187E4A` 掩码 `0xFFFFFF3F` 仅更新 bit7:6。
  - 该链说明 G1 模式门（`[0x3F943]>>6==3`）的 B 侧源字节是 cmd 0x05 载荷第 21 字节，受 B 侧属性 setter/getter 与上下文句柄状态影响，不是 IPC 模拟器丢帧缺陷；Round 124 已实测自然 P5[21]=`0x00`（不满足 `>>6==3`）。
- **S5 纯函数非恒真**：`ack_pending` 模型验证默认关（mode2 `0x00` → False）、natural 仅 mode2 为真（mode 0/1/4 反例）、旧 ZERO_ACK 首次跳过二次通过、非零恒真、边界 `0x40/0x5F` 真与 `0x3F/0x60` 假；`resolve_spi_gate` 验证旧值显式 `0` 压过 natural、未设置/空串才由 natural 决定；`operand_to_pc` 含反例。

## 4. 动态对照（真实 A/B 双机，38 s ×3，无 evtat/无旧旋钮）

`SpiDuplexBridge` 仅经 `watch_a`/`watch_b` 注入本轮新变量，不传 `a_globals`（无 evtat）、不传 `b_tx_irq_spi_gate`、不设旧 `D300_A_UART3_TX_ZERO_ACK`：

| 组别 | A 侧新 env | B 侧新 env / 旧 GATE | `phase` | `b_count` | `xfers` | `cmd02` |
| --- | --- | --- | --- | ---: | ---: | ---: |
| D0 默认 | 无 | 无 / 无 | `spi` | 65 | 27 | 2 |
| D1 两开关 | `MODE2_TX_ACK=1` | `SPI_GATE_NATURAL=1` / 无 | `spi` | 231 | 216 | 2 |
| D2 opt-out | `MODE2_TX_ACK=1` | `SPI_GATE_NATURAL=1` / `TX_IRQ_SPI_GATE=0` | `spi` | 99 | 34 | 2 |

- D0 与附件基线 `65/27/cmd02=2` 一致，确认默认路径零改动。
- D1 相对 D0 `b_count` 3.55×、`xfers` 8×，零旋钮下 A/B SPI 命令推进显著增强。
- D2 介于 D0 与 D1 之间，证明旧变量显式 `=0` 的 opt-out 优先级生效；A 侧开关单独生效但缺少 B 侧门控时无法达到 D1 推进量。
- **与附件数字的差异**：附件第 7 节声称改后零旋钮 `250/236/cmd02=4`；本轮同 38 s 裸跑在 `B3000111.bin` 与 `B3000112.bin` 上均稳定为 `231/216/cmd02=2`，未复现 `250/236/4`。该差异如实记录为边界，不把附件数字当作本轮实测，也不据此宣称 cmd 0x09 已自然到达。
- **Round 139 补记**：重复 38 s 观测发现同一配置可停于 `231/216/2` 或 `250/236/4` 两个稳态：零旋钮两新开关在 D0/D1 中均观测到过 `250/236/4`（另一次 D1 为 `231/216/2`），旧旋钮组合也观测 `250/236/4`。因此 `250/236/4` 可在零旋钮新开关下复现，但计数不是开关来源判据；详见 [`r139_a_exit_gate_3f0ea.md`](r139_a_exit_gate_3f0ea.md)。

## 5. 快速验证

- `bash tools/wsl_build.sh`（-Werror）：**PASS**（QEMU 8.2.9 增量重编 `hw_fr_nikon_d300.c`、`hw_fr_d300_ctr5c.c` 并链接）。
- `python3 qemu-fr/tools/probe_r138_zero_knob_stage1.py`：**10 PASS / 0 FAIL**。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex`：**PASS**（`alive=True phase=spi b_count=56 xfers=25 cmd02_windows=2`）。
- `python3 qemu-fr/tools/probe_acpu_uarts.py`：**7/7 PASS**。
- `python3 qemu-fr/tools/probe_r111_tx_irq_spi_gate.py`（空闲负载复跑）：**11 PASS / 0 FAIL**（静态 4 + 动态 7；并发负载下 base 复位窗曾抖动 1 次，空闲复跑通过）。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`：**302 个探针 0 FAIL / 75 条既有 WARN**。
- `python3 qemu-fr/tools/audit_boundaries.py`：`env_total: 593`、`device_vars: 261`、`undocumented: 87`、`undocumented_device: 35`、`undocumented_tooling: 52`（两新变量均已成对文档化，既有未文档化计数不变）。
- 未跑全量 `gate_all.sh`（按任务约定）。

## 6. 边界与后续

- 本轮只落地默认关开关与静态复核，未把去旋钮化默认切换合入默认路径；要真正“去旋钮”，须在完整 71 维 gate 验证通过后另行决策，当前不破坏既有默认行为与 Round 109–124 探针。
- 附件报告关于 `[0x9F59705A]` 的写者分类与 Round 137 实证冲突（Round 137 证明 5 处直接写全为清 0），后续以 Round 137 为准；本轮未回退其结论。
- 附件 `250/236/cmd02=4` 未复现，原因未定；Round 139 已确认该计数可由零旋钮新开关或旧旋钮组合在 38 s 内以双稳态形式观测到，计数不能区分开关来源（[`r139_a_exit_gate_3f0ea.md`](r139_a_exit_gate_3f0ea.md)）。