# Round 313：R260 历史动态轨迹根因锁定——R262 UART RDR 读路径 FIFO 守卫与默认关兼容开关 `D300_A_UART_R260_RDR_COMPAT`

- **轮次**：Round 313
- **针对条目**：[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §一.1（P1 `[OPEN]`：A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）
- **探针**：[`probe_r313_r260_dynamic_uart_rdr_compat_root_cause.py`](../../qemu-fr/tools/probe_r313_r260_dynamic_uart_rdr_compat_root_cause.py)（7 PASS / 0 FAIL）
- **artifact**：[`r313_r260_dynamic_uart_rdr_compat_root_cause.json`](artifacts/r313_r260_dynamic_uart_rdr_compat_root_cause/r313_r260_dynamic_uart_rdr_compat_root_cause.json)
- **一手依据**：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 FR80 Hardware Manual Ch.24（Table 24-12：RX FIFO 空时读 RDR 清 `SSR.RDRF`，非空保持）与 R256 非 FIFO `SCR.RIE` 接收模型契约；R262 评论提交 `8e277904` 的 FIFO 守卫语义

## 1. 结论

R312 登记的动态边界（R260 preload-pause 外部 UART1 all8 合法帧在当前 HEAD 停在 `phase=c01/b_count=3`，无法复现 R260 历史 `phase=spi/b_count=233-234` 与 Task 1 post-wait 三个深处 PC）**唯一根因是 R262 提交 `8e277904` 在 UART RDR 读路径新增的 RX FIFO 守卫**：

- R260 历史成功依赖 R262 之前的行为：当 `D300_A_UART_RIE_RX=1`、`reg_size>=16` 且 RX FIFO 使能时，读 RDR（`0x87`）仍刷新 `SSR.RDRF`。
- R262 将同一刷新限制为“RX FIFO 未使能”时执行（当前默认语义，保持不动）。
- 本轮只新增一个**默认关**诊断开关 `D300_A_UART_R260_RDR_COMPAT=1`，用于逐字节复现 R260 历史轨迹；默认路径逐字节零改动，不改变 P1 §一.1 的 `[OPEN]` 状态，不宣称自然外设事件源或 A↔B IPC 已打通。

## 2. 根因隔离（git 历史 + 单变量真实 QEMU 对照）

从 R260 提交 `6ff091ef` 到 R312 HEAD `1e05e7e9` 之间修改过 `qemu-fr/hw/fr` 或 `qemu-fr/target/fr` 的提交只有 5 个；逐项隔离后，仅恢复 R262 之前在 RDR 读路径的 `SSR.RDRF` 刷新即可让同一 R260 preload-pause all8 帧脚本从 `phase=c01/b_count=3` 恢复为 `phase=spi/b_count≈231` 并命中 `0x81C7C/0x81C90/0x81C9E` 各 1 次。其余隔离项（EXTINT EIRR0/HS 初始化、`d300_a_uart_rie_rx_refresh_rdrf` 刷新、FRIE timeline 条件）单独打开均不能恢复。

最终实现仅保留 RDR 读路径单点分支：

```c
if (u->rie_rx && u->reg_size >= 16 &&
    (!d300_uart_fcr_rx_enabled(u->regs[0x0f], u->regs[0x0e]) ||
     d300_env_on("D300_A_UART_R260_RDR_COMPAT"))) {
    u->regs[0] = d300_uart_rie_rx_ssr_rdrf(
        u->regs[0], d300_a_uart_rx_count(u), 1);
    u->rx_pending_irq = 0;
}
```

R256 的 `d300_a_uart_rie_rx_refresh_rdrf` 仍保留 R262 的 FIFO 守卫；未保留任何临时实验 env。双语设备环境变量表已同步 [`qemu-fr/docs/device-env-vars.md`](../../qemu-fr/docs/device-env-vars.md) / [`device-env-vars.en.md`](../../qemu-fr/docs/device-env-vars.en.md)。

## 3. 验证结果（`probe_r313_*`：7 PASS / 0 FAIL）

### P1 / P1b：纯函数边界与反事实

- 16 组穷举（`rie_rx × reg_size>=16 × fcr_rx_enabled × compat`）：当前默认 R262 守卫与 R260 旧行为仅在 `rie_rx=1, reg_size>=16, fcr_enabled=1` 这 1 个基础组合不同；`compat=1` 与旧行为 16/16 行完全一致（失配 0）。
- SSR.RDRF 位模型 20 组：读 RDR 后 bit2 按剩余 RX 计数置/清，其余 7 位保持；反事实翻转 `compat`/`rie_rx`/`reg_size` 均改变分支或 SSR 位结果（非恒真）。

### S1：静态锚点

- `d300_a_uart.c` 中 `d300_env_on("D300_A_UART_R260_RDR_COMPAT")` 恰好 1 处，位于 RDR 读路径且带 `!d300_uart_fcr_rx_enabled(...)` 守卫。
- R256 刷新函数块仍含 `d300_uart_fcr_rx_enabled(...)` 守卫且不含该 env；旧临时 env（EXTINT/REFRESH/FRII）残留计数 0；中英文 env 文档齐全。

### 动态对照（真实双机桥，R260 preload-pause 外部 UART1 帧脚本，零 RAM/flag/IRQ 注入）

| 组 | 脚本 | compat | phase | b_count | rx80 | `0x81C7C/0x81C90/0x81C9E` | STW `[0x3F0EC]` |
|---|---|---|---|---|---|---|---|
| D0 默认 | all8 合法帧 | 关 | `c01` | 3 | 384–398 | 0/0/0 | 1 条 |
| D1 兼容 | all8 合法帧 | 开 | `spi` | 229–231 | 4313–4600 | 1/1/1 | 2 条（含 `new=0x80`） |
| D2 兼容 | all0 非目标帧 | 开 | `spi` | 231 | 668–680 | 0/0/0 | 1 条 |
| R260 历史 artifact | all8 合法帧 | 旧行为 | `spi` | 233–234 | 4370–4404 | 1/1/1 | 2 条（`stw_vals=[0,128]`） |
| R260 历史 artifact | all0 非目标帧 | 旧行为 | `spi` | 229/418 | 692/794 | 0/0/0 | — |

- D0 vs D1：仅 `D300_A_UART_R260_RDR_COMPAT` 不同，phase、三个深处 PC、STW 行与 `rx80` 均改变，证明该单点守卫是 R312 边界与 R260 历史结果的唯一差异来源。
- D1 vs D2：compat 同开但帧内容不同，三 PC 由 1/1/1 变为 0/0/0，证明兼容开关只恢复 `SSR.RDRF` 刷新，不会伪造深处 PC 命中。
- D1 与 R260 历史 artifact 的 `phase=spi`、三 PC 各 1、STW 两条（`0→0x80`）一致；`b_count`/`rx80` 的小幅差异为多轮动态调度自然抖动。

## 4. 回归与审计

- `bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过。
- `d300_ab_bridge.py --spi-selftest` 30/30 PASS；`--spi-duplex` PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r313_*` 7/7 PASS。
- `audit_assertions.py qemu-fr/tools`：480 文件 0 FAIL / 76 WARN；`audit_boundaries.py`：`source_sites=2686, env_total=695, device_vars=321, undocumented_device=32`。

## 5. 边界与下一步

- `D300_A_UART_R260_RDR_COMPAT=1` 是默认关的**取证兼容开关**，用于复现 R260 历史动态轨迹和解释 R312 边界；它不是默认路径行为，也不构成 A↔B 真实 IPC 或自然外设事件源打通。
- 当前默认语义维持 R262 FIFO 守卫（与 R256 非 FIFO RIE 模型范围一致）。P1 §一.1 仍 `[OPEN]`；后续如需让默认路径自然推进 Task1，需要在非兼容默认语义下补齐 FIFO/非 FIFO 的真实 `SSR.RDRF` 更新契约与自然事件源取证，而不是默认打开此兼容开关。

## 6. 复现命令

```bash
python3 qemu-fr/tools/probe_r313_r260_dynamic_uart_rdr_compat_root_cause.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py --max-active-kb 100
```
