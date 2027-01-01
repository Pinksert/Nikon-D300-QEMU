# Round 316：UART0 事件码倒计时握手门（`[0x3F048]` 装配链）动态边界（纯只读）

## 1. 选点与背景

- 驱动主线：`KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
- 承接 R229 留问：`[0x3F048]` 在默认窗口仍由开机回调 `0x88A96` 写入，`0x899A0` 的握手装配链未自然到达；R229 已确认 UART0 外部 `"SS"` 可触发 `vec 0x1b`，但未追踪事件码投递后的倒计时门。
- 本轮子缺口：串起 UART0 事件码投递助手 `0x89724` → 派发器 `0x80588` 的 `[0x3F409].bit2` 位测试 `0x80746` → 倒计时处理 `0x89DCA` → 装配函数 `0x899A0` 的静态闭包，并用真实双机桥对照验证外部 UART0 激励实际到达哪一道门、被哪一道门截断。
- 本轮为纯只读深化取证：不改模型、不新增 env、不注入 RAM/flag/槽/IRQ/帧；默认路径逐字节未动，P1 §一.1 仍 `[OPEN]`。

## 2. 一手规格依据

- `docs/d300-open-source-references.md` §1/§5：Infineon FR80 MB91610 Hardware Manual Ch.24（UART0 串口接收/`SSR` 中断语义）、Ch.6/8（中断控制器与向量表语义）、TOPPERS/ASP µITRON `wai_flg`/`set_flg`/`sta_tsk` 语义（对应 `0x888E4` 清标志路径与 `0x899A0` 的握手装配入口）。
- 固件静态锚点全部取自仓库内 `data/A3000111.bin` 的反汇编（A 侧基址 `0x80000`）；外部 `"SS"` 激励沿用既有 `d300_ab_bridge.py` UART0 socket 脚本，属外部激励脚本而非自然外设事件源。

## 3. 探针与实测结果

探针：`qemu-fr/tools/probe_r316_uart0_event_countdown_handshake_gate.py`；artifact：
`results/analysis/artifacts/r316_uart0_event_countdown_handshake_gate/r316_uart0_event_countdown_handshake_gate.json`。
本轮运行 **10 PASS / 0 FAIL**：

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S1 | 派发器 `0x80588` 在 `0x80746 btstl #0x4`（掩码 `0x04`）检查 `[0x3F409].bit2`，置位才由 `0x8074a` 调 `0x89DCA`；助手 `0x89724` 把事件码写入 `[0x3F5CC]`（`0x8972e/0x89732`），并在 `0x89744`/`0x89756` 两条路径均 `borl #0x4` 置 bit2 | PASS |
| S2 | `0x89DCA` 计数非零时 `0x89e20 btstl #0x8` 检查 `[0x3FE6A].bit3`，且计数 == `0x47`（`0x89e26`）才由 `0x89e2c bandl #0x7` 清 bit3 并 `0x89e2e call op5=0 -> 0x899a0`，随后 `0x89e32 add2 #-1`/`0x89e34 stb` 写回；计数为 0 时 `0x89de0 bandl #0xb` 清 bit2 并走 flag8 | PASS |
| S3 | 装配函数 `0x899A0` 在 `0x89a0a ldi #0x89b60,r0` / `0x89a0e ldi #0x3f048,r12` / `0x89a12 st r12,r0` 把 `0x89B60` 装入 `[0x3F048]` | PASS |
| S4 | 0x4B 投递路径：(a) `0x89D62` 由派发器 `0x80670 btsth #0x8` 检查 `[0x3F405].bit7` 后调，首次置位者 `0x88AE6 borh #0x8` 需 `[0x60].bit4`（`0x88ad6 btsth #0x1`）成立，`0x89dba/0x89dbc` 投递 `0x4B`；(b) `0x8A6A0` 经 `[0x3FE66]` 12 字节项索引 `0xE3C5C` 表，索引 16/17 项 `0xE3D20`/`0xE3D2C` 均为 `0x8A6A0`，`0x8A712`/`0x8A78A` 投递 `0x4B` | PASS |
| S5 | 纯函数 `_countdown_step(counter, fe6a, f5d3)` / `_countdown_sequence(...)` 边界：0x4B + flag3=`0x08` 第 5 步唯一触发 `0x899A0`；flag3=0 永不触发；0x47 触发/0x46 不触发；计数 0 清 bit2 且 flag8=`[0x3FE6A].bit4` 或 `[0x3F5D3].bit0` | PASS |
| S6 | 快速清 bit2 路径：`0x888e0 ldi #0x3f409,r0` / `0x888e4 bandl #0xb,r0` 位于 `0x888d2` wait_flag/清标志序列之后，可在派发器下一次 `0x80746` 采样前清掉助手刚置的 bit2 | PASS |
| D0 | 真实双机桥 `r316_uart0_only`（`D300_A_UART=1` 仅 UART0 socket，无 `D300_A_UART0_IRQ`，12 s）：`phase=spi`、`b_count=291`、PC 采样 `0x80746=884 / 0x89DCA=0 / 0x899A0=0`、`uart_raise=0`；非零 watch 仅 `0x3F04A 0→0x8A @0x88A8A`（开机回调 `0x88A96`）与 `0x3F5D3 0→0x08 @0x89E66` | PASS |
| D1 | 叠加 `D300_A_UART0_IRQ=1` 并在 3.0 s 由外部 AF_UNIX 串口注入 `"SS"`（12 s）：`phase=spi`、`b_count=52`、PC 采样 `0x80746=182 / 0x89DCA=0 / 0x899A0=0`、`uart_raise=1`；watch 依次记录 `0x3F04A 0→0x8A @0x88A8A`、`0x3F5CC 0→0x49 @0x89732`、`0x3FE6A 0→0x10 @0x8973A`、`0x3F409 0→0x04 @0x89756`、`0x3F5CC 0x49→0x7D @0x89732`、`0x3FE6A 0x10→0x00 @0x8973E`、`0x3F409 0x04→0x04 @0x89744`、`0x3F409 0x04→0x00 @0x888E4` | PASS |
| D2 | D1 动态边界复核：`[0x3FE6A]` 仅 bit4 `0x10→0`、bit3 始终为 0；`[0x3F405].bit7`、`[0x3FE66]` 无写；`[0x3F409].bit2` 置 `0x04` 后约 140 条指令即被 `0x888E4 bandl #0xb` 清 0，早于派发器下一次 `0x80746` 采样；`0x89DCA`/`0x899A0` 采样 0 | PASS |
| D3 | `[0x3F04A]` 仅观测到开机回调 `0x8A`（`0x88A96`），未见 `0x9B`（`0x89B60`），即 `0x899A0` 握手装配未自然发生；不宣称自然握手 ISR 或 A↔B 打通 | PASS |
| CF | 反事实非恒真：纯函数对照中 flag3=0 与计数 ≠0x47 均不触发 `0x899A0`；动态路径 `0x7D + bit4` 序列 0 触发（`ss_7d_flag3_off` 运行 90 步无调用）；D0 与 D1 仅差 `D300_A_UART0_IRQ` 与外部 `"SS"` 注入即出现助手 `0x89724` 的 `0x49→0x7D` 投递与 `0x3F409` bit2 置位/清除轨迹，而 D1 的 bit3 始终 0、0x89DCA/0x899A0 仍 0 | PASS |

## 4. 结论与边界

- **静态握手门已闭合**：UART0 事件码进入 `0x89724` 后写 `[0x3F5CC]` 并在双路径置 `[0x3F409].bit2`；派发器只有在 `0x80746` 采样到 bit2=1 时才进入 `0x89DCA`；`0x89DCA` 又要求 `[0x3FE6A].bit3=1` 且倒计时计数恰为 `0x47` 才调用装配函数 `0x899A0`（写入 `[0x3F048]=0x89B60`）。
- **动态路径到达投递助手但被两道门截断**：真实双机桥中外部 `"SS"` 确实触发 `vec 0x1b` 并使助手 `0x89724` 投递事件码 `0x49→0x7D`，同时把 `[0x3F409].bit2` 置为 `0x04`；但该 bit2 约 140 条指令后即被 `0x888E4 bandl #0xb` 快速清除，早于派发器下一次 `0x80746` 采样；此外 `[0x3FE6A].bit3` 全程为 0，即使进入 `0x89DCA` 也不满足 `0x89e20` 的 bit3 门。0x4B 路径（`[0x3F405].bit7` / `[0x3FE66]`）在默认窗口无写，未触发。
- **边界**：本轮不新增默认关模型，也不声称自然外设事件源或 A↔B 自然打通；`0x3F04A` 只区分到 `0x8A` 开机回调与 `0x9B` 握手装配两个观测值，未能单字节观测 `0x3F04B`。P1 §一.1 保持 `[OPEN]`；后续可查 `[0x3FE6A].bit3` 自然上游、`0x888E4` 快速清 bit2 的调度来源或转 Task 1 G6 自然源/§一.2/§一.3。

## 5. 验证与文档

- 本轮无 C/H 改动，不新增环境变量，`qemu-fr/docs/device-env-vars.md(.en.md)` 无需变更。
- 快速验证：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r316_uart0_event_countdown_handshake_gate.py` 10/10 PASS；未跑全量 `gate_all.sh`。
- 审计：`audit_assertions.py qemu-fr/tools` 483 文件 0 FAIL / 76 WARN；`audit_boundaries.py` 计数与 R315 一致（`source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`）；`audit_docs.py --max-active-kb 100` 0 断链；`check_upload_rules.py` pending/head PASS。
- 本轮新增：探针 1（累计 483）、专题报告 1（累计 469）、artifact 子目录 1（累计 368）；同步 `KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`、`README.md`、`README.en.md` 及相关索引计数；R304 进展、R312 KNOWN 活跃段与速查行分别原文归档至 `docs/archive/progress-log-r304.md`、`docs/archive/known-issues-p1-chain-detail-r312.md`、`results/analysis/round-index-r312.md`。
