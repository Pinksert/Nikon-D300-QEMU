# Round 318：同步事件 0x7D 确认后 `[0x3F409].bit2` 快速清除链闭包（纯只读）

## 1. 选点与背景

- 驱动主线：`KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
- 承接 R316/R317 留问：R316 观测到外部 UART0 `"SS"` 让助手 `0x89724` 投递事件码 `0x49→0x7D` 并置 `[0x3F409].bit2=0x04`，但约百余条指令后即被 `0x888E4 bandl #0xB` 清 0、早于派发器下一次 `0x80746` 采样；R317 将其列为待查的“快速清 bit2 调度来源”。
- 本轮子缺口：闭合 `[0x3F409].bit2` 置位（0x89756）到快速清除（0x888E4）之间的调用链与语义，确认为何 `bandl #0xB` 清理紧跟 0x89724 的 0x7D 投递。
- 本轮为纯只读深化取证：不改模型、不新增 env、不注入 RAM/flag/槽/IRQ/帧；默认路径逐字节未动，P1 §一.1 仍 `[OPEN]`。

## 2. 一手规格依据

- `docs/d300-open-source-references.md` §1/§5：Cypress/Infineon **FR80 MB91610** Hardware Manual 的位操作/系统调用语义——`bandl #imm,Ri` 以 `mask=(imm&0xF)|0xF0` 保留高半字节，故 `bandl #0xB` 的 mask=`0xFB` 仅清 bit2；`int #0x40` 为 RealOS system call 向量（`0xD1`=`sys_clr_flg`、`0xD2`=`sys_wai_flg`），`sys_clr_flg(flag, ~0x6000)` 清 flag8 bit13/14，`sys_wai_flg(flag, 0x6000, mode=2)` 等待这两位的 AND 条件。
- 固件静态锚点取仓库 `data/A3000111.bin` 反汇编（A 侧基址 `0x80000`）；真实双机桥沿用既有 `d300_ab_bridge.py` UART0 socket 脚本，外部 `"SS"` 属外部激励而非自然外设事件源。

## 3. 探针与实测结果

探针：`qemu-fr/tools/probe_r318_event7d_ack_bit2_clear_chain.py`；artifact：
`results/analysis/artifacts/r318_event7d_ack_bit2_clear_chain/r318_event7d_ack_bit2_clear_chain.json`。
本轮运行 **8 PASS / 0 FAIL**：

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S1 | `0x8884A` 是同步事件码 0x7D 投递/确认助手：`0x88860 ldi:8 #0x8,r4` / `0x88862 ldi:32 #0xFFFF9FFF,r5` / `0x8886C int #0x40`（`sys_clr_flg(flag8,~0x6000)` 清 bit13/14）；`0x8886E mov r6,r4` / `0x88870 ldi #0x89724,r12` / `0x88874 call:d r12` / 延迟槽 `0x88876 ldi #0,r5` 以 r4=arg5 投递事件码；`0x88878/0x8887C/0x8887E` 按 `r9=arg4` 为 1/2 分支写侧带标记（`[0x3F5D5]/[0x3F5CD]`、`[0x3F8C7].bit6` 与 `[0x3F5D8]/[0x3F4C8]`、`[0x3F8CE].bit4`）后汇合于 `0x888BE ldi:8 #0xD2,r12`；`0x888C2 ldi #0x6000,r6` / `0x888C8 ldi #0x8,r5` / `0x888CA ldi #2,r7` / `0x888CE int #0x40` 执行 `sys_wai_flg(flag8,0x6000,mode=2)`；醒来 `0x888D2..0x888DE` 再次清 flag8 bit13/14；随后 `0x888E0 ldi #0x3F409,r0` / `0x888E4 bandl #0xB,r0` 清 bit2 / `0x888E6 call 0x888F0` 尾清理 / `0x888EE ret` | PASS |
| S2 | 全镜像直接 call `0x8884A` 恰 3 处 `{0x88814,0x88842,0x88A10}`；`0x88812`/`0x88840` 为 `ldi:8 #0x2,r4` 后接 `call:d`，延迟槽 `0x88816`/`0x88844` 装 `r5=0x7D`；唯一 `0x88A10` 之前 `0x88A0E ldi:8 #0x1,r4`，延迟槽 `0x88A12 ldi:8 #0x7D,r5`；`0x889E0 st dr1` 测 `[0x3F5D5].bit0`（`0x889EA btstl #0x1,r0`）两分支 `beq` 均汇入 `0x88A0E..0x88A10` | PASS |
| S3 | 全镜像直接寻址 `[0x3F409]` 的位操作含置 bit2 `borl #0x4`（`0x89744`/`0x89756`）与清 bit2 `bandl #0xB`（含 `0x888E4`），无 `stb` 写；`bandl #0xB` 在 `new = old & 0xFB` 语义下仅清 bit2、保留 bit3 与高半字节 | PASS |
| S4 | 纯函数非恒真：`_bandl_byte(old,0x0B)` 对 `0x00→0x00`、`0x04→0x00`、`0x08→0x08`、`0x24→0x20`、`0xFF→0xFB`；改掩码 `#0x7` 时 `0x04→0x04`、`0x08→0x00`；`_ack_clear_byte(arg4,arg5,old)` 仅 `(1,0x7D)` 返回清位结果，`(2,0x7D)`/`(1,0x49)` 返回 None、`(1,0x7D,0x08)→0x08` | PASS |
| D1 | 真实双机桥 2 组 12 s 并行：D0 `r318_uart0_only`（`D300_A_UART=1` 无 IRQ）`phase=spi/b_count=225`、`uart_raise=0`、PC `0x8884A/0x88A10/0x888BE=0/0/0`、`[0x3F409]` 仅开机 `0x80518` 同值 0→0；D1 `r318_irq_ss0` 叠加 `D300_A_UART0_IRQ=1` + 3.0 s 外部 `"SS"` `phase=spi/b_count=52`、`uart_raise=1`、PC `0x8884A/0x88A10/0x888BE=1/1/1` | PASS |
| D2 | D1 `[0x3F409]` 0→0x04（`0x89756`，步 4189032472）窗口内依次命中 `0x88A10`（`r4=1`，步 4189032530）→ `0x8884A`（`r4=1,r5=0x7D`，步 4189032532，距调用点 2 步）→ `0x888BE`（步 4189032635）→ 随后 `0x888E4` 0x04→0（步 4189032760；置位到清除 288 步、100..1000 步）；D0 无此序列 | PASS |
| D3 | 同一窗口内 `[0x3F5CC]` 0x49→0x7D（`0x89732`）、`[0x3FE6A]` 0x10→0x00（`0x8973E`）与 `[0x3F409]` 0x04→0x04（`0x89744`）均出现，闭合 0x8884A 以 0x7D 调 0x89724 并随后清 bit2 的因果链；D0 `[0x3F409]` 观测值只有 `{0x00}` | PASS |
| CF | 反事实：纯函数在 `(1,0x7D,old=0x04)` 得 0x00；改走另两个调用点的 `r4=2` 返回 None（不清 bit2）；改掩码 `#0x7` 得 0x04；动态实际入口 `r4=1,r5=0x7D` 代入得 0x00，证断言非恒真 | PASS |

## 4. 结论与边界

- **快速清 bit2 的来源闭合**：`0x8884A` 是同步事件码 0x7D 的投递/确认助手。它先清 flag8 bit13/14，以 `r4=arg5=0x7D` 调 `0x89724`，按 `arg4=r9`=1/2 写侧带标记，再 `sys_wai_flg(flag8,0x6000,mode=2)` 等待确认，醒来再次清 flag8 bit13/14，最后到 `0x888E4 bandl #0xB` 清 `[0x3F409].bit2` 并调用 `0x888F0` 尾清理。全镜像直接 call `0x8884A` 的 3 处中，只有 `0x889E0` 函数切片内的 `0x88A10` 传 `r4=1`（`0x88814/0x88842` 传 `r4=2`）；真实 D1 中 `0x8884A` 入口 r4=1、r5=0x7D 唯一对应 `0x88A10` 调用路径。
- **动态因果链**：D1 中 `[0x3F409]` 0→0x04（0x89756）后 58 步命中 `0x88A10`、2 步后进入 `0x8884A`（r4=1,r5=0x7D）、103 步后到达 `0x888BE`，窗口内同时出现 `[0x3F5CC]` 0x49→0x7D（0x89732）、`[0x3FE6A]` 0x10→0（0x8973E）与 `[0x3F409]` 0x04→0x04（0x89744），置位到清除共 288 步；D0 无该助手/PC 轨迹且 `[0x3F409]` 仅开机零初始化。由此确认 `0x888E4` 的快速清除是同步事件 0x7D 确认返回后的正常清理，而非无关竞态或偶然写者。
- **边界**：本轮不新增默认关模型，不声称自然外设事件源、自然握手 ISR 或 A↔B 自然打通；外部 `"SS"` 仍是外部激励。`0x8884A` 的 `arg4=1` 分支写侧带标记 `[0x3F5CD]/[0x3F8C7].bit6` 未在动态 watch 中展开，其后续影响留待下一轮。P1 §一.1 保持 `[OPEN]`；下一步可查 `0x889E0` 函数入口的调度来源、`0x8884A` 侧带标记去向或转 Task 1 G6 自然源/§一.2/§一.3。

## 5. 验证与文档

- 本轮无 C/H 改动，不新增环境变量，`qemu-fr/docs/device-env-vars.md(.en.md)` 无需变更。
- 快速验证：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r318_event7d_ack_bit2_clear_chain.py` 8/8 PASS；未跑全量 `gate_all.sh`。
- 审计：`audit_assertions.py qemu-fr/tools` 485 文件 0 FAIL / 76 WARN；`audit_boundaries.py` 计数与 R317 一致（`source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`）；`audit_docs.py --max-active-kb 100` 0 断链；`check_upload_rules.py` pending/head PASS。
- 本轮新增：探针 1（累计 485）、专题报告 1（累计 471）、artifact 子目录 1（累计 370）；同步 `KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`、`README.md`、`README.en.md` 及相关索引计数；R306 进展、R314 KNOWN 活跃段与速查行分别原文归档至 `docs/archive/progress-log-r306.md`、`docs/archive/known-issues-p1-chain-detail-r314.md`、`results/analysis/round-index-r314.md`。
