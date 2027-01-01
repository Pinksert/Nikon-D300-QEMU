# Round 317：`[0x3FE6A].bit3` 自然上游硬门——`[0x0E].bit1` 不变零与 UART0 `SSR.FRE`（纯只读）

## 1. 选点与背景

- 驱动主线：`KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
- 承接 R316 留问：R316 已闭合 UART0 事件码 `0x4B` 的倒计时握手门与 `0x89D62` 入口条件，留下 `[0x3FE6A].bit3` 的自然上游未闭合。
- 本轮子缺口：沿 `0x89D62 → 0x89D84/0x89D88（[0x0E].bit1）→ 0x89DA4 → 0x89DB8（borl #0x8 置 [0x3FE6A].bit3）` 闭合路径内部门，并核对 `[0x3F405].bit7` 种子 `0x88AE6` 所依赖的 `[0x60].bit4` 在 FR80 UART0 中就是 `SSR.FRE`（Table 24-7）。
- 本轮为纯只读深化取证：不改模型、不新增 env、不注入 RAM/flag/槽/IRQ/帧；默认路径逐字节未动，P1 §一.1 仍 `[OPEN]`。

## 2. 一手规格依据

- `docs/d300-open-source-references.md` §1/§5：Cypress/Infineon **FR80 MB91610** Hardware Manual Ch.24 §24.4.3 Table 24-7（SSR 状态位）：`REC=bit7 0x80`、`PE=bit5 0x20`、`FRE=bit4 0x10`、`ORE=bit3 0x08`、`RDRF=bit2 0x04`；与仓库 `qemu-fr/hw/fr/d300_uart_ore.h` 的 `D300_UART_SSR_*` 常量及 `d300_a_uart.h` 的 `regs[0]=SSR`（UART0 基址 `0x60`）一致。
- 固件静态锚点取仓库 `data/A3000111.bin` 反汇编（A 侧基址 `0x80000`）；真实双机桥沿用既有 `d300_ab_bridge.py` UART0 socket 脚本，外部 `"SS"` 属外部激励而非自然外设事件源。

## 3. 探针与实测结果

探针：`qemu-fr/tools/probe_r317_uart0_ssr_fre_bit3_upstream_gate.py`；artifact：
`results/analysis/artifacts/r317_uart0_ssr_fre_bit3_upstream_gate/r317_uart0_ssr_fre_bit3_upstream_gate.json`。
本轮运行 **8 PASS / 0 FAIL**：

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S1 | `0x89D62` 在 `0x89D72 bandh #0x7` 清 `[0x3F405].bit7`；经 `0x89D78 [0x3F0EB].bit0` / `0x89D7C [0x3F5D3].bit3` 与 `0x89D80 [0x3F5D3].bit0==0` 门控后，`0x89D84 ldi #0xe,r0` / `0x89D88 btstl #0x2` 判 `[0x0E].bit1`；仅 bit1=1 时 `0x89D8A bne:d → 0x89DA4`（延迟槽 `0x89D8C ldub r8,r0` 装 `[0x3FE68]` 计数），`0x89DA4 cmp #0xa,r0` / `0x89DA6 blt → 0x89DC0` 后 `0x89DB8 borl #0x8` 置 `[0x3FE6A].bit3`、`0x89DBA ldi #0x4b,r4`、`0x89DBC call 0x89724`；bit1=0 只走 `0x89D8C..0x89D9C` 计数递增/重装 F405.bit7 循环 | PASS |
| S2 | 全镜像直接寻址 `[0x0E]` 的位操作精确为 `{bandh #0xd 清 bit5、bandl #0x7 清 bit3、borh #0x2 置 bit5、borl #0x8 置 bit3、btsth #0x1 测 bit4、btstl #0x2 测 bit1}`；`btstl #0x2` 仅 `0x89D88` 一处；无任何置 bit1 的位写者、无 `stb` 写；开机 `0x80174 ldi:8 #0x24` 经 `0x80178 dmovb #14` 写入 `0x24`（bit1=0）→ `[0x0E].bit1` 静态恒 0 | PASS |
| S3 | `[0x60]` = UART0 `SSR`（base `0x60` +0）；`0x885C4..0x885DA` 依次测 ORE/FRE/PE，按 ORE→`r4=2`、FRE→`r4=3`、PE→`r4=4` 调 `0x88452` 并在 `0x88602/0x88606` 写 `SSR.REC=0x80`；`0x88AD2/0x88AD6 btsth #0x1` 正是测 `SSR.FRE`，仅 FRE=1 才 `0x88AE6 borh #0x8` 置 `[0x3F405].bit7`；纯函数表非恒真（`0x08/0x20/0x24 → False`，`0x10 → True`） | PASS |
| S4 | 纯函数 `_d62_sets_bit3(f405,f0eb,f5d3,byte0e,counter)` 非恒真：需同时满足 F405.bit7、(`F0EB.bit0` 或 `F5D3.bit3`)、`F5D3.bit0=0`、`[0x0E].bit1=1`、计数 >= `0xA`；任一缺失（含 bit1=0 时 counter=`0x17`）恒 False | PASS |
| D1 | 真实双机桥 2 组 12 s 并行：D0 `r317_uart0_only`（`D300_A_UART=1` 仅 UART0 socket）`phase=spi/b_count=225`、`uart_raise=0`、PC `0x80670=3551 / 0x89D62=0 / 0x89DB8=0`、r0 恒 `0x3f405`；D1 叠加 `D300_A_UART0_IRQ=1` + 3.0 s 外部 `"SS"` `phase=spi/b_count=291`、`uart_raise=2`、PC `0x80670=3550 / 0x89D62=0 / 0x89DB8=0`、r0 恒 `0x3f405` | PASS |
| D2 | 两组 `[0x0E]` 写监视均保持 bit1=0：D1 97 条事件，含开机 `0x80178` 写 `0x24` 及 `0xDE8xx` 活跃写；观测值集合 `{0x04,0x0C,0x24,0x2C}`（bit1 全 0）；D0 同为 97 条事件 | PASS |
| D3 | D1 `[0x3F405]` 仅开机同值零初始化（`0x80518`，无 `0x88AE6/0x89D9A` 非零写）；`[0x3FE68]` 仅开机零初始化；`[0x3FE6A]` 无 bit3 置位；`[0x3F5D3]` 自然置 bit3=`0x08`（`0x89E66`）且 bit0=0；`[0x3F0EB]` 观测值 `{0x00,0x08,0x28,0x68}` 的 bit0 均为 0 | PASS |
| CF | 反事实：同一纯函数强制 F405.bit7=1+bit1=1+计数=`0xA` 得 True；动态实际门态（F405.bit7=0、`[0x0E].bit1=0`、计数=`0x17`）得 False；强制 bit1=1 仅计数 `0x9` 仍 False，证非恒真 | PASS |

## 4. 结论与边界

- **第二道硬门闭合**：即使 `0x89D62` 被 `[0x3F405].bit7` 门选中，路径内 `0x89D88 btstl #0x2` 检查的 `[0x0E].bit1` 也永远为 0：全镜像对 `[0x0E]` 的位写只有 bit3（`borl #0x8`/`bandl #0x7`）与 bit5（`borh #0x2`/`bandh #0xd`），无任何置 bit1 的写者，无 `stb` 写，开机初值 `0x24` bit1=0；bit1=0 时 `0x89D8A` 不跳转，只走 `0x89D8C..0x89D9C` 计数递增并在计数超 `0x17` 后经 `0x89D9E/0x89DA2` 清零返回，永不进入 `0x89DA8..0x89DB8` 置 bit3/投递 0x4B。
- **上游 SSR.FRE 种子**：`[0x3F405].bit7` 的首次置位者 `0x88AE6` 依赖 `[0x60].bit4`，即 UART0 `SSR.FRE`（FR80 MB91610 Ch.24 Table 24-7）。动态窗口外部 `"SS"` 只触发 `vec 0x1b` RX IRQ，未产生 `[0x3F405]` 非零写；`0x89D62/0x89DB8` 采样 0，`[0x3FE6A].bit3` 无置位。R316 已证即使 0x4B 投递，`[0x3F409].bit2` 也会被 `0x888E4` 在派发前清 0；本轮再把 `0x89D62` 内部 `[0x0E].bit1` 硬门钉死。
- **边界**：本轮不新增默认关模型，不声称自然外设事件源或 A↔B 自然打通；动态外部 `"SS"` 本次未到达助手 `0x89724`（`[0x3F5CC]` 仅开机零初始化），故 `[0x3FE6A]` 无写事件；该差异不影响 `[0x0E].bit1` 静态不变零与 F405 无置位结论。P1 §一.1 保持 `[OPEN]`；后续可查 UART0 `SSR.FRE` 的自然硬件来源、`0x888E4` 快速清 bit2 调度来源，或转 Task 1 G6 自然源/§一.2/§一.3。

## 5. 验证与文档

- 本轮无 C/H 改动，不新增环境变量，`qemu-fr/docs/device-env-vars.md(.en.md)` 无需变更。
- 快速验证：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r317_uart0_ssr_fre_bit3_upstream_gate.py` 8/8 PASS；未跑全量 `gate_all.sh`。
- 审计：`audit_assertions.py qemu-fr/tools` 484 文件 0 FAIL / 76 WARN；`audit_boundaries.py` 计数与 R316 一致（`source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`）；`audit_docs.py --max-active-kb 100` 0 断链；`check_upload_rules.py` pending/head PASS。
- 本轮新增：探针 1（累计 484）、专题报告 1（累计 470）、artifact 子目录 1（累计 369）；同步 `KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`、`README.md`、`README.en.md` 及相关索引计数；R305 进展、R313 KNOWN 活跃段与速查行分别原文归档至 `docs/archive/progress-log-r305.md`、`docs/archive/known-issues-p1-chain-detail-r313.md`、`results/analysis/round-index-r313.md`。
