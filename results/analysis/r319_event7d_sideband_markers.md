# Round 319：`0x8884A` 同步事件 0x7D 确认助手的侧带标记写入闭合（纯只读）

## 1. 选点与背景

- 驱动主线：`KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
- 承接 R318：R318 闭合 `0x8884A` 以 `r4=arg5=0x7D` 调 `0x89724` 并在确认返回后由 `0x888E4 bandl #0xB` 清 `[0x3F409].bit2`，但其按 `arg4=r9` 为 1/2 分支写侧带标记的行为留待展开。
- 本轮子缺口：闭合 `0x8884A` 的侧带写入端——寄存器指针、arg4=1/2 两条分支写到的目标字节/位、全镜像引用与真实 D1 动态落点；纯只读零 C/H、零新增 env、零注入，P1 §一.1 仍 `[OPEN]`。

## 2. 一手规格依据

- `docs/d300-open-source-references.md` §1/§5：Infineon **FR80 MB91610** Hardware Manual 的字节位操作语义与 RealOS 系统调用约定——`borh #imm,Rd` 对字节高半字节中的位做或（`imm=4` 置 bit6=0x40，`imm=1` 置 bit4=0x10）并保低位；`orb Rs,Rd` 对字节做按位或写；`stb`/`ldub` 做单字节存取；`int #0x40` 为 RealOS system call 向量。
- 固件静态锚点取仓库 `data/A3000111.bin` 反汇编（A 侧基址 `0x80000`）；真实双机桥沿用既有 `d300_ab_bridge.py` UART0 socket 脚本，外部 `"SS"` 是外部激励而非自然外设事件源。

## 3. 探针与实测结果

探针：`qemu-fr/tools/probe_r319_event7d_sideband_markers.py`；artifact：
`results/analysis/artifacts/r319_event7d_sideband_markers/r319_event7d_sideband_markers.json`。
本轮运行 **9 PASS / 0 FAIL**：

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S1a | 序言 `0x88854/0x88858/0x8885C` 预置 `r8=0x3F9A3`、`r10=0x3F4C8`、`r11=0x3F5CD`；arg4=1 分支 `0x88882` 读 `[0x3F5D5]`，`0x8888A orb r0,r8` 对 `[0x3F9A3]` 按位或写，`0x8889A ldi #3,r0`/`0x8889C stb r11,r0` 写 `[0x3F5CD]=3`，`0x8889E ldi #0x3F8C7,r0`/`0x888A2 borh #0x4,r0` 置 `[0x3F8C7].bit6`，`0x888A4 bra 0x888BE` | PASS |
| S1b | arg4=2 分支 `0x888A6` 读 `[0x3F5D8]` 写 `[0x3F4C8]`（r10），`0x888B4 ldi #2,r0`/`0x888B6 stb r11,r0` 写 `[0x3F5CD]=2`，`0x888B8 ldi #0x3F8CE,r0`/`0x888BC borh #0x1,r0` 置 `[0x3F8CE].bit4`；其它 arg4 经 `0x88880 bra 0x888BE` 跳过侧带写 | PASS |
| S2 | 全镜像直接寻址引用：`[0x3F5CD]` 21 处（含 `0x89772/0x89CF2/0x8B21A` 等 `0x89000–0x8BFFF` 段）、`[0x3F8C7]` 9 处（含 `0x9E418`）、`[0x3F8CE]` 3 处（含 `0xA4506/0xD5AB4`），侧带标记有助手外读者 | PASS |
| S3 | 纯函数非恒真：`_sideband(1,0,0)→(3,0x40,0)`、`(1,0x85,0)→(3,0xC5,0)` 保低位、`(2,0,0)→(2,0,0x10)`、`(2,0,0x8A)→(2,0,0x9A)` 保低位、`(0,0x85,0x8A)→(None,0x85,0x8A)` 无侧带；`borh #4` 对 `0x85` 得 `0xC5`、`borh #1` 对 `0x8A` 得 `0x9A` | PASS |
| S4 | 分支写集互斥：arg4=1 只置 `[0x3F8C7].bit6` 并写 `[0x3F5CD]=3`，arg4=2 只置 `[0x3F8CE].bit4` 并写 `[0x3F5CD]=2`，其它 arg4 无侧带 | PASS |
| D1 | 真实双机桥 2 组 12 s 并行、12 个 watch 地址 + 3 PC：D0 `uart0_only`（`D300_A_UART=1` 无 IRQ）`phase=spi/b_count=291`、`uart_raise=0`、三 PC `0/0/0`、侧带 PC 与 `[0x3F5CD]/[0x3F8C7]/[0x3F8CE]` 非零写全无、`[0x3F409]` 仅开机零初始化；D1 `irq_ss` 叠加 `D300_A_UART0_IRQ=1` + 3.0 s 外部 `"SS"` `phase=spi/b_count=52`、`uart_raise=1`、三 PC `1/1/1` | PASS |
| D2 | D1 `0x8884A` 入口（步 2823701071，`r4=1,r5=0x7D`）与 `0x888BE`（步 2823701174）之间按序出现三个侧带写：`0x8888A [0x3F9A3] 0→0`（步 2823701166，orb）、`0x8889C [0x3F5CD] 0→3`（步 2823701171）、`0x888A2 [0x3F8C7] 0→0x40`（步 2823701172，borh #4） | PASS |
| D3 | 侧带写窗口内 `[0x3F5D8]/[0x3F4C8]/[0x3F8CE]` 无写事件（arg4=1 不置 `[0x3F8CE].bit4`），随后 `0x888E4` 清 `[0x3F409]` 0x04→0x00（步 2823701299），证明侧带写发生在同步事件 0x7D 确认路径上 | PASS |
| CF | 动态入口 `r4=1` 代入 `_sideband` 得 `(3,0x40,0)`；改 `r4=2` 得 `(2,0,0x10)`（改置 `[0x3F8CE].bit4` 而非 `[0x3F8C7].bit6`）；改 `r4=0` 得 `(None,0x85,0x8A)` 无侧带；非恒真 | PASS |

## 4. 结论与边界

- **侧带写入端闭合**：`0x8884A` 的 `arg4=r9` 决定侧带写入集：`arg4=1` 分支在 `[0x3F9A3]` 上做 `orb` 累积并写 `[0x3F5CD]=3`、置 `[0x3F8C7].bit6`；`arg4=2` 分支写 `[0x3F5CD]=2`、置 `[0x3F8CE].bit4`；其它 arg4 在 `0x88880` 直接跳过侧带写。两者主路径最终均汇合到 `0x888BE` 做 `sys_wai_flg(flag8,0x6000,mode=2)` 等待确认，再清 flag8 bit13/14 并由 `0x888E4 bandl #0xB` 清 `[0x3F409].bit2`（R318 已闭合）。
- **动态实证**：真实 D1（`D300_A_UART0_IRQ=1` + 3.0 s 外部 `"SS"`）在 `0x8884A` 入口（`r4=1,r5=0x7D`）与 `0x888BE` 之间按序命中 `0x8888A/0x8889C/0x888A2` 三个侧带写，窗口内 `[0x3F5D8]/[0x3F4C8]/[0x3F8CE]` 无写，随后 `0x888E4` 清 `[0x3F409].bit2`；D0 无该路径。全镜像引用计数 21/9/3 且助手外存在读者，说明侧带标记是全局可见状态。
- **边界**：本轮只闭合侧带写入端，不宣称这些标记的消费者语义、下游任务行为、自然外设事件源、自然握手 ISR 或 A↔B 自然打通；外部 `"SS"` 仍是外部激励。`0x8884A` 的 `arg4=2` 分支未被本次动态触发（仅静态 + 纯函数反事实覆盖）；`arg4=1` 分支的 `[0x3F9A3]` 累积值因 `[0x3F5D5]=0` 观测为 0→0。P1 §一.1 保持 `[OPEN]`；下一步可查 `[0x3F5CD]=3`/`[0x3F8C7].bit6` 的消费者路径、`0x889E0` 入口调度来源或转 Task 1 G6 自然源/§一.2/§一.3。

## 5. 验证与文档

- 本轮无 C/H 改动，不新增环境变量，`qemu-fr/docs/device-env-vars.md(.en.md)` 无需变更。
- 快速验证：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r319_event7d_sideband_markers.py` 9/9 PASS；不跑全量 `gate_all.sh`。
- 审计：`audit_assertions.py qemu-fr/tools` 486 文件 0 FAIL / 76 WARN；`audit_boundaries.py` 计数与 R317 一致（`source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`）；`audit_docs.py --max-active-kb 100` 0 断链；`check_upload_rules.py` pending/head PASS。
- 本轮新增：探针 1（累计 486）、专题报告 1（累计 472）、artifact 子目录 1（累计 371）；同步 `KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`、`README.md`、`README.en.md` 及相关索引计数；R307 进展、R315 KNOWN 活跃段与速查行分别原文归档至 `docs/archive/progress-log-r307.md`、`docs/archive/known-issues-p1-chain-detail-r315.md`、`results/analysis/round-index-r315.md`。
