# Round 320：命令位图 `[0x3F8C7].bit6`（cmd 0x0E）清除端闭合（纯只读）

## 1. 选点与背景

- 驱动主线：`KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
- 承接 R319：R319 闭合 `0x8884A` arg4=1 分支 `0x888A2 borh #0x4` 置 `[0x3F8C7].bit6`（同步事件 0x7D 确认助手侧带写入端），但全镜像直接 `ldi:20 #0x3F8C7` 的 9 处引用中没有 bit6 清除点；本轮闭合该清除端（计算地址写点）及位图基址引用。
- 本轮纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，P1 §一.1 仍 `[OPEN]`。

## 2. 一手规格依据

- `docs/d300-open-source-references.md` §1/§5：Infineon **FR80 MB91610** Hardware Manual 的字节位操作与位图语义——`asr #3`/`and #7`/`lsl` 组合计算字节偏移与位掩码，`eor`/`extub`/`andb` 做读-改-写清位；`borh #imm,Rd` 置字节高位。
- 固件静态锚点取仓库 `data/A3000111.bin` 反汇编（A 侧基址 `0x80000`）；真实双机桥沿用既有 `d300_ab_bridge.py` UART0 socket 脚本，外部 `"SS"` 是外部激励而非自然外设事件源。

## 3. 探针与实测结果

探针：`qemu-fr/tools/probe_r320_bitmap_cmd0e_clear_helper.py`；artifact：
`results/analysis/artifacts/r320_bitmap_cmd0e_clear_helper/r320_bitmap_cmd0e_clear_helper.json`。
本轮运行 **7 PASS / 0 FAIL**：

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S1 | 位清除助手 `0xACFC4..0xACFE8`：`0xACFC4 ldi:20 #0x3F8C6,r5`；`0xACFC8 cmp #0,r4`、`0xACFCA beq → 0xACFE8`（idx=0 提前返回）；`0xACFCC mov r4,r0`、`0xACFCE asr #3,r0`、`0xACFD0 add r5,r0` 得字节地址 `0x3F8C6+(r4>>3)`；`0xACFD2 ldi:8 #7,r1`、`0xACFD4 and r1,r4`、`0xACFD6 extub`、`0xACFD8 ldi:8 #1,r5`、`0xACFDA lsl r4,r5` 得位掩码；`0xACFDE ldi:8 #0,r12`、`0xACFE0 add2 #-1,r12` 得 0xFFFFFFFF、`0xACFE2 eor r12,r5` 取反、`0xACFE4 extub`、`0xACFE6 andb r5,r0` 清位；`0xACFE8 ret` | PASS |
| S2 | `0xACFC4` 唯一直接调用点 `0xACF94`（位于 IPC 帧处理函数 `0xACEF2` 内），延迟槽 `0xACF96 ldub r9,r4`，`r9` 在 `0xACF04 ldi:20 #0x41A5E,r9` 预置 → `r4=[0x41A5E]` 当前命令索引；全镜像 `call →0xACFC4` 计数 1、`call →0xACDC0` 唯一 `0xACC66`、`call →0xACEF2` 唯一 `0xACC80` | PASS |
| S3 | 直接 `[0x3F8C7]` 引用恰 9 处（`0x8889E/0x9E418/0x9E88A/0x9E898/0x9EAE4/0x9EB0E/0x9EB5E/0x9EB80/0x9EBD2`），无直接 bit6 清除；bit6 置位 4 处 = 直接 `0x888A2`/`0x9EB62`/`0x9EBD6` + 隐藏 `0x88370 ldi #0x3F8C6,r2`→`0x8839C add #1,r2`→`0x8839E borh #0x4,r2`（同路径 `0x883A2 borh #0x8,r2` 可切 bit7 = cmd 0x0F）；`0x9EB12/0x9EB84 btsth #0x4,r0` 为防重入读门；`[0x3F8C6]` 引用 17 处（含 `0xACDE6` 仲裁器、`0xACFC4` 助手、`0x88370`） | PASS |
| S4 | 命令表 `0xE6908[0x0E]` = `0xE69B0` 首 4 字节 `03 00 14 08`（优先级 0x14,k=8），与位图 bit6 对应；`_clear_target(0x0E)=(0x3F8C7,6)`、`(0x0F)=(0x3F8C7,7)`、`(0x06)=(0x3F8C6,6)`；纯函数 `_clear_bit_byte` 非恒真：`0x40&~0x40=0x00`、`0xCF→0x8F`、`0xC0 cmd15→0x40`、`0xFF→0xBF`、cmd15 不改 `0x40`、idx=0 提前返回保持 `0x40` | PASS |
| D1 | 真实双机桥 D0 `uart0_only`/D1 `irq_ss`（D1 叠 `D300_A_UART0_IRQ=1`+3.0 s 外部 `"SS"`）各 20 s 并行，14 watch 地址（10 字节位图 `0x3F8C6..0x3F8CF` + `0x3F5CD/0x3F5D4/0x3F5D5/0x41A5E`）+ 3 PC：两路 `phase=spi/b_count=321/error=None`，PC 计数 `0xACDC0=15`、`0xACF94=12`、`0xACFC4=12`；D0 `uart_raise=0`、D1 `uart_raise=2`（仅记录激励响应，不作清除断言） | PASS |
| D2 | D0/D1 每轮 12 次 `0xACFC4` 调用与 12 条 `0xACFE6` 清除事件一一配对；每次 `0xACF94` 调用步数 = `0xACFC4` 步数-1；动态 `r4` 序列均为 `[1,2,2,1,7,41,5,69,11,16,18,9]`（去重 10 个）；每条清除地址/掩码均吻合 `_clear_target(r4)`/`_clear_bit_byte`；出现真实非零清位 `[0x3F8C6] 0x04→0x00 @0xACFE6`（D0 步 2859504797、D1 步 2857911619），并对 `0x3F8C7` 出现 2 条计算地址写事件（`00→00`，对应 r4=9/11） | PASS |
| CF | 动态 `r4` 集合并集 `{1,2,5,7,9,11,16,18,41,69}` 不含 `0x0E`；对 `old=0x40` 代入 `r4=0x0E` 得 `0x00`，改 `r4=0x0F`（bit7）得 `0x40` 不变，改 `old=0xC0` 得 `0x80`；非恒真且未把动态非 bit6 事件冒充 bit6 清除 | PASS |

## 4. 结论与边界

- **清除端闭合**：`[0x3F8C7].bit6`（10 字节发送命令位图 `0x3F8C6..0x3F8CF` 第 1 字节 bit6，cmd index = 8+6 = 0x0E）的清除不是直接寻址写点，而是位清除助手 `0xACFC4` 的计算地址写：`[0x3F8C6+(idx>>3)] &= ~(1<<(idx&7))`；`idx=0` 提前返回。对 `idx=0x0E`：地址 `0x3F8C7`、bit6、掩码 `0xBF`（`0x40→0x00`）。唯一调用点在 `0xACEF2` 帧处理函数内 `0xACF94`，命令索引来自 `[0x41A5E]`，与仲裁器 `0xACDC0`（R299）和命令表 `0xE6908`（`0x0E` 项 `0xE69B0`）串成闭环。
- **动态实证**：两条真实双机桥路径均自然进入 `0xACDC0`/`0xACF94`/`0xACFC4`（12 次调用、15 次仲裁、12 条清除事件），清除事件与纯函数逐条一致，含 `[0x3F8C6] 0x04→0x00` 的真实非零清位，并在 `0x3F8C7` 上出现计算地址写事件。动态 `r4` 覆盖 1/2/5/7/9/11/16/18/41/69 共 10 个索引，说明该助手是位图通用清位路径，而非 bit6 专用。
- **边界**：动态 20 s 窗口内 `r4=0x0E` 未自然出现（无 bit6 pending），`[0x3F8C7].bit6 0x40→0x00` 的 bit6 特化结果仅由静态指令与纯函数反事实证明，未在动态中观测到自然 bit6 清除；外部 `"SS"` 仍是外部激励。不宣称消费者语义、自然握手 ISR 或 A↔B 打通。P1 §一.1 保持 `[OPEN]`；下一步可追 `[0x41A5E]` 索引自然来源/bit6 pending 上游、位图其它命令索引的自然清除，或转 Task 1 G6 自然源 / §一.2/§一.3。

## 5. 验证与文档

- 本轮无 C/H 改动，不新增环境变量，`qemu-fr/docs/device-env-vars.md(.en.md)` 无需变更。
- 快速验证：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r320_bitmap_cmd0e_clear_helper.py` 7/7 PASS；不跑全量 `gate_all.sh`。
- 审计：`audit_assertions.py qemu-fr/tools` 487 文件 0 FAIL / 76 WARN；`audit_boundaries.py` 计数与上一轮一致（`source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`）；`audit_docs.py --max-active-kb 100` 0 断链；`check_upload_rules.py` pending/head PASS。
- 本轮新增：探针 1（累计 487）、专题报告 1（累计 473）、artifact 子目录 1（累计 372）；同步 `KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`、`README.md`、`README.en.md` 及相关索引计数；Round 320 为 10 的整数倍，按 `docs/DOCUMENTATION_GUIDE.md` 执行全项目所有文档统一整理与精简（归档 R308 进展、R316 KNOWN 活跃段与 R316 速查行原文至 `docs/archive/progress-log-r308.md`、`docs/archive/known-issues-p1-chain-detail-r316.md`、`results/analysis/round-index-r316.md`）。
