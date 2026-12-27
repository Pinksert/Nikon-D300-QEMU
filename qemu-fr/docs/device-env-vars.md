# 外设环境变量与调试属性（默认全关，保证 35/35 黄金路径不变）

> 从根目录 [`README.md`](../../README.md)「自然启动与外设开关」移出的完整参考表。审计脚本 `tools/audit_boundaries.py` 的文档语料包含本目录，变量清点口径不变。

## Flash 模型与固件升级

| 变量 | 作用 |
| --- | --- |
| `D300_FLASH=1` / `D300_FLASH_IMG=<path>` / `D300_FLASH_BOOT=1` / `D300_FLASH_LOG=1` | 8MB 整颗芯片 SST39VF 风格可写 flash 命令模型（低 7MB 固件区 `0x40000..0x740000` + 上 1MB 记录区 `0x740000..0x840000`，同一命令状态机，上电均 0xFF；ID/4KB 扇区与块擦除/整片擦除/半字与字节编程/状态读 0x70/**CFI 查询 0x98**/复位 0xF0）/8MB 持久化镜像（旧 7MB 镜像自动迁移补 0xFF）/不传 `-bios` 直接从 8MB 镜像冷启动/摘要日志（复位清命令态并复原 shadow） |
| `D300_FLASH_TIMING=1` / `D300_FLASH_ERASE_US=N` / `D300_FLASH_PROG_US=N` / `D300_FLASH_DQ6=1` / `D300_FLASH_PROTECT=<start>:<size>\|1` / `D300_FLASH_STATS=1` | 可选忙时序（默认关；0 为同步）、忙时 DQ6 翻转（需读后钩子，base 连续读 `0x00/0x40`）、写保护区间（相对 base 偏移或 `1` 保护首尾 4KB 扇区）、复位累计统计；日志 `busy done polls=N` / `WARNING store while busy` |
| `D300_FLASH_DQ2=1` / `D300_FLASH_DQ3=1` / `D300_FLASH_DQ3_US=N` / `D300_FLASH_BAD_BLOCKS=<start:size[,...]>` | 默认关（需 `D300_FLASH_TIMING=1`）：擦除忙时 DQ2 翻转（编程不翻）、扇区擦除 DQ3 计时位（默认 50us 窗口 0→1）、坏块/失效区间（擦/写失败锁存 DQ5 且不改 shadow/镜像，最多 16 段） |
| `D300_FLASH_SECTOR_ERASE_US` / `D300_FLASH_BLOCK_ERASE_US` / `D300_FLASH_CHIP_ERASE_US` / `D300_FLASH_TIMING_PROFILE=datasheet` / `D300_FLASH_BLOCK64K=1` | 分项擦除时长（覆盖 `ERASE_US`）、数据手册典型值 profile（4K/64K=18ms、整片=40ms、字编程=7us，参考 SST39VF6401B 手册，默认关）、`0x50` 按 64KB 对齐块擦除（默认仍为 4KB 扩展） |
| `D300_FLASH_PROFILE=spansion_gl064a`（或 `spansion`/`s29gl064a`）/ `D300_FLASH_TIMING_PROFILE=spansion` | 默认关（不设=SST 风格模型逐字节不变）：Spansion S29GL064A90BFIR3（实板丝印 `GL64A90BFIR3`，R3 top boot）器件 profile——读 ID `0001/227E/2210/2201`（32 位 `0x0001227E`）、Spansion CFI 表、x16 字地址解锁 `555h/2AAh`（A11+ 忽略，低 11 位掩码 `0x7FF`，SST `0xAAAA/0x5554` 别名等价）、`0x30` 扇区擦除（127×64KB + 顶部 8×8KB boot）、`0x10` 整片擦除、`0x98` 单周期 CFI（仅 `0xF0` 退出），SST 扩展 `0xB0/0x50/0x60/0x70` 忽略；时序 profile 0.5s/0.5s/64s/60us（器件 profile + `D300_FLASH_TIMING=1` 未显式指定时自动选用，`datasheet`/`*_US` 仍覆盖；CFI 偏移沿用“偏移=CFI 地址”简化约定） |
| `D300_FLASH_ERASE_FAIL_AT=<n>` / `D300_FLASH_PROG_FAIL_AT=<n>` / `D300_FLASH_POWEROFF_AT_ERASE=<n>` | 故障注入（默认关）：第 n 次扇区擦除/编程静默失败（不改 shadow/镜像；**锁存 DQ5=1，状态读/base 读回 `0xA0`**，`0x50`/`0xF0`/新命令/复位清错）；第 n 次擦除前 `msync` 后 `_exit(42)` 模拟掉电 |
| `D300_FW_STAGE=1` | 0x80000000 映射 8MiB 暂存 RAM（升级流程整包读入 B3000112.BIN） |
| `D300_FW_PEER=1` / `D300_FW_DEV=1` | 升级握手对端替身（D44E bit7→D44B bit7；0x50000104 bit6 跟随 0x7000000A bit4） |

## 显示、DMA 与完成事件

| 变量 | 作用 |
| --- | --- |
| `D300_LCD=1` / `D300_LCD_LOG=1` | `0x40040000` / `0x40020000` 显示控制器寄存器模型与写日志（`d300_ui` 页脚显示 `fw 640x480`） |
| `D300_DISP_DONE_IRQ=1` / `D300_DISP_DONE_LOG=1` / `D300_DISP_DONE_VEC`/`_LVL` / `D300_DISP_DMA_VEC`/`_LVL` | 默认关：显示完成块 `0x40060000` + DMA 完成块 `0x40020000`，经 `fr_request_irq` 真实投递 vec `0x25`（默认级 `0x17`，ISR `0x042AD2` → `set_flg(4,0x20000000)`）与 vec `0x27`（默认级 `0x17`，ISR `0x042C9E` → `set_flg(4,0x80000)`）；与 `D300_LCD`/`D300_EXPEED_TRACE` 互斥 |
| `D300_DISP_DONE_DELAY_US=<n>` / `D300_DISP_DMA_DELAY_US=<n>` | 默认 0（写命令即完成）：显示块/DMA 主块完成延迟（虚拟时钟 us；`QEMU_CLOCK_VIRTUAL` 定时器，忙中重写命令合并 pending 并重装，写 0 停机取消 pending，复位取消定时器）。`D300_DISP_DONE_IRQ=1` 时同时建模三块共享 vec `0x27` 的辅助 DMA 块：`0x400F0000` +0x0A bit0x8000→flag4 0x100000、`0x401F0000` +0x0A bit0x8000→flag4 0x200000、`0x400B0000` +0x06 bit0x80→flag6 0x20000（写 +0x00 非 0 触发，状态支持读回与 W1C） |
| `D300_AUX_DESC_RAM=1` | 默认关：§1.3 辅助 DMA 描述符缓冲取证观测窗口，映射 `0x9E6C4000+0x24000`、`0x91F56000+0x10000`、`0x977E8000+0x20000`（覆盖 `0x9E6C4900..+0x22100` 及 `0x91F56B00/0x977E8900/0x97801B00`；非已确认硬件 SDRAM 边界） |
| `D300_B_STAT6500=1` | B 侧 `0x65000000` 状态块只读取证观测窗口（默认关不建窗口）：映射纯 RAM `0x65000000+0x190`（覆盖 ISR `0x172ECA` 最高常量偏移 `0x184` 与最大 disp `0xFF`），无器件语义/中断，仅用于观测 ISR 对状态块的读写 |
| `D300_DISPATCH=1` / `D300_A_DISPATCH=1` | 调度器替身（`0x044` 请求 + `0x3F4/0x3FC` 优先级编码器）；B 侧 / A 侧各自默认关，A 侧由 `d300_a_init` 在 `d300_create_cpu()` 后接入；A 侧与 `D300_A_BSM=1` 互斥（两者都映射 `0x3F4..0x3FF`） |
| `D300_A_DIM_IOS=1` | 默认关（须配 `D300_A_DIM=1`）：复位时预置 IOS[0]=1（REALOS 兼容模式，级别源由 ICR23 切到 ICR47=vec `0x3F` 的 ICR）；默认 0 按 FR60 手册复位态取 ICR23。客户机自然写 `ICR47(0x46F)=0x1E` 后 `0x44=1` 以 level 30 投递 vec `0x3F`、随后 `0x44=0` 软件清除，与 AN205265 §2.2 一致 |
| `D300_A_DIM=1` / `D300_A_DIM_SELFTEST=1` | 默认关（A 侧 `-M d300-a`）：`0x00000044` DICR（bit0 DLYI，bit[7:1] 未定义写无效读回 0，初始 0；写 1 产生 vec `0x3F` 延迟中断请求、写 0 由软件清除，不自清）、`0x00000C03` IOS[0]（REALOS 兼容位：0→级别取 ICR23 `0x457`，1→取 ICR47 `0x46F`，均钳位 `max(raw&0x1F,16)`、31 禁用）、`0x00000457`/`0x0000046F` ICR23/ICR47 级别源，依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Fujitsu/Infineon FR60 Hardware Manual Ch.11 §11.1 / MB91460 FR60 User Manual Ch.27 / AN205265 §2.2–2.3，把既有 `0x44` 请求调度替身（KI#42，固件实测 `0x0FECF0 dmovb @0x44` 写 1→vec `0x3F` 级 `0x1E`）正式锚定为一手 Delayed Interrupt Module 规格。输出 `FR-DIM` 诊断行；`_SELFTEST=1` 经真实 MMIO 读写函数重放 12 条手册/固件样例输出 `FR-DIM-TEST ... PASS\|FAIL` 后复位恢复；与 `D300_A_DISPATCH=1` 互斥（同映射 `0x44`），默认关逐字节零改动（见 `results/analysis/r74_dim.md`） |
| `D300_ICR=1` / `D300_ICR_SELFTEST=1` | 默认关（A/B 两侧 `-M d300-a`/`-M d300-b`）：`0x440..0x47F` 64 字节 FR60 Interrupt Control Register（ICR00..ICR63，ICRnn 对应 vec 16+nn），依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Infineon FR60 MB91460 Ch.24 §4.1 / MB91470/480 Ch.6 / AN205263 §2.5.3 Table 7；bit[4:0] 中断级别、bit[7:5] 未定义读回 0、复位 `0x1F`(31 禁用)，写入钳位 `max(raw&0x1F,16)`（软件不可写 <16 级别，写 `0x0F`→`0x10`），输出 `FR-ICR` 诊断行。固件实测 `0x448=0x12`/`0x455=0x17`/`0x467=0x18` 等与 ICRnn=vec16+nn 对齐。`_SELFTEST=1` 经真实 MMIO 读写函数重放 10 条固件实测/手册反事实样例、输出 `FR-ICR-TEST` 后复位恢复；默认仅观测/钳位层、不接管 `fr_request_irq` 仲裁，默认关逐字节零改动（见 `results/analysis/r73_icr.md`） |
| `D300_ICU_ICR_LEVELS=1` / `D300_ICU_LOG=1` / `D300_ICU_ICR_LEVELS_SELFTEST=1` | 默认关（须配 `D300_ICR=1`）：Round 75 依据 AN205263 §2.1.1.1 / §2.3 Table 1「外设中断级别由对应 ICRxx 决定，16=最高可编程级，31=禁用」，经 `fr_set_icr_level_hook()` 把 ICR 接到 `fr_request_irq`：vec 16..79 的设备请求级别由 ICR 当前值动态覆盖（ICR=`0x1F` 时不锁存请求），保留向量（vec<16/(&gt;79)）透传原级别；默认钩子 NULL 逐字节零改动。`D300_ICU_LOG=1` 输出 `FR-ICU: vec/sw/icr/enabled|disabled` 诊断；`_SELFTEST=1` 经真实 MMIO 写函数+回调重放 10 条 AN205263/固件样例输出 `FR-ICU-TEST` 后复位恢复（见 `results/analysis/r75_icu_levels.md`） |
| `D300_TBR_VEC=1` / `D300_TBR_VEC_FIXED=1` / `D300_TBR_VEC_LOG=1` / `D300_TBR_VEC_SELFTEST=1` | 默认关（A/B 两侧）：Round 76 依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Fujitsu MB91460 FR60 User Manual Ch.6 §6「EIT Vector Table」/ Ch.24 §4.2「Interrupt Vector」/ MB91470/480 Ch.3 §3.7.6，经 `fr_set_vec_addr_hook()` 把 EIT 取址锚定为 `vctadr = TBR + (3FC_H - 4 × vct)`（加法低 2 位恒清 00）；`_FIXED=1` 额外启用手册「改写 TBR 后 vec #0/#1 仍固定取 `0x000FFFFC`/`0x000FFFF8`」规则（D300 B 侧 TBR=`0xEFC00` 属芯片固化基址故默认不套用）。固件锚定：B vec #1B→`0x000EFF90=0x0012FDB4`、vec #3F→`0x000EFF00=0x00040D32`；A vec #00→`0x000FFFFC=0x000FC000`。`_LOG=1` 输出 `FR-TBR: vec/tbr/slot/isr/fixed`；`_SELFTEST=1` 经真实钩子+地址空间读重放 14 条手册/固件/反事实样例输出 `FR-TBR-TEST ... PASS\|FAIL`。默认钩子 NULL 时 `fr_eit_ex` 沿用既有 `TBR+(255-vec)*4`，逐字节零改动（见 `results/analysis/r76_tbr_vectors.md`） |
| `D300_A_UART_ORE=1` / `D300_A_UART_ORE_LOG=1` / `D300_A_UART_ORE_SELFTEST=1` | 默认关（A/B 两侧均可，A-CPU UART 有效）：Round 77 依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，落地 UART SSR（+0，16 位高字节视图）接收溢出 ORE(bit3=`0x08`)、RDRF(bit2=`0x04`) 读 RDR（RX FIFO 空）清除、REC(bit7=`0x80`) 写 1 清 PE/FRE/ORE(`0x38`) 且读恒 0、接收中断条件 `RIE=1 && (RDRF\|PE\|FRE\|ORE)` 的纯函数模型；RDRF=1 时又来新字节置 ORE（Fig.24-13）。`_LOG=1` 输出 `FR-A-UART: ORE-SSR rx/rec/rdr` 行；`_SELFTEST=1` 经真实纯函数重放 12 条手册样例输出 `FR-UART-ORE-TEST ... PASS\|FAIL`。默认关逐字节沿用原 SSR 路径、零改动（见 `results/analysis/r77_uart_ssr_ore.md`） |
| `D300_A_UART_TX=1` / `D300_A_UART_TX_LOG=1` / `D300_A_UART_TX_SELFTEST=1` | 默认关（A/B 两侧均可，A-CPU UART 有效）：Round 78 依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3 Fig.24-16·17 / §24.5 Table 24-12，落地 UART SSR（+0，16 位高字节视图）发送侧 TDRE(bit1=`0x02`)、TBI(bit0=`0x01`) 纯函数模型：写 TDR 清 TDRE/TBI 与发送中断请求；一帧后移位寄存器装载置 TDRE=1（Fig.24-16）；TDRE=1 且总线空闲置 TBI=1（Table 24-7）；SCR:UPCL=1 同时置 TDRE/TBI=1；发送中断 `TDRE && TIE`、总线空闲中断 `TBI && TBIE`（Table 24-12）。`_LOG=1` 输出 `FR-A-UART: TX-SSR tdr/shift/idle` 行；`_SELFTEST=1` 经真实纯函数重放 14 条手册样例输出 `FR-UART-TX-TEST ... PASS\|FAIL`。默认关逐字节沿用原发送路径、零改动（见 `results/analysis/r78_uart_tx_tdre_tbi.md`） |
| `D300_A_UART_FRAME_FMT=1` / `D300_A_UART_FRAME_FMT_LOG=1` / `D300_A_UART_FRAME_FMT_SELFTEST=1` | 默认关（A/B 两侧均可，A-CPU UART1 有效）：Round 79 依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.2 Table 24-6（SMR）/ §24.4.4 Table 24-8（ESCR）/ §24.6 Fig.24-20·21 与 AN99218 §2.2，落地 ESCR/SMR 帧格式解码纯函数模型：ESCR:L2L1L0 数据位宽 8/5/6/7/9（101/110/111 禁用）、停止位 `1 + SMR:SBL + 2*ESCR:ESBL`（1..4 位）、`PEN` 仅 mode 0 有效且 `P` 选偶/奇校验、一帧 `1 起始 + 数据 + 校验(可选) + 停止`（7..15 位）；启用时仅 UART1 以该帧位数替代原硬编码 10 位帧计算 BGR 帧时长。`_LOG=1` 输出 `FR-A-UART: FRAME-FMT` 行；`_SELFTEST=1` 经真实纯函数重放 20 条手册样例输出 `FR-UART-FMT-TEST ... PASS\|FAIL`。默认关逐字节沿用原 10 位帧、零改动（见 `results/analysis/r79_uart_frame_fmt.md`） |
| `D300_A_UART_FCR_CTRL=1` / `D300_A_UART_FCR_CTRL_LOG=1` / `D300_A_UART_FCR_CTRL_SELFTEST=1` | 默认关（A/B 两侧均可，A-CPU UART1 有效）：Round 80 依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12，落地 UART1（+0x0e FCR1 / +0x0f FCR0）FIFO 清零与使能控制纯函数模型：`FCR1:FSEL` 选当前 RX FIFO（0→FIFO2/`FE2`/`FCL2`，1→FIFO1/`FE1`/`FCL1`），仅选中 FIFO 的 `FEx=0` 禁用并清挂起中断、`FCLx=1` 清 RX 缓冲（另一 FIFO 的 `FCLx` 写 1 不清当前 RX），闭环 Round 71 §5 的 FCR0 控制位边界。`_LOG=1` 输出 `FR-A-UART: FCR-CTRL` 行；`_SELFTEST=1` 经真实纯函数重放 20 条手册/固件样例输出 `FR-UART-FCR-TEST ... PASS\|FAIL`。默认关逐字节沿用原 FCR0 写路径、零改动（见 `results/analysis/r80_uart_fcr_ctrl.md`） |
| `D300_A_BSM_SELFTEST=1` | 默认关（须配 `D300_A_BSM=1`）：在 `d300_add_bsm` 内经真实 MMIO 读写函数重放 13 条 FR60 手册执行样例（BSD0 0 检测 4 条、BSD1 1 检测 7 条含既有 `0x50800000→1`/`0x80000000→0` 固件实测、BSDC 无变化 2 条），输出 `FR-BSM-TEST ... PASS\|FAIL` 后立即复位恢复状态；设备级模型级自检，非客户机自然驱动（见 `results/analysis/r72_bsm.md`） |
| `D300_A_BSM=1` | 默认关：A 段 `0x3F0..0x3FF` FR60 Bit Search Module（BSM）四寄存器模型，依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Infineon FR60 MB91460/91470/480 手册 Bit Search Module 章；`0x3F0 BSD0[W]` 0 检测、`0x3F4 BSD1[R/W]` 写=1 检测/读=内部状态保存恢复、`0x3F8 BSDC[W]` 变化点检测、`0x3FC BSRR[R]` 检测结果（从 MSB 起位置 0..31，未检出 32）。1 检测 `clz32(data)` 与既有 `0x3F4`→`0x3FC` 前导零判据及手册样例逐条一致；BSD0=`clz32(~data)`。字节视图口径、BSDC 逐条样例未逐字确证记为边界（见 `results/analysis/r72_bsm.md`）。与 `D300_A_DISPATCH=1` 互斥；默认关路径逐字节零改动 |
| `D300_EVT=1` / `D300_DONE=1` | 事件应答 / 完成应答 |

## CF 卡、DMAC 与卡检

| 变量 | 作用 |
| --- | --- |
| `D300_CF=1` | CF/IDE 控制器模型：单一 CF 卡槽窗口 `0x60000000`（`0x61000000` 为控制器第二通道，D300 无卡恒 `0x80`）+ FR30 片上 DMAC `0x0DC0`/`0x0DE0`（优先于 `D300_DUAL60_*`） |
| `D300_CF_IMG=<path>` / `D300_CF_RW=1` | 挂载原始 CF 卡镜像；`RW=1` 允许 `WRITE SECTORS`/DMAC 写落盘（默认只读保护） |
| `D300_CF_STATUS=<hex>` / `D300_CF_LOG=1` | 覆盖 `+0x100` 卡状态字节（默认 `0x2C`）；打印 ATA 命令与关键寄存器访问 |
| `D300_CF_ASYNC=1` / `D300_CF_DELAY_US=<n>` | CF IRQ 改为虚拟时钟延迟投递（`D300_CF_DELAY_US` 默认 `50`）；默认同步投递 |
| `D300_CF_ERR_ON_WRITE=<n>` | （`RW=1` 时）第 `n` 次写命令注入 `ERR\|ABRT`，`+0x103` bit0 置错误，镜像不改 |
| `D300_CF_ERR_ON_READ=<n>` | 第 `n` 次读命令（0x20/0x21/0xC8）注入 `ERR\|ABRT`（状态 0x51）、清 DMAC、置 `+0x103` 错误位；下次读恢复；复位清 `read_cmd_count` |
| `D300_CF_CIS22=1` | 默认关：CF 属性内存 `0x60001072` 起提供合法 `CISTPL_FUNCE` tuple `22 02 02 04 FF 00`，模拟带该 tuple 的 CF 卡（真机 D300 卡是否含该 tuple 未做硬件确认） |
| `D300_DUAL60_DEV=1` / `D300_DUAL60_STATUS` | `0x60000000` 双通道器件模型与状态字节（推荐 `0x8C`）；或用 `D300_DUAL60_RAM=1` 仅映射 4KB RAM |
| `D300_SER50_IRQ=1` | `vec 0x2C` 通道完成中断（默认级别 `0x08`，需小于 ILM） |

## 串口与 EXPEED

| 变量 | 作用 |
| --- | --- |
| `D300_EXPEED=1` / `D300_EXPEED_LOG=1` | `0x70000000` 位串行 GPIO（通道 A/B）与逐命令日志 |
| `D300_EXPEED_TRACE=1` | `0x40020000` / `0x40040000` 只记录取证窗口 |
| `D300_EXPEED_PORTS=1` | 端口锁存读回（**会改变 A/B 位串行结果**，勿用于基线抓包） |
| `D300_EXPEED_BUS_OTHER=1` | 0x7000000A 除 CLK/DATA 外位也锁存（升级收尾握手用，默认关） |
| `D300_A_UART=1` / `D300_A_UART_SOCK=<path>` / `D300_A_UART1=1` / `D300_A_UART1_SOCK=<path>` / `D300_A_UART1_IRQ=1` | A 段 UART0（`0x60..67`，DR `+7`）与 UART1（`0x80..8F`，TDR/RDR `+6/+7`）寄存器模型；可选 AF_UNIX 对端收发，UART1 可选 FIFO RX 阈值 IRQ（vec `0x23` lvl 1，默认关） |
| `D300_A_UART3=1` / `D300_A_UART3_SOCK=<path>` / `D300_A_UART3_IRQ=1` | A 段 UART3（`0x90..97`）：SSR.TDRE 常 1、BGR `0x0031`、可选 FIFO RX 4 字节逐字节 IRQ（vec `0x24` lvl 1，默认关） |
| `D300_A_IPC_RESP_FIRST=<0x01..0xFF>` / `D300_A_IPC_RESP_LOG=1` | 默认关：A UART3 RX 的 IPC 应答帧首末字节成对重映射；c01 协商 8 字节逐字节原样透传，握手后把 11 字节应答帧 `01 00×9 FE` 变为 `X' 00×9 (~X')`（维持 `frame[9]==0`、`X'+Y'==0xFF`），令 A 侧 `[0x41A5E]` 装载 `X'`；取 `0x03` 复现 R60 时机分离元数据链。`D300_A_IPC_RESP_LOG=1` 时每完成一帧打印 `IPC-REMAP frame#N 0x01->X' 0xFE->~X'`，免侵入式 `reglog-on-pc` 即可验证（见 `results/analysis/r62_c_frame_remap.md`、`r64_ipc_remap_log.md`） |
| `D300_A_UART_BGR_OVERSAMPLE=1` / `D300_A_UART_BGR_MIN_V=<n>` | 默认关（须配 `D300_A_UART_BGR_TIMING=1`）：FR60 手册 AN205225 §2.3.6 / MB91460 Ch.32 异步过采样下限门控。异步模式因内部 5 倍过采样，BGR 重载值 v 须 `>=4`（默认下限 4，可配 1..65535）；`v!=0` 且 `v<min_v` 判非法，`d300_a_uart_bps` 返回 0 回退固定定时器，`BGR-TIMING` 行末输出 `oversample=ok\|invalid`。默认关逐字节零改动（见 `results/analysis/r70_bgr_oversample.md`） |
| `D300_A_UART_BGR_TIMING=1` / `D300_A_UART_CLK_HZ=<n>` | 默认关：A 段 UART BGR(+4..+5) 一手分频时序模型。依据 [`d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Infineon FR60 MB91470/480 硬件手册 USART 章公式 `b = Φ / (v + 1)`（v=BGR 重载值、Φ=外设机器时钟 `D300_A_UART_CLK_HZ` 默认 `16000000`），写 BGR 时打印 `BGR-TIMING v=.. clk=.. bps=.. frame_ns=..`，并以 10 位异步帧时长驱动 RX/TX 定时器；v=0 停计数器。默认关时定时器仍用原固定 10000ns/2000000ns，逐字节零改动；Φ 为显式模型旋钮，D300 真机未测定（见 `results/analysis/r68_uart_bgr_timing.md`） |
| `D300_A_UART_FIFO_FBYTE=1` | 默认关：A-CPU UART1（`0x00080..0x0008F`，reg_size=16，`D300_A_UART1_IRQ=1`）接收 FIFO 触发级相等匹配模型。依据 Cypress/Infineon FR80 MB91610 Series Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）Ch.24 §24.4.7-24.4.9 / §24.5 Table 24-12 一手位定义：`FCR1(+0x0e):FSEL(bit0)` 选 RX 映射（0→FIFO2/`FBYTE2(+0x0c)`/`FE2(bit1)`；1→FIFO1/`FBYTE1(+0x0d)`/`FE1(bit0)`），`FCR0(+0x0f)` 的 FE1/FE2 门控对应 FIFO 使能、FCL1/FCL2 复位；RDRF 接收中断在「接收数 == FBYTE_RX 设定数」相等匹配时置 1（非 `>=`），启用时输出 `FBYTE-TRIG` 诊断行。固件实测 `wr 0x0008e=0x04`（FSEL=0）、`wr 0x0008c=0x0e→0x02`（FBYTE2=2）与日志 `thresh=2` 吻合。默认关逐字节沿用原 `cnt>=thresh` 路径、零改动（见 `results/analysis/r71_uart_fbyte_trig.md`） |
| `D300_SER50_BAUD=1` / `D300_SER50_BAUD_HZ=<n>` / `D300_SER50_STALL_BITS=<n>` | 默认关：SER50 模型级位时序层（模型 bit 周期、停滞看门狗），记录 busy/empty 边沿、`tx_bits_sent`/`rx_samples`、虚拟时钟帧时间戳；仍非自主逐位波形（见 `results/analysis/ser50_baud_timing.md`） |
| `D300_SER50_STS104_IRQ=1` / `_EDGE_BIT=0x10\|0x20` / `_EDGE_MS=<ms>` / `_LVL=0x08` | 默认关：`0x50000104` bit4/bit5 边沿 → vec `0x1E`/`0x1F`（一次性虚拟时钟 STUB 翻转、上升沿 `fr_request_irq`、下降沿撤销、reset 清电平并撤销两向量）；**STUB 刺激不是自然事件**，flag6 上游未通（见 `results/analysis/r4_ser50_edge.md`） |

## 按键、复位与其它模型

| 变量 | 作用 |
| --- | --- |
| `D300_KEY=1` / `D300_KEY_LOG=1` | 默认关：物理按键输入线模型，覆盖 `0x70000008..09` 7 根低有效输入线与 `0x7000000C` bits7:6；控制口 `0x70000020`（+0 keys/+1 mode2/+2 期望 DEE1/+3 锁存，+4..+7 回读）供测试台驱动引脚，固件自然 `0x137BE2→0x138A2C` 生成 `DEE1`/事件字（键码表 ROM `0x26F56C` 逐位映射详见 `results/analysis/key_matrix_full.md`） |
| `D300_COLD_RESET=1` / `D300_COLD_RESET_LOG=1` | 系统复位时清登记 RAM 区（d300-b 7/8 块；d300-a 2 块 mmio/ram），模拟掉电丢失、flash shadow 保留；配合 FR CPU legacy reset 回调可同进程冷复位重启；A 段 TICK/UART 定时器随复位取消并重武装 |
| `D300_A_ADC=1` / `D300_A_CLZ=1` / `D300_A_AF=1` / `D300_A_D592=1` | A 段外设模型：`0x00174` ADC（写 bit1 启动→读回 bit6 完成）、`0x003F4` 值 + `0x003FC` `clz`（0→32）、`0x000AF` AF（写 bit1→bit7 完成）、`0x590..0x59F` D592 小器件（固件写 `0x592|=3` 且置 `0x595` bit4 后 0.2ms 置 `0x595` bit0 并请求 vec `0x1E`；默认关） |
| `D300_A_XFER524=1` / `D300_A_XFER534=1` | 默认关：A 段同构握手模式近似器件，1 字节映射 `0x000524` / `0x000534`，写 bit1(`0x02`) 后读回完成位 bit6(`0x40`)；沿用 `0xAF/0x174` 轮询模式与 frbox `dev_xfer` 近似，不发中断，非硅级外设身份确认（见 `results/analysis/r18_task1_xfer.md`） |
| `D300_A_TICK=1` / `D300_TIMER_VEC` / `D300_TIMER_LVL` / `D300_TIMER_MS` / `D300_TIMER_MAX` | A 段周期中断替身（默认 vec `0x18` / lvl `0x12` / 5ms；`MAX=0` 不限次数） |
| `D300_A_RLT50=1` / `D300_A_RLT50_VEC` / `D300_A_RLT50_LVL` / `D300_A_RLT50_DELAY_US` / `D300_A_RLT50_LOG=1` | 默认关：A 侧 `0x0050..0x0057` 16 位重载定时器最小替身（TMRLR `0x50..0x51`、TMCSR `0x56..0x57`，默认 vec `0x19` / lvl `0x10`；写 TRG bit0=1 且 CNTE=1 单次武装、TRG 自清，`delay=(TMRLR+1)*1000ns`；`_DELAY_US` 固定微秒覆盖、`_LOG=1` 逐访问日志；仅诊断激励，见 [`r24_rlt50.md`](../../results/analysis/r24_rlt50.md)） |
| `D300_WATCH=0xADDR`（配 `_LEN`/`_LOG`/`_READ`，支持逗号分隔多地址共享日志并记录 `pc=`） | 字节级读写监视器（记录新旧值/回调 PC） |
| `D300_BOOT_STUB=1` | 跳过 512KB Bootloader 区的启动桩替身 |
| `D300_CLK_DEBUG` / `D300_CTR5C_IRQ_LVL` / `D300_DEV5C_CMD` / `D300_DEV5C_STAT0` / `D300_DEV5C_STAT` / `D300_DEV5C_LEVEL` / `D300_EXPEED_B_REPLY` / `D300_EXPEED_TRACE_R` | 观测/夹具调参入口：调试与轨迹日志开关、CTR5C/DEV5C/EXPEED-B 默认值覆盖（`audit_boundaries.py` 清点；均不改基线） |

