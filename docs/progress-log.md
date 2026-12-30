# 进展日志（Round 223 起）

> 当前活跃逐轮进展日志，只保留最近约 11–12 轮。历史归档（原文逐字保留、仅调整相对链接前缀）见 [`docs/README.md`](README.md) 归档表：
> - Round 2–170：[`archive/progress-log-r27-r170.md`](archive/progress-log-r27-r170.md)
> - Round 171–180：[`archive/progress-log-r171-r180.md`](archive/progress-log-r171-r180.md)
> - Round 181–222（含构建基线锁定与 CI 里程碑）：[`archive/progress-log-r181-r222.md`](archive/progress-log-r181-r222.md)

> **维护约定**：按 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) §六与 [`DOCUMENTATION_GUIDE.md`](DOCUMENTATION_GUIDE.md) 每轮整理；超出最近约 11 轮或接近 100 KB 软上限时把旧段逐字迁往 `docs/archive/` 并在上方留指针。当前状态与入口见根目录 [`README.md`](../README.md)，未决问题以 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) 为准。

## Round 223（2026-12-30，P1 §1 4 处 `sys_sta_tsk(2,0)` 的开机回调分派闭包）
- **选点**：承接 R218 明确留下的「4 处 `sta_tsk(2,0)` 与解析器上游」及 R222 的 vec `0x1B`/A UART0 结论，本轮并行闭合开机回调分派器 `0xAD112` 一侧；不重复 R222 已证的 `0x8199A` 入口与 `[0x3F048]` 归属。
- **静态**：`0xAD144`（开机 `0x81516`）装 20 项 `[0x3F15C+k*4]`（k=7→`0x880AC`、k=8→`0x9EBE0`→3 处 `0x880CA`→`0x880FA`、k=9→`0x89A26`→`0x89A5C`）；`0xAD112`（`0xACC9C`）按 `idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`→`fn=[0x3F15C+k*4]` 分派；256 项表 k=7/8/9 索引全集 7:[13,214,215]/8:[14,115,120,216,217]/9:[31,159,218,219]；`0x8199A` 仅 `0x8136C`/`0x813B4` 调用且受 `[0x3F0EA].bit3` 门控；`0x89BD4∈0x89B60`、`0x89BEA` 经 `[0x3F048]` 属 Task2 自引用。
- **动态**：`probe_r223_task2_sta_dispatch_closure.py` **15 PASS / 0 FAIL**（纯底座 40 s × 4 + 5 s 全默认关）：开机表 stw 实测 k=7/8/9 到位；11 次自然分派 k∈{0,1,2,3,4,18,19}、fn∈{0,0x82572,0x825DC,0x825FC,0x8261C}，k=7/8/9 0 次且 fn 与当次槽值逐次一致（`0x825C4` 清 `[0x3F160]→0`）；4 处启动点与 `0x8199A`/`0x9EBE0`/`0x880CA`/`0x89BEA` 全 0；5 s 全默认关 6 次分派仍 k=7/8/9 0 次。
- **结论/边界**：排除回调表未安装、解析器未注册与「仅靠自然分派即可启动 Task2」假设；Task2 外部自举唯一静态入口为 `0xAD112`→k=8/9，缺口收敛到 `[0x41A5E]` 自然写者与 `0xACC9C` 上游请求来源（连同 R222 A UART0/vec `0x1B` 未建模）。不外推、不伪造 idx/回调/parser 输入，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r223_task2_sta_dispatch_closure.md`](../results/analysis/r223_task2_sta_dispatch_closure.md)。

## Round 224（2026-12-30，P1 §1 Task 1 G6 `flag1 0x4000` 第三写者 `0xB6664` 与 `[0x458F0].bit7` 上游闭包）
- **选点**：承接 R219/R221，闭合第三写者 `0xB6664`（`0xB65E4`）门控与 `[0x458F0].bit7` 唯一静态置位点 `0xB6560` 的可达性。
- **静态**：`[0x458F0]` 全镜像 23 处 `ldi:20` = 9 直接位写点/11 条位写指令 + 10 直接位读 + 4 指针只读；bit7 唯一置位 `0xB6560 borh #8`（`0xB5F2C` 内，范围 `0xB5F2C..0xB65E2`），清 bit7 仅 `0xB5F24`/`0xB65B8`/`0xB80F2`；`0xB5F2C` 引用 `0xAEC74`/`0xAEDF0`/`0xB801C`/`0xB5816`/`0xB58D4`+表项 `0xE6CD4`，`0xB57F8` 引用 `0xADF30`/`0xAE010`+表项 `0xE6CD0`，外部调用者均位于 `wai_flg(10,0x4400,2)` 下游；`0xB65E4` 唯一引用 `0xB5818`（`[0x44C93].bit7==0` 正常分支，顺序调用 `0xB5952`→`0xB5F2C`→`0xB65E4` 后才到 `0xB581E` bit7 门）；`0xB65E4` 入口 bit7=0 清 `[0x45902]` 返回，bit7=1 分支要求 `mode5=([0x458F1]>>3)∉{3,4}`、`([0x458D9]&0xE0)==0`、`uint8([0x45902]+1)>=10` 才到 `0xB6664 set_flg(1,0x4000)`（纯函数 12 向量非恒真）；`0xAEBAA` 32 项表 idx2/idx3 需 mode=0x1E/0x1D，均不在 `0x8A5CC` arm 门 `0x20..0x3F` 内。
- **动态**：`probe_r224_flag1_4000_third_writer_bit7_gate_closure.py` **14 PASS / 0 FAIL**（纯底座 40 s×3 + 5 s 默认关）：四组 phase=spi/error=None，40 s 三组 b_count=331/328/395 且均自然触发 `FR-A-FRTBE vec 0x3E`；`0xB57F8`/`0xB5F2C`/`0xB65E4` 全 0，`0xB6560`/`0xB6664`=0 而正对照 `0xAF6F6`=18，`0xADF30`/`0xAEC74`/`0xB801C` 全 0；`[0x458F0]` stw 写值恒 `0x0`（写者仅 `0x80518`/`0xAF6F6`）。
- **结论/边界**：第三写者 `0xB6664` 整链在纯底座不可达，G6 等待对象饥饿；不推断真机 flag10 `0x4400`/`0x800` 源、不伪造 flag/IRQ/poke，P1 仍 OPEN；纯只读取证、未跑全量 `gate_all.sh`。见 [`r224_flag1_4000_third_writer_bit7_gate_closure.md`](../results/analysis/r224_flag1_4000_third_writer_bit7_gate_closure.md)。

## Round 225（2026-12-30，P1 §1 Task 1 `0x8133A` 的 `wai_flg(3,0x2000,2)` 阻塞与双字节位域核验）
- **选点**：核验用户最新静态结论（`0x8133A` Task 1 身份、`[0x3F0EB]`/`[0x3F0EA]` 区分、UART ch.0 BGR 2×），并追 `0x8136C`/`0x813B4` 纯底座 0 命中的直接阻塞点。
- **静态**：`0xFE014 w1=0x10004`（tid1/prio4）、`0xFE020=0x8133A` 为全镜像唯一原始 4B 指针；`0x81342/0x81348/0x8134A borl #0x8,r0` 经 `fr_bit_rmw` 置 `[0x3F0EB].bit3`，`0x8199E/0x819C6 btstl #0x8,r8` 测 `[0x3F0EA].bit3`；`0x81360 call 0x81400` 内 `0x81490 int #0x40`（`r5=3,r6=0x2000,r7=2,r12=0xD2`）为 `wai_flg(3,0x2000,2)`；ICR `[0x44B]=0x1A` 两处初始化、BGR `0x1457`(5207)→`0x0A2B`(2603) 比 2.000。
- **动态**：`probe_r225_task1_8133a_wai_flg3_2000_closure.py` **11 PASS / 0 FAIL**（40 s × 3 + 5 s 全默认关）：Task 1 `stacd=0` 自然运行 1 次，`[0x3F0EB]∈{0,8,0x28,0x68}` 而 `[0x3F0EA]∈{0,0x10,0x30}` bit3 恒 0；`0x81490` 自然等待 1 次且 40 s 未返回，`0x81366`/`0x8136C`/`0x813B4`/`0x8199A`/`0x819D2` 全 0；`0x88A34` 1 次、`0x899A0` 0 次，unimp 无 `[0x00060]`。
- **结论/边界**：`sta_tsk(2,0)` #1 阻塞在 Task 1 `wai_flg(3,0x2000,2)` 而非 `[0x3F0EA].bit3` 门；flag3 `0x2000` 自然写者与 UART ch.0 真机帧源未证，不外推、不伪造 flag/IRQ，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r225_task1_8133a_wai_flg3_2000_closure.md`](../results/analysis/r225_task1_8133a_wai_flg3_2000_closure.md)。

## Round 226（2026-12-30，P1 §1 `[0x41952]` 活跃 UART3 RX 缓冲与 `[0x3F9A2]` 冻结镜像对照）
- **选点**：核验 `[0x3F9A2]`（11 处引用/唯一写者 `0x0A1C4E`）与 `[0x41952]`（4 处引用/唯一写者 `0x0AD2A8`），判定哪条路径先产生协议帧。
- **静态**：`0x0A1C40`（仅 `0x0A1588` 调用）受 `[0x3F8D1].bit5` 门控，从唯一源 `[0x41B0E]` 拷贝至 `[0x3F9A2]` 并置 `[0x3F24F].bit5`/`[0x3F8ED].bit5`；`0x0AD28E`（`0x0AD5F2` 挂入）调用 `0x0AD662`（`btstl #8,[0x90]` + `dmovh #150` `@0x96..97` + `extub` 取 UART3 `dr_off=7` RDR `[0x97]`）后 `0xAD2B0` 写 `[0x41952+idx]`；`0x89A26` 检 `buf[2..3]=="SS"` 并查 `0xE3C5C` 写 `[0x3FE66]`。
- **动态**：`probe_r226_41952_uart3_writer_vs_3f9a2_mirror_closure.py` **8 PASS / 0 FAIL**（40 s × 2 + 5 s 全默认关）：`0x0AD662`/`0x0AD28E` 各 254 次、`0x0AD5F2` 16 次，真实 A↔B 字节写入 `[0x41952]` 但无 `0x53 0x53`，`0x89A26` 0；`0x0A1C40` 1 次而 `0x0A1C4E` 0，门测试步骤 2881545593 早于 `[0x3F8D1].bit5` 首次置位 2914529033 且 `[0x41B0E]=0`。
- **结论/边界**：UART3 为先产生帧的活跃 RX 入口，`[0x3F9A2]` 为冻结镜像；真机 `"SS"`/`"ES"` 帧源与 `[0x41B0E]` 间接写者未证，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md`](../results/analysis/r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md)。

## Round 227（2026-12-30，P1 §1 `0x90..0x97` vec `0x24` 与 `0x60..0x67` vec `0x1B` 双串口通道闭环）
- **选点**：核验 `0x0AD5E0..0x0AD620`、`0x0AD67C` 归属与两条串口通道分工。
- **静态**：`0x0AD5EA..0x0AD5F6`（`r4==1`）装 `0x0AD28E` 入 `[0x3F078]`（仅 2 处引用），ISR `0x080DB2→0x080DBA #0x3F078,r4→0x080DC8 call r0`，向量 `0x0FFF6C→vec 0x24`、ICR `[0x454]`（`0x08028C`/`0x0F82A2`）；`0x0AD5F8..0x0AD620` 配置 `0x92`/`0x91`/`0x93`；`0x0AD662` 在 `0x0AD678 ret:d`+`0x0AD67A extub r4` 结束；`0x0AD67C` 独立操作 `[0x56..0x57]`/`[0x3F040]`（vec `0x19`、ICR `[0x449]`），非 `0x90..0x97` 通道。
- **动态**：`probe_r227_uart3_vec24_vs_uart0_vec1b_closure.py` **9 PASS / 0 FAIL**（40 s × 2 + 5 s 全默认关）：vec `0x24` ISR/受理/`0x0AD28E` 各 254 次 1:1 对应，`[0x3F078]` 仅 `{0,0xAD28E}`；`0x0AD67C` 582 次、`0xAD69C` 装 `[0x3F040]` 318 次、vec `0x19` 78 次（R221 证 RLT50 合成）。
- **结论/边界**：两通道静态共享 `0xE3C5C`/`[0x3FE66]` 且入口/缓冲独立；纯底座无 `"SS"`/`"ES"` 真机帧、A UART0 未建，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r227_uart3_vec24_vs_uart0_vec1b_closure.md`](../results/analysis/r227_uart3_vec24_vs_uart0_vec1b_closure.md)。

## Round 228（2026-12-30，P1 §1 A 侧双串口建模完整度差异与 `0x60..0x67` 16-bit 宽度审计）
- **选点**：核验 `e2b5d5b` `qemu-fr/hw/fr/` 双串口建模差异及 `0x64`/`0x66` 16-bit `dmovh` 宽度兼容性。
- **静态**：`D300_A_UART=1` 丢弃 `d300_a_uart_add` 返回值，无 `uart0`/`D300_A_UART0_IRQ`；`D300_EVT` 在 B 侧 `d300_b_init`；`D300_A_UART3_IRQ` 绑定 `rx_vec=0x24`/`rx_lvl=1`，TX IRQ 默认 `0x13`，3 个 `d300_uart3_*` 模块仅 `base==0x00090u`。`d300_a_uart_ops` `.valid={1,2}` + BE，`dmovh #100`(`@0x64` BGR)/`#102`(`@0x66..67`, `extub` 取 `dr_off=7` RDR) 均兼容。
- **动态**：`probe_r228_uart0_vs_uart3_model_completeness_audit.py` **6 PASS / 0 FAIL**（10 s × 2）：默认底座 vec `0x24` >100 次且无 `[0x00060]`；`D300_A_UART=1` 实见 `BGR=0x1457` 写入，但 `0x899A0`/vec `0x1B` 仍 0 → 缺口仅为 IRQ 接线。
- **结论/边界**：现成可测路径为 `0x90..0x97`；`0x60..0x67` 实验需保存 `uart0` 并新增默认关 `D300_A_UART0_IRQ=1`。未改 C/H、未注入 IRQ/flag，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r228_uart0_vs_uart3_model_completeness_audit.md`](../results/analysis/r228_uart0_vs_uart3_model_completeness_audit.md)。

## Round 229（2026-12-30，P1 §1 A UART0 `D300_A_UART0_IRQ` 接线与 vec `0x1B` 外部 `"SS"` 派发缺口）
- **选点**：同步用户 C 改动并核验默认关 IRQ 接线、16-bit `dmovh` 位宽与外部 `"SS"` 注入后的真实派发路径。
- **静态**：`nikon_d300.c` 保存 `uart0` 指针，`uart0 && d300_env_on("D300_A_UART0_IRQ")` 绑定 `rx_vec=0x1Bu`/`rx_lvl=1u`/500000 ns `rx_timer`；`d300_a_uart_ops` `.valid={1,2}` + `DEVICE_BIG_ENDIAN`，BGR 合并与 `dr_off=7` RDR 弹出兼容 `dmovh #100`/`#102`；vec `0x1B`→`0x080BD4` 按 `[0x3F048]` 派发，当前开机回调 `0x88A96` 读 `[0x66]` 写 `[0x3F110]`，握手 ISR `0x89B60` 需 `0x899A0` 装入。
- **动态**：`probe_r229_uart0_irq_vec1b_external_ss_closure.py` **8 PASS / 0 FAIL**（3 组 20 s）：无注入零影响；外部 `"SS"` 注入触发 `raise RX IRQ vec=0x1b lvl=1`（cnt=2/1）与 `受理中断 vec=0x1B`→`0x080BD4` 各 2 次，但 `[0x3F048]` 仅 `{0,0x88A96}`、`0x899A0`/`0x89B60` 全 0。
- **结论/边界**：IRQ 接线已补齐，握手未打通的根因是 `0x899A0` 装配链未自然到达、槽未被 `0x89B60` 占据；不外推上游、不伪造槽值/flag/IRQ，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r229_uart0_irq_vec1b_external_ss_closure.md`](../results/analysis/r229_uart0_irq_vec1b_external_ss_closure.md)。

## Round 230（2026-12-30，P1 §1 `0xAD112` 分派索引 `[0x41A5E]` 写者闭包与 UART3 RX 帧直连）
- **选点**：承接 R223 明确留下的「追 `[0x41A5E]` 自然写者与 `0xACC9C` 上游请求来源」，与 R226/R229 UART3 收帧链联立；不改 C/H、不新增器件模型或环境变量。
- **静态**：`emu/fr_emu.py` 全镜像 233,072 条解码 + 基本块常量回溯，`[0x41A5E]` 恰 4 处 `stb` 写者 `0xACC4E`(0)/`0xACED8`(0)/`0xACEE6`(`[0x41A5D]`)/`0xACEEE`(`[0x41A5C]`)，无 `dmov*`/位操作；`[0x41A5D]` 唯一写者 `0xACE90` 经 `0xACE86 ldi:20 #0x41952,r12`+`0xACE8A ldub` 直取 UART3 RX 缓冲 byte0（R226 `0x0AD2A8`/`0xAD2B0`）；`0xE6908` 表 k=7/8/9 的 12 个 idx 集合与 R223 一致。
- **动态**：`probe_r230_41a5e_idx_writer_closure.py` **14 PASS / 0 FAIL**（40 s × 4 + 5 s 全默认关）：`stw 0x41A5B..0x41A64` 见 `[0x41A5E]` 自然写入 27 笔全部来自静态 4 写者（活跃 3 处），非零值 `{1,2,5,7,9,11,16,18,41,69}` 与 `stw 0x41952` 帧首字节集合逐项一致；`0xAD112` 11 次分派 `(idx,k,fn)` 与 `0xE6908`/同运行最近 stw 写入逐次一致，`k∈{0,1,2,3,4,18,19}`，`k=7/8/9` 0 次；`0x819D2`/`0x880FA`/`0x89A5C` 全 0，5 s 全默认关对照一致。
- **结论/边界**：排除「索引字节无固件写者/与 UART3 RX 帧脱钩」与 R25 旧口径「写者仅 `0x0ACC4E/0x0ACED8`」；自然帧命令字节当前不含 k=7/8/9 对应索引，Task2 开机回调与 4 处 `sta_tsk(2,0)` 仍未自然到达，P1 仍 OPEN；未伪造 idx/IRQ/flag/parser 输入，未跑全量 `gate_all.sh`。见 [`r230_41a5e_idx_writer_closure.md`](../results/analysis/r230_41a5e_idx_writer_closure.md)。

## Round 231（2026-12-30，P1 §1 A UART0 槽 `[0x3F048]` 三节点自锁闭环）
- **选点**：承接 R229，闭合 `0x899A0`/`0x8982C` 两条槽装配链为何从未自然运行。
- **静态**：`[0x3FE6A].bit5` 唯一置位 `0x89BCA`（∈`0x89B60`）→ `0x89836` 门控 `0x89858` 装 `0x89BEA`；`0x89BEA` 含 `[0x3FE6A].bit3` 唯一置位 `0x89DB8` 与 `[0x3F5CC]='G'` 唯一写者 `0x89732`（∈callee `0x89724`），经 `0x89E20`/`0x89E2E` 放行 `0x899A0` 装 `0x89B60`；`0x89DC8` 0 处直接引用。
- **动态**：`probe_r231_uart0_slot_selflock_3fe6a_closure.py` **6 PASS / 0 FAIL**（40 s×2+5 s 默认关+20 s 外部 `"SS"`）：三 PC 组全 0，`[0x3F5CC]` 仅开机 0、`[0x3FE6A]` 恒 0，正对照 `[0x3F5D0]` 由 `0x89E5E` 0→0x11；外部 `"SS"` 触发 vec `0x1B` 2 次但 `0x89BCA`/`0x89DB8` 仍 0、`[0x3F048]` 仍 `{0,0x88a96}`。
- **结论/边界**：`[0x88A96]` 占槽与 `[0x3FE6A]` 清零态构成三节点自锁；真机如何率先打破该环未证，不伪造槽值/flag/IRQ，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r231_uart0_slot_selflock_3fe6a_closure.md`](../results/analysis/r231_uart0_slot_selflock_3fe6a_closure.md)。

## Round 232（2026-12-30，P1 §1 `[0x3F048]` 全 6 写点穷举与开机回调 `0x88A96` 闭包）
- **选点**：承接 R231，排除 `[0x3F048]` 其余写点静默打破自锁环的可能，闭合开机回调消费语义。
- **静态**：全镜像 7 处引用 = ISR 读 `0x080BDC` + 6 处装载（`0x88A8A→0x88A96`、`0x883BC`/`0x897AC→0x89CF2`、`0x88430→0x885A6`、`0x89858→0x89BEA`、`0x89A12→0x89B60`）；`0x88A96` 读 `[0x66]` 写 `[0x3F110]`，错误路 `0x88AD2` 清 `[0x3FE68]`/置 `[0x3F405].bit3`，正常路 `0x88AF0` 仅推进 `[0x3F110]`/`[0x3FE6C]`/`[0x3FE83]`/`[0x3FE84]`，均不写槽/不置 bit5。
- **动态**：`probe_r232_uart0_boot_cb_88a96_slot_writer_enum.py` **5 PASS / 0 FAIL**（40 s×2+20 s 外部 `"SS"`）：纯底座仅 `0x88A8A` 装 `0x88A96`、3 处替代写点全 0；注入下 `0x88A96`=2/`0x88AF0`=2/`0x88AE0`=0，槽仍 `{0,0x88A96}`。
- **结论/边界**：R231 三节点自锁完整成立，真机首个 `0x89B60`/`0x89BEA` 装入条件仍未证，不伪造槽值/flag/IRQ，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r232_uart0_boot_cb_88a96_slot_writer_enum.md`](../results/analysis/r232_uart0_boot_cb_88a96_slot_writer_enum.md)。

## Round 233（2026-12-30，P2 §4 FR80 UART1 接收 FIFO 多字节排队与满溢出默认关模型）
- **选点**：承接 `KNOWN_ISSUES.md` §4 P2 遗留「FIFO 多字节排队溢出回传仍开放」，依据 FR80 MB91610 Ch.24 Table 24-7 SSR:ORE/REC、§24.4.7 FCR1、§24.4.8 FCR0、§24.5 Table 24-12 落地默认关设备规格层模型。
- **实现**：新增 `qemu-fr/hw/fr/d300_uart_rxovf.c/.h` 并接入 `nikon_d300.c`/`meson.build`；开关 `D300_A_UART_RXFIFO_OVF=1`（仅 A-CPU UART1 `reg_size>=16`）与 `_SELFTEST=1`，同步 `qemu-fr/docs/device-env-vars.md(.en.md)`。64B 按序排队；满 64B 后新字节丢弃、既有队列不变、置粘滞 `SSR.ORE(bit3)=1`；SSR 写 REC(bit7)=1 清 ORE（0/0x7F 不清）；RDR 按序弹出；FCL 只清缓冲不清 ORE。不接管 IRQ 仲裁、默认路径逐字节零改动。
- **验证**：`probe_r233_uart_rxfifo_overflow.py` **14 PASS / 0 FAIL**：9 组真实纯函数自检 PASS；80B 一次性 AF_UNIX 注入逐行重放 push/pop/rec 0 失配（前 64 条 stored=1、第 65 条起 stored=0/cnt=64/ore=1/ssr bit3=1，final_count=64/final_ore=true）；默认关同刺激 0 条 RXFIFO-OVF 行而 legacy RX 62 行。快速回归：`--spi-selftest` 30/30 PASS、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`probe_r77_uart_ssr_ore.py` 22 PASS、`probe_r212_uart_txfifo_bind.py` 34 PASS。
- **边界**：仅规格层模型，不改变默认路径、不接管 IRQ 仲裁、不声称真机逐周期溢出延迟或固件错误恢复闭合；KNOWN_ISSUES §4 保留 `[OPEN]` 并追加上轮进展；未跑全量 `gate_all.sh`。见 [`r233_uart_rxfifo_overflow.md`](../results/analysis/r233_uart_rxfifo_overflow.md)。

## 代码审查修复（2026-12-30，R233 `rxfifo_ovf` FCLx/FE 清队列接线补强）
- **发现**：代码审查确认 `d300_uart_rxovf_clear` 在 `nikon_d300.c` 零调用，FCLx/清 FE 复位仅清旧 `rx_buf`，导致默认关 `D300_A_UART_RXFIFO_OVF=1` 模型复位后 `cnt` 不归零。
- **修复**：`a == 0x0f` 两处清 RX 分支补 `d300_uart_rxovf_clear`（保留 ORE 粘滞），`probe_r233_uart_rxfifo_overflow.py` 增加接线计数断言，`device-env-vars.md`/`.en.md` 补 FCLx 与 `DUALFIFO` 优先级说明。
- **验证**：`ninja` 0 警告编译通过，探针 **15 PASS / 0 FAIL**；纯底座 12 s 内固件未自然写 FCR0（`0x0008f` 0 行），故以 C 自检 clear 语义 + 接线断言 + 全量回归验证。未跑全量 `gate_all.sh`。

## README 中英文精简整理（2026-12-30）
- **范围**：`README.md` 60,810 B → 21,499 B（278→227 行），`README.en.md` 58,450 B → 22,471 B（259→227 行）。
- **内容**：保留原 9 个章节锚点、硬约定/证据边界、快速开始、机器模型表、移植状态、自然启动与调试属性、关键逆向要点与合规声明；将逐轮堆叠的「最新提交/前序提交」长段与顶部状态表冗余行收拢为「P1 六组开放缺口 + 近期要点 + 9 行近期轮次简表」，全部细节链接到 `KNOWN_ISSUES.md`、`results/analysis/README.md` 与专题报告。
- **修复**：清除历史误写入 Markdown 行内的字面 `\n`（曾把多轮前序提交挤进单行、并在英文表格中产生 `|\n|`）；清理已勘误旧口径（如 R170 `0xAF6B6` 自然写者、R195 缺 vec `0x23` 等），同步专题报告数 386 篇与 R233 15 PASS。
- **验证**：`audit_docs.py` 433 文件 0 断链/0 超限/0 重复标题；`check_upload_rules.py` pending 含 README PASS。后续轮次按 `docs/DOCUMENTATION_GUIDE.md`「禁止逐轮追加长段落」执行，勿把 README 写回膨胀。

## 全仓文档整理（2026-12-30）
- **活跃日志分层**：`docs/progress-log.md` 91.6 KB / 52 个 Round 段 → 仅保留 R223–R233（11 轮）及尾部工程整理记录，R181–R222（含 CI 锁定段）逐字迁至 [`archive/progress-log-r181-r222.md`](archive/progress-log-r181-r222.md) 并同步标题与归档指针；`docs/README.md` 补齐 R171–R180、R181–R222 归档条目。
- **逐轮报告索引去重归位**：合并原 `round-index-r199-r209`/`r210-r222`/`r214-r219` 三个区间错位、互有重复的碎片文件与主索引尾部散置行为单一 `results/analysis/round-index-r199-r222.md`（R199–R222 共 24 行升序、行文本保留），主索引新增独立「逐轮报告索引与最近速查」小节并修复 R232/R224 两行粘连成一行（`||`）的表格错误，补齐 R213/R229 孤儿索引链接，实现主索引+逐轮索引对全部 386 篇报告的 100% 覆盖。
- **规范与计数同步**：`DOCUMENTATION_GUIDE.md` 与 `KNOWN_ISSUES.md` §六中过时的 `check_upload_rules.py --mode normal` 更正为默认 `pending`（`argparse` 仅接受 `pending`/`head`）；同步 `results/README.md`（386 篇报告、`r3_*`–`r233_*`）、`qemu-fr/docs/README.md`（基线日期/Round 233、2343/9177 行与章节范围）与中英 README。

## Round 234（2026-12-31，P1 §1 Task 1 `0x81490` 邮箱唤醒返回勘误与 `0x81622` 新卡点）
- **选点**：承接用户 R225 遗留静态闭包（`flag3.0x2000` 唯一经 Task 5 邮箱转发）与两组 40 s `reglog` 实测（`0x0A63E2` 晚步执行后回邮箱），在标准底座多点采样 `0x0A63E2` 之后到 `0x81366`/`0x8199A` 的精确断点。
- **静态核验**：全镜像 213 处 `set_flg`（`0xD0`）0 处字面量 `(3,0x2000)`，`r4=3` 仅 `0xA63AC`/`0xA63E2`（`lduh [0x3FE48+0xE]`），`r4=2` 恰 6 处；15 处 `0xC1` 仅 `0x8179C` 带 `0x2000`。补充 `0x81760` 直接 `call` 调用点有 **2 处**（`0x8147C` 与 `0x81DAC`），共用唯一 `0x8179C`。`0x81400` 内部共 **10 处 `wai_flg`**，第 5 处 `0x81622` 为 `wai_flg(4,0x2000,2)`（非 flag9）。
- **动态**：`probe_r234_task5_mailbox1_flag3_wakeup_downstream.py` **14 PASS / 0 FAIL**（静态 6 + 动态 8，7 组运行全 `phase=spi`/`error=None`）。同运行 `0x8179C`（步 `45,241`）→ `0x0A63E2`（步 `4,132,206,063`，`r4=3,r5=0x2000`）→ 返回后 `0x81492`（步 `4,132,206,444`，+381 步，`r0=0x2000`）；`t5gate40` 复现 `0xA63AC=0`/`0xA6358=1`/`0xA6324=2`；`mid40` `0x8149C`/`0x81516`/`0x8157E` 各 1 次递增。
- **新卡点**：`pin_block40` 同运行 `0x81622` 入口=1（`r5=4,r6=0x2000,r7=2`）而返回 `0x81624`=0、汇合后继 `0x81680`=0；`down40`/`ext60down`（60 s）`0x8173C`/`0x81362`/`0x8199A` 全 0；`short5s`（5 s 标准旋钮）证 `0x81490`→`0x81492` 阻塞 >3.9e9 步后唤醒而同运行 `0x81624`=0。
- **结论/边界**：勘误 R225「`0x81490` 40 s 未返回」（其挂 `int` PC 只测进入）；阻塞下移到 `0x81622 wai_flg(4,0x2000,2)`，`flag4.0x2000` 7 处字面量写者（`0xA6AFC` 等）上游待证；纯只读未伪造 flag/IRQ/stacd，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r234_task5_mailbox1_flag3_wakeup_downstream.md`](../results/analysis/r234_task5_mailbox1_flag3_wakeup_downstream.md)。

## Round 235（2026-12-31，P1 §1 `flag4 0x2000` 7 写者归属闭合与 Task 6 `0xA7FC6` 门控）
- **选点**：承接 R234 新卡点 `Task 1 0x81622 wai_flg(4,0x2000,2)` 与 R234 建议的“7 处字面量写者上游”取证，纯只读闭合写者归属并解释标准底座全 0 命中。
- **静态/纯函数**：A 镜像线性解码 233072 条，`sys_set_flg(flag=4,pattern=0x2000)` 恰 7 处 `0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400/0xA8EB8/0xA9170`，全在 Task 6 段 `[0xA6A30,0xA9A4E)`：4 主循环 + 3 私有 callee（`0xA7326`/`0xA8DEC`/`0xA90F6`，无大端 4B 指针引用，全部立即数/直接 call 引用在 Task 6 段内）；`mode=2` OR 语义下 `0x2000` 不满足 Task 6 `0xA7FC6 wai_flg(4,0x780,2)`，`0x80/0x100/0x200/0x400` 才可放行。
- **动态**：`probe_r235_flag4_2000_writer_task6_gate_closure.py` **10 PASS / 0 FAIL**。R234 标准底座四组并行 40 s（`b_count=329/395/329/327`，全 `phase=spi`）：`0xA6A30=1`、`0xA7FC6=1`（`r5=4/r6=0x780/r7=2/r12=0xFFFFFFD2`）、`0xA7FC8=0`，7 写者全 0，Task 1 `0x81622=1`/`0x81624=0`；R146 默认关诊断反事实 5 s：`setflg100=2/inject3e=2/0xA6CAA=1/0x81624=1/0xA6AFC=0`，证明写点非死码且采样非恒真。
- **边界**：纯只读取证，未改 C/H、默认 env、RAM 或上游事件；不宣称自然双固件打通，P1 仍 `[OPEN]`；未跑全量 `gate_all.sh`。见 [`r235_flag4_2000_writer_task6_gate_closure.md`](../results/analysis/r235_flag4_2000_writer_task6_gate_closure.md)。

## Round 236（2026-12-31，P1 §1 Task 5 `0x0A652A slp_tsk` 7 次循环唤醒与桥接默认 `D300_A_D592` 诊断源勘误）
- **选点**：核验用户对 Task 5 `0xA6358`→`0xA63E2` 间隔的解释（`0xA64BC→0xA64EA` 内 `0x0A652A sys_slp_tsk` 等待 `0x590` 定时器回调 `wup_tsk(5)`），并追踪唤醒定时器在桥接底座的实际模型来源。
- **静态**：`0xA63E6` 区间内 0 条 `int #0x40`；`0xA64EA` 装 `[0x3F054]=0xA6A1A` 后 `0xA6510 can_wup(5)`（`0xD8`）、置 `0x595` bit4/`[0x592]|=3`、于 `0xA652A` `slp_tsk`（`0xDA`）；外层 `0xA64BC` 按 `[0x3FF98].bit0` 循环最多睡 7 次，`r8=7` 出口 `0xA64DE` 置 `0x3FF99.bit7`。向量按 `fr_ops.h` 倒序公式 `0xFFC00+(255-vec)*4`：vec `0x1E` 槽 `0xFFF84`→ISR `0x080C52`→回调 `0xA6A1A`（`0x0A6A2C wup_tsk(5)`，`0xD9`）。源码证实 `d300_ab_bridge.py` `SpiDuplexBridge.run` 默认在 `env_a` 注入 `D300_A_D592="1"`（之后才 `update(watch_a)`）。
- **动态**：`probe_r236_task5_slp_tsk_d592_timer_source.py` **14 PASS / 0 FAIL**（静态 6 + 动态 8）。默认桥接底座同运行：`slp_tsk` 入 7 返 7、`0xA64DE`=1（末次返回后仅 +10 步）、D592 raise 日志 7 条；ISR `0x080C52`:回调调用 `0x080C76`（`r0=0xA6A1A`）:`wup_tsk` `0xA6A2C` = **7:7:7**（`受理 vec=0x1E` 7 条全落 `0x00080c52`，首次链仅 23 步），随后 `0xA63C6`→`0xA63E2` 与 Task 1 `0x81492`/`0x81622` 均达。
- **反事实（`watch_a` 显式 `D300_A_D592="0"`）**：模型 raise 与 vec `0x1E` 全 0；`0xA652A` 入睡 1 次后 `0xA652C` 返回=0、`0xA63E2`=0、`0x3FF99` 无 `0x80`；Task 1 `0x81490` 入口仍 1 而 `0x81492` 返回=0、`0x81622`=0，`b_count` 从 ~330 跌至 9。
- **结论/边界**：用户睡眠机制分析成立；但 R234 的 `0x81490` 唤醒与 `0x81622` 推进由**桥接默认注入的 `D300_A_D592` 200 µs 虚拟定时器模型**驱动（修正 R234“底座不含 D592”表述），非独立自然硬件定时事件，P1 仍 OPEN。让号给并发 `probe_r235_flag4_*` 任务后编号为 R236（并发 R235 已完成工件随本次索引一并收录以免断链），未跑全量 `gate_all.sh`。见 [`r236_task5_slp_tsk_d592_timer_source.md`](../results/analysis/r236_task5_slp_tsk_d592_timer_source.md)。

## Round 237（2026-12-31，P1 §1 Task 6 `0x780` 全部写者归属、槽预装排除与 vec `0x3E` 双半段细化勘误）
- **选点**：承接并发 R235 建议的 `0xA7FC6 wai_flg(4,0x780,2)` 上游外部门，核验 `0x780`（OR 模式）全部生产者归属、槽预装状态与 ISR 门控。
- **静态**：`set_flg(4,...)` 31 处中掩码含 `0x780` 恰 9 处；`0xA8022`（含 `0xA8158` 的 `0x200`）仅被 `0xA8002`/`0xA800A` 调用且均在返回点 `0xA7FC8` 之后，非首次唤醒源；`0xA92E8`/`0xA93AE`/`0xA9560`/`0xA9616` 均无 4B 指针/直接 call，仅装槽引用。ISR `0x08129C` 分两段：Half A（`[0xB1]` `0x40`+`0x10`）调 `[0x3F0E0]`，Half B（`0x80`+`0x20`）调 `[0x3F0E4]`。
- **动态**：`probe_r237_task6_780_producers_slot_arming_and_gates.py` **14 PASS / 0 FAIL**（静态 6 + 动态 8，6 组 40 s 全 `phase=spi`/`error=None`）。预装 `0xA81A6`/`0xA7F84` 各 1 次而 `0xA7FC8`=0；`stw` 末值 `[0x3F07C]`=`0xa93ae`、`[0x3F020]`=`0xa9560`、`[0x3F0E4]`=`0xa92e8` 常驻非零，`[0x3F0E0]` 由 `0xAF462` 反复装 `0xAE08A`。`vec 0x25` ISR `0x080DDA`、`0xA93AE`、`vec 0x11` ISR `0x0809F0` 全 0；`vec 0x3E` ISR `0x08129C`=1 而 `0x812CC`/`0x812F0`=0，`stw [0xB1]` 值 `{0x20,0x22,0x32,0x33}`（bit6/bit7 恒 0）。
- **反事实/结论**：`D300_A_FRT_BE=0` 使 `0x8129C` 归 0；细化勘误 `0xA92E8` 属 Half B（`0xA0` 门 `[0x3F0E4]`）而非旧口径 `0x50` 门。上游纯收敛于 `vec 0x25`、`vec 0x11` 与 `[0xB1]` bit6/bit7 三条外部门；纯只读未伪造事件，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r237_task6_780_producers_slot_arming_and_gates.md`](../results/analysis/r237_task6_780_producers_slot_arming_and_gates.md)。
- **流程补记**：本条目与两份 README 首次脚本因锚点缺失未落盘、且 shell 未用 `&&` 串联导致前次提交 `9e9d792b` 在上传闸门 FAIL 下提前提交（缺 README，违规规定 1），现以独立修正提交补齐并推送，上传闸门已实测 PASS。

## Round 238（2026-12-31，P1 FRT 通道 A/B `[0xB1]` 锁存契约与 R208 `FRT_BE` 武装位错位审计）
- **选点**：追 R237 `vec 0x3E` ISR `0x08129C` 只进 1 次、两半段均不进的原因，及 `[0xB1]` bit4/5（软件置）与 bit6/7（固件 0 置位）的真实硬件角色。
- **静态**：`dmovh` 实际地址为 `dir9*2`（`0x1955` 写 `0xAA` 半字，`0x095F` 读 `0xBE` 半字入 `r13`）；`0xB1` 由通道 A（`0xA8`/`bit4`/`bit6`/槽 `[0x3F0E0]`）与通道 B（`0xAA`/`bit5`/`bit7`/槽 `[0x3F0E4]`）共用。ISR `0x08129C` 调回调前 `bandh #0xb`/`#0x7`（掩码 `0xBF`/`0x7F`）自清 bit6/bit7；全镜像 `0xB1` 位 `set` 只涉 `{0,1,4,5}`、bit6/bit7 `set` 为 0，bit6/bit5 `test` 唯一 PC 为 `0x812B2`/`0x812DE`。`nikon_d300.c` 无 `0xB0`/`0xB1` MMIO 注册（普通 RAM）。
- **模型源码审计（S2）**：R208 `D300_A_FRT_BE` 用 `d->cmp[1]&0x20`（`0xAB` 低字节 bit5）武装，注释误写 `0xA7FA8 borh #0x2 @[0xAB]`（实为 `r11=0xB0`→`r0=0xB1`）；只映射 `0xAA`/`0xBE`，漏 `0xA8`/`0xB1`；匹配后 `d->armed=false` 且从不写 `0xB1` 事件位。首次武装纯因 `0x271` 低字节 `0x71` 含 `0x20`（纯函数 `0x251` 对照则不武装）。
- **动态**：`probe_r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.py` **14 PASS / 0 FAIL**（静态 6 + 动态 8，4 组 40 s 全 `phase=spi`/`error=None`）。`0xAA` 仅 `0xA7FA2` 写 `0x271` 一次；`0xA8` 由 `0xAF468` 写 19 次而 `0xAE08A`=0；`0x8129C`=1（与模型 raise 日志 1 条 1:1）而 `0x812C2`/`0x812E6`=0；`stw` 实证 `0xA7FA8`/`0xA7FAC` 写物理地址 `0xB1` 的 `0x20`/`0x22`，`0xB1` 写入值恒 `{0x20,0x22,0x32,0x33}`（bit6/bit7 恒 0），写入 PC 恰 5 个软件位操作点。`D300_A_FRT_BE=0` 反事实：raise 与 `0x8129C` 归 0，`0xA8`（19 次）/`0xAA`（`0x271`）编程照旧。
- **推进与边界**：Half B 槽内 `0xA92E8`（重武装 `[0xAA]=[0xBE]+0x7A2`、槽改挂 `0xA9616`，按 `[0x6].bit1` 选择立即 `set_flg(4,0x100)` 或继续字节泵）与 `0xA9616`（清 bit5/bit1、清槽后 `set_flg(4,0x200)`）自身即可产 `0x780` 位——细化 R237「三路独立外源」为 Half B 单路 FRT 握手即可满足 OR 唤醒；但纯函数 D8 证第 2 拍无硬件 bit7 则 `flag4=0`。Half A 槽内 `0xAE08A` 属 `set_flg(10,0x800)` 家族非 `0x780` 源。纯只读未改模型未注入位，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md`](../results/analysis/r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md)。

## Round 239（2026-12-31，P1 默认关 `D300_A_FRT_BE_LATCH=1` 模型落地与 Task 1 越 `0x81400`/G6 推进）
- **模型改动**：按 R238 §6 规范在 `nikon_d300.c` 的 `D300AFrtBe` 中加默认关子开关 `D300_A_FRT_BE_LATCH`（只在 `D300_A_FRT_BE=1` 下读取）。开启时额外映射 `0xA8`（通道 A 比较寄存器）与 `0xB1`（1B MMIO，`read` 返回含 bit6/bit7 pending 的完整字节、`write` 回写以支持 RMW/ISR `bandh` 自清），`0xBE` 自由计数器从复位起按 `PERIOD_US` 持续递增；通道 A/B 分别在 `b1.bit4`/`b1.bit5` 使能且 16-bit `cnt==cmpA/cmpB` 时置 `b1.bit6`/`b1.bit7` 并请求 `vec 0x3E`（日志前缀 `FR-A-FRTLATCH`）。不启用 `LATCH` 完全走 R208 legacy 路径。WSL `install_into_qemu.py` + `ninja -C build-fr` 编译链接通过。
- **动态（纯只读，未注入 flag/槽/帧）**：`probe_r239_frtbe_latch_model_task1_post_g6_advance.py` **14 PASS / 0 FAIL**（静态 6 + 动态 8，7 组 40 s 全 `phase=spi`/`error=None`）。5 组 latch 开启组一致复现：模型 5 次匹配、ISR `0x08129C` 5 次、`0x812E6`（Half B 清 bit7）3 次/`0x812C2`（Half A 清 bit6）2 次；`stw` `old` 含 `0xa2`/`0x51` 而 `new` 全 `&0xC0==0`；ISR 经 `0x812F0` 依次调 `0xA92E8`→`0xA9616`→（槽被固件改为）`0xA95F2`；Task 6 `0xA7FC8` 醒 2 次并执行私有 `0xA6CAA set_flg(4,0x2000)`；Task 1 `0x81624`→`0x8173C leave`→`0x81362`（4 步内返回，`r9=0x3F0EA`）→过 `0x8136A call 0x818C4` 前段 `wai` 与 `0x8193C sta_tsk(7,0x11)`（Task 7 入口 `0xA9A4E` 运行 2 次）→**G6 `0x8195E` 返回并达 `0x81962`**。
- **新精确卡点与上游**：第二次 `0x8C712` 内 `0x8C79C wai_flg(1,0x8000,2)` 入口=1（`r5=1,r6=0x8000,r7=2`）而返回 `0x8C79E`=0，`0x8136C`/`0x8199A` 未达。静态普查 `set_flg(1,...)` 25 处中 `flag1 0x8000` 唯一字面量写者 **`0x8C600`**（紧跟 `sys_ext_tsk`），其上游为同函数 `0x8C5BE wai_flg(6,0x80,2)`（`wai_flg` 参数位置 `r5=flag_id, r6=mask, r7=mode`）。附带在其他分支观察到 `0x8C842 sta_tsk(4,0x8085)`（`0x8085&0x3F=5` 过门 stacd）执行，留后续核验。
- **反事实/边界**：`legacy_default`（仅 `FRT_BE=1`）`0x8129C=1`/`0xA7FC8=0`/`0xA9616=0` 与旧基线一致；`FRT_BE=0` 但 `LATCH=1` 全 0。属虚拟时钟诊断模型契约修正验证（真机 FRT 时钟未证），非自然打通，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r239_frtbe_latch_model_task1_post_g6_advance.md`](../results/analysis/r239_frtbe_latch_model_task1_post_g6_advance.md)。

## Round 240（2026-12-31，P1 Task 1⇄Task 4 门铃闭合与首次进入 `0x8199A` 执行 `sta_tsk(10)`/`sta_tsk(9)`）
- **选点**：承接 R239 新卡点 `0x8C79C wai_flg(1,0x8000,2)`（返回 `0x8C79E`=0），用 R239 已入库编译的 `D300_A_FRT_BE_LATCH=1`（本轮不改 C）+ 纯只读 `reglog`/`stw` 追踪 Task 4 三代实例与桥接外部 UART1 socket 参数 `a_uart1_late_pairs`。
- **静态/机制**：`0x8C712(r4)` 双分支——`r4==0`（延迟槽 `0x81968` 传 0）先 `0x8C77C clr_flg(1,~0x8000)` 再 `0x8C788 sta_tsk(4,0xFE01)` 后 `bra` 跳过等待直接返回；`r4!=0`（`0x81970` 传 1）才在 `0x8C79C` 等完成信号。`flag1 0x8000` 唯一字面量写者 `0x8C600` 在 **Task 4（入口 `0x8C486`）** 尾部，前两代 Task 4（`r4=stacd` 为 `0x8082`/`0x8085`）已执行 2 次 `0x8C600`/`0x8C60A` 但被 `0x8C712(0)` 清掉；第 3 代 `0xFE01` 过 `0x8C51A call 0x8E134`（返 `0x8C51E`）后卡在 `0x8C522 call 0x8EB2C` 内的 `0x8EB7A wai_flg(7,0x2000,2)`（前一个 `0x8EB48 wai_flg(2,0x4000,3)` +97 步即过）。
- **三级外设链**：`0x8EBA0` 配 UART1（`0x80..0x8F`）并由 `0x8EC2A` 把 `0x8ED40` 装进 `vec 0x23` 槽 `[0x3F074]` → 装定时器回调 `0x8ECA8` 入 `[0x3F054]`（`0xEC4E`）→ 等 flag7 `0x2000`。`0x8ECA8` 体 0 条 `int`，只停定时器写 `[0x82]` 控制位开 UART1 接收；后续须外部 UART1 RX 字节触发 `vec 0x23` ISR `0x080D8A`（`0x80DA0 call r0`）→ 槽回调 `0x8ED40` → `0x12` 消抖定时器回调 `0x8ECCC` → `0x8ECFE set_flg(7,0x2000)`。`stw` 实证桥接默认 7 对早期字节全在旧槽 `0xA6938` 时代（步 1.85e9–3.83e9）到达，装 `0x8ED40` 在步 1.086e10、之后 `vec 0x23` 零新增。
- **动态（`probe_r240_uart1_rx_timing_chain_to_8199a_bit3_gate.py` **14 PASS / 0 FAIL**，7 组 40 s 全 `phase=spi`/`error=None`）**：`LATCH=1` 无晚期字节卡 `0x8EB7A`（返回=0、`0x8ED40`=0）；不开 `LATCH` 只发晚期字节（`a_uart1_late_pairs=6, start=5s, period=4s`）`0x8EC22`/`0x8ED40`/`0x8C79E` 全 0。两者齐具时：固件自跑 `0x8ED40`（在装槽 `0x8EC22` 之后）→`0x8ECCC`→`0x8ECFE`（`r4=7,r5=0x2000`）→Task 4 `0x8EB7C` 返回=3；**Task 1 `0x8C79E`=1→`0x8136C`=1→`0x8199A` 入口=1**（严格递增）；`0x8199A` 内 `0x819AC sys_sta_tsk(10,0)` 与 `0x819B8 sys_sta_tsk(9,0x101)` 各执行 1 次，随后在 `0x819C6 btstl #8`（`r8=0x3F0EA`）因 `[0x3F0EA].bit3=0` 走 `beq` 到 `0x819D4`（=1），`0x819CA` 与 `0x819D2 sta_tsk(2,0)` 均 0。
- **边界**：外部晚期字节为串口 socket 刺激 + FRT latch 为虚拟时钟诊断模型，非纯底座自然打通，P1 仍 OPEN，未跑全量 `gate_all.sh`。下一轮靶点：`[0x3F0EA].bit3` 真实置位源（回溯未见直接 `borl #0x8` 写 `0x3F0EA`，注意与刚启动的 Task 10 `0xBFAE6`/Task 9 `stacd=0x101` 的关系）。见 [`r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md`](../results/analysis/r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md)。

## Round 242（2026-12-31，P2 §4 默认关 UART1 FRIIE 连续接收空闲事件时间线模型）
- **选点**：延续 §4 P2「FCR/FSR/BSM/ICR 剩余边界」——Round 82 仅覆盖 FRIIE 瞬时谓词与 FCR/FBYTE 写点诊断，缺跨 RX/RDR/FCR/SCR 事件的粘滞 RDRF、8 时钟空闲推进与 `RIE && RDRF` 中断线。
- **模型改动**：`qemu-fr/hw/fr/d300_uart_frii.h/.c` 新增 `D300UartFriiTimeline` 与 `d300_uart_frii_tl_init/config/rx/tick/rdr/set_rie` 纯函数、18 项 `_SELFTEST`；`qemu-fr/hw/fr/nikon_d300.c` 新增默认关 `D300_A_UART_FRIIE_TIMELINE=1`（仅 A-CPU UART1 `reg_size>=16`），在 init/rx/rdr/FCR0/FCR1/SCR 路径只输出 `FRII-TIMELINE` 诊断行，不改 `rx_buf`/寄存器/IRQ 仲裁；中英 `device-env-vars.md(.en)` 同步。
- **验证**：`bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过；探针 `probe_r242_uart1_friie_event_timeline.py` **14 PASS / 0 FAIL**——C 自检 18/18 PASS，真实 d300-a 注入 48 字节输出 1 init + 48 rx 共 49 行且 `en/rdrf/irq/evcnt` 不变量 0 失配，默认关 0 条 `FRII-TIMELINE` 行而 legacy RX 48 行；`--spi-selftest` 30/30、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`probe_r82_uart_frii_idle.py` 21 PASS、`probe_r233_uart_rxfifo_overflow.py` 15 PASS；`audit_assertions.py` 404 探针 0 FAIL、`audit_boundaries.py` 退出 0、`audit_docs.py` broken=0。
- **边界**：时间线仅诊断输出，不接管 SSR.RDRF 写入/IRQ；真实 3–5 s 窗口固件未配置 UART1 FCR/FBYTE/SCR 或读 RDR，RDR 空清/非空粘滞与 FCR 禁能边界由 C 纯函数与独立 Python 规格覆盖，未伪造固件读操作或上游事件；未跑全量 `gate_all.sh`。见 [`r242_uart1_friie_event_timeline.md`](../results/analysis/r242_uart1_friie_event_timeline.md)。

## Round 241（2026-12-31，P1 澄清 `[0x3F0EA].bit3` 特殊模式属性、Task 1 `sys_ext_tsk` 退出与 writer1 激活）
- **选点**：承接 R240 的 `[0x3F0EA].bit3` 门，用 `stw` 物理写监视与全镜像静态交叉引用（环境同 R240：`D300_A_FRT_BE_LATCH=1` + 外部 UART1 晚期字节，纯只读观测）。
- **`[0x3F0EA].bit3` 定性（纠偏）**：唯一置位点 `0x825AC borl #0x8` 在槽 1 C01 `cmd1` 回调 `0x82572`（槽 `[0x3F160]`）内，仅当 `[0x41A66..68]` 全为 `AA AA AA` 才置位；正常 B3000111（`Ver.1.11`）版本字段为 `'111'`（`0x31×3`），按 R192 勘误走 `0x825C6` 清 bit3 属预期行为（严禁注入 `AA AA AA`，S2 已写护栏断言）。`stw` 显示 `0x3F0EA` 全 40 s 仅 `0x8257E`/`0x825C6`/`0x825E0`/`0x82600` 写，末值 `0x30`。故 `0x8199A` 跳过 `0x819D2` 属正常分支。
- **Task 1 正常退出与新任务拉起**：Task 1 入口是一次性引导任务——`0x8199A` 返回后经 `0x819EA` 在 **`0x813F6` 执行 `sys_ext_tsk`（`r12=0xFFFFFFEB`）** 退出（同运行 `0x819EA` 后 +42 步，D3）。`sta_tsk(10,0)`/`sta_tsk(9,0x101)` 真实拉起：Task 10 `0xBFAE6` 第 2 次 `r4=0`（首次为 `r4=5`）后 +15 步到循环头 `0xBFB20`；Task 9 `0xAD74E` 第 2 次 `r4=0x101` → `sel=1` → `0xADE7E`（S4 纯函数按 `lsl2`/`lsr2` 的 `u4+16` 复算验证 `0x302→0x68`/`sel=3` 与 `0x101→sel=1`）。
- **writer1 高频唤醒与 bit1 门越过**：`probe_r241_bootstrap_exit_writer1_flag10_bit1_activation.py` **14 PASS / 0 FAIL**。`0xADEC8 wai_flg(10,0x2800,2)` 入/返 92/91（预跑 852/852），`0xADEF6 wai_flg(10,0x4400,2)` 入/返高达 **547/547**（预跑另有 107/107），而**不开 `LATCH` 反事实（同样发晚期字节）`0xADEF6=0`、`0x813F6=0`**。`0xB57F8` 被调 3 次（预跑链 `0xB5846`/`0xB6984` 各 1 次），`stw` 证 `[0x44C90]` 被 `0xB6A72 borl #2` 等写入 `0x12`/`0x72`（bit1 置位）；`0xADF38` 第二次检查 `beq` 不跳走（仅 +12 步）到达 `0xADF44`→`0xADF74`，因 `sel=1!=0` 走 `0xADFC6`（=1）而跳过 `0xADFC2`（=0）。
- **边界**：全镜像 4 处 `sta_tsk(2,...)`（精确核为 `0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4` 且 `r5` 全 0）与 Task 2 入口 `0x89632` 在 40 s 内仍 0；外部字节与 FRT latch 非自然真机来源，P1 仍 OPEN，未跑全量 `gate_all.sh`。本轮在本地并发完整提交 R242（`4db3d8af`）之上叠加，未改其文件，顺带统一文档中过时的探针计数为 405。见 [`r241_bootstrap_exit_writer1_flag10_bit1_activation.md`](../results/analysis/r241_bootstrap_exit_writer1_flag10_bit1_activation.md)。

## Round 243（2026-12-31，P1 Task 2 正常 `sta_tsk(2,0)` 三通道门控闭环与 SPI 发送 Task 8 静止根因）
- **选点**：承接 R241 指出的 Task 2 其余正常启动点 `0x880FA`/`0x89A5C`/`0x89BD4`（本轮不改 C 模型，环境为 `D300_A_FRT_BE_LATCH=1` + 桥接外部 UART1 socket 参数 `a_uart1_late_pairs=6`；A/B 双侧均只用 `reglog`/`stw` 只读观测）。
- **静态三门**：全镜像 `sta_tsk` 且 `r4=2` 恰 4 处（`r5` 全 0，`0x819D2` 属 R241 特殊模式分支）。C01 子分派表 `[0x3F15C]` 由 `0xAD144` 安装，分派器 `0xAD112`/`0xAD126` 按 `[0x41A5E]*12 + 0xE6908` ROM 描述符第 3 字节取子槽号并经 `0xAD13E call r0` 分派：`0x880FA` 在 `0x880CA`（由槽 8 `0x9EBE0` 在 `0x9EC04`/`0x9EC20`/`0x9EC50` 按 `[0x3F9A3]` 位门调用），对应 SPI 命令字 **`cmd=0x0E`**；`0x89A5C` 在槽 9 `0x89A26`（要求 `[0x3F5D3].bit0=0` 且 `[0x41952+2]`/`[+3]` 均为 `'S'`），对应 **`cmd=0x1F`**；`0x89BD4` 在 UART0 `0x89B60`（计数归零查 `"SS"`）。UART0 自锁解铃函数 **`0x899A0`**（写 `[0x3F048]=0x89B60`）唯一调用点为 **`0x89E2E`**，需 `[0x3F5CC]='G'`（`0x47`）且 `[0x3FE6A].bit3`（`0x08`）=1。
- **动态分派与零命中**：子表槽 `stw` 末值 `[0x3F17C]`=`0x9ebe0`、`[0x3F180]`=`0x89a26` 已装；`0xAD126` 调用 17 次、`0xAD13E` `call r0` 4 次且 `r0` 集合精确为 `{0x82572,0x825DC,0x825FC,0x8261C}`（对应 B 发来的 cmd `0x01`/`0x07`/`0x05`/`0x09`）。`0x9EBE0`/`0x89A26`/`0x880CA`/`0x880AC`/`0x89B60`/`0x899A0`/`0x89E2E`、全部 `sta_tsk(2,0)` 点与 Task 2 入口 `0x89632` 在 40 s 内全 0。
- **A 侧 Task 8 静止链**：`[0x4184E]` 由 `0xACE44` 填值、`0xACE7E` 发送后于 `0xACE80` `sys_slp_tsk()`（`0xDA`）休眠。全镜像 `wup_tsk` 46 处中 `wup_tsk(8)` 字面量写者仅 3 处：`0xAD39A`（活跃 56 次）、`0xAD402`（0）、`0xAD4C2`（0）。同一次运行内 `0xAD39A` 最晚步 `8.17e9` 仅为同运行 A tick（`vec 0x2B`）最晚步 `16.20e9` 的 **0.504**（后半程彻底停发）；Task 8 耗尽预存唤醒额度（`0xACE44` 填字节 29 次 == `0xACE86` 醒来 29 次，`stw` 证 `0x4184E` 全由 `0xACE44` 写、1:1）后永睡，A 只发空闲 `0x00`/`0xFF`（UART3 TX 365 次中 `0x00` 322 次，全部来自原语 `0xAD658`）。
- **B 侧 `twai_flg`/`st=0x14` 重试环**（`b_globals` 只读采 B 侧）：B 的 `st` 为 `[0x9F58DA86]`（日志 `cmd` 字段 `[0x9F58DA80]` 实为 A 发来的字节）。主任务 `0x12DFAE` 调 `0x12E162` 置 `st=1` 后于 `0x12E1D2` 执行 `sys_twai_flg`（`r12=0xFFFFFF56`，`r5=3,r6=0x74,r7=2,timeout r13=0x64`），判据 `(flag3&0x74)==0x10`；未满足则 `0x12DFCA` 调 `0x12E48E(0)` 于 `0x12E53E` 写 `st=0x14`。同运行实测 `0x12E162` 入 75、`0x12E1D4` 返 74、`0x12E53E` 48 次，循环重试不再发新命令。不开 `LATCH` 也不发晚期字节的反事实组 `0x081624`/`0x89A26`/`0x89A5C` 全 0。
- **验证与边界**：`probe_r243_task2_normal_start_gates_spi_t8_quiescence.py` **14 PASS / 0 FAIL**（静态 6 含 4 组非恒真纯函数真值表 + 动态 8，9 组 40 s 全 `phase=spi`/`error=None`）；`audit_assertions.py` 406 文件 0 FAIL。未伪造任何 flag/IRQ/槽/帧，诊断模型与外部字节非自然来源，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r243_task2_normal_start_gates_spi_t8_quiescence.md`](../results/analysis/r243_task2_normal_start_gates_spi_t8_quiescence.md)。
