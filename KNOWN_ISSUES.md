# Known Issues

> 2026-12-30 精简：本文件只维护**当前**基线与开放问题、已核定的关键取证摘要、方法论陷阱；逐轮长记录见 [`docs/progress-log.md`](docs/progress-log.md)、专题报告索引 [`results/analysis/README.md`](results/analysis/README.md) 与历史归档（§五）。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2026-12-31，Round 237）

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 上传规范 | 两条硬性规定（2026-12-27 起强制）：① 每次上传必须同步更新 `README.md` 当前状态段；② 全仓禁止本地主机路径（客户机 `A:\` 与 `$HOME/d300work` 可移植变量豁免）。统一由 `check_upload_rules.py` 校验 | [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；`GATE_JOBS=1`/`GATE_INNER_JOBS=1` 向后兼容；12 核实测 `GATE_JOBS=12` **328 s**、`GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s** 均 71/71 全绿，较前 396 s 提速 23%、较串行 ~1642 s 约 5.4×） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：400 个探针文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `env_total=670`/`device_vars=296`/`undocumented_device=32`；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO；`probe_r147` 8 处 f-string 改为 Python 3.11 兼容写法，全仓 0 处 PEP 701 引号嵌套 | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **390 篇已提交**（`results/analysis/*.md`，不含该目录 README 与 `round-index-*.md`）+ `screens/` 243 张 PNG + `artifacts/`（`r3_*`–`r235_*` 子目录系列） | [`results/analysis/README.md`](results/analysis/README.md) |
| 近期轮次（R184–R235） | **R235**（承接 R234 新卡点：闭合 `flag4 0x2000` 7 处字面量写者全部属 Task 6 私有代码——4 处主循环 `0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC` + 3 处私有 callee `0xA7400/0xA8EB8/0xA9170`（入口 `0xA7326/0xA8DEC/0xA90F6`，无 4B 指针引用、仅 Task 6 段内立即数/直接 call），非回调槽函数；`wai_flg(...,mode=2)` OR 语义下 `0x2000` 不满足 Task 6 `0xA7FC6 wai_flg(4,0x780,2)`；R234 标准底座 40 s 证 Task 6 入口 `0xA6A30`=1、等待 `0xA7FC6`=1、返回 `0xA7FC8`=0、7 写者全 0，Task 1 `0x81622`=1、返回 `0x81624`=0；R146 默认关诊断反事实 5 s 仅 `0xA6CAA`=1 且 `0x81624`=1 证非死码，P1 仍 OPEN，10 PASS，[`r235_flag4_2000_writer_task6_gate_closure.md`](results/analysis/r235_flag4_2000_writer_task6_gate_closure.md)） · **R234**（勘误并推进 R225：证 `flag3.0x2000` 经 Task 1 `0x8179C snd_msg(1,0x417DC)`→Task 5 `rcv_msg`/`wai_flg(2,0x4000)`→`0x0A63E2 set_flg(3,[0x3FE56]=0x2000)` 自然置位，`0x81490 wai_flg(3,0x2000,2)` 实际自然返回（返回点 `0x81492` 实证、`r0=0x2000`，R225 挂 `int` PC 只测进入）；唤醒后越过 `0x8149C`/`0x81516`/`0x8157E`，新精确卡点下移为 `0x81622 wai_flg(4,0x2000,2)`（同运行 `0x81622`=1、返回 `0x81624` 与汇合后继 `0x81680` 均 0，5 s/40 s/60 s 一致；Task 5 走 `0xA63E2` 回邮箱 `rcv_msg` #2）。补充 `0x81760` 调用点 2 处（`0x8147C`/`0x81DAC`），flag4 `0x2000` 7 处字面量写者待证，14 PASS，[`r234_task5_mailbox1_flag3_wakeup_downstream.md`](results/analysis/r234_task5_mailbox1_flag3_wakeup_downstream.md)） · **R233**（P2 §4 落地默认关 `D300_A_UART_RXFIFO_OVF=1` FR80 UART1 接收 FIFO 多字节排队/满溢出模型：新增 `d300_uart_rxovf.c/.h`，64B 环序排队、满后丢新保旧并置粘滞 `SSR.ORE` bit3、REC(bit7)=1 清除、RDR 按序弹出、FCL 只清缓冲不清 ORE；9 组纯函数自检 PASS，80B 一次注入逐行重放 0 失配（第 65 条起 stored=0/cnt=64/ore=1），默认关 0 条诊断行而 legacy RX 62 行，14 PASS，[`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md)） · **R232**（穷举 `[0x3F048]` 全 7 处引用 = ISR 读 `0x080BDC` + 6 处回调装载：`0x88A8A→0x88A96`、`0x883BC`/`0x897AC→0x89CF2`、`0x88430→0x885A6`、`0x89858→0x89BEA`、`0x89A12→0x89B60`；闭合开机回调 `0x88A96` 读 `[0x66]` 写 `[0x3F110]`、错误路 `0x88AD2` 清 `[0x3FE68]`/置 `[0x3F405].bit3`、正常路 `0x88AF0` 指针链，两路均不写槽/不置 bit5。40 s×2 纯底座仅 `0x88A8A` 装 `0x88A96`、其余 5 写点全 0；20 s 外部 `"SS"` 注入 `0x88A96`=2/`0x88AF0`=2/`0x88AE0`=0、槽仍 `{0,0x88A96}`，R231 自锁完整成立，5 PASS，[`r232_uart0_boot_cb_88a96_slot_writer_enum.md`](results/analysis/r232_uart0_boot_cb_88a96_slot_writer_enum.md)） · **R231**（闭合 `[0x3F048]` 三节点自锁闭环：`[0x3FE6A].bit5` 唯一置位 `0x89BCA`（∈`0x89B60`）门控 `0x89836`→`0x89858` 装 `0x89BEA`；`0x89BEA` 含 `[0x3FE6A].bit3` 唯一置位 `0x89DB8` 与 `[0x3F5CC]='G'` 唯一写者 `0x89732`（∈callee `0x89724`），双门经 `0x89E20`/`0x89E2E` 放行 `0x899A0` 装 `0x89B60`；`0x89DC8` 全镜像 0 直接引用。40 s×2+5 s 默认关+20 s 外部 `"SS"` 注入证三 PC 组全 0、`[0x3F5CC]` 仅开机 0、`[0x3FE6A]` 恒 0，正对照 `[0x3F5D0]` 0→0x11，6 PASS，[`r231_uart0_slot_selflock_3fe6a_closure.md`](results/analysis/r231_uart0_slot_selflock_3fe6a_closure.md)） · **R230**（闭合 `0xAD112` 分派索引 `[0x41A5E]` 全镜像 4 处 `stb` 写者 `0xACC4E`/`0xACED8`/`0xACEE6`/`0xACEEE` 与 UART3 RX 帧直连链 `[0x41952]→0xACE86/0xACE8A/0xACE90→[0x41A5D]→0xACEE6→[0x41A5E]`；40 s 纯底座 `stw` 27 笔写入全落静态写者、11 次自然分派 idx∈{1,2,5,7,9,11,16,18,41,69} 与 k=7/8/9 的 12 个 idx 集合无交，k=7/8/9 0 次，14 PASS，[`r230_41a5e_idx_writer_closure.md`](results/analysis/r230_41a5e_idx_writer_closure.md)） · **R229**（落地用户提供的默认关 `D300_A_UART0_IRQ=1`：`nikon_d300.c` 保存 `uart0` 指针并绑定 `rx_vec=0x1B`/`lvl=1`/500000 ns `rx_timer`，`ninja [3/3]` 0 警告；16-bit `dmovh` 宽度获 `BGR=0x1457` 实证；3 组 20 s 对照证无注入零影响、外部 AF_UNIX 注入 `"SS"` 触发 `raise RX IRQ vec=0x1b` 与 `受理中断 vec=0x1B`→`0x080BD4` 各 2 次，但槽 `[0x3F048]` 始终 `{0,0x88A96}` 开机回调、`0x899A0`/`0x89B60` 全 0 → 握手 ISR 从未装入，8 PASS，[`r229_uart0_irq_vec1b_external_ss_closure.md`](results/analysis/r229_uart0_irq_vec1b_external_ss_closure.md)） · **R228**（核验 `e2b5d5b` 双串口建模差异：`0x60` 丢弃 `d300_a_uart_add` 返回值、无 `uart0`/`D300_A_UART0_IRQ`，`D300_EVT` 属 B 侧替身；`0x90` 完整绑定 `D300_A_UART3_IRQ`→`vec 0x24`、TX IRQ 与 3 个专属诊断模块；`D300_A_UART=1` 对照实见 `BGR=0x1457` 证实 16-bit `dmovh` 宽度兼容但 vec `0x1B` 仍 0 命中，6 PASS，[`r228_uart0_vs_uart3_model_completeness_audit.md`](results/analysis/r228_uart0_vs_uart3_model_completeness_audit.md)） · **R227**（核验 `0x0AD5EA..0x0AD5F6` 装 `0x0AD28E` 入 `[0x3F078]`→vec `0x24`/ISR `0x080DB2`（254 次，与 R226 `[0x41952]` 收帧 1:1）、ICR `[0x454]`；`0x0AD67C` 为 `[0x56..0x57]`/`[0x3F040]` 定时器回调安装器（582 次、vec `0x19` 78 次来自 RLT50）；两通道 vec `0x24` 与 vec `0x1B` 共享 `0xE3C5C`/`[0x3FE66]`，9 PASS，[`r227_uart3_vec24_vs_uart0_vec1b_closure.md`](results/analysis/r227_uart3_vec24_vs_uart0_vec1b_closure.md)） · **R226**（核验 `[0x41952]`/`[0x3F9A2]` 两处唯一直接写者：`0x0AD2A8` 经 UART3 `0x90..0x97`→`0x0AD662` 活跃自然收帧 254 次但无 `"SS"`，`0x89A26` 0 命中；`0x0A1C4E` 因 `[0x3F8D1].bit5` 门测试早于置位且源 `[0x41B0E]=0` 冻结为 0，8 PASS，[`r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md`](results/analysis/r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md)） · **R225**（核验 Task 1 入口 `0x8133A`（`0xFE014 w1=0x10004`、`0xFE020` 唯一原始 4B 指针）与 `[0x3F0EB].bit3` 置位 `0x8134A borl #0x8,r0` / `[0x3F0EA].bit3` 检查 `0x819C6 btstl #0x8,r8` 双字节区分；动态证 Task 1 `stacd=0` 自然运行 1 次、自然置 `[0x3F0EB].bit3`，在 `0x81490 wai_flg(3,0x2000,2)` 入口命中 1 而 `0x81366`/`0x8199A` 等下游全 0（**R234 勘误**：挂 `int` PC 只测进入，`0x81492` 实际已返回，卡在后续 `0x81622`）；UART ch.0 BGR `0x1457`→`0x0A2B` 2× 静态身份核实，11 PASS，[`r225_task1_8133a_wai_flg3_2000_closure.md`](results/analysis/r225_task1_8133a_wai_flg3_2000_closure.md)） · **R224**（闭合 Task 1 G6 `flag1 0x4000` 第三写者 `0xB6664` 上游：`[0x458F0]` 23 处 `ldi:20` 引用=9 直接位写点/11 条位写指令+10 直接位读+4 指针只读；bit7 唯一静态置位点 `0xB6560 borh #8`（`0xB5F2C` 内），清 bit7 仅 `0xB5F24`/`0xB65B8`/`0xB80F2`；`0xB5F2C` 调用点 `0xAEC74`/`0xAEDF0`/`0xB801C`/`0xB5816`/`0xB58D4`+表项 `0xE6CD4`、`0xB57F8` 调用点 `0xADF30`/`0xAE010`+表项 `0xE6CD0` 且外部调用者均在 `wai_flg(10,0x4400,2)` 下游；`0xB65E4` 唯一引用 `0xB5818`（`[0x44C93].bit7==0` 正常分支），入口 bit7=0 清 `[0x45902]` 返回，bit7=1 还需 `mode5=([0x458F1]>>3)∉{3,4}`、`([0x458D9]&0xE0)==0`、`uint8([0x45902]+1)>=10` 才到 `0xB6664`；`0xAEBAA` 32 项表 idx2/idx3 需 mode=0x1E/0x1D 不在 `0x8A5CC` arm 门 `0x20..0x3F`；纯底座 40 s×3+5 s 默认关全 0、`[0x458F0]` 恒 0（正对照 `0xAF6F6`=18），14 PASS，[`r224_flag1_4000_third_writer_bit7_gate_closure.md`](results/analysis/r224_flag1_4000_third_writer_bit7_gate_closure.md)） · **R223**（闭合 4 处 `sys_sta_tsk(2,0)` 的开机回调分派链：`0xAD144`（开机 `0x81516`）装 20 项 `[0x3F15C+k*4]`，k=7/8/9→`0x880AC`/`0x9EBE0`/`0x89A26`；`0xAD112`（`0xACC9C`）按 `idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`→`fn=[0x3F15C+k*4]` 分派，256 项表 k=7/8/9 索引全集 7:[13,214,215]/8:[14,115,120,216,217]/9:[31,159,218,219]；纯底座 40 s 11 次自然分派 k∈{0,1,2,3,4,18,19}、k=7/8/9 0 次且 fn 与当次槽值逐次一致（`0x825C4` 一次性清 `[0x3F160]`→0）；`0x8199A` 仅 `0x8136C`/`0x813B4` 调用、0 命中，`0x89BD4∈0x89B60` 与 `0x89BEA` 自引用；4 处启动点全 0，15 PASS，[`r223_task2_sta_dispatch_closure.md`](results/analysis/r223_task2_sta_dispatch_closure.md)） · **R222**（核验 4 处 `sys_sta_tsk(2,0)` `0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4` 与 "SS"/"ES" 协议链，精确化 `0x8199A` 入口（`0x81998` 为 `ret:d` 延迟槽）、`[0x3F0EA].bit3` 门（非 `[0x3F40A]`）与 `0x89BD4∈0x89B60`（非 `0x89BEA`）；动态证 vec `0x1B` ISR `0x080BD4` 0 命中、`[0x3F048]` 仅 `{0,0x88A96}`、两 `[0x3FE66]` 写者与 `0x8199A`/`0x8136C`/`0x813B4` 全 0，且 QEMU A UART0 `0x60..0x67` 由 `D300_A_UART` 门控未建，11 PASS，[`r222_task2_sta_vec1b_uart60_closure.md`](results/analysis/r222_task2_sta_vec1b_uart60_closure.md)） · **R221**（勘误 R220「vec `0x19` 自然 78 次」：`d300_ab_bridge.py:854` 默认硬编码 `D300_A_RLT50=1`/`D300_A_RLT50_DELAY_US=500000`，A `0x0050..0x0057` 模型默认 `vec=0x19/lvl=0x10`；全 256 向量仅 `0x19→0x080B78`，关闭 RLT50 后 `FR-A-RLT50 fire` 79→0、`受理中断 vec=0x19` 79→0、`0x080B92` 79→0、`0xAD430`/`0xADFC2` 全 0，B→A 流量 331→9，6 PASS，[`r221_vec19_rlt50_diagnostic_source_erratum.md`](results/analysis/r221_vec19_rlt50_diagnostic_source_erratum.md)） · **R220**（精确化 R219：`0xADFC2` 位于回调 `0xAD430`，`0xADF7C` 常量 `r0=0x3F0EA` 使 `0xADF80 btstl #0x2,r0` 恒真并 `0xADF82 bne` 跳过 `0xADFB4 wai_flg(4,0x4,2)`，故等待门非阻塞点；`0xAD430` 经 `0xAD016→0xAD408→0xAD67C` 装入 vec `0x19` ISR `0x080B78` 共享槽 `[0x3F040]`（ICR `[0x449]=0x1A`）；纯底座 vec `0x19` 自然 78 次全落 `0xACAFE`(74)/`0xAD4F4`(4) 窗口，`0xAD430` 175 窗口 0 次 → `0xADFC2` 0 命中，10 PASS，[`r220_ad430_vec19_slot_window_closure.md`](results/analysis/r220_ad430_vec19_slot_window_closure.md)） · **R219**（闭合 G6 `flag1 0x4000` 全镜像 3 处 `sys_set_flg(1,0x4000)` 写者 `0xADFC2`/`0xAF6B6`/`0xB6664`，纯底座 40 s 全 0 → 等待者 `0x8195E`/`0x820C4` 自然饥饿；**勘误 R170**：`0xAF6B6` 所在 `0xAF64C` 唯一调用 `0x8062E` 被 `0x8062A btsth #0x8,r10`（`r10` 恒 `0x3F404`、`&0x80=0`，20,920 次全量采样）恒挡，非自然写者；另两处受 `wai_flg(4,0x4,2)` 与 `[0x458F0].bit7` 休眠门控，8 PASS，[`r219_flag1_4000_writer_closure_and_af6b6_erratum.md`](results/analysis/r219_flag1_4000_writer_closure_and_af6b6_erratum.md)） · **R218**（闭合 `0xE3CE4` 命令描述符 “ES”/`0x8A5CC` 分派器激活链：表 `0xE3C5C` 53 项×12B（idx0..52，末项 `0xE3ECC`，`0xE3ED8` 零终止；勘误 R44 旧 51 项），idx11 `0xE3CE0` tag `0x45530001`/handler `0x8A5CC`（`0xE3CE4` 是 `+4` handler 槽）；Task2 入口 `0x89632` 门 `[0x3F5D2].bit0==0` 且 `[0x3FE6A].bits1|2==0` 调 reader1 `0x898AA`，`[0x3FE66]` 仅 1 读（`0x898B0`）/2 写（`0x89AAA`/`0x89C6E`）且两写者均在解析器 `0x89A26`/`0x89BEA` 紧跟 `call 0x89AD2` 查表后；4 处 `sys_sta_tsk(2,0)`（`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`）与整链纯底座 40 s×5 + 5 s 默认关全 0；勘误 R210/R213「`[0x3F4CA]` 0 固件写」：直接 `ldi #0x3F4CA` 无写者但 handler 经 `0x3F4C8+2` 在 `0x8A646` 写 5，且 handler `0x20..0x3F` 与下游 `0xAEBAA` `1..0x20` 交集唯一 `mode==0x20`，17 PASS，[`r218_e3ce0_dispatcher_activation.md`](results/analysis/r218_e3ce0_dispatcher_activation.md)） · **R217**（23 处 `sys_sta_tsk(4,stacd)` 按两条启动通道分流闭合：通道 A `0x81544/0x8154C→0x8C7BE` r4==0 写 `[0x3FF5F]=3`、保留掩码清 `flag7 0x200`/`flag1 0x8000`、`0x8C7F4 sta_tsk(4,0x8082)` → Task 4 早退；通道 B 仅由 `0x81962/0x8196A` 与 `0x820C8/0x820D0` 调 `0x8C712(r4=0/1)`，两组均紧随 Task 1 G6 `wai_flg(1,0x4000,2)`，**全部 5 处通过 `(stacd&0x3F)>=5` 门站点**位于 `0x8C712`；纯底座 40 s×2+5 s 默认关证通道 A 自然运行、G6/`0x8C712` 全 0 → `/install` 链与 G6 合流，9 PASS，[`r217_task4_two_start_channels_g6_closure.md`](results/analysis/r217_task4_two_start_channels_g6_closure.md)） · **R216**（闭合 `/install` 链最上游 Task 4 入口 `stacd` 早退门：`0x8C486` 为 Task 4 入口（表 `0xFE064`），`0x8C494..0x8C49E` 以 `r0=(stacd&0x3F)-5`、`btsth #0x8` 判负，`(stacd&0x3F)<5` 跳早退 `0x8C57E`，绕过 `0x8C50C`/`0x8EB2C`；全镜像 23 处 `sys_sta_tsk(4,stacd)` 中 `0x8082` 早退而 `0x6`/`0x30`/`0x31`/`0x832` 可通过；`flag2 0x4000` 3 处 `sys_set_flg` 自然置位 2 次排除饥饿；`[0x3FF5F]==8` 两分支均调 `0x8EB2C` 仅定次序；纯底座 40 s×2+5 s 默认关唯一自然 `stacd=0x8082`、早退命中 1 次、主路径 0 命中，10 PASS，[`r216_task4_stacd_install_entry_gate.md`](results/analysis/r216_task4_stacd_install_entry_gate.md)） · **R215**（闭合 R213 `sel==3` 第一道门的固件侧唯一武装链：`[0x458D9]` 全镜像 3 处 `stb`/2 处 `bandl #0xC`/8 处 `btsth #0xE` 只读测试，仅 `0xAD772` 改写 `bits5..7←(r4>>8)&7`；全镜像 108 处 `sys_sta_tsk` 无计算 tid，6 处 tid=9 中仅 `0x8A62E sta_tsk(9,0x302)` 合并得 `[0x458D9]=0x68`、`sel=3→0xAEBAA`，位于函数 `0x8A5CC`、唯一原始 4B 引用在描述符表 `0xE3CE4`；纯底座 40 s×2+5 s 默认关下 `0x8A62E` 0 命中、`0xAD74E` 1 次 r4=1、`sel` 恒 0、`0xAEBAA` 0 命中，12 PASS，[`r215_task9_stacd_sel3_closure.md`](results/analysis/r215_task9_stacd_sel3_closure.md)） · **R214**（勘误 R188/R195「缺自然 vec `0x23` 事件」：A 向量表 vec `0x23`→`0x080D8A`、ICR `[0x453]=0x1A` 使能，纯底座 40 s 与 5 s 全默认关对照均自然命中 7 次，槽 `[0x3F074]` 常驻开机 `0xA67E4` 安装的 `0xA6938`；真正休眠的是 `/install` 链 `0x8C50C→0x8EB2C(wai_flg(2,0x4000,3))→0x8EBA0→0x8EC2A(装 0x8ED40)`，7 PC 全 0 命中；附勘误 R202 vec `0x11` ICR 为 `[0x441]` 非 `[0x442]`，10 PASS，[`r214_uart1_vec23_install_gate_closure.md`](results/analysis/r214_uart1_vec23_install_gate_closure.md)） · **R213**（`0xAEBAA` 模式分派器唯一引用 `0xAD7AC` 位于 RealOS Task 9 入口 `0xAD74E`，任务描述表 `0xFE100` tid=9/prio=3；精确解码 `[0x458D9]` 位合并与 `sel=[0x458D9]>>5` 五路分派，仅 `sel==3` 放行 `0xAEBAA`，与 R210 `[0x3F4CA]∈[1,0x20]` 构成两道独立必要门；闭合 `[0x3F4CA]` 其余 6 处消费者语义；纯底座 Task 9 自然命中 1 次 `r4=1`、`[0x458D9] 0->4`、`sel` 恒 0、`0xAEBAA` 与 6 消费者 0 命中，12 PASS，[`r213_task9_458d9_gate_and_mode_byte_consumers.md`](results/analysis/r213_task9_458d9_gate_and_mode_byte_consumers.md)） · **R212**（P2 §4 默认关 `D300_A_UART_TXFIFO_BIND=1` FR80 UART1 TX FIFO 逐字节与移位寄存器电平绑定诊断模型：8 帧格式向量 + 非法 `bit_ns` + FIFO 顺序 + FSEL 路由 11 条自检、16 MHz 自然 `05 00` 流量 40 enqueue/19 shift/81 flush 双 FIFO 状态机重放 0 失配、8 MHz 反事实 2×、默认关 0 条 TXFIFO-BIND 行；34 PASS，[`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md)） · **R211**（按 `insns-impl.c` 精确掩码补强 R209：全镜像 `[0xB1]` 17 处 `bor*` 置位掩码并集 `{0x01,0x02,0x10,0x20}` 无 bit6；50 处 `band*` 中 4 处 `bandh #0xb` 清零 bit6、46 处保留 bit6；无直接寻址 `dmov*`/字节/字写；纯底座 40 s × 2 证唯一 vec `0x3E` ISR `0x0812B2` 在 step `1,309,002,544` 见 `[0xB1]=0x22`，而 bit4 自然置位 `0xAF470` 首次在 step `3,772,650,652`（晚 ≈2.46e9 步），一次性 FRT IRQ 无法回头放行 `0x0A92E8`，12 PASS，[`r211_b1_bit4_bit6_gate_mask_timing.md`](results/analysis/r211_b1_bit4_bit6_gate_mask_timing.md)） · **R210**（flag10 `0x4400` 五等待者模式分派表 `0xE6CC8`：3 个等待者 `0xAEC6A`/`0xAED10`/`0xAEDE6` 与 R205 间接 bit1 写者链 `0xB57F8` 同挂 `0xAEBAA` 分派器 `idx=0x20-[0x3F4CA]`；`[0x3F4CA]` 全镜像 10 处读、0 处固件写，纯底座恒 0 → idx32 越界、分派器与表项全 0，8 PASS，[`r210_flag10_mode_dispatch_3f4ca.md`](results/analysis/r210_flag10_mode_dispatch_3f4ca.md)） · **R206**（P2 §4 默认关 `D300_A_UART_RX_LINE=1` FR80 UART1 连续异步 RX 线路模型：连续电平段、空闲→起始边沿与最小脉宽毛刺过滤、`ESCR:INV` 反相极性、`rx_bit_ns` 时钟偏差采样漂移与伪起始中点拒绝；13 条自检 13/13 PASS、16 MHz 注入 4 帧逐采样点 0 失配、8 MHz 2× 反事实、`CLK_PPM=200000` 反事实、默认关 0 行，29 PASS，[`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md)） · **R209**（`[0xB1].bit4/bit6` 全镜像写者闭包：17 处 `bor*` 中 bit4 仅 `0xAF470`/`0xE1BC8` 两处且 40 s 自然执行 19 次，bit6 0 置位点/0 直接写/31 处 `bandh` 均保留或清零；纯底座 `[0xB1]∈{0x20,0x22,0x32,0x33}` 而 `[0x3F0E4]` 保住 `0x0A92E8`，精确阻塞于外部锁存位 bit6，9 PASS，[`r209_b1_bit6_external_latch_audit.md`](results/analysis/r209_b1_bit6_external_latch_audit.md)） · **R208**（按用户启动顺序落地默认关 `D300_A_FRT_BE`（`[0xAA]` 比较 + `[0xBE]` 自由运行计数 → A `vec 0x3E`/`0x1A`，5 旋钮），纯底座 40 s 实测 `#1 cnt=0x0271` 并自然进入 ISR `0x08129C`；但 `[0xB1]` 从未置 `0x50` 门，`0x0A92E8` 未调用，P1 仍 OPEN，10 PASS，[`r208_frtbe_ser560_chain.md`](results/analysis/r208_frtbe_ser560_chain.md)） · **R207**（writer1 `wai_flg(10,0x4400,2)` 双窗口上游派发链：窗口 A `0x805D2→0x805DA→0xAF61C→[0x458FE]4→0→0xAF648` 与窗口 B `0xAF3D2→vec 0x21 0x080CCC→0xAF79C([0x20D]&7==3)→0xAF7B6` 在 `D300_B_TICK48=1` 底座均自然命中且时间分离，而 `0xADEE8`/`0xADEF6` 全 0，独立复现 R183 并定位阻塞在检查门而非 flag10 等待，11 PASS，[`r207_writer1_flag10_4400_unlock_chain.md`](results/analysis/r207_writer1_flag10_4400_unlock_chain.md)） · **R205**（writer1 `[0x44C90].bit1` 间接写者链 `0xADF34`/`0xAE014→0xB57F8→0xB5846→0xB6984` 门控激活取证：0xB57F8 三重门字节 `[0x44C93]`/`[0x458F0]`/`[0x458F1]` 自然写均不置 bit7、门本身非阻塞，休眠唯一原因是两处调用者位于 `0xADEE8 wai_flg(10,0x4400,2)` 下游未到达；另证 `0xAF750` 在两次 75 s 稀疏自然命中 1 次，为 `[0x3F3FE].bit1` 脉冲给出自然上游，12 PASS，[`r205_writer1_b57f8_indirect_gate_activation.md`](results/analysis/r205_writer1_b57f8_indirect_gate_activation.md)） · **R204**（`[0x44C90].bit1` 直接 +10 指令窗口假阴性勘误：独立复核并发 R203 间接 callee 写者链 `0xB5846→0xB6984` 4 处 `borl #2 @r5`，动态 30 s×2 bit1 恒 0 = 路径休眠 + `0xAE564` 活跃清零，7 PASS，[`r204_writer1_44c90_direct_window_erratum.md`](results/analysis/r204_writer1_44c90_direct_window_erratum.md)） ·  **R203**（writer1 门控闭包全镜像静态写者与运行期门态取证，勘误 R191「`0xAF342` 为 `0xAF372` 上游门」与 R184/R195「`[0x44C90].bit1` 无固件写者」：实为 `0x8D392 call @r12→0xAF30A` 尾块（`set_flg(10,0x2000)`）与 `0xB5846 call @r12→0xB6984` 内 4 处 `borl #2`；运行期 bit1 恒 0 系该路径休眠 + `0xAE564` 活跃清零，11 PASS，[`r203_writer1_gate_closure_errata.md`](results/analysis/r203_writer1_gate_closure_errata.md)） · **R202**（排除 vec `0x11`「ICR 未使能」假设：`#0x442` 全镜像仅 `0x8020A`/`0xF8220` 两处，均写 `0x1A`→level 26，动态三组 `[0x442]=0x1A` 而 ISR `0x0809F0` 全 0，缺口唯一收敛为 vec `0x11` 外设请求线，7 PASS，[`r202_a_vec11_icr01_enable_audit.md`](results/analysis/r202_a_vec11_icr01_enable_audit.md)） ·  **R201**（R200 上游 vec `0x11`/`0xA9560` 可达性：TX 缓冲 `[0x45622]=1`/`[0x45625]=0`/`[0x4562C]=0x40` 自然就绪而 vec 0x11 ISR `0x0809F0`/`0xA9560`/`0xA93AE` 30 s×2 全 0 → 缺口精确收敛为 vec `0x11` 事件本身，9 PASS，[`r201_ser560_upstream_vec11_gate.md`](results/analysis/r201_ser560_upstream_vec11_gate.md)） ·  **R200**（默认关 `D300_A_SER560` 最小回显模型落地，9 PASS；30 s 自然链 0 笔 `[0x566]` TX 写、上游 `0xA9560` 未到达，P1 仍 OPEN，[`r200_a_ser560_min_model.md`](results/analysis/r200_a_ser560_min_model.md)） ·  **R199**（P2 §4 默认关 `D300_A_UART_RX_TIMING=1` FR80 UART1 自主逐位 RX 虚拟时钟采样定时引擎：10 条自检含 2 误码反事实、16 MHz 4 帧逐采样点 0 失配、8 MHz 位周期 2×、默认关 0 行，23 PASS，[`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md)） · **R198**（`[0x44C92].bit7` 全镜像闭包 2 置位/6 清零/5 测试，与 R183 五等待者 1:1；90 s `D300_B_TICK48=1` 下 2,750/2,750 `0xADEDA` 检查点 bit7=1 自然满足、活跃写者 `0xAF4CC`/`0xAE55C`，12 PASS，[`r198_writer1_44c92_bit7_gate_closure.md`](results/analysis/r198_writer1_44c92_bit7_gate_closure.md)） · **R197**（`D300_B_TICK48=1` 下 writer1 脉冲与 11,413 次 `0xADEDA` 检查点重合恒 0，7 PASS，[`r197_writer1_btick48_pulse_window.md`](results/analysis/r197_writer1_btick48_pulse_window.md)） · **R196**（KI#191 器件身份锁定为 FR 16-bit Reload Timer ch.0，真机时钟/周期仍未证，[`r196_ki191_reload_timer_ch0_identity.md`](results/analysis/r196_ki191_reload_timer_ch0_identity.md)） · **R195**（`0x8ED40` 无字节状态机、不读 RDR，`0x55 0x57` 非协议帧，7 PASS，[`r195_uart1_rx_callback_protocol.md`](results/analysis/r195_uart1_rx_callback_protocol.md)） · **R194**（`0x82E2A` 中间出口 `0x82F12` 自然写 `flag9 0x100`，7 PASS，并登记 R192 勘误，[`r194_82e2a_flag9_100_exits.md`](results/analysis/r194_82e2a_flag9_100_exits.md)） · **R193**（`[0x6].bit2` 全镜像无固件写者，8 PASS，[`r193_6_bit2_3f7c9_gate.md`](results/analysis/r193_6_bit2_3f7c9_gate.md)） · **R192**（`0x31×3` 勘误为 B 真实 C01 版本 `"111"`，非 P1 阻塞，8 PASS，[`r192_41a66_aa_handshake_branch.md`](results/analysis/r192_41a66_aa_handshake_branch.md)） · **R191**（`[0x3F3FE].bit1` 稀疏脉冲与检查窗错开，11 PASS，[`r191_writer1_3f3fe_bit1_pulse_window.md`](results/analysis/r191_writer1_3f3fe_bit1_pulse_window.md)） · R190/R189/R188/R186/R185/R184/R183 要点见 §一.1/§一.4 与 [`docs/progress-log.md`](docs/progress-log.md) | [`results/analysis/README.md`](results/analysis/README.md) |
| 更早轮次 | Round 2–232 逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)；R48–136 逐轮明细与旧「最近提交」长记录见 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)；R1–65 其余快照见 §五 | 归档 |

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

> **断点总览（2026-12-31，R235 后）**：下表按因果链标注每一环的证据级别；`诊断底座` 指 g4b + `D300_A_D582=1` + `D300_A_DMA208=1` + B `D300_CF=1`/`D300_TIMER_TICK=1`，**不是自然双固件打通**。逐轮一手证据见专题报告与 [`docs/progress-log.md`](docs/progress-log.md)。

| 链段 | 已确认结论 | 证据级别 | 下一动作 |
|---|---|---|---|
| B 内核 tick → `cmd 0x09` | B ICR08(`0x448`, vec `0x18`)=`0x12`；Task17 `0x1391F0 sys_dly_tsk(1)` 需周期中断，补 tick 后 `0x19EAA6` 发 cmd09 | 默认关 `D300_B_TICK48` 已在模型契约层闭合（R185，9 PASS）；A 侧联动仍属诊断底座 | KI#191 器件身份已锁定为 FR 16-bit Reload Timer ch.0（R196），`0x48`=TMRLR0=`0x80E8`(33000)、`0x4E`=TMCSR0（`0x1B` 武装 / `0x1A` ISR 应答 / `0x00` 停表，`0x04049E btstl #0x2,[0x4F]` 测 CNTE），启动区 6 处 `dmovh` 与 `0x0404AC` 0 调用者已全量复核；真机输入时钟/周期仍未证，保持 `D300_B_TICK48` 默认关 + 显式 `_PERIOD_US=5000` |
| Task1 G2/G3/G4/G5 | R147 自然 cmd07→cmd05 置 `flag9 0x1000`；R148 有 tick 下 cmd09 置 `flag9 0x800`；R194 证 `flag9 0x100` 自然写者在 `0x82F08→0x82F12` 中间出口（`0x82F1C..0x82F26` 为死码） | G2/G3/G4b 已自然；G4/G5 曾依赖 B tick 诊断底座 | 去掉 B tick 诊断依赖 |
| Task 1 入口 `0x81400` 内多段 `wai`（`0x81490`→…→`0x81362`） | **R234 勘误 R225**：`0x81490 wai_flg(3,0x2000,2)` 非永久阻塞——`0x81760` 写 `[0x417DC+0xE]=0x2000` 并经唯一 `0x8179C snd_msg(1,…)` 发邮箱 1（`0x81760` 直接调用点实为 `0x8147C` 与 `0x81DAC` 两处、共用 `0x8179C`），Task 5（`0xA62FE`）`0xA6324` 收包拷入 `[0x3FE50..0x3FE56]` 后走 `0xA63E2 set_flg(3,0x2000)`；Task 1 在返回后 `0x81492` 自然恢复（`r0=0x2000`），并越过 `0x8149C`/`0x81516`（`0xAD144` 块）/`0x8157E`/`0x815A0`/`0x815C8`；当前卡在 `0x81400` 内第 5 个等待 **`0x81622 wai_flg(4,0x2000,2)`**（入口=1、同运行返回 `0x81624` 与汇合后继 `0x81680` 全 0，`0x8173C leave`/`0x81362`/`0x8199A` 在 40 s 与 60 s 均 0） | 诊断底座（`D300_A_D582`/`DMA208`/`FRT_BE`/`SER560` + `D300_B_TICK48`，无 g4b；桥接默认含 `D300_A_D592`（R236），R234 14 PASS + R235 10 PASS）；非自然打通 | R235 闭合：`flag4.0x2000` 7 处字面量 `set_flg(4,0x2000)`（`0xA6AFC`/`0xA6BBE`/`0xA6CAA`/`0xA6CDC`/`0xA7400`/`0xA8EB8`/`0xA9170`）全为 Task 6 私有代码（4 主循环 + 3 私有 callee `0xA7326`/`0xA8DEC`/`0xA90F6`，无 4B 指针引用），非回调槽；标准底座 40 s Task 6 入口 `0xA6A30`=1、停在 `0xA7FC6 wai_flg(4,0x780,2)`=1、返回 `0xA7FC8`=0、7 写者全 0，Task 1 `0x81622`=1/`0x81624`=0；R146 诊断反事实仅 `0xA6CAA`=1 并释放 `0x81624`。剩余上游为 Task 6 `0xA7FC6` 的 `0x80/0x100/0x200/0x400` 回调事件源（vec `0x25`/`0x11`/`0x3E` 等）；过 `0x81622` 后仍需核验后续 5 处 `wai` 与 `0x81366`/`[0x3F0EA].bit3` 门 |
| Task1 G6 `0x8195E wai_flg(1,0x4000,2)` | R170 动态确认自然写者 `0xAF6B6`（非 writer1 `0xADFC2`）；R183 证 `wai_flg(10,0x4400,2)` 为 RealOS OR 等待且 5 处并列竞争等待者，两窗 `0xAF648 0x4000` / `0xAF7B6 0x0400` 互斥 | 诊断底座（R170/R183/R184/R191/R197/R198） | R198 闭合外门 `[0x44C92].bit7`（2 置位 `0xAF4CC`/`0xB81BA`、6 清零含活跃 `0xAE55C`、5 处 `btsth #8` 与 R183 五等待者 1:1），90 s tick48 下 2,750/2,750 `0xADEDA` 检查点 bit7=1，外门自然满足非阻塞。writer1 两层阻塞：① `[0x3F3FE].bit1` 自然脉冲 `0xAF376→0xAF432` 与 8,094–11,413 次 `0xADEDA` 检查点错开，`D300_B_TICK48=1` 长窗也未前移对齐（R191/R197）；② `[0x44C90].bit1` 运行期恒 0（R184/R195；`0xADEE8`/`0xADFC2` 全 0）；**R203 勘误**：静态存在 4 处置位写者 `0xB6A4C/0xB6A5A/0xB6A72/0xB6AA8`（`0xB5846 call @r12→0xB6984` 间接调用体内、`0xB5848` 消费），原「无固件写者」系 R195 `+0x60` 窗口截断假阴性，运行期恒 0 系该路径休眠 + 活跃 `0xAE564 bandl #D` 清零；同时 R203 勘误 R191：`0xAF342` 四门字节属 `0x8D392 call @r12→0xAF30A` 尾块（`set_flg(10,0x2000)`），非 `0xAF372` 上游；**R224** 闭合第三写者 `0xB6664` 上游：`0xB65E4` 唯一调用 `0xB5818`，入口 `[0x458F0].bit7` 门后还需 `mode5∉{3,4}`、`[0x458D9]&0xE0==0`、`[0x45902]` 计数到 10；bit7 唯一静态置位点 `0xB6560` 位于 `0xB5F2C`，其外部调用者均在 `wai_flg(10,0x4400,2)` 下游、表项 mode 0x1D/0x1E 不在 `0x8A5CC` arm 门 `0x20..0x3F` 内；纯底座 `0xB57F8`/`0xB5F2C`/`0xB65E4`/`0xB6560`/`0xB6664` 全 0 且 `[0x458F0]` 恒 0 |
| Task 5 `slp_tsk`/`0x590` 定时唤醒源（R236，R234 底座归因补充） | Task 5 在 `0xA64BC` 循环按 `[0x3FF98].bit0`（`0x57`）调 `0xA64EA` 恰 7 次 `0xA652A slp_tsk`（入 7 返 7），经 `D300_A_D592` 模型 200 µs 虚拟定时器 → vec `0x1E`（槽 `0xFFF84`）→ ISR `0x080C52` → `[0x3F054]`=`0xA6A1A` → `0x0A6A2C wup_tsk(5)`（`0xD9`，7:7:7）唤醒，第 7 次后走 `0xA64DE` 置 `0x3FF99.bit7` 再 `0xA63E2`；**桥接 `SpiDuplexBridge` 默认注入 `D300_A_D592=1`**，显式关 `D300_A_D592=0` 则 `slp` 入 1 返 0、`0xA63E2=0`，Task 1 停 `0x81490`（`0x81492=0`），`0x81622` 不可达 | 诊断模型驱动（桥接默认 `D300_A_D592` 虚拟定时器，R236 14 PASS）；非独立自然硬件事件 | 真机 `0x590` 外部时钟/触发源未证；不把桥接默认 `D592` 唤醒当自然打通 |
| Task1 后续 `0x8C79C wai_flg(1,0x8000,2)` | `0x8C600` 唯一写者 ← Task4 `0x8C562 wai_flg(6,0x80,2)`；`clr_flg` 为保留掩码（`0xAC942` 唯一清 `flag6 0x80` 点，先于 `0xAA160` 重武装），`0xAC930` 的 `btsth` 掩码 `0x10/0x20/0x80`，`flag6 0x1000` 生产者 `0x08144E`/`0x0AA1EA` | 中间门全闭环；R214 勘误：vec `0x23` 自然到达，阻塞在 `/install` 槽改写链 | R178 单运行并列 `stw 0x45C90+0x45CA0` 证纯底座 `flag7 0x2000` 全窗 0、`0x8EB7A` 阻塞、`0x8C562` 0 命中；R188 排除 A 自发 TX 闭环（60 s×2 TDR 写 0 笔）；R195 证 `0x8ED40` 不读 RDR/无字节状态机、`0x55 0x57` 只是诊断触发字节，**R214 勘误**：vec `0x23` 纯底座自然命中 7 次并走常驻 `0xA6938`，`0x8EC2A` 所在 `/install` 改写链 `0x8C50C→0x8EB2C→0x8EBA0→0x8EC2A` 全 0 命中，`[0x3F074]` 从未置 `0x8ED40` |
| Task6 case1 `0xA7FC6 wai_flg(4,0x780,2)` | R168 真实 TB 轨迹 60 条闭环内部路径；`0xA93AE`（vec `0x25`，槽 `0x3F07C`）清 `[0x562].bit4`、以 `[0x560].bit3` 为门置 bit7 并 `set_flg(4,0x400)`；`0x0A9560`（vec `0x11`，槽 `0x3F020`）逐字节 TX/RX 主控状态机完成回调置 `flag4 0x200` | 内部路径自然；唤醒靠诊断注入（R189，10 PASS） | `0x560..0x567` 是与 `0x580`/`0x590` 相邻的字节级串行主控外设窗口，A 侧 ICR `0x455(vec 0x25)=0x17`；R200 已落地默认关最小回显入口 `D300_A_SER560`（写 `[0x566]` 后延时请求 A vec `0x25`，`_NACK` 决定 bit3/bit4），R201 证 TX 缓冲 `[0x45622]=1`/`[0x45625]=0`/`[0x4562C]=0x40` 已自然就绪、`0xA9560` TX 门 `(0,1)` 满足，R202 证 `ICR01=[0x442]=0x1A`（level 26，两处初始化均使能、动态 0 笔 `0x1F`）排除 ICR 未使能假设；vec `0x11` ISR `0x0809F0` 与 `0xA9560`/`0xA93AE` 30 s×2 全 0 命中 → 缺口唯一收敛为 vec `0x11` 外设请求线本身，非缓冲未填充亦非 ICR 禁用；R208 按用户启动顺序落地默认关 `D300_A_FRT_BE`（`[0xAA]` 比较+`[0xBE]` 自由计数→vec `0x3E`），纯底座 `#1 cnt=0x0271` 自然进入 ISR `0x08129C`，但 `[0xB1]` 自然写从未达 `0x50` 门、`0x0A92E8` 未调用；真机对端身份、`[0x560].bit3` 语义、R209/R211 证 bit4 由 `0xAF470`/`0xE1BC8` 自然置位（40 s 19 次）、bit6 全镜像 0 固件置位（50 处 `band*` 中 4 清/46 保留，外部锁存）且 bit4 首次置位晚于唯一 vec `0x3E` ISR ≈2.46e9 步，一次性 FRT IRQ 无法回头放行；`[0xB1].bit6` 真机源与 FRT 时钟仍未证，R210 证 3 个 flag10 等待者与 `0xB57F8` 共享模式字节 `[0x3F4CA]`（直接 `ldi #0x3F4CA` 无写者；R218 勘误：handler `0x8A5CC` 经 `0x3F4C8+2` 在 `0x8A646` 有派生写 5；纯底座恒 0 → `0xE6CC8` 表 idx32 越界、分派器 0 命中）；R213 进一步定位 `0xAEBAA` 唯一引用 `0xAD7AC` 在 RealOS Task 9 入口 `0xAD74E`（任务表 `0xFE100`，tid=9/prio=3），证 `sel=[0x458D9]>>5` 五路门控仅 `sel==3` 放行 `0xAEBAA`，与 `[0x3F4CA]∈[1,0x20]` 为两道独立必要门；纯底座 Task 9 自然运行 1 次（`r4=1`、`[0x458D9] 0->4`、`sel` 恒 0），`0xAEBAA` 与 6 处消费者全 0 命中（12 PASS）；`[0xB1].bit6`、`[0x3F4CA]`、`[0x458D9].bits5..7` 真机源与 FRT 时钟仍未证，P1 仍 OPEN；**R215 闭合 `sel==3` 第一道门的固件侧唯一武装链**：`[0x458D9]` 全镜像 3 处 `stb`（`0xAD772`/`0xAD78A`/`0xAD962` 延迟槽；后两者保留 `bits5..7`）、2 处 `bandl #0xC`、8 处 `btsth #0xE` 只读测试 sel，仅 `0xAD772` 写 `bits5..7←(r4>>8)&7`；全镜像 108 处 `sys_sta_tsk` 无计算 tid，6 处 tid=9（stacd `0x1/0x101/0x1/0x302/0x10c/0x20b`）中仅 `0x8A62E` 的 `0x302` 得 `[0x458D9]=0x68`、`sel=3→0xAEBAA`，位于函数 `0x8A5CC`（`#0x3F4C8` 扫描 + `#0x3F` 门 + `svc -40`），0 处代码引用、唯一原始 4B 引用在描述符表 `0xE3CE4`（tag `0x45530001`）；纯底座 40 s×2+5 s 默认关下 `0x8A62E` 0 命中而 `0xAD74E` 1 次 r4=1、`sel` 恒 0、`0xAEBAA` 0 命中（12 PASS）；R218 闭合描述分派器激活链：表 `0xE3C5C` 实为 53 项（勘误 R44 旧 51 项），idx11 `0xE3CE0` tag “ES”/handler `0x8A5CC`；Task2 入口 `0x89632` 门 `[0x3F5D2].bit0==0` 且 `[0x3FE6A].bits1|2==0` 调 reader1 `0x898AA`，`[0x3FE66]` 全镜像 1 读/2 写（两写者仅来自解析器 `0x89AD2` 查表），4 处 `sta_tsk(2,0)` 与整链纯底座 40 s×5 全 0；handler 仅 `0x20<=[0x3F4CA]<=0x3F` 调 `0x8A62E sta_tsk(9,0x302)`，与下游 `0xAEBAA` 有效索引 `1..0x20` 交集唯一 `mode==0x20`，且 `0x8A646` 经 `0x3F4C8+2` 派生写 `[0x3F4CA]=5`（勘误 R210/R213）；17 PASS；Task2 启动/协议帧真机源仍未证，P1 仍 OPEN |
| Task 6 `0x780` OR 生产者与槽预装（R237） | 9 处掩码含 `0x780` 的 `set_flg(4)` 写点分四类（`0xA93AE` 的 `0x80`/`0x400`、`0xA92E8` 的 `0x100`、三个一次性清槽回调的 `0x200`、醒后 `0xA8022`/`0xA8158` 的 `0x200`）；`0xA8022` 两调用点均在 `0xA7FC8` 返回后，非首次唤醒源。三槽预装在 `0xA7FC6` 前已完成且 40 s `stw` 末值常驻非零（`0xA93AE`/`0xA9560`/`0xA92E8`），排除槽未装/被清。`vec 0x25` ISR `0x080DDA` 与 `vec 0x11` ISR `0x0809F0` 均 0；`vec 0x3E` ISR `0x08129C` 命中 1 而两半段调用点 `0x812CC`/`0x812F0` 全 0：**细化勘误** Half A（`0x50` 门）调 `[0x3F0E0]`（动态装 `0xAE08A`），Half B（`0xA0` 门）才调 `[0x3F0E4]`（装 `0xA92E8`）；`[0xB1]` 观测 `{0x20..0x33}` 中 bit4/bit5 已置而 bit6/bit7 恒 0 | 诊断底座只读观测（R237 14 PASS；`D300_A_FRT_BE=0` 反事实 `0x8129C` 归零） | 三个独立外部触发源：`vec 0x25` 中断线、`vec 0x11` 中断线、`[0xB1]` 外部锁存位 bit6（Half A）/bit7（Half B） |
| `[0xB1]` bit6/bit7 与 `[0x6].bit2` | R151 证 `[0xB1]` bit6/bit7 固件只清不置（外部事件锁存）；R209/R211 全镜像精确掩码闭包 17 处 `bor*` 置位并集 `{0x01,0x02,0x10,0x20}`、0 处直接写、50 处 `band*`（4 处 `bandh #0xb` 清 bit6、46 处保留 bit6）确证 bit6 无固件置位者而 bit4 由 `0xAF470`/`0xE1BC8` 自然置位，且 bit4 首次置位晚于唯一 vec `0x3E` ISR ≈2.46e9 步；R209 的「31 处 bandh」已按 `insns-impl.c` 口径细化，精确定位 R208 vec `0x3E` 回调门阻塞在 bit6 与一次性 IRQ 时序；R193 证全镜像 `ldi:20 #0x6` 25 处中 24 处 `btst*` 只读、1 处纯函数参数、0 处置 `[0x6].bit2` | 外部写入位，诊断反事实 | 缺一手 FR60 低页寄存器表与真机对端，禁止臆断端口/新增无据器件 |


**关键取证摘要（R157–R203，按主题归并；一手细节见所附专题报告）**

- **B 侧 tick / KI#191（R180/R185/R196）**：R180 审计 B `vec 0x18` 与 ICR08 `0x448=0x12`（勘误：ISR `0x04047A dmovh dir9=0x27` 是写 `[0x4E]=0x1A` MMIO 应答，非「无应答」；补引 V54 `dev_tick18.py` 与 `-global fr-cpu.tick-every=N`）。R185 落地默认关 `D300_B_TICK48`（`0x48..0x4F` overlap RAM、固件写 `0x4E=0x1B` 武装、ISR `0x1A` 不影响周期、`lo&0x1B==0` 停表、自带 `qemu_register_reset`），9 PASS / 0 FAIL，不开合成 tick 即驱动 `0x040A44`、64 位计数与 `0x19EAA6 cmd09`（step 5,409,810）。R196 结合用户全量扫描锁定 FR 16-bit Reload Timer ch.0（`0x48`=TMRLR0=`0x80E8`/33000 唯一写且无读，`0x4E`=TMCSR0，启动区 6 处 `dmovh`、`0x04049E` 4 处 32 位调用、`0x0404AC` 0 调用者、`0x4F` 仅 1 处立即数引用）；**真实输入时钟/递增频率无法仅由固件推导，KI#191 保持 OPEN**，见 [`r180_b_vec18_icr08_source_audit.md`](results/analysis/r180_b_vec18_icr08_source_audit.md)、[`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)、[`r196_ki191_reload_timer_ch0_identity.md`](results/analysis/r196_ki191_reload_timer_ch0_identity.md)。
- **writer1 两层门与检查窗（R183/R184/R191/R197）**：RealOS `TWF_ORW=0x02` 为 OR 等待，全镜像 `wai_flg(10,0x4400,2)` 5 处为并列竞争等待者（非 R153 三投递分支）；`set_flg(10,0x4000)` 唯一 `0xAF648`、`set_flg(10,0x0400)` 为 `0xAF6AA`/`0xAF7B6`，两窗互斥从无 `0x4400` 同时置位。R184 新增默认关 `fr-cpu.reglog-on-pc3` 三 PC 同运行采样证 `[0x44C90].bit1` 无置位写者恒 0（`0xAF648` 3/3 自然满足而 `0xADEE8` 全 0）。R191 裁决 R153/R184：`0xAF376 0→2→0xAF432 2→0` 为稀疏自然脉冲但 8,094 次 `0xADEDA` 检查点 bit1 全 0、`0xAF648` 均早于脉冲；R153 13 次脉冲属强诊断底座产物。R197 在 `D300_B_TICK48=1`（去掉合成 tick）90 s × 2 + legacy 90 s × 2 下 11,413 次检查点窗重合恒 0，B 侧节拍未使脉冲前移，见 [`r183_writer1_flag10_4400_or_wait.md`](results/analysis/r183_writer1_flag10_4400_or_wait.md)、[`r184_writer1_gate_bit1_44c90_audit.md`](results/analysis/r184_writer1_gate_bit1_44c90_audit.md)、[`r191_writer1_3f3fe_bit1_pulse_window.md`](results/analysis/r191_writer1_3f3fe_bit1_pulse_window.md)、[`r197_writer1_btick48_pulse_window.md`](results/analysis/r197_writer1_btick48_pulse_window.md)。
- **门控闭包与两项静态勘误（R203）**：全镜像基本块地址寄存器跟踪闭合 `0xAF342` 四门字节与 `[0x44C90].bit1` 写者。① 勘误 R191：`0xAF342` 无直接 call/分支/立即数/函数指针引用，属 `0x8D38E ldi #0xAF30A` + `0x8D392 call @r12` 路径尾块，经 `0xAF362 bandh #7` 清 `[0x458DE].bit7` 并 `0xAF36E int #0x40` 调 `sys_set_flg(10,0x2000)` 后 `0xAF370 ret`，与 `0xAF372` 三调用点 `0xAF0BE/0xAF5D8/0xAF750` 无直接控制流；② 勘误 R184/R195：`[0x44C90].bit1` 存在 4 处真实固件置位点 `0xB6A4C/0xB6A5A/0xB6A72/0xB6AA8`（`0xB5846 call @r12=0xB6984` 内，`0xB57F8` 以 `r9=0x44C90` 在 `0xB5848 btstl #2` 消费），R195 的 `+0x60` 字节窗口漏扫间接 callee；③ `[0x3F767]` 有固件位写/清零与 `0x8CD14 stb`，非纯外部锁存位；④ 75 s × 4 `D300_B_TICK48=1` 底座下 `0xB6A4C`/`0xB5848`/`0xAF342` 三门控路径全 0 命中、`[0x44C90].bit1` 置位 0 次而 `0xAE564` 活跃清零 2,474 次，2,556+2,542 次 `0xADEDA` 检查点与 1 次 `0xAF376` 自然脉冲仍错开，见 [`r203_writer1_gate_closure_errata.md`](results/analysis/r203_writer1_gate_closure_errata.md)。
- **安装后 UART1 RX（R178/R188/R195）**：`serve_u1()` 仅在 `t_acc+1.0..2.2 s` 固定发 7 对 `55 57`（14 B）且从不 `recv()`；`D300_A_UART_TX_LOG=1` 下 A UART1（`0x00080`）60 s × 2 TDR 写 **0 笔**，排除「A 自发 TX→对端应答」自闭环。R195 反汇编证 `0x8ED40` 仅清 `[0x82]/[0x83]/[0x8F]` 并 `call 0x8EC34(0x12,0x8ECCC)` 启动 0x590 消抖定时器，`0x8ECCC` 清槽并 `set_flg(7,0x2000)`；全程 0 读 RDR、无字节状态机，`0x55 0x57` 非协议帧；`0x8EC6C` 链受 `[0x3FF5F]==8` 门控无法在首次等待前救场，**R214 勘误**：vec `0x23` 自然到达 7 次、槽 `[0x3F074]` 常驻 `0xA6938`，缺口为 `/install` 链 `0x8C50C(r8!=0,[r10]==8)` / `0x8EB48 wai_flg(2,0x4000,3)` 未激活，见 [`r178_flag6_80_vs_flag7_2000_task4_gate.md`](results/analysis/r178_flag6_80_vs_flag7_2000_task4_gate.md)、[`r188_uart1_natural_source_closure.md`](results/analysis/r188_uart1_natural_source_closure.md)、[`r195_uart1_rx_callback_protocol.md`](results/analysis/r195_uart1_rx_callback_protocol.md)。
- **Task6 / `0x560..0x567` 串行主控窗口（R182/R189）**：开机 `0xA8218..0xA822A` 同装 vec `0x25` 槽 `0x3F07C=0xA93AE` 与 vec `0x11` 槽 `0x3F020=0xA9560`；`0xA93AE` 须 `[0x560].bit3=1` 才置 bit7 并 `set_flg(4,0x400)`，40 s × 2 仅开机 `0xA822E` 写 `0x80`、0 笔 bit3、vec `0x25` ISR 0 命中；`0xA9560` 为标准逐字节 TX/RX 主控状态机（写 `[0x566]`/`0x00FF` 哑字节）。`0x560..0x567` 不是普通软件 RAM，但与 `0x580`/`0x590` 相邻的 MMIO 窗口当前 QEMU A 模型未建，真机对端身份与 `[0x560].bit3` 语义仍未证，见 [`r182_a_560_bit3_vec25_gate.md`](results/analysis/r182_a_560_bit3_vec25_gate.md)、[`r189_a_vec25_560_bit3_contract.md`](results/analysis/r189_a_vec25_560_bit3_contract.md)。
- **flag6 0x80 与 Task4 中间门（R173–R178/R181）**：`[0x456D7]=stacd & 0x0F` 四路分派（`4→0x80`、`0xB→0x40`、`1→0x100`、`2→0x20`），`0x0AC9AA sta_tsk(7,0x24)` 自然武装 `0xAA160 set_flg(6,0x80)`；`clr_flg` 是保留掩码（`flg & clrptn`），`0xAC942` 唯一清 `flag6 0x80` 且同运行双 PC 采样（`reglog-on-pc2`）证清除先于重武装；`flag6 0x1000` 生产者 `0x08144E`/`0x0AA1EA`，`0xAC930` 的 `btsth` 掩码 `0x10/0x20/0x80`、`[0x3FAF0/1]`/`[0x3F7A1]` 恒 0 非硬件锁存。详见 [`r173_task7_flag6_80_stacd_gate.md`](results/analysis/r173_task7_flag6_80_stacd_gate.md)、[`r176_flag6_80_clear_rearm_pulse.md`](results/analysis/r176_flag6_80_clear_rearm_pulse.md)、[`r178_flag6_80_vs_flag7_2000_task4_gate.md`](results/analysis/r178_flag6_80_vs_flag7_2000_task4_gate.md)、[`r181_flag6_80_same_run_rearm.md`](results/analysis/r181_flag6_80_same_run_rearm.md)。
- **Task1 早期链与已校准结论（R137–R170/R194）**：A↔B 为 1 字节全双工 SPI；方案 B 自然走到 `cmd 07/05` 置 `flag9 0x1000`（R147），cmd09 置 `flag9 0x800`（R148），R194 闭合 `flag9 0x100` 自然写者 `0x82F12`；G6 自然写者 `0xAF6B6`（R170）。`[0x41A66..0x41A68]` 在 `0x82572` 处与 `0xAA` 三字节比较以分 `flag9 0x2000/0x4000`，自然写 `0x31×3` 是 B 真实 C01 版本回复 `"111"`（Ver.1.11，`decode_c01_payload`/`miso_fifo`），走 `0x825C6` 属预期行为，**非 P1 阻塞、不得硬塞 `0xAA AA AA`**（R192 + 勘误）。
- **外部写入位 `[0x6].bit2` 与 `[0xB1]`（R151/R193）**：`0x8E646 btstl u4=4` 与 `0x8E694/0x8E848 btsth u4=8` 双门仅 `(bit2=1,bit7=0)` 放行 `[0x3FDF6]` 源块拷贝；全镜像 `#0x6` 25 处引用 0 处置 bit2，动态仅写 `0x0`/`0x2`（bit1 正对照），归入外部/硬件写入位。详见 [`r193_6_bit2_3f7c9_gate.md`](results/analysis/r193_6_bit2_3f7c9_gate.md)。
- **Task2 开机回调分派闭包（R223/R230）**：`0xAD144`（开机 `0x81516`）装 20 项 `[0x3F15C+k*4]` （k=7→`0x880AC`、k=8→`0x9EBE0`→`0x880CA`→`0x880FA`、k=9→`0x89A26`→`0x89A5C`）；`0xAD112`（`0xACC9C`）按 `idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`→`fn=[0x3F15C+k*4]` 分派，回调槽为一次性消费（`0x82300`/`0x825C4` 清 `[0x3F160]`）；纯底座 40 s 11 次自然分派 k∈{0,1,2,3,4,18,19}、k=7/8/9 0 次，4 处 `sta_tsk(2,0)` 全 0；`0x8199A`（`0x81998` 为 `ret:d` 延迟槽）由 `0x8136C`/`0x813B4` 调用且受 `[0x3F0EA].bit3` 门控，`0x89BD4∈0x89B60` 与 `0x89BEA` 经 `[0x3F048]` 属 Task2 自引用，见 [`r223_task2_sta_dispatch_closure.md`](results/analysis/r223_task2_sta_dispatch_closure.md)。**R230 闭合 `[0x41A5E]` 上游写者与 UART3 RX 帧直连链**：全镜像恰 4 处 `stb` 写者 `0xACC4E`/`0xACED8`（常量 0，后者 40 s 0 命中）、`0xACEE6`（拷贝 `[0x41A5D]`）、`0xACEEE`（拷贝 `[0x41A5C]`），无 `dmov*`/位操作；`[0x41A5D]` 唯一写者 `0xACE90` 经 `0xACE86 ldi:20 #0x41952,r12` + `0xACE8A ldub` 直取 UART3 RX 帧首字节（R226 `0x0AD2A8`/`0xAD2B0`），`[0x41A5C]` 3 处常量地址写者 + 开机清零 `0x80518`；动态 `stw 0x41A5B..0x41A64` 见 `[0x41A5E]` 27 笔写入全落静态写者，`idx∈{1,2,5,7,9,11,16,18,41,69}` 与 k=7/8/9 的 12 个 idx 集合 `{13,14,31,115,120,159,214,215,216,217,218,219}` 无交（勘误 R25「写者仅 `0x0ACC4E/0x0ACED8`」），见 [`r230_41a5e_idx_writer_closure.md`](results/analysis/r230_41a5e_idx_writer_closure.md)。
- **已勘误/作废的旧口径（勿再沿用）**：R180「B ISR 无 MMIO 应答」、R189「`0x560` 普通 RAM」、R192「缺失外部 `0xAA AA AA` 帧头」、R153「flag10 三投递分支 / AND 共存」、R191「`0xAF342` 门控 `0xAF372`」、R184/R195「`[0x44C90].bit1` 全镜像无固件写者」（均见 R203 勘误）、R170「`0xAF6B6` 为 G6 `flag1 0x4000` 自然写者」（R219 勘误：唯一入口 `0x8062E` 被 `r10=0x3F404` 常量地址位7测试恒挡）、R219「`0xADFC2` 受 `wai_flg(4,0x4,2)` 门控」（R220 精确化：`0xADF80` 常量 `0x3F0EA` 恒跳过该等待）、R220「vec `0x19` 自然 78 次」（R221 勘误：全部来自桥接默认 `D300_A_RLT50=1`/500 ms 合成周期中断，关模型后归零，`0xAD430` 无自然 vec `0x19` 源）、R188/R195「`/install 0x8EC2A` 后缺自然 vec `0x23` 事件」与 R202 ICR 地址 `[0x442]`（R214 勘误：vec `0x23` 自然 7 次、真实缺口为 `/install` 改写链；vec `0x11` ICR 为 `[0x441]`）、R152/R139/R140/R141/R142 早期阻塞归因均已按后续一手证据更正；`0x3FAF0/1`、`[0x3F7A0/1]` 非硬件锁存；D700 官方固件为明文而非密文；“覆盖率 0.144%”已作废；R218 勘误 R210/R213「`[0x3F4CA]` 0 处固件写」（实有 `0x3F4C8+2` 派生写 `0x8A646=5`）与 R44「`0xE3C5C` 51 项」（实为 53 项）。

**当前可直接选点的 P1 子项**：① Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 在真机/纯底座下的自然写入源（R219 闭合 3 处 `sys_set_flg(1,0x4000)` 纯底座全 0 并勘误 R170；R220/R221：`0xADFC2` 由常量 `0x3F0EA` 跳过 `wai_flg(4,0x4,2)`，共享槽 `[0x3F040]` 中 `0xAD430` 与 vec `0x19` 窗口互斥，而该 vec `0x19` 完全来自桥接默认诊断 RLT50（500 ms），无自然源；R217 闭合 G6→`0x8C712` 是 `/install` 链唯一可通过 `stacd` 门的通道，R214/R216/R217/R219/R220/R221）；R229 补齐 A UART0 `D300_A_UART0_IRQ=1`→vec `0x1B` 接线后，外部 `"SS"` 可触发 ISR `0x080BD4`，但 `[0x3F048]` 仍为开机回调 `0x88A96`，`0x899A0` 装配 `0x89B60` 上游未证）；② A 侧 `[0x560].bit3` 与 A-vec `0x25` 的自然来源/对端器件（R189）；③ writer1 上游检查门 `[0x44C92].bit7`/`[0x3F3FE].bit1` 的自然解锁与 Task 9 模式分派两道外部门（R215 已闭合 `sel==3` 固件侧唯一武装链 `0xE3CE4→0x8A5CC→0x8A62E sta_tsk(9,0x302)→0xAD74E`，R218 已闭合 `0xE3CE4` 分派器静态激活链（表 53 项、Task2 门、`[0x3FE66]` 1 读 2 写、4 处 `sta_tsk(2,0)` 纯底座全 0），并勘误 `[0x3F4CA]` 存在派生固件写者 `0x8A646=5`、handler 与下游有效 mode 交集唯一 `0x20`；R223 已闭合 4 处 `sta_tsk(2,0)` 的开机回调分派器 `[0x3F15C]`/`0xE6908`/`[0x41A5E]`（k=7/8/9 0 次），下一步追 `[0x41A5E]` 的自然写者与 `0xACC9C` 上游请求来源及两解析器协议帧真机上游，R210/R213/R218/R222/R223；R205 证 `0xB57F8` 三重门非阻塞且两调用者在等待下游、仅 `0xAF750` 稀疏自然可达；R224 闭合第三写者 `0xB6664` 与 `[0x458F0].bit7` 唯一静态置位点 `0xB6560`（`0xB5F2C`）上游，纯底座全 0；R207 证 flag10 `0x4400` 两窗均自然满足而 `0xADEE8` 0 命中，排除等待本身）；④ KI#191 真机 0x68000110 递增频率以校准 `D300_B_TICK48_PERIOD_US`（R196）；⑤ A-vec `0x11` 外设请求线（R201/R202）；⑥ `[0xB1].bit6` 外部锁存位的真机源，并须与 vec `0x3E` 一次性 FRT IRQ 时序一起考虑（R209/R211：bit6 全镜像 0 置位、仅 4 处 `bandh #0xb` 清零，bit4 自然置位 `0xAF470` 晚于唯一 ISR ≈2.46e9 步，故仅补 bit6 不足以打通）。另见 §一.2/§一.3 按键与辅助 DMA 的 P1 边界。

**一手报告入口**：见 [`results/analysis/README.md`](results/analysis/README.md) 主题索引与 [`docs/progress-log.md`](docs/progress-log.md) 逐轮记录；关键链另见 [`r170_dma208_delay_writer1_phase.md`](results/analysis/r170_dma208_delay_writer1_phase.md)、[`r159_flag7_2000_late_uart1_unlock.md`](results/analysis/r159_flag7_2000_late_uart1_unlock.md)、[`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)、[`code_review_r185_all.md`](results/analysis/code_review_r185_all.md)。


### 2. `[OPEN]` 物理按键到菜单导航仍阻塞（P1）

- 物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 `DEE1/DEA4` 逐键复算一致；
  按 OK（线 `0x02`）得 `DEA4=0x04000000`；但事件环状态机 `0x137ED4`/`0x1382BE`、入队
  `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、
  `C=0`、FB0 全零 md5 不变；按 OK 仍无界面变化（matrix 84/84、nav2 15/15 回归不变）。
- `sem14` 对象存在但无等待者（boot `0x408F4` 已建，空等待队列、count=0）；任务 7
  `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码而非栈数据。
- **即时闸门**：状态机 A 入口两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)；运行期
  T19(TCB `0x68000454`)、T22(TCB `0x680004D8`) 的 `TCB+8` 均为 `0x00000010`（dormant），
  挡住状态机 A。四个门控字节 `C61C/D4DC/5AAE/705A` 在启动与按键期间无非零写；Round 137 进一步确认 705A 全镜像 10 处 `ldi:32` 引用（5 处直接字节写全清 0，另 5 处只读），方案 B 38 s `stw` 仅开机 `0x40384` 4B 零写，相邻 7059 写者 `0x1FC94A` 与 `0x242CB6` 的 `[r10]=0x9F595AAC` 均不写 705A。
- 逐轮明细（R18–R30 全表/收帧链/tid8/dev700/A106B/锚块，及后续 dev700 派发复核）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §B；专题报告见 [`key_physical_nav.md`](results/analysis/key_physical_nav.md)、[`r23_dev700.md`](results/analysis/r23_dev700.md)、[`r22_key_flag12.md`](results/analysis/r22_key_flag12.md) 等。

### 3. `[OPEN]` 辅助 DMA 通道只有设备级/模型级验证，运行期未自然驱动（P1）

- `d300_lcd.c` 辅助 DMA 块已补真实固件写序列：aux3 `+0x06` bit `0x8000` 武装 + `+0x02`
  bit `0x4000` GO（`0x4020/0x40A0`）触发；aux1/aux2 `+0x02` `0x4000/0x4004` 触发；保留
  `+0x00` 非 0 写回退（仅旧探针兼容）。
- 回归：`probe_aux_dma_writers.py` **13 PASS + 2 INFO**、`probe_aux_dma_semantics.py`
  **9 PASS + 10 INFO**、`probe_vec25_delay_dma.py` **56 PASS**；R2 自然路径
  `probe_aux_dma_round2.py` **5 PASS + 21 INFO**（12 条链 PC reglog 0/12）。
- **静态可达性（R2，`tools/reach.py --to`，28 任务根）**：aux3 链 5 PC 对全部任务根静态不可达；
  aux1/2 链经任务 2（`0x1200AC`）与任务 4（`0x126454`）函数级可达，`0x14DDE6` 不可达。
- **自然触发尝试**：boot+CF、配方 A（事件 `0x00400000`）、配方 B（事件 `0x00080000`）三场景，
  辅助块 Wa 日志只有启动期零写者留痕，无武装位/GO 命令写；描述符 RAM
  `0x9E6C4900..+0x22100` 非零字 0 条。
- 逐轮明细（R18–R30 描述符/命令字/回调表/维度表/门控对象与跨机型对照）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §C；专题报告见 [`aux_dma_semantics.md`](results/analysis/aux_dma_semantics.md)、[`r21_aux_desc3.md`](results/analysis/r21_aux_desc3.md)、[`r30_aux_obj_release.md`](results/analysis/r30_aux_obj_release.md) 等。

按器件分组的当前边界（均默认关、不污染 35/35 黄金路径；完整逐轮手册对照与探针日志见专题报告与 [`docs/progress-log.md`](docs/progress-log.md)）：

- **串口 / SER50 / UART（FR60 MB91460、FR80 MB91610 Ch.24，AN99218）**：`D300_SER50_BAUD=1` 模型级位时序（8/8 PASS）；`D300_A_UART_BGR_TIMING=1`/`D300_A_UART_CLK_HZ` 依 `b=Φ/(v+1)` 驱动 RX/TX 帧时长（10 PASS）。默认关纯函数规格层包括：`D300_A_UART_ORE=1`（SSR ORE/REC 误码清除，22 PASS）、`D300_A_UART_TX=1`（TDRE/TBI，20 PASS）、`D300_A_UART_FRAME_FMT=1`（ESCR/SMR 帧格式，21 PASS）、`D300_A_UART_FCR_CTRL=1`（FCR0/FCR1 FIFO 选择与清零，21 PASS）、SMR 工作模式/时钟/位序（R81）、`FCR1:FRIIE` 8 时钟空闲检测（R82）、`FCR0:FSET/FLD/FLST` 发送 FIFO 重传（R83）、逐位 TX/RX NRZ 波形与 PE/FRE 误码检测（R84/85，R190 增默认关 `D300_A_UART_WAVE_TIMING=1` 虚拟时钟定时引擎 27 PASS；R199 增默认关 `D300_A_UART_RX_TIMING=1` RX 逐位中点采样定时引擎 23 PASS；R206 增默认关 `D300_A_UART_RX_LINE=1` 连续异步 RX 线路/起始边沿/毛刺与时钟容差诊断模型 29 PASS，含 13 条自检与 `_CLK_PPM`）；R212 增默认关 `D300_A_UART_TXFIFO_BIND=1` TX FIFO 逐字节与移位寄存器电平绑定诊断模型 34 PASS，含 11 条自检与 enqueue/shift/flush 重放）、SCR 控制位与中断聚合（R86）、mode2 位串行移位与 SCKE/SOE/BDS 门控（R102）。B 侧 SER50 93 处 `0x50000000..0x50000020`/`0x50000100..0x50000110` 引用无标准异步波特率分频证据，`D300_SER50_BAUD_HZ` 保持显式模型旋钮；`D300_SER50_STS104_IRQ=1` + `_EDGE_BIT`/`_EDGE_MS`/`_LVL` 仅为 STUB 刺激，不声称自然事件源。**仍开放**：真机 Φ 未测定、未做硅级测定，异步/反相/奇偶/5–7 位帧等自然路径未覆盖，稀疏边沿下看门狗可误报；R190/R199/R206/R212 仅覆盖虚拟时钟采样/移位定时、诊断级连续线路与 TX FIFO 字节—移位电平绑定模型（R206 收窄 RX 连续异步线路/起始边沿/噪声/时钟容差边界，R212 收窄 TX FIFO 逐字节与移位寄存器电平/虚拟时钟帧长边界；均不接管数据路径/IRQ、不驱动真实引脚），真机硅级电压/停止位电气时序仍开放；R233 已补默认关 `D300_A_UART_RXFIFO_OVF=1` 接收 FIFO 多字节排队/满 64B 溢出 ORE/REC 清除规格层模型（不接管 IRQ/数据路径）。入口：[`r68_uart_bgr_timing.md`](results/analysis/r68_uart_bgr_timing.md)、[`r80_uart_fcr_ctrl.md`](results/analysis/r80_uart_fcr_ctrl.md)、[`r190_uart_wave_timing.md`](results/analysis/r190_uart_wave_timing.md)、[`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md)、[`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md)、[`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md)、[`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md)、[`ser50_baud_timing.md`](results/analysis/ser50_baud_timing.md)。
- **ICR / ICU / DIM / TBR（FR60 MB91460 Ch.6/24/27，AN205263/AN205265）**：`D300_ICR=1` 落地 `0x440..0x47F` ICR00–ICR63（`max(raw&0x1F,16)` 钳位、写 `0x0F→0x10`、复位 `0x1F` 禁用，22 PASS）；`D300_ICU_ICR_LEVELS=1` 由 ICR 动态覆盖 `fr_request_irq` 级别（21 PASS），R171 将改写时挂起请求重仲裁纯函数化为 `d300_icr_rearb_action()` 并增 `D300_ICU_ICR_REARB_LOG`/`_SELFTEST`（16 PASS）。`D300_A_DIM=1` 把 `0x44` DICR bit0 DLYI 与 `0x0C03 IOS[0]` 锚定为 Delayed Interrupt Module（23 PASS），`D300_A_DIM_IOS=1` 复现 `ICR47=0x1E`→vec `0x3F` level 30，`D300_A_DIM_SELFTEST=1` 12 条样例；`D300_A_DIM_ALIAS38=1` 增 `0x38` 别名（12 PASS）；`D300_A_DIM_ICR_LINK=1`/`_LINK_SELFTEST=1` 将 `IOS[0]` 与 ICR vec `0x3F` 交叉联动（26 PASS）。`D300_TBR_VEC=1`/`_FIXED=1` 实现 `vctadr = TBR + (3FC_H − 4×vct)`（25 PASS；B TBR=`0xEFC00` 固化，不套用 vec #0/#1 固定规则）。**仍开放**：`IOS[0]` 真机置位源、多源同周期竞争、独立 DIM 延迟队列、真机硅级测定。入口：[`r73_icr.md`](results/analysis/r73_icr.md)、[`r75_icu_levels.md`](results/analysis/r75_icu_levels.md)、[`r74_dim.md`](results/analysis/r74_dim.md)、[`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)、[`r76_tbr_vectors.md`](results/analysis/r76_tbr_vectors.md)。
- **BSM / RLT50 / 显示与 EXPEED**：`D300_A_BSM=1` 把 `0x3F0/3F4/3F8` 锚定为 BSD0/BSD1/BSDC 优先级编码器（`clz32` 口径，16 PASS；与 `D300_A_DISPATCH` 互斥，`D300_A_BSM_SELFTEST=1` 13 条样例）；`D300_A_RLT50_*` 依 FR80 Hardware Manual 落地 TMCSR 位定义与 CSL 分频。**仍开放**：BSM 字节视图口径与 BSDC 逐条样例、RLT50 真机分频/硅级测定、客户机启动期未自然访问 `0x3F0..0x3FF`。`D300_DISP_DONE_DELAY_US`/`D300_DISP_DMA_DELAY_US`、CTR5C 1 ms/200 us 节拍、`0x70000000` EXPEED 段均为近似模型，真机芯片内部状态机/像素管线未做硅级建模。
- **Flash 型号**：固件仅核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；Spansion profile 为默认关可配置假设；R169 增默认关 SST39VF6401B Device ID `0x236D` 模型 `D300_FLASH_SST_ID_6401B=1`（10 PASS，`probe_flash_model.py` 98/98 零回归）。
- **A 侧低页器件默认关开关汇总**（验收与探针入口）：`D300_A_D592`（`0x590`）、`D300_A_D582`（`0x580..0x58F` / vec `0x1D`，含 `D300_A_D582_LOG_QUIET=1`）、`D300_A_DMA208`（`0x208` / vec `0x21`，含 `D300_A_DMA208_DELAY_US`）、`D300_A_DIM`、`D300_ICR`、`D300_B_TICK48`、`D300_A_TICK2`（含 `D300_TIMER2_VEC`/`D300_TIMER2_LVL` 反事实向量与级别）、`D300_TIMER_TICK`、`D300_CF`、`D300_TICK_INJECT`、`evtat-set`。完整变量名与默认值以 [`qemu-fr/docs/device-env-vars.md`](qemu-fr/docs/device-env-vars.md) 为准，边界清点见 [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)。


### 5. `[OPEN]` Flash/升级链路剩余的验证边界（P2）

- 已覆盖：整颗 8MB flash 模型、无替身整体 `0x17AC50` 升级、SST/Spansion profile、故障/掉电/
  负路径（全流程 12/12、Spansion 15/15、Spansion ac50 28/28、SST/Spansion faults 均 5/5、
  negative 80/80、Flash 98/98；已全部恢复为硬断言）。
- **已定位的 Spansion 故障回归根因**：`probe_fw_update_faults.py` 原默认 `timeout_s=25.0`
  偏短，7MB 编程尾声被截断，表现为停在 `0x9F58C27C` 的“偶发失败”；叠加 `d300_flash.c`
  的 JEDEC DQ7# 取反修复与覆写前恢复保护，`timeout_s` 调至 60s 后连续 2 轮 5/5 PASS（`RC=0`，
  `pc=0x9f58bf88`，`warns=0`）。SST 默认 5/5、Flash 98/98、长忙 13/13 均通过。
- **R2 补充**：失败路径有限重试、`svc -8/-7` 为临界区锁/解锁非错误码；上 1MB 记录区全 0xFF、
  无旧固件整份回拷（`probe_fw_failure_rollback.py` 6/6）；长忙 0.5s/60us 按虚拟时钟到期落盘
  （`probe_flash_longbusy.py` 13/13）；CIS tuple 0x22 默认关替身（d442 正/负对照 28/28）。
- **仍未验证（保留 OPEN）**：① 真机 CF 卡是否含 `0x22` tuple 未做硬件读取；② 真机失败后
  错误记录区/坏块表/UI 上报与固件回滚逻辑未建模（“不写记录区、不回拷”目前仅模型侧断言）；
  ③ 64s 级整片擦除端到端未跑。
- 详见 [`flash_upgrade_round2.md`](results/analysis/flash_upgrade_round2.md)、
  [`spansion_fw_update_faults.md`](results/analysis/spansion_fw_update_faults.md)、
  [`d442_event22_chain.md`](results/analysis/d442_event22_chain.md)。

### 6. `[OPEN]` RealOS 自然启动仍未覆盖全部任务/路径（P2）

- 推荐自然启动组合为 **18/29 任务**运行（17 等待态 + 空闲 Task 29）。
  `probe_natural_boot_tasks.py` **9 PASS / 0 FAIL / 1 INFO**。
- `alive=18`：任务 1,2,3,4,5,6,7,9,10,11,16,17,20,21,26,27,28,29；`dormant=11`（入口命中 0）：
  **8,12,13,14,15,18,19,22,23,24,25**。
- 等待态阻塞对象：flag6 族 T4/T6/T9/T10/T11/T27/T28；flag3 T5/T17/T26；flag5 T3、flag8 T1、
  flag12 T7、flag17 T16、flag14 T20；信号量 T2=sem21、T21=sem24。
- **两条模型缺口（代码级证据）**：① flag6 显示/采集族无生产者：全 ROM 实扫
  `sys_set_flg(6, ...)` 共 68 处，自然启动均未命中；置位 flag6 的 ISR `0x1E/0x1F/0x27`
  自然启动 0 受理。② 显示队列生产端缺失：T24 活动队列唯一入队站点 `0x198B88` 0 命中；
  vec `0x2B/0x37/0x38` 全 0 受理。
- **SER50 `0x50000104` bit4/bit5 边沿模型**：默认关 `D300_SER50_STS104_IRQ=1`（配
  `_EDGE_BIT`/`_EDGE_MS`/`_LVL`）实现 bit4/bit5 上升沿请求 vec `0x1E/0x1F`、下降沿撤销；
  `probe_r4_ser50_edge.py` 15 PASS、`probe_r5_ser50_bit3.py` 9 PASS（`EDGE_MS=151` 避开 tick
  整点，避免同级抢占假阴性；C=`0x08`、D=`0x04`）。**边界**：STUB 刺激不是自然事件；
  `C61C` bit5/7、`0x9F58C747`、`0x9F58C610` 未由器件侧写出，不声称 flag6 已置位或任务已唤醒。
- **dormant 启动站点已定位**：T8=`0x170866`、T18=`0x17306A`、T19=`0x1963AE`、T22=`0x242B92`、
  T23=`0x1F4E32/0x1F51FA/0x1F5468`、T24=`0x1985B2`、T25=`0x19600E`；T12–T15 由表驱动启动器
  `0x130B2C` 批量拉起（`0x1BD070=[12,13]`、`0x1BD068=[14,15]`）。历史 V90–V104 的 frbox
  任务图谱/表驱动启动结论在归档中；QEMU 侧仍需逐个用真实外设事件打通，不能用“门控字节可见/
  探针可达”代替自然事件链验证。
- 详见 [`natural_boot_tasks_round2.md`](results/analysis/natural_boot_tasks_round2.md)、
  [`r3_dormant_sites.md`](results/analysis/r3_dormant_sites.md)、
  [`r3_b_flag6.md`](results/analysis/r3_b_flag6.md)、
  [`r4_ser50_edge.md`](results/analysis/r4_ser50_edge.md)、
  [`r5_ser50_bit3.md`](results/analysis/r5_ser50_bit3.md)。

### 7. `[BOUNDARY]` 测试夹具、替身与观测口径（不冒充规格证明）

- **共模契约**：Oracle↔QEMU 的 35/35 逐位一致包含历史上两侧一起修到同一手册口径的设备细节
  （如 `PrioEncoder`、`dev_serial` SSR），只能说明一致，不等于独立规格证据；独立证据以手册
  定向测试与带反向对照的器件 gate 为准。
- **替身/夹具**：`D300_FW_PEER`/`D300_FW_DEV`/`D300_DEV5C`、`D300_CF_CIS22`、
  `D300_DUAL60_STATUS`、`D300_EVT`、`D300_CTR5C_SOCK`、`D300_DISP_DONE_IRQ`、
  `D300_DISP_DONE_DELAY_US`、`D300_SER50_BAUD*`、`D300_A_D592`/`D300_A_D582`、`D300_A_TICK2`、
  `D300_A_XFER524`/`D300_A_XFER534` 等均为可配置夹具/模型入口；`evtat-set`、`D300_TIMER_TICK`、
  `D300_TICK_INJECT` 等是测试桩。完整环境变量/桩入口清点见
  `results/analysis/artifacts/boundary_audit_round2.json` 与
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)；未文档化项以
  `tools/audit_boundaries.py` 为准（当前实测 `env_total=670`/`device_vars=296`/`undocumented_device=32`，其中早期既有未文档化探针 `D300_R5_EXTRA_SCEN` 仍计入）。这些夹具在结论中仍一律带条件限定，不计入独立规格证据。
  当前 `audit_assertions.py` 覆盖 **394 个已提交探针**（0 FAIL / 76 条既有 WARN）；逐轮审计计数枚举（R23–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **394 个已提交 `.py` 探针 PASS，0 FAIL / 76 条既有 WARN**，
  WARN 为清理/轮询/误报等待复核）；`audit_assertions_selftest.py` 以 13 条坏样例 + 7 条合法样例做
  负/正对照；不得再以恒真记录充数。
- **屏幕证据**：180 个上下文/画廊像素用于回归与展示，不代表固件全部约 7MB 代码路径已覆盖；
  早期“覆盖率 0.144%”是 frbox 20M 步采样，已作废且不可作为当前度量。
- **模型自证与替身**：`+0x00` 旧辅助 DMA 触发、CTR5C 整帧/逐字节人工注入帧、`d300_ab_bridge.py` 的 `[CODEC/SKELETON]`、`D300_A_TICK2` vec 0x3F 坏槽跑飞路径都不是自然固件往返/自然事件证明；`D300_A_AF`/`D300_A_XFER524`/`D300_A_XFER534`/`D300_B_DEV700`/`D300_A_RLT50`/`D300_B_STAT6500`/`D300_A_IPC_RESP_FIRST`/`D300_A_IPC_RESP_LOG`/`D300_A_RLT_CSR` 等均为默认关的模式近似/观测替身或诊断激励，须在结论中带条件限定，不充自然启动或真机证明。R50–R65 中改 C/H 的轮次仅涉及默认关开关（R50 `D300_A_UART3_TX_ANY_RX`、R62 `D300_A_IPC_RESP_FIRST`、R64 `D300_A_IPC_RESP_LOG`）并重编验证默认路径逐位一致；其余轮次未改 C/H、默认路径零改动。逐轮诊断激励与替身清单（R18–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。

### 8. `[WONTFIX]` 范围外/结构性限制

- 只针对 Nikon D300（A/B 两段 FR 芯片）；其他机型/镜头/EXPEED 真机行为不保证。
- D700 官方 v1.01/v1.02 固件是**明文**大端 FR 固件（不是密文），已补充归档到
  `D300-64GB-FAT32-analysis` 的 `firmware/` 目录并完成 64 GB FAT32 前后版本对比；旧台账
  “D700 固件解不出来/仍是密文”的结论已作废（仅 D300S 官方包是 XOR 容器）。
- 不提供版权固件分发许可保证；`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与
  回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 不承诺周期精确/硅级时序；所有外设延迟、引脚电气特性、模拟成像链路均未完整建模。
- Round 2 边界核对：§一.8 四条均未发现代码/文档越界承诺；旧 D700 密文/覆盖率 0.144%/QEMU
  跑不了等过期声明只存在于历史归档或已校准说明中（详见
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)）。

---

## 二、关键历史结论索引（已修复/已校准，详情见归档）

| 主题 | 当前结论 | 当前证据 |
|---|---|---|
| 运行时迁移 | 早期 NikonEmulator 5 处上游补丁与 frbox 线均已退场；QEMU `qemu-fr` 是唯一运行时 | `README.md`、归档 |
| D700 固件 | 官方 v1.01/v1.02 为明文 FR（非密文）；已归档于 `D300-64GB-FAT32-analysis/firmware/`，用于 64 GB FAT32 before/after 静态对比 | [`D300-64GB-FAT32-analysis`](https://github.com/Pinksert/D300-64GB-FAT32-analysis/tree/main/firmware) |
| 指令语义 | 168/168 编码、A/B 黄金快照 35/35、检查点 13/13 | `README.md`、`gate_all.sh` |
| UI/帧缓冲 | 已映射 VRAM/FB0 并导出 180 个真实屏幕；旧“像素未接上”作废 | `ui_framebuffer.md`、`ui_gallery.html` |
| CF/Flash/升级 | 整颗 8MB 模型 + 真实 `0x17AC50`/记录区/主升级闭环；Spansion profile 可用（默认关） | `fw_update_ac50_context.md`、`spansion_*.md`、`cf-fw-update-chain.md` |
| 显示/DMA 自然入口 | vec 0x25/0x27、屏 261 回调、延迟/忙中重装/reset 已回归 | `ac50_vec25_natural_entry.md`、`vec25_delay_aux_screen261.md` |
| 按键矩阵 | 7 根输入线 + mode2 + ROM 键码表 84/84；收敛到 T19/T22 dormant、T7 flag12 闸门与 `0x40070000` 缺口，自然导航仍阻塞（见 §1.2） | `key_matrix_full.md`、`key_physical_nav*.md`、`r23_dev700.md` |
| B-CPU IPC/EVT | CTR5C 整帧/逐字节 RX/TX、EVT `0x60/0x61`、11 字节帧与消息目录 0 unknown 已回归；自然全链仍需外设事件源（见 §1.1） | `ctr5c_ipc_byte_mode.md`、`d300_ab_ipc_static_audit.md`、`r98_ipc_msgcat.md` |
| A 侧 Task1 调度链 | R18 放行 `XFER524/534`；R19–R67 定位到 G1/G2/G3 `wai_flg` 与回调表；R123–R137 已推进到方案 B G2 自然放行、状态 0 宿主 `0x081400` 阻塞，最新缺口见 §1.1 | `r19_task1_after534.md`、`r66_task1_flag9_gates.md`、`r123_b2a_frame_align.md`、`r137_cmd09_enqueue_705a.md`、`r136_task1_state_activation.md` |
| Task6 flag4/回调槽 | `[0x560]` bit3 无固件/模型写者、低 4K 候选端口仍无旁证；证据不足不落默认关器件，自然事件源缺口见 §1.1 | `r18_flag4_source.md`、`r22_flag4_560.md`、`r65_task1_flag4_bit3.md` |
| 辅助 DMA | 三块窗口/状态位/W1C/vec27 与 aux3/aux1/2 写序列已建模；运行期自然驱动未闭环（见 §1.3） | `aux_dma_semantics.md`、`r21_aux_desc3.md`、`r30_aux_obj_release.md` |
| 物理按键自然基线 | R19–R25 收敛到 tid8 dormant、`0x40070000` 最小模型缺口、A106B 仅 0/1 直接写者；见 §1.2 | `r23_dev700.md`、`r23_a106b.md`、`r22_key_flag12.md` |
| 串口位时序 | SER50 默认关的模型级位时序层（边沿/计数/虚拟时间戳/停滞锁存），8/8 PASS；非自主逐位波形（见 §1.4） | `ser50_baud_timing.md` |
| Flash 失败/长忙 | 失败路径无记录落盘/无回拷 6/6、长忙虚拟时钟 13/13、CIS22 边界复核（见 §1.5） | `flash_upgrade_round2.md` |
| 29 任务状态 | 11 个 dormant 任务逐项溯源（8/12/13/14/15/18/19/22/23/24/25），flag6/显示队列两条模型缺口 | `natural_boot_tasks_round2.md` |
| 断言与边界审计 | 当前 **394 个已提交探针 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` 实测 `env_total=670`/`device_vars=296`（含 R200 `D300_A_SER560*`、R190/R206/R212 模型旋钮）`/`undocumented_device=32`（余 32 个全为历史 R21–R41 探针工作目录/保留变量；语料含报告子串匹配，计数随报告文字有 ±1 浮动） | `test_tautology_audit.md`、`boundary_audit_round2.md` |
| A↔B 全双工 SPI / IPC 应答链 | R50 确认 1B 全双工 SPI 与 `0x01+0xFE=0xFF`；R55–R65 闭环命令调度、`[0x41A5E]` 装载优先级与 bit3→cmd 0x03 静态全链；R98–R136 推进到自然方案 B 链，当前缺口见 §1.1 | `r50_spi_duplex.md`、`r58_checksum_unify.md`、`r65_task1_flag4_bit3.md`、`r101_cmd03_fullchain.md` |
| frbox 历史 | V1–V104（KI#1–#422）任务/flag/工具链结论保留在归档；当前实现以 QEMU 口径为准 | `docs/archive/known-issues-history.md` |


## 三、高频方法论陷阱（保留自历史台账，避免重踩）

1. **CPU 地址 ≠ 文件偏移**：B 段基址 `0x40000`、A 段基址 `0x80000`；读固件文件先减基址。
2. **FR 位操作立即数是掩码，不是位号**：`BANDL #0xD` 只清 bit1、`BTSTL #0x4` 测 bit2；
   `BORH`/`BTSTH` 高半字节掩码为 `(u4<<4)&0xFF`（如 `BORH #0x1` 置 bit4、`BTSTH #0x2` 测 bit5，
   R67 `[0x3F0EA]` 双边握手）；看到 `#N` 先按掩码算，别当位号。
3. **μITRON 参数顺序两套**：`wai_flg`/`twai_flg` 的 flag 号在 **R5**（R6=等待模式、R7=等模式、
   R4=输出指针）；`set_flg`/`clr_flg` 的 flag 号在 **R4**（R5=位模式）。混用会读出假 flag 号。
4. **“没执行” ≠ “不存在”**：否定结论前必须全固件静态扫描；运行时没命中可能只是 ISR/任务没跑。
5. **覆盖率上界不能写死**：按文件实际长度计算；常数 `0xC0000` 曾把 `0x12xxxx` 大片代码排除。
6. **中断向量表倒序**：`TBR + (255 - n) * 4`（B 侧 TBR=0xEFC00，A 侧 TBR=0xFFC00，改错会
   读到非法入口）；正序查会得到无关 ISR。
7. **文字区被读 ≠ 界面变化**：校验必须看事件环/帧缓冲/ISR 命中，不要用“读到了帮助文本”当渲染证据。
8. **CPU 探针插在指令之后**：改“下一条要读的寄存器”要往前挪一条；PC 计数遇到延迟槽会
   出现“11 次 vs 0 次”类假差异。
9. **设备窗口重叠是静默的**：后注册窗口会覆盖邻居；改地址窗口前先查现有 MemoryRegion。
10. **“射箭画靶子”**：`check(..., True)`、`or True`、模型自定入口自证都不算自然行为验证；
    报告里必须明确区分 SPEC/PARITY/BASELINE/STUB 和观测 INFO。
11. **硬件/工具代码同源**：Oracle 与 QEMU 共模契约不能当独立规格；核心结论要给独立静态/手册证据。
12. **trace 窗口不够长会制造假阴性**：R16 用 10M trace 误判 Task1 未续跑，R17 扩到 40M 后推翻；
    报告零命中前必须确认 trace 未截断，并优先用只读长窗口/对照组复核。
13. **内核 RAM 挂字节 watch 会破坏启动**：把 B 侧内核 RAM 词 `0x68000970` 挂进 `D300_WATCH`
    的 1 字节影子窗口会截断早期内核写，boot 在 ~191k 步 `reti PC=0` 后卡死（R18-C 单地址
    bisect 定位）；内核 RAM 用 GDB 只读快照，勿挂 watch。
14. **诊断钩子是“指令执行后”语义**：`translate.c fr_tr_translate_insn` 把 `dumpmem/reglog/pslog/splog/poke`
    等 helper 的 `gen_helper_*` 放在 `decode_insnN()` 之后，`-global fr-cpu.poke-on-pc=<PC>` 的清位发生在该 PC 指令
    执行完之后（对 `btstl`/`bne` 类判定来不及）；要影响某条指令，锚到它的**前一条普通指令**；分支延迟槽 PC 上的
    poke 不触发（R26-A 实测 `0x0ACC8A` groups=0，`0x0ACC84` 有效）。
15. **`D300_WATCH` 覆盖 SDRAM 破坏双机 socket 时序**：向 SDRAM/MMIO 挂字节 watch 会把它变成 MMIO 回调、拖慢 B 侧并破坏双机时序（R54 实测 `phase=c01 b_count=1`）；A 侧无侵入采样改用 QEMU `-global fr-cpu.reglog-on-pc=<PC>`（只读打印 r0..r15，零内存覆盖、零时序扰动，R55）。
16. **`call:d` 参数由延迟槽决定**：QEMU `trans_callrd`（RP=pc+4）/`fr_jump_to(delay=true)` 下先执行 call+2 延迟槽再跳转，`call:d` 传入的 r4 由**延迟槽**决定而非前序指令；仅前向扫 16 字节会漏检延迟槽致误判（R57 修正 R52）。
17. **两条状态链去耦合**：A 侧 MOSI 首字节链（`[0x41A5F]`/`[0x41A5C]`→`[0x4184E]`→UART3 TX DMA）与帧元数据链（`[0x41A5D]`→`[0x41A5E]`→`0x0ACEF2`）独立；仅改 B→A 应答帧首字节不能让 MOSI 发 `cmd 0x03`（R61）。
---

## 四、数据与产物现状

`data/` 目录：

| 文件 | 大小 | 说明 |
|---|---:|---|
| `B3000112.bin` | 7,340,032 B | D300 1.12B 修改版固件（64GB FAT32 修复 v3），QEMU 探针与闸门主要镜像；权威发布见 [d300-112b-v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)，仓库内副本 SHA-256 与 release 一致 |
| `B3000111.bin` | 7,340,032 B | 官方 D300 B 段 1.11B 固件，兼容性分析与差分审计 |
| `A3000111.bin` | 524,290 B | 官方 D300 A 段固件，A-CPU 与 A↔B IPC 静态审计 |
| `d300_b.asm` | 37,393 B | 局部反汇编资料 |
| `realos-systemcalls.properties` | 6,102 B | RealOS 系统调用编号表 |
| `README.md` | 1,305 B | 数据来源与校验说明 |

`results/analysis/` 当前含 **386 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r233_*`
子目录，285 个）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。


## 五、历史归档与引用

- [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)：2026-12-29
  整理迁出的 §一.1 Round 48–136 逐轮记录与旧「最近提交」长记录（整理前原文快照，逐字保留、仅改写相对链接前缀）。
- [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md)：2026-12-27
  整理迁出的逐轮原始取证明细（§A–§D 为 R17–R30 内联明细，§E 为 Round 28–65 补充记录），逐字保留。
- [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md)：2026-12-24
  整理前 `KNOWN_ISSUES.md` 全文快照（含 Round 1–17 原始长记录、旧基线与旧 §1.1 全部细节）。
- [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)：原
  `KNOWN_ISSUES.md` 2026-12-22 整理前全文（KI#1–#422，含 `03-frbox.md` 引用与历史重复条目）。
- 旧文档里的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 指向上述归档；当前活跃问题以本文件为准。
- 相关入口：[`README.md`](README.md) · [`docs/progress-log.md`](docs/progress-log.md) ·
  [`qemu-fr/docs/`](qemu-fr/docs/README.md) · [`results/analysis/README.md`](results/analysis/README.md) ·
  [`docs/README.md`](docs/README.md)。

## 六、持续维护约定（定时任务）

定时任务无限次、每 1 小时执行，工作目录为本仓库，**每轮固定完成以下五项**（详见 [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md)）：

1. **P1 定向取证**：每轮只针对**一个**已定位的开放子缺口做静态/定向动态取证，前沿以本文件 §一.1「断点总览」为准；禁止臆断硬件寄存器或无一手依据的新器件，不把合成 flag/IRQ/poke 反事实当作自然打通，不应用旧 `D300_A_D582_EDGE` / `D300_A_D041`。
2. **文档整理与精简（每轮必做）**：取得证据后更新本文件 §一.1，同步中英 README、`results/analysis/README.md` 与 `docs/progress-log.md` 最近速查；**每轮运行 `python3 qemu-fr/tools/audit_docs.py`**，按 [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) 保持活跃入口/索引 ≤100 KB，超出即把旧段逐字迁往 `docs/archive/` 或 `round-index-*.md` 并留指针；顺带刷新过期计数与轮次上限、修复断链与重复标题；即便本轮无新证据也至少修正一处文档瑕疵，并写明已排除假设与下一动作。
3. **闸门优化维护（静态/定向）**：核对 `gate_all.sh` 默认 `GATE_JOBS=1`/`GATE_INNER_JOBS=1` 兼容性、`GATE_CACHE` 键完整性（QEMU + 固件 + 全部 `tools` 脚本 + Oracle + `D300_*` + 命令行）、新探针是否已纳入闸门与断言审计；只跑相关子集（如 `GATE_TIER_FILTER=PARITY`），不跑全量。
4. **合规验证**：每轮必跑 `audit_assertions.py`、`audit_boundaries.py`、`audit_docs.py`，并在提交前后分别执行 `check_upload_rules.py`（默认 `pending`）与 `check_upload_rules.py --mode head`。
5. **提交推送**：全部 PASS 且同步 README 后按两条上传硬性规定提交推送至 `Pinksert/Nikon-D300-QEMU`（直连与代理双路尝试，`scripts/verify-remote.sh` 核对 `pushed_at`）。

- **不跑全量 `gate_all.sh`**：仅跑相关定向探针与必要回归（如 `probe_reset_devices.py`），避免长时间占用与产物抖动。
- 历史归档（`docs/archive/`、`round-index-*.md`）与原始证据（`results/ser/*.txt` 等）逐字保留，不因体积大而删除；`.workbuddy/` 为本地会话元数据、不入库。
