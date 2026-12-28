# Nikon D300 固件模拟器 · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-当前文档-red?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-README-blue?style=for-the-badge" alt="English"></a>
</p>

> **唯一运行时为 QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）**，支持 Nikon D300 A/B 两段大端序固件（`-M d300-a` / `-M d300-b`）。早期纯 Python 实现 `emu/frbox` 仅保留为**只读 Oracle**，用于生成黄金快照与校验基准。

| 维度 | 现状（2026-12-29，Round 122） |
| --- | --- |
| 指令与语义 | 168/168 编码覆盖；A/B 黄金快照 **35/35 逐位一致**；检查点 **13/13**；逐条 PC 序列零差异 |
| 固件升级链路 | 无 ROM 替身整链跑通（`0x17AC50` → 记录区落盘 → 主升级 → 改写镜像），故障/掉电/负路径/时序 profile 均有回归 |
| 屏显与操作 | 180 个真实固件上下文 640×480 8bpp 屏幕；Web 控制台 + live-cmd 菜单映射（71 状态 / 768 绑定）；[屏幕画廊](results/analysis/ui_gallery.html) |
| 双机 IPC 与协议 | A↔B 确认为 **1 字节全双工 SPI 移位寄存器**；`cmd 0x02` 双固件自然通过（零合成字节，`D300_A_UART3_TX_ANY_RX=1`）；已作为 `--spi-duplex` 合入 `d300_ab_bridge.py` 并持续供时钟，B 侧 TX poll/响应与 A 侧长度门/校验门均动态闭环 |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维中 71 通过，0 SKIP，0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`）；`audit_assertions.py` 审计 **286 个探针 0 FAIL / 75 条既有 WARN** |

## 目录

1. [项目定位与硬约定](#项目定位与硬约定)
2. [当前状态](#当前状态)
3. [快速开始](#快速开始)
4. [机器模型与目录结构](#机器模型与目录结构)
5. [移植阶段与实测状态](#移植阶段与实测状态)
6. [自然启动与常用调试属性](#自然启动与常用调试属性)
7. [关键逆向结论](#关键逆向结论)
8. [文档索引](#文档索引)
9. [合规与延伸阅读](#合规与延伸阅读)

## 项目定位与硬约定

| 项 | 内容 |
| --- | --- |
| 目标架构 | Fujitsu FR30/FR60，**大端序**，16 / 32 / 48 位变长指令 |
| 运行时 | QEMU 8.2.x + `--target-list=fr-softmmu`（产物 `qemu-system-fr`） |
| 机器模型 | `d300-a`（IO 协处理器，512KB+2）、`d300-b`（主控，7MB 固件；`D300_FLASH=1` 时整颗 8MB flash 可写模型） |
| 解码与语义 | `tools/gen_decodetree.py` 将 GNU binutils `fr30.cpu` 自动转为 16/32/48 三棵 decodetree；逐条对齐 Oracle `fr_emu` |
| 工程边界 | **`qemu-fr/` 是产品，`emu/` 是量具，`tests/golden/` 是刻度**（不改 QEMU 核心代码，通过脚本幂等注入） |

三条硬性约定（2026-12-06 起生效）：

1. **QEMU 是唯一运行时**：必须由 `qemu-system-fr` 跑到同一 PC 且 **35 个字段逐位一致**才算通过。
2. **黄金数据由 Oracle 产出**：`emu/frbox` 只生成 `qemu-fr/tests/golden/*.json`，不参与对外功能。
3. **不侵入 QEMU 核心**：全部改动集中在 `qemu-fr/target/fr/`、`qemu-fr/hw/fr/`、`qemu-fr/configs/`。

> **证据边界（避免把“一致”当“正确”）**：Oracle 与 QEMU 并非在所有细节上独立——历史上若干次把两侧一起修到同一手册口径（如 5 处指令语义），个别设备细节也以 Oracle 对齐 QEMU（`PrioEncoder` 的复位值/逐字节实时编码、`dev_serial` 的 SSR 复位 0x00；见 `qemu-fr/docs/device-acceptance.md` §5.5 与 `disp_regs_diff.py` 的 `*` 标记）。这些点的 `35/35` 或差分全绿只能说明“两侧一致”（共模契约），不能当独立规格证据；独立证据以手册定向测试（`oracle_sem_test.py` 等）与带反向对照的器件 gate 为准。黄金快照是回归刻度，不是规格证明；`D300_TIMER_TICK`、`D300_TICK_INJECT`、`evtat-set` 等是仿真测试桩。所有新探针通过恒真审计（`audit_assertions.py`）：观测记录列为 INFO，硬断言须有独立判据；`gate_all.sh` 按 `SPEC/PARITY/BASELINE/STUB` 分层计数。

## 当前状态

**最新提交**：Round 122（2026-12-29）——按 KNOWN_ISSUES.md §1 P1 主线，新增默认关的 CPU 侧**非扰动写监视**（`qemu-fr/target/fr/`：`cpu.h`/`cpu.c` 加 `fr-cpu.stw-addr`/`stw-len`/`stw-max` 三属性，`helper.h`/`helper.c` 加 `HELPER(fr_storewatch)`（uint32 安全范围判定 + `address_space_ldub` 大端旧值 + `stw-max` 封顶），`insns-impl.c` 把全文件 16 个 st 型指令调用点收敛到 `fr_do_store`（仅 `stw_len != 0` 时在 `qemu_st` 前插一次 helper，默认零 TCG 指令、逐字节零改动），`translate.c` 的 `fr_needs_exact_insn` 含 `stw_len != 0`；不装 MMIO 区、不改 TB 切分，故不像 `D300_WATCH` 那样扰动 A 侧流程（纯默认 35 s：`phase=spi`/`b_count=65`））。纯默认 35 s 落定 `0x46630..0x4663F` 的 7 次写：`0x08C48A enter #3`→`[0x4663C]=0`（置 `r14=0x4663C`）、**`0x08C492 sth`→`[0x46636]=0x8082`（`[0x46636]=0x80` 的写者，即 `0x08C5C6 btsth #0x8,[r14-6]` 测的同一字节）**、`0x08E134`→`[0x46630]=2`、`0x0988E0`→`[0x46630]=0x8C5D0`、`0x0FE77A stm1`×3→`[0x46630]=0x4663C`；覆盖 `0x46636` 的写只有 1 条且其后到 35 s 结束无任何清除写——**更正 Round 120「此后 `[0x46636]` bit7 不再为 1」**（门只求值一次是因 Task5 入口 `0x08C486` 只执行一次；该区是 Task5 栈帧/局部区）；`stw 0x3F8D0 len 4` 3 条（`0x080518` size=4 `0→0` + `0x0AD0CA` size=1 `00→02`、`02→06`，bit5 仍未置起）与 Round 121 `D300_WATCH` 互证；负对照 `0x10000000` 0 条。`probe_r122_storewatch.py` **10 PASS/0 FAIL**，报告 [`r122_storewatch.md`](results/analysis/r122_storewatch.md)。前次 Round 121（2026-12-29）——按 KNOWN_ISSUES.md §1 P1 主线，修复观测设施 `D300_WATCH` 读穿透缺陷（`qemu-fr/hw/fr/d300_watch.c/.h`：加窗之前用 `memory_region_find` 取底层 RAM 宿主指针 `backing`，reset 时 `memcpy(shadow, backing)`、写回调同步回 `backing`、读日志 `fflush`；仅 `D300_WATCH` 非空才建窗，默认路径逐字节零改动、不新增环境变量、不伪造上游事件），并做监视窗扰动取证：`0x3F8D0` 窗在纯默认 35 s 下不扰动双机流程（`phase=spi`/`b_count=65`），W 6 条 = 启动 BSS 清零循环 `0x080518`（同值 `00→00`，清 `[0x3F000, 0x4592C)`）+ 置位辅助 `0x0AD0CA` 两次 `0x00→0x02`、`0x02→0x06`（bit5 未置起），R 13 条（门 `0x0A175C`/`0x0A179E` 读到 `0x00`，置位后读回 `0x02`）；而 `0x46634` 窗 15 s 双机即卡 `c01`/`b_count=1`/0 W，独立 `d300-a` 2 s `-d in_asm` TB 671→26173、`0xfc018` 消失——**撤回 Round 120「`0x46636` 35 s 零写」证据口径**；纯默认无窗 `logw` 只读采样确认 `[0x46634]=0x00008082`、`[0x3F8D0]=0x02000000`。`probe_r121_watch_through.py` **11 PASS/0 FAIL**，报告 [`r121_watch_through.md`](results/analysis/r121_watch_through.md)。前次 Round 120（2026-12-29）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 119 对 G1 上游 `0x0988E0→0x0A156C` 缺口，用外部独立实现 `nikon-firmware-tools` 的 `FrInstructionSet.java`（文件 commit `d15a443`）作第三方语义 oracle，并把 Task5 入口 `0x08C486` 的派发链钉到「内存字节位」口径（未改 C/H、不新增环境变量、默认路径逐字节零改动、不伪造上游事件）：三方（Java oracle / `emu/fr_emu.py` / QEMU `insns-impl.c`）就 8 条 4 位立即数位操作（`BANDL/BANDH/BTSTL/BTSTH/BORL/BORH/BEORL/BEORH`）128 组掩码、8192 组 btst N/Z、24576 组回写值完全一致，且三者都是读 `@Ri` 指向的**内存字节**；静态解出 `0x08C486` 用 `mov r14,r0; add2 #-6,r0; btst*` 对 `[r14-6]` 的 8 个位派发（bit7→`0x0988E0`、bit6→`0x0A4848`、bit5→`0x091576`、bit4→`0x08ED70`、bit3→`0x091F32`、bit2→`0x0AC930`、bit1→`0x09DAAA`）；纯默认 35 s 动态实证：`0x08C486` 入口 `r4=0x00008082`/`r14=0`，`0x08C5C6` 门处 `r14=0x0004663C`、`r0=r14-6=0x46636` 且 **`[0x46636]=0x80`**（bit7=1 → 内存口径门真，`beq` 不跳、落入 `0x08C5CA` 调 `0x0988E0`），`0x0988E0`（`r12=0x000988E0`）与 `0x0A156C` 纯默认下自然命中——更正 Round 117–119「门假/无二次进入」口径，缺口收敛为「`0x0A156C` 这次求值发生在 `[0x3F8D0].bit5` 置起之前，此后 `[0x46636]` bit7 不再为 1」。`probe_r120_task5_dispatch_oracle.py` **12 PASS/0 FAIL**，报告 [`r120_task5_dispatch_oracle.md`](results/analysis/r120_task5_dispatch_oracle.md)。前次 Round 119（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 118「[0x3F8D0] 直接写者 0 处」普查，用既有只读 D300_WATCH 写监听 + fr-cpu.reglog-on-pc/dumpmem-on-pc 纠正该结论并定位真正缺口（未改 C/H、不新增环境变量、默认路径逐字节零改动、不伪造上游事件）：[0x3F8D0] 是固件自身维护的事件位图，置位经辅助 0x0AD0B0（idx==0 空操作；byte=0x3F8D0+(idx>>3)，mask=1<<(idx&7)，orb 写回；唯一调用点 0x0AD0A6，调用者 0x0AD030 唯一调用点 0x0ACC90 属 Task8 派发段），清位辅助 0x0AD0CE 基址 0x3F8DA，纯函数重放 [1,2,7,5,11]→0x3F8D0=0xA6/0x3F8DB=0x08 且 1<<5==btsth #0x2 掩码 0x20 两独立编码一致；动态同运行内门 0x0A1798 仅命中 1 次且早于 [0x3F8D0] 首次非零写，写序列 0x02→0x06→0x86→0xA6 全部来自 pc=0x0AD0CA（bit5 运行期确实被固件自身自然置起），[0x3F943] 启动后 0 写、门时刻源块 [0x41A9A..] 全 0、源块由 pc=0x0AD716 在门之后才填充为 11 00 20 00 81 00 39 90（[0x41AAF]=0x00，>>6!=3），门链 0x08C486（Task5 入口，任务表 0xFE074）/0x0988E0 各仅命中 1 次、G1 门后 0x081624 0、MOSI 无 cmd 0x03/0x2C；缺口由此细化为「模式初始化链单次求值 + 源块晚到且 [0x41AAF]=0x00」。probe_r119_event_bitmap_bit5.py **16 PASS/0 FAIL**，报告 [r119_event_bitmap_bit5.md](results/analysis/r119_event_bitmap_bit5.md)。前次 Round 118（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 117 做 FR80 位掩码口径纠正与 `[0x3F8D0]` 写者普查（未改 C/H、不新增环境变量、默认路径逐字节零改动、不伪造上游事件）：核对 `emu/fr_emu.py:556-578` 确认 FR80 `btstl/btsth/borl/borh/bandl/bandh` 立即数是 4 位**掩码**（`h` 结尾左移 4 位），故 `0x0A179E btsth #0x2,[0x3F8D0]` 测 `0x20`(**bit5，更正 Round 117 所记 bit2**)、`0x0A175C btstl #0x2` 测 `0x02`(bit1)，Round 117 因果链结论不变；`[0x3F8D0]` 全镜像 7 处引用中 **0 处置位写者**（无 `borl/borh`、无 `st*` 写 `[0x3F8D0..0x3F8D3]`），仅 3 处清零（0xFD/0xDF/0x7F）与 3 处测位，bit5 运行期无置位路径、只能来自启动期 RAM 初始化/DMA；动态实证 `0x09898C→0x0A156C→0x0A1758`/`0x0A1798` 各命中 1、`logw [0x3F8D0]=0x02000000`、`0x0A1794` 清 bit1 路径 0、`dumpmem [0x3F943]=0x00`，G1 门后 `0x081624` 0、MOSI 无 cmd 0x03/0x2C，G2 上游 `0x082618` 1、出队 6，`evtat` 注入对照 G1 解除且 cmd 0x03/0x2C 出现。`probe_r118_bit5_mask_semantics.py` **10 PASS/0 FAIL**，报告 [`r118_bit5_mask_semantics.md`](results/analysis/r118_bit5_mask_semantics.md)。前次 Round 117（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 116 缺口（`[0x3F943]>>6==3` 状态门未放行），把 G1 上游钉死到比特级闭环（未改 C/H、不新增环境变量、默认路径逐字节零改动、不伪造上游事件）：静态核验 `[0x3F943]` 45 处引用/33 处 `ldub` 读点/22 处 `>>6` 门（比较值 `{3:17,2:4,1:1}`），唯一可置高 2 位的逐字节写者 `0x0A18AE` 属 29B RAM 拷贝链 `0x0A17A8..`（i=21 `[0x41AAF]→[0x3F943]`），拷贝链由 `0x0A1798` 内 `0x0A179E btsth #0x2,[0x3F8D0]` 门控；纯自然方案 B 下用既有只读 `dumpmem-on-pc` 转储实证 **`[0x3F8D0]=0x02`(bit2=0)、`[0x3F943]=0x00`(`>>6=0`)**，`0x0A1798`/`0x0A179E` 各命中 1 次而链入口/写者/`>>6` 门全 0，G1 门后 `0x081624` 仍 0、MOSI 无 `cmd 0x03/0x2C`；G2 上游 `0x082618` 1、B→A 出队 6，`evtat` 注入对照 G1 解除且 cmd 0x03/0x2C 出现——完整因果链 `[0x3F8D0].bit2=0` → 旁路拷贝链 → `[0x3F943]=0x00` → 22 门不满足 → 7 处 `set_flg(4,0x2000)` 全 0 → G1 阻塞。`probe_r117_mode_gate_bit2.py` **10 PASS/0 FAIL**，报告 [`r117_mode_gate_bit2.md`](results/analysis/r117_mode_gate_bit2.md)。前次 Round 116（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 115 唯一缺口（G1 `wai_flg(4,0x2000)` 自然事件源），把缺口从「7 处 `set_flg(4,0x2000)` 站点自然 0 命中」细化到指令/RAM 门级（未改 C/H、不新增环境变量、默认路径逐字节零改动、不伪造上游事件）：静态核验 7 处站点的 `ldi`/`int #0x40` 触发 PC（`0x0A6AFC`/`0x0A6BBE`/`0x0A6CAA`/`0x0A6CDC`/`0x0A7400`/`0x0A8EB8`/`0x0A9170`）与 Task6/Task7 模块三入口及 RAM 状态门 `[0x3F943]>>6==3`、`[0x3F92F].bit1`+`[0x41A9B].bit1`；纯自然方案 B 精确 PC 观测下 7 处 int 触发点**全 0**，但模块入口 `0x0A6088`/`0x0A62D8` **各自然命中 1 次**、状态门 `0x0A61F8`/`0x0A6204` **全 0**，即缺口并非模块未调度而是 RAM 状态门未放行；G2 上游 `0x082618` 基线自然命中 1、B→A 出队 6、MISO `0x05`/`0x07`，`evtat 4:0x2000+9:0x1000` 注入对照 G1 解除且 cmd 0x03/0x2C 出现。`probe_r116_g1_flag4_sources.py` **9 PASS/0 FAIL**，报告 [`r116_g1_flag4_sources.md`](results/analysis/r116_g1_flag4_sources.md)。前次 Round 115（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 114 应答闭环消费，去掉 `evtat` 注入做纯自然方案 B 检验（未改 C/H、默认路径零改动、不伪造上游事件）：G2 上游 `0x082618`（`set_flg(9,0x1000)` 第二条路径）**由固件自身代码自然命中 1 次**（`r4=9`/`r5=0x1000`），B→A 出队 6 次、MISO 出现 cmd 0x05/0x07、`0x0AD316` 校验点自然命中 4 次；但 G1 门 `0x081624`（`wai_flg(4,0x2000)`）、G2 门 `0x081656`、bit3 `0x09DF96` 均 0，MOSI 无精确 cmd 0x03/0x2C——对照加回 `evtat 4:0x2000+9:0x1000` 后 G1 解除且 cmd 0x03/0x2C 出现，证明纯自然下唯一剩余缺口是 G1 flag4 `0x2000` 自然事件源。`probe_r115_natural_g2.py` **10 PASS/0 FAIL**，报告 [`r115_natural_g2.md`](results/analysis/r115_natural_g2.md)。前次 Round 114（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 113 方案 B 出队打通，验证 A 侧自然消费 B→A 应答闭环（未改 C/H、默认路径零改动、不伪造上游事件）：叠加 A 侧默认关 `D300_A_UART3_FRAME`+`D300_A_UART3_RXGATE` 诊断做三组真实双机对照——方案 B 是唯一同时具备 B→A 出队 6 次与 A 侧最高长度门通过（`len_pass=16`）、`0x0AD316` 校验点命中 12 次的场景，A 侧 `IPC3-RXGATE` 363 行/`IPC3-FRAME` 353 行，自然出现通过契约帧 `01 00×9 FE`（`01+FE=0xFF`）；诚实边界：`gate=1` 在 base 亦出现 1 次非方案 B 独有，A 侧 18 复位簇仍由 RLT50 超时臂触发，Task1/Task6 全链自然收敛仍开放。`probe_r114_response_consumption.py` **8 PASS/0 FAIL**，报告 [`r114_response_consumption.md`](results/analysis/r114_response_consumption.md)。前次 Round 113（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，**纠正持续多轮的观测方法假阴性并实证 B→A 应答闭环已自然打通**（未改 C/H、默认路径零改动、不伪造上游事件）：此前 Round 108–112 用 `re.findall(r"0x12E6A2", b_log)` 统计出队，但普通 `-d unimp` 日志不打印指令地址，故恒为 0；改用精确 PC 采样 `fr-cpu.reglog-on-pc=0x12E6A2` 后，方案 B 下 `0x12E6A2` 与 `0x124F7A`（`list_unlink` 入口）**均自然命中 6 次**，与入队 `0x12E6F8` 6 次逐一对应（base/方案 A 为 0）；B 侧 CTR5C 发出完整应答帧 `0x0B`/`0x05`+互补校验 `0xEF`，MISO 出现 `0x0B/0xEF/0x05` 与 C01 载荷 `01 03 31 31 31 68`，A 侧 `vec=0x24` RX 中断 363 次；并修正 Round 112 时序结论（入队置位 steps≈19万 vs 出队门 steps≈130亿+，后 6 槽地址逐一一致）。`probe_r113_exact_unlink.py` **11 PASS/0 FAIL**，报告 [`r113_exact_unlink.md`](results/analysis/r113_exact_unlink.md)。前次 Round 112（2026-12-28）——按 KNOWN_ISSUES.md §1 P1 主线，承接 Round 111 方案 B 留下的两条开放问题，把「A-CPU 主动复位 UART3」与「B 侧 `0x12E6A2` 自然出队」钉死到指令/RAM 级（默认路径零改动、不伪造上游事件）：① A 侧复位簇 `wr 0x00092=0x91/0x90`+`wr 0x00090=0x82`（18 簇/54 行）由固件自身 `vec=0x3F` 调度触发（18/18 簇前 6 行内均有调度），前置 `vec=0x24` RX IRQ `cnt=5→1` 链与 RLT50 500ms 超时臂 `arm vec=0x19`（≈393 次），写站点 `0x0AD5F8..0x0AD660` 与对称副本 `0x0F3172/0x0FB172`；② B 侧出队消费者 `0x12E674` 自然调用 13 次，门 `0x12E69A btsth #0x8,[r8+9]` 测槽 `r8=0x9F58D508+[0x9F58DA82]*12` 的 bit8，13 次全 0 走 `0x12E69C beq` 跳过 `0x12E6A2`（`list_unlink`）——根因为出队请求 cmd 中 7 个（`0x02/0x04/0x18/0x03/0x11/0x15/0x2C`）从未被入队 `0x12E6F8` 入队、bit8 仅由 `0x12E72E borh #0x8` 对 6 个 B 自生成 cmd 置位；`probe_r112_reset_and_dequeue.py` **14 PASS/0 FAIL**，报告 [`r112_reset_and_dequeue.md`](results/analysis/r112_reset_and_dequeue.md)。前次 Round 111（2026-12-28）——按 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线——按 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线，承接 Round 110 方案 A（FIFO）落地用户提出的**方案 B**：`d300_ctr5c.c` 新增默认关 `D300_CTR5C_TX_IRQ_SPI_GATE=1` 与 `tx_bytes_sent` 计数（c01 前 8 字节仍靠自时钟发完握手，`tx_bytes_sent>=8` 后停自时钟、B 的 vec `0x1B` 改由 A 的 SPI RX 字节逐拍驱动），`d300_ab_bridge.py` 加 `b_tx_irq_spi_gate=False` 传参，默认关零改动；`-Werror` 全绿。`probe_r111_tx_irq_spi_gate.py` **11 PASS/0 FAIL**：真实双机四组对照（G1+G2 + `D300_A_UART3_TX_ZERO_ACK=1`）——方案 B 同时保住 MOSI `cmd 0x03`/`0x2C` 与 MISO 完整 B→A cmd 0x01 载荷 `01 03 31 31 31 68 00 00`、`xfers` 149→355（方案 A 则失去 cmd 0x03/0x2C），但 A-CPU 复位升至 54、`0x12E6A2` 出队四组均 0（仍未自然打通），报告 [`r111_tx_irq_spi_gate.md`](results/analysis/r111_tx_irq_spi_gate.md)。前次 Round 110（方案 A 默认关 `miso_fifo` 轻量 FIFO，`probe_r110_miso_fifo.py` 12 PASS，见 [`r110_miso_fifo.md`](results/analysis/r110_miso_fifo.md)）、Round 106–109（B-CPU IPC 分发/入队取证 + `D300_A_UART3_TX_ZERO_ACK` 旋钮，见 [`r106_r109_b_ipc_probe.md`](results/analysis/r106_r109_b_ipc_probe.md)）、前次 Round 104（2026-12-28）——按 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，闭环 Round 103 遗留「UART3 字节级 IPC 帧接收与 `0x0AD316` 校验门运行期自然联动」，在 UART3（`0x90..0x97`，vec `0x24`）逐字节 RX 路径落地 11 字节滑动窗口与校验门 4 纯函数默认关诊断模型（`d300_uart3_frame.c/.h`，`D300_A_UART3_FRAME=1`）：`gate=1` 通过（`frame[1..9]` 全 0 含 `frame[9]==0` 且 `X+Y==0xFF`）、`0` 中间非零、`-1` 互补校验失败，输出 `IPC3-FRAME` 逐窗诊断。真实双机 `--spi-duplex` 自然 RX 字节流产生 23 条 `IPC3-FRAME`（23 窗按独立 Python 滑窗+校验门重放 0 失配，`gate∈{0,1}`、首字节 6 值非恒真、窗口 21 出现 `01 00×9 FE` 通过 `0x0AD316` 契约帧）；默认关 0 行、不接管 UART3 寄存器/定时器/IRQ、不改客户机内存、不伪造上游事件；`probe_r104_uart3_frame.py` **18 PASS/0 FAIL**，见 [`r104_uart3_frame.md`](results/analysis/r104_uart3_frame.md)。前次 Round 103（2026-12-28）————按 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.4.1·§24.13.1 Table 24-18 / §24.4.8 BGR，首次把 A↔B IPC 真实物理端口 UART3（`0x90..0x97`，vec `0x24`）的寄存器配置锚定到同家族一手规格并对照 Round 50/58 统一 11 字节帧契约，落地 6 纯函数默认关诊断模型（`d300_uart3_ipc.c/.h`，`D300_A_UART3_IPC=1`）：role（mode2 主控/从属/非 mode2）、ESCR:L2L1L0 帧位数、BGR `b=Φ/(v+1)`、SCR 控制位紧凑编码、11 字节帧 `X 00×9 Y`（`X+Y==0xFF`、`frame[9]==0`）核验；客户机自然 `SMR=0x43`/`ESCR=0x80`/`SCR=0x83`/`BGR=0x0031` 解码 role=1/bits=8/bps=320000/flags=0x07，闭环 R102 遗留「UART3 SMR 字节视图沿用固件实测」；`probe_r103_uart3_ipc.py` **19 PASS/0 FAIL**（20 条手册/固件/反事实样例 + 客户机自然 16 条 `IPC3-CFG` 独立纯函数重放 0 失配、默认关 0 行），见 [`r103_uart3_ipc.md`](results/analysis/r103_uart3_ipc.md)。前次 Round 102（按 KNOWN_ISSUES.md §4 P2「外设时序与硬件细节近似」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.5.2，落地 A-CPU UART1 时钟同步 mode 2 位串行移位编解码与 SCKE/SOE/BDS 门控 7 纯函数默认关模型（`d300_uart_sync.c/.h`，`D300_A_UART_SYNC=1`，服务 P1 §1 A↔B IPC 链路语义）：mode 2 帧仅含 5..9 位数据（无起始/停止/校验），BDS 定位序（MSB/LSB first）、ESCR:INV 定极性、SCKE=1 主控输出 SCK 脉冲数=帧位数、SOE 仅门控 TX 引脚不门控接收解码；闭环 R81/R84「BDS/SCKE 未落到逐位波形引擎、mode 2 主从切换未建模」边界；`probe_r102_uart_sync_mode2.py` **20 PASS/0 FAIL**（19 条手册/固件样例 + 客户机自然 2 条 `SYNC-STATE` `smr=0x4F`/`escr=0x00`/`role=1`/`bits=8`/`sck=8`/`data=[0x00,0x05]` 独立纯函数重放 0 失配、默认关 0 行），见 [`r102_uart_sync_mode2.md`](results/analysis/r102_uart_sync_mode2.md)。前几轮：Round 101（按 §1 P1「cmd 0x03+ / Task1 启动链」主线，承接 Round 99 时序分离，首次在真实双机 QEMU 中用固件自身代码打通 Task1 G1→G2→G3→bit3→精确 `cmd 0x03` 全链，实证 **G2（flag9 `0x1000`）是 cmd 0x03 咽喉**，`probe_r101_cmd03_fullchain.py` **16 PASS/0 FAIL**，诊断反事实非自然外设源，见 [`r101_cmd03_fullchain.md`](results/analysis/r101_cmd03_fullchain.md)）、Round 100（FR80 RLT50 下溢 UF/W0C/RELD/CSL 联动状态机 `d300_rlt_uf.c/.h`，`probe_r100_rlt_uf.py` 26 PASS，见 [`r100_rlt_uf.md`](results/analysis/r100_rlt_uf.md)）、Round 99（时序分离，MOSI 首破恒 0x02 发 `0x04`/`0x18`/`0x2c`，`probe_r99_ipc_timing.py` 13 PASS）、Round 98（A↔B IPC 结构化消息组目录 + 0 unknown，`probe_r98_ipc_msgcat.py` 11 PASS）、Round 97（A↔B 链接状态机 + bit3 RAM 级根因，`probe_r97_ab_link_state.py` 20 PASS）、Round 96（`nikon-firmware-tools` µITRON 3.0 syscall ABI / ErrorCode 核对，`probe_r96_itron_abi.py` 15 PASS）、Round 95（UART 双 FIFO TX 侧独立发送调度，`probe_r95_uart_tx_sched.py` 17 PASS）、Round 92–94（UART 双 FIFO 物理缓冲、RLT50 OUTL/GATE/TMO、C01 载荷解码，`--spi-selftest` 24/24）、Round 91（CF 热路径 getenv 缓存与 A3 探针可移植性）、Round 90（`<WORK>` 脱敏字面量根因修复并链接 [d300-112b-v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3) release）、Round 89（代码审计修复 7 文件）、Round 88（RLT50 TMCSR 位定义与 CSL2..0 分频，20 PASS）。当前主线：A↔B 已确认为 1 字节全双工 SPI 移位寄存器，`cmd 0x02` 双固件自然通过；`cmd 0x03+` 推进收敛到 `[0x41A5E]` 自然推进到 cmd5/cmd7、Task8 自然激活与 A Task8 / B tid8 外设事件源缺口；P2 外设时序按 FR60/FR80 手册持续加固（Φ 真机未测定、自主逐位波形定时引擎与硅级电压/边沿测定仍开放）。**上传硬性规定（写死）**：① 每次上传必须同步更新本 README「当前状态」段；② 全仓禁止本地路径。提交前跑 `check_upload_rules.py` 至 PASS（见 [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md)）。全量 gate 仍为 71 维全绿；按约定普通轮次不跑全量 `gate_all.sh`。[`qemu-fr/tools/clean_gate_cache.sh`](qemu-fr/tools/clean_gate_cache.sh) 用于全量 gate 后清理运行期缓存（定时任务不再包含全量 gate 环节）。

**文档分工（README 不随轮次膨胀）**：本文件只维护当前状态与入口，不逐轮追加长段落；活跃问题与验证边界见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)，Round 2–122 逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)，逐轮取证明细见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md)。

## 快速开始

### 1. 构建（WSL2 / Linux，建议在 ext4 文件系统上编译）

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # <QEMU_SRC> 缺失时浅克隆 v8.2.9，注入目标并 ninja -Werror 构建
bash tools/wsl_smoke.sh           # A 段烟雾测试
```

> 从 Windows Git Bash 调用 `wsl.exe` 时，需先执行 `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`。编译踩坑与等价手动步骤见 [qemu-fr/README.md](qemu-fr/README.md)。

### 2. 启动可操作 Web 界面

**Windows 一键启动**：双击根目录 [start-d300.bat](start-d300.bat)（自动在 WSL 后台启动 `d300-b` VNC + live-cmd 会话，并在浏览器打开 `http://127.0.0.1:8765/`）；`start-d300.bat 2` 换显示号 2，`start-d300.bat stop` 停止会话。

**手动启动（双终端）**：

```bash
# 终端 1（WSL）：真实固件 + VNC + live-cmd 操作通道
bash qemu-fr/tools/run-ui.sh --op --n 1
# 终端 2（Windows 或 WSL；浏览器模式不依赖 Pillow）
python qemu-fr/tools/d300_view.py --op --port 5901
# 浏览器打开 http://127.0.0.1:8765/
```

- **真实菜单操作**：`playlist` 按 `MENU` → 相机菜单根屏 → `↑/↓` 选菜单、`OK`/`▶` 进入、`BACK`/`◀`/`MENU` 退出。映射规则在 `qemu-fr/tools/op_keymap.json`（71 状态 / 768 绑定），经 `fr-cpu.live-cmd-file` 原子注入；对照说明书 PDF p.24–28 见 [`results/analysis/menu_pdf_check.md`](results/analysis/menu_pdf_check.md)。
- **机制说明（避免误解）**：按键由 `SCREEN` 伪命令切换固件真实菜单上下文并触发固件重绘，**不是**向固件注入物理按键事件；画面是固件绘制函数生成的像素，不是重建图。
- **相机与镜头模拟 HUD**：点工具栏「相机 HUD」、按 `Tab` 或访问 `?hud=1`，叠加 30 键相机/镜头模拟面板（曝光三要素、EV100、白平衡、AF、闪光、Live View、4 款镜头预设等）；关闭后固件画面逐像素不变。

### 3. 运行验收

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B 黄金快照 35/35 逐位比对
bash tools/parity_checkpoints.sh    # 沿途 13 个检查点回归
bash tools/parity_mnem.sh           # 指令分布验收（A 45/45, B 55/55）
bash tools/parity_audit.sh          # 未映射读 / 未实现指令审计
bash tools/gate_all.sh              # 71 维全量验收；任一行 rc!=0 或输出 FAIL 时最后退出非 0
python3 tools/audit_assertions.py tools  # 探针恒真断言静态审计
```

## 机器模型与目录结构

| 项目 | `d300-a` | `d300-b` |
| --- | --- | --- |
| 角色 | IO 协处理器 | 主控 |
| 固件 | `A3000111.bin`（524,290 字节） | `B3000111.bin`（7MB；仓库另含 1.12B 修改版 `B3000112.bin`） |
| ROM | `0x00080000` 起 512KB+2 | `0x00040000` 起 7MB（`D300_FLASH=1` 时同芯片 8MB 可写模型，含上 1MB 记录区 `0x740000..0x840000`） |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| 额外窗口 | — | `0x68000000` 内核对象区、`0x9F800000` 任务栈区、`0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| 复位入口 | `0x000FC000` | `0x00040000` |
| 黄金基准 | 43,445 步 @ `0x000FE50C` | 191,519 步 @ `0x000407D8` |

```text
D300-emulator-analysis/
├── qemu-fr/                 # 核心：QEMU fr-softmmu 目标（唯一运行时）
│   ├── target/fr/           # CPU / TCG 翻译 / helper / 自动生成 decodetree
│   ├── hw/fr/               # nikon_d300.c 与外设模型（ui/cam/lcd/expeed/ser50/dual60/disp 等）
│   ├── configs/             # targets 与 devices 配置
│   ├── tools/               # 构建、差分、探针、UI 与 Web 控制台脚本（清单见 docs/tools-inventory.md）
│   ├── tests/golden/        # Oracle 产出的黄金快照（d300-a / d300-b）
│   └── docs/                # 工程与逆向专题文档（含 device-env-vars.md / tools-inventory.md）
├── emu/                     # 历史原型 / 只读 Oracle（fr30.cpu, fr_emu.py, frbox/）
├── data/                    # 固件镜像与资料（firmware-archive/ 收藏 D300 v1.02–v1.11 全版本固件）
├── docs/                    # 阶段文档、升级链归档与 Round 2–50 进展日志（progress-log.md）
├── results/                 # 273 篇专题报告、屏幕画廊与探测产物（analysis/、ptp/、realos/ 等）
├── start-d300.bat           # Windows 一键启动脚本
├── KNOWN_ISSUES.md          # 已知问题清单
└── BUILD.md                 # 当前构建入口 + 早期 Python 线历史说明
```

## 移植阶段与实测状态

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **1 骨架** | `fr-softmmu` 目标、寄存器模型、三棵 decodetree、`-M d300-a/b` 映射、`-Werror` 编译 | **已完成**（Debian 13 / gcc 14.2.0 / QEMU 8.2.0 零警告） |
| **2 语义** | 延迟槽、CCR、换栈、EIT 及全部 168 条编码 | **已完成**：A 段 43,445 步、B 段 191,519 步 **35/35 逐位一致**；检查点 **13/13**；指令分布 A **45/45**、B **55/55**；逐条 PC 序列零差异；覆盖总账 **168/168（100.0%）** |
| **3 外设** | ROM 只读、中断注入、调度器、串口、dual60、CF/IDE 控制器 + FR30 片上 DMAC、EXPEED 位串行、LCD 寄存器、Flash 模型 | **进行中**：主要链路均有定向回归（中断注入 12/12、CF/IDE+DMAC 52 项、FAT32 挂载 64 项、升级全流程 12 项、Flash 命令/时序 98 项、按键矩阵 84 项等）；`gate_all.sh` **71 维全绿（0 SKIP / 0 失败）** |
| **4 屏显** | `d300-ui` 菜单重建与帮助表 + `vram` 真帧缓冲镜像 + Web 控制台 + 相机 HUD | **已完成**：6/6 菜单文本与 Oracle 0 差异；79 条固件帮助链接；调用 `0x1FB206` 已渲染并验证 **180 个真实上下文** 640×480 8bpp 屏幕；live-cmd 端到端菜单操作与相机 HUD 回归全绿 |

性能参考：关闭 `-d` / `trace-insn` 时，B 段约 **4M 步/秒**（此前文档中的“3–4M 步上限”仅源于日志写盘开销）。

## 自然启动与常用调试属性

### 推荐自然启动组合（`d300-b`，18/29 任务）

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

在 10M 步内可通过 `qemu-fr/tools/probe_natural_boot_18.sh` 验证：`FR-SER50` ch0 接收 `0x2000` 并读回事件字节 `0x6B000034→0x01`、`FR-DUAL60` 双通道初始化且 `+0x100→0x8C`、`FR-DISP` 调度 ≥1100 次（实测 1,133 次）、内核 RAM 中 18 个任务活跃。

### 常用调试属性（不改 QEMU 核心）

```bash
-global fr-cpu.dump-at=0x000fe50c        # 到达指定 PC 时导出 35 字段快照并退出
-global fr-cpu.dump-at-step=20000        # 按已执行指令数停机
-global fr-cpu.trace-insn=2000           # 输出逐指令 "step pc" 轨迹
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc 仅在已执行步数 ≥ N 后才触发
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # 多步串行调用（; 分隔）
```

> **全部外设环境变量（`D300_*`，默认全关保证 35/35 黄金路径不变）**与完整调试属性见 [`qemu-fr/docs/device-env-vars.md`](qemu-fr/docs/device-env-vars.md)（[English](qemu-fr/docs/device-env-vars.en.md)），按 Flash/显示 DMA/CF 卡/串口 EXPEED/按键复位分类；**完整工具清单**见 [`qemu-fr/docs/tools-inventory.md`](qemu-fr/docs/tools-inventory.md)（[English](qemu-fr/docs/tools-inventory.en.md)）。

## 关键逆向结论

### 显示子系统与帧缓冲（`0x40040000` / `0x9F3E2B20`）

- **早期启动阶段不画帧**：10M 步自然启动内（不调用 UI 绘制函数），CPU 不会往 SDRAM 或 `0x9F3E2B20` 写入 640×480 帧缓冲；`0x40020000`（DMA）仅被写入 4 个 0。
- **调用 UI 入口即可渲染真实像素**：经 `0x1FB206` 配合真实上下文 `C`（如 `0x9F5BDD30`、`0x9F5B6ED0` 及扫出的 **180 个上下文**）调用 12M 步后，固件将真实 640×480 8bpp 菜单画面写入 **`0x9F3E2B20`**，`d300-ui` 的 `vram` 模式可直接镜像显示并支持实时操作。
- **显示控制器初始化**：`0x14C07E` 向 `0x40040000` 写入 270 笔 / 266 个地址（`+0x14/+0x16` = 640×480 等）；`d300_lcd.c` 在 `D300_LCD=1` 时记录并回读这些寄存器。位串行通路 `0x70000000`（EXPEED 通道 A/B）与 `0x50000000` 均为命令通道，`reg 0x26` 属心跳查询。
- **避坑**：`reglog` 需配合 `-d unimp -D` 才输出；`d300_watch` 已修复 `valid.max_access_size=4`。详见 [`display-controller.md`](qemu-fr/docs/display-controller.md)。

### CF/IDE 控制器与 FR30 片上 DMAC（`0x60000000` / `0x61000000` + `0x0DC0` / `0x0DE0`）

- **单一 CF 卡槽**：D300 实际只有 **一个** CompactFlash 卡槽（Type I/II），对应 `0x60000000`（`0x4000` B，可挂 `D300_CF_IMG`）；`0x61000000` 是同一控制器第二 MMIO 窗口、D300 未接线，模型恒报空槽（`+0x100` 读回 `0x80`）。槽位控制/状态兼容 `dual60`：`+0x100` 默认 `0x2C`、`+0x103` CF IRQ 状态（**W1C**，bit2 完成 / bit3 CD 变化）、`+0x10A` bit0 IRQ 使能（→ `vec 0x2C`）。
- **ATA taskfile**：Memory 模式 `+0x2000..+0x2007`（DATA/ERR/SECCNT/LBA0-2/DEVHEAD/CMD-STAT）与 `+0x200E`，I/O 模式别名 `+0x0200..+0x0207`；支持 `0xEC` IDENTIFY、`0x20/0x21` READ、`0x30/0x31` WRITE 等，未知命令返回 `ERR|ABRT`。只读模式（`D300_CF_RW=0`）写命令直接 `ERR|ABRT`（状态 `0x51`）。
- **FR30 片上 DMAC**：`0x0DC0`（卡槽）/ `0x0DE0`（无卡第二通道），每通道 `0x20` B：`+0x00` 方向/模式（`0x0123` 读 / `0x0213` 写）、`+0x04` 控制兼启动（bit15 使能，完成后自清）、`+0x08` 外设端口、`+0x0C` SDRAM 地址、`+0x18` 字节数；完成 `+0x02` u16 置 `0x2000`（TC OK），并置 `+0x103` bit5 `0x20` + `vec 0x3C`/`0x3D`。`D300_CF` 默认关闭，不影响 35/35 黄金路径。

### 真机 PTP 探测（Bootloader 边界）

见 [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md)：设备使用 PTP 1.0（PIMA 15740:2000）编号，自报 **44 条命令 / 13 个事件 / 21 个属性**（与构造函数 `0x16BC7E` 遍历结果逐条同序一致）；静态表 `0x1CADB0`（16 条）不在能力表内、真机传输层直接 stall；全空间未发现读内存命令，因此 `0x00000000–0x0003FFFF` Bootloader 无法通过 USB-PTP 读取。权限门 `0x9F59EE68` 追踪见 [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md)。

## 文档索引

| 位置 | 放什么 | 从哪里开始看 |
| --- | --- | --- |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | 工程交接与逆向专题（含 [环境变量全表](qemu-fr/docs/device-env-vars.md)、[工具清单](qemu-fr/docs/tools-inventory.md)、显示控制器、设备验收、RealOS 调度长文） | [`code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9 逐轮交接 · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | 阶段文档、升级链归档与 [`progress-log.md`](docs/progress-log.md)（Round 2–88 逐轮进展日志） | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) · [`ghidra-reconstruction.md`](docs/ghidra-reconstruction.md)（仓库外 `<WORKSPACE>/gh\` 的 Ghidra 11.3.2 重建映射：FR 基址 `0x80000`/`0x40000`、11 个持久项目、函数表与模拟器锚点对照） · [`d300-open-source-references.md`](docs/d300-open-source-references.md)（可完善本模拟器的外部开源项目汇总：三梯队分级、按本地开放缺口速查、已集成/明确排除项） · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md)（**强制规定**：每次上传必须同步更新 README + 全仓禁止本地路径，提交前跑 `check_upload_rules.py` 校验） · [`NO_LOCAL_PATHS.md`](docs/NO_LOCAL_PATHS.md)（禁本地路径细则） |
| [`results/analysis/`](results/analysis/README.md) | **273 篇专题报告** + [屏幕画廊](results/analysis/ui_gallery.html)（180 张真实固件屏，三语）+ `screens/`（243 张 PNG）+ `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) 主题索引 |
| [`results/`](results/README.md) | 真机 PTP 探测、RealOS 活跃统计、历史 `frbox/` 存档 | [`results/README.md`](results/README.md) |
| 根目录 | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 已知问题 · [`BUILD.md`](BUILD.md) 构建入口与历史 · [`data/README.md`](data/README.md) 固件说明 · [`emu/NOTICE.md`](emu/NOTICE.md) 许可证 | — |

## 合规与延伸阅读

- `data/B3000112.bin` 为 **D300 1.12B 修改版固件**（64GB FAT32 修复 v3，SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`），发布与下载见 **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**；说明见 [data/README.md](data/README.md)。
- `data/A3000111.bin`、`data/B3000111.bin` 为尼康公司固件镜像（当前仓库历史中已包含，提交 8cdb101），仅用于兼容性分析；如需对外分发请先移除；`emu/fr30.cpu` 与 `emu/fr30-opc.c` 来自 GNU binutils（GPLv3，见 [emu/NOTICE.md](emu/NOTICE.md)）。`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 延伸文档：[qemu-fr/README.md](qemu-fr/README.md)（阶段 1/2 工程细节）· [qemu-fr/docs/README.md](qemu-fr/docs/README.md)（工程专题索引）· [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [d300-open-source-references.md](docs/d300-open-source-references.md)（可完善本模拟器的外部开源项目汇总）· [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md)。
