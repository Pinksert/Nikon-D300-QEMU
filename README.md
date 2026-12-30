# Nikon D300 固件模拟器 · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-当前文档-red?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-README-blue?style=for-the-badge" alt="English"></a>
</p>

> **唯一运行时为 QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）**，支持 Nikon D300 A/B 两段大端序固件（`-M d300-a` / `-M d300-b`）。早期纯 Python 实现 `emu/frbox` 仅保留为**只读 Oracle**，用于生成黄金快照与校验基准。

| 维度 | 现状（2026-12-30，Round 233） |
| --- | --- |
| 指令与语义 | 168/168 编码覆盖；A/B 黄金快照 **35/35 逐位一致**；检查点 **13/13**；逐条 PC 序列零差异 |
| 固件升级链路 | 无 ROM 替身整链跑通（`0x17AC50` → 记录区落盘 → 主升级 → 改写镜像），故障/掉电/负路径/时序 profile 均有回归 |
| 屏显与操作 | 180 个真实固件上下文 640×480 8bpp 屏幕；Web 控制台 + live-cmd 菜单映射（71 状态 / 768 绑定）；[屏幕画廊](results/analysis/ui_gallery.html) |
| 双机 IPC 与协议 | A↔B 确认为 **1 字节全双工 SPI 移位寄存器**；`cmd 0x02` 双固件自然通过（零合成字节，`D300_A_UART3_TX_ANY_RX=1`）；已作为 `--spi-duplex` 合入 `d300_ab_bridge.py` 并持续供时钟，B 侧 TX poll/响应与 A 侧长度门/校验门均动态闭环 |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维中 71 通过，0 SKIP，0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`）；`audit_assertions.py` 审计 **396 个探针文件 0 FAIL / 76 条既有 WARN** |
| 复位与兼容性 | A 侧 `D300_A_D592` / `D300_A_D582` / `D300_A_DMA208` 补齐 `qemu_register_reset`（取消定时器/挂起 IRQ 并清 `regs`/`pending`/`fired`）；`probe_r147` 修复 Python 3.11 f-string 语法（全仓 0 处 PEP 701 嵌套） |
| 代码审查与 B tick 模型 | R185 完成全代码静态/定向审查（494 `.py` 编译 0 失败、130/130 `.sh` `bash -n` 通过、C 危险函数 0 命中、`-Werror` 构建通过、`probe_reset_devices.py` 26/26 PASS），修复 `audit_boundaries.py` 跨盘 `--json` 崩溃、补 `D300_GDB_TIMEOUT` 等文档、加固 `GATE_CACHE`（`emu/*.py` 哈希 + 原子 `mv`）并清理死代码，见 [`code_review_r185_all.md`](results/analysis/code_review_r185_all.md)。新增默认关 B 侧低页 `0x48..0x4F` 周期事件源 `D300_B_TICK48`（固件 `[0x4E]=0x1B` 武装、ISR `0x1A` 应答不拆周期、`0x00` 停表、自带复位；9 PASS），R196 将器件身份锁定为 FR 16-bit Reload Timer ch.0（`0x48`=TMRLR0=`0x80E8`/33000、`0x4E`=TMCSR0）；**真机输入时钟/周期仍未证，默认 5000 us 仅为模型参数**，见 [`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)、[`r196_ki191_reload_timer_ch0_identity.md`](results/analysis/r196_ki191_reload_timer_ch0_identity.md) |
| P1 联动前沿 | 已自然闭环：`flag9 0x1000`（cmd07/05）、`0x800`（cmd09）、`0x100`（`0x82F12` 中间出口，R194），G6 自然写者 `0xAF6B6`（R170），Task4 `flag6 0x80` 清除（`0xAC942` 保留掩码）→`0xAA160` 重武装（R173–R181）；`[0x41A66..68]=0x31×3` 为 B 真实 C01 版本 `"111"`，走 `0x825C6` 属预期、非阻塞（R192 + 勘误）。**当前 4 项开放缺口**：① Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 自然写入源（R217：`/install` 链与 G6 合流，5 处通过 `stacd` 门站点全在 G6 后 `0x8C712`；自然通道 `0x8C7BE→0x8082` 早退，R214/R216/R217）；② A 侧 `[0x560].bit3` 与 A-vec `0x25` 来源（`0x560..0x567` 为字节级串行主控窗口，R189）；③ writer1 `[0x44C90].bit1` 运行期恒 0 且 `[0x3F3FE].bit1` 稀疏脉冲与检查窗错开（R184/R191/R197；`[0x44C92].bit7` 外门已由 R198 排除，2,750/2,750 检查点自然满足；**R203 勘误**：`[0x44C90].bit1` 实有 4 处间接调用静态写者 `0xB6A4C/…`，运行期该路径休眠 + `0xAE564` 活跃清零；`0xAF342` 四门字节属 `0xAF30A` 尾块而非 `0xAF372` 上游）；④ KI#191 真机 0x68000110 递增频率；⑤ A-vec `0x11` 外设请求线（R201/R202）；⑥ `[0xB1].bit6` 外部锁存位真机源与 vec `0x3E` 一次性 FRT IRQ 时序（R209/R211 证 bit6 全镜像 0 置位，bit4 自然置位晚于唯一 ISR ≈2.46e9 步）。R215 闭合 R213 `sel==3` 第一道门的固件侧唯一武装链（`0xE3CE4 描述符→0x8A5CC→0x8A62E sta_tsk(9,0x302)→0xAD74E [0x458D9]=0x68`；纯底座 `0x8A62E` 0 命中，`0xE3CE4` 分派器激活条件与 `[0x3F4CA]` 第二道门仍 OPEN，12 PASS）。R218 闭合 `0xE3CE4` 分派链：表 `0xE3C5C` 53 项 idx11 tag “ES”，Task2 入口 `0x89632` 经 `[0x3F5D2].bit0`/`[0x3FE6A].bits1|2` 门选 reader1 `0x898AA`，`[0x3FE66]` 仅 1 读 2 写且只来自解析器查表，4 处 `sta_tsk(2,0)` 纯底座 40 s×5 全 0；勘误表项数 53 与 `[0x3F4CA]` 派生写者 `0x8A646=5`，handler/下游有效 mode 交集唯一 `0x20`（17 PASS）。详见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §一.1 |
| P2 外设边界 | DIM `IOS[0]`↔ICR vec `0x3F` 默认关联动（`D300_A_DIM_ICR_LINK=1`/`_LINK_SELFTEST=1`，26 PASS，[`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)）；R190 默认关 `D300_A_UART_WAVE_TIMING=1` TX 虚拟时钟定时引擎（27 PASS），R199 默认关 `D300_A_UART_RX_TIMING=1` RX 逐位中点采样定时引擎（23 PASS，[`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md)），R206 默认关 `D300_A_UART_RX_LINE=1` 连续异步 RX 线路/起始边沿/毛刺与时钟容差模型（29 PASS，[`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md)），R212 默认关 `D300_A_UART_TXFIFO_BIND=1` TX FIFO 逐字节与移位寄存器电平绑定诊断模型（34 PASS，[`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md)）；FR60/FR80 手册锚定的 UART/ICR/DIM/TBR/BSM 等默认关规格层见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §一.4 |
| 验收提速 | `gate_all.sh` 保持 `GATE_JOBS=1`/`GATE_INNER_JOBS=1` 兼容，支持 `SKIP_SLOW`、`GATE_TIER_FILTER`、LPT、`GATE_FAIL_FAST`/`GATE_CACHE`/`GATE_DIFF_FILTER`（`GATE_CACHE` 键含 QEMU+固件+全部 `tools` 脚本+`emu/*.py`+`D300_*`+命令行，缓存原子 `mv` 写入）；消除 `fw_full`/`fw_faults` socket 冲突与全局进程断言，按键三探针接 `GATE_INNER_JOBS` 内层池。12 核实测 `GATE_JOBS=12` **328 s**、`GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s** 均 71/71 全绿（较 396 s 提速 23%、较串行 ~1642 s 约 5.4×；`GATE_INNER_JOBS=3` 过订阅 flaky）。R186 从 `a0d5531` 优化包选择性采纳 5 项（并行 `多上下文真实屏幕`、`OUTER_JOBS` 折算、`wait -n`、`GATE_DIFF_FILTER` 底层回退全量、LPT 补 `固件升级负路径`）并拒绝 3 项回退，见 [`r186_gate_opt_bundle_selective_adoption.md`](results/analysis/r186_gate_opt_bundle_selective_adoption.md) |
| 构建基线与 CI | QEMU 上游锁定 `v8.2.9`（commit `327f76f`），`wsl_build.sh --clone` 校验 commit、`--headless` 支持无桌面/容器构建（追加 `--disable-user --disable-dbus-display`）；新增 [`.github/workflows/qemu-fr-build.yml`](.github/workflows/qemu-fr-build.yml) 在 push/PR 时缓存源码、装 `fr-softmmu` overlay 并以 `--headless --enable-werror` 编译 `qemu-system-fr`（v8.2.9 configure 与 `-Werror` 增量构建实测通过；已修正 `runner.temp` 上下文作用域（`Set QEMU source directory` 步骤写入 `$GITHUB_ENV`，并恢复多行 `\` 续行符）） | [`wsl_build.sh`](qemu-fr/tools/wsl_build.sh)、[`qemu-fr/README.md`](qemu-fr/README.md) |
| A 侧 0x560 最小模型 | R200 新增默认关 `D300_A_SER560`（4 旋钮，写 `[0x566]` 后延时请求 A `vec 0x25`/`0x17`）；定向探针 9 PASS / 0 FAIL，30 s 自然链 0 笔 `[0x566]` TX 写、上游 `0xA9560` 未到达，P1 仍 OPEN；R201 进一步证 TX 缓冲 `[0x45622]=1`/`[0x45625]=0` 已自然就绪而 vec `0x11`（`ICR01=0x442`）无请求者、三 PC 30 s×2 全 0（9 PASS，缺口收敛为 vec `0x11` 事件本身），R202 证 `ICR01=[0x442]=0x1A`（level 26）自然使能、排除 ICR 禁用假设，缺口唯一收敛为 vec `0x11` 外设请求线（7 PASS）；见 [`r200_a_ser560_min_model.md`](results/analysis/r200_a_ser560_min_model.md)、[`r201_ser560_upstream_vec11_gate.md`](results/analysis/r201_ser560_upstream_vec11_gate.md)、[`r202_a_vec11_icr01_enable_audit.md`](results/analysis/r202_a_vec11_icr01_enable_audit.md) |
| writer1 直接窗口勘误 | R204 勘误「`[0x44C90].bit1` 无固件写者」的直接窗口假阴性：独立复核并发 R203 的间接 callee `0xB6984` 4 处 `borl #2 @r5`，动态 bit1 恒 0 系路径休眠 + `0xAE564` 活跃清零（7 PASS，工件精简为摘要+样本，[`r204_writer1_44c90_direct_window_erratum.md`](results/analysis/r204_writer1_44c90_direct_window_erratum.md)） |
| writer1 间接写者门控 | R205 证 `0xB57F8` 三重门 `[0x44C93]`/`[0x458F0]`/`[0x458F1]` 自然写均不置 bit7（非阻塞），`0xADF34`/`0xAE014→0xB5846→0xB6984` 休眠唯一原因是两处调用者位于 `0xADEE8 wai_flg(10,0x4400,2)` 下游；`0xAF750` 两次 75 s 稀疏自然命中 1 次，为 `[0x3F3FE].bit1` 脉冲给出自然上游（12 PASS，[`r205_writer1_b57f8_indirect_gate_activation.md`](results/analysis/r205_writer1_b57f8_indirect_gate_activation.md)） |
| writer1 flag10 双窗 | R207 闭合 `wai_flg(10,0x4400,2)` 两窗上游派发链并在 `D300_B_TICK48=1` 下均自然命中（`0xAF648`/`0xAF7B6` 各 1，时间分离），而等待点 `0xADEE8` 0 命中，排除 flag10 等待本身（11 PASS，[`r207_writer1_flag10_4400_unlock_chain.md`](results/analysis/r207_writer1_flag10_4400_unlock_chain.md)） |
| A 侧 FRT_BE 最小模型 | R208 紧邻 `D300_A_SER560` 落地默认关 `D300_A_FRT_BE`（5 旋钮，`[0xAA]` 比较+`[0xBE]` 自由计数→A vec `0x3E`）；纯底座 40 s 实测比较匹配 `#1 cnt=0x0271` 且 ISR `0x08129C` 自然命中，但 `[0xB1]` 未置 `0x50` 门、`0x0A92E8` 未调用（10 PASS，P1 仍 OPEN，[`r208_frtbe_ser560_chain.md`](results/analysis/r208_frtbe_ser560_chain.md)） |
| `[0xB1]` bit6 门控 | R209 闭合 `[0xB1]` 全镜像写者：bit4 由 `0xAF470`/`0xE1BC8` 自然置位（40 s 19 次），bit6 0 固件置位点、0 直接写、31 处 `bandh` 保留或清零 → 归入外部锁存位，精确定位 R208 `vec 0x3E→0x0A92E8` 阻塞（9 PASS，[`r209_b1_bit6_external_latch_audit.md`](results/analysis/r209_b1_bit6_external_latch_audit.md)） |
| `[0xB1]` 精确掩码与一次性 IRQ 时序 | R211 按 `insns-impl.c` 精确掩码补强 R209：全镜像 `[0xB1]` 17 处 `bor*` 无 bit6，50 处 `band*` 中 4 处 `bandh #0xb` 清零 bit6、46 处保留，无直接 `dmov*`/字节/字写；纯底座 40 s × 2 证唯一 vec `0x3E` ISR `0x0812B2` 在 step `1,309,002,544` 见 `[0xB1]=0x22`，而 bit4 自然置位 `0xAF470` 首次在 step `3,772,650,652`（晚 ≈2.46e9 步），一次性 FRT IRQ 无法回头放行 `0x0A92E8`（12 PASS，[`r211_b1_bit4_bit6_gate_mask_timing.md`](results/analysis/r211_b1_bit4_bit6_gate_mask_timing.md)） |
| 持续维护 | 无限次定时任务（每 1 小时）按 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §六 定向推进 P1 单缺口取证、文档/基线同步与闸门优化静态核验（**不跑全量 `gate_all.sh`**），通过 `audit_assertions.py`/`audit_boundaries.py`/`check_upload_rules.py` 后同步 README 并提交推送至 GitHub |
| flag10 模式分派表 | R210 证 3 个 flag10 `0x4400` 等待者与 `0xB57F8` 同由 `0xAEBAA` 按 `idx=0x20-[0x3F4CA]` 查 32 项表 `0xE6CC8`；模式字节 0 处固件写、纯底座恒 0 → idx32 越界且分派器 0 命中（8 PASS，[`r210_flag10_mode_dispatch_3f4ca.md`](results/analysis/r210_flag10_mode_dispatch_3f4ca.md)） |
| 0xE3CE0 分派器激活 | R218 闭合 `0xE3CE4`（表 idx11 tag “ES”/handler `0x8A5CC`）激活链：表 `0xE3C5C` 53 项（勘误 R44 的 51 项），Task2 入口 `0x89632` 门 `[0x3F5D2].bit0==0` 且 `[0x3FE6A].bits1|2==0` 才调 reader1 `0x898AA`，`[0x3FE66]` 仅 1 读 2 写且两写者都在解析器 `0x89A26`/`0x89BEA` 的 `0x89AD2` tag 查表之后，4 处 `sta_tsk(2,0)` 纯底座 40 s×5 全 0；勘误 `[0x3F4CA]` 存在 `0x3F4C8+2` 派生写者 `0x8A646=5`，handler 与下游 `0xAEBAA` 有效 mode 交集唯一 `0x20`（17 PASS，[`r218_e3ce0_dispatcher_activation.md`](results/analysis/r218_e3ce0_dispatcher_activation.md)） |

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

**代码审查修复（R233 模型补强）**：审查发现 `d300_uart_rxovf_clear` 定义后未接入 `nikon_d300.c` 的 FCLx/FE 清 RX 分支，已在 `a == 0x0f` 两处复位路径补调 `d300_uart_rxovf_clear(&u->rxfifo_st)`（清排队、保留粘滞 ORE），并在 `probe_r233_uart_rxfifo_overflow.py` 固化接线断言；`ninja` 0 警告编译、探针 **15 PASS / 0 FAIL**；环境变量文档补充 FCLx/FE 行为与 `DUALFIFO` 同时开启时本模型优先的说明。

**上传闸门脚本修复**：修复 `check_upload_rules.py` 在 pending 模式、待提交集合为空（工作树干净）时误报 `FAIL [规定1] 缺少 README.md` 的逻辑缺陷；抽出纯函数 `check_readme_rule(files, mode)`：空 pending 视为无上传动作放行，非空缺 README 与 `--mode head` 仍严格拦截。已用 5 组正反单元断言验证，并同步 `docs/UPLOAD_RULES.md` 口径说明。

**最新提交**：Round 233（P2 §4 FR80 UART1 接收 FIFO 多字节排队与满溢出默认关模型 `D300_A_UART_RXFIFO_OVF=1`）——新增 `d300_uart_rxovf.c/.h`：按到达顺序排队最多 64 字节；满 64B 后新字节丢弃、既有队列不变并置粘滞 SSR.ORE(bit3)=1；SSR 写 REC(bit7)=1 清 ORE（写 0/0x7F 不清），RDR 读按序弹出，FCLx 只清缓冲不清 ORE；仅 UART1 `reg_size>=16` 生效，不接管既有 IRQ 仲裁、默认路径逐字节零改动；`_SELFTEST=1` 9 组真实纯函数样例 PASS；80 字节一次性 AF_UNIX 注入逐行重放 0 失配（前 64 条 stored=1、第 65 条起 stored=0/cnt=64/ore=1/ssr bit3=1，结束 final_count=64/final_ore=true），默认关 0 条 RXFIFO-OVF 行、legacy RX 62 行；14 PASS，见 [`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md)。

**前序提交（R232 P1）**：Round 232（P1 §1 `[0x3F048]` 全 6 写点穷举与开机回调 `0x88A96` 消费语义）——全镜像 7 处引用 = ISR 读 `0x080BDC` + 6 处装载（`0x88A8A→0x88A96`、`0x883BC`/`0x897AC→0x89CF2`、`0x88430→0x885A6`、`0x89858→0x89BEA`、`0x89A12→0x89B60`）；`0x88A96` 读 `[0x66]` 写 `[0x3F110]`，错误路 `0x88AD2` 清 `[0x3FE68]`/置 `[0x3F405].bit3`，正常路 `0x88AF0` 指针链，两路均不写槽/不置 `[0x3FE6A].bit5`。40 s×2 纯底座仅 `0x88A8A` 自然装 `0x88A96`、其余 5 写点全 0；20 s 外部 `"SS"` 注入 `0x88A96`=2/`0x88AF0`=2/`0x88AE0`=0，槽仍 `{0,0x88A96}`，R231 自锁完整成立，5/5 PASS，见 [`r232_uart0_boot_cb_88a96_slot_writer_enum.md`](results/analysis/r232_uart0_boot_cb_88a96_slot_writer_enum.md)。\n\n**前序提交（R231 P1）**：Round 231（P1 §1 A UART0 槽 `[0x3F048]` 三节点自锁闭环）——`[0x3FE6A].bit5` 唯一置位 `0x89BCA`（∈`0x89B60`）门控 `0x89836`→`0x89858` 装 `0x89BEA`；`0x89BEA` 含 `[0x3FE6A].bit3` 唯一置位 `0x89DB8` 与 `[0x3F5CC]='G'` 唯一写者 `0x89732`，双门经 `0x89E20`/`0x89E2E` 放行 `0x899A0` 装 `0x89B60`，而 `0x89DC8` 全镜像 0 直接引用；开机回调 `0x88A96` 占槽 → 三节点互斥死锁。40 s×2+5 s 默认关+20 s 外部 `"SS"` 注入证三 PC 组全 0、`[0x3F5CC]` 仅开机 0、`[0x3FE6A]` 恒 0，正对照 `[0x3F5D0]` 自然 0→0x11，6/6 PASS，见 [`r231_uart0_slot_selflock_3fe6a_closure.md`](results/analysis/r231_uart0_slot_selflock_3fe6a_closure.md)。\n\n**前序提交（R230 P1）**：[`r230_41a5e_idx_writer_closure.md`](results/analysis/r230_41a5e_idx_writer_closure.md)（14 PASS，闭合 `0xAD112` 分派索引 `[0x41A5E]` 全镜像 4 处 `stb` 写者 `0xACC4E`/`0xACED8`/`0xACEE6`/`0xACEEE` 与 UART3 RX 帧直连链 `[0x41952]→0xACE86/0xACE8A/0xACE90→[0x41A5D]→0xACEE6→[0x41A5E]`；40 s 纯底座 27 笔写入全落静态写者，11 次自然分派 `idx∈{1,2,5,7,9,11,16,18,41,69}` 与 k=7/8/9 的 12 个 idx 集合无交，k=7/8/9 0 次，勘误 R25「写者仅 `0x0ACC4E/0x0ACED8`」）；**Round 229（P1 §1 A UART0 `D300_A_UART0_IRQ=1` 默认关接线落地与 vec `0x1B` 外部 `"SS"` 注入派发缺口）——`nikon_d300.c` 保存 `uart0` 指针并在默认关 `D300_A_UART0_IRQ=1` 下绑定 `rx_vec=0x1B`/`lvl=1`/500000 ns `rx_timer`（`ninja [3/3]` 0 警告），`device-env-vars.md`/`.en.md` 同步登记；16-bit `dmovh` 位宽获 `BGR=0x1457` 实证。3 组 20 s 对照：无注入零影响，外部 AF_UNIX 注入 `"SS"` 触发 `raise RX IRQ vec=0x1b lvl=1`（cnt=2/1）与 `受理中断 vec=0x1B`→`0x080BD4` 各 2 次，但槽 `[0x3F048]` 始终 `{0,0x88A96}`（开机回调），`0x899A0`/`0x89B60` 全 0 → 握手 RX ISR 从未装入，8/8 PASS，见 [`r229_uart0_irq_vec1b_external_ss_closure.md`](results/analysis/r229_uart0_irq_vec1b_external_ss_closure.md)。\n\n**前序提交（R228 P1）**：Round 228（P1 §1 A 侧双串口 QEMU 建模完整度差异与 `0x60..0x67` 16-bit `dmovh` 宽度审计）——`e2b5d5b` 至 HEAD C/H 零改动；`0x60` 丢弃 `d300_a_uart_add` 返回值且无 `D300_A_UART0_IRQ`，`D300_EVT` 属 B 侧注入替身；`0x90` 唯一具备 `D300_A_UART3_IRQ`→vec `0x24`/TX IRQ 与 3 个专属诊断模块。`D300_A_UART=1` 对照实见 `wr 0x00064=0x14`/`0x00065=0x57`/`BGR=0x1457` 证实 16-bit `dmovh` 宽度兼容，但 `0x899A0`/vec `0x1B` 仍 0 → 缺口为 IRQ 接线，6/6 PASS，见 [`r228_uart0_vs_uart3_model_completeness_audit.md`](results/analysis/r228_uart0_vs_uart3_model_completeness_audit.md)。\n\n**前序提交（R227 P1）**：Round 227（P1 §1 `0x90..0x97` vec `0x24` 与 `0x60..0x67` vec `0x1B` 双串口通道闭环）——`0x0AD5EA..0x0AD5F6` 装 `0x0AD28E` 入 `[0x3F078]`，ISR `0x080DB2→0x080DBA→0x080DC8 call r0`（vec `0x24`、ICR `[0x454]`）自然 254 次与 R226 `[0x41952]` 收帧 1:1；`0x0AD67C` 澄清为 `[0x56..0x57]`/`[0x3F040]` 定时器回调安装器（vec `0x19`，582 次），两通道共享 `0xE3C5C` 53 项表与 `[0x3FE66]`，9/9 PASS，见 [`r227_uart3_vec24_vs_uart0_vec1b_closure.md`](results/analysis/r227_uart3_vec24_vs_uart0_vec1b_closure.md)。\n\n**前序提交（R226 P1）**：Round 226（P1 §1 `[0x41952]` 活跃 UART3 RX 缓冲与 `[0x3F9A2]` 冻结状态镜像对照）——`[0x41952]` 唯一直接写者 `0x0AD2A8` 经 UART3 `0x90..0x97`→`0x0AD662`（`btstl #8,[0x90]` + `dmovh #150` + `extub` 取 `[0x97]` RDR）自然收帧 254 次、写入真实 A↔B 字节，但 buf[2..3] 无 `"SS"`、`0x89A26` 0 命中；`[0x3F9A2]` 唯一写者 `0x0A1C4E` 受 `[0x3F8D1].bit5` 门控，门测试步骤 2881545593 早于首次置位 2914529033、源 `[0x41B0E]=0`，冻结为 0；8/8 PASS，见 [`r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md`](results/analysis/r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md)。\n\n**前序提交（R225 P1）**：Round 225（P1 §1 Task 1 入口 `0x8133A` 的 `wai_flg(3,0x2000,2)` 阻塞与双字节位域核验）——`0x8133A` 为 RealOS Task 1 入口（`0xFE014 w1=0x10004`、`0xFE020` 唯一原始 4B 指针），`0x8134A borl #0x8,r0` 经 `fr_bit_rmw` 置 `[0x3F0EB].bit3`，而 `0x819C6 btstl #0x8,r8` 测 `[0x3F0EA].bit3`（不同字节）；纯底座 Task 1 `stacd=0` 自然运行 1 次、自然置 `[0x3F0EB].bit3`，却在 `0x81400` 内 `0x81490 wai_flg(3,0x2000,2)` 40 s 未返回 → `0x81366`/`0x8136C`/`0x813B4`/`0x8199A`/`0x819D2` 全 0；UART ch.0 ICR `[0x44B]=0x1A`、BGR `0x1457`(5207)→`0x0A2B`(2603) 2× 静态身份核实，11/11 PASS，见 [`r225_task1_8133a_wai_flg3_2000_closure.md`](results/analysis/r225_task1_8133a_wai_flg3_2000_closure.md)。\n\n**前序提交（R224 P1）**：Round 224（P1 §1 Task 1 G6 `flag1 0x4000` 第三写者 `0xB6664` 与 `[0x458F0].bit7` 门控上游闭包）——`[0x458F0]` 全镜像 23 处 `ldi:20` 引用闭合为 9 个直接位写者引用点/11 条位写指令、10 处直接位读、4 处指针只读；bit7 唯一置位点 `0xB6560 borh #8`（位于 `0xB5F2C`），清 bit7 仅 `0xB5F24`/`0xB65B8`/`0xB80F2`；`0xB5F2C` 直接调用点 `0xAEC74`/`0xAEDF0`/`0xB801C`/`0xB5816`/`0xB58D4` + 表项 `0xE6CD4`，`0xB57F8` 调用点 `0xADF30`/`0xAE010` + 表项 `0xE6CD0`，外部调用者均在 `wai_flg(10,0x4400,2)` 下游；`0xB65E4` 唯一引用 `0xB5818`（`[0x44C93].bit7==0` 正常分支），入口测 `[0x458F0].bit7` 为 0 则清 `[0x45902]` 返回，为 1 还要求 `mode5=([0x458F1]>>3)∉{3,4}`、`([0x458D9]&0xE0)==0`、`uint8([0x45902]+1)>=10` 才到 `0xB6664 set_flg(1,0x4000)`；`0xAEBAA` 32 项表 idx2/idx3 需 mode=0x1E/0x1D，均不在 `0x8A5CC` arm 门 `0x20..0x3F` 内；纯底座 40 s×3 + 5 s 默认关下 `0xB57F8`/`0xB5F2C`/`0xB65E4`/`0xB6560`/`0xB6664` 与 `0xADF30`/`0xAEC74`/`0xB801C` 全 0，`[0x458F0]` 写值恒 0（正对照 `0xAF6F6`=18），14/14 PASS，见 [`r224_flag1_4000_third_writer_bit7_gate_closure.md`](results/analysis/r224_flag1_4000_third_writer_bit7_gate_closure.md)。

**前序提交（R223 P1）**：Round 223（P1 §1 4 处 `sys_sta_tsk(2,0)` 的开机回调分派闭包）——`0xAD144`（唯一引用开机链 `0x81516`）装 20 项回调表 `[0x3F15C+k*4]`（k=7→`0x880AC` 门控助手、k=8→`0x9EBE0`→`0x880CA`→`0x880FA`、k=9→`0x89A26`→`0x89A5C`；k=0 清零、k=18/19 无表项）；`0xAD112`（唯一调用者 `0xACC9C`）按 `idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`→`fn=[0x3F15C+k*4]` 分派，256 项命令表中 k=7/8/9 索引全集 7:[13,214,215]/8:[14,115,120,216,217]/9:[31,159,218,219]；纯底座 40 s 11 次自然分派 k∈{0,1,2,3,4,18,19}、fn∈{0,0x82572,0x825DC,0x825FC,0x8261C}，k=7/8/9 与 Task2 启动回调 0 次，fn 与当次槽值逐次一致且槽一次性消费（`0x825C4` 清 `[0x3F160]`→0）；`0x8199A`（`0x81998` 为 `ret:d` 延迟槽）仅由 `0x8136C`/`0x813B4` 调用且受 `[0x3F0EA].bit3` 门控，纯底座 0 命中；`0x89BD4∈0x89B60` 与 `0x89BEA` 经 `[0x3F048]` 属 Task2 自引用；4 处启动点全 0，5 s 全默认关对照 6 次分派仍 k=7/8/9 0 次，15/15 PASS，见 [`r223_task2_sta_dispatch_closure.md`](results/analysis/r223_task2_sta_dispatch_closure.md)。\n\n**前序提交（R222 P1）**：（P1 §1 Task 2 四处 `sys_sta_tsk(2,0)` 的 vec `0x1B` / `[0x3F048]` 挂接与 A UART0 建模缺口）——核验 "SS"/"ES" 协议链并精确化 `0x8199A` 入口、`[0x3F0EA].bit3` 门、`0x89BD4∈0x89B60`（非 `0x89BEA`）；纯底座 vec `0x1B` ISR `0x080BD4` 0 命中，`[0x3F048]` 仅 `{0,0x88A96}` 从未装 `0x89B60`/`0x89BEA`，4 处启动点与两处 `[0x3FE66]` 写者全 0，`0x8199A` 及调用者 `0x8136C`/`0x813B4` 全 0；QEMU A UART0 `0x60..0x67` 由 `D300_A_UART` 门控未建，11/11 PASS，见 [`r222_task2_sta_vec1b_uart60_closure.md`](results/analysis/r222_task2_sta_vec1b_uart60_closure.md)。\n\n**前序提交（R221 P1）**：Round 221（P1 §1 vec `0x19` 源归因与 R220「自然命中」勘误）——`d300_ab_bridge.py:854` 默认硬编码 `D300_A_RLT50=1`/`D300_A_RLT50_DELAY_US=500000`，A `0x0050..0x0057` RLT50 默认 `vec=0x19/lvl=0x10`，全 256 向量仅 `0x19→0x080B78`；40 s 对照关 `D300_A_RLT50=0` 后 `FR-A-RLT50 fire` 79→0、`受理中断 vec=0x19` 79→0、`0x080B92` 79→0、`0xAD430`/`0xADFC2` 全 0、B→A 流量 331→9，证 R220 的 78 次中断为诊断合成，6/6 PASS，见 [`r221_vec19_rlt50_diagnostic_source_erratum.md`](results/analysis/r221_vec19_rlt50_diagnostic_source_erratum.md)。\n\n**前序提交（R220 P1）**：Round 220（P1 §1 `0xADFC2` 所在回调 `0xAD430` 的 vec `0x19` 共享槽 `[0x3F040]` 窗口闭包与 R219 门控精确化）——`0xAD430` 由 `0xAD016→0xAD408(r4=1)→0xAD67C` 装入 vec `0x19` ISR `0x080B78`（ICR `[0x449]=0x1A`）的共享槽 `[0x3F040]`；回调内 `0xADF7C` 常量 `r0=0x3F0EA` 使 `0xADF80 btstl #0x2,r0` 恒真，`0xADF82 bne` **跳过** `0xADFB4 wai_flg(4,0x4,2)` 直达 `0xADFC2 set_flg(1,0x4000)`（R219 等待门归因精确化）；纯底座 vec `0x19` 自然 78 次全落 `0xACAFE`(74)/`0xAD4F4`(4) 窗口，`0xAD430` 175 个安装窗口内 0 次 → `0xADFC2` 0 命中，10/10 PASS，见 [`r220_ad430_vec19_slot_window_closure.md`](results/analysis/r220_ad430_vec19_slot_window_closure.md)。\n\n**前序提交（R219 P1）**：Round 219（P1 §1 G6 `flag1 0x4000` 写者闭包与 R170 勘误）；**Round 218（P1 §1 `0xE3CE4` 命令描述符 “ES”/`0x8A5CC` 分派器激活条件与 `[0x3FE66]` 闭包）——全镜像地址寄存器闭包闭合命令描述符表 `0xE3C5C` 为 53 项×12B（idx0..52，末项 `0xE3ECC`，`0xE3ED8` 零终止；勘误 R44 的 51 项口径），idx11 `0xE3CE0` tag=`0x45530001`（“ES”）/handler `0x8A5CC`（R215 的 `0xE3CE4` 是 `+4` handler 槽）；Task2 入口 `0x89632` 门 `[0x3F5D2].bit0==0` 且 `[0x3FE6A].bits1|2==0` 才调 reader1 `0x898AA`，后者以 `[0x3FE66]`×12 查表并 `call [entry+4]`；`[0x3FE66]` 全镜像仅 1 处 `ldub` 读（`0x898B0`）与 2 处 `stb` 写（`0x89AAA`/`0x89C6E`），两写者均在解析器 `0x89A26`/`0x89BEA` 内紧跟 `call 0x89AD2`（53 项 tag 查表）+`extuh r4`；Task2 需先由 4 处 `sys_sta_tsk(2,0)`（`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`，后两处在解析器 “SS” 分支）创建；纯底座 40 s×5 + 5 s 默认关下 Task2 入口/门后调用/解析器/查表/两写者/`0x8A5CC` 与 4 处创建点全部 0 命中；同时勘误 R210/R213「`[0x3F4CA]` 全镜像 0 处固件写入」：直接 `ldi #0x3F4CA` 无写者，但 handler `0x8A5CC` 经 `0x3F4C8+2` 在 `0x8A646` 于 `0x40..0x5F` 分支写 5；handler 仅 `0x20<=mode<=0x3F` 走 `0x8A62E sta_tsk(9,0x302)`，与下游 `0xAEBAA` 有效索引 `1<=mode<=0x20` 的 256 值交集唯一 `mode==0x20`。`probe_r218_e3ce0_dispatcher_activation.py` **17 PASS / 0 FAIL**，见 [`r218_e3ce0_dispatcher_activation.md`](results/analysis/r218_e3ce0_dispatcher_activation.md)。

**前序提交（R217 P1）**：Round 217（P1 §1 Task 4 两条启动通道分流与 Task 1 G6 合流）——23 处 `sys_sta_tsk(4,stacd)` 恰 5 处通过 `(stacd&0x3F)>=5` 门（`0x8C842`/`0x8CF3E`/`0x8CF7E`/`0x8CFC0`/`0x8CFFC`），全部位于 `0x8C712`，仅由 `0x81962/0x8196A` 与 `0x820C8/0x820D0` 调用且均紧随 Task 1 G6 `wai_flg(1,0x4000,2)`；自然通道 `0x81544/0x8154C→0x8C7BE` 写 `[0x3FF5F]=3` 并 `sta_tsk(4,0x8082)` 走早退；纯底座 40 s×2+5 s 默认关证 G6/`0x8C712` 全 0、`/install` 链与 G6 合流，9/9 PASS，见 [`r217_task4_two_start_channels_g6_closure.md`](results/analysis/r217_task4_two_start_channels_g6_closure.md)。

**前序提交（R216 P1）**：Round 216（P1 §1 Task 4 入口 `stacd` 早退门与 `/install` 可达性闭合）——`0x8C486` 为 RealOS Task 4 入口（表 `0xFE064`），`0x8C494..0x8C49E` 以 `r0=(stacd&0x3F)-5`、`btsth #0x8` 判负，`(stacd&0x3F)<5` 走早退 `0x8C57E` 绕过 `0x8C50C`/`0x8EB2C`；全镜像 23 处 `sys_sta_tsk(4,stacd)` 中 `0x8082` 早退而 `0x6`/`0x30`/`0x31`/`0x832` 可通过；`flag2 0x4000` 3 处写者自然置位 2 次排除饥饿，`[0x3FF5F]==8` 仅决定 `0x8E134` 与 `0x8EB2C` 次序；纯底座 40 s×2+5 s 默认关唯一自然 `stacd=0x8082`、早退 1 次、主路径 0 命中，10/10 PASS，见 [`r216_task4_stacd_install_entry_gate.md`](results/analysis/r216_task4_stacd_install_entry_gate.md)。

**前序提交（R215 P1）**：Round 215（P1 §1 Task 9 `sel==3` 必要门的完整静态闭包与定向动态核验）——闭合 `[0x458D9]` 全镜像写者/位操作（3 处 `stb`、2 处 `bandl #0xC`、8 处 `btsth #0xE` 只读测试 sel），仅 `0xAD772` 可改写 `bits5..7←(r4>>8)&7`；全镜像 108 处 `sys_sta_tsk` 无计算 tid，6 处 tid=9 中仅 `0x8A62E sta_tsk(9,0x302)` 合并得 `[0x458D9]=0x68`、`sel=3→0xAEBAA`（位于函数 `0x8A5CC`，唯一原始 4B 引用在描述符表 `0xE3CE4`）；纯底座 40 s×2+5 s 默认关下 `0x8A62E` 0 命中、`0xAD74E` 1 次 r4=1、`sel` 恒 0、`0xAEBAA` 0 命中，12/12 PASS，见 [`r215_task9_stacd_sel3_closure.md`](results/analysis/r215_task9_stacd_sel3_closure.md)。

**前序提交（R214 P1）**：Round 214（P1 §1 A UART1 vec `0x23` 自然派发与 `/install` 改写链闭包，勘误 R188/R195）——A 向量表 vec `0x23`→`0x080D8A`、ICR `[0x453]=0x1A`，纯底座 40 s 与 5 s 全默认关对照均自然命中 7 次，槽 `[0x3F074]` 常驻开机 `0xA67E4` 装入的 `0xA6938`（`[0x8F]` 周期 `0x0→0xC→0xD→0xF` 打开 RX IRQ）；真正休眠的是 `/install` 链 `0x8C50C→0x8EB2C(wai_flg(2,0x4000,3))→0x8EBA0→0x8EC2A(装 0x8ED40)`，7 PC 全 0 命中；附勘误 R202（vec `0x11` ICR 为 `[0x441]` 非 `[0x442]`）。10/10 PASS，见 [`r214_uart1_vec23_install_gate_closure.md`](results/analysis/r214_uart1_vec23_install_gate_closure.md)。

**前序提交（R213 P1）**：Round 213（P1 §1 RealOS Task 9 `[0x458D9]` 五路门控与 `[0x3F4CA]` 消费者闭包）——`0xAEBAA` 模式分派器唯一引用 `0xAD7AC` 位于 RealOS Task 9 入口 `0xAD74E`（任务描述表 `0xFE100`，tid=9/prio=3）；精确解码 `0xAD74E` 对 `[0x458D9]` 的位合并（bit5..7←`(r4>>8)&7`、bit2..4←`r4&7`）与 `sel=[0x458D9]>>5` 五路分派，仅 `sel==3` 通向 `0xAEBAA`，与 R210 `[0x3F4CA]∈[1,0x20]` 构成两道独立必要门；闭合 `[0x3F4CA]` 其余 6 处消费者语义；纯底座 Task 9 自然命中 1 次（`r4=1`、`[SP]=0` 用户栈入口），`[0x458D9] 0->4` 与静态公式逐位吻合、`sel` 恒 0、`0xAEBAA` 与 6 消费者全 0；12/12 PASS，见 [`r213_task9_458d9_gate_and_mode_byte_consumers.md`](results/analysis/r213_task9_458d9_gate_and_mode_byte_consumers.md)。

**前序提交（R212 P2）**：Round 212（P2 §4 FR80 UART1 TX FIFO 逐字节与移位寄存器电平绑定诊断模型）——依据 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.7 FCR1:FSEL、§24.4.8 FCR0、§24.5.3 Fig.24-16/24-17、§24.4.2 Table 24-6、§24.4.4 Table 24-8 与 §24.6 Fig.24-21，新增默认关 `D300_A_UART_TXFIFO_BIND=1`（需 `D300_A_UART_DUALFIFO=1` 且 A-CPU UART1；观测自然 TX 移位事件还需 `D300_A_UART_TX=1`，位宽换算需 `D300_A_UART_BGR_TIMING=1`，附 `_SELFTEST`）：将 FSEL 选中 TX FIFO 的入队/移位弹出/FCR0 清除绑定为 `TXFIFO-BIND op=enqueue/shift/flush`，shift 行输出 `byte/smr/escr/q_before/q_after/bps/bit_ns/bits/frame_ns/start_ns/end_ns/levels=[...]`，把弹出的字节绑定到 Round 84 NRZ/INV 逐位电平与虚拟时钟帧长；11 条自检（8 帧向量 + 非法 `bit_ns` + FIFO 顺序 + FSEL 路由）真实纯函数 11/11 PASS，16 MHz 自然 `05 00` 流量 40 enqueue/19 shift/81 flush 双 FIFO 状态机重放 0 失配、8 MHz 反事实位宽/帧长 2×、默认关同刺激 0 条 TXFIFO-BIND 行、未开 DUALFIFO 门控 0 行。`probe_r212_uart_txfifo_bind.py` **34 PASS / 0 FAIL**，见 [`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md)。

**前序提交（R211/R210）**：R211 `[0xB1]` 精确掩码闭包与 vec `0x3E` 一次性 IRQ 时序错配（12 PASS）；R210 flag10 模式分派表 `0xE6CC8`（8 PASS）。详见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §一.1 与 [`docs/progress-log.md`](docs/progress-log.md)。

**前序提交（R206）**：Round 206（P2 §4 FR80 UART1 连续异步 RX 线路 / 起始边沿 / 毛刺与时钟容差模型）——依据 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13、Table 24-6/7/8 与 §24.4.8 BGR，新增默认关 `D300_A_UART_RX_LINE=1`（需 `D300_A_UART_BGR_TIMING=1`，仅 A-CPU UART1，附加 `_CLK_PPM` 与 `_SELFTEST`）：连续电平段拼接空闲/毛刺/多帧，起始检测只接受空闲→起始跳变且脉宽 ≥ `min_active_ns`，支持 `ESCR:INV` 反相极性，接收端按 `rx_bit_ns=bit_ns+bit_ns*CLK_PPM/1e6` 逐位中点采样并在起始位中点非起始电平时拒绝伪起始，复用 R85/R199 解码与误码；13 条自检（8 帧 + 双帧连续 + 毛刺过滤 + 3 条反事实）真实纯函数 13/13 PASS，16 MHz 注入 4 帧逐采样点 0 失配、8 MHz 位周期 2×、`CLK_PPM=200000` 采样漂移失配、默认关同刺激 0 条 RX-LINE 行。`probe_r206_uart_rx_line.py` **29 PASS / 0 FAIL**，见 [`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md)。

**前序提交（R204/R203）**：R204 对 `[0x44C90].bit1` 直接窗口假阴性勘误（7 PASS）；Round 203（P1 §1 writer1 门控闭包全镜像静态写者与运行期门态取证，检出并勘误两项历史静态口径）——全镜像基本块地址寄存器跟踪闭合 `0xAF342` 四门字节与 `[0x44C90].bit1` 写者：① 勘误 R191，`0xAF342` 无直接 call/分支/立即数/函数指针引用，属 `0x8D392 call @r12→0xAF30A` 路径尾块（`0xAF36E int #0x40` 调 `sys_set_flg(10,0x2000)`，`0xAF370 ret` 与 `0xAF372` 隔开），并非 `0xAF372` 的上游门；② 勘误 R184/R195，`[0x44C90].bit1` 存在 4 处真实固件置位点 `0xB6A4C/0xB6A5A/0xB6A72/0xB6AA8`（`0xB5846 call @r12→0xB6984` 间接调用体内，`0xB5848` 消费），原「全镜像无写者」系 R195 `+0x60` 字节窗口漏扫 callee 的假阴性；③ `[0x3F767]` 有固件位写/清零与 `0x8CD14 stb`，非纯外部锁存位。75 s × 4 `D300_B_TICK48=1` 底座下静态 setter 与 `0xAF342` 路径均 0 命中、`[0x44C90].bit1` 置位 0 次而 `0xAE564` 活跃清零 2,474 次，2,556+2,542 次 `0xADEDA` 检查点与 1 次 `0xAF376` 自然脉冲仍错开；`probe_r203_writer1_af342_gate_closure.py` **11 PASS / 0 FAIL**，见 [`r203_writer1_gate_closure_errata.md`](results/analysis/r203_writer1_gate_closure_errata.md)。

**前序提交（R199）**：Round 199（P2 §4 FR80 UART1 自主逐位 RX 虚拟时钟采样定时引擎）——依据 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13、Table 24-6/7/8、§24.4.8 BGR，新增默认关 `D300_A_UART_RX_TIMING=1`（需 `D300_A_UART_BGR_TIMING=1`，仅 A-CPU UART1）：按 `bit_ns=round(1e9/bps)` 生成逐位电平与每位中点采样偏移 `floor((2*pos+1)*bit_ns/2)`，由独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)` 在采样点/帧末边界推进并记录 `RX-TIMING PLAN/SAMPLE/END`（含 `due/now`、解码数据与 PE/FRE 误码）；10 条自检向量（8 干净 + 2 误码反事实）全 PASS；16 MHz 自然 RX 注入 4 帧逐采样点 0 失配，8 MHz 反事实位周期 2×，默认关同刺激 0 条 RX-TIMING 行。`probe_r199_uart_rx_timing.py` **23 PASS / 0 FAIL**，见 [`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md)。

**前序提交**：Round 198（P1 §1 writer1 外门 `[0x44C92].bit7` 全镜像闭包与同运行门时序取证）——全镜像基本块地址寄存器跟踪闭合 bit7：置位 2 处（`0xAF4CC`/`0xB81BA`）、清零 6 处（含动态活跃 `0xAE55C`）、测试 5 处，与 R183 的 5 处 `wai_flg(10,0x4400,2)` 并列等待者 1:1；90 s `D300_B_TICK48=1` 底座下 `0xAF4CC` 置位 2,499 次、`0xAE55C` 清零 2,498 次，2,750/2,750 次 `0xADEDA` 检查点 bit7=1，**外门自然满足、非 writer1 阻塞**。`probe_r198_writer1_44c92_bit7_gate_closure.py` **12 PASS / 0 FAIL**，见 [`r198_writer1_44c92_bit7_gate_closure.md`](results/analysis/r198_writer1_44c92_bit7_gate_closure.md)。

**近期里程碑（2026-12-30；逐轮详情见 [`docs/progress-log.md`](docs/progress-log.md)）**

| 轮次 | 结论 | 专题报告 |
| --- | --- | --- |
| R217 | 23 处 `sta_tsk(4,stacd)` 按通道分流，5 处通过门站点全在 G6 后 `0x8C712`；`/install` 链与 Task 1 G6 合流（9 PASS） | [`r217_task4_two_start_channels_g6_closure.md`](results/analysis/r217_task4_two_start_channels_g6_closure.md) |
| R216 | Task 4 入口 `stacd` 早退门闭合 `/install` 上游：自然 `0x8082` 走早退 `0x8C57E` 绕过 `0x8C50C`/`0x8EB2C`，`flag2 0x4000` 非饥饿（10 PASS） | [`r216_task4_stacd_install_entry_gate.md`](results/analysis/r216_task4_stacd_install_entry_gate.md) |
| R215 | `[0x458D9]` 全镜像写者闭包与 6 处 `sta_tsk(9,stacd)` 穷举，唯一 `sel==3` 武装站点 `0x8A62E`（`stacd=0x302`）位于 `0x8A5CC`/描述符表 `0xE3CE4`，纯底座 0 命中（12 PASS） | [`r215_task9_stacd_sel3_closure.md`](results/analysis/r215_task9_stacd_sel3_closure.md) |
| R214 | 勘误 R188/R195：vec `0x23` 自然 7 次，阻塞在 `/install` 链 `0x8C50C→0x8EB2C→0x8EBA0→0x8EC2A`（10 PASS） | [`r214_uart1_vec23_install_gate_closure.md`](results/analysis/r214_uart1_vec23_install_gate_closure.md) |
| R213 | RealOS Task 9 `0xAD74E`（`0xFE100`）`[0x458D9]` 五路门控 `sel==3` 与 `[0x3F4CA]` 消费者闭包，纯底座 `sel` 恒 0、`0xAEBAA` 0 命中（12 PASS） | [`r213_task9_458d9_gate_and_mode_byte_consumers.md`](results/analysis/r213_task9_458d9_gate_and_mode_byte_consumers.md) |
| R212 | 默认关 `D300_A_UART_TXFIFO_BIND=1` FR80 UART1 TX FIFO 逐字节与移位寄存器电平绑定诊断模型：enqueue/shift/flush 状态机重放 + 8 帧向量/非法 bit_ns/FIFO 顺序/FSEL 路由 11 自检 + 16 MHz 自然 05 00 流量 0 失配 + 8 MHz 2× + 默认关 0 行（34 PASS） | [`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md) |
| R211 | `[0xB1]` 精确掩码闭包（17 `bor*` 无 bit6、50 `band*` 4 清/46 保留）与一次性 vec `0x3E` IRQ 时序错配（bit4 自然置位晚 ≈2.46e9 步），12 PASS | [`r211_b1_bit4_bit6_gate_mask_timing.md`](results/analysis/r211_b1_bit4_bit6_gate_mask_timing.md) |
| R209 | `[0xB1]` bit4 自然置位与 bit6 外部锁存位全镜像闭包，9 PASS | [`r209_b1_bit6_external_latch_audit.md`](results/analysis/r209_b1_bit6_external_latch_audit.md) |
| R206 | 默认关 `D300_A_UART_RX_LINE=1` FR80 UART1 连续异步 RX 线路模型：起始边沿/毛刺过滤/反相极性/时钟容差，13 自检 + 16 MHz 4 帧 0 失配 + 8 MHz 2× + `CLK_PPM=200000` 反事实 + 默认关 0 行（29 PASS） | [`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md) |
| R203 | writer1 门控闭包全镜像静态写者与运行期门态取证：勘误 R191（`0xAF342` 属 `0xAF30A` 尾块，非 `0xAF372` 上游）与 R184/R195（`[0x44C90].bit1` 存在 4 处间接调用静态写者；运行期路径休眠 + `0xAE564` 清零致恒 0），11 PASS | [`r203_writer1_gate_closure_errata.md`](results/analysis/r203_writer1_gate_closure_errata.md) |
| R202 | `ICR01=[0x442]=0x1A` 自然使能核验，排除 vec `0x11`「ICR 未使能」假设，缺口唯一收敛为 vec `0x11` 请求线（7 PASS） | [`r202_a_vec11_icr01_enable_audit.md`](results/analysis/r202_a_vec11_icr01_enable_audit.md) |
| R201 | R200 上游 vec `0x11`/`0xA9560` 可达性：TX 缓冲自然就绪而 vec `0x11` 三 PC 全 0（9 PASS） | [`r201_ser560_upstream_vec11_gate.md`](results/analysis/r201_ser560_upstream_vec11_gate.md) |
| R200 | 默认关 `D300_A_SER560` 最小回显模型与上游可达性核验（30 s 自然链 0 笔 `[0x566]` TX 写，9 PASS） | [`r200_a_ser560_min_model.md`](results/analysis/r200_a_ser560_min_model.md) |
| R199 | 默认关 `D300_A_UART_RX_TIMING=1` RX 自主逐位采样定时引擎（8+2 自检、16 MHz 4 帧 0 失配、8 MHz 2× 反事实、默认关 0 行，23 PASS） | [`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md) |
| R198 | `[0x44C92].bit7` 外门闭包（2 置位/6 清零/5 测试，与五等待者 1:1），2,750/2,750 检查点 bit7=1 自然满足；活跃写者 `0xAF4CC`/`0xAE55C`（12 PASS） | [`r198_writer1_44c92_bit7_gate_closure.md`](results/analysis/r198_writer1_44c92_bit7_gate_closure.md) |
| R197 | `D300_B_TICK48=1` 下 11,413 次 `0xADEDA` 检查点与 `[0x3F3FE].bit1` 脉冲窗重合恒 0（7 PASS） | [`r197_writer1_btick48_pulse_window.md`](results/analysis/r197_writer1_btick48_pulse_window.md) |
| R196 | KI#191：B `0x48/0x4E` 锁定为 FR 16-bit Reload Timer ch.0，全量扫描确认启动区 6 处 `dmovh`、`0x0404AC` 0 调用者；真机输入时钟/周期仍未证 | [`r196_ki191_reload_timer_ch0_identity.md`](results/analysis/r196_ki191_reload_timer_ch0_identity.md) |
| R195 | `0x8ED40` 无字节状态机、不读 RDR，`0x55 0x57` 非协议帧；安装 `0x8EC2A` 后缺自然 vec `0x23` 事件（7 PASS） | [`r195_uart1_rx_callback_protocol.md`](results/analysis/r195_uart1_rx_callback_protocol.md) |
| R194 | `0x82E2A` 中间出口 `0x82F12` 自然写 `flag9 0x100`；登记 R192 勘误（7 PASS） | [`r194_82e2a_flag9_100_exits.md`](results/analysis/r194_82e2a_flag9_100_exits.md) |
| R193 | `[0x6].bit2` 全镜像无固件写者，双门阻止 `[0x3FDF6]` 源块拷贝（8 PASS） | [`r193_6_bit2_3f7c9_gate.md`](results/analysis/r193_6_bit2_3f7c9_gate.md) |
| R192 | `0x31×3` 勘误为 B 真实 C01 版本 `"111"`（Ver.1.11），走 `0x825C6` 属预期、非 P1 阻塞（8 PASS） | [`r192_41a66_aa_handshake_branch.md`](results/analysis/r192_41a66_aa_handshake_branch.md) |
| R191 | `[0x3F3FE].bit1` 稀疏脉冲与 8,094 次 `0xADEDA` 检查点错开，裁决 R153/R184（11 PASS） | [`r191_writer1_3f3fe_bit1_pulse_window.md`](results/analysis/r191_writer1_3f3fe_bit1_pulse_window.md) |
| R190 | 默认关 `D300_A_UART_WAVE_TIMING=1` 自主逐位 TX 虚拟时钟定时引擎（27 PASS） | [`r190_uart_wave_timing.md`](results/analysis/r190_uart_wave_timing.md) |
| R189 / R188 | A vec `0x25`/`0x560..0x567` 串行主控窗口契约（10 PASS）；排除 A 自发 TX 闭环（10 PASS） | [`r189_a_vec25_560_bit3_contract.md`](results/analysis/r189_a_vec25_560_bit3_contract.md)、[`r188_uart1_natural_source_closure.md`](results/analysis/r188_uart1_natural_source_closure.md) |
| R186 / R185 / R184 / R183 | 闸门优化选择性采纳 5 项；`D300_B_TICK48` 模型与全代码审查；`[0x44C90].bit1` 三门审计；flag10 OR 等待语义 | [`r186_gate_opt_bundle_selective_adoption.md`](results/analysis/r186_gate_opt_bundle_selective_adoption.md)、[`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)、[`r184_writer1_gate_bit1_44c90_audit.md`](results/analysis/r184_writer1_gate_bit1_44c90_audit.md)、[`r183_writer1_flag10_4400_or_wait.md`](results/analysis/r183_writer1_flag10_4400_or_wait.md) |
| R182 / R181 / R180 | `[0x560].bit3` 门；`reglog-on-pc2` 双 PC 同运行；B vec `0x18` 审计（含 ISR `0x1A` 应答勘误） | [`r182_a_560_bit3_vec25_gate.md`](results/analysis/r182_a_560_bit3_vec25_gate.md)、[`r181_flag6_80_same_run_rearm.md`](results/analysis/r181_flag6_80_same_run_rearm.md)、[`r180_b_vec18_icr08_source_audit.md`](results/analysis/r180_b_vec18_icr08_source_audit.md) |
| R172–R157 | DIM↔ICR 联动、Task6 启动链、`D300_A_D582`/`D300_A_DMA208` 默认关模型、延迟 UART1 诊断注入 | [`docs/progress-log.md`](docs/progress-log.md)、[`results/analysis/README.md`](results/analysis/README.md) |

**文档分工与每轮整理（README 不随轮次膨胀）**：本文件只维护当前状态与入口；活跃问题见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)，`Round 171+` 进展见 [`docs/progress-log.md`](docs/progress-log.md)（R27–170 归档于 [`docs/archive/progress-log-r27-r170.md`](docs/archive/progress-log-r27-r170.md)），专题报告见 [`results/analysis/README.md`](results/analysis/README.md)（完整逐轮表见 [`round-index-r28-r198.md`](results/analysis/round-index-r28-r198.md)、[`round-index-r199-r209.md`](results/analysis/round-index-r199-r209.md)、[`round-index-r210-r222.md`](results/analysis/round-index-r210-r222.md)）。**定时任务每轮**按 [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) 整理精简并运行 `qemu-fr/tools/audit_docs.py`，保持活跃文档 ≤100 KB、0 断链。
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
Nikon-D300-QEMU/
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
├── results/                 # 386 篇专题报告、屏幕画廊与探测产物（analysis/、ptp/、realos/ 等）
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
| [`docs/`](docs/README.md) | 跨阶段专题、规范与 [`progress-log.md`](docs/progress-log.md)（Round 2–215 逐轮进展日志）+ 历史归档（索引见 [`docs/README.md`](docs/README.md)） | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md)（CF 文件 I/O + 固件升级检测链 + 附录 A `B3000112`/`B3000111` 全量 diff 审计） · [`natural-boot-cf-trace.md`](docs/natural-boot-cf-trace.md)（自然启动到 CF 卡检/挂载） · [`ghidra-reconstruction.md`](docs/ghidra-reconstruction.md)（仓库外 `<WORKSPACE>/gh\` 的 Ghidra 11.3.2 重建映射：FR 基址 `0x80000`/`0x40000`、11 个持久项目、函数表与模拟器锚点对照） · [`d300-open-source-references.md`](docs/d300-open-source-references.md)（外部开源参考：三梯队、按缺口速查、已集成/明确排除项） · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md)（**强制规定**：每次上传必须同步更新 README + 全仓禁止本地路径，提交前跑 `check_upload_rules.py` 校验；含完整本地路径口径） |
| [`results/analysis/`](results/analysis/README.md) | **386 篇专题报告** + [屏幕画廊](results/analysis/ui_gallery.html)（180 张真实固件屏，三语）+ `screens/`（243 张 PNG）+ `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) 主题索引 |
| [`results/`](results/README.md) | 真机 PTP 探测、RealOS 活跃统计、历史 `frbox/` 存档 | [`results/README.md`](results/README.md) |
| 根目录 | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 已知问题 · [`BUILD.md`](BUILD.md) 构建入口与历史 · [`data/README.md`](data/README.md) 固件说明 · [`emu/NOTICE.md`](emu/NOTICE.md) 许可证 | — |

## 合规与延伸阅读

- `data/B3000112.bin` 为 **D300 1.12B 修改版固件**（64GB FAT32 修复 v3，SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`），发布与下载见 **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**；说明见 [data/README.md](data/README.md)。
- `data/A3000111.bin`、`data/B3000111.bin` 为尼康公司固件镜像（当前仓库历史中已包含，提交 8cdb101），仅用于兼容性分析；如需对外分发请先移除；`emu/fr30.cpu` 与 `emu/fr30-opc.c` 来自 GNU binutils（GPLv3，见 [emu/NOTICE.md](emu/NOTICE.md)）。`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 延伸文档：[qemu-fr/README.md](qemu-fr/README.md)（阶段 1/2 工程细节）· [qemu-fr/docs/README.md](qemu-fr/docs/README.md)（工程专题索引）· [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [d300-open-source-references.md](docs/d300-open-source-references.md)（可完善本模拟器的外部开源项目汇总）· [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md)。
