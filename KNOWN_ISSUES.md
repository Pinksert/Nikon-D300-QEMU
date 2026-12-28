# Known Issues

> 2026-12-27 整理：本文件只维护**当前**仍开放的已知问题、验证边界与高频方法论陷阱；逐轮取证细节已移入 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md)（Round 17–65 内联明细与 Round 28–65 补充记录）及 [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md)（2026-12-24 整理前全文快照，含 Round 1–17），更早的 KI#1–#422 台账见 [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指上述归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2026-12-29）

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 上传规范 | 两条硬性规定（2026-12-27 起强制）：① 每次上传必须同步更新 `README.md` 当前状态段；② 全仓禁止本地主机路径（客户机 `A:\` 与 `$HOME/d300work` 可移植变量豁免）。统一由 `check_upload_rules.py` 校验 | [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`GATE_TIERS: SPEC=37 PARITY=8 BASELINE=5 STUB=21`；Round 55/56 复跑 `gate_r55.log`/`gate_r56.log` 均 71/71，Round 62 全量 71/71；Round 64 全量 70/71 + D442 并发冲突单独复跑 28/28 → 合并 71/71） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：289 个探针 0 FAIL / 75 条既有 WARN**；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **276 篇**（`results/analysis/*.md`，不含该目录 README）+ `screens/` 243 张 PNG + `artifacts/`（`r3_*`–`r125_*`） | [`results/analysis/README.md`](results/analysis/README.md) |
| 最近提交 | Round 125（0x0A1798 唯一上游调用链 0x0988E0→0x098924→调度器 0x0A156C 与 Task5 派发门：`probe_r125_mode_refresh_caller.py` **15 PASS / 0 FAIL**（静态/纯函数 7 + 动态 8，纯取证未改 C/H、未新增环境变量；沿用既有默认关只读观测 `fr-cpu.stw-*`/`reglog-*`）。静态：`0x0A1798` 无任何 `ldi:20` 直接引用；调度器 `0x0A156C` 全镜像唯一引用 `0x09898C ldi:20 #0x0A156C,r12` + `0x098990 call @r12`（RP=0x098992）；调用者 `0x098924` 唯一 caller `0x0988E2 call rel12=0x20`（函数 `0x0988E0`），进入后 `0x098936 ldi:20 #0x0A62D8,r12` + `0x09893A call @r12` 先调 G1 flag4 模块入口；`0x0988E0` 全镜像 `ldi:20` 引用恰 2 处 `0x08C4B4`/`0x08C5CA`（Task5 派发段，两处门均 `btsth #8,[r14-6]` 掩码 0x80 = `[0x46636].bit7`，`beq` 跳过 ldi+call）；调度器 `0x0A157C..0x0A158E` 9 个 `call rel12` 目标第 2/3 个即 `0x0A1798`/`0x0A1A32`（纯函数 `rp_value`/`resolve_callsite`/`gate_invocations` 非恒真）。动态（方案 B + G1+G2）：调度器 2 次命中（步 4,380,778,363 / 4,579,539,406，`r12=0x0A156C`）；`stw 0x46614 len4` 上 `pc=0x0A156C` 的 `st rp,@-r15` 恰 2 条、new 均 **0x098992**（同槽另有 `0x08E170`/`0x08E60C`/`0x0989C6`/`0x099802`/`0x09A124`/`0x09A1F4`/`0x09A2AC` 其它 pc 写，pc 过滤非空转）；`reglog 0x098990` 2 次（`r12=0x0A156C`，步 2,987,532,480 / 3,189,579,528）；`reglog 0x098936` 2 次（`r12=0x0A62D8`，步 2,972,418,756 / 3,174,810,042，早于调用点）；base 负对照（无 SPI_GATE）同样 2 次、压栈 new 0x098992（`b_count=206` vs 方案 B 375）；同运行 `stw 0x3F8D0 len1`：调度器两次（4,472,658,658 / 4,679,975,966）均早于 `[0x3F8D0]` 首次带 bit7（0x9E 步 5,432,452,188）与首次带 bit5（0xBE 步 5,507,241,440），运行末 0xBE，`0x0A1794 bandl` 0x02→0x00 紧接第 2 次命中后 28 步（调度器首个 callee 0x0A1758 尾段）→ 瓶颈精确为「Task5 派发门两次之后不再重入调度器」+「`0x098924` 内 `[0x3F99A]`/`[0x3FEBA]` 模式判定语义未还原」，见 [r125_mode_refresh_caller.md](results/analysis/r125_mode_refresh_caller.md)）；前次 Round 124（B→A cmd 0x05/0x07 载荷落入 a_p2 + 状态拷贝链 0x0A17A8/0x0A1A3A 双门与求值时序：`probe_r124_cmd05_payload_chain.py` **19 PASS / 0 FAIL**（静态/纯函数 8 + 动态 11，纯取证未改 C/H、未新增环境变量；沿用既有默认关只读观测 `fr-cpu.stw-*`/`reglog-*`/`dumpmem-*`）。方案 B + G1+G2 下 `0x0AD716`（memcpy 循环 `stb`）按 A 表 `a_w0` 把 RX 帧 `0x41954`（RX+2）逐字节拷入 A 表 `a_p2`：cmd 0x05 恰 33 条写 `0x41A9A..0x41ABA` = P5（`[0x41AAF]=P5[21]=0x00`）、cmd 0x07 恰 18 条写 `0x41ADC..0x41AED` = P7（现场 `r0=a_p2+i`/`r5=0x41954+i`/`r6=len-1-i`/`r10=0x41A5E`，步距 11）；静态证 `0x0A1798` 展开拷贝链1（`0x0A17A8` 起 33 对 `[0x41A9A+i]→[0x3F92E+i]`，门=`[0x3F8D0]` bit5 0x20，`[0x3F943]` 即链1 索引 21 ← payload5[21]，模式门 `0x0A61F8..0x0A6206` 为 `lsr #6; cmp #3`）与链2（`0x0A1A3A` 起 18 对 `[0x41ADC+i]→[0x3F970+i]`，门=bit7 0x80）；动态证 `[0x3F8D0]` 自然升至 0xBE（bit5+bit7 均置起）但 `0x0A1798` 仅被调用 2 次（步 ~4.4e9/~4.6e9，当时位图 0x00/0x02）且 `max(门步) <` 载荷填充首步 → 瓶颈精确为「位图置起后无人重入 `0x0A1798`」，且当前 P5[21]=0x00 亦不满足 `>>6==3`；base 负对照 `0x0AD716` 0 条写（依赖方案 B），见 [r124_cmd05_payload_chain.md](results/analysis/r124_cmd05_payload_chain.md)）；前次 Round 123（B→A cmd 0x07/0x05 逐帧语义对齐 + Task1 G2 门自然放行：`probe_r123_b2a_frame_align.py` **20 PASS / 0 FAIL**，纯取证未改 C/H；方案 B 下 `[0x41A5E]` 自然装载 01,02×4,04,18,03,11,15,2C,01,07,29,05,45,0B，`[0x3F0EA]` 经 `0x0825E0`→`0x082600` 完成 0x10→0x30 双边握手，仅 G1 注入时 `0x081656` 恰命中 1 次（G2 放行），base 负对照 0 命中；沿用 Round 122 的 `fr-cpu.stw-*`，见 [r123_b2a_frame_align.md](results/analysis/r123_b2a_frame_align.md)）；前次 Round 122（非扰动写监视 `fr-cpu.stw-*` + 纯默认定点 `0x46630..0x4663F` 写者：`qemu-fr/target/fr/` 新增默认关 `fr-cpu.stw-addr`/`stw-len`/`stw-max` 三属性 + `HELPER(fr_storewatch)`，16 个 st 型指令调用点收敛到 `fr_do_store`（仅 `stw_len != 0` 时在 `qemu_st` 前插一次 helper，默认零 TCG 指令），不装 MMIO/不改 TB 切分故不扰动（纯默认 35 s `phase=spi`/`b_count=65`）；`0x46630..0x4663F` 7 次写逐条点名：`0x08C492 sth` 把 `r4=0x8082` 写到 `[r14-6]=[0x46636]`（`[0x46636]=0x80` 写者），此后到 35 s 结束无任何清除写 → 更正 Round 120「此后 bit7 不再为 1」（门一次求值因 Task5 入口 `0x08C486` 只执行一次，该区为 Task5 栈帧/局部区）；`0x3F8D0` 3 条（BSS 4B `st` + 两次 `orb`，bit5 未置起）与 Round 121 互证；负对照 0 条；`probe_r122_storewatch.py` 10 PASS，默认路径零改动，见 [r122_storewatch.md](results/analysis/r122_storewatch.md)）；前次 Round 121（`D300_WATCH` 读穿透修复 + 监视窗扰动取证：`d300_watch.c/.h` 加窗前用 `memory_region_find` 取底层 RAM 宿主指针 `backing`、reset `memcpy(shadow, backing)`、写同步回 `backing`、读日志 `fflush`，仅 `D300_WATCH` 非空建窗；`0x46634` 装窗令 d300-a 15 s 双机卡 `c01`/`b_count=1`/0 W，独立 `-d in_asm` TB 671→26173、`0xfc018` 消失 → **撤回 Round 120「`0x46636` 35 s 零写」证据口径**；非扰动对照 `0x3F8D0` 窗纯默认 35 s：W 6 条 = BSS 清零循环 `0x080518`（`00→00`，清 `[0x3F000,0x4592C)`）+ 置位辅助 `0x0AD0CA` 两次 `00→02→06`（bit5 未置起），R 13 条；纯默认无窗 `logw`：`[0x46634]=0x00008082`、`[0x3F8D0]=0x02000000`；`probe_r121_watch_through.py` 11 PASS，默认路径零改动，见 [r121_watch_through.md](results/analysis/r121_watch_through.md)）；前次 Round 120（Task5 派发链 `btsth #0x8,[r14-6]` 内存字节门实证 + `nikon-firmware-tools` `FrInstructionSet.java` 第三方语义 oracle：8 条 4 位立即数位操作 128 组掩码 / 8192 组 btst N/Z / 24576 组回写值三方一致，且三方一致确认 `btstl/btsth` 操作数是 `@Ri` 指向的内存字节；纯默认 35 s 实证 `[0x46636]=0x80` → `0x08C5C6` 门真 → `0x0988E0`/`0x0A156C` 自然命中，更正 Round 117–119 的门假口径；`probe_r120_task5_dispatch_oracle.py` 12 PASS，见 [r120_task5_dispatch_oracle.md](results/analysis/r120_task5_dispatch_oracle.md)）；前次 Round 119（`[0x3F8D0]` 事件位图自然置位链 + 模式初始化单次求值缺口：`0x0AD0B0` 位图辅助经 `0x0AD030←0x0ACC90` 自然置起索引 1/2/7/5（bit5 在门 `0x0A1798` 单次求值之后才置起），源块 `[0x41A9A..]` 门后由 `0x0AD716` 填充且 `[0x41AAF]=0x00`，`probe_r119_event_bitmap_bit5.py` 16 PASS，见 [119_event_bitmap_bit5.md](results/analysis/r119_event_bitmap_bit5.md)）；前次 Round 111（方案 B 默认关 `D300_CTR5C_TX_IRQ_SPI_GATE=1`：`tx_bytes_sent>=8` 后停 CTR5C 自时钟、B vec 0x1B 改由 A SPI RX 字节逐拍驱动；`probe_r111_tx_irq_spi_gate.py` 11 PASS，同时保住 MOSI `cmd 0x03`/`0x2C` 与 MISO 完整 `01 03 31 31 31 68 00 00`、`xfers` 149→355，但 `0x12E6A2` 出队仍 0，见 [`r111_tx_irq_spi_gate.md`](results/analysis/r111_tx_irq_spi_gate.md)）；前次 Round 110（承接 `r117_zack1_trace` 根因：`d300_ctr5c.c` 自时钟连发 7 字节覆盖桥接器单字节 `miso_latch`，落地方案 A 默认关 `miso_fifo` 轻量 FIFO；`probe_r110_miso_fifo.py` 12 PASS，FIFO=True 消除 `00/01` 交替、MISO 完整送达 `01 03 31 31 31 68 00 00`、b 206→375/A 复位 36→21，但 `0x12E6A2` 出队仍 0，见 [`r110_miso_fifo.md`](results/analysis/r110_miso_fifo.md)）；前次 Round 106–109（落地外部补丁包 3 个 B-CPU 取证探针 + 默认关 `D300_A_UART3_TX_ZERO_ACK`：`probe_r106_b_cmd03_handlers.py` 10 PASS、`probe_r107_b_ipc_entries.py` 18 PASS、`probe_r108_b_ipc_queue.py` 6 PASS，证实 B→A 入队 `0x12E6F8`×6/`set_flg(3,0x08)`×6 但 `0x12E6A2` 出队仍 0；A/B 对照 b 181→206/xfers 144→149，见 [`r106_r109_b_ipc_probe.md`](results/analysis/r106_r109_b_ipc_probe.md)）；前次 Round 105（按 §1 P1「A↔B 真实 IPC」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13 / §24.5 Table 24-12 与 R49 静态反汇编 `0x0ACFEE..0x0AD442`，闭环 R104 遗留「滑窗未与固件 `[0x41848]` 长度计数 / `[0x41A56]` 累加器 RAM 状态绑定」，在 UART3（`0x90..0x97`/vec `0x24`）逐字节 RX 路径落地只读客户机 RAM 的长度门 `0x0AD304..0x0AD314` 与校验门 `0x0AD316..0x0AD322` 7 纯函数默认关诊断模型 `d300_uart3_rxgate.c/.h` + `D300_A_UART3_RXGATE=1`：真实双机自然 RX 33 条 `IPC3-RXGATE` 独立纯函数逐行重放 0 失配、`w41848∈{0000,0002,0003,0005}`/count/accum/eval/len 非恒真、末字节累加 `0x0002+FE=0x0100`/`+FF=0x0101` 与失败位 `|=0x09`/`|=0x0C` 由 17 条纯函数样例确定性覆盖，默认关 0 行、不接管 UART3 寄存器/定时器/IRQ、不改客户机内存、不伪造上游事件，`probe_r105_uart3_rxgate.py` 19 PASS/0 FAIL，见 [`r105_uart3_rxgate.md`](results/analysis/r105_uart3_rxgate.md)）；前次 Round 104（按 §1 P1「A↔B 真实 IPC」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，闭环 R103 遗留「UART3 字节级 IPC 帧接收与 `0x0AD316` 校验门运行期自然联动」，在 UART3 逐字节 RX 路径落地 11 字节滑动窗口与校验门 4 纯函数默认关诊断模型 `d300_uart3_frame.c/.h` + `D300_A_UART3_FRAME=1`：真实双机自然 RX 字节流 23 条 `IPC3-FRAME` 独立滑窗+校验门重放 0 失配、`gate∈{0,1}`、首字节 6 值非恒真、窗口 21 `01 00×9 FE` 通过 `0x0AD316` 契约帧，默认关 0 行、不接管 UART3 中断/定时器/不改客户机内存/不伪造上游事件，`probe_r104_uart3_frame.py` 18 PASS/0 FAIL，见 [`r104_uart3_frame.md`](results/analysis/r104_uart3_frame.md)）；前次 Round 103（按 §1 P1「A↔B 真实 IPC」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.4.1·§24.13.1 Table 24-18 / §24.4.8 BGR，首次把 A↔B IPC 真实物理端口 UART3（`0x90..0x97`，vec `0x24`）寄存器配置锚定到同家族一手规格并对照 Round 50/58 统一 11 字节帧契约，落地 6 纯函数默认关诊断模型 `d300_uart3_ipc.c/.h` + `D300_A_UART3_IPC=1`：role（mode2 主控/从属/非 mode2）、ESCR:L2L1L0 帧位数、BGR `b=Φ/(v+1)`、SCR 控制位紧凑编码、`X 00×9 Y`（`X+Y==0xFF`、`frame[9]==0`）核验；客户机自然 `SMR=0x43`/`ESCR=0x80`/`SCR=0x83`/`BGR=0x0031` 解码 role=1/bits=8/bps=320000/flags=0x07，闭环 R102 遗留「UART3 SMR 字节视图沿用固件实测」；`probe_r103_uart3_ipc.py` 19 PASS/0 FAIL，仅诊断不接管 UART3 中断/定时器/不伪造上游事件，默认关零改动，见 [`r103_uart3_ipc.md`](results/analysis/r103_uart3_ipc.md)）；前次 Round 102（按 §4 P2「外设时序近似」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.5.2，落地 A-CPU UART1 时钟同步 mode 2 位串行移位编解码与 SCKE/SOE/BDS 门控 7 纯函数默认关模型 `d300_uart_sync.c/.h` + `D300_A_UART_SYNC=1`：mode 2 帧仅含 5..9 位数据、BDS 定位序、ESCR:INV 定极性、SCKE 主控输出帧位数个 SCK、SOE 仅门控 TX 引脚，闭环 R81/R84 边界、服务 P1 §1 A↔B IPC 链路语义；`probe_r102_uart_sync_mode2.py` 20 PASS/0 FAIL，默认关零改动，见 [`r102_uart_sync_mode2.md`](results/analysis/r102_uart_sync_mode2.md)；同轮闭环修复 R89 遗留 R76 探针正则 `tx=%d` 回归）；前次 Round 101（按 §1 P1「cmd 0x03+ / Task1 启动链」承接 Round 99 时序分离，用有序事件源 `evtat-on-pc=0x0AD316` 投 `set_flg(4,0x2000)`+`set_flg(9,0x1000)` 首次经固件自身代码打通 G1→G2→G3→bit3→精确 `cmd 0x03` 全链，实证 G2 flag9 `0x1000` 为咽喉；`probe_r101_cmd03_fullchain.py` 16 PASS/0 FAIL，诊断反事实非自然外设源，见 [`r101_cmd03_fullchain.md`](results/analysis/r101_cmd03_fullchain.md)）；前次 Round 100（按 §4 P2 主线、依据 FR80 MB91610 Ch.20 把 Round 88 TMCSR 位解码/CSL 分频诊断接到 RLT50 真实到期路径，落地默认关下溢 UF 标志、W0C 清除、RELD 重装与 CSL 分频周期联动状态机 `d300_rlt_uf.c/.h` 5 纯函数 + `D300_A_RLT_UF=1`：one-shot 0x0A→0x0C / reload 0x1A→0x1E 重装 / `INTE&&UF` 中断 / CSL 32 倍与 Φ 缩放，`probe_r100_rlt_uf.py` 26 PASS/0 FAIL，默认关零改动，见 [`r100_rlt_uf.md`](results/analysis/r100_rlt_uf.md)）；前次 Round 99（按 §1 P1「cmd 0x03+ / Task1 启动链」首次实证时序分离为命令推进必要条件：`probe_r99_ipc_timing.py` 13 PASS，锚 cmd02 校验点 `0x0AD316` 待握手后投 `set_flg(4,0x2000)` → G1 解除、MOSI 首破恒 0x02 发出 `0x04`/`0x18`/`0x2c`，G2 与精确 cmd 0x03 仍开放，见 [`r99_ipc_timing.md`](results/analysis/r99_ipc_timing.md)）；前次 Round 98（依据 [`d300-open-source-references.md`](docs/d300-open-source-references.md) §2 第二梯队 `magiclantern_70D`/`qemu-eos`「MPU 消息组分类 + 0 unknown 验收」方法论，落地 A↔B IPC 结构化消息组目录 `ipc_msgcat.json` + `probe_r98_ipc_msgcat.py` 11 PASS：A 表 80/B 表 70 一手解析、MATCH 59/DIFF·SPEC 11、真实双机 0 unknown IPC messages，排除未知命令致停拍假设，见 [`r98_ipc_msgcat.md`](results/analysis/r98_ipc_msgcat.md)）；前次 Round 97（按 §1 P1 主线落地「A↔B 双固件链接状态机」确定性验收探针 `probe_r97_ab_link_state.py` 20 PASS/0 FAIL，确认 C01 协商 + 1B 全双工 SPI + cmd 0x02 已打通，首次把 bit3 上游根因钉死到 A 侧 RAM 变量级 `[0x41A82]`/`[0x3F916]`/`[0x4006E]`，实证帧元数据链与 MOSI 命令链两链去耦合，默认路径零改动，见 [`r97_ab_link_state.md`](results/analysis/r97_ab_link_state.md)）；前次 Round 96（`nikon-firmware-tools` µITRON 3.0 syscall ABI / ErrorCode 核对）、Round 95（UART 双 FIFO TX 侧独立发送调度）、Round 92–94；`audit_boundaries.py` `device_vars=259`/`undocumented_device=35` 不增 | `git log` |

> 历史结论中“QEMU 跑不了”“frbox 没有 gdbstub”“像素输出未接上”“覆盖率 0.144%”等只描述
> 早期阶段，不再代表当前树；逐条校准与原文见归档。

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

**A↔B 真实 IPC 现状**

- `qemu-fr/tools/d300_ab_bridge.py` 能同时拉起 `d300-a`/`d300-b` 并做透明字节流代理；帧编解码
  `0x0ACFA0` 自检通过（好帧 `04 00 FB -> FRAME_OK`、坏校验 `FRAME_BAD_CKSUM`），默认只到
  `[CODEC/SKELETON]`；`--byte-mode` 自动启用 A-CPU UART3 socket，但 1.2s 窗口内无真实 A→B
  固件转发字节或 B 端 vec `0x1B` RX 命中，按诚实口径返回 **rc=2 `INCOMPLETE [NO_REAL_AB_TRAFFIC]`**。
- **B-CPU CTR5C 帧口已实现并有回归**：`D300_CTR5C_SOCK` 整帧模式、`D300_CTR5C_BYTE_MODE=1`
  逐字节 RX FIFO + 1ms 虚拟定时器喂 `d300_evt_set_rx_byte()`、写 `+0x00=0x000B` 逐字节 TX；
  `probe_ctr5c_ipc.py` **17/17 PASS**（整帧 TX/RX、负对照、向量表、原生 `0x12FDB4` 状态机三例、
  byte-mode RX→EVT `0x60/0x61` 三例、逐字节 TX `0x5A`/`0xA5` 正负对照两例）。
  **边界**：逐字节 TX/RX 端到端均为 stub 夹具，不是自然双固件往返。
- **A 协议任务 8 未被创建**：`0x0ACC32` 是 ROM 任务 8（TCB `0x4699C`〔Round 22-A 更正：`0x4699C` 实为栈块，真实 TCB 为 `0x45B30`，见下〕，RX ISR 帧完成/异常
  `0x0AD396/0x0AD3FC` 调 `sys_wup_tsk(8)`）；真正 `sys_sta_tsk(8,0)` 位于 `0x0ACB28`（回调
  `0x0ACAFE` 内）与 `0x0ACC12`（回调 `0x0ACBDA` 内）。自然启动与 Round 17 两组长 trace 下
  Task 8 TCB 仍全 0，`0x0ACB28/0x0ACC12/0x0ACC32` 0 命中。
- **命令表静态审计**：B 表 `0x1BC020` 70 项（16B/项）、A 表 `0x0E6908` 80 项（12B/项）；
  方向 B→A 24、A→B 41、空/特殊 5；完全匹配 59/70（84.3%），差异/特殊 11 项
  `0x0a/0x11/0x1f/0x20/0x22/0x23/0x28/0x3a/0x41/0x42/0x44`。报告为全程静态，未做动态帧往返；
  `0x11/0x22/0x41` 尾部字节语义未证实，不能把差异直接判成固件 bug。
- **Round 48 B 侧 IPC 补充**：主循环 `0x12DFBE call:d 0x12E162` 是 TX #24 `0x01` 的唯一直接 caller；本巡检以 `FF → 00 01 → cmd02` 两例 `d300-b` 动态确认 `c7c=0x01` 来自 `[DA84]=0x01`、响应 `0xFE=~0x01`（详见文末 Round 48 补充记录）；A 侧接受逻辑与真实双机互操作仍未闭环。
- **Round 49 A 侧 IPC 补充**：自然双机 B 回 `00×9 FE` 时 A 侧 `[0x41848]` 由 2 被末字节累加为 `0x0100`，长度门 `0x0AD304..0x0AD314` 目标 264 vs 实际计数 10，直接跳过 `0x0AD316/0x0AD322`，2.5s 重试由 RLT50 `0x0AD442` 置 `0x41A56|=0x0C`；11 字节合成帧（FE→00+FE/FF）实测校验门语义 `==0xFF` 通过/否则 `|=0x09`；补字节反事实受 RX 缓冲越界（`0x41952+count` 写 `0x41A56`/`0x41A5B`）污染已废弃（`r49_a_ipc_ack_gate.md`）。
- **Round 50 全双工 SPI 闭环**：确认 A↔B 实为 **1 字节全双工 SPI 移位寄存器**（Clock 0 `A->02 / B->01` 碰撞字节进 A `[0x41A63]` 与 B `c7c=[DA84]`，Clock 9 `A->00 / B->[DA81]=00` 保持 `[0x41848]=2`，Clock 10 `A->00 / B->~01=FE` → `0x01+0xFE=0xFF`）；`nikon_d300.c` 新增默认关 `D300_A_UART3_TX_ANY_RX=1` 后，零合成字节 `spi_duplex_pure` 与 `spi_duplex_ff` 均自然通过 `0x0AD316` 且零重试（`r50_spi_duplex.md`）。
- - **Round 99 时序分离实证——MOSI 首次突破恒 cmd 0x02（P1 §1）**：`probe_r99_ipc_timing.py` **13 PASS / 0 FAIL**（见 [`r99_ipc_timing.md`](results/analysis/r99_ipc_timing.md)）。三组真实双机对照：natural 恒 cmd 0x02（b=63/xfers=26/G1 阻塞）；R67 早期注入 `0x081622 / id=9 / 0x1100` 虽置 bit3（`0x09DF96=1`）但 IPC 停摆（b=8/xfers=0/0 命令帧）；**Round 99 时序分离注入 `0x0AD316`（cmd02 校验通过点）/ id=4 / 0x2000**，待握手建立后投 G1 的 flag4 位 → `0x081624=1`、`0x081654=1`（到达 G2）、A 侧 MOSI 首次发出 `0x04`/`0x18`/`0x2c`（均 >0x03 且 R98 目录 known，与 `0x0ACE44` 装载值对齐），b=115/xfers=75、cmd02 `[0,12]` 保真；`0x081656=0`（G2 仍阻塞）。**结论**：cmd 0x03+ 命令推进的瓶颈是「注入时机 + flag4 事件源」而非 SPI 线/命令表；**仍开放**：flag4 `0x2000` 自然外设事件源、G2/G3 自然事件源（cmd5/cmd7 双边握手、flag9 `0x1000`/`0x100`）→ 精确 cmd 0x03；本轮仍为诊断反事实、非自然打通。
- **Round 98 A↔B IPC 结构化消息组目录与「0 unknown」验收（借鉴 §2 第二梯队方法论）**：迁移 `magiclantern_70D`/`qemu-eos` 的「MPU 消息组分类 + 0 unknown MPU messages」验收方法论到 D300 一手固件，新增 `probe_r98_ipc_msgcat.py` **11 PASS / 0 FAIL** 与结构化目录 `results/analysis/artifacts/r98_ipc_msgcat/ipc_msgcat.json`，一手解析 A 表 `0x0E6908`(80×12B) + B 表 `0x1BC020`(70×16B)：方向分类 B→A 24 / A→B 41 / EMPTY·SPECIAL 5、MATCH 59 / DIFF·SPEC 11（84.3%，11 差异项集合与历史台账一致）、callback idx 与 R67 分发器一致（cmd1=1/cmd5=3/cmd7=2/cmd9=4）；真实双机自然流通 cmd 全部落目录内 known 项（**0 unknown IPC messages**），排除「未知命令导致链接停拍」假设，把停拍原因进一步收敛到 Round 97 两环（Task8 自然激活 / bit3 RAM 条件）。见 [`r98_ipc_msgcat.md`](results/analysis/r98_ipc_msgcat.md)。
- **Round 101 有序事件全链打通——首次发出精确 `cmd 0x03`，实证 G2 为咽喉（P1 §1）**：`probe_r101_cmd03_fullchain.py` **16 PASS / 0 FAIL**（见 [`r101_cmd03_fullchain.md`](results/analysis/r101_cmd03_fullchain.md)）。承接 Round 99 时序分离，用 `evtat-on-pc=0x0AD316`（cmd02 校验通过点）按 IPC 建立后步序依次投真实 `sys_set_flg`：G1 `4:0x2000` + G2 `9:0x1000` → `0x081624`/`0x081656`/`0x081682` 三门全解除（G3 无需单投 `9:0x100` 即自然通过）、`0x0816E2=1` 调用 `0x09DC94`、`0x09DF96=1` 由固件自身代码置位 bit3（`r0=0x3F8C6`）、`0x0ACE44` 首次装载 `0x3`、A 侧 MOSI 首字节集合首次出现精确 `cmd 0x03`（26 种命令帧，cmd02 `[0,12]` 保真、b 63→181、xfers 26→144）；反事实「仅 G1」则 `0x0ACE44` 无 `0x3`、MOSI 无 `0x03`，证明 **G2（flag9 `0x1000`）是精确 cmd 0x03 的咽喉**，与 R67 静态闭环的 cmd5/cmd7 双边握手 → `[0x3F0EA]` bit4/bit5 → `set_flg(9,0x1000)` 精确对应。**仍开放**（均为诊断反事实替代、非自然外设源）：① G1 flag4 `0x2000` 自然源（Task6/Task7 7 处站点 natural 0 命中）；② G2 上游 `[0x41A5E]` 自然推进到 cmd5/cmd7 的双边握手自然源；③ B 侧对 `0x03`/`0x04`/`0x18`/`0x2c` 的自然应答闭环。
- **Round 103 UART3 IPC 链路寄存器配置一手规格锚定（P1 §1，闭环 R102 遗留）**：R71–R102 的 FR80 MB91610 精细模型全部只接 UART1（`0x80..0x8F`/vec `0x23`），而 A↔B IPC 真实物理端口是 UART3（`0x90..0x97`/vec `0x24`）。依据 [`d300-open-source-references.md`](docs/d300-open-source-references.md) §1 第一梯队同家族手册 Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.4.1·§24.13.1 Table 24-18 / §24.4.8 BGR，落地 `d300_uart3_ipc.c/.h` 6 纯函数默认关诊断模型（`D300_A_UART3_IPC=1`，`_IPC_LOG`/`_IPC_SELFTEST`）：role（mode2 主控/从属/非 mode2）、ESCR:L2L1L0 帧位数、BGR `b=Φ/(v+1)`、SCR 控制位紧凑编码、Round 50/58 统一 11 字节帧 `X 00×9 Y`（`X+Y==0xFF`、`frame[9]==0`）核验。客户机自然启动 UART3 写序列 `SMR` 取 `00/40/42/43`、`BGR` 取 `0000/0031`（非恒真），终态 `SMR=0x43`（mode2 主控 `SCKE=1`/`SOE=1`/`BDS=0`）、`ESCR=0x80`（8 位）、`SCR=0x83`（UPCL\|RXE\|TXE，RIE/TIE/TBIE=0，说明字节流非 SCR 中断位驱动）、`BGR=0x0031`（v=49→320000bps），与「1B 全双工 SPI 移位寄存器、主控持续供时钟」物理口径自洽；16 条自然 `IPC3-CFG` 与 20 条手册/固件/反事实样例按独立 Python 纯函数重放 0 失配，`probe_r103_uart3_ipc.py` **19 PASS / 0 FAIL**，默认关 0 行、不接管 UART3 中断/定时器/不伪造上游事件（见 [`r103_uart3_ipc.md`](results/analysis/r103_uart3_ipc.md)）。**仍开放**：A Task8 自然激活与 G1/G2 自然外设事件源仍 0 命中（UART3 字节级帧接收与 `0x0AD316` 校验门运行期自然联动已由 Round 104 落地诊断模型）

- **Round 104 UART3 字节级 IPC 帧滑动窗口与 `0x0AD316` 校验门运行期自然联动（P1 §1，闭环 R103 遗留）**：依据 [`d300-open-source-references.md`](docs/d300-open-source-references.md) §1 第一梯队 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13 / §24.5 Table 24-12（SCK 逐字节采样），在 UART3（A↔B IPC 链路 `0x90..0x97`/vec `0x24`）逐字节 RX 路径（`d300_a_uart_rx_poll()` 经 `d300_a_uart_ipc_remap()` 后）落地 `d300_uart3_frame.c/.h` 4 纯函数默认关诊断模型（`D300_A_UART3_FRAME=1`，`_FRAME_LOG`/`_FRAME_SELFTEST`）：11 字节滑动窗口逐字节推进、`d300_uart3_frame_gate()` 判定 `1`=通过（`frame[1..9]` 全 0 含 `frame[9]==0` 且 `X+Y==0xFF`）/ `0`=中间非零 / `-1`=互补校验失败，累计 `frames`/`pass`/`fail` 并输出 `IPC3-FRAME frame=.. gate=.. frames=.. pass=.. fail=..`。真实双机 `--spi-duplex` 自然 RX 字节流 23 条窗口按独立 Python 滑窗+校验门重放 0 失配，`gate∈{0,1}`（pass=1/fail=22）、首字节 6 值 `00/01/03/31/32/67` 非恒真、窗口 21 出现 `01 00×9 FE` 通过 `0x0AD316` 契约帧；10 条帧契约样例 + 1 组连续滑窗样例（12 窗 pass=2/fail=10）经真实纯函数自检全 PASS；默认关 + `_FRAME_LOG=1` 同刺激 0 条 `IPC3-FRAME`。仅诊断、不接管 UART3 寄存器/定时器/IRQ、不改客户机内存、不伪造上游事件，`probe_r104_uart3_frame.py` **18 PASS / 0 FAIL**（见 [`r104_uart3_frame.md`](results/analysis/r104_uart3_frame.md)）。**仍开放**：滑窗未与固件 `[0x41848]` 长度计数/`[0x41A56]` 累加器 RAM 状态绑定（已由 Round 105 落地只读 RAM 状态机诊断模型闭环）；A Task8 自然激活、G1 flag4 `0x2000` 与 G2 `[0x3F0EA]` bit4/bit5 双边握手自然外设事件源及 B 侧自然应答闭环仍 0 命中；Φ 真机未测定。

- **Round 105 UART3 长度门 `0x0AD304..0x0AD314` 与校验门 RAM 状态机绑定（P1 §1，闭环 R104 遗留）**：依据 [`d300-open-source-references.md`](docs/d300-open-source-references.md) §1 第一梯队 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13 / §24.5 Table 24-12 与 Round 49 静态反汇编确认的 A 侧接收门控段 `0x0ACFEE..0x0AD442`，在 UART3 逐字节 RX 路径落地 `d300_uart3_rxgate.c/.h` 7 纯函数默认关诊断模型（`D300_A_UART3_RXGATE=1`，`_RXGATE_LOG`/`_RXGATE_SELFTEST`）：只读客户机 RAM（`0x41844` len、`0x41848` 长度计数、`0x4184A` 接收计数、`0x41A63` 累加和、`0x41A56` 门控/重试标志），锚定 `[0x41848]=2` 初始化、`count==len` 末字节累加 `0x0002+FE=0x0100`/`+FF=0x0101`、长度门 `target=len+[0x41848]-1` 与 `count` 相等匹配、校验门 `[0x41A63]==0xFF` 否则 `[0x41A56]|=0x09`、RLT50 重试 `|=0x0C`。真实双机 `--spi-duplex` 自然 RX 字节流产生 33 条 `IPC3-RXGATE`（逐行独立纯函数重放 `target`/`len_pass`/`cksum_pass`/`eval`/`last_add` 0 失配，`w41848∈{0000,0002,0003,0005}`、`count/accum/eval/len` 非恒真）；10 条长度门/校验门样例 + 7 条末字节累加/失败位置位样例经真实纯函数自检全 PASS；默认关 + `_RXGATE_LOG=1` 同刺激 0 条。仅只读诊断、不接管 UART3 寄存器/定时器/IRQ、不改客户机内存、不伪造上游事件，`probe_r105_uart3_rxgate.py` **19 PASS / 0 FAIL**（见 [`r105_uart3_rxgate.md`](results/analysis/r105_uart3_rxgate.md)）。**仍开放**：自然 SPI 双机下 `[0x41848]` 保持小值未触发末端 `0x0100/0x0101` 累加（该边界由纯函数样例确定性覆盖，非自然上游事件）；长度门目标 264/265 与正常 10 字节响应长度口径不一致的固件本意（R49 遗留）待真机/其它固件版本核对；A Task8 自然激活、G1/G2 自然外设事件源与 B 侧自然应答闭环仍 0 命中；Φ 真机未测定。

- **Round 106–109 B-CPU IPC 分发/入队取证与零字节 TX ACK 实验旋钮（P1 §1）**：落地外部补丁包 `d300_r106_r109_bundle.zip`（见 [`r106_r109_b_ipc_probe.md`](results/analysis/r106_r109_b_ipc_probe.md)）。G1+G2 双机下 ① `probe_r106_b_cmd03_handlers.py` 10 PASS：A→B 四 handler `0x03`/`0x04`/`0x18`/`0x2C` 各命中 1 次，B→A `0x05`/`0x07` 命中 0；② `probe_r107_b_ipc_entries.py` 18 PASS：9 处 `ldi:32` 站点仅 `0x120478`(cmd7)/`0x120664`(cmd5) 各 1 次；③ `probe_r108_b_ipc_queue.py` 6 PASS：通用入队 `0x12E6F8` 命中 6 次（`r4(cmd)`=`0x01/0x07/0x29/0x05/0x45/0x0B`）、`0x12E71C` 全进入 `0x9F58D500` 入队分支、`0x12E736` 6 次 `set_flg(3,0x08)`——证明 B→A 入队机制工作、cmd 0x05/0x07 已入队但未出队；④ 默认关 `D300_A_UART3_TX_ZERO_ACK=1`（`nikon_d300.c`）使 c01 后 `tx 0x00` 轮询帧也置 `tx_ack_pending`，A/B 对照 b 181→206、xfers 144→149、`cmd 0x03`/`0x2C` 保真。**根因笔记**：`0x124F4E`=`list_not_empty`、`0x124F7A`=`list_unlink`（唯一消费者 `0x12E6A2` 在 `0x12E674` 内）；`0x12E1EC` 优先 `a_cmd != 0` 于 `b_tx != 0`。**仍开放**：B→A `0x12E6A2` 出队自然激活令 MISO 出现 `cmd 0x05`/`0x07`；默认关旋钮为实验诊断、非自然外设源。
- **Round 110 B-CPU SPI 突发字节覆盖根因与方案 A 轻量 FIFO（P1 §1）**：承接 r117_zack1_trace 定位，见 [`r110_miso_fifo.md`](results/analysis/r110_miso_fifo.md)。根因：`d300_ctr5c.c` 自时钟 `tx_timer`（`st>=8 && st!=0x14`）连发 7 字节 `03 31 31 31 68 00 00`，覆盖 `d300_ab_bridge.py` 单字节 `miso_latch`（末字节 0x00 胜出），A 读到 `00/01` 交替后主动复位 UART3。`D300_CTR5C_TX_IRQ=0` 反事实致 c01 卡死，故不能全局关。方案 A：`d300_ab_bridge.py` 新增默认关 `miso_fifo=False` 开关 + `deque` 队列/`pop_miso()`，`--spi-selftest` 24→30；默认 False 逐字节零改动。`probe_r110_miso_fifo.py` **12 PASS/0 FAIL**（真实双机 G1+G2 + `D300_A_UART3_TX_ZERO_ACK=1`）：FIFO=True 消除 `00/01` 交替、MISO 完整送达 B→A cmd 0x01 载荷 `01 03 31 31 31 68 00 00`、b 206→375 / xfers 149→179、A-CPU 复位 36→21。**仍开放**：B→A `0x12E6A2`（`list_unlink`）出队仍 0；FIFO 模式 MOSI `cmd 0x03`/`0x2C` 消失，方案 B（spi 阶段停自时钟、改由 A SPI RX 字节驱动 B `vec=0x1B` 移位）待评估；默认关旋钮非自然外设源。
- **Round 111 方案 B——spi 阶段停 CTR5C 自时钟（P1 §1）**：承接 Round 110 方案 A，见 [`r111_tx_irq_spi_gate.md`](results/analysis/r111_tx_irq_spi_gate.md)。`d300_ctr5c.c` 新增默认关 `D300_CTR5C_TX_IRQ_SPI_GATE=1` + `tx_bytes_sent`（`send()==1` 递增、reset 清零）：c01 前 8 字节仍靠 `tx_timer` 自时钟发完握手，`tx_bytes_sent>=8` 后回调与 TX 写路径均停自时钟，B 的 vec `0x1B` 由 `ctr5c_feed_next_byte` 随 A 的 SPI RX 字节逐拍驱动（首版用 `rx_bytes>0` 作分界致 c01 被掐断 B 卡 `b=2`，故改用 `tx_bytes_sent>=8`）。`d300_ab_bridge.py` 加 `b_tx_irq_spi_gate=False` 传参。`probe_r111_tx_irq_spi_gate.py` **11 PASS/0 FAIL**（四组真实双机对照）：方案 B 同时保住 MOSI `cmd 0x03`/`0x2C` 与 MISO 完整 B→A cmd 0x01 载荷 `01 03 31 31 31 68 00 00`、`xfers` 149→355（方案 A FIFO 保 c01 MISO 但失去 cmd 0x03/0x2C，二者互补）；A+B 组合退步 b=114/xfers=104。**仍开放**：A-CPU 复位升至 54、B→A `0x12E6A2`（`list_unlink`）出队四组均 0，仍未自然打通 B→A 应答闭环；需继续定位 A-CPU 主动复位与 `0x12E1EC` 仲裁后的自然出队条件。
- **Round 112 两条自然条件指令/RAM 级定位（P1 §1）**：承接 Round 111，见 [`r112_reset_and_dequeue.md`](results/analysis/r112_reset_and_dequeue.md)，`probe_r112_reset_and_dequeue.py` **14 PASS/0 FAIL**。① A 侧 UART3 复位簇（18 簇/54 行 `wr 0x00092=0x91/0x90`+`wr 0x00090=0x82`）18/18 由固件自身 `vec=0x3F` 调度触发，前置 `vec=0x24` RX IRQ `cnt=5→1` 与 RLT50 500ms 超时臂 `arm vec=0x19`（≈393），写站点 `0x0AD5F8..0x0AD660`/`0x0F3172/0x0FB172`；方案 B 复位升至 54 系转发量增大带来更多 RX IRQ/超时重臂，非新增异常。② B 侧出队消费者 `0x12E674` 自然调用 13 次，门 `0x12E69A btsth #0x8,[r8+9]`（`r8=0x9F58D508+[0x9F58DA82]*12`）13 次全 0 走 `0x12E69C beq` 跳过 `0x12E6A2`；根因为出队请求中 7 个 cmd（`0x02/0x04/0x18/0x03/0x11/0x15/0x2C`）从未被 `0x12E6F8` 入队，bit8 仅由 `0x12E72E borh #0x8` 对 6 个 B 自生成 cmd 置位；`0xCB`=wai_sem/`0xC9`=sig_sem（sem 0x11）。**仍开放**：出队请求与入队 cmd 集合在自然外设事件源下对齐并令 `[r8+9].bit8` 自然置位；A 侧 RLT50 超时臂与 UART3 重初始化自然协同。
- **Round 113 精确 PC 观测纠正出队假阴性——B→A 应答闭环已自然打通（P1 §1）**：见 [`r113_exact_unlink.md`](results/analysis/r113_exact_unlink.md)，`probe_r113_exact_unlink.py` **11 PASS/0 FAIL**。Round 108–112 用 `re.findall(r"0x12E6A2", b_log)` 统计出队恒 0 是观测方法假阴性（普通 `-d unimp` 日志不打印指令地址）；改用精确 PC `fr-cpu.reglog-on-pc=0x12E6A2` 后，方案 B 下 `0x12E6A2` 与 `0x124F7A`（`list_unlink` 入口）**均自然命中 6 次**（与入队 6 次一致，base/方案 A 为 0），B CTR5C 发出 B→A 应答帧 `0x0B`/`0x05`+互补校验 `0xEF`，MISO 出现 `0x0B/0xEF/0x05` 与 C01 载荷，A 侧 `vec=0x24` RX 中断 363 次。并修正 Round 112 时序结论：入队置位 `0x12E72E` steps≈19万、出队门 `0x12E69A` steps≈130亿+，后 6 槽地址逐一一致，方案 B 的逐拍 SPI 时钟令 B `vec=0x1B` 与 A RX 节拍对齐从而自然出队。**仍开放**：`SPI_GATE`/`TX_ZERO_ACK` 仍为默认关诊断旋钮（非自然外设源）；A 侧 18 复位簇仍由 RLT50 超时臂触发，应答是否令 A `0x0AD316` 校验门与 Task1/Task6 全链自然收敛、精确 cmd 0x03+ 与 B→A cmd 0x05/0x07 逐帧语义对齐待验证。
- **Round 114 A 侧自然消费 B→A 应答闭环（P1 §1）**：见 [`r114_response_consumption.md`](results/analysis/r114_response_consumption.md)，`probe_r114_response_consumption.py` **8 PASS/0 FAIL**。叠加 A 侧默认关 `D300_A_UART3_FRAME`+`D300_A_UART3_RXGATE` 三组对照：方案 B 是唯一同时具备 B→A 出队 6 次与 A 侧最高长度门通过（`len_pass=16`）、`0x0AD316` 校验点命中 12 次的场景，`IPC3-RXGATE` 363 行/`IPC3-FRAME` 353 行，自然出现通过契约帧 `01 00×9 FE`（`01+FE=0xFF`）；base 突发覆盖致 `cksum_pass=0`，方案 A 出队链未成立。**仍开放**：`gate=1` 在 base 亦现 1 次非方案 B 独有；A 侧 18 复位簇仍由 RLT50 超时臂触发；Task1/Task6 全链自然收敛与 B→A cmd 0x05/0x07 逐帧语义对齐待验证。
- **Round 115 纯自然方案 B 下 G2 上游自然触发、G1 成唯一缺口（P1 §1）**：见 [`r115_natural_g2.md`](results/analysis/r115_natural_g2.md)，`probe_r115_natural_g2.py` **10 PASS/0 FAIL**。去掉 `evtat` 注入后，G2 上游 `0x082618`（`set_flg(9,0x1000)` 路径 2）由固件自身代码自然命中 1 次（`r4=9`/`r5=0x1000`，Task8 分发器 `ret=0x000acc9c`），B→A 出队 6 次、MISO cmd 0x05/0x07、`0x0AD316` 命中 4 次；但 G1 门 `0x081624`（`wai_flg(4,0x2000)`）、G2 门 `0x081656`、bit3 `0x09DF96` 均 0、MOSI 无 cmd 0x03/0x2C；对照加回 `evtat 4:0x2000+9:0x1000` 后 G1 解除且 cmd 0x03/0x2C 出现，证明纯自然下唯一实质缺口是 G1 的 flag4 `0x2000` 自然事件源。**仍开放**：自然激活 flag4 `0x2000` 令 Task1 经已自然置起的 G2 事件→bit3 链收敛到精确 cmd 0x03+；B→A cmd 0x05/0x07 逐帧语义对齐。
- **Round 116 G1 flag4 `0x2000` 上游门控定位——模块入口自然命中、RAM 状态门成缺口（P1 §1）**：见 [`r116_g1_flag4_sources.md`](results/analysis/r116_g1_flag4_sources.md)，`probe_r116_g1_flag4_sources.py` **9 PASS/0 FAIL**。静态核验 7 处 `set_flg(4,0x2000)` 的 `ldi`/`int #0x40` 触发 PC（`0x0A6AFC`/`0x0A6BBE`/`0x0A6CAA`/`0x0A6CDC`/`0x0A7400`/`0x0A8EB8`/`0x0A9170`）与 Task6/Task7 模块三入口（`0x0A6088`/`0x0A61F8`/`0x0A62D8`）、RAM 状态门 `[0x3F943]>>6==3`（`0x0A61F8`→`0x0A6204 cmp #3`）、`[0x3F92F].bit1`+`[0x41A9B].bit1`（`0x0A62DC..0x0A62E8`，其中 `[0x41A9B]` 全镜像仅 `0x0A17B4` 块拷贝写 `[0x3F92F]` 与 `0x0A62E4` 门读两处引用，`[0x3F943]` 45 处引用）。纯自然方案 B 精确 PC 观测：7 处 int 触发点**全 0**，但模块入口 `0x0A6088`/`0x0A62D8` **各自然命中 1 次**，`[0x3F943]>>6==3` 门 `0x0A61F8`/`0x0A6204` **全 0**——缺口从「模块未调度」细化为「RAM 状态门未放行到 7 处站点」，G1 门后 `0x081624` 仍 0、MOSI 无 cmd 0x03/0x2C；G2 上游 `0x082618` 基线自然命中 1、B→A 出队 6、MISO `0x05`/`0x07`；`evtat 4:0x2000+9:0x1000` 注入对照 G1 解除且 cmd 0x03/0x2C 出现。**仍开放**：定位自然满足 `[0x3F943]>>6==3` 等状态门的外设/协议链使 Task6/Task7 抵达 7 处 `set_flg(4,0x2000)` 之一；B→A cmd 0x05/0x07 逐帧语义对齐；`SPI_GATE`/`TX_ZERO_ACK` 仍为默认关诊断旋钮。
- **Round 117 G1 上游 RAM 模式门比特级闭环——`[0x3F8D0].bit2=0` 绕过 `[0x3F943]` 拷贝链（P1 §1）**：见 [`r117_mode_gate_bit2.md`](results/analysis/r117_mode_gate_bit2.md)，`probe_r117_mode_gate_bit2.py` **10 PASS/0 FAIL**。静态：`[0x3F943]` 45 处引用、33 处 `ldub` 读点、22 处 `>>6` 门（比较值 `{3:17,2:4,1:1}`，无 `==0` 放行）；唯一可置高 2 位的逐字节写者 `0x0A18AE` 属 29B 拷贝链 `0x0A17A8..`（`[0x41A9A+i]→[0x3F92E+i]`，i=21 `[0x41AAF]→[0x3F943]`），另有清零位写者 `0x0A46DA bandl #0x6`/`0x0A46DC bandh #0x0`；拷贝链由 `0x0A1798` 内 `0x0A179E btsth #0x2,[0x3F8D0]` 门控，bit2=0 则 `0x0A17A2` 旁路 `0x0A198A`。纯自然方案 B 下用既有只读 `dumpmem-on-pc=0x0AD316` 转储 `[0x3F8C8..0x3F94F]`（steps≈31 亿）实证 **`[0x3F8D0]=0x02`(bit2=0)、`[0x3F943]=0x00`(`>>6=0`)**；`0x0A1798`/`0x0A179E` 各自然命中 1 次（`r0=0x0003f8d0`、返回地址 `r12=0x000a156c`），而链入口 `0x0A17A8`、写者 `0x0A18AE`、`>>6` 门 `0x0A6204` 全 0；G1 门后 `0x081624` 0、MOSI 无 cmd 0x03/0x2C；G2 上游 `0x082618` 1、B→A 出队 6、MISO `0x05`/`0x07`；`evtat` 注入对照 G1 解除且 cmd 0x03/0x2C 出现。**完整因果链**：`[0x3F8D0].bit2=0` → 旁路 29B 拷贝链 → `[0x3F943]=0x00` → 22 处 `>>6` 门全不满足 → 7 处 `set_flg(4,0x2000)` 全 0 → G1 阻塞。**仍开放**：定位自然置起 `[0x3F8D0].bit2` 的外设/协议链（`[0x3F8D0]` 7 处引用无 `borl #0x4` 置位站点，仅 3 处清位操作）及 RAM 源块 `[0x41AAF]` 填充链；B→A cmd 0x05/0x07 逐帧语义对齐；`SPI_GATE`/`TX_ZERO_ACK` 仍为默认关诊断旋钮。
- **Round 118 FR80 位掩码口径纠正与 `[0x3F8D0]` 写者普查（P1 §1）**：见 [`r118_bit5_mask_semantics.md`](results/analysis/r118_bit5_mask_semantics.md)，`probe_r118_bit5_mask_semantics.py` **10 PASS/0 FAIL**。核对 `emu/fr_emu.py:556-578` 纠正 Round 117 位号口径：FR80 `btstl/btsth/borl/borh/bandl/bandh` 立即数是 4 位**掩码**（`h` 结尾左移 4 位、`bandl` 补 `0xF0`、`bandh` 补 `0x0F`），故 `0x0A179E btsth #0x2,[0x3F8D0]` 测 `[0x3F8D0]&0x20`（**bit5，非 bit2**），`0x0A175C btstl #0x2` 测 `0x02`(bit1)、`0x0A1794 bandl #0xD` 为 `&=0xFD`；Round 117 因果链结论不变，仅位号更正为 bit5。`[0x3F8D0]` 全镜像 7 处引用中 **0 处置位写者**（无 `borl/borh`、无 `st*` 写 `[0x3F8D0..0x3F8D3]`，`0x3F8D0..0x3F8FF` 20 处 `st*` 最小目标 `0x3F8E5`），仅 3 处清零（0xFD/0xDF/0x7F）与 3 处测位，故 bit5 在固件运行期无置位路径，只能来自启动期 RAM 初始化/DMA。动态实证 `0x09898C→0x0A156C→0x0A1758`/`0x0A1798` 各命中 1、`logw` 观察 `[0x3F8D0]=0x02000000`（byte `0x02`，bit1=1/bit5=0）、`0x0A1794` 清 bit1 路径 0、`dumpmem [0x3F943]=0x00`；G1 门后 `0x081624` 0、MOSI 无 cmd 0x03/0x2C；G2 上游 `0x082618` 1、出队 6；`evtat` 注入对照 G1 解除且 cmd 0x03/0x2C 出现。**Round 119 更正**：bit5 并非启动期 RAM 初始化/DMA 提供——固件自身经 `0x0AD030→0x0AD0B0` 事件位图辅助自然置起，见下条。
- **Round 119 `[0x3F8D0]` 事件位图自然置位链与模式初始化单次求值缺口（P1 §1）**：见 [`r119_event_bitmap_bit5.md`](results/analysis/r119_event_bitmap_bit5.md)，`probe_r119_event_bitmap_bit5.py` **16 PASS/0 FAIL**（静态 9 + 动态 7）。用既有只读 `D300_WATCH` 写监听 + `fr-cpu.reglog-on-pc`/`dumpmem-on-pc` 纠正 Round 118「bit5 无置位路径」结论：`[0x3F8D0]` 是固件自身维护的事件位图，置位走辅助 `0x0AD0B0`（`idx==0` 空操作；`byte=0x3F8D0+(idx>>3)`、`mask=1<<(idx&7)`、`0x0AD0CA orb r5,r0`），全镜像唯一调用点 `0x0AD0A6`（位于 `0x0AD030`），`0x0AD030` 唯一调用点 `0x0ACC90`（Task8 命令派发段，紧邻 `0x0ACC9C`），索引由 `ldub` 数据驱动——故 Round 118 只扫立即数地址看不到「计算指针 orb」写者；清位辅助 `0x0AD0CE` 基址 `0x3F8DA`。纯函数重放自然索引序列 `[1,2,7,5,11]` → `{0x3F8D0:0xA6, 0x3F8DB:0x08}`，索引 5 掩码 `1<<5=0x20` 与 `0x0A179E btsth #0x2`（FR80 4 位掩码口径 `h` 结尾左移 4 位）两独立编码一致。动态（pure-natural 方案 B，同运行内对齐）：门 `0x0A1798` 仅命中 1 次且早于 `[0x3F8D0]` 首次非零写；`[0x3F8D0]` 全部非零写来自 `pc=0x0AD0CA`，序列 `0x02→0x06→0x86→0xA6`（**bit5 运行期确实被固件自身自然置起**）；`[0x3F943]` 启动后 0 写（29B 拷贝链从未进入）；门时刻源块 `[0x41A9A..0x41AB7]` 全 0，源块由 `pc=0x0AD716` 在门之后才填充为 `11 00 20 00 81 00 39 90`（i=21 源字节 `[0x41AAF]=0x00`，`>>6!=3`）；门链上游 `0x08C486`（A Task5 入口，任务表 `0xFE074=0x0008C486`、`0xFE084=0x00050002`）与 `0x0988E0`（全镜像仅 `0x08C4B4`/`0x08C5CA` 两处 `ldi` 引用，均 `btsth #0x8` 掩码 0x80 门控）各仅命中 1 次；G1 门后 `0x081624` 0、MOSI 无 cmd 0x03/0x2C。**仍开放**：让 `0x0A156C` 在 bit5=1 且源块填充之后获得第二次自然求值（Task5 `0x08C486` 内掩码 0x80 消息位的自然来源），或定位 `[0x41AAF]` 高 2 位为 `3` 的合法填充源；B→A cmd 0x05/0x07 逐帧语义对齐；`SPI_GATE`/`TX_ZERO_ACK` 仍为默认关诊断旋钮。 **Round 120 更正**：`btstl/btsth #u4, rX` 测的是**内存地址 `rX` 处的字节**（不是寄存器值），故 `0x08C4B0`/`0x08C5C6` 的 `btsth #0x8, r0`（`r0=r14-6=0x46636`）在纯默认 35 s 下 `[0x46636]=0x80` → bit7=1 → 门为真、`0x0988E0→0x098924→0x0A156C` 自然进入；缺口收敛为 `0x0A156C` 这次求值早于 `[0x3F8D0].bit5` 置起（此后 `[0x46636]` bit7 不再为 1），见下条。
- **Round 120 Task5 派发链 `btsth #0x8,[r14-6]` 内存字节门实证 + `FrInstructionSet` 第三方语义 oracle（P1 §1）**：见 [`r120_task5_dispatch_oracle.md`](results/analysis/r120_task5_dispatch_oracle.md)，`probe_r120_task5_dispatch_oracle.py` **12 PASS/0 FAIL**（静态 8 + 动态 4）。外部来源（本轮实际使用，已在 [`docs/d300-open-source-references.md`](docs/d300-open-source-references.md) 标注 ✅ Round 120）：`nikon-firmware-tools` 的 `FrInstructionSet.java`（文件 commit `d15a4430769c7c5736d8a55faca51584c78d36c8`）作为第三方 oracle，与本仓库 `emu/fr_emu.py:556-578` 与 QEMU `insns-impl.c` 在 8 条 4 位立即数位操作（BANDL/BANDH/BTSTL/BTSTH/BORL/BORH/BEORL/BEORH）上 128 组掩码 / 8192 组 btst N/Z / 24576 组回写值完全一致，且三方一致确认 `btstl/btsth` 的 `@Ri` 是**地址**（读 `[Ri]` 字节）。静态解出 Task5 入口 `0x08C486` 的派发链是 `mov r14,r0; add2 #-6,r0; btst*` 对 `[r14-6]` 的 8 个位（bit7→0x0988E0、bit6→0x0A4848、bit5→0x091576、bit4→0x08ED70、bit3→0x091F32、bit2→0x0AC930、bit1→0x09DAAA）。纯默认（零诊断旋钮）35 s 动态：`0x08C486` 入口 r4=0x00008082/r14=0；`0x08C5C6` 门处 r14=0x0004663C、r0=r14-6=0x46636 且 `[0x46636]=0x80` → bit7=1 → 门真（beq 不跳，落入 `0x08C5CA` 调 `0x0988E0`）；`0x0988E0`（r12=0x000988E0）与 `0x0A156C` 纯默认下自然命中。**更正 Round 117–119**：「门假/无二次进入」→ 实际是内存口径门为真；缺口收敛为 `0x0A156C` 这次求值早于 `[0x3F8D0].bit5` 置起，此后 `[0x46636]` bit7 不再为 1（25 s 窗口处于边界、35 s 稳定命中）。**仍开放**：定位 `[0x46636]`（邻域 `[0x46637]=0x82`）的写者/清位者，让 `0x0A156C` 在 bit5=1 后再自然求值；`[0x41AAF]` 高 2 位=3 的合法填充源；B→A cmd 0x05/0x07 逐帧语义对齐。**Round 121 更正**：Round 120 用 `D300_WATCH=0x46636` 35 s 观察到 0 写事件推断「该字节未被写」属**无效证据**——在 d300-a 上对 `0x46630..0x4663F` 装窗即扰动 A 流程（见下条）。**Round 122 闭环**：`[0x46636]` 写者已定位为 `0x08C492 sth`（写 `0x8082`），其后到 35 s 结束无任何清除写——「此后 bit7 不再为 1」不成立，门一次求值因 Task5 入口 `0x08C486` 只执行一次（见 Round 122 条）。
- **Round 121 `D300_WATCH` 读穿透修复 + 监视窗扰动取证 + 纯默认 `logw`/监视对照（P1 §1）**：见 [`r121_watch_through.md`](results/analysis/r121_watch_through.md)，`probe_r121_watch_through.py` **11 PASS / 0 FAIL**（静态/纯函数 5 + 动态 6）。**改动**：`qemu-fr/hw/fr/d300_watch.c/.h` 监视窗读穿透——`d300_add_watch()` 在 `memory_region_init_io`/`add_subregion` 之前 `memory_region_find(get_system_memory(), base, len)`，`memory_region_is_ram(sec.mr) && sec.size >= len` 时记 `backing = memory_region_get_ram_ptr(sec.mr) + sec.offset_within_region` 并 `memory_region_unref`；`d300_watch_reset()` 有 `backing` 则 `memcpy(shadow, backing, len)` 否则旧 `memset(0)`；写回调同步 `backing[offset+i] = shadow[offset+i]`；读日志后 `fflush(s->fp)`。仅 `D300_WATCH` 非空才建窗（`nikon_d300.c` 静态固化），默认路径逐字节零改动、不新增环境变量、不伪造上游事件。纯函数模型可判别：底层 `[0x46634..D37]=00 00 80 82` 时修复前读 `0x00000000`、修复后 `0x00008082`，底层全 0 时两者同为 0。**扰动取证**：双机 15 s `watch 0x46634 len4 READ=1` → `phase=c01`/`b_count=1`/0 W/0 R（对照 `watch 0x3F8D0` 纯默认 35 s → `phase=spi`/`b_count=65`）；独立 `d300-a` 2 s `-d in_asm`（`D300_A_TICK=1 D300_A_DISPATCH=1`）无窗 671 TB 全在 ROM（含 `0xfc018`，末 TB `0xfe510`），装窗 `0x46634` 后 26173 TB、仅 13 个在 ROM、末 TB `0xcc5e`（低地址 RAM）、`0xfc018` 消失 → **装窗即扰动，Round 120 零写证据撤回**；第二扰动因（TB 切分后行为分叉，首处分叉约 `0xf801c ld dr1 → 0xf801e ret → 返回 0x0`）开放。**非扰动对照（`0x3F8D0` 窗，纯默认 35 s，READ=1）**：W 6 条——前 4 条 `step=9537` `pc=0x080518` addr `0x3F8D0..D3` 同值 `00→00`（启动 BSS 清零循环 `0x080506..0x080520`：`ldi #0x4592C,r5 / ldi #0x3F000,r4 / ldi #0x3F000,r0 / … / st r4,r0 / add #4,r4 / … / ret`，清 `[0x3F000, 0x4592C)`；`0x46630` 不在范围内），随后 2 条 `pc=0x0AD0CA`（置位辅助 `0x0AD0B0`：`ldi #0x3F8D0,r5 / … / asr #3 / … / lsl / … / orb r5,r0 / ret`）`0x00→0x02`、`0x02→0x06`（索引 1、2）；全程无 `new&0x20`（bit5 在纯默认 35 s 未置起；Round 119 的 `0x86`/`0xA6` 来自方案 B）；R 13 条，门 `0x0A175C`/`0x0A179E` 各读到 `0x00`，两次 `orb` 读-改-写读回 `0x00`、`0x02`。**纯默认无窗 `logw`（`fr-cpu.logw-on-pc=0x0AD316`，35 s）**：`[0x46634]=0x00008082`（1 条，`[0x46636]=0x80` 内存字节口径与 R120 一致）、`[0x3F8D0]=0x02000000`（1 条）。静态：A 镜像 `ldi:20` 编码扫描 `0x46630..0x4663F` 0 命中，正例 `0x988E0`=2 处（`0x08C4B4`/`0x08C5CA`）、`0x3F8D0`=7 处。**仍开放**：`[0x46630..0x4663B]` 结构写者仍未定位（不能用该区域 `D300_WATCH`，需修第二扰动因或换只读观测点）；`[0x3F8D0].bit5` 自然置起（纯默认未置起）令 `0x0A156C` 二次求值；`[0x41AAF]` 高位填充源；监视窗扰动第二因；B→A cmd 0x05/0x07 逐帧语义对齐。**Round 122 更正/闭环**：`[0x46630..0x4663F]` 写者已用非扰动 `fr-cpu.stw-*` 定位（7 条：`0x08C492 sth` 写 `[0x46636]=0x8082`，`0x08C48A enter`/`0x08E134`/`0x0988E0`/`0x0FE77A stm1`×3 写 `0x4663C`/`0x46630`；`0x46636` 无清除写），见下条。
- **Round 122 非扰动写监视 `fr-cpu.stw-*` + 纯默认定点 `0x46630..0x4663F` 写者（P1 §1）**：见 [r122_storewatch.md](results/analysis/r122_storewatch.md)，`probe_r122_storewatch.py` **10 PASS / 0 FAIL**（静态/纯函数 5 + 动态 5）。**改动**：`qemu-fr/target/fr/`（`cpu.h`/`cpu.c` 加 `stw-addr`/`stw-len`/`stw-max` 三属性默认关；`helper.h`/`helper.c` 加 `DEF_HELPER_5(fr_storewatch, void, env, i32, i32, i32, i32)`/`HELPER(fr_storewatch)`，uint32 安全范围判定 + `address_space_ldub` 大端旧值 + `stw-max` 封顶 64 行 + `fr_helpers_reset` 清零计数；`insns-impl.c` 把全文件 16 个 st 型指令调用点收敛到 `fr_do_store`（仅 `stw_len != 0` 时在 `qemu_st` 前插一次 helper，默认零 TCG 指令、逐字节零改动）；`translate.c` `fr_needs_exact_insn` 含 `stw_len != 0` 令 `steps` 逐条精确）——不装 MMIO 区、不改 TB 切分，故不扰动 A 流程。**动态（纯默认 35 s，零诊断旋钮）**：`stw 0x46630 len 16` → `phase=spi`/`b_count=65`，恰 7 条写：`0x08C48A enter #3`→`[0x4663C]=0`（`r14←0x4663C`；`0x08C486 stm1` 压栈落 `0x46648/44/40` 在窗外）、**`0x08C492 sth @(sx(253,8)*2,r14)` → `[r14-6]=[0x46636]` 2B `0x0000→0x8082`（`[0x46636]=0x80` 写者，即 `0x08C5C6 btsth #0x8,[r14-6]` 测的同一字节；`r8` 由 `0x08C48C mov r0,r8` 来自入口 `r4=0x8082`）**、`0x08E134`→`[0x46630]=2`、`0x0988E0`→`[0x46630]=0x8C5D0`、`0x0FE77A stm1`×3→`[0x46630]=0x4663C`；覆盖 `0x46636` 的写只有 1 条且其后到 35 s 结束无任何清除写 → **`[0x46636]=0x80` 保持到末尾，更正 Round 120「此后 bit7 不再为 1」**（门只求值一次是因 Task5 入口 `0x08C486` 在纯默认 35 s 只执行一次；该区为 Task5 栈帧/局部区，非固定表）；`stw 0x3F8D0 len 4` → 3 条：`0x080518` size=4 `0→0`（BSS 清零循环，`D300_WATCH` 视为 4 条字节写）+ `0x0AD0CA` size=1 `00→02`、`02→06`（bit5 未置起），与 Round 121 互证（steps 口径差异：R121 `D300_WATCH` 为 TB 批计 9537，本轮逐条精确 12542）；负对照 `stw 0x10000000 len 16` → 0 条（非恒真）。**仍开放**：`[0x3F8D0].bit5` 自然置起令 `0x0A156C` 二次求值；`[0x41AAF]` 高位填充源；Task5 入口 `0x08C486` 为何 35 s 只执行一次及 `r4=0x8082` 来源；监视窗扰动第二因（`stw` 只绕开未修）；B→A cmd 0x05/0x07 逐帧语义对齐；`stw` 本身只覆盖指令级 `qemu_st` 路径（EIT 压栈等 helper 内部写内存不经）。
- **Round 123 B→A cmd 0x07/0x05 逐帧语义对齐 + Task1 G2 门自然放行（P1 §1）**：见 [r123_b2a_frame_align.md](results/analysis/r123_b2a_frame_align.md)，`probe_r123_b2a_frame_align.py` **20 PASS / 0 FAIL**（静态/纯函数 6 + 动态 14，纯取证未改 C/H、未新增环境变量）。用 Round 122 的 `fr-cpu.stw-*` 逐写：方案 B（`SPI_GATE`+`TX_ZERO_ACK`+`FRAME/RXGATE`）下 `[0x41A5E]` 自然装载序列 01,02×4,04,18,03,11,15,2C,01,**07,29,05,45,0B**（`0x0ACEE6` 写入值恒等于紧前 `0x0ACE90` 写给 `[0x41A5D]` 的值；`0x0ACEEE` 路径来自 `[0x41A5C]` 且不相等）；`[0x3F0EA]` 写序 `0x080518` 4B 0→0、`0x08257E`/`0x0825C6` 0→0、`0x0825E0` 0x00→0x10（cmd7 回调 `borh #1`，slot2）、`0x082600` 0x10→0x30（cmd5 回调 `borh #2`，slot3）→ 双边 AND 握手完成；仅注入 G1 flag4 0x2000 时 `0x081656`（G2 门后）恰命中 1 次（r5=9/r6=0x1000/r7=2/r8=0x3F0EA，晚于握手写 512 步；无 stw 75 s 对照亦 1 次），base 负对照 `[0x41A5E]` 序列 01,02,02,04,18,2C,01,01 且 `0x081656` 0 命中。**收敛**：Round 55/59/67「`[0x41A5E]` 卡 2 / cmd5/cmd7 推进开放」仅适用于默认无 SPI_GATE 口径；方案 B 下 G2 门由固件自身链路放行，P1 §1 Task1 剩余自然缺口收敛为 G1 flag4 0x2000 自然事件源（随后 flag9 0x100、`0x82E2A` 分支）。边界：SPI_GATE / TX_ZERO_ACK / FRAME / RXGATE 仍为默认关诊断旋钮，G1 仍由 evtat 注入；B 侧 cmd 0x05/0x07 handler 载荷（33B/18B）与 A 表 `a_p2`（0x041A9A/0x041ADC）逐字节映射仍开放。
- **Round 124 B→A cmd 0x05/0x07 载荷落入 a_p2 + 状态拷贝链双门与求值时序（P1 §1）**：见 [r124_cmd05_payload_chain.md](results/analysis/r124_cmd05_payload_chain.md)，`probe_r124_cmd05_payload_chain.py` **19 PASS / 0 FAIL**（静态/纯函数 8 + 动态 11，纯取证未改 C/H、未新增环境变量）。承接 Round 123 逐帧元数据对齐：静态 A 表 cmd 0x05 `a_w0=0x0021`（33B）`a_p2=0x041A9A`、cmd 0x07 `a_w0=0x0012`（18B）`a_p2=0x041ADC` 均为 B2A；`0x0A1798` 函数按 `[0x3F8D0]` 位图双门做展开拷贝——bit5（`0x0A179E btsth #2` 掩码 0x20）开链1 `0x0A17A8`（33 对 `[0x41A9A+i]→[0x3F92E+i]`，止于 `0x0A1934 call`），bit7（`0x0A1A36 btsth #8` 掩码 0x80，`beq`→`0x0A1B24 ret`）开链2 `0x0A1A3A`（18 对 `[0x41ADC+i]→[0x3F970+i]`，止于 `0x0A1B12`）；`[0x3F943]`=链1 目标索引 21 ← `0x41AAF`=payload5[21]，模式门 `0x0A61F8..0x0A6206` = `ldub [0x3F943]; lsr #6; cmp #3; bne`。动态（方案 B + G1+G2）：R1 `stw 0x41A9A len33` 窗口内先 9 条 `0x080518` 4B BSS 清零（0→0），随后 `pc=0x0AD716` 恰 33 条写 `0x41A9A..0x41ABA` 步距 11、内容逐字节 == P5（`00 01 00 00 00 00 00 20 00 00 03 64 00 00 05 08 18 00 11 00 20 00 81 00 39 90 00 09 09 09 00 00 00`，`[0x41AAF]=0x00`），reglog 过滤 33 条逐条 `r0=0x41A9A+i`/`r5=0x41954+i`/`r6=32-i`、`r10=0x41A5E`/`r11=0x41A60`/`r12=0x41A5B`/`r15=0x469D0`；R2 `stw 0x41ADC len18` 恰 18 条写 `0x41ADC..0x41AED` == P7（`00 06 00 48 40 00 00 00 00 14 20 98 00 15 3C 13 88 00`），reglog 18 条同构（`r6=17-i`）；R3 `reglog 0x0A1798` + `stw 0x3F8D0 len1`：门恰 2 次（步 4,419,505,354 / 4,623,006,896，第二次求值处 dumpmem 4 字节全 0），位图写时间线 `0x0AD0CA` 0x00→0x02→`0x0A1794 bandl` 0x02→0x00→0x04→0x14→0x1C→0x1E→**0x9E**（步 5,364,247,316 首带 bit7）→**0xBE**（步 5,434,976,550 首带 bit5），门两次都早于 0x9E/0xBE；R4 `stw 0x41A9A len33 + reglog 0x0A1798`：门 2 次（步 2,967,772,260 / 3,170,577,391）`max(门步)` < P5 填充首步 4,004,242,482；R5 base 负对照（无 `SPI_GATE`）`0x0AD716` 0 条写（`b_count=206`）。**收敛**：Round 123 遗留的「B 侧 cmd 0x05/0x07 载荷与 A 表 `a_p2` 逐字节映射」已闭合为固件自身 `memcpy(a_p2, RX+2, a_w0)`；Round 116/117 的 `[0x3F943]>>6==3` 上游链补全为「B→A payload5[21] → `0x41AAF` → 链1 `[0x3F943]`」，且门控瓶颈从未知改为精确定位——位图已自然置起（0xBE）但 `0x0A1798` 之后不再被调用（需找重入者/任务触发源），另当前 P5[21]=0x00 需 B 侧发字节 21∈0xC0..0xFF 的载荷才满足 `>>6==3`。边界：SPI_GATE / TX_ZERO_ACK / RXGATE / FRAME 仍为默认关诊断旋钮，G1/G2 仍为 evtat 注入。
- **Round 125 0x0A1798 唯一上游调用链 0x0988E0→0x098924→调度器 0x0A156C 与 Task5 派发门（P1 §1）**：见 [r125_mode_refresh_caller.md](results/analysis/r125_mode_refresh_caller.md)，`probe_r125_mode_refresh_caller.py` **15 PASS / 0 FAIL**（静态/纯函数 7 + 动态 8，纯取证未改 C/H、未新增环境变量）。承接 Round 124 遗留「位图置起后无人重入 `0x0A1798`」：静态确认 `0x0A1798` 无任何 `ldi:20` 直接引用，调度器 `0x0A156C` 全镜像唯一引用在 `0x09898C ldi:20 #0x0A156C,r12`+`0x098990 call @r12`（RP=0x098992，返回后 0x098992 为下一 `call rel12`）；调用者函数 `0x098924`（`stm1; st rp,@-r15; enter`）唯一 caller `0x0988E2 call rel12=0x20`（函数 `0x0988E0`），进入后 `0x098932 ldi #0x3F99A,r9`、`0x098936 ldi #0x0A62D8,r12`+`0x09893A call @r12` 先调 G1 flag4 模块入口 `0x0A62D8`；`0x0988E0` 全镜像 `ldi:20` 引用恰 2 处 `0x08C4B4`/`0x08C5CA`（Task5 派发段 `0x08C486`，两处门 `0x08C4B0`/`0x08C5C6` 均 `btsth #8,[r14-6]` 掩码 0x80=`[0x46636].bit7`，`beq` 目标 = call 之后即跳过 `ldi #0x0988E0; call @r12`）；调度器 `0x0A157C..0x0A158E` 9 个 `call rel12` 目标依次 `[0x0A1758, 0x0A1798(链1 门), 0x0A1A32(链2 门), 0x0A1B26, 0x0A1BD2, 0x0A1C40, 0x0A1C68, 0x0A1C90, 0x0A1D0C]`；纯函数 `rp_value`（call→pc+2 / call:d→pc+4）/`resolve_callsite(0x098992)=0x098990`（含 0x123456/0x098996 负例）/`gate_invocations(0)=0, (2)=2` 非恒真。动态（方案 B + G1+G2）：调度器恰 2 次（`r12=0x0A156C`）；`stw 0x46614 len4` 上 `pc=0x0A156C` 的 `st rp` 恰 2 条、new 均 0x098992（同槽另有 7 类其它 pc 写，过滤非空转）；`reglog 0x098990` 2 次（`r12=0x0A156C`）；`reglog 0x098936` 2 次（`r12=0x0A62D8`，早于调用点）；base 负对照 2 次且 new 0x098992（`b_count=206` vs 方案 B 375）；同运行 `[0x3F8D0]` 调度器两次均早于 bit7(0x9E,步 5,432,452,188)/bit5(0xBE,步 5,507,241,440) 置起，末值 0xBE，`0x0A1794 bandl` 0x02→0x00 在第 2 次命中后 28 步。**收敛**：Round 124 遗留「重入 `0x0A1798` 的调用者/任务源」已定死为「Task5 派发门 → `0x0988E0` → `0x098924` → `0x098990` → 调度器 `0x0A156C`」，瓶颈细化为「Task5 派发段两次之后不再被进入」+「`0x098924` 内 `[0x3F99A]`/`[0x3FEBA]` 模式判定语义未还原」；边界：SPI_GATE / TX_ZERO_ACK / RXGATE / FRAME 仍为默认关诊断旋钮，G1/G2 仍为 evtat 注入。
详见 [`d300_ab_ipc_static_audit.md`](results/analysis/d300_ab_ipc_static_audit.md)、
  [`ctr5c_ipc_byte_mode.md`](results/analysis/ctr5c_ipc_byte_mode.md)、
  [`d300_ab_ipc_round2.md`](results/analysis/d300_ab_ipc_round2.md)。

**A 侧 Task1 启动链：已越过 `0x524/0x534` 并走完软件循环，当前等待 flag9 `0xE000`（`0x0815C6`）**
**A 侧 Task1 启动链：G1 `0x081622` → G2 `0x081654 wai_flg(9,0x1000)` → G2 上游回调表事件源链（Round 66/67）**

- **全双工 1B SPI 移位寄存器与统一校验契约（Round 50/51/53/56/58）**：A↔B 实为 1 字节全双工 SPI 移位寄存器（Clock 0 `A->02/B->01` 碰撞字节进 A `[0x41A63]` 与 B `c7c=[DA84]`，Clock 9 `A->00/B->[DA81]=00` 保持 `[0x41848]=2`，Clock 10 `A->00/B->~01=FE` → `0x01+0xFE=0xFF`）。`d300_ab_bridge.py --spi-duplex` 配合 `nikon_d300.c` 默认关 `D300_A_UART3_TX_ANY_RX=1`，零合成字节 `spi_duplex_pure` 自然通过 `0x0AD316 r0=0xFF` 且零重试；A `0x0AD316..0x0AD322` 与 B `0x12F84C..0x12F8C4` 确立统一契约「11 字节 `X 00×9 Y`、`frame[9]==0x00`、`X+Y==0xFF`」，两桥仅碰撞字节 X 不同（SPI `0x01`→`01 00×9 FE`；CTR 重映射 `0x00`→`00×10 FF`）；`--spi-selftest` 20/20（R58）。
- **C 侧帧重映射可观测性（Round 62/64）**：`nikon_d300.c` 新增默认关 `D300_A_IPC_RESP_FIRST`（1..255）与 `D300_A_IPC_RESP_LOG`，A UART3 RX 在 c01 8 字节 `01 03 31 31 31 68 00 00` 原样透传后逐字节等价 R60 桥接重映射 `0x01→X'`/`0xFE→~X'`；`d300_ab_bridge.py` 增 `--spi-response-first=0xNN`/`--spi-response-log` 透传。取 `0x03` 令 `[0x41A5E]=[1,2,2,3,3]`、c01 与 cmd 0x02 窗口 `[0,14]` 保真；仅 SPI 桥稳态生效，CTR 桥不生效，两桥不宜强行统一（R63）。
- **`cmd 0x03+` 应答链与两链去耦合（Round 55/59/60/61）**：MOSI 首字节链（`[0x41A5F]` 重试锁存 或位图 `0x3F8C6`×命令表 `0x0E6908` 扫描 → `[0x41A5C]` → `0x0ACE3E..0x0ACE44` 唯一写 `[0x4184E]` → UART3 TX DMA）与帧元数据链（`[0x41A5D]`→`[0x41A5E]`→`0x0ACEF2`）独立；自然 `[0x41A5D]∈{0,1}`、`[0x41A5C]∈{0,2}` 均无 3，MOSI 恒 `cmd 0x02`。时机分离令 spi 阶段首字节=3 可令 `[0x41A5E]=3`，但 `[0x4184E]` 与 MOSI 首字节仍 `02 06`，故仅改应答帧首字节不足以发 `cmd 0x03`；需 `[0x41A5C]=3`（位图 bit3）。
- **bit3→MOSI `cmd 0x03` 静态全链与 Task1 首阻塞点（Round 65）**：`0x09DF96 borl #8,[0x3F8C6]` → `0x0ACDE6..0x0ACE44`（`r4=3`→`[0x41A5C]=3`→`[0x4184E]=3`→UART3 TX DMA 首字节 `0x03`，命令表 idx=3 `0x0E692C=14 00 1e 00`）；bit3 置位函数 `0x09DC94` 全镜像唯一静态调用边 `0x0816E2 ldi:20 #0x9DC94,r12` + `0x0816E6 call:d r12`（延迟槽 `r4=1` → `0x09DEAE`/`0x09DEB0 bne *224` 旁路 19 字段比较链直达 `0x09DF92`/`0x09DF96`）。真实双机 `reglog-on-pc` 定位首个阻塞点 `0x081622 svc 0xD2 = wai_flg(flgid=4, waiptn=0x2000, mode=2)`：natural 下 `0x081604`/`0x08160C`/`0x081610`/`0x081614`/`0x081622` 各命中 1 次、`0x081624` 0 命中，下游 `0x0816E2`/`0x09DC94`/`0x09DEAE`/`0x09DF96` 全 0 命中；A 镜像 `set_flg(4,0x2000)` 恰 7 处全在 `0x0A6A..0x0A91`（Task6/Task7 模块，natural 0 命中；R7 已证 Task6 等待 `wai_flg(4,0x780)` 全 0）。诊断反事实 `setflg-on-pc=0x081622 / setflg-id=4 / setflg-bits=0x2000` 经真实 `sys_set_flg` 解除该门并推进 `0x081624`/`0x081626`/`0x08162E`/`0x081636`，但 `0x0816E2`/`0x09DF96` 仍 0 命中、A 未发 Clock 0（`spi_xfers=[]`），单一事件不足以驱动整链，未伪造上游触发。
- **Task1 启动链剩余门控与第二道阻塞点（Round 66）**：系统调用约定 `r5=flgid`/`r6=waiptn`/`r7=mode`/`r12=svc`/`r4=返回值`；三道 `wai_flg(mode=2)` 门串联 G1 `0x081622(4,0x2000)`→`0x081624`、G2 `0x081654(9,0x1000)`→`0x081656`、G3 `0x081680(9,0x100)`→`0x081682`，门后 `0x081684 clr_flg(9,~0x100)`→`0x081692 set_flg(1,0x200)`→`0x08169E call 0x82E2A`→`r8=r0`→`0x0816DA/0x0816DE btstl #0x2/#0x8,r8`（命中跳过）→`0x0816E2 call:d 0x09DC94`（R65 bit3 入口）。上游全镜像：G2 `set_flg(9,0x1000)` 恰 2 处 `0x0825F8`/`0x082618`（`0x0825DC`/`0x0825FC` 置 `[0x3F0EA]` bit0/bit1 后 `btsth #0x2`/`#0x1` 判 bit5/bit4），G3 `set_flg(9,0x100)` 10 处。真实双机 natural G2/G3/上游全 0；分级诊断仅投 `setflg-on-pc=0x081622 / id=4 / bits=0x2000` 精确解除 G1 后**停在 G2**——`0x081654` 命中 1 次且 `r5=9,r6=0x1000,r7=2,r12=0xFFFFFFD2`、`0x081656`=0、A 未发 Clock 0，坐实 R65「单一事件不足」的确切原因是第二道门 G2。边界：`evtat-on-pc=0x080588`（vec 0x2B ISR）有序投递 3 门事件因 `fr_eit` 中断上下文嵌套破坏 Task1 派发（`0x081624` 0 命中），未伪造上游触发（`probe_r66_task1_flag9_gates.py` 21 PASS / 0 FAIL）。
- **G2 上游回调表事件源链与首次 bit3 自然置位（Round 67）**：表 `[0x3F15C]`、分发器 `0x0AD112` 及唯一调用者 Task8 `0x0ACC9C` 由 R20-A 建立；本轮闭环启动链 `0x081516`→`0x0AD144` 安装 1-based 回调表 `[0x3F15C+4*slot]`（slot1=`0x082572`、slot2=`0x0825DC`、slot3=`0x0825FC`、slot4=`0x08261C`…）；分发器 `0x0AD112..0x0AD13E` 以 `[0x41A5E]`×12 + `0x0E6908` 取命令项、项+3 字节取 slot → `call r0`。命令表 `0x0E6944+3=3`→`0x0825FC`(cmd5)、`0x0E695C+3=2`→`0x0825DC`(cmd7)，两回调按 `borh`/`btsth` 掩码 `(u4<<4)&0xFF` 置 `[0x3F0EA]` bit4/bit5 并互测对方位（AND 握手）才 `set_flg(9,0x1000)`（仅 `0x0825F8`/`0x082618` 两处）释放 G2。真实双机 natural：表已安装（`0x081516`/`0x0AD144` 各 1）、`0x0AD12A` 2 次仅 cmd1/cmd2、`0x0AD13E` 1 次仅调 slot1 `0x082572`（r4=`0xE6914`、r13=4）、`0x0825DC`/`0x0825FC` 全 0，故 flag9 `0x1000` 无自然写者。反事实 `setflg-on-pc=0x081622 / id=9 / bits=0x1100` 首次经固件自身链打通 `0x081624`/`0x081656`/`0x081682`/`0x081684`/`0x081692`/`0x08169E`/`0x0816A4`/`0x0816E2`/`0x09DC94`/`0x09DF96` 各 1 命中（`0x09DF96` r0=`0x3F8C6`/r12=`0x3F916`/r4=1），但早期注入下 `0x0ACE44` r0=0、`0x0AD658` r13=0、`b_count=8`、`cmd02_windows=[]`、`spi_xfers=0`，未发 cmd 0x03（`probe_r67_callback_g2_chain.py` **39 PASS / 0 FAIL**）。
- **仍遗留**：A 侧 `[0x41A5E]` 自然推进到 cmd5/cmd7（触发 `[0x3F0EA]` bit4/bit5 双边握手 → `set_flg(9,0x1000)`）、flag4 `0x2000` 与 flag9 `0x100` 外设事件源自然建模及 `0x82E2A` 条件分支；bit3 已置但 Task8/IPC 窗口未建立时的命令装载时序 → `cmd 0x03`；A Task8 / B tid8 自然外设事件源缺口；帧重映射落实 B 侧协议栈/双桥边界。详见 [`r67_callback_g2_chain.md`](results/analysis/r67_callback_g2_chain.md)、[`r66_task1_flag9_gates.md`](results/analysis/r66_task1_flag9_gates.md)、[`r65_task1_flag4_bit3.md`](results/analysis/r65_task1_flag4_bit3.md)、[`r64_ipc_remap_log.md`](results/analysis/r64_ipc_remap_log.md)、[`r58_checksum_unify.md`](results/analysis/r58_checksum_unify.md)、[`r50_spi_duplex.md`](results/analysis/r50_spi_duplex.md)。【Round 123 更新】方案 B 下 `[0x41A5E]` 已自然走到 07/29/05/45/0B 且 cmd7/cmd5 双边握手完成、Task1 G2 门自然放行（`0x081656` 命中 1 次）；剩余自然缺口收敛为 G1 flag4 0x2000 自然事件源，见 [r123_b2a_frame_align.md](results/analysis/r123_b2a_frame_align.md)。【Round 124 更新】cmd 0x05/0x07 载荷已逐字节落入 A 表 `a_p2`（`0x0AD716` memcpy 自 RX+2，33B/18B），`0x0A1798` 双门链（`[0x3F8D0]` bit5/bit7）与 `[0x3F943]`=`payload5[21]` 已静态+动态钉死；`[0x3F8D0]` 自然升至 0xBE 但 `0x0A1798` 仅被调用 2 次且早于置位/载荷到达 → 剩余自然缺口为「位图置起后重入 `0x0A1798` 的调用者/任务源」与「cmd 0x05 载荷字节 21 ∈ 0xC0..0xFF 的 B 侧来源」，见 [r124_cmd05_payload_chain.md](results/analysis/r124_cmd05_payload_chain.md)。【Round 125 更新】`0x0A1798` 的唯一上游调用链已静态+动态钉死：Task5 派发门 `[0x46636].bit7`（`0x08C4B0`/`0x08C5C6`）→ `0x0988E0` → `0x098924`（先调 G1 模块入口 `0x0A62D8`）→ `0x098990 call @r12`（`ldi #0x0A156C`，RP=0x098992）→ 调度器 `0x0A156C` → 第 2/3 callee `0x0A1798`/`0x0A1A32`；方案 B 与 base 下均恰 2 次且都早于 `[0x3F8D0]` 置 bit7/bit5 → 剩余自然缺口细化为「Task5 派发段两次后不再重入调度器（[0x46636].bit7 写入后派发循环未再进入或 `0x098924` 内 `[0x3F99A]`/`[0x3FEBA]` 模式判定挡在调用点前）」与「cmd 0x05 载荷字节 21 ∈ 0xC0..0xFF 的 B 侧来源」，见 [r125_mode_refresh_caller.md](results/analysis/r125_mode_refresh_caller.md)。
- **Round 87 µITRON 事件标志语义核对（P1 §1 门控口径已闭环）**：依据第一梯队 TOPPERS/ASP `eventflag.c`/`kernel.h`（`TWF_ORW=0x01`/`TWF_ANDW=0x02`/`TA_CLR=0x04`）与 D300 RealOS `emu/frbox/itron.py`（`TWF_ANDW=0x00`/`TWF_ORW=0x02`/`TWF_CLR=0x01`），在 `target/fr/d300_itron_flg.c/.h` 以 9 纯函数落地默认关核对层（`D300_ITRON_FLG=1`，`_LOG`/`_SELFTEST`），实证**两种内核对 `wfmode=2` 解释相反（RealOS=OR 等待、TOPPERS/ASP=AND 等待）**，不可将 TOPPERS/ASP 的 `TWF_ANDW=0x02` 照搬到 D300；G1/G2/G3 的 `waiptn` 均单比特故两口径在释放条件上重合，分歧只现于多比特 `waiptn` 与清除语义（`TA_CLR` 整体清零 vs `TWF_CLR` 清 `waiptn`）。18 条一手规格/反事实样例（含 3 条 `div=1`）与真实 A/B 双机 `setflg-on-pc` 注入的全部 3 条 `FR-ITRON-FLG` 行按独立纯函数重放 0 失配，`probe_r87_itron_flg.py` **16 PASS / 0 FAIL**，见 [`r87_itron_flg.md`](results/analysis/r87_itron_flg.md)。**仍开放**：G1/G2/G3 上游自然事件源仍 0 命中（本轮仅确认语义口径、不伪造上游触发）；不接管 RealOS 等待队列与 `E_PAR` 参数校验。
- **Round 96 µITRON 3.0 syscall ABI / ErrorCode 核对（依据 nikon-firmware-tools，②③ 之 ② 已落地）**：依据第一梯队其他开源项目 `simeonpilgrim/nikon-firmware-tools`（`FrSysCallEnvironment.java` / `ITron3.java` / `ErrorCode.java` / `realos-systemcalls.properties`），在 `target/fr/d300_itron_abi.c/.h` 以默认关 `D300_ITRON_ABI=1` 落地 58 服务号表 + 23 条 FR 错误码核对层，实证 **R12 数值空间重叠**（`0xFFFFFFEC` 既是 `sys_ref_tsk` 服务号又是 `E_RSFN(-10)` 错误码，`0xFFFFFFCC` 既是 `sys_ref_sem` 又是 `E_NOEXS(-42)`），不可仅凭 R12 数值区分调用阶段；`ErrorCode.NONE=0x11111111` 线性首匹配 `E_SYS(-5)`。真实 `d300-b` 自然启动 411 条 `vec 0x40` 诊断覆盖 14 种服务名、全部按独立 Python 表逐行重放 0 失配、含 `overlap=1` 实证，`probe_r96_itron_abi.py` **15 PASS / 0 FAIL**，见 [`r96_itron_abi.md`](results/analysis/r96_itron_abi.md)。**仍开放**：不接管内核等待队列/调度器、不改 R12 返回错误码、不伪造上游事件；`REF_TSK`/`REF_SEM`/`REF_FLG`/`REF_MBX` 的 `pk_robj` 结果结构未与真实内核对象内存动态绑定；③ USB/PTP 抓包解析与固件校验仍待选。
- **Round 97 A↔B 双固件链接状态机验收与 bit3 上游 RAM 级根因收敛（P1 §1）**：落地确定性探针 [`probe_r97_ab_link_state.py`](qemu-fr/tools/probe_r97_ab_link_state.py) **20 PASS / 0 FAIL**（见 [`r97_ab_link_state.md`](results/analysis/r97_ab_link_state.md)）。已打通层：C01 协商 8B `01 03 31 31 31 68 00 00`、1B 全双工 SPI、cmd 0x02 ≥2 窗口 + 稳态 `0xFF` 校验和。bit3 上游根因首次钉死到 A 侧 RAM 变量级：bit3 置位 `0x09DF96 borl #0x8,[0x3F8C6]` 条件为 `[0x41A82] != [0x3F916]`（`0x09DF8E cmp`+`0x09DF90 beq`），`[0x41A82]` 全镜像唯一引用 `0x9DF88`（只读无写者），`[0x3F916]` 两处 `sth` 写者 `0x9DE50`/`0x9DEAC` 源 `0x4006E`（`0x9DE46`+`0x9DE4A`），三地址均在 RAM `0x1000..0x80000` 非 MMIO，故 bit3 为固件内部 RAM 状态比较、无外设输入通路；比较链入口 `0x09DF6C` 自然 poke 0 触发。两链去耦合动态反事实：`D300_A_IPC_RESP_FIRST=0x03/0x05/0x07` 令 `[0x41A5E]` 装载 `3/5/7`（`[0x0ACF0C]` 实测 `[1,2,2,X,X]`），但 `X'=0x05` 下分发器 `0x0AD13E` 仍仅 slot1 `0x082572`，闸门在 Task8 分发次数而非帧元数据。**仍开放**：cmd 0x03+ 与自然打通仍缺两环且均需自然外设事件源（不得伪造）——① A Task8 `0x0ACC9C` 自然激活（分发器唯一调用者）令 `[0x41A5E]` 推进到 cmd5/cmd7 → G2 双边 AND 握手 → `set_flg(9,0x1000)`；② `0x4006E`→`[0x3F916]` 与 `[0x41A82]` 的 RAM 状态由正常协议/外设链填充令 `0x09DF96` 条件成立 → bit3 置位 → `[0x41A5C]=3` → MOSI `cmd 0x03`。

**已完成的前序链路（供后续复用）**

- 7 对 UART1 字节（0.2s 间隔）→ 7 次真实 RX IRQ(vec 0x23) + 7 次 `D300_A_D592` 事件(vec 0x1E)
  → `0x3FF99=0x80` → `0xA63E2 set_flg(3,0x2000)`；Task5 七轮状态机（`0xA64C8` bit0 连续 7 次
  为 1、`0xA64EA` 第二等待、UART1 重武装在 Task5 侧）已由 R12/R13 实证。
- 完整逐轮记录（R3–R17 的长 trace、门控链、写者普查、命令表审计等）见
  [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md) §1 与
  [`docs/progress-log.md`](docs/progress-log.md)。
  逐轮明细（R18–R30 门控/写者/回调链与 R50–R65 应答链）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §A 与 [`docs/progress-log.md`](docs/progress-log.md)。

### 2. `[OPEN]` 物理按键到菜单导航仍阻塞（P1）

- 物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 `DEE1/DEA4` 逐键复算一致；
  按 OK（线 `0x02`）得 `DEA4=0x04000000`；但事件环状态机 `0x137ED4`/`0x1382BE`、入队
  `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、
  `C=0`、FB0 全零 md5 不变；按 OK 仍无界面变化（matrix 84/84、nav2 15/15 回归不变）。
- `sem14` 对象存在但无等待者（boot `0x408F4` 已建，空等待队列、count=0）；任务 7
  `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码而非栈数据。
- **即时闸门**：状态机 A 入口两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)；运行期
  T19(TCB `0x68000454`)、T22(TCB `0x680004D8`) 的 `TCB+8` 均为 `0x00000010`（dormant），
  挡住状态机 A。四个门控字节 `C61C/D4DC/5AAE/705A` 在启动与按键期间无非零写。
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
### 4. `[OPEN]` 外设时序与硬件细节仍是近似模型（P2）

- **串口（SER50/UART）**：已有寄存器/位边沿/事件与应答桩，A-CPU UART0/1/3 有 7/7 回归
  （UART3 4 字节逐字节 vec `0x24` IRQ）；`D300_SER50_BAUD=1` 为默认关的模型级位时序层，
  `probe_ser50_baud_timing.py` **8/8 PASS**。Round 68 依据外部汇总文档第一梯队 Infineon
  FR60 硬件手册 `b=Φ/(v+1)` 一手公式，把 A-CPU UART BGR 落地为默认关的分频时序模型
  （`D300_A_UART_BGR_TIMING=1`/`D300_A_UART_CLK_HZ`，实测 UART0/1/3 BGR
  `0x1457`/`0x000f`/`0x0031` 纳入 10 位帧时长驱动 RX/TX 定时器，`probe_r68_uart_bgr_timing.py`
  **10 PASS / 0 FAIL**，见 [`r68_uart_bgr_timing.md`](results/analysis/r68_uart_bgr_timing.md)）。Round 70 补异步过采样下限门控（`D300_A_UART_BGR_OVERSAMPLE`/`D300_A_UART_BGR_MIN_V`，`probe_r70_bgr_oversample.py` **8 PASS / 0 FAIL**）。Round 71 依据同 CPU 家族 FR80 MB91610 Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7–24.4.9 / §24.5 Table 24-12，为 A-CPU UART1（`0x00080..0x0008F`）接收 FIFO 触发级补默认关相等匹配模型（`D300_A_UART_FIFO_FBYTE=1`，FCR1(+0x0e) FSEL 选 FIFO/FBYTE、FCR0(+0x0f) FE 门控，判 `cnt==target` 而非 `>=`；固件 `0x0008e=0x04`/`0x0008c=0x02`/`0x0008f=0x0f` 与 `thresh=2` 对齐；`probe_r71_uart_fbyte_trig.py` **13 PASS / 0 FAIL**，含 5 字节突发 `match=ne` 不触发 IRQ 的反事实，见 [`r71_uart_fbyte_trig.md`](results/analysis/r71_uart_fbyte_trig.md)）。
  Round 92–94 依据同手册 Ch.24 §24.4.7 FCR1:FSEL / §24.4.8 FCR0:FE/FCL / Table 24-9 落地 UART 双 FIFO 独立物理缓冲（`d300_uart_dualfifo.c/.h`，`D300_A_UART_DUALFIFO=1`，FIFO1/FIFO2 各 64 字节环形缓冲，自检 9 组，见 [`r92_uart_dualfifo.md`](results/analysis/r92_uart_dualfifo.md)）；Round 95 补全 TX 侧独立发送调度（Ch.24 §24.4.7 FCR1:FDRQ/FTIE、§24.5 Table 24-12、§24.21.10 Table 24-46，新增 6 纯函数 + `D300UartDfTxPolicy`，TDR 写按选中 TX FIFO 的 FEx 门控入队、移位启动出队、FDRQ=选中 TX FIFO 使能且非空、发送中断=FTIE&&FDRQ、`d300_uart_df_tx_cleared_on_fcr0` 联合 fcr0+fcr1 门控，自检 9→16 组；`probe_r95_uart_tx_sched.py` **17 PASS / 0 FAIL**，真实 `d300-a` UART1 EEPROM 自然 `05 00` 流量下全部 `DUALFIFO-STATE` 行经独立 Python 状态机逐行重放 0 失配、默认关 0 行，见 [`r95_uart_tx_sched.md`](results/analysis/r95_uart_tx_sched.md)）。
  **仍开放**：Round 84/85 已以逐位逻辑电平引擎覆盖 TX/RX 起始/停止/校验/反相/位序与 PE/FRE 误码检测，Round 95 已补全 TX 侧双 FIFO 调度与 FDRQ/FTIE 策略推导，但脱离虚拟时钟的自主逐位电压/边沿定时引擎与真机停止位级时序仍未建模、TX FIFO 未与真实移位寄存器电压/边沿绑定；位周期与 Φ 是模型旋钮，
  D300 真机 Φ 未测定、分频公式未做硅级验证；稀疏边沿下看门狗可误报。
- **SER50 固件引用核对**：`B3000111.bin` 共 93 处 `ldi:32` 引用 `0x50000000..0x50000020` /
  `0x50000100..0x50000110`，无标准异步 UART 波特率分频寄存器证据，维持 `D300_SER50_BAUD_HZ`
  为显式模型旋钮。
- **显示/DMA 完成延迟**：`D300_DISP_DONE_DELAY_US`/`D300_DISP_DMA_DELAY_US` 是虚拟时钟定时器
  近似，忙中重装/写 0 取消/reset 取消已验证，不等于真实硬件总线时序。
- **CTR5C 节拍**：1ms 轮询 + 200us 字节间隔是模型节拍，不是波特率级时序。
- **EXPEED**：`0x70000000` 段与位串行/端口影子有模型和取证；真实 EXPEED 芯片内部状态机/像素
  管线未做硅级建模，B↔EXPEED 硬件对话仍是替身/近似。
- **Flash 型号**：固件只核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；Spansion profile 为
  可配置器件假设（默认关）。
- **Bit Search Module（BSM）**：Round 72 依据 FR60 MB91460/91470/480 手册 Bit Search
  Module 章（Ch.8/Ch.28），把 `d300_disp.c` 既有 `0x3F4`→`0x3FC` 优先级编码器替身锚定为
  BSD1(1 检测=`clz32(data)`)→BSRR 一手规格，并补齐 `0x3F0 BSD0`(0 检测=`clz32(~data)`)、
  `0x3F8 BSDC`(变化点检测)与 BSD1 读回保存/恢复语义（默认关 `D300_A_BSM=1`，与
  `D300_A_DISPATCH` 互斥；`D300_A_BSM_SELFTEST=1` 经真实 MMIO 读写函数重放 13 条手册样例）；
  `probe_r72_bsm.py` **16 PASS / 0 FAIL**，见 [`r72_bsm.md`](results/analysis/r72_bsm.md)。
  **仍开放**：字节视图口径（手册 32 位字访问 vs D300 字节/半字访问）与 BSDC 逐条样例未
  逐字确证、未做真机硅级测定；固件启动期未自然访问 `0x3F0..0x3FF`，BSM 与 RealOS 调度器
  的自然耦合未闭环。
- **Interrupt Control Register（ICR）**：Round 73 依据 FR60 MB91460 Ch.24 §4.1 /
  MB91470/480 Ch.6 / AN205263 §2.5.3 Table 7，落地 B 侧 `0x440..0x47F` ICR00–ICR63
  默认关寄存器级观测/钳位模型（`D300_ICR=1`，ICRnn=vec 16+nn，`max(raw&0x1F,16)` 钳位
  <16 级别、写 `0x0F`→`0x10`，复位 `0x1F` 禁用；`D300_ICR_SELFTEST=1` 经真实 MMIO 重放
  10 条样例）；固件实测 `0x448`/`0x455`/`0x457`/`0x467`/`0x468` 全部命中，
  `probe_r73_icr.py` **22 PASS / 0 FAIL**，见 [`r73_icr.md`](results/analysis/r73_icr.md)。
  **仍开放**：默认仍不接管 `fr_request_irq` 仲裁；bit[7:5] 读回 0、未做真机硅级测定。
  Round 75 依据 AN205263 §2.1.1.1 / §2.3 Table 1（外设中断级别由对应 ICRxx 决定，
  16=最高可编程、31=禁用，vec≥16），经 `fr_set_icr_level_hook()` 把 ICR 接到
  `fr_request_irq`（默认关 `D300_ICR=1` + `D300_ICU_ICR_LEVELS=1`）：vec 16..79
  的设备请求级别由 ICR 当前值动态覆盖、ICR=`0x1F` 不锁存，保留向量透传；
  `D300_ICU_LOG=1` 输出 `FR-ICU`，`D300_ICU_ICR_LEVELS_SELFTEST=1` 重放 10 条
  样例（`probe_r75_icu_levels.py` **21 PASS / 0 FAIL**，见
  [`r75_icu_levels.md`](results/analysis/r75_icu_levels.md)）。客户机自然写
  `ICR08(0x448)=0x1A`→vec `0x18` 覆盖 level 26、`ICR47(0x46F)=0x1E`→vec `0x3F`
  覆盖 level 30，复位态 `0x1F` 禁用；未开联动反事实 0 条 `FR-ICU`。
  **仍开放**：ICR 改写时不对已挂起请求重仲裁、未与 DIM `IOS[0]` 级别源交叉联动、
  未做真机硅级测定。
- **Delayed Interrupt Module（DICR/DLYI）**：Round 74 依据 FR60 Hardware Manual
  Ch.11 §11.1 / MB91460 Ch.27 / AN205265 §2.2–2.3，把 KI#42 的 `0x44` 请求调度
  替身正式锚定为 Delayed Interrupt Control Register（默认关 `D300_A_DIM=1`）：
  `0x44` DICR bit0 DLYI（bit[7:1] 未定义读回 0，写 1 产生 vec `0x3F` 请求、
  写 0 由软件清除且不自清）、`0x0C03` IOS[0] 选择级别源（0→ICR23 `0x457`、
  1→ICR47 `0x46F`，钳位 `max(raw&0x1F,16)`、31 禁用）；`D300_A_DIM_IOS=1`
  预置 IOS[0]=1 复现客户机自然 `ICR47=0x1E` → `0x44=1` level 30 投递 → `0x44=0`
  清除链，`D300_A_DIM_SELFTEST=1` 重放 12 条手册样例（`probe_r74_dim.py`
  **23 PASS / 0 FAIL**，见 [`r74_dim.md`](results/analysis/r74_dim.md)）。
  **仍开放**：IOS[0] 真机置位来源未定位、D300_A_DISPATCH 互斥未同时建模、
  `0x38` 别名未建、未建独立 DIM 延迟队列、未做硅级测定。
- **EIT 向量表取址（TBR + 3FC_H − 4×vct）**：Round 76 依据 FR60 MB91460 User
  Manual Ch.6 §6 / Ch.24 §4.2 / MB91470/480 Ch.3 §3.7.6，经
  `fr_set_vec_addr_hook()` 把 `fr_eit_ex()` 取址锚定为默认关一手规格
  （`D300_TBR_VEC=1`：1KB 向量区、每项 4B、`vctadr = TBR + (3FC_H − 4×vct)`、
  加法低 2 位恒清 00；`D300_TBR_VEC_FIXED=1` 额外启用手册「改写 TBR 后
  vec #0/#1 固定 `0x000FFFFC`/`0x000FFFF8`」；`_LOG=1` 输出 `FR-TBR`、
  `_SELFTEST=1` 经真实钩子+地址空间读重放 14 条手册/固件/反事实样例）。
  B/A 固件向量表锚点独立转储核对一致，`probe_r76_tbr_vectors.py`
  **25 PASS / 0 FAIL**，默认 NULL 钩子逐字节零改动（见
  [`r76_tbr_vectors.md`](results/analysis/r76_tbr_vectors.md)）。
  **仍开放**：真机硅级 TBR 重定位未测定；D300 B 侧 TBR=`0x000EFC00` 属芯片
  固化基址，故 `_FIXED=1` 默认不套用 vec #0/#1 固定地址规则。
- **A-CPU UART SSR 接收溢出 ORE / REC 误码清除**：Round 77 依据 FR80 MB91610
  Hardware Manual Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，
  在 `d300_uart_ore.c/.h` 以 5 纯函数落地默认关一手规格（`D300_A_UART_ORE=1`：
  REC(bit7) 写 1 清 PE/FRE/ORE(`0x38`)、读恒 0；RDRF(bit2) 读 RDR〔FIFO 空〕清；
  ORE(bit3) 在 RDRF=1 又来新字节时置 1；接收中断 `RIE=1 && (RDRF|PE|FRE|ORE)`；
  `_LOG=1` 输出 `ORE-SSR rx/rec/rdr`，`_SELFTEST=1` 在 `d300_a_init()` 一次性
  重放 12 条手册样例），`nikon_d300.c` 仅在 `u->ssr_ore` 时调用新纯函数，
  默认逐字节零改动。真实 `d300-a` QEMU 18 条 `ORE-SSR` 事件按三个 UART 初值
  逐行时序重放 0 失配，首字节 `ore=0` 后续 `rdrf_was=1 ore=1` 非恒真，
  `probe_r77_uart_ssr_ore.py` **22 PASS / 0 FAIL**（见
  [`r77_uart_ssr_ore.md`](results/analysis/r77_uart_ssr_ore.md)）。
  **PE/FRE 逐位波形误码检测已由 Round 85 闭环**（见下文 Round 85 条目）；
  **仍开放**：真实线上逐位电压/边沿级误码激励与真机硅级测定；客户机自然 REC 清已置位
  ORE 的时序受 ISR/socket 竞争，由 12 条纯函数自检确定性覆盖，不以偶发时序充数。
- **A-CPU UART SSR 发送侧 TDRE/TBI 状态机**：Round 78 依据 FR80 MB91610
  Hardware Manual Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3
  Fig.24-16·17 / §24.5 Table 24-12，在 `d300_uart_tx.c/.h` 以 6 纯函数落地
  默认关一手规格（`D300_A_UART_TX=1`：写 TDR 清 TDRE/TBI 与发送中断请求、
  一帧后移位启动置 TDRE=1、TDRE=1 且总线空闲置 TBI=1、UPCL=1 同时置位、
  发送中断 `TDRE && TIE`、空闲中断 `TBI && TBIE`），`nikon_d300.c` 仅在
  `u->ssr_tx` 时调用并按既有 `d300_a_uart_frame_ns()` 排定一帧时刻，默认逐字节
  零改动。14 条手册样例与真实 `d300-a` QEMU 18 条 `TX-SSR` 事件按三个 UART
  初值逐行时序重放 0 失配，`probe_r78_uart_tx_tdre_tbi.py` **20 PASS / 0 FAIL**
  （见 [`r78_uart_tx_tdre_tbi.md`](results/analysis/r78_uart_tx_tdre_tbi.md)）。
  **仍开放**：自主逐位 TX 波形引擎与停止位级时序、真机硅级测定；
  `SCR:UPCL`/`TIE`/`TBIE` 字节视图位偏移沿用固件实测而未照搬手册强行接管，
  由纯函数与 14 条自检确定性覆盖。
- **A-CPU UART ESCR/SMR 帧格式解码**：Round 79 依据 FR80 MB91610 Hardware
  Manual Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-20·21
  与 AN99218 §2.2，在 `d300_uart_fmt.c/.h` 以 6 纯函数落地默认关一手规格
  （`D300_A_UART_FRAME_FMT=1`：ESCR:L2L1L0 数据位宽 8/5/6/7/9、停止位
  `1+SMR:SBL+2*ESCR:ESBL` 1..4 位、`PEN` 仅 mode 0 有效且 `P` 选偶/奇校验、
  帧长 7..15 位），`nikon_d300.c` 仅 UART1 以推导帧位数替代原硬编码 10 位帧
  计算 BGR 帧时长，默认逐字节零改动。20 条手册样例与真实 `d300-a` QEMU 全部
  `FRAME-FMT` 行按纯函数重放 0 失配，客户机 `SMR=0x4F`/`ESCR=0x00` 解码
  10 位帧且 `frame_ns=10000` 一致，`probe_r79_uart_frame_fmt.py`
  **21 PASS / 0 FAIL**（见 [`r79_uart_frame_fmt.md`](results/analysis/r79_uart_frame_fmt.md)）。
  **仍开放**：`INV` 反相 NRZ 与 `BDS` MSB/LSB first 未落到逐位波形引擎；
  Φ 真机未测定、未做硅级测定；仅 UART1 接入帧格式推导。
- **A-CPU UART FCR0/FCR1 FIFO 清零与使能控制**：Round 80 依据 FR80 MB91610
  Hardware Manual Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12，在
  `d300_uart_fcr.c/.h` 以 6 纯函数落地默认关一手规格（`D300_A_UART_FCR_CTRL=1`：
  `FCR1:FSEL` 选当前 RX FIFO，0→FIFO2/`FE2(0x02)`/`FCL2(0x08)`，
  1→FIFO1/`FE1(0x01)`/`FCL1(0x04)`；仅选中 FIFO 的 `FEx=0` 禁能并清挂起中断、
  `FCLx=1` 清 RX 缓冲，另一 FIFO 的 `FCLx` 写 1 不清当前 RX），闭环 Round 71
  §5 的 FCR0 控制位边界；`nikon_d300.c` 仅 UART1 FCR0 写路径调用新纯函数，
  默认逐字节零改动。20 条手册/固件样例与真实 `d300-a` QEMU 全部 `FCR-CTRL`
  行按纯函数重放 0 失配，客户机自然 `+0x0008f=0x0c/0x0d/0x0f` 解码 `fe/en`
  非恒真且恒带 FCL 清零（`clr=0` 由 `fw_04_clr_fsel0_no` 等反事实样例覆盖），
  `probe_r80_uart_fcr_ctrl.py` **21 PASS / 0 FAIL**（见
  [`r80_uart_fcr_ctrl.md`](results/analysis/r80_uart_fcr_ctrl.md)）。
  **仍开放**：双 FIFO 独立物理缓冲未建（仍单一 `rx_buf`），
  `FSET`/`FLD`/`FLST` 重传与 `FCR1:FRIIE` 8 时钟接收空闲中断、
  `FTIE`/`FDRQ`/`FLSTE` 未建模；字节视图映射依固件推定、未做真机硅级测定。
- **A-CPU UART SMR 工作模式/时钟/位序解码**：Round 81 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.2 Table 24-6，在 `d300_uart_smr.c/.h` 以 6 纯函数落地默认关一手规格（`D300_A_UART_SMR_MODE=1`：MD2MD1MD0 解码 mode 0/1/2/4，3/5/6/7 禁止；同步类 mode 2/4；BDS 仅 mode 2 时钟同步下 1=MSB first，异步 mode 0/1 固定 LSB first；SCKE 仅 mode 2 输出时钟；SOE 独立于模式），闭环 Round 79 §4 模式/位序解码边界；`nikon_d300.c` 仅 UART1 SMR 写路径输出 `SMR-MODE` 诊断，默认逐字节零改动。30 条手册样例与真实 `d300-a` QEMU 全部 `SMR-MODE` 行按纯函数重放 0 失配，客户机自然 `SMR=0x4F` 解码 `mode=2/valid=1/sync=1/msb=1/clk=1/oe=1`，`probe_r81_uart_smr_mode.py` **19 PASS / 0 FAIL**（见 [`r81_uart_smr_mode.md`](results/analysis/r81_uart_smr_mode.md)）。
  **仍开放**：BDS/SCKE 未落到逐位波形引擎；mode 2 主从切换、mode 4 I²C 总线仲裁与真机硅级测定未做。
- **A-CPU UART FCR1:FRIIE 8 时钟接收空闲检测**：Round 82 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.7 FCR1 / §24.14.2 / §24.21.11 Table 24-47，在 `d300_uart_frii.c/.h` 以 7 纯函数落地默认关一手规格（`D300_A_UART_FRIIE=1`：FRIIE=1 且 `rx_cnt<FBYTE_RX`、空闲 ≥8 波特率时钟置 `SSR:RDRF`；相等匹配 `rx_cnt==target` 亦置 RDRF；接收中断 `RIE=1 && RDRF`；8 时钟计数中读 RDR 或选中 RX FIFO 禁能清 0 重计），闭环 Round 71/80 §4/§5 的 FRIIE 空闲触发边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 FCR/FBYTE 写路径输出 `FRII-STATE` 诊断、读 RDR/FCR0 写命中清 0 重计，默认 `frii==0` 逐字节零改动、无新定时器/伪造 IRQ。29 条手册样例与真实 `d300-a` QEMU 全部 114 条 `FRII-STATE` 行按纯函数重放 0 失配，`idle` 多值非恒真，`probe_r82_uart_frii_idle.py` **21 PASS / 0 FAIL**（见 [`r82_uart_frii_idle.md`](results/analysis/r82_uart_frii_idle.md)）。
  **仍开放**：客户机自然启动 `FCR1=0x04`（FRIIE=0）无自然空闲触发事件源，仍为纯函数/诊断层验证；空闲时钟由虚拟时钟与 `d300_a_uart_bps()` 推导、非硅级波特率时钟计数；SCR:RIE 位偏移沿用固件实测、未做真机硅级测定。
- **A-CPU UART FCR0:FSET/FLD/FLST 与 FCR1:FLSTE/FDRQ/FTIE/FSEL 发送 FIFO 重传控制**：Round 83 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 / §24.21.10 Table 24-46，在 `d300_uart_rtx.c/.h` 以 11 纯函数落地默认关一手规格（`D300_A_UART_RTX=1`：`FSEL=0→TX=FIFO1/1→FIFO2` 与 RX 编号相反；`FSET(bit4)=1` 保存发送 FIFO 读指针、写 0 无效果；`FLSTE=1` 且写指针命中 FSET 保存点时写 FIFO 置 `FLST(bit6)=1`〔重传数据丢失，覆盖保存点〕；`FLD(bit5)=1` 且 `FLST=0`、TX FIFO 禁能时重载读指针以重发；`FLST` 由写 1 到 `FCR0:FLST` 或按 `FSEL` 复位对应 TX FIFO 的 `FCLx` 清 0；发送 FIFO 中断 `FTIE && FDRQ`），闭环 Round 80/82 §4/§5 的 FSET/FLD/FLST 重传语义边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 FCR/TDR 写与发送移位启动路径推进 6 位环形指针快照、`_LOG=1` 输出 `RTX-STATE`、`_SELFTEST=1` 重放 38 条手册样例，默认 `rtx==0` 逐字节零改动、无新定时器/伪造 IRQ。38 条手册样例与真实 `d300-a` QEMU 全部 160 条 `RTX-STATE` 行（`fcr`/`fcr0`/`tdr`）按纯函数+状态机重放 0 失配，`fcr0` 多值、`fe_on` 非恒真，`probe_r83_uart_rtx.py` **23 PASS / 0 FAIL**（见 [`r83_uart_rtx.md`](results/analysis/r83_uart_rtx.md)）。
  **仍开放**：客户机自然启动 `FCR0:FSET/FLD/FLST` 与 `FCR1:FTIE/FLSTE` 写位恒 0，重传丢失/指针重载无自然事件源，仍为纯函数/诊断层验证；FCR1/FCR0 双 FIFO 独立物理缓冲未建（仍单一 `rx_buf`），指针为 6 位环形诊断快照而非硅级 FIFO 深度；字节视图映射依固件推定、未做真机硅级测定。
- **A-CPU UART 逐位 TX NRZ 波形引擎（起始/停止/反相/位序）**：Round 84 依据 FR80 MB91610 Hardware Manual Ch.24 §24.5.3 Fig.24-16/24-17（逐位发送时序）、§24.4.2 Table 24-6（SMR:MD/BDS 位序）、§24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）、§24.6 Fig.24-21（NRZ / inverted NRZ），在 `d300_uart_wave.c/.h` 以 9 纯函数落地默认关一手规格（`D300_A_UART_WAVE=1`：空闲/停止位 mark=1、起始位 space=0、`ESCR:INV=1` 整体反相；数据位宽 8/5/6/7/9，异步固定 LSB first、仅同步 mode 2 且 `BDS=1` 为 MSB first；`PEN` 偶/奇校验、停止位数 `1+SBL+2*ESBL` 1..4、帧长 7..15），闭环 Round 78/79/81 §4 的「自主逐位 TX 波形引擎与停止位级时序 / INV 与 BDS 落波形」边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）TDR 写路径输出 `WAVE-STATE` 诊断行，`_SELFTEST=1` 重放 8 条手册波形样例，默认 `wave==0` 逐字节零改动、无新定时器/伪造 IRQ。8 条手册样例与真实 `d300-a` QEMU 全部 50 条 `WAVE-STATE` 行（`smr=0x4F`/`escr=0x00`、`len=10`、`data=[0x00,0x03,0x05]`、波形串 3 种非恒真）按独立 Python 逐位波形纯函数重放 0 失配，`probe_r84_uart_wave.py` **21 PASS / 0 FAIL**（见 [`r84_uart_wave.md`](results/analysis/r84_uart_wave.md)）。
  **仍开放**：客户机自然启动 `ESCR:INV=0`、`PEN=0`、`SMR=0x4F`（mode 2 同步、`BDS=1`）固定，反相 NRZ、异步 mode 0/1、奇偶校验、5/6/7/9 位数据与 2/3/4 停止位无自然事件源，仍为纯函数/诊断层验证；本引擎输出逐位 0/1 逻辑电平序列而非硅级电压/边沿定时波形，Φ 真机未测定、未做硅级测定。
- **A-CPU UART 逐位 RX NRZ 波形采样与 PE/FRE 误码检测引擎**：Round 85 依据 FR80 MB91610 Hardware Manual Ch.24 §24.5.1 Fig.24-13 / §24.4.3 Table 24-7 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21 / §24.5 Table 24-12，在 `d300_uart_rxwave.c/.h` 以 7 纯函数落地默认关一手规格（`D300_A_UART_RXWAVE=1`：按 `ESCR:INV` 去反相，起始位非 space 或任一停止位非 mark 置 `FRE(0x10)`，仅 mode 0 且 `PEN=1` 时按数据位重算偶/奇校验不符置 `PE(0x20)`，按 SMR 位序重组数据位，SSR 更新组合 Round 77 `d300_uart_ore_on_rx()` 的 ORE/RDRF/REC 语义），闭环 Round 77 §4「PE/FRE 逐位波形级误码注入」边界并与 Round 84 逐位 TX 引擎构成收发两端逐位逻辑电平规格；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 RX 字节路径按当前 `SMR`/`ESCR`/接收字节经 Round 84 `d300_uart_wave_bit()` 生成自洽 NRZ 位序列并输出 `RXWAVE-STATE` 诊断，`_SELFTEST=1` 重放 14 条手册样例，默认 `rxwave==0` 逐字节零改动、无新定时器/伪造 IRQ。14 条手册样例与真实 `d300-a` QEMU 经 UART1 AF_UNIX 注入的全部 9 条 `RXWAVE-STATE` 行按独立逐位采样纯函数重放 0 失配，`data_dist=[0,1,3,5,85,126,129,170,255]`、`ssr_in=0x80`（REC 读恒 0）非恒真，`probe_r85_uart_rxwave.py` **20 PASS / 0 FAIL**（见 [`r85_uart_rxwave.md`](results/analysis/r85_uart_rxwave.md)）。
  **仍开放**：诊断位序列由当前 `SMR`/`ESCR` 与接收字节自洽生成，真实线上 PE/FRE 误码注入需外部逐位电压/线级故障激励，仍为纯函数/诊断层验证；输出逐位 0/1 逻辑电平而非硅级电压/边沿定时波形，Φ 真机未测定、未做硅级测定。
- **A-CPU UART SCR 控制位解码与中断使能聚合**：Round 86 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4 Table 24-3（UART 位分配，SCR 占高字节 bit15..8）/ §24.4.1·§24.13.1 Table 24-18（UPCL/RIE/TIE/TBIE/RXE/TXE 位名与读写语义）/ §24.4.3 Table 24-7·§24.5 Table 24-12，在 `d300_uart_scr.c/.h` 以 9 纯函数落地默认关一手规格（`D300_A_UART_SCR=1`：高字节视图 `UPCL(bit7)`/`RIE(bit4)`/`TIE(bit3)`/`TBIE(bit2)`/`RXE(bit1)`/`TXE(bit0)`；接收中断 `RIE && (RDRF|PE|FRE|ORE)`、发送中断 `TIE && TDRE`、总线空闲中断 `TBIE && TBI`），闭环 Round 77/78/82/83 反复遗留的「SCR:RIE/TIE/TBIE/UPCL 字节视图位偏移沿用固件实测、未照搬手册强行接管」边界；`nikon_d300.c` 仅 UART1（`reg_size>=16`）在 `SCR(+2)` 写路径 `_LOG=1` 输出 `SCR-STATE` 诊断，`_SELFTEST=1` 重放 16 条手册样例，仅诊断输出、不接管既有中断仲裁/定时器/IRQ，默认 `scr==0` 逐字节零改动。16 条手册样例与真实 `d300-a` QEMU 自然 UART1 `SCR(+2)` 写产生的全部 7 条 `SCR-STATE` 行（scr 6 值 `[0x20,0x80,0xA0,0xB0,0xB2,0xB3]`、ssr `0x00/0x80`、flags `0x00/0x01/0x09/0x0B/0x0F` 非恒真）按独立纯函数重放 0 失配，`probe_r86_uart_scr.py` **18 PASS / 0 FAIL**（见 [`r86_uart_scr.md`](results/analysis/r86_uart_scr.md)）。
  **仍开放**：本模型为手册口径的纯函数解码与中断使能聚合诊断层，不接管现有中断仲裁；客户机自然 `SCR` 含 `UPCL=1` 与 `RIE/TIE/TBIE` 组合，字节视图位偏移仍沿用固件实测、未做真机硅级测定。
- **A-CPU UART 时钟同步 mode 2 位串行移位编解码与 SCKE/SOE/BDS 门控**：Round 102 依据 FR80 MB91610 Hardware Manual Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.5.2，在 `d300_uart_sync.c/.h` 以 7 纯函数落地默认关时钟同步 mode 2 位串行移位编解码（`D300_A_UART_SYNC=1`，`_LOG=1` 输出 `SYNC-STATE`，`_SELFTEST=1` 重放 19 条手册/固件样例）：mode 2 帧仅含 5..9 位数据（无起始/停止/校验，区别于 R84/85 异步 NRZ 帧），位序由 BDS 决定（MSB/LSB first，0xB4 非回文区分）、极性由 ESCR:INV 决定、SCKE=1 主控输出 SCK 脉冲数=帧位数、SCKE=0 从属外部时钟、SOE 仅门控 TX 引脚不门控接收解码；闭环 R81/R84「BDS/SCKE 未落到逐位波形引擎、mode 2 主从切换未建模」边界，服务 P1 §1 A↔B IPC 链路语义（客户机 UART1 `SMR=0x4F` 即 mode 2 主控同步）。`nikon_d300.c` 仅 UART1 TDR 写路径输出诊断，默认 `sync==0` 逐字节零改动、无新定时器/IRQ。19 条手册/固件样例 + 真实 `d300-a` QEMU 2 条 `SYNC-STATE`（`smr=0x4F`/`escr=0x00`/`role=1`/`bits=8`/`sck=8`/`data=[0x00,0x05]`、2 种位串）按独立 Python 纯函数重放 0 失配，默认关 0 行，`probe_r102_uart_sync_mode2.py` **20 PASS / 0 FAIL**（见 [`r102_uart_sync_mode2.md`](results/analysis/r102_uart_sync_mode2.md)）。**仍开放**：客户机自然 `SMR=0x4F`/`ESCR=0x00` 固定，BDS=0/INV=1/从属 SCKE=0/5–9 位宽度由手册样例确定性覆盖；输出逐位逻辑电平而非硅级电压/边沿波形，Φ 真机未测定；mode 2 主从切换与 mode 4 I²C 总线仲裁自然事件源未建；UART3（A↔B IPC 链路）SMR 字节视图仍沿用固件实测。同轮遇错闭环修复 Round 89 给 `d300_tbr.c` 日志加 `tx=%d` 却未同步 `probe_r76_tbr_vectors.py` 正则的历史回归（R76 由 23/25 恢复 25/25）。
- **A 侧 RLT50 TMCSR 位定义与 CSL 时钟分频**：Round 88 依据 FR80 MB91610 Hardware Manual（Spec. # 002-04478 Rev.*A）Ch.20「16-bit Reload Timer」§20.1 / §20.4.1 TMCSR Figure 20-2 / §20.6 Interval Timer Mode，在 `d300_rlt_csr.c/.h` 以 10 纯函数落地默认关一手规格（`D300_A_RLT_CSR=1` / `D300_A_RLT_CLK_HZ` 默认 16MHz / `_SELFTEST`）：bit0 TRG / bit1 CNTE / bit2 UF(W0C) / bit3 INTE / bit4 RELD / bit11..9 CSL2..0（interval `000..101`→PCLK/2^(CSL+1)=2/4/8/16/32/64，`110/111` 外部/级联），`tick_ns=(TMRLR+1)*div*1e9/Φ`；固件 `0x0AD684..0x0AD6E4` RMW 末值 `TMCSR=0x0B`（INTE|CNTE|TRG、CSL=0、RELD=0 one-shot，TRG 自清后 `0x0A`）与 R24 替身口径一致；仅诊断输出、不接管定时器/不伪造 IRQ，默认逐字节零改动。20 条手册/固件/反事实样例与真实 `d300-a` QEMU 三组 Φ 旋钮（16M/24M/8MHz）诊断行按独立纯函数重放 0 失配、`tick_ns` 125/83/250ns 精确缩放非恒定，默认关 0 行，`probe_r88_rlt_csr.py` **20 PASS / 0 FAIL**（见 [`r88_rlt_csr.md`](results/analysis/r88_rlt_csr.md)）。**Round 100 承接落地**：依据同手册 Ch.20 §20.1/§20.4.1/§20.6，在 `d300_rlt_uf.c/.h` 以 5 纯函数接下溢 UF 标志(W0C)、one-shot 清 CNTE / reload 重装、中断=`INTE && UF` 与 CSL 分频到期周期到真实 RLT50 到期路径（默认关 `D300_A_RLT_UF=1`，`_UF_SELFTEST=1` 经真实写/到期回调重放，独立 QEMUTimer + `env=NULL` 影子不污染客户机 CPU）：one-shot `0x0A→0x0C`、reload `0x1A→0x1E`、W0C `0x0008` 清 UF、CSL=0→781250ns vs CSL=5→25000000ns（32 倍）、Φ 16M/24M/8MHz 下 arm_ns 781250/520833/1562500 精确缩放，18 条手册样例 + 真实 QEMU 全部 `RLT-UF` 行按独立 Python 状态机重放 0 失配，默认关 0 行，`probe_r100_rlt_uf.py` **26 PASS / 0 FAIL**（见 [`r100_rlt_uf.md`](results/analysis/r100_rlt_uf.md)）。**仍开放**：Φ 真机未测定、分频公式与 UF/RELD 状态机未做硅级测定；客户机自然启动仅触发初始化清零写（`TMCSR=0x0000`），武装态 `0x0B` / reload 态下溢与重装由设备级自检重放经真实写/到期回调确定性覆盖、非自然上游事件；`TRGM` 触发与 `GATE` 外部门控引脚硅级电气时序未建模。
- 详见 [`ser50_baud_timing.md`](results/analysis/ser50_baud_timing.md)。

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
  `D300_DISP_DONE_DELAY_US`、`D300_SER50_BAUD*`、`D300_A_D592`、`D300_A_TICK2`、
  `D300_A_XFER524`/`D300_A_XFER534` 等均为可配置夹具/模型入口；`evtat-set`、`D300_TIMER_TICK`、
  `D300_TICK_INJECT` 等是测试桩。完整环境变量/桩入口清点见
  `results/analysis/artifacts/boundary_audit_round2.json` 与
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)；未文档化项以
  `tools/audit_boundaries.py` 为准（Round 18 实测 `device_vars=121`、`undocumented_device=1`，
  为既有探针 `D300_R5_EXTRA_SCEN`）。这些夹具在结论中仍一律带条件限定，不计入独立规格证据。
  当前 `audit_assertions.py` 覆盖 **279 个探针**（0 FAIL / 75 条既有 WARN）；`audit_boundaries.py` 实测 `device_vars=259`/`undocumented_device=35`；逐轮审计计数枚举（R23–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **267 个 `.py` 探针 PASS，75 条既有 WARN**
  为清理/轮询/误报等待复核）；`audit_assertions_selftest.py` 以 13 条坏样例 + 7 条合法样例做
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
| 按键矩阵 | 7 根输入线 + mode2 + ROM 键码表 84/84；R3–R5 收敛到 T19/T22 dormant 与 T7 flag12 闸门，自然导航仍阻塞（见 §1.2） | `key_matrix_full.md`、`key_physical_nav*.md`、`r5_t7_flag12.md` |
| B-CPU IPC/EVT | CTR5C socket 帧口、逐字节 RX/TX 端到端、EVT `0x60/0x61` 锁存已实现并 17/17 PASS；真实链路未通（见 §1.1） | `ctr5c_ipc_byte_mode.md`、`d300_ab_ipc_static_audit.md`、`d300_ab_ipc_round2.md` |
| A 侧 Task1 调度链 | R18 放行 `D300_A_XFER524/534`；R19 定位 Task1 进入 **`wai_flg(9,0xE000,2)`@`0x0815C6`**；R20 证实 `0x3F15C` 25 项 handler 表已由 `0x0AD144` 填表、派发器 `0x0AD112` 仅由 Task8 入口调用；R21 更正 `0x08159A` 等待掩码为 `0x40000`+`0x100`（非 `0x10000`+`0x100`），放行位源 `0x08298E`(`0x40000`)/`0x082774`(`0x100`) 命中 1 且等待后自清 `0x100`，`0x41A66` 零写者（仅读）；R22-A 定位 A 侧任务描述表 `0xFE010`（12 应用任务 + idle），Task8 记录 `0xFE0D4`：入口 `0x0ACC32`、**真实 TCB `0x45B30`**（更正：`0x4699C` 为栈块）已 boot 初始化但保持 `0x10` 休眠，两路创建回调 `0x0ACAFE`/`0x0ACBDA` 经 vec 0x19/0x1A 与 0x13/0x14 槽预填，门控 `0x41A56` bit7/bit6，动态 0 命中；低 4K `0x41/0x43/0x56/0x57` 注册器无模型映射；R23-A 复核 vec 0x13/0x14/0x19/0x1A 在 oracle/QEMU 均无 raise 者（`dev_bits.py` 为合成桩），`0x41A56` 为 16 位字（idle `0x41A56=0x00/0x41A57=0x20`，门控 bit6/bit7=0），端口 RMW 仅还原到掩码层，身份仍未定、不出器件模型；R24 落默认关 `D300_A_RLT50`（`0x0050..0x0057`）并在诊断激励下拉起 Task8→UART3 唤醒返回 `0x0ACC72`；R25-A 定位返回后被 `0x41A56` bit3 闸门导向 path_b `0x0ACD58` 二次休眠（`0x0AD030/0x0AD112/0x082572` 0 命中，帧头 `0x41A66..68` 全 ROM 无写者）；R25-C 跨机型证 RLT50 常量表/端口簇 4 个 A 模块同构 | `r23_a_task8_trigger.md`、`r22_task8_create.md`、`r21_task1_40100.md`、`r20_task1_flag9.md`、`r19_task1_after534.md`、`r18_task1_xfer.md` |
| Task6 flag4/回调槽 | R19/R20 确认 `[0x560]` bit3 无固件/模型写者、无 vec 0x11/0x25 请求源；R20 还原 0x560 簇 5 函数与 `0x3F0E4` 状态机门控；R21 确认 `0x570..0x57F` 属 vec 0x26 独立簇（与 flag4 无关）、`0xF37CA/0xF87D6/0xFB7CA/0xF8678` 是 A 镜像内高块清槽副本（更正“另一核”）、低 4K 候选字节仍无模型 IO 覆盖，自然组全 0 命中；R22-C 复核 oracle 无低 4K 控制器件（`dev_ctrl40.py` 的 `BASE=0x40000000` 与端口 `0x40` 同名巧合）、模型无 `0x11/0x12/0x25/0x26` 请求源、66/66 站点一致，基址/动态组维持全 0，证据不足不落默认关器件；R23-A 复核端口归属仍无旁证（`0x57` 比较常量 `0x04E1/0x1869/0x61A7/0xC34F` 仅形态近定时器/捕获）；R25-C 四个 A 模块 `0x560/0x562/0x563` 站点 11/18/8 一致、伴生端口与兄弟簇共现，仅候选级旁证 | `r23_a_task8_trigger.md`、`r22_flag4_560.md`、`r21_flag4_560.md`、`r20_flag4_560.md`、`r19_flag4_560.md`、`r18_flag4_source.md` |
| 辅助 DMA | 三块窗口/状态位/W1C/vec27 语义与 aux3/aux1/2 写序列已建模；R19 解码字段偏移与命令字（`0x4000`=GO、`0x8000`=武装）；R20 定位 aux3 调用者 `0x158FE4` 登记于回调表；R21 解出 `0x1C4000` 表 146 条/16B 布局、`0x1BCE48` 维度字 `(宽<<16)|高`（160×120 等小尺寸）与 ISR `0x042C9E` 完成/调度位，源/目的/长度/计数四角色与子系统归属仍未定（INFO） | `r21_aux_desc3.md`、`r20_aux_desc2.md`、`r19_aux_desc.md`、`r18_aux_dma.md` |
| 物理按键自然基线 | R19 全表 24 个 `set_flg(12)` 站点 + ISR 体内无 flag12 置位；R20 闭合 GP 收帧链并确认模型无入口投递；R21 定位 GP 循环由 **tid8 任务入口 `0x170A64`** 拉起（任务表 `0x54C00` k=7，TCB `0x68000270`）、vec 0x37/0x38 ISR/`0x65000000` 状态块引用形态、`A106B` 仅 0/1 直接写者（写 2 路径未定位），idle 基线 tid8 dormant、受理 `0x37/0x38=0`；R22-B 定位 ROM 唯一 `sta_tsk(8)`@`0x170866`（`0x170672` 内，无 `wup_tsk/rsm_tsk(8)`）、`ter_tsk(8)`@`0x1708F6`（`0x170882` 内），EE68 唯一条件置 1 站点 `0x1706D2`（门控 `0x9F595AB0` bit1），idle 动态快照 tid8 `0x10`、EE68/A106B/锚块=0、`0x170882`/`0x4049E` 各 1 命中，`0x40070000` 设备为最小模型缺口；R23-B 在 `nikon_d300.c` 落地默认关替身 `D300_B_DEV700`（0x40070000 半字影子 + 忙位上升沿清位并 `fr_request_irq` vec 0x37/0x38 lvl 0x18，+206 行，增量重编），默认关与基线逐位一致，默认开窗口/初始化表回读吻合但 idle 下 `0x4F` bit1=0 无忙位触发，ISR→tid8 链路未闭环；R23-C 全页 taint 复核 A106B=2 仍未定位（写者仅 0/1/0 直接站点，33 消费者 32 判 ==2、1 判 ==1，枚举 0 空闲/1 过渡/2 就绪，194,580 条间接 store 不可定位）；R25-B 复核 helper `0x4F` bit1 早退极性/直接写者/9 轮询站点，诊断注入 vec 0x37/0x38 后 ISR→helper 推进但 `0x170672` 未派发、tid8 仍 `0x10`、`0x4F` bit1 无静态写者；R25-C 确证 `0x40070000` 寄存器面 5 个 B 模块同构 | `r23_dev700.md`、`r23_a106b.md`、`r22_key_flag12.md`、`r21_key_flag12.md`、`r20_key_flag12.md`、`r19_key_flag12_src.md`、`r18_key_flag12.md` |
| 串口位时序 | SER50 默认关的模型级位时序层（边沿/计数/虚拟时间戳/停滞锁存），8/8 PASS；非自主逐位波形（见 §1.4） | `ser50_baud_timing.md` |
| Flash 失败/长忙 | 失败路径无记录落盘/无回拷 6/6、长忙虚拟时钟 13/13、CIS22 边界复核（见 §1.5） | `flash_upgrade_round2.md` |
| 29 任务状态 | 11 个 dormant 任务逐项溯源（8/12/13/14/15/18/19/22/23/24/25），flag6/显示队列两条模型缺口 | `natural_boot_tasks_round2.md` |
| 断言审计 | 恒真断言检测增强（自比较/assertTrue(True)/宽捕获 WARN）+ 负对照自测 13 坏/7 好 + 边界清点工具；当前 **257 探针 0 FAIL / 75 既有 WARN**，`device_vars=231`/`undocumented_device=35` | `test_tautology_audit.md`、`boundary_audit_round2.md` |
| A↔B 全双工 SPI / IPC 应答链 | R50 确认 1B 全双工 SPI 移位寄存器与 `0x01+0xFE=0xFF`；R55/R59 闭环 A 命令调度链与 `[0x41A5E]` 装载优先级；R56 定案 `[0x41848]` 扩展长度门失配为桥接模型问题；R57 用 `call:d` 延迟槽闭环 `cmd 0x07` 的 `r4=7` 来源；R58 统一两桥 `11B X 00×9 Y / X+Y==0xFF` 契约；R62/R64 C 侧默认关帧重映射 `D300_A_IPC_RESP_FIRST`/`_LOG`；R61–R65 闭环 bit3→MOSI `cmd 0x03` 静态全链并定位 Task1 首阻塞点 `0x081622 wai_flg(4,0x2000)`（A flag4 外设事件源缺口） | `r50_spi_duplex.md`、`r58_checksum_unify.md`、`r61_tx_rearm.md`、`r65_task1_flag4_bit3.md` |
| frbox 历史 | V1–V104（KI#1–#422）任务/flag/工具链结论保留在归档；当前实现以 QEMU 口径为准 | `docs/archive/known-issues-history.md` |

---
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
| `d300_b.asm` | 37,393 B | `data/B3000111.bin` 局部反汇编资料 |
| `realos-systemcalls.properties` | 6,102 B | RealOS 系统调用编号表 |
| `README.md` | 1,305 B | 数据来源与校验说明 |

`results/analysis/` 当前含 **262 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r111_*`
子目录）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。
## 五、历史归档与引用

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

