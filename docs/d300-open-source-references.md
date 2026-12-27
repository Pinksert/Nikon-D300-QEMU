# Nikon D300 QEMU 模拟器 — 可完善项目的完整汇总

> **更新日期**：2026-12-28
> **对应基线**：`Pinksert/Nikon-D300-QEMU` @ Round 84（FR80 MB91610 UART 逐位 TX NRZ 波形引擎模型）
> **来源**：整合用户清单 `<DOWNLOAD>/d300_open_source_references.md` 与多轮联网检索增量，去重、分级并对齐本地开放缺口。
> **已借鉴标注**：凡已在本仓库落地的外部项目/手册，均在表中以 `✅ 已借鉴：Round NN` 标明，并在 [§4.5 已借鉴并落地清单](#45-已借鉴并落地清单截至-round-84) 汇总对应开关、探针与报告，避免后续轮次重复引入；未标者仍为待选。

## 0. 架构前提与已集成底座（必读，避免误判 / 重复引入）

- **D300 双核架构**：A 侧与 B 侧均为 **32 位大端 Fujitsu FR**（Ghidra 语言 ID `Fujitsu:BE:32:FRn:default`）；A 基址 `0x80000`、B 基址 `0x40000`。仓库 `gh/out/` 中出现的 `MIPS:BE:32:default`（基址 `0xBFC00000`）属 D4/D4S/D7100/Df 等其他机型附属固件，**不是 D300 B 侧**（见 [`ghidra-reconstruction.md`](ghidra-reconstruction.md)）。
- **已内置集成的能力（无需重复引入）**：
  - **指令表 / 解码**：GNU Binutils `emu/fr30.cpu` 与 `emu/fr30-opc.c`（GPLv3，见 `emu/NOTICE.md`），经 `tools/gen_decodetree.py` 自动生成 16/32/48 decodetree。
  - **静态分析底座**：Ghidra 11.3.2 **内置** `Ghidra/Processors/FujitsuFR`，11 个持久项目（含 `D300`、`D300A`；A 核 799 函数、B 核 2561 函数）。
  - **RTOS syscall 映射**：`data/realos-systemcalls.properties`（58 条 FR RealOS `int #0x40` / `R12` 服务号，如 `0xffffffd0 sys_set_flg`、`0xffffffd2 sys_wai_flg`、`0xffffffe9 sys_sta_tsk`）。
  - **回归验收**：`qemu-fr/tools/gate_all.sh`（71 维，`SPEC/PARITY/BASELINE/STUB/KNOWN_FLAKY`）+ 零依赖包装 `gate_json_runner.py`。

## 1. 第一梯队：可直接服务当前开放缺口（同代际 / 同架构 / 一手规格）

| 项目 | 地址 | 关联与对应本地缺口 | 推荐用法 |
|---|---|---|---|
| `OpenEXPEED-Nikon-D90-Firmware-Research` | https://github.com/AleLosco/OpenEXPEED-Nikon-D90-Firmware-Research | 同代际 **EXPEED 1**（D90）；NKLD 解析、Ghidra OS/任务实验、`tools/analyze.py` 导出 JSON 与 `reports/reference.json` diff | 对照 EXPEED 1 固件打包格式与任务表共性 |
| `nikon-firmware-tools` | https://github.com/simeonpilgrim/nikon-firmware-tools | `FR IDA Plugin`（FR65/FR80）、`Java/Emulator`（`FrEmulator` 基于富士通 FR/FR80 官方手册，独立 `FrInstructionSet` + `FrEmulatorTest`）、`FrSysCallEnvironment`、`firmware decode`、`PTP Tools`、`USB/wireshark/release`、`FirmwareNotes`、`GNU Patches`（FR80 GCC 3.4.5/binutils）、`softune` | ① 第三方独立指令语义参照（加固 Oracle↔QEMU 共模证据边界）；② uITRON/Softune 调度与 syscall 语义；③ USB/PTP 抓包解析、固件校验。**✅ 已借鉴：Round 69**（`FrEmulatorTest.java` 44 条富士通手册单指令向量 + `realos-systemcalls.properties` 58 条 syscall 固化离线交叉校验，`probe_r69_third_party_oracle.py`；另核实 `FrSysCallEnvironment` 的 µITRON 3.0 语义）；②③ 尚未落地 |
| `ghidra-fr60` | https://github.com/desrdev/ghidra-fr60 | 面向 Fujitsu FR60（Sony PSX MB91302A）的 Ghidra 插件（45★）；含 `ResolveUTronSyscalls`、富士通 `cspec`、`LoadInternalMaskRomScript`、`os/` 目录 | 交叉核对 `data/realos-systemcalls.properties` 与富士通 C/C++ 调用约定/函数签名 |
| `ghidra_fujitsu_fr` | https://github.com/simeonpilgrim/ghidra_fujitsu_fr | NikonHacker 作者专为老款尼康 DSLR Fujitsu FR 写的 Ghidra 处理器模块（Apache-2.0） | 怀疑 Ghidra 11.3.2 自带 `FujitsuFR` 对个别指令解码有误时做 diff |
| **Infineon FR60 MB91470/480 硬件手册**（公开 PDF） | https://www.infineon.com/dgdl/Infineon-FR60_MB91470_480_Series_HARDWARE_MANUAL-AdditionalTechnicalInformation-v08_00-EN.pdf?fileId=8ac78c8c7d0d8da4017d0f933f71007e | **Ch.8「REALOS-RELATED HARDWARE」**（Delayed Interrupt Module + Bit Search Module）、Ch.6 中断控制器 ICR、Ch.15 UART `BGR`/`FCR`/`FBYTE` 与接收中断时序、中断向量表；同类 [MB91460 FR60 User Manual](https://www.manualsdir.com/manuals/104085/fujitsu-mb91460-series-fr60.html?page=333)（TBR+3FC−4×vec 公式） | 直接补 P2「外设时序近似 / UART BGR 仅记日志 / 中断向量」的一手寄存器级依据。⚠ FR60 与 D300 的 FR80 同指令族但片内外设地址需逐一核对，勿照搬偏移。**✅ 已借鉴：Round 68**（USART 章 `b=Φ/(v+1)` BGR 分频时序）、**Round 70**（AN205225 §2.3.6 / MB91460 Ch.32 异步过采样下限 v≥4）、**Round 72**（Ch.8/Ch.28 Bit Search Module 四寄存器 BSD0/BSD1/BSDC/BSRR）、**Round 73**（Ch.6/Ch.24 ICR00–ICR63 中断控制寄存器与 AN205263 Table 7 写入钳位）、**Round 74**（Ch.8/Ch.11 Delayed Interrupt Module DICR/DLYI、IOS[0] 级别源与 AN205265 §2.2–2.3）、**Round 75**（AN205263 §2.1.1.1 / §2.3 Table 1 外设中断级别由 ICRxx 决定 → ICR↔`fr_request_irq` 动态联动）、**Round 76**（MB91460 FR60 User Manual Ch.6 §6 / Ch.24 §4.2 TBR+3FC−4×vec EIT 向量表取址公式、低 2 位清 00 与 TBR 改写后 vec #0/#1 固定地址）；TOPPERS/ASP µITRON 事件标志语义核对仍开放 |
| **Cypress/Infineon FR80 MB91610 Series Hardware Manual**（CM71-10148 / 002-04478 Rev.*A，公开 PDF） | 同 CPU 家族 FR80 一手硬件手册 Ch.24 UART（§24.4.3 Table 24-7 SSR 状态位、§24.5.1 Fig.24-13 接收时序、§24.5 Table 24-12 接收中断条件） | 直接补 P2「A-CPU UART SSR 误码/溢出位语义」的一手寄存器级依据，与 D300 固件实测偏移逐一核对。**✅ 已借鉴：Round 71**（Ch.24 §24.4.7–24.4.9 / §24.5 Table 24-12 FCR1/FCR0/FBYTE 相等匹配）、**Round 77**（Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12：REC(bit7) 写 1 清 PE/FRE/ORE、读恒 0；RDRF(bit2) 读 RDR 清；ORE(bit3) 在 RDRF=1 又来新字节时置 1；接收中断 `RIE=1 && (RDRF|PE|FRE|ORE)`）、**Round 78**（Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3 Fig.24-16·17 / §24.5 Table 24-12：SSR 发送侧 TDRE(bit1)/TBI(bit0) 状态机与发送/空闲中断条件）、**Round 79**（Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-20·21 + AN99218 §2.2：ESCR/SMR 数据位宽 5–9、停止位 1–4、偶/奇校验与 7–15 位帧长）、**Round 80**（Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12：FSEL 选 RX FIFO、FEx 使能门控与 FCLx 按选中 FIFO 选择性清零）、**Round 81**（Ch.24 §24.4.2 Table 24-6：MD2MD1MD0 模式 0/1/2/4、BDS 仅 mode 2 时钟同步下 MSB first、SCKE/SOE）、**Round 82**（Ch.24 §24.4.7 FCR1 / §24.14.2 / §24.21.11 Table 24-47：FRIIE 8 时钟接收空闲检测置 RDRF，读 RDR/FIFO 禁能清 0 重计）、**Round 83**（Ch.24 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 / §24.21.10 Table 24-46：FSEL 选 TX/RX FIFO 相反编号、FSET 保存发送读指针、FLSTE+写指针命中置 FLST 重传数据丢失、FLD 重载读指针、FLST 由写 1 或对应 FCLx 清 0、发送中断 FTIE && FDRQ）、**Round 84**（Ch.24 §24.5.3 Fig.24-16/24-17 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21：逐位 TX NRZ 波形引擎，起始 space=0/停止与空闲 mark=1、ESCR:INV 反相、异步固定 LSB first、仅同步 mode 2+BDS MSB first、偶/奇校验、停止位 1..4、帧长 7..15） |
| **TOPPERS/ASP、TOPPERS/JSP 内核** | http://toppers.jp/en/asp-kernel.html （[`morioka/toppers-asp-for-linux`](https://github.com/morioka/toppers-asp-for-linux)） | 公开源码的 µITRON 4.0 实时内核，实现「多任务等待事件标志」「中断服务例程」「对象状态参照」 | 对照 `wai_flg(4,0x2000)` / `wai_flg(9,0x1000)` / `wai_flg(9,0x100)` 与 `sys_set_flg` 的等待队列/清除模式语义，判断 Task1 启动链阻塞是模型偏差还是确缺自然事件源。⚠ 无 FR 移植，仅作 RTOS 语义参照 |
| **Infineon RealOS 官方页** | https://www.infineon.com/cms/en/design-support/tools/sdk/fmx-softune-ide/realos-real-time-operating-system/ | Softune IDE 内嵌 RealOS（D300 所用 RTOS）官方通道 | 查 RealOS 内核机制与配套 FR60 手册 |
| `D750-QEMU` / `D850-QEMU` / `Nikon-Expeed-4-and-5-firmware-tool` | https://github.com/LuoStickmin/D750-QEMU · https://github.com/LuoStickmin/Nikon-Expeed-4-and-5-firmware-tool | EXPEED 4/5 ARM 的 QEMU 原型与固件解包；`runs/<timestamp>/{command.json,session.json}`、MMIO 统计 | **✅ 已借鉴并落地为 `gate_json_runner.py`**；可扩展更多 `mmio.first_*` 细粒度统计 |
| `LuoStickmin/nikon-d200-to-e3-evidence` | https://github.com/LuoStickmin/nikon-d200-to-e3-evidence | D200(2008)→Expeed 3 的 A/B 双镜像打包证据；明确指出 **Expeed 1（D3/D300/D700/D90）仍是空白**；D200 B 为 FR-V + Softune RTOS | D300 同代固件格式/校验旁证（原清单 §4 标「未核实」，本轮已核实存在） |

## 2. 第二梯队：相机 QEMU 工程先例 / 双 SoC / RTOS 建模

| 项目 | 地址 | 关联与对应本地缺口 | 推荐用法 |
|---|---|---|---|
| `qemu-expeed` | https://github.com/abaeyens/qemu-expeed | Nikon Z 6II 双 EXPEED 6 SoC 完整 QEMU 模拟器（GPL-2.0），含第二颗处理链路、Docker、`apply_and_build.sh` | 参照双 SoC 协同与 QEMU 补丁构建组织（CPU 架构不同，勿照搬指令层） |
| `qemu-eos` / `magiclantern_70D` | https://github.com/reticulatedpines/qemu-eos · https://github.com/peva3/magiclantern_70D | 成熟相机 QEMU 补丁分支（`qemu-eos-v4.2.1`）；70D 把副核/属性通信抽象为 MPU 消息组并验收至「0 unknown MPU messages」 | 参照 A↔B IPC 消息分类验收与自动化回归思路 |
| `WonderLantern` 组织 | https://github.com/WonderLantern | `z7-qemu`、`z8-qemu`、`z9-qemu`、`z30-qemu`、`z63-qemu`、`zr-qemu`、`zf-qemu`、`wonder-lantern-z7`、`nikon-fw-key-tool`、`Fenestra`；Z 系列 AArch64 QEMU 整机模拟、RAW→ISP→LCD 管线、按键/UI 测试 Harness、浏览器控制、旧式 XOR 密钥 | 仅借鉴 UI/按键/浏览器控制与测试 Harness（AArch64 与 D300 FR 底层不同） |
| `fdkevin0/nikon-firmware-tools` | https://github.com/fdkevin0/nikon-firmware-tools | 社区主仓扩展分支，含 `firmware decode/z-series/qemu/z8/`（Z8 AArch64 QEMU 10.2.4 板级模拟）、FR/TX19 IDA 插件 | QEMU 板级模拟组织参考（原清单 §4 标「未核实」，本轮已核实存在） |
| `EPM2Mod`（`emulator/`） | https://github.com/cfu288/EPM2Mod/blob/main/emulator/README.md | Olympus E-PM2 的 Python uITRON 模型（事件标志、队列、信号量、休眠、定时器） | 跨品牌轻量 RTOS 状态机建模参考（外设地址不可复用） |

## 3. 第三梯队：动态分析框架 / 交叉校验备选 / 弱参考

| 项目 | 地址 | 关联与定位 |
|---|---|---|
| `uEmu` / `Avatar2` / `DICE` | 见 [awesome-reverse-engineered 固件分类](https://github.com/alexgaoth/awesome-reverse-engineered/blob/759944a99f602db23c2e4ba7e390fa55b3550d12/categories/firmware-embedded.md) | `uEmu` 通用 MCU 无硬件动态分析；`Avatar2` 硬件在环编排；`DICE` 自动仿真 DMA 输入通道——对「辅助 DMA 运行期未自然驱动」「flag4/flag9 外设事件源缺口」有方法论借鉴 |
| `iampaulc/open-camera-firmware` | https://github.com/iampaulc/open-camera-firmware | 多品牌（含 Nikon）固件解包/反编译查看、往返哈希校验；独立第三方固件容器比对 |
| `ammaraskar/ghidra-fujitsu-risc` | https://github.com/ammaraskar/ghidra-fujitsu-risc | 冗余备选：Ghidra FR Sleigh 模块（基于 `CM71-00101-4E.pdf`），仅核对解码差异 |
| `nihilus/fujitsu-fr30-idp` | https://github.com/nihilus/fujitsu-fr30-idp | 低优先级：IDA Pro FR30 插件（CGEN），无反编译/模拟能力 |
| `engineeror/NikonD200RE` | https://github.com/engineeror/NikonD200RE | 弱参考：D200 固件修改尝试，含 CRC16-CCITT 修正脚本 |
| QEMU 主线 `canon-a1100` | https://qemu.readthedocs.io/en/stable-10.0/system/arm/digic.html | 上游唯一合并的相机板级模型（DIGIC SoC），增量很小 |

## 4. 已集成 / 明确排除（切勿重复引入或误套）

- **GNU Binutils / CGEN（上游）**：**已深度集成**（`emu/fr30.cpu`、`emu/fr30-opc.c`），仅在排查 `mulh/muluh` 等具体指令语义差异时回查。
- **Linux `arch/frv` / `uClibc-ng` / GNU Binutils `frv.cpu`**：**FR-V 为 VLIW 架构**，与 D300 的 Fujitsu FR（FR30/FR60/FR80，RISC）指令集和 ABI 不同，严禁套用其指令、异常或调用约定。
- **Unicorn Engine**：支持 ARM/MIPS/RISC-V 等，**不支持 Fujitsu FR**，无法替代本地 QEMU FR 目标。
- **`FrSysCallEnvironment`**：已核实存在于 `nikon-firmware-tools` 的 `Java/Emulator/src/main/com/nikonhacker/itron/fr/FrSysCallEnvironment.java`（原清单 §4 标「未命中」，本轮经 DeepWiki 源码索引核实）。

### 4.5 已借鉴并落地清单（截至 Round 84）

下表逐条列出已从本汇总文档（及同 CPU 家族一手手册）借鉴并真正落到模拟器代码/探针的外部来源；未列者均为「待选」，尚未落地。

| 轮次 | 外部来源（一手规格点） | 落地开关 / 模型 | 探针与报告 | 默认关零回归 |
|---|---|---|---|---|
| Round 68 | FR60 MB91470/480 手册 USART 章 `b = Φ/(v+1)`（BGR 重载计数器分频公式） | `D300_A_UART_BGR_TIMING` / `D300_A_UART_CLK_HZ`（A-CPU UART BGR 分频时序） | `probe_r68_uart_bgr_timing.py`（10 PASS）、[`r68_uart_bgr_timing.md`](../results/analysis/r68_uart_bgr_timing.md) | 是 |
| Round 69 | `nikon-firmware-tools` 的 `FrEmulatorTest.java`（44 条富士通官方手册单指令向量）+ `realos-systemcalls.properties`（58 条 syscall） | 离线交叉校验，固化到 `results/analysis/artifacts/r69_third_party_oracle/`，不改设备模型 | `probe_r69_third_party_oracle.py`（5 PASS）、[`r69_third_party_oracle.md`](../results/analysis/r69_third_party_oracle.md) | 是（未改 C/H） |
| Round 70 | FR60 手册 AN205225 §2.3.6 / MB91460 Ch.32 异步过采样下限 `v>=4` | `D300_A_UART_BGR_OVERSAMPLE` / `D300_A_UART_BGR_MIN_V`（R68 门控补强） | `probe_r70_bgr_oversample.py`（8 PASS）、[`r70_bgr_oversample.md`](../results/analysis/r70_bgr_oversample.md) | 是 |
| Round 71 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7–24.4.9 / §24.5 Table 24-12（同 CPU 家族，FCR1/FCR0/FBYTE 相等匹配） | `D300_A_UART_FIFO_FBYTE`（A-CPU UART1 接收 FIFO 触发级 `cnt==target`） | `probe_r71_uart_fbyte_trig.py`（13 PASS）、[`r71_uart_fbyte_trig.md`](../results/analysis/r71_uart_fbyte_trig.md) | 是 |
| Round 72 | FR60 MB91460/91470/480 手册 Bit Search Module（Ch.8/Ch.28，BSD0/BSD1/BSDC/BSRR，含 MB91460 User Manual Ch.28 §5.1–5.3 样例） | `D300_A_BSM` / `D300_A_BSM_SELFTEST`（把 `0x3F4→0x3FC` 替身锚定为一手 BSM 规格并补 0 检测/变化点检测） | `probe_r72_bsm.py`（16 PASS）、[`r72_bsm.md`](../results/analysis/r72_bsm.md) | 是 |
| Round 73 | FR60 MB91460 Ch.24 §4.1 / MB91470/480 Ch.6 / AN205263 §2.5.3 Table 7（ICR00–ICR63 中断控制寄存器，ICRnn=vec 16+nn，写 `0x0F`→`0x10`） | `D300_ICR` / `D300_ICR_SELFTEST`（`0x440..0x47F` 寄存器级观测/钳位层，`max(raw&0x1F,16)`，锚定固件实测 0x448/0x455/0x467） | `probe_r73_icr.py`（22 PASS）、[`r73_icr.md`](../results/analysis/r73_icr.md) | 是 |
| Round 74 | FR60 Hardware Manual Ch.11 §11.1 / MB91460 Ch.27 / AN205265 §2.2–2.3（Delayed Interrupt Module DICR/DLYI，vec #63，ICR23/ICR47 级别源与 IOS[0] @0x0C03） | `D300_A_DIM` / `D300_A_DIM_SELFTEST` / `D300_A_DIM_IOS`（`0x44` DICR bit0 DLYI、`0x457` ICR23、`0x46F` ICR47、`0xC03` IOS[0]，锚定 KI#42 固件 `0x0FECF0 dmovb @0x44`→vec `0x3F` lvl `0x1E`） | `probe_r74_dim.py`（23 PASS）、[`r74_dim.md`](../results/analysis/r74_dim.md) | 是 |
| Round 75 | AN205263 §2.1.1.1 / §2.3 Table 1（外设中断级别由对应 ICRxx 决定，16=最高可编程、31=禁用，vec≥16） | `D300_ICU_ICR_LEVELS` / `D300_ICU_LOG` / `D300_ICU_ICR_LEVELS_SELFTEST`（`fr_set_icr_level_hook()` 把 ICR 接到 `fr_request_irq`，vec 16..79 动态覆盖级别、ICR=`0x1F` 不锁存；A/B 两侧均受 `D300_ICR` 门控） | `probe_r75_icu_levels.py`（21 PASS）、[`r75_icu_levels.md`](../results/analysis/r75_icu_levels.md) | 是 |
| Round 76 | Fujitsu MB91460 FR60 User Manual Ch.6 §6 / Ch.24 §4.2 / MB91470/480 Ch.3 §3.7.6（EIT 向量区 TBR 起 1KB、每项 4B、`vctadr=TBR+(3FC_H−4×vct)`、低 2 位恒 00；改写 TBR 后 vec #0/#1 固定 `0x000FFFFC`/`0x000FFFF8`） | `D300_TBR_VEC` / `D300_TBR_VEC_FIXED` / `D300_TBR_VEC_LOG` / `D300_TBR_VEC_SELFTEST`（`fr_set_vec_addr_hook()` 经 `fr_eit_ex()` 落地一手取址公式；默认 NULL 逐字节零改动） | `probe_r76_tbr_vectors.py`（25 PASS）、[`r76_tbr_vectors.md`](../results/analysis/r76_tbr_vectors.md) | 是 |
| Round 77 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12（SSR 状态位、接收时序与中断条件） | `D300_A_UART_ORE` / `D300_A_UART_ORE_LOG` / `D300_A_UART_ORE_SELFTEST`（5 纯函数：REC(bit7) 写 1 清 PE/FRE/ORE(`0x38`) 读恒 0、RDRF(bit2) 读 RDR〔FIFO 空〕清、ORE(bit3) 在 RDRF=1 又来新字节时置 1、接收中断 `RIE=1 && (RDRF|PE|FRE|ORE)`；默认 `ssr_ore==0` 逐字节零改动） | `probe_r77_uart_ssr_ore.py`（22 PASS）、[`r77_uart_ssr_ore.md`](../results/analysis/r77_uart_ssr_ore.md) | 是 |
| Round 78 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3 Fig.24-16·17 / §24.5 Table 24-12（SCR 控制位、SSR 发送侧位与发送中断时序） | `D300_A_UART_TX` / `D300_A_UART_TX_LOG` / `D300_A_UART_TX_SELFTEST`（6 纯函数：写 TDR 清 TDRE/TBI 与发送中断请求、一帧后移位启动置 TDRE=1、TDRE=1 且总线空闲置 TBI=1、UPCL=1 同时置位、发送中断 `TDRE && TIE`、空闲中断 `TBI && TBIE`；默认 `ssr_tx==0` 逐字节零改动） | `probe_r78_uart_tx_tdre_tbi.py`（20 PASS）、[`r78_uart_tx_tdre_tbi.md`](../results/analysis/r78_uart_tx_tdre_tbi.md) | 是 |
| Round 79 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-20·21 + AN99218 §2.2（SMR/ESCR 帧格式与数据成帧） | `D300_A_UART_FRAME_FMT` / `D300_A_UART_FRAME_FMT_LOG` / `D300_A_UART_FRAME_FMT_SELFTEST`（6 纯函数：数据位宽 8/5/6/7/9、停止位 `1+SBL+2*ESBL`、PEN 仅 mode 0、偶/奇校验、7–15 位帧长；仅 UART1 以推导帧位数替代原硬编码 10 位帧；默认 `ssr_fmt==0` 逐字节零改动） | `probe_r79_uart_frame_fmt.py`（21 PASS）、[`r79_uart_frame_fmt.md`](../results/analysis/r79_uart_frame_fmt.md) | 是 |
| Round 80 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12（FCR0/FCR1 FIFO 清零与使能控制） | `D300_A_UART_FCR_CTRL` / `D300_A_UART_FCR_CTRL_LOG` / `D300_A_UART_FCR_CTRL_SELFTEST`（6 纯函数：FSEL 选当前 RX FIFO 0→FIFO2/FE2/FCL2、1→FIFO1/FE1/FCL1，仅选中 FIFO 的 FEx=0 禁能并清挂起中断、FCLx=1 清 RX 缓冲，另一 FIFO 的 FCLx 不清当前 RX；默认 `fcr_ctrl==0` 逐字节零改动） | `probe_r80_uart_fcr_ctrl.py`（21 PASS）、[`r80_uart_fcr_ctrl.md`](../results/analysis/r80_uart_fcr_ctrl.md) | 是 || 早期 | `D750-QEMU` / `D850-QEMU` 的 `runs/<timestamp>/{command.json,session.json}` 与 MMIO 统计 | `qemu-fr/tools/gate_json_runner.py`（JSON 验收包装器） | `gate_all.sh` 71 维验收 | 是（只做验收统计） |
| Round 81 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.2 Table 24-6（SMR 工作模式/时钟/位序） | `D300_A_UART_SMR_MODE` / `D300_A_UART_SMR_MODE_LOG` / `D300_A_UART_SMR_MODE_SELFTEST`（6 纯函数：MD2MD1MD0 解码 mode 0/1/2/4、3/5/6/7 禁止，同步类 mode 2/4，BDS 仅 mode 2 下 MSB first、异步固定 LSB first，SCKE 仅 mode 2 输出时钟，SOE 独立于模式；默认 `smr_mode==0` 逐字节零改动） | `probe_r81_uart_smr_mode.py`（19 PASS）、[`r81_uart_smr_mode.md`](../results/analysis/r81_uart_smr_mode.md) | 是 |
| Round 82 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7 FCR1 / §24.14.2 / §24.21.11 Table 24-47（FRIIE 8 时钟接收空闲检测） | `D300_A_UART_FRIIE` / `D300_A_UART_FRIIE_LOG` / `D300_A_UART_FRIIE_SELFTEST`（7 纯函数：FRIIE=1 且 `rx_cnt<FBYTE_RX`、空闲≥8 波特率时钟置 `SSR:RDRF`，相等匹配亦置 RDRF、接收中断 `RIE && RDRF`，8 时钟计数中读 RDR 或 RX FIFO 禁能清 0 重计；默认 `frii==0` 逐字节零改动） | `probe_r82_uart_frii_idle.py`（21 PASS）、[`r82_uart_frii_idle.md`](../results/analysis/r82_uart_frii_idle.md) | 是 |
| Round 83 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 / §24.21.10 Table 24-46（FSET/FLD/FLST 发送 FIFO 指针保存/重载/重传丢失） | `D300_A_UART_RTX` / `D300_A_UART_RTX_LOG` / `D300_A_UART_RTX_SELFTEST`（11 纯函数：FSEL=0→TX=FIFO1/1→FIFO2 与 RX 相反、FSET=1 保存发送 FIFO 读指针、`FLSTE=1 && wp==saved_rp` 写 FIFO 置 FLST=1、FLD=1 且 `!FLST` 且 TX FIFO 禁能时重载读指针、FLST 由写 1 FLST 或对应 FCLx 清 0、发送中断 `FTIE && FDRQ`；默认 `rtx==0` 逐字节零改动） | `probe_r83_uart_rtx.py`（23 PASS）、[`r83_uart_rtx.md`](../results/analysis/r83_uart_rtx.md) | 是 |
| Round 84 | Cypress/Infineon **FR80 MB91610** Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.5.3 Fig.24-16/24-17 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21（逐位 TX NRZ 波形与反相极性） | `D300_A_UART_WAVE` / `D300_A_UART_WAVE_LOG` / `D300_A_UART_WAVE_SELFTEST`（9 纯函数：空闲/停止 mark=1、起始 space=0、`ESCR:INV=1` 整体反相；数据位宽 8/5/6/7/9、异步固定 LSB first、仅同步 mode 2+BDS MSB first；偶/奇校验、停止位 1..4、帧长 7..15；默认 `wave==0` 逐字节零改动） | `probe_r84_uart_wave.py`（21 PASS）、[`r84_uart_wave.md`](../results/analysis/r84_uart_wave.md) | 是 |
> **统一口径**：以上均为「默认关、零回归」的一手规格参照模型层；FR60/FR80 与 D300 的 FR80 同指令族但片内外设地址需逐一核对，所有寄存器布局沿用固件实测，未照搬手册偏移；Φ 等真机参数未测定，仍为显式模型旋钮。仍待落地的一手条目：TOPPERS/ASP µITRON 事件标志语义核对等。

## 5. 按本地开放缺口选项目的速查

| 本地缺口（见 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)） | 优先查 |
|---|---|
| P1 A↔B IPC / Task1 启动链 `wai_flg(9,0x1000)` / flag4·flag9 自然事件源 | `TOPPERS/ASP`、`nikon-firmware-tools` 的 `FrSysCallEnvironment`、`EPM2Mod`、`qemu-eos`/`magiclantern_70D` |
| P1 物理按键到菜单导航阻塞 | `WonderLantern` 按键/UI Harness、`qemu-eos`、`nikon-firmware-tools` 的 `Java/Emulator` |
| P1 辅助 DMA 运行期未自然驱动 | `DICE`、`Avatar2`、`nikon-firmware-tools` 的 `dmaController`、`qemu-expeed` |
| P2 外设时序近似 / UART BGR 仅记日志 | **Infineon FR60 MB91470/480 硬件手册 Ch.8/15、AN205263**、`ghidra-fr60`（✅ BGR 分频 R68 / 过采样下限 R70 / BSM R72 / FR80 FIFO R71 / ICR R73 / Delayed Interrupt Module R74 / ICR↔中断仲裁联动 R75 / TBR+3FC−4×vec EIT 向量表取址 R76 / FR80 UART SSR ORE·REC 误码清除 R77 / FR80 UART SSR 发送侧 TDRE·TBI R78 / FR80 ESCR·SMR 帧格式 R79 / FR80 FCR0·FCR1 FIFO 清零与使能 R80 / FR80 SMR 工作模式·时钟·位序 R81 / FR80 FRIIE 8 时钟接收空闲检测 R82 / FR80 FSET·FLD·FLST 发送 FIFO 重传 R83 / FR80 逐位 TX NRZ 波形引擎 R84 已落地） |
| 指令语义 / 解码 / syscall 号核对 | `ghidra_fujitsu_fr`、`ghidra-fr60`、`nikon-firmware-tools` 的 `FrEmulator`/`FR IDA Plugin`、`ammaraskar/ghidra-fujitsu-risc`、`GNU Binutils/CGEN`（✅ `nikon-firmware-tools` 44 向量 + 58 syscall 交叉校验 R69 已落地） |
| EXPEED 1 固件格式 / 打包 / 校验 | `OpenEXPEED-Nikon-D90-Firmware-Research`、`nikon-d200-to-e3-evidence`、`nikon-firmware-tools` 的 `firmware decode` |

> 验收回归使用 `python3 gate_json_runner.py --repo .`，跨轮次对比用 `--diff runs/old/session.json runs/new/session.json`；引入外部参考时按模块核对，不整体搬运无关架构代码。
