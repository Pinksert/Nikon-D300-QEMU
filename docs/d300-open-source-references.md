# Nikon D300 QEMU 模拟器 — 可完善项目的完整汇总

> **更新日期**：2026-12-27
> **对应基线**：`Pinksert/Nikon-D300-QEMU` @ `9328836`（Round 67）
> **来源**：整合用户清单 `D:\Download\d300_open_source_references.md` 与多轮联网检索增量，去重、分级并对齐本地开放缺口。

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
| `nikon-firmware-tools` | https://github.com/simeonpilgrim/nikon-firmware-tools | `FR IDA Plugin`（FR65/FR80）、`Java/Emulator`（`FrEmulator` 基于富士通 FR/FR80 官方手册，独立 `FrInstructionSet` + `FrEmulatorTest`）、`FrSysCallEnvironment`、`firmware decode`、`PTP Tools`、`USB/wireshark/release`、`FirmwareNotes`、`GNU Patches`（FR80 GCC 3.4.5/binutils）、`softune` | ① 第三方独立指令语义参照（加固 Oracle↔QEMU 共模证据边界）；② uITRON/Softune 调度与 syscall 语义；③ USB/PTP 抓包解析、固件校验 |
| `ghidra-fr60` | https://github.com/desrdev/ghidra-fr60 | 面向 Fujitsu FR60（Sony PSX MB91302A）的 Ghidra 插件（45★）；含 `ResolveUTronSyscalls`、富士通 `cspec`、`LoadInternalMaskRomScript`、`os/` 目录 | 交叉核对 `data/realos-systemcalls.properties` 与富士通 C/C++ 调用约定/函数签名 |
| `ghidra_fujitsu_fr` | https://github.com/simeonpilgrim/ghidra_fujitsu_fr | NikonHacker 作者专为老款尼康 DSLR Fujitsu FR 写的 Ghidra 处理器模块（Apache-2.0） | 怀疑 Ghidra 11.3.2 自带 `FujitsuFR` 对个别指令解码有误时做 diff |
| **Infineon FR60 MB91470/480 硬件手册**（公开 PDF） | https://www.infineon.com/dgdl/Infineon-FR60_MB91470_480_Series_HARDWARE_MANUAL-AdditionalTechnicalInformation-v08_00-EN.pdf?fileId=8ac78c8c7d0d8da4017d0f933f71007e | **Ch.8「REALOS-RELATED HARDWARE」**（Delayed Interrupt Module + Bit Search Module）、Ch.6 中断控制器 ICR、Ch.15 UART `BGR`/`FCR`/`FBYTE` 与接收中断时序、中断向量表；同类 [MB91460 FR60 User Manual](https://www.manualsdir.com/manuals/104085/fujitsu-mb91460-series-fr60.html?page=333)（TBR+3FC−4×vec 公式） | 直接补 P2「外设时序近似 / UART BGR 仅记日志 / 中断向量」的一手寄存器级依据。⚠ FR60 与 D300 的 FR80 同指令族但片内外设地址需逐一核对，勿照搬偏移 |
| **TOPPERS/ASP、TOPPERS/JSP 内核** | http://toppers.jp/en/asp-kernel.html （[`morioka/toppers-asp-for-linux`](https://github.com/morioka/toppers-asp-for-linux)） | 公开源码的 µITRON 4.0 实时内核，实现「多任务等待事件标志」「中断服务例程」「对象状态参照」 | 对照 `wai_flg(4,0x2000)` / `wai_flg(9,0x1000)` / `wai_flg(9,0x100)` 与 `sys_set_flg` 的等待队列/清除模式语义，判断 Task1 启动链阻塞是模型偏差还是确缺自然事件源。⚠ 无 FR 移植，仅作 RTOS 语义参照 |
| **Infineon RealOS 官方页** | https://www.infineon.com/cms/en/design-support/tools/sdk/fmx-softune-ide/realos-real-time-operating-system/ | Softune IDE 内嵌 RealOS（D300 所用 RTOS）官方通道 | 查 RealOS 内核机制与配套 FR60 手册 |
| `D750-QEMU` / `D850-QEMU` / `Nikon-Expeed-4-and-5-firmware-tool` | https://github.com/LuoStickmin/D750-QEMU · https://github.com/LuoStickmin/Nikon-Expeed-4-and-5-firmware-tool | EXPEED 4/5 ARM 的 QEMU 原型与固件解包；`runs/<timestamp>/{command.json,session.json}`、MMIO 统计 | **已借鉴并落地为 `gate_json_runner.py`**；可扩展更多 `mmio.first_*` 细粒度统计 |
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

## 5. 按本地开放缺口选项目的速查

| 本地缺口（见 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md)） | 优先查 |
|---|---|
| P1 A↔B IPC / Task1 启动链 `wai_flg(9,0x1000)` / flag4·flag9 自然事件源 | `TOPPERS/ASP`、`nikon-firmware-tools` 的 `FrSysCallEnvironment`、`EPM2Mod`、`qemu-eos`/`magiclantern_70D` |
| P1 物理按键到菜单导航阻塞 | `WonderLantern` 按键/UI Harness、`qemu-eos`、`nikon-firmware-tools` 的 `Java/Emulator` |
| P1 辅助 DMA 运行期未自然驱动 | `DICE`、`Avatar2`、`nikon-firmware-tools` 的 `dmaController`、`qemu-expeed` |
| P2 外设时序近似 / UART BGR 仅记日志 | **Infineon FR60 MB91470/480 硬件手册 Ch.8/15**、`ghidra-fr60` |
| 指令语义 / 解码 / syscall 号核对 | `ghidra_fujitsu_fr`、`ghidra-fr60`、`nikon-firmware-tools` 的 `FrEmulator`/`FR IDA Plugin`、`ammaraskar/ghidra-fujitsu-risc`、`GNU Binutils/CGEN` |
| EXPEED 1 固件格式 / 打包 / 校验 | `OpenEXPEED-Nikon-D90-Firmware-Research`、`nikon-d200-to-e3-evidence`、`nikon-firmware-tools` 的 `firmware decode` |

> 验收回归使用 `python3 gate_json_runner.py --repo .`，跨轮次对比用 `--diff runs/old/session.json runs/new/session.json`；引入外部参考时按模块核对，不整体搬运无关架构代码。
