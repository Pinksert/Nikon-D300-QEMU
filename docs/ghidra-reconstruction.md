# Ghidra 重建映射（Reconstruction Map）

> 与 QEMU 模拟器（`qemu-fr/`）并行的**静态反汇编/函数重建**资产，位于仓库外的 `D:\Documents\Workbuddy\D300模拟器\gh\`。本文件把其基址、语言、项目清单、产物位置与模拟器地址锚点的对照固化下来，便于交叉验证；不是 QEMU 运行依赖，也不纳入 git 二进制。

## 1. 环境

| 项 | 值 |
| --- | --- |
| 根目录 | `D:\Documents\Workbuddy\D300模拟器\gh\` |
| Ghidra | **11.3.2**（`gh/ghidra/`，`application.version=11.3.2`） |
| JDK | `gh/jdk/`（Temurin 21.0.13 LTS） |
| 无头入口 | `gh/ghidra/support/analyzeHeadless.bat` |
| FR 处理器 | **Ghidra 自带** `Ghidra/Processors/FujitsuFR`（`fr.slaspec` / `fr.sinc` / `fr.cspec` / `fr.ldefs` / `fr.pspec` / `fr-8n.slaspec` / `fr-n.slaspec`），无需外挂扩展 |
| 语言 ID | `Fujitsu:BE:32:FRn:default`（32 位大端 Fujitsu FR）；MIPS 固件用 `MIPS:BE:32:default:default` |

## 2. 基址与固件映射（导入日志实证）

| 固件（`gh/in/`） | 基址 | 语言/编译器 | 对应机器 |
| --- | --- | --- | --- |
| `A3000111.bin`（524290 B） | **`0x80000`** | `Fujitsu:BE:32:FRn:default` | A-CPU（`D300A_ROM_BASE=0x80000`） |
| `B3000111.bin`（7340032 B） | **`0x40000`** | `Fujitsu:BE:32:FRn:default` | B-CPU（`D300B_ROM_BASE=0x40000`） |
| `d600b103.bin`（11534336 B） | **`0x40000`** | `Fujitsu:BE:32:FRn:default` | B-CPU 另一版本 |
| `d4a111.bin` / `d4sa133.bin` / `d7100a103.bin` / `dfa102.bin` | `0xBFC00000` | `MIPS:BE:32:default:default` | 附属 MIPS 固件（非 FR） |

A/B 基址与 `qemu-fr/hw/fr/nikon_d300.c` 的 `D300A_ROM_BASE`/`D300B_ROM_BASE` 完全一致。

## 3. 项目库（`gh/proj/`，11 个，均为完整持久数据库）

`D300` / `D300A` / `D4A` / `D4SA` / `D600` / `D600A` / `D600A102` / `D600_102` / `D7100A` / `D7100A103` / `DfA`，各含 `.gpr` + `.rep`。

**数据库结构注意**：Ghidra 11.3.2 把 `idata/00/~00000000.db` 建为**目录**，真实数据在里面的 `db.N.gbf` 分块（如 `D300A.rep` 21.9 MB = `db.2.gbf` 6.8 MB + `db.3.gbf` 15.1 MB；`D300.rep` 54.2 MB）。用 `find -printf %s` 量 `~00000000.db` 会对目录报 0，勿误判为空项目；应统计 `.gbf` 或整个 `.rep` 目录大小。

## 4. 重建产物（`gh/out/`，76 MB）

- **函数表**：`d300a_funcs.txt`（**799** 函数）、`d300b_funcs.txt`（**2561** 函数）、`d600a103_funcs.txt`（614 函数），格式 `地址,长度,FUN_地址`；`d300_funcs_insns.tsv` 含每函数指令序列。
- **逐地址反汇编**：`b_0x*.txt` / `b12dd00.txt` / `b12e100.txt` 等 134 个 `.txt` + 67 个 `.log`；例 `0012dd00 ldi:8 0x4d,r13`。
- **站点/字符串**：`d300b_sites105.txt`、`d300b_neigh_sites.txt`、`e_sites.txt`/`f_sites.txt`/`g_sites.txt`/`w_sites.txt`、`DumpStrings` 输出。
- **导入日志**：`d300a_import.log`、`d600b103_import.log`、`import_D4A.log`、`import_D4SA.log`、`import_D7100A103.log`、`import_DfA.log`。
- **Ghidra 脚本（7 个 Java）**：`DisasM16.java`（设置 `ISA_MODE` 上下文后逐地址反汇编）、`DisasRange.java`、`DisasSites.java`、`DumpFuncs.java`、`DumpFuncInsns.java`、`DumpRange.java`、`DumpStrings.java`。

## 5. 与 QEMU 模拟器地址锚点对照

`d300a_funcs.txt` 799 个函数、基址 `0x80000` 与模拟器 A3000111.bin 体系一致；R59–R64 动态取证使用的 12 个关键地址全部落在对应 Ghidra 函数内：

| 模拟器地址 | 语义 | 所在 Ghidra 函数（A 侧） |
| --- | --- | --- |
| `0x08160C` | Task1 启动链 `call:d r12`→位图置位 helper | `0x081338` (+724) |
| `0x09DB90` | `borl #4,@r0` 位图 bit2 置位 | `0x09D9C8` (+456) |
| `0x09DF96` | `borl #8,@r0` 位图 bit3 置位（R63 证 natural 0 命中） | `0x09DC94` (+770) |
| `0x0ACD88` | `[0x41A5F]` 重试锁存 | `0x0AC9E2` (+934) |
| `0x0ACE44` | `[0x4184E]` MOSI 首字节唯一写者 | `0x0AC9E2` (+1122) |
| `0x0ACF0C` | `[0x41A5E]` 帧元数据命令号读 | `0x0AC9E2` (+1322) |
| `0x0ACFC2` | 位图 `0x3F8C6` 清位 helper | `0x0AC9E2` (+1504) |
| `0x0ACDC0` | 位图×命令表选命令 | `0x0AC9E2` (+990) |
| `0x0ACEAC` | 命令装载三分支 | `0x0AC9E2` (+1226) |
| `0x0ACEF2` | TX 组帧 | `0x0AC9E2` (+1296) |
| `0x0AD316` | A 侧校验门（`r0==0xFF`） | `0x0AC9E2` (+2356) |
| `0x0AD658` | TX DMA 写 UART3 TX DR | `0x0AD58E` (+202) |

（Ghidra 的 `0x0AC9E2` 是一个大函数，覆盖 A 侧 IPC 状态机主体；`0x0AD58E` 覆盖发射器。锚点说明见 [`../results/analysis/r63_bitmap_caller.md`](../results/analysis/r63_bitmap_caller.md)、[`../results/analysis/r61_tx_rearm.md`](../results/analysis/r61_tx_rearm.md)。）

## 6. 复现命令（Windows / Git Bash）

```bash
cd "D:/Documents/Workbuddy/D300模拟器/gh"
echo "" | "D:/Documents/Workbuddy/D300模拟器/gh/ghidra/support/analyzeHeadless.bat" \
  "D:/Documents/Workbuddy/D300模拟器/gh/proj" <项目名> \
  -import "D:/Documents/Workbuddy/D300模拟器/gh/in/<固件>.bin" \
  -loader BinaryLoader -loader-baseAddr <基址> \
  -processor Fujitsu:BE:32:FRn \
  -scriptPath "D:/Documents/Workbuddy/D300模拟器/gh/out" \
  -postScript DumpFuncs.java "D:/Documents/Workbuddy/D300模拟器/gh/out/<输出>.txt"
```

实测 `A3000111.bin`（`BinaryLoader` / `0x80000` / `Fujitsu:BE:32:FRn`）自动分析约 136 秒，导出 **799 函数**，与 `d300a_funcs.txt` **逐字节一致**，证明重建可复现。

**避坑**：
- `-loader` 参数是 **Loader 类的 simpleName**（`BinaryLoader`），不是显示名 `Raw Binary` / `Binary Loader`；且不指定 `-loader` 时不能带 `-loader-baseAddr`（否则 `Loader arguments defined without a loader being specified`）。
- `.bat` 出错后带 `pause`，命令前加 `echo "" |` 喂 stdin 防止挂起。

## 7. 边界

- 这套 Ghidra 重建映射与 QEMU 模拟器是**并行静态资产**（反汇编、函数边界、指令序列），均基于同一批固件；Ghidra 自动分析的函数边界是启发式结果，不等同于真机符号表，关键控制流仍以 QEMU 动态取证为准。
- 附属 MIPS 固件（`0xBFC00000`）与 D300 A/B 的 FR 固件分属不同处理器，不要混用基址/语言。
