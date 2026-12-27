# Round 69 — 第三方独立 FR 实现交叉校验（加固 Oracle↔QEMU 共模证据边界）

> 基线：`d1b578e`（全仓清除本地路径后）；本轮未改 C/H、默认路径零改动，快速验证全绿，按约定未跑全量 `gate_all.sh`。
> 外部来源：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队「`nikon-firmware-tools` ① 第三方独立指令语义参照（加固 Oracle↔QEMU 共模证据边界）」与 §5「指令语义 / 解码 / syscall 号核对」速查行。

## 1. 依据与共模边界

本地 FR 指令语义有两条实现链：QEMU `qemu-fr/target/fr` 与只读 Oracle `emu/fr_emu.py`（解析 GNU Binutils `fr30.cpu`/`fr30-opc.c`）——**两者都源自 GNU CGEN 描述**，存在共模偏差风险。

文档第一梯队推荐的 `simeonpilgrim/nikon-firmware-tools`（NikonHacker 作者的 Java 独立 FR 模拟器）基于**富士通官方规格手册**（`CM71-00101-5E`、`CM71-00104-3E`）独立实现，与 CGEN 不同源。其 `FrEmulatorTest.java`（152 个测试方法、119 条 `setInstruction`、240 条 `checkRegister`/`checkCCR`）是逐条对照富士通手册示例写就的一手语义测试向量；`realos-systemcalls.properties` 是独立的 RealOS syscall 表。本轮把这两份独立数据固化为离线可复现的交叉校验，闭合「第三方独立实现 ↔ CGEN Oracle ↔ QEMU」的语义证据链。

`FrSysCallEnvironment.java` 亦确认其实现遵循 **µITRON 3.0** 规范，`set_flg` 后 `clr_flg` 的事件标志操作语义与本地 `data/realos-systemcalls.properties`、`target/fr/helper.c` 中 `sys_set_flg` 反事实事件投递口径一致。

## 2. 交叉校验结果

- **58/58 条 RealOS syscall 逐条一致**：本地 `data/realos-systemcalls.properties` 与第三方独立表在服务号集合、服务名、参数签名上 **0 差异**（含 `0xffffffd0 sys_set_flg`、`0xffffffd2 sys_wai_flg`、`0xffffffe9 sys_sta_tsk`、`0xffffffd9 sys_wup_tsk` 等事件标志与任务调度关键服务）。
- **44/44 条富士通官方手册单指令向量 100% 一致**：从 `FrEmulatorTest.java` 提取 44 条自包含单指令测试（`initCpu` + `setInstruction` + `setReg`/`setCCR` + `play` + `checkRegister`/`checkCCR`），覆盖 `ADD`/`ADDC`/`ADDN`/`SUB`/`SUBC`/`CMP`/`AND`/`OR`/`EOR`/`MUL`/`MULU`/`MULH`/`MULUH`/`LSL`/`LSR` 等核心算术逻辑族，用本地 `emu/fr_emu.py` 逐条重放，核对通用寄存器 R0..R15、特殊寄存器 MDH/MDL 与 CCR 低 6 位（`C0 V1 Z2 N3 I4 S5`），**0 失配**。
- 44 条向量与 58 条 syscall 快照固化于 `artifacts/r69_third_party_oracle/{vectors.json,syscalls.json}`，注明第三方仓库路径与富士通手册号，探针离线可复现，不依赖网络、不含本地路径。

## 3. 验证

- `probe_r69_third_party_oracle.py`：**5 PASS / 0 FAIL**（静态 3、动态 2），artifact [`r69_third_party_oracle.json`](artifacts/r69_third_party_oracle/r69_third_party_oracle.json)。
- `py_compile` OK、`audit_assertions.py` 239 探针 0 FAIL / 75 既有 WARN（无新增）、`check_local_paths.py` PASS（0 处本地路径）。
- `--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r68_uart_bgr_timing.py` 10/10；未改 C/H、未跑全量 gate。

## 4. 边界与结论

- 44 条向量直接校验对象是 CGEN 系 Oracle `emu/fr_emu.py`；QEMU FR 与该 Oracle 的 168/168 编码覆盖与黄金快照一致性由 `gate_all.sh` 保证，故本轮把第三方独立参照接入了既有证据链，而非单独重放 QEMU 二进制。
- 本轮结论是**语义一致性交叉验证通过**，未发现需要修正的指令或 syscall 偏差；P1 自然事件源缺口（flag4/flag9 外设写者）仍按 [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) 挂账，第三方 µITRON 3.0 语义参照可用于后续判断等待队列/清除模式是否为模型偏差。
- 复现：`python3 qemu-fr/tools/probe_r69_third_party_oracle.py`。
