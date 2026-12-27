# Round 73 — FR60 Interrupt Control Register（ICR00–ICR63）

> 基线：`b1badc1`（Round 72）；本轮改 `d300_icr.c/.h`（新增）、`meson.build`、`nikon_d300.c`（默认关）、新增探针与文档，快速验证全绿，按约定未跑全量 `gate_all.sh`。单智能体串行完成。
> 外部来源：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Infineon FR60 MB91460 Series FR60 User Manual Ch.24「Interrupt Control」§4.1 ICR、MB91470/480 Hardware Manual Ch.6、AN205263 §2.5.3「Interrupt Control Register (ICR00-63)」Table 7；寄存器地址、级别表与写入钳位规则均取自一手手册。

## 1. 依据与架构边界

FR60 的中断级别由中断控制寄存器 ICR00–ICR63 指定，本轮据此把此前「散落在各设备注释里、从固件写值反推后硬编码」的中断级别，锚定为寄存器级的一手规格模型：

- **布局**：`0x440..0x47F` 共 64 个字节寄存器 ICR00..ICR63；ICRnn 对应 vec `16+nn`，即 vec v 的 ICR 地址 = `0x430 + v`（16<=v<=79）。
- **位定义**：bit[4:0] ICR4..ICR0 为中断级别 0..31；bit[7:5] 未定义，写无效、读回 0；复位值 `0x1F`（31 = 禁用中断）。
- **级别表**（MB91460 Ch.24 Table）：0..14 系统保留（不可设）、15=NMI、16=最高可编程级、30=最低可编程级、31=禁用。
- **写入规则**（AN205263 Table 7）：bit4 只读（复位值 1、写被忽略），软件不可能写入小于 16 的级别，手册明确「写 `0x0F` 实际得 `0x10`」。故纯函数口径为 `level = max(raw & 0x1F, 16)`。

**固件实测锚定**（见 [`ac50_vec25_natural_entry.md`](ac50_vec25_natural_entry.md)、[`r23_dev700.md`](r23_dev700.md)、[`r22_task8_create.md`](r22_task8_create.md)）：`0x448`(vec `0x18`)=`0x12`、`0x455`(vec `0x25`)=`0x17`、`0x457`(vec `0x27`)=`0x17`、`0x467/0x468`(vec `0x37/0x38`)=`0x18`、vec `0x3F`=`0x1E`，全部与 ICRnn=vec 16+nn 映射及「级别 16..30」口径一致。

**架构边界（如实记）**：本模型是默认关的寄存器级观测/钳位层，**不接管 `fr_request_irq` 仲裁**（各设备中断级别仍按既有硬编码，默认路径逐字节零改动）；bit[7:5] 读回 0（手册标未定义/读值不确定）；级别 0..14 保留、15=NMI 不可由软件写入，统一钳到 16；未做真机硅级测定。

## 2. C 侧实现（`qemu-fr/hw/fr/d300_icr.c/.h`、`nikon_d300.c`、`meson.build`）

新增默认关模型 `D300_ICR=1`（仅 B 侧 `-M d300-b`，ICR 证据主场），默认不建 `0x440..0x47F` 窗口：

- 纯函数 `d300_icr_store(raw)` = `max(raw & 0x1F, 16)`、`d300_icr_level(stored)` = `stored & 0x1F`、`d300_icr_enabled(stored)` = `level != 31`。
- `D300Icr` 含 `regs[64]`、`writes`/`reads`/`clamps`；`d300_icr_read` 按字节/半字/字返回存储值；`d300_icr_write` 逐字节钳位并输出 `FR-ICR: ICR%02u(0x%03x) vec=0x%02x <- 0x%02x => 0x%02x level=%u enabled|disabled`；`d300_icr_reset` 复位全 `0x1F`。
- `D300_ICR_SELFTEST=1` 为设备级自检：经真实 MMIO 读写函数重放 10 条固件实测/手册反事实样例，输出 `FR-ICR-TEST ... PASS|FAIL` 后立即复位恢复状态（非客户机自然驱动口径）。
- `nikon_d300.c` 的 `d300_b_init` 按 `D300_ICR` 调 `d300_add_icr(machine)`；`meson.build` 纳入 `d300_icr.c`；同步 `device-env-vars.md(.en.md)` 两旋钮。

## 3. 验证结果

- 新增 `qemu-fr/tools/probe_r73_icr.py` **22 PASS / 0 FAIL**：静态 11（C 锚点、头文件基址/长度、默认关接线、meson/中英 env 文档、纯函数重放 10 条手册/固件样例 0 失配、ICRnn=vec16+nn 映射 8 条锚点、非恒真/bit[7:5] 忽略/<16 全钳到 16/enabled 仅 31 禁用/反事实）；动态真实 `d300-b` QEMU 11：
  - `D300_ICR=1 D300_ICR_SELFTEST=1`：10 条 `FR-ICR-TEST` 逐条与手册/固件期望表一致，含 `0x0F→0x10` 钳位与 `0x1F` 禁用双样例证明非恒真；
  - 仅 `D300_ICR=1`：客户机自身 ICR 初始化循环自然写出多条 `FR-ICR` 行，逐条校验地址/vec/级别/使能标记与纯函数一致，输出多值非恒真，并命中固件实测锚点 `0x448/0x455/0x457/0x467/0x468`；
  - 默认关组 0 条 `FR-ICR` 行，零回归。
- 机器可读产物：`results/analysis/artifacts/r73_icr/r73_icr.json`。
- 快速验证全绿：`wsl_build.sh -Werror` 全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r68_uart_bgr_timing.py` 10/10、`probe_r70_bgr_oversample.py` 8/8、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16；`audit_assertions.py` 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` undocumented_device 不增；`check_upload_rules.py` 两条上传硬性规定 PASS。

## 4. 与 R68–R72 的区别

R68/R70 是 UART BGR 分频与异步过采样、R71 是 FR80 UART 接收 FIFO 相等匹配、R69 是第三方交叉校验、R72 是 FR60 Bit Search Module；本轮首次落到 FR60 Ch.6/Ch.24 的中断控制器 ICR 寄存器块，把固件长期实测却仅硬编码的中断级别锚定到一手寄存器规格，并补全软件不可写 <16 级别的钳位规则。

## 5. 仍开放边界

- 本模型不接管 `fr_request_irq` 仲裁，ICR 级别与设备实际请求级别之间尚未建立动态联动（保留既有硬编码，避免回归）；后续如需真正接管中断仲裁，须在 71 维 gate 下逐项验证。
- bit[7:5] 读回 0（手册标未定义），级别 0..14 保留/15=NMI 统一钳到 16，未做真机硅级测定。
- 复现：`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r73_icr.py`。
