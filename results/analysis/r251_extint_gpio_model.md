# Round 251：FR60 GPIO 端口 6/B 与外部中断 `EIRR0/ENIR0/ELVR0` 默认关模型

## 选点与依据

对应 [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §一 **P1 §1 A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链** 的低 4K 外设模型缺口（R249/R250 条目）：R250 以 FR60 一手手册和固件实证确认 `0x06`=`PDR6`、`0x406`=`DDR6`、`0x606`=`PFR6`、`0x0B`=`PDRB`，`0x40/0x41/0x42..0x43`=`EIRR0/ENIR0/ELVR0`，并明确下一步「若建模须默认关 `EIRR0/ENIR0/ELVR0` 与 `PDR/DDR/PFR` 模型 + 真实外部引脚驱动，不能把 UART3 `tx_timer` 继续当 `INT3` 替身」。本轮先落地其中的**寄存器语义底座**：只在显式 `D300_A_EXTINT=1` 时映射低页窗口，默认路径逐字节零改动；不接自然信号源、不伪造中断事件，为后续板级引脚驱动提供可验证的接口和真值表。

一手规格来源（已同步记录于 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1）：

- FR60 `MB91301` Hardware Manual Ch.5 Fig.5.2-1（p.280）与 I/O Map Table A-1（p.557）：`PDR6=0x000006`、`PDRB=0x00000B`、`EIRR0=0x000040`、`ENIR0=0x000041`、`ELVR0=0x000042`。
- `MB91260B` Hardware Manual p.119–120：`DDR6=0x000406`、`DDRB=0x00040B`、`PFR6=0x000606`、`PFRB=0x00060B`。
- AN205262（FR CY91460 I/O Ports）Table 2-3：`DDR=1`（输出）读 PDR 返回 PDR 锁存值；`DDR=0`（输入）读 PDR 返回外部引脚采样电平。
- AN205264（FR CY91460 External Interrupts）Table 1：`ELVR` 的 `LB:LA` 00/01=低/高电平、10/11=上升/下降沿；`EIRR` 写 0 清请求触发器、写 1 无效，`ENIR` 门控请求输出。`vec 0x10..0x17` 对应 `INT0..INT7`。

## 模型改动（`qemu-fr/hw/fr/d300_extint.c/.h`）

| 窗口 | 寄存器 | 默认关模型行为 |
|---|---|---|
| `0x006` / `0x00b` | `PDR6` / `PDRB` | 读回逐位按 DDR 选择：DDR bit=1 输出→PDR 锁存值；DDR bit=0 输入→外部引脚电平（PFR 存读回，本最小模型不接复用功能）。写 PDR 只更新锁存值。 |
| `0x406` / `0x40b` | `DDR6` / `DDRB` | 1=输出、0=输入，复位 0；仅影响 PDR 读回视图。 |
| `0x606` / `0x60b` | `PFR6` / `PFRB` | 复用寄存器存读回，复位 0。 |
| `0x040` | `EIRR0` | 外部中断请求触发器；写 0 清位、写 1 无效（W0C）；引脚监测按 ELVR0 模式置位。 |
| `0x041` | `ENIR0` | 输出使能；`EIRR0 & ENIR0` 才向 CPU 请求 `INT0..INT7`（`vec 0x10..0x17`）。 |
| `0x042..0x043` | `ELVR0` | 16 位大端半字，通道 k 使用 bits[2k+1:2k]（低字节对应 `INT0..INT3`、高字节对应 `INT4..INT7`）；四模式与 AN205264 Table 1 一致。 |

接口与开关：

- `D300_A_EXTINT=1`：A 侧 `-M d300-a` 建立上述窗口；默认不建任何 `MemoryRegion`、不注册 reset、零路径逐字节零改动。
- `D300_A_EXTINT_P6=<hex>` / `D300_A_EXTINT_PB=<hex>` / `D300_A_EXTINT_INT=<hex>`：显式静态外部引脚初值（默认 0），用于模型读回/触发语义诊断；**不是自然信号源**，不向客户机注入伪中断。设备内保留 `d300_extint_set_int_pins()` 逻辑供后续板级引脚驱动调用，当前未接线。
- `D300_A_EXTINT_LOG=1`：输出 `FR-EXTINT` 启动、端口写入、pin 更新与 IRQ 行。
- `D300_A_EXTINT_SELFTEST=1`（须配 `D300_A_EXTINT=1`）：设备初始化时经真实 MMIO 读写函数重放 17 条手册/固件样例，输出 `FR-EXTINT-TEST ... PASS|FAIL` 与 `RESULT` 后复位；`env` 在自检期间临时置 NULL，确保不向客户机注入任何 IRQ。

## 探针与观测结果（`probe_r251_extint_gpio_model.py`，23 PASS / 0 FAIL）

静态真值表与锚点（11 项）：

- C/H/meson/nikon_d300 接线锚点齐全；双语设备开关文档含 `D300_A_EXTINT=1`、`D300_A_EXTINT_SELFTEST=1`、`D300_A_EXTINT_P6`、`D300_A_EXTINT_LOG`；一手引用文档含 AN205262/AN205264 与 Round 251 记录。
- PDR 读回逐位 DDR 选择：4 种 DDR/ext 向量 × 256×256 = **327,680 向量 0 失配**。
- ELVR0 大端半字 8 通道对布局：65,536 字 × 8 通道 = **524,288 向量 0 失配**；固件 `INT3=0xC0` 下降沿、`INT2=0x30` 下降沿、`INT1=0x08` 上升沿、`00/01` 电平解码一致。
- ELVR 四模式 16/16 触发真值表一致；EIRR W0C 与 ENIR 门控各 **65,536 向量 0 失配**。
- 固件启动态 `PDR6=0x02 / DDR6=0x92 / PFR6=0x64` 下，`P63=0` 读回 `0x02`、`P63=1` 读回 `0x0A`（非恒真）；四种触发模式签名两两不同。

真实 QEMU 动态对照（12 项）：

| 运行 | 核对 |
|---|---|
| `D300_A_EXTINT=1 D300_A_EXTINT_SELFTEST=1` | 17 条 `FR-EXTINT-TEST` kind 顺序与期望绑定表一致，全部 `got==expect` 且 PASS；`RESULT PASS fails=0 total=17`；日志含复位、输出锁存、输入引脚 `0xA5`、PFR `0x64`、混合 `0x92→0x0A`/`0x90→0x08`、PDRB `0x0B`、EIRR 写 1 无效、INT3/INT2 下降沿、INT1 上升沿、低电平全通道 `0xFF`、W0C 选择性清除 `0xF7`、ELVR0 16 位大端 `0xE4C0`。 |
| `D300_A_EXTINT=1 D300_A_EXTINT_LOG=1` | 真实 `d300-a` 启动观测到 6 个端口寄存器首写：`PDR6=0x02`、`DDR6=0x92`、`PFR6=0x64`、`PDRB=0x08`、`DDRB=0x08`、`PFRB=0x02`，与 R250 启动序列一致；未开 `SELFTEST` 时 0 条自检行，有 1 条建模启动行。 |
| `D300_A_EXTINT=1 D300_A_EXTINT_P6=0x08` | 启动日志体现 `pins6=0x08 pinsb=0x00 int=0x00`，证明显式引脚初值旋钮生效（诊断用，非自然事件）。 |
| 仅 `D300_A_EXTINT_SELFTEST=1`（无主开关） | 0 条 `FR-EXTINT` 行（SELFTEST 依赖主开关）。 |
| 默认关 | 0 条 `FR-EXTINT` 行（默认路径零改动）。 |

## 验证与边界

- 构建：`bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过。
- 快速回归：`d300_ab_bridge.py --spi-selftest` 30/30、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`probe_r72_bsm.py` 16 PASS、`probe_r245_uart1_sync_sck_fbyte.py` 14/14、`probe_r248_bsm_change_restore_conform.py` 22 PASS；未运行全量 `gate_all.sh`。
- 审计：`audit_assertions.py qemu-fr/tools` PASS（414 探针文件 0 FAIL / 76 既有 WARN）；`audit_boundaries.py` 退出 0（`env_total=684`、`device_vars=310`、`undocumented_device=32`）；`audit_docs.py` 0 断链；`check_upload_rules.py` 提交前后均 PASS。
- 边界与未闭环项：本轮只落地寄存器语义与设备级自检；未确认 `P63`/`P61`/`P62`、`INT1/INT2/INT3` 所接的真实板级信号源，未把静态引脚旋钮或 selftest 当作自然双固件联动。未建模 `PFR` 复用后的外设功能、`PDR` 端口 B 的外部信号驱动和跨芯片引脚连线；`d300_extint_set_int_pins()` 的 IRQ 请求路径（`vec 0x10..0x17`、默认级 `0x1A`）尚无自然调用者，未做硅级验证；仅 A 侧，`D300_A_EXTINT` 默认关。P1 §1 仍保持 OPEN。
