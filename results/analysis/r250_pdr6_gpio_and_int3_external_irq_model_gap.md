# R250：低 4K 外设页身份闭环——`[0x06]` 是 `PDR6` GPIO（`P63` 外部输入脚）、`vec 0x13` 是外部中断 `INT3`（非 UART3 TX）与 QEMU 模型缺口

- **轮次 / 探针**：Round 250，`probe_r250_pdr6_gpio_and_int3_external_irq_model_gap.py`（**14 PASS / 0 FAIL**，静态 5 + 纯函数真值表 1 + 动态 8，6 组 40 s 运行全部 `phase='spi'` / `error=None`）。
- **类型与边界**：纯只读取证，**未修改任何 C/H 模型文件**。底座沿用诊断模型 `D300_A_FRT_BE_LATCH=1` + 桥接外部 UART1 socket 晚期字节（`a_uart1_late_pairs=6`）；观测仅用 `reglog-on-pc`（每 CPU ≤3 PC）、非扰动 `stw`（CPU 侧存储钩子）、`dumpmem-on-pc`（单次 RAM 转储）及桥接已有 `watch_a` 环境变量反事实。未伪造 flag、IRQ、槽值或协议帧，P1 **仍 OPEN**，未跑全量 `gate_all.sh`。
- **承接问题**：R249 证明监督器 `0xACAFE` 末段恢复 46/46 卡在第一内门 `[0x06]` bit3==1（`r4` 全 0），且 `[0x06]` 在 QEMU 中是纯 RAM、自步比 0.00922 后恒 `0x00`；R244/R247 把 `vec 0x13`（ISR `0x80A54`、槽 `[0x3F028]`、回调 `0xACBDA`）当作「UART3 TX 中断」，并发现它提前停摆。本轮追问：`0x06`/`0x0B`/`0x40`/`0x41`/`0x43` 在芯片手册上到底是什么硬件寄存器？`vec 0x13` 在真机向量表里是什么源？QEMU 里它的中断从哪来？

## 1. 结论摘要（三条核心更正与闭环）

1. **`[0x06]` 是 GPIO 端口数据寄存器 `PDR6`，`0x406` 是方向寄存器 `DDR6`，`0x606` 是复用寄存器 `PFR6`；`0xAD56C` 返回的 bit3（`P63`）是外部 GPIO 输入引脚，不是固件自己该写的 RAM 变量。**
   - 启动初始化（`0x800FE`–`0x80110`）写入 `PDR6 = 0x02`、`DDR6 = 0x92`、`PFR6 = 0x64`。按 `DDR6 = 0x92`（`0b1001_0010`）与 FR 手册 `PFR=0, DDR=0` 规则：`DDR6.bit3 = 0` 且 `PFR6.bit3 = 0`，故 **`P63`（`PDR6` bit3）是纯 GPIO 输入脚**，真机上读到的电平**只能来自外部引脚电压**，CPU 写 PDR 锁存值驱动不了它。这解释了 R249 的现象：QEMU 没有 GPIO 模型（把 `0x06` 映射为 RAM），外部引脚信号源完全缺失，所以 `P63` 恒为 `0`；固件逻辑本身并没有「少写一个软件变量」。
   - `0x0B` = `PDRB`（`DDRB = 0x40B`）：`0xAD56C(r4=2)` 用 `bandl #0x7` 清 `PDRB` bit3（拉低控制输出），`r4=3` 用 `borl #0x8` 置 `PDRB` bit3（拉高）。
   - `P61`（`PDR6` bit1）是**方向可动态切换的引脚**：函数 `0xA9A3C(r4)` 专门改写 `0x400+6 = 0x406`（`DDR6`）的 bit1——`r4==0` 置 `DDR6.bit1`（输出），`r4!=0` 清 `DDR6.bit1`（输入）。`stw` 证实 `0x406` 整轮有 **6,242 笔**写、一直持续到步比 **0.99997**（写者 PC `{0x80108, 0xA9A46, 0xA9A4A}`，值在 `0x92` 与 `0x90` 间切换）。输入态下按手册读 `PDR` 返回的是**外部引脚采样电平**，而 QEMU 的 RAM 只返回陈旧 RAM 字节 `0x00`。
2. **`vec 0x13` 是外部中断 3（`INT3` 引脚），不是 UART3 TX 中断；`vec 0x10..0x17` 整体是 `INT0..INT7` 外部中断组，`0x40`/`0x41`/`0x42..0x43` 是 `EIRR0`/`ENIR0`/`ELVR0` 寄存器。**
   - 8 个向量 `0x10..0x17` 的 ISR 包装器（`0x809BE`–`0x80B1C`）各自加载槽 `0x3F01C+4*k` 并对 `0x40`（`EIRR0`）用 `bandl`/`bandh` **只清 bit `k`**（写 0 清请求触发器），与 FR60 手册 `EIRR0=0x000040`、`ENIR0=0x000041`、`ELVR0=0x000042` 及向量表 `INT0..INT7 = vec 16..23` 完全一致。
   - 槽 `[0x3F028]` 的配置 API `0xAD58E(r4, r5, r6)` 只操作槽 `0x3F028`、`ENIR0`（`0x41`）bit3 和 `ELVR0` 高字节 `0x43` 的 bits[7:6]（`LB3:LA3`：`r5==1` 置 `11` 下降沿，否则 `10` 上升沿）——**完全不碰 UART3 寄存器 `0x90..0x93`**。UART3 真正的 RX 中断在 `vec 0x24`（槽 `[0x3F078]`，R247 已证）。
   - QEMU 的 `vec 0x13` 流量 **100% 来自桥接硬编码开启的两个合成定时器替身**（见 §4 定量反事实），而真实外部中断 `INT0`、`INT1`、`INT2`（`vec 0x10/11/12`）在 40 s 内受理次数**全为 0**。
3. **新发现第三个被 `PDR6` 卡死的门（且宿主活到 99.99%+ 时钟轴）：`vec 0x2B` 周期 Tick 调用的 `0xA9656` 每次都测 `PDR6.bit1`（`P61`），因 `P61` 恒 0 跳过 `sta_tsk(6,0)`。**
   - `vec 0x2B` 系统 Tick ISR `0x80588` 在 `0x805FC`–`0x80600` 周期调用 `0xA9656`。在 `pdr6_gate` 同一次运行中，`0xA971A`（测 `PDR6` bit1 后接 `beq` 分支）命中 **7,221 次**、最晚步比 **1.00000**（窗口最末端仍在跑），其中 `0xA9718` 的工作标志或值非零（每次都进入判 pin 段），但 `0xA9720` `beq` 每次都跳到 `0xA972E`，导致 **`0xA9722`（`sta_tsk(6,0)` 第一条指令，`r4=6, r5=0, r12=0xE9`）命中严格为 0**。

## 2. 一手手册依据与寄存器/位定义对账

| 物理地址（D300 A 固件实测） | FR60 手册对应寄存器 | 手册地址 / 出处 | 固件证据与手册一致性 |
|---|---|---|---|
| `0x06` | `PDR6`（Port 6 Data Register，位 `P67..P60`） | `0x000006`：FR60 `MB91301` HW Manual Ch.5 Fig. 5.2-1（p.280，`PDR6 Address: 000006 H`） | 启动 `0x80100` `dmovb` 存（原始字 `0x1A06`，`r13=2`）写 `0x02`；`0xAD584` `dmovb` 载（`0x0A06`）读入 `r13` 取 bit3 |
| `0x406` | `DDR6`（Port 6 Data Direction Register） | `0x00000406`：`MB91260B` HW Manual p.120（`DDR0=0x400` 起，`DDR6=0x00000406`） | 启动 `0x80108` `stb` 写 `0x92`；`0xA9A3C` 持续 RMW `0x406` bit1 切换 `P61` 输入/输出方向（6,242 次） |
| `0x606` | `PFR6`（Port Function Register） | `DDR + 0x200`（`PFR` 位于 `0x600` 起，启动同簇 `0x600+n` 写） | 启动 `0x80110` `stb` 写 `0x64`（`bit3=0` → `P63` 为普通 GPIO 而非外设复用功能） |
| `0x0B` | `PDRB`（Port B Data Register） | `0x00000B`：FR60 Fig. 5.2-1（`PDRB Address: 00000B H`） | `0xAD57A`（`bandl #7` 清 bit3）/`0xAD582`（`borl #8` 置 bit3）由 `0xAD56C` 按入参 `r4=2/3` 驱动 |
| `0x40` | `EIRR` / `EIRR0`（External Interrupt Request Register） | `0x000040`：FR60 `MB91301` p.339 与 p.557 Table A-1 | `vec 0x10..0x17` ISR 分别以 `bandl/bandh` 写 0 清 `0x40` 的 bit0..bit7；手册规定写 0 清触发器、写 1 无效 |
| `0x41` | `ENIR` / `ENIR0`（Enable Interrupt Request Register） | `0x000041`：FR60 p.363（`ENIR0 address: 000041`，`1` 使能请求输出、`0` 屏蔽输出） | `0xAD58E` 清/置 `0x41` bit3；`0x8E780` 配置 `INT2` 时清/置 `0x41` bit2 |
| `0x42..0x43` | `ELVR` / `ELVR0`（External Level Register，16 位大端半字） | `0x000042`：FR60 p.365；AN205264 Table 1：`LB:LA` `00` L level、`01` H level、`10` 上升沿、`11` 下降沿 | 启动 `0x8035A` `dmovh #66` 向 `0x42..0x43` 写 `0xFFFF`；`0xAD5B4` 写 `0x43` 的 `0xC0` 位段（bit7:6=`LB3:LA3`）配 `INT3` 沿极性；`0x8E7A0` 写 `0x30`（bit5:4=`LB2:LA2`）配 `INT2` 下降沿 |
| `0x440..0x447` | `ICR00..ICR07`（`INT0..INT7` 中断级别控制寄存器） | 地址公式 `0x430 + vec`（`0x440` 对应 `vec 0x10`），级别 `0x1F`=31 禁用 | `dumpmem` 在步数 `1.84e10` 转储实测：`0x440..0x443` = `1A 1A 1A 1A`（级别 26，使能），`0x444` = `1F`（`INT4` 禁用），`0x445` = `16`（`INT5` 使能），`0x446` = `1A`（`INT6` 使能），`0x447` = `1F`（`INT7` 禁用） |

PDR 读规则（AN205262 Table 2-3）：当 `DDR=0`（输入）时，读 PDR 返回**采样到的外部引脚数据**（与写入 PDR 的锁存值无关）；当 `DDR=1`（输出）时，读 PDR 返回 **PDR 寄存器锁存值**。因此在本模型 `DDR6=0x92/0x90` 下，`P63`（bit3）始终为输入脚，`P61`（bit1）在 `DDR6=0x90` 段也是输入脚——它们的电平在真机上必须由外部硬件驱动，QEMU 的 RAM 映射无法表达。

参考手册链接：
- Fujitsu FR60 (`MB91301`) HW Manual：`https://www.manualslib.com/manual/1474572/Fujitsu-Fr60.html?page=280`（PDR6/PDRB 地址）、`?page=339`（EIRR W0）、`?page=557`（I/O Map `EIRR=0x40`）。
- FR60 HW Manual（`EIRRn`/`ENIRn`/`ELVRn`）：`https://www.manualslib.com/manual/1487126/Fujitsu-Fr60.html?page=363`（ENIR）、`?page=364`（EIRR）、`?page=365`（ELVR）；`MB91260B` `DDR` 基址 `0x400`：`https://www.manualslib.com/manual/1803371/Fujitsu-Mb91260b-Series.html?page=120`。
- Infineon `AN205264`（External Interrupts `ELVR` 表与 `EIRR` W0 示例）：`https://www.infineon.com/dgdl/Infineon-AN205264_FR_CY91460_External_Interrupts-ApplicationNotes-v03_00-EN.pdf`；`AN205262`（I/O Ports PDR/DDR 读表）：`https://www.infineon.com/dgdl/Infineon-AN205262_FR_CY91460_I_O_Ports-ApplicationNotes-v03_00-EN.pdf`。
- FR60 向量表（`INT0=vec 16(0x10)` … `INT7=vec 23(0x17)`）：MB91460X Technical Information `https://www.infineon.com/assets/row/public/documents/30/57/infineon-mb91460x-series-fr60-32-bit-microcontrollers-additionaltechnicalinformation-en.pdf`。

## 3. 静态与纯函数核验（S1–S5、G1 全部 PASS）

- **S1**：从 ROM 向量表槽 `0xFFC00+(255-v)*4` 直接读出 `vec 0x10..0x17` 的目标分别为 `0x809BE/0x809F0/0x80A22/0x80A54/0x80A86/0x80AB8/0x80AEA/0x80B1C`；每个包装器加载槽 `0x3F01C+4*k` 和基址 `0x40`，清除指令的有效 RMW 掩码（按 QEMU `bandl`/`bandh` 真公式 `(u4|0xF0)` 与 `((u4<<4)|0x0F)` 计算）精确等于 `~(1<<k)&0xFF`（`k=0..7` 全过）。
- **S2 / G1（`0xAD58E` 状态机纯函数）**：`ad58e_fsm(r4, r5, r6, m41, m43, slot)` 在 **162 组**交叉输入上与独立编写的期望逻辑零失配：
  - `r4=1`（初始化并使能）：`r6!=0` 写槽 `r6`（`r6==0` 保留旧槽），`ENIR0` bit3 净置 1，`ELVR` 的 `LB3:LA3` 设为 `11`（`r5==1` 下降沿）或 `10`（`r5!=1` 上升沿）；
  - `r4=2`（禁用并注销）：`ENIR0` bit3 清 0、槽写 `0`（**无视 `r6`**）、`ELVR` 不动；
  - `r4=3`（换回调并使能、保持沿极性）：`r6!=0` 写槽 `r6`（`r6==0` 保留旧槽），`ENIR0` bit3 置 1，**不改 `0x43` `ELVR`**；
  - `r4` 为其它值（如 `0`、`4`、`0xFF`）：直接 `ret`，三个状态量均不变。
- **S3 / G1（PDR6/DDR6 与移位提取）**：QEMU 中 `lsl2 #u4` 的实际移位量是 `u4+16`（`0xAD588` 的 `#0xc` → 左移 28 位）、`lsr2 #u4` 同理（`0xAD58C` 的 `#0xf` → 右移 31 位），组合 `(b << 28) >> 31` 在全部 256 个字节上精确等于 `(b >> 3) & 1`（提取 bit3）。`a9a3c_ddr6` 方向切换与 `pdr_read_bit` 在输入/输出模式下的边界样例全过。
- **S5（`INT2` 配置序列对照）**：`0x8E780` 完整执行手册式五步配置：`0x8E786` 清 `ENIR0` bit2（关中断改配置）→ `0x8E7A0` `borh #0x3` 在 `0x43` 上置掩码 `0x30`（bits[5:4]=`LB2:LA2` = `11` 下降沿）→ `0x8E7AE` `bandl #0xb` 清 `EIRR0` bit2（清残留 pending）→ `0x8E7B8` 把回调 `0x8E87E` 写入槽 `0x3F024` → `0x8E7BA` `borl #0x4` 置 `ENIR0` bit2（使能）。回调 `0x8E87E` 在 `0x8E88C`–`0x8E890` 测试 `PDR6` bit2（`P62` 外部输入脚，`btstl #4` 掩码 `0x04`）并读写 `0x590` 串口寄存器——说明 `INT2` 外部中断与 `P62` 状态脚、`0x590` 串行外设同属一条外部串行链。

## 4. 动态实测结果（各组数据均出自本探针 JSON，跨运行只比计数不比绝对步位置）

### 4.1 6 组 40 s 总览

| 运行标签 | 条件 / 观测窗口 | `phase` / `b_count` | 关键 `reglog` 计数（最晚步比） |
|---|---|---|---|
| `int_slots` | 底座 + `stw [0x3F01C,0x3F044)` + 晚期 `dumpmem 0x440` | `spi` / **605** | `0x80A54` **485**（0.51996）、`0x809F0`（`INT1` ISR）**0**、`0x80A22`（`INT2` ISR）**0** |
| `eirr_enir` | 底座 + `stw [0x40,0x44)` | `spi` / **605** | `0xAD58E` **1023**（0.52957）、`0x80A54` **485**（0.51830）、`0xAD212` **450**（0.50675） |
| `pdr6_gate` | 底座 + `stw` 覆盖字节 `0x06` | `spi` / **605** | `0xA971A` **7221**（**1.00000**）、`0xA9722` **0**、`0xAD222` **450**（0.50341，`r4` 集合 `{0}`） |
| `base_13` | 默认底座（不装 `stw`） | `spi` / **508** | `0x80A54` **371**（0.36467）、`0xAD64E` putc **365**（0.34387）、`0x81624` **1**（0.12969） |
| `cf_no_u3_tx_sub` | 反事实：`D300_A_UART3_TX_IRQ="0"` | `spi` / **153** | `0x80A54` **6**（0.19779）、`0xAD212` **0**、`0xAD64E` putc **6**（0.20774） |
| `cf_default` | 反事实：`LATCH` 关 + 无晚期外部 UART1 字节 | `spi` / **395** | `0x81624` **0**、`0x89A26` **0**（`0x80A54` 仍被替身高频触发 254 次，最晚步比 0.20611） |

### 4.2 `INT0..INT7` 槽与 ICR 实测（`int_slots` 同运行）

- ICR 转储（`0x440..0x447`）：`1A 1A 1A 1A 1F 16 1A 1F`——固件确实给 `INT0`–`INT3` 配置了使能优先级 `0x1A`（26），并非把外部中断都关了。
- 槽末态（按 `stw` 全序列回放大端字节缓冲区重建）：
  - `0x3F01C`（`INT0`）、`0x3F024`（`INT2`）、`0x3F02C`（`INT4`）、`0x3F030`（`INT5`）、`0x3F034`（`INT6`）、`0x3F038`（`INT7`）末值**全为 `0x0`**（全窗口只有启动清零 `0x80518` 写过）。
  - `0x3F020`（`INT1`）曾被写入 `0xA9560`（`0xA822A` 处安装，早期 `0x560` 串口初始化），后被 `0xA82B0` 清回 `0`，末值 `0x0`。
  - `0x3F028`（`INT3`）写者 PC 集合 `{0x80518, 0xAD5A4, 0xAD5DA, 0xAD5E0}`，写入值集合恰为 `{0x0, 0xACBDA, 0xAD212}`，**末值停在 `0xACBDA`**（证明槽被 `0xAD58E` 反复重注册，末态停在 R247 所述装入后不再被调用的回调值上）。
- `eirr_enir` 同运行 `reglog`：`0xAD58E` 共调用 **1,023** 次，入参集合 `r4 = {1,2,3}`、`r5` 与回调严格绑定（早前探索运行已测 `r4=1` 30 次全配 `r6=0xACBDA, r5=1`，`r4=3` 456 次全配 `r6=0xAD212`，`r4=2` 537 次配哑函数 `0xAD74C` 而实际清槽写 0）。

### 4.3 `stw` 下的 `EIRR0`/`ENIR0`/`ELVR0` 与 `PDR6`（RAM 化铁证）

- `eirr_enir` 的 `stw`：
  - `0x40`（`EIRR0`）：按区间重叠折算到字节 `0x40` 共抓到 **489** 笔写，写者 PC 集合为 `{0x80354, 0x80A66, 0xA82A8, 0xA9306}`（含 `INT3` ISR `0x80A66` 清位写），**所有写值都是 `0x0`，末值也是 `0x0`**。按真机手册 `EIRR0` 是「外部引脚事件置 1、CPU 写 0 清位」的硬件触发器；QEMU 里没有硬件置位路径，只有 CPU 自己写 0，所以它永远全 0。同时 `0x80A54`（`vec 0x13` ISR）却跑了 485 次——**ISR 在跑，但它对应的硬件请求寄存器 `EIRR0` 全程是 0**，直接证明这些 `vec 0x13` 中断绕过了 `EIRR0` 引脚锁存机制（由软件 `fr_request_irq` 直接注入）。
  - `0x43`（`ELVR0` 高字节）末次写 PC = `0xAD5B4`，末值 bits[7:6] = `11`（下降沿），RAM 回读正常但没有任何边沿检测逻辑消费它。
  - `0x41`（`ENIR0`）末次写 PC = `0xAD5CC`（`borl #8` 置 `ENIR0` bit3），末值 **`0x08`**（`EN3=1`，固件在末端认为 `INT3` 是使能的），但固件设置/清除 `ENIR0` bit3 对 QEMU 是否注入 `vec 0x13` **没有任何门控作用**（QEMU 的 `d300_a_uart_tx_cb` 只看自己的 `tx_irq_en` 与 UART3 SCR 位，不看 `0x41`）。
- `pdr6_gate` 的 `stw`（按大端重叠精确折算到字节 `0x06`）：
  - 全 40 s 只有 **3 笔**写触及字节 `0x06`：`0x80100`（`dmovb` 存）在启动步比 0.0 处写 `0x02`（两笔同值记录），随后 `0xA7F54`（`bandl`）在步比 **0.008304** 处把 `0x02` 清成 **`0x00`**。
  - 自步比 **0.0083** 起直到 1.000，字节 `0x06` 再无任何写者，`P63`（bit3）被写为 1 的次数为 **0**，`P61`（bit1）首次清零后被重新写 1 的次数为 **0**，`stw` 未触及 50 万条上限（未截断）。

### 4.4 `vec 0x13` 替身来源的精确对账与反事实

桥接 `d300_ab_bridge.py:849–856` 默认硬编码：
- `D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1"`（第 851 行）：开启 UART3 TX 定时器替身，`nikon_d300.c:4566` 给 `uart3->tx_vec` 的默认值是 **`0x13u`**；每次 `d300_a_uart_tx_cb` 触发就 `fr_request_irq(u->env, u->tx_vec=0x13, ...)`（日志 `FR-A-UART[0x00090]: raise TX IRQ`）。
- `D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10", D300_TIMER2_MS="2400", D300_TIMER2_MAX="6"`（第 855–856 行）：第二个纯定时器替身，每 2400 ms 向 `vec 0x13` 发一次 `fr_request_irq`，最多 **6** 发（日志 `FR-A-TICK: vec=0x13`）。

实测对账（同一次运行内计数严格相等）：

| 指标 | `int_slots` / `eirr_enir` 同配置底座 | `base_13` 默认底座 | `cf_no_u3_tx_sub`（关 `D300_A_UART3_TX_IRQ`） |
|---|---|---|---|
| UART3 TX 定时器替身 `raise TX IRQ` 日志数 | **479** | **365** | **0** |
| TICK2 定时器替身 `vec=0x13` 触发日志数 | **6** | **6** | **6** |
| 两项替身之和（`479+6` / `365+6` / `0+6`） | **485** | **371** | **6** |
| CPU 实际受理 `vec 0x13` 次数 | **485** | **371** | **6** |
| `0x80A54` ISR 包装器进入次数 | **485** | **371** | **6** |
| TX 喂帧回调 `0xAD212` 进入次数 | **450**（`eirr_enir` 组） | — | **0** |
| A UART3 TDR 字节数 == B CTR5C RX 排干数 | **479 == 479** | **365 == 365** | **6 == 6** |
| B 侧执行计数 `b_count` | **605** | **508** | **153**（降至 `base_13` 的 **30.1%**） |

这张表闭环了三件事：
1. **精确 1:1 对账**：三组里 `vec 0x13` 受理次数都**精确等于** `raise TX IRQ` + `TICK2 vec=0x13` 触发次数（`479+6=485`、`365+6=371`、`0+6=6`）——QEMU 的 `vec 0x13` 中断 **100% 由这两个合成定时器替身贡献，外部 `INT3` 引脚本身在模型里一次都没触发过**。
2. **R247 因果链的新解释**：R247 看到「`vec 0x13` 停摆导致 `0xACBDA`/`0xAD212` 不再执行」，其深层原因不是 UART3 TX 硬件失效，而是 **QEMU 把 UART3 TX 定时器替身挂在了外部中断向量 `INT3`（`vec 0x13`）上，并用 RX 字节排干间接上弦**（R247 已证 `timer_mod(u->tx_timer)` 只在 `rx_poll` 里）。真正的 `INT3` 外部引脚中断（带 `EIRR0`/`ENIR0`/`ELVR0` 寄存器门控与沿检测）在 QEMU 中根本不存在；关断 UART3 TX 替身后，`0xAD212` 从 346–450 次直接跌到 **0**，A 的 UART3 输出跌到 6 字节，B 的 IPC 主循环 `b_count` 从 508 跌到 153。
3. **固件对 `ENIR0` 的屏蔽在模型里失效但逻辑仍自洽**：`0xAD58E(2)` 在 RAM 里清了 `0x41` bit3，但 QEMU 照样注入 `vec 0x13`（ISR 落入槽为 0 时的空函数 `0x81336` 或已被 `0xAD58E` 改写的槽回调），这解释了为什么 `0xAD58E` 调了 1,023 次（其中禁用 537 次）而 `0x80A54` 仍进了 485 次。

## 5. 对既有轮次结论的修正与模型缺口边界

- **对 R249 的精化（不推翻其动态实测，只修正物理归属）**：R249 实测 `[0x06]` 在 QEMU 是纯 RAM、末值 `0x00`、bit3 写 1 次数 0，这些全部成立并被本轮再次复现（末值 `0x00`、最后一次写在步比 `0.008304`）。修正的是**物理解释**：`0x06` 不是软件状态变量，而是 **`PDR6`**；`0xAD56C` 读的 bit3（`P63`）由 `DDR6=0x92` 固化为 **外部输入脚**。在真硅片上 CPU 本来就不能通过写 `PDR6` 把 `P63` 输入脚拉高——必须由外部设备把电平驱动到 `P63` 引脚上。因此根因是 **QEMU 缺 GPIO `PDR`/`DDR`/`PFR` 模型及外部引脚电平驱动源**，而不是固件漏写或普通 RAM 逻辑 bug。
- **对 R244/R247/R239 中「`vec 0x13` = UART3 TX 中断」标签的更正**：`vec 0x13` 在芯片向量表中是 **External Interrupt 3（`INT3` 外部引脚中断）**——证据是 ISR 包装器 `0x80A54` 写 0 清的是 `EIRR0`（`0x40`）bit3、槽管理函数 `0xAD58E` 配置的是 `ENIR0`（`0x41`）bit3 与 `ELVR0`（`0x43`）bits[7:6]。QEMU 的 `uart3->tx_vec` 默认 `0x13` 只是早期为了让外部中断 `vec 0x13` 有东西跑而设的**模型替身**（`nikon_d300.c` 注释亦自承「替身，非真机周期精确建模」类近似路线）。因此：
  - R247 的「`vec 0x13` 是 UART3 TX 中断，所以修 UART3 `tx_timer` 上弦条件即可解决」推断**治标不治本**：即使把 `tx_timer` 改成 TDR 写完自触发，驱动的仍然是一个**假的外部引脚中断 `vec 0x13`**，它不会置起 `EIRR0` bit3、不受 `ENIR0` bit3 使能门控、也不遵守 `ELVR0` 下降沿触发，且与 `0xAD212` 里判的外部引脚 `P63` 没有真实联动。
  - 真正的缺口是三层外设模型缺失：
    1. **外部中断单元**（`EIRR0` `0x40` 锁存 + W0 清、`ENIR0` `0x41` 使能门控、`ELVR0` `0x42..0x43` 边沿/电平检测，经 ICR 级别仲裁向 CPU 请求 `vec 0x10..0x17`）；
    2. **GPIO 端口**（`PDR`/`DDR`/`PFR`，输入脚返回外部引脚电平，输出脚回读锁存并驱动引脚）；
    3. **外部信号源本身**：驱动 `INT1`（`vec 0x11`，配对 `0x560` 串口回调 `0xA9560`）、`INT2`（`vec 0x12`，配对 `P62`/`0x590` 串口回调 `0x8E87E`）、`INT3`（`vec 0x13`，配对 `P63` 电平与 UART3 喂帧节奏）的真实硬件事件来源（这些信号在真机上来自与 A 侧外设/从控交互的外部芯片或总线控制器，具体外部芯片引脚映射仍需板级/原理图证据，本轮不凭空指定外部芯片型号）。
- **默认关模型纪律**：若后续要把这些模型写进 C，必须按项目硬性规定走**默认关 env 旋钮**（例如 `D300_A_EXT_INT_EIRR=1` / `D300_A_GPIO_PDR=1`，关闭时保持 `d300-a.mmio` RAM 逐字节不变），并给出默认路径 0 回归证据。本轮只做只读取证与已有旋钮反事实，不直接改 C。

## 6. 下一轮可直接切入的上游方向

1. **确认外部信号源的协议身份（纯静态 + B/外设侧绑定，不改 C）**：`INT3` 的回调 `0xACBDA` 与 `0xAD212` 都在喂 UART3（`0x90..0x97`，A↔B IPC 物理口，R103 已锚定），而它要求的输入电平 `P63` 与 `INT3` 边沿可能对应 A↔B 之间的**流控/握手线（如 RTS/CTS 或子 CPU 的 `READY`/`SCK` 引脚）**。下一步查 B 侧 CTR5C/SPI 桥或 UART3 驱动是否向外拉某根 GPIO（B 侧端口 `PDR` 写者）与 A 的 `P63`/`INT3` 配对，以及 `0xA9656` 中 `P61`（`0xA9A3C` 频繁切换输入/输出方向的那根双向线）在对端连接的是哪条信号（镜头/AF 附件总线或附件握手线——注意 `0xA6xxx`/`0xA8xxx` 簇同时频繁操作 `0x560`/`0x590` 串口与附件状态变量 `0x4561C..0x45627`）。
2. **枚举 `0xA7F10` / `0x560` / `0x590` 串行链对 `vec 0x11`/`vec 0x25`/`vec 0x12` 的分工**：R19–R201 一直把 `vec 0x11` 当作 `0x560` 串口的独立 TX 中断源；本轮手册对账表明 `vec 0x11` 是 `INT1` 外部中断引脚（ISR 清 `EIRR0` bit1），而 `0x560` 串口自己的 TX 完成信号在真机上可能是通过外部连线接到 `INT1` 脚，也可能是 UART/SIO 外设 IRQ 与外部中断复用。用 `0x8E780`（`INT2`）与 `0xA81A6`/`0xA8270`（`INT1` 槽 `0xA9560` 的装卸者）静态核对 `ENIR0` bit1 的使能/禁用点，找出固件在何时期望 `INT1`/`INT2` 外部中断到来。

## 7. 验证与产物索引

- 探针：`qemu-fr/tools/probe_r250_pdr6_gpio_and_int3_external_irq_model_gap.py`
- JSON 工件：`results/analysis/artifacts/r250_pdr6_gpio_and_int3_external_irq_model_gap/r250_pdr6_gpio_and_int3_external_irq_model_gap.json`（`pass=14, total=14`）
- 断言审计：`audit_assertions.py` 全目录 **413 个探针文件 0 FAIL / 76 条既有 WARN**（本探针 0 WARN）。
- 上传与文档门禁：`check_upload_rules.py` `pending` / `head` PASS；`audit_docs.py` 0 断链、0 超大文件。P1 **仍 OPEN**。
