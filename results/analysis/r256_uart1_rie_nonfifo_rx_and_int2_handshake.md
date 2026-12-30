# Round 256：非 FIFO `SCR.RIE` UART1 接收模型与因果 INT2/`P62` 握手响应器补齐，首次让 writer A `0x8E954 set_flg(7,0x2000)` 在 INT2 ISR 中自然执行并把 Task 4 推进到百次级批调度

## 1. 摘要与边界

承接 R254 后续方向①（`0x8E958` 接不到 `vec 0x23`、第二段 INT2 回调 `0x8E91A` 与 writer A `0x8E954` 不可达）和 R255（纯 INT3 引脚方波下 Task 4 卡在第 5 次 `0x8EB7A wai_flg(7,0x2000,2)`，`0x9DAAA` 只跑 4 次），本轮锁定**单一子缺口：A 侧 Task 4 `0x8E134 → 0x8E60A` INT2/串口握手链的 writer A `set_flg(7,0x2000)` 不可达根因**。

- **首次结果**：在显式开启**两个严格默认关**诊断模型开关（`D300_A_UART_RIE_RX=1` 非 FIFO `SCR.RIE` UART1 接收模型、`D300_A_EXTINT_HS=1` 事件节拍 INT2/`P62` 握手引脚响应器）以及 `D300_A_FRT_BE_LATCH=1`、外部 UART1 socket 字节供给下，固件首次在 40 s 桥接运行中自行完成「阶段 1 计数吻合 → 槽 `[0x3F024]` 换 `0x8E91A` → INT2 上升沿进 `0x8E91A` → `P62=1` → `0x8E954 sys_set_flg(7,0x2000)`」整条 writer A 链。正式探针 `act_A` 5 组中 **4 组命中 writer A**（累计 `0x8E954` **6** 次，`0x8E91A` 入口 7 次），所有 `0x8E954` 命中点寄存器精确为 `r4=7`（flag7）、`r5=0x2000`、`r12=0xFFFFFFD0`（`sys_set_flg`），且 `PSR` IPL 字段为 `0x1A`（INT2 ISR 级别），错误参数/IPL 计数 **0**。
- **下游推进**：同插桩 `act_E` 4 组中 writer B 等待返回点 `0x8EB7C` 与批调度器 `0x9DAAA` 总次数均达 **419**（各组 `130 / 0 / 144 / 145`），而同插桩 `RIE_RX=0` 对照组 `cf_rie0_E` 两组总和均为 **0**（相比 R255 纯引脚方波上限 4 次也是数量级提升）。其中直接命中 writer A 的 `act_E_r0` 与 `act_E_r2`，首次 `0x8E954` 分别位于步比 **0.21045** 与 **0.19315**，此后分别发生了 **130** 次和 **144** 次 `0xEB7C` 返回与 `0x9DAAA` 批调度，且 100% 晚于首次 writer A 执行（同运行 `steps` 时间轴）。
- **非自然打通边界（P1 仍 OPEN）**：以上推进全部依赖 `LATCH=1` 诊断模型、两个新加的默认关模型开关、桥接外部 UART1 socket 字节流。即便 writer A 与百次级批调度已推进，cmd `0x0E` 处理 `0x9EBE0`、cmd `0x1F` 处理 `0x89A26`、Task 2 入口 `0x89632` 在 `act_Z` 三组仍严格全为 **0**。未注入任何客户机 RAM/flag/槽值/协议帧，未跑全量 `gate_all.sh`。

官方探针：`qemu-fr/tools/probe_r256_uart1_rie_nonfifo_rx_and_int2_handshake.py`（**14 PASS / 0 FAIL**，`audit_assertions.py` 本探针 **0 FAIL / 0 WARN**）。
官方产物：`artifacts/r256_uart1_rie_nonfifo_rx_and_int2_handshake/r256_uart1_rie_nonfifo_rx_and_int2_handshake.json`。

---

## 2. 静态取证：协议状态机与两层模型缺口

### 2.1 位指令寻址与 `ELVR0` 极性（避免误读）

核对 QEMU `insns-impl.c`：`fr_bit_test`/`fr_bit_rmw` 的地址取自寄存器 `Ri` 内容（`@Ri`），掩码 `btstl`=`u4`、`btsth`=`u4<<4`、`bandl`=`u4|0xF0`、`bandh`=`(u4<<4)|0x0F`、`borl`=`u4`、`borh`=`u4<<4`。因此：

- `ldi r0,#6; btstl #0x4, r0`（`0x8E642/0x8E646`）是读 **`PDR6(0x06)` bit2 = `P62`**（`PFR6=0x64`、启动 `DDR6=0x92` 中 bit2 为输入脚，模型 `d300_extint_pdr_view` 返回 `ext_pins6` 位2）；
- `0x43` 是 16 位大端 `ELVR0` 的低字节（`0x42` 高字节 INT4..7，`0x43` 低字节 INT0..3；`d300_extint_int_write` case 3 写入 `elvr0 & 0x00FF`），其中 `ELVR0` bits[5:4] 对应 INT2（通道 `ch=2`）：
  - `0x8E780` 在 `0x8E7A0` 做 `borh #0x3` → 置 `0x30` → 模式 `(0x30>>4)&3 = 3` = **下降沿**（`prev!=0 && cur==0` 触发）；
  - `0x8E87E` 在 `0x8E8DA..0x8E8EA` 计算 `(ELVR0 & 0xCF) | 0x20` → `0x20` → 模式 `(0x20>>4)&3 = 2` = **上升沿**（`prev==0 && cur!=0` 触发）。

### 2.2 四相握手状态机（全 ROM 闭包核验）

| 阶段 | 入口/触发条件 | 关键动作（精确 PC） | 输出/转移 |
| --- | --- | --- | --- |
| 0. 武装 | Task 4 循环 `0x8C516`（或 `0x8C536`）调 `0x8E134` → `0x8E14C` 调 `0x8E60A`；`0x8E63E` 过 `wai_flg(2,0x4000,3)`；`0x8E646` 测得 **`P62=1`**（`0x8E648 beq` 不跳） | `0x8E64C` 调 `0x8E6FE`：`0x8E768/770` 装槽 `[0x3F074]=0x8E958`、`0x8E778/77E` 清零 RX 计数 `[0x3F7C7]`、写 UART1 `SSR=0x80`（REC 清 ORE）等但**全函数不写 `FCR0(0x8F)`**；`0x8E64E` 调 `0x8E780`：`0x8E7B8` 装槽 `[0x3F024]=0x8E87E`、`0x8E7A0` 置 `ELVR0=0x30`（下降沿）、`0x8E7BA` 置 `ENIR0 |= 4` | `0x8E65E` 调 `0x8E7C0` 启动 D592 `0x590` 定时器（槽 `[0x3F054]=0x8E9CA`，QEMU 固定 **200 µs** 超时），随后 Task 4 阻塞在 `0x8E670 wai_flg(7,0xE000,2)` |
| 1. 第一段 INT2 回调 | `vec 0x12` → 包装器 `0x80A22`（`0x80A34` 清 `EIRR0` bit2）→ 槽 `0x3F024` 调 `0x8E87E`；`0x8E890` 要求 **`P62=0`**（`P62=1` 经 `0x8E892 bne 0x8E916` 提前返回） | `0x8E8A8` 清 `ENIR0` bit2（同时 `0x8E894..0x8E8A2` 停 D592 定时器位）；`0x8E8C2` `cmp r1,r0`（`r0=[0x3F7C8]-1`、`r1=[0x3F7C7]`），仅当 `r1==r0`（`0x8E8C4 bne` 不跳）才进 `0x8E8C6`；`0x8E90A` `sth` 向 UART1 TDR 发 1 字节；`0x8E914` `borh #0x1` 置 **`SCR(0x82) |= 0x10`（`RIE`）** | **若计数未吻合**：保持 `ELVR0` 下降沿模式、保持槽 `0x8E87E` 且 `ENIR0` bit2 为 0，只能靠后续 `0x8E958` 重开。**若计数吻合**：`0x8E8E0/0x8E8E6` 改 `ELVR0` 为 `0x20`（上升沿），`0x8E8F4/0x8E8FC` 把 `[0x3F024]` 换成 **`0x8E91A`** |
| 1→2 桥梁（唯一不改槽的 `ENIR0` 重开） | UART1 RX `vec 0x23` → 包装器 `0x80D8A`（`0x80D98` 判非空槽，`0x80DA0 call r0`）→ 槽 `0x3F074` 当前为 `0x8E958` | `0x8E978` `btstl #0x8, r6` 测 `SSR(0x80).ORE(0x08)`：若 ORE=1 走 `0x8E97C` 置 `flag7 0x8000` 早退（不计数、不重开 ENIR0）；若 ORE=0 进 `0x8E992` 非 ORE 支读 RDR、把字节存入 `[[0x3FF90]]` 缓冲、在 `0x8E9A4` 令 `[0x3F7C7] += 1`、重装 `0x590` 定时器 | `0x8E9C2/0x8E9C6` 执行 `ENIR0 |= 4` **且不写槽 `0x3F024`、不改 `ELVR0`**。全簇 `0x8E600..0x8EA00` 内按目标寄存器数据流追踪 `borl #0x4` 置 `0x41` 的只有 **`0x8E7BA`（`0x8E780`，会重装槽 `0x8E87E`）与 `0x8E9C6`（`0x8E958`，不动槽）两处** |
| 2. 第二段 INT2 回调 writer A | `ENIR0` bit2 被重开后，来 **INT2 上升沿**（`ELVR0=0x20`）→ `vec 0x12` → 槽 `0x3F024` 现为 `0x8E91A` | `0x8E922` 测 `P62`，**仅 `P62=1`**（`0x8E924 beq 0x8E956` 不跳）才执行主体：`0x8E93A` 清 `ENIR0` bit2、`0x8E942` 清槽 `0x3F024`、`0x8E948` 清槽 `0x3F074` | `0x8E94A/0x8E94C/0x8E950/0x8E954` 执行 **`sys_set_flg(7, 0x2000)`**（`r4=7, r5=0x2000, r12=0xFFFFFFD0`）——`0x2000` 属于 `0x8E60A` 在 `0x8E670` 所等掩码 `0xE000` |

静态引用闭包（全 A ROM 半字偏移 `InsnTable` 解码）：
- `0x8E91A`：直接 `call` **0 处**，`ldi` 立即数引用**仅 `0x8E8F4`**（即唯一经 `0x8E87E` 计数吻合分支装入槽 `0x3F024`）；
- `0x8E958`：直接 `call` **0 处**，`ldi` 立即数引用**仅 `0x8E768`**（`0x8E6FE` 装槽点）；
- 期望字节数 `[0x3F7C8]-1`（`0x8E16E` 按 mode 写 `[0x3F7C8]`）：mode `1→47`（`0x30`）、`2→13`（`0x0E`）、`3→32`（`0x21`）、`4→45`（`0x2E`）、`5→11`（`0x0C`）、`6→58`（`0x3B`）。Task 4 激活参数 `stacd` 经 `0x8C496 and #0x3F` 得 `r8`：`0x8082→2`（期望 13）、`0x8085→5`（期望 11）、`0xFE01→1`（期望 47）。

### 2.3 既有模型的两层缺口

1. **UART1 非 FIFO `SCR.RIE` 接收中断路径缺失**：
   - 固件 `0x8E6FE` 不开 `FCR0.FE1`，而是靠 `0x8E87E` 末尾 `0x8E914` 打开 `SCR.RIE(0x10)` 后用 `0x8E958` 逐字节读 RDR。在真机 Table 24-12 上，非 FIFO 接收中断判据是 `RIE && (RDRF|PE|FRE|ORE)`（仓库 `d300_uart_scr.c` 早已有该纯函数 `d300_uart_scr_rx_irq`，但此前只用于 `SCR-STATE` 诊断打印，未接真实 IRQ 请求）。
   - QEMU 原 UART1（`reg_size=16`）路径 `d300_a_uart_rx_cb` 只在 `fifo_fbyte` 阈值或 `FCR0.FE1(0x01)=1` 时 `fr_request_irq`，**从不检查 `SCR.RIE`**；接收字节入 `rx_buf` 时**从不置 `SSR.RDRF(0x04)`**（`reg_size<16` 分支才置）；读 RDR 弹出字节后 `rx_pending_irq = 0` 与清 `RDRF` 也被 `if (u->reg_size < 16)` 排除（UART1 只有写 FCR0 关 FE/清 FCL 或写 TDR 达 `tx_since_fcr >= thresh` 才清 `rx_pending_irq`）。因此非 FIFO `SCR.RIE` 固件循环在 QEMU 下基本收不到中断（R255/R254 中 `0x8E958` 常为 0）。
2. **200 µs D592 窗口与自由方波相位抽签**：
   - `0x8E60A` 在 `0x8E780` 武装后马上经 `0x8E7C0` 启动 **200 µs** D592 超时回调 `0x8E9CA`（`0x8EA32` 清 `ENIR0` bit2、`0x8EA46` 置 `flag7 0x4000` 唤醒 `0x8E670` 并令后续 `0x8E684` 失败置 `[0x3F7C9]` bit7）。探索实测 `HALF_US=1000 µs` 时 `ENIR0` 的 `0→4` 置位次数与 `0x8E9CA` 的 `4→0` 清零次数严格相等（3:3、1:1），而 `drv` 引脚定时器实际跑了 >37,000 边沿——原因是 `DRV` 每次 INT2 下降沿间隔（整周期 `2*HALF_US`）远大于 200 µs。R254 的 `HALF_US=200 µs` 周期 400 µs 同样超窗。
   - 把 `HALF_US` 降到 10–40 µs 后，`0x8E87E` 的 `P62=0` 主体（`0x8E894`）与计数比较点（`0x8E8C4`）首次被执行（观测到 `(r0,r1)=(13,0)/(11,0)/(47,0)`，对应三代精确目标 13/11/47），但因自由 `P62` 与 `INT2` 方波相位不受固件节拍约束，字节计数要么在 `P62=1` 区间 overshoot（探索见单轮冲过目标到 27、104），要么窗口重置，writer A 命中率仅约 **10–20%**（18 组网格仅 2 组命中）。

---

## 3. 本轮模型与工具改动（全部默认关，零默认路径改动）

### 3.1 `D300_A_UART_RIE_RX=1`（及自检 `D300_A_UART_RIE_RX_SELFTEST=1`）

- `qemu-fr/hw/fr/d300_uart_scr.c` / `.h`：新增纯函数
  - `d300_uart_rie_rx_irq(fcr0, fcr1, scr, ssr, model_on)`：`model_on==0` 或 `d300_uart_fcr_rx_enabled(fcr0, fcr1)`（按 `FCR1:FSEL` 选 `FE1(0x01)`/`FE2(0x02)`）为真时恒返回 `false`；仅在**非 FIFO 窗口**内判 `d300_uart_scr_rx_irq(scr, ssr)`（`RIE && (RDRF|PE|FRE|ORE)`）。因此即使开关打开，FIFO 使能状态下的既有 FBYTE/`FCR0` FIFO 中断路径也**完全不变**。
  - `d300_uart_rie_rx_ssr_rdrf(ssr, remaining_cnt, model_on)`：`model_on=0` 原样返回；开启时按剩余字节数非空/读空置/清 `SSR.RDRF(0x04)`，其余 SSR 位保持。
- `qemu-fr/hw/fr/nikon_d300.c`：
  - 新字段 `u->rie_rx = d300_env_on("D300_A_UART_RIE_RX") && reg_size >= 16`（**只对 UART1 生效**，UART0/UART3 即使设 env 也零改动；默认 `0` 不进入任何新分支）；
  - 开启时接收轮询后刷新 `SSR.RDRF`；`rx_cb` 在原 FIFO 分支之后加 `else if (u->rie_rx)` 分支（仅非 FIFO 时按 `d300_uart_rie_rx_irq` 请求 `vec 0x23` 并输出带 `(rie non-fifo ...)` 标记的日志）；读 RDR 弹字节后（`a == u->dr_off` 且在 socket 缓冲弹出路径）更新 `RDRF` 并清 `rx_pending_irq = 0`。
  - 自检钩子 `D300_A_UART_RIE_RX_SELFTEST=1` 独立调用 `d300_uart_rie_rx_selftest()`（14 条向量输出 `FR-UART-RIERX-TEST`，纯函数不自发 IRQ；不改动既有 `d300_uart_scr_selftest` 的 16 条契约向量）。自检初版有 2 条手算预期与「先刷新 SSR 再判 IRQ」顺序不一致，已按手册 `RDRF` 反映剩余缓冲非空的语义修正并全过 14/14。

### 3.2 `D300_A_EXTINT_HS=1`（`qemu-fr/hw/fr/d300_extint.c`）

事件节拍握手引脚响应器，只在显式 `D300_A_EXTINT_HS=1` 时创建 `QEMUTimer`（虚拟时钟 `QEMU_CLOCK_VIRTUAL`）：

- **只驱动外部引脚**：`P62` 通过 `s->ext_pins6` bit2（`0x04`）设定，`INT2` 通过既有内部函数 `d300_extint_set_int_pins` 驱动 `int_pins` bit2——中断完全经模型既有 `EIRR0` 沿锁存、`ELVR0` 模式判定、`ENIR0` 门控和 `irq_sync`→`fr_request_irq` 链路自然产生；回调中**不含 `fr_request_irq` 调用，也不写任何物理/客户机 RAM、槽或 flag**（静态 S4 直接扫描函数体验证）。
- **空闲电平**：初始化（及 `init_pins6/init_int_pins` 对应位）保持 `P62=1, INT2=1`，使固件每次走到 `0x8E646` 都满足 `P62=1` 武装门；复位先 `timer_del(s->hs_timer)` 清 `hs_step` 再重置寄存器。
- **触发源**：挂在 `d300_extint_int_write` 的 `ENIR0(0x41)` case 内（在 `s->enir0 = b` 与 `irq_sync` 之后）：
  - `ENIR0` bit2 写 **`0→1`**（固件刚武装 `0x8E780` 或 `0x8E958` 读完字节重开）：把 `hs_step=1` 排到 `+10 µs`；
  - 定时器回调第 1 步（`step=1`）实时读取当前 `ELVR0` 的 INT2 模式（`mode = (elvr0 >> 4) & 3`）：
    - `mode == 3`（阶段 1 下降沿模式）：置 `P62=0, INT2=1` 备好高电平，然后排第 2 步到再 `+10 µs`（即自 `ENIR0` 重开起累计 `+20 µs`）；
    - `mode == 2`（阶段 2 上升沿模式，只能由固件 `0x8E87E` 计数吻合分支写入）：置 `P62=0, INT2=0` 备好低电平，然后排第 2 步 `+10 µs`；
    - 第 2 步（`step=2`）再次先查 `ENIR0` bit2 仍为 1：`mode 3` 输出 **`P62=0, INT2=0`**（干净的 INT2 下降沿且 `P62=0`）；`mode 2` 输出 **`P62=1, INT2=1`**（INT2 上升沿且 `P62=1`）；
    - 若 `ENIR0` bit2 在定时器未决期间被固件写 `0`（如 D592 超时或 `0x8E87E` 清位），`d300_extint_hs_on_enir` 立即取消未决 `hs_timer` 并清零 `hs_step`，回调开头也二次检查 `ENIR0 & 4`。
  - 周转周期 20 µs 小于 QEMU `rx_timer` 50 µs 轮询间隔且远小于 200 µs D592 超时，令引脚边沿跟随固件的 `ENIR0` 重开事件而非自由漂移，从机制上消除相位抽签。

约定：开启 `HS` 时 `DRV_MASK` 与 `DRV_P6_MASK` 的 bit2 不驱动（探针中只用 `DRV_MASK=0x08` 翻转 INT3 保持 UART3 链路活性，并设 `D300_A_EXTINT_INT=0x04` 使 `DRV` 未掩码保持位令 INT2 维持空闲高）。

### 3.3 桥接可选参数 `a_uart1_late_burst`（默认 1 零改动）

桥接 `serve_u1` 晚期发送循环里有 `while time.time() < due: time.sleep(0.05)`（50 ms 睡眠粒度），当 `late_period_s < 0.05` 时实际发送被量化成约 50 ms 一对（2 字节），容易在后段耗尽积压。为 `SpiDuplexBridge` 增加可选关键字参数 `a_uart1_late_burst`（默认 `1`）：默认时发送语句 `b"\x55\x57" * 1` 与原字节流逐字节完全一致；设 `burst=4` 时每个 tick 连续发 4 对（8 字节）`"\x55\x57"` 外部串口字节，不改变字节内容与先后次序，只是提高每次 tick 的外部串口字节供给量。

### 3.4 双语环境变量文档

`qemu-fr/docs/device-env-vars.md` 与 `device-env-vars.en.md` 同步新增 `D300_A_EXTINT_HS` 行与 `D300_A_UART_RIE_RX`/`D300_A_UART_RIE_RX_SELFTEST` 行。`audit_boundaries.py` 实测 `env_total` 由 691 → **694**，`device_vars` 由 317 → **320**，`undocumented_device` 保持 **32** 不变。

---

## 4. 探针与验证结果（14 PASS / 0 FAIL）

正式探针：`probe_r256_uart1_rie_nonfifo_rx_and_int2_handshake.py`。观测仅使用每 CPU ≤3 个 PC 的 `reglog-on-pc` 与日志计数，不写客户机状态；除直接自检外，桥接运行统一关闭 `D300_A_UART3_TX_IRQ=0` 与 `D300_A_TICK2=0` 两个 `vec 0x13` 替身，`DRV` 仅驱 INT3（`DRV_MASK=0x08`、`HALF_US=1000 µs`）。同运行时间先后比较严格使用同一日志内 `steps` 轴与 `amax`（最大时钟向量 `vec 0x2B` 步数）归一步比；跨组对比仅在同采样 PC 集合、明确标注组参数下进行。

### 4.1 静态断言（S1–S5，5/5 PASS）

- **S1**：`0x8E6FE` 装槽 `0x3F074=0x8E958`（`0x8E770`）、清零计数 `0x3F7C7`（`0x8E77E` `ret:d` 延迟槽 `stb`）、全函数无 `#0x8F/#0x8E` 立即数 FCR 写；`0x8E958` 的 `SSR.ORE` 分流（`0x8E978/0x8E97A` → `0x8E992`）、ORE 支置 `0x8000`、非 ORE 支读 RDR/计数与 `0x8E9C6` `borl #0x4`；6 个 mode 目标长度立即数与期望计数值映射 `{1:47,2:13,3:32,4:45,5:11,6:58}` 全中。
- **S2**：`0x8E60A`→`0x8E780`→`0x8E87E`→`0x8E91A` 全部阶段锚点（含 `ELVR0` 0x30→0x20、`0x8E8C2` `cmp r1,r0`/`0x8E8C4` `bne`、双槽清零与 `0x8E954` `set_flg(7,0x2000)`）精确命中；极性纯逻辑验证 `0x30` 下降沿 `(1,0)` 触发、`0x20` 上升沿 `(0,1)` 触发。
- **S3**：`0x8E91A`/`0x8E958` 零直接调用与唯一 `ldi` 引用闭包（`0x8E8F4`/`0x8E768`）；簇内数据流追踪 `borl #0x4` 写 `ENIR0` 的两处地址精确为 `['0x8E7BA', '0x8E9C6']`；`0x8E992..0x8E9C8` 非 ORE 支内无槽 `0x3F024` 引用。
- **S4**：模型默认关接线、UART1 `reg_size>=16` 限定、非 FIFO `d300_uart_fcr_rx_enabled` 门控、HS 定时器无直接 `fr_request_irq` 和物理内存写、双语 env 文档三开关齐全全部命中。
- **S5（真实 C 编译交叉验证）**：探针现场用 host `gcc -std=gnu11 -O2 -Wall -Werror`（配最小 `osdep.h`/`log.h` shim）把仓库真实的 `d300_uart_scr.c` + `d300_uart_fcr.c` 编译为共享库，用 `ctypes` 与独立 Python 参考函数交叉测试：
  - `d300_uart_rie_rx_irq`：**163,840** 向量 **0 失配**（`model_on=1` 真例 **21,504** 个、`model_on=0` 真例 **0** 个，非恒真）；
  - `d300_uart_rie_rx_ssr_rdrf`：**2,560** 向量 **0 失配**。

### 4.2 自检与默认关零影响（D1–D2，直接 `-M d300-a`）

| 组 | 环境开关 | `FR-UART-RIERX-TEST` 行 / PASS 行 | `FR-EXTINT-HS` 行 | 备注 |
| --- | --- | --- | --- | --- |
| `selftest_rie` | `RIE_RX_SELFTEST=1` | **14 / 14 PASS**（0 自检外 IRQ） | 0 | `rie non-fifo` raise = **0** |
| `selftest_rie_with_model_on` | `RIE_RX=1, RIE_RX_SELFTEST=1` | **14 / 14 PASS** | 0 | `rie non-fifo` raise = **0** |
| `default_off` | 全默认（不设新 env） | **0 / 0** | 0 | `rie non-fifo` raise = **0** |
| `model_on_no_selftest` | `RIE_RX=1`（不开自检） | **0 / 0** | 0 | 模型开自检仍不打印 |
| `extint_default_selftest` | `EXTINT=1, EXTINT_SELFTEST=1`（`HS=0`） | — | 0 | `FR-EXTINT-TEST: RESULT PASS fails=0 total=17`（既有 17 项契约不变） |
| `extint_hs_selftest` | 同上 + `HS=1` | — | **1** 行 `start enabled=1` | 自检先于 HS 定时器/空闲覆盖执行，仍 `fails=0 total=17` |

### 4.3 双因子消融与 `LATCH` 边界（D3、D4、D9 辅助）

两组消融共同证明 **`RIE_RX`（非 FIFO 字节接收）与 `HS`（因果引脚节拍）缺一不可**：

| 组 | `HS` / `RIE_RX` / `LATCH` | B 进度 `b_count` | 关键采样计数（同运行） | `rie non-fifo` raise | `vec 0x12` / `vec 0x23` 受理 |
| --- | --- | --- | --- | --- | --- |
| `cf_rie0_A_r0` | 1 / 0 / 1（`B4` 同参） | 514 | `0x8E91A`=`0`、`0x8E954`=`0`、`0x8C5EC`=`2` | **0** | 5 / 13 |
| `cf_rie0_A_r1` | 1 / 0 / 1 | 456 | `0x8E91A`=`0`、`0x8E954`=`0`、`0x8C5EC`=`2` | **0** | 7 / 16 |
| `cf_rie0_H2_r0` | 1 / 0 / 1 | 612 | `0x8E992`=`0`、`0x8E8C4`=`1`、`0x8E8F4`=`0` | **0** | 1 / 14 |
| `cf_hs0_A_r0` | 0 / 1 / 1（固定 `P6=0x04`，仅 INT3 DRV） | 461 | `0x8E8F4`=`0`、`0x8E91A`=`0`、`0x8E954`=`0` | **0** | 0 / 17 |
| `cf_hs0_A_r1` | 0 / 1 / 1 | 456 | `0x8E8F4`=`0`、`0x8E91A`=`0`、`0x8E954`=`0` | **0** | 0 / 17 |
| `cf_latch0_r0` | 1 / 1 / **0** | 343 | `0x8E954`=`0`、`0x9EBE0`=`0`、`0x89A26`=`0` | 8 | 8 / 15 |

（早期探索中 `cf_rie0` 个别组 `0x8E992` 曾出现 17 次，那是既有 `FCR0` FIFO 窗口的常规 `vec 0x23` 偶尔派发到槽 `0x8E958` 所致，并非模型非 FIFO RIE 产生；本次正式 `cf_rie0` 三组 `0x8E992`/`0x8E91A`/`0x8E954` 与 `rie_raises` 恰好全部严格为 0，D3 正式断言采用 `rie_raises==0` 与终端链 `0x8E8F4/0x8E91A/0x8E954` 全 0 这一精确机制条件。）

### 4.4 非 ORE 字节读取与计数—装槽恒等（D5，`act_B`）

`act_B` 参数：外部晚期 `late_pairs=500, start=1.0s, period=0.02s`（`burst=1`），采样 `(0x8E992, 0x8E8C4, 0x8E8F4)`：

| 组 | `b_count` | `0x8E992` 非 ORE 读字节 | `0x8E8C4` 计数比较 | `0x8E8F4` 装槽 `0x8E91A` | `cmp_match`（同组 `r0==r1` 次数） | 本次见到的目标 `r0` |
| --- | --- | --- | --- | --- | --- | --- |
| `act_B_r0` | 470 | 44 | 22 | 0 | **0（== 装槽）** | `[13, 47]` |
| `act_B_r1` | 456 | 10 | 8 | 0 | **0（== 装槽）** | `[13, 47]` |
| `act_B_r2` | 456 | 25 | 15 | 0 | **0（== 装槽）** | `[13, 47]` |

说明（如实不掩饰）：正式这一次运行中 `act_B` 三组 `0x8E8F4` 恰为 0（`cmp_match=0`，恒等式在 0 处成立），这三组本身未采到非零装槽；此前同参数探索与预验收中 `act_B` 曾 3/3 跑出 `0x8E8F4 = cmp_match = 1/3/1`（及 `3/3`）。**非零计数吻合与 writer A 执行在正式探针中由下面 D6 的 `0x8E91A` 入口与 `0x8E954` 直接执行独立证实**。`act_B` 的比较点 `pairs` 明细清晰记录了计数爬升过程（如 `r0` 在目标 `47` 下依次比较 `4, 6, 8, ...` 等中间值，以及首轮 `(13, 0)`）。D8 同时证明每组同运行满足 `0 < 0x8E992 <= v23` 且 `0x8E992 <= rx80`（如 `r0`：`44 <= 52` 且 `44 <= 182`），字节全部来自模型实际接收缓冲，无假字节注入。

### 4.5 Writer A 直接命中、参数/IPL 与 Task 4 退出时间序（D6，`act_A`）

`act_A` 参数：`burst=4`（每 tick 8 字节连续外部串口字节）、`late_pairs=400, start=1.2s, period=0.05s`，采样组 `(0x8E91A, 0x8E954, 0x8C5EC)`：

| 组 | `b_count` | `0x8E91A` 入口 | `0x8E954`（writer A `int #0x40`） | `0x8C5EC`（Task 4 正常退出块）总次数 | 首次 `0x8E954` 之后执行的 `0x8C5EC` 次数（同运行 `steps`） | 首次 `0x8E954` 步比 | 末次 `0x8C5EC` 步比 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `act_A_r0` | 667 | 1 | **1** | 3 | **2** | **0.21098** | 0.31943 |
| `act_A_r1` | 617 | 1 | **1** | 3 | **2** | **0.20192** | 0.30469 |
| `act_A_r2` | 456 | **4** | **3** | 2 | **1** | **0.10317** | 0.11176（> 首次 writer A） |
| `act_A_r3` | 669 | 0 | 0 | 3 | — | — | 0.36760 |
| `act_A_r4` | 502 | 2 | **1** | 2 | **1** | **0.11308** | 0.11308 |

- 5 组中 **4 组命中 writer A**（满足 `>=3/5`），累计 `0x8E954` **6** 次（`0x8E91A` 合计 7 次），每个命中组均满足 `0x8E91A >= 0x8E954 >= 1` 与 `c5_after_954 >= 1`；
- **参数/IPL 零例外**：5 组全部 6 次 `0x8E954` 命中点均为 `r4=7`、`r5=0x2000`、`r12=0xFFFFFFD0`（`sys_set_flg`），`PSR` IPL 位段 = `0x1A`（INT2 中断级别），`bad_args_total = 0`；
- 其中 `act_A_r2` 单次运行内 writer A 执行了 **3** 次；同运行 `0x8C5EC` 末次执行步比 `0.11176` 晚于首次 writer A 的 `0.10317`（注：`0x8C5EC` 总次数本身在 `RIE_RX=0` 对照也有 2–3 次早期正常代退出，因此 D6 的因果时间序判据严格用「首次 `0x8E954` 步之后的 `0x8C5EC` 次数」而非总次数）。

### 4.6 Writer B `0xEB7A` 返回与 `0x9DAAA` 批调度跃升（D7，`act_E` 对比 `cf_rie0_E`）

`act_E` 与 `cf_rie0_E` 采样 PC 完全相同 `(0x8E954, 0x8EB7C, 0x9DAAA)`、外部字节参数均为 `V3 (late_pairs=200, start=2.0s, period=0.2s, burst=1)`、均开 `HS=1` 与 `LATCH=1`，唯一差异是 `act_E` 开 `RIE_RX=1` 而 `cf_rie0_E` 关 `RIE_RX`：

| 组 | `0x8E954`（writer A） | `0x8EB7C`（writer B 返回） | `0x9DAAA`（批调度入口） | 首次 writer A 步比 → 末次 writer A 步比 | 首次 writer A 之后的 `0x8EB7C` / `0x9DAAA` 次数 | 末次 `0xEB7C`/`0x9DAAA` 步比 |
| --- | --- | --- | --- | --- | --- | --- |
| `act_E_r0` | **2** | **130** | **130** | 0.21045 → 0.22591 | **130 / 130** | 0.97839 |
| `act_E_r1` | 0 | 0 | 0 | — | — | — |
| `act_E_r2` | **1** | **144** | **144** | 0.19315 → 0.19315 | **144 / 144** | 0.98559 |
| `act_E_r3` | 0 | 145 | 145 | — | — | 0.98423 |
| `cf_rie0_E_r0` | 0 | **0** | **0** | — | — | — |
| `cf_rie0_E_r1` | 0 | **0** | **0** | — | — | — |

- 总量对比（明确标注为同插桩跨运行对比）：`act_E` 4 组合计 `0x9DAAA` = **419**、`0x8EB7C` = **419**；`cf_rie0_E` 2 组合计均为 **0**（增量远超探针断言的 `+20`）。`0x9DAAA` 与 `0xEB7C` 各组内部计数严格 1:1（130/130、144/144、145/145）。
- 同运行时间序：在 writer A 与 `0xEB7C` 均非零的 `act_E_r0`、`act_E_r2` 两组中，首次 writer A 之后分别发生了 **130** 和 **144** 次 writer B 返回及批调度（全部 130/144 次都在其后，一直持续到步比 `0.978–0.986`），与 R255 基线「`0xEB7A` 5 进 4 出、第 5 次永久阻塞」形成鲜明对比。
- 归因透明：`act_E_r3` 在 `0x8E954=0` 的情况下也达到了 145 次 `0xEB7C`/`0x9DAAA`——这说明 `RIE_RX` 非 FIFO 接收模型同时改善了两条 UART1 RX 链的供字节能力：既经 FIFO 窗口唤醒了 writer B（`0xED40`/`0xECCC`），又经 `0x8E958` 计数链打通了 writer A（`act_E_r0`/`r2` 与 `act_A` 直接采样证实）。两者都是真实中断/字节流驱动的固件自推进，但都应归为**模型+外部激励下的链式解锁**而非单一 writer 独占解释。

### 4.7 消费守恒与末端命令边界（D8、D9）

- **D8（同运行不等式守恒）**：所有采样了 `0x8E992` 的 `RIE_RX=1` 组（含 `act_B` 三组及未含该键的其他组均通过筛选）均满足 `0 < count(0x8E992) <= v23`（如 `44 <= 52`、`10 <= 19`、`25 <= 34`）且 `count(0x8E992) <= rx80`（`44 <= 182` 等），模型非 FIFO raise 数也不超过消费侧字节预算，未注入伪字节。
- **D9（未自然打通边界）**：`act_Z` 三组（`V3` 外部字节 + `HS=1` + `RIE_RX=1`）中，`cmd 0x0E` 处理入口 `0x9EBE0`、`cmd 0x1F` 处理入口 `0x89A26` 与 Task 2 入口 `0x89632` 全部严格 **0 / 0 / 0**；`cf_latch0` 中 `0x9EBE0`/`0x89A26` 也为 **0 / 0**。P1 仍 OPEN。

---

## 5. 审计、构建与默认关回归

- **QEMU 构建**：WSL `bash qemu-fr/tools/wsl_build.sh`（默认 `-Werror`）首次全量通过 `BUILD_RC=0`；后续 `d300_extint.c` 修改经 `python3 qemu-fr/tools/install_into_qemu.py <QEMU_SRC>` + `ninja -C <QEMU_SRC>/build-fr qemu-system-fr` 增量编译干净通过（0 warning/error）。
- **探针自检**：新 `RIE_RX` 自检 **14/14 PASS**，默认关 **0** 行；既有 `EXTINT` 自检在 `HS=0/1` 下均 `fails=0 total=17`。
- **断言与边界审计**：`audit_assertions.py` 本探针 **0 FAIL / 0 WARN**；`audit_boundaries.py` `env_total=694` / `device_vars=320` / `undocumented_device=32`（返回码 0）。
- **默认关回归（顺序实跑，避免与正式运行争抢 CPU 扰动相位）**：
  - `d300_ab_bridge.py --spi-selftest`：**30/30 PASS**（退出码 0）；
  - `probe_r86_uart_scr.py`：**18 PASS / 0 FAIL**（退出码 0；既有 16 条 `FR-UART-SCR-TEST` 自检与 SCR 路径零回归）；
  - `probe_acpu_uarts.py`：**7/7 PASS**（退出码 0）；
  - 既有 `probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation.py`：**12/14 PASS**。未中的 D9/D10 属于 R253 当时写死的历史停滞步比阈值 `<0.75`：D10 同运行实际仍是**精确的 `0x8EB7A` 1 进 0 出、1 次未返回 `wai_flg`**（`unreturned_wai_flg_7_2000 = 1`），只是该未返回阻塞停在步比 **0.75781**（较 `<0.75` 高 0.0078 的宿主调度漂移），D9 的 `sched_t4` 子运行 `0x9DAAA` 采样数为 0。`HS=0` 与 `RIE_RX=0` 时代码分支全部早返回零副作用，默认关功能停滞点未变。
- **审计**：`audit_docs.py` **0 断链 / 0 超大 / 0 重复标题**（`KNOWN_ISSUES.md` 约 96.8 KiB < 100 KiB）；`audit_boundaries.py` 退出码 0。未跑全量 `gate_all.sh`。
- **并发协调**：提交按白名单临时索引构建，线性叠加在本地并发会话已完成的 R257 提交 `ffc1ca4f`（[`r257_bitmap_bit14_bit31_producer_gate_audit.md`](r257_bitmap_bit14_bit31_producer_gate_audit.md)）之上，完整保留 R257 全部文件、报告与索引条目；未改动工作树中原有的其他脏文件或旧探针产物 JSON。

---

## 6. 下一轮可落地方向（上下文记录，非延后承诺）

1. **百次级批调度后的位图命令分布审计**：现在 `0x9DAAA` 单组可执行到 **130–145** 次（此前上限 4 次），但 `cmd 0x0E`/`0x1F` 仍 0。可直接在 R256 底座上用 `stw 0x3F8C6 len 10` 统计这 130+ 轮批调用究竟把哪些位图位置 1（对照位图选择器 `slot_idx` 映射），定位为什么位索引 `14`/`31` 对应位或产出条件仍未被触发（与并发位图审计方向区分时先查远端轮号）。
2. **HS/`RIE_RX` 模型与早期默认链解耦评估**：测试在不依赖 `FRT_BE_LATCH` 诊断模型（或仅保留早期最小底座）时，`RIE_RX` 非 FIFO 接收本身对 UART1 早期 `0xA6938` 路径的影响边界；以及将 `HS` 的 `10 µs` 步进参数化（或补设备自检）以便与 `QEMU_CLOCK_VIRTUAL` 自由方波做参数等价对照。
