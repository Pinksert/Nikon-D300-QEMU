# Round 254：INT2 两阶段回调的 `P62` 相反相位门控、默认关独立 P6 定时器 `D300_A_EXTINT_DRV_P6_HALF_US` 与 `0x8E87E` 被服务但 `0x8E91A`/`0x8E954` 不可达闭环

- **探针**：[`qemu-fr/tools/probe_r254_extint_p6_gate_and_int2_callback_phase.py`](../../qemu-fr/tools/probe_r254_extint_p6_gate_and_int2_callback_phase.py)
- **结果**：**11 PASS / 0 FAIL**（静态 S1–S4 + 动态 D1–D7；5 组直接 QEMU 设备自检 + 4 组 40 s `d300_ab_bridge` 运行；`audit_assertions.py` **417 文件 0 FAIL / 76 条既有 WARN**，本探针 **0 WARN**）
- **机器可读工件**：[`artifacts/r254_extint_p6_gate_and_int2_callback_phase/r254_extint_p6_gate_and_int2_callback_phase.json`](artifacts/r254_extint_p6_gate_and_int2_callback_phase/r254_extint_p6_gate_and_int2_callback_phase.json)
- **模型改动**：仅 `qemu-fr/hw/fr/d300_extint.c`（新增默认关 `D300_A_EXTINT_DRV_P6_HALF_US` 独立 P6 定时器）与 `qemu-fr/docs/device-env-vars.md` / `.en.md`（登记该开关）。**未修改 `nikon_d300.c`**，未改任何默认开启路径。
- **边界声明**：本轮 P6/P62 波形为**显式默认关诊断模型激励**（`D300_A_EXTINT_P6=0x04` 初始引脚 + 独立 `QEMUTimer`；`D300_A_EXTINT_DRV_MASK=0x0C` 方波），底座仍依赖诊断模型 `D300_A_FRT_BE_LATCH=1` 与外部 UART1 socket 字节（`a_uart1_late_pairs=6`）。未注入客户机 RAM、flag、回调槽或协议帧，未宣称自然打通；**P1 §1 仍 OPEN**。未跑全量 `gate_all.sh`。

---

## 1. 选点与问题闭包

R253 遗留的下一步 ① 是「审计固件对 `INT2`（`vec 0x12`）的 `ENIR0` bit2、`ELVR0` 与槽 `[0x3F024]` 武装/解武装链，查明当前阶段 `ENIR0` bit2 为何从未置 1」。本轮从 A 固件反汇编切入，闭包了 `0x8E60A` 配置函数、`0x8E780` INT2 五步配置序列与两段 `vec 0x12` 回调（`0x8E87E` → `0x8E91A`，`vec 0x12` 槽指向包装器 `0x80A22`），发现**同一 GPIO 输入引脚 `P62`（`PDR6` bit2，由 `DDR6=0x92` 固定为输入）在三处被以相反相位要求**：

| PC 区间 | 指令锚点 | 对 `P62` 的条件 | 结果 |
| --- | --- | --- | --- |
| `0x8E642..0x8E64E`（`0x8E60A` 配置函数） | `0x8E642 ldi #6`；`0x8E646 btstl #0x4`；`0x8E648 beq`；`0x8E64E call ->0x8E780` | 读 `PDR6` bit2：**`P62=1`** | 调用 `0x8E780` 五步配置 INT2：清 `ENIR0` bit2、写 `ELVR0`（`0x43`）、清 `EIRR0` bit2、装槽 `[0x3F024]=0x8E87E`（`0x8E7B0`/`0x8E7B4`/`0x8E7B8 st`）、置 `ENIR0` bit2；`P62=0` 跳过 |
| `0x8E88C..0x8E916`（第一段回调 `0x8E87E`） | `0x8E88C ldi #6`；`0x8E890 btstl #0x4`；`0x8E892 bne ->0x8E916` | **`P62=1`** | 直接跳到共享出口 `0x8E916 leave; ret` 提前返回：既不清 `ENIR0` bit2，也不装下一槽 |
| `0x8E8A4..0x8E8FC`（`P62=0` 支路） | `0x8E8A8 bandl #0xB`；`0x8E8DA ldi #0x43`；`0x8E8E0 #0xCF`；`0x8E8E6 #0x20`；`0x8E8F4 #0x8E91A`；`0x8E8FC st` | **`P62=0`** | 清 `ENIR0` bit2、将 `ELVR0` 改为上升沿配置、置 `[0x3F7C9]` 位并递增 `[0x3FF8C]`、装槽 `[0x3F024]=0x8E91A` |
| `0x8E91E..0x8E954`（第二段回调 `0x8E91A`） | `0x8E91E ldi #6`；`0x8E922 btstl #0x4`；`0x8E924 beq ->0x8E956`；`0x8E93E #0x3F024`；`0x8E944 #0x3F074`；`0x8E954 int #0x40` | **`P62=1`** | 清 `ENIR0` bit2、清槽 `[0x3F024]` 与 `[0x3F074]`，执行 `set_flg(7,0x2000)`（`0x8E954`） |

`0x8E60A` 末尾 `0x8E666 #0xE000` / `0x8E670 wai_flg` 等待的 `flag7 0xE000 = 0x2000|0x4000|0x8000` 正好由三条回调分别提供：

- `0x8E91A`（本条第二段回调）→ `flag7 0x2000`；
- `0x8E9CA`（槽 `[0x3F054]`，`vec 0x1E`）在 `0x8EA10` 清 `ENIR0` bit2 并经 `0x8EA22/0x8EA24` `set_flg(7,0x4000)`；
- `0x8E958`（槽 `[0x3F074]`，`vec 0x23` UART1 RX 回调）读 UART1 `[0x80]` 并按分支置 `flag7 0x8000`，末尾 `0x8E9C2/0x8E9C6` 重新置 `ENIR0` bit2。

因此仅靠常值 `P62` 无法同时满足「配置需 1、第一段回调换槽需 0、第二段回调置 flag 需 1」。这正面解释了 R253 的一个疑点：R253 把 `DRV_MASK` 设为 `0x0C` 后 INT2 引脚确实翻转，但 `P62` 初值 0 使 `0x8E60A` 跳过 `0x8E780`，`ENIR0` bit2 从未置 1，故 `vec 0x12`/`0x8E954` 全 0。R254 需要把 `P62` 从 `INT` 引脚同步翻转中解耦出来独立控制。

---

## 2. 模型实现与构建验证（`d300_extint.c`）

### 2.1 新增开关（默认关）

| 变量 | 默认值 | 语义 |
| --- | --- | --- |
| `D300_A_EXTINT_DRV_P6_HALF_US` | `0`（关，沿用 R253 同步翻转） | 须配 `D300_A_EXTINT=1`、`D300_A_EXTINT_DRV=1` 且 `D300_A_EXTINT_DRV_P6_MASK != 0`；`>0` 时创建独立 `QEMUTimer`，按该半周期（钳位 `1..1000000` µs）只翻转 `ext_pins6` 中 `P6_MASK` 选中的位 |

关键实现契约（探针 S1 静态核验全部通过）：

- 新增 `d300_extint_drv_p6_tick_cb()`：仅翻转 `s->ext_pins6`（经 `d300_extint_drv_next_pins(s->ext_pins6, s->init_pins6, s->drv_p6_mask)`），**不含 `fr_request_irq`/`fr_cancel_irq`、不触碰 `int_pins`**；日志 `FR-EXTINT-DRV-P6: toggle=%llu ext_pins6=0x%02x pdr6=0x%02x`（前 5 次与每 500 次）；受 `drv_on`/`drv_p6_timer`/`drv_max` 门控并按半周期重调度。
- 原 `d300_extint_drv_tick_cb()` 的同步 P6 翻转增加 `s->drv_p6_timer == NULL` 守卫，保证默认 `P6_HALF_US=0` 路径逐字节不变。
- `d300_extint_drv_schedule_initial()` 重置 `drv_p6_toggles=0` 并调度独立 P6 timer 首次翻转于 `now + drv_start_ns + drv_p6_half_ns`；`d300_extint_reset()` 先 `timer_del(drv_timer)`、再 `timer_del(drv_p6_timer)`、重置寄存器并重调度。
- `d300_add_extint()` 中 P6 独立 timer **只在 `DRV` 使能且 `p6_half_us > 0 && drv_p6_mask != 0` 时创建**，上限钳位 1,000,000 µs；保留自检先于定时器创建的顺序（17 项 SELFTEST 不受异步翻转干扰）；启动行 `FR-EXTINT-DRV: start ...` 保持原格式/位置，其后若 `drv_p6_timer != NULL` 才追加 `FR-EXTINT-DRV: p6_half_us=%llu independent=1`。
- 构建：`bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过，产物 `qemu-system-fr` 正常；默认 `D300_A_EXTINT` 未开时不创建任何 `MemoryRegion`/timer。

### 2.2 纯函数与真值表核验（静态 S4 全过）

1. `drv_next_pins(cur, init, mask) = ((cur ^ mask) & mask) | (init & ~mask)`：9 组掩码 × 256 个 `cur` × 24 个 `init` 共 **55,296 向量**与逐位参考实现比对，**0 失配**，掩码外位恒等于 `init`。
2. `pdr_view(latch, ddr, ext_pins) = (latch & ddr) | (ext_pins & ~ddr)`：`latch` 步长 3 × 256 个 `ddr` × 5 个引脚值共 **110,080 向量**，**0 失配**；`DDR6.bit2=0` 时 `P62` 恒等于外部引脚 bit2。
3. `int2_paths(pdr6)` 256 值真值表只有 2 种签名（128 个 `P62=1`、128 个 `P62=0`）：
   - `P62=1`：`cfg_calls_8e780=1`、`cb_8e87e_early_ret_8e916=1`、`cb_8e87e_install_8e91a=0`、`cb_8e91a_sets_flg_2000=1`；
   - `P62=0`：`cfg_calls_8e780=0`、`cb_8e87e_early_ret_8e916=0`、`cb_8e87e_install_8e91a=1`、`cb_8e91a_sets_flg_2000=0`。
   两种签名互斥，非恒真用例全覆盖。
4. 独立 P6 定时器翻转序列（`init_pins6=0`, `mask=0x04`, 6 次）为 `[0x04, 0x00, 0x04, 0x00, 0x04, 0x00]`；启动态 `PDR6` 在外部 `P6=0x00/0x04` 下读回 `0x02/0x06`；钳位边界 `0→0, 250→250, 1000000→1000000, 1000001→1000000, 0xFFFFFFFF→1000000` 全过。

静态 S3 同时核对 A 固件的 13 项指令锚点（含 `0x8E60A`、`0x8E780`、`0x8E87E`、`0x8E91A`、`0x8E958`、`0x8E9CA` 与 `vec 0x12→0x80A22`）全部匹配。

---

## 3. 设备自检与默认关零回归（动态 D1–D3）

五组直接 QEMU `-M d300-a` 运行（不开/开不同开关）均输出 **17/17 `FR-EXTINT-TEST` PASS**，且所有 `FR-EXTINT-DRV` 行都严格位于 `FR-EXTINT-TEST: RESULT PASS` 行之后：

| 组 | 开关摘要 | 日志行数 | 驱动行 | `FR-EXTINT-DRV-P6` 行 |
| --- | --- | --- | --- | --- |
| `direct_default` | 仅 `EXTINT=1, SELFTEST=1` | 20 | 0 | 0 |
| `direct_sync_p6` | `DRV=1, HALF_US=500, P6_MASK=0x04`（无 `P6_HALF_US`，旧同步模式） | 60 | 6 | 0 |
| `direct_indep_mask0` | 同上 + `P6_HALF_US=250`，但 `P6_MASK=0` | 56 | 6 | 0 |
| `direct_indep_p6` | `DRV=1, HALF_US=1000, P6_MASK=0x04, P6_HALF_US=250, MAX=12` | 68 | 12 | 5 |
| `direct_indep_clamp` | 同上 + `P6_HALF_US=2000000, MAX=4` | 55 | 7 | 1 |

- 同步模式 `FR-EXTINT-DRV: edge=` 的 `ext_pins6` 随边缘 `0x04/0x00` 交替、**无** `p6_half_us=` 独立行、**无** P6 翻转行；`P6_MASK=0` 时即使给出 `P6_HALF_US=250` 也不创建独立 timer；独立模式输出 `FR-EXTINT-DRV: p6_half_us=250 independent=1`（钳位组为 `p6_half_us=1000000 independent=1`），直接自检启动态 `DDR6=0`，`FR-EXTINT-DRV-P6` 前 5 条为 `toggle=1..5`，`ext_pins6/pdr6` 在 `0x04/0x00` 间交替；与 Python `drv_next_pins`/`pdr_view` 逐沿重放 **0 失配**。
- 既有 R253 探针（`probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation.py`）在新代码上回归仍 **14/14 PASS**（其断言为存在性/比例/守恒口径，容忍不同主机负载下的步数差异），确认默认路径零回归。

---

## 4. 动态 40 s bridge 对照：P62 门控必需、独立 P6 把链路推进到 `0x8E87E` 被服务

底座沿用 R243/R253：`D300_A_FRT_BE_LATCH=1` + 外部 UART1 晚期字节（`a_uart1_late_pairs=6`），关掉 `D300_A_UART3_TX_IRQ=0` 与 `D300_A_TICK2=0` 两个 `vec 0x13` 定时器替身；`D300_A_EXTINT=1`、`D300_A_EXTINT_DRV=1`、`DRV_MASK=0x0C`（同时翻转 INT2/INT3 外部引脚）、`DRV_HALF_US=200`。三组实验组额外 `P6_MASK=0x04`、初始外部 `D300_A_EXTINT_P6=0x04`（启动第一秒 `P62=1`）、`P6_HALF_US=1000000`（1 s 半周期，独立于 200 µs INT 引脚方波）。每 CPU 每运行最多 3 个 `reglog` PC，同参数分三组采样：

| 观测项 | `p62_off_cf`（`P6_MASK=0`） | `p62_indep_cfg` | `p62_indep_branch` | `p62_indep_late` |
| --- | --- | --- | --- | --- |
| `P6_MASK` / `P6_HALF_US` | 0 / 无独立行 | `0x04` / `1000000` | `0x04` / `1000000` | `0x04` / `1000000` |
| B 执行进度 `b_count` | 724 | 684 | 687 | 456 |
| `vec 0x12` 受理数 | **0** | **1** | **3** | **1** |
| `vec 0x13` 受理数 | 614 | 582 | 583 | 345 |
| `vec 0x1E` / `vec 0x23` / `vec 0x24` | 79 / 11 / 621 | 59 / 11 / 587 | 83 / 11 / 588 | 11 / 7 / 350 |
| `0x8E60A` 执行数 | 7 | 7 | 未采 | 未采 |
| `0x8E780` 执行数 | **0** | **4** | 未采 | 未采 |
| `0x8E87E` 执行数 | **0** | **1** | 未采 | 未采 |
| `0x8E88C` / `0x8E916` / `0x8E8A8` | 未采 | 未采 | **3 / 3 / 0** | 未采 |
| `0x8E91A` / `0x8E954` / `0x8E958` | 未采 | 未采 | 未采 | **0 / 0 / 0** |
| 独立行 `FR-EXTINT-DRV: p6_half_us=... independent=1` | 无 | 有 | 有 | 有 |
| `FR-EXTINT-DRV-P6` 日志条数（前 5） | 0 | 5 | 5 | 5 |

结论：

1. **P62 门控必需（反事实非恒真）**：`p62_off_cf` 中 `0x8E60A` 实际进入 7 次且 `vec 0x13` 受理 614 次，但 `P62` 无翻转（`P6_MASK=0`，无独立 timer）→ `0x8E780`、`0x8E87E`、`vec 0x12` 全部严格为 **0**。这与 R253 D6 的通道门控结论一致：仅翻转 INT2 引脚不足以让 `ENIR0` bit2 置位，必须先由 `P62=1` 通过 `0x8E60A` 调用 `0x8E780` 配置。
2. **独立 P6 模型把配置与第一段回调打通**：`p62_indep_cfg` 中 `0x8E60A=7`、`0x8E780=4`、`0x8E87E=1`、`vec 0x12` 受理 1 次；日志输出 `FR-EXTINT-DRV: p6_half_us=1000000 independent=1`，前 5 条 `FR-EXTINT-DRV-P6` 为 `toggle=1 ext_pins6=0x00 pdr6=0x00`、`toggle=2 0x04/0x04` 交替（因初始 `P6=0x04` 首次翻转归 0）。
3. **第一段回调实际到达 `P62=1` 提前返回支路**：同参数 `p62_indep_branch` 中 `vec 0x12` 受理 3 次、`0x8E88C=3`、`0x8E916=3`（共享出口逐一对应）、`0x8E8A8=0`，即 3 次 `0x8E87E` 都读得 `P62=1` 并于 `0x8E892 bne ->0x8E916` 提前返回，未清 `ENIR0` bit2，也未执行 `0x8E8F4` 装槽 `0x8E91A`。探针 D6 按实际相位记录 `branch_tag=early_p62_1_only`（此前探索性相位也观察到过 `0x8E8A8>0` 即 `P62=0` 清 ENIR/装槽的路径，故探针不把单一相位写死为恒真契约）。
4. **`0x8E91A`/`0x8E954` 仍未推进**：同参数 `p62_indep_late` 中 `vec 0x12` 已受理 1 次，但 `0x8E91A`、`0x8E954` 与 UART1 RX 回调 `0x8E958` 全部严格为 **0**。静态闭包显示：若第一段回调走 `P62=0` 分支，它会同时清 `ENIR0` bit2 并安装 `[0x3F024]=0x8E91A`；要让第二段回调运行，必须在不覆盖 `[0x3F024]` 的前提下重新置 `ENIR0` bit2。当前闭包中：
   - `0x8E780` 会置 `ENIR0` bit2，但也把槽重写回 `0x8E87E`；
   - `0x8E9CA` 只清 `ENIR0` bit2 并置 `flag7 0x4000`；
   - `0x8E958`（`0x8E9C2/0x8E9C6`）会重开 `ENIR0` bit2 且不改 `[0x3F024]`，是本模型下第二段回调唯一候选重开源，但本轮动态 `0x8E958=0`（尽管 `vec 0x23` 受理 7–11 次，均为其他槽/早期路径，未落到 `0x8E958`），故 `0x8E91A` 始终未被调用、`set_flg(7,0x2000)`（`0x8E954`）未产生。
5. 因此本轮准确结论是：**独立 P6 定时器模型成功把 `P62`/`INT2` 链路从 0 推进到 `0x8E780` 配置、`vec 0x12` 受理与 `0x8E87E` 被服务；但第二段回调 `0x8E91A` 及其 `flag7 0x2000` 写者 `0x8E954` 在 40 s 内不可达，根因指向槽 `[0x3F024]=0x8E91A` 保持期间缺少不覆盖该槽的 `ENIR0` bit2 重开事件（候选 UART1 RX 回调 `0x8E958` 未执行）**。这仍是默认关诊断激励下的模型边界，不是自然打通。

---

## 5. 验证与后续

- **构建**：`bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过。
- **快速回归**：`d300_ab_bridge.py --spi-selftest` **30/30 PASS**；`--spi-duplex` 默认 **PASS**；`probe_acpu_uarts.py` **7/7 PASS**；`probe_r72_bsm.py` **16 PASS**；`probe_r245_uart1_sync_sck_fbyte.py` **14/14 PASS**；`probe_r248_bsm_change_restore_conform.py` **22 PASS**；`probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation.py` **14/14 PASS**（新默认关路径零回归）。
- **审计**：`audit_assertions.py qemu-fr/tools` **417 文件 0 FAIL / 76 条既有 WARN**（本探针 0 WARN）；`audit_boundaries.py` `env_total=691` / `device_vars=317` / `undocumented_device=32` / `undocumented=98` / `undocumented_tooling=66`（新增开关已双语登记）；`audit_docs.py` 文档相对链接 **0 broken**（含本报告后复跑）。**未跑全量 `gate_all.sh`**。
- **后续可落地方向**：① 审计 `0x8E958`（槽 `[0x3F074]` / `vec 0x23`）的安装与调用条件，或在 `P62=0` 回调清 `ENIR0` 后由模型/诊断相位提供不覆盖 `[0x3F024]` 的 `ENIR0` bit2 重开，验证 `0x8E91A` → `0x8E954 set_flg(7,0x2000)` 与 Task 4 `0x8EB7A wai_flg(7,0x2000,2)` 唤醒链；② 继续审计位图非 `0x9DAAA` 体系生产者写点 `0x9DB90`/`0x9DC8A`/`0xA0E84` 的上层调用者；③ 探索用 `QEMU_CLOCK_VIRTUAL`/定时基准让 P62 相位与固件执行解耦得可重复（当前 P62 相位依赖主机执行速度与实时定时器的相对时序）。
