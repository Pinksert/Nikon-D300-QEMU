# R328：FRT 硬件 pending `[0xB1].bit6/bit7` 与 vec 0x3E 双回调槽派发对照（P1 §一.1）

- **日期**：2027-01-02
- **对应探针**：[`qemu-fr/tools/probe_r328_frt_latch_vec3e_dual_slot_dispatch.py`](../../qemu-fr/tools/probe_r328_frt_latch_vec3e_dual_slot_dispatch.py)
- **工件 JSON**：[`artifacts/r328_frt_latch_vec3e_dual_slot_dispatch/r328_frt_latch_vec3e_dual_slot_dispatch.json`](artifacts/r328_frt_latch_vec3e_dual_slot_dispatch/r328_frt_latch_vec3e_dual_slot_dispatch.json)
- **断言结果**：**11 PASS / 0 FAIL**（静态/纯函数 5 + 动态 6）
- **取证性质**：**纯只读**（零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入；仅使用既有默认关 `D300_A_FRT_BE*`/`D300_A_SER560` 模型旋钮、`reglog-on-pc` 与 `stw` 只读监视）。P1 §一.1 仍 **OPEN**，不宣称 A↔B 自然打通。

---

## 1. 选点与要回答的问题

R327 在未启用 `D300_A_FRT_BE` 的 clean 对照中看到 `[0x3F0E0]` 已由 `0xAF462` 写入 `0x000AE08A` 22 次，但 vec 0x3E ISR `0x8129C=0`，据此称“自然缺口收敛到 vec 0x3E IRQ 事件本身与 `[0xB1].bit6/bit4` 外部门控”。该表述与 R238/R239 已有结论存在冲突：

- R238 已把 `[0xB1].bit6/bit7` 落定为 FRT 比较通道 A（`0xA8`）/通道 B（`0xAA`）的**硬件匹配 pending**，不是无模型的外部锁存位；
- R239 已在默认关 `D300_A_FRT_BE_LATCH` 下实现 `b1` pending 置位与 vec 0x3E 请求，并测到 Task1 越过 G6 推进到 `0x8C79C`；
- R327 探针全文 0 次出现 `D300_A_FRT_BE`，其 `0x8129C=0` 实际是 FRT 模型关闭的阴性对照。

本轮用同一底座做 **FRT 关 / FRT legacy / FRT latch** 三相对照，直接跟踪 `[0xB1]` 写入与 vec 0x3E 两段门控/两个槽的调用目标，回答：双槽是否在 latch 模型下都被真实派发、`0xB1.bit6/bit7` 是否确由模型硬件 pending 产生、R327 的缺口表述应如何更正。

---

## 2. 静态与纯函数核验（S1–S5）

### S1：C 模型契约

- `qemu-fr/hw/fr/nikon_d300.c`：仅在 `D300_A_FRT_BE` 主开关内读取默认关的 `D300_A_FRT_BE_LATCH`，并在 latch 分支注册 `0xA8` 与 `0xB1` 两个额外 MMIO 窗口（`D300_A_FRT_BE_CMP_A 0x0000A8`、`D300_A_FRT_BE_B1 0x0000B1`）。
- `qemu-fr/hw/fr/d300_a_frt_be.c`：latch 模式下
  - `ma = (b1 & 0x10) && cnt == cmp_a` → `b1 |= 0x40`（通道 A pending）；
  - `mb = (b1 & 0x20) && cnt == cmp` → `b1 |= 0x80`（通道 B pending）；
  - `ma || mb` 时请求 vec 0x3E；legacy 分支不含任何 `d->b1 |=`，仅保留原单次裸 IRQ 行为。

### S2：vec 0x3E ISR 的应答与双槽

`0x8129C` 反汇编确认两半段各自“消费本通道 pending 后再派发”：

- Half A：`0x812A6 ldi #0x3F0E0,r4` → `0x812B2 btsth #0x4,r0` / `0x812BA btsth #0x1,r0` 双门 → `0x812C2 bandh #0xb,r0` 清 bit6 → `0x812C4 ld r4,r0` → `0x812CC call r0`；
- Half B：`0x812AA ldi #0x3F0E4,r8` → `0x812D6 btsth #0x8,r0` / `0x812DE btsth #0x2,r0` 双门 → `0x812E6 bandh #0x7,r0` 清 bit7 → `0x812E8 ld r8,r0` → `0x812F0 call r0`。

### S3–S4：纯函数与反事实

- `latch_pending(b1,cnt,cmpA,cmpB)` 五组输入返回五种结果：仅 B 使能置 bit7→`0xA2` 且 `irq=True`；仅 A 使能置 bit6→`0x51`；双使能同时匹配→`0xF3`；仅 bit0 无使能→`0x01` 且 `irq=False`；`cnt=0x0100` 与 `cmpB=0x2100` 不因低 13 位别名误匹配→`0x22` 且 `irq=False`。
- `vec3e_dispatch(b1)`：`0x00→[]`、`0x50→['slot_e0']` 清 bit6 后 `0x10`、`0xA0→['slot_e4']` 清 bit7 后 `0x20`、`0xF0→['slot_e0','slot_e4']` 后 `0x30`；仅 pending 无使能 `0x40/0xC0` 不派发，随输入变化而非恒真。

### S5：R327 对照配置审计

R327 探针全文 0 次出现 `D300_A_FRT_BE`，其 A/B 基础 watch 字典也不含该键。因此 R327 D1 的 `0x8129C=0` 只能说明“关闭 FRT 模型时没有 vec 0x3E 事件”，不能推出“vec 0x3E IRQ 不可达”或“`[0xB1].bit6` 仍是无模型外部门控”。

---

## 3. 动态只读对照（40 s × 6，`phase=spi`、`error=None`）

共同底座：A `D300_A_D582=1`、`D300_A_DMA208=1`、`D300_A_DMA208_DELAY_US=20000`、`D300_A_SER560=1`（LOG/DELAY 200）；B 去掉 `D300_TIMER_TICK`/`D300_CF` 并加 `D300_B_TICK48=1`；仅切换 FRT 旋钮，另加只读 reglog 与 `stw`（地址 `0xB1`）或 4 字节 watch。

| 组 | FRT 配置 | `b_count` | vec 日志 | ISR/槽 PC 计数 | `[0xB1]` old / new 值集合 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| D0 | 关 | 395 | latch 0 / legacy 0 | `0x8129C=0`、`0x812CC=0`、`0xA7FC8=0` | old `{0,0x20,0x22,0x32,0x33}`；new `{0x20,0x22,0x32,0x33}` | 无 FRT 模型则无 pending；复现 R327 D1 条件 |
| D1 | `FRT_BE=1` legacy | 395 | latch 0 / legacy 1 | `0x8129C=1`、`0x812CC=0`、`0x812F0=0` | 同上，均不含 bit6/bit7 | legacy 只发单次裸 IRQ、不置 pending，两段双门均挡 |
| D2 | `FRT_BE=1` + `LATCH=1` | 442 | latch 5 / legacy 0 | `0x8129C=5`、`0x812CC=2`、`0x812F0=3` | old 含 `0x51`（bit6）与 `0xA2`（bit7）；new 均无 bit6/bit7 | 两槽都被 ISR 派发；Half A 首调用 r0=`0xAE08A`，Half B 读槽值 `{0xA92E8,0xA95F2,0xA9616}` |
| D3 | latch 门控/应答 | 442 | latch 5 / legacy 0 | `0x812B2=5`、`0x812C2=2`、`0x812E6=3` | old 含 bit6/bit7；三 PC 的 r0 均为 `0xB1` | 两段 `bandh` 消费的是 FRT 硬件 pending |
| D4 | latch，watch `[0x3F0E0]` len4 | 449 | latch 5 / legacy 0 | `0x812CC=2`、`0xAF462=2`、`0xAF49C=2` | 未开 stw | 5 条完整字事件：`0xAE08A` 2 条、0 值 3 条；写者 `{0x80518,0xAF462,0xAF49C}`；Half A 调用目标为已安装的 `0xAE08A` |
| D5 | latch，watch `[0x3F0E4]` len4 | 442 | latch 5 / legacy 0 | `0x812F0=3`、`0xA92E8=1`、`0xA9616=1` | 未开 stw | 8 条完整字事件：`0xA92E8` 1 条、`0xA9616` 2 条、0 值 4 条；读槽 r0=`{0xA92E8,0xA95F2,0xA9616}`；`0xA92E8`/`0xA9616` 回调体各执行 1 次 |

---

## 4. 结论、更正与边界

1. **R327 表述更正**：R327 D1 的 `0x8129C=0` 是 `D300_A_FRT_BE` 关闭的阴性对照，并非 vec 0x3E IRQ 不可达或回调槽未安装；在既有 legacy 模型下 vec 0x3E 可进入 1 次但缺 pending，在既有 latch 模型下 FRT chA/chB 比较匹配生成 `[0xB1].bit6/bit7`（`0x40`/`0x80`）pending，双槽均被自然派发。
2. **双槽目标闭合**：Half A 的 `0x812CC call` 真实调用 `[0x3F0E0]=0xAE08A`；Half B 的 `0x812F0 call` 依次读 `[0x3F0E4]` 的 `0xA92E8`、`0xA95F2`、`0xA9616`，且 `0xA92E8`/`0xA9616` 两个回调体均执行。与 R239 的 Task1 G6→`0x8C79C` 推进互洽。
3. **边界保持**：`D300_A_FRT_BE_LATCH` 仍是默认关诊断旋钮，使用假定 1000 us 周期；真机 FRT 计数时钟/分频/周期精度与 KI#191 的 `0x68000110` 频率仍未校准。本轮不宣称自然硬件路径或 A↔B IPC 已打通，P1 §一.1 仍 `[OPEN]`；`[0xB1].bit6` 子项应从“外部锁存真机源”改为“FRT 硬件 pending 已由默认关 latch 模型实现，剩余为真机时钟/周期边界”。
4. 静态只覆盖所列 C/H 与指令锚点；动态仅 6 个 40 s 只读窗口，阈值断言使用 `>=` 以容忍调度抖动。

---

## 5. 验证与复现

```bash
python3 -u qemu-fr/tools/probe_r328_frt_latch_vec3e_dual_slot_dispatch.py
```

- R328 探针：**11 PASS / 0 FAIL**（artifact 同步生成）。
- 快速验证继承本轮零 C/H 改动后的同一二进制：`d300_ab_bridge.py --spi-selftest` **30/30 PASS**、`--spi-duplex` 默认 **PASS**、`probe_acpu_uarts.py` **7/7 PASS**。
- `audit_assertions.py qemu-fr/tools`：495 个探针文件 **0 FAIL / 76 条既有 WARN**；`audit_boundaries.py`：`source_sites=2691/env_total=696/device_vars=322/undocumented_device=32`；`audit_docs.py` 文档相对链接检查 `files=676 relative_links=2532 broken=0`。
