# R329：B 侧行处理状态门 `0x1A2200 → 0x1A2D82 → 0x1A2DE6` 闭合（`u16[row+0x28] > 1` 前置条件）

- **日期**：2027-01-02
- **对应探针**：[`qemu-fr/tools/probe_r329_row_state_de82_gate_closure.py`](../../qemu-fr/tools/probe_r329_row_state_de82_gate_closure.py)
- **工件 JSON**：[`artifacts/r329_row_state_de82_gate_closure/r329_row_state_de82_gate_closure.json`](artifacts/r329_row_state_de82_gate_closure/r329_row_state_de82_gate_closure.json)
- **断言结果**：**8 PASS / 0 FAIL**（静态 3 + 纯函数 2 + 动态 3；全库 `audit_assertions.py` **496 个探针文件 0 FAIL / 76 条既有 WARN**）
- **构建**：`bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过，`Linking target qemu-system-fr` 成功。
- **边界声明**：本轮纯只读取证，**零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入**；动态正例使用的是既有默认关闭 CF/CIS22/空白 FAT32/TIMER_TICK 器件模型组合，**不是无模型自然打通**，也不改变 P1 §一.3 的 `[OPEN]` 状态。

---

## 1. 本轮选点与上下文

R296 已把 R39 遗留的 B 段辅助 DMA 行表填充函数 `0x1A3C6C..0x1A3CBA` 闭合到唯一调用点 `0x1A2218`，并在报告「下一步」中留下两个未闭项：

1. `0x1A2200` 条件门（读取 `row+0x41` 后才决定是否调用 `0x1A2D82`）；
2. `0x1A2D82` 下游调用 `0x1A2DE6` 的路径与入口状态条件。

本轮按该直接建议选择 P1 §一.3 可落地只读子项，闭合 `0x1A2200 → 0x1A2D82 → 0x1A2DE6` 的完整静态/纯函数/动态证据链，并回答：既有 CF 模型组合中 `0x1A2D82` 是否真的到达、为何 `0x1A2DE6` 命中为 0、下一道精确前置门是什么。

---

## 2. 静态闭包（S1–S3）

| 检查 | 关键指令证据 | 结论 |
| --- | --- | --- |
| **S1 入口门 `0x1A2200`** | `0x1A2200 ldub r8,r0` 读取 `[row+0x41]`；`0x1A2204 bne` 非零时跳 `0x1A2214` 跳过；零值时 `0x1A2208 ldi:32 #0x1A2D82,r12`，`0x1A220E call:d r12` | `row+0x41 == 0` 是进入 `0x1A2D82` 的必要条件；非零路径不调用 |
| **S2 状态机 `0x1A2D82`** | `0x1A2D8A call:d` → `0x1A2C86`；`0x1A2D9C #0x3E,r13`→`0x1A2D9E ldub` 读 `[row+0x3E]`；`0x1A2DA0 cmp #1`、`0x1A2DA2 beq → 0x1A2DAC`；不等时 `0x1A2DA4 #0x28,r13`、`0x1A2DA8 sth r8,r0` 写 `u16[row+0x28]=1`；`0x1A2DAC lduh` 读状态，`0x1A2DAE cmp #1`，`0x1A2DB0 ble → 0x1A2DD6`（`0x1A2DD6 ldi #1`、`0x1A2DDA sth` 再写 1）；大于 1 才顺序落到 `0x1A2DB2 call:d → 0x1A2DE6` | `0x1A2DE6` 的精确充要条件（入口已进入 `0x1A2D82` 且 `row+0x3E == 1`）：`u16[row+0x28] > 1`；否则无论原状态是 0、1 还是 `row+0x3E != 1`，都会被归一到 1 |
| **S3 `0x1A2DE6` 非空桩** | `0x1A2DE6 stm1 {r14,r15}`；函数体内可解码到 `#0x1A37C8`（`0x1A37C8` 入口立即 `ret`）、`call:d → 0x1A346C` 两次（`0x1A2DFC`/`0x1A2E0C`）、以及 `#0x1A3CBA` 延迟循环（`0x1A2E4A`） | `0x1A2DE6` 当前 0 命中只能由前置状态门解释，不是空函数或静态不可达死代码 |

对照补充：`0x1A2D82` 内 `0x1A2C86` 真实路径已由 R329 动态在 `0x1A2CF8` 写 `u16[row+0x28]=1` 处观测到一次（见 D1/D2）。

---

## 3. 纯函数真值表（P1–P2）

`pure_gate(b41, b3e, state)` 将 `0x1A2200` 跳门与 `0x1A2D82` 分支压缩为纯函数；对 `b41 ∈ {0,1,0x80,0xFF}`、`b3e ∈ {0,1,2,0xFF}`、`state ∈ {0,1,2,3,0x100,0xFFFF}` 全枚举 96 组：

| 输入 | `call_d82` | `write_state_one_before_read` | `call_de6` | `final_state` |
| --- | --- | --- | --- | --- |
| `b41=0,b3e=1,state=2` | True | False | **True** | 2 |
| `b41=0,b3e=1,state=1` | True | False | False | 1 |
| `b41=0,b3e=2,state=3` | True | True | False | 1 |
| `b41=1,b3e=1,state=3` | False | False | False | None |
| `b41=0,b3e=0,state=0` | True | True | False | 1 |

枚举统计：`call_d82=24`（仅 `b41=0`）、`call_de6=4`（仅 `b41=0 & b3e=1 & state>1`）、`write_state_one_before_read=18`；无任何其他组合误触 `0x1A2DE6`。P2 使用上表 5 组反事实边界验证实现非恒真。

---

## 4. 真实 QEMU 动态对照（D0–D2）

动态均使用只读 `reglog` + `stw`（`stw-addr=0x8420`、`len=0x30`），D1 另用 HMP `pmemsave` 终态读取 row0；不注入任何 RAM/flag/IRQ/帧。

| 组 | 环境与窗口 | 关键命中 / 观测 | 结论 |
| --- | --- | --- | --- |
| **D0** | 默认 B-only 基线 8 s（无 CF/CIS22 模型，无额外 env） | `0x40384` boot 正对照 **1** 次；`0x1A2D82` **0**、`0x1A2DE6` **0**；`stw` 对 `u16[0x8428]` 无写 | 后续正例依赖显式 CF 器件模型组合，非恒真监控 |
| **D1** | 既有默认关 CF 模型组合（`D300_CF=1`+`D300_CF_CIS22=1`+空白 FAT32+`D300_TIMER_TICK=1`）12 s（含 HMP 终态） | `0x1A2200` **1** 次且早于唯一 `0x1A2D82` **1** 次；`0x1A2DE6` **0** 次；`stw` 恰 1 条 `PC=0x1A2CF8 addr=0x8428 size=2 old=0 → new=1`；终态 row0 `[0x8423]=0x98、[0x8425]=0x30、[0x8426]=0x20、u16[0x8428]=1、[0x843E]=1、[0x8441]=0` | 入口门自然放行至 `0x1A2D82`；状态被写 1 而非 >1，故 `0x1A2DE6` 仍不执行 |
| **D2** | 同 CF 组合 10 s 内点 | `0x1A2CF8` 写状态 1 **1** 次且早于 `0x1A2DAC lduh` 读状态 **1** 次；`0x1A2DB2` 调 `0x1A2DE6` **0** 次；`stw` 状态写集合仅 `0x1A2CF8: 0x8428 0→1` | 状态机确实读回 1 并走 `ble` 归一分支；当前无任何写入使状态越过 1 |

D0 的 `0x1A2D82/0x1A2DE6` 双零与 D1/D2 的正例形成严格对照；D1/D2 的 `0x1A2CF8` 写状态、`0x1A2DAC` 读状态和 `0x1A2DB2` 0 命中在同一组合下闭环。

---

## 5. 结论、边界与下一步

- **本轮闭合**：`0x1A2200` 门只检查 `row+0x41==0`；`0x1A2D82` 先调 `0x1A2C86`，随后以 `row+0x3E==1` 为保留条件，以 `u16[row+0x28] > 1` 为 `0x1A2DE6` 的唯一入口；否则统一写回状态 1 并跳过。既有 CF 模型组合中 `0x1A2D82` 已自然到达一次，`0x1A2DE6` 0 命中不是入口门或空桩问题，而是 **`u16[row+0x28]` 当前只被写到 1**。
- **未宣称**：不宣称辅 DMA 硬件通道自然驱动、不宣称行表状态进入完成/重试态；`0x1A2DE6` 内部 `0x1A37C8`（当前立即 `ret`）、`0x1A346C` 与 `0x1A3CBA` 的实际业务效果未在本轮继续展开。
- **下一步可落地 P1 §一.3 子项**：全量定位 `u16[row+0x28]` 的非 1 写者（包括计算地址写、`0x1A2DE6/0x1A346C/0x1A3CBA` 内部间接写与 DMA 行状态源），并核对 `u16[row+0x28]>1` 是否只在错误重试/非零行路径由固件产生；同时继续观察 `0x1A2CF8/0x1A2DDA/0x1A3CB4` 之外的状态写点。

---

## 6. 复现命令与验证值

- 探针：`python3 -u qemu-fr/tools/probe_r329_row_state_de82_gate_closure.py` → **8/8 PASS**（D0 8 s、D1 12 s、D2 10 s 均为 `phase=spi/error=None`，动态总窗口 30 s）。
- 构建：`bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过（退出码 0，`Linking target qemu-system-fr`）。
- 快速回归：`python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest` → **30/30 PASS**；`python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex` → 默认 PASS；`python3 qemu-fr/tools/probe_acpu_uarts.py` → **7/7 PASS**。
- 审计：`audit_assertions.py qemu-fr/tools` → **496 个探针文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` → `source_sites=2691/env_total=696/device_vars=322/undocumented_device=32`；`audit_docs.py` → 0 断链（最终值见当轮汇报）。
- 未跑全量 `gate_all.sh`；P1 §一.3 仍 `[OPEN]`。
