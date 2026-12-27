# Round 75 — FR60 ICR ↔ `fr_request_irq` 动态中断级别联动

> 2026-12-28 · 单智能体串行 · 默认关、零回归
> 一手依据：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon **AN205263「F²MC-FR, MB91460, Interrupts」** §2.1.1.1 / §2.3 Table 1 / §3.1–3.3，配合 MB91460 Ch.24 §4.1 / MB91470/480 Ch.6 / AN205263 §2.5.3 Table 7（Round 73 已落地）。

## 1. 缺口与一手规格

Round 73 落地了 `0x440..0x47F` ICR00–ICR63 寄存器级观测/钳位模型，但在 [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) 中如实保留「不接管 `fr_request_irq` 仲裁（各设备中断级别仍按既有硬编码，ICR 与设备实际请求级别未建立动态联动）」缺口。

AN205263 给出直接的一手规格：

- §2.1.1.1 *Peripheral Interrupts*：「Interrupt level of peripheral interrupts is configured by ICRxx」；
- §2.3 Table 1 *Interrupt Acceptance and Levels*：User Interrupt **vec 16 onwards**，级别取自对应 ICR，**16 = Highest programmable、30 = Lowest programmable、31 = Disabled**；
- §3.2 / §3.3：软件通过 ICR 设置/读取中断级别，且不可写入 <16 的级别（§2.5.3 Table 7：写 `0x0F`→`0x10`）。

据此，本轮把 ICR 从「只观测」升级为「参与仲裁」：设备经 `fr_request_irq(env, vec, level)` 请求时，凡 vec ∈ [16,79]（ICRnn = vec 16+nn，地址 `0x430+vec`）一律以该向量当前 ICR 级别动态覆盖设备硬编码级别；ICR=0x1F（含复位态）时不锁存该请求；vec<16（异常/陷阱）或 vec>79 的保留向量透传原级别。

## 2. 实现（默认关、零回归）

| 文件 | 改动 |
|---|---|
| `qemu-fr/target/fr/cpu.h` | 新增 `typedef unsigned (*fr_icr_level_fn)(unsigned vec, unsigned level, void *opaque)` 与 `fr_set_icr_level_hook()` 声明 |
| `qemu-fr/target/fr/helper.c` | 新增默认 NULL 的 `fr_icr_level_cb` / `fr_icr_level_opaque` 与 `fr_set_icr_level_hook()`；`fr_request_irq` 仅在钩子非 NULL 时取 `icr_level`，`31` 直接返回不锁存，否则覆盖 `hw_level`；`D300_ICU_LOG=1` 输出 `FR-ICU: vec/sw/icr/enabled|disabled` |
| `qemu-fr/hw/fr/d300_icr.c` | 新增纯函数 `d300_icr_level_for_vec()` 与回调 `d300_icr_level_cb()`；仅当 `D300_ICU_ICR_LEVELS=1` 时注册；`D300_ICU_ICR_LEVELS_SELFTEST=1` 经真实 MMIO 写函数 + 回调重放 10 条样例输出 `FR-ICU-TEST` 后复位 |
| `qemu-fr/hw/fr/nikon_d300.c` | `d300_add_icr(machine)` 同时接入 A/B 两侧（均受 `D300_ICR=1` 门控），使 A 侧 `D300_A_TICK/TICK2` 能自然驱动联动 |
| `qemu-fr/docs/device-env-vars.md(.en.md)` | 同步 `D300_ICU_ICR_LEVELS`、`D300_ICU_LOG`、`D300_ICU_ICR_LEVELS_SELFTEST` 三旋钮 |

默认路径：`fr_icr_level_cb == NULL`，`fr_request_irq` 及 `d300_add_icr` 均不建窗口、不注册钩子，逐字节零改动。

## 3. 确定性探针 `probe_r75_icu_levels.py`（21 PASS / 0 FAIL）

产物：`results/analysis/artifacts/r75_icu_levels/r75_icu_levels.json`。

**静态核验（11 项）**：C 锚点、helper.c 默认关钩子接线、cpu.h 声明、nikon_d300.c A/B 两处接线、中英 env 文档同步、纯函数重放 10 条 AN205263/固件样例 0 失配；反事实覆盖 `sw=0x12` 与 `icr=0x18` 不同、ICR=`0x1F` 禁用、vec 0x07/0x50 透传、`0x0F→0x10` 钳位。

**动态核验（10 项，真实 QEMU 8.2.9）**：

1. `-M d300-b` + 自检：10 条 `FR-ICU-TEST` 经真实 MMIO 写函数 + 联动回调逐条 PASS，`FR-ICU` 启用日志存在；
2. `-M d300-a` + `D300_ICR=1 D300_ICU_ICR_LEVELS=1 D300_ICU_LOG=1 D300_A_TICK=1 D300_A_TICK2=1`：客户机自然写 49 个 ICR 寄存器，tick 设备自然请求 678 次 vec `0x18`/`0x3F`；按日志时序逐行重放 ICR 状态，**每条 `FR-ICU` 的 `icr` 级别与当前 ICR 0 失配**；
   - 复现真实联动：`ICR08(0x448)=0x1A` → vec `0x18` 从 `sw=18` 覆盖为 `icr=26`；`ICR47(0x46F)` 由 `0x1F` 改写 `0x1E` → vec `0x3F` 覆盖为 `icr=30`；
   - 复位态/禁用态自然出现 `icr=31 disabled`（不锁存请求），与使能态并存，非恒真；
3. 反事实：仅开 `D300_ICR=1`（未开 `D300_ICU_ICR_LEVELS`），ICR 仍有 49 次自然写，但 `FR-ICU` 请求 0 条，证明联动钩子确实受环境变量门控；
4. 默认关组 0 条 `FR-ICR` / `FR-ICU` 行（零回归）。

## 4. 快速验证

- `wsl_build.sh -Werror`：全绿；
- `--spi-selftest` **20/20 PASS**、`--spi-duplex` 默认 **PASS**、`probe_acpu_uarts.py` **7/7 PASS**；
- 相关既有探针：`probe_r71_uart_fbyte_trig.py` **13/13**、`probe_r72_bsm.py` **16/16**、`probe_r73_icr.py` **22/22**、`probe_r74_dim.py` **23/23**；
- `audit_assertions.py` **246 探针 0 FAIL / 75 既有 WARN**（新探针 0 WARN）；`audit_boundaries.py` 不增未登记项；文档相对链接 0 broken；
- 按约定普通轮次未跑全量 `gate_all.sh`（75 < 123）。

## 5. 边界（如实记）

- 联动覆盖 `vec 16..79`，vec<16 异常/陷阱与 vec>79 保留向量透传；未做 ICR 与 DIM `IOS[0]` 级别源选择器的交叉仲裁联动（D300_A_DIM 仍自带 ICR23/ICR47 影子）。
- 未引入中断挂起状态与 ICR 动态改写时的重仲裁（仅影响新请求）；未做真机硅级测定，Φ 等真机参数仍为模型旋钮。
