# Round 171（P2 §4）：ICR 挂起重仲裁纯函数化、默认关日志/实机自检与陈旧边界修正

## 1. 选点与一手依据

- 驱动条目：`KNOWN_ISSUES.md` §一.1 的 P2 §4「FCR/FSR/BSM/ICR 剩余边界」；该节长期保留一句陈旧表述“ICR 改写时不对已挂起请求重仲裁”，但 R89 后 `qemu-fr/hw/fr/d300_icr.c` 的 `d300_icr_write()` 实际已对挂起请求更新级别并 `fr_irq_recheck()`，缺少独立可复现核验与可观测输出。
- 一手规格：`docs/d300-open-source-references.md` §1 第一梯队 Infineon/Cypress FR60/MB91460 Interrupts（AN205263）§2.1.1.1 / §2.3 Table 1「外设中断级别由对应 ICRxx 决定，16 最高可编程级、16..30 使能、31 禁用」、Table 7「写入 `<16` 被钳到 `16`」以及固件自然 ICR 写入值。
- 本轮不改变默认路径：新增开关全部默认关，且默认关闭时设备初始化、写路径与既有日志逐字节不变。

## 2. 设备模型改动（`qemu-fr/hw/fr/d300_icr.c`）

1. **纯函数重仲裁决策**：新增 `d300_icr_rearb_action(bool pending, uint8_t stored)` 与 `D300IcrRearbAction`（`NONE`/`UPDATE`/`CANCEL`）：
   - `pending=1` 且新级别使能 → `UPDATE`：写 `env->irq_lvl[vec] = lvl` 并 `fr_irq_recheck(env)`；
   - `pending=1` 且新级别禁用（31）→ `CANCEL`：`fr_cancel_irq(env, vec)`；
   - `pending=0` → `NONE`：不再无条件调用 `fr_cancel_irq`（旧写法在 `lvl==31` 时即使未挂起也调用）。
2. **默认关观测/自检开关**（均须同时开启 `D300_ICR=1` 与 `D300_ICU_ICR_LEVELS=1`）：
   - `D300_ICU_ICR_REARB_LOG=1`：实际发生挂起重仲裁时输出 `FR-ICU: REARB ICRnn(0x...) vec=0x.. new=0x.. level=.. action=update|cancel.. pending=1 updates=.. cancels=..`；累计计数 `rearb_updates` / `rearb_cancels` 随设备 reset 清零。
   - `D300_ICU_ICR_REARB_SELFTEST=1`：
     - 在 `d300_add_icr()`（CPU 绑定前）重放 5 条纯函数矩阵：`pending_enabled_update`、`pending_disable_cancel`、`idle_enabled_none`、`idle_disable_none`、`pending_clamp_update`，逐行输出 `FR-ICU-REARB-TEST: ... PASS|FAIL`；
     - 在 `d300_icr_set_cpu()`（CPU 绑定后）调用 `d300_icr_rearb_selftest_live()`，经真实 `d300_icr_write()` 验证 4 条 live 样例：
       1. 挂起 vec `0x18` 写 ICR08=`0x1A` → `irq_lvl` 26、`updates+1`；
       2. 挂起写 `0x1F` → `irq_pend[0x18]=0`、`cancels+1`；
       3. 未挂起写 `0x17` → `irq_lvl` 保持 26、计数不变；
       4. 挂起写 `0x0F` 钳位到 `0x10` → `irq_lvl` 16、`updates` 再加 1。
     - 整个 live 自检保存并恢复 `regs[0x08]`、`irq_pend[0x18]`、`irq_lvl[0x18]`、`irq_pending`、`cs->interrupt_request`、`cs->exit_request`、`cs->neg.icount_decr.u32` 以及两个重仲裁计数，保证启动前客户机状态无残留。
3. **文档同步**：`qemu-fr/docs/device-env-vars.md` 与 `.en.md` 的 `D300_ICU_ICR_LEVELS=1` 条目补充两个开关说明与 `results/analysis/r171_icr_pending_rearb.md` 指引；`KNOWN_ISSUES.md` 删除已过时的“不对已挂起请求重仲裁”表述并记录本轮边界收敛。

## 3. 探针与结果（`qemu-fr/tools/probe_r171_icr_pending_rearb.py`）

**16 PASS / 0 FAIL**（静态 6 + 动态 9 + 汇总 1），工件：`results/analysis/artifacts/r171_icr_pending_rearb/r171_icr_pending_rearb.json`。

- **静态**：C 锚点、旧无条件 cancel 分支已被 pending 感知 action 取代、live 保存/恢复字段齐全、中英文 env 文档同步、Python 独立 oracle 5 条矩阵一致且覆盖 `update`/`cancel`/`none` 三类。
- **真实 QEMU 对照**：
  - `d300-a` + `D300_ICR=1 D300_ICU_ICR_LEVELS=1 D300_ICU_ICR_REARB_SELFTEST=1 D300_ICU_ICR_REARB_LOG=1`：`FR-ICU-REARB-TEST` 5 条逐字段等于独立 oracle 且全 PASS；`FR-ICU-REARB-LIVE` 4 条状态值精确匹配（`stored=0x1a/lvl=26`、`pend=0/cancels=1`、`idle no-change`、`stored=0x10/lvl=16`）；`FR-ICU: REARB` 首三条为 `update→cancel→update` 且 `pending=1`，ICR08 写序列前四项为 `1a,1f,17,0f`；live 自检后客户机启动仍正常写 ICR（≥10 条）且 0 条 FAIL。
  - `d300-b` 同样重放 5 + 4 条自检、全 PASS。
  - 反事实 A：仅 `D300_ICR=1 + D300_ICU_ICR_REARB_SELFTEST/LOG=1` 而未开 `D300_ICU_ICR_LEVELS=1` → 0 条 REARB-TEST / LIVE / REARB 日志（证明受 LEVELS 门控）。
  - 反事实 B：仅 `D300_ICR=1 + LEVELS + LOG`（不开 SELFTEST）→ 0 条自检输出，正常 ICR 写仍保留 ≥10 条。
  - 反事实 C：默认全关（未开 `D300_ICR`）→ 0 条 `FR-ICR` / `FR-ICU-REARB` 输出。
  - 回归：既有 `D300_ICU_ICR_LEVELS_SELFTEST=1` 10/10 PASS 且 0 条 REARB 输出；独立运行 `probe_r75_icu_levels.py` **21/21 PASS**、`probe_r167_dim_alias38.py` **12/12 PASS**。

## 4. 快速验证

- `bash qemu-fr/tools/wsl_build.sh`（ninja `-Werror`）构建 PASS。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**；`--spi-duplex`：PASS（`alive=True phase=spi b_count=56 xfers=25 cmd02_windows=2`）。
- `probe_acpu_uarts.py`：7/7 PASS；`probe_r75_icu_levels.py`：21/21；`probe_r171_icr_pending_rearb.py`：16/16；`probe_r167_dim_alias38.py`：12/12。
- `audit_assertions.py qemu-fr/tools`：PASS（336 个探针文件 0 FAIL / 77 WARN）；`audit_boundaries.py`：env_total=641 / device_vars=269 / undocumented=105（device=32 / tooling=73）；文档相对链接 0 broken。
- 未跑全量 `gate_all.sh`；未提交既有运行产物 JSON 或工作树无关改动。

## 5. 边界与下一步

- 本轮补齐的是 ICR **单模块挂起重仲裁决策与真实写路径**的可复现核验；`D300_A_DIM` 的 IOS[0] 选择位硬件自然来源、ICR/DIM 在真实硅片上的同周期竞争与多中断源优先级耦合仍未建模，`KNOWN_ISSUES.md` §4 保留 `[OPEN]` 并收敛“无重仲裁”旧边界。
- 实机 live 自检是显式诊断环境变量下的受控状态写入（启动前保存/恢复 CPU+ICR 状态），不构成对客户机自然触发事件的伪造；默认路径零改动、零回归。