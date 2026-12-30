# Round 164：`D300_A_D582` 日志降噪可观测性开关（默认关 `D300_A_D582_LOG_QUIET=1`）

**探针**：`qemu-fr/tools/probe_r164_d582_log_quiet_observability.py`（静态 2 + 动态 5 + 汇总 1 = **8 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r164_d582_log_quiet_observability/r164_d582_log_quiet_observability.json`（4,648 bytes）
**改动文件**：`qemu-fr/hw/fr/nikon_d300.c`（`D300AD582` 新增 `bool log_quiet`，仅 `timer_cb` 日志受控）、`qemu-fr/docs/device-env-vars.md`、`qemu-fr/docs/device-env-vars.en.md`
**默认关/零回归**：`D300_A_D582_LOG_QUIET` 未设置或为 `0` 时，`log_quiet=false`，仍逐事件打印原 `FR-A-D582` `LOG_UNIMP`；仅当 `D300_A_D582=1` 且 `D300_A_D582_LOG_QUIET=1` 时跳过该日志。未改触发/定时器/IRQ/寄存器语义，未改默认 env，无 RAM poke。

## §1 背景与改动

R163 已确认 `D300_A_D582=1` 下固件 vec `0x1D` handler `0x0AE08A` 在 ISR 内调用 `0xAF4A6` 反复重写 `0x582/0x585=0x10` 并把 `0xAE08A` 写回槽 `0x3F050`，形成固件重武装环；每次 timer 回调的 `qemu_log_mask(LOG_UNIMP, "FR-A-D582: vec 0x1D raised regs[5]=0x%02x\n", ...)` 在单个 guest 阶段产生约 2.6k–3.0k 行日志。R163 建议把“仅抑制/降级日志”作为独立可观测性改动，不把洪泛误当模型功能缺陷。

本轮按该建议落地最小默认关开关：

- `D300AD582` 增加 `bool log_quiet;`（`g_new0` 后默认为 `false`）。
- 仅在 `d300_env_on("D300_A_D582")` 的实例化分支读取 `d->log_quiet = d300_env_on("D300_A_D582_LOG_QUIET");`。
- `d300_a_d582_timer_cb` 保持 `pending=0`、`regs[5] |= 0x01u`、`fr_request_irq(d->env, 0x1D, 0x10)` 原样，仅把 `qemu_log_mask(LOG_UNIMP, "FR-A-D582...")` 放入 `if (!d->log_quiet) { ... }`。
- `d300_a_d582_update` 的 `trig`/`pending`/`timer_mod(+200000ns)`/`fr_cancel_irq` 逻辑零改动。

## §2 静态检查（2/2 PASS）

| 编号 | 结论 |
|---|---|
| S1 | `D300AD582` 含 `bool log_quiet;`；init 仅在 `D300_A_D582` 分支读取 `D300_A_D582_LOG_QUIET`；`timer_cb` 仍执行 `pending=0`/`regs[5]|=1`/`fr_request_irq(0x1D,0x10)`，仅 `qemu_log_mask(LOG_UNIMP, "FR-A-D582...")` 被 `if (!d->log_quiet)` 包裹；`timer_mod`/`d300_a_d582_update` 未进入 `timer_cb` |
| S2 | `qemu-fr/docs/device-env-vars.md` 与 `.en.md` 均记录 `D300_A_D582_LOG_QUIET=1`（默认关、须配 `D300_A_D582=1`、仅抑制日志不改语义）并链接 R164 报告 |

## §3 动态对照（3 个 10 s 运行，并发 3；`D300_A_D582=1` + g4b + reglog `0x080C24` cap=8000；全部 `phase=spi`/`error=None`）

| 运行 | `D300_A_D582_LOG_QUIET` | `b_count` | vec `0x1D` ISR `0x080C24` 命中 | `FR-A-D582` 日志 |
|---|---|---:|---:|---:|
| 默认 | 未设置 | 398 | 3118 | 3118 |
| 降噪 | `1` | 398 | 3180 | **0** |
| 显式关反事实 | `0` | 396 | 3127 | 3127 |

- **D1**：默认路径日志 3118 条 ≥500，ISR 3118 与日志 1:1（±2%），与 R163 默认路径行为一致（逐事件日志仍打印）。
- **D2**：`QUIET=1` 时日志严格为 0，但 ISR 命中 3180 ≥500 且与默认 3118 在 ±15% 内 → 只抑制 `LOG_UNIMP`，timer 触发、IRQ 请求与 ISR 执行未变。
- **D3**：`QUIET=0` 日志 3127 条、ISR 3127 与日志 1:1，且与默认 ISR 命中 ±15% → 仅精确值 `1` 生效，不是“变量存在即生效”。
- **D4**：默认/QUIET=0 日志为正且 ≥500，而 QUIET=1 日志严格 0，同时三组 ISR 均非零 → 观测差异确由开关产生，不是日志截断或无事件。

## §4 结论边界与下一步

- **结论**：`D300_A_D582_LOG_QUIET=1` 是默认关的纯可观测性开关，能在 R163 证实的重武装环爆发中消除约 3.1k 行/10 s 的 `FR-A-D582` 日志洪泛，同时保持 D582 触发/IRQ/ISR/定时语义不变；默认路径逐事件日志原样保留，零回归。该改动不改变 P1 双固件联动结论，也不把 D582 重武装环误判为模型缺陷。
- **边界**：只降噪 `FR-A-D582` 一条 `LOG_UNIMP`，不改变模型对触发位保持的重武装语义，也不限制其他日志；结论仍受 g4b 诊断组合（含 `setflg-on-pc=0x81720`）边界约束，不代表自然双固件联动已打通；未跑全量 `gate_all.sh`。
- **回归**：R163 探针重跑仍 **15 PASS / 0 FAIL**；`--spi-selftest` 30/30、`--spi-duplex` PASS、`probe_acpu_uarts` 7/7、`audit_assertions` PASS（工具实测 329 个探针文件，含 1 个未纳入本轮提交的 R163 任务探索草稿；本轮提交口径 328 个）/ 77 WARN、`audit_boundaries` 595/263/87、上传规则 normal/head PASS。
- **R165 建议**：继续 P1 Task6 case1 `0xA7FC6 wai_flg(4,0x780,2)` 自然唤醒源（flag4 `0x100/0x200` 写者 / vec `0x3E` 事件源），或对 §4 剩余 P2 边界按 `docs/d300-open-source-references.md` 第一梯队手册选点。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r164_d582_log_quiet_observability.py  # 8 PASS / 0 FAIL
python3 -u qemu-fr/tools/probe_r163_d582_rearm_and_log_flood_evaluation.py  # 15 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
bash qemu-fr/tools/wsl_build.sh
```