# Round 100 — FR80 MB91610 16-bit Reload Timer 下溢 UF 标志、RELD 重装与 CSL 分频到期周期联动状态机

- 日期：2026-12-28
- 固件：`data/A3000111.bin`（A 段基址 `0x80000`，TBR `0xFFC00`，只读）
- 基线：Round 99 `4261d1d`
- 探针：`qemu-fr/tools/probe_r100_rlt_uf.py`（**26 PASS / 0 FAIL**）
- 模型改动：`qemu-fr/hw/fr/d300_rlt_uf.c/.h`（新增）、`nikon_d300.c`、`meson.build`
- 工件：`results/analysis/artifacts/r100_rlt_uf/r100_rlt_uf.json`
- 对应开放问题：[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §4「外设时序与硬件细节仍是近似模型」——承接 Round 88「TMCSR 位定义/CSL 分频只诊断、不接管定时器到期」与 Round 92「OUTL/GATE/TMO 输出电平与门控纯函数」两条遗留边界

## 1. 结论速览

依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）Ch.20「16-bit Reload Timer」§20.1 Overview / §20.4.1 TMCSR Figure 20-2 / §20.6 Operation in Interval Timer Mode，把 Round 88 的 TMCSR 位解码与 CSL 分频诊断层**真正接到 A 侧 `0x0050..0x0057` RLT50 定时器的到期路径**（默认关 `D300_A_RLT_UF=1`）：

| 维度 | Round 88（纯诊断） | Round 100（联动状态机，默认关） |
|---|---|---|
| 下溢 UF(bit2) | 仅解码、到期不置位 | 下溢置 `UF=1`，清 `TRG(bit0)` |
| one-shot（RELD=0） | 到期不区分 | 下溢后清 `CNTE(bit1)` 并停在下溢 |
| reload（RELD=1） | 到期不重装 | 下溢保持 `CNTE=1` 并按 CSL 周期自动重装 |
| 中断请求 | 不接管 | `INTE && UF`（清 UF 或清 INTE 撤销请求） |
| UF 写语义 | 纯函数 `d300_rlt_uf_write` | 写路径接 W0C（写 0 清、写 1 保持、软件写 1 不能置位） |
| 到期周期 | 仅日志 `tick_ns` | `arm_ns` 由 CSL 分频驱动（16MHz、TMRLR=`0x1869` 下 CSL=0→781250ns、CSL=5→25000000ns 32 倍；`_DELAY_US` 强制覆盖优先，外部/级联回退 1µs/拍） |

**新增 5 纯函数**（`d300_rlt_uf.c/.h`）：`d300_rlt_uf_on_underflow` / `d300_rlt_uf_irq_pending` / `d300_rlt_uf_write_tmcsr` / `d300_rlt_uf_reload_continue` / `d300_rlt_uf_arm_ns`，加 `d300_rlt_uf_selfcheck()` 经真实纯函数重放 18 条手册/固件/反事实样例。默认 `uf_model=0` 时 `nikon_d300.c` 逐字节沿用 Round 24 RLT50 替身路径，零回归、不伪造客户机 CPU IRQ。

## 2. C 侧实现

| 文件 | 内容 |
|---|---|
| `d300_rlt_uf.h` | 5 纯函数声明 + 一手依据注释 |
| `d300_rlt_uf.c` | 5 纯函数实现（复用 Round 88 `d300_rlt_csr.c` 的 `d300_rlt_uf_write`/`d300_rlt_tick_ns`/`d300_rlt_csl_div`）+ `d300_rlt_uf_selfcheck()` 18 样例 |
| `nikon_d300.c` | `D300ARlt50` 增 `uf_model`；`d300_a_rlt50_write` 接 UF W0C 与 `arm_ns` 诊断/中断撤销；`d300_a_rlt50_timer_cb` 接下溢置 UF、one-shot 停表 / reload 重装、中断 = `INTE && UF`；`d300_a_rlt50_uf_dev_selfcheck()` 用独立 QEMUTimer + `env=NULL` 影子经真实写/到期回调重放状态机（绝不污染客户机 CPU 或生产定时器）；`d300_add_a_rlt50()` 解析 `D300_A_RLT_UF` / `D300_A_RLT_UF_SELFTEST` |
| `meson.build` | `CONFIG_FR_D300` 增 `'d300_rlt_uf.c'` |

新增环境变量（已入 `device-env-vars.md(.en.md)`）：`D300_A_RLT_UF=1`（须配 `D300_A_RLT50=1`）、`D300_A_RLT_UF_SELFTEST=1`（须同时开 `_UF=1`）。

## 3. 验证结果（26 PASS / 0 FAIL）

- **静态 7**：C/H 锚点、接线、meson、中英 env 文档同步、独立 Python 规格重放 18 条样例 0 失配、非恒真反事实（one-shot 清 CNTE vs reload 保持、CSL 32 倍）。
- **动态 19**（真实 `d300-a` QEMU）：
  1. `FR-RLT-UF-TEST PASS (fails=0)`；
  2. 设备级自检重放经真实写/到期回调产出 5 条 `RLT-UF wr` + 2 条 `RLT-UF UNDERFLOW` 行，全部按独立 Python 状态机逐行重放 0 失配；关键跃迁 `0x0A→0x0C`（one-shot 下溢 UF=1/CNTE=0/irq=1）、`0x1A→0x1E`（reload 下溢 CNTE=1 重装）、`0x0008` 行 W0C 清 UF；
  3. Φ 旋钮 16M/24M/8MHz 三组 `arm_ns` 781250/520833/1562500 按 16M/Φ 精确缩放（非恒定）；
  4. 客户机自然启动 TMCSR 写诊断行逐行重放 0 失配、无伪造 UNDERFLOW 行；
  5. 默认关（仅 `D300_A_RLT50=1`）0 条 `RLT-UF` 行（零改动反事实）。
- **快速验证全绿**：`-Werror` 编译 0 告警；`--spi-selftest` 24/24、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71`/`r73`/`r74`/`r88`/`r95`/`r96`/`r97`/`r98`/`r99` 全 0 FAIL；`audit_assertions.py` 265 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` `device_vars=245`/`undocumented_device=35` 不增。按约定普通轮次不跑全量 `gate_all.sh`（100 < 123）。

## 4. 仍开放边界

- Φ 真机频率未测定，`D300_A_RLT_CLK_HZ` 仍为显式模型旋钮；CSL 分频与周期公式未做 D300 真机硅级测定。
- 客户机自然启动仅触发初始化清零写（`TMCSR=0x0000`），固件武装态 `0x0B` / reload 态的下溢与重装由设备级自检重放经真实写/到期回调确定性覆盖，非自然上游事件（Task8 上游自然事件源属 P1 §1 开放缺口）。
- `TRGM` 触发引脚与 `GATE` 外部门控引脚的硅级电气时序未建模；本层为寄存器/状态机级模型。

## 5. 复现命令

```bash
# 在 WSL 内、仓库根（<REPO>）下：
bash qemu-fr/tools/wsl_build.sh
QEMU=$HOME/qemu/build-fr/qemu-system-fr python3 qemu-fr/tools/probe_r100_rlt_uf.py
python3 qemu-fr/tools/check_upload_rules.py
```
