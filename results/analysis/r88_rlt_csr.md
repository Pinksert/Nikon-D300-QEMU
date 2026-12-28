# Round 88 — FR80 MB91610 16-bit Reload Timer TMCSR 位定义与 CSL 时钟分频模型

- 日期：2026-12-28
- 固件：`data/A3000111.bin`（A 段基址 `0x80000`，TBR `0xFFC00`，只读）
- 基线：Round 87 `fc7f192`
- 探针：`qemu-fr/tools/probe_r88_rlt_csr.py`（**20 PASS / 0 FAIL**）
- 模型改动：`qemu-fr/hw/fr/d300_rlt_csr.c/.h`（新增）、`nikon_d300.c`、`meson.build`
- 工件：`results/analysis/artifacts/r88_rlt_csr/r88_rlt_csr.json`
- 对应开放问题：[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §4「外设时序与硬件细节仍是近似模型」——RLT50 周期 `1µs/拍`是模型旋钮、TMCSR 位定义未做一手规格解码、Φ 真机未测定

## 1. 结论速览

依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）Ch.20「16-bit Reload Timer」，把 A 侧 `0x0050..0x0057` 重载定时器（`D300_A_RLT50`，Round 24 最小替身）的 TMCSR(`0x0056..0x0057`) 位定义与 CSL2..0 时钟分频落地为默认关纯函数诊断层：

- TMCSR 位定义：bit0 `TRG`（软件触发、写 1 重装后启动并自清）/ bit1 `CNTE`（计数使能）/ bit2 `UF`（下溢标志，W0C 写 0 清）/ bit3 `INTE`（下溢中断使能）/ bit4 `RELD`（0=one-shot、1=reload）/ bit5 `OUTL` / bit8 `GATE` / bit11..9 `CSL2..0`。
- CSL2..0 分频：`000..101` 为 interval timer 模式，分频 = `PCLK / 2^(CSL+1)` = 2/4/8/16/32/64；`110/111` 为事件计数器/级联模式（外部时钟，无内部 PCLK 分频）。
- 周期公式 `tick_ns = (TMRLR+1) * div * 1e9 / Φ`，其中 Φ 为显式模型旋钮 `D300_A_RLT_CLK_HZ`（默认 16MHz）。
- **固件实测对齐**：`0x0AD684..0x0AD6E4` 对 TMCSR 做 RMW 后末值 `0x0B = INTE(0x08)|CNTE(0x02)|TRG(0x01)`，`CSL2..0=000`（interval, PCLK/2）、`RELD=0`（one-shot）；TRG 自清后 `0x0A`。与 R24 替身行为口径一致，说明本轮是替身的一手规格锚定与字段补齐，而非行为改写。

本轮**只诊断、不接管**：不接管 RLT50 定时器武装/到期、不伪造中断、不改客户机内存；默认 `D300_A_RLT_CSR` 未开时逐字节零改动。

## 2. C 侧实现

| 文件 | 内容 |
|---|---|
| `d300_rlt_csr.h` | TMCSR 位掩码（`D300_RLT_CSR_TRG/CNTE/UF/INTE/RELD/OUTL/GATE/CSL_MASK`）与 9 个纯函数声明 |
| `d300_rlt_csr.c` | 纯函数 `d300_rlt_csl_mode` / `csl_is_interval` / `csl_div` / `tick_ns` / `trg` / `cnte` / `uf` / `inte` / `reld` / `uf_write`（W0C）+ `d300_rlt_csr_selfcheck()` 经真实纯函数重放 20 条样例 |
| `nikon_d300.c` | `D300ARlt50` 增 `csr_decode` / `pclk_hz`；写 TMCSR 时仅 `csr_decode` 为真输出 `RLT-CSR` 诊断行；`d300_add_a_rlt50()` 解析 `D300_A_RLT_CSR` / `D300_A_RLT_CLK_HZ` 与 `_SELFTEST` |
| `meson.build` | `CONFIG_FR_D300` 增 `'d300_rlt_csr.c'` |

新增环境变量（全部已入 `device-env-vars.md(.en.md)`）：`D300_A_RLT_CSR=1`（须配 `D300_A_RLT50=1`）、`D300_A_RLT_CLK_HZ=<n>`（默认 16000000）、`D300_A_RLT_CSR_SELFTEST=1`。

## 3. 验证结果（20 PASS / 0 FAIL）

- **静态 10**：8 处 C 锚点、掩码头、nikon_d300.c 接线、meson、中英 env 文档同步、FR80 Ch.20 CSL 分频表 8/8、固件 `TMCSR=0x0B` 解码、`0x0A` 自清态、CSL=0 与 CSL=5 周期相差 32 倍（非恒真）、外部/级联模式与 `clk_hz=0` 返回 0。
- **动态 10**（真实 `d300-a` QEMU）：
  1. `_SELFTEST=1` 经真实纯函数重放 `FR-RLT-CSR-TEST PASS (fails=0)`；
  2. `D300_A_RLT_CLK_HZ=16000000 / 24000000 / 8000000` 三组各产生客户机自然 TMCSR 写诊断行，逐行按独立 Python 纯函数重放 0 失配（含 `tick_ns` 四舍五入反解 `TMRLR+1` 自洽）；
  3. 三组首条同为 `cs=0x0000`，`tick_ns` 依次为 125 / 83 / 250 ns，精确等于 `2e9/Φ` 向下取整（16M:24M:8M = 3:2:6 的取整形态），证明 Φ 旋钮缩放非恒定；
  4. 默认关（仅 `D300_A_RLT50=1`）同刺激 0 条 `RLT-CSR` 行，默认路径零改动反事实。
- **快速验证全绿**（`-Werror` 编译 0 告警；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r87_itron_flg.py` 16/16；`audit_assertions.py` 259 探针 0 FAIL / 75 既有 WARN、新探针 0 WARN；`audit_boundaries.py` device_vars=237 / undocumented_device=35 不增）。按约定普通轮次不跑全量 `gate_all.sh`。

## 4. 仍开放边界

- Φ 真机频率未测定，`D300_A_RLT_CLK_HZ` 仍为显式模型旋钮；CSL2..0 分频与周期公式未做 D300 真机硅级测定。
- 客户机自然启动仅触发初始化清零写（`TMCSR=0x0000`），固件武装态 `0x0B` 的静态 RMW 序列由自检与固件证据覆盖，未在本轮自然启动中动态捕获（Task8 上游自然事件源仍属 P1 §1 开放缺口）。
- `OUTL`/`GATE`/`TRGM` 输出与门控/触发引脚语义未建模；本层只做寄存器位解码与分频周期诊断。

## 5. 复现命令

```bash
# 在 WSL 内、仓库根（<REPO>）下：
bash qemu-fr/tools/wsl_build.sh
QEMU=$HOME/qemu/build-fr/qemu-system-fr python3 qemu-fr/tools/probe_r88_rlt_csr.py
```
