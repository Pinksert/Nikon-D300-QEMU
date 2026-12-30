# Round 170：`D300_A_DMA208_DELAY_US` 延迟旋钮证伪 writer1 相位假说；Task1 G6 自然写者与终点收敛（P1 §1）

**探针**：`qemu-fr/tools/probe_r170_dma208_delay_writer1_phase.py`（静态 4 + 纯函数 1 + 动态 5 + 汇总 1 = **11 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r170_dma208_delay_writer1_phase/r170_dma208_delay_writer1_phase.json`
**改动文件**：`qemu-fr/hw/fr/nikon_d300.c`（`D300ADma208.delay_ns` + 默认关 `D300_A_DMA208_DELAY_US`，默认 200 us 逐字节保持 R157 基线）、`qemu-fr/docs/device-env-vars.md` / `.en.md`；新增探针、报告与工件，同步 `KNOWN_ISSUES.md`、`README.md`、`results/analysis/README.md`、`docs/progress-log.md`。
**类型**：默认关模型参数化 + 既有默认关诊断反事实取证；不改桥接器默认 env、不写自然 RAM、不新增合成 IRQ/flag。
**一手依据**：`docs/d300-open-source-references.md` §1 第一梯队 Cypress/Infineon FR80 MB91610 Ch.20（16-bit Reload Timer）与 FR60 MB91460 Ch.24（ICR/EIT 向量）；TOPPERS/ASP µITRON `wai_flg`/`set_flg` 语义。

## §1 选点与假设

R157 指出 `D300_A_DMA208` 的 0.2 ms 固定延迟使 `[0x3F3FE]` bit1 的「`0xAF376` 置位 → `0xAF432` 清除」窗口仅约 5.4k 步，writer1 检查点 `0xADEDE`/`0xADEF6`（`wai_flg(0xA,0x4400,2)`）与之相位错位，因而 `0xADFC2 set_flg(1,0x4000)` 从未自然发生。本轮把 DMA 完成延迟做成默认关可调参数，直接检验**「仅扩大 bit1 窗口即可解锁 writer1」**这一可证伪假设，并在同一底座上确认 Task1 G6 的真实自然写者与后续终点。

## §2 代码与静态核验（5/5 PASS）

| 编号 | 结论 |
|---|---|
| S1 | `D300ADma208` 新增 `int64_t delay_ns`；`d300_a_init` 在 `D300_A_DMA208=1` 分支读取 `D300_A_DMA208_DELAY_US`，默认 `200`、`1..1000000` 钳位、`d->delay_ns = us * 1000LL`；`d300_a_dma208_update` 用 `timer_mod(..., + d->delay_ns)`。默认 200 us 与 R157 固定 `200000LL` 完全一致 |
| S2 | 中英文 `device-env-vars` 均记录该旋钮；`d300_ab_bridge.py` 默认 `env_a` 不含 `D300_A_DMA208`，默认路径零改动 |
| S3 | 锚点解码：`0xAF376 borl u4=2`（置 `[0x3F3FE]` bit1）、`0xAF432 bandl u4=13`（清 bit1）、`0xADEDE btstl u4=2`、`0xADEF6 int #0x40`（`wai_flg(0xA,0x4400,2)`）、`0xADFC2 int #0x40` 均为 A 固件有效指令 |
| S4 | Task1 G6 `0x8195E int #0x40` = `wai_flg(1,0x4000,2)`，返回点 `0x81960 st`；`0x8C79C int #0x40` = `wai_flg(1,0x8000,2)` |
| P1 | 纯函数 `clamp_delay_us` 非恒真：空→200、`-1`→1、`2000`→2000、`2000000`→1000000 |

## §3 动态核验（70 s × 29 运行，并发 6；g4b + `D300_A_D582=1` + `D300_A_DMA208=1`）

统一底座：A `setflg-on-pc=0x81720`（flag4 `0x800`）、`inject-on-pc=0x0ADEB6` vec `0x3E`、`evtat-set=0:4:2000`；B `D300_CF=1` + `D300_TIMER_TICK=1`（vec `0x18`）；全部 29 运行 `phase=spi`、`error=None`。

### D1：延迟旋钮线性扩大 bit1 窗口（每档 6 副本取中位数）

| `D300_A_DMA208_DELAY_US` | `[0x3F3FE]` bit1 窗口中位数（CPU 步） | `0xAF7B6` 触发副本数 / 6 |
|---|---:|---:|
| 200 us（默认/R157 基线） | 7,970 | 5 |
| 2,000 us | 62,067 | 4 |
| 20,000 us | 742,802 | 3 |

20 ms 档相对 200 us 档约 **93 倍**；每档 6 个副本中 3–5 次命中 `0xAF7B6`（`r5=0x400`），复现 R157 记录的 `0xAF750→0xAF372` 70 s 启动稀疏性。故以中位数而非单次最大值作判据（单次存在调度离群值，如 200 us 档一次 1,808,785 步离群）。

### D2：writer1 仍不通过（相位假说被证伪）

`D300_A_DMA208_DELAY_US` = 200 us（`0xADEE8`）、20,000 us（`0xADEE8`）、100,000 us（`0xADFC2`）三档 `hits` 均为 **0**。即使把 bit1 窗口扩大到 ~0.74M 步（中位数；100 ms 档更长），writer1 仍未进入 `0xADEF6 wai_flg(0xA,0x4400,2)`，更未执行 `0xADFC2 set_flg(1,0x4000)`。因此 R157 的「bit1 生命周期过短是 writer1 唯一相位阻塞」**不成立**；剩余门是 writer1 检查瞬间的 `[0x44C92]` bit7 与 flag10 `0x4400`（`0xAF648` 的 `0x4000` 与 `0xAF7B6`/`0xAF6AA` 的 `0x0400` 需在同一等待窗内共存）。

### D3–D4：G6 的真实自然写者与 Task1 下一终点

- **`0xAF6B6`**（`0xAF6AA sys_set_flg(0xA,0x0400)` 之后的 `sys_set_flg(1,0x4000)` 分支）在 200 us 与 20 ms 两档均自然执行 1 次，`r5=0x4000`，是 Task1 G6 等待 `flag1 0x4000` 的实际自然写者；**不是** writer1 `0xADFC2`。
- 20 ms 档 3/3 副本命中 Task1 G6 返回点 `0x81960`（`r5=1`），并 3/3 命中后续等待 **`0x8C79C wai_flg(1,0x8000,2)`**（`r5=1`）。与 R148/R152/R153 相比，Task1 在**不再合成 flag1 `0x4000`** 的前提下自然推进过 G6，到达 `0x8C712` 路径终点。
- 该推进仍依赖 g4b + `D300_A_D582=1` + B tick 诊断底座；20 ms 延迟为模型调参，不是真机 DMA 传输时长。

## §4 结论与下一缺口

1. `D300_A_DMA208_DELAY_US` 落地且默认 200 us 零回归；定量证实 bit1 窗口随延迟单调放大，但**单独放大窗口不能解锁 writer1**（R157 相位假说证伪）。
2. G6 `0x8195E` 的自然写者已动态锁定为 `0xAF6B6`（D582 `0xAF5E2` 链），Task1 可自然走过 `0x81960` 到达 `0x8C79C`。
3. **P1 第一自然阻塞收敛**：`0x8C79C wai_flg(1,0x8000,2)` 的唯一写者是 `0x8C600`（R155）；其上游 Task4 `0x8C486` 第 3 次激活（`stacd=0xFE01`）停在 `0x8EB7A wai_flg(7,0x2000,2)`，flag7 `0x2000` 三个槽回调写者 `0x8E954`/`0x8ECFE`/`0x8ED3C` 需 vec `0x12`/`0x23`/`0x1E` 事件时序（R155/R158）。下一轮应优先查 `0x8C600` 的上游 Task4 激活路径与 `0x8EB7A` 的 vec `0x23`→vec `0x1E` 自然事件时序，而非 G6/writer1。
4. **边界**：未改默认 env、未写客户机 RAM、未新增合成 IRQ/flag；29 个运行均 `phase=spi`/`error=None`。整套链仍依赖默认关诊断组合（g4b + `D300_A_D582=1` + DMA208 + B tick），非自然双固件打通。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r170_dma208_delay_writer1_phase.py  # 11 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/check_upload_rules.py --mode head
bash qemu-fr/tools/wsl_build.sh
```
