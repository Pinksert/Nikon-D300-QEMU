# Round 315：UART1 外部帧供给率与 Task 1 门控不变量边界（纯只读）

## 1. 选点与背景

- 驱动主线：`KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
- 承接 R314：开 `D300_A_UART_RDRF_FIFO_CONTRACT=1` 后 R260 all8 外部帧在真实双机桥中可到 `phase=spi`，但独立复跑出现 early（三 PC 0）与 deep（三 PC 各 1）双模；R314 留问把双模归因于“外部帧供给率/周期阈值”还是其他机制。
- 本轮子缺口：不新增 C/H 与环境变量，以确定性探针量化外部帧脚本供给率，验证 `0x8155A` 门控位与下游 `0x8156C`/`0x81C7C` 的统一不变量，并用同探针内同周期复跑与 all0 合法帧反事实证明双模机制。
- 本轮为纯只读深化取证：不改模型、不加 env、不注入 RAM/flag/槽/IRQ/帧；默认路径逐字节未动，P1 §一.1 仍 `[OPEN]`。

## 2. 一手规格依据

- `docs/d300-open-source-references.md` §1/§5：Infineon FR80 MB91610 Hardware Manual Ch.24（UART1 `SSR`/FIFO 语义，与 R314 引用的 Table 24-7 / Table 24-12 同源）、TOPPERS/ASP µITRON `set_flg`/`sta_tsk` 语义（对应 `0x8156C` 置位链与 `0x81C7C int #0x40` 的 `sta_tsk(6,3)`）。
- 外部帧由 `d300_ab_bridge.py` 的 UART1 socket 脚本按宿主 wall-clock 节拍发送，节拍循环最小粒度 0.5 ms（`time.sleep` 下限）；本轮据此构造 0.5/2/5 ms 周期对照，并在报告中把该发送器明确标注为外部激励脚本而非自然外设事件源。

## 3. 探针与实测结果

探针：`qemu-fr/tools/probe_r315_uart1_supply_rate_gate_boundary.py`；artifact：
`results/analysis/artifacts/r315_uart1_supply_rate_gate_boundary/r315_uart1_supply_rate_gate_boundary.json`。
本轮运行 **7 PASS / 0 FAIL**：

| 项 | 内容 | 结果 |
| --- | --- | --- |
| P1 | 纯函数脚本守恒：0.5/2/5 ms 同 12 s 12 帧数 `24000/6000/2400`、总字节 `336000/84000/33600`、每帧 14 B 加和 `mod 256=0`、全字节 bit3=1、时刻唯一有序；速率 `28000>7000>2800 B/s`，0.5 ms 为 5 ms 的 10.0 倍 | PASS |
| P1b | all8 观测包络分类器（early≤1200、deep≥3800、1201..3799 为 unknown）：历史/本轮 12 个 early 值全 early，14 个 deep 值全 deep，4 个 gap 值全 unknown；1200/1201/3800 反事实分别为 early/unknown/deep | PASS |
| S1 | 静态闭包：R314 契约 env/4 分支/4 调用与 R262 守卫+兼容 env 完整；`0x8155A ldi #0x3F7B5→0x8155E btstl #8→0x81560 bne 0x8156A→0x81566 bandl #0xB / 0x8156C borl #4`；`0x81366 btstl #4→0x81368 bne 0x81374`、`0x81C7C int #0x40` 全中 | PASS |
| D1 | 契约 env=1 + 0.5 ms 周期 all8 ×2：统一门控不变量 2/2，模式 `['deep','deep']`；`rx80=[4671,4519]`、`b_count` 均 229、三 PC（`0x8155A/0x8156C/0x81C7C`）均各 1、检查位 bit3=1 | PASS |
| D2 | 同 0.5 ms 周期/env 仅载荷换 all0 合法帧（校验和=0、全字节 bit3=0）×2：early 2/2；`rx80=[939,1048]`、`0x8155A=1` 但 `0x8156C=0/0x81C7C=0`、检查时刻位值 0 | PASS |
| D3 | 同配置改 5 ms 周期 all8 ×2：统一门控不变量 2/2，模式 `['deep','early']`；r0 `rx80=3974` 三 PC 各 1，r1 `rx80=501` 仅 `0x8155A=1` | PASS |
| CF | 反事实非恒真：同 env/同帧长/同合法校验/同 0.5 ms 周期，all8→all0 使 `rx80 [4671,4519]→[939,1048]`、`0x8156C 1→0`、检查位 `1→0`；all8 同一 5 ms 配置 twice 得 deep+early；R314 已提交 D1 deep（`rx80=4413`、三 PC 各 1）交叉一致；字节守恒与 P1/P1b 同步成立 | PASS |

## 4. 结论与边界

- **双模不是固定周期阈值**：同一份 5 ms 周期 all8 配置在同一次探针内两次运行分别得到 deep（`rx80=3974`，三 PC 各 1）与 early（`rx80=501`，两下游 PC 0）。R314 观测到的 early/deep 双模因此应归因于外部 socket 脚本基于宿主 wall-clock 的发送节拍与 QEMU 调度/虚拟进度的时序竞态，而非固件或模型确定性分支。
- **真正闭合的门控不变量**：`0x8155A` 一次性检查 `[0x3F7B5]` bit3 严格等价于 `0x8156C`（置 `[0x3F0EB]` bit2）与 `0x81C7C`（`sta_tsk(6,3)`）是否执行；D1/D2/D3 全部运行时观测均满足 `count(0x8155E 检查位=1) ⇔ count(0x8156C)>0 ⇔ count(0x81C7C)>0` 且两下游计数相等。
- **位 3 是必需条件而非流量条件**：all0 帧在相同周期/相同 env 下合法（校验和=0）且能推进到 `phase=spi`，但检查位 bit3=0，因此必停在 early（`0x8156C/0x81C7C` 均 0）；全 all8 的早期 5 ms 轨迹同样可以回落到 early（如本轮 r1 `rx80=501`），说明深层路径取决于门控采样时刻而非累计字节数阈值。
- **边界**：本轮为纯只读深化取证，不新增默认关模型，也不声称自然外设事件源或 A↔B 自然打通；all0 早期 `rx80` 不用于 all8 包络分类（D2 的 939/1048 仅作流量守恒观测）。P1 §一.1 保持 `[OPEN]`。

## 5. 验证与文档

- 本轮无 C/H 改动，不新增环境变量，`qemu-fr/docs/device-env-vars.md(.en.md)` 无需变更。
- 快速验证：`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7 PASS；相关既有探针复跑通过；未跑全量 `gate_all.sh`。
- 审计：`audit_assertions.py qemu-fr/tools` 482 文件 0 FAIL / 76 WARN；`audit_boundaries.py` 计数与 R314 一致（`source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`）；`audit_docs.py --max-active-kb 100` 0 断链；`check_upload_rules.py` pending/head PASS。
- 本轮新增：探针 1（累计 482）、专题报告 1（累计 468）、artifact 子目录 1（累计 367）；同步 `KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`、`README.md`、`README.en.md` 及相关索引计数；R303 进展、R311 KNOWN 活跃段与速查行分别原文归档至 `docs/archive/progress-log-r303.md`、`docs/archive/known-issues-p1-chain-detail-r311.md`、`results/analysis/round-index-r311.md`。
