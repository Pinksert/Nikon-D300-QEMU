# Round 156：R153-v2 交接闭环核验——flag10 `0x4400` 真正发送点、D582 双回调与 `0xAF372`/DMA 完成侧缺口

> 探针：`qemu-fr/tools/probe_r156_d582_handoff_flag10_closure.py`，**13 PASS / 0 FAIL**（静态 6 + 动态 6 + 汇总 1）。
> 工件：`results/analysis/artifacts/r156_d582_handoff_flag10_closure/r156_d582_handoff_flag10_closure.json`。
> 输入：用户附件 `d300_r153_v2_handoff_bundle.zip`（`HANDOFF.md`、`r153_followup_writer1_d582_closure.md`、`g6_w1_w2_vec1d_analysis.md` 等）。
> 类型：静态闭环核验 + 既有默认关诊断配置（R154 `g4b`，`D300_A_D582=1`）70 s 动态验证；不改 C/H、不新增环境变量、不做 RAM poke、不伪造 B 侧字节。未跑全量 `gate_all.sh`。

## 1. 背景与问题

交接文档给出五条需要核验的静态闭环：flag10 `0x4400` 真正发送点只有 `0xAF648`/`0xAF6AA`/`0xAF7B6`（旧候选 `0xAEBC4`/`0xAEC84`/`0xAED1E` 是等待者）；`D300_A_D582` 的 vec `0x1D` 回调可走 `0xB81CC` 置 `[0x44C92]` bit6 并调用 `0xAF372`；`0xAF372` 置 `[0x3F3FE]` bit1、注册 `0xAF79C` 到 `[0x3F064]`、写 `[0x45900]=5` 并对 `[0x208]` 启动 DMA；`0x80CBE` 分发 `[0x3F064]` 回调 `0xAF79C`，后者按 `[0x20D]&7==3` 发送 flag10 `0x0400`；另外静态确认 `[0x3F0EA]` bit1 两条置位链。本轮回答：

1. 上述静态地址/路径在当前 `A3000111.bin` 是否全部成立？
2. R154 把 `0xAEBC4`/`0xAEC84`/`0xAED1E` 当作 flag10 `0x4400` 的“潜在投递点”是否需纠正？
3. 在 R154 `g4b`（`D300_A_D582=1` + `setflg-on-pc=0x81720` 诊断）下，D582 当前走 `0xAE08A` 还是 `0xB81CC`？`0xAF372` 及其 bit1/DMA/回调链实际推进到哪里？
4. 下游 `0x80CBE → 0xAF79C` 与 `[0x20D]&7` 是否执行？writer1 是否仍卡住？

## 2. 静态核验结论

### 2.1 flag10 `0x4400`：发送者与等待者的纠正

- **真正发送点（3 处）**：
  - `0xAF648`: `sys_set_flg(0xA, 0x4000)`（`r4=0xA/r5=0x4000/r12=0xD0`；前置 `0xAF630..` 清 `[0x44C92]` bit4 与 `[0x3F402]` bit7 后发送）
  - `0xAF6AA`: `sys_set_flg(0xA, 0x0400)`（`r4=0xA/r5=0x0400/r12=0xD0`；随后 `0xAF6B6` 另发 `sys_set_flg(1,0x4000)` 分支）
  - `0xAF7B6`: `sys_set_flg(0xA, 0x0400)`（`r4=0xA/r5=0x0400/r12=0xD0`，位于 `[0x3F064]` 回调 `0xAF79C` 内）
- 全镜像扫描 `sys_set_flg(0xA, 0x4000|0x0400)` 的 `int #0x40` 点恰为以上三处。
- 旧候选 **`0xAEBC4`/`0xAEC84`/`0xAED1E` 是等待函数入口**；其内 `0xAEC6A`/`0xAED10`/`0xAEDE6` 的 `int #0x40` 前置寄存器为 `r5=0xA/r6=0x4400/r7=2/r12=D2`，即 `sys_wai_flg(0xA,0x4400,2)`，不是发送者。**这是对 R154 D4 措辞/归因的纠正**。

### 2.2 D582 (`vec 0x1D`) 的两条槽回调

- ISR `0x80C24` 从 `[0x3F050]` 取槽调用；该槽存在两条注册路径：
  - **`0xAE08A`**：Task9 状态 0/1 分支 `0xAD7A0` 调用 `0xADE7E`；`0xAE13A` → `0xAE150 borh #4` 置 `[0x44C92]` bit6，`0xAE152/0xAE156` 置 `[0x3F404]` bit7（释放 G6 writer2）。`0xAE08A` 自身还会清 `[0x3F050]` 并按需重新入槽。
  - **`0xB81CC`**：Task9 状态 2 分支 `0xAD7A4 ldi 0xB7F6E` → `0xB7FC0 call 0xB8066`；`0xB8066` 将 `0xB81CC` 写入 `[0x3F050]`（`0xB8080..0xB808E`），写 `[0x583]`、`[0x582]=0x8026|…`、`[0x585]=0x10` 触发 D582。`0xB81CC` 调 `0xAF5E2`，`0xB81D8 borh #4` 置 `[0x44C92]` bit6，清 `[0x3F050]`，`0xB81E6` 调 `0xAF372`，`0xB81F2` 发 `sys_set_flg(0xA,0x0800)`。
- 因此交接文档的 `0xB81CC` 闭环静态成立，但它只覆盖 Task9 状态 2 分支；当前 `g4b` 动态见 §3 D2，实际走状态 0/1 的 `0xAE08A` 槽。

### 2.3 `0xAF372` 链与 `[0x3F3FE]`/DMA/`[0x3F064]`

- `0xAF372`: `0xAF376 borl #2` 置 `[0x3F3FE]` bit1；`0xAF378/0xAF37C` 清 `[0x44C91]` bit3；初始化 `[0x170]=0x40`、`[0x174]=0x24`、`[0x176]=0x66`、`[0x177]=0x10`；写 DMA 寄存器 `[0x208]`、`[0x20C]`、`[0x1008]=0x178`、`[0x100C]=0x427C4`。
- `0xAF3CA..0xAF3D2`: 将 `0xAF79C` 注册进 `[0x3F064]`；`0xAF3D4..0xAF3DA`: 写 `[0x45900]=0x05`；`0xAF3DC/0xAF3E0 borh #8`: 对 `[0x208]` 置 bit7 启动传输（`0xAF372` 的调用者静态有 `0xAF0BE`/`0xAF5D8`/`0xAF750`/`0xB81E2`；本轮动态实际命中 `0xAF750`）。

### 2.4 `0x80CBE`/`0xAF79C` 完成回调与 `[0x3F0EA]` bit1

- `0x80CBE` 是 `[0x3F064]` 的唯一分发点：取槽非零则 `0x80CCC call`；`0xAF79C` 读 `[0x20D]` 并 `& 7`：等于 3 时经 `0xAF7B6` 发 flag10 `0x0400`；否则 `0xAF7BA/BE` 清 `[0x44C92]` bit6 并调 `0xB03E4`。
- 交接文档所列 `[0x3F0EA]` bit1 两处静态置位点存在：`0x81BC2/0x81BC6` 与 `0x822F2/0x822F8`（均为 `ldi #0x3F0EA` + `borl #2`）。

## 3. 动态核验（70 s；`g4b` + `D300_A_D582=1`；并发 4；共 11 个运行）

配置沿用 R154 `g4b`：`D300_A_D582=1`，A 侧 `setflg-on-pc=0x81720`（id4 bits `0x800`）、`evtat-on-pc=0x0ADEB6` `evtat-set=0:4:2000`、`inject-on-pc=0x0ADEB6` vec `0x3E` level `0x1E` `inject-set-addr=0xB0` mask `0x0050`；B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`/`MS=2`/`VEC=0x18`/`LVL=0x08`/`MAX=0`。50 s 窗口内 `0xAF750→0xAF372` 事件常落在末尾或漏掉，因此本轮取 70 s；不改模型语义、无 RAM poke。

| 用例 | 目标 / 采样 | 关键结果 |
| --- | --- | --- |
| D1 D582 ISR 与 `[0x44C92]` bit6 | `0x80C24` reglog + stw `[0x44C92]` | `0x80C24>=1`；FR-A-D582 日志 2571–2831 条，首行 `FR-A-D582: vec 0x1D raised regs[5]=0x11`；stw 捕获 `0xAE150` 多次 `0x80→0xC0`（bit6 0→1），`[0x44C92]` bit6 自然推进 |
| D2 Task9 分支选择 | `0xAD7A0` / `0xAD7A4` / `0xB81CC` | `0xAD7A0=1`、`0xAD7A4=0`、`0xB81CC=0`；当前窗口选状态 0/1 的 `0xADE7E→0xAE08A` 槽，未走 `0xB7F6E→0xB8066→0xB81CC` 的 state==2 分支 |
| D3 `0xAF750→0xAF372` 与 bit1 脉冲 | stw `[0x3F3FE]`、`[0x45900]`、`[0x3F064]`；reglog `0xAF750`、`0xADEE2` | `0xAF750=1`；stw `[0x3F3FE]`：`0xAF376` `0x00→0x02`、`0xAF432` `0x02→0x00`；stw `[0x45900]`：`0xAF3DA` `0x00→0x05`；stw `[0x3F064]`：`0xAF3D2` `0→0xAF79C`；同时 `0xADEE2=16`（失败支路），`0xADEE8=0` |
| D4 DMA 完成侧 | stw `[0x208..0x20F]`；reglog `0x80CBE`、`0xAF79C` | `0x80CBE=0`、`0xAF79C=0`；正式 70 s 运行中 `[0x20D]` 观测值为 `0x00`（`&7=0`）；专项 90 s stw 采样另捕获 `0xAF3E0` `[0x208]` `0x18→0x98`（bit7 置位）与 `0xAF42C` `[0x20C]` `0x04180002→0`（其中 `[0x20D]=0x18→0x00`，`&7=0`），全程未出现 `&7==3` |
| D5 flag10 真发送点与 writer1 阻塞 | `0xAF648` / `0xAF6AA` / `0xADEE8` | `0xAF648=1`（set `0x4000`）、`0xAF6AA=1`（set `0x0400`）；但 writer1 未进入 `0xADEE8 wai_flg(10,0x4400,2)`（`0xADEE8=0`） |
| D6 全局健康 | 11 个运行 | 全部 `phase=spi`、`error=None`；`b_count=942–950` |

## 4. 对既有结论的推进与边界

- **R154/R155 → R156**：
  - 纠正 R154 对 flag10 `0x4400` 候选的误标：`0xAEBC4`/`0xAEC84`/`0xAED1E` 是 wait 函数（`0xAEC6A`/`0xAED10`/`0xAEDE6`），真正发送者是 `0xAF648`/`0xAF6AA`/`0xAF7B6`；动态确认 `0xAF648` 与 `0xAF6AA` 各在 70 s 窗口实际执行 1 次，`0xAF7B6` 因 `0xAF79C` 未执行而为 0。
  - 区分 D582 的两个槽回调：交接文档的 `0xB81CC` 路径静态成立（`0xB8066` 注册、bit6、`0xAF372`、`set_flg(0xA,0x800)`），但当前 `g4b` 窗口 Task9 走状态 0/1 分支，实际槽为 `0xAE08A`，故 `0xB81CC=0`。
  - 发现并动态验证 `0xAF372` 的另一自然入口 `0xAF750`：70 s 内 `0xAF750=1`，`0xAF372` 确实执行——`[0x3F3FE]` bit1 `0→2→0` 脉冲（`0xAF376`/`0xAF432`）、`[0x45900]=5`（`0xAF3DA`）、`[0x3F064]=0xAF79C`（`0xAF3D2`）；因此 bit1 并非“从未置位”，而是被 `0xAF432` 清回的脉冲；writer1 的 16 次 `0xADEE2` 失败支路仍未撞上有效窗口（`0xADEE8=0`），未自然产生 `0xADFC2 set_flg(1,0x4000)`。
  - DMA 启动侧成立（`0xAF3E0` 置 `[0x208]` bit7 的静态闭环 + 90 s 专项 stw 实证），但完成侧 `0x80CBE`/`0xAF79C` 仍 0 命中；`[0x20D]&7` 观测为 0（`0x18→0x00`），从未等于 3，故交接文档要求的 `0x80CBE → 0xAF79C → 0xAF7B6` 尚未发生。
- **可继续追查的候选（尚未验证）**：
  - Task9 选择状态变量的自然写者：什么条件使分支从状态 0/1（`0xAD7A0`）切到状态 2（`0xAD7A4`），从而让 `0xB8066` 注册 `0xB81CC` 并直接走 `0xAF372`；
  - `[0x20D]&7==3` 的自然来源与 `0x80CBE` 的调用条件/DMA 完成中断建模缺口；
  - `[0x3F3FE]` bit1 的置位/清零时序窗口（`0xAF376` 置位后 `0xAF432` 清除）与 writer1 检查点 `0xADEDA/0xADEE2` 的调度竞态；
  - 仍依赖诊断的 G4b `flag4 0x800`（`setflg-on-pc=0x81720`）与 R155 已定位的 Task4 `flag7 0x2000`（`0x8EB7A`）阻塞点。
- **边界**：动态配置仍是 R154 `g4b` + `D300_A_D582=1` + `setflg-on-pc=0x81720` 诊断，非自然双固件打通；70 s 窗口内 `0xAF750→0xAF372` 只出现 1 次，具有事件稀疏性；专项 90 s stw 采样仅作补充观察，不纳入正式断言。无 C/H 改动。

## 5. 验证

| 项 | 结果 |
| --- | --- |
| `probe_r156_d582_handoff_flag10_closure.py` | **13 PASS / 0 FAIL**（静态 6 + 动态 6 + 汇总 1；11 个 70 s 运行） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | PASS（`qemu-system-fr` 重新链接成功） |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`b_count=56 xfers=25 cmd02_windows=2`） |
| `probe_acpu_uarts.py` | **7/7 PASS** |
| `probe_r111_tx_irq_spi_gate.py` | **11 PASS / 0 FAIL** |
| `audit_assertions.py qemu-fr/tools` | PASS（**320** 探针无恒真断言，77 WARN 待人工复核） |
| `audit_boundaries.py` | `env_total=594` / `device_vars=262` / `undocumented=87`（device 35 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | PASS（normal/head 均 PASS） |