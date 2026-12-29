# Round 153：`0xAF6F0` 才是 `[0x44C92]` bit7 的真实清零点；writer1 完整门链反事实首次推进到 `0xADFC2 set_flg(1,0x4000)`

> 探针：`qemu-fr/tools/probe_r153_writer1_gate_chain_af6f0_bit7_clear.py`，**12 PASS / 0 FAIL**（静态 4 + 动态 7 + 汇总 1）。
> 工件：`results/analysis/artifacts/r153_writer1_gate_chain_af6f0_bit7_clear/r153_writer1_gate_chain_af6f0_bit7_clear.json`。
> 类型：静态取证 + 既有默认关诊断开关反事实（不改 C/H、不新增环境变量、不新增 RAM 写开关；仅在既有 `poke-on-pc`/`evtat-set` 诊断属性下写 RAM/投事件；只读 `reglog-on-pc`/`stw-*`）；明确为诊断反事实，**不是自然打通**。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R152 把 Task1 首次推到 G6 `0x8195E`，并观察到 ch0 回调 `0xAF4CC` 已把 `[0x44C92]` bit7 置 1（转储 `0x81`），但在 writer1 检查点 `0xADED0` 转储为 `0x70/00/00/08`（bit7=0），`0xADEDA` 始终 0。R152 将 bit7 被清归因于 `0xAF3E4` 写高 nibble `0x70` 的“覆盖/清零”。

本轮回答四个问题：
1. `[0x44C92]` bit7 与 `[0x3F3FE]` bit1 的真实清零指令分别在哪里？`0xAF3E4` 是否直接清 bit7？
2. `0xAF3E4` 在自然基线中由谁反复调用？调用条件是什么？
3. writer1 从 `0xADEB6` 到 `0xADFC2 set_flg(1,0x4000)` 之间有哪些门？逐门补足后能否实际执行到 `0xADFC2`？
4. 反事实推进与自然双固件联动的边界在哪里？

## 2. 静态结论

### 2.1 `0xAF3E4` 的真实调用者与 bit7/bit1 清零点

- `0xAF6C8` 入口保存寄存器后，`0xAF6CA ldi 0x458FF,r4`、`0xAF6CE st`、`0xAF6D0 ldub`、`0xAF6D6 add2 m4=0xF`（减 1）、`0xAF6D8 stb`、`0xAF6DA ldub`、`0xAF6DC cmp 0`、`0xAF6DE bne -> 0xAF72E 返回`；计数器 `[0x458FF]` 初值 `0xFA` 由 `0xAF450..0xAF456` 在 `0xAF436` 内写入。调用者为 `0x80700 ldi 0xAF6C8,r12` + `0x80704 call ri=0xc`。
- 计数归零后 `0xAF6E0 mov r8=0x44C90 -> r0`、`0xAF6E2 add 1 -> [0x44C91]`、`0xAF6E4 btsth u4=1` 测 `[0x44C91]` bit4：
  - bit4=0：`0xAF6E8 call 0xAF3E4`、`0xAF6EA call:d 0xAF5E2`，随后 `0xAF6F0 bandh u4=7`（在 `[0x44C92]` 上）**显式清 bit7**。
  - bit4=1：`0xAF6E6 bne -> 0xAF718`，清 `[0x44C91]` bit4 并置 flag1 `0x200`，跳过 `0xAF3E4`/`0xAF5E2` 与 bit7 清零。
- `0xAF3E4` 只做 `ldi 0x44C90; st; ldub; and 0xFFFFFF0F; or 0x70; stb`，把 `[0x44C90]` 高 nibble 写成 `0x70`，并在 `0xAF432 bandl u4=0xD` 清 `[0x3F3FE]` bit1；**它不直接写 `[0x44C92]`**。
- bit7 置位点为 `0xAF4CC borh u4=8`（`[0x44C92]` `0x01→0x81`）、bit1 置位点为 `0xAF376 borl u4=2`（`[0x3F3FE]` `0x00→0x02`），bit1 的另一个置位点为 `0xAF43E borl u4=2`（`[0x44C92]`）。

### 2.2 writer1 完整门链与 flag10 `0x4400` 潜在投递点

- `0xADED0 btsth u4=8` 测 `[0x44C92]` bit7 → `0xADEDA ldi 0x3F3FE` / `0xADEDE btstl u4=2` 测 `[0x3F3FE]` bit1 → `0xADEE8..0xADEF6 int` = `wai_flg(10,0x4400,2)` → `0xADEFA mov` / `0xADEFE btsth u4=4` 测 `[0x44C92]` bit6 → `0xADF30 call 0xB57F8` → `0xADF36 btstl u4=2` 测 `[0x44C90]` bit1 → `0xADF7C ldi 0x3F0EA` / `0xADF80 btstl u4=2` / `0xADF82 bne.d` → `0xADFBA ldi 0x4000` / `0xADFBE ldi8 0xD0` / `0xADFC2 int` = `set_flg(1,0x4000)`。
- 静态定位到 flag10 `0x4400` 的三个潜在投递分支位于 `0xAEBC4`（`0xAEBCA ldi 0x458F4`）、`0xAEC84`（`0xAEC8A ldi 0x458F4`）、`0xAED1E`（`0xAED24 ldi 0x44C90`），对应 `0xAEC60`/`0xAED06`/`0xAEDDC ldi 0x4400`，并在 `0xAEC58 btsth` 条件分支下投递。

## 3. 动态核验（28 s；默认关诊断反事实；并发 4）

基线配置沿用 R152 main：A 侧 `setflg-on-pc=0x0A7FC6` id4 bits `0x100`、`evtat-on-pc=0x0ADEB6` `evtat-set=0:4:2000,C0000000:4:800`、`inject-on-pc=0x0ADEB6` vec `0x3E` level `0x1E` `inject-set-addr=0xB0` `inject-set-mask=0x0050`；B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`/`MS=2`/`VEC=0x18`/`LVL=0x08`/`MAX=0`。
反事实配置在此基础上增加 `poke-on-pc=0xAF6F2`、`poke-set=44C90:0200,44C92:C000,3F3FE:0200,3F0EA:0200`、`poke-max=64`，并把 `evtat-set` 改为 `0:4:2000,0:A:4400,C0000000:4:800`。本轮共 **28 个运行**（12 基线 reg + 2 非侵入 STW + 10 全量反事实 reg + 4 对照），全部 `phase=spi`、`error=None`，`b_count=521–564`。

| 用例 | 目标 | 命中/采样 | 关键判定 | 桥 |
| --- | --- | --- | --- | --- |
| D1 基线清零链活跃 | A `0xAF6E8`/`0xAF6F0`/`0xAF432`/`0xAF372`/`0xADED0` | 12/12/12/13/12 | 计数归零支路持续执行清 bit7 与清 bit1，回调置位与 writer1 检查持续活跃 | 均 `spi` |
| D2 基线 writer1 被锁 | A `0xADEDA`/`0xADEE8`/`0xADFC2`；`0xAEBC4`/`0xAEC84`/`0xAED1E` | 全 0 | 下游门全未命中；flag10 `0x4400` 三个潜在投递函数也全 0 | 均 `spi` |
| D3 非侵入写监视 | `stw-addr=0x44C92` 与 `0x3F3FE`（len 2，max 4000） | `0xAF6F0` 80→00 12 次；`0xAF4CC` 01→81 13 次；`0xAF3E4` 写 `[0x44C92]` 0 次；`0xAF432` 02→00 12 次；`0xAF376` 00→02 13 次 | bit7 清零确由 `0xAF6F0` 完成，bit1 清零确由 `0xAF432` 完成；`0xAF3E4` 不写 `[0x44C92]` | 均 `spi` |
| D4 全量反事实 | A `0xADEDA`/`0xADEE8`/`0xADF08`/`0xADF36`/`0xADF3A`/`0xADF62`/`0xADF80`/`0xADFBA`/`0xADFC2`/`0xAE082` | 全 1 | writer1 逐门全部通过并执行到 `0xADFC2`，返回点 `0xAE082` 命中 | 均 `spi` |
| D5 `0xADFC2` 参数 | `0xADFC2` 首命中寄存器 | `r4=1`、`r5=0x4000`、`r12=0xFFFFFFD0`；poke 1 次（steps `2,553,626,036`） | 实参就是 `set_flg(1,0x4000)`；4 组 RAM 恢复全部生效 | `spi` |
| D6 对照 | no4400（去掉 `0:A:4400`）；partial（去掉 `44C90:0200,3F0EA:0200`）；af434（`poke-on-pc=0xAF434`） | no4400 `0xADEE8=1`/`0xADF08=0`；partial `0xADF3A=0`；af434 `0xADEDA=0` | 无 flag10 `0x4400` 卡在 wait；缺 bit1 门卡在 `0xADF36→0xADF3A`；早于 `0xAF6F0` 恢复 bit7 会被随后清掉 | 均 `spi` |
| D7 全局 | 28 个运行 | 28/28 `phase=spi`、`error=None` | `b_count=521–564`，无异常 | 均 `spi` |

关键观察：

1. **纠正 R152 的清零归因**：非侵入 STW 实测 `[0x44C92]` 后期写序列中 `0xAF4CC` 12–13 次置 bit7（`01→81`）、`0xAF6F0` 12 次清 bit7（`80→00`），`0xAF3E4` 对 `[0x44C92]` 写 0 次；`[0x3F3FE]` 由 `0xAF376` 13 次置 bit1、`0xAF432` 12 次清 bit1。`0xAF3E4` 的真实重复调用者是 `0xAF6E8`（`0xAF6C8` 计数归零路径），而不是 `0xADE30`。
2. **writer1 门链反事实逐门可过**：在 `0xAF6F2` 恢复 `[0x44C90]` bit1、`[0x44C92]` bit7/bit6、`[0x3F3FE]` bit1、`[0x3F0EA]` bit1，并只在 `0xADEB6` 的 evtat 中补投 flag10 `0x4400`，writer1 实测依次命中 `0xADEDA → 0xADEE8 → 0xADF08 → 0xADF36 → 0xADF3A → 0xADF62 → 0xADF80 → 0xADFBA → 0xADFC2 → 0xAE082`，并在 `0xADFC2` 以 `r4=1,r5=0x4000,r12=0xFFFFFFD0` 发出 `set_flg(1,0x4000)`。
3. **对照把阻塞点钉死在每一道门**：仅恢复 bit7/bit1（`0xAF434`）不足以过 `0xADEDA`（被 `0xAF6F0` 清掉）；`0xAF6F2` 恢复全部位但不补 flag10 `0x4400`，`0xADEE8` 命中 1 次后卡在 wait、`0xADF08=0`；去掉 `[0x44C90]` bit1 和 `[0x3F0EA]` bit1，走到 `0xADF36` 后 `0xADF3A=0`。

## 4. 对既有结论的推进与边界

- **R152 → R153**：
  - 修正 R152 把 bit7 清零归因于 `0xAF3E4` 的表述：`0xAF3E4` 只写 `[0x44C90]` 高 nibble `0x70` 并清 `[0x3F3FE]` bit1，真正清 `[0x44C92]` bit7 的指令是 `0xAF6F0 bandh u4=7`，由 `0xAF6C8` 计数 `[0x458FF]` 归零后的 `0xAF6E8` 支路触发。
  - 静态 + 动态完整串出 writer1 门链（bit7 → `[0x3F3FE]` bit1 → flag10 `0x4400` → `[0x44C92]` bit6 → `[0x44C90]` bit1 → `[0x3F0EA]` bit1 → `0xADFC2`），并用反事实首次让 writer1 实际执行 `set_flg(1,0x4000)`。
  - 明确自然基线的三个空缺：flag10 `0x4400` 三个潜在投递函数 `0xAEBC4`/`0xAEC84`/`0xAED1E` 在 28 s 基线全 0；`[0x44C92]` bit6、`[0x44C90]` bit1、`[0x3F0EA]` bit1 的自然置位源仍未定位。因此本轮只是把 writer1 的门链与反事实通道打通，**不等于自然路径解锁 G6 写者**。
- **可继续追查的候选（尚未验证）**：
  - `0xAEBC4`/`0xAEC84`/`0xAED1E` 的调用者与触发条件（自然 flag10 `0x4400` 来源），以及 `0xB81D8 borh u4=4`（置 `[0x44C92]` bit6）与 `[0x44C90]` bit1、`[0x3F0EA]` bit1 的自然写者。
  - `0xAF6C8` 计数初值 `0xFA` 的调度周期与 `0xAF436` 重装入口，以及 `[0x44C91]` bit4 自然为 1 的路径（会走 `0xAF718` 跳过清零并置 flag1 `0x200`）。
  - R152 已知 `evtat` 步 `0xC0000000` 投 flag4 `0x800`；本轮反事实让 writer1 在 `0xAE082` 返回后不再回到 `0xADEB6`，两者无法在同一 run 中简单合并宣称，需另找不依赖 `0xADEB6` 二次命中的事件投递点。
- **边界**：仅使用既有默认关诊断属性（`setflg-on-pc`、`evtat-on-pc`/`evtat-set`、`inject-on-pc` 系列、`poke-on-pc`/`poke-set`/`poke-max`、`reglog-on-pc`、`stw-*`、B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`），不改 C/H、不新增环境变量、不伪造 B 侧交互；`poke-set` 在 `0xAF6F2` 直接改写 4 组 RAM（`44C90:0200,44C92:C000,3F3FE:0200,3F0EA:0200`）是明确的反事实注入，`evtat` 的 `0:A:4400` 是合成 flag10 事件排程。**不能宣称自然双固件联动已打通**；28 s 观察窗也不能排除更长窗口内自然投递函数被调用。

## 5. 验证与边界

| 项 | 结果 |
| --- | --- |
| `probe_r153_writer1_gate_chain_af6f0_bit7_clear.py` | **12 PASS / 0 FAIL**（静态 4 + 动态 7 + 汇总 1） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | PASS（`qemu-system-fr` 重新链接成功） |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`b_count=56 xfers=25 cmd02_windows=2`） |
| `probe_acpu_uarts.py` | **7/7 PASS** |
| `probe_r111_tx_irq_spi_gate.py` | **11 PASS / 0 FAIL** |
| `audit_assertions.py qemu-fr/tools` | PASS（**317** 探针无恒真断言，77 WARN 待人工复核） |
| `audit_boundaries.py` | `env_total=593` / `device_vars=261` / `undocumented=87`（device 35 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | PASS（normal/head 均 PASS） |

诚实边界：28 个运行桥均保持 `phase=spi`、`error=None`（`b_count=521–564`）；所有 writer1 通过均依赖 `poke-on-pc=0xAF6F2` 的 4 组 RAM 反事实恢复和 `evtat-set` 的合成 flag10 `0x4400`。观察窗只覆盖 28 s，不能排除更长窗口自然调用 `0xAEBC4`/`0xAEC84`/`0xAED1E` 或自然置位 `[0x44C92]` bit6 / `[0x44C90]` bit1 / `[0x3F0EA]` bit1 的可能。
