# Round 154：默认关 `D300_A_D582` 接通 A 侧 `0x580/vec 0x1D` 外设通道，解锁 G6 writer2 并把 Task1 推过 G6 到第二次 `0x8C712`

> 探针：`qemu-fr/tools/probe_r154_d582_vec1d_g6_writer2.py`，**13 PASS / 0 FAIL**（静态 5 + 动态 7 + 汇总 1）。
> 工件：`results/analysis/artifacts/r154_d582_vec1d_g6_writer2/r154_d582_vec1d_g6_writer2.json`。
> 输入：用户附件 `d300_g6_d582_patch_bundle.zip` 中的 `d300_a_d582_default_off.patch` 与 `g6_w1_w2_vec1d_analysis.md`。
> 类型：默认关模型补丁（`qemu-fr/hw/fr/nikon_d300.c` 新增 `D300_A_D582`）+ 既有诊断开关驱动动态验证；Task1 越过 G6 仍依赖 `setflg-on-pc=0x81720` 诊断投 flag4 `0x800`，**不是全自然双固件联动打通**。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R153 已把 writer1 门链推进到 `0xADFC2` 反事实，但 G6 `flag1 0x4000` 三个写者的自然前置门仍未过。附件分析指出 A 侧 `0x580–0x58F` / `vec 0x1D` 通道与 R13 已建模的 `0x590–0x59F` / `vec 0x1E`（`D300_A_D592`）1:1 对称，且 G6-W1 的 `[0x44C92]` bit7 与 G6-W2 的 `[0x3F404]` bit7 汇合于 `0xAF4A6`。本轮回答四个问题：

1. 默认关 `D300_A_D582` 模型是否按补丁意图接入 `0x580–0x58F` 与 `vec 0x1D`，且不影响默认基线？
2. 打开 `D300_A_D582=1` 后，固件是否真正触发 vec `0x1D` ISR `0x080C24` 并进入 `0xAE08A` 高 nibble==3 支路？
3. 该通道是否让 G6 writer2（`0x8062A → 0x8062E`）自然执行，并把 writer1 推过 bit7 门？
4. Task1 从 G4b→G5→G6 能推进到哪里，剩余阻塞点是什么？哪些是自然效果、哪些仍是诊断反事实？

## 2. 模型与静态结论

### 2.1 默认关 `D300_A_D582` 外设模型

- `qemu-fr/hw/fr/nikon_d300.c` 在 D592 器件后、`d300_a_init` 前新增 `D300AD582`：`uint8_t regs[16]`、16 B MMIO 区域、`QEMUTimer`、`pending`；`d300_a_init` 仅在 `d300_env_on("D300_A_D582")` 时建 0.2 ms 虚拟定时器，并以 priority 3 `memory_region_add_subregion_overlap(..., 0x580, ..., 16)` 挂到 `0x580–0x58F`，访问宽度 1–2 字节、大端。
- 触发条件 `((regs[3] & 0x03u) == 0x03u) && (regs[5] & 0x10u)`；命中后 0.2 ms 定时回调置 `regs[5] |= 0x01` 并 `fr_request_irq(env, 0x1D, 0x10)`，打印 `FR-A-D582: vec 0x1D raised regs[5]=0x%02x`；撤销条件为触发位消失且 `regs[5] bit0=0` 时 `fr_cancel_irq(env, 0x1D)`。
- 补丁注释原写“`0x582(regs[3] bit1=1)`”，与实际字节偏移不符：`regs[3]` 对应 `0x583`，`regs[5]` 对应 `0x585`。本轮仅把注释修正为 `0x583(regs[3]) bits1/0=3、0x585(regs[5]) bit4=1`，未改模型触发/定时语义。
- `d300_ab_bridge.py` 中不存在 `D300_A_D582` 默认注入，默认关基线不变。

### 2.2 固件侧锚点

- `vec 0x1D` ISR `0x080C24`：保存现场后 `0x080C2E ldi 0x3F050`（槽地址）、`0x080C32 ldi 0x585`、`0x080C36 bandl u4=0xE` 清 `[0x585]` bit0；`0x080C38 ld` 取槽、`0x080C3A cmp`、`0x080C3C beq`、`0x080C40 call` 调用槽（注册为 `0xAE08A`），`0x080C44 call rel12=888` 清理并返回。
- 固件写 `0x580` 区：`0xAF558` 读 `[0x583]`，`0xAF564` 向 `0x582` 写 16 位，`0xAF56C/0xAF570` 向 `0x585` 写 `0x10`；`0xDD40C` 向 `[0x583]` 置 bits1/0=`0x03`，`0xDD414/0xDD418` 向 `[0x585]` 置 bit4=`0x10`；`0xB809E` 也写 `[0x583]=0x03`。
- `0xAE08A` 在 `0xAE104/0xAE108/0xAE10A` 按高 nibble==3 分支；`0xAE13A` 置 `[0x44C92]` bit6，`0xAE152/0xAE156` 置 `[0x3F404]` bit7。G6 writer2 在 `0x8062A btsth u4=8` 测 `[0x3F404]` bit7，为 1 时经 `0x8062E` 调用写者2。

## 3. 动态核验（默认关对照 25 s；D582 打开 50 s；并发 4；共 25 个运行）

动态配置：
- A 侧 `D300_A_D582=1` 通过 `watch_a` 传入（`p147.ZERO_W_A` 副本追加）。
- D582 主配置 `g4b`：`setflg-on-pc=0x81720` id4 bits `0x800`、`evtat-on-pc=0x0ADEB6` `evtat-set=0:4:2000`、`inject-on-pc=0x0ADEB6` vec `0x3E` level `0x1E` `inject-set-addr=0xB0` mask `0x0050`。
- 对照 `staged`：保留 R152 `setflg-on-pc=0x0A7FC6` id4 bits `0x100`、`evtat-set=0:4:2000,C0000000:4:800`。默认关 `off`：同 R152 配置但不设 `D300_A_D582`。
- B 侧三组均用 `D300_CF=1`/`D300_TIMER_TICK=1`/`MS=2`/`VEC=0x18`/`LVL=0x08`/`MAX=0`。

| 用例 | 目标 | 命中/采样 | 关键判定 | 桥 |
| --- | --- | --- | --- | --- |
| D1 D582 通道生效 | `0x80C24` / `0xAE13A` / `0xAE156`；`FR-A-D582` 计数 | 16 / 16 / 16（reglog 上限）；日志 2831、2854、2831 条 | vec `0x1D` ISR 真正执行并进入 `0xAE08A` 高 nibble==3 支路；首行 `FR-A-D582: vec 0x1D raised regs[5]=0x11` | 均 `spi` |
| D2 G6 writer2 解锁 | `0x8062A` / `0x8062E` | 16 / 16 | `[0x3F404]` bit7 置位后 writer2 守卫与入口均持续命中 | 均 `spi` |
| D3 Task1 越过 G6 | `0x81720` / `0x81732` / `0x8195E` / `0x81960` / `0x8196E` / `0x81970` | 1 / 1 / 1 / 1 / 1 / **0** | G4b→G5→G6 逐门返回，`0x81960` 后两次调用 `0x8C712`，第二次 `0x8196E` 进入后阻塞，未回到 `0x81970` | 均 `spi` |
| D4 writer1 前置门 | `0xADEDA`；`0xADEE8` / `0xADFC2`；`0xAEBC4` / `0xAEC84` / `0xAED1E` | 16；0 / 0；0 / 0 / 0 | D582 让 writer1 越过 `0xADED0` bit7 检查到达 `0xADEDA`，但仍未进入 `0xADEE8 wai_flg(10,0x4400,2)` 与 `0xADFC2`；flag10 `0x4400` 三个潜在投递点仍全 0 | 均 `spi` |
| D5 默认关对照 | 不设 `D300_A_D582`，R152 main，25 s | `FR-A-D582=0`；`0x80C24`/`0xAE13A`/`0x8062E`/`0xADEDA` 全 0；`0x8195E=1` | 器件未实例化、默认环境零改动；既有 R152 链仍到 G6 `0x8195E` | 均 `spi` |
| D6 staged 对照 | D582 开但保留 R152 staged evtat | `0x81720=1`、`0x81732=0`、`0x8195E=0`；日志 2638 条 | D582 本身不投 G4b flag4 `0x800`；`0xADEB6` 后续不再命中导致第二条 `C0000000:4:800` 不投递，Task1 停在 G4b | 均 `spi` |
| D7 全局 | 25 个运行（17 g4b + 3 staged + 5 off） | 25/25 `phase=spi`、`error=None` | `b_count=534–764`（off 534–538；D582 50 s 760–764），无异常 | 均 `spi` |

关键观察：

1. **D582 通道真实工作**：`0x80C24` ISR 与 `0xAE13A`/`0xAE156` 均饱和到 reglog 上限 16；`FR-A-D582` 日志在 50 s 窗口内 2589–2854 条，首行为 `vec 0x1D raised regs[5]=0x11`。日志洪泛来自模型触发位保留：ISR 清 `[0x585]` bit0 的写回会再次调用 `d300_a_d582_update`，此时 `regs[3]&3` 与 `regs[5]&0x10` 仍满足且 `pending` 已被回调清 0，于是重新装载 0.2 ms 定时器。该行为是所附补丁的既有语义，本轮不改模型；建议后续单独评估是否改为边沿/清除 arm 位再触发。
2. **G6 writer2 首次自然进入**：`0x8062A` 与 `0x8062E` 在 `g4b` 配置下均命中 16 次，证明 `0xAE156` 置 `[0x3F404]` bit7 后 writer2 不再被 `0x8062A` 恒跳过；这是本轮补丁最核心的正面效果。默认关 `off` 下 `0x8062E=0`，对照成立。
3. **Task1 在不改固件 RAM 的前提下被诊断事件链推过 G6**：`0x81720`（G4b）→ `0x81732`（G5）→ `0x8195E`（G6 `wai_flg(1,0x4000,2)`）→ `0x81960`→`0x8196E`（第二次 `call 0x8C712`）依次命中；`0x81970=0`，说明 Task1 阻塞在第二次 `0x8C712` 内部，尚未执行 `0x8199A`/`0x819DE` 置 `[0x3F40C] |= 0x02`。G4b 的继续推进依赖 `setflg-on-pc=0x81720` 合成 flag4 `0x800`（D6 证明 D582 本身不产生它），因此是“D582 + 1 个既有诊断开关”的联动推进，不是零诊断自然打通。
4. **writer1 仍缺后端门**：`0xADEDA` 命中 16 次而 `0xADEE8=0`、`0xADFC2=0`，与 R153 静态门链一致（`0xADEDA` 之后还要过 `[0x3F3FE]` bit1 门；本轮未单独给 `0xADEDE` 打点），writer1 仍未进入 `wai_flg(10,0x4400,2)`；flag10 `0x4400` 的三个潜在投递点 `0xAEBC4`/`0xAEC84`/`0xAED1E` 仍全 0。

## 4. 对既有结论的推进与边界

- **R153 → R154**：
  - 将附件默认关模型 `D300_A_D582` 正式落入 `qemu-fr/hw/fr/nikon_d300.c`，不改默认环境变量与默认基线；D592 与既有 R152 链零回归（`off` 对照 25 s 无 `FR-A-D582`、`0x8195E=1`）。
  - 动态实证 `0x580–0x58F / vec 0x1D` 通道能触发 `0xAE08A` 高 nibble==3 支路，使 G6 writer2 `0x8062A/0x8062E` 首次自然执行（此前 R149 静态观察 `0x8062E=0`）。
  - 在 `setflg-on-pc=0x81720` 诊断配合下，Task1 首次完整越过 G6 `0x8195E` 到达 `0x81960`，并暴露下一阻塞点为第二次 `0x8C712` 调用（`0x8196E` 进入、`0x81970=0`）。
  - 明确 D582 的正面作用范围：只解锁 writer2 前置门与 writer1 的 bit7 检查；writer1 仍停在 `0xADEE8` 之前，flag10 `0x4400` 与 G4b flag4 `0x800` 的自然来源仍缺失。
- **可继续追查的候选（尚未验证）**：
  - `0x8C712` 第二次调用的内部阻塞点（从 `0x8196E call` 进入后卡住，需反汇编/动态定位其 wait 或轮询点），这是当前 Task1 的新阻塞点。
  - writer1 在 `0xADEDA` 与 `0xADEE8` 之间的 `[0x3F3FE]` bit1 门自然来源，以及 flag10 `0x4400` 三个投递点 `0xAEBC4`/`0xAEC84`/`0xAED1E` 的调用条件。
  - G4b flag4 `0x800` 的自然来源（`0x81720 wai_flg(4,0x800,2)`），用于替代 `setflg-on-pc=0x81720`。
  - 评估 `D300_A_D582` 的持续重武装语义：是否应增加 arm 位清除/边沿触发条件，避免约 2.6k–2.9k 次/50 s 的中断洪泛与运行速度下降；同时确认补丁注释修正后的寄存器偏移描述与实现一致。
- **边界**：本轮新增默认关环境变量 `D300_A_D582`，默认不注入；动态仅使用既有 `setflg-on-pc`/`evtat-on-pc`/`inject-on-pc`/`reglog-on-pc` 与 B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`，不做 RAM poke、不伪造 B 侧字节。`setflg-on-pc=0x81720` 投 flag4 `0x800` 是诊断事件，不能宣称自然双固件联动已打通；50 s 观察窗也不能排除更长窗口内自然投递或重启。

## 5. 验证与边界

| 项 | 结果 |
| --- | --- |
| `probe_r154_d582_vec1d_g6_writer2.py` | **13 PASS / 0 FAIL**（静态 5 + 动态 7 + 汇总 1） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | PASS（`qemu-system-fr` 重新链接成功） |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`b_count=56 xfers=25 cmd02_windows=2`） |
| `probe_acpu_uarts.py` | **7/7 PASS** |
| `probe_r111_tx_irq_spi_gate.py` | **11 PASS / 0 FAIL** |
| `probe_r153_writer1_gate_chain_af6f0_bit7_clear.py`（默认关回归） | **12 PASS / 0 FAIL** |
| `audit_assertions.py qemu-fr/tools` | PASS（**318** 探针无恒真断言，77 WARN 待人工复核） |
| `audit_boundaries.py` | `env_total=594` / `device_vars=262` / `undocumented=87`（device 35 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | PASS（normal/head 均 PASS） |

诚实边界：25 个运行桥均保持 `phase=spi`、`error=None`；D582 打开的 20 个运行均有约 2.6k–2.9k 条 `FR-A-D582` 中断触发日志，寄存器日志命中数按上限 16 饱和（以日志计数与命中非零判定）。Task1 越过 G6 依赖 `setflg-on-pc=0x81720` 诊断 flag4 `0x800`；writer1 的唯一动态推进仅到 `0xADEDA`，未自然产生 flag1 `0x4000` 的第二个写者闭环。

## 6. R156 勘误（2026-12-29）

- **flag10 `0x4400` 投递点误标**：R154 §2/§4/§5 将 `0xAEBC4`/`0xAEC84`/`0xAED1E` 称为 flag10 `0x4400` 的“潜在投递点”有误。R156 核验二者是**等待函数入口**（内部 `0xAEC6A`/`0xAED10`/`0xAEDE6` 为 `sys_wai_flg(0xA,0x4400,2)`），真发送点仅 **`0xAF648`**（`sys_set_flg(0xA,0x4000)`）、**`0xAF6AA`** 与 **`0xAF7B6`**（`sys_set_flg(0xA,0x0400)`）。见 [`r156_d582_handoff_flag10_closure.md`](r156_d582_handoff_flag10_closure.md)。
- **D582 槽路径补充**：R154 只列出 D582 槽 `[0x3F050]` 的 `0xAE08A` 路径（Task9 状态 0/1 → `0xAD7A0→0xADE7E`）。R156 确认还存在静态合法的 **`0xB81CC`** 路径：Task9 状态 2 `0xAD7A4→0xB7F6E→0xB8066` 注册 `0xB81CC` 到 `[0x3F050]`（`0xB81CC` 调 `0xAF5E2`、置 `[0x44C92]` bit6、调 `0xAF372`、`set_flg(0xA,0x800)`）；当前 R154 g4b 窗口未走该分支（`0xAD7A0=1`/`0xAD7A4=0`/`0xB81CC=0`）。
