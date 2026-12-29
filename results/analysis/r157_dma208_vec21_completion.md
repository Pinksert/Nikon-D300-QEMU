# Round 157：A 侧低页 DMA208 完成模型补齐与 vec `0x21`→flag10 `0x0400` 首次闭环

> 探针：`qemu-fr/tools/probe_r157_dma208_vec21_completion.py`，**13 PASS / 0 FAIL**（静态 6 + 动态 6 + 汇总 1）。
> 工件：`results/analysis/artifacts/r157_dma208_vec21_completion/r157_dma208_vec21_completion.json`。
> 模型改动：`qemu-fr/hw/fr/nikon_d300.c` 新增默认关 `D300_A_DMA208=1` 低页 `0x208–0x20F` DMA 完成器件（不改默认路径、不改桥接器默认 env）。
> 类型：静态闭环 + 默认关模型补齐 + R154 `g4b`/`D300_A_D582=1` 70 s 动态验证；不做 RAM poke、不伪造 B 侧字节。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R156 指出 `0xAF372` 在启动侧全部成立（置 `[0x3F3FE]` bit1、注册 `0xAF79C`→`[0x3F064]`、写 `[0x45900]=5`、置 `[0x208]` bit7），但完成侧 `0x80CBE`/`0xAF79C`/`0xAF7B6` 始终 0，`[0x20D]&7` 从未等于 3。本轮回答：

1. `0x80CBE` 所在代码究竟属于哪个中断入口？谁来分发 `[0x3F064]`？
2. `[0x20D]&7==3` 由固件产生还是外部 DMA 硬件产生？
3. QEMU 默认是否具备该 DMA 完成/vec `0x21` 事件源？
4. 若用**默认关**模型补齐该事件，能否真正执行 `vec 0x21 → 0xAF79C → 0xAF7B6 set_flg(0xA,0x0400)`？writer1 `0xADEE8`/`0xADFC2` 是否随之解锁？

## 2. 静态核验

### 2.1 `0x80CB6` 是 vec `0x21` ISR；`0x80CBE` 是槽分发路径的一部分

- 向量表 `0xFFF78`（`0xFFC00 + (255-0x21)*4`）值 = **`0x00080CB6`**。
- `0x80CB6..0x80CD8`：
  - `0x80CBE ldi r4=0x3F064` → `0x80CC4 ld` 取槽 → `0x80CC8 beq` 空槽跳过 → `0x80CCA/0x80CCC` 间接调用槽函数；
  - `0x80CCE bra rel9=4` 跳 `0x80CD6`；**延迟槽 `0x80CD0 ldi r0=0x20D` 执行后被跳过的是 `0x80CD4 bandl #8`**；
  - `0x80CD6 call 0x81336`（中断退出/EOI）。
- 因此**非零槽成功路径不会执行 `0x80CD4 bandl #8`**：`0x80CD4` 仅在槽为 0 的空路径执行（`bandl #8` 即 `&0xF8`，清低 3 位）。真实成功路径中 `[0x20D]=0x1B` 保持到 `0xAF3E4` 清理无条件清 `[0x20C]`。

### 2.2 `0xAF79C` 完成码门与 `0xAF7B6` 发送点

- `0xAF79E ldi 0x20D` → `0xAF7A2 ldub` → `0xAF7A4 ldi #7` → `0xAF7A6 and` → `0xAF7A8 cmp #3` → `bne` 走 `0xAF7B8→0xAF7BA`（清 `[0x44C92]` bit6、调 `0xB03E4`）。
- 命中 `&7==3`：`0xAF7AC ldi8 r4=0xA`、`0xAF7AE ldi20 r5=0x400`、`0xAF7B2 ldi8 r12=0xD0`、`0xAF7B6 int #0x40` = `sys_set_flg(0xA,0x0400)`。
- 全镜像对 `[0x20D]` 的立即数引用仅 **2 处**：`0x80CD0`（空槽路径）与 `0xAF79E`（回调读取）；**没有任何固件指令把 `[0x20D]` 低 3 位写成 3**，该状态只能由 DMA 完成硬件状态机置入。

### 2.3 QEMU 原有缺口与本轮默认关模型 `D300_A_DMA208`

- 原 QEMU `d300-a` 把 `FR_MMIO_BASE..+0x1000` 映射为普通 `d300-a.mmio` RAM；全 `hw/fr` 无任何 `fr_request_irq(...,0x21,...)`，所以 `[0x20D]` 只是普通内存字节，永不变 3，vec `0x21` 永不投递。
- 新增 `D300ADma208`（**默认关，`D300_A_DMA208=1`**）：
  - MMIO `0x208–0x20F`（8 字节，大端 1/2/4 字节访问，优先级 3 叠在低页 RAM 上）；
  - 写 `0x208` bit7=1（`0xAF3E0` 启动写）后 0.2 ms 触发：`regs[5] |= 0x0B`（`[0x20D]` 低 3 位=3、bit3=1）并 `fr_request_irq(env, 0x21, 0x10)`；
  - `fired` 锁存保证同一轮启动只触发一次（ISR 修改 `[0x20D]` 不会重复武装）；
  - 写 `0x208` bit7=0（`0xAF426` 清理写 0）时 `timer_del`、`fired=0`、`fr_cancel_irq(0x21)`；
  - 桥接器默认 env 未注入 `D300_A_DMA208`（零回归默认关）。

## 3. 动态验证（70 s；R154 `g4b` + `D300_A_D582=1`；并发 5；共 10 个运行）

配置：A 侧 `D300_A_D582=1`（开 DMA208 的运行另加 `D300_A_DMA208=1`）、`setflg-on-pc=0x81720` 诊断、`inject-on-pc=0x0ADEB6` vec `0x3E` level `0x1E`、`evtat-set=0:4:2000`；所有运行 `stw-addr=0x208` len 8；B 侧 `D300_CF=1`/`D300_TIMER_TICK=1` 同前。

| 用例 | 运行 / 目标 | 关键结果 |
| --- | --- | --- |
| D1 默认关对照 | 2 个 off（reglog `0xAF7B6`） | 无 `FR-A-DMA208` 日志、无 `受理中断 vec=0x21`、`0xAF7B6=0`；`phase=spi`，`b_count=944/946` |
| D2 模型触发与 vec `0x21` 受理 | 8 个 on | **5/8 触发**：`FR-A-DMA208: vec 0x21 raised status=0x1b` ×5；`受理中断 vec=0x21 ... -> 0x00080cb6` ×5；`status` 低 4 位含 0x0B |
| D3 启动写与模型联动 | 全部 on 的 stw `[0x208]` | 5 个触发运行均捕获 `0xAF3E0` `[0x208]` `0x18→0x98`（bit7 置位），随后 `0xAF426` 清 `[0x208]` 为 0 |
| D4 `0xAF7B6` 真执行 | 4 个 on（reglog `0xAF7B6`） | 2 次命中（`on_af7b6_1/3`），`r4=0xA`、`r5=0x400`、`r12=0xFFFFFFD0`（低 8 位 `0xD0`）；即 flag10 `0x0400` 由 DMA 完成回调真正发出 |
| D5 完成状态持久与清理 | 全部 on 的 stw `[0x20C]` | 5 个触发运行均捕获 `0xAF42C` 清 `[0x20C]` 前旧字 `0x041b0002`（`[0x20D]=0x1B`，低 3 位=3、bit3=1）→ `0x0`；证实 ISR 成功路径未执行空槽 `0x80CD4`，状态一直保留到清理 |
| D6 writer1 边界 | 2 个 on（`0xADEE2`）+ 2 个 on（`0xADFC2`） | `0xADEE2` 合计 **32 次**失败支路；`0xADFC2` **0 次**；全部 10 运行 `phase=spi`/`error=None`，`b_count=944–948`，D582 计数 2435–2848 |

**时间线样本（`on_af7b6_1`）**：`0xAF3E0` 启动写 step 2,593,421,672 → 模型触发/中断及 `0xAF7B6` 命中 step 2,593,426,960（+5,288 步）→ `0xAF426/0xAF42C` 清理 step 2,593,427,076（+5,404 步）。`[0x3F3FE]` bit1 的“置位→清理”窗口仅约 5.4k 步，远短于 writer1 循环周期；其他 3/8 on 运行因 `0xAF750→0xAF372` 稀疏未命中启动写（模型不触发）。

## 4. 推进结论与剩余阻塞

1. **完成侧器件缺口已定位并补齐（默认关）**：QEMU 原低页 `0x208–0x20F` 是普通 RAM、无 vec `0x21`；新增 `D300_A_DMA208` 后，`0xAF3E0` 启动 → `[0x20D]=0x1B` → vec `0x21` ISR `0x080CB6` → `[0x3F064]=0xAF79C` → `0xAF7B6` 首次真正执行，**flag10 `0x0400` 自然投递路径打通**（在 `D300_A_D582=1` + g4b 诊断底座上）。
2. **修正 R156 对 `0x80CBE`/清状态的表述**：`0x80CBE` 是 `0x080CB6` ISR 内读 `[0x3F064]` 槽的分发段；成功槽路径因 `bra` 延迟槽跳过 `0x80CD4 bandl #8`，`[0x20D]` 的低 3 位/bit3 状态实际由 `0xAF3E4` 清理 `[0x20C]` 整字清 0。
3. **writer1 仍未打通**：`0xAF7B6` 发 flag10 `0x0400` 后，writer1 检查点仍需同时看到 `[0x44C92]` bit7、`[0x3F3FE]` bit1（窗口仅约 5.4k 步）与 flag10 `0x4400`；本轮 writer1 仍 32 次走 `0xADEE2` 失败支路、`0xADFC2` 0 次，未产生 `set_flg(1,0x4000)`。下一阻塞点收敛为 **`[0x3F3FE]` bit1 生命周期与 writer1 调度相位错位**（bit1 在 `0xAF3E4` 清理时被 `0xAF432` 清掉，早于 writer1 的 `0xADEDA/0xADEE8` 检查），而非 DMA 完成缺失。
4. **边界**：`D300_A_DMA208` 是 0.2 ms 固定延迟、固定 vec `0x21` 级别 `0x10` 的诊断模型（未按真实 DMA 传输长度建模，也未查证固件 ICR 对该向量的动态优先级）；5/8 on 运行触发说明 `0xAF372` 入口仍受 70 s 稀疏性限制；整套链仍依赖 `D300_A_D582=1` 与 `setflg-on-pc=0x81720` 诊断，**非自然双固件打通**；未做 RAM poke、未伪造 B 侧字节。

## 5. 验证

| 项 | 结果 |
| --- | --- |
| `probe_r157_dma208_vec21_completion.py` | **13 PASS / 0 FAIL**（静态 6 + 动态 6 + 汇总 1；10 个 70 s 运行） |
| 构建 `qemu-fr/tools/wsl_build.sh`（-Werror） | PASS（新增模型编译并链接 `qemu-system-fr` 成功） |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`b_count=56 xfers=25 cmd02_windows=2`） |
| `probe_acpu_uarts.py` | **7/7 PASS** |
| `probe_r111_tx_irq_spi_gate.py` | **11 PASS / 0 FAIL** |
| `audit_assertions.py qemu-fr/tools` | PASS（**321** 探针无恒真断言，77 WARN 待人工复核） |
| `audit_boundaries.py` | `env_total=595` / `device_vars=263` / `undocumented=88`（device 36 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | PASS（normal/head 均 PASS） |