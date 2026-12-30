# R239：默认关 `D300_A_FRT_BE_LATCH` 双比较通道硬件契约模型落地，Task 1 走完 `0x81400` 并越过 G6 推进至 `0x8C79C`

- **日期**：2026-12-31
- **对应探针**：[`qemu-fr/tools/probe_r239_frtbe_latch_model_task1_post_g6_advance.py`](../../qemu-fr/tools/probe_r239_frtbe_latch_model_task1_post_g6_advance.py)
- **工件 JSON**：[`artifacts/r239_frtbe_latch_model_task1_post_g6_advance/r239_frtbe_latch_model_task1_post_g6_advance.json`](artifacts/r239_frtbe_latch_model_task1_post_g6_advance/r239_frtbe_latch_model_task1_post_g6_advance.json)
- **模型改动**：[`qemu-fr/hw/fr/nikon_d300.c`](../../qemu-fr/hw/fr/nikon_d300.c)（新增默认关子开关 `D300_A_FRT_BE_LATCH`，需与 `D300_A_FRT_BE=1` 同开）
- **环境变量文档**：`qemu-fr/docs/device-env-vars.md` / `.en.md`（同步登记 R238 勘误与 `D300_A_FRT_BE_LATCH` 行）
- **断言结果**：**14 PASS / 0 FAIL**（静态 6 + 动态 8；全库 `audit_assertions.py` 402 个脚本文件 0 FAIL）
- **WSL 构建**：`python3 tools/install_into_qemu.py $HOME/qemu` 同步后 `ninja -C $HOME/qemu/build-fr` 编译链接通过（`[4/4] Linking target qemu-system-fr`，rc=0）。

---

## 1. 本轮做了什么（与纪律边界）

按 R238 报告 §6 给出的模型修正规范，把修正后的 **FRT 双比较通道硬件握手模型**落成**新增默认关子模式**，并用纯只读探针验证固件在正确的 MMIO 状态/应答契约下能走多远。

**严格边界**：
- 模型只模拟 FRT 硬件定时器/比较匹配、向硬件状态字节 `0xB1` 写 pending 位（bit6/bit7）、并请求 `vec 0x3E` 中断——**不直接调 `set_flg`、不改回调槽指针、不伪造协议帧、不替固件清 flag**；所有 flag 置位（`0x100`/`0x200`/`0x2000` 等）全部来自**固件自己的回调函数与 Task 6 私有代码执行**。
- 模型**默认完全关闭**：只有在 `D300_A_FRT_BE=1` 基础上**显式**加 `D300_A_FRT_BE_LATCH=1` 才启用；只开 `D300_A_FRT_BE=1`（不设 `LATCH`）完全走 R208 legacy 路径（实测基线数值不变）。
- 这是**虚拟时钟诊断器件模型**的契约修正验证，**不是真机自然硬件打通的证明**（真机 FRT 输入时钟频率、比较精度与中断延迟仍未证）。**P1 仍 OPEN**。

---

## 2. 模型实现（`D300_A_FRT_BE_LATCH=1`）

在现有 `D300AFrtBe` 结构体上新增字段 `iomem_cmp_a`、`iomem_b1`、`cmp_a[2]`、`b1`、`latch_mode`、`match_a_count`/`match_b_count`，并保持 `latch_mode == false` 时逐语句走旧逻辑：

1. **额外 MMIO 窗口**（prio 3，仅 `latch_mode` 下注册）：
   - `0xA8..0xA9`：通道 A 16-bit 大端比较寄存器（读写 `cmp_a`）。
   - `0xB1`：1 字节 MMIO 状态/控制寄存器（`.valid = {1, 1}`）。`read` 返回 `d->b1` 完整字节（含硬件 pending bit6/bit7）；`write` 直接存 `d->b1 = val`。因为固件的 `borh`/`bandh`/`btsth` 全部走「先读内存字节、再掩码、再写回」的 RMW（ISR `bandh #0xb`/`#0x7` 也是先读回带 pending 的 `0xB1` 再清一位写回），所以硬件 pending 位会被普通软件位操作自然保留、被 ISR 应答操作自然清除——无需任何特判。
2. **自由运行计数器 `0xBE`**：latch 模式下从初始化/复位起就启动定时器（周期 `D300_A_FRT_BE_PERIOD_US`，默认 `1000 µs`），每个 tick `cnt` 加 1 且持续重新调度；固件读 `0xBE` 读到的是递增的自由运行计数。
3. **比较匹配规则（全 16-bit 相等，避免 legacy `0x1FFF` 掩码造成 8192 tick 周期假复匹配）**：
   - 通道 A：`b1.bit4`（`0x10`）为 1 且 `cnt == cmpA` → 置 `b1.bit6`（`0x40`）。
   - 通道 B：`b1.bit5`（`0x20`）为 1 且 `cnt == cmpB` → 置 `b1.bit7`（`0x80`）。
   - 任一通道匹配当拍调一次 `fr_request_irq(d->env, d->vec, d->level)`（默认 `vec=0x3E`、`lvl=0x1A`，与固件 ICR 一致；QEMU `fr_request_irq` 按向量位图锁存，可安全合并）。
   - 输出带 `FR-A-FRTLATCH:` 前缀的日志（启用横幅 1 条 + 前 128 次匹配详情），与 legacy `FR-A-FRTBE:` 完全区分。
   - `0xAA` 写处理在 latch 模式下存完比较值即 `return`，不触发旧模式的 `armed` 翻转或 `timer_del`。
4. **建模假设透明说明**：软件使能位 `b1.bit4`/`b1.bit5` 同时作为比较匹配使能门（即回调 `0xA9616` 清 bit5 后通道 B 暂停匹配，直到固件再次置 bit5 武装）。若真机 pending 不受该软件位门控，差异仅在于未使能期间是否多置 pending 位——本轮实测表明固件每次武装前都会先用 `bandh` 清 pending 位，闭环自洽。

---

## 3. 动态实测（标准桥接底座，40 s/组，`reglog`/`stw` 只读）

标准底座：`D300_A_D582`/`DMA208`/`FRT_BE`/`SER560` + `D300_B_TICK48`（另含桥接默认 `D300_A_D592=1`，R236 已查明）。

### 3.1 对照基线（不开 `LATCH`）

- `legacy_default`（仅 `D300_A_FRT_BE=1`）：无 latch 横幅，`0x08129C`（ISR 入口）= **1**、`0xA7FC8`（Task 6 `0x780` 返回点）= **0**、`0xA9616` = **0**，与 R208/R237 完全一致 → **新子开关未污染旧基线**（D8 PASS）。
- `latch_only_off_master`（`D300_A_FRT_BE=0` 但 `D300_A_FRT_BE_LATCH=1`）：无任何 latch 日志，`0x08129C`/`0xA7FC8`/`0xA92E8` 全 **0** → 子开关不能脱离主开关独立产生中断（D8 PASS）。

### 3.2 开启 `D300_A_FRT_BE_LATCH=1` 的实测推进链

| 阶段 | 实测证据（同运行因果顺序与命中数） |
| --- | --- |
| **1. FRT 比较匹配与 `0xB1` pending** | 模型日志 `FR-A-FRTLATCH: vec` 恰 **5 条**（前 3 次通道 B `mb=1`、后 2 次通道 A `ma=1`）；`stw` 记录固件 RMW 前的 `0xB1` 读值 `old` 出现 **`0xa2`**（bit7+bit5+bit1，通道 B 硬件 pending 可见）和 **`0x51`**（bit6+bit4+bit0，通道 A 硬件 pending 可见） |
| **2. ISR 进入与双半段自清应答** | ISR `0x08129C` 进入 **5 次**（与模型匹配 5 次对应）；Half B 清 bit7 点 `0x812E6` = **3** 次、Half A 清 bit6 点 `0x812C2` = **2** 次；`stw` 回写 `new` 值全部满足 `& 0xC0 == 0`（pending 被固件 ISR 自己清掉） |
| **3. ISR 间接调用固件槽回调（槽动态切换）** | Half B 间接调用指令 `0x812F0`（`call r0`）命中 **3 次**：第 1 次目标 `r0=0xA92E8`（步 `1,314,377,998`，函数体 `0xA92E8` 在 +1 步 `1,314,377,999` 执行）；第 2 次目标变为 **`0xA9616`**（命中 1 次）；第 3 次槽已被固件换成 **`0xA95F2`** 并执行（预采样记录第 3 次 `r0=0xA95F2`） |
| **4. Task 6 `0x780` 唤醒与其私有 `0x2000` 写者** | `0xA7FC6`（`wai_flg(4,0x780,2)` 入口）= **2**、`0xA7FC8`（返回点）= **2**（睡两轮、醒两轮，对照 legacy 为 0）；Task 6 私有 `set_flg(4,0x2000)` 写者 **`0xA6CAA` = 1**（`r4=4, r5=0x2000`） |
| **5. Task 1 `0x81622` 唤醒** | 同运行/预采样：`0xA6CAA` 写 `0x2000` 后仅 **+366 步**，Task 1 在第 5 个等待返回点 **`0x81624` = 1**（正式探针 `task1_init` 组 `0x81624` 也稳定 = 1） |
| **6. Task 1 走完 `0x81400` 全部 10 段 `wai` 并返回** | `0x81624`（第 5 个 `wai` 返回）步 `3.72e9` < `0x8173C`（函数收尾 `leave`）步 `8.72e9` < `0x81362`（返回 `0x8133A` 后首指令，`leave` 后仅 **+4 步**），三者各 **1** 次；预采样还确认第 6 个返回 `0x81656`、第 10 个 `wai` `0x81732` 均达。返回时 `r9=0x3F0EA` |
| **7. 越过 `0x8136A` 子函数前段与 G6** | 顺序走到 `0x8136A call 0x818C4`（`[0x3F0EB].bit2` 为 0，`0x81374` 分支未走，预采样实证）；`0x818C4` 内前三次 `wai_flg`（`0x818EA` flag9 `0x100`、`0x81910` flag9 `0x10000`、`0x81930` flag6 `0x1000`）全部返回；**`0x8193C sys_sta_tsk(7, 0x11)` 执行**（Task 7 入口 **`0xA9A4E` 自然运行 2 次**，`r4=stacd=0x11`）；**G6 `0x8195E wai_flg(1,0x4000,2)` 直接返回**——后继 `0x81962` 命中 1（预采样 `0x8195E`→`0x81962` 仅 **+89 步**，说明 flag1 `0x4000` 已被置好，未长时间饥饿） |
| **8. 新精确卡点** | G6 后两次 `call 0x8C712` 中第一次返回（`0x8196A` 命中 1），第二次进入 `0x8C712` 后在 **`0x8C79C wai_flg(1, 0x8000, 2)`** 停住：正式探针同运行 `0x81962`=1 → `0x8C79C`=1（`r5=1, r6=0x8000, r7=2`）→ 返回点 **`0x8C79E` = 0**；因此 `0x8136C`（`call 0x8199A`）与 `0x8199A` 仍为 0 |

### 3.3 并行分支的附带观察（非 `0x8136C` 主链）

- 预采样观察到 `0x8C808`（另一段 `wai_flg(1,0x8000)` 的 `int` 点）命中 1 且后继 **`0x8C842 sys_sta_tsk(4, 0x8085)` 命中 1**（`r4=4, r5=0x8085, r12=0xFFFFFFE9`）——`0x8085 & 0x3F = 5` 满足 R216/R217 的 Task 4 早退门 `(stacd&0x3F)>=5`！说明 latch 模型带来的下游推进已在**其他分支上首次触达可通过 `stacd` 门的 `sta_tsk(4, ...)` 调用点**。该点与主链卡点的时间关系及 Task 4 是否以 `0x8085` 真正进入主路径，留作后续轮次独立核验（本轮未在探针内对 `0x8C486`/`0x8C57E` 做同运行采样，故不夸大为「Task 4 已自然进入主路径」）。

---

## 4. 新卡点 `0x8C79C` 的上游静态闭包（下一轮直接可用的靶点）

- `0x8C79C` 是 **`wai_flg(1, 0x8000, 2)`**（flag 1 的 `0x8000` 位，OR 模式 mode=2；参数位置为 `r5=flag_id=1`、`r6=mask=0x8000`、`r7=mode=2`，`r4` 为栈上超时/结果缓冲地址——注意与 `set_flg` 的 `r4=flag_id, r5=mask` 区分，本轮静态与寄存器 dump 双重核实）。
- **全镜像 `set_flg(1, ...)` 字面量共 25 处**（`r5` 全部可静态解出，无未知 `r5`），其中掩码含 `0x8000` 者**恰 1 处：`0x8C600`**（`r4=1`、`r5=0x8000`、`r12=0xD0`、`int #0x40`）。
- `0x8C600` 所在阶段函数结构（`0x8C5BE`–`0x8C60A`）：
  1. **`0x8C5BE`：`wai_flg(6, 0x80, 2)`**（`r5=6` flag6、`r6=0x80` 掩码）；
  2. 唤醒后按栈上状态字节位测试最多调 3 个辅助函数（`0x988E0`/`0x91576`/`0x91F32`）；
  3. `0x8C5F4`：执行服务号 **`0xE5`**（`r4=4, r5=1`）；
  4. **`0x8C600`：`sys_set_flg(1, 0x8000)`**；
  5. **`0x8C60A`：`sys_ext_tsk()`**（服务号 `0xEB`）——发完 `flag1 0x8000` 该任务/阶段立即退出。

因此，**下一道精确上游门 = 谁给 `flag6` 置 `0x80`**（`0x8C5BE` 的等待源），以及 `0x8C5xx` 阶段函数的入口归属/启动条件（为何 latch 模式下它在 40 s 内没有执行到 `0x8C600`）。这正好接回 RealOS 内部事件标志网络，而不是串口外部帧。

---

## 5. 为什么这仍然是诊断模型结论而非「自然打通 P1」

1. 时钟源来自模型定时器：`D300_A_FRT_BE_LATCH` 在虚拟时钟下按固定 `PERIOD_US` 给 `0xBE` 计数，并非真机 FRT 外部时钟分频链（真机频率与 `0x41834` 周期字对应的物理时间未证，属 P1/P2 边界 KI#191 类参数）。
2. 桥接底座还叠有其他诊断旋钮（`D300_A_D582`/`DMA208`/`SER560`/`D300_B_TICK48` 与桥接默认 `D300_A_D592`）。本轮证明的是：**在既定诊断底座上，补上缺失的 FRT `0xB1` 硬件 pending/应答 MMIO 契约，就足以释放固件自身的槽回调链与 Task 6 → Task 1 主初始化链并越过 G6**；它精确排除了「Task 1 `0x81400`/`0x81622`/G6 本身存在固件逻辑死锁」的可能，把剩余阻塞压缩到了后续 flag 网络（`flag1 0x8000` → `flag6 0x80`）。

---

## 6. 验证命令与结果

- WSL 构建：`python3 tools/install_into_qemu.py $HOME/qemu` → `ninja -C $HOME/qemu/build-fr`（成功，rc=0）。
- R239 探针：`python3 -u qemu-fr/tools/probe_r239_frtbe_latch_model_task1_post_g6_advance.py` → **14/14 PASS**（7 组 40 s 全部 `phase=spi`、`error=None`；5 组 latch 开启组复现 `latch_vec=5`、ISR 5 次、Half A/B ack 2/3 次、Task 6 睡/醒各 2 次、`0xA6CAA`=1、`0x81624`/`0x8173C`/`0x81362`/`0x81962` 均达、`0x8C79C=1` 且 `0x8C79E=0`）。
- 断言恒真审计：`python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → **PASS：402 个探针文件未发现恒真断言**。
