# Round 244 — Task 8 一次性任务重启闭环、RX 槽固件自关与 B 三段 IPC 失败定位（含 R243 模型更正）

- **探针**：[`probe_r244_task8_oneshot_restart_and_ipc_quiescence.py`](../../qemu-fr/tools/probe_r244_task8_oneshot_restart_and_ipc_quiescence.py)
- **工件**：[`r244_task8_oneshot_restart_and_ipc_quiescence.json`](artifacts/r244_task8_oneshot_restart_and_ipc_quiescence/r244_task8_oneshot_restart_and_ipc_quiescence.json)
- **结果**：**14 PASS / 0 FAIL**（静态 6 + 动态 8；9 组 40 s 运行全部 `phase="spi"`、`error=None`、`b_count` 218–605）
- **C 模型改动**：本轮**无**（纯只读取证；复用 R239 已编译默认关 `D300_A_FRT_BE_LATCH=1` 与桥接外部 UART1 socket 参数 `a_uart1_late_pairs=6`；动态仅 `reglog-on-pc`（每 CPU 每运行 ≤3 PC）与 `stw` 写监视；不注任何 flag、IRQ、stacd、槽值或协议帧）。
- **P1 状态**：**仍 OPEN**（`LATCH` 为虚拟时钟诊断器件模型、晚期 UART1 字节为外部串口 socket 刺激，均非真机自然来源）。

## 1. 结论速览（含对 R243 的模型更正）

本轮承接 R243 留出的切入点 ①（`0xAD39A` 上游分支为何后段关闭、Task 8 为何静止），先把 Task 8 的真实生命周期查清楚，结果发现 R243 把 Task 8 描述为「常驻循环任务耗尽唤醒额度后永久睡在 `slp_tsk`」**不准确**：

1. **更正：Task 8（tid = 8，入口 `0xACC32`）是一次性任务，每次激活只睡一次、醒一次、然后 `sys_ext_tsk` 自杀退出；它不是在一个循环里反复睡。**
   - ROM 任务表（基址 **`0xFE020`**、记录步长 **`0x1C`**、按 `sta_tsk` 的 `r4=tid` 1 基索引）：tid 1 记录 `0xFE020` 入口 `0x8133A`（Task 1 函数区，与 R241 `0x813F6 ext_tsk` 一致）；tid 2 记录 `0xFE03C` 入口 `0x89632`（与 R243 Task 2 入口一致）；**tid 8 记录精确在 `0xFE0E4`，`entry = 0x0ACC32`、`stack = 0x4699C`**。
   - 函数 **`0xACE4A`–`0xACEAA` 是直线子程序**：全段 **0 条 `bra`**，只有 `0xACEAA` 一个 `ret`；在 `0xACC32` 体内只被 **`0xACC70` 调用一次**，且 `0xACC32` 到 `0xACC70` 之间无任何分支。
   - 一次 `0xACC32`（Task 8）激活的完整固件路径：
     1. `0xACC50 bandl #0` 清 `[0x41A56]` 低半字节；`0xACC66` 调 `0xACDC0`（在 **`0xACE44`** 写 TX 首字节到 `[0x4184E]`）；
     2. `0xACC6C` 调 **`0xAD5EA(1)`**（`0xACC6E` 延迟槽 `r4=1`）打开 UART3 RX——把 **`0xAD28E` 写入回调槽 `[0x3F078]`**（`0xAD5F6`）并配置 UART3；
     3. `0xACC70` 调 `0xACE4A`：设 `[0x4184C]=1`（`0xACE56`）→ `sys_can_wup(8)`（`0xACE74`，服务 `0xD8`）→ 经 `0xAD64E` 把 `[0x4184E]` 写入 UART3 TDR（`0xACE7E`）→ **`sys_slp_tsk`（`0xACE84 int #0x40`，`r12=0xDA`）** 睡在等待态，直到 `wup_tsk(8)` 从 **`0xACE86`** 返回；
     4. 醒后把首字节 `[0x41952]` 复制到 `[0x41A5D]`，并在 `[0x41A5C]==0` 且 `[0x41952]==0` 时给 `[0x41A56]` 置 **`0x0A`**（`0xACEA2`）；
     5. **`0xACC88` 调 `0xAD5EA(2)`（`0xACC8A` 延迟槽 `r4=2`）关闭 UART3 RX**——在 **`0xAD64A` 把 `0` 写进 `[0x3F078]`**；
     6. `0xACC9C` 调命令分派器 `0xAD112`（即 R243 的 `0xAD126`/`0xAD13E` 分派链），最后于 **`0xACDB8 int #0x40` 执行 `sys_ext_tsk`（`0xACDB4 r12=0xEB`，`extsb` 后 `0xFFFFFFEB`）退出当前任务**。
   - 动态实证（`t8_life` 组同一次运行）：`0xACC32` 入口 **29** 次、`0xACE86`（`slp_tsk` 醒后返回点）**29** 次、`0xACDB8`（`ext_tsk`）**29** 次——严格 **1:1:1**。`b_byte_prod` 组复测 `0xACC32 == 0xACDB8 == 29`。这证明 29 次激活每一次都正常醒来并自行退出，**没有任何一次卡死在 `slp_tsk` 里出不来**；静止的真问题是**最后一次退出后不再被 `sta_tsk(8,0)` 重新启动**。
   - 默认基础底座对照（`cf_default` 不开 `LATCH`、不发晚期字节）：`0x81624` 与 `0x89A26` 均为 0，但 Task 8 入口 `0xACC32` 同样运行了 **15** 次——Task 8 参与早期 SPI 基础握手并非 `LATCH` 专属。

2. **`vec 0x24`（UART3 RX）与 `wup_tsk(8)` 停发不是丢中断/ILM 屏蔽，而是「固件每轮自关 RX 槽 + 桥接被动应答 + Task 8 不再重启」闭环。**
   - 静态链：`vec 0x24` 向量槽 `0xFFF6C`（`TBR=0xFFC00`）→ ISR 包装器 `0x80DB2`（`0x80DBA` 读 `[0x3F078]`，`0x80DC8 call r0`）。`[0x3F078]` 的写者就是 `0xAD5EA` 内的两处：开（`0xAD5F6` 写 `0xAD28E`）与关（`0xAD64A` 写 `0`）。
   - 动态实证（`rx_close` 组同一次运行）：UART3 socket 收到字节数 `u3_rx`、QEMU 日志 `raise RX IRQ` 次数、`vec 0x24` 受理中断次数、`0x80DB2` 命中、`0xAD28E` 命中 **五者精确相等 = 311**；`stw` 证实 `[0x3F078]` 写者 PC 集合恰为 `{0x80518, 0xad5f6, 0xad64a}`、末值 **`0x0`**，固件关槽点 `0xAD64A` 命中 **18** 次；`vec 0x24` 最晚受理步仅为同运行 A tick 最晚步的 **0.190**。在整个后半程（80% 以上的步数轴）UART3 RX 中断彻底为 0。
   - 原因闭环：`SpiDuplexBridge` 默认 `spi_clock_ms=None`、`miso_fifo=False`，`serve_u3` 只在 **A 发来 UART3 字节**时才回送 1 个 MISO 字节，`serve_ctr` 在 `spi` 阶段只更新 MISO 锁存而不直接推给 A。Task 8 停止重启后 A 不再写 TDR，桥接两个方向便同时断流；而 RX 回调槽又已被固件自己在每轮末尾清零，因此即使收到迟到字节也无消费者。这也从机制上回答了 R243 切入点 ①：`wup_tsk(8)` 主源 `0xAD39A` 的触发依赖 `[0x4184C]` 计数递减（`[0x4184C]` 本身由 Task 8 每次激活在 `0xACE56` 置 1）与 RX 回调槽 `[0x3F078]` 非空；Task 8 不再重启使这两个前提同时失效，而非 `0xAD374`–`0xAD39E` 单独发生了硬件级锁死。

3. **Task 8 的重启机制与「最后一次之后为何不重启」：重启定时器 `0xACAFE` 一直活着，是 bit7/bit6 门条件消失。**
   - 全镜像 `sys_sta_tsk`（`r12=0xE9`）字面量 `r4=8` 精确只有 **2 处**，且 `r5` 全 0：
     - **`0xACB2C`** 在定时器回调 **`0xACAFE`** 内：需 `[0x41A56] & 0x80`（`0xACB08 btsth #8`），随后 `sys_ref_tsk(buf, 8)`（`r12=0xEC`）确认 Task 8 状态字 **`== 0x10`（DORMANT）**，写 `[0x41A56]` 置 `0x20` 清 `0xC0` 后 `sta_tsk(8,0)`。未满足时 `0xACAFE` 经 `0xAD67C(0xACAFE, ...)` 自重新武装继续轮询。
     - **`0xACC16`** 在 UART3 TX 中断回调 **`0xACBDA`**（`[0x3F028]` 槽，`vec 0x13` 包装器 `0x80A54` 调用）内：需 `0xAD56C(0)`（读 IO `0x06`）返回 0 且 `[0x41A56] & 0x40`（`0xACBFC btsth #4`）置位。若 bit6 为 0 走 `0xACC1A`：查 `[0x3F5D4]` bit6（`0x40`），若也为 0 则在 **`0xACC22` 执行 `borh #8` 给 `[0x41A56]` 置 `0x80`（bit7）**——即 `0xACBDA` 负责**预装 bit7 重启条件**，`0xACAFE` 负责**消费 bit7 并启动 DORMANT 的 Task 8**。
   - 动态实测：
     - `restart_chain`：`0xACB2C` 命中 **19** 次（`r4` 集合严格 `{8}`），`0xACB1A`（`ref_tsk` 状态比对前）`r0` 集合严格 **`{0x10}`**（每次检查时 Task 8 确为 DORMANT）；`0xACB2C` 最晚步只在窗口比 **0.336** 处，而 **`0xACAFE` 入口命中 75 次、最晚步比达 0.993**——重启定时器直到窗口最末端仍在正常跑，只是再也等不到 bit7 条件。
     - `restart_arm`：`0xACBDA` 命中 **19** 次、bit7 置位臂 `0xACC22` 命中 **19** 次，而 `0xACBDA` 自己的 `sta_tsk(8,0)` 点 `0xACC16` 命中 **0** 次；`stw` 给出末态 **`[0x41A56] = 0x0A`**（`(val & 0xC0) == 0`：bit7 `0x80` 与 bit6 `0x40` 全为 0）。
   - 因果收尾：最后一次 Task 8 收到首字节 `0x00`（桥接 `miso_latch` 空闲值）后在 `0xACEA2` 置 `0x0A`、于 `0xACDB2` 清 bit5 `0x20` 并 `ext_tsk` 退出，留下 `[0x41A56]=0x0A`（bit7/bit6=0）；此后 UART3 TX 中断回调 `0xACBDA` 也不再运行（`restart_arm` 中 `0xACBDA` 最晚步比仅 **0.344**），没人再给 `[0x41A56]` 置 `0x80`；`0xACAFE` 虽继续跑到 99.3% 步数轴，却每次检查 bit7 都为 0。**重启链在「`0xACBDA`（TX IRQ 驱动）置 bit7 → `0xACAFE`（定时器驱动）查 DORMANT 并 `sta_tsk`」两环之间的 bit7 接力处断开。**

4. **B 侧根因细化：三段交换的失败几乎全集中在 stage 1 `twai_flg` 且持续到 B 时钟末端；B 主循环发送字节生产函数全程只产出 `0x00`。**
   - B 主任务 `0x12DFAE` 每轮三段：`0x12E162`（`st=1` 发字节 + `twai_flg(3,0x74,2,timeout=0x64)`，要求 `(flag3&0x74)==0x10`）→ `0x12E1EC` → `0x12E326`；三段全过才到 **`0x12DFFE`**（调 `0x12E674`，随后以 `r4=1` 调 `0x12E48E(1)` 正常收尾）。`0x12E48E` 内 `st=0x14` 块受 `0x12E526 bne` 保护——**只在 `r4=0` 失败恢复时执行**（`0x12E53E` 写 `st=0x14`）。
   - `b_fail_main` 同一次运行 B 侧（`reglog-on-pc` 上限 3 PC）实测：`0x12E162` 入口 **74** 次，stage 1 失败臂 **`0x12DFC6` 命中 44 次**，三段全过汇合点 **`0x12DFFE` 命中 26 次**（44+26=70 ≤ 74，差额为进入 stage 2/3 失败臂或在关机时尚未返回的调用）。在 B 自身同运行时钟轴（最频繁受理中断向量 `vec 0x18` 的最晚受理步 `5.105e10`）上：
     - 三段全过点 `0x12DFFE` 最晚步比只有 **0.440**（之后不再完成整轮三段交换）；
     - stage 1 失败臂 `0x12DFC6` 最晚步比高达 **0.988**（直到 B 窗口末端仍在 `twai_flg` 超时 → `st=0x14` 恢复重试）。
   - B 的发送字节 `[0x9F58DA84]` 由 `0x12E0F8` 生产：若 `[0x9F58D87B]!=0` 直接写 0；否则调队列字节生产函数 `0x12E636`（内部 `wai_sem(0x11)` → `call 0x124F4E` → 取消息块 `+8` 字节 → `sig_sem(0x11)`），返回 0 时先写 0 并 `wai_flg(3,9,2)`，醒来再调一次 `0x12E636` 把返回值 `r4` 存入 `[0x9F58DA84]`。
     - `b_byte_prod` 同运行实测：另一条零写点 `0x12E112` 命中 **0**（`[0x9F58D87B]` 始终为 0）；`0x12E636` 返回 0 的零写点 `0x12E140` 命中 **57** 次；醒后第二次调生产函数后的写点 **`0x12E158` 命中 57 次且 `r4` 值集合严格为 `{0}`**。即 B 的主循环 stage 1 每次想发的字节都是 **`0x00`**（队列生产函数 `0x12E636` 从未给出非零字节）。
     - 同一运行 B 经 CTR5C 发往桥接的 socket 字节共 **603** 个，其中 **`0x00` 有 494 个（81.9%）**（其余各组 `0x00` 占比也在 73%–82% 区间）；非零字节主要来自 B 后续状态/其它 kick 点（如 `0x12E3DC` 所在的 stage 3 `0x12E326` 等）。
   - 双侧合流解释：桥接把 A 的每个 UART3 TX 字节原样经 `serve_u3` 发给 B 的 CTR5C socket 喂 B 的 RX FIFO，同时把 B 最近 CTR5C TX 字节作为 `miso_latch` 回给 A。B 在 stage 1 发 `0x00`、A 收到首字节 `0x00` 视为无效/空闲帧而退出 Task 8 不再重启 → A 停发 TDR → 桥接无字节喂给 B 的 CTR5C RX → B 的 stage 1 `twai_flg` 收不到 `(flag3&0x74)==0x10` 而持续超时进 `st=0x14`。**A 侧「重启链断 bit7」与 B 侧「stage 1 `twai_flg` 超时 + 零字节生产」是同一个停流状态在两侧 CPU 上的投影。**

5. **桥接内建节拍/缓冲参数反事实不解决问题（负结果）。**
   - `bridge_fifo`（`miso_fifo=True`）与 `bridge_clk30`（`spi_clock_ms=30` 主动补拍，实测 `auto_clocks` = **175** 次，证明主动时钟确已执行）两组中：
     - `0x9EBE0`（cmd `0x0E` 对应 sub 8 handler）与 `0x89A26`（cmd `0x1F` 对应 sub 9 handler）命中均 **0**；
     - 命令间接调用 `0xAD13E call r0` 两组均只命中 **1** 次，且 `r0` 都是 **`0x82572`**（早期 sub 1 handler，属 `{0x82572,0x825DC,0x825FC,0x8261C}` 子集），没有触发任何新子 handler；`b_count` 分别为 237、218（低于默认 `latch` 组的 505–605）。
   - 说明靠桥接多补拍时钟或把 B 的 `0x00` 空闲字节 FIFO 排队灌给 A，只会喂入更多无效/空闲字节或打断帧对齐，并不能自然产生 cmd `0x0E`/`0x1F`。

## 2. 验证矩阵与边界声明

| 类别 | 内容 | 结果 |
| --- | --- | --- |
| 静态 S1–S6 | Task 8 表项/直线函数/开槽关槽写者/`sta_tsk(8,0)` 穷举/B 三段分派臂/B `0x12E0F8` 分支/桥接被动契约；含 5 组非恒真纯函数真值表（正反例齐全） | 6/6 PASS |
| 动态 D1–D8 | 9 组 40 s 真实 A+B 双 QEMU 运行（A/B `reglog-on-pc` 各 ≤3 PC + `stw`），全部 `phase="spi"`、`error=None` | 8/8 PASS |
| 总计 | `probe_r244_task8_oneshot_restart_and_ipc_quiescence.py` | **14 PASS / 0 FAIL** |
| 断言审计 | `audit_assertions.py qemu-fr/tools` | **407 文件 0 FAIL / 76 条既有 WARN**（本脚本 0 WARN） |

- **纪律**：未改任何 C/H 文件、未新增设备 env、未运行全量 `gate_all.sh`；所有内部 flag、`[0x41A56]` 位、`[0x3F078]`/`[0x3F028]` 槽值、任务 `sta_tsk`/`slp_tsk`/`ext_tsk` 状态迁移均由客户机固件自身执行；观测仅用 `reglog-on-pc` 与 `stw`。
- **边界**：最深推进底座仍依赖 `D300_A_FRT_BE_LATCH=1` 诊断器件模型与外部 UART1 socket 晚期字节，非自然启动来源；P1 保持 **OPEN**。

## 3. 后续可选切入点

1. **B 侧上游队列空因**：查队列生产函数 `0x12E636` 内 `call 0x124F4E` 与消息块 `[0x9F58D500]` 结构——B 的哪个上层任务负责向该队列投递非零 IPC 命令（cmd `0x0E`/`0x1F` 等），为什么早期投过少量命令后就不再投递（B 上层显示/菜单/模式任务停在哪个 `wai_flg`/`rcv_msg`）。
2. **A 侧 TX 回调接力断点的最后状态**：在 `0xACBDA` 最后一次运行后，查 UART3 SCR `0x92` 的 TIE/TXE 位与 `[0x3F028]` 槽值变化，确认为何 TX IRQ 不再触发 `0xACBDA` 执行 `0xACC22`（以及 `[0x41A56]` 的 `0x0A` 中 bit3/bit1 由谁清、是否存在不经 bit7 而直接置 bit6 `0x40` 的备用唤醒链——`0xACAFE` 的 `0xACB3E` else 分支里还有一条经 `[0x3F8C6..]`/`0x41A5F` 五计数器的路径值得静态核清）。
3. **UART0 `'G'`/`"SS"` 自然外部源**：承接 R231/R232/R243 已枚举的 `[0x3F048]` 写者链，核对非 `'G'` 路径上最接近自然触发的解铃条件。
