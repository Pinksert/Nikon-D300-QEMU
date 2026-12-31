# Round 269 — `cmd 0x0D` 在真实 A+B 双进程 SPI 桥上的端到端 RX/bit14/`cmd 0x0E` 应答与反向 flag 3 `0x4000` 唤醒（P1 §1）

- **日期**：2026-12-31
- **路径记法说明**：产物 JSON 与探针中的路径断言均使用客户机 RAM 路径缓冲原始字节的 hex（前 3 字节 `41 3A 5C`），正文以「卷 `A:` 根目录的 `<文件名>`」表述，避免盘符样式文本。
- **轮次 / 条目**：Round 269；[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §一.1（P1：承接 R268 下一步①「接 A 端闭合 `cmd 0x0D` → A 侧 RX 契约/bit14 链及反向 flag 3 `0x4000` 唤醒」与 R262 的 A 侧 `cmd 0x0D` RX 契约/bit14→`cmd 0x0E`/Task 2 链）
- **固件 / QEMU**：B 侧 `data/B3000111.bin`（`-M d300-b`，基址 `0x40000`）、A 侧 `data/A3000111.bin`（`-M d300-a`，基址 `0x80000`），同一仓库构建的 `qemu-system-fr`（QEMU 8.2.9，**未改 C/H、未重编**）
- **探针**：`qemu-fr/tools/probe_r269_cmd0d_live_ab_bridge_handoff.py`（**26 PASS / 0 FAIL**）
- **机器产物**：[`artifacts/r269_cmd0d_live_ab_bridge_handoff/r269_cmd0d_live_ab_bridge_handoff.json`](artifacts/r269_cmd0d_live_ab_bridge_handoff/r269_cmd0d_live_ab_bridge_handoff.json)

## 严格边界声明（先读）

1. **零 C/H 改动、零新增环境变量、零客户机门变量/mode/`D442`/`0x843E`/flag 内存写入、零协议字节改写或帧注入、零 `setflg`/`inject-vec` 注入**。`D300_FW_PEER` 对端替身被探针**显式关闭**（断言 `b.log` 中 `FR-FWPEER` 日志为 0 行）。
2. **真实双机桥**：使用仓库既有 `d300_ab_bridge.SpiDuplexBridge` 启动两个独立 QEMU 进程，桥接参数 `miso_fifo=False`（纯单字节 latch 透传）、`spi_clock_ms=None`（不主动补拍）、`a_rx_first_override=None`、`a_rx_response_first_override=None`（**对 SPI 字节流零改写**）。桥接按原样保留其既有的 A UART1 socket 早期/晚期 `"\x55\x57"` 外部串口字节参数（R262 同款 `late12` 参数），该通道与 B 侧 SPI 上的 `cmd 0x0D`/`0x0E` 帧无注入关系。
3. **显式替身 / 模型配置（全部如实标注，不混称自然打通）**：
   - **入口替身**：在 B 侧非磁盘 I/O 任务 tid7（TCB `0x68000244`、prio 6、入口 `0x175192`）处于 RealOS `STATE_WAITING`（`TCB+8 == 0x100004`）时，用 R268 的 SDRAM 纯函数跳板（仅 `ldi/call/st/bra`，无 `int #0x40`）顺序 `call 0x17A60E`、`call 0x17AC50`。替代未建模的物理按键矩阵与菜单导航入口。
   - **外部 CF 介质与 CIS 元组**：探针在宿主机临时目录生成标准 FAT32 镜像作为外部 CF 卡内容，开启既有默认关模型 `D300_CF=1 D300_CF_CIS22=1 D300_CF_RW=1 D300_FW_STAGE=1`。`D300_CF_CIS22` 提供 `CISTPL_FUNCE(0x22)` 元组，真机 CF 卡是否声明该元组仍未经硬件确认。
   - **节拍与外设模型**：B 侧 `D300_TIMER_TICK=1 D300_TIMER_MS=2 D300_TIMER_LVL=0x12 D300_TIMER_MAX=200000`（`vec 0x18` 定时器中断模型，`0x12` 与 R196 实证的 `ICR08=0x12` 一致；ILM `0x10` 时 `0x12` 被屏蔽），以及 `D300_FLASH=1`（scratch 临时 8MB Flash 镜像，位于临时目录，绝不触碰仓库固件；B 触发文件 `B3000111.BIN` 与 B 自身固件同字节）、`D300_EXPEED=1 D300_EXPEED_BUS_OTHER=1`、桥接自带 `D300_FW_DEV=1 D300_CTR5C_SPI_GATE_NATURAL=1`。
   - **观测手段只读/非停 CPU**：内存读取全部通过 HMP `pmemsave` 到临时文件完成（不发 GDB 中断、不停 vCPU）；执行轨迹用只读 `reglog-on-pc`（每 CPU 3 个 PC）与 `stw`（地址窗口过滤）；B 启动时用一次 `-S` 连接 GDB 后 `cont` 放行，仅在挂载完成后为切换 tid7 保存栈使用一次 R268 的 `STATE_WAITING` 切换，其余时间 GDB 挂接空闲不干扰。实验收尾通过 HMP 读 RAM/PC，让 `br.run()` 自然到期回收进程，保证日志与桥接统计完整。
4. **P1 §1 仍保持 `[OPEN]`**：自然基线（D4）在桥健康下 `cmd 0x0D` 仍 0 产出；mode 1 的 B 侧握手 `0x17AE82` 仍因 A 应答晚于其 500 OS tick 超时预算而返回 `0`（未进入 Flash 例程）；mode 2 虽被 A 的真实应答从 `wai_flg` 唤醒，但首轮回包 `D44B=0x40` 不含下一阶段退出位，B 再次进入 `wai_flg` 等后续 A 帧。

---

## 结论摘要

1. **首次在真实 A+B 双进程 SPI 桥接（零协议注入、零 RAM/flag 写入）下，把 B 的真实 FAT32/CRC `cmd 0x0D` 生产链接到 A 的真实 RX 分发与下游处理，再经 A 的真实应答回到 B 的真实回调**：
   - **mode 1**（CF 卡放真实 7MB `B3000111.BIN`）：B 侧 `0x17A60E` 写 `mode=1` 与卷 `A:` 根目录路径后，`0x17AC50` 完成真实 7MB 读取与 CRC 通过，进入 `0x17AE82` 并由真实 `0x17AEAA` 写 `D44E=0x80`、poster 发出线上帧 **`0D 01 80 71`**（在桥接 `miso` 序列与送达 A UART3 RX 的字节流中均解码到该完整帧，全帧累加和 `0xFF`）。
   - **A 侧真实执行（闭合 R262 D2/D3 在纯自然运行下全 0 的断点）**：A 的分发点 `0xAD0B0` 实测出现 `r4=0x0D`（13）；A 的 bit14 置位指令 **`0x9EB62` reglog 命中 1 次**，且 `stw` 直接抓到 PC `0x9EB62` 把 `[0x3F8C7]` 从 `0x10` 写为 **`0x50`**（新置 bit6 `0x40`，A 后续循环在 `0xACFE6` 消费清零，属正常消费行为）。随后 A 分发 `r4=14`（`cmd 0x0E` 索引）并命中 `0x880CA`（`sta_tsk(2,0)` 调用函数，含 SVC `0xE9`、`r4=2`）1 次；在探索性同配置变体（把 A 第 3 个 `reglog` 槽换到 A Task 2 入口 `0x89632`）中也实测 **`0x89632` 命中 1 次**，佐证 `sta_tsk(2,0)` 真实启动了 A 的 Task 2。
   - **A→B 真实回包与 B 的真实回调**：A 在线上发出合法 `cmd 0x0E` 帧 **`0E 03 80 00 00 6E`**（`L=3`，payload 首字节回显 `0x80`，累加和 `0xFF`）；B 的真实 RX 载荷拷贝指令 **`0x12E45A`** 把 `D44B` 写为 `0x80`（末态 `D44B..D44E` 四字字节为 `80 00 00 80`），随后 B 的回调 `0x12EE6A` 内的 **`set_flg(3,0x4000)` SVC 指令 `0x12EE90` 真实执行**，reglog 实测 `r4=3, r5=0x4000, r12=0xFFFFFFD0`（低字节 `0xD0` = `set_flg`）。整条链没有任何 flag/RAM 注入。
2. **mode 2（CF 卡放真实 `A3000111.BIN`，大小 `0x80002`）首次在真实双机上闭合反向 `flag 3 0x4000` 唤醒本身**：
   - B 的 mode 2 生产者 `0x17AF0A` 写 `D44E=0x40`（`0x17AF2E`）并以 `cmd 0x0D` 发出线上帧 **`0D 01 40 B1`**；随后 B 进入 `0x17B158` 的**无超时 `wai_flg`（SVC `0xD2`）** 阻塞等 flag 3 `0x4000`。
   - 被动 HMP 采样在回调发生前连续 **12 次**（约 12 秒）观测到 B 的 tid7 `TCB+8` 状态恒为 `STATE_WAITING = 0x100004` 且 `D44B..D44E` 恒为 `00 00 00 40`（A 尚未应答时 B 确实在阻塞等）。
   - A 收到 `0x40` 版本 `cmd 0x0D` 后同样分发 `cmd 13`、执行 `0x9EB62` 置 bit14、跑 `0x880CA`，并真实回发 **`0E 03 40 00 00 AE`**（首字节 payload 为 `0x40`，累加和 `0xFF`）。
   - B 的 `0x12E45A` 写入 `D44B=0x40` 后，**同一 `b.log` 文件行序**给出严格连续的因果序列（实测行索引 `[6, 7, 8, 9]`）：
     1. `0x12E45A` `STW` 写 `0x9F58D44B`（`D44B`）：`old=0x0 → new=0x40`；
     2. `0x12EE6A` `REG` 回调入口命中；
     3. `0x12EE90` `REG` 执行 `set_flg` SVC 指令（`r4=3, r5=0x4000, r12&0xFF=0xD0`）；
     4. **`0x17B15A` `REG` 命中**——即 `0x17B158` `wai_flg` SVC 返回后的第一条指令（`nop`）被执行，证明 **B 的 `0x17AF0A` 从 `wai_flg` 阻塞中被 A 的这次真实应答唤醒返回**。该次 `wai_flg` 返回到达时刻为劫持后约 **12.64 s** 墙钟。
   - **随后停点如实记录**：醒来后 `D44B=0x40`，按 `0x17AF0A` 循环门测试（`0x17B00E` `btstl #4` mask `0x04`、`0x17B02E` `btstl #1` mask `0x01`、`0x17B07C` `btstl #2` mask `0x02`），`0x40 & (0x04|0x01|0x02) == 0`（也不是取消/回退分支所需值），于是 `0x17AF0A` 回到循环尾再次进入 `wai_flg`——末态 tid7 状态实测又回到 `0x100004`（`STATE_WAITING`），且跳板 `done` 标志保持 `0x0`（`0x17AC50` 从未返回跳板，B 仍在 `0x17AF0A` 内等下一帧），末态 RAM `[0x9F58D87B]` 实测为 `1`（与 O2 零桩 Oracle 对 `(D44E=0x40, D44B=0x40)` 预测写 `d87b=1` 一致）。这说明真实 A→B 的第一跳应答与唤醒已通，但**多阶段握手的后续 A→B 阶段**在当前桥接窗口内未继续推进。

3. **mode 1 的剩余卡点精确到 B 侧 500 OS tick 超时窗口与 Python 桥接传输延迟的相对关系**：
   - B 的 `0x17AE82` 入口清 `D44B..D44D` 并置 `D44E=0x80`，调用 `poster(13)` 后循环 `twai_flg(3, 0x4000)`，超时上界由常量 `0x1F4 = 500` 与系统 tick 计数器 `[0x68000114]`（由 `0x40492` 读取）决定。探针实测该 tick 计数器在当前 `D300_TIMER_MS=2` 模型下约 **485 tick/墙钟秒**递增，500 tick 预算对应约 **1.03–1.06 s** 墙钟（`0x17AE82` 进入到 `0x17ACEE` 返回点实测相隔约 1.01–1.06 s）。
   - 本轮正式 D1 中，`0x17AE82` 在劫持后约 **1.3 s** 于 `0x17ACEE` 以 **`r4=0`** 返回（超时），跳板随后干净执行完 `0x17AC50` 默认分支并写入 `done=0xDEADBEEF`（该自旋终态永不返回，若进入 Flash 例程则 DONE 不可能写入）；A 应答驱动的 `D44B` 写入与 `0x12EE90`（`set_flg`）均发生在该返回**之后**（日志行索引 `0`（`0x17AE82` 进入）< `5`（`0x17ACEE` 超时返回）< `9`（`0x12EE90`））。D1 被动窗口观测到 `0x12EE90` 相关回调约在劫持后 **8.36 s** 到达。
   - 因此 mode 1 在桥接模型下停在对端应答超时返回 `0` 的**安全早退路径**，`0x17ACF0 beq 0x17ADEC` 跳过 `0x1203CC` 与 `0x14E614`——行为与协议状态机设计一致。
4. **零桩离线 Oracle 揭示 `0x12EE6A` 比 `D300_FW_PEER`/`setflg-on-pc` 多出的真实副作用**（本轮 O1/O2 实证）：
   - `0x12EE6A` 入口**无条件**执行 `set_flg(3, 0x4000)`（SVC `0xD0`）。
   - 仅当 **`D44E=0x80`（mode 1）且 `D44B` bit7 置位** 时，回调还额外置位 **`0x7000000A` bit4（`0x10`）**（正是 §6.3 SDRAM Flash 收尾握手要等待的端口线），并发出第二条 SVC（PC `0x12EEA6`，`0xEB`）。若 `D44B` 未置 bit7，则只发 `set_flg`、不动 `0x7000000A`。
   - 当 `D44E=0x40`（mode 2）时，回调按 `D44B` 的位模式写 **`0x9F58D87B`**（`D44B=0x40` 写 `1`、`D44B=0x80` 写 `0`），而 `D300_FW_PEER` 只写 `D44B=0x80`、`setflg-on-pc` 只置 flag 位，**都不能代替真实 `cmd 0x0E` 回调的全套副作用**。这也解释了为何打通「真实 A→真实 B `cmd 0x0E` RX」比纯 flag 替身更接近真机协议。
5. **两组真实双机负对照证明因果链完全由 B 的合格文件驱动，无背景假阳性**：
   - **D3 坏 CRC（仅把 `B3000111.BIN` 偏移 `0x20000` 字节 XOR `0x01`）**：大小与签名不变，`0x17A60E` 仍写 `mode=1` 并走到 DONE，但执行层 CRC 门拦截 → `0x17AE82` 与 `0x17ACEE` **均 0 命中**、`D44E` 保持 0；线上解码不到 `0D 01 80 71`；A 的 `0xAD0B0` 虽正常分发了 23 种其它命令但 **不含 13**，`0x9EB62`（bit14）与 `0x880CA` **全 0 命中**；B 的 `0x12EE90` `set_flg` **0 命中**。
   - **D4 自然基线（CF 卡放合法 `B3000111.BIN`、零跳板触发）**：桥完全健康（`phase=spi`、`b_count=835`、A `0xAD0B0` 自然分发 30 次），但 B `mode=0`、生产者与 `0x12EE90` 全 0，A `r4` 集合不含 13、`0x9EB62` 0 命中、线上与 A RX 均无 `0D 01 80 71`。与 R262 D1–D3 一致，说明 B 在真实双机底座下依然不会自发跑升级入口（P1 未自然打通）。

---

## 静态（S1–S4）、纯函数（P1–P2）、Oracle（P3/O1–O2）证据明细

| 编号 | 检查内容 | 结果要点 |
| --- | --- | --- |
| S1 | B IPC 命令表 `0x1BC020` 布局 | 16B/项；项 13 @`0x1BC0F0` = `(0x9F58D44E, 1, 1, 0x12E752)`；项 14 @`0x1BC100` = `(0x9F58D44B, 3, 0, 0x12EE6A)`。**澄清：`0x1BC100` 不是另一张表基址，而是同一命令表的第 14 项（对应 `cmd 0x0E`）** |
| S2 | B mode 1 生产者与 `0x17AC50` mode 1 分支锚点 | `0x17AEAA borh #0x8`（mask `0x80`）；`0x17AEAC ldi #0x12E6F8`；`0x17AEB4 ldi #0xD`；时钟 `0x40492` 读 `[0x68000114]`；`0x17AECC` 常量 `0x1F4`；`0x17AEE0` 立即数 `0xFFFFFF56`（`twai_flg`）；`0x17ACEC` 调 `0x17AE82`、`0x17ACF0 beq 0x17ADEC`，非零才经 `0x17ACF4` 装载/`0x17ACFA` 调 `0x1203CC` 与 `0x17ACFC` 装载 `0x14E614` |
| S3 | B 回调 `0x12EE6A` 与 mode 2 唤醒锚点 | `0x12EE86/88/8C/8E` 装 `r4=3, r5=0x4000, r12=0xD0` → `0x12EE90 int #0x40`；`0x17AF2E borh #4`（mask `0x40`）；`0x17B154 r12=0xD2` → `0x17B158 int #0x40` → `0x17B15A nop`；退出位测试 `0x17B00E`/`0x17B02E`/`0x17B07C`（`btstl` mask `0x04`/`0x01`/`0x02`）；`0x17AD38` 调 `0x17AF0A` |
| S4 | A 侧任务表/bit14/`sta_tsk`/TDRE 锚点 | A 任务表 `0xFE010`（28B/项）：tid2 项 TCB `0x45A28`、入口 `0x89632`；`0x9EB62 borh #4`（写 `0x3F8C7` mask `0x40`）；`0x880F4` `r4=2` → `0x880F6` `r12=0xE9` → `0x880FA int #0x40`（`sta_tsk(2,0)`）；A TDR 写入包装函数入口忙等环 `0xAD652 btstl #2` 测 `[0x90]` SSR.TDRE（mask `0x02`） |
| P1 | 纯帧解码器正反例 | 拼接 `0d018071` + `0d0140b1` + `0e038000006e` + `0e03400000ae` 四帧背靠背输入 100% 正确切分；把首帧校验字节 XOR `1` 后解码为 0 帧 |
| P2 | 位掩码真值表（`fr_emu` 实跑 ROM 原字节） | 5 条位指令（`btsth #4/#8`、`btstl #1/#2/#4`）机器码逐字节装入测试内存执行，8 个 bit 位逐一核对 `Z` 标志，40 组全部吻合；并证实 `0x80`/`0x40` 均不满足 `(b & 7) != 0` |
| P3 | A `0x9EAF2` 零桩 Oracle（6 组 payload） | `0x80`/`0x40`/`0xC0` 均命中 `0x9EB62` 1 次、写 `0x3F8C7=0x40`；`0x00`/`0x10`/`0x20` 均 0 次、写 0；与纯模型 `(p & 0xC0) != 0` 6/6 一致 |
| O1 | B `0x12EE6A` 零桩 Oracle `set_flg` | 4 组 `(D44E, D44B)`（`(0x80,0x80)`、`(0x80,0)`、`(0x40,0x40)`、`(0x40,0x80)`）全部正常返回，首个 SVC 均为 `("0x12ee90", "0xd0", "0x3", "0x4000")` |
| O2 | B `0x12EE6A` 零桩 Oracle 条件副作用 | `(0x80,0x80)`：`0x7000000A=0x10` 且有 2 个 SVC（第二个 PC `0x12EEA6`）；`(0x80,0)`：端口不变、仅 1 个 SVC；`D44E=0x40` 下 `D44B=0x40` 写 `d87b=1`、`D44B=0x80` 写 `d87b=0` |

---

## 真实双机动态数据（D1–D4，严格串行单桥对运行）

| 组别 | 配置差异（其余模型 env 完全相同） | 桥健康 | B 侧结果 | A 侧结果 | 线上/回包/唤醒 |
| --- | --- | --- | --- | --- | --- |
| **D1** mode 1 正例 | CF 根目录 `B3000111.BIN`（7MB 正品）；tid7 跳板 `0x17A60E→0x17AC50`；B `reglog` `(0x17AE82, 0x17ACEE, 0x12EE90)`；A `reglog` `(0xAD0B0, 0x9EB62, 0x880CA)` | `phase=spi`、`b_count=618`、`cmd02_windows=1`、`spi_xfers=475`；settle tick `3614`、`fs=3`、`D442=0xE0` | `mode=1`、路径 hex `413a5c42333030303131312e42494e`（卷 `A:` 根目录的 `B3000111.BIN`）、`D44B..4E=80000080`、槽标志末态 0（已消费）；`0x17AE82` 命中 1、**`0x17ACEE` `r4=0` 1 次**、`0x12EE90` `r4=3,r5=0x4000` 命中 1；`done=0xdeadbeef` | `0xAD0B0` 23 次，`r4` 含 `13` 与 `14`；`0x9EB62` reglog 1 次且 `stw` 抓到 `0x3F8C7` `0→0x40`（PC `0x9EB62`）；`0x880CA` 1 次；末态 `0x3F9A2` 低字节 `0x80`（此前原型多次见 `0x3F9A2` 残留 `0x80`） | `miso` 与 A RX 均含 `0d018071`；`mosi` 含 `0e038000006e`；B `stw` 见 `0x12E45A` 写 `D44B` bit7=1；行序 `prod(0) < ret(5) < setflg(9)`，回调在劫持后约 8.36 s 才到（晚于超时） |
| **D2** mode 2 正例 | CF 根目录 `A3000111.BIN`（`0x80002` 正品）；B `reglog` `(0x12EE6A, 0x12EE90, 0x17B15A)` | `phase=spi`、`b_count=811`、`cmd02_windows=2` | `mode=2`、路径 hex 对应卷 `A:` 根目录的 `A3000111.BIN`、`D44B..4E=40000040`、跳板 `done=0x0`（未返回）、末态 `0x9F58D87B=1`；回调前 12 次采样 `t7st=0x100004` 且 `d44=00000040`；末态 `t7st` 仍为 `0x100004` | `0xAD0B0` 含 `13`、`14`；`0x9EB62` 与 `0x880CA` 各命中 1 次 | `miso` 含 `0d0140b1`，`mosi` 含 `0e03400000ae`；`D44B=0x40` 写（`0x12E45A`）→ `0x12EE6A` → `0x12EE90` `set_flg` → `0x17B15A` `wai_flg` 返回严格按序命中（索引 `[6,7,8,9]`，`wai_ret_s=12.637`） |
| **D3** 坏 CRC 负对照 | 同 D1 配置但文件偏移 `0x20000` 翻转 1 bit；B `reglog` 同 D1 | `phase=spi`、`b_count=864` | `mode=1`（选择层照常选中）、`done=0xdeadbeef`（1.10s 即到达 DONE）；`0x17AE82`、`0x17ACEE` **0 命中**；`D44B..4E=00000000` | `0xAD0B0` 23 次但 `r4` 集合不含 `13`；`0x9EB62`、`0x880CA` **0 命中** | `miso` 无 `0d018071`，B `0x12EE90` **0 命中** |
| **D4** 自然基线负对照 | 卡放合法 `B3000111.BIN`，**不劫持、不注入跳板** | `phase=spi`、`b_count=835`、A `0xAD0B0` 30 次自然分发 | `mode=0`、`done=0x0`，`0x17AE82`/`0x17ACEE`/`0x12EE90` **全 0** | `0xAD0B0` `r4` 不含 `13`，`0x9EB62` **0 命中** | `miso` 与 A RX 均无 `0d018071` |

补充观测与机理说明（探索性验证记录，不计入正式 PASS 数）：

- 在原型变体（A `reglog` 第 3 槽设为 A Task 2 入口 `0x89632`、A 侧开 `D300_A_UART_TX=1` 其余同底座）中，`0x89632` 实测命中 1 次；由于正式探针每 CPU 只用 3 个 `reglog` 槽，正式组将槽位用于更强的位级因果证据（`0xAD0B0` + `0x9EB62` + `0x880CA`/`0x12EE90`），`0x89632` 命中作为辅助旁证记录于此，不与正式断言混称。
- 静态与指令计数取证显示：A 所有 UART3 TDR 写都来自单一包装函数 `0xAD64E`（其入口 `0xAD64E..0xAD654` 轮询 `[0x90]` TDRE `mask 0x02`），每个字节写后由 TX 中断泵 `0xAD212` 继续泵出下一字节。在 `SpiDuplexBridge`（`SPI_GATE_NATURAL=1`、B 的 TX 门由 A 时钟字节驱动）下，B 的 IPC TX 状态机按轮询槽顺序推进、同一字节常重复多次（非 FIFO latch 只保留最后一次值），导致从 `poster(13)` 到 `cmd 0x0D` 被 A 完整收齐、`0x0E` 应答再回 B 的全链在桥接模型上需要数秒至十余秒墙钟（不同触发相位实测回调到达延迟在约 **5.7–13.7 s** 之间波动）。这是**双机模型经宿主 Python socket 桥接时的模型时序特征**，不能等同于真机 SPI 硬件时序；本轮也未把它改写成「真机超时必失败」或「已自然打通」的结论。

---

## 证据分级总结与保留边界

1. **在真实 A、B 固件指令与真实 RealOS 调度下自然完成的部分**：B 的 CF FAT32 挂载、CIS22 下 `D442` bit5 与 flag 7 `0x2` 的自然就绪（劫持前 HMP 只读确认）、`0x17A60E` 目录扫描与 `mode`/路径写入、`0x17AC50` 的 FS 读取与 CRC 校验、`cmd 0x0D` payload 位写入与 poster `0x12E6F8`、SPI 线上帧收发、A 侧 UART RX 中断与 Task 8 帧解析/校验/选择器、`0xAD030`/`0xAD0B0` 位图分发、`0x9EAF2` bit14 写入、A 的 `cmd 0x0E` 链与 `0x880CA` `sta_tsk(2,0)`、A 的 `cmd 0x0E` TX 帧发送、B 的 RX 拷贝写 `D44B` 与回调 `0x12EE6A`（含 `set_flg(3,0x4000)`），以及 mode 2 下 B 从 `wai_flg` 的真实唤醒。
2. **显式外部替身 / 模型配置（明确非自然）**：
   - tid7 入口纯函数跳板（替代物理按键与菜单 UI 导航，D4 已证无此触发时 `cmd 0x0D` 全 0）。
   - `D300_CF_CIS22` 外部 CF 卡 FUNCE 元组模型与可写 FAT32 卡镜像（宿主生成磁盘介质）。
   - `D300_TIMER_TICK`（2ms）虚拟节拍、`D300_FW_STAGE`、`D300_FLASH` scratch 模型、`D300_EXPEED`/`D300_EXPEED_BUS_OTHER` 与桥接 `D300_FW_DEV`/`SPI_GATE_NATURAL`；桥接保留的 A UART1 socket 晚期 `"\x55\x57"` 字节序列参数（沿用 R262 健康双机底座参数，非 SPI `cmd 0x0D` 字节注入）。
3. **P1 §1 仍 `[OPEN]` 的理由**：① 入口仍需外部触发替身；② mode 1 `0x17AE82` 在桥接延迟下超时返回 `0`，未由真实 A 应答在超时前推进到 Flash；③ mode 2 虽被 A 首轮回包唤醒，但 B 因 `D44B` 缺低 3 位退出位而再次阻塞，后续多阶段 A↔B 帧序列（以及 A 侧 Task 1/Task 6 最终自然升级收尾）未闭合。

## 下一步可直接选点建议

1. **追 mode 2 第二跳 A→B 帧的触发条件与期望 payload**：已证明 `0x17AF0A` 在第一跳被真实 `cmd 0x0E`（`D44B=0x40`）唤醒后再次阻塞。用只读观测定位 A 侧在收到/处理后对 `cmd 0x0D` 后续阶段（或 A Task 2 被 `0x880CA` 拉起后）何时向 B 发携带 `D44B` 低 3 位（`0x01`/`0x02`/`0x04`）的帧——重点追 A Task 2（入口 `0x89632`）执行期间写入 A TX 队列的缓冲与门（`0x3F5D2`/`0x3FE6A` 等）以及 B 侧 `0x17B000` 循环里对 `0x9F58D87B`（mode 2 首跳由 `0x12EE6A` 写为 1）的消费点。若能让 A 自然发出第二阶段帧，mode 2 的 `0x17AF0A` 可在无超时的 `wai_flg` 保护下继续自然推进，绕开 mode 1 的 500-tick 桥接延迟瓶颈。
2. **mode 1 超时预算与桥接时钟关系的模型级闭合（仅作模型对照，不冒充真机）**：在显式标注「模型桥接延迟补偿」的前提下，研究只放慢 B 的 OS tick 定时源到「不破坏 CTR5C/IPC 协议状态机的最大倍率」（此前直接把 `D300_TIMER_MS` 从 2 改成 30 已实测破坏 B 的 IPC 握手——A 仅收到 1 个命令；可分阶段或结合 Reload Timer ch.0 模型 `D300_B_TICK48` 在其允许区间内测试），或在更底层的桥接转发模型中减少单字节跨进程往返（需改 C/桥接，不属于本轮零 C 改动范围）。任何此类实验都必须保留 D3 坏 CRC 与 D4 自然基线作单门对照。
3. **闭合 §一.2 物理按键/菜单入口以去掉 tid7 跳板**：继续沿 R266/R267 的 `C` 上下文、`0x207FC0` OK 掩码 `0x4000000` 与 `0x21CB2C` 包装链打通 §一.2 事件环断点（`0x138C72` 入队上游），使「真实按键 → 菜单包装 `0x21CB2C` → `0x17AC50`」与本论已证的生产者/RX 链接起来。

## 验证与复核

- 正式探针：`python3 qemu-fr/tools/probe_r269_cmd0d_live_ab_bridge_handoff.py` **26 PASS / 0 FAIL**（S 4 项、P 3 项、O 2 项、D 17 项；严格串行单桥对运行；客户机日志按流式增量读取并带 80 MB 体积熔断）。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`：**436 个探针文件 0 FAIL / 76 条既有 WARN**（本探针 0 WARN，较 R268 的 435 个净增 1 个）。
- `python3 qemu-fr/tools/audit_boundaries.py`：退出码 0，`env_total=694` / `device_vars=320` / `undocumented_device=32`（与 R268 完全一致，零 C/H、零新增 env）。
- `python3 qemu-fr/tools/audit_docs.py`、`check_upload_rules.py --mode pending` 与 `--mode head`：见 `docs/progress-log.md` Round 269 段实测值（提交前后均 PASS、断链 0）。
- C/H 零改动，无需重编 QEMU，未跑全量 `gate_all.sh`。
