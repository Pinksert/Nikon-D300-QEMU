# R260：Task 1 `sta_tsk(6,3)` 后双等待链、`0x820DE` 三段等待与 Task 6 mode4 真实推进（P1 §1，零 C/H 改动）

## 1. 选点、目标与边界

- **对应已知问题**：`KNOWN_ISSUES.md` §一.1（P1）「Task 1 在 `sta_tsk(6,3)` 后的第二等待链与 `sta_tsk(6,4)` / Task 6 mode4 推进」。
- **上游依据**：R259 已证明外部 UART1 socket 发送 14B 合法加和校验帧（`all8`：13×`0x08` + `0x98`）可让 Task 1 通过 `0x8155A` 启动门并执行 `0x81C7C sta_tsk(6,3)`、到达 `0x81C90`；R259 下一步①要求沿 `0x81C7C` 后段追 `0x81C90` 后的第二次等待、`sta_tsk(6,4)`（`0x820DE`）、Task 6 mode4 与 `0x888A2` 是否可达。
- **本轮改动**：新增纯只读探针与报告，**未改任何 C/H 模型文件、未新增设备环境变量、未注入 RAM/flag/槽值/合成中断**；测试桥接 `d300_ab_bridge.py` 新增默认关可选参数 `a_uart1_preload_pause`（默认 `False` 零改动），启用时以 `-S` 启动 A、在脚本首帧真正写入 UART1 socket 后经 HMP `cont` 放行 CPU，再配合 2 ms 帧周期流消除宿主调度与早期一次性接收窗口的竞态。
- **动态底座（非自然板级源）**：沿用 R255/R257/R256 的诊断栈——`D300_A_FRT_BE_LATCH=1`（叠加 `D300_A_FRT_BE=1`）、`D300_A_EXTINT=1`/`DRV=1`/`MASK=0x08`/`HALF_US=1000`、`D300_A_EXTINT_INT=0x04`、`D300_A_EXTINT_HS=1`、`D300_A_UART_RIE_RX=1`，关闭 `D300_A_UART3_TX_IRQ`/`D300_A_TICK2`；外部激励仅通过桥接 UART1 Unix socket 脚本发送（`a_uart1_custom_script`，每项为偏移秒加 14B 帧）。脚本在 socket accept 时刻 `t=0.0` 发送首帧，此后每 2 ms 一帧至 `t_end=12 s`，总字节按实际帧长求和。所有 12 组串行运行 15 s。
- **声明**：本轮只证明在诊断模型与外部帧激励下，固件自身沿 `0x81C90`→`0x81C9E`→`0x81D62`/`0x81DD6`/`0x81D28` 与 Task 1 `0x8138A`→`0x813BC`→`0x820DE`→`0x8211C`→Task 6 `0xA6BBE` 推进；**不是自然双固件打通**，P1 仍 OPEN。

## 2. 静态闭包（`S1–S5`，5/5 PASS）

- **S1（`0x81BF4`）**：`0x81C74–0x81C7C` 执行 `sta_tsk(6,3)`；随后 `0x81C8E` 第一次 `wai_flg`（r12=0xD2，r5=4，r6=0x2000，r7=2）、`0x81C9C` 第二次 `wai_flg`（r12=0xD2，r5=9，r6=0x1B，r7=2）；返回点 `0x81C9E` 后 `0x81CA4` 对 `[0x3F0EC]` 执行 `borh #0x8`（bit7=0x80），`0x81CA8` 调 `0x81BDE`，`0x81CAC`/`0x81CB2` 调 `0x8C658`/`0x8C8F4`；`0x81CB8` 以 `ld #-8,r0` 取栈返回值，`0x81CC2`/`0x81CD0` 分支到 `0x81D28`。
- **S2（深路径）**：`0x81D14` 调 `0x81D62`、`0x81D1E` 调 `0x81DD6`，汇合到 `0x81D28` 的 `leave / ld dr1 / ldm1 {r8,r9} / ret` 返回序列。
- **S3（Task 1 循环）**：`0x81388` 调 `0x81B2A`；`0x8138A mov r4,r8` 后 `0x8138C cmp #2,r8` / `0x8138E beq ->0x81388` 循环、`0x81394 cmp #1,r8` / `0x81396 bne ->0x813BC`，否则 `0x813BC ldi #0x820DE,r12`、`0x813C0 call r12`。
- **S4（`0x820DE` 与 Task 6）**：`0x8211C` 执行 `sta_tsk(6,4)`；随后三段等待 `0x82130`（flag4，0x2000，mode2）、`0x82140`（flag9，0x80，mode2）、`0x8216A`（flag3，0x2000，mode2）；Task 6 mode3 `0xA6AFC` 与 mode4 `0xA6BBE` 均以 r4=4、r5=0x2000、r12=0xD0 执行 `set_flg(4,0x2000)`。
- **S5（边界锚点）**：位图 bit14 独立生产者 `0x888A2`（`0x8889E ldi #0x3F8C7,r0`，`0x888A2 borh #0x4`）的上游 `0x887A8` 仅由 `0x88192` 调用，不在 Task 1 本轮 `0x820DE` 路径上。

## 3. 纯函数核验（`P1–P3`，3/3 PASS，反事实非恒真）

- **P1** `wait_flg_or_returns(word,pattern)`：OR-wait 语义对 4 种 pattern × 0..255 共 1024 组与独立逐位枚举参考 0 失配；真 368、假 656，`0x2000`/`0x001B` 边界样例全对。
- **P2** `task1_post_81b2a(r8)`：0..255 全域与独立参考 0 失配；`r8=2` 循环 0x81388、`r8=1` 分支 0x81398、其余 254 值走 `0x813BC` 调 `0x820DE`，三类均非空。
- **P3** `simulate_task1_post_chain(flags4,flags9,r8)`：8 个显式正反场景 + 3×4×4=48 组小域穷举与独立真值表 0 失配；`flags4=0`、flags9 无 `0x1B` 交集或 `r8=1/2` 均令链在到达 `0x820DE` 前改道/停止。

## 4. 真实 QEMU 动态结果（12 组串行×15 s，`D1–D8` 全 PASS）

- **D1（`post_all8`，2 组）**：每组 `0x81C7C → 0x81C90 → 0x81C9E` 各恰好 1 次且步数严格递增；`0x81C7C` 约 2.67–2.70 亿步、`0x81C90` 约 2.67–2.70 亿步、`0x81C9E` 约 7.27–7.50 亿步；`stw [0x3F0EC]` 观测到 `0x80`，证实 bit7 被置起。证明 Task 1 越过 `sta_tsk(6,3)` 后的两次等待（flag4 0x2000 与 flag9 0x1B）均返回，而非一次等待后卡死。
- **D2（`deep_all8`，2 组）**：每组 `0x81D62`/`0x81DD6`/`0x81D28` 各 1 次，`0x81D62` 约 7.27–7.71 亿步，其后 18 步进 `0x81DD6`、20 步进 `0x81D28`，证明 `0x81CB8` 后深路径返回确实运行，不是首分支短路。
- **D3（`t1loop_all8`，2 组）**：每组 `0x8138A → 0x813BC → 0x8211C` 各 1 次、步数有序（约 7.58–7.83 亿步，311 步内完成 seq→call→sta_tsk），证实本轮 `r8≠1` 路径进入 `0x820DE` 并发出 Task 6 mode4 启动。
- **D4（`t6both_all8`，2 组）**：每组 `0xA6AFC`（mode3 `set_flg(4,0x2000)`）、`0xA6BBE`（mode4 `set_flg(4,0x2000)`）、`0x8216A`（`0x820DE` 第三段等待返回）各 1 次；mode3 在约 2.68–2.84 亿步、mode4 在约 87.2–87.8 亿步执行，随后 1.2k–8.3k 步到达 `0x8216A`。证明 Task 6 mode3 与 mode4 两处 `set_flg` 均真实执行，`0x820DE` 后续等待链继续推进。
- **D5（`bound_all8`，2 组，诚实边界）**：独立 bit14 生产者 `0x888A2`、`cmd 0x0E` 处理 `0x9EBE0`、Task 2 入口 `0x89632` 命中仍**严格全 0**；说明本轮推进未自动汇入 `0x888A2` bit14 或命令会话环，P1 仍 OPEN。
- **D6（`neg_all0`，2 组，单变量负对照）**：与 `post_all8` 同帧长/同 preload 首帧/同 2 ms 帧周期/同加和合法，仅载荷由 `0x08` 改为 `0x00` 使 bit3 全 0；两组 `0x81C7C`/`0x81C90`/`0x81C9E` 全 0，而 `rx80=692/794` 且 `b_count>100`，证明推进由外部帧 bit3 内容因果驱动而非流量/时序偶然。
- **D7（物理守恒）**：12 组运行全部 `phase=spi`、`error=null`、`b_count=229–234`（负对照一组 418），且 QEMU UART1 实收 `rx80` 严格满足 `0 < rx80 <= script_total_bytes=84000`（正例/边界组 4002–4404，负对照 692/794），证明无 RAM/内部假字节注入。
- **D8（可重复性）**：四个正例组各 2 个重复共 8 组全部 2/2 命中本组三个采样 PC。早期 50×14B 首帧突发 + 5 ms 周期、以及 0.5–1 ms 过密流都会让 UART1 ring 在 `0x8E6AA` 拷贝时撞上非整帧/多帧混叠而使校验失败，10 ms 过疏流则容易在门检查前仅剩极少帧；改为 bridge `a_uart1_preload_pause`（首帧在 CPU 放行前入 socket）加 1 帧/2 ms 周期（9/9 次独立试跑全过）后，固件每次打开接收窗口都恰好读到单帧且门检查前有足够帧，12 组串行 15 s 运行稳定通过。

## 5. 结论与下一步

1. Task 1 在 `sta_tsk(6,3)` 后并非停在第一次 `wai_flg` 返回点；它继续完成第二次 `wai_flg(9,0x1B,2)`、对 `[0x3F0EC]` 置 bit7、运行 `0x81BDE`/`0x8C658`/`0x8C8F4` 并走深路径 `0x81D62`/`0x81DD6`→`0x81D28` 返回。
2. Task 1 随后经 `0x8138A`/`0x813BC` 进入 `0x820DE`，执行 `sta_tsk(6,4)`，Task 6 mode4 的 `0xA6BBE set_flg(4,0x2000)` 真实发生，`0x820DE` 第三段等待返回点 `0x8216A` 可达。
3. 但位图 bit14 独立生产者 `0x888A2` 仍未执行，`cmd 0x0E`（`0x9EBE0`）与 Task 2（`0x89632`）仍为 0；下一步应审计 `0x820DE` 三段等待后通往命令/位图环（或 `0x887A8` 唯一调用点 `0x88192` 上游）的分支与外部命令源，以及 `0x41A5E`/`0x41A5F` 自然非零发起条件。

## 6. 验证

- 探针：`qemu-fr/tools/probe_r260_task1_post_wait_chain_task6_mode4_dispatch.py`，**16 PASS / 0 FAIL**（S1–S5、P1–P3、D1–D8）；artifact：`results/analysis/artifacts/r260_task1_post_wait_chain_task6_mode4_dispatch/r260_task1_post_wait_chain_task6_mode4_dispatch.json`。
- 桥接：`d300_ab_bridge.py --spi-selftest` **30/30 PASS**；新增 `a_uart1_preload_pause` 默认 `False`，默认路径零改动。
- 本轮未改 C/H，故无需重编；按约定未跑全量 `gate_all.sh`。
