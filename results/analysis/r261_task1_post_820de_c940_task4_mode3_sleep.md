# R261：`0x820DE` 第三段等待后分支、`0x8C940` 重启 Task 4 mode3 与 Task 1 slp_tsk 静态闭包（P1 §1，零 C/H 改动）

## 1. 选点、目标与边界

- **对应已知问题**：`KNOWN_ISSUES.md` §一.1（P1）「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」——承接 R260 下一步①，审计 `0x820DE` 三段等待（`0x8216A`）返回后的分支、`0x8C940` 两次调用与 Task 4 mode3 重启，以及 `0x888A2`/`0x887A8` 的可达性边界。
- **上游依据**：R260 已证明外部 UART1 socket 发送 14B 合法加和校验帧（`all8`：13×`0x08` + `0x98`）并配合 `a_uart1_preload_pause` 首帧预装载与 2 ms 帧周期，可使 Task 1 进入 `0x820DE`、执行 `0x8211C sta_tsk(6,4)` 并到达第三段等待返回点 `0x8216A`；R260 报告中 `0x888A2` 仍不可达。
- **本轮改动**：新增纯只读探针与报告，**未改任何 C/H 模型文件、未新增设备环境变量、未注入 RAM/flag/槽值/合成中断**；继续复用 R260 的桥接参数 `a_uart1_preload_pause=True` 与 `a_uart1_custom_script`（均为默认关/默认 `None`，默认路径逐字节零改动）。
- **动态底座（非自然板级源）**：沿用 R255/R257/R256/R260 的诊断栈——`D300_A_FRT_BE_LATCH=1`（叠加 `D300_A_FRT_BE=1`）、`D300_A_EXTINT=1`/`DRV=1`/`MASK=0x08`/`HALF_US=1000`、`D300_A_EXTINT_INT=0x04`、`D300_A_EXTINT_HS=1`、`D300_A_UART_RIE_RX=1`，关闭 `D300_A_UART3_TX_IRQ`/`D300_A_TICK2`，另沿用 `D300_A_D582=1`/`D300_A_DMA208=1`/`D300_A_DMA208_DELAY_US=20000`/`D300_A_SER560=1`/`SER560_LOG=1`/`SER560_DELAY_US=200` 与 B 侧 `B_TICK48=1` 诊断底座；外部激励仅通过桥接 UART1 Unix socket 脚本发送 14B `all8` 帧（每 2 ms 一帧），负对照 `all0` 仅把载荷改为 `0x00`（同帧长、同速率、同加和合法）。
- **声明**：本轮只证明诊断模型与外部帧激励下固件自身沿 `0x8216E` 短路到 `0x821C2`、两次 `0x8C940` 调用（launch/wait）并以 `stacd=0x8803` 重启 Task 4 mode3；**不是自然双固件打通**，P1 仍 OPEN。

## 2. 静态闭包（`S1–S5`，5/5 PASS）

- **S1（`0x820DE` 后段分支）**：`0x820DE` 入口 `0x820E4 ldi #0x3F0EA,r9`；第三段等待返回点 `0x8216A` 后 `0x8216E btstl #1,r9` 测 `[0x3F0EA]` bit1，`0x82170 bne *80` 目标 `0x821C2`（FR 分支目标=PC+2+offset）。fallthrough：`0x82172 ldi #0x3F7B5,r0`→`0x82176 btstl #8,r0`（测 `[0x3F7B5]` bit3）→`0x8217E stb r10,r0` 写 `[0x3F410]`→`0x82180 add #1,r9`→`0x82182 btstl #4,r9`（测 `[0x3F0EB]` bit2）→`0x82184 bne *60` 也到 `0x821C2`；两处 bit 均 0 才走 `0x82186..0x821BE` 的 `clr_flg(6,0xFFFFFEFF)`/`sta_tsk(7,0x31)`/`wai_flg(6,0x100,mode2)`。汇合 `0x821C2 ldi #0x8C940,r12; 0x821C6 call:d r12`，随后 `0x821C8 ldi #0,r4; 0x821CA ldi 0x8C940; 0x821CE call:d r12`，delay slot `0x821D0 ldi #1,r4`，末尾 `0x821D2 leave`。运行期 `[0x3F0EA]` 已由 `0x81AD4` 置 `0x82`（后续 `0x825E0→0x92`、`0x82600→0xB2`），bit1=1，走直接短路到 `0x821C2`。
- **S2（`0x8C940` 两支）**：`0x8C940 cmp #0,r4`，`0x8C944 bne *36` 目标 `0x8C96A`；`r4==0` 分支 `0x8C946 ldi #8,r0; 0x8C948 ldi #0x3FF5F,r12; 0x8C94C stb r12,r0`→`0x8C95A int clr_flg(1,~0x8000)`→`0x8C95C..0x8C966 int sta_tsk(4,0x8803)`→`0x8C968 bra *20`→`0x8C97E`；`r4!=0` 分支 `0x8C96A..0x8C97A int wai_flg(1,0x8000,mode2)`→`0x8C97E leave`/`0x8C980 ret`。即第一次调用（r4=0）清 flag1 `0x8000` 并启动 Task 4 `stacd=0x8803`（mode3），第二次调用（r4=1）等待 flag1 `0x8000`。
- **S3（Task 4 mode3 入口/退出块）**：Task 4 入口 `0x8C486`：`0x8C48C mov r4,r8; 0x8C48E ldi #0x3FF5F,r10; 0x8C494 r0=0x3F; 0x8C496 and r0,r8; 0x8C4A0 extuh r8`；`0x8C50C cmp #0,r8; 0x8C50E beq *42`；`0x8C510 ldub [0x3FF5F]→r0; 0x8C512 cmp #8; 0x8C514 beq *22`→`0x8C52C` 先载入 `0x8EB2C`（`/install`）再 `0x8C532` 载入 `0x8E134`，否则 `0x8C516` 先 `0x8E134` 后 `0x8C51E` `0x8EB2C`；汇合 `0x8C524` 调 `0x96AA4`。退出块 `0x8C5EC..0x8C60A`：先 `0x8C5EC chg_pri(4,1)`，再 `0x8C600 set_flg(1,0x8000)`，然后 `0x8C602..0x8C606` 清 `[0x3FF5F]=0` 并 `0x8C60A ext_tsk`。
- **S4（Task 1 在 `0x820DE` 之后）**：Task 1 返回后 `0x813C2 mov r14,r4; 0x813C4 add2 #-4,r4; 0x813C6 r5=1; 0x813C8 r12=0xD8; 0x813CC int`（服务 0xD8）→`0x813D0 r12=0xDA; 0x813D4 int`（`slp_tsk`）；只有该服务返回才执行 `0x813D6` 并最终到 `0x813F2 r12=0xEB; 0x813F6 int`（`ext_tsk`）。
- **S5（可达性闭包与边界）**：`ldi_refs(0x820DE)==['0x813BC']`，`ldi_refs(0x8C940)==['0x821C2','0x821CA']`，`ldi_refs(0x880FE)==['0x896D4','0x8B13E','0x8B1AC']`，`direct_calls(0x887A8)==['0x88192']`，`ldi_refs(0x887A8)==[]`，`ldi_refs(0x888A2)==[]`。`0x880FE` 分派：`0x88176 btsth #4`（mask 0x40）→`0x88214`；`0x8817E btsth #2`（0x20）→`0x882EC`；`0x88186 btsth #8`（0x80）→`0x88754`；`0x8818E btstl #4`（0x04，即 `[0x3F5D4]` bit2）→`0x88192 call 0x887A8`→…→`0x888A2`。因此 `0x820DE`/`0x8C940`/Task 4 mode3 结构上到不了 `0x887A8`/`0x888A2`；`0x887A8` 只能由 Task 2（`0x896D4`）或 ASCII 处理器（`0x8B13E`/`0x8B1AC`）载入 `0x880FE` 且在 `[0x3F5D4]` bit2 置位时进入。

## 3. 纯函数核验（`P1–P4`，4/4 PASS，反事实非恒真）

- **P1** `post_wait_route(flag0ea,flag0eb)`：对 `[0x3F0EA]`/`[0x3F0EB]` 两个 8 位值做 256×256 全枚举，与独立逐位参考 0 失配；分支计数 `short_bit1=32768`、`short_bit2=16384`、`via_task7=16384` 均非空；`f7b5_bit3` 对 256 组 0 失配。反事实证明 `[0x3F0EA]` bit1 置位优先于 `[0x3F0EB]` bit2，清除 bit1 且 bit2=0 时改道 Task 7 等待。
- **P2** `c940_action(r4)` 对 0..255 全枚举与独立参考 0 失配（`launch` 仅 `r4==0` 1 个，`wait` 255 个）；`c940_two_call_sequence` 对 256 组初值 0 失配；反事实证明初值 `r4=0` 得 `(launch,wait)`，改成 1 退化为 `(wait,wait)`、不再启动 Task 4 mode3。
- **P3** `task4_loop_order(mode,[0x3FF5F])` 对 mode×`[0x3FF5F]` 256×256 全枚举与独立参考 0 失配（`zero=256`、`install_then=255`、`e134_then=65025` 均非空）；实际 `mode=3` 且 `[0x3FF5F]==8` 走 `install_then_e134`，反事实改成 7 走 `e134_then_install`、mode=0 走 `zero` 分支。
- **P4** `task1_after_820de(can_wup_ret,slp_woken)` 对 0xD8 返回值×slp 唤醒位 6 组与独立参考 0 失配（`blocked`/`exit` 各 3 非空）；实际 `slp_woken=0` 停在 `0x813D4`，反事实置 1 才继续到 `0x813F6 ext_tsk`。

## 4. 真实 QEMU 动态结果（8 组串行，`D1–D6` 全 PASS）

运行编排：`post_all8` 2×22 s、`task4_all8` 2×22 s、`bound_all8` 2×15 s、`neg_all0` 2×15 s（总约 148 s），`--spi-selftest` 30/30 与后续快速审计均通过。

- **D1（`post_all8`，2 组）**：每组 `0x8216A → 0x821C2` 各 1 次且步数递增，`0x8C942` 两次调用的 `r4` 依次为 `0`/`1`，`stw [0x3F0EA]` 观测到 bit1 置位（`0x82`/`0x92`/`0xB2` 等）；证明第三段等待返回后由 `[0x3F0EA]` bit1 直接短路到 `0x821C2`，随后按 `r4=0` 启动、按 `r4=1` 等待各调一次 `0x8C940`。运行计数 `b_count=259/257`、`rx80=4308/4516`、`0x8216a=1/1`、`0x821c2=1/1`、`0x8c942=2/2`。
- **D2（`task4_all8`，2 组）**：每组 `0x8C94E`（launch 分支 r4=0）与 `0x8C96A`（wait 分支 r4=1）各 1 次，随后 Task 4 入口 `0x8C486` 的末次命中 `r4=0x8803`（mode3）；`stw [0x3FF5F]` 每组均观测到 `0x8C94C` 写入 `8`，且 `8` 之后若观测到清 0，写者恒为 `0x8C606`。证明 `0x8C940(0)` 真实以 `stacd=0x8803` 启动 Task 4 mode3，`0x8C940(1)` 等待 flag1 `0x8000`，Task 4 进入 mode3 执行。运行计数 `b_count=261/257`、`rx80=4065/4270`、`0x8c94e=1/1`、`0x8c96a=1/1`、`0x8c486=6/6`。
- **D3（`bound_all8`，2 组，诚实边界）**：独立 bit14 生产者 `0x888A2`、cmd `0x0E` 处理 `0x9EBE0` 与 Task 2 入口 `0x89632` 命中仍**严格全 0**；即使 Task 1 已完成 `0x820DE` 后段并由 `0x8C940(0)` 重启 Task 4 mode3，也未自动进入 `0x888A2`/bit14 或命令会话环，P1 仍 OPEN。运行计数 `b_count=229/232`、`rx80=538/4133`。
- **D4（`neg_all0`，2 组，单变量负对照）**：与 `post_all8` 同帧长/同 preload 首帧/同 2 ms 帧周期/同加和合法，仅载荷由 `0x08` 改为 `0x00` 使 bit3 全 0；两组 `0x8216A`/`0x821C2`/`0x8C942` 严格全 0，而 `rx80=540/517` 且 `b_count=229/229`；与 `post_all8` 全正对照，证明推进由外部帧 bit3 内容因果驱动而非流量/时序偶然。
- **D5（物理守恒）**：8 组运行全部 `phase=spi`、`error=null`、`b_count>100`，且 QEMU UART1 实收 `rx80` 严格满足 `0 < rx80 <= script_total_bytes`，证明外部字节物理守恒、无 RAM/内部假字节注入。
- **D6（可重复性）**：两个正例组（`post_all8`/`task4_all8`）各 2 个重复共 4 组运行全部 2/2 命中本组要求 PC，证明 preload pause 首帧 + 2 ms 帧周期方案在串行 22 s 运行下对 `0x820DE` 后段短路、`0x8C940` 两次调用与 Task 4 mode3 启动具有可重复性。

## 5. 探索性边界（Task 4 mode3 退出与 Task 1 `slp_tsk` 动态不稳，不纳入本轮判定）

- 在多次探索性运行中，Task 4 mode3 是否走到退出块 `0x8C5EC`/`0x8C600`/`0x8C606` 存在随机性：成功运行可观测到 `0x8C600`（第 5 次即 mode3 退出 `set_flg(1,0x8000)`）→`0x821D2`（`0x820DE` 返回）→`0x813D4`（Task 1 `slp_tsk`），且 `0x813D6`/`0x813F6` 为 0（Task 1 停在等待态）；失败运行 `0x8C600=4`、`0x821D2=0`、`0x813D4=0`，`[0x3FF5F]` 停在 8 无 `0x8C606` 清 0。
- 探针 `0x8EB7A`/`0x8ED40`/`0x8ECFE` 证实成功运行中 `/install` 槽链会执行 `0x8EC2A` 写 `[0x3F074]=0x8ED40`→`0x8ED40`→`0x8ECFE set_flg(7,0x2000)`，随后 `0x8E770`/`0x8E948` 切槽；失败运行则停在 `/install` 的 `wai_flg(7,0x2000)` 等待。`[0x3F074]` 还被 Task 5 的 `0xA6938`/`0xA6964` 槽频繁抢占（`stw` 观测到 `0xA67E4`/`0xA6846`/`0xA63C8` 等写者），与 `/install` 槽 `0x8ED40` 竞争，使 writer B `0x8ECFE` 偶发不可达；外部帧密度/时段/时长调整均未能把该竞争消成确定性。
- 因此本轮确定性判定只锁定到 Task 4 mode3 启动，`0x8C600→0x821D2→0x813D4` 仅作探索性现象记录与静态依据（S2–S4）；`0x888A2`/`0x9EBE0`/`0x89632` 仍全 0，不宣称打通。R262 可优先解决/绕过 Task 5 对 `[0x3F074]` 的槽竞争，或改从 `0x88192` 唯一调用点上游的外部命令源方向取证。

## 6. 结论与下一步

1. `0x820DE` 第三段等待返回后的分支已静态与动态闭包：`[0x3F0EA]` bit1 短路到 `0x821C2`，随后两次调用 `0x8C940`（r4=0 启动、r4=1 等待），Task 4 以 `stacd=0x8803` 进入 mode3，`[0x3FF5F]` 被写 8。
2. 负对照 `all0` 与物理守恒证明上述推进由外部 UART1 帧内容因果驱动；`0x888A2`、`0x9EBE0`、`0x89632` 仍全 0，P1 仍 OPEN。
3. 下一步①：定位/规避 Task 5 对 `[0x3F074]` 的槽竞争，使 Task 4 mode3 退出 `0x8C600→0x821D2→0x813D4` 可确定性重复；②：继续追命令缓冲 `0x41952`/`0x41954` 外设写者与 `0x41A5E`/`0x41A5F` 自然非零发起条件。

## 7. 验证

- 探针：`qemu-fr/tools/probe_r261_task1_post_820de_c940_task4_mode3_sleep.py`，**15 PASS / 0 FAIL**（S1–S5、P1–P4、D1–D6）；artifact：`results/analysis/artifacts/r261_task1_post_820de_c940_task4_mode3_sleep/r261_task1_post_820de_c940_task4_mode3_sleep.json`（`round=261`、`pass=15`、`fail=0`、`total=15`）。
- 回归：`d300_ab_bridge.py --spi-selftest` **30/30 PASS**；`--spi-duplex` **PASS**；`probe_acpu_uarts.py` **7/7 PASS**；`audit_assertions.py qemu-fr/tools` **424 文件 0 FAIL / 76 既有 WARN**；`audit_boundaries.py` 计数不变（`env_total=694`/`device_vars=320`/`undocumented_device=32`）。
- 本轮未改 C/H，故无需重编；按约定未跑全量 `gate_all.sh`。
