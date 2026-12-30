# Round 214–219 逐轮速查归档（R230 整理时逐字迁出）

> 本文件逐字保留 `results/analysis/README.md` 曾收录的较早速查行（同目录相对链接无需改写）；主索引只保留最近 11 轮报告行。新增 R220–R230 见主索引。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| [r219_flag1_4000_writer_closure_and_af6b6_erratum.md](r219_flag1_4000_writer_closure_and_af6b6_erratum.md) | 8 PASS / 0 FAIL | R219 P1 闭合 `flag1 0x4000` 全镜像 3 处 `sys_set_flg` 写者（纯底座全 0）并勘误 R170：`0xAF6B6` 所在 `0xAF64C` 唯一调用 `0x8062E` 被 `r10=0x3F404` 常量地址位7测试恒挡，非自然写者 |
| [r218_e3ce0_dispatcher_activation.md](r218_e3ce0_dispatcher_activation.md) | 17 PASS / 0 FAIL | R218 P1 闭合 `0xE3CE4`（表 `0xE3C5C` 53 项 idx11 tag “ES”/handler `0x8A5CC`）激活链：Task2 门随后 reader1 `0x898AA`，`[0x3FE66]` 1 读 2 写仅来自解析器 tag 查表，4 处 `sta_tsk(2,0)` 纯底座 40 s×5 全 0；勘误 R44 表项数 53、`[0x3F4CA]` 派生写者 `0x8A646=5`、有效 mode 交集唯一 `0x20` |
| [r217_task4_two_start_channels_g6_closure.md](r217_task4_two_start_channels_g6_closure.md) | 9 PASS / 0 FAIL | R217 P1 23 处 `sta_tsk(4,stacd)` 按通道分流：全部 5 处通过 `stacd` 门站点在 Task 1 G6 后的 `0x8C712`，自然通道 `0x8C7BE→sta_tsk(4,0x8082)` 早退；`/install` 链与 G6 合流，9 PASS |
| [r216_task4_stacd_install_entry_gate.md](r216_task4_stacd_install_entry_gate.md) | 10 PASS / 0 FAIL | R216 P1 闭合 Task 4 入口 `stacd` 早退门：自然 `sta_tsk(4,0x8082)` 使 `(stacd&0x3F)=2<5` 走早退 `0x8C57E`，绕过 `0x8C50C`/`0x8EB2C`；`flag2 0x4000` 2 次自然置位排除饥饿，`[0x3FF5F]==8` 仅决定调用次序 |
| [r215_task9_stacd_sel3_closure.md](r215_task9_stacd_sel3_closure.md) | 12 PASS / 0 FAIL | R215 P1 闭合 Task 9 `sel==3` 固件侧唯一武装链：`[0x458D9]` 3 处 `stb`/2 处 `bandl #0xC`/8 处 `btsth #0xE` 只读测试，仅 `0xAD772` 改 `bits5..7`；108 处 `sys_sta_tsk` 中 6 处 tid=9，仅 `0x8A62E`（`stacd=0x302`）得 `[0x458D9]=0x68`、`sel=3→0xAEBAA`（函数 `0x8A5CC`/描述符表 `0xE3CE4`）；纯底座 0 命中，P1 仍 OPEN |
| [r214_uart1_vec23_install_gate_closure.md](r214_uart1_vec23_install_gate_closure.md) | 10 PASS / 0 FAIL | R214 P1 勘误 R188/R195：vec `0x23` 纯底座自然触发 7 次（含 5 s 全默认关），槽 `[0x3F074]` 常驻 `0xA6938`；真正休眠的是 `/install` 改写链 `0x8C50C→0x8EB2C→0x8EBA0→0x8EC2A→0x8ED40`；附勘误 R202 ICR 地址 |
