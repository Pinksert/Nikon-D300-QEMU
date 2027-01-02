# 逐轮速查归档：R328

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 332 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R328 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（11 PASS）：§一.1 FRT 硬件 pending `[0xB1].bit6/bit7` 与 vec 0x3E 双回调槽派发对照及 R327 控制误读纠正——S1 C 模型 latch `ma=(b1&0x10)&&cnt==cmpA` 置 `0x40`、`mb=(b1&0x20)&&cnt==cmpB` 置 `0x80` 并请求 vec 0x3E，legacy 不写 `b1`；S2 Half A `bandh #0xb` 清 bit6→`[0x3F0E0]`→`0x812CC`，Half B `bandh #0x7` 清 bit7→`[0x3F0E4]`→`0x812F0`；S4 `vec3e_dispatch` 真值表非恒真；D0 FRT 关 `b_count=395`、三 PC 0、`[0xB1]` 无 pending；D1 legacy 1 次 vec、两槽 0、仍无 pending；D2 latch 5 次 vec、`0x8129C=5/0x812CC=2/0x812F0=3`、r0 首调用 `0xAE08A`/读槽 `{0xA92E8,0xA95F2,0xA9616}`，`[0xB1]` old 含 `0x51`/`0xA2`、new 清 pending；D3 `0x812B2=5/0x812C2=2/0x812E6=3`；D4/D5 watch `[0x3F0E0]` 5 字事件（`0xAE08A` 2）、`[0x3F0E4]` 8 字事件（`0xA92E8` 1/`0xA9616` 2），`0xA92E8`/`0xA9616` 回调体各 1；纠正 R327 D1 `0x8129C=0` 系 FRT_BE 关闭阴性对照，剩余边界为真机 FRT 时钟/周期与默认关诊断旋钮，P1 §一.1 仍 OPEN | [`r328_frt_latch_vec3e_dual_slot_dispatch.md`](r328_frt_latch_vec3e_dual_slot_dispatch.md) |

