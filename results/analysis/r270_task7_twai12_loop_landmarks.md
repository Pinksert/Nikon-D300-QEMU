# R270：Task 7 `twai_flg(12,…)` 循环与启动器路标零注入定位（交接文档 §5.2 阶段 1）

- 固件：`data/B3000111.bin`（B 段基址 `0x40000`，大端；文件偏移 = VA − `0x40000`）。
- 运行时：`<QEMU_BUILD>/qemu-system-fr`（QEMU 8.2.9）。
- 探针：`qemu-fr/tools/probe_r270_task7_twai12_loop_landmarks.py`；
  产物：`results/analysis/artifacts/r270_task7_twai12_loop_landmarks/r270_task7_twai12_loop_landmarks.json`。
- 计数：**15 PASS / 0 FAIL**（静态 S1–S7 + 动态 D1–D8）。
- 口径：**零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入**；自然 B 组合
  `D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C`
  + `tick-every=10000`，每组 6 s（约数十亿步）`reglog-on-pc`（每 CPU ≤3 PC）+ `stw` 只读采样；
  内核快照为 `dump-at-step=10000000` 的 `memdump 0x68000000/0xC00B`。

---

## 1. 结论先行

1. **T7 不是从未运行**：入口 `0x175192` 命中 1 次，主等待点 `0x175270`
   （`twai_flg(flag=12, mask=0xA2A05E1C, OR, timeout=r13=0xFFFFFFFF 永久)`）命中 **2 次**。
2. **第一次等待被 flag12 bit31 立即唤醒**：同一次运行的 `stw 0x68000970`（flag12 位字）
   实测 3 次有效写——`0x41A60`（内核置位存储点）`0→0x80000000`（steps 446653）→ 第 1 次
   `0x175270`（steps 446702）→ `0x41AFE`（内核清位存储点）`0x80000000→0`（steps 446896）。
3. **唤醒后走的是「bit23 未置」旁路**：`0x175284 ld #-12,r0` → `and 0x00800000` → `beq *218`
   （目标 `0x17536A`，即 `0x175290..0x1752A6` 的 bit31 主路径被跳过）。
4. **绕行一圈后第二次进入等待并永久阻塞**：`0x17525A`（循环顶）命中 2 次（steps 446695 /
   1549525），`0x175284` 命中 1 次（steps 446820）；第二次 `0x175270` 在 steps 1549532，
   此后 6 s 内 flag12 字再无有效写（唯一一次是 steps 1549123 的 `0x41A60 0→0x1`，bit0 不在
   T7 掩码 `0xA2A05E1C` 内）→ T7 不再被唤醒。
5. **下游整链 6 s 内 0 命中**：`0x1756D8`（600-tick `twai_flg(12,0x80800000)`）、`0x1756FE`
   （`pol_flg(12,0x20)`）、`0x17566E`、launcher `0x1961E0`、starter `0x19636A`、
   `0x1963AE`（`sta_tsk(19)`）、T19 入口 `0x1963EC`、`0x242B92`（`sta_tsk(22)`）、
   T22 入口 `0x242DA0` 全为 0（每组 boot 正对照 `0x40384` 恰 1 行）。
6. **10M 步内核快照**：T7 TCB `0x68000244` state=`0x100004`(WAITING)、wfmode=2(OR)、
   waiptn=`0xA2A05E1C`；flag12 位字 `0x68000970`=`0x1`、flag12 哨兵 `0x68000968` 队列头
   =`0x68000244`（T7 挂在 flag12 等待队列）；T19/T22 TCB state 均为 `0x10`(DORMANT)。

---

## 2. 静态（ROM 解码，S1–S7，全 PASS）

| 项 | 位置 | 解码 |
|---|---|---|
| S1 任务表 | `0x54C00` 步长 `0x1C` | T7 tcb=`0x68000244` entry=`0x175192`；T19 entry=`0x1963EC`；T22 entry=`0x242DA0` |
| S2 主等待序列 | `0x17525A..0x175270` | `mov r14,r4` / `add2 #-12,r4` / `ldi:8 #0xC,r5`(flag12) / `ldi:32 #0xA2A05E1C,r6` / `ldi:8 #0x2,r7`(OR) / `mov r8,r13`(timeout) / `ldi:32 #0xFFFFFF56,r12` / `int #0x40` |
| S3 唤醒判据 | `0x175284..0x17528E` | `ld #-12,r0` / `ldi:32 #0x800000,r1` / `and r1,r0` / `beq cc=2,*218`（`0x175290+218=0x17536A`，该处为 `ld #-12,r0`） |
| S4 600-tick 等待 | `0x1756C6..0x1756E2` | `ldi:32 #0x80800000,r6` / `ldi:20 #0x258,r13` / `int #0x40`@`0x1756D8` / `ldi:32 #0x196236,r12` / `call:d r12` |
| S5 启动器调用点 | `0x17570A..0x17571A` | `ldi:32 #0x196222,r12` + `call r12`@`0x175710`；`ldi:32 #0x1961E0,r12` + `call r12`@`0x17571A` |
| S6 启动器/starter | `0x1961E0` / `0x19636A` / `0x1963AE` / `0x242B92` | launcher `ldi:32 #0x9F5A0284,r4`、`cmp #0x2,r0`(A106B 门)、`call r12`@`0x19620A`；starter `st r8`；`ldi:8 #0xE9,r12`+`ldi:8 #0x13,r4`+`int #0x40`（`sta_tsk(19)`）；`ldi:8 #0x16,r4`+`int #0x40`（`sta_tsk(22)`） |
| S7 内核 flag 字存储点 | `0x41A60` / `0x41AFE` | 均为 `st #8, r5`（flag 位字写入，set_flg/clr_flg 共用点） |

## 3. 动态（自然 B 6 s/组，D1–D8，全 PASS）

| 项 | 采样 PCs | 实测 |
|---|---|---|
| D1 | `0x40384, 0x175192, 0x175270` | boot=1；T7 entry=1；twai=**2**（steps 446702 / 1549532；两次 r5=0xC、r6=0xA2A05E1C、r7=2、r13=0xFFFFFFFF） |
| D2 | `0x40384, 0x17525A, 0x175284` | 0x17525A=**2**（446695 / 1549525）；0x175284=**1**（446820）；步序 `25A#1 < 284 < 25A#2` |
| D3 | `0x40384, 0x1756D8, 0x1756FE` | 0 / 0 |
| D4 | `0x40384, 0x17566E, 0x1961E0` | 0 / 0 |
| D5 | `0x40384, 0x19636A, 0x1963EC` | 0 / 0 |
| D6 | `0x40384, 0x242B92, 0x242DA0` | 0 / 0 |
| D7 | `stw 0x68000970`(4B) + `0x175270` | 6 行 STW 中 3 行有效（其余 3 行为启动清零 `old==new==0`）：`0x41A60 0→0x80000000`(446653) → twai#1(446702) → `0x41AFE 0x80000000→0`(446896) → `0x41A60 0→0x1`(1549123) → twai#2(1549532)，之后无写 |
| D8 | `dump-at-step=10M` 内核快照 | T7 state=0x100004、wfmode=2、waiptn=0xA2A05E1C；flag12 word=0x1、flag12 head=0x68000244；T19/T22 state=0x10 |

## 4. 边界与下一步

- 本轮纯只读：不改 C/H、不新增 env、不写客户机 RAM/flag、不注入 IRQ/帧，不宣称 P1 自然打通（P1 §1 仍 `[OPEN]`）。
- 仍未定位 `set_flg(12,0x80000000)`（steps 446653）与 `set_flg(12,0x1)`（steps 1549123）的**调用者**：
  0x41A60 只是内核 flag 字存储点，`stw` 不给出调用任务上下文。
- 下一步：① 在 `0x41A60` 上做 `reglog` 采样并对照调用者 RP/栈回溯或静态列 `set_flg(flag=12, ...)` 调用点
  逐个二分，定位这两次真实置位的生产者；② 验证 `0x17536A` 旁路分支的出口条件与回到 `0x17525A`
  的路径；③ 沿 §一.2 按键事件环继续替代入口跳板。
