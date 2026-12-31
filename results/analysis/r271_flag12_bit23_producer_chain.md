# R271：flag12 两次自产位定位与 bit23 唯一直接生产者链（交接文档 §5.2 阶段 2，P1 §一.2）

- 固件：`data/B3000111.bin`（B 段基址 `0x40000`，大端；文件偏移 = VA − `0x40000`）。
- 运行时：`<QEMU_BUILD>/qemu-system-fr`（QEMU 8.2.9）。
- 探针：`qemu-fr/tools/probe_r271_flag12_bit23_producer_chain.py`；
  产物：`results/analysis/artifacts/r271_flag12_bit23_producer_chain/r271_flag12_bit23_producer_chain.json`。
- 计数：**15 PASS / 0 FAIL**（静态 S1–S9 + 动态 D1–D6）。
- 口径：**零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入**；自然 B 组合
  `D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C`
  + `tick-every=10000`，每组 6 s `reglog-on-pc`（每 CPU ≤3 PC）+ 全 ROM 静态字节扫描；
  内核快照为 `dump-at-step=10000000` 的 `memdump 0x68000000/0xC00B`。
- 台账：`KNOWN_ISSUES.md` §一.2（P1，物理按键到菜单导航）仍 `[OPEN]`，本轮为只读取证推进，不宣称自然打通。
- 轮次：Round 271 / 累计轮次 271 / 针对条目：`KNOWN_ISSUES.md` §一.2（P1）。

---

## 1. 结论先行

1. **R270 观测到的 flag12 两次写入都是 T7 自己的 `set_flg`**：
   - `0x17522A`：入口初始化序列 `0x17521E ldi:8 #0xC,r4` + `0x175220 ldi:32 #0x80000000,r5`
     + `0x175226 ldi:8 #0xD0,r12` + `0x175228 extsb r12` + `0x17522A int #0x40`
     → `set_flg(12,0x80000000)`（6 s 命中 1 次，steps 446597，r4=0xC/r5=0x80000000）。
   - `0x175904`：旁路在 `0x1753FC` 测 bit31 置位后清 bit31（`0x175408..0x175414`
     `set_flg(12,0x7FFFFFFF)`）、`0x175418 call *1116 → 0x175876`（10 次延时轮询）返回 0，
     `0x17541C beq *178 → 0x1754D0`，`0x1754D6 call *1044 → 0x1758EC`（memset `0x9F59F7C8`
     共 `0x60` 字后）执行 `0x1758FC ldi #0xC,r4` + `0x1758FE ldi #0x1,r5` + `0x175904 int #0x40`
     → `set_flg(12,0x1)`（6 s 命中 1 次，steps 1549067）。返回后 `0x1754E4..0x1754F0`
     `set_flg(14,0x80000000)` 并 `jmp 0x17525A` 回到循环顶。
2. **主路门槛已静态闭合**：`0x175284 ld #-12,r0` → `and 0x800000`（bit23）→ `0x17528E beq *218`
   → `0x17536A`（旁路）；只有 flag12 出现 bit23 才会进入 `0x175290` 的主路。
3. **bit23 在规范立即数 `set_flg` 站点中唯一直接生产者是 `0x1201E2`**（Task 2）：
   扫描全 ROM 规范音节 `cd 0c 97 8c 1f 40`（`ldi:8 #0xD0,r12; extsb; int #0x40`）共 **568** 处；
   其中紧邻前导立即数 `ldi r4=0xC` 的 flag12 站点 **32** 处，掩码里只有
   `0x1201D6..0x1201E2`（`ldi:8 #0xC,r4` + `ldi:32 #0x800000,r5` + `int`）带 bit23。
   该站点位于 Task 2（TCB `0x68000168`，入口 `0x1200AC`）的 `0x1201CE wai_sem(0x15)` 之后。
4. **Task 2 在自然 B 6 s 内被 flag3 bit21 阻塞，到不了 bit23 生产者**：
   入口 `0x1200AC` 1 次；`0x120302 btsth #8,r8` 非零 → `bne *166` 跳过 `0x120306..0x1203A8`
   分支，到 `0x1203AC..0x1203BE wai_flg(flag=3, mask=0x200000, OR=2, timeout=r4)`（6 s 命中 1 次，
   steps 459216，r5=3/r6=0x200000/r7=2/r12=0xFFFFFFD2）；`0x1201E2` 与 `0x1203A8` 均 0 命中；
   10M 步内核快照 T2 TCB state=`0x100004`(WAITING)、wfmode=2、waiptn=`0x200000`。
5. **flag3 bit21 的唯一直接立即数生产者是回调 `0x12F15A` 内的 `0x12F1A8`**：
   规范音节中 flag3 站点 22 处，只有 `0x12F19C..0x12F1A8`（`ldi:8 #0x3,r4` +
   `ldi:32 #0x200000,r5` + `int`）带 `0x200000`。函数 `0x12F15A` 读 `0x9F58D098`/`0x9F58D873`、
   条件写 `0x9F58D08F=1`、条件 `set_flg(3,0x10000)`，结尾 `set_flg(3,0x200000)`。
   该回调只被描述符表项 `0x1BC340` 引用（`{0x9F58D098, 3, 0, 0x12F15A}`，表基 `0x1BC020`，索引 50）；
   表基在全 ROM 只被派发器 `0x12E26A ldi:32 #0x1BC020,r12` 引用。6 s 内 `0x12F15A`/`0x12F1A8` 均 0 命中。

---

## 2. 静态（ROM 解码/扫描，S1–S9，全 PASS）

| 项 | 位置 | 结论 |
|---|---|---|
| S1 任务表 | `0x54C00` 步长 `0x1C` | T2 tcb=`0x68000168` entry=`0x1200AC`；T7 tcb=`0x68000244` entry=`0x175192` |
| S2 T7 入口自产 bit31 | `0x17521E..0x17522A` | `ldi:8 #0xC,r4` / `ldi:32 #0x80000000,r5` / `ldi:8 #0xD0,r12` / `extsb r12` / `int #0x40` |
| S3 T7 主路门槛 | `0x175284..0x17528E` | `ld #-12,r0` / `ldi:32 #0x800000,r1` / `and r1,r0` / `beq cc=2,*218`→`0x17536A`（`0x175290+218`） |
| S4 旁路到 bit0 自产 | `0x1753FC..0x1754FA`、`0x1758EC..0x175906` | bit31 测置 → `0x175408..0x175414` 清 bit31 → `0x175418 call *1116`→`0x175876` → `beq *178`→`0x1754D0` → `0x1754D6 call *1044`→`0x1758EC` → `0x1758FC..0x175904 set_flg(12,1)` → `set_flg(14,0x80000000)` → `jmp 0x17525A` |
| S5 规范 flag12 站点 | 全 ROM 字节扫描 | 音节 568 处；紧邻立即数 r4=0xC 的 32 处（20 种掩码）；bit23 唯一 `0x1201DE`（int `0x1201E2`，mask `0x800000`） |
| S6 规范 flag3 站点 | 全 ROM 字节扫描 | 紧邻立即数 r4=0x3 的 22 处；bit21 唯一 `0x12F1A4`（int `0x12F1A8`，mask `0x200000`） |
| S7 回调注册与派发表 | `0x1BC340` / `0x1BC020` / `0x12E26A` | 表项 `{0x9F58D098,3,0,0x12F15A}`，索引 50；表基立即数全 ROM 仅 1 处（派发器），`0x12F15A` 常量全 ROM 仅 1 处（表项） |
| S8 回调体 | `0x12F15A..0x12F1AA` | 读 `0x9F58D098`/`0x9F58D873`；`0x12F17A..0x12F180` 写 `0x9F58D08F=1`；`0x12F184..0x12F18E set_flg(3,0x10000)`；`0x12F19C..0x12F1A8 set_flg(3,0x200000)`；`ret` |
| S9 Task 2 分支与阻塞点 | `0x120302..0x1203BE`、`0x1201CE..0x1201E2`、`0x12039C..0x1203A8` | `btsth #8,r8`；`bne *166`→`0x1203AA`；`0x1203AC..0x1203BE wai_flg(3,0x200000,OR=2)`；`0x1201CE wai_sem(0x15)` 后接 `0x1201E2 set_flg(12,0x800000)`；`0x1203A8 set_flg(12,0x80000000)` |

## 3. 动态（自然 B 6 s/组，D1–D6，全 PASS）

| 项 | 采样 PCs | 实测 |
|---|---|---|
| D1 | `0x40384, 0x17522A, 0x175904` | boot=1；`0x17522A`=1（r4=0xC，r5=0x80000000，steps 446597）；`0x175904`=1（r4=0xC，r5=0x1，steps 1549067），有序 |
| D2 | `0x40384, 0x1754D0, 0x17544C` | boot=1；`0x1754D0`=1（steps 1548983，r4=0）；`0x17544C`=0 |
| D3 | `0x40384, 0x1200AC, 0x1203BE` | boot=1；T2 入口=1；`0x1203BE wai_flg`=1（steps 459216，r5=3，r6=0x200000，r7=2，r12=0xFFFFFFD2），入口先于阻塞 |
| D4 | `0x40384, 0x1201E2, 0x12F1A8` | boot=1；0 / 0 |
| D5 | `0x40384, 0x1203A8, 0x12F15A` | boot=1；0 / 0 |
| D6 | `dump-at-step=10M` 内核快照 | T2 state=0x100004、wfmode=2、waiptn=0x200000；T7 state=0x100004、wfmode=2、waiptn=0xA2A05E1C；flag12 word=0x1、head=T7 TCB `0x68000244`；T19/T22 state=0x10 |

## 4. 边界与下一步

- **扫描边界**：S5/S6 只覆盖规范立即数音节（`cd 0c 97 8c 1f 40`，r4/r5 均由紧邻立即数 `ldi`
  装载）；经寄存器复用、封装函数或非规范编码间接传入 flag id / mask 的生产者不在本清单内。
- **零注入边界**：纯只读 ROM 解码 + reglog + 快照，不改 C/H、不新增 env、不写客户机 RAM/flag、
  不注入 IRQ/帧；§一.2 仍 `[OPEN]`，不宣称自然打通。
- **下一步**：① 追派发器 `0x12E26C`（表基 `0x1BC020`）的调用者及索引 50 对应的消息来源（谁触发
  `0x12F15A` 回调置 flag3 bit21）；② 查 Task 2 的 `0x120302 btsth #8,r8` 所测字节 `0x9F58D098`
  的置位者与 `0x1201E2` 路径（`0x1201A0` 分支）自然条件；③ 继续 §一.2 事件环
  `0x137ED4`/`0x1382BE`/`0x138C72`/`0x207FC0` 与 T19/T22 `ref_tsk` 闸的替代入口链。
