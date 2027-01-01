# Round 299：§一.1 P1 A 侧分派选择器上游 `[0x41A5C]`（c）/`[0x41A5D]`（d）写者链与 `[0x41952]` 记录源闭合

> 范围：`KNOWN_ISSUES.md` §一.1 P1 `[OPEN]`「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」——承接 R298 下一步，追 `[0x41A5C]`（c）、`[0x41A5D]`（d）、保存位 `[0x41A5F]`、计数 `[0x41A64]` 与记录基址 `[0x41952]` 的直接引用/写者/调用闭包，并以真实 ROM 零桩 Oracle 与真实 A+B 双进程桥只读观测逐行对照。  
> 方式：纯只读，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入。  
> 状态：P1 §一.1 仍 `[OPEN]`（本轮闭合 c/d 与记录字节的上游写者链，不宣称 selectors 的外部事件源或 A↔B IPC 已自然打通）。

## 1. 交付物

- 探针：`qemu-fr/tools/probe_r299_a_selector_cd_upstream_closure.py`（12 PASS / 0 FAIL）
- 工件：`results/analysis/artifacts/r299_a_selector_cd_upstream_closure/r299_a_selector_cd_upstream_closure.json`
- 上游报告：[`r298_a_selector_41a5e_writer_closure.md`](r298_a_selector_41a5e_writer_closure.md)、[`r297_a_cmd32_bitmap_producer_closure.md`](r297_a_cmd32_bitmap_producer_closure.md)

## 2. 静态闭包（S1–S4，PASS）

- **S1 / 直接 `ldi` 引用精确闭合**：c `[0x41A5C]` 5 条：`0xACD74/0xACD7E/0xACDC2/0xACE8C/0xACEB8`；d `[0x41A5D]` 2 条：`0xACE60/0xACEB0`；保存位 `[0x41A5F]` 5 条：`0xACB68/0xACCA0/0xACD84/0xACDC6/0xAD530`；计数 `[0x41A64]` 4 条：`0xACD90/0xACDA0/0xACDCA/0xAD436`；记录基址 `[0x41952]` 仅 4 条：`0x88712/0x89A28/0xACE86/0xAD2A8`；+2 源 `[0x41954]` 仅 `0xAD09E`；回调槽 `[0x3F078]` 仅 `0x80DBA/0xAD5EA`；对应 4 字节 LE/BE raw 指针命中均为 0。
- **S2 / c/d 与保存位写点精确闭合**：
  - c 仅 3 个函数内 `stb` 写点：`0xACDE0 stb r3,r0`（`0xACDC0` 前段把保存位回灌 c）、`0xACDE4 stb r3,r0`（清 0）、`0xACE1C stb r3,r4`（位图兜底写 index）；
  - d 唯一写点 `0xACE90 stb r9,r0`（`0xACE4A` 尾部把 `[0x41952]` 写入 d）；
  - 保存位仅 `0xACCA4 stb r12,r0`（清 0）与 `0xACD88 stb r12,r0`（c!=0 时保存 c）；
  - 记录基址 `[0x41952]` 的唯一写点是 `0xAD28E` 内 indexed store `0xAD2B0 stb r0,r4 ; [r13+r0] <- r4`（`r13=0x41952`，`r0=[0x4184A]`，`r4` 来自 `0xAD662` 返回值）。
  - 调用闭包：`0xACC66 call 0xACDC0`、`0xACC70 call 0xACE4A`、`0xACC76 call 0xACEAC`，无 `ldi`/raw 指针表旁路；`0xAD28E` 仅经 `0xAD5EA` 登记到 `[0x3F078]`。
- **S3 / `[0x41952]` 写者入口闭合**：`0xAD5EA` 仅在 `r4==1` 时把 `0xAD28E` 写入 `[0x3F078]`（否则 `0xAD64A` 清 0）；唯一读者 `0x80DBA`（中断向量入口 `0x80DB2..0x80DD8`）经回调槽间接 `call r0`（`0x80DC8`）。`0x88712/0x89A28/0xACE86/0xAD09E` 仅消费记录；`[0x41954]` 经 `0xAD09E` 传给 `0xAD700` 作只读源拷贝，不写基址。
- **S4 / 启动清零覆盖**：`0x80506..0x80520` 的 `0x80518 st` 以 6732 字覆盖 `[0x3F000,0x4592C]`，包括对齐字 `0x41950`（含 `[0x41952]`）与 `0x41A5C`（c/d/idx/保存位 `[0x41A5F]`）。

## 3. 纯函数与真实 ROM 零桩 Oracle（P1、O1–O4，PASS）

- **P1 上游纯模型**：`c = (a64>0 && a5f!=0) ? a5f : (bitmap ? idx : 0)`；`d = rec[0]`；仅 `c==0 && d==0` 时 `flag |= 0x0A`；四组反事实均改变输出（非恒真）。
- **O1 `0xACDC0` 前段**（`a64∈{0,1,2,255} × a5f∈{0,1,0x0E}`，12 组）：`a64>0 && a5f!=0` 时唯一写 c 来自 `0xACDE0` 且值等于 `a5f`；否则唯一写点 `0xACDE4` 清 0；初值 0x99 被覆盖，`[0x4184E]=c`，0 失配。
- **O2 `0xACDC0` 位图兜底**（6 组）：`[0x3F8C6+byte]` 的 bit 索引为 `byte*8+bit`（实测 `(0,1)→1、(0,7)→7、(1,0)→8、(1,3)→11、(9,7)→0x4F、(0,0)→0`）；每次先经 `0xACDE4` 清 0 再经 `0xACE1C` 写 idx 并同步 `[0x4184E]`；清位反事实回落 `c=0`，0 失配。
- **O3 `0xACE4A` 尾部**（从 `0xACE86` 起，避开裸 `fr_emu` 会挂死的 `0xAD64E` 硬件位轮询；7 组 `(c,d,f)`）：唯一 d 写点 `0xACE90` 恒写 `[0x41952]` 原值（0x00/0x4F/0x50/0x01 透传）；仅 `(c==0 && d==0)` 时 `0xACEA2` 置 `[0x41A56] |= 0x0A`（0xF0→0xFA，其余 flag 不变），0 失配。
- **O4 `0xAD28E` 写点**（idx=0,1,2,7）：`0xAD2B0` 精确写单字节到 `[0x41952 + [0x4184A]]`（分别命中 `0x41952/0x41953/0x41954/0x41959`），邻接哨兵不变；裸 `fr_emu` 下 `r4` 回退值 0，真实 QEMU 下 r4 的多样取值由 D1 的 `0xAD2B0` reglog 逐行对照验证。

## 4. 真实 QEMU 动态（D1–D3，PASS）

在既有默认关 CF/CIS22/TIMER 模型组合的真实 A+B 双进程桥上零注入只读观测（`-global fr-cpu.stw-addr=0x41A5B` 5 字节写监听 + 3 个 reglog PC `0xACDC0/0xACE4A/0xAD2B0` + HMP）：

- **D1 写者序列与逐行值对照**：桥 `phase=spi`、`b_count=987`、`spi_xfers_n=603`、`error=None`、`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=355/wall_after_boot=0.808s`）；`stw [0x41A5B..0x41A5F]` 共 **266 行**，PC 分布 `{0x80518:2, 0xACC4C:36, 0xACC4E:36, 0xACDE4:34, 0xACE90:36, 0xACEE0:11, 0xACEE6:11, 0xACCA4:31, 0xACE1C:21, 0xACEEA:22, 0xACEEE:22, 0xACD88:2, 0xACDE0:2}`，全部落在静态写点集；因监听范围跨对齐字边界，首两行均为 `0x80518` 写 4 字节清零 `0x41A58`/`0x41A5C`。
  - c `[0x41A5C]` 仅 `{0xACDE0,0xACDE4,0xACE1C}`；d `[0x41A5D]` 仅 `{0xACE90}`；保存位 `[0x41A5F]` 仅 `{0xACCA4,0xACD88}`。
  - 新增动态确认的 state/idx 写者：`0xACC4C→[0x41A5B]=0`、`0xACC4E→[0x41A5E]=0`、`0xACEE0→[0x41A5B]=2`、`0xACEEA→[0x41A5B]=1`、`0xACEE6/0xACEEE→[0x41A5E]` 分别写 d/c。
  - reglog `0xACDC0/0xACE4A/0xAD2B0` 命中 36/36/611 次（`0xACDC0` 与 `0xACE4A` 一一配对）。
  - **值语义对照**：36 次 `0xACE90` 写 d 全部等于最近一次 `0xAD2B0(r0=0)` 的 `r4`（36 次 rec0 写入、r4 去重 48），d 在动态中取 12 个不同值（样本 `0x00/0x01/0x05/0x07/0x09/0x0B/0x0D/0x10/0x12/0x29/0x45/0xFE`）；2 次 `0xACDE0` 写 c 全部等于最近 `0xACD88` 保存值；位图 `0xACE1C` 写 c 21 次；`0xACD88` 保存位写入 2 次均非 0。
  - HMP 快照：settle `[0x41A5B..0x41A5F]=01 02 00 02 02`（state=1,c=2,d=0,idx=2）、`[0x41952..0x41957]=000100000000`；末态 `[0x41A5B..0x41A5F]=01 0E 00 0E 00`、`[0x41952..0x41957]=000000000000`；`[0x41A64]` settle/末态 `0x01/0x05`；`[0x4184A]` `0x000B/0x0008`；`[0x3F078]` 两端为 0。
- **D2 零回归**：MOSI 应答仍含边框 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒命中 >=1 次，与 R285–R298 基线一致。
- **D3 动态反事实**：末态 `d=0x00==rec[0]`，`idx=0x0E` 与纯模型 `(state=1, idx=0x0E)` 一致；反事实把上游记录字节改成 `0x25` 得 `(state=2, idx=0x25)` 与自然值不同（非恒真）。

## 5. 边界与下一步

- 静态为字面量/相邻基址直线扫描窗口，不证明外部 DMA/未触发间接写者不可写。
- 裸 `fr_emu` Oracle 中 `0xAD662` 的返回值在低地址未初始化时回退为 0，不能据此推断 QEMU 中 `0xAD2B0` 写入恒 0；真实 QEMU 动态显示记录源字节随输入多样变化，并逐个与 d 的 `0xACE90` 写入一致。因记录首字节在 settle 读为 0、后续在末态归 0，本轮不推断记录数组其余消费者（`0x88712/0x89A28/0xAD09E`）的完整状态机。
- 本轮动态仅代表当前既有默认关模型组合 + B tid7 跳板的只读窗口，不宣称 c/d 上游事件源或 A↔B IPC 已自然打通。
- 下一步：继续追 `[0x4184A]` 记录索引来源、`[0xAD662]` 上游字节源与 `[0x3F078]` 中断注册来源，或转 §一.2 按键事件环/§一.3 辅助 DMA 的剩余开放项。

复现：`python3 qemu-fr/tools/probe_r299_a_selector_cd_upstream_closure.py`（12 PASS / 0 FAIL）。
