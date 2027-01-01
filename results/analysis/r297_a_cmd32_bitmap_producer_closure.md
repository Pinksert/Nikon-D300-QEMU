# Round 297：§一.1 P1 A 侧发送位图字节 `[0x3F8CC]`（cmd 0x32）生产者闭包与 R3 转储订正

> 范围：`KNOWN_ISSUES.md` §一.1 P1 `[OPEN]`「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」——R253 记录 `0x3F8CC/0x3F8CD/0x3F8CF` 在 12 s 窗口只有启动清零、无生产；R3 位图转储（[`artifacts/r3_a_bitmap_dump.txt`](artifacts/r3_a_bitmap_dump.txt)）把该字节的引用按错误掩码/PC 归类。本轮闭合 cmd 0x32（位号 50，`[0x3F8CC]` bit2）写者/清除/调用闭包，并用真实 ROM 零桩 Oracle 与真实 A+B 桥只读观测校验。  
> 方式：纯只读，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入。  
> 状态：P1 §一.1 仍 `[OPEN]`（本轮只闭合一个命令位图字节的生产者/清除闭包；不宣称 A↔B IPC 已自然打通）。

## 1. 交付物

- 探针：`qemu-fr/tools/probe_r297_a_cmd32_bitmap_producer_closure.py`（11 PASS / 0 FAIL）
- 工件：`results/analysis/artifacts/r297_a_cmd32_bitmap_producer_closure/r297_a_cmd32_bitmap_producer_closure.json`
- 既有上游报告：[`r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md`](r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md)、[`artifacts/r3_a_bitmap_dump.txt`](artifacts/r3_a_bitmap_dump.txt)

## 2. 静态闭包（P1、S1–S3，PASS）

- **S1 / 直接 `ldi #0x3F8CC` 精确 10 条**，全部后接位测试或位操作，无直接 `st/stb/sth`；按真实 FR 位操作语义分类（**订正 R3 转储把 `borh #1/#4`、`btsth #1` 的高半字节掩码误按低半字节位号归成 cmd0x30/cmd0x32，且参照 PC 记成 ldi 站点而非 ldi+4 位操作 PC**）：
  - 测试 `0x81C3A btstl #4`、`0xA1430 btstl #4` → bit2 = cmd0x32；
  - **唯一置位点 `0xA14CC borl #4`** → bit2 = cmd0x32；
  - `0xA14DA btsth #1`、`0xA1562 borh #1` → bit4 = cmd0x34；
  - `0xA2002 bandh #0xB`（清 bit6）、`0xA203E borh #4`、`0xA2084 borh #4` → bit6 = cmd0x36；
  - `0xA459A borl #1`、`0xA45D0 borl #1` → bit0 = cmd0x30。
- **S2 / `0xA142C` 条件入队函数（`0xA142C..0xA14D4`）**：入口 `0xA1430 btstl #4` 若 `[0x3F8CC]` bit2 已置位则 `bne→0xA14D4 ret`，不改签名/状态；否则构造 3 字节签名 `[0x3FA95..0x3FA97]`（`[0x3FA95]` 保留 bits4..1，bit7=`[0x3F0EA]` bit6、bit6=`[0x3FF80]` bit0、bit5=`[0x3F0EB]` bit7、bit0=`[0x3F0EC]` bit7；`[0x3FF68]/[0x3FF69]` 拷入后两字节），`0xA1494 cmp #0,r4`：r4!=0 直跳 `0xA14C8`；r4==0 则逐字节比较 `[0x3FA95..97]` 与 `[0x41CA4..A6]`，任一不等在 `0xA14C8/0xA14CC` 置 `[0x3F8CC]` bit2 并经 `0xA14CE/0xA14D2` 同步置 `[0x3F252]` bit2，随后 `0xA14D4 ret`；全等且 r4==0 不置位。全 ROM 直接调用仅 `0x818A2 ldi:20 #0xA142C,r12` 一处（无 4 字节大/小端指针、无直接分支目标）；调用 `0x818A6 call:d r12` 的延迟槽 `0x818A8 ldi:8 #1,r4` 恒传 `r4=1`，故 `0x81874` 内 `r8&1` 经 `0x8189C borh #4`/`0x818A0 bandh #0xB` 置/清 `[0x3F0EA]` bit6 后，若 `[0x3F8CC]` bit2=0 会直接置 cmd0x32 与 `[0x3F252]` bit2。`0x81874` 自身无字面量/raw 指针引用，也不在 A ROM 12 项任务表入口中；静态不能排除运行期计算跳转，需以动态 reglog 为准。
- **S3 / 基址 `ldi #0x3F8C6` 精确 17 个站点**：唯一可触及字节 +6 的通用写入函数是 `0xACFC4..0xACFE8`——`r0=0x3F8C6+(r4>>3)`、`r5=1<<(r4&7)`、`r5=~r5`、`andb r5,r0`，为纯清除且 `r4==0` 直接返回不写；其余已知写基址站点只触及字节 +0/+1/+7，无 +6 置位路径。
- **启动清零与通用清除**：启动清零循环 `0x80506..0x80520` 的 `0x80518 st` 精确 6732 次写 `[0x3F000,0x4592C]`（含端点步长 4），第 563 次覆盖 `0x3F8CC` 写 0；`0xACFC4` 对命令位索引 0..79 只会清除对应位，不能置位 cmd0x32。

## 3. 纯函数与真实 ROM 零桩 Oracle（P1、O1–O4，PASS）

- **P1 纯函数**：256 值枚举下 `set32/clr32/gate6_0/gate6_1` 各改变 128 值，1536 组零失配；反事实证明 `borl #4`=0x04 仅置 cmd0x32，`borh #1`=0x10、`borh #4`=0x40、`bandh #0xB` 仅清 bit6、`borl #1`=0x01，高半字节掩码不是低半字节位号。
- **O1 真实 `0xA142C` 197 组**：`[0x3F8CC]` bit2=1 的 5 组入口提前返回不改签名；r4=1 且 bit2=0 的 128 组全部置 bit2 并置 `[0x3F252]` bit2；r4=0 的 16 源位组合 × 4 参比变体=64 组正确合并签名并仅在任一字节失配时置位，0 失配。
- **O2 位操作站点 112 组**：逐站点执行真实指令，`0xA14CC→0x04`、`0xA1562→0x10`、`0xA203E/0xA2084→0x40`、`0xA459A/0xA45D0→0x01`、`0xA2002(FF)→0xBF`，0 失配；反事实 `0xA203A/0xA2080` 两步实际写 0x40（cmd0x36），不是 R3 转储所记 0x04（cmd0x32）。
- **O3 启动清零**：6732 次 `st`（首 `0x3F000`、末 `0x4592C`），第 563 次覆盖 `0x3F8CC` 写入 0（测试页目标初值 0xA4→0），界外哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持。
- **O4 通用清除 80 组**：idx=0 不写；idx=1..79 仅清 `[0x3F8C6+(idx>>3)]` 的对应位，其余字节保持 0xFF；idx=0x32 时 `[0x3F8CC]` 0xFF→0xFB（只清不置）。

## 4. 真实 QEMU 动态（D1–D3，PASS）

在既有默认关 CF/CIS22/TIMER 模型组合的真实 A+B 双进程桥上零注入只读观测（`-global fr-cpu.stw-addr=0x3F8CC` 1 字节写监听 + 3 个 reglog PC + HMP 读内存）：

- **D1**：`stw [0x3F8CC]` 仅 1 行 `PC=0x80518 addr=0x3F8CC size=4 old=0 new=0`；reglog `0xA14CC/0xA142C/0x81874` 命中均 0 次；HMP settle 时 `[0x3F8CC]=0x00`（同窗口其它位图字节可含在途命令位），末态 `[0x3F8CC]=0x00`，`[0x3F252]` bit2=0；桥 `phase=spi`、`b_count=785`、`spi_xfers_n=405`、`error=None`、`settle.ok=true`。
- **D2 零回归对照**：MOSI 应答仍含 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒命中 1 次，与 R285–R296 基线一致。
- **D3 动态反事实**：末态 `[0x3F8CC]=0x00`；回灌纯模型 `set_cmd32(0x00)=0x04`、再 `clr_cmd32(0x04)=0x00`，置位后与自然末态相反（非恒真），并由 O2 的真实 ROM `0xA14CC` 实际置 0x04 佐证。

## 5. 边界与下一步

- 本轮闭合的是 cmd 0x32 位图字节的直接/基址写者、清除点、调用闭包、启动零值与实时只读基线；静态扫描不证明外部/DMA/未触发路径不可写，`0x81874` 也只证在当前模型组合 12 s 窗内 0 命中，不能断言绝对不可达。
- D1–D3 依赖既有默认关 CF/CIS22/TIMER 器件模型组合与 B tid7 跳板，**不是无模型默认自然打通**；P1 §一.1 仍 `[OPEN]`。
- 下一步：继续追 `[0x41A5E]` 选择器自然索引、`[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游，或转 §一.2 按键事件环与 §一.3 辅助 DMA 的剩余开放项。

复现：`python3 qemu-fr/tools/probe_r297_a_cmd32_bitmap_producer_closure.py`（11 PASS / 0 FAIL）。
