# Round 289 专题报告：`[0x455ED]` bit2 自然上游门与启动零值（P1 §1）

## 结论摘要

本轮为纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。探针
[`probe_r289_455ed_bit2_natural_source.py`](../../qemu-fr/tools/probe_r289_455ed_bit2_natural_source.py)
**8 PASS / 0 FAIL**，机器产物见
[`r289_455ed_bit2_natural_source.json`](artifacts/r289_455ed_bit2_natural_source/r289_455ed_bit2_natural_source.json)。

- **静态访问全集**：A ROM 无 `ldi #0x455ED` 直接装载、无 raw 4 字节指针（大小端均 0 命中）；以
  `0x455E0..0x455F4` 的 44 处 `ldi` 为基址做同函数常量传播（含 `mov/add/add2`，至
  `ret/ret:d/leave` 止），得到 **26 个有效访问站点**：10 个位测试 + 16 个位写者（8 个 setter +
  8 个 clear），无 full-byte store/直接读；每个 bit 恰有 1 个 setter + 1 个 clear。
  - 8 个 setter 全部位于函数 `0x84F3A`：`0x84FBC borl #1`(bit0)、`0x84F56 borl #2`(bit1)、
    **`0x84FCC borl #4`(bit2)**、`0x84F64 borl #8`(bit3)、`0x84FE2 borh #1`(bit4)、
    `0x84F7E borh #2`(bit5)、`0x84FF8 borh #4`(bit6)、`0x84F98 borh #8`(bit7)。
  - 8 个 clear 全部位于巨型函数 `0x83B78`（`ret 0x84252`）：`0x83BA2 bandl #0xe`(bit0)、
    `0x83EAC bandl #0xd`(bit1)、**`0x83D0C bandl #0xb`(bit2)**、`0x84014 bandl #0x7`(bit3)、
    `0x83D66 bandh #0xe`(bit4)、`0x840BA bandh #0xd`(bit5)、`0x83D60 bandh #0xb`(bit6)、
    `0x8413A bandh #0x7`(bit7)。
  - 10 个位测试：`0x83B94`/`0x83E9E`/`0x83D04`/`0x83AA8`/`0x83D50`/`0x83AAE`/`0x83D58`/
    `0x8400C`/`0x840B2`/`0x84132`（bit2 读门为 `0x83D04 btstl #0x4,r0`）。
  - `[0x84F3A,0x84FD0)` 的 `0x84F3A` 全 ROM 唯一直接控制转移入口为
    `0x84E98 call op5=0,*160`（下一条 `0x84E9A` + 160 = `0x84F3A`）；无 `ldi #0x84F3A`、无
    raw 4 字节函数指针。caller 区域 `0x84E60..0x84EAE` 先按 `[0x455D0]` bit7/bit6 更新
    `[0x455D5]`，再比较 `[0x455D5]` 与 r10，不等才调用。
- **bit2 置位门**（`0x84FC0..0x84FCE`）：
  - `0x84FC0 btstl #0x2,r5` 测 `[0x455D5]` bit1（r5=`0x455D5`）：为 0 时经
    `0x84FC2 beq *12` 跳过；`0x84FC4 btstl #0x2,r4` 测 `[0x455D4]` bit1：为 1 时经
    `0x84FC6 bne *8` 跳过。
  - 仅当 **D5 bit1=1 且 D4 bit1=0** 时执行 `0x84FC8 mov r6,r0`、`0x84FCA add #1,r0`、
    `0x84FCC borl #0x4,r0` 置 `[0x455ED]` bit2，并在 `0x84FCE bandl #0xd,r7` 清
    `[0x40042]` bit1。
- **bit2 读/清门**（`0x83D00..0x83D06`）：`0x83D00 mov r9,r0`（r9=`0x455EC`）、
  `0x83D02 add #1,r0`、`0x83D04 btstl #0x4,r0` 测 `[0x455ED]` bit2；
  `0x83D06 beq:d cc=2,*70`：bit2=0 走延迟槽 `0x83D08` 后跳 `0x83D4E` 跳过；bit2=1 顺序执行
  `0x83D08..0x83D0A` 后在 `0x83D0C bandl #0xb,r0` 清 bit2，随后写 `[0x455C1]=0`、
  `[0x4558C]=0`、`[0x4003E]=5`、`[0x4003F]=0`。
- **启动清零与自然零值**：启动循环 `0x80506..0x80520` 的 `0x80518 st r4,r0` 写
  `[0x3F000,0x4592C]` 共 **6732 字**；覆盖含 `[0x455ED]` 的字 `0x455EC`，索引 **6523**
  （第 6524 次写，值 0）。真实 ROM Oracle 后 `[0x455ED]=0x00`，区外哨兵 `0x3EFFC=0x11`
  保持。
- **零桩真实 ROM Oracle（0 失配）**：
  - O1 读/清门 `0x83D00..0x83D0C` 对 `[0x455ED]` 全 256 字节：bit2=0 的 128 个值经
    `0x83D06 beq:d` 跳 `0x83D4E` 保持原值；bit2=1 的 128 个值执行 `0x83D0C bandl #0xb`
    清 bit2，结果为 `v & ~4`；`[0x455D5]`/`[0x455D4]`/`[0x40042]` 保持 0/0/0x03（Oracle
    在清位后即止，不含后续 `[0x455D5]` 同步段），256 组 0 失配。样本 `0x00→skip/0x00`、
    `0x04→clear/0x00`、`0xFB→skip/0xFB`、`0xFF→clear/0xFB`。
  - O2 setter 门 `0x84FC0..0x84FCE` 对 `[0x455D5]` bit1 × `[0x455D4]` bit1 四种组合 ×
    `[0x455ED]` 全 256 字节共 **1024 组**：仅 D5 bit1=1/D4 bit1=0 的 256 组进入 `0x84FCC`
    置 bit2（`v|4`）并经 `0x84FCE` 清 `[0x40042]` bit1（0x03→0x01）；其余 768 组目标值与
    `[0x40042]` 均保持不变；0 失配。样本 `d5=02,d4=00,in=FA→FE/p42=01`、
    `d5=02,d4=00,in=FF→FF/p42=01`、`d5=00/d4=00 或 d5=02/d4=02→原值/p42=03`。
- **纯函数与反事实**：自然启动清零后 `[0x455ED]=0x00`（bit2=0）、D4/D5 bit1=0，setter 门关
  且读门走 `skip`。反事实 `v|4` 翻转读门分支（改变 128/256 个输入）；反事实 D5 bit1=1/
  D4 bit1=0 打开 setter 门并置 bit2=`0x04`，再被 clear 清回 0；D4 bit1=1 阻挡置位。4 种 D
  组合中仅 1 组打开，改变 128/1024 组输入，模型非恒真。
- **真实 A+B 双进程桥只读**：沿用 R285–R288 同配置与 B tid7 纯函数入口跳板（显式替身）。
  - 桥 `phase=spi`、`b_count=987`、`spi_xfers_n=604`、`error=None`；`settle.ok=true`
    （`fs=3/d442=0xE0/f7=0x50000026/tick=359`）；`hijack tries=1/prev_state=0x100004`；
    `passive wall_s=21.835`（`postwake_loop_seen_s=21.584`）。
  - A 侧 `stw [0x455ED]` 仅 **1 行**：`pc=0x80518`、`addr=0x455EC`、`size=4`、
    `old=new=0`（`steps=42337`），全行 `new bit2=0`，PC 属于启动清零/静态写者集合。
  - 只读 reglog：`0x83D04`（读门）、`0x84F3A`（setter 函数入口）、`0x84FCC`（bit2 setter）
    命中均为 **0/0/0**，与自然门全关一致。
  - A HMP：settle 时 `[0x455EC..0x455EF]=00000000`、`[0x455ED]=0x00`、
    `[0x455D4..0x455D5]=0000`、`[0x40042]=0x00`；末态 `[0x455ED]=0x00`、
    `[0x455D4..0x455D5]=0000`、`[0x40042]=0x01`。自然 `[0x455ED]` bit2=0 且 D4/D5 bit1=0
    （setter 门关）。
- **零回归对照**：线上应答含 `0e03400000ae`，B 末态 `D44B..D44E=40000040`、`mode=2`、
  `t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次，与 R285–R288 基线一致。
- **动态反事实**：以桥末态 `[0x455ED]=0x00`、`[0x455D4..0x455D5]=00/00` 回灌纯函数：自然走
  读门 `skip`、setter 门关（值保持 `0x00`）；反事实 `[0x455ED]|4` 翻 `clear` 清回 0；反事实
  D5 bit1=1/D4 bit1=0 翻 setter 置 bit2=`0x04`，门非恒真。

## 一手规格依据与边界

- FR 位操作立即数按掩码解释（`bandl/borl` 低半字节、`bandh/borh` 高半字节）：`borl #4` 置
  bit2、`bandl #0xb` 清 bit2、`btstl #4` 测 bit2；`call op5=0,*160` 目标为下一条 PC+160。
- 本轮闭合 `[0x455ED]` bit2 的静态全集、启动零值、读/清门与 setter 门；真实桥中该字节仅被
  启动清零写 0，读门/置位函数均 0 命中，自然值 bit2=0。
- 静态常量传播窗口边界为 `0x455E0..0x455F4` 基址与单函数 1400 条指令、`+0x900` PC 窗口，
  不证明外部/DMA/未触发间接写者不可能写 `[0x455ED]`；本轮不宣称自然双固件联动打通。
- 仍开放：`[0x455CC]>>6==1`、`0x80F8A` 向量 IRQ 自然源、`[0x40042]` bit1 主树首门（R277 已证
  清位门 `0x83D28` 依赖本字节 bit2；而本轮自然 bit2=0 使该清位段不进入），以及 §一.2 按键
  事件环、§一.3 辅助 DMA。P1 §1 仍 `[OPEN]`。

## 验证记录

- 探针：`python3 qemu-fr/tools/probe_r289_455ed_bit2_natural_source.py` → **8 PASS / 0 FAIL**。
- 构建：`cd qemu-fr && bash tools/wsl_build.sh`（`-Werror`）→ PASS。
- 快速验证：`d300_ab_bridge.py --spi-selftest` 30/30 PASS；`--spi-duplex` PASS；
  `probe_acpu_uarts.py` 7/7 PASS；`probe_r288_40010_bit6_natural_value.py` 8/8；
  `probe_r287_3f413_writer_chain.py` 8/8。
- 审计：`audit_assertions.py qemu-fr/tools` **456 文件 0 FAIL / 76 条既有 WARN**；
  `audit_boundaries.py` `source_sites=2664`/`env_total=694`/`device_vars=320`/
  `undocumented_device=32`；`audit_docs.py` `files=518`/`relative_links=2112`/`broken=0`。
- 未跑全量 `gate_all.sh`。
