# Round 290 专题报告：`[0x455CC]>>6` 高两位自然值与写者全集（P1 §1，十轮文档大整理节点）

## 结论摘要

本轮为纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。探针
[`probe_r290_455cc_hi2_natural_source.py`](../../qemu-fr/tools/probe_r290_455cc_hi2_natural_source.py)
**11 PASS / 0 FAIL**，机器产物见
[`r290_455cc_hi2_natural_source.json`](artifacts/r290_455cc_hi2_natural_source/r290_455cc_hi2_natural_source.json)。

- **静态访问全集**：A ROM `0x455CC` 直接引用恰 **52 条**，全部为 `ldi:20 #0x455CC,rX`，
  无 raw 4 字节指针（大小端均 0 命中）；以 52 处 `ldi` 为基址做同函数常量传播（含
  `mov/add/add2`，至 `ret/ret:d/leave` 止；单函数 1500 条指令、`+0x900` 窗口），得到
  **123 个有效访问站点** = **11 full-byte store + 20 位写者 + 15 位测试 + 77 读取**。
  - bits6/7 置位：`0x82BAA stb r0,r1`（`0x82B98..0x82BB2` full store helper，
    `(v & 0x3F) | 0x40`，bit6=1/bit7=0）；`0x82BC6 stb r0,r1`（`0x82BB4..0x82BCE`，
    `(v & 0x3F) | 0x80`，bit7=1/bit6=0）；`0x82BD4 borh #0xC,r0`（`0x82BD0..0x82BDC`，
    `v | 0xC0`，bits6/7 同置 1）。
  - bits6/7 清位：5 处 `bandh #0x3` —— `0x8424A`(r0)、`0x842CA`(r8)、`0x854EC`(r9)、
    `0x85524`(r9)、`0x85556`(r9)，均为 `v & 0x3F`。
  - 其余 9 个 full store（`0x8604C/0x86194/0x861E4/0x8622A/0x86270/0x862BC/0x8648E/
    0x864D4` 置 bit4、`0x865E4` 置 bit5）均为 `(v & 0xCF) | {0x10,0x20}`，保留 bits6/7。
  - 其余 15 个位写者只改 bits2..5（`borl #8`×3 置 bit3、`bandl #3`/`borl #4` 改 bits2/3、
    `borh #3` 置 bits4/5、`bandh #0xC`×10 清 bits4/5）。
  - 15 个位测试掩码仅 bit2（`0x04`）、bit3（`0x08`）或 bits4/5 组合（`btsth #0x3`→`0x30`），
    **无直接 bits6/7 位测试**；高两位由 `ldub R9,R0` 后的 `lsr #0x6,R0; cmp #1/#2,R0`
    （如 `0x82C8C`/`0x82CA2`）解码。
  - 三个 setter 入口 `0x82B98/0x82BB4/0x82BD0` 均无 raw 4 字节指针，`ldi` 立即数引用分别
    11/10/15 条（PC 范围 `0x83BC6..0x86E20`/`0x83890..0x86F62`/`0x838E8..0x85F96`）。
- **启动清零与自然零值**：启动循环 `0x80506..0x80520` 的 `0x80518 st r4,r0` 写
  `[0x3F000,0x4592C]` 共 **6732 字**；覆盖字 `0x455CC`，索引 **6515**（`0x1973`，第 6516 次
  写，值 0）。真实 ROM Oracle（33665 步、6732 次 store）后 `[0x455CC]=0x00`、区外哨兵
  `0x3EFFC=0x11` 保持。
- **零桩真实 ROM Oracle（0 失配）**：
  - O1 `0x82B98..0x82BB2` 对 256 字节：`(v & 0x3F) | 0x40`，经 `0x82BAA stb`。
  - O2 `0x82BB4..0x82BCE` 对 256 字节：`(v & 0x3F) | 0x80`，经 `0x82BC6 stb`。
  - O3 `0x82BD0..0x82BDC` 对 256 字节：`v | 0xC0`，路径含 `0x82BD4 borh #0xC`。
  - O4 5 个 `bandh #0x3` 清位点（指针寄存器分别 r0/r8/r9）各 256 字节共 **1280 组**：
    `v & 0x3F`。
  - O5 保留型 full store 块 `0x86040..0x8604C` 对 256 字节：`(v & 0xCF) | 0x10`，
    bits6/7 原样保持（样本 `0x00→0x10`、`0x40→0x50`、`0x80→0x90`、`0xC0→0xD0`、
    `0xFF→0xDF`）。
- **纯函数与反事实**：自然启动值 `[0x455CC]=0x00` 高两位 `hi=0`，不走 `hi==1/2` 分派；
  反事实 `|0x40→hi=1`、`|0x80→hi=2`、`|0xC0→hi=3`、`&0x3F` 清回 `hi=0`，保留型 store 在
  `0xC0` 上保持 `hi=3`；256 值高两位四桶各 64，set6/set7/setboth/clear 各改变 192/256
  输入，模型非恒真。
- **真实 A+B 双进程桥只读**：沿用 R285–R289 同配置与 B tid7 纯函数入口跳板（显式替身）。
  - 桥 `phase=spi`、`b_count=785`、`spi_xfers_n=405`、`error=None`；`settle.ok=true`
    （`fs=3/d442=0xE0/f7=0x50000026/tick=356/wall_after_boot=0.809s`）；`hijack tries=1/
    prev_state=0x100004`；`passive wall_s=12.891`（`postwake_loop_seen_s=12.640`）。
  - A 侧 `stw [0x455CC]` 仅 **1 行**：`pc=0x80518`、`addr=0x455CC`、`size=4`、
    `old=new=0`（`steps=42297`）；全部写者行 `new bits6/7=0` 且 PC 属于
    `11 store/20 bit writer/启动 0x80518` 集合。
  - 只读 reglog（3 槽上限）：`0x82BD4`（置双高位）、`0x8424A`（清高位）、`0x82C8C`
    （`lsr #6` 高位分派）命中均为 **0/0/0**。
  - A HMP：settle `[0x455CC]=0x00`、`[0x455C8..0x455CF]=0000000000000000`；末态
    `[0x455CC]=0x00`、`[0x455C8..0x455CF]=0000000000090900`（邻字节 `CD/CE=09`，
    `CC` 仍 `00`）。自然 `[0x455CC]>>6 == 0`。
- **零回归对照**：线上应答仍含 `0e03400000ae`，B 末态 `D44B..D44E=40000040`、`mode=2`、
  `t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次，与 R285–R289 基线一致。
- **动态反事实**：以桥末态 `[0x455CC]=0x00` 回灌纯函数：自然 `hi=0` 不走 `hi==1/2`
  分派；反事实 `|0x40→hi=1`、`|0x80→hi=2`、`|0xC0→hi=3`、清位块回 `hi=0`；保留型 store
  保持自然高两位，门非恒真。

## 一手规格依据与边界

- FR 位操作立即数按掩码解释（`bandl/borl` 低半字节、`bandh/borh` 高半字节，高半字节左移
  4 位）：`borh #0xC` 置 bits6/7、`bandh #0x3` 清 bits6/7、`bandh #0xC` 清 bits4/5、
  `btsth #0x3` 测 bits4/5 组合；`stb` 为单字节 store；`lsr #0x6` 取高两位。
- 本轮闭合 `[0x455CC]` 高两位的静态写者全集、启动零值、全字节 Oracle 与真实桥自然值；
  在自然双机桥中该字节仅被启动清零写 0，高两位保持 0，因此依赖 `>>6==1` 的门自然不进入。
- 静态常量传播边界为 52 处 `ldi` 基址与单函数 1500 条指令、`+0x900` PC 窗口，不证明
  外部/DMA/未触发间接写者不可能写 `[0x455CC]`；本轮不宣称自然双固件联动打通。
- 仍开放：`0x80F8A` 向量 IRQ 自然源、`[0x40042]` bit1 主树首门（R277/R289 已证依赖
  `[0x455ED]` bit2 且自然为 0；本轮继续闭合 `[0x455CC]>>6` 自然为 0），以及 §一.2 物理
  按键事件环、§一.3 辅助 DMA。P1 §1 仍 `[OPEN]`。

## 验证记录

- 探针：`python3 qemu-fr/tools/probe_r290_455cc_hi2_natural_source.py` → **11 PASS / 0 FAIL**。
- 构建：`cd qemu-fr && bash tools/wsl_build.sh`（`-Werror`）→ PASS。
- 快速验证：`python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest` → **30/30 PASS**；
  `--spi-duplex` → PASS；`python3 qemu-fr/tools/probe_acpu_uarts.py` → **7/7 PASS**；
  `python3 qemu-fr/tools/probe_r289_455ed_bit2_natural_source.py` → **8/8 PASS**。
- 审计：`audit_assertions.py qemu-fr/tools` → **457 个探针文件 0 FAIL / 76 条既有 WARN**；
  `audit_boundaries.py` → `source_sites=2665`/`env_total=694`/`device_vars=320`/`undocumented_device=32`；
  `audit_docs.py` → `files=522`/`relative_links=2118`/`broken=0`/`active=8`/`oversized=0`/`dup_headings=0`；
  `check_upload_rules.py` → PASS。
- 十轮全项目文档大整理：活跃日志与 `KNOWN_ISSUES.md` §一.1 收敛为 R279–R290 共 12 轮/12 段
  （R278 逐字归档），`results/analysis/README.md` 速查收敛为 R280–R290 共 11 行
  （R270–R279 逐字迁至 `round-index-r270-r279.md`），`DOCUMENTATION_GUIDE.md` 将 R281–R289
  单轮整理记录合并为汇总段并保留 R290 十轮整理记录。
- 未跑全量 `gate_all.sh`。
