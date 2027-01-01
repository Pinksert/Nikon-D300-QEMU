# Round 292 专题报告：`[0x40042]` bit1 主树首门写者/读门全集与自然零值（P1 §1）

## 结论摘要

本轮为纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。探针
[`probe_r292_40042_bit1_writer_chain.py`](../../qemu-fr/tools/probe_r292_40042_bit1_writer_chain.py)
**10 PASS / 0 FAIL**，机器产物见
[`r292_40042_bit1_writer_chain.json`](artifacts/r292_40042_bit1_writer_chain/r292_40042_bit1_writer_chain.json)。

- **S1 直接引用**：A ROM 中 `#0x40042` 直接引用恰 **36 条**，全部为 `ldi #0x40042,rX`；
  raw 4 字节大端指针 0 处，4 字节对齐的小端指针 0 处（仅未对齐数据巧合 `0xE3E3D`，`mod 4 = 1`，非指针）。
- **S2 访问站点全集**：以 36 处 `ldi` 为基址做同函数常量传播，得 **183 个有效访问站点** =
  73 个位写者 + 105 个位测试 + 5 个读取，无 full-byte store。其中触及 bit1 的：
  - 置位仅 2 处：`0x82FF0 borl #0x2,r4`、`0x831E2 borl #0x2,r8`；
  - 清位 8 处：`0x82696 bandl #0x1,r8`、`0x82FF4/0x831E6/0x83D26/0x84962/0x84FCE/0x86DC0 bandl #0xd`、
    `0x83558 bandl #0x1,r8`；
  - 位测试 31 处（含主树门 `0x83204 btstl #0x2,r8`）；
  - 读取 5 处：`0x8274A/0x83A62/0x9814C/0x9DDBE/0xA7514`；
  - 其余 63 个位写者不触及 bit1。
- **S3 两个置位门锚定**：F1 `0x82F2E..0x82FF4` 与 F2 `0x83004..0x831E6` 结构一致：
  `btstl #2` 读取 `[0x455D4]` bit1，`btsth #8` 读取 `[0x40042]` bit7；
  **仅当 `[0x455D4]` bit1=1 且 `[0x40042]` bit7=1 时执行 `borl #2` 置 bit1**；
  其余情况（含 `[0x455D4]` bit1=0 或 bit7=0）均走 `bandl #0xd` 清 bit1（不是保持）。
- **O1 启动清零真实 ROM Oracle**：`0x80506..0x80520` 的 `0x80518 st r4,r0` 写
  `[0x3F000,0x4592C]` 共 **6732 字**（33665 步），首次 `0x3F000`、末次 `0x4592C`；
  命中包含 `[0x40042]` 的字 `0x40040`，索引 **1040**，写入值 0；目标字节归 0，
  区外哨兵 `0x3EFFC=0x11` 保持。
- **O2 两个置位门真实 ROM Oracle（1024 组 0 失配）**：F1/F2 各对 `D4 bit1`（0/1）× 256 字节
  = 512 组；`D4 bit1=1 & bit7=1` 的 256 组置 bit1（`v|2`），其余 768 组清 bit1（`v&0xFD`），
  0 失配。
- **O3 八个清位点真实 ROM Oracle（2048 组 0 失配）**：8 站点各对全 256 字节执行真实片段；
  `bandl #0xd` 得 `v&0xFD`（仅清 bit1），`bandl #0x1` 得 `v&0xF1`（清 bits1..3），
  目标 bit1 恒 0，0 失配。
- **P1 纯函数模型非恒真**：`bit1_next(v, d4bit) = ((v|2)&0xFF) if d4bit and (v&0x80) else (v&0xFD)`；
  512 组中 256 组改变 bit1、512 组结果互异；自然 `d4=0` 时 `0x01/0x00` 保持 bit1=0；
  反事实 `d4=1,v=0x81→0x83` 置位、`d4=1,v=0x03→0x01` 清位、`d4=0,v=0x03→0x01` 仍清位、
  `d4=1,v=0x83→0x83` 保持，非恒真。
- **D1 真实 A+B 双进程桥只读**（R285–R291 同配置 + B tid7 纯函数入口跳板，显式替身）：
  桥 `phase=spi`、`b_count=783`、`spi_xfers_n=405`、`error=None`；`settle.ok=true`
  （`fs=3/d442=0xE0/f7=0x50000026/tick=357/wall_after_boot=0.810s`）；`hijack tries=1/
  prev_state=0x100004`；`passive wall_s=12.887`（`postwake_loop_seen_s=12.636`）。
  A `stw [0x40042]` 日志 593 行，PC 全 ∈ 静态 183 访问站点 + 启动 `0x80518`
  （唯一 PC 集 `0x80518/0x82FD6/0x82FD8/0x82FF4/0x82FFA/0x831E6/0x831EC/0x84962/0x84964/0x849BA/0x849BC`），
  全部 old/new bit1=0；reglog `0x82FF0/0x831E2/0x83204` 命中 **0/0/99**（两个 setter 0 命中）。
  A HMP settle/末态 `[0x40042]=0x00/0x01`、`[0x455D4..0x455D5]=0000/0000`（bit1 均 0）。
- **D2 零回归对照**：线上应答仍含 `0e03400000ae`；B `D44B..D44E=40000040`、`mode=2`、
  `t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次，与 R285–R291 基线一致。
- **D3 动态反事实（纯函数）**：末态 `[0x40042]=0x01`、`[0x455D4]=0x00` 回灌自然保持 `0x01`；
  `d4=1` 时 `0x81→0x83` 置位、`0x03→0x01` 清位；`d4=0` 时 `0x03→0x01` 仍清位，非恒真。

## 真实 ROM 关键片段

- F1：`0x82F2E ldi #0x40042,r4`、`0x82F32 ldi #0x455d4,r5`、`0x82FE8 btstl #2,r5`、
  `0x82FEA beq cc=2,*8`、`0x82FEC btsth #8,r4`、`0x82FEE beq cc=2,*4`、
  `0x82FF0 borl #2,r4`、`0x82FF2 bra *2`、`0x82FF4 bandl #0xd,r4`。
- F2：`0x83004 ldi #0x455d4,r10`、`0x83010 ldi #0x40042,r8`、`0x831DA btstl #2,r10`、
  `0x831DC beq *8`、`0x831DE btsth #8,r8`、`0x831E0 beq *4`、`0x831E2 borl #2,r8`、
  `0x831E4 bra *2`、`0x831E6 bandl #0xd,r8`。
- 语义要点：`D4 bit1=0` 时 `0x82FE8→0x82FEA→0x82FF4→0x82FF6` 直接走清位；
  `D4 bit1=1` 但 bit7=0 时 `0x82FE8→0x82FEA→0x82FEC→0x82FEE→0x82FF4→0x82FF6` 仍清位；
  仅两者均为 1 才经 `0x82FF0/0x831E2` 置位并经 `bra` 跳过清位。

## 一手规格依据与边界

- Infineon FR60/FR80 硬件手册 Ch.6（中断/事件标志寄存器语义）与 FR 指令集位操作语义
  （`borl`/`bandl`/`btstl`/`btsth`），配合 `docs/d300-open-source-references.md` §1/§5
  第一梯队来源；本轮仅按 ROM 真实指令与零桩 Oracle 行为建模，未注入任何上游事件。
- 静态范围为本轮 36 处 `ldi` 基址同函数常量传播的可达站点，不证明外部 DMA、未触发间接写者
  或跨函数别名不可写；真实桥只读窗口约 12.9 s 未进入两个 setter，不等于永久不可达。
- 本轮只闭合 `[0x40042]` bit1 写者/读门链与自然零值（自然 `[0x455D4]` bit1=0），不宣称自然
  双固件联动打通；P1 §1 仍 `[OPEN]`，下一步保留 `[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1
  上游，以及 §一.2 物理按键事件环与 §一.3 辅助 DMA。

## 验证记录

- 探针：`python3 qemu-fr/tools/probe_r292_40042_bit1_writer_chain.py` → **10 PASS / 0 FAIL**。
- 构建：`cd qemu-fr && bash tools/wsl_build.sh`（`-Werror`）→ PASS。
- 快速验证：`python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest` → **30/30 PASS**；
  `--spi-duplex` → PASS（`b_count=56`/`xfers=25`/`cmd02_windows=2`）；
  `python3 qemu-fr/tools/probe_acpu_uarts.py` → **7/7 PASS**；
  `python3 qemu-fr/tools/probe_r291_vec30_80f8a_natural_source.py` → **12 PASS / 0 FAIL**。
- 审计：`audit_assertions.py qemu-fr/tools` → **459 个探针文件 0 FAIL / 76 条既有 WARN**；
  `audit_boundaries.py` → `source_sites=2667`/`env_total=694`/`device_vars=320`/`undocumented_device=32`
  （本轮零 C/H/env 改动，env 计数不变）；`audit_docs.py` → `files=529`/`relative_links=2149`/
  `broken=0`/`active=8`/`oversized=0`/`dup_headings=0`；`check_upload_rules.py` → PASS。
- 未跑全量 `gate_all.sh`。
