# Round 287 专题报告：`[0x3F413]` 直接/别名写者全集与自然零值来源（P1 §1）

## 结论摘要

本轮为纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。探针
[`probe_r287_3f413_writer_chain.py`](../../qemu-fr/tools/probe_r287_3f413_writer_chain.py)
**8 PASS / 0 FAIL**，机器产物见
[`r287_3f413_writer_chain.json`](artifacts/r287_3f413_writer_chain/r287_3f413_writer_chain.json)。

- **直接引用与候选写者**：A ROM 中 `#0x3F413` 直接引用 **69 站**，无 raw 32-bit 指针 `13 f4 03 00` 命中。探针按 `ldi:20 #0x3F413,rX` 的常量寄存器 def-use（允许跨分支/调用，遇 `ret/leave` 停）扫描得 **61 站**候选直接/别名写者：**3 个 full-byte store**（`0x826B2/0x83574/0x839BC`，前一条均为 `ldi:8 #0x0,r0`，恒写 0）、**16 个 bit setter**（bits 2..7，并集 `0xFC`，不置 bits 0/1）、**42 个 band 清位写者**（保留其余位，不清 bits 0/1）。扫描边界为线性常量 def-use 的候选集，可能包含寄存器被调用/分支路径破坏者；不作为“外部/DMA/未触发路径不可能写”的证明。
- **零桩真实 ROM Oracle（各全 256 字节，0 失配）**：
  - O1：61 个候选写者各对 `[0x3F413]` 全 256 字节输入执行真实 ROM 单指令，共 **15,616** 组，纯 `apply_writer` 掩码模型 0 失配；3 个 full store 恒写 0，setter/clear 仅改其掩码位并保留其余位。
  - O2：读门 `0x835CC..0x835D4`（`ldub [0x3F413]` / `cmp #0` / `beq *24`）全 256 字节仅 `0x00` 走 `0x835EE`，其余 255 值落非 0 提前写 5 口 `0x835D6`，0 失配（`0x00→0x835EE`、`0x01/0x10/0x20/0xFF→0x835D6`）。
- **启动清零与自然零值**：启动循环 `0x80506..0x80520` 的 `0x80518 st r4,r0` 向 `[0x3F000,0x4592C]` 含端点步长 4 共 **6732** 字写 0，首 `0x3F000`、末 `0x4592C`；覆盖 `[0x3F413]` 的字地址为 `0x3F410`，索引 **260**（第 261 次写，值 0）。真实 ROM Oracle 后 `[0x3F413]=0x00`，区外哨兵 `0x3EFFC=0x11` 保持。该 32 位启动写覆盖未对齐字节 `0x3F413`。
- **纯函数与反事实**：启动清零后再执行任意 full store 仍为 `0x00`，读门走 `0x835EE`；任一 setter 置位 bits 2..7 即得非 0，反事实 `0x10`/`0x20`/`0x80` 均把读门翻到 `0x835D6`；所有 setter/clear/store 组合永不产生 bits 0/1，模型非恒真。
- **真实 A+B 双进程桥只读**：沿用 R285/R286 配置与 B tid7 纯函数入口跳板（显式替身）。桥 `phase=spi`、`b_count=987`、`spi_xfers_n=603`、`error=None`；`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=356`）；`hijack tries=1/prev_state=0x100004`；`passive wall_s=20.84`。A 侧 `stw [0x3F413]` 本次共 **713 行**（时序波动，早前复跑为 408 行，早前一次 413 行），全部 `old=new=0`；按 PC 分布 `{0x8495C:142, 0x8495E:142, 0x84984:142, 0x84986:142, 0x84C5C:142, 0x80518:1, 0x82EDA:1, 0x82F06:1}`（8 个唯一 PC，含启动 1 行 size=4 与 7 个清位/恒等写者）；代表 setter 读点 `0x82870/0x84C26/0x859CC` 的 reglog 命中 `0/0/0`。A 侧 HMP `pmemsave 0x3F410 8`：settle=`0000000000000000`、末态=`021b800000000000`，其中 byte 3 即 `[0x3F413]` 恒 `0x00`（byte 0..2 为相邻地址 `0x3F410..0x3F412`，不误读）。
- **零回归对照**：线上应答含 `0e03400000ae`，B 末态 `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次，与 R273/R274/R286 基线一致。
- **动态反事实**：末态 `[0x3F413]=0x00` 回灌读门 `0x835CC` 得 `0x835EE`；反事实仅置 bit4（`0x10`）或 bit5（`0x20`）均翻到 `0x835D6`，读门非恒真。

## 边界与下一步

- 本轮只闭 `[0x3F413]` 的直接/别名写者与自然启动零值来源：候选扫描为线性常量 def-use，动态只读窗口内实际命中 8 个 PC 且全 `old=new=0`；不排除外部器件、DMA 或未触发代码路径写入，也不宣称 `[0x3F413]` 非 0 分支（`0x835D6` / `0x82E02` bit7/bit6）已被自然触发。
- `[0x3F413]` bit7 在自然路径保持 0，故 R277 中 `0x82E02` 置 `[0x40042]` bit7 的上游门仍不满足；`[0x40042]` bit1 主树首门、`0x80F8A` 向量 IRQ 自然源保留为未闭上游。
- P1 §一.1 仍 `[OPEN]`；下一步优先保留：`0x80F8A` 向量 IRQ 自然源、`[0x40042]` bit1 主树首门，以及 §一.2 按键事件环、§一.3 辅助 DMA。

## 验证记录

- 探针：`python3 qemu-fr/tools/probe_r287_3f413_writer_chain.py` → **8 PASS / 0 FAIL**。
- 构建：`cd qemu-fr && bash tools/wsl_build.sh`（`-Werror`）→ PASS（990/990）。
- 快速验证：`d300_ab_bridge.py --spi-selftest` **30/30 PASS**；`--spi-duplex` PASS；`probe_acpu_uarts.py` **7/7 PASS**；`probe_r286_0007_bit1_natural_value.py` **9/9**；`probe_r285_40008_bit3_writer_chain.py` **9/9**；`probe_r284_a7c16_r4_caller_bypass.py` **11/11**。
- 审计：`audit_assertions.py qemu-fr/tools` **454 文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `source_sites=2662`/`env_total=694`/`device_vars=320`/`undocumented_device=32`；`audit_docs.py` 0 断链。
- 未跑全量 `gate_all.sh`。
