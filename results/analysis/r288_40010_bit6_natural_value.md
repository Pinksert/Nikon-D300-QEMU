# Round 288 专题报告：`[0x40010]` 三读门与 bit6 自然零值来源（P1 §1）

## 结论摘要

本轮为纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。探针
[`probe_r288_40010_bit6_natural_value.py`](../../qemu-fr/tools/probe_r288_40010_bit6_natural_value.py)
**8 PASS / 0 FAIL**，机器产物见
[`r288_40010_bit6_natural_value.json`](artifacts/r288_40010_bit6_natural_value/r288_40010_bit6_natural_value.json)。

- **静态直接引用与写者**：A ROM 中 `#0x40010` 直接引用仅 **3 站**，全部是 `ldi:20 #0x40010,r0` 后接位读门：`0x814F0 btstl #0x1`（bit0）、`0x82C86 btsth #0x4`（bit6）、`0x8E27C btstl #0x8`（bit3）。无直接写者，无 raw 4 字节指针 `10 00 04 00`；以 `0x40000..0x4003F` 基址常量的直线 def-use 窗口（至分支/调用/`ret` 止）扫描 0 候选写者。`0x8E282 borh #0x8,r0` 看似别名写者，但前一条 `0x8E280 ld r4,r0` 已把 r0 覆盖为 `[0x3FF8C]` 数据，不再指向 `[0x40010]`。
- **启动清零与自然零值**：启动循环 `0x80506..0x80520` 的 `0x80518 st r4,r0` 对 `[0x3F000,0x4592C]` 含端点步长 4 共 **6732** 字写 0；覆盖 `[0x40010]` 的字即 `0x40010` 本身，索引 **1028**（第 1029 次写，值 0）。真实 ROM Oracle 执行后 `[0x40010]=0x00`，区外哨兵 `0x3EFFC=0x11` 保持。
- **零桩真实 ROM 读门 Oracle（0 失配）**：
  - O1：`0x82C82..0x82C88`（`ldi #0x40010` / `btsth #4` bit6 / `beq`）对全 256 字节：bit6=0 的 128 值走 `0x82CB6`（跳过 `[0x40042]` bit7 置位段），bit6=1 的 128 值走 `0x82C8A`（继续比较 `[r9]>>6`）；样本 `0x00/0x40/0x41/0x80/0xFF` 分别为 `0x82CB6/0x82C8A/0x82C8A/0x82CB6/0x82C8A`。
  - O2：`0x814EC..0x814F2` bit0 门全 256 字节：bit0=0 → `0x8150C`、bit0=1 → `0x814F4`；`0x8E278..0x8E27E` bit3 门全 256 字节：bit3=0 → `0x8E284`、bit3=1 → `0x8E280`；两组共 512 组 0 失配。
- **纯函数与反事实**：自然值 `0x00` 时三个读门均走零分支（`0x8150C`/`0x82CB6`/`0x8E284`）；反事实仅置 bit0 `0x01` 翻到 `0x814F4`、bit6 `0x40` 翻到 `0x82C8A`、bit3 `0x08` 翻到 `0x8E280`，每个 bit 恰翻转 128/256 个输入，模型非恒真。
- **真实 A+B 双进程桥只读**：沿用 R285/R286/R287 同配置与 B tid7 纯函数入口跳板（显式替身）。桥 `phase=spi`、`b_count=784`、`spi_xfers_n=405`、`error=None`；`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=357`）；`hijack tries=1/prev_state=0x100004`；`passive wall_s=12.89`。A 侧 `stw [0x40010]` 仅 **1 行**：`pc=0x80518`、`addr=0x40010`、`size=4`、`old=new=0`（`steps=14862`）。读门 reglog 命中：`0x814F0` 1 次、`0x82C86` 0 次、`0x8E27C` 4 次，命中时 r0 均为 `0x40010`（`0x8E27C` 命中 r4=`0x3FF8C`）；A 侧 HMP 读 `0x40010..0x40017` 的 settle 与末态均为 `0000000000000000`，即 `[0x40010]=0x00`。
- **零回归对照**：线上应答含 `0e03400000ae`，B 末态 `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次，与 R273/R274/R286/R287 基线一致。
- **动态反事实**：以桥末态 `[0x40010]=0x00` 回灌三个读门得零路径；反事实 `0x01/0x40/0x08` 分别翻到 `0x814F4`/`0x82C8A`/`0x8E280`，读门非恒真。

## 边界与下一步

- 本轮闭合 `[0x40010]` 的直接引用、位读门分派与自然启动零值：`0x82C86` 的 bit6 自然为 0，使 `[0x40042]` bit7 置位段 `0x82C8A` 不进入，R277 中 `0x82C96` 的首道 `[0x40010]` bit6 条件在自然路径不满足；静态扫描为直线常量窗口，不证明外部/DMA/未触发路径不可能写。
- 仍开放：`[0x455CC]>>6==1`、`[0x3F7B6]` bit5、`[0x455ED]` bit2 等 `[0x40042]` bit1/bit7 上游门，以及 `0x80F8A` 向量 IRQ 自然源；P1 §1 仍 `[OPEN]`。下一步保留 `[0x455CC]` 高两位与 `[0x455ED]` bit2 来源、`0x80F8A` 向量 IRQ，以及 §一.2 按键事件环、§一.3 辅助 DMA。
- 本轮不宣称自然双固件联动打通。

## 验证记录

- 探针：`python3 qemu-fr/tools/probe_r288_40010_bit6_natural_value.py` → **8 PASS / 0 FAIL**。
- 构建：`cd qemu-fr && bash tools/wsl_build.sh`（`-Werror`）→ PASS。
- 快速验证：`d300_ab_bridge.py --spi-selftest` 30/30 PASS；`--spi-duplex` PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r287_3f413_writer_chain.py` 8/8；`probe_r286_0007_bit1_natural_value.py` 9/9；`probe_r285_40008_bit3_writer_chain.py` 9/9；`probe_r284_a7c16_r4_caller_bypass.py` 11/11。
- 审计：`audit_assertions.py qemu-fr/tools` **455 文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `source_sites=2663`/`env_total=694`/`device_vars=320`/`undocumented_device=32`；`audit_docs.py` 0 断链。
- 未跑全量 `gate_all.sh`。
