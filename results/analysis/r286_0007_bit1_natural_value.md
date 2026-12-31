# Round 286 专题报告：`[0x7]` bit1 自然值与三处读点分派闭合（P1 §1）

## 结论摘要

本轮为纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。探针
[`probe_r286_0007_bit1_natural_value.py`](../../qemu-fr/tools/probe_r286_0007_bit1_natural_value.py)
**9 PASS / 0 FAIL**，机器产物见
[`r286_0007_bit1_natural_value.json`](artifacts/r286_0007_bit1_natural_value/r286_0007_bit1_natural_value.json)。

- **静态读面**：A ROM `ldi #0x7,rX` 共 303 处；按基本块截断（跨分支/调用/中断/返回即停）后，只有 3 处把常量 7 当内存地址读：`0xA7554→0xA7556 btstl #0x8`（bit3）、`0xA8AD2→0xA8AD6 btstl #0x2`（bit1）、`0xA8B54→0xA8B58 btstl #0x2`（bit1）；同块内均无 `st/sth/stb` 或 `borl/bandl/beorl` 等写 `[0x7]`。
- **跨块误配澄清**：线性扫描会把 `0x8E982 ldi #0x7,r4` 误配到 `0x8E99E st r4,r0`；但到达 `0x8E996 ld r4,r1`/`0x8E99E st r4,r0` 的 `0x8E992` 路径来自 `0x8E97A beq → 0x8E992`，其 r4 由函数入口 `0x8E95C ldi #0x3FF90,r4` 设定，`0x8E99E` 写的是 `[0x3FF90]`；带 r4=7 的 `0x8E982` 路径经 `0x8E98C int #0x40` 后由 `0x8E990 bra *54` 跳走，不进入该块。另一跨块点 `0xCCA92 ldi #0x7,r4` 在分支后经 `0xCCAB8 mov r4,r13` 把 7 当 r13 索引基址，属间接访存边界，由动态 `stw [0x7]` 覆盖。
- **直接寻址写面与自然写者**：线性反汇编中 `dmov* #7` 共 12 处：4 处写 `[7]`（`0x1A00` R13→@7：`0x80116/0xF812C`；`0x1E00` [R13]→@7：`0xE69A6/0xFCF0C`）+8 处读 `[7]`（`0x0A00` @7→R13 共 7 处、`0x0E00` @7→[R13] 1 处）。两处启动直写前均紧接 `ldi:8 #0,r0; mov r0,r13`，写入值恒为 0。真实桥 `stw [0x7]` 仅命中 `pc=0x80116` 的 `dmovb #7`（`size=1 old=0 new=0 steps=2110`，同一步日志打印 2 行，去重后 1 条指令），无其他写者。
- **零桩真实 ROM Oracle（各 256 字节，0 失配）**：
  - O1 `0xA8AD2..0xA8AD8`：bit1=0 经 `beq cc=2,*80` 跳 `0xA8B2A`，bit1=1 落 `0xA8ADA`（`0x00→0xA8B2A`、`0x02→0xA8ADA`）。
  - O2 `0xA8B54..0xA8B5A`：bit1=0 经 `beq cc=2,*26` 跳 `0xA8B76`，bit1=1 落 `0xA8B5C`（`0x00→0xA8B76`、`0x02→0xA8B5C`）。
  - O3 `0xA7554..0xA7558`（含延迟槽）：bit3=0 落 `0xA755C`，bit3=1 经 `bne:d cc=3,*4` 跳 `0xA755E`（`0x00→0xA755C`、`0x08→0xA755E`）。
  - 说明：`fr_emu.Mem` 默认把 `0x0..0xFFF` 当 MMIO 桩；Oracle 将 `mmio_end=0` 建模为 QEMU A 机低地址 RAM 后对 `[0x7]` 逐字节灌入，未触碰真实 QEMU 内存。
- **纯函数与反事实**：零初值 + 任意次恒等回写仍得 `0x00`（bit1=0），两处 bit1 读点走 `0xA8B2A`/`0xA8B76`，bit3 读点落 `0xA755C`；反事实仅置 bit1 得 `0x02` 时两读点翻到 `0xA8ADA`/`0xA8B5C`，置 bit3 得 `0x08` 时翻到 `0xA755E`；若把 bit1 掩码换成 `0x04`，256 组中 128 组分派改变，模型非恒真。
- **真实 A+B 双进程桥只读**：沿用 R274–R285 配置与 B tid7 纯函数入口跳板（显式替身）。桥 `phase=spi`、`b_count=783`、`spi_xfers_n=405`；`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=357/wall_after_boot_s=0.809`）；`hijack tries=1/prev_state=0x100004`；`passive wall_s=12.887`。A 侧 HMP `pmemsave 0x0..0x1F`：settle 与末态 `[0x7]` 均为 `0x00`、bit1=0；三个读点 reglog 在本次窗口内均 0 命中（未走到读点，分派由末值模型判定）。B 末态 `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次，应答序列含 `0e03400000ae`，与 R273/R274/R285 基线一致。
- **动态反事实**：末态 `[0x7]=0x00` 回灌三读点得 `0xA8B2A`/`0xA8B76`/`0xA755C`；只置 bit1 的 `0x02` 得 `0xA8ADA`/`0xA8B5C`，只置 bit3 的 `0x08` 得 `0xA755E`，读点模型非恒真。

## 边界与下一步

- 本轮仅证自然启动路径由 `0x80116 dmovb #7` 写 0 决定 `[0x7]` bit1=0；不排除外部器件/DMA/未触发代码路径写入 `[0x7]`。`0xE69A6/0xFCF0C` 位于线性反汇编的数据样区域且本次动态 0 命中，保留为静态边界。
- 两个 bit1 读点 `0xA8AD6/0xA8B58` 在 12.887 s 自然窗口内均未执行，本轮以“静态读点 + Oracle 全字节分派 + 桥末态回灌”三者合证 bit1=0 时的走向，不宣称已触发 `0xA8A98` 下游。
- P1 §一.1 仍 `[OPEN]`；下一步优先保留的子项：`0x80F8A` 向量 IRQ 自然源、`[0x3F413]` 非 0、`[0x40042]` bit1 主树首门，以及 §一.2 按键事件环、§一.3 辅助 DMA。

## 验证记录

- 探针：`python3 qemu-fr/tools/probe_r286_0007_bit1_natural_value.py` → **9 PASS / 0 FAIL**。
- 构建：`cd qemu-fr && bash tools/wsl_build.sh`（`-Werror`）→ PASS（990/990）。
- 快速验证：`d300_ab_bridge.py --spi-selftest` **30/30 PASS**；`--spi-duplex` PASS；`probe_acpu_uarts.py` **7/7 PASS**；`probe_r285_40008_bit3_writer_chain.py` **9/9**；`probe_r284_a7c16_r4_caller_bypass.py` **11/11**；`probe_r283_a8a98_caller_gate.py` **11/11**。
- 审计：`audit_assertions.py qemu-fr/tools` **453 文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `source_sites=2661`/`env_total=694`/`device_vars=320`/`undocumented_device=32`；`audit_docs.py` `files=506 relative_links=2062 broken=0 active=8 oversized=0 dup_headings=0`。
- 未跑全量 `gate_all.sh`。
