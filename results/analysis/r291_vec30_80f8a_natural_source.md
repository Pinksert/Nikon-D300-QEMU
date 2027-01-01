# Round 291 专题报告：A 侧向量 0x30（`0xFFF3C`→`0x80F8A`）自然 IRQ 源与 `[0x3F0A4]` 生命周期（P1 §1）

## 结论摘要

本轮为纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。探针
[`probe_r291_vec30_80f8a_natural_source.py`](../../qemu-fr/tools/probe_r291_vec30_80f8a_natural_source.py)
**12 PASS / 0 FAIL**，机器产物见
[`r291_vec30_80f8a_natural_source.json`](artifacts/r291_vec30_80f8a_natural_source/r291_vec30_80f8a_natural_source.json)。

- **S1 向量身份**：A 侧 `TBR=0xFFC00`，向量槽 `vctadr = TBR + (255-0x30)*4 = 0xFFF3C`，
  4 字节大端字为 `0x00080F8A`；`0x80F8A` 无 `ldi` 直接引用，raw 4B 指针仅 `0xFFF3C`
  一处（小端 0）。stub 指令逐条匹配：`0x80F94 ldi #0x3F0A0,r4`、`0x80F98 ldi #0x3F0A4,r8`；
  bit0 分支 `0x80F9C..0x80FBA` 测 `[0x154]`/`[0x155]` bit0，两者皆 1 时在 `0x80FB0 bandl #0xE,r0`
  清 `[0x154]` bit0，读 `[0x3F0A0]` 非零则 `0x80FBA call r0`，为空走 `0x80FBE call *886→0x81336`；
  bit1 分支 `0x80FC0..0x80FDE` 测 `[0x154]`/`[0x155]` bit1，两者皆 1 时在 `0x80FD4 bandl #0xD,r0`
  清 `[0x154]` bit1，读 `[0x3F0A4]` 非零则 `0x80FDE call r0`，为空走 `0x80FE2 call *850→0x81336`；
  末尾 `0x80FEE reti`。
- **S2 ICR 武装与初值**：ICR `[0x460]`（=0x430+vec 0x30，即 `ICR30`）全 ROM 仅两处相同
  初始化块写入 `0x1A`：`0x802DA ldi #0x1A,r0`+`0x802DC ldi #0x460,r12`+`0x802E0 stb r12,r0`，
  以及 `0xF82F0..0xF82F6`，即固件使能 vec `0x30`（level 26）。启动块 `0x8035C..0x80368`
  与 `0xF8372..0xF837E` 把 `[0x155]`/`[0x154]` 清零；全 ROM 直接 `ldi` 引用 `[0x154]` 恰 7 处
  （`0x80364/0x80F9C/0x80FAC/0x80FC0/0x80FD0/0xA8B36/0xF837A`），`[0x155]` 恰 10 处
  （`0x8035E/0x80FA4/0x80FC8/0xA6B6E/0xA7E66/0xA8ABE/0xA8B42/0xA917A/0xA96A4/0xF8374`），
  均与 stub/启动/Task6 清零站点集合一致。
- **S3 槽 `[0x3F0A0]`**：全镜像仅 stub `0x80F94` 一处 `ldi` 读取，无 raw 4B 指针（大小端 0），
  无任何写者 → 自然恒 0；bit0 分支触发时必走 `0x81336` 回退。
- **S4 槽 `[0x3F0A4]` 生命周期**：全镜像 `ldi #0x3F0A4` 恰 6 处 = stub `0x80F98` + Task6
  五处 `0xA6B76/0xA7E6E/0xA8AA4/0xA9182/0xA96AC`，无 raw 4B 指针。写者 6 站全部位于 Task6
  `[0xA6A30,0xA9A4E)`：
  - 清 0 五站：`0xA6B7A`（`0xA6B74 ldi #0,r0`+`0xA6B76 ldi slot,r12`+`st r12,r0`）、
    `0xA7E72`（`0xA7E6C`/`0xA7E6E`）、`0xA8AC6`（`0xA8AC4 ldi #0,r0`+`0xA8AA4 ldi slot,r11`+
    `st r11,r0`）、`0xA9186`（`0xA9180`/`0xA9182`）、`0xA96B0`（`0xA96AA`/`0xA96AC`）。
  - 唯一安装站 `0xA8B40`：`0xA8B3C ldi #0xA986E,r0`+`0xA8B40 st r11,r0`（r11 来自 `0xA8AA4`
    装载的 `0x3F0A4`），写入回调 `0xA986E`；`ldi #0xA986E` 全 ROM 仅此一处，raw 指针 0。
  - 入口门控：`0xA8AA8 btstl #0x2,r9` 测 `[0x3F81C]` bit1（为 1 经 `0xA8AAA bne→0xA8B92`
    提前返回）；`0xA8AB0 btstl #0x8,r0` 测 `[0x3F411]` bit3（为 0 经 `0xA8B90` 提前返回）。
    R282/R283 已证 `[0x3F81C]` bit1 自然 0、`[0x4561D]` bit0 调用门自然 0。
- **回调 `0xA986E`**：`0xA9876 btstl #0x2,r4` 测 `[0x3F81C]` bit1，`0xA9878 beq→0xA9890 ret`；
  bit1=1 时 `0xA987A borl #0x1,r5` 置 `[0x3F81D]` bit0、`0xA987C borh #0x1,r4` 置 `[0x3F81C]`
  bit4、`0xA988A..0xA988E` 置 `[0x3F829]` bit3，随后 `0xA9890 ret`。bit1=0 时完全不写。
- **O1 启动清零真实 ROM Oracle**：`0x80506..0x80520` 的 `0x80518 st r4,r0` 写
  `[0x3F000,0x4592C]` 共 **6732 字**（33665 步），首次 `0x3F000`、末次 `0x4592C`；覆盖
  `[0x3F0A0]` 索引 **40**（`0x3F0A0` 本身字）与 `[0x3F0A4]` 索引 **41**；两槽归 0、
  区外哨兵 `0x3EFFC=0x11` 保持。
- **O2 stub 零桩 Oracle（5 组 0 失配）**：
  - 自然 `[0x154]=[0x155]=0`：0 调用，pc 到 `0x80FEE`；
  - `154=155=0x01`、双槽 0：`0x80FBE` 调 `0x81336`，清 `[0x154]` bit0，`[0x155]` 保持 1；
  - `154=155=0x02`、`[0x3F0A4]=0xA986E`：`0x80FDE` 调 `0xA986E`，清 `[0x154]` bit1；
  - `154=155=0x03`、槽 0=`0x812346`、槽 4=`0xA986E`：依次 `0x80FBA→0x812346`、
    `0x80FDE→0xA986E`，`[0x154]` 归 0；
  - 反事实 `154=0x03`、`155=0x00`：不清 pending、不调用，`[0x154]` 保持 `0x03`。
- **O3 回调 `0xA986E` 512 组 Oracle（0 失配）**：256 个 `[0x3F81C]` 值 × `[0x3F81D]=0`
  + `[0x3F81C]=2` × 256 个 `[0x3F81D]` 值；bit1=0 原样返回；bit1=1 置 `[0x3F81D]` bit0、
  `[0x3F81C]` bit4（`v|0x10`）与 `[0x3F829]` bit3（`0x08`）。
- **S5 QEMU IRQ 源审计**：全 `qemu-fr/**/*.c` 去注释后 **35 个** `fr_request_irq` 调用，
  参数模式全部落在 25 条已核默认分支内（含 CF ch0/1→`0x3C/0x3D`、EXTINT ch0..7→`0x10..0x17`、
  UART/FRT/RLT50/DIM/DISP/SER50/CTR5C/DEV5C/DIAG），0 处字面量 `0x30`；25 条默认向量域
  （`0x3E/0x23/0x1B/0x24/0x13/0x18/0x3F/0x19/0x3C/0x3D/0x33/0x00/0x20/0x37/0x38/0x25/0x27/
  0x2C/0x1E/0x1F/0x10..0x17/0x1D/0x21/0x29`，含默认关闭的 `evt-every/evt2-every/tick-every`）
  均不含 `0x30`。当前桥环境 `wb` 无任何 `*_VEC` 覆盖到 `0x30`。
- **P1 纯函数非恒真**：64 组 `(pending, enable, slot0, slot4)` 组合（pending/enable 0..3，
  槽 0/`0x812346`，槽 4/`0xA986E`）中，28 组改变 pending 且产生调用（至少一次回退 15 组、
  至少一次回调 8 组，64 组结果互异）；自然 `0/0/0/0` 0 调用；反事实 `pending=3/enable=3`
  空槽→`[0x81336,0x81336]`、仅槽 4→`[0x81336,0xA986E]`、双槽→`[0x812346,0xA986E]`；
  `enable=0` 反事实不清 pending、不调用。
- **D1 真实 A+B 双进程桥只读**（R285–R290 同配置 + B tid7 纯函数入口跳板，显式替身）：
  桥 `phase=spi`、`b_count=988`、`spi_xfers_n=604`、`error=None`；`settle.ok=true`
  （`fs=3/d442=0xE0/f7=0x50000026/tick=354/wall_after_boot=0.807s`）；`hijack tries=1/
  prev_state=0x100004`；`passive wall_s=21.881`（`postwake_loop_seen_s=21.630`）。
  A 只读 reglog（3 槽上限）`0x80F8A`（ISR）、`0xA8B40`（安装点）、`0xA986E`（回调）命中均
  **0/0/0**；A HMP settle 与末态 `[0x3F0A0..0x3F0A7]` 均 `0000000000000000`（两槽均 0，
  回调未安装、ISR 未进入），`[0x154..0x155]` settle/末态均 `0000`（pending 0），
  `[0x3F81C..0x3F81D]` settle/末态均 `0000`（门位 bit1=0）。
- **D2 零回归对照**：线上应答仍含 `0e03400000ae`；B `D44B..D44E=40000040`、`mode=2`、
  `t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次，与 R285–R290 基线一致。
- **D3 动态反事实（纯函数）**：以桥末态 `[0x154]=0x00`、`[0x155]=0x00`、槽 `0/0` 回灌，
  自然 0 调用；反事实 pending|3/enable|3 时按槽组合分别调用回退/回调；enable=0 时不清
  pending 且不调用，非恒真。

## 一手规格依据与边界

- Infineon FR60/FR80 硬件手册 Ch.6（中断控制器）：TBR 提供向量基址，向量表倒序
  `vctadr = TBR + (255-vec)*4`；ICR 设定各向量中断级别，ISR 以 `reti` 返回。本轮据此核对
  `0xFFF3C` 向量字与 ICR `[0x460]` 两处初始化（`docs/d300-open-source-references.md` §1/§5
  第一梯队来源）。
- µITRON/TOPPERS 语义：中断处理内通过函数指针表分发子事件（`[0x3F0A0]`/`[0x3F0A4]`），
  空槽回退公共处理器 `0x81336`；本轮仅按 ROM 真实指令行为建模，未引入外部事件。
- 静态/动态审计边界：QEMU IRQ 源审计只覆盖 `fr_request_irq` 显式调用点及其默认向量，
  不排除环境变量覆盖或未来新增设备模型；真实桥只读观测窗口约 22 s，未进入 `0x80F8A`
  不等于永久不可能进入；本轮不宣称自然双固件联动打通，也未改动既有模型默认行为。
- 仍开放：`[0x40042]` bit1 主树首门等 P1 §1 上游，以及 §一.2 物理按键事件环与 §一.3
  辅助 DMA；P1 §1 仍 `[OPEN]`。

## 验证记录

- 探针：`python3 qemu-fr/tools/probe_r291_vec30_80f8a_natural_source.py` → **12 PASS / 0 FAIL**。
- 构建：`cd qemu-fr && bash tools/wsl_build.sh`（`-Werror`）→ PASS。
- 快速验证：`python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest` → **30/30 PASS**；
  `--spi-duplex` → PASS；`python3 qemu-fr/tools/probe_acpu_uarts.py` → **7/7 PASS**；
  `python3 qemu-fr/tools/probe_r290_455cc_hi2_natural_source.py` → **11/11 PASS**。
- 审计：`audit_assertions.py qemu-fr/tools` → **458 个探针文件 0 FAIL / 76 条既有 WARN**；
  `audit_boundaries.py` → `source_sites=2665`/`env_total=694`/`device_vars=320`/`undocumented_device=32`；
  `audit_docs.py` → `files=522`/`relative_links=2118`/`broken=0`/`active=8`/`oversized=0`/`dup_headings=0`；
  `check_upload_rules.py` → PASS。
- 未跑全量 `gate_all.sh`。
