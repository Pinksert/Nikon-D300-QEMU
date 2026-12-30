# Round 204：`[0x44C90].bit1` 直接窗口假阴性勘误与独立动态复核

基线：Pinksert/Nikon-D300-QEMU `main` @ `7f87e24`（R202）；承接并发 **R203**（[`r203_writer1_gate_closure_errata.md`](r203_writer1_gate_closure_errata.md)）。
探针：`qemu-fr/tools/probe_r204_writer1_44c90_direct_window_erratum.py` **7 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r204_writer1_44c90_direct_window_erratum/r204_writer1_44c90_direct_window_erratum.json`。

## 1. 本报告初版勘误
初版以「`#0x44C90` 立即数引用 +10 条指令窗口」扫描 `bor* u4=2`，仅见 `0xAF43E`（`r0=0x44C90+2 → [0x44C92].bit1`），据此一度拟把 `[0x44C90].bit1` 归类为外部硬件状态位。**该结论作废**：扫描窗口未覆盖跨函数寄存器传参的间接 callee。

并发 R203 全镜像基本块地址寄存器跟踪已闭合真正写者：`0xB5842 ldi #0xB6984,r12` + `0xB5846 call @r12` 调用的 `0xB6984` 序言 `0xB698A ldi #0x44C90,r5`，函数体内 4 处 `borl #2 @r5`（`0xB6A4C`/`0xB6A5A`/`0xB6A72`/`0xB6AA8`）置 `[0x44C90].bit1`；调用者 `0xB5848 btstl #2 @r9`（`0xB5800 ldi #0x44C90,r9`）消费该位。本轮静态 S2 独立复核上述 4 处 setter 与调用/消费链全部命中（7/7 PASS）。

## 2. 静态与动态复核（S1–S4 / D1–D3）
- **S1**：`0x44C80..0x44C9F` 邻域引用 77 处，全部以 `0x44C90` 起（33 处直接引用），0 处 `0x44C80` 基址；`0x44C80 + 0x10` 指针写假设不成立。
- **S3/S4**：直接立即数窗口内写 `[0x44C90]` 的掩码仅 `0x01`（`0xAEEE4`）、`0x08`（`0xB6638`）、`(old&0x0F)|0x10`（`0xAE4E0`）、`(old&0x0F)|0x70`（`0xAF3F8`）；纯函数顺序应用 bit1 恒 0，反事实 `old|0x02` 才置位——这正是直接窗口产生假阴性的原因。
- **动态**（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` 底座，30 s × 2 + 5 s 默认关对照，`stw 0x44C90 len=4`，全部 `phase=spi`/`error=None`，`b_count=580/580/189`）：

| 运行 | `[0x44C90]` 写值集合 | bit1 | 写 PC |
| --- | --- | ---: | --- |
| `r204_a`（30 s） | `{0x0,0x10,0x20,0x30,0x40,0x60}`（20,000 笔） | 0 | `0x80518/0xAD96A/0xAD96C/0xAE11A/0xAE14C/0xAE4E0/0xAE564/0xAF44E/0xAF4C6` |
| `r204_b`（30 s） | 同上（20,000 笔） | 0 | 同上 |
| `r204_off`（5 s） | `{0x0,0x10,0x20,0x30,0x70}`（54 笔） | 0 | `0x80518/0xAD96A/0xAD96C/0xAE4E0/0xAE564/0xAF3F8/0xAF44E/0xAF4C6` |

## 3. 一致结论与边界
- **`[0x44C90].bit1` 存在 4 处静态固件写者**（间接调用链 `0xB5846→0xB6984`），与并发 R203 完全一致；此前 R184/R195「无固件写者」与本报告初版「外部硬件状态位」均为窗口截断假阴性，已作废。
- **运行期 bit1 恒 0 的原因**是间接调用路径休眠 + 活跃清零者 `0xAE564 bandl #D` 持续执行，而非静态无写者；不得凭猜强置该位。纯只读取证，底座含 g4b 诊断注入，不宣称自然打通；未跑全量 `gate_all.sh`。

复现：
```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r204_writer1_44c90_direct_window_erratum.py
```
