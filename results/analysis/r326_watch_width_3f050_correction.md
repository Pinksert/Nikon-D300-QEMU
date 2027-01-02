# Round 326：`[0x3F050]` watch 宽度伪影纠正与 4 字节观察下 Task1 G6 上游链的真实到达（P1 §一.1，纯只读）

> 日期：2027-01-02　对应 `KNOWN_ISSUES.md` §一.1 `[OPEN]`　探针：[`probe_r326_watch_width_3f050_correction.py`](../../qemu-fr/tools/probe_r326_watch_width_3f050_correction.py)（**10 PASS / 0 FAIL**）
>
> 本轮零 C/H 改动、零新增 env、零 flag/RAM/IRQ/帧注入；只做 A3000111.bin 静态/纯函数核验与既有 clean/g4b 诊断配置下只读 reglog + watch 对照。g4b 为既有默认关诊断对照，不表述为自然打通；P1 §一.1 仍 `[OPEN]`。

## 1. 选点与问题

R321 在 Task 1 G6 上游 `[0x3F050]` 槽位观测中得出两条结论：① `0xAE0FE call r12` 返回后 `r0` 被改写，`0xAE100 st r9,r0` 写槽新值恒 0、槽位从未登记 `0xAE08A`；② g4b 下 `0xAE104=0`、高半字节 3→7→1→2 重置环是“双截断”之一。本轮复核 `0xAE0FE` 指令语义与 `D300_WATCH_LEN=1` 观察窗口后发现：这两条截断均为**观察伪影**，不是固件状态机的真实行为。R154 D3 用 `0x81970=0` 论证 `0x8C712` 未返回也存在延迟槽采样点误选。

## 2. 静态与纯函数结论（S1–S5 PASS）

地址均以 A3000111.bin 的 A_BASE=`0x80000` 大端映射（文件偏移 = VA - 0x80000）。

### S1 `call:d` 延迟槽在跳转前执行，槽写入 0x000AE08A

`0xAE0F6 ldi:20 #0xAE08A,r0`、`0xAE0FA ldi:20 #0xAF4A6,r12`、`0xAE0FE call:d r12`、`0xAE100 st r9,r0`（延迟槽）。`qemu-fr/target/fr/insns-impl.c` 的 `trans_callrd` 设 `RP = PC + 4`，然后 `fr_jump_to(ctx, cpu_r[a->ri], true)`；延迟分支写 `cpu_pending_pc/pending_valid` 并 `DISAS_TB_EXIT`。因此延迟槽 `0xAE100` 在跳入 `0xAF4A6` **之前**执行，`r0=0x000AE08A`、`r9=0x3F050`，写入的是 `0x000AE08A`，而不是 `0xAF4A6` 返回的 `r13`。R321 把延迟槽当作返回后指令并断言“写 0 覆盖”是误读。

### S2 `d300_watch.c` 宽度守卫：len=1 丢弃低 3 字节

`qemu-fr/hw/fr/d300_watch.c` 的 `valid.max_access_size=4`、`impl.max_access_size=1`，32 位访问会拆成 4 次字节回调；每次回调都检查 `if (size > s->len || offset > s->len - size)`：越界读返回 `0`，越界写直接 `return`。

- `D300_WATCH_LEN=1`：`0xAE100` 的 4 字节写 `0x000AE08A` 只有首字节 `00` 落窗，低 3 字节 `0A E0 8A` 被丢弃；`0x80C38 ld r4,r0` 的 32 位读也返回 `0`，ISR `0x80C24` 因 `0x80C3A cmp #0,r0` 走 `0x81336` 回退。这正是 R321 观测到的“槽新值恒 0 / 未登记”双向伪影。
- `D300_WATCH_LEN=4`：窗口覆盖 `0x3F050..0x3F053`，同一 4 字节写得到完整字节序列 `00 0A E0 8A`，读回 `0x000AE08A`。

纯函数 `watch_byte_ops` 按字节守卫复算：len=1 写后 shadow=`[0x00]`、dropped=3、读回 0；len=4 写后 `[0x00,0x0A,0xE0,0x8A]`、读回 `0x000AE08A`。

### S3 状态机 state3 与清槽路径

`0xAE104 ldub r8,r0` → `0xAE106 lsr #4,r0` → `0xAE108 cmp #3,r0` 后进入 state3 支路：`0xAE11C ldi:8 #0,r0`、`0xAE11E st r9,r0` 清 `[0x3F050]`；`0xAE13A` 访问 `[0x44C90]`、`0xAE152/0xAE156` 置 `[0x3F404].bit7`。`0xAF5E2` 清理路径 `0xAF60E ldi #0x3F050,r12`、`0xAF612 st r12,r0` 也会清槽。清 0 是 state3/清理路径的正常副作用，不是“槽登记失败”。

### S4 Task1 G6 等待与两个 `call:d` 返回点

- `0x81950 ldi #0x4000,r6`、`0x81958 ldi #1,r5`、`0x8195A ldi #2,r7`、`0x8195E int #0x40`（`wai_flg(1,0x4000,2)`），返回点 `0x81960`。
- `0x81966 call:d r12` 后首个返回点 `0x8196A`（`ldi:20 #0x8C712,r12`）。
- `0x8196E call:d r12` 后返回点 `0x81972`（`ldi:20 #0x100,r6`）；`0x81970` 是第二处 `call:d` 的延迟槽，不是返回点，不能用于“未返回”论证。

### S5 反事实

同一 32 位写 `0x000AE08A`：len=1 模型剩 `[0x00]`、读回 0；len=4 模型得 `[0x00,0x0A,0xE0,0x8A]`、读回 `0x000AE08A`。断言随观察宽度变化，非恒真。

## 3. 动态只读对照（D1–D5 PASS）

环境：A `D300_A_D582=1,D300_A_DMA208=1,D300_A_DMA208_DELAY_US=20000`，B 使用 `ZERO_W_B` 去掉 `D300_TIMER_TICK/D300_CF` 后加 `D300_B_TICK48=1`；watch `D300_WATCH=0x3F050,D300_WATCH_LEN=<1|4>`；reglog 三 PC 只读采样。clean 为无 g4b 注入路径；g4b 为既有默认关诊断对照。无新增 env/注入。

| 路 | 模式 / len / 时长 | 观测 PC 计数 | 槽 watch 结论 |
| --- | --- | --- | --- |
| D1 | clean / 4 / 45 s | `0x81758=4`（正控），`0xAE08A=0`，`0xAE104=0` | 仅 1 条开机 4 字节全 0（step 7361，`0x80518`） |
| D2 | g4b / 1 / 45 s | `0xAE08A=22`，`0xAE104=0`，`0xAF6B6=0` | 仅 `0x3F050` 单字节地址；44 字事件新值全 0（首字节 `00`），无 `0xAE08A` 字登记，复现 R321 伪影 |
| D3 | g4b / 4 / 55 s | `0xAE08A=5090`，`0xAE104=2545`，`0xAF6B6=1` | 7635 字事件：`0x000AE08A` 2545 次、清 0 5090 次；首条完整 4 字节在 step 4138071986 为 `00 0A E0 8A`→`0x000AE08A`，开机 step 7361 全 0 |
| D4 | g4b / 4 / 55 s | `0xAF6B6=1`，`0x81960=1`，`0x8196A=1` | 7800 字事件（`0xAE08A` 2600、清 0 5200）；`0xAF6B6` 首样本 `r4=0x00000001/r5=0x00004000`（`set_flg(1,0x4000)`），`0x81960` 返回、`0x8196A` 返回首个 `0x8C712` |
| D5 | g4b / 4 / 55 s | `0x81960=1`，`0x8196A=1`，`0x81972=0` | 7800 字事件同 D4；第二个 `0x8C712` 在窗口内未返回主流程（以非延迟槽 `0x81972` 采样，无延迟槽误选） |

D1/D2 批次 `b_count=349/526`，D3/D4/D5 批次 `b_count=498`，均 `phase=spi/error=None`。g4b 下 `0xAE08A` 实为高频循环调用（5090 次），并非“从未登记”；`0xAF6B6` 确实执行并令 Task1 G6 从 `0x81960` 返回，但这是既有 g4b 诊断注入的结果。纯净路径 D1 仍 `0xAE08A=0/0xAE104=0`、槽仅开机清零，自然启动缺口仍 `[OPEN]`。

## 4. 结论与下一步

- 纠正 R321 两处结论：`0xAE100` 在 `call:d` 延迟槽写入 `0x000AE08A`；R321 所见的“写槽恒 0、`0xAE104=0`、槽从未登记”是 `D300_WATCH_LEN=1` 丢弃 3 字节的观察伪影。R154 D3 以 `0x81970=0` 论证 `0x8C712` 未返回也属采样点误选。
- `D300_WATCH_LEN=4` 后，既有 g4b 诊断链到达 `0xAF6B6 set_flg(1,0x4000)`，Task1 G6 从 `0x81960` 返回、首个 `0x8C712` 返回到 `0x8196A`；第二个 `0x8C712` 返回点 `0x81972=0`。
- 自然路径（D582+DMA208+B tick48，无 g4b）仍 `0xAE08A=0/0xAE104=0`、槽无 `0xAE08A` 写；P1 §一.1 仍 `[OPEN]`，不宣称自然握手 ISR 或 A↔B 打通。本轮未改默认路径、未注入任何 RAM/flag/IRQ/帧。
- 下一步：围绕 Task1 G6 自然触发源（`[0x44C90]`/`[0x3F404]` 上游）或 `[0x44C92].bit7`/writer1 继续只读取证；注意后续 watch 观测 32 位槽必须使用 `D300_WATCH_LEN=4`。

## 5. 复现

```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r326_watch_width_3f050_correction.py
# 输出 10 PASS / 0 FAIL；artifact 写入
# results/analysis/artifacts/r326_watch_width_3f050_correction/r326_watch_width_3f050_correction.json
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py
```

无 C/H 改动，未重跑 `wsl_build.sh` 与 SPI 快速项（继承 R322–R325 已通过的 `-Werror` 基线）；未跑全量 `gate_all.sh`。
