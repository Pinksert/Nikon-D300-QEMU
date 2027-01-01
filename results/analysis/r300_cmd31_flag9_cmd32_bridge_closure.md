# Round 300：§一.1 P1 cmd 0x31 ↔ cmd 0x32 双边静态闭环与真实桥零命中/字节只读确认

> 范围：`KNOWN_ISSUES.md` §一.1 P1 `[OPEN]`「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」——承接 R297–R299 与 cmd 0x31 `[0x41CA3]` 只读扫描，闭合 A 侧 flag 9 bit2/bit3 → `0x81EB4` / `0x81C52` → `0x81874` → cmd 0x32 的静态调用与命令表链，并用真实 A+B 双进程桥确认 `0x82632` / B `0x12ECE2` 实际命中次数与 `[0x41CA3]` / B `[0x9F58D09B]` 字节值。  
> 方式：纯只读，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。  
> 状态：P1 §一.1 仍 `[OPEN]`（本轮闭合静态与只读动态观测，不宣称 cmd 0x31 自然发送或 A↔B IPC 自然打通）。

## 1. 交付物

- 探针：`qemu-fr/tools/probe_r300_cmd31_flag9_cmd32_bridge_closure.py`（9 PASS / 0 FAIL）
- 工件：`results/analysis/artifacts/r300_cmd31_flag9_cmd32_bridge_closure/r300_cmd31_flag9_cmd32_bridge_closure.json`
- 上游报告：[`r299_a_selector_cd_upstream_closure.md`](r299_a_selector_cd_upstream_closure.md)、[`r298_a_selector_41a5e_writer_closure.md`](r298_a_selector_41a5e_writer_closure.md)、[`r297_a_cmd32_bitmap_producer_closure.md`](r297_a_cmd32_bitmap_producer_closure.md)

## 2. 静态闭包（S1–S3，PASS）

- **S1 / 命令表与 `[0x41CA3]` 精确闭合**：`0xE6908` 命令表 12 字节表项，cmd 0x31 @`0xE6B54` = `(0x00011E05, ptr1=0x3FA94, ptr2=0x41CA3)`；cmd 0x32 @`0xE6B60` = `(0x03001406, ptr1=0x3FA95, ptr2=0x41CA4)`。A ROM 直接 `ldi #0x41CA3` 仅 `0x82632` / `0xA1F70` 两处，无 LE raw 指针，唯一对齐 BE 4B 指针在表项 `0xE6B5C`。`0x82632` 直接 `ldi` 仅 `0xAD16E`（写入 `[0x3F15C]` 槽 k=5，字节偏移 `0x14`），相邻 `0x82650` 仅 `0xAD176`（槽 k=6，偏移 `0x18`）；无其他 `ldi`/raw 指针旁路。
- **S2 / `0x81EB4` 调用与 Task1 上下文闭包**：
  - `0x81EB4` 无 `ldi`/raw 指针，rel12 直接调用仅 `0x81B56` / `0x81B66` 两处；两者均 `call:d` 延迟槽 `mov r8,r4` 把 `r8`（1 或 2）作为入参传给 `0x81EB4`。
  - `0x81B2A` 仅由 `0x81388` 调用（位于 Task1 入口 `0x8133A`）；`0x81B2A` 依次经 `0x81B3E → 0x81B76`、`0x81B4A → 0x81BF4` 取得状态后，仅在 `r8==1` 或 `r8==2` 时调用 `0x81EB4`。
  - `0x81BF4` 自身在 `0x81C0E btstl #2`（`[0x3F0EA]` bit1）与 `0x81C12 btstl #8`（bit3）均为 0 时进入 `0x81C36`；bit2 `[0x3F8CC]` 已置位时回到 `0x81C18` 循环，未置位时经 `0x81C44 call 0x81BDE`、`0x81C50 clr_flg(9,0xF7)` 后由 `0x81C52 call:d 0x81874`（延迟槽 `0x81C54 ldi #1,r4`）传 arg=1。
  - `0x81874` 仅 `0x81C52` / `0x81EDC` 两个调用点，延迟槽分别 `ldi #1,r4` / `ldi #0,r4`；`0x81400` 仅由 Task1 `0x81360` 在 `r8==0` 分支调用（`0x8135C cmp #0,r8` 为 0 时），无其他 rel12/对齐 raw 指针入口。
- **S3 / flag 9 bit2/bit3 生产者锚定**：
  - `0x81400`（Task1 分支）连续派发：`0x8142A..0x81436 clr_flg(9,0xFFFB00FF)` → `0x81438..0x81442 set_flg(2,0x4000)` → `0x81444..0x8144E set_flg(6,0x1000)` → `0x81450..0x81458 set_flg(9,0x04)`（`0x81454` 为 `int #0x40` 前 `ldi r12=0xD0` 站点），随后 `0x8145A..0x81462` 以 `(1,0xC,0x8225E)` 调用 `0x81744`。
  - `0x82632` 读取 `[0x41CA3]` 后 `0x82636 btsth #0x8,r0` 实际掩码为 `0x80`（bit7，非位号 8）：bit7=0 走 `0x8263A/3C/3E`（延迟槽同时置 `r4=9`）到 `0x82642 int #0x40` 发 `set_flg(9,0x04)`；bit7=1 经 `0x82638 bne:d *12 → 0x82646`，延迟槽 `0x8263A ldi #9,r4` 提供 flag 号，`0x82646 ldi #8,r5` 后在 `0x8264C int #0x40` 发 `set_flg(9,0x08)`。
  - `0x81EB4` 门片：`0x81EB8 mov r4,r6` 保存入参；`0x81EBE btstl #2,r4` / `0x81EC2 btstl #8,r4` 任一位为 1 即 `bne → 0x81EE0 leave/ret` 跳过；仅 bit1/bit3 均为 0 时 `0x81EC6..0x81ED0` 发 `clr_flg(9,0xFFFFFFFB)`，`0x81ED2 cmp #1,r6` 为 1 时 `0x81ED6..0x81EDA bandh #7,r0` 清 `[0x3F0EC]` bit7，随后 `0x81EDC call:d 0x81874` 由延迟槽 `0x81EDE ldi #0,r4` 传 arg=0。

## 3. 纯函数与真实 ROM 零桩 Oracle（P1、O1–O2，PASS）

- **P1 纯模型**：`0x82632` 对 256 个 `[0x41CA3]` 值按 bit7 映射 flag9 mask：bit7=0 的 128 组 → `4`，bit7=1 的 128 组 → `8`；`0x81EB4` 在 `[0x3F0EA]&0x0A==0` 时发 `clr_flg(9,0xFFFFFFFB)`，仅 arg=1 清 `[0x3F0EC]` bit7；五组反事实（翻 bit7、改 EC 初值、改 arg、置门位）均改变输出，非恒真。
- **O1 `0x82632` 全 256 字节 Oracle**：bit7=0 的 128 组停在 `0x82642`（`r4=9,r5=4`），bit7=1 的 128 组停在 `0x8264C`（`r4=9,r5=8`）；两路均先执行延迟槽 `0x8263A`，bit7=0 路径经 `0x8263C/3E`，bit7=1 路径跳 `0x82646`；`[0x41CA3]` 只读保持原值，0 失配。
- **O2 `0x81EB4` 门 24 组 Oracle**（`bits∈{0x00,0x02,0x08,0x0A} × arg∈{1,2} × EC0∈{FF,7F,80}`）：仅 bits 无 bit1/bit3 的 12 组发一次 `(0xD1,9,0xFFFFFFFB)` 并到达 `0x81874`（入口 `r4=0`，经延迟槽 `0x81EDE`），其中 arg=1 的 6 组清 `[0x3F0EC]` bit7、arg=2 的 6 组保持；门挡的 12 组停在 `0x81EE4` 前，不发系统调用、不进入 `0x81874`，0 失配。

## 4. 真实 QEMU 动态（D1–D3，PASS，9 PASS / 0 FAIL）

在既有默认关 CF/CIS22/TIMER 模型组合的真实 A+B 双进程桥上零注入只读观测（A reglog `0x82632/0x81EB4/0x81874` + `stw [0x3F8CC]`；B reglog `0x12ECE2/0x12F15A/0x17B15A` + `stw [0x9F58D09B]`；HMP 前后快照）：

- **D1 桥与零回归**：`phase=spi`、`b_count=987`、`spi_xfers_n=603`、`error=None`、`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=356/wall_after_boot=0.809s`）、`hijack tries=1/prev_state=0x100004`、`passive wall_s=20.830`（post-wake loop 20.578s）；MOSI 应答含 `0e03400000ae`，B 末态 `D44B..D44E=40 00 00 40`、`mode=2`、`t7_state=0x100004`、`done=0`，`0x17B15A` 命中 1 次；`stw [0x3F8CC]` 仅 `PC=0x80518 size=4 old=new=0` 一行，`stw [0x9F58D09B]` 仅 `PC=0x40384 size=4 old=new=0` 一行。
- **D2 观测命中与字节值（本轮核心结论）**：
  - A 侧 `0x82632` **0 次**、`0x81EB4` **0 次**、`0x81874` **0 次**；
  - B 侧 `0x12ECE2`（cmd 0x31 回调）**0 次**、`0x12F15A`（cmd 0x32 回调）**0 次**、`0x17B15A` 1 次；
  - HMP settle/末态：A `[0x41CA3]=00/00`、`[0x3FA94..0x3FA96]=00 00 00/00 00 00`、`[0x3F8CC]=00/00`、`[0x3F0EA]=00/30`、`[0x3F0EC]=00/00`；B `[0x9F58D09B]=00/00`、`[0x9F58D08F]=00/00`、`[0x9F58D098..0x9F58D09C]=0000000000/0000000000`、`[0x9F58D44B..4E]=00000000/40000040`；
  - `0x81874` 的 0 次命中与静态仅 `0x81EB4`/`0x81C52` 两个调用点相容，无集合外调用。
- **D3 动态反事实核对**：A/B 两侧 cmd 0x31 字节在 settle/末态均为 `00`，bit7=0，按纯模型映射为 flag9 mask=4；反事实置 bit7=1 得 mask=8（改变输出）；`0x82632` 与 `0x81874` 均 0 命中，说明当前窗口下 cmd 0x31 帧未到达两侧执行点，而不是 `0x82632` 分支已执行后被门挡。

## 5. 边界与下一步

- 静态扫描是字面量/对齐 raw 指针/直接 rel12 调用窗口，不证明运行期计算跳转或外部 DMA 不可能触达；`0x82632` 的唯一注册点 `0xAD16E` 位于 `[0x3F15C]` handler 表初始化段，其上游仍由 `[0x41A5E]` cmd 选择器驱动（R298/R299），而 `[0x41A5E]` 的自然索引来源尚未闭合。
- 真实桥只读窗口采用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 纯函数入口跳板（显式替身），**不是**无模型默认自然启动；本轮观测到两侧 cmd 0x31 字节为 0、`0x82632`/`0x12ECE2`/`0x12F15A` 全 0 命中，不宣称 cmd 0x31 已自然发送或 A↔B IPC 自然打通。
- 下一步：追 B 侧谁发送 cmd 0x31（及其对 `[0x9F58D09B]` bit7 的写入/接收路径），以及 A 侧 `0xAD16E` 所在分发器上游/`[0x41A5E]` 自然索引；旁路候选为 §一.2 按键事件环与 §一.3 辅助 DMA 剩余开放项。
- 本轮为 Round 300（10 的倍数），已完成全项目文档大整理与精简，详见 `docs/DOCUMENTATION_GUIDE.md` 本轮整理段与 `docs/progress-log.md`。

复现：`python3 qemu-fr/tools/probe_r300_cmd31_flag9_cmd32_bridge_closure.py`（9 PASS / 0 FAIL）。
