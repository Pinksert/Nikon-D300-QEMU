# Round 308：B 侧 Task 2 `D08F` 消费门（`0x120170`）与 slot 0x31 启动闭环

- **轮次**：Round 308（2027-01-01）
- **主线**：`KNOWN_ISSUES.md` §一.1 P1 A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链
- **范围**：纯只读取证；零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入
- **探针**：`qemu-fr/tools/probe_r308_b_task2_d08f_gate_slot31_start_closure.py`（**12 PASS / 0 FAIL**）
- **机器产物**：`results/analysis/artifacts/r308_b_task2_d08f_gate_slot31_start_closure/r308_b_task2_d08f_gate_slot31_start_closure.json`

## 1. 选点与边界

承接 R302 留问“`D08F` 在 Task 2 `0x120170` 分支与 `0x120184` 的消费语义”，以及 R301 已定位的两处 slot 0x31 入队点（路径 A `0x1202E0` / 路径 B `0x120350`），本轮闭合 Task 2 循环头 `0x120160` 对 `[0x9F58D08F]` 的消费门及其到两处入队点的路由，并给出“从自然零态出发是否存在自主 starter”的结论。

动态 D1–D3 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 纯函数入口跳板（显式替身），不是无模型自然启动或自然双固件联通的声明。静态为直接 `ldi`、对齐 raw 指针与指令锚点窗口，不排除运行期计算跳转、寄存器间接或外部 DMA。

## 2. 静态闭包（S1–S2 PASS）

- **S1（消费门与分支锚点）**：全 B ROM 直接 `ldi:32 #0x9F58D08F` 精确 19 条、raw BE 19（均 `ldi+2`）/LE 0；Task 2 区间 `0x1200AC..0x120472` 内唯一 D08F 引用为 `0x120170 ldi -> 0x120176 ldub -> 0x120178 cmp #0 -> 0x12017A bne ->0x120184`；为零则 `0x12017C ldi 0x120302` / `0x120182 jmp r12` 直接进入 `0x120302` 顶部旁路。34 个指令锚点缺 0；`0x120304 bne ->0x1203AC`、`0x120324 beq:d ->0x1203AC` 均指向 `wai_flg(3,0x200000)` 门；Task 2 内 `ldi:8 #0x31,r4` 仅两处且精确为 `0x1202E0`、`0x120350`。
- **S2（上游置位/清位与表项复核）**：cmd32 回调 `0x12F15A` 在 `D098 bit7=1` 且 `D873 bit4=0` 的上升沿经 `0x12F180 stb` 写 `D08F=1`，并恒发 `set_flg(3,0x200000)`；cmd31 回调 `0x12ECE2` 仅 `D09B bit7=1` 时经 `0x12ECF4 stb` 清 `D08F=0`，并恒发 `set_flg(3,0x400000)`。表项 `0x1BC330={0x9F58D09B,1,1,0x12ECE2}`、`0x1BC340={0x9F58D098,3,0,0x12F15A}`；回调 25 锚点缺 0、分支目标一致。

## 3. 纯函数与真实 ROM Oracle（P1、O1–O6 PASS）

- **P1（Task 2 循环头路由模型）**：`outcome_task2_head(d08f,d09b,d098)` 对 8 组位级输入全匹配：
  - `D08F!=0 && D09B.bit7=0` → `enqueue_A`（进入 `0x120184` 块，`0x1202C6` 置 D09B bit7，经 `0x1202E0` 入队 slot 0x31，等 `flag3 0x400000`）；
  - `D08F=0 && D098.bit7=0 && D09B.bit7=1` → `enqueue_B`（经 `0x120302` 旁路，`0x120322` 清 D09B bit7，经 `0x120350` 入队 slot 0x31，等 `flag3 0x400000`）；
  - 其余全部 `wait_21`（`0x1203AC..0x1203BE wai_flg(3,0x200000)`）。
  代表字节空间（`d08f∈{00,01,5A,FF}×d09b 0..255×d098 0..255`）262144 组计数：`enqueue_A=98304`、`enqueue_B=16384`、`wait_21=147456`，与解析期望一致；零态 `(D08F=0,D09B.bit7=0)` 对全部 256 个 D098 恒 `wait_21`。启动轨迹：无外部 cmd32 → 0 次 slot0x31；有 cmd32 rise 且 `D098.bit7` 保持 1 → 1 次（路径 A）；若 `D098.bit7` 在下一轮前清 0 → 额外 1 次（路径 B），共 2 次。6 组反事实均非恒真。
- **O1（零态 10 组）**：起步 `0x120160`、`D08F=0`、`D09B∈{00,7F}`、`D098∈{00,01,7F,80,FF}`，全部零入队、零 `0x1202C6` 命中、不命中 `0x120184`，路径含 `0x120170→0x120302→0x1203AC→0x1203BE`，末次 SVC 为 `(0xD2,r4=-4,r5=3,r6=0x200000)`，D09B/D098 保持不变。
- **O2（路径 A 12 组）**：`D08F=1`、`D09B∈{00,15,7F}`、`D098∈{00,01,02,7F}`，全部经 `0x120184→0x1202C6` 置 D09B bit7，`0x12E6F8` 入队参数恒为 `0x31` 恰 1 次，D09B 输出=原值|`0x80`，停 `0x1202F6`，末 SVC 为 `(0xD2,r4=-4,r5=3,r6=0x400000)`。
- **O3（路径 B 9 组）**：`D08F=0`、`D09B∈{80,95,FF}`、`D098∈{00,01,7F}`，全部经 `0x120302→0x120322→0x120336 bandh` 清 D09B bit7，`0x12E6F8` 入队参数恒为 `0x31` 恰 1 次，D09B 输出=原值&`0x7F`，停 `0x120366`，末 SVC 为 `(0xD2,r4=-4,r5=3,r6=0x400000)`。
- **O4（4 组）**：`D08F=0` 且 `D098.bit7=1` → 在 `0x120304 bne ->0x1203AC` 直接等 flag3 bit21，绕过 `0x120322` D09B 门，零入队、D09B 不变。
- **O5（4 组）**：`D08F=1` 且 `D09B.bit7=1` → 经 `0x120184→0x1201A0 btsth #8,r11` 非零→`0x1201AA jmp 0x1203AC` 等 flag3 bit21，零入队、D09B 不变。
- **O6（D08E 侧支 4 组）**：`D08F=0` 且 D09B.bit7=0 时，仅 `D08E!=0 && D098.bit0=0` 清 D08E=0 并 `set_flg(6,0x320)`；仍无法入队 slot 0x31。

## 4. 真实 A+B 动态（D1–D3 PASS）

- **D1（零回归）**：桥 `phase=spi`、`b_count=985`、`spi_xfers_n=603`、`error=None`、`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=353/wall_after_boot=0.808s`）、`hijack tries=1/prev_state=0x100004`；应答含 `0e03400000ae`、B `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`。A reglog `0x82632/0x81EB4/0x81874=0/0/0`；HMP settle/末态 A `[0x41CA3]=00/00`、`[0x3F8CC]=00/00`、`[0x3F0EA]=30/30`、`[0x3F0EC]=00/00`；B `[0x9F58D098]=00/00`、`[0x9F58D08F]=00/00`、`[0x9F58D09B]=00/00`、`[0x9F58D08E]=00/00`、`[0x9F58D873]=C4/C4`。
- **D2（消费门只读观测）**：B reglog `0x120170`（读 D08F 门）1 次、`0x120302`（D08F=0 旁路目标）1 次、`0x1203BE`（`wai_flg(3,0x200000)`）1 次；A `0x82632/0x81EB4/0x81874=0/0/0`；HMP settle/末态 B `[D08F]=00/00`、`[D09B]=00/00`、`[D098]=00/00`、`[D08E]=00/00`。B `stw` 命中 D09B 窗口 1 条且仅为启动 `0x40384 addr=0x9F58D098 size=4 old=new=0`，无 Task 2 写点（`0x1202C6/0x120336` 0 次）。
- **D3（非恒真回灌）**：当前末态 `D08F=00、D09B=00、D098=00` 回灌纯模型得 `wait_21`，与动态 `0x120170→0x120302→0x1203BE` 一致；反事实 D08F=1 → `enqueue_A`、D09B.bit7=1（D08F=0/D098.bit7=0）→ `enqueue_B`，均改变结果。

## 5. 结论与下一步

两处 slot 0x31 入队点的共同上游是“`D08F!=0` 或 `D09B.bit7=1`”。`D08F` 唯一置位者是 cmd32 回调 `0x12F180`（需 `D098.bit7=1` 的上升沿），`D09B.bit7` 唯一置位者是路径 A 内的 `0x1202C6`；因此从自然零态 `(D08F=0, D09B.bit7=0)` 出发，Task 2 自身无法启动 slot 0x31 生产，必须先由外部 cmd32 接收把 D08F 置 1（或把 D09B.bit7 预置 1）。当前无外部 cmd32 到达时，Task 2 循环停在 `0x1203BE wai_flg(3,0x200000)`，与 R271/R301/R302 观测一致。

P1 §一.1 仍 `[OPEN]`；本轮不宣称 cmd0x31/0x32 自然发送或 A↔B IPC 自然打通。下一步：追外部 cmd32 接收的上游——B 侧命令字节如何进入 `DA83` 并触发 dispatcher 选中表项 `0x1BC340`（protocol RX parser / A→B SPI 命令字节来源），或转 §一.2/§一.3。

## 6. 复现命令

```bash
python3 qemu-fr/tools/probe_r308_b_task2_d08f_gate_slot31_start_closure.py
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
python3 qemu-fr/tools/probe_acpu_uarts.py
python3 qemu-fr/tools/probe_r302_b_d08f_edge_latch_cmd32_cb.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py --max-active-kb 100
python3 qemu-fr/tools/check_upload_rules.py
```
