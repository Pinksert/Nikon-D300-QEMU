# Round 311：Task 1 门 `0x81366`→`0x81BF4/0x81C36`→`0x81874(1)`→`0xA142C(r4=1)`→`0xA14CC` 的 cmd0x32 位图位生产分支闭包

- **轮次**：Round 311（2027-01-02）
- **主线**：`KNOWN_ISSUES.md` §一.1 P1 A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链
- **范围**：纯只读取证；零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入
- **探针**：`qemu-fr/tools/probe_r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure.py`（**10 PASS / 0 FAIL**）
- **机器产物**：`results/analysis/artifacts/r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure/r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure.json`

## 1. 选点与边界

承接 R310 留问“自然窗口为何不产生 cmd0x32 选择器 / A 响应缓冲 `0x32`”，本轮回到更上游的 A 侧 Task 1 门与 `[0x3F8CC]` bit2（cmd0x32 位图位）生产分支：`0x81366 btstl #4,[0x3F0EB]` 如何决定是否进入 `0x81A2C(r8=1)→0x81388 call 0x81B2A→0x81B4A call 0x81BF4`，以及 `0x81BF4` 在 EA 位门与位图位门下如何经 `0x81C52→0x81874(1)→0xA142C(r4=1)→0xA14CC` 置位 `[0x3F8CC]` bit2。

动态 D1–D2 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 纯函数入口跳板（显式替身），零注入；不是无模型自然启动或自然双固件联通的声明。静态为直接 `ldi`、对齐 raw 指针与锚点窗口，不排除运行期计算跳转、寄存器间接或外部 DMA。真实 ROM Oracle 在只读 Oracle `fr_emu` 中执行 A 固件函数。

## 2. 静态闭包（S1–S3 PASS）

- **S1（Task 1 门 `0x81366`）**：`0x81342 ldi #0x3F0EA,r9`；`0x81362 mov r9,r0`、`0x81364 add #1,r0` 得 `r0=0x3F0EB`；`0x81366 btstl #4,r0` 测 `[0x3F0EB]` bit2（`0x04`），`0x81368 bne→0x81374`。置位路径 `0x81374 call:d→0x81A2C`，延迟槽 `0x81376 ldi #1,r8`；`0x81378 cmp #1,r8`、`0x8137A bne→0x813D6`；`0x81388 call→0x81B2A`、`0x8138E beq→0x81388`。清零路径 `0x8136A call→0x818C4`、`0x8136C call→0x8199A`、`0x8136E call:d→0x819EA`（延迟槽 `0x81370 ldi #0,r4`）、`0x81372 bra→0x81378`、`0x8137A bne→0x813D6`。27 项锚点/分支目标全中；无 `0x3F0EB` 32 位指针字面量；`0x81B2A` 直接调用点含 `0x81388`。
- **S2（`0x81BF4` EA/位图门）**：`0x81BFA ldi #0x3F0EA,r8`、`0x81BFE ldi #0x3F7B5,r9`；入口 `0x81C02..0x81C0C` 发 `clr_flg(9,0xEC)`（D1 id9）。`0x81C0E btstl #2,r8`（EA bit1）与 `0x81C12 btstl #8,r8`（EA bit3）任一命中 `bne→0x81C58`；否则 `0x81C16 bra→0x81C36`。`0x81C36 ldi #0x3F8CC,r0`、`0x81C3A btstl #4,r0`（bit2）、`0x81C3C bne:d→0x81C18`（延迟槽 `0x81C3E ldi #1,r4`）。清零落入 `0x81C3E ldi #1,r4`、`0x81C40 ldi #0x6DDD,r5`、`0x81C44 call→0x81BDE`、清 flag9 `0xF7`（D1 id9），随后 `0x81C52 call:d→0x81874`，延迟槽 `0x81C54 ldi #1,r4`；`0x81C56 bra→0x81C5E`。旁路 `0x81C58 ldi #1,r4`、`0x81C5A call:d→0x81BDE`。32 项锚点/目标全中；全 A ROM 直接调用 `0x81874` 仅 `0x81C52` 与 `0x81EDC`（后者为 R300 的 arg=0 路径）。
- **S3（`0x81874`→`0x81858`/EA bit6/`0xA142C`→`0xA14CC` 与 cmd0x32 回调）**：`0x81874` `0x81888 ldi #1,r4`、`0x8188A ldi #0x19,r5`、`0x8188C ldi #0x82320,r6`、`0x81890 call→0x81858`；`0x81892 ldi #0x3F0EA,r0`、`0x81896 ldi #1,r13`、`0x81898 and r8,r13`、`0x8189A beq→0x818A0`；非零 fallthrough `0x8189C borh #4,r0`（置 `[0x3F0EA]` bit6）再 `0x8189E bra→0x818A2`；零路径 `0x818A0 bandh #0xB,r0` 清 bit6。`0x818A2 ldi #0xA142C,r12`、`0x818A6 call:d r12`，延迟槽 `0x818A8 ldi #1,r4`；返回后 `0x818B0 ldi #9,r5`、`0x818B2 ldi #0x60,r6`、`0x818B4 ldi #2,r7`、`0x818B8 int #0x40`、`0x818C0 ret:d`。`0xA1430 btstl #4,[0x3F8CC]`、`0xA1494 cmp #0,r4`、`0xA1496 bne→0xA14C8`、`0xA14C8 ldi #0x3F8CC,r0`、`0xA14CC borl #4,[0x3F8CC]`、`0xA14CE ldi #0x3F252,r0`、`0xA14D2 borl #4,[0x3F252]`、`0xA14D4 ret`；`0xA14CC` 无 32 位 raw 指针。cmd0x32 描述符 `0xE6908+0x32*12` 的 `+3` k=6；`0xAD176 ldi:20 #0x82650`；回调 `0x82650` 于 `0x8265A call:d→0x81858(0,0,0)`、`0x82662 ldi #0x20,r5`、`0x82666 int`（`set_flg(9,0x20)`）。55 项锚点/目标全中。

## 3. 纯模型与反事实（P1–P3 PASS）

- **P1（Task 1 门路由）**：`task1_gate_route(eb,arg)` 512 组 `(eb,arg)` 全一致（0 bad）：`arg!=0` 直接去 `0x81378`；`arg=0` 时 `[0x3F0EB]` bit2 清零 128 组走 `0x818C4/0x8199A/0x819EA→0x813D6` 退出，置位 128 组走 `0x81A2C(r8=1)→0x81388→0x81B2A→0x81BF4`。4 项反事实（错掩码 0x08、arg=1、清零路径、置位≠清零）全非恒真。
- **P2（`0x81BF4` 生产分支）**：`producer_branch_model(ea,bitmap)` 穷举 `256×256=65536` 组：EA bit1/bit3 任一置位旁路 `0x81C58` 共 49152 组；EA 清零且 bitmap bit2 已置位回 `0x81C18` 共 8192 组；EA 清零且 bit2 清零落入 `0x81C52→0x81874` 并置 bit2 共 8192 组（合计 65536、0 bad）。5 项反事实（bit2 清/置、EA bit1、bitmap bit3 错掩码、EA bit3 旁路、错 EA 掩码）全非恒真。
- **P3（`0x81874(arg)`→`0xA142C` 参数/门控）**：`arg×gate×payload=8` 组全一致：`0x818A6 call:d r12` 的延迟槽 `0x818A8 ldi #1,r4` 恒传 `r4=1`，与 `0x81874` 入参无关；`arg&1` 只决定 `[0x3F0EA]` bit6 为 0x30 清零或 0x70 置位；`gate bit2` 已置位时早退 `0xA14D6`，不写 `0xA14CC` 也不置 `[0x3F252]` bit2；`gate=0` 且 `r4=1` 恒置 `[0x3F8CC]`/`[0x3F252]` bit2。4 项反事实（漏传延迟槽 r4=1 在 arg=0/等载荷时退化为不置位、r4=0 等/异载荷分叉、已置位早退、EA bit6 两分支）全非恒真。

## 4. 真实 A ROM Oracle（O1–O2 PASS）

- **O1（`0x81BF4` 全函数 8 组）**：EA∈{0x30,0x32,0x38,0x3A} × gate∈{0,4}。EA 带 bit1/bit3 的 6 组全部停 `0x81C5E`，路径含 `0x81C58→0x81C5A→0x81BDE`，不含 `0x81C36/0x81C3A/0x81C52/0x81874/0xA142C/0xA14CC`，bitmap 保持、EA 不变、`[0x3F40D]=0x08`，SVC 仅入口 `0x81C0C D1 id9 0xEC`。EA=0x30 且 gate=4 的 1 组停 `0x81C18`，路径含 `0x81C36→0x81C3A→0x81C3C→0x81C3E→0x81C18`，不含 `0x81C52/0x81874/0xA142C/0xA14CC/0x81C58`，bitmap=4、f252=0、EA=0x30、f40d=0，SVC 仅入口 1 次。EA=0x30 且 gate=0 的 1 组停 `0x81C5E`，路径含 `0x81C52→0x81874→0x818A8→0xA142C→0xA14CC→0x81C56`，延迟槽 `0x818A8` 位于 `0xA142C` 前，末态 bitmap=4、`[0x3F252]=4`、EA=0x70、`[0x3F40D]=0x0C`；SVC 依次为 `0x81C0C D1 id9 0xEC` → `0x81C50 D1 id9 0xF7` → `0x81886 D1 id9 0x9F` → `0x818B8 D2 id9 0x60`。8 组与纯模型 8/8 一致、0 失配。
- **O2（`0x81874` 8 次）**：(a) 停 `0x818C0` 4 组（arg∈{0,1}×gate∈{0,4}）均含 `0x818A8/0xA142C`，EA bit6 按 arg 为 0x70/0x30、`[0x3F40D]=0x04`；gate=0 含 `0xA14CC` 且 bitmap=4/f252=4；gate=4 不含 `0xA14CC` 且 bitmap=4/f252=0；SVC 恰为 D1 id9 0x9F 与 D2 id9 0x60。(b) 停 `0xA142C` 4 组（arg×gate）：到达前一步恒为 `0x818A8` 延迟槽且 `r4=1`；arg=1 路径含 `0x8189C borh` 不含 `0x818A0 bandh`，arg=0 反之。0 失配；反事实：漏传延迟槽 r4=1 时 arg=0/等载荷不置 bit2，而真实 Oracle `r4=1`。

## 5. 真实 A+B 动态（D1–D2 PASS）

沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板只读窗口（非自然打通声明）：

- **D1（Task 1 门默认路径）**：reglog `0x81366` **1 次**、`0x813D6` **1 次**、`0x81A2C` **0 次**：`0x81366` 命中后执行清零分支并在 `0x813D6` 退出，未进入置位替代路径 `0x81A2C`。HMP `[0x3F0EB]` settle=`0x68`/end=`0x63`，两者 bit2 均 0；STW `0x3F0EB` 命中 10 条，但 settle/end 位 2 保持 0。桥 `phase=spi`、`settle.ok=True`、A TX 407 字节 / B RX 407 字节。反事实：错掩码或 `arg=1` 路由不同。
- **D2（位图生产者入口）**：同一窗口下 reglog `0x81C36` **0 次**、`0x81C52` **0 次**、`0x82650` **0 次**；HMP `[0x3F8CC]` settle=`0x00`/end=`0x00`，bit2 均 0；STW `0x3F8CC` 仅 1 条启动零写（`old=new=0`）。桥 `phase=spi`、`settle.ok=True`、`b_count=785`、`spi_xfers_n=405`、`hijack tries=1`、`fs=3/d442=0xE0/f7=0x50000026/tick=353`、A TX 407 / B RX 407。反事实：同一 EA=0x30/bitmap=0 若到达 `0x81C52`，纯模型会置 bit2=4 且 A142C r4=1 与 r4=0 结果分化，与实际 0 不同。

## 6. 结论与下一步

本轮闭合了 A 侧 cmd0x32 位图位的**生产分支本身**：`0x81BF4` 的 EA 位门（bit1/bit3）与位图位门（bit2）三路语义、`0x81C52 call:d 0x81874` 的延迟槽 `r4=1`、`0x818A8 ldi #1,r4` 向 `0xA142C` 恒传 `r4=1`，以及 `0xA142C(r4=1)` 在 gate=0 时经 `0xA14CC` 无条件置 `[0x3F8CC]`/`[0x3F252]` bit2 均获 ROM Oracle 直接确认；自然默认窗口真正缺位在更上游的 Task 1 门：`0x81366` 只执行 1 次，因 `[0x3F0EB]` bit2=0 走 `0x818C4/0x8199A/0x819EA→0x813D6` 退出，从未到达 `0x81A2C→0x81388→0x81B2A→0x81BF4→0x81C52`，故 `[0x3F8CC]` bit2 保持 0、cmd0x32 回调 `0x82650` 未触发。

P1 §一.1 仍 `[OPEN]`；本轮不宣称自然发送、自然启动或 A↔B 双固件自然打通。下一步：追 `[0x3F0EB]` bit2 的自然写者（有效 UART1 帧门上游）或 Task 1 G6 `wai_flg(1,0x4000,2)` 自然源，或 §一.1 其他外部触发源、或转 §一.2/§一.3。

## 7. 复现命令

```bash
python3 qemu-fr/tools/probe_r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure.py
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
python3 qemu-fr/tools/probe_acpu_uarts.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py --max-active-kb 100
python3 qemu-fr/tools/check_upload_rules.py
```
