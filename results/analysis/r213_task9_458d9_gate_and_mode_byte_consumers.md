# Round 213：RealOS Task 9 `[0x458D9]` 五路门控与 `[0x3F4CA]` 外部模式字节消费者闭包

基线：`Pinksert/Nikon-D300-QEMU` main @ `2005efe`（Round 210 + 并发 R211）。
方法：`emu/fr_dis.py` / `probe_r129.load_sites` 全镜像静态解码 + 纯底座（无 g4b 合成注入）定向 `reglog` / `stw` / 只读 `splog`；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke、不臆断外部模式源、不宣称自然打通**。

探针：`qemu-fr/tools/probe_r213_task9_458d9_gate_closure.py` **12 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r213_task9_458d9_gate_closure/r213_task9_458d9_gate_closure.json`。

## 1. 选点与相对 R210 的增量

R210 证明 `0xAEBAA` 以 `idx=0x20-[0x3F4CA]` 查 32 项表 `0xE6CC8`，3 个 flag10 `0x4400` 等待者与 `0xB57F8` 间接 bit1 写者链均为表项，而 `[0x3F4CA]` 全镜像 0 处固件写入、纯底座恒 0。本轮追 `0xAEBAA` 的唯一引用，补上三项一手精度：

1. 定位 `0xAEBAA` 唯一立即数引用 `0xAD7AC` 位于 **RealOS Task 9 入口 `0xAD74E`**（任务描述表 `0xFE100`），解开「静态 0 处直接 call 而动态自然命中」的矛盾；
2. 精确解码 `0xAD74E` 对 `[0x458D9]` 的位合并公式与 `sel=[0x458D9]>>5` 五路分派，证明 `sel==3` 是 `0xAEBAA` 的另一道**独立必要门**；
3. 闭合 `[0x3F4CA]` 其余 6 处消费者的语义（服务参数、bit0、0..4 开关、函数参数、非零置位），纯底座 40 s × 2 全部 0 命中。

## 2. 静态闭合（S0–S5）

- **`[0x3F4CA]` 消费者**：全镜像 7 处 `ldi:20 #0x3F4CA`、10 处 `ldub` 读、0 处写：
  - `0x8A89E`：`r6 = (2 << 8) | mode` 经 `int #0x40`（r12=`0xD1`, r4=6）作服务参数；
  - `0x8AFE4`：`mode & 1` 位测试；
  - `0x8B03E`：按 `mode ∈ {0,1,2,3,4}` 五路写 `[0x3FCA2]`；
  - `0x8B0AC`：`r4 = mode` 传 `call:d 0x81302`；
  - `0x8B1A0`：`mode != 0` 置 `r4` bit3；
  - `0xAEBAA`：`idx=0x20-mode` 查 `0xE6CC8`（R210）。
- **Task 9 入口**：`0xAEBAA` 唯一立即数引用在 `0xAD7AC`；`0xAD74E` 0 处直接 `call`/相对分支，唯一原始 4 字节字 `00 AD 74 4E` 在 ROM `0xFE100`。任务描述表头 `0xFE00C=0x000C001C`（count=12、stride=`0x1C`、7 字/项），Task 9 记录 `0xFE0F0`：`w1=0x00090003`（tid=9、prio=3）、`w4=0x000AD74E`（入口）、`w5=0x00046B54`（栈块）。相邻 `0xAD74C ret` 有 10 处函数指针引用，作空回调桩。
- **`0xAD74E` 精确语义**（按 `insns-impl.c` `lsl2/lsr2` = `u4+16` 口径）：
  ```
  [0x458D9] = ([0x458D9] & 0xFFFFFF1F) | (((r4 >> 8) & 7) << 5)   @0xAD754..0xAD772
  [0x458D9] = ([0x458D9] & 0xE3) | ((r4 & 7) << 2)                 @0xAD774..0xAD78A
  call:d 0xAD7C0
  sel = [0x458D9] >> 5                                            @0xAD78E
  ```
  五路分派（分支目标用 `fr_dis.target_of` 校验）：`sel∈{0,1} → 0xADE7E`、`sel==2 → 0xB7F6E`、**`sel==3 → 0xAEBAA`**、`sel∈{4..7} → 0xAEE00`。
- **纯函数真值表（非恒真）**：8 个 `sel` 值仅 `sel==3` 通向 `0xAEBAA`；`r4=1, old=0 → [0x458D9]=0x4, sel=0 → 0xADE7E`。

## 3. 定向动态实测（`probe_r213_task9_458d9_gate_closure.py`：**12 PASS / 0 FAIL**）

底座：无 g4b 注入纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + A `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 2 + 5 s 默认关对照，全部 `phase=spi` / `error=None`，`b_count=395/331/175`，两组 40 s 均自然触发 FRT_BE vec `0x3E`。

| 运行 | reglog 命中 | stw 观察 |
|---|---|---|
| `r212_gate` | `0xAD74E`=1、`0xAD79E`=0、`0xAEBAA`=0 | `[0x458D9]` 值 `{0,1,4,0x10,0x11}`，`sel` 恒 `0`；`0xAD772` 写 `0→0`、`0xAD78A` 写 `0→4` |
| `r212_mode` | `0x8A89E`/`0x8B03E`/`0x8AFE4` = 0/0/0 | `[0x3F4C8..0x3F4CF]` 仅开机 `0x80518` 写 0，`[0x3F4CA]` 恒 0 |
| `r212_off`（5 s 全关） | `0xAD74E`=1、`0xAEBAA`=0、`0x8B03E`=0 | 同样 `sel` 恒 `0`、`0xAD78A` 写 `0→4` |

- **静态—动态逐位吻合**：`0xAD74E` 唯一自然命中的 `r4=1`，只读 `splog` 证 `[SP]=0`、`r15=0x46BA0`（用户栈区，非 `call` 返回帧），符合 RealOS 任务入口调度；按静态公式预测 `[0x458D9] 0→4`、`sel=0 → 0xADE7E`，与 `0xAD772`/`0xAD78A` 的动态 `stw` 及 `in_asm` TB `0xAD7A0` 完全一致。
- **`[0x3F4CA]` 与 `sel` 两道独立门**：纯底座中 `[0x3F4CA]=0`（R210 的 idx32 越界）**且** `sel=0`（未到 `0xAD7AC`）；故后续定位 `[0x3F4CA]` 真机写入源时，还必须同时解释 `[0x458D9].bits5..7` 何时为 `0b011`。

## 4. 结论、排除项与边界

1. `0xAD74E` 的静态「0 处直接调用」已由 RealOS 任务描述表 `0xFE100` 闭合，排除「该函数为死代码」的误判；`0xAEBAA` 仍是 `0xE6CC8` 模式表的唯一入口。
2. 新增必要门 `sel==3`（`[0x458D9].bits5..7 == 0b011`），与 `[0x3F4CA]∈[1,0x20]` 并列；纯底座两者皆不满足，5 s 默认关下 Task 9 入口仍自然运行一次而两门均未放行。
3. **边界**：`[0x3F4CA]` 与 `[0x458D9].bits5..7` 的真机写入源仍未证，不凭猜强置模式字节或伪造分派；底座含既有默认关诊断模型、非自然双机打通；未跑全量 `gate_all.sh`，P1 仍 OPEN。

## 5. 复现与产物

```bash
python3 -u qemu-fr/tools/probe_r213_task9_458d9_gate_closure.py
```

工件：`results/analysis/artifacts/r213_task9_458d9_gate_closure/r213_task9_458d9_gate_closure.json`。
