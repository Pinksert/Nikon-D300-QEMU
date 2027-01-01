# Round 302：B 侧 cmd 0x32 回调 `0x12F15A` 对 `[0x9F58D08F]` 的置位与 `[0x9F58D873]` bit4 边沿锁存

- **轮次**：Round 302（2027-01-01）
- **对应台账**：`KNOWN_ISSUES.md` §一.1（P1 A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链，仍 `[OPEN]`）
- **范围**：纯只读取证；零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入
- **探针**：`qemu-fr/tools/probe_r302_b_d08f_edge_latch_cmd32_cb.py`（9 PASS / 0 FAIL）
- **机器产物**：`results/analysis/artifacts/r302_b_d08f_edge_latch_cmd32_cb/r302_b_d08f_edge_latch_cmd32_cb.json`

## 选点与结论

R301 已确认 B 侧 cmd 0x31 完成回调 `0x12ECE2` 在 `[0x9F58D09B]` bit7=1 时把 `[0x9F58D08F]` 清 0，但当场留下的开放问题是“谁把 `[0x9F58D08F]` 置 1”。本轮沿 `[0x9F58D08F]` 的 19 条直接引用反向追踪，闭合了 cmd 0x32 回调 `0x12F15A`：

1. `[0x9F58D08F]` 在 B ROM 中只有两个写点，均为单字节 `stb`：
   - `0x12F180 stb r12,r0`：在 cmd 0x32 回调 `0x12F15A` 内写 **1**（前置 `0x12F178 ldi:8 #0x1,r0`、`0x12F17A ldi:32 #0x9F58D08F,r12`）。
   - `0x12ECF4 stb r12,r0`：在 cmd 0x31 回调 `0x12ECE2` 内写 **0**（前置 `0x12ECEC ldi:8 #0x0,r0`、`0x12ECEE ldi:32 #0x9F58D08F,r12`）。
   - 其余 17 条 `ldi:32 #0x9F58D08F` 站点后接的全部是 `ldub` 只读。
2. `0x12F15A` 是 cmd 0x32 描述符表项 `0x1BC340 = {0x9F58D098, 3, 0, 0x12F15A}` 的回调字段（`0x1BC34C` 原始 BE 指针唯一命中）：它比较 `[0x9F58D098]` bit7 与 `[0x9F58D873]` bit4（`lsr #0x7` 与 `lsl2 #0xB`/`lsr2 #0xF` 后 `cmp`）：
   - **相等**：`0x12F172 beq → 0x12F19C`，跳过边沿处理，只发 `set_flg(3,0x200000)`（`svc #0xD0`，解锁等待 `flag3 bit21` 的 Task 2 `0x1203BE`）。
   - **上升沿**（D098 bit7=1、latch bit4=0）：`0x12F174 btsth #0x8,r6` 非零 → `0x12F180 stb` 写 `[0x9F58D08F]=1` → `0x12F196 borh #0x1,r7`（掩码 0x10）置 `[0x9F58D873]` bit4 → 汇合 `0x12F19C` 发 `set_flg(3,0x200000)`；此路径不发 `set_flg(1,0x10000)`。
   - **下降沿**（D098 bit7=0、latch bit4=1）：`0x12F176 beq → 0x12F184`，在 `0x12F184..0x12F18E` 发 `set_flg(1,0x10000)`（`svc #0xD0`，r4=1/r5=0x10000），`0x12F19A bandh #0xE,r7`（掩码 0xEF）清 `[0x9F58D873]` bit4，保留 `[0x9F58D08F]` 原值，随后同样发 `set_flg(3,0x200000)`。
3. `[0x9F58D873]` 的 11 条直接 `ldi` 站点中，直接按字节访问的 5 个函数分别只操作 bit3/4/5/6/7；bit4 的写点仅 `0x12F196`（置位）与 `0x12F19A`（清位），均落在 `0x12F15A` 内；其余 6 条经 `r13=1/2/3` 偏移访问 D874/D875/D876。因此 D873 bit4 就是 cmd 0x32 的 `D098 bit7` 边沿锁存。
4. 双边握手：cmd 0x32 上升沿把 `[0x9F58D08F]` 置 1，cmd 0x31 完成回调 `0x12ECE2` 在 `D09B bit7=1` 时把它清 0；同一 D098 保持高电平时回调重复触发不会再次产生上升沿（需先下降沿清 latch，再上升沿），故 D08F 不会在未经历一次下降沿的情况下被重复置 1。

## 静态闭包（S1–S3 PASS）

| 项 | 结果 |
| --- | --- |
| `0x9F58D08F` 原始指针 | 对齐 BE `ldi` 立即数 19 处；原始 BE 字节串 19 处；LE 0 处 |
| `0x9F58D08F` 写点 | `0x12F180 stb`（写 1）、`0x12ECF4 stb`（写 0）；唯一两个写点 |
| `0x9F58D08F` 读点 | 17 处 `ldub`：`0x120170, 0x120778, 0x12247E, 0x138700, 0x138872, 0x1389EE, 0x16C374, 0x17530C, 0x196258, 0x1986C8, 0x198E9C, 0x198ED2, 0x198F74, 0x19A082, 0x19A1A4, 0x19A252, 0x19B9EC` |
| 邻接基址 | D08C 1 处、D08D 2 处、D08E 7 处（均为直接 `ldub` 或独立写 D08D）、D090 2 处（均在数据表 `0x1BC3D0`/`0x1CAA1C`）、D091 1 处；无基址+偏移落入 D08F |
| 表项 | `0x1BC330 = {0x9F58D09B,1,1,0x12ECE2}`；`0x1BC340 = {0x9F58D098,3,0,0x12F15A}` |
| `0x12F15A` 指针 | 原始 BE 仅 `0x1BC34C`（表项回调字段），LE 0 |
| `0x12F15A` 锚点 | 25 个指令锚点全部匹配；`0x12F172/0x12F176/0x12F194` 分支目标分别为 `0x12F19C/0x12F184/0x12F19A` |
| `0x12F15A` 语义 | 比较 `D098>>7` 与 `D873 bit4`；相等跳过；bit7=1 置 D08F=1 并置 latch；bit7=0 发 `set_flg(1,0x10000)` 并清 latch；末尾恒发 `set_flg(3,0x200000)` |
| `0x12ECE2` 语义 | 仅 `D09B bit7=1` 时经 `0x12ECF4` 清 D08F=0；三路径恒发 `set_flg(3,0x400000)` 后 `ret` |
| D873 写者分类 | 直接字节访问：bit3 `0x12E8E4`、bit4 `0x12F15A`、bit5 `0x12ED1A`、bit6 `0x12E75A`、bit7 `0x12E7D6`；其余 6 条（`0x12E80C/0x12ECA6/0x12EF98/0x12F1B2/0x12F2C4/0x12F410`）经 offset 访问 D874/D875/D876 |

注：本轮把 `0x12F15A` 的两处边沿行为归因为 `D08F` 的置位/保留路径，并在 S1 中把 `0x12ECF4` 与 `0x12F180` 的角色写死；R301 已确认的 `0x12ECE2` 清零行为在本轮 S3/O2 中被再次核对。

## 纯函数与真实 ROM Oracle（P1、O1–O2 PASS）

- **P1 纯函数**：枚举全部 65536 组 `(D098, D873)`（D08F 取 0xA5/0x5A 交替），分布 `equal=32768 / rise=16384 / fall=16384`；其它位保持、D873 bit4 最终恒等于 D098 bit7、仅在上升沿把 D08F 置 1、仅下降沿发 `set_flg(1,0x10000)`。生命周期序列 `rise → repeat → cmd31 clear → repeat(无第二次上升沿) → fall → rise` 验证通过；六组反事实全部改变输出（错用 bit3、上升沿不更新 latch、下降沿误清 D08F、下降沿漏 flag1、cmd31 恒清变体、相等时漏 flag3）。
- **O1 真实 ROM `0x12F15A` 32 组**：`D098∈{0x00,0x7F,0x80,0xFF} × D873∈{0x00,0x0F,0x10,0xEF} × D08F∈{0x00,0x5A}`，0 失配；分布 equal/rise/fall=16/12/4，全部停在 `0x12F1AA`；上升沿路径含 `0x12F180/0x12F196`，下降沿含 `0x12F19A` 且先发 `set_flg(1,0x10000)`，相等仅发 `set_flg(3,0x200000)`，D098 只读。
- **O2 真实 ROM `0x12ECE2` 12 组**：`D09B∈{0x00,0x7F,0x80,0xFF} × D08F∈{0x00,0x5A,0xFF}`，0 失配；仅 D09B bit7=1 经 `0x12ECF4` 清 0，D09B 只读，全部发 `set_flg(3,0x400000)` 并停 `0x12ED04`。

## 真实 A+B 桥只读观测（D1–D3 PASS）

沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 纯函数入口跳板（显式替身，零 RAM/flag/IRQ/帧注入）：

- **D1 零回归**：`phase=spi / b_count=987 / spi_xfers_n=603 / error=None`；settle `fs=3 / d442=0xE0 / f7=0x50000026 / tick=354 / wall_after_boot_s=0.809`；`hijack tries=1 / prev_state=0x100004`；应答帧含 `0e03400000ae`；B 末态 `D44B..D44E=40000040 / mode=2 / t7_state=0x100004 / done=0`；passive `wall_s=25.009`、`postwake_loop_seen_s=None`（本轮 B reglog 未含 `0x17B15A`，故 passive 跑满 max_wait，不宣称观测到 postwake 循环）。
- **D2 回调/写点命中与字节**：B reglog `0x12F15A/0x12F180/0x12ECF4 = 0/0/0`；A reglog `0x82632/0x81EB4/0x81874 = 0/0/0`；HMP settle/末态 B `[0x9F58D098]=00/00`、`[0x9F58D08F]=00/00`、`[0x9F58D873]=00/0xC4`（bit4=0/0，其它位由其它 handler 改写）、`[0x9F58D09B]=00/00`；B `stw` 命中 D08F 重叠窗口 1 条（`PC=0x40384, addr=0x9F58D08C, size=4, old=new=0`），为启动清零；A `stw [0x3F8CC]` 仅 `PC=0x80518 old=new=0`。零命中时 D098/D08F/D873.bit4/D09B 保持不变，与静态闭包一致。
- **D3 非恒真核对**：当前窗口 `D098=00`（bit7=0）、`D08F=00`、`D873=0xC4`（bit4=0），三项回调/置位/清位均 0 命中；纯模型五组反事实全为真；当前状态回灌模型得 `edge=equal / D08F=0 / latch=0`。

## 边界与下一步

- 静态结论为直接 `ldi:32` 立即数、对齐 raw 指针与 25 个指令锚点窗口，不排除计算跳转、寄存器间接寻址、外部 DMA 或动态生成代码写入；未反编译的指令解码分支不构成本轮结论。
- 动态 D1–D3 只证明既有默认关模型组合 + B tid7 跳板窗口内的只读观测：当前窗口 `D098=00`、三个回调 PC 与两个 D08F 写点均 0 命中，因此本轮**不宣称** cmd 0x32 回调自然触发、D08F 自然置位或 A↔B 自然 IPC 已打通；`KNOWN_ISSUES.md` §一.1 仍 `[OPEN]`。
- 下一轮可继续追：`[0x9F58D098]` 的 3 字节窗口/bit7 自然写入者（接收路径或 RAM 初始化之后的 DMA/IPC 搬入），`D08F` 在 Task 2 `0x120170` 分支与 `0x120184` 的消费语义，或 A 侧 `[0x41A5E]`/`0xAD16E` 上游；若这些子项暂缺自然源，则转 `KNOWN_ISSUES.md` §一.2 按键事件环或 §一.3 aux DMA 的可落地子项。

## 验证与交付

- `probe_r302_b_d08f_edge_latch_cmd32_cb.py`：**9 PASS / 0 FAIL**，结果写入上述 artifact JSON。
- 本轮未改 C/H、未新增 env，无需重新构建 QEMU；快速验证沿用既有 `wsl_build.sh` 与 `d300_ab_bridge.py --spi-selftest 30/30`、`--spi-duplex PASS`、`probe_acpu_uarts.py 7/7`、既有探针复跑与文档审计（见 `docs/progress-log.md` Round 302 记录）。
- 文档同步：`README.md`、`README.en.md`、`KNOWN_ISSUES.md`、`docs/progress-log.md`、`docs/README.md`、`docs/DOCUMENTATION_GUIDE.md`、`results/analysis/README.md`，并按 12 轮窗口把 R290 逐字归档到 `docs/archive/progress-log-r290.md`、`docs/archive/known-issues-p1-chain-detail-r290.md`、`results/analysis/round-index-r290.md`（下一节点 Round 310 做全量文档大整理）。
