# Round 143（P1 §1）双固件联动补证：共享槽 `0x3F0E4` 的唯一调用者是 A vec `0x3E` ISR `0x8129C`，其事件源在 QEMU 侧缺失

- **类型**：纯只读取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造外设事件）；固定零旋钮 `D300_A_UART3_MODE2_TX_ACK=1` + `D300_CTR5C_SPI_GATE_NATURAL=1`，沿用 `fr-cpu.reglog-on-pc` 只读挂点；真实 A/B 双机 10 s ×5。
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）——承接 Round 142 遗留子项“`0x3F0E4` 共享槽的调用者/事件源”。
- **探针**：`qemu-fr/tools/probe_r143_vec3e_slot3f0e4_dispatcher.py`（静态/纯函数 5 + 动态 5 + 汇总 1，共 **11 PASS / 0 FAIL**）。
- **工件**：`results/analysis/artifacts/r143_vec3e_slot3f0e4_dispatcher/r143_vec3e_slot3f0e4_dispatcher.json`。

## 1. 结论

1. **`0x3F0E4` 的调用者不是 vec `0x11/0x25`，而是 A vec `0x3E` 的 ISR `0x8129C`**：A 向量表 `0xFFC00+(255−0x3E)×4 = 0xFFF04` 的表项值 = `0x0008129C`，该处为 `stm0 @0x8129C / stm1 @0x8129E … reti @0x81300` 的 ISR。相邻 vec `0x3D`（`0xFFF08`）= `0x00081236`。R142 只定位了 `0x3F07C→vec0x25` 与 `0x3F020→vec0x11`，未定位 `0x3F0E4`；R20/R22 候选向量清单 `0x11/0x12/0x25/0x26` 漏列了 vec `0x3E`。
2. **ISR `0x8129C` 是双槽派发器**：`0x812A6 ldi 0x3F0E0,r4`、`0x812AA ldi 0x3F0E4,r8`，`0x812AE ldi 0xB1,r0` 后以 `[0xB1]` 的 `btsth` 位测试为门：
   - 第一分支 `0x812C4 ld r0,[r4]` + `cmp` + `0x812CC call @r0` → 调用槽 **`0x3F0E0`**；
   - 第二分支 `0x812D2 ldi 0xB1,r0` + `0x812D6 btsth #8` + `0x812DE btsth #2` + `0x812E8 ld r0,[r8]` + `cmp` + `0x812F0 call @r0` → 调用槽 **`0x3F0E4`**。
3. **`0x812F0` 是 `0x3F0E4` 全镜像唯一的间接 `call` 消费点**：立即数引用 `0x3F0E4` 共 **15 处**（`0x812AA`、`0xA7F7E`、`0xA80EC`、`0xA8138`、`0xA8184`、`0xA8F76`、`0xA931C`、`0xA9396`、`0xA93C4`、`0xA9578`、`0xA9602`、`0xA9626`、`0xF37C6`、`0xF87D2`、`0xFB7C6`），仅 `0x812AA` 后接同寄存器 `ld + call @r0`，其余 14 处首条访存均为 `st/stb/sth` 写者（含 `0xA93C4` 的 RMW 自更新）。因此 `0xA92E8/0xA95F2/0xA9616` 这 3 个已注册到 `0x3F0E4` 的回调只能经 `0x812F0` 被调用。
4. **QEMU 模型没有任何 vec `0x3E` 请求源，也没有 DirectPage `0xB1` 外设模型**：扫描 `qemu-fr/hw/fr/*.c`（`fr_request_irq(...)` 与 `#define *VEC/IRQ* 0x3E`）均 0 命中；当前模型不会向 A 投递 vec `0x3E`，`0x8129C` 永不执行，`[0xB1]` 门也无器件驱动。另一方面 B 侧 vec `0x20/status3` 循环仍在正常跑（下面 D1/D5），说明“双固件联动”在 B 侧是活的，A 侧卡在 vec `0x3E`/`0xB1` 事件源缺位。
5. **动态（零旋钮 10 s，只读 reglog）**：A `0x8129C`（vec `0x3E` ISR 入口）、`0x812F0`（槽 `0x3F0E4` call）、`0x812D2`（`0x3F0E4` 分支入口）、`0x812CC`（槽 `0x3F0E0` call）全部 **0 命中**；同轮 B `0x12E4C8`（`wai_flg(3,2)` 返回点）命中 **14 次**（D1）/ **16 次**（D5，均 `>=2`），阳性对照 A `0xA7FC6` 命中 **1 次**（`r5=4/r6=0x780/r7=2/r12=-46`）。结论：`0x3F0E4` 的 3 个 flag4 `0x780` 回调不是没注册，而是 vec `0x3E` 事件从未到达。

## 2. 静态/纯函数核验（5 PASS）

- **S0 向量表与 ISR 边界**：`a_vec_slot(0x3E)=0xFFF04` 表项值 `0x0008129C`；`a_vec_slot(0x3D)=0xFFF08` 表项值 `0x00081236`；`0x8129A reti` 属前一 ISR，`0x8129C stm0`、`0x8129E stm1` 起新 ISR，`0x81300 reti` 收尾。
- **S1 双槽派发器指令字段**：`0x812A6 ldi:20 i20=0x3F0E0 ri=4`、`0x812AA ldi:20 i20=0x3F0E4 ri=8`、`0x812AE ldi:20 i20=0xB1 ri=0`、`0x812B2 btsth u4=4 ri=0`、`0x812BA btsth u4=1 ri=0`、`0x812C4 ld rj=4 ri=0`、`0x812C6 cmp`、`0x812CC call ri=0`；第二分支 `0x812D2 ldi:20 i20=0xB1 ri=0`、`0x812D6 btsth u4=8 ri=0`、`0x812DE btsth u4=2 ri=0`、`0x812E8 ld rj=8 ri=0`、`0x812EA cmp`、`0x812F0 call ri=0`、`0x81300 reti`。
- **S2 引用穷举**：`refs_3f0e4()` = 上述 15 个 PC 精确列表；`_ld_then_call_after(0x812AA, reg=r8)` 返回 `0x812F0`；其余 14 处首条访存均为 `st`（`0xA931C/0xA93C4` 等含 RMW 写者）→ 唯一 `ld+call` 消费点成立。
- **S3 模型请求源扫描**：`qemu-fr/hw/fr/*.c` 中 `fr_request_irq(...)` 字面量 `0x3E/0x3e` 命中 0，`VEC/IRQ` 宏 `0x3E` 命中 0。
- **S4 纯函数**：`a_vec_slot(0x3E)=0xFFF04`、`(0x3D)=0xFFF08`、`(0x25)=0xFFF68`、`(0x11)=0xFFFB8`，且 `[0xFFF68]=0x80DDA`、`[0xFFFB8]=0x809F0`；`b_vec_slot(0x20)=0xEFF7C`；非恒真反例 `is_slot_reader_ref(0xA931C)=False`。

## 3. 动态核验（真实 A/B 双机零旋钮 10 s，只读 reglog）

| 用例 | 挂点 | 观测（本轮） | 结论 |
|---|---|---|---|
| D1 | A `0x8129C`（vec `0x3E` ISR 入口）+ 同轮 B `0x12E4C8`（cap128） | A **0**；B **14 次**（全 `r5=3/r6=2/r7=2`）；`b_count/xfers/cmd02=183/170/4` | A vec `0x3E` ISR 从未进入；B vec20/status3 循环仍在跑 |
| D2 | A `0x812F0`（槽 `0x3F0E4` 间接 call） | **0**；`231/215/2` | `0x3F0E4` 回调 `0xA92E8/0xA95F2/0xA9616` 未被派发 |
| D3 | A `0x812D2`（`0x3F0E4` 分支入口） | **0**；`231/215/2` | ISR 未走到 `0x3F0E4` 门 |
| D4 | A `0x812CC`（槽 `0x3F0E0` 间接 call） | **0**；`231/215/2` | 同 ISR 另一槽 `0x3F0E0` 亦未派发 |
| D5 | A `0xA7FC6`（阳性对照）+ 同轮 B `0x12E4C8`（cap128） | A **1 次**（`r5=4/r6=0x780/r7=2/r12=-46`）；B **16 次**；`231/215/2` | 挂点/双机采样有效；对照 D1–D4 的 vec `0x3E` 链全 0 命中 |

- 各轮均 `phase=spi`、`b_count>=50`、`xfers>=40`（本轮实测 `231/215/2`、`183/170/4`、D2 曾为 `90/82/3` 仍属正常短计数波动）；10 s 计数只作观测，不作开关来源判据；未改默认路径、未伪造事件。

## 4. 与既有条目和后续开放项

- **R22 报告补充**：`r22_flag4_560.md` 顶部补 R143 勘误/补充：候选触发向量应补 vec `0x3E`（槽 `0x3F0E4` 的派发者）；QEMU 同样不请求 vec `0x3E`、无 `0xB1` MMIO 模型。
- **对 R142 的推进**：R142 的子项“`0x3F0E4` 共享槽的调用者”已闭合为 **vec `0x3E` ISR `0x8129C` → `0x812F0`**；`0xA92E8/0xA95F2/0xA9616` 回调注册已存在，动态 0 命中的原因精确收敛为“vec `0x3E` 事件源缺失 + `[0xB1]` 无模型”。
- **KNOWN_ISSUES §一.1 更新方向**：子项 6/10 增补“槽 `0x3F0E4` 唯一 call 点 `0x812F0` 位于 vec `0x3E` ISR `0x8129C`（`0xFFF04=0x8129C`），以 `[0xB1]` btsth 为门；QEMU 无 vec `0x3E` 请求源、无 `0xB1` 模型；零旋钮 10 s `0x8129C/0x812F0/0x812D2/0x812CC` 全 0，对照 B `0x12E4C8` 14/16 次与 A `0xA7FC6` 1 次”。
- **后续子项**：`[0xB1]` 低 DirectPage 寄存器的位语义/写者与 `0x560` 簇是否同 IP（需真机寄存器表/FR30 手册或 B 侧驱动绑定），以及能否以默认关的只读/合成事件探针安全推进 vec `0x3E` 链路——仍按不伪造事件、默认关开关的原口径，留待后续轮次。