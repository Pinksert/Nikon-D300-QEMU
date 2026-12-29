# Round 139（P1 §1）A 侧退出路径与 `[0x3F0EA]`/`[0x3F5D4]` 双门控核验

> **Round 140 勘误**：本报告「`[0x3F0EA]` 无 bit7 置位点」的静态结论仅适用于 S4 直接紧随 `ldi:20 #0x3F0EA` 的 9 个位写站点，范围过窄；全镜像复核已发现 3 处经寄存器/分支路径的 EA bit7 直接置位点 `0x81AD4/0x82374/0x823A8`（零旋钮 38 s 内仍未置位）。详见 [`r140_task1_restart_ea_bit7.md`](r140_task1_restart_ea_bit7.md)。
>
> **Round 142 勘误**：本报告中 B 停在 `0x12E4C8 wai_flg(3,2)` 的 16 次是 `reglog-max=16` 饱和，并非“B 永久等待”；R142 以 cap128 复测：B 0x12E4C8 10 s 返回 16 次、B vec0x20 分发包装 0x12FE50 (`set_flg(3,2)`) 命中 43 次，0x12FE20 0 次。详见 [`r142_flag4_writer_callback_semantics.md`](r142_flag4_writer_callback_semantics.md)。

- **类型**：纯取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造外设事件）；只读沿用既有 `fr-cpu.stw-*` 与 `fr-cpu.reglog-on-pc`。
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）——对应用户新附件 `b_cmd09_and_rombase_analysis.md` §9「零旋钮双端停滞根因闭环」。
- **探针**：`qemu-fr/tools/probe_r139_a_exit_gate_3f0ea.py`（静态/纯函数 6 + 动态 4）。
- **工件**：`results/analysis/artifacts/r139_a_exit_gate_3f0ea/r139_a_exit_gate_3f0ea.json`。

## 1. 结论

附件 §9 把零旋钮 A 侧的停滞归到「`0xACD14..0xACD1A` 测试 `[0x3F0EA]` bit7（`0x80`）失败 → `0xACD40` 注册空回调 `0xAD74C` → `0xADEC8` 等待 flag 0x0A」，并称 `[0x3F0EA]` 无 bit7 置位写点。本轮独立反汇编与真实 A/B 双机只读观测确认与纠正如下：

1. **`btstl #8` 是掩码 `0x08`（bit3），不是 bit7**。`0xACD18 8880` 测的是 `[0x3F0EA].bit3`；`0xACD1A beq:d -> 0xACD40`。
2. **bit7 检查在 `[0x3F5D4]`**：`0xACD10 btsth #8,r9`（`r9=0x3F5D4`，`btsth #8` 掩码 `0x80`）→ `0xACD12 beq -> 0xACD40`；此前 `0xACCAC btsth #4,r9`（bit6）与 `0xACCB0 btsth #8,r9`（bit7）任一为真会 `bne -> 0xACD10`，所以只有 `[0x3F5D4]` bit6/bit7 非零时才会到达 `0xACD14`。
3. **零旋钮实际根本没走 `0xACD14`**：38 s 双机只读观测中 `0xACD14` **0 命中**（D1），而 `0xACD02` 命中 **8 次**（D0，入口 `r4=0xACAFE,r9=0x3F5D4`）。实际路径是：
   `0xACCAC/ACCB0` 测 `[0x3F5D4].bit6/bit7=0` → 继续检查 `[0x3F8C6..0x3F8CE]` 五个半字全 0 → `0xACCF2 beq -> 0xACD02` → `0xAD67C(0xACAFE,2)` → `0xACD0C ldi #2,r5` → `0xACD0E bra 0xACDAA` → `0xAD726(0)` → `0xACDB8 int #0x40`（`r12=0xEB=-21=sys_ext_tsk`）→ 返回 `0xACDBA` → `0xADEC8 int #0x40`（`r5=0xA/r6=0x2800/r7=2/r12=0xD2=-46`，即 `sys_wai_flg(flag=0xA,pattern=0x2800,mode=2)`）。A 日志 38 s 中 `ret=0x000acdba` 12 次、`ret=0x000adeca` 18 次。
4. **`[0x3F5D4].bit7` 与 `[0x3F0EA].bit3` 是配对位**：
   - `[0x41A66]` 起三字节均等于 `0xAA` 时，`0x825AC borl #8,r8`（`r8=0x3F0EA`，掩码 `0x08` 置 bit3）与 `0x825AE borh #8,r10`（`r10=0x3F5D4`，掩码 `0x80` 置 bit7）同时置位，并 `sys_set_flg(9,0x2000)`；
   - 任一字节不等于 `0xAA` 时走 `0x825C6 bandl #7,r8`（掩码 `0xF7` 清 `0x3F0EA` bit3）与 `0x825C8 bandh #7,r10`（掩码 `0x7F` 清 `0x3F5D4` bit7），并 `sys_set_flg(9,0x4000)`。
   因此附件「`[0x3F0EA]` 无 bit7 置位点」在字面上接近（bit7 仅由 `0x81F44 bandh #7` 清零），但漏掉了 `0x3F0EA` 的 **bit3 置位点 `0x825AC`** 与 `0x3F5D4` 的 bit7 配对写者 `0x825AE`。**（Round 140 更正：bit7 另有 3 处直接置位点 `0x81AD4/0x82374/0x823A8`，见 [`r140_task1_restart_ea_bit7.md`](r140_task1_restart_ea_bit7.md)。）**
5. **零旋钮 38 s 位写实测**：D0 `stw 0x3F0EA len1` 仅 4 次功能写（外加开机 BSS 4B 零写）：
   `0x8257E 0x00→0x00`（`bandl #0xD` 清 bit1）、`0x825C6 0x00→0x00`（清 bit3）、`0x825E0 0x00→0x10`（`borh #1` 置 bit4）、`0x82600 0x10→0x30`（`borh #2` 置 bit5）；`0x825AC` **0 次**，bit3/bit7 从未置 1。D1 `stw 0x3F5D4 len1` 仅开机 BSS 零写与 `0x825C8 0x00→0x00` 清零，`0x825AE` **0 次**。这解释了为什么 `[0x3F5D4]&0xC0==0` 且 `[0x3F0EA].bit3=0`：上游 `0x41A66..68` 从未三字节全 `0xAA`。
6. **B 侧停滞对应**：D0 `reglog 0x12E4C8` 命中 16 次（`r5=3,r6=2,r7=2`），即 B 永久 `sys_wai_flg(flag=3,mask=0x02)`；与 A 停在 `0xADEC8 wai_flg(0xA,0x2800,2)` 并存，双侧停滞根因是同一握手位未被 `0xAA` 响应置位，而不是 A 的 `0xACD40` 空回调分支。
7. **计数双稳态（纠正附件 §7 与 Round 138 边界）**：38 s 同一配置的 `b_count/xfers/cmd02` 可停于 `231/216/2` 或 `250/236/4`。本轮 D0（零旋钮新开关 + 只读探针）观测 `250/236/4`，D1（零旋钮新开关）在两次运行中分别观测 `231/216/2` 与 `250/236/4`；D2（旧旋钮 `ZERO_ACK=1 + TX_IRQ_SPI_GATE=1`）观测 `250/236/4`。所以附件 §7 的 `250/236/4` 不能在计数上被认定为“零旋钮独有”或“只属旧旋钮”，Round 138 记录的 `231/216/2` 也只是该双稳态的一支；计数不能作为开关来源判据。

## 2. 附件 §9 与独立反汇编逐项对照

| 附件 §9 说法 | 本轮核验 | 判据 |
|---|---|---|
| `0xACD14..0xACD1A` 测试 `[0x3F0EA]` bit7 / `0x80` | 不成立：`0xACD14` 才把 `0x3F0EA` 载入 `r0`；`0xACD18 btstl #8,r0` 掩码 `0x08` 测 bit3 | S1 `bitop_mask("btstl",8)=0x08`；`0xACD14 ldi:20 #0x3F0EA,r0` |
| bit7 测试无对应 | `0xACD10 btsth #8,r9` 测 `[0x3F5D4].bit7`，其前 `0xACCAC/0xACCB0` 先测 `[0x3F5D4].bit6/bit7` | S1：`0xACC3A ldi #0x3F5D4,r9`；`btsth #8` 掩码 `0x80` |
| 零旋钮走 `0xACD14` 失败到 `0xACD40` | 未命中：D0 `0xACD02` 8 次；D1 `0xACD14` 0 次；`0xACD40` 不在实际路径 | S2/S3 + D0/D1 reglog/stw |
| `0xACD40` 注册空回调 `0xAD74C`、跳过 `0xAD67C` | 指令形态正确，但零旋钮不走该分支；实际 `0xACCF2 -> 0xACD02 -> 0xAD67C(0xACAFE,2)` | S2/S3 静态 |
| `[0x3F0EA]` 无 bit7 置位写点 | 字面不成立（Round 140 更正）：全镜像有 `0x81AD4/0x82374/0x823A8` 三处 bit7 setter（零旋钮 38 s 内均未执行）；本报告的 9 个直接位写站点仅覆盖低位与 `0x81F44` 清 bit7；bit3 置位 `0x825AC` 与 `[0x3F5D4].bit7` 配对置位 `0x825AE` 仍成立 | S4 9 个 `3F0EA` 位写站点 + 2 个 `3F5D4` 配对站点；R140 S4 |
| 附件列 6 处“紧随 ldi”位操作 | 实为至少 9 处（补 `0x825AC` 及经寄存器保留的 `0x8257E/0x825C6` 等），且 `0x825AC/0x825C6` 条件由 `[0x41A66..68]==AA` 决定 | S4 |
| 零旋钮 `231/216/cmd02=2` | 可复现但不稳定：同一新开关可 `231/216/2` 或 `250/236/4` | D0/D1 多次 38 s |
| 旧旋钮 `250/236/cmd02=4` | 可复现；但零旋钮新开关也可达 `250/236/4` | D2 与 D0/D1 |

## 3. 静态/纯函数核验（6 PASS）

- **S0**：`A3000111.bin` ROM base `0x80000` 线性解码 **233072** 条。
- **S1 门控指令**：`0xACC3A ldi:20 #0x3F5D4,r9`；`0xACCAC btsth #4,r9`（bit6）→`0xACCAE bne 0xACD10`；`0xACCB0 btsth #8,r9`（bit7）→`0xACCB2 bne 0xACD10`；`0xACD10 btsth #8,r9`（bit7）→`0xACD12 beq 0xACD40`；`0xACD14 ldi:20 #0x3F0EA,r0`；`0xACD18 btstl #8,r0`（bit3）→`0xACD1A beq:d 0xACD40`。
- **S2 旁路路径**：`0xACCCA ldi #0x3F8C6,r4` 后五条 `lduh`（`0xACCCE/CCD6/CCDE/CCE6/CCEE`）比较全零/非零；非零 `bne -> 0xACCF4`；全零 `0xACCF2 beq -> 0xACD02`；`0xACCF4` 与 `0xACD02` 都调 `0xAD67C(0xACAFE,2)`；`0xACD00/0D0E/0D3E/0D56/0D9E` 五分支均汇入 `0xACDAA`（调 `0xAD726`）；`0xACDB4 ldi #0xEB,r12` + `0xACDB8 int #0x40` = `sys_ext_tsk`；`0xADEBE ldi #0x2800,r6` / `0xADEC2 ldi #2,r7` / `0xADEBC ldi #0xA,r5` / `0xADEC4 ldi #0xD2,r12` + `0xADEC8 int #0x40` = `sys_wai_flg(10,0x2800,2)`。
- **S3 分支差异**：`0xACD40` 失败分支 `AD58E(2,0,0xAD74C)` + `AD56C(2)` 且不调 `AD67C`，`0xAD74C` 单条 `ret`；`0xACD1C` 成功分支 `AD58E(1,1,0xACBDA)` + `AD56C` + `AD67C(2)`。
- **S4 位写站点**：`[0x3F0EA]` 全镜像 52 处 `ldi:20` 引用；位写站点 9 处（指令 PC / 掩码）：
  `0x81BC6 borl #2 (0x02)`、`0x81F44 bandh #7 (0x7F)`、`0x8257E bandl #0xD (0xFD)`、`0x825AC borl #8 (0x08)`、`0x825C6 bandl #7 (0xF7)`、`0x825E0 borh #1 (0x10)`、`0x82600 borh #2 (0x20)`、`0xDD284 borl #4 (0x04)`、`0xE2C8E borl #4 (0x04)`；其中 bit3 置位仅 `0x825AC`；这 9 个直接站点内无 bit7 置位、只有 `0x81F44` 清 bit7；Round 140 全镜像更正：EA bit7 直接置位另有 `0x81AD4/0x82374/0x823A8` 三处（均不在本 9 站点内）。
  `[0x3F5D4]`：`0x82578 ldi #0x3F5D4,r10`；`0x825AE borh #8,r10 (0x80)` 置位 bit7；`0x825C8 bandh #7,r10 (0x7F)` 清零。
  `0x82586 ldi #0x41A66,r9` 三处 `ldi:8 #0xAA` 比较，match 分支 `0x825AC/0x825AE` + `sys_set_flg(9,0x2000)`（`r4=9,r5=0x2000,r12=0xD0=-48` at `0x825BA`）；mismatch 分支 `0x825C6/0x825C8` + `sys_set_flg(9,0x4000)`（`0x825D4`）。
- **S5 纯函数非恒真**：`bitop_mask` 8 个掩码（`btstl #8=0x08 ≠ btsth #8=0x80`）；`gate_route` 证明 `3F0EA bit7=1` 不能越过 `3F5D4 bit7=0` 的 skip 分支、`3F5D4` 仅 bit6=1 走 fail、`3F5D4 bit7=1 + 3F0EA bit3=1` 才 success；`aa_handler` 证明只有三字节全 `0xAA` 才置位配对 bit 与 flag `0x2000`，否则清位与 flag `0x4000`；`svc8(0xEB)=-21`、`svc8(0xD2)=-46`、`svc8(0xD0)=-48`（反例非恒真）。

## 4. 动态核验（真实 A/B 双机，38 s ×3，只读）

| 用例 | 开关 | 只读观测 | 结果 |
|---|---|---|---|
| D0 | 零旋钮新开关 `D300_A_UART3_MODE2_TX_ACK=1` + `D300_CTR5C_SPI_GATE_NATURAL=1` | A `reglog 0xACD02` + `stw 0x3F0EA len1` + `stw-max=128`；B `reglog 0x12E4C8` | `phase=spi`，计数观测 `250/236/4`（双稳态）；`0xACD02` 8 次（入口 `r4=0xACAFE,r9=0x3F5D4`，`r5=1` 在 `0xACD0C` 才置 2）；`3F0EA` 写 `0x80518` BSS 4B 零写 + `0x8257E/0x825C6/0x825E0/0x82600` 四次（`0→0,0→0,0→0x10,0x10→0x30`），`0x825AC=0`、bit3/bit7 无置位；B `0x12E4C8` 16 次（`r5=3,r6=2,r7=2`）；`ret=0x000acdba` 12 次、`ret=0x000adeca` 18 次 |
| D1 | 同上 | A `reglog 0xACD14` + `stw 0x3F5D4 len1` | `phase=spi`，计数观测 `231/216/2`（该次；另一次 38 s 为 `250/236/4`）；`0xACD14` **0 命中**；`3F5D4` 仅 `0x80518` 开机零写 + `0x825C8 0→0` 清零，`0x825AE/0x825AC` 0 次；`ret=0x000acdba` 12 次、`ret=0x000adeca` 18 次 |
| D2 | 旧旋钮 `D300_A_UART3_TX_ZERO_ACK=1` + `D300_CTR5C_TX_IRQ_SPI_GATE=1`（不用新开关） | 默认 `reglog 0x0AD316` | `phase=spi`，观测 `250/236/4` |

动态路径与位写证据见 JSON 的 `d0`/`d1`/`d2`。

## 5. 对后续选点的含义

- 附件 §9 指向的 `0xACD14 -> 0xACD40` 分支不是零旋钮 A 侧的实际出口；真正的前置闸是 `[0x3F5D4].bit6/bit7`（特别是 bit7）与 `[0x3F0EA].bit3` 配对位，二者唯一已知自然置位者是 `0x825AC/0x825AE`，条件为 `[0x41A66..0x41A68]` 三字节全 `0xAA`。
- 下一步可落地的 P1 子项：取证 `[0x41A66..0x41A68]` 的写者与为何 38 s 内从未全 `0xAA`（是 B 侧应答载荷/偏移问题，还是 A 侧缓冲接收问题）；同时核查 `0xACCF2` 前五半字 `[0x3F8C6..0x3F8CE]` 全零是否也是自然事件源缺失的旁证。
- 计数双稳态 `{231/216/2, 250/236/4}` 说明 Round 138 与附件第 7 节的计数差异是时序采样而非确定性行为；后续验收应使用结构性判据（路径命中、位值/写记录、返回点），不要用 `b_count` 单一数字断言开关差异。

## 6. 快速验证

- 探针：`probe_r139_a_exit_gate_3f0ea.py` **10 PASS / 0 FAIL**（静态/纯函数 6 + 动态 4；D0 `250/236/4`、D1 `231/216/2`、D2 `250/236/4`，结构判据全部通过）。
- 编译：`bash tools/wsl_build.sh`（-Werror）PASS（无 C/H 改动，增量确认）。
- 快速回归：`python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest` **30/30 PASS**；`--spi-duplex` 默认 PASS（`alive=True phase=spi b_count=56 xfers=25 cmd02_windows=2`）；`probe_acpu_uarts.py` **7/7 PASS**；`probe_r111_tx_irq_spi_gate.py` **11 PASS / 0 FAIL**。
- 审计：`audit_assertions.py qemu-fr/tools` **PASS：303 个探针文件 0 FAIL / 75 条既有 WARN**；`audit_boundaries.py` `env_total=593`/`device_vars=261`/`undocumented=87`/`undocumented_device=35`/`undocumented_tooling=52`（与 Round 138 一致，未新增环境变量）。
- 文档相对链接：本轮触碰的 README/README.en/KNOWN_ISSUES/docs·README/results·analysis·README/r139 报告链接 0 缺失。
- 未跑全量 `gate_all.sh`。