# Round 312：外部 UART1 合法帧→Task 1 `[0x3F0EB]` bit2 门→cmd0x32 位图生产分支的静态/纯模型/ROM Oracle 闭包与当前动态边界

- 日期：2027-01-02
- 对应台账：[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §一.1（P1，仍 `[OPEN]`）
- 探针：[`qemu-fr/tools/probe_r312_a_valid_uart1_frame_task1_producer_branch_closure.py`](../../qemu-fr/tools/probe_r312_a_valid_uart1_frame_task1_producer_branch_closure.py)
- 机器可读产物：[`r312_a_valid_uart1_frame_task1_producer_branch_closure.json`](artifacts/r312_a_valid_uart1_frame_task1_producer_branch_closure/r312_a_valid_uart1_frame_task1_producer_branch_closure.json)
- 前置：R133/R134（`[0x3F0EB]` bit2 写者、`[0x3FDF6]`→`[0x3F7B5]` bit3 链）、R259（合法加和校验帧因果）、R260（preload-pause 外部帧配方）、R311（Task 1 门→`0x81BF4`→`0x81874(1)`→`0xA142C(r4=1)`→`0xA14CC` 生产分支）

## 1. 结论摘要（9 PASS / 0 FAIL）

本轮为**纯只读取证**：零 C/H 改动、零新增设备环境变量、零客户机 RAM/flag/IRQ/槽值注入；外部激励仅为 UART1 外部 Unix socket 上的固定 14 字节加和合法帧。结论分三层：

1. **静态/纯模型/真实 A ROM Oracle 闭包成立**：
   - 有效帧拷贝门 `0x8E646 btstl #4,[0x6]` 失败→`0x8E692 borh #8,r9`/`0x8E694`/`0x8E696 bne→0x8E6AE` 跳过 `0x8E6AA call:d 0x8E83C`；通过则 `0x8E83C` 经 `[0x3FF94]` 逐字节处理，`0x99776..0x99782` 把 `[0x3FDF6+1]` 复制到 `[0x3F7B5]`。
   - `0x8155A ldi #0x3F7B5,r0`/`0x8155E btstl #8,r0`/`0x81560 bne:d→0x8156A`（延迟槽 `0x81562 mov r8,r0`）：bit3=1 走 `0x8156A add #1,r0`/`0x8156C borl #4,r0` 置 `[0x3F0EB]` bit2；bit3=0 走 `0x81564 add #1`/`0x81566 bandl #0xB` 清 bit2。
   - `0x81366 btstl #4,r0`/`0x81368 bne→0x81374`/`0x81374 call:d→0x81A2C`（延迟槽 r8=1）/`0x81388 call→0x81B2A`/`0x81B4A call 0x81BF4` 到达 R311 生产分支：清零 `[0x3F8CC]` bit2 时 `0x81C52 call:d 0x81874`（延迟槽 r4=1）→`0x818A2 ldi #0xA142C,r12; 0x818A6 call:d`（延迟槽 `0x818A8 ldi #1,r4`）→`0xA14CC borl #4,[0x3F8CC]`、`0xA14D2 borl #4,[0x3F252]`→返回 `0x81C5E bandl/0x81C64 call r12`→`0x81C7C int #0x40`。
   - 锚点 S1 26 项、S2 19 项、S3 40 项全中；`0x81874` 全 A ROM 直接调用点仅 `0x81C52/0x81EDC`，`0x818A2` 是 `0xA142C` 唯一 `ldi` 引用点，`[0x3F0EB]` 无 32 位 raw 指针。
   - 纯模型 64 组穷举 0 失配（仅 `sum_ok=1∧sticky7=0∧frame_bit3=1∧EA bit1/3=0∧bitmap bit2=0` 1 组触发 producer）；真实 A ROM Oracle `0x8155A` 4 组全停 `0x8156E`，`[0x3F0EB]` 输出 `0x00/0x68`（bit3=0）与 `0x04/0x6C`（bit3=8）；5 项纯模型反事实与 Oracle bit3 翻转均非恒真。
2. **默认窗口动态对照（D1 PASS）**：真实双机桥沿用默认关 CF/CIS22/TIMER 模型组合（无外部帧脚本、零注入）运行 25 s：`phase=spi`、`b_count=769`、`0x81366=1`、`0x81C36=0`、`0xA14CC=0`；STW `[0x3F8CC]` 命中 1 条启动写但 bit2 从未置位（`set_pcs=[]`）。证明默认窗口 Task 1 确实到达 `[0x3F0EB]` bit2 门，但门为 0 时无法进入 R311 生产分支。
3. **外部 UART1 all8 帧动态边界（D2 PASS，非成功）**：按 R260 preload-pause 配方（首帧在 CPU 放行前送达、其后每 2 ms 一帧 14B all8 合法帧）运行 15 s：实际 `phase=c01`、`b_count=3`、`rx80=342>0`（外部帧已进入 UART 模型）、`0x8156C/0x81374/0x81C36` 全 0、STW `[0x3F8CC]` bit2 从未置位。R260 已提交 artifact `post_all8_r0/r1` 历史记录为 `phase=spi`、`b_count=234/233` 且三 PC 各 1 次；**当前 HEAD 不可复现该历史成功**，本轮如实登记为动态边界，不将历史结果当作本轮成功。

## 2. 验证矩阵

| 编号 | 内容 | 结果 |
|---|---|---|
| P1 | all8=`13×0x08+0x98`（14B，全字节 bit3=1，和 mod 256=0）、all0=`14×0x00`（全字节 bit3=0，和 mod 256=0）校验通过；all8 末字节翻 1 位失败 | PASS |
| P2 | 四段因果链纯模型 64 组穷举 0 失配，producer=1；5 项反事实非恒真 | PASS |
| S1 | 有效帧拷贝门与位3搬运锚点 26 项（`0x8E642..0x8E870`、`0x99776..0x99782`） | PASS |
| S2 | bit3 门→`[0x3F0EB]` bit2→Task 1 门→`0x81B2A` 锚点 19 项（`0x8155A..0x8156C`、`0x81366..0x81388`） | PASS |
| S3 | 生产分支与返回路径锚点 40 项（`0x81B4A..0x81C7C`、`0x81874..0x818B8`、`0xA142C..0xA14D4`）与唯一引用点 | PASS |
| O1 | 真实 A ROM Oracle `0x8155A` 4 组（bit3∈{0,8}×`[0x3F0EB]`初值∈{0x00,0x68}）全停 `0x8156E`，bit2 置/清符合；反事实 bit3 翻转输出不同 | PASS |
| D1 | 默认 CF/CIS22/TIMER 窗口：`phase=spi`、`b_count=769`、`0x81366=1`、`0x81C36=0`、`0xA14CC=0`；STW `[0x3F8CC]` 1 条、bit2 未置位 | PASS |
| D2 | R260 preload-pause 外部 UART1 all8 帧：`phase=c01`、`b_count=3`、`rx80=342`、三 PC 全 0、STW `[0x3F8CC]` bit2 未置位；历史 R260 artifact 为 `phase=spi`、`b_count=234/233`、三 PC 各 1，当前不可复现 | PASS（边界事实） |
| CF | 纯模型/Oracle/D1-D2 动态组间反事实均非恒真 | PASS |

## 3. 动态边界与解释

- **默认窗口的缺位点清晰**：D1 中 `0x81366` 执行 1 次而 `0x81C36/0xA14CC` 为 0，说明阻断发生在上游 `[0x3F0EB]` bit2=0（R133 已定位其写入点为 `0x8155A` 链依赖 `[0x3F7B5]` bit3，源自 `[0x3FDF6+1]` 拷贝），R311 生产分支本身在真实 A ROM Oracle 中可置位。
- **外部合法帧路线在当前 HEAD 受既有动态边界阻挡**：D2 使用 R260 的 preload-pause 配方仍停在 `c01`/`b_count=3`，无法到达 Task 1 门或 R311 生产分支；探索性单帧/延迟帧运行也出现 SPI/握手前停摆（不计入本轮探针 PASS），与 R310 观察到的“早期有效 UART1 帧使 A 未到 SPI/RLT50/UART3 TX 即停住”一致。该停摆根因仍未闭合，属下一轮可直接继续的 P1 §一.1 动态边界。
- **不宣称**：不将 R259/R260 历史外部帧成功视作当前 HEAD 结果；不宣称自然外设事件源、自然发送、Task 1 G6 自然源或 A↔B 真实 IPC 已打通；P1 §一.1 保持 `[OPEN]`。

## 4. 一手依据与复现

- 一手依据：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1/§5（Infineon FR60/FR80 硬件手册 Ch.6/8/15/24、TOPPERS/ASP µITRON 任务/事件标志语义、nikon-firmware-tools 独立实现）；`sys_set_flg`/`wai_flg` 语义与 FR 指令编码由 `fr_dis`/`fr_emu` 及 R133/R134/R259/R260/R311 既有实证交叉校验。
- 复现命令（仓库相对路径）：
  ```bash
  python3 qemu-fr/tools/probe_r312_a_valid_uart1_frame_task1_producer_branch_closure.py
  ```
  探针约 50 s（D1 25 s + D2 15 s 串行 + 静态/Oracle），结果写入本报告同名 `artifacts/` JSON。

## 5. 下一步

1. 定位当前 HEAD 下外部 UART1 有效帧导致 `phase=c01/b_count=3` 或 SPI 前停摆的模型级根因（对照 R259/R260 提交后默认行为变化），恢复可复现的外部帧动态正例；
2. 在恢复的正例上复测 `0x8156C→0x81374→0x81C36→0x81C52→0x81874→0x818A8→0xA14CC/0xA14D2` 与 `[0x3F8CC]`/`[0x3F252]` bit2 的动态置位，并追 `cmd0x32` 选择器/回调 `0x82650`；
3. 若外部帧路线仍不可恢复，转向 Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 自然源或 §一.2/§一.3 的可落地 P1 子项。
