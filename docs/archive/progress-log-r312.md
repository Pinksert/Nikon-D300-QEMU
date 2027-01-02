# 进度日志单轮归档：Round 312

> 原文自 [`docs/progress-log.md`](../progress-log.md) 滑窗逐字迁出（2027-01-02 Round 324 滑窗整理），仅将相对链接前缀由 `../` 改为 `../../` 以适配 `docs/archive/`。

## Round 312（2027-01-02，P1 §一.1 合法 UART1 加和帧→Task 1 `[0x3F0EB]` bit2 门→cmd0x32 位图生产分支静态/纯模型/ROM Oracle 闭包与当前外部帧动态边界；纯只读零 C/H、零新增 env、零注入；9 PASS）
- **选点**：承接 R311 留问“默认窗口 Task 1 门 `[0x3F0EB]` bit2=0 不产 cmd0x32 位图位”，串联 R259/R260 外部 UART1 合法加和帧链与 R311 生产分支；核对发现当前 HEAD 下外部帧历史配方不可复现，遂将本轮定位为静态/纯模型/真实 A ROM Oracle 闭包 + 默认真桥负向对照 + 外部帧动态边界实证。
- **静态/纯模型**：S1/R259 链 `0x8E646/0x8E692/0x8E6AA/0x8E83C`、`0x99776..0x99782`；S2/R133-R134 `0x8155A..0x8156C` bit3→`[0x3F0EB]` bit2；S3/R311 `0x81366→0x81A2C→0x81B2A→0x81BF4→0x81C36→0x81C52→0x81874(1)→0x818A2→0xA142C(r4=1)→0xA14CC/0xA14D2`；S1/S2/S3 锚点 26/19/40 全中；P1/P2 纯模型 64 组穷举 0 失配（仅 `sum_ok=1∧sticky7=0∧frame_bit3=1∧EA bit1/3=0∧bitmap bit2=0` 1 组触发 producer），5 项反事实非恒真。
- **ROM Oracle**：真实 A ROM 从 `0x8155A` 执行 4 组（bit3∈{0,8}×`[0x3F0EB]` 初值∈{0x00,0x68}）全停 `0x8156E`，输出 `0x00/0x68` 与 `0x04/0x6C`；O1 PASS。
- **真桥动态**：D1 默认 CF/CIS22/TIMER 窗口（无脚本、零注入，25 s）`phase=spi/b_count=769`、`0x81366=1`、`0x81C36=0`、`0xA14CC=0`、STW `[0x3F8CC]` 1 条且 bit2 未置位；D2 R260 preload-pause 外部 all8 帧（15 s）`phase=c01/b_count=3/rx80=342`、`0x8156C/0x81374/0x81C36=0`、`[0x3F8CC]` bit2 未置位；R260 历史 artifact `post_all8_r0/r1` 为 `phase=spi/b_count=234/233` 三 PC 各 1，当前不可复现，登记动态边界（非成功）。
- **结论与边界**：合法帧→bit2→生产分支静态/纯模型/ROM Oracle 链闭合，默认窗口缺位在 Task 1 bit2 门；外部合法帧动态路线当前 HEAD 停摆根因未定位；P1 §一.1 仍 `[OPEN]`；报告 `results/analysis/r312_a_valid_uart1_frame_task1_producer_branch_closure.md`，探针 `qemu-fr/tools/probe_r312_a_valid_uart1_frame_task1_producer_branch_closure.py`，artifact 同名。
