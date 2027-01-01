# Round 301：B 侧 cmd 0x31 生产者链与 `[0x9F58D09B]` bit7 写者闭包

- **轮次**：Round 301（2027-01-01，P1 §一.1）
- **性质**：纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入
- **探针**：`qemu-fr/tools/probe_r301_b_cmd31_producer_task2_chain.py`（11 PASS / 0 FAIL）
- **产物**：`results/analysis/artifacts/r301_b_cmd31_producer_task2_chain/r301_b_cmd31_producer_task2_chain.json`
- **边界**：动态 D1–D3 沿用既有默认关 CF/CIS22/TIMER 模型组合与 B tid7 纯函数入口跳板（显式替身），只代表当前只读窗口，不宣称无模型自然启动或自然双固件联动已打通；P1 §一.1 仍 `[OPEN]`。

## 1. 选点与核心结论

R300 已把 A 侧 cmd 0x31 接收分发（`0x82632` 按 `[0x41CA3]` bit7 分流 `flag9|=4/8`）与 B 侧回调 `0x12ECE2` 对上，但当时按“直接 `ldi #0x9F58D09B` 后无 store”把 B 侧 bit7 写者记成未定位。本轮在 B 侧 Task 2 主体（入口 `0x1200AC`）发现 `r11` 是 `0x9F58D09B` 的寄存器别名（`0x1200C4 ldi:32 #0x9F58D09B, r11`），并闭合：

1. **D09B bit7 置位者**：`0x1202C6 borh #0x8,r11`（FR 语义 `[r11] |= 0x80`），位于路径 A `0x1202B8..0x1202C6` 公共尾部；随后 `0x1202C8..0x1202F4` 执行 `clr_flg(3,0xFFBFFFFF)` → 经 `0x1202D8 ldi r12=0x12E6F8` / `0x1202DE call:d r12` 延迟槽 `0x1202E0 ldi #0x31,r4` 入队槽 0x31 → `wai_flg(3,0x400000)`（r5=3, r6=0x400000, r7=2, svc 0xD2）。
2. **D09B bit7 清除者**：`0x120322 btsth #0x8,r11` 门；bit7=1 时经 `wai_sem/sig_sem(0x13)` 后在 `0x120336 bandh #0x7,r11` 清 bit7（FR CGEN 掩码 `(7<<4)|0x0F = 0x7F`，保留 bits4–6 及低 4 位；R3 旧述“清高半字节”不精确），再 `clr_flg(3,0xFFBFFFFF)`、经 `0x120348 ldi r12=0x12E6F8` / `0x12034E call:d r12` 延迟槽 `0x120350 ldi #0x31,r4` 再入队槽 0x31并 `wai_flg(3,0x400000)`；bit7=0 则由 `0x120324 beq:d` 跳到 `0x1203AC` 等 `flag3 bit21`（0x200000）。
3. **唯一静态立即数入队者**：B ROM 312 处 `ldi:32 #0x12E6F8` 函数指针装载中，只有 Task 2 两处 `call:d` 延迟槽为 `ldi #0x31,r4`（`0x1202E0`、`0x120350`）；5 处 rel12 直调分别固定槽 5/7/7/0xB/0xB。
4. **发送 payload 与完成回调**：dispatcher `0x12E1EC` 对 cmd 0x31 主表项 `0x1BC330={0x9F58D09B,1,1,0x12ECE2}` 的 dir==1 分支把表项 buf `D09B` 读 1 字节写入 `[0x9F58D97C]`（即 D97C←D09B；**不是写 D09B**）；完成回调 `0x12ECE2` 仅当 D09B bit7=1 时清 `[0x9F58D08F]=0`，随后恒发 `set_flg(3,0x400000)`。
5. **真实桥当前窗口**：Task 2 门 `0x120322` 命中 1 次，但 `[0x9F58D09B]=00` bit7=0，于是走 `beq:d` 到 `0x1203AC`；置位路径 `0x1202C6` 0 次、路径 B 入队延迟槽 `0x120350` 0 次，`[0x9F58D08F]`/`[0x9F58D098..9C]` 均 0，B `stw` 仅启动 `0x40384` 对 `0x9F58D098` 的 4 字节写 old=new=0。

## 2. 静态闭包（S1–S3 PASS）

### S1 `[0x9F58D09B]` 引用与写者闭包

- 全 B ROM `ldi:32 #0x9F58D09B` 恰好 8 处：`0x1200C4`（Task 2 装入 r11）、`0x122450`、`0x12ECE2`、`0x138716`、`0x138882`、`0x1389FE`、`0x175318`、`0x196268`；后 7 处均为 `ldi r0=D09B` 后紧接 `btsth #0x8,r0` 的只读门（代码上下文无 `borh/bandh/st` 落 D09B）。
- Task 2 全函数（`0x1200AC..0x120472`）仅 5 条指令引用 r11：`0x1200C4 ldi r11=D09B`、`0x1201A0 btsth #0x8,r11`、`0x1202C6 borh #0x8,r11`、`0x120322 btsth #0x8,r11`、`0x120336 bandh #0x7,r11`；即 bit7 置位写点唯一 `0x1202C6`、清位唯一 `0x120336`。
- raw u32 BE 指针命中 10 处：8 处 `ldi` 立即数+主表 `0x1BC330`+辅助表 `0x1CA9BC`；LE 0 处。主表 idx49 `0x1BC330={0x9F58D09B,1,1,0x12ECE2}`、idx50 `0x1BC340={0x9F58D098,3,0,0x12F15A}`；辅助表 6 字 `0x1CA9B8..0x1CA9CC={0x31,0x9F58D09B,1,0x32,0x9F58D098,3}`。

### S2 Task 2 入队点与分支锚点

- `0x1200B2 ldi r8=D098`（cmd32 3 字节窗口）、`0x1200BE ldi r10=D08E`、`0x1200C4 ldi r11=D09B`。
- 入口状态门：`0x1201A0 btsth #0x8,r11`（D09B bit7=1→`0x1203AC` 等 flag3 bit21）；`0x1201F4 btsth #0x8,r8`（D098 bit7=1 时 `0x1201E6..0x12024E` 循环等待，bit7=0 退到 `0x120250`）；`0x120258 btsth #0x8,r8`；`0x12025A beq →0x1202C6`（D098 bit7=1 时先走 `0x12025C..0x1202B6` 额外处理，但两路最终都汇合 `0x1202B8..0x1202C6` 置 D09B bit7 并送 slot 0x31）。
- 路径 A：`0x1202C6 borh #0x8,r11` → `0x1202C8 ldi #3,r4`/`0x1202CA ldi32 #0xFFBFFFFF,r5`/`0x1202D0 ldi #0xD1,r12`/`0x1202D4 int #0x40` → `0x1202D8 ldi #0x12E6F8,r12` → `0x1202DE call:d r12` + 延迟槽 `0x1202E0 ldi #0x31,r4` → `0x1202E2..0x1202F4 wai_flg(3,0x400000)`（r5=3,r6=0x400000,r7=2,svc 0xD2）→ `0x1202F8 ldi #0x120160,r12`/`0x1202FE jmp:d r12` 回主循环。
- 路径 B：`0x120322 btsth #0x8,r11` → `0x120324 beq:d →0x1203AC`；bit7=1 时 `0x120326 ldi #0x13,r4`/`0x120328 ldi #0xCB,r12`/`0x12032C int #0x40`（wai_sem）→ `0x12032E/0x120330/0x120334`（sig_sem 0x13）→ `0x120336 bandh #0x7,r11` → `0x120338 ldi #3,r4`/`0x12033A ldi32 #0xFFBFFFFF,r5`/`0x120340 ldi #0xD1,r12`/`0x120344 int #0x40` → `0x120348 ldi #0x12E6F8,r12`/`0x12034E call:d r12`/`0x120350 ldi #0x31,r4` → `0x120352..0x120364 wai_flg(3,0x400000)`；`0x1203B2 ldi32 #0x200000,r6` 对应 `0x1203AC` 等待 `flag3 bit21`。
- `ldi:8 #0x31,r4` 全 B ROM 9 处：除 `0x1202E0/0x120350` 两条入队延迟槽外，`0x21FCF6/0x5175F0/0x518A48/0x527B24/0x538876/0x541F7C/0x54D8C4` 均不紧邻 `0x12E6F8` 调用；5 处 rel12 直调 `0x12E8B4/0x12EB8E/0x12EC34/0x12EDFC/0x12EE1E` 延迟槽分别为 `#5/#7/#7/#0xB/#0xB`。

### S3 dispatcher 与完成回调

- `0x12DFD0 call →0x12E1EC`；dispatcher 以 `slot*16` 索引 `0x1BC020`（`0x12E26A ldi #0x1BC020,r12`、`0x12E270 lsl #4,r0`），把表项地址存入 `[0x9F58D858]`（`0x12E274 st r7,r0`），按表项 `+8` dir（`0x12E276 ldi #8,r13`、`0x12E278 ld r0,r0`、`0x12E27E cmp #1,r0`、`0x12E280 beq →0x12E28C`）分支；dir==1 在 `0x12E28C..0x12E2A8` 从 `[表项+0]` 读长度 `+0x0C`（表项 +12 低 16 位），循环 `0x12E2A4 ldub`（源 `[r13+r0]`）→`0x12E2A8 stb`（目的 `[r13+r10]`，r10=`0x9F58D97C`），即 D97C←D09B；末尾 `0x12E320 ldi #1,r4`、`0x12E324 ret`。
- 回调 `0x12ECE2`：`ldi r0=D09B` → `btsth #0x8,r0` → `beq →0x12ECF6`；bit7=1 经 `0x12ECEC ldi #0,r0`/`0x12ECEE ldi r12=D08F`/`0x12ECF4 stb [r12]←0` 清 D08F；`0x12ECF6..0x12ED02` 固定 `set_flg(3,0x400000)`（r4=3,r5=0x400000,r12=0xD0）；`0x12ED04 ret`。

## 3. 纯函数与真实 ROM 零桩 Oracle（P1、O1–O4 PASS）

- **P1**：`bit7_set(v)=v|0x80`；`bit7_clear_mask7(v)=v&(((7<<4)|0x0F)&0xFF)=v&0x7F`，256 值往返成立；dispatcher 拷贝为恒等映射；callback 仅 bit7=1 清 D08F且恒发 `set_flg(3,0x400000)`；五组反事实（错用 0x70 掩码、置位不改变 bit7、往返不还原、拷贝方向反、bit7 不清 D08F）均改变输出。
- **O1 路径 A**（`0x1202C6`→停 `0x1202E2`，v=0x00/0x15/0x7F）：`borh #8,r11` 后 D09B=0x80/0x95/0xFF；`0x12E6F8` 入口 r4=0x31；队列记录 `D508+0x31*12` = `9f58d5009f58d50000800000`（+0/+4 自环、+9=0x80）、头 `D500→0x9F58D754`；svc 序列 `clr_flg(3,0xFFBFFFFF)→wai_sem(0x11)→set_flg(3,8)→sig_sem(0x11)`；0 失配。
- **O2 路径 B**（`0x120322`）：bit7=1 三值 0x80/0x95/0xFF 经 `wai_sem/sig_sem(0x13)`、`bandh #7` 清为 0x00/0x15/0x7F、`clr_flg(3,0xFFBFFFFF)`、`0x12E6F8(r4=0x31)` 入队并停 `0x120352`；bit7=0 三值走 `beq:d →0x1203AC`（4 步、延迟槽 `0x120326` 已执行），零 svc、零入队、D09B 原值；0 失配。
- **O3 dispatcher**（`0x12E1EC`，D083=0x31，D97C 初值 0xAA，D09B∈{0x00,0x55,0x80,0xFF}）：每次停 `0x12E324` 且 r4=1、D858=0x1BC330、DA82=0x31、DA81=1；D97C 依次变为 00/55/80/FF，D09B 原值保持；路径含 `0x12E280→0x12E28C` 与 `0x12E2A4→0x12E2A8`；0 失配。
- **O4 回调**（`0x12ECE2`，D09B∈{00,7F,80,FF}×D08F∈{00,7F,FF} 共 12 组）：全部停 `0x12ED04`、仅一次 svc `(0xD0,3,0x400000)`；bit7=1 的 6 组经 `0x12ECEC..0x12ECF4` 清 D08F=0，bit7=0 的 6 组跳过并保持 D08F 输入值；D09B 只读；0 失配。

## 4. 真实 A+B 双进程桥只读观测（D1–D3 PASS）

沿用 R300 的既有默认关环境组合（CF/CIS22/TIMER/FW_STAGE/SER50/FW_DEV/CTR5C_SPI_GATE_NATURAL/FLASH/EXPEED + B tid7 跳板，零 RAM/flag/IRQ/帧注入），B reglog 改观测 `0x1202C6`（置位路径）、`0x120322`（bit7 门）、`0x120350`（路径 B 入队延迟槽），HMP 读 `[0x9F58D09B]`、`[0x9F58D08F]`、`[0x9F58D098..9C]`，B `stw` 盯 `[0x9F58D09B]`；A reglog 保留 `0x82632/0x81EB4/0x81874` 作零回归对照：

- **D1 零回归**：桥 `phase=spi`、`b_count=987`、`spi_xfers_n=604`、`error=None`、`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=355/wall_after_boot=0.809s`）；`hijack tries=1/prev_state=0x100004`，`passive wall_s=25.007`（本轮未把 `0x17B15A` 列入 B reglog，故 passive 跑满 `max_wait`；`t7_state=0x100004/done=0` 保持一致）；应答帧仍含 `0e03400000ae`，B `D44B..D44E=40000040`、mode=2。
- **D2 生产者链**：B reglog `0x1202C6=0`、`0x120322=1`、`0x120350=0`；A reglog `0x82632/0x81EB4/0x81874=0/0/0`；HMP settle/末态 `[0x9F58D09B]=00/00`、`[0x9F58D08F]=00/00`、`[0x9F58D098..9C]=0000000000/0000000000`；B `stw` 仅 1 条 `PC=0x40384 addr=0x9F58D098 size=4 old=new=0`（首条启动清零覆盖 D09B），与静态“仅 `0x1202C6` 置 bit7”一致。`0x120322` 唯一次命中的寄存器为 `r4=3、r5=0xFFBFFFFF、r12=0x120302、r0=0`；D09B bit7=0 使 `0x120324 beq:d` 直接跳 `0x1203AC`，故未执行 `bandh/入队`）。
- **D3 非恒真**：当前 `[0x9F58D09B]=00` bit7=0；纯函数/反事实证明 `set(7F)!=set(00)`、错用 0x70 掩码与 0x7F 不同、dispatcher 拷贝方向反、callback bit7 清 D08F 差异、callback 恒发 `set_flg(3,0x400000)` 均成立；本次窗口 `0x1202C6/0x120350=0` 与末态 bit7=0 相符。

## 5. 边界与下一步

- 静态范围为 B ROM 字面量 `ldi`/对齐 raw BE 指针/rel12 直调窗口，不排除计算跳转、寄存器间接调用或外部 DMA/测试注入改写；`[0x9F58D09B]` 的 bit7 写入者静态只闭合到 Task 2 `r11` 别名，动态窗口内仅观测到门 `0x120322` 以 bit7=0 跳过，未触发自然置位路径。
- Task 2 进入路径仍需上游：`0x1201F4/0x120250` 等处的 D098 bit7 / D08F 状态与 `0x1202C6` 路径 A 的前置条件在本窗口未满足；本轮不把“静态闭合”表述为自然发送或 A↔B IPC 自然打通。
- 下一步可选：① 追 `[0x9F58D098]`（cmd32 3 字节窗口）自然写入与 bit7 上游（B 接收/回调 `0x12F15A` 路径）；② 追 `[0x9F58D08F]`（D08F）置位/清零上游（`0x12ECE2` 清 0，谁置 1）；③ 追 A 侧 `[0x41A5E]` 选择器自然索引/`0xAD16E` 上游，或转 §一.2 按键环 / §一.3 辅助 DMA。

## 6. 验证命令与结果

```bash
bash qemu-fr/tools/wsl_build.sh                       # -Werror，990 目标，通过
python3 qemu-fr/tools/probe_r301_b_cmd31_producer_task2_chain.py   # 11 PASS / 0 FAIL
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest             # 30/30 PASS
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex               # PASS
python3 qemu-fr/tools/probe_acpu_uarts.py                           # 7/7 PASS
python3 qemu-fr/tools/probe_r299_a_selector_cd_upstream_closure.py # 12/12 PASS
python3 qemu-fr/tools/probe_r300_cmd31_flag9_cmd32_bridge_closure.py # 9/9 PASS
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py
python3 qemu-fr/tools/check_upload_rules.py
bash scripts/verify-remote.sh
```

本轮实测：`audit_assertions.py qemu-fr/tools` **468 个探针文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `source_sites=2676`/`env_total=694`/`device_vars=320`/`undocumented_device=32`；`audit_docs.py` `files=565 relative_links=2281 broken=0 active=8 oversized=0 dup_headings=0`；`check_upload_rules.py` PASS。
未跑全量 `gate_all.sh`；R299/R300 重跑会改写既有 artifact JSON，已按约定 `git checkout --` 还原，不提交其运行产物变更。
