# Round 296：§一.3 P1 辅助 DMA 行表填充函数分支与调用点闭包（R39 遗留项 3）

> 范围：`KNOWN_ISSUES.md` §一.3 P1 `[OPEN]`「辅助 DMA 通道运行期未自然驱动」。本轮闭合 R39 报告（[`r39_aux_fields_rw.md`](r39_aux_fields_rw.md)）§4/§6 遗留项 3——“填充块 `0x1A3C6A..0x1A3CA2` 的实际进入条件、行号取值、调用点与执行时刻未在自然例 trace 上复核”。  
> 方式：纯只读，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入。  
> 状态：P1 §一.3 仍 `[OPEN]`（仅闭合 R39 遗留项 3；不宣称 aux1/2/3 武装位/GO 命令或描述符 RAM 已自然驱动）。

## 1. 交付物

- 探针：`qemu-fr/tools/probe_r296_aux_row0_filler_branch_closure.py`（9 PASS / 0 FAIL）
- 工件：`results/analysis/artifacts/r296_aux_row0_filler_branch_closure/r296_aux_row0_filler_branch_closure.json`
- 既有上游报告：[`r39_aux_fields_rw.md`](r39_aux_fields_rw.md)

## 2. 静态闭包（S1–S3，PASS）

- **S1 / R39 截断范围订正**：真实函数范围为 `0x1A3C6C..0x1A3CBA`（37 条锚点全匹配）。R39 所记 `0x1A3C6A..0x1A3CA2` 中，`0x1A3C6A` 实为前一函数 `ret:d` 的延迟槽 `ld r9`；尾端 `0x1A3CB6 ret:d` 后延迟槽为 `0x1A3CB8 ldi:8 #0x0,r4`，且有 R39 未列出的第三分支 `0x1A3CA4..0x1A3CB4` 与状态写 `sth u16[row+0x28]=1`。
- **S1 / 分支锚点**：`0x1A3C80 bne *34→0x1A3CA4`（`byte[row+0x41]!=0`）、`0x1A3C88 bne *14→0x1A3C98`（`u16[row+0x28]!=1`）、`0x1A3C94 bra *32→0x1A3CB6`、`0x1A3CA0 bra *20→0x1A3CB6`。
- **S2 / 三分支写矩阵**：行地址公式 `row=0x8400+r4*0x50`（16 行，row0=`0x8400`、row1=`0x8450`）：
  - `byte[row+0x41]!=0` → `(row+0x25,row+0x26)=(0xCA,0xC8)`，写点为 `0x1A3CA8/0x1A3CAE`，随后 `0x1A3CB4 sth` 落 `u16[row+0x28]=1`；
  - `byte[row+0x41]==0 && u16[row+0x28]!=1` → `(0xC5,0xC4)`，写点 `0x1A3C9A/0x1A3CA2`（后者为 `0x1A3CA0 bra:d` 延迟槽），不动 state；
  - `byte[row+0x41]==0 && u16[row+0x28]==1` → `(0x30,0x20)`，写点 `0x1A3C8E/0x1A3C96`（后者为 `0x1A3C94 bra:d` 延迟槽），不动 state。
  - 六条字节写全为 `stb`，状态写为 `sth`。
- **S3 / 唯一调用点与参数传递**：全 B ROM 中 `ldi:32 #0x1A3C6C,r12` 仅 `0x1A2218` 1 处，直接相对 `call` 0 处；调用位于 `0x1A1E80` 函数内，调用指令 `0x1A221E call:d r12`，调用延迟槽 `0x1A2220 mov r9,r4` 将行号参数经 `r9→r4` 传入。调用前返回码门 `0x1A21E8/0x1A21EA`、`0x1A21FA/0x1A21FC`、`0x1A2214/0x1A2216` 非 0 均跳 `0x1A2224`；`0x1A2200` 读 `byte[row+0x41]` 只门控 `0x1A2D82` 调用，不门控填充函数自身。

## 3. 纯函数与真实 ROM 零桩 Oracle（P1、O1，PASS）

- **P1 纯函数**：30 组输入非恒真——`byte[row+0x41]!=0` 25 组走 `(0xCA,0xC8,setstate)`，`=0 && u16!=1` 4 组走 `(0xC5,0xC4)`，`byte==0 && u16==1` 恰 1 组走 `(0x30,0x20)`；16 行步长 0x50 与 row0/row1 基址校验通过。
- **O1 真实 B ROM 零桩 Oracle**（`0x1A3C6C..0x1A3CB6`，跨越 3 分支 × 行号 0..15 共 16 组，fast 4 / C5 6 / CA 6）：全部写在行内偏移 `0x25/0x26`（CA 另写 `+0x28`），邻字节 `0x24/0x27` 保持哨兵，0 失配。

## 4. 真实 QEMU 动态（D0–D3，PASS）

- **D0 默认 B-only 基线（8 s，无 CF/CIS22 器件模型）**：boot 正对照 `0x40384` 命中 1 次（step 108426），`0x1A1E80` 与 `0x1A3C6C` 均 0 次，row0 `0x8425/0x8426` 无 `0x30/0x20` 写；证明后续正例并非恒真监控。
- **D1–D3 既有默认关 CF 器件模型组合**：在默认基线环境上叠加 `D300_CF=1`、`D300_CF_RW=1`、`D300_CF_CIS22=1`、空白 FAT32（`probe_natural_fat32.build_fat32_image`）与 `D300_TIMER_TICK=1`/`D300_TIMER_MS=2`/`D300_TIMER_MAX=2000`，零 RAM/flag/IRQ/帧注入：
  - **D1**：boot 1 次（step 108426）；`0x1A1E80` 1 次（约 step 1.18M、本次 1177381）、`0x1A2218` 1 次（本次 step 1189428）；`stw` 实测 `PC=0x1A2CF8 addr=0x8428 0→1`（step 1189398）、`PC=0x1A3C8E addr=0x8425 0→0x30`（step 1189445）、`PC=0x1A3C96 addr=0x8426 0→0x20`（step 1189449）。
  - **D2**：`0x1A3C6C` 入口 1 次（本次 step 1189432）且 `r4=0`（row0），`0x1A3C8E` 命中 1 次（step 1189447）；`0x1A3C96` 作为 `bra:d` 延迟槽不触发 `reglog-on-pc`（0 次），但 `stw` 记录其写 `0x8426=0x20`（step 1189450）且晚于 `0x8425=0x30`（step 1189446）；C5/CA 写点与 state 写点 0 次。
  - **D3**：`0x1A3C84 lduh row+0x28` 命中 1 次，负分支 `0x1A3C98`/`0x1A3CA4` 0 次；HMP `pmemsave` 终态 row0 `0x8423=0x98`、`0x8425=0x30`、`0x8426=0x20`、`u16[0x8428]=1`、`0x8441=0`；row1 `0x8475/0x8476=0`（未触碰非 0 行）。

## 5. 边界与下一步

- 本轮只闭合 R39 遗留项 3（函数边界/三分支/唯一调用点/行号与动态时序），验证的是“行表填充函数本身在既有模型组合下按快速分支写入 row0”；D1–D3 依赖既有默认关 CF/CIS22/空白 FAT32/TIMER_TICK 器件模型组合，**不是无模型默认自然打通**。
- P1 §一.3 仍 `[OPEN]`：aux1/2/3 的武装位与 GO 命令（`+0x06 0x8000`/`+0x02 0x4000` 等）及描述符 RAM 的自然驱动仍未闭环。
- 下一步：在既有模型组合上继续追 `0x1A1E80` 的 `0x1A2200` 门与 `0x1A2D82` 后续调用链、以及 aux1/2/3 武装/GO 的自然写者；或回到 §一.1 上游未闭项与 §一.2 按键事件环。
