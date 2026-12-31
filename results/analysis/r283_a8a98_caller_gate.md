# Round 283：`0xA8A98` 唯一调用门、`0xA89EE` 边沿消费与 `[0x45627]` 自然值深化

> **轮次**：Round 283（P1 §一.1，2026-12-31；纯只读零 C/H、零新增 env、零 RAM/flag/IRQ/协议帧注入）
> **探针**：`qemu-fr/tools/probe_r283_a8a98_caller_gate.py`（**11 PASS / 0 FAIL**）
> **产物**：`results/analysis/artifacts/r283_a8a98_caller_gate/r283_a8a98_caller_gate.json`
> **一手依据**：`docs/d300-open-source-references.md` §1 的 Infineon FR60/FR80 指令语义与 `nikon-firmware-tools` 独立实现（R120 已三方核对 `btstl/btsth #u4,@Ri` 为内存字节测试、`bandl/bandh/borl/borh` 4 位立即数按位操作；见 `results/analysis/r120_task5_dispatch_oracle.md`）

## 1. 选点与结论摘要

承接 R282 下一步「`0xA8A98` 调用者/进入门（D1 0 命中）」，本轮把 `0xA8A98` 的静态控制流入口、`0xA89EE` 的一次性边沿消费门，以及其上游 `[0x45627]` 的全部写者与自然值闭合到可验证证据：

1. **唯一调用者**：全 ROM 无 `#0xA8A98` 立即数引用、无直接分支目标；唯一控制转移是 `0xA89EE` 内 `0xA8A06 call op5=0, *144`，目标 `0xA8A06+2+144=0xA8A98`。`0xA89EE` 自身仅由 `0xA6CC0/0xA6D9C` 两处 `ldi #0xA89EE,r12` + `0xA6CC4/0xA6DA0 call r12` 调用。
2. **门控语义**：`0xA8A02 btstl #0x1,r8` 测 `[0x4561D]` bit0（`r8=0x4561D`）；`0xA8A04 beq cc=2,*4` 目标 `0xA8A0A`。bit0=0 时跳过 `0xA8A06 call` 与 `0xA8A08 bandl #0xE,r8`；bit0=1 时落入调用，返回后 `0xA8A08` 用低半字节掩码 `0b1110` 只清 bit0、保留 bits1..7（一次性的边沿消费），随后 `0xA8A0A btstl #0x8,r8` 测 bit3。因此 `0xA8A98` 需要 `[0x4561D]` bit0 先被外部置 1，不能由自己维持。
3. **`[0x45627]` 上游写者全集**：直接引用 18 处、def-use 18 处、写站点 12 个全部 `stb r12,r0`。其中 10 个站点（`0xA6AC6/0xA6B88/0xA6BFC/0xA6C5E/0xA6D66/0xA8A92/0xA8B0C/0xA8B98/0xA8C2C/0xA90D6`）前驱 `ldi:8 #0x0,r0` 恒写 0；`0xA6D78/0xA6D80` 把旧值存栈槽 `-1`，`0xA6DA2/0xA6DA8` 原样恢复（save/restore 恒等）；`0xA7F30..0xA7F3A` 从 `[0x4562C]` 拷贝。其余 6 处仅读无写。
4. **自然值及 R281 归因修正**：真实桥中 `0xA7F3A` 把 `[0x45627]` 依次写成 `0x40→0x28→0x27`，随后由 `0xA90D6/0xA6AC6/0xA6B88` 等清零。四值门 `{0x22,0x25,0x27,0x28}` 确实在 `0xA7D62` 旁路被读到（`0xA7D64` r0 取值 `0x28/0x27`），但 `0xA7D12/0xA82E2` 仍 0 命中，原因是 `0xA7C16` 进入后的第一分支：`0xA7C2E stb #-1,r4` 保存 r4 低字节，`0xA7C30 ldub #-1,r0` 读取后 `0xA7C36 cmp #0,r0` / `0xA7C38 beq *6→0xA7C40`；非 0 时 `0xA7C3A ldi #0xA7D62,r12` + `0xA7C3E jmp r12` 跳过 `0xA7C40..0xA7D10` 四值比较与 `0xA7D14 call 0xA82E2`。自然入口 r4=`0x41834`，低字节 `0x34` 非 0，直接走 `0xA7D62` 旁路。因此 R281 将 `0xA7D12=0` 单纯归因于「`[0x45627]` 未命中四值门」需要细化：自然 `[0x45627]` 会进入四值集合，只是该分支路径上的 `0xA7D12` 被更早的 r4 低字节旁路绕开。

## 2. 静态、纯函数与真实 ROM Oracle

| 项 | 覆盖 | 结果 |
| --- | --- | --- |
| S1 调用图 | `0xA8A98` 立即数引用/直接分支目标/全 ROM 控制转移扫描；`0xA89EE` 立即数与 `call r12` | 0 引用、0 直接分支、唯一 `0xA8A06 call op5=0,*144→0xA8A98`；`0xA89EE` 仅 `0xA6CC0/0xA6D9C` 两处引用并紧随 `0xA6CC4/0xA6DA0 call r12` |
| S2 调用门 | `0xA89F2/0xA8A02/0xA8A04/0xA8A06/0xA8A08/0xA8A0A` 指令与分支目标 | `beq *4→0xA8A0A`；`bandl #0xE` 仅清 bit0；`call→0xA8A98` |
| S3 `[0x45627]` 写者审计 | 18 引用/18 def-use/12 `stb r12,r0` | 10 恒零写者 + `0xA6D80` 存栈/`0xA6DA8` 恢复恒等 + `0xA7F3A` 拷贝；6 处只读 |
| S4 分支旁路 | `0xA7C2E..0xA7C48` 与 `0xA7D62/0xA7D64`、`0xA7D12/0xA7D14→0xA82E2` | 非 0 参数经 `0xA7C3E jmp r12` 绕过 `0xA7D12`；旁路 `0xA7D62` 同样读 `[0x45627]` |
| O1 入口门 Oracle | 真实 ROM `0xA8A02..0xA8A0A`，`[0x4561D]` 全部 256 初值 | bit0=0 → `0xA8A0A`（不调用）；bit0=1 → `0xA8A98`；0 失配 |
| O2 清位 Oracle | 真实 ROM `0xA8A08..0xA8A0A`，256 初值 | 结果恒为 `old & 0xFE`（只清 bit0）；0 失配 |
| O3 拷贝 Oracle | 真实 ROM `0xA7F30..0xA7F3C`，`[0x4562C]` 256 初值 | `[0x45627] := [0x4562C]`；0 失配 |
| O4 恢复 Oracle | 真实 ROM `0xA6DA2..0xA6DAA`，帧槽 `r14-1` 256 初值 | `ldub #-1,r0` 后原样恢复 `[0x45627]`；0 失配 |
| P1 纯函数与反事实 | 调用门模型遍历 256 初值 | bit0=1 的 128 组调用并清 bit0、bit0=0 的 128 组跳过；反事实改门掩码为 bit1 改变 128 组、改清位掩码为 `0xFF` 改变 128 组，非恒真 |

## 3. 真实 A+B 双进程桥只读观测

沿用 R274–R282 的 A+B 桥配置与 B tid7 纯函数入口跳板（显式替身），零注入、只读 `reglog` 与单字节 `stw`。

### D1：调用门自然取值

- `reglog(0xA8A02, 0xA8A06, 0xA8A08)`：`0xA8A02` 命中 **1** 次，`0xA8A06` **0** 次，`0xA8A08` **0** 次。说明自然 `[0x4561D]` bit0=0，`0xA89EE` 虽然进入且执行了 `btstl`，但 `beq` 直接跳到 `0xA8A0A`，既没有调用 `0xA8A98`，也没有执行清位指令。
- `stw [0x4561D]` 共 8 行，PC 分布 `{0x80518:1, 0xA6C32:1, 0xA6ED4:1, 0xA70FC:2, 0xA829C:1, 0xA82C4:1, 0xA92A4:1}`，全部落在 42 个静态写站∪启动 `0x80518`，全部行 old/new bit0=0，无 `0xA8386/0xA83F8` 置位行；与 R281 动态结论一致。
- 桥末态：`phase=spi`、`b_count=988`、`spi_xfers_n=604`；B `mode=2`、`t7_state=0x100004`、`done=0`、`d44b_4=40000040`、`0x17B15A` 唤醒 1 次。

### D2：上游 `[0x45627]` 与旁路

- `reglog(0xA7C16, 0xA7D64, 0xA7D12)`：`0xA7C16` 命中 **2** 次，`0xA7D64` 命中 **2** 次，`0xA7D12` **0** 次。`0xA7D64` 处 r0 读到 `[0x45627]` 为 `0x28` 与 `0x27`，说明自然状态已经进入四值集合，但函数在 `0xA7C38` 已按参数分支跳到 `0xA7D62` 旁路，未到达 `0xA7C40..0xA7D14`。
- `stw [0x45627]` 共 7 行，PC 分布 `{0x80518:1, 0xA6AC6:1, 0xA6B88:1, 0xA7F3A:3, 0xA90D6:1}`：启动清零后 `0xA7F3A` 将 `[0x45627]` 从 `0x00→0x40→0x28→0x27`（`[0x4562C]` 拷贝），`0xA90D6/0xA6AC6/0xA6B88` 清零回 `0x00`；所有行 PC 落在 12 个静态写站∪启动 `0x80518`。
- 桥末态：`phase=spi`、`b_count=785`、`spi_xfers_n=405`；B `mode=2`、`t7_state=0x100004`、`done=0`、`d44b_4=40000040`、`0x17B15A` 唤醒 1 次。

## 4. 当前 P1 断点与下一步

- `0xA8A98` 静态入口已闭合为唯一门控调用 `0xA89EE→0xA8A06`，其前置条件是 `[0x4561D]` bit0=1；R281 已证该 bit 的置位点仅在 `0xA82E2` 的 `0xA8386/0xA83F8`。自然桥中 `[0x4561D]` bit0 恒 0（D1 8 行全 0），且 `0xA7C16` 被参数旁路、`0xA7D12/0xA82E2` 0 命中，所以 `0xA8A98` 与 `[0x3F81C]` bit1 仍保持 0。
- 上游 `[0x45627]` 的 12 个写者与自然值已闭合；下一步可追 `0xA7C16` 的调用者/入参 r4（为什么自然 r4 低字节恒 `0x34` 非 0），或转向 `[0x7]` bit1 自然值与 `0x80F8A` 向量 IRQ 自然源；保留 `[0x3F413]` 非 0、`[0x40008]` bit3、`[0x40042]` bit1 主树首门。
- 边界：所有结论来自只读 ROM 静态、真实 ROM 零桩 Oracle 与真实 A+B 桥只读观测；未修改 C/H、未新增环境变量、未写入 RAM/flag/IRQ/协议帧，不宣称自然双固件联动已打通。P1 §1 仍 `[OPEN]`。

## 5. 复现

```bash
python3 qemu-fr/tools/probe_r283_a8a98_caller_gate.py
```

探针输出 **11 PASS / 0 FAIL**，并生成 `results/analysis/artifacts/r283_a8a98_caller_gate/r283_a8a98_caller_gate.json`。
