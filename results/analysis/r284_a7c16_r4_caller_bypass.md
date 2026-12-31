# Round 284：`0xA7C16` 调用者与入参 r4 溯源——`0xA7D14→0xA82E2` 的静态不可达链

> **轮次**：Round 284（P1 §一.1，2027-01-01；纯只读零 C/H、零新增 env、零 RAM/flag/IRQ/协议帧注入）
> **探针**：`qemu-fr/tools/probe_r284_a7c16_r4_caller_bypass.py`（**11 PASS / 0 FAIL**）
> **产物**：`results/analysis/artifacts/r284_a7c16_r4_caller_bypass/r284_a7c16_r4_caller_bypass.json`
> **一手依据**：`docs/d300-open-source-references.md` §1 的 Infineon FR60/FR80 硬件手册指令语义、`nikon-firmware-tools` 的 `FrEmulator`/`FrInstructionSet` 独立实现（R120 已三方核对 `ldi/stb/sth/ldub/btstl` 与分支偏移语义）；§5 的 `FrSysCallEnvironment` / `TOPPERS/ASP` 语义核对用于确认本链为固件内部寄存器/控制流问题而非 RTOS 语义差异

## 1. 选点与结论摘要

承接 R283 的下一步「追 `0xA7C16` 入参 r4/调用者」，本轮把「为什么 `0xA7C16` 第一分支恒走 `0xA7D62` 旁路」以及「`0xA7D14→0xA82E2→[0x4561D]` bit0 置位链在 firmware 中是否可达」闭合到可验证证据：

1. **`0xA7C16` 调用者全集**：A ROM 全 ROM 仅 3 处立即数引用 `0xA7C16`，即 `0xA6C08/0xA6C68/0xA6D72` 的 `ldi:20 #0xA7C16,r12`，各紧随 `0xA6C0C/0xA6C6C/0xA6D76 call r12`。无直接分支目标，也无 32 位或 24 位原始指针表项。
2. **r4 的来源恒为 `0x41834`**：每个 `0xA7C16` 调用点前都紧邻 `ldi:20 #0xA7BBC,r12` + `call r12`（`0xA6C02/0xA6C06`、`0xA6C62/0xA6C66`、`0xA6D6C/0xA6D70`），中间无分支入口、无 r4 写者。`0xA7BBC` 入口 `0xA7BBC ldi:20 #0x41834,r4` 设置 r4；其后至 `0xA7C16` 之间仅 `0xA7BBC` 自身写 r4，函数以 `0xA7C12 ret:d` 返回，因此三个调用点到达 `0xA7C16` 时 r4 恒为 `0x41834`（低字节 `0x34`）。
3. **门片恒走旁路**：`0xA7C16` 的 `0xA7C2E stb #-1,r4`/`0xA7C30 ldub #-1,r0`/`0xA7C36 cmp #0x0,r0`/`0xA7C38 beq *6→0xA7C40` 仅在 r4 低字节为 0 时进入 `0xA7C40..0xA7D60`；自然低字节 `0x34`≠0 时 `0xA7C3A ldi #0xA7D62,r12` + `0xA7C3E jmp r12` 直接旁路。区间 `[0xA7C40,0xA7D62)` 的唯一外部控制转移入口就是 `0xA7C38` 的 `beq`，前驱 `0xA7C3E` 是无条件 `jmp`，不存在顺序落空入口。
4. **`0xA7D14→0xA82E2` 静态不可达**：`0xA7D12 bandh #0xE,r9` 与 `0xA7D14 call op5=0,*1484→0xA82E2` 位于该不可达区间；`0xA82E2` 全 ROM 唯一控制转移入口为 `0xA7D14`（立即数引用 0、原始指针表项 0）。因此 `0xA82E2` 内 `[0x4561D]` bit0 的两个 setter `0xA8386/0xA83F8 borl #0x1` 在固件直接调用图中没有可达路径。这解释了 R283 D1 中 `[0x4561D]` bit0 恒 0、`0xA8A06` 0 命中，以及 `0xA8A98` 门无法自然打开的原因：不是时序未到，而是上游置位链被 `0xA7C16` 的 r4 低字节旁路静态截断。

## 2. 静态、纯函数与真实 ROM Oracle

| 项 | 覆盖 | 结果 |
| --- | --- | --- |
| S1 调用点全集 | `0xA7C16` 立即数引用、直接分支目标、32/24 位原始指针扫描 | 仅 `0xA6C08/0xA6C68/0xA6D72` 三处 `ldi:20 #0xA7C16,r12`，各随 `call r12`；直接分支 0、raw32 0、raw24 0 |
| S2 前置 helper 调用 | 三个调用点前的 `ldi #0xA7BBC,r12`+`call r12` 与区间分支/写者 | 三处齐全；前置调用至 `0xA7C16` 调用之间无分支入口、无 r4 写者 |
| S3 r4 写者审计 | `0xA7BBC..0xA7C16` 全部指令的 r4 写者、返回点 | 仅 `0xA7BBC` 一处 `ldi:20 #0x41834,r4`；函数以 `0xA7C12 ret:d` 返回（延迟槽 `0xA7C14 sth r5,r0`） |
| S4 旁路门与区间入口 | `0xA7C2E..0xA7C3E` 指令、`[0xA7C40,0xA7D62)` 外部控制转移 | `beq *6→0xA7C40`；唯一外部入口为 `0xA7C38→0xA7C40`，前驱为无条件 `jmp r12` |
| S5 `0xA82E2` 入口与 setter | `0xA7D12/0xA7D14→0xA82E2` 目标计算、全 ROM 入口扫描、`0xA8386/0xA83F8` | `0xA7D14+2+1484=0xA82E2`；`0xA82E2` 唯一入口 `0xA7D14`（无立即数/指针引用）；两处 `borl #0x1` 位于其中 |
| O1 `0xA7BBC` 返回值 Oracle | 真实 ROM `0xA7BBC`，`[0x45669]` 0..3 × `[0x3F81C]` 0..15 × `[0x3F7E3]` 6 边界值 = 384 组 | 全部返回且 r4 恒 `0x41834`；0 失配 |
| O2 门片 Oracle | 真实 ROM `0xA7C2E..0xA7C3E`，r4 低字节 0..255 全部 256 组 | 仅低字节 0 进 `0xA7C40`，其余 255 组进 `0xA7D62`；帧槽 `r14-1` 保存低字节；0 失配 |
| O3 组合 Oracle | `0xA7BBC` 192 组输出 r4 送入 `0xA7C2E..0xA7C3E`；反事实 r4=`0x41800` | 192 组全部走 `0xA7D62`；反事实走 `0xA7C40`，非恒真 |
| P1 纯函数与反事实 | 门片模型遍历 256 个 r4 低字节；改比较常量 `0x34`、调用者指针低字节异或 `0x34` | 1 组进入 `0xA7C40`、255 组旁路；两项反事实各改变 2 组，模型非恒真 |

## 3. 真实 A+B 双进程桥只读观测

沿用 R274–R283 的 A+B 桥配置与 B tid7 纯函数入口跳板（显式替身），零注入、只读 `reglog` 与 `[0x41834..0x41838)` 的 `stw`。

### D1：调用链与 r4 运行期值

- `reglog(0xA7BBC, 0xA7C16, 0xA7D14)`：`0xA7BBC` 命中 **3** 次、`0xA7C16` 命中 **2** 次、`0xA7D14` **0** 次。两次 `0xA7C16` 事件读取到的 r4 均为 `0x41834`；`0xA7BBC` 三次入口事件 r4 也已是 `0x41834`。
- `stw [0x41834]` 共 4 行，PC 分布 `{0x80518:1, 0xA7C0E:3}`：启动清零后，均由 `0xA7BBC` 内的 `0xA7C0E sth` 写入，无 `0xA7C40..0xA7D60` 区间写行。
- 桥末态：`phase=spi`、`b_count=785`、`spi_xfers_n=405`；B `mode=2`、`t7_state=0x100004`、`done=0`、`d44b_4=40000040`、`0x17B15A` 唤醒 1 次。

### D2：旁路目标与被跳过分支

- `reglog(0xA7C16, 0xA7D62, 0xA7C40)`：`0xA7C16` 命中 **2** 次、旁路目标 `0xA7D62` 命中 **2** 次（与调用次数相等）、被跳过的 `0xA7C40` **0** 次。两次 `0xA7C16` 事件 r4 均为 `0x41834`，与 D1 和静态数据流一致。
- `stw [0x41834]` 共 4 行，桥末态同 D1，复现 R283 的桥契约。

## 4. 当前 P1 断点与下一步

- 本轮闭合 R283 留下的 `0xA7C16` 入参 r4 来源：`0xA7BBC` 将 r4 固定为 `0x41834`（低字节 `0x34`），三个调用点之间无重新赋值、无其他调用入口；因此 `0xA7C16` 的 `0xA7C38 beq→0xA7C40` 分支在 firmware 直接调用路径上不可达，`0xA7D14 call 0xA82E2` 及其内的 `[0x4561D]` bit0 setter 均在静态上被截断。`0xA8A98` 的入口仍然 `[OPEN]`，需要外部写 `[0x4561D]` bit0 的自然事件源或该链之外的置位者；当前固件静态图中没有。
- 下一步优先转向 `[0x7]` bit1 自然值与 `0x80F8A` 向量 IRQ 自然源（`0xA8A98` 另一道直接门），或保留 `[0x3F413]` 非 0、`[0x40008]` bit3、`[0x40042]` bit1 主树首门；本轮不宣称 `0xA82E2` 的外部写入不可能，只证固件代码直接调用不可达。
- 边界：所有结论来自只读 ROM 静态扫描、真实 ROM 零桩 Oracle 与真实 A+B 桥只读观测；未修改 C/H、未新增环境变量、未写入 RAM/flag/IRQ/协议帧，不宣称自然双固件联动已打通。P1 §1 仍 `[OPEN]`。

## 5. 复现

```bash
python3 qemu-fr/tools/probe_r284_a7c16_r4_caller_bypass.py
```

探针输出 **11 PASS / 0 FAIL**，并生成 `results/analysis/artifacts/r284_a7c16_r4_caller_bypass/r284_a7c16_r4_caller_bypass.json`。
