# Round 285：`[0x40008]` bit3 自然值来源——启动清零写者与 `0xE2FEC` 间接写者

> 对应 `KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`）。纯只读零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
> 探针：[`qemu-fr/tools/probe_r285_40008_bit3_writer_chain.py`](../../qemu-fr/tools/probe_r285_40008_bit3_writer_chain.py)（**9 PASS / 0 FAIL**）；机器产物：[`artifacts/r285_40008_bit3_writer_chain/r285_40008_bit3_writer_chain.json`](artifacts/r285_40008_bit3_writer_chain/r285_40008_bit3_writer_chain.json)。

## 1. 结论摘要

1. **直接引用全部不是写指令**：A ROM 常量引用 `0x40008` 共 **18 处**，全部是 `ldi:20 #0x40008,rX` 地址装载。下游 11 处以 `btstl/btsth #0x8` 直接测 **bit3**（`0x8268C/0x827D2/0x82A58/0x82E42/0x8354A/0x8383C/0x8437A/0x855BE/0x94978/0x987B0/0x987C8`），1 处测 bit2、2 处测 bit1、1 处测 bit0；余下 3 处为 `0x92AC6`（r7/r2 死装载）、`0x9DBF4`（读字节复制到 `0x3F920`）、`0xDD0F0`（r8 传入 `0xE2F66`）。
2. **启动清零是自然写者**：`0x80506..0x80520` 以 `0x80518 st r4,r0` 把 32 位 0 写入 `[0x3F000,0x4592C]`（**含端点**、步长 4、共 **6732** 次）；`0x40008` 在索引 **1026**（步 5136）被写成 0。此前“`[0x40008]` 无立即数写者”不等于无写者，本轮补上该间接写者。
3. **存在第二个间接写者但不触碰 bit3**：`0xDD0F0 ldi #0x40008,r8` 调 `0xE2F66`；后者 `0xE2FDA ldub r8,r0`→`and 0xFFFFFF3F`→`or 0x40`→`0xE2FEC stb r8,r0` 把 `[0x40008]` 改写为 `(old & 0x3F) | 0x40`：清 bit7、置 bit6、**保留 bits0..5（含 bit3）**。全 256 字节输入真实 ROM 零桩 Oracle 0 失配。
4. **真实 A+B 桥只读观测**：完整 12.892 s 窗口内 `stw [0x40008]` 仅 1 行：`0x80518`（4B，old=new=0，step 14852）；`0xDD0F0` 与 `0xE2FEC` 均 0 命中，`0x82E42` 命中 1 次。自然末值 `[0x40008]=0x00`，bit3=0；读口 `0x82E3E..0x82E44` 全 256 组 Oracle 表明 bit3=0 走 `0x82E54`（bit3=1 才去 `0x82E46`）。

## 2. 静态引用与写者

| 项目 | 结果 |
| --- | --- |
| `#0x40008` 直接引用 | 18 处，全为 `ldi:20 #0x40008,rX` |
| bit3 读点（`btstl/btsth #0x8`） | 11 处：`0x8268C/0x827D2/0x82A58/0x82E42/0x8354A/0x8383C/0x8437A/0x855BE/0x94978/0x987B0/0x987C8` |
| 其它位读点 | bit2：`0x9A406`（1 处）；bit1：`0x8C738/0x91F68`（2 处）；bit0：`0x9AE4E`（1 处） |
| 非位测引用 | `0x92AC6`（r7=`0x40008`、r2=`0x4000A` 死装载，`0x92AC6..0x92EC0` 无后续 r7/r2 引用）；`0x9DBF4`（读一字节复制到 `0x3F920`）；`0xDD0F0`（r8=`0x40008` 调 `0xE2F66`） |
| 启动清零写者 | `0x80506 ldi #0x4592C,r5`；`0x8050A ldi #0x3F000,r4`；`0x80516 ldi #0,r0`；`0x80518 st r4,r0`；`0x8051A add #4,r4`；循环到 `r4 > 0x4592C`；`0x80520 ret` |
| `0xE2FEC` 间接写者 | `0xDD0F0..0xDD102` 装载 r8 并调用 `0xE2F66`（`0xE2F66 st r8` 保存）；`0xE2FDA ldub r8,r0`、`0xE2FDC ldi:32 #0xFFFFFF3F,r1`、`0xE2FE2 and r1,r0`、`0xE2FE4 ldi:8 #0x40,r1`、`0xE2FE6 or r1,r0`、`0xE2FEC stb r8,r0` |

## 3. 零桩真实 ROM Oracle 与纯函数边界

- **O1 启动清零**：真实 ROM 从 `0x80506` 执行到 `0x80520`，共 6732 次 store；首址 `0x3F000`、末址 `0x4592C`；`0x40008` 恰命中 1 次（索引 1026、step 5136），写入值 0；哨兵 `0x40008/0x3F000/0x45928/0x4592C` 归零，区外 `0x3EFFC` 保持 `0x11`；与纯函数模型 0 失配。
- **O2 `0xE2FDA..0xE2FEC` 全 256 字节**：输出恒为 `(old & 0x3F) | 0x40`，bit3 对全部 256 组保持原值；样本 `0x00→0x40`、`0x08→0x48`、`0x40→0x40`、`0x7F→0x7F`、`0x80→0x40`、`0xFF→0x7F`；0 失配。
- **O3 `0x82E3E..0x82E44` 全 256 字节**：`btstl #0x8` 恰在 bit3=1 时到 `0x82E46`、否则到 `0x82E54`；样本 `0x00/0x40→0x82E54`、`0x08/0x48→0x82E46`；0 失配。
- **P1 反事实非恒真**：启动循环对 5 个目标地址给出 3 命中/2 不命中且索引各异；自然 `0x08 → 启动清零 0 → E2FEC 0x40` 得 bit3=0；反事实去掉启动清零得 `0x48`（bit3=1），去掉 `E2FEC` 得 `0x08`（bit3=1）；若把 `E2FEC` 的 `0x3F` 掩码改为清 bit3 的 `0x37`，会改变 128 组输入结果。

## 4. 真实 A+B 双进程桥只读动态

沿用 R274–R284 同配置与 B tid7 纯函数入口跳板（显式只读替身）：

- **D1**：`stw [0x40008]` 仅 1 行 PC `0x80518`（size=4、addr=`0x40008`、old=new=0、steps=14852）；`0xDD0F0=0`、`0xE2FEC=0`、`0x82E42=1`；无其他写者，末值 `0x00`，bit3=0。
- **D2 零回归**：`phase=spi`、`b_count=785`、`spi_xfers_n=405`、`error=null`；`settle fs=3/d442=0xE0/f7=0x50000026/tick=355/ok=true`；`hijack tries=1/prev_state=0x100004`；B 末态 `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次；线上应答末帧 `0e03400000ae`。
- **D3 反事实**：以自然末值 `0x00` 回灌读口模型得 `0x82E54`；仅把 bit3 置 1 的 `0x08` 回灌得 `0x82E46`，两者不同，读口模型非恒真。

## 5. 边界与下一步

- 本轮证明：A RAM `[0x40008]` 的 bit3 在自然启动路径由 `0x80518` 清零写者置 0，唯一已定位的另一固件间接写者 `0xE2FEC` 保持 bits0..5 且不清/不置 bit3；真实 12.892 s 桥窗内 `0xE2FEC` 未触发，自然读口走 bit3=0 分支。
- 边界：不排除外部器件、DMA 或未执行路径对 A RAM 的直接写入；`0xE2FEC` 触发条件（`0xDD0F0` 调用者）本轮未命中，仅静态定位于 `0xE2F66`。
- 下一步：P1 §1 保留 `[0x7]` bit1 自然值、`0x80F8A` 向量 IRQ 自然源，以及 `[0x3F413]` 非 0、`[0x40042]` bit1 主树首门；§一.2 物理按键事件环与 §一.3 辅助 DMA 仍为 P1 备选。

## 6. 验证记录

- `bash tools/wsl_build.sh`（`-Werror`）通过；`d300_ab_bridge.py --spi-selftest` 30/30 PASS、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7 PASS；`probe_r284_a7c16_r4_caller_bypass.py` 11/11、`probe_r283_a8a98_caller_gate.py` 11/11。
- 审计：`audit_assertions.py qemu-fr/tools` 452 探针 0 FAIL / 76 条既有 WARN；`audit_boundaries.py` 环境变量计数不变（`env_total=694`/`device_vars=320`/`undocumented_device=32`）；`audit_docs.py` 0 断链。
