# Round 330：B 侧 `u16[row+0x28]` 全量写者普查与非 1 可变写者门控（P1 §一.3，纯只读，11 PASS）

- **日期**：2027-01-02
- **对应台账**：[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §一.3（P1，仍 `[OPEN]`）
- **探针**：[`qemu-fr/tools/probe_r330_row_state_writer_census_nonone_gate.py`](../../qemu-fr/tools/probe_r330_row_state_writer_census_nonone_gate.py)
- **机器产物**：[`results/analysis/artifacts/r330_row_state_writer_census_nonone_gate/r330_row_state_writer_census_nonone_gate.json`](artifacts/r330_row_state_writer_census_nonone_gate/r330_row_state_writer_census_nonone_gate.json)
- **范围**：纯函数 + 只读 B ROM 解码 + 既有默认关 CF/CIS22/空白 FAT32/TIMER_TICK 器件模型组合下的只读 QEMU reglog/stw/HMP；**零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入**。默认 B-only 对照与 CF 模型组合对照并列，不把模型组合表述为无模型自然驱动。

## 选点与承接

R329 闭合了 `0x1A2200→0x1A2D82→0x1A2DE6` 状态门：`0x1A2D82` 仅在 `row+0x3E==1` 且 `u16[row+0x28]>1` 时调用 `0x1A2DE6`，而既有 CF 模型组合下 `u16[row+0x28]` 只被写到 1，故 `0x1A2DE6` 0 命中。本轮回答两个问题：

1. B 侧全镜像到底有哪些 `u16[row+0x28]` 写者，是否存在别处写 >1 或写 0 的路径；
2. 两个非恒 1 的可变写者分别受什么门控、值域边界是什么，在既有 CF 模型组合下为何不产生 >1。

## 结果总览

| 项 | 结果 |
| --- | --- |
| S1 写者普查 | 全 B ROM 恰 **10 个** `sth` 写 `u16[row+0x28]`：`0x1A2CEA/0x1A2CF8/0x1A2D6A/0x1A2D78/0x1A2DA8/0x1A2DC8/0x1A2DDA/0x1A2EEE/0x1A2EFC/0x1A3CB4`；`0x1A3F8C/0x1A42E8` 因中途 `r13` 重赋 `#0x10A`（写 `row+0x10A`）排除 |
| S2 写者分类 | **8 个恒 1**（`0x1A2CF8/0x1A2D78/0x1A2DA8/0x1A2DC8/0x1A2DDA/0x1A2EEE/0x1A2EFC/0x1A3CB4`）；**2 个变量**（`0x1A2CEA` 在 `0x1A2C86` 内、`0x1A2D6A` 在 `0x1A2D02` 内，store 源 `r4` 来自 `extub r4`） |
| S3 C86 门控 | 源 `u16[0x9F5A34DC+0x5E]=u16[0x9F5A353A]`，控制 `u8[0x9F5A34DC+0x76]=u8[0x9F5A3552]&0x01`；门关/低字节 0/奇数走 `0x1A2CF8` 写 1，仅门开且低字节非零偶数走 `0x1A2CEA` 写低字节 |
| S4 D02 门控 | 同源同控制位，另要求 `low8(value)==u8[0x9F5A3553]`；`0x1A2D4E..0x1A2D6C` 无 `cmp #0,r4` 零检查，故门开、匹配且 `v=0` 时在 `0x1A2D6A` 写回 **0**，否则匹配偶数写自身、其余走 `0x1A2D78` 写 1 |
| P1 C86 穷举 | `256×256`：门关 `32768` 组恒 1；门开 `32768` 组中低字节 0/奇数 `16512` 组写 1、非零偶数 `16256` 组写自身（2..254）；高字节不影响；永不写 0 或 >254 |
| P2 D02 穷举 | `4×256×256`：门关 `131072` 组恒 1；门开 `131072` 组中 eq≠v `130560` 组恒 1；eq=v 时奇数 `256` 组写 1、偶数 `256` 组写自身（含 `v=0` 写 0 共 2 组，其中 >1 为 `254` 组） |
| P3 反事实矩阵 | 10 组非恒真：`c86(0,2)=1`、`c86(1,2)=2`、`c86(1,3)=1`、`c86(1,0)=1`、`c86(1,0x0102)=2`、`d02(1,0,0)=0`、`d02(1,2,2)=2`、`d02(1,2,0)=1`、`d02(1,3,3)=1`、`d02(0,0,0)=1` |
| P4 合并值域 | 全部 10 写者合并值域 `{0,1}∪{2,4,...,254}`，共 **129** 个值、最大 **254**；不存在奇数 >1 或 >254 写者，>1 只能来自两个变量写者 |

## 静态证据（S1–S4，PASS）

- **S1/S2**：扫描全 B ROM 偶数对齐 `ldi:8 #0x28,r13`，要求前 400 字节内存在 `ldi:32 #0x8400` 行基址 provenance，并从锚点向后追踪 `r13` 生命周期（遇 `ldi/mov/add/add2 ...,r13` 重赋值即停止），仅接受 `sth` 且 `[r13+...]`；恰 10 个站点，与预期集合完全一致。`0x1A3F8C/0x1A42E8` 虽邻近含 `r13=0x28` 与 `stb`，但中途 `ldi:20 #0x10A,r13` 重赋，故排除。8 个恒 1 写者 store 源为 `r0` 且邻近 `ldi:8 #0x1,r0`；2 个变量写者 store 源为 `r4` 且函数内先 `extub r4`。
- **S3 C86**：`0x1A2C94 ldi:32 #0x9F5A34DC,r11` → `0x1A2CC6 ldi:8 #0x5E,r13` → `0x1A2CC8 lduh r11,r4`（读 `u16[0x9F5A353A]`）→ `0x1A2CCA ldi #0x76,r12`/`0x1A2CCC add r12,r8`/`0x1A2CCE btstl #0x1,r8`（测 `u8[0x9F5A3552]&1`）→ 门关或 `0x1A2CD2 extub r4` 后零/奇数均跳 `0x1A2CF4 ldi #1,r0` → `0x1A2CF8 sth`；门开且低字节非零偶数经 `0x1A2CEA sth r10,r4` 写低字节。
- **S4 D02**：`0x1A2D42 ldi:8 #0x5E,r13` → `0x1A2D44 lduh`（同源）→ `0x1A2D46 ldi #0x76,r0`/`0x1A2D48 add r8,r0`/`0x1A2D4A btstl #0x1,r0`（同控制位）→ 门关跳 `0x1A2D6C`；门开 `0x1A2D4E extub r4`、`0x1A2D50 ldi #0x77,r13`、`0x1A2D52 ldub r8,r0`（读 `u8[0x9F5A3553]`）、`0x1A2D54 cmp r4,r0`、`0x1A2D56 bne →0x1A2D6C`、`0x1A2D58 ldi #1,r0`/`0x1A2D5A and r4,r0`/`0x1A2D5C bne →0x1A2D6E`；奇数跳 fallback，偶数顺序落到 `0x1A2D6A sth r10,r4`。**关键发现**：`0x1A2D4E..0x1A2D6C` 没有 `cmp #0,r4` 零检查，故 `ctrl&1=1`、`eq==v`、`v=0` 时会把状态写回 0。fallback `0x1A2D74 ldi #1,r0` → `0x1A2D78 sth`。

## 动态只读对照（D0–D2，PASS）

| 场景 | 配置与窗口 | 观测 |
| --- | --- | --- |
| D0 默认 B-only | 无 CF/CIS22 模型，8 s，reglog PC `[0x40384,0x1A2C86,0x1A2CF8]` | boot 正对照 `0x40384=1`；`0x1A2C86=0`、`0x1A2CF8=0`；row0 状态无写 |
| D1 CF 模型组合 | 既有默认关 CF/CIS22/空白 FAT32/TIMER_TICK，12 s，reglog+HMP+stw，PC `[0x1A2C86,0x1A2CCA,0x1A2CF8]` | `0x1A2C86=1` 早于唯一 `0x1A2CF8=1`；`0x1A2CCA` 处 `r4=0`；HMP 读 `0x9F5A34DC` 长 `0x100` 与 `0x8420` 长 `0x30`：终态 `u16[0x9F5A353A]=0`、`u8[0x9F5A3552]&1=0`、`u8[0x9F5A3553]=0`；`stw` 恰一次 `PC=0x1A2CF8 addr=0x8428 size=2 old=0 new=1`，`0x1A2CEA` 0 写；row0 终态 `u16[0x8428]=1、[0x843E]=1、[0x8441]=0` |
| D2 同组合内点 | 10 s，reglog PC `[0x1A2C86,0x1A2D02,0x1A2EB2]`，其余同 D1 | `0x1A2C86=1`；`0x1A2D02=0`、`0x1A2EB2=0`；row0 状态唯一有效写仍为 `0x1A2CF8 0→1`，`0x1A2CEA/0x1A2D6A/0x1A2D78` 均未写 |

**读数解释**：既有 CF 模型组合能自然走到 `0x1A2C86`，但上游全局源 `u16[0x9F5A353A]=0` 且控制位 `u8[0x9F5A3552]&1=0`，所以 C86 走 fallback `0x1A2CF8` 写 1；D02 入口 `0x1A2D02` 与外层 `0x1A2EB2` 在该窗口未进入。D0 与 D1/D2 对照证明命中依赖显式器件模型组合，而非监控恒真。

## 结论与边界

1. 全 B ROM 仅 10 个 `u16[row+0x28]` 写者；8 个恒写 1，只有 `0x1A2CEA`（C86）与 `0x1A2D6A`（D02）能写非 1 值。
2. 两个变量写者共享源 `u16[0x9F5A353A]` 与控制位 `u8[0x9F5A3552]&1`；D02 额外受 `u8[0x9F5A3553]` 匹配门；D02 缺零检查，是唯一能写 0 的路径。
3. 任意写者要产生 `>1`，必须同时满足控制位为 1、源低字节为 `2..254` 的偶数（D02 还须 `eq==v`）。因此 `0x1A2DE6` 的 0 命中不是“缺少写者”，而是上游源/控制位尚未被自然置为上述组合。
4. 本轮未定位 `u16[0x9F5A353A]` 与 `u8[0x9F5A3552]/[0x9F5A3553]` 的写者或上游外设源；静态只覆盖所列 `r13/行基址/provenance` 锚点，动态只覆盖 8 s/12 s/10 s 三个窗口。**不宣称辅助 DMA 自然驱动，P1 §一.3 仍 `[OPEN]`**。

## 复现

```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r330_row_state_writer_census_nonone_gate.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

运行环境需有 QEMU 8.2.9 `qemu-system-fr`（`QEMU` 可覆盖）与 `data/B3000111.bin`；探针在新生成的临时空白 FAT32 镜像上运行既有默认关 CF 模型组合，结束后清理临时目录。
