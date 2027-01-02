# R331：B 侧行处理状态全局字段 `0x9F5A353A/0x9F5A3552/0x9F5A3553` 上游写者与字节交换来源（P1 §一.3，纯只读）

- **日期**：2027-01-02
- **轮次**：Round 331（累计 331）
- **KNOW_ISSUES 条目**：§一.3 辅助 DMA 通道运行期自然驱动（P1，仍 `[OPEN]`）
- **探针**：[`qemu-fr/tools/probe_r331_global_fields_upstream_writer.py`](../../qemu-fr/tools/probe_r331_global_fields_upstream_writer.py) — **9 PASS / 0 FAIL / 9**
- **工件**：[`results/analysis/artifacts/r331_global_fields_upstream_writer/r331_global_fields_upstream_writer.json`](artifacts/r331_global_fields_upstream_writer/r331_global_fields_upstream_writer.json)
- **变更边界**：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入；仅纯函数模型、B 固件静态反汇编与既有默认关 CF/CIS22/空白 FAT32/TIMER_TICK 器件模型组合的只读 QEMU reglog/stw/HMP 对照。

## 目标（承接 R330 遗留）

R330 把 `u16[row+0x28]` 的 10 个写者闭合为 8 个恒 1 + 2 个变量写者，并发现两变量共享全局暂存区 `0x9F5A34DC` 的目标偏移：

- 源值 `u16[0x9F5A34DC+0x5E] = u16[0x9F5A353A]`
- 控制位 `u8[0x9F5A34DC+0x76] & 1 = u8[0x9F5A3552] & 1`
- D02 匹配字节 `u8[0x9F5A34DC+0x77] = u8[0x9F5A3553]`

本轮定位这三个全局字段的直接/间接写者及其上游来源，回答“为何既有 CF 模型组合下源值/控制位全 0，导致 C86 走 fallback 写 1”。

## 结论摘要

1. **无直接标量写者**：全 B 镜像中绝对目标地址 `0x9F5A353A`、`0x9F5A3552`、`0x9F5A3553` 的字面引用均为 0 处；基址 `0x9F5A34DC` 的字面引用恰 5 处，全部位于 5 个统一执行“0x200 字节拷贝 + 16 位字节交换”的函数内。
2. **唯一写入方式是整块覆盖**：启动期 `0x40384` 对 BSS 区域做 4 字节零清（覆盖该 0x200 区域）；运行期由 5 个函数之一从 0x200 字节源缓冲拷贝并逐对 16-bit 字节交换进暂存区，没有任何针对 `+0x5E/+0x76/+0x77` 的直接 `stb/sth/stw`。
3. **上游源为 row 描述符**：C86/D02 等由 `0x1A1E80` 帧调用；帧内 `0x1A1E84 enter #576` 分配局部栈，`r14-0x23C` 的 0x200 字节缓冲区先由 `0x1A1EA8` 清零（512 个 `stb`），再由 `0x1A2914` 以 256 个 `sth` 从 `u32[row+0x10]` 指向的 0x200 字节描述符拷贝。目标偏移在帧内仅被这两个 PC 写入，值均为 0。
4. **字节交换会重排目标字段**：交换后 `staging[0x5E] = desc[0x5F]`、`staging[0x5F] = desc[0x5E]`、`staging[0x76] = desc[0x77]`、`staging[0x77] = desc[0x76]`；因此控制位与匹配字节在描述符视图中互换，大端 `value = (desc[0x5F] << 8) | desc[0x5E]`，低字节取自 `desc[0x5E]`。
5. **动态实证（仅既有 CF 模型组合）**：row0 `u32[0x8410]=0x60002000`，该 0x200 字节描述符仅 6 个低偏移非零字节（`0x2/0x3/0x4/0x6/0x7/0xE`），`0x5E/0x5F/0x76/0x77` 全 0；全局暂存区写入点仅 boot 零清 `0x40384`（128×4B）、memcpy `0x1B69B4`（512×1B）与 C86 字节交换 `0x1A2CB8`（256×2B），目标偏移 old/new 全 0；D02 未进入。
6. **边界**：尚未定位“谁在运行期把描述符 `+0x5E/+0x76/+0x77` 或上游外设源改成非零”的自然事件源；P1 §一.3 仍 `[OPEN]`，不宣称辅助 DMA 自然驱动。

## 静态与纯函数（S1–S3、P1–P2 PASS）

- **S1（基址引用与目标直写普查）**：`0x9F5A34DC` 字面引用恰 5 处，对应的基址装载 PC 为 `0x1A2C94`（`0x1A2C86`）、`0x1A2D10`（`0x1A2D02`）、`0x1A2F3A`（`0x1A2F08`）、`0x1A3008`（`0x1A3000`）、`0x1A30C6`（`0x1A30BE`）；`0x9F5A353A/0x9F5A3552/0x9F5A3553` 字面引用均为 0。
- **S2（拷贝 + 字节交换签名）**：`0x1A2C86`/`0x1A2D02`/`0x1A2F08`/`0x1A3000` 均含 `ldi:32 #0x1B699A`（memmove/memcpy 叶函数，实际 store PC `0x1B69B4`）、长度 `#0x200` 与 256 次 `sth` 字节交换循环；`0x1A30BE` 则调用 `0x1A2840` 把描述符直接拷入基址后再做 256 次字节交换。
- **S3（帧/描述符数据流锚点）**：`0x1A1E80 stm1 {r12,r13,r14,r15}`、`0x1A1E84 enter #576`、`0x1A1EA8 stb r0,r12`（清零 0x200 缓冲）；`0x1A2910 ld r0,r0`（`r0 <- [r13+r0]`，即 `u32[row+0x10]`）、`0x1A2912 lduh r0,r0`、`0x1A2914 sth r8,r0`；同帧 `0x1A220E call:d r12` 调用 D82（`0x1A2208` 装载 `#0x1A2D82`），`0x1A21EE` 装载 `#0x1A2F08` 后在 `0x1A21F4` 调用。
- **P1（字节交换模型）**：零描述符映射为 `value=0/ctrl=0/eq=0`，C86/D02 均走 fallback 写 1；样例 `desc[0x5E,0x5F]=0x12,0x34`、`desc[0x76,0x77]=0x01,0x02` 交换后 `staging[0x5E,0x5F]=0x34,0x12`、`staging[0x76,0x77]=0x02,0x01`，大端 `value=0x3412`、`ctrl=desc[0x77]&1=0`、`eq=desc[0x76]=1`。
- **P2（反事实矩阵 8 组）**：同一 0x200 描述符仅改 `0x5E/0x5F/0x76/0x77`，交换后可得到 C86/D02 输出 0/1/2/4：
  - `swap_flips_value_low`：`desc[0x77]=1, desc[0x5E]=2, desc[0x5F]=0` → fields `(2,1,0)`，C86=2、D02=1（若不做交换低字节会来自 `desc[0x5F]=0`，C86 变 1）；
  - `swap_flips_ctrl`：仅 `desc[0x76]=1` → fields `(2,0,1)`，C86=1、D02=1（若不交换控制位会变 1，C86 变 2）；
  - `ctrl1_value2_eq2` → `(2,1,2)` C86=2、D02=2；`ctrl1_value_high` → `(0x200,1,0)` C86=1、D02=0；`ctrl1_valuehigh_eq2/eq4` → `(0x200,1,2/4)` 均 1/1；`ctrl1_v0_eq0` → `(0,1,0)` C86=1、D02=0；`ctrl1_v4_eq4` → `(4,1,4)` 4/4。证明交换与门控模型非恒真。

## 动态只读对照（D0–D3 PASS）

动态均使用既有默认关器件模型组合：`D300_DISPATCH=1,D300_EXPEED_PORTS=1,D300_SER50_IRQ=1,D300_DUAL60_DEV=1,D300_DUAL60_STATUS=0x8C`，正例另加 `D300_CF=1,D300_CF_CIS22=1,D300_TIMER_TICK=1,D300_TIMER_MS=2,D300_TIMER_MAX=2000,D300_CF_RW=1` 与探针临时生成的空白 FAT32 镜像；不修改 C/H，不伪造 RAM/flag/IRQ/帧事件。

| 场景 | 监控/参数 | 实测关键值 | 判定 |
|---|---|---|---|
| D0 默认 B-only 8 s | reglog `0x40384/0x1A2C86/0x1A2CF8`，stw row0 `0x8420` | boot=1，C86=0，`0x1A2CF8`=0，stw 仅 17 条（无 row0 状态写） | 负对照成立，正例依赖显式模型组合 |
| D1 CF 模型组合 12 s | reglog `0x1A1E84/0x1A2238/0x1A2C86`；stw 帧缓冲 `0x9F817434` 长 `0x200`；HMP 读全局/row/描述符 | 命中 `0x1A1E84=1, 0x1A2238=1, 0x1A2C86=1`，step 1,186,863 < 1,193,992 < 1,200,925；入口 `r14=0x9F817670`，`r14-0x23C=0x9F817434`；帧内写仅 `0x1A1EA8`×512（stb）与 `0x1A2914`×256（sth），目标偏移 `0x5E/0x76/0x77` 仅这两站点写且 old/new 全 0；row+0x10=`0x60002000`，描述符 `0x5E/0x5F/0x76/0x77=0`、非零字节 6 个（`0x2,0x3,0x4,0x6,0x7,0xE`）；全局 `u16[0x9F5A353A]=0,b76=0,b77=0` | 帧内上游写者闭合为清零+描述符拷贝 |
| D2 同组合 HMP 只读 | row0 `0x8400` 0x50、指针后描述符 0x200、全局 0x100 | 同 D1：`0x60002000`，`0x5E/0x5F/0x76/0x77=0`，`nz=6`，全局目标全 0 | 与 D1 互证 |
| D3 同组合 12 s | reglog `0x1A2C86/0x1A2D02/0x1B699A`；stw 全局暂存区 `0x9F5A34DC` 长 `0x200` | 命中 C86=1、D02=0、`0x1B699A`=1；暂存区写仅 `0x40384`×128（4B 零清）、`0x1B69B4`×512（1B memcpy）、`0x1A2CB8`×256（2B 字节交换）；目标偏移各 3 个命中且 late old/new 全 0 | 全局写入路径闭合为 boot 零清+拷贝+交换 |

## 复现命令

```bash
cd <REPO>
python3 qemu-fr/tools/probe_r331_global_fields_upstream_writer.py
bash qemu-fr/tools/wsl_build.sh
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
python3 qemu-fr/tools/probe_acpu_uarts.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py
```

Round 331 验证结果：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7；R331 探针 9/9；R330 探针回归 11/11；`audit_assertions.py` 498 文件 0 FAIL/76 WARN；`audit_boundaries.py` `source_sites=2693/env_total=696/device_vars=322/undocumented_device=32`；`audit_docs.py` 0 断链。

## 下一步边界

- 待定位：row0 之外各 row 的 `row+0x10` 描述符写入方，及描述符偏移 `+0x5E/+0x76/+0x77` 的自然填充事件源（来自辅助 DMA/外设/固件常规路径）；以及 `0x1A3000`/`0x1A30BE` 动态是否可达。
- 既有边界：§一.3 仍 `[OPEN]`，不宣称辅助 DMA 通道运行期自然驱动；§一.1/§一.2 保持原状。
