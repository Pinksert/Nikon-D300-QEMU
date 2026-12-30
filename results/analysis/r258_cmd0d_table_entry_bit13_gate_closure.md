# Round 258：命令表 entry 13（cmd 0x0D）是 `[0x41B0E]` 唯一写者与 bit13 门源，bit14 上游闭合为“缺 cmd 0x0D”

- 日期：2026-12-31
- 对应 KNOWN_ISSUES：`§一 §1` P1 A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链（位图索引 14/31 生产者门）
- 探针：`qemu-fr/tools/probe_r258_cmd0d_table_entry_bit13_gate_closure.py`（13 PASS / 0 FAIL）
- 产物：`results/analysis/artifacts/r258_cmd0d_table_entry_bit13_gate_closure/r258_cmd0d_table_entry_bit13_gate_closure.json`
- 方法：纯只读。未改 C/H、未新增环境变量、未注入 RAM/flag/槽/帧；沿用 R255/R257 默认关诊断底座（`D300_A_FRT_BE_LATCH=1` + `EXTINT_DRV`/`FRT_BE`/`SER560`/`D582`/`DMA208` + 桥接外部 UART1 `late12`，关 `UART3_TX_IRQ`/`TICK2`）。不宣称自然双固件链路已打通，P1 仍 OPEN。

## 1. 本轮问题与一句话结论

R257 把 bit14（cmd 0x0E）阻塞定位到 `[0x3F8D1]` bit5 与 `[0x41B0E]`：`0xA1C40` 只在 bit13（指令位索引 13）置位时把 `[0x41B0E]` 拷入 `[0x3F9A2]` 并置 `[0x3F8ED]` bit5，而自然运行 `0xAD0CA` 从未写 bit13，`[0x41B0E]` 写入也为 0。

本轮把这两处上游完全闭合：

1. **bit13 的来源是命令字节本身**：分派器 `0xAD030` 在 `0xAD0A8` 延迟槽执行 `ldub r8,r4`，以 `r8=[0x41A5E]` 读当前命令字节到 `r4`，再经 `0xAD0A6 call:d *8` 进入 `0xAD0B0`；`0xAD0B0` 以 `0x3F8D0` 为基址按 `r4>>3`/`1<<(r4&7)` 置位，最后 `0xAD0CA orb` 写回。因此**只有命令 0x0D（13）才能置 `[0x3F8D1]` bit5**。
2. **`[0x41B0E]` 不是独立共享块/DMA 源，而是 cmd 0x0D 的 1 字节 payload 槽**：命令表 `0xE6908` 共 80 项×12B；entry 13（cmd 0x0D）字段 `fixed_len=0, payload_len=1, callback_k=7, fixed_src=0x3F9A2, dst=0x41B0E`。全 80 项中 `dst=0x41B0E` 唯一指向 entry 13；全镜像对立即数 `0x41B0E` 的静态地址引用只有 `0xA1C48` 读点，无直接 `stb/st/bor` 写者，故 `[0x41B0E]` 只能由 cmd 0x0D 到达时从 `0x41954` 拷入 1 字节 payload 写入（`0xAD0A2` 经 `0xAD716 stb` 路径）。
3. **自然运行缺的正是 cmd 0x0D**：真实 QEMU late12 运行 90 s（`b_count=881`）中 `0xAD0B0` 执行 30 次，`r4` 集合 23 个值不含 13/14/31；`0xAD0CA` 30 对写入与 r4 推导完全一致且 `(0x3F8D1,0x20)` 出现 0 次；`0x41B00..0x41B1F` 宽 stw 见 `0xAD716` 写入 28 个邻槽字节，但 `0x41B0E` 非启动写入 0 次。邻槽缺口正好是 `0x41B0E..0x41B11`：entry 13 的 1 字节（0x41B0E）与 entry 14（cmd 0x0E）的 3 字节固定拷贝（0x41B0F..0x41B11）都未发生。
4. **bit14 条件细化**：缺 cmd 0x0D 是上游唯一硬门；若 cmd 0x0D 到达，只有其首 payload 字节含 bit6/bit7（0x40/0x80）时，`0x3F9A2` 才满足 `0x9EAF2` Path A 的条件并置 bit14；若 payload=0x00/0x3F 或 payload_count=0，bit13 虽置位但 `0x3F9A2` 仍不满足 Path A，不置 bit14。反事实给出非恒真。

## 2. 静态闭包（S1–S8）

| 检查 | 内容 | 结果 |
|---|---|---|
| S1 | 命令表 `0xE6908` 解析 80 项；entry 13/14/17/11 字段与 dst/src 精确匹配 | PASS |
| S2 | 全 80 项及原始字节扫描中 `dst=0x41B0E` 唯一 entry 13；0x41B00..0x41B1F 由 entry 9/11/12/13/14/16/17/18 拼接覆盖 | PASS |
| S3 | 按 `fixed_len/payload_len` 区间覆盖 `0x41B0E` 的表项唯一 entry 13 | PASS |
| S4 | `0xAD030` 锚点齐全：`r8=[0x41A5E]`、`r5=0xE6908`、步长 12、`0xAD0A8 ldub` 延迟槽、`0xAD0B0` 基址 `0x3F8D0` + `asr#3` + `and7` + `lsl` + `orb` | PASS |
| S5 | `0xA1C40` 门控：测 `[0x3F8D1]` bit5，`0x41B0E -> 0x3F9A2`、置 `[0x3F8ED]` bit5，清 `0x3F8D1` bit13 | PASS |
| S6 | 全镜像 `0x80000..0x128000` 对 `#0x41B0E` 的立即数引用仅 `0xA1C48` 读点 | PASS |
| S7 | 纯函数 `parse_entry`/`setbit_base_d0`/`cmd_dispatch_plan` 对 80 项×6 个 payload_count 及 0..255 全部索引与独立参考 0 失配 | PASS |
| S8 | 纯函数门链 8 例与独立参考 0 失配，真值表含正反例 | PASS |

关键表项字段（原始 12B）：

| idx | cmd | fixed_len(b0) | payload_len(b1) | priority(b2) | callback_k(b3) | fixed_src | dst |
|---|---|---|---|---|---|---|---|
| 11 | 0x0B | 0 | 5 | 0x1E | 18 | 0x3F99A | 0x41B06 |
| 13 | 0x0D | 0 | 1 | 0x1E | 7 | 0x3F9A2 | 0x41B0E |
| 14 | 0x0E | 3 | 0 | 0x14 | 8 | 0x3F9A3 | 0x41B0F |
| 17 | 0x11 | 9 | 0 | 0x1E | 0 | 0x3F9A7 | 0x41B13 |

> 勘误补记：`0xE6908` 表共 80 项（0..79，70..79 为 `src=dst=0x41A65` 空项），R253 的 `count=46` 仅覆盖早期片段；第二轮位图 picker 扫描 80 位，本表项下标一致。

## 3. 完整门链

```
B→A UART3 帧首字节 0x0D
  → [0x41A5D]/[0x41A5C] 经 0xACEAC 选择器写入 [0x41A5E]
  → 0xAD030 分派 entry 13：
       (a) 0xAD0A8 ldub 取 r4=0x0D → 0xAD0B0/0xAD0CA 置 [0x3F8D1] bit5
       (b) entry13 payload_len=1：0x41954 payload 首字节 → [0x41B0E]（0xAD716）
  → 0xA1C40 测 [0x3F8D1] bit5=1：
       [0x41B0E] → [0x3F9A2]，置 [0x3F8ED] bit5，清 [0x3F8D1] bit5
  → 0x9EAF2：若 [0x3F9A2] bit7/6 置位（payload ∈ {0x40,0x80} 等）
       则 0x9EB62 置 [0x3F8C7] bit6（位图 bit14 = cmd 0x0E）
  → Task 8 picker 选中 cmd 0x0E，entry 14(callback_k=8) 分派 0x9EBE0 链
```

若 payload=0x10（仅 bit4），则走 `0x9EAF2` Path B；自然 `r4=0` 且 `[0x3F8FA]` bit4 实测 0，仍不置 bit14。若 payload=0x00/0x3F 则 Path A/B 均不成立；若 payload_count=0，entry 13 仅置 bit13、不发生 payload 拷贝，`0x3F9A2` 仍保持 0。

## 4. 纯函数与反事实（非恒真）

`probe_r258` 的 8 例门链真值表（独立参考 0 失配）：

| 例 | bit13 置位 | `0x41B0E` | A1C40 拷贝 | 0x9EAF2 路径 | bit14 |
|---|---|---|---|---|---|
| cmd0x0D payload=0x80 | 是 | 0x80 | 是 | A_set_bit14 | **置位** |
| cmd0x0D payload=0x40 | 是 | 0x40 | 是 | A_set_bit14 | **置位** |
| cmd0x0D payload=0x00 | 是 | 0x00 | 是 | none | 否 |
| cmd0x0D payload=0x3F | 是 | 0x3F | 是 | B_skip_fa4_r4_0 | 否 |
| cmd0x0D payload_count=0 | 是 | 0x00（未拷） | 是 | none | 否 |
| cmd0x01 payload=0x80 | 否 | 0x00 | 否 | none | 否 |
| cmd0x0E payload=0x80 | 否 | 0x00 | 否 | none | 否 |
| cmd0x0D payload=0x80，bit14 已置 | 是 | 0x80 | 是 | A_already_bit14 | 否 |

正例与反例同时存在，证明模型不是恒真断言：同一入口在缺 cmd 0x0D 或 payload 无 bit6/7 时返回假，在 cmd 0x0D+payload 0x80 时返回真。

## 5. 动态实测（真实 QEMU，D1–D5）

正式运行：`late12_r258`，`runtime_b=90.0`（60 s 尝试后按探针重试逻辑延长，仍为自然运行，不注入命令/位/帧），`b_count=881`，`error=null`。

- `0xAD0B0` 命中 **30** 次，`0xAD0CA` 命中 **30** 次，`0xA1C40` 命中 **14** 次。
- `r4`（命令行索引）集合 23 个：`{1,2,3,4,5,6,7,8,9,11,12,16,17,18,20,21,22,24,36,41,42,44,69}`（十六进制 `0x1..0x45`，省略 0x0A 等未出现值）；**不含 13（0x0D）、14（0x0E）、31（0x1F）**。
- 由 30 个 r4 预测的 `(目标字节, 掩码)` 对与 `0xAD0CA` 观测 30 对完全一致；其中 `(0x3F8D1, 0x20)` 出现 **0** 次。
- 宽 stw `0x41B00..0x41B1F` 共 39 行；排除启动清零 `0x80518` 后，唯一非启动写者为 `0xAD716`，写入 **28** 个字节：`0x41B00..0x41B0D` 与 `0x41B12..0x41B1F`；`0x41B0E..0x41B11` 四字节均未写，`0x41B0E` 非启动写 **0** 次。`0x41B0B..0D` 与 `0x41B12/13` 等邻槽均已写入，排除“整表未运行”的空转解释。
- 终态回灌纯函数：自然态（r4 无 13、bit13 写 0、0x41B0E 写 0）不触发 A1C40；反事实喂入 cmd 0x0D + payload=0x80 后 `bit_set=true`、`0x41B0E=0x80`、`a1c40_fired=true`、`0x9EAF2` 走 `A_set_bit14` 且置 bit14。

## 6. 与既有轮次的关系及剩余边界

- **R257**：已证 `0x9EAF2` 两路径不通、`0x3F8D1` bit5 需位索引 13、`0x3F8C9` 无 bit31 直接写者。本轮补齐 bit13/`[0x41B0E]` 的上游：bit13 由 `0xAD0B0` 以 `[0x41A5E]=0x0D` 置位；`[0x41B0E]` 是 entry 13 的 payload 槽而非独立 DMA/共享块。
- **R230/R252**：`[0x41A5E]` 的静态写者仅 `0xACC4E`/`0xACED8`/`0xACEE6`/`0xACEEE`；`[0x41A5D]` 唯一来自 UART3 RX 首字节 `[0x41952]`，R252 观察到 40% 步比后 UART3 RX 首字节全 0x00。结合本轮：自然态缺少 B→A 首字节 0x0D，故 bit13→bit14 终态链条无入口。
- **仍开放**：
  1. B 侧 UART3 TX 命令字节生成/队列 `0x12E6F8` 是否存在产生 0x0D 的上层状态（或该命令是 A 侧本地发起但 A 自身尚未初始化）未证。
  2. `[0x41A5F]` 覆盖支路（`0x41A64!=0`）是否可能提供 0x0D 未审计。
  3. 位图 bit31（cmd 0x1F）仍无直接/间接写者证据，保持 R257 开放。
  4. R256 下一步 ②：不依赖 `FRT_BE_LATCH` 时 `D300_A_UART_RIE_RX` 对 UART1 早期链的影响边界未做。

## 7. 复现与下一轮方向

```bash
python3 qemu-fr/tools/probe_r258_cmd0d_table_entry_bit13_gate_closure.py
```

预期输出 `SUMMARY 13/13 PASS, 0 FAIL`；同时刷新 artifact JSON（运行产物）。

下一轮建议（P1 §1 继续优先）：审计 B 侧发送帧首字节生成链（B 队列 `0x12E6F8` → CTR5C/UART3 TX → A 侧 `[0x41952]`），确认 0x0D 是否属于 B 侧合法命令空间；若 B 侧无 0x0D，则查 A 侧 `[0x41A5F]`/`0x41A5D` 其他自然来源，否则把 bit14 的根因升级为 B 侧命令序列缺失并在 KNOWN_ISSUES 记录可复现证据。
