# Round 324：B 侧 Task 22 外层分派选择器 `u32[0x9F59F8B8]` 写者与 `_WT4????.BIN` 上游闭包（P1 §一.2，纯只读）

> 日期：2027-01-02　对应 `KNOWN_ISSUES.md` §一.2 `[OPEN]`　探针：[`probe_r324_task22_selector4_writer_upstream_closure.py`](../../qemu-fr/tools/probe_r324_task22_selector4_writer_upstream_closure.py)（**10 PASS / 0 FAIL**）
>
> 本轮零 C/H 改动、零新增 env、零 flag/RAM/IRQ/帧注入；只做 B3000112.bin 静态/纯函数核验与自然 B 6 s × 4 路只读 reglog+watch 对照。P1 §一.2 仍 `[OPEN]`，不宣称自然启动 Task 22 或 A↔B 打通。

## 1. 选点与问题

R323 闭合了 `0x19B8F0` 双锁存（`D00+0x3F0/0x3F1`）与 `D00+0x369` 置/清点，并指出 `0x19B8F0` 唯一调用点 `0x17ADCC` 位于 `0x17AC50` 的 5 路跳转分支内。本轮承接该留问，静态闭合 `0x17AC50` 的分派选择器 `u32[0x9F59F8B8]` 全部写者、包装函数与上游文件名处理入口，并用自然 B 只读窗口核验这些上游点均未被触发。

## 2. 静态与纯函数结论（S1–S5 PASS）

地址均以 B3000112.bin 的 B_BASE=`0x40000` 大端映射（文件偏移 = VA - 0x40000）。

### S1 `0x17AC50` 5 路分派与纯函数

`0x17AC50` 在 `0x17AC80 ldi:32 #0x9f59f8b8,r12`、`0x17AC86 ld r12,r0` 读取 `u32[0x9F59F8B8]`，随后：

- `0x17AC8E add2 #-1,r0`、`0x17AC90 cmp #0x4,r0`、`0x17AC92 bc cc=4,*8 → 0x17AC9C`；
- `0x17AC9C mov r0,r13`、`0x17AC9E ldi:32 #0x1cad94,r12`、`0x17ACA4 lsl #0x2,r13`、`0x17ACA6 ld r12,r12`、`0x17ACA8 jmp r12`；
- 表 `0x1CAD94` 四项目标依次为 `0x17ACAA`、`0x17AD06`、`0x17AD58`、`0x17ADA0`；未查表路径 `0x17AC94 ldi:32 #0x17ADEC,r12`、`0x17AC9A jmp:d r12` 落默认 `0x17ADEC`。

纯函数 `dispatch_case(sel)`：`sel-1` 无符号 `<4` 时查表，否则默认。输入 `(0,1,2,3,4,5)` 输出 `(0x17ADEC,0x17ACAA,0x17AD06,0x17AD58,0x17ADA0,0x17ADEC)`，与表/分支 6/6 一致。

### S2 `u32[0x9F59F8B8]` 引用全景

全镜像直接 `ldi:32 #0x9F59F8B8` 恰 **9 处**：

| 类别 | 指令点 | 语义 |
| --- | --- | --- |
| 读 | `0x17A868` | getter |
| 读 | `0x17A91E` | 另一 4 路表（表 `0x1CAD84`） |
| 读 | `0x17AC80` | 主分派 `0x17AC50` |
| 写 0 | `0x17A614 → 0x17A61A st`（`0x17A612 ldi:#0,r0`） | `0x17A60E` 入口初始化 |
| 写 0 | `0x17A6BC → 0x17A6C2 st`（`0x17A6BA ldi:#0,r0`） | `0x17A6B6` 入口初始化 |
| 写 1 | `0x17B84C → 0x17B852 st`（`0x17B84A ldi:#1,r0`） | `0x17B71A` 尾部 |
| 写 2 | `0x17B8A6 → 0x17B8AC st`（`0x17B8A4 ldi:#2,r0`） | `0x17B85E` 尾部 |
| 写 3 | `0x17B95E → 0x17B964 st`（`0x17B95C ldi:#3,r0`） | `0x17B8B8` 尾部 |
| 写 4 | `0x17BA2A / 0x17BA4C st`（`0x17BA4A ldi:#4,r0`） | `0x17B970` 尾部，**值 4 唯一写者** |

纯函数写者表为 `{0x17A61A:0,0x17A6C2:0,0x17B852:1,0x17B8AC:2,0x17B964:3,0x17BA4C:4}`；除这些直接引用外不排除运行期计算地址/DMA 写入。

### S3 文件名处理入口、通配匹配与包装门

`0x17A60E` 依次把三个 12 字节模式交给 `0x17BA58`（循环中 `0x17BAAC ldi:8 #0x3f,r0`、`0x17BAAE cmp r0,r5` 处理 `?` 通配单字节），命中后调用对应包装函数：

| 模式地址 | 模式字符串 | 匹配后包装函数 | 目标 setter | 写入值 |
| --- | --- | --- | --- | --- |
| `0x1CAD74` | `B300????.BIN` | `0x17B52E` | `0x17B71A` | 1 |
| `0x1CAD64` | `A300????.BIN` | `0x17B59E` | `0x17B85E` | 2 |
| `0x1CAD54` | `S???????.BIN` | `0x17B60C` | `0x17B8B8` | 3 |

另一入口 `0x17A6B6` 把 `0x1CAD44` `_WT4????.BIN` 交给同一 `0x17BA58`，命中后调用包装 `0x17B67A`；`0x17A60E`/`0x17A6B6` 均在序言把选择器初始化为 0。`0x17BA58` 内部还引用 `0x1CAD10` 的 `A:\` 与 `0x1CAD14` 的 `WT-4` 字符串。

包装前置常量：

- `0x17B52E`：`0x17B534` 读 `u32[0x9F59F90A]`，`0x17B53E ldi:32 #0x700000,r1` 比较后调 `0x17B71A`；
- `0x17B59E`：`0x17B5A4` 读同全局，`0x17B5AE ldi:20 #0x80002,r1` 比较后调 `0x17B85E`；
- `0x17B60C`：`0x17B612` 读同全局，`0x17B61C ldi:20 #0x40000,r1` 比较后调 `0x17B8B8`；
- `0x17B67A`：`0x17B682 ldi:32 #0x9F5A0D00,r11`，检查 `D00+0x36B==2`（`0x17B694 cmp #2,r0`）、`D00+0x3EE==0`（`0x17B6A2 cmp #0,r0`）及 `0x17B6AE ldi:32 #0x1000000,r1`/`0x17B6B4 cmp r1,r0`/`0x17B6B6 bls` 放行 `u32[D00+0x14]>=0x1000000`，再 `0x17B6F2 call:d → 0x17B970` 置 4。

纯函数 `selector_for_name(name)` 对 7 个输入返回 `[1,2,3,4,0,0,0]`（`B3000111.BIN`/`A3000111.BIN`/`S3000111.BIN`/`_WT40111.BIN`/长度不足/前缀不符/空串）；反事实：把 `B3002???.BIN` 代入 `B3000111.BIN` 返回 False，`????????.BIN` 可匹配 `X1234567.BIN`，证明通配谓词非恒真。纯函数 `wrapper4_pre(d36b,d3ee,val)` 基准 `(2,0,0x1000000)` True、`val=0xFFFFFF` False、`d36b=1` False、`d3ee=1` False、`val=0x1000001` True。

### S4 仅 sel=4 到达 `0x19B8F0`

`0x17ADCC` 处 `0x19B8F0` 的 `ldi:32` 引用仍唯一；仅 sel=4 对应的 `0x17ADA0` 分支连续经过 `0x17A78C`（`r4!=0`）、`0x17AE04`、`0x125A42`（`r4==0` 才落默认）、`0x17AE82`（`r4!=0`）后到 `0x17ADCC ldi:32 #0x19B8F0`/`0x17ADD2 call r12`。sel=1/2/3 路径不含该调用。

### S5 上游调用点

- `0x17AC50` 的 `ldi:32` 引用仅 `0x21CBC6`（`0x21CBCC call r12`）与 `0x248E06`（`0x248E0C call r12`）；
- `0x17A60E` 唯一调用点 `0x21C1F4`；`0x17A6B6` 唯一调用点 `0x248504`；
- 四个包装函数的 `ldi:32` 引用分别仅 `0x17A64C/0x17A66E/0x17A690/0x17A6F4`。

## 3. 自然 B 6 s × 4 路动态（D1–D5 PASS）

环境沿用既有 `NATURAL_ENV={D300_DISPATCH=1,D300_EXPEED_PORTS=1,D300_SER50_IRQ=1,D300_DUAL60_DEV=1,D300_DUAL60_STATUS=0x8C}`，只读 reglog + watch（`u32[0x9F59F8B8]`、`u32[0x9F59F90A]`、`u8[D00+0x36B]`、`u8[D00+0x3EE]`），无新增 env/注入。

| 路 | 观测 PC | 正控 | 结果 |
| --- | --- | --- | --- |
| D1 | `0x198038 / 0x17AC86 / 0x17BA4C` | `0x198038=1` | 分派读 0、值 4 写者 0 |
| D2 | `0x170A52 / 0x17A6B6 / 0x17B67A` | `0x170A52=1` | `_WT4` 入口 0、包装 4 为 0 |
| D3 | `0x198038 / 0x17B52E / 0x17B59E` | `0x198038=1` | 包装 1/2 均 0 |
| D4 | `0x170A52 / 0x17B60C / 0x17B970` | `0x170A52=1` | 包装 3 与 setter4 均 0 |

每路 watch 共 11 条，4 路结构一致：`u8[0x9F5A106B]`（`D00+0x36B`）在开机 `0x40384` 与 `0x198038/0x170A52` 处均为 `0→0`，`u8[0x9F5A10EE]`（`D00+0x3EE`）仅 `0x40384` 写 0，`u32[0x9F59F90A]` 仅 `0x40384` 写 0；`u32[0x9F59F8B8]` 的 4 个字节仅 `0x40384` 开机写 0，没有任何 1/2/3/4 写入，连初始化函数 `0x17A61A/0x17A6C2` 都未自然到达。D5 聚合断言成立。

## 4. 反事实与边界

- 纯函数反事实：`selector_for_name` 改错模式不命中；`dispatch_case(0/5)` 回落 `0x17ADEC`、`dispatch_case(4)` 唯一指向 `0x17ADA0`；`wrapper4_pre` 去掉 `D00+0x36B==2`/`D00+0x3EE==0`/`>=0x1000000` 任一条件即错误放行或误拦。
- 静态仅覆盖全镜像直接 `ldi:32` 与已列指令锚点，不排除运行期计算地址、DMA 或其它未枚举间接写入。
- 自然 B 6 s 窗口内文件处理入口 `0x17A60E/0x17A6B6` 与主分派 `0x17AC50` 均未到达；`_WT4????.BIN` 属于外部固件升级文件识别路径，本轮不伪造卡/文件事件，不宣称自然启动 Task 22。
- `u16[0x9F5B4A98]==0x90F0` 来源仍未闭合；P1 §一.2 仍 `[OPEN]`。

## 5. 复现

```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r324_task22_selector4_writer_upstream_closure.py
# 输出 10 PASS / 0 FAIL；artifact 写入
# results/analysis/artifacts/r324_task22_selector4_writer_upstream_closure/r324_task22_selector4_writer_upstream_closure.json
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py
```

无 C/H 改动，未重跑 `wsl_build.sh` 与 SPI 快速项（继承 R322/R323 已通过基线）；未跑全量 `gate_all.sh`。
