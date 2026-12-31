# Round 264 — mode 字节 `[0x9F59F8B8]` 全写者枚举与 mode 1/2/3/4 自然进入路径审计

- **日期**：2026-12-31
- **轮次 / 条目**：Round 264；`KNOWN_ISSUES.md` §一.1（P1，R263 下一步①：mode 字 `[0x9F59F8B8]` 写者与 mode 1/2/4 自然进入路径）
- **边界**：纯只读审计，零 C/H 改动、零新增设备环境变量、零客户机 RAM/IRQ/flag 注入；真实 QEMU 仅做 B-only 自然启动的 HMP `pmemsave` 与 `reglog-on-pc`/`stw` 只读观测。非自然打通，P1 §1 仍 `[OPEN]`。
- **探针**：`qemu-fr/tools/probe_r264_mode_byte_writers_and_natural_entry_paths.py`（14 PASS / 0 FAIL）
- **机器产物**：`results/analysis/artifacts/r264_mode_byte_writers_and_natural_entry_paths/r264_mode_byte_writers_and_natural_entry_paths.json`

## 结论摘要

1. **mode 字全部静态引用 9 处，直接写者 6 个**：B 固件 ROM 中 `0x9F59F8B8` 的 4 B 立即数引用共 9 处，其中 6 个是直接 store（`st r12,r0`，`[r12] <- r0`）：`0x17A61A` 写 `0`、`0x17A6C2` 写 `0`、`0x17B852` 写 `1`、`0x17B8AC` 写 `2`、`0x17B964` 写 `3`、`0x17BA4C` 写 `4`。另 1 个是取地址返回器 `0x17A868`，2 个是读取点 `0x17A924` / `0x17AC86`；除此之外无其他 4 B 指针/常量引用。
2. **顶层入口只挂在 screen 260/266 的 init**：写 `0` 的 `0x17A60E` 全 ROM 唯一 4 B 引用位于 screen 266 init `0x21C1D8`（screen 方法表 `0x2742A0`，init 字段 `0x2742A4`，step `0x21C224`，step 内 `0x21C2E8` 另有相对 call 回 init）；写 `0` 的 `0x17A6B6` 唯一 4 B 引用位于 screen 260 init `0x2484FA`（表项 `0x274258`，init 字段 `0x27425C`，step `0x24854A`）。screen 260/266 均非默认自然启动路径可达。
3. **mode 1/2/3 选择链挂在 `0x17A60E` 下**：先清 0，再经 `0x17A71A` 门，依次用 wildcard matcher `0x17BA58` 匹配 `B300????.BIN`（ROM `0x1CAD74`）、`A300????.BIN`（`0x1CAD64`）、`S???????.BIN`（`0x1CAD54`）；命中后分别调 setter `0x17B52E` / `0x17B59E` / `0x17B60C`。三 setter 均读取 `[0x9F59F90A+0x14]`（firmware-size 字段）并门控：mode 1 要求 `==0x00700000`，mode 2 要求 `==0x00080002`，mode 3 要求 `<=0x00040000`（`CMP r1,r0` 为 `r0-r1`，`BLS` 按借位语义即 `field <= bound`）；均通过后调用对应 writer `0x17B71A` / `0x17B85E` / `0x17B8B8`。
4. **mode 4 选择链挂在 `0x17A6B6` 下**：先清 0，再经 `0x17A78C` 就绪门（`[0x9F5A0D00+0x36B]==2`、`[+0x3EE]==0`、`call 0x120F44` 返回 0、`[0x84A2]!=0`），随后 wildcard `_WT4????.BIN`（ROM `0x1CAD44`）命中则调 `0x17B67A`；`0x17B67A` 复核 `[+0x36B]==2`、`[+0x3EE]==0` 与 `[0x9F59F90A+0x14] <= 0x01000000` 后调 mode 4 writer `0x17B970`。
5. **boot 清零循环也是自然写者**：PC `0x40384` 的延迟槽 `st r1,r0` 以 `0x9F58C470` 为基址（ldi32 @`0x40376`）、`span=0x23368`（@`0x40370`），步长 4 覆盖偏移 `0..0x23364`；mode 字偏移 `0x13448` 与 `[0x9F5A3118]` 偏移 `0x16CA8` 均被覆盖。
6. **真实 QEMU B-only 自然启动只观测到 boot 清零 0→0**：HMP `pmemsave` 读 `[0x9F59F8B8]` 为 `00000000`；4 组 12 s 运行（`screen_init`、`zero_writers`、`mode12_writers`、`mode34_writers`）中每组 `stw` 对 `0x9F59F8B8` 均恰 1 行（PC `0x40384`，size 4，old=0，new=0，steps=49235，4 组一致）；每组 `reglog` 仅命中正对照 `0x40384` 恰 1 次（+循环包装），而 screen 260/266 init 与 6 个直接 writer PC 全 0 命中。即自然路径下 mode 字节始终为 boot 清零的 0，没有任何非零 mode 写入或升级入口进入。
7. **下一步**：R263 遗留候选①已闭环；剩余候选②为审计 screen 261/267 的选择/初始化链（`0x24895E` / `0x248980` / `0x21C752` / `0x21C774`）及 `[0x9F5A3118]` 除 boot 清零外的运行期写者；mode 字的自然非零写者仍依赖 screen 260/266 或升级镜像选择链的上游触发源，暂未建模。

## 一手依据与审计方法

- 硬件/固件依据按 `docs/d300-open-source-references.md` §1 第一梯队：Infineon FR60/FR80 硬件手册用于确认 `CMP`/`BLS` 的借位比较语义与 `ldi:32`/`st` 指令长度；`nikon-firmware-tools` 用于 firmware 命名通配符与升级文件选择模式的交叉核对；TOPPERS/ASP µITRON 不涉及本轮纯静态调度表与字节写者取证。
- 静态侧直接解码 `data/B3000111.bin`（B 基址 `0x40000`），复用 `emu/fr_dis.py` 与镜像立即数引用扫描：仅统计 4 B 立即数完整匹配 `0x9F59F8B8` 的指令，并对候选位置逐条反汇编核对操作数与目标寄存器。
- 纯函数侧对写值映射、4 条 firmware wildcard、三种 firmware-size 门控以及 mode 0..255 分派路由做穷举/边界核验，全部带正反例。
- 动态侧使用唯一运行时 `qemu-system-fr`（QEMU 8.2.9），B-only 自然启动，HMP `pmemsave` 只读导出 `[0x9F59F8B8]`；4 组运行各自带 `0x40384` 正对照 + 2 个目标 PC 的 `reglog-on-pc` 与 `stw 0x9F59F8B8` 观测。

## 静态证据（S1–S6）

| 类别 | 地址 / 值 | 说明 |
| --- | --- | --- |
| 立即数引用 | `0x17A614, 0x17A6BC, 0x17A868, 0x17A91E, 0x17AC80, 0x17B84C, 0x17B8A6, 0x17B95E, 0x17BA2A` | 全 ROM `9f8c`+`0x9F59F8B8` 共 9 处 |
| 直接写者（0） | `0x17A61A`（函数 `0x17A60E`，`c000` @`0x17A612`）、`0x17A6C2`（`0x17A6B6`，`c000` @`0x17A6BA`） | `st r12,r0` |
| 直接写者（1/2/3/4） | `0x17B852`（`0x17B71A`，`c010` @`0x17B84A`）、`0x17B8AC`（`0x17B85E`，`c020` @`0x17B8A4`）、`0x17B964`（`0x17B8B8`，`c030` @`0x17B95C`）、`0x17BA4C`（`0x17B970`，`c040` @`0x17BA4A`） | `r12` 在 `0x17BA2A` 装入 mode 地址 |
| 取地址返回器 | `0x17A868` | `ldi32 ... r12` 后 `0x17A86E ret:d` |
| 读取点 | `0x17A924`、`0x17AC86` | `04c0` load |
| screen 266 init | `0x21C1D8`（表项 `0x2742A0`，init `0x2742A4`，flags `0xC0000000`，step `0x21C224`） | `0x21C1F4` ldi32 `0x17A60E`，`0x21C1FA` call；step 内 `0x21C2E8` 相对 call 回 init |
| screen 260 init | `0x2484FA`（表项 `0x274258`，init `0x27425C`，flags `0xC0000000`，step `0x24854A`） | `0x248504` ldi32 `0x17A6B6`，`0x24850A` call |
| wildcard matcher | `0x17BA58`；pattern ROM `0x1CAD74` `B300????.BIN`、`0x1CAD64` `A300????.BIN`、`0x1CAD54` `S???????.BIN`、`0x1CAD44` `_WT4????.BIN` | 均 12 B |
| mode 1 setter | `0x17B52E` → `0x17B584` 相对 call `0x17B71A`；门 `field==0x00700000`（`0x17B53E` ldi32、`0x17B544` cmp、`0x17B546` beq） | 由 `0x17A60E` 在 `0x17A64C` ldi32 / `0x17A64E` call |
| mode 2 setter | `0x17B59E` → `0x17B5F2` 相对 call `0x17B85E`；门 `field==0x00080002`（`0x17B5AE` ldi20 `9b810002`、`0x17B5B2` cmp、`0x17B5B4` beq） | 由 `0x17A60E` 在 `0x17A66E` / `0x17A670` 调用 |
| mode 3 setter | `0x17B60C` → `0x17B660` 相对 call `0x17B8B8`；门 `field<=0x00040000`（`0x17B61C` ldi20 `9b410000`、`0x17B620` cmp、`0x17B622` bls） | 由 `0x17A60E` 在 `0x17A690` / `0x17A692` 调用 |
| mode 4 就绪门 | `0x17A78C`：`[0x9F5A106B]==2`（`0x17A790` ldi32 `0x9F5A0D00`、`0x17A796` `9b0d036b`、`0x17A79C` `a820`、`0x17A79E` `e202`）、`[0x9F5A10EE]==0`（`0x17A7A4` / `0x17A7AA` / `0x17A7AC`）、`0x120F44` 返回 0（@`0x17A7B2` / call `0x17A7B8` `971c`）、`[0x84A2]!=0`（@`0x17A7C2`） | `0x17A6B6` 清 0 后调 `0x17A78C` |
| mode 4 选择 | `_WT4????.BIN` 命中后 `0x17B67A` 复核 `[+0x36B]==2`（`0x17B688`/`0x17B694`/`0x17B696`）、`[+0x3EE]==0`（`0x17B69C`..`0x17B6A4`）、`field<=0x01000000`（`0x17B6AE` ldi32、`0x17B6B4` cmp、`0x17B6B6` `ee02`），再相对 call `0x17B6F2`=`d93e`→`0x17B970` | 调用点 @`0x17A6F4` ldi32 `0x17B67A` / `0x17A6F6` call |
| boot 清零循环 | 基址 `0x9F58C470`（@`0x40376`），`span=0x23368`（@`0x40370`）；`0x40380 add2 #-4,r1`、`0x40382 bne:d`、`0x40384 st r1,r0` | 覆盖 `0..0x23364`，含 `0x13448` 与 `0x16CA8` |

## 纯函数核验（P1–P4，均带正反例、非恒真）

- **P1 `direct_writer_value`**：6 个直接写者 PC → `{0: 0, 0x17A6C2: 0, 0x17B852: 1, 0x17B8AC: 2, 0x17B964: 3, 0x17BA4C: 4}`；任意未知 PC/空值返回 `None`。
- **P2 `wildcard_match`**：4 条 12 B pattern 对合法文件名正例全 True；长度不符、固定前缀错误、`_` 被当通配符等负例全 False。
- **P3 `firmware_size_gate`**：mode 1 仅 `field==0x700000`、mode 2 仅 `field==0x80002`、mode 3 为 `fr_cmp_bls(field, 0x40000)`；穷举 `0x3FFE0..0x4001F` 边界，三 kind 互斥且门控结果可变。
- **P4 `mode_dispatch_route`**：mode 0..255 穷举，仅 `{1, 4} -> 0x17AE82`（计 2）、`{2} -> 0x17AF0A`（计 1），其余 253 个为 `None`；mode 3 与默认无路由。

## 动态实测（D1–D4，真实 QEMU B-only 自然启动，12 s/组）

- **D1**：启动后 HMP `pmemsave` 读 4 B @`0x9F59F8B8` = `00000000`；同运行 `reglog` 正对照 `0x40384` 命中。
- **D2 screen 260/266 入口组**：`reglog-on-pc = {0x40384, 0x21C1D8, 0x2484FA}`，`stw` 监视 `0x9F59F8B8`。
- **D3 清零写者组**：`reglog-on-pc = {0x40384, 0x17A61A, 0x17A6C2}`。
- **D4 mode 1/2/3/4 写者组**：`mode12_writers = {0x40384, 0x17B852, 0x17B8AC}`，`mode34_writers = {0x40384, 0x17B964, 0x17BA4C}`。
- 结果：四组 `reglog` 均仅含 `{0x40384}` 且恰 1 行；所有 screen init、零写者、mode 1–4 写者 PC 命中数均为 **0**（同组 `0x40384` 正对照命中，排除观测失灵）。四组 `stw` 均恰 1 行：`PC=0x40384, addr=0x9F59F8B8, size=4, old=0, new=0, steps=49235`，4 组完全一致。结论限定为默认 B-only 自然启动 12 s 窗口内：唯一自然写是 boot 清零 0→0，没有非零 mode 写，也没有 screen 260/266 入口命中。

## 验证与复核

- `bash qemu-fr/tools/wsl_build.sh`（QEMU 8.2.9，`-Werror`）通过（零 C/H 改动，例行重建/链接）。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**；`--spi-duplex`：**PASS**（默认 `phase=spi`、`b_count=56`）。
- `python3 qemu-fr/tools/probe_acpu_uarts.py`：**7/7 PASS**（首轮一次时序抖动使 `uart1_vec23_irq=0` 得 6/7，原样复跑恢复 7/7）。
- `python3 qemu-fr/tools/probe_r263_ui_action_dispatch_source_and_gate_identity.py`：**12 PASS / 0 FAIL**（相关前序探针回归）。
- `python3 qemu-fr/tools/probe_r264_mode_byte_writers_and_natural_entry_paths.py`：**14 PASS / 0 FAIL**。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`：**427 个探针文件 0 FAIL / 76 条既有 WARN**（本探针 0 WARN）。
- `python3 qemu-fr/tools/audit_boundaries.py`：退出码 0；零 C/H、零新增 env（`env_total=694` / `device_vars=320` / `undocumented_device=32` 与上轮一致）。
- `python3 qemu-fr/tools/audit_docs.py`：files=467、relative_links=1879、broken=0、oversized=0（含本报告的最终文档计数）。
- 未运行全量 `gate_all.sh`。

## 边界与后续

- 本轮的 mode 字写者与 screen 260/266 入口均为静态闭包 + 默认 B-only 自然启动反事实；升级文件 `B300????.BIN` / `A300????.BIN` / `S???????.BIN` / `_WT4????.BIN` 的 wildcard 选择链未被自然外部镜像触发，不能据此声称真机升级路径或 A↔B 联动已打通。
- P1 §1 仍 `[OPEN]`。下一步候选（保留在 `KNOWN_ISSUES.md`）：审计 screen 261/267 选择/初始化链（`0x24895E` / `0x248980` / `0x21C752` / `0x21C774`）与 `[0x9F5A3118]` 除 boot 清零外的运行期写者；另可选追 screen 260/266 的上游选择源，为 mode 非零自然写者提供事件源。
