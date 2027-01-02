# Known Issues

> 2027-01-02 整理精简：本文件只维护**当前**基线与开放问题、已核定的关键取证摘要、方法论陷阱；逐轮详细记录与可复现命令见 [`docs/progress-log.md`](docs/progress-log.md)、专题报告索引 [`results/analysis/README.md`](results/analysis/README.md) 与历史归档（§五）。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2027-01-02，Round 324：B 侧 Task 22 分派选择器 `u32[0x9F59F8B8]` 写者与 `_WT4????.BIN` 上游闭包纯只读取证（10 PASS））

| 项 | 现状 | 依据 |
| --- | --- | --- |
| 最近提交 | Round 324（P1 §一.2，纯只读零 C/H/新增 env/注入，10 PASS）：`probe_r324_task22_selector4_writer_upstream_closure.py` 闭合 `0x17AC50` 分派选择器 `u32[0x9F59F8B8]` 写者与上游——`0x17AC50` 读选择器后 `sel-1<4` 查表 `0x1CAD94`（1→0x17ACAA、2→0x17AD06、3→0x17AD58、4→0x17ADA0），sel=0/≥5 落默认 `0x17ADEC`；选择器直接 `ldi:32` 引用恰 9 处（3 读 `0x17A868/0x17A91E/0x17AC80`；6 写：`0x17A61A/0x17A6C2` 初始化 0，`0x17B852/0x17B8AC/0x17B964/0x17BA4C` 写 1/2/3/4，值 4 唯一写者 `0x17BA4C`）；`0x17A60E` 用 `B300????.BIN`/`A300????.BIN`/`S???????.BIN` 经 `0x17BA58` 通配匹配调包装 `0x17B52E/0x17B59E/0x17B60C`，`0x17A6B6` 用 `_WT4????.BIN` 经 `0x17B67A`（`D00+0x36B==2`、`D00+0x3EE==0`、`u32[D00+0x14]>=0x1000000`）调 `0x17B970`；仅 sel=4 的 `0x17ADA0` 分支经 `0x17A78C→0x17AE04→0x125A42→0x17AE82` 到 `0x17ADCC→0x19B8F0`；自然 B 6 s×4 路正控 `0x198038=1/0x170A52=1`，`0x17AC86/0x17BA4C/0x17A6B6/0x17B67A/0x17B52E/0x17B59E/0x17B60C/0x17B970` 全 0，watch 每路 11 条一致：`u32[0x9F59F8B8]` 仅 `0x40384` 写 0、无 1/2/3/4，`D00+0x36B/0x3EE` 仅同值写 0；`u16[0x9F5B4A98]==0x90F0` 来源仍未闭，不宣称自然启动 Task22 或 A↔B 打通，P1 §一.2 仍 OPEN | [`README.md`](README.md)、[`r324_task22_selector4_writer_upstream_closure.md`](results/analysis/r324_task22_selector4_writer_upstream_closure.md) |
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 上传规范 | 两条硬性规定（2026-12-27 起强制）：① 每次上传必须同步更新 `README.md` 当前状态段；② 全仓禁止本地主机路径（客户机 `A:\` 与 `$HOME/d300work` 可移植变量豁免）。统一由 `check_upload_rules.py` 校验 | [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；`GATE_JOBS=1`/`GATE_INNER_JOBS=1` 向后兼容；12 核实测 `GATE_JOBS=12` **328 s**、`GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s** 均 71/71 全绿，较前 396 s 提速 23%、较串行 ~1642 s 约 5.4×） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：491 个探针文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `source_sites=2689`/`env_total=696`/`device_vars=322`/`undocumented_device=32`；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO；`probe_r147` 8 处 f-string 改为 Python 3.11 兼容写法，全仓 0 处 PEP 701 引号嵌套 | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/archive/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **477 篇已提交**（`results/analysis/*.md`，不含该目录 README 与 `round-index-*.md`）+ `screens/` 243 张 PNG + `artifacts/`（已跟踪 `r3_*`–`r324_*` 子目录系列，含本轮新增 `r324_task22_selector4_writer_upstream_closure`） | [`results/analysis/README.md`](results/analysis/README.md) |
| 近期轮次（R321–R324） | **R324**（B 侧 Task22 分派选择器 `u32[0x9F59F8B8]` 写者与 `_WT4????.BIN` 上游闭包纯只读，10 PASS）、**R323**（Task22 外层门上游 `D00+0x3F0/0x3F1/0x369` 写者与 `0x19B8F0` 双锁存纯只读，9 PASS）、**R322**（Task22 外层门 `0x196222→0x199258` 与 A106B 写者全景纯只读，10 PASS）、**R321**（Task 1 G6 上游 `0xAE08A`/`[0x3F050]`/`[0x44C90]` 状态机闭合与 R219 `btsth` 勘误纯只读，7 PASS） |
| 更早轮次 | 更早逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)；R48–136 逐轮明细与旧「最近提交」长记录见 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)；R1–65 其余快照见 §五 | 归档 |

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

**断点总览（精简版，2026-12-31 / R268）**：原逐轮链表与关键取证摘要已原文迁至 [`docs/archive/known-issues-p1-chain-detail-r157-r264.md`](docs/archive/known-issues-p1-chain-detail-r157-r264.md)（含 R157–R264 每轮证据级别与下一动作）。

- **已闭合的中间门**：Task 1 内部 `0x81400` 多段等待经默认关 FRT latch 模型走完（R239），Task 1 为一次性引导任务并于 `0x813F6 ext_tsk` 退出（R241）；Task 4 由 `0x8C940` 以 `stacd=0x8803` 重启（R261）；Task 2 三条正常 `sta_tsk(2,0)` 通道与 UART0 `'G'`→`0x89B60` 解铃已定位（R243）；`cmd 0x0D` RX 帧契约/bit14→Task 2 桥与 `cmd 0x0E`/`0x1F` 会话重启环已解码（R257–R264）。
- **仍开放的主缺口**：A↔B 真实 IPC 与 A 侧启动链仍依赖外部触发源（见下方「当前可直接选点的 P1 子项」与 §一.2–§一.8），P1 仍 OPEN，不宣称自然打通。

**R266–R311 取证归档**：R266–R273 见 [`r266-r273`](docs/archive/known-issues-p1-chain-detail-r266-r273.md)；R274–R295 逐轮段分别见 [`r274`](docs/archive/known-issues-p1-chain-detail-r274.md)、[`r275`](docs/archive/known-issues-p1-chain-detail-r275.md)、[`r276`](docs/archive/known-issues-p1-chain-detail-r276.md)、[`r277`](docs/archive/known-issues-p1-chain-detail-r277.md)、[`r278`](docs/archive/known-issues-p1-chain-detail-r278.md)、[`r279`](docs/archive/known-issues-p1-chain-detail-r279.md)、[`r280`](docs/archive/known-issues-p1-chain-detail-r280.md)、[`r281`](docs/archive/known-issues-p1-chain-detail-r281.md)、[`r282`](docs/archive/known-issues-p1-chain-detail-r282.md)、[`r283`](docs/archive/known-issues-p1-chain-detail-r283.md)、[`r284`](docs/archive/known-issues-p1-chain-detail-r284.md)、[`r285`](docs/archive/known-issues-p1-chain-detail-r285.md)、[`r286`](docs/archive/known-issues-p1-chain-detail-r286.md)、[`r287`](docs/archive/known-issues-p1-chain-detail-r287.md)、[`r288`](docs/archive/known-issues-p1-chain-detail-r288.md)、[`r289`](docs/archive/known-issues-p1-chain-detail-r289.md)、[`r290`](docs/archive/known-issues-p1-chain-detail-r290.md)、[`r291`](docs/archive/known-issues-p1-chain-detail-r291.md)、[`r292`](docs/archive/known-issues-p1-chain-detail-r292.md)、[`r293`](docs/archive/known-issues-p1-chain-detail-r293.md)、[`r294`](docs/archive/known-issues-p1-chain-detail-r294.md)、[`r295`](docs/archive/known-issues-p1-chain-detail-r295.md)、[`r296`](docs/archive/known-issues-p1-chain-detail-r296.md)、[`r305`](docs/archive/known-issues-p1-chain-detail-r305.md)、[`r306`](docs/archive/known-issues-p1-chain-detail-r306.md)、[`r307`](docs/archive/known-issues-p1-chain-detail-r307.md)、[`r308`](docs/archive/known-issues-p1-chain-detail-r308.md)、[`r309`](docs/archive/known-issues-p1-chain-detail-r309.md)、[`r310`](docs/archive/known-issues-p1-chain-detail-r310.md)、[`r311`](docs/archive/known-issues-p1-chain-detail-r311.md)、[`r312`](docs/archive/known-issues-p1-chain-detail-r312.md)、[`r313`](docs/archive/known-issues-p1-chain-detail-r313.md)、[`r314`](docs/archive/known-issues-p1-chain-detail-r314.md)、[`r315`](docs/archive/known-issues-p1-chain-detail-r315.md)、[`r316`](docs/archive/known-issues-p1-chain-detail-r316.md)、[`r317`](docs/archive/known-issues-p1-chain-detail-r317.md)、[`r318`](docs/archive/known-issues-p1-chain-detail-r318.md)、[`r319`](docs/archive/known-issues-p1-chain-detail-r319.md)、[`r320`](docs/archive/known-issues-p1-chain-detail-r320.md)（原文逐字保留，仅改写相对链接）。R297–R304 见下方归档指针；当前活跃段为 R321–R324，基线与下一步以本页活跃段和下方子项为准。

**R324 新增实证（P1 §一.2，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，10 PASS）**：承接 R323 留问 `0x17ADCC` 所在 `0x17AC50` 5 路分支的自然上游，闭合分派选择器 `u32[0x9F59F8B8]` 全写者与文件处理入口：① `0x17AC50` 读选择器后 `sel-1` 无符号 `<4` 查表 `0x1CAD94`（`0x17ACAA/0x17AD06/0x17AD58/0x17ADA0` 对应 sel=1/2/3/4），sel=0 或 ≥5 经 `0x17AC94/0x17AC9A` 落默认 `0x17ADEC`；纯函数 6 例吻合；② `ldi:32 #0x9F59F8B8` 全镜像恰 9 处：读 `0x17A868` getter、`0x17A91E` 4 路表、`0x17AC80` 主分派；写 `0x17A61A/0x17A6C2` 初始化 0（`0x17A60E/0x17A6B6` 入口），`0x17B852→1`、`0x17B8AC→2`、`0x17B964→3`、`0x17BA4C→4`（值 4 唯一写者，`0x17B970` 尾部 `0x17BA4A ldi #4,r0`）；③ `0x17A60E` 依次用 `0x1CAD74` `B300????.BIN`、`0x1CAD64` `A300????.BIN`、`0x1CAD54` `S???????.BIN` 经 `0x17BA58`（`0x17BAAC ldi:8 #0x3f,r0` 处理 `?`）匹配后调 `0x17B52E/0x17B59E/0x17B60C`；`0x17A6B6` 用 `0x1CAD44` `_WT4????.BIN` 经 `0x17B67A`（先判 `D00+0x36B==2`、`D00+0x3EE==0`、`u32[D00+0x14]>=0x1000000`）调 `0x17B970`；纯函数 7 例 `[1,2,3,4,0,0,0]` 与通配反事实正确；④ 仅 sel=4 的 `0x17ADA0` 分支经 `0x17A78C→0x17AE04→0x125A42→0x17AE82` 各道 `r4` 门到 `0x17ADCC` 调唯一 `0x19B8F0`；`0x17AC50` 仅被 `0x21CBC6`/`0x248E06` 调用，`0x17A60E/0x17A6B6` 仅被 `0x21C1F4`/`0x248504` 调用；⑤ 自然 B 6 s×4 路（既有 `D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60` 组合，只读 reglog+watch，无新 env/注入）：正控 `0x198038=1/0x170A52=1`，主分派读 `0x17AC86`、值 4 写者 `0x17BA4C`、`_WT4` 入口 `0x17A6B6`、包装 `0x17B52E/0x17B59E/0x17B60C/0x17B67A` 与 `0x17B970` 全 0；每路 watch 11 条共 44 条一致：`u32[0x9F59F8B8]` 仅开机 `0x40384` 写 0（连初始化 `0x17A61A/0x17A6C2` 亦未到达）、`u32[0x9F59F90A]` 仅 `0x40384` 写 0、`D00+0x36B/0x3EE` 仅同值写 0；静态仅覆盖直接 `ldi:32` 与已列指令锚点，不排除运行期计算地址/DMA；`u16[0x9F5B4A98]==0x90F0` 来源仍未闭，不宣称自然启动 Task22 或 A↔B 打通，P1 §一.2 仍 `[OPEN]`。见 [`r324_task22_selector4_writer_upstream_closure.md`](results/analysis/r324_task22_selector4_writer_upstream_closure.md)。

**R323 新增实证（P1 §一.2，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，9 PASS）**：承接 R322 `0x199272` 前置 `D00+0x3F1==0`/`D00+0x369!=0` 与 `D00+0x3F0` 入口锁存，闭合三字段写者：① D00=`0x9F5A0D00`，`3F0=0x9F5A10F0`/`3F1=0x9F5A10F1`/`369=0x9F5A1069`；`ldi:20 #0x3F0` 8 处（7 读 + `0x19B948` 唯一写），`#0x3F1` 2 处（`0x19927A` 读 + `0x19B912` 唯一写），`#0x369` 13 处（`0x199052` 唯一置 1、`0x19907E` 唯一清 0）；直接 `ldi:32`：0x9F5A10F0 唯一 `0x17075C` 读、`#0x9F5A10F1` 0、`#0x9F5A1069` 唯一 `0x1994A2`；② `0x19B8F0` 唯一调用点 `0x17ADCC`（`0x17AC50` 5 路跳转分支）：`0x19B912` 无条件写 `3F1=1`，轮询 `369` 最多 `0xC8` 次后 `0x19B948` 无条件写 `3F0=1`，均无清零路径；锁存后 `0x19900E` 入口（3F0!=0）与 `0x199272`（3F1!=0）永久关闭，A310B=1 只能发生在 `0x19B8F0` 首次执行前；③ `0x199272` 六输入前置门（3F1==0、369!=0、A310B==0、D51==4&&A310C==0 拦截、D00+0x42.bit7==1）纯函数 8 例 `[1,0,0,0,0,1,0,1]`；`0x19B818` 为 `u8[D00+0x51]` getter（`ret:d` 延迟槽 `ldub r12,r4`）；`0x1994C2` 依次读 `D00+0x36B==2`、`D00+0x3EE==0`、`D00+0x369`；④ 自然 B 6 s×3 路（既有 `D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60`，无新 env/注入）：正控 `0x198038=1/0x170A52=1`，`0x199016/0x199052/0x199272/0x19900E/0x17ADCC/0x19B8F0` 全 0；watch 每路 6 条共 18 条：3F0/369 仅 `0x40384` 写 0、3F1 0 条、D51 在 `0x40384/0x19B36A` 写 0、A310B/A310C 仅 `0x40384` 写 0，无 1/2；⑤ 反事实：3F1 不置位时前置门可过、3F0 不置位时 `0x19900E` 可进入 `set_369_1_call_199272`。静态仅覆盖全镜像直接 ldi/偏移引用，不排除运行期计算地址/DMA；`u16[0x9F5B4A98]==0x90F0` 来源仍未闭，不宣称自然启动 Task22 或 A↔B 打通，P1 §一.2 仍 `[OPEN]`。见 [`r323_d00_gate_writers_19b8f0.md`](results/analysis/r323_d00_gate_writers_19b8f0.md)。

**R322 新增实证（P1 §一.2，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，10 PASS）**：承接用户线索（B 侧 `sta_tsk(22)` 封装 `0x242B8A` 共 8 个调用点，Task 17 外唯一 `0x19620C`）与 R270 `0x1961E0` 下游全 0，闭合 Task 22 外层门控与 `u8[0x9F5A106B]` 写者：① S1 `0x196222` 的真实调用目标是 `0x196224 ldi:32 #0x199258,r12`+`0x19622A call r12`，不是 R4/R18 所写 `0x198E18`（窗口内无该引用）；`0x199258` 语义 `(u8[0x9F5A310B]!=0)&&(u8[0x9F5A310C]!=0)`，`0x19926A bne:d` 延迟槽 `0x19926C ldi #1,r4` 与 `A310C==0` 落穿 `0x19926E ldi #0,r4` 使第二字节读取真实参与（真值表 `0,0,0,1,1,1`；删 A310C 读反事实 `(1,0)` 错返 1）；`0x199258` 全镜像仅 `0x196224/0x196318` 两个调用点，`0x196222` 仅 `0x17570A`（Task7 `0x175708 bne→0x175714` 直调 `0x1961E0` 的旁路）调用，`r4!=0` 时 `0x196230` 相对调用 `0x1961E0`；② S2/S3 A310B 唯一置 1 `0x19930A`（`0x199272`，前置 `D00+0x3F1==0`、`D00+0x369!=0`、A310B==0）、唯一清 0 `0x1993B6`（`0x199312`）；A310C 唯一置 1 `0x1993E2`（`0x1993BE` 的 `call:d 0x199272` 延迟槽）、唯一清 0 `0x1993FE`（`0x1993EA`）；全镜像 `ldi:32 #0x9F5A310B` 恰 11 处（`0x19829E/0x19867A/0x199246/0x199258/0x199282/0x199328/0x1993C2/0x1993EA/0x19960E/0x1998E0/0x19B996`）；`0x199272` 调用点 `0x1982BC/0x199050/0x1993E0`，`0x199312` 由 `0x199076`（`0x199062` 内，`[D00+0x369]!=0`）调用，`0x1993BE` 由 `0x2460D4`、`0x1993EA` 由 `0x196324/0x1996AA/0x242D1A/0x246100` 调用；消费端 `0x196316` 调 `0x199258` 非零则 `0x196324 call 0x1993EA` 清 A310C，否则 `0x19632E sys_clr_flg(0x0C,0x20000000)`；③ S4 `0x196236` 完整阻塞判定 7 条（用户列出的 5 条 + `u8[0x9F58D078]` 的 `(>>5!=5)&&bit4` + `u16[0x9F5A31F8]!=0`），纯函数基准返回 0、逐条件单置均 1、`D078=0xB0` 返回 0；④ S5 A106B 写者复扫：`ldi:32 #0x9F5A106B` 36 处，直接写点 `0x170818→0/0x170838→1/0x198038→0`；`ldi:20 #0x36B` 43 处，间接写点 `0x1644CA→2/1`（`u16[0x9F5B4A98]==0x90F0` 时 `0x1644B4 ldi #2,r0` 写 2，否则 `0x1644C4 ldi #1,r0` 写 1）与 `0x170A52→0`，修正 R47“唯一 store”漏计；值 2 唯一静态写者仍为 `0x1644CA`；`u16[0x9F5B4A98]` 被写为 `0x90F0` 的来源仍未静态闭合（直接引用仅 `0x16446A`/`0x16C2A0`/`0x16C2A6` 清 0）；⑤ S6 Task7 `0x1756DC call 0x196236`，r4!=0 跳 `0x17525A`；r4==0 经 `0x1756FE pol_flg(12,0x20,OR)`，`0x175708 bne→0x175714` 直调 `0x1961E0`，否则 `0x17570A→0x196222→0x199258` 门控；⑥ D1–D4 自然 B 6 s × 3 路（既有 `D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60` 组合，无新增 env/注入）：正控 `0x198038=1/0x170A52=1`，`0x199258/0x196222/0x1961E0/0x196318/0x199272/0x199312` 全 0；watch 18 条事件中 A106B 仅 `0x40384/0x198038/0x170A52` 同值写 0、A310B/A310C 仅 `0x40384` 写 0、`u16[0x9F5B4A98]` 仅 `0x403E4` 写 0，无 0x90F0/无 1/2。结论：Task22 外层门与 A106B 写者全景闭合，但自然 B 6 s 仍停在 `0x175270 twai_flg(12,…)`，未到达门控/启动器，P1 §一.2 仍 `[OPEN]`，不宣称自然启动 Task22 或 A↔B 打通。见 [`r322_task22_outer_gate_a310b_a310c.md`](results/analysis/r322_task22_outer_gate_a310b_a310c.md)。

**R321 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（g4b 仅为既有默认关诊断对照），7 PASS）**：承接 R198 `0xAF4CC` 高频点与 R219 `0x8062A btsth #0x8,r10` 误读，闭合 Task 1 G6 上游 `0xAE08A` / `[0x3F050]` / `[0x44C90]` 链并勘误 R219：① S1 `qemu-fr/target/fr/insns-impl.c` `fr_bit_test()` 先 `tcg_gen_mov_i32(addr,cpu_r[ri])`→`fr_do_ld_to(t,1,addr)` 读 `u8[Ri]` 再 `t & ((u4<<4)&0xFF)`，故 `0x8062A btsth #0x8,r10`（`r10=0x3F404`）测 `u8[0x3F404]&0x80` 而非指针值 `0x3F404&0x80`，`0x8062C beq→0x80634`、`0x8062E ldi #0xAF64C,r12; call r12` 不是死分支；`0xAF64C` 递减 `[0x45900]` 到 0 才 `0xAF668 ldi #0x3F404,r0`+`0xAF66C bandh #0x7,r0` 清 bit7，随后 `0xAF6AC ldi #0x4000,r5`/`0xAF6B2 ldi #1,r4`/`0xAF6B6 int #0x40`（`set_flg(1,0x4000)`），`0xAF674` 调 `0xAF3E4`；`[0x3F404].bit7` 唯一直接置位点 `0xAE152 ldi #0x3F404,r0`→`0xAE156 borh #0x8,r0`，直接清零点 `0xAF2E6`/`0xAF3FE`/`0xAF66C`；② S2 `0xAE08A` 入口 `0xAE08C ldi #0x3F050,r9`/`0xAE094 ldi #0x44C90,r8`，`0xAE0A6 ldub`→`0xAE0AC lsr #4`→`0xAE0AE cmp #2`→`0xAE0B0 bne→0xAE104`；状态 2 路径 `0xAE0F6 ldi #0xAE08A,r0`→`0xAE0FA ldi #0xAF4A6,r12`→`0xAE0FE call r12`→`0xAE100 st r9,r0`；`0xAF4A6` 唯一立即数引用点 `0xAE0FA`，`0xAF4C2 ldi #0x30,r1`+`0xAF4C4 or r1,r0`+`0xAF4C6 stb r10,r0` 置 `[0x44C90]` 高半字节 3、`0xAF4CC borh #8,r0` 置 `[0x44C92].bit7`、`0xAF4D2 borl #1,r0`；③ S3 `0xAE104..0xAE10A` 仅 `[0x44C90]>>4==3` 才 `0xAE126 call 0xAE13A`（`0xAE148 ldi #0x60,r1` 置高 4→6、`0xAE150 borh #4` 置 `[0x44C92].bit6`、`0xAE152/0xAE156` 置 `[0x3F404].bit7`）；高半字节重置环 `0xAF3F4 ldi #0x70,r2`+`0xAF3F8 stb`→7（`0xAF3FE` 清 bit7）、`0xAE4DC ldi #0x10,r1`+`0xAE4E0 stb r10,r0`→1、`0xAF44A ldi #0x20,r1`+`0xAF44E stb r6,r0`→2；ISR `0x80C24` 读 `[0x3F050]` 为 0 走 `0x80C44 call 0x81336`；④ S4 纯函数 `_state_path`：0x20→state2、0x30→state3（`0xAE104`）、0x70/0x10→other；高半字节写链 0x20→0x30→0x70→0x10→0x20；`_btsth_mem` 0x80→True、0x04（旧 R219 误用的指针低字节）→False、0x40→False；⑤ 动态 clean（`D300_A_D582=1`+DMA208+B tick48）与 g4b（既有默认关诊断注入）各 90 s 并行、4 watch 地址 `0x3F050/0x3F404/0x44C90/0x44C92`+3 PC：两路 `phase=spi/error=None`，`b_count=519/694`；clean PC `0xAE08A=0/0xAE104=0/正控 0x81758=4`，`[0x3F050]` 仅开机 `0x80518` 写 0，`[0x44C90]` 值集 `{00,10,20,70}` 无 0x30，`[0x3F404]` 值集 `{00,02}` 无 bit6/bit7；g4b PC `0xAE08A=44/0xAE104=0/0xAF6B6=0`，`[0x3F050]` 88 次写新值恒 0（`0xAE100`×44 `00→00`、`0xAF612`×43、`0x80518`×1），`[0x3F404]` 含 bit6 `00→40 @0xAE0EE`×44 与 `@0xAF74E` 清回但 0 次 bit7，`[0x44C90]` 见 `0xAF4C6`×44 置 0x30、`0xAF3F8`×87 置 0x70、`0xAE4E0`×43 置 0x10、`0xAF44E`×44 置 0x20 共 43 个完整 3→7→1→2 重置环；⑥ CF 旧 R219 谓词 `0x3F404&0x80=False` 而内存谓词 True。结论：R219 “死分支”勘误成立，但纯底座下 Task 1 G6 上游被双截断——① `0xAE0FE call 0xAF4A6` 返回后 r0 已被改写，`0xAE100` 写 `[0x3F050]` 新值恒 0，vec 0x1D ISR 读槽 0 回落 `0x81336`，槽位从未登记 `0xAE08A`；② g4b 下 `0xAE08A` 被调用 44 次仍被高半字节 3→7→1→2 重置截断，`0xAE104=0`、`[0x3F404].bit7` 未置位、`0xAF6B6=0`；不宣称自然握手 ISR/A↔B 打通，P1 §一.1 仍 `[OPEN]`。见 [`r321_task1_g6_vec1d_upstream_closure.md`](results/analysis/r321_task1_g6_vec1d_upstream_closure.md)。



**R297–R304 新增实证已归档**：A 侧 cmd0x32 位图生产（R297）、选择器 `[0x41A5E]` 写者闭包（R298）、c/d 与 `[0x41952]` 记录源（R299）、flag9→回调路由与 cmd0x31/32 静态闭环（R300）、B 侧 cmd0x31 生产者（R301）、cmd0x32 回调 D08F 置位（R302）、cmd0x32 载荷写者（R303）、A 侧选择器→命令表→回调槽路由（R304）的原文与报告链接见 [`r297-r304`](docs/archive/known-issues-p1-chain-detail-r297-r304.md)。

**当前可直接选点的 P1 子项（2027-01-02 精简）**：

- **§一.1 上游未闭子项**：① Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 自然源（R321 已勘误 R219 `btsth` 并闭合上游 `0xAE08A`/`[0x3F050]`/`[0x44C90]` 双截断：`0xAE100` 写槽新值恒 0、高半字节 3→7→1→2 重置致 `0xAE104=0`；R219 已闭 3 处 `sys_set_flg(1,0x4000)` 纯底座全 0；R220/R221/R229 已核 `0xADFC2`/共享槽 `[0x3F040]`/RLT50 vec `0x19`/UART0 `"SS"`→`[0x3F048]` 三节点；G6→`0x8C712` 是 `/install` 唯一过 `stacd` 门通道，R217）；② `[0x560].bit3` 与 A-vec `0x25` 自然来源/对端器件（R189），A-vec `0x11` 外设请求线（R201/R202）；③ writer1 上游门 `[0x44C92].bit7`/`[0x3F3FE].bit1` 与 Task 9 外部门（R215/R218/R223 已闭 `0xE3CE4→0x8A5CC→0x8A62E sta_tsk(9,0x302)`、4 处 `sta_tsk(2,0)` 分派器 `[0x3F15C]`/`0xE6908`/`0x41A5E`；R205/R207/R224 已排除 `0xB57F8`/flag10 阻塞）；④ KI#191 真机 0x68000110 递增频率（R196）；⑤ `[0xB1].bit6` 外部锁存真机源与 vec `0x3E` FRT IRQ 时序（R209/R211）；⑥ B 侧 cmd0x31/cmd0x32 链剩余上游：R309 已闭 B 命令字节入口 RX ISR→handler1 `0x12F780`→`DA83`→dispatcher `0x1BC340` 路由（真桥 handler1/dispatcher=24/24 但本窗口 `cmd32_seen=False`）；R310 已闭 A 侧 UART3 TX 响应缓冲 `0x4184E`→TDR `0xAD64E`→B CTR5C `0x61` RX 605 字节逐字节守恒、`buffer[0]`=选择器 c 与 `desc[0]` 无 `0x32`（`desc[1]==0x32` 仅 cmd0x45 且构建器不读）；R311 已闭 Task 1 门到 `0x81C52→0x81874(1)→0xA142C(r4=1)→0xA14CC` 的位图生产分支（真桥默认 `0x81366/0x813D6/0x81A2C=1/1/0`，`[0x3F0EB]` bit2=0 导致 `0x81C36/0x81C52/0x82650=0`）；R312 已闭合法 UART1 帧→`[0x3F0EB]` bit2→生产分支静态/纯模型/ROM Oracle 链（真桥默认 `phase=spi/b_count=769`、`0x81366=1`、`0x81C36=0`、`0xA14CC=0`、位图 bit2 未置位），并按 R260 preload-pause 配方登记外部 all8 帧动态边界；R313 已定位该边界唯一根因是 R262 UART RDR 读路径 FIFO 守卫，新增默认关 `D300_A_UART_R260_RDR_COMPAT=1` 仅作历史轨迹取证兼容（D0 默认 `c01/b3` 三 PC 0；D1 兼容 `spi/b≈231` 三 PC 各 1；D2 all0 帧三 PC 0；默认守卫不变）；R314 已按 FR80 Ch.24 Table 24-7/24-12 落地默认关 `D300_A_UART_RDRF_FIFO_CONTRACT=1` 统一 FIFO/非 FIFO `SSR.RDRF` 契约（P1 40 组契约表/4 组门控、P1b 队列轨迹、S1 静态锚点全中；D0 默认 `c01/b3` 三 PC 0；D1 仅开契约 `spi/b232/rx≈4413` 三 PC 各 1/STW2，复跑观测 early/deep 双模；D2 R313 compat `spi/b233/rx≈4503` 三 PC 各 1），R315 已用同探针同 5 ms 配置实证 deep/early 双模并非周期阈值、门控 bit3 严格等价（D1 2/2 deep、D2 2/2 early、D3 `[deep,early]`、R314 deep `rx80=4413` 交叉一致），下一步查门控 bit3 自然上游或转 Task 1 G6 自然源/§一.2/§一.3；R316 已闭 UART0 外部 `"SS"`→vec `0x1b`→助手 `0x89724` 投递 `0x49→0x7D` 与 `[0x3F409].bit2` 置位后被 `0x888E4` 快速清除、`[0x3FE6A].bit3` 恒 0 截断 `0x89DCA/0x899A0` 的静态/动态闭包（纯只读 10 PASS），R317 已闭 `0x89D62` 内 `[0x0E].bit1` 恒 0 硬门并落定 `[0x60]`=UART0 `SSR.FRE` 映射（纯只读 8 PASS；D0/D1 PC `0x89D62/0x89DB8` 均 0、`[0x0E]` bit1 恒 0、F405 无置位），R318 已闭同步事件 0x7D 确认助手 `0x8884A`→`0x888E4 bandl #0xB` 快速清 bit2 链（纯只读 8 PASS；D0/D1 三 PC 0/1、D1 `0x89756→0x88A10(r4=1)→0x8884A(r4=1,r5=0x7D)→0x888BE→0x888E4` 置位到清除 288 步），R319 已闭 `0x8884A` 侧带写入端（arg4=1 写 `[0x3F5CD]=3`/置 `[0x3F8C7].bit6`，arg4=2 写 2/置 `[0x3F8CE].bit4`，D1 命中三连环，纯只读 9 PASS），R320 已闭 `[0x3F8C7].bit6`（cmd 0x0E）清除端隐藏位清除助手 `0xACFC4`（唯一调用点 `0xACF94` 于 `0xACEF2`，延迟槽读 `[0x41A5E]`；`0xACFE6 andb` 按 `0x3F8C6+(r4>>3)` 清 bit），并补全 4 处置位点（含隐藏 `0x8839E`）与命令表 `0xE6908[0x0E]=0xE69B0`（纯只读 7 PASS；D0/D1 各 12 次自然调用/12 条清除事件逐条吻合、`[0x3F8C6] 0x04→0x00` 真实清位、`0x3F8C7` 计算地址写事件；窗口内 r4=0x0E 未出现，bit6 0x40→0x00 仅静态/纯函数反事实），R321 已勘误 R219 并闭合 Task 1 G6 上游 `0xAE08A→0xAF4A6`（置高半字节 3）→vec 0x1D ISR `0x80C24`→`[0x3F050]`→`0xAE104`→`0xAE13A`→`[0x3F404].bit7`→`0x8062A`（测 `u8[0x3F404]&0x80`）→`0xAF64C`→`0xAF6B6 set_flg(1,0x4000)` 链的静态与双机动态对照（纯只读 7 PASS；clean `0xAE08A/0xAE104=0` 正控 `0x81758=4`；g4b `0xAE08A=44` 但 `0xAE104=0`、`[0x3F050]` 写新值恒 0、`[0x44C90]` 完整 3→7→1→2 重置环 43 次、`[0x3F404]` 无 bit7），下一步查 `0xAE0FE` 返回 r0 改写/槽 `[0x3F050]` 登记路径、`[0x44C90]` 重置环上游或转 B 侧 Task22 `0x19620C`/`0x199258` 与 §一.2/§一.3；R308 已闭 Task 2 `0x120170` D08F 消费门与两处 slot 0x31 启动条件（自然零态需 cmd32 回调 `0x12F180` 先置 D08F，当前停 `0x1203BE wai_flg(3,0x200000)`）；R307 已闭 D87B 写者/强制 0 门；R301–R303/R306 已闭 B 队列→DA84→0x12E162→A 段首链路；R298–R302 已闭 `[0x41A5E]` 选择器/c/d/`0x41952` 记录源/cmd0x32 回调；R322 已闭 B 侧 Task22 外层门 `0x196222→0x199258`（A310B/A310C 双非零，勘误 R4/R18 `0x198E18`）、`0x196236` 7 条阻塞判定与 A106B 5 写点全景（修正 R47 唯一 store 漏计），自然 B 6 s 门控/启动器/状态机写者全 0、A106B/A310B/A310C 仅同值写 0，P1 §一.2 仍 `[OPEN]`。

- **已闭合节点入口**：R279–R322 逐轮实证（`0x83522`/`[0x3F81D]`/`[0x3F81C]`/`0xA8A98`、`[0x40008]` bit3、`[0x7]` bit1、`[0x3F413]`、`[0x40010]`、`[0x455ED]` bit2、`[0x455CC]` bits6/7、A vec 0x30/`0x80F8A`、`[0x40042]` bit1、`[0x3F0EA]` bit1/bit4–7、`[0x3F8CC]` cmd0x32 位图、`[0x41A5E]` 选择器与 `[0x41A5C]/[0x41A5D]` 上游、cmd0x31/0x32 双边闭环、`[0x9F58D09B]` bit7 生产者与 `[0x9F58D08F]` 置位/`[0x9F58D873]` bit4 锁存、B 槽队列→DA84→`0x12E162`→A 段首链路、`[0x9F58D87B]` 回调写者与 `0x12E0F8` 强制 0 门、Task 2 `D08F` 消费门与 slot 0x31 启动条件、B 命令字节入口 `DA83` 与 dispatcher `0x1BC340` 路由、A 侧 TX 响应缓冲→TDR→B CTR5C `0x61` RX 字节守恒与 `0x32` 缺席闭包、Task 1 门到 cmd0x32 位图位生产分支 `0x81366→0x81BF4→0x81C52→0x81874(1)→0xA142C(r4=1)→0xA14CC`、UART1 FIFO/非 FIFO 统一 `SSR.RDRF` 契约默认关模型、UART1 外部帧供给率/门控不变量边界、UART0 事件码倒计时握手门与快速清 bit2 边界、`[0x0E].bit1` 恒 0 硬门与 UART0 `SSR.FRE` 映射、同步事件 0x7D 确认助手 `0x8884A`→`0x888E4` 快速清 bit2 链、`0x8884A` 侧带标记写入端、`[0x3F8C7].bit6`（cmd 0x0E）清除端 `0xACFC4` 计算地址写与 4 处置位点/命令表项、Task 1 G6 上游 `0xAE08A`/`[0x3F050]`/`[0x44C90]` 状态机双截断与 R219 `btsth` 勘误）见活跃段、[`docs/progress-log.md`](docs/progress-log.md)、[`docs/README.md`](docs/README.md) 归档表与 [`results/analysis/README.md`](results/analysis/README.md) 逐轮索引（最新 [`r324`](results/analysis/r324_task22_selector4_writer_upstream_closure.md)）。

- **§一.2/§一.3**：按键事件环（R18–R30 归档明细见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §B）与辅助 DMA 剩余边界（R296 已闭行表填充函数三分支/唯一调用点/默认关模型组合 D1–D3）；不改写默认路径，P1 仍 `[OPEN]`。

**一手报告入口**：见 [`results/analysis/README.md`](results/analysis/README.md) 主题索引与 [`docs/progress-log.md`](docs/progress-log.md) 逐轮记录；关键链另见 [`r170_dma208_delay_writer1_phase.md`](results/analysis/r170_dma208_delay_writer1_phase.md)、[`r159_flag7_2000_late_uart1_unlock.md`](results/analysis/r159_flag7_2000_late_uart1_unlock.md)、[`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)、[`code_review_r185_all.md`](results/analysis/code_review_r185_all.md)。

### 2. `[OPEN]` 物理按键到菜单导航仍阻塞（P1）

- 物理输入线 → 任务 17 主循环 `0x137B12` → `0x138A2C` 打包 `DEE1/DEA4` 逐键复算一致；
  按 OK（线 `0x02`）得 `DEA4=0x04000000`；但事件环状态机 `0x137ED4`/`0x1382BE`、入队
  `0x138C72`、出队 `0x138CA0`、分派 `0x207FC0`、屏幕外壳 `0x1FB206` 命中均为 0，环 16 槽全 0、
  `C=0`、FB0 全零 md5 不变；按 OK 仍无界面变化（matrix 84/84、nav2 15/15 回归不变）。
- `sem14` 对象存在但无等待者（boot `0x408F4` 已建，空等待队列、count=0）；任务 7
  `TCB+0x14=0xA2A05E1C` 是 flag12 等待掩码而非栈数据。
- **即时闸门**：状态机 A 入口两道 `ref_tsk` 闸 `0x13852A`(T19)/`0x13850C`(T22)；运行期
  T19(TCB `0x68000454`)、T22(TCB `0x680004D8`) 的 `TCB+8` 均为 `0x00000010`（dormant），
  挡住状态机 A。四个门控字节 `C61C/D4DC/5AAE/705A` 在启动与按键期间无非零写；Round 137 进一步确认 705A 全镜像 10 处 `ldi:32` 引用（5 处直接字节写全清 0，另 5 处只读），方案 B 38 s `stw` 仅开机 `0x40384` 4B 零写，相邻 7059 写者 `0x1FC94A` 与 `0x242CB6` 的 `[r10]=0x9F595AAC` 均不写 705A。
- **R270–R272 只读新证（交接文档 §5.2 阶段 1/2）**：自然 B 6 s 下 T7 入口 `0x175192` 1 次、`0x175270 twai_flg(12,0xA2A05E1C,OR,0xFFFFFFFF)` 2 次；两次 flag12 写入均为 T7 自产（入口 `0x17522A` 写 bit31、旁路 `0x1758EC` 内 `0x175904` 写 bit0），主路 `0x175290` 需 bit23；全 ROM 568 个规范 `set_flg` 音节中 flag12 立即数站点 32 个，bit23 唯一直接生产者 `0x1201E2` 位于 Task 2（`0x1200AC`），而 Task 2 自然阻塞在 `0x1203BE wai_flg(3,0x200000,OR)`（10M 快照 waiptn=0x200000），`0x1201E2`/`0x1203A8` 0 命中；flag3 bit21 唯一直接生产者 `0x12F1A8`（回调 `0x12F15A`，仅由描述符表项 `0x1BC340` 引用、索引 50；表基 `0x1BC020` 仅被派发器 `0x12E26A` 引用）6 s 0 命中；R272 补全 `0x175876` 轮询门仅取 `u8[0x50000107]` bit3（`lsl2 #0xC`/`lsr2 #0xF` = <<28/>>31；启动写 `0x12` 自然 0），返回 0 导致 `0x17541C beq→0x1754D0→0x1754D6→0x1758EC`；全 ROM 直线常量 `set_flg(12,*)` 48 站点中其余 11 个 8 s 全 0 命中且 `stw` 3 次有效写完整；T7 仍永久阻塞、下游启动器链未触发；P1 §一.2 仍 `[OPEN]`（R271 15 PASS、R272 15 PASS，[`r271_flag12_bit23_producer_chain.md`](results/analysis/r271_flag12_bit23_producer_chain.md)、[`r272_task7_flag12_gate_bit3_and_producer_attribution.md`](results/analysis/r272_task7_flag12_gate_bit3_and_producer_attribution.md)、[`r270_task7_twai12_loop_landmarks.md`](results/analysis/r270_task7_twai12_loop_landmarks.md)）。
- **R322 只读新证（Task22 外层门与 A106B 写者，10 PASS）**：Task 7 `0x1756DC call 0x196236` 完整 7 条阻塞判定（用户 5 条 + `u8[0x9F58D078]` `(>>5!=5)&&bit4` + `u16[0x9F5A31F8]!=0`）；r4==0 经 `0x1756FE pol_flg(12,0x20,OR)` 后 `0x175708 bne→0x175714` 直调 `0x1961E0`，否则 `0x17570A→0x196222→0x199258` 门控；`0x196222` 真实调用 `0x199258`（非 `0x198E18`），语义 `(u8[0x9F5A310B]!=0)&&(u8[0x9F5A310C]!=0)`（写点仅 `0x19930A=1/0x1993B6=0/0x1993E2=1/0x1993FE=0`）；`u8[0x9F5A106B]` 5 写点：`0x170818→0/0x170838→1/0x198038→0/0x1644CA→2/1/0x170A52→0`（修正 R47 唯一 store 漏计）；自然 B 6 s 正控 `0x198038/0x170A52=1`，门控/启动器/状态机写者全 0，A106B 仅同值写 0、无 1/2，`u16[0x9F5B4A98]==0x90F0` 来源未闭；不宣称自然启动 Task22 或 A↔B 打通，P1 §一.2 仍 `[OPEN]`。见 [`r322_task22_outer_gate_a310b_a310c.md`](results/analysis/r322_task22_outer_gate_a310b_a310c.md)。
- **R324 只读新证（Task22 分派选择器写者与 `_WT4????.BIN` 上游闭包，10 PASS）**：`0x17AC50` 读 `u32[0x9F59F8B8]` 后 `sel-1<4` 查 `0x1CAD94` 四路表（1→`0x17ACAA`、2→`0x17AD06`、3→`0x17AD58`、4→`0x17ADA0`，0/≥5→`0x17ADEC`）；直接 `ldi:32` 9 处（3 读 + 6 写），值 4 唯一写者 `0x17BA4C`；`0x17A60E` 以 `B300????.BIN`/`A300????.BIN`/`S???????.BIN`、`0x17A6B6` 以 `_WT4????.BIN` 经 `0x17BA58` 通配匹配置 1–4，`0x17B67A` 前置 `D00+0x36B==2`/`D00+0x3EE==0`/`>=0x1000000`；仅 sel=4 到 `0x17ADCC→0x19B8F0`；自然 B 6 s×4 路正控 `0x198038/0x170A52=1`，文件入口/包装/分派/写者 PC 全 0，`u32[0x9F59F8B8]` 仅开机写 0、无 1–4；不宣称自然启动 Task22 或 A↔B 打通，P1 §一.2 仍 `[OPEN]`。见 [`r324_task22_selector4_writer_upstream_closure.md`](results/analysis/r324_task22_selector4_writer_upstream_closure.md)。
- **R323 只读新证（D00 门字段写者与 `0x19B8F0` 双锁存，9 PASS）**：`D00+0x3F0/0x3F1` 唯一写者 `0x19B8F0`（唯一调用点 `0x17ADCC`，`0x19B912` 写 `3F1=1`、`0x19B948` 写 `3F0=1`，均无清零），锁存后永久关闭 `0x19900E` 与 `0x199272`→A310B 路径；`D00+0x369` 唯一置 1 `0x199052`/清 0 `0x19907E`；自然 B 6 s 正控 `0x198038/0x170A52=1`，入口/门/锁存 PC 全 0，门字段无 1/2 写入；`u16[0x9F5B4A98]==0x90F0` 来源未闭；不宣称自然启动 Task22 或 A↔B 打通，P1 §一.2 仍 `[OPEN]`。见 [`r323_d00_gate_writers_19b8f0.md`](results/analysis/r323_d00_gate_writers_19b8f0.md)。
- 逐轮明细（R18–R30 全表/收帧链/tid8/dev700/A106B/锚块，及后续 dev700 派发复核）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §B；专题报告见 [`key_physical_nav.md`](results/analysis/key_physical_nav.md)、[`r23_dev700.md`](results/analysis/r23_dev700.md)、[`r22_key_flag12.md`](results/analysis/r22_key_flag12.md) 等。

### 3. `[OPEN]` 辅助 DMA 通道只有设备级/模型级验证，运行期未自然驱动（P1）

- `d300_lcd.c` 辅助 DMA 块已补真实固件写序列：aux3 `+0x06` bit `0x8000` 武装 + `+0x02`
  bit `0x4000` GO（`0x4020/0x40A0`）触发；aux1/aux2 `+0x02` `0x4000/0x4004` 触发；保留
  `+0x00` 非 0 写回退（仅旧探针兼容）。
- 回归：`probe_aux_dma_writers.py` **13 PASS + 2 INFO**、`probe_aux_dma_semantics.py`
  **9 PASS + 10 INFO**、`probe_vec25_delay_dma.py` **56 PASS**；R2 自然路径
  `probe_aux_dma_round2.py` **5 PASS + 21 INFO**（12 条链 PC reglog 0/12）。
- **静态可达性（R2，`tools/reach.py --to`，28 任务根）**：aux3 链 5 PC 对全部任务根静态不可达；
  aux1/2 链经任务 2（`0x1200AC`）与任务 4（`0x126454`）函数级可达，`0x14DDE6` 不可达。
- **自然触发尝试**：boot+CF、配方 A（事件 `0x00400000`）、配方 B（事件 `0x00080000`）三场景，
  辅助块 Wa 日志只有启动期零写者留痕，无武装位/GO 命令写；描述符 RAM
  `0x9E6C4900..+0x22100` 非零字 0 条。
- 逐轮明细（R18–R30 描述符/命令字/回调表/维度表/门控对象与跨机型对照）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §C；专题报告见 [`aux_dma_semantics.md`](results/analysis/aux_dma_semantics.md)、[`r21_aux_desc3.md`](results/analysis/r21_aux_desc3.md)、[`r30_aux_obj_release.md`](results/analysis/r30_aux_obj_release.md) 等。

**R296 已归档**：aux DMA 行表填充函数 `0x1A3C6C..0x1A3CBA` 分支、唯一调用点与默认关模型组合 D1–D3 见 [`r296`](docs/archive/known-issues-p1-chain-detail-r296.md)。

按器件分组的当前边界（均默认关、不污染 35/35 黄金路径；完整逐轮手册对照与探针日志见专题报告与 [`docs/progress-log.md`](docs/progress-log.md)）：

- **串口 / SER50 / UART（FR60 MB91460、FR80 MB91610 Ch.24，AN99218）**：`D300_SER50_BAUD=1` 模型级位时序（8/8 PASS）；`D300_A_UART_BGR_TIMING=1`/`D300_A_UART_CLK_HZ` 依 `b=Φ/(v+1)` 驱动 RX/TX 帧时长（10 PASS）。默认关纯函数规格层包括：`D300_A_UART_ORE=1`（SSR ORE/REC 误码清除，22 PASS）、`D300_A_UART_TX=1`（TDRE/TBI，20 PASS）、`D300_A_UART_FRAME_FMT=1`（ESCR/SMR 帧格式，21 PASS）、`D300_A_UART_FCR_CTRL=1`（FCR0/FCR1 FIFO 选择与清零，21 PASS）、SMR 工作模式/时钟/位序（R81）、`FCR1:FRIIE` 8 时钟空闲检测（R82）、`FCR0:FSET/FLD/FLST` 发送 FIFO 重传（R83）、逐位 TX/RX NRZ 波形与 PE/FRE 误码检测（R84/85，R190 增默认关 `D300_A_UART_WAVE_TIMING=1` 虚拟时钟定时引擎 27 PASS；R199 增默认关 `D300_A_UART_RX_TIMING=1` RX 逐位中点采样定时引擎 23 PASS；R206 增默认关 `D300_A_UART_RX_LINE=1` 连续异步 RX 线路/起始边沿/毛刺与时钟容差诊断模型 29 PASS，含 13 条自检与 `_CLK_PPM`）；R212 增默认关 `D300_A_UART_TXFIFO_BIND=1` TX FIFO 逐字节与移位寄存器电平绑定诊断模型 34 PASS，含 11 条自检与 enqueue/shift/flush 重放）、SCR 控制位与中断聚合（R86）、mode2 位串行移位与 SCKE/SOE/BDS 门控（R102）。B 侧 SER50 93 处 `0x50000000..0x50000020`/`0x50000100..0x50000110` 引用无标准异步波特率分频证据，`D300_SER50_BAUD_HZ` 保持显式模型旋钮；`D300_SER50_STS104_IRQ=1` + `_EDGE_BIT`/`_EDGE_MS`/`_LVL` 仅为 STUB 刺激，不声称自然事件源。**仍开放**：真机 Φ 未测定、未做硅级测定，异步/反相/奇偶/5–7 位帧等自然路径未覆盖，稀疏边沿下看门狗可误报；R190/R199/R206/R212 仅覆盖虚拟时钟采样/移位定时、诊断级连续线路与 TX FIFO 字节—移位电平绑定模型（R206 收窄 RX 连续异步线路/起始边沿/噪声/时钟容差边界，R212 收窄 TX FIFO 逐字节与移位寄存器电平/虚拟时钟帧长边界；均不接管数据路径/IRQ、不驱动真实引脚），真机硅级电压/停止位电气时序仍开放；R233 已补默认关 `D300_A_UART_RXFIFO_OVF=1` 接收 FIFO 多字节排队/满 64B 溢出 ORE/REC 清除规格层模型（不接管 IRQ/数据路径）；R242 增默认关 `D300_A_UART_FRIIE_TIMELINE=1` FRIIE 连续事件时间线模型（跨 RX/RDR/FCR/SCR 粘滞 RDRF、7/8 时钟空闲、空读清位/非空保持、FCR 禁能/清除归零；C 自检 18/18 PASS、14 PASS；不接管数据路径/IRQ）；R245 增默认关 `D300_A_UART_SYNC_SCK=1` CSIO/FBYTE 帧预算与 SCK 脉冲/双沿模型（FSEL 选 TX FIFO/FE/FBYTE；16/16 C 自检、14 PASS；不接管数据路径/IRQ）。入口：[`r68_uart_bgr_timing.md`](results/analysis/r68_uart_bgr_timing.md)、[`r80_uart_fcr_ctrl.md`](results/analysis/r80_uart_fcr_ctrl.md)、[`r190_uart_wave_timing.md`](results/analysis/r190_uart_wave_timing.md)、[`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md)、[`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md)、[`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md)、[`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md)、[`r242_uart1_friie_event_timeline.md`](results/analysis/r242_uart1_friie_event_timeline.md)、[`r245_uart1_sync_sck_fbyte.md`](results/analysis/r245_uart1_sync_sck_fbyte.md)、[`ser50_baud_timing.md`](results/analysis/ser50_baud_timing.md)。
- **ICR / ICU / DIM / TBR（FR60 MB91460 Ch.6/24/27，AN205263/AN205265）**：`D300_ICR=1` 落地 `0x440..0x47F` ICR00–ICR63（`max(raw&0x1F,16)` 钳位、写 `0x0F→0x10`、复位 `0x1F` 禁用，22 PASS）；`D300_ICU_ICR_LEVELS=1` 由 ICR 动态覆盖 `fr_request_irq` 级别（21 PASS），R171 将改写时挂起请求重仲裁纯函数化为 `d300_icr_rearb_action()` 并增 `D300_ICU_ICR_REARB_LOG`/`_SELFTEST`（16 PASS）。`D300_A_DIM=1` 把 `0x44` DICR bit0 DLYI 与 `0x0C03 IOS[0]` 锚定为 Delayed Interrupt Module（23 PASS），`D300_A_DIM_IOS=1` 复现 `ICR47=0x1E`→vec `0x3F` level 30，`D300_A_DIM_SELFTEST=1` 12 条样例；`D300_A_DIM_ALIAS38=1` 增 `0x38` 别名（12 PASS）；`D300_A_DIM_ICR_LINK=1`/`_LINK_SELFTEST=1` 将 `IOS[0]` 与 ICR vec `0x3F` 交叉联动（26 PASS）。`D300_TBR_VEC=1`/`_FIXED=1` 实现 `vctadr = TBR + (3FC_H − 4×vct)`（25 PASS；B TBR=`0xEFC00` 固化，不套用 vec #0/#1 固定规则）。**仍开放**：`IOS[0]` 真机置位源、多源同周期竞争、独立 DIM 延迟队列、真机硅级测定。入口：[`r73_icr.md`](results/analysis/r73_icr.md)、[`r75_icu_levels.md`](results/analysis/r75_icu_levels.md)、[`r74_dim.md`](results/analysis/r74_dim.md)、[`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)、[`r76_tbr_vectors.md`](results/analysis/r76_tbr_vectors.md)。
- **BSM / RLT50 / 显示与 EXPEED**：`D300_A_BSM=1` 把 `0x3F0/3F4/3F8` 锚定为 BSD0/BSD1/BSDC 优先级编码器（`clz32` 口径，16 PASS；与 `D300_A_DISPATCH` 互斥，`D300_A_BSM_SELFTEST=1` 13 条样例）；`D300_A_RLT50_*` 依 FR80 Hardware Manual 落地 TMCSR 位定义与 CSL 分频。R248 按 AN205373 §2.2–§3.1 与 MB91460 Ch.28 §5.3 确证 BSDC 从 MSB 扫描首个 0→1/1→0 相邻变化位（位置 1..31，无变化=32），并增默认关 `D300_A_BSM_CONFORM=1` 11 项设备级一致性自检（8 条向量、AN205373 §3.1 三模式样例、BSD1 保存/恢复、非平凡恢复、BSRR/BSD1 大端字节视图；22 PASS；不影响默认/运行期路径）。**仍开放**：字节/半字访问仍非手册 32 位字访问口径且未硅级验证、BSD1 是否编码其他模式运行态未知、RLT50 真机分频/硅级测定、客户机启动期未自然访问 `0x3F0..0x3FF`；入口 [`r248_bsm_change_restore_conform.md`](results/analysis/r248_bsm_change_restore_conform.md)。`D300_DISP_DONE_DELAY_US`/`D300_DISP_DMA_DELAY_US`、CTR5C 1 ms/200 us 节拍、`0x70000000` EXPEED 段均为近似模型，真机芯片内部状态机/像素管线未做硅级建模。
- **Flash 型号**：固件仅核对高 16 位厂商 ID `0x00BF`，真实硅型号未确认；Spansion profile 为默认关可配置假设；R169 增默认关 SST39VF6401B Device ID `0x236D` 模型 `D300_FLASH_SST_ID_6401B=1`（10 PASS，`probe_flash_model.py` 98/98 零回归）。
- **A 侧低页器件默认关开关汇总**（验收与探针入口）：`D300_A_D592`（`0x590`）、`D300_A_D582`（`0x580..0x58F` / vec `0x1D`，含 `D300_A_D582_LOG_QUIET=1`）、`D300_A_DMA208`（`0x208` / vec `0x21`，含 `D300_A_DMA208_DELAY_US`）、`D300_A_DIM`、`D300_ICR`、`D300_B_TICK48`、`D300_A_TICK2`（含 `D300_TIMER2_VEC`/`D300_TIMER2_LVL` 反事实向量与级别）、`D300_TIMER_TICK`、`D300_CF`、`D300_TICK_INJECT`、`evtat-set`。完整变量名与默认值以 [`qemu-fr/docs/device-env-vars.md`](qemu-fr/docs/device-env-vars.md) 为准，边界清点见 [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)。

### 5. `[OPEN]` Flash/升级链路剩余的验证边界（P2）

- 已覆盖：整颗 8MB flash 模型、无替身整体 `0x17AC50` 升级、SST/Spansion profile、故障/掉电/
  负路径（全流程 12/12、Spansion 15/15、Spansion ac50 28/28、SST/Spansion faults 均 5/5、
  negative 80/80、Flash 98/98；已全部恢复为硬断言）。
- **已定位的 Spansion 故障回归根因**：`probe_fw_update_faults.py` 原默认 `timeout_s=25.0`
  偏短，7MB 编程尾声被截断，表现为停在 `0x9F58C27C` 的“偶发失败”；叠加 `d300_flash.c`
  的 JEDEC DQ7# 取反修复与覆写前恢复保护，`timeout_s` 调至 60s 后连续 2 轮 5/5 PASS（`RC=0`，
  `pc=0x9f58bf88`，`warns=0`）。SST 默认 5/5、Flash 98/98、长忙 13/13 均通过。
- **R2 补充**：失败路径有限重试、`svc -8/-7` 为临界区锁/解锁非错误码；上 1MB 记录区全 0xFF、
  无旧固件整份回拷（`probe_fw_failure_rollback.py` 6/6）；长忙 0.5s/60us 按虚拟时钟到期落盘
  （`probe_flash_longbusy.py` 13/13）；CIS tuple 0x22 默认关替身（d442 正/负对照 28/28）。
- **仍未验证（保留 OPEN）**：① 真机 CF 卡是否含 `0x22` tuple 未做硬件读取；② 真机失败后
  错误记录区/坏块表/UI 上报与固件回滚逻辑未建模（“不写记录区、不回拷”目前仅模型侧断言）；
  ③ 64s 级整片擦除端到端未跑。
- 详见 [`flash_upgrade_round2.md`](results/analysis/flash_upgrade_round2.md)、
  [`spansion_fw_update_faults.md`](results/analysis/spansion_fw_update_faults.md)、
  [`d442_event22_chain.md`](results/analysis/d442_event22_chain.md)。

### 6. `[OPEN]` RealOS 自然启动仍未覆盖全部任务/路径（P2）

- 推荐自然启动组合为 **18/29 任务**运行（17 等待态 + 空闲 Task 29）。
  `probe_natural_boot_tasks.py` **9 PASS / 0 FAIL / 1 INFO**。
- `alive=18`：任务 1,2,3,4,5,6,7,9,10,11,16,17,20,21,26,27,28,29；`dormant=11`（入口命中 0）：
  **8,12,13,14,15,18,19,22,23,24,25**。
- 等待态阻塞对象：flag6 族 T4/T6/T9/T10/T11/T27/T28；flag3 T5/T17/T26；flag5 T3、flag8 T1、
  flag12 T7、flag17 T16、flag14 T20；信号量 T2=sem21、T21=sem24。
- **两条模型缺口（代码级证据）**：① flag6 显示/采集族无生产者：全 ROM 实扫
  `sys_set_flg(6, ...)` 共 68 处，自然启动均未命中；置位 flag6 的 ISR `0x1E/0x1F/0x27`
  自然启动 0 受理。② 显示队列生产端缺失：T24 活动队列唯一入队站点 `0x198B88` 0 命中；
  vec `0x2B/0x37/0x38` 全 0 受理。
- **SER50 `0x50000104` bit4/bit5 边沿模型**：默认关 `D300_SER50_STS104_IRQ=1`（配
  `_EDGE_BIT`/`_EDGE_MS`/`_LVL`）实现 bit4/bit5 上升沿请求 vec `0x1E/0x1F`、下降沿撤销；
  `probe_r4_ser50_edge.py` 15 PASS、`probe_r5_ser50_bit3.py` 9 PASS（`EDGE_MS=151` 避开 tick
  整点，避免同级抢占假阴性；C=`0x08`、D=`0x04`）。**边界**：STUB 刺激不是自然事件；
  `C61C` bit5/7、`0x9F58C747`、`0x9F58C610` 未由器件侧写出，不声称 flag6 已置位或任务已唤醒。
- **dormant 启动站点已定位**：T8=`0x170866`、T18=`0x17306A`、T19=`0x1963AE`、T22=`0x242B92`、
  T23=`0x1F4E32/0x1F51FA/0x1F5468`、T24=`0x1985B2`、T25=`0x19600E`；T12–T15 由表驱动启动器
  `0x130B2C` 批量拉起（`0x1BD070=[12,13]`、`0x1BD068=[14,15]`）。历史 V90–V104 的 frbox
  任务图谱/表驱动启动结论在归档中；QEMU 侧仍需逐个用真实外设事件打通，不能用“门控字节可见/
  探针可达”代替自然事件链验证。
- 详见 [`natural_boot_tasks_round2.md`](results/analysis/natural_boot_tasks_round2.md)、
  [`r3_dormant_sites.md`](results/analysis/r3_dormant_sites.md)、
  [`r3_b_flag6.md`](results/analysis/r3_b_flag6.md)、
  [`r4_ser50_edge.md`](results/analysis/r4_ser50_edge.md)、
  [`r5_ser50_bit3.md`](results/analysis/r5_ser50_bit3.md)。

### 7. `[BOUNDARY]` 测试夹具、替身与观测口径（不冒充规格证明）

- **共模契约**：Oracle↔QEMU 的 35/35 逐位一致包含历史上两侧一起修到同一手册口径的设备细节
  （如 `PrioEncoder`、`dev_serial` SSR），只能说明一致，不等于独立规格证据；独立证据以手册
  定向测试与带反向对照的器件 gate 为准。
- **替身/夹具**：`D300_FW_PEER`/`D300_FW_DEV`/`D300_DEV5C`、`D300_CF_CIS22`、
  `D300_DUAL60_STATUS`、`D300_EVT`、`D300_CTR5C_SOCK`、`D300_DISP_DONE_IRQ`、
  `D300_DISP_DONE_DELAY_US`、`D300_SER50_BAUD*`、`D300_A_D592`/`D300_A_D582`、`D300_A_TICK2`、
  `D300_A_XFER524`/`D300_A_XFER534` 等均为可配置夹具/模型入口；`evtat-set`、`D300_TIMER_TICK`、
  `D300_TICK_INJECT` 等是测试桩。完整环境变量/桩入口清点见
  `results/analysis/artifacts/boundary_audit_round2.json` 与
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)；未文档化项以
  `tools/audit_boundaries.py` 为准（当前实测 `env_total=696`/`device_vars=322`/`undocumented_device=32`，其中早期既有未文档化探针 `D300_R5_EXTRA_SCEN` 仍计入）。这些夹具在结论中仍一律带条件限定，不计入独立规格证据。
  当前 `audit_assertions.py` 覆盖 **491 个已提交探针**（0 FAIL / 76 条既有 WARN）；逐轮审计计数枚举（R23–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **491 个已提交 `.py` 探针 PASS，0 FAIL / 76 条既有 WARN**，
  WARN 为清理/轮询/误报等待复核）；`audit_assertions_selftest.py` 以 13 条坏样例 + 7 条合法样例做
  负/正对照；不得再以恒真记录充数。
- **屏幕证据**：180 个上下文/画廊像素用于回归与展示，不代表固件全部约 7MB 代码路径已覆盖；
  早期“覆盖率 0.144%”是 frbox 20M 步采样，已作废且不可作为当前度量。
- **模型自证与替身**：`+0x00` 旧辅助 DMA 触发、CTR5C 整帧/逐字节人工注入帧、`d300_ab_bridge.py` 的 `[CODEC/SKELETON]`、`D300_A_TICK2` vec 0x3F 坏槽跑飞路径都不是自然固件往返/自然事件证明；`D300_A_AF`/`D300_A_XFER524`/`D300_A_XFER534`/`D300_B_DEV700`/`D300_A_RLT50`/`D300_B_STAT6500`/`D300_A_IPC_RESP_FIRST`/`D300_A_IPC_RESP_LOG`/`D300_A_RLT_CSR` 等均为默认关的模式近似/观测替身或诊断激励，须在结论中带条件限定，不充自然启动或真机证明。R50–R65 中改 C/H 的轮次仅涉及默认关开关（R50 `D300_A_UART3_TX_ANY_RX`、R62 `D300_A_IPC_RESP_FIRST`、R64 `D300_A_IPC_RESP_LOG`）并重编验证默认路径逐位一致；其余轮次未改 C/H、默认路径零改动。逐轮诊断激励与替身清单（R18–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。

### 8. `[WONTFIX]` 范围外/结构性限制

- 只针对 Nikon D300（A/B 两段 FR 芯片）；其他机型/镜头/EXPEED 真机行为不保证。
- D700 官方 v1.01/v1.02 固件是**明文**大端 FR 固件（不是密文），已补充归档到
  `D300-64GB-FAT32-analysis` 的 `firmware/` 目录并完成 64 GB FAT32 前后版本对比；旧台账
  “D700 固件解不出来/仍是密文”的结论已作废（仅 D300S 官方包是 XOR 容器）。
- 不提供版权固件分发许可保证；`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与
  回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 不承诺周期精确/硅级时序；所有外设延迟、引脚电气特性、模拟成像链路均未完整建模。
- Round 2 边界核对：§一.8 四条均未发现代码/文档越界承诺；旧 D700 密文/覆盖率 0.144%/QEMU
  跑不了等过期声明只存在于历史归档或已校准说明中（详见
  [`boundary_audit_round2.md`](results/analysis/boundary_audit_round2.md)）。

---

## 二、关键历史结论索引（已修复/已校准，详情见归档）

| 主题 | 当前结论 | 当前证据 |
|---|---|---|
| 运行时迁移 | 早期 NikonEmulator 5 处上游补丁与 frbox 线均已退场；QEMU `qemu-fr` 是唯一运行时 | `README.md`、归档 |
| D700 固件 | 官方 v1.01/v1.02 为明文 FR（非密文）；已归档于 `D300-64GB-FAT32-analysis/firmware/`，用于 64 GB FAT32 before/after 静态对比 | [`D300-64GB-FAT32-analysis`](https://github.com/Pinksert/D300-64GB-FAT32-analysis/tree/main/firmware) |
| 指令语义 | 168/168 编码、A/B 黄金快照 35/35、检查点 13/13 | `README.md`、`gate_all.sh` |
| UI/帧缓冲 | 已映射 VRAM/FB0 并导出 180 个真实屏幕；旧“像素未接上”作废 | `ui_framebuffer.md`、`ui_gallery.html` |
| CF/Flash/升级 | 整颗 8MB 模型 + 真实 `0x17AC50`/记录区/主升级闭环；Spansion profile 可用（默认关） | `fw_update_ac50_context.md`、`spansion_*.md`、`cf-fw-update-chain.md` |
| 显示/DMA 自然入口 | vec 0x25/0x27、屏 261 回调、延迟/忙中重装/reset 已回归 | `ac50_vec25_natural_entry.md`、`vec25_delay_aux_screen261.md` |
| 按键矩阵 | 7 根输入线 + mode2 + ROM 键码表 84/84；收敛到 T19/T22 dormant、T7 flag12 闸门与 `0x40070000` 缺口，自然导航仍阻塞（见 §1.2） | `key_matrix_full.md`、`key_physical_nav*.md`、`r23_dev700.md` |
| B-CPU IPC/EVT | CTR5C 整帧/逐字节 RX/TX、EVT `0x60/0x61`、11 字节帧与消息目录 0 unknown 已回归；自然全链仍需外设事件源（见 §1.1） | `ctr5c_ipc_byte_mode.md`、`d300_ab_ipc_static_audit.md`、`r98_ipc_msgcat.md` |
| A 侧 Task1 调度链 | R18 放行 `XFER524/534`；R19–R67 定位到 G1/G2/G3 `wai_flg` 与回调表；R123–R137 已推进到方案 B G2 自然放行、状态 0 宿主 `0x081400` 阻塞，最新缺口见 §1.1 | `r19_task1_after534.md`、`r66_task1_flag9_gates.md`、`r123_b2a_frame_align.md`、`r137_cmd09_enqueue_705a.md`、`r136_task1_state_activation.md` |
| Task6 flag4/回调槽 | `[0x560]` bit3 无固件/模型写者、低 4K 候选端口仍无旁证；证据不足不落默认关器件，自然事件源缺口见 §1.1 | `r18_flag4_source.md`、`r22_flag4_560.md`、`r65_task1_flag4_bit3.md` |
| 辅助 DMA | 三块窗口/状态位/W1C/vec27 与 aux3/aux1/2 写序列已建模；运行期自然驱动未闭环（见 §1.3） | `aux_dma_semantics.md`、`r21_aux_desc3.md`、`r30_aux_obj_release.md` |
| 物理按键自然基线 | R19–R25 收敛到 tid8 dormant、`0x40070000` 最小模型缺口、A106B 仅 0/1 直接写者；见 §1.2 | `r23_dev700.md`、`r23_a106b.md`、`r22_key_flag12.md` |
| 串口位时序 | SER50 默认关的模型级位时序层（边沿/计数/虚拟时间戳/停滞锁存），8/8 PASS；非自主逐位波形（见 §1.4） | `ser50_baud_timing.md` |
| Flash 失败/长忙 | 失败路径无记录落盘/无回拷 6/6、长忙虚拟时钟 13/13、CIS22 边界复核（见 §1.5） | `flash_upgrade_round2.md` |
| 29 任务状态 | 11 个 dormant 任务逐项溯源（8/12/13/14/15/18/19/22/23/24/25），flag6/显示队列两条模型缺口 | `natural_boot_tasks_round2.md` |
| 断言与边界审计 | 当前 **479 个已提交探针 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` 实测 `env_total=694`/`device_vars=320`（含 R200 `D300_A_SER560*`、R190/R206/R212 模型旋钮）`/`undocumented_device=32`（余 32 个全为历史 R21–R41 探针工作目录/保留变量；语料含报告子串匹配，计数随报告文字有 ±1 浮动） | `test_tautology_audit.md`、`boundary_audit_round2.md` |
| A↔B 全双工 SPI / IPC 应答链 | R50 确认 1B 全双工 SPI 与 `0x01+0xFE=0xFF`；R55–R65 闭环命令调度、`[0x41A5E]` 装载优先级与 bit3→cmd 0x03 静态全链；R98–R136 推进到自然方案 B 链，当前缺口见 §1.1 | `r50_spi_duplex.md`、`r58_checksum_unify.md`、`r65_task1_flag4_bit3.md`、`r101_cmd03_fullchain.md` |
| frbox 历史 | V1–V104（KI#1–#422）任务/flag/工具链结论保留在归档；当前实现以 QEMU 口径为准 | `docs/archive/known-issues-history.md` |

## 三、高频方法论陷阱（保留自历史台账，避免重踩）

1. **CPU 地址 ≠ 文件偏移**：B 段基址 `0x40000`、A 段基址 `0x80000`；读固件文件先减基址。
2. **FR 位操作立即数是掩码，不是位号**：`BANDL #0xD` 只清 bit1、`BTSTL #0x4` 测 bit2；
   `BORH`/`BTSTH` 高半字节掩码为 `(u4<<4)&0xFF`（如 `BORH #0x1` 置 bit4、`BTSTH #0x2` 测 bit5，
   R67 `[0x3F0EA]` 双边握手）；看到 `#N` 先按掩码算，别当位号。
3. **μITRON 参数顺序两套**：`wai_flg`/`twai_flg` 的 flag 号在 **R5**（R6=等待模式、R7=等模式、
   R4=输出指针）；`set_flg`/`clr_flg` 的 flag 号在 **R4**（R5=位模式）。混用会读出假 flag 号。
4. **“没执行” ≠ “不存在”**：否定结论前必须全固件静态扫描；运行时没命中可能只是 ISR/任务没跑。
5. **覆盖率上界不能写死**：按文件实际长度计算；常数 `0xC0000` 曾把 `0x12xxxx` 大片代码排除。
6. **中断向量表倒序**：`TBR + (255 - n) * 4`（B 侧 TBR=0xEFC00，A 侧 TBR=0xFFC00，改错会
   读到非法入口）；正序查会得到无关 ISR。
7. **文字区被读 ≠ 界面变化**：校验必须看事件环/帧缓冲/ISR 命中，不要用“读到了帮助文本”当渲染证据。
8. **CPU 探针插在指令之后**：改“下一条要读的寄存器”要往前挪一条；PC 计数遇到延迟槽会
   出现“11 次 vs 0 次”类假差异。
9. **设备窗口重叠是静默的**：后注册窗口会覆盖邻居；改地址窗口前先查现有 MemoryRegion。
10. **“射箭画靶子”**：`check(..., True)`、`or True`、模型自定入口自证都不算自然行为验证；
    报告里必须明确区分 SPEC/PARITY/BASELINE/STUB 和观测 INFO。
11. **硬件/工具代码同源**：Oracle 与 QEMU 共模契约不能当独立规格；核心结论要给独立静态/手册证据。
12. **trace 窗口不够长会制造假阴性**：R16 用 10M trace 误判 Task1 未续跑，R17 扩到 40M 后推翻；
    报告零命中前必须确认 trace 未截断，并优先用只读长窗口/对照组复核。
13. **内核 RAM 挂字节 watch 会破坏启动**：把 B 侧内核 RAM 词 `0x68000970` 挂进 `D300_WATCH`
    的 1 字节影子窗口会截断早期内核写，boot 在 ~191k 步 `reti PC=0` 后卡死（R18-C 单地址
    bisect 定位）；内核 RAM 用 GDB 只读快照，勿挂 watch。
14. **诊断钩子是“指令执行后”语义**：`translate.c fr_tr_translate_insn` 把 `dumpmem/reglog/pslog/splog/poke`
    等 helper 的 `gen_helper_*` 放在 `decode_insnN()` 之后，`-global fr-cpu.poke-on-pc=<PC>` 的清位发生在该 PC 指令
    执行完之后（对 `btstl`/`bne` 类判定来不及）；要影响某条指令，锚到它的**前一条普通指令**；分支延迟槽 PC 上的
    poke 不触发（R26-A 实测 `0x0ACC8A` groups=0，`0x0ACC84` 有效）。
15. **`D300_WATCH` 覆盖 SDRAM 破坏双机 socket 时序**：向 SDRAM/MMIO 挂字节 watch 会把它变成 MMIO 回调、拖慢 B 侧并破坏双机时序（R54 实测 `phase=c01 b_count=1`）；A 侧无侵入采样改用 QEMU `-global fr-cpu.reglog-on-pc=<PC>`（只读打印 r0..r15，零内存覆盖、零时序扰动，R55）。
16. **`call:d` 参数由延迟槽决定**：QEMU `trans_callrd`（RP=pc+4）/`fr_jump_to(delay=true)` 下先执行 call+2 延迟槽再跳转，`call:d` 传入的 r4 由**延迟槽**决定而非前序指令；仅前向扫 16 字节会漏检延迟槽致误判（R57 修正 R52）。
17. **两条状态链去耦合**：A 侧 MOSI 首字节链（`[0x41A5F]`/`[0x41A5C]`→`[0x4184E]`→UART3 TX DMA）与帧元数据链（`[0x41A5D]`→`[0x41A5E]`→`0x0ACEF2`）独立；仅改 B→A 应答帧首字节不能让 MOSI 发 `cmd 0x03`（R61）。
---

## 四、数据与产物现状

`data/` 目录：

| 文件 | 大小 | 说明 |
|---|---:|---|
| `B3000112.bin` | 7,340,032 B | D300 1.12B 修改版固件（64GB FAT32 修复 v3），QEMU 探针与闸门主要镜像；权威发布见 [d300-112b-v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)，仓库内副本 SHA-256 与 release 一致 |
| `B3000111.bin` | 7,340,032 B | 官方 D300 B 段 1.11B 固件，兼容性分析与差分审计 |
| `A3000111.bin` | 524,290 B | 官方 D300 A 段固件，A-CPU 与 A↔B IPC 静态审计 |
| `d300_b.asm` | 37,393 B | 局部反汇编资料 |
| `realos-systemcalls.properties` | 6,102 B | RealOS 系统调用编号表 |
| `README.md` | 1,305 B | 数据来源与校验说明 |

`results/analysis/` 当前含 **477 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r324_*`
子目录，376 个）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。

## 五、历史归档与引用

- [`docs/archive/known-issues-round-log-r191-r235.md`](docs/archive/known-issues-round-log-r191-r235.md)：`近期轮次` 单元格早期摘要段（`**R235**` 起至单元格末尾原文，R250 为守住 100 KiB 上限原样迁入）。

- [`docs/archive/known-issues-p1-chain-detail-r297-r304.md`](docs/archive/known-issues-p1-chain-detail-r297-r304.md)：2027-01-01 全项目文档整理迁出的 §一.1 R297–R304 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r305.md`](docs/archive/known-issues-p1-chain-detail-r305.md)：Round 309 整理迁出的 §一.1 R305 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r312.md`](docs/archive/known-issues-p1-chain-detail-r312.md)：Round 316 整理迁出的 §一.1 R312 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r316.md`](docs/archive/known-issues-p1-chain-detail-r316.md)：Round 320 十轮全项目整理迁出的 §一.1 R316 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r317.md`](docs/archive/known-issues-p1-chain-detail-r317.md)：Round 321 滑窗整理迁出的 §一.1 R317 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r318.md`](docs/archive/known-issues-p1-chain-detail-r318.md)：Round 322 滑窗整理迁出的 §一.1 R318 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r319.md`](docs/archive/known-issues-p1-chain-detail-r319.md)：Round 323 滑窗整理迁出的 §一.1 R319 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r320.md`](docs/archive/known-issues-p1-chain-detail-r320.md)：Round 324 滑窗整理迁出的 §一.1 R320 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r306.md`](docs/archive/known-issues-p1-chain-detail-r306.md)：Round 310 整理迁出的 §一.1 R306 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-p1-chain-detail-r266-r273.md`](docs/archive/known-issues-p1-chain-detail-r266-r273.md)：2026-12-31 Round 280 整理迁出的 §一.1 R266–R273 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
- [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)：2026-12-29
  整理迁出的 §一.1 Round 48–136 逐轮记录与旧「最近提交」长记录（整理前原文快照，逐字保留、仅改写相对链接前缀）。
- [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md)：2026-12-27
  整理迁出的逐轮原始取证明细（§A–§D 为 R17–R30 内联明细，§E 为 Round 28–65 补充记录），逐字保留。
- [`docs/archive/known-issues-round-log.md`](docs/archive/known-issues-round-log.md)：2026-12-24
  整理前 `KNOWN_ISSUES.md` 全文快照（含 Round 1–17 原始长记录、旧基线与旧 §1.1 全部细节）。
- [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)：原
  `KNOWN_ISSUES.md` 2026-12-22 整理前全文（KI#1–#422，含 `03-frbox.md` 引用与历史重复条目）。
- 旧文档里的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 指向上述归档；当前活跃问题以本文件为准。
- 相关入口：[`README.md`](README.md) · [`docs/progress-log.md`](docs/progress-log.md) ·
  [`qemu-fr/docs/`](qemu-fr/docs/README.md) · [`results/analysis/README.md`](results/analysis/README.md) ·
  [`docs/README.md`](docs/README.md)。

## 六、持续维护约定（定时任务）

定时任务无限次、每 1 小时执行，工作目录为本仓库，**每轮固定完成以下五项**（详见 [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md)）：

1. **P1 定向取证**：每轮只针对**一个**已定位的开放子缺口做静态/定向动态取证，前沿以本文件 §一.1「断点总览」为准；禁止臆断硬件寄存器或无一手依据的新器件，不把合成 flag/IRQ/poke 反事实当作自然打通，不应用旧 `D300_A_D582_EDGE` / `D300_A_D041`。
2. **文档整理与精简（每轮必做）**：取得证据后更新本文件 §一.1，同步中英 README、`results/analysis/README.md` 与 `docs/progress-log.md` 最近速查；**每轮运行 `python3 qemu-fr/tools/audit_docs.py`**，按 [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) 保持活跃入口/索引 ≤100 KB，超出即把旧段逐字迁往 `docs/archive/` 或 `round-index-*.md` 并留指针；顺带刷新过期计数与轮次上限、修复断链与重复标题；即便本轮无新证据也至少修正一处文档瑕疵，并写明已排除假设与下一动作。
3. **闸门优化维护（静态/定向）**：核对 `gate_all.sh` 默认 `GATE_JOBS=1`/`GATE_INNER_JOBS=1` 兼容性、`GATE_CACHE` 键完整性（QEMU + 固件 + 全部 `tools` 脚本 + Oracle + `D300_*` + 命令行）、新探针是否已纳入闸门与断言审计；只跑相关子集（如 `GATE_TIER_FILTER=PARITY`），不跑全量。
4. **合规验证**：每轮必跑 `audit_assertions.py`、`audit_boundaries.py`、`audit_docs.py`，并在提交前后分别执行 `check_upload_rules.py`（默认 `pending`）与 `check_upload_rules.py --mode head`。
5. **提交推送**：全部 PASS 且同步 README 后按两条上传硬性规定提交推送至 `Pinksert/Nikon-D300-QEMU`（直连与代理双路尝试，`scripts/verify-remote.sh` 核对 `pushed_at`）。

- **不跑全量 `gate_all.sh`**：仅跑相关定向探针与必要回归（如 `probe_reset_devices.py`），避免长时间占用与产物抖动。
- 历史归档（`docs/archive/`、`round-index-*.md`）与原始证据（`results/ser/*.txt` 等）逐字保留，不因体积大而删除；`.workbuddy/` 为本地会话元数据、不入库。
