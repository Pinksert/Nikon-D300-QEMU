# Known Issues

> 2027-01-01 整理精简：本文件只维护**当前**基线与开放问题、已核定的关键取证摘要、方法论陷阱；逐轮详细记录与可复现命令见 [`docs/progress-log.md`](docs/progress-log.md)、专题报告索引 [`results/analysis/README.md`](results/analysis/README.md) 与历史归档（§五）。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2027-01-01，Round 308：B 侧 Task 2 `[0x9F58D08F]` 消费门与 slot 0x31 启动闭环）

| 项 | 现状 | 依据 |
| --- | --- | --- |
| 最近提交 | Round 308（P1 §一.1，纯只读零 C/H、零新增 env、零注入，12 PASS）：B 侧 Task 2 `[0x9F58D08F]` 消费门与 slot 0x31 启动闭包——`ldi #0x9F58D08F` 19 条/raw BE 19/LE 0，Task 2 唯一引用 `0x120170 ldi→0x120176 ldub→0x120178 cmp #0→0x12017A bne ->0x120184`，为零则 `0x12017C ldi 0x120302`/`0x120182 jmp` 直奔 `0x120302`；`D08F!=0 && D09B.bit7=0`→路径 A（`0x1202C6` 置 bit7、`0x1202E0` 入队 slot 0x31），`D08F=0 && D098.bit7=0 && D09B.bit7=1`→路径 B（`0x120322`/`0x120336` 清 bit7、`0x120350` 入队），其余全部 `0x1203AC..0x1203BE wai_flg(3,0x200000)`；P1 8 组表+262144 组计数 98304/16384/147456，零态恒 wait_21；O1 10/O2 12/O3 9/O4–O6 各 4 组 Oracle 0 失配；真桥 `phase=spi/b_count=985/xfers=603/settle.ok`、B reglog `0x120170/0x120302/0x1203BE=1/1/1`、A `0x82632/0x81EB4/0x81874=0/0/0`、B `[D08F]/[D09B]/[D098]/[D08E]=00`、D09B `stw` 仅启动 `0x40384 old=new=0`；两处入队需外部 cmd32 先置 D08F，P1 §一.1 仍 OPEN | [`README.md`](README.md)、[`r308_b_task2_d08f_gate_slot31_start_closure.md`](results/analysis/r308_b_task2_d08f_gate_slot31_start_closure.md) |
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 上传规范 | 两条硬性规定（2026-12-27 起强制）：① 每次上传必须同步更新 `README.md` 当前状态段；② 全仓禁止本地主机路径（客户机 `A:\` 与 `$HOME/d300work` 可移植变量豁免）。统一由 `check_upload_rules.py` 校验 | [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；`GATE_JOBS=1`/`GATE_INNER_JOBS=1` 向后兼容；12 核实测 `GATE_JOBS=12` **328 s**、`GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s** 均 71/71 全绿，较前 396 s 提速 23%、较串行 ~1642 s 约 5.4×） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：475 个探针文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `source_sites=2679`/`env_total=694`/`device_vars=320`/`undocumented_device=32`；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO；`probe_r147` 8 处 f-string 改为 Python 3.11 兼容写法，全仓 0 处 PEP 701 引号嵌套 | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/archive/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **461 篇已提交**（`results/analysis/*.md`，不含该目录 README 与 `round-index-*.md`）+ `screens/` 243 张 PNG + `artifacts/`（已跟踪 `r3_*`–`r308_*` 子目录系列，含本轮新增 `r308_*`） | [`results/analysis/README.md`](results/analysis/README.md) |
| 近期轮次（R304–R308） | **R308**（Task 2 `D08F` 消费门与 slot 0x31 启动闭环：零态旁路 `0x120302` 落 `0x1203BE wai_flg(3,0x200000)`，两处入队需 `D08F!=0` 或 `D09B.bit7=1`，12 PASS）、**R307**（B 侧 `[0x9F58D87B]` 写者/读者全集与 `0x12E0F8` 强制 0 门，10 PASS）、**R306**（B 侧帧首字节 `DA84→0x12E162→UART3` 段首来源，13 PASS）、**R305**（A 侧 UART3 RX 记录首字节与选择器来源，12 PASS）、**R304**（A 侧选择器→命令表 k→回调槽路由，9 PASS）；报告与命令见 [`results/analysis/README.md`](results/analysis/README.md) | 既有模型组合/跳板反事实 |
| 更早轮次 | Round 2–232 逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)；R48–136 逐轮明细与旧「最近提交」长记录见 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)；R1–65 其余快照见 §五 | 归档 |

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

**断点总览（精简版，2026-12-31 / R268）**：原逐轮链表与关键取证摘要已原文迁至 [`docs/archive/known-issues-p1-chain-detail-r157-r264.md`](docs/archive/known-issues-p1-chain-detail-r157-r264.md)（含 R157–R264 每轮证据级别与下一动作）。

- **已闭合的中间门**：Task 1 内部 `0x81400` 多段等待经默认关 FRT latch 模型走完（R239），Task 1 为一次性引导任务并于 `0x813F6 ext_tsk` 退出（R241）；Task 4 由 `0x8C940` 以 `stacd=0x8803` 重启（R261）；Task 2 三条正常 `sta_tsk(2,0)` 通道与 UART0 `'G'`→`0x89B60` 解铃已定位（R243）；`cmd 0x0D` RX 帧契约/bit14→Task 2 桥与 `cmd 0x0E`/`0x1F` 会话重启环已解码（R257–R264）。
- **仍开放的主缺口**：A↔B 真实 IPC 与 A 侧启动链仍依赖外部触发源（见下方「当前可直接选点的 P1 子项」与 §一.2–§一.8），P1 仍 OPEN，不宣称自然打通。

**R266–R296 取证归档**：R266–R273 见 [`r266-r273`](docs/archive/known-issues-p1-chain-detail-r266-r273.md)；R274–R295 逐轮段分别见 [`r274`](docs/archive/known-issues-p1-chain-detail-r274.md)、[`r275`](docs/archive/known-issues-p1-chain-detail-r275.md)、[`r276`](docs/archive/known-issues-p1-chain-detail-r276.md)、[`r277`](docs/archive/known-issues-p1-chain-detail-r277.md)、[`r278`](docs/archive/known-issues-p1-chain-detail-r278.md)、[`r279`](docs/archive/known-issues-p1-chain-detail-r279.md)、[`r280`](docs/archive/known-issues-p1-chain-detail-r280.md)、[`r281`](docs/archive/known-issues-p1-chain-detail-r281.md)、[`r282`](docs/archive/known-issues-p1-chain-detail-r282.md)、[`r283`](docs/archive/known-issues-p1-chain-detail-r283.md)、[`r284`](docs/archive/known-issues-p1-chain-detail-r284.md)、[`r285`](docs/archive/known-issues-p1-chain-detail-r285.md)、[`r286`](docs/archive/known-issues-p1-chain-detail-r286.md)、[`r287`](docs/archive/known-issues-p1-chain-detail-r287.md)、[`r288`](docs/archive/known-issues-p1-chain-detail-r288.md)、[`r289`](docs/archive/known-issues-p1-chain-detail-r289.md)、[`r290`](docs/archive/known-issues-p1-chain-detail-r290.md)、[`r291`](docs/archive/known-issues-p1-chain-detail-r291.md)、[`r292`](docs/archive/known-issues-p1-chain-detail-r292.md)、[`r293`](docs/archive/known-issues-p1-chain-detail-r293.md)、[`r294`](docs/archive/known-issues-p1-chain-detail-r294.md)、[`r295`](docs/archive/known-issues-p1-chain-detail-r295.md)、[`r296`](docs/archive/known-issues-p1-chain-detail-r296.md)（原文逐字保留，仅改写相对链接）。R297–R304 见上述归档；当前活跃段为 R305–R308，基线与下一步以本页活跃段和下方子项为准。

**R308 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，12 PASS）**：承接 R302 留问“D08F 在 Task 2 `0x120170` 分支与 `0x120184` 的消费语义”，本轮闭合 Task 2 循环头 `0x120160` 的 `[0x9F58D08F]` 消费门到两处 slot 0x31 入队点的路由与启动条件：① 全 B ROM `ldi #0x9F58D08F` 19 条、raw BE 19（ldi+2）/LE 0，Task 2 内唯一引用 `0x120170 ldi→0x120176 ldub→0x120178 cmp #0→0x12017A bne ->0x120184`；为零则 `0x12017C ldi 0x120302`/`0x120182 jmp r12` 直接绕过 `0x120184..0x120300` 进 `0x120302`；`0x120304 bne ->0x1203AC`、`0x120324 beq:d ->0x1203AC`；Task 2 两处 `ldi #0x31,r4` 精确为 `0x1202E0/0x120350`。② 判据：`D08F!=0 && D09B.bit7=0`→路径 A（`0x120184` 块内 `0x1202C6` 置 D09B bit7、`0x1202E0` 入队 slot 0x31、等 flag3 `0x400000`）；`D08F=0 && D098.bit7=0 && D09B.bit7=1`→路径 B（`0x120302` 旁路 `0x120322`→`0x120336` 清 bit7、`0x120350` 入队、等 `0x400000`）；其余全部 `0x1203AC..0x1203BE wai_flg(3,0x200000)`；`D08F=1 && D09B.bit7=1` 经 `0x1201A0`/`0x1201AA` 直接回 `0x1203AC`，`D08F=0 && D098.bit7=1` 在 `0x120304` 直接跳 `0x1203AC`。③ P1 纯模型 8 组位级表与 262144 组字节空间计数 `enqueue_A/enqueue_B/wait_21=98304/16384/147456`，零态 `(D08F=0,D09B.bit7=0)` 对 256 个 D098 恒 `wait_21`；启动轨迹无外部 cmd32→0 次 slot31，有 cmd32 rise 且 D098.bit7=1→1 次（路径 A），若下轮 D098.bit7=0→额外 1 次（路径 B）；6 反事实非恒真。④ 真实 B ROM Oracle：O1 零态 10 组全零入队/零 `0x1202C6`/含 `0x120170→0x120302→0x1203AC→0x1203BE`/末 SVC `(D2,-4,3,0x200000)`；O2 `D08F=1,D09B.bit7=0` 12 组全走路径 A 入队 `0x31`、D09B 输出 `|0x80`、等 `0x400000`；O3 `D08F=0,D098.bit7=0,D09B.bit7=1` 9 组全走路径 B 入队 `0x31`、D09B 输出 `&0x7F`、等 `0x400000`；O4/O5/O6 各 4 组覆盖 D098.bit7=1 直达、D09B.bit7=1 直达与 D08E 侧支，0 失配。⑤ 真桥（既有默认关模型组合+B tid7 跳板、零注入）`phase=spi/b_count=985/spi_xfers_n=603/settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=353/wall_after_boot=0.808s`）、`hijack tries=1/prev_state=0x100004`、应答含 `0e03400000ae`、B `D44B..D44E=40000040/mode=2/t7_state=0x100004/done=0`；B reglog `0x120170/0x120302/0x1203BE=1/1/1`、A `0x82632/0x81EB4/0x81874=0/0/0`；HMP settle/末态 B `[D08F]=00/00`、`[D09B]=00/00`、`[D098]=00/00`、`[D08E]=00/00`、`[D873]=C4/C4`，B `stw` D09B 窗口仅启动 `0x40384 old=new=0`、无 Task2 写点。结论：两处 slot 0x31 入队共同上游为“D08F!=0 或 D09B.bit7=1”；D08F 唯一置位者 cmd32 回调 `0x12F180` 需 D098.bit7=1 上升沿，D09B.bit7 唯一置位者路径 A `0x1202C6`，故自然零态 Task 2 自身不能启动 slot 0x31，需外部 cmd32 接收先置 D08F；当前无外部 cmd32 时停 `0x1203BE`。P1 §一.1 仍 `[OPEN]`，不宣称 cmd31/32 自然发送或 A↔B IPC 自然打通；下一步追外部 cmd32 接收上游（B 命令字节如何进 DA83 并选中 `0x1BC340`），或转 §一.2/§一.3。见 [`r308_b_task2_d08f_gate_slot31_start_closure.md`](results/analysis/r308_b_task2_d08f_gate_slot31_start_closure.md)。

**R307 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，10 PASS）**：承接 R306 留问“`0x12E0F8` 的 `[0x9F58D87B]` 自然写者”，本轮闭合 D87B 写者/读者全集：① 全 B ROM 直接 `ldi:32 #0x9F58D87B` 仅 `0x12E0FE`（读）与 `0x12EE70`（写基），raw BE 仅 `0x12E100/0x12EE72`（均 ldi+2）、LE 0；唯一读点 `0x12E104 ldub r12,r0`；全部写点仅 cmd 0x0E RX 回调 `0x12EE6A` 内 4 条 `stb r7,r0`：`0x12EEBC→1`、`0x12EEC2→0`、`0x12EED4→1`、`0x12EED8→0`。② 回调身份：命令描述表项 14 `0x1BC100`（基址 `0x1BC020`）四字大端 `[0x9F58D44B,3,0,0x12EE6A]`，`0x12EE6A` raw BE 指针仅 `0x1BC10C`、LE 0、无直接 `ldi`。③ 回调分支：首 SVC `set_flg(3,0x4000)`；A 组测 D44E/D44B bit7（双 1 额外 SVC EB 并置 `[0x7000000A]` bit4，不改 D87B）；B 组测 bit6、C 组测 bit4，均由 `btstl #4` 测 D44B bit2 决定写 1/0；尾部测 D44B bit0/bit1 再触发额外 SVC EB。④ 读者 `0x12E0F8`：非 0 经 `0x12E110/0x12E112` 写 `DA84=0`、发 `0x12E122` SVC（r12=0xD2）、`0x12E126 bra→0x12E15A` 完全绕过 `0x12E138 call 0x12E636`；D87B=0 才走队列。⑤ P1 `pure_cb(d44e,d44b)` 全 65536 组写 1=9216（`0x12EEBC` 6144 + `0x12EED4` 3072）、写 0=27648（`0x12EEC2` 18432 + `0x12EED8` 9216）、不改=28672，额外 EB 0/1/2=12288/40960/12288；自然 `(0x40,0x40)→写 1`、`(0x40,0x44)→写 0`、`(0x80,0x80)/(0x80,0x81)/(0x00,0x03)` 不改且 EB 1/2/1 次；`pure_header(1,0x31/0x32)=0` 对 D87B=0 原样返回槽号。⑥ O1 回调 `0x12EE6A` 13 组全匹配（写点 PC/写值/哨兵保持、首 SVC `(D0,r4=3,r5=0x4000)`、额外 EB 次数与 `0x7000000A` bit4）；O2 `0x12E0F8` 6 组（D87B=0 槽 0x31/0x32 原样写且含 `0x12E138`；D87B=0x01/0x02/0x80/0xFF 全部强制 0、无 `0x12E138`、首 SVC=0xD2）0 失配。⑦ 真桥（既有默认关模型组合 + B tid7 跳板、零注入）`phase=spi/b_count=820/spi_xfers_n=469/error=None/settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=355/wall_after_boot=0.808s`）、`hijack tries=1/prev_state=0x100004`，应答含 `0e03400000ae`、B `D44B..D44E=40000040`/`mode=2`/`t7_state=0x100004`/`done=0`；settle 时 D87B=0、末态 D87B=1，回调 `0x12EE6A` 命中 1 次（r4=0x11）；`stw [0x9F58D87B]` 仅 2 行 PC `{0x40384,0x12EEBC}`，写 1 命中 1 次（steps 19127379033）、写 0 0 次；首次回调步 19127378774 < 写 1 步 19127379033 < 首次 `0x12E112` 步 19128415209，`0x12E112` 106 次全部晚于写 1，`0x12E140` 24 次首次步 13553849884 早于写 1（次数随时序变化，断言只校验次序与非空）。D3 末态 `0x40/0x40` 回灌 `pure_cb` 得写 1@`0x12EEBC`，反事实 D44B bit2 置位→写 0@`0x12EEC2`、清 D44E bit6→不改。结论：D87B 唯一自然写者是 cmd 0x0E RX 回调 `0x12EE6A`，mode2 自然末态经 `0x12EEBC` 写 1；它是 `0x12E0F8` 帧首生产总闸，D87B=1 后完全绕过槽队列强制写 0；R306 的 D87B 非 0 分支由此在真实桥落实为 mode2 后自然门控。`0x31/0x32` 槽入队仍由 R301 Task 2 `0x1202C6/0x120322` 门槛控。P1 §一.1 仍 `[OPEN]`。下一步：追 Task 2 两处 `0x12E6F8` 入队 slot 0x31/0x32 上游门（`0x1202C6` bit7/`0x120322` 分支、flag3 `0x200000`/`0x400000` 事件源），或转 §一.2/§一.3。见 [`r307_b_d87b_writer_closure_and_header_block.md`](results/analysis/r307_b_d87b_writer_closure_and_header_block.md)。

**R306 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，13 PASS）**：承接 R305 留问“B→A UART3 记录段首为何恒为 `{00,01,05,07,09,0B,0D,10,12,29,45}` 而无 0x31/0x32”，本轮闭合 B 侧帧首字节来源：① 全 B ROM 直接 `ldi:32 #0x9F58DA84` 仅 3 处 `0x12E106/0x12E1A4/0x12E1FA`、raw BE 3（均为 ldi+2）/LE 0；DA84 写点仅 `0x12E0F8` 内 `0x12E112`（D87B≠0 写 0）、`0x12E140`（首读非 0 直存）、`0x12E158`（等待后次读存），无第四写者；`0x12E0F8` 锚点闭合：`0x12E0FE` 读 `[0x9F58D87B]`→非 0 `0x12E112 stb` 写 0；为 0 时 `0x12E138 call 0x12E636`→非 0 `0x12E140 stb`；为 0 先写 0→等待→`0x12E154 call:d 0x12E636`→`0x12E158 stb`。② 发送器 `0x12E162`：`0x12E16A..0x12E172` 置 `[DA85]=2`、`0x12E19A..0x12E1A2` 置 `[DA86]=1`、`0x12E1A4 ldi #DA84`→`0x12E1AA ldub`→`0x12E1AC dmovb #97` 写直接页 `0x61`，随后 `0x12E1B6 ldi #0xB`+`0x12E1B8..0x12E1BE` 写 `0x5C003000=0x000B` 踢 CTR5C 1 字节。③ 队列结构：`0x12E602..0x12E626` 对 `0x9F58D508+slot*12` 逐槽把 `slot=0..0x45` 写入节点 `+8`（`0x12E61A ldi #8`/`0x12E61C stb`），上限 `0x46` 覆盖 0x31/0x32；`0x12E636` 经 `0x124F4E` 判空后从 `[0x9F58D500+4]` 取头节点并 `0x12E65E ld`/`0x12E662 ldub [node+8]` 返回槽号；`0x12E6F8` 以 `slot*12` 取节点、`0x124F5A` 入链并 `0x12E72E borh #8` 置 `+9` 0x80 位。④ 协议 TX 状态机其他写 `0x61` 路径：`0x12E2F4` 把 DA84 复制到 DA7C；`0x12F7C6`/`0x12F800` 写 0；`0x12F854` 写载荷 `[DA81]`；`0x12F8C2 eor`+`0x12F8D6` 写校验反码（动态 `0xFE` 来源），均非 DA84 写者。⑤ P1 `pure_header(d87b,q1,q2)` 7 组真值表（D87B≠0 恒 0；否则首读非 0 取首读、否则取次读），自然槽集合产生 11 值无 0x31/0x32，加两槽扩 13 值非恒真；O1 `0x12E162` 6 值 DA84=`00/01/31/32/45/FF` 写 `0x61` 同值 + `[DA85]=2/[DA86]=1` + 首 SVC `(r12=0xD1,r4=3)` 0 失配；O2 `0x12E636` 6 槽（含 0x31/0x32）返回原槽 0 失配；O3 `0x12E0F8` 5 组（D87B=0 槽 0x31/0x32/0x45/0x00 写同值，0x00 走二次读；D87B=1 绕过 `0x12E138` 强制写 0）0 失配，证明通道可传 0x31/0x32。⑥ 真桥（既有默认关模型组合+B tid7 跳板、零注入）`phase=spi/settle.ok/hijack tries>=1`、应答含 `0e03400000ae`、B `D44B=40/mode=2/t7_state=0x100004/done=0`；`0x12E6F8` 15 次入队槽集合 `{0x01,0x05,0x07,0x09,0x0B,0x0D,0x10,0x12,0x29,0x45}` 无 0x31/0x32，DA84 `stw` 写者 PC 仅 `{0x40384,0x12E112,0x12E140,0x12E158}` 且 `0x12E140` 非零写值集合精确等于入队槽集合；本次 B reglog 降速窗口 A `0xAD2B0` 413 字节/24 段、idx 连续 0 缺口，`0xACE90` d 24 次等于 24 段首，段首 12 值 = DA84 11 值 ∪ `{0xFE}`（无 0x31/0x32），A 全记录为 B CTR5C TX 755 字节流有序子序列；B TX 中 0x31 6 次/0x32 1 次全部处于 `st=0x09/0x08` 协议载荷状态、无 `st=0x01` 帧首（段数随 B reglog 降速时序变化，R305 无 B reglog 为 36 段）。结论：A 侧记录首字节集合与 0x31/0x32 零出现直接由 B 队列入队槽集合决定，B 协议载荷中的 0x31/0x32 位于非零偏移，A `0xACE86` 固定偏移 0 取不到；`0x31/0x32` 槽入队由 R301 Task 2 `0x1202C6/0x120322` 门槛控（当前自然窗口未触发），不是通道故障。P1 §一.1 仍 `[OPEN]`，下一步追 Task 2 两处 `0x12E6F8` 入队 slot 0x31/0x32 的上游门（`0x1202C6` bit7/`0x120322` 分支、flag3 0x200000/0x400000 事件源）、`0x12E0F8` 的 D87B 自然写者，或转 §一.2/§一.3。见 [`r306_b_header_byte_to_a_rx_first_origin.md`](results/analysis/r306_b_header_byte_to_a_rx_first_origin.md)。

**R305 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，12 PASS）**：承接 R304 留问“自然选择器为何取不到 0x31/0x32”，本轮闭合 A 侧 UART3 RX 记录缓冲到选择器的来源链：① `[0x4184A]` 记录索引直接引用仅 4 处 `0xACE58/0xAD03A/0xAD264/0xAD29C`、对齐 raw BE/LE 0；唯一复位 `0xACE58 ldi #0x4184A,r12; 0xACE5C ldi #0,r0; 0xACE5E sth`，唯一递增 `0xAD35C lduh; 0xAD35E add #1; 0xAD360 sth`；`[0x4184C]` 3 处、`[0x4184E]` 5 处。② `0xAD28E` 锚点：`0xAD2A0 lduh r8,r0` 取 idx→`0xAD2A2 call 0xAD662` 取字节→`0xAD2A8 r13=0x41952`、`0xAD2AC r12=0x41A5B`→`0xAD2B0 stb r0,r4` 写 `[0x41952+idx]`；`0xAD662` 测 `[0x90]` bit3（`0xAD66A btstl #0x8`）、`0xAD674 dmovh #150` 读 `[0x96..97]`、`0xAD678 ret:d` 延迟槽 `0xAD67A extub r4` 返回 `[0x97]` UART3 RDR 低字节。③ `0xAD5EA` 仅 `r4==1` 将 `0xAD28E` 写 `[0x3F078]`、否则清 0；直接调用仅 3 处 `0xACC68`(延迟槽 r4=1 安装)、`0xACC84`(r4=2 清除)、`0xAD1EE`(r4=1 安装)；`[0x3F078]` 引用仅 `0xAD5EA/0x80DBA`。④ `0xACE86 ldi #0x41952,r12; 0xACE8A ldub r12,r0` 固定读记录偏移 0（不带 idx）→`0xACE90` 写 d=`[0x41A5D]`；`0xACEAC` 状态机与 R298 全 65536 组一致（c 非零→state1/idx=c；否则 d∈1..0x4F→state2/idx=d；其余 state0/idx0）。⑤ P1 纯函数 `pure_selector(c,d)` 含 c=0x45 覆盖 d=0x31、首字节 0x01→选择器 1→k1→`0x82572`，若首字节改 0x31→k5→`0x82632`、改 0x32→k6→`0x82650` 非恒真；O1 `0xAD662` 8 组（`[0x90]` bit3 0/8 × `[0x97]` 0x31/0x32/0x01/0xFF）0 失配，bit3=1 路径额外含 `0xAD66E` 而返回恒为 `[0x97]`；O2 `0xAD28E→0xAD2B0` 18 组（idx 0/1/2/0x31/0x32/0x4F × 0x31/0x32/0x5A）0 失配，idx=0x31/0x32 只写记录偏移 0x31/0x32、首字节保持 0，仅 idx=0 写首字节；O3 递增 8 组（含 0x7FFE→0x7FFF）+复位 4 组 0 失配；O4 `0xACEAC` c×d 49 组 0 失配。⑥ 真桥（既有默认关模型组合+B tid7 跳板、零注入）`phase=spi/settle.ok/hijack tries=1`、应答含 `0e03400000ae`、B `D44B=40/mode=2/t7_state=0x100004/done=0`；A reglog `0xAD2B0=561`、`0xACE90=36`、`0xAD112=31`；`0xAD2B0` 561 字节/36 段且段内 idx 连续 0 缺口，`0xACE90` d 写入 36 次与 36 段首字节序列完全一致；首字节集合 11 个 `{00,01,05,07,09,0B,0D,10,12,29,45}` 无 0x31/0x32；记录中 0x31/0x32 共 7 处全在非零偏移——段 0 偏移 2/3/4 各 0x31（首段 `0103313131680000`）、段 6 偏移 2/3/4 各 0x31、段 14 偏移 1 为 0x32（`453200...`）；`[0x41A5E]` 26 值 = c 非零 15 ∪ d 11（交集 0、并集相等），c/d/选择器均无 0x31/0x32；D3 改首字节 0x31→0x82632、移 0x32 到首字节→0x82650 均改变目标。结论：R304 的 0x31/0x32 选择器零命中源于自然记录首字节从不为二者（0x31/0x32 仅以非零偏移载荷到达），固定偏移 0 的 d 与 c 都无法产生 0x31/0x32；P1 §一.1 仍 `[OPEN]`，下一步追 B→A UART3 帧首字节为何恒为 `0x01/0x45/0x07/0x0D/...`（B 侧发送缓冲 `0x9F58D97C` 与帧封装首字节写者）或自然 c 路径，或转 §一.2/§一.3。见 [`r305_a_uart3_rx_record_selector_origin.md`](results/analysis/r305_a_uart3_rx_record_selector_origin.md)。
**R297–R304 新增实证已归档**：A 侧 cmd0x32 位图生产（R297）、选择器 `[0x41A5E]` 写者闭包（R298）、c/d 与 `[0x41952]` 记录源（R299）、flag9→回调路由与 cmd0x31/32 静态闭环（R300）、B 侧 cmd0x31 生产者（R301）、cmd0x32 回调 D08F 置位（R302）、cmd0x32 载荷写者（R303）、A 侧选择器→命令表→回调槽路由（R304）的原文与报告链接见 [`r297-r304`](docs/archive/known-issues-p1-chain-detail-r297-r304.md)。

**当前可直接选点的 P1 子项（2027-01-01 精简）**：

- **§一.1 上游未闭子项**：① Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 自然源（R219 已闭 3 处 `sys_set_flg(1,0x4000)` 纯底座全 0；R220/R221/R229 已核 `0xADFC2`/共享槽 `[0x3F040]`/RLT50 vec `0x19`/UART0 `"SS"`→`[0x3F048]` 三节点；G6→`0x8C712` 是 `/install` 唯一过 `stacd` 门通道，R217）；② `[0x560].bit3` 与 A-vec `0x25` 自然来源/对端器件（R189），A-vec `0x11` 外设请求线（R201/R202）；③ writer1 上游门 `[0x44C92].bit7`/`[0x3F3FE].bit1` 与 Task 9 外部门（R215/R218/R223 已闭 `0xE3CE4→0x8A5CC→0x8A62E sta_tsk(9,0x302)`、4 处 `sta_tsk(2,0)` 分派器 `[0x3F15C]`/`0xE6908`/`0x41A5E`；R205/R207/R224 已排除 `0xB57F8`/flag10 阻塞）；④ KI#191 真机 0x68000110 递增频率（R196）；⑤ `[0xB1].bit6` 外部锁存真机源与 vec `0x3E` FRT IRQ 时序（R209/R211）；⑥ B 侧 cmd0x31/cmd0x32 链剩余上游：外部 cmd32 接收如何写入命令字节/`DA83` 并触发 dispatcher 选中表项 `0x1BC340`（R308 已闭 Task 2 `0x120170` D08F 消费门与两处 slot 0x31 启动条件：自然零态 Task 2 自身不能启动 slot 0x31，需 cmd32 回调 `0x12F180` 先置 D08F，当前停 `0x1203BE wai_flg(3,0x200000)`；R307 已闭 D87B 写者/强制 0 门；R301–R303/R306 已闭 B 队列→DA84→0x12E162→A 段首链路；R298–R302 已闭 `[0x41A5E]` 选择器/c/d/`0x41952` 记录源/cmd0x32 回调）。

- **已闭合节点入口**：R279–R308 逐轮实证（`0x83522`/`[0x3F81D]`/`[0x3F81C]`/`0xA8A98`、`[0x40008]` bit3、`[0x7]` bit1、`[0x3F413]`、`[0x40010]`、`[0x455ED]` bit2、`[0x455CC]` bits6/7、A vec 0x30/`0x80F8A`、`[0x40042]` bit1、`[0x3F0EA]` bit1/bit4–7、`[0x3F8CC]` cmd0x32 位图、`[0x41A5E]` 选择器与 `[0x41A5C]/[0x41A5D]` 上游、cmd0x31/0x32 双边闭环、`[0x9F58D09B]` bit7 生产者与 `[0x9F58D08F]` 置位/`[0x9F58D873]` bit4 锁存、B 槽队列→DA84→`0x12E162`→A 段首链路、`[0x9F58D87B]` 回调写者与 `0x12E0F8` 强制 0 门、Task 2 `D08F` 消费门与 slot 0x31 启动条件）见活跃段、[`docs/progress-log.md`](docs/progress-log.md)、[`docs/README.md`](docs/README.md) 归档表与 [`results/analysis/README.md`](results/analysis/README.md) 逐轮索引（最新 [`r308`](results/analysis/r308_b_task2_d08f_gate_slot31_start_closure.md)）。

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
  `tools/audit_boundaries.py` 为准（当前实测 `env_total=694`/`device_vars=320`/`undocumented_device=32`，其中早期既有未文档化探针 `D300_R5_EXTRA_SCEN` 仍计入）。这些夹具在结论中仍一律带条件限定，不计入独立规格证据。
  当前 `audit_assertions.py` 覆盖 **475 个已提交探针**（0 FAIL / 76 条既有 WARN）；逐轮审计计数枚举（R23–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **475 个已提交 `.py` 探针 PASS，0 FAIL / 76 条既有 WARN**，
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
| 断言与边界审计 | 当前 **475 个已提交探针 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` 实测 `env_total=694`/`device_vars=320`（含 R200 `D300_A_SER560*`、R190/R206/R212 模型旋钮）`/`undocumented_device=32`（余 32 个全为历史 R21–R41 探针工作目录/保留变量；语料含报告子串匹配，计数随报告文字有 ±1 浮动） | `test_tautology_audit.md`、`boundary_audit_round2.md` |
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

`results/analysis/` 当前含 **461 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r308_*`
子目录，360 个）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。

## 五、历史归档与引用

- [`docs/archive/known-issues-round-log-r191-r235.md`](docs/archive/known-issues-round-log-r191-r235.md)：`近期轮次` 单元格早期摘要段（`**R235**` 起至单元格末尾原文，R250 为守住 100 KiB 上限原样迁入）。

- [`docs/archive/known-issues-p1-chain-detail-r297-r304.md`](docs/archive/known-issues-p1-chain-detail-r297-r304.md)：2027-01-01 全项目文档整理迁出的 §一.1 R297–R304 逐轮段落（原文逐字保留，仅改写相对链接前缀）。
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
