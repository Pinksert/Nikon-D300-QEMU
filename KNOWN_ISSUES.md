# Known Issues

> 2027-01-01 整理精简：本文件只维护**当前**基线与开放问题、已核定的关键取证摘要、方法论陷阱；逐轮详细记录与可复现命令见 [`docs/progress-log.md`](docs/progress-log.md)、专题报告索引 [`results/analysis/README.md`](results/analysis/README.md) 与历史归档（§五）。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2027-01-01，Round 303（P1 §一.1 B 侧 cmd 0x32 3 字节窗口 `[0x9F58D098..D09A]` 自然写入者 `0x12E412` 与主循环写后回调链：O1 7 组/O2 5 组 Oracle、P1 56 组、真桥写者/派发 31/31 次但 D858 未选中 cmd32；纯只读零 C/H/新增 env/注入改动））
| 最近提交 | Round 303（P1 §一.1，纯只读零 C/H、零新增 env、零注入，9 PASS）：B 侧 cmd 0x32 3 字节窗口自然写入者 `0x12E412`（dir=0 按 `min(entry.len,[DA80])` 从 `[D87C]` 拷入，短帧留尾/超长截断）与 `0x12DFF0→0x12DFFE call 0x12E674→entry+0xC call r0` 写后即回调链；O1 7+O2 5 Oracle 0 失配，真桥 `0x12E412/0x12E674/0x12F15A=31/31/0`，`D858=0x1BC040→0x1BC100` 未选中 `0x1BC340`，D098=`000000`；P1 §一.1 仍 OPEN | [`README.md`](README.md)、[`r303_b_cmd32_payload_natural_writer.md`](results/analysis/r303_b_cmd32_payload_natural_writer.md) |

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 上传规范 | 两条硬性规定（2026-12-27 起强制）：① 每次上传必须同步更新 `README.md` 当前状态段；② 全仓禁止本地主机路径（客户机 `A:\` 与 `$HOME/d300work` 可移植变量豁免）。统一由 `check_upload_rules.py` 校验 | [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；`GATE_JOBS=1`/`GATE_INNER_JOBS=1` 向后兼容；12 核实测 `GATE_JOBS=12` **328 s**、`GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s** 均 71/71 全绿，较前 396 s 提速 23%、较串行 ~1642 s 约 5.4×） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：470 个探针文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `env_total=694`/`device_vars=320`/`undocumented_device=32`；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO；`probe_r147` 8 处 f-string 改为 Python 3.11 兼容写法，全仓 0 处 PEP 701 引号嵌套 | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/archive/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **456 篇已提交**（`results/analysis/*.md`，不含该目录 README 与 `round-index-*.md`）+ `screens/` 243 张 PNG + `artifacts/`（已跟踪 `r3_*`–`r303_*` 子目录系列，含本轮新增 `r303_*`） | [`results/analysis/README.md`](results/analysis/README.md) |
| 近期轮次（R299–R303） | **R303**（cmd0x32 3 字节窗口自然写入者 `0x12E412` 与写后回调链，9 PASS）、**R302**（cmd0x32 回调 D08F 置位/D873 bit4 锁存，9 PASS）、**R301**（B 侧 cmd0x31 生产者链/D09B bit7，11 PASS）、**R300**（cmd0x31↔cmd0x32 双边闭环与真桥零命中，9 PASS）、**R299**（选择器上游 c/d 与 `[0x41952]` 记录源，12 PASS）；报告与命令见 [`results/analysis/README.md`](results/analysis/README.md) | 既有模型组合/跳板反事实 |
| 更早轮次 | Round 2–232 逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)；R48–136 逐轮明细与旧「最近提交」长记录见 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)；R1–65 其余快照见 §五 | 归档 |

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

**断点总览（精简版，2026-12-31 / R268）**：原逐轮链表与关键取证摘要已原文迁至 [`docs/archive/known-issues-p1-chain-detail-r157-r264.md`](docs/archive/known-issues-p1-chain-detail-r157-r264.md)（含 R157–R264 每轮证据级别与下一动作）。

- **已闭合的中间门**：Task 1 内部 `0x81400` 多段等待经默认关 FRT latch 模型走完（R239），Task 1 为一次性引导任务并于 `0x813F6 ext_tsk` 退出（R241）；Task 4 由 `0x8C940` 以 `stacd=0x8803` 重启（R261）；Task 2 三条正常 `sta_tsk(2,0)` 通道与 UART0 `'G'`→`0x89B60` 解铃已定位（R243）；`cmd 0x0D` RX 帧契约/bit14→Task 2 桥与 `cmd 0x0E`/`0x1F` 会话重启环已解码（R257–R264）。
- **仍开放的主缺口**：A↔B 真实 IPC 与 A 侧启动链仍依赖外部触发源（见下方「当前可直接选点的 P1 子项」与 §一.2–§一.8），P1 仍 OPEN，不宣称自然打通。


**R266–R290 取证归档**：R266–R273 见 [`r266-r273`](docs/archive/known-issues-p1-chain-detail-r266-r273.md)；R274–R290 逐轮段分别见 [`r274`](docs/archive/known-issues-p1-chain-detail-r274.md)、[`r275`](docs/archive/known-issues-p1-chain-detail-r275.md)、[`r276`](docs/archive/known-issues-p1-chain-detail-r276.md)、[`r277`](docs/archive/known-issues-p1-chain-detail-r277.md)、[`r278`](docs/archive/known-issues-p1-chain-detail-r278.md)、[`r279`](docs/archive/known-issues-p1-chain-detail-r279.md)、[`r280`](docs/archive/known-issues-p1-chain-detail-r280.md)、[`r281`](docs/archive/known-issues-p1-chain-detail-r281.md)、[`r282`](docs/archive/known-issues-p1-chain-detail-r282.md)、[`r283`](docs/archive/known-issues-p1-chain-detail-r283.md)、[`r284`](docs/archive/known-issues-p1-chain-detail-r284.md)、[`r285`](docs/archive/known-issues-p1-chain-detail-r285.md)、[`r286`](docs/archive/known-issues-p1-chain-detail-r286.md)、[`r287`](docs/archive/known-issues-p1-chain-detail-r287.md)、[`r288`](docs/archive/known-issues-p1-chain-detail-r288.md)、[`r289`](docs/archive/known-issues-p1-chain-detail-r289.md)、[`r290`](docs/archive/known-issues-p1-chain-detail-r290.md)（原文逐字保留，仅改写相对链接）。当前活跃基线与下一步以本页 R291–R302 与下方子项为准。


**R303 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，9 PASS）**：承接 R302 留问“谁把 `[0x9F58D098]` 写入并驱动 bit7”，本轮闭合 B 侧 cmd0x32 3 字节窗口 `[0x9F58D098..D09A]` 自然写入者与写后回调链：① 主表项 `0x1BC340={0x9F58D098,3,0,0x12F15A}`；`0x12E412` 18 锚点、`0x12DFF0` 为全 B ROM 唯一直接调用；dir=0 分支 `0x12E434..0x12E45A` 从 `[D858]` 表项 buf/len/dir 把 `[0x9F58D87C]` 按 `min(entry.len,[DA80])` 逐字节拷入表项 buf（短帧留尾、超长截断、源缓冲不变）；D098 直接 `ldi` 14 条、raw BE 16（表项/辅助表 `0x1BC340/0x1CA9C8/0x218348`）/LE 0，D099/D09A 直接 ldi 与原始指针均 0；接收源 D87C 直接 `ldi` 4 条（`0x12E312/0x12E424/0x12FBE0/0x12FD10`）。② 协议主循环 `0x12DFAE→0x12DFF0 call 0x12E412 →0x12DFFE call 0x12E674`，`0x12E6E0 cmp #0,r10` 后 `0x12E6EA..0x12E6F0` 取 `entry+0xC` 并 `call r0`，对 cmd32 即 `0x12F15A`。③ Task 2 三处 `btsth #0x8` 判 D098 bit7，末段 `0x1203CE` 载 D098、`0x12043E btsth #0x4` 判 bit6：0→`0x120442 ldi 0x19EDB0; call r12` 无参，1→`0x12044C mov r8,r4; 0x12044E ldi 0x19ED26; 0x120454 call:d r12` 传 D098 指针。④ 纯模型 56 组 0 失配 + 6 反事实；O1 7 组 `n_in=0/1/2/3/4/7/255` 全 0 失配、停 `0x12E48A` 零 SVC；O2 RAM 伪表项 5 组证动态读 buf/len/dir 且长度非硬编码 3。⑤ 真桥（既有默认关模型组合+B tid7 跳板，零注入）`phase=spi/b_count=987/spi_xfers_n=603`，应答含 `0e03400000ae`、`mode=2`、`t7_state=0x100004`；B reglog `0x12E412/0x12E674/0x12F15A=31/31/0`，HMP `[D098..D09A]=000000/000000`、`[D87C]=01110000→40000030`、`[D858]=0x1BC040→0x1BC100`（未选中 `0x1BC340`）、`[D760..D76B]=000000000000000032000000`、`stw` D098 重叠仅 1 条 old=new=0；写者/派发活跃但 cmd32 槽未派发，故回调 0 且 D098 不变；P1 §一.1 仍 `[OPEN]`，下一步追 A 侧 cmd0x32 发送门控（`0x3F8CC`/`0x41A5E`/`0x81874`）真实桥零命中原因或 Task 2 D098 bit7=0 分支。见 [`r303_b_cmd32_payload_natural_writer.md`](results/analysis/r303_b_cmd32_payload_natural_writer.md)。
**R302 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，9 PASS）**：承接 R301 留问“谁把 `[0x9F58D08F]` 置 1”，本轮闭合 B 侧 cmd0x32 回调 `0x12F15A` 的 D08F 置位路径、`[0x9F58D873]` bit4 边沿锁存与 D08F 双边握手：① 全 B ROM `ldi:32 #0x9F58D08F` 19 条、raw BE 19/LE 0，仅两写点：`0x12F180 stb` 写 1（`0x12F178 ldi #1,r0`/`0x12F17A ldi D08F,r12`）与 `0x12ECF4 stb` 写 0（`0x12ECEC ldi #0,r0`/`0x12ECEE ldi D08F,r12`），其余 17 条均紧接 `ldub` 只读；邻接 D08C/D08D/D08E/D090/D091 原始指针不落 D08F。② 主表 `0x1BC340={0x9F58D098,3,0,0x12F15A}`，`0x12F15A` 原始 BE 指针仅 `0x1BC34C`/LE 0；25 锚点闭合：`0x12F15A` 比较 `D098 bit7`（`lsr #7`）与 `D873 bit4`（`lsl2 #0xB`/`lsr2 #0xF`），相等 `0x12F172 beq→0x12F19C` 只发 `set_flg(3,0x200000)`；rise 经 `0x12F180` 置 D08F=1 并 `0x12F196 borh #1,r7`（掩码 0x10）置 latch；fall 经 `0x12F184..0x12F18E` 发 `set_flg(1,0x10000)` 并 `0x12F19A bandh #0xE,r7`（掩码 0xEF）清 latch、保留 D08F；三路径末 `0x12F19C..0x12F1A8` 恒发 `set_flg(3,0x200000)` 且停 `0x12F1AA`。③ D873 11 条直接 ldi 站点中直接字节访问仅 bit3(`0x12E8E4`)/bit4(`0x12F15A`)/bit5(`0x12ED1A`)/bit6(`0x12E75A`)/bit7(`0x12E7D6`)，bit4 写点仅 `0x12F196`/`0x12F19A`，其余 6 条经 offset(r13=1/2/3) 访问 D874..D876。④ O1 `0x12F15A` 32 组（D098∈{00,7F,80,FF}×D873∈{00,0F,10,EF}×D08F∈{00,5A}）0 失配（equal/rise/fall=16/12/4）；O2 `0x12ECE2` 12 组（D09B∈{00,7F,80,FF}×D08F∈{00,5A,FF}）0 失配；P1 65536 组分布 32768/16384/16384 与生命周期序列、六组反事实非恒真。⑤ 真实 A+B 桥 D1–D3（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板、零注入）：`phase=spi/b_count=987/spi_xfers_n=603/error=None/settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=354/wall_after_boot=0.809s`）、`hijack tries=1/prev_state=0x100004`、`passive wall_s=25.009`（B reglog 未含 `0x17B15A`，不宣称观测 postwake 循环）；B reglog `0x12F15A/0x12F180/0x12ECF4=0/0/0`、A reglog `0x82632/0x81EB4/0x81874=0/0/0`；HMP settle/末态 B `[0x9F58D098]=00/00`、`[0x9F58D08F]=00/00`、`[0x9F58D873]=00/0xC4`（bit4=0/0）、`[0x9F58D09B]=00/00`，A `[0x41CA3]=00/00`、`[0x3F8CC]=00/00`、`[0x3F0EA]=00/30`、`[0x3F0EC]=00/00`；B `stw` 命中 D08F 重叠窗 1 条 `0x40384 addr=0x9F58D08C size=4 old=new=0`，D2 零回归（应答 `0e03400000ae`、B `40000040/mode=2/t7_state=0x100004/done=0`），D3 当前状态回灌 `edge=equal/D08F=0/latch=0` 与零命中一致。静态为直接 ldi/对齐 raw/25 指令锚点窗口，不排除计算跳转/寄存器间接/外部 DMA；当前窗口 D098=00、回调/写点全 0 命中，不宣称 cmd0x32 自然触发、D08F 自然置位或 A↔B IPC 自然打通；`[0x9F58D098]` bit7 上游仍开放，P1 §一.1 仍 `[OPEN]`。下一步：追 `[0x9F58D098]` 3 字节窗/bit7 自然写入者与 Task 2 `0x120170/0x120184` 消费语义，或 A 侧 `[0x41A5E]`/`0xAD16E`，或 §一.2/§一.3。见 [`r302_b_d08f_edge_latch_cmd32_cb.md`](results/analysis/r302_b_d08f_edge_latch_cmd32_cb.md)。
**R301 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，11 PASS）**：承接 R300 留问，本轮在 B 侧 Task 2 主体 `0x1200AC` 发现 `0x1200C4 ldi:32 #0x9F58D09B,r11` 寄存器别名并闭合 cmd0x31 生产者链：① 全 B ROM `ldi:32 #0x9F58D09B` 8 处（`0x1200C4/0x122450/0x12ECE2/0x138716/0x138882/0x1389FE/0x175318/0x196268`），后 7 处均为 `ldi r0`+`btsth #0x8,r0` 只读门；Task 2 仅 5 条 r11 指令（`0x1200C4/0x1201A0/0x1202C6/0x120322/0x120336`），bit7 唯一置位 `0x1202C6 borh #0x8,r11`、唯一清位 `0x120336 bandh #0x7,r11`（CGEN 掩码 `(7<<4)|0x0F=0x7F`，订正旧“清高半字节”）；raw BE 指针 10 处/LE 0；主表 idx49 `0x1BC330={0x9F58D09B,1,1,0x12ECE2}`、idx50 `0x1BC340={0x9F58D098,3,0,0x12F15A}`、辅助表 `0x1CA9B8..0x1CA9CC={0x31,0x9F58D09B,1,0x32,0x9F58D098,3}`。② 两处 slot 0x31 入队均在 `call:d r12` 延迟槽：路径 A `0x1202C6` 置 bit7→`clr_flg(3,0xFFBFFFFF)`→`0x1202D8 ldi r12=0x12E6F8`/`0x1202DE call:d`/`0x1202E0 ldi #0x31,r4`→`wai_flg(3,0x400000)` 停 `0x1202E2`；路径 B `0x120322 btsth #0x8,r11` bit7=1 经 `wai_sem/sig_sem(0x13)`→`0x120336` 清 bit7→同法 `0x120348..0x120350` 入队并停 `0x120352`，bit7=0 经 `0x120324 beq:d →0x1203AC` 等 flag3 bit21（延迟槽 `0x120326 ldi #0x13,r4`）；全 ROM `ldi #0x31,r4` 9 处仅这两处紧邻 `0x12E6F8` 调用，5 处 rel12 直调槽固定 5/7/7/0xB/0xB。③ dispatcher `0x12E1EC`（`0x12DFD0` 调用）按 `[0x9F58DA83]` 槽×16 索引 `0x1BC020`，表项地址写 `[0x9F58D858]`，dir==1 经 `0x12E28C` 将表项 buf `D09B` 读 1 字节写 `[0x9F58D97C]`（B 发送 staging，订正 R300 将 idx49 表述为“A→B 接收”的方向口径），并置 `DA82=0x31/DA81=1/D854=D97C/D850=0x9F58D87C`、末 `r4=1`；回调 `0x12ECE2` 仅 bit7=1 清 `[0x9F58D08F]=0`，随后恒发 `set_flg(3,0x400000)`。④ P1 置/清 bit7 256 值、低 7 位往返、dispatcher 恒等拷贝、callback 条件清 D08F+恒发事件、五组反事实非恒真；O1 路径 A v=00/15/7F→D09B 80/95/FF、`0x12E6F8` r4=0x31、队列记录 `9f58d5009f58d50000800000` 与 svc 序列 `(D1,3)→(CB,0x11)→(D0,3)→(C9,0x11)`；O2 路径 B bit7=1 三值 80/95/FF→00/15/7F 且入队，bit7=0 三值同 `0x1203AC` 零入队/零 svc；O3 dispatcher D97C=00/55/80/FF、D09B 不变、D858=0x1BC330、DA82=0x31、DA81=1、r4=1；O4 callback 12 组仅发一次 `set_flg(3,0x400000)` 且仅 bit7=1 的 6 组清 D08F；O1–O4 全 0 失配。⑤ 真实 A+B 桥 D1–D3（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板、零注入）：`phase=spi/b_count=987/spi_xfers_n=604/error=None/settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=355/wall_after_boot=0.809s`）、`hijack tries=1/prev_state=0x100004`、`passive wall_s=25.007`（本轮 B reglog 未含 `0x17B15A`，passive 跑满 `max_wait`，不宣称观测到 postwake 循环）；B reglog `0x1202C6/0x120322/0x120350=0/1/0`（`0x120322` 命中时 r4=3/r5=0xFFBFFFFF/r12=0x120302/r0=0），A reglog `0x82632/0x81EB4/0x81874=0/0/0`；HMP settle/末态 `[0x9F58D09B]=00/00`、`[0x9F58D08F]=00/00`、`[0x9F58D098..9C]=0000000000/0000000000`、A `[0x41CA3]=00/00`、`[0x3F8CC]=00/00`、`[0x3F0EA]=00/30`、`[0x3F0EC]=00/00`；A `stw [0x3F8CC]` 仅 `0x80518 old=new=0`，B `stw` 仅 `0x40384 addr=0x9F58D098 size=4 old=new=0`；D2 零回归：应答含 `0e03400000ae`、B `D44B..D44E=40000040/mode=2/t7_state=0x100004/done=0`；D3 当前 D09B bit7=0 与 `0x1202C6=0/0x120350=0/0x120322=1` 一致，五组反事实非恒真。静态为字面量/对齐 raw BE/rel12 窗口，不排除计算跳转/寄存器间接调用/外部 DMA；动态窗口到达 bit7 门但 bit7=0 跳过清位/入队，未触发生产者置位路径，不宣称自然发送或 A↔B IPC 自然打通；`[0x9F58D098]`/`[0x9F58D08F]` 上游未闭，P1 §一.1 仍 `[OPEN]`。下一步：追 `[0x9F58D098]`/`[0x9F58D08F]` 自然写者与 Task 2 进入条件，或 A 侧 `[0x41A5E]`/`0xAD16E`，或 §一.2/§一.3。见 [`r301_b_cmd31_producer_task2_chain.md`](results/analysis/r301_b_cmd31_producer_task2_chain.md)。
**R300 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，9 PASS）**：承接 R297–R299 与 cmd0x31 双向静态扫描，本轮闭合 A 侧 flag9 bit2/bit3 → `0x81EB4`/`0x81C52` → `0x81874` → cmd0x32 链并在真实 A+B 桥只读核对命中与字节值：① 命令表 cmd0x31 @`0xE6B54`=`(0x00011E05,ptr1=0x3FA94,ptr2=0x41CA3)`、cmd0x32 @`0xE6B60`=`(0x03001406,ptr1=0x3FA95,ptr2=0x41CA4)`；`[0x41CA3]` 直接 `ldi` 仅 `0x82632/0xA1F70`、对齐 BE 指针仅 `0xE6B5C`；`0x82632` 登记 `[0x3F15C]` 槽 k=5 仅 `0xAD16E`（`0x82650` 槽 k=6 仅 `0xAD176`）；`0x81EB4` 仅 `0x81B56/0x81B66` 两个 rel12 调用（延迟槽传 r8=1/2），`0x81B2A`←`0x81388`（Task1 `0x8133A`）、`0x81BF4`←`0x81B4A`、`0x81400`←`0x81360`（Task1 r8==0），`0x81874` 仅 `0x81C52/0x81EDC` 延迟调用（r4=1/0）；`0x81400` 链锚定 `0x81454 set_flg(9,0x04)`，`0x82632 btsth #0x8`（掩码 0x80）按 `[0x41CA3]` bit7 分流 `0x8263E` mask4 / `0x82646/4C` mask8（延迟槽 `0x8263A` 置 r4=9）。② P1 纯函数 256 值 128→4/128→8、`0x81EB4` 门 `[0x3F0EA]&0x0A==0` 发 `clr_flg(9,0xFFFFFFFB)` 且仅 arg=1 清 `[0x3F0EC]` bit7、5 组反事实非恒真；O1 真实 ROM `0x82632` 全 256 字节 0 失配（128 停 `0x82642` r4=9/r5=4、128 停 `0x8264C` r4=9/r5=8）；O2 `0x81EB4` 24 组（bits×arg×EC0）0 失配（12 组无 bit1/bit3 发调用并到 `0x81874` r4=0，其中 arg=1 的 6 组清 EC bit7）。③ 真实 A+B 桥 D1–D3（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板、零注入）：`phase=spi/b_count=987/spi_xfers_n=603/error=None/settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=356/wall_after_boot=0.809s`）、`hijack tries=1/prev_state=0x100004`、`passive wall_s=20.830`；A reglog `0x82632/0x81EB4/0x81874`=0/0/0，B reglog `0x12ECE2/0x12F15A/0x17B15A`=0/0/1；HMP settle/末态 `[0x41CA3]=00/00`、`[0x3F8CC]=00/00`、`[0x3F0EA]=00/30`、`[0x3F0EC]=00/00`、B `[0x9F58D09B]=00/00`、`[0x9F58D08F]=00/00`、`[0x9F58D098..9C]=0000000000/0000000000`；`stw [0x3F8CC]` 仅 `0x80518 old=new=0`、`stw [0x9F58D09B]` 仅 `0x40384 old=new=0`；D2 零回归：应答含 `0e03400000ae`、B `D44B..D44E=40000040/mode=2/t7_state=0x100004/done=0`；D3 两侧 cmd31 字节 00/00 bit7=0→模型 mask4、反事实 bit7=1→8，`0x81874` 0 命中与未见 `0x81EB4/0x81C52` 收敛一致。静态为字面量/对齐 raw/直接 rel12 窗口，不排除计算跳转/外部 DMA；动态仅当前默认关模型组合+跳板只读窗口，两侧字节 0 且分发/回调 0 命中不宣称自然发送或 A↔B IPC 自然打通；P1 §一.1 仍 `[OPEN]`。下一步：追 B 侧谁发送 cmd0x31/`[0x9F58D09B]` 接收路径与 A 侧 `0xAD16E` 上游/`[0x41A5E]` 自然索引，或 §一.2/§一.3。见 [`r300_cmd31_flag9_cmd32_bridge_closure.md`](results/analysis/r300_cmd31_flag9_cmd32_bridge_closure.md)。
**R299 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，12 PASS）**：承接 R298 下一步，本轮闭合 A 侧分派选择器上游 `[0x41A5C]`（c）/`[0x41A5D]`（d）写者链与 `[0x41952]` 记录源：① 直接 `ldi` 引用精确：c=5（`0xACD74/0xACD7E/0xACDC2/0xACE8C/0xACEB8`）、d=2（`0xACE60/0xACEB0`）、保存位 `[0x41A5F]`=5（`0xACB68/0xACCA0/0xACD84/0xACDC6/0xAD530`）、计数 `[0x41A64]`=4（`0xACD90/0xACDA0/0xACDCA/0xAD436`）、记录基址 `[0x41952]`=4（`0x88712/0x89A28/0xACE86/0xAD2A8`）、+2 源 `[0x41954]`=1（`0xAD09E`）、回调槽 `[0x3F078]`=2（`0x80DBA/0xAD5EA`），LE/BE raw 指针 0；c 仅 3 个函数内写点 `0xACDE0`（`0xACDC0` 前段回灌保存位）、`0xACDE4`（清 0）、`0xACE1C`（位图兜底写 index），d 唯一写点 `0xACE90`（`0xACE4A` 尾部写 `[0x41952]`），保存位仅 `0xACCA4` 清 0 / `0xACD88` 保存 c；`0xACC66/0xACC70/0xACC76` 分别直接 call `0xACDC0/0xACE4A/0xACEAC`，无 `ldi`/raw 指针旁路。② 记录基址 `[0x41952]` 唯一写点 `0xAD2B0 stb r0,r4`（`0xAD28E` 内 `[r13+r0]<-r4`，`r13=0x41952`，`r0=[0x4184A]`，`r4=0xAD662` 返回值）；`0xAD5EA` 仅 r4==1 时把 `0xAD28E` 登记到 `[0x3F078]`（否则 `0xAD64A` 清 0），唯一读者 `0x80DBA` 经 `0x80DC8 call r0` 间接调用；`0x88712/0x89A28/0xACE86/0xAD09E` 仅消费（`[0x41954]` 经 `0xAD09E` 传给 `0xAD700` 作只读源拷贝）；启动清零 `0x80518` 6732 字覆盖对齐字 `0x41950` 与 `0x41A5C`。③ 真实 ROM 零桩 Oracle：O1 `0xACDC0` 前段 4×3 组（`a64>0&&a5f!=0` 唯一 `0xACDE0` 写 a5f，否则 `0xACDE4` 清 0，`[0x4184E]=c`）；O2 位图兜底 6 组（`0x3F8C6+byte` bit 索引 `byte*8+bit` 经 `0xACDE4` 清 0 再由 `0xACE1C` 写 c，清位反事实回落 0）；O3 `0xACE4A` 尾部 7 组（`0xACE90` 恒写 `[0x41952]` 原值，仅 `c==0&&d==0` 经 `0xACEA2` 置 `[0x41A56]|=0x0A`）；O4 `0xAD28E` idx 0/1/2/7 精确写单字节到 `0x41952/53/54/59` 且邻接哨兵不变；P1 纯模型 `c=(a64>0&&a5f!=0)?a5f:(bitmap?idx:0)`、`d=rec[0]`、`c==d==0` 置 flag 的四组反事实非恒真；全部 0 失配。④ 真桥 D1–D3（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，零注入）：桥 `phase=spi/b_count=987/spi_xfers_n=603/error=None/settle.ok=true`；`stw [0x41A5B..0x41A5F]` 266 行 PC 全在静态写点集（含首两行 `0x80518` 写对齐字 `0x41A58/0x41A5C` 与动态补证 `0xACC4C→[0x41A5B]=0`、`0xACC4E→[0x41A5E]=0`、`0xACEE0→[0x41A5B]=2`、`0xACEEA→[0x41A5B]=1`），c 仅 `{0xACDE0,0xACDE4,0xACE1C}`、d 仅 `{0xACE90}`、保存位仅 `{0xACCA4,0xACD88}`；36 次 `0xACE90` 写 d 全部等于最近 `0xAD2B0(r0=0)` 的 r4（36 次 rec0 写入、r4 去重 48、d 取 12 个不同值，裸 fr_emu 的 r4=0 不能外推），2 次 `0xACDE0` 全部等于最近 `0xACD88` 保存值，位图 `0xACE1C` 写 c 21 次；reglog `0xACDC0/0xACE4A/0xAD2B0`=36/36/611；HMP settle `[0x41A5B..F]=0102000202`、`[0x41952..57]=000100000000`，末态 `010E000E00`/全 0；D2 标准应答 `0e03400000ae`、B `40000040`/`mode=2`/`t7_state=0x100004`/`done=0`/`0x17B15A` 唤醒；D3 末态 d=0==rec[0] 与 `(state=1,idx=0x0E)` 一致，反事实改记录 0x25 得 `(state=2,idx=0x25)`。静态为字面量/相邻基址窗口，不证明外部/DMA/未触发间接写者不可写，动态仅当前模型组合+跳板只读窗；P1 §一.1 仍 `[OPEN]`。下一步：追 `[0x4184A]` 记录索引、`[0xAD662]` 字节源、`[0x3F078]` 注册上游，或转 §一.2/§一.3。见 [`r299_a_selector_cd_upstream_closure.md`](results/analysis/r299_a_selector_cd_upstream_closure.md)。
**R298 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，10 PASS）**：承接 R223/R230 遗留“追 `[0x41A5E]` 的自然写者与 `0xACC9C` 上游请求来源”，本轮闭合选择器字节的直接写者/清除/消费闭包并订正 R223 初值口径：① A ROM 直接 `ldi #0x41A5E` 精确 11 条：`0xA4574/0xA4580/0xA459E/0xA45AA/0xA45B6`（`0x3F8CB/CC` 位图消费者）、`0xACC3E`（初始化）、`0xACEB4`（选择器 `0xACEAC`）、`0xACF04/0xAD032/0xAD112/0xAD72A`（帧/任务分派消费者；`0xAD112` 经 `idx*12` 查 `[0xE6908+3]` 得 k，再经 `[0x3F15C+k*4]` 间接调用；k=7/8/9 索引集合复核仍为 `7:[13,214,215]`、`8:[14,115,120,216,217]`、`9:[31,159,218,219]`）；4 字节 LE/BE raw 指针均 0。② 4 个直接写点全为单字节 `stb`：`0xACC4E`（`0xACC32` 初始化写 0 并同步清 `[0x41A5B]`，不触 `[0x41A5F]`）、`0xACED8`（`0xACEAC` state=0 写 0 并 `[0x41A56]|=0x0A`）、`0xACEE6`（state=2 的 `bra:d` 延迟槽，拷贝 `d=[0x41A5D]` 到 `[0x41A5E]`）、`0xACEEE`（state=1 拷贝 `c=[0x41A5C]`）；19 个读点全为 `ldub`（5 个位图消费者 + `0xACEF2` 6 读含 `idx==0x20` 特判 + `0xAD030` 5 读含 `idx==0x1F` 判断 + `0xAD112` 分派器 + `0xAD726` 2 读含 `idx==0x1A/0x1B→call 0x81302`）；相邻字段 `0x41A5B..0x41A63` 的 26 条直接引用、13 个邻接 store 站点只写各自字节（`0x41A5C` 无直接 store，`0x41A5D` 仅 `0xACE90` 从 `[0x41952]` 写入），无基址别名落 `0x41A5E`。③ 全部 256×256=`65536` 组真实 ROM 零桩 Oracle `0xACEAC..0xACEF0` 0 失配，精确语义：`c!=0→[0x41A5B]=1, [0x41A5E]=c`（65280 组）；`c==0 且 1<=d<=0x4F→state=2, idx=d`（79 组）；`c==0 且 (d==0 或 d>=0x50)→state=0, idx=0, flag|=0x0A`（177 组）；附加 `flag0=0x01/0xF0` 8 组验证既有位保留。O1 启动写点 `0xACC3E..0xACC4E` 6 步：`[0x41A5B] 0xA5→0`、`[0x41A5E] 0xA4→0`、`[0x41A5F]=0xA7` 保持；O2 启动清零循环 `0x80506..0x80520` 精确 6732 次 `st`（33665 步，首 `0x3F000` 末 `0x4592C`），第 2712 次（1-based，0-based 2711）写对齐字 `0x41A5C` 把含 `[0x41A5E]` 的 4 字节清 0，界外哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持。④ 订正 R223：A ROM 文件长 524290=`0x80002`，`0x41A5E < A_BASE(0x80000)`，R223 的 `data[0x41A5E-0x80000]` 是负下标（-255394），Python 回卷到文件偏移 `0x41A60`（字节恰 `0xA6`），不是目标 RAM 初值；真实初值由启动清零与 `0xACC4E` 决定。⑤ 真实 A+B 桥 D1–D3（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，零注入）：桥 `phase=spi`/`spi_xfers_n=405`/`error=None`/`settle.ok=true`；`stw [0x41A5E]` 共 49 行，PC 分布 `{0x80518:1, 0xACC4E:24, 0xACEE6:11, 0xACEEE:13}` 无集合外 PC，首行 `0x80518` 写对齐字 `0x41A5C` old=new=0，其后严格交替 24 轮 `0xACC4E` 清 0 ↔ `0xACEE6`（d∈[1,0x4F]）/`0xACEEE`（c≠0）写索引且 old 连续；reglog `0xACC32/0xACEAC/0xAD112`=24/24/22；HMP settle `[0x41A5B..0x41A5F]=01 02 00 02 02`、末态 `01 0E 00 0E 00`（均 state=1、c=2→0x0E、d=0、idx 跟随 c；两时刻 `[0x41952]=0x00`）；D2 零回归：应答含 `0e03400000ae`、B `40000040`/`mode=2`/`t7_state=0x100004`/`done=0`/`0x17B15A` 唤醒 1 次；D3 末态 c=0x0E,d=0 回灌纯模型得 `(state=1,idx=0x0E)` 与 HMP 一致，反事实清 c 得 `(state=0,idx=0)` 非恒真。静态为直线字面量/邻接基址窗口，不证明外部 DMA/未触发间接写者不可写；动态窗 `0xACED8`（state=0）0 次，且 D1–D3 依赖既有默认关模型组合与跳板而非无模型默认自然打通；P1 §一.1 仍 `[OPEN]`。下一步：追 `[0x41A5C]`（c）与 `[0x41A5D]`（d）上游（`[0x41952]` 来自何处）、`[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游，或转 §一.2/§一.3。见 [`r298_a_selector_41a5e_writer_closure.md`](results/analysis/r298_a_selector_41a5e_writer_closure.md)。
**R297 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，11 PASS）**：承接 R253 的 `0x3F8CC/0x3F8CD/0x3F8CF` 12 s 窗只有启动清零、无生产记录，以及 R3 位图转储的掩码/PC 归类错误，本轮闭合 A 侧 cmd 0x32 命令位（位号 50，`[0x3F8CC]` bit2）的生产者/清除/调用闭包与真实 ROM Oracle、真桥只读基线：① A ROM 直接 `ldi #0x3F8CC` 精确 10 条，全部后接位测试或位操作，无直接 `st/stb/sth`；按真实 FR 语义分类：`0x81C3A/0xA1430 btstl #4` 测试 bit2=cmd0x32，**唯一置位点 `0xA14CC borl #4`**；`0xA14DA btsth #1`/`0xA1562 borh #1` 是 bit4=cmd0x34（不是 cmd0x30），`0xA2002 bandh #0xB`/`0xA203E/0xA2084 borh #4` 是 bit6=cmd0x36（不是 cmd0x32），`0xA459A/0xA45D0 borl #1` 是 bit0=cmd0x30；同时订正 R3 转储把参照 PC 记成 ldi 站点而非 ldi+4 位操作 PC。② 条件入队函数 `0xA142C..0xA14D4`：入口 `0xA1430 btstl #4` 若 bit2 已置位则 `bne→0xA14D4 ret` 不改签名；否则合并 3 字节签名 `[0x3FA95..97]`（`[0x3FA95]` 保留 bits4..1，bit7=源 `[0x3F0EA]` bit6、bit6=`[0x3FF80]` bit0、bit5=`[0x3F0EB]` bit7、bit0=`[0x3F0EC]` bit7；`[0x3FF68]/[0x3FF69]` 拷入后两字节），`0xA1494 cmp #0,r4`：`r4!=0` 直跳 `0xA14C8`；`r4==0` 逐字节比较 `[0x41CA4..A6]`，任一不等在 `0xA14C8/0xA14CC` 置 bit2 并经 `0xA14CE/0xA14D2` 同步置 `[0x3F252]` bit2，随后 `ret`；全等且 r4==0 不置位。③ 调用闭包：全 ROM 仅 `0x818A2 ldi:20 #0xA142C,r12` 一个字面量调用点（无 4B 大/小端 raw 指针、无直接分支目标），`0x818A6 call:d r12` 延迟槽 `0x818A8 ldi:8 #1,r4` 恒传 `r4=1`；同一函数 `0x81874` 内 `0x81892..0x818A0` 按 `r8&1` 经 `0x8189C borh #4`/`0x818A0 bandh #0xB` 置/清 `[0x3F0EA]` bit6 后调用；`0x81874` 无字面量/raw 指针引用且不在 A 任务表 12 项入口（`0x8133A/0x89632/0x8B264/0x8C486/0xA62FE/0xA6A30/0xA9A4E/0xACC32/0xAD74E/0xBFAE6/0xDB386/0xE3094`），静态不排除运行期计算跳转，动态窗 0 命中。④ 基址 `ldi #0x3F8C6` 精确 17 站点；唯一可触及字节 +6 的写入函数 `0xACFC4..0xACFE8` 以 `r0=0x3F8C6+(r4>>3)`、`r5=~(1<<(r4&7))`、`andb r5,r0` 纯清除且 `r4==0` 直接返回；其余站点只落 +0/+1/+7，无 +6 置位路径。⑤ 真实 ROM 零桩 Oracle 与纯函数：P1 1536 组（四类操作各改变 128 值）0 失配且反事实证明高半字节掩码不是低半字节位号；O1 `0xA142C` 197 组（bit2=1 的 5 组提前返回不改签名；r4=1 且 bit2=0 的 128 组全部置位；r4=0 的 16 源位×4 参比变体=64 组仅失配置位）0 失配；O2 逐站点真实位操作 112 组（`0xA14CC→0x04`/`0xA1562→0x10`/`0xA203E/0xA2084→0x40`/`0xA459A/0xA45D0→0x01`/`0xA2002(FF)→0xBF`）0 失配，且反事实 `0xA203A/0xA2080` 两步实际写 0x40（cmd0x36）非 R3 所记 0x04；O3 启动清零 6732 次 `st`（首 `0x3F000` 末 `0x4592C`）、第 563 次覆盖 `0x3F8CC` 写 0、哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持；O4 `0xACFC4` 80 组（idx=0 不写，1..79 只清对应位，idx=0x32 时 0xFF→0xFB）0 失配。⑥ 真实 A+B 双进程桥 D1–D3（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，零注入）：桥 `phase=spi`/`b_count=785`/`spi_xfers_n=405`/`error=None`/`settle.ok=true`；`stw [0x3F8CC]` 仅 1 行 `PC=0x80518 addr=0x3F8CC size=4 old=0 new=0`，reglog `0xA14CC/0xA142C/0x81874` 命中 0/0/0；HMP settle 与末态 `[0x3F8CC]=0x00`（同窗口其它位图字节可含在途命令位）、`[0x3F252]` bit2=0；D2 零回归：应答含 `0e03400000ae`、B `D44B..D44E=40000040`/`mode=2`/`t7_state=0x100004`/`done=0`、`0x17B15A` 唤醒 1 次；D3 末态回灌 `set_cmd32(00)=0x04`、`clr_cmd32(04)=0x00` 非恒真。静态不证明外部/DMA/未触发路径不可写，`0x81874` 仅证当前模型组合 12 s 窗 0 命中；D1–D3 依赖既有默认关模型组合与跳板，非无模型默认自然打通；P1 §一.1 仍 `[OPEN]`。下一步：继续追 `[0x41A5E]` 选择器自然索引、`[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游，或转 §一.2/§一.3。见 [`r297_a_cmd32_bitmap_producer_closure.md`](results/analysis/r297_a_cmd32_bitmap_producer_closure.md)。
**R295 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，9 PASS）**：承接 R294 自然末态 `0x30`（bit6/bit7=0/0），本轮闭合 `[0x3F0EA]` 高两位写者/读门全集与自然零值：① 同页 `0x3F000..0x3F0FF` 426 起点/62 站点 = 19 位写者 + 43 位测试，无 full-byte store/load；bit6 置位仅 `0x8189C`（`borh #4,r0`，掩码 `0x40`）、清位仅 `0x818A0`（`bandh #0xb,r0`，掩码 `0xBF`）；bit7 置位仅 `0x81AD4/0x82374`（`borh #8` 对应 bit7）、清位仅 `0x81F44/0x81FF0`（`bandh #7`，掩码 `0x7F`）；bit6 测试仅 `0xA143C`，bit7 测试 6 处 `0x8BEBA/0x9F9F0/0xA48F2/0xA73A8/0xA7716/0xA8A2A`，其余 13 位写者不触 bit6/7。② `0x81892..0x818A0` 按 `r8&1` 分支置/清 bit6 后调 `0xA142C`；`0xA1434..0xA1446` 按 bit6 置/清 `[0x3FA95]` bit7；`0x81AD4` 经 `0x81A98` 测 `[0x45571]` bit7、`0x81AC6` 置位后写目标，`0x82374` 经 `0x82372` 写 `[0x3F0EB]` 后置 bit7，`0x81F44/0x81FF0` 直接 `bandh #7`。③ O1 启动清零 `0x80518` 写 6732 字（33665 步）覆盖字 `0x3F0E8` 索引 58，目标与整字归 0、哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持；O2 `0x81892` 条件门 512 组（`gate=1→v|0x40`、`gate=0→v&0xBF`）+ 六写者各 256 单步共 2048 组 0 失配；O3 bit6 读门 512 组（两种初值 `0x55/0xD5`，实际变化 256 组）+ bit7 六读门各 256 组（各分两支 128/128 且不改内存）共 2048 组 0 失配；P1 1024 单步各 128 改变 + 512 gate 中 256 改变、保留 bits0..5，自然 `0x30` 高两位 0，反事实 `set6=0x70`/`set7=0xB0`/双置 `0xF0`/`clr6(0xF0)=0xB0`/`clr7(0xF0)=0x70` 非恒真。④ 真桥 D1 `phase=spi`/`b_count=785`/`spi_xfers_n=405`/`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=356/wall_after_boot=0.808s`），hijack tries=1/prev_state=0x100004，passive wall 12.892 s；`stw [0x3F0EA]` 精确 5 行 `0x80518→0x8257E→0x825C6→0x825E0→0x82600`，全部 old/new 高两位 `0xC0` 为 0，HMP settle/末态 `[0x3F0EA]=0x00/0x30`、字 `0x3F0E8=0x00710068/0x00B03063`，reglog `0x8189C/0x81AD4/0x82374` 0/0/0；D2 零回归：应答含 `0e03400000ae`，B `D44B..D44E=40000040`/`mode=2`/`t7_state=0x100004`/`done=0`/`0x17B15A` 唤醒 1 次；D3 末态 `0x30` 回灌 set6=0x70/set7=0xB0/双置=0xF0，clr6/clr7 保持 0x30，非恒真。P1 §1 仍 `[OPEN]`。下一步：`[0x41A5E]` 选择器自然索引、`[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游与 §一.2/§一.3。见 [`r295_3f0ea_bit67_writers.md`](results/analysis/r295_3f0ea_bit67_writers.md)。
**R294 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，9 PASS）**：承接 R293 自然末态 `0x30` 与任务主线「`[0x3F0EA]` bit4/bit5 双边握手」，本轮闭合两个握手位的唯一置位点、互测点、无清位点、handler 表注册/分派链、真实 ROM Oracle、纯函数顺序模型与真桥 5 行自然写入序列：① 同页 `0x3F000..0x3F0FF` 426 起点/62 站点 = 19 位写者 + 43 位测试，无 full-byte store/load；bit4 置位仅 `0x825E0`（`borh #0x1,r4`，掩码 `0x10`），bit5 置位仅 `0x82600`（`borh #0x2,r4`，掩码 `0x20`），二者均无任何清位写者；bit4 位测试仅 `0x8260A btsth #0x1,r4`，bit5 位测试仅 `0x825EA btsth #0x2,r4`，其余 17 个位写者均不触及 bit4/bit5。② `0xAD144..0xAD16C` 在 `[0x3F15C]` 依次登记 `0x82572(idx4)/0x825DC(idx8)/0x825FC(idx12)/0x8261C(idx16)`；`0xAD112..0xAD13E` 以 `[0x41A5E]`×12 取 `0xE6908+3` 索引查 `[0x3F15C+idx*4]` 并 `call r0`。③ 门片 `0x825DC` 置 bit4 并清零 `[0x3F164]`，`0x825EA` 测对端 bit5：未置位经 `0x825EC` 返回 `0x825FA`，已置位经 `0x825EE..0x825F8` 以 `r4=9,r5=0x1000` 发 `int #0x40`；`0x825FC` 置 bit5 并清零 `[0x3F168]`，`0x8260A` 测对端 bit4：已置位经 `0x82618 int #0x40` 否则 `0x8261A ret`。④ O1 启动清零 `0x80518` 写 6732 字（33665 步）覆盖字 `0x3F0E8` 索引 58，目标与整字归 0（bit4/bit5=0/0），哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持；O2 真实 ROM 零桩握手 512 组（H4/H5 各 256 字节）：H4 恒得 `v|0x10`、仅输入 bit5=1（128 组）命中 `0x825F8`；H5 恒得 `v|0x20`、仅输入 bit4=1（128 组）命中 `0x82618`，命中向量均为 `(r4=9,r5=0x1000)`，`[0x3F164]`/`[0x3F168]` 恒清零，0 失配。⑤ P1 纯函数 `set4(v)=v|0x10`、`set5(v)=v|0x20`、`sig4(v)=bool(v&0x20)`、`sig5(v)=bool(v&0x10)`：512 单步中 bit4/bit5 各 128 组改变；1024 组顺序组合（45/54 两序×256）均汇合 `v|0x30`，第二步 512 次互测全部成功，第一步仅对端已置位才成功；清零态 45 序 `00→10(sig=False)→30(sig=True)`、54 序 `00→20(sig=False)→30(sig=True)`，`0x30` 下再置位幂等，非恒真。⑥ 真桥 D1 `phase=spi`/`b_count=785`/`spi_xfers_n=405`/`error=None`/`settle.ok=true`，`stw [0x3F0EA]` 精确 5 行顺序 `0x80518→0x8257E→0x825C6→0x825E0→0x82600`（old/new `00→00/00→00/00→00/00→10/10→30`，自然双边握手完成），HMP settle/末态 `[0x3F0EA]=0x00/0x30`、字 `0x3F0E8=0x00710068/0x00B03063`，reglog `0x825DC/0x825EA/0x8260A` 各命中 1 次且测试点 `r4=0x3F0EA`，严格只读；D2 零回归：应答含 `0e03400000ae`，B `D44B..D44E=40000040`/`mode=2`/`t7_state=0x100004`/`done=0`/`0x17B15A` 唤醒 1 次；D3 从清零态重放 45/54 两序汇合 `0x30`，置位方向与互测先后相反非恒真。P1 §1 仍 `[OPEN]`。下一步：`[0x3F0EA]` bit6/bit7、`[0x41A5E]` 选择器自然索引来源，以及 `[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游与 §一.2/§一.3。见 [`r294_3f0ea_bit45_handshake.md`](results/analysis/r294_3f0ea_bit45_handshake.md)。

**R293 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，10 PASS）**：承接 R292 下一步保留的 `[0x3F0EA]` bit1 writer1 下游门，本轮闭合该字节同页别名/全 bit1 写者、setter/clear 门与自然值：① A ROM `#0x3F0EA` 直接引用 52 条全为 `ldi:20 #0x3F0EA,rX`，同页 `0x3F000..0x3F0FF` 常量起点 426 条，大端/小端 raw 4 字节指针均 0；同函数常量传播得 62 有效访问站点 = 19 位写者 + 43 位测试，无 full-byte store/load；bit1 置位仅 `0x81BC6/0x822F8`（均 `borl #0x2,r0`），清位仅 `0x8257E`（`bandl #0xd,r8`，掩码 `0xFD`）；bit1 位测试 21 处 `0x81604/0x81626/0x816DA/0x81C0E/0x81CF6/0x81E40/0x81EBE/0x8B560/0x8C87E/0x8F19E/0x8F1D8/0x8F340/0x92F06/0x93D64/0x93FAC/0x9882C/0x9AE46/0x9BCDA/0xA15C4/0xA61F0/0xADF80`，其余 16 个位写者不触 bit1、另 22 个测试不测 bit1。② setter1 门片 `0x81BB8..0x81BC6` 以 `[r14-4]` bit4 为条件（`ld #-4,r0`/`ldi:8 #0x10,r1`/`and`/`cmp`/`bne cc=3,*8`），bit4=1 时经 `0x81BC2 ldi:20 #0x3F0EA,r0` + `0x81BC6 borl #0x2,r0` 置位，bit4=0 跳过保持原值；setter2 `0x822F2..0x822F8` 为 task 入口相关回调（`0x81510 ldi #0x822F2,r6` 注册），无条件 `|2`；writer1 读门 `0xADF7C..0xADF80` 直接测 bit1。③ 真实 ROM 零桩 Oracle O1 启动清零 `0x80518` 写 `[0x3F000,0x4592C]` 6732 字（33665 步），覆盖字 `0x3F0E8` 索引 58、目标与整字归 0、区外哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持；O2 setter1 门 512 组（仅 bit4=1 的 256 组置位、bit4=0 保持）+ setter2 256 组（恒 `v|2`）共 768 组 0 失配；O3 唯一清位点 256 组恒 `v&0xFD` 且 bit1=0，0 失配；P1 纯函数 1024 组合中 384 组改变 bit1、结果互异，反事实 `gate=0` 不置位、`gate=1`/setter2 置位、clear 后仅 `gate=1`/setter2 可再置位，非恒真。④ 真桥 D1 `phase=spi`/`b_count=785`/`spi_xfers_n=405`/`error=None`/`settle.ok=true`，`stw [0x3F0EA]` 仅 5 行（PC `{0x80518,0x8257E,0x825C6,0x825E0,0x82600}`：启动清零 + 清 bit1 + 三个不触 bit1 写者），末行 bit1=0，HMP settle/末态 `[0x3F0EA]=0x00/0x30`、字 `0x3F0E8=0x00710068/0x00B03063`，reglog `0x81BC6/0x822F8/0xADF80` 0/0/0，严格只读；D2 零回归：应答含 `0e03400000ae`，B `D44B..D44E=40000040`/`mode=2`/`t7_state=0x100004`/`done=0`/`0x17B15A` 唤醒 1 次；D3 末态 `0x30` 回灌：`gate=0` 保持 `0x30`、`gate=1`/setter2 得 `0x32`、clear 得 `0x30`，置位/清位 bit1 相反，非恒真。P1 §1 仍 `[OPEN]`。下一步：保留 `[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游及 §一.2/§一.3。见 [`r293_3f0ea_bit1_writer_chain.md`](results/analysis/r293_3f0ea_bit1_writer_chain.md)。

**R292 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，10 PASS）**：承接 R291 下一步「`[0x40042]` bit1 主树首门」，本轮闭合该位写者/测试/读取全集、置位门与自然零值：① A ROM `#0x40042` 直接引用 36 条全为 `ldi #0x40042,rX`，无对齐 raw 4B 指针（大端 0、小端仅未对齐数据巧合 `0xE3E3D`）；同函数常量传播得 183 站点 = 73 位写者 + 105 位测试 + 5 读取、无 full-byte store；bit1 置位仅 `0x82FF0/0x831E2`（`borl #0x2`），清位 8 处（`0x82696/0x83558 bandl #0x1`、`0x82FF4/0x831E6/0x83D26/0x84962/0x84FCE/0x86DC0 bandl #0xd`），位测试 31 处（含 `0x83204 btstl #0x2` 主树门），读取 5 处 `0x8274A/0x83A62/0x9814C/0x9DDBE/0xA7514`，其余 63 位写者不触及 bit1。② 两处置位门 F1 `0x82F2E..0x82FF4`/F2 `0x83004..0x831E6` 均先 `btstl #2` 测 `[0x455D4]` bit1、再 `btsth #8` 测 `[0x40042]` bit7，仅双 1 在 `0x82FF0/0x831E2` 置 bit1，其余情况（含 D4 bit1=0 或 bit7=0）均 `bandl #0xd` 清 bit1。③ O1 启动清零 `0x80518` 写 6732 字（33665 步，首 `0x3F000` 末 `0x4592C`），覆盖字 `0x40040` 索引 1040，目标归 0、哨兵 `0x3EFFC=0x11` 保持；O2 两门片各 `D4 bit1×256` 共 1024 组：仅双 1 的 256 组置位、其余 768 组清位，0 失配；O3 八清位点各 256 共 2048 组：`bandl #0xd→v&0xFD`、`bandl #0x1→v&0xF1`，bit1 恒 0，0 失配；P1 纯函数 512 组中 256 组改变 bit1、结果互异，自然 `d4=0` 保持 `0x01/0x00`，反事实 `d4=1,v=0x81→0x83`/`0x03→0x01`、`d4=0,v=0x03→0x01` 非恒真。④ 真桥 D1 `phase=spi`/`b_count=783`/`spi_xfers_n=405`/`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=357`），`stw [0x40042]` 593 行 PC 全 ∈ 静态 183 站点 + 启动 `0x80518`（11 唯一 PC）且 old/new bit1 全 0，reglog `0x82FF0/0x831E2/0x83204` 0/0/99，A HMP settle/末态 `[0x40042]=0x00/0x01`、`[0x455D4..0x455D5]=0000/0000`；D2 零回归：应答含 `0e03400000ae`，B `D44B..D44E=40000040`/`mode=2`/`t7_state=0x100004`/`done=0`/`0x17B15A` 唤醒 1 次；D3 末态 `0x01/0x00` 回灌自然保持，反事实按 `d4` 置/清非恒真。P1 §1 仍 `[OPEN]`。下一步：保留 `[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游及 §一.2/§一.3。见 [`r292_40042_bit1_writer_chain.md`](results/analysis/r292_40042_bit1_writer_chain.md)。

**R291 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，12 PASS）**：承接 R280/R282/R283 下一步「`0x80F8A` 向量 IRQ（A vec 0x30）自然源」，本轮闭合向量身份、ICR/pending 初始化、槽 `[0x3F0A0]`/`[0x3F0A4]` 生命周期、启动清零/stub/回调 Oracle、QEMU IRQ 请求源审计与真桥只读：① A 侧 `TBR=0xFFC00`，`vctadr=0xFFF3C` 4B 大端字 `0x00080F8A`；`0x80F8A` 无 `ldi` 直引、raw 4B 指针仅向量槽一处（小端 0）；stub `0x80F94/0x80F98` 装载槽 0/槽 4，`0x80F9C..0x80FBA` 与 `0x80FC0..0x80FDE` 分别检查 `[0x154]`/`[0x155]` bits0/1，仅在 pending&enable 同时置位时以 `bandl #0xE`/`bandl #0xD` 清 `[0x154]` 对应位并间接 call 槽值（0 则回退 `0x81336`），`0x80FEE reti`。② ICR `[0x460]=0x1A`（vec 0x30 level 26）仅 `0x802DA..0x802E0` 与 `0xF82F0..0xF82F6` 两处同型初始化；启动块 `0x8035C..0x80368`/`0xF8372..0xF837E` 清零 `[0x154]`/`[0x155]`，直接 `ldi` 引用分别 7/10 处。③ `[0x3F0A0]` 仅 stub `0x80F94` 一处 `ldi` 读、无 raw 指针、无写者→自然恒 0；`[0x3F0A4]` 6 处 `ldi`（stub + Task6 五处）无 raw 指针，5 清零点 `0xA6B7A/0xA7E72/0xA8AC6/0xA9186/0xA96B0` 写 0，唯一安装点 `0xA8B40` 写 `0xA986E`（`ldi #0xA986E` 仅 `0xA8B3C`），均位于 Task6 `[0xA6A30,0xA9A4E)` 且受 `0xA8AA8`（`[0x3F81C]` bit1）/`0xA8AB0`（`[0x3F411]` bit3）门控。④ 真实 ROM Oracle：O1 启动清零 `0x80518` 写 `[0x3F000,0x4592C]` 6732 字（33665 步），覆盖槽 0/槽 4 索引 40/41，两槽归 0、哨兵 `0x3EFFC=0x11` 保持；O2 stub 5 组（自然 0 调用、bit0 空槽回退 `0x81336`、bit1 调 `0xA986E`、双槽依次调用、`[0x155]=0` 反事实不清不调）0 失配；O3 回调 `0xA986E` 512 组（bit1=0 原样返回；bit1=1 置 `[0x3F81D]` bit0、`[0x3F81C]` bit4、`[0x3F829]` bit3）0 失配。⑤ S5 全 `qemu-fr/**/*.c` 去注释后 35 个 `fr_request_irq` 调用，25 条默认向量域（含 CF ch0/1→0x3C/0x3D、EXTINT→0x10..0x17、诊断 helper 默认关闭）均不含 0x30、0 处字面量 0x30；当前桥环境无 `*_VEC` 覆盖到 0x30。⑥ P1 纯函数 64 组合中 28 组改 pending 并调用（回退至少一次 15 组、回调至少一次 8 组、结果 64 组互异），自然 0/0/空槽 0 调用，反事实双 pending+enable=3 按槽组合调用/回退，enable=0 不清 pending 不调用。⑦ 真桥 D1 `phase=spi`/`b_count=988`/`spi_xfers_n=604`/`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=354`），reglog `0x80F8A/0xA8B40/0xA986E` 0/0/0，A HMP settle/末态 `[0x3F0A0..0x3F0A7]` 均全 0、`[0x154..0x155]` 均 `0000`、`[0x3F81C..0x3F81D]` 均 `0000`；D2 零回归：应答含 `0e03400000ae`，B `D44B..D44E=40000040`/`mode=2`/`t7_state=0x100004`/`done=0`/`0x17B15A` 唤醒 1 次；D3 末态回灌自然 0 调用、反事实按槽调用/回退、enable=0 不清不调用。P1 §1 仍 `[OPEN]`。下一步：`[0x40042]` bit1 主树首门等 P1 §1 上游及 §一.2/§一.3。见 [`r291_vec30_80f8a_natural_source.md`](results/analysis/r291_vec30_80f8a_natural_source.md)。


**当前可直接选点的 P1 子项（2027-01-01 精简）**：

- **§一.1 上游未闭子项**：① Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 自然源（R219 已闭 3 处 `sys_set_flg(1,0x4000)` 纯底座全 0；R220/R221/R229 已核 `0xADFC2`/共享槽 `[0x3F040]`/RLT50 vec `0x19`/UART0 `"SS"`→`[0x3F048]` 三节点；G6→`0x8C712` 是 `/install` 唯一过 `stacd` 门通道，R217）；② `[0x560].bit3` 与 A-vec `0x25` 自然来源/对端器件（R189），A-vec `0x11` 外设请求线（R201/R202）；③ writer1 上游门 `[0x44C92].bit7`/`[0x3F3FE].bit1` 与 Task 9 外部门（R215/R218/R223 已闭 `0xE3CE4→0x8A5CC→0x8A62E sta_tsk(9,0x302)`、4 处 `sta_tsk(2,0)` 分派器 `[0x3F15C]`/`0xE6908`/`0x41A5E`；R205/R207/R224 已排除 `0xB57F8`/flag10 阻塞）；④ KI#191 真机 0x68000110 递增频率（R196）；⑤ `[0xB1].bit6` 外部锁存真机源与 vec `0x3E` FRT IRQ 时序（R209/R211）；⑥ B 侧 cmd0x31/cmd0x32 链剩余上游：`[0x9F58D098]` bit7/3 字节窗自然写入者与 Task 2 消费语义、`[0x41A5E]` 选择器自然索引与 `[0x4184A]`/`[0xAD662]`/`[0x3F078]` 上游、`0xAD16E` 上游（R298–R302；R302 闭 cmd0x32 回调 `0x12F15A` 对 D08F 置位与 D873 bit4 边沿锁存，真桥当前窗口仍 0 命中）。

- **已闭合节点入口**：R279–R302 逐轮实证（`0x83522`/`[0x3F81D]`/`[0x3F81C]`/`0xA8A98`、`[0x40008]` bit3、`[0x7]` bit1、`[0x3F413]`、`[0x40010]`、`[0x455ED]` bit2、`[0x455CC]` bits6/7、A vec 0x30/`0x80F8A`、`[0x40042]` bit1、`[0x3F0EA]` bit1/bit4–7、`[0x3F8CC]` cmd0x32 位图、`[0x41A5E]` 选择器与 `[0x41A5C]/[0x41A5D]` 上游、cmd0x31/0x32 双边闭环、`[0x9F58D09B]` bit7 生产者与 `[0x9F58D08F]` 置位/`[0x9F58D873]` bit4 锁存）见活跃段、[`docs/progress-log.md`](docs/progress-log.md)、[`docs/README.md`](docs/README.md) 归档表与 [`results/analysis/README.md`](results/analysis/README.md) 逐轮索引（最新 [`r302`](results/analysis/r302_b_d08f_edge_latch_cmd32_cb.md)）。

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

**R296 新增实证（P1 §一.3，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，9 PASS）**：闭合 R39 报告遗留项 3——aux DMA 行表填充函数 `0x1A3C6C..0x1A3CBA` 的分支、调用点与动态时序。① 订正 R39 截断范围：`0x1A3C6A` 是前一函数 `ret:d` 延迟槽 `ld r9`，真实函数含 37 条锚点，尾部有 R39 未列出的第三分支 `0x1A3CA4..0x1A3CB4` 与 `sth u16[row+0x28]=1`，`0x1A3CB6 ret:d` 延迟槽为 `0x1A3CB8 ldi:8 #0,r4`；分支锚点 `0x1A3C80 bne *34→0x1A3CA4`、`0x1A3C88 bne *14→0x1A3C98`、`0x1A3C94 bra *32→0x1A3CB6`、`0x1A3CA0 bra *20→0x1A3CB6`。② 三分支矩阵（`row=0x8400+r4*0x50`，16 行）：`byte[row+0x41]!=0`→`(row+0x25,row+0x26)=(0xCA,0xC8)`@`0x1A3CA8/0x1A3CAE`，随后 `0x1A3CB4 sth` 写 `u16[row+0x28]=1`；`byte==0 && u16[row+0x28]!=1`→`(0xC5,0xC4)`@`0x1A3C9A/0x1A3CA2`（`0x1A3CA2` 为 `0x1A3CA0 bra:d` 延迟槽）；`byte==0 && u16==1`→`(0x30,0x20)`@`0x1A3C8E/0x1A3C96`（`0x1A3C96` 为 `0x1A3C94 bra:d` 延迟槽）；六条字节写全 `stb`、状态写 `sth`。③ 唯一调用点：全 B ROM `ldi:32 #0x1A3C6C,r12` 仅 `0x1A2218` 1 处、直接相对 `call` 0 处，位于 `0x1A1E80` 函数内；调用 `0x1A221E call:d r12`，调用延迟槽 `0x1A2220 mov r9,r4` 传行号；返回码门 `0x1A21E8/0x1A21FA/0x1A2214` 非 0 跳 `0x1A2224`，`0x1A2200` 读 `byte[row+0x41]` 仅门控 `0x1A2D82`。④ P1 纯函数 30 组（fast 1/C5 4/CA 25）与 O1 真实 B ROM 零桩 16 组（fast 4/C5 6/CA 6，跨行 0..15）全 0 失配，写点仅行内偏移 `0x25/0x26(+0x28)`，邻字节 `0x24/0x27` 保持哨兵。⑤ 真实 QEMU：D0 默认 B-only 8 s（无 CF/CIS22 器件模型）boot `0x40384` 1 次而 `0x1A1E80/0x1A3C6C` 0 次、`0x8425/0x8426` 无 `0x30/0x20` 写；D1–D3 既有默认关 CF 器件模型组合（`D300_CF=1`+`D300_CF_RW=1`+`D300_CF_CIS22=1`+空白 FAT32+`D300_TIMER_TICK=1`/`MS=2`/`MAX=2000`，零 RAM/flag/IRQ/帧注入）：`0x1A1E80/0x1A2218` 各 1 次、`0x1A3C6C` 入口 1 次且 `r4=0`（row0），`stw` 见 `0x1A2CF8 [0x8428] 0→1`、`0x1A3C8E [0x8425] 0→0x30`→`0x1A3C96 [0x8426] 0→0x20`（`0x1A3C96` 为延迟槽 reglog 不单独命中，由 `stw` 实证），`0x1A3C84` 命中 1 次、负分支 `0x1A3C98/0x1A3CA4` 0 次，HMP 终态 row0 `0x8423=0x98/0x8425=0x30/0x8426=0x20/u16[0x8428]=1/0x8441=0`、row1 `0x8475/0x8476=0`。该模型组合非无模型默认自然打通；aux1/2/3 武装位/GO 与描述符 RAM 自然驱动仍未闭环，P1 §一.3 仍 `[OPEN]`。见 [`r296_aux_row0_filler_branch_closure.md`](results/analysis/r296_aux_row0_filler_branch_closure.md)。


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
  当前 `audit_assertions.py` 覆盖 **470 个已提交探针**（0 FAIL / 76 条既有 WARN）；逐轮审计计数枚举（R23–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **470 个已提交 `.py` 探针 PASS，0 FAIL / 76 条既有 WARN**，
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
| 断言与边界审计 | 当前 **470 个已提交探针 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` 实测 `env_total=694`/`device_vars=320`（含 R200 `D300_A_SER560*`、R190/R206/R212 模型旋钮）`/`undocumented_device=32`（余 32 个全为历史 R21–R41 探针工作目录/保留变量；语料含报告子串匹配，计数随报告文字有 ±1 浮动） | `test_tautology_audit.md`、`boundary_audit_round2.md` |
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

`results/analysis/` 当前含 **456 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r301_*`
子目录，355 个）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。


## 五、历史归档与引用

- [`docs/archive/known-issues-round-log-r191-r235.md`](docs/archive/known-issues-round-log-r191-r235.md)：`近期轮次` 单元格早期摘要段（`**R235**` 起至单元格末尾原文，R250 为守住 100 KiB 上限原样迁入）。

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
