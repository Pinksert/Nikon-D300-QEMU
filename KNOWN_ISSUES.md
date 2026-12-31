# Known Issues

> 2026-12-30 精简：本文件只维护**当前**基线与开放问题、已核定的关键取证摘要、方法论陷阱；逐轮长记录见 [`docs/progress-log.md`](docs/progress-log.md)、专题报告索引 [`results/analysis/README.md`](results/analysis/README.md) 与历史归档（§五）。旧文档中的 `KNOWN_ISSUES.md` 第 N 条 / `KI#N` / `§一..§六` 均指归档文件；当前活跃问题以本文件为准。

状态标记：`[OPEN]` 未解决/未闭环　`[PARTIAL]` 部分修复但仍有边界　`[BOUNDARY]` 模型或证据边界
`[GOTCHA]` 方法论陷阱　`[WONTFIX]` 范围外/结构性限制　`[FIXED]` 已修复并有回归

---

## 当前基线（2026-12-31，Round 279（P1 §1 `0x83522` 非尾部分支写者、提前返回口与尾部覆盖门闭环；纯只读零 C/H 改动））
| 最近提交 | Round 279（P1 §1 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入，11 PASS）：`0x83522` 内 `stb r10` 写 `[0x4003F]` 13 站、`stb r11` 写 `[0x4003E]` 2 站、提前返回 `ldi #0x8378A` 4 站；三个提前写 5 口门为 `[0x3F81D]` bit0、`[0x3F413]!=0`、`[0x40042]&0x1F==0`，主树 8 个非尾写者全部分支收敛至尾部 `0x836D6`，bit0=1 覆盖写 `[0x4003F]=0/[0x4003E]=5`，bit0=0 保留末写并取 `[0x455D7]`；O1–O6 共 707 组真实 ROM Oracle 0 失配；两座真实 A+B 桥 `0x83522/0x835BE/0x835CC=84`、`0x835EE/0x8360C=159/159`，`stw` size=1 行仅尾部 `0x836E0`/`0x836E8`（提前口与主树非尾写站点 0 行），自然 `[0x3F81D]` bit0=0、`[0x3F413]=0`、`[0x40042]` bit0=1；P1 §1 仍 OPEN（11 PASS） | [`README.md`](README.md)、[`r279_83522_non_tail_branch.md`](results/analysis/r279_83522_non_tail_branch.md) |

| 项 | 现状 | 依据 |
|---|---|---|
| 唯一运行时 | QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）；`emu/frbox` 仅作只读 Oracle | [`README.md`](README.md) |
| 上传规范 | 两条硬性规定（2026-12-27 起强制）：① 每次上传必须同步更新 `README.md` 当前状态段；② 全仓禁止本地主机路径（客户机 `A:\` 与 `$HOME/d300work` 可移植变量豁免）。统一由 `check_upload_rules.py` 校验 | [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) |
| 机器模型 | `d300-a`（A-CPU，512KB+2）与 `d300-b`（B-CPU，7MB 固件；`D300_FLASH=1` 为整颗 8MB flash 模型） | `qemu-fr/hw/fr/` |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维全绿：71 通过、0 SKIP、0 失败、0 `KNOWN-FLAKY`**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`；`GATE_JOBS=1`/`GATE_INNER_JOBS=1` 向后兼容；12 核实测 `GATE_JOBS=12` **328 s**、`GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s** 均 71/71 全绿，较前 396 s 提速 23%、较串行 ~1642 s 约 5.4×） | `gate_all.sh`、[`README.md`](README.md) |
| 断言审计 | `audit_assertions.py qemu-fr/tools` **PASS：446 个探针文件 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` `env_total=694`/`device_vars=320`/`undocumented_device=32`；恒真/伪证据由 AST 扫描拦截，观测记录列为 INFO；`probe_r147` 8 处 f-string 改为 Python 3.11 兼容写法，全仓 0 处 PEP 701 引号嵌套 | `qemu-fr/tools/audit_assertions.py`、`test_tautology_audit.md` |
| 指令语义 | 168/168 编码覆盖；A/B 黄金快照 35/35 逐位一致；检查点 13/13（共模契约边界见 README） | [`README.md`](README.md)「证据边界」 |
| 自然启动 | `d300-b` 推荐组合下 RealOS **18/29 任务**运行（17 等待态 + 空闲 Task 29）；其余任务 dormant/等外部事件 | [`README.md`](README.md)、[`qemu-fr/docs/code-review-handover.md`](qemu-fr/docs/archive/code-review-handover.md) |
| 屏幕/UI | 180 个真实固件上下文 640×480 8bpp 屏幕、Web 控制台 + live-cmd（71 状态 / 768 绑定） | [`results/analysis/README.md`](results/analysis/README.md)、[`ui_gallery.html`](results/analysis/ui_gallery.html) |
| 专题报告 | **432 篇已提交**（`results/analysis/*.md`，不含该目录 README 与 `round-index-*.md`）+ `screens/` 243 张 PNG + `artifacts/`（已跟踪 `r3_*`–`r279_*` 子目录系列，含本轮新增 `r279_*`） | [`results/analysis/README.md`](results/analysis/README.md) |
| 近期轮次（R276–R279） | **R279**（`0x83522` 非尾部分支/提前返回口/尾部覆盖门闭环，707 组 Oracle 0 失配，11 PASS，[`r279_83522_non_tail_branch.md`](results/analysis/r279_83522_non_tail_branch.md)）；**R278**（`[0x455D0]` bit7 写者/置位/清位门闭合，13 PASS，[`r278_455d0_bit7_natural_chain.md`](results/analysis/r278_455d0_bit7_natural_chain.md)）；**R277**（`[0x40042]` bit7 与 `[0x455D4]` bit1 链闭合，17 PASS，[`r277_40042_bit7_455d4_bit1_natural_chain.md`](results/analysis/r277_40042_bit7_455d4_bit1_natural_chain.md)）；**R276**（`[0x40040]` 唯一写者 `0x8324E` 五级阈值 320 组 Oracle 0 失配，11 PASS，[`r276_40040_natural_writer_5level_gate.md`](results/analysis/r276_40040_natural_writer_5level_gate.md)） | 既有模型组合/跳板反事实与自然只读基线严格分离；P1 仍 OPEN |
| 更早轮次 | Round 2–232 逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)；R48–136 逐轮明细与旧「最近提交」长记录见 [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md)；R1–65 其余快照见 §五 | 归档 |

---

## 一、当前开放问题与验证边界（按优先级）

### 1. `[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链尚未闭环（P1）

**断点总览（精简版，2026-12-31 / R268）**：原逐轮链表与关键取证摘要已原文迁至 [`docs/archive/known-issues-p1-chain-detail-r157-r264.md`](docs/archive/known-issues-p1-chain-detail-r157-r264.md)（含 R157–R264 每轮证据级别与下一动作）。

- **已闭合的中间门**：Task 1 内部 `0x81400` 多段等待经默认关 FRT latch 模型走完（R239），Task 1 为一次性引导任务并于 `0x813F6 ext_tsk` 退出（R241）；Task 4 由 `0x8C940` 以 `stacd=0x8803` 重启（R261）；Task 2 三条正常 `sta_tsk(2,0)` 通道与 UART0 `'G'`→`0x89B60` 解铃已定位（R243）；`cmd 0x0D` RX 帧契约/bit14→Task 2 桥与 `cmd 0x0E`/`0x1F` 会话重启环已解码（R257–R264）。
- **仍开放的主缺口**：A↔B 真实 IPC 与 A 侧启动链仍依赖外部触发源（见下方「当前可直接选点的 P1 子项」与 §一.2–§一.8），P1 仍 OPEN，不宣称自然打通。


**R266 新增实证（P1 §1，零 C/H 改动，承接并闭环 R265 下一步①②）**：① 上游选择源：root context `P266=0x9F5BCFA0`（screen 192、`parent=0`、21 行、`rowtbl=0x9F5BCFC0`）在 187 个静态 UI context 中 0 个 `word3` 入边；到 `C266`（screen 266）的唯一 `word3` 选择边为 `P266` row20（动作 813→handler `0x217426`→`0x23C772`），到 `C260`（screen 260）的唯一链为 `P266` row13（动作 812→`GP260` screen 214）→ `GP260` row2（动作 873→`P260` screen 257）→ `P260` row2（动作 957→`C260`），链上 `GP260`/`P260`/`C1`/`C2` 的 `word3` 入边亦各唯一。新发现 `C266`/`C260` 的 row0 与 row1 共用 handler（`0x21C70C`/`0x24891A`）而 handler 门硬编码比 **row1** 地址，故 row0 也 fail-closed；真实 ROM Oracle 跑 `0x207FC0(r4=0x4000000)` 逐跳验证通过。根初始化 `0x21E81E` 写 `[0x9F595ABC]=P266`（仅调用点 `0x178832`，自然 0 命中）；包装失败不对称（`0x21CB2C` 置 `C=[0x9F595ABC]`，`0x248D66` 置 `C=parent(parent(C))`）。② `0x207FC0` 事件契约：OK 掩码 `0x4000000`（与 §一.2 按键 OK 的 `DEA4` 位同位）经 `0x208466` 调行 handler；`0x00100000`/`0x00200000` 移光标、`0x00400000` 回父 context。③ `0x17AC50` 在 mode 匹配后仍有运行期多层门：`0x17A71A`（mode 1/2/3）与 `0x17A78C`（mode 4）共享字节 `0x9F5A106B` 分别要求 `!=2` 与 `==2`（互斥），后接 CF FS 门 `0x17AE04` 与 `0x125A42`（mode 2 仅 `[0x9F59F8B4]==0x80002` 时才做该校验）。纯函数与 ROM 2048 次差分 0 失配；UI 端到端 Oracle 正例在 `mode=1` 下经 `0x17AE82` 产 `buf0D=0x80` 并由真实 poster `0x12E6F8` 置槽标志 `0x80`（mode 2 产 `0x40`），各单门负例均 0 产出。④ 真实 QEMU 因果链：自然 B-only 下 `0x120F44` 条件全满足（`0x50000107=0x12`），但 `0x17A71A` 字节门败于 `0x84A2=0`（仅 `PC 0x15C86E` 写 0）与 `0x9F58D442&0x20==0`（仅 `PC 0x15C91C` 写 0）。`0x84A2=1` 唯一设置函数 `0x15CB52` 仅被 Task 21（入口 `0x15C89A`）循环 `0x15C8E6` 调用，Task 21 自然卡在 `0x1A3682` 内 `sys_dly_tsk(10)`（`0x1A369C` 命中 1、`0x1A369E` 命中 0）。既有默认关模型组合反事实（不 poke RAM/IRQ）：单开 `D300_B_TICK48=1` 使 `dly_tsk` 返回并到 `0x15CB52`，但被 `0x1A36DA(0)` 的 `u8[0x60000100]` bits[3:2]==3 门（窗口未映射）经 `0x15CDD4` 写回 0；再叠加 `D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C` 后真实 `0x15CBBA` 把 `[0x84A2]` 写为 1、`0x9F58D442` 推进至 `0xC8`，但 **`0x9F58D442 & 0x20` 仍 0**（CF-B 末态 8 项字节条件只剩该项不满足），`C`/`mode` 仍 0、`0x207FC0`/`0x138C72`/`0x17AC50` 仍全 0。P1 仍 OPEN（29 PASS）。下一步候选：① 追 `0x9F58D442` 的 `0x20` 位（bit5）生产者及其外部事件源，并实测 `0x96 sys_pol_flg` 参数/返回值；② 闭包 `0x17AE04` CF 文件大小门与 `0x9F59F90A` 路径文件名来源（衔接 R264 mode 非零自然写）；③ 追 `0x21E81E` 调用点 `0x178832` 未自然触发原因与事件环入队 `0x138C72` 在 §一.2 T19/T22 闸下的断点。详见 [`r266_root_menu_selection_and_17a71a_gates.md`](results/analysis/r266_root_menu_selection_and_17a71a_gates.md)。
**R267 新增实证（P1 §1，纯只读独立复核，零 C/H 改动）**：与 R266 并发报告互证并修正根状态块偏移语义：`0x21E81E` 把 `0x9F595AAC` 装入 r5 后经 r13 位移前缀写三个字段——`0x21E830 ldi8 #16,r13`+`0x21E832 st` 写 `[0x9F595ABC]=R192(P266)`；`0x21E836`+`0x21E838 sth` 写 `[0x9F595AC0]=0`；`0x21E842`+`0x21E854 stb` 写 `[0x9F595AC2]` 种类字节；唯一调用点 `0x178832/0x178838`。`0x217436` enter helper 入口同样装载基址 `0x9F595AAC` 到 r2，并在 `0x217460/0x217462` 以 r13=4 读 `+4` 字节 `0x9F595AB0`。`0x246618` 为三行门：`rowptr=u32[C+0x1C]+(S<<4)` 依次比较 `0x9F5BD860(+0)`（`0x246650`）、`+0x10`（`0x24670a`）、`+0x20`（`0x24674e`）；row2 相等时 `0x246752 ldi32 0x23C772`+call 写 `C=P260`，row1 分支写固定 `0x9F5BCDF0`/`0x9F5BDAD0`，修正“仅 row0 通过”的截断读法。真实 QEMU B-only：boot `[0x9F5A3118]=0`、`[0x9F595AAC]=0x04000000`、`[0x9F595ABC]=0`（非 R192），`R192` 64B 等于 ROM；8 组 10 s 对 root/214/257/260/266 init/step、`0x217426`/`0x246618`/`0x247DC6`/`0x217436`、`0x178838`/`0x21E832` 全 0 命中（每组 boot `0x40384` 正对照恰 1 行），8 组 `stw [0x9F5A3118]` 各 1 行 `old=new=0` 且 steps 一致；21 PASS。详见 [`r267_root_state_offsets_and_ancestor_method_baseline.md`](results/analysis/r267_root_state_offsets_and_ancestor_method_baseline.md)。

**R268 新增实证（P1 §1，零 C/H 改动、零 flag/门 RAM 注入；承接 R266 下一步①②并打通 `0x17AC50` 生产链）**：① **真实 FS/CRC 下 B 侧 `cmd 0x0D` 生产者端到端跑通**：在既有模型 `D300_CF=1 D300_CF_CIS22=1 D300_CF_RW=1 D300_FW_STAGE=1` 下，于非 I/O 任务 tid7 的 `STATE_WAITING` 态切入纯函数跳板（仅 `call` 指令、无 `int #0x40`），`0x17A60E` 真实完成 `B300????.BIN`/`A300????.BIN` 通配扫描、签名/版本与大小校验并写 `mode=1`/`2` 和路径（卷 `A:` 根目录的 `B3000111.BIN` / 卷 `A:` 根目录的 `A3000111.BIN`，返回 `r4=1`）；`0x17AC50` 过 `0x17A71A`（flag 7 `0x2` 在此配置由固件自然置位）后经 `0x17AE04` 把真实文件读进 `0x80000000`（mode 1 `0x700000`、mode 2 `0x80002`），`0x125A42` CRC16/XMODEM 余数实测 `0`，mode 1 由真实 `0x17AEAA` 写 `cmd 0x0D` 字节 `D44E=0x80`、mode 2 由真实 `0x17AF2E` 写 `0x40`，poster `0x12E6F8` 均以 `r4=0xD` 调用并置槽标志 `0x9F58D5AD=0x80`。mode 1 无对端时 500ms 超时返回，跳板正常返回且 Flash 跳转 `0x14E614` 0 命中；mode 2 随后停在 `wai_flg(3,0x4000)` 等 A 握手。② **五类负对照单门隔离**：默认 CIS（无 FUNCE `0x22`）使 `0x17A71A` 返回 0、`mode=0`；空卡不进 setter；大小差 1 字节在 `0x17B52E` 内被 size 门拒（内层 `0x17B71A` 0 命中）；正文 `0x20000` 翻转 1 bit 时 `mode=1` 与 7MB staging 读取照常完成，但 CRC 余数实测 `0xE9B2≠0` 使 `0x17AE82` 0 命中、`D44E` 保持 0（证明 mode 选择不查全文件 CRC，CRC 在执行阶段 `0x17AC50` 把关）；自然基线零触发下 `0x17A60E`/`0x17AC50` 仍全 0。③ **`pol_flg(7,2,2)` 实测与 flag 7 `0x2` 生产点**：R266 仅乐观假设 SVC `0x96` 返回 0，本轮实测缺 flag 7 `0x2` 时 `pol_flg` 返回非零（`0xFFFFFFEB`）使 `0x17A71A` 失败；flag 7 对象 `0x68000918`、位字在 `0x68000920`；自然置位点 `0x15D2DA`（函数 `0x15D21E`）受 `u8[0x9F5AFB31]==0` 门控，由 Task 21 在卡检 `0x15CB52` 返回 0 分支 `0x15C8F2` 调用。④ **历史 tid1 注入自死锁根因**：任务表实测 tid1（TCB `0x6800013C`、入口 `0x150D1A`）是 CF/ATA 磁盘 I/O 工作线程；在其持磁盘互斥 `sem 24` 阻塞于 I/O 等待时劫持它去调 FS 函数会重入 `wai_sem(24)` 自死锁（实测死点 PC `0x14F866`、状态 `0x200004`）；改在非 I/O 任务 tid7 上做入口触发后 FAT 枚举与 7MB 读取全部顺畅完成（约 1.4s）。⑤ **边界与下一步**：`D300_CF_CIS22` 外部卡元组与 tid7 入口跳板仍为显式替身，且 B 机 poster 发出后仍需 A 端经 IPC 回调置 flag 3 `0x4000` 才能继续——P1 §1 仍 `[OPEN]`。下一步：① 接 A 端/桥接或显式标注的应答替身，验证 `cmd 0x0D` 到 A 侧 RX 契约/bit14 链及反向 flag 3 `0x4000` 唤醒（Flash 验证须用临时镜像与 `D300_TIMER_LVL=0x12`）；② 追 `0x9F5AFB31` 与 `0x15CB52` 返回 0 的自然条件闭包 flag 7 `0x2` 来源；③ 打通 §一.2 按键事件环后以真实 UI 导航替代 tid7 入口跳板。详见 [`r268_cmd0d_fs_crc_producer_chain.md`](results/analysis/r268_cmd0d_fs_crc_producer_chain.md)。

**R269 新增实证（P1 §1，零 C/H 改动、零 flag/RAM 写入、零协议帧注入、`D300_FW_PEER` 强制关）：**① **真实 A+B 双进程桥接通 B 生产→A 消费→A 回包→B 回调全链**：在 `SpiDuplexBridge` 纯透传（`miso_fifo=False`、无字节重映射、无主动补拍）下，B 由真实 FAT32 文件（mode 1 `B3000111.BIN`、mode 2 `A3000111.BIN`）经 tid7 入口跳板调用 `0x17A60E→0x17AC50`，线上 B→A 实测出现合法帧 `0D 01 80 71`（mode 1）与 `0D 01 40 B1`（mode 2）。A 侧真实 `0xAD0B0` 分发 `r4=13`、`0x9EB62` 置 bit14（D1 `stw` 实测 `0x3F8C7` `0x10→0x50`；R262 D3 的 `0x9EB62` 恒 0 断点首次在真实双机闭合）、跑 `0x880CA`（`sta_tsk(2,0)`），并由 A 真实发出 `cmd 0x0E` 应答帧 `0E 03 80 00 00 6E` / `0E 03 40 00 00 AE`（首字节回显 `0x80`/`0x40`）；B 的 `0x12E45A` 真实写入 `D44B=0x80`/`0x40`，回调 `0x12EE6A` 的 `0x12EE90` `set_flg(3,0x4000)` 以 `r4=3, r5=0x4000` 真实执行。② **mode 2 反向 `flag 3 0x4000` 唤醒闭环**：B 的 `0x17AF0A` 先无超时阻塞在 `wai_flg`（PC `0x17B158`），回调前连续 12 次 HMP 采样均为 `t7st=0x100004`、`D44B=0,D44E=0x40`；A 应答到达后同一 `b.log` 行序严格为 `0x12E45A` 写 `D44B=0x40` → `0x12EE6A` → `0x12EE90` → `0x17B15A`（`wai_flg` 返回下一条），索引实测 `[6,7,8,9]`（劫持后约 12.64 s 返回），且 `0x9F58D87B` 实测为 1（与零桩 Oracle 一致）。③ **精确边界**：B 命令表项 14（`0x1BC100` = `0x1BC020 + 14*16`）即 `dst=D44B, len=3, cb=0x12EE6A`；回调零桩 Oracle 证明其无条件发 `set_flg(3,0x4000)`，且 mode 1 `D44B bit7` 也置时额外置 `0x7000000A` bit4（`D300_FW_PEER`/`setflg-on-pc` 替身不具备此副作用）。mode 1 因 Python 桥接延迟使 `0x17AE82` 在 500 OS tick（约 1.03 s）超时后于 `0x17ACEE` 返回 `r4=0`（行序早于迟到的 `set_flg`），经 `0x17ACF0 beq` 干净返回（跳板 DONE 到、不进 Flash）；mode 2 被唤醒后因 `D44B=0x40` 无低 3 位退出位而再次进 `wai_flg`（`done` 仍为 0、`t7st` 回到 `0x100004`），属后续多阶段未闭合。坏 CRC（1 bit 翻转）与合法文件自然无触发两组负对照均 `mode` 按预期、生产者/线上 `cmd 0x0D`/A bit14/回调 `set_flg` 全 0，证明因果驱动。P1 §1 仍 `[OPEN]`（26 PASS）。下一步：① 追 mode 2 第二跳 A→B 帧（`D44B` 低 3 位 `0x01/0x02` 置位或 `0x04` 取消来源）与 A Task 2（`0x89632`）TX 队列门及 `0x9F58D87B` 消费点；② mode 1 桥接延迟补偿须在不破坏 CTR5C/IPC 状态机前提下做显式模型对照；③ 合流 §一.2 按键事件环替代入口跳板。详见 [`r269_cmd0d_live_ab_bridge_handoff.md`](results/analysis/r269_cmd0d_live_ab_bridge_handoff.md)。

**R271 新增实证（P1 §一.2，纯只读零 C/H、零 flag/RAM 写入、零注入；交接文档 §5.2 阶段 2，承接 R270）**：① **两次 flag12 写均为 T7 自产**：入口 `0x17521E..0x17522A set_flg(12,0x80000000)`（D1：`0x17522A` 1 次，r4=0xC/r5=0x80000000，steps 446597）；旁路 `0x1753FC` 测 bit31 置位→`0x175408..0x175414` 清 bit31→`0x175418 call *1116→0x175876`（10 次延时轮询）返回 0→`0x17541C beq *178→0x1754D0`→`0x1754D6 call *1044→0x1758EC`（memset `0x9F59F7C8` 0x60 字）→`0x1758FC..0x175904 set_flg(12,0x1)`（D1：1 次，r4=0xC/r5=0x1，steps 1549067）→`set_flg(14,0x80000000)`→`jmp 0x17525A`；旁路尾 `0x1754D0` 1 次（r4=0），另一 bit31 站点 `0x17544C` 0 命中。② **主路门槛**：`0x175284..0x17528E` 测 bit23，未置 `beq *218→0x17536A`，进 `0x175290` 主路必须先有 flag12 bit23。③ **bit23 唯一直接生产者**：全 ROM 规范 `set_flg` 音节（`cd0c978c1f40`）568 处，紧邻立即数 r4=0xC 的 flag12 站点 32 处，其中只有 `0x1201D6..0x1201E2`（`ldi:8 #0xC,r4`+`ldi:32 #0x800000,r5`+`int`）带 bit23，位于 B Task 2（TCB `0x68000168`，入口 `0x1200AC`）`0x1201CE wai_sem(0x15)` 之后。④ **Task 2 自然阻塞**：`0x1200AC` 1 次→`0x120302 btsth #8,r8` 非零`bne *166` 跳过 `0x120306..0x1203A8`→`0x1203AC..0x1203BE wai_flg(3,0x200000,OR=2)` 1 次（steps 459216，r5=3/r6=0x200000/r7=2/r12=0xFFFFFFD2）；`0x1201E2`/`0x1203A8` 0 命中；10M 步快照 T2 TCB state=`0x100004` wfmode=2 waiptn=`0x200000`。⑤ **flag3 bit21 唯一直接生产者**：规范音节中 flag3 站点 22 处，bit21 唯一 `0x12F19C..0x12F1A8`（int `0x12F1A8`，mask `0x200000`），所在回调 `0x12F15A` 读 `0x9F58D098`/`0x9F58D873`、条件写 `0x9F58D08F=1`、条件 `set_flg(3,0x10000)`、结尾 `set_flg(3,0x200000)`；该回调仅被表项 `0x1BC340`（`{0x9F58D098,3,0,0x12F15A}`，索引 50）引用，表基 `0x1BC020` 全 ROM 仅派发器 `0x12E26A` 引用；6 s 内 `0x12F15A`/`0x12F1A8` 均 0 命中。⑥ **边界与下一步**：静态清单只覆盖紧邻立即数 `ldi r4/r5` 的规范音节直接生产者，寄存器/封装间接者未覆盖；纯只读零注入，P1 §一.2 仍 `[OPEN]`，不宣称自然打通。下一步追派发器 `0x12E26C` 调用者与消息索引 50 来源、Task 2 `0x120302 btsth #8,r8` 所测 `0x9F58D098` 置位者与 `0x1201E2` 路径自然条件、以及 §一.2 事件环替代入口链。见 [`r271_flag12_bit23_producer_chain.md`](results/analysis/r271_flag12_bit23_producer_chain.md)。

**R270 新增实证（P1 §1，纯只读零 C/H、零 flag/RAM 写入、零注入；交接文档 §5.2 阶段 1）**：① **T7 主循环零注入定位**：自然 B 6 s（tick-every=10000）下 T7 入口 `0x175192` 恰 1 次，`0x175270 twai_flg(12,0xA2A05E1C,OR,r13=0xFFFFFFFF)` 恰 2 次（steps 446702 / 1549532）。第一次等待被立即唤醒：同一次运行 `stw 0x68000970`（flag12 位字）实测有效写 `0x41A60`（内核 flag 字存储 `st #8,r5`）`0→0x80000000`（bit31，steps 446653）→ `0x41AFE` 清回 0（steps 446896）；`0x175284` 测返回位 bit23（`0x00800000`）未置，`beq *218` 跳到 `0x17536A` 旁路（不经 `0x175290/0x1752A6`），绕一圈后于 steps 1549525 回到循环顶 `0x17525A`、1549532 第二次入等待。② **第二次等待永不再唤醒**：6 s 内 flag12 字仅再有 `0x41A60 0→0x1`（bit0 不在掩码，steps 1549123），无其他有效写；10M 步内核快照 T7 TCB state=`0x100004`(WAITING)、wfmode=2(OR)、waiptn=`0xA2A05E1C`，flag12 字=`0x1`、flag12 哨兵队列头=T7 TCB `0x68000244`，T19/T22 state=`0x10`(DORMANT)。③ **下游/启动器链 6 s 全 0 命中**：`0x1756D8`（600-tick `twai_flg(12,0x80800000)`）、`0x1756FE`（`pol_flg(12,0x20)`）、`0x17566E`、launcher `0x1961E0`、starter `0x19636A`、`0x1963AE sta_tsk(19)`、T19 入口 `0x1963EC`、`0x242B92 sta_tsk(22)`、T22 入口 `0x242DA0`（静态 S1–S7 解码逐条核对，动态每组 boot 正对照 `0x40384` 恰 1 行）。④ **边界与下一步**：未定位 steps 446653 `set_flg(12,0x80000000)` 与 steps 1549123 `set_flg(12,0x1)` 的调用者（`0x41A60` 仅内核存储点）；下一步在 `0x41A60` 做 reglog/栈回溯或静态列 `set_flg(flag=12,...)` 调用点逐个二分，并闭合 `0x17536A` 旁路出口条件；P1 §1 仍 `[OPEN]`。见 [`r270_task7_twai12_loop_landmarks.md`](results/analysis/r270_task7_twai12_loop_landmarks.md)。

**R272 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承并发 R271 两次 flag12 自产定位，补全 `0x175876` 轮询门语义：`0x175882 ldub` 读 `u8[0x50000107]`，`0x175884 lsl2 #0xC`（实移 28）与 `0x175886 lsr2 #0xF`（实移 31）精确取 bit3；启动 `0x402AA stb 0x12` 使 bit3=0，故轮询稳定返回 `r4=0`，`0x17541C beq *178→0x1754D0`。独立复核两次 flag12 有效写与 `stw` 行序：`0x41A60 0→0x80000000`(446653) → twai#1(446702) → `0x175284`(446820) → `0x41AFE 0x80000000→0`(446896) → `0x41A60 0→0x1`(1549123) → twai#2(1549532)；`0x17536A` 是旁路入口非出口（bit2 未置→`0x1753FC` bit31 命中→`0x175408 clr_flg(12,0x7FFFFFFF)`）。全 ROM 直线常量 `set_flg(12,*)` 站点 48 个（bit31 8/bit0 5，余 11 个），余 11 站点分 4 组 8 s 全 0 命中且同组 `stw` 3 次有效写与 twai 对照完整；`0x1758EC` 四个 `call:d` 入口均指向 helper（`0x1752E4/0x175386/0x1753C4/0x1754D6`）。反事实 `D300_SER50_STS107=0x08`（默认关旋钮）：`0x1758B8 r4=1`、`0x17541E` 命中、`0x1754D0` 0 次、无 `→0x1` 写而改写 bit24 族，仅证判据非恒真与 bit3 门控因果，不宣称自然外设源。P1 §1 仍 `[OPEN]`（15 PASS）。见 [`r272_task7_flag12_gate_bit3_and_producer_attribution.md`](results/analysis/r272_task7_flag12_gate_bit3_and_producer_attribution.md)。

**R273 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承接 R269 mode 2 首跳后 B 停在 `0x17B000` 循环的剩余边界：① B `0x17B000` 先 `clr_flg(3,0xFFFFBFFF)` 清 `flag3 bit14(0x4000)`，再按优先级测试 `D44B`：bit2(`0x04`) 置位→`0x17B012 bandh #0xB` 处理 `D44E`、poster `0x12E6F8` 且 `r4=0x0D` 成功返回；bit0(`0x01`)→`r4=0` 替代返回；bit1(`0x02`)→`r4=1` 替代返回；三者全 0→`0x17B0D2` 计数器/超时路径并再次 `wai_flg(3,0x4000)`（`0x17B154..15A`）。② B IPC 命令表 `0x1BC020` 16B/项有效 70 项（0..69）中唯一覆盖 `D44B..D44D` 的项为 14（`cmd 0x0E`，dst=D44B,len=3,cb=0x12EE6A），项 13 仅写 `D44E`，故退出位只能由 A 的 `cmd 0x0E` 应答载荷首字节提供。③ A `0x9EAF2` 将 `[0x3F9A2]` bit7/6/5 镜像到 `[0x3F9A3]` 对应高位，且将 `[0x3F5D5]` bit2 复制到 `[0x3F9A3]` bit2（Path B 在 payload bit4=1 且 `[0x3F8FA]` bit4 或 r4!=0 时置 bit4 并从 `[0x3F8FA]` bit2/bit1 复制到 bit2/bit1；无路径置 bit0）；零桩真实 ROM Oracle 10 组与逐指令模型 0 失配（`0x40+f5d5=0/04/07→0x40/0x44/0x44`，`0x80→0x80`，`0x10+f8fa=0x16→0x16`）。④ `[0x3F5D5]` bit2 唯一直接写者 `cmd 0x0D` 回调 `0x880AC`：先 `0x880B0 bandl #0xB`，仅当 `[0x4003E]!=5 && [0x4003F]>2` 时 `0x880C6 borl #4`；8 组 Oracle 边界 0 失配。⑤ 真实 A+B 双进程桥接（R269 D2 同配置，仅换只读 reglog/stw）复现线上 `0d0140b1`/`0e03400000ae`、`phase=spi`（`b_count=1016`）、A `0x9EAF2`×6/`0x89632`×1（Task 2 入口主流程命中）/`0x880AC`×1；B `0x17B15A` 唤醒后行序执行 `0x17B00E` 与 `0x17B0D2` 各 1 次；`stw 0x3F5D5` 仅见 `pc=0x880B0 old=0 new=0`，无 `0x880C6` 写行/无任一非启动写 new bit2=1，应答首字节 `0x40`、`D44B=0x40`、tid7 回到 `STATE_WAITING(0x100004)`。⑥ 反事实（离线纯函数/真实 ROM Oracle，不写真实 RAM）：实测 `[0x3F5D5] bit2=0` 得 `[0x3F9A3]=0x40`/B `wait_loop`；仅改 `[0x3F5D5] bit2=1`（等价于 `0x880AC` 门成立）得 `0x44`/B `success_bit2`。缺失门锁定为 `0x4003E/0x4003F` 上游（非 A 未收 `cmd 0x0D`、非 B 未唤醒）。P1 §1 仍 `[OPEN]`（6 PASS）。见 [`r273_mode2_postwake_exit_and_reply_vector.md`](results/analysis/r273_mode2_postwake_exit_and_reply_vector.md)。

**R274 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承 R273 锁定门 `cmd 0x0D` 回调 `0x880AC` 的 `[0x4003E]!=5 && [0x4003F]>2`，本轮实测第一条件阻断来源：① 真实 A+B 双进程桥（R269/R273 同配置，B tid7 纯函数入口跳板、外部 CF 镜像与 `D300_CF_CIS22=1`）中 A `reglog`：`0x880AC`×1、`0x880B8`×1 且 `r0=5`、`0x880C2`×0——`e==5` 使第一条件短路，根本不读 `[0x4003F]`；`phase=spi`、`b_count=776`、`spi_xfers_n=395`、`error=null`，线上 `0d0140b1`/`0e03400000ae`。② A `stw [0x4003E,0x40040)` 非启动写 212 行=106 对，全部 PC 仅 `0x836E0`（写 `[0x4003F]=0`）与 `0x836E8`（写 `[0x4003E]=5`），门读取前最后写为 `0x836E8 new=5`。③ 自然写者函数 `0x83522`（由 `0x8542C` 包装在 `0x8544A call` 调用）入口 `ldi #0x455D7,r9`、`#0x4003F,r10`、`#0x4003E,r11`；`0x836DA btstl #1,r8` 测试 `[r8]` bit0：bit0=1→`0x836E0 stb r10` 写 `[0x4003F]=0`、`0x836E2 bra:d` 延迟槽 `0x836E4 ldi #5,r0`、`0x836E8 stb r11` 写 `[0x4003E]=5`；bit0=0→跳过 `0x836E0`，经 `0x836E6 ldub r9` 把 `[0x455D7]` 写入 `[0x4003E]`。零桩真实 ROM 6 组 `([r8] bit0,[0x455D7])` 与模型 0 失配；门 `0x880AC` 5 组 `(e,f)` 与 `gate_880ac` 0 失配：`(5,0)/(5,3)→0`、`(0,3)/(4,3)→0x04`、`(0,2)→0`。④ 更正 R16：`0x4003E` 存在寄存器间接写者 `0x82692/0x826A0`、`0x83D42/0x83D4A`、`0x876E2/0x87700/0x87708`（`0x87686` 路径，`0x87708` 写 `[0x4003F]=[0x40040]`），R16 近邻启发式漏检；静态清单逐一核对已知写者函数，非全 ROM 穷举，运行期实际写者由动态 `stw` 覆盖。⑤ B 末态 `D44B..D44E=40 00 00 40`、`mode=2`、`0x17B15A` 命中 1 次、`t7_state=0x100004`、`done=0`，与 R273 一致。⑥ 反事实（纯函数，不写真实 RAM）：`(e=5,f=0)`→`gate=0`→`apply_9eaf2(0x40,0)=0x40`→B `wait_loop`；仅翻到 `(0,3)`→`[0x3F5D5] bit2=0x04`→`0x44`→B `success_bit2`；`(5,3)=0`、`(0,2)=0`，非恒真。P1 §1 仍 `[OPEN]`（7 PASS）。下一步：追 `0x8542C`/`0x8ACDC` 上游调用上下文与 `[0x455D7]`、`[0x4003F]>2` 的自然来源，或转 §一.2 按键事件环。见 [`r274_4003e_4003f_natural_writer.md`](results/analysis/r274_4003e_4003f_natural_writer.md)。
**R275 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承接 R274 并修正其调用者归因（R274 据单一 `0x8542C` 包装推测 `0x8544A`/`0x8ACB2`，本轮动态证伪）：① 全 ROM 解码 `ldi #0x83522,r12`+`call r12` 共 7 个静态站点（`0x8449A/0x8466C/0x8484E/0x84F2A/0x8544A/0x85E2C/0x85F24`）；真实 A+B 桥 C1 `reglog(0x84900,0x84F2A,0x8544A)`：`0x84900`=82、`0x84F2A`=82（相等）、`0x8544A`=0。`0x84900` 由 `0x80864 ldi #0x84900`+`0x80868 call`（条件 `[0x3F40C]` bit1）调用，尾部 `0x84F20 call 0x831F8`→`0x84F26 ldi #0x83522`→`0x84F2A call`→`0x84F2C ldi #0x83800`→`0x84F30 call`→`0x84F38 ret` 为全分支汇合，故每次调用都无条件调 `0x83522`。② `[0x40042]` bit0 启动置位：helper `0x82F2E`（`0x82E2A` 在 `0x82E5A call`）入口 `0x82F2E ldi #0x40042,r4`、`0x82F32 ldi #0x455D4,r5`，`0x82FF6 btstl #1,r5` 测 `[0x455D4]` bit0，0→`0x82FFA borl #1,r4` 置 bit0，1→`0x82FFE bandl #0xE,r4` 清 bit0；零桩真实 ROM Oracle O1 12 组与 `bit0=NOT [0x455D4].bit0` 0 失配。真实 C2：`0x82F2E` 恰 1 次、`0x84900`=83、`0x83522`=84；`stw [0x455D4..0x455D7]`：`[0x455D4]` 全程 bit0=0、`[0x455D7]` 全程写 0（`0x836D8` 反复写 0）、`[0x455D6]` 由 `0x8358C` 写 5（来自 `[0x4003E]`，非 `[0x455D7]`）。C1 `stw [0x40042]` 非启动 496 行首次置 bit0 为 `0x82FFA` 0→1，此后 `0x831E6/0x831EC/0x84962/0x84964/0x849BA/0x849BC` 全保 bit0=1，`0x8492A` 0 行。③ 唯一清位门 `0x84900` 内 `0x84922 mov r9,r0`（r9=0x3F7B5）+`0x84924 add #2,r0`+`0x84926 btstl #2,r0` 测 `[0x3F7B7]` bit1，1 才由 `0x8492A bandl #0xE,r8` 清 `[0x40042]` bit0、`0x8492C borl #1,r10` 置 `[0x455D4]` bit0；零桩 Oracle O2 5 组 0 失配。`[0x3F7B7]` 仅由 copy 写者 `0x99712/0x99792` 从 `[0x3FDF9]=[0x3FDF6+3]` 写入；真实 C3 `reglog(0x8492A,0x99712,0x99792)`：`0x8492A`=0、`0x99712`=1、`0x99792`=8，`stw [0x3F7B7]` 非启动 9 行全 old=new=0——与 R134 已证 `[0x3FDF6]` 流缓冲全零（`mem[0x6]` bit2 门关闭唯一间接写者 `0x8E83C`）一致。④ 第二条件仍失败：Oracle O3 证 bit0=0 且 `[0x455D7]=0` 时 `0x836E6/0x836E8` 写 `[0x4003E]=0` 且不改 `[0x4003F]`；自然 `[0x4003F]` 被 bit0=1 路径写成 0，门 `(0,0)` 仍 `f>2` 不成立，仅 `(0,3)` 得 `0x04`。反事实 D5：自然 `(5,0)`→`0x40`/wait_loop，清 bit0 得 `(0,0)` 仍 0，仅 `(0,3)`→`0x04`→`0x44`/success_bit2，非恒真。⑤ 三次真实 A+B 桥均 `phase=spi`、`b_count=785`、`0d0140b1`/`0e03400000ae`、B `D44B` 首字节 0x40、`mode=2`、`0x17B15A` 命中 1 次、末态 `STATE_WAITING(0x100004)`。P1 §1 仍 `[OPEN]`（11 PASS）。下一步：追 `[0x3FDF9]` 上游 `mem[0x6]` bit2 门自然打开条件，以及 `[0x4003F]` 自然值 `>2` 的来源（`0x87708` 写 `[0x40040]` 等）。见 [`r275_84900_caller_40042_bit0.md`](results/analysis/r275_84900_caller_40042_bit0.md)。

**R276 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承接 R275 留下的 `[0x4003F]>2` 上游 `[0x40040]` 写者审计：① 全 ROM 直接引用 `#0x40040` 恰 8 处（`0x83250/0x83536/0x876FC/0x8BD58/0x8C2B6/0x8C350/0x9801A/0x9DD24`），唯一直接写者为 `0x8324E`（`0x83250 ldi #0x40040,r4`）的 6 个 `stb r4,r0` 站点：`0x832B0/2C0/2D0/2E0/2F4/2F8` 分别写 0..5；阈值表 `[0xF42B7..0xF42BC]=00 50 3C 28 14 00`（`[0xF42B8..BC]=80,60,40,20,0`，`[0xF42B7]=0`），输入 `[0x3F41C]`、状态 `[0x3F777]`。零桩真实 ROM Oracle O1（`0x8324E→0x832FA`，256 组 score 全扫 + 64 组 `old=5/[0x4557E]/[0x3F7C0]` 组合共 320 组）与 `model_8324e` 0 失配，分档 `>=80→0, >=60→1, >=40→2, >=20→3, >0→4, ==0→5`；旧值 5 仅在 `([0x4557E] bit7 && [0x3F7C0] bit7/bit3) || ([0x4557E] bit6 && bit3)` 时重算，否则保留 5。② `0x8324E` 全 ROM 仅两个 `call ... -> 0x8324E` 站点 `0x82E04/0x83208`；`0x83208` 位于 `0x831F8`，由 `0x83204 btstl #2,r8` 测 `[0x40042]` bit1 门控，且 `0x831F8` 由 `0x84900` 尾部 `0x84F24 call r12` 调用。`[0x40042]` bit1 唯一置位点 `0x82F2E` 的 `0x82FF0 borl #2,r4` 需 `0x82FE8 btstl #2,r5`（`[0x455D4]` bit1）与 `0x82FEC btsth #8,r4`（`[0x40042]` bit7）同时为真，否则 `0x82FF4 bandl #0xD,r4` 清位；24 组 Oracle O3 与 `model_82fe8` 0 失配；全 ROM 直接引用 `#0x40042` 共 36 条，仅此处置 bit1。③ `0x87686` 路径的 `0x87708` 把 `[0x40040]` 拷贝到 `[0x4003F]`（同时 `0x87700` 写 `[0x4003E]=1`，更正 R275 末句「写 `[0x40040]`」的笔误），需三重门：`0x876BE btsth #1,r7` 测 `[0x45582]` bit4（QEMU 语义掩码 0x10，非 bit8）、`[0x40042]` bit0+bit1、`[0x3F7B7]` bit1；7 组 Oracle O2 与 `model_876be` 0 失配，仅全开才拷贝。④ 真实 A+B 桥 C1 `reglog(0x8324E,0x83208,0x87686)`：三者均 0 命中；`stw [0x40040]` 仅 1 行启动清零 `0x80518 old=new=0`、非启动 0 行，自然 `[0x40040]` 恒 0。C2 `reglog(0x82FF0,0x83208,0x87708)`：三者均 0 命中；`stw [0x40042]` 863 行（非启动 862 行）全部 `new & 0x02 == 0`（bit1 恒 0），并复现 `0x82FFA` 置 bit0 行。两桥均 `phase=spi`、`0d0140b1`/`0e03400000ae`、B `D44B` 首字节 0x40、`mode=2`、唤醒 1 次、末态 `STATE_WAITING(0x100004)`（`b_count` 793/1018 为时序波动）。⑤ 反事实 D4：自然 `[0x40040]=0`、`[0x40042]=0x01`、`[0x3F7B7]=0` 时 `0x8324E` 不被调、`0x87686` 不拷贝 `[0x4003F]` → `gate_880ac(5,0)=0` → `0x40/wait_loop`；假设 score=20 得 `[0x40040]=3` 且三重门全开使 `[0x4003F]=3` 才得 `0x04` → `0x44/success_bit2`，非恒真。P1 §1 仍 `[OPEN]`（11 PASS）。下一步：审 `[0x40042]` bit7 与 `[0x455D4]` bit1 的自然置位链，以及 `0x83522` 内非尾部分支拷贝 `[0x40040]` 到 `[0x4003F]` 的其它门。见 [`r276_40040_natural_writer_5level_gate.md`](results/analysis/r276_40040_natural_writer_5level_gate.md)。

**R277 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承接 R276 下一步①，闭合 `[0x40042]` bit7 与 `[0x455D4]` bit1 的置位/清位门：① `[0x40042]` 直接引用 36 条，指针 def-use 扫描得 bit7 置位点仅 `0x82C96`、`0x82E02`（两处 `borh #8`），清位点 `0x83D28/0x84964/0x867EA/0x86DC2` 加自门控空操作 `0x8286A`（`0x8285E btsth #8,r9; 0x82860 bne` 仅 bit7=0 进入），无 full-byte 写者。`0x82C96` 在 `[0x40010]` bit6=1 且 `[0x455CC]>>6==1` 时置 bit7 并清 `[0x455D0]` bit7（hi==2 置 bit6 并清 `[0x455D0]` bit6），O1 192 组 0 失配（set 16/8）；`0x82E02` 在 `[0x455CC]>>6==1` 且 `[0x3F413]` bit7=0/bit3=0 时置 bit7（hi==2 且 bit6=0/bit2=0 置 bit6），O2 270 组 0 失配（set 24/12）。② 四个清位门：`0x83D28` 需 `[0x455ED]` bit2=1（`0x83D00 mov r9,r0; add #1; btstl #4`，r9=`0x455EC`），清 `[0x40042]` bit1/bit7、`[0x3F413]` bit7、`[0x45573]` bit7 并写 `[0x455C1]=0`/`[0x4558C]=0`/`[0x4003E]=5`/`[0x4003F]=0`（O3 12 组 0 失配）；`0x84964` 需 `[0x3F7B6]` bit5=0（`0x84932 btsth #2,r0; 0x84934 bne`），清 `[0x40042]` bit1/bit7、`[0x3F413]` bit3/bit7、`[0x45573]` bit2/bit7、`[0x455C1]=0`/`[0x4558C]=0` 并清 `[0x455D4]` bit1（O4 12 组 0 失配）；`0x867EA` 需 `[0x455CC]>>6==1`，清 `[0x40042]` bit7 并置 `[r7]` bit3（Oracle 置 r7=`0x3F413`），hi==2 清 bit6 并置 bit2（O8 30 组 0 失配）；`0x86DC2` 需 `[0x455C1]>=2`（`0x86DBA cmp #2; 0x86DBC blt`），清 `[0x40042]` bit1/bit7 与 `[0x45573]` bit7（O9 36 组 0 失配）。③ `[0x455D4]` 直接引用 18 条，bit1 置位点 `0x82F54/0x830CE/0x84CE6/0x84E6E`、清位点 `0x82F58/0x830D2/0x84976`，full-store 6 处 `0x82F82/0x8317C/0x84CA8/0x84D3C/0x84E40/0x84E8A` 均以 `0xF3` 掩码保留 bit1；`0x82F2E` 头部按 `[0x3F7B6]` bit5 置/清 bit1；`0x830BC→0x830D6` 仅 `[0x455CE]>8` 时按该 bit5 置/清（O5 112 组 0 失配）；`0x84CC8→0x84D06` 仅 `[0x3F7B6]` bit5=1、`[0x40042]` bit1=0 且 `[0x455C6]>0x20` 时置 bit1 并清计数器（O6 144 组 0 失配）；`0x84E60→0x84E70` 仅 `[0x455D0]` bit7=1 时置 bit1 并清 `[0x455D5]` bit1（O7 45 组 0 失配）。④ 三座真实 A+B 桥均复现 `phase=spi`、`0d0140b1`/`0e03400000ae`、B `D44B` 首字节 0x40、`mode=2`、`0x17B15A` 唤醒 1 次、末态 `STATE_WAITING(0x100004)`；C1 `reglog(0x82C96,0x82E02,0x84964)` 得 0/0/82，`stw [0x40042]` 497 行全部 bit7=0 且 `pc=0x84964` 82 行；C2 `reglog(0x867EA,0x86DC2,0x83D28)` 全 0，`stw [0x40042]` 503 行全部 bit7=0；C3 `reglog(0x82F54,0x830CE,0x84CE6)` 全 0，`stw [0x455D4]` 397 行全部 PC 落入静态写者集合且 `old=new=0`（自然 bit1/bit0 恒 0），`0x84976` 清位 82 行。⑤ 反事实 D5：自然门全关时 `[0x40042]=0x01`、`[0x455D4]` bit1=0、`0x82FE8` 输出 bit1=0、`0x83208` 门关；只开 bit7 置位门得 `0x81` 仍 bit1=0；只开 `[0x3F7B6]` bit5 得 `[0x455D4]` bit1=1 仍 bit1=0；两者同时打开才得 `0x83` 并开 `0x83208` 门；`0x84CC8` 阈值与 `0x83D00` bit2 门均非恒真。P1 §1 仍 `[OPEN]`（17 PASS）。下一步：追 `[0x40010]` bit6、`[0x455CC]>>6==1`、`[0x3F7B6]` bit5、`[0x455D0]` bit7、`[0x455ED]` bit2 的自然上游，以及 `0x83522` 非尾部分支拷贝 `[0x40040]`→`[0x4003F]` 的其它门。见 [`r277_40042_bit7_455d4_bit1_natural_chain.md`](results/analysis/r277_40042_bit7_455d4_bit1_natural_chain.md)。

**R278 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承接 R277 下一步「`[0x455D0]` bit7 自然上游」，本轮闭合其全部写者与置位/清位门：① 全 ROM `#0x455D0` 直接引用恰 8 条（`0x827C6/0x82A4C/0x82BE4/0x82C98/0x82CAE/0x84E60/0x84E70/0x86028`），指针 def-use 得 8 个 RMW 写者且无 full-byte 写者；bit7 置位仅 `0x8293A borh #8,r10` 与 `0x82960 borh #0xC,r10`，均在函数 `0x827BA`（全 ROM 唯一调用点 `0x81554 ldi #0x827BA,r12`，入口 `0x827D2 btstl #8,r0` 测 `[0x40008]` bit3）内；写前者前 `0x82802 bandh #3` 清 bits6/7、`0x8291A borh #4` 置 bit6；清位仅 `0x82C9C/0x82CB2`（`[0x455CC]` hi==1/2）与 `0x86032/0x8603E`（`0x86018` hi==1/2）四处。② 置位门：`0x8291E..0x8293C` 需 `[0x3F7B6]` bit5=1 且（`[0x3F7C0]` bit7/3=1 或 `[0x40042]` bit7=0）；`0x8293E..0x82962` 需 `[0x3F7B6]` bit6=1、`[0x3F7B8]` bits4/5=2、`[0x3F7B6]` bit5=1、`[0x3F7C0]` bit7=1；O1 512 组全交叉 Oracle 0 失配（bit7 224/bit6 16）。`0x82802` O2 8 组、`0x86018` O3 48 组、`0x82C82..0x82CB6` O4 128 组 Oracle 均 0 失配。③ 上游 `[0x3F7B6]` 的 bits5/6 由流缓冲拷贝 `0x9970A/0x9978A` 从 `[0x3FDF8]` 原样映射（`0x99712/0x99792` 映射 `[0x3FDF9]`→`[0x3F7B7]`；R134/R275 已证流缓冲自然全零，`0x8E83C` 间接写者被 `mem[6] bit2=0` 关闭）。④ 三座真实 A+B 桥（R274–R277 同配置、B tid7 纯函数跳板）均复现 `phase=spi`、`0d0140b1`/`0e03400000ae`、B `mode=2`、`0x17B15A` 唤醒 1 次、末态 `STATE_WAITING(0x100004)`（`b_count` 785/987/783 属时序波动）：C1 `0x827BA=1`、`0x8293A/0x82960=0`，`stw [0x455D0]` 恰 2 行 `0x80518/0x82802` 且 `old=new=0`；C2 `0x84E60=142`、`0x84E6C/0x8602C=0`（读门全走 bit7=0 分支）；C3 `0x82C06/0x82C82/0x82C9C=0`。⑤ 反事实 D5：自然输入 bit7=0；仅开 `[0x3F7B6]` bit5 即置 `[0x455D0]` bit7 并令 `0x84E6E` 置 `[0x455D4]` bit1；`0x82960` 需 bit6+bit5+`[0x3F7B8]` bit5=1/bit4=0+`[0x3F7C0]` bit7 同开。P1 §1 仍 `[OPEN]`（13 PASS）。下一步：追 `[0x3F7B6]` 流缓冲上游 `[0x3FDF8]` 的 `0x8E83C` 门（`mem[6] bit2`）、`[0x3F7C0]` bits7/3、`[0x3F7B8]` bits4/5、`[0x455CC]` bits6/7 的自然上游及 `0x83522` 非尾部分支。见 [`r278_455d0_bit7_natural_chain.md`](results/analysis/r278_455d0_bit7_natural_chain.md)。

**R279 新增实证（P1 §1，纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入）**：承接 R278 下一步「`0x83522` 非尾部分支」，本轮闭合该函数全部 `[0x4003F]/[0x4003E]` 写者与提前返回口：① `0x83522` 内 `stb r10,r0` 写 `[0x4003F]` 恰 13 站（提前口 `0x8355E/0x835CA/0x835DC/0x8360A`、主树 `0x83626/0x83642/0x8364E/0x83674/0x8367C/0x8369A/0x836A2/0x836BE`、尾部 `0x836E0`），`stb r11,r0` 写 `[0x4003E]` 恰 2 站（`0x83554/0x836E8`），提前返回口 `ldi:20 #0x8378A,r12` 恰 4 站（`0x83580/0x835C4/0x835E6/0x83604`）。② 三个提前写 5 口门：`0x835BE` 测 `[0x3F81D]` bit0、`0x835CC` 测 `[0x3F413]!=0`（同时写 `[0x3F460]=[0x3F4AE]=100`）、`0x835EE` 测 `[0x40042]` bits0..4 全 0（`btstl #1/#2/#4/#8`+`btsth #1`，掩码 `0x1F`）；`0x83554/0x8355E` 特例口在 `[0x40008]` bit3=1 时写 `[0x4003E]=5/[0x4003F]=0` 并置 `[0x3F460]=[0x3F4AE]=100`、`[0x3F412]` bit7；主树 `0x8360C..0x836D6` 全部 36 处分支目标收敛在该区间且无提前 `jmp`，8 个非尾写者必经尾部 `0x836D6 call 0x83790`；尾部 `0x836DA btstl #1,r8` 测 `[0x40042]` bit0：bit0=1 写 `[0x4003F]=0`（`0x836E0`）与 `[0x4003E]=5`（`0x836E8`），bit0=0 保留 `[0x4003F]` 并写 `[0x4003E]=[0x455D7]`（`0x836E6/0x836E8`）。③ 零桩真实 ROM Oracle O1–O6 共 707 组（`0x835BE` 4、`0x835CC` 4、`0x835EE` 256、`0x836DA` 36、整函数 7、整函数随机 400）0 失配；随机 400 组中 bit0=1 组实际命中主树 7 个非尾写站点 130 次后全被尾部覆盖为 `(5,0)`，bit0=0 组覆盖全部 8 个主树非尾写站点并保留末写值（含 1..4）且置 `[0x4003E]=[0x455D7]`。④ 两次真实 A+B 桥 C1/C2 均复现 `phase=spi`、`0d0140b1`/`0e03400000ae`、B `mode=2`、`0x17B15A` 唤醒 1 次：C1 `0x83522/0x835BE/0x835CC=84`；C2 `0x835EE/0x8360C=159/159`、`0x83626=0`；两桥 `stw [0x4003E,0x40040)` size=1 行仅 `0x836E0`（`[0x4003F]` old=new=0）与 `0x836E8`（`[0x4003E]` new=5），另各有 2 行启动 `0x80518` size=4 `old=new=0`；4 个提前口与 8 个主树非尾写站点 0 行。自然 `[0x40008]` bit3=0、`[0x3F81D]` bit0=0、`[0x3F413]=0`、`[0x40042]&0x1F!=0`、bit0=1。P1 §1 仍 `[OPEN]`（11 PASS）。下一步：追 `[0x3F81D]` bit0、`[0x3F413]` 非 0、`[0x40008]` bit3 的自然上游及主树首门 `[0x40042]` bit1（R276 已证需 `[0x455D4].bit1 && [0x40042].bit7`，自然均 0）。见 [`r279_83522_non_tail_branch.md`](results/analysis/r279_83522_non_tail_branch.md)。

**当前可直接选点的 P1 子项**：① Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 在真机/纯底座下的自然写入源（R219 闭合 3 处 `sys_set_flg(1,0x4000)` 纯底座全 0 并勘误 R170；R220/R221：`0xADFC2` 由常量 `0x3F0EA` 跳过 `wai_flg(4,0x4,2)`，共享槽 `[0x3F040]` 中 `0xAD431` 与 vec `0x19` 窗口互斥，而该 vec `0x19` 完全来自桥接默认诊断 RLT50（500 ms），无自然源；R217 闭合 G6→`0x8C712` 是 `/install` 链唯一可通过 `stacd` 门的通道，R214/R216/R217/R219/R220/R221）；R229 补齐 A UART0 `D300_A_UART0_IRQ=1`→vec `0x1B` 接线后，外部 `"SS"` 可触发 ISR `0x080BD4`，但 `[0x3F048]` 仍为开机回调 `0x88A96`，`0x899A0` 装配 `0x89B60` 上游未证）；② A 侧 `[0x560].bit3` 与 A-vec `0x25` 的自然来源/对端器件（R189）；③ writer1 上游检查门 `[0x44C92].bit7`/`[0x3F3FE].bit1` 的自然解锁与 Task 9 模式分派两道外部门（R215 已闭合 `sel==3` 固件侧唯一武装链 `0xE3CE4→0x8A5CC→0x8A62E sta_tsk(9,0x302)→0xAD74E`，R218 已闭合 `0xE3CE4` 分派器静态激活链（表 53 项、Task2 门、`[0x3FE66]` 1 读 2 写、4 处 `sta_tsk(2,0)` 纯底座全 0），并勘误 `[0x3F4CA]` 存在派生固件写者 `0x8A646=5`、handler 与下游有效 mode 交集唯一 `0x20`；R223 已闭合 4 处 `sta_tsk(2,0)` 的开机回调分派器 `[0x3F15C]`/`0xE6908`/`[0x41A5E]`（k=7/8/9 0 次），下一步追 `[0x41A5E]` 的自然写者与 `0xACC9C` 上游请求来源及两解析器协议帧真机上游，R210/R213/R218/R222/R223；R205 证 `0xB57F8` 三重门非阻塞且两调用者在等待下游、仅 `0xAF750` 稀疏自然可达；R224 闭合第三写者 `0xB6664` 与 `[0x458F0].bit7` 唯一静态置位点 `0xB6560`（`0xB5F2C`）上游，纯底座全 0；R207 证 flag10 `0x4400` 两窗均自然满足而 `0xADEE8` 0 命中，排除等待本身）；④ KI#191 真机 0x68000110 递增频率以校准 `D300_B_TICK48_PERIOD_US`（R196）；⑤ A-vec `0x11` 外设请求线（R201/R202）；⑥ `[0xB1].bit6` 外部锁存位的真机源，并须与 vec `0x3E` 一次性 FRT IRQ 时序一起考虑（R209/R211：bit6 全镜像 0 置位、仅 4 处 `bandh #0xb` 清零，bit4 自然置位 `0xAF470` 晚于唯一 ISR ≈2.46e9 步，故仅补 bit6 不足以打通）；R279 已闭合 `0x83522` 非尾部分支与提前返回口（未闭上游：`[0x3F81D]` bit0、`[0x3F413]` 非 0、`[0x40008]` bit3、`[0x40042]` bit1 主树首门）。另见 §一.2/§一.3 按键与辅助 DMA 的 P1 边界。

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
  当前 `audit_assertions.py` 覆盖 **446 个已提交探针**（0 FAIL / 76 条既有 WARN）；逐轮审计计数枚举（R23–R40）见 [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) §D。
- **观测替代 PASS**：`probe_aux_dma_semantics.py` 的 10 条 reglog 统计是 INFO；恒真断言
  `check(..., True)`/`or True`/`assert True`/自比较/`assertTrue(True)` 已由
  `audit_assertions.py` 拦截（当前 `qemu-fr/tools` **446 个已提交 `.py` 探针 PASS，0 FAIL / 76 条既有 WARN**，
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
| 断言与边界审计 | 当前 **446 个已提交探针 0 FAIL / 76 条既有 WARN**；`audit_boundaries.py` 实测 `env_total=694`/`device_vars=320`（含 R200 `D300_A_SER560*`、R190/R206/R212 模型旋钮）`/`undocumented_device=32`（余 32 个全为历史 R21–R41 探针工作目录/保留变量；语料含报告子串匹配，计数随报告文字有 ±1 浮动） | `test_tautology_audit.md`、`boundary_audit_round2.md` |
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

`results/analysis/` 当前含 **432 篇专题报告**（`*.md`，不含 README）+ `ui_gallery.html`
（180 条屏幕索引）+ `screens/`（243 张 PNG）+ `artifacts/`（JSON/日志与 `r3_*`–`r279_*`
子目录，331 个）+ `round2_logs/`，另有 `results/round2_logs/` 原始证据日志。完整清单与生成方式见
[`results/analysis/README.md`](results/analysis/README.md) 和 [`results/README.md`](results/README.md)。


## 五、历史归档与引用

- [`docs/archive/known-issues-round-log-r191-r235.md`](docs/archive/known-issues-round-log-r191-r235.md)：`近期轮次` 单元格早期摘要段（`**R235**` 起至单元格末尾原文，R250 为守住 100 KiB 上限原样迁入）。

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
