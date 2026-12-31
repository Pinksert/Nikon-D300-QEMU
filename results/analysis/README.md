# results/analysis —— 专题报告、屏幕截图与机器产物

本目录集中存放 D300 模拟器各轮开发/逆向的**专题报告**、**真实固件屏幕截图**和**自检/机器可读产物**。

## 目录结构

| 路径 | 内容 | 当前数量（2026-12-31） |
| --- | --- | --- |
| `*.md` | 专题报告：逆向结论、模型合入记录、探针与实测报告 | 417 篇（不含本 README 与 `round-index-*.md`） |
| `ui_gallery.html` | 三语（中 / 英 / 日）单文件 HTML 画廊，内嵌 180 条屏幕索引与 metadata；图片以相对路径 `screens/...` 引用，浏览器离线直接打开 | 1 |
| `screens/` | 640×480 8bpp 灰度 PNG：每张固件屏幕 `ui_ctx_<name>_fb0.png`，以及拼图总览 `ui_gallery_contact_sheet.png`、分页总览 `ui_gallery_page_01..09.png` | 243 张 |
| `artifacts/` | 机器可读产物：屏幕清单、自检 JSON、语言表 JSON、初始化日志、gate 日志等（含 `r3_*`–`r264_*` 子目录） | 312 个子目录（含 `r258_cmd0d_table_entry_bit13_gate_closure`、`r259_checksum_valid_uart1_frames_task1_task6_gate`、`r260_task1_post_wait_chain_task6_mode4_dispatch`、`r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain`、新增 `r261_task1_post_820de_c940_task4_mode3_sleep` 、本轮 `r264_mode_byte_writers_and_natural_entry_paths`） |

> 报告正文里提到图片/JSON 时，相对本目录的路径为 `screens/<名字>.png`、`artifacts/<名字>.json`；从仓库根写全路径即 `results/analysis/screens/...`、`results/analysis/artifacts/...`。

## 怎么找

- **看真实固件界面**：打开 [`ui_gallery.html`](ui_gallery.html)（支持按 name/ctx 搜索、来源筛选、三语切换）；总览拼图见 [`screens/ui_gallery_contact_sheet.png`](screens/ui_gallery_contact_sheet.png)。
- **看屏幕对应的上下文**：[`artifacts/ui_gallery_manifest.json`](artifacts/ui_gallery_manifest.json) 记录 180 条 `name / ctx / fb0_nonzero / source`；[`artifacts/ui_gallery_pages.json`](artifacts/ui_gallery_pages.json) 记录每页分页总览的索引区间。
- **找某条结论**：按主题查下表（或查上方完整逐轮索引），或直接在本目录 `grep` 关键词；最近 11 轮速查见下节。

## 逐轮报告索引与最近速查

- **完整逐轮索引**：[`round-index-r28-r198.md`](round-index-r28-r198.md)（Round 28–198 逐轮新增表）、[`round-index-r199-r222.md`](round-index-r199-r222.md)（Round 199–222 逐轮报告，已合并原分散索引并去重升序排列）与 [`round-index-r249-r250.md`](round-index-r249-r250.md)（从最近速查表迁出的 Round 249–250 两行）。
- **收录口径**：本页主题分组收录常用专题报告行，未在主题表单列的较早报告全部收录于上述逐轮索引；主题表与上述逐轮索引及最近速查表合计覆盖全部 **417 篇**专题报告。下方按最近轮次保留速查行（旧轮次定期迁入上方逐轮索引），新增轮次按规范追加并定期迁出旧行，不再无限膨胀。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R264 | 纯只读零 C/H 承接 R263 下一步①：`0x9F59F8B8` 全 ROM 9 处 4 B 引用含 6 直接写者（0/0/1/2/3/4）与 1 取地址返回器；写 0 的 `0x17A60E`/`0x17A6B6` 仅由 screen 266 init `0x21C1D8` / screen 260 init `0x2484FA` 引用，经 wildcard `B300/A300/S/_WT4` 与 `[0x9F59F90A+0x14]` 门控进入 mode 1/2/3/4；B-only 自然 12 s×4 组 `stw [0x9F59F8B8]` 均仅 1 行 PC `0x40384` boot 清零 old=0/new=0（49235 步），screen init 与 6 写者 0 命中（同组正对照命中），P1 仍 OPEN（14 PASS） | [`r264_mode_byte_writers_and_natural_entry_paths.md`](r264_mode_byte_writers_and_natural_entry_paths.md) |
| [r263_ui_action_dispatch_source_and_gate_identity.md](r263_ui_action_dispatch_source_and_gate_identity.md) | 12 PASS / 0 FAIL | R263 纯只读、零 C/H 改动承接 R262 下一步①：`0x272488` 非独立表，而是 boot 从 ROM `0x26F534` 整块复制到 SDRAM `0x9F5AF7D8`（`0x11C48` B）的 1290×12 B 大动作表索引 914–993 段（`0x272488 -> 0x9F5B272C`；全 ROM `0x272488`/`0x9F5B272C` 立即数引用 0，仅 `0x9F5AFC54` 基址 210 处）。资源块扫描 187 个有效静态 UI context，仅 screen 267/C1 `0x9F5BCF20`（行表 `0x9F5BCF40`，row0/1=975/974→`0x21CB2C`）与 screen 261/C2 `0x9F5BDA50`（行表 `0x9F5BDA70`，row0/1=960/961→`0x248D66`）命中；负对照 screen 216 对话框行 879..888 全指 `0x24A4E6`。两常量实为 context 行表基址（`C+0x1C`）：包装函数算 `rowptr=u32[C+0x1C]+((extsh(u16[C+0x0E])+extsh(u16[C+0x0C]))<<4)` 并与常量比较，仅 row0（S=0、flag=3）通过并调 `0x17AC50`，row1（S=1、flag=1）被 `bne` 短路。真实 QEMU B-only 启动 HMP `pmemsave` 4 区域逐字节等于 ROM；自然 12 s×2 中 `stw [0x9F5A3118]` 仅 boot PC `0x40384` 写 0，`reglog` 同 PC 命中而两包装函数 0 命中，P1 仍 OPEN |
| [r261_task1_post_820de_c940_task4_mode3_sleep.md](r261_task1_post_820de_c940_task4_mode3_sleep.md) | 15 PASS / 0 FAIL | R261 纯只读、零 C/H 改动承接 R260（叠加于并发 R262 之后）：`0x820DE` 第三段等待 `0x8216A` 返回后 `0x8216E btstl #1` 测 `[0x3F0EA]` bit1 并由 `0x82170 bne` 短路到 `0x821C2`；fallthrough 取 `[0x3F7B5]` bit3、写 `[0x3F410]` 并测 `[0x3F0EB]` bit2 才走 Task 7 路径。汇合后两次 `call:d 0x8C940`（`r4=0` 清 flag1 `0x8000` 并以 `stacd=0x8803` 启动 Task 4 mode3、`r4=1` 等待 flag1 `0x8000`），Task 4 入口 `0x8C486` 末次 `r4=0x8803` 且 `[0x3FF5F]=8`；退出块 `0x8C5EC`→`0x8C600 set_flg(1,0x8000)`→`0x8C602..0x8C60A` 清 `[0x3FF5F]`+`ext_tsk`。可达性闭包：`0x888A2` 仅经 `0x880FE` bit2→`0x88192→0x887A8` 到达，`0x820DE`/`0x8C940` 结构上到不了。纯函数 4 项全枚举/边界 0 失配且正反例非空。真实 QEMU 8 组串行（post/task4 各 2×22 s、bound/neg 各 2×15 s）：`post` 2/2 命中 `0x8216A→0x821C2`、`0x8C942` r4 依次 0/1、`stw [0x3F0EA]` 见 bit1；`task4` 2/2 命中 `0x8C94E`/`0x8C96A`/`0x8C486(r4=0x8803)` 且 `0x8C94C` 写 8；`bound` 2/2 `0x888A2`/`0x9EBE0`/`0x89632` 全 0；`all0` 负对照 2/2 全 0 且 `rx80>0`；8 组 `phase=spi/error=null` 且 `0<rx80<=脚本总字节`。Task 4 mode3 退出 `0x8C600→0x821D2→0x813D4` 受 Task 5 `[0x3F074]` 槽竞争随机，仅作探索性边界；P1 仍 OPEN |
| [r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.md](r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.md) | 14 PASS / 0 FAIL | R262 纯只读、零 C/H 改动（并发让号 R261 顺延）：闭包 `cmd 0x0D` 的 B 生产门与 A RX 契约及 bit14 下游。B 侧 payload `0x9F58D44E`（表 `0x1BC020` entry 13，16 B 步长）6 个修改点均经通用槽 poster `0x12E6F8(r4=0x0D)` 入槽，其中仅 `0x17AC50` mode 1/4 产 `0x80`、mode 2 产 `0x40` 满足 A 侧 `0xC0` 掩码（mode 3 与默认支路不产）；`0x17AC50` 全 ROM 仅 2 处指针引用，受 `0x21CB2C`/`0x248D66` 内 `0x9F5BCF40`/`0x9F5BDA70` 指针等式门与描述符表 `0x272488` 4 个 `(1,0x6075,1/3)` 项封闭约束。A 侧真实 ROM 交错 Oracle 证明：须 `[0x41A5C]=0`、首字节 `0x0D` 且全帧加和 `==0xFF`，合法帧（如 `0D 01 80 71`/`0D 01 40 B1`）经 `rem` 归零唤醒后由 `0xAD030`→`0xA1C40`→`0x9EAF2` 置 `0x3F8C7` bit14（`payload=0` 虽过前两步仍不置）；R60 只改首字节 `[0D 03 31 31 31 68]` 因校验和 `!=0xFF` 得 `0x41A56=0x09` 被 bit3 跳过 `0xAD030`；`0x880AC` 自身 0 次 OS SVC，`sta_tsk(2,0)` 属 `0x0E` 链 `0x880CA`。自然 60 s 串行基线 `b_count=765`、`0xAD0B0`/`0xAD0CA` 各 30 且 23 种命令无 13、`(0x3F8D1,0x20)` 写 0、`0x9EB62` 命中 0，P1 仍 OPEN |
| [r256_uart1_rie_nonfifo_rx_and_int2_handshake.md](r256_uart1_rie_nonfifo_rx_and_int2_handshake.md) | 14 PASS / 0 FAIL | R256 新增默认关 `D300_A_UART_RIE_RX`（UART1 非 FIFO `SCR.RIE` RX，纯函数 C 实编译 166,400 向量与 Python 参考 0 失配，14 项自检全 PASS）与 `D300_A_EXTINT_HS`（`ENIR0` bit2 `0→1` 触发 `+10/+20 µs` 两步引脚响应，只驱 `P62`/`INT2` 经既有 `EIRR0/ELVR0/ENIR0` 中断，零 RAM/槽写），桥接加默认 1 零改动 `a_uart1_late_burst`。静态闭环 `0x8E6FE`→`0x8E87E`→`0x8E91A`→`0x8E954` 四相状态机（仅 `0x8E9C6` 不改槽/极性重开 `ENIR0` bit2）及 200 µs D592 抢跑根因。双因子消融（仅 HS 或仅 RIE_RX）`0x8E91A/0x8E954` 严格全 0；开启后 `act_A` 5 组中 4 组命中 writer A（`0x8E91A` 7、`0x8E954` 6 次，参数 `r4=7/r5=0x2000/r12=0xFFFFFFD0`、IPL `0x1A` 零例外，每次命中后均有 `0x8C5EC` 退出块执行）；同插桩 `act_E` 4 组 `0xEB7C`/`0x9DAAA` 合计各 419（对照 `cf_rie0_E` 为 0），命中 writer A 组有 130/144 次在其后；但 `cmd 0x0E`/`0x1F`/Task 2 仍全 0，P1 仍 OPEN |
| [r257_bitmap_bit14_bit31_producer_gate_audit.md](r257_bitmap_bit14_bit31_producer_gate_audit.md) | 10 PASS / 0 FAIL | R257 纯只读、零模型改动审计位图 bit14（cmd `0x0E`）与 bit31（cmd `0x1F`）生产者门：`0x9DAAA` 顺序 18 条件 producer 后尾调 `0x9EAF2`（19 call；`[0x3F8EA]` bit5 分支会跳过 `ldi #0,r4`），自然 60 s 运行 11 批中 `0x9DAAA`==`0x9EAF2`=11、步差 2671–5146、`r4` 恒 0、`0xA1C4E=0`。`0x9EAF2` 两条 bit14 路径均卡死：Path A 需 `[0x3F9A2]` bit7/6 + `[0x3F8ED]` bit5，Path B 需 `[0x3F9A2]` bit4 + `[0x3F8FA]` bit4；宽 `stw` 证 `0x3F9A2`/`0x3F8FA` 非启动写 0、`0x3F8ED` bit5 恒 0、`0x3F8C7` bit14 写者行 0。唯一来源 `0xA1C40` 需 `[0x3F8D1]` bit5，而该位需 `0xAD0B0` 位索引 13；自然运行 `0xAD0CA` 只写索引 `{8,9,11,12}` 非空子集且不含 13，锁定死锁根因。线性反汇编 `0x3F8C9` 直接 `bor*` 写者恰 6 个（bit24–29 掩码 `{0x01,0x02,0x04,0x08,0x10,0x20}`），无 bit30/31 直接置位者，`0x3F8C7` bit14 直接写者仅 `0x888A2`/`0x9EB62`/`0x9EBD6`；自然运行位图 bit7 零写。纯函数 256 位映射 + 128 组 `eval_9eaf2_gate` 0 失配且真假均非零，反事实补 `0x3F8D1` bit5+`0x41B0E=0x80` 才置 bit14 |
| [r260_task1_post_wait_chain_task6_mode4_dispatch.md](r260_task1_post_wait_chain_task6_mode4_dispatch.md) | 16 PASS / 0 FAIL | R260 纯只读、零 C/H 改动承接 R259：静态闭包 `0x81BF4` 在 `sta_tsk(6,3)` 后两次等待（`0x81C8E` flag4 0x2000；`0x81C9C` flag9 0x1B），`0x81C9E` 后置 `[0x3F0EC]` bit7 并经 `0x81D62`/`0x81DD6`→`0x81D28` 深路径返回；Task 1 `0x8138A`→`0x813BC` 进入 `0x820DE`，`0x8211C sta_tsk(6,4)` 后顺序等待 flag4 0x2000/flag9 0x80/flag3 0x2000，Task 6 mode3/mode4 在 `0xA6AFC`/`0xA6BBE` 分别 `set_flg(4,0x2000)`。纯函数 1024 组 OR-wait / 256 值 r8 分派 / 56 场景链模拟均与独立参考 0 失配且正反例非空。12 组串行 15 s 真实 QEMU（bridge `a_uart1_preload_pause` 首帧预装载 + 2 ms 帧周期 `all8` 合法帧）：四个正例组各 2/2 命中本组三 PC，`stw [0x3F0EC]` 见 `0x80`；`all0` 负对照 2/2 全 0 且 `rx80>0`；12 组全部 `phase=spi/error=null` 且 `0<rx80<=脚本总字节`；但 `0x888A2`/`0x9EBE0`/`0x89632` 仍严格全 0，P1 仍 OPEN |
| [r259_checksum_valid_uart1_frames_task1_task6_gate.md](r259_checksum_valid_uart1_frames_task1_task6_gate.md) | 14 PASS / 0 FAIL | R259 未改任何 C/H（桥接仅加可选参数 `a_uart1_custom_script`，默认 `None` 逐字节不变，回归 `--spi-selftest` 30/30 PASS）：从 `0xE6908` 12B 描述符 `+3` 槽号与 `0x3F15C` 处理表精确解析 cmd `0x0E`→`0x9EBE0`、cmd `0x1F`→`0x89A26`、cmd `0x0D`→`0x880AC`。闭环 `cmd 0x0E` 经 `0x880CA`（仅 `0x9EBE0` 内 3 处调用）映射 `[0x3F9A3]`→`[0x3F5D4]` 并 `sta_tsk(2,0)` 重启 Task 2；Task 2 循环调 ASCII 表分发器 `0x898AA`（12B 记录 `cmd_code/sub_id/fn/arg16`）并经 `0x8966E` 调 `0x880FE`（另两个入口为 ASCII 处理 `0x8B100`/`0x8B188`）串行 `sta_tsk(6,3/4)`+等 `flag4 0x2000`（Task 6 mode 3/4 在 `0xA6AFC`/`0xA6BBE` 置旗后经 `0xA6E14` `ext_tsk` 退出），bit2 支路独立走 `0x888A2` 置 bit14 并关 `ENIR0` INT3；`cmd 0x1F` 为 `0x41952` `'S'` 头 / `0x89AD2` 表查找解析器。自然断链在 Task 1 启动一次性 `0x8155A` 测 `[0x3F7B5]` bit3：默认 `55 57` 字节通不过 `0x8E6C4` 加和校验（`0x8E6F8` 置 `0x3F7C9` `0x84`），使 `0x8E83C` 拒拷 `0x3FD60` 环帧到 `0x3FDF6`，`0x3F7B5` 恒 0。外部 UART1 socket 发送 14B 全 `0x08` 载荷+`0x98` 校验帧（每字节 bit3 均为 1）后，`T6A` **8/8** 组同运行执行 `0x81B4A`/`0x81C7C`(`sta_tsk(6,3)`)/`0x81C90` 各 1 次且 `0x3F0EB` bit2 置位步（0.902–0.946 亿）均早于 `0x81C7C`（1.982–2.122 亿）；`GATE` 4/6 组检查时刻 `[0x3F7B5]`=8 且 6/6 严格满足 bit3⇔`0x8156C`⇔`0x81374` 双向等价。默认 `55 57` 负对照 4/4 全 0、全零合法帧 `all0` 单变量负对照 4/4 全到检查点却 0 开门，而 `BOUND` 中 cmd `0x0E`/`0x1F`/Task 2 仍全 0（P1 仍 OPEN）。S5 含 60,000 向量 0 失配与 10,000 构造/破坏往返测试 |
| [r258_cmd0d_table_entry_bit13_gate_closure.md](r258_cmd0d_table_entry_bit13_gate_closure.md) | 13 PASS / 0 FAIL | R258 纯只读、零模型改动闭包 bit13/`[0x41B0E]` 上游：`0xAD030` 在 `0xAD0A8` 延迟槽把 `[0x41A5E]` 装入 r4 调 `0xAD0B0`（基址 `0x3F8D0`），只有 cmd `0x0D`(13) 置 `[0x3F8D1]` bit5。命令表 `0xE6908` 80 项×12B 中 entry 13（cmd `0x0D`）`fixed_len=0/payload_len=1/k=7/src=0x3F9A2/dst=0x41B0E` 是唯一 `dst=0x41B0E` 表项，全镜像 `#0x41B0E` 立即数静态引用仅 `0xA1C48` 读点，故 `[0x41B0E]` 是 cmd `0x0D` 的 1B payload 槽而非独立共享块/DMA；entry 14（cmd `0x0E`）3B 固定拷贝占 `0x41B0F..0x41B11`，与 entry 13 合力解释宽 stw 的 4B 未写缺口。真实 QEMU late12 90 s（`b_count=881`）：`0xAD0B0`/`0xAD0CA` 各 30、`0xA1C40` 14；r4 集合 23 个不含 13/14/31，30 对 `0xAD0CA` 与 r4 推导完全一致且无 `(0x3F8D1,0x20)`；`0x41B00..0x41B1F` 宽 stw 见 `0xAD716` 写 28 邻槽字节而 `0x41B0E` 非启动写 0。纯函数 8 例与独立参考 0 失配：仅 cmd `0x0D`+首 payload 含 bit6/7（0x40/0x80）经 `0xA1C40` 与 `0x9EAF2` Path A 置 bit14，payload=0/0x3F、count=0、cmd `0x01`/`0x0E` 均不置位，13 PASS，P1 仍 OPEN |
| [r255_uart1_fcr0_window_late_rx_loss.md](r255_uart1_fcr0_window_late_rx_loss.md) | 14 PASS / 0 FAIL | R255 纯只读、零模型改动闭环纯 INT3 引脚驱动下晚期外部 UART1 字节到 `vec 0x23` 的 FCR0 窗口损耗：11 组运行中 socket 字节全部到达模型（`rx80 == 14+2*late_pairs`）、`raise RX IRQ == CPU 受理 vec 0x23`、每次 `vec 0x23` 到达时 `FCR0.FE1=1`。早期槽回调 `0xA6938` 在 `0xA6958` 写 `FCR0=0` 关窗，桥接默认前 2 对晚期字节（`rx_fe_off=4` 字节）撞进关闭间隙后被唯一武装函数 `0x8EBA0` 的 `0x8EBBE` 写 `FCR0=0x0C` FCL 冲刷，仅 4 对在开 `0x01` 窗口触发 `vec 0x23`→`0x8ED40`（自关 FCR0）→`0x8ECCC`（自清两槽）→`0x8ECFE` 唤醒 Task 4 4 次，第 5 次 `0x8EB7A` 在 FCR0/槽均已重装就绪下因外部字节耗尽而永久阻塞（5 进 4 出）。推迟起始至 13s 的 8 对组实现 0 字节撞关窗、8/8 对触发 IRQ（`vec 0x23` 总 15 次、FCR0 分布 `{0x0F:7,0x01:8}`）、Task 4 醒 8 次、`0x9DAAA` 8 次（独立链组 8:8:8）；12 对加密组把有效晚期 IRQ/唤醒/`0x9DAAA` 推至 11 次（独立链组 11:11:11），但 `cmd 0x0E`/`0x1F`/Task 2 仍全 0，位图 10 字节末值全 0、生产者末写 0.58344 ≤ 清位末写 0.59088 而 picker 空转到 0.99883。另记录 `dmov` MMIO 写 `FR-STW` 双发口径及相邻去重方法 |
| [r254_extint_p6_gate_and_int2_callback_phase.md](r254_extint_p6_gate_and_int2_callback_phase.md) | 11 PASS / 0 FAIL | R254 落地默认关独立 P6 定时器 `D300_A_EXTINT_DRV_P6_HALF_US`（仅改 `d300_extint.c` 双语开关文档，不改 `nikon_d300.c`）：须 `EXTINT=1`+`DRV=1`+`P6_MASK!=0`，`>0` 时按钳位 `1..1000000` us 半周期只翻 `ext_pins6`（不触 `int_pins`/PDR 锁存/IRQ、同步路径 NULL 守卫、复位双停、17 项自检先于 timer、默认 0 逐字节不变）。闭包 `0x8E60A`/`0x8E780`/`0x8E87E`/`0x8E91A` 的 `PDR6` bit2（`P62`）相反相位门控：`P62=1` 才配 `0x8E780`，`0x8E87E` 在 `P62=1` 早返回、`P62=0` 才清 ENIR0/装 `[0x3F024]=0x8E91A`，`0x8E91A` 需 `P62=1` 才经 `0x8E954` 置 `flag7 0x2000`；`0x8E60A` 等的 `0xE000` 另由 `0x8E9CA`（`0x4000`）与 `0x8E958`（`0x8000`，重开 ENIR0 bit2）产生。纯函数 55,296 `drv_next`/110,080 `pdr` 向量 0 失配、256 PDR6 两签名；四组 40 s bridge：`P6_MASK=0` 反事实 `0x8E60A=7` 但 `0x8E780/0x8E87E/vec0x12` 全 0，`P6_MASK=0x04`+初始 `P6=0x04`+`P6_HALF_US=1e6` 使 `0x8E780=4`、`0x8E87E=1`、`vec0x12=1`，分支组 `0x8E88C==0x8E916=3`、`0x8E8A8=0`（`early_p62_1_only`），后段组 `0x8E91A/0x8E954/0x8E958` 仍全 0（`vec0x12=1`），未到二次换槽/置 flag |
| [r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md](r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md) | 14 PASS / 0 FAIL | R253 落地默认关 `D300_A_EXTINT_DRV` 外部 INT 引脚方波驱动（仅改 `d300_extint.c` 与双语开关文档，不改 `nikon_d300.c`）：翻转只经 `set_int_pins` 走 `ELVR0/EIRR0/ENIR0` 真实状态机而不直调 `fr_request_irq`，17 项自检契约不变。关掉 `UART3_TX_IRQ` 与 `TICK2` 两 `vec 0x13` 定时器替身后，纯 INT3 引脚激励使 `vec 0x13` 受理==`0x80A6A`==`0x80A70`（657/1,327/552）且空槽落哑严格为 0（对比 `TICK2` 的 98.64% 落哑），链路活到 0.989–0.998 步比、A TDR 写与 B CTR5C 排干严格 1:1（`b_count` 最高 1,505）；INT2 引脚同步翻转但未开 `ENIR0` bit2 时 `vec 0x12` 受理、`0x80A22`、`0x8E954` 全 0。残余命令饥饿闭环：`stw` 证位图 `0x3F8C6` 生产者末写 ≤0.621 步比、清位点 `0xACFE6` 清完后全 0 而 picker `0xACDC0` 空转到 0.99984；18 调用批调度器 `0x9DAAA` 仅被 Task 4 `0x8C542` 调 4 次停在 0.608，Task 4 末代同运行卡死 `0x8EB7A wai_flg(7,0x2000,2)`（5 进 4 出，循环头停在 0.60357） |
| [r252_int3_pin_gate_and_cmd_source_starvation.md](r252_int3_pin_gate_and_cmd_source_starvation.md) | 14 PASS / 0 FAIL | R252 纯只读闭合 `INT3` 双回调 `P63` 外部引脚门控与命令源回显枯竭：基于 R251 `D300_A_EXTINT=1` 模型做单比特外部引脚 `P6=0x00` vs `0x08` 实验，`P63=0` 时 `0xAD212` 346/346 过门发送、A UART3 TX 365 字节，`P63=1` 时外部电平压过 PDR 锁存写使 A UART3 TX **严格 0 字节**、`0xAD212` 0 次、`b_count` 卡 9。按 QEMU `fr_bit_rmw` 真实掩码（`bandl #7`=0xF7 等）闭包 `0xAD58E` 三模式机（固定槽 `[0x3F028]`/`ENIR0` bit3/`ELVR0 LB3:LA3`，mode2 无视 `r6` 清槽写 0）与 `0xAD56C` 的 `PB3` 副作用写。基线 `0xAD58E` 1023 次调用严格为 3 组参数并在步比 0.54223 留 `ENIR0=0x8` 下降沿武装态后再无 `INT3` 事件。持续 `TICK2` `INT3` 脉冲反事实（`UART3_TX_IRQ=0`）把 A UART3 链与 B 写 `R` 处 `0x12F77A` 救活到 0.978–0.980 步比，但 `TICK2` 绕过 `ENIR0` 造成 98.64% 空槽落哑，固件自 0.61532 步比后不再 mode3 重装 `0xAD212`（Task 8 退出却活到 0.994），且下一命令源 `[0x41952]` 在 40% 步比后全为 `0x00`，`cmd 0x0E`/`0x1F` handler 与 Task 2 入口仍全 0 |
| [r251_extint_gpio_model.md](r251_extint_gpio_model.md) | 23 PASS / 0 FAIL | R251 P1 §1 默认关 `D300_A_EXTINT=1` 模型底座：按 FR60 MB91301/MB91260B 与 AN205262/AN205264 建模低页 GPIO 端口 6/B（`PDR6/DDR6/PFR6`、`PDRB/DDRB/PFRB`，PDR 读按 DDR 逐位选择输出锁存/外部引脚采样）与外部中断 `EIRR0/ENIR0/ELVR0`（W0C、门控、16 位大端半字四模式）；17 条真实 MMIO 设备自检全 PASS（`FR-EXTINT-TEST RESULT PASS fails=0 total=17`），真实 `d300-a` 启动观测 6 个端口寄存器首写 `02/92/64/08/08/02`，默认关与仅开 SELFTEST 均 0 条模型行；静态 327680 PDR 向量、524288 ELVR 布局向量、各 65536 W0C/ENIR 向量 0 失配；不接自然信号源、不注入伪中断，P1 仍 OPEN |
| [r248_bsm_change_restore_conform.md](r248_bsm_change_restore_conform.md) | 22 PASS / 0 FAIL | R248 P2 §4 依 AN205373 §2.2–§3.1 与 MB91460 手册 Ch.28 §5.3 确证 FR60 BSM `BSDC` 为从 MSB 扫描首个 0→1 或 1→0 相邻变化位（结果位置 1..31，无变化 32/`0x20`）：`d300_bsm_detect_change()` 改为按手册字面逐位对扫描并保留 R72 探针锚点 `diff`；新增默认关 `D300_A_BSM_CONFORM=1`（须配 `D300_A_BSM=1`）设备级 11 项 MMIO 一致性自检——8 条 BSDC 向量、AN205373 §3.1 三模式样例、ISR 打断后 BSD1 保存/恢复、非平凡恢复与 BSRR/BSD1 大端字节视图；探针静态含 131072 向量双 oracle 0 失配，动态 4 组运行验证 22 PASS、默认关/仅开 BSM 均 0 条 CONFORM 行且既有 R72 13 条自检不变；字节/半字访问与 BSD1 编码其他模式状态仍未硅级验证 |
| [r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md](r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md) | 14 PASS / 0 FAIL | R247 闭环 A UART3 TX 停摆与桥接 `spi` 被动锁存造成的跨机 TX↔RX 循环互等死锁（解释 R246 B 槽饥饿的上游链路成因）：链路活跃期零丢字节零丢中断（A TDR 写与 B CTR5C 排干严格 1:1，`479=479`/`365=365`，`remain` 峰值 0，`vec 0x1B` 受理与 `0x12FDB4` 相等）；A putc `0xAD64E` 直接调用点精确 5 处（Task 8 `0xACE7E` 与喂帧回调 `0xAD212` 内 4 处）；纠正 `0xACBDA` 经 `0xAD58E(r4=2)` 把 `[0x3F028]` **自清为 0** 而非装 `0xAD74C` 的误读；`stw`+`reglog` 同运行证实终态孤立武装——恢复定时器回调 `0xAD4F4` 末次执行（0.53583）在最后一次 `sta_tsk(8,0)` 重启（0.52423）之后把 `0xACBDA` 装入 `[0x3F028]`，晚于 `0xACBDA` 与 `0x80A54` 各自最后执行，而重启所需的 `vec 0x13` TX IRQ 再未来到（QEMU `timer_mod(u->tx_timer)` 全文件仅 `rx_poll` 内 1 处且受 62 字节 `rx_buf` 排干上限约束，Task 8 退出前 `0xAD5EA(2)` 又把 SCR 写为 `0x90` 关掉 RX 中断），`0xACAFE` 空转到 0.996 仍无重启。B 侧 `twai_flg` 重试活到 0.994–0.9999 但桥接 `spi` 阶段不向 A 推送 B 字节；`spi_clock_ms=20` 主动补拍 235 次反事实仍使 A 在 0.212 步比停摆 |
| [r246_b_cmd_slot_selector_queue_starvation.md](r246_b_cmd_slot_selector_queue_starvation.md) | 14 PASS / 0 FAIL | R246 闭环 B 永不发 `cmd 0x0E`/`0x1F` 的末段命令选择与队列枯竭机制：B 70 项命令描述表 `0x1BC020`（唯一引用 `0x12E26A`）与 A SPI 命令字节 `[0x41A5E]` 同一编号空间（`cmd 0x0E`→slot 14 `{...,3,0,0x12EE6A}`、`cmd 0x1F`→slot 31 `{...,0xFF,2,0x12F276}`，A 侧对应 sub 8 `0x9EBE0` / sub 9 `0x89A26`）。`slot_idx=[0x9F58DA82]` 唯一选定写 `0x12E242` 由刚从 A 收到的字节 `R`（`<0x46` 非 0）或回退 B 刚发字节 `T` 决定；`stw` 写笔数与三处写指令严格 1:1，末值 `0x0`。B stage 1 队列 `0x9F58D500` 仅在最初 0.43% 步数入队 10 次，主 ROM 5 个运行期入队调用点全 0，链表在 29.5% 步数处排空回自指空表且后续 70% 窗口零写，消费者 `0x12E0F8` 却活到 99.6%。最终 25 次 `slot_idx` 选定不含 `0x0E`/`0x1F`，stage 3 `0x1F` 分支与两命令完成回调全 0 |
| [r245_uart1_sync_sck_fbyte.md](r245_uart1_sync_sck_fbyte.md) | 14 PASS / 0 FAIL | R245 P2 §4 默认关 `D300_A_UART_SYNC_SCK=1` FR80 CSIO/FBYTE 帧预算与 SCK 脉冲/双沿模型：`D300UartSyncSckPlan` 按 `FCR1:FSEL` 选 TX FIFO 与对应 `FCR0:FE/FBYTE`，5–9 位宽，`pulses=frames*bits`/`edges=pulses*2`，显式 `SCR:MS`+`SMR:SCKE` 配对纯函数；16/16 C 自检、真实 d300-a 自然 TDR 38 条 `SYNC-SCK` 重放 0 失配、默认关 0 行而 legacy TX 保留，14 PASS |
| [r244_task8_oneshot_restart_and_ipc_quiescence.md](r244_task8_oneshot_restart_and_ipc_quiescence.md) | 14 PASS / 0 FAIL | R244 更正 R243 Task 8 永睡循环模型并闭环 SPI 双向停流机制：Task 8（tid 8，任务表记录 `0xFE0E4` 入口 `0xACC32`）为一次性任务，`0xACE4A` 为无 `bra` 回边直线子程序，每次激活 `slp_tsk` 一次后醒于 `0xACE86`、由固件自身 `0xAD5EA(2)` 在 `0xAD64A` 清 `[0x3F078]`、分派后 `0xACDB8 sys_ext_tsk` 退出（同运行 29/29/29，默认底座也运行 15 次）；静止根因为最后退出后未再 `sta_tsk(8,0)` 重启（字面量点仅 `0xACB2C` 与 `0xACC16`）：`0xACAFE` 定时器活到 99.3% 步数轴，但末态 `[0x41A56]`=`0x0A`（bit7/bit6 重启门清零）且 TX 回调 `0xACBDA` 停发，bit7 预装接力断开；`vec 0x24` 五层计数同为 311 零丢中断。B 侧三段全过 `0x12DFFE` 26 次最晚仅达 B 自身时钟 44.0%，stage 1 失败臂 `0x12DFC6` 44 次持续到 98.8%，且 B 发送字节生产 `0x12E0F8` 恒产 0（`0x12E158` 57 次 `r4` 全 0，CTR5C 字节 81.9% 为 `0x00`）；桥接 `miso_fifo`/`spi_clock_ms` 反事实亦不能打开 `0x9EBE0`/`0x89A26` |
| [r243_task2_normal_start_gates_spi_t8_quiescence.md](r243_task2_normal_start_gates_spi_t8_quiescence.md) | 14 PASS / 0 FAIL | R243 闭合 Task 2 三条正常 `sta_tsk(2,0)` 门控并查明上游 SPI 双向静止根因：全镜像 `sta_tsk` 且 `r4=2` 恰 4 处（`r5` 全 0），除特殊 `0x819D2` 外：`0x880FA`（`0x880CA` 内，由 C01 子表槽 8 `0x9EBE0` 按 `[0x3F9A3]` 位门调）对应 SPI 命令字 `[0x41A5E]=0x0E`；`0x89A5C`（子表槽 9 `0x89A26`）对应 `cmd=0x1F` 且要求 `[0x3F5D3].bit0=0` 与 `[0x41952+2..3]` 为 `"SS"`；`0x89BD4`（UART0 `0x89B60`）前可由固件解铃函数 `0x899A0` 把自锁槽 `[0x3F048]` 重写为 `0x89B60`，但唯一调用点 `0x89E2E` 需 `[0x3F5CC]='G'` 且 `[0x3FE6A].bit3=1`。实测槽已装、B 侧 SPI 只分派了 cmd `0x01`/`0x07`/`0x05`/`0x09` 对应 sub 1/2/3/4 四 handler （`0xAD13E` `call r0` 4 次），`0x9EBE0`/`0x89A26`/`0x880CA`/`0x880AC`/`0x89B60`/`0x899A0`/`0x89E2E` 及所有 `sta_tsk(2,0)` 点与 Task 2 入口 `0x89632` 全 0。根因：A 侧发送 Task 8 在 `0xACE80 slp_tsk` 休眠后，全镜像仅 3 处 `wup_tsk(8)` 中唯一活跃源 `0xAD39A` 在同运行步数轴 50.4% 处停发（`0xAD402`/`0xAD4C2` 全程 0），Task 8 耗尽预存唤醒后永久睡眠（填字节 `0xACE44` 与醒来 `0xACE86` 均 29 次、`stw` 证 `0x4184E` 仅 `0xACE44` 写），A 此后只发空闲 `0x00`/`0xFF`；B 侧 IPC 任务 `0x12E162` 内 `twai_flg(3,0x74,2,timeout=0x64)` 反复拿不到 `(flag3&0x74)==0x10`（同运行入 75/返 74），48 次进 `0x12E48E` 写 `st=0x14` 重同步循环，不再发后续 SPI 命令。无 `LATCH` 无晚期字节反事实全 0。诊断模型与外部字节刺激，P1 仍 OPEN |
| [r241_bootstrap_exit_writer1_flag10_bit1_activation.md](r241_bootstrap_exit_writer1_flag10_bit1_activation.md) | 14 PASS / 0 FAIL | R241 澄清 R240 末尾 `[0x3F0EA].bit3` 属特殊模式分支而非正常启动故障并实证 Task 1 正常退出与新任务激活：`[0x3F0EA].bit3` 唯一置位点 `0x825AC` 在槽 1 回调 `0x82572`（槽 `[0x3F160]`）内，仅当 `[0x41A66..68]` 全为 `0xAA` 才置位，否则 `0x825C6` 清位；按 R192 勘误正常 B 版本 `Ver.1.11` 传 `'111'`（`0x31×3`）走假支属预期（严禁注入 `AA AA AA`，已写入 S2 护栏断言）。Task 1 在 `0x8199A` 返回后执行 `0x819EA` 并于 **`0x813F6` 调 `sys_ext_tsk` 自我退出**（同运行 +42 步，`r12=0xFFFFFFEB`，D3）。`0x8199A` 的两次 `sta_tsk` 真实拉起新任务：Task 10 `0xBFAE6` 第 2 次以 `r4=stacd=0` 进入并 +15 步到循环头 `0xBFB20`，Task 9 `0xAD74E` 以 `stacd=0x101` 进入得 `sel=1` 走 `0xADE7E`（S4 按 `lsl2`/`lsr2` 的 `u4+16` 移位纯函数复算精确吻合）。由此 writer1 循环从 `flag10` 饥饿转为高频唤醒：`0xADEC8 wai_flg(10,0x2800,2)` 入 92/返 91（预跑 852/852），**`0xADEF6 wai_flg(10,0x4400,2)` 入/返最高实测 547/547**（反事实不开 `LATCH` 为 0）；沉睡的 `0xB57F8` 与间接写者链 `0xB6984`/`0xB6A72` 被调用，`stw` 实证 `[0x44C90]` 被写入含 bit1 的 `0x12`/`0x72`（写者 PC 含 `0xb6a72`），`0xADF38` `beq` 出现不跳走并仅 +12 步顺序到达 `0xADF44`，推进至 `0xADF74` 因当前 `sel=1!=0` 走 `0xADFC6` 分支而非 `sel==0` 专属的 `0xADFC2` 写者。4 处 `sta_tsk(2,0)`（静态全集精确 4 处）与 Task 2 入口 `0x89632` 在 40 s 内仍 0，P1 仍 OPEN |
| [r242_uart1_friie_event_timeline.md](r242_uart1_friie_event_timeline.md) | 14 PASS / 0 FAIL | R242 P2 §4 默认关 `D300_A_UART_FRIIE_TIMELINE=1` FR80 UART1 FRIIE 连续事件时间线：`D300UartFriiTimeline` 跨 RX/RDR/FCR/SCR 维护粘滞 RDRF、7/8 时钟空闲边界与 `RIE && RDRF`；空 FIFO 读清 RDRF 并重启计数、非空读保持、FCR 禁能/清除归零；C 纯函数 18/18 自检、真实 d300-a 注入 48 字节 49 事件不变量 0 失配、默认关 0 行而 legacy RX 48 行，14 PASS |
| [r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md](r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md) | 14 PASS / 0 FAIL | R240 闭合 R239 新卡点 `0x8C79C wai_flg(1,0x8000,2)` 的真实门铃机制（补充勘误“`flag1 0x8000` 从未写过”直觉）：`0x8C712(r4=0)` 先 `clr_flg(1,~0x8000)` 再以 `sta_tsk(4,0xFE01)` 拉起第 3 代 Task 4 并立即返回，随后 `0x8C712(r4=1)` 才在 `0x8C79C` 等新实例完成；前两代 Task 4 （`0x8082`/`0x8085`）已写过 2 次 `flag1 0x8000` 但被上述清位覆盖，第 3 代 `0xFE01` 主循环调 `0x8EB2C` 卡在第二个等待 **`0x8EB7A wai_flg(7,0x2000,2)`**。原因：槽 `[0x3F074]` 在步 `1.09e10` 才由 `0x8EC2A` 从旧回调 `0xA6938` 换为消抖回调 `0x8ED40`，而桥接默认 7 对 UART1 字节全在早期旧槽时代发完；定时器回调 `0x8ECA8` 只开 UART1 接收不发 flag，须外部 UART1 RX 字节在换槽后触发 `vec 0x23`→`0x8ED40`→`0x12` 消抖定时器 `0x8ECCC`→`set_flg(7,0x2000)`。用桥接外部 UART1 socket 参数 `a_uart1_late_pairs=6`（第 5..25s 发 `55 57` 对）实测：无 `LATCH` 只有晚期字节全 0；两者齐具时固件自己完成 `0x8ED40`/`0x8ECCC`/`0x8ECFE`→Task 4 醒 3 次→`flag1 0x8000`→**Task 1 醒过 `0x8C79C` 并首次到达 `0x8199A`**，内部实际执行 `sys_sta_tsk(10,0)`（`0x819AC`）与 `sys_sta_tsk(9,0x101)`（`0x819B8`）及辅助调用后，因 `[0x3F0EA].bit3==0` 走 `0x819C8 beq` 至 `0x819D4` 跳过 `0x819D2 sta_tsk(2,0)`（`0x819CA`/`0x819D2` 均 0）。外部字节为 socket 刺激非自然证明，P1 仍 OPEN |
| [r239_frtbe_latch_model_task1_post_g6_advance.md](r239_frtbe_latch_model_task1_post_g6_advance.md) | 14 PASS / 0 FAIL | R239 落地默认关子模式 `D300_A_FRT_BE_LATCH=1`（须与 `D300_A_FRT_BE=1` 同开，不设 `LATCH` 完全走旧路径）修正 R208 模型契约：补映射通道 A 比较寄存器 `0xA8` 与 MMIO 状态字节 `0xB1`（`read` 返回含硬件 pending 的完整字节、`write` 回写使 RMW 与 ISR 自清天然生效），`0xBE` 自由计数器持续递增，按 `b1.bit4`/`b1.bit5` 使能与 16-bit `cnt==cmp` 分别置 `b1.bit6`/`b1.bit7` 并请求 `vec 0x3E`。模型不直接写 flag/槽，全部由固件自身代码推进：实测 5 次匹配对应 ISR `0x08129C` 5 次、`0x812E6`（Half B 清 bit7）3 次/`0x812C2`（Half A 清 bit6）2 次，`stw` 的 `old` 含 `0xa2`/`0x51` 而 `new` 全清 pending；ISR 经 `0x812F0` 依次调 `0xA92E8`→`0xA9616`→`0xA95F2`；Task 6 `0xA7FC6` 睡 2 醒 2（`0xA7FC8`=2）并执行私有 `set_flg(4,0x2000)` 写者 `0xA6CAA`；Task 1 `0x81624`（`0x81622` 返回）→走完 `0x81400`（`0x8173C leave`→`0x81362`）→过 `0x8136A` 进 `0x818C4`、启动 Task 7（`0xA9A4E` 命中）并越过 G6 `0x8195E`（`0x81962` 达）→新精确卡点 **`0x8C79C wai_flg(1,0x8000,2)`**（入口=1 参数吻合而返回 `0x8C79E`=0；全镜像 `flag1 0x8000` 唯一字面量写者 `0x8C600` 上游为 `0x8C5BE wai_flg(6,0x80,2)`）。默认 legacy 与仅开 `LATCH` 不开 `FRT_BE` 两组反事实均不前进。属诊断模型契约修正验证，非真机自然打通，P1 仍 OPEN |
| [r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md](r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md) | 14 PASS / 0 FAIL | R238 P1 闭合 FRT 比较通道 A/B 与 `[0xB1]` 硬件锁存契约并查出 R208 `FRT_BE` 模型契约错误：通道 A（比较寄存器 `0xA8`、软件使能 `0xB1.bit4` `0x10`、硬件事件锁存 `0xB1.bit6` `0x40`、槽 `[0x3F0E0]`）与通道 B（比较寄存器 `0xAA`、使能 `0xB1.bit5` `0x20`、事件锁存 `0xB1.bit7` `0x80`、槽 `[0x3F0E4]`）共用 MMIO `0xB1`（QEMU 未建模被当普通 RAM），ISR `0x08129C` 调回调前自清 bit6/bit7（`bandh` 掩码 `0xBF`/`0x7F`）。固件位 `set` 只碰 `{0,1,4,5}`、对 bit6/bit7 置位 0 写者；模型却错以 `cmp[1]&0x20`（比较值低字节 `0xAB` bit5）武装，漏建 `0xA8`/`0xB1` 且不写 `0xB1` 事件位、单次匹配后 `d->armed=false`。实测 `0xAA` 仅 `0xA7FA2` 写 `0x271` 一次（低字节 `0x71` 恰带 `0x20` 偶合武装），`0xA8` 被 `0xAF468` 自然写 19 次；`0xB1` `stw` 实证 `0xA7FA8`/`0xA7FAC` 写 `0x20`/`0x22` 而 `0xB1` 值恒 `{0x20,0x22,0x32,0x33}`。Half B 链 `0xA92E8`→`0xA9616` 自身可产 `0x100`/`0x200` 满足 `0x780`（无需三路齐到），但纯函数反事实证无硬件 bit7 第 2 拍则不唤醒。`FRT_BE=0` 后 ISR 归 0 而 `0xA8`/`0xAA` 编程不变，P1 仍 OPEN |
| [r237_task6_780_producers_slot_arming_and_gates.md](r237_task6_780_producers_slot_arming_and_gates.md) | 14 PASS / 0 FAIL | R237 P1 闭合 Task 6 `0xA7FC6 wai_flg(4,0x780,2)` 全部 `0x780` OR 生产者归属与门层：31 处字面量 `set_flg(4,...)` 中掩码含 `0x780` 者恰 9 处（`0xA93AE` 的 `0x400`/`0x80`、`0xA92E8` 的 `0x100`、3 个清槽一次性回调的 `0x200` 共 3 处，以及 `0xA8158` 的 `0x200`）；其中 `0xA8158` 所属 `0xA8022` 仅有两个位于 `0xA7FC8` 返回点之后的调用点，证明是醒后重装而非首次唤醒源。排除“槽未武装/被清”假设：`0xA81A6` 与 `0xA7F84` 在等待前各执行 1 次，`stw` 末值三槽常驻 `[0x3F07C]=0xA93AE`、`[0x3F020]=0xA9560`、`[0x3F0E4]=0xA92E8`；但 `vec 0x25` ISR `0x080DDA`、`0xA93AE`、`vec 0x11` ISR `0x0809F0` 均 0。`vec 0x3E` ISR `0x08129C` 命中 1 而 `0x812CC`/`0x812F0` 全 0：**细化勘误旧 `0x50`→`0xA92E8` 口径**——Half A（`[0xB1]` bit6 `0x40`+bit4 `0x10`=`0x50`）调的是 `[0x3F0E0]`（底座由 `0xAF462` 动态反复装 `0xAE08A`），Half B（bit7 `0x80`+bit5 `0x20`=`0xA0`）调的才是 `[0x3F0E4]`（装 `0xA92E8`）；`stw [0xB1]` 值 `{0x20,0x22,0x32,0x33}`（bit4/bit5 已置、bit6/bit7 恒 0），`D300_A_FRT_BE=0` 反事实使 `0x8129C` 归零。缺口收敛为 vec `0x25`、vec `0x11` 与 `[0xB1]` bit6/bit7 外部锁存位，P1 仍 OPEN |
| [r236_task5_slp_tsk_d592_timer_source.md](r236_task5_slp_tsk_d592_timer_source.md) | 14 PASS / 0 FAIL | R236 闭合用户 Task 5 `slp_tsk` 睡眠机制并锁定唤醒诊断源：Task 5 在 `0xA64BC` 循环按 `[0x3FF98].bit0`（实测 `0x57`）调 `0xA64EA` 恰好 **7 次** `0xA652A sys_slp_tsk()`（入 7 返 7，`r8` 到 7 后仅 +10 步走 `0xA64DE` 置 `[0x3FF99].bit7`），每次经 `[0x3F054]`=`0xA6A1A` 唤醒：`D300_A_D592` 模型 200 µs 定时器 → vec `0x1E`（倒序槽 `0xFFF84`）→ ISR `0x080C52` → `0x080C76`（`r0=0xA6A1A`）→ `0xA6A2C wup_tsk(5)`（`0xD9`），ISR:回调:`wup`=7:7:7、间隔 23 步。**诊断源勘误**：桥接 `SpiDuplexBridge` 默认 `env_a` 注入 `D300_A_D592=1`（之后才应用 `watch_a`），故 R234 的 `0x81490` 唤醒与 `0x81622` 推进实为桥接 `D300_A_D592` 虚拟定时器驱动（修正 R234“底座不含 D592”表述）；显式 `D300_A_D592=0` 后 raise 归零，Task 5 永睡 `0xA652A`（`0xA63E2=0`），Task 1 永停 `0x81490`（`0x81492=0`、`0x81622=0`），P1 仍 OPEN |
| [r235_flag4_2000_writer_task6_gate_closure.md](r235_flag4_2000_writer_task6_gate_closure.md) | 10 PASS / 0 FAIL | R235 P1 承接 R234 新卡点：全镜像 `set_flg(4,0x2000)` 恰 7 处 `0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400/0xA8EB8/0xA9170`，全属 Task 6 段 `[0xA6A30,0xA9A4E)`（4 主循环 + 3 私有 callee `0xA7326`/`0xA8DEC`/`0xA90F6`，无回调槽 4B 指针）；mode=2 OR 语义下 `0x2000` 不满足 Task 6 `0x780`；标准底座 40 s 证 `0xA6A30`=1、`0xA7FC6`=1、`0xA7FC8`=0、7 写者全 0，Task 1 `0x81622`=1/`0x81624`=0；R146 诊断反事实仅 `0xA6CAA`=1 并释放 `0x81624`，P1 仍 OPEN |
| [r234_task5_mailbox1_flag3_wakeup_downstream.md](r234_task5_mailbox1_flag3_wakeup_downstream.md) | 14 PASS / 0 FAIL | R234 P1 勘误并推进 R225：`flag3.0x2000` 经 Task 1 `0x81760` 发邮箱 1（`0x8179C`）→ Task 5 `rcv_msg`/`wai_flg(2,0x4000)` → `0x0A63E2 set_flg(3,[0x3FE56]=0x2000)` 自然置位，`0x81490 wai_flg(3,0x2000,2)` **实际自然返回**（挂返回后 PC `0x81492` 实证，晚 `0xA63E2` 仅数百步、`r0=0x2000`；R225 挂 `int` PC 只测到进入）；唤醒后越过 `0x8149C`/`0x81516`/`0x8157E`，新精确卡点下移至同函数第 5 个等待 **`0x81622 wai_flg(4,0x2000,2)`**（同运行入口=1、返回 `0x81624` 与汇合后继 `0x81680` 全 0；60 s 仍 0；5 s 对照阻塞 >3.9e9 步后唤醒而 `0x81624`=0）。补充 `0x81760` 直接调用点实为 2 处（`0x8147C` 与 `0x81DAC`，共用同一 `0x8179C`），flag4 `0x2000` 字面量写者 7 处待查，P1 仍 OPEN |
| [r233_uart_rxfifo_overflow.md](r233_uart_rxfifo_overflow.md) | 15 PASS / 0 FAIL | R233 P2 §4 默认关 `D300_A_UART_RXFIFO_OVF=1` FR80 UART1 接收 FIFO 多字节排队/满溢出模型：64B 环序排队、满后丢新保旧并置粘滞 `SSR.ORE` bit3、REC(bit7)=1 清除、FCL 只清缓冲不清 ORE；80B 一次注入逐行重放 0 失配（第 65 条起 stored=0/cnt=64/ore=1），默认关 0 条诊断行而 legacy RX 62 行，15 PASS |
| [r232_uart0_boot_cb_88a96_slot_writer_enum.md](r232_uart0_boot_cb_88a96_slot_writer_enum.md) | 5 PASS / 0 FAIL | R232 P1 穷举 `[0x3F048]` 全 6 写点与开机回调 `0x88A96` 双路语义；纯底座仅 `0x88A8A` 装 `0x88A96`，外部 `"SS"` 注入由 `0x88A96→0x88AF0` 指针链消费不置 bit5，5 PASS |
| [r231_uart0_slot_selflock_3fe6a_closure.md](r231_uart0_slot_selflock_3fe6a_closure.md) | 6 PASS / 0 FAIL | R231 P1 闭合 `[0x3F048]` 三节点自锁：`[0x3FE6A].bit5` 唯一置位 `0x89BCA`（∈`0x89B60`）门控装 `0x89BEA`，后者含 bit3 唯一置位 `0x89DB8` 与 `[0x3F5CC]='G'` 唯一写者 `0x89732`，双门放行 `0x899A0` 装 `0x89B60`；纯底座门全 0，外部 `"SS"` 注入不破环，6 PASS |
| [r230_41a5e_idx_writer_closure.md](r230_41a5e_idx_writer_closure.md) | 14 PASS / 0 FAIL | R230 P1 闭合 `0xAD112` 索引字节 `[0x41A5E]` 全镜像 4 处 `stb` 写者与 UART3 RX 帧直连链 `[0x41952]→[0x41A5D]→[0x41A5E]`；40 s 纯底座 11 次自然分派 idx∈{1,2,5,7,9,11,16,18,41,69} 均不在 k=7/8/9 的 12 个 idx 集合内，k=7/8/9 0 次，P1 仍 OPEN |
| [r229_uart0_irq_vec1b_external_ss_closure.md](r229_uart0_irq_vec1b_external_ss_closure.md) | 8 PASS / 0 FAIL | R229 P1 核验默认关 `D300_A_UART0_IRQ=1`（保存 `uart0` 并绑定 `rx_vec=0x1B`/`rx_lvl=1`）与 16-bit `dmovh` BGR/RDR 兼容：外部 `"SS"` 注入触发 vec `0x1B` 派发与 `0x080BD4` 各 2 次，但槽 `[0x3F048]` 仅 `{0,0x88A96}`、`0x899A0`/`0x89B60` 全 0，P1 仍 OPEN |
| [r228_uart0_vs_uart3_model_completeness_audit.md](r228_uart0_vs_uart3_model_completeness_audit.md) | 6 PASS / 0 FAIL | R228 P1 核验 `e2b5d5b` 双串口建模差异：`0x90..0x97` 唯一具备 RX/TX IRQ 闭环，`0x60..0x67` 丢弃 `uart0` 返回值且无 `D300_A_UART0_IRQ`；16-bit `dmovh` 宽度兼容获 `BGR=0x1457` 实证，6 PASS |
| [r227_uart3_vec24_vs_uart0_vec1b_closure.md](r227_uart3_vec24_vs_uart0_vec1b_closure.md) | 9 PASS / 0 FAIL | R227 P1 核验 `0x90..0x97`→vec `0x24`/`[0x3F078]`/`0x0AD28E`（254 次与 vec 0x24 ISR 1:1）、`0x60..0x67`→vec `0x1B`/`[0x3F048]`，`0x0AD67C` 归属 `[0x56..0x57]`/vec `0x19` 定时器回调安装器（582 次），9 PASS |
| [r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md](r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md) | 8 PASS / 0 FAIL | R226 P1 核验两处唯一直接写者：`[0x41952]` 由 `0x0AD2A8` 经 UART3 `0x90..0x97`/`0x0AD662` 活跃收帧（254 次，无 "SS"），`[0x3F9A2]` 由 `0x0A1C4E` 受 `[0x3F8D1].bit5` 门控冻结（门测试早于置位、源 `[0x41B0E]`=0），8 PASS |
| [r225_task1_8133a_wai_flg3_2000_closure.md](r225_task1_8133a_wai_flg3_2000_closure.md) | 11 PASS / 0 FAIL | R225 P1 核验 Task 1 入口 `0x8133A`（`0xFE020` 唯一指针）与 `[0x3F0EB].bit3`/`[0x3F0EA].bit3` 双字节区分；证 `0x81490` 入口=1 而下游 `0x81366/0x8199A` 全 0（**R234 勘误**：`0x81490` 挂 `int` PC 只测进入，`0x81492` 实际已自然返回，真卡点后移至 `0x81622 wai_flg(4,0x2000,2)`）；UART ch.0 BGR 2× 静态身份核实（`0x1457`→`0x0A2B`），11 PASS |
| [r224_flag1_4000_third_writer_bit7_gate_closure.md](r224_flag1_4000_third_writer_bit7_gate_closure.md) | 14 PASS / 0 FAIL | R224 P1 闭合 Task 1 G6 `flag1 0x4000` 第三写者 `0xB6664`（`0xB65E4`）与 `[0x458F0].bit7` 门控上游：位写者 11 条/bit7 唯一置位 `0xB6560`（`0xB5F2C`），`0xB57F8`/`0xB5F2C` 外部调用者均在 `wai_flg(10,0x4400,2)` 下游、表项 mode 0x1D/0x1E 不在 arm 门内；纯底座全 0，`[0x458F0]` 恒 0（正对照 `0xAF6F6`=18） |
| [r223_task2_sta_dispatch_closure.md](r223_task2_sta_dispatch_closure.md) | 15 PASS / 0 FAIL | R223 P1 闭合 4 处 `sys_sta_tsk(2,0)` 的开机回调分派链：`0xAD144` 装 20 项 `[0x3F15C+k*4]`（k=7/8/9→`0x880AC`/`0x9EBE0`/`0x89A26`），`0xAD112` 按 `[0x41A5E]`→`0xE6908`→槽值分派；纯底座 11 次自然分派 k∈{0,1,2,3,4,18,19}、k=7/8/9 0 次，槽一次性消费 `0x825C4` 清 `[0x3F160]`，4 处启动点全 0，P1 仍 OPEN |

## 主题索引（按主题分组；与上方逐轮索引/速查合计覆盖全部 417 篇专题报告）

### 固件升级、Flash 模型与 D442 门控

| 报告 | 内容 |
| --- | --- |
| [`fw_update_ac50_context.md`](fw_update_ac50_context.md) | 真实 UI 任务 7 上下文整体执行 `0x17AC50`：调用链、记录区 Flash 与实测 |
| [`fw_update_negative_paths.md`](fw_update_negative_paths.md) | 升级负路径 / 失败边界实测（大小、签名、版本、CRC、预检） |
| [`spansion_flash_alignment.md`](spansion_flash_alignment.md) | Spansion S29GL064A90BFIR3 器件 profile（`D300_FLASH_PROFILE`，默认关） |
| [spansion_fw_update_run.md](spansion_fw_update_run.md) | Spansion profile 下固件升级全流程实跑（probe_fw_update_full.py 15 项、probe_fw_update_ac50.py 28/28） |
| [spansion_fw_update_faults.md](spansion_fw_update_faults.md) | Spansion 故障/掉电/CF 读错与升级负路径补全（faults 5/5、negative 80/80，SST 回归不变） |
| [flash_upgrade_round2.md](flash_upgrade_round2.md) | Flash/升级 Round 2：失败路径无记录/无回拷 6/6、长忙虚拟时钟 13/13、CIS tuple 0x22 边界复核 |
| [`flash_dq2_dq3_badblock.md`](flash_dq2_dq3_badblock.md) | Flash 模型 DQ2/DQ3、坏块与数据手册擦写时序 |
| [`ac50_vec25_natural_entry.md`](ac50_vec25_natural_entry.md) | vec 0x25 显示完成事件让 UI 回调 `0x21CB2C` 自然进入 `0x17AC50` |
| [`vec25_delay_aux_screen261.md`](vec25_delay_aux_screen261.md) | 显示/DMA 完成延迟、vec 0x27 辅助 DMA 通道与屏 261 回调 `0x248D66` 自然入口 |
| [`d442_event22_chain.md`](d442_event22_chain.md) | D442 bit5 自然置位链：CF CIS `CISTPL_FUNCE`(0x22) → `0x843E` → 卡检 `0x15CD3A` |
| [`d442_bit5_dynamic_hunt.md`](d442_bit5_dynamic_hunt.md) | `0x9F58D442` bit5 动态 / 静态追查 |
| [`d442_bit5_entry_analysis.md`](d442_bit5_entry_analysis.md) | `0x9F58D442` bit5 置位链与菜单入口复核 |

### 显示、UI 控制台与屏幕出图

| 报告 | 内容 |
| --- | --- |
| [`ui_framebuffer.md`](ui_framebuffer.md) | 固件把 UI 画进帧缓冲 `0x9F3E2B20`：`call-on-pc` 走到绘制完成并 dump 真实对话框 |
| [`ui_events.md`](ui_events.md) | UI 事件从哪来、往哪投 |
| [`ui_bridge.md`](ui_bridge.md) | UI 事件如何派发到 `0x24A4E6` |
| [`fb_color_mapping.md`](fb_color_mapping.md) | 帧缓冲 8bpp 值的色彩 / 映射调查 |
| [`dispobj_writers.md`](dispobj_writers.md) | 显示对象 `0x9F5A0D00` 的 57 处引用逐点读写判定（纯静态） |
| [aux_dma_writers.md](aux_dma_writers.md) | 三块辅助 DMA 块（0x400F0000/0x401F0000/0x400B0000）写者/读者追踪：aux3 配置函数 0x150DCE/0x150F66、aux1/2 边界 |
| [aux_dma_semantics.md](aux_dma_semantics.md) | 辅助 DMA 语义补全：aux1/2 间接配置链、aux3 描述符映射、位级语义确证/推断分列（v8 已补 `+0x06/+0x02` 真实序列触发），9 项 + 10 条观测 |
| [aux_dma_round2.md](aux_dma_round2.md) | 辅助 DMA Round 2：静态可达性（aux3 不可达/aux1/2 经 T2/T4）、事件配方 A/B 自然触发仍 0 命中，5 PASS + 21 INFO |
| [ctr5c_ipc_byte_mode.md](ctr5c_ipc_byte_mode.md) | B-CPU CTR5C IPC Socket 帧口/逐字节 RX、EVT 字节锁存、aux DMA 真实序列触发与 v8 改进合入（15 项 + 回归 13/9/56/7） |
| [`screen_table_other_steps.md`](screen_table_other_steps.md) | 屏幕方法表全量解析与其他 step 出图探索（tblD） |
| [`partial_recovery.md`](partial_recovery.md) | 局部 / 重叠 / 空面板屏幕的恢复试验（fixB） |
| [`scan_alt_template.md`](scan_alt_template.md) | 替代上下文模板扫描报告（altA） |
| [`interactive_ops_design.md`](interactive_ops_design.md) | 交互式操作前端 + QEMU 运行时控制通道（live-cmd）设计 |
| [`operation_sim.md`](operation_sim.md) | 真实固件屏幕上的「操作模拟」最小闭环（`op_sim`） |
| [`live_operation.md`](live_operation.md) | 实时操作模拟（live-cmd + 固件事件注入）结果 |
| [`web_console_ui.md`](web_console_ui.md) | 可操作 Web 控制台（`d300_view.py` + `d300_console.html`） |
| [`oneclick_bat.md`](oneclick_bat.md) | Windows 一键启动脚本 `start-d300.bat` |
| [`menu_cleanup.md`](menu_cleanup.md) | 播放菜单画面错乱根因与修复 |
| [`menu_pdf_check.md`](menu_pdf_check.md) | MENU 按钮检查（对照 D300 使用说明书 PDF）与修正 |
| [`all_buttons_working.md`](all_buttons_working.md) | 全按键可用改造：控制台 41 状态 / 431 绑定 |
| [`gemini_integration.md`](gemini_integration.md) | Gemini 分析补丁合入报告 |
| [`language_blocks.md`](language_blocks.md) | 固件 15 套界面语言资源盘点（静态） |
| [`language_switch.md`](language_switch.md) | 语言切换动态探针（`probe_lang.sh`）结果 |

### 按键与输入线

| 报告 | 内容 |
| --- | --- |
| [`key_matrix_full.md`](key_matrix_full.md) | 完整按键矩阵、键码表 ROM `0x26F56C` 与事件字逐键映射 |
| [`key_scan_matrix.md`](key_scan_matrix.md) | 物理按键输入线逆向与 `D300_KEY` 模型 |
| [`key_event_injection.md`](key_event_injection.md) | 按键 / 事件注入动态实测 |
| [key_physical_nav.md](key_physical_nav.md) | 物理按键事件 → UI 任务/菜单回调链路取证（打包点闭合、事件环未推进，界面无变化） |
| [key_physical_nav_r2.md](key_physical_nav_r2.md) | 按键导航阻塞溯源（sem14 已建无等待者、TCB 字段重标定 waiptn、门控字节置位者未定位，15/15 PASS） |
| [key_physical_nav_r3.md](key_physical_nav_r3.md) | 按键导航 R3：T19/T22 dormant 闸门、`d300_watch` 多地址+PC 监听四门控字节无非零写、T19 启动器被 `0x9F58D09B & 0x80` 闸挡（5 PASS + 19 INFO） |
| [r3_key_gate.md](r3_key_gate.md) | 按键 T19/T22 门控 R3：`0x137EB0` 极性校准（bne，A0284 bit7=1 进 launcher）、T22 8 处调用者条件、`0x1961E8` 唯一 A0284 bit7 置位、cmd 0x31 反事实（6 PASS + 67 INFO） |
| [r4_t19_chain.md](r4_t19_chain.md) | T19/T22 阻塞链 R4：分发器 = T5 任务体 `0x12E1EC`（非 ISR）、RX 组装 `0x12F6BA`、T19 等 flag16 且唯一启动链 `T7→0x1961E0→starter 0x19636A`、T7 被 flag12 阻塞（10 PASS + 130 INFO） |
| [boundary_audit_round2.md](boundary_audit_round2.md) | 边界审计 Round 2：audit_assertions 增强 + 负/正对照自测、1850 站点/106 设备变量清点（8 个未文档化夹具）、§1.7/§1.8 核对 |
| [test_tautology_audit.md](test_tautology_audit.md) | 「射箭画靶子」审计：两探针 17 条恒真记录改 INFO；aux DMA `+0x00` 模型自证限定；共模契约/回归 golden/替身刺激清单与判定口径 |

### RealOS 调度、任务、标志位与记录链

| 报告 | 内容 |
| --- | --- |
| [`task7_dispatch.md`](task7_dispatch.md) | 任务 7 派发器 `0x17525A` 拆解 |
| [`task21_boot.md`](task21_boot.md) | 谁让任务 21（`0x15C89A`）启动：`0x15C880` 的激活链 |
| [`task21_path.md`](task21_path.md) | 任务 21 那一轮走没走 `0x1A36DA`（逐条路径实证） |
| [`task21_starve.md`](task21_starve.md) | 任务 21 为什么只跑一次、`0x15CBB2` 为什么从不执行 |
| [`task24_gate.md`](task24_gate.md) | 任务 24 上台门 `0x19AEBE` → `0x124F4E` |
| [`loop_again.md`](loop_again.md) | 任务 21：tick 退出后能否回循环头再调 `0x1A3706` |
| [`record_chain.md`](record_chain.md) | 任务 24 上台链路：`0x198B88` 入链的最短路径 |
| [`record_fillers.md`](record_fillers.md) | 记录数组 `0x9F5A1364` 填充逻辑：字段布局 / `+0x11` 写点 / 可达性 |
| [`record_writer.md`](record_writer.md) | 记录链硬门 `u8[0x9F5A310B]` 的自然写者与 flag 14 前置 |
| [`rec_728.md`](rec_728.md) | `0x198728` 内部的门：把记录链推过 `0x19878C` |
| [`rec_h3h4.md`](rec_h3h4.md) | `0x1987F6` 的 H3/H4：poke 之后为什么仍不成立 |
| [`rec_layer3.md`](rec_layer3.md) | 记录链第三层门：`0x1987F6` 判据表 + `0x19894E` 必要条件集 |
| [`rec_occupancy.md`](rec_occupancy.md) | 记录槽位占用标志 `rec+0x02` bit7 的写者追查 |
| [`natural_chain.md`](natural_chain.md) | 就绪位 `0x8C` → tick 自然置 `u8[0x84A2]=1` → bit27 进入子系统并返回 |
| [`natural_wake.md`](natural_wake.md) | vec 0x2C 自然事件 → `set_flg(7,bit31)` → 任务 21 第二圈 |
| [`wait_bits.md`](wait_bits.md) | 任务 21 `wai_flg(7,0x88880018, wfmode=2)` 等待位分派全表 |
| [`wai_flg_abi.md`](wai_flg_abi.md) | `wai_flg` 参数 ABI：r7 是 wfmode，不是 timeout |
| [`isr_runtime.md`](isr_runtime.md) | 中断向量运行期覆盖审计 |
| [`isr_wake.md`](isr_wake.md) | `set_flg` 唤醒链 + 注入点 `0x4068A` 为什么不安全 |
| [`unlock_idle.md`](unlock_idle.md) | 固件能不能走出空闲 / 等待环 |
| [`tick_timeout.md`](tick_timeout.md) | `0x1A3D68` 轮询超时计数 `u32[0x68000114]` 由谁写 |
| [`tick_14ee.md`](tick_14ee.md) | `0x14EE3A` 按名字查表再调函数指针的落点 |
| [`busy_flag_clear.md`](busy_flag_clear.md) | 通道忙字节 `u8[0x844F + 0x50*ch]` 置位 / 清零路径全表 |
| [`busy_clear_timing.md`](busy_clear_timing.md) | 清 `+0x4F` 忙字节的触发点、调用链与实测 |
| [`cmd_0100c.md`](cmd_0100c.md) | 命令 `0x100C`：消息结构 / 入参（收敛版） |
| [`gate3_source.md`](gate3_source.md) | 门 3 的输入 `u32[FP+1012]` 是谁、谁写、为什么恒 0 |
| [`flag7_setter.md`](flag7_setter.md) | flag 7 的 setter 全表 |
| [`x1f_root.md`](x1f_root.md) | `0x1E0000–0x1FFFFF` 子树的「总开关」：125 个区外 call 站点向上溯源 |
| [`dev1f_region.md`](dev1f_region.md) | `0x1F0000–0x1FFFFF` 区：中断 / 回调侧入口调查 |
| [`natural_boot_tasks_round2.md`](natural_boot_tasks_round2.md) | RealOS 自然启动 29 任务逐项取证：18 alive / 11 dormant 溯源、flag6 与显示队列两条模型缺口 |
| [r3_dormant_sites.md](r3_dormant_sites.md) | dormant 任务启动站点 R3：T8/T18/T19/T22/T23/T24/T25 字面量 `sta_tsk` 站点、T12–T15 表驱动 `0x130B2C`、T24 入队链卡首层门控（4 PASS + 49 INFO） |
| [r3_b_flag6.md](r3_b_flag6.md) | flag6 生产端 R3：7 任务等待位快照、vec 0x1E/0x1F/0x27 0 受理、`0x9F58C61C` bit5/7 ROM 无写点、ser50 无 vec 0x1E/0x1F 请求出口（3 PASS + 15 INFO） |
| [r4_a_task1_chain.md](r4_a_task1_chain.md) | A 侧 Task 1 真正阻塞点 R4：纠正 R3 截断口径（运行约 2 千步后 `wai_flg(flag3,0x2000)`@`0x08148C`）、TCB 写者 `0xFEFE0`、TCB 字段对齐、3.0s 不再进入（17 PASS + 90 INFO） |

### 外设模型（CF / SER50 / dual60 / EXPEED）

| 报告 | 内容 |
| --- | --- |
| [`cf_model_integration.md`](cf_model_integration.md) | CF/IDE 控制器模型（`d300_cf`）合入记录 |
| [`ser_irq.md`](ser_irq.md) | SER50 通道中断出口（vec 0x2C）：映射算式、ISR 判据与最小改动 |
| [`evt6b.md`](evt6b.md) | `0x6B000034` 该由谁写：vec 0x2C 事件字节的来源与模型做法 |
| [`dual60_auto.md`](dual60_auto.md) | dual60 器件通道「自动完成」：语义选择、最小改动与可达性 |
| [`expeed_7000.md`](expeed_7000.md) | `0x70000000` 段逆向：访问面、搬运循环、初始化序列 |
| [`ser50_baud_timing.md`](ser50_baud_timing.md) | SER50 默认关的模型级位时序层：busy/empty 边沿、按位计数、虚拟时钟帧时间戳、停滞看门狗（8/8 PASS） |
| [r4_ser50_edge.md](r4_ser50_edge.md) | SER50 `0x50000104` bit4/5 边沿 → vec 0x1E/0x1F 默认关模型（STUB 一次性定时刺激）：vec 受理、ISR 命中、复位无残留；**R5 校准：C61C C=0x08、D=0x04 已锁存，正文「bit3 未稳定复现」为笔误（见 r5_ser50_bit3.md）**（15 PASS + 22 INFO） |
| [r5_a_flag3.md](r5_a_flag3.md) | A 侧 flag3 门控 R5（静态对象 `0x45C58`/`set_flg(3)` 仅 Task5 `0x0A63AC/0x0A63E2`；动态 3.0s：Task1→`snd_msg(1)`@`0x08179C`→Task5 `rcv_msg` 收消息→`0x3FE56=0x2000`→进入 `0x0A64BC→0x0A67C2` 处理链，3s 未回到 set_flg；18 PASS + INFO） |
| [r5_a_vec13.md](r5_a_vec13.md) | A 侧 vec 0x13/0x14/0x19/0x1A 映射与实跑 R5（ROM 槽→跳板→回调槽/端口→回调；6 场景四向量均受理并落默认桩 `0x081336`，回调全 0，终态 idle；29 PASS + 54 INFO） |
| [r5_aux_dma.md](r5_aux_dma.md) | 辅助 DMA 静态修链 R5（纠正 `0x1A5436` 读 `0x401C0000+0x78`；`0x40180000` 无引用；`d300_lcd.c` 与 vec 0x27 ISR 对齐；aux3 上层静态不可达；5 配方会话已启动但观测未接线；12 PASS + 16 INFO） |
| [r5_ser50_bit3.md](r5_ser50_bit3.md) | SER50 C61C bit3 校准 R5：撤回 R4「bit3 未置位」笔误（归档本为 C=0x08/D=0x04），`EDGE_MS=151` 避 tick 整点后 9 PASS + 15 INFO；发现 EDGE_MS=150 tick 竞态，模型未改 |
| [r14_flag4_sites.md](r14_flag4_sites.md) | R14：Task6 flag4 置位站点与 vec 0x25 槽 0x3F07C→0xA93AE 静态定位（10 PASS）；R15-C 更正门控为 `[0x560]` bit3 |
| [r17_task1_resume.md](r17_task1_resume.md) | R17-A：更正 R16 `10M trace` 截断误判（长 trace 下两组均命中 `0x081492..0x0AD144`）；`0x459A0/0x459A4` 为优先级 3 就绪队列哨兵；定位 `0x0DCD2C` 轮询 `0xAF` bit7（`D300_A_AF=1` 越过）与 `0x0CE134` 轮询 `0x524` bit6；24 PASS |
| [r18_task1_xfer.md](r18_task1_xfer.md) | R18-A：新增默认关 `D300_A_XFER524/534` 同构握手近似器件（写 bit1→bit6）；base 复现 `0x0CE136` 轮询，开 XFER524 越过 0x524 后卡 `0x534`，全开会越过并进入 `0x0CA8F2/0x0CAABC` 循环（终态 `0x0CAA9C`）；Task8 TCB 仍全 0；22 PASS |
| [r18_flag4_source.md](r18_flag4_source.md) | R18-B：Task6 flag4/vec 0x11/0x25 三组 40M trace 复核（base×2 + xfer_on）：零命中排除了 10M 截断/AF 阻塞伪影，Task1 推进到 `0x0CAA9C` 后 vec 0x11/0x25 仍 0 受理、Task6 仍 WAITING、`[0x560]=0x80`；44 PASS |
| [r18_key_flag12.md](r18_key_flag12.md) | R18-C：按键链自然启动修正后重跑（idle/press）：T7 进入 `0x175270` 等待（waiptn `0xA2A05E1C`），flag12 位图 `0x1`、bit5 未置位，T19/T22 dormant，`0x1756FE` 及命令链 0 命中；记录内核 RAM 词挂 watch 导致 boot 卡死的根因；23 PASS |
| [r18_aux_dma.md](r18_aux_dma.md) | R18-D：辅助 DMA 静态可达性维持（aux3 不可达、aux1/2 经 T2/T4 函数级可达）、A 固件零引用；三场景自然链均无武装/GO 写、描述符 RAM 非零 0、vec 0x27 0；命令字位级语义仅部分推断；8 PASS |
| [r19_task1_after534.md](r19_task1_after534.md) | R19-A：`0x0CAA9C` 非循环/等待点（`0x0CAA7C` 内分支）、`0x0CA83A` 两段循环有界；Task1 进入 `wai_flg(9,0xE000,2)`@`0x0815C6`（哨兵 `0x45CB8`=flag9，返回点 0 命中），三位写者 `0x08231A/0x0825BA/0x0825D4` 全 0 命中、Task8 TCB 仍全 0；三组 80M 上限 trace 未截断；21 PASS |
| [r19_key_flag12_src.md](r19_key_flag12_src.md) | R19-B：B 侧 24 个 `set_flg(12,*)` 站点/ISR 体内无 flag12 置位；GP+0x62 引用全为读侧、队列锚点投递者归属；长窗口 idle 39.98M/press 32.87M 步仍全 0 命中，flag12 位图 `0x1`、T7 WAITING、T19/T22 dormant、vec 0x2B/0x37/0x38 0 受理；22 PASS |
| [r19_flag4_560.md](r19_flag4_560.md) | R19-C：`[0x560]` bit3 固件/模型均无置位者，低 4K 为普通 RAM、`0x550..0x57F` 无 IO overlay，模型无 vec 0x11/0x25 请求源；flag4 还缺 `0x100/0x80/0x200`；A 侧 TBR=`0xFFC00` 校正；6 组 trace 未截断、71 PASS |
| [r19_aux_desc.md](r19_aux_desc.md) | R19-D：aux3 `0x150DCE/0x150F66` 与 aux1/2 `0x132986/0x132B4A` 字段偏移/来源表、命令字位表（`0x4000`=GO、`0x8000`=武装在状态槽；`0x20/0x80/0x04` 未证、`0x40` 无证据）；语义角色未归位、三场景仍 0 命中；6 PASS |
| [r20_task1_flag9.md](r20_task1_flag9.md) | R20-A：`0x3F15C` 25×4B handler 表由 `0x0AD144` 实际填表（20 非空、5 空槽），唯一派发器 `0x0AD112` 仅由 Task8 入口 `0x0ACC32`→`0x0ACC9C` 调用；`0x0825BA/0x0825D4` 在表 idx1 handler `0x82572` 内、`0x08231A` 在 `0x417F4` 计数回调 `0x822F2`（计数 8→3）；`0x41A66` 无直接写者；Task8 TCB 仍全 0；23 PASS |
| [r20_flag4_560.md](r20_flag4_560.md) | R20-B：`0x560` 簇 5 函数（init `0xA81A6/0xA8270`、回调 `0xA92E8/0xA93AE/0xA9560`）读写序列还原、bit3 仍无固件置位者；vec 0x11/0x25 为通用槽位派发（空槽落 `0x081336`）、`0x80/0x100/0x200` 全在 `0x3F0E4` 状态机 RAM 门控内；STUB 诊断打到已填槽但缺口三位仍 0；60 PASS |
| [r20_key_flag12.md](r20_key_flag12.md) | R20-C：GP 收帧链静态闭合 `0x1641C4→0x16F2F2→0x16F020→0x1642BC→0x16BDA8→表 0x1CA028`（18 项，`0x100C→0x167EC0`/`0x1002→0x1646A8`）；既有模型无 GP 命令帧入口（CTR5C 属另一 IPC 簇，stub 对照 0 命中）；断点 vec 0x37/0x38/信号量 `0x9F59EFB0` 与 `A106B=0x00`（期望 2）；42 PASS |
| [r20_aux_desc2.md](r20_aux_desc2.md) | R20-D：aux3 调用者入口 `0x158FE4` 登记在回调描述符表 `0x1C46C4`（tag `0x980007`，不在 `0x1CA080` 命令表），`0x15B720` 无指针引用；`0x04` 位=帧槽 bit24（`0x132AF4`→`0x4004/0x4000`）；三缓冲窗口/watch/vec27 仍 0、自然组门控 `0x1A1B08→0x1A0E80` 断；子系统未钉死；8 PASS |
| [r21_task1_40100.md](r21_task1_40100.md) | R21-A：更正 `0x08159A` 等待掩码为 `0x40000`+`0x100`（非 `0x10000`+`0x100`）；`0x40000`←`0x08298E`、`0x100`←`0x082774`（等待前置位、等待后自清 `0x100`、`0x082AE2` 再置）；`0x41A66` 零写者（仅 4 读、动态 `00 00 00`）；12 PASS + 10 INFO |
| [r21_flag4_560.md](r21_flag4_560.md) | R21-B：`0x570..0x57F`（67 处引用）属 vec 0x26 独立簇（`0x45580..0x455F0`、`0x859A0` 槽 `0x3F080`），与 flag4 无交互；更正“高 ROM 另一核”——`0xF37CA/0xF87D6/0xFB7CA/0xF8678` 均为 A 镜像内高块清槽副本；低 4K 候选字节仍无 IO 覆盖；70 PASS + 42 INFO |
| [r21_key_flag12.md](r21_key_flag12.md) | R21-C：GP 循环归属 tid8 任务入口 `0x170A64`（任务表 `0x54C00` k=7，TCB `0x68000270`）；vec 0x37/0x38 ISR 与 `0x65000000` 32 处引用形态；`A106B` 仅 0/1 直接写者（写 2 路径未定位）；idle 33.91M 步未截断、tid8 dormant、`0x37/0x38=0`；14 PASS + 21 INFO + 4 STATIC |
| [r21_aux_desc3.md](r21_aux_desc3.md) | R21-D：`0x1C4000` 分派表 `0x1C4360..0x1C4C80` 共 146 条×16B（`+0x04` handler/`+0x08` tag/`+0x0C` argc；tag 整 32 位逐字节相等比较）；`0x1BCE48` 维度字 `(宽<<16)|高`（160×120 等小尺寸 + 576×288 尾项）；`0x13075C` 字段映射与 `0x042C9E` 完成/调度位；aux3 归属仍 INFO；15 PASS + 24 INFO |
| [r22_task8_create.md](r22_task8_create.md) | R22-A：A 侧任务描述表 `0xFE010`（表头 `0xFE00C`=`0x000C001C`，12 应用任务 + idle，7 字/项）；Task8 记录 `0xFE0D4`：tid 8、入口 `0x0ACC32`、**真实 TCB `0x45B30`**（更正：`0x4699C` 为栈块，TCB 已 boot 初始化且保持 `0x10` 休眠）；创建回调 `0x0ACAFE`（vec 0x19/0x1A 槽）/`0x0ACBDA`（vec 0x13/0x14 槽）门控 `0x41A56` bit7/bit6，启动期槽预填、动态全 0；`0x41/0x43/0x56/0x57` 无模型映射；22 PASS + 8 INFO |
| [r22_key_flag12.md](r22_key_flag12.md) | R22-B：tid8 任务表 k=7（TCB `0x68000270`、入口 `0x170A64`），ROM 唯一 `sta_tsk(8,0)`@`0x170866`（`0x170672` 内）、无 `wup/rsm_tsk(8)`、`ter_tsk(8)`@`0x1708F6`（`0x170882`）；EE68 唯一条件置 1 `0x1706D2`（门控 `0x9F595AB0` bit1）；A106B 仅 0/1 直接写者且 idle watch 只同值 0（另见 `0x170A52`），值 2 未定位；vec 0x37/0x38 ISR `0x172E9E/0x172F2A` + helper `0x4049E` 写 `0x40070012/0E`，`0x40070000` 为最小模型缺口；WSL idle 14.99M 步未截断，tid8 `0x10`、EE68/A106B/锚块=0、`0x170882`/`0x4049E` 各 1 命中；23 PASS + 23 INFO + 2 STATIC |
| [r22_flag4_560.md](r22_flag4_560.md) | R22-C：Task6 低 4K 端口/`0x560` 簇外设身份复核——oracle 无低 4K 控制器件（`dev_ctrl40.py` 是 `0x40000000` 高位窗口，与端口 `0x40` 同名巧合；DirectPage 仅 timer/serial），模型 MMIO 无对应覆盖且字面量 IRQ 仅 `0x1E/0x23/0x24/0x3C`，不请求 vec `0x11/0x12/0x25/0x26`；静态 66/66 站点一致；B 固件 0x5xx 引用全 0；动态 vec/回调 0 命中、`[0x560]=0x80`、`0x45C70=0`；证据不足不落默认关器件；27 PASS + 18 INFO |
| [r25_task8_dispatch.md](r25_task8_dispatch.md) | R25-A：A 侧 Task8 经 UART3 唤醒返回 `0x0ACC72` 后两道 `btstl #8` 判 `[0x41A56]` bit3=1（终态 `0x41A56=0x0C`）→ path_b `0x0ACD58` → 二次休眠包装 `0x0ACFEA`/`slp_tsk 0x0AD028`；`0x0AD030/0x0ACC9A/0x0AD112/0x082572` 全 0；派发器唯一调用者 `0x0ACC9C`、命令表 `0xE6908`→handler 表 `0x3F15C`（cmd1→`0x082572`），帧头 `0x41A66..68` 全 ROM 无写者，命令号 `0x41A5E` 写者仅 `0x0ACC4E/0x0ACED8`；补发第二帧/延长 6s 不推进；三组 trace 35.3–40.0M 步未截断；21 PASS + 19 INFO |
| [r25_dev700_chain.md](r25_dev700_chain.md) | R25-B：B 侧 `0x40070000`（vec 0x37/0x38）链阻塞——helper `0x4049E` 极性复核（`0x404A2 btstl #2 [0x4F]` bit1=1 早退）、直接写者（`0x401DC/0x404B8/0x40246/0x404C4/0x400EE/0x404CC`）与 9 个轮询站点归函数入口；`0x4F` bit1 无静态写者（idle `0x4F=0x1A`）；`0x170672`/`0x170882` 无 ROM 相对调用者；自然 idle 14,997,492 步全 0；诊断注入 vec 0x37/0x38 后 ISR `0x172E9E/0x172F2A` 各 1、helper 2、ISR 链 `0x172E42/0x172E70` 各 1，但 `0x170672`/`sta_tsk(8)@0x170866`/tid8 `0x170A64`/GP 循环全 0、TCB `0x68000270` 仍 `0x10`、EE68=0、`gate5AB0=0x09`（bit1=0）；31 PASS + 122 INFO + 1 STATIC |
| [r25_cross_model.md](r25_cross_model.md) | R25-C：跨机型静态对照（D300/D3/D3X/D300S/D700）——目标 2 **确证**：5 个 B 模块 `0x40070000` helper 三件套（`btstl #2 [0x4F]`→`+0x12=0xC0`/`+0x0E=0x2083`/`0x482=0x23`）与启动初始化表逐站点同构（D3X 仅 `+0x0A/+0x14/+0x1A/+0x20` 四处不同）；目标 1：4 个干净 A 模块 `ldi:20` 同载 `0x04E1/0x1869/0x61A7/0xC34F`，`0x56/0x57` 与 `0x41/0x43` RMW 簇共现（常量表+端口簇确证，函数级等价候选）；目标 3：4 个 A 模块 `0x560/0x562/0x563` 站点数 11/18/8 一致、`0x41/0x43/0xB1/0xBE` 与 `0x570/0x572` 共现（候选级）；D700 A 解码未对齐；设备名称/类别不定性；23 PASS + 14 INFO |
| [r26_task8_gate.md](r26_task8_gate.md) | R26-A：A 侧 gate2 时序修正与反事实放行——诊断 helper 为指令执行后语义（`0x0ACC8C` 负对照、`0x0ACC8A` 延迟槽不触发、`0x0ACC80/7C` 清早被重置），gate1 现场 `0x41A56=0x20`（bit3=0，R25 误判为阻挡）、bit3 由 `0xACEAC borl #0xA` 重设、真正阻挡在 gate2 `0x0ACC8C`；锚点 `0x0ACC84` 清 bit3 后 `path_b=0`，`0x0ACC90/0x0AD030/0x0ACC9A/0x0ACC9C/0x0AD112/0x082572` 全命中；放行帧 `24 20 … FE 00 00`，新阻塞在 cmd1 三字节 `0xAA` 帧头校验；33 PASS / 0 FAIL / 26 INFO |
| [r26_dev700_dispatch.md](r26_dev700_dispatch.md) | R26-B：B 侧 `0x40070000` 链更正与派发/门控复核——helper `0x4049E` 自然 `0x4F=0x1A` bit1=1 早退，写块 `0x404AC` 为独立入口（更正 R24 极性推断）；`0x1706C4 btstl #1` 掩码 `0x01`=bit0，唯一 RMW 写者 `0x178BE8` 在状态机 `0x17827E` 内；tid8 表 k=7、派发者仍 0 命中；反事实 A 清 bit1 被恢复 `0x1A`、反事实 B 因 `0x1706BE` 不可达未生效（写性对照 `0x08`）；42 PASS / 0 FAIL / 311 INFO + 5 STATIC |
| [r26_aux_cross.md](r26_aux_cross.md) | R26-C：辅助 DMA 跨机型静态对照（D300/D3/D3X/D300S/D700）——五 B 模块六项目标（通道基址表邻接序列+第三项 RAM 描述符、16B 分派表四锚点 tag/argc/handler、维度表打包字、640×480 分辨率对、ISR 等价簇、aux3 两配置站点间距 `0x198`）全部确证同构；A 段对三 aux 基址 0 命中；前邻标志/传感器半幅/描述符指针为机型差异，外设身份仍 INFO；33 PASS / 0 FAIL / 22 INFO |
| [r27_task8_cmd1.md](r27_task8_cmd1.md) | R27-A：A 侧 Task8 cmd1 派发索引与帧头来源——`0x0AD112` 索引公式 `[0x41A5E]`×12→`0xE6908`→b3×4→`0x3F15C`（cmd1=`0x082572`）；`0x41A66..68=FE 00 00` 由 `0x0AD0A2 call:d 0x0AD700` 的 `stb@0x0AD716` 自 RX 缓冲 `0x41952` 逐字节拷入；失败 `0x0825BE→0x0825C4 set_flg(9,0x4000)`/成功 `0x0825BA set_flg(9,0x2000)`（更正 R26 `0x0825BC` 为成功路径 bra）；`cf_aa` 诊断反事实命中成功路径；10 例 36.0–40.0M 步未截断；42 PASS / 0 FAIL / 55 INFO |
| [r27_flag9_8000.md](r27_flag9_8000.md) | R27-C：flag9 `0x8000` 计数回调链——init `0x081514→0x081858` 写 `0x417F8=8`/槽 `0x417F4=0x0822F2`/门控 `0x3F40D` bit2；唯一递减 `0x0822D8`；归零经槽→`0x08231A set_flg(9,0x8000)`；长窗口 `diag_full_long` 复现归零、flag9=`0x00048704`、Task1 `ret_e000=1`；短窗截断归因观测窗口敏感性；`diag_pregate` 计数=7 排除第二写者；13 PASS / 0 FAIL / 24 INFO |
| [r27_dev700_upstream.md](r27_dev700_upstream.md) | R27-B：B 侧 DEV700 上游与 `D300_B_STAT6500` 观测——派发者扩大普查仍未定位；`watch 0x4F` 等价性对照通过，自然 `0x4F` 仅 `00→1B@0x40460`、`1B→1A@0x4047A`，poke 清位后恢复写者 `0x404A8/0x4047A`（不在写块 `0x404AC`）；状态块 `0x65000000` 观测窗口落地默认关 `D300_B_STAT6500`（`0x190`B）；开窗比较状态字实为锚块 `0x9F59EF70`，poke+inject 命中 `0x172D12/0x172ECA` 但下游 `0x170672/0x170866/0x170A64` 仍 0、TCB dormant，==3 未触发 `0x172BEA`；45 PASS / 0 FAIL / 510 INFO + 16 STATIC |
| [r24_rlt50.md](r24_rlt50.md) | R24：A 侧 `0x0050..0x0057` 重载定时器 `D300_A_RLT50` 默认关最小模型——静态注册器调用点/四重装常量/init 尾部三 call 复核、B 侧 `0x04049E` 门控极性更正；默认关 0 行 RLT50 日志且 Task8 保持 `0x10`；仅开 RLT50 周期 157 arm/156 fire/vec 0x19 受理 156、TRG 自清 `0x0A`；叠加 TICK2 在 `0x0ACE84` 只读观测 `0x45980=0x45B30`、TCB+8 `0x10→0`、SP `0x4699C`、终态栈 29/64 非零；UART3 帧后 `wup8=3/ret8=1`、flag9 `0x00048704`、`0x08231A/0x0815C8/0x0815E0/0x081622` 各 1 命中；动态均为诊断激励边界；71 PASS + 22 INFO |
| [r23_dev700.md](r23_dev700.md) | R23-B：B 侧 `0x40070000` 设备（vec 0x37/0x38）默认关最小模型——静态复核向量表/helper `0x4049E`/19 项初始化表/29 站点/`+0x12` bit7(0x80)·bit15(0x8000) 忙位/ICR `0x467/0x468=0x18`；`nikon_d300.c` 新增 `d300_add_dev700`（仅 `D300_B_DEV700=1` 挂 0x40070000/0x100 半字影子窗口，忙位上升沿挂定时器、到期清位并 `fr_request_irq` vec 0x37/0x38 lvl 0x18，旋钮 `VEC/LVL/DELAY/LOG`）；默认关 idle 14,997,492 步与 R22-B 逐位一致；默认开初始化回读吻合但 `0x4F` bit1=0 无忙位触发，ISR→tid8 未闭环；增量重编通过；20 PASS + 48 INFO + 1 STATIC |
| [r23_a_task8_trigger.md](r23_a_task8_trigger.md) | R23-A：A 侧 Task8 触发通道与低 4K 端口身份——oracle 真实器件只绑 0x18/0x23/0x2B（`dev_bits.py` 为合成桩不是器件证据），QEMU A 侧无 vec 0x13/0x14/0x19/0x1A raise 者；`0x41A56` 为 16 位字（idle `0x41A56=0x00/0x41A57=0x20`，CB_B bit6/CB_A bit7 均 0）；`0x0AD58E` RMW `0x41/0x43`、`0x0AD67C` RMW `0x56/0x57`（末态 0x57=0x0B，比较常量 0x04E1/0x1869/0x61A7/0xC34F）；base/xfer_both 19.998M 步未截断、槽位/TCB/受理 0 命中；证据不足不出器件模型；36 PASS + 11 INFO |
| [r23_a106b.md](r23_a106b.md) | R23-C：A106B=2 写者全景 taint——静态可解析写者仅 `0x170818←0`/`0x170838←1`/`0x198038←0`（加动态 `0x170A52` 清零），无 word/halfword 宽写覆盖 `0x6B`，同页其它写者偏移不可达；双门控 `0x168092`（`0x167EC0`，`set_flg(12,0x30)`）/`0x1961F6`（T7 链，置位 `0x9F58DEBE` 位 8）；33 消费者 32 判 ==2/1 判 ==1，枚举 0 空闲/1 过渡/2 就绪；idle 与 cf_populated_rw 均未截断、值 2 未出现、间接 store 194,580 条不可定位；12 PASS + 33 INFO + 6 STATIC |
| [r16_task1_sched.md](r16_task1_sched.md) | R16-A：Task1 唤醒后未续跑根因收敛——7×vec0x23+7×vec0x1E→flag3 0x2000，但 0x081492 等全 0；set_flg 未走等待者入队分支 0xFED5A..0xFEDAE，链表仍 0x459A0；18 PASS |
| [r16_task1_gates.md](r16_task1_gates.md) | R16-B：wai_flg 返回点 0x08148C..0x08151C 门控链核实 + A 侧 0x40000..0x4005F 引用普查；静态 37 + 动态 11 断言 |
| [r16_flag4_src.md](r16_flag4_src.md) | R16-C：槽 0x3F07C(2 写者)/0x3F020(6 写者) 全镜像普查，两回调无直接 call；[0x560] bit3 无固件置位写者；自然链 vec0x25/0x11 0 受理；48 PASS |
| [r15_task1_ipc.md](r15_task1_ipc.md) | R15-B：R13 自然链复测 + 延长 4s 观测——Task1 唤醒后未续跑（0x081492/0x081516/0x0AD144/0x0ACB28/0x0ACC12/0x0ACC32 全 0）；Task8 TCB/协议块/位图全 0；trace 显示 wai_flg→内核→idle；18 PASS |
| [r15_flag4_chain.md](r15_flag4_chain.md) | R15-A：Task6 flag4 静态链补全——四 bit set_flg 站点/槽/向量映射（vec 0x11→0x3F020→0xA9560 无 int 自注销；0x3F0E4 状态机 0xA92E8→0xA9616；0x80/0x100/0x200/0x400 站点）；37 PASS |
| [r15_a_vec25.md](r15_a_vec25.md) | R15-C：A 侧 vec 0x25 事件源边界——门控复核为 `[0x560]` bit3（非 0x45658），默认路径 0x081336 仅 ret，A 段无高地址 MMIO；证据不足不加器件模型（10 PASS） |
| [r13_d592_natural.md](r13_d592_natural.md) | R13：A 侧 `0x592/0x595` 器件（`D300_A_D592=1` 默认关）自然 vec 0x1E 闭环：7 对 UART1 字节→7 次真实 RX IRQ + 7 次器件事件→`0x3FF99=0x80`、`set_flg(3,0x2000)`、Task1 唤醒（8 PASS）；边界：Task6 仍 WAITING flag4 `0x780` |
| [r12_uart_cycle7.md](r12_uart_cycle7.md) | R12 七轮闭环：UART1 RX ISR 写 0x8f=0 关使能；Task5 `0xA67C2` 写 0x8f=0x0c 清 FIFO/清 pending、阈值 2、borl #1/#2 重武装；bit0=1 需 `0xA64EA`→`0xA652A` 等 vec 0x1E（ISR `0x080C52` 以 0x595 bit0 门控槽 0x3F054→`0xA6A1A` wup_tsk(5)）才 r8++；受控替身 7 轮打通 `set_flg(3)` 与 T5/T1/T6 链（11+18+6 PASS；边界：模型缺 0x592/0x595 设备） |
| [r11_uart86_rx_byte.md](r11_uart86_rx_byte.md) | R11 更正：`0x86` 是 UART1 MMIO 寄存器(+6/+7)，`0x3FF98`=UART1 接收字节；全 0x55 流 bit0=1 仍不足 7 轮唤醒（3 PASS + 3 PASS） |
| [r10_status_shadow.md](r10_status_shadow.md) | R10：`0x3FF98` = 直接页 `0x86` 低字节影子（handler `0xA6938` 还原）；`0x86` A 侧 0 写但异步变化；bit0 需连续 7 次为 1 才置 `0x3FF99` bit7（7 PASS + watch PASS）；Task6 `set_flg(4)` 函数/槽位映射 |
| [r9_task5_gate.md](r9_task5_gate.md) | R9 Task5 完成门：`0x3FF99` bit7（`0xA638C btsth#8`）→`set_flg(3)`；置位点 `0xA64E2 borh#8` 需 `0x3FF98` bit0=1（`0xA64C8 btstl#1`）；watch 实证 `0x3FF98=AA@0xA694A`、`0x3FF99=20@0xA6700`（11 PASS） |
| [r8_wup_bp.md](r8_wup_bp.md) | R8 断点实证 vec 0x23 ISR→回调槽 `0x3F074=0xA6938`→`wup_tsk(5)@0xA6960`；Task5 唤醒后经 `0xA64C8` 检查 `0x3FF98` bit0 回环，`set_flg(3)` 仍未达（9 PASS + 2 INFO；修正 R7 槽值假设） |
| [r7_task6_callback.md](r7_task6_callback.md) | R7 Task6 等待上游 + `wup_tsk(5)` 回调槽 `0x3F074`（vec 0x23 ISR `0x080D8A` 调用；UART1 RX IRQ 实跑受理后 T5/T6/T1 仍 WAITING，flag3/4=0；9 PASS + 1 INFO） |
| [r6_task5_slp.md](r6_task5_slp.md) | R6 Task5 处理链卡点定性：`0x0A6810 svc 0xDA slp_tsk` 睡眠（非路径超 4M 步），栈保存 PC `0x0A6812`、返回 `0x0A64C8`；`wup_tsk(5)` 六站点 trace 0 命中；Task6 `wai_flg(0x780)` 也 WAITING；含 gate QEMU 路径修复（10 PASS + 2 INFO） |
| [r5_t7_flag12.md](r5_t7_flag12.md) | T7 flag12→T19/T22 R5：静态 `twai_flg(12,0xA2A05E1C)`@`0x175270`、bit5 写者 `0x1680A6`、唤醒链至 `sta_tsk(19)`；动态 idle/按 OK 下 T19/T22 TCB+8=0x10、T7 站点全 0、位图 0（12 PASS + 62 INFO） |

### A/B 双 CPU IPC 与命令表

| 报告 | 内容 |
| --- | --- |
| [`ctr5c_ipc_byte_mode.md`](ctr5c_ipc_byte_mode.md) | B-CPU CTR5C IPC Socket 帧口/逐字节 RX、EVT 字节锁存、aux DMA 真实序列触发与 v8 改进合入（15 项 + 回归） |
| [`d300_ab_ipc_static_audit.md`](d300_ab_ipc_static_audit.md) | A↔B IPC 静态反汇编与命令表核对：A UART3 RX 状态机、A 80 项 vs B 70 项命令表、59/70 一致与 11 项差异边界 |
| [`d300_ab_ipc_round2.md`](d300_ab_ipc_round2.md) | A↔B IPC Round 2：A 协议任务 `0x0ACC32`/任务 8 TCB 未初始化、RX ISR `wup_tsk(8)` 唤醒链、逐字节 TX 端到端补齐 |
| [r3_a_dispatch.md](r3_a_dispatch.md) | A-CPU 0x44 请求调度建模：`D300_A_DISPATCH=1`、vec 0x3F 受理 7 次、Task 1 `0x08133A` 首命中、Task 8 未进、无跑飞（13 PASS + 46 INFO） |
| [r3_a_task1_entry.md](r3_a_task1_entry.md) | A 任务 1 入口静态：`0x083B78` 唯一入口 `0x083ABE` rel12 call、`0x3F40C` bit1 4 写者、`0x3F8C6` 位图 79 引用分类（纯静态 INFO） |
| [r4_a_task8.md](r4_a_task8.md) | A 协议任务 8 链 R4：5 场景链上 9 PC 全 0、回调表 `0x3F028/0x3F040` 经 vec `0x13/0x14/0x19/0x1A`、模型无这些 vec 旋钮、`D300_A_TICK2` 单独跑飞（20 PASS + 90 INFO） |

### 指令语义、差分与工具量具

| 报告 | 内容 |
| --- | --- |
| [`insn_diff.md`](insn_diff.md) | 单指令差分测试（QEMU vs Oracle） |
| [`branch_diff.md`](branch_diff.md) | 条件分支差分测试 |
| [`ctrl4_diff.md`](ctrl4_diff.md) | 控制流四条（jmpd / callr / callrd / inte）差分测试 |
| [`cop_trap.md`](cop_trap.md) | cop* 未找到协处理器陷阱实现与 Oracle A9 |
| [`inte_manual_trap.md`](inte_manual_trap.md) | INTE 真陷阱实现（手册 §7.92）与覆盖总账 168/168 |
| [`manual_and_hw_fixes.md`](manual_and_hw_fixes.md) | 手册裁定（A2/A3/A5/向量公式）+ 设备层核实 + poke/watch 修复 |
| [`helper_safety_and_manual2.md`](helper_safety_and_manual2.md) | 手册续查（MULU N / ENTER）+ 探针 TLB 安全 + F15 + 协处理器差分 |
| [`disp_regs_diff.md`](disp_regs_diff.md) | `d300_disp` 寄存器微差分与 Oracle PrioEncoder 修复 |
| [`oracle_fixes.md`](oracle_fixes.md) | 量具修复 + 实时操作命中点稳定性 |
| [`device_reset_audit.md`](device_reset_audit.md) | 复位完整性审计报告（CPU / 设备 / 定时器） |

## artifacts/ 文件说明

| 文件 | 生成者 / 用途 |
| --- | --- |
| `ui_gallery_manifest.json` | `qemu-fr/tools/probe_ui_ctx.sh`：180 条固件屏幕条目（`name / ctx / fb0_nonzero / source`） |
| `ui_gallery_pages.json` | `qemu-fr/tools/ui_gallery_pages.py`：9 页分页总览的索引区间与条目 |
| `language_blocks.json` | `qemu-fr/tools/lang_blocks.py`：15 套语言表静态盘点 |
| `language_switch.json` | `qemu-fr/tools/probe_lang.sh`：语言切换动态矩阵 |
| `key_event_injection.json` | 按键 / 事件注入实测记录 |
| `operation_sim.json`、`op_*_result.json` | `qemu-fr/tools/op_sim.py`：各上下文操作模拟结果 |
| `live_op_selftest.json` | `qemu-fr/tools/live_op_selftest.py`：实时操作事件端到端自检 |
| `live_ui_selftest.json` | `qemu-fr/tools/live_ui_selftest.py`：Web 控制台 + 相机 HUD 自检 |
| `launcher_selftest.json` | `qemu-fr/tools/launcher_selftest.py`：`start-d300.bat` 一键启动自检 |
| `gate_cf.log` | `qemu-fr/tools/gate_all.sh` 37 维时期的一次全量日志（历史存档） |
| `other_steps.json`、`partial_recovered.json`、`scan_alt_template.json` | 屏幕方法表其他 step / 局部恢复 / 替代模板扫描的中间数据 |
| `expeed_7000_initlog.txt` | EXPEED 端口初始化抓包日志 |
| `boundary_audit_round2.json` | `qemu-fr/tools/audit_boundaries.py`：环境变量/桩入口清点与文档交叉核对明细（18,830 行） |
| `r3_a_dispatch/` | `qemu-fr/tools/probe_r3_a_dispatch.py`：`r3_a_dispatch.json` + 三场景 `qemu.log` + 开/关 mtree（大体积 `trace.tr` 已剔除，可由探针重生成） |
| `r3_a_bitmap_dump.txt`、`r3_a_b78_refs.txt` | `qemu-fr/tools/analyze_r3_a_entry.py`：A 段 `0x3F8C6` 位图 79 处引用明细、`0x083B78` 引用扫描转储 |
| `r4_a_task1_chain/` | `qemu-fr/tools/probe_r4_a_task1_chain.py`：`r4_a_task1_chain.json` + 三场景 `watch.log`/`qemu.log` + `disp_on_long/block_sequence.txt` |
| `r4_a_task8/` | `qemu-fr/tools/probe_r4_a_task8.py`：`r4_a_task8.json` + 五场景 `qemu.log`（大体积 `trace.tr` 未入库，可由探针重生成） |
| `r4_t19_chain/` | `qemu-fr/tools/probe_r4_t19_chain.py`：`probe_r4_t19_chain.out` + 静态扫描/反汇编/分类转储与复跑脚本 |
| `r4_ser50_edge/` | `qemu-fr/tools/probe_r4_ser50_edge.py`：`results.json` + 五案例 `.log`/`.log.err` |
| `r5_a_flag3/` | `qemu-fr/tools/probe_r5_a_flag3.py`：`r5_a_flag3.json` + 实跑日志 |
| `r5_a_vec13/` | `qemu-fr/tools/probe_r5_a_vec13.py`：`r5_a_vec13.json` + 静态辅助转储 + 6 场景 `qemu.log`（大体积 `trace.tr` 未入库，可由探针重生成） |
| `r5_aux_dma/` | `qemu-fr/tools/probe_r5_aux_dma.py`：`r5_aux_dma.json`/`.log` + `raw_4018_pool.json` |
| `r17_task1_resume/` | `qemu-fr/tools/probe_r17_task1_resume.py`：`r17_task1_resume.json`（`af_off`/`af_on` 两组 trace 统计/窗口/寄存器快照；大体积 `trace.tr` 已剔除，可由探针重生成） |
| `r18_task1_xfer/` | `qemu-fr/tools/probe_r18_task1_xfer.py`：`r18_task1_xfer.json`（base/xfer524/xfer_both 三组 trace 统计/窗口/寄存器快照） |
| `r18_flag4_source/` | `qemu-fr/tools/probe_r18_flag4_source.py`：`r18_flag4_source.json`（base×2 + xfer_on 三组） |
| `r18_key_flag12/` | `qemu-fr/tools/probe_r18_key_flag12.py`：`r18_key_flag12.json`（自然启动 idle/press 两组） |
| `r18_aux_dma/` | `qemu-fr/tools/probe_r18_aux_dma.py`：`r18_aux_dma.json`（A 侧两轮 + B 侧自然启动） |
| `r19_task1_after534/` | `qemu-fr/tools/probe_r19_task1_after534.py`：`r19_task1_after534.json`（base/xfer524/xfer_both 三组，上限 80M） |
| `r19_key_flag12_src/` | `qemu-fr/tools/probe_r19_key_flag12_src.py`：`r19_key_flag12_src.json`（静态站点 + 自然启动 idle/press 长窗口） |
| `r19_flag4_560/` | `qemu-fr/tools/probe_r19_flag4_560.py`：`r19_flag4_560.json`（六组 A 侧对照 + `0x550..0x57F` watch） |
| `r19_aux_desc/` | `qemu-fr/tools/probe_r19_aux_desc.py`：`r19_aux_desc.json`（字段解码 + 三场景观测） |
| `r20_task1_flag9/` | `qemu-fr/tools/probe_r20_task1_flag9.py`：`r20_task1_flag9.json`（base/xfer_both 两组 + `0x3F15C` 表/槽/缓冲快照，上限 80M） |
| `r20_flag4_560/` | `qemu-fr/tools/probe_r20_flag4_560.py`：`r20_flag4_560.json`（静态普查 + base/xfer_on + diag_vec25/diag_vec11 四组） |
| `r20_key_flag12/` | `qemu-fr/tools/probe_r20_key_flag12.py`：`r20_key_flag12.json`、`run.log`、`static_r20.{py,json}`（静态解码 + idle/press/stub_frame/stub_byte 四轮） |
| `r20_aux_desc2/` | `qemu-fr/tools/probe_r20_aux_desc2.py`：`r20_aux_desc2.json`（描述符缓冲窗口/watch + 三场景观测） |
| `r21_task1_40100/` | `qemu-fr/tools/probe_r21_task1_40100.py`：`r21_task1_40100.json`（base/xfer_both 两组 `0x40100` 位源与 `0x41A66` 快照，上限 80M） |
| `r21_flag4_560/` | `qemu-fr/tools/probe_r21_flag4_560.py`：`r21_flag4_560.json`（静态普查 + base/xfer_on/diag_vec25/diag_vec11 四组） |
| `r21_key_flag12/` | `qemu-fr/tools/probe_r21_key_flag12.py`：`r21_key_flag12.json`、`run.log`（静态解码 + idle 自然基线只读） |
| `r21_aux_desc3/` | `qemu-fr/tools/probe_r21_aux_desc3.py`：`r21_aux_desc3.json`（146 条分派表 + 10 条维度解码 + 三场景只读） |
| `r22_task8_create/` | `qemu-fr/tools/probe_r22_task8_create.py`：`r22_task8_create.json`（A 侧任务描述表/Task8 记录/回调槽 `/ 0x41A56` 位 + base/xfer_both 只读动态） |
| `r22_key_flag12/` | `qemu-fr/tools/probe_r22_key_flag12.py`：`r22_key_flag12.json`（静态反汇编 + WSL idle 只读快照/PC 计数/watch） |
| `r22_flag4_560/` | `qemu-fr/tools/probe_r22_flag4_560.py`：`r22_flag4_560.json`（oracle/模型普查 + 66 站点复核 + base/xfer_on 只读动态） |
| `r25_task8_dispatch/` | `qemu-fr/tools/probe_r25_task8_dispatch.py`：`r25_task8_dispatch.json`（静态派发器/命令表 + full/second_frame/long 三组 QEMU 诊断动态） |
| `r25_dev700_chain/` | `qemu-fr/tools/probe_r25_dev700_chain.py`：`r25_dev700_chain.json`（静态 helper/写者/轮询站点 + off/on idle 与 vec 0x37/0x38 注入只读动态） |
| `r25_cross_model/` | `qemu-fr/tools/probe_r25_cross_model.py`：`r25_cross_model.json`（D300/D3/D3X/D300S/D700 跨机型 10 段静态普查） |
| `r26_task8_gate/` | `qemu-fr/tools/probe_r26_task8_gate.py`：`r26_task8_gate.json`（静态 `0x41A56` 位写者/`0x0AD030` 校验 + baseline/poke_gate2_post/poke_pregate 三组 QEMU 诊断动态） |
| `r26_dev700_dispatch/` | `qemu-fr/tools/probe_r26_dev700_dispatch.py`：`r26_dev700_dispatch.json`（静态 helper/门控/派发扫描 + off/on/cfA/cfB 八组 QEMU 诊断动态） |
| `r26_aux_cross/` | `qemu-fr/tools/probe_r26_aux_cross.py`：`r26_aux_cross.json`（D300/D3/D3X/D300S/D700 五 B + 五 A 段跨机型静态普查） |
| `r27_task8_cmd1/` | `qemu-fr/tools/probe_r27_task8_cmd1.py`：`r27_task8_cmd1.json`（静态派发/帧头/比较 + 10 组 QEMU 诊断动态） |
| `r27_flag9_8000/` | `qemu-fr/tools/probe_r27_flag9_8000.py`：`r27_flag9_8000.json`（静态计数链 + 五组 QEMU 诊断动态） |
| `r27_dev700_upstream/` | `qemu-fr/tools/probe_r27_dev700_upstream.py`：`r27_dev700_upstream.json`（静态派发者/门控普查 + off/on/watch/cf/STAT6500 只读动态） |
| `r24_rlt50/` | `qemu-fr/tools/probe_r24_rlt50.py`：`r24_rlt50.json`（静态注册器/常量 + off/rlt_only/knob/task8/full 五组 QEMU 诊断动态） |
| `r23_dev700/` | `qemu-fr/tools/probe_r23_dev700.py`：`r23_dev700.json`（静态 29 站点 + 默认关/默认开 idle 只读动态与回读对照） |
| `r23_a_task8_trigger/` | `qemu-fr/tools/probe_r23_a_task8_trigger.py`：`r23_a_task8_trigger.json`（外设身份普查 + 端口 RMW 解码 + base/xfer_both 只读动态） |
| `r23_a106b/` | `qemu-fr/tools/probe_r23_a106b.py`：`r23_a106b.json`（全景 taint 扫描 + 门控/枚举解码 + idle/cf_populated_rw 只读 watch） |
| `r13_d592/` | `probe_r13_d592_natural.py`：`r13_d592_natural.json` |
| `r12_rx7/` | `probe_r12_cycle7.py`：`r12_cycle7.json`；`probe_r12_rx_stall.py`：`r12_rx_stall.json`；`probe_r12_uart_rearm.py` 为静态断言无产物 |
| `r11_uart86/` | `probe_r11_uart86_writers.py`：`r11_uart86_writers.json`；`probe_r11_odd_state.py`：`r11_odd_state.json`；`probe_r11_odd_rx.py`：`r11_odd_rx.log` |
| `r10_bp/` | `probe_r10_handler_bp.py`：`r10_handler_bp.json`；`probe_r10_watch_src.py`：`r10_watch_0x86.{log,json}` |
| `r9_gate/` | `qemu-fr/tools/probe_r9_task5_gate.py`：`r9_task5_gate.json` + `D300_WATCH` 写记录 `r9_watch.log` |
| `r8_wup_bp/` | `qemu-fr/tools/probe_r8_wup_bp.py`：`r8_wup_bp.json` + 实跑日志 |
| `r7_task6_callback/` | `qemu-fr/tools/probe_r7_task6_callback.py`：`r7_task6_callback.json` + 实跑日志 |
| `r6_task5_wait/` | `qemu-fr/tools/probe_r6_task5_wait.py`：`r6_task5_wait.json` + 实跑日志 |
| `r5_ser50_bit3/` | `qemu-fr/tools/probe_r5_ser50_bit3.py`：`results.json`、`README.md`、ISR 反汇编与 A/C/D 三案例 `.log` |
| `r5_t7_flag12/` | `qemu-fr/tools/probe_r5_t7_flag12.py`：`r5_probe_static.out`/`r5_probe_dynamic.out` + `static_r5_bits.py/.out`、`static_r5_t7.py/.out` |

## 重新生成屏幕图与画廊

```bash
bash qemu-fr/tools/probe_ui_ctx.sh        # 产出各屏幕 raw（WSL 下 <WORK>）
python3 qemu-fr/tools/ui_contact_sheet.py # -> results/analysis/screens/ui_gallery_contact_sheet.png
python3 qemu-fr/tools/ui_gallery_pages.py # -> screens/ui_gallery_page_*.png + artifacts/ui_gallery_pages.json + ui_gallery.html
```

相关的工程与逆向专题文档见 [`../../qemu-fr/docs/`](../../qemu-fr/docs/)，阶段/升级链归档见 [`../../docs/`](../../docs/)。
