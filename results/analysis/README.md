# results/analysis —— 专题报告、屏幕截图与机器产物

本目录集中存放 D300 模拟器各轮开发/逆向的**专题报告**、**真实固件屏幕截图**和**自检/机器可读产物**。

## 目录结构

| 路径 | 内容 | 当前数量（2026-12-30） |
| --- | --- | --- |
| `*.md` | 专题报告：逆向结论、模型合入记录、探针与实测报告 | 352 篇（含本 README；专题报告 351 篇） |
| `ui_gallery.html` | 三语（中 / 英 / 日）单文件 HTML 画廊，内嵌 180 条屏幕索引与 metadata；图片以相对路径 `screens/...` 引用，浏览器离线直接打开 | 1 |
| `screens/` | 640×480 8bpp 灰度 PNG：每张固件屏幕 `ui_ctx_<name>_fb0.png`，以及拼图总览 `ui_gallery_contact_sheet.png`、分页总览 `ui_gallery_page_01..09.png` | 243 张 |
| `artifacts/` | 机器可读产物：屏幕清单、自检 JSON、语言表 JSON、初始化日志、gate 日志等（含 `r3_*`–`r198_*` 子目录） | 250 个目录（磁盘口径，含少量未跟踪本地目录；修正前轮 244 过期计数） |

> 报告正文里提到图片/JSON 时，相对本目录的路径为 `screens/<名字>.png`、`artifacts/<名字>.json`；从仓库根写全路径即 `results/analysis/screens/...`、`results/analysis/artifacts/...`。

## 怎么找

- **看真实固件界面**：打开 [`ui_gallery.html`](ui_gallery.html)（支持按 name/ctx 搜索、来源筛选、三语切换）；总览拼图见 [`screens/ui_gallery_contact_sheet.png`](screens/ui_gallery_contact_sheet.png)。
- **看屏幕对应的上下文**：[`artifacts/ui_gallery_manifest.json`](artifacts/ui_gallery_manifest.json) 记录 180 条 `name / ctx / fb0_nonzero / source`；[`artifacts/ui_gallery_pages.json`](artifacts/ui_gallery_pages.json) 记录每页分页总览的索引区间。
- **找某条结论**：按主题查下表，或直接在本目录 `grep` 关键词。

## 主题索引（全部 351 篇专题报告，另含本 README）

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
## Round 28 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r28_task8_cmd1aa.md](r28_task8_cmd1aa.md) | 44 PASS / 0 FAIL / 19 INFO | cmd1 handler `0x082572` 仅比较帧头三字节 == `0xAA`（成功 0x2000 / 失败清槽+0x4000）；`0xAA AA AA` 自然来源未闭环 |
| [r28_flag9_upstream.md](r28_flag9_upstream.md) | 10 PASS / 0 FAIL / 20 INFO / 5 STATIC | timer ISR `0x080588` 位域 cascade；链 B 入口 `0x0808A0`（`0x3F40D` bit2）；长窗口归零唤醒回调 |
| [r28_dev700_state3.md](r28_dev700_state3.md) | 18 PASS / 0 FAIL / 9 STATIC（静态-only） | 外层状态字 32-bit 比较；==3 未命中根因内层计数/字节字段未预置；动态 4 例未跑 |

## Round 29 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r29_dev700_state3_dyn.md](r29_dev700_state3_dyn.md) | 38 PASS / 0 FAIL / 171 INFO / 8 STATIC | 字段修正 `EF78/EFA4`；反事实 `0x172BEA/0x172DAA` 可达；tid8 派发者仍未定位（7 例 trace 未截断） |
| [r29_task8_cmd1validate.md](r29_task8_cmd1validate.md) | 26 PASS / 0 FAIL / 30 INFO | 校验段五判断 + 拷贝簇 `0x0AD700`；UART3 注入 `01 00 AA AA AA` 走通成功路径（诊断激励）；`0x3F8D0` bit1 置位者未定位 |
| [r29_flag9_upstream.md](r29_flag9_upstream.md) | 13 PASS / 0 FAIL / 20 INFO / 9 STATIC | `0x3F40D` bit2 置位唯一 `0x08186C`、清位 `0x081870/0x0822E4`；替身不驱动链 B；`0x3F407` bit7 为独立链；更正 R28 `0x081BF0` 为 bit3 |
| [r29_aux_gate.md](r29_aux_gate.md) | 13 PASS / 0 FAIL / 24 INFO | 断点 `0x1A1B08` 对象状态门控（top2 !=3）；`0x1C4000` 表 253 条与双 walker；tag 触发源与对象表写者未定位 |

## Round 30 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r30_dev700_gate_writers.md](r30_dev700_gate_writers.md) | 5 PASS / 0 FAIL / 14 INFO / 15 STATIC | 锚块 EF70/78/94/98 无直接写者、EF74 仅 ISR RMW、EFA4 唯一写站点 `0x171640`；gate 状态机入口未定位，`0x21A228` 为 gate5AB0 RMW；`0x6500` 状态块 13 写/26 读（补记 BEA 叶子 2 写）；自然基线全 0 |
| [r30_task8_nextgate.md](r30_task8_nextgate.md) | 21 PASS / 0 FAIL / 38 INFO / 3 STATIC | `0x3F8D0` bit1 置位者 = helper `0x0AD0B0`（`0x0AD0C8 orb`，调用者 `0x0AD0A6`）；三帧多帧阻塞收窄到两遍任务体（第二遍 path_b 二次休眠）；`0x0A156C` 经内联 `r12` 分派 `0x09898C→0x098990` |
| [r30_flag9_tail_bit7.md](r30_flag9_tail_bit7.md) | 10 PASS / 0 FAIL / 17 INFO / 9 STATIC | 长例尾部 3 次递减排除替身、归 vec `0x2B` 长窗自然累积；`0x458FF` 倒计时字节（重武装 250）与 handler 三掩码条件；`0x3F407` bit7 6 置/6 清站点、指针表 `0x0E6CC8/CCC/CE0` 归属 |
| [r30_aux_obj_release.md](r30_aux_obj_release.md) | 22 PASS / 0 FAIL / 0 INFO / 5 STATIC | 订正门控对象为 `desc+0x100` bits3..2 OR `[0x84A2]`；自然门控分支已走过，反事实置 3 不打通武装链；门后首阻塞 `0x1A3D68` bits7:6==27；walker B 无静态外部调用者 |

## Round 31 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r31_task8_tail.md](r31_task8_tail.md) | 9 PASS / 0 FAIL / 1379 INFO / 4 STATIC | 三帧第二遍 gate1 `0x41A56=0x20` 落空、gate2 `0x2C`(bit3=1)→path_b `0x0ACD58`，bit3 由 `0x0AD442` 置位；helper `0x0AD0B0` 位号实参 `R4=1`（来源未闭环）；`0x0988DE` 簇为启动早期自治路径；位图仅 `0x3F8C6` bit2 改写 |
| [r31_dev700_entry.md](r31_dev700_entry.md) | 5 PASS / 0 FAIL / 30 INFO / 14 STATIC | `0x17827E` 为 `0x17827A` 后 `enter #7` 续点；两函数仅在描述符表 `0x1CA6B0`；gate5AB0 自然 `0x09`（bit0=1）、`0x21A228` 回写 AB0 并置 bit3、`0x1706C4` 只读测试（更正 R30）；绝对 bit0 置位点 0 |
| [r31_flag9_dispatch.md](r31_flag9_dispatch.md) | 5 PASS / 0 FAIL / 12 INFO / 8 STATIC | `0x0AD7BE` 实为入口 `0x0AD7C0`，经 `0x0AD752 call:d` 进入；事件码表 `0x0E6CC8..` 实为 18 项（更正 12 项）、索引 `0x3F4CA−0x20`；`0x3F407` bit7 自然主源仅 `0x0AD7FC` 一次 |
| [r31_aux_state.md](r31_aux_state.md) | 22 PASS / 0 FAIL / 3 INFO / 6 STATIC | 订正 R30：`0x1A3D68` 提取 bit5（非 bits7:6），27 为 `R14` 栈帧位移（非常量）；`desc+0x100` 为 CF/第二通道只读状态（模型无翻转旋钮）；`[0x84A1]` 无 ROM 写者；watch 不穿透 SDRAM 边界 |

## Round 32 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r32_task8_frame2.md](r32_task8_frame2.md) | 21 PASS / 0 FAIL / 11 INFO / 1 STATIC | Task8 第二帧首分岔钉死 PC `0x0ACC8C`（gate2 bit3）：首遍 `0x41A56=0x24`→`0x0AD030` 校验消费，第二遍 `0x2C`→path_b；置位 `0x0AD442`、`0x0ACC50` 只在 gate1 前清、首遍靠 poke `0x0ACC84` 清；proto `0x4184A` 高字节无重装 |
| [r32_flag9_eventmap.md](r32_flag9_eventmap.md) | 0 PASS / 0 FAIL / 9 STATIC / 2 INFO | 纯静态：18 项 handler 结构映射；均只操作 RAM 状态块/固件内嵌表，无编目 MMIO、无 vec ISR 引用；`0x3F407` bit7 判为内部事件/状态标志（不定名外设） |
| [r32_aux_84a1.md](r32_aux_84a1.md) | 6 PASS / 0 FAIL / 2 INFO / 3 STATIC | `[0x84A1]` 无直接立即数 ROM 写者（唯一引用读者 `0x1A3656`），自然末态 0；清零 `D300_COLD_RESET` memset + `PC=0x403AE`；`[0x84A1]==1` 走 `desc+0xC/+0x10` 分支 |
| [r32_static_tables.md](r32_static_tables.md) | 纯静态（无探针、无动态） | A 侧事件码表 `0x0E6CC8` 18 项 handler 全列；B 侧 (key, handler) 表 `0x1CA570..0x1CA768` 64 项（`0x1CA6D0: 0xFD800000→0x17827A`、`0x1CA6D8: 0xFC810000→0x178B92`）；表边界立即数 4 处；候选 walker 段 `0x179270`/`0x178FD8`（调用 `0x175A82`，未闭环） |

## Round 33 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r33_task8_ad5ea.md](r33_task8_ad5ea.md) | 14 PASS / 0 FAIL / 6 INFO / 1 STATIC | `0x0ACC84 ldi R12=0xAD5EA`→`0x0ACC88 call:d R12`；helper `0x0AD5EA` 立即数集不含 `0x41A56`（不负责清 bit3）；R31 工件未监控该两 PC（命中 0）；第二遍 bit3 未清＝gate1→gate2 区间无固件清位站点 |
| [r33_dev700_walker.md](r33_dev700_walker.md) | 10 PASS / 0 FAIL / 4 INFO / 4 STATIC | 段 #1 `0x17926C..0x1792EB` 步长 8（表首 `0x1CA570`）、`0x1792DC call r0` 候选分派点（key/handler 槽未闭环）；段 #2 `0x178FD2..0x17905B` 步长 0xC（邻表）；`proven_walker=false`；两段 PC 未被 R31 监控 |
| [r33_aux_84a1_cf.md](r33_aux_84a1_cf.md) | 7 PASS / 0 FAIL / 8 INFO / 2 STATIC | poke `84A0:0001` @ `0x1A3656`（10,417,495 步未截断）：走 `==1` 分支（`0x1A3662/666/668` 各 1）；aux 仍未武装/GO，器件状态 0x2C/0x80 不变 |

## Round 34 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r34_aux_downstream.md](r34_aux_downstream.md) | 8 PASS / 0 FAIL / 14 INFO / 2 STATIC | poke `84A0:0001` @ `0x1A3656`（11,029,506 步未截断）：链站点唯一未达 `0x1A3898`（desc 写函数入口），调控门 `0x1A1B9A cmp r0,#1` / `0x1A1B9C bne:d`（字段 `[r10]`，`r10=r4+0x8400`）；aux 仍 arm=0/go=0、器件状态 0x2C/0x80 不变 |
| [r34_task8_ad430.md](r34_task8_ad430.md) | 20 PASS / 0 FAIL / 5 INFO / 2 STATIC | 回放 R31 repro_base：`0x0AD442`（func `0x0AD430` 入口无条件 `borl #0xC`）三遍各 1 笔，首遍 15,240,339 被 poke `0x0ACC84` 清、第二遍 27,340,602 保留；gate1→gate2 无其他固件写 `0x41A56`；`0x0AD430` 经 `0x0AD67C` 注册入槽 `0x3F040`，间接派发站点未定位 |
| [r34_dev700_walker_dyn.md](r34_dev700_walker_dyn.md) | 2 PASS / 0 FAIL / 16 INFO / 3 STATIC | 自然启动 14,997,492 步未截断：两段候选 walker（段 #1 `0x17926C..0x1792EB`、段 #2 `0x178FD2..0x17905B`）监控点全 0 命中；表项 `0x1CA768`（key `0xFCFF0000`）handler 槽 `0x17926C`；gdbstub 无 FR 寄存器视图，r0 不可读 |

## Round 35 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r35_aux_gate.md](r35_aux_gate.md) | 5 PASS / 0 FAIL / 8 INFO / 3 STATIC | poke `84A0:0001` @ `0x1A3656`（10,635,038 步未截断）：守卫 `0x1A1B98 ldub r0,[r10]`/`0x1A1B9A cmp r0,#1`/`0x1A1B9C bne:d`；poke 唯一翻写 `0x84A1`（自然 0→poke 1），poke 例 `0x1A3898`=0、自然例 9/9 全达；reglog 槽位错位致绝对地址为候选反推 |
| [r35_slot3f040.md](r35_slot3f040.md) | 10 PASS / 0 FAIL / 4 INFO / 1 STATIC | 回放 R31 工件：槽 `0x3F040` 写者 3 处（`0x0AD69C` 注册、`0x0AD6EA`/`0x0AD6FE` 清槽）、读者 `0x080B8C/0x080B92`、读槽后间接派发唯一候选 `0x080B94 call @R0`；R31 watch 不含该槽，动态未钉死 |
| [r35_walker_table.md](r35_walker_table.md) | 14 PASS / 0 FAIL / 2 INFO / 6 STATIC | 表 `0x1CA570..0x1CA770` 为 B 镜像内联只读常量（无运行期 guest 填充者）；表基址 `ldi:32` 仅 `0x1792A8`/`0x178FE4` 两个读取遍历者；`0x17926C` 除表槽 `0x1CA76C` 外无其他引用 |

## Round 36 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r36_aux_guard.md](r36_aux_guard.md) | 8 PASS / 0 FAIL / 8 INFO / 3 STATIC | **更正 R35-A**：reglog 解析 off-by-one（`ps` 当 r0）修正后 reader `0x1A1B98` 有效地址 = `r13+r10` = `0x8424`、字节 `0x01`（10,509,314 步 poke 例未截断）；`0x84A1` 只是 poke 激励副作用；`0x84B4/0x84BC` 均 00 |
| [r36_dispatch_entry.md](r36_dispatch_entry.md) | 15 PASS / 0 FAIL / 7 INFO / 2 STATIC | 槽 `0x3F040` 派发例程 = vec 0x19 ISR stub 入口 `0x080B78`（A 段 TBR 倒序槽 `0x000FFF98`），`0x080B94 call @R0`；repro_base vec 0x19 受理 1139、natural_long 0；硅级触发源未闭环 |
| [r36_proto4184a.md](r36_proto4184a.md) | 5 PASS / 0 FAIL / 68 INFO / 4 STATIC | 覆盖窗 `0x41848..0x4184F` 静态无可重装为 1 的站点（A 5 站点：`0x0ACE5E` 清零等）；repro_base 高字节全程 00，`0x4184B` 写 01 仅来自 `0x0AD360` 增量 |

## Round 37 新增（2026-12-25）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r37_aux_guard_writer.md](r37_aux_guard_writer.md) | 5 PASS / 0 FAIL / 8 INFO / 5 STATIC | 自然启动 1 例（10,826,069 步未截断）：守卫 `0x8424` 自然值 `0x00`（reader 时刻与末态一致；R36-A poke 例 `0x01` 属激励）；直接寻址写站点 A=0/B=0，置 1 写者属静态不可回收类（A 17,854 / B 260,337），遗留 |
| [r37_vec19_stub.md](r37_vec19_stub.md) | 6 PASS / 0 FAIL / 9 INFO / 0 STATIC | 1 例 repro_base 配方（14,999,941 步未截断）：stub `0x080B78`/`0x080B94 call @R0` 命中 0，vec 0x19 受理 0，RLT50 arms/fires=0，槽 `0x3F040`=0；停于首遍 gate1（15,107,153）之前 |
| [r37_proto_window_fullwatch.md](r37_proto_window_fullwatch.md) | 6 PASS / 0 FAIL / 105 INFO / 3 STATIC | 更正 R36-C 异常记录根因（同一次运行尾部真实写；`trace_limit=40,000,000` 门控）；R31 回放澄清 4 字节约为未覆盖；全窗 watch 实跑（14,998,768 步未截断）命中 `0x41849`←`0x0ACFF4`=02、`0x4184E`←`0x0ACE44`=02、`0x4184F`←`0x0ACF2A`=06 |

## Round 38 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r38_vec19_closure.md](r38_vec19_closure.md) | 6 PASS / 0 FAIL / 10 INFO / 0 STATIC | 1 例受控运行（14,999,981 步未截断；`inject-vec 0x19` @1,500,000 + 槽 `0x3F040` 预置 0x0AD430 诊断反事实）：`0x080B78` 进入 314 次，读槽=`0x0AD430`，`0x080B94 call @R0`→`0x0AD430`，`0x0AD442 borl #0xC R8`（`0x41A56` bit8）1 次，`0x0AD4CA ret`→`0x080B96`→`0x080BA4 reti` |
| [r38_proto_byte06.md](r38_proto_byte06.md) | 12 PASS / 0 FAIL / 14 INFO / 8 STATIC | 纯静态+回放（0 例新 QEMU）：`0x0ACF2A stb r0,@(r13,r10)`，r10=`0x4184E`@`0x0ACEF8`、r13=1@`0x0ACF28` → EA=`0x4184F`；写入 `06` 来自 `0x0ACF26 ldub r0,[r4]`（r4=`0x3F5CD`）运行期加载，语义未定 |
| [r38_aux_row_layout.md](r38_aux_row_layout.md) | 11 PASS / 0 FAIL / 1 INFO / 7 STATIC | 纯静态（0 例新 QEMU）：aux 行基址=`0x8400+orig_r4*0x50`（`1A1B10/12/14/1A/1C`），行号取自入口 r9 非 r3；`0x8423/24/25/26` 直接写站点 A=0/B=0，行族邻近站点 B=10 |

## Round 39 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r39_vec19_source.md](r39_vec19_source.md) | 7 PASS / 0 FAIL / 20 INFO / 6 STATIC | 0 例 QEMU：`hw/fr` 18 个 `fr_request_irq` 调用点，唯一默认 raise vec 0x19 的是 RLT50 替身（`nikon_d300.c` line 441/583/1611–1612，默认关）；其余 17 个指向别的 vec，字面量 0x19 直传 0 处；硅级外设身份不能闭环 |
| [r39_byte06_src.md](r39_byte06_src.md) | 11 PASS / 0 FAIL / 15 INFO / 10 STATIC | 0 例 QEMU：`0x3F5CD` 属低 RAM 带 `[0x3F000,0x3F9FF)` 运行期结构；`06` = cmd 0x20 变长帧载荷长度字节；`0x4184F` = TX 描述符长度字段 |
| [r39_aux_fields_rw.md](r39_aux_fields_rw.md) | 11 PASS / 0 FAIL / 1 INFO / 5 STATIC | 0 例 QEMU：填充写者块 `0x1A3C6A..0x1A3CA2`——`0x1A3C8E` 写 `row+0x25=0x30`、`0x1A3C96` 写 `row+0x26=0x20`（守卫 `row+0x41==0`/`row+0x28==1`，静态未动态闭环）；三字节定点读者、`0x8423=0x98` 写者、位段语义未回收 |

## Round 40 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r40_3f5cd_writer.md](r40_3f5cd_writer.md) | 9 PASS / 0 FAIL / 35 INFO / 8 STATIC | 1 例实跑（14,998,761 步未截断、duration 3s 停）+ 静态：`0x3F5CD` 可回收写者 15（10 处写 1/2/3，5 处非立即数候选 `0x08859E`/`0x089CFE`/`0x089E8E`/`0x089F50`/`0x08AEEC`），实跑无变值写；`06` 写者未闭环 |
| [r40_8423_writer.md](r40_8423_writer.md) | 9 PASS / 0 FAIL / 2 INFO / 6 STATIC | 纯静态（0 例新 QEMU）：`0x8423=0x98` 可回收定点写者 A=0/B=0；填充块唯一静态回收调用点 `0x1A221E call:d @r12`（loader `0x1A2218 ldi:32 r12=0x1A3C6C`，条件 `r10≠0` 跳过）；自然进入无直接证据 |
| [r40_slot3f040_vals.md](r40_slot3f040_vals.md) | 13 PASS / 0 FAIL / 12 INFO / 6 STATIC | 纯静态+回放（0 例新 QEMU）：槽 `0x3F040` 无第四处写者；`0x0AD4F4` 经 `0xAD4EC`、`0x0ACAFE` 经 `0xAD20A`/`0xAD53E`/`0xAD548` 经 `0xAD67C` 入槽；R38 回放 R0=`0xAD430`×1、`0xAD4F4`×1、`0xACAFE`×30 |

## Round 41 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r41_3f5cd_candidates.md](r41_3f5cd_candidates.md) | 18 PASS / 0 FAIL / 18 INFO / 13 STATIC | 纯静态+回放（0 例新 QEMU）：`0x3F5CD=06` 五个非立即数候选全为 `stb`（3 loaded 直取 `0x3F4C8`、1 RMW `0x089CFE`、1 computed `0x08859E`），与 TX 读者链无静态/直接 call 相交，既有工件动态命中 0；`06` 写者未闭环 |
| [r41_1a221e_trigger.md](r41_1a221e_trigger.md) | 7 PASS / 0 FAIL / 9 INFO / 4 STATIC | 1 例自然启动（11,042,134 步未截断）：帧 `0x1A1E80` 进入 1 次，`0x1A2214` 处 r10=0 → `0x1A221E call:d @r12`→`0x1A3C6C`，守卫/`0x1A3C8E`/`0x1A3C96` 各 1 次，boot 后 `0x8423=0x98/0x8425=0x30/0x8426=0x20`；填充块自然触发动态闭环 |
| [r41_slot3f040_watch.md](r41_slot3f040_watch.md) | 6 PASS / 0 FAIL / 13 INFO / 2 STATIC | 1 例受控 watch（14,999,919 步未截断，诊断激励/反事实预置）：W1 317 / W2 2 / W3 0 次；写槽 `0xAD430`(预置)→清→`0xAD4F4`→清→`0xACAFE` 反复注册，终值 `0xACAFE`；`0xAD4F4` entry=1、`0xACAFE` entry=316；第四候选仅 boot 同值零化 `0x080516` |

## Round 42 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r42_a_ipc.md](r42_a_ipc.md) | 29 PASS / 0 FAIL / 2 INFO / 9 STATIC | 纯静态+回放（0 例新 QEMU）：描述符表 `0x0E3C5C`（AR→`0x089E6E`、AU→`0x089F0A`）与槽 `0x3F048` 注册/vec `0x1B` 跳板 `0x080BD4`→`0x089CF2` 闭环，`0x08AEEC`∈`0x08AEB0`←`0x08AE78`←`0x08AE2C`；触发 cmd 0x20 写 `06` 仍 OPEN |
| [r42_b_1a2d82.md](r42_b_1a2d82.md) | 8 PASS / 0 FAIL / 6 INFO / 3 STATIC | 纯静态+回放（0 例新 QEMU）：`0x1A2D82` 48 条指令闭环（行基址 `0x8400+ch*0x50`、只读 `+0x3E`/读写 `+0x28`、r4==0 放行填充块）；B 段跨宽度 store 无覆盖 `0x8423` 的写者，`0x8423=0x98` 写者仍 OPEN |
| [r42_c_gate5ab0.md](r42_c_gate5ab0.md) | 25 PASS / 0 FAIL / 7 INFO / 6 STATIC | 纯静态+回放（0 例新 QEMU）：gate5AB0 bit0 置位静态闭环到任务 2 `0x1200AC` 直调 `0x1204AC`/`0x14E6E2`（另候选 `0x21ABC4`/清位 `0x21AB9A`）；`0x1706C4` 测 bit0，自然值 `0x09` 一致；运行期读值/命中待动态补证 |

## Round 43 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r43_triple_static.md](r43_triple_static.md) | 18 PASS / 0 FAIL / 3 INFO / 3 STATIC | 纯静态+回放（0 例新 QEMU）：A 段表 `0x0E3E30` 12 项解码（MA..MO 共用 `0x08AE2C`），表基址/`0x08AEB4` 无字面量引用；B 段 `0x9F58F4A4` 仅 1 处字面量引用 `0x14E624`，`0x50000104` 5 处字面量（`stb 0x7F` 候选 + 4 处条件读）；`0x0ACAFE` 24 条含两 `int #0x40`（`0x0ACB2C`=sys_sta_tsk(8,0)），R41-C 工件 24 PC 含两 trap 站命中 |

## Round 44 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r44_a_bdyn.md](r44_a_bdyn.md) | 7 PASS / 0 FAIL / 5 INFO / 2 STATIC | 1 例 B 自然启动（10,855,765 步未截断）：`0x40250 stb 0x50000104=0x7F` 命中（step 166，reglog+末读 `0x7F`），`0x1204A6` bit1=1 跳过 `0x1204AC`，`0x14E6E2` 因 `0x9F58F4A4=1` 执行；`0x9F58F4A4` 写者 `0x14E6B4`（00→01）+早期同值零化 `0x40384`；`0x17ABA2/0x17AC2E` 命中 0 |
| [r44_bc_static.md](r44_bc_static.md) | 24 PASS / 0 FAIL / 1 INFO / 4 STATIC | 纯静态（0 例新 QEMU）：`0x0E3E30`=`0x0E3C5C` 起 51 项描述符表第 39 项（MA..MO→`0x08AE2C`、SS..qa→`0x08B036..0x08B100`），reader `0x0898AA`/`0x089AD2` 以 `ldi:20 0x0E3C5C` 为基址，`0x08AE2C` 5 调用点均 `call @r12`；A 侧 int #0x40 svc 0xE9→`0x0FEA38`、0xEC→`0x0FEC28`，默认桩 `0x0FE3B8=ret:d`，与 B `0x414C8`/`0x417EC` 同构（不是空桩） |

## Round 45 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r45_a_task8_tcb.md](r45_a_task8_tcb.md) | 11 PASS / 0 FAIL / 10 INFO / 1 STATIC | 1 例 A 侧受控配方 QEMU（`inject-vec 0x19`+槽预置，16M 步截断）：bit7→ref_tsk→sys_sta_tsk(8,0) 返回点 `r12=0` 成功，TCB8 `0x10`→`0x00010004`、`task8_entry 0x0ACC32` +92 步命中 1 次 |
| [r45_bc_static.md](r45_bc_static.md) | 18 PASS / 0 FAIL / 4 STATIC | 纯静态+回放（0 例新 QEMU）：`btsth #4`=bit6 更正；`0x17AB8E`/`0x17AC10` 四相握手且仅 UI 回调 `0x17AC50` state2/3/4 调用，自然启动不触发；`0x14E622` 28 项双 bank 指针表恢复 + flag 缺省初始化，`0x14E6C6` 实读 `0x9F58F4A5`（更正 R44-A 标签） |

## Round 46 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r46_triple_static.md](r46_triple_static.md) | 254 PASS / 0 FAIL / 4 INFO | 纯静态+既有工件回放（0 例新 QEMU）：`0x14E834` 记录头序号写 `u16[0x9F58F4A0+2*arg]`（3 个 sth 写站点）；`0x0AD4F4`/`0x0ACAFE` 函数体与 R41-C/R45-A 回放闭环；gate A `0x17A71A` 六条件与 gate B `0x17A78C` 五条件互补（`0x9F5A0D00+0x3EE=0x9F5A10EE`），状态字 `0x9F59F8B8` 6 处写站点 |

## Round 47 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r47_reconcile_static.md](r47_reconcile_static.md) | 242 PASS / 0 FAIL / 3 INFO / 2 STATIC | 纯静态+既有报告核对（0 例新 QEMU）：`0x120F44` 四条件返回逻辑冻结；D442 bit5 写者复核并纠正 R46（既有 `probe_d442_event22_chain.py` 28/28 自然链 `0x843E→0x15CD3A` 已闭环）；D453 直接字面量写者仅 `0x18C88C`/`0x18C890` 动 bit0，bit6 仍 OPEN；**定位 A106B=2 写者 `0x1644CA`**（`u16[0x9F5B4A98]==0x90F0`→2，否则 1）并补齐 A10EE `0x17D010=1`/`0x199042=0` 分支；`0x14E602` 更正为 flash 记录区编程包装（SDRAM `0x9F58C012`），不是校验算法 |

## Round 48 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r48_b_ipc_poll.md](r48_b_ipc_poll.md) | 59 PASS / 0 FAIL / 2 INFO / 4 STATIC | 静态+2 例 B 侧 QEMU（`d300-b` byte-mode）：交接地址口径 `0x0EE162+0x40000=0x12E162`（入口）/`0x12E16E` 是 `ldi:32 #0x9F58DA85` 立即数起点；全镜像唯一直接 caller `0x12DFBE call:d 0x12E162`；`st=1 0x12F77A→DA83=0x02`，`0x12E1EC c7c←DA84/sum←DA83`；reglog 2 次 + watch 证实 `st=0x14` (`0x12E546`/`0x12FDA6`)→`DA84=0x01 @0x12E140`→`c7c 97→01 @0x12E2F4`→`sum 00→02 @0x12E2FE`→`sum 1A→FF @0x12F848`→最终 `0xFE`；FF 后回 `00` 续发 cmd01 载荷证明 `0x01` 是续帧 poll |

## Round 49 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r49_a_ipc_ack_gate.md](r49_a_ipc_ack_gate.md) | 51 PASS / 0 FAIL / 4 INFO / 1 STATIC | 4 例双机 QEMU（`d300-a`+`d300-b`）：A 侧 `[0x41848]` 初值 2、`0x0AD2E4..F6` 末字节同时累加 `0x4184C/0x41848`、长度门 `count==len+[0x41848]-1`、校验门 `sum==0xFF` 否则 `0x0AD322 |=0x09`；natural `00×9 FE` 使 `reg48 2→0x100`（目标 264 vs count10）跳过校验门、由 RLT50 `0x0AD442 |=0x0C` 触发 `0x02` 重试；subst_ff `2→0x101` 仍 0 命中；11 字节合成 `synth_fe` 命中 `r0=FE`→`0x20→0x29` 重试、`synth_ff` 命中 `r0=FF` 通过并收 cmd01 载荷；补字节反事实因 `0x41952+count` 越界写 `0x41A56`/`0x41A5B` 废弃 |

## Round 50 新增（2026-12-26）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r50_spi_duplex.md](r50_spi_duplex.md) | 43 PASS / 0 FAIL / 3 INFO | 3 例双机 QEMU（`nikon_d300.c` 新增默认关 `D300_A_UART3_TX_ANY_RX=1`）：闭环 A↔B 为 1 字节全双工 SPI 移位寄存器（Clock 0 `A->02/B->01`、Clock 9 `A->00/B->[DA81]=00`、Clock 10 `A->00/B->~01=FE` → `0x01+0xFE=0xFF`）；`spi_duplex_ff` 首次、`spi_duplex_pure`（零合成字节）第 2 次自然命中 `0x0AD316 r0=0xFF` 且通过后零 `0x02` 重试；负对照 `neg_no_any_rx` `0x0AD316` 0 命中 |

## Round 51–59 新增（2026-12-26 / 12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| （R51 无新报告，桥接合入 `d300_ab_bridge.py`：`SpiDuplexShiftRegister` + `SpiDuplexBridge`、`--spi-duplex`/`--spi-selftest` 12/12 PASS，见 `docs/progress-log.md`） | — | — |
| [r52_ipc_queue.md](r52_ipc_queue.md) | 24 PASS / 0 FAIL | 纯静态（0 例新 QEMU）：闭环 R50/R51 遗留 —— `0x12E6F8` 是全局通用入队原语（317 直接 call 边 / 170 调用方函数），项 = `0x9F58D508+r4*12`、+9 flags `0x80` 在队/`0x40` 重发；`0x12E674` 仅 1 调用边 `0x12DFFE`（属 `0x12DFA2`），按 `[DA82]` 出队、带 `0x40` 重入队否则 `0x9F58D858` 回调；状态机解释 `cmd 0x02` 后 0x01 重发；`cmd 0x07` 缓冲 `0x9F58D475`/函数 `0x12E8E2`，`r4=7` 运行期计算故归属需动态取证 |
| [r53_spi_duplex_live.md](r53_spi_duplex_live.md) | R50 探针 43 PASS / --spi-duplex PASS / gate 71/71 | 真实双机 QEMU（WSL Debian `qemu-system-fr`，含 `D300_A_UART3_TX_ANY_RX`）：纠正「本机无 QEMU/编译链」误判（漏查 Debian）；修复 `SpiDuplexBridge` 两处时序 bug（`serve_u3` spi 阶段未记录 `sr.xfers`、`serve_ctr` 第 8 字节就地切 phase 未转发给 A）；修复后 `--spi-duplex` 两种 B 固件均 `b_count=56 xfers=25 cmd02_windows=2`、MISO `01 00×9 FE`，与 R50 一致，闭环 R51/R52 动态遗留 |
| [r54_spi_clock_advance.md](r54_spi_clock_advance.md) | 12 PASS / 0 FAIL | 真实双机 QEMU 无侵入字节流取证：`cmd 0x03+` 断点定位在 A 侧——被动模式延长到 30s 仍只发 2 次完整 `cmd 0x02` 帧（MOSI `02 06 01 11 00 00 00 00 E5 00 00`×2）后停拍，B 侧持续发字节但无 A 时钟；`D300_WATCH` 覆盖 SDRAM 破坏双机时序（B 停 c01）不可用于本场景；新增默认关 `watch_a/watch_b`、`spi_clock_ms`，主动补拍借 `TX_ANY_RX` 打破停拍（`auto_clocks=176`）但 A 仍以 `0x02` 重发、无 `0x03`，确认触发不在 SPI 线本身 |
| [r55_a_cmd_schedule.md](r55_a_cmd_schedule.md) | 28 PASS / 0 FAIL | 静态闭环 A 侧命令号状态机 `0x41A5C` / `0x41A5D` / `0x41A5E` / 命令表 `0x0E6908` / TX DMA `0x0AD658`；改用 QEMU `reglog-on-pc=0x0ACF0C` 无侵入采样（替代破坏时序的 `D300_WATCH`）在真实双机观测组帧 `[0x41A5E]`：被动 `[1,2,2,1]`、主动补拍 `[1,2,2,2,2,2,2,2]` 稳定卡在 2，与 MOSI 恒 `0x02`、无 `0x03` 对应；串起 R49 长度门/校验门重试因果，闭环 R54 遗留第 1 项（`cmd 0x02` 重发=应答未获长度门验收→RLT50 重试，非时钟供给问题） |
| [r56_len_gate_extension.md](r56_len_gate_extension.md) | 23 PASS / 0 FAIL | 定案 R49 挂账：静态闭环 `[0x41848]` 扩展长度链（26 条指令字，初值 2、`count==len` 累加当前字节、长度门 `len+[0x41848]-1`、校验门 `0x0AD316`），形式化三种帧格式门限；真实双机 `reglog-on-pc` 无侵入取证证明长度门失配源于串口 CTR 桥 `00×9 FE` 比全双工 SPI 桥 `01 00×9 FE` 少 Clock 0 碰撞字节致 FE 错位落到扩展长度字段（`[0x41848]`→`0x0100`、门限 264 vs 10），属桥接对齐问题非固件缺陷；桥接补齐等价 `00×10 FF` 后校验门命中 `r0=0xFF`、A `[0x41A5E]` 由 `[1,2,2,2,2]` 卡 2 变 `[1,2,2,0,0]`、A→B 帧数 23→15 停止重发 `0x02`，首次在串口桥打通 `cmd 0x02` 应答验收与命令推进 |
| [r57_cmd07_enqueue.md](r57_cmd07_enqueue.md) | 17 PASS / 0 FAIL | 闭环 R52 遗留 2「cmd 0x07 的 r4=7 入队来源」：按 QEMU `trans_callrd`/`fr_jump_to` 语义，`call:d 0x12E6F8` 的 r4 由延迟槽（call+2）决定；317 调用边（307 `call:d` + 10 非延迟）中 `ldi:8 #0x7, r4` 共 45 处（43 延迟槽 + 2 前置），R52 前向 16 字节扫描漏检延迟槽致误判「运行期计算」；cmd 0x07（B→A、18B、缓冲 `0x9F58D475`、处理函数 `0x12E8E2`、队列项 `0x9F58D55C`）入队源为记录/设置状态块 `0x9F58D475..0x9F58D47F` × 记录表 `0x9F596DEC` 变更通知；真实 QEMU 单机 B `reglog-on-pc=0x12E6F8` 采样 6 次入队 r4∈{1,5,7,0xB,0x29,0x45} 全落静态集合，r4=7 样本 `r8=0x9F58D475`/`r9=0x9F596DEC`/`r0=r8+0x11` 锁定 S1（`0x120642+0x120644`） |
| [r58_checksum_unify.md](r58_checksum_unify.md) | 20 PASS / 0 FAIL | 闭环 R56 遗留「串口 CTR 桥与全双工 SPI 桥 0xFF/0xFE 校验约定统一」：静态闭环 A `0x0AD316..0x0AD322`（校验和 0xFF）与 B `0x12F84C..0x12F8C4`（0xFF + `eor` 反码 ~c7c），确立 11 字节 `X 00×9 Y`、`frame[9]==0`、`X+Y==0xFF` 统一契约；`d300_ab_bridge.py` 抽出双桥共用 API（`A_CHECKSUM_TARGET`/`b_complement`/`ipc_checksum_identity`/`build_ipc_response_frame`/`verify_ipc_response_frame`），全双工 SPI 桥 `SpiDuplexShiftRegister` 补齐帧构造/校验/观测（`--spi-selftest` 12→20/20、`run()` 返回 `checksum_frames`），两桥仅碰撞字节 X 不同（SPI `01 00×9 FE`、CTR 重映射 `00×10 FF`）；真实 QEMU `reglog-on-pc=0x0AD316` 取证两桥命中同一校验门 `r0=0xFF/r1=0x0A/r9=0x4184C/r10=0x41A63/r11=0x41848/r12=0x41844`，仅末字节 r4 为 `0xFE`/`0xFF`。未改 C/H、默认 `--smoke-secs` 零改动 |
| [r59_cmd03_advance.md](r59_cmd03_advance.md) | 16 PASS / 0 FAIL | 闭环 A 侧 `cmd 0x03+` 应答链推进条件：静态闭环 Task8 入口 `0x0ACC32` 四段调用（`0x0ACDC0` 位图选命令/`0x0ACE4A` 发帧收 RX/`0x0ACEAC` 命令装载/`0x0ACEF2` TX 组帧，29 条指令字逐条核验），`[0x41A5E]` 装载优先级 `[0x41A5C]`(位图 `0x3F8C6`) > `[0x41A5D]`(=RX 缓冲 `0x41952` 首字节，唯一写者 `0x0ACE90`) > `0`，`0x0ACEE6` 为 `bra:d` 延迟槽；真实双机 `reglog-on-pc` 取证 natural `[0x41A5D]∈{0,1}`/`[0x41A5C]∈{0,2}`/`[0x41A5E]=[1,2,2,1,1]` 均无 3、MOSI 恒 `cmd 0x02`，反事实 `a_rx_first_override=0x03` 令 `[0x41A5D]`/`[0x41A5E]` 精确装载 `0x3`（A 侧调度器无缺陷，首字节与 c01 协商耦合致自然链不可能为 3）。未改 C/H、默认路径零改动 |

## Round 60 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r60_response_first_byte.md](r60_response_first_byte.md) | 16 PASS / 0 FAIL | 时机分离解开 R59「应答帧首字节=3 与 c01 协商耦合」：c01 8 字节 `01 03 31 31 31 68 00 00` 与 spi 应答帧 `01 00×9 FE` 属不同阶段；`SpiDuplexBridge` 新增默认 `None` 的 `a_rx_response_first_override` 与只读 `a_rx_stream`，仅 `phase==spi` 成对重映射 `0x01→X'`/`0xFE→~X'` 维持 11 字节 + `frame[9]==0` + `X'+Y'==0xFF`。真实双机取 `X'=0x03`（`03 00×9 FC`）：c01 协商不变、cmd 0x02 窗口 `[0,14]` 保留、`0x0AD316` 命中 `r0=0xFF`、`[0x41A5D]` `[1,0,1,1,0,1]→[1,0,3,3,0,3]`、`[0x41A5E]` `[1,2,2,1,1]→[1,2,2,3,3]` 精确装载 3（对照 R59 改 c01 致 `windows=[]`）；边界 MOSI 仍发 `cmd 0x02` 未发 `0x03`，TX 重新武装属下一环。并收敛 A Task8/B tid8 自然外设事件源缺口（R22/R23/R25/R31/R45）。未改 C/H、默认路径零改动 |

## Round 61 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r61_tx_rearm.md](r61_tx_rearm.md) | 22 PASS / 0 FAIL | 闭环 R60 遗留「`[0x41A5E]=3` → MOSI 发 `cmd 0x03`」缺口：静态 32 条关键指令字逐条核验 + 真实双机 `reglog-on-pc` 证明 MOSI 首字节与 `[0x41A5E]` 分属两条独立状态链——(A) 命令字节链 `[0x41A5F]` 重试锁存（`0x0ACD88`←`[0x41A5C]`）或位图 `0x3F8C6`×命令表 `0x0E6908` 扫描（`0x0ACE1C`）→`[0x41A5C]`→`0x0ACE3E..0x0ACE44` 唯一写 `[0x4184E]`→`0x0ACE7C`→`0x0AD64E dmovh #150`（直接页 `0x96` UART3 TX DR）；(B) 帧元数据链 `[0x41A5D]`→`[0x41A5E]`→`0x0ACEF2` 写 `[0x4184F]`/`[0x41844]`，从不写 `[0x4184E]+0`。R60 反事实令 `[0x41A5E]=[1,2,2,3,3]` 但 `[0x4184E]` 在 natural 与反事实均 `[0,2,2,0,0,0]`、`0x0ACE7C` r4 与 `0x0AD658` r13 首字节仍 `02 06`、MOSI 恒 `cmd 0x02` 帧。`nikon_d300.c` TX 重新武装条件只控时序不控命令号。未改 C/H、默认路径零改动 |

## Round 62 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r62_c_frame_remap.md](r62_c_frame_remap.md) | 15 PASS / 0 FAIL | 帧重映射落实到 `nikon_d300.c`（默认关 `D300_A_IPC_RESP_FIRST`）：A UART3 RX `d300_a_uart_ipc_remap()` 在 c01 8 字节零延迟原样透传后逐字节等价 R60 桥接 `0x01→X'`/`0xFE→~X'`，维持 11 字节 + `frame[9]==0` + `X'+Y'==0xFF`。真实双机取 X'=0x03：`[0x41A5E]` `[1,2,2,1,1]→[1,2,2,3,3]`、c01 保真、cmd02 窗口 `[0,14]`、`[0x41A5C]`/`[0x4184E]` 与 MOSI 仍 cmd 0x02。闭环 `[0x41A5C]=3` 上游触发站点：位图 `0x3F8C6` bit3 置位 `0x09DF96 borl #8`（条件 `[0x41A82]!=[0x3F916]`，natural 0 命中）与重试锁存 `0x0ACD88`（r0=2）；三条链收敛到 A `0x41A70..0x41A82`/`0x41A56` bit7 与 B `gate5AB0` bit0 无自然硬件写者。默认路径零改动，同步 device-env-vars(.en) |

## Round 63 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r63_bitmap_caller.md](r63_bitmap_caller.md) | 12 PASS / 0 FAIL | 修正 R62 位图 bit3 上游归因：真实双机 `reglog-on-pc` 四点对照证伪 `0x09DF96 borl #8` 为自然上游——`0x09DF8E`(cmp)/`0x09DF96`(bit3 置位) 均 0 命中，`0x09DD..0x09DF` 同步函数族在 cmd 0x02 交互期未执行；真正命中的是 Task1 启动链 `0x08160C call:d r12 → 0x09DB48 → 0x09DB90 borl #4`（bit2，r0=0x3F8C6）+ 重试锁存 `0x0ACD88`(r0=2)。缺口更深一层：非比较条件不满足，而是 bit3 置位函数族从未被调用。实测 C 侧 `D300_A_IPC_RESP_FIRST=0x03` 在 SPI 桥生效（`[0x41A5E]` `[1,2,2,1,1]→[1,2,2,3,3]`）、在 CTR 桥（前导 00 + 双 FE 帧相位）不生效，两桥不宜强行统一。未改 C/H；R62 报告已加勘误注记 |

## Round 64 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r64_ipc_remap_log.md](r64_ipc_remap_log.md) | 10 PASS / 0 FAIL | C 侧帧重映射可观测性增强 + CLI 接入：`nikon_d300.c` `D300AUart` 新增默认关 `ipc_resp_log`/`ipc_resp_frames`，帧末 `0xFE→~X'` 打印 `IPC-REMAP frame#N 0x01->X' 0xFE->~X' (X'+Y'=0xFF)`，免侵入式 `reglog-on-pc`；`d300_ab_bridge.py` 新增 `--spi-response-first=0xNN` / `--spi-response-log` 透传 C 侧开关并输出 `A/B IPC-REMAP` 行。25s 长窗复核 R63：`0x09DF8E`/`0x09DF96` 仍 0 命中、`0x09DB90` 仍 1 次，bit3 置位函数族从未被调用在时间维度稳固。改 C/H、默认路径零改动 |

## Round 65 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r65_task1_flag4_bit3.md](r65_task1_flag4_bit3.md) | 20 PASS / 0 FAIL | 闭环 `[0x3F8C6]` bit3 → MOSI `cmd 0x03` 全链 + 精确定位 Task1 首个阻塞点：静态 41 条关键指令字核验 `0x09DF96 borl #8,[0x3F8C6]` → `0x0ACDE6..0x0ACE44`（`r4=3`→`[0x41A5C]=3`→`[0x4184E]=3`，idx=3 `0x0E692C=14 00 1e 00`），bit3 置位函数 `0x09DC94` 全镜像唯一调用边 `0x0816E2`+`0x0816E6 call:d`（延迟槽 `r4=1` 旁路 19 字段比较链）；真实双机 `reglog-on-pc` 定位 `0x081622 svc 0xD2 = wai_flg(4,0x2000,mode=2)` 命中 1 次、`0x081624` 0 命中，下游 `0x0816E2`/`0x09DC94`/`0x09DEAE`/`0x09DF96` 全 0 命中；`set_flg(4,0x2000)` 恰 7 处全在 `0x0A6A..0x0A91`（natural 0 命中），与 R6/R7 flag4 事件源缺口同源。真实 `sys_set_flg` 反事实证实该门可解除但不足以驱动整链，未改 C/H、默认路径零改动 |

## Round 66 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r66_task1_flag9_gates.md](r66_task1_flag9_gates.md) | 21 PASS / 0 FAIL | 闭环 A Task1 启动链剩余门控序列并坐实 R65「单一事件不足」的确切原因：静态 90 条关键指令字核验三道 `wai_flg(mode=2)` 门 G1 `0x081622(4,0x2000)`→`0x081624`、G2 `0x081654(9,0x1000)`→`0x081656`、G3 `0x081680(9,0x100)`→`0x081682` 及门后 `clr_flg(9,~0x100)`/`set_flg(1,0x200)`/`0x08169E call 0x82E2A`/两道 `r8` 跳过条件→`0x0816E2` bit3 入口；G2 上游 `set_flg(9,0x1000)` 全镜像恰 2 处 `0x0825F8`/`0x082618`（`[0x3F0EA]` bit5/bit4 门控），G3 上游 `set_flg(9,0x100)` 10 处。真实双机 natural G2/G3/上游全 0；分级诊断仅投 `setflg-on-pc=0x081622 / id=4 / bits=0x2000` 精确解除 G1 后停在 G2——`0x081654` 命中 1 次且 `r5=9,r6=0x1000,r7=2,r12=0xFFFFFFD2`、`0x081656`=0、A 未发 Clock 0；`evtat-on-pc=0x080588` 在 ISR 上下文嵌套破坏派发如实记为边界。未改 C/H、默认路径零改动 |

## Round 67 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r67_callback_g2_chain.md](r67_callback_g2_chain.md) | 39 PASS / 0 FAIL | 闭环 A Task1 G2 上游事件源链：静态 89 条关键指令字核验启动链 `0x081516`→`0x0AD144` 安装 1-based 回调表 `[0x3F15C+4*slot]`、`0x0AD112..0x0AD13E` 分发器以 `[0x41A5E]`×12+`0x0E6908` 项+3 字节取 slot → `call r0`；cmd7→`0x0825DC`、cmd5→`0x0825FC` 按 `borh`/`btsth` 掩码 `(u4<<4)&0xFF` 置 `[0x3F0EA]` bit4/bit5 互测（双边 AND 握手）才 `set_flg(9,0x1000)` 释放 G2（表与分发器及唯一调用者 Task8 `0x0ACC9C` 由 R20-A 建立，本轮新增精确映射/AND 握手与动态闭环）。真实双机 natural 仅分发 cmd1/cmd2（回调 `0x0825DC`/`0x0825FC` 全 0），把 R55 `[0x41A5E]` 卡 2 与 R66 G2 阻塞闭合为同一因果链；反事实 `setflg-on-pc=0x081622 / id=9 / bits=0x1100` 首次经固件自身链打通 G1→G2→G3→门后→`0x09DF96` bit3 置位，早期注入下 Task8/IPC 窗口未建立未发 cmd 0x03 记为边界。未改 C/H、默认路径零改动 |
| [r68_uart_bgr_timing.md](r68_uart_bgr_timing.md) | 10 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Infineon FR60 MB91470/480 硬件手册 `b=Φ/(v+1)` 一手公式，把 A-CPU UART BGR 从「仅记日志」落地为分频时序模型层（默认关 `D300_A_UART_BGR_TIMING=1`，Φ 旋钮 `D300_A_UART_CLK_HZ` 默认 16MHz）：写 BGR 打印 `BGR-TIMING` 并以 10 位异步帧时长驱动 RX/TX 定时器；真实 QEMU 捕获 UART0/1/3 固件 BGR `0x1457`/`0x000f`/`0x0031`，16MHz→3072/1000000/320000 bps、24MHz 旋钮按公式缩放，默认关 0 条 BGR-TIMING 且原日志完好。`-Werror` 编译全绿、237 探针 0 FAIL/75 既有 WARN、device_vars=184；Φ 真机未测定与自主逐位波形仍记为边界 |
| [r69_third_party_oracle.md](r69_third_party_oracle.md) | 5 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 `nikon-firmware-tools` 第三方独立 FR 实现（Java，基于富士通官方手册 CM71-00101-5E/CM71-00104-3E，与 CGEN 不同源），把其 58 条 RealOS syscall 表与 44 条自包含单指令语义向量固化为离线交叉校验：本地 58/58 syscall 服务号/服务名/参数签名 0 差异，本地 CGEN 系 `emu/fr_emu.py` 重放 44/44 向量（ADD/SUB/AND/OR/EOR/MUL/LSL/LSR 等核心族，核对 R0..R15/MDH/MDL/CCR）0 失配；闭合「第三方独立实现 ↔ CGEN Oracle ↔ QEMU」共模证据边界，未改 C/H |
| [r70_bgr_oversample.md](r70_bgr_oversample.md) | 8 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Infineon FR60 手册 AN205225 §2.3.6 / MB91460 Ch.32，为 R68 BGR 分频模型补异步过采样下限门控（默认关 `D300_A_UART_BGR_OVERSAMPLE=1`、下限 `D300_A_UART_BGR_MIN_V` 默认 4）：纯函数 `d300_a_uart_bgr_oversample_ok` 判 `v>=min_v`，非法时 bps 回退 0，`BGR-TIMING` 行尾输出 `oversample=ok\|invalid`（对 R68 正则向后兼容）。真实 QEMU 三组：16MHz 开下限固件 BGR 全 ok，反事实 `MIN_V=6000` 令同一 BGR 全 invalid/bps=0 证明非恒真，默认关 0 条日志零回归。`-Werror` 编译全绿、240 探针 0 FAIL/75 既有 WARN、device_vars=186 |

## Round 71 新增（2026-12-27）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r71_uart_fbyte_trig.md](r71_uart_fbyte_trig.md) | 13 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 FR80 MB91610 Series Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7–24.4.9 / §24.5 Table 24-12，为 A-CPU UART1 接收 FIFO 触发级补默认关相等匹配模型（默认关 `D300_A_UART_FIFO_FBYTE=1`，纯函数按 FSEL 选 FBYTE 目标、按 FE 门控、判 `cnt==target` 而非 `>=`；输出 `FBYTE-TRIG ... match=eq\|ne`）。固件 `wr 0x0008e=0x04`/`0x0008c=0x02`/`0x0008f=0x0f` 与 `thresh=2` 对齐；真实 QEMU 三组：默认关 `probe_acpu_uarts.py` 7/7 且 `raise(cnt=2 thresh=2)` 不变、开模型 2 字节注入 `FBYTE-TRIG fire cnt=2 fbyte=2 fcr0=0x0f fcr1=0x04 fsel=0 match=eq` 且 vec `0x23` 触发、反事实 5 字节突发 `cnt=5 fbyte=2 match=ne` 0 条 vec `0x23`（默认关同刺激触发作反向对照）。`-Werror` 编译全绿、242 探针 0 FAIL/75 既有 WARN、device_vars=187 |
| [r72_bsm.md](r72_bsm.md) | 16 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Infineon FR60 MB91460/91470/480 手册 Bit Search Module（Ch.8/Ch.28），把既有 `0x3F4`→`0x3FC` 优先级编码器替身正式锚定为 BSD1(1 检测=`clz32`)→BSRR 一手规格，并补齐 0x3F0 BSD0(0 检测=`clz32(~data)`)、0x3F8 BSDC(变化点检测)与 BSD1 读回保存/恢复语义（默认关 `D300_A_BSM=1`，与 `D300_A_DISPATCH` 互斥；`D300_A_BSM_SELFTEST=1` 经真实 MMIO 读写函数重放 13 条手册样例）。真实 QEMU 13 条 `FR-BSM-TEST` 逐条与手册期望一致、BSD0/BSD1 输出多值非恒定、默认关 0 行零回归。`-Werror` 编译全绿、243 探针 0 FAIL/75 既有 WARN、device_vars=189；字节视图口径与 BSDC 逐条样例未确证记为边界 |
| [r73_icr.md](r73_icr.md) | 22 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 FR60 MB91460 Ch.24 §4.1 / MB91470/480 Ch.6 / AN205263 §2.5.3 Table 7，落地 B 侧 `0x440..0x47F` 64 字节 ICR00–ICR63 中断控制寄存器默认关模型（`D300_ICR=1`，ICRnn=vec 16+nn，`max(raw&0x1F,16)` 钳位软件不可写 <16 级别，写 `0x0F`→`0x10`；复位 `0x1F` 禁用；`D300_ICR_SELFTEST=1` 经真实 MMIO 读写函数重放 10 条样例）。固件实测 `0x448`/`0x455`/`0x457`/`0x467`/`0x468` 全部命中，客户机自然写多值非恒真、默认关 0 行零回归。`-Werror` 编译全绿、244 探针 0 FAIL/75 既有 WARN、device_vars=191；不接管 `fr_request_irq` 仲裁记为边界 |
| [r74_dim.md](r74_dim.md) | 23 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 FR60 Hardware Manual Ch.11 §11.1 / MB91460 Ch.27 / AN205265 §2.2–2.3，把 KI#42 的 `0x44` 请求调度替身锚定为 Delayed Interrupt Module（默认关 `D300_A_DIM=1`，`0x44` DICR bit0 DLYI、`0x457` ICR23、`0x46F` ICR47、`0xC03` IOS[0]，vec `0x3F`，DLYI 不自清须软件写 0 释放；`D300_A_DIM_IOS=1` 预置 REALOS 兼容级别源取 ICR47，`D300_A_DIM_SELFTEST=1` 经真实 MMIO 重放 12 条样例）。客户机自然写 `ICR47=0x1E` → `0x44=1` 以 level 30 投递 → `0x44=0` 清除，IOS=0 反事实不投递，默认关 0 行零回归。`-Werror` 编译全绿、245 探针 0 FAIL/75 既有 WARN；IOS[0] 真机置位来源与硅级测定记为边界 |

## Round 75 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r75_icu_levels.md](r75_icu_levels.md) | 21 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 AN205263 §2.1.1.1 / §2.3 Table 1（外设中断级别由对应 ICRxx 决定，16=最高可编程、31=禁用，vec≥16），经 `fr_set_icr_level_hook()` 把 Round 73 的 ICR 接到 `fr_request_irq`（默认关 `D300_ICR=1` + `D300_ICU_ICR_LEVELS=1`，vec 16..79 动态覆盖级别、ICR=`0x1F` 不锁存、保留向量透传；A/B 两侧均接入 ICR 窗口）。客户机自然写 49 个 ICR 且 tick 自然请求 678 次 vec `0x18`/`0x3F`，按日志时序逐条重放 ICR 状态 0 失配（`ICR08=0x1A`→level 26、`ICR47=0x1E`→level 30，复位 `0x1F` disabled 与 enabled 并存）；未开联动反事实 0 条 `FR-ICU`、默认关 0 行零回归。`-Werror` 编译全绿、246 探针 0 FAIL/75 既有 WARN；ICR 改写不重仲裁与硅级测定记为边界 |

## Round 76 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r76_tbr_vectors.md](r76_tbr_vectors.md) | 25 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Fujitsu MB91460 FR60 User Manual Ch.6 §6 / Ch.24 §4.2（TBR 向量区 1KB、每项 4B、`vctadr=TBR+(3FC_H-4×vct)`、低 2 位恒 00；改写 TBR 后 vec #0/#1 固定 `0x000FFFFC`/`0x000FFFF8`），把此前「TBR 向量公式仍未落地」一手条目经 `fr_set_vec_addr_hook()` 落地为默认关取址模型（`D300_TBR_VEC=1`，`_FIXED=1` 子旋钮、`_LOG=1` 输出 `FR-TBR`、`_SELFTEST=1` 经真实钩子+地址空间读重放 14 条手册/固件/反事实样例）。B/A 固件向量表 9+3 锚点独立转储核对（`B vec#1B→0x000EFF90=0x0012FDB4`、`vec#3F→0x000EFF00=0x00040D32`、`A vec#18→0x000FFF9C=0x00080B4A`）；真实 QEMU 客户机自然 EIT 取址逐行 0 失配、fixed 反事实与低 2 位清零非恒真、默认关 0 行零回归。`-Werror` 编译全绿、247 探针 0 FAIL/75 既有 WARN、新 4 旋钮全部已文档化；B 侧固化 TBR 不套用固定地址规则、真机硅级重定位未测定为边界 |

## Round 77 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r77_uart_ssr_ore.md](r77_uart_ssr_ore.md) | 22 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，落地 A-CPU UART SSR 接收溢出 ORE(bit3)、RDRF(bit2) 读 RDR 清、REC(bit7) 写 1 清 PE/FRE/ORE 且读恒 0 与接收中断条件 `RIE=1 && (RDRF\|PE\|FRE\|ORE)` 的 5 纯函数默认关模型（`D300_A_UART_ORE=1`，`_LOG=1` 输出 `ORE-SSR rx/rec/rdr`，`_SELFTEST=1` 重放 12 条手册样例）。真实 QEMU 18 条 ORE-SSR 事件按三个 UART 初值逐行时序重放 0 失配，首字节 `ore=0` 后续 `rdrf_was=1 ore=1` 非恒真，客户机自然 REC 写/RDR 读路径命中，默认关 0 条零回归。`-Werror` 编译全绿、248 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；PE/FRE 逐位波形误码注入与真机硅级测定仍开放 |

## Round 78 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r78_uart_tx_tdre_tbi.md](r78_uart_tx_tdre_tbi.md) | 20 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3 Fig.24-16·17 / §24.5 Table 24-12，落地 A-CPU UART SSR 发送侧 TDRE(bit1)、TBI(bit0) 纯函数默认关模型（`D300_A_UART_TX=1`，`_LOG=1` 输出 `TX-SSR ssr/tdr/shift/idle`，`_SELFTEST=1` 重放 14 条手册样例）：写 TDR 清 TDRE/TBI、一帧后移位启动置 TDRE=1、总线空闲置 TBI=1、UPCL=1 同时置位、发送中断 `TDRE && TIE` 与空闲中断 `TBI && TBIE`。真实 QEMU 18 条 TX-SSR 事件按三个 UART 初值逐行时序重放 0 失配，`tdr` 清 `0x83→0x80`、`shift` 置 TDRE、`idle` 置 TBI 非恒真，默认关 0 条零回归。`-Werror` 编译全绿、249 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；自主逐位 TX 波形与真机硅级测定仍开放 |

## Round 79 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r79_uart_frame_fmt.md](r79_uart_frame_fmt.md) | 21 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-20·21 与 AN99218 §2.2，落地 A-CPU UART ESCR/SMR 帧格式解码 6 纯函数默认关模型（`D300_A_UART_FRAME_FMT=1`，`_LOG=1` 输出 `FRAME-FMT`，`_SELFTEST=1` 重放 20 条手册样例）：数据位宽 8/5/6/7/9（禁用编码回退）、停止位 `1+SBL+2*ESBL`（1..4）、`PEN` 仅 mode 0 有效且偶/奇校验、帧长 7..15 位；启用时仅 UART1 以推导帧位数替代原硬编码 10 位帧计算 BGR 帧时长。客户机 `SMR=0x4F`/`ESCR=0x00` 解码为 10 位帧且 `BGR-TIMING frame_ns=10000` 一致，全部 `FRAME-FMT` 行按纯函数重放 0 失配，默认关 0 条零回归。`-Werror` 编译全绿、250 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；逐位波形与真机硅级测定仍开放 |

## Round 80 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r80_uart_fcr_ctrl.md](r80_uart_fcr_ctrl.md) | 21 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12，闭环 Round 71 §5 的 FCR0 控制位边界，落地 A-CPU UART1 FCR0/FCR1 FIFO 清零与使能控制 6 纯函数默认关模型（`D300_A_UART_FCR_CTRL=1`，`_LOG=1` 输出 `FCR-CTRL`，`_SELFTEST=1` 重放 20 条手册/固件样例）：FCR1:FSEL 选当前 RX FIFO（0→FIFO2/FE2/FCL2，1→FIFO1/FE1/FCL1），仅选中 FIFO 的 FEx=0 禁能并清挂起中断、FCLx=1 清 RX 缓冲（另一 FIFO 的 FCLx 不清当前 RX）。客户机自然 `+0x0008f=0x0c/0x0d/0x0f` 解码 fe/en 非恒真且恒带 FCL 清零，全部 `FCR-CTRL` 行按纯函数重放 0 失配，默认关 0 条零回归。`-Werror` 编译全绿、251 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；双 FIFO 独立缓冲与真机硅级测定仍开放 |

## Round 81 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r81_uart_smr_mode.md](r81_uart_smr_mode.md) | 19 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.2 Table 24-6，闭环 Round 79 §4 的模式/位序解码边界，落地 A-CPU UART1 SMR 工作模式/时钟/位序解码 6 纯函数默认关模型（`D300_A_UART_SMR_MODE=1`，`_LOG=1` 输出 `SMR-MODE`，`_SELFTEST=1` 重放 30 条手册样例）：MD2MD1MD0 解码 mode 0/1/2/4（3/5/6/7 禁止）、同步类 mode 2/4、BDS 仅 mode 2 时钟同步下 1=MSB first（异步固定 LSB first）、SCKE 仅 mode 2 主控输出时钟、SOE 独立于模式。客户机自然 `SMR=0x4F` 解码 `mode=2/valid=1/sync=1/msb=1/clk=1/oe=1`，全部 `SMR-MODE` 行按纯函数重放 0 失配，默认关 0 条零回归。`-Werror` 编译全绿、252 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；逐位波形引擎与真机硅级测定仍开放 |
| [r82_uart_frii_idle.md](r82_uart_frii_idle.md) | 21 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.7 FCR1 / §24.14.2 / §24.21.11 Table 24-47，闭环 Round 71/80 §4/§5 的 FRIIE 空闲触发边界，落地 A-CPU UART1 FCR1:FRIIE(bit3) 8 时钟接收空闲检测 7 纯函数默认关模型（`D300_A_UART_FRIIE=1`，`_LOG=1` 输出 `FRII-STATE`，`_SELFTEST=1` 重放 29 条手册样例）：FRIIE=1 且 `rx_cnt<FBYTE_RX`、空闲≥8 波特率时钟置 `SSR:RDRF`（相等匹配亦置 RDRF、接收中断 `RIE && RDRF`），8 时钟计数中读 RDR 或 RX FIFO 禁能清 0 重计。客户机自然 `FCR1=0x04`（FRIIE=0），29 条手册样例与真实 QEMU 114 条 `FRII-STATE` 行按纯函数重放 0 失配、`idle` 多值非恒真，默认关 0 条零回归。`-Werror` 编译全绿、253 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；自然 FRIIE=1 事件源与硅级计数仍开放 |

## Round 83 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r83_uart_rtx.md](r83_uart_rtx.md) | 23 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 / §24.21.10 Table 24-46，闭环 Round 80/82 §4 的 FSET/FLD/FLST 重传边界，落地 A-CPU UART1 `FCR0:FSET/FLD/FLST` 与 `FCR1:FLSTE/FDRQ/FTIE/FSEL` 发送 FIFO 指针保存/重载/重传丢失 11 纯函数默认关模型（`D300_A_UART_RTX=1`，`_LOG=1` 输出 `RTX-STATE`，`_SELFTEST=1` 重放 38 条手册样例）：FSEL=0→TX=FIFO1/1→FIFO2 与 RX 相反、FSET 保存读指针、`FLSTE=1 && wp==saved_rp` 写 FIFO 置 FLST=1、FLD 在 `!FLST` 且 TX FIFO 禁能时重载读指针、FLST 由写 1 FLST 或对应 FCLx 清 0、发送中断 `FTIE && FDRQ`。38 条手册样例与真实 QEMU 160 条 `RTX-STATE` 行按纯函数+状态机重放 0 失配、`fe_on` 非恒真，默认关 0 条零回归。`-Werror` 编译全绿、254 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；自然重传事件源与双 FIFO 独立物理缓冲仍开放 |
| [r84_uart_wave.md](r84_uart_wave.md) | 21 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.5.3 Fig.24-16/24-17（逐位发送时序）/ §24.4.2 Table 24-6（SMR:MD/BDS 位序）/ §24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）/ §24.6 Fig.24-21（NRZ / inverted NRZ），闭环 Round 78/79/81 §4 的自主逐位 TX 波形引擎与停止位级时序 / INV 与 BDS 落波形边界，落地 A-CPU UART1 逐位发送 NRZ 波形引擎 9 纯函数默认关模型（`D300_A_UART_WAVE=1`，`_LOG=1` 输出 `WAVE-STATE`，`_SELFTEST=1` 重放 8 条手册样例）：空闲/停止 mark=1、起始 space=0、INV=1 整体反相；数据位宽 8/5/6/7/9、异步固定 LSB first、仅同步 mode 2 且 BDS=1 为 MSB first；偶/奇校验、停止位 1..4、帧长 7..15。8 条手册样例与真实 QEMU 50 条 `WAVE-STATE` 行（`smr=0x4F`/`escr=0x00`、`len=10`、`data=[0x00,0x03,0x05]`、波形串 3 种非恒真）按独立逐位波形纯函数重放 0 失配，默认关 0 条零回归。`-Werror` 编译全绿、255 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；自然 INV=1/异步/校验事件源与硅级电压波形仍开放 |

## Round 85 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r85_uart_rxwave.md](r85_uart_rxwave.md) | 20 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13 / §24.4.3 Table 24-7 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21 / §24.5 Table 24-12，闭环 Round 77 §4「PE/FRE 逐位波形级误码注入」边界，落地 A-CPU UART1 逐位接收 NRZ 波形采样与 PE/FRE 误码检测 7 纯函数默认关模型（`D300_A_UART_RXWAVE=1`，`_LOG=1` 输出 `RXWAVE-STATE`，`_SELFTEST=1` 重放 14 条手册样例）：按 `ESCR:INV` 去反相，起始位非 space 或任一停止位非 mark 置 `FRE(0x10)`，仅 mode 0 且 `PEN=1` 时按数据位重算偶/奇校验不符置 `PE(0x20)`，按 SMR 位序重组数据位，SSR 更新组合 Round 77 ORE/RDRF/REC 语义，与 Round 84 逐位 TX 引擎构成收发两端逐位规格。14 条手册样例与真实 QEMU 经 UART1 AF_UNIX 注入的全部 9 条 `RXWAVE-STATE` 行按独立逐位采样纯函数重放 0 失配、`data_dist` 9 值与 `ssr_in=0x80`（REC 读恒 0）非恒真，默认关 0 条零回归。`-Werror` 编译全绿、256 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；线上真实电压/边沿级 PE/FRE 激励与硅级测定仍开放 |

## Round 86 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r86_uart_scr.md](r86_uart_scr.md) | 18 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.4 Table 24-3 / §24.4.1·§24.13.1 Table 24-18 / §24.4.3 Table 24-7·§24.5 Table 24-12，闭环 Round 77/78/82/83 反复遗留的「SCR 位偏移沿用固件实测、未照搬手册强行接管」边界，落地 A-CPU UART1 `SCR(+2)` 控制位解码与中断使能聚合 9 纯函数默认关模型（`D300_A_UART_SCR=1`，`_LOG=1` 输出 `SCR-STATE`，`_SELFTEST=1` 重放 16 条手册样例）：高字节视图 `UPCL(bit7)`/`RIE(bit4)`/`TIE(bit3)`/`TBIE(bit2)`/`RXE(bit1)`/`TXE(bit0)`，接收中断 `RIE && (RDRF\|PE\|FRE\|ORE)`、发送中断 `TIE && TDRE`、空闲中断 `TBIE && TBI`。仅诊断输出、不接管既有中断仲裁；16 条手册样例与真实 QEMU 全部 7 条 `SCR-STATE` 行（scr 6 值 `[0x20,0x80,0xA0,0xB0,0xB2,0xB3]` 非恒真）按独立纯函数重放 0 失配，默认关 0 条零回归。`-Werror` 编译全绿、257 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；真机硅级测定与中断仲裁接管仍开放 |

## Round 87 新增（2026-12-28）

| 报告 | 计数 | 结论摘要 |
|---|---|---|
| [r87_itron_flg.md](r87_itron_flg.md) | 16 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 TOPPERS/ASP µITRON 4.0 `eventflag.c`/`kernel.h` 与 D300 RealOS `emu/frbox/itron.py`，闭环长期遗留的 µITRON 事件标志语义核对并服务 KNOWN_ISSUES §1 P1 Task1 启动链三道 `wai_flg(...,mode=2)` 门：在 `target/fr/d300_itron_flg.c/.h` 落地 9 纯函数默认关模型（`D300_ITRON_FLG=1`，`_LOG`/`_SELFTEST`），实证两内核对 `wfmode=2` 解释相反（RealOS=OR 等待、TOPPERS/ASP=AND 等待），D300 三道门单比特 `waiptn` 故两口径重合、分歧仅现于多比特 `waiptn` 与清除语义。仅诊断输出、不接管内核等待队列/仲裁、不改客户机内存、不伪造上游事件；18 条一手规格/反事实样例与真实 A/B 双机 `setflg-on-pc` 注入全部 3 条 `FR-ITRON-FLG` 行按独立纯函数重放 0 失配，默认关 0 行零回归。`-Werror` 编译全绿、258 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；G1/G2/G3 上游自然事件源仍开放 |
| [r88_rlt_csr.md](r88_rlt_csr.md) | 20 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 手册（Spec. # 002-04478 Rev.*A）Ch.20「16-bit Reload Timer」§20.4.1 TMCSR / §20.6 CSL 分频表，闭环 KNOWN_ISSUES §4「RLT50 周期是模型旋钮、TMCSR 未做一手解码」边界：在 `d300_rlt_csr.c/.h` 以 10 纯函数落地默认关 TMCSR 位定义与 CSL2..0 分频诊断层（`D300_A_RLT_CSR=1` / `D300_A_RLT_CLK_HZ` 默认 16MHz / `_SELFTEST`），bit0 TRG / bit1 CNTE / bit2 UF(W0C) / bit3 INTE / bit4 RELD / bit11..9 CSL2..0（interval `000..101`→PCLK/2^(CSL+1)=2/4/8/16/32/64，`110/111` 外部/级联），`tick_ns=(TMRLR+1)*div*1e9/Φ`；固件 `TMCSR=0x0B`（INTE\|CNTE\|TRG、CSL=0、RELD=0 one-shot）对齐。仅诊断、不接管定时器/不伪造 IRQ，默认逐字节零改动；真实 `d300-a` QEMU 三组 Φ 旋钮（16M/24M/8MHz）诊断行按独立纯函数重放 0 失配、`tick_ns` 125/83/250ns 精确缩放非恒定，默认关 0 行。`-Werror` 编译全绿、259 探针 0 FAIL/75 既有 WARN、新 3 旋钮全部已文档化；Φ 真机未测定仍开放 |
| [r89_audit_fixes.md](r89_audit_fixes.md) | 全绿（审计修复） | 落地 7 文件代码审计修复补丁（默认路径逐字节零改动、不引入新旋钮）：`emu/frbox/monitor.py` 去嵌套 f-string 兼容 Python 3.9/3.10；`d300_dim.c` 经 `d300_icr_sync_reg` 同步 ICR23/ICR47 到 ICR 模型并修正 IOS 日志地址；`d300_icr.c/.h` 新增 `d300_icr_set_cpu`/`d300_icr_is_active`/`d300_icr_sync_reg` 与 `icu_levels_on` 联动，A/B 侧绑定 CPU；`d300_tbr.c` 缓存日志开关并检查 `MemTxResult`；`target/fr/helper.c` 缓存热路径 `getenv`；BSM/DISPATCH 解耦并同步 `probe_r72_bsm.py` 静态断言（16/16）。`-Werror` 编译全绿、404 .py/130 .sh 语法 0 错误、259 探针 0 FAIL/75 既有 WARN；默认路径零改动，BSM 与 DISPATCH 重叠区需二选一启用 |
| [r92_uart_dualfifo.md](r92_uart_dualfifo.md) | 三处自检全 PASS | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Cypress/Infineon MB91610 FR80 手册 Ch.24，落地三项默认关改进：① 新增 `d300_uart_dualfifo.c/.h` UART 双 FIFO 独立物理缓冲 （`D300_A_UART_DUALFIFO=1`，FSEL 选 TX/RX FIFO、FCR0 FE/FCL 独立使能清除，`FR-UART-DUALFIFO-TEST PASS`）；② `d300_rlt_csr.c/.h` 补 `OUTL`/`GATE`/`TMO` 输出电平与门控纯函数及 13 条自检断言；③ `d300_ab_bridge.py` 新增只读 `decode_c01_payload` 与 `--spi-trace-c01`，`--spi-selftest` 24/24（含 4 条 C01 解码断言）。`-Werror` 编译全绿、3 旋钮已入 env 文档、`device_vars=240`/`undocumented_device=35` 不增；默认路径零改动 |
| [r95_uart_tx_sched.md](r95_uart_tx_sched.md) | 17 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) 第一梯队 Cypress/Infineon MB91610 FR80 手册 Ch.24 §24.4.7/§24.4.8/§24.5 Table 24-12/§24.21.10 Table 24-46，补全 `d300_uart_dualfifo.c/.h` UART 双 FIFO 的 TX 侧独立发送调度（6 纯函数 + `D300UartDfTxPolicy`、TDR/移位/FCR0 三处接线、自检 9→16 组、不引入新旋钮、默认路径零改动）；真实 `d300-a` UART1 EEPROM 自然 `05 00` 流量下全部 `DUALFIFO-STATE` 行（109–191 条，含 `cnt1/cnt2` 演化）经独立 Python 状态机逐行重放 0 失配，默认关 0 行反事实；`-Werror` 编译全绿、`device_vars=240`/`undocumented_device=35` 不增 |
| [r96_itron_abi.md](r96_itron_abi.md) | 15 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队其他开源项目 `simeonpilgrim/nikon-firmware-tools`（`FrSysCallEnvironment.java` / `ITron3.java` / `ErrorCode.java` / `realos-systemcalls.properties`），落地 `target/fr/d300_itron_abi.c/.h` µITRON 3.0 / RealOS syscall ABI 与 ErrorCode 核对层（`D300_ITRON_ABI=1`，58 服务号表 + 23 错误码 + R12 服务号/错误码数值重叠实证 + `fr_eit_ex` `vec 0x40` 只读诊断，默认路径零改动）；`probe_r96_itron_abi.py` 真实 `d300-b` 自然启动 411 条 `FR-ITRON-ABI` 行独立重放 0 失配、覆盖 14 种服务名与 `overlap=1` 实证；`-Werror` 编译全绿、`device_vars=243`/`undocumented_device=35` |
| [r97_ab_link_state.md](r97_ab_link_state.md) | 20 PASS / 0 FAIL | 按 KNOWN_ISSUES.md §1 P1 主线落地 A↔B 双固件链接状态机验收探针 `probe_r97_ab_link_state.py`：确认 C01 协商 + 1B 全双工 SPI + cmd 0x02 已打通；首次把 bit3 上游根因钉死到 A 侧 RAM 变量级（`[0x41A82]` 唯一只读无写者、`[0x3F916]` 两处 `sth` 写者源 `0x4006E`、三地址均 RAM 非 MMIO、`0x09DF6C` 自然 poke 0 触发）；实证帧元数据链与 MOSI 命令链两链去耦合（X'=0x05 装载 5 但分发器仍仅 slot1）；默认路径零改动、不伪造上游事件 |
| [r98_ipc_msgcat.md](r98_ipc_msgcat.md) | 11 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §2 第二梯队 `magiclantern_70D`/`qemu-eos`「MPU 消息组分类 + 0 unknown 验收」方法论，落地 A↔B IPC 结构化消息组目录 `ipc_msgcat.json` + `probe_r98_ipc_msgcat.py`：A 表 80/B 表 70 一手解析、B→A 24/A→B 41/EMPTY·SPECIAL 5、MATCH 59/DIFF·SPEC 11、真实双机 0 unknown IPC messages，排除未知命令致停拍假设；默认路径零改动 |
| [r99_ipc_timing.md](r99_ipc_timing.md) | 13 PASS / 0 FAIL | 按 KNOWN_ISSUES.md §1 P1 首次实证时序分离为 cmd 0x03+ 推进必要条件：早期注入 `0x081622` 置 bit3 却令 IPC 停摆（0 命令帧），锚 cmd02 校验点 `0x0AD316` 待握手后投 `set_flg(4,0x2000)` → G1 解除、MOSI 首破恒 0x02 发出 `0x04`/`0x18`/`0x2c`（R98 目录 known）、b 63→115、cmd02 保真；G2 与精确 cmd 0x03 仍开放，默认路径零改动 |
| [r100_rlt_uf.md](r100_rlt_uf.md) | 26 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 手册 Ch.20 §20.1/§20.4.1/§20.6，承接 Round 88/92 遗留边界，把 TMCSR 位解码/CSL 分频诊断接到 A 侧 RLT50 真实到期路径（`d300_rlt_uf.c/.h` 5 纯函数 + `D300_A_RLT_UF=1` 默认关）：下溢置 UF(W0C)、one-shot 清 CNTE / reload 重装、中断=`INTE && UF`、CSL 分频到期周期；18 条手册样例 + 真实 QEMU 经真实写/到期回调全部 `RLT-UF` 行独立 Python 状态机重放 0 失配，Φ 16M/24M/8M 下 arm_ns 精确缩放非恒定，默认关 0 行；`-Werror` 编译全绿、265 探针 0 FAIL/75 既有 WARN、`device_vars=245`/`undocumented_device=35` 不增；默认逐字节零改动、不伪造客户机 CPU IRQ，Φ 真机未测定仍开放 |
| [r101_cmd03_fullchain.md](r101_cmd03_fullchain.md) | 16 PASS / 0 FAIL | 按 KNOWN_ISSUES.md §1 P1 承接 R99 时序分离，用有序事件源 `evtat-on-pc=0x0AD316` 投 `set_flg(4,0x2000)`+`set_flg(9,0x1000)` 首次经固件自身代码打通 Task1 G1→G2→G3→bit3→精确 `cmd 0x03` 全链，实证 **G2 flag9 `0x1000` 为咽喉**（仅 G1 反事实无 `0x03`；G3 自然通过）；`0x09DF96` bit3 置位、`0x0ACE44` 装载 `0x3`、MOSI 首现 0x03、cmd02 窗口保真；诊断反事实非自然外设源，默认路径零改动 |
| [r102_uart_sync_mode2.md](r102_uart_sync_mode2.md) | 20 PASS / 0 FAIL | 依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 FR80 手册 Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.5.2，闭环 R81/R84「BDS/SCKE 未落到逐位波形引擎、mode 2 主从切换未建模」边界并服务 P1 §1 A↔B IPC 链路语义，落地 A-CPU UART1 时钟同步 mode 2 位串行移位编解码与 SCKE/SOE/BDS 门控 7 纯函数默认关模型（`d300_uart_sync.c/.h`，`D300_A_UART_SYNC=1`）：mode 2 帧仅含 5..9 位数据、BDS 定位序、INV 定极性、SCKE 主控输出帧位数个 SCK、SOE 仅门控 TX 引脚；19 条手册/固件样例 + 客户机自然 2 条 `SYNC-STATE`（`smr=0x4F`/`escr=0x00`/`role=1`/`bits=8`/`sck=8`/`data=[0x00,0x05]`）按独立纯函数重放 0 失配，默认关 0 行。`-Werror` 编译全绿、267 探针 0 FAIL/75 既有 WARN、`device_vars=248`/`undocumented_device=35` 不增；同轮闭环修复 R89 遗留 R76 探针正则 `tx=%d` 回归 |
| [r103_uart3_ipc.md](r103_uart3_ipc.md) | 19 PASS / 0 FAIL | 按 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线、依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.4.1·§24.13.1 Table 24-18 / §24.4.8 BGR，首次把 A↔B IPC 真实物理端口 UART3（`0x90..0x97`/vec `0x24`）寄存器配置锚定到同家族一手规格并对照 Round 50/58 统一 11 字节帧契约，落地 `d300_uart3_ipc.c/.h` 6 纯函数默认关模型（`D300_A_UART3_IPC=1`）：role/ESCR:L2L1L0 帧位数/BGR `b=Φ/(v+1)`/SCR 紧凑编码/11 字节 `X 00×9 Y` 核验；客户机自然 `SMR=0x43`/`ESCR=0x80`/`SCR=0x83`/`BGR=0x0031` 解码 role=1/bits=8/bps=320000/flags=0x07，闭环 R102 遗留「UART3 SMR 字节视图沿用固件实测」；20 条手册/固件/反事实样例 + 客户机自然 16 条 `IPC3-CFG` 按独立纯函数重放 0 失配，默认关 0 行，`-Werror` 全绿、268 探针 0 FAIL/75 既有 WARN、`device_vars=251`/`undocumented_device=35` 不增；仅诊断不接管 UART3 中断/定时器、不伪造上游事件 |
| [r104_uart3_frame.md](r104_uart3_frame.md) | 18 PASS / 0 FAIL | 按 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，闭环 R103 遗留「UART3 字节级 IPC 帧接收与 `0x0AD316` 校验门运行期自然联动」，在 UART3 逐字节 RX 路径落地 11 字节滑动窗口与校验门 4 纯函数默认关诊断模型（`d300_uart3_frame.c/.h`，`D300_A_UART3_FRAME=1`）；真实双机自然 RX 字节流 23 条 `IPC3-FRAME` 独立滑窗+校验门重放 0 失配、`gate∈{0,1}`、首字节 6 值非恒真、窗口 21 `01 00×9 FE` 通过 `0x0AD316` 契约帧，默认关 0 行，`-Werror` 全绿、269 探针 0 FAIL/75 既有 WARN、`device_vars=254`/`undocumented_device=35` 不增；仅诊断不接管 UART3 中断/定时器、不改客户机内存、不伪造上游事件 |
| [r105_uart3_rxgate.md](r105_uart3_rxgate.md) | 19 PASS / 0 FAIL | 按 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线、依据 FR80 MB91610 Ch.24 §24.4.2 Table 24-6 / §24.5.1 Fig.24-13 / §24.5 Table 24-12 与 R49 静态反汇编 `0x0ACFEE..0x0AD442`，闭环 R104 遗留「滑窗未与固件 `[0x41848]` 长度计数 / `[0x41A56]` 累加器 RAM 状态绑定」，在 UART3 逐字节 RX 路径落地只读客户机 RAM 的长度门 `0x0AD304..0x0AD314` 与校验门 `0x0AD316..0x0AD322` 7 纯函数默认关诊断模型（`d300_uart3_rxgate.c/.h`，`D300_A_UART3_RXGATE=1`）；真实双机自然 RX 33 条 `IPC3-RXGATE` 独立纯函数逐行重放 0 失配、`w41848∈{0000,0002,0003,0005}`/count/accum/eval/len 非恒真、末字节累加 `0x0002+FE=0x0100`/`+FF=0x0101` 与失败位 `|=0x09`/`|=0x0C` 由 17 条纯函数样例确定性覆盖，默认关 0 行，`-Werror` 全绿、270 探针 0 FAIL/75 既有 WARN、`device_vars=257`/`undocumented_device=35` 不增；仅只读诊断不改客户机内存、不伪造上游事件 |
| [r106_r109_b_ipc_probe.md](r106_r109_b_ipc_probe.md) | 10+18+6 PASS / 0 FAIL | 落地外部补丁包 3 个 B-CPU 取证探针 + 默认关 `D300_A_UART3_TX_ZERO_ACK` 实验旋钮：G1+G2 双机下 A→B 四 handler 各命中 1 次、B→A 入队 `0x12E6F8`×6 与 `set_flg(3,0x08)`×6 但出队 `0x12E6A2` 仍 0，A/B 对照 b 181→206/xfers 144→149、`cmd 0x03`/`0x2C` 保真；`-Werror` 编译全绿、273 探针 0 FAIL/75 既有 WARN、`device_vars=258`/`undocumented_device=35`，默认路径零改动、不伪造上游事件 |
| [r110_miso_fifo.md](r110_miso_fifo.md) | 12 PASS / 0 FAIL | 承接 r117_zack1_trace 定位 `d300_ctr5c.c` 自时钟连发 7 字节覆盖桥接器单字节 `miso_latch` 根因，落地方案 A 默认关 `d300_ab_bridge.py` `miso_fifo` 轻量 FIFO（`--spi-selftest` 24→30、默认 False 零改动）；真实双机对照 FIFO=True 消除 `00/01` 交替、MISO 完整送达 `01 03 31 31 31 68 00 00`、b 206→375/A 复位 36→21，但 `0x12E6A2` 出队仍 0、MOSI `cmd 0x03`/`0x2C` 消失，方案 B 待评估；274 探针 0 FAIL/75 既有 WARN |
| [r111_tx_irq_spi_gate.md](r111_tx_irq_spi_gate.md) | 11 PASS / 0 FAIL | 方案 B 默认关 `D300_CTR5C_TX_IRQ_SPI_GATE=1` + `tx_bytes_sent`（c01 前 8 字节自时钟、`>=8` 后停自时钟改由 A SPI RX 字节逐拍驱动 B vec 0x1B），真实双机四组对照：同时保住 MOSI `cmd 0x03`/`0x2C` 与 MISO 完整 `01 03 31 31 31 68 00 00`、xfers 149→355，但 A-CPU 复位 54、`0x12E6A2` 出队四组均 0；`-Werror` 全绿、275 探针 0 FAIL/75 既有 WARN、`device_vars=259`/`undocumented_device=35`，默认路径零改动 |
| [r112_reset_and_dequeue.md](r112_reset_and_dequeue.md) | 14 PASS / 0 FAIL | P1 §1 定位 A-CPU 主动复位 UART3 与 B 侧 `0x12E6A2` 自然出队两条条件：A 侧 18 复位簇均由固件 `vec=0x3F` 调度触发、前置 `vec=0x24` RX cnt=5 链与 RLT50 500ms 超时臂（写站点 `0x0AD5F8..0x0AD660`）；B 侧 `0x12E674` 自然调用 13 次、`0x12E69A btsth #0x8,[r8+9]` 13 次全 0 跳过 `0x12E6A2`，根因为出队请求 7 个 cmd 从未入队、bit8 仅由 `0x12E72E` 对 6 个 B 自生成 cmd 置位；未改 C/H、默认路径零改动、276 探针 0 FAIL |
| [r113_exact_unlink.md](r113_exact_unlink.md) | 11 PASS / 0 FAIL | P1 §1 精确 PC 观测纠正持续多轮的 B→A 出队假阴性：普通 `-d unimp` 日志不含指令地址故字符串搜 `0x12E6A2` 恒 0；`fr-cpu.reglog-on-pc=0x12E6A2` 下方案 B 的 `0x12E6A2` 与 `0x124F7A`(list_unlink) 均自然命中 6 次（与入队 6 次一致，base/方案A 为 0），B CTR5C 发 `0x0B`/`0x05`+互补校验 `0xEF`，MISO 出现应答帧与 C01 载荷，A `vec=0x24` RX 363 次；修正 Round 112 时序结论；未改 C/H、默认路径零改动、277 探针 0 FAIL |
| [r114_response_consumption.md](r114_response_consumption.md) | 8 PASS / 0 FAIL | P1 §1 验证 A 侧自然消费 B→A 应答闭环：叠加 A 侧默认关 `D300_A_UART3_FRAME`+`D300_A_UART3_RXGATE` 三组对照，方案 B 唯一同时具备 B→A 出队 6 次与 A 侧最高 `len_pass=16`/`0x0AD316`=12，自然出现通过契约帧 `01 00×9 FE`；诚实边界 `gate=1` 在 base 亦现 1 次、A 18 复位簇仍由 RLT50 超时臂触发；未改 C/H、默认路径零改动、278 探针 0 FAIL |
| [r115_natural_g2.md](r115_natural_g2.md) | 10 PASS / 0 FAIL | P1 §1 去掉 `evtat` 注入做纯自然方案 B 检验：G2 上游 `0x082618`(`set_flg(9,0x1000)`) 由固件自身自然命中 1 次（`r4=9`/`r5=0x1000`），B→A 出队 6、MISO cmd 0x05/0x07、`0x0AD316` 命中 4；但 G1 门 `0x081624`/G2 门 `0x081656`/bit3 `0x09DF96` 均 0、MOSI 无 cmd 0x03/0x2C，对照加回 `evtat 4:0x2000+9:0x1000` 后 G1 解除，证明唯一自然缺口为 G1 flag4 `0x2000` 事件源；未改 C/H、默认路径零改动、279 探针 0 FAIL |
| [r116_g1_flag4_sources.md](r116_g1_flag4_sources.md) | 9 PASS / 0 FAIL | P1 §1 承接 Round 115 唯一缺口（G1 `wai_flg(4,0x2000)` 自然事件源），把缺口从「7 处 `set_flg(4,0x2000)` 站点自然 0 命中」细化到指令/RAM 门级：7 处站点 `int #0x40` 触发点全 0，但 Task6/Task7 模块入口 `0x0A6088`/`0x0A62D8` 各自然命中 1 次、RAM 状态门 `[0x3F943]>>6==3`（`0x0A61F8`/`0x0A6204`）全 0——缺口并非模块未调度而是 RAM 状态门未放行；G2 上游 `0x082618` 基线自然命中 1、B→A 出队 6、MISO `0x05`/`0x07`，`evtat 4:0x2000+9:0x1000` 注入对照 G1 解除且 cmd 0x03/0x2C 出现；未改 C/H、默认路径零改动 |
| [r117_mode_gate_bit2.md](r117_mode_gate_bit2.md) | 10 PASS / 0 FAIL | P1 §1 承接 Round 116 缺口（`[0x3F943]>>6==3` 状态门未放行），把 G1 上游钉死到比特级闭环：`[0x3F943]` 45 处引用/33 处 `ldub` 读点/22 处 `>>6` 门（比较值 `{3:17,2:4,1:1}`），唯一可置高 2 位写者 `0x0A18AE` 属 29B RAM 拷贝链 `0x0A17A8..`（i=21 `[0x41AAF]→[0x3F943]`），拷贝链由 `0x0A1798` 内 `0x0A179E btsth #0x2,[0x3F8D0]` 门控；纯自然方案 B 下 `dumpmem-on-pc` 实证 `[0x3F8D0]=0x02`、`[0x3F943]=0x00`，门与链入口/写者/`>>6` 门全 0，G1 门后 `0x081624` 仍 0、MOSI 无 cmd 0x03/0x2C；未改 C/H、默认路径零改动 |
| [r118_bit5_mask_semantics.md](r118_bit5_mask_semantics.md) | 10 PASS / 0 FAIL | P1 §1 核对 `emu/fr_emu.py:556-578` 纠正 FR80 位掩码口径：`btstl/btsth/borl/borh/bandl/bandh` 立即数是 4 位**掩码**（`h` 结尾左移 4 位），`0x0A179E btsth #0x2,[0x3F8D0]` 测 `0x20`（bit5，非 Round 117 所记 bit2）；`[0x3F8D0]` 全镜像 7 处 `ldi` 引用中 0 处置位写者（仅 3 处清零 0xFD/0xDF/0x7F 与 3 处测位），当时结论「bit5 只能来自启动期 RAM 初始化/DMA」（Round 119 已更正）；动态实证 `0x09898C→0x0A156C→0x0A1758`/`0x0A1798` 各 1、`logw [0x3F8D0]=0x02000000`、`[0x3F943]=0x00`，G1 门后 0、MOSI 无 cmd 0x03/0x2C；未改 C/H、默认路径零改动 |
| [r119_event_bitmap_bit5.md](r119_event_bitmap_bit5.md) | 16 PASS / 0 FAIL | P1 §1 承接 Round 118，用既有只读 `D300_WATCH` 写监听 + `fr-cpu.reglog-on-pc`/`dumpmem-on-pc` 纠正「bit5 无置位路径」结论：`[0x3F8D0]` 是固件事件位图，置位经辅助 `0x0AD0B0`（`idx==0` 空操作；`byte=0x3F8D0+(idx>>3)`、`mask=1<<(idx&7)`、`orb`），唯一调用点 `0x0AD0A6`（在 `0x0AD030`）、唯一调用者 `0x0ACC90`（Task8 派发段），清位辅助 `0x0AD0CE` 基址 `0x3F8DA`；纯函数重放 `[1,2,7,5,11]→{0x3F8D0:0xA6,0x3F8DB:0x08}` 且 `1<<5==btsth #0x2` 掩码 0x20 两独立编码一致；动态同运行内门 `0x0A1798` 仅 1 次且早于 `[0x3F8D0]` 首次非零写，写序列 `0x02→0x06→0x86→0xA6` 全来自 `pc=0x0AD0CA`（bit5 运行期确实自然置起），`[0x3F943]` 启动后 0 写，门时刻源块 `[0x41A9A..]` 全 0、门后由 `pc=0x0AD716` 填充为 `11 00 20 00 81 00 39 90`（`[0x41AAF]=0x00`，`>>6!=3`），`0x08C486`（Task5 入口，任务表 `0xFE074`）/`0x0988E0` 各 1 次，G1 门后 `0x081624` 0、MOSI 无 cmd 0x03/0x2C；未改 C/H、默认路径零改动 |
| [r120_task5_dispatch_oracle.md](r120_task5_dispatch_oracle.md) | 12 PASS / 0 FAIL | P1 §1 承接 Round 119 的 G1 上游缺口，用外部独立实现 `nikon-firmware-tools` `FrInstructionSet.java`（commit `d15a443`）作第三方语义 oracle：8 条 4 位立即数位操作（BANDL/BANDH/BTSTL/BTSTH/BORL/BORH/BEORL/BEORH）的 128 组掩码、8192 组 btst N/Z、24576 组回写值在 Java / `emu/fr_emu.py` / QEMU `insns-impl.c` 三方一致，且三方一致确认 `btstl/btsth` 操作数是 `@Ri` 指向的**内存字节**；静态解出 Task5 入口 `0x08C486` 的派发链 `mov r14,r0; add2 #-6,r0; btst*` 对 `[r14-6]` 的 8 个位（bit7→0x0988E0、bit6→0x0A4848、bit5→0x091576、bit4→0x08ED70、bit3→0x091F32、bit2→0x0AC930、bit1→0x09DAAA）；纯默认 35 s 动态：`0x08C486` 入口 r4=0x8082/r14=0，`0x08C5C6` 处 r14=0x4663C、r0=r14-6=0x46636 且 `[0x46636]=0x80` → 内存口径门真（beq 不跳、落入 0x08C5CA 调 0x0988E0），`0x0988E0` 与 `0x0A156C` 自然命中——更正 Round 117–119「门假/无二次进入」口径，缺口收敛为 `0x0A156C` 这次求值早于 `[0x3F8D0].bit5` 置起、此后 `[0x46636]` bit7 不再为 1；未改 C/H、默认路径零改动 |
| [r121_watch_through.md](r121_watch_through.md) | 11 PASS / 0 FAIL | P1 §1 承接 Round 120：修复观测设施 `D300_WATCH` 读穿透缺陷（`d300_watch.c/.h` 加窗前 `memory_region_find` 取底层 RAM 宿主指针 `backing`、reset `memcpy(shadow, backing)`、写同步回 `backing`、读日志 `fflush`；仅 `D300_WATCH` 非空建窗，默认路径零改动）；扰动取证：`0x46634` 窗 15 s 双机卡 `c01`/`b_count=1`/0 W，独立 `-d in_asm` TB 671→26173、`0xfc018` 消失 → 撤回 Round 120「`0x46636` 35 s 零写」证据；非扰动 `0x3F8D0` 窗纯默认 35 s：W 6 条 = BSS 清零循环 `0x080518`（同值 00→00，清 `[0x3F000,0x4592C)`）+ 置位辅助 `0x0AD0CA` 两次 00→02→06（bit5 未置起），R 13 条；纯默认无窗 `logw`：`[0x46634]=0x00008082`、`[0x3F8D0]=0x02000000` |
| [r122_storewatch.md](r122_storewatch.md) | 10 PASS / 0 FAIL | P1 §1 承接 Round 121：新增默认关 CPU 侧非扰动写监视 `fr-cpu.stw-addr/stw-len/stw-max`（`target/fr` 6 文件，16 个 st 型调用点收敛到 `fr_do_store`，仅 `stw_len != 0` 时在 `qemu_st` 前插 helper，不装 MMIO/不改 TB 切分）；纯默认 35 s 落定 `0x46630..0x4663F` 7 次写，`0x08C492 sth` 写 `[0x46636]=0x8082`（`[0x46636]=0x80` 写者）且此后无清除写 → 更正 Round 120「此后 bit7 不再为 1」；`stw 0x3F8D0` 3 条与 Round 121 互证（bit5 未置起）；负对照 0 条 |
| [r123_b2a_frame_align.md](r123_b2a_frame_align.md) | 20 PASS / 0 FAIL | P1 §1 用 Round 122 的 `fr-cpu.stw-*` 补齐「B→A cmd 0x07/0x05 逐帧语义对齐」+ Task1 G2 门自然放行（纯取证未改 C/H、未新增旋钮）：方案 B 下 `[0x41A5E]` 自然装载 `01,02×4,04,18,03,11,15,2C,01,07,29,05,45,0B`（`0x0ACEE6` 镜像 `[0x41A5D]` 逐写与 `0x0ACE90` 相等；`0x0ACEEE` 来自 `[0x41A5C]`）；`[0x3F0EA]` 写序 `0x0825E0` 0x00→0x10（cmd7 回调 `borh #1`）、`0x082600` 0x10→0x30（cmd5 回调 `borh #2`）完成双边 AND 握手；仅 G1 注入时 `0x081656`（G2 门后）恰命中 1 次（r5=9/r6=0x1000/r7=2/r8=0x3F0EA，晚于握手写 512 步；无 stw 75 s 对照亦 1 次），base 负对照 `[0x41A5E]` 卡 `01,02,02,04,18,2C,01,01`、`0x081656` 0 命中 → G2 门由固件自身 cmd7/cmd5 握手自然放行，P1 §1 Task1 剩余自然缺口收敛为 G1 flag4 0x2000 自然事件源 |
| [r124_cmd05_payload_chain.md](r124_cmd05_payload_chain.md) | 19 PASS / 0 FAIL | P1 §1 承接 Round 123：用既有只读观测 `fr-cpu.stw-*`/`reglog-*`/`dumpmem-*` 证 B→A cmd 0x05（33B→`0x41A9A`）/cmd 0x07（18B→`0x41ADC`）载荷由固件自身 `0x0AD716` memcpy 自 RX+2 整帧落地（方案 B）；静态+动态钉死 `0x0A1798` 双门链 `[0x3F8D0]` bit5→`0x0A17A8` 33 对 / bit7→`0x0A1A3A` 18 对、`[0x3F943]`=`payload5[21]`；`[0x3F8D0]` 自然升至 0xBE 但 `0x0A1798` 仅 2 次且早于置位/载荷到达 → 缺口收敛为重入者与载荷字节 21 高位来源；纯取证未改 C/H |
| [r125_mode_refresh_caller.md](r125_mode_refresh_caller.md) | 15 PASS / 0 FAIL | P1 §1 承接 Round 124「位图置起后无人重入 `0x0A1798`」，静态+动态钉死其唯一上游调用链：`0x0A1798` 无 `ldi:20` 直接引用；调度器 `0x0A156C` 唯一引用 `0x09898C ldi:20 #0x0A156C,r12`+`0x098990 call @r12`（RP=0x098992）；调用者 `0x098924`（先 `0x098936/0x09893A` 调 G1 模块入口 `0x0A62D8`）唯一 caller `0x0988E2 call rel12=0x20`（函数 `0x0988E0`）；`0x0988E0` 恰 2 处 `ldi:20` 引用 `0x08C4B4`/`0x08C5CA`（Task5 派发段，门 `0x08C4B0`/`0x08C5C6` 均 `btsth #8,[r14-6]`=`[0x46636].bit7`）；调度器 9 callee 第 2/3 个即 `0x0A1798`/`0x0A1A32`；动态方案 B+G1+G2：调度器 2 次（`r12=0x0A156C`）、`stw 0x46614 len4` 上 `st rp` 2 条 new 均 0x098992、`0x098990` 2 次、`0x098936` 2 次（`r12=0x0A62D8`）；base 亦 2 次同 new（`b_count=206`）；同运行 `[0x3F8D0]` 升 0xBE（bit7 0x9E 步 5,432,452,188 / bit5 0xBE 步 5,507,241,440）而调度器两次（4,472,658,658 / 4,679,975,966）均早于置位，`0x0A1794 bandl` 清 bit1 紧随第 2 次后 28 步 → 瓶颈细化为「Task5 派发段两次后不再重入调度器」+「`0x098924` 内 `[0x3F99A]`/`[0x3FEBA]` 模式判定语义未还原」；纯取证未改 C/H |
| [r126_mode2_state_machine.md](r126_mode2_state_machine.md) | 19 PASS / 0 FAIL | P1 §1 承接 Round 125「`0x098924` 内 `[0x3F99A]`/`[0x3FEBA]` 模式判定语义未还原」：函数 `0x098924..0x0989C4 ret` 73 条、8 条分支全在函数内、CFG 73 节点全可达且屏蔽 `0x09898C` 后 ret 不可达（反事实改 `0x098970`→0x098992 后可达）；5 处 `ldub @(r13,rj)`（r13=1）读 `[0x3F99B]`(A)/`[0x41B07]`(B)，经 `lsl2 #9`+`lsr2 #14`+`cmp #3` 得 `((b<<25)&0xFFFFFFFF)>>30==3`≡`(b>>5)&3==3`≡**`(b&0x60)==0x60`**（非 `b>>6==3`；两者在 0x60/0xC0 相反、对称差 64 值）；旁证 `0x099410` 的 `0x09942C btsth #6`（掩码 0x60）；符号执行 64 组 == 解析状态机、调用恒 `[0x0A62D8,0x0A156C,0x0989C6,0x099410]`：a=0 且 b 且 L → `0x098964 borh #1` 置 F 脉冲（尾段 `0x0989BC` 必清）；a=1 且 b=0 且 F=1 → `0x0989A6 borh #2` 锁存 `L|=0x20`+`0x0989AC` 清 F；动态方案 B+G1+G2：`0x098990` 2 次（寄存器 == 静态布局；转储 `[0x3F99A..]`/`[0x41B06..]` 全 0 → (a,b)=(0,0)）、`stw 0x3FEBE` 仅 BSS+`0x0989BC`×2（Δ=200/218）、`stw 0x3F13D` 2985 条仅 `0x9C5E0`×2982/`0x9A28A`×2/`0x9B2F0`×1（自然置 L=1，位于两次命中之间）、`0x0989A6` 0 次、`reglog 0x0989A0` r0=0x4661B Z=1、`stw 0x3F99A`/`0x41B06` 仅 BSS（+两次命中后 `0x0AD716` memcpy 0→0）、base 亦 2 次 A=0、`reglog 0x09942C` r0=0x3F99B Z=1 → 瓶颈细化为 A/B 模式字节无自然写者；纯取证未改 C/H |
| [r127_mirror_matrix.md](r127_mirror_matrix.md) | 14 PASS / 0 FAIL | P1 §1 承接 Round 126「谁自然写 A 模式字节 `[0x3F99B]` / B 模式字节 `[0x41B07]`」：调度器 `0x0A156C` 的 17 块镜像拷贝矩阵（9 callee + 8 direct，门=事件位图 `0x3F8D0..` 一位 idx `[1,5,7,9,11,13,16,18,19,23,30,33,41,43,49,51,65]`，`0x41Axx..→0x3F9xx..` 共 104 字节，16 连续 + callee9 选择性偏移 `[0,1,3,6,7,8,9]`，每块 `bor` 两完成标记 + `band` 清己门，direct7 另有 `[0x3F8EA]&1` 前级）；callee5 `0x0A1BD2`（38 条，门 `[0x3F8D1].bit3`=idx 11）的 `0x0A1C06 stb`（`0x41B07→0x3F99B`）是 `[0x3F99B]` 唯一直接写点（全镜像 33 站 `ldi #0x3F99B` 仅此站下一条为 stb）；`ldi #0x41B07` 仅 1 站下一条 ldub → 无直接写点（仅 `0x0AD716` 载荷 memcpy）；`0x0AD0B0` set_flag(idx) 模型 idx 11→(0x3F8D1,0x08)；`0x099410` 6 条件字节全为矩阵目的字节；动态：`0x0A1BD6` 2 次 bit3=0、首次 0x098990 16 门字节全 0、`0x0A1C02` 0 次、`stw 0x3F8D1` 仅 BSS+`0x0AD0CA` 0→0x08（步 5,515,810,166 晚于命中 4,419,795,315/4,621,408,313）、`reglog 0x0AD0CA` 14 次含 idx 11（步 4,106,034,146）、`0x0AD716` 4 条 0x41B06..09 0→0（步 5,452,243,582.. 晚于命中）、base b_count=206 仍 2 次 → 瓶颈=调度器第三次进入缺位 + 载荷为 0；纯取证未改 C/H |
| [r128_task5_lifecycle.md](r128_task5_lifecycle.md) | 22 PASS / 0 FAIL | P1 §1 承接 Round 125–127「调度器 `0x0A156C` 第三次自然进入缺位」：拆开 Task5（`0x08C486`）重启式一次性任务生命周期——任务表 k=4 记录 `0xFE074`、函数体 179 条唯一 ret 0x08C612、入口 `sth r8,[r14-6]` 参数大端 hi/lo 双字节门模型（`lo.bit7` 选 A/B 路、两路门 `hi.bit7`、A 路循环 `hi.bit0`；自然参数 0x8082/0x8085 均 B 路门开 → 每次激活恰 1 次 `0x0988E0`）、尾段 `sys_chg_pri(4,1)`/`sys_set_flg(1,0x8000)`/`[0x3FF5F]=0`/`sys_ext_tsk`、步骤处理器写步 3/9 后 `sta_tsk(4,0x8082/0x8085)`（全镜像 sys_sta_tsk 108 处 R4 无 5、R4=4 共 24 处）；动态证纯默认 1 次激活:1 次调度器、方案 B 2 次激活:2 次调度器（r4 序列 [0x8082,0x8085]），瓶颈精确为其余 22 个步骤处理器未被自然触发（纯取证未改 C/H、未新增环境变量）。 |

| [r129_step_state_machine.md](r129_step_state_machine.md) | 18 PASS / 0 FAIL | P1 §1 承接 Round 128「24 个 R4=4 的 sta_tsk(4,param) 步骤处理器中其余 22 个未被自然触发」：步骤状态字 `[0x3FF5F]` 的 22 函数 handler 注册表（`[0x08C712,0x08D06C)`，21 个写步 handler 对应 21 个互异步骤值 0x01..0x9A + 不写步 helper 0x08C872；24 个 sta_tsk(4,param) 站点 == 全镜像 R4=4 站点集合，含条件双参 0x08C8A0 BF01/BB01 与三参 0x08CA54）与调用矩阵（39 个 `ldi:20 #func,r12` 调用点全部紧跟 call/call:d r12，8 个 4KB 区段 {0x081xxx:14,0x082xxx:6,0x08Axxx:9,0x08Bxxx:1,0x0DBxxx:2,0x0DCxxx:3,0x0DDxxx:1,0x0E3xxx:3}，0 处 32 位函数指针字，唯一 rel12 直接调用 0x08C828→0x08C872，零调用点函数恰 0x08C8A0/0x08CEA0/0x08D050；24 个（12 对）为 call:d 延迟槽 `ldi:8 #0/1,r4` 的「handler(0) 写步+sta_tsk / handler(1) wai_flg(1,0x8000,2)」成对形态）；动态（只读 reglog）：纯默认 35 s（b_count=65）仅 0x08C7BE（步 3）恰 2 次 r4=[0,1]（r14 同为 0x46310），0x08C818/0x08C712/0x08C8F4/0x08C982/0x08CAC2 均 0 次；方案 B+G1+G2 46 s（b_count=375）0x08C7BE 与 0x08C818（步 9）各恰 2 次 r4=[0,1]，0x08C712/0x08C8F4 0 次 → 其余 20 个写步 handler 两窗口 0 次（纯取证未改 C/H、未新增环境变量） |
| [r130_task1_dispatch_hosts.md](r130_task1_dispatch_hosts.md) | 19 PASS / 0 FAIL | P1 §1 承接 Round 129「其余 20 个写步 handler 0 次」：39 个步骤 handler 调用点归入 18 个宿主函数并分属 Task1 7 / Task2 4 / Task11 6 / Task12 1（覆盖 18 个互异 handler，未覆盖恰 0x08C8A0/0x08CEA0/0x08D050）；Task1 分发器 0x08133A = 任务表 k=1 @0xFE020（体 90 条、唯一 ret 0x0813FE、rel12 call 11 + ldi:20 8），首层状态路由 state_route（0→0x81400、1→0x81AE2、0x10→0x83A72、其余无宿主）；全镜像 sys_sta_tsk(R4=1,R5=imm) 6 处 R5=[0x01,0x01,0x10,0x10,0x10,0x10] 无 0；状态 0 宿主 0x081400：0x81542 sys_sta_tsk(9,1) 紧接 0x81544/0x8154C 无条件步 3 对（0x08C7BE），步 9 两对 0x815F2/FA（[r14-4]==0x4000/0x8000 比较门控）与 0x81662/6A（前导 bandl #0xD,r10、其后 call 0x082E2A）；动态（只读 reglog）：纯默认 35 s（b_count=65）0x08133A 恰 1 次 r4=0、0x081400 恰 1 次、0x08137C/0x0813E8 0 次；方案 B+G1+G2 46 s（b_count=375）0x081400 仍恰 1 次、0x081544 恰 1 次、0x081662 恰 1 次、0x0815F2/0x081F52/0x081EE6 0 次 → Task1 两窗口仅以 r8=0 进入一次，纯默认步 3 经 0x81544、方案 B 步 9 仅经 0x81662（纯取证未改 C/H、未新增环境变量） |
| [r131_82e2a_branch_path.md](r131_82e2a_branch_path.md) | 22 PASS / 0 FAIL | P1 §1 承接 R66/R67/123/130「0x82E2A 条件分支」开放项并修正「plan B 停在 G3」推断：全镜像 ldi:20 #0x82E2A 恰 1 处 0x08169E（紧接 0x0816A2 call r12）、rel12 调用 0 处；体 [0x82E2A,0x82F2C] 110 条、唯一 ret 0x82F2C、下一函数 0x82F2E；stm1(0xF0)/ldm1(0x0F) 保存恢复 r8..r11（指针 0x40042/0x3F411/0x3F413/0x3F7B5）→ 无 r0 返回值，0x0816A4 的 r8 是调用者保存指针 0x3F0EA；6 调用目标（rel12 4→0x82F2E/0x831F8/0x83522/0x82B98；ldi:20 3→0x8467E/0x83800/0x85324）、3 处 int #0x40 全为 sys_set_flg(9,0x100)、RAM 常量 9 个；调用者链 0x0816A4..0x0816E6 与纯函数 caller_route 7 组真值；动态（14 组 46 s）：plan B（仅 G1+G2）C1 0x081680 wai_flg 1 次（r5=9,r6=0x100,r7=2,r12=0xFFFFFFD2）、C2 0x82E2A 1 次、C3 0x0816A4 1 r8=0x3F0EA + dump [0x3F0EA..0x3F0ED]=00 68 00 00、C4 0x82F14 1、C5 0x0816BC 1、C6 0x0816E2 1 r12=0x9DC94；方案 B+G3（evtat 追加 50000000:9:100）D1..D8 结果相同 → G3 非独立阻塞门；运行期唯一路径取 0x82E54 入口、0x82F14 出口，回调用者 [0x3F0EB]=0x68 走 0x0816BC 错误分支并仍经 0x0816E2 调 0x9DC94（纯取证未改 C/H、未新增环境变量） |
| [r132_45571_bit7_state.md](r132_45571_bit7_state.md) | 13 PASS / 0 FAIL | P1 §1 承接 R131「[0x45571] 消费者」开放项：全镜像立即数等于 0x45571 恰 4 处 ldi:20（0x0816B4/0x0816D4/0x08170A/0x081A36）；写者 0x0816B8 bandh #7（0x7F 清）/0x0816D8 borh #8（0x80 置）/0x081AC6 borh #8,r10（经 0x081A36 r10，0xAF2A2 体 45 条不写 r9/r10）；消费者 A 0x8170A btsth #8+beq -> 0x81724，bit7=1 先过 0x81720 wai_flg(4,0x800,2) 后汇合 0x81732 wai_flg(9,0x200,2)；消费者 B 0x81A98 btsth #8,r10+bne -> 0x81AC8，bit7=0 走 clr_flg(4,~0x800)+sta_tsk(6,2)+wai_flg(4,0x800,2) 后 0x81AC6 自置 bit7；纯函数 256 值 clear/set 各 128 改变、A/B 互补 128/256；动态方案 B 85 s stw 0x45571 恰 2 条（BSS 0x080518 4B 0→0 + 0x0816D8 1B 0x00→0x80），纯默认仅 BSS，reglog 0x0816D8 1 次 r0=0x45571+dump 0x80，消费者 A/B 均 0 命中（0x9DC94 未返回/Task1 状态 1 未激活） |

| [r133_3f0ea_3f0eb_writers.md](r133_3f0ea_3f0eb_writers.md) | 15 PASS / 0 FAIL | P1 §1 承接 R131/132「[0x3F0EA]/[0x3F0EB] 自然写者」：全镜像 ldi:20 引用 52/44；EB 六站掩码序列 0x8134A/0x817B0/0x817B6/0x817E4/0x814BA/0x81566 复合 (v&0x83)|0x68，EA 四站 0x8257E/0x825C6/0x825E0/0x82600 方案 B 完成 0x00→0x10→0x30 握手（纯默认仅两清零）；bit2 门控 0x8155A btstl#8,[0x3F7B5] bit3 选 0x8156C borl#4 置位→0x6C / 0x81566 bandl#B 清零→0x68，0x816A8 btstl#4 把 0x68 路由 0x816BC；[0x3F7B5] 两拷贝点 0x99702/0x99782 均取 [0x3FDF6+1]=0，源块仅 BSS 无运行期写者；动态方案 B stw 0x3F0EA len2 恰 EB 六写+EA 四写、纯默认 EB 六写+EA 两清零；stw 0x3F7B5 len1 0→0 两写/一写；stw 0x3FDF6 len8 仅 BSS |

| [r134_3fdf6_stream_source.md](r134_3fdf6_stream_source.md) | 14 PASS / 0 FAIL | P1 §1 承接 R133「[0x3FDF6] 源块/[0x3F7B5].bit3 上游自然写者」：立即数 0x3FDF6 恰 6 处全 ldi:20，指针变量 [0x3FF94] 仅 2 处引用（0x8E1B0 初始化 / 0x8E83C 消费）；0x8E16E 初始化 [0x3FF90]=0x3FD60/[0x3FF94]=0x3FDF6/[0x3FF8C]=0x3FD21；唯一写者 0x8E83C 循环 0x8E858..0x8E87A 自增 [0x3FF94] 写旧指针、次数 count-1，0x8E60A 调用点 0x8E6A2 sub 得源 0x3FD60-count + 0x8E6AA call:d 0x8E83C；门控 0x8E642 ldi:20 #6,r0(4B)+0x8E646 btstl#4,[0x6]+0x8E648 beq→0x8E692，QEMU 地址 0x6 读回 0 → 0x8E692 borh#8 置 [0x3F7C9].bit7=0x80 → 0x8E694 btsth#8+0x8E696 bne→0x8E6AE 跳过拷贝块；源 0x3FD60-count 在 count E/C/A 为 0x3FD52/54/56 全在未填充源区 0x3FD50..0x3FD5F；动态方案 B stw 0x3F7C6 len4 + reglog 0x8E134 恰 2 次 r4=2/5（len/hdr E/D→C/B，两次 0x8E692 置 0x80、0x8E6BA 保持），stw 0x3FF8C len16 + reglog 0x8E648 写 0x3FD60/0x3FDF6/0x3FD21 且 PS.Z=1 两次，stw 0x3FD50 len16 仅 BSS+0x8E19C 全 0→0，stw 0x3FDF6 len12 + reglog 0x8E83C 仅 BSS 且 0 命中 |
| [r135_9dc94_return_81700_gate.md](r135_9dc94_return_81700_gate.md) | 14 PASS / 0 FAIL | P1 §1 纠正 Round 132「0x9DC94 未返回」：0x09DC94 体 [0x09DC94,0x09DF9E] 292 条唯一 ret 0x09DF9E 0 int/call（bit3=1 经 0x09DC9C ldi #0x09DF9E,r12 + 0x09DCA0 jmp r12 直达 ret），0x0816E2 ldi #0x9DC94,r12 + 0x0816E6 call:d r12 返回点 0x0816EA（全镜像 0 分支直跳）；0x09EC5E 体 317 条唯一 ret 0x09EF90 0 int/call；0x0816F4 ldi #9,r5 + 0x0816F6 ldi #0x800,r6 + 0x0816FA ldi #2,r7 + 0x0816FC ldi #210,r12 + 0x0816FE extsb + 0x081700 int #0x40 = wai_flg(9,0x800,2)（svc -46）；sys_set_flg 213 站中 r4=9 39 站、r5==0x800 恰 1 站 0x08262E（回调 slot4 0x08261C 9 条先自清 [0x3F16C] 再 set_flg；0x0AD16C 安装 slot4；分发器 command index 9→slot4）；纯函数 wai_flg ORW 65536 值 32768 可满足；动态方案 B 42 s：reglog 0x0AD11C 14 条命令 [01,02,04,18,03,11,15,2c,01,07,29,05,45,0b] 无 09、0x0816EA 1 次 r12=0x9EC5E、0x081700 1 次 r5=9/r6=0x800/r7=2/r12=0xFFFFFFD2、stw 0x3F16C len4 2 条（BSS 0→0 + 0x0AD16C 0→0x08261C）无 0x082622 自清写、0x08262E 0 命中；纯默认 35 s 0x081700 0 次负对照（纯取证未改 C/H、未新增环境变量） |
| [r136_task1_state_activation.md](r136_task1_state_activation.md) | 18 PASS / 0 FAIL | P1 §1 Task1 状态 1/0x10 六处 `sta_tsk(1,·)` 激活站点 → 5 宿主函数（`0x82334`/`0x84900`/`0x85958`/`0x86CAA`/`0x86CFE`），周期派发器 `0x80824` 槽 `[0x3F40C]` bit1/bit5 门；根因为状态 0 宿主 `0x081400` 未返回（纯默认首阻塞 `0x8157C wai_flg(9,0x400,2)`，方案 B `0x81700`）；纯默认 30 s / 方案 B 42 s 返回点 `0x81362` 均 0 次、状态 1 站点 `0x82384` 与状态 0x10 站点 `0x84EB6` 均 0 次 |
| [r137_cmd09_enqueue_705a.md](r137_cmd09_enqueue_705a.md) | 15 PASS / 0 FAIL | 核验用户附件 B 侧 cmd 0x09 发送链/ROM base（P1 §1、§2）：`D300B_ROM_BASE=0x40000` 与 `0x40492`/`0x12E6F8` 入队原语复核；`0x19EA1E` 两处入队 `0x19EAA6`（延迟槽 `r4=9`→cmd 0x09）与 `0x19EB5E`（延迟槽 `r4=0xB`→cmd 0x0B），调用者 ldi PC `0x1383A6/0x1384FC` 对应 call PC `0x1383AC/0x138502`；`0x208A22` 5 处 ldi PC `0x20F8DE/0x21D60C/0x21F5AC/0x228E8A/0x228EAE` 对应 call PC +6；`[0x9F59705A]` 附件 10 地址实为 ldi 操作数字段（指令 PC+2），真实 PC `0x12EE16/0x138230/0x1382F6/0x138642/0x21810A/0x21812E/0x2182E4/0x218374/0x218522/0x242C94`，5 处直接字节写全清 0、其余 5 处只读，`0x1FC94A` 只写相邻 `0x9F597059`、`0x242CB6` 写 `[r10]=0x9F595AAC`；方案 B 38 s 阳性对照 `0x12E6F8` 6 次（r4 无 9），`0x19EA1E/0x208A22` 均 0，stw 705A 三轮仅开机 `0x40384` 4B 零写 → 705A 非零门非 38 s 窗口阻塞；纯取证未改 C/H |
| [r138_zero_knob_stage1.md](r138_zero_knob_stage1.md) | 10 PASS / 0 FAIL | P1 §1 用户附件 stage-1「去旋钮化」两提案默认关落地：新增 `D300_A_UART3_MODE2_TX_ACK=1`（UART3 mode 2 每次 TDR 写含 `0x00` 置 ACK）与 `D300_CTR5C_SPI_GATE_NATURAL=1`（旧 `D300_CTR5C_TX_IRQ_SPI_GATE` 缺失/为空时开 SPI 门控，显式 `=0` 优先），旧旋钮与默认路径逐字节保留、`probe_r111` 静态断言不变；payload5[21] 静态链 `0x9F58D4BD` 21 处/属性表 `0x1CB28C={0x9F5B53C1,0x187DA0,0x187E96}`/`0x187E4A=0xFFFFFF3F`/ldi 操作数地址=指令 PC+2 复核；38 s 裸跑无 evtat/无旧旋钮 D0 默认 `65/27/cmd02=2`、D1 两开关 `231/216/cmd02=2`、D2 旧 GATE=0 opt-out `99/34/cmd02=2`；附件声称 `250/236/4` 未复现，如实记边界 |
| [r139_a_exit_gate_3f0ea.md](r139_a_exit_gate_3f0ea.md) | 10 PASS / 0 FAIL | P1 §1 对用户新附件 §9 纯只读取证：纠正 `btstl #8`=掩码 0x08(bit3) 非 bit7，`0xACD10 btsth #8,r9` 测 `[0x3F5D4].bit7`，`0xACD14` 才载入 `[0x3F0EA]` 且 `0xACD18` 测 bit3；零旋钮 38 s `0xACD14` 0 命中、`0xACD02` 8 次，实际走 `0xACCF2→0xACD02→0xACDAA→0xACDB8 sys_ext_tsk→0xACDBA→0xADEC8 wai_flg(0xA,0x2800,2)`，B 停 `0x12E4C8 wai_flg(3,2)`；`[0x3F5D4].bit7` 与 `[0x3F0EA].bit3` 由 0x825AE/0x825AC 在 `[0x41A66..0x41A68]` 全 0xAA 时配对置位、否则 0x825C8/0x825C6 清零；零旋钮 `[0x3F0EA]` 仅 0x8257E/0x825C6/0x825E0/0x82600 四次写、无 0x825AC/bit3/bit7 置位；38 s 计数双稳态 231/216/2 或 250/236/4，计数不能区分开关来源 |
| [r140_task1_restart_ea_bit7.md](r140_task1_restart_ea_bit7.md) | 12 PASS / 0 FAIL | P1 §1 对用户新附件 §9.4 纯只读取证：纠正 `0x82346 btstl #8`=bit3(3F7B5) / `0x8234A btstl #4`=bit2(3F0EA)，EA bit7 直接置位 3 处 `0x81AD4/0x82374/0x823A8`（更正 R139），`0x8199A` 写 3F0EB bit1/bit0 与 3F40C bit1（非 3F0EC）；零旋钮 38 s `0x8133A` 1 次（r4=0）→ `0x8157C wai_flg(9,0x400,2)` 1 次，`0x81362`/`0x8083A` 0 命中、`0x80832` 16 次、3F40C bit1 未置位 |
| [r141_task1_task6_flag4_deadlock.md](r141_task1_task6_flag4_deadlock.md) | 18 PASS / 0 FAIL | P1 §1 沿 `0x8133A` 复核用户新增 Task1/Task6 flag4 死锁：任务表 Task1 记录 `k=1 @0xFE020`（`0x80000000 @0xFE01C` 属 `k=0`）、Task6 记录 `k=6 @0xFE0AC`（`0xFE0A0` 是 `k=5 f4`）；零旋钮 10 s：Task1 过 `0x81492/0x81544/0x81590/0x815C8/0x825D6/0x8157E` 各 1 次（`0x8157E` 更正 R140 `0x8157C` 阻塞误判）后停 `0x81622 wai_flg(4,0x2000,2)`（`0x81624` 0），Task6 入口 `0xA6A30` 1 次后停 `0xA7FC6 wai_flg(4,0x780,2)`（`0xA7FC8` 0）；7 处 `set_flg(4,0x2000)` 全在 Task6 区段、9 处含 `0x780` 位写者亦全在该区段、区外唯一 `0xD9810` 仅 0x8000；`0xA6AFC` 0 命中 |

| [r142_flag4_writer_callback_semantics.md](r142_flag4_writer_callback_semantics.md) | 15 PASS / 0 FAIL | P1 §1 双固件联动勘误（承接 R141/R139，纯只读未改 C/H）：A 侧 7 处 `set_flg(4,0x2000)` 中 5 处 `0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400` 数值上在 `0xA7FC6` 之前、仅 `0xA8EB8/0xA9170` 在后（`0xA7326` 的 4 个直接调用点 `0xA7294/0xA72A2/0xA7774/0xA779A` 与 `0xA8DEC` 调用点 `0xA6DC2` 也均 `<0xA7FC6`）；9 处含 `0x780` 位 flag4 写者中 8 处位于已注册回调槽函数（`0xA92E8/0xA95F2/0xA9616→0x3F0E4`；`0xA93AE→0x3F07C`，vec0x25=`0x80DDA` 读槽间接 call；`0xA963A→0x3F020`，vec0x11=`0x809F0` 读槽间接 call），仅 `0xA8158`（`0xA8024` 本地，无大端指针/立即数引用）非槽回调；零旋钮 10 s：A `0xA7FC6=1`，回调入口 `0xA93AE/0xA92E8/0xA95F2`、本地 `0xA8024`、写者 `0xA7400/0xA8EB8` 全 0 命中；B 侧含 bit1 的 flag3 立即数 `set_flg` 仅 `0x12FE44(0x6,包装 0x12FE20)` 与 `0x12FE50(0x2,包装 0x12FE48)`，B vec0x20(`0xEFF7C=0x12FE54`) 读 `[0x9F58DA85]` 查表 `0x1BC480`（`0x12FE12/14/20/48`）：status2→set_flg(3,6)、status3→set_flg(3,2)；10 s、B `reglog-max=128`：`0x12E4C8` 返回 16 次、`0x12FE50` 命中 43 次（>旧 cap16）、`0x12FE20` 0 次 → B 非永久等待；R141/R139 报告与 R141 探针/工件已加勘误 |

| [r143_vec3e_slot3f0e4_dispatcher.md](r143_vec3e_slot3f0e4_dispatcher.md) | 11 PASS / 0 FAIL | P1 §1 双固件联动补证（承接 R142，纯只读未改 C/H）：槽 `0x3F0E4`（回调 `0xA92E8/0xA95F2/0xA9616`）唯一调用者为 A vec `0x3E` ISR `0x8129C`（`0xFFF04=0x8129C`；`0x812A6 ldi 0x3F0E0,r4` / `0x812AA ldi 0x3F0E4,r8`，`[0xB1]` btsth 门；分支 `0x812C4 ld + 0x812CC call` 调槽 `0x3F0E0`，`0x812E8 ld + 0x812F0 call` 调槽 `0x3F0E4`）；全镜像 15 处 `0x3F0E4` 立即数引用仅 `0x812AA` 后接 `ld+call`、其余 14 处均为写者；QEMU hw/fr 无 `fr_request_irq(...,0x3E)`、无 vec0x3E 宏、无 `0xB1` 模型；零旋钮 10 s：A `0x8129C/0x812F0/0x812D2/0x812CC` 全 0，同轮 B `0x12E4C8` 14 次（另一轮 16 次），阳性对照 A `0xA7FC6=1` → 缺 vec0x3E 事件源，B vec20/status3 循环仍在跑；`r22_flag4_560.md` 已补 R143 勘误 |

| [r144_vec3e_counterfactual_b1_be.md](r144_vec3e_counterfactual_b1_be.md) | 12 PASS / 0 FAIL | P1 §1 双固件联动反事实（承接 R143，纯只读 + 既有默认关诊断开关；未改 C/H）：vec `0x3E` ISR `0x8129C` 双通道门 ch0 `[0xB1]` bit6&bit4→清 bit6 调 `0x3F0E0` / ch1 bit7&bit5→清 bit7 调 `0x3F0E4`；盘点 `[0xB1]` RMW 无固件置 bit7、bit5 为 cb_SH 使能；`0xCE136` 单次合成 vec `0x3E`+`0xB0|=0x00A0`（B1 0x22→0xA2）：阴性不置 bit7 时 `0x812F0=0` 桥 spi；阳性 `0x8129C=1`→`0x812F0=1`(r0=0xA92E8)→`0xA92E8=1`→`0xA9320=1` 写槽 `0x3F0E4=0xA9616`→立即陷入 `0xA9348 lduh [0xBE]` 轮询环（cap64 饱和 64 次，桥 phase=c01 b_count=1）；基线 `0xA9348=0` 桥 spi → 下一阻塞点=`[0xBE]` 16 位输入无模型/语义，诊断反事实非自然打通 |

| [r145_be_delta_poll_exit_task6_wake.md](r145_be_delta_poll_exit_task6_wake.md) | 20 PASS / 0 FAIL | P1 §1 双固件联动反事实续（承接 R144，纯只读 + 既有默认关诊断开关；未改 C/H、不写自然 RAM）：`[0xBE]` 轮询为相对 `r4` 快照增量（`0xA9338 lduh [0xBE]->r4`，`sub r4,r0`+`and 0xFFFF`+`cmp #2`，`0xA9346 bge->0xA9356`；否则 `0xA9348..0xA9354 blt->0xA9348` 自旋）；出环 `0xA935A btstl u4=2` 掩码 0x02 测 `[0x06]` **bit1**（精确化 R144 报告“bit2”）：为 0 走 `0xA935E..0xA9386 bra:d->0xA93A8` 无 int；为 1 走 `0xA938A` 清 B1 bit5/1+清槽 `0x3F0E4=0`+`0xA93A6 set_flg(4,0x100)`；Task6 唤醒链 `0xA7FC8→0xA800A→0xA8022→0xA8F58` 改槽 `0xA95F2`、`clr_flg(4,~0x200)` 后卡 `0xA8FC6 wai_flg(4,0x200,0)`。零旋钮 A/B 双机 5 s + 默认关 `poke-on-pc=0x0A9338`/`poke-set`/`poke-max=1`：基线 `0xA9348=0` 桥 spi；仅 vec0x3E+B1 时 `0xA9348` 饱和 64、phase=c01；仅 `[0xBE]|=2` 时 `0xA9356=1` 但 `0xA938A=0`、`0xA7FC8=0`；`[0xBE]|=2`+`[0x06]|=0x02` 时 `0xA9356=1`→`0xA938A=1`→`0xA93A6=1`（r4=4/r5=0x100）→`0xA7FC8=1`（r5=4/r6=0x780/r7=2）→`0xA8FC6=1`（r5=4/r6=0x200/r7=0），`0xA8FC8`/`0xA6AFC`/`0x81624` 仍 0；边界 `[0xBE]|=1` 仍饱和 16、`0xA9356=0` → 下一阻塞点=`flag4 0x200`（需第二次 vec0x3E 触发槽 `0xA95F2/0xA9616`），诊断反事实非自然打通 |

| [r146_flag4_200_task1_unblock.md](r146_flag4_200_task1_unblock.md) | 15 PASS / 0 FAIL | P1 §1 双固件联动反事实续（承接 R145，纯只读 + 既有默认关诊断开关；未改 C/H、不写自然 RAM）：`0xA7F10` 每轮先 `clr_flg(4,0xFFFFF87F)` 清 `flag4 0x780` 位并把槽 `0x3F0E4` 重置 `0xA92E8`，再 `0xA7FC6 wai_flg(4,0x780,2)`；`0x100` 分支经 `0xA800A→0xA8022→0xA8F58` 写槽 `0xA95F2`、`clr_flg(4,~0x200)` 后卡 `0xA8FC6 wai_flg(4,0x200,0)`；槽回调 `0xA95F2` 清槽并 `0xA9612 set_flg(4,0x200)`，ISR `0x8129C` 经 B1 条件间接 call。既有默认关开关 `setflg-on-pc=0x0A7FC6`/`setflg-id=4`/`setflg-bits=0x100` + `inject-on-pc=0x0A8FC4`/`inject-on-pc-vec=0x3E`/`inject-level=0x1E`/`inject-set-addr=0xB0`/`inject-set-mask=0x00A0`（无 poke；A/B 双机零旋钮 5 s）：`set_flg(4,0x100)` 2 次、vec `0x3E` 注入/受理各 2 次、`0xA95F2` 2 次；Task6 经 `0xA6BF2→0xA6C02→0xA6C28→0xA6C50→0xA6C88→0xA6C96→0xA6CAA`，仅 `0xA6CAA` 的 `set_flg(4,0x2000)` 触发（`r4=4/r5=0x2000/r12=0xFFFFFFD0`；其余 6 处均 0）；Task1 `0x81624` 命中 1 次（`r5=4/r6=0x2000/r7=2`）越过原阻塞，基线 0 次；随后到达下一等待 `0x81654 wai_flg(9,0x1000,2)`（1 次，`r5=9/r6=0x1000/r7=2`，下一 PC `0x81656` 0 命中，桥 `phase=spi b_count=133 xfers=120`）→ 新阻塞点=`flag9 0x1000`；`flag4 0x100/0x200` 与 `flag9 0x1000` 自然事件源仍未建模，诊断反事实非自然打通 |

| [r147_flag9_1000_cmd05_g4_81700.md](r147_flag9_1000_cmd05_g4_81700.md) | 13 PASS / 0 FAIL | P1 §1 双固件联动反事实长窗续（沿用 R146 默认关诊断 G1；未改 C/H、不新增环境变量、不写自然 RAM、不伪造外设事件）：静态全镜像 `sys_set_flg(9,0x1000)` 恰两处，`0x825F8`（slot2 回调 `0x825DC`/cmd07：EA bit4、清 3F164、测 bit5）与 `0x82618`（slot3 回调 `0x825FC`/cmd05：EA bit5、清 3F168、测 bit4）；槽表 `0x3F15C` + 80×12B 命令表唯一映射 cmd07→slot2、cmd05→slot3、cmd09→slot4；唯一 `sys_set_flg(9,0x800)` 写者 `0x8262E` 位于 slot4 `0x8261C`（cmd09）。动态 5 s 对照 `0x82618=0`（b_count=29）；46 s：`0x82618=1`（r4=9/r5=0x1000/r12=0xD0/r13=0xC，`[0x3F0EA]=30 68 00 00`）→ 真实 B cmd07→cmd05 自然置 `flag9 0x1000`；`0x81656=1`（G2 返回）、`0x81682=1`（G3 flag9 0x100 自然满足）、`0x81700=1`（r5=9/r6=0x800/r7=2/r12=0xFFFFFFD2）→ 新阻塞 G4 `wai_flg(9,0x800,2)`；`0x81702=0`、唯一写者 `0x8262E=0`（46 s 无 cmd09）；诊断反事实非自然打通 |
| [r148_btick_task17_cmd09_g4_818c4.md](r148_btick_task17_cmd09_g4_818c4.md) | 24 PASS / 0 FAIL | P1 §1 双固件联动反事实续（R147 G1 + 既有默认关 `D300_CF=1`/`D300_TIMER_TICK=1`；未改 C/H、不新增 env、不写 RAM、不伪造外设事件）：B Task17 循环前 `0x137B5C call 0x139138` 帧内 `0x1391F0 sys_dly_tsk(1)` 因默认无内核 tick 永不返回（15 s 对照 `0x1391F2=0`）。补既有周期 tick（MS=2/VEC=0x18/LVL=0x08/MAX=0）后 `0x1391F2=1`、`0x137B60`≥16、`0x19EAA6` cmd09 call:d=1、`0x12E6F8` 入队 r4 序列 `[1,7,41,5,69,11,16,18,9,18,18]`；A `0x8262E`=1（r4=9/r5=0x800）置 flag9 0x800，G4 `0x81700`/`0x81702` 返回、可选门 `0x81720`=1、G5 `0x81732`=1、`0x81742` ret=1 返回 `0x81362`/`0x8136A` 调 `0x818C4`。`0x818C4` 内前置等待通过后停在**新阻塞 G6 `0x8195E wai_flg(1,0x4000,2)`**（r5=1/r6=0x4000/r7=2；`0x81960=0`），未到 `0x8136C`/`0x8199A`/`0x819DE`；全镜像 `flag1 0x4000` 直接写者 `0xADFC2`/`0xAF6B6`/`0xB6664` 动态全 0；`0x8C712`/`0x8C79C` 未到达；诊断反事实非自然打通 |
| [r149_g6_writer_gates_44c92_3f404_458f0.md](r149_g6_writer_gates_44c92_3f404_458f0.md) | 18 PASS / 0 FAIL | P1 §1 双固件联动反事实续（沿用 R147 G1 + 既有默认关 `D300_CF=1`/`D300_TIMER_TICK=1`；未改 C/H、不新增 env、不写 RAM、不伪造外设事件；只读 reglog/dumpmem）：R148 留下的 G6 `0x8195E wai_flg(1,0x4000,2)` 仍阻塞；三写者共同守卫 `[0x458D9]` 的 `btsth u4=14` 真实掩码 0xE0（bits5–7），运行期 `[0x458D9]=0x04` 放行。写者1 `0xADFC2` 状态机入口 `0xADE7E` 命中 1 次、循环体 `0xADEB6` 7 次，但 `0xADED0` 测 `[0x44C92]` bit7=0（`[0x44C92]=0x02`）经 `0xAE05E` 回环，`0xADF62/0xADF74/0xADFB4/0xADFC2` 均 0；唯一 bit7 setter `0xB81B6` 及调用点 `0xDEC6C/0xDED02` 均 0。写者2 唯一调用点 `0x8062E` 被分派门 `0x8062A`（`r10=0x3F404`，`[0x3F404]=0x00`）恒跳过（`0x8062A=16/0x80634=16/0x8062E=0`），且 `[0x45900]` 与 `[0x3F755]=0x02` 不等会在 `0xAF666` 早退。写者3 上游 `0xB57F8` 仅由写者1 后段 `0xADF30/0xAE010` 调用（0 命中），函数入口 `[0x458F0]` bit7=0 会在 `0xB6670` 早退。下一步查 `[0x44C92]` bit7、`[0x3F404]` bit7（候选 `0xAE156`）、`[0x458F0]` bit7（候选 `0xB6560`）。诊断反事实、非自然打通；未跑全量 `gate_all.sh`。 |
| [r150_mode_gate_ad74c_callback_3f0e0.md](r150_mode_gate_ad74c_callback_3f0e0.md) | 20 PASS / 0 FAIL | P1 §1 双固件联动反事实续（沿用 R147 G1 + 既有默认关 `D300_CF=1`/`D300_TIMER_TICK=1`；未改 C/H、不新增 env、不写 RAM、不伪造外设事件；只读 reglog/dumpmem）：R149 三写者门位追到共同上游 `0xAD74C` 模式选择器——动态 `r4=1` 写 `[0x458D9]=0x04` 高 3 位=0 只走 `0xAD7A0 → 0xADE7E`；`0xAEBAA` 分派器（表 `0xE6CC8`）与 handler `0xAEBC4`/`0xAEC84`/`0xAED1E`/`0xB5F2C`、`0xAE08A`/`0xAF4A6`/`0xAF4CC`、`0xDE9F0` 另一 `[0x44C92]` bit7 路径全 0 命中；`0xAF436=7`（`r4=0xAE08A`）已把回调注册到 `[0x3F0E0]=0x000AE08A`，但 ISR `0x812A6` 仅早期 2 次（早于注册）且 `[0xB1]=0x11` bit6=0，`0x812CC=0`、`0x81336=5`；转储 `[0x458D9]=0x04`、`[0x44C90..93]=0x20/0x00/0x02/0x08`、`[0x44CDE]=0x0007`、`[0x3F761]=0`；诊断反事实、非自然打通。 |

| [r151_b1_bit6_event_isr_callback.md](r151_b1_bit6_event_isr_callback.md) | 13 PASS / 0 FAIL | P1 §1 静态穷举 + 既有默认关诊断反事实（`setflg-on-pc=0x0A7FC6` flag4 `0x780` + `inject-on-pc=0x0ADEB6` vec `0x3E` + `[0xB1]` mask `0x0050`；B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`；未改 C/H、未新增 env、未写 RAM、未伪造 B 侧交互；只读 reglog/dumpmem）：`[0xB1]` bit6 在固件中无直接（35 处/50 条位/RMW）或间接（`0xB0+1` 7 处）置位者，与 ch1 bit7 对称，属外部事件锁存位；诊断合成 ch0 事件后 `0xAF436`/`0x812A6` 各 7 次、`0x812CC`→`0xAE08A`→`0xAE0B2`/`0xAE0C2`/`0xAE0F6`→`0xAF4A6`→`0xAF4CC`/`0xAF4D2` 全 7 次，转储 `[0x3F0E0]=0x000AE08A`、`[0x44C90..93]=0x30/0x08/0x81/0x04`（`[0x44C92]` bit7=1）、`[0x458F0]=0x01`/`[0x458F1]=0x08`（bit0=1）；基线 G1 仅早期 ISR 2 次、回调链全 0；G6 三写者/`0x8195E`/`0x81624` 仍 0，诊断反事实、非自然打通。 |
| [r152_evtat_task1_g6_writer1_bit7_transient.md](r152_evtat_task1_g6_writer1_bit7_transient.md) | 13 PASS / 0 FAIL | P1 §1 静态取证 + 既有默认关诊断反事实（A `setflg-on-pc=0x0A7FC6` flag4 `0x100` + `evtat-on-pc=0x0ADEB6` `evtat-set=0:4:2000,C0000000:4:800` + `inject-on-pc=0x0ADEB6` vec `0x3E` level `0x1E` + `[0xB1]` mask `0x0050`；B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`；未改 C/H、未新增 env、未写 RAM、未伪造 B 侧交互；只读 reglog/dumpmem）：两级 evtat 首次把 Task1 推到 G6 `0x8195E`（`0x81624`/`0x81654`/`0x81700`/`0x81702`/`0x81720`/`0x81732`/`0x81742`/`0x8195E` 各 1）；`0x81960`/`0x8199A`/`0x819DE`/`0x8136C` 与 G6 三写者 `0xADFC2`/`0xAF6B6`/`0xB6664`/`0xADEDA` 全 0；`0xAF3E4`=11、`0xADEB6`=14、`0xADED0`=11、`0x812A6`=12、`0xAE08A`=12、`0xAF4A6`=12；转储 `[0x44C90..93]`：`0xAE0A6` `20/00/00/08`（高 nibble=2）→ `0xAF4D4` `30/08/81/08`（高 nibble=3、`[0x44C92]` bit7=1）→ `0xADED0` `70/00/00/08`（高 nibble=7、bit7=0），证明回调 bit7 置位瞬态被 `0xAF3E4` 写 `0x70` 覆盖；仅投 `0x2000` 卡 G4b、无 evtat 卡 G1；诊断反事实、非自然打通。 |
| [r153_writer1_gate_chain_af6f0_bit7_clear.md](r153_writer1_gate_chain_af6f0_bit7_clear.md) | 12 PASS / 0 FAIL | P1 §1 静态取证 + 既有默认关诊断反事实（R152 基线 + `poke-on-pc=0xAF6F2` `poke-set=44C90:0200,44C92:C000,3F3FE:0200,3F0EA:0200` + `evtat-set=0:4:2000,0:A:4400,C0000000:4:800`；不改 C/H、不新增 env、不伪造 B 侧交互；只读 reglog/stw；明确诊断反事实、非自然打通）：纠正 R152 归因——`0xAF3E4` 只写 `[0x44C90]` 高 nibble `0x70` 并清 `[0x3F3FE]` bit1，真正清 `[0x44C92]` bit7 的是 `0xAF6F0 bandh u4=7`；`0xAF6C8` 以 `[0x458FF]`（`0xFA`）递减计数，归零后 `0xAF6E4` 测 `[0x44C91]` bit4，bit4=0 经 `0xAF6E8` 调 `0xAF3E4`/`0xAF6EA` 调 `0xAF5E2` 后清 bit7；writer1 门链 `0xADED0` bit7→`0xADEDE` `[0x3F3FE]` bit1→`0xADEE8 wai_flg(10,0x4400,2)`→`0xADEFE` `[0x44C92]` bit6→`0xADF36` `[0x44C90]` bit1→`0xADF80` `[0x3F0EA]` bit1→`0xADFBA/0xADFC2 set_flg(1,0x4000)`；28 s 28 运行（桥全 `phase=spi`，`b_count=521–564`）：STW 实测 `0xAF6F0` 清 `[0x44C92]` 80→00 12 次、`0xAF4CC` 01→81 13 次、`0xAF3E4` 写 0 次；`0xAF432` 清 `[0x3F3FE]` 02→00 12 次、`0xAF376` 00→02 13 次；全量反事实 `0xADEDA`/`0xADEE8`/`0xADF08`/`0xADF36`/`0xADF3A`/`0xADF62`/`0xADF80`/`0xADFBA`/`0xADFC2`/`0xAE082` 各 1，`0xADFC2` 首命中 `r4=1`/`r5=0x4000`/`r12=0xFFFFFFD0`；对照无 flag10 `0x4400` 卡 `0xADEE8`、缺 `[0x44C90]` bit1/`[0x3F0EA]` bit1 卡 `0xADF3A`、`0xAF434` 早恢复 `0xADEDA=0`。
| [r154_d582_vec1d_g6_writer2.md](r154_d582_vec1d_g6_writer2.md) | 13 PASS / 0 FAIL | P1 §1 附件默认关 `D300_A_D582`（A `0x580–0x58F` / vec `0x1D`）正式落地：`0x80C24` ISR/`0xAE13A`/`0xAE156` 命中、G6 writer2 `0x8062A`/`0x8062E` 首次自然进入；`setflg-on-pc=0x81720` 诊断下 Task1 越过 G4b/G5/G6 到 `0x81960` 并在 `0x8196E` 第二次调 `0x8C712`（`0x81970=0`）；writer1 `0xADEDA=16` 但 `0xADEE8`/`0xADFC2` 与 flag10 三投递点仍 0；默认关对照 25 s 零回归，staged+D582 卡 G4b；25 运行全 `phase=spi` |
| [r155_task4_fe01_flag7_2000_blocker.md](r155_task4_fe01_flag7_2000_blocker.md) | 14 PASS / 0 FAIL | P1 §1 纯取证续（沿用 R154 g4b 配置，含 `D300_A_D582=1` 与 `setflg-on-pc=0x81720` 诊断；未改 C/H、未新增 env、未 RAM poke）：`0x8C712(r4=0)` 长路径 `0x8C77C clr_flg(1,0xFFFF7FFF)` 为 AND 掩码语义，实清 flag1 `0x8000`（stw `0x45C40` 实证），随后 `0x8C788 sta_tsk(4,0xFE01)` 启动 Task4；Task4 `0x8C486` 3 次激活（r4 `0x8082/0x8085/0xFE01`），前两次到 `0x8C5EC/0x8C600 set_flg(1,0x8000)` 各 2 次，第 3 次 `0xFE01` 经 `0x0988E0`/`0x0A156C` 调度链与 helper 到 `0x8EB2C`；`0x8EB48 wai_flg(2,0x4000,3)` 通过后 `0x8EB60 clr_flg(7,0xFFFFDFFF)` 清 flag7 `0x2000`，Task4 永久停在 `0x8EB7A wai_flg(7,0x2000,2)`（`0x8EB9E=0`），flag7 `0x2000` 三静态写者 `0x8E954`/`0x8ECFE`/`0x8ED3C` 50 s g4b 全 0、非侵入 stw `0x45CA0` 无 `0x2000`；故 Task1 停 `0x8C79C wai_flg(1,0x8000,2)`（`0x81970=0`）；15 运行全 `phase=spi`，`b_count=760–766`；非自然打通 |
| [r156_d582_handoff_flag10_closure.md](r156_d582_handoff_flag10_closure.md) | 13 PASS / 0 FAIL | P1 §1 纯取证续（沿用 R154 g4b 配置，含 `D300_A_D582=1` 与 `setflg-on-pc=0x81720` 诊断；未改 C/H、未新增 env、未 poke）：纠正 R154 误标——flag10 `0x4400` 真发送点仅 `0xAF648`/`0xAF6AA`/`0xAF7B6`，`0xAEBC4`/`0xAEC84`/`0xAED1E` 为 `wai_flg(0xA,0x4400,2)` 等待者；静态确认 D582 双槽（状态 0/1 `0xAE08A`、状态 2 `0xB8066→0xB81CC→0xAF372→set_flg(0xA,0x800)`），`0xAF372` 置 `[0x3F3FE]` bit1、注册 `0xAF79C→[0x3F064]`、写 `[0x45900]=5`、置 `[0x208]` bit7 启动 DMA；70 s 动态 11 运行全 `phase=spi`/`b_count=942–950`：`0x80C24>=1`、`0xAD7A0=1`/`0xB81CC=0`、`0xAF750=1` 实际调用 `0xAF372`、`[0x3F3FE] 0→2→0` 脉冲、`0xAF648/0xAF6AA` 各 1、`0x80CBE=0`/`0xAF79C=0`、`[0x20D]&7` 始终 0（专项 90 s 仅 `0x18→0x00`）、writer1 `0xADEE8=0` 仍卡 `0xADEE2`；非自然打通 |
| [r157_dma208_vec21_completion.md](r157_dma208_vec21_completion.md) | 13 PASS / 0 FAIL | P1 §1 模型补齐（默认关 `D300_A_DMA208=1`，不改默认路径，g4b+D582 诊断）：vec `0x21` 向量表 `0xFFF78→0x080CB6` ISR，`0x80CBE` 为 `[0x3F064]` 槽分发段；`0xAF79C` 读 `[0x20D]&7==3` 经 `0xAF7B6` 发 flag10 `0x0400`；全镜像 `[0x20D]` 立即数引用仅 `0x80CD0`/`0xAF79E`，无固件写完成码 3；QEMU 原 0x000–0xFFF 为普通 RAM 且无 vec `0x21` 源。新增 `D300ADma208`（0x208–0x20F 8B 大端，0.2 ms 置 `[0x20D]|=0x0B` 请求 vec `0x21` lvl 0x10，fired 锁存、清 0x208.bit7 撤销）。70 s 10 运行（2 off+8 on）：off 2/2 零事件；on 5/8 触发 `status=0x1b`/`vec=0x21→0x00080cb6`、stw 见 `0xAF3E0 0x18→0x98`、`0xAF42C 0x041b0002→0`、`0xAF7B6` 命中 2 次（r5=0x400）；非零槽 ISR 经 bra 延迟槽跳过 `0x80CD4 bandl`；writer1 仍 `0xADEE2` 32 次/`0xADFC2=0`，bit1 窗口仅约 5.4k 步；全部 phase=spi，非自然打通 |
| [r158_flag7_2000_writer_triggers.md](r158_flag7_2000_writer_triggers.md) | 15 PASS / 0 FAIL | P1 §1 纯取证（沿用 R154 g4b 配置 + `D300_A_D582=1`，70 s，12 运行，并发 5；未改 C/H、未新增 env）：`flag7 0x2000` 三写者 `0x8E954`/`0x8ECFE`/`0x8ED3C` 均为槽回调（vec `0x12` 槽 `0x3F024` / vec `0x1E` 槽 `0x3F054` 经 `[0x595]` bit0 门控 / vec `0x23` 槽 `0x3F074`）；`0x8EC2A` 装 `[0x3F074]=0x8ED40` 后无 vec `0x23`，三写者全 0；结论与 gap3 洪泛量化见专题。 |
| [r159_flag7_2000_late_uart1_unlock.md](r159_flag7_2000_late_uart1_unlock.md) | 15 PASS / 0 FAIL | P1 §1 桥接器默认关延迟 UART1 注入口（`a_uart1_late_pairs=0`，未改 C/默认 env，g4b+D582，90 s，20 运行，并发 6）：0x8ECA8 之后再送 vec `0x23` 使 writer B `0x8ED40→0x8EC34(0x12,0x8ECCC)`→vec `0x1E`→`0x8ECCC`→`0x8ECFE set_flg(7,0x2000)` 15/15 自然命中，Task4 从 `0x8EB7A` 返回 15 次并 1 次到 `0x8C600 set_flg(1,0x8000)`（stw flag1 `0x4220→0xC220`），Task1 从 `0x8C79C` 返回并走完主函数 `0x8133A` 于 `0x813F2 int 0xEB sys_ext_tsk` 自终止（`0x8199A`/`0x819DE`/`0x81378`/`0x813D6` 各 1） |
| [r160_task6_stacd1_blocks_g4b_case2.md](r160_task6_stacd1_blocks_g4b_case2.md) | 21 PASS / 0 FAIL | P1 §1 去掉 setflg-on-pc=0x81720 的 g4b+D582（90 s，12 运行，并发 6）：Task6 早期被 0x822A2 sta_tsk(6,1) 启动（0xA6A30 r4=1）并阻塞于 0xA7FC6 wai_flg(4,0x780,2)；Task1 0x816D2 sta_tsk(6,2) 返回 E_OBJ（0x816D4 r12=0xFFFFFFC1），0xA6CB2/0xA6CC4/0xA6CDC/0xA6D16 全 0 命中；Task1 停在 0x81720 wai_flg(4,0x800,2)，stw 0x45C70 无 0x800 置位 |
| [r161_task1_boot_timer_chain_spawns_task6_stacd1.md](r161_task1_boot_timer_chain_spawns_task6_stacd1.md) | 22 PASS / 0 FAIL | P1 §1 去掉 setflg-on-pc=0x81720 配置：Task1 0x81360→0x81400→0x81744 调度 0x8225E 延迟回调链（0x8225E→0x82278→0x82298→0x822A2 sta_tsk(6,1)→0x822B6），0xA6A30 r4=1 阻塞 0xA7FC6；0x81744/0x8223A 定时分发；Task1 后期 0x816D2 sta_tsk(6,2) 返回 E_OBJ；stw 0x417EC/0x45CC0 闭环 |
| [r162_task6_all_sta_tsk_sites_and_task2_ge_handler.md](r162_task6_all_sta_tsk_sites_and_task2_ge_handler.md) | 15 PASS / 0 FAIL | P1 §1 A 侧 Task6 全部 10 个 sta_tsk(6,*) 启动点审计（90 s，20 运行，并发 6）：stacd=1 仅 0x822A2/0x8A850，stacd=2 仅 0x816D2/0x81AB2/0x8A87E；Task1 Path B 0x816D8 置 [0x45571] bit7=0x80 使 0x81A2C 后备 0x81AB2 被 btsth #8 门跳过；Task2 表项 14 "GE" handler 0x8A838（0x8A850 sta_tsk(6,1)→0x8A87E sta_tsk(6,2)）因 Task2 入口 0x89632 0 命中未调度 |
| [r163_d582_rearm_and_log_flood_evaluation.md](r163_d582_rearm_and_log_flood_evaluation.md) | 15 PASS / 0 FAIL | P2 `D300_A_D582` 重武装/日志洪泛只读评估（g4b 诊断 + `D300_A_D582=1`，10 s，11 运行 = 9 开 + 2 关对照，并发 4；未改 C/默认 env）：C 模型仅 `pending`、`timer_cb` 不调用 update/timer_mod；固件 vec `0x1D` ISR `0x080C24`→槽 `0x3F050` handler `0xAE08A` state2→`0xAF4A6` 逐事件写 `0x582/0x585=0x10` 并重装槽，`0xAF5E2` 清除块随后被重写；日志 2642–2850 条、`0x080C24` 2660 与日志 1:1、`0xAF568` 2723、`0xAF570` 2680、`0xAF600` 2691、`0xAF612` 2698、`0xAE0FE` 2678、`0xAE11E` 2649；关对照 0 日志/`0x080C24=0`/`0xAF570=4`；有限爆发由固件重武装环维持，非模型自环；诊断边界、非自然打通 |
| [r164_d582_log_quiet_observability.md](r164_d582_log_quiet_observability.md) | 8 PASS / 0 FAIL | P2 可观测性 `D300_A_D582` 日志降噪开关（默认关 `D300_A_D582_LOG_QUIET=1`，须配 `D300_A_D582=1`）：`D300AD582` 新增 `bool log_quiet`，仅 `timer_cb` 的 `FR-A-D582` `LOG_UNIMP` 被 `if (!d->log_quiet)` 包裹，触发/定时器/IRQ/寄存器语义零改动；10 s 三组对照（`D300_A_D582=1`+g4b+reglog `0x080C24` cap=8000，并发 3，全部 `phase=spi`/`error=None`）：默认日志 3118/ISR 3118、`QUIET=1` 日志 0/ISR 3180、`QUIET=0` 日志 3127/ISR 3127；仅精确值 1 生效，只抑制日志不改语义；中英文 env 文档已同步；R163 回归 15 PASS / 0 FAIL；边界：仅降噪日志、不改变 P1 结论、非自然打通 |
| [r165_task6_case1_vec25_vec11_wake_sources.md](r165_task6_case1_vec25_vec11_wake_sources.md) | 15 PASS / 0 FAIL | P1 Task6 case1 `0xA7FC6 wai_flg(4,0x780,2)` 唤醒候选只读取证（无 C/H 改动、无新增默认开关）：Task6 `0xA7F52 call 0xA81A6` 注册 vec `0x25` 槽 `[0x3F07C]=0xA93AE`（`set_flg(4,0x400)`@`0xA9444`）与 vec `0x11` 槽 `[0x3F020]=0xA9560`（无 `set_flg`）；90 s baseline 两向量与槽回调全 0，`stw` 证实槽唯一非零写者 `0xA8220`/`0xA822A`；既有默认关 `D300_TIMER2_VEC=0x25` 单次诊断反事实下 `0x80DDA→0xA93AE→0xA9444` 并唤醒 `0xA7FC8`（`r5=4/r6=0x780/r7=2`），`D300_TIMER2_VEC=0x11` 下 `0xA9560` 不置位、`0xA7FC8=0`；17 个 90 s 运行（并发 6，全部 `phase=spi`/`error=None`）；边界：定时器诊断注入非自然事件源、`0x11`/`0x25` 真实硬件源未定位、非自然打通 |
| [r166_a_vec25_source_identity.md](r166_a_vec25_source_identity.md) | 14 PASS / 0 FAIL | P1 A 侧 vec `0x25` 来源收敛只读取证（无 C/H 改动、无新增默认开关）：A 固件仅初始化 48 个 ICR（0x440..0x46F），ICR21(`0x455`, vec`0x25`)=`0x1A`（与 UART1/3 同级）；A 槽 `[0xFFF68]=0x80DDA` 与 B3000111 同号 `[0xEFF68]=0x042AD2` 不同源；`0xA93AE` 无外设 MMIO 立即数，只访问低页 `[0x560]`（全镜像 5 处 `ldi:20` 引用）与 Task6 队列 `0x4561C..0x45658`；`d300_add_dispdone` 仅接在 `d300_b_init`，A 侧 `D300_DISP_DONE_IRQ=1` 90 s 仍 0 vec25；5 个 90 s 运行（并发 5，全部 `phase=spi`/`error=None`）：baseline `0x80DDA=0`，`stw [0x560]` 仅 `0xA822E→0x80`/`0xA8234→0`，`D300_TIMER2_VEC=0x25` 注入下 `0x80DDA=1`、队列新增 3 条消费写；边界：定时器诊断注入非自然硬件源、A vec`0x25` 真实源未定位、非自然打通 |
| [r167_dim_alias38.md](r167_dim_alias38.md) | 12 PASS / 0 FAIL | FR60 DIM DICR `0x38` 默认关别名（`D300_A_DIM_ALIAS38=1`）真实 MMIO 两向回环、自然路径与反事实 | P2 §4 |
| [r168_task6_case1_exec_trace.md](r168_task6_case1_exec_trace.md) | 10 PASS / 0 FAIL | Task6 case1 `0xA6A30→0xA7FC6` 真实 TB 执行轨迹 60 条、等待点与负向反事实（P1 §1） |
| [r169_flash_sst_id_6401b.md](r169_flash_sst_id_6401b.md) | 10 PASS / 0 FAIL | SST39VF6401B 官方 Device ID `0x236D` 默认关模型（`0x90`+CFI 镜像、默认关零回归，P2 §4） |
| [r170_dma208_delay_writer1_phase.md](r170_dma208_delay_writer1_phase.md) | 11 PASS / 0 FAIL | `D300_A_DMA208_DELAY_US` 默认 200 us 旋钮证伪 writer1 相位假说；G6 自然写者 `0xAF6B6` 与 Task1 `0x81960→0x8C79C`（P1 §1） |
| [r171_icr_pending_rearb.md](r171_icr_pending_rearb.md) | 16 PASS / 0 FAIL | ICR 挂起请求重仲裁纯函数化 + 默认关 `D300_ICU_ICR_REARB_LOG=1`/`D300_ICU_ICR_REARB_SELFTEST=1`（d300-a/d300-b 5 纯函数 + 4 live 实测）；修正陈旧“无重仲裁”边界（P2 §4） |
| [r172_dim_icr_link.md](r172_dim_icr_link.md) | 26 PASS / 0 FAIL | DIM `IOS[0]`↔ICR vec `0x3F` 级别源交叉联动（默认关 `D300_A_DIM_ICR_LINK=1`/`D300_A_DIM_ICR_LINK_SELFTEST=1`，4 live 样例 + 自然固件 IOS=1/0 与关闭 LINK/缺前置反事实，P2 §4） |
| [r173_task7_flag6_80_stacd_gate.md](r173_task7_flag6_80_stacd_gate.md) | 14 PASS / 0 FAIL | P1 §1 `[0x456D7]`=`stacd & 0x0F` 四路分派与 `flag6 0x80` 自然写者链闭环：纠正旧“∉{1,2,4,0xB} 才置 0x80”反置门控；15 处 `sys_sta_tsk(7,*)` 中仅 `0x0AC9AA`（`stacd=0x24`）武装 `0x80`，60 s × 10 运行 2/2 复现 `0xAA160 set_flg(6,0x80)`→`0xA9B74 清 0`，Task1 `0x8193C`（`0x11`）只走 `0xAA17A set_flg(6,0x100)`；Task4 `0x8C562` 与 `0x8C600` 第 3 次写仍依赖 R159 延迟 UART1 注入（P1 §1） |
| [r174_flag6_1000_producer_gate.md](r174_flag6_1000_producer_gate.md) | 16 PASS / 0 FAIL | P1 §1 `flag6 0x1000` 立即数生产者与 Task4→`0xAC930`→Task7 武装门：全镜像恰 4 处 set_flg(6,0x1000)（`0x08144E`/`0x0AA1EA`/`0x0AC4EA`/`0x0AC51A`），动态自然生产者收敛为 `0x08144E`/`0x0AA1EA`；`0xAC930` 仅 Task4 两处间接调用，入口 `0xAC942 clr_flg(6,0xFFFFFF7F)` 清除 bit7=`0x80` 保留 bit12（R176 纠正）；`0xAC960 wai_flg` 分支 0 命中，实际走 `0xAC996 pol_flg`→`0xAC9AA sta_tsk(7,0x24)`（P1 §1） |
| [r175_ac930_gate_masks_writers.md](r175_ac930_gate_masks_writers.md) | 10 PASS / 0 FAIL | P1 §1 纠正 `0xAC930` 三处 `btsth` 高半字节掩码（`0x10/0x20/0x80`，非 bit1/bit2/bit8）与放行方向（`[0x3F7A1]&0x80==0` 才进 `pol_flg`）；非扰动写监视证 `[0x3FAF0/1]` 与 `[0x3F7A1]` 在底座下恒 0、非硬件锁存，`0xAC996 pol_flg`/`0xAC9AA sta_tsk(7,0x24)` 自然可达（P1 §1） |
| [r176_flag6_80_clear_rearm_pulse.md](r176_flag6_80_clear_rearm_pulse.md) | 10 PASS / 0 FAIL | P1 §1 纠正 `clr_flg` 保留掩码语义（`flg & clrptn`），`0xAC942 clr_flg(6,0xFFFFFF7F)` 清 `flag6 0x80` 保留 bit12 且为唯一清除者；全镜像 `0x80` 置位 2 处/清除 1 处，`0x1000` 置位 4 处/清除 3 处；动态证 `0xAC942`/`0xAA160` 清除→重武装脉冲顺序随调度波动，三处 `0x1000` 清除者 0 命中（P1 §1） |
| [r177_flag6_mode_word_pulse.md](r177_flag6_mode_word_pulse.md) | 8 PASS / 0 FAIL | P1 §1 用 RealOS flag6 控制块模式字 `0x45C90` 单运行非扰动 stw + reglog 闭合脉冲时序：内核写点 `0xFED42`(OR 置位)/`0xFEDD6`(clr_flg 保留掩码)/`0xFEE48`&`0xFEEA4`(TA_CLR 整体清零)，bit7 置位 `0x200→0x280` 晚于全部清零写且长窗无清除；补充 R176「唯一清除者」口径（P1 §1） |
| [r178_flag6_80_vs_flag7_2000_task4_gate.md](r178_flag6_80_vs_flag7_2000_task4_gate.md) | 9 PASS / 0 FAIL | P1 §1 `stw 0x45C90 len=0x28` 单运行覆盖 flag6/7/8 模式字：纯底座 `flag6 0x80` 长窗为 1 而 `flag7 0x2000` 全窗 0，`0x8EB7A` 阻塞、`0x8C562` 0 命中；R159 注入下 `flag7 0x2000` 8 次连带 `flag6 0x80` 重武装与 `0x8C562` 8 次 → 第一自然阻塞收敛为安装后 UART1 RX 后续字节自然源（P1 §1） |
| [r180_b_vec18_icr08_source_audit.md](r180_b_vec18_icr08_source_audit.md) | 9 PASS / 0 FAIL | P1 §1 B 侧 vec `0x18`/ICR08 自然源审计：全镜像 `[0x448]=0x12` 唯一写者 `0x040456`，ISR 含写 `[0x4E]=0x1A` 应答（R185 勘误）并调软件 tick `0x040A44`；QEMU B 模型原仅默认关 `D300_TIMER_TICK` 合成，缺口属模型缺口（R185 已补 `D300_B_TICK48` 默认关窗口模型；真机身份/频率 KI#191 仍 OPEN）（P1 §1） |
| [`r181_flag6_80_same_run_rearm.md`](r181_flag6_80_same_run_rearm.md) | 11 PASS / 0 FAIL | P1 §1 新增默认关 `fr-cpu.reglog-on-pc2` 双 PC 同运行采样：4/4 运行 `0xAC942` 先于 `0xAA160`（Δ 0.13–1.07M 步），内核 `0xFEDD6/0xFEEA4` 保留掩码清位与 `0xFED42 0x200→0x280→0x1280` 重武装写序列与 R177/R178 互证；反事实仅单 PC 时 `0xAA160` 0 命中，默认关 5 s 零输出（P1 §1） |
| [r182_a_560_bit3_vec25_gate.md](r182_a_560_bit3_vec25_gate.md) | 8 PASS / 0 FAIL | P1 §1 `[0x560]` 位语义与 vec `0x25` 门收窄：全镜像 `#0x560` 仅 5 处引用，`0xA93AE` 先清 bit4 再以 `btstl #8`(mask `0x08`=bit3) 为门才置 bit7 与 `flag4 0x400`；三处直接写无 bit3/bit4 置位，动态仅开机 `0xA822E` 写 `0x80`、vec25 0 命中 → 缺口收敛为外部/硬件置位源（P1 §1） |
| [r183_writer1_flag10_4400_or_wait.md](r183_writer1_flag10_4400_or_wait.md) | 9 PASS / 0 FAIL | P1 §1 纠正 R153「三个 flag10 `0x4400` 投递分支」误判：全镜像 5 处并列 `wai_flg(10,0x4400,2)` 等待者，RealOS `mode=2` 为 OR 等待；双 PC 采样 + `0x45CD0` stw 证 `0xAF648 0x4000` 3/3 自然满足（~97M 步）、`0xAF7B6 0x0400` 为清零后互斥第二窗，从无两 bit 共现，writer1 缺口收敛至 `[0x44C92]` bit7 / `[0x3F3FE]` bit1（P1 §1） |
| [r184_writer1_gate_bit1_44c90_audit.md](r184_writer1_gate_bit1_44c90_audit.md) | 14 PASS / 0 FAIL | P1 §1 writer1 三门并行审计（新增默认关 `fr-cpu.reglog-on-pc3`）：`[0x44C90]` bit1 无置位写者恒 0、`[0x3F3FE]` bit1 setter `0xAF376`/`0xAF76A` 本次 3/3 未触发使 `0xADEDE` 门失败、`0xADEE8` 全 0；writer1 自然阻塞分两层（`0xADEDE` 前门 + `0xADF36` 下游门）（P1 §1） |
| [r185_b_tick48_vec18_model.md](r185_b_tick48_vec18_model.md) | 9 PASS / 0 FAIL | P1 §1 B 侧低页 `0x48..0x4F` 默认关周期事件源模型 `D300_B_TICK48`（固件写 `0x1B` 武装、ISR `0x1A` 应答不拆周期、写 `0` 停表、带复位）；勘误 R180 MMIO 应答与既有 `dev_tick18`/`tick-every` 遗漏；不开 `D300_TIMER_TICK`/`D300_CF` 即驱动 ISR/64 位 tick 计数/`cmd09`（周期为模型参数，KI#191 仍 OPEN，P1 §1） |
| [code_review_r185_all.md](code_review_r185_all.md) | 审查报告（0 FAIL 基线保持） | Round 185 全代码静态与针对性审查：494 `.py` 编译 0 失败、130/130 `.sh` `bash -n`、C 危险函数 0 命中、`-Werror` 构建、`probe_reset_devices.py` 26/26 PASS；修复 `audit_boundaries.py` 跨盘 `--json` 崩溃、补登 `D300_GDB_TIMEOUT`/GATE 旋钮文档、加固 `GATE_CACHE`（`emu/*.py` 哈希+原子写入）等 |
| [r186_gate_opt_bundle_selective_adoption.md](r186_gate_opt_bundle_selective_adoption.md) | 定向 5/5 + 6/6 + 5/5 + 8/8 | 对 `d300_gate_opt_bundle_a0d5531.zip`（R174 基线）逐项比对后选择性合入 5 项闸门优化（多上下文真实屏幕入并行池、OUTER_JOBS 折算、wait -n、GATE_DIFF_FILTER 回退、LPT_ORDER 补固件升级负路径），拒绝与后续决策冲突的 3 项回退（run_guard、fw_full flock、GATE_BASE_HASH 缩窄）；BASELINE 5/5、PARITY 缓存回放 6/6 CACHED PASS，未跑全量 gate |
| [r188_uart1_natural_source_closure.md](r188_uart1_natural_source_closure.md) | 10 PASS / 0 FAIL | P1 §1 安装后 UART1 RX 自然源只读取证：`serve_u1()` 固定 7 对 `55 57`（14 B）且从不 `recv()`；A UART1 `D300_A_UART_TX_LOG=1` 60 s × 2 TDR 写 0 笔，排除 A 自发 TX 闭环；`vec 0x23` ISR 7 次全早于 `0x8EC2A` 安装（+475.5M/+489.0M 步），缺口收敛为外部 UART1 对端设备安装后新 RX 字节自然源（非自然打通） |
| [r189_a_vec25_560_bit3_contract.md](r189_a_vec25_560_bit3_contract.md) | 10 PASS / 0 FAIL | P1 §1 A 侧 vec `0x25`/`[0x560]` bit3 硬件源契约与现有器件覆盖审计：`0x0FFF68=0x080DDA`→槽 `0x3F07C`→`0xA93AE` 以 `[0x560]&0x08` 为门；ICR `0x455=0x17`，唯一 vec `0x25` 请求者 `dispdone` 仅接 B CPU，A 低页 8 个 MMIO 窗口不覆盖 `0x560`（普通 RAM）；动态仅开机写 `0x80`、0 笔 bit3、vec `0x25` ISR 0 命中；契约=A-RAM `[0x560]|=0x08` + A-vec `0x25`(lvl `0x17`)（非自然打通） |
| [r190_uart_wave_timing.md](r190_uart_wave_timing.md) | 27 PASS / 0 FAIL | P2 §4 FR80 UART1 自主逐位 TX 虚拟时钟定时引擎（默认关 `D300_A_UART_WAVE_TIMING=1`，需 BGR timing）：按 `bit_ns=round(1e9/bps)` 合并连续电平段并由独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)` 在段边界推进（`PLAN/SEG/END` 含停止位时长与 `due/now`）；8 条样例自检、16 MHz 自然 UART1 TDR 2/2 帧完成 0 失配、8 MHz `bit_ns=2000` 2× 反事实、默认关 `WAVE-STATE=9` 但 0 条定时日志 |
| [r191_writer1_3f3fe_bit1_pulse_window.md](r191_writer1_3f3fe_bit1_pulse_window.md) | 11 PASS / 0 FAIL | P1 §1 writer1 前门 `[0x3F3FE]` bit1 脉冲与检查点时序窗口收敛（裁决 R153/R184）：全镜像 11 处引用、2 处 bit1 置位点 `0xAF376`/`0xAF76A`、`0x9C958`/`0x9C992` 仅切换 bit2 保留 bit1；60 s×3 g4b 底座 1/3 自然出现 `0xAF376 0→2`→`0xAF432 2→0` 脉冲，8,094 次 `0xADEDA` 检查点 bit1 全 0 且 3/3 `0xAF648 flag10 0x4000` 早于脉冲；R153 13 次脉冲为强诊断底座产物（`0xADED0` 0 命中）；前门阻塞性质修正为稀疏脉冲与检查窗错开（非自然打通） |
| [r192_41a66_aa_handshake_branch.md](r192_41a66_aa_handshake_branch.md) | 8 PASS / 0 FAIL | P1 §1 `[0x41A66..68]` 0xAA 握手三字节与 slot1 双分支动态核验：全镜像 4 处引用全为读取/转存、0 处直接写 0xAA；60 s×2 + 5 s 对照证三字节自然写 `0x31 0x31 0x31`（ASCII '1'），随后 +243 步 `0x82572`、+23 步 `0x825C6` 全走假支（flag9 0x4000），真支 `0x825AC`（flag9 0x2000）0 命中；**勘误（R194）：`0x31×3` 是 B 真实 C01 版本载荷 `"111"`（Ver.1.11），假支属预期行为、非 P1 阻塞；原外部 0xAA AA AA 归因作废** |
| [r193_6_bit2_3f7c9_gate.md](r193_6_bit2_3f7c9_gate.md) | 8 PASS / 0 FAIL | P1 §1 `[0x6]` bit2 / `[0x3F7C9]` bit7 双门与 `[0x3FDF6]` 源块拷贝可达性：全镜像 `ldi:20 #0x6` 25 处中 24 处只读 `btst*`、1 处纯函数参数、0 处置 bit2；动态 `[0x6]` 仅 `0x0`/`0x2`、门求值 3/3/2 次、拷贝块 0 命中；`[0x6].bit2` 归入外部/硬件写入位（非自然打通） |
| [r194_82e2a_flag9_100_exits.md](r194_82e2a_flag9_100_exits.md) | 7 PASS / 0 FAIL | P1 §1 `0x82E2A` 三出口与 `flag9 0x100` 自然写者闭合：全镜像 10 处写者，`0x82F1A bra cc=0` 使 `0x82F1C..0x82F26` 成死码；动态自然链走中间出口 `0x82F08→0x82F12`（+662/+216/+216 步）、早退 `0x82E46` 0 命中、`[0x455EE]` 402 笔功能写；并登记 R192 勘误（非自然打通） |
| [r195_uart1_rx_callback_protocol.md](r195_uart1_rx_callback_protocol.md) | 7 PASS / 0 FAIL | P1 §1 `0x8ED40` 回调协议定性与 R188/R191/R189 补充核验：无字节状态机/不读 RDR，`0x55 0x57` 仅诊断触发字节；追加同一对即走完 `0x080D8A→0x8ED40→0x8ECFE→flag7 0x2000`；`#0x44C90` 33 处引用审计、`0x560..0x567` 修正为字节级串行主控外设窗口（非自然打通） |
| [r196_ki191_reload_timer_ch0_identity.md](r196_ki191_reload_timer_ch0_identity.md) | 静态定性 | KI#191：B 侧 `0x48/0x4E` 锁定为 FR 16-bit Reload Timer ch.0（TMRLR0=`0x80E8`/33000、TMCSR0 `0x1B`/`0x1A`/`0x00` 与 vec 0x18、ICR08 `0x448=0x12` 吻合）；真机输入时钟/周期仍须实测，保持 `D300_B_TICK48` 默认关 + 显式 `_PERIOD_US=5000` |
| [r197_writer1_btick48_pulse_window.md](r197_writer1_btick48_pulse_window.md) | 7 PASS / 0 FAIL | P1 §1 `D300_B_TICK48=1`（无合成 tick）下 90 s × 2 + legacy 90 s × 2 对照：11,413 次 `0xADEDA` 检查点与 `[0x3F3FE].bit1=1` 脉冲窗重合 0，B 侧节拍未使 `0xAF376` 脉冲前移对齐（非自然打通） |
| [r198_writer1_44c92_bit7_gate_closure.md](r198_writer1_44c92_bit7_gate_closure.md) | 12 PASS / 0 FAIL | P1 §1 writer1 外门 `[0x44C92].bit7` 全镜像闭包（2 置位 `AF4CC/B81BA`、6 清零含活跃 `AE55C`、5 处 `btsth #8` 与 R183 五等待者 1:1）；90 s `D300_B_TICK48=1` 下 2,750/2,750 次 `0xADEDA` 检查点 bit7=1 自然满足、活跃写者 `0xAF4CC`/`0xAE55C`，与 R197 交叉互证 bit1 错开（非自然打通） |
