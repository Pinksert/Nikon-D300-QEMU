# 进展日志（Round 171 起）

> 当前活跃逐轮进展日志。Round 2–170 的完整原文（含原始目录与锚点）已归档至 [`archive/progress-log-r27-r170.md`](archive/progress-log-r27-r170.md)；当前状态与入口见根目录 [`README.md`](../README.md)，未决问题以 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) 为准。

> **维护约定**：按 [`KNOWN_ISSUES.md`](../KNOWN_ISSUES.md) §六与 [`docs/README.md`](README.md) 每轮整理；本文件只保留最近轮次，累计数十轮后把旧段逐字迁往 `docs/archive/` 并在头部留指针。

## Round 171（2026-12-30，P2 §4）ICR 挂起请求重仲裁纯函数化、默认关日志/实机自检与陈旧边界修正

- **选点**：`KNOWN_ISSUES.md` §4「FCR/FSR/BSM/ICR 剩余边界」仍保留陈旧表述“ICR 改写时不对已挂起请求重仲裁”；R89 后 `d300_icr_write()` 实际已对挂起请求更新级别并 `fr_irq_recheck()`，本轮补齐独立可复现核验与默认关可观测性。
- **代码改动**：`qemu-fr/hw/fr/d300_icr.c` 新增纯函数 `d300_icr_rearb_action(bool pending, uint8_t stored)`（`NONE`/`UPDATE`/`CANCEL`）并替换写路径旧 `lvl==31` 无条件 `fr_cancel_irq`；新增 `rearb_updates`/`rearb_cancels` 计数与默认关 `D300_ICU_ICR_REARB_LOG=1`（`FR-ICU: REARB ...`）、`D300_ICU_ICR_REARB_SELFTEST=1`（5 条纯函数矩阵 + CPU 绑定后经真实 `d300_icr_write` 的 4 条 live 样例，保存/恢复 `regs[0x08]`、`irq_pend[0x18]`、`irq_lvl[0x18]`、`irq_pending`、`interrupt_request`、`exit_request`、`neg.icount_decr.u32` 与计数）；两个开关均须配 `D300_ICR=1` + `D300_ICU_ICR_LEVELS=1`，默认路径零改动。中英文 `device-env-vars` 同步。
- **探针/产物**：`qemu-fr/tools/probe_r171_icr_pending_rearb.py` **16 PASS / 0 FAIL**（静态 6 + 动态 9 + 汇总 1），工件 `results/analysis/artifacts/r171_icr_pending_rearb/r171_icr_pending_rearb.json`，报告 `results/analysis/r171_icr_pending_rearb.md`。
- **动态**：`d300-a`/`d300-b` 均重放 5 条 `FR-ICU-REARB-TEST` 与 4 条 `FR-ICU-REARB-LIVE` 全 PASS；`FR-ICU: REARB` 首三条 `update→cancel→update` 且 `pending=1`，ICR08 写前四项 `1a,1f,17,0f`；live 自检后启动仍正常写 ICR ≥10 条且 0 FAIL；关闭 `D300_ICU_ICR_LEVELS` 反事实 0 条 REARB；仅 `LEVELS+LOG` 0 条自检；默认全关 0 条 `FR-ICR`/`FR-ICU-REARB`；既有 R75 自检 10/10 PASS 且 0 REARB。
- **结论/边界**：删除 `KNOWN_ISSUES.md` §4 “ICR 改写时不对已挂起请求重仲裁”陈旧边界；`IOS[0]` 真机源、多中断源同周期竞争与硅级验证仍开放；live 自检仅显式诊断 env 下受控并恢复，不伪造客户机自然事件；未跑全量 `gate_all.sh`。
- **快速验证**：`bash qemu-fr/tools/wsl_build.sh`（ninja `-Werror`）构建 PASS；`d300_ab_bridge.py --spi-selftest` 30/30；`--spi-duplex` PASS；`probe_acpu_uarts` 7/7；`probe_r75_icu_levels` 21/21；`probe_r171_icr_pending_rearb` 16/16；`probe_r167_dim_alias38` 12/12；`audit_assertions` PASS（工具实测 336 探针文件 / 335 已提交 / 77 WARN）；`audit_boundaries` env_total=641/device_vars=269/undocumented=105（device=32/tooling=73）；文档相对链接 0 broken；`check_upload_rules.py --mode normal/head` PASS。


## Round 172（2026-12-30，P2 §4）DIM `IOS[0]`↔ICR vec `0x3F` 级别源交叉联动（默认关）

- **选点**：`KNOWN_ISSUES.md` §4「FCR/FSR/BSM/ICR 剩余边界」与「Delayed Interrupt Module（DICR/DLYI）」均保留“未与 DIM `IOS[0]` 级别源交叉联动”；Round 74 DIM 已按 AN205265 §2.2–2.3 实现 IOS[0] 选择 ICR23/ICR47，但 Round 75 ICR 的 vec `0x3F` 动态级别回调固定读 ICR47，IOS[0]=0 且 ICR23 与 ICR47 不同（尤其 ICR23=0x1F 禁用）时错配。
- **代码改动**：`qemu-fr/hw/fr/d300_icr.h/.c` 新增默认关回调 API `d300_icr_set_dim_link(D300IcrDimLevelFn, void*)`，仅在 `D300_ICR=1`+`D300_ICU_ICR_LEVELS=1` 时注册；`d300_icr_level_for_vec()` 对 vec `0x3F` 且回调非空返回 DIM 选择级别，其它向量仍走 `ICRnn=vec 16+nn`，默认关闭时零改动。`qemu-fr/hw/fr/d300_dim.c` 新增纯函数 `d300_dim_vec_level()`、默认关 `D300_A_DIM_ICR_LINK=1`（缺前置打印 unavailable）与 `D300_A_DIM_ICR_LINK_SELFTEST=1`，经真实 `d300_dim_dicr_write→fr_request_irq→ICR hook` 重放 4 条样例（ICR23=23/ICR47=30/ICR23 禁用/0x0F 钳位16），保存/恢复 DIM 字段/计数与 CPU+IRQ 状态。中英文 `device-env-vars` 同步。
- **探针/产物**：`qemu-fr/tools/probe_r172_dim_icr_link.py` **26 PASS / 0 FAIL**（静态 10 + 动态 16），工件 `results/analysis/artifacts/r172_dim_icr_link/r172_dim_icr_link.json`，报告 `results/analysis/r172_dim_icr_link.md`。
- **动态**：`d300-a` live 自检 4 条全 PASS 且 `FR-ICU vec=0x3f icr=23/30/16 enabled`；自然固件 IOS=1+LINK 以 ICR47=0x1E level=30 raise/clear；反事实 IOS=0+LINK ICR23=0x1F 使 DICR disabled 且 0 条 vec `0x3F` FR-ICU；关闭 LINK 的 IOS=1 仍旧路径 level 30 且 0 条 LINK/LINK-TEST；缺前置打印 unavailable 且不跑自检；默认全关 0 条 FR-DIM/FR-ICU/LINK。
- **结论/边界**：闭合 DIM `IOS[0]` 与 ICR vec `0x3F` 的模型交叉联动；`IOS[0]` 真机置位来源、多中断源同周期竞争/仲裁与硅级测定仍开放；live 自检为显式诊断环境变量下的受控启动前测试并恢复状态，不伪造客户机自然事件；未跑全量 `gate_all.sh`。
- **快速验证**：`bash qemu-fr/tools/wsl_build.sh`（ninja `-Werror`）构建 PASS；`d300_ab_bridge.py --spi-selftest` 30/30；`--spi-duplex` PASS；`probe_acpu_uarts` 7/7；`probe_r74_dim` 23/23；`probe_r75_icu_levels` 21/21；`probe_r167_dim_alias38` 12/12；`probe_r171_icr_pending_rearb` 16/16；`probe_r172_dim_icr_link` 26/26；`audit_assertions` PASS（工具实测 338 探针文件 / 336 已提交 / 76 WARN）；`audit_boundaries` env_total=643/device_vars=272/undocumented=105（device=33/tooling=72）；文档相对链接 0 broken；`check_upload_rules.py --mode normal/head` PASS。


## Round 173（2026-12-30，P1 §1）Task7 `[0x456D7]`=`stacd & 0x0F` 四路分派与 `flag6 0x80` 自然写者链闭环

- **选点**：`KNOWN_ISSUES.md` §一.1 断点总览 R170 后第一自然缺口 `0x8C79C wai_flg(1,0x8000,2)` ← `0x8C600` ← Task4 `0x8C562 wai_flg(6,0x80,2)`；旧条目把 `[0x456D7]` 的分派方向写反，需静态全镜像解码 + 定向动态复核。
- **静态取证（`emu/fr_emu.py` 全镜像 233,072 条指令）**：`[0x456D7]` 恰 22 处 `ldi:20` 引用、仅 2 处直接写（`0xA9A8A` Task7 入口写 `stacd & 0x0F`，`0xA9B74` 退出清 0）；`0xAA140..0xAA160` / `0xAC454..0xAC476` 为四路 `beq` 分派 `4→set_flg(6,0x80)`、`0xB→0x40`、`1→0x100`、`2→0x20`，全不等 `bra` 旁路（推翻旧“∉{1,2,4,0xB} 才置 0x80”）；15 处 `sys_sta_tsk(7,*)`（13 立即数 + 2 计算 `0x40+r6`）中仅 `0x0AC9AA` 的 `stacd=0x24`（`&0xF=4`）武装 `0x80`，上游 `0xAC996 pol_flg(6,0x1000,3)` 返回 `r4==0` 门控；Task1 `0x8193C`/`0x81FBC`/`0x820A2` 的 `0x11` 得 `1` 走 `0x100`。
- **探针/产物**：`qemu-fr/tools/probe_r173_task7_flag6_80_stacd_gate.py` **14 PASS / 0 FAIL**（静态 6 + 动态 7 + 汇总 1），工件 `results/analysis/artifacts/r173_task7_flag6_80_stacd_gate/r173_task7_flag6_80_stacd_gate.json`，报告 `results/analysis/r173_task7_flag6_80_stacd_gate.md`。
- **动态（R170 底座 60 s × 10，并发 4，全 `phase=spi`/`error=None`，`b_count=852–860`）**：2/2 复现 `0x0AC9AA sta_tsk(7,0x24)`→`0xA9A8A` 写 `[0x456D7] 0→4`→`0xAA160 set_flg(6,0x80)`（`r0=4/r4=6/r5=0x80`）→`0xA9B74 清 4→0`（均 +194 步）；`0x8193C sta_tsk(7,0x11)` 后 +377 步写 `0→1` 并触发 `0xAA17A set_flg(6,0x100)`；Task4 `0x8C562 wai_flg(6,0x80,2)` 在 R159 延迟 UART1 注入下命中 8 次（无注入 0），`0x8C600 set_flg(1,0x8000)` 延迟注入 3 次（无注入开机 2 次），`0x8C79C` 命中 1 次。
- **结论/边界**：修正 `KNOWN_ISSUES.md` §一.1 断点总览与 Task7 条目门控方向；`flag6 0x80` 自然写者已闭环，剩余缺口为 `0x0AC9AA` 上游 `pol_flg` 返回 0 条件、`flag6 0x80` 在 ~3.16e9→~2.94e10 步长窗的持久性/再武装、`flag7 0x2000` 自然硬件源（当前仅 R159 延迟 UART1 注入可达）；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（339 探针文件 / 336 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 174（2026-12-30，P1 §1）：`flag6 0x1000` 立即数生产者与 Task4→`0xAC930`→Task7 武装门

- **选点**：承接 R173 遗留 `0x0AC9AA sta_tsk(7,0x24)` 上游 `0xAC996 pol_flg(6,0x1000,3)` 返回 `r4==0` 条件与 `flag6 0x1000` 生产链。
- **静态取证（`emu/fr_emu.py` 全镜像 233,072 条指令）**：全镜像 `set_flg(6,0x1000)`（svc `-48`，r4=6/r5=0x1000）立即数写者恰 4 处 `0x08144E`（Task1 宿主 `0x081404`）、`0x0AA1EA`（`0x0A9D6A`）、`0x0AC4EA`/`0x0AC51A`（`0x0AC2E2`）；34 处 svc `-48` flgid=6 站点中仅此 4 处 `pattern & 0x1000`。`0xAC930..0xAC9B4` 无直接 `call`，仅 Task4 两处 `ldi:20 #0xAC930,r12`+`call r12`（`0x8C500/0x8C504` 在 `0x8C562` 等待前、`0x8C586/0x8C58A` 在等待后），均门于 `btstl #4`；入口 `0xAC942 clr_flg(6,0xFFFFFF7F)` 唯一清除 bit7=`0x80` 且保留 bit12（R176 纠正），按 `[0x3FF5F]==0x32` 走 `0xAC960 wai_flg(6,0x1000,3)`，否则经 `[0x3FAF1].bit1`/`[0x3FAF0].bit2`/`[0x3F7A1].bit8` 汇入 `0xAC996 pol_flg(6,0x1000,3)`→`0xAC99E cmp #0,r4`→`0xAC9A0 bne:d`→`0xAC9A2/0xAC9AA sta_tsk(7,0x24)`。
- **探针/产物**：`qemu-fr/tools/probe_r174_flag6_1000_producer_gate.py` **16 PASS / 0 FAIL**（静态 7 + 动态 8 + 汇总 1），工件 `results/analysis/artifacts/r174_flag6_1000_producer_gate/r174_flag6_1000_producer_gate.json`，报告 [`r174_flag6_1000_producer_gate.md`](../results/analysis/r174_flag6_1000_producer_gate.md)。
- **动态（R173 底座 60 s × 9，并发 4，全 `phase=spi`/`error=None`，`b_count=852–860`）**：自然生产者 `0x08144E` 开机 41,854 步命中 1 次（`r4=6/r5=0x1000/r12=-48`）、`0x0AA1EA` ~3.191e9 步命中 2 次（`[0x3F40C]=0x28`）；`0x0AC4EA`/`0x0AC51A` 与 `[0x3FF5F]==0x32` 的 `0xAC960 wai_flg` 分支均 0 命中（实测 `[0x3FF5F]=0x02≠0x32`）；`0x8C500`（step 3,039,202,028）、`0xAC942`（step 3,021,087,839）、`0xAC996`（step 3,030,702,735）、`0xAC9AA`（`r4=7/r5=0x24`）全自然命中。
- **结论/边界**：`flag6 0x1000` 自然置位源收敛为 `0x08144E`/`0x0AA1EA`；Task4 两次调 `0xAC930` 清除 bit7=`0x80` 并保留 bit12（R176 纠正：会清除 R173 已置的 `flag6 0x80`）后再武装 Task7。仍开放 `flag6 0x80` 长窗持久性/再武装、`[0x3FAF1]/[0x3FAF0]/[0x3F7A1]` 三门字节自然源（R175 已证恒 0、非硬件锁存）、`flag7 0x2000` 自然硬件源；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（340 探针文件 / 337 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 175（2026-12-30，P1 §1）：`0xAC930` 门控掩码纠正与 `[0x3FAF0/1]`/`[0x3F7A0/1]` 写者取证

- **选点**：承接 R174 留下的 `[0x3FAF1].bit1`/`[0x3FAF0].bit2`/`[0x3F7A1].bit8` 门字节自然源，核对 QEMU 翻译器语义并以非扰动写监视追踪实际写入。
- **静态取证**：QEMU `trans_btsth` 用 `(u4<<4)&0xFF` 掩码、`fr_bit_test` 只读置 Z 不改内存 → 三处实为 `[0x3FAF1]&0x10`、`[0x3FAF0]&0x20`、`[0x3F7A1]&0x80`（纠正 R174 位号解读）；分支方向：`0xAC970 beq→0xAC97A`（0x10==0 旁路）、`0xAC978 bne→0xAC982`（0x20!=0 不放行）、`0xAC980 beq→0xAC986`（0x80==0 进入 `pol_flg`）、`0xAC982 brad` 按 QEMU `pc+4` 基准跳 `0xAC9A0`（只读 Oracle `pc+2` 得 `0xAC99E`，记 INFO）。固件 RMW 写者候选 `[0x3F7A1]` 邻域 `0x09BA34..0x09BA9E`、`[0x3F7A0]` `0x091A60`/`0x09B4DA`/`0x09B758`、`[0x3FAF0]` `0x0907A2`；`0x08E2B4/B8/BE` 对 `[0x3F7A1]` 测 0x80 且仅 OR 0x08。
- **探针/产物**：`qemu-fr/tools/probe_r175_ac930_gate_masks_writers.py` **10 PASS / 0 FAIL**（静态 3 + 动态 6 + 汇总 1），工件 `results/analysis/artifacts/r175_ac930_gate_masks_writers/r175_ac930_gate_masks_writers.json`，报告 [`r175_ac930_gate_masks_writers.md`](../results/analysis/r175_ac930_gate_masks_writers.md)。
- **动态（R174 底座 60 s × 4，并发 4，全 `phase=spi`/`error=None`，`b_count=854–905`）**：`[0x3FAF0..0x3FAF1]` 仅开机 13,222 步 `0x80518` 写 `0→0`、恒 `0x00`；`[0x3F7A1]` 仅 `0x09BA34/3A/40/46/9A/9E` 写 `0→0`、恒 `0x00`；邻字节 `[0x3F7A0]` 由 `0x091A60`→`0x09B4DA`→`0x09B758` 写 `0→0x20→0xA0→0xA4`；`0xAC996`（step 3,121,989,118）与 `0xAC9AA`（step 3,136,227,309 / 3,322,020,349）、`0x8C500`（step 3,193,382,740）均自然命中。
- **结论/边界**：三处门字节在底座下恒 0、非外部硬件事件锁存阻塞，`pol_flg` 分支自然可达；已同步纠正 `KNOWN_ISSUES.md` 与 `r174_flag6_1000_producer_gate.md` 的门控表述。仍开放 `flag6 0x80` 长窗持久性/再武装（R176 纠正 `clr_flg` 为保留掩码后收敛为清除/重武装脉冲窗口）、`flag7 0x2000` 自然硬件源、`[0x3F7A0]` 活动写上游语义；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（341 探针文件 / 338 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 176（2026-12-30，P1 §1）：`clr_flg` 保留掩码语义纠正与 `flag6 0x80` 清除/重武装脉冲

- **选点**：承接 R173–R175 的 `flag6 0x80` 持久性缺口，核对 QEMU `d300_itron_flg.c` 的 `clr_flg` 语义并统计全镜像 `flag6` 位 0x80/0x1000 的置位与清除站点。
- **静态取证**：`d300_itron_flg_clr` 为 `flg & clrptn`（保留掩码，1 保留/0 清除），`d300_itron_flg_set` 为 `flg | setptn`；纠正 R174/R175 与 `KNOWN_ISSUES.md` 此前“`0xAC942` 清 bit12 保留 bit7”的反向表述——`0xAC942 clr_flg(6,0xFFFFFF7F)` **清除 `flag6 0x80`（bit7）、保留 bit12=`0x1000`**，且为全镜像 `clr_flg` 服务中唯一 `0x80` 清除点（R177 补充 TA_CLR 整体清零路径）。全镜像 `0x80` 置位 2 处（`0xAA160`/`0xAC476`）/清除 1 处（`0xAC942`）；`0x1000` 置位 4 处（R174）/清除 3 处（`0x088962`/`0x08A8B6` mask `0xDF`、`0x0AB1F2` mask `0xFE`）。
- **探针/产物**：`qemu-fr/tools/probe_r176_flag6_80_clear_rearm_pulse.py` **10 PASS / 0 FAIL**（静态 4 + 动态 5 + 汇总 1），工件 `results/analysis/artifacts/r176_flag6_80_clear_rearm_pulse/r176_flag6_80_clear_rearm_pulse.json`，报告 [`r176_flag6_80_clear_rearm_pulse.md`](../results/analysis/r176_flag6_80_clear_rearm_pulse.md)。
- **动态（R173–R175 底座 60 s × 8，并发 4，全 `phase=spi`/`error=None`，`b_count=846–867`）**：`0xAC942`（step 3,080,441,087，`r4=6/r5=0xFFFFFF7F`）与 `0xAA160`（step 3,021,283,586，`r4=6/r5=0x80`）均自然命中；预备轮中顺序为 `0xAC942`→`0xAA160`（+4,083,132 步），正式轮相反，清除与重武装先后关系随调度波动。`0xAC476`/`0x8C562`/三处 `0x1000` 清除者均 0 命中；`0x8C600` 开机 2 次。
- **结论/边界**：P1 的“`flag6 0x80` 持久性”实为 `0xAC942` 清除与 `0xAA160` 重武装的脉冲窗口竞争，`0x8C562` 需在该窗口内等到重武装才可能执行 `0x8C600`；已同步纠正七份文档中的反向 `clr_flg` 表述。仍开放同运行内脉冲时序与 `flag7 0x2000` 自然硬件源；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（342 探针文件 / 339 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 177（2026-12-30，P1 §1）：`flag6` 模式字 `0x45C90` 单运行脉冲与内核写点归属

- **选点**：承接 R176 遗留的同运行内 `flag6 0x80` 清除→重武装脉冲时序；改用 RealOS Oracle 一手定位的 flag6 控制块模式字做单运行非扰动写监视。
- **静态取证**：`results/frbox/realos-objects.txt` §3 给出 flag6 CB `0x045C88`、`+0x08` 位模式 `0x045C90`（初值 `0x1000`）；A 固件内核写点 `0xFED42`/`0xFEDD6`（`st disp10=2,ri=5`）与 `0xFEE48`/`0xFEEA4`（`st disp10=2,ri=9`）解码一致，分别归属 `set_flg` OR 置位、`clr_flg` 保留掩码写与 TA_CLR 整体清零。
- **探针/产物**：`qemu-fr/tools/probe_r177_flag6_mode_word_pulse.py` **8 PASS / 0 FAIL**（静态 2 + 动态 5 + 汇总 1），工件 `results/analysis/artifacts/r177_flag6_mode_word_pulse/r177_flag6_mode_word_pulse.json`，报告 [`r177_flag6_mode_word_pulse.md`](../results/analysis/r177_flag6_mode_word_pulse.md)。
- **动态（R173–R176 底座 60 s × 2，并发 2，全 `phase=spi`/`error=None`，`b_count=856–858`）**：两次运行均捕获开机 `0→0x1000`（step 44,423）、`0xFEDD6` 等值 clr 写、`0xFEE48`/`0xFEEA4` TA_CLR 清零、`0→0x200→0x300→0x1300`、**bit7 置位 `0x200→0x280`**、追加 `0x280→0x1280`；`0xAC942` reglog 命中后 +49 步 `0xFEDD6`、`0xAA160` reglog 命中后 +49 步 `0xFED42 0x200→0x280`。bit7 置位晚于全部清零写且此后 0 次 bit7 清除。
- **结论/边界**：`flag6 0x80` 长窗持续为 1 得到同运行一手解释；补充纠正 R176“唯一清除者”口径（`clr_flg` 唯一之外，TA_CLR 亦可整体清零 bit7）。仍开放 `0x8C562` 在此长窗内仍只在 R159 延迟 UART1 注入下到达的 Task4 激活前置门槛、`flag7 0x2000` 自然硬件源；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（343 探针文件 / 340 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 178（2026-12-30，P1 §1）：单运行并列量化 `flag6 0x80` 长窗与 `flag7 0x2000` 缺失

- **选点**：承接 R177（`flag6 0x80` 长窗持续为 1）与 R158/R159（`flag7 0x2000` 时间线错位与注入解锁），用单次 `stw` 覆盖 flag6/7/8 模式字并列量化两个标志。
- **静态取证**：Oracle `results/frbox/realos-objects.txt` §3 flag6/7/8 CB `0x045C88`/`0x045C98`/`0x045CA8`（步长 0x10，`+0x08` 模式字 `0x45C90`/`0x45CA0`/`0x45CB0`）；Task4 链 `0x8C528 call 0x96AA4` → `0x8EB7A wai_flg(7,0x2000,2)` → `0x8C562 wai_flg(6,0x80,2)` → `0x8C600`；`flag7 0x2000` 三写者 `0x8E954`/`0x8ECFE`/`0x8ED3C`（R158）。
- **探针/产物**：`qemu-fr/tools/probe_r178_flag6_80_vs_flag7_2000_task4_gate.py` **9 PASS / 0 FAIL**（静态 3 + 动态 5 + 汇总 1），工件 `results/analysis/artifacts/r178_flag6_80_vs_flag7_2000_task4_gate/r178_flag6_80_vs_flag7_2000_task4_gate.json`，报告 [`r178_flag6_80_vs_flag7_2000_task4_gate.md`](../results/analysis/r178_flag6_80_vs_flag7_2000_task4_gate.md)。
- **动态（60 s × 4，并发 4，全 `phase=spi`/`error=None`，`b_count=843–919`）**：纯底座两次 `flag6 0x80` 各置位 1 次（step 1,798,261,561 / 1,814,814,623）且此后 0 清除，`flag7 0x45CA0` 4 次写入 `new & 0x2000` 全 0，`0x8EB7A` 命中 1 次（step 1,798,226,083）永久阻塞而 `0x8C562` 0 命中；R159 注入下 `0xFED42` 写 `0→0x2000` 8 次（step 24,580,491,740 起），连带 `flag6 0x80` 重武装 9 次与 `0x8C562` 命中 8 次（step 24,580,497,112 起）。
- **结论/边界**：Task1 后续链全部中间门已闭环，第一自然阻塞唯一收敛为安装后 UART1 RX（vec `0x23`）后续字节自然硬件源（R158 证 7 次全早于 `0x8EC2A` 装槽）；排除“`flag6 0x80` 长窗不持久单独阻塞 `0x8C562`”与“Task4 激活前置未到达”。底座含 g4b 诊断且注入为默认关参数，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（345 探针文件 / 344 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 180（2026-12-30，P1 §1）：B 侧 vec `0x18` / ICR08 自然硬件源静态审计与 tick 开关对照

- **选点**：P1 断点总览首行 `B 内核 tick → cmd 0x09`（R148 诊断底座），判定自然 tick 源缺口属于 B 固件还是 QEMU 模型。
- **静态取证**：B3000111.bin 全镜像 ICR08 `[0x448]` 唯一立即数写者 `0x040450/0x040454/0x040456`（level `0x12`），无第二处 `disp8=8` 写、无 `0x448` 直接引用；vec `0x18` ISR `0x04046E..0x04048E` 仅 `stm1/stm0` + `dmovh dir9=0x27` + `call 0x040A44` + `reti`，无 MMIO 应答；`0x040A44` 读 `0x68000110` 加 1、比 `0x68000118`、不等则 `borh #1,@0x68000132`，为软件计数器；`d300_cf.c` vec `0x18` 唯一来源为默认关 `D300_TIMER_TICK`（5 ms × 20 次合成）。
- **探针/产物**：`qemu-fr/tools/probe_r180_b_vec18_icr08_source_audit.py` **9 PASS / 0 FAIL**（静态 4 + 动态 4 + 汇总 1），工件 `results/analysis/artifacts/r180_b_vec18_icr08_source_audit/r180_b_vec18_icr08_source_audit.json`，报告 [`r180_b_vec18_icr08_source_audit.md`](../results/analysis/r180_b_vec18_icr08_source_audit.md)。
- **动态（40 s × 4，并发 4，全 `phase=spi`/`error=None`，`b_count=356–408`）**：无 `D300_TIMER_TICK` 时 `0x040A44` 与 `0x019EAA6` 均 0 命中；开 tick 后 `0x040A44` 命中多次（最早 step 140,322）、`0x019EAA6` 发 cmd09 命中（step 5,952,771）。
- **结论/边界**：B 固件 ICR08 配置与 ISR/软件 tick 逻辑完整，“B 内核 tick → cmd 0x09”的自然源缺口在 QEMU B 模型硬件定时器（仅默认关诊断 tick 合成），属模型缺口；下一步需一手 FR60 低页定时器寄存器依据，禁止臆断外设。仍开放安装后 UART1 RX 后续字节自然源（R178）、writer1 `0xADEE8`/`0xADFC2`、Task6 `0xA7FC6` 唤醒源；底座含 g4b 诊断与合成 tick，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（346 探针文件 / 345 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。


## Round 181（2026-12-30，P1 §1）：同运行双 PC 采样闭合 `flag6 0x80` 清除→重武装顺序

- **选点**：承接 R176 遗留的同运行脉冲先后关系，并与 R177/R178 的 flag6 模式字 `0x45C90` 单运行取证互证；新增默认关双 PC 寄存器采样能力。
- **代码/文档**：`qemu-fr/target/fr/cpu.h` 增 `reglog_on_pc2` 字段；`cpu.c` 增默认 0 属性 `reglog-on-pc2`；`translate.c` 增同形第二钩子（默认 0 不生成额外 TCG）；`helper.c` 注释同步；`realos-dispatch.md` §52.1 与 `code-review-handover.md`、§100 注记同步 Round 181。
- **探针/产物**：`qemu-fr/tools/probe_r181_flag6_80_same_run_rearm.py` **11 PASS / 0 FAIL**（静态 3 + 动态 7 + 汇总 1），工件 `results/analysis/artifacts/r181_flag6_80_same_run_rearm/r181_flag6_80_same_run_rearm.json`，报告 [`r181_flag6_80_same_run_rearm.md`](../results/analysis/r181_flag6_80_same_run_rearm.md)。
- **动态（60 s × 4，并发 4，全 `phase=spi`/`error=None`，`b_count≥700`）**：4/4 同日志同时见 `0xAC942`/`0xAA160` 各 1 次，`0xAC942` 均先于 `0xAA160`（Δ `[652010,1069214,133147,165071]`）；`0xAC942` 后 ≤1000 步 `0xFEDD6 0x1300→0x1300`、`0xFEEA4 0x1300→0x0`；`0xAA160` 后 ≤1000 步 `0xFED42 0x200→0x280`（bit7 重武装）→`0x280→0x1280`，运行末仍含 `0x80`。反事实仅挂 `reglog-on-pc=0xAC942` 时 `0xAC942` 1 次、`0xAA160` 0 次而 `stw` 仍记重武装；默认关 5 s `FR: REG`/`FR-STW` 0 条。
- **结论/边界**：同运行清除→重武装顺序 4/4 稳定，`0xAC942`/`0xAA160` 命中值及内核写序列与 R177/R178 单运行 `stw` 互证；`reglog-on-pc2` 为后续双 PC 对照提供默认关诊断属性。底座含 g4b 诊断，非自然打通；安装后 UART1 RX 后续字节自然源与 `flag7 0x2000` 自然硬件源仍按 R178 开放。
- **快速验证**：`wsl_build.sh`（`-Werror`）PASS；`--spi-selftest` 30/30 PASS；`--spi-duplex` PASS；`probe_acpu_uarts.py` 7/7 PASS；`audit_assertions.py` 346 探针文件 / 346 已提交 / 0 FAIL / 76 WARN；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 182（2026-12-30，P1 §1）：A 侧 `[0x560]` bit3/bit4 位语义与 vec `0x25` 门静态收窄

- **选点**：承接 R165/R166 的 Task6 `0xA7FC6` 唤醒缺口，精炼 `[0x560]` bit3 与 vec `0x25` 自然硬件源。
- **静态取证**：A3000111.bin 全镜像 `#0x560` 立即数引用恰 5 处 `0xA81A8`/`0xA8274`/`0xA92F4`/`0xA93B8`/`0xA9560`；vec `0x25` 槽 `0xA93AE` 先 `&=0xEF` 清 bit4(`0x10`)，再 `btstl #8`（mask `0x08`=bit3）判定，仅 bit3=1 才 `borh #8`（mask `0x80`=bit7）+ `set_flg(4,0x400)`，否则 `0xA93EC beq→0xA9402` 走 `[0x4561D]&0x10` 队列消费；`[0x560]` 三处直接写掩码固定 `{0x80, old&0xEF, old|0x80}`，无 bit3/bit4 置位路径。
- **探针/产物**：`qemu-fr/tools/probe_r182_a_560_bit3_vec25_gate.py` **8 PASS / 0 FAIL**（静态 4 + 动态 3 + 汇总 1），工件 `results/analysis/artifacts/r182_a_560_bit3_vec25_gate/r182_a_560_bit3_vec25_gate.json`，报告 [`r182_a_560_bit3_vec25_gate.md`](../results/analysis/r182_a_560_bit3_vec25_gate.md)。
- **动态（40 s × 2，并发 2，全 `phase=spi`/`error=None`，`b_count=387–408`）**：vec `0x25` ISR `0x080DDA` 0 命中；`[0x560]` 仅开机 `0xA822E` 写 `0→0x80`（step 145,736,622 / 151,178,741），bit3/bit4 恒 0。
- **结论/边界**：`[0x560]` bit3/bit4 属外部/硬件写入位，与 A vec `0x25` 自然硬件源缺口同一；排除“固件内部存在 bit3/bit4 置位路径”，并纠正 `btstl #8`=mask `0x08`(bit3)/`borh #8`=mask `0x80`(bit7) 位号读法。仍开放向 A 低页 `[0x560]` 置 bit3 的外部源及 vec `0x25` 自然中断线；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（348 探针文件 / 347 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 183（2026-12-30，P1 §1）：writer1 `wai_flg(10,0x4400,2)` 的 RealOS OR 等待语义与五处并列等待者纠正

- **选点**：承接 R153/R157/R170 的 writer1 `0xADEE8` 上游缺口，以一手 RealOS 事件flag 语义校正「flag10 `0x4400` 三个投递分支」与 AND 共现隐含假设。
- **静态取证**：`emu/fr_emu.py` 全镜像 233,072 条解码 + `qemu-fr/target/fr/d300_itron_flg.c`/`emu/frbox/itron.py` 证 `TWF_ORW=0x02`、`mode=2` 为 OR 等待；全镜像 `wai_flg(10,0x4400,2)` 恰 5 处 `0xADEF6`/`0xAEC6A`/`0xAED10`/`0xAEDE6`/`0xB8010`（分属 `0xAEBC4`/`0xAEC84`/`0xAED1E`/`0xB7F6E` 与 writer1），无立即数 `set_flg(10,0x4400)`；自然 `set_flg(10,0x4000)` 唯一 `0xAF648`、`set_flg(10,0x0400)` 两处 `0xAF6AA`/`0xAF7B6`；纯函数重放确认 OR 与反事实 AND 差异。
- **探针/产物**：`qemu-fr/tools/probe_r183_writer1_flag10_4400_or_wait.py` **9 PASS / 0 FAIL**（静态 4 + 动态 4 + 汇总 1），工件 `results/analysis/artifacts/r183_writer1_flag10_4400_or_wait/r183_writer1_flag10_4400_or_wait.json`，报告 [`r183_writer1_flag10_4400_or_wait.md`](../results/analysis/r183_writer1_flag10_4400_or_wait.md)。
- **动态（60 s × 3，并发 3，R173–R181 底座，全 `phase=spi`/`error=None`，`b_count=854–857`）**：复用 R181 `reglog-on-pc2` 同运行双 PC 采样 `0xAF648`/`0xAF7B6` + flag10 控制块 `0x45CC8` 模式字 `0x45CD0` stw；3/3 命中 `0xAF648`（`r4=10/r5=0x4000/r12=0xD0`），`0xFED42 0→0x4000` 持续 ~97.06–97.99M 步后 `0xFEDD6 0x4000→0`；same_1 另在清除后 ~37M 步命中 `0xAF7B6`（`r4=10/r5=0x400/r12=0xD0`），3/3 从无 `0x4000+0x0400` 同时置位。
- **结论/边界**：纠正 R153「三个投递分支」为五个并列 `wai_flg` 等待者，排除 AND 共现假设；flag10 OR 等待由 `0xAF648` 3/3 自然满足而 writer1 `0xADEE8` 仍 0，故自然阻塞收敛为 `[0x44C92]` bit7 / `[0x3F3FE]` bit1 与 `0xADEDA` 检查点时序重合及下游 bit6/bit1 自然写者。未改 C/H/默认 env、无 poke 或合成 flag/IRQ，底座含 g4b 诊断，非自然打通，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（348 探针文件 / 348 已提交 / 0 FAIL / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 184（2026-12-30，P1 §1）：writer1 门字节 `[0x44C90]` bit1 无自然写者与三门并行采样

- **选点**：承接 R183 遗留的 writer1 下游门字节 `[0x44C92]` bit6 / `[0x44C90]` bit1 / `[0x3F0EA]` bit1 与 `0xAF648` 长窗内门时序，逐级解码 writer1 完整门链并分别监视三个门字节。
- **代码/文档（默认关）**：新增第三寄存器采样属性 `fr-cpu.reglog-on-pc3`：`qemu-fr/target/fr/cpu.h` 增 `reglog_on_pc3`，`cpu.c` 增默认 0 属性，`translate.c` 增第三同形钩子（默认 0 不生成额外 TCG），`helper.c` 注释同步；`qemu-fr/docs/realos-dispatch.md` §52.1/§100 与 `qemu-fr/docs/code-review-handover.md` 同步 Round 184。
- **探针/产物**：`qemu-fr/tools/probe_r184_writer1_gate_bit1_44c90_audit.py` **14 PASS / 0 FAIL**（静态 7 + 动态 6 + 汇总 1），工件 `results/analysis/artifacts/r184_writer1_gate_bit1_44c90_audit/r184_writer1_gate_bit1_44c90_audit.json`，报告 [`r184_writer1_gate_bit1_44c90_audit.md`](../results/analysis/r184_writer1_gate_bit1_44c90_audit.md)。
- **静态取证**：门链解码 `0xADED0 btsth u4=8`（`[0x44C92]` bit7）→ `0xADEDA/0xADEDE btstl u4=2`（`[0x3F3FE]` bit1）→ `0xADEE8/0xADEF6 wai_flg(10,0x4400,2)` → `0xADEFE btsth u4=4`（`[0x44C92]` bit6）→ `0xADF36 btstl u4=2`（`[0x44C90]` bit1）→ `0xADF80 btstl u4=2`（`[0x3F0EA]` bit1）。`[0x44C90]` 两类 `stb` 与直接 RMW 闭包均不置 bit1（`0xAF43E borl 2` 经 `0xAF43C add 2` 实作用于 `0x44C92`）；`[0x3F3FE]` bit1 静态 setter `0xAF376`/`0xAF76A` 存在；纯函数闭包与反事实证 bit1 恒 0 且非恒真。
- **动态（60 s × 3，并发 3，g4b + D582/DMA208 延迟底座，全 `phase=spi`/`error=None`，`b_count=856–858`）**：Run A 监视 `0x44C90` 16,170 笔写入全部 bit1=0（检查点 `0x60`）；Run B `0x44C92` bit7 置位 2,499 次、检查点 `0xC0`；Run C `0x3F3FE` 3,832 笔写入但 bit1 置位 0、检查点 bit1=0；3/3 命中 `0xADEDA`/`0xADEDE`、`0xADEE8` 0 命中。默认关 5 s `FR: REG=0`/`FR-STW=0`；仅挂 `reglog-on-pc3=0x80518` 输出 8 条 `pc=0x00080518`。
- **结论/边界**：writer1 自然阻塞分两层——（1）`0xADEDA` 处 `[0x3F3FE]` bit1 为 0（本次 3/3 未置位）无法到达 `0xADEE8`；（2）下游 `[0x44C90]` bit1 静态无置位写者、运行期恒 0，`0xADF36` 不可通过、`0xADFC2` 不可达。底座含 g4b 诊断与 B 合成 tick，非自然双固件打通，未伪造 RAM/IRQ/flag，未跑全量 `gate_all.sh`。
- **快速验证**：`wsl_build.sh` `-Werror` PASS；`--spi-selftest` 30/30 PASS；`--spi-duplex` PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r183_writer1_flag10_4400_or_wait.py` 9 PASS / 0 FAIL；`audit_assertions.py` PASS（350 探针 / 0 FAIL / 76 WARN）；`audit_boundaries.py` env_total=648/device_vars=277/undocumented_device=32；`check_upload_rules.py` 两条规定 PASS。

## Round 185（2026-12-30，P1 §1 + 全代码审查）：B 侧 `0x48/0x4E` → `vec 0x18` 默认关模型落地与全仓代码审查修复

- **选点与勘误**：用户要求「接着把 R180 的 B 侧 vec 0x18 补上」与「审查所有代码」。复核发现 R180 把 ISR `0x040478 ldi:8 #0x1A` / `0x04047A dmovh dir9=0x27` 误称「无 MMIO 应答」（`dir9*2=0x4E`，实为写 `[0x4E]=0x1A` 清 bit0 应答），且漏引 V54 `emu/frbox/dev_tick18.py` 与 `-global fr-cpu.tick-every` 既有周期 `vec 0x18` 设施；已在 R180 报告头部加勘误并同步文档。
- **模型落地（默认关）**：`qemu-fr/hw/fr/nikon_d300.c` 新增 `D300_B_TICK48`（仅 `d300-b`），`0x48..0x4F` 8 字节大端影子窗口（`memory_region_add_subregion_overlap` prio 3 覆盖 `d300-b.mmio` RAM）；写低字节（`0x4F`）`bit0=1`（如 `0x1B`）武装/重装周期定时器，`0x1A` 应答保留 bit1/3/4 不停表，`0x00`（`0x1B` 掩码全清）停表；到期仅 `fr_request_irq`（默认 vec `0x18` lvl `0x12`，不写客户机 RAM）；周期 `D300_B_TICK48_PERIOD_US` 默认 5000 us（钳位 100..10,000,000 us，显式模型参数非真机频率）；注册 `qemu_register_reset`；日志按前 5/每 500 限流防洪泛。5 个旋钮全部入中英 `device-env-vars` 文档。
- **探针与回归**：`probe_r185_b_tick48_vec18_model.py` **9 PASS / 0 FAIL**（静态 4 + 动态 5；40 s×4 并发全 `phase=spi`/`error=None`，B 侧均不开 `D300_TIMER_TICK`/`D300_CF`）：默认关 0 banner/0 tick 且固件自然写 `0x1B` 被 `stw` 捕获（非恒真负对照）；开模型 `0x040A44` 采样打满 64（最早 step 191,531）、ISR `0x04047A` 写 `0x1A` 在采样窗内 999 个不同步数且首次应答后持续有 tick、客户机 64 位 tick 计数 `0x68000110..` 由固件 PC `0x040A5A`/`0x040A5C` 自然写入（截取窗口内 1990 笔）、`0x019EAA6` `cmd09` 于 step `5,409,810` 命中。HMP `system_reset` 后重新 `arm ctrl_lo=0x1B` 并从 `tick #1` 重新计数；`probe_reset_devices.py` **26/26 PASS**；`nikon_d300.c` `-Werror` 增量构建 0 警告。开发期首版宏曾把 `0x4E-0x48=6` 误写 `0x04`，被探针 D2–D4 拦截并修复，已在 S3 钉死 `0x06` 锚点。
- **全代码审查修复**（详见 `results/analysis/code_review_r185_all.md`）：
  - 修复 `audit_boundaries.py` `_rel()` 在 Windows 跨盘 `--json` 路径抛 `ValueError` 退出非零；
  - 补登 `D300_GDB_TIMEOUT`（中英）与 `GATE_LPT`/`GATE_LPT_ORDER`/`GATE_BASE_HASH` 文档：`audit_boundaries.py` `undocumented_device` 33→32（当前工作树余 32 个经逐项核对全为历史 R21–R41 探针旋钮）、`undocumented_tooling` 72→65（含并发 R184 文档语料浮动；env_total=649、device_vars=277），跨盘 `--json` 实测 rc=0；
  - `gate_all.sh`：`GATE_CACHE` 基哈希补 `emu/*.py`（如 `fr_emu.py`）并改 `$cache_file.$$`+`mv -f` 原子写缓存（同命令二次调用实测命中 `CACHED PASS`）；`GATE_INNER_JOBS` shell 默认 `0`→`1` 对齐文档与 `gate_inner_pool.py`；删除 0 调用且注释过时的 `run_guard`；
  - `ui_gallery_pages.py:768` JS 正则 `\{`/`\w` 改为 Python 双反斜杠转义，消除全仓唯一 `SyntaxWarning` 且输出 JS 逐字符不变；
  - 本地工作树 `scripts/verify-remote.sh`、`dump_queues.sh`、`poke_run.sh` 的 CRLF 遗留恢复为 LF（HEAD blob 本就 LF，git blob 零 diff），全仓 130/130 `.sh` WSL `bash -n` 通过。
- **边界与合规**：494 个非归档 `.py` `py_compile` 全过；C 危险函数扫描 0 命中；`audit_assertions.py` 350 个已提交探针 0 FAIL / 76 既有 WARN；KI#191 真机时机器件身份/频率与 P1 自然 A↔B IPC 仍 OPEN；底座含 g4b 诊断注入，不宣称自然打通；未跑全量 `gate_all.sh`。并发 R184 的 `target/fr` C/H 与探针由后续 Round 184 提交归档。

## Round 186（2026-12-30，gate 优化包选择性合入）

- **输入**：附件 `d300_gate_opt_bundle_a0d5531.zip`（`gate_all_a0d5531_opt.patch` + `HANDOFF.md`，基线 `a0d5531` / R174）。因当前基线已推进至含 R185/R184，逐项比对 `qemu-fr/tools/gate_all.sh` 后**未直接 `git apply`**，改为选择性移植。
- **采纳 5 项**：`多上下文真实屏幕` 从串行尾组移入并行池（仅 `$HOME/d300work/ctx_*.raw/.json`，与 `fb*` 隔离、无端口/显示占用，保留 `GATE_REQUIRE_CTX`）；`GATE_INNER_JOBS>1` 且 `GATE_JOBS>1` 时 `OUTER_JOBS=ceil(GATE_JOBS/GATE_INNER_JOBS)` 折算外层并发；`_wait_slot` Bash ≥ 4.3 用 `wait -n` 即时补位（旧版回退 `sleep 0.1`）；`GATE_DIFF_FILTER=1` 命中 `.c`/`.h`/`gate_all.sh`/`gate_inner_pool.py`/`^emu/frbox/`/`^data/` 回退全量；`GATE_LPT_ORDER` 补 `固件升级负路径`。
- **拒绝 3 项**：恢复 `run_guard` 全局 `qemu-system-fr` 进程数串行（与 R169/R170 自身 PGID/cmdline 检查并回并行池及 R185 删死代码冲突）、`fw_full` 挂 `flock`（与移除固定 socket 冲突和 `flock` 冲突）、`GATE_BASE_HASH` 缩窄（与用户要求缓存键纳入探针脚本冲突）。
- **定向验证**：WSL Bash 5.2.37 与 Git Bash `bash -n` PASS；BASELINE `GATE_JOBS=12 GATE_INNER_JOBS=2 GATE_LPT=1` **5/5 PASS / 0 SKIP**（`多上下文真实屏幕` 119.0 s 在并行池执行、180 张 md5 互不相同，与 4 个显示维度同轮无冲突）；PARITY `SKIP_SLOW=1 GATE_DIFF_FILTER=1 GATE_CACHE=1` 首次 6 通过 + 2 `SKIP_SLOW`（0 条 `DIFF_FILTER` SKIP）、同命令复跑 6/6 `CACHED PASS`；`OUTER_JOBS` 折算 5/5、回退判断 8/8 纯函数复核通过。
- **边界与合规**：仅改 `qemu-fr/tools/gate_all.sh` + 文档，未改 C/H/固件、未改 12 核、未跑全量 71 维 `gate_all.sh`；P1 自然 A↔B IPC 与 KI#191 状态不变。详见 [`r186_gate_opt_bundle_selective_adoption.md`](../results/analysis/r186_gate_opt_bundle_selective_adoption.md)。

## Round 188（2026-12-30，P1 §1 安装后 UART1 RX 自然源只读取证）

- **选点**：承接 R178 第一自然阻塞（安装后 UART1 RX 后续字节）与 R159 延迟注入反事实，不再做注入，只读取证「A 是否自发 UART1 TX」及桥接对端契约。
- **静态**：`d300_ab_bridge.py:serve_u1()` 固定发送 7 对 `55 57`（14 B，`t_acc+1.0..2.2 s`）、`recv` 0 处；`nikon_d300.c:3115` A UART1 `0x00080` 接 `D300_A_UART1_SOCK`、`:2422` TDR 写 `send()` 到对端，`d300_b_init` 无 UART 器件；`fr_dis` 解码 `0x080D8A` ISR 与 `0x8EC2A` 安装 `[0x3F074]<-0x8ED40`；`D300_A_UART_TX_LOG` 默认关且仅输出 `TX-SSR`。
- **动态**：g4b + D582 + DMA208 + DELAY=20000 + B tick，60 s × 2（不开 `a_uart1_late_pairs`），`D300_A_UART_TX_LOG=1` + 三 PC reglog + `stw 0x3F074`；全 `phase=spi`/`b_count=856`。`vec 0x23` ISR 各 7 次全部早于 `0x8EC2A`（差 +475,533,851 / +488,965,047 步）；`0x8EC2A` 实测 `r0=0x8ED40`/`r12=0x3F074`，`0x8EB7A` 各 1 次；**A UART1 TDR `TX-SSR tdr` 全窗 0 笔**（5 s 默认关诊断对照同 0 笔，S5 源码锚点可命中排除恒真）。
- **结论与边界**：排除「A 自发 TX→对端应答」闭环；安装后 RX 缺口须来自外部 UART1 对端设备，与 A 发送路径无关。纯只读取证，未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag，底座含 g4b 诊断，非自然打通；未跑全量 `gate_all.sh`。`probe_r188_uart1_natural_source_closure.py` **10 PASS / 0 FAIL**，见 [`r188_uart1_natural_source_closure.md`](../results/analysis/r188_uart1_natural_source_closure.md)。

## Round 189（2026-12-30，P1 §1 A vec `0x25`/`[0x560]` bit3 硬件源契约审计）

- **选点**：承接 R182 `[0x560]` bit3 门，不凭猜测新增器件，先闭合硬件契约与现有 QEMU 器件覆盖。
- **静态**：A 向量 `0x0FFF68=0x080DDA`，ISR 读槽 `0x3F07C` 并 `call r0`；`0xA93AE` 清 bit4/测 bit3(0x08)/置 bit7/`set_flg(4,0x400)`；`d300_icr.c:21` `0x455(vec 0x25)=0x17`；`d300_lcd.c` `dispdone` 默认 vec 0x25/lvl 0x17 仅接 B CPU（`nikon_d300.c:3778`）；A 低页 8 个 MMIO 窗口 `0xAF/0x174/0x208/0x3F4/0x524/0x534/0x580/0x590` 均不覆盖 `0x560`（普通 RAM）；纯函数写掩码闭包 bit3 恒 0。
- **动态**：R182 底座 40 s × 2 + 5 s 默认关对照，三 PC reglog + `stw 0x560`；全 `phase=spi`/`b_count=670/672/187`，仅见开机 `0xA822E` 写 `0x80`、0 笔置 bit3、vec `0x25` ISR 0 命中。
- **结论**：所需契约 = A-RAM `[0x560]|=0x08` + A-vec `0x25`(level `0x17`) 同时提供；现有模型无一覆盖。纯只读取证，未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag，底座含 g4b 诊断，非自然打通；未跑全量 `gate_all.sh`。`probe_r189_a_vec25_560_bit3_contract.py` **10 PASS / 0 FAIL**，见 [`r189_a_vec25_560_bit3_contract.md`](../results/analysis/r189_a_vec25_560_bit3_contract.md)。

## Round 191（2026-12-30，P1 §1 writer1 前门 `[0x3F3FE]` bit1 脉冲与检查点时序窗口收敛）

- **选点**：裁决 R153（28 s 诊断底座 13 次 bit1 置位）与 R184（60 s g4b 底座 3/3 0 次）对 writer1 前门 `[0x3F3FE]` bit1 的观测冲突。
- **静态**：`emu/fr_emu.py` 全镜像解码 `#0x3F3FE` 恰 11 处引用；同寄存器位操作闭包得 bit1 置位点仅 `0xAF376`/`0xAF76A`、清零 4 处 `0xAEE64`/`0xAEECE`/`0xAF2F2`/`0xAF432`、测试 `0xADE2C`/`0xADEDE`；`0x9C958 borl u4=4` / `0x9C992 bandl u4=11` 仅切换 bit2 并保留 bit1；`0xAF372` 调用点 `0xAF0BE`/`0xAF5D8`/`0xAF750`，`0xAF756` 唯一引用 `0x80980`。
- **动态**：60 s × 3 g4b 底座 (`stw 0x3F3FE,len=2` + 三 PC `reglog-max=100000`)，全 `phase=spi`/`error=None`/`b_count=852–854`；g4b_0 见 `0xAF376 0→2`（step 4,013,275,398）→`0xAF432 2→0`（4,014,170,115，~894,717 步），8,094 次 `0xADEDA` 检查点 bit1 全 0，3/3 `0xAF648 set_flg(10,0x4000)`（3,862,497,205–3,907,254,704）早于脉冲；R153 强诊断底座 28 s 精确复现 13 次置位/12 次清零而 `0xADED0` 0 命中；默认关 5 s `FR-STW=0`/`FR: REG=0`。
- **结论与边界**：R184「3/3 未置位」属采样窗口现象而非静态不可能，writer1 前门阻塞性质修正为「bit1 稀疏自然脉冲与 `flag10 0x4000` 窗及 `0xADEDA` 检查时刻错开」，下游 `[0x44C90]` bit1 无自然置位写者不变；排除「`[0x3F3FE]` bit1 无自然写者」「bit2 瞬态清 bit1」。纯只读取证，未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag，底座含 g4b 诊断，非自然打通；未跑全量 `gate_all.sh`。`probe_r191_writer1_3f3fe_bit1_pulse_window.py` **11 PASS / 0 FAIL**，见 [`r191_writer1_3f3fe_bit1_pulse_window.md`](../results/analysis/r191_writer1_3f3fe_bit1_pulse_window.md)。

## Round 190（2026-12-30，P2 §4 FR80 UART1 自主逐位 TX 虚拟时钟定时引擎）

- **选点**：`KNOWN_ISSUES.md` §一 P2 §4 开放项「脱离虚拟时钟的自主逐位电压/边沿定时引擎与真机停止位级时序仍未建模、TX FIFO 未与真实移位寄存器电压/边沿绑定」；依据 `docs/d300-open-source-references.md` §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual Ch.24 §24.5.3 Fig.24-16/24-17、§24.4.2 Table 24-6、§24.4.4 Table 24-8、§24.6 Fig.24-21、§24.4.8 BGR。
- **代码**：新增 `qemu-fr/hw/fr/d300_uart_wavetiming.c/.h`（`bit_ns=round(1e9/bps)`、连续电平段合并、段间跳变数、8 条样例自检），`nikon_d300.c` 在 UART1 `reg_size>=16` TDR 写路径于默认关 `D300_A_UART_WAVE_TIMING=1` 时规划独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)` 段边界并输出 `WAVE-TIMING PLAN/SEG/END`，复位取消；`meson.build` 纳入；`device-env-vars.md(.en)` 同步两个 env。默认关不分配定时器、不改字节流/IRQ/RAM。
- **探针**：`probe_r190_uart_wave_timing.py` **27 PASS / 0 FAIL**（静态 13 + 动态 13 + 汇总 1）；静态含独立规格 8 样例、`bit_ns`/BGR 边界、INV/8E2 停止位/非法入参反事实；动态真实 `d300-a` 自检 8/8 PASS、16 MHz 自然 UART1 TDR 写 2 PLAN/2 END 且逐段 `off/dur/lvl/due/now` 0 失配、8 MHz 反事实 34 PLAN/14 END 且 `bps=500000`/`bit_ns=2000` 2×、默认关同刺激 `WAVE-STATE=9` 但 0 条定时日志。
- **快速验证**：`wsl_build.sh`（-Werror）PASS；`--spi-selftest` 30/30、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`probe_r84_uart_wave.py` 21 PASS / 0 FAIL；`audit_assertions.py` 354 探针 0 FAIL / 76 WARN；`audit_boundaries.py` env_total=651/device_vars=279/undocumented_device=32；未跑全量 `gate_all.sh`。
- **边界**：发送侧诊断级虚拟时钟定时模型，未做真机硅级电压/Φ 实测、未绑定 TX FIFO 逐字节移位寄存器电压/边沿、未做接收侧自主定时；§4 条目保持 `[OPEN]` 并已追加本轮进展；非自然双固件打通。见 [`r190_uart_wave_timing.md`](../results/analysis/r190_uart_wave_timing.md)。

## Round 192（2026-12-30，P1 §1 `[0x41A66..68]` 0xAA 握手与 slot1 双分支）

- **选点**：承接 R20/R139，核验 `cmd1 -> slot1(0x82572)` 的 `[0x41A66..68]==0xAA` 双分支在真实 A/B 链中实际落点，避开并发 R190/R191 主题。
- **静态**：`0x82586` 读 `0x41A66` + `0x82592/9C/A6` 三次 `cmp #0xAA`；真支 `0x825AC`/`0x825AE` 置 `[0x3F0EA].bit3` + `[0x3F5D4].bit7` + `flag9 0x2000`，假支 `0x825C6`/`0x825C8` 清两位 + `flag9 0x4000`；全镜像 4 处 `#0x41A66..68` 引用全为读取/转存（`0xA1760..0xA1782` → `[0x3F8FB..FD]`），0 处直接写 0xAA；纯函数三字节判定非恒真。
- **动态**：g4b + D582 + DMA208 + DELAY=20000 + B tick，60 s × 2 + 5 s 默认关，三 PC reglog + `stw 0x41A66 len=3`；全 `phase=spi`/`b_count=858/856/189`。三字节每次按 `0x0→0x31` 顺序写入（间隔 11 步，ASCII `'1'`），+243 步 `0x82572`、+23 步 `0x825C6`，三组全走假支，真支 `0x825AC` 0 命中、0 笔 0xAA 写。
- **结论（R194 勘误）**：`0x31×3` 是 B-CPU 真实 C01 版本回复 `"111"`（`Ver.1.11`；桥接器 `decode_c01_payload` + `miso_fifo` 实证，`0xA1760..0xA1796` 为版本字段保存），走假支 `0x825C6` 属预期行为；原「外部 `0xAA AA AA` 帧头写入为 P1 阻塞」归因作废，不得硬塞 `0xAA AA AA`。P1 仍开放 4 项：R188/R178 外部 UART1 RX 对端、R189/R182 `[0x560].bit3`+A-vec `0x25`、R191/R184 writer1 双门、KI#191/R185 真机 `0x48/0x4E` 身份/频率。本轮实测为纯只读取证，未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag，底座含 g4b 诊断，非自然打通；未跑全量 `gate_all.sh`。`probe_r192_41a66_aa_handshake_branch.py` **8 PASS / 0 FAIL**，见 [`r192_41a66_aa_handshake_branch.md`](../results/analysis/r192_41a66_aa_handshake_branch.md)。

## Round 193（2026-12-30，P1 §1 `[0x6]` bit2 / `[0x3F7C9]` bit7 双门取证）

- **选点**：承接 R134 `[0x3FDF6]` 源块拷贝被双门关闭的结论，静态闭合 `[0x6].bit2` 全镜像写者并做定向动态核验。
- **静态**：`0x8E642 ldi #0x6,r0`→`0x8E646 btstl u4=4`(0x04=bit2)→`0x8E648 beq *72`；同门 `0x8E88C/0x8E890`、`0x8E91E/0x8E922`；全镜像 `ldi:20 #0x6` 25 处，24 处 `btst*` 只读、1 处 `0xA7F1A` 作纯函数 `0xA9A3C` 参数，**0 处置 bit2**；`0x8E68E/0x8E692 borh u4=8` 置 `[0x3F7C9].bit7` 后 `0x8E694/0x8E696` 与 `0x8E848/0x8E84A` 跳过拷贝；纯函数双门仅 `(1,0)` 放行。
- **动态**：R178 底座 60 s × 2 + 5 s 默认关，`stw 0x6` + 三 PC reglog；全 `phase=spi`/`b_count=856/860/187`，`[0x6]` 值集合 `{0x0, 0x2}`（bit1 非零写作非恒真正对照）、0 笔置 bit2；`0x8E646` 求值 3/3/2 次，`0x8E698`/`0x8E848` 全 0。
- **结论**：`[0x6].bit2` 为外部/硬件写入位，不凭猜测新增器件；纯只读取证、未改 C/H/默认 env、底座含 g4b 诊断、非自然打通，未跑全量 `gate_all.sh`。`probe_r193_6_bit2_3f7c9_gate.py` **8 PASS / 0 FAIL**，见 [`r193_6_bit2_3f7c9_gate.md`](../results/analysis/r193_6_bit2_3f7c9_gate.md)。

## Round 194（2026-12-30，P1 §1 `0x82E2A` 出口与 R192 勘误）

- **R192 勘误（优先登记）**：用户复核 + 桥接器/B 固件实证证 `0x31×3` 是 B-CPU 真实 C01 版本回复 `"111"`（`Ver.1.11`；`decode_c01_payload`/`miso_fifo` L506–577），`0xA1760..0xA1796` 转存至 `[0x3F8FB..FD]` 并置 `[0x3F24F].bit0`/`[0x3F8ED].bit0` 属版本字段保存；B 固件两处 `#0xAA` 常量非握手载荷。故 `0x825C6`（`flag9 0x4000`）为预期行为，**R192「外部 0xAA AA AA 帧头写入是 P1 阻塞」归因作废**，不得硬塞；已同步 R192 报告勘误头与基线文档。
- **静态**：全镜像 `set_flg(9,0x100)` 恰 10 处；`0x82E3E ldi #0x40008`+`0x82E42 btstl u4=8`+`0x82E44 beq` 门早退 `0x82E46`；`0x82F1A bra cc=0,*12` 目标 `0x82F28` 无条件跳过 `0x82F1C..0x82F26`（两处死码）。
- **动态**：R147/R178 底座 60 s × 2 + 5 s 默认关，`reglog 0x82E2A/0x82F08/0x82E46` + `stw 0x455EE`；全 `phase=spi`/`b_count=858/860/189`，中间出口 `0x82F08→0x82F12` 均命中（步距 +662/+216/+216）、早退 `0x82E46` 全 0、`[0x455EE]` 402/9 笔非零功能写。
- **结论**：`flag9 0x100` 自然写者闭合、非 P1 阻塞；P1 正常启动仍开放 4 项（外部 UART1 RX 对端、`[0x560].bit3`+A-vec `0x25`、writer1 双门、KI#191）。纯只读取证、底座含 g4b 诊断、非自然打通，未跑全量 `gate_all.sh`。`probe_r194_82e2a_flag9_100_exits.py` **7 PASS / 0 FAIL**，见 [`r194_82e2a_flag9_100_exits.md`](../results/analysis/r194_82e2a_flag9_100_exits.md)。

## Round 195（2026-12-30，P1 §1 `0x8ED40` 回调协议定性与补充基线）

- **选点**：按用户 R188 路线第 1 步与「Round 194 补充取证」先核验 `0x8ED40` 协议定性，再统一修正 R188/R191/R189 口径。
- **动态**：`probe_r195_uart1_rx_callback_protocol.py` **7 PASS / 0 FAIL**。纯底座 60 s × 2 仅启动期 7 次 vec `0x23`、`0x8ED40`/`0x8ECFE` 0 命中、flag7 `0x2000` 0 写；以既有 `a_uart1_late_pairs=1` 在安装 `0x8EC2A` 后追加同一对 `\x55\x57` 即触发完整 `0x080D8A→0x8ED40→0x8ECFE→set_flg(7,0x2000)` 链；默认关 5 s 对照 0 回调。
- **静态**：`0x8ED40` 清 `[0x82]/[0x83]/[0x8F]` 并 `call 0x8EC34(0x12,0x8ECCC)` 武装 0x590 消抖，不读 RDR、无帧校验；`0x8E000..0x8F000`/`0xA6000..0xA6C00` 无 `#0x55/#0x57`；`0x8EBA0`←`0x8EB52`、`0x8EC6C`←`0x8EB8A`（`[0x3FF5F]==8` 门控）、`0x8EC34` 5 处调用；`#0x44C90` 33 处引用中 5 处 `bor* u4=2` 均不写 `[0x44C90].bit1`；`0x560..0x567` 为字节级串行主控外设窗口（`0x0A9560` vec `0x11` + `0x0A93AE` vec `0x25`），非普通软件 RAM，但当前 QEMU 未建该窗口。
- **边界**：纯只读取证 + 既有 R159 开关对照，未改 C/H/默认 env/桥接器默认行为、未写自然 RAM、未伪造 IRQ/flag，底座含 g4b 诊断，非自然打通；未跑全量 `gate_all.sh`。见 [`r195_uart1_rx_callback_protocol.md`](../results/analysis/r195_uart1_rx_callback_protocol.md)。

## Round 196（2026-12-30，KI#191 器件身份静态锁定）

- **选点**：承接用户 Round 194 §5 与 R180/R185，核验 B 侧 `0x48/0x4E` 真实硬件身份与 TMCSR 位序。
- **静态核实**：启动代码区 `0x40000..0x1B0000` 内 `dmovh dir9=0x24/0x27` 恰 6 处（`0x04045C/0x040460/0x04047A/0x0404A8/0x0404AE/0x051CA8`）；全 7.3 MB 宽扫共 60 处（多为更高 ROM 区其它寻址形式，不改变启动期唯一性）。`0x48`=TMRLR0=0x80E8(33000) 唯一写者无读取；`0x4E`=TMCSR0 低字节在 `0x4F`，bit4 RELD/bit3 INTE/bit2 UF/bit1 CNTE/bit0 TRG，`0x1B` 启动/`0x1A` ISR 应答/`0x00` 停表，`0x04049E btstl #0x2,[0x4F]` 测 CNTE，`0x0404AC` 0 直接调用者。与 FR50/FR60 Reload Timer ch.0 中断 24/ICR08 `0x448=0x12`/向量偏移 `0x39C` 一致。
- **边界**：真机输入时钟/周期仍未证（33 MHz→1 ms 仅假设，需真机测 `0x68000110` 递增频率）；保持 `D300_B_TICK48` 默认关 + 显式 `_PERIOD_US=5000`，不校准为 1 ms、不新增 `0x48` 联动猜测逻辑。纯静态/文档，未改 C/H/默认 env，未跑全量 `gate_all.sh`。见 [`r196_ki191_reload_timer_ch0_identity.md`](../results/analysis/r196_ki191_reload_timer_ch0_identity.md)。

## Round 197（2026-12-30，P1 §1 `D300_B_TICK48=1` writer1 脉冲窗口对照）

- **选点**：按用户 R191 路线第 1 层，在真实 B tick 模型 `D300_B_TICK48=1`（移除合成 `D300_TIMER_TICK`/`D300_CF`）下验证 `0xAF376` 脉冲频率是否随 B 侧节拍前移与 `0xADEDA` 检查点重合。
- **静态**：`D300_B_TICK48` 钩子独立于 `D300_CF`/`D300_TIMER_TICK`；`call 0xAF372` 恰 3 处 `0xAF0BE/0xAF5D8/0xAF750`；半开脉冲窗重合判定纯函数非恒真。
- **动态**：`probe_r197_writer1_btick48_pulse_window.py` **7 PASS / 0 FAIL**，90 s × 4 + 5 s 默认关全 `phase=spi`/`error=None`。tick48 `b_count=681/624`、检查点 2,481/2,959；legacy `b_count=1108/1123`、检查点 3,048/2,925；四组合计 11,413 检查点，bit1 脉冲窗 0/0/0/1（legacy `r197_leg_b` `[2,510,092,126,2,510,889,019)`，末检查点早于脉冲起点 552,232 步），**窗内重合恒 0**；5 s 默认关 `chk_n=0`、g4b 诊断可单独驱动 bit1。
- **结论**：B 侧 tick 节拍未使脉冲前移对齐，R191 错开结论在真实 B tick 模型下保持。纯只读取证、未改 C/H/默认 env、底座含 g4b 诊断、非自然打通，未跑全量 `gate_all.sh`。见 [`r197_writer1_btick48_pulse_window.md`](../results/analysis/r197_writer1_btick48_pulse_window.md)。

## Round 198（2026-12-30，P1 §1 writer1 外门 `[0x44C92].bit7` 闭包与同运行门时序）

- **选点**：承接 R183/R184/R191/R195/R197，闭合 writer1 最外层门 `[0x44C92].bit7`（`0xADED0 btsth #8`），区分「外门缺失」与「`[0x3F3FE].bit1` 脉冲错开」两类阻塞。
- **静态**：全镜像基本块地址寄存器前向跟踪（FR60 ABI caller-saved `r0..r5` 调用后失效、`ret` 全清）+ `insns-impl.c` 掩码 `borh #8=0x80`/`bandh #7=0x7F`/`btsth #8=0x80`：`[0x44C92].bit7` 置位 2 处（`0xAF4CC`/`0xB81BA`）、清零 6 处（`0xAD996`/`0xAE55C`/`0xAF070`/`0xAF0DE`/`0xAF6F0`/`0xB6B42`）、测试 5 处（`0xADED0`/`0xAEC58`/`0xAECFE`/`0xAEDD4`/`0xB7FFE`），5 处测试与 R183 的 5 处 `wai_flg(10,0x4400,2)` 等待者 1:1 匹配；排除 `0xAF45C`/`0xAD7FC`/`0xAE156`（均作用于 `0x3F407`）。
- **动态**：`probe_r198_writer1_44c92_bit7_gate_closure.py` **12 PASS / 0 FAIL**；90 s × 3（两个 `D300_B_TICK48=1` 无合成 tick + 一个 legacy g4b 延窗）+ 5 s 默认关，全 `phase=spi`/`error=None`，B cmd09 均自然命中。90 s `stw 0x44C92` 见 `0xAF4CC` 置位 2,499 次、`0xAE55C`（非静态闭包中另一清零者 `0xAF6F0`）清零 2,498 次，`0xADED0` 2,750 次求值对应 2,750/2,750 `0xADEDA` 检查点 bit7=1；`stw 0x3F3FE` 两运行合计 8,716 检查点 bit1 全 0，`0xAF376` 脉冲 1 次，与 R197 交叉互证。默认关 5 s `FR: REG=0`/`FR-STW=0`。
- **结论与排除**：排除「`[0x44C92].bit7` 无自然写者/门关闭阻塞」与「`0xAF6F0` 为动态活跃清零者」两项假设；writer1 前门唯一阻塞仍为 `[0x3F3FE].bit1` 脉冲与检查窗错开，下游 `[0x44C90].bit1` 无自然写者不变。未改 C/H/默认 env，不写自然 RAM、不伪造 IRQ/flag，底座含 g4b 诊断、非自然打通，未跑全量 `gate_all.sh`。见 [`r198_writer1_44c92_bit7_gate_closure.md`](../results/analysis/r198_writer1_44c92_bit7_gate_closure.md)。

## Round 199（2026-12-30，P2 §4 FR80 UART1 自主逐位 RX 虚拟时钟采样定时引擎）

- **选点**：`KNOWN_ISSUES.md` §一.4 串口条目「接收侧自主逐位采样定时未建模」；按 MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13、Table 24-6/7/8、§24.4.8 BGR，补齐 R85 纯函数逐位 RX 波形与 R190 发送侧定时引擎之间的接收采样定时层。
- **代码改动**：新增 `qemu-fr/hw/fr/d300_uart_rxtiming.c/.h`：`d300_uart_rxtiming_bit_ns(bps)=(1e9+bps/2)/bps`、`d300_uart_rxtiming_sample_ns(pos,bit_ns)=((2*pos+1)*bit_ns)/2`、`build`（复用 R190 `d300_uart_wave_len/bit` 生成逐位电平与 `sample_ns`）与 `eval`（复用 R85 `d300_uart_rxwave_decode/errors`）；`d300_uart_rxtiming_selftest()` 10 条（8 干净帧 + 2 反事实：停止位低→FRE `0x10`、偶校验翻转→PE `0x20`）。`nikon_d300.c` 仅当 `D300_A_UART_RX_TIMING=1` 且 `D300_A_UART_BGR_TIMING=1` 时为 UART1 分配独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)`，按采样点输出 `RX-TIMING SAMPLE`、帧末输出 `RX-TIMING END`（含解码数据与误码），新字节到达中止上帧、复位取消定时器、缺 BGR 打印 SKIP；新增 `_SELFTEST=1` 入口；`meson.build` 纳入新 C 文件；中英文 `device-env-vars` 登记。
- **探针/产物**：`qemu-fr/tools/probe_r199_uart_rx_timing.py` **23 PASS / 0 FAIL**（静态 11 + 动态 12），工件 `results/analysis/artifacts/r199_uart_rx_timing/r199_uart_rx_timing.json`，报告 `results/analysis/r199_uart_rx_timing.md`。
- **动态**：自检 10/10 PASS；16 MHz 注入 `0x55,0xAA,0x0F,0xF0` 产生 4 完整帧（`bgr=0x000f`、`clk=16000000`、`bps=1000000`、`bit_ns=1000`、`frame_ns=10000`、`sample0=500`、`last=9500`），逐采样点 `idx/off/due/now/lvl` 0 失配且 END 解码与注入一致、`err=0`；8 MHz 反事实 4 帧 `bit_ns=2000`/`frame_ns=20000`（2×）；默认关同刺激仍有 4 条 `rx 0x..` 但 0 条 `RX-TIMING` 行。
- **结论/边界**：接收侧逐位中点采样定时进入默认关规格层，默认路径零改动；连续异步 RX 线路/起始边沿检测、噪声/时钟容差、TX FIFO 逐字节与移位寄存器绑定、真机 Φ/硅级实测仍开放，条目保持 `[OPEN]`。未跑全量 `gate_all.sh`。见 [`r199_uart_rx_timing.md`](../results/analysis/r199_uart_rx_timing.md)。

## 构建基线锁定与 CI（2026-12-30，补丁 `r194_pin_qemu_v829_and_ci`）

- **改动**：`qemu-fr/tools/wsl_build.sh` 锁定 `QEMU_VER=v8.2.9` / `QEMU_COMMIT=327f76fbb40e0d5147a161679f44fc5fb0b32752`（`--clone` 后校验实际 HEAD 并警告偏差），新增 `--headless`（configure 追加 `--disable-user --disable-dbus-display`）；`qemu-fr/README.md` 同步基线版本、headless 用法与 2026-12-30 无桌面容器 `-Werror` 全绿实测；新增 `.github/workflows/qemu-fr-build.yml`（push/PR/workflow_dispatch，缓存上游源码、校验 commit、装 overlay、`--headless --enable-werror` 构建并输出版本）。
- **验证**：`git apply --check` 干净；`bash -n` 与 `--help` 输出正确；本地 `$HOME/qemu` HEAD 即 `327f76f`（v8.2.9），`./configure --target-list=fr-softmmu --enable-werror --disable-docs --disable-user --disable-dbus-display` rc=0（`werror=true`、`dbus_display=disabled`）；`ninja -C "$HOME/qemu/build-fr" -j12 qemu-system-fr` rc=0；根 README 中英状态表同步。
- **CI 首跑修复**：远端 Actions run `52731718874` 报 `(Line: 26, Col: 13): Unrecognized named-value: 'runner'`，原因是 `runner.temp` 不能用于顶层 `env`；job 级 `env` 同样不允许 `runner` 上下文（run `52732948663` 报 Line 32），最终按修复版把 `QEMU_SRC` 移出顶层 `env:`、在 `Set QEMU source directory` 步骤写入 `$GITHUB_ENV`，并恢复多行命令 `\` 续行符（与用户提供的 `qemu-fr-build.yml` 逐字节一致）后重新推送。查询方法：公开仓库可用 `curl https://api.github.com/repos/Pinksert/Nikon-D300-QEMU/actions/runs?per_page=5` 或网页 `Actions` 页，日志下载接口需 admin 权限。
- **边界**：未自动修改 `.wslconfig` 或 WSL 线程数，未跑全量 `gate_all.sh`；CI 由 GitHub Actions 在 push/PR 时执行。

## Round 200（2026-12-30，P1 §1 A 侧 `0x560` 默认关最小串行回显模型）
- **输入**：`r200_a_ser560_min_model.patch`（用户附加）；`qemu-fr/hw/fr/nikon_d300.c` 新增 `D300ASer560`（`0x560..0x567` 8B overlap RAM、大端 1/2 字节、写 `[0x566]`/`[0x567]` 后虚拟时钟延时请求 A `vec 0x25`/`lvl 0x17`、`_NACK` 决定 bit3/bit4、自带 `qemu_register_reset`、默认关）。
- **验证**：`git apply --check` CLEAN，`ninja -C "$HOME/qemu/build-fr" -j12 qemu-system-fr`（`-Werror`）rc=0；`probe_r200_a_ser560_min_model.py` **9 PASS / 0 FAIL**（30 s × 3 + 5 s 默认关对照，全部 `phase=spi`/`error=None`）。中英 `device-env-vars` 登记 4 个新旋钮。
- **结论/边界**：默认关 0 banner / 0 vec 0x25；echo/nack 开模型仅见 banner 且无自发 IRQ；四组全窗 0 笔 `[0x566]` TX 写、固件仅执行开机 `0xA81CC..0xA8242`，上游 vec `0x11` 状态机 `0xA9560` 未到达，故 **P1 未打通**，不宣称真机对端身份已证。未跑全量 `gate_all.sh`。见 [`r200_a_ser560_min_model.md`](../results/analysis/r200_a_ser560_min_model.md)。

## Round 201（2026-12-30，P1 §1 R200 上游 vec `0x11` / `0xA9560` 可达性）
- **选点**：承接 R200「30 s 自然链 0 笔 `[0x566]` TX 写」，纯只读取证定位上游 vec `0x11` 与 `0xA9560` 状态机是否可达。
- **静态**：vec `0x11` 槽 `0x0FFFB8=0x0809F0` 读 `[0x3F020]` 并 `call r0`；开机 `0xA8222/0xA8226` 装 `0xA9560`；`0xA9560` TX 门 `[0x45625]<[0x45622]` 成立才 `sth` 写 `[0x566]`；`ICR01=0x442`，C 模型无 `fr_request_irq(env_a,0x11,...)`。
- **动态**：`probe_r201_ser560_upstream_vec11_gate.py` **9 PASS / 0 FAIL**（30 s × 2 + 5 s 对照，全 `phase=spi`）：`[0x45622]=1`、`[0x45625]=0`、`[0x45623]=7`、`[0x4562C]=0x40` 三组一致自然就绪，而 `0x0809F0`/`0xA9560`/`0xA93AE` 三 PC 全 0 命中。
- **结论/边界**：TX 门 `(0,1)` 已自然满足，R200 缺口精确收敛为 **vec `0x11` 中断事件本身**，非缓冲未填充；不凭猜测新增 vec `0x11` 器件，P1 仍 OPEN。未跑全量 `gate_all.sh`。见 [`r201_ser560_upstream_vec11_gate.md`](../results/analysis/r201_ser560_upstream_vec11_gate.md)。

## Round 203（2026-12-30，P1 §1 writer1 门控闭包全镜像静态写者与 R191 / R184 / R195 两项勘误）

- **选点**：按 `KNOWN_ISSUES.md` §一.1「下一动作」对 `0xAF342` 四门字节与 `[0x44C90].bit1` 做全镜像静态闭包 + 同运行定向动态门态核验；仅用 `emu/fr_emu.py` 派生解码（`probe_r129.load_sites`）、`insns-impl.c` 掩码口径与既有只读 `stw`/`reglog-on-pc`，不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke。
- **静态（S1–S5）**：① `0xAF342` 门控块（`[0x44C90]` bit3/bit0、`[0x458DE]` bit7、`[0x3F767]==0`）纯函数谓词非恒真，放行路径 `0xAF362 bandh #7` + `0xAF36E int #0x40` 调 `sys_set_flg(10,0x2000)`；② **勘误 R191**：`0xAF342` 全镜像 0 直接 call/分支/立即数/函数指针引用，属 `0x8D38E ldi #0xAF30A` + `0x8D392 call @r12` 路径尾块并以 `0xAF370 ret` 与 `0xAF372` 三调用点 `0xAF0BE/0xAF5D8/0xAF750` 隔开；③ **勘误 R184/R195**：`[0x44C90].bit1` 存在 4 处真实置位写者 `0xB6A4C/0xB6A5A/0xB6A72/0xB6AA8`（`0xB5842 ldi #0xB6984` + `0xB5846 call @r12` 间接 callee，`0xB57F8` 以 r9=`0x44C90` 在 `0xB5848 btstl #2` 消费），R195 `+0x60` 窗口漏扫 0x1C2 字节外的 callee 致假阴性；④ `[0x44C90]` bit3/bit0/bit1 与 `[0x458DE].bit7` 置位/清零/测试全闭包，`[0x3F767]` 存在固件位写/清零与 `0x8CD14 stb`，非纯外部锁存位。
- **动态（D1–D5）**：`probe_r203_writer1_af342_gate_closure.py` **11 PASS / 0 FAIL**；75 s × 4 + 5 s 默认关，全 `phase=spi`/`error=None`（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` + `D300_B_TICK48=1`，无 `D300_TIMER_TICK`/`D300_CF`）。`stw 0x44C90` 14,850 写、bit1 置位 0 次，`0xB6A4C`/`0xB5848` 0 命中而 `0xAE564 bandl #D` 执行 2,474 次；`stw 0x458DE` 0 写且 `0xAF34C`/`0xAF354`/`0xAF35C` 0 命中；`stw 0x3F3FE` 4,725 写见 1 次 `0xAF376 0→2`（`0x9C958` bit2 切换 2,360）与 2,556 次 `0xADEDA` 检查点错开；`stw 0x3F767` 1 写值 0、2,542 次检查点；默认关 5 s `FR-STW=0`/`FR: REG=0`。本轮未启用 B 侧 `0x19EAA6` 采样，不对 cmd09 计数作断言。
- **排除假设与下一动作**：排除「`0xAF342` 为 `0xAF372` 直接上游门」「`[0x44C90].bit1` 全镜像无固件写者」「`[0x3F767]` 为纯外部锁存」「运行期 bit1 恒 0 归因于静态缺失」。下一动作：追 `0xAF372` 三调用者函数本地门控、追 `0xB57F8` 调用者闭包与 `0xB6984` 激活条件；并继续跟进 R202 的 A-vec `0x11` 外设请求线与 R188/R195 的安装后 UART1 vec `0x23` 外部信号。纯只读取证、底座含 g4b 诊断、非自然打通，未跑全量 `gate_all.sh`。见 [`r203_writer1_gate_closure_errata.md`](../results/analysis/r203_writer1_gate_closure_errata.md)。

## Round 202（2026-12-30，P1 §1 vec `0x11` ICR01 使能核验）
- **选点**：承接 R201「缺 vec `0x11` 事件」，先排除「固件未使能 ICR01」假设。
- **静态**：`#0x442` 全镜像仅 `0x8020A`/`0xF8220` 两处引用，均在 `ldi:8 #0x1A,r0` 初始化块内写 `0x1A`（level 26，非 `0x1F` 禁用）；`d300_icr.c` `ICRnn=vec 16+nn`、`max(raw & 0x1F, 16)`；`0xA81E4 borh #0x8` 置 `[0x562].bit7`。
- **动态**：`probe_r202_a_vec11_icr01_enable_audit.py` **7 PASS / 0 FAIL**（30 s × 2 + 5 s，`stw 0x440 len=48` + `reglog 0x0809F0`）：三组 `[0x442]=0x1A`、0 笔 `0x1F`，vec `0x11` ISR 全 0。
- **结论/边界**：ICR 已使能、TX 缓冲已就绪、槽回调已安装，P1 缺口唯一收敛为 **vec `0x11` 外设中断请求线**；不凭猜测新增器件或伪造 IRQ，P1 仍 OPEN。未跑全量 `gate_all.sh`。见 [`r202_a_vec11_icr01_enable_audit.md`](../results/analysis/r202_a_vec11_icr01_enable_audit.md)。

## Round 204（2026-12-30，P1 §1 `[0x44C90].bit1` 直接窗口假阴性勘误）
- **勘误**：本报告初版用「`#0x44C90` 立即数 +10 指令窗口」判「无固件写者/外部状态位」，漏扫跨函数间接 callee；采纳并发 R203 结论 `0xB5846 call @r12→0xB6984` 内 4 处 `borl #2 @r5(=0x44C90)` 确为固件写者，初版口径作废。
- **复核**：`probe_r204_writer1_44c90_direct_window_erratum.py` **7 PASS / 0 FAIL**（静态独立确认调用/写/消费链；动态 30 s × 2 + 5 s `stw 0x44C90 len=4`：写值 `{0x0,0x10,0x20,0x30,0x40,0x60}`、bit1 恒 0），与并发 R203「路径休眠 + `0xAE564` 活跃清零」一致。
- **边界**：不改 C/H/默认 env、不凭猜强置 bit1；纯只读取证、非自然打通、未跑全量 `gate_all.sh`。见 [`r204_writer1_44c90_direct_window_erratum.md`](../results/analysis/r204_writer1_44c90_direct_window_erratum.md)。

## Round 206（2026-12-30，P2 §4 FR80 UART1 连续异步 RX 线路 / 起始边沿 / 毛刺与时钟容差模型）

- **选点**：`KNOWN_ISSUES.md` §一.4 串口条目「RX 连续异步线路/起始边沿检测与噪声/时钟容差」；依据 MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13、Table 24-6/7/8、§24.4.8 BGR，在 R85 逐位 RX 波形与 R199 单帧逐位采样定时之上补齐连续线路/起始边沿/噪声与时钟容差层。
- **代码改动**：新增 `qemu-fr/hw/fr/d300_uart_rxline.c/.h`：连续电平段（≤64 段，相邻同电平合并）、空闲→起始边沿检测（只接受前段空闲且起始电平持续 ≥ `min_active_ns`）、`rx_bit_ns=bit_ns+bit_ns*ppm/1e6`、逐位中点采样、起始位中点非起始电平拒绝伪起始、复用 R199 `d300_uart_rxtiming_eval` 解码/PE/FRE；自检 13 条（8 干净帧 + 双帧连续 + 毛刺过滤 + 未过滤毛刺伪起始 / ±20% 时钟 3 条反事实）。`nikon_d300.c` A-CPU UART1 新增默认关 `D300_A_UART_RX_LINE=1`（`reg_size>=16` 且需 `D300_A_UART_BGR_TIMING=1`）、`_CLK_PPM` 与 `_SELFTEST`，RX 路径输出 `RX-LINE PLAN/SAMPLE/FRAME`、拒绝 `REJECT`、缺 BGR `SKIP`；`meson.build` 纳入；中英 `device-env-vars` 同步。`rx_line==0` 时默认路径逐字节零改动，不接管数据路径/IRQ、无新定时器。
- **验证**：`probe_r206_uart_rx_line.py` **29 PASS / 0 FAIL**（静态 13：API/手册锚点、接线、meson、中英 env、独立 Python 规格 13 条 0 失配、毛刺阈值 300/301 ns、`rx_bit_ns` 边界、±5%/±20% 反事实分离；动态 16：`_SELFTEST=1` 13/13 PASS、16 MHz 注入 4 帧逐采样点/解码/误码 0 失配、8 MHz 位周期 2×、`CLK_PPM=200000` 采样漂移（固件 SMR `0x4f` MSB-first 下首帧 0x55→0x2B）、默认关同刺激 0 条 RX-LINE 行而 4 条 `rx 0x..` 正常）。快速回归：`--spi-selftest` 30/30、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、R199 23 PASS、R190 27 PASS、R85 20 PASS、`audit_assertions.py` PASS（369 个探针文件 0 FAIL / 76 WARN）、`audit_boundaries.py` 通过、`audit_docs.py` 0 断链/0 超限/0 重复标题；未跑全量 `gate_all.sh`。
- **结论/边界**：诊断级虚拟连续线路模型，不接管 UART1 数据路径/IRQ、无新定时器、不改客户机 RAM/字节流、不驱动真实引脚；§4 串口条目保持 `[OPEN]`，RX 连续线路/起始边沿/毛刺/时钟容差边界收窄，真机 Φ、硅级电压/停止位电气时序、TX FIFO 逐字节与移位寄存器电平绑定、FIFO 多字节排队溢出回传仍开放。见 [`r206_uart_rx_line.md`](../results/analysis/r206_uart_rx_line.md)。

## Round 205（2026-12-30，P1 §1 `0xB57F8` 间接写者链门控激活与 `0xAF372` 三调用点）
- **选点**：承接 R203/R204，静态+定向动态核验 `[0x44C90].bit1` 间接写者链 `0xADF34`/`0xAE014→0xB57F8→0xB5846→0xB6984` 的门控激活条件与 `0xAF372` 三调用点可达性。
- **静态**：`0xB57F8` 三重门 `[0x44C93]`/`[0x458F0]`/`[0x458F1]` 的 bit7 须全 0 才到 `0xB5846`（真值表仅 `(0,0,0)` 放行）；两处调用者均位于 `0xADEE8 wai_flg(10,0x4400,2)` 下游；`0xAF372` 三调用点中 `0xAF0BE` 属 `0xAF30A` 尾块、`0xAF5D8` 须 `[r10].bit3==0`、`0xAF750` 须 `[0x3F404]` 掩码 `0x40` 且 `[0x44CFC]` 递减到 0。
- **动态**：`probe_r205_writer1_b57f8_indirect_gate_activation.py` **12 PASS / 0 FAIL**（75 s × 4 + 5 s 默认关，全部 `phase=spi`/`error=None`，`b_count=572/572/572/572/155`）：三重门自然写 `[0x44C93]∈{0,4,8}`、`[0x458F0]∈{0,1}`、`[0x458F1]∈{0,8}` 全不置 bit7（非阻塞），`0xADF34`/`0xAE014`/`0xB5810`/`0xB5846`/`0xB6984` 全 0 命中；`0xAF750` 在两次 75 s 中稀疏自然命中 1 次（step `3,870,635,708`，`[0x44CFC]` 自然写 4→0），`0xAF0BE`/`0xAF5D8` 全 0。
- **结论/边界**：`[0x44C90].bit1` 恒 0 是 writer1 OR 等待未解锁的后果而非独立根因；`0xAF750` 为 `[0x3F3FE].bit1` 稀疏脉冲提供自然上游。纯只读取证、底座含 g4b、非自然打通、未跑全量 `gate_all.sh`。见 [`r205_writer1_b57f8_indirect_gate_activation.md`](../results/analysis/r205_writer1_b57f8_indirect_gate_activation.md)。

## Round 207（2026-12-30，P1 §1 writer1 flag10 `0x4400` 双窗上游派发链）
- **选点**：承接 R205，闭合 `0xADEE8 wai_flg(10,0x4400,2)` 两扇自然置位窗口的上游派发链并复核等待点可达性。
- **静态**：窗口 A `0x805D2→0x805D6/0x805DA→0xAF61C→[0x458FE]4→0→0xAF648 set_flg(10,0x4000)`；窗口 B `0xAF3D2` 装 `[0x3F064]=0xAF79C`、vec `0x21` ISR `0x080CCC` 派发、`[0x20D]&7==3` → `0xAF7B6 set_flg(10,0x0400)`；窗口 C `0x80980→0xAF756` 置 `0x200/0x100` 非 0x4400 位。
- **动态**：`probe_r207_writer1_flag10_4400_unlock_chain.py` **11 PASS / 0 FAIL**（75 s × 4 + 5 s 默认关，全 `phase=spi`）；`0xAF648`/`0xAF7B6` 各 1（step 3,698,289,174 / 3,805,643,070，`r0=3` 证 `[0x20D]&7==3`），`r207_b_chain` 同运行闭合 `0xAF3D2`→`0x080CCC`→`0xAF7B6`，而 `0xADEE8`/`0xADEF6` 全 0、`0xADEDA` 200 次。
- **结论/边界**：独立复现 R183（去掉合成 B tick）：OR 条件满足两次，writer1 仍阻塞在上游检查门而非 flag10 等待；窗口 B 完成码由默认关 `D300_A_DMA208` 诊断模型写入。纯只读取证、非自然打通、未跑全量 `gate_all.sh`。见 [`r207_writer1_flag10_4400_unlock_chain.md`](../results/analysis/r207_writer1_flag10_4400_unlock_chain.md)。

## Round 208（2026-12-30，P1 §1 A 侧默认关 FRT_BE 最小模型与 SER560 串联验证）
- **输入**：用户给出的启动先后顺序（`0x0A7F7A` 装 `[0x3F0E4]=0x0A92E8`、`0x0A7F98..0x0A7FB4` 武装 `[0xAA]=[0xBE]+[0x41834]`、`0x0A7FC6 wai_flg(4,0x780,2)`）。
- **模型**：`qemu-fr/hw/fr/nikon_d300.c` 紧邻 `D300ASer560` 新增默认关 `D300AFrtBe`：`[0xAA..0xAB]` 比较与 `[0xBE..0xBF]` 自由运行计数双 2B 大端窗口，`[0xAB].bit5(0x20)` 武装虚拟时钟（1000 us），`(cnt&0x1FFF)==(cmp&0x1FFF)` 请求 A `vec 0x3E`/`lvl 0x1A`；5 旋钮登记中英文 env 文档；`-Werror` 构建 0 告警。
- **动态**：`probe_r208_frtbe_ser560_chain.py` **10 PASS / 0 FAIL**（40 s × 4 + 5 s 默认关）：三组开模型均 `#1 cnt=0x0271 cmp=0x0271`，纯底座 `0x08129C` vec `0x3E` ISR 自然命中 1 次；但 `[0xB1]` 自然写仅 `{0x0,0x20,0x22,0x32,0x33}`，未满足 `0x0812B2/0x0812BA` 的 `0x40|0x10=0x50` 门，`0x0A92E8` 与 `0x0A93AE` 全 0，P1 仍 OPEN。
- **边界**：非自然打通、周期为模型参数、真机 FRT 输入时钟未证；下一步定位 `[0xB1].bit4/bit6` 自然写者。未跑全量 `gate_all.sh`。见 [`r208_frtbe_ser560_chain.md`](../results/analysis/r208_frtbe_ser560_chain.md)。

## Round 209（2026-12-30，P1 §1 `[0xB1].bit4/bit6` 门控写者闭包）
- **选点**：承接 R208，全镜像闭合 `[0xB1]` 写者以区分 bit4/bit6 的固件与外部归属。
- **静态**：FR30 位掩码口径地址寄存器前向跟踪：17 处 `bor*` 中置 bit4(`0x10`) 仅 `0xAF470`/`0xE1BC8`（均属 FRT `[0xBE]`/`[0xA8]` 尾块），置 bit6(`0x40`) 0 处；`stb/sth/st` 直接写 0 处；31 处 `bandh` 掩码∈`{0x70,0xB0,0xD0,0xE0}` 仅保留或清 bit6；`[0x3F0E4]` 14 处写；门真值表仅 `0x50` 放行。
- **动态**：`probe_r209_b1_bit6_external_latch_audit.py` **9 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 默认关）：`0xAF470` 19 次（5 s 对照 2 次）、`0xE1BC8` 0，`[0xB1]∈{0x20,0x22,0x32,0x33}` 无 bit6；`0x08129C`=1 而 `0x0812CC`/`0x0A92E8`=0，`[0x3F0E4]∈{0x0,0x0A92E8}` 保住开机回调。
- **结论/边界**：bit4 固件自然置位，bit6 归入外部锁存位（同 R151 bit7/R193 `[0x6].bit2`）；R208 链精确阻塞于 `[0xB1].bit6`，不凭猜强置。纯只读取证、非自然打通、未跑全量 `gate_all.sh`。见 [`r209_b1_bit6_external_latch_audit.md`](../results/analysis/r209_b1_bit6_external_latch_audit.md)。

## Round 211（2026-12-30，P1 §1 `[0xB1]` 精确掩码闭包与 vec `0x3E` 一次性 IRQ 时序错配）
- **选点**：承接 R209，按 `insns-impl.c` 精确掩码重算 `[0xB1]` 全镜像位操作（补 `bandl`/`bandh` 半字节强制位与 `borl` 低半字节口径），并核验 FRT 一次性 IRQ 与 bit4 自然置位的步数时序。
- **静态**：`emu/fr_emu.py` 派生 TABLE 线性解码 233,072 条；17 处 `bor*` 置位掩码并集 `{0x01,0x02,0x10,0x20}`（bit6 0 置位，bit4 仅 `0xAF470`/`0xE1BC8`）；50 处 `band*` 中仅 4 处 `bandh #0xb`（掩码 0xBF：`0x0812C2`/`0xAF46E`/`0xAF494`/`0xE1B9C`）清零 bit6、46 处保留；19 处 `btst*` 仅 `0x0812B2` 测 bit6；无 `dmov*`/字节/字直接写（`0xAAA62 ldi:8 #0xb1,r0` 是数据常量）；`0x0A7F7A/7E/82` 装 `[0x3F0E4]=0x0A92E8`。
- **动态**：`probe_r211_b1_bit4_bit6_gate_mask_timing.py` **12 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 默认关，全 `phase=spi`/`error=None`）：`[0xB1]∈{0x20,0x22,0x32,0x33}` 恒无 bit6；唯一 FRT 匹配 `#1 cnt=0x0271 cmp=0x0271` 触发 vec `0x3E` ISR `0x0812B2` 于 step `1,309,002,544`（`r0=0xB1`，`[0xB1]=0x22`），`0x0812CC`/`0x0A92E8` 全 0；`0xAF470` 19 次且首次 bit4 置位在 step `3,772,650,652`，晚 **2,463,648,108 步（≈2.46e9）**，一次性 IRQ 无法回头放行回调；默认关对照 0 banner/0 IRQ/0 门命中。
- **结论/边界**：R209 的「31 处 bandh」按精确掩码细化为「50 处 band*（4 清/46 保留）」并修正 `borl` 掩码口径；排除「仅补 bit6 或仅等 bit4 即可打通」假设，下一动作须同时考虑 `[0xB1].bit6` 真机源与 FRT 一次性 IRQ 重装。纯只读取证、非自然打通、未跑全量 `gate_all.sh`。见 [`r211_b1_bit4_bit6_gate_mask_timing.md`](../results/analysis/r211_b1_bit4_bit6_gate_mask_timing.md)。

## Round 210（2026-12-30，P1 §1 flag10 五等待者模式分派表 `0xE6CC8`）
- **选点**：承接 R207/R209，追 5 处 `wai_flg(10,0x4400,2)` 等待者的入口分派与 R205 `0xB57F8` 调用者休眠的更上游原因。
- **静态**：`0xAEBAA` 分派器 `idx=0x20-[0x3F4CA]` 查 32 项表 `0xE6CC8`，表项 0/1/2/6 为 `0xAEBC4`/`0xAEC84`/`0xB57F8`/`0xAED1E`（覆盖 3 个等待者与间接 bit1 写者链）；`[0x3F4CA]` 全镜像 10 处 `ldub` 读取、0 处固件写入 → 外部模式字节；`0` 时 idx32 越界读 `0x22A30000`，仅 `1..0x20` 有效。
- **动态**：`probe_r210_flag10_mode_dispatch_3f4ca.py` **8 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 默认关）：`[0x3F4C8..0x3F4CB]` 仅开机 `0x80518` 写 0，`0xAEBBE`/`0xAEBC4`/`0xB57F8`/`0xAEC6A`/`0xAED10`/`0xAEDE6`/`0xADEF6` 全 0 命中。
- **结论/边界**：3 个 flag10 等待者与 R205 间接写者链共享外部模式选择，纯底座模式字节恒 0 使分派器不可达；下一步定位 `[0x3F4CA]` 真机模式源。纯只读取证、非自然打通、未跑全量 `gate_all.sh`。见 [`r210_flag10_mode_dispatch_3f4ca.md`](../results/analysis/r210_flag10_mode_dispatch_3f4ca.md)。

## Round 212（2026-12-30，P2 §4 FR80 UART1 TX FIFO 逐字节与移位寄存器电平绑定）
- **选点**：承接 Round 84 逐位 NRZ/INV 波形与 Round 92/95 双 FIFO 调度，收窄 §一 P2 §4 串口「TX FIFO 逐字节与移位寄存器电平绑定」遗留。
- **模型**：新增 `qemu-fr/hw/fr/d300_uart_txfifo_bind.c/.h` 与默认关 `D300_A_UART_TXFIFO_BIND=1`（仅 A-CPU UART1、需 `D300_A_UART_DUALFIFO=1`，观测自然 TX 移位需 `D300_A_UART_TX=1`，位宽换算需 `D300_A_UART_BGR_TIMING=1`，附 `_SELFTEST=1`）：FSEL 选中 TX FIFO 的入队/移位弹出/FCR0 清除输出 `TXFIFO-BIND op=enqueue/shift/flush`，shift 行绑定 `byte/smr/escr/q_before/q_after/bps/bit_ns/bits/frame_ns/start_ns/end_ns/levels=[...]`；`plan_frame`/`shift_plan` 纯函数与 11 条自检（8 帧格式 + 非法 bit_ns + FIFO 顺序 + FSEL 路由）。
- **动态**：`probe_r212_uart_txfifo_bind.py` **34 PASS / 0 FAIL**：11/11 自检 PASS；16 MHz 自然 `05 00` 流量 40 enqueue/19 shift/81 flush/0 invalid 状态机重放 0 失配，首帧 `SMR=0x4f`（MSB-first）`0x05`→`levels=[0 0 0 0 0 0 1 0 1 1]`、`bps=1000000`/`bit_ns=1000`/`frame_ns=10000`；8 MHz 反事实 `bps=500000`/`bit_ns=2000`/`frame_ns=20000` 为 2× 且电平不变；默认关同刺激 0 条 TXFIFO-BIND 行而 DUALFIFO tx-shift 6 条；未开 DUALFIFO 门控 0 行。
- **边界**：诊断级虚拟绑定，不驱动真实引脚、不改变 FIFO 弹出结果/IRQ/RAM/字节流；不自动推进多字节移位队列；真机 Φ、硅级电压/停止位电气时序、FIFO 多字节排队溢出回传仍开放；未跑全量 `gate_all.sh`。见 [`r212_uart_txfifo_bind.md`](../results/analysis/r212_uart_txfifo_bind.md)。

## Round 213（2026-12-30，P1 §1 RealOS Task 9 `[0x458D9]` 五路门控与 `[0x3F4CA]` 消费者闭包）
- **选点**：承接 R210，追 `0xAEBAA` 模式分派器的唯一引用，闭合 `[0x3F4CA]` 消费者语义与上游必要门。
- **静态**：`[0x3F4CA]` 7 处 `ldi:20`/10 处 `ldub`/0 处固件写；除 `0xAEBAA` 外 6 处消费者语义闭合（服务参数 `(2<<8)|mode`、`mode&1`、0..4 五路写 `[0x3FCA2]`、传参 `0x81302`、非零置 bit3）。`0xAEBAA` 唯一立即数引用 `0xAD7AC` 位于 RealOS Task 9 入口 `0xAD74E`（任务描述表头 `0xFE00C=0x000C001C`、stride `0x1C`，`0xFE0F0` w1=tid9/prio3、w4=`0xAD74E`、w5=`0x46B54`）；精确解码 `0xAD74E` 位合并（`[0x458D9]` bit5..7←`(r4>>8)&7`、bit2..4←`r4&7`）与 `sel=[0x458D9]>>5` 五路分派（`{0,1}->0xADE7E`、`2->0xB7F6E`、**`3->0xAEBAA`**、`{4..7}->0xAEE00`），`sel==3` 为与 `[0x3F4CA]∈[1,0x20]` 并列的独立必要门。
- **动态**：`probe_r213_task9_458d9_gate_closure.py` **12 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 默认关）：`0xAD74E` 自然命中 1 次 `r4=1`、只读 `splog` `[SP]=0`/`r15=0x46BA0` 用户栈入口，`[0x458D9] 0->4` 与静态公式逐位吻合、`sel` 恒 0、`0xAD79E`/`0xAEBAA` 与 6 消费者全 0；`[0x3F4C8..0x3F4CF]` 仅开机 `0x80518` 写 0，`[0x3F4CA]` 恒 0（idx32 越界）。
- **结论/边界**：排除 `0xAD74E` 为死代码的静态误判；纯只读取证，不外推 `[0x3F4CA]`/`[0x458D9].bits5..7` 真机源、不伪造模式值或分派，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r213_task9_458d9_gate_and_mode_byte_consumers.md`](../results/analysis/r213_task9_458d9_gate_and_mode_byte_consumers.md)。

## Round 214（2026-12-30，P1 §1 A UART1 vec `0x23` 自然派发与 `/install` 改写链闭包）
- **选点**：承接 R188/R195，核验「`/install 0x8EC2A` 后缺自然 vec `0x23` 事件」口径，闭合向量/ICR/槽位与 `/install` 调用链。
- **静态**：向量表 `vec 0x23→0x080D8A`、ICR `[0x453]=0x1A`（冷/热两份初始化 `0x80286`/`0xF829C`）；`0x080D8A` 按槽 `[0x3F074]` 派发，全镜像跟踪 12 读/13 写（开机 `0xA67E4` 装 `0xA6938`、`0x8EC2A` 装 `0x8ED40`、`0x8ECEC` 清槽）；`0xA67EE` 置 `[0x8F].bit0`（FCR0.FE2），QEMU `d300_a_uart_rx_cb` 需 `(regs[0x0f]&1)` 且 `cnt>=max(regs[0x0c],1)`；`/install` 链 `0x8C50C(r8!=0,[r10]==8)→0x8C522/8C530 call 0x8EB2C→0x8EB48 wai_flg(2,0x4000,3)→0x8EB52 call 0x8EBA0→0x8EC2A` + `0x8EB70 set_flg(7,0x2000)`。附勘误 R202：vec `0x11` ICR 为 `[0x441]` 而非 `[0x442]`（后者属 vec `0x12`，两者同为 `0x1A`）。
- **动态**：`probe_r214_uart1_vec23_install_gate_closure.py` **10 PASS / 0 FAIL**（纯底座 40 s × 3 + 5 s 全默认关）：`0x080D8A` 自然命中 7 次（5 s 零诊断模型对照同为 7 次），`[0x3F074]` 仅 `{0x0,0xA6938}`；`[0x8F]` 周期 `0x0→0xC→0xD→0xF→0x0`、`[0x8C]` 写 `{0x2,0xE}`；`/install` 7 PC 全 0 命中。
- **结论/边界**：勘误 R188/R195「缺自然 vec `0x23` 事件」，真实缺口为 `/install` 改写链上游 `0x8C50C`/`0x8EB48` 自然触发源；纯只读取证、非合成 IRQ/flag、未跑全量 `gate_all.sh`，P1 仍 OPEN。见 [`r214_uart1_vec23_install_gate_closure.md`](../results/analysis/r214_uart1_vec23_install_gate_closure.md)。

## Round 215（2026-12-30，P1 §1 Task 9 `sel==3` 必要门的完整静态闭包与定向动态核验）
- **选点**：承接 R213「`sel==3` 与 `[0x3F4CA]∈[1,0x20]` 为两道独立必要门」与 R210，闭合第一道门 `[0x458D9].bits5..7` 的固件来源；不臆断外部模式源、不伪造 stacd/IRQ/flag。
- **静态（全镜像 233,072 条线性解码 + 地址寄存器前向跟踪）**：`[0x458D9]` 16 处 `ldi:20`/13 处读、3 处 `stb` 写者（`0xAD772`/`0xAD78A`/`0xAD962` 为 `jmp:d 0xADE08` 延迟槽）、2 处 `bandl #0xC` 清零、8 处 `btsth #0xE`（掩码 `0xE0`）只读测试 `sel`、1 处 `btstl #0x3`；仅 `0xAD772` 经 `(r4>>8)&7 << 5` 可改写 `bits5..7`，其余 `stb` 经 `&0xE3` 或 `(old&0xFC)|1` 保留 `sel`。全镜像 108 处 `sys_sta_tsk`（svc -23）tid 全为立即数、0 处计算 tid，6 处 tid=9 的 stacd 为 `0x1/0x101/0x1/0x302/0x10c/0x20b` → `sel=0/1/0/3/1/2`，唯一 `0x8A62E`（`stacd=0x302`）合并得 `[0x458D9]=0x68`、`sel=3→0xAEBAA`；位于函数 `0x8A5CC`（`0x3F4C8` 表扫描 + `#0x3F` 门 + `svc -40`），0 处代码引用、唯一原始 4B 字在命令描述符表 `0xE3CE4`（tag `0x45530001`）。`[0x3F4CA]` 复核仍 10 读/0 写/0 位操作。
- **动态**：`probe_r215_task9_stacd_sel3_closure.py` **12 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 默认关，与 R213 同底座）：三组全 `phase=spi`/`error=None`，`0x8A62E` 与 `0x8A620 svc -40`/`0x8B03E` 全 0；`0xAD74E` 两组自然命中 1 次（r4=1），`[0x458D9]` 写值 `{0,1,4,0x10,0x11}` 子集、`sel` 恒 0、无 `0x68`、`0xAEBAA` 全 0；`[0x3F4CA]` 仅开机 `0x80518` 写 0。
- **结论/边界**：闭合 `sel==3` 固件侧唯一武装链 `0xE3CE4 描述符→0x8A5CC→0x8A62E sta_tsk(9,0x302)→0xAD74E→0xAEBAA`，排除「其它 `bor*`/直接写置位 `bits5..7`」与「其它 tid=9 启动参数武装 `sel==3`」假设；已排除假设与下一动作：追 `0xE3CE4` 描述符表分派器激活条件，再与 `[0x3F4CA]` 第二道门及 R214 `/install 0x8C50C` 上游联立。纯只读取证、未跑全量 `gate_all.sh`，P1 仍 OPEN。见 [`r215_task9_stacd_sel3_closure.md`](../results/analysis/r215_task9_stacd_sel3_closure.md)。

## Round 216（2026-12-30，P1 §1 Task 4 入口 `stacd` 早退门与 `/install` 可达性闭合）
- **选点**：承接 R214，追 `0x8C50C` 所在函数入口，闭合 `/install` 处理函数 `0x8EB2C` 的最上游激活门。
- **静态**：`0x8C486` 为 RealOS Task 4 入口（表 `0xFE064`：tid4/prio4、栈 `0x46600`）；`0x8C494..0x8C49E` 计算 `r0=(stacd&0x3F)-5` 并 `btsth #0x8`（掩码 `0x80`）判负，`(stacd&0x3F)<5` 走早退 `0x8C57E`，绕过 `0x8C50C`/`0x8EB2C`；早退路径调用 `0x8E134` 与 `0x8C600 set_flg(1,0x8000)` 并清 `[0x3FF5F]=0`，主路径在 `[0x3FF5F]==8` 与 `!=8` 两分支均调 `0x8EB2C`（仅次序不同）；23 处 `sys_sta_tsk(4,stacd)` 真值表非恒真（`0x8082` 早退、`0x6`/`0x30`/`0x31`/`0x832` 通过）；`flag2 0x4000` 仅 3 处 `sys_set_flg`（`0x81442`/`0xA63A0`/`0xA63D6`）。
- **动态**：`probe_r216_task4_stacd_install_entry_gate.py` **10 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 全默认关）：Task 4 入口 `0x8C486` 仅 1 次 `r4=0x8082`，`0x8C49E` 见 `r8=0x2`，主路径 `0x8C50C` 0 命中；`flag2 0x4000` 自然置位 2 次；`[0x3FF5F]` 仅 `{0x0,0x3}`。
- **结论/边界**：子项 ① 阻塞精确定位为 Task 4 自然 `stacd=0x8082` 触发早退门；可通过早退门的 `sta_tsk(4,*)` 站点为何未自然到达仍未证，不外推、不伪造 stacd/flag，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r216_task4_stacd_install_entry_gate.md`](../results/analysis/r216_task4_stacd_install_entry_gate.md)。

## Round 217（2026-12-30，P1 §1 Task 4 两条启动通道分流与 Task 1 G6 合流）
- **选点**：承接 R216，按启动通道闭合全镜像 23 处 `sys_sta_tsk(4,stacd)`，定位可通过 `stacd` 门站点的上游。
- **静态**：恰 5 处通过 `(stacd&0x3F)>=5`（`0x8C842`=0x8085、`0x8CF3E`=0x30、`0x8CF7E`=0x31、`0x8CFC0`=0x832、`0x8CFFC`=0x6）全在 `0x8C712`；`0x8C712` 仅 4 处立即数引用（`0x81962/0x8196A`/`0x820C8/0x820D0`）且均紧随 Task 1 G6 `wai_flg(1,0x4000,2)`（`0x8195E`/`0x820C4`）；自然通道 A `0x81544/0x8154C→0x8C7BE(r4=0/1)` r4==0 写 `[0x3FF5F]=3`、保留掩码 `0xFFFFFDFF`/`0xFFFF7FFF` 清 `flag7 0x200`/`flag1 0x8000`、`0x8C7F4 sta_tsk(4,0x8082)` → 早退 `0x8C57E`。
- **动态**：`probe_r217_task4_two_start_channels_g6_closure.py` **9 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 全默认关）：通道 A `0x81544`=1/`0x8C7BE`=2/`0x8C7F4`=1、`[0x3FF5F]∈{0,3}`；G6 与 `0x8C712` 全 0 命中 → 5 处可通过门站点自然不可达。
- **结论/边界**：`/install` 链与 Task 1 G6 合流；G6 `flag1 0x4000` 在纯底座无自然写者（R170 `0xAF6B6` 仅诊断底座可达），不外推、不伪造 flag，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r217_task4_two_start_channels_g6_closure.md`](../results/analysis/r217_task4_two_start_channels_g6_closure.md)。


## Round 218（2026-12-30，P1 §1 `0xE3CE4` “ES”描述符分派器激活条件与 `[0x3FE66]` 闭包）
- **选点**：承接 R215 的 `0xE3CE4` 唯一原始引用与 R210/R213 的 `[0x3F4CA]` 模式门，追描述符表分派循环入口与索引写者。
- **静态**：命令描述符表 `0xE3C5C` 为 53 项×12B（idx0..52，末项 `0xE3ECC`，`0xE3ED8` 零终止；勘误 R44 的 51 项）；idx11 `0xE3CE0` tag `0x45530001`（“ES”）/handler `0x8A5CC`（`0xE3CE4` 是 `+4` handler 槽）；Task2 入口 `0x89632` 门 `[0x3F5D2].bit0==0` 且 `[0x3FE6A].bits1|2==0` 才调 reader1 `0x898AA`，reader1 以 `[0x3FE66]`×12 查表并 `call [entry+4]`；`[0x3FE66]` 全镜像 1 处 `ldub`（`0x898B0`）/2 处 `stb`（`0x89AAA`/`0x89C6E`）仅来自解析器 `0x89A26`/`0x89BEA` 的 `0x89AD2` tag 查表；4 处 `sys_sta_tsk(2,0)`（`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`）；handler 仅 `0x20<=[0x3F4CA]<=0x3F` 到 `0x8A62E sta_tsk(9,0x302)`，与下游 `0xAEBAA` 有效索引 `1..0x20` 交集唯一 `mode==0x20`；勘误 `[0x3F4CA]` 存在派生写者 `0x8A646=5`（`0x3F4C8+2`，`0x40..0x5F` 分支）。
- **动态**：`probe_r218_e3ce0_dispatcher_activation.py` **17 PASS / 0 FAIL**（纯底座 40 s×5 + 5 s 默认关）：五组 40 s 均自然进入 FRT_BE vec `0x3e`；Task2 入口/两门后调用、两解析器/查表、两写者/`0x8A5CC`、4 处创建点、`0x8A646`/`0x8A62E` 全部 0 命中。
- **结论/边界**：阻塞位于 Task2 启动/协议帧上游而非 `0x8A5CC` 内部；不伪造 parser 输入、不写 `[0x3FE66]`、不强置 `[0x3F4CA]`，未跑全量 `gate_all.sh`，P1 仍 OPEN。见 [`r218_e3ce0_dispatcher_activation.md`](../results/analysis/r218_e3ce0_dispatcher_activation.md)。

## Round 219（2026-12-30，P1 §1 G6 `flag1 0x4000` 写者闭包与 R170 勘误）
- **选点**：承接 R217，闭合 Task 1 G6 `flag1 0x4000` 全镜像写者，核验 R170「自然写者 `0xAF6B6`」归因。
- **静态**：全镜像仅 3 处 `sys_set_flg(1,0x4000)`（`0xADFC2`/`0xAF6B6`/`0xB6664`）与 2 处 `wai_flg(1,0x4000,2)`（`0x8195E`/`0x820C4`）；`0xAF6B6` 所在 `0xAF64C` 唯一引用 `0x8062E`，被 `0x80588` 的 `0x8062A btsth #0x8,r10`（掩码 `0x80`）门控，而 `r10` 由 `0x80596` 装入常量 `0x3F404`（`&0x80=0`）→ 不可达；另两处受 `0xADFB4 wai_flg(4,0x4,2)` 与 `0xB65F8 btsth #0x8,[0x458F0]` 门控。
- **动态**：`probe_r219_flag1_4000_writer_closure_and_af6b6_erratum.py` **8 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 全默认关）：3 处写者全 0；`0x80588`=20,846、`0x805DC` 全量 `r10` 恒 `0x3F404`（20,920 次）、`0x8062E`=0。
- **结论/边界**：勘误 R170，`flag1 0x4000` 纯底座无自然写者，G6 与 `/install` 链同陷饥饿；不外推真机源、不伪造 flag，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r219_flag1_4000_writer_closure_and_af6b6_erratum.md`](../results/analysis/r219_flag1_4000_writer_closure_and_af6b6_erratum.md)。

## Round 220（2026-12-30，P1 §1 `0xADFC2` 回调 `0xAD430` 的 vec `0x19` 共享槽窗口闭包）
- **选点**：承接 R219，追 `0xADFC2 sys_set_flg(1,0x4000)` 回调的注册与派发门，精确化「`wai_flg(4,0x4,2)` 门控」口径。
- **静态**：回调 `0xAD430` 由 `0xAD016→0xAD408(r4=1)→0xAD67C` 装入 vec `0x19` ISR `0x080B78`（ICR `[0x449]=0x1A`，冷热两份 `0x80236`/`0xF824C`）的共享槽 `[0x3F040]`；`0xAD430` 内 `0xADF72 btsth #0xE,r0`（掩码 `0xE0`）判 `[0x458D9].bits5..7`，`sel==0` 后 `0xADF7C` 常量 `r0=0x3F0EA` 使 `0xADF80 btstl #0x2,r0` 恒真并 `0xADF82 bne` 跳过 `0xADFB4 wai_flg(4,0x4,2)` 直达 `0xADFC2`。
- **动态**：`probe_r220_ad430_vec19_slot_window_closure.py` **10 PASS / 0 FAIL**（纯底座 40 s × 2 + 5 s 全默认关）：vec `0x19` 自然 78 次，派发目标仅 `{0xACAFE,0xAD4F4}`；`[0x3F040]` 全量写仅取 `{0,0xACAFE,0xAD430,0xAD4F4}`，窗口交叉统计证 `0xAD430` 175 窗口 0 次 ISR，`0xACAFE` 16 窗口 74 次、`0xAD4F4` 4 窗口 4 次；`0xAD016` 自然 11 次、`[0x458D9]=0x4`（`sel=0`），`0xAD430`/`0xADFC2` 仍 0。
- **结论/边界**：R219 等待门归因精确化，真实阻塞为 `0xAD430` 槽窗口与 vec `0x19` 触发互斥；vec `0x19` 真机源与窗口调度条件未证，不外推、不伪造 flag/IRQ，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r220_ad430_vec19_slot_window_closure.md`](../results/analysis/r220_ad430_vec19_slot_window_closure.md)。

## Round 221（2026-12-30，P1 §1 vec `0x19` 触发源归因与 R220「自然命中」勘误）
- **选点**：承接 R220，追 78 次 vec `0x19` ISR `0x080B78` 的真实触发源，核验「自然命中」措辞。
- **静态**：`d300_ab_bridge.py:854` A 侧默认环境硬编码 `D300_A_RLT50=1`、`D300_A_RLT50_DELAY_US=500000`；`nikon_d300.c:393/419/475/495/713` RLT50 `0x0050..0x0057` 默认 `vec=0x19/lvl=0x10`，到期 `fr_request_irq` 并打 `FR-A-RLT50: TMRLR=... fire #N → vec=0x19`；A 全 256 向量仅 `0x19→0x080B78`，且 `0x080B78` 全镜像 0 处直接 call/分支引用。
- **动态**：`probe_r221_vec19_rlt50_diagnostic_source_erratum.py` **6 PASS / 0 FAIL**（40 s 开/关对照 + 5 s）：RLT50 开时 fire=79、受理 vec `0x19`=79、`0x080B92`=79、`0xAD430` 175 窗口内 0 次；`watch_a` 设 `D300_A_RLT50=0` 后三者全 0、`0xAD430`/`0xADFC2` 全 0、B→A 流量 331→9。
- **结论/边界**：R220 的 78 次中断为桥接默认诊断 RLT50（500 ms）合成周期中断而非自然事件，`0xAD430` 在当前底座无自然 vec `0x19` 源；真机 Reload Timer ch.0 周期（KI#191）与窗口重合条件未证，不外推、不伪造 IRQ/flag，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r221_vec19_rlt50_diagnostic_source_erratum.md`](../results/analysis/r221_vec19_rlt50_diagnostic_source_erratum.md)。

## Round 222（P1 §1 Task 2 四处 `sys_sta_tsk(2,0)` 的 vec `0x1B` / `[0x3F048]` 挂接与 A UART0 建模缺口）
- **选点**：核验用户提供的 4 处 Task 2 启动点、函数表与两套串口解析器链，定位自然事件缺口。
- **静态**：4 处 `sys_sta_tsk(2,0)` 精确站点 `0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`；`0x89BD4∈0x89B60`（首个 vec `0x1B` RX ISR，非 `0x89BEA`）；`0x8199A` 入口（`0x81998` 为 `ret:d` 延迟槽），`0x819C6 btstl #0x8,r8` 判 `[0x3F0EA].bit3`（非 `[0x3F40A]`）；vec `0x1B→0x080BD4`、ICR `[0x44B]=0x1A`，槽 `[0x3F048]` 7 处引用，安装点含 `0x89858→0x89BEA`/`0x89A12→0x89B60`；`0xE3C5C` idx11 `"ES"`=`0x45530001`/`0x8A5CC`、idx45 `"SS"`=`0x53530000`/`0x8B036`；QEMU A UART0 `0x60..0x67` 由 `D300_A_UART` 门控未建。
- **动态**：`probe_r222_task2_sta_vec1b_uart60_closure.py` **11 PASS / 0 FAIL**（纯底座 40 s × 4 + 5 s 全默认关）：vec `0x1B` ISR `0x080BD4`/`0x89B60`/`0x89BEA` 全 0，`[0x3F048]` 仅 `{0,0x88A96}`；4 处启动点、两 `[0x3FE66]` 写者、`0x8199A`/`0x8136C`/`0x813B4` 全 0；`[0x3F0EA]∈{0,0x10,0x30}` bit3 恒 0；unimp 仅见 `[0x00080]`/`[0x00090]` UART，无 `[0x00060]`。
- **结论/边界**：协议链静态成立，自然缺口收敛到 A UART0 `0x60..0x67` 未建模/vec `0x1B` 无源、函数表 `0x3F15C+0x20/+0x24` 与 `0x8136C/0x813B4` 未到达；不伪造 `"SS"`/`"ES"` 帧或 flag/IRQ，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r222_task2_sta_vec1b_uart60_closure.md`](../results/analysis/r222_task2_sta_vec1b_uart60_closure.md)。

## Round 223（2026-12-30，P1 §1 4 处 `sys_sta_tsk(2,0)` 的开机回调分派闭包）
- **选点**：承接 R218 明确留下的「4 处 `sta_tsk(2,0)` 与解析器上游」及 R222 的 vec `0x1B`/A UART0 结论，本轮并行闭合开机回调分派器 `0xAD112` 一侧；不重复 R222 已证的 `0x8199A` 入口与 `[0x3F048]` 归属。
- **静态**：`0xAD144`（开机 `0x81516`）装 20 项 `[0x3F15C+k*4]`（k=7→`0x880AC`、k=8→`0x9EBE0`→3 处 `0x880CA`→`0x880FA`、k=9→`0x89A26`→`0x89A5C`）；`0xAD112`（`0xACC9C`）按 `idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`→`fn=[0x3F15C+k*4]` 分派；256 项表 k=7/8/9 索引全集 7:[13,214,215]/8:[14,115,120,216,217]/9:[31,159,218,219]；`0x8199A` 仅 `0x8136C`/`0x813B4` 调用且受 `[0x3F0EA].bit3` 门控；`0x89BD4∈0x89B60`、`0x89BEA` 经 `[0x3F048]` 属 Task2 自引用。
- **动态**：`probe_r223_task2_sta_dispatch_closure.py` **15 PASS / 0 FAIL**（纯底座 40 s × 4 + 5 s 全默认关）：开机表 stw 实测 k=7/8/9 到位；11 次自然分派 k∈{0,1,2,3,4,18,19}、fn∈{0,0x82572,0x825DC,0x825FC,0x8261C}，k=7/8/9 0 次且 fn 与当次槽值逐次一致（`0x825C4` 清 `[0x3F160]→0`）；4 处启动点与 `0x8199A`/`0x9EBE0`/`0x880CA`/`0x89BEA` 全 0；5 s 全默认关 6 次分派仍 k=7/8/9 0 次。
- **结论/边界**：排除回调表未安装、解析器未注册与「仅靠自然分派即可启动 Task2」假设；Task2 外部自举唯一静态入口为 `0xAD112`→k=8/9，缺口收敛到 `[0x41A5E]` 自然写者与 `0xACC9C` 上游请求来源（连同 R222 A UART0/vec `0x1B` 未建模）。不外推、不伪造 idx/回调/parser 输入，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r223_task2_sta_dispatch_closure.md`](../results/analysis/r223_task2_sta_dispatch_closure.md)。

## Round 224（2026-12-30，P1 §1 Task 1 G6 `flag1 0x4000` 第三写者 `0xB6664` 与 `[0x458F0].bit7` 上游闭包）
- **选点**：承接 R219/R221，闭合第三写者 `0xB6664`（`0xB65E4`）门控与 `[0x458F0].bit7` 唯一静态置位点 `0xB6560` 的可达性。
- **静态**：`[0x458F0]` 全镜像 23 处 `ldi:20` = 9 直接位写点/11 条位写指令 + 10 直接位读 + 4 指针只读；bit7 唯一置位 `0xB6560 borh #8`（`0xB5F2C` 内，范围 `0xB5F2C..0xB65E2`），清 bit7 仅 `0xB5F24`/`0xB65B8`/`0xB80F2`；`0xB5F2C` 引用 `0xAEC74`/`0xAEDF0`/`0xB801C`/`0xB5816`/`0xB58D4`+表项 `0xE6CD4`，`0xB57F8` 引用 `0xADF30`/`0xAE010`+表项 `0xE6CD0`，外部调用者均位于 `wai_flg(10,0x4400,2)` 下游；`0xB65E4` 唯一引用 `0xB5818`（`[0x44C93].bit7==0` 正常分支，顺序调用 `0xB5952`→`0xB5F2C`→`0xB65E4` 后才到 `0xB581E` bit7 门）；`0xB65E4` 入口 bit7=0 清 `[0x45902]` 返回，bit7=1 分支要求 `mode5=([0x458F1]>>3)∉{3,4}`、`([0x458D9]&0xE0)==0`、`uint8([0x45902]+1)>=10` 才到 `0xB6664 set_flg(1,0x4000)`（纯函数 12 向量非恒真）；`0xAEBAA` 32 项表 idx2/idx3 需 mode=0x1E/0x1D，均不在 `0x8A5CC` arm 门 `0x20..0x3F` 内。
- **动态**：`probe_r224_flag1_4000_third_writer_bit7_gate_closure.py` **14 PASS / 0 FAIL**（纯底座 40 s×3 + 5 s 默认关）：四组 phase=spi/error=None，40 s 三组 b_count=331/328/395 且均自然触发 `FR-A-FRTBE vec 0x3E`；`0xB57F8`/`0xB5F2C`/`0xB65E4` 全 0，`0xB6560`/`0xB6664`=0 而正对照 `0xAF6F6`=18，`0xADF30`/`0xAEC74`/`0xB801C` 全 0；`[0x458F0]` stw 写值恒 `0x0`（写者仅 `0x80518`/`0xAF6F6`）。
- **结论/边界**：第三写者 `0xB6664` 整链在纯底座不可达，G6 等待对象饥饿；不推断真机 flag10 `0x4400`/`0x800` 源、不伪造 flag/IRQ/poke，P1 仍 OPEN；纯只读取证、未跑全量 `gate_all.sh`。见 [`r224_flag1_4000_third_writer_bit7_gate_closure.md`](../results/analysis/r224_flag1_4000_third_writer_bit7_gate_closure.md)。

## Round 225（2026-12-30，P1 §1 Task 1 `0x8133A` 的 `wai_flg(3,0x2000,2)` 阻塞与双字节位域核验）
- **选点**：核验用户最新静态结论（`0x8133A` Task 1 身份、`[0x3F0EB]`/`[0x3F0EA]` 区分、UART ch.0 BGR 2×），并追 `0x8136C`/`0x813B4` 纯底座 0 命中的直接阻塞点。
- **静态**：`0xFE014 w1=0x10004`（tid1/prio4）、`0xFE020=0x8133A` 为全镜像唯一原始 4B 指针；`0x81342/0x81348/0x8134A borl #0x8,r0` 经 `fr_bit_rmw` 置 `[0x3F0EB].bit3`，`0x8199E/0x819C6 btstl #0x8,r8` 测 `[0x3F0EA].bit3`；`0x81360 call 0x81400` 内 `0x81490 int #0x40`（`r5=3,r6=0x2000,r7=2,r12=0xD2`）为 `wai_flg(3,0x2000,2)`；ICR `[0x44B]=0x1A` 两处初始化、BGR `0x1457`(5207)→`0x0A2B`(2603) 比 2.000。
- **动态**：`probe_r225_task1_8133a_wai_flg3_2000_closure.py` **11 PASS / 0 FAIL**（40 s × 3 + 5 s 全默认关）：Task 1 `stacd=0` 自然运行 1 次，`[0x3F0EB]∈{0,8,0x28,0x68}` 而 `[0x3F0EA]∈{0,0x10,0x30}` bit3 恒 0；`0x81490` 自然等待 1 次且 40 s 未返回，`0x81366`/`0x8136C`/`0x813B4`/`0x8199A`/`0x819D2` 全 0；`0x88A34` 1 次、`0x899A0` 0 次，unimp 无 `[0x00060]`。
- **结论/边界**：`sta_tsk(2,0)` #1 阻塞在 Task 1 `wai_flg(3,0x2000,2)` 而非 `[0x3F0EA].bit3` 门；flag3 `0x2000` 自然写者与 UART ch.0 真机帧源未证，不外推、不伪造 flag/IRQ，P1 仍 OPEN；未跑全量 `gate_all.sh`。见 [`r225_task1_8133a_wai_flg3_2000_closure.md`](../results/analysis/r225_task1_8133a_wai_flg3_2000_closure.md)。

## Round 226（2026-12-30，P1 §1 `[0x41952]` 活跃 UART3 RX 缓冲与 `[0x3F9A2]` 冻结镜像对照）
- **选点**：核验 `[0x3F9A2]`（11 处引用/唯一写者 `0x0A1C4E`）与 `[0x41952]`（4 处引用/唯一写者 `0x0AD2A8`），判定哪条路径先产生协议帧。
- **静态**：`0x0A1C40`（仅 `0x0A1588` 调用）受 `[0x3F8D1].bit5` 门控，从唯一源 `[0x41B0E]` 拷贝至 `[0x3F9A2]` 并置 `[0x3F24F].bit5`/`[0x3F8ED].bit5`；`0x0AD28E`（`0x0AD5F2` 挂入）调用 `0x0AD662`（`btstl #8,[0x90]` + `dmovh #150` `@0x96..97` + `extub` 取 UART3 `dr_off=7` RDR `[0x97]`）后 `0xAD2B0` 写 `[0x41952+idx]`；`0x89A26` 检 `buf[2..3]=="SS"` 并查 `0xE3C5C` 写 `[0x3FE66]`。
- **动态**：`probe_r226_41952_uart3_writer_vs_3f9a2_mirror_closure.py` **8 PASS / 0 FAIL**（40 s × 2 + 5 s 全默认关）：`0x0AD662`/`0x0AD28E` 各 254 次、`0x0AD5F2` 16 次，真实 A↔B 字节写入 `[0x41952]` 但无 `0x53 0x53`，`0x89A26` 0；`0x0A1C40` 1 次而 `0x0A1C4E` 0，门测试步骤 2881545593 早于 `[0x3F8D1].bit5` 首次置位 2914529033 且 `[0x41B0E]=0`。
- **结论/边界**：UART3 为先产生帧的活跃 RX 入口，`[0x3F9A2]` 为冻结镜像；真机 `"SS"`/`"ES"` 帧源与 `[0x41B0E]` 间接写者未证，P1 仍 OPEN，未跑全量 `gate_all.sh`。见 [`r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md`](../results/analysis/r226_41952_uart3_writer_vs_3f9a2_mirror_closure.md)。
