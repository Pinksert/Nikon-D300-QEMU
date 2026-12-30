# 进展日志归档（Round 171–180）

> 由 `docs/progress-log.md` 按维护约定逐字迁出，原文链接保持相对 `docs/archive/` 有效。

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
- **探针/产物**：`qemu-fr/tools/probe_r174_flag6_1000_producer_gate.py` **16 PASS / 0 FAIL**（静态 7 + 动态 8 + 汇总 1），工件 `results/analysis/artifacts/r174_flag6_1000_producer_gate/r174_flag6_1000_producer_gate.json`，报告 [`r174_flag6_1000_producer_gate.md`](../../results/analysis/r174_flag6_1000_producer_gate.md)。
- **动态（R173 底座 60 s × 9，并发 4，全 `phase=spi`/`error=None`，`b_count=852–860`）**：自然生产者 `0x08144E` 开机 41,854 步命中 1 次（`r4=6/r5=0x1000/r12=-48`）、`0x0AA1EA` ~3.191e9 步命中 2 次（`[0x3F40C]=0x28`）；`0x0AC4EA`/`0x0AC51A` 与 `[0x3FF5F]==0x32` 的 `0xAC960 wai_flg` 分支均 0 命中（实测 `[0x3FF5F]=0x02≠0x32`）；`0x8C500`（step 3,039,202,028）、`0xAC942`（step 3,021,087,839）、`0xAC996`（step 3,030,702,735）、`0xAC9AA`（`r4=7/r5=0x24`）全自然命中。
- **结论/边界**：`flag6 0x1000` 自然置位源收敛为 `0x08144E`/`0x0AA1EA`；Task4 两次调 `0xAC930` 清除 bit7=`0x80` 并保留 bit12（R176 纠正：会清除 R173 已置的 `flag6 0x80`）后再武装 Task7。仍开放 `flag6 0x80` 长窗持久性/再武装、`[0x3FAF1]/[0x3FAF0]/[0x3F7A1]` 三门字节自然源（R175 已证恒 0、非硬件锁存）、`flag7 0x2000` 自然硬件源；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（340 探针文件 / 337 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 175（2026-12-30，P1 §1）：`0xAC930` 门控掩码纠正与 `[0x3FAF0/1]`/`[0x3F7A0/1]` 写者取证

- **选点**：承接 R174 留下的 `[0x3FAF1].bit1`/`[0x3FAF0].bit2`/`[0x3F7A1].bit8` 门字节自然源，核对 QEMU 翻译器语义并以非扰动写监视追踪实际写入。
- **静态取证**：QEMU `trans_btsth` 用 `(u4<<4)&0xFF` 掩码、`fr_bit_test` 只读置 Z 不改内存 → 三处实为 `[0x3FAF1]&0x10`、`[0x3FAF0]&0x20`、`[0x3F7A1]&0x80`（纠正 R174 位号解读）；分支方向：`0xAC970 beq→0xAC97A`（0x10==0 旁路）、`0xAC978 bne→0xAC982`（0x20!=0 不放行）、`0xAC980 beq→0xAC986`（0x80==0 进入 `pol_flg`）、`0xAC982 brad` 按 QEMU `pc+4` 基准跳 `0xAC9A0`（只读 Oracle `pc+2` 得 `0xAC99E`，记 INFO）。固件 RMW 写者候选 `[0x3F7A1]` 邻域 `0x09BA34..0x09BA9E`、`[0x3F7A0]` `0x091A60`/`0x09B4DA`/`0x09B758`、`[0x3FAF0]` `0x0907A2`；`0x08E2B4/B8/BE` 对 `[0x3F7A1]` 测 0x80 且仅 OR 0x08。
- **探针/产物**：`qemu-fr/tools/probe_r175_ac930_gate_masks_writers.py` **10 PASS / 0 FAIL**（静态 3 + 动态 6 + 汇总 1），工件 `results/analysis/artifacts/r175_ac930_gate_masks_writers/r175_ac930_gate_masks_writers.json`，报告 [`r175_ac930_gate_masks_writers.md`](../../results/analysis/r175_ac930_gate_masks_writers.md)。
- **动态（R174 底座 60 s × 4，并发 4，全 `phase=spi`/`error=None`，`b_count=854–905`）**：`[0x3FAF0..0x3FAF1]` 仅开机 13,222 步 `0x80518` 写 `0→0`、恒 `0x00`；`[0x3F7A1]` 仅 `0x09BA34/3A/40/46/9A/9E` 写 `0→0`、恒 `0x00`；邻字节 `[0x3F7A0]` 由 `0x091A60`→`0x09B4DA`→`0x09B758` 写 `0→0x20→0xA0→0xA4`；`0xAC996`（step 3,121,989,118）与 `0xAC9AA`（step 3,136,227,309 / 3,322,020,349）、`0x8C500`（step 3,193,382,740）均自然命中。
- **结论/边界**：三处门字节在底座下恒 0、非外部硬件事件锁存阻塞，`pol_flg` 分支自然可达；已同步纠正 `KNOWN_ISSUES.md` 与 `r174_flag6_1000_producer_gate.md` 的门控表述。仍开放 `flag6 0x80` 长窗持久性/再武装（R176 纠正 `clr_flg` 为保留掩码后收敛为清除/重武装脉冲窗口）、`flag7 0x2000` 自然硬件源、`[0x3F7A0]` 活动写上游语义；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（341 探针文件 / 338 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 176（2026-12-30，P1 §1）：`clr_flg` 保留掩码语义纠正与 `flag6 0x80` 清除/重武装脉冲

- **选点**：承接 R173–R175 的 `flag6 0x80` 持久性缺口，核对 QEMU `d300_itron_flg.c` 的 `clr_flg` 语义并统计全镜像 `flag6` 位 0x80/0x1000 的置位与清除站点。
- **静态取证**：`d300_itron_flg_clr` 为 `flg & clrptn`（保留掩码，1 保留/0 清除），`d300_itron_flg_set` 为 `flg | setptn`；纠正 R174/R175 与 `KNOWN_ISSUES.md` 此前“`0xAC942` 清 bit12 保留 bit7”的反向表述——`0xAC942 clr_flg(6,0xFFFFFF7F)` **清除 `flag6 0x80`（bit7）、保留 bit12=`0x1000`**，且为全镜像 `clr_flg` 服务中唯一 `0x80` 清除点（R177 补充 TA_CLR 整体清零路径）。全镜像 `0x80` 置位 2 处（`0xAA160`/`0xAC476`）/清除 1 处（`0xAC942`）；`0x1000` 置位 4 处（R174）/清除 3 处（`0x088962`/`0x08A8B6` mask `0xDF`、`0x0AB1F2` mask `0xFE`）。
- **探针/产物**：`qemu-fr/tools/probe_r176_flag6_80_clear_rearm_pulse.py` **10 PASS / 0 FAIL**（静态 4 + 动态 5 + 汇总 1），工件 `results/analysis/artifacts/r176_flag6_80_clear_rearm_pulse/r176_flag6_80_clear_rearm_pulse.json`，报告 [`r176_flag6_80_clear_rearm_pulse.md`](../../results/analysis/r176_flag6_80_clear_rearm_pulse.md)。
- **动态（R173–R175 底座 60 s × 8，并发 4，全 `phase=spi`/`error=None`，`b_count=846–867`）**：`0xAC942`（step 3,080,441,087，`r4=6/r5=0xFFFFFF7F`）与 `0xAA160`（step 3,021,283,586，`r4=6/r5=0x80`）均自然命中；预备轮中顺序为 `0xAC942`→`0xAA160`（+4,083,132 步），正式轮相反，清除与重武装先后关系随调度波动。`0xAC476`/`0x8C562`/三处 `0x1000` 清除者均 0 命中；`0x8C600` 开机 2 次。
- **结论/边界**：P1 的“`flag6 0x80` 持久性”实为 `0xAC942` 清除与 `0xAA160` 重武装的脉冲窗口竞争，`0x8C562` 需在该窗口内等到重武装才可能执行 `0x8C600`；已同步纠正七份文档中的反向 `clr_flg` 表述。仍开放同运行内脉冲时序与 `flag7 0x2000` 自然硬件源；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（342 探针文件 / 339 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 177（2026-12-30，P1 §1）：`flag6` 模式字 `0x45C90` 单运行脉冲与内核写点归属

- **选点**：承接 R176 遗留的同运行内 `flag6 0x80` 清除→重武装脉冲时序；改用 RealOS Oracle 一手定位的 flag6 控制块模式字做单运行非扰动写监视。
- **静态取证**：`results/frbox/realos-objects.txt` §3 给出 flag6 CB `0x045C88`、`+0x08` 位模式 `0x045C90`（初值 `0x1000`）；A 固件内核写点 `0xFED42`/`0xFEDD6`（`st disp10=2,ri=5`）与 `0xFEE48`/`0xFEEA4`（`st disp10=2,ri=9`）解码一致，分别归属 `set_flg` OR 置位、`clr_flg` 保留掩码写与 TA_CLR 整体清零。
- **探针/产物**：`qemu-fr/tools/probe_r177_flag6_mode_word_pulse.py` **8 PASS / 0 FAIL**（静态 2 + 动态 5 + 汇总 1），工件 `results/analysis/artifacts/r177_flag6_mode_word_pulse/r177_flag6_mode_word_pulse.json`，报告 [`r177_flag6_mode_word_pulse.md`](../../results/analysis/r177_flag6_mode_word_pulse.md)。
- **动态（R173–R176 底座 60 s × 2，并发 2，全 `phase=spi`/`error=None`，`b_count=856–858`）**：两次运行均捕获开机 `0→0x1000`（step 44,423）、`0xFEDD6` 等值 clr 写、`0xFEE48`/`0xFEEA4` TA_CLR 清零、`0→0x200→0x300→0x1300`、**bit7 置位 `0x200→0x280`**、追加 `0x280→0x1280`；`0xAC942` reglog 命中后 +49 步 `0xFEDD6`、`0xAA160` reglog 命中后 +49 步 `0xFED42 0x200→0x280`。bit7 置位晚于全部清零写且此后 0 次 bit7 清除。
- **结论/边界**：`flag6 0x80` 长窗持续为 1 得到同运行一手解释；补充纠正 R176“唯一清除者”口径（`clr_flg` 唯一之外，TA_CLR 亦可整体清零 bit7）。仍开放 `0x8C562` 在此长窗内仍只在 R159 延迟 UART1 注入下到达的 Task4 激活前置门槛、`flag7 0x2000` 自然硬件源；底座含 g4b 诊断，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（343 探针文件 / 340 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 178（2026-12-30，P1 §1）：单运行并列量化 `flag6 0x80` 长窗与 `flag7 0x2000` 缺失

- **选点**：承接 R177（`flag6 0x80` 长窗持续为 1）与 R158/R159（`flag7 0x2000` 时间线错位与注入解锁），用单次 `stw` 覆盖 flag6/7/8 模式字并列量化两个标志。
- **静态取证**：Oracle `results/frbox/realos-objects.txt` §3 flag6/7/8 CB `0x045C88`/`0x045C98`/`0x045CA8`（步长 0x10，`+0x08` 模式字 `0x45C90`/`0x45CA0`/`0x45CB0`）；Task4 链 `0x8C528 call 0x96AA4` → `0x8EB7A wai_flg(7,0x2000,2)` → `0x8C562 wai_flg(6,0x80,2)` → `0x8C600`；`flag7 0x2000` 三写者 `0x8E954`/`0x8ECFE`/`0x8ED3C`（R158）。
- **探针/产物**：`qemu-fr/tools/probe_r178_flag6_80_vs_flag7_2000_task4_gate.py` **9 PASS / 0 FAIL**（静态 3 + 动态 5 + 汇总 1），工件 `results/analysis/artifacts/r178_flag6_80_vs_flag7_2000_task4_gate/r178_flag6_80_vs_flag7_2000_task4_gate.json`，报告 [`r178_flag6_80_vs_flag7_2000_task4_gate.md`](../../results/analysis/r178_flag6_80_vs_flag7_2000_task4_gate.md)。
- **动态（60 s × 4，并发 4，全 `phase=spi`/`error=None`，`b_count=843–919`）**：纯底座两次 `flag6 0x80` 各置位 1 次（step 1,798,261,561 / 1,814,814,623）且此后 0 清除，`flag7 0x45CA0` 4 次写入 `new & 0x2000` 全 0，`0x8EB7A` 命中 1 次（step 1,798,226,083）永久阻塞而 `0x8C562` 0 命中；R159 注入下 `0xFED42` 写 `0→0x2000` 8 次（step 24,580,491,740 起），连带 `flag6 0x80` 重武装 9 次与 `0x8C562` 命中 8 次（step 24,580,497,112 起）。
- **结论/边界**：Task1 后续链全部中间门已闭环，第一自然阻塞唯一收敛为安装后 UART1 RX（vec `0x23`）后续字节自然硬件源（R158 证 7 次全早于 `0x8EC2A` 装槽）；排除“`flag6 0x80` 长窗不持久单独阻塞 `0x8C562`”与“Task4 激活前置未到达”。底座含 g4b 诊断且注入为默认关参数，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（345 探针文件 / 344 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。

## Round 180（2026-12-30，P1 §1）：B 侧 vec `0x18` / ICR08 自然硬件源静态审计与 tick 开关对照

- **选点**：P1 断点总览首行 `B 内核 tick → cmd 0x09`（R148 诊断底座），判定自然 tick 源缺口属于 B 固件还是 QEMU 模型。
- **静态取证**：B3000111.bin 全镜像 ICR08 `[0x448]` 唯一立即数写者 `0x040450/0x040454/0x040456`（level `0x12`），无第二处 `disp8=8` 写、无 `0x448` 直接引用；vec `0x18` ISR `0x04046E..0x04048E` 仅 `stm1/stm0` + `dmovh dir9=0x27` + `call 0x040A44` + `reti`，无 MMIO 应答；`0x040A44` 读 `0x68000110` 加 1、比 `0x68000118`、不等则 `borh #1,@0x68000132`，为软件计数器；`d300_cf.c` vec `0x18` 唯一来源为默认关 `D300_TIMER_TICK`（5 ms × 20 次合成）。
- **探针/产物**：`qemu-fr/tools/probe_r180_b_vec18_icr08_source_audit.py` **9 PASS / 0 FAIL**（静态 4 + 动态 4 + 汇总 1），工件 `results/analysis/artifacts/r180_b_vec18_icr08_source_audit/r180_b_vec18_icr08_source_audit.json`，报告 [`r180_b_vec18_icr08_source_audit.md`](../../results/analysis/r180_b_vec18_icr08_source_audit.md)。
- **动态（40 s × 4，并发 4，全 `phase=spi`/`error=None`，`b_count=356–408`）**：无 `D300_TIMER_TICK` 时 `0x040A44` 与 `0x019EAA6` 均 0 命中；开 tick 后 `0x040A44` 命中多次（最早 step 140,322）、`0x019EAA6` 发 cmd09 命中（step 5,952,771）。
- **结论/边界**：B 固件 ICR08 配置与 ISR/软件 tick 逻辑完整，“B 内核 tick → cmd 0x09”的自然源缺口在 QEMU B 模型硬件定时器（仅默认关诊断 tick 合成），属模型缺口；下一步需一手 FR60 低页定时器寄存器依据，禁止臆断外设。仍开放安装后 UART1 RX 后续字节自然源（R178）、writer1 `0xADEE8`/`0xADFC2`、Task6 `0xA7FC6` 唤醒源；底座含 g4b 诊断与合成 tick，非自然打通，未改 C/H/默认 env，未跑全量 `gate_all.sh`。
- **快速验证**：`audit_assertions.py qemu-fr/tools` PASS（346 探针文件 / 345 已提交 / 76 WARN）；`audit_boundaries.py` env_total=643/device_vars=272/undocumented_device=33；`check_upload_rules.py --mode normal/head` PASS。


