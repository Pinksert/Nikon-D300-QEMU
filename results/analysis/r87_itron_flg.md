# Round 87 — µITRON 事件标志语义核对（TOPPERS/ASP vs Fujitsu RealOS）

> 日期：2026-12-28　|　基线：Round 86（`1716b5d`）→ Round 87
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。
> 驱动条目：[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §1 P1「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」（G1/G2/G3 三道 `wai_flg(...,mode=2)` 门语义核对）。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 **TOPPERS/ASP**（µITRON 4.0 公开内核），其「对照 `wai_flg` 与 `sys_set_flg` 的等待队列/清除模式语义，判断 Task1 启动链阻塞是模型偏差还是确缺自然事件源」此前一直标为「仍待落地」。本轮直接读取一手源码完成核对：

- **TOPPERS/ASP**（`asp/extension/dcre/include/kernel.h`、`asp/extension/dcre/kernel/eventflag.c`）：
  - `TWF_ORW = 0x01`、`TWF_ANDW = 0x02`、`TA_CLR = 0x04`；
  - `check_flg_cond`：ORW → `(flgptn & waiptn) != 0`，ANDW → `(flgptn & waiptn) == waiptn`；
  - `set_flg`：`flgptn |= setptn` 后按等待队列逐项 `check_flg_cond`，满足即保存 `flgptn` 并唤醒；若 `TA_CLR` 则 `flgptn = 0` 且跳出等待队列扫描；
  - `clr_flg`：`flgptn &= clrptn`（`clrptn` 中为 1 的位保留）。
- **D300 Fujitsu RealOS**（µITRON 3.0 系，仓库 Oracle `emu/frbox/itron.py` 固化口径）：
  - `TWF_ANDW = 0x00`、`TWF_ORW = 0x02`、`TWF_CLR = 0x01`；
  - `wai_flg(..., mode=2)` 为 **OR 等待**，释放时 `mode & TWF_CLR` 清 `waiptn` 位。

**关键实证结论**：两种内核对 `wfmode=2` 的解释**相反**（RealOS=OR 等待，TOPPERS/ASP=AND 等待），不能把 TOPPERS/ASP 的 `TWF_ANDW=0x02` 直接套到 D300 固件。所幸 D300 A 侧 Task1 启动链三道门 `G1 wai_flg(4,0x2000,2)` / `G2 wai_flg(9,0x1000,2)` / `G3 wai_flg(9,0x0100,2)` 的 `waiptn` 均为**单比特**，OR 与 AND 条件在这三道门上重合；分歧只出现在多比特 `waiptn`（如 `0x1100`）与清除语义（`TA_CLR` 整体清零 vs `TWF_CLR` 只清 `waiptn`）上。这解释了为何 R66/R67 的门控诊断在单比特注入下无语义歧义，同时为后续多比特事件源建模划出必须显式声明口径的边界。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/target/fr/d300_itron_flg.c/.h` 与 `target/fr/meson.build` 条目，9 个纯函数（`d300_itron_flg_set` / `_clr` / `_cond_realos` / `_cond_toppers` / `_release_toppers` / `_release_realos` / `_diverges` / `_gate_waiptn` / `_gate_flgid`）与 `d300_itron_flg_selftest()`（18 条一手规格/反事实样例）。
- `target/fr/helper.c`：在 `HELPER(fr_set_flg)` 诊断注入路径且 `D300_ITRON_FLG=1` + `_LOG=1` 时，按注入 `id` 匹配 G1/G2/G3 门，输出 `FR-ITRON-FLG` 行（含 `realos` / `toppers` 两种口径与分歧位 `div`）。
- `hw/fr/nikon_d300.c`：`d300_a_init()` 在 `D300_ITRON_FLG=1` + `_SELFTEST=1` 时一次性调用 `d300_itron_flg_selftest()` 输出 `FR-ITRON-FLG-TEST ... PASS|FAIL`。
- 仅纯函数自检与诊断输出：不接管内核等待队列/中断仲裁、不修改客户机内存、不伪造上游自然事件；默认 `D300_ITRON_FLG` 未开逐字节零改动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_ITRON_FLG` / `_LOG` / `_SELFTEST`；`audit_boundaries.py` `device_vars=234`（+3 全部已文档化）、`undocumented_device=35` 不增。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r87_itron_flg.py` **16 PASS / 0 FAIL**（artifact `results/analysis/artifacts/r87_itron_flg/r87_itron_flg.json`）：

- **静态 11**：C/H 锚点、helper.c/nikon_d300.c 接线与 meson、中英 env 文档同步、独立 Python 规格重放 18 条样例 0 失配、`wfmode=2` 单比特一致/多比特分歧反事实、G1/G2/G3 门控映射。
- **动态 5**（真实 QEMU）：
  1. `D300_ITRON_FLG=1 + _SELFTEST=1`：18 条 `FR-ITRON-FLG-TEST` 经真实 C 纯函数全部 PASS，顺序/字段/期望与独立 Python 规格重放 0 失配（含 3 条 `div=1` 分歧样例）；
  2. 真实 A/B 双机 `setflg-on-pc=0x081622` 分级诊断注入（id=4/bits=0x2000 与 id=9/bits=0x1000）：产出全部 3 条 `FR-ITRON-FLG` 行 —— G1 `(4,0x2000)` realos=1/toppers=1/div=0、G2 `(9,0x1000)` realos=1/toppers=1/div=0、G3 `(9,0x100)` realos=0/toppers=0/div=0，`realos` 取值 `{0,1}` 非恒真，逐行按独立纯函数重放 0 失配；
  3. 默认关 + `_LOG=1` + `_SELFTEST=1` 同刺激：0 条测试行、0 条诊断行（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、既有相关探针全 0 FAIL；`audit_assertions.py` 258 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` `device_vars=234`/`undocumented_device=35`；文档相对链接检查本轮 0 broken。按约定未跑全量 `gate_all.sh`（87 < 123）。

## 4. 仍开放

- P1 §1 的自然事件源缺口未因语义核对而消失：`set_flg(4,0x2000)`（G1 上游）、`set_flg(9,0x1000)`（G2 上游 `0x0825F8`/`0x082618` 双边握手）与 `set_flg(9,0x100)`（G3）在自然双机启动下仍 0 命中；本轮只确认三道门的语义口径，不伪造上游触发。
- 本模型不接管固件 RealOS 的等待队列与 `sys_set_flg`/`sys_clr_flg` 实现，`TA_CLR`/`TWF_CLR` 自动清除语义以纯函数呈现；TOPPERS/ASP 无 FR 移植，参数校验错误码 `E_PAR` 与任务优先级队列顺序未纳入模型。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r87_itron_flg.py`
