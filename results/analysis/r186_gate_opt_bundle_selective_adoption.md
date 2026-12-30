# R186：`d300_gate_opt_bundle_a0d5531.zip` 选择性合入与定向验证

## 1. 背景与判据

附件包含 `gate_all_a0d5531_opt.patch`（1 文件，`+38/-20`）与 `HANDOFF.md`，基线为 `a0d5531`（Round 174）。当前仓库基线已推进至 `1859b91`（含 Round 185 全代码审查修复与 Round 184 三 PC 采样探针），期间用户已明确要求过多项与旧补丁相反的优化。因此**未直接 `git apply`**，而是逐项比对当前 `qemu-fr/tools/gate_all.sh`，仅移植不与后续决策冲突且仍有收益的改动。

判据：保持 12 核（不改 `.wslconfig`/WSL 线程数）、不改固件与 C 模型语义、不引入本地主机绝对路径；保持 `GATE_JOBS=1`/`GATE_INNER_JOBS=1` 兼容；不执行全量 71 维 `gate_all.sh`。

## 2. 逐项处置表

| # | 旧补丁项（R174 基线） | 处置 | 依据 |
| --- | --- | --- | --- |
| 1 | `多上下文真实屏幕` 从串行尾组移入并行池 | **采纳** | `probe_ui_ctx.sh` 仅读写 `$HOME/d300work/ctx_<name>.raw/.json`（与 `fb*` 标签隔离），`probe_call_ui_fb.sh` 使用 `-display none -serial none -monitor none`，无端口/显示冲突；LPT 顺位第 3 可与其他重维度重叠 |
| 2 | `GATE_INNER_JOBS>1` 时外层并发 `OUTER_JOBS=ceil(GATE_JOBS/GATE_INNER_JOBS)` | **采纳** | 防止 12 核下内层按键池 × 外层并行池过订阅；`GATE_JOBS=1` 或 `GATE_INNER_JOBS<=1` 行为不变 |
| 3 | 将 3 个维度改回 `run_guard`（全局 QEMU 进程数串行） | **拒绝** | 与后续明确要求相反：R169/R170 已把 4 个全局进程数断言改为自身 PGID/cmdline 检查并移回并行池，R185 已删零调用 `run_guard` 死函数 |
| 4 | `fw_full` 两 profile 挂 `GATE_JOB_GROUP=fw_full` + `flock` 互斥 | **拒绝** | 与后续明确要求相反：已消除 `fw_full`/`fw_faults` 固定 socket 冲突（profile+pid 唯一路径）并移除 `flock`；通用 `GATE_JOB_LOCK` 机制保留但无维度使用 |
| 5 | `GATE_BASE_HASH` 移除全量 `tools/*.py|*.sh`，仅按命令行文件追加哈希 | **拒绝** | 与后续明确要求相反：用户指出缓存键须纳入探针脚本；当前基哈希覆盖全部 `tools` 脚本 + `emu/*.py` + `emu/frbox/*.py`，避免共享 helper 变更导致旧 PASS 误命中 |
| 6 | `GATE_DIFF_FILTER=1` 遇底层文件改动回退全量 | **采纳** | `DIFF_NAMES` 命中 `.c`/`.h`/`gate_all.sh`/`gate_inner_pool.py`/`emu/frbox/`/`data/` 时清空并全跑，防止底层改动匹配不到维度脚本名而误跳过全部维度 |
| 7 | `_wait_slot` Bash ≥ 4.3 用 `wait -n` 替代 `sleep 0.1` 轮询 | **采纳** | 子进程退出立即补位，低版本 Bash 自动回退轮询 |
| 8 | `GATE_LPT_ORDER` 补入 `固件升级负路径`（约 63.8 s） | **采纳** | 与实测 Top 10 一致，减少尾部拖尾 |

净改动：`qemu-fr/tools/gate_all.sh` 单文件（+31/-12 行左右），PAT/SPEC 判据与 71 维清单不变。

## 3. 定向验证（未跑全量 gate）

1. `bash -n tools/gate_all.sh`（WSL Bash 5.2.37 与 Windows Git Bash）PASS。
2. **BASELINE 档并发**（`QEMU=... GATE_JOBS=12 GATE_INNER_JOBS=2 GATE_TIER_FILTER=BASELINE GATE_LPT=1`）：**5/5 PASS，0 SKIP，0 FAIL**。其中 `多上下文真实屏幕` 在并行池中以 **119.0 s** 完成（180 个.ctx 画面 md5 互不相同），与 `帧缓冲绘制断言`（1.7 s）、`FB1/FB2 放大显示`（1.6 s）、`帧缓冲镜像显示`（1.5 s）、`VNC 真实画面`（1.4 s）同轮无冲突；`OUTER_JOBS=6`、`wait -n` 路径实跑通过。
3. **PARITY 档 + 缓存/过滤**（`GATE_JOBS=12 GATE_INNER_JOBS=2 GATE_TIER_FILTER=PARITY SKIP_SLOW=1 GATE_DIFF_FILTER=1 GATE_CACHE=1`）：首次 8 维中 6 通过、2 SKIP（均为 `SKIP_SLOW=1` 的两项慢差分，**0 条 `GATE_DIFF_FILTER` SKIP**，证底层 `.c`/`.h`/`gate_all.sh` 改动触发回退全量）；同命令二次调用 6 项全部 `CACHED PASS（GATE_CACHE=1）`，缓存条目 6 个。
4. **纯函数确定性复核**：`OUTER_JOBS` 折算 5/5 组（12:2→6、12:1→12、12:0→12、1:2→1、9:4→3）通过；`GATE_DIFF_FILTER` 回退判断 8/8 组（含 `nikon_d300.c`/`cpu.h`/`gate_all.sh`/`gate_inner_pool.py`/`emu/frbox/dev_tick18.py`/`data/B3000111.bin` 命中回退，`probe_r185_x.py`/`README.md` 保持过滤）通过。

## 4. 边界与说明

- 本轮只改闸门调度脚本，未改 C/H/固件/模型语义，未改 WSL 核心数；默认 `GATE_JOBS=1`/`GATE_INNER_JOBS=1` 顺序与判据不变。
- 按约定**未跑全量 71 维 `gate_all.sh`**，因此不宣称新的 71 维总墙钟数字；此前 12 核实测基线为 328 s / 304 s（71/71 PASS），新改动的加速收益需在后续全量窗口量化。
- `audit_assertions.py` 350 个探针 0 FAIL / 76 既有 WARN；`audit_boundaries.py` env_total=649/`device_vars=277`/`undocumented_device=32`（全部历史 R21–R41 旋钮）/ `undocumented_tooling=65`。
- P1（自然 A↔B IPC）与 KI#191（真机 tick 身份/频率）状态不变。

## 5. 复现命令

```bash
cd qemu-fr
bash -n tools/gate_all.sh
QEMU=<QEMU_BUILD>/qemu-system-fr GATE_JOBS=12 GATE_INNER_JOBS=2 \
  GATE_TIER_FILTER=BASELINE GATE_LPT=1 bash tools/gate_all.sh
QEMU=<QEMU_BUILD>/qemu-system-fr GATE_JOBS=12 GATE_INNER_JOBS=2 \
  GATE_TIER_FILTER=PARITY SKIP_SLOW=1 GATE_DIFF_FILTER=1 \
  GATE_CACHE=1 bash tools/gate_all.sh   # 连续执行两次比对 CACHED PASS
```
