# Round 89：代码审计修复（ICR/DIM 联动、CPU 绑定、日志与热路径优化）

> 日期：2026-12-28
> 基线：Round 88（`c091271`）
> 性质：外部审计修复补丁落地，默认路径逐字节零改动，不引入新环境变量、不改设备默认行为

## 1. 背景

Round 88 之后的一轮代码审计发现 7 处可维护性 / 一致性 / 兼容性问题，涉及 7 个文件。本轮按补丁逐项落地，并同步维护受影响的既有探针静态断言，全部验证全绿。

## 2. 修复清单

| 文件 | 修复内容 | 类别 |
|---|---|---|
| `emu/frbox/monitor.py` | 去除嵌套同引号 f-string `f"{f"0x{r['isr']:08X}"}"` → `f"0x{r['isr']:08X}"`，兼容 Python 3.9/3.10 | 语法兼容 |
| `qemu-fr/hw/fr/d300_dim.c` | 新增 `#include "d300_icr.h"`；`d300_dim_sync_irq` 日志地址按 `why` 区分（`IOS` → `D300_DIM_IOS`，否则按 `ios0` 选 ICR47/ICR23）；`d300_dim_icr23_write`/`d300_dim_icr47_write` 增加 `d300_icr_sync_reg(0x17/0x2F, raw)`，将 DIM 内部 ICR 写入同步到 ICR 寄存器模型 | 跨模型状态同步 / 日志准确性 |
| `qemu-fr/hw/fr/d300_icr.c` | `D300Icr` 新增 `CPUArchState *env` 与 `icu_levels_on`，新增全局 `d300_icr_active`；`d300_icr_write` 在 `icu_levels_on && env` 时按新级别联动中断仲裁（禁用则 `fr_cancel_irq`，否则更新 `irq_lvl` 并 `fr_irq_recheck`）；`d300_add_icr` 设置 active 指针与开关；新增 `d300_icr_set_cpu` / `d300_icr_is_active` / `d300_icr_sync_reg` | ICR↔ICU 动态联动 |
| `qemu-fr/hw/fr/d300_icr.h` | 声明上述 3 个新接口 | 接口 |
| `qemu-fr/hw/fr/d300_tbr.c` | `D300Tbr` 新增 `log_enabled` 缓存 `D300_TBR_VEC_LOG`；`address_space_ldl_be` 改传 `&tx` 检查 `MemTxResult`，失败时 `isr` 记 0 并打印 `tx` 状态 | 内存事务检查 / 热路径 |
| `qemu-fr/hw/fr/nikon_d300.c` | A/B 两处 `d300_add_icr` 后调用 `d300_icr_set_cpu(&cpu->env)`；BSM 与 DISPATCH 由 `if/else if` 解耦为两个独立 `if` | CPU 绑定 / 接线解耦 |
| `qemu-fr/target/fr/helper.c` | `HELPER(fr_set_flg)` 用静态缓存 `D300_ITRON_FLG` / `D300_ITRON_FLG_LOG`；`fr_set_icr_level_hook` 缓存 `D300_ICU_LOG` 到 `fr_icu_log_enabled`，避免中断热路径反复 `getenv` | 热路径优化 |

## 3. 既有探针静态断言同步

`probe_r72_bsm.py` 的静态断言写死了旧的 `} else if (d300_env_on("D300_A_DISPATCH")` 互斥接线字符串。补丁将 BSM/DISPATCH 解耦为独立门控后，该断言失配。本轮更新断言为核验 `D300_A_BSM` 默认关接线 + `d300_add_bsm(machine);` + `d300_env_on("D300_A_DISPATCH")` 独立门控，动态 15 项断言与手册样例全部保持不变。`probe_r72_bsm.py` 恢复 **16 PASS / 0 FAIL**。

**边界说明（如实记录）**：BSM 映射 `0x3F0..0x3FF`、DISPATCH 的 PRIO 映射 `0x3F4..0x3FF`（12 字节），二者在 `0x3F4..0x3FF` 存在 MMIO 重叠。解耦后两者默认均关，单独启用任一均正常；同时启用 `D300_A_BSM=1` 且 `D300_A_DISPATCH=1` 属配置冲突（后注册者覆盖重叠区），用户需二选一，非默认路径行为。

## 4. 验证结果

- `bash tools/wsl_build.sh`（`-Werror`）：5 个 C 文件重编 + 链接全绿。
- `py_compile` 全仓 404 个 `.py` 0 语法错误（含修复后的 `monitor.py`）；`bash -n` 130 个 `.sh` 0 错误。
- 快速验证全绿：`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r88_rlt_csr.py` 20/20、`probe_r87_itron_flg.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r72_bsm.py` 16/16、`probe_r70_bgr_oversample.py` 8/8、`probe_r71_uart_fbyte_trig.py` 13/13。
- `audit_assertions.py` 259 探针 0 FAIL / 75 既有 WARN（无新增 WARN）；`audit_boundaries.py` device_vars=237 / undocumented_device=35（不增）；`check_local_paths.py` 1634 文件 0 处本地路径。
- 组合开关冒烟：`D300_ICR=1 D300_ICU_ICR_LEVELS=1 D300_ICU_LOG=1 D300_A_DIM=1` 下 `FR-DIM` 7 / `FR-ICR` 50 / `FR-ICU` 1 行，联动路径正常；`D300_ICR=1 D300_TBR_VEC=1 D300_TBR_VEC_LOG=1` 与 `D300_ICR=1 D300_ITRON_FLG=1 D300_ITRON_FLG_LOG=1` 均正常启动无崩溃。
- 按约定普通轮次不跑全量 `gate_all.sh`。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO>/qemu-fr && bash tools/wsl_build.sh'
wsl.exe bash -lc 'cd <REPO>/qemu-fr && QEMU=<QEMU_BUILD>/qemu-system-fr python3 tools/probe_r72_bsm.py'
wsl.exe bash -lc 'cd <REPO>/qemu-fr && QEMU=<QEMU_BUILD>/qemu-system-fr python3 tools/probe_r73_icr.py'
python3 qemu-fr/tools/check_upload_rules.py
```
