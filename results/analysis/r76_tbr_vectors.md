# Round 76 — FR60 EIT 向量表取址（TBR + 3FC_H − 4 × vct）一手规格模型

> 日期：2026-12-28　|　基线：Round 75（`6ec2da9`）→ Round 76
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与外部一手依据

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队「Infineon FR60 MB91470/480 硬件手册」与同类 [MB91460 FR60 User Manual](https://www.manualsdir.com/manuals/104085/fujitsu-mb91460-series-fr60.html?page=333) 明确列出 **TBR 向量公式仍未落地**，是 §4.5 统一口径中「仍待落地的一手条目」之一。

本轮核对的一手规格（Fujitsu MB91460 Series FR60 User Manual Ch.6 §5–§6「EIT Interrupt Level / EIT Vector Table」、Ch.24 §4.2「Interrupt Vector」；MB91470/480 Hardware Manual Ch.3 §3.7.6、Appendix B Table B-1）：

1. 向量区为 TBR 指向起始的 **1KB 区域**（偏移 `0x000..0x3FC`），每项 **4 字节**，共 256 项；
2. `vctadr = TBR + vctofs = TBR + (3FC_H − 4 × vct)`；**加法结果的低 2 位恒按 00 处理**；
3. 复位时 TBR 初值 `0x000FFC00`，初始向量区 `0x000FFC00..0x000FFFFF`；**若改写 TBR，模式向量(#1) 与复位向量(#0) 仍固定取 `0x000FFFF8` / `0x000FFFFC`**；
4. 中断级别 0..31，仅 16..31 可编程（与 Round 73/75 的 ICR 钳位口径一致）。

## 2. 固件向量表独立锚定

按 CPU 线性地址 = 文件偏移 + 加载基址（B 段 `0x40000`、A 段 `0x80000`）从两段固件转储 32 位大端向量，验证 `TBR + (3FC_H − 4 × vct)` 逐项命中真实 ISR 入口：

| 核 | TBR | vec | 向量槽 | 向量值（ISR 入口） | 已知语义 |
|---|---|---|---|---|---|
| B | `0x000EFC00` | `#00` | `0x000EFFFC` | `0x00040000` | B 复位入口 |
| B | `0x000EFC00` | `#18` | `0x000EFF9C` | `0x0004046E` | tick ISR |
| B | `0x000EFC00` | `#1B` | `0x000EFF90` | `0x0012FDB4` | CTR5C/IPC ISR |
| B | `0x000EFC00` | `#25` | `0x000EFF68` | `0x00042AD2` | 显示完成 ISR |
| B | `0x000EFC00` | `#37` | `0x000EFF20` | `0x00172E9E` | dev700 ISR |
| B | `0x000EFC00` | `#3F` | `0x000EFF00` | `0x00040D32` | 调度器 ISR |
| A | `0x000FFC00` | `#00` | `0x000FFFFC` | `0x000FC000` | A 复位入口 |
| A | `0x000FFC00` | `#18` | `0x000FFF9C` | `0x00080B4A` | tick ISR |
| A | `0x000FFC00` | `#1B` | `0x000FFF90` | `0x00080BD4` | UART3 RX ISR |

公式与 QEMU 既有 `fr_eit_ex()` 的 `TBR + (255 − vec) * 4` 在全部 256 个向量上逐位等价（`255*4 = 0x3FC`），因此默认关路径无需改动任何取址行为。

## 3. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_tbr.c` / `.h` 与 `hw/fr/meson.build` 条目：纯函数 `d300_tbr_vct_addr(tbr, vec, fixed_mode)` 落实公式、低 2 位清 00 与 `fixed_mode=1` 时 vec #0/#1 固定地址；回调 `d300_tbr_vec_cb()` 经 `fr_set_vec_addr_hook()` 注册；`D300_TBR_VEC_LOG=1` 输出 `FR-TBR: vec/tbr/slot/isr/fixed`；`D300_TBR_VEC_SELFTEST=1` 经真实钩子 + 真实 `address_space_ldl_be()` 重放 14 条手册/固件/反事实样例，输出 `FR-TBR-TEST ... PASS|FAIL`。
- `qemu-fr/target/fr/cpu.h` 新增 `fr_vec_addr_fn` 与 `fr_set_vec_addr_hook()` 声明；`target/fr/helper.c` 定义钩子存储（初值 NULL）；`target/fr/fr_ops.h` 的 `fr_eit_ex()` 仅在钩子非 NULL 时用钩子结果取向量，否则保留原 `TBR + (255 − vec) * 4` 逐字节不变。
- `hw/fr/nikon_d300.c` A/B 两侧各加一处 `if (d300_env_on("D300_TBR_VEC")) d300_add_tbr(machine);`。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 四旋钮：`D300_TBR_VEC`、`D300_TBR_VEC_FIXED`、`D300_TBR_VEC_LOG`、`D300_TBR_VEC_SELFTEST`。
- **边界口径**：`D300_TBR_VEC_FIXED=1` 默认不启用——D300 B 侧 TBR=`0x000EFC00` 是芯片固化的向量基址（而非手册所指软件重定位后的 TBR），若对 B 侧套用固定 `0x000FFFFC`/`0x000FFFF8` 会读到未映射区，故仅作为手册规格反事实开关保留。

## 4. 验证结果

确定性探针 `qemu-fr/tools/probe_r76_tbr_vectors.py` **25 PASS / 0 FAIL**（artifact `results/analysis/artifacts/r76_tbr_vectors/r76_tbr_vectors.json`）：

- **静态 13**：C/H 锚点、A/B 双侧默认关接线、meson/中英 env 文档同步、既有公式与新公式全 256 向量等价、纯函数反事实（fixed vec #0/#1 与 B-TBR 公式槽不同、`TBR=0xEFC02 vec0x18` 低 2 位从 `0xEFF9E` 清为 `0xEFF9C`、TBR 初值与固定地址重合）、14 条自检期望槽与 9 条 B 固件 ISR 同静态转储 0 失配。
- **动态 12**（真实 QEMU）：
  1. `d300-b + D300_TBR_VEC=1 + _SELFTEST=1`：14 条 `FR-TBR-TEST` 全部 PASS，9 条 ISR 读回与静态转储一致；
  2. `d300-b + _FIXED=1 + _SELFTEST=1`：14 条 PASS，vec #0/#1 固定槽 `0x000FFFFC`/`0x000FFFF8` 与 B-TBR 公式槽 `0x000EFFFC`/`0x000EFFF8` 不同（非恒真反事实）；
  3. `d300-a + D300_TBR_VEC=1 + _LOG=1 + D300_A_TICK/TICK2`：客户机自然 EIT 取址 `vec 0x18 → slot 0x000FFF9C isr 0x00080B4A`、`vec 0x3F → slot 0x000FFF00 isr 0x000FE776`，逐行与 `A3000111.bin` 向量表独立转储一致；
  4. 默认关组（仅 `_LOG=1`）0 条 `FR-TBR`（钩子 NULL，零回归）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21；`audit_assertions.py` 247 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 4 旋钮全部已文档化、不增未登记项；文档相对链接检查 908 条中仅 1 条既有归档 `docs/03-frbox.md` 断链，本轮新增/改动文档 0 broken。按约定未跑全量 `gate_all.sh`（76 < 123）。

## 5. 仍开放

- 未做真机硅级 TBR 重定位实测；`vec #0/#1` 固定地址规则对 D300 B 侧固化 TBR 的适用边界按上节口径保留。
- 与 ICR/DIM 的中断级别源联动已有 Round 73/74/75 覆盖；ICR 改写不对已挂起请求重仲裁、TOPPERS/ASP µITRON 事件标志语义核对仍开放。
