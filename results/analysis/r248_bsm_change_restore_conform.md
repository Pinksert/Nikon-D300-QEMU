# Round 248：FR60 BSM `BSDC` 双向变化点与 `BSD1` 保存/恢复一致性确认

- **轮次**：Round 248（2026-12-31）
- **对应台账**：`KNOWN_ISSUES.md` §四 P2「外设时序与硬件细节近似模型」—「BSM / RLT50 / 显示与 EXPEED」条目（原开放边界：BSM 字节视图口径与 BSDC 逐条样例未逐字确证）
- **默认关开关**：`D300_A_BSM_CONFORM=1`（须配 `D300_A_BSM=1`；默认不执行、不建/B开口、不影响 R72 模型与默认路径）
- **结论**：依据 Cypress/Infineon **AN205373（FR, MB91460, Bit Search）§2.2–§3.1** 与 **MB91460 FR60 User Manual Ch.28 §5.3**，确证 BSDC 变化点检测为「从 MSB 向 LSB 扫描首个相邻位变化（0→1 或 1→0），返回变化低位自 MSB 起的位置 1..31；全 0/全 1 无变化返回 32（`0x20`）」，并在 R72 模型内新增设备级一致性自检，覆盖 BSDC 向量、AN205373 §3.1 三模式样例、ISR 打断后 BSD1 保存/恢复、非平凡恢复与 BSRR/BSD1 大端字节视图。探针 **22 PASS / 0 FAIL**。

## 1. 选点与一手依据

R72 将既有 `0x3F4→0x3FC` 前导零替身锚定为一手 BSM 规格并实现 BSD0/BSD1/BSDC/BSRR 四寄存器，但当时明确留下「BSDC 变化点检测的逐条手册样例因 OCR 混排未逐字确证」「BSD1 读回保存/恢复边界」两项开放边界。本轮按 `docs/d300-open-source-references.md` §1 第一梯队来源补齐确证：

- **AN205373（FR, MB91460, Bit Search）**：
  - §2.2.3：BSDC 载入需要检测「data changes from '0' to '1' or vice versa」首个位置的字；
  - §2.3：检测结果以 MSB（bit31）为基准，未检出时 BSRR 为 **`0x00000020`（32）**；0 检测例 `0xFFFFFFFE→0x1F`（首个 0 在位 0，相对 MSB 位置 31）；
  - §3.1：中断上下文保存/恢复示例使用 `Data[3] = {0x12340000, 0xFFAA5500, 0xFFF3230F}` 与 `I_Data = 0xFEDCBA98`，保存 BSD1 内容并在 ISR 检索后写回以恢复先前检索状态/结果。
- **MB91460 FR60 User Manual Ch.28 §5.3 / §8**：从 MSB 扫描检测首个变化位置；无检出返回 32（十进制）/`0x20`（十六进制）。
- 网络检索可核对到的公开 AN205373 摘录与 Table 1 索引：<http://www.shturl.cc/c6d10c0540691783a321fcdb809c0619>；MB91460 User Manual Ch.28 章节页：<https://www.manualslib.com/manual/54925/Fujitsu-Mb91460-Series-Fr60.html>（仅用于规格口径核对，不复制其页面代码）。

## 2. 模型改动（`qemu-fr/hw/fr/d300_disp.c`）

1. **`d300_bsm_detect_change()` 改为按手册字面逐位对扫描**：`uint32_t diff = (data ^ (data >> 1)) & 0x7FFFFFFFu;` 先做全 0/全 1 无变化快速判定（`diff==0 → 32`），随后从 `i=31..1` 比较 `bit i` 与 `bit(i-1)`，首次不同返回 `32-i`（范围 1..31）。与旧位式公式数值等价，但直接对应 AN205373「首个相邻变化位」文字口径；变化方向仅指 1→0 是旧边界注释笔误，已更正为 **0→1 或 1→0 双向**。
2. **新增 `d300_bsm_conform()` 设备级自检**（仅 `D300_A_BSM_CONFORM=1` 且已由 `D300_A_BSM=1` 建设备时调用），经真实 `d300_bsm_read/write` MMIO 函数重放 11 项检查，逐条输出 `FR-BSM-CONFORM` 行并汇总 `RESULT PASS|FAIL fails=... total=11`，结束后 `d300_bsm_reset()`：
   - 8 条 BSDC 向量（`00..→32`、`FF..→32`、`0x80000000→1`、`0x7FFFFFFF→1`、`0xFFFFFFFE→31`、`0x00FFFFFF→8`、`0xFFFF0000→16`、`0x12340000→3`）；
   - AN205373 §3.1 样例序列：BSD0 `0x12340000→0`、BSD1 `0xFFAA5500→0`、BSDC `0xFFF3230F→12`、ISR BSDC `0xFEDCBA98→7`、写回 BSD1 保存值 `0xFFAA5500→0`；
   - 非平凡保存/恢复：BSD1 `0x0F000000→4`，经 BSD0 `0xFFFFFFFF→32` 与 BSDC `0xFFFFFFFE→31` 打断后写回 BSD1，结果恢复为 4 且 BSD1 读回仍 `0x0F000000`，同时证明 BSD0/BSDC 不改写 BSD1 读回值；
   - BSRR/BSD1 大端字节视图：BSD1 `0x00000001` 得 BSRR=31，逐字节读回 `bsrr=0000001f`、`bsd1=00000001`。
3. **默认关与零回归**：未设置 `D300_A_BSM_CONFORM` 时 `d300_bsm_conform` 不调用，只保留原 R72 的 `D300_A_BSM`/`D300_A_BSM_SELFTEST` 路径；`D300_A_BSM=1` 但未开 CONFORM 时只输出建模行、不产生任何 `FR-BSM-CONFORM` 行；无开关时 0 条 `FR-BSM` 行。中英文 `qemu-fr/docs/device-env-vars.md(.en)` 均同步 `D300_A_BSM_CONFORM=1` 条目。

## 3. 确定性探针（`qemu-fr/tools/probe_r248_bsm_change_restore_conform.py`）

- **静态层（10 PASS）**：C 锚点、双语环境变量文档、一手引用文档记录 AN205373；8 条 BSDC 向量纯函数重放；独立两套 oracle（位对扫描 vs `(data^(data>>1))` 最高置位）对全部 16 位取值×高低半字排版共 **131072** 向量交叉核验 0 失配；双向非恒真对照（`0x7FFFFFFF→1` 与 `0xFFFFFFFF→32` 不同、低 4 位边界 31/30/29、按位取反位置不变）；AN205373 样例与非平凡恢复独立重算。
- **动态层（12 PASS）**：真实 `d300-a` 开 `D300_A_BSM=1 D300_A_BSM_CONFORM=1` 经 MMIO 重放：
  - 8 条 `kind=change` 字段与期望表逐条一致且 `bsrr==expect`、全 PASS，输出多值 `{1,3,8,16,31,32}`（非恒真）；
  - `kind=an_seq r0=0 r1=0 r2=12 r3=7 r4=0 saved=0xffaa5500 PASS`；
  - `kind=restore saved=0x0f000000 interrupted=31 restored=4 readback=0x0f000000 PASS`；
  - `kind=byteview bsrr=0000001f bsd1=00000001 PASS`；
  - `RESULT PASS fails=0 total=11`；
  - 仅开 `D300_A_BSM=1`：有建模日志但 0 条 `FR-BSM-CONFORM`；默认关：0 条 `FR-BSM`；既有 `D300_A_BSM_SELFTEST=1`：13 条 `FR-BSM-TEST` 仍全 PASS 且不触发 CONFORM。
- 探针退出码：0（**22 PASS / 0 FAIL**）；产物 `results/analysis/artifacts/r248_bsm_change_restore_conform/r248_bsm_change_restore_conform.json`。

## 4. 编译与回归

| 检查 | 结果 |
|---|---|
| `bash qemu-fr/tools/wsl_build.sh`（`-Werror`） | PASS，重编 `d300_disp.c`/链接成功 |
| `probe_r248_bsm_change_restore_conform.py` | **22 PASS / 0 FAIL** |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` | PASS |
| `probe_acpu_uarts.py` | **7/7 PASS** |
| `probe_r72_bsm.py`（既有 BSM 探针） | **16 PASS / 0 FAIL** |
| `probe_r245_uart1_sync_sck_fbyte.py` | **14/14 PASS** |
| `audit_assertions.py qemu-fr/tools` | PASS（411 个探针 0 FAIL / 76 条既有 WARN；本探针 0 WARN） |
| `audit_boundaries.py` | 退出 0（`env_total=678`、`device_vars=304`，其余以本轮审计输出为准） |
| `audit_docs.py` | 0 断链（报告与索引同步后复核） |

未跑全量 `gate_all.sh`。

## 5. 边界与下一步

- **仍为字访问口径**：手册要求 BSD0/BSD1/BSDC 字访问；当前模型沿用 R71/R72 字节/半字视图（大端逐字节组装/读回），未做真机硅级验证。本轮仅补强字节读回一致性，不宣称字节/半字写入与硅片完全等价。
- **BSD1 保存/恢复的解释边界**：AN205373 §3.1 明确 BSD1 可读回保存并在中断后写回恢复；当前模型验证的是「保存/恢复 BSD1 自身最后写入字及其 1 检测结果」且 BSD0/BSDC 不覆盖 BSD1 读回值。硬件是否把其他模式（BSD0/BSDC）的运行态编码进 BSD1 写回，公开资料未给出编码定义，仍保留为开放问题，未臆造。
- **运行期自然访问**：客户机启动窗口未自然访问 `0x3F0..0x3FF` 的边界仍不变；本轮自检为设备级 MMIO 一致性验证，不是客户机自然驱动证据。
- **未知项**：Φ/BGR 真机测定、RLT50 真机分频/硅级测定等 P2 边界仍开放。下一轮可继续从 P2 §4 的剩余边界（如 UART mode 4 / 停止位电气时序或 BSM 其他寄存器细节）或 P1 可落地子项中选点；本报告不改变 P1 状态。

## 6. 文件清单

- 修改：`qemu-fr/hw/fr/d300_disp.c`、`qemu-fr/docs/device-env-vars.md`、`qemu-fr/docs/device-env-vars.en.md`、`docs/d300-open-source-references.md`、`README.md`、`README.en.md`、`KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`
- 新增：`qemu-fr/tools/probe_r248_bsm_change_restore_conform.py`、`results/analysis/r248_bsm_change_restore_conform.md`、`results/analysis/artifacts/r248_bsm_change_restore_conform/r248_bsm_change_restore_conform.json`
