# Round 172（P2 §4）：DIM `IOS[0]`↔ICR vec `0x3F` 级别源交叉联动（默认关）

## 1. 选点与一手依据

- 驱动条目：`KNOWN_ISSUES.md` §一.4（P2「外设时序与硬件细节」）ICR 与 DIM 两条开放边界中均保留“未与 DIM `IOS[0]` 级别源交叉联动”。Round 74 建了 DIM 的 `IOS[0]` 级别源选择，Round 75 又把 ICR 接到 `fr_request_irq`，但 ICR 回调对 vec `0x3F` 固定读取 `ICR47`（`ICRnn=vec 16+nn` 通用映射）；当 `IOS[0]=0` 时 DIM 规格规定取 `ICR23`，两者在 `ICR23≠ICR47` 或 `ICR23=0x1F` 禁用时会错配。
- 一手规格：`docs/d300-open-source-references.md` §1 第一梯队 Fujitsu/Infineon FR60 Hardware Manual Ch.11 §11.1、MB91460 FR60 User Manual Ch.27 与 AN205265 §2.2–2.3：延迟中断固定 vec `0x3F`，`IOS[0]=0` 取 `ICR23(0x457)`、`IOS[0]=1` 取 `ICR47(0x46F)`，级别 `max(raw&0x1F,16)`、`31=禁用`。
- 本轮不改变默认路径：首次新增默认关 `D300_A_DIM_ICR_LINK=1` 与 `_LINK_SELFTEST=1`，关闭时 `d300_icr_level_for_vec()` 仍走原通用映射，DIM 与 ICR 初始化/日志逐字节不变。

## 2. 设备模型改动

### `qemu-fr/hw/fr/d300_icr.h` / `d300_icr.c`

1. 新增回调类型与默认关注册 API：`typedef unsigned (*D300IcrDimLevelFn)(void *opaque);`、`bool d300_icr_set_dim_link(D300IcrDimLevelFn fn, void *opaque);`；仅当 `d300_icr_active != NULL` 且 `icu_levels_on`（`D300_ICR=1` + `D300_ICU_ICR_LEVELS=1`）时注册成功。
2. `d300_icr_level_for_vec()` 仅在 `vec == 0x3FU` 且 DIM 回调非 NULL 时返回 DIM 选择级别（低 5 位）；其它向量仍按 `ICRnn=vec 16+nn` 通用映射。未开 LINK 时回调为 NULL，原 R75/R171 路径零改动。
3. `d300_icr_set_dim_link()` 注册的回调挂在 ICR 模块级静态指针；当前一机一 CPU（d300-a 或 d300-b）生命周期内有效。

### `qemu-fr/hw/fr/d300_dim.c`

1. **纯函数**：`d300_dim_vec_level(unsigned vec, uint8_t icr23, uint8_t icr47, uint8_t ios0, uint8_t fallback)` 对 vec `0x3F` 复用 R74 `d300_dim_level()` 的 `IOS[0]` 选择/钳位，其它向量透传 `fallback & 0x1F`；`d300_dim_icr_link_cb()` 绑定当前 `D300Dim` 状态。
2. **默认关开关**：
   - `D300_A_DIM_ICR_LINK=1`：要求 `D300_A_DIM=1` + `D300_ICR=1` + `D300_ICU_ICR_LEVELS=1`；满足则注册回调并打印 `FR-DIM-ICR-LINK: enabled IOS[0] selector for ICR vec=0x3f`；缺前置则打印 `FR-DIM-ICR-LINK: unavailable` 并保持默认行为。
   - `D300_A_DIM_ICR_LINK_SELFTEST=1`：仅 LINK 注册成功时在 `d300_add_dim()` 中运行 `d300_dim_icr_link_selftest()`，经真实 `d300_dim_dicr_write() → fr_request_irq() → d300_icr_level_cb() → DIM 回调` 路径重放 4 条样例并打印 `FR-DIM-ICR-LINK-TEST ... PASS|FAIL`：
     1. `IOS[0]=0, ICR23=0x17, ICR47=0x1E` → 取 ICR23，level 23，挂起；
     2. `IOS[0]=1, ICR23=0x17, ICR47=0x1E` → 取 ICR47，level 30，挂起；
     3. `IOS[0]=0, ICR23=0x1F, ICR47=0x1E` → ICR23 禁用，不挂起（反事实：旧固定 ICR47 会误取 level 30）；
     4. `IOS[0]=0, ICR23=0x0F, ICR47=0x1E` → 钳位 level 16，挂起。
3. **状态卫生**：live 自检保存并恢复 `D300Dim` 的 `dlyi/icr23/icr47/ios0/raises/clears/rejects`、`irq_pend[0x3F]`、`irq_lvl[0x3F]`、`irq_pending`、`cs->interrupt_request`、`cs->exit_request`、`cs->neg.icount_decr.u32`，启动前不残留测试挂起或计数。
4. **文档同步**：`qemu-fr/docs/device-env-vars.md` 与 `.en.md` 新增 `D300_A_DIM_ICR_LINK=1` / `D300_A_DIM_ICR_LINK_SELFTEST=1` 条目并指向本报告。

## 3. 探针与结果（`qemu-fr/tools/probe_r172_dim_icr_link.py`）

**26 PASS / 0 FAIL**，工件：`results/analysis/artifacts/r172_dim_icr_link/r172_dim_icr_link.json`。

- **静态（10 PASS）**：`d300_dim.c` 纯函数/回调/live 自检/默认关锚点齐全；`d300_icr.c/.h` 回调接入与 API 存在；`nikon_d300.c` 中 ICR 先于 DIM 建立；中英文 env 文档同步 2 个键；独立 Python 纯函数重放 4 条样例 0 失配；非 vec `0x3F` 透传 fallback 成立；纯函数与旧钩子反事实 `30≠23`、`30≠31`、`0x0F→0x10≠0x0F`。
- **真实 QEMU 对照（16 PASS）**，均使用 `-M d300-a` + `data/A3000111.bin`：
  - **LINK_SELFTEST**（`D300_ICR=1 D300_ICU_ICR_LEVELS=1 D300_A_DIM=1 D300_A_DIM_ICR_LINK=1 D300_A_DIM_ICR_LINK_SELFTEST=1 D300_ICU_LOG=1`）：4 条 `FR-DIM-ICR-LINK-TEST` 全 PASS，输出与独立 oracle 逐字段一致；`FR-ICU: vec=0x3f` 实际覆盖 `icr=23/30/16 enabled`；`FR-DIM-ICR-LINK: enabled` 存在。
  - **自然 IOS=1 + LINK**：客户机自然写 `ICR47(0x46F)=0x1E` 后 `0x44=1` 以 level 30 raise、`0x44=0` clear；`FR-ICU vec=0x3f sw=30 icr=30 enabled`，无自检行。
  - **反事实 IOS=0 + LINK**（默认 `D300_A_DIM_IOS=0`，`ICR23=0x1F`）：`0x44=1` 走 `disabled` level 31，0 条 `FR-ICU vec=0x3F`，证明未误取 `ICR47=0x1E`。
  - **关闭 LINK 的 IOS=1 对照**：仍按旧通用 ICR47 路径 level 30 raise，`FR-ICU sw=30 icr=30`；0 条 `FR-DIM-ICR-LINK` / `LINK-TEST` 行，证明默认行为零改动。
  - **缺前置**（仅 `D300_A_DIM=1 + LINK=1 + LINK_SELFTEST=1`，无 `D300_ICR`/`LEVELS`）：打印 `FR-DIM-ICR-LINK: unavailable`，0 条 `LINK-TEST` / `FR-ICU vec=0x3F`。
  - **默认全关**：0 条 `FR-DIM` / `FR-DIM-ICR-LINK` / `FR-ICU` 行。

## 4. 快速验证

- `bash qemu-fr/tools/wsl_build.sh`（ninja `-Werror`）构建 PASS。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**；`--spi-duplex`：PASS。
- `probe_acpu_uarts.py`：7/7；`probe_r74_dim.py`：23/23；`probe_r75_icu_levels.py`：21/21；`probe_r167_dim_alias38.py`：12/12；`probe_r171_icr_pending_rearb.py`：16/16；`probe_r172_dim_icr_link.py`：26/26。
- `audit_assertions.py qemu-fr/tools`：PASS；`audit_boundaries.py`：记录实测计数于 `KNOWN_ISSUES.md` / README；文档相对链接 0 broken；`check_upload_rules.py` normal 与 `--mode head` PASS。
- 未跑全量 `gate_all.sh`；未提交既有运行产物 JSON 或工作树无关改动。

## 5. 边界与下一步

- 本轮仅闭合 DIM `IOS[0]` 与 ICR vec `0x3F` 级别的**模型交叉联动**；`IOS[0]` 真机置位来源仍未定位、DIM 与 ICR 真实硅片同周期多中断源竞争/仲裁仍未建模、未做硅级测定；其他向量仍按 `ICRnn=vec 16+nn`，未把 DIM 的 `0x0C03` 泛化到其它向量。
- live 自检是显式环境变量下的受控启动前测试（保存/恢复 DIM+CPU 状态），不构成自然固件触发或真机证明；LINK 开关默认关，默认路径逐字节零改动、零回归。