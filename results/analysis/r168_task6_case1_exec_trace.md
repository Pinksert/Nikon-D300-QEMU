# Round 168：Task6 case1 `0xA6A30 → 0xA7FC6` 真实 TB 执行轨迹（P1 §1）

**探针**：`qemu-fr/tools/probe_r168_task6_case1_exec_trace.py`（静态 5 + 纯函数 1 + 动态 4 = **10 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r168_task6_case1_exec_trace/r168_task6_case1_exec_trace.json`
**工具改动**：`qemu-fr/tools/d300_ab_bridge.py` 新增可选只读观测参数 `a_debug=None` / `a_dfilter=None`（默认 `None` 时仍为原 `-d unimp` 且不追加 `-dfilter`，运行路径零改动；不新增环境变量）。
**依据/条目**：`KNOWN_ISSUES.md` §一.1（P1）子项 10「Task6 `0xA6A30` 为何走到 `0xA7FC6 wai_flg(4,0x780,2)`」；`docs/d300-open-source-references.md` §1 第一梯队 FR60/FR80 硬件手册与 RealOS 等待语义，以及 QEMU `-d exec`/`-dfilter` 只读 TB 追踪能力。

## §1 选点与思路

R162/R166/R167 已收敛 Task6 stacd=1 启动源与唤醒候选（vec `0x25` 槽 `0xA93AE` 置 `flag4 0x400`、vec `0x11` 初始 handler 不置位），但子项 10 的「Task6 为何走到 `0xA7FC6`」一直只由静态/单点 `reglog` 间接推断。本轮用 QEMU 原生 `-d exec` 配合 `-dfilter 0xA6A30..0xA7FE0`（只观测该函数地址区间）在零旋钮 A/B 桥接运行中记录实际 TB 执行序列，直接验证 `0xA6A30 → 0xA7FC6` 的选定路径与阻塞点。

## §2 静态与纯函数（6/6 PASS）

| 编号 | 结论 |
|---|---|
| S1 | `0xA6A30` 与 `0xA7FB6` 均是 A 固件有效解码站点 |
| S2 | `0xA7FB6..0xA7FC6` 连续 8 指令：`mov` / `ldi:20 0x780→r6` / `ldi:8 0xD2` / `add2` / `ldi:8 4→r5` / `ldi:8 2→r7` / `extsb` / `int #0x40`，无分支；现场即 `wai_flg(4,0x780,2)` |
| S3 | `0xA7FB6` 块之后紧接等待返回点 `0xA7FC8`，但块内无跳转，执行只能顺序到 `0xA7FC6 int #0x40` 后进入等待 |
| S4 | 入口分支锚点：`0xA6A52 cmp #3` + `0xA6A54 bne`，`0xA6B04 cmp #4` + `0xA6B06 bne`；stacd 非 3/4 时应跳到 `0xA6B04 → 0xA6BC6` |
| S5 | `d300_ab_bridge.py` 仅新增默认 `None` 的 `a_debug`/`a_dfilter`，默认仍 `-d unimp`、不追加 `-dfilter` |
| P1 | 纯函数 Trace 解析与 `-dfilter` 闭区间边界非恒真：`0xA6A30` 合法、普通日志返回 `None`；`0xA6A2F` 否、`0xA6A30` 是、`0xA7FE0` 是、`0xA7FE1` 否 |

## §3 动态结果（真实 A/B 双机，`runtime_b=14 s`，A 侧 `-d unimp,exec -dfilter 0xA6A30..0xA7FE0`）

- **基线 D1–D3**（`watch_a=ZERO_W_A`：`D300_A_UART3_MODE2_TX_ACK=1`；`watch_b=ZERO_W_B`：`D300_CTR5C_SPI_GATE_NATURAL=1`）：
  - `phase=spi`、`error=None`、`b_count=250`、`xfers=236`；
  - 函数区间共截获 **60 条 Trace**，首三条为 `0xA6A30 → 0xA6B04 → 0xA6BC6`，证明入口走了 `cmp #3` 不相等、`cmp #4` 不相等（stacd 非 3/4）的路径；
  - 主链里程碑全部命中：`0xA6BC6/BCA/BD6/BD8 → 0xA6E1E/3A/42/4E/62/7A → 0xA6F0C/F1E/F20/F36/F3A/F44/F96/FB4/FB8/FC8/FD8/FDC/FE0 → 0xA7A74/AA2 → 0xA7BBC/BDA → 0xA7C00/C0A/C14 → 0xA7F10/F2C/F2E/F3C/F3E/F40/F50/F54/F56/F5C/F5E/F7A/F8E/F98/F9A/FA2/FA4/FA8/FAA/FAC/FAE → 0xA7FB6`；
  - 末条 Trace 为 `0xA7FB6`（随后静态落 `0xA7FC6 int #0x40` 等待），全序列无 `0xA7FC8`/`0xA7FD0`/`0xA7FD2`/`0xA800A` 等等待后 PC，且全部 PC 在 `-dfilter` 闭区间内。
- **负向反事实 D4**：同配置加 `D300_A_DISPATCH=0` 后 `phase=c01`、**0 条 Trace**（`b_count` 亦停在 1 附近仅作辅助，不单独作判据），证明 Trace 不是恒真日志，Task6 进入依赖 A 侧启动调度链。

## §4 结论与边界

- **结论**：零旋钮自然运行中，Task6 stacd=1 实例确实从 `0xA6A30` 沿非 3/4 入口分支经 `0xA6B04→0xA6BC6` 进入初始化主链，顺序执行 60 个函数内 TB 后到达 `0xA7FB6` 块，最后的 `0xA7FC6 int #0x40` 即 `wai_flg(4,0x780,2)`；在 14 s 窗口内没有任何越过等待返回点 `0xA7FC8` 的 Trace。因此子项 10 的「为何走到 0xA7FC6」已由真实执行序列闭环：这是 Task6 启动初始化路径的确定终点，不是遗漏某条内部条件分支或另一条静态旁路。
- **边界**：本轮只读到 TB 级轨迹与静态锚点，未新增默认关器件/环境变量，不改变客户机行为；仍未定位 `flag4 0x780` 的自然外设写入源（vec `0x25`/`0x11` 或 `[0xBE]`/`[0x06]`），不宣称自然双固件联动打通；`-dfilter` 仅过滤该地址区间，区间外的调用（如 `0xA8F58`/syscall 内核）只通过区间内返回后的 TB 序列间接体现。
- **快速验证**：`bash qemu-fr/tools/wsl_build.sh` 构建 PASS（-Werror，未改 C）；`probe_r142_flag4_writer_callback_semantics.py` 回归由快速项覆盖（本轮 bridge 默认参数不变，`--spi-selftest` 30/30、`--spi-duplex` 默认 PASS）；`probe_acpu_uarts.py` 7/7；`audit_assertions.py` PASS（工具实测 333 探针文件 / 332 已纳入提交 / 77 WARN）；`audit_boundaries.py` env_total=597 / device_vars=265 / undocumented=84；文档相对链接 0 broken；`check_upload_rules.py --mode normal/head` PASS。未跑全量 `gate_all.sh`。