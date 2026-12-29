# Round 160：去掉 `setflg-on-pc=0x81720` 后 G4b 自然性诊断——Task6 已被 `stacd=1` 占用，`sta_tsk(6,2)` 返回 E_OBJ，case2 从未执行

**探针**：`qemu-fr/tools/probe_r160_task6_stacd1_blocks_g4b_case2.py`（静态 7 + 动态 13 + 汇总 1 = **21 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r160_task6_stacd1_blocks_g4b_case2/r160_task6_stacd1_blocks_g4b_case2.json`（11,311 bytes）
**配置**：R154/R159 g4b 基线（`D300_A_D582=1` + B 侧 TICK），从 `a_globals` 中剔除 `setflg-on-pc`/`setflg-id`/`setflg-bits`（等价于去掉 `setflg-on-pc=0x81720`）；未改默认 env、未改 QEMU C 模型、未做 RAM poke。

## §1 核心结论（验证并纠正用户 Round 160 假设）

用户静态分析指出 `0x816D2 sta_tsk(6,2)` 启动的 Task6 case2 若卡住，只可能在 `0xA89EE` 的 7 个短轮询循环之一，并建议给 `0xA6CB2/0xA6CC4/0xA6CDC/0xA6D16` 打 reglog。本轮 90 s 实测结果：

1. **`0xA6CB2` / `0xA6CC4` / `0xA6CDC` / `0xA6D16` 全部 0 命中**——Task6 **根本没有进入 case2**，`0xA89EE` 从未被调用，因此不是卡在 7 个短轮询循环。
2. **真正阻断点在更前置的 `0x816D2`**：reglog `0x816D4`（`sta_tsk(6,2)` 返回点）命中 1 次且 `r12=0xFFFFFFC1`，即 **E_OBJ（-41）**。原因：Task6 在早期已被 `0x822A2` 的 `sys_sta_tsk(6,1)` 以 **stacd=1** 启动（step≈1.31e8 命中 `0x822A2`，step≈1.41e8 命中 Task6 入口 `0xA6A30` 且 `r4=1`），走 case1 后永久阻塞在 `0xA7FC6 wai_flg(4,0x780,2)`（step≈1.45e8 命中，r5=4/r6=0x780/r7=2/r12 low=0xD2）。单实例 Task6 处于 WAIT 状态，`sta_tsk(6,2)` 必然返回 E_OBJ，case2 永远不会被创建。
3. **完整双端等待**：Task1 在 `0x81720 wai_flg(4,0x800,2)` 命中 1 次（step≈2.64e9，r5=4/r6=0x800/r7=2/r12 low=0xD2）；stw flag4 pattern `0x45C70` 全程无任何 `0x800` 置位事件（仅 step 2,362,983,396 由 `0xFED42` 置入 `0x2000`，来自其他写者），`[0x45571]` 由 `0x816D8` 置 `0x80`（step 2,515,885,922）。

```
Task6 stacd=1 (由 0x822A2 启动, step~1.3e8)
  入口 0xA6A30 r4=1 → case1 → 0xA7FC6 wai_flg(4,0x780,2)   [永久等待]
Task1
  0x816D2 sta_tsk(6,2) → r12=0xFFFFFFC1 E_OBJ               [Task6 非 DORMANT]
  0x81720 wai_flg(4,0x800,2)                               [永久等待]
  case2 (0xA6CB2→0xA6CC0 call 0xA89EE→0xA6CDC set 0x2000
         →0xA6D0A chg_pri→0xA6D16 set 0x800)               [从未执行]
```

## §2 静态检查（7/7 PASS）

| 编号 | 结论 |
|---|---|
| S1 | 任务表基 0xFE004/步距 0x1C：task1 记录基 0xFE020（entry=0x8133A/stack=0x462EC/TCB=0x45A28）；task6 记录基 0xFE0AC（entry=0xA6A30/stack=0x467D0/TCB=0x45B04） |
| S2 | Task1 0x816BC..0x816D4：`clr_flg(4,~0x800)` → `0x816CA ldi #6,r4` / `0x816CC ldi #2,r5` / `0x816CE r12=0xE9` → `0x816D2 int` sys_sta_tsk(6,2) → `0x816D4 ldi [0x45571]` → `0x816D8 borh #8` 置 bit7；r25 表 0xE9=sys_sta_tsk，r96 表 0xFFFFFFC1=E_OBJ |
| S3 | Task1 在 `[0x45571]` bit7 置位后 `0x81712..0x81720` 发 `wai_flg(4,0x800,2)`（r5=4/r6=0x800/r7=2/r12=0xD2），返回点 `0x81722 st r4,r13` |
| S4 | Task6 入口 `0xA6A30` 按 r4 依次 `cmp #3→#4→#1→#2`（`0xA6A52/0xA6B04/0xA6BC6/0xA6CB2`，bne 目标 `0xA6B04/0xA6BC6/0xA6CB2/0xA6D1A`）；r4=1 进入 case1，r4=2 才进入 `0xA6CB6`；`0xA7FB8..0xA7FC6` 为 `wai_flg(4,0x780,2)` |
| S5 | Task6 case2 `0xA6CB2 cmp #2` → `0xA6CC0 ldi 0xA89EE`/`0xA6CC4 call` → `0xA6CDC set_flg(4,0x2000)` → `0xA6D02..0xA6D0A chg_pri(6,1)`（r12=0xE5）→ `0xA6D0C..0xA6D16 set_flg(4,0x800)` → `0xA6D18 bra 0xA6E0A` → `0xA6E14 int 0xEB`（sys_ext_tsk） |
| S6 | `0xA89EE` 及其子函数族 `[0xA89EE,0xA8DEB)`（`0xA8A5E/0xA8B9E/0xA8DEA` 以 ret 结束）**0 处 `int #0x40`**，内部不可能有 RealOS 等待 syscall |
| S7 | 全镜像 `sys_sta_tsk` 普查：`sta_tsk(6,1)` 仅 `0x822A2`、`0x8A850`；`sta_tsk(6,2)` 仅 `0x816D2`、`0x81AB2`、`0x8A87E`（较用户清单多出 `0x8A87E`）；`0x822A2` 位于 `0x82298..0x822A2`（r12=0xE9/r4=6/r5=1/int） |

## §3 动态结果（12 个 90 s 运行，并发 6；全部 `phase=spi`、`error=None`，`b_count=1126–1133`）

| 运行（reglog/stw） | 命中 | 首样本 | 结论 |
|---|---|---|---|
| `0x816D2` | 1 | r4=6/r5=2/r12 low=0xE9 @ step 2,857,410,019 | Task1 发出 sta_tsk(6,2) |
| `0x816D4` | 1 | r12=0xFFFFFFC1 @ step 2,784,375,550 | 返回 E_OBJ，Task6 非 DORMANT |
| `0x822A2` | 1 | r4=6/r5=1/r12 low=0xE9 @ step 131,029,202 | Task6 stacd=1 来源 |
| `0xA6A30` | 1 | r4=1 @ step 141,277,715 | Task6 入口确实以 stacd=1 启动 |
| `0xA7FC6` | 1 | r5=4/r6=0x780/r7=2/r12 low=0xD2 @ step 144,724,154 | Task6 阻塞于 flag4 0x780 |
| `0xA6CB2` | 0 | — | case2 从未进入 |
| `0xA6CC4` | 0 | — | `0xA89EE` 从未调用 |
| `0xA6CDC` | 0 | — | case2 的 set 0x2000 未执行 |
| `0xA6D16` | 0 | — | case2 的 set 0x800 未执行 |
| `0x81720` | 1 | r5=4/r6=0x800/r7=2/r12 low=0xD2 @ step 2,641,453,706 | Task1 阻塞于 G4b |
| stw `0x45C70`（flag4 pattern） | — | `0xFED42 old=0→new=0x2000` @ step 2,362,983,396；无 `0x800` 置位 | G4b 自然条件无法满足 |
| stw `0x45571` | — | `0x816D8 old=0→new=0x80` @ step 2,515,885,922 | Task1 已过 bit7 闸门 |

## §4 结论与边界

- **结论**：G4b（`0x81720 wai_flg(4,0x800,2)`）在去掉 `setflg-on-pc=0x81720` 后失败，不是卡在 `0xA89EE` 的短轮询循环，而是 Task6 的单实例已被更早的 `0x822A2 sta_tsk(6,1)` 占用并阻塞在 `0xA7FC6 wai_flg(4,0x780,2)`，导致 Task1 的 `sta_tsk(6,2)` 返回 E_OBJ，case2 从未被调度执行。
- **下一步建议**：① 追 `0x822A2` 的上游触发链（`0x8060A→0x8223A`，函数 `0x80522` 经 `0x80500` 进入），确认是否能阻止/延后 stacd=1 启动；② 追 `0xA7FC6` 的 flag4 0x780 自然来源（R142 指出回调槽 0x3F0E4/0x3F07C/0x3F020 的写者 `0xA8EB8/0xA9170` 等），或让 Task6 stacd=1 完成后再 `sta_tsk(6,2)`；③ 复核另外两个 `sta_tsk(6,2)` 站点 `0x81AB2`/`0x8A87E` 与 `0x8A850` 是否在更长窗口命中。
- **边界**：本轮只做只读取证与诊断配置，不加新 C 模型、不改默认 env、不做修复；`0x8A850`/`0x81AB2`/`0x8A87E` 未单独打点；未跑全量 `gate_all.sh`。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r160_task6_stacd1_blocks_g4b_case2.py   # 21 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools                # 324 探针 / 77 WARN
python3 qemu-fr/tools/audit_boundaries.py                              # env_total=595/device_vars=263/undocumented=87
python3 qemu-fr/tools/check_upload_rules.py --mode head                # UPLOAD-RULES: PASS
```
