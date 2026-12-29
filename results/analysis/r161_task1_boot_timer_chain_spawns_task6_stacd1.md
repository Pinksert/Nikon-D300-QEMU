# Round 161：Task6 `stacd=1` 的启动上游——Task1 自身启动阶段 `0x81360→0x81400` 调度延迟回调链，经 `0x81744/0x8223A` 在 `0x82298` 发出 `sta_tsk(6,1)`

**探针**：`qemu-fr/tools/probe_r161_task1_boot_timer_chain_spawns_task6_stacd1.py`（静态 7 + 动态 14 + 汇总 1 = **22 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r161_task1_boot_timer_chain_spawns_task6_stacd1/r161_task1_boot_timer_chain_spawns_task6_stacd1.json`（31,329 bytes）
**配置**：R154/R159 g4b 基线（`D300_A_D582=1` + B 侧 TICK），从 `a_globals` 中剔除 `setflg-on-pc`/`setflg-id`/`setflg-bits`；未改默认 env、未改 QEMU C 模型、未做 RAM poke。

## §1 核心结论：Task1 自己调度了 Task6 的 `stacd=1` 启动

Round 160 只定位到「Task6 早期被 `0x822A2 sta_tsk(6,1)` 占用、后期 Task1 `0x816D2 sta_tsk(6,2)` 返回 E_OBJ」，未回答 `0x822A2` 由谁触发。本轮静态 + 动态把上游闭环到 **Task1 自身的启动阶段**：

1. Task1（入口 `0x8133A`）在 `0x8135C cmp #0,r8` / `0x8135E bne→0x81378` 闸门后（本配置 r8=0），于 **`0x81360 call→0x81400`**（step≈42k）。
2. `0x81400` 先做 flag 初始化（`clr_flg(4,~0x2000)`、`set_flg(2,0x4000)`、`set_flg(6,0x1000)`、`set_flg(9,4)`），随后在 `0x8145A..0x81462` 用 `r4=1/r5=0xC/r6=0x8225E` 调用 **`0x81744` 定时回调调度器**：写入 `[0x417F0]=0xC`（倒计时）与 `[0x417EC]=0x8225E`（回调指针），并置 `[0x3F404]` bit1。
3. `0x80588`（字表 `0xFFF50` 指向它）在 `0x80602 btstl #2,[0x3F404]` 后调用 `0x8223A`；`0x8223A` 每次对 `[0x417F0]` 减 1，归零则调用 `[0x417EC]` 指向的回调（并清 `[0x3F404]` 的 bit1）。
4. 延迟回调链：`0x8225E`（先调 `0xCF4AA`）→ 调度 `0x82278`（delay=10，`set_flg(9,0x400)`）→ 调度 `0x82298`（delay=8，**`0x822A2 sta_tsk(6,1)`**）→ 调度 `0x822B6`（delay=30，`set_flg(9,0x200)`）。
5. 同一 Task1 后期（step≈2.40e9）在 `0x816CA..0x816D2` 仍发 `sta_tsk(6,2)`；此时 Task6 早已被上述回调链以 stacd=1 启动并阻塞在 `0xA7FC6 wai_flg(4,0x780,2)`，因此 `0x816D4` 返回 `r12=0xFFFFFFC1`（E_OBJ）。

```
Task1 0x8133A
  0x81360 call 0x81400 (step 42k)
    └─ 0x81462 call 0x81744: [0x417F0]=0xC, [0x417EC]=0x8225E, [0x3F404]|=2
         └─ 0x8223A tick: 0xC→0 → call 0x8225E (step 53.6m)
              0x8225E → delay 10 → 0x82278 set_flg(9,0x400) (step 95.6m)
                 → delay 8 → 0x82298 → 0x822A2 sta_tsk(6,1) (step 141.3m)
                       → delay 30 → 0x822B6 set_flg(9,0x200) (step 290.5m)
Task6 0xA6A30 r4=1 (step 139.8m) → 0xA7FC6 wai_flg(4,0x780,2)
Task1 0x816D2 sta_tsk(6,2) (step 2.40e9) → 0x816D4 r12=0xFFFFFFC1 E_OBJ
```

## §2 静态检查（7/7 PASS）

| 编号 | 结论 |
|---|---|
| S1 | Task1 入口 `0x8133A stm1`…`0x813FE ret`；`0x8135A ldi #2,r5`、`0x8135C cmp #0,r8`、`0x8135E bne→0x81378`、`0x81360 call→0x81400` |
| S2 | `0x81400` 初始化：`0x8140E clr_flg(4,~0x2000)`（r5=0xFFFFDFFF/r12=0xD1）、`0x81438 set_flg(2,0x4000)`、`0x81444 set_flg(6,0x1000)`、`0x81450 set_flg(9,4)`；`0x8145A r4=1/r5=0xC/r6=0x8225E/0x81462 call→0x81744` |
| S3 | `0x81744`：`ldi [0x3F404]`、`cmp #1,r4`、bne→`0x8175C`；`0x8174C..0x81750 sth r5→[0x417F0]`、`0x81752..0x81756 st r6→[0x417EC]`、`0x81758 borl #2,[0x3F404]`；否则 `bandl #0xD` 清 bit1 |
| S4 | 字表 `0xFFF50=0x80588`；`0x80602 btstl #2,[0x3F404]`→`0x80606 ldi 0x8223A`→`0x8060A call`；`0x8223A` 对 `[0x417F0]` 做 `lduh/add2 -1/sth`，非 0 bne 返回，归零后 `[0x3F404]&=0xD`、取 `[0x417EC]` 并 `call r0` |
| S5 | 延迟链：`0x8225E` 调 `0xCF4AA` 后以 delay 10 调度 `0x82278`；`0x82278` 发 `set_flg(9,0x400)`（r4=9/r5=0x400/r12=0xD0/`0x82284 int`）再以 delay 8 调度 `0x82298`；`0x82298` 发 `sta_tsk(6,1)`（`0x822A2 int`）再以 delay 30 调度 `0x822B6`；`0x822B6` 发 `set_flg(9,0x200)`（`0x822C0 int`） |
| S6 | 同一 Task1 后期 `0x816CA..0x816D2` 仍发 `sta_tsk(6,2)`（r4=6/r5=2/r12=0xE9），随后 `0x816D4/0x816D8` 置 `[0x45571] bit7` |
| S7 | Task6 入口 `0xA6A30 stm1` 与 `0xA7FB8..0xA7FC6 wai_flg(4,0x780,2)`（r5=4/r6=0x780/r7=2/r12=0xD2） |

## §3 动态结果（12 个 90 s 运行：10 reglog + 2 stw，并发 6；全部 `phase=spi`/`error=None`，`b_count=1124–1148`）

| PC / 观测点 | 命中 | 首样本（step / regs） | 结论 |
|---|---|---|---|
| `0x81360` | 1 | step 42,376；r8=0/r5=2 | Task1 进入 `0x81400` 启动初始化 |
| `0x81462` | 1 | step 42,563；r4=1/r5=0xC/r6=0x8225E | 调度 0x8225E（delay=0xC） |
| `0x8225E` | 1 | step 53,592,693 | 延迟回调 1 实际执行 |
| `0x82284` | 1 | step 95,572,912；r4=9/r5=0x400/r12 low 0xD0 | `set_flg(9,0x400)` |
| `0x82298` | 1 | step 136,436,723 | 延迟回调 2 调度 `0x82298` |
| `0x822A2` | 1 | step 141,289,769；r4=6/r5=1/r12 low 0xE9 | `sta_tsk(6,1)` |
| `0x822C0` | 1 | step 290,513,545；r4=9/r5=0x200/r12 low 0xD0 | `set_flg(9,0x200)` |
| `0xA6A30` | 1 | step 139,770,053；r4=1 | Task6 以 stacd=1 启动 |
| `0x816D2` | 1 | step 2,403,032,795；r4=6/r5=2/r12 low 0xE9 | Task1 后期仍发 `sta_tsk(6,2)` |
| `0x816D4` | 1 | step 2,455,418,999；r12=0xFFFFFFC1 | 返回 E_OBJ |
| stw `[0x417EC..0x417F4)` | — | `0x81750 [0x417F0] 0→0xC` @ step 45,130；`0x81756 [0x417EC] 0→0x8225E` @ step 45,132；后续写入 0x82278/0x82298/0x822B6 | 调度器回调链闭环 |
| stw flag9 `0x45CC0` | — | `0xFED42 0→0x4` @45,958；`0x4→0x404` @103,367,298；`0x404→0x604` @293,586,552 | `0x400`/`0x200` 均由 `set_flg(9,...)` 自然生效 |

注：各 PC 是独立运行，step 存在数个百分点跨运行漂移；D11 用阶段窗口（启动 <1e6、回调链 4e7–2e8、`0x822C0` 2e8–5e8、`0x816D2` >2e9）与 `0x82298/0x822A2` 同窗口约束，未强行跨运行逐 PC 严格不等式。

## §4 结论边界与下一步

- **结论**：Task6 的 stacd=1 并非外部偶发中断启动，而是 Task1 启动阶段通过 `0x81400→0x81744` 调度、`0x80588/0x8223A` 定时分发的固定延迟回调链，在 `0x82298/0x822A2` 发出；因此 Task1 后期 `sta_tsk(6,2)` 的 E_OBJ 是同一任务启动流程内的确定性自冲突，不是竞态。
- **对自然双固件联动的含义**：G4b（`0x81720 wai_flg(4,0x800,2)`）要自然成立，只有两条路：① 让 Task6 stacd=1 实例从 `0xA7FC6 wai_flg(4,0x780,2)` 自然返回并在 `0x816D2` 之前退出（DORMANT），使 `sta_tsk(6,2)` 成功创建 case2；② 改变 Task1 启动阶段 `0x81400` 的调度条件（需先查清 r8 在该点的物理/配置含义，本轮只证明 r8=0 时必走）。
- **R162 建议**：优先追 ①——静态/动态梳理 Task6 case1 `0xA6BCA..0xA7FC6` 的全部路径，查清 `wai_flg(4,0x780,2)` 的等待语义（AND/OR）与 flag4 `0x100/0x200/0x400` 的自然写者（R142 曾提回调槽 `0x3F0E4/0x3F07C/0x3F020`）；顺带核实 `0x8225E` 内调用 `0xCF4AA` 是否与本配置的硬件输入相关。
- **边界**：本轮只读取证与诊断配置，不改默认 env/模型、不做修复；`0x81AB2`/`0x8A87E` 两处 `sta_tsk(6,2)` 与 `0x8A850 sta_tsk(6,1)` 未单独打点；未跑全量 `gate_all.sh`。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r161_task1_boot_timer_chain_spawns_task6_stacd1.py  # 22 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools                          # 325 探针 / 77 WARN
python3 qemu-fr/tools/audit_boundaries.py                                        # env_total=595/device_vars=263/undocumented=87
python3 qemu-fr/tools/check_upload_rules.py --mode head                          # UPLOAD-RULES: PASS
```
