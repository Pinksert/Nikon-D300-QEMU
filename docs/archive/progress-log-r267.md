# 进展日志归档：Round 267

> 2026-12-31 自 `docs/progress-log.md` 精简迁出（逐字保留）。

## Round 267（2026-12-31，P1 §1 根状态块偏移语义复核、`0x246618` 三行门与祖先方法自然基线；纯只读零 C/H 改动）
- **选点与边界**：承接 R266 根菜单链结论并独立复核，修正草稿对 `0x21E81E` 安装站点的 r13 偏移寻址误读；零 C/H 改动、零新增 env、零客户机 RAM/IRQ/flag/帧注入，`-M d300-b` 自然 B-only 8 组×10 s 严格串行，P1 仍 OPEN。
- **静态与纯函数（P1–P5、S1–S6）**：根状态块基址 `0x9F595AAC` 由 `0x21E81E` 装入 r5，`0x21E830 ldi8 #16,r13`+`0x21E832 st` 写 `[0x9F595ABC]=R192`，`0x21E836`+`0x21E838 sth` 写 `[0x9F595AC0]=0`，`0x21E842`+`0x21E854 stb` 写 `[0x9F595AC2]` 种类；唯一调用点 `0x178832/0x178838`，enter helper `0x217436` 同基址 r2 并以 r13=4 读 `+4`（`0x9F595AB0`）。`0x246618` 为三行门：`0x246650` 比 `0x9F5BD860(+0)`、`0x24670a` 比 `+0x10`、`0x24674e` 比 `+0x20`；row2 `0x246752→0x23C772` 写 `C=P260`，修正“仅 row0 通过”的截断读法。选择链/动作表/方法表/引用计数复验全通过。
- **动态（D1–D10，B-only 自然启动）**：boot HMP `pmemsave` 得 `[0x9F5A3118]=0`、`[0x9F595AAC]=0x04000000`、`[0x9F595ABC]=0`（非 R192），`rootstate[0x10:0x18]==rootptr`，`R192` 64B 等于 ROM；8 组 10 s 对 root/214/257/260/266 init/step、`0x217426`/`0x246618`/`0x247DC6`/`0x217436`、`0x178838`/`0x21E832` 全 0 命中（boot `0x40384` 正对照恰 1 行），8 组 `stw [0x9F5A3118]` 各恰 1 行 `PC=0x40384 old=new=0` 且 steps 一致。
- **验证与下一步**：`probe_r267_root_state_offsets_and_ancestor_method_baseline.py` **21 PASS / 0 FAIL**；`d300_ab_bridge.py --spi-selftest` 30/30 PASS、`--spi-duplex` PASS、`probe_acpu_uarts.py` PASS；`audit_assertions.py qemu-fr/tools` 434 文件 0 FAIL / 76 既有 WARN；`audit_boundaries.py` 计数不变（`env_total=694`/`device_vars=320`/`undocumented_device=32`）；未改 C/H；下一步仍按 R266 候选：① `0x9F58D442` bit5(`0x20`) 生产者与 `0x96 sys_pol_flg` 实参/返回；② `0x17AE04` CF 文件门与 `0x9F59F90A` 文件名来源；③ `0x178838` 上游未自然调用条件与 `0x138C72` 事件环入队断点。见 [`r267_root_state_offsets_and_ancestor_method_baseline.md`](../../results/analysis/r267_root_state_offsets_and_ancestor_method_baseline.md)。
