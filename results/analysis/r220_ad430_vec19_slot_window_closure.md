# Round 220（P1 §1）：`0xADFC2` 所在回调 `0xAD430` 的 vec `0x19` 共享槽窗口闭包

- **日期**：2026-12-30
- **性质**：纯只读取证（静态解码 + 定向动态轨迹），无 C/H/env 改动、无自然 RAM 写入、无合成 IRQ/flag/poke，P1 仍 OPEN
- **探针**：`qemu-fr/tools/probe_r220_ad430_vec19_slot_window_closure.py`（**10 PASS / 0 FAIL**）
- **工件**：`results/analysis/artifacts/r220_ad430_vec19_slot_window_closure/r220_ad430_vec19_slot_window_closure.json`
- **承接**：R219 闭合 `flag1 0x4000` 的 3 处 `sys_set_flg` 写者后再精确化其上游

## 1. 选点与 R219 精确化

R219 记录 `0xADFC2 sys_set_flg(1,0x4000)` 位于 `0xADFB4 wai_flg(4,0x4,2)` 下游。本轮反汇编发现该等待在 `0xAD430` 内被**常量地址位测试无条件跳过**，因此 `wai_flg` 饥饿并非 `0xADFC2` 的真正阻塞点；真正决定它能否到达的是回调 `0xAD430` 能否在 vec `0x19` 触发时刻占据共享槽 `[0x3F040]`。

## 2. 静态解码

| 环节 | 地址与指令 | 结论 |
|---|---|---|
| 向量/ICR | `0xFFF98 = 0x080B78`；`0x80236/#0x1A,r0` → `0x80242 stb [0x449]`（冷热两份 `0xF824C`/`0xF8258`） | A vec `0x19` 使能（等级 `0x1A`） |
| ISR 派发 | `0x80B82 #0x3F040,r4`；`0x80B8C/0x80B92 ld r4,r0`；`0x80B94 call r0` | 经共享槽 `[0x3F040]` 间接派发 |
| 回调注册链 | `0xACEF2 → 0xAD408`；`0xAD016 ldi:8 #0x1,r4` + `call:d -> 0xAD408`；`r4==2 → 0xAD74C`（空 `ret` 桩），否则 `→ 0xAD430` | `0xAD430` 是 `0xAD408(r4≠2)` 的回调 |
| 槽装卸 | `0xAD67C #0x3F040,r6`；`0xAD69C st r6,r4`（r5≠0）；`0xAD6EA st r6,r0`（r5=0 清槽）；`0xAD6F8 #0x3F040,r12` | `[0x3F040]` 为多客户端共享槽 |
| 槽内路径 | `0xADF72 btsth #0xE,r0`（掩码 `0xE0`）判 `[0x458D9].bits5..7`；`sel==0` 走 `0xADF7C #0x3F0EA,r0` → `0xADF80 btstl #0x2,r0` → `0xADF82 bne:d → 0xADFBA` → `0xADFC2 int #0x40`（`r4=1`、`r5=0x4000`、`r12=0xD0`） | 常量 `0x3F0EA & 2 = 2` 恒真，**跳过** `0xADFB4 wai_flg(4,0x4,2)`；纯函数真值表 `_sel_blocks(0x04)=False`、`_sel_blocks(0x24)=True`、`_const_bypasses_wai(0x3F0EA)=True`、`_const_bypasses_wai(0x3F0E8)=False` |
| 候选回调引用 | `0xACAFE` 9、`0xAD4F4` 1、`0xAD430` 1、`0xAD74C` 10 | `0xAD430` 仅由 `0xAD424` 装入 |

## 3. 定向动态取证（纯底座 40 s × 2 + 5 s 全默认关）

- 3 组全部 `phase=spi`、`error=None`，40 s 两组自然触发 FRT_BE vec `0x3E`（B 侧 331 步/331 计数）。
- vec `0x19` ISR `0x080B78` 与 `0x080B92 call r0` 自然命中 **78 次**，派发目标 `r0` 仅 `{0xACAFE, 0xAD4F4}`；`0xAD430` 与 `0xADFC2` 全 0。
- `[0x3F040]` 全量写入仅取 `{0x0, 0xACAFE, 0xAD430, 0xAD4F4}`。按步重建安装窗口交叉统计：
  - `0xAD430`：**175 个窗口，0 次** vec `0x19` 命中；
  - `0xACAFE`：16 个窗口，74 次命中；
  - `0xAD4F4`：4 个窗口，4 次命中；
  - `0x0`：195 个窗口，0 次命中。
  即全部 78 次 ISR 严格落在 `0xACAFE`/`0xAD4F4` 窗口内，与 `0xAD430` 窗口互斥。
- 回调安装点 `0xAD016` 自然运行 11 次，`[0x458D9]` 取 `0x4`（R213 `sel=0`），说明 `0xAD430` 内部 `0xADF72` 与常量跳过分支在静态上均已放行，`0xADFC2` 的 0 命中完全归因于 `0xAD430` 从未被 ISR 派发。
- 5 s 全默认关（0 诊断模型）对照：vec `0x19` 仍自然命中 9 次，`0xAD430`/`0xADFC2` 仍全 0，排除诊断模型引入。

## 4. 结论与边界

R219 对 `0xADFC2` 的「`wai_flg(4,0x4,2)` 下游」描述仅位置成立，功能上该等待由 `0xADF80` 常量位测试恒跳过；真正的必要门是**共享槽 `[0x3F040]` 在 vec `0x19` 触发瞬间装入 `0xAD430`**，而纯底座下两者窗口完全互斥。

未证部分：vec `0x19` 在纯底座/真机的上游事件源与 `0xAD430` 窗口调度条件（为何 `0xAD430` 安装窗口内不出现 vec `0x19`）；`0xB6664` 受 `[0x458F0].bit7` 门控（R205）。不外推、不伪造 flag/IRQ 或槽值，P1 仍 OPEN；未跑全量 `gate_all.sh`。
