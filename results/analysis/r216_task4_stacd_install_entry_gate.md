# Round 216：Task 4 入口 `stacd` 早退门与 `/install` 处理函数可达性闭合

基线：`Pinksert/Nikon-D300-QEMU` main @ `d62739e`（Round 214；并发 R215 在途）。
方法：`emu/fr_dis.py` 全镜像静态解码 + 纯底座（无 g4b 合成注入）定向 `reglog` / `stw`；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke、不宣称自然打通**。

探针：`qemu-fr/tools/probe_r216_task4_stacd_install_entry_gate.py` **10 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r216_task4_stacd_install_entry_gate/r216_task4_stacd_install_entry_gate.json`。

## 1. 选点与结论

R214 证明 `/install` 改写链 `0x8C50C → 0x8EB2C → 0x8EBA0 → 0x8EC2A` 全部 0 命中，且 `flag2 0x4000` 本身自然置位。本轮追 `0x8C50C` 所在函数，将子项 ① 的阻塞精确定位到 **Task 4 入口 `stacd` 早退门**：

- `0x8C486` 是 RealOS **Task 4 入口**（任务描述表 `0xFE064`：w1=tid4/prio4、w4=`0x8C486`、w5=`0x46600`），入口参数 `stacd` 在 r4。
- `0x8C494..0x8C49E` 计算 `r0 = (stacd & 0x3F) - 5` 并 `btsth #0x8`（掩码 `0x80`）判 bit7：当 `(stacd & 0x3F) < 5` 时跳早退分支 `0x8C57E`，**完全绕过 `0x8C50C` 与 `0x8EB2C`**；仅 `(stacd & 0x3F) >= 5` 且 `stacd != 0` 才落入主路径 `0x8C50C`。
- 纯底座唯一自然启动 `sta_tsk(4, 0x8082)`（`0x8C7F4`）：`0x8082 & 0x3F = 2 < 5`，`0x8C49E` 见 `r8=0x2` → 早退分支 `0x8C5A0` → `0x8C600 set_flg(1,0x8000)` → 清 `[0x3FF5F]=0` 返回。
- 精确口径修正：`[0x3FF5F] == 8` 在主路径两分支**均调用 `0x8EB2C`**，只决定 `0x8E134` 与 `0x8EB2C` 的先后顺序，不是 `/install` 门控（R195 曾把 `[0x3FF5F]==8` 记为 `0x8EC6C` 链门控）。

## 2. 静态闭合（S1–S5）

- **任务身份**：表头 `0xFE00C=0x000C001C`（stride `0x1C`），Task 4 记录 `0xFE064`。
- **早退门真值表**：`_early_taken(stacd) = (((stacd&0x3F)-5) & 0x80) != 0`，`_can_call_install(stacd) = stacd!=0 and not _early_taken(stacd)`；`0x8082`(低6位2) 早退，`0x6`/`0x30`/`0x31`/`0x832` 可达 `0x8EB2C`，非恒真。
- **两路径分流**：早退 `0x8C57E..0x8C612` 0 处引用 `0x8EB2C`；主路径 `0x8C50C..0x8C538` 在 `0x8C51E`/`0x8C52C` 两处装入 `0x8EB2C` 并由 `0x8C522`/`0x8C530` 调用。
- **`sta_tsk(4,stacd)` 全镜像 23 处**（`sys_sta_tsk` 服务 `0xE9`），其中 `0x8CFFC(0x6)`、`0x8CF3E(0x30)`、`0x8CF7E(0x31)`、`0x8CFC0(0x832)` 等满足门控，但纯底座未自然到达。
- **`flag2 0x4000` 3 处写者**：全镜像仅 `0x81442`/`0xA63A0`/`0xA63D6` 三处 `sys_set_flg(2,0x4000)`（服务 `0xD0`），排除 `0x8EB48 wai_flg(2,0x4000,3)` 等待对象饥饿。

## 3. 定向动态实测（**10 PASS / 0 FAIL**）

底座：无 g4b 注入纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + A `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 2 + 5 s 全默认关对照，全部 `phase=spi` / `error=None`，40 s 两组均自然触发 FRT_BE vec `0x3E`。

| 运行 | 关键观测 |
|---|---|
| `r216_stacd` | `0x8C486`=1（`r4=0x8082`）、`0x8C49E`=1（`r8=0x2`）、`0x8C50C`=0；`[0x3FF5F]` 值 `{0x0,0x3}` |
| `r216_flag2` | `0x81442`=1、`0xA63A0`=0、`0xA63D6`=1 → `flag2 0x4000` 自然置位 2 次 |
| `r216_off`（5 s 全默认关） | `0x8C486`=1（`r4=0x8082`）、`0x8C49E`=1、`0x8C50C`=0 |

## 4. 结论与边界

1. P1 子项 ① 的阻塞链完整闭合为：`sta_tsk(4,0x8082)` → Task 4 入口 `0x8C486` → `(0x8082&0x3F)=2 < 5` → 早退分支 `0x8C57E` → 不经过 `0x8C50C` / `0x8EB2C`；`flag2 0x4000`、vec `0x23`、ICR `[0x453]`、`[0x8F].bit0` 均已自然就位，不是缺口。
2. 剩余真机问题：23 处 `sta_tsk(4,stacd)` 中可通过早退门者（如 `0x8CFFC` 的 `0x6`）为何未自然到达，以及它们对应的外部条件；不外推、不伪造 `stacd` 或 flag，P1 仍 OPEN。
3. 纯只读取证、5 s 零诊断对照证实 `stacd=0x8082` 为自然启动参数；未跑全量 `gate_all.sh`。

## 5. 复现与产物

```bash
python3 -u qemu-fr/tools/probe_r216_task4_stacd_install_entry_gate.py
```

工件：`results/analysis/artifacts/r216_task4_stacd_install_entry_gate/r216_task4_stacd_install_entry_gate.json`。
