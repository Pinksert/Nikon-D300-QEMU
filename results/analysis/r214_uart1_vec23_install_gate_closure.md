# Round 214：A UART1 vec `0x23` 自然派发与 `/install` 槽改写链闭包（R188/R195 勘误）

基线：`Pinksert/Nikon-D300-QEMU` main @ `d524b89`（Round 213）。
方法：`emu/fr_dis.py` 全镜像静态解码 + 纯底座（无 g4b 合成注入）定向 `reglog` / `stw`；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke、不宣称自然打通**。

探针：`qemu-fr/tools/probe_r214_uart1_vec23_install_gate_closure.py` **10 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r214_uart1_vec23_install_gate_closure/r214_uart1_vec23_install_gate_closure.json`。

## 1. 选点与核心勘误

R188/R195 将 P1 子项 ① 表述为「`/install` `0x8EC2A` 后缺自然 vec `0x23` 事件」。本轮证明该表述须勘误：

- **vec `0x23` 事件本身完全自然存在**：A 向量表 `0xFFF70` → ISR `0x080D8A`，ICR `[0x453]`=`0x1A` 使能（冷/热两份初始化 `0x80286`/`0xF829C`）。纯底座 40 s 与 **5 s 全默认关对照（0 诊断模型）**下 ISR 均自然命中 **7 次**。
- **真正阻塞的是 `/install` 改写链**：槽 `[0x3F074]` 由开机 `0xA67E4` 装 `0xA6938` 常驻 RX 回调；`0x8EC2A`（装 `0x8ED40`）及其上游 `0x8C50C`/`0x8EB2C`/`0x8EB48`/`0x8EB52`/`0x8EBA0`/`0x8ECCC` 全部 0 命中，槽从未被改为 `0x8ED40`，故 `0x8ECCC` 的 `set_flg(7,0x2000)` 不产生。

附勘误 R202：vec `0x11` 的 ICR 地址应为 `[0x441]`（`0x430 + 0x11`），R202 所记 `[0x442]` 实为 vec `0x12`；两者在两份初始化中同为 `0x1A`，不影响 R202「ICR 已使能」结论。

## 2. 静态闭合（S1–S5）

- **向量与 ICR**：`vec 0x11→0x0809F0`、`vec 0x23→0x080D8A`、`vec 0x25→0x080DDA`；`[0x441]`(vec 0x11)、`[0x442]`(vec 0x12)、`[0x453]`(vec 0x23) 均为 `0x1A`（level 26 使能）。
- **槽 `[0x3F074]`**：`0x080D8A` 仅按槽派发（空槽落默认桩 `0x081336`）；全镜像地址跟踪 12 处读、13 处写，含开机 `0xA67E4` 装 `0xA6938`、`0x8EC2A` 装 `0x8ED40`、`0x8ECEC` 清槽。
- **UART1 RX IRQ 条件**：开机 `0xA67EE` 以 `borl #0x1` 置 `[0x8F].bit0`（FCR0.FE2）；QEMU `d300_a_uart_rx_cb` 在 `D300_A_UART1_IRQ=1` 下 `rx_vec=0x23`，需 `(regs[0x0f]&1)` 且 `cnt >= max(regs[0x0c],1)`。纯函数真值表：`(0x0F,1)` 触发、`(0x0E,1)` 不触发、`(0x0F,1,fbyte=2)` 不触发（非恒真）。
- **`/install` 链**：`0x8C50C`（`r8 != 0` 且 `ldub [r10] == 8`）→ `0x8C522`/`0x8C530` 调 `0x8EB2C` → `0x8EB48 wai_flg(2,0x4000,3)` → `0x8EB52 call 0x8EBA0` → `0x8EC2A` 改槽 `0x8ED40` 并清 `[0x3F7C9].bit6`，`0x8EB70` 置 `set_flg(7,0x2000)`；`0x8ECCC` 清槽并清 UART1 `[0x80]`。

## 3. 定向动态实测（**10 PASS / 0 FAIL**）

底座：无 g4b 注入纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + A `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 3 + 5 s 全默认关对照，全部 `phase=spi` / `error=None`，三组 40 s 均自然触发 FRT_BE vec `0x3E`。

| 运行 | 关键观测 |
|---|---|
| `r214_vec23` | `0x080D8A`=7、`0xA67E4`≥1、`0x8ED40`=0；`[0x3F074]` 值 `{0x0,0xA6938}`，无 `0x8ED40` |
| `r214_uart` | `[0x8F]` 周期 `0x0→0xC→0xD→0xF→0x0`，`[0x8C]` 写 `{0x2,0xE}`；`0x8EC2A`/`0x8EBA0`/`0x8ECCC` 全 0 |
| `r214_install` | `0x8C50C`/`0x8EB2C`/`0x8EB48` 全 0 |
| `r214_off`（5 s 全默认关） | `0x080D8A` 仍 =7，`[0x3F074]` 仅 `0x80518` 写 0 与 `0xA67E4` 装 `0xA6938`；`/install` 全 0 |

## 4. 结论、修正与边界

1. **修正长期口径**：P1 子项 ① 的缺口不是「安装后缺自然 vec `0x23` 事件」，而是 `0x8C50C → 0x8EB2C → 0x8EBA0 → 0x8EC2A` 这条 `/install` 改写链从未激活，`[0x3F074]` 停留在开机 `0xA6938` 回调；`flag7 0x2000` 因此不产生。R188/R195 与 `KNOWN_ISSUES.md` 中相关表述已按本轮一手证据勘误。
2. **新增必要门**：`0x8C50C` 的 `r8 != 0` / `[r10]==8` 与 `0x8EB48 wai_flg(2,0x4000,3)` 的真机触发源仍未证；`[0x8F].bit0` 与 `[0x8C]` 阈值均已由开机自然就位，说明 UART1 RX 中断条件不是阻塞点。
3. **边界**：纯只读取证、5 s 对照零诊断模型，非合成 IRQ/flag；底座其余诊断模型仅用于 40 s 长窗，5 s 对照证 vec `0x23` 完全自然；未跑全量 `gate_all.sh`，P1 仍 OPEN。

## 5. 复现与产物

```bash
python3 -u qemu-fr/tools/probe_r214_uart1_vec23_install_gate_closure.py
```

工件：`results/analysis/artifacts/r214_uart1_vec23_install_gate_closure/r214_uart1_vec23_install_gate_closure.json`。
