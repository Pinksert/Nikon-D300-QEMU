# Round 207：writer1 `wai_flg(10,0x4400,2)` 双窗口上游派发链与可达性取证

基线：`Pinksert/Nikon-D300-QEMU` main @ `ae80768`（Round 205 后，并发 R206 为 P2 模型）。
方法：`emu/fr_dis.py` 静态反汇编 + 定向 QEMU/reglog/stw 只读取证；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke，不宣称自然打通**。

## 1. 选点与结论摘要

承接 R205（writer1 间接 bit1 写者休眠源于 `0xADEE8 wai_flg(10,0x4400,2)` 下游未到达），本轮把该 OR 等待的两个自然置位窗口的**上游派发链**静态闭合，并在去掉合成 B tick（`D300_B_TICK48=1`）的底座上独立复现 R183 的双窗口径：

- 窗口 A `0xAF648 set_flg(10,0x4000)` 与窗口 B `0xAF7B6 set_flg(10,0x0400)` **均自然命中**，且两窗在时间上分离（本轮 step `3,698,289,174` vs `3,805,643,070`，相差 ~107M 步），与 R183「OR 等待、两窗互斥」一致；
- writer1 等待点 `0xADEE8` 与等待服务 `0xADEF6` 在全部运行均 **0 命中**，而 `0xADEDA` 检查点自然执行 200 次 → 证明 **flag10 `0x4400` 条件本身已满足两次，writer1 仍阻塞在其上游检查门，而非 flag10 等待**。

## 2. 静态闭合（S1–S5）

| 窗口 | 上游链 | 置位 |
|---|---|---|
| A | `0x805D2 btsth #8 @[0x3F402]` → `0x805D6 ldi #0xAF61C,r12` / `0x805DA call r12` → `[0x458FE]` 计数器由 `0xADE50` 写初值、`0xAF624` 逐步递减到 0 | `0xAF648 int #0x40`（`r4=10,r5=0x4000,r12=0xD0=-48` = `set_flg`） |
| B | `0xAF3CA ldi #0xAF79C,r0` / `0xAF3CE ldi #0x3F064,r12` / `0xAF3D2 st` 装槽 → vec `0x21` ISR `0x080CBE ldi #0x3F064,r4` / `0x080CCC call r0` → `0xAF79E ldi #0x20D,r12` / `0xAF7A6 and #7` / `0xAF7A8 cmp #3` | `0xAF7B6 int #0x40`（`r4=10,r5=0x0400,r12=0xD0` = `set_flg`） |
| C（非 0x4400） | `0x80980 ldi #0xAF756,r12; call r12` | `0xAF76E set_flg(10,0x200)` / `0xAF798 set_flg(10,0x100)` |

- **等待点**：`0xADEE8..0xADEF6` 为 `wai_flg(10,0x4400,2)`（`r5=0xA,r6=0x4400,r7=2,r12=0xD2=-46`）。
- **纯函数真值表**：`([0x20D]&7==3, [0x3F402]&0x80!=0, [0x458FE]==0)` 组合非恒真，两窗各需独立条件。

## 3. 定向动态实测（`probe_r207_writer1_flag10_4400_unlock_chain.py`：**11 PASS / 0 FAIL**）

底座 `g4b + D300_A_D582=1 + D300_A_DMA208=1 + D300_A_DMA208_DELAY_US=20000 + D300_B_TICK48=1`（无合成 `D300_TIMER_TICK`/`D300_CF`），75 s × 4 + 5 s 默认关对照，全部 `phase=spi` / `error=None`、`b_count=572/634/572/572/155`。

| 运行 | stw 自然值 | 三 PC reglog 命中 |
|---|---|---|
| `r207_windows` | `[0x458FE]∈{0,1,2,3,4}`（5 笔，`0xADE50` 写 4、`0xAF624` 递减） | `0xAF648`=1（step 3,698,289,174，`r5=0x4000`）、`0xAF7B6`=1（step 3,805,643,070，`r0=3,r5=0x400`）、`0xADEE8`=**0** |
| `r207_dispatch` | `[0x20D]` CPU stw 0 笔（由默认关 `D300_A_DMA208` MMIO 模型写入） | `0x805DA`=4（`r12=0xAF61C`）、`0x80980`=0、`0xAF756`=0 |
| `r207_slot` | `[0x3F064]∈{0,0xAF79C}`（5 笔，含 `0xAF3D2` 装槽与 `0xAF406` 清槽） | `0xAF3D2`=0、`0xADEDA`=200、`0xADEF6`=**0** |
| `r207_b_chain` | `[0x3F064]∈{0,0xAF79C}`（5 笔） | `0xAF3D2`=1（step 3,751,472,248，`r0=0xAF79C,r12=0x3F064`）、`0x080CCC`=1（step 3,752,191,391，`r0=0xAF79C`）、`0xAF7B6`=1 —— **窗口 B 全链同运行闭合** |
| `r207_off5` | 默认关 5 s | `reglog=0`、`stw=0`（排除开机自触发） |

### 新结论与边界
1. **独立复现 R183（且去掉合成 B tick）**：窗口 A/B 均自然置位 flag10 `0x4000`/`0x0400` 且时间分离，`0xADEE8` 与 `0xADEF6` 全 0；writer1 的自然阻塞不在 `wai_flg(10,0x4400,2)` 本身，而在其上游 `[0x44C92].bit7`/`[0x3F3FE].bit1` 检查门（R205 已证 `0xB57F8` 间接写者链也位于该等待下游）。
2. **窗口 B 上游链同运行闭合**：`0xAF3D2` 装槽 `[0x3F064]=0xAF79C` → vec `0x21` ISR `0x080CCC` 派发 → `0xAF79C` 验 `[0x20D]&7==3`（`r0=3`，由默认关 `D300_A_DMA208` MMIO 模型写入 `0x20D|=0x0B`）→ `0xAF7B6 set_flg(10,0x0400)`。窗口 B 的完成码来源仍是诊断模型，非自然硬件源。
3. 纯只读取证：底座含 g4b 与 DMA208 诊断模型，非自然打通；未跑全量 `gate_all.sh`。

## 4. 复现

```bash
python3 -u qemu-fr/tools/probe_r207_writer1_flag10_4400_unlock_chain.py
```

机器可读工件：`results/analysis/artifacts/r207_writer1_flag10_4400_unlock_chain/r207_writer1_flag10_4400_unlock_chain.json`。
