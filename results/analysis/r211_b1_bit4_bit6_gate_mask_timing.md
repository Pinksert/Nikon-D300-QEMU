# Round 211：A 侧 `[0xB1].bit4/bit6` 精确掩码闭包与 vec `0x3E` 一次性 IRQ 时序错配（R209 补强）

基线：`Pinksert/Nikon-D300-QEMU` main @ `1e6db11`（Round 209 后）。
方法：`emu/fr_emu.py` 派生解码表（`probe_r129.load_sites`）+ `qemu-fr/target/fr/insns-impl.c` 精确位掩码口径 + 既有默认关纯底座定向 QEMU/reglog/stw；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke、不臆断 `[0xB1].bit6` 的硬件驱动源，不宣称自然打通或硬件周期已实测**。

## 1. 选点与相对 R209 的增量

R208 落地默认关 `D300_A_FRT_BE` 后，纯底座自然请求 A vec `0x3E` 并进入 ISR `0x08129C`，但 `0x0812B2 btsth #0x4 @[0xB1]`（掩码 `0x40` = bit6）与 `0x0812BA btsth #0x1 @[0xB1]`（掩码 `0x10` = bit4）双门未满足、`0x0A92E8` 0 命中。R209 已定性 bit4 有固件自然写者、bit6 属外部锁存。本轮补齐三项一手精度：

1. 按 `insns-impl.c` 逐条位操作掩码精确重算（修正 R203 `_addr_ops` 的 `borl` 过宽掩码 `u4|0xF0`，并补 `bandl`/`bandh` 的半字节强制位），把全镜像 **50 处 band 操作**按 bit6 保留/清零分类；
2. 证明不存在直接寻址 `dmov*`/`st`/`stb` 写 `[0xB1]`（含 `0xAAA62 ldi:8 #0xb1,r0` 为数据常量而非地址）；
3. 给出**一次性 FRT 比较 IRQ 与 bit4 自然置位的步数时序错配**，说明即使 bit6 事后由外部置 1，也无法回头放行该次回调。

## 2. 精确掩码口径与静态闭包（S0–S6）

`insns-impl.c`：
`borl=u4`、`bandl=(u4|0xF0)&0xFF`（高半字节强制清零）、`borh=(u4<<4)&0xFF`、`bandh=(u4<<4)|0x0F`（低半字节强制清零）、`btstl=u4`、`btsth=(u4<<4)&0xFF`。
`band` 掩码为 1 的位**保留**：故真正清零 bit6 的条件是 `mask & 0x40 == 0`。

| 类别 | 全镜像 `[0xB1]` 闭包结果 |
|---|---|
| `bor*` 置位 | 17 处，置位掩码并集 `{0x01,0x02,0x10,0x20}`；**bit6(0x40) 0 处置位**；bit4 仅 `0xAF470`、`0xE1BC8` 两处 |
| `band*` 清零 | 50 处；其中 **4 处清零 bit6**（均为 `bandh #0xb` → 掩码 `0xBF`：`0x0812C2`、`0xAF46E`、`0xAF494`、`0xE1B9C`），其余 **46 处保留 bit6** |
| `btst*` 测试 | 19 处；bit6 仅 `0x0812B2` 一处（其余测 `0x80`） |
| 直接写 | `dmov*` 有效地址为 `dir×元素宽度`（`dir10*4`/`dir9*2`/`dir8*1`），无法产生奇数 `0xB1` 且无 `dmovb dir8=177`；`0xAAA62 ldi:8 #0xb1,r0` 是数据常量（`0xAAA64 stb` 以 rj=`r4` 为地址），`byte_write`/`word_write` 闭包均 0 |

两处 bit4 置位例程 `0xAF436..0xAF474` / `0xE1B94..0xE1BCA` 均先 `bandh #0xb`（清 bit6）再置 bit4+bit0；`0xE1B94` 有 6 处直接 `call:d`，`0xAF436` 0 处直接调用者。纯函数真值表 `(bit6, bit4)` 仅 `(1,1)` 放行 `0x0812CC call [0x3F0E4]`。开机 `0x0A7F7A/7E/82` 向 RAM 槽 `[0x3F0E4]` 写 `0x0A92E8`。

## 3. 定向动态实测（`probe_r211_b1_bit4_bit6_gate_mask_timing.py`：**12 PASS / 0 FAIL**）

底座：`D300_A_D582=1` + `D300_A_DMA208=1` + `D300_A_DMA208_DELAY_US=20000` + B `D300_B_TICK48=1` + `D300_A_FRT_BE=1`（`_PERIOD_US=1000`）+ `D300_A_SER560=1`，**无 g4b 合成注入**；40 s × 2 + 5 s 默认关对照，全部 `phase=spi` / `error=None`，`b_count=331/331/175`。

| 运行 | 三 PC reglog 命中 | `[0xB1]` stw（59 笔） |
|---|---|---|
| `r211_gate` | `0x0812B2`=1（step `1,309,002,544`，`r0=0xB1`）、`0x0812CC`=0、`0x0812C2`=0 | `{0x20,0x22,0x32,0x33}`，写者 `0xA7FA8`/`0xA7FAC`/`0xAF46E`/`0xAF470`/`0xAF472`，恒不含 bit6 |
| `r211_set4` | `0xAF470`=19、`0xE1BC8`=0、`0x0A92E8`=0 | 同上；首次 bit4 置位 `0xAF470 0x22→0x32` 在 step `3,772,650,652` |
| `r211_off`（5 s，全关） | `0x0812B2`=0、`0x0812CC`=0、`0x0A92E8`=0；0 FRT_BE/0 SER560 banner、0 IRQ | 开机 8 笔 `{0x20,0x22,0x32,0x33}`，无 bit6 |

- FRT_BE 仅比较匹配一次：`FR-A-FRTBE: vec 0x3e #1 cnt=0x0271 cmp=0x0271`；对应 A CPU 受理的 vec `0x3E` ISR `0x0812B2` 在 step `1,309,002,544` 测到 `[0xB1]=0x22`（bit4=0、bit6=0），直接跳过 `0x0812CC`。
- **时序错配（D4）**：bit4 的自然置位 `0xAF470` 首次发生在 step `3,772,650,652`，比该次唯一 ISR 晚 **2,463,648,108 步（≈2.46e9）**；由于 FRT 比较匹配后清 armed、回调 `0x0A92E8`（负责重装 `[0xAA]`）从未被调用，该 IRQ 是一次性的，事后 bit4/外部 bit6 均无法回头放行 `0x0A92E8`。

## 4. 结论、排除假设与下一动作

1. **精确掩码结论**：全镜像 17 处 `bor*` 无一处置 bit6；50 处 `band*` 中 46 处保留 bit6、仅 4 处 `bandh #0xb` 清零 bit6；19 处 `btst*` 仅 1 处测 bit6；直接寻址与字节/字写均不覆盖 `[0xB1]`。与 R209 一致，bit6 为**固件只清/只测、从不产生的外部锁存位**，但本轮把 R209 的「31 处 bandh」细化为「50 处 band*（4 清 / 46 保留）」并修正 `borl` 掩码口径。
2. **排除的假设**：排除「`[0x3F0E4]` 回调槽被诊断改写」（纯底座保住 `0x0A92E8`，与 R209 一致）、排除「bit4 无自然写者」（`0xAF470` 40 s 自然 19 次）、排除「仅靠 bit4 到位即可解锁」——bit4 到位晚于唯一一次 FRT IRQ 约 2.46e9 步。
3. **下一动作**：在取得一手 FR60 低页寄存器手册/真机信号依据前，不臆断 `[0xB1].bit6` 的端口或新增器件模型，不合成该位冒充打通；后续可继续跟进 A-vec `0x11` 外设请求线、writer1 `[0x3F3FE].bit1` 脉冲与检查窗重合，或 KI#191 真机输入时钟标定。
4. **边界**：纯只读取证；底座含 `D300_A_D582`/`D300_A_DMA208` 既有默认关诊断模型，非自然双机打通；未跑全量 `gate_all.sh`。

## 5. 复现与产物

```bash
python3 -u qemu-fr/tools/probe_r211_b1_bit4_bit6_gate_mask_timing.py
```

工件：`results/analysis/artifacts/r211_b1_bit4_bit6_gate_mask_timing/r211_b1_bit4_bit6_gate_mask_timing.json`。
