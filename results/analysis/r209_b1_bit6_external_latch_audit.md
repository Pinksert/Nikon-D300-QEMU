# Round 209：`[0xB1].bit4/bit6` 门控全镜像写者闭包与 vec `0x3E` 回调未调用定位

基线：`Pinksert/Nikon-D300-QEMU` main @ `cf521f3`（Round 208 后）。
方法：`emu/fr_dis.py` + FR30 位掩码口径全镜像地址寄存器前向跟踪 + 纯底座（无 g4b 注入）定向 reglog/stw；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke，不宣称自然打通**。

## 1. 选点

R208 落地默认关 `D300_A_FRT_BE` 后，纯底座实测比较匹配 `#1 cnt=0x0271` 并自然进入 vec `0x3E` ISR `0x08129C`，但 `0x0812B2 btsth #0x4 @[0xB1]`（掩码 `0x40`）与 `0x0812BA btsth #0x1 @[0xB1]`（掩码 `0x10`）双门未满足，`0x0A92E8` 0 调用。本轮闭合 `[0xB1]` 全镜像写者，区分哪一位置是固件自然写、哪一位属外部锁存。

## 2. 静态写者闭包（S1–S5，9 PASS 中 5 项静态）

FR30 掩码口径：`borl/bandl/btstl` 掩码 `u4`；`borh/bandh/btsth` 掩码 `(u4<<4)&0xFF` 且为**保留掩码**（1 保留、0 清零）。

| 类别 | 结果 |
|---|---|
| `[0xB1]` 位或运算 | 全镜像 **17 处**：置 bit4(`0x10`) 仅 **`0xAF470`**（`bandh #0xB`→`borh #0x1`）与 **`0xE1BC8`**（`borl #0x1`→`borh #0x1`）两处；置 bit6(`0x40`) **0 处** |
| `[0xB1]` 直接写 | `stb`/`sth`/`st` 到 `[0xB1]` 或覆盖 `[0xB1]` 的 `[0xB0]` 半字：**0 处** |
| `[0xB1]` `bandh` | **31 处**，掩码集合 `{0x70, 0xB0, 0xD0, 0xE0}`：`0x70` 保留 bit6，`0xB0/0xD0/0xE0` 清 bit6；AND 不可能置位 bit6 |
| `[0x3F0E4]` 回调槽 | 全镜像 **14 处**直接写（含开机 `0x0A7F82` 装 `0x0A92E8` 与 `0xA9320`/`0xA939A`/`0xA93DE` 等清 0） |

- **两处 bit4 置位点的上下文**：`0xAF464..0xAF474` 与 `0xE1BC0..0xE1BCA` 均为 FRT `[0xBE]`（`dmovh #190`）/ `[0xA8]`（`dmovh #168`）处理尾块，`0xAF46E bandh #0xB` 先清 bit6 再 `0xAF470 borh #0x1` 置 bit4+bit0；`0xE1BC8 borh #0x1` 同置 bit4。
- **纯函数门真值表**：`([0xB1]&0x40)!=0 && ([0xB1]&0x10)!=0` 对 `{0x00,0x10,0x20,0x22,0x32,0x40,0x50}` 仅 `0x50` 放行（非恒真）。

## 3. 纯底座动态核验（`probe_r209_b1_bit6_external_latch_audit.py`：**9 PASS / 0 FAIL**）

底座：无 g4b 注入的纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 2 + 5 s 默认关对照，全部 `phase=spi` / `error=None`，`b_count=395/395/175`。

| 运行 | 三 PC reglog | `[0xB1]` / `[0x3F0E4]` 自然写值 |
|---|---|---|
| `r209_b1` | `0xAF470`=**19**、`0xE1BC8`=0、`0x08129C`=**1** | `[0xB1]∈{0x20,0x22,0x32,0x33}`（59 笔，bit4 在 `0x32/0x33` 置位，bit6 恒 0） |
| `r209_slot` | `0xAF470`=19、`0x0812CC`=**0**、`0x0A92E8`=**0** | `[0x3F0E4]∈{0x0,0x0A92E8}`（2 笔，纯底座保住开机回调，未被 g4b 改写为 `0xAE08A`） |
| `r209_off`（5 s，FRT_BE/SER560 关） | `0xAF470`=2、`0xE1BC8`=0、`0x08129C`=0 | `[0xB1]∈{0x20,0x22,0x32,0x33}`（8 笔） |

## 4. 结论与边界

1. **`[0xB1].bit4` 已由固件自然置位**：`0xAF470` 在 40 s 内自然执行 19 次（5 s 默认关对照亦 2 次），`[0xB1]` 自然出现 `0x32/0x33`；另一处置位者 `0xE1BC8` 全 0。
2. **`[0xB1].bit6` 归入外部/硬件锁存位**：全镜像 17 处 `bor*`、0 处直接写、31 处 `bandh` 均不能置 bit6，动态全窗 0 笔 bit6；与 R151 `[0xB1]` bit7、R193 `[0x6].bit2` 同属外部写入位。因此 R208 的 `vec 0x3E → 0x0A92E8` 链在纯底座精确阻塞于 `[0xB1].bit6`，而不是 `[0x3F0E4]` 槽（纯底座槽保持 `0x0A92E8`）或 bit4。
3. **下一步**：定位真机置 `[0xB1].bit6` 的外部信号/外设（并与 bit7 一并核对），在拿到一手依据前不凭猜强置该位或新增器件；P1 仍 OPEN。纯只读取证、底座无 g4b 注入、未跑全量 `gate_all.sh`。

## 5. 复现

```bash
python3 -u qemu-fr/tools/probe_r209_b1_bit6_external_latch_audit.py
```

工件：`results/analysis/artifacts/r209_b1_bit6_external_latch_audit/r209_b1_bit6_external_latch_audit.json`。
