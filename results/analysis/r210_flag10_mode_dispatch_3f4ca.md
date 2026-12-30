# Round 210：flag10 `0x4400` 五等待者的模式分派表 `0x0E6CC8` 与外部模式字节 `[0x3F4CA]`

基线：`Pinksert/Nikon-D300-QEMU` main @ `1e6db11`（Round 209 后）。
方法：`emu/fr_dis.py` 全镜像静态闭包 + 纯底座（无 g4b 注入）定向 reglog/stw；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke，不宣称自然打通**。

## 1. 选点与结论

R183 记录全镜像 5 处并列 `wai_flg(10,0x4400,2)` 等待者；R207 证两扇 flag10 `0x4000`/`0x0400` 自然置位窗口均满足而 writer1 `0xADEF6` 全 0。本轮追这 5 处等待者的**入口分派**，发现其中 3 处与 R205 间接 bit1 写者链 `0xB57F8` 均挂在同一个 32 项模式分派表下，而该表的模式字节 `[0x3F4CA]` 无固件写者、纯底座恒 0 → 分派器入口不可达。

## 2. 静态闭合（S1–S4，8 PASS 中 4 项静态）

- **5 处等待者**：`0xADEF6`（writer1）、`0xAEC6A`、`0xAED10`、`0xAEDE6`、`0xB8010`（R183 口径复核一致）。
- **模式分派器 `0xAEBAA`**：`0xAEBB0 ldub [0x3F4CA],r0` → `0xAEBB2 ldi #0x20,r1` → `0xAEBB4 sub r1,r0`（`idx = 0x20 - [0x3F4CA]`）→ `0xAEBB6 ldi #0xE6CC8,r13` → `0xAEBBA lsl #2,r0` → `0xAEBBE call r0`。
- **32 项表 `0x0E6CC8` 关键项**：idx 0=`0xAEBC4`（等待者 `0xAEC6A` 所在函数）、idx 1=`0xAEC84`（`0xAED10`）、idx 2=`0xB57F8`（R205 间接 bit1 写者链）、idx 6=`0xAED1E`（`0xAEDE6`）、idx 19/20/30=`0xAF7C6`；其余为 DMA/模式处理器入口。
- **模式字节 `[0x3F4CA]`**：全镜像地址寄存器前向跟踪得 **10 处 `ldub` 读取（7 处 `ldi:20 #0x3F4CA` 地址装载）、0 处固件写入** → 外部模式字节。有效表索引要求 `[0x3F4CA] ∈ [1,0x20]`；`0x3F4CA=0` 时 `idx=32` 越界读到紧随表后的 `0x22A30000`（非固件区）。真值表：模式 `0x20→0xAEBC4`、`0x1F→0xAEC84`、`0x1E→0xB57F8`、`0x1A→0xAED1E`，非恒真。

## 3. 纯底座动态核验（`probe_r210_flag10_mode_dispatch_3f4ca.py`：**8 PASS / 0 FAIL**）

底座：无 g4b 注入纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 2 + 5 s 默认关对照，全部 `phase=spi` / `error=None`，`b_count=395/331/175`。

| 运行 | stw `[0x3F4C8..0x3F4CB]` | 三 PC reglog 命中 |
|---|---|---|
| `r210_disp` | 仅开机 `0x80518` 写 0（1 笔） | `0xAEBBE`/`0xAEBC4`/`0xB57F8` = **0/0/0** |
| `r210_waits` | 仅开机 `0x80518` 写 0（1 笔） | `0xAEC6A`/`0xAED10`/`0xAEDE6` = **0/0/0** |
| `r210_off`（5 s 默认关） | 仅开机 `0x80518` 写 0 | `0xAEBBE`/`0xAEBC4`/`0xADEF6` = **0/0/0** |

## 4. 结论与边界

1. **`0xB57F8` 与 3 个 flag10 `0x4400` 等待者共享外部模式选择**：模式分派器 `0xAEBAA` 由 `[0x3F4CA]` 选择 32 项表 `0xE6CC8`，其中 idx 0/1/2/6 分别通向 3 个等待者和 R205 间接 bit1 写者链；`[0x3F4CA]` 全镜像 0 处固件写入。
2. **纯底座 `[0x3F4CA]` 恒 0**：仅开机零初始化 `0x80518` 写 0，故 `idx=32` 越界，分派器与全部表项等待者 0 命中。这解释 R205 `0xB57F8` 两处调用者 `0xADF34`/`0xAE014` 休眠的更上游原因（其表项 idx 2 从未被分派），也与 R209 `[0xB1].bit6` 外部锁存位同属「外部模式/状态源未建模」类别。
3. **下一步**：定位真机向 `[0x3F4CA]` 写模式值的上游（或确认其对应哪个外部模式开关）；在拿到一手依据前不凭猜强置该字节或伪造分派，P1 仍 OPEN。纯只读取证、底座无 g4b 注入、未跑全量 `gate_all.sh`。

## 5. 复现

```bash
python3 -u qemu-fr/tools/probe_r210_flag10_mode_dispatch_3f4ca.py
```

工件：`results/analysis/artifacts/r210_flag10_mode_dispatch_3f4ca/r210_flag10_mode_dispatch_3f4ca.json`。
