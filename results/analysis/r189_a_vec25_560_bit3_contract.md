# Round 189（P1 §1）：A 侧 vec `0x25` / `[0x560]` bit3 硬件源契约与现有器件覆盖审计

> **补充修正（Round 195，用户一手反汇编）**
>
> 本报告「`[0x560]` 是普通 RAM」仅描述**当前 QEMU 未建该窗口时的运行结果**，
> 不是真机语义。A 固件 `0x0A9560..0x0A95F0`（vec `0x11` 槽 `[0x3F020]`）与
> `0x0A93AE`（vec `0x25` 槽 `[0x3F07C]`）证明 `0x560..0x567` 是与 `0x580`
> （D582）/`0x590`（D592）相邻的**字节级串行主控外设窗口**：
> `0x560` 状态/应答、`0x561` 模式、`0x562` 启停/中断控制、`0x563` 初始化、
> `0x564..0x565` 16 位时序配置（源自 `[0x41836]`）、`0x566..0x567` 数据
> （TX 字节或 RX 哑字节 `0x00FF`）；`0x0A81AC..0x0A81C6` 还置位 `0x40A/0x42A`
> bit2/bit0，`#0x41834` 依 `[0x45669]`/`[0x3F7E3]`/`[0x3F81C].bit2` 写
> `0x28/0x112/0x271`，`#0x4562C` TX 缓冲可见命令首字节
> `0xE7/0xD5/0xFD/0xFE/0x40/0xDB`。`[0x560].bit3` 的确切语义（完成标志 vs
> NACK/错误）与真机总线对端身份仍待证实，因此**仍保持不新增猜测性 C 模型**。
> 见 [`r195_uart1_rx_callback_protocol.md`](r195_uart1_rx_callback_protocol.md)。

## 1. 选点与结论摘要

承接 R165/R166/R182：Task6 case1 `0xA7FC6 wai_flg(4,0x780,2)` 的 vec `0x25`
自然唤醒门为 `[0x560] & 0x08`（bit3）= 1，而 A 固件全镜像无 bit3 置位写者。
本轮不凭猜测新增器件模型，而是把该缺口的**精确硬件契约**与**现有 QEMU 器件覆盖**静态闭合，并用定向动态复核。

**契约结论**：A 侧缺失的外部源必须**同时**满足两件事——
1. 向 A CPU 普通 RAM `[0x560]` 置 bit3（`(byte|0x08)`，非 MMIO 寄存器写）；
2. 向 **A CPU** 请求 `vec 0x25`（ICR 级别 `0x17`，`d300_icr.c:21` 记 `0x455(vec 0x25)=0x17`）。

现有模型中唯一会发 `vec 0x25` 的是默认关 `d300_lcd.c:dispdone`（`D300_DISP_DONE_VEC=0x25`/`LVL=0x17`），
但它**只接到 B CPU**（`nikon_d300.c:3778` 位于 `d300_b_init`）；A 侧 `d300_a_init`
所有低页 MMIO 窗口均不覆盖 `0x560`，A 侧器件无 `fr_request_irq(env_a, 0x25, ...)`。
因此当前不能靠打开任何既有开关自然打通，须先定位真机向 A 低页 RAM 写 bit3 并触发 vec `0x25` 的外设。

`probe_r189_a_vec25_560_bit3_contract.py` **10 PASS / 0 FAIL**（静态 6 + 动态 4），
工件 `results/analysis/artifacts/r189_a_vec25_560_bit3_contract/r189_a_vec25_560_bit3_contract.json`。

## 2. 静态闭合（S1–S6）

| 检查 | 实证 |
|---|---|
| S1 | A 向量表 `0x0FFF68 = 0x080DDA`（vec `0x25` ISR）；`0x080DE2 ldi:20 #0x3F07C,r4`、`:0DE8 ld r4,r0`、`:0DEA cmp #0,r0`、`:0DF0 call r0`，非空槽即派发，后备 `:0DF4 call` |
| S2 | `0xA93AE` 槽回调：`0xA93E4 ldi:8 #0xEF`+`:0A93E6 and`+`:0A93E8 stb` 清 bit4；`0xA93EA btstl #0x8`（掩码 `0x08`=bit3）为门，成立才 `0xA93EE borh #0x8`(置 bit7)、`0xA93F0 r4=4`/`:0A93F2 r5=0x400`/`:0A93FA int #0x40`=`set_flg(4,0x400)`；开机 `0xA822C ldi:8 #0x80,r0`+`:0A822E stb r4,r0` 仅写 `0x80` |
| S3 | A 低页 `system_memory` 重叠 MMIO 窗口（8 个）：`0x000AF..0x000B0`(`d300-a.af00af`)、`0x00174..0x00175`(`adc174`)、`0x00208..0x00210`(`dma208`)、`0x003F4..0x00400`(`clz3f4`)、`0x00524..0x00525`(`xfer524`)、`0x00534..0x00535`(`xfer534`)、`0x00580..0x00590`(`d582`)、`0x00590..0x005A0`(`d592`)；**均不覆盖 `0x560`**，故 `[0x560]` 是普通 RAM |
| S4 | `d300_icr.c:21` `0x455(vec 0x25)=0x17`；`d300_lcd.c:1243/1244` `D300_DISP_DONE_VEC=0x25`/`LVL=0x17`，`:545/:675` `fr_request_irq(s->env,s->vec,s->level)`；`nikon_d300.c` 中 `d300_add_dispdone` 仅 1 处调用且在 `d300_b_init` 内 |
| S5 | 纯函数写掩码闭包：从 0 依次应用 `{0x80, old&0xEF, old\|0x80}` 得 `0x80/0x80/0x80`，bit3 恒 0；反事实 `old\|0x08=0x88` 才置位（非恒真） |
| S6 | A 侧器件无 `fr_request_irq(env_a,0x25,...)`；所需契约 = A-RAM `[0x560]\|=0x08` + A-vec `0x25`(level `0x17`) 两者并存 |

## 3. 定向动态复核（D1–D4）

R182 同底座（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` + `DELAY=20000` + B tick），
40 s × 2 + 5 s 默认关对照，`reglog-on-pc=0x080DDA`/`on-pc2=0xA93AE`/`on-pc3=0x080DF4`，
`stw-addr=0x560 stw-len=4 stw-max=20000`。

| 运行 | phase / `b_count` | `0x560` STW（pc / old→new / step） | `0x080DDA` / `0xA93AE` / `0x080DF4` |
|---|---|---|---|
| `r189_a`（40 s） | `spi` / 670 | `0xA822E` `0x0→0x80` @ 143,983,685 | 0 / 0 / 0 |
| `r189_b`（40 s） | `spi` / 672 | `0xA822E` `0x0→0x80` @ 158,514,072 | 0 / 0 / 0 |
| `r189_off`（5 s） | `spi` / 187 | `0xA822E` `0x0→0x80` @ 109,943,069 | 0 / 0 / 0 |

三组全窗仅见开机 `0x80` 写、0 笔置 bit3、vec `0x25` ISR 0 命中；开机写作非恒真正对照，排除空日志假阴性。

## 4. 边界与下一步

- 纯只读取证：未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag；底座含 g4b 诊断，**不宣称自然打通**；未跑全量 `gate_all.sh`。
- 下一步：定位真机中向 A 低页 RAM `0x560` 置 bit3 并投递 vec `0x25`(level `0x17`) 的外部设备/中断线；在此之前不得凭猜测新增 `0x560` 器件模型。P1 其余自然外部源（安装后外部 UART1 对端 RX、writer1 下游门、KI#191）状态不变。

## 5. 复现命令

```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r189_a_vec25_560_bit3_contract.py
```
