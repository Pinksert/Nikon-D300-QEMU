# Round 201：R200 `[0x566]` TX 上游 vec `0x11` / `0xA9560` 可达性取证

基线：Pinksert/Nikon-D300-QEMU `main` @ `172ada2`（R200）；纯只读取证，未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag。
探针：`qemu-fr/tools/probe_r201_ser560_upstream_vec11_gate.py` **9 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r201_ser560_upstream_vec11_gate/r201_ser560_upstream_vec11_gate.json`。

## 1. 静态闭环（S1–S4）
- **vec `0x11` 派发链**：A 向量槽 `0x0FFFB8 = 0x0809F0`；ISR `0x0809FA ldi #0x3F020,r4` → `0x080A04 ld r4,r0` → `0x080A0C call r0`（非空槽即调用）。开机 `0xA8222 ldi #0xA9560,r0` + `0xA8226 ldi #0x3F020,r12` + `0xA822A st` 安装回调 `0xA9560`；`0xA93AE` bit3=0 分支在 `[0x4561D]&0x10==0` 时重装 `[0x3F020]=0xA9560`（`0xA940E..0xA9416`）。
- **TX 门与写点**：`0xA9560` 以 `r5 = [0x45625]`（TX 索引）、`r1 = [0x45622]`（TX 长度）比较，`0xA9596 bge cc=11` 在 `idx >= len` 时跳过；否则 `0xA95A6..0xA95AE` 从 `[0x4562C + idx]` 取字节并 `sth` 写入 `[0x566]`（即 R200 模型的触发条件）。RX 分支 `0xA95C8..0xA95EE` 以 `[0x45626] < [0x45623]` 为门，向 `[0x566]` 写哑字节 `0x00FF`。
- **级别与请求者**：按 `ICRnn = vec 16 + nn`，vec `0x11` 对应 `ICR01 = 0x442`；当前 QEMU `qemu-fr/hw/fr/*.c` 中**无任何 `fr_request_irq(env_a, 0x11, ...)` 调用**（`d300_icr.c:320` 的 `0x11U` 仅为自检用例），即 vec `0x11` 硬件线未建模。
- **纯函数真值表**：`(idx,len) ∈ {0,1}²` → `{F,T,F,F}`，仅 `(0,1)` 放行 TX（非恒真）。

## 2. 定向动态实测（30 s × 2 + 5 s 默认关对照）
底座：g4b + `D300_A_D582=1` + `D300_A_DMA208=1` + `DELAY=20000`；`D300_A_SER560=1`（含 `_NACK=1` 对照组）+ `fr-cpu.stw-addr=0x45620,stw-len=16` + 三 PC reglog（`0x0809F0`/`0xA9560`/`0xA93AE`）。

| 运行 | `b_count` | `[0x45622]` TX 长度 | `[0x45625]` TX 索引 | `[0x45623]` RX 长度 | `[0x4562C]` TX 首字节 | 三 PC reglog |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `r201_echo`（30 s） | 580 | `0x1` | `0x0` | `0x7` | `0x40` | 0 / 0 / 0 |
| `r201_nack`（30 s） | 582 | `0x1` | `0x0` | `0x7` | `0x40` | 0 / 0 / 0 |
| `r201_off`（5 s 默认关） | 187 | `0x1` | `0x0` | `0x7` | `0x40` | 0 / 0 / 0 |

三组 `phase=spi` / `error=None`，17 笔 `[0x45620..0x4562F]` 写完全一致（非恒真监控有效）。

## 3. 新结论与边界
- **R200 上游缺口精确收敛**：自然启动链已把 TX 缓冲填满且 `(idx=0, len=1)` 使 `0xA9560` 的 TX 门**自然满足**（首字节 `0x40`、RX 长度 `0x7` 亦就位），但 `vec 0x11` ISR `0x0809F0`、`0xA9560` 与 `0xA93AE` 30 s × 2 全 0 命中；因此卡住 `D300_A_SER560` 回调的**不是缓冲未填充，而是 vec `0x11` 中断事件本身缺失**。
- **下一动作**：定位真机/FR 外设中向 A CPU 投递 `vec 0x11`（`ICR01=0x442`）的信号源；在拿到一手依据前不凭猜测新增 vec `0x11` 器件、不伪造中断宣称 P1 打通。
- 纯只读取证，底座含 g4b 诊断注入，非自然打通；未跑全量 `gate_all.sh`。

复现：
```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r201_ser560_upstream_vec11_gate.py
```
