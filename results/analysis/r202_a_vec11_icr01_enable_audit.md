# Round 202：A 侧 vec `0x11` 中断使能 ICR01(`0x442`) 与双份初始化核验

基线：Pinksert/Nikon-D300-QEMU `main` @ `5488846`（R201）；纯只读取证，未改 C/H/默认 env、未伪造 IRQ/flag。
探针：`qemu-fr/tools/probe_r202_a_vec11_icr01_enable_audit.py` **7 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r202_a_vec11_icr01_enable_audit/r202_a_vec11_icr01_enable_audit.json`。

## 1. 静态闭环（S1–S4）
- **`#0x442` 全镜像仅 2 处引用**：`0x8020A` 与 `0xF8220`（两份相同的 ICR 初始化块，分别对应冷/热启动路径）；两处均紧随 `ldi:8 #0x1A,r0`，连续写 `[0x440..0x443]=0x1A`、`[0x444]=0x1F` 等，**0 处向 `[0x442]` 写 `0x1F`（禁用）**。
- **ICR 映射与级别**：`qemu-fr/hw/fr/d300_icr.c` 记 `ICRnn = vec 16 + nn`、级别钳位 `level = max(raw & 0x1F, 16)`、复位 `0x1F` 禁用；故 vec `0x11` ↔ `ICR01 = 0x442`，写入 `0x1A` → level 26 ∈ `[16,30]`（使能）。
- **回调与端口状态**：`0xA81E4 borh #0x8` 置 `[0x562].bit7`（掩码 `0x80`）；开机 `0xA8222/0xA8226` 装 `[0x3F020] = 0xA9560`（vec `0x11` ISR `0x0809F0` 的槽回调）。
- **纯函数**：`0x1A & 0x1F = 26` 使能、`0x1F = 31` 禁用（非恒真）。

## 2. 定向动态实测（30 s × 2 + 5 s 默认关对照）
`stw-addr=0x440, stw-len=48`（覆盖 `0x440..0x46F`）+ `reglog-on-pc=0x0809F0`，全部 `phase=spi` / `error=None`，`b_count=580/580/189`：

| 运行 | `[0x442]` 自然写值 | `[0x442]=0x1F` | vec `0x11` ISR `0x0809F0` |
| --- | --- | ---: | ---: |
| `r202_ser560`（30 s） | `0x1A` | 0 | 0 |
| `r202_off`（30 s） | `0x1A` | 0 | 0 |
| `r202_off5`（5 s） | `0x1A` | 0 | 0 |

## 3. 新结论与边界
- **排除「ICR01 未使能」假设**：固件两处初始化与运行期写监视均证 `[0x442]=0x1A`（level 26，使能），`[0x3F020]=0xA9560` 与 `[0x562].bit7` 就位，R201 证 TX 缓冲 `[0x45622]=1`/`[0x45625]=0` 就绪。
- R200 上游 P1 缺口唯一收敛为 **vec `0x11` 外设中断请求线本身**（当前 `qemu-fr/hw/fr/*.c` 无 `fr_request_irq(env_a, 0x11, ...)`）。下一动作须定位真机向 A CPU 投递 vec `0x11` 的硬件/外设源；在拿到一手依据前不凭猜测新增器件或伪造 IRQ，P1 仍 OPEN，非自然打通。未跑全量 `gate_all.sh`。

复现：
```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r202_a_vec11_icr01_enable_audit.py
```
