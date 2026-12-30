# Round 217：Task 4 两条启动通道分流与 Task 1 G6 合流闭合

基线：`Pinksert/Nikon-D300-QEMU` main @ `d8977b2`（Round 216）。
方法：`emu/fr_dis.py` 全镜像静态解码 + 纯底座（无 g4b 合成注入）定向 `reglog` / `stw`；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke、不宣称自然打通**。

探针：`qemu-fr/tools/probe_r217_task4_two_start_channels_g6_closure.py` **9 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r217_task4_two_start_channels_g6_closure/r217_task4_two_start_channels_g6_closure.json`。

## 1. 选点与核心结论

R216 将 `/install` 链阻塞定位到 Task 4 入口 `(stacd&0x3F)>=5` 门，纯底座唯一自然启动为 `sta_tsk(4,0x8082)`。本轮把全镜像 **23 处 `sys_sta_tsk(4,stacd)`** 按启动通道分流，证明 `/install` 链与 **Task 1 G6 `0x8195E wai_flg(1,0x4000,2)`** 属同一道上游闸门：

| 通道 | 入口与调用者 | `sta_tsk(4,stacd)` | 结果 |
|---|---|---|---|
| A（自然） | `0x81544/0x8154C` → `0x8C7BE(r4=0/1)` | `0x8C7F4`：`0x8082`（低6位2） | Task 4 `0x8C49E` 早退 `0x8C57E`，绕过 `/install` |
| B（Task 1 G6 后） | `0x81962/0x8196A`、`0x820C8/0x820D0` → `0x8C712(r4=0/1)`，均紧随 `wai_flg(1,0x4000,2)` | **全部 5 处通过 `(stacd&0x3F)>=5` 门**：`0x8C842`(0x8085)、`0x8CF3E`(0x30)、`0x8CF7E`(0x31)、`0x8CFC0`(0x832)、`0x8CFFC`(0x6) | 只有通道 B 可达 `/install` `0x8EB2C` |

通道 A 的 `0x8C7BE` r4==0 分支写 `[0x3FF5F]=3`，以保留掩码 `0xFFFFFDFF`/`0xFFFF7FFF` 清 `flag7 0x200`/`flag1 0x8000`，再 `sta_tsk(4,0x8082)`；`0x8C712` 全镜像仅上述 4 处立即数引用，无其它入口。

## 2. 定向动态实测（**9 PASS / 0 FAIL**）

底座：无 g4b 注入纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + A `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 2 + 5 s 全默认关对照，全部 `phase=spi` / `error=None`，40 s 两组均自然触发 FRT_BE vec `0x3E`。

| 运行 | 关键观测 |
|---|---|
| `r217_nat` | `0x81544`=1、`0x8C7BE`=2、`0x8C7F4`=1（`sta_tsk(4,0x8082)`）；`[0x3FF5F]` 仅 `{0x0,0x3}` |
| `r217_g6` | `0x8195E`/`0x820C4`/`0x8C712` = 0/0/0 |
| `r217_off`（5 s 全默认关） | `0x81544`=1、`0x8C7F4`=1、`0x8C712`=0 |

## 3. 结论与边界

1. P1 子项 ①（`/install` 改写链）与 Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 合流：纯底座 G6 0 命中 → `0x8C712` 0 命中 → 5 处可通过 `stacd` 门的 `sta_tsk(4,*)` 不可达 → Task 4 仅由通道 A 以 `0x8082` 启动并早退。R170 记录的 `flag1 0x4000` 自然写者 `0xAF6B6` 只在诊断底座下可达，非纯底座自然链。
2. 精确口径：`[0x3FF5F]` 在通道 A 写 3（`0x8C7C6`），在主路径两分支均调 `0x8EB2C` 而仅决定次序，不是 `/install` 是否调用的门控。
3. **边界**：G6 `flag1 0x4000` 在真机/无诊断底座下的自然写入源仍未证；不外推、不伪造 flag/IRQ，P1 仍 OPEN；纯只读取证，未跑全量 `gate_all.sh`。

## 4. 复现与产物

```bash
python3 -u qemu-fr/tools/probe_r217_task4_two_start_channels_g6_closure.py
```

工件：`results/analysis/artifacts/r217_task4_two_start_channels_g6_closure/r217_task4_two_start_channels_g6_closure.json`。
