# Round 219：Task 1 G6 `flag1 0x4000` 写者闭包与 R170「自然写者 `0xAF6B6`」勘误

基线：`Pinksert/Nikon-D300-QEMU` main @ `75847eb`（Round 218）。
方法：`emu/fr_dis.py` 全镜像静态解码 + 纯底座（无 g4b 合成注入）定向 `reglog` / `stw`；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke、不宣称自然打通**。

探针：`qemu-fr/tools/probe_r219_flag1_4000_writer_closure_and_af6b6_erratum.py` **8 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r219_flag1_4000_writer_closure_and_af6b6_erratum/r219_flag1_4000_writer_closure_and_af6b6_erratum.json`。

## 1. 选点与核心结论

R217 闭合 `/install` 链与 Task 1 G6（`0x8195E`/`0x820C4 wai_flg(1,0x4000,2)`）合流。本轮闭合 `flag1 0x4000` 的全部写者，并勘误 R170：

- 全镜像仅 **3 处 `sys_set_flg(1,0x4000)`**（服务 `0xD0`）：`0xADFC2`、`0xAF6B6`、`0xB6664`；仅 **2 处等待者**：`0x8195E`/`0x820C4`（均 `mode=2` OR 等待）。
- 纯底座 40 s 三处写者 **全部 0 命中** → G6 等待对象 `flag1 0x4000` 自然饥饿，与 `/install` 链休眠一致。
- **勘误 R170**：R170 将 `0xAF6B6` 记为 G6 的自然写者（诊断底座下）。静态闭包显示 `0xAF6B6` 位于 `0xAF64C`，后者全镜像唯一调用点是 `0x8062E call 0xAF64C`（0 处函数指针原始 4B 字）；该调用位于派发器 `0x80588` 的 `0x8062A btsth #0x8, r10`（掩码 `0x80`）门后，而 `r10` 由 `0x80596` 装入**常量指针 `0x3F404`**，动态 20,920/20,920 次恒为 `0x3F404`，`0x3F404 & 0x80 = 0` → `0x8062E` 恒不执行，`0xAF6B6` 不可能经此路径产生 `flag1 0x4000`。
- 另两处写者分别受休眠门限制：`0xADFC2` 在 `0xADFB4 wai_flg(4,0x4,2)` 下游；`0xB6664` 所在 `0xB65E4` 受 `0xB65F8 btsth #0x8,[0x458F0]` 门控（R205 已证 `[0x458F0].bit7` 自然不置位）。

## 2. 定向动态实测（**8 PASS / 0 FAIL**）

底座：无 g4b 注入纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + A `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 2 + 5 s 全默认关对照，全部 `phase=spi` / `error=None`，40 s 两组均自然触发 FRT_BE vec `0x3E`。

| 运行 | 关键观测 |
|---|---|
| `r219_writers` | `0xADFC2`/`0xAF6B6`/`0xB6664` = 0/0/0；`[0x458F0]` 无 bit7 |
| `r219_r10` | `0x80588`=20,846、`0x805DC`=20,920（`r10` 全量恒 `0x3F404`）、`0x8062E`=0 |
| `r219_off`（5 s 全默认关） | `0x8195E`/`0x8062E`/`0xAF6B6` 全 0 |

## 3. 结论与边界

1. `flag1 0x4000` 在纯底座无自然写者，G6 `0x8195E`/`0x820C4` 自然饥饿；R170 在诊断底座下的 G6 放行来自合成注入，而非 `0xAF6B6` 经 `0x8062E` 的自然路径，R170 归因须勘误。
2. 纯函数真值表：`_r10_gate(0x3F404) = False`、`_r10_gate(0x3F484) = True`（非恒真）。
3. **边界**：真机 `flag1 0x4000` 的外部/诊断写入源仍未证；不外推、不伪造 flag/IRQ，P1 仍 OPEN；未跑全量 `gate_all.sh`。

## 4. 复现与产物

```bash
python3 -u qemu-fr/tools/probe_r219_flag1_4000_writer_closure_and_af6b6_erratum.py
```

工件：`results/analysis/artifacts/r219_flag1_4000_writer_closure_and_af6b6_erratum/r219_flag1_4000_writer_closure_and_af6b6_erratum.json`。
