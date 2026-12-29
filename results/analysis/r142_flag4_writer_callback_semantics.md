# Round 142（P1 §1）双固件联动勘误：A 侧 `flag4` 写者属回调槽/非顺序自锁，B 侧 `0x12E4C8` 并非永久等待

- **类型**：纯只读取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造外设事件）；沿用零旋钮新开关 `D300_A_UART3_MODE2_TX_ACK=1` + `D300_CTR5C_SPI_GATE_NATURAL=1` 与既有 `fr-cpu.reglog-on-pc` 只读挂点。
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）——承接 Round 141 的 Task1/Task6 `flag4` 阻塞分析，修正其“Task6 自身锁死”和“B 永久等待”两处语义偏差。
- **探针**：`qemu-fr/tools/probe_r142_flag4_writer_callback_semantics.py`（静态/纯函数 4 + 动态 10 + 汇总 1，共 **15 PASS / 0 FAIL**）。
- **工件**：`results/analysis/artifacts/r142_flag4_writer_callback_semantics/r142_flag4_writer_callback_semantics.json`。

## 1. 结论

1. **R141「7 处 `set_flg(4,0x2000)` 全部排在 `0xA7FC6` 之后」与地址事实不符**：7 处 call PC 中 5 处（`0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400`）数值上 **在 `0xA7FC6` 之前**，仅 `0xA8EB8/0xA9170` 在其之后。`0xA7400` 所在函数 `0xA7326` 的 4 个直接调用点 `0xA7294/0xA72A2/0xA7774/0xA779A` 也全在 `0xA7FC6` 之前；`0xA8EB8` 所在 `0xA8DEC` 由 `0xA6DC2` 直接调用。动态 0 命中说明相关分支未走，不能推导出“排在 wait 之后”。
2. **R141「9 处 `0x780` 写者只能由 Task6 越过后自行置位」不成立**：其中 **8 处**位于已注册到回调槽的函数内，可由共享回调/ISR 派发器独立调用，只有 `0xA8158` 位于 Task6 本地函数 `0xA8024`：
   - `0xA93A6`（pattern `0x100`）在 `0xA92E8`，注册到槽 **`0x3F0E4`**（`0xA7F7A/0xA7F7E/0xA7F82`）；
   - `0xA93FA/0xA9444/0xA9474/0xA953E`（pattern `0x400/0x400/0x80/0x80`）在 `0xA93AE`，注册到槽 **`0x3F07C`**（`0xA8218/0xA821C/0xA8220`），A vec `0x25` 表项 `0xFFC00+(255−0x25)×4 = 0x80DDA` 的派发器读取该槽并间接 `call`；
   - `0xA9612`（`0x200`）在 `0xA95F2`、`0xA9636`（`0x200`）在 `0xA9616`，均注册到槽 **`0x3F0E4`**（`0xA8F72/0xA8F76/0xA8F7A`、`0xA80E8/0xA80EC/0xA80F0`）；
   - `0xA9652`（`0x200`）在 `0xA963A`，注册到槽 **`0x3F020`**（`0xA802E` 令 `r11=0x3F020`，`0xA8108/0xA810C` 存入），A vec `0x11` 表项 `0x809F0` 的派发器读取该槽并间接 `call`；
   - `0xA8158`（`0x200`）在本地函数 `0xA8024` 内，该函数无大端 4 字节指针/立即数引用，不是槽回调。
   因此 A 侧不是“Task1/Task6 互相等待对方顺序执行”的静态闭环，而是 **Task6 自身在 `0xA7FC6` 等待 `flag4 0x780`，其 8/9 唤醒写者依赖尚未发生的回调/ISR 事件**（与 R7 已采样的槽 `0x3F07C=0xA93AE`、R18/R22 的 vec `0x11/0x25` 无请求源结论一致）。
3. **A 侧动态（零旋钮 10 s）**：`0xA7FC6` 命中 **1 次**（`r5=4/r6=0x780/r7=2/r12=-46`），Task6 等待成立；抽样回调入口 `0xA93AE`（vec25 槽 `0x3F07C`）、`0xA92E8`（槽 `0x3F0E4`）、`0xA95F2`（槽 `0x3F0E4`）与本地函数 `0xA8024`，以及写者 `0xA7400`（wait 前）/`0xA8EB8`（wait 后）均 **0 命中**。当前缺口是回调事件源未到达，而非 Task6 自身锁死。
4. **B 侧「永久等待 `0x12E4C8`」系 `reglog-max=16` 饱和误读**：
   - 静态：B 侧包含 `flag3` bit1（`0x2`）的立即数 `set_flg` 仅 2 处：`0x12FE44 (pattern=0x6)`（包装 `0x12FE20`）与 `0x12FE50 (pattern=0x2)`（包装 `0x12FE48`）。B vec `0x20` 表项 `0xEFFFC−0x20×4 = 0xEFF7C = 0x12FE54` 的 ISR 读取状态字节 `[0x9F58DA85]`、`lsl #2`、查表 `0x1BC480`（前四项 `0x12FE12/0x12FE14/0x12FE20/0x12FE48`）并间接 `call`：status `2` → `set_flg(3,6)`，status `3` → `set_flg(3,2)`。
   - 动态（B `reglog-max=128`，10 s）：同轮 `A 0xA7FC6=1` 下，B `0x12E4C8`（`0x12E4C6 wai_flg(3,2)` 返回点，`r5=3/r6=2/r7=2`）命中 **16 次**（`>=2`，绝非一次永久阻塞）；另一轮 B `0x12FE50` 命中 **43 次**（`>16` 旧上限，`r4=3/r5=2/r12=-48`），而 `0x12FE20`（`set_flg(3,6)`）**0 次**。B 正被 vec `0x20`/status `3` 反复唤醒并置 `flag3 bit1`；R139/R141 的 16 次只是旧 `reglog-max=16` 的饱和值。

## 2. 静态/纯函数核验（4 PASS）

- **S0 写者地址顺序**：`flag_writers(flag=4)` 中 `pattern=0x2000` 恰 7 处，`pre_wait`（`<0xA7FC6`）= `[0xA6AFC,0xA6BBE,0xA6CAA,0xA6CDC,0xA7400]`，`post_wait` = `[0xA8EB8,0xA9170]`；直接 `call` 到 `0xA7326` 的 PC = `[0xA7294,0xA72A2,0xA7774,0xA779A]`（全 `<0xA7FC6`）；`ldi 0xA8DEC` 仅 `0xA6DC2`（`<0xA7FC6`）→ R141 的“全部排在 `0xA7FC6` 之后”不成立。
- **S1 回调槽归属**：9 处 `0x780` 写者与 R141 一致；按 `CALLBACK_GROUPS` 检查每组写者位于对应函数区间且 `slot_for_writer` 返回 `0x3F0E4/0x3F07C/0x3F020`；5 处槽注册指令字段全部匹配；A vec `0x25=0x80DDA`（`0x80DE2 ldi 0x3F07C; 0x80DE8 ld; 0x80DF0 call`）、vec `0x11=0x809F0`（`0x809FA ldi 0x3F020; 0x80A04 ld; 0x80A0C call`）；`0xA8024` 在全镜像无大端 4 字节指针与 `ldi` 立即数引用，仅 `0xA8158` 不在回调组内。
- **S2 B 侧 ISR 派发表**：B 3000111 线性解码定位含 bit1 的 `set_flg(3,*)` 为 `[(0x12FE44,0x6),(0x12FE50,0x2)]`；`vec 0x20=0x12FE54`；`0x12FE5E ldi:32 0x9F58DA85`、`0x12FE64 ldub`、`0x12FE66 lsl #2`、`0x12FE68 ldi:32 0x1BC480`、`0x12FE6E ld`、`0x12FE70 call`；表 `0x1BC480..0x1BC48C = [0x12FE12,0x12FE14,0x12FE20,0x12FE48]`；两个包装体的 `r4/r5/r12/int` 指令字段匹配。
- **S3 纯函数**：`wake_mode2(0x780,0x80)=True`、`(0x780,0x1000)=False`、`(0x780,0x2000)=False`、`(0x2000,0x2000)=True`；`before_wait` 对 `0xA6AFC/0xA7400=True`、`0xA8EB8/0xA9170/0xA7FC6=False`；`slot_for_writer` 映射正确；B `b_status_wakes_bit1` 仅 status `2/3=True`；`svc8(0xD0)=-48`/`svc8(0xD2)=-46` 反例证明非恒真。

## 3. 动态核验（真实 A/B 双机零旋钮 10 s，只读 reglog）

| 用例 | 挂点 | 观测 | 结论 |
|---|---|---|---|
| D1 | A `0xA7FC6` + B `0x12E4C8`（B cap128） | A 1 次（`r5=4/r6=0x780/r7=2/r12=-46`）；B 16 次（全 `r5=3/r6=2/r7=2`） | A Task6 等待成立；B 等待返回 `>=2` 次，非永久阻塞 |
| D2 | 同 D1 B 日志 | 16 次，首步 `367,103,302`，末步 `13,463,492,196` | 旧 16 次是 cap16 饱和；本轮 cap128 下 0x12E4C8 仍 16 次但为多次返回 |
| D3 | A `0xA93AE` | 0 | vec25 槽 `0x3F07C` 回调入口未触发 |
| D4 | A `0xA92E8` | 0 | 槽 `0x3F0E4` 回调入口未触发 |
| D5 | A `0xA95F2` | 0 | 槽 `0x3F0E4` 另一回调入口未触发 |
| D6 | A `0xA8024` | 0 | 含 `0xA8158` 的本地函数未进入 |
| D7 | A `0xA7400` | 0 | 数值 `<0xA7FC6` 的 `0x2000` 写者分支未走 |
| D8 | A `0xA8EB8` | 0 | 数值 `>0xA7FC6` 的 `0x2000` 写者未达 |
| D9 | B `0x12FE50`（cap128，A `0xA7FC6` 阳性 1） | 43 次（`r4=3/r5=2/r12=-48`） | `>16`，证明旧 cap-saturated 16 不是上限；vec20/status3 正在反复置 `flag3 bit1` |
| D10 | B `0x12FE20`（A `0xA7FC6` 阳性 1） | 0 | 当前未走 status=2/`set_flg(3,6)` 包装 |

- 各轮观测指标均 `phase=spi`、`b_count>=100`、`xfers>=100`（实际 `231/215/2`、`183/170/4` 等）；10 s 计数仅作观测，不作开关来源判据；未改默认路径、未伪造事件。

## 4. 与既有条目和后续开放项

- **R141 报告/探针勘误**：`r141_task1_task6_flag4_deadlock.md` 顶部与 §1.4/§4 已加 R142 勘误（仅 Task6 区段/立即数地址事实成立；“全部排在 `0xA7FC6` 之后、只能由 Task6 自身置位”不成立；真正阻塞仍为 `0x81622`/`0xA7FC6`，但唤醒源是回调/ISR 事件）；`probe_r141...py` 的 C4/检查文案同步改为“仅地址区间、回调归属见 R142”，断言逻辑仍 18 PASS（重跑刷新工件）。
- **R139 文案勘误**：`r139_a_exit_gate_3f0ea.md` 中 B“永久等待 0x12E4C8”补记 R142 说明：该 16 次为 `reglog-max=16` 饱和，cap128 撤销永久等待结论；B `0x12FE50` 43 次、`0x12FE20` 0 次。
- **KNOWN_ISSUES §一.1 更新方向**：将“Task1/Task6 `flag4` 双端死锁”改写为“Task6 `0xA7FC6` 等待外部回调/ISR 事件（8/9 写者在槽回调 `0x3F0E4/0x3F07C/0x3F020`），Task1 在 `0x81622` 等待 Task6 产出的 `0x2000`”；移除“B 永久等待 `0x12E4C8`”，改为“B vec20/status3 已反复 `set_flg(3,2)`（>16 次/10 s），后续需定位 B 任务在 16 次返回后的状态及与 A 的 IPC 联动”。
- **后续子项**：A vec `0x11/0x25` 回调事件源/QEMU 模型缺口、`0x3F0E4` 共享槽的调用者、B `0x12E4C8` 第 16 次返回后的去向与 B `[0x9F58DA85]` status=2/3 的驱动来源——仍按不伪造事件、默认关开关的原口径推进。