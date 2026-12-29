# Round 155：Task1 第二次 `0x8C712` 的真正供方 Task4(`0xFE01`) 自己停在 `0x8EB7A wai_flg(7,0x2000,2)`

> 探针：`qemu-fr/tools/probe_r155_task4_fe01_flag7_2000_blocker.py`，**14 PASS / 0 FAIL**（静态 5 + 动态 8 + 汇总 1）。
> 工件：`results/analysis/artifacts/r155_task4_fe01_flag7_2000_blocker/r155_task4_fe01_flag7_2000_blocker.json`。
> 类型：纯取证/反事实追踪；沿用 R154 的 `g4b` 配置（含 `D300_A_D582=1` 与既有 `setflg-on-pc=0x81720` 诊断开关），**未改模型、未改默认 env、未做 RAM poke、未新增合成 B 字节**。未跑全量 `gate_all.sh`。

## 1. 背景与问题

R154 已把 Task1 推过 G6 到第二次调用 `0x8C712(r4=1)`（`0x8196E call:d`，返回点 `0x81970=0`）。R155 的探索先定位到第二次调用进入短路径 `0x8C790..0x8C79C`，即 `wai_flg(1,0x8000,2)`；完整镜像中 `set_flg(1,0x8000)` 的唯一写者是 Task4 尾段 `0x8C600`。但 Task4 入口此前已观测到 3 次激活仍只有 2 次 `0x8C600`，且 `0x8C79C` 始终阻塞。本轮回答四个问题：

1. 为什么早先 `0x8C600` 两次置位 flag1 `0x8000` 后，Task1 第二次调用仍停在 `0x8C79C`？
2. Task1 在第一次 `0x8C712(r4=0)` 里做了什么，又怎样启动 Task4？
3. Task4 第 3 次激活（`param=0xFE01`）具体走到哪里、停在哪一条等待？
4. flag1 `0x8000` 与 flag7 `0x2000` 的位模式字在运行时如何变化，剩余阻塞的自然写者是谁？

## 2. 静态解码（5 项）

### 2.1 `0x8C712` 的两条路径：`clr_flg(1,~0x8000)` + `sta_tsk(4,0xFE01)`，随后等待 `flag1 0x8000`

- 长路径（`r4=0`）：`0x8C770 ldi #1,r4`、`0x8C772 ldi32 0xFFFF7FFF,r5`、`0x8C778 ldi8 0xD1,r12`、`0x8C77C int 0x40`，即 `clr_flg(1, 0xFFFF7FFF)`。该内核的 `clr_flg` 是 **AND 掩码语义**（`flgptn &= clrptn`，与 `d300_itron_flg.c` 的 `new = old & clrptn` 一致）：`0xFFFF7FFF` 的 bit15=0，所以这条调用**清除** flag1 的 `0x8000`，而不是保留它。
- 紧接着 `0x8C77E ldi #4,r4`、`0x8C780 ldi20 0xFE01,r5`、`0x8C784 ldi8 0xE9,r12`、`0x8C788 int 0x40`，即 `sta_tsk(4,0xFE01)` 启动 Task4（参数 `0xFE01`），随后 `0x8C78A bra` 返回。
- 短路径（`r4=1`）：`0x8C790 ldi8 #1,r5`、`0x8C792 ldi20 0x8000,r6`、`0x8C796 ldi8 #2,r7`、`0x8C798 ldi8 0xD2,r12`、`0x8C79C int 0x40`，即 `wai_flg(1,0x8000,2)`。
- Task1 调用点：`0x8196A ldi 0x8C712`、`0x8196E call:d`，延迟槽 `0x81970 ldi8 #1,r4`；只有 `0x8C712` 返回后才执行 `0x81972` 之后的 `0x8199A/0x819DE`（置 `[0x3F40C] |= 0x02`）。

### 2.2 Task4 `0x8C486` 的 `0xFE01` 参数分支

- `0x8C4B4 ldi 0x0988E0`、`0x8C4B8 call`：高字节 bit7 触发，进入完整调度链 `0x0988E0 → 0x0A156C`（与 R128/R129 已知 Task4 段一致）。
- 调度链返回后，`0x8C510 ldub` / `0x8C512 cmp` / `0x8C514 beq` 按低字节分流；`lo=0x01` 不等于 `0x00` 也不等于 `0x80`，走 `0x8C516 ldi 0x8E134`、`0x8C51E ldi 0x8EB2C`、`0x8C524 ldi 0x96AA4`，依次调用 `0x8E134`、`0x8EB2C`、`0x96AA4`。
- 同函数尾部另有 `0x8C562 wai_flg(6,0x80,2)` 二级门（本轮 Task4 未到达），再往后才是 `0x8C5EC..0x8C600 set_flg(1,0x8000)`。

### 2.3 `0x8EB2C` 内：先等 `flag2 0x4000`，再清 `flag7 0x2000`，再等 `flag7 0x2000`

- `0x8EB3C ldi8 #2,r5`、`0x8EB3E ldi20 0x4000,r6`、`0x8EB42 ldi8 #3,r7`、`0x8EB44 ldi8 0xD2,r12`、`0x8EB48 int 0x40` ⇒ `wai_flg(2,0x4000,3)`（OR 等待 + 释放时清除 waiptn 位）。
- `0x8EB54 ldi8 #7,r4`、`0x8EB56 ldi32 0xFFFFDFFF,r5`、`0x8EB5C ldi8 0xD1,r12`、`0x8EB60 int 0x40` ⇒ `clr_flg(7,0xFFFFDFFF)`，AND 掩码把 bit13=`0x2000` 清除。
- `0x8EB6E ldi8 #7,r5`、`0x8EB70 ldi20 0x2000,r6`、`0x8EB74 ldi8 #2,r7`、`0x8EB76 ldi8 0xD2,r12`、`0x8EB7A int 0x40` ⇒ `wai_flg(7,0x2000,2)`。
- 只有该等待返回后才会走 `0x8EB8C ldi20 0xC000,r5` / `0x8EB90 ldi8 0xD0,r12` / `0x8EB92 ldi8 #2,r4` / `0x8EB96 int`（`set_flg(2,0xC000)`）并 `0x8EB9E ret`，再返回 Task4 继续 `0x96AA4` 与后续 `0x8C5EC`。

### 2.4 `flag7 0x2000` 的静态写者全集

- 全镜像 `int 0x40` 中以 `ldi` 前驱可识别的 `set_flg(flag7, pattern & 0x2000)` 写者恰 3 处：**`0x8E954`（`0x2000`）、`0x8ECFE`（`0x2000`）、`0x8ED3C`（`0x2000`）**。
- 其它 flag7 `set_flg` 写者（`0x8D3AE 0x200`、`0x8E98C 0x8000`、`0x8EA2C/0x8EA4E 0x4000`）均不含 `0x2000`。

## 3. 动态核验（g4b 配置、50 s、并发 4、13 个 reglog + 2 个 stw 运行，共 15 个运行）

动态配置沿用 R154 `g4b`：A 侧 `D300_A_D582=1`，`fr-cpu.setflg-on-pc=0x81720`（id4 bits `0x800`）、`evtat-on-pc=0x0ADEB6`、`inject-on-pc=0x0ADEB6` vec `0x3E`/level `0x1E`、B 侧 `D300_CF=1`/`D300_TIMER_TICK=1`/`MS=2`/`VEC=0x18`/`LVL=0x08`/`MAX=0`。额外两个 stw 运行只读地监视内核 flag 控制块位模式字（不写内存）：flag1 `0x45C40`（`0x45C38 + 0x8`），flag7 `0x45CA0`（`0x45C38 + 6*0x10 + 0x8`）。

| 用例 | 目标 PC / 观测 | 50 s 命中/结果 | 判定 |
| --- | --- | --- | --- |
| D1 Task1 第二次等待 | `0x8C79C`；`0x81970` | `0x8C79C=1`（`r5=1/r6=0x8000/r7=2/r12=0xFFFFFFD2`）；`0x81970=0` | Task1 停在 `wai_flg(1,0x8000,2)`，第二次 `0x8C712` 未返回 |
| D2 Task1 发起 Task4(`0xFE01`) | `0x8C788`；`0x8C486` | `0x8C788=1`（`r4=4/r5=0xFE01/r12=0xFFFFFFE9`）；`0x8C486=3`，r4 序列 `0x8082 → 0x8085 → 0xFE01` | 第 3 次 Task4 激活确由 Task1 长路径 `sta_tsk(4,0xFE01)` 启动 |
| D3 Task4 尾段未到达 | `0x8C5EC`；`0x8C600` | 各 **2**（对应前两次 `0x8082/0x8085`） | 第 3 次 `0xFE01` 激活未到 `set_flg(1,0x8000)`，flag1 `0x8000` 无第 3 次自然置位 |
| D4 Task4 停在 `0x8EB7A` | `0x8EB2C`；`0x8EB48`；`0x8EB7A`；`0x8EB9E` | `0x8EB2C=1`；`0x8EB48=1`（`r5=2/r6=0x4000/r7=3`）；`0x8EB7A=1`（`r5=7/r6=0x2000/r7=2`）；`0x8EB9E=0` | `wai_flg(2,0x4000,3)` 先通过，随后 `clr_flg(7,~0x2000)` 清掉 flag7 `0x2000`，再永久阻塞在 `wai_flg(7,0x2000,2)`；`0x8EB2C` 未返回 |
| D5 flag7 自然写者 | `0x8E954`；`0x8ECFE`；`0x8ED3C` | `0 / 0 / 0` | 三个静态写者在 50 s g4b 窗口内均未执行 |
| D6 flag1 位模式字（stw `0x45C40` + reglog `0x8C79C`，同运行） | 15 条 FR-STW | `0xFED42` 写入 `old=0→new=0x8000`；`0xFEDD6` 多次 AND 清除：`0xC200→0x4200`、末次 `0xC220→0x4220`；`0x8C79C` 采样前最后一次写入 `new=0x4220`（bit15=0） | 直接证明 `0x8C77C clr_flg(1,0xFFFF7FFF)` 把 bit15 `0x8000` 清掉；等待时 flag1 `0x8000` 为 0 |
| D7 flag7 位模式字（stw `0x45CA0` + reglog `0x8EB7A`，同运行） | 7 条 FR-STW | 全程 `new` 均不含 `0x2000`；等待前有 `0xFEDD6` clr_flg 写入（`old=0→new=0`）；`0x8EB7A` 采样时位模式不含 `0x2000` | 直接证明 Task4 阻塞在 flag7 `0x2000` 等待，且没有自然置位 |
| D8 全局 | 15 个运行 | 15/15 `phase=spi`、`error=None`；`b_count=760–766` | 无桥/运行时异常 |

### 3.1 关键观察

1. **旧矛盾已解开**：`0x8C772 clr_flg(1,0xFFFF7FFF)` 不是“保留 `0x8000`”，而是 AND 掩码只保留 bit15 以外各位 → 清除 `0x8000`。R155 的 stw 直接记录到内核 `0xFEDD6` 把 `0xC200→0x4200`、`0xC220→0x4220`；因此 Task1 第一次调用在进入等待前亲手清掉了前两次 Task4 留下的 flag1 `0x8000`，然后 `sta_tsk(4,0xFE01)` 启动第 3 次 Task4。
2. **Task4 第 3 次激活确实跑了很长的链**：`0x8C486(r4=0xFE01)` 经 `0x0988E0`/`0x0A156C` 调度链与额外 helper（`0xA4848/0x91576/0x8ED70/0x91F32/0xAC930` 等各 1 次）后，经 `0x8C516→0x8E134`、`0x8C51E→0x8EB2C`；`0x8EB2C` 的第一次等待 `wai_flg(2,0x4000,3)` 是可以通过的（探索运行中 flag2 在 `0x8E6B8` 第 3 次 set_flg(2,0xC000) 后含 `0x4000`，随后被内核 `0xFEE48` 按 mode=3 清掉），随后它自己 `clr_flg(7,0xFFFFDFFF)` 清除 flag7 `0x2000`，再等待 flag7 `0x2000`，于是永久阻塞。
3. **新的直接阻塞点**：`0x8EB7A wai_flg(7,0x2000,2)`。全镜像 `flag7 0x2000` 的三个静态写者 `0x8E954`/`0x8ECFE`/`0x8ED3C` 在 50 s g4b 窗口全部 0 命中，flag7 位模式字 stw 也从未出现 `0x2000`；Task4 因此永远到不了 `0x8C5EC` 与 `0x8C600`，Task1 的 `0x8C79C` 也就永远等不到第 3 次 `set_flg(1,0x8000)`。
4. **与 R154 的衔接**：R154 的 `setflg-on-pc=0x81720` 仍只是把 Task1 送过 G4b；R155 把 G6 之后的下游阻塞从“第二次 `0x8C712` 内部未知”精确推进为 `Task4(0xFE01) → 0x8EB2C → 0x8EB7A wai_flg(7,0x2000,2)`，并排除了“flag1 写者语义/掩码误读”这一岔路。

## 4. 死锁全景（更新）

```text
A Task1 (0x8133A) --越过 G4b/G5/G6(诊断 flag4 0x800)--> 0x8196E 第2次 call 0x8C712(r4=1)
   |
   +-- 第一次 0x8C712(r4=0): 0x8C77C clr_flg(1,0xFFFF7FFF) 清 flag1 0x8000
   |                          0x8C788 sta_tsk(4,0xFE01) -> Task4 第3次激活
   +-- 第二次 0x8C712(r4=1): 0x8C79C wai_flg(1,0x8000,2)  <--永久阻塞
                                                              ^
A Task4 (0x8C486, param 0xFE01)                               | 第3次 0x8C600 set_flg(1,0x8000) 永不发生
   -> 0x0988E0 / 0x0A156C 调度链 -> extra helpers -> 0x8E134 -> 0x8EB2C
      0x8EB48 wai_flg(2,0x4000,3)  [通过，flag2 被 mode3 清除]
      0x8EB60 clr_flg(7,0xFFFFDFFF) [清 flag7 0x2000]
      0x8EB7A wai_flg(7,0x2000,2)  <--永久阻塞；自然写者 0x8E954/0x8ECFE/0x8ED3C 全 0 命中
```

## 5. 验证与边界

| 项 | 结果 |
| --- | --- |
| `probe_r155_task4_fe01_flag7_2000_blocker.py` | **14 PASS / 0 FAIL**（静态 5 + 动态 8 + 汇总 1） |
| 构建 `qemu-fr/tools/wsl_build.sh`（`-Werror`） | PASS（QEMU 8.2.9 重新链接成功） |
| `d300_ab_bridge.py --spi-selftest` | **30/30 PASS** |
| `d300_ab_bridge.py --spi-duplex` 默认 | PASS（`cmd 0x02` 双工窗口通过） |
| `probe_acpu_uarts.py` | **7/7 PASS**（首次运行曾报 6/7 瞬态，立即复跑 7/7） |
| `probe_r111_tx_irq_spi_gate.py` | **11 PASS / 0 FAIL**（单独运行，避免并发干扰） |
| `audit_assertions.py qemu-fr/tools` | PASS（**319** 探针无恒真断言，77 WARN 待人工复核） |
| `audit_boundaries.py` | `env_total=594` / `device_vars=262` / `undocumented=87`（device 35 / tooling 52） |
| 上传规则 `check_upload_rules.py` / `--mode head` | 均 PASS |

诚实边界：本轮没有新增模型或环境变量，动态只使用既有 `D300_A_D582=1` 与 `setflg-on-pc=0x81720` 等 R154 既有诊断配置；`flag7 0x2000` 在 50 s 窗口无自然写者，不能排除更长窗口、其它任务或 B 侧事件触发这三个写者；`0x8EB48` 的通过依赖 flag2 `0xC000` 已由 `0x8E6B8` 第 3 次写入，若改变窗口或调度顺序需重新验证。`0x8EB7A` 之后的 `0x8EB96 set_flg(2,0xC000)` 与 Task4 尾段在阻塞解除前不可达。未跑全量 `gate_all.sh`。
