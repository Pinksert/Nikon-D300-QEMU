# Round 257：位图索引 14（cmd `0x0E`）与索引 31（cmd `0x1F`）生产者门审计——`0x9EAF2` 双路径前置位死锁与 `0x3F8C9` 直接写者全集

- **探针**：[`qemu-fr/tools/probe_r257_bitmap_bit14_bit31_producer_gate_audit.py`](../../qemu-fr/tools/probe_r257_bitmap_bit14_bit31_producer_gate_audit.py)
- **结果**：**10 PASS / 0 FAIL**（静态 S1–S5 + 动态 D1–D5；单组 60 s `d300_ab_bridge` 纯只读运行）
- **机器可读工件**：[`artifacts/r257_bitmap_bit14_bit31_producer_gate_audit/r257_bitmap_bit14_bit31_producer_gate_audit.json`](artifacts/r257_bitmap_bit14_bit31_producer_gate_audit/r257_bitmap_bit14_bit31_producer_gate_audit.json)
- **模型改动**：**无**（未修改任何 C/H 模型文件、未新增环境变量；纯线性反汇编 + 既有 `reglog`/`stw` 只读取证工具）。
- **并发与边界声明**：本轮工作树中有并发会话的 R256 未提交模型改动（UART1 RIE/INT2 相关），本轮完全避开其 C/H 与双语环境变量文档，仅新增独立探针、报告与 artifact，并同步本轮文档计数。动态底座沿用 R255 的默认关诊断激励（`LATCH=1` + `D300_A_EXTINT=1`/`DRV=1`/`MASK=0x08`/`HALF_US=1000` + 桥接 `a_uart1_late_pairs=12`，关 `D300_A_UART3_TX_IRQ` 与 `D300_A_TICK2`），未注入 RAM、flag、槽值或协议帧，未宣称自然打通，**P1 §1 仍 OPEN**。未跑全量 `gate_all.sh`。

---

## 1. 问题定位与选点

R255 在纯 INT3 引脚驱动下把 Task 4 唤醒与批调度器 `0x9DAAA` 推进到 11 次，但 `cmd 0x0E` 处理 `0x9EBE0`、`cmd 0x1F` 处理 `0x89A26`、Task 2 入口 `0x89632` 仍全 0，10 字节位图 `0x3F8C6..0x3F8CF` 最终全 `0x00`；R255 报告下一步 ① 明确要求审计 `0x9DAAA` 各生产者置位位图索引 14（`cmd 0x0E`）与索引 31（`cmd 0x1F`）的状态门与帧内容条件。本轮承接该子缺口，只做纯只读静态/动态取证，回答两问：

1. **bit14（`0x3F8C7` byte1 的 `0x40`，对应位图位索引 8+6=14 / `cmd 0x0E`）**：自然 `late12` 运行中 `0x9DAAA` 尾部无条件调用的 `0x9EAF2` 为何从未置位？
2. **bit31（`0x3F8C9` byte3 的 `0x80`，位图位索引 24+7=31 / `cmd 0x1F`）**：全镜像直接写者与自然运行中是否存在置位事件？

注：位图基址 `0x3F8C6` 的位索引与字节/掩码关系为 `byte = idx>>3`、`mask = 1<<(idx&7)`；`cmd 0x0E`→`0x3F8C6+1` bit6=`0x40`，`cmd 0x1F`→`0x3F8C6+3` bit7=`0x80`。

---

## 2. 静态闭包（S1–S4 全过）

> 方法纪律：R257 探索早期曾用「每个偶数偏移独立解码」扫全镜像，会把 4 字节指令的中间半字误当指令产生假引用；本轮 S1–S4 全部改用 `fr_dis.disasm_addr(rom, 0x80000, 0x128000, 0x80000)` 线性反汇编，对静态写者做 `borl/borh` 向前回溯最近一次写入 `r0` 的 `ldi`（命中目标地址才算）的精确判定。

### 2.1 `0x9DAAA` 批调度器（S1）

- 入口 `0x9DAAC ldi #0x3F8EA,r0` → `0x9DAB0 btsth #0x2`（测 `[0x3F8EA]` bit5=`0x20`）→ `0x9DAB2 bne cc=3,*136 -> 0x9DB3C`。
- **关键静态细节**：不跳转时顺序执行 18 个条件 producer（`0x9DC94, 0x9DFA0, 0x9E418, 0x9E898, 0x9EC5E, 0x9EF92, 0x9F250, 0x9F974, 0x9FB98, 0x9FCF4, 0x9FDBC, 0xA012A, 0xA0708, 0xA0B7C, 0xA0E20, 0xA0E8E, 0xA1108, 0xA14D6`），然后 `0x9DB3A ldi:8 #0,r4` → `0x9DB3C ldi #0x9EAF2,r12` → `0x9DB40 call d r12`；整段共 **19 次 call**（18 条件 + 1 尾部无条件）。
- 若 `[0x3F8EA]` bit5 为 1，`bne` 直接跳到 `0x9DB3C`，**跳过 `0x9DB3A` 的 `ldi #0,r4` 复位**，此时 `0x9EAF2` 的 `r4` 继承调用者值（这是静态边界注记；自然运行中 `[0x3F8EA]` bit5 恒 0，未走该分支）。

### 2.2 `0x9EAF2` 两条 bit14 置位路径（S2）

`0x9EAF2` 读 `[0x3F9A2]`（`0x9EAF2 ldi #0x3F9A2,r0`）：

| 路径 | 入口条件（逐指令） | 置位动作 | 自然运行缺失的前置位 |
| --- | --- | --- | --- |
| Path A | `0x9EAF6 btsth #0x8`（bit7）或 `0x9EAFE btsth #0x4`（bit6，`0x9EAF8 bne`/`0x9EB00 beq` 汇入 `0x9EB02`） | 需 `[0x3F8ED]` bit5（`0x9EB06 btsth #2`）或 `r4!=0`（`0x9EB0A cmp #0,r4`），且 bit14 未已置（`0x9EB12 btsth #4`）；然后 `0x9EB62 borh #4` 于 `0x3F8C7` 置 bit14，并 `0x9EB68 borh #4` 于 `0x3F255` | `[0x3F9A2]` bit7/6 恒 0 → 根本不进 Path A |
| Path B | `0x9EB6C` 读 `[0x3F9A2]` → `0x9EB70 btsth #1`（bit4，为 0 则 `0x9EB72 beq -> 0x9EBDE` 返回） | 需 `[0x3F8FA]` bit4（`0x9EB78 btsth #1`）或 `r4!=0`（`0x9EB7C cmp #0,r4`），且 bit14 未已置（`0x9EB84 btsth #4`）；然后清 `0x3F9A4`/`0x3F9A5` 字节（`0x9EBC4`/`0x9EBCA stb 0`）、`0x9EBD0 bandh #0xE` 清 `[0x3F8FA]` bit4、`0x9EBD6 borh #4` 置 `0x3F8C7` bit14、`0x9EBDC borh #4` 置 `0x3F255` | `[0x3F9A2]` bit4 恒 0 → `0x9EB70` 立即返回 |

结论：`0x9EAF2` 的置位路径**同时依赖 `[0x3F9A2]` 非零**（Path A 的 bit7/6 或 Path B 的 bit4）；`[0x3F9A2]` 全 0 时即便 `[0x3F8ED]`/`[0x3F8FA]` 有前置位或 `r4!=0` 也不置位。

### 2.3 `0x3F9A2` 的唯一来源与 `0x3F8D1` bit5 位索引门槛（S3）

- `[0x3F9A2]` 的唯一写入点：`0xA1C40 ldi #0x3F8D1,r0` → `0xA1C44 btsth #2`（测 bit5）→ `0xA1C46 beq -> 0xA1C66` 返回；命中时 `0xA1C48 ldi #0x41B0E,r12` → `0xA1C4C ldub` → `0xA1C4E ldi #0x3F9A2,r12` → `0xA1C52 stb` 把 `[0x41B0E]` 拷入 `[0x3F9A2]`，并 `0xA1C5A ldi #0x3F8ED,r0` / `0xA1C5E borh #2` 置 `[0x3F8ED]` bit5，随后 `0xA1C64 bandh #0xD` 清 `[0x3F8D1]` bit5。
- `[0x3F8D1]` bit5 只能由置位助手 `0xAD0B0` 写：`0xAD0B0 ldi #0x3F8D0,r5`，`0xAD0B8 mov r4,r0` → `0xAD0BA asr #0x3` → `0xAD0BC add r5,r0` 选字节偏移 `r4>>3`，`0xAD0BE ldi #7,r1`/`0xAD0C0 and`/`0xAD0C2 extub`/`0xAD0C4 ldi #1,r5`/`0xAD0C6 lsl` 得 `1<<(r4&7)`，`0xAD0CA orb` 写回 `0x3F8D0+(r4>>3)`。
- 因此 `0x3F8D1` bit5 = 字节偏移 1 的 bit5 ⇒ 要求 `r4==13 (0x0D)`。自然 `late12` 运行该助手从未收到索引 13（见 D4）。

### 2.4 位图直接写者全集（S4）

线性反汇编全镜像（`0x80000–0x128000`）中，`0x3F8C9` 的 `borl/borh` 直接置位者恰 6 个：

| PC | 指令 | 掩码 | 位索引 |
| --- | --- | --- | --- |
| `0x90AF8` | `borh #2,r0` | `0x20` | 29 |
| `0x9FCEA` | `borl #1,r0` | `0x01` | 24 |
| `0x9FDB2` | `borl #2,r0` | `0x02` | 25 |
| `0xA22FE` | `borl #4,r0` | `0x04` | 26 |
| `0xA25D8` | `borl #8,r0` | `0x08` | 27 |
| `0xA3AEC` | `borh #1,r0` | `0x10` | 28 |

- 掩码集合严格 `{0x01,0x02,0x04,0x08,0x10,0x20}`，**无 `0x40`（bit30）与 `0x80`（bit31）直接置位者**。
- `0x3F8C7` 的 bit14（`0x40`）直接置位者恰 3 个：`0x888A2`（外部函数）、`0x9EB62`、`0x9EBD6`（后两者均在 `0x9EAF2` 内）。
- 说明：本扫描只覆盖「目标基址直接加载到 `r0` 后 `bor*`」的直接寻址写者；间接/指针/表驱动写者不在结论范围，列为边界（§5）。

---

## 3. 纯函数真值表与反事实（S5）

- `bitmap_byte_mask(idx)` 对 0..255 与独立 `divmod` 参考 256 向量 **0 失配**；`setbit_base_d0(13)` 得 `(1, 0x20)`，而自然观测索引 `{8,9,11,12}` 对应掩码 `{0x01,0x02,0x08,0x10}` 均无 bit5。
- `eval_9eaf2_gate(v9a2,v8ed,v8fa,v8c7,r4)` 对 `(v9a2 三位 × v8ed 位 × v8fa 位 × v8c7 位14 × r4 非零)` **128 组向量**与独立布尔参考 **0 失配**；真例 / 假例均非零（非恒真/恒假）。
- 反事实链（`apply_a1c40` + `eval_9eaf2_gate`）：
  1. 自然态 `[0x3F8D1] bit5=0` → `apply_a1c40` 不拷贝、`0x3F9A2` 保持 0 → `0x9EAF2` 不置 bit14；
  2. 仅补 `[0x3F8D1] bit5=1` 且 `[0x41B0E]=0x80` → `0x3F9A2=0x80`、`0x3F8ED|=0x20` → Path A 置 bit14；
  3. `[0x3F8D1] bit5=1` 但 `[0x41B0E]=0x00` → `0x3F9A2=0` → 仍不置位；
  4. `[0x3F9A2]=0` 时仅 `r4=1` → 仍不置位（缺 `0x3F9A2` 路径前提）。

---

## 4. 动态实测（全部数值取自正式 10 PASS JSON）

### 4.1 运行配置与批次守恒（D1）

- 真实 QEMU 单组 60 s bridge（`runtime_b=60.0`，`b_count=763`，`phase=spi`，`error=None`）；探针为对抗宿主并行任务 CPU 竞争，在未进入自然批次时会把窗口延长到 90 s 再试一次（本轮正式 artifact 首次 60 s 即获得 11 批）。
- `0x9DAAA` 与 `0x9EAF2` 执行次数严格相等 **11 == 11**；每批步数差为 `[5146, 2671, 3347, 3656, 3771, 3748, 3725, 3748, 3771, 3771, 3771]`（均 `0 < delta < 20000`）；每次 `0x9EAF2` 入口 `r4` 集合严格 **`{0}`**；`0xA1C4E` 进入 **0 次**。
- 数据面健康：UART1 `rx80=38`，`raise RX IRQ vec=0x23` 与 CPU 受理 `vec=0x23` 均 **18 == 18**。

### 4.2 门控字节时间线证明 `0x9EAF2` 双路径均卡死（D2）

同运行 256 B 宽 `stw`（基址 `0x3F8C6`）重建各字节写入时间线（`0x80518` 启动清零不计入非启动写）：

| 字节 | 非启动写次数 | 终值 | 观测到的写者 PC | 关键位 |
| --- | --- | --- | --- | --- |
| `0x3F9A2` | **0** | `0x00` | — | Path A/B 入口恒 0 |
| `0x3F8FA` | **0** | `0x00` | — | Path B 前置 bit4 恒 0 |
| `0x3F8D1` | 7 | `0x11` | `0xA1BCA`/`0xA1C3C`/`0xAD0CA` | 所有写入后值 bit5=0 |
| `0x3F8EA` | 22 | `0x00` | `0x9EA98`/`0x9FD98` | 所有写入后值 bit5=0（批调度门不跳过） |
| `0x3F8ED` | 21 | `0x00` | `0xA157E`/`0xA178E`/`0xA1940`/`0xA1B1C`/`0xA1BC4`/`0xA1C36`/`0xA1C86`/`0xA1D02` | 所有写入后值 bit5=0 |
| `0x3F8C7` | 8 | `0x00` | `0x9E88E`/`0x9EAE8`/`0xACFE6` | 所有写入后值 bit14=0 |

直接验证：Path A 缺 `[0x3F9A2] bit7/6` 且 `[0x3F8ED] bit5=0`，Path B 缺 `[0x3F9A2] bit4`；`0x9EAF2` 每批虽被调用且 `r4=0`，两条置位路径均无法进入。

### 4.3 bit14 / bit31 写者缺席（D3）

- `0x3F8C7`：非启动写者 PC 仅 `0x9E88E`（bit8）、`0x9EAE8`（bit12）、`0xACFE6`（消费清位）；bit14 三个静态写者 `0x9EB62`/`0x9EBD6`/`0x888A2` 写事件 **0 行**，bit14 全程 0。
- `0x3F8C9`：非启动写者 PC 仅 `0x9FCEA`（bit24）、`0xACFE6`（消费清位）；所有写入后值 bit7（bit31=`0x80`）恒 0，置 bit7 写事件 **0 行**。

### 4.4 上游 `0x3F8D1` bit5 事件源缺失定位（D4）

- `0x3F8D1` 写入时间线来自 `0xAD0CA`（置位助手）与 `0xA1BCA`/`0xA1C3C`（清位）。
- 由 `0xAD0CA` 的 `old→new` 新增位反推位索引集合严格为 **`{8, 9, 11, 12}`**（对应字节偏移 1 的 bit0/1/3/4，即 `0x3F8D1` 值 `0x01/0x02/0x08/0x10` 的组合），**从未出现 bit5 所需的索引 13**；`0xA1C4E` 0 次进入。
- 因果链闭合：`0xAD0B0` 自然只收到索引 8/9/11/12 → `0x3F8D1` bit5 恒 0 → `0xA1C40` 永不拷贝 `[0x41B0E]` 到 `0x3F9A2`、也不置 `0x3F8ED` bit5 → `0x9EAF2` 的 Path A/B 均缺入口前置位 → 位图 bit14 恒 0、`cmd 0x0E` 处理 `0x9EBE0` 无位图来源。

### 4.5 动态实测态回灌反事实（D5）

把实测终态 `0x3F9A2=0`、`0x3F8FA=0`、`0x3F8ED` 无 bit5、`0x3F8C7` 无 bit14、`r4=0` 代入纯函数得 `B_skip_9a2_bit4`（不置位）；同一实测状态仅补 `0x3F8D1` bit5=1 与 `0x41B0E=0x80` 经 `apply_a1c40` 后转为 `A_set_bit14`（置位）。判定逻辑与动态零位图结论非恒真且锁定缺失上游事件。

---

## 5. 边界与下一轮可直接切入的方向

- **未决边界（如实声明）**：
  1. `[0x41B0E]` 的自然写入者/写入时机未证：线性反汇编中 `#0x41B0E` 无直接静态写者，位于被大量代码读取的 `0x41B00..` 共享状态块，可能来自 DMA/共享块拷贝/尚未触发的上层路径；本轮只证它是 `0xA1C40` 拷贝的源字节，未证其自然来源。
  2. bit31 的直接写者全集为「线性反汇编直接地址 `borl/borh`」口径，**间接/指针/表驱动写者未覆盖**；自然 `late12` 运行 0 次置 bit7，但不能据此断言 bit31 在全系统永远不可置，仅证明当前自然运行与直接静态写者均无来源。
  3. `0x9DAAA` 入口 `[0x3F8EA]` bit5=1 时跳 `0x9DB3C` 会跳过 `0x9DB3A` 的 `ldi #0,r4` 复位（`r4` 继承调用者），仅是静态注记；自然运行该位恒 0，未触发该分支做动态取证。
- **本轮未改任何 C/H 或默认行为**：只新增 `probe_r257_*`、报告与 artifact JSON；默认关诊断底座与 R255 相同，未伪造任何 flag/IRQ/槽值/RAM；P1 §1 仍 OPEN。
- **下一轮可选切入**：
  1. 寻找 `[0x41B0E]` 的自然写入者/写入条件（共享状态块来源、DMA/表拷贝路径），或追 `0xAD0B0` 的调用者为何从未传入位索引 13；
  2. 审计位图 bit30/bit31 的间接/表驱动写者（指针写、批量 memcpy、`st` 全字覆盖等），确认 `cmd 0x1F` 是否确实存在其他生产者路径；
  3. 若未来自然补齐 bit14/bit31 来源，再顺链追踪 `cmd 0x0E` 处理 `0x9EBE0` 与 `cmd 0x1F` 处理 `0x89A26` 的下游行为。
