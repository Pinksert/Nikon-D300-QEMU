# Round 218：`0xE3CE0` 命令描述符（"ES"/`0x8A5CC`）分派器激活条件与 `[0x3FE66]` 闭包

基线：`Pinksert/Nikon-D300-QEMU` main @ `c5036e8`（Round 217 后）。
方法：`emu/fr_dis.py` 全镜像静态地址寄存器闭包 + 纯底座（无 g4b 注入）定向 reglog；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/parser 输入，不宣称自然打通**。

## 1. 选点与结论

R215 已把 Task 9 `sel==3` 第一道门的固件侧唯一武装链闭合到 `0xE3CE4→0x8A5CC→0x8A62E sta_tsk(9,0x302)→0xAD74E`，并留下“`0xE3CE4` 分派器激活条件与 `[0x3F4CA]` 第二道门”两个开放点（R215/R216/R217）。本轮追 `0xE3CE4` 的唯一引用基址与分派循环入口，结论：

1. `0xE3CE4` 是 12B 表项 `0xE3CE0` 的 `+4` handler 字段；表基址 `0xE3C5C` 共 **53 项**（idx 0..52，末项 `0xE3ECC`，`0xE3ED8` 为零终止），idx 11 即 tag `0x4553`（ASCII "ES"）/flags 1/`0x8A5CC`。
2. Task2 入口 `0x89632` 经两道门选择 reader1 `0x898AA`：`[0x3F5D2].bit0==0` 且 `[0x3FE6A].bits1|2==0`；reader1 以 12B 步长查表并 `call [entry+4]`，即进入 `0x8A5CC` 必须先让索引字节 `[0x3FE66]==11`。
3. `[0x3FE66]` 全镜像只有 1 处内存读（`0x898B0`）与 2 处 `stb` 写（`0x89AAA`/`0x89C6E`）；两处写者都紧跟 `call 0x89AD2`（按双字节 tag 扫描 53 项表）+`extuh r4`，即索引只能由协议解析器查表返回 "ES" 得到。两个解析器 `0x89A26`/`0x89BEA` 中，后者由 Task2 前置函数 `0x8982C` 引用，前者唯一引用在 `0xAD18E`。
4. Task2 本身需先由 `sys_sta_tsk(2,0)` 创建：全镜像恰 4 处（`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`），后两处位于解析器的 "SS" 分支；纯底座 40 s × 5 下 Task2 入口/4 处创建点/两解析器/两写者/`0x8A5CC` 全部 **0 命中**，与 R215 `0x8A62E` 0 命中一致 → 当前阻塞不在 `0x8A5CC` 内部，而在 Task2 启动或协议帧上游。
5. **两项静态勘误**：
   - R44 旧口径“`0xE3C5C` 51 项”漏计 idx 51/52（应为 53 项）；这不改变 idx 11 的结论。
   - R210/R213 “`[0x3F4CA]` 全镜像 0 处固件写入 / 纯外部模式字节”只对直接 `ldi #0x3F4CA` 地址闭包成立；handler `0x8A5CC` 经 `r4=0x3F4C8, r13=2` 在 `0x8A646 stb` 于 `0x40..0x5F` 分支写入 `[0x3F4CA]=5`，是真实固件写者（另有开机 `0x80518` 字清零覆盖该字节，见 R215）。
6. **精确门范围交集**：`0x8A5CC` 按有符号三档比较读 `[0x3F4CA]`（`0x8A5DC`/`0x8A60E`/`0x8A63A` 等），仅 `0x20 <= mode <= 0x3F` 走 `0x8A624..0x8A62E` 调 `sta_tsk(9,0x302)`；而下游 R210 `0xAEBAA` 的 32 项表有效索引要求 `idx=(0x20-mode)&0xFF < 0x20`（`1 <= mode <= 0x20`）。256 个 mode 值交集只有 **`mode==0x20`**（此时下游 idx=0）。这比 R215/R213 的“两个独立门”更窄：mode 非 0x20 时，即使未来改了 `sel` 或进入 `0xAEBAA`，两段代码也无法同时成立。

## 2. 静态闭合（S0–S11，全部 PASS）

- **S0**：A 镜像线性解码 `233072` 条（与 R129/R203/R211/R213/R215 同口径）。
- **S1 表结构与 idx 11**：`0xE3C5C + i*12`：

| idx | 起始 | word0 | 含义 | handler | extra |
|---:|---|---|---|---|---|
| 0 | `0xE3C5C` | `0x41520004` | "AR"/flags 4 | `0x89E6E` | `0x10000` |
| 11 | `0xE3CE0` | `0x45530001` | "ES"/flags 1 | `0x8A5CC`（槽 `0xE3CE4`） | 0 |
| 52 | `0xE3ECC` | `0x99010000` | flags 0 | `0x8B1B8` | `0x10000` |

`0xE3ED8` word0=0 为终止；R215 的 `0xE3CE4` 是 idx11 项的 handler 字段，而非独立表项。

- **S2 表基址引用**：全镜像仅 `0x898B6 ldi:20 #0xE3C5C`（reader1 派发）与 `0x89AD8 ldi:20 #0xE3C5C`（reader2 查表），无第三读者。
- **S3 reader1**：`0x898AA ldub [0x3FE66]` → `0x898B2 ×0xC` → `+0xE3C5C` → `0x898C0 lduh`（取 tag/flags）→ `0x898C4 ld`（取 handler）→ `0x898C6 call r0`；无显式范围检查。
- **S4 `[0x3FE66]` 闭合**：3 处 `ldi:20`（`0x898AA`/`0x89AA6`/`0x89C6A`）、1 处内存读 `0x898B0 ldub`、2 处 `stb` 写 `0x89AAA`/`0x89C6E`、0 处位操作；无第二读者或隐式写者。
- **S5 写者来源**：reader2 `0x89AD2` 全镜像仅 2 处代码调用 `0x89AA2`（解析器1 `0x89A26`）与 `0x89C66`（解析器2 `0x89BEA`），均紧接 `extuh r4` 后把 r4 低字节 `stb` 到 `[0x3FE66]`；索引只能来自 tag 查表返回。
- **S6 Task2 入口门**：`0x89646 btstl #1,[0x3F5D2]`→`bne 0x8965A`（跳过 reader1/reader2）；`0x8964A btstl #2,[0x3FE6A]`→`bne 0x89656`；`0x8964E btstl #4,[0x3FE6A]`→`bne 0x89656`；否则 `0x89652 call 0x898AA`；`0x89656 call 0x898CC`。纯函数 6 组向量：仅 `(5d2=0, 6a=0)` 走 reader1；`5d2.bit0=1` 两组走 skip；`6a` bit1/bit2 三组走 reader2（非恒真）。
- **S7 引用与创建点**：Task2 入口 `0x89632` 0 代码/立即数引用（只出现在任务表）；解析器1 `0x89A26` 唯一引用 `0xAD18E ldi:20`；解析器2 `0x89BEA` 唯一引用 `0x89850 ldi:20`（位于 Task2 前置函数 `0x8982C`）；`sys_sta_tsk(2,0)` 恰 4 处 `0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`，`stacd` 全 0。
- **S8 Task2 记录**：`0xFE028` word2=`0x00020004`（tid2/prio4）、入口字 `0xFE03C`=`0x89632`、栈块 `0xFE040`=`0x46404`。
- **S9 handler `[0x3F4CA]` 语义**：`0x8A5CC` 以 `r4=0x3F4C8,r13=2` 读 `[0x3F4CA]`；三档比较：`0x8A5E0 cmp`≤`0x1F`→`0x8A5E4`（`sta_tsk(10,4)` 路径）、`0x8A612 cmp`≤`0x3F`→`0x8A616..0x8A62E`（`sta_tsk(9,0x302)`）、`>0x3F`→`0x8A638`（含 `0x8A640` 判 `>0x5F`）；`0x8A646 stb`（`r4=0x3F4C8,r13=2,r0=5`）在 `0x40..0x5F` 分支写 `[0x3F4CA]=5`。纯函数路由测试：`0x00/0x1F→task10_4`、`0x20/0x3F→task9_302`、`0x40/0x5F/0x60/0xFF→other`。
- **S10 mode 交集**：`_mode_joint(mode)` 遍历 0..255 仅 `[0x20]` 为真；`_downstream_idx_valid(0x20)=true`，`0x00`/`0x21` 为 false。
- **S11 直接/派生地址区别**：直接 `ldi:20 #0x3F4CA` 引用仍无 `st*`/位操作，但 `0x8A646` 经 `0x3F4C8+2` 写入；因此按地址字面量闭包会漏记该写者，而 R213 列出的 6 处直接消费者语义不受影响。

## 3. 纯底座动态核验（`probe_r218_e3ce0_dispatcher_activation.py`：17 PASS / 0 FAIL）

底座：无 g4b 注入 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + `D300_A_FRT_BE` + `D300_A_SER560`（与 R215/R217 一致）；40 s × 5 + 5 s 默认关。全部 `phase=spi` / `error=None`，五组 40 s 均触发 `FR-A-FRTBE: vec 0x3e #1 cnt=0x0271 cmp=0x0271`。

| 运行 | 观测 PC | 命中 |
|---|---|---:|
| `r218_task2`（377 B） | `0x89632` / `0x89652` / `0x89656` | 0 / 0 / 0 |
| `r218_parser`（329 B） | `0x89A26` / `0x89BEA` / `0x89AD2` | 0 / 0 / 0 |
| `r218_writer`（395 B） | `0x89AAA` / `0x89C6E` / `0x8A5CC` | 0 / 0 / 0 |
| `r218_create`（395 B） | `0x819D2` / `0x880FA` / `0x89A5C` | 0 / 0 / 0 |
| `r218_ese`（329 B） | `0x89BD4` / `0x8A646` / `0x8A62E` | 0 / 0 / 0 |
| `r218_off`（5 s 默认关，73 B） | `0x89632` / `0x89A5C` / `0x8A5CC` | 0 / 0 / 0 |

## 4. 结论与边界

1. `0xE3CE4` 的激活链已闭合到静态：表 `0xE3C5C` 53 项 →（需 `[0x3FE66]==11`）reader1 `0x898AA` → `0xE3CE0` handler `0x8A5CC`；进入 reader1 还受 Task2 入口 `0x89646..0x89652` 两道门（`[0x3F5D2].bit0==0`、`[0x3FE6A].bits1|2==0`）约束；Task2 需先由 4 处 `sta_tsk(2,0)` 创建，其中两处位于协议解析器 "SS" 分支。
2. 纯底座 40 s × 5 下 Task2/解析器/索引写者/handler 全 0 命中，且 4 处创建点全 0，故当前阻塞在 Task2 启动/协议输入上游，而非 `0x8A5CC` 内部；与 R215 `0x8A62E` 0 命中、R213 Task 9 仅一次 `r4=1` 自然入口一致。
3. 两项勘误已写入探针：表项数 53（非 51）；`[0x3F4CA]` 存在派生固件写者 `0x8A646`（写 5），“纯外部模式字节”表述需收窄为“无直接 `ldi #0x3F4CA` 写者，存在 `0x3F4C8+2` 派生写者”。
4. **下一步**：定位 4 处 `sta_tsk(2,0)`（特别是 `0x819D2`/`0x880FA` 所属 Task1 链）与两协议解析器 "SS"/双字节 tag 帧的自然输入源；在拿到真机协议帧或上游调用证据前不伪造 parser 输入、不写 `[0x3FE66]`、不强行置 `[0x3F4CA]`，P1 仍 OPEN。
5. 纯只读取证、底座无 g4b 注入、未跑全量 `gate_all.sh`。

## 5. 复现

```bash
python3 -u qemu-fr/tools/probe_r218_e3ce0_dispatcher_activation.py
```

工件：`results/analysis/artifacts/r218_e3ce0_dispatcher_activation/r218_e3ce0_dispatcher_activation.json`。
