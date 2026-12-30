# Round 215：Task 9 `sel==3` 必要门的完整静态闭包与定向动态核验

基线：`Pinksert/Nikon-D300-QEMU` main @ `d62739e`（Round 214）。
方法：`emu/fr_dis.py` / `probe_r129.load_sites` 全镜像 233,072 条线性解码 + 基本块地址寄存器前向跟踪 + 纯底座（无 g4b 合成注入）定向 `reglog` / `stw`；**未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag/poke、不臆断外部模式源、不宣称自然打通**。

探针：`qemu-fr/tools/probe_r215_task9_stacd_sel3_closure.py` **12 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r215_task9_stacd_sel3_closure/r215_task9_stacd_sel3_closure.json`。

## 1. 选点与相对 R213 的增量

R213 定位 `0xAEBAA` 唯一引用 `0xAD7AC` 位于 RealOS Task 9 入口 `0xAD74E`（任务描述表 `0xFE100`），其 `sel=[0x458D9]>>5` 五路分派仅 `sel==3` 放行 `0xAEBAA`，与 `[0x3F4CA]∈[1,0x20]` 构成两道独立必要门，但 `[0x458D9].bits5..7` 的固件来源未闭合。本轮闭合第一道门：

1. `[0x458D9]` 全镜像写者与位操作精确闭包，证明 `sel` 只有一处固件写入口；
2. 全镜像 `sys_sta_tsk(9, stacd)` 穷举，定位唯一能武装 `sel==3` 的固件站点 `0x8A62E`（`stacd=0x302`）；
3. 上游函数 `0x8A5CC` 与描述符表引用 `0xE3CE4` 定位，纯底座定向动态验证该站点休眠。

## 2. 静态闭合（S0–S6）

### 2.1 `[0x458D9]` 全镜像闭包

地址寄存器前向跟踪覆盖 16 处 `ldi:20 #0x458D9`、13 处读、11 处位操作、3 处 `stb` 写：

| 类别 | PC | 精确语义（按 `insns-impl.c` 掩码口径） | 对 `bits5..7`（`sel`）的作用 |
|---|---|---|---|
| `stb` | `0xAD772` | `[0x458D9] = ([0x458D9]&0xFFFFFF1F) | (((r4>>8)&7)<<5)` | **唯一可改写 `sel`** |
| `stb` | `0xAD78A` | `[0x458D9] = ([0x458D9]&0xE3) | ((r4&7)<<2)` | 保留 `sel` |
| `stb` | `0xAD962` | `jmp:d 0xADE08` 延迟槽；`r1=(old&0xFC)|1`，`stb r0,r1` | 保留 `sel` |
| `bandl` | `0xAD862` / `0xAD92A` | `#0xC` 清 bits2..3 | 保留 `sel` |
| `btsth` | `0xAD7E2`/`0xADF72`/`0xAE708`/`0xAF67A`/`0xB1D46`/`0xB6624`/`0xB6A14`/`0xBAF1C` | `#0xE` 高半字节掩码 `0xE0` | **只读测试 `sel`** |
| `btstl` | `0xAF6FC` | `#0x3` 测 bits0..1 | 只读 |

无 `bor*`、`sth`、`st` 写 `[0x458D9]`。因此 `sel` 只能由 Task 9 入口 `0xAD74E` 中 `(r4>>8)&7` 写入，而该入口 r4 即 `sys_sta_tsk(9, stacd)` 的启动参数（R213 已由 `[SP]=0`、用户栈 `r15=0x46BA0` 复核）。

### 2.2 `sys_sta_tsk(9, stacd)` 穷举与真值表

全镜像 108 处 `sys_sta_tsk`（`svc -23`）的 r4(tid) 全为立即数、0 处计算 tid；其中恰 6 处 tid=9：

| PC | stacd | `sel=(stacd>>8)&7` | `_merge_458d9(0, stacd)` | `_sel_target(sel)` |
|---|---:|---:|---:|---|
| `0x81542` | `0x1` | 0 | `0x4` | `0xADE7E` |
| `0x819B8` | `0x101` | 1 | `0x24` | `0xADE7E` |
| `0x82044` | `0x1` | 0 | `0x4` | `0xADE7E` |
| **`0x8A62E`** | **`0x302`** | **3** | **`0x68`** | **`0xAEBAA`** |
| `0xAEFC6` | `0x10C` | 1 | `0x30` | `0xADE7E` |
| `0xDEC06` | `0x20B` | 2 | `0x4C` | `0xB7F6E` |

唯一武装 `sel==3` 的站点是 `0x8A62E ldi:20 #0x302, r5` + `svc -23`。

### 2.3 `0x8A62E` 上游与 `[0x3F4CA]` 复核

`0x8A62E` 位于函数 `0x8A5CC`（`st dr1; enter #8`）：以 `0x3F4C8` 为表基逐项 `ldub` 与 `#0x1F` 比较，经 `#0x3F` 门与 `svc -40`（`0x8A620`）后 `sta_tsk(9, 0x302)`，再 `svc -38`（`0x8A634`）。该函数 0 处代码引用，唯一原始 4B 字在命令描述符表 `0xE3CE4`（前一 word `0x45530001` 为 tag，handler=`0x8A5CC`）——分派器激活条件仍未证。

`[0x3F4CA]` 复核仍 10 处读、0 处固件写、0 处位操作；`0x8A5C0` 的 `ldi:20 #0x3F4CA, r12` 无解引用，不构成写入。第二道门仍 OPEN。

## 3. 定向动态实测（`probe_r215_task9_stacd_sel3_closure.py`：**12 PASS / 0 FAIL**）

底座与 R213 同口径：无 g4b 注入纯底座 + `D300_A_D582` + `D300_A_DMA208` + B `D300_B_TICK48` + A `D300_A_FRT_BE` + `D300_A_SER560`；40 s × 2 + 5 s 默认关对照，全部 `phase=spi` / `error=None`，40 s 两组自然触发 FRT_BE vec `0x3E`。

| 运行 | `0x8A62E` | `0xAD74E` | `0xAEBAA` | `[0x458D9] sel` | `[0x3F4CA]` |
|---|---:|---:|---:|---|---|
| `r215_sel`（40 s） | 0 | 1（r4=1） | 0 | 恒 0 | — |
| `r215_mode`（40 s） | 0 | — | — | — | 仅 `0x80518` 写 0，恒 0 |
| `r215_off`（5 s 全默认关） | 0 | 1（r4=1） | 0 | 恒 0 | — |

`[0x458D9]` 自然写值为 `{0,1,4,0x10,0x11}` 子集，与 R213 一致，无 `0x68`（`stacd=0x302` 的预测合并值）；`0x8A620 svc -40` 与 `0x8B03E` 模式消费者 40 s 全 0。

## 4. 结论、已排除假设与边界

1. **已闭合**：`sel==3` 的固件侧唯一武装链 `0xE3CE4 描述符 → 0x8A5CC → 0x8A62E sta_tsk(9,0x302) → 0xAD74E 写 [0x458D9]=0x68 → sel=3 → 0xAD7AC → 0xAEBAA`。排除「`[0x458D9].bits5..7` 由其它 `bor*`/直接写置位」与「其它 `sta_tsk(9,*)` 可武装 `sel==3`」两类假设。
2. **仍开放**：描述符表 `0xE3CE4` 的分派器激活条件、`[0x3F4CA]` 的真机写入源（第二道门）、以及 R214 的 `/install 0x8C50C→0x8EB48` 上游自然触发源。本轮纯底座 `0x8A62E` 0 命中，不伪造 `stacd`/模式字节冒充打通。
3. **下一动作**：追 `0xE3CE4` 描述符表的引用基址与分派循环入口，判定 `0x8A5CC` 的激活条件是否可由固件自然满足；再与 `[0x3F4CA]` 第二道门联立。
4. **边界**：未改 C/H/默认 env、未跑全量 `gate_all.sh`，P1 仍 OPEN。

## 5. 复现与产物

```bash
# 在 WSL/Linux 下（需 AF_UNIX 与 qemu-system-fr），于仓库根目录执行：
python3 -u qemu-fr/tools/probe_r215_task9_stacd_sel3_closure.py
```

工件：`results/analysis/artifacts/r215_task9_stacd_sel3_closure/r215_task9_stacd_sel3_closure.json`。
