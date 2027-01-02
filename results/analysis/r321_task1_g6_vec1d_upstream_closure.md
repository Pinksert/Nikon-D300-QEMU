# Round 321：Task 1 G6 上游 `0xAE08A` / `[0x3F050]` / `[0x44C90]` 状态机闭合与 R219 `btsth` 勘误（纯只读）

- 日期：2027-01-02
- 主线：`KNOWN_ISSUES.md` §一.1 `[OPEN]`（A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）
- 探针：[`probe_r321_task1_g6_vec1d_upstream_closure.py`](../../qemu-fr/tools/probe_r321_task1_g6_vec1d_upstream_closure.py)（7 PASS）
- 产物：[`r321_task1_g6_vec1d_upstream_closure.json`](artifacts/r321_task1_g6_vec1d_upstream_closure/r321_task1_g6_vec1d_upstream_closure.json)
- 依据：`data/A3000111.bin`（`A_BASE=0x80000`）、`qemu-fr/target/fr/insns-impl.c`、既有 R154/R163/R164/R198/R208/R219 成果
- 性质：纯只读，零 C/H 改动、零新增 env、零 flag/RAM/IRQ/帧注入（g4b 仅为既有默认关诊断对照）

## 1. 结论摘要

1. **勘误 R219**：FR80 `btsth #u4,Ri` 经 `fr_bit_test()` 先取 `addr=cpu_r[Ri]`
   再 `fr_do_ld_to(t,1,addr)` 读内存单字节，最后 `t &= (u4<<4)&0xFF` 测试内存位。
   因此 `0x8062A btsth #0x8,r10`（`r10=0x3F404`）测的是 `u8[0x3F404]&0x80`，
   不是指针值 `0x3F404&0x80`；R219 的“死分支”结论不成立，
   `0x8062E → 0xAF64C → 0xAF668 bandh #7 → 0xAF6B6 int #0x40`
   （`set_flg(1,0x4000)` 唤醒 Task 1 G6）是有效路径。
2. **上游状态机**：`0xAE08A` 第 1 步（`[0x44C90]>>4==2`）调用 `0xAF4A6`
   把 `[0x44C90]` 高半字节写成 `3`（`0xAF4C6`），并以 `r0=0xAE08A` 为实参
   `0xAE100 st r9,r0` 写 `[0x3F050]` 登记自身；下一次 vec `0x1D` 的 ISR
   `0x80C24` 读 `[0x3F050]` 非 0 即间接 `call r0` 进入 `0xAE08A` 第 2 步，
   经 `0xAE104`（高半字节==3）→ `0xAE13A` 置 `[0x3F404].bit7`。
3. **本轮动态发现（双截断）**：
   - **截断①：`[0x3F050]` 登记被清零。** 真实运行中 `0xAE100` 写 `[0x3F050]`
     的 watch 事件全部为 `old=0 → new=0`（g4b 对照 44 次；clean 0 次），
     说明 `0xAE0F6 ldi #0xAE08A,r0` 之后 `0xAE0FE call 0xAF4A6` 返回时 `r0`
     已不是 `0xAE08A`（caller-saved），槽位从未登记 `0xAE08A`；
     `0x80C24` 读槽为 0 走 `0x80C44 call 0x81336` 回落。
   - **截断②：`[0x44C90]` 高半字节在下次进入前被重置。** 即使经 g4b 诊断注入
     使 `0xAE08A` 被调用 44 次，`0xAF4C6` 写入的高半字节 `3` 在下次进入前被
     `0xAF3F8`（置 7，且 `0xAF3FE` 清 `[0x3F404].bit7`）→ `0xAE4E0`（置 1）
     → `0xAF44E`（置 2）覆盖回 `2`；`0xAE104` 仍 0 次，`[0x3F404].bit7`
     从未置位，`0xAF6B6` 0 次。
   - 纯底座（仅 `D300_A_D582=1` + DMA208 + B tick48）下 `0xAE08A/0xAE104`
     均 0 次、`[0x3F050]` 仅开机 `0x80518` 写 0 一次、`[0x44C90]` 无高半字节 3、
     `[0x3F404]` 仅 bit2/bit6 无 bit7；正控 `0x81758=4` 证明 reglog 正常。
4. **边界**：本轮闭合的是“为什么纯底座 Task 1 G6 上游不执行”的静态与动态证据，
   R219 勘误已订正；仍未观测到 `[0x3F404].bit7` 自然置位或 G6 自然唤醒，
   **不宣称自然握手 ISR 或 A↔B 打通**，P1 §一.1 仍 `[OPEN]`。

## 2. 静态链（S1–S4）

### 2.1 指令语义与 R219 勘误（S1）

`qemu-fr/target/fr/insns-impl.c:764-773`：

```
tcg_gen_mov_i32(addr, cpu_r[ri]);   /* 取 Ri 为内存地址 */
fr_do_ld_to(t, 1, addr);            /* 读 u8[Ri] */
tcg_gen_andi_i32(t, t, mask);       /* 测内存位 */
gen_helper_fr_op_btst(tcg_env, t);
```

`trans_btsth`：`mask = (a->u4 << 4) & 0xFF`，故 `btsth #0x8,r10` 掩码 `0x80`。

| 地址 | 指令/语义 |
| --- | --- |
| `0x8062A` | `btsth #0x8, r10`（`r10=0x3F404`，测 `u8[0x3F404] & 0x80`） |
| `0x8062C` | `beq cc=2, *6` → `0x80634`（bit7=0 跳过） |
| `0x8062E` | `ldi:20 #0xAF64C,r12; call r12` |
| `0xAF64E..0xAF666` | 读 `[0x45900]` 减 1 写回；非 0 `bne → 0xAF6C2` 跳过清除/设置 |
| `0xAF668..0xAF66C` | `ldi:20 #0x3F404,r0; bandh #0x7,r0` 清 `[0x3F404].bit7` |
| `0xAF674` | `call 0xAF3E4`（置 `[0x44C90]` 高半字节 7 并清 `[0x3F404].bit7`） |
| `0xAF67A..0xAF6B8` | `[0x458D9]` bit5–7 分支；`0xAF6AC ldi #0x4000,r5`、`0xAF6B2 ldi #1,r4`、`0xAF6B6 int #0x40`（`set_flg(1,0x4000)`）；`0xAF6BA` 另有 `call 0xADE10` 路径 |
| `0xAE152..0xAE156` | `ldi:20 #0x3F404,r0; borh #0x8,r0`：全镜像唯一直接置 `[0x3F404].bit7` 点 |
| `0xAF2E6`、`0xAF3FE`、`0xAF66C` | `bandh #0x7` 清 `[0x3F404].bit7` |

### 2.2 `0xAE08A` 状态机与 `0xAF4A6`（S2）

```
0xAE08C ldi #0x3F050,r9       ; 登记槽指针
0xAE094 ldi #0x44C90,r8       ; 状态字节指针
0xAE0A6 ldub r8,r0; 0xAE0AC lsr #4,r0; 0xAE0AE cmp #2,r0
0xAE0B0 bne -> 0xAE104        ; 高半字节==2 走状态 2，否则去判 ==3
  ... 状态 2 条件通过后:
0xAE0F6 ldi #0xAE08A,r0       ; 意图把自身地址作为登记值
0xAE0FA ldi #0xAF4A6,r12
0xAE0FE call r12              ; ← 被调方返回后 r0 被改写（动态证明为 0）
0xAE100 st r9,r0              ; [0x3F050] = r0（实测 new 恒 0）
0xAE102 bra -> 0xAE134 ret
```

`0xAF4A6`（全镜像唯一立即数引用点为 `0xAE0FA`）：

```
0xAF4A6 stm1 {r12..r15}
0xAF4A8 ldi #0x44C90,r10
0xAF4B6 borl #1,r0            ; 置 [0x44C90+2].bit0
0xAF4B8 ldub r10,r0; 0xAF4BA and #0xFFFFFF0F
0xAF4C2 ldi #0x30,r1; 0xAF4C4 or r1,r0; 0xAF4C6 stb r10,r0
                              ; [0x44C90] 高半字节 = 3
0xAF4C8 mov r10,r0; 0xAF4CA add #2,r0
0xAF4CC borh #8,r0            ; 置 [0x44C92].bit7（R198 已观测）
0xAF4CE ldi #0x458F0,r0; 0xAF4D2 borl #1,r0
```

### 2.3 `0xAE104 → 0xAE13A` 与高半字节重置环（S3）

```
0xAE104 ldub r8,r0; 0xAE106 lsr #4,r0; 0xAE108 cmp #3,r0
0xAE10A bne -> 0xAE134        ; 仅高半字节==3 才继续
0xAE10C..0xAE11A              ; [0x44C90] 高半字节=4（|0x40）
0xAE11C ldi #0,r0; 0xAE11E st r9,r0  ; [0x3F050]=0
0xAE120 ldi #0x3F407,r0; 0xAE124 bandh #7,r0
0xAE126 call 0xAE13A
  0xAE13A ldi #0x44C90,r4; ... 0xAE148 ldi #0x60,r1; 0xAE14C stb r4,r0
                              ; 高半字节=6
  0xAE14E add #2,r4; 0xAE150 borh #4,r4   ; 置 [0x44C92].bit6
  0xAE152 ldi #0x3F404,r0; 0xAE156 borh #8,r0  ; 置 [0x3F404].bit7
0xAE128..0xAE132              ; int #0x40（r5=0x800,r4=0xA）
```

重置链：

| 写点 | 值 | 附带 |
| --- | --- | --- |
| `0xAF3F4/0xAF3F8` | `[0x44C90]` 高半字节 ← 7（`ldi #0x70,r2; or; stb`） | `0xAF3FE bandh #7` 清 `[0x3F404].bit7` |
| `0xAE4DC/0xAE4E0` | 高半字节 ← 1（`ldi #0x10,r1; or; stb r10,r0`） | `r10=0x44C90` |
| `0xAF44A/0xAF44E` | 高半字节 ← 2（`ldi #0x20,r1; or; stb r6,r0`） | `r6=0x44C90`；`0xAF45C` 置 `[0x3F407].bit7` |

ISR `0x80C24`（vec `0x1D`，TBR `0xFFC00` → 表项 `0xFFF88`）：
`0x80C2E ldi #0x3F050,r4; 0x80C32 bandl #0xE` 清 `[0x585].bit0`；
`0x80C38 ld r4,r0; 0x80C3A cmp #0,r0; 0x80C3C beq → 0x80C44`；
非 0 则 `0x80C3E ld r4,r0; 0x80C40 call r0`；为 0 则
`0x80C44 call 0x81336` 回落。

### 2.4 纯函数/反事实（S4）

- `_state_path(0x20)=state2_af4a6`，`_state_path(0x30)=state3_ae104`，
  `_state_path(0x70)=other_return`，`_state_path(0x10)=other_return`。
- `_apply_high` 写链：`0x20 → 0x30(AF4C6) → 0x70(AF3F8) → 0x10(AE4E0)
  → 0x20(AF44E)`，正好把 `3` 覆盖回 `2`。
- `_btsth_mem(byte,0x80)`：`byte=0x80 → True`；旧 R219 误用的低字节
  `0x04 → False`；`0x40 → False`，非恒真。

## 3. 动态真实双机桥对照（D1/D2/CF）

SpiDuplexBridge 两路 90 s 并行，A 侧 `D300_A_D582=1` + `D300_A_DMA208=1` +
`DMA208_DELAY_US=20000`，B 侧 `D300_B_TICK48=1`；watch 4 字节
`0x3F050/0x3F404/0x44C90/0x44C92`；每路 3 PC（clean：`0xAE08A/0xAE104/0x81758`；
g4b：`0xAE08A/0xAE104/0xAF6B6`）。

| 指标 | clean（纯底座） | g4b（既有默认关诊断注入） |
| --- | --- | --- |
| `phase / error` | `spi / None` | `spi / None` |
| `b_count` | 519 | 694 |
| PC `0xAE08A` / `0xAE104` / 第三 PC | `0 / 0 / 0x81758=4` | `44 / 0 / 0xAF6B6=0` |
| `[0x3F050]` 写 | 1 次（`0x80518` 开机 0，new 恒 0） | 88 次（`0xAE100`×44、`0xAF612`×43、`0x80518`×1；new 恒 0） |
| `[0x3F404]` 值集 | old/new `{0x00,0x02}`，无 bit6/bit7 | old/new `{0x00,0x02,0x40}`；bit6 44 次 `@0xAE0EE`、清除 `@0xAF74E`；**bit7 0 次** |
| `[0x44C90]` 值集 | old/new `{0x00,0x10,0x20,0x70}`；`0xAF3F8`×43、`0xAE4E0`×43、`0xAF44E`×44；**无 0x30** | old/new `{0x00,0x10,0x20,0x30,0x70}`；`0xAF4C6`×44、`0xAF3F8`×87、`0xAE4E0`×43、`0xAF44E`×44 |
| `[0x44C92]` 写 | 183 次（含 `0xAF43E`×44、`0xAE55C`×43 等；无 `0xAF4B6/0xAF4CC/0xAF5F6`） | 358 次（含 `0xAF43E/0xAF48A/0xAF4B6/0xAF4CC`×44、`0xAF5F6`×43 等） |
| 半字节完整环（3→7→1→2） | 0 次 | 43 次（实际值变化序列 `AF4C6→AF3F8→AE4E0→AF44E`） |

要点：

- **clean 正控**：`0x81758` 命中 4 次，证明 reglog 配置在当前日志中生效；
  同一运行 `0xAE08A/0xAE104` 仍为 0，排除“reglog 没配好”的假阴性。
- **clean `[0x44C90]` 自带 2→7→1→2 小环**：`0xAF3F8` 43 次、`0xAE4E0` 43 次、
  `0xAF44E` 44 次，但从不出现 `0x30`，所以 `0xAE104` 永远不会命中。
- **g4b 下 `0xAE100` 写 `[0x3F050]` 44 次均 `00→00`**，且 `0xAF4CC` 44 次
  （watch `[0x44C92]` 的 `0xAF4CC` 计数），与 R198 的 `0xAF4CC` 高频一致，
  但本轮的 `0xAE104` 仍 0、`0xAF6B6` 0、`[0x3F404]` 无 bit7。
- `0xAE08A` reglog 样本显示入口 `r8=0x44C90,r9=0x3F050`
  （十进制 `258276/289664`），`r4=258272`（0x3F0E0），与静态一致。

## 4. 反事实与边界

- 旧 R219 谓词 `0x3F404 & 0x80` 为 `False`，而内存谓词
  `u8[0x3F404]=0x80 & 0x80` 为 `True`；`btsth` 语义订正后 `0x8062A` 分支
  在 `[0x3F404].bit7=1` 时必然进入 `0x8062E → 0xAF64C`。
- 若 `0xAE08A` 在 `[0x44C90]` 高半字节为 3 时进入，`0xAE104` 会命中并沿
  `0xAE13A` 置 `[0x3F404].bit7`；但动态两路均无一进入 `0xAE104`：
  clean 从未调用 `0xAE08A`，g4b 每次在下次进入前被重置回 2，并且
  `0xAE100` 写槽新值恒 0，vec `0x1D` ISR 始终读 0。
- **未观测到的自然事件**：`[0x3F404].bit7` 置位（`0xAE156`）、`0xAF6B6`
  `set_flg(1,0x4000)`、Task 1 G6 `0x8195E` 唤醒；`0xAF64C` 的 `[0x45900]`
  递减门未在本轮 PC 采样范围（静态说明其存在，`0xAF74E` 的 bit6 清除是
  `0xAF734` 路径而非 `0xAF64C` 清 bit7）。
- 本轮未修改 C/H、未新增默认开关、未运行全量 `gate_all.sh`；g4b 为既有
  默认关诊断配置，仅作对照，不代表自然启动。

## 5. 复现

```bash
python3 -u qemu-fr/tools/probe_r321_task1_g6_vec1d_upstream_closure.py
```

探针内包含：全镜像静态行匹配（S1–S3）、纯函数/反事实（S4）、真实双机桥
clean/g4b 并行 90 s（D1/D2/CF）。运行结束输出 `RESULT 7 PASS / 0 FAIL`，
并写回本目录 artifact JSON。
