# Round 134（2026-12-29，P1 §1）`[0x3FDF6]` 流缓冲唯一间接写者 `0x08E83C` 与 `[0x3F7C9].bit7` 自然门控闭环

## 摘要

承接 Round 133 遗留「`[0x3FDF6]` 源块 / `[0x3F7B5].bit3` 上游自然写者」：Round 133 仅看到
`0x3FDF6` 在自然窗口只有 BSS 清零，未解释其静态写者与未触发原因。本轮以全镜像立即数/指针变量
普查 + 唯一写者循环语义 + 真实双机只读 `fr-cpu.stw-*`/`reglog` 闭环：

1. 全镜像立即数等于 `0x3FDF6` 恰 **6** 处（全 `ldi:20`：`0x08E1AC`/`0x08E56A`/`0x08E5A2`/
   `0x08E5D8`/`0x0996F6`/`0x099776`）；指向该缓冲的指针变量 `[0x3FF94]` 全镜像仅 **2** 处引用：
   `0x08E1B0 ldi #0x3FF94,r12` + `0x08E1B4 st r12,r0` 初始化（r0=`0x3FDF6`），以及
   `0x08E83C ldi #0x3FF94,r6`。故写者只能是经 `[0x3FF94]` 的 **间接写**。
2. `0x08E16E`（由 `0x08E134` 状态帧入口调用）初始化流上下文：`0x08E1AA` 写
   `[0x3FF90]=0x3FD60`、`0x08E1AC..0x08E1B4` 写 `[0x3FF94]=0x3FDF6`、`0x08E1B6 mov r9,r0 + add #1`
   + `0x08E1BA` 写 `[0x3FF8C]=0x3FD21`。
3. 唯一间接写者 `0x08E83C`：循环 `0x08E862..0x08E87A` 每轮读 `[0x3FF94]` 旧指针、`0x08E866`
   加 1 后 `0x08E868` 写回、`0x08E86C` 从源指针 `r4` 取字节、`0x08E870 stb` 写入旧指针；
   循环次数 = `[0x3F7C8] - 1`。调用点 `0x08E60A`：
   `0x08E698 ldi #0x3F7C8,r8` + `0x08E69C ld r10,r6`（`[0x3FF90]=0x3FD60`）+
   `0x08E69E ldub r8,r0`（count）+ `0x08E6A2 sub r0,r6`（源 = `0x3FD60 - count`）+
   `0x08E6A4 st r10,r6` + `0x08E6AA call:d -> 0x08E83C`（延迟槽 `0x08E6AC ld r10,r4`）。
4. `0x3FDF6` 无运行期写者不是缺静态写者，而是同函数 `0x08E60A` 的门控自然关闭：
   `0x08E642 ldi:20 #6,r0`（4B）+ `0x08E646 btstl #4,r0`（读地址 `0x6` 的字节，掩码 `0x04`）+
   `0x08E648 beq -> 0x08E692`。QEMU 当前地址 `0x6` 读回 0（bit2=0）→ 分支到 `0x08E692`
   `borh #8,r9` 置 `[0x3F7C9]` bit7=`0x80` → `0x08E694 btsth #8,r9`（掩码 `0x80`）+
   `0x08E696 bne -> 0x08E6AE` 跳过拷贝块 `0x08E698..0x08E6AC`。
   完整路径 `0x08E64A..0x08E688` 只当 `mem[0x6]&4 != 0` 且 syscall 返回 `r4==0`
   （`0x08E68A cmp #0,r4` + `0x08E68C beq -> 0x08E694`）时才不置 bit7；否则 `0x08E68E` 置 bit7
   仍跳过。
5. 即使门放开，源地址 `0x3FD60 - count` 在 `count∈{0xA,0xC,0xE}` 时为
   `0x3FD56/0x3FD54/0x3FD52`，全落在源区 `0x3FD50..0x3FD5F` 内；真实双机方案 B 46 s
   `stw 0x3FD50 len16` 仅 BSS `0x080518`（4 条）+ `0x08E19C` 清零循环（32 条）且皆 `old=0/new=0`，
   无任何非零写者，故拷贝结果仍全 0。
6. 动态（真实双机，只读既有默认关 `fr-cpu.stw-*`/`reglog`，不注入事件）：
   - 方案 B 46 s `stw 0x3F7C6 len4` + `reglog 0x08E134`：`0x08E134` 恰 2 次（`r4=2`/`r4=5`）；
     `0x08E1DC` 置 `[0x3F7C8]=0xE`、`0x08E1E2` 置 `[0x3F7C6]=0xD`；`0x08E692` 置
     `[0x3F7C9]=0x80`、`0x08E6BA` 保持 `0x80`；二次 `0x08E218/0x08E21E` 改为 `0xC/0xB`，
     再次 `0x08E692/0x08E6BA` 保持 `0x80`，窗口内无清除写。
   - 方案 B 46 s `stw 0x3FF8C len16` + `reglog 0x08E648`：`0x08E1AA/0x08E1B4/0x08E1BA`
     写 `0x3FD60/0x3FDF6/0x3FD21`；status2 游标 `0x08E458/466/474` 走到 `0x3FD24` 后
     `0x08E258` 复位 `0x3FD20`，status5 `0x08E2D2/0x08E414` 到 `0x3FD23` 后 `0x08E258` 复位；
     `0x08E648` 两次 `r0=6`、`r9=0x3F7C9`、PS.Z（bit2）=1，证明确走 `0x08E692`。
   - 方案 B 46 s `stw 0x3FDF6 len12` + `reglog 0x08E83C`：仅 BSS `0x080518` 4B 覆盖写 `0→0`，
     `0x08E83C` **0 次**命中 → 流缓冲无运行期写者。

## 探针与产物

- 探针：`qemu-fr/tools/probe_r134_3fdf6_stream_source.py`
- 结果：**14 PASS / 0 FAIL**（静态/纯函数 9 + 动态 4 + 动态汇总纯函数 1）
- 产物：`results/analysis/artifacts/r134_3fdf6_stream_source/r134_3fdf6_stream_source.json`
- 类型：纯取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件）；
  沿用默认关只读 `fr-cpu.stw-*`/`reglog`，不引入新的外部开源项目。

## 静态与纯函数检查

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S0 | A 镜像线性解码 233072 条 | PASS |
| S1 | 立即数 `0x3FDF6` 恰 6 处全 `ldi:20`；`[0x3FF94]` 恰 2 处引用（`0x08E1B0` 初始化 / `0x08E83C` 消费） | PASS |
| S2 | `0x08E16E` 初始化：`0x08E1AA` `[0x3FF90]=0x3FD60`、`0x08E1B4` `[0x3FF94]=0x3FDF6`、`0x08E1B6 mov r9,r0 + add #1` + `0x08E1BA` `[0x3FF8C]=0x3FD21` | PASS |
| S3 | 唯一写者 `0x08E83C` 循环 `0x08E858..0x08E87A`：`0x08E862 ld r6,r1`/`0x08E864 ld r6,r0`/`0x08E868 st r6,r1` 推进 `[0x3FF94]`，`0x08E86C ldub` 取自增源 `r4`，`0x08E870 stb r0,r1` 写旧指针；次数=`count-1` | PASS |
| S4 | 调用点 `0x08E60A`：`0x08E698 ldi #0x3F7C8,r8` + `0x08E6A2 sub` 得 `源=0x3FD60-count`，`0x08E6AA call:d -> 0x08E83C`（延迟槽 `0x08E6AC ld r10,r4`） | PASS |
| S5 | 门控 `0x08E642 ldi:20 #6,r0`（4B）+ `0x08E646 btstl #4,[0x6]`（掩码 0x04）+ `0x08E648 beq->0x08E692`（`borh #8` 置 0x80）+ `0x08E694 btsth #8` + `0x08E696 bne->0x08E6AE`；仅 `r4==0` 经 `0x08E68C beq->0x08E694` 不置 bit7 | PASS |
| S6 | 纯函数 `gate_route(mem6,ret)` 256×2：bit2=0 两类 ret 均 `skip_692`(256)、bit2=1/ret=0 `copy_698`(128)、bit2=1/ret!=0 `skip_68e`(128)；反事实 `mem6=4/ret=0` 放行 | PASS |
| S7 | 纯函数 `source=0x3FD60-count`：`count 0xE/0xC/0xA -> 0x3FD52/0x3FD54/0x3FD56` 全在源区 `0x3FD50..0x3FD5F`；`copies=count-1 -> 13/11/9` | PASS |
| S8 | 纯函数 `status_frame(2)=(0xE,0xD,3)`、`(5)=(0xC,0xB,2)`，其余状态无帧参数（启动初始化 `0xA` 不在分支表） | PASS |

## 动态检查（真实双机，只读 `fr-cpu.stw-*`/`reglog`）

| 用例 | 条件 | 观测 | 结果 |
| --- | --- | --- | --- |
| D1 | 方案 B，46 s，`stw 0x3F7C6 len4` + `reglog 0x08E134` | `0x08E134` 恰 2 次 `r4=2/5`；非 BSS 8 写：`0x08E1DC` `0x3F7C8` 00→0E、`0x08E1E2` `0x3F7C6` 00→0D、`0x08E692` `0x3F7C9` 00→80、`0x08E6BA` 80→80；二次 `0x08E218` 0E→0C、`0x08E21E` 0D→0B、`0x08E692` 80→80、`0x08E6BA` 80→80 | PASS |
| D2 | 方案 B，46 s，`stw 0x3FF8C len16` + `reglog 0x08E648` | `0x08E1AA/0x08E1B4/0x08E1BA` 写 `0x3FD60/0x3FDF6/0x3FD21`；status2 游标 `0x3FD21→22→23→24` 后 `0x08E258` 复位 `0x3FD20`，status5 `0x3FD21→22→23` 后复位；`0x08E648` 2 次 `r0=6`/`r9=0x3F7C9`/PS.Z=1 | PASS |
| D3 | 方案 B，46 s，`stw 0x3FD50 len16` | 仅 `0x080518` BSS 4B 4 条 + `0x08E19C` 1B 32 条（两次 `0x08E16E` 各清零 16B），全部 `0→0`，无非零写者 | PASS |
| D4 | 方案 B，46 s，`stw 0x3FDF6 len12` + `reglog 0x08E83C` | 仅 `0x080518` BSS 4B 0→0，无任何非 BSS/非零写者；`0x08E83C` 0 次命中 | PASS |

动态汇总纯函数：D1 末态 `[0x3F7C9]=0x80` 且 D4 缓冲无写者 → 实测 `skip_692`、拷贝关闭；
反事实 `mem6=0x04/ret=0` → `copy_698` 放行，13 字节取自 `0x3FD52` 全零源区（仍全 0）。

## 结论与边界

- `[0x3FDF6]` 并非无静态写者：唯一写者为经 `[0x3FF94]` 的 `0x08E83C`（调用点 `0x08E60A`）。
- 自然窗口内该写者被同函数 `[0x3F7C9].bit7` 门关闭：`0x08E646 btstl #4,[0x6]` 测得
  `mem[0x6].bit2=0` → `0x08E692` 置 bit7=`0x80` → `0x08E696 bne` 跳过 `0x08E83C` 调用。
- 即使门放开，`0x08E6A2` 算出的源地址 `0x3FD60-count` 位于未填充的 `0x3FD50..0x3FD5F`
  全零区，拷贝结果仍全 0 → `[0x3FDF7]=0` → `[0x3F7B5].bit3=0`（Round 133 链条的上游）。
- 剩余开放细化为：自然事件源使 `mem[0x6].bit2=1` 且相关 syscall 返回 `r4==0`（另需
  `0x3FD50..` 源区被非零填充），或其它上游写者；`mem[0x6]` 在 QEMU 当前读回 0 仅记录为现场边界。
- 未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件；不引入新外部开源项目。

## 快速验证

- `bash tools/wsl_build.sh`（-Werror）：通过（无 C/H 改动，增量重建）。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex`：默认 **PASS**（`alive=True phase=spi b_count=56`）。
- `python3 qemu-fr/tools/probe_acpu_uarts.py`：**7/7 PASS**。
- `audit_assertions.py qemu-fr/tools`：**298 个探针 0 FAIL / 75 条既有 WARN**。
- `audit_boundaries.py`：边界计数不变（env_total 591 / device_vars 259 / undocumented 87 /
  undocumented_device 35 / undocumented_tooling 52）。
- 文档相对链接检查：**0 missing**（777 links）。
- 普通轮次不跑全量 `gate_all.sh`。
