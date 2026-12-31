# Round 273：B mode 2 唤醒后退出位契约与 A 应答向量低 3 位来源（P1 §1）

- 轮次：Round 273（2026-12-31）
- 目标：`KNOWN_ISSUES.md` §一.1 P1 `[OPEN]`，承接 R269 的真实 A+B 双进程桥接首跳 `cmd 0x0D -> A bit14/0x880CA -> cmd 0x0E -> B 唤醒` 之后 B 停在 `0x17B000` 循环的剩余边界。
- 改动级别：**纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入**；动态对照沿用 R269 D2 的真实 A+B 双进程桥接与 tid7 纯函数入口跳板（显式替身），并沿用默认关模型配置。
- 探针：`<REPO>/qemu-fr/tools/probe_r273_mode2_postwake_exit_and_reply_vector.py`，正式运行 **6 PASS / 0 FAIL**。
- 产物：`results/analysis/artifacts/r273_mode2_postwake_exit_and_reply_vector/r273_mode2_postwake_exit_and_reply_vector.json`。

## 1. 结论摘要

1. **B mode 2 唤醒后的退出位契约**：`0x17B000` 循环先执行 `clr_flg(3,0xFFFFBFFF)` 清 `flag3 bit14(0x4000)`，随后按互斥优先级测试 `D44B`：
   - bit2（`0x04`，`0x17B00E btstl #4,r10`）：置位即走成功返回路径，先 `bandh #0xB` 处理 `D44E`（`0x17B012..18`），再调用 poster `0x12E6F8` 并以 `r4=0x0D` 跳到 `0x17B166` 返回；
   - bit0（`0x01`，`0x17B02E btstl #1,r10`）：置位走 `0x96D28900` 内存块配置的替代返回（`r4=0`，`0x17B032..78`）；
   - bit1（`0x02`，`0x17B07C btstl #2,r10`）：置位走另一组 `0x96D28900` 内存块配置的替代返回（`r4=1`，`0x17B080..CE`）；
   - 三者全 0 时进入 `0x17B0D2` 计数器/超时路径（`r8` 与 `0x199` 比较、`r9` 与 `0xA` 比较、更新显示缓冲）并再次 `wai_flg(3,0x4000)`（`0x17B154..15A`）。
2. **`D44B` 低 3 位的唯一写入通道**：B 的 16B IPC 命令表 `0x1BC020` 有效 70 项（索引 `0..69`，项 70 起已是 ROM 代码）中，只有项 14（`cmd 0x0E`）的目标区间 `dst=0x9F58D44B, len=3` 覆盖 `D44B..D44D`；项 13（`cmd 0x0D`）只写 `D44E`。因此要让 B 退出 mode 2 循环，只能由 A 发出的 `cmd 0x0E` 应答载荷首字节携带 `0x04`（或 `0x01`/`0x02`）。
3. **A 应答向量 `[0x3F9A3]` 低 3 位的来源**：A 的 `0x9EAF2` 把 `[0x3F9A2]` 的 bit7/6/5 镜像到 `[0x3F9A3]` 对应高位，并把 `[0x3F5D5]` bit2 复制到 `[0x3F9A3]` bit2；另一条 Path B（payload bit4=1 且 `[0x3F8FA]` bit4=1 或 `r4!=0`）置 bit4 并从 `[0x3F8FA]` bit2/bit1 复制到 bit2/bit1。**没有任何路径置 `[0x3F9A3]` bit0**。在 mode 2 首跳 payload=`0x40` 时，唯一能补出成功退出位 `0x04` 的输入是 `[0x3F5D5]` bit2。
4. **`[0x3F5D5]` bit2 的写者与门**：唯一直接写者是 `cmd 0x0D` 回调 `0x880AC`：先把 `[0x3F5D5]` 清掉非 bit0/1/3 位（`0x880B0 bandl #0xB`），再仅当 `[0x4003E] != 5` 且 `[0x4003F] > 2` 时执行 `0x880C6 borl #4` 置 bit2。真实 D2 动态中 `0x880AC` 执行了 `0x880B0` 对 `[0x3F5D5]` 的写（`old=0 → new=0`），**没有** `0x880C6` 写行、无任何非启动写把 bit2 置 1；故首跳应答只能回显 `0x40`，B 在唤醒后测试 bit2/bit0/bit1 全 0 而回睡。
5. **缺失门已锁定**：`0x880AC` 的执行路径本身在真实双机桥中到达（reglog 命中 1 次），缺的是其上游 `[0x4003E] != 5 && [0x4003F] > 2`。反事实纯函数：保持实测 `[0x3F5D5] bit2=0` 得 `[0x3F9A3]=0x40`、B 退出类 `wait_loop`；仅把 `[0x3F5D5]` bit2 改 1（等价于门成立）即得 `0x44`、B 退出类翻转为 `success_bit2`。该反事实只在离线纯函数/真实 ROM Oracle 中执行，不写真实 QEMU RAM。

## 2. 静态与零桩 Oracle（S1–S3 全 PASS）

### S1 B `0x17B000` 退出位契约

- 锚点：`0x17B000 ldi:8 #3,r4` + `0x17B002 ldi:32 #0xFFFFBFFF,r5` + `0x17B00C int #0x40`（`clr_flg(3,0xFFFFBFFF)`）；`0x17B00E btstl #4,r10`（mask `0x04`）→ `0x17B010 beq -> 0x17B02E`；成功路径 `0x17B012 ldi:32 #0x9F58D44E,r0` + `0x17B018 bandh #0xB,r0` + `0x17B01A ldi:32 #0x12E6F8,r12` + `0x17B022 ldi:8 #0xD,r4` + `0x17B02A jmp:d`；`0x17B02E btstl #1,r10`；`0x17B07C btstl #2,r10`；等待 `0x17B154 ldi:8 #0xD2,r12` + `0x17B158 int #0x40` + `0x17B15A nop`。
- 纯函数 `b_mode2_exit_class` 对 `0x40/0x80/0x00 → wait_loop`、`0x44/0x45 → success_bit2`、`0x41 → alt_bit0`、`0x42 → alt_bit1`。

### S2 B IPC 命令表唯一覆盖 `D44B`

- 表基 `0x1BC020`，16B/项、4 个大端 u32：`(dst,len,flag,cb)`；有效 70 项（`0..69`），仅索引 14 与 `D44B..D44D` 重叠：`[0x9F58D44B, 3, 0, 0x12EE6A]`；索引 13 = `[0x9F58D44E, 1, 1, 0x12E752]`；项 70 首字 `0x12FE12`（ROM 代码地址，非 RAM 目的地址）。

### S3 A `0x9EAF2` 位镜像 + `0x880AC` 门 Oracle

- 真实 ROM 零桩执行 `0x9EAF2` 10 组输入，与逐指令纯函数建模 0 失配：
  - `payload=0x40, f5d5=0x00 → 0x40`；`f5d5=0x04/0x07 → 0x44`（只复制 bit2）；
  - `payload=0x80, f5d5=0x00 → 0x80`；
  - `payload=0x10, f8fa=0x16, r4=0 → 0x16`（bit4+bit2+bit1）；
  - `payload=0x10, f8fa=0x00, r4=0 → 0x00`（早退）；
  - `payload=0x10, f8fa=0x02, r4=1 → 0x12`（r4!=0 放行）；
  - `payload=0x00, f5d5=0x04 → 0x00`；`payload=0x10, f5d5=0x04, f8fa=0x14 → 0x14`。
- 真实 ROM 零桩执行 `0x880AC` 8 组 `(0x4003E,0x4003F)` 边界，与 `gate_880ac` 0 失配：`(0,0)/(0,2)/(4,2)/(5,3)/(5,0xFF) → 0x00`；`(0,3)/(4,3)/(0,0xFF) → 0x04`。

## 3. 真实 A+B 双进程桥接只读动态（D1–D3 全 PASS）

配置与 R269 D2 一致：真实 A（`A3000111.bin`）与真实 B（`B3000111.bin`）经 `SpiDuplexBridge` 纯透传（`miso_fifo=False`、无字节重映射/协议帧注入/flag/RAM 写）；B 的 tid7 用纯函数入口跳板触发真实 FAT32 扫描→CRC→`0x17A60E/0x17AC50`；默认关模型组合 `D300_TIMER_TICK=1(2ms,LVL=0x12)`、`D300_FW_STAGE=1`、`D300_SER50_IRQ=1`、`D300_FW_DEV=1`、`D300_CTR5C_SPI_GATE_NATURAL=1`、`D300_CF=1/D300_CF_IMG/D300_CF_RW=1/D300_CF_CIS22=1`、临时 scratch `D300_FLASH=1`、`D300_EXPEED=1/D300_EXPEED_BUS_OTHER=1`、`D300_FW_PEER=0`。本轮只读挂载点：A `reglog` PC `(0x9EAF2, 0x89632, 0x880AC)` + `stw 0x3F5D5`；B `reglog` PC `(0x17B15A, 0x17B00E, 0x17B0D2)` + `stw D44B len4`。

- **D1**：一次桥接进入 `phase=spi`（`b_count=1016`、`spi_xfers_n=603`、`error=null`；`settle.fs=3`、`d442=0xE0`、`f7=0x50000026`、`tick=353`）；跳板 `tries=1, prev_state=0x100004`。线上同时出现 B→A `0d0140b1` 与 A→B `0e03400000ae`；A `reglog` 命中 `0x9EAF2×6`、`0x89632×1`（Task 2 入口在主流程中真实命中）、`0x880AC×1`；B 唤醒返回 `0x17B15A×1`，且在同一 `b.log` 行序中唤醒之后真实执行 `0x17B00E×1` 与 `0x17B0D2×1`（`post=True/True`）。
- **D2**：A 的 `stw 0x3F5D5` 仅见 1 条非启动写：`pc=0x880B0, addr=0x3F5D5, old=0, new=0`；不存在 `pc=0x880C6` 写行、无任何非启动行 new bit2=1。A→B 应答帧 payload 首字节 `=0x40`；B 终态 `D44B..D44E = 40 00 00 40`，`D44B & 0x07 == 0`，`mode==2`，tid7 末态回到 `STATE_WAITING (0x100004)`，跳板 `done=0`。
- **D3 反事实（纯函数，不写真实 RAM）**：实测 `[0x3F5D5] bit2=0` 回灌 `apply_9eaf2` 得 `0x40`、退出类 `wait_loop`；仅改 `[0x3F5D5] bit2=1` 得 `0x44`、退出类 `success_bit2`；`gate_880ac` 真/假边界均非恒真（`(0,3)→0x04`、`(5,3)/(0,2)→0`）。

## 4. 边界与下一步

- 本轮只解决 mode 2 **第二跳为何仍回睡**：B 的退出位只来自 A `cmd 0x0E` 应答载荷首字节 `[0x3F9A3]`；在 mode 2 首跳 `payload=0x40` 下，成功退出位 `0x04` 只能由 `[0x3F5D5] bit2` 补齐，而 `[0x3F5D5]` bit2 的直接置位门是 `cmd 0x0D` 回调 `0x880AC` 读 `[0x4003E]!=5 && [0x4003F]>2`。D2 实测 `0x880AC` 已执行且未置 bit2，缺失点在 `[0x4003E]/[0x4003F]` 上游状态（不是 A 没收到 `cmd 0x0D`，也不是 B 没被唤醒）。
- P1 §1 仍 `[OPEN]`，不宣称真实双固件自然打通；tid7 入口跳板与外部 CF 卡镜像/`D300_CF_CIS22=1` 仍是显式替身。
- 下一步建议：① 审计 `[0x4003E]`/`[0x4003F]` 的自然写者（R16 曾列 `0x4003F` 的 3 个 `stb` 写者 `0x8269C/0x83D46/0x87704`，`0x4003E` 无立即数写者），确认在真实双机首跳时为何 `e==5` 或 `f<=2`；② 若 `0x880AC` 门打开使应答变 `0x44`，继续观察 B 的 `0x17B01A` poster(`0x0D`) 之后第三跳与 Flash/后续 Task 链；③ 按 §一.2 继续追按键事件环替代 tid7 跳板，避免把显式替身当作自然入口。

## 5. 验证

- 探针 6 PASS / 0 FAIL；`audit_assertions.py` 440 文件 0 FAIL / 76 条既有 WARN；`audit_boundaries.py` 计数不变（`env_total=694`/`device_vars=320`/`undocumented_device=32`，零 C/H/env 改动）；`audit_docs.py` 0 断链；`check_upload_rules.py` PASS。
- 增量 `qemu-fr/tools/wsl_build.sh`（-Werror）通过；`d300_ab_bridge.py --spi-selftest` 30/30 PASS、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7 PASS、`probe_r270_task7_twai12_loop_landmarks.py` 15/15 PASS；未跑全量 `gate_all.sh`。
