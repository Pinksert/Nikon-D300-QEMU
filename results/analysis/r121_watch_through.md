# Round 121 — `D300_WATCH` 读穿透修复 + 监视窗扰动取证（撤回 Round 120 零写证据口径）与纯默认 `logw`/监视对照（P1 §1）

> 日期：2026-12-29 ｜ 主线：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」→ G1 上游 `[0x3F8D0]` 事件位图 / `[0x46636]` 邻域
> 改动性质：**`qemu-fr/hw/fr/d300_watch.c` + `.h` 监视设施语义修正（读穿透）**；只在 `D300_WATCH` 非空时建窗，**默认运行路径逐字节零改动**、不新增环境变量、不伪造上游事件
> 外部一手来源：本轮**未新增**外部参考项目（未使用新的一手外部实现）；QEMU 8.2 地址空间 API 口径取自本机 QEMU 源 `system/memory.c`（`memory_region_find` / `memory_region_get_ram_ptr`）
> 验证：`probe_r121_watch_through.py` → **11 PASS / 0 FAIL**（静态/纯函数 5 + 动态 6）

## 1. 选点与承接

Round 120 把 G1 上游缺口收敛为「`0x0A156C` 自然进入过一次，但早于 `[0x3F8D0].bit5` 置起；此后 `[0x46636]` bit7 不再为 1」，并写了一句「用既有只读 `D300_WATCH=0x46636` 35 s 观察到 0 写事件」。本轮先复核这条观测工具本身的语义，发现两件事：

1. **监视窗读穿透缺陷**：`d300_watch.c` 的窗口是盖在 RAM 之上的 MMIO 子区域，`d300_watch_read()` 只返回自己的 `shadow`（初值 0），不读底层 RAM。凡被监视字节被固件读取，装窗本身就把该字节改成了 0——这是观测设施层面的假阴性来源。
2. **装窗即扰动**：修好读穿透后，在 `d300-a` 上对 `0x46634`（或 `0x46630`/`0x46638`）装窗仍会让 A 侧流程卡在 `c01`（`b_count=1`、watch 日志 0 条 W/R）。因此 Round 120 的「`0x46636` 35 s 零写」是**无效证据**：不是「没写」，而是「装窗把流程改掉了」。

同时用**非扰动**的两条观测（`0x3F8D0` 窗不扰动流程；`fr-cpu.logw-*` 只读采样完全不装窗）拿到纯默认下的正面事实。

## 2. 代码改动：`D300_WATCH` 读穿透（`qemu-fr/hw/fr/d300_watch.c` / `.h`）

| 位置 | 改动 |
|---|---|
| `D300WatchState` | 新增 `uint8_t *backing;`——底层 RAM 块内对应位置的宿主指针（底层不是 RAM 时为 `NULL`） |
| `d300_add_watch()` | 在 `memory_region_init_io()` / `memory_region_add_subregion()` **之前** `memory_region_find(get_system_memory(), base, len)`；若 `memory_region_is_ram(sec.mr) && sec.size >= len`，记 `backing = memory_region_get_ram_ptr(sec.mr) + sec.offset_within_region`，随后 `memory_region_unref(sec.mr)` |
| `d300_watch_reset()` | `backing != NULL` 时 `memcpy(s->shadow, s->backing, s->len)`（复位后以 RAM 真值为准）；否则保持 `memset(0)` 旧行为 |
| `d300_watch_write()` | 更新 `shadow` 后同步 `s->backing[offset + i] = s->shadow[offset + i]`（host 侧直接读 RAM 指针的 `dumpmem`/`logw`/`COLD_RESET` 等与读回调看到同一份字节） |
| `d300_watch_read()` | 读日志 `fprintf` 后补 `fflush(s->fp)`（`D300_WATCH_READ=1` 长日志实时落盘） |

默认路径不变：`d300_setup_watch()` 仍只在 `D300_WATCH` 非空时调用 `d300_add_watch()`（`nikon_d300.c`），静态检查固化（S1）。

**纯函数可判别（S2）**：模拟大端 4 字节读 `v |= shadow[i] << 8*(3-i)`——
- 底层 RAM `[0x46634..D37] = 00 00 80 82`：修复前读 `0x00000000`，修复后读 `0x00008082`；
- 底层全 0：两者同为 `0x00000000`（断言非恒真）；
- 写 `0x02`：修复前 `backing[0]` 仍 `0x00`、修复后 `backing[0]=0x02`，读回 `0x02000000`。

> 诚实边界：本轮的实测区间里（RAM 初值 0、所有写都经监视回调）修复前后动态行为一致，属**观测设施语义修正**（`dumpmem`/`logw`/冷复位保留内容等场景）；修复后 `0x46634` 窗仍扰动 A 流程说明扰动还有第二个原因（见 §3.2），未闭环。

## 3. 扰动取证

### 3.1 双机 15 s 对照（`probe r121` D1/D2）

| 监视目标（len 4） | `phase` | `b_count` | W 行 | R 行 | 结论 |
|---|---|---|---|---|---|
| `0x3F8D0`（纯默认 35 s，`READ=1`） | `spi` | 65 | 6 | 13 | **不扰动**（与无窗纯默认基线同） |
| `0x46634`（纯默认 15 s，`READ=1`） | `c01` | 1 | 0 | 0 | **装窗即扰动** |

### 3.2 独立 `d300-a` 2 s `-d in_asm`（`D300_A_TICK=1 D300_A_DISPATCH=1`，D3）

| | TB 数 | 在 ROM（≥0x80000） | 末 TB | 含 `0xfc018` |
|---|---|---|---|---|
| 无窗 | 671 | 671 | `0xfe510` | 是 |
| 装窗 `0x46634` | 26173 | 13 | `0xcc5e`（低地址 RAM） | 否 |

即：同一固件、同一 2 s，只是加了一个 4 字节监视窗，TB 切分就使 A 侧从 ROM 引导路径分叉进低地址 RAM，`0xfc018` 不再出现。**根因（MMIO 访问导致 TB 边界切分后 FR 目标为何行为分叉）未在本轮闭环，列为开放项**。

### 3.3 对 Round 120 证据的更正

- Round 120 记录的「`D300_WATCH=0x46636` 35 s 0 写事件」在**装窗即扰动**的实测下不能作为「`[0x46636]` 未被写」的证据；该观测作废（不改变 Round 120 门真结论——门真由 `dumpmem`/`logw` 的非扰动观测独立支撑，见 §4.3）。
- 需要（重新）定位 `[0x46636]` 写者/清位者时，必须走 `fr-cpu.logw-*`/`dumpmem-on-pc` 或先修好第二扰动因，不能再用该地址上的 `D300_WATCH`。

## 4. 纯默认正面事实（不扰动观测）

### 4.1 `D300_WATCH=0x3F8D0` 窗（len 4，35 s，`D300_WATCH_READ=1`，D1）

流程 `phase=spi`/`b_count=65`（不受扰）。W 行 6 条（本次运行步数：首写 9537，置位 2.99e9、3.28e9）：

| # | step | addr | old→new | pc | 解释 |
|---|---|---|---|---|---|
| 1–4 | 9537 | `0x3F8D0..D3` | `00→00`（同值） | `0x080518` | 启动 BSS 清零循环 `0x080506..0x080520`：`ldi #0x4592C,r5 / ldi #0x3F000,r4 / ldi #0x3F000,r0 / cmp r0,r5 / bc / ldi #0,r0 / st r4,r0 / add #4,r4 / cmp r4,r5 / bnc / ret`，清 `[0x3F000, 0x4592C)`（`0x3F8D0` 在范围内且 4 字节对齐；`0x46630` 不在范围内） |
| 5 | ≈2.99e9 | `0x3F8D0` | `00→02` | `0x0AD0CA` | 置位辅助 `0x0AD0B0`（`idx=1`，`mask=1<<1`） |
| 6 | ≈3.28e9 | `0x3F8D0` | `02→06` | `0x0AD0CA` | 置位辅助（`idx=2`，`mask=1<<2`） |

- 全程**没有**任何写入让该字节含 `0x20`（bit5 在纯默认 35 s 内**未**置起；Round 119 观察到 `0x02→0x06→0x86→0xA6` 的 bit5/bit7 置起来自纯自然方案 B `D300_CTR5C_TX_IRQ_SPI_GATE=1`，与此处纯默认不同口径）。
- R 行 13 条：门 `0x0A175C`/`0x0A179E` 在 steps≈2.95e9 各读 `[0x3F8D0]=0x00`（当时位图为 0，与 RAM 真值一致）；随后两次 `orb` 的读-改-写分别读回 `0x00`、`0x02`（读回调返回真值，不是常量 0）；另有一串 `0x0A1A36..0x0A1DE0` 对 `0x3F8D0..D3` 的 9 次读（位图邻域扫描）。

### 4.2 置位辅助指令序列（静态，S4）

`0x0AD0B0..0x0AD0CC` = `ldi #0x3F8D0,r5 / cmp #0,r4 / beq / mov r4,r0 / asr #3,r0 / add r5,r0 / ldi #7,r1 / and r1,r4 / extub r4 / ldi #1,r5 / lsl r4,r5 / extub r5 / orb r5,r0 / ret`。纯函数重放：`idx=0` 空操作；`idx=1→byte0=0x02`；`idx=2→0x06`；`idx=5→0x20`（与 `btsth #0x2` 掩码 `0x20` 一致）。

### 4.3 纯默认 `logw` 只读采样（无监视窗，35 s，`fr-cpu.logw-on-pc=0x0AD316`，D4）

| `logw-addr` | 观察（`FR: 观察`） | 说明 |
|---|---|---|
| `0x00046634` | `0x00046634 = 0x00008082`（1 条） | `[0x46636]=0x80` 内存字节口径与 Round 120 一致；整个窗口内不变 |
| `0x0003F8D0` | `0x0003F8D0 = 0x02000000`（1 条） | 首位字节 `0x02`（bit1=1、bit5=0），与 §4.1 的 `00→02` 一致 |

两次 `logw` 运行的 `phase` 均为 `spi`、`b_count=65`（只读采样不扰动）。

### 4.4 `0x46630..0x4663F` 立即数普查（静态，S5）

按 `ldi:20` 编码（byte0=`0x9b`、byte1 高半字节=`imm[19:16]`、byte2..3=大端 `imm[15:0]`）扫描 A 镜像：`0x46630..0x4663F` **0 命中**（写者经间接计算）；正例 `0x988E0` 命中 2 处（`0x08C4B4`/`0x08C5CA`）、`0x3F8D0` 命中 7 处（扫描非恒真）。

## 5. 结论

1. `D300_WATCH` 从「只回 shadow」改为「读穿透底层 RAM」（`backing` 指针 + reset 拷入 + 写同步 + 读日志 `fflush`），仅在 `D300_WATCH` 开启时生效，默认路径零改动；`-Werror` 构建通过。
2. 监视窗在 `0x46634` 上**装窗即扰动** d300-a 流程（双机 `c01`/`b_count=1`、独立 `-d in_asm` TB 671→26173、`0xfc018` 消失）；Round 120「`0x46636` 35 s 零写」证据**撤回**；第二扰动因（TB 切分后的行为分叉）开放。
3. 非扰动观测给出纯默认正面事实：`[0x3F8D0]` 首写来自 BSS 清零循环 `0x080518`（同值 `00→00`），随后由置位辅助 `0x0AD0CA` 置起 `idx=1、2`（`00→02→06`）；bit5（`0x20`）在纯默认 35 s 未置起；`logw` 只读采样确认 `[0x46634]=0x00008082`、`[0x3F8D0]=0x02000000`。

## 6. 仍开放

- `[0x46630..0x4663B]` 结构（`[0x46634]=0x8082`、`[0x46636]=0x80`）的写者/清位者仍未定位；现在既无 `ldi:20` 立即数引用、又不能用 `0x46636/0x46634` 的 `D300_WATCH` 观测（会扰动）→ 需修第二扰动因或换 `logw`/`dumpmem` 等只读观测点定位。
- `[0x3F8D0].bit5` 自然置起（纯默认未置起；方案 B 纯自然下 R119 曾观察到 `0x86`/`0xA6`）→ `0x0A156C` 二次求值；`[0x41AAF]` 高 2 位=3 的合法填充源。
- 监视窗扰动第二因（独立 `d300-a` 装窗后从 ROM 引导路径分叉进低地址 RAM；首个分叉点 `0xf801c ld dr1 → 0xf801e ret → 返回到 0x0` 附近，`-d in_asm` 可复现）。
- B→A cmd 0x05/0x07 逐帧语义对齐；`SPI_GATE`/`TX_ZERO_ACK` 仍为默认关诊断旋钮。
- P2 §4 剩余边界（Φ 真机、串口自主逐位波形停止位、FCR/FSR/BSM/ICR 剩余边界、Flash 型号、按键/显示 DMA 延迟）、§2 按键到菜单导航、§3 辅助 DMA 运行期自然驱动。

## 7. 复现与产物

- 探针：`qemu-fr/tools/probe_r121_watch_through.py`（静态/纯函数 5 + 动态 6；动态 = 35 s watch `0x3F8D0` + 15 s watch `0x46634` + 2 s×2 独立 `-d in_asm` + 35 s×2 纯默认 `logw`，约 160 s）
- 探针产物：`results/analysis/artifacts/r121_watch_through/r121_watch_through.json`
- 代码改动：`qemu-fr/hw/fr/d300_watch.c`、`qemu-fr/hw/fr/d300_watch.h`（`D300_WATCH` 读穿透；默认路径零改动）
- 文档：`qemu-fr/docs/device-env-vars.md`/`.en.md` 的 `D300_WATCH` 语义补「读穿透」；`KNOWN_ISSUES.md`、`README.md`/`README.en.md`、`docs/progress-log.md`、`results/analysis/README.md` 同步
- 命令（WSL，仓库根）：`cd qemu-fr/tools && TMPDIR=/tmp python3 probe_r121_watch_through.py` → `RESULT: 11 PASS / 0 FAIL`