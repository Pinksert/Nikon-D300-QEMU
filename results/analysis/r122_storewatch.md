# Round 122 — 非扰动写监视 `fr-cpu.stw-*` + 纯默认定点 `0x46630..0x4663F` 写者（更正 Round 120「bit7 不再为 1」推断）（P1 §1）

> 日期：2026-12-29 ｜ 主线：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」→ G1 上游 `[0x3F8D0]` 事件位图 / `[0x46630..0x4663F]` 写者定位
> 改动性质：**`qemu-fr/target/fr/`（cpu.h、cpu.c、helper.h、helper.c、insns-impl.c、translate.c）新增默认关的 CPU 侧写监视 `-global fr-cpu.stw-addr/stw-len/stw-max`**；只在 `stw-len != 0` 时生成 helper，**默认路径逐字节零改动**（默认零 TCG 指令）、不装 MMIO 区、不改 TB 切分、不伪造事件
> 外部一手来源：本轮**未新增**外部参考项目（沿用仓库内 FR 译码表 `emu/fr_emu.py` 与 QEMU 8.2 `address_space_ldub` 口径）
> 验证：`probe_r122_storewatch.py` → **10 PASS / 0 FAIL**（静态/纯函数 5 + 动态 5）

## 1. 选点与承接

Round 121 收尾时留了两件相邻的事：

1. `0x46630..0x4663F` 的**写者/清位者仍未定位**：`D300_WATCH` 在这块地址上「装窗即扰动」（双机卡 `c01`/`b_count=1`、独立 `d300-a` TB 671→26173），所以 Round 120 的「`[0x46636]` 35 s 零写」作废后没有观测通道。
2. Round 120 推断「`0x08C5C6` 门只真一次，**此后 `[0x46636]` bit7 不再为 1**」——该推断建立在扰动观测上，需要用非扰动通道复核。

本轮把观测设施补上：在 **CPU 侧**做写监视（翻译期在每条 st 型指令的 `qemu_st` 前插一次 helper，只在 `stw-len != 0` 时生成），完全不碰地址空间映射与 TB 切分；随后用它在**纯默认 35 s**（无其他诊断旋钮）下把 `0x46630..0x4663F` 的写逐条点名，并顺带与 Round 121 的 `[0x3F8D0]` 结果互证。

## 2. 代码改动：`fr-cpu.stw-addr` / `stw-len` / `stw-max`（`qemu-fr/target/fr/`）

| 位置 | 改动 |
|---|---|
| `cpu.h` | `CPUArchState` 新增 `uint32_t stw_addr, stw_len, stw_max;`（默认关：`stw_len==0`） |
| `cpu.c` | 三个属性：`DEFINE_PROP_UINT32("stw-addr", …, 0)` / `("stw-len", …, 0)` / `("stw-max", …, 64)` |
| `helper.h` | `DEF_HELPER_5(fr_storewatch, void, env, i32, i32, i32, i32)`（pc, addr, val, size） |
| `helper.c` | `HELPER(fr_storewatch)`：`size==0||size>4` 忽略；`addr + size <= base \|\| addr >= base + len`（uint32 无符号，回绕安全）不打印；命中则 `address_space_ldub` 逐字节拼大端旧值、按宽度截断后打 `FR-STW: pc=0x… addr=0x… size=… old=0x… new=0x… steps=…`；`stw-max` 封顶（默认 64 行，超出只打一条截断提示）；`fr_helpers_reset()` 复位行计数（配置保留） |
| `insns-impl.c` | 新增 `fr_do_store(ctx, val, addr, size)`：`if (unlikely(ctx->env->stw_len != 0)) gen_helper_fr_storewatch(tcg_env, tcg_constant_i32(ctx->base.pc_next), addr, val, tcg_constant_i32(size));` 然后才是原来的 `tcg_gen_qemu_st_i32`；全文件 **16 个** `fr_do_store` 调用点（`fr_do_st`、`trans_str15gr/dr/ps`、`fr_bit_rmw`、`fr_dmov_st`、`trans_dmov2r13pi/pih/pib`、`trans_dmov2r15pd`、`trans_pushm/pushmh`、`fr_logic_mem`、`logic_hl`、`trans_xchb`、`trans_enter`），`tcg_gen_qemu_st_i32` 收敛到 **1 处**（`fr_do_store` 内） |
| `translate.c` | `fr_needs_exact_insn()` 增加 `env->stw_len != 0`——开启时逐条精确计步（`steps` 口径 = 本条指令执行前已完成的指令数） |

默认路径不变：`stw_len==0` 时 `fr_do_store` 不生成任何额外 TCG 指令，`fr_needs_exact_insn` 与旧版一致（静态检查固化，S2）。开启时 `helper` 只读内存（`address_space_ldub`）、**不建 MMIO 区、不改 TB 切分**，因此不扰动 A 侧流程（动态 D1/D2/D3 实证）。

**覆盖边界（诚实声明）**：只覆盖指令级 `qemu_st` 路径（上述 16 类 st 型指令，含 `enter`/`pushm`/`dmov`/`xchb`/位操作与逻辑归约的读-改-写）；helper 内部直接写内存的路径（EIT 压栈等）不经这里。

文档：`qemu-fr/docs/device-env-vars.md` / `.en.md` 在 `D300_WATCH` 行后补 `fr-cpu.stw-addr` 行（语义 + 与 `D300_WATCH` 的对照）。

## 3. 静态 / 纯函数核验（`probe_r122_storewatch.py` S1–S5，全 PASS）

| # | 核验 | 结果 |
|---|---|---|
| S1 | 属性默认值（`stw-len=0`、`stw-max=64`）、`env` 字段、`DEF_HELPER_5`、`HELPER(fr_storewatch)` 的范围判定/`address_space_ldub`/`FR-STW` 行/复位清零、中英文档行齐全 | 无缺失 |
| S2 | 全文件仅 1 处 `tcg_gen_qemu_st_i32`；`fr_do_store` 顺序 = 定义→`stw_len != 0` 守卫→`gen_helper_fr_storewatch`→`qemu_st`；`fr_do_store` 出现 17 次（1 定义 + 16 调用）；`fr_needs_exact_insn` 含 `env->stw_len != 0` | 全部为真 |
| S3 | 命中判定纯函数（复刻 C 的 uint32 条件）12 例：命中 5 / 未命中 7（含首尾跨界 `0x4663F+2`/`0x4662E+4`、邻界外 `0x46640`/`0x4662E+2`/`0x4662F+1`、窗口外 `0x12345678`、uint32 回绕 `0xFFFFFFFE+4`、`size=0/5`） | 一致 |
| S4 | 旧值大端拼装 + 宽度截断：`80 82→0x8082`、`12 34 56 78→0x12345678`、单字节 `0x82→0x82`、全 0→`0x0000`（非恒真） | 一致 |
| S5 | 静态解码闭环：`0x08C486 stm1(reglist 0xE0=3 寄存器)`、`0x08C48A enter #3`、`0x08C492 sth disp9=253→sx(…,8)*2=-6`、`0x08C5C6 btsth #0x8→(u4<<4)&0xFF=0x80`；纯函数算术 `r14=0x46640-4=0x4663C` → `r14-6=0x46636`，`0x80&0x80≠0`（`0x7F` 则 0）；`0x08E134`/`0x0988E0` 为 `st`、`0x0FE77A` 为 `stm1` | 一致 |

## 4. 动态核验（纯默认 35 s 双机，`b_tx_irq_spi_gate=False`）

> 桥接靠墙钟 `runtime_a=2.45 s` 等 A 就绪；stw 开启后 A 每条写多一次 helper 调用略慢，宿主繁忙时偶发停在 `c01`。探针在 `phase=c01` 时自动重跑（最多 2 次）并把每次尝试的 phase/b_count 记入产物（本轮三次动态用例均首跑即 `spi`）。

### 4.1 D1：`stw 0x46630 len 16` —— 不扰动 + 7 条写 = `[0x46636]=0x80` 的写者

`phase=spi`、`b_count=65`（对照 Round 121 `D300_WATCH` 同区 0x46634 窗 `c01`/`b_count=1`：**不扰动**），`FR-STW` 恰 7 条：

| # | step（本次运行） | pc | addr | size | old→new | 解释 |
|---|---|---|---|---|---|---|
| 1 | 2973042370 | `0x08C48A` | `0x4663C` | 4 | `0→0` | Task5 入口序言 `enter #3`（`0x08C486 stm1` 的 3 次压栈落 `0x46648/44/40`，在窗外）：压旧 `r14=0`，置 `r14←r15-4=0x4663C`、`r15←0x46640-12=0x46634` |
| 2 | 2973042373 | `0x08C492` | `0x46636` | 2 | `0x0000→0x8082` | `sth r8,@(sx(253,8)*2,r14)` = `[r14-6]←r8`，`r8` 由 `0x08C48C mov r0,r8` 来自入口 `r4=0x8082`（Round 120）→ **`[0x46636]=0x80`、`[0x46637]=0x82` 的写者**；紧接 `0x08C5C6 btsth #0x8,[r14-6]` 测 `0x80` 即同一字节（门真） |
| 3 | 2973042395 | `0x08E134` | `0x46630` | 4 | `0→2` | 新栈帧压栈（`st` r8=2）；同帧 `0x08E136`→`0x4662C`、`0x08E138 enter`→`0x46628` 在窗外 |
| 4 | 2973043366 | `0x0988E0` | `0x46630` | 4 | `2→0x8C5D0` | `0x0988E0`（`0x08C5CA` 的门内调用目标）入口把返回地址 `0x08C5D0` 写入 `[0x46630]` |
| 5 | 2973046474 | `0x0FE77A` | `0x46630` | 4 | `0x8C5D0→0x4663C` | `stm1` 压 `r14=0x4663C` 到 `[0x46630]`（其余两字落 `0x4662C/0x46628`，窗外） |
| 6 | 2973046659 | `0x0FE77A` | `0x46630` | 4 | `0x4663C→0x4663C` | 同上，再次进入 |
| 7 | 2973046756 | `0x0FE77A` | `0x46630` | 4 | `0x4663C→0x4663C` | 同上，第三次进入 |

（`step` 随墙钟交互略有漂移：另一轮 35 s 运行为 2947084208…2947089250，7 条的 pc/addr/size/old/new 序列完全一致。`steps` 口径为逐条精确计步：开启 `stw` 进 `fr_needs_exact_insn`。）

**对 Round 120/121 的更正与闭环**：

- 覆盖 `0x46636` 的写**全窗口只有第 2 条**（`0x08C492 sth 0x0000→0x8082`），其后到 35 s 结束**没有任何写触及 `0x46636`** → `[0x46636]=0x80` **保持到末尾**。Round 120 的「此后 `[0x46636]` bit7 不再为 1」**不成立**：`0x08C5C6` 门只被求值一次，是因为 Task5 入口 `0x08C486` 在纯默认 35 s 只执行一次（与 R119/R120 的「`0x08C486`/`0x0988E0` 各命中 1 次」一致），而不是 bit7 被清。
- `0x46630..0x4663F` 是 **Task5 路径的栈帧/局部区**：`0x46630..0x4663F` 的写全部来自 `enter`/`sth`/`st`/`stm1` 压栈与帧内局部量，不是固定表；Round 120 建立的「`[0x46636]` bit7 门」= 入口把 `r4` 低 16 位 `0x8082` 当局部量存到 `[r14-6]`，用 `btsth #0x8` 测其 bit7。
- 附带（非探针，8 s 补充观察）：把窗放宽到 `0x46600..0x4663F` 可见同一区域是更大栈帧：`0x0FEA9C/0x0FEA9E/0x0FEAA6/0x0FEAAE` 先布置 `0x46600..0x46624`（含返回地址 `0x08C486`），随后 `0x08E16E`/`0x08E60A`/`0x098924`/`0x0A156C`/`0x0A1798` 等按帧递减/复用；`stw-max=64` 截断提示也按设计出现（64 行 + 1 条上限提示）。

### 4.2 D2：`stw 0x3F8D0 len 4` —— 与 Round 121 `D300_WATCH` 互证

`phase=spi`、`b_count=65`，`FR-STW` 恰 3 条：

| # | step | pc | addr | size | old→new | 对照 Round 121（`D300_WATCH` 0x3F8D0，35 s） |
|---|---|---|---|---|---|---|
| 1 | 12542 | `0x080518` | `0x3F8D0` | 4 | `0x00000000→0x00000000` | 4 条字节级 W（`0x3F8D0..D3` 各 1 条 `00→00`）= 同一条 4 字节 `st` |
| 2 | 3012890288 | `0x0AD0CA` | `0x3F8D0` | 1 | `0x00→0x02` | `orb` 读-改-写（`idx=1`） |
| 3 | 3318965796 | `0x0AD0CA` | `0x3F8D0` | 1 | `0x02→0x06` | `orb` 读-改-写（`idx=2`） |

全程无 `new & 0x20` → `[0x3F8D0].bit5` 在纯默认 35 s **仍未置起**（与 Round 121 一致，`0x0A156C` 二次求值缺口保持开放）。步数口径差异：Round 121 的 `D300_WATCH` 走 TB 批量计步（BSS 清零记 9537、置位 ≈2.99e9/3.28e9），本轮 `stw` 走逐条精确计步（12542、3.01e9、3.32e9），两次都是同一批底层 store。

### 4.3 D3：`stw 0x10000000 len 16` —— 负对照

`phase=spi`、`b_count=65`、`FR-STW` **0 条** → logger 不是把所有写都打出来（非恒真），且未命中窗口时不产生任何日志/截断行。

## 5. 结论

1. 新增默认关的 CPU 侧非扰动写监视 `-global fr-cpu.stw-addr/stw-len/stw-max`（`target/fr` 6 个文件）：只在 `stw-len != 0` 时在 16 类 st 型指令前插一次 helper；默认零 TCG 指令、不装 MMIO、不改 TB 切分；`-Werror` 构建通过，`--spi-selftest` 30/30、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7 PASS。
2. 纯默认 35 s 下落定 `0x46630..0x4663F` 的 7 次写：`0x08C492 sth` 把 `r4=0x8082` 写到 `[r14-6]=[0x46636]`（**`[0x46636]=0x80` 的写者**，也就是 `0x08C5C6 btsth #0x8` 测的同一字节）；该字节此后无任何清除写——**更正 Round 120「此后 bit7 不再为 1」**（门只求值一次是因 Task5 入口只执行一次）；该区是 Task5 栈帧/局部区。
3. `stw 0x3F8D0 len 4` 与 Round 121 `D300_WATCH` 结果互证（BSS 清零 4 字节 `st` + 两次 `orb` 置位 `00→02→06`，bit5 未置起）；负对照 0 条。

## 6. 仍开放

- `[0x46636]`：写者已定位、无清位者；Task5 入口 `0x08C486` 为何在 35 s 内只执行一次（任务表/调度侧）、其 `r4=0x8082` 的来源保持开放。
- `[0x3F8D0].bit5` 自然置起（纯默认未置起）→ `0x0A156C` 二次求值；`[0x41AAF]` 高 2 位=3 的合法填充源（可用新 `stw` 通道继续定位）。
- 监视窗扰动第二因（独立 `d300-a` 装窗后从 ROM 引导路径分叉进低地址 RAM；首个分叉点 `0xf801c ld dr1 → 0xf801e ret → 返回到 0x0` 附近，`-d in_asm` 可复现；本轮 `stw` 只绕开了它，未修它）。
- B→A cmd 0x05/0x07 逐帧语义对齐；`SPI_GATE`/`TX_ZERO_ACK` 仍为默认关诊断旋钮。
- P2 §4 剩余边界（Φ 真机、串口自主逐位波形停止位、FCR/FSR/BSM/ICR 剩余边界、Flash 型号、按键/显示 DMA 延迟）、§2 按键到菜单导航、§3 辅助 DMA 运行期自然驱动。
- 新设施自身边界：helper 内部直接写内存的路径（EIT 压栈等）不经 `fr_storewatch`；开启时 A 略慢（每条写多一次 helper 调用），墙钟握手可能偶发 `c01`。

## 7. 复现与产物

- 探针：`qemu-fr/tools/probe_r122_storewatch.py`（静态/纯函数 5 + 动态 5；动态 = 35 s `stw 0x46630 len16` + 35 s `stw 0x3F8D0 len4` + 35 s `stw 0x10000000 len16` 负对照，约 120 s）
- 探针产物：`results/analysis/artifacts/r122_storewatch/r122_storewatch.json`
- 代码改动：`qemu-fr/target/fr/cpu.h`、`cpu.c`、`helper.h`、`helper.c`、`insns-impl.c`、`translate.c`（`fr-cpu.stw-*`；默认关、默认路径零改动）
- 文档：`qemu-fr/docs/device-env-vars.md`/`.en.md` 新增 `fr-cpu.stw-addr` 行；`KNOWN_ISSUES.md`、`README.md`/`README.en.md`、`docs/progress-log.md`、`results/analysis/README.md` 同步
- 命令（WSL，仓库根）：`cd qemu-fr/tools && TMPDIR=/tmp python3 probe_r122_storewatch.py` → `RESULT: 10 PASS / 0 FAIL`
