# Round 307：B 侧 `[0x9F58D87B]` 写者/读者全集与 `0x12E0F8` 强制 0 门闭合（P1 §一.1）

> 2027-01-01｜纯只读取证，零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入｜探针 `qemu-fr/tools/probe_r307_b_d87b_writer_closure_and_header_block.py` **10 PASS / 0 FAIL**｜artifact `results/analysis/artifacts/r307_b_d87b_writer_closure_and_header_block/r307_b_d87b_writer_closure_and_header_block.json`｜P1 §一.1 仍 `[OPEN]`。

## 选点

R306 闭合 B 侧帧首字节 `[0x9F58DA84]` 的三条写点，并留下未闭项「`0x12E0F8` 的 `[0x9F58D87B]` 自然写者」。R307 只读闭合该字节的完整来源与作用：

- 全 B ROM 直接 `ldi:32 #0x9F58D87B` 仅 2 处：`0x12E0FE`（`0x12E0F8` 读点）与 `0x12EE70`（cmd 0x0E RX 回调 `0x12EE6A` 写基）。
- 写点仅 `0x12EE6A` 内 4 条 `stb r7,r0`；回调由命令描述表项 14 `0x1BC100` 的 `0x12EE6A` 指针派发。
- `0x12E0F8` 读到 D87B 非 0 时经 `0x12E112` 固定写 `DA84=0` 并完全跳过 `0x12E636` 槽队列读取；D87B=0 才走队列。
- 真实 A+B 桥只读窗口验证 D87B 在 settle 为 0、cmd 0x0E→mode2 回调自然执行后变 1，且此后的 `0x12E0F8` 调用全部改走强制 0 路径。

## 一手规格依据

- Infineon FR60/FR80 硬件手册 Ch.6/8/15：FR 位测试指令 `btstl #imm4`（掩码 `imm4`）与 `btsth #imm4`（掩码 `imm4<<4`）、`stb`/`ldub` 单字节访存、CTR5C 传输控制。
- 仓库 `docs/d300-open-source-references.md` 第一梯队来源；B ROM `data/B3000111.bin` 实际指令与对齐原始指针；A ROM `data/A3000111.bin` 沿用 R305/R306。

## 静态闭包（S1–S4 PASS）

- **S1 唯一引用/读点/写点**：`ldi:32 #0x9F58D87B` 仅 `0x12E0FE`（读）与 `0x12EE70`（写基），raw BE 2（均为 ldi+2：`0x12E100`/`0x12EE72`）、raw LE 0；唯一读点 `0x12E104 ldub r12,r0`；全部写点仅回调 `0x12EE6A` 内 4 条 `stb r7,r0`：`0x12EEBC`（写 1）、`0x12EEC2`（写 0）、`0x12EED4`（写 1）、`0x12EED8`（写 0）。
- **S2 回调 `0x12EE6A` 分支树**：首 SVC `set_flg(3,0x4000)`（`0x12EE86..0x12EE90`）；A 组 `0x12EE92/0x12EE96 btsth #8` 测 D44E/D44B bit7，双 1 走 `0x12EEA6` 发额外 SVC EB 并置 `0x7000000A` bit4，不改 D87B；B 组 `0x12EEAC/0x12EEB0 btsth #4` 测 D44E/D44B bit6，与 `0x12EEB4 btstl #4` 测 D44B bit2 决定 `0x12EEBC` 写 1 或 `0x12EEC2` 写 0；C 组 `0x12EEC4/0x12EEC8 btsth #1` 测 D44E/D44B bit4，同样以 D44B bit2 决定 `0x12EED4` 写 1 或 `0x12EED8` 写 0；尾部 `0x12EEDA/0x12EEDE btstl #1/#2` 测 D44B bit0/bit1，置位时再走 `0x12EEE2..0x12EEEC` 额外 SVC EB 后 `0x12EEF0 ret`。
- **S3 读者 `0x12E0F8` 门**：`0x12E0FE` 取 D87B 地址、`0x12E104 ldub` 读取、`0x12E10C cmp #0`/`0x12E10E beq→0x12E12A`；非 0 走 `0x12E110 ldi #0` + `0x12E112 stb` 写 `DA84=0` 并发 `0x12E122` SVC（r12=0xD2），`0x12E126 bra→0x12E15A` 完全绕过 `0x12E138` 队列读取；D87B=0 才走 `0x12E138`→`0x12E140`/`0x12E158`。
- **S4 写者身份**：命令描述表项 14 `0x1BC100`（基址 `0x1BC020`）四字大端为 `[0x9F58D44B, 3, 0, 0x12EE6A]`，`0x12EE6A` 回调指针 raw BE 仅 `0x1BC10C`、LE 0、无直接 `ldi` 引用；即 D87B 写者仅 cmd 0x0E RX 完成回调。

## 纯函数与真实 B ROM Oracle（P1、O1–O2 PASS）

- **P1 纯模型 `pure_cb(d44e,d44b)`**：全 256×256=65536 组枚举——写 1 共 9216（B 组 `0x12EEBC` 6144 + C 组 `0x12EED4` 3072）、写 0 共 27648（`0x12EEC2` 18432 + `0x12EED8` 9216）、不改 D87B 28672；额外 SVC EB 次数分布 0/1/2 = 12288/40960/12288。真值表抽样：自然 `(0x40,0x40)→写 1`、D44B bit2 置位 `(0x40,0x44)→写 0`、`(0x80,0x80)→不改且额外 EB 1 次`、`(0x80,0x81)→不改且额外 EB 2 次`、`(0x00,0x03)→不改且尾触发 1 次`；`pure_header(1,0x31)=0` 对 `pure_header(0,0x31)=0x31`、slot 0x32 同理，非恒真。
- **O1 回调 Oracle**：真实 B ROM 零桩运行 `0x12EE6A..0x12EEF0` 共 13 组 D44E×D44B——覆盖 A/B/C/尾部分支、mode2 自然 `0x40/0x40`、`0x40/0x44`、`0x10/0x10`、`0x80/0x81` 双 EB；写点 PC 与写值精确匹配纯模型，未写组保持哨兵 D87B=`0xAA`，首 SVC 恒 `(0xD0,r4=3,r5=0x4000)`，额外 EB 次数与 `0x7000000A` bit4 对照一致；0 失配。
- **O2 读者 Oracle**：真实 B ROM `0x12E0F8` 6 组——D87B=0 时队列 slot `0x31/0x32` 原样写入 `DA84` 且路径含 `0x12E138`；D87B=`0x01/0x02/0x80/0xFF` 任意非 0 时全部路径含 `0x12E112`、不含 `0x12E138`、`DA84=0` 且首 SVC 为 `0xD2`；0 失配。

## 真实 A+B 桥动态（D1–D3 PASS）

沿用 R305/R306 既有默认关模型组合（`D300_CF=1/D300_CF_CIS22=1/D300_FW_STAGE=1/D300_SER50_IRQ=1/D300_TIMER_TICK=1/D300_TIMER_MS=2/D300_TIMER_LVL=0x12/D300_FW_DEV=1/D300_CTR5C_SPI_GATE_NATURAL=1/D300_FLASH=1/D300_EXPEED=1/D300_EXPEED_BUS_OTHER=1`）与 B tid7 跳板（显式替身，零帧/flag/RAM/IRQ 注入）；只读 B reglog PC 为 `0x12EE6A/0x12E112/0x12E140` 与 `stw 0x9F58D87B len=1`，A reglog 为 `0xAD2B0/0xACE90/0xAD112`。

- **D1 零回归与 D87B 自然写者**：`phase=spi`、`b_count=820`、`spi_xfers_n=469`、`error=None`、`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=355/wall_after_boot=0.808s`）、`hijack tries=1/prev_state=0x100004`；应答含 `0e03400000ae`，B `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`；settle 时 `D87B=0`，末态 `D87B=1`。回调 `0x12EE6A` 命中 1 次（r4=`0x11`）；`stw [0x9F58D87B]` 仅 2 行，PC 仅 `{0x40384,0x12EEBC}`（启动清零 + 自然写者），写 1 命中 1 次（`0x12EEBC new=0x1`），写 0 为 0 次。
- **D2 D87B 0→1 与头路径时序**：首次回调 `0x12EE6A` 步 19127378774 < 首次 D87B=1 写入步 19127379033 < 首次强制 0 路径 `0x12E112` 步 19128415209；`0x12E112` 共 106 次且全部步号晚于 D87B=1 写入；正常首读路径 `0x12E140` 共 24 次且首次步 13553849884 早于 D87B=1 写入。即 mode2 回调前头字节生产走正常槽读取，回调把 D87B 置 1 后头字节生产全部切到强制 0 路径（次数随 B reglog 降速时序变化，断言只校验次序与非空，不硬编码次数）。
- **D3 末态回灌与反事实**：末态 HMP `D44E=0x40/D44B=0x40` 回灌 `pure_cb` 得写 1@`0x12EEBC`（与 D1 自然写者实测一致）；若置 D44B bit2（`0x44`）则改写 0@`0x12EEC2`，若清 D44E bit6 则不改 D87B；`pure_header` 对 D87B=1 的 slot `0x31/0x32` 均强制 0，D87B=0 时分别原样给出 `0x31/0x32`，与 O2 一致且非恒真。

## 结论与边界

- **结论**：`[0x9F58D87B]` 的写者唯一是 cmd 0x0E RX 回调 `0x12EE6A`（表项 14 `0x1BC100`），其 D44E/D44B 位分支在 mode2 自然末态 `0x40/0x40` 下经 `0x12EEBC` 写 1。该字节是 `0x12E0F8` 帧首字节生产的总闸：D87B=0 时走 `0x12E636` 槽队列（可能是 `0x31/0x32`），D87B=1 时无条件经 `0x12E112` 写 `DA84=0` 并跳过队列。真实桥中回调前已有 24 次正常头路径、回调后 106 次全部为强制 0，且 D87B 保持 1 到末态；这把 R306 的「D87B 非 0 强制 0」静态分支落实为 mode2 后自然发生的门控。`0x31/0x32` 槽入队仍由 R301 的 Task 2 `0x1202C6/0x120322` 门槛决定，未改变 P1 开放状态。
- **边界**：静态为直接 `ldi`/对齐 raw/锚点窗口，不排除运行期计算跳转、寄存器间接或外部 DMA；动态只覆盖既有默认关模型组合 + B tid7 跳板的只读窗口，保留 R305/R306 的模型/跳板边界；不宣称 cmd0x31/0x32 自然发送、A↔B IPC 自然打通或 P1 已解决；P1 §一.1 仍 `[OPEN]`。
- **下一步**：追 Task 2 两处 `0x12E6F8` 入队 slot `0x31/0x32` 的上游门（`0x1202C6` bit7 置位、`0x120322` 分支、flag3 `0x200000`/`0x400000` 事件源），或转 §一.2/§一.3。

## 复现

```bash
python3 qemu-fr/tools/probe_r307_b_d87b_writer_closure_and_header_block.py
# 预期：SUMMARY pass=10 fail=0
```

## 验证记录（2027-01-01）

- `bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：30/30 PASS；`--spi-duplex`：PASS；`python3 qemu-fr/tools/probe_acpu_uarts.py`：7/7 PASS；`probe_r306_b_header_byte_to_a_rx_first_origin.py`：13/13 PASS。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`：474 个探针文件 0 FAIL / 76 条既有 WARN。
- `python3 qemu-fr/tools/audit_boundaries.py`：`source_sites=2678`/`env_total=694`/`device_vars=320`/`undocumented_device=32`（无 C/H/env 改动）。
- `python3 qemu-fr/tools/audit_docs.py --max-active-kb 100`：0 断链、0 oversized、0 重复标题；`check_upload_rules.py` PASS；未跑全量 `gate_all.sh`。
