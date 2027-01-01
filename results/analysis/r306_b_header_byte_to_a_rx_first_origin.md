# Round 306：B 侧发送头字节 `[0x9F58DA84]` → `0x12E162` → UART3 段首来源闭合（P1 §一.1）

> 2027-01-01｜纯只读取证，零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入｜探针 `qemu-fr/tools/probe_r306_b_header_byte_to_a_rx_first_origin.py` **13 PASS / 0 FAIL**｜artifact `results/analysis/artifacts/r306_b_header_byte_to_a_rx_first_origin/r306_b_header_byte_to_a_rx_first_origin.json`｜P1 §一.1 仍 `[OPEN]`。

## 选点

R305 已闭合 A 侧 UART3 RX 记录链，并留下问题：B→A 帧的记录段首（`[0x41952]` 偏移 0，即 `0xACE86` 固定读入 d 的字节）为何恒为 `{00,01,05,07,09,0B,0D,10,12,29,45}`，而从不取到 `0x31/0x32`。本轮只读闭合 B 侧帧首字节来源：B 槽队列 → `0x12E636` 取头节点 `+8` 字节 → `0x12E0F8` 写 `[0x9F58DA84]` → `0x12E162` 写直接页 `0x61` 并踢 CTR5C `0x000B` → 桥接 `miso_latch` → A UART3 RDR。

## 一手规格依据

- Infineon FR60/FR80 硬件手册 Ch.6/8/15：FR 系列直接页寻址、CTR5C 传输控制、UART RDR/SSR；`dmovb` 写直接页与 `stb`/`ldub` 字节语义。
- 仓库 `docs/d300-open-source-references.md` 第一梯队来源；B ROM `data/B3000111.bin` 实际指令；A ROM `data/A3000111.bin` 既有 R305 记录/选择器链。

## 静态闭包（S1–S6 PASS）

- **S1 头字节缓冲的唯一引用/写点**：全 B ROM 直接 `ldi:32 #0x9F58DA84` 仅 3 处 `0x12E106/0x12E1A4/0x12E1FA`，raw BE 指针 3 处（均为同三条 `ldi+2` 立即数）、raw LE 0；写点仅 `0x12E0F8` 内 3 条 `stb`：`0x12E112`（D87B≠0 时写 0）、`0x12E140`（首读非 0 直存）、`0x12E158`（等待后次读取值存），无第四写者。
- **S2 生产者 `0x12E0F8`**：`0x12E0FE` 取 `[0x9F58D87B]`，`0x12E10C cmp #0`/`0x12E10E beq→0x12E12A`；D87B≠0 走 `0x12E110 ldi #0,r0`+`0x12E112 stb r8,r0`→`0x12E126 bra→0x12E15A`；D87B=0 时 `0x12E138 call 0x12E636`，`r4!=0` 经 `0x12E140 stb` 写入后 `0x12E154 call:d 0x12E636` 再 `0x12E158 stb` 写入次读。
- **S3 发送器 `0x12E162`**：`0x12E16A ldi #2`+`0x12E172 stb` 置 `[0x9F58DA85]=2`；`0x12E19A ldi #1`+`0x12E1A2 stb` 置 `[0x9F58DA86]=1`；`0x12E1A4 ldi #DA84,r12`、`0x12E1AA ldub r12,r13`、`0x12E1AC dmovb #97` 写直接页 `0x61`；随后 `0x12E1B6 ldi #0xB`、`0x12E1B8 ldi #0x5C003000`、`0x12E1BE sth` 踢 CTR5C 1 字节传输。
- **S4 队列结构与 `0x12E636`**：`0x12E602..0x12E626` 初始化循环对 `0x9F58D508+slot*12` 逐槽把 `slot=0..0x45` 写入节点 `+8`（`0x12E61A ldi #8,r13`、`0x12E61C stb r5,r4`）；`0x12E636` 经 `0x124F4E` 判链表空，非空从 `[0x9F58D500+4]` 取头节点并 `0x12E65E ld r8,r0`/`0x12E660 ldi #8,r13`/`0x12E662 ldub r0,r5` 返回 `[node+8]`；`0x12E6F8` 以 `slot*12` 取节点、`0x124F5A` 入链后 `0x12E72E borh #8` 置节点 `+9` 的 0x80 位。
- **S5 协议 TX 状态机多写点**：`0x12E2EE..0x12E2F4` 把 DA84 复制到帧头缓存 `[0x9F58DA7C]`；`0x12F7C6`/`0x12F800` 写 `0x61=0`；`0x12F854` 写数据载荷 `[0x9F58DA81]`；`0x12F8C2 eor` 以 `~0 - len` 生成反码后 `0x12F8D6` 写校验尾字节（动态窗口中的 `0xFE` 来源）；这些写点都不是 `[0x9F58DA84]` 写者。
- **S6 槽池覆盖 0x31/0x32**：初始化循环上限 `0x46`（slot 0x00..0x45），因此节点 `+8` 静态可取值为 0x00..0x45，包含 `0x31/0x32`；队列→DA84→`0x61` 通道在结构上可传这两个值，只是自然运行没有把它们入队。
- **P1 纯函数**：`pure_header(d87b,q1,q2)` 7 组真值表——D87B≠0 恒 0；D87B=0 且首读非 0 取首读；首读 0 取次读；自然槽集合 `NATURAL_SLOTS` 产生 11 个首字节无 `0x31/0x32`，加入这两个槽后扩为 13 值（非恒真）。

## 真实 B ROM Oracle（O1–O3 PASS）

- **O1 `0x12E162`**：6 组 DA84=`00/01/31/32/45/FF`，运行到 `0x12E1AE`，`mem[0x61]` 精确等于 DA84，`[DA85]=2`、`[DA86]=1`、首 SVC 为 `(r12=0xD1,r4=3)`；0 失配。
- **O2 `0x12E636`**：6 组非空链表 slot=`00/01/0D/31/32/45`，运行到 `0x12E670`，返回 `r4==slot` 且路径经过 `0x12E65C`；0 失配（`0x31/0x32` 可原样返回）。
- **O3 `0x12E0F8`**：5 组——D87B=0 且队列头节点 `+8` 为 `0x31/0x32/0x45/0x00` 时 DA84 精确写入同值（`0x00` 场景走等待后二次读）；D87B=1 时绕过 `0x12E138` 在 `0x12E112` 强制写 0；0 失配。

## 真实 A+B 桥动态（D1–D3 PASS）

沿用 R305 既有默认关模型组合（`D300_CF=1/D300_CF_CIS22=1/D300_FW_STAGE=1/D300_SER50_IRQ=1/D300_TIMER_TICK=1/D300_TIMER_MS=2/D300_TIMER_LVL=0x12/D300_FW_DEV=1/D300_CTR5C_SPI_GATE_NATURAL=1/D300_FLASH=1/D300_EXPEED=1/D300_EXPEED_BUS_OTHER=1`）与 B tid7 跳板（显式替身，零帧/flag/RAM/IRQ 注入）；只读 B reglog PC 为 `0x12E158/0x12E6F8/0x12E162` 与 `stw 0x9F58DA84 len=1`，A reglog 为 `0xAD2B0/0xACE90/0xAD112`。

- **D1 零回归与 B 侧自然队列**：`phase=spi`、`settle.ok=true`、`hijack tries>=1`、应答含 `0e03400000ae`、B `D44B=40/mode=2/t7_state=0x100004/done=0`。`0x12E6F8` 入队 15 次，槽集合 `{0x01,0x05,0x07,0x09,0x0B,0x0D,0x10,0x12,0x29,0x45}`（无 `0x31/0x32`）；DA84 的 `stw` 写者 PC 仅 `{0x40384,0x12E112,0x12E140,0x12E158}`，其中 `0x12E140` 非零写值集合与入队槽集合**完全一致**；`0x12E158`/`0x12E112` 写 0。
- **D2 A 侧记录段首与 B 流对照**：本次 B reglog 降速窗口下 A `0xAD2B0` 共 413 字节 / 24 段，段内 idx 连续 0 缺口，`0xACE90` d 写入 24 次等于 24 段首字节序列；段首集合 12 个 = 11 个 DA84 写值（`{00,01,05,07,09,0B,0D,10,12,29,45}`）加协议校验尾字节 `0xFE`；段首无 `0x31/0x32`。A 全记录字节序列是 B CTR5C TX 755 字节流的有序子序列（`True`）；B TX 中 `0x31` 6 次、`0x32` 1 次，全部出现在 `st≠0x01` 的协议载荷状态（`st=0x09`/`0x08`），无一次作为帧首。段数随 B reglog 降速时序变化（R305 无 B reglog 为 36 段），断言不硬编码段数。
- **D3 非恒真链路反事实**：自然段首 `0x01→` A 选择器 k1→回调 `0x82572`；若 B 槽队列把 slot `0x31/0x32` 入队，纯模型/O3 已证 DA84 可写为 `0x31/0x32`，A 选择器分别路由 k5→`0x82632`、k6→`0x82650`；自然槽集合不含 `0x31/0x32`，三条回调目标互异。

## 结论与边界

- **结论**：R305 的自然记录段首字节集合（及其中永不出现 `0x31/0x32`）直接由 B 侧槽队列入队集合决定：`0x12E6F8` 自然只入队 10 个槽 `{01,05,07,09,0B,0D,10,12,29,45}`，`0x12E636`→`0x12E0F8` 原样把槽号写到 `[0x9F58DA84]`（另加 D87B/空队列时的 0），`0x12E162` 原样送 `0x61`，经桥接 `miso_latch` 成为 A UART3 RX 记录偏移 0。B 协议 TX 载荷中确实出现 `0x31/0x32`（R303/R301 的 cmd0x31/cmd0x32 数据），但它们在帧内位于非首字节位置，A 固定偏移 0 读取器 `0xACE86` 取不到。`0x31/0x32` 槽入队由 R301 定位的 Task 2 路径 `0x1202C6`/`0x120322` 门槛控（当前自然窗口未触发），不是通道故障。
- **边界**：静态为直接 `ldi`/对齐 raw/锚点窗口，不排除运行期计算跳转、寄存器间接或外部 DMA；动态只覆盖既有默认关模型组合 + B tid7 跳板的只读窗口，保留 R305 的模型/跳板边界，不宣称 cmd0x31/0x32 自然发送、A↔B IPC 自然打通或 P1 已解决；P1 §一.1 仍 `[OPEN]`。
- **下一步**：追 Task 2 两处 `0x12E6F8` 入队 slot `0x31/0x32` 的上游门（R301 已定位 `0x1202C6` bit7 置位、`0x120322` bit7 分支及 flag3 `0x200000`/`0x400000` 事件源），或 `0x12E0F8` 的 D87B 自然写者，或转 §一.2/§一.3。

## 复现

```bash
python3 qemu-fr/tools/probe_r306_b_header_byte_to_a_rx_first_origin.py
# 预期：SUMMARY pass=13 fail=0
```

## 验证记录（2027-01-01）

- `bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：30/30 PASS；`--spi-duplex`：PASS；`python3 qemu-fr/tools/probe_acpu_uarts.py`：7/7 PASS；`probe_r305_a_uart3_rx_record_selector_origin.py`：12/12 PASS。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`：473 个探针文件 0 FAIL / 76 条既有 WARN。
- `python3 qemu-fr/tools/audit_boundaries.py`：`source_sites=2678`/`env_total=694`/`device_vars=320`/`undocumented_device=32`（无 C/H/env 改动）。
- `python3 qemu-fr/tools/audit_docs.py --max-active-kb 100`：0 断链、0 oversized、0 重复标题；`check_upload_rules.py` PASS；未跑全量 `gate_all.sh`。
