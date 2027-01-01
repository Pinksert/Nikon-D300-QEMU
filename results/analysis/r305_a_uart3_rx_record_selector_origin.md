# Round 305：A 侧 UART3 RX 记录缓冲到选择器的来源闭合（P1 §一.1）

> 2027-01-01｜纯只读取证，零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入｜探针 `qemu-fr/tools/probe_r305_a_uart3_rx_record_selector_origin.py` **12 PASS / 0 FAIL**｜artifact `results/analysis/artifacts/r305_a_uart3_rx_record_selector_origin/r305_a_uart3_rx_record_selector_origin.json`｜P1 §一.1 仍 `[OPEN]`。

## 选点

R304 已闭合 A 侧派发器 `0xAD112` 的「选择器 `[0x41A5E]` → 命令表 `+3` k → 回调槽」路由，但真实桥自然选择器流 26 个值中无 `0x31/0x32`，`0x82632/0x82650` 命中 0/0。本轮承接 R299 留下的 `[0x4184A]` 记录索引、`0xAD662` 字节源、`[0x3F078]` 注册上游，闭合 UART3 RX 记录缓冲链，解释为什么自然选择器永远取不到 `0x31/0x32`。

## 一手规格依据

- Infineon FR60/FR80 硬件手册 Ch.6/8/15：FR 系列 UART SSR bit3=RDRF、RDR 位于基址+7；`dmovh`/`extub` 读取低字节。
- 仓库 `docs/d300-open-source-references.md` 第一梯队：FR60/FR80 硬件手册、TOPPERS/ASP µITRON 语义；A ROM `data/A3000111.bin` 实际指令。

## 静态闭包（P1、S1–S4 PASS）

- **记录索引 `[0x4184A]`**：直接引用仅 4 处 `0xACE58/0xAD03A/0xAD264/0xAD29C`，4 字节对齐 raw BE/LE 指针 0；唯一复位 `0xACE58 ldi #0x4184A,r12; 0xACE5C ldi #0,r0; 0xACE5E sth r12,r0`；唯一递增 `0xAD35C lduh r8,r0; 0xAD35E add #1,r0; 0xAD360 sth r8,r0`。`[0x4184C]` 3 处、`[0x4184E]` 5 处。
- **RX ISR `0xAD28E`**：`0xAD2A0 lduh r8,r0` 取 idx → `0xAD2A2 call 0xAD662` 取字节 → `0xAD2A8 r13=0x41952`、`0xAD2AC r12=0x41A5B` → `0xAD2B0 stb r0,r4` 写入 `[0x41952+idx]`。`0xAD662`：`0xAD666` 读 `[0x90]`、`0xAD66A btstl #0x8` 测 bit3、`0xAD674 dmovh #150` 读 `[0x96..97]`、`0xAD676 mov r13,r4`、`0xAD678 ret:d` 延迟槽 `0xAD67A extub r4` 返回 `[0x97]`（UART3 RDR）低字节。
- **回调注册 `0xAD5EA`**：仅 `cmp #1,r4` 相等时把 `0xAD28E` 写入 `[0x3F078]`，否则 `0xAD648..0xAD64A` 清 0。直接调用 3 处：`0xACC68`（延迟槽 `0xACC6E ldi #1,r4` 安装）、`0xACC84`（延迟槽 `0xACC8A ldi #2,r4` 清除）、`0xAD1EE`（延迟槽 `0xAD1F0 ldi #1,r4` 安装）。`[0x3F078]` 直接引用仅 `0xAD5EA` 与分发器 `0x80DBA`。
- **固定首字节读取与选择器状态机**：`0xACE86 ldi #0x41952,r12; 0xACE8A ldub r12,r0` 固定读偏移 0（不带 idx），`0xACE90 stb r9,r0` 写 d=`[0x41A5D]`；`0xACEAC`：c=`[0x41A5C]` 非零 → 状态 1、`[0x41A5E]=c`；否则 d=`[0x41A5D]` ∈ 1..0x4F → 状态 2、`[0x41A5E]=d`；d=0 或 >0x4F → 状态 0、`[0x41A5E]=0`。
- **纯函数 P1**：`pure_selector(c,d)` 精确复现上述状态机；自然首字节 `0x01→选择器 1→k1→0x82572`；若首字节改 `0x31` 则 `0x31→k5→0x82632`，改 `0x32` 则 `0x32→k6→0x82650`；c=`0x45` 时 d=`0x31` 被 c 覆盖。反事实均改变路由（非恒真）。

## 真实 ROM Oracle（O1–O4 PASS）

- **O1 `0xAD662`**：8 组（`[0x90]` bit3 0/8 × `[0x97]`=0x31/0x32/0x01/0xFF）0 失配；最终返回值恒为 `[0x97]` 低字节；bit3=1 路径额外经过 `0xAD66E`，bit3=0 不经过。
- **O2 `0xAD28E` 至 `0xAD2B0`**：6 索引（0/1/2/0x31/0x32/0x4F）×3 字节（0x31/0x32/0x5A）=18 组 0 失配；RDR 字节精确写入 `[0x41952+idx]`；idx=0x31/0x32 时只写记录偏移 0x31/0x32，记录首字节 `[0x41952]` 保持 0；仅 idx=0 才写首字节。
- **O3 索引小片**：`0xAD35C..0xAD362` 对 idx∈{0,1,2,0x31,0x32,0x4F,0xFF,0x7FFE} 精确 +1（含 16 位回绕）；`0xACE58..0xACE60` 对 idx∈{1,0x31,0x1234,0xFFFF} 精确清 0；0 失配。
- **O4 选择器状态机**：c×d 7×7=49 组（含 0x31/0x32 与边界 0x4F/0x50）全部匹配：状态与 `[0x41A5E]` 选择器均按纯模型写入；0 失配。

## 真实 A+B 桥动态（D1–D3 PASS）

沿用 R304 既有默认关模型组合（`D300_CF=1/D300_CF_CIS22=1/D300_FW_STAGE=1/D300_SER50_IRQ=1/D300_TIMER_TICK=1/D300_FW_DEV=1/D300_CTR5C_SPI_GATE_NATURAL=1/D300_FLASH=1/D300_EXPEED=1/D300_EXPEED_BUS_OTHER=1`）与 B tid7 纯函数入口跳板（显式替身，零帧/flag/RAM/IRQ 注入），仅 3 个只读 reglog PC（`0xAD2B0/0xACE90/0xAD112`）与 `stw 0x41A5B len=5`。

- **D1 零回归**：`phase=spi`、`settle.ok=true`、`hijack tries=1`、应答含 `0e03400000ae`、B `D44B=40/mode=2/t7_state=0x100004/done=0`；A reglog `0xAD2B0=561`、`0xACE90=36`、`0xAD112=31`；HMP settle/末态 `[0x41A5B..F]` 与 `[0x41A5E]` 均已写入。
- **D2 UART3 RX 记录自然轨迹**：
  - `0xAD2B0` 共写 **561 字节 / 36 段**，段内 idx 从 0 连续递增、缺口 0；各段长度 `[8,11,11,27,6,16,8,10,23,8,38,25,14,31,55,10,6,13,11,6,38,23,8,16,31,9,8,31,9,26,8,6,1,1,1,8]`。
  - `0xACE90` d 写入 **36 次**，其值序列与 36 段首字节序列**完全一致**（`[1,0,1,1,1,1,1,7,7,41,5,69,69,69,69,11,16,18,9,13,13,...,0]`，36 项）。
  - 首字节集合 11 个：`{0x00,0x01,0x05,0x07,0x09,0x0B,0x0D,0x10,0x12,0x29,0x45}`，**无 0x31/0x32**。
  - 记录中 `0x31/0x32` 出现 **7 处且全部在非零偏移**：段 0 的偏移 2/3/4 各 0x31（首段 `0103313131680000`）、段 6 的偏移 2/3/4 各 0x31、段 14 的偏移 1 为 0x32（段首 `45320000...`）。它们位于帧头/载荷区域，不是固定读取的偏移 0。
- **D3 选择器来源分解与反事实**：
  - `[0x41A5E]` 观测 26 个值 = c 非零集合 15 个 ∪ d 集合 11 个，交集 0、并集相等；c/d/选择器集合均无 0x31/0x32。
  - 自然首段首字节 `0x01→选择器 1→k1→回调 0x82572`；若首字节改 0x31→k5→0x82632，或把段 14 偏移 1 的 0x32 移到首字节→k6→0x82650，均改变目标（非恒真）。
  - 派发器 `0xAD112` 命中 31 次。

## 结论与边界

- **结论**：R304 的 `0x31/0x32` 选择器零命中，以及 R303 的 B 侧 cmd0x32 0 派发，不是选择器状态机或记录缓冲故障，而是 A 侧 UART3 RX 自然记录流的**首字节从不为 0x31/0x32**：B 帧中的 `0x31×3`（首段/段 6 偏移 2..4）与 `0x32`（段 14 偏移 1）只作为非零偏移载荷到达；而 `0xACE86` 固定只读 `[0x41952]` 偏移 0 作为 d，`0xACEAC` 又只从 c 或 d 取选择器。于是自然选择器流恒不含 0x31/0x32，`0x82632/0x82650` 恒不执行。
- **边界**：静态为直接 `ldi`/对齐 raw/直线锚点窗口，不排除运行期外部 DMA 或计算跳转改写；动态只覆盖既有默认关模型组合 + B tid7 跳板的只读窗口，只证明窗口内记录首字节分布，不宣称 cmd31/32 自然发送或 A↔B IPC 自然打通；P1 §一.1 仍 `[OPEN]`。
- **下一步**：追 B→A UART3 帧的首字节为何是 `0x01/0x45/0x07/0x0D/...`（B 侧发送缓冲 `0x9F58D97C` 与帧封装首字节写者），或定位能产生首字节 `0x31/0x32` 的发送路径/保存位 c 自然路径；或转 §一.2/§一.3。

## 复现

```bash
python3 qemu-fr/tools/probe_r305_a_uart3_rx_record_selector_origin.py
# 预期：SUMMARY pass=12 fail=0
```

## 验证记录（2027-01-01）

- `bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：30/30 PASS；`--spi-duplex`：PASS；`python3 qemu-fr/tools/probe_acpu_uarts.py`：7/7 PASS。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`：472 个探针文件 0 FAIL / 76 条既有 WARN。
- `python3 qemu-fr/tools/audit_boundaries.py`：`source_sites=2678`/`env_total=694`/`device_vars=320`/`undocumented_device=32`（无 C/H/env 改动）。
- `python3 qemu-fr/tools/audit_docs.py --max-active-kb 100`：0 断链、0 oversized、0 重复标题；`check_upload_rules.py` PASS；未跑全量 `gate_all.sh`。
