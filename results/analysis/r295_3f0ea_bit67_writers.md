# Round 295：P1 §1 `[0x3F0EA]` bit6/bit7 写者/读门全集与自然零值

> 2027-01-01。纯只读探针，零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入。真实 A+B 桥沿用 R285–R294 配置与 B tid7 纯函数入口跳板（显式替身），不宣称自然双固件联动已经打通；P1 §1 仍 `[OPEN]`。

## 1. 选点与边界

R293/R294 已闭合 `[0x3F0EA]` bit1 writer1 下游门与 bit4/bit5 双边握手，并观测到自然桥末态 `0x30`（bit6/bit7 均 0）。本轮继续闭合同一字节高两位 bit6/bit7 的置位/清位/测试站点全集、bit6 条件门片、bit7 四写者与六读门、真实 ROM 零桩 Oracle、纯函数模型与真实 A+B 桥自然零值。

## 2. 静态扫描与门片锚定（S1–S2）

- **S1 写者/测试全集**：同页 `0x3F000..0x3F0FF` 426 个常量起点、62 个有效访问站点 = 19 位写者 + 43 位测试，无 full-byte store/load。bit6 置位仅 `0x8189C`（`borh #0x4,r0`，掩码 `0x40`）、清位仅 `0x818A0`（`bandh #0xb,r0`，掩码 `0xBF`）；bit7 置位仅 `0x81AD4`/`0x82374`（`borh #0x8` 对应 bit7），清位仅 `0x81F44`/`0x81FF0`（`bandh #0x7`，掩码 `0x7F`）。bit6 测试仅 `0xA143C`（`btsth #0x4,r1`），bit7 测试 6 处：`0x8BEBA/0x9F9F0/0xA48F2/0xA73A8/0xA7716/0xA8A2A`（均 `btsth #0x8`）；其余 13 个位写者不触 bit6/bit7。
- **S2 门片锚定**：`0x81892..0x818A0` 先取 `r0=0x3F0EA`，以 `r8&1` 决定 `0x8189C borh #0x4,r0`（置 bit6）或 `0x818A0 bandh #0xb,r0`（清 bit6），随后 `0x818A2` 调 `0xA142C`；`0xA143C btsth #0x4,r1` 按 `[0x3F0EA]` bit6 置/清 `[0x3FA95]` bit7（`borh #0x8`/`bandh #0x7`）。bit7 写者均以 `r=0x3F0EA` 指针：`0x81AD4` 位于 `0x81A2C` 函数，先 `0x81A98 btsth #0x8,r10` 测 `[0x45571]` bit7、`0x81AC6 borh #0x8,r10` 置位后至 `0x81AD4 borh #0x8,r9`；`0x82374` 位于 `0x82334` 函数，`0x8233A` 装 `r8=0x3F0EA`、`0x8233E` 装 `r9=0x3F40C`，经 `0x82372` 改 `[0x3F0EB]` 后由 `0x82374 borh #0x8,r8` 置 bit7；`0x81F44`/`0x81FF0` 直接 `bandh #0x7` 清 bit7。无 full-byte store/read。

## 3. 真实 ROM 零桩 Oracle 与纯函数（O1–O3、P1）

- **O1 启动清零**：真实 ROM `0x80506..0x80520` 写 6732 字（33665 步）覆盖 `[0x3F0EA]` 所在字 `0x3F0E8` 索引 58，目标字节与整字归 0（bit6/bit7 初值 0/0），哨兵 `0x3EFFC=0x11`、`0x45930=0x22` 保持。
- **O2 写者 Oracle**：`0x81892` 条件门 512 组（`r8&1=1` 得 `v|0x40`、`=0` 得 `v&0xBF`，分别经 `0x8189C`/`0x818A0`）；`0x8189C/0x818A0/0x81AD4/0x82374/0x81F44/0x81FF0` 六写者各 256 字节单步共 1536 组，分别得 `v|0x40`/`v&0xBF`/`v|0x80`/`v|0x80`/`v&0x7F`/`v&0x7F`；合计 2048 组 0 失配。
- **O3 读门 Oracle**：bit6 读门 `0xA1434..0xA1446` 512 组（初始 `[0x3FA95]=0x55/0xD5` × 256 字节）按 bit6=1 置 bit7、bit6=0 清 bit7，实际变化 256 组；bit7 六读门各 256 字节按 bit7 分到两支（每处 0/1 各 128 组）且不改内存；合计 2048 组 0 失配。
- **P1 纯函数**：`set6(v)=v|0x40`、`clr6(v)=v&0xBF`、`set7(v)=v|0x80`、`clr7(v)=v&0x7F`、`gate6(v,g)`；1024 组单步各 128 组改变、512 组 gate 中 256 组改变，全部保留 bits0..5；自然 `0x30` 高两位 0，反事实 `set6(0x30)=0x70`、`set7(0x30)=0xB0`、双置 `0xF0`、`clr6(0xF0)=0xB0`、`clr7(0xF0)=0x70`，`gate6(0x30,1)=0x70`、`gate6(0x70,0)=0x30`、`gate6(0xB0,0)=0xB0`、`gate6(0xB0,1)=0xF0`，置位幂等，非恒真。

## 4. 真实 A+B 桥只读（D1–D3，9 PASS）

桥配置沿用 R285–R294（`SpiDuplexBridge(runtime_a=2.45, reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None, a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0)`；B 侧沿用 R268 纯函数入口跳板）；`reglog-on-pc/pc2/pc3` 设为 `0x8189C/0x81AD4/0x82374`，`stw [0x3F0EA]` 长度 1。

- **D1 自然 5 行写者序**：桥 `phase=spi`、`b_count=785`、`spi_xfers_n=405`、`error=None`，`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=356/wall_after_boot=0.808s`），hijack tried=1/prev_state=0x100004，passive wall 12.892 s；`stw [0x3F0EA]` 精确 5 行，PC 顺序 `0x80518 → 0x8257E → 0x825C6 → 0x825E0 → 0x82600`，全部 old/new 高两位 `0xC0` 为 0（无任何 bit6/bit7 置位或清位行）。A HMP settle/末态 `[0x3F0EA]=0x00/0x30`、字 `0x3F0E8=0x00710068/0x00B03063`；reglog `0x8189C/0x81AD4/0x82374` 命中 0/0/0。严格只读。
- **D2 零回归**：线上应答仍含 `0e03400000ae`；B 末态 `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次。
- **D3 反事实**：settle `0x00`、末态 `0x30`；从末态回灌 `set6=0x70`、`set7=0xB0`、双置 `0xF0`，`clr6/clr7` 保持 `0x30`，高两位自然为 0 非恒真。

## 5. 边界与下一步

静态为同页 `0x3F000..0x3F0FF` 同函数常量传播窗口，不证明外部 DMA/未触发间接写者不可写；bit6 门片仅在 `r8&1` 分支内写目标，bit7 四写者均有各自条件入口，本窗口只证明这些写者/清位在自然 12.892 s 窗口内未写目标且自然末态高两位 0。P1 §1 仍 `[OPEN]`；下一步可继续 `[0x41A5E]` 选择器自然索引来源、`[0x44C92]` bit7、`[0x3F3FE]` bit1 等 P1 §1 上游，或 §一.2/§一.3。

## 6. 验证

- `probe_r295_3f0ea_bit67_writers.py`：**9 PASS / 0 FAIL**。
- `wsl_build.sh`（`-Werror`）：通过（默认路径零改动）。
- `d300_ab_bridge.py --spi-selftest`：30/30 PASS；`--spi-duplex`：PASS。
- `probe_acpu_uarts.py`：7/7 PASS；`probe_r294_3f0ea_bit45_handshake.py` 回归：9 PASS / 0 FAIL。
- `audit_assertions.py qemu-fr/tools`：0 FAIL；`audit_boundaries.py`/`audit_docs.py`/`check_upload_rules.py` 见本轮汇报；未跑全量 `gate_all.sh`。
