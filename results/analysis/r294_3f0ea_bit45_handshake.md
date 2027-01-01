# Round 294：P1 §1 `[0x3F0EA]` bit4/bit5 双边握手门、handler 表注册与真实桥自然汇合

> 2027-01-01。纯只读探针，零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入。真实 A+B 桥沿用 R285–R293 配置与 B tid7 纯函数入口跳板（显式替身），不宣称自然双固件联动已经打通；P1 §1 仍 `[OPEN]`。

## 1. 选点与边界

R293 已闭合 `[0x3F0EA]` bit1 writer1 下游门并观测到自然桥末态 `0x30`（bit4/bit5 均 1）。本轮承接任务主线中的「`[0x3F0EA]` bit4/bit5 双边握手」，闭合两位置的唯一置位点、互测点、无清位点、handler 表注册/分派链、真实 ROM 握手 Oracle、纯函数顺序模型与真实 A+B 桥动态 5 行写者序列。

## 2. 静态扫描与 handler 链（S1–S3）

- **S1 写者/测试全集**：同页 `0x3F000..0x3F0FF` 426 个常量起点、62 个有效访问站点 = 19 位写者 + 43 位测试，无 full-byte store/load。bit4 置位点仅 `0x825E0`（`borh #0x1,r4`，掩码 `0x10`），bit5 置位点仅 `0x82600`（`borh #0x2,r4`，掩码 `0x20`）；二者均无任何清位写者；bit4 位测试仅 `0x8260A`（`btsth #0x1,r4`），bit5 位测试仅 `0x825EA`（`btsth #0x2,r4`）；其余 17 个位写者均不触 bit4/bit5。
- **S2 handler 表注册与分派**：`0xAD144..0xAD16C` 在 `[0x3F15C]` 依次写入 `0x82572`（索引 4）、`0x825DC`（索引 8）、`0x825FC`（索引 12）、`0x8261C`（索引 16）；`0xAD112..0xAD13E` 以 `[0x41A5E]` × 12 定位 `0xE6908+3` 取表索引，再查 `[0x3F15C + index*4]` 并 `call r0`（同 cmd 0x32 的指示表分派链）。
- **S3 握手门片**：`0x825DC` 置 bit4 并清零 `[0x3F164]`，随后 `0x825EA btsth #0x2,r4` 测对端 bit5；未置位则 `0x825EC` 走向 `0x825FA ret`，已置位则执行 `0x825EE..0x825F8`（`ldi:8 #9,r4` / `ldi:20 #0x1000,r5` / `int #0x40`）。`0x825FC` 置 bit5 并清零 `[0x3F168]`，随后 `0x8260A btsth #0x1,r4` 测对端 bit4；已置位则执行 `0x82618 int #0x40`，否则 `0x8261A ret`。

## 3. 真实 ROM 零桩 Oracle 与纯函数（O1–O2、P1）

- **O1 启动清零**：真实 ROM `0x80506..0x80520` 写 6732 字（33665 步）覆盖 `[0x3F0EA]` 所在字 `0x3F0E8` 索引 58，目标字节与整字归 0（bit4/bit5 初值均为 0），哨兵 `0x3EFFC=0x11`、`0x45930=0x22` 保持。
- **O2 握手 Oracle**：对 `0x825DC` 与 `0x825FC` 各 256 字节（共 512 组）执行真实 ROM 片段：H4 恒得 `v|0x10`，仅当输入 bit5=1（128 组）到达 `0x825F8 int #0x40`；H5 恒得 `v|0x20`，仅当输入 bit4=1（128 组）到达 `0x82618 int #0x40`；命中 int 时向量均为 `(r4=9, r5=0x1000)`，`[0x3F164]`/`[0x3F168]` 恒清零，0 失配。
- **P1 纯函数**：`set4(v)=v|0x10`、`set5(v)=v|0x20`，互测 `sig4(v)=bool(v&0x20)`、`sig5(v)=bool(v&0x10)`。512 个单步输入中 bit4/bit5 各 128 组改变；1024 组顺序组合（45/54 两序 × 256）均收敛到 `v|0x30`，每序第二步 512 次互测全部成功，第一步仅对端已置位才成功；从清零态重放 `00 → 10(sig=False) → 30(sig=True)`（45 序）与 `00 → 20(sig=False) → 30(sig=True)`（54 序），`0x30` 下再置位幂等，置位方向与互测先后相反非恒真。

## 4. 真实 A+B 桥只读（D1–D3，9 PASS）

桥配置沿用 R285–R293（`SpiDuplexBridge(runtime_a=2.45, reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None, a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0)`；B 侧沿用 R268 纯函数入口跳板）；`reglog-on-pc/pc2/pc3` 设为 `0x825DC/0x825EA/0x8260A`，`stw [0x3F0EA]` 长度 1。

- **D1 自然 5 行写者序**：桥 `phase=spi`、`b_count=785`、`spi_xfers_n=405`、`error=None`，`settle.ok=true`，hijack 命中；`stw [0x3F0EA]` 精确 5 行，PC 顺序为 `0x80518 → 0x8257E → 0x825C6 → 0x825E0 → 0x82600`；`0x825E0` 把 bit4/bit5 由 `00` 变 `10`，`0x82600` 把 `10` 变 `30`（自然双边握手完成）。A HMP settle/末态 `[0x3F0EA]=0x00/0x30`、字 `0x3F0E8=0x00710068/0x00B03063`；reglog `0x825DC/0x825EA/0x8260A` 各命中 1 次，测试点 `r4=0x3F0EA`。严格只读，无 RAM/flag/IRQ/协议帧注入。
- **D2 零回归**：线上应答仍含 `0e03400000ae`；B 末态 `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次。
- **D3 反事实与汇合**：settle `0x00`、末态 `0x30`；从清零态重放 45 序 `00→10(sig=False)→30(sig=True)`、54 序 `00→20(sig=False)→30(sig=True)`，两条顺序汇合到同一 `0x30`；在 `0x30` 再执行置位幂等，互测先后与中间态不同，非恒真。

## 5. 边界与下一步

静态为同页 `0x3F000..0x3F0FF` 同函数常量传播窗口，不证明外部 DMA/未触发间接写者不可写；扫描到的集合内 bit4/bit5 无清位写者，一旦置位在窗口内呈粘滞，但本窗口只证明 A 侧写入与互测中断向量 `(9,0x1000)`，不证明 B 侧为自然触发源，也不宣称自然双固件联动打通。P1 §1 仍 `[OPEN]`；下一步可继续 `[0x3F0EA]` bit6/bit7 或 `[0x41A5E]` 选择器自然索引来源，以及 `[0x44C92]` bit7、`[0x3F3FE]` bit1 等 P1 §1 上游与 §一.2/§一.3。

## 6. 验证

- `probe_r294_3f0ea_bit45_handshake.py`：**9 PASS / 0 FAIL**。
- `wsl_build.sh`（`-Werror`，990 目标）：通过（默认路径零改动）。
- `d300_ab_bridge.py --spi-selftest`：30/30 PASS；`--spi-duplex`：PASS（`phase=spi`、`b_count=56`、`xfers=25`、`cmd02_windows=2`，checksum steady `0xFF`）。
- `probe_acpu_uarts.py`：7/7 PASS；`probe_r293_3f0ea_bit1_writer_chain.py` 回归：10 PASS / 0 FAIL。
- 未跑全量 `gate_all.sh`。
