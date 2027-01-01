# Round 293：P1 §1 `[0x3F0EA]` bit1 写者全集、setter/clear 门与真实桥只读

> 2027-01-01。纯只读探针，零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入。真实 A+B 桥沿用 R285–R292 配置与 B tid7 纯函数入口跳板（显式替身），不宣称自然双固件联动已经打通；P1 §1 仍 `[OPEN]`。

## 1. 选点与边界

`[0x3F0EA]` bit1 是 writer1 门 `0xADF7C ldi #0x3F0EA,r0` / `0xADF80 btstl #0x2,r0` 直接读取的字节位。R133 只列出 4 个直接写站点，未闭合同页别名、all-bit1 写者与自然值。本轮以同页 `0x3F000..0x3F0FF` 常量起点做函数内常量传播，补齐 19 位写者与 43 位测试，并以真实 ROM 零桩 Oracle 和真实 A+B 桥只读交叉验证。

## 2. 静态扫描（S1–S3）

- **S1 引用**：A ROM 中 `#0x3F0EA` 直接引用 52 条，全部为 `ldi:20 #0x3F0EA,rX`；同页常量起点 426 条；大端/小端 raw 4 字节指针均 0。
- **S2 站点**：有效访问站点 62 = 19 位写者 + 43 位测试，无 full-byte store/load。bit1 置位仅 `0x81BC6`、`0x822F8`（均为 `borl #0x2,r0`）；清位仅 `0x8257E`（`bandl #0xd,r8`，掩码 `0xFD`）。bit1 位测试共 21 处：`0x81604/0x81626/0x816DA/0x81C0E/0x81CF6/0x81E40/0x81EBE/0x8B560/0x8C87E/0x8F19E/0x8F1D8/0x8F340/0x92F06/0x93D64/0x93FAC/0x9882C/0x9AE46/0x9BCDA/0xA15C4/0xA61F0/0xADF80`；其余 16 个位写者不触及 bit1，另 22 个测试不测 bit1。
- **S3 门片**：setter1 `0x81BB8..0x81BC6` 以 `[r14-4]` bit4 为条件（`0x81BB8 ld #-4,r0` / `0x81BBA ldi:8 #0x10,r1` / `0x81BBC and` / `0x81BBE cmp` / `0x81BC0 bne cc=3,*8`），bit4=1 时执行 `0x81BC2 ldi:20 #0x3F0EA,r0` + `0x81BC6 borl #0x2,r0`；setter2 `0x822F2..0x822F8` 为 task 入口相关回调（`0x81510 ldi #0x822F2,r6` 注册），无条件 `borl #0x2`；唯一清位 `0x82574 ldi #0x3F0EA,r8` + `0x8257E bandl #0xd,r8`。writer1 读门 `0xADF7C..0xADF80` 直接测 bit1。

## 3. 真实 ROM 零桩 Oracle 与纯函数（O1–O3、P1）

- **O1 启动清零**：真实 ROM 执行 `0x80506..0x80520` 写 6732 字（33665 步，首 `0x3F000`、末 `0x4592C`），覆盖 `[0x3F0EA]` 所在字 `0x3F0E8` 索引 58，目标字节与整字归 0；区外哨兵 `0x3EFFC=0x11`、`0x45930=0x22` 保持。
- **O2 setter**：setter1 门片段 `0x81BB8..0x81BD6` 对 `bit4×256`（512 组）执行：bit4=1 走 `0x81BC2/0x81BC6` 置 bit1，bit4=0 跳过保持原值；setter2 片段 `0x822F2..0x822FA` 256 组恒得 `v|2`；共 768 组全 0 失配。
- **O3 clear**：唯一清位点 `0x8257E` 256 组恒得 `v&0xFD`，bit1 恒 0，0 失配。
- **P1 纯函数**：`setter1(v,gate)=v|2 if gate else v`、`setter2(v)=v|2`、`clear(v)=v&~2`；1024 组合中 384 组改变 bit1，结果互异。反事实 `gate=0` 不置位、`gate=1`/setter2 置位、clear 后仅 `gate=1`/setter2 可再置位，非恒真。

## 4. 真实 A+B 桥只读（D1–D3，10 PASS）

桥配置沿用 R285–R292（`SpiDuplexBridge(runtime_a=2.45, reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None, a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0)`；B 侧沿用 R268 纯函数入口跳板 `r268.build_pure_tramp(((0x17A60E,None),(0x17AC50,0)))` 与 `r268.hijack_blocked_task(gb,B_TID7_TCB=0x68000244,6,tramp)`）。`reglog-on-pc/pc2/pc3` 仅支持三个 PC，探针设为 `0x81BC6/0x822F8/0xADF80`；`stw-addr=0x3F0EA len=1`。

- **D1 自然写/读**：桥 `phase=spi`、`b_count=785`、`spi_xfers_n=405`、`error=None`，`settle.ok=true`，hijack 命中；`stw [0x3F0EA]` 仅 5 行，PC ∈ `{0x80518,0x8257E,0x825C6,0x825E0,0x82600}`（启动清零 + 清 bit1 + 三个不触 bit1 写者），末行 bit1=0；A HMP settle `[0x3F0EA]=0x00`、字 `0x3F0E8=0x00710068`；末态 `[0x3F0EA]=0x30`、字 `0x00B03063`；reglog `0x81BC6/0x822F8/0xADF80` 命中 `0/0/0`。严格只读，无 RAM/flag/IRQ/协议帧注入。
- **D2 零回归**：线上应答含 `0e03400000ae`；B 末态 `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒 1 次。
- **D3 末态回灌**：末态 `0x30` 中 bit1 已为 0；`gate=0` 保持 `0x30`，`gate=1`/setter2 得 `0x32`；clear 得 `0x30`；clear 后再置位仍 `0x32`，与自然 `0x30` 相反，非恒真。

## 5. 边界与下一步

静态扫描为同页常量传播窗口，不证明外部 DMA/未触发间接写者不可写；自然窗口 bit1=0（末态 `0x30` 的 bit1 仍为 0），两个 setter 与 `0xADF80` 读门在窗口内均 0 命中，不宣称自然双固件联动打通。P1 §1 仍 `[OPEN]`；下一步继续保留 `[0x44C92]` bit7、`[0x3F3FE]` bit1 等 P1 §1 上游，以及 §一.2 按键事件环与 §一.3 辅助 DMA。

## 6. 验证

- `probe_r293_3f0ea_bit1_writer_chain.py`：**10 PASS / 0 FAIL**。
- `wsl_build.sh`（`-Werror`）：通过（默认路径零改动）。
- `d300_ab_bridge.py --spi-selftest`：30/30 PASS；`--spi-duplex`：PASS（`phase=spi`、`b_count=56`、`xfers=25`、`cmd02_windows=2`，checksum steady `0xFF`）。
- `probe_acpu_uarts.py`：7/7 PASS；`probe_r292_40042_bit1_writer_chain.py` 回归：10 PASS / 0 FAIL。
- 未跑全量 `gate_all.sh`。
