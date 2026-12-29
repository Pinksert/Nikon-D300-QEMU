# Round 159：0x8ECA8 之后补送 A UART1 RX 字节 → writer B（0x8ECCC→0x8ECFE）首次自然置位 flag7 `0x2000` → Task4 唤醒 → 0x8C600 set_flag1 `0x8000` → Task1 越过 `0x8C79C` 并走完主函数自终止

> 探针：`qemu-fr/tools/probe_r159_flag7_2000_late_uart1_unlock.py`，**15 PASS / 0 FAIL**（静态 6 + 动态 8 + 汇总 1；20 个 90 s 运行，并发 6）。
> 工件：`results/analysis/artifacts/r159_flag7_2000_late_uart1_unlock/r159_flag7_2000_late_uart1_unlock.json`。
> 模型/工具改动：`qemu-fr/tools/d300_ab_bridge.py` 新增 3 个**默认关闭**的诊断注入参数 `a_uart1_late_pairs=0` / `a_uart1_late_start_s=40.0` / `a_uart1_late_period_s=2.0`（默认 `range(0)` 零改动；初始 7 对 UART1 字节循环保持原样）。**未改 QEMU C 模型**、未改默认 env、未做 RAM poke、未新增合成 B 字节。
> 类型：静态反汇编 + R154 `g4b`（`D300_A_D582=1`）+ 桥接器默认 env（已含 `D300_A_D592=1`、`D300_A_UART1_IRQ=1`）90 s 动态取证；未跑全量 `gate_all.sh`。

## 1. 背景与前提校正

R158 把 Task4 `0x8EB2C` 描述为：`0x8EB52→0x8EBA0` 把 `0x8ED40` 装入 `[0x3F074]`（vec `0x23` 槽）、`0x8EB6A→0x8EC34` 把 `0x8ECA8` 装入 `[0x3F054]`（vec `0x1E` 槽）并武装 `0x590` 器件，然后永久阻塞在 `0x8EB7A wai_flg(7,0x2000,2)`；writer B 自然触发需要「`0x8EC2A` 之后来 vec `0x23`（经 `0x8ED40→0x8EC34(0x12,0x8ECCC)` 把 `0x8ECCC` 装入 `0x3F054`）+ 再来 vec `0x1E`」。

**前提校正**：`D300_A_D592=1` 与 `D300_A_UART1_IRQ=1` 并不是没打开——桥接器 `env_a` 默认字典（`d300_ab_bridge.py:846/849`）本来就含二者；R158 的 70 s 运行里 vec `0x1E` 已受理 8 次（`FR-A-D592` 8 行）、vec `0x23` 已受理 7 次（UART1 RX）。真正缺的是**事件源时序**：

- 桥接器 `serve_u1()` 只在接受连接后 `sleep(1.0)` 再循环 7 次发送 `b"\x55\x57"`（每对间隔 0.2 s，约 1.0–2.4 s），之后保持连接**不再发字节**；
- QEMU UART1 模型（`d300_a_uart_rx_cb`，`reg_size=16` 分支）要求 `!rx_pending_irq && (regs[0x0f]&0x01) && cnt>=thresh` 才 `fr_request_irq(rx_vec=0x23, lvl=1)`；没有新字节进入 FIFO 就不会再有 vec `0x23`；
- 因此 0x8ECA8 在 0x8EC2A 之后被第 8 次 vec `0x1E` 调走时（R158 已实测 `0x8ECA8` 命中 1），`[0x3F074]=0x8ED40` 已装好，却再没有 vec `0x23` 来把它变成 `0x8ECCC`。

本轮就在不动模型、默认零改动的前提下，给桥接器加了一个默认关闭的「延迟补字节」诊断注入口，把 0x8ECA8 之后的那次 vec `0x23` 补上，验证整条链是否自然走通。

## 2. 静态核验（6 项）

1. **S1 桥接器默认 env 与注入口**：`env_a` 默认含 `D300_A_UART1="1", D300_A_UART1_IRQ="1"` 与 `D300_A_D592="1"`；新增参数默认 `a_uart1_late_pairs=0 / a_uart1_late_start_s=40.0 / a_uart1_late_period_s=2.0`，注入循环 `for i in range(self.a_uart1_late_pairs)` 在默认 0 时为空循环，初始 `for _ in range(7)` 不变。
2. **S2 Task4 从 0x8EB7A 返回后的路**：`0x8EB88 bne`（`step[r0]≠8` 跳过 `0x8EB8A call 0x8EC6C` 的第二次 `wai_flg(7,0x2000,2)`）→ `0x8EB8C r5=0xC000` / `0x8EB90 r12=0xD0` / `0x8EB92 r4=2` / `0x8EB96 int`（`set_flg(2,0xC000)`）→ `0x8EB9E ret` 返回 Task4 调用者。
3. **S3 Task4 调用者尾段**：`0x8C51E ldi 0x8EB2C / 0x8C522 call` 之后 `0x8C524 ldi 0x96AA4 / 0x8C528 call`；`0x8C558..0x8C562` 为 `wai_flg(6,0x80,2)`；`0x8C5EC r12=0xE5 / 0x8C5F4 int`（`sta_tsk(4,1)`）、`0x8C5F6 r5=0x8000 / 0x8C5FA r12=0xD0 / 0x8C5FC r4=1 / 0x8C600 int`（`set_flg(1,0x8000)`）、`0x8C604 r12=0xEB / 0x8C60A int`（`sys_ext_tsk`）。
4. **S4 Task1 越过 0x8C79C 后的路**：`0x81972`/`0x81980 wai_flg(9,0x100,2)` → `0x81984 r5=0xFFFFFEFF` / `0x81990 clr_flg(9,~0x100)` → `0x81996 ret:d` 返回主函数；主函数 `0x8136C call 0x8199A`、`0x8136E call:d 0x819EA`、`0x81378 cmp #1`，未取 1 时跳到 `0x813D6` → `0x813EE/0x813F0` → `0x813F2 r12=0xEB / 0x813F6 int`（`sys_ext_tsk`）→ `0x813FC ldm1 / 0x813FE ret`。`0x8199A` 内 `0x819B0 sta_tsk(9,0x101)`→`0x819B8 int`、`0x819BE/0x819C4` 两次 call 与 `0x819DE [0x3F40C]` 尾段。
5. **S5 UART1 RX 门控**：`uart1->rx_vec = 0x23u`、`d300_env_on("D300_A_UART1_IRQ")`；`d300_a_uart_rx_cb` 需 `!u->rx_pending_irq && (u->regs[0x0f] & 0x01u)` 且 `cnt >= (regs[0x0c] > 0 ? regs[0x0c] : 1)`，日志格式含 `(cnt=%d thresh=%d)`；`50000LL` 为 50 µs 轮询间隔。
6. **S6 syscall 语义**：`results/analysis/r25_task8_dispatch.md` 表给出 `0xEB = sys_ext_tsk`；`0x813F2 r12=0xEB` 与 `0x8C604 r12=0xEB` 两条出口都指向它。

## 3. 动态验证（90 s；20 运行：4 基线 + 14 延迟注入 reglog + 2 stw；并发 6；全部 `phase=spi`、`error=None`，`b_count=836–1136`）

基线 `late=0` 与延迟注入 `late=15`（40 s 起每 2 s 向 A 侧 `u1` socket 补发一对 `\x55\x57`，至 68 s）对比（命中次数）：

| reglog PC | 基线 `late=0` | 延迟 `late=15` | 说明 |
| --- | --- | --- | --- |
| `0x8ED40`（vec `0x23` 槽回调） | 0 | **15** | 每次延迟 vec `0x23` 进入 Task4 安装的 `0x8ED40` |
| `0x8ECFE`（writer B 尾部 `set_flg(7,0x2000)`） | 0 | **15** | `0x8ED40→0x8EC34(0x12,0x8ECCC)`+vec `0x1E`→`0x8ECCC` 每次都到 writer B |
| `0x8EB9E`（Task4 `0x8EB2C` 的 ret） | 0 | **15** | 每次置位都让 Task4 从 `0x8EB7A` 返回 |
| `0x96AA4`（`0x8C524` 后的调用） | — | **15** | Task4 返回调用者后每次走到 |
| `0x8C562`（`wai_flg(6,0x80,2)`） | — | **15** | 样本 `r5=6/r6=0x80/r7=2` |
| `0x8C5EC` / `0x8C600` / `0x8C60A`（Task4 尾段 / `set_flg(1,0x8000)` / `ext_tsk`） | 2 / 2 / — | **3 / 3 / 3** | 前 2 次为开机 `0x8082/0x8085`；第 3 次落在延迟注入窗口（`0x8C600` 首次 2,257,551,811 → 第 3 次 21,271,073,785；第 3 次样本 `r4=1/r5=0x8000`） |
| `0x8C79C`（Task1 `wai_flg(1,0x8000,2)`） | — | **1** | 只保留原始那 1 次，解锁后未再阻塞 |
| `0x8199A` / `0x819DE`（`0x8136C` 调用与尾段） | 0 | **1 / 1** | Task1 越过第二次 `0x8C712` 等待后的调用 |
| `0x81378` / `0x813D6` / `0x813F2`（主函数尾段 / `ext_tsk`） | — | **1 / 1 / 1** | `0x813F2` 样本 `r12=0xEB`；`0x813FE ret` 无命中（任务在 syscall 内终止） |
| vec `0x23` 受理 / UART1 RX IRQ(含 cnt/thresh) 日志 | 7 / 7 | **22 / 22** | 7 初始 + 15 延迟 |
| vec `0x1E` 受理 | 8 | 93–156（各运行） | 每次延迟都会触发 D592 重武装后的 vec `0x1E` |

**非侵入 stw（同一延迟注入运行）**：

- `0x45CA0`（flag7 位模式字）：`0xFED42`（内核 `set_flg`）置入 `0x2000` 至少 15 次，`0xFEDD6`（内核 `wai_flg` 满足后的清位）把 `0x2000→0` 至少 15 次，逐次交替；直接证明 writer B 的 `0x8ECFE set_flg(7,0x2000)` 自然写入 flag7 并每次满足 Task4 的 `0x8EB7A` 等待。
- `0x45C40`（flag1 位模式字）：延迟注入窗口内（step>1e10）出现 `0xFED42 old=0x4220→new=0xC220`（step 45,571,150,955；后续 `0xC220→0xC228→0xC238`），即第 3 次 `0x8C600 set_flg(1,0x8000)` 自然发生，正是它令 Task1 的 `0x8C79C wai_flg(1,0x8000,2)` 返回。

## 4. 结论与新边界

1. **writer B 分支已自然跑通**：只要 `0x8ECA8` 之后 UART1 再来字节（本模型里 0x8ECA8 只写 SCR `0x05`=UPCL|TXE，未动 RX 门控），vec `0x23`→`0x8ED40`→`0x8EC34(0x12,0x8ECCC)`→vec `0x1E`→`0x8ECCC`→`0x8ECFE set_flg(7,0x2000)` 全程无补充条件，15/15 次全部命中。
2. **Task4 与 Task1 双双推进到自然终点**：Task4 从 `0x8EB7A` 返回 15 次（`0x8EB9E=15`），其中 1 次走过 `0x8C5EC→0x8C600 set_flg(1,0x8000)→0x8C60A sys_ext_tsk`；Task1 随即从 `0x8C79C` 返回（`0x8C79C` 全程仅 1 次），经 `0x81972→0x81980 wai_flg(9,0x100,2)→0x81984→0x81996`、`0x8136C call 0x8199A`（内部 `0x819B0 sta_tsk(9,0x101)`、`0x819BE/0x819C4` 调用、`0x819DE [0x3F40C]` 尾段）→`0x81378→0x813D6→0x813F2 int 0xEB sys_ext_tsk`，走完主函数 `0x8133A` 并**自终止**（`0x813FE ret=0`）。R155 起的 `0x8C79C` 永久阻塞在此窗口内解除。
3. **边界**：`a_uart1_late_pairs` 是桥接器诊断注入口（默认 0，不改默认 env/模型），模拟的是「0x8ECA8 之后 UART1 还有外部 RX 字节」这一事件时序，不是固件自然写者；15 次 `0x8C562` 里只有 1 次继续走 `0x8C5EC/0x8C600`（其余 14 次为 Task4 回到 `0x8C562` 后未满足后续条件，待下轮细查 flag6 `0x80` 的供方）；writer C（`0x8ED3C`）仍 0 命中；B 侧 `0x12E4C8 wai_flg(3,0x02)`、A UART3、G4b flag4 `0x800` 诊断等旧边界不变。未跑全量 `gate_all.sh`。

## 5. 快速验证

- 构建（未改 C，沿用 R158 产物）：PASS（QEMU 8.2.9）。
- `d300_ab_bridge.py --spi-selftest` 30/30；`--spi-duplex` PASS。
- 回归：`probe_acpu_uarts.py` 7/7；`probe_r111_tx_irq_spi_gate.py` 11 PASS / 0 FAIL。
- `audit_assertions.py`：323 探针 / 77 WARN；`audit_boundaries.py`：`env_total=595 / device_vars=263 / undocumented=87`。
- 上传规则：normal / head 均 PASS。