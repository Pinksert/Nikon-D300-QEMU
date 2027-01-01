# Round 298：§一.1 P1 A 侧分派选择器字节 `[0x41A5E]` 自然写者/清除/消费闭包与 R223 初值订正

> 范围：`KNOWN_ISSUES.md` §一.1 P1 `[OPEN]`「A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链」——承接 R223/R230 遗留“追 `[0x41A5E]` 的自然写者集合”，闭合 `0xACEAC` 选择器状态机、直接写点、启动清零、真实 ROM 全 65536 组 Oracle 与真桥只读写入序列；同时订正 R223 `fw_initial_idx=0xA6` 的 Python 负下标误读。  
> 方式：纯只读，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入。  
> 状态：P1 §一.1 仍 `[OPEN]`（本轮只闭合选择器字节的自然写者/清除与消费闭包，不宣称 A↔B IPC 或 Task 2 分派已自然打通）。

## 1. 交付物

- 探针：`qemu-fr/tools/probe_r298_a_selector_41a5e_writer_closure.py`（10 PASS / 0 FAIL）
- 工件：`results/analysis/artifacts/r298_a_selector_41a5e_writer_closure/r298_a_selector_41a5e_writer_closure.json`
- 既有上游报告：[`r223_task2_sta_dispatch_closure.md`](r223_task2_sta_dispatch_closure.md)、[`r297_a_cmd32_bitmap_producer_closure.md`](r297_a_cmd32_bitmap_producer_closure.md)

## 2. 静态闭包与消费面（S1–S3，PASS）

- **S1 / 直接引用与访问站点精确闭合**：A ROM 直接 `ldi #0x41A5E` 精确 11 条：`0xA4574/0xA4580/0xA459E/0xA45AA/0xA45B6`（`0x3F8CB/CC` 位图消费者）、`0xACC3E`（初始化写 0）、`0xACEB4`（选择器状态机）、`0xACF04/0xAD032/0xAD112/0xAD72A`（任务/帧分派消费者）；4 字节大/小端 raw 指针（LE/BE）均为 0。
- **4 个直接写点（全为单字节 `stb`）**：
  - `0xACC4E stb r10,r0`（函数 `0xACC32`）：`r10=0x41A5E,r0=0`，初始化同时把 `[0x41A5B]` 写 0，不触邻接 `[0x41A5F]`；
  - `0xACED8 stb r6,r0`（`0xACEAC` state=0 分支）：写 `[0x41A5E]=0`，并 `0xACEDA` 对 `[0x41A56] |= 0x0A`；
  - `0xACEE6 stb r6,r0`（`0xACEAC` state=2 分支，`bra:d` 延迟槽）：拷贝 `d=[0x41A5D]` 到 `[0x41A5E]`；
  - `0xACEEE stb r6,r0`（`0xACEAC` state=1 分支）：拷贝 `c=[0x41A5C]` 到 `[0x41A5E]`。
- **19 个读取点（全为 `ldub`）**：`0xA4578/0xA4584/0xA45A2/0xA45AE/0xA45BA`（位图消费者）、`0xACF0C/0xACF14/0xACF32/0xACF48/0xACF6A/0xACF96`（`0xACEF2` 帧处理，先测 `idx==0x20` 特殊路径）、`0xAD04A/0xAD078/0xAD08A/0xAD090/0xAD0A8`（`0xAD030` 含 `idx==0x1F` 判断）、`0xAD118`（`0xAD112` 分派器）、`0xAD72E/0xAD736`（`0xAD726` 比较 `0x1A/0x1B`，命中则调 `0x81302` 并返回 `r5=0x40`）。
- **相邻字段无别名**：`0x41A5B..0x41A63` 范围 26 条直接引用、13 个邻接 store 站点（`0xACC4C/0xACCA4/0xACCA6/0xACC64/0xACED6/0xACEE0/0xACEEA/0xACE90/0xACD88` 等）只落各自确切字节；其中 `0x41A5C`（c）无直接 store，`0x41A5D`（d）仅 `0xACE90` 从 `[0x41952]` 写入，未发现带 `add/sub` 偏移或基址别名落到 `0x41A5E` 的写路径；扫描边界为直线字面量窗口，不排除外部/DMA/未触发间接写。
- **选择器状态机 `0xACEAC..0xACEF0` 精确语义**（以 65536 组真实 ROM Oracle 实测，非凭直觉）：读 `c=[0x41A5C]`、`d=[0x41A5D]`，`flag0=[0x41A56]`：
  - `c != 0` → `[0x41A5B]=1`，`[0x41A5E]=c`，flag 保持不变；
  - `c == 0` 且 `1 <= d <= 0x4F`（阈值由 `0xACED2 ble` 判定 0x4F/0x50 边界实测确认）→ `[0x41A5B]=2`，`[0x41A5E]=d`，flag 保持不变；
  - `c == 0` 且 `d == 0` 或 `d >= 0x50` → `[0x41A5B]=0`，`[0x41A5E]=0`，`flag |= 0x0A`。
- **S2 / 订正 R223 初值口径**：A ROM 文件长度 524290=`0x80002`，而 `0x41A5E < A_BASE(0x80000)`，R223 的 `data[IDX_BYTE-BASE]` 为负下标（-255394），Python 回卷到文件偏移 `0x41A60`（对应巧合 VA `0xC1A60`，字节恰为 `0xA6`）；该值不是目标 RAM 初值。真实运行期初值由启动清零（`0x80518`）与 `0xACC4E` 写 0 决定，动态 settle/末态 HMP 观测均为 0/非 0xA6（见 §4）。
- **S3 / 消费闭包复核**：`0xAD112` 按 `[0x41A5E]` 乘 12 查 `[0xE6908+3]` 得 k，再查 `[0x3F15C+k*4]` 间接 `call r0`；命令表 256 项中 k=7/8/9 的索引集合仍精确为 `7:[13,214,215]`、`8:[14,115,120,216,217]`、`9:[31,159,218,219]`（与 R223 表扫描一致）。

## 3. 纯函数与真实 ROM 零桩 Oracle（P1、O1–O3，PASS）

- **P1 纯函数**：`select_model(c,d,flag)` 遍历 65536 组，分布 `state0=177 / state1=65280 / state2=79`，零失配；反事实上界 `d=0x4F→state2/idx=0x4F` vs `d=0x50→state0/idx=0`、`c=1` 覆盖 d 分支、`flag0=0xF0` 且 state0 → `0xFA`、`c=0x20,d=0x80→state1/idx=0x20`。
- **O1 启动写点 `0xACC3E..0xACC4E`**：真实 ROM 执行 6 步到 `0xACC50`；`[0x41A5B]=0xA5→0x00`、`[0x41A5E]=0xA4→0x00`、邻接 `[0x41A5F]=0xA7` 保持。
- **O2 启动清零循环 `0x80506..0x80520`**：6732 次 `st`（33665 步；首 `0x3F000`、末 `0x4592C`），第 2712 次（1-based，0-based 2711）写对齐字 `0x41A5C`，把含 `[0x41A5E]` 的 4 字节全清 0；界外哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持。
- **O3 选择器全空间 Oracle**：对全部 256×256=`65536` 组 `(c,d)` 在真实 ROM 上执行 `0xACEAC..0xACEF0`，0 失配；分组命中与走查一致：`0xACEEE` 写 c（state=1）65280 组、`0xACEE6` 写 d（state=2）79 组、`0xACED8` 写 0 并置 flag（state=0）177 组；附加 `flag0=0x01/0xF0` 共 8 组验证既有 flag 位保留（如 `0x01→0x0B`）。

## 4. 真实 QEMU 动态（D1–D3，PASS）

在既有默认关 CF/CIS22/TIMER 模型组合的真实 A+B 双进程桥上零注入只读观测（`-global fr-cpu.stw-addr=0x41A5E` 1 字节写监听 + 3 个 reglog PC `0xACC32/0xACEAC/0xAD112` + HMP）：

- **D1**：桥 `phase=spi`、`spi_xfers_n=405`、`error=None`、`settle.ok=true`；`stw [0x41A5E]` 共 **49 行**，PC 分布 `{0x80518:1, 0xACC4E:24, 0xACEE6:11, 0xACEEE:13}`，无集合外 PC：首行 `0x80518` 写对齐字 `0x41A5C` old=new=0；随后严格交替为 24 轮 `0xACC4E` 清 0 ↔ `0xACEE6`（写 d∈[1,0x4F]）/`0xACEEE`（写 c≠0）写索引，每行 old 与前一行 new 连续。reglog `0xACC32/0xACEAC/0xAD112` 命中 24/24/22 次（`0xACC32` 与 `0xACEAC` 一一配对）。HMP settle `[0x41A5B..0x41A5F]=01 02 00 02 02`（state=1, c=2, d=0, idx=2），末态 `01 0E 00 0E 00`（state=1, c=0x0E, d=0, idx=0x0E）；两时刻 `[0x41952]=0x00`。
- **D2 零回归**：MOSI 应答仍含 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒命中 1 次，与 R285–R297 基线一致。
- **D3 动态反事实**：末态 `[0x41A5B..0x41A5F]=01 0E 00 0E 00` 的 c=0x0E、d=0x00 回灌纯模型得 `(state=1, idx=0x0E)`，与 HMP 末态 `[0x41A5E]=0x0E` 一致；反事实把 c 清零（`d=0x00`）得 `(state=0, idx=0x00)`，与自然值不同，非恒真。

## 5. 边界与下一步

- 静态为字面量/相邻基址直线扫描窗口，不证明外部 DMA/未触发间接写者不可写；动态 49 行写入仅代表当前既有默认关模型组合 + B tid7 跳板窗口（非无模型默认自然打通），自然窗内未见 state=0 分支（`0xACED8` 0 次），只证其静态/全空间 Oracle 语义。
- 本轮订正 R223 `fw_initial_idx=0xA6` 为负下标误读；真实自然状态为 `state=1` 写 `c` 或 `state=2` 写 `d` 的交替，选择器每轮被 `0xACC32` 清 0 后由 `0xACEAC` 重新装载。
- 下一步：继续追 `[0x41A5C]`（c）与 `[0x41A5D]`（d）上游（`[0x41952]` 来自何处、谁写 c）、`[0x44C92]` bit7/`[0x3F3FE]` bit1 等 P1 §1 上游，或转 §一.2 按键事件环/§一.3 辅助 DMA 的剩余开放项。

复现：`python3 qemu-fr/tools/probe_r298_a_selector_41a5e_writer_closure.py`（10 PASS / 0 FAIL）。
