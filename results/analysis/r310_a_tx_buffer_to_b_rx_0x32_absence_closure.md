# Round 310：A 侧 UART3 TX 响应缓冲 `0x4184E`→TDR→B CTR5C `0x61` RX 字节守恒与 `0x32` 缺席闭包

- **轮次**：Round 310（2027-01-02）
- **主线**：`KNOWN_ISSUES.md` §一.1 P1 A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链
- **范围**：纯只读取证；零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入
- **探针**：`qemu-fr/tools/probe_r310_a_tx_buffer_to_b_rx_0x32_absence_closure.py`（**8 PASS / 0 FAIL**）
- **机器产物**：`results/analysis/artifacts/r310_a_tx_buffer_to_b_rx_0x32_absence_closure/r310_a_tx_buffer_to_b_rx_0x32_absence_closure.json`

## 1. 选点与边界

承接 R309 留问“B 侧 handler1/DA83 入口为何在当前自然窗口收不到命令字节 `0x32`”，本轮向上闭合 A→B 方向字节流：A UART3 TX 响应缓冲 `0x4184E` → TDR 写原语 `0xAD64E` → 桥 → B CTR5C `0x61` RX，并核验 B `DA83` 字节序列与 `0x32` 缺席的结构来源。

动态 D1–D3 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 纯函数入口跳板（显式替身），零注入；不是无模型自然启动或自然双固件联通的声明。静态为直接 `ldi`、对齐 raw 指针与锚点窗口，不排除运行期计算跳转、寄存器间接或外部 DMA。

## 2. 静态闭包（S1–S3 PASS）

- **S1（TDR 写原语 `0xAD64E` 与调用点）**：`0xAD64E` 以 `ldi #0x90,r0; btstl #0x2,r0; beq 0xAD64E` 等待，随后 `mov r4,r13`、`0xAD658 dmovh #150` 写直接页 `0x96/0x97`，尾部 `ldi #0x92,r0; borh #0x1,r0; ret`；8 个原语锚点与 7 个调用/延迟槽锚点全中，raw BE/LE 指针 0。全 A ROM 直接 `call` 仅 5 处：`0xACE7E,0xAD258,0xAD25E,0xAD274,0xAD284`。Task 8 `0xACE7C ldub r12,r4 → 0xACE7E call` 发送 `buffer[0]`；feeder 两路 `0xAD258/0xAD284` 在延迟槽 `0xAD25A/0xAD286 ldub r9,r4` 发送 `buffer[idx]`（`r9=0x4184E`，`r13=[0x41846]` 增量）；两路 `0xAD25E/0xAD274` 的延迟槽 `ldi #0,r4` 发送 0 填充。
- **S2（响应缓冲 `0x4184E` 写点闭包）**：A ROM 中 `ldi #0x4184E` 直接字面量仅 5 处：`0xACE40,0xACE76,0xACEF8,0xACFAC,0xAD21A`，对齐 BE/LE 32 位指针 0。写点锚点：`0x80518 st` 启动清零；`0xACE44 stb` 写 `buffer[0]=[0x41A5C]`（选择器 c）；`0xACF28 ldi #1,r13 → 0xACF2A stb` 写 `buffer[1]`；`0xACF8C stb` 写尾部校验；`0xAD716 stb`（`0xAD700` 通用拷贝循环）写载荷。`0xAD700` 由构建器 `0xACEF2` 在 `0xACF42/0xACF64/0xACF7A call:d` 调用；构建器唯一直接 `call` 是 Task 8 的 `0xACC80`，分支门 `0xACC72 btstl #0x8,r8` 可跳过它到 `0xACC84`，因此动态 builder 次数 33 可少于 Task 8 首字节次数 36；`0xACEF2` raw BE/LE 指针 0。
- **S3（描述符表与 `0x32` 缺席）**：描述符表 `0xE6908` 共 80 项 × 12 字节；`desc[0]` 取值集合 `[0,1,2,3,4,6,9,0xb,0x12,0x14,0x15,0x16,0x1a,0x1e,0x20,0x21,0x25,0x26,0x2d,0x40,0x6a,0x78]`（22 种，max `0x78`），**无 `0x32`**；`desc[1]==0x32` 仅 cmd `0x45` 一项，但构建器只读 `desc+0`（`0xACF1C ldub r11,r0`）、`desc+4`（`0xACF56 ld r4,r5`）、`desc+8`（`0xACF78 ld r11,r5`），从不读 `desc+1`；cmd `0x20` 特例在 `0xACF08 #0x3F5CD` / `0xACF22 ldub r4,r0` / `0xACF24 stb r8,r0` 取运行时 `[0x3F5CD]` 作为 `buffer[1]`；17 个构建器锚点全中。Task 8 首字节后构建器在 `0xACF8C` 写校验、`0xACF90 add #3`、`0xACF92 sth [0x41844]` 写长度。

## 3. 纯模型与反事实（P1、P2 PASS）

- **P1（TX 字节源模型）**：`model_tx_source(pc,buf,idx)` 对 5 个调用点 × 16 组缓冲/索引共 80 组一致、0 失配：`0xACE7E→buf[0]`、`0xAD258/0xAD284→buf[idx]`、`0xAD25E/0xAD274→0`；4 项反事实（buffer 与 0 混淆、idx 不同、未知 PC）均改变结果，非恒真。
- **P2（响应头字节模型）**：`model_resp_head(cmd,desc0,special_3f5cd)` 80 项响应头与构建器路由一致；`desc[0]` 无 `0x32`，`desc[1]==0x32` 仅 cmd `0x45` 且不被读取，cmd `0x20` 特例取 `[0x3F5CD]`；4 项反事实均改变头字节，非恒真。

## 4. 真实 A+B 动态（D1–D3 PASS）

- **D1（A→B 字节守恒）**：桥 `phase=spi`、`b_count=987`、`spi_xfers_n=603`、`error=None`、`settle.ok=True`、`hijack tries=1`；应答含 `0e03400000ae`、B `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`。A UART3 TX **605 字节**与 B CTR5C RX **605 字节**逐字节相等；A TX 全部 PC=`0xAD658`；TX 中 `0x32/0x31` 计数 `0/0`，RX 中 `0x32` 计数 `0`。
- **D2（A 缓冲动态闭包）**：STW A `[0x4184E..+32]` 共 **370 条**，写者 PC 集合 `{0x80518,0xace44,0xacf2a,0xacf8c,0xad716}` 全在允许集合，活跃写者 `{0xACE44,0xACF2A,0xACF8C,0xAD716}`；计数：`buffer[0]` `0xACE44` 36 条、`buffer[1]` `0xACF2A` 33 条、校验 `0xACF8C` 32 条、载荷拷贝 `0xAD716` 260 条、启动零写 `0x80518` 9 条。地址/尺寸/启动零写合规；reglog `0xACE44=36` 对应 `0xACE44` STW、`0xACE7E=36`、`0xACEF2=33` 对应 `0xACF2A` STW；STW 重放末态与 HMP `buf_32` 完全一致=`0e03400000aed08000000048000000000000000000000000000000000000000e090909`；末态 `[0x41844]=0x0006`、`[0x41A61]=03`，满足 `len44=len61+3`（大端读）；`buffer[0]` 写值 16 种全部 ≤`0x4F`。
- **D3（B handler1 关联与 `0x32` 缺席）**：handler1 `0x12F77A` 命中 **43 次**；DA83 写者 `0x12F780` 43 条，值序列与 r4 全等；另 1 条非写者启动清零 `old=new=0`。handler1 字节序列 `[0,2,17,0,0,0,0,0,0,0,2,4,24,44,0,0,0,0,3,17,21,0,0,0,0,0,24,6,8,12,20,21,22,36,12,21,22,42,0,0,0,0,14]` 是 B CTR5C RX 序列的有序子序列（前 30 个匹配位置 `[0,3,6,7,8,9,10,12,17,18,73,84,111,117,119,120,121,122,210,235,249,251,252,253,254,255,375,381,398,442]`）；handler1 字节集 ⊆ A TX 字节集、⊆ A `buffer[0]` 写值集；TX/RX/handler1 三处 `0x32` 计数均为 0；5 项反事实（TX 改 `0x32`、handler 插入 `0x32`、首元素改 `0x32` 等）全部成立、非恒真。动态窗口计数随调度时序可波动（如 handler1 43/44 次），探针未硬编码次数，只校验结构关系与非空。

## 5. 结论与下一步

当前自然窗口内 A→B 字节流在 A 响应缓冲、TX 605 字节、B RX 605 字节与 handler1 43 字节入口四处均无 `0x32`，且 TX/RX 逐字节守恒，因此 B 侧 `DA83` 间接入口收不到 `0x32` 并非传输丢失或入口路由故障，而是 A 侧响应缓冲构建阶段根本未产生 `0x32`：`buffer[0]` 取自然选择器 c（R305 已观测 26 值无 `0x31/0x32`），`buffer[1]` 只取 `desc[0]` 而 80 项 `desc[0]` 无 `0x32`（`desc[1]==0x32` 仅 cmd `0x45` 且构建器不读 `desc+1`），cmd `0x20` 特例取运行时 `[0x3F5CD]` 亦未观测为 `0x32`。

P1 §一.1 仍 `[OPEN]`；本轮不宣称自然发送、自然启动或 A↔B 双固件自然打通。下一步：追 A 侧自然选择器/c/d 或 `[0x3F8CC]` cmd0x32 bit2 上游为何不产生 `0x32`，或 Task 1 G6 `wai_flg(1,0x4000,2)` 自然源、UART0 `"SS"`/`[0x3F048]` 等 §一.1 上游缺口，或转 §一.2/§一.3。

## 6. 复现命令

```bash
python3 qemu-fr/tools/probe_r310_a_tx_buffer_to_b_rx_0x32_absence_closure.py
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
python3 qemu-fr/tools/probe_acpu_uarts.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py --max-active-kb 100
python3 qemu-fr/tools/check_upload_rules.py
```
