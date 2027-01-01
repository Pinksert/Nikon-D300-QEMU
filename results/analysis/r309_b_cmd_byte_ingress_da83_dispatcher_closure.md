# Round 309：B 侧命令字节入口 `DA83` 写者闭包、RX 状态门与 dispatcher 表项 `0x1BC340` 路由

- **轮次**：Round 309（2027-01-01）
- **主线**：`KNOWN_ISSUES.md` §一.1 P1 A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链
- **范围**：纯只读取证；零 C/H 改动、零新增环境变量、零 flag/RAM/IRQ/协议帧注入
- **探针**：`qemu-fr/tools/probe_r309_b_cmd_byte_ingress_da83_dispatcher_closure.py`（**11 PASS / 0 FAIL**）
- **机器产物**：`results/analysis/artifacts/r309_b_cmd_byte_ingress_da83_dispatcher_closure/r309_b_cmd_byte_ingress_da83_dispatcher_closure.json`

## 1. 选点与边界

承接 R308 留问“外部 cmd32 接收的上游——B 侧命令字节如何进入 `DA83` 并触发 dispatcher 选中表项 `0x1BC340`”，本轮闭合 B 侧命令字节入口链：RX ISR `0x12FDB4` 的状态门与表分发 → handler1 `0x12F77A` 唯一写点 `0x12F780` → dispatcher `0x12E1EC` 的 `DA83/DA84` 路由与 `D858` 表项选择 → 协议状态机 `0x12E326` 对 `0x1BC340` 的 `DA86=2` 后续路径。

动态 D1–D3 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 纯函数入口跳板（显式替身），不是无模型自然启动或自然双固件联通的声明。静态为直接 `ldi`、对齐 raw 指针与指令锚点窗口，不排除运行期计算跳转、寄存器间接或外部 DMA。

## 2. 静态闭包（S1–S3 PASS）

- **S1（DA83 唯一写者）**：全 B ROM `ldi #0x9F58DA83` 仅 3 条：`0x12E20C`（dispatcher 读）、`0x12E364`（协议状态机读）、`0x12F77A`（handler1 写基址）；原始 BE 指针 `0x12E20E/0x12E366/0x12F77C`，LE 0；唯一写点 `0x12F780 stb [DA83]←r4`，随后 `0x12F78A` 清 `[DA86]=0`、`0x12F794 SVC D0(r4=3,r5=0x10)`、`0x12F796 ret`；10 个 handler1 锚点缺 0。
- **S2（RX ISR 入口链）**：`0x12FDB4` 读 `dmovb #96`（直接页 `0x60`），以 `(status & 0xE0)==0` 为门；失败走 `0x12FDE0 SVC D0(3,0x20)` 并跳过处理器；成功读 `dmovb #97`（直接页 `0x61`）为 `r4`，以 `[DA86]<<2` 索引 16 项表 `0x1BC490`（`[0x12F778,0x12F77A,0x12F798,0x12F7DC,0x12F82C,0x12F888,0x12F8EC,0x12F952,0x12F968,0x12F9C0,0x12FA1C,0x12FA3E,0x12FA90,0x12FAEA,0x12FB22,0x12FB76]`），表项 1=`0x12F77A`，`0x12FE04 call r0`，`0x12FE10 reti`；20 个 ISR 锚点缺 0。TX 入口 `0x12E162` 在 `0x12E19A..0x12E1A2` 置 `DA86=1`，经 `dmovb #97` 把 DA84 写 `0x61`（`0x12E1AC`）。
- **S3（dispatcher 路由与表项）**：`0x12E1EC` 中 `DA83∈1..0x45` → `DA82=DA83`；`DA83==0 && DA84!=0` → `DA82=DA84`（回退无上界检查）；`DA83==0 && DA84==0` 或 `DA83>=0x46` → `DA82=0`、r4=0、`D858` 不变并早退。有效路径发两次 SVC `(0xCB,0x11,r4=0x11)` / `(0xC9,0x11,r4=0x11)`，以 `0x1BC020 + DA82*16` 写 `D858`，`r4=1` 返回；36 个锚点缺 0。`0x1BC340` 16 字节=`9f58d09800000003000000000012f15a` 精确等于 `{0x9F58D098,3,0,0x12F15A}`。

## 3. 纯函数与真实 ROM Oracle（P1、P1b、O1–O3 PASS）

- **P1（dispatcher 路由模型）**：纯模型穷举 65536 组 `(DA83,DA84)`，有效 `17919`、无效 `47617`；`idx==0x32` 共 `257` 组（`DA83=0x32` 全部 256 组 + `DA83=0/DA84=0x32` 1 组），全部落 `0x1BC340`；边界 `00/00、00/32、00/46、01/00、32/00、45/00、46/xx、FF/32` 全吻合，7 项路由反事实均非恒真。
- **P1b（RX 状态门与状态 1 锁存）**：256 个 status 中 `&0xE0==0` 通过恰 32 个（`0x00..0x1F`），高 3 位非零 `0x20/40/80/E0/FF` 全拒；状态 1 对 0..255 全 256 字节均锁存 `DA83=byte` 并清 `DA86=0`，状态 0 不锁存；7 项 RX 反事实均非恒真。
- **O1（handler1 `0x12F77A` 11 字节）**：含 `0x00/0x31/0x32/0x45/0x46/0xFF`，全停 `0x12F796`、`DA83=输入 byte`、命中 `0x12F780`、唯一 SVC `(0xD0,3,0x10)`，0 bad；`0x32` 与 `0x31` 输出不同。
- **O2（RX ISR `0x12FDB4`）**：11 个字节（`[0x60]=0、[0x61]=byte、DA86=1`）全停 `0x12FE10`、命中 `0x12F77A/0x12F780`，0 bad；status `0x00/01/1F` 通过锁存，`0x20/40/80/E0/FF` 全拒并走 SVC `(0xD0,3,0x20)`、`DA83` 保持 `0xAA`；`DA86=0` 走表项 0 `0x12F778` 不锁存、零 SVC。
- **O3（dispatcher `0x12E1EC`）**：13 组边界全停 `0x12E324`，`r4/DA82/D858/SVC` 与纯模型逐组一致，0 bad；有效组固定两次 SVC `(0xCB,0x11)`+`(0xC9,0x11)`、无效组 0 次；`DA83=0x32` 或 `DA83=0/DA84=0x32` 均选 `D858=0x1BC340`；随后协议状态机 `0x12E326` 对 `(D858=0x1BC340, DA83=0x32)` 置 `DA86=2` 并发 SVC `(0xD1,3,0xFFFFFF8F)`。

## 4. 真实 A+B 动态（D1–D3 PASS）

- **D1（零回归）**：桥 `phase=spi`、`b_count=786`、`spi_xfers_n=405`、`error=None`、`settle.ok=true`（`fs=3/d442=0xE0/f7=0x50000026/tick=357/wall_after_boot=0.808s`）、`hijack tries=1/prev_state=0x100004`；应答含 `0e03400000ae`、B `D44B..D44E=40000040`、`mode=2`、`t7_state=0x100004`、`done=0`。A reglog `0x82632/0x81EB4/0x81874=0/0/0`；B reglog `0x12F77A/0x12E21A/0x12E270=24/24/24`；HMP settle/末态 B `[DA83]=02/0E`、`[DA82]=02/0E`、`[DA84]=01/00`、`[DA86]=07/01`、`[D858]=0x1BC040/0x1BC100`、`[D098..D09A]=000000/000000`。
- **D2（DA83 入口与 dispatcher 动态闭合）**：handler1 `0x12F77A` 命中 24 次，r4 字节序列 `[0,2,2,2,4,24,44,0,0,0,0,3,17,21,0,0,0,0,0,0,24,6,8,14]`；DA83 STW 共 25 条，其中写者 `0x12F780` 24 条值序列与 r4 完全一致，另 1 条 `0x40384` 启动清零 `old=new=0`；dispatcher 读 DA83 24 次、表偏移 `0x12E270` 24 次全为 16 倍数，索引 `[1,2,2,2,4,24,44,1,7,41,5,3,17,21,69,11,16,18,9,13,24,6,8,14]`；非零 DA83 13 项按序为索引子序列，零 DA83 回退 11 次产生额外 11 项；末态 `D858=0x1BC100=0x1BC020+末偏移`，settle `D858=0x1BC040` 在观测偏移集合内；本窗口 `cmd32_seen=False`。
- **D3（非恒真回灌）**：24 条 `0x12F780` 写值（首/末 `0x0/0xE`、去重 11 种）全部与纯模型状态 1 锁存一致；5 项反事实（改字节/状态门拒/状态 0 不锁/错表基址/错索引）全非恒真；当前窗口未选中 cmd32 入口，但 RX→DA83→dispatcher 机制闭合。

## 5. 结论与下一步

B 侧命令字节 `0x32` 的入口机制已闭合：RX ISR 成功读 `0x61` 后经 `[DA86]=1` 查表进入 handler1 `0x12F77A`，唯一写点 `0x12F780` 锁存 `DA83=byte`；dispatcher 随后以 `DA83∈1..0x45`（或 `DA83=0` 时的 `DA84` 回退）查到表项 `0x1BC340={D098,3,0,0x12F15A}`，协议状态机再置 `DA86=2` 并转入 cmd32 回调链。因此，R308 的自然零态 Task 2 不能自主启动 slot 0x31，并非命令字节入口缺失，而在当前动态窗口未观测到到达 `0x61` 的命令字节 `0x32`（`cmd32_seen=False`）。

P1 §一.1 仍 `[OPEN]`；本轮不宣称 cmd0x31/0x32 自然发送或 A↔B IPC 自然打通。下一步：追 `0x61` 写入上游（TX 入口 `0x12E162` 之前谁把命令字节置入 `DA84` 并选择槽 `0x32`），或追 A→B SPI 命令字节中为何缺 `0x32`，或转 §一.2/§一.3。

## 6. 复现命令

```bash
python3 qemu-fr/tools/probe_r309_b_cmd_byte_ingress_da83_dispatcher_closure.py
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
python3 qemu-fr/tools/probe_acpu_uarts.py
python3 qemu-fr/tools/probe_r302_b_d08f_edge_latch_cmd32_cb.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py --max-active-kb 100
python3 qemu-fr/tools/check_upload_rules.py
```
