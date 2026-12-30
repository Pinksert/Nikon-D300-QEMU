# Round 188（P1 §1）：安装后 UART1 RX 自然源的 A 侧 TX 排除与桥接单向注入定位

## 1. 选点与结论摘要

R178 已把 Task4 `0x8C562 wai_flg(6,0x80,2)` 不到达的第一自然阻塞收敛为
「`0x8EC2A` 安装 `[0x3F074]=0x8ED40` 之后无新 UART1 RX 字节」，R159 则通过
桥接器 `a_uart1_late_pairs` 注入延迟 `\x55\x57` 字节对证明该缺口一旦补齐，
`flag7 0x2000`→`0x8C562` 即可解锁。本轮**不做注入反事实**，只读取证回答
上游问题：A 固件自己是否在自然链里通过 UART1 TDR 发字节（若是，则可由
对端应答形成闭环），以及当前桥接对端 `serve_u1()` 的精确契约。

**核心新结论**：A 固件在纯底座 60 s × 2 全窗内对 UART1（`0x00080` 设备）
TDR 写 **0 笔**（`D300_A_UART_TX_LOG=1` 输出 `FR-A-UART[0x00080]: TX-SSR tdr`
计数为 0）；同时桥接器 `serve_u1()` 只固定发送 7 对 `55 57`（14 字节，
`t_acc+1.0..2.2 s`）且**从不 `recv()` 客户端字节**。因此：
- 「A 自发 TX → 对端应答 → A RX」的自闭环假设**被排除**（A 无 TX）；
- 安装后 UART1 RX 自然源必须来自**外部 UART1 对端设备/真机串口链路**，
  与 A 自己的发送路径无关；`nikon_d300.c:2422` 的 `send(u->sock_fd, ...)`
  转发分支在自然链中未被触发。
- P1 第一自然阻塞由「安装后 UART1 RX 后续字节」进一步收敛为
  **「安装后由外部 UART1 对端设备驱动的新 RX 字节自然源」**。

`probe_r188_uart1_natural_source_closure.py` **10 PASS / 0 FAIL**
（静态 5 + 动态 5），工件 `results/analysis/artifacts/r188_uart1_natural_source_closure/r188_uart1_natural_source_closure.json`。

## 2. 静态与纯函数核验（S1–S5）

| 检查 | 结论 |
|---|---|
| S1 | `d300_ab_bridge.py:serve_u1()` 在 accept 后 `for _ in range(7): c.sendall(b"\x55\x57")`（14 B，间隔 0.2 s）；`a_uart1_late_pairs` 为 R159 合成注入入口；函数体内 `recv` 调用 **0 处** |
| S2 | `nikon_d300.c:3115` 以 `D300_A_UART1_SOCK` 建立 A UART1（`0x00080..0x0008F`，`dr_off=7`）；写路径 `nikon_d300.c:2422` 把每笔 TDR 字节 `send(u->sock_fd,&b,1,MSG_DONTWAIT\|MSG_NOSIGNAL)`；`d300_b_init` 不建任何 UART 器件，故 `serve_u1()` 是 A UART1 socket 唯一对端 |
| S3 | `emu/fr_dis.py` 解码 A `vec 0x23` ISR 入口 `0x080D8A`（`stm0 {r0..r7}`）与安装序列 `0x8EC22 ldi:20 #0x8ED40,r0` / `0x8EC26 ldi:20 #0x3F074,r12` / `0x8EC2A st`（`[0x3F074]<-0x8ED40`） |
| S4 | `serve_u1()` 发送排程纯函数重放：`late_pairs=0` 仅 14 B 且全在 `t_acc+1.0..2.2 s`；`late_pairs=2` 额外 +4 B、首笔 `t_acc+40.0 s`（合成反事实，非自然） |
| S5 | `D300_A_UART_TX_LOG` 为中英 `device-env-vars` 已文档化的默认关观测开关，`nikon_d300.c:2040` 仅 `qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: TX-SSR %s ssr=0x%02x->0x%02x\n", ...)`，不改发送路径 |

## 3. 定向动态核验（D1–D5）

底座沿用 R178（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
**不开** `a_uart1_late_pairs`，新增只读诊断 `D300_A_UART_TX_LOG=1`；
`reglog-on-pc=0x8EC2A`/`on-pc2=0x080D8A`/`on-pc3=0x8EB7A`（复用 R184
默认关 `reglog-on-pc3`），`stw-addr=0x3F074 stw-len=4 stw-max=20000`。

| 运行 | phase / `b_count` | `vec 0x23` ISR（`0x080D8A`） | `0x8EC2A` 安装步 | `0x8EB7A` | `TX-SSR tdr`（UART1） |
|---|---|---|---|---|---|
| `r188_a`（60 s） | `spi` / 856 | 7 次，step 1,701,406,922–3,801,857,830 | 4,277,391,681 | 1 | **0** |
| `r188_b`（60 s） | `spi` / 856 | 7 次，step 1,711,986,242–3,778,647,572 | 4,267,612,619 | 1 | **0** |
| `r188_off_diag`（5 s，默认关诊断对照） | `spi` / 189 | 7 次 | 0（未到安装） | 0 | **0** |

- **D2**：两组 60 s 的 7 次 `vec 0x23` 受理全部早于 `0x8EC2A` 安装步
  （末次 ISR 距安装差 +475,533,851 / +488,965,047 步），安装后 0 次自然 RX，
  与 R158/R178 时间线错位一致。
- **D3**：`0x8EC2A` reglog 实测 `r0=0x0008ED40`/`r12=0x0003F074`，自然安装 writer B 槽。
- **D4（关键新证据）**：开 `D300_A_UART_TX_LOG=1` 的 60 s × 2 全窗，A UART1
  `TX-SSR tdr` **0 笔**，且其它 UART 通道亦 0 笔；默认关诊断 5 s 对照同 0 笔，
  而 S5 的 C 源码与中英文档锚点可命中（排除恒真负对照）。
- **D5**：`[0x3F074]` 写监视窗口内出现 `0x8ED40`（writer B 槽安装）与内核重复写
  `0xA6938`（9 次）及初值 `0`，安装后无新 vec `0x23` / 无 `flag7 0x2000`，
  与 R178 一致。

## 4. 边界与下一步

- 本轮纯只读取证：未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag、未跑全量
  `gate_all.sh`。底座含 g4b 诊断注入，**不宣称自然打通**。
- 模型含义：`D300_A_UART1_SOCK` 已具备 A→对端 `send()` 通道，但自然链中
  A 不发 TX，因此不应把缺口建模为「A TX 回环/对端应答」；下一步应查真机
  UART1 对端（外部设备或 B 侧未建模链路）在安装后的自然字节源与帧格式
  （`0x55 0x57` 只是桥接器启动期固定激励，未证为真机协议帧）。
- P1 其余外部源（`[0x560]` bit3、writer1 `[0x3F3FE]` bit1 / `[0x44C90]` bit1）
  与 KI#191 状态不变。

## 5. 复现命令

```bash
cd <REPO>
python3 -u qemu-fr/tools/probe_r188_uart1_natural_source_closure.py
```
