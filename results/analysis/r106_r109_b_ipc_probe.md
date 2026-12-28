# Round 106–109：B-CPU IPC 分发/入队取证与 UART3 零字节 TX ACK 实验旋钮（P1 §1）

> 日期：2026-12-28
> 基线：Round 105（`0407a61`）
> 来源：外部补丁包 `d300_r106_r109_bundle.zip`（3 个诊断探针 + 1 个默认关补丁）
> 性质：KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线；默认路径零改动、不伪造上游事件

## 1. 本轮内容

承接 Round 101 首次打通 Task1→bit3→精确 `cmd 0x03` 全链与 Round 103–105 的 UART3 逐字节 RX 门控，转向**B-CPU 侧 IPC 分发与入队链**取证，并落地一个默认关实验旋钮：

| 文件 | 作用 | 验证结果 |
|---|---|---|
| `qemu-fr/tools/probe_r106_b_cmd03_handlers.py` | 核验 B-CPU `0x1BC020` 表 handler 对 A→B（`0x03`=0x12E754/`0x04`=0x12E7D6/`0x18`=0x12F0F6/`0x2C`=0x12F4C8）与 B→A（`0x05`=0x12E806/`0x07`=0x12E8E2）的真实双机分发 | **10 PASS / 0 FAIL**（静态 6 + 动态 4） |
| `qemu-fr/tools/probe_r107_b_ipc_entries.py` | 监测 B-CPU 9 处 `ldi:32` 初始化/IPC 引用站点（`cmd 0x05` buf `0x9F58D4A8`、`cmd 0x07` buf `0x9F58D475`） | **18 PASS / 0 FAIL**（静态 9 + 动态 9） |
| `qemu-fr/tools/probe_r108_b_ipc_queue.py` | 监测 B-CPU 通用 B→A 入队入口 `0x12E6F8`（`r4=cmd`）、入队分支 `0x12E71C`（`0x9F58D500`）、`set_flg(3,0x08)` 站点 `0x12E736` | **6 PASS / 0 FAIL**（静态 3 + 动态 3） |
| `qemu-fr/hw/fr/nikon_d300.c`（Round 109 补丁） | 默认关 `D300_A_UART3_TX_ZERO_ACK=1`：改写 UART3 TDR 写路径 `tx_ack_pending` 置位条件，使 c01 协商后的 `tx 0x00` 轮询帧也能置 TX ACK | `-Werror` 全绿、默认关零改动 |

## 2. 关键取证结论（`B3000111.bin`，G1+G2 `evtat-on-pc=0x0AD316`）

- **r106**：真实双机下 A→B 四个 handler 各命中 1 次（`0x03`/`0x04`/`0x18`/`0x2C`），B→A 的 `0x05`/`0x07` handler 命中 0 次；C01 版本串解码 `'111'`（`01 03 31 31 31 68 00 00`），`xfers=144`、`b_count=181`。
- **r107**：9 处 `ldi:32` 站点中仅 `0x120478`（`cmd 0x07`，`steps=186657`）与 `0x120664`（`cmd 0x05`，`steps=190356`）各命中 1 次，其余 7 处 0 命中——即 B 侧确已触达 `0x05`/`0x07` 的初始化引用，但尚未进入 MISO 应答。
- **r108**：通用入队入口 `0x12E6F8` 命中 6 次，`r4(cmd)` 序列 `0x01, 0x07, 0x29, 0x05, 0x45, 0x0B`；`0x12E71C` 6 次全部进入 `0x9F58D500` 入队分支；`0x12E736` 6 次全部调用 `set_flg(3,0x08)`。这证明 B→A 入队机制本身在工作，cmd `0x05`/`0x07` 已被排入 B 侧队列。
- **队列/仲裁根因笔记**：`0x124F4E` 为 `list_not_empty` 布尔检查（非 pop），`0x124F7A` 为 `list_unlink`（唯一消费者在 `0x12E674` 内 `0x12E6A2`）；`0x12E1EC` 严格优先 `a_cmd != 0` 于 `b_tx != 0`，A 侧发出 `tx 0x00` 轮询帧后 B 侧才可能赢得 `0x12E240`（`a_cmd == 0 && b_tx != 0`）。
- **r109 实验旋钮**：默认关 `D300_A_UART3_TX_ZERO_ACK=0` 时仅非零字节置 `tx_ack_pending`；开启后跳过 c01 首个 `tx 0x00`，其后 `tx 0x00` 轮询帧也置 `tx_ack_pending=1`（函数内静态 `c01_zero_skipped` 缓存）。A/B 对照（`runtime_b=25s`，G1+G2）显示开启后转发量增加，推进更多轮询帧；B→A `0x12E6A2`（`list_unlink`）仍 0 命中、`cmd 0x05`/`0x07` 尚未出现在 MISO。

## 3. 验证结果

- `-Werror` 编译全绿（仅重编 `nikon_d300.c` + 链接）；三个探针全部 0 FAIL（10/10、18/18、6/6）；改写了 `probe_r106_b_cmd03_handlers.py` 的 `check` 参数顺序为全项目惯例 `check(name, cond, detail)`，消除 4 条恒真断言误报后复跑仍 10/10。
- `audit_assertions.py` **273 探针 0 FAIL / 75 既有 WARN**；`audit_boundaries.py` `device_vars=258`/`undocumented_device=35`（新旋钮已入中英 env 文档）；上传闸门规定1+规定2 PASS（0 处本地路径）。
- 按约定普通轮次（109 < 123）不跑全量 `gate_all.sh`。

## 4. 仍开放（P1 §1 后续方向）

1. B→A `0x12E6A2`（`list_unlink`）自然激活，令已入队的 `cmd 0x05`/`0x07` 真正出队并出现在 MISO；
2. `0x12E1EC` 仲裁中 `a_cmd == 0 && b_tx != 0`（`0x12E240`）的自然窗口建立；
3. `D300_A_UART3_TX_ZERO_ACK` 仍为实验性诊断旋钮，非自然外设事件源，不伪造上游触发。

## 5. 复现命令

```bash
python3 qemu-fr/tools/probe_r106_b_cmd03_handlers.py --dynamic
python3 qemu-fr/tools/probe_r107_b_ipc_entries.py --dynamic
python3 qemu-fr/tools/probe_r108_b_ipc_queue.py --dynamic
D300_A_UART3_TX_ZERO_ACK=1 python3 qemu-fr/tools/probe_r108_b_ipc_queue.py --dynamic
python3 qemu-fr/tools/check_upload_rules.py
```
