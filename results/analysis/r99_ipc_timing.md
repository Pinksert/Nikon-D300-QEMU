# Round 99：时序分离实证——A 侧 MOSI 首次突破恒 cmd 0x02 发出真实命令帧（P1 §1）

> 日期：2026-12-28
> 基线：Round 98（`29e7862`）
> 性质：KNOWN_ISSUES.md §1 P1「cmd 0x03+ / Task1 启动链」主线突破；默认路径零改动、不伪造上游事件

## 1. 核心结论

首次实证 **「注入时机」是 cmd 0x03+ 命令推进的必要条件**，把 A↔B 链接从 R50–R98 的「MOSI 恒 cmd 0x02」推进到「G1 解除 + MOSI 发出真实命令帧 `0x04`/`0x18`/`0x2c`」：

| 场景 | 注入锚点 | bit3 | cmd02 窗口 | `b_count` / `xfers` | A 侧 MOSI 命令帧 |
|---|---|---|---|---|---|
| natural | 无 | 0 | ≥2 | 63 / 26 | 恒 `0x02` 系 |
| R67 早期注入 | `0x081622`（G1 门，id=9/0x1100） | **1**（`0x09DF96`） | **0** | **8 / 0** | 无（IPC 未建立） |
| **R99 时序分离** | `0x0AD316`（cmd02 校验点，id=4/0x2000） | 0 | **≥2 保真** | **115 / 75** | **`0x04`/`0x18`/`0x2c`** |

**根因解释**：R65/R67 把事件投在 Task1 G1 门 `0x081622`，发生在 A 启动早期、IPC 握手尚未建立之时——虽然经固件自身链打通了 G1/G2/G3 → `0x09DF96` bit3 置位，但提前推完 Task1 反而扰乱了 UART3 IPC 时序，B 侧仅发 8 字节 c01 即停、`b_count=8`、`spi_xfers=0`，故 bit3 置位了也发不出 cmd 0x03+。Round 99 把注入锚点移到 **cmd 0x02 校验通过点 `0x0AD316`**（`0x0AD316 ldub r10,r0` / `0x0AD318 ldi:8 #0xFF,r1` / `0x0AD31A cmp r1,r0`），待 IPC 握手建立后再投 `set_flg(4,0x2000)`（G1 的 flag4 位）：

- `0x081624`（G1 返回点）=1、`0x081654`（G2 门）=1：Task1 解除 G1 并推进到 G2；
- `0x081656`（G2 返回点）=0：**G2 仍阻塞**（需 cmd5/cmd7 双边握手，诚实边界）；
- A 侧 MOSI 首次发出 `0x04` / `0x18` / `0x2c`（均 >0x03，且在 Round 98 消息组目录内 known），与 `0x0ACE44`（`[0x4184E]` MOSI 首字节源）和 `0x0ACF0C`（`[0x41A5E]` 帧元数据命令号）装载值 `[1,2,2,4,0x18,0x2c,...]` 逐一对齐；
- `b_count` 63→115、`xfers` 26→75，cmd02 窗口 `[0,12]` 保真。

## 2. 意义与边界

- 证明 **cmd 0x03+ 的 MOSI 命令推进不依赖 bit3/Task1 全链走完**：G1 解除后，IPC 命令调度链已能自然发出 `0x04`/`0x18`/`0x2c` 等真实命令帧；此前「MOSI 恒 0x02」的僵局是**注入时机 + G1 flag4 事件源**共同导致的，而非命令表或 SPI 线本身障碍（与 Round 98「0 unknown IPC messages」一致）。
- **诚实边界**：时序分离注入 `setflg-on-pc=0x0AD316 / id=4 / bits=0x2000` 仍是诊断反事实（真实 `sys_set_flg`、不覆写 SDRAM、不改 C/H），不是自然外设事件源，不宣称自然 cmd 0x03 或 Task1 全链已打通；且本轮发出的是 `0x04`/`0x18`/`0x2c`，**精确 cmd 0x03**（bit3 → `[0x41A5C]=3` → `[0x4184E]=3`）仍待 G2/G3 自然事件源。

## 3. 验证结果

- 探针 [`probe_r99_ipc_timing.py`](../../qemu-fr/tools/probe_r99_ipc_timing.py) **13 PASS / 0 FAIL**（静态 4 + 动态 9，三组对照：natural / R67 早期注入 / R99 时序分离注入），artifact `results/analysis/artifacts/r99_ipc_timing/r99_ipc_timing.json`。
- 未改 C/H、默认路径逐字节零改动、不引入新环境变量；按约定普通轮次不跑全量 `gate_all.sh`（99 < 123）。

## 4. 仍开放（P1 §1 后续方向）

1. A 侧 flag4 `0x2000` 自然外设事件源（7 处 `set_flg(4,0x2000)` 站点在 Task6/Task7 模块 natural 0 命中）——本轮用时序分离注入替代，尚非自然驱动；
2. Task1 G2/G3 自然事件源（cmd5/cmd7 回调双边握手 → `set_flg(9,0x1000)`、flag9 `0x100`），打通后 `0x0816E2` → bit3 → 精确 `cmd 0x03`；
3. B 侧对 `0x04`/`0x18`/`0x2c` 命令帧的自然应答闭环（当前桥接仍为 1B SPI 移位寄存器 + `cmd 0x02` 校验契约）。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO> && python3 qemu-fr/tools/probe_r99_ipc_timing.py'
python3 qemu-fr/tools/check_upload_rules.py
```
