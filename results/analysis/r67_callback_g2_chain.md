# R67：闭环 A Task1 G2 上游事件源链（`[0x41A5E]` → 命令回调表 → `[0x3F0EA]` 双边握手），真实双机首次经固件自身链打通 bit3 置位

- 日期：2026-12-27
- 基线：HEAD `17754cc`（含 Round 66 `fee4c2b` 与 QEMU 8.2.9 底座升级）
- 探针：`qemu-fr/tools/probe_r67_callback_g2_chain.py`（**39 PASS / 0 FAIL**；静态 26、动态 13）
- 产物：`results/analysis/artifacts/r67_callback_g2_chain/r67_callback_g2_chain.json`
- 固件：`data/A3000111.bin`（基址 `0x80000`，大端）；反汇编 `emu/fr_dis.py`（`disasm_addr`）
- 动态：WSL Debian 真实双机 QEMU（`~/qemu/build-fr/qemu-system-fr`，`SpiDuplexBridge` / `reglog-on-pc` 无侵入采样 + `setflg-on-pc` 真实 syscall 分级诊断），未改 C/H、默认路径零改动；按用户约定未跑全量 `gate_all.sh`

## 1. 结论先行

1. **静态闭环 G2 上游完整事件源链（89 条关键指令字逐条核验）**，把 R66 定位的第二道阻塞点 `0x081654 wai_flg(9,0x1000,mode=2)` 一路追到 A 侧 IPC 命令调度器（回调表 `[0x3F15C]` 与唯一分发器 `0x0AD112` 及其唯一调用者 Task8 `0x0ACC9C` 已由 R20-A [`r20_task1_flag9.md`](r20_task1_flag9.md) 建立；本轮新增的是 **cmd5/cmd7 → `0x0825DC`/`0x0825FC` 的精确映射与 `[0x3F0EA]` bit4/bit5 双边 AND 握手**，以及真实双机的自然/反事实动态闭环）：
   - **安装**：启动链 `0x081516 ldi:20 #0x0AD144,r12` + `0x08151A call r12` → `0x0AD144` 以 **1-based 字节偏移 `[0x3F15C + 4*slot]`** 写入回调指针表（slot0 保留为 0）：slot1=`0x082572`、slot2=`0x0825DC`、slot3=`0x0825FC`、slot4=`0x08261C`、slot5=`0x082632`、slot6=`0x082650`、slot7=`0x0880AC`、slot8=`0x09EBE0`。
   - **分发**：`0x0AD112..0x0AD13E` 以 `[0x41A5E]`（R55/R59 的帧元数据/命令号单元）× `0xC` + 命令表 `0x0E6908` 得命令项 `r4`；`ldub [r4+3]` 取 callback idx，`lsl #2` 后 `ld [0x3F15C + idx*4]` → `call r0`（`0x0AD13E`）。命令表 +3 字节映射：cmd1=1、cmd5=3、cmd7=2、cmd9=4（cmd2/cmd3=0 即空回调，cmd11=18）。该分发器唯一调用者为 Task8 入口 `0x0ACC32` 内的 `0x0ACC9C d23a call`（R20-A），故 G2 的自然事件源实质依赖 Task8 的命令分发——与「A Task8 自然触发缺口」同源。
   - **双边 AND 握手**：`0x0825DC`（cmd7 → slot2）与 `0x0825FC`（cmd5 → slot3）是 G2 `set_flg(9,0x1000)` 的**仅有的两个静态调用站点**（R66 口径），二者按 `borh`/`btsth` 掩码语义（`(u4<<4)&0xFF`，见 `insns-impl.c`）操作 `[0x3F0EA]`：
     - `0x0825DC`：`borh #0x1` → OR `0x10`（bit4），`btsth #0x2` → test `0x20`（bit5），命中则 `0x0825F8 int #0x40 = set_flg(9,0x1000)`；
     - `0x0825FC`：`borh #0x2` → OR `0x20`（bit5），`btsth #0x1` → test `0x10`（bit4），命中则 `0x082618 int #0x40 = set_flg(9,0x1000)`。
     因此**必须 cmd7 与 cmd5 两个回调都执行（任意先后）**，把 `[0x3F0EA]` bit4/bit5 置齐，后到者才发出 flag9 `0x1000` 释放 Task1 G2。
2. **自然缺口的确切位置**：natural 下 `[0x41A5E]` 卡在 2（R55/R59/R66），仅分发 cmd1（`0x0E6914`）与 cmd2（`0x0E6920`）；回调 `0x0825DC`/`0x0825FC` 从不执行 → `[0x3F0EA]` bit4/bit5 不置齐 → `set_flg(9,0x1000)` 从不调用 → Task1 永久阻塞在 G2。这把 R55「`[0x41A5E]` 稳定卡 2」与 R66「G2 上游无自然写者」两条独立线索闭合为同一因果链。
3. **真实双机 natural 验证**：回调表确已安装（`0x081516`=1、`0x0AD144`=1），分发器 `0x0AD12A` 命中 2 次（`r4=0xE6914` cmd1 / `0xE6920` cmd2），`0x0AD13E call r0` 仅命中 1 次且 `r0=0x082572`、`r4=0xE6914`、`r13=4`（slot1）；`0x082572`=1，`0x0825DC`/`0x0825FC` 全 0；`0x081624`/`0x081654`/`0x0816E2` 全 0，双机 c01 保真且 cmd02 窗口正常。
4. **真实双机分级反事实首次经固件自身链置起 bit3**：单次 `setflg-on-pc=0x081622 / setflg-id=9 / setflg-bits=0x1100`（真实 `sys_set_flg`、不覆写 SDRAM，一次性供给 G2+G3 的 flag9 位）后，Task1 全门控链 `0x081624`/`0x081656`/`0x081682`/`0x081684`/`0x081692`/`0x08169E`/`0x0816A4`/`0x0816E2`/`0x09DC94`/`0x09DF96` **各命中 1 次**；`0x09DF96 borl #0x8,@r0` 处 `r0=0x3F8C6`、`r12=0x3F916`、`r4=1`，即 `[0x3F8C6]` bit3 在真实 QEMU 中首次由固件自身代码置位（此前仅静态推导）。
5. **边界（如实记录，不伪造 cmd 0x03）**：上述早期注入下 `0x0ACE44` r0=0、`0x0AD658` r13=0、`b_count=8`、`cmd02_windows=[]`、`spi_xfers=0`——bit3 在 Task8/IPC 握手建立之前已置位，未装载 cmd3 也未发出 cmd 0x03。下一环是 Task8 自然激活与 IPC 时序（以及 `[0x41A5E]` 如何自然推进到 cmd5/cmd7），留作后续主题。

## 2. 关键地址表

| 项 | 值 | 说明 |
|---|---|---|
| 回调表安装 | `0x081516` → `0x0AD144` | 写 `[0x3F15C + 4*slot]`（1-based，slot0=0） |
| 回调表 slot1/2/3/4/5/6 | `0x082572`/`0x0825DC`/`0x0825FC`/`0x08261C`/`0x082632`/`0x082650` | slot2/3 为 G2 上游 |
| 命令回调分发器 | `0x0AD112..0x0AD13E` | `[0x41A5E]`×12 + `0x0E6908` → 项+3 → `[0x3F15C+idx*4]` → `call r0` |
| cmd5 / cmd7 映射 | `0x0E6944+3=3` → `0x0825FC`；`0x0E695C+3=2` → `0x0825DC` | 双边 AND 握手 |
| `[0x3F0EA]` bit4/bit5 | `borh #0x1/#0x2` = OR `0x10`/`0x20`；`btsth #0x2/#0x1` = test `0x20`/`0x10` | 掩码 `(u4<<4)&0xFF` |
| G2 上游 syscall | `0x0825F8` / `0x082618 int #0x40` | `set_flg(9,0x1000)`（仅此 2 处） |
| Task1 G1/G2/G3 | `0x081622(4,0x2000)` / `0x081654(9,0x1000)` / `0x081680(9,0x100)` | 均 mode=2，返回点 `+2` |
| bit3 置位入口 | `0x0816E2 call:d 0x09DC94` → `0x09DF96 borl #0x8,@r0` | `r0=0x3F8C6` |

## 3. 复现

```bash
cd ~/d300repo && PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/probe_r67_callback_g2_chain.py
```

## 4. 验证与边界

- 探针 39 PASS / 0 FAIL（静态 26、动态 13）；`py_compile` OK；`audit_assertions.py qemu-fr/tools` 236 探针 0 FAIL / 75 既有 WARN（无新增）；`audit_boundaries.py` `device_vars=182` / `undocumented_device=31` 不变；`--spi-selftest` 20/20；`--spi-duplex` 默认回归 PASS；文档相对链接 0 broken。按用户约定未跑全量 `gate_all.sh`。
- 计数口径更正：R66 基线所写「228 篇（不含 README）」实为把 `results/analysis/README.md` 计入（HEAD 实际 227 篇专题报告 + 1 README = 228 个 `*.md`）；本轮新增 `r67_callback_g2_chain.md` 后为 **228 篇专题报告（不含 README）+ 1 README = 229 个 `*.md`**，文档计数统一按「不含 README」口径校准为 228。
- 未改 C/H、默认路径零改动；分级反事实 `setflg-on-pc=0x081622 / id=9 / bits=0x1100` 仅作诊断（一次性供给 G2+G3 的 flag9 位，不代表真实 D300 硬件时序或自然启动路径）。
- 遗留：令 `[0x41A5E]` 自然推进到 cmd5/cmd7 的 A 侧 IPC 命令调度链与 Task8 自然激活；G3 之后 bit3 已置但 IPC 窗口未建立时的命令装载时序；A Task8 / B tid8 自然外设事件源缺口（R22/R23/R25/R31/R45）；帧重映射落实 B 侧协议栈/双桥边界。
