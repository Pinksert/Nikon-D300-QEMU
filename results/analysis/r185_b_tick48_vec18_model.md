# Round 185（P1 §1）：B 侧低页 `0x48`/`0x4E` → vec `0x18` 默认关周期事件源模型落地与 R180 口径勘误

## 1. 选点与结论摘要

承接用户明确任务「把 R180 的 B 侧 `vec 0x18` 补上」。R180 判定 B 固件 ICR08 与
vec `0x18` 中断链完整、QEMU B 侧只有 `D300_TIMER_TICK` 合成诊断定时器，属于**模型缺口**。
本轮按仓库既有 R23-B `D300_B_DEV700` 范式，在 `qemu-fr/hw/fr/nikon_d300.c` 落地默认关、
由固件自身写寄存器驱动的最小周期事件源模型 `D300_B_TICK48`，并完成 `-Werror` 编译、
定向动态对照、`system_reset` 复位重装验证与 `probe_reset_devices.py` 回归。

**结论速览**：

- **模型已补上（默认关）**：`D300_B_TICK48=1` 时映射 `0x48..0x4F` 8 字节大端影子窗口
  （`memory_region_add_subregion_overlap` 优先级 3，覆盖默认 `d300-b.mmio` 普通 RAM）。
  固件自然写 `[0x4E]=0x1B`（低字节在 `0x4F`，bit0=1）即武装周期定时器；之后周期投递
  `fr_request_irq(env, 0x18, 0x12)`。ISR 自己执行 `0x04047A` 写 `[0x4E]=0x1A` 清 bit0 应答，
  模型**不拆周期**；共享 helper 序列 `0x404AC` 写 `[0x4E]=0`（`0x1B` 掩码全清）时停表。
- **不依赖诊断合成定时器**：动态验证 4 组全部**不开 `D300_TIMER_TICK`、不开 `D300_CF`**。
  仅开 `D300_B_TICK48=1` 后，B 固件 ISR `0x04046E`/`0x040A44` 反复自然执行（采样上限 64 打满），
  64 位 tick 计数器 `0x68000110..` 由固件 PC `0x040A5A`/`0x040A5C` 自然递增，Task17 的
  `cmd09` 发送点 `0x019EAA6` 自然命中（step `5,409,810`）。
- **探针 `probe_r185_b_tick48_vec18_model.py`：9 PASS / 0 FAIL**（静态 4 + 动态 5）。
- **R180 两处口径勘误**（见 §2）：① ISR `0x04047A dmovh dir9=0x27` 实为写直接页 `0x4E=0x1A`
  的 MMIO 应答，R180 所写「无 MMIO 应答」错误；② Python Oracle 侧早在 V54 已有
  `emu/frbox/dev_tick18.py` 周期拉 `vec 0x18` 设施，R180 漏引，且 QEMU `target/fr` 还有按
  指令数触发的 `fr-cpu.tick-every` 属性（非 MMIO 驱动），也不是缺「拉线」本身而是缺
  MMIO 契约模型。

## 2. R180 勘误与既有资产核对

| 项 | R180 报告/旧口径 | 本轮复核实证 | 出处 |
| --- | --- | --- | --- |
| ISR MMIO 应答 | 「ISR 仅 `stm1/stm0` + `dmovh` + `call` + `reti`，无 MMIO 应答」 | `0x040478 ldi:8 #0x1A,r13` + `0x04047A dmovh dir9=0x27`；`dmovh` 直接页地址 `dir9*2 = 0x4E`，即写 `[0x4E]=0x1A`（清 bit0，保留 `0x1B` 中 bit1/3/4），随后 `0x040482 call 0x040A44` | `emu/fr_emu.py`/`insns-impl.c` `dir9*2` 规则；`docs/03-frbox.md` V54 §2 早已写明「中断应答」 |
| 周期 `vec 0x18` 设施 | 暗示仅 `D300_TIMER_TICK` 一路 | Python Oracle 侧 V54 已有 `emu/frbox/dev_tick18.py`（`enable_auto_tick18`，只调 `raise_irq` 不写 RAM）；QEMU 侧另有 `-global fr-cpu.tick-every=N`（`HELPER(fr_tick)` 按指令数触发 vec `0x18` lvl `0x12`）与 `d300_cf.c` `D300_TIMER_TICK`（默认 5 ms、lvl `0x08`、依赖 CF/SER50） | `emu/frbox/dev_tick18.py`、`target/fr/helper.c`、`d300_cf.c` |

三者共同缺口是：**QEMU B 侧没有一个由固件 MMIO 写驱动、模拟直接页 `0x48/0x4E`
寄存器契约、默认关且不依赖 CF/SER50 的外设窗口**。本轮补的正是这一块，而不是重复再加一条
无寄存器依据的周期拉线脚本。

## 3. 固件寄存器契约（静态一手解码）

B 固件 `data/B3000111.bin`（基址 `0x40000`，TBR `0xEFC00`）：

1. `vec 0x18` 向量槽：`0xEFC00 + (255 - 0x18) * 4 = 0x000EFF9C`，内容为 `0x0004046E`（ISR 入口）。
2. 内核早期初始化（在批量 ICR 循环 `0x040462..0x040468` 之前）：
   ```
   0x040450 ldi:20 #0x440, r14
   0x040454 ldi:8  #0x12, r0
   0x040456 stb    r0, 0x08(@r14)    ; ICR08 [0x448] = 0x12（vec 0x18 级别）
   0x040458 ldi:20 #0x80E8, r13
   0x04045C dmovh  dir9=0x24         ; R13 -> 地址 0x24*2 = 0x48，写半字 [0x48]=0x80E8
   0x04045E ldi:8  #0x1B, r13
   0x040460 dmovh  dir9=0x27         ; R13 -> 地址 0x27*2 = 0x4E，写半字 [0x4E]=0x1B
   ```
   半字 `0x001B` 大端落在 `0x4E`（高字节 `0x00`）与 `0x4F`（低字节 `0x1B`）。
3. `vec 0x18` ISR（`0x04046E..0x04048E`）：保存上下文后
   `0x040478 ldi:8 #0x1A,r13` / `0x04047A dmovh dir9=0x27`（写 `[0x4E]=0x001A`，低字节
   `0x4F=0x1A`），再 `call 0x040A44`（`0x68000110` 64 位 tick +1、延时队列 TCB+0x14 递减、
   到期摘链并写 `0x44` 请求派发），最后 `reti`。
4. 共享低字节 `0x4F`：`0x4049E` helper 用 `btstl u4=2`（掩码 `0x02`）测字节 `[0x4F]` bit1；
   `0x404AC` 地址处指令序列先写 `[0x4E]=0` 再写 `0x40070012=0xC0`、`0x4007000E=0x2083`、
   `0x482=0x23`。因此 `0x4E` 低字节也被 `0x40070000`（R23-B `D300_B_DEV700`）控制链访问，
   不能把整个半字简单当成独占的「tick 使能寄存器」。

## 4. 模型行为与近似边界

### 4.1 实现（`nikon_d300.c`）

- **门控与映射**：`d300_env_on("D300_B_TICK48")`（默认关，不开时不建窗口）；仅在
  `d300_b_init`（B 侧）且 `cpu != NULL` 时接入；窗口 `0x48..0x4F`（`0x48` 起 8 字节），
  `DEVICE_BIG_ENDIAN`，`valid`/`impl` 访问宽度 1..2 字节，`overlap` 优先级 3 覆盖普通 RAM。
- **状态与读写**：8 字节影子 `regs[8]`，所有读写先落影子（保证 `0x4F` 回读一致，兼容 RMW/轮询）；
  内部常量 `D300_B_TICK48_CTRL = 0x06`（`0x4E - 0x48 = 6`，低字节在其后一字节 `+7` 即 `0x4F`）。
  仅当一次写覆盖低字节 `0x4F`（`off <= 7 && off+size > 7` 对应的宏判定）时检查低字节 `lo`：
  - `lo & 0x01 != 0`（如固件 `0x1B`）：`armed=true`，`timer_mod(now + period_ns)` 武装/重装载；
  - `(lo & 0x1B) == 0`（如 `0x00`）：`armed=false` 且 `timer_del` 停表；
  - ISR 应答 `0x1A`（bit0=0 但 `lo & 0x1B = 0x1A != 0`）：既不重装也不停表，原周期定时器继续到期。
- **到期回调**：`b_tick48_timer_cb` 只递增模型内部计数 `s->ticks`、调用
  `fr_request_irq(s->env, s->vec, s->level)`（默认 `vec=0x18`、`lvl=0x12`）并按
  `period_ns` 重新 `timer_mod`。**不写任何客户机 RAM、不直接改内核数据结构**；`irq_pend`
  的锁存与合并交给既有 `fr_request_irq` 机制（若同时开启 `D300_ICR=1`+`D300_ICU_ICR_LEVELS=1`，
  级别由既有 ICR08 钩子动态覆盖，模型无需重复读 `0x448`）。
- **复位**：注册 `qemu_register_reset(d300_b_tick48_reset, s)`——`timer_del`、清影子
  `regs`、清 `armed`/`ticks`/`writes`；不调 `fr_cancel_irq` 以免误撤同向量共享请求，而 CPU 自身
  `fr_cpu_reset_hold` 会清零 `env->irq_pend[]`。`system_reset` 后固件重新执行启动 init 写
  `0x1B` 时自然重新武装。
- **日志防洪泛**：`D300_B_TICK48_LOG=1` 时 arm/stop 记录，tick 只打前 5 条与每 500 条，
  read 日志只在前 5 个 tick 之前打，避免重蹈 R163 的日志洪泛扰动。

### 4.2 环境变量（均已同步 `qemu-fr/docs/device-env-vars.md` 与 `.en.md`）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `D300_B_TICK48` | 关 | `=1` 建模型窗口，默认不建逐字节不变 |
| `D300_B_TICK48_PERIOD_US` | `5000`（5 ms） | 周期虚拟时间 us，钳位 `100..10000000` us |
| `D300_B_TICK48_VEC` | `0x18` | 请求中断向量 |
| `D300_B_TICK48_LVL` | `0x12` | 请求级别（对应固件 ICR08=`0x12`） |
| `D300_B_TICK48_LOG` | 关 | 有限条诊断日志 |

### 4.3 近似项与不可宣称边界

- **周期 `5000 us` 是模型参数，不是真机频率**：`[0x48]=0x80E8`（33000）虽被固件实证写入，
  其分频/重装含义与 `0x80E8` 器件身份未获一手硅手册证实（`docs/03-frbox.md` V54/V55 已明确
  `0x80E8` 在 ROM 作数据出现 20+ 次，非专用 tick 周期常量铁证）。
- **KI#191（真机 tick 源器件身份与频率）继续 OPEN**：本模型是「实证寄存器写驱动 + 显式周期
  参数」的外设最小替身，不是 FR60 真机定时器芯片逆向完成的证明。`0x4E` 被 `0x404AC`/
  `0x40070000` 链共享的硬件关系未完全定性（本模型用 `0x1B` 掩码全清停表只作最小兼容近似）。
- **不宣称 P1 自然双固件打通**：本轮动态底座沿用 A 侧 g4b（含 `setflg-on-pc=0x81720` 与
  `inject-on-pc=0x0ADEB6` 诊断注入）及 `D300_A_D582`/`D300_A_DMA208` 底座旋钮，仅证明
  **B 侧 tick 模型契约与固件 ISR/tick/延时唤醒/cmd09 链在 B 侧自然闭环**，A 侧 Task1/Task6
  自然启动链仍受 UART1 RX 后续字节、`[0x560]` bit3 等外部源缺口约束。

## 5. 验证结果

### 5.1 编译

将 `nikon_d300.c` 同步至 QEMU 源码目录后执行增量构建：`ninja -C <QEMU_BUILD> -j12 qemu-system-fr`，
项目默认带 `-Werror`、`-Wdeclaration-after-statement`、`-Wsign-compare`，**编译通过 0 警告**。

（开发过程中曾有一次 `-Werror=format`：`s->period_ns / 1000LL` 表达式类型为 `long long`
而本平台 `PRId64` 为 `long`，已改为显式 `(int64_t)(s->period_ns / 1000)` 通过。）

### 5.2 定向探针 `probe_r185_b_tick48_vec18_model.py`（9 PASS / 0 FAIL）

工件：`results/analysis/artifacts/r185_b_tick48_vec18_model/r185_b_tick48_vec18_model.json`。
40 s × 4 并发（A 侧 R170/R180 底座），4 组 B 侧均不设置 `D300_TIMER_TICK` 与 `D300_CF`，
全部 `phase=spi`、`error=None`：

| 检查 | 结果与关键实测数据 |
| --- | --- |
| S1–S4 静态 | 固件 init `0x80E8`→`0x48` / `0x1B`→`0x4E`、ISR `0x1A` 写 `0x4E` 应答解码一致；槽 `0x000EFF9C=0x04046E`；C 模型窗口/掩码/复位锚点齐（含钉死 `D300_B_TICK48_CTRL 0x06` 防偏移回归）；中英 env 文档齐 |
| D1 默认关负对照 | `banner_n=0`（模型窗口未建）、`0x040A44` 命中 **0**；非恒真锚点：固件自然 init 写 `[0x4E]=0x1B`（PC `0x040460`）经 `stw` 观测 **>=1 次**（证明观测链有效且默认关不吞固件自然写） |
| D2 模型开 ISR+应答 | `0x040A44` 命中 **64**（打满 `reglog-max=64` 采样上限，最早 step `191,531`）；ISR `0x04047A` 写 `0x4E=0x1A` 的不同步数达 **999 个**（采样窗口内），跨至约 `3.85e9` 步仍在持续，首次应答后仍有大量后续 tick —— 证明写 `0x1A` 清 bit0 未拆周期 |
| D3 64 位计数器自然写 | 客户机 RAM `0x68000110..0x68000117` 由固件 PC `0x040A5A`/`0x040A5C` 自然写入，截取的窗口内即有 **1990 笔**、不同 `(addr,new)` 组合 >=5 且末段值已增至约 `995` —— 排除模拟器代写 RAM |
| D4 `cmd09` 自然发送点 | 不开 `D300_TIMER_TICK`/`D300_CF`，仅 `D300_B_TICK48=1` 即命中 `0x019EAA6` **1 次**（step `5,409,810`，早于 R180 `D300_TIMER_TICK` 组的 `5,952,771`） |

### 5.3 `system_reset` 复位重装补充实测

B 侧单独开 `D300_B_TICK48=1` + `D300_B_TICK48_LOG=1`，HMP `cont` 8 s → `system_reset` →
再 `cont` 8 s → `quit`：

- 复位前日志走到 `tick #1500` 以上；`system_reset` 后再次出现 `arm ctrl_lo=0x1B`，
  随后 tick 日志重新从 `tick #1` 开始递增（证明 reset 回调取消了旧定时器、清零了计数/状态，
  且窗口在热复位后仍正常接收固件重装写）。
- `probe_reset_devices.py`（`QEMU` 指向新编译二进制）：**26 项全部 PASS**（含 B 机
  `system_reset`、CF/DIM/定时器清理、进程与 monitor socket 清理回归）。

### 5.4 开发期自纠错记录（如实留痕）

首版实现误把 `D300_B_TICK48_CTRL`（`0x4E` 相对窗口基址 `0x48` 的偏移）算成 `0x04`
（十六进制减法笔误：`0x4E - 0x48 = 0x06`），导致 `b_tick48_write` 对 `off=6` 的写提前返回、
模型只建窗口不武装。R185 首轮动态因此 D2/D3/D4 失败（3 FAIL）。通过 `D300_B_TICK48_LOG`
日志、`info mtree -f` 平坦视图与 GDB `m4e,2` 物理读写日志交叉定位到写回调未进入武装分支，
修正宏为 `0x06` 并在静态 S3 中增加 `0x06` 字面锚点断言后重测 9/9 通过。此过程说明探针
「负对照非恒真 + 正对照独立外部可观测量（RAM stw/ISR ack）」有效拦截了假阳性。

## 6. 复现与快速验证

```bash
# 构建（仓库脚本自动同步并增量编译，默认 -Werror）
bash qemu-fr/tools/rebuild.sh
# 定向验证（不跑全量 gate_all.sh）
python3 -u qemu-fr/tools/probe_r185_b_tick48_vec18_model.py
python3 qemu-fr/tools/probe_reset_devices.py   # 需 QEMU 路径环境变量可找到二进制
python3 qemu-fr/tools/audit_assertions.py
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/check_upload_rules.py --mode normal
```
