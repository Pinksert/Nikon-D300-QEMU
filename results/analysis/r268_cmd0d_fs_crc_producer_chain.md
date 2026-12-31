# Round 268 — 真实 CF/FAT32 到 `cmd 0x0D` 生产者与 poster 的端到端闭合、FS/CRC 门因果与 `pol_flg(7,2)` 边界

- **日期**：2026-12-31
- **路径记法说明**：产物 JSON 的 `path_hex` 字段记录客户机 RAM 路径缓冲的原始字节 hex（首 3 字节 `41 3A 5C`），探针以 `fat_path_hex()` 构造期望字节做严格等值断言；正文以「卷 `A:` 根目录的 `<文件名>`」表述。
- **轮次 / 条目**：Round 268；[`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §一.1（P1：B 侧 `cmd 0x0D` 升级/握手命令生产者链在真实文件系统、真实签名与真实 CRC 下的端到端实证，并补齐 `0x17A71A` 第 4 项 `sys_pol_flg(7,2,2)` 实测上游）
- **固件 / QEMU**：`data/B3000111.bin`（B 基址 `0x40000`）；仓库当前 `qemu-system-fr`（QEMU 8.2.9，未改 C/H，未重编）
- **探针**：`qemu-fr/tools/probe_r268_cmd0d_fs_crc_producer_chain.py`（**24 PASS / 0 FAIL**）
- **机器产物**：[`artifacts/r268_cmd0d_fs_crc_producer_chain/r268_cmd0d_fs_crc_producer_chain.json`](artifacts/r268_cmd0d_fs_crc_producer_chain/r268_cmd0d_fs_crc_producer_chain.json)
- **严格边界声明**：
  - **零 C/H 改动、零新增环境变量、零客户机门变量/mode/flag/D442/0x843E 内存写入、零 `int #0x40` 旗标注入**；跳板本身也不含任何 `int #0x40` 指令。
  - CF 文件镜像由探针在宿主机写成标准 FAT32 磁盘文件（这是**外部 CF 卡介质内容**，不是客户机 RAM）。
  - `D2–D9` 仅使用仓库**既有默认关模型 env**：`D300_CF=1 D300_CF_CIS22=1 D300_CF_RW=1 D300_FW_STAGE=1` 与既有虚拟定时器 `D300_TIMER_TICK=1 D300_TIMER_MS=2`。
  - 调用触发方式：在**非磁盘 I/O 任务 tid7**（任务表实测 TCB `0x68000244`、prio 6、入口 `0x175192`）处于 RealOS `STATE_WAITING`（`TCB+8 == 0x100004`）时，把其保存栈帧的恢复 PC 指向 SDRAM 纯函数跳板（仅含 `ldi/call/st/bra *-2`），依次 `call 0x17A60E`（升级文件扫描入口）和 `call 0x17AC50`（升级执行/生产者调度体）。这属于**外部入口动作替身**（替代未建模的物理按键矩阵 / 菜单导航进入该功能），不是自然按键打通；`C` 上下文全局 `[0x9F5A3118]` 也未被改写。
  - **P1 §1 仍保持 `[OPEN]`**：① 自然基线（D1）下 `0x17A60E`/`0x17AC50` 全 0 命中；② `cmd 0x0D` poster 发出后 B 机仍停在 **flag 3 `0x4000` 的 A 端握手等待**（B-only 无 A 端响应帧，真实双机 A↔B IPC 交换与 Flash 擦写收尾未做）。

---

## 结论摘要

1. **B 侧 `mode 1` 与 `mode 2` 的 `cmd 0x0D` 生产链首次在真实 QEMU、真实 FAT32 文件与真实 CRC 下端到端跑通到 poster**（此前工作只走到 `0x17A71A` 预检或 Oracle 打桩生产者）。在纯函数跳板触发下（零 flag/门 RAM 注入），固件用真实指令完成：
   - `0x17A60E` → 通配符 `B300????.BIN` / `A300????.BIN`（`0x17BA58`）→ setter `0x17B52E`/`0x17B59E`（大小门）→ `fs_open`/`fs_seek`/`fs_read` 校验 → writer `0x17B852`（写 `mode=1`）或 `0x17B8AC`（写 `mode=2`）并把完整路径写入 `0x9F59F90A`（`卷 `A:` 根目录的 `B3000111.BIN`` / `卷 `A:` 根目录的 `A3000111.BIN``），`0x17A60E` 返回 `r4=1`。
   - 接着调用 `0x17AC50`：mode 1 分支过 `0x17A71A` → FS 门 `0x17AE04(0x700000)`（实参 `r4=0x700000`）真实把 **7 MB** 文件从 CF 读进 staging RAM `0x80000000`（首尾 32 字节与原文件逐字节一致）→ `0x125A42` CRC16/XMODEM 计算后余数实测 **`r4=0`**（`0x17ACE0` 采样）→ 进入生产者 **`0x17AE82`**（1 次命中）→ 真实指令 **`0x17AEAA borh #8` 把 `cmd 0x0D` 字节 `[0x9F58D44E]` 从 `0x00` 写为 `0x80`**（`stw` 监视实证）→ poster **`0x12E6F8`** 被以 **`r4=0x0D`** 调用（poster 命中步数比 `0x17AE82` 入口晚 27 个 `insn_count` 步）→ poster 置槽标志 **`[0x9F58D5AD]=0x80`**。
   - mode 1 生产者随后在无 A 端响应下按 `<500 ms` 时钟窗循环 `twai_flg(3,0x4000)` 超时并返回 `r4=0`，因此 `0x17AC50` 走 `0x17ACF0 beq` **干净返回而不进入 `0x14E614`（SDRAM Flash 擦写例程跳转）**：D9 实测 `0x17AE82` 命中 1 次、`0x14E614` **0 命中**、跳板完成 DONE（全链约 **1.4 s 墙钟**完成）。
   - **mode 2**（卡上放 `A3000111.BIN`，大小 `0x80002`）：`0x17A60E` 写 `mode=2`、路径 `卷 `A:` 根目录的 `A3000111.BIN`` 后，`0x17AC50` mode 2 分支调 `0x17AE04(0x80002)` 实读 524,290 字节、CRC 余数通过（size `==0x80002` 触发 `0x125A42`），进生产者 **`0x17AF0A`**（1 次命中），真实指令 **`0x17AF2E borh #4` 把 `D44E` 从 `0` 写为 `0x40`**（`stw` 实证），poster `r4=0xD` 在 `0x17AF0A` 入口后 22 个 `insn_count` 步被调用、槽标志 `0x80` 已置位；随后 `0x17AF0A` 按固件设计停在 **`wai_flg(3, 0x4000)`（SVC `0xD2`，无超时）** 等 A 端应答——这是**真实的 A↔B 握手分界点**。
2. **5 组单变量负对照把每一道门独立隔离证明为非恒真、缺一不可**（同样使用纯函数跳板，无任何门值改写）：

| 负例 | 唯一改变的变量 | 实测断点与结果 |
| --- | --- | --- |
| D5：默认 CIS（无 `0x22` FUNCE tuple） | 只关 `D300_CF_CIS22`（`B3000111.BIN` 仍在卡上） | `0x843E=0`、`D442=0xC0`（bit5=0）→ `0x17A61E` 预检返回点实测 **`r4=0`**；`mode=0`、`0x17AE04` 0 命中、`D44E=0`、槽标志 0 |
| D6：空 FAT32 卡（无固件文件） | 卡上不放任何文件（CIS22 开，`D442` bit5=1） | `0x17B52E` setter **0 命中** → `mode=0`、`0x17AE04` 0 命中、`D44E=0` |
| D7：大小差 1 字节（`0x6FFFFF`） | `B3000111.BIN` 截短 1 字节（通配符仍匹配） | `0x17B52E` 进入 **1 次**，但内层 `0x17B71A`（`fs_open`/签名读取）**0 命中**——`size == 0x700000` 门在打开文件前拒绝；`mode=0`、`D44E=0` |
| D8：正文翻转 1 bit（坏 CRC） | 仅把文件偏移 `0x20000` 处字节 XOR `0x01`（大小与签名均不变） | **`mode=1` 照常写入**、路径照常生成；`0x17AE04(0x700000)` 照常把 7 MB 读进 staging（`0x20000` 处实测读到改动后字节）→ CRC 返回点 `0x17ACE0` 实测 **`r4 = 0xE9B2`**（与纯 Python CRC 逐位一致）→ 因余数非 0，**生产者 `0x17AE82` 真实 0 命中、`D44E=0`、槽标志 0**，跳板正常完成 |
| D1：自然基线（不注入跳板） | 零触发，CIS22 模型开，被动跑 10 s | `fs=3`、`D442=0xE0`（bit5=1）、`0x843E=1`，但 `mode=0`、`D44E=0`、`0x17A60E`/`0x17AC50` **全 0 命中**（boot 正对照 `0x40384` 恰 1 次） |

   尤其是 D7 与 D8 对照揭示了升级文件选择层与执行层的**分工**：`0x17A60E` 的 mode 选择只做大小、签名和版本读取，**不做全文件 CRC**；全文件 CRC16 余数校验是在后续 `0x17AC50` 的 `0x17AE04` 文件读取之后才执行，并由其单独拦截坏包。

3. **闭合 R266 遗留的 `sys_pol_flg(7,2,2)`（`0x17A71A` 第 4 项条件）实测与 flag 7 `0x2` 上游**：
   - R266 当时对 `pol_flg` 只做了「乐观假设返回 0」的字节条件复算，未实测 SVC 返回。本轮用真实 QEMU 直接测 `0x17A71A` 返回点 `0x17A786`：在缺少 flag 7 `0x2` 的自然状态下调裸 `0x17A60E`，`0x17A71A` 在 cond4 `pol_flg(7,2,2)` 返回非零错误码（`0x17A75E` 后 `r12` 实测为 **`0xFFFFFFEB`**）而返回 `r4=0`。即 `D442` bit5 之外，`flag 7 bit 0x2` 也是一项独立的实码事件门。
   - **flag 7 对象定位**：ROM 表描述符 `0x551B0` = `{max_id=17, stride=16}`，flgid 7 的表项位于 `0x55214`，指向 RAM 对象 **`0x68000918`**；对象 `+8` 字节（`0x68000920`）即当前事件标志位字。
   - **flag 7 `0x2` 的自然生产站点是 `0x15D2DA`（`set_flg(r4=7, r5=2)`）**，所在函数为 **`0x15D21E`**。Oracle 实跑 `0x15D21E` 证明其产生 `set_flg(7,0x2)` 的硬门是 **`u8[0x9F5AFB31] == 0`**（为 0 时发 `(7, 0x2)`；为 1 时只发 `set_flg(7, 0x4)` 而不发 `0x2`）。`0x15D21E` 由 **Task 21 主循环 `0x15C8F2`** 在卡检函数 `0x15CB52` 返回 `r4 == 0` 的分支（`0x15C8E6` call → `0x15C8EA beq` 到 `0x15C8F2`）调用。
   - 在可写 FAT32 卡正常挂载完成（`D300_CF_RW=1`，固件顺利建目录项）+ CIS22 配置下，flag 7 `0x2` **由自然固件指令自行置位**（D2 末态 flag 7 位字实测 `0x26`，含 `0x2`），所以 D2–D9 的正例**连 flag 7 都不需要任何 SVC 替身**，纯函数调用跳板即可通过 `0x17A71A`。

4. **发现历史 FAT 注入实验自死锁的机理根因：`tid 1` 本身就是磁盘 I/O 工作线程，不能用它跑 FS 调用**：
   - ROM 任务表实测：`tid 1`（TCB `0x6800013C`，prio 14，入口 **`0x150D1A`**）的主循环 `0x150D1C` 内部调用 `0x15AE52` 执行 `wai_flg(8, 0x80000000)` 等待 ATA 完成位并执行扇区读写——它正是 **CF/ATA 块设备 I/O 服务线程**。
   - 历史探针（`probe_fw_update_inject`、`probe_d442_event22_chain` 等）用 TCB 切换劫持 **tid1** 去调升级/FS 函数时，tid1 常常是在持着磁盘互斥锁 **`sem 24`（ID `0x18`）** 的状态下阻塞于 I/O 完成 flag；把它强行切去跑 `0x17A60E` 目录扫描 → `0x14F858` 又调用 **`wai_sem(24)`** → **自己等自己持有的信号量，自死锁**。
   - 本轮实测抓到了这一死锁的直接现场：劫持处于 `0x100004` 等待态的 tid1 后，tid1 新状态变为 `0x200004`（sem 等待），其保存栈帧恢复 PC 为 **`0x14F866`**——恰好是 `0x14F864 int #0x40`（`0x14F85E ldi #0xCB` wai_sem / `0x14F860 ldi #0x18` sem 24）之后的 `nop` 指令。
   - 改为只在 **`STATE_WAITING`（`TCB+8 == 0x100004`）** 时劫持**非 I/O 任务 tid7**（prio 6，挂入其自身优先级就绪队列头 `0x68000030`），tid1 不被打断、自由处理 ATA 请求，FAT 目录枚举与 7 MB 文件读取全部顺畅完成（tid7 劫持首轮即成功 `tries=1`）。这解释了为何过去在 tid1 上做目录枚举/文件读取总表现为偶发卡住或返回错误。
   - 注：FR gdbstub 实测不支持 `g`/`P` 全寄存器读写（返回空/`E22`），所以 GDB 层面的 TCB 保存栈切换仍是必要手段；关键约束是「只在 `STATE_WAITING` 切换」与「绝不劫持持有锁的 I/O 工作线程」。

5. **`0x1A1DD4`（FUNCE `0x22` 判定）真值表与 `data0!=2` 寄存器怪癖复核**：
   - 真实 ROM Oracle 跑 24 组 `(data0, data1)`：当 `data0 == 2` 时，`0x1A1DD4` 按 **`(data1 & 4) != 0` 返回 `1`，`& 4 == 0` 返回 `0`**（与 QEMU `d300_cf_ata.c` 注释及 `D300_CF_CIS22` 的 `02 04` 载荷一致；早期报告写成 `&4==0` 是把 `0x1A1DE4 bne:d` 的延迟槽 `0x1A1DE6 ldi #1` 读反了）。
   - 当 **`data0 != 2`** 时（如 `data0=1` 或 `3`），函数走 `0x1A1DDA bne:d` 提前跳到 `ret:d` 路径，**未设置 `r5=0` 就执行 `ret:d` 延迟槽 `mov r5, r4`**——Oracle 用哨兵 `r5=0x5A5A1234` 实测 `r4` 原样返回 `0x5A5A1234`。外层 `0x1A1CD8 stb` 会把该低字节写进 `desc+0x3E`（ch0 `0x843E`）——证明畸形 CIS FUNCE 元组可把不确定的调用者 `r5` 低字节写进通道配置字段（属固件侧健壮性缺陷证据）。
   - 完整 CIS 遍历 `0x1A1C16` Oracle：默认 CIS（`d300_cf_ata.c` 内建 58 字节表）不写 `0x843E`；`D300_CF_CIS22` 元组 `22 02 02 04` 与 CF 厂商常见样例 `22 03 02 0C 0F`（SanDisk 型）都通过真实指令 `0x1A1CD8` 写 `0x843E=1`；坏载荷 `22 02 02 00` 写 `0x843E=0`。

6. **CRC16 模型闭合**：`0x125A42` 使用 ROM 表 `0x1B8C90` 计算 **CRC-16/XMODEM（poly `0x1021`、初值 0、无反射）**，256 项表与生成式完全一致；返回值（`r4`/`r6`）是**余数本身**，`0x17AC50` 要求 **`余数 == 0`** 才放行生产者。本地三份固件末尾 2 字节就是 CRC 值（`crc(data[:-2]) == u16be(data[-2:])`），所以全长 CRC 余数均为 `0x0000`；正文偏移 `0x20000` 翻转 1 bit 后余数分别为 `0xE9B2`（B111/B112 同位置同为 `0xE9B2`）与 `0x7B61`（A111）。

---

## 静态（S1–S6）、纯函数（P1–P4）与 Oracle（O1–O5）证据明细

| 编号 | 检查内容 | 结果要点 |
| --- | --- | --- |
| S1 | CIS 描述符与写点锚点 | `0x1A3602 ldi:20 #0x1000`（填 `desc+4` CIS 窗口）、`0x1A1B64` 调用 `0x1A1C16`、`0x1A1CD8 stb` 写 `entry+0x3E`（`r13=0x3E`） |
| S2 | CIS 元组分派与 FUNCE 判定常量 | `0x1A1C92/9A/A0` 分别 `ldi` `0x21/0x1A/0x22`；`0x1A1CA4` 跳 `0x1A1CC0`；`0x1A1DD8 cmp #2`、`0x1A1DE2 and`（掩码 4） |
| S3 | `0x17AC50` mode 1 分支链 | 跳表 4 项 `0x17ACAA/0x17AD06/0x17AD58/0x17ADA0`；mode 1 依次 `0x17A71A`→`0x17AE04(r4=0x700000)`→`0x125A42`→`0x17ACE2` CRC==0 跳 `0x17ACEC`（`call 0x17AE82`）→`0x17ACFC` 装 `0x14E614` |
| S4 | `0x17AE04` FS 门调用序列 | 前后 `0x15DC3A`/`0x15DC7C`；`fs_open(0x9F59F90A)`、`fs_read(fd, 0x80000000, size, ...)`（`0x14F59A`）、`fs_close`（`0x14F56E`） |
| S5 | 生产者写值与 poster 参数 | mode 1 `0x17AEAA borh #8`（`0x80`）；mode 2 `0x17AF2E borh #4`（`0x40`）；均调用 `0x12E6F8` 且延迟槽 `ldi #0xD, r4`；`0x17AE82` 超时上界常量 `500` 与时钟 `0x40492` |
| S6 | 任务表与 flag 7 布局 | tid1 TCB `0x6800013C` entry `0x150D1A`；tid7 TCB `0x68000244` prio 6 entry `0x175192`；flag 7 表项 `0x55214` 指向 `0x68000918`（`count=17, stride=16`）；`0x17A60E` 直接相对调用 0 处（经 `0x21C1FA` 等寄存器调用） |
| P1–P4 | 纯函数 | CRC 表与 poly `0x1021` 生成式全等 + 全长/翻转余数；FUNCE 纯函数正反例；通配符 `?` 单字符语义正反例；500ms 循环模型 |
| O1 | `0x1A1DD4` 24 组 ROM 真值表 | `data0==2` 按 `data1&4` 返回 1/0；`data0!=2` 原样返回哨兵 `r5=0x5A5A1234`（0 失配） |
| O2 | `0x1A1C16` 完整 CIS 遍历 | 默认 CIS 0 次写 `0x843E`；CIS22 `02 04` 与 SanDisk `02 0C 0F` 均仅由 PC `0x1A1CD8` 写 `1`；`02 00` 写 `0` |
| O3 | `0x125A42` CRC 差分 | 6 组随机 1KB 缓冲真实 ROM 与纯 CRC 0 失配 |
| O4 | `0x17AE82` 生产者循环 | poster 恰 1 次 `(pc=0x17AEB2, r4=0x0D)`、`D44E=0x80`、步进 100ms 时钟下 `twai_flg(0x56)` 5 次后返回 `r4=0` |
| O5 | `0x15D21E` flag 7 置位门 | `u8[0x9F5AFB31]==0` → 记录 `set_flg(7,2)`；`=1` → 仅 `set_flg(7,4)`（外部显示/UI helper 显式桩返回 0） |

---

## 证据分级与保留边界（防止误读为「P1 已自然打通」）

1. **自然执行的部分（D2–D9 内固件侧全部指令）**：CF FAT32 挂载与卷初始化、CIS 遍历与 `0x843E`/`D442` bit5 写入（在 `D300_CF_CIS22=1` 外部卡模型下）、flag 7 `0x2` 的置位（D2–D9 中纯固件 `0x15D2DA` 自然执行，无任何 SVC 旗标注入）、`0x17A60E` 目录扫描/签名版本校验/`mode` 与路径写入、`0x17AC50` 所有分支与预检调用、`0x17AE04` 的真实 FAT `fs_open`/`fs_read`/`fs_close` 与 CF ATA/DMA 读取、`0x125A42` 全文件 CRC、生产者 `0x17AE82`/`0x17AF0A` 与 poster `0x12E6F8` 及槽标志写入。
2. **显式外部替身（明确非自然）**：
   - **入口替身**：tid7 SDRAM 纯函数跳板代替物理按键矩阵与 UI 导航进入升级功能。自然基线 D1（10 s）已证明没有该触发时 `0x17A60E`/`0x17AC50` 仍 0 命中、`mode` 保持 0。
   - **外部 CF 卡 CIS 替身**：`D300_CF_CIS22=1` 提供 `CISTPL_FUNCE(0x22)` 元组 `22 02 02 04`（默认 CIS 不含该元组，D5 已证默认 CIS 下预检失败）。真机 D300 所用 CF 卡是否声明该元组仍未经硬件确认。
   - **模型/定时器配置**：`D300_FW_STAGE=1`（8 MiB staging RAM `0x80000000`）、`D300_CF_RW=1`（允许挂载写 `NIKON001.DSC`）、`D300_TIMER_TICK=1`（既有默认关定时器中断模型，非默认底座自然中断源）。
3. **停在真实 A↔B 边界**：
   - mode 1 poster 发出 `0x0D`（payload `0x80`）后，B 侧需要 **flag 3 的 `0x4000` 位 + 应答字节 `D44B` bit7**（参见 `docs/cf-fw-update-chain.md` §6.2，真机由 A↔B IPC 回调 `0x12EE6A` `set_flg(3,0x4000)` 给出）。B-only 下 500ms 超时返回 0 属预期，因此 Flash 擦写与固件切换未触发。
   - mode 2 poster 发出 `0x40` 后阻塞在 `wai_flg(3,0x4000)` 等待 A 应答，同样未被满足。
   - **P1 §1（A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链闭环）仍为 `[OPEN]`**，本轮闭合的是 **B 侧从真实升级包文件到 `cmd 0x0D` poster 发出**这一段此前未在真实 FS/CRC 下连通的内部链，并把 A 侧应答唤醒（flag 3 `0x4000`）精确定位为下一道分界。

## 下一步可直接选点建议

1. **接 A 端响应闭合 `cmd 0x0D` → flag 3 `0x4000` 唤醒（通往 A↔B 真实 IPC 的最短路径）**：
   - 在双机/桥接配置（`d300-ab` 或现有 `d300_ab_bridge.py` + A 机）下复现本轮 B 侧 `mode 1` 生产链，观测真实 `cmd 0x0D` 帧是否到达 A 侧并触发 R262 解码的 `cmd 0x0D` RX 契约/bit14 链或 A 侧 Task 1 相关位。
   - 若先做 B-only 协议级验证，可用既有默认关对端替身 `D300_FW_PEER=1` + 仅在握手消费点投 `set_flg(3,0x4000)` 的**显式标注替身**（严格分开标注，不与自然混称），并使用**临时 Flash 镜像 + 正确 `D300_TIMER_LVL=0x12`/`D300_TIMER_MAX` 参数**（见 `cf-fw-update-chain.md` §6.3）验证后半段而不触碰仓库固件；mode 1 成功后跳板尾部 DONE 不会执行（Flash 例程自旋在 SDRAM `0x9F58BF88`），断言应改为监测终端 PC `0x9F58BF88`。
2. **追 `u8[0x9F5AFB31]` 与卡检 `0x15CB52` 返回 0 的自然条件**：解释为什么在 `D300_CF_RW=1` 挂载完成后 flag 7 `0x2` 能自然置位、默认底座下为何不置位（上游是卡状态/去抖状态机与 `0x15CB52` 返回值），并与 `0x9F590603` 门字节关系闭合成纯函数。
3. **与 §一.2 事件环/物理按键链合流替代入口跳板**：若 §一.2 的 T19/T22 dormant 闸与事件环入队 `0x138C72` 被打通，把「真实按键 → `C` 上下文 → `0x207FC0` → `0x21CB2C` 包装 → `0x17AC50`」接成本轮已验证的 `0x17AC50` 链，可去掉入口跳板。

## 验证与复核

- 本探针：`python3 qemu-fr/tools/probe_r268_cmd0d_fs_crc_producer_chain.py` **24 PASS / 0 FAIL**（S1–S6 6 项、P1–P4 4 项、O1–O5 5 项、D1–D9 9 项，WSL 严格串行单次运行，客户机日志逐流式扫描且带 45 MB 体积熔断）。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**。
- `python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools`：**435 个探针文件 0 FAIL / 76 条既有 WARN**（本探针 0 WARN，较 R267 的 434 个净增本探针 1 个）。
- `python3 qemu-fr/tools/audit_boundaries.py`：退出码 0，`env_total=694` / `device_vars=320` / `undocumented_device=32` 与 R267 完全一致（零 C/H、零新增 env）。
- `python3 qemu-fr/tools/audit_docs.py`：files=475、relative_links=1934、broken=0、oversized=0、dup_headings=0（含本报告的最终计数）。
- `python3 qemu-fr/tools/check_upload_rules.py --mode pending` 与 `--mode head`：均 PASS。
- C/H 零改动，无需重编 QEMU，未跑全量 `gate_all.sh`。
