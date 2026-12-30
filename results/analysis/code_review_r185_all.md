# 全代码静态与针对性审查报告（Round 185，基线 `1cacee7` / Round 183）

## 1. 审查范围与方法（不跑全量 `gate_all.sh`）

应用户「审查所有代码」要求执行。审查对象是仓库产品代码（`qemu-fr/hw/fr/`、
`qemu-fr/target/fr/`、`qemu-fr/tools/`、`emu/` 被引用的模型/Oracle 与根/子目录 shell 脚本），
并对本会话及近期新增的改动做重点人工复核。**按既定约束未运行全量 71 维 `gate_all.sh`**。

执行的自动化与静态检查（全部实跑，非纸面声明）：

| 检查项 | 范围 | 结果 |
| --- | --- | --- |
| Python 字节码/语法编译（`py_compile`） | 全仓 `.py`（排除 `.git`/`_archive`/`.workbuddy`），共 **494 个文件**（含 PEP 701 f-string 在 Python 3.11 兼容性） | **0 失败** |
| Python `SyntaxWarning`（无效转义）扫描 | `qemu-fr/tools/*.py` 逐个 `compile(..., "exec")` 捕获 `SyntaxWarning` | 审查时发现 **1 处**（已修，见 P3-3），修后 **0 处** |
| Shell 语法 `bash -n` | 全仓 `.sh`（排除 `.git`/`_archive`/`.workbuddy`），在 WSL bash 下检查，共 **130 个文件** | 工作树 CRLF 导致 2 个报错（根因查明并规范化后 **0 失败**，HEAD blob 本身为 LF，见 P3-4） |
| C 危险函数扫描 | `qemu-fr/hw/fr/` 与 `qemu-fr/target/fr/` 下 `strcpy/strcat/sprintf/vsprintf/gets/scanf/sscanf/system/popen/mktemp/tmpnam` 全词匹配 | **0 处命中**（注：属模式扫描，非逐行形式化内存证明） |
| `-Werror` 增量编译 | QEMU 源码构建 `ninja ... qemu-system-fr`（项目默认 `-Werror` + `-Wsign-compare` + `-Wdeclaration-after-statement`） | 新模型改动后 **0 error / 0 warning 通过** |
| `audit_assertions.py` | 全部 `qemu-fr/tools/*.py`（磁盘 **350** 个：349 本轮提交后已跟踪 + 1 个并发未提交 R184 探针） | **0 FAIL / 76 既有 W1 WARN** |
| `audit_boundaries.py` | env/stub 入口与文档语料交叉核对 | 审查时 `undocumented_device=33`（含本轮早先漏登的 `D300_GDB_TIMEOUT`）、`undocumented_tooling=72`；修复后当前工作树 **`undocumented_device=32`（逐项核对全部为历史 R21–R41 探针 `_WORK`/`_KEEP`/`_DURATION` 类变量）、`undocumented_tooling=65`**（该脚本语料含 `results/analysis` 子串匹配，本报告枚举历史变量名与并发 R184 未提交文档会各影响计数浮动 1–3，非新增旋钮）；跨盘 `--json` 崩溃 bug 修复（P2-1） |
| `probe_reset_devices.py` | 设备复位清理回归（指向新编译二进制） | **26/26 PASS** |
| R185 定向模型探针 | `probe_r185_b_tick48_vec18_model.py`（默认关/模型开/计数器/应答/cmd09） | **9 PASS / 0 FAIL**；另实测 `system_reset` 后重新 `arm` 且 tick 计数从 `#1` 重启 |

审查期间并发定时任务正在推进 **R184**（在工作树中修改 `target/fr/{cpu.c,cpu.h,helper.c,translate.c}`
及部分文档并创建 R184 探针/临时脚本）。本报告的修复与提交**严格限定在自有文件白名单**，
未触碰、未暂存 R184 的任何文件；计数处明确区分「已提交」与「磁盘含并发未提交文件」。

---

## 2. 已核实并修复的问题（按严重度）

### P1（正确性/关键路径证据缺陷）

**P1-1 R180 报告与静态断言文案误判 ISR「无 MMIO 应答」，且漏引 V54 既有 `vec 0x18` 设施**
- 证据：R180 报告 §1/§2 把 `0x04047A dmovh dir9=0x27` 解释为无硬件应答。FR `dmovh` 直接页
  地址为 `dir9*2 = 39*2 = 78 = 0x4E`，前一条 `0x040478` 装 `r13=#0x1A`，实为写
  `[0x4E]=0x1A`（清 bit0）中断应答（`docs/03-frbox.md` V54 §2/§6 早已实证并记录 ISR
  应答写 `392` 笔）。R180 探针 S2 的**条件表达式本身**只校验指令字段所以当时 PASS，
  但断言名称和报告结论写成了「无 MMIO 应答」，并漏引 `emu/frbox/dev_tick18.py`、
  `fr-cpu.tick-every` 等既有 `vec 0x18` 设施，导致后续把模型缺口描述成「没有任何拉线」。
- 处理：在不篡改已提交历史探针脚本的前提下，在 R180 报告头部加勘误块，并在
  `KNOWN_ISSUES.md`、`README.md`/`README.en.md` 与 R185 报告中统一口径；同时落地
  **默认关 `D300_B_TICK48` MMIO 契约模型**补齐 R180 所指 QEMU B 侧 MMIO 定时器窗口缺口
  （9 PASS / 0 FAIL，详见 [`r185_b_tick48_vec18_model.md`](r185_b_tick48_vec18_model.md)）。

**P1-2（模型开发期自查出、提交前已消除）窗口内偏移十六进制计算笔误**
- `0x4E - 0x48 = 6`，首版宏误写 `0x04`，使 `b_tick48_write` 对 `0x4E` 半字写提前返回、
  模型只建窗口不武装定时器。被 R185 动态 D2–D4 当场拦截（3 FAIL 而非假 PASS），根因查明后
  修正为 `0x06`，并在静态 S3 断言中加入 `0x06` 字面锚点防回归。**已修复，当前代码无此缺陷。**

### P2（中：工具/缓存/审计正确性与可复现性）

**P2-1 `audit_boundaries.py` 在 Windows 跨盘 `--json` 绝对路径下崩溃**
- 复现：仓库位于一个盘（如 `D:`/`C:`），传 `--json` 为另一盘绝对路径时，末尾打印产物路径调用
  `_rel(out_path)` → `os.path.relpath()` 抛 `ValueError: path is on mount ...`，在 JSON
  已写出后仍以非零异常退出。
- 修复：`qemu-fr/tools/audit_boundaries.py` 的 `_rel()` 捕获 `ValueError` 回退为规范化绝对路径
  （`os.path.abspath`），跨盘路径调用实测正常输出并退出 0。

**P2-2 `gate_all.sh` 缓存键漏哈希顶层 `emu/*.py`，且缓存文件非原子写入**
- 现象：① `GATE_CACHE=1` 的 `GATE_BASE_HASH` 已覆盖 QEMU 二进制、`data/*.bin`、
  `tools/*.py`/`*.sh` 与 `emu/frbox/*.py`，但漏了 `emu/` 根下的 Python Oracle（如探针可能引用的
  `fr_emu.py`），只改这些文件不会使缓存 PASS 失效；② 缓存命中只检查 `[ -f "$cache_file" ]`
  存在性，而写入用 `> "$cache_file"` 非原子重定向——两个并发闸门进程共享 `CACHE_DIR` 且跑
  同一键时，一方可能读到刚创建但尚未写完的文件而误判缓存命中。
- 修复（`qemu-fr/tools/gate_all.sh`）：
  - 哈希输入补充 `find "$REPO_ROOT/emu" -maxdepth 1 -name '*.py'`；
  - 写缓存改为先写 `"$cache_file.$$"` 再 `mv -f` 同目录原子替换。
- 验证：抽取脚本函数段做零副作用单元测试，同命令第二次调用命中并输出
  `CACHED PASS（GATE_CACHE=1）`；`bash -n` 通过。

**P2-3 边界审计未文档化变量（本轮/并行闸门引入项）**
- `D300_GDB_TIMEOUT`（`probe_natural_fat32.py` GDB TCP 重试超时，默认 10.0 s）与并行闸门
  `GATE_LPT`/`GATE_LPT_ORDER`/`GATE_BASE_HASH` 被代码读取但未进文档语料。
- 修复：`D300_GDB_TIMEOUT` 与全部 5 个 `D300_B_TICK48*` 旋钮写入
  `qemu-fr/docs/device-env-vars.md` 和 `device-env-vars.en.md`；3 个 `GATE_*` 变量写入
  `qemu-fr/docs/gate-and-boot-stub.md`。实测 `undocumented_device` **33→32**（剩余 32 个全部
  是 `D300_R21_*`..`D300_R41_*` 历史探针 `_WORK`/`_KEEP`/`_DURATION` 等工作目录/窗口保留旋钮，
  属既有技术债而非本轮新增）、`undocumented_tooling` **72→65**（含并发 R184 文档语料浮动）。

### P3（低：一致性、转义、行尾与死代码）

1. **`GATE_INNER_JOBS` 默认值口径不一致**：`gate_all.sh` 内为 `${GATE_INNER_JOBS:-0}`，而文档与
   `gate_inner_pool.py` 均为默认 `1`（`inner_jobs()` 把 `<=0` 归一为 1 所以行为未错，但 shell
   导出值与文档不一致）。已改为 `${GATE_INNER_JOBS:-1}`，单元测试实测导出 `INNER_DEFAULT=1`。
2. **`gate_all.sh` 残留 `run_guard()` 死代码**：0 个调用点，注释仍写着「全局 qemu-system-fr
   进程数敏感维度」，与用户已要求并完成的「4 处改自身进程检查放回并行池」不符。已删除该
   未调用的函数与过时注释，`bash -n` 通过（行为零变化）。
3. **`ui_gallery_pages.py:768` 非 raw Python 字符串内嵌 JS 正则 `\{`/`\w`**：全仓唯一一处
   `SyntaxWarning: invalid escape sequence '\{'`（Python 3.12+ 将该类无效转义告警继续收紧）。
   已改为 `\\{`/`\\w` 形式，Python 字符串求值后输出的 JS 代码与原代码**逐字符相同**（仍为 `/\{(\w+)\}/g`），复测 `SyntaxWarning` 0 处。
4. **本地工作树 3 个 `.sh` 为 CRLF 导致 WSL `bash -n` 失败**：`scripts/verify-remote.sh`、
   `qemu-fr/tools/dump_queues.sh`、`qemu-fr/tools/poke_run.sh`。核对 `.gitattributes`
   （`*.sh text eol=lf`）与 `git show HEAD:...` blob 均为 LF，`git ls-files --eol` 确认为早年
   checkout 遗留的 `w/crlf`；已将这 3 个文件工作树换行规范为 LF 并刷新索引 stat 缓存，git blob
   零 diff。WSL 下重扫 **130/130 `.sh` `bash -n` 全部通过**。
5. **存量 `KNOWN_ISSUES.md` 行 400 计数陈旧**：仍写 R182 时期的「347 已提交 / 磁盘 348」，已随
   本轮基线同步刷新并明确已提交与磁盘（含并发 R184）的区别。

---

## 3. 重点人工复核后确认无新增缺陷的部分

- **A 侧复位与 DMA208 修复（`nikon_d300.c`）**：`D300_A_D592`/`D300_A_D582`/`D300_A_DMA208`
  均注册 `qemu_register_reset`；复位回调先 `timer_del`，且只在自身 `pending` 或本器件完成/状态
  位表明本器件发起过请求时才 `fr_cancel_irq` 对应向量，避免误撤共享向量（如 vec `0x1E`）；
  `uart_reset` 补清 `tx_ack_pending`；DMA208 延迟旋钮有 1..1,000,000 us 上下限钳位。经 `-Werror`
  编译与 `probe_reset_devices.py` **26/26 PASS** 验证。
- **新模型 C 代码（`D300_B_TICK48`）**：无 `malloc` 后在 reset 重复分配的路径（状态用 `g_new0`
  一次分配并随生命周期存续，与 `dev700` 同范式）；定时器回调在默认主循环 BQL 下执行，MMIO
  写与 `timer_mod`/`timer_del` 无跨线程竞态；默认关路径不创建 `MemoryRegion` 和定时器、不改
  `env` 任何字段；不对客户机 RAM 做直接写。
- **内层并发池（`gate_inner_pool.py` 与按键三探针）**：非正整数/未设置环境变量回退 `default=1`；
  `ThreadPoolExecutor.map` 保序返回，输入用例已按 tuple 列表传入，无把标量解包的旧 bug。
- **并行闸门其余逻辑**：LPT 只对并行组排序、保持 `JOB_IDX` 供 `flush_jobs` 按原顺序汇总；
  `GATE_FAIL_FAST` 与 `GATE_DIFF_FILTER` 默认均 `0`；`REPO_ROOT` 已锚定绝对路径，避免相对
  路径哈希错对象。全量 71 维耗时与 71/71 成绩沿用此前已验证的 328 s / 304 s 实测记录，本轮未重跑全量。
- **端口分配锁（`probe_natural_fat32.py` `free_port()`）**：线程锁 + 跨进程 `flock` 在独立锁文件
  上串行化端口挑选与分配记录；固有残余风险是「探测端口释放 → QEMU 真正 bind」之间的极短 TOCTOU
  窗口（所有 `free_port` 方案的共性，非本实现特有），在 12 核 `GATE_INNER_JOBS=2` 实测中未成为瓶颈，
  记为可接受的已知残余风险而非阻断缺陷。

## 4. 仍未闭环的存量债与边界（如实列出，不冒充已修）

1. **历史未文档化探针旋钮 32 个（当前工作树实测）**：`D300_R21`–`D300_R41` 的 `_WORK`/`_KEEP`/
   `_DURATION`/`_TRACE_LIMIT`/`_NO_LIVE` 等（`undocumented_device=32`，逐项列出核对）。均为历史探针本地工作目录/
   调试保留开关，建议后续统一在文档中归为一行工具旋钮说明或补 `SH_LOCAL_IGNORE` 规则，不在本轮
   为消计数而批量改探针行为。
2. **`audit_assertions.py` 的 76 条 W1 WARN**：全部是历史探针中 `except Exception:` 仅 `pass` 的
   宽捕获（分布在 `probe_ui266_entry.py`、`probe_vec25_delay_dma.py` 等）。当前计数与基线一致（76），
   属已知 P3 工程债，建议后续逐文件收窄异常类型或至少记录失败原因，本轮未为压 WARN 批量改动探针。
3. **并发 R184 的未提交改动**：工作树中 `target/fr` 4 个 C/H 文件、`realos-dispatch.md`、
   `code-review-handover.md`、R184 探针/产物及 `.tmp_*` 属并发任务进行中的工作，未纳入本轮审查结论
   的「已提交基线」口径；本轮 `-Werror` 编译验证基于我们同步的 `nikon_d300.c`（构建树 `target/fr`
   与仓库的差异经 `diff` 核对仅为 `cpu.h` 注释中轮次字样，无二进制结构影响；R184 后续若自行重编其
   `target/fr` 改动，以该任务自己的验证为准）。
4. **硬件/模型层真缺口（非代码 bug）**：
   - KI#191：`0x48`/`0x4E` 真机时基器件身份与频率仍未证实（`D300_B_TICK48_PERIOD_US` 为模型参数）；
   - `0x4E` 与 `0x404AC`/`0x40070000` 链共享低字节的硬件互作关系仍是近似；
   - P1 自然 A↔B 仍未闭环：安装后 UART1 RX 后续字节自然源（R178/R158）、A 侧 `[0x560]` bit3
     外部置位源与 vec `0x25` 自然中断线（R182）、writer1 `[0x44C92]` bit7/`[0x3F3FE]` bit1 与
     `0xADEDA` 检查点时序重合（R183）仍需后续取证。本轮 `D300_B_TICK48` 在默认关状态下对基线
     零影响，开启后只证明 B 侧 tick→ISR→延时队列→`cmd09` 链在 B 侧模型内闭环。

## 5. 交付合规验证

- `bash -n`：130/130 `.sh` PASS；`nikon_d300.c` 增量 `-Werror` 构建 PASS。
- `audit_assertions.py`：0 FAIL / 76 既有 WARN。
- `audit_boundaries.py`：当前工作树 `undocumented_device=32`（全部历史 R21–R41）、`undocumented_tooling=65`；跨盘 `--json`（C: 目标 vs D: 仓库）实测退出码 0、无 `ValueError`。
- `check_upload_rules.py --mode normal` 与提交后 `--mode head` 均 PASS（提交时同步更新 `README.md`，
  全部提交文件无本地主机绝对路径）。
- 未跑全量 `gate_all.sh`（审查中曾因准备缓存冒烟命令漏加过滤而误启动一次 `GATE_JOBS=2` 进程，
  约 2 分钟内即主动终止其进程组并清理临时目录，该次运行不计入任何验收证据）。
