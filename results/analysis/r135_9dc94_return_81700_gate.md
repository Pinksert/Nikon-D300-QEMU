# Round 135（2026-12-29，P1 §1）纠正「`0x9DC94` 未返回」口径：`0x9DC94`/`0x9EC5E` 均立即返回，消费者 A 真正阻塞在 `0x081700 wai_flg(9,0x800,2)`，flag9 `0x800` 唯一写者为回调 slot4 `0x08261C`

## 摘要

承接 Round 131/132 对 `[0x45571]` 消费者 A 的取证：Round 132 因 `reglog 0x08170A` 0 命中而记录
「`0x9DC94` 未返回」。本轮沿调用点 `0x0816E2 ldi #0x9DC94,r12; 0x0816E6 call:d r12` 逐站静态+动态核验，
更正该口径并定位真正的阻塞门：

1. `0x09DC94` 函数体 `[0x09DC94,0x09DF9E]` 恰 **292** 条指令，唯一 `ret` 在 `0x09DF9E`，体内
   **0 条 `int`/`call`**。首条 `0x09DC94 ldi:20 #0x3F8C6,r0` + `0x09DC98 btstl #8,[r0]`（掩码 `0x08`
   测 `[0x3F8C6]` 的 bit3）+ `0x09DC9A beq -> 0x09DCA2`；bit3=1 时 `0x09DC9C ldi #0x09DF9E,r12` +
   `0x09DCA0 jmp r12` 直接跳函数尾 `0x09DF9E ret`，bit3=0 顺序执行同函数体并最终也经 `0x09DF9E ret`
   返回。该函数没有系统调用等待点，不存在「不返回」。
2. 调用点返回地址 `0x0816EA`（`0x0816E6 call:d` 延迟槽 `0x0816E8 ldi #1,r4` 之后）；全镜像
   **0 处分支**直接跳往 `0x0816EA` → 运行期命中 `0x0816EA` 即证明 `0x09DC94` 已返回。
   `0x0816EA ldi #0x9EC5E,r12` + `0x0816EE call:d r12` 调 `0x09EC5E`（体 `[0x09EC5E,0x09EF90]` 恰
   **317** 条，唯一 `ret` `0x09EF90`，0 条 `int`/`call`，`0x09EC66 ldi #0x09EF90,r12` +
   `0x09EC6A jmp r12` 提前返回），同样立即返回。
3. 随后 `0x0816F2 mov r9,r4` + `0x0816F4 ldi:8 #9,r5` + `0x0816F6 ldi:20 #0x800,r6` +
   `0x0816FA ldi:8 #2,r7` + `0x0816FC ldi:8 #210,r12` + `0x0816FE extsb` + `0x081700 int #0x40`
   = **`wai_flg(9,0x800,2)`**（svc -46 = `0xFFFFFFD2`）→ 消费者 A 的真实阻塞门。
4. flag9 `0x800` 静态写者普查：全镜像 `int #0x40` 且 svc=-48（`sys_set_flg`）共 **213** 站；其中
   `r4==9` 共 **39** 站；`r5` 立即数等于 `0x800` 的恰 **1** 站 `0x08262E`。该站位于短回调
   `0x08261C..0x082630`（9 条，唯一 `ret` `0x082630`）：`0x08261C ldi:8 #0,r0` +
   `0x08261E ldi #0x3F16C,r12` + `0x082622 st r12,r0`（把 0 写入 `[0x3F16C]`，即自清 slot4 指针槽）+
   `0x082624 ldi #9,r4` + `0x082626 ldi #0x800,r5` + `0x08262A ldi #208,r12` +
   `0x08262C extsb` + `0x08262E int #0x40` + `0x082630 ret`。
5. 回调表安装：`0x0AD144 ldi #0x3F15C,r4` 后，`0x0AD166 ldi #0x08261C,r0` +
   `0x0AD16A ldi #16,r13` + `0x0AD16C st` 把 `0x08261C` 写入 `[0x3F15C+16]=[0x3F16C]`（slot4）。
   分发器 `0x0AD112`：`0x0AD118 ldub [r12=0x41A5E]` 取命令字节 → `0x0AD11A..0x0AD124` 计算
   `0x0E6908 + 12*cmd` → `0x0AD128 ldub [entry+3]` 取 slot → `0x0AD12E lsl #2` →
   `0x0AD130 ld [0x3F15C+4*slot]` → `0x0AD13E call r0`。命令表 index 0..47 中恰 **index 9**
   （`0x0E6974` 字节 `00 06 1e 04 00 03 f9 94 00 04 1b 00`，+3=4）映射 slot4 → `0x08261C`。
6. 动态（真实双机，只读既有默认关 `fr-cpu.stw-*`/`reglog`，不注入事件）：
   - 方案 B 42 s `reglog 0x0AD11C`：分发器恰 **14** 次，命令序列
     `[01,02,04,18,03,11,15,2c,01,07,29,05,45,0b]`，全部 `r12=0x41A5E`，**无 09**；
   - 方案 B 42 s `reglog 0x0816EA`：恰 **1** 次且 `r12=0x9EC5E` → `0x09DC94` 已返回；
   - 方案 B 42 s `reglog 0x081700`：恰 **1** 次且 `r5=9`/`r6=0x800`/`r7=2`/`r12=0xFFFFFFD2`；
   - 方案 B 42 s `stw 0x3F16C len4` + `reglog 0x08262E`：恰 **2** 条写 =
     `0x080518` BSS 4B@`0x3F16C` 0→0 + `0x0AD16C` 4B@`0x3F16C` 0→`0x08261C`（slot4 安装），
     无 `0x082622` 自清写、`0x08262E` **0** 命中；
   - 纯默认 35 s `reglog 0x081700`：**0** 次（`b_count>=60`）→ 该门仅在方案 B 下自然到达，
     纯默认负对照不命中（非恒真）。

## 探针与产物

- 探针：`qemu-fr/tools/probe_r135_9dc94_return_81700_gate.py`
- 结果：**14 PASS / 0 FAIL**（静态/纯函数 8 + 动态 5 + 动态汇总纯函数 1）
- 产物：`results/analysis/artifacts/r135_9dc94_return_81700_gate/r135_9dc94_return_81700_gate.json`
- 类型：纯取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件）；
  沿用默认关只读 `fr-cpu.stw-*`/`reglog`，不引入新的外部开源项目。

## 静态与纯函数检查

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S0 | A 镜像线性解码 233072 条、首址 `0x80000` | PASS |
| S1 | `0x09DC94` 体 `[0x09DC94,0x09DF9E]` 恰 292 条、唯一 `ret` `0x09DF9E`、0 条 `int`/`call`；`0x09DC94 ldi #0x3F8C6,r0` + `0x09DC98 btstl #8`（0x08 测 bit3）+ `0x09DC9A beq→0x09DCA2`；bit3=1 经 `0x09DC9C ldi #0x09DF9E,r12` + `0x09DCA0 jmp r12` 直达 ret；所有分支目标在体内 | PASS |
| S2 | `0x0816E2 ldi #0x9DC94,r12` + `0x0816E6 call:d r12`（延迟槽 `0x0816E8 ldi #1,r4`）→ 返回点 `0x0816EA ldi #0x9EC5E,r12`，全镜像 0 处分支直接跳 `0x0816EA`；`0x09EC5E` 体恰 317 条、唯一 `ret` `0x09EF90`、0 条 `int`/`call`、`0x09EC66 ldi #0x09EF90,r12` + `0x09EC6A jmp r12` | PASS |
| S3 | `0x0816F4 ldi #9,r5` + `0x0816F6 ldi #0x800,r6` + `0x0816FA ldi #2,r7` + `0x0816FC ldi #210,r12` + `0x0816FE extsb` + `0x081700 int #0x40` = `wai_flg(9,0x800,2)`（svc -46） | PASS |
| S4 | 全镜像 svc=-48 的 `sys_set_flg` 共 213 站；`r4=9` 共 39 站；`r5==0x800` 恰 1 站 `0x08262E` | PASS |
| S5 | `0x08261C..0x082630` 共 9 条、唯一 `ret` `0x082630`；`0x08261C/0x08261E/0x082622` 写 0 到 `[0x3F16C]`（自清 slot4）+ `0x082624 ldi #9,r4` + `0x082626 ldi #0x800,r5` + `int #0x40`；`0x0AD144`/`0x0AD166`/`0x0AD16A`/`0x0AD16C` 把 `0x08261C` 安装到 `[0x3F15C+16]` | PASS |
| S6 | 分发器 `0x0AD112` 的 `[0x41A5E]×12+0x0E6908` +3 字节 slot → `[0x3F15C+4*slot]`；index 0..47 中恰 index 9 的 slot=4 → `0x08261C`；自然 14 条命令无一映射 `0x08261C` | PASS |
| S7 | 纯函数 `wai_flg(_,0x800,mode=2 ORW)` 对 65536 个 flag 值恰 32768 个可满足；`0x0000/0x07FF` 假、`0x0800/0xFFFF` 真（非恒真） | PASS |

## 动态检查（真实双机，只读 `fr-cpu.stw-*`/`reglog`）

| 用例 | 条件 | 观测 | 结果 |
| --- | --- | --- | --- |
| D1 | 方案 B，42 s，`reglog 0x0AD11C` | 恰 14 次，序列 `[01,02,04,18,03,11,15,2c,01,07,29,05,45,0b]`，全部 `r12=0x41A5E`，无 09 → index 9（slot4→`0x08261C`）未被分发 | PASS |
| D2 | 方案 B，42 s，`reglog 0x0816EA` | 恰 1 次且 `r12=0x9EC5E` → `0x09DC94` 已返回，更正 Round 132「未返回」 | PASS |
| D3 | 方案 B，42 s，`reglog 0x081700` | 恰 1 次，`r5=9`/`r6=0x800`/`r7=2`/`r12=0xFFFFFFD2` = `wai_flg(9,0x800,2)` 阻塞门 | PASS |
| D4 | 方案 B，42 s，`stw 0x3F16C len4` + `reglog 0x08262E` | 恰 2 条写：`0x080518` BSS 4B@`0x3F16C` 0→0 + `0x0AD16C` 4B@`0x3F16C` 0→`0x08261C`；无 `0x082622` 自清写；`0x08262E` 0 命中 | PASS |
| D5 | 纯默认，35 s，`reglog 0x081700`（`b_count>=60`） | 0 次 → 该门仅在方案 B 下自然到达，纯默认负对照不命中 | PASS |

动态汇总纯函数：D1 无 cmd09（唯一 slot4 路由不触发）+ D2 `0x0816EA` 返回命中 + D3 方案 B
`0x081700 wai_flg(9,0x800,2)` 恰 1 次 / D5 纯默认 0 次（非恒真）+ D4 slot4 已安装但 `0x08262E`
0 命中 → 精确阻塞点 = flag9 `0x800` 缺回调 slot4 自然触发。

## 结论与边界

- 更正 Round 132 口径：`0x09DC94` 与 `0x09EC5E` 均为无 `int`/`call` 的确定性叶函数并立即返回；
  消费者 A `0x08170A` 未命中的直接原因是其前方 `0x081700 wai_flg(9,0x800,2)` 阻塞。
- flag9 `0x800` 的唯一立即数形态写者是 `sys_set_flg(9,0x800)` 站点 `0x08262E`，位于回调
  slot4 `0x08261C` 内（先自清 `[0x3F16C]` 再 set_flg）；该回调由命令表 index 9（slot=4）经
  分发器 `0x0AD112` 调用。自然方案 B 窗口内分发器 14 条命令不含 `09`、`0x08262E` 0 次、
  `[0x3F16C]` 保持已安装指针未被自清，故 `wai_flg(9,0x800,2)` 无法满足。
- 剩余开放收敛为：B→A 命令帧 `0x09` 自然到达（使分发器按 index 9 → slot4 调用 `0x08261C`），
  或其它 flag9 `0x800` 写入来源；同时保留既有 Task1 状态 1/0x10 激活源、0x82E2A 其余出口、
  flag9 `0x100` 自然来源等开放项。
- 未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件；不引入新外部开源项目。

## 快速验证

- `bash tools/wsl_build.sh`（-Werror）：通过（无 C/H 改动，增量重建）。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex`：默认 **PASS**。
- `python3 qemu-fr/tools/probe_acpu_uarts.py`：**7/7 PASS**。
- `audit_assertions.py qemu-fr/tools`：**299 个探针 0 FAIL / 75 条既有 WARN**。
- `audit_boundaries.py`：边界计数不变（env_total 591 / device_vars 259 / undocumented 87 /
  undocumented_device 35 / undocumented_tooling 52）。
- 文档相对链接检查：**0 missing**。
- 普通轮次不跑全量 `gate_all.sh`。