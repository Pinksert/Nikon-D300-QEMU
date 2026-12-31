# Round 281 — P1 §1 `[0x4561D]` bit0 写者全集与 `0xA82E2`/`[0x3F7D3]` 门控链闭合（纯只读）

**日期**：2026-12-31  
**对应台账**：`KNOWN_ISSUES.md` §一.1 P1 `[OPEN]`（A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）  
**上一轮**：R280 已闭合 `[0x3F81D]` bit0 写者全集与置位门链，其 `0xA8A98` 调用门要求 `[0x4561D]` bit0=1。  
**本轮改动**：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；只读静态闭合 + 真实 ROM Oracle + 两座真实 A+B 双进程桥只读观测。探针 **11 PASS / 0 FAIL**。

---

## 1. 静态闭合：`[0x4561D]` bit0 写者全集（S1–S2）

全 ROM 对 `[0x4561D]` 直接引用恰 **24 站**，`scan_ptr_defuse` 解析出 **42 个写指令站点**（21 个 def-use 引用），余 3 站 `0xA7350/0xA8BBE/0xA9402` 只有读操作。42 站全部是可解析 RMW：

| 类别 | 站点数 | bit0 语义 | 代表站点 |
|---|---:|---|---|
| `borl #0x1` | 2 | 恒置 bit0=1 | `0xA8386`、`0xA83F8` |
| `bandl #0x0` | 1 | 恒清 bit0=0 | `0xA6ED4`（`0xA6E1E` 初始化复位） |
| `bandl #0xE` | 3 | 恒清 bit0=0 | `0xA838A`、`0xA83FC`、`0xA8A08` |
| 其余 `bandh`(13)/`bandl`(14)/`borh`(7)/`borl`(4) | 36 | 保持 old bit0 | `0xA6C32`、`0xA70FC`、`0xA829C`、`0xA8A4C` 等 |

结论：**只有 `0xA8386` 与 `0xA83F8` 两处能自然把 `[0x4561D]` bit0 置 1**；能清 0 的共 4 处（`0xA6ED4`、`0xA838A`、`0xA83FC`、`0xA8A08`）；其余 36 站均不改变 bit0。

纯函数 P1 覆盖 **42 站 × 256 初值 = 10,752 组**：2 个 setter 恒置 1、4 个 clearer 恒清 0、其余 36 站恒保持 old bit0。反事实校验（P2）确认模型非恒真：`borl #1` 对 256 初值置位 256 次、`bandl #0` 清零 256 次、`borl #2` 保持 bit0 256 次。

---

## 2. 置位路径与门控（S3–S4）

两个 setter 都在函数 `0xA82E2` 内：

1. **入口门**：`0xA82E2` 在 `0xA82FC` 读 `[0x4562B]` 后比较 `0x0` 与 `0x3`；值属于 `{1,2,3}` 时经 `0xA830C ldi #0xA8448,r12; 0xA8310 jmp r12` 直接跳到函数尾声，只有 `0` 或 `>3` 才进入主体。
2. **路径分叉**：`0xA835E/0xA8360/0xA8362` 比较 `[0x45669]` 与 `[0x3F824]`：
   - 不相等走路径 A：先 `call 0xA7BBC`，更新 `[0x4561D]` bit1 与 `[0x3F829]` bit1，随后到 `0xA837A` 的 guard；
   - 相等走路径 B：`0xA83CC` 检查 `[0x3F81C]` bit1、`[0x3F81C]` bit3、`[0x3F7D3]` bit5 与 `[0x3F824]` 后，也可到 `0xA83EC` 的 guard。
3. **共享 guard**：两处置位块前都先执行 `ldi #0x3F81D,r0; btstl #0x1,r0; bne`——**`[0x3F81D]` bit0=1 时直接跳过整个 bit0 更新块**（跳 `0xA83AA` / `0xA843A`）。
4. **bit0 选择源**：`0xA8382/0xA83F4 btstl #0x4,r9`（`r9=0x3F7D3`，`#0x4` 是 bit2 one-hot 掩码，不是 bit3）：
   - `[0x3F7D3]` bit2=1 → `0xA8386/0xA83F8 borl #0x1,r8` 置 `[0x4561D]` bit0=1；
   - bit2=0 → `0xA838A/0xA83FC bandl #0xE,r8` 清 `[0x4561D]` bit0=0；
   - 随后 `0xA838C/0xA83FE btstl #0x1,r8` 将该 bit0 同步到 `[0x3F829]` bit0（`0xA8390/0xA8402 borl #0x1,r11` 或 `0xA8394/0xA8406 bandl #0xE,r11`）。
5. **唯一调用点**：`0xA82E2` 只被 `0xA7D14 call op5=0, *1484` 调用（`0xA7D16+1484=0xA82E2`）。调用前 `0xA7CF2..0xA7D10` 依次比较 `[0x45627]` 与 `0x22/0x25/0x27/0x28`，四值任一命中才落到 `0xA7D12 bandh #0xE,r9`、`0xA7D14 call`；否则从 `0xA7D1C` 走其他分支。调用链入口 `0xA7C16` 函数内先读 `[0x45627]` 做后续分派。

纯函数 M1：调用门 `0x45627` 在 0..255 上仅 `{0x22,0x25,0x27,0x28}` 为真（4 值），反例 `0x21/0x29/0xDA` 为假；共享块模型在 guard bit0=1 时即使 `[0x3F7D3]` bit2=1 也不置位，guard=0 且 bit2=1 才置位。

---

## 3. 上游唯一门控字节 `[0x3F7D3]` bit2（S5）

- `[0x3F7D3]` 的直接引用共 **21 站**；`scan_ptr_defuse` 对 21 站解析出的直接写指令为空（全部为读），没有直接 `borl/bandh/bandl/stb` 之类写者。
- `[0x3F7D3]` 位于初始化指针表 `0xE67F8`（56 项、每项 4B，地址 `0xE67F8..0xE6884`）的第 **9** 项（索引 `0x9`，地址 `0xE681C` 的值即 `0x003F7D3`）。
- `0xA6E1E` 初始化例程在 `0xA6E62..0xA6E78` 循环 56 项：`mov r4,r0; ldi #0xE67F8,r13; lsl #2,r0; ld r0,r0; ldi #0,r1; stb r0,r1`（`0xA6E6E`），逐项清零；因此 `[0x3F7D3]` 开机被清零，之后全 ROM 直接引用均不写它，运行期也没有直接置位者。

---

## 4. 真实 ROM Oracle（O1–O2，零桩）

两段共享块均用 `emu/fr_emu.py` 在真实 ROM 上执行，不写桩、不改内存：

| Oracle | 执行范围 | 输入 | 结果 |
|---|---|---|---|
| O1 | `0xA837A..0xA8396` | `[0x3F81D]` bit0 × `[0x3F7D3]` bit2 × 4 组 `[0x4561D]` × 3 组 `[0x3F829]` = 48 组 | **48/48 一致**：guard bit0=1 时 `[0x4561D]`/`[0x3F829]` 原样返回；guard=0 时两处 bit0 均写成 `[0x3F7D3]` bit2，其余位保持 |
| O2 | `0xA83EC..0xA8408` | 同 48 组 | **48/48 一致**：语义与 O1 相同 |

O1/O2 合计 96 组真实 ROM 执行零失配，证明两处置位/清位块在真实指令解码下的行为与纯函数模型一致；注意 `btstl #0x4` 按 FR one-hot 语义测 bit2（值为 0x4），若误当作 bit3（0x8）则 O1 会在 `v7d3=0x04` 时暴露失配。

---

## 5. 真实 A+B 双进程桥只读观测（D1–D2）

沿用 R274–R280 的真实 A+B 桥配置（`D300_CF=1`、`D300_FW_STAGE=1`、`D300_SER50_IRQ=1`、B tid7 纯函数入口跳板显式替身、外部 CIS22/CF 镜像为既有边界），每次只读 3 个 reglog PC + 1 个 `stw` 区间，零写入注入：

### D1：调用链入口 / 调用点 / `stw [0x4561D]`

- reglog：`0xA82E2=0` 次、`0xA7D12=0` 次、`0xA7C16=2` 次。调用链入口自然被调用，但 `[0x45627]` 未命中四值门（`0xA7D12` 从未执行），所以 `0xA82E2` 从未进入。
- `stw [0x4561D]`（len=1）：共 **8 行**，PC 分布 `{0x80518:1, 0xA6ED4:1, 0xA70FC:2, 0xA6C32:1, 0xA829C:1, 0xA82C4:1, 0xA92A4:1}`；**所有行 old/new bit0=0**；无 `0xA8386/0xA83F8` 置位行；`0xA6ED4 bandl #0` 的 old=new=0。
- 桥末态：`phase=spi`、`B mode=2`、`0x17B15A` 唤醒 1 次、`snap_B` `d44b_4=40000040`、`t7_state=0x100004`、`done=0`，`b_count=987`、`spi_xfers=603`（时序波动，与 R280 定性一致）。

### D2：两处置位点 / 清位点 / `stw [0x3F7D3]`

- reglog：`0xA8386=0`、`0xA83F8=0`、`0xA8A08=0`，三个站点均未自然进入。
- `stw [0x3F7D3]`（len=1）仅 **2 行**：`0x80518`（size=4，启动 4B 清零 `0x3F7D0..0x3F7D3`，old=new=0）与 `0xA6E6E`（size=1，初始化表第 9 项清零，old=new=0）；**无任何非零写入或置位写入**。自然 `[0x3F7D3]` bit2 保持 0。
- 桥末态与 D1 同型：`phase=spi`、B `mode=2`、`0x17B15A` 唤醒 1 次、`b_count=785`、`spi_xfers=405`、`d44b_4=40000040`、`t7_state=0x100004`、`done=0`。

### 动态结论

`[0x4561D]` bit0 的自然置位链被两层上游同时关闭：

1. 直接层：`[0x3F7D3]` bit2 自然恒为 0（运行期仅见清零写，无置位写），即使 `0xA82E2` 被调用也只会执行 `bandl #0xE` 清 bit0；
2. 调用层：`0xA82E2` 的唯一入口 `0xA7D14` 需要 `[0x45627]` ∈ `{0x22,0x25,0x27,0x28}`，自然桥中 `0xA7C16` 被调用 2 次但 `0xA7D12` 0 命中，`0xA82E2` 0 次进入。

---

## 6. 验证与边界

本轮完成验证：

- `wsl_build.sh`（`-Werror`）PASS（产物 `<QEMU_BUILD>/qemu-system-fr`，34,896,920 字节）；
- `d300_ab_bridge.py --spi-selftest`：30/30 PASS；
- `d300_ab_bridge.py --spi-duplex`：PASS（默认路径）；
- `probe_acpu_uarts.py`：7/7 PASS；
- `probe_r279_83522_non_tail_branch.py`：11 PASS / 0 FAIL（回归后已恢复其 artifact）；
- `probe_r281_4561d_bit0_writer_chain.py`：**11 PASS / 0 FAIL**；
- `audit_assertions.py qemu-fr/tools`：448 个探针文件 0 FAIL / 76 条既有 WARN；
- `audit_boundaries.py`：`source_sites` 2656、`env_total` 694；`device_vars` 320、`documented` 596、`undocumented` 98（device 32 / tooling 66）、`doc_only` 47、`stub_global_props` 55、`stub_keywords` 14；
- `audit_docs.py`：498 文件、2026 相对链接、0 断链、0 oversized、0 dup_headings。

**边界与未决**：

- 本轮是纯只读取证，零 C/H、零 env、零 RAM/flag/IRQ/帧注入，不宣称自然双固件联动打通；P1 §一.1 仍 `[OPEN]`。
- `[0x4561D]` bit0 的置位链路已闭合到上游门 `[0x3F7D3]` bit2（自然恒 0）与调用门 `[0x45627]`（自然不命中四值集合）；`0xA82E2` 内部其他位（bit1/bit2/bit3）未作为本轮目标，不改变既有结论。
- 仍待追的上游自然源：`[0x3F81C]` bit1、`[0x3F411]` bit3、`[0x7]` bit1 与向量 `0x80F8A` 的 IRQ 自然源；R279 保留的 `[0x3F413]` 非 0、`[0x40008]` bit3、`[0x40042]` bit1 主树首门也仍未闭合。
- 本轮不是 10 的整数倍轮次；仅做单轮 README/KNOWN_ISSUES/progress-log/results 索引整理与计数同步，未触发全项目大整理（下一次 Round 290）。

## 7. 复现

```bash
cd <REPO>
python3 qemu-fr/tools/probe_r281_4561d_bit0_writer_chain.py
```

探针产物：`results/analysis/artifacts/r281_4561d_bit0_writer_chain/r281_4561d_bit0_writer_chain.json`  
探针路径：`qemu-fr/tools/probe_r281_4561d_bit0_writer_chain.py`
