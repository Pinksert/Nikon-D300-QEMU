# Round 282 — P1 §1 `[0x3F81C]` bit1 写者全集、`0xA8A98` 门链与上游 `[0x3F411]` bit3 自然写者（纯只读）

**日期**：2026-12-31  
**对应台账**：`KNOWN_ISSUES.md` §一.1 P1 `[OPEN]`（A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）  
**上一轮**：R281 已闭合 `[0x4561D]` bit0 写者链，其 `0xA82E2` 路径 B 需要 `[0x3F81C]` bit1=1。  
**本轮改动**：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；只读静态闭合 + 真实 ROM Oracle + 两座真实 A+B 双进程桥只读观测。探针 **12 PASS / 0 FAIL**。

---

## 1. `[0x3F81C]` bit1 写者全集（S1–S2、P1）

全 ROM 对 `[0x3F81C]` 直接引用 **60 站**，`scan_ptr_defuse` 解析出 **60 个 def-use 引用**、**27 个唯一写站点**（15 个 def-use 引用产生写站点），其余 **45 站**只有读操作。27 站按 bit1 语义分类：

| 类别 | 站点数 | bit1 语义 | 站点 |
|---|---:|---|---|
| set | 2 | 恒置 bit1=1 | `0xA8AC8`、`0xA8B52`（`borl #0x2`） |
| clear | 3 | 恒清 bit1=0 | `0xA8ADC`、`0xA8B8C`、`0xA8F18`（`bandl #0xD`） |
| store | 1 | 初始化整字节清零 | `0xA6E5E stb r12,r0` |
| preserve | 21 | 保持 old bit1 | 其余 `borl`/`bandl`/`bandh`/`borh` 站点 |

纯函数 P1 覆盖 **27 站 × 256 初值 = 6,912 组**：2 个 setter 恒置 bit1=1、3 个 clearer 与 1 个初始化 store 恒清 bit1=0、21 个 preserve 恒保持 old bit1；反事实校验 `borl #2`/`bandl #0xD` 各改变 128 个初值，误用 `borl #4`/`bandl #0xE` 均 0 改变，证明分类非恒真。

## 2. `0xA8A98` 入口门链（S3、O1、M1）

两处置位点均在函数 `0xA8A98` 内：

1. **入口**：`0xA8AA8 btstl #0x2,r9`（`r9=0x3F81C`）测 `[0x3F81C]` bit1；bit1=1 经 `0xA8AAA bne` 早退到 `0xA8B92`（不改写）。
2. **上游门**：bit1=0 时 `0xA8AB0 btstl #0x8,r0` 测 `[0x3F411]` bit3；bit3=0 经 `0xA8AB2 beq` 跳到 `0xA8B90` 并 `call 0xA8F10`，其 `0xA8F18 bandl #0xD,r4` 清 bit1、`0xA8F1A bandh #0xE,r4` 清 bit4。
3. **bit3=1 分叉**：`0xA8ABA` 比较 `[0x41832]`（u16，`0xA8AB8 lduh`，FR 大端）与 `2`：
   - 等于 2：`0xA8ABC beq` 跳到 `0xA8B2A`，跳过 `0xA8AC8`；
   - 不等于 2：`0xA8AC2 bandl #0xD,r0` 清 `[0x155]` bit1、`0xA8AC6 st r11,r0`（`r11=0x3F0A4`）清 `[0x3F0A4]`、`0xA8AC8 borl #0x2,r9` 置 `[0x3F81C]` bit1=1；随后 `0xA8AD6 btstl #0x2,r0` 测 `[0x7]` bit1，若为 1 则 `0xA8ADC` 先清 bit1。
4. **第二路径**：`0xA8B2A..0xA8B52` 写 `[0x4561C]` bit0、安装 `[0x3F0A4]=0xA986E`，`0xA8B50 bandh #0xE,r9` 清 bit4 后 `0xA8B52 borl #0x2,r9` 再置 bit1；`0xA8B86 call 0xA7F10` 后按返回 `r4` 非零时 `0xA8B8C bandl #0xD,r9` 清 bit1。

真实 ROM Oracle（`emu/fr_emu.py`，零桩）：
- O1 入口段 `0xA8AA8..0xA8B92` 覆盖 bit1 × bit3 × `[0x41832]` ∈ `{0,2,3,0xFFFF}` 共 **16 组**，四出口 `0xA8B92/0xA8B90/0xA8B2A/0xA8AD0` 与 `0xA8B90` 后 `[0x3F81C]`/`[0x3F0A4]` 全部一致（`[0x155]` 位于 emu 低地址 MMIO 区，写入被桩丢弃，清 bit1 由静态 `0xA8AC2 bandl #0xD` 断言）；
- O2 `0xA8B50..0xA8B54` 对 256 初值全部清 bit4、置 bit1；
- O3 `0xA8F14..0xA8F22` 对 256 初值全部清 bit1、清 bit4；
- O4 `0xA8ADC`/`0xA8B8C` 各 256 组均清 bit1 并保留其余位；
- M1 入口门纯函数 16 组合与四出口一致，反例仅 bit3=1 & u16!=2 置位，非恒真。

## 3. 上游 `[0x3F411]` bit3 写者静态闭合（S4）

全 ROM 对 `[0x3F411]` 直接引用 **57 站**、`scan_ptr_defuse` **45 个 def-use 写站**：
- bit3 直接位操作置位点仅 **`0x826B4/0x83576/0x8380E`**（`borl #0x8`）；
- 清位点仅 **`0x82EF0/0x83812`**（`bandl #0x7`）；
- 另有 1 站 def-use 过近似 `0x836D8 stb r9,r0`：到达该点的路径上 `r9` 在 `0x8352A` 载入 `0x455D7`；`0x8354E` 虽把 `r9` 改成 `0x3F411`，但该分支在 `0x83584 jmp 0x8378A` 提前返回，无法到达 `0x836D8`，故实际写 `[0x455D7]`，不计入 bit3 实际写者；
- 其余 39 站保持 bit3。
- 静态 def-use 还漏掉 1 个运行期实证写者 `0x8270C bandl #0xD,r5`（r5 携 `0x3F411` 跨基本块进入，语义保持 bit3），由 D2 动态白名单补入并排除假路径 `0x836D8`。

## 4. 真实 A+B 双进程桥只读观测（D1–D2）

沿用 R274–R281 的真实 A+B 桥配置（`D300_CF=1`、`D300_FW_STAGE=1`、`D300_SER50_IRQ=1`、B tid7 纯函数入口跳板显式替身、外部 CIS22/CF 镜像为既有边界），每次只读 3 个 reglog PC + 1 个 `stw` 区间，零写入注入：

### D1：`0xA8A98` / `0xA8AC8` / `0xA8B52` 与 `stw [0x3F81C]`

- reglog：`0xA8A98=0` 次、`0xA8AC8=0` 次、`0xA8B52=0` 次：整个入口函数自然未被调用，两处置位点均 0 命中。
- `stw [0x3F81C]`（len=1）共 **10 行**，PC 分布 `{0x80518:1, 0xA6E5E:1, 0xA7F2E:3, 0xA8016:3, 0xA8F18:1, 0xA8F1A:1}`；**所有行 old/new bit1=0**，无置位行；含 `0xA6E5E` 初始化 old=new=0 行。`0xA8F18/0xA8F1A` 的 1 行来自 `0xA8F10` 的其它自然调用者，而非 `0xA8A98`。
- 桥末态：`phase=spi`、B `mode=2`、`0x17B15A` 唤醒 1 次、`snap_B` `d44b_4=40000040`、`t7_state=0x100004`、`done=0`，`b_count=785`、`spi_xfers=405`。

### D2：`0x83576` / `0x8380E` / `0x83812` 与 `stw [0x3F411]`

- reglog：`0x83576=0`、`0x8380E=98`、`0x83812=0`；`0x826B4` 在 `stw` 行中 0 命中。
- `stw [0x3F411]`（len=1）共 **377 行**，PC 分布 `{0x80518:1, 0x8270C:1, 0x82E88:1, 0x82ED2:1, 0x837C6:79, 0x8380E:98, 0x84C50:97, 0x84C56:97, 0x853F4:1, 0x85428:1}`；所有 PC 落在实际写者全集 ∪ 启动 `0x80518` ∪ 运行期补漏 `0x8270C`。
- **bit3 自然变化**：恰好 **1 行 0→1**，PC=`0x8380E`，`old=0x13` → `new=0x1B`；**0 行 1→0**；其余 376 行保持 bit3=1。`0x8380E` 共命中 98 次，首次置位后后续重命中均保持 bit3=1；清位点 `0x83812/0x82EF0` 0 命中。
- 桥末态同 D1：`phase=spi`、`b_count=785`、`spi_xfers=405`、`d44b_4=40000040`、`t7_state=0x100004`、`done=0`。

### 动态结论

1. `[0x3F81C]` bit1 的自然写者链完全闭合：自然桥中 bit1 全程为 0（无置位行，初始化 `0xA6E5E` 清零），两处置位点 0 命中，原因是入口函数 `0xA8A98` 自然 0 次进入。
2. 上游门 `[0x3F411]` bit3 并非恒 0：自然桥中 `0x8380E` 首次命中即把 bit3 从 0 置 1，之后保持 1（无清位行），因此 bit3 不再构成 `0xA8A98` 的零门阻塞；下一轮应追 `0xA8A98` 的调用者/触发门及其内部 `0xA8B86 call 0xA7F10` 返回路径。

## 5. 验证与边界

本轮完成验证：
- `wsl_build.sh`（`-Werror`）PASS（产物 `<QEMU_BUILD>/qemu-system-fr`，34,896,920 字节）；
- `d300_ab_bridge.py --spi-selftest`：30/30 PASS；
- `d300_ab_bridge.py --spi-duplex`：PASS（默认路径）；
- `probe_acpu_uarts.py`：7/7 PASS；
- `probe_r281_4561d_bit0_writer_chain.py`：11 PASS / 0 FAIL（回归后恢复其 artifact）；
- `probe_r282_3f81c_bit1_writer_chain.py`：**12 PASS / 0 FAIL**；
- `audit_assertions.py qemu-fr/tools`：449 个探针文件 0 FAIL / 76 条既有 WARN；
- `audit_boundaries.py`：`source_sites` 2657、`env_total` 694；`device_vars` 320、`documented` 596、`undocumented` 98（device 32 / tooling 66）、`doc_only` 47、`stub_global_props` 55、`stub_keywords` 14；
- `audit_docs.py`：500 文件、2036 相对链接、0 断链、0 oversized、0 dup_headings、active 8；
- `check_upload_rules.py`：PASS（规定 1/2 均 PASS，pending 集合含 README，0 处本地路径）。

**边界与未决**：
- 本轮是纯只读取证，零 C/H、零 env、零 RAM/flag/IRQ/帧注入，不宣称自然双固件联动打通；P1 §一.1 仍 `[OPEN]`。
- `[0x3F81C]` bit1 写者链已闭合到入口函数 `0xA8A98`；其自然进入条件（调用点/调用门）尚未闭合。
- `[0x3F411]` bit3 自然写者为 `0x8380E`（首次 0→1 后保持 1），清位点 `0x83812/0x82EF0` 自然 0 命中；R279 保留的 `[0x3F413]` 非 0、`[0x40008]` bit3、`[0x40042]` bit1 主树首门与 `[0x7]` bit1 自然值仍待追。
- 本轮不是 10 的整数倍轮次；仅做单轮 README/KNOWN_ISSUES/progress-log/results 索引整理与计数同步，未触发全项目大整理（下一次 Round 290）。

## 6. 复现

```bash
cd <REPO>
python3 qemu-fr/tools/probe_r282_3f81c_bit1_writer_chain.py
```

探针产物：`results/analysis/artifacts/r282_3f81c_bit1_writer_chain/r282_3f81c_bit1_writer_chain.json`  
探针路径：`qemu-fr/tools/probe_r282_3f81c_bit1_writer_chain.py`
