# R278：`[0x455D0]` bit7 自然置位链与 `0x84E60` 读门闭环（P1 §1，纯只读）

- **轮次**：Round 278（2026-12-31）
- **针对条目**：`KNOWN_ISSUES.md` §一.1 P1（A↔B 真实 IPC 与 A 侧 Task 1/Task 6 启动链）`[0x455D0]` bit7 上游；P1 仍 `[OPEN]`
- **边界**：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；真实 A+B 双进程桥沿用 R274–R277 的默认关模型配置、外部 CF 镜像、`D300_CF_CIS22=1`、`SpiDuplexBridge` 纯透传（`miso_fifo=False`）与 B tid7 纯函数入口跳板（显式替身）。只读观测不宣称自然双固件打通。
- **探针**：`qemu-fr/tools/probe_r278_455d0_bit7_natural_chain.py` — **13 PASS / 0 FAIL**
- **工件**：`results/analysis/artifacts/r278_455d0_bit7_natural_chain/r278_455d0_bit7_natural_chain.json`

## 1. `[0x455D0]` 写者全集

全 ROM `#0x455D0` 直接引用恰 8 条（`0x827C6/0x82A4C/0x82BE4/0x82C98/0x82CAE/0x84E60/0x84E70/0x86028`）。指针 def-use 扫描得 8 个 RMW 写者，**无 full-byte 写者**：

| 类别 | 站点 | 动作 |
| --- | --- | --- |
| bit7 置位 | `0x8293A` | `borh #8,r10`（单独置 bit7） |
| bit7+bit6 置位 | `0x82960` | `borh #0xC,r10`（同时置 bits6/7） |
| 清 bits6/7 | `0x82802` | `bandh #3,r10`（保持低 6 位） |
| bit6 置位 | `0x8291A` | `borh #4,r10` |
| 清 bit7 | `0x82C9C` | `bandh #7,r0`（`[0x455CC]` hi==1） |
| 清 bit6 | `0x82CB2` | `bandh #0xB,r0`（`[0x455CC]` hi==2） |
| 清 bit7 | `0x86032` | `bandh #7,r7`（`[0x455CC]` hi==1） |
| 清 bit6 | `0x8603E` | `bandh #0xB,r7`（`[0x455CC]` hi==2） |

bit7 的两个置位点 `0x8293A/0x82960` 均在函数 `0x827BA` 内；该函数全 ROM 唯一调用点为 `0x81554 ldi #0x827BA,r12`（启动初始化链），入口 `0x827D2 btstl #8,r0` 先测 `[0x40008]` bit3，为 1 则跳 `0x82996` 返回；否则先写 `[0x455EE]` bit6，并在 `0x82802` 清 `[0x455D0]` bits6/7。

## 2. 置位、清位与读门语义

| 门/块 | 条件与动作 | 零桩真实 ROM Oracle |
| --- | --- | --- |
| `0x8291E..0x8293C` | 若 `[0x3F7B6]` bit5=1，且（`[0x3F7C0]` bit7=1 或 bit3=1 或 `[0x40042]` bit7=0），则 `0x8293A` 置 `[0x455D0]` bit7 | O1 合并 512 组全交叉 0 失配（bit7 置位 224 组、bit6 置位 16 组） |
| `0x8293E..0x82962` | 若 `[0x3F7B6]` bit6=1、`([0x3F7B8] & 0x30)==0x20`（`lsl2 #0xA`/`lsr2 #0xE` 取 bits4/5 为 2）、`[0x3F7B6]` bit5=1、`[0x3F7C0]` bit7=1，则 `0x82960` 置 bits6/7 | 同上 O1 |
| `0x82802` | `bandh #3,r10` 清 bits6/7，保持低 6 位 | O2 8 组 0 失配 |
| `0x86018..0x8604E` | `hi=([0x455CC]>>6)&3`：hi==1 清 `[0x455D0]` bit7，hi==2 清 bit6，其余不改；并写 `[0x455CC]=([0x455CC] & 0xCF) | 0x10` | O3 48 组 0 失配 |
| `0x82C82..0x82CB6` | R277 已闭合的 `0x82C9C/0x82CB2` 清位门，只清不置 | O4 128 组 0 失配 |
| `0x84E60..0x84E70` | 读 `[0x455D0]` bit7：=1 才进入 `0x84E6C bandl #0xD` 后 `0x84E6E borl #2,r10` 置 `[0x455D4]` bit1；=0 跳 `0x84E70` | D2 动态对照（下节） |

上游 `[0x3F7B6]` 的 bits5/6 来自流缓冲 `[0x3FDF8]`：拷贝桩 `0x996F6`/`0x99776` 先读 `[0x3FDF6+1]` 写 `[0x3F7B5]`（`0x99702`/`0x99782`），再读 `[0x3FDF6+2]=[0x3FDF8]` 写 `[0x3F7B6]`（`0x9970A`/`0x9978A` 的 `stb r4,r0`，r13=1），随后 `0x99712`/`0x99792` 映射 `[0x3FDF9]`→`[0x3F7B7]`；`#0x3FDF6` 直接引用 6 处（`0x8E1AC/0x8E56A/0x8E5A2/0x8E5D8/0x996F6/0x99776`）。R134/R275 已证流缓冲自然全零，`0x8E83C` 间接写者被 `mem[6] bit2=0` 门关闭。

## 3. 真实 A+B 桥只读动态（C1/C2/C3）

三次真实 A+B 桥均复现 `phase=spi`、`0d0140b1`/`0e03400000ae`、B `mode=2`、`0x17B15A` 唤醒 1 次、末态 `STATE_WAITING(0x100004)`（`b_count` 785/987/783，属时序波动；`done=0`）。零 C/H 与零注入下，自然运行未改变既有语义。

| 桥 | 只读观测 | 结果 |
| --- | --- | --- |
| C1 | `reglog(0x827BA,0x8293A,0x82960)` + `stw [0x455D0]` | `0x827BA=1`、`0x8293A=0`、`0x82960=0`；`stw` 恰 2 行：`pc=0x80518 old=new=0`、`pc=0x82802 old=new=0`。`0x827BA` 启动执行 1 次后无任何 bit7 置位 |
| C2 | `reglog(0x84E60,0x84E6C,0x8602C)` + `stw [0x455D0]` | `0x84E60=142`、`0x84E6C=0`、`0x8602C=0`；`0x84E60` 读门 142 次全部走 bit7=0 分支，未进入 `0x84E6C`；`stw` 恰 2 行且全行 bit7=0 |
| C3 | `reglog(0x82C06,0x82C82,0x82C9C)` + `stw [0x455D0]` | 三者全 0 命中；`stw` 恰 2 行（仅启动清零与 `0x82802`）且全行 bit7=0 |

## 4. 纯函数反事实（D5，不写真实 RAM）

自然输入 `[0x3F7B6]` bits5/6=0、`[0x3F7B8]`=0、`[0x3F7C0]` bit7=0 时模型输出 `[0x455D0]` bit7=0、`0x84E6E` 不触发。仅把 `[0x3F7B6]` bit5 打开（其余不变）即置 `[0x455D0]` bit7 并令 `0x84E6E` 置 `[0x455D4]` bit1；仅打开 bit6（bit5=0）仍不置位；同时满足 bit6+bit5+`[0x3F7B8]` bit5=1/bit4=0+`[0x3F7C0]` bit7=1 才由 `0x82960` 置 bits6/7。自然模型输入/输出与反事实均非恒真。

## 5. 结论与下一步

- 本轮闭合：`[0x455D0]` 的 8 条直接引用、8 个 RMW 写者、两个 bit7 置位门、四个清位门与 `0x84E60` 读门已静态锚定并逐个真实 ROM Oracle 0 失配；真实 A+B 桥证自然 `[0x455D0]` bit7 恒 0，`0x827BA` 仅启动执行 1 次、`0x84E60` 读门 142 次全部走 bit7=0 分支。
- 仍开放：`[0x3F7B6]` bits5/6 的流缓冲源 `[0x3FDF8]` 受 `0x8E83C` 间接写者 `mem[6] bit2` 门关闭，`[0x3F7C0]` bits7/3、`[0x3F7B8]` bits4/5、`[0x455CC]` bits6/7 的自然上游，以及 `0x83522` 非尾部分支拷贝 `[0x40040]`→`[0x4003F]` 的其它门。P1 §1 仍 `[OPEN]`，不宣称自然双机打通。

## 6. 复现与验证

```bash
bash qemu-fr/tools/wsl_build.sh
python3 qemu-fr/tools/probe_r278_455d0_bit7_natural_chain.py
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
python3 qemu-fr/tools/probe_acpu_uarts.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py
python3 qemu-fr/tools/check_upload_rules.py
```

探针 13 PASS：S1 `[0x455D0]` 8 引用/8 写者/无 full-store 审计；S2 两个 bit7 置位点、门与唯一调用点锚定；S3 流缓冲 `[0x3FDF8]`→`[0x3F7B6]` 拷贝锚定；S4 `[0x84E60]` 读门与 `0x86018` 清位门锚定；O1 512 组置位全交叉；O2 8 组清 bits6/7；O3 48 组清位；O4 128 组清位复验；D1/D2/D3 三座真实 A+B 桥只读动态；D4 三桥末态一致性；D5 纯函数反事实。
