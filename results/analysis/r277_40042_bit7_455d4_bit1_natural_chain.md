# R277：`[0x40042]` bit7 与 `[0x455D4]` bit1 置位/清位链闭环（P1 §1，纯只读）

- **轮次**：Round 277（2026-12-31）
- **针对条目**：`KNOWN_ISSUES.md` §一.1 P1（A↔B 真实 IPC 与 A 侧 Task 1/Task 6 启动链）`cmd 0x0D` 回调门上游；P1 仍 `[OPEN]`
- **边界**：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；真实 A+B 双进程桥沿用 R274–R276 的默认关模型配置、外部 CF 镜像、`D300_CF_CIS22=1`、`SpiDuplexBridge` 纯透传（`miso_fifo=False`）与 B tid7 纯函数入口跳板（显式替身）。只读观测不宣称自然双固件打通。
- **探针**：`qemu-fr/tools/probe_r277_40042_bit7_455d4_bit1_natural_chain.py` — **17 PASS / 0 FAIL**
- **工件**：`results/analysis/artifacts/r277_40042_bit7_455d4_bit1_natural_chain/r277_40042_bit7_455d4_bit1_natural_chain.json`

## 1. `[0x40042]` bit7 置位/清位链

全 ROM `#0x40042` 直接引用 36 条（`ldi` 36）。指针 def-use 扫描得 bit7 唯一置位点为 `0x82C96`、`0x82E02`（均 `borh #8`），清位点为 `0x83D28/0x84964/0x867EA/0x86DC2`，另有自门控空操作 `0x8286A`（`0x8285E btsth #8,r9; 0x82860 bne` 仅 bit7=0 进入）；无 full-byte 写者。

| 站点 | 门/动作 | 零桩真实 ROM Oracle |
| --- | --- | --- |
| `0x82C96` | `[0x40010]` bit6=1 且 `[0x455CC]>>6==1` 置 bit7 并清 `[0x455D0]` bit7；hi==2 置 bit6 并清 `[0x455D0]` bit6；其余不改 | O1 192 组 0 失配（bit7 set 16、bit6 set 8） |
| `0x82E02` | `[0x455CC]>>6==1` 且 `[0x3F413]` bit7=0、bit3=0 置 bit7；hi==2 且 bit6=0、bit2=0 置 bit6；其余不改 | O2 270 组 0 失配（bit7 set 24、bit6 set 12） |
| `0x83D28` | `[0x455ED]` bit2=1（`0x83D00 mov r9,r0; add #1; btstl #4`，r9=`0x455EC`）清 `[0x40042]` bit1/bit7、`[0x3F413]` bit7、`[0x45573]` bit7，并写 `[0x455C1]=0`、`[0x4558C]=0`、`[0x4003E]=5`、`[0x4003F]=0` | O3 12 组 0 失配（清 3） |
| `0x84964` | `[0x3F7B6]` bit5=0（`0x84932 btsth #2,r0; 0x84934 bne`）清 `[0x40042]` bit1/bit7、`[0x3F413]` bit3/bit7、`[0x45573]` bit2/bit7，写 `[0x455C1]=0`/`[0x4558C]=0` 并清 `[0x455D4]` bit1 | O4 12 组 0 失配（清 2） |
| `0x867EA` | `[0x455CC]>>6==1` 清 `[0x40042]` bit7 并置 `[r7]` bit3（Oracle 置 r7=`0x3F413`）；hi==2 清 bit6 并置 bit2 | O8 30 组 0 失配（清 bit7 4） |
| `0x86DC2` | `[0x455C1]>=2`（`0x86DBA cmp #2; 0x86DBC blt`）清 `[0x40042]` bit1/bit7 并清 `[0x45573]` bit7 | O9 36 组 0 失配（清 16） |

## 2. `[0x455D4]` bit1 置位/清位链

全 ROM `#0x455D4` 直接引用 18 条（`ldi` 18）。bit1 置位点 4 处：`0x82F54/0x830CE/0x84CE6/0x84E6E`；清位点 3 处：`0x82F58/0x830D2/0x84976`；完整字节写 6 处 `0x82F82/0x8317C/0x84CA8/0x84D3C/0x84E40/0x84E8A` 均以 `0xF3` 掩码保留 bit1。

| 站点 | 门/动作 | 零桩真实 ROM Oracle |
| --- | --- | --- |
| `0x82F2E` 头部 | `0x82F4C mov r6,r0; add #1; btsth #2` 按 `[0x3F7B6]` bit5 置/清 `[0x455D4]` bit1（`0x82F54`/`0x82F58`） | 静态锚定 + 反事实证明非恒真 |
| `0x830BC→0x830D6` | `[0x455CE]>8` 时按 `[0x3F7B6]` bit5 置/清 bit1；`<=8` 保持 | O5 112 组 0 失配（set 16 / clear 16） |
| `0x84CC8→0x84D06` | 仅 `[0x3F7B6]` bit5=1、`[0x40042]` bit1=0 且 `[0x455C6]>0x20` 时置 bit1 并清计数器；`<=0x20` 自增；其余清计数器且不改 bit1 | O6 144 组 0 失配（set 8） |
| `0x84E60→0x84E70` | 仅 `[0x455D0]` bit7=1 时置 `[0x455D4]` bit1 并清 `[0x455D5]` bit1 | O7 45 组 0 失配（set 18） |

## 3. 真实 A+B 桥只读动态（C1/C2/C3）

三次真实 A+B 桥均复现 `phase=spi`、线上 `0d0140b1`/`0e03400000ae`、B `D44B` 首字节 `0x40`、`mode=2`、`0x17B15A` 唤醒 1 次、末态 `STATE_WAITING(0x100004)`（`b_count` 分别 786/785/785，属时序波动；`done=0`）。零 C/H 与零注入下，自然运行未改变既有语义。

| 桥 | 只读观测 | 结果 |
| --- | --- | --- |
| C1 | `reglog(0x82C96,0x82E02,0x84964)` + `stw [0x40042]` | `0x82C96=0`、`0x82E02=0`、`0x84964=82`；`stw` 497 行全部 `old/new` bit7=0，`pc=0x84964` 行数 82 与 `reglog` 一致；出现 PC `0x80518/0x82FD6/0x82FD8/0x82FF4/0x82FFA/0x831E6/0x831EC/0x84962/0x84964/0x849BA/0x849BC`。自然 bit7 恒 0 |
| C2 | `reglog(0x867EA,0x86DC2,0x83D28)` + `stw [0x40042]` | 三者均 0 命中；`stw` 503 行全部 `old/new` bit7=0，`pc=0x84964` 83 行 |
| C3 | `reglog(0x82F54,0x830CE,0x84CE6)` + `stw [0x455D4]` | `stw` 397 行全部 PC 落入静态写者集合且 `old=new=0`（自然 bit1/bit0 恒 0）；`0x82F54/0x830CE/0x84CE6/0x84E6E` 均 0 命中，`0x84976` 清位 82 行；出现 PC 集合 `0x80518/0x82F4A/0x82F58/0x83066/0x830D2/0x830E4/0x84976/0x84A54` |

## 4. 纯函数反事实（D5，不写真实 RAM）

自然门全关（`[0x3F7B6]` bit5=0、`[0x40010]` bit6=0、`[0x455CC]=0`）时 `[0x40042]=0x01`、`[0x455D4]` bit1=0、`0x82FE8` 输出 bit1=0、`0x83208` 门关。只开 bit7 置位门（`[0x40010]` bit6=1、`[0x455CC]>>6==1`）得 `[0x40042]=0x81` 但 bit1 仍 0；只开 `[0x3F7B6]` bit5=1 得 `[0x455D4]` bit1=1 但 bit7=0 仍 bit1=0；两者同时打开才得 `0x83` 并开 `0x83208` 门。`0x84CC8` 的 `[0x455C6]>0x20` 阈值与 `0x83D00` 的 `[0x455ED]` bit2 门均非恒真。

## 5. 结论与下一步

- 本轮闭合：`[0x40042]` bit7 的两个置位点和 4 个清位入口已静态锚定并逐个真实 ROM Oracle 0 失配；`[0x455D4]` bit1 的 4 个置位点和 3 个清位点已静态锚定并逐个 Oracle 0 失配；真实 A+B 桥证自然 `[0x40042]` bit7 恒 0、`[0x455D4]` bit1 恒 0，置位点全部 0 命中。
- 仍开放：`[0x40010]` bit6、`[0x455CC]>>6==1`、`[0x3F7B6]` bit5、`[0x455D0]` bit7、`[0x455ED]` bit2 等上游门如何在自然启动中置位；`0x83522` 内非尾部分支拷贝 `[0x40040]` 到 `[0x4003F]` 的其它门仍需审计。P1 §1 仍 `[OPEN]`，不宣称自然双机打通。

## 6. 复现与验证

```bash
bash qemu-fr/tools/wsl_build.sh
python3 qemu-fr/tools/probe_r277_40042_bit7_455d4_bit1_natural_chain.py
python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex
python3 qemu-fr/tools/probe_acpu_uarts.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
python3 qemu-fr/tools/audit_boundaries.py
python3 qemu-fr/tools/audit_docs.py
python3 qemu-fr/tools/check_upload_rules.py
```

探针 17 PASS：S1 `[0x40042]` 引用/置位/清位审计；S2 `[0x455D4]` 引用/置位/清位/full-store 审计；S3 四个 bit7 清位入口门锚定；O1/O2 两个 bit7 置位门 192/270 组；O3/O4/O8/O9 四个 bit7 清位门 12/12/30/36 组；O5/O6/O7 三个 `[0x455D4]` bit1 置位/清位门 112/144/45 组；D1/D2/D3 三座真实 A+B 桥只读动态；D4 三桥末态一致性；D5 纯函数反事实。
