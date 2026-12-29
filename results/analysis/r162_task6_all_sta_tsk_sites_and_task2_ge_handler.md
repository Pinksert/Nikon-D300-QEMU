# Round 162：A 侧 Task6 全部 `sta_tsk(6,*)` 启动点审计——`0x81AB2` 后备门控与 Task2 `"GE"` 表项顺序启动器

**探针**：`qemu-fr/tools/probe_r162_task6_all_sta_tsk_sites_and_task2_ge_handler.py`（静态 7 + 动态 7 + 汇总 1 = **15 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r162_task6_all_sta_tsk_sites_and_task2_ge_handler/r162_task6_all_sta_tsk_sites_and_task2_ge_handler.json`（11,176 bytes）
**配置**：R154/R159 g4b 基线（`D300_A_D582=1` + B 侧 TICK），baseline 从 `a_globals` 剔除 `setflg-on-pc/id/bits`；诊断组保留 `setflg-on-pc=0x81720`；未改默认 env、未改 QEMU C 模型、未做 RAM poke。

## §1 核心结论：Task6 的 10 个启动点中，自然 90 s 只执行 2 个

承 R160/R161：Task6 入口 `0xA6A30` 的 `stacd` 不只 1/2，全镜像 `sys_sta_tsk(6,*)` 共 **10 处**。本轮把全部 10 处、`0x45571` 门控链和 Task2 命令表 handler 一次查清：

| 站点 | stacd | 所属 / 上游 | baseline 90 s 命中 |
|---|---:|---|---:|
| `0x816D2` | 2 | Task1 `0x81400` Path B（`0x816BC..0x816D8`） | **1** |
| `0x81AB2` | 2 | Task1 `0x81A2C` 后备路径（`0x81374 call:d`） | 0 |
| `0x81C7C` | 3 | 未归属（后接 `wai_flg(4,0x2000,2)`） | 0 |
| `0x8211C` | 4 | `0x820DE` 函数（后接 `wai_flg(4,0x2000,2)`） | 0 |
| `0x822A2` | 1 | Task1 定时回调链 `0x82298`（R161） | **1** |
| `0x8811E` | 3 | 未归属（后接 `wai_flg(4,0x2000,2)`） | 0 |
| `0x8814C` | 4 | 未归属（后接 `wai_flg(4,0x2000,2)`） | 0 |
| `0x8A850` | 1 | Task2 表项 `"GE"` handler `0x8A838` | 0 |
| `0x8A87E` | 2 | Task2 表项 `"GE"` handler `0x8A838` | 0 |
| `0xA972A` | 0 | Task6 自身代码区 `0xA96xx`（条件 `[6]` bit1） | 0 |

**新发现 1——`0x81AB2` 是 `0x816D2` 的互补后备，但自然 Path B 已把门关死**：
- `0x81400` 在 `0x81406` 令 `r8=0x3F0EA`，`0x816A4..0x816BA` 用 `[0x3F0EB]` bit3 与 `[0x3F411]` bit0 选择：满足 `bit3=0 或 bit0=1` 走 **Path B**（`0x816BC`）：`clr_flg(4,~0x800)`→`0x816D2 sta_tsk(6,2)`→`0x816D4/8 borh #8,[0x45571]`；否则走 `0x816B4/8 bandh #7,[0x45571]` + `bra 0x816DA`，跳过 `0x816D2` 且不置 bit7。
- 全镜像仅 **4 条指令**引用 `[0x45571]`（`0x816B4/0x816D4/0x8170A/0x81A36`）；唯一置 bit7 写者为 `0x816D8`，唯一掩码写者为 `0x816B8`。自然 baseline 走 Path B，`0x816D8` 实测把 `[0x45571]` 从 0 置为 `0x80` 且之后无清除写者。
- Task1 主流程 `0x81374 call:d 0x81A2C`（`0x81368 bne` 也指向该处，`0x81372 bra` 的延迟槽同样落在 `0x81374`）；`0x81A2C` 先两次 `wai_flg(9,0x100,2)`，随后 `0x81A98 btsth #8,[0x45571]`：bit7=1 时 `0x81A9A bne→0x81AC8` **跳过** `clr_flg(4,~0x800)`/`0x81AB2 sta_tsk(6,2)`/`wai_flg(4,0x800,2)`/`0x81AC6 borh #8`。因此 `0x81AB2` 只在 `0x81400` 未走 Path B（bit7 保持 0）且 Task1 能越过 `0x818C4` 之后才会执行，与 `0x816D2` 互斥。

**新发现 2——Task2 表项 `"GE"`(index 14) handler `0x8A838` 是完整的 Task6 `stacd=1→stacd=2` 顺序启动器，但 Task2 从未被调度**：
- Task2 入口 `0x89632`（任务表 `0xFE03C`）→ `0x89652 call 0x898AA` 分发器。`0x898AA` 用字节 `[0x3FE66] × 12 + 0xE3C5C` 查找 12 B 表项并 `call [entry+4]`。
- 表项 14（`0xE3D04`）首字 `0x47450000`（高 16 位 `0x4745` = ASCII `"GE"`），指针字段 `0x8A838`。
- `0x8A838`：`clr_flg(4,~0x2000)` → `0x8A850 sta_tsk(6,1)` → `0x8A864 wai_flg(4,0x2000,2)` → `clr_flg(4,~0x2000)` → `0x8A87E sta_tsk(6,2)` → `0x8A88E wai_flg(4,0x2000,2)` → `0x8A896 borl #1,[0x3FE6A]`。这是一条“启动 case1、等其 `set_flg(4,0x2000)` 退出、再启动 case2”的测试/重建序列，与 Task1 的定时冲突无关，但需要 Task2 运行且索引为 14。
- baseline 90 s 中 Task2 入口 `0x89632` 与 handler `0x8A838` 均 **0 命中**，`0x8A850/0x8A87E` 也 0 命中；说明 Task2 命令表路径在本配置未调度。

## §2 静态检查（7/7 PASS）

| 编号 | 结论 |
|---|---|
| S1 | 任务表 `0xFE020` Task1=`0x8133A`、`0xFE03C` Task2=`0x89632`、`0xFE0AC` Task6=`0xA6A30`（记录步长 `0x1C`） |
| S2 | 全镜像 `sys_sta_tsk(6,*)` 恰 10 处：`stacd=1` 仅 `0x822A2/0x8A850`，`stacd=2` 仅 `0x816D2/0x81AB2/0x8A87E`，其余 `stacd=0/3/4` 五处（见 §1 表） |
| S3 | Task1 `0x81400` `0x816A4..0x816D8` 双分支：`[0x3F0EB]` bit3=0 或 `[0x3F411]` bit0=1 走 Path B（`clr_flg(4,~0x800)`→`sta_tsk(6,2)`@`0x816D2`→`borh #8`@`0x816D8`），否则 `bandh #7` 跳过 `0x816D2/0x816D8` |
| S4 | `[0x45571]` 全镜像仅 4 条指令引用（`0x816B4/0x816D4/0x8170A/0x81A36`）；`0x816D8` 唯一置 bit7，`0x816B8` 唯一掩码；`0x81A98 btsth #8` 置位时 `bne→0x81AC8` 跳过 `0x81AB2` |
| S5 | Task1 主流程 `0x81374 call:d 0x81A2C`；`0x81A2C` 先两次 `wai_flg(9,0x100,2)`，`0x81A98` 门控 bit7=0 才执行 `clr_flg(4,~0x800)`→`0x81AB2 sta_tsk(6,2)`→`0x81AC2 wai_flg(4,0x800,2)`→`0x81AC6 borh #8` |
| S6 | Task2 `0x89632→0x89652 call 0x898AA`；分发器取 `[0x3FE66]×12+0xE3C5C` 并 `call [entry+4]`；表项 14 `0xE3D04` code=`0x4745`(`"GE"`) pointer=`0x8A838` |
| S7 | `0x8A838` handler 为完整顺序启动器：`clr_flg(4,~0x2000)`→`0x8A850 sta_tsk(6,1)`→`0x8A864 wai_flg(4,0x2000,2)`→`clr_flg`→`0x8A87E sta_tsk(6,2)`→`0x8A88E wai_flg(4,0x2000,2)`→`borl #1,[0x3FE6A]` |

## §3 动态结果（20 个 90 s 运行：13 baseline reglog + 1 stw + 6 诊断 reglog，并发 6；全部 `phase=spi`/`error=None`，`b_count=1124–1184`）

| 观测点 | 配置 | 命中 | 关键样本 / 结论 |
|---|---|---:|---|
| `0x816D2` | baseline | 1 | step 2,714,048,187；r4=6/r5=2/r12=`0xFFFFFFE9`；唯一实际执行的 `sta_tsk(6,2)` |
| `0x822A2` | baseline | 1 | step 138,921,565；r4=6/r5=1/r12=`0xFFFFFFE9`；唯一实际执行的 `sta_tsk(6,1)`（R161 定时链） |
| `0x81AB2` / `0x81C7C` / `0x8211C` / `0x8811E` / `0x8814C` / `0x8A850` / `0x8A87E` / `0xA972A` | baseline | 0 | 其余 8 个 Task6 启动点全 0 |
| `0x816D8` | baseline | 1 | step 2,764,606,424；r4=6/r5=2/r12=`0xFFFFFFC1`；Path B 的 `borh #8` 确实执行 |
| `0x89632` / `0x8A838` | baseline | 0 / 0 | Task2 入口与 `"GE"` handler 均未调度 |
| stw `[0x45571]` | baseline | — | 先 `0x80518` 写字 `[0x45570]=0` @ step 42,182；再 `0x816D8` 写字节 `[0x45571] 0→0x80` @ step 2,427,575,248；之后无清除 |
| `0x8136A` / `0x818C4` / `0x8196E` | 诊断 `setflg-on-pc=0x81720` | 1 / 1 / 1 | Task1 越过 G4b 后进入 `0x818C4`，在第二次 `0x8C712` 等待点 `0x8196E`（r4=4/r5=0xFE01/r6=0x4000/r7=2/r12=`0x8C712`）阻塞 |
| `0x81374` / `0x81A2C` / `0x81AB2` | 诊断 `setflg-on-pc=0x81720` | 0 / 0 / 0 | 即便 G4b 被诊断放行，Task1 仍卡在 `0x818C4` 内，到不了 `0x81374`/`0x81A2C`，`0x81AB2` 仍 0 |

## §4 结论边界与下一步

- **结论**：A 侧 Task6 的 10 个 `sta_tsk(6,*)` 启动点已全部静态登记并动态打点。自然 90 s 仅 `0x822A2`（stacd=1，Task1 定时回调）与 `0x816D2`（stacd=2，Task1 `0x81400` Path B）执行；后者因 Task6 已被 stacd=1 占用返回 `E_OBJ`（R160/R161）。Task1 的后备 `0x81AB2` 被 `0x816D8` 已置位的 `[0x45571]` bit7 关闭，Task2 `"GE"` handler 的 `0x8A850/0x8A87E` 因 Task2 未调度而为 0。
- **对双固件联动的含义**：当前没有第三条自然路径可以绕过“Task6 先以 stacd=1 启动并卡 `0xA7FC6 wai_flg(4,0x780,2)`”这一事实；要么让 case1 的自然 wake 源到位，要么改变 Task1 `0x81400` 的 Path B 选择条件（`[0x3F0EB]` bit3 / `[0x3F411]` bit0）或调度 Task2 `"GE"` 表项。这些都必须先补齐其上游门控，不能靠 RAM poke 表述为自然联动已打通。
- **边界**：只读取证与诊断配置，未改默认 env/模型、未改 C；`0x81AB2/0x8A850/0x8A87E` 已补打点（均 0），`0xA972A` 所属函数语义与 `stacd=3/4` 五个站点上游仍未展开；未跑全量 `gate_all.sh`。
- **R163 建议**：回到 R161 主线——查清 Task6 case1 `0xA7FC6 wai_flg(4,0x780,2)` 的自然唤醒源（flag4 `0x100/0x200/0x400` 写者/`0xA92E8` 回调链与 `0xCF4AA`）。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r162_task6_all_sta_tsk_sites_and_task2_ge_handler.py  # 15 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools                          # 326 探针 / 77 WARN
python3 qemu-fr/tools/audit_boundaries.py                                        # env_total=595/device_vars=263/undocumented=87
python3 qemu-fr/tools/check_upload_rules.py --mode head                          # UPLOAD-RULES: PASS
```