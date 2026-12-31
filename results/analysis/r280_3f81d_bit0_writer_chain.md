# Round 280：`[0x3F81D]` bit0 写者全集、置位门链与真实 ROM/双桥只读闭合

- **轮次**：Round 280（2026-12-31）
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1，`[OPEN]` A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）
- **改动性质**：纯只读取证；零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入；默认路径逐字节不变
- **探针**：`qemu-fr/tools/probe_r280_3f81d_bit0_writer_chain.py`（12 PASS / 0 FAIL）
- **产物**：`results/analysis/artifacts/r280_3f81d_bit0_writer_chain/r280_3f81d_bit0_writer_chain.json`

## 一、选点与边界

R279 闭合了 `0x83522` 的 `[0x4003F]/[0x4003E]` 写者与提前返回口，并把三个提前写 5 口门锁定为 `[0x3F81D]` bit0、`[0x3F413]!=0` 与 `[0x40042]&0x1F==0`。本轮承接其下一步，先闭合第一道门 `[0x3F81D]` bit0 的全部写者、置位路径与间接 ISR 调用链；同时在真实 A+B 双进程桥上只读观测两条置位路径是否自然命中。真实桥沿用 R274–R279 配置与 B tid7 纯函数入口跳板（显式替身），P1 §1 仍 `[OPEN]`，不宣称自然双固件联动打通。

## 二、静态结论（S1–S4）

1. **直接引用与写者全集**：全 ROM 对 `[0x3F81D]` 的直接引用恰 20 站（`0x835BA, 0x9A680, 0xA6AB4, 0xA6E2E, 0xA7264, 0xA732C, 0xA769A, 0xA76A2, 0xA76A8, 0xA76F2, 0xA8342, 0xA837A, 0xA83EC, 0xA8B5C, 0xA8C0E, 0xA8FF0, 0xA9148, 0xA9872, 0xC0ED2, 0xDAB5E`）；指针 def-use 得写者恰 16 站：
   - `0xA6AB8 borl #2`（置 bit1）、`0xA769E borl #4`（置 bit2）、`0xA834E borl #8`（置 bit3）各 1 站；
   - `0xA6ED6 / 0xA76A6 / 0xA8352 / 0xA9002` 为 `bandl #7/#0xB/#7/#0xD`，掩码均含 bit0，**保留 bit0**；
   - `0xA7292 / 0xA72A0 / 0xA7386 / 0xA73D4 / 0xA7772 / 0xA7798 / 0xA8C12` 为 `borh #1`/`bandh #0xE` 高半字节操作，不触及 bit0；
   - 仅 `0xA8B60 borl #1` 与 `0xA987A borl #1` 可置 `[0x3F81D]` bit0；全 ROM 无清 bit0 站点，故 bit0 一旦置位即粘滞。
2. **`0xA8A98` 五门路径**：调用方 `0xA89EE` 在 `0xA8A02 btstl #1,r8` 测 `[0x4561D]` bit0：为 0 时走 `0xA8A0A` 跳过，为 1 才在 `0xA8A06 call 0xA8A98`。入口 `0xA8AA8 btstl #2,r9` 测 `[0x3F81C]` bit1：为 1 时经 `0xA8B92` 提前返回；为 0 时 `0xA8AB0 btstl #8,r0` 测 `[0x3F411]` bit3：为 0 时经 `0xA8B90`（call `0xA8F10` 后返回）提前退出；为 1 才进入公共块 `0xA8B2A`。公共块 `0xA8B54 ldi #7,r0; 0xA8B58 btstl #2,r0` 测 `[0x7]` bit1：为 1 才在 `0xA8B5C/0xA8B60` 置 `[0x3F81D]` bit0；随后 `0xA8B62 borh #1,r9` 置 `[0x3F81C]` bit4，`0xA8B64..0xA8B6E` 读 `[0x3F81D]`，bit0=1 时在 `0xA8B70/0xA8B74` 置 `[0x3F829]` bit3。`0xA8B40 st r11,r0`（`r11=0x3F0A4`、`r0=0xA986E`）把 `0xA986E` 安装到 `[0x3F0A4]`。
3. **向量 ISR 与间接目标**：向量表 `0xFFF3C` 的 4B 字为 `0x80F8A`（ISR）。`0x80F8A` 位 0 分支在 `0x80FA0/0x80FA8` 测 `[0x154]`/`[0x155]` bit0，并经 `0x80FB2/0x80FB8/0x80FBA` 取 `[0x3F0A4]` 间接 call；位 1 分支在 `0x80FD6` 取 `[0x3F0A4]`、`0x80FDE call r0`。`0xA986E` 在 `0xA9876 btstl #2,r4` 测 `[0x3F81C]` bit1：为 1 时 `0xA987A borl #1,r5` 置 `[0x3F81D]` bit0、`0xA987C borh #1,r4` 置 `[0x3F81C]` bit4，并在新 bit0=1 下经 `0xA987E..0xA988E` 置 `[0x3F829]` bit3；为 0 时原样返回。
4. **实测门条件汇总**：`0xA8A98` 路径置 `[0x3F81D]` bit0 需同时满足调用门 `[0x4561D]` bit0=1、入口 `[0x3F81C]` bit1=0、`[0x3F411]` bit3=1、`[0x7]` bit1=1；指针 `[0x3F0A4]=0xA986E` 的安装条件为调用门=1、入口 bit1=0、`[0x3F411]` bit3=1（不依赖 `[0x7]` bit1）；`0xA987A` 路径需 `[0x3F81C]` bit1=1。

## 三、纯函数与真实 ROM Oracle（P1–P2、O1–O3、M1）

- **P1 模型**：遍历 16 个写者站点 × 256 个初值，两个 `borl #1` 站点恒有 `new=old|1`，其余 14 站点 bit0 恒保持不变，16 站点均无清 bit0 情形（`clear=[]`）。
- **P2 反事实**：假设某站点指令为 `bandl #0xE`，在 old bit0=1 的 128 个初值上全部清零，模型将其判为清 bit0 站点；证明 P1 的“bit0 无清位者”结论并非恒真，而是由真实 16 条指令逐条匹配得出。
- **O1**：`0xA8A02` 对 `[0x4561D]` 0..255 全覆盖，bit0=1→`0xA8A06`（128 值）、bit0=0→`0xA8A0A`（128 值），0 失配。
- **O2**：`0xA8B54..0xA8B76` 对 `[0x7]` 0..255 × 4 组初值（1024 组），bit1=1 时 `[0x3F81D]|=1`、`[0x3F81C]|=0x10`、`[0x3F829]|=8`；bit1=0 时三字节原样，0 失配。
- **O3**：`0xA986E` 整函数对 `[0x3F81C]` 0..255 × 3 组初值（768 组），bit1=1 时三字节置位、bit1=0 时原样返回，0 失配。
- **M1**：`0xA8A98` 五门路径模型 32 组布尔组合一致，置 bit0 仅当四门同开；四个单门反例均不置位。

## 四、真实 A+B 双进程桥只读动态（D1–D2）

两次运行均复现 `phase=spi`、B `mode=2`、B `0x17B15A` 唤醒 1 次、末态 `t7_state=0x100004`、`done=0`、`D44B..D44E=40 00 00 40`（显式 tid7 入口跳板与外部 CIS22/CF 镜像沿用 R269/R274 边界）。

| 组 | reglog 计数 | `stw [0x3F81C..0x3F81D]` | 自然观测结论 | 桥统计 |
| --- | --- | --- | --- | --- |
| D1 | `0xA89EE=1`、`0xA8A02=1`、`0xA8A98=0` | 12 行；PC 分布 `{0x80518:2, 0xA6E5E:1, 0xA6ED6:1, 0xA7F2E:3, 0xA8016:3, 0xA8F18:1, 0xA8F1A:1}` | 自然 `[0x4561D]` bit0=0，调用方在调用门跳过；无 bit0 置位行，`[0x3F81D]` 仅被启动 `0x80518` size4 与 `0xA6ED6` size1（old=new=0）触及 | `b_count=785`、`spi_xfers_n=405`、`error=null` |
| D2 | `0x80F8A=0`、`0x80FD6=0`、`0xA986E=0` | 12 行，PC 分布与 D1 相同 | 向量 ISR 未自然分派、`[0x3F0A4]` 未安装且间接目标未执行；无 bit0 置位行 | `b_count=1017`、`spi_xfers_n=634`、`error=null` |

`stw` 的 12 行两桥一致：没有 `0xA8B60`/`0xA987A` 置位行，`bad81d=[]`、`setter_rows=[]`。D1 与 D2 的 `b_count` 差异属运行期时序波动；两桥均满足 `phase=spi` 且 B 进入同一等待末态。

## 五、结论、边界与下一步

- R280 闭合 `[0x3F81D]` bit0 的全部 16 个写者与两条置位路径：唯一置位点为 `0xA8B60`（`0xA8A98` 公共块）与 `0xA987A`（`0xA986E` 间接 ISR 目标），无清位站点，bit0 粘滞。
- 自然双桥中两条路径均未触发：`0xA8A98` 被调用门 `[0x4561D]` bit0=0 阻断；`0xA986E`/ISR 路径因 `0x80F8A` 未分派、`[0x3F0A4]` 未安装而全 0。R279 三个提前写 5 口门中的 `[0x3F81D]` bit0 自然值为 0 的来源已闭合到上游门 `[0x4561D]` bit0 与 `[0x3F81C]` bit1/`[0x3F411]` bit3/`[0x7]` bit1。
- P1 §1 仍 `[OPEN]`：尚未打通自然双固件联动，也未改变 R279 的 0 行提前口/非尾写基线。
- **下一步候选**：追 `[0x4561D]` bit0 的自然写者与置位门、`[0x3F81C]` bit1/`[0x3F411]` bit3/`[0x7]` bit1 自然值，以及 `0x80F8A` 向量 IRQ 的自然来源；并行保留 R279 待追项 `[0x3F413]` 非 0、`[0x40008]` bit3、`[0x40042]` bit1 主树首门。

## 六、复现命令

```bash
cd qemu-fr
QEMU=<QEMU_BUILD>/qemu-system-fr python3 tools/probe_r280_3f81d_bit0_writer_chain.py
python3 tools/audit_assertions.py tools
python3 tools/audit_boundaries.py
python3 tools/audit_docs.py
```

探针退出码 0 即 12 PASS / 0 FAIL，并重写 `results/analysis/artifacts/r280_3f81d_bit0_writer_chain/r280_3f81d_bit0_writer_chain.json`。

## 七、Round 280（10 的倍数）全项目文档统一整理与精简

按 `docs/DOCUMENTATION_GUIDE.md` §2/§3 执行一次全仓文档整理：

1. `KNOWN_ISSUES.md`：把 §一.1 内 R266–R273 长段落原文逐字迁入 [`docs/archive/known-issues-p1-chain-detail-r266-r273.md`](../../docs/archive/known-issues-p1-chain-detail-r266-r273.md) 并留指针，保留 R274–R280 近期证据；同步本轮 R280 实证、§一.1 可选点子项与当前基线计数。
2. `docs/progress-log.md`：把最早两轮 R268–R269 原文逐字迁入 [`docs/archive/progress-log-r268-r269.md`](../../docs/archive/progress-log-r268-r269.md)，活跃日志保留 R270–R280 共 11 轮，并修正文件标题/归档指针。
3. `results/analysis/README.md`：把 R254–R269 逐轮速查行逐字迁入 [`round-index-r254-r269.md`](round-index-r254-r269.md)，主索引速查表收敛为 R270–R280 共 11 行；更新报告/子目录计数与 R280 行。
4. `README.md` / `README.en.md` / `docs/README.md`：同步 R280 最新状态、计数与归档索引；`docs/README.md` 补齐既有 `progress-log-r267.md` 指针与新归档条目。
5. 全仓相对链接、活跃文档大小与重复标题由 `audit_docs.py` 复核；上传红线由 `check_upload_rules.py` 校验。
