# Round 184：writer1 门字节 `[0x44C90]` bit1 无自然写者与三门并行采样（P1 §1）

- **选点**：承接 R183 遗留的 writer1 下游门字节 `[0x44C92]` bit6 / `[0x44C90]` bit1 / `[0x3F0EA]` bit1 自然写者与 `0xAF648` 长窗内门时序问题；本轮把 writer1 完整门链（`0xADED0` bit7 → `0xADEDE` `[0x3F3FE]` bit1 → `0xADEE8` flag10 `0x4400` → `0xADEFE` bit6 → `0xADF36` bit1 → `0xADF80` bit1）逐级解码，并分别监视三个门字节。
- **代码/文档（默认关）**：`qemu-fr/target/fr/cpu.h` 增 `reglog_on_pc3`；`cpu.c` 增默认 0 属性 `fr-cpu.reglog-on-pc3`；`translate.c` 增第三同形采样钩子（默认 0 不生成额外 TCG）；`helper.c` 注释同步；`qemu-fr/docs/realos-dispatch.md` §52.1/§100 与 `qemu-fr/docs/code-review-handover.md` 同步 Round 184。
- **探针/产物**：`qemu-fr/tools/probe_r184_writer1_gate_bit1_44c90_audit.py` **14 PASS / 0 FAIL**（静态 7 + 动态 6 + 汇总 1）；工件 `results/analysis/artifacts/r184_writer1_gate_bit1_44c90_audit/r184_writer1_gate_bit1_44c90_audit.json`。

## 1. 静态取证（全镜像解码 + 位操作语义 + 纯函数反事实）

- **门链解码**：`0xADED0 btsth u4=8` 测 `[0x44C92]&0x80`（bit7）；通过后 `0xADEDA ldi #0x3F3FE`、`0xADEDE btstl u4=2` 测 `[0x3F3FE]&0x02`（bit1）；通过后 `0xADEE8/0xADEF6` 做 `wai_flg(10,0x4400,2)`；返回后 `0xADEFE btsth u4=4` 测 `[0x44C92]&0x40`（bit6）；`0xADF36 btstl u4=2` 测 `[0x44C90]&0x02`；`0xADF80 btstl u4=2` 测 `[0x3F0EA]&0x02`。
- **`[0x44C90]` 写者闭包**：直接 `stb` 写者分两类——高半字节保留型 `0xAE14C/0xAE4E0/0xAF3F8/0xAF44E/0xAF4C6/0xB7F98` 均为 `(old & 0x0F)|high`（低半字节含 bit1 原样保留）；低半字节置 1 型 `0xAEBF4/0xAECB0` 为 `(old & 0xF0)|0x01`（强制 bit1=0）；直接 RMW 仅 `0xAEE04 bandl u4=7`、`0xAEEE4 borl u4=1`、`0xB6638 borl u4=8`（无含 `0x02` 的 `borl`）。`0xAF43E borl u4=2` 经 `0xAF43C add u4=2` 作用于 `0x44C92`，不是 `[0x44C90]`。
- **`[0x44C92]`/`[0x3F3FE]` 自然写者**：`[0x44C92]` bit7 由 `0xAF4CC borh u4=8` 置位、`0xAF6F0 bandh u4=7` 清除，bit6 由 `0xAE150 borh u4=4` 置位；`[0x3F3FE]` bit1 静态置位点为 `0xAF376`/`0xAF76A`（`borl u4=2`），清除点含 `0xAF2F2`/`0xAF432`（`bandl u4=0xD`），静态自然源存在。
- **纯函数反事实**：从 0 出发对上述 `(old&0x0F)|high`、`(old&0xF0)|1`、bit0/bit2/bit3 RMW 做闭包重放，所有结果 `value & 0x02` 恒 0；反事实 `borl 0x2` 可使 `0xADF36` 的 bit1 谓词翻真，证明检查非恒真。

## 2. 动态取证（60 s × 3，并发 3，g4b + D582/DMA208 延迟底座）

三次运行均 `phase=spi`、`error=None`、`b_count=856–858`；每运行挂 `reglog-on-pc=0xADEDA`、`reglog-on-pc2=0xADEDE`、`reglog-on-pc3=0xADEE8`（`reglog-max=1000`，命中 500 对 `0xADEDA/0xADEDE` 后采样封顶），分别以 `stw-len=1` 监视 `0x44C90` / `0x44C92` / `0x3F3FE`。

| 运行 | `stw` 监视字节 | 写入条数 | 关键观测 |
|---|---|---|---|
| run_a_44c90 | `0x44C90` | 16,170 | 初值 0；写入值集合 `{0,16,24,32,48,64,96,112,120}` 均低半字节 0；全部写入及全部采样检查点 bit1=0（检查点值为 `0x60`） |
| run_b_44c92 | `0x44C92` | 19,999 | bit7 置位边沿 2,499、bit6 置位 2,498/清除 2,498；全部采样 `0xADEDA/0xADEDE` 检查点 bit7=1 且值为 `0xC0`（bit7+bit6） |
| run_c_3f3fe | `0x3F3FE` | 3,832 | 写入值集合 `{0,4}`（有非零写入，监视非空）；本轮 bit1 置位边沿 0，全部采样检查点 bit1=0（`0x00`） |

- 3/3 运行均命中 `0xADEDA` 与 `0xADEDE`（bit7 门通过并到达 bit1 测试），3/3 运行 `0xADEE8` 命中 0：没有任何一次通过 `[0x3F3FE]` bit1 门；Run C 的静态 setter `0xAF376`/`0xAF76A` 在该底座下可偶发（本次 0 次），但所有采样检查点 `[0x3F3FE]` bit1 均为 0。
- Run A 直接证明 `[0x44C90]` bit1 全程恒 0；结合静态 S2–S4，即使前级 bit7/bit1 门与 flag10 `0x4400` 等待都满足，writer1 的 `0xADF36` bit1 门也**没有自然写者能置位**，故 `0xADFC2` 不可达。R183 已证 flag10 OR 等待可被 `0xAF648` 自然满足，因此它不是唯一阻塞。
- **默认关/新钩子反事实**：无 reglog/stw 的 5 s 运行 `FR: REG=0`、`FR-STW=0`；仅挂 `reglog-on-pc3=0x80518` 的 5 s 运行输出 8 条 `pc=0x00080518` 的 `FR: REG`，证明 `reglog-on-pc3` 钩子有效且默认路径零输出。

## 3. 结论与边界

- **结论**：writer1 自然阻塞分为两层——（1）`0xADEDA` 检查点处 `[0x44C92]` bit7 已为 1（并伴随瞬态 bit6），但 `[0x3F3FE]` bit1 为 0，无法到达 `0xADEE8`；（2）下游最终门 `[0x44C90]` bit1 静态无置位写者、运行期恒 0，故即使前两级被绕过也无法通过 `0xADF36`。本轮新增默认关 `reglog-on-pc3` 为三 PC 并行取证提供可复用能力。
- **边界**：未写自然 RAM、未伪造 IRQ/flag；底座含 g4b 诊断与 B 合成 tick，非自然双固件打通；未跑全量 `gate_all.sh`。
- **下一动作**：定位 `[0x3F3FE]` bit1 setter `0xAF376`/`0xAF76A` 的上游可达条件，以及 `[0x44C90]` bit1 是否属硬件/另一核外部置位；继续跟进 `flag7 0x2000`/Task4 `0x8EB7A` 自然硬件源。