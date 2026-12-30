# Round 174（P1 §1）：`flag6 0x1000` 立即数生产者与 Task4→`0xAC930`→Task7 武装门

## 1. 选点与结论摘要

承接 R173 的开放缺口：`0x0AC9AA sta_tsk(7,0x24)` 受 `0xAC996 pol_flg(6,0x1000,3)`
返回 `r4==0` 门控，但其上游 `flag6 0x1000` 的生产链与 `0xAC930` 的调用来源尚未定位。
本轮以 `emu/fr_emu.py` 全镜像静态解码（233,072 条指令）+ R173 既有默认关诊断底座的
定向 QEMU 双机运行（60 s × 9，并发 4）闭环如下：

| 环节 | 本轮实证 |
|---|---|
| `flag6 0x1000` 立即数写者 | 全镜像 `set_flg(6,0x1000)`（svc `-48`，r4=6/r5=0x1000）恰 **4 处**：`0x08144E`（Task1 宿主 `0x081404`）、`0x0AA1EA`（`0x0A9D6A`）、`0x0AC4EA`/`0x0AC51A`（`0x0AC2E2` 内两处）；34 处 svc `-48` flgid=6 站点中仅此 4 处 `pattern & 0x1000 ≠ 0` |
| 动态自然生产者 | `0x08144E` 开机 ~4.2e4 步命中 1 次；`0x0AA1EA` ~3.191e9 步命中 2 次（`[0x3F40C]=0x28`）；`0x0AC4EA`/`0x0AC51A` 在 60 s 底座下均 **0 命中**（`[0x3F03C]` 仅开机 0→0），**非本链自然生产者** |
| `0xAC930` 调用者 | 全镜像无直接 `call`，仅 Task4 两处间接调用：`0x8C500/0x8C504`（`0x8C562 wai_flg(6,0x80,2)` 前）与 `0x8C586/0x8C58A`（等待后），均门于 `btstl #4`（`0x8C4FC`/`0x8C582`） |
| 门控链 | `0xAC930` 入口 `0xAC942 clr_flg(6,0xFFFFFF7F)` 清 flag6 除 bit7 外全部位（含 bit12，唯一站点）；按 `[0x3FF5F]==0x32` 走 `0xAC960 wai_flg(6,0x1000,3)`，否则按 `btsth` 高半字节掩码检查 `[0x3FAF1]&0x10`/`[0x3FAF0]&0x20`/`[0x3F7A1]&0x80` 并汇入 `0xAC996 pol_flg(6,0x1000,3)`（**R175 纠正本处旧位号解读与放行方向**：`[0x3F7A1]&0x80==0` 才进入 `pol_flg`） → `0xAC99E cmp #0,r4` → `0xAC9A0 bne:d` → `0xAC9A2/0xAC9AA sta_tsk(7,0x24)` |

**核心结论**：`flag6 0x1000` 的自然置位源为 Task1 宿主开机点 `0x08144E` 与 Task7 侧
`0x0AA1EA`；Task4 两次调用 `0xAC930` 按保留掩码清除 bit7=`0x80`（保留 bit12；R176 纠正此处语义，会清除
R173 已置的 `flag6 0x80`）后再经 `0xAC996 pol_flg` 判定是否重新武装 Task7。
实测 `[0x3FF5F]=0x02≠0x32`，`0xAC960 wai_flg` 分支 0 命中，实际走 `0xAC996 pol_flg`
分支；`0xAC9AA` 自然命中 `r4=7/r5=0x24`。第一自然阻塞仍下移在 Task4
`0x8C562` 所需的 `flag7 0x2000` 硬件源与长窗内 `flag6 0x80` 的持久性/再武装。

## 2. 静态全镜像解码（`data/A3000111.bin`，base `0x80000`）

1. **`set_flg` 服务号 `-48`（r12=`0xD0`）参数寄存器为 r4=flgid、r5=pattern**；
   `wai_flg(-46)` / `pol_flg(-106)` 则以 r5=flgid、r6=pattern、r7=wfmode 传参。
   全镜像 svc `-48` 且 r4=6 的立即数站点共 34 处，pattern 含 bit12 的仅
   `0x08144E`、`0x0AA1EA`、`0x0AC4EA`、`0x0AC51A`。
2. **`0xAC930..0xAC9B4` 函数体**：
   - `0xAC932 ldi:20 #0x456E2,r2`、`0xAC936 ldi:32 #0xFFFFFF7F,r5`、
     `0xAC93C ldi:8 #0xD1,r12` → `0xAC942 clr_flg(6,0xFFFFFF7F)`；
   - `0xAC944 ldi:20 #0x3FF5F,r12` + `0xAC948 ldub` + `cmp #0x32` →
     相等则 `0xAC950..0xAC960 wai_flg(6,0x1000,3)`，并 `[0x456E2] |= 8`；
   - 不等则 `0xAC96A btsth #1,[0x3FAF1]` / `0xAC972 btsth #2,[0x3FAF0]` /
     `0xAC97A btsth #8,[0x3F7A1]` → `0xAC984/0xAC986 r4=1`（不放行）或
     `0xAC98C..0xAC996 pol_flg(6,0x1000,3)` → `0xAC99E cmp #0,r4` →
     `0xAC9A0 bne:d → 0xAC9B0`（返回 0）→ `0xAC9A2/0xAC9AA sta_tsk(7,0x24)`。
3. **`0xAC930` 引用**：`call` 直接目标 0 处，立即数引用恰 2 处 `0x8C500`、
   `0x8C586`（均 `ldi:20 #0xAC930,r12` 紧跟 `call r12`），与 Task4 的
   `0x8C4FC btstl #4` / `0x8C582 btstl #4` 配对。

## 3. 动态定向核验（`probe_r174_flag6_1000_producer_gate.py`：**16 PASS / 0 FAIL**）

工件：`results/analysis/artifacts/r174_flag6_1000_producer_gate/r174_flag6_1000_producer_gate.json`。

底座沿用 R173（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
60 s × 9 运行（并发 4，全部 `phase=spi`/`error=None`，`b_count=852–860`），
未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

- **D1**：`0x08144E` 开机 41,854 步命中 1 次，`r4=6/r5=0x1000/r12=0xFFFFFFD0`。
- **D2**：`0x0AA1EA` 命中 2 次（step 3,191,366,905 / 3,191,421,772），
  `r4=6/r5=0x1000/r6=0x200/r7=2/r12=0xFFFFFFD0`；`[0x3F40C]` 写 `32→40`（`0x28`），
  与静态 `0xAA1D8`/`0xAA1DE` 门控邻域一致。
- **D3**：`0x0AC4EA`/`0x0AC51A` 均 0 命中，`[0x3F03C]` 仅开机 `0→0`（排除这两处为本链自然生产者）。
- **D4**：`0x8C500` 命中 1 次（step 3,039,202,028，`r12=0xAC930`）。
- **D5**：`0xAC942` 命中 1 次（step 3,021,087,839，`r4=6/r5=0xFFFFFF7F/r12=0xFFFFFFD1`），
  此前 `[0x3FF5F]` 由 `0x8C72C` 在 3,021,076,337 步写 `0→2`（`≠0x32`）。
- **D6**：`0xAC960` 0 命中，证实 `[0x3FF5F]==0x32` 的 `wai_flg` 等待分支未走。
- **D7**：`0xAC996` 命中 1 次（step 3,030,702,735，`r5=6/r6=0x1000/r7=3/r12=0xFFFFFF96`），
  `0xAC9AA` 命中 1 次（`r4=7/r5=0x24`）；各运行间步长随任务调度存在波动。

## 4. 边界与下一步

- **性质**：静态全镜像解码为独立一手取证；动态链在 R170/R173 诊断底座下自然发生，
  但底座含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6`，**不是自然双固件打通**。
- **仍开放**：`flag6 0x80` 在 ~3.16e9→~2.94e10 步长窗的持久性/再武装（本轮确认
  `0xAC942 clr_flg(6,0xFFFFFF7F)` 清除 bit7（R176 纠正），但尚无 stw 逐次追踪）；
  `[0x3FAF1]/[0x3FAF0]/[0x3F7A1]` 三个门控字节（R175 已证在底座下恒 0、非硬件锁存）；
  Task4 `0x8C562` 所需 `flag7 0x2000` 的自然硬件等价源（当前仅 R159 延迟 UART1 注入可达）；
  B 侧 vec `0x18` 自然 tick 源、writer1 `0xADEE8`/`0xADFC2`、Task6 `0xA7FC6` 唤醒源。
- **已排除假设**：本轮排除“`flag6 0x1000` 无立即数生产者”以及“`0xAC930` 仅调用一次 /
  由独立回调表调用”；明确 `0x0AC2E2` 两处 setter 与 `0xAC960 wai_flg` 分支在该诊断底座下未被触发。
- 未跑全量 `gate_all.sh`；未改 C/H、默认 env 与硬件模型。
