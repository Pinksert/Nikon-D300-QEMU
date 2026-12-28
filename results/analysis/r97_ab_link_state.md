# Round 97：A↔B 双固件链接状态机验收与 bit3 上游 RAM 级根因收敛（P1 §1）

> 日期：2026-12-28
> 基线：Round 96（`2f17d2b`）
> 性质：KNOWN_ISSUES.md §1 P1 主线取证与断点收敛，默认路径零改动、不伪造上游事件、不破坏既有 71 维 gate

## 1. 目标与结论

把 R50–R67 已积累的 A↔B 双固件链接成果收敛为一台确定性、无侵入的「链接状态机」验收探针，并首次把 bit3 上游根因精确钉死到 **A 侧 RAM 变量级**。结论分两层：

- **已打通（物理/协议层）**：C01 协商 8 字节 `01 03 31 31 31 68 00 00`、1 字节全双工 SPI 移位寄存器、cmd 0x02 双固件自然通过（≥2 窗口、稳态 MISO `01 00×9 FE` 满足 `0xFF` 校验和）。
- **未打通（命令推进/Task1 启动链，诚实边界）**：A 侧 MOSI 首字节恒 `cmd 0x02`、回调分发器 `0x0AD13E` 自然仅命中 slot1 `0x082572`、bit3 置位 `0x09DF96` 自然 0 命中；本轮定位其根因不是外设 MMIO 缺驱，而是 **A 侧 RAM 内部状态比较 + Task8 分发次数闸门**。

## 2. bit3 上游 RAM 级根因（本轮新发现）

bit3 置位条件链（`A3000111.bin`，基址 `0x80000`）：

```
0x09DF82 ldi:20 #0x3F916, r12   (延迟槽 0x09DF84 bnv:d)
0x09DF86 lduh  [r12], r0         ; r0 = [0x3F916]
0x09DF88 ldi:20 #0x41A82, r12   (延迟槽 0x09DF8A dmovb #130)
0x09DF8C lduh  [r12], r1         ; r1 = [0x41A82]
0x09DF8E cmp   r1, r0
0x09DF90 beq   cc=2, *12         ; 相等则跳过 bit3 置位
0x09DF92 ldi:20 #0x3F8C6, r0    (延迟槽 0x09DF94 bv:d)
0x09DF96 borl  #0x8, r0          ; [0x3F8C6] |= bit3
```

即 bit3 置位当且仅当 **`[0x41A82] != [0x3F916]`**。全镜像静态交叉引用：

- `[0x41A82]` **唯一引用 `0x9DF88`（lduh 只读），无任何写者**；
- `[0x3F916]` 恰好 3 处 `ldi:20` 引用：`0x9DE4C` / `0x9DEA8`（两处 `sth` 写者 `0x9DE50` / `0x9DEAC`，源为 `0x9DE46 ldi:20 #0x4006E` + `0x9DE4A lduh [0x4006E]`）与 `0x9DF82`（只读）；
- 三个地址 `0x41A82` / `0x3F916` / `0x4006E` **全部落在 A 侧 RAM 区 `0x1000..0x80000`，不是 MMIO 外设寄存器**。

因此 bit3 是 A 固件**内部 RAM 状态比较**，无外设输入通路，桥接层构造合法 SPI 帧无法自然驱动；自然链路下 `0x09DF6C` 比较链入口 poke 0 触发、`0x09DF96` 0 命中，证明 `0x09DC94`（其唯一调用边 `0x0816E2` 在 Task1 G1/G2/G3 全过之后）自然不执行。

## 3. 链接状态机的两链去耦合（动态反事实）

- **帧元数据链**：`D300_A_IPC_RESP_FIRST=0x03/0x05/0x07` 令 `[0x41A5E]` 依次装载 `3/5/7`（`[0x0ACF0C]` reglog 实测 `[1,2,2,X,X]`）；按命令表 `0x0E6908` +3 callback idx，cmd5→idx3 `0x0825FC`、cmd7→idx2 `0x0825DC`、cmd9→idx4。
- **分发闸门**：即使 `X'=0x05` 令 `[0x41A5E]` 装载 5，回调分发器 `0x0AD13E` 仍仅命中 slot1 `0x082572`（cmd5/cmd7 回调全 0）。因分发器唯一调用者为 Task8 `0x0ACC9C`，闸门在 Task8 分发次数而非帧元数据不足。
- **G2 双边 AND 握手**：`0x0825DC`（`borh #0x1`=OR bit4，`btsth #0x2`=test bit5）与 `0x0825FC`（`borh #0x2`=OR bit5，`btsth #0x1`=test bit4），须两回调都执行才 `set_flg(9,0x1000)`（仅 `0x0825F8`/`0x082618`）释放 Task1 G2 `wai_flg(9,0x1000,mode=2)`。

## 4. 验证结果

- 探针 [`probe_r97_ab_link_state.py`](../../qemu-fr/tools/probe_r97_ab_link_state.py) **20 PASS / 0 FAIL**，artifact `results/analysis/artifacts/r97_ab_link_state/r97_ab_link_state.json`：
  - 静态 9：bit3 条件链 8 处指令字精确、`[0x3F916]` 3 处引用、`[0x41A82]` 唯一只读引用、`0x3F916` 两处 `sth` 源 `0x4006E`、三地址均 RAM、命令表 callback idx、分发器索引链、G2 两回调握手指令字；
  - 动态 11：natural C01 协商 8B、cmd02 ≥2 窗 + 稳态 0xFF、bit3 置位 0 命中、分发仅 slot1、bit2 置位命中、重试锁存 r0=2、比较链锚点 poke 0 触发、X'=3/5/7 帧元数据装载 3/5/7、X'=0x05 分发仍仅 slot1。
- 按约定普通轮次不跑全量 `gate_all.sh`（97 < 123）；本轮未改 C/H、默认路径逐字节零改动。

## 5. 仍开放边界（P1 §1 后续唯一方向）

自然打通 `cmd 0x03+` 仍缺两环且均需**自然外设事件源**，不得伪造：
1. A Task8 `0x0ACC9C` 自然激活（分发器唯一调用者），使 `[0x41A5E]` 能推进到 cmd5/cmd7 → G2 双边握手 → `set_flg(9,0x1000)`；
2. A 侧 `0x4006E` → `[0x3F916]` 与 `[0x41A82]` 的 RAM 状态由正常协议/外设链填充，令 `0x09DF96` 比较条件成立 → bit3 置位 → `[0x41A5C]=3` → MOSI `cmd 0x03`。

## 6. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO> && python3 qemu-fr/tools/probe_r97_ab_link_state.py'
python3 qemu-fr/tools/check_upload_rules.py
```
