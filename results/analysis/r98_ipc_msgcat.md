# Round 98：借鉴第二梯队 MPU 消息组方法论落地 A↔B IPC 消息组目录与「0 unknown」验收

> 日期：2026-12-28
> 基线：Round 97（`f798953`）
> 性质：依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §2 第二梯队方法论补全模拟器验收工具与 A↔B 双固件链接分析；默认路径零改动、不伪造上游事件

## 1. 一手依据与方法论迁移

参照 §2 第二梯队 `peva3/magiclantern_70D` / `reticulatedpines/qemu-eos` 的工程先例：70D 将副核/属性通信抽象为 **MPU 消息组**（新增 5 组 spell groups），并验收至 **「0 unknown MPU messages」**（Canon + ML 启动期）。本项目 CPU 架构不同（D300 为大端 Fujitsu FR，70D 为 ARM DIGIC V），故**不照搬代码**，只迁移「消息组分类 + 0 unknown 验收」方法论，落到 D300 一手固件：

- A 表 `A3000111.bin` `0x0E6908`：80 项 × 12B `(w0, w1, p1, p2)`，`w0` 高字节=A→B 载荷长度、低字节=B→A 载荷长度，`w1` 低字节=callback idx；
- B 表 `B3000111.bin` `0x1BC020`：70 项 × 16B `(buf, len, dir, handler)`，`dir=1`→B→A、`dir=0`→A→B、`dir=2`→空/特殊项；
- 与历史静态审计 [`d300_ab_ipc_static_audit.md`](d300_ab_ipc_static_audit.md) 的 59/70 匹配、11 差异/特殊项口径交叉验证。

## 2. 落地内容

- 新增 `qemu-fr/tools/probe_r98_ipc_msgcat.py`：`parse_catalog()` 从两份固件一手解析 80 项 A 表 + 70 项 B 表，导出结构化**消息组目录** `results/analysis/artifacts/r98_ipc_msgcat/ipc_msgcat.json`（每项含方向、长度、callback idx、handler、buf、A.p1/p2、MATCH/DIFF_SPEC 状态）；`classify_observed()` 把任意观测 cmd 归入目录或判为 unknown。
- 静态核验 6 项：A 表 80 / B 表 70 解析、方向分类 B→A 24 / A→B 41 / EMPTY·SPECIAL 5、MATCH 59 / DIFF·SPEC 11（84.3%）、11 差异项集合与历史台账一致、callback idx 与 R67 分发器一致（cmd1=1/cmd5=3/cmd7=2/cmd9=4）、地址区间合理性。
- 动态核验 5 项（真实双机 QEMU `SpiDuplexBridge`）：natural 双机 cmd02 窗口 ≥2 + 0xFF 稳态校验和、观测 cmd 集合全部落目录（**0 unknown IPC messages**）、cmd 0x01 归 B2A / cmd 0x02 归 A2B、cmd 0x02 callback idx=0（与 R97 分发器仅 slot1 一致）、X'=0x05 帧元数据装载 5 且 cmd 0x05 归目录 B2A。

## 3. 验证结果

- 探针 `probe_r98_ipc_msgcat.py` **11 PASS / 0 FAIL**，artifact `results/analysis/artifacts/r98_ipc_msgcat/{r98_ipc_msgcat.json,ipc_msgcat.json}`。
- 本轮未改 C/H、默认路径逐字节零改动、不引入新环境变量；按约定普通轮次不跑全量 `gate_all.sh`（98 < 123）。

## 4. 对 A、B 双固件链接分析的推进

对照 Round 97 的 bit3 上游 RAM 级断点，本轮补上了「消息组目录 + 0 unknown 验收」这一层：
1. 把 A↔B 全 70 项命令从手工静态表升级为**可复现、机器可读、带方向/长度/callback 映射**的结构化目录，作为后续 cmd 0x03+ 与 Task8 分发验收的刻度；
2. 证明自然双机实测流通的 cmd（0x01/0x02，含 X'=0x05 反事实）**全部为目录内 known 项**，对齐 70D「0 unknown MPU messages」验收口径，排除「未知命令导致链接停拍」这一假设；
3. 由此把链接停拍原因进一步收敛到 Round 97 已定位的两环（Task8 自然激活、bit3 RAM 条件），而非命令表未覆盖。

**仍开放**：11 个 DIFF/SPEC 项尾部字节语义（见 `d300_ab_ipc_static_audit.md` §3）、cmd 0x03+ 自然事件源（KNOWN_ISSUES.md §1 P1）；本层只做分类验收，不伪造上游事件、不宣称自然 cmd 0x03+ 已打通。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO> && python3 qemu-fr/tools/probe_r98_ipc_msgcat.py'
python3 qemu-fr/tools/check_upload_rules.py
```
