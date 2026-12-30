# Round 167：FR60 DIM DICR `0x38` 别名（默认关 `D300_A_DIM_ALIAS38=1`）真实 MMIO 双向一致性

**探针**：`qemu-fr/tools/probe_r167_dim_alias38.py`（静态 7 + 动态 5 = **12 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r167_dim_alias38/r167_dim_alias38.json`
**代码改动**：`qemu-fr/hw/fr/d300_dim.c`、`qemu-fr/hw/fr/d300_dim.h`（新增默认关 `D300_A_DIM_ALIAS38=1` 别名映射；未设该 env 时不建别名、逐字节零改动）；同步 `qemu-fr/docs/device-env-vars.md`/`.en.md`。未新增其它开关。
**一手依据**：`docs/d300-open-source-references.md` §1 第一梯队 MB91460 Series FR60 User Manual Ch.27 把 DICR 列在 `0x38`，而 Fujitsu/Infineon FR60 Hardware Manual Ch.11 §11.1 与 D300 固件实测为 `0x44`；Round 74 当时明确把 `0x38` 别名留作未建边界。本轮将该边界落成显式默认关模型选项，不改变现有锚点。

## §1 选点与现状

Round 74 已把 D300 Delayed Interrupt Module 锚定为默认关 `D300_A_DIM=1`：`0x44` DICR bit0 DLYI（写 1 产生 vec `0x3F`、写 0 软件清除不自清）、`0x0C03` IOS[0]（0→ICR23 `0x457`，1→ICR47 `0x46F`，钳位 `max(raw&0x1F,16)`、31 禁用），`probe_r74_dim.py` 23 PASS / 0 FAIL；KNOWN_ISSUES §4 仍列「`0x38` 别名未建」。本轮把 MB91460 地址别名以默认关开关补齐，并把“别名与 `0x44` 是同一 DICR 状态、双向真实 MMIO 一致”做成可复现探针。

## §2 代码与静态检查（7/7 PASS）

| 编号 | 结论 |
|---|---|
| S1 | `d300_dim.h` 保留 `D300_DIM_DICR 0x00000044` 锚点，并新增 `D300_DIM_DICR38 0x00000038U` 独立宏 |
| S2 | `d300_dim.c` 仅在 `D300_A_DIM_ALIAS38=1` 的 `s->alias38` 分支创建 `d300-a.dim.dicr38` 1 字节 MR，挂到 `D300_DIM_DICR38`，复用同一 `d300_dim_byte_ops`、同一 `D300Dim` 状态 |
| S3 | 自检函数 `d300_dim_alias_selftest` 经真实 `address_space_write/read` 对 `0x38`/`0x44` 两向读写并输出 `FR-DIM-ALIAS` 行 |
| S4 | `device-env-vars.md` 与 `.en.md` 均同步 `D300_A_DIM_ALIAS38=1` 与 `FR-DIM-ALIAS` 说明 |
| S5 | 原 DICR/IOS/ICR23/ICR47 复位与 vec `0x3F` 锚点未改 |
| P1 | 纯函数 DICR 掩码非恒真：`0x00→0`、`0x01→1`、`0xFF→1`、`0xFE→0` |
| P2 | 别名地址独立常量（`0x38 != 0x44`），原 DICR 地址保持 `0x44` |

## §3 动态验证（真实 `qemu-system-fr`，4 个 4 s 运行）

- **D1**：`D300_A_DIM=1 + D300_A_DIM_SELFTEST=1 + D300_A_DIM_ALIAS38=1` 输出两条真实 MMIO 回环均 PASS：
  - 写 `0x38=0x01` → 读 `0x44=0x01`、`0x38=0x01`（四段 `tx=1/1/1/1`）；
  - 写 `0x44=0x00` → 读 `0x44=0x00`、`0x38=0x00`（三段 `tx=1/1/1`）。
- **D2**：同一运行的启动日志含 `FR-DIM: alias DICR38(0x038) mapped`，原 12 条 `FR-DIM-TEST` 全 PASS，证明加别名不改变原 DIM 样例。
- **D3 反事实**：只设 `D300_A_DIM=1 + D300_A_DIM_SELFTEST=1`（不设别名）时 0 条 `FR-DIM-ALIAS`、无 `alias DICR38` 日志，原 12 条 `FR-DIM-TEST` 仍全 PASS。
- **D4 自然固件路径**：`D300_A_DIM=1 + D300_A_DIM_IOS=1 + D300_A_DIM_ALIAS38=1` 下固件自然写仍全部落在 `0x44`：raise 时 `level=30`/`ICR47=0x1E`/`ios0=1`，随后 `0x44=0x00` clear；别名映射不改变客户机寄存器访问地址。
- **D5 依赖反事实**：只设 `D300_A_DIM_ALIAS38=1`、不开 `D300_A_DIM` 时 0 条 `FR-DIM` 行，证明别名不会单独建模型、默认路径零回归。

## §4 结论与边界

- **结论**：MB91460 Ch.27 的 `0x38` DICR 地址现已作为默认关别名可验证地映射到同一 `0x44` DICR 状态，写入/读回两个方向均经真实 `address_space` 验证；默认未设 `D300_A_DIM_ALIAS38` 时映射、日志与原有 23 项 `probe_r74_dim.py` 回归全部不变。
- **边界**：`D300_A_DIM_ALIAS38=1` 是模型级地址兼容选项，不代表 D300 固件自然使用 `0x38`（固件实测仍走 `0x44`）；未建独立 DIM 延迟队列、未定位 IOS[0] 真机置位来源、未处理 `D300_A_DISPATCH` 与 DIM 同时建模，未做硅级测定。本轮属 P2 §4 外设/硬件细节模型项，不是 P1 自然双固件联动打通。
- **快速验证**：构建（-Werror）PASS；`probe_r74_dim.py` 23 PASS / 0 FAIL；`--spi-selftest` 30/30；`--spi-duplex` PASS；`probe_acpu_uarts.py` 7/7；`audit_assertions.py` PASS（工具实测 332 文件 / 331 已纳入提交 / 77 WARN）；`audit_boundaries.py` env_total=597 / device_vars=265 / undocumented=87；文档相对链接 0 broken；`check_upload_rules.py --mode normal/head` PASS。未跑全量 `gate_all.sh`。