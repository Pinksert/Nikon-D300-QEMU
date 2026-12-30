# Round 169：SST39VF6401B 官方 Device ID 默认关模型（`D300_FLASH_SST_ID_6401B=1`）

- **轮次**：Round 169（累计 169）
- **目标条目**：`KNOWN_ISSUES.md` §4（P2）外设时序与硬件细节近似模型 —「Flash 型号：真实硅型号未确认；SST 风格模型沿用 legacy Device ID `0x234A`，而 SST39VF6401B 手册 Table 3 为 `0x236D`」。
- **一手依据**：Microchip/SST **SST39VF6401B/SST39VF6402B** 数据手册 DS20005008B/C（2006，S71288-02-000）**Table 3 Device ID**：Manufacturer ID `00BFh`，Device ID Cycle 1 `236Dh`；既有模型已按同一手册 Table 7/8/9 建模 CFI 表（`0x00..0x03` 为模型扩展镜像 ID，注释明确“真实 6401B Table 3 为 `236D`，但默认沿用 `234A`”）。
- **改动文件**：`qemu-fr/hw/fr/d300_flash.c`、`qemu-fr/hw/fr/d300_flash.h`、`qemu-fr/docs/device-env-vars.md`、`qemu-fr/docs/device-env-vars.en.md`。

## 模型改动（默认关、默认路径逐字节零改动）

1. `d300_flash.c` 新增常量 `FLASH_ID_DEV_6401B 0x236D`（与既有默认 `FLASH_ID_DEV 0x234A` 并列）和 `D300Flash.sst_id_6401b` 字段。
2. `d300_flash_create()` 读取 `D300_FLASH_SST_ID_6401B`（仅 `=1` 生效；`0`/未设保持默认）。
3. `flash_id_enter()` 在 SST profile 下：开关开时 `0x90` 读 ID 的 `ram[2..3]` 写 `23/6D`（整字 `0x00BF236D`），日志 `dev=236d`；关时保持 `0x234A`。
4. `flash_load_cb()` 的 CFI 模式：仅 `profile==SST && sst_id_6401b` 时把偏移 `0x02/0x03` 映射为官方 Device ID 高/低字节；其它 CFI 字节（`QRY`、`0x13`、`0x27`、`0x28` 等）不变。
5. `flash_cfi_enter()` 日志同步 device ID；启动摘要增加 `FR-FLASH: SST39VF6401B datasheet ID=00BF/236D enabled (0x90 + CFI 0x02..0x03 mirrored)`。
6. 与 `D300_FLASH_PROFILE=spansion_gl064a` 同开时 Spansion profile 优先：`0x90`/CFI 仍为 `0001/227E`，不输出 SST 启用行；`0x90` 退出 `0xF0` 仍恢复 shadow。未改命令集、擦写时序、扇区布局与四桥/升级链。

## 探针与结果

`qemu-fr/tools/probe_r169_flash_sst_id_6401b.py` **10 PASS / 0 FAIL**（纯函数 3 + 真实 QEMU 7）：

| 编号 | 判据 | 结果 |
|---|---|---|
| P1–P3 | 纯函数：默认关 `0x23/0x4A`；开时 `0x23/0x6D`（≠`0x4A`）；idx `0/1/4/5/6/7` 与 non-SST/关闭路径不变 | PASS |
| D1 | 默认 `d300-b`（`D300_FLASH=1`）：`0x90` 整字 `0x00BF234A`、字节 `00 BF 23 4A`、无启用日志 | PASS |
| D2 | 默认：CFI 整字 `0x00BF234A`、`0x02/0x03=23/4A`、`0x10=51`、`0x27=17`、`0x28=01` | PASS |
| D3 | `D300_FLASH_SST_ID_6401B=1`：`0x90` 整字 `0x00BF236D`、字节 `00 BF 23 6D`、高 16 位仍 `0x00BF` | PASS |
| D4 | 开关开：CFI 整字 `0x00BF236D`、`b2/b3=23/6D`、其它 CFI 字节 `00/BF/51/17/01` 不变 | PASS |
| D5 | 开关开：日志含 `SST39VF6401B datasheet ID=00BF/236D enabled` 与 `dev=236d`；`0xF0` 退出恢复固件首字 `0x9F805000` | PASS |
| D6 | `D300_FLASH_PROFILE=spansion_gl064a` 同开：ID `0x0001227E`，无 SST 启用行，有 Spansion profile 日志 | PASS |
| D7 | 反事实 `=0`：`0x90`/CFI 回到 `0x00BF234A` 且无启用日志 | PASS |

工件：`results/analysis/artifacts/r169_flash_sst_id_6401b/r169_flash_sst_id_6401b.json`（含 10 条 checks 与 default/on/spansion_with_flag/flag_zero 原始字段）。

## 结论与边界

- 该开关补齐了 SST39VF6401B 数据手册 Table 3 官方 Device ID 与既有 SST profile 模型之间的一处可验证差异；默认不设时仍为原 `0x234A`，既有 `probe_flash_model.py` **98 PASS / 0 FAIL** 全量回归不变。
- 仅覆盖 `0x90` 读 ID 与 CFI `0x00..0x03` 镜像；真实硅型号/封装/批次仍未知，固件升级只核对高 16 位 `0x00BF`，本项不改变升级链路，也不代表 `D300_FLASH_PROFILE=spansion_gl064a` 实板约定；属 P2 §4 外设细节模型项，非 P1 自然双固件打通。
- 未跑全量 `gate_all.sh`；未改默认环境变量、未上传任何本地路径。

## 快速验证

- `bash qemu-fr/tools/wsl_build.sh`：PASS（`-Werror`，QEMU 8.2.9）。
- `probe_r169_flash_sst_id_6401b.py`：**10 PASS / 0 FAIL**；`probe_flash_model.py`：**98 PASS / 0 FAIL**。
- `d300_ab_bridge.py --spi-selftest`：**30/30 PASS**；`--spi-duplex`：PASS。
- `probe_acpu_uarts.py`：**7/7 PASS**。
- `audit_assertions.py qemu-fr/tools`：PASS（334 个探针文件 / 0 FAIL / 77 既有 WARN；含未提交 R163 草稿 1 个）。
- `audit_boundaries.py`：`env_total=598`、`device_vars=266`、`undocumented=84`（`undocumented_device=32`、`undocumented_tooling=52`）。
- 文档相对链接：0 broken；`check_upload_rules.py` normal/head PASS。