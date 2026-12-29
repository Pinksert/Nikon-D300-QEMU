# Round 133（2026-12-29，P1 §1）`[0x3F0EA]`/`[0x3F0EB]` 自然写者序列与 bit2 门控链

## 摘要

承接 Round 132 遗留「`[0x3F0EA]`/`[0x3F0EB]` 自然写者」开放项：方案 B 下 `0x0816A4` 转储为
`00 68 00 00`，随后 `0x0816A8 btstl #4` 测得 `[0x3F0EB]` bit2=0 并走 `0x0816BC` 错误分支。
本轮用静态全镜像引用 + 六站掩码复合变换 + 真实双机只读 `fr-cpu.stw-*` 观测，把该字节从写者到
门控链完整闭合：

1. `[0x3F0EB]` 的 `0x68` 不是随机值，而是 6 个写站点的确定掩码序列：
   `0x08134A borl #8`（置 bit3）→ `0x0817B0 bandh #D` / `0x0817B6 bandh #E`（清 bit5/bit4）→
   `0x0817E4 borh #2`（置 bit5）→ `0x0814BA borh #4`（置 bit6）→ `0x081566 bandl #B`（清 bit2），
   复合变换为 `(v & 0x83) | 0x68`（`v=0` → `0x68`）。
2. bit2 是否置位并非无来源：`0x08155A ldi #0x3F7B5,r0` + `0x08155E btstl #8,r0` 判
   `[0x3F7B5]` bit3；bit3=1 走 `0x08156A add #1` + `0x08156C borl #4` 置 bit2（→ `0x6C`），
   bit3=0 顺序执行 `0x081564 add #1` + `0x081566 bandl #B` 清 bit2（→ `0x68`）。
3. 自然运行期 `[0x3F7B5]` 的两个写点 `0x099702`/`0x099782` 均执行
   `ldub [0x3FDF6+1]` → `stb [0x3F7B5]`，而源块 `[0x3FDF6]` 在窗口内只有 BSS 清零 `0x080518`
   的 `0→0`，无运行期非零写者，故 `[0x3FDF7]=0` → `[0x3F7B5]` bit3=0 → bit2 被清 →
   `[0x3F0EB]=0x68` → `0x0816A8` 走 `0x0816BC`。

## 探针与产物

- 探针：`qemu-fr/tools/probe_r133_3f0ea_3f0eb_writers.py`
- 结果：**15 PASS / 0 FAIL**（静态/纯函数 9 + 动态 5 + 动态汇总纯函数 1）
- 产物：`results/analysis/artifacts/r133_3f0ea_3f0eb_writers/r133_3f0ea_3f0eb_writers.json`
- 类型：纯取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件）；
  沿用 Round 122 默认关只读 `fr-cpu.stw-*`，不引入新的外部开源项目。

## 静态检查

| 项 | 内容 | 结果 |
| --- | --- | --- |
| S0 | A 镜像线性解码 233072 条 | PASS |
| S1 | 全镜像立即数等于 `0x3F0EA` 恰 **52** 处、`0x3F0EB` 恰 **44** 处，全部 `ldi:20` | PASS |
| S2 | `[0x3F0EA]` 写段四站点：`0x8257E bandl #D`(0xFD 清 bit1)、`0x825C6 bandl #7`(0xF7 清 bit3)、`0x825E0 borh #1`(0x10 置 bit4)、`0x82600 borh #2`(0x20 置 bit5) | PASS |
| S3 | `[0x3F0EB]` 写段六站点（见上）与入口 `0x81342 ldi #0x3F0EA,r9 + 0x81346 mov r9,r0 + 0x81348 add #1,r0` | PASS |
| S4 | `0x8155A`/`0x8155E`/`0x81560 bne:d->0x8156A`、延迟槽 `0x81562 mov r8,r0`、两条 bit2 分支 `0x81566 bandl #B` / `0x8156C borl #4` | PASS |
| S5 | `0x816A4 mov r8,r0` + `0x816A6 add #1` + `0x816A8 btstl #4`(0x04) + `0x816AA beq->0x816BC`；bit2=1 走 `0x816AC ldi #0x3F411` + `0x816B0 btsth #1`(0x10) | PASS |
| S6 | `[0x3F7B5]` 两处自然拷贝链 `0x0996F6..0x099702`、`0x099776..0x099782`：`ldi #0x3FDF6,r5 + ldi #1,r13 + ldub [r13+r5] + ldi #0x3F7B5,r4 + stb [r4]` | PASS |
| S7 | 纯函数六掩码复合变换 == `(v & 0x83) \| 0x68`（256 值一致、像集 8）；`0→0x68`、`0x04→0x68`、`0xFF→0xEB` | PASS |
| S8 | 纯函数门控：`gate_eb(0x68,b)` 按 `b&0x08` 分半（128×0x6C / 128×0x68）；`caller_eb_route(0x68)=err_816bc`、`(0x6C)=check_3f411`（各 128/256） | PASS |

## 动态检查（真实双机，只读 `fr-cpu.stw-*`）

| 用例 | 条件 | 观测 | 结果 |
| --- | --- | --- | --- |
| D1 | 方案 B（既有 G1+G2），46 s，`stw 0x3F0EA len2` | `[0x3F0EB]` 恰 6 写：`0x8134A` 00→08、`0x817B0` 08→08、`0x817B6` 08→08、`0x817E4` 08→28、`0x814BA` 28→68、`0x81566` 68→68；`[0x3F0EA]` 恰 4 写：`0x8257E` 00→00、`0x825C6` 00→00、`0x825E0` 00→10、`0x82600` 10→30；其余仅 BSS 4B 0→0 | PASS |
| D2 | 纯默认，35 s，`stw 0x3F0EA len2` | EB 同样 6 写终值 0x68；EA 仅 `0x8257E`/`0x825C6` 两清零（0→0），无 cmd7/cmd5 回调握手写 `0x825E0`/`0x82600` | PASS |
| D3 | 方案 B，46 s，`stw 0x3F7B5 len1` | 非 BSS 恰两写 `0x099702`/`0x099782`，均 `old=0x00/new=0x00` → bit3 保持 0 | PASS |
| D4 | 纯默认，35 s，`stw 0x3F7B5 len1` | 非 BSS 仅 `0x099702` 一条 0→0，无 `0x099782` | PASS |
| D5 | 方案 B，46 s，`stw 0x3FDF6 len8` | 仅 `0x080518` BSS 4B 清零（覆盖 `0x3FDF6..FD`），无任何运行期非 BSS 写者 → `[0x3FDF7]=0` | PASS |

动态汇总纯函数：D1/D2 末态 EB=0x68、D3 门字节 bit3=0、D5 源块无运行期写者 → 模型
`gate_eb(0x68,0)=0x68 → caller_eb_route=err_816bc`；反事实 `gate_byte=0x08` 则
`gate_eb(0x68,0x08)=0x6C → check_3f411`；D1 含 G2 握手写而 D2 不含。

## 结论与边界

- `[0x3F0EB]=0x68` 的作者链已完整闭合（6 站点 + 复合掩码模型 + 方案 B/纯默认双窗口一致）。
- bit2 不清零的上游条件已钉死到 `[0x3F7B5].bit3`，其自然源为 `[0x3FDF6+1]`（`[0x3FDF7]`），
  当前窗口该源块仅被 BSS 清零、无运行期写者，因此自然路径必然走 `0x081566` 清 bit2 →
  `0x0816A8` 错误分支。
- 剩余开放细化为：`[0x3FDF6]` 源块 / `[0x3F7B5].bit3 的上游自然写者（及 `[0x3FDF6]` 其余字节载荷来源）。

## 快速验证

- `bash tools/wsl_build.sh`（-Werror）：通过（无 C/H 改动，增量重建）。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest`：**30/30 PASS**。
- `python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex`：默认 **PASS**（`alive=True phase=spi b_count=56`）。
- `python3 qemu-fr/tools/probe_acpu_uarts.py`：**7/7 PASS**。
- `audit_assertions.py qemu-fr/tools`：**297 个探针 0 FAIL / 75 条既有 WARN**。
- `audit_boundaries.py`：边界计数不变。
- 文档相对链接检查：**0 missing**。
- 普通轮次不跑全量 `gate_all.sh`。
