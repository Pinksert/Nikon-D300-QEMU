# 进度日志单轮归档：Round 313

> 原文自 [`docs/progress-log.md`](../progress-log.md) 滑窗逐字迁出（2027-01-02 Round 325 滑窗整理），仅将相对链接前缀由 `../` 改为 `../../` 以适配 `docs/archive/`。

## Round 313（2027-01-02，P1 §一.1 锁定 R312 动态边界唯一根因：R262 UART RDR 读路径 RX FIFO 守卫；新增默认关 `D300_A_UART_R260_RDR_COMPAT=1` 复现 R260 历史轨迹；7 PASS）
- **选点**：承接 R312 动态边界（R260 preload-pause 外部 UART1 all8 合法帧在当前 HEAD 停 `phase=c01/b_count=3`，无法复现 R260 历史 `phase=spi/b_count=234/233` 三 PC 各 1），定位根因并只保留默认关兼容开关。
- **根因隔离**：对 R260 之后改动 `qemu-fr/hw/fr`/`target/fr` 的 5 个提交逐项做单变量差分；仅恢复 R262 `8e277904` 之前在 RDR 读路径的 `SSR.RDRF` 刷新即恢复历史轨迹，其余（EXTINT EIRR0/HS、R256 refresh、FRIE timeline）单独均不能恢复，全部临时分支已回退。
- **实现与环境变量**：`qemu-fr/hw/fr/d300_a_uart.c` RDR 读路径增加默认关 `D300_A_UART_R260_RDR_COMPAT=1` 条件；默认 0 仍按 R262 守卫（RX FIFO 使能时跳过刷新），默认路径逐字节零改动；`qemu-fr/docs/device-env-vars.md(.en.md)` 同步；`source_sites=2686/env_total=695/device_vars=321/undocumented_device=32`。
- **探针（7 PASS / 0 FAIL）**：`probe_r313_r260_dynamic_uart_rdr_compat_root_cause.py`——P1/P1b 纯函数 16+20 组穷举与 4 项反事实非恒真；S1 静态锚点（env 唯一 1 处、R262 守卫保留、旧临时 env 残留 0、双语文档）；真实双机桥 D0 `phase=c01/b_count=3/rx80=384-398` 三 PC 全 0；D1 `phase=spi/b_count=229-231/rx80=4313-4600`、`0x81C7C/0x81C90/0x81C9E` 各 1、STW 2 条（对齐 R260 历史 artifact）；D2 兼容开 all0 帧 `phase=spi/b_count=231/rx80=668-680` 三 PC 仍 0；CF D0↔D1、D1↔D2 反事实非恒真。
- **边界与下一步**：该开关仅作历史轨迹取证兼容，不宣称自然外设事件源或 A↔B 打通；P1 §一.1 仍 `[OPEN]`，下一步在默认语义补真实 FIFO/非 FIFO `SSR.RDRF` 契约或转 Task 1 G6 自然源/§一.2/§一.3。
- **验证与整理**：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、`audit_assertions.py` 480 文件 0 FAIL/76 WARN、`audit_docs.py` 0 断链；文档保持 R303–R314 进展滑窗，R309 活跃段与 R301 进展、速查行已原文归档；缓存清理见汇报。
