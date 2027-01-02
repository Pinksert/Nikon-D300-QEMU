# 进度日志单轮归档：Round 314

> 原文自 [`docs/progress-log.md`](../progress-log.md) 滑窗逐字迁出（2027-01-02 Round 326 滑窗整理），仅将相对链接前缀由 `../` 改为 `../../` 以适配 `docs/archive/`。

## Round 314（2027-01-02，P1 §一.1 UART1 FIFO/非 FIFO 统一 SSR.RDRF 契约默认关落地；7 PASS）
- **选点**：承接 R313 下一步“补默认语义下真实 FIFO/非 FIFO `SSR.RDRF` 契约”，按 FR80 MB91610 Ch.24 Table 24-7 / Table 24-12 实现默认关 `D300_A_UART_RDRF_FIFO_CONTRACT=1`：RX 到达置 RDRF、读 RDR 后非空保持/读空清零、FCR 清零路径同步刷新，其余 SSR 位保持，独立于 RIE_RX/R260 compat。
- **实现与环境变量**：`qemu-fr/hw/fr/d300_uart_scr.h/.c` 新增纯函数 `d300_uart_rx_rdrf_contract`；`d300_a_uart.h/.c` 新增 `rdrf_fifo_contract` 字段与 4 处接线（刷新函数/RDR 读/两处 FCR 清零）；默认 0 时 R262 守卫与 R313 兼容路径逐字节不变；`qemu-fr/docs/device-env-vars.md(.en.md)` 同步；`source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`。
- **探针（7 PASS / 0 FAIL）**：`probe_r314_uart_fifo_rdrf_contract.py`——P1 40 组契约表+4 组门控+set/clear 反事实；P1b FIFO on/off 队列轨迹 RDRF 1→1→1→0→0；S1 静态锚点（env 唯一、4 分支/4 调用、R262/R313 保留、双语）；真实双机桥 D0 默认 `phase=c01/b_count=3/rx80=398` 三 PC 0/STW1；D1 仅开契约 env `phase=spi/b_count=232/rx80=4413` 三 PC 各 1/STW2（复跑观测 early 0 PC/rx80≈611–632 与 deep 各 1/rx80≈4030–4415 两种稳定轨迹）；D2 仅开 R313 compat `phase=spi/b_count=233/rx80=4503` 三 PC 各 1/STW2；CF D0↔D1 非恒真。
- **边界与下一步**：规格契约可独立恢复 R260 all8 动态到 `phase=spi`（兼容开关不用开），但调度竞赛下 early/deep 双模，不宣称自然外设源或 A↔B 打通；P1 §一.1 仍 `[OPEN]`，下一步查双模根因/调度稳定性或转 Task 1 G6 自然源/§一.2/§一.3。
- **验证与整理**：`wsl_build.sh`（`-Werror`）通过；`--spi-selftest` 30/30、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7、R313 探针复跑 7/7、`audit_assertions.py` 481 文件 0 FAIL/76 WARN、`audit_boundaries.py` `source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`、`audit_docs.py` 0 断链；文档保持 R303–R314 滑窗，R302 进展、R310 KNOWN 段与速查行原文归档；缓存清理见汇报。
