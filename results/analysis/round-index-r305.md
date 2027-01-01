# Round 305 逐轮报告索引

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R305 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（12 PASS）：§一.1 A 侧 UART3 RX 记录缓冲到选择器来源闭合——`0xAD28E` 按 idx=`[0x4184A]` 逐字节写 `[0x41952+idx]`，唯一复位 `0xACE58`、唯一递增 `0xAD35C..0xAD360`；`0xAD662` 返回 `[0x97]` UART3 RDR；`0xAD5EA` 由 `0xACC68/0xAD1EE` 安装、`0xACC84` 清除；`0xACE86` 固定读 `[0x41952]` 偏移 0 作为 d；`0xACEAC` 选择器由 c 非零或 d∈1..0x4F 产生。O1 8 组/O2 18 组/O3 16+4 组/O4 49 组真实 ROM Oracle 0 失配。真桥 `0xAD2B0` 561 字节/36 段、`0xACE90` d 写入 36 次与段首序列完全一致，首字节集合 11 个无 0x31/0x32；0x31/0x32 共 7 处全在非零偏移（段 0/6 偏移 2..4 的 0x31、段 14 偏移 1 的 0x32）；`[0x41A5E]` 26 值=c(15)∪d(11) 无 0x31/0x32；P1 §一.1 仍 OPEN | [`r305_a_uart3_rx_record_selector_origin.md`](r305_a_uart3_rx_record_selector_origin.md) |
