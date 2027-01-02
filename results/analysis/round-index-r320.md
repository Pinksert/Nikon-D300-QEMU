# 逐轮速查归档：R320

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 324 滑窗整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R320 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（7 PASS）：§一.1 `[0x3F8C7].bit6`（cmd 0x0E）清除端——位清除助手 `0xACFC4..0xACFE8` 按 `0x3F8C6+(r4>>3)` 与 `1<<(r4&7)` 取反掩码清位（idx=0 早退），唯一调用 `0xACF94`（`0xACEF2` 内延迟槽 `0xACF96 ldub r9,r4` 读 `r9=0x41A5E`）→仲裁器 `0xACDC0`/命令表 `0xE6908[0x0E]=0xE69B0`；直接 `[0x3F8C7]` 引用 9 处无清除，置位 4 处含隐藏 `0x8839E`，`0x9EB12/0x9EB84 btsth #4` 防重入；D0/D1 各 20 s 并行两路 `phase=spi/b_count=321`、PC `0xACDC0=15/0xACF94=12/0xACFC4=12`，12 次调用与 12 条 `0xACFE6` 清除事件逐条吻合（r4 `[1,2,2,1,7,41,5,69,11,16,18,9]`），含 `[0x3F8C6] 0x04→0x00` 真实清位与 `0x3F8C7` 2 条计算地址写；CF 动态 r4 并集不含 `0x0E`，`old=0x40` 代入 `r4=0x0E` 得 `0x00`、`r4=0x0F` 得 `0x40`；窗口内 bit6 0x40→0x00 仅静态/纯函数反事实，P1 §一.1 仍 OPEN | [`r320_bitmap_cmd0e_clear_helper.md`](r320_bitmap_cmd0e_clear_helper.md) |
