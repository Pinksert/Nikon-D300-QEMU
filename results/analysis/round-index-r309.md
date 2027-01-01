# 逐轮速查归档：R309

> 原文自 [`results/analysis/README.md`](../README.md) 最近速查表迁出（2027-01-02 Round 313 整理）。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| R309 | 纯只读零 C/H、零新增 env、零 flag/RAM/IRQ/帧注入（11 PASS）：§一.1 B 侧命令字节入口 `DA83` 写者闭包、RX 状态门与 dispatcher 表项 `0x1BC340` 路由——全 B ROM `ldi #0x9F58DA83` 仅 3 条（`0x12E20C/0x12E364/0x12F77A`），唯一写点 `0x12F780`；RX ISR `0x12FDB4` 以 `(status&0xE0)==0` 为门、 `[DA86]<<2` 查 16 项表 `0x1BC490` 进 handler1 `0x12F77A`；dispatcher `0x12E1EC` 对 `DA83∈1..0x45`（或 `DA83=0` 时 `DA84` 回退）选 `D858=0x1BC020+DA82*16`，`0x1BC340={0x9F58D098,3,0,0x12F15A}`；纯模型 65536 组有效/无效=17919/47617、idx32=257，O1–O3 全 0 失配；真桥 `phase=spi/b_count=786/xfers=405/settle.ok`、handler1/dispatcher/表偏移=24/24/24、DA83 写序列与 r4 全等，`cmd32_seen=False`，P1 §一.1 仍 OPEN | [`r309_b_cmd_byte_ingress_da83_dispatcher_closure.md`](r309_b_cmd_byte_ingress_da83_dispatcher_closure.md) |
