#ifndef D300_UART3_IPC_H
#define D300_UART3_IPC_H

#include "qemu/osdep.h"

/*
 * Round 103：A-CPU UART3（A↔B IPC 链路 0x90..0x97）寄存器配置与 11 字节帧
 * 契约解码模型，默认关 D300_A_UART3_IPC=1。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2 Table 24-6（SMR:MD2MD1MD0=010 时钟同步、BDS、SCKE、SOE）、
 * §24.4.4 Table 24-8（ESCR:L2L1L0 数据位宽、INV、PEN）、
 * §24.4.1·§24.13.1 Table 24-18（SCR:UPCL/RIE/TIE/TBIE/RXE/TXE）、
 * §24.4.8 BGR（b = Φ/(v+1)）；以及 Round 50/51/53/56/58 已确证的 A↔B
 * 1 字节全双工 SPI 移位寄存器统一 11 字节帧契约 `X 00×9 Y`、`X+Y==0xFF`、
 * `frame[9]==0`。
 *
 * UART3 是 A↔B IPC 的真实物理端口（vec 0x24），客户机自然启动配置
 * SSR=0x02(TDRE=1) / ESCR=0x80 / SCR=0x83(UPCL|RXE|TXE) /
 * SMR=0x43(mode 2 时钟同步主控、SCKE=1、SOE=1、BDS=0 LSB first) /
 * BGR=0x0031(v=49)。R71–R102 的 FR80 精细模型均只接在 UART1（reg_size>=16），
 * 本模型把 UART3 IPC 链路寄存器配置锚定到同家族一手规格并对照帧契约。
 *
 * 仅诊断输出（IPC3-CFG），不接管 UART3 寄存器/定时器/IRQ、不伪造上游事件；
 * 默认 uart3_ipc==0 逐字节零改动。
 */
int  d300_uart3_ipc_role(uint8_t smr);
int  d300_uart3_ipc_frame_bits(uint8_t smr, uint8_t escr);
uint64_t d300_uart3_ipc_bps(uint16_t bgr, uint64_t clk_hz);
uint8_t d300_uart3_ipc_scr_flags(uint8_t scr);
bool d300_uart3_ipc_frame_cksum_ok(uint8_t x, uint8_t y);
bool d300_uart3_ipc_frame_ok(const uint8_t *frame, int n);
void d300_uart3_ipc_selftest(void);

#endif
