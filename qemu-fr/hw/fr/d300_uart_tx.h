#ifndef D300_UART_TX_H
#define D300_UART_TX_H

#include "qemu/osdep.h"

/*
 * Round 78：FR80 MB91610 UART 发送状态寄存器（SSR）TDRE/TBI 模型，
 * 默认关 D300_A_UART_TX=1。位定义取自 Cypress/Infineon MB91610 Series
 * FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）Ch.24 §24.4.3 Table 24-7
 * 16 位 SSR 的高字节视图（bit15..8 → 字节 bit7..0）：
 *   bit1 TDRE（发送数据表空，只读）、bit0 TBI（发送总线空闲）；
 *   bit7 REC、bit5 PE、bit4 FRE、bit3 ORE、bit2 RDRF 属接收侧（Round 77）。
 * SCR 相关位：UPCL（可编程清）、TIE（发送中断使能）、TBIE（总线空闲中断使能）。
 */
#ifndef D300_UART_SSR_TBI
#define D300_UART_SSR_TBI  0x01u
#endif
#ifndef D300_UART_SSR_TDRE
#define D300_UART_SSR_TDRE 0x02u
#endif

#define D300_UART_TX_MASK  (D300_UART_SSR_TDRE | D300_UART_SSR_TBI)
#define D300_UART_RX_ERR  0xFCu  /* bit7..2：接收侧/误码位，发送侧不得改写 */

uint8_t d300_uart_tx_on_tdr_write(uint8_t ssr);
uint8_t d300_uart_tx_on_shift_start(uint8_t ssr);
uint8_t d300_uart_tx_on_tx_complete(uint8_t ssr, bool busy);
uint8_t d300_uart_tx_on_upcl(uint8_t ssr);
bool d300_uart_tx_irq(uint8_t ssr, bool tie);
bool d300_uart_tbi_irq(uint8_t ssr, bool tbie);
void d300_uart_tx_selftest(void);

#endif
