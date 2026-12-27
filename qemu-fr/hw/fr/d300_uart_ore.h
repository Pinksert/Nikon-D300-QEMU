#ifndef D300_UART_ORE_H
#define D300_UART_ORE_H

#include "qemu/osdep.h"

/*
 * Round 77：FR80 MB91610 UART 接收状态寄存器（SSR）误码/溢出模型，
 * 默认关 D300_A_UART_ORE=1。位定义取自 Cypress/Infineon MB91610 Series
 * FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）Ch.24 §24.4.3 Table 24-7
 * 16 位 SSR 的高字节视图（bit15..8 → 字节 bit7..0）：
 *   bit7 REC（写 1 清 PE/FRE/ORE，读恒 0）、bit5 PE、bit4 FRE、bit3 ORE、
 *   bit2 RDRF、bit1 TDRE、bit0 TBI。
 */
#define D300_UART_SSR_TBI  0x01u
#define D300_UART_SSR_TDRE 0x02u
#define D300_UART_SSR_RDRF 0x04u
#define D300_UART_SSR_ORE  0x08u
#define D300_UART_SSR_FRE  0x10u
#define D300_UART_SSR_PE   0x20u
#define D300_UART_SSR_ERR  0x38u
#define D300_UART_SSR_REC  0x80u

uint8_t d300_uart_ore_on_rx(uint8_t ssr, bool rdrf_was_set);
uint8_t d300_uart_ore_on_rdr_read(uint8_t ssr, bool fifo_empty);
uint8_t d300_uart_ore_on_rec_write(uint8_t ssr, uint8_t b);
uint8_t d300_uart_ore_ssr_read(uint8_t ssr);
bool d300_uart_ore_rx_irq(uint8_t ssr, bool rie);
void d300_uart_ore_selftest(void);

#endif
