#ifndef D300_UART_FCR_H
#define D300_UART_FCR_H

#include "qemu/osdep.h"

/*
 * Round 80：FR80 MB91610 UART FCR0/FCR1 FIFO 清零与使能控制模型，
 * 默认关 D300_A_UART_FCR_CTRL=1。位定义取自 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.7「FIFO Control Register 1 (FCR1)」、
 * §24.4.8「FIFO Control Register 0 (FCR0)」与 §24.5 Table 24-12，
 * 并按 D300 固件字节视图（+0x0e=FCR1 高半字节、+0x0f=FCR0 低半字节）核对。
 *
 * FCR1（+0x0e，字节视图 bit4..0）：
 *   bit4 FLSTE(0x10)、bit3 FRIIE(0x08)、bit2 FDRQ(0x04)、
 *   bit1 FTIE(0x02)、bit0 FSEL(0x01)：
 *     FSEL=0 -> RX=FIFO2 / FBYTE2(+0x0c) / FE2；
 *     FSEL=1 -> RX=FIFO1 / FBYTE1(+0x0d) / FE1。
 * FCR0（+0x0f，字节视图 bit6..0）：
 *   bit6 FLST(0x40)、bit5 FLD(0x20)、bit4 FSET(0x10)、
 *   bit3 FCL2(0x08)（写 1 清 FIFO2）、bit2 FCL1(0x04)（写 1 清 FIFO1）、
 *   bit1 FE2(0x02)（FIFO2 使能门控）、bit0 FE1(0x01)（FIFO1 使能门控）。
 *
 * 关键语义（Table 24-12 / §24.4.7-24.4.8）：
 *   - 按 FSEL 选择当前 RX FIFO，仅对应 FIFO 的 FCLx 写 1 清当前 RX 缓冲；
 *     另一 FIFO 的 FCLx 位写 1 不得清当前 RX 缓冲（反事实非恒真来源）。
 *   - 按 FSEL 选择对应 FEx 使能门控；为 0 时禁用当前 RX FIFO 并清挂起中断。
 */
#define D300_UART_FCR1_FSEL  0x01u
#define D300_UART_FCR1_FTIE  0x02u
#define D300_UART_FCR1_FDRQ  0x04u
#define D300_UART_FCR1_FRIIE 0x08u
#define D300_UART_FCR1_FLSTE 0x10u

#define D300_UART_FCR0_FE1   0x01u
#define D300_UART_FCR0_FE2   0x02u
#define D300_UART_FCR0_FCL1  0x04u
#define D300_UART_FCR0_FCL2  0x08u
#define D300_UART_FCR0_FSET  0x10u
#define D300_UART_FCR0_FLD   0x20u
#define D300_UART_FCR0_FLST  0x40u

int  d300_uart_fcr_rx_fifo(uint8_t fcr1);
uint8_t d300_uart_fcr_rx_fe_mask(uint8_t fcr1);
uint8_t d300_uart_fcr_rx_clr_mask(uint8_t fcr1);
bool d300_uart_fcr_rx_enabled(uint8_t fcr0, uint8_t fcr1);
bool d300_uart_fcr_rx_clear_on_write(uint8_t fcr0, uint8_t fcr1);
bool d300_uart_fcr_fifo_clear(uint8_t fcr0, int fifo);
void d300_uart_fcr_selftest(void);

#endif
