#ifndef D300_UART_FRII_H
#define D300_UART_FRII_H

#include "qemu/osdep.h"
#include "d300_uart_fcr.h"

/*
 * Round 82：FR80 MB91610 UART FCR1:FRIIE 8 时钟接收空闲检测模型，
 * 默认关 D300_A_UART_FRIIE=1。位定义与时序取自 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.7「FIFO Control Register 1 (FCR1)」、
 * §24.14.2 / §24.21.11「Occurrence of Interrupts when Reception FIFO is
 * Used and Flag Set Timing」与 Table 24-47。
 *
 * 一手规格要点：
 *   - FCR1(+0x0e) FRIIE(bit3,0x08)：接收 FIFO 空闲检测使能位。
 *   - 相等匹配（Round 71 口径）：FIFO 内有效数据数 == FBYTE_RX 设定数
 *     → SSR:RDRF=1；若 SCR:RIE=1 产生接收中断。
 *   - FRIIE 空闲触发：FRIIE=1 且 FIFO 内数据数未达 FBYTE_RX 设定数
 *     （rx_cnt < target），若接收空闲持续 >= 8 个波特率时钟，
 *     则 SSR:RDRF=1（若 SCR:RIE=1 产生接收中断）。
 *   - 若 8 时钟仍在计数期间读 RDR，计数器清 0 并重新开始计 8 时钟。
 *   - 接收 FIFO 禁能时计数器清 0；FIFO 仍含数据、重新使能后重启计数。
 *   - RDRF 在 RDR 被读到 FIFO 空时清除（Round 77 口径）。
 *
 * 字节视图沿用固件实测：FCR1=+0x0e、FCR0=+0x0f、
 * FBYTE2(+0x0c)/FBYTE1(+0x0d) 由 FCR1:FSEL 选择当前 RX FIFO。
 */
#define D300_UART_FRII_IDLE_CLKS 8

bool d300_uart_frii_enabled(uint8_t fcr1);
bool d300_uart_frii_match_rdrf(int rx_cnt, int target);
bool d300_uart_frii_idle_rdrf(uint8_t fcr1, int rx_cnt, int target,
                              int idle_clocks);
bool d300_uart_frii_rdrf(uint8_t fcr1, int rx_cnt, int target,
                         int idle_clocks);
int  d300_uart_frii_cnt_on_rdr(uint8_t fcr1, int idle_clocks);
int  d300_uart_frii_cnt_on_disable(uint8_t fcr0, uint8_t fcr1,
                                   int idle_clocks);
bool d300_uart_frii_rx_irq(uint8_t fcr1, int rx_cnt, int target,
                           int idle_clocks, bool rie);
void d300_uart_frii_selftest(void);

#endif
