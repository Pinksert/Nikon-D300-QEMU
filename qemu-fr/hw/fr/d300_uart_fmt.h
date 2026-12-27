#ifndef D300_UART_FMT_H
#define D300_UART_FMT_H

#include "qemu/osdep.h"

/*
 * Round 79：FR80 MB91610 UART 帧格式（ESCR/SMR）解码模型，
 * 默认关 D300_A_UART_FRAME_FMT=1。位定义取自 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2 Table 24-6（SMR）、§24.4.4 Table 24-8（ESCR）、
 * §24.6「Data signaling / Parity」Fig.24-20/Fig.24-21 与 AN99218 §2.2。
 *
 * ESCR（高字节视图 +1，bit7..0）：
 *   bit6 ESBL（扩展停止位长度）、bit5 INV（反相 NRZ）、
 *   bit4 PEN（校验使能，仅 mode 0）、bit3 P（0=偶校验/1=奇校验）、
 *   bit2..0 L2L1L0（数据长度 000=8 / 001=5 / 010=6 / 011=7 / 100=9）。
 * SMR（+3，bit7..0）：
 *   bit7..5 MD2MD1MD0（000=mode0 异步普通、001=mode1 异步多机、
 *   010=mode2 时钟同步、100=mode4 I²C）、bit4 SBL（停止位长度选择）、
 *   bit3 保留恒 0、bit2 BDS（0=LSB first / 1=MSB first）、
 *   bit1 SCKE、bit0 SOE。
 * 停止位数 = 1 + SBL + 2*ESBL（Table 24-8：1..4 位）。
 */
#define D300_UART_ESCR_ESBL 0x40u
#define D300_UART_ESCR_INV  0x20u
#define D300_UART_ESCR_PEN  0x10u
#define D300_UART_ESCR_P    0x08u
#define D300_UART_ESCR_LMASK 0x07u

#define D300_UART_SMR_MD_MASK 0xE0u
#define D300_UART_SMR_SBL     0x10u
#define D300_UART_SMR_BDS     0x04u

int d300_uart_fmt_data_bits(uint8_t escr);
int d300_uart_fmt_stop_bits(uint8_t smr, uint8_t escr);
bool d300_uart_fmt_parity_en(uint8_t smr, uint8_t escr);
bool d300_uart_fmt_parity_odd(uint8_t escr);
int d300_uart_fmt_frame_bits(uint8_t smr, uint8_t escr);
uint8_t d300_uart_fmt_parity_bit(uint16_t data, int data_bits, bool odd);
void d300_uart_fmt_selftest(void);

#endif
