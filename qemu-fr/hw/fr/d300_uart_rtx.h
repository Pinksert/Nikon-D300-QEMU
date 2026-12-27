#ifndef D300_UART_RTX_H
#define D300_UART_RTX_H

#include "qemu/osdep.h"

/*
 * Round 83：FR80 MB91610 UART FCR0:FSET/FLD/FLST 与
 * FCR1:FLSTE/FDRQ/FTIE/FSEL 发送 FIFO 指针保存/重载/重传丢失纯函数模型，
 * 默认关 D300_A_UART_RTX=1。位定义取自 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.7「FIFO Control Register 1 (FCR1)」Table 24-9、
 * §24.4.8「FIFO Control Register 0 (FCR0)」Table 24-23 /
 * §24.21.10 Table 24-46，并按 D300 固件字节视图核对（沿用 Round 80 位表）。
 *
 * FCR1（+0x0e，字节视图 bit4..0）：
 *   bit4 FLSTE(0x10)、bit3 FRIIE(0x08)、bit2 FDRQ(0x04)、
 *   bit1 FTIE(0x02)、bit0 FSEL(0x01)。
 *   FSEL=0 -> TX=FIFO1 / RX=FIFO2；FSEL=1 -> TX=FIFO2 / RX=FIFO1
 *   （Table 24-9：发送与接收 FIFO 编号相反）。
 * FCR0（+0x0f，字节视图 bit6..0）：
 *   bit6 FLST(0x40)、bit5 FLD(0x20)、bit4 FSET(0x10)、
 *   bit3 FCL2(0x08)、bit2 FCL1(0x04)、bit1 FE2(0x02)、bit0 FE1(0x01)。
 *
 * 关键语义（Table 24-9 / Table 24-23 / Table 24-46）：
 *   - FSET=1 保存发送 FIFO 当前读指针；写 0 无效果。
 *   - FLSTE=1 且发送 FIFO 写指针 == FSET 保存的读指针时写 FIFO → FLST=1
 *     （重传数据丢失，覆盖 FSET 保存点使其不可再用于 FLD 重传）。
 *   - FLD=1 把 FSET 保存的读指针重载到发送 FIFO 以重发（须 FLST=0 且
 *     FIFO 禁能/发送未进行，重载完成该位清 0）。
 *   - FLST 复位：写 1 到 FCR0:FLST 位，或复位（FCLx=1）对应发送 FIFO；
 *     仅复位的 FIFO 对应 FLST 清 0，另一 FIFO 的 FCLx 不清。
 *   - FDRQ(bit2) 为发送 FIFO 数据请求位，发送 FIFO 中断 = FTIE && FDRQ。
 */
#include "d300_uart_fcr.h"

int     d300_uart_rtx_tx_fifo(uint8_t fcr1);
uint8_t d300_uart_rtx_tx_fe_mask(uint8_t fcr1);
bool    d300_uart_rtx_tx_fe_on(uint8_t fcr0, uint8_t fcr1);
bool    d300_uart_rtx_flste_enabled(uint8_t fcr1);
bool    d300_uart_rtx_fdrq(uint8_t fcr1);
bool    d300_uart_rtx_tx_irq(uint8_t fcr1);
int     d300_uart_rtx_fset_save(uint8_t fcr0, int saved_rp, int rp);
bool    d300_uart_rtx_flst_on_tdr(uint8_t fcr1, bool saved_valid,
                                  int wp, int saved_rp);
bool    d300_uart_rtx_flst_clr(uint8_t fcr0, bool flst);
bool    d300_uart_rtx_flst_clr_on_fcl(uint8_t fcr0, uint8_t fcr1, bool flst);
int     d300_uart_rtx_fld_reload(uint8_t fcr0, bool flst, bool tx_fe_on,
                                 bool saved_valid, int saved_rp, int rp);
void    d300_uart_rtx_selftest(void);

#endif
