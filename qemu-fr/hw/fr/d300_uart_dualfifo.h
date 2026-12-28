/*
 * FR80 MB91610 Ch.24 UART Dual-FIFO Independent Physical Buffers (FIFO1 / FIFO2)
 *
 * Primary spec: Cypress/Infineon MB91610 Series Hardware Manual
 * (CM71-10148 / 002-04478 Rev.*A) Ch.24 §24.4.7 (FCR1:FSEL),
 * §24.4.8 (FCR0:FE1/FE2/FCL1/FCL2).
 *
 * Default-off model gated by D300_A_UART_DUALFIFO=1.
 * When disabled, D300AUart uses the legacy single rx_buf[] unchanged.
 */

#ifndef D300_UART_DUALFIFO_H
#define D300_UART_DUALFIFO_H

#include <stdbool.h>
#include <stdint.h>

#define D300_UART_DUALFIFO_CAP 64

typedef struct D300UartDfRing {
    uint8_t buf[D300_UART_DUALFIFO_CAP];
    int head;
    int tail;
    int count;
} D300UartDfRing;

typedef struct D300UartDualFifo {
    D300UartDfRing fifo[2]; /* index 0 = FIFO1, index 1 = FIFO2 */
} D300UartDualFifo;

void d300_uart_df_reset_all(D300UartDualFifo *df);
void d300_uart_df_clear(D300UartDualFifo *df, int fifo_id);
int d300_uart_df_rx_id(uint8_t fcr1);
int d300_uart_df_tx_id(uint8_t fcr1);
int d300_uart_df_count(const D300UartDualFifo *df, int fifo_id);
bool d300_uart_df_push(D300UartDualFifo *df, int fifo_id, uint8_t byte);
bool d300_uart_df_pop(D300UartDualFifo *df, int fifo_id, uint8_t *out);
uint8_t d300_uart_df_apply_fcr0(D300UartDualFifo *df, uint8_t fcr0,
                                uint8_t fcr1);
int d300_uart_df_selftest(void);

#endif /* D300_UART_DUALFIFO_H */
