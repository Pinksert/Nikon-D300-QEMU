/*
 * FR80 MB91610 Ch.24 UART Dual-FIFO Independent Physical Buffers (FIFO1 / FIFO2)
 *
 * Primary spec: Cypress/Infineon MB91610 Series Hardware Manual
 * (CM71-10148 / 002-04478 Rev.*A) Ch.24 §24.4.7 (FCR1:FSEL/FDRQ/FTIE),
 * §24.4.8 (FCR0:FE1/FE2/FCL1/FCL2), §24.5 Table 24-12 (TX FIFO interrupt).
 *
 * Default-off model gated by D300_A_UART_DUALFIFO=1.
 * When disabled, D300AUart uses the legacy single rx_buf[] unchanged.
 */

#ifndef D300_UART_DUALFIFO_H
#define D300_UART_DUALFIFO_H

#include <stdbool.h>
#include <stdint.h>

#define D300_UART_DUALFIFO_CAP 64

/* Byte-view FCR0(+0x0f) / FCR1(+0x0e) bit masks (Round 80/83 layout). */
#define D300_UART_DF_FCR0_FE1  0x01u
#define D300_UART_DF_FCR0_FE2  0x02u
#define D300_UART_DF_FCR0_FCL1 0x04u
#define D300_UART_DF_FCR0_FCL2 0x08u
#define D300_UART_DF_FCR1_FSEL 0x01u
#define D300_UART_DF_FCR1_FTIE 0x02u
#define D300_UART_DF_FCR1_FDRQ 0x04u

typedef struct D300UartDfRing {
    uint8_t buf[D300_UART_DUALFIFO_CAP];
    int head;
    int tail;
    int count;
} D300UartDfRing;

typedef struct D300UartDualFifo {
    D300UartDfRing fifo[2]; /* index 0 = FIFO1, index 1 = FIFO2 */
} D300UartDualFifo;

/* Round 95：TX 侧独立发送调度策略视图（FCR0/FCR1 联合推导）。 */
typedef struct D300UartDfTxPolicy {
    int tx_id;       /* FSEL 选中的 TX FIFO（1 或 2） */
    int rx_id;       /* FSEL 选中的 RX FIFO（1 或 2） */
    bool tx_fe_on;   /* 选中 TX FIFO 对应 FEx=1 */
    bool tx_fdrq;    /* 选中 TX FIFO 已使能且非空 → 数据请求 */
    bool tx_irq;     /* FTIE && FDRQ（Table 24-12 发送 FIFO 中断） */
} D300UartDfTxPolicy;

void d300_uart_df_reset_all(D300UartDualFifo *df);
void d300_uart_df_clear(D300UartDualFifo *df, int fifo_id);
int d300_uart_df_rx_id(uint8_t fcr1);
int d300_uart_df_tx_id(uint8_t fcr1);
int d300_uart_df_count(const D300UartDualFifo *df, int fifo_id);
bool d300_uart_df_push(D300UartDualFifo *df, int fifo_id, uint8_t byte);
bool d300_uart_df_pop(D300UartDualFifo *df, int fifo_id, uint8_t *out);
uint8_t d300_uart_df_apply_fcr0(D300UartDualFifo *df, uint8_t fcr0,
                                uint8_t fcr1);

/* Round 95：TX 侧独立 FIFO 发送调度纯函数（默认关，零回归）。 */
bool d300_uart_df_tx_push(D300UartDualFifo *df, uint8_t fcr0, uint8_t fcr1,
                          uint8_t byte);
bool d300_uart_df_tx_pop(D300UartDualFifo *df, uint8_t fcr1, uint8_t *out);
bool d300_uart_df_tx_fdrq(const D300UartDualFifo *df, uint8_t fcr0,
                          uint8_t fcr1);
bool d300_uart_df_tx_irq(const D300UartDualFifo *df, uint8_t fcr0,
                         uint8_t fcr1);
bool d300_uart_df_tx_cleared_on_fcr0(uint8_t fcr0, uint8_t fcr1);
void d300_uart_df_tx_policy(const D300UartDualFifo *df, uint8_t fcr0,
                            uint8_t fcr1, D300UartDfTxPolicy *pol);
int d300_uart_df_selftest(void);

#endif /* D300_UART_DUALFIFO_H */
