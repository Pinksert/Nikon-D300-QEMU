#ifndef D300_UART_TXFIFO_BIND_H
#define D300_UART_TXFIFO_BIND_H

#include <stdbool.h>
#include <stdint.h>

#include "d300_uart_dualfifo.h"

/*
 * Round 212: FR80 MB91610 UART TX FIFO byte-to-shift-register level binding.
 *
 * Primary spec: Cypress/Infineon MB91610 Series Hardware Manual
 * (CM71-10148 / 002-04478 Rev.*A):
 *   - Ch.24 §24.4.7 FCR1:FSEL / §24.4.8 FCR0:FE1/FE2/FCL1/FCL2 / Table 24-9
 *     (TX FIFO selection and independent physical buffers);
 *   - Ch.24 §24.5.3 Fig.24-16/24-17 (byte transmitted as start + data +
 *     optional parity + 1..4 stop levels);
 *   - Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21
 *     (SMR:MD/BDS, ESCR:INV/L/PEN/P/ESBL and NRZ / inverted NRZ).
 *
 * Diagnostic default-off model gated by D300_A_UART_TXFIFO_BIND=1 (requires
 * D300_A_UART_DUALFIFO=1 on UART1). It binds each FSEL-selected TX FIFO pop
 * to the exact shift-register level sequence and virtual-clock schedule
 * (bit_ns/frame_ns/start_ns/end_ns). When disabled, the existing TX FIFO
 * pop and all other UART paths are unchanged byte-for-byte.
 */

#define D300_UART_TXB_MAX_BITS 16
#define D300_UART_TXB_LEVEL_CAP 48

typedef struct D300UartTxbPlan {
    bool valid;
    int fifo_id;       /* selected TX FIFO id: 1 or 2 */
    uint8_t data;      /* byte popped from TX FIFO and bound to shifter */
    int nbits;         /* frame bits 7..15 */
    int64_t bit_ns;    /* per-bit duration */
    int64_t frame_ns;  /* nbits * bit_ns */
    int64_t start_ns;  /* virtual-clock start of shift frame */
    int64_t end_ns;    /* virtual-clock end of shift frame */
    int queue_before;  /* TX FIFO depth before pop */
    int queue_after;   /* TX FIFO depth after pop */
    char levels[D300_UART_TXB_LEVEL_CAP];
    uint8_t level_bits[D300_UART_TXB_MAX_BITS];
} D300UartTxbPlan;

/* Build a frame binding for one byte without touching any FIFO. Returns true
 * when the frame format and bit_ns are valid; on false out->valid is false. */
bool d300_uart_txb_plan_frame(uint8_t smr, uint8_t escr, uint16_t data,
                              int64_t bit_ns, int fifo_id,
                              int queue_before, int queue_after,
                              int64_t start_ns, D300UartTxbPlan *out);

/* Pop one byte from the FSEL-selected TX FIFO and bind it to its shift-
 * register level frame. Returns:
 *   0: selected TX FIFO empty (no pop, out->valid=false);
 *   1: byte popped but timing/frame invalid (out->valid=false);
 *   2: byte popped and full shift-frame plan valid (out->valid=true). */
int d300_uart_txb_shift_plan(D300UartDualFifo *df, uint8_t fcr1,
                             uint8_t smr, uint8_t escr, int64_t bit_ns,
                             int64_t start_ns, D300UartTxbPlan *out);

/* Device-level one-shot selftest: 8 frame-level vectors, invalid bit_ns
 * counterfactual, TX FIFO order and FSEL routing vectors. */
void d300_uart_txb_selftest(void);

#endif /* D300_UART_TXFIFO_BIND_H */
