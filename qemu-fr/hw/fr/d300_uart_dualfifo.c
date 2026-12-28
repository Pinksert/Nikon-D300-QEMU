/*
 * FR80 MB91610 Ch.24 UART Dual-FIFO Independent Physical Buffers (FIFO1 / FIFO2)
 *
 * FCR1(+0x0e):FSEL (bit0):
 *   FSEL=0 -> TX = FIFO1 (id 1), RX = FIFO2 (id 2)
 *   FSEL=1 -> TX = FIFO2 (id 2), RX = FIFO1 (id 1)
 *
 * FCR0(+0x0f):
 *   FE1 (bit0) / FE2 (bit1): enable FIFO1 / FIFO2 (0 disables and clears)
 *   FCL1 (bit2) / FCL2 (bit3): clear FIFO1 / FIFO2 independently
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "d300_uart_dualfifo.h"

static inline bool d300_uart_df_valid_id(int fifo_id)
{
    return fifo_id == 1 || fifo_id == 2;
}

void d300_uart_df_reset_all(D300UartDualFifo *df)
{
    if (!df) {
        return;
    }
    memset(df, 0, sizeof(*df));
}

void d300_uart_df_clear(D300UartDualFifo *df, int fifo_id)
{
    if (!df || !d300_uart_df_valid_id(fifo_id)) {
        return;
    }
    memset(&df->fifo[fifo_id - 1], 0, sizeof(df->fifo[0]));
}

int d300_uart_df_rx_id(uint8_t fcr1)
{
    return (fcr1 & 0x01u) ? 1 : 2;
}

int d300_uart_df_tx_id(uint8_t fcr1)
{
    return (fcr1 & 0x01u) ? 2 : 1;
}

int d300_uart_df_count(const D300UartDualFifo *df, int fifo_id)
{
    if (!df || !d300_uart_df_valid_id(fifo_id)) {
        return 0;
    }
    return df->fifo[fifo_id - 1].count;
}

bool d300_uart_df_push(D300UartDualFifo *df, int fifo_id, uint8_t byte)
{
    D300UartDfRing *r;

    if (!df || !d300_uart_df_valid_id(fifo_id)) {
        return false;
    }
    r = &df->fifo[fifo_id - 1];
    if (r->count >= D300_UART_DUALFIFO_CAP) {
        return false;
    }
    r->buf[r->tail] = byte;
    r->tail = (r->tail + 1) % D300_UART_DUALFIFO_CAP;
    r->count++;
    return true;
}

bool d300_uart_df_pop(D300UartDualFifo *df, int fifo_id, uint8_t *out)
{
    D300UartDfRing *r;

    if (!df || !d300_uart_df_valid_id(fifo_id)) {
        return false;
    }
    r = &df->fifo[fifo_id - 1];
    if (r->count <= 0) {
        return false;
    }
    if (out) {
        *out = r->buf[r->head];
    }
    r->head = (r->head + 1) % D300_UART_DUALFIFO_CAP;
    r->count--;
    return true;
}

/*
 * Apply FCR0 enable/clear bits independently to FIFO1 and FIFO2.
 * Returns bitmask: bit0 (0x01) = FIFO1 cleared, bit1 (0x02) = FIFO2 cleared.
 * (fcr1 is accepted for signature symmetry and future TX/RX policy gating.)
 */
uint8_t d300_uart_df_apply_fcr0(D300UartDualFifo *df, uint8_t fcr0,
                                uint8_t fcr1)
{
    uint8_t cleared = 0;

    (void)fcr1;
    if (!df) {
        return 0;
    }
    if (((fcr0 & 0x01u) == 0) || (fcr0 & 0x04u)) {
        d300_uart_df_clear(df, 1);
        cleared |= 0x01u;
    }
    if (((fcr0 & 0x02u) == 0) || (fcr0 & 0x08u)) {
        d300_uart_df_clear(df, 2);
        cleared |= 0x02u;
    }
    return cleared;
}

int d300_uart_df_selftest(void)
{
    D300UartDualFifo df;
    uint8_t out = 0;
    uint8_t clr = 0;
    int fails = 0;
    int i;

    d300_uart_df_reset_all(&df);

    /* 1. FSEL routing (FR80 Table 24-9) */
    if (d300_uart_df_rx_id(0x00) != 2 || d300_uart_df_tx_id(0x00) != 1 ||
        d300_uart_df_rx_id(0x01) != 1 || d300_uart_df_tx_id(0x01) != 2) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST FSEL routing FAIL\n");
    }

    /* 2. Push into FIFO2 (FSEL=0) must not touch FIFO1 */
    if (!d300_uart_df_push(&df, d300_uart_df_rx_id(0x00), 0xA1) ||
        !d300_uart_df_push(&df, d300_uart_df_rx_id(0x00), 0xB2) ||
        d300_uart_df_count(&df, 1) != 0 ||
        d300_uart_df_count(&df, 2) != 2) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST isolate F2 FAIL\n");
    }

    /* 3. Switch to FSEL=1 (FIFO1), preserve FIFO2 unread bytes */
    if (!d300_uart_df_push(&df, d300_uart_df_rx_id(0x01), 0x55) ||
        d300_uart_df_count(&df, 1) != 1 ||
        d300_uart_df_count(&df, 2) != 2) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST isolate F1 FAIL\n");
    }

    /* 4. FCL1 clears FIFO1 only (FE1=1, FE2=1, FCL1=1) */
    clr = d300_uart_df_apply_fcr0(&df, 0x07, 0x01);
    if (clr != 0x01u || d300_uart_df_count(&df, 1) != 0 ||
        d300_uart_df_count(&df, 2) != 2) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST FCL1 only FAIL\n");
    }

    /* 5. FIFO2 bytes still pop in exact order after FCL1 */
    if (!d300_uart_df_pop(&df, 2, &out) || out != 0xA1 ||
        !d300_uart_df_pop(&df, 2, &out) || out != 0xB2 ||
        d300_uart_df_pop(&df, 2, &out)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST F2 order FAIL\n");
    }

    /* 6. FCL2 clears FIFO2 only (FE1=1, FE2=1, FCL2=1) */
    (void)d300_uart_df_push(&df, 1, 0x11);
    (void)d300_uart_df_push(&df, 2, 0x22);
    clr = d300_uart_df_apply_fcr0(&df, 0x0B, 0x00);
    if (clr != 0x02u || d300_uart_df_count(&df, 1) != 1 ||
        d300_uart_df_count(&df, 2) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST FCL2 only FAIL\n");
    }

    /* 7. FE1=0 disables/clears FIFO1 only (FE1=0, FE2=1) */
    (void)d300_uart_df_push(&df, 2, 0x33);
    clr = d300_uart_df_apply_fcr0(&df, 0x02, 0x01);
    if (clr != 0x01u || d300_uart_df_count(&df, 1) != 0 ||
        d300_uart_df_count(&df, 2) != 1) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST FE1=0 only FAIL\n");
    }

    /* 8. Full capacity + overflow + wrap-around order on FIFO1 */
    d300_uart_df_reset_all(&df);
    for (i = 0; i < D300_UART_DUALFIFO_CAP; i++) {
        if (!d300_uart_df_push(&df, 1, (uint8_t)i)) {
            fails++;
            break;
        }
    }
    if (d300_uart_df_push(&df, 1, 0xFF) ||
        d300_uart_df_count(&df, 1) != D300_UART_DUALFIFO_CAP ||
        d300_uart_df_count(&df, 2) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST overflow FAIL\n");
    }
    for (i = 0; i < 16; i++) {
        if (!d300_uart_df_pop(&df, 1, &out) || out != (uint8_t)i) {
            fails++;
            break;
        }
    }
    for (i = 0; i < 16; i++) {
        if (!d300_uart_df_push(&df, 1, (uint8_t)(0x80 + i))) {
            fails++;
            break;
        }
    }
    if (d300_uart_df_count(&df, 1) != D300_UART_DUALFIFO_CAP) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST wrap count FAIL\n");
    }
    for (i = 16; i < D300_UART_DUALFIFO_CAP; i++) {
        if (!d300_uart_df_pop(&df, 1, &out) || out != (uint8_t)i) {
            fails++;
            break;
        }
    }
    for (i = 0; i < 16; i++) {
        if (!d300_uart_df_pop(&df, 1, &out) || out != (uint8_t)(0x80 + i)) {
            fails++;
            break;
        }
    }
    if (d300_uart_df_count(&df, 1) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST wrap empty FAIL\n");
    }

    /* 9. Invalid FIFO id safety */
    if (d300_uart_df_push(&df, 0, 0x99) || d300_uart_df_pop(&df, 3, &out) ||
        d300_uart_df_count(&df, 0) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST invalid id FAIL\n");
    }

    qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST %s (fails=%d)\n",
                  fails == 0 ? "PASS" : "FAIL", fails);
    return fails;
}
