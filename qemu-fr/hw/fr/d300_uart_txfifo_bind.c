/*
 * d300_uart_txfifo_bind.c — Round 212: FR80 MB91610 UART TX FIFO
 * byte-to-shift-register level binding (default off).
 *
 * Primary spec: Cypress/Infineon MB91610 Series Hardware Manual
 * (CM71-10148 / 002-04478 Rev.*A) Ch.24 §24.4.7 FCR1:FSEL / §24.4.8 FCR0 /
 * §24.5.3 Fig.24-16/24-17 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 /
 * §24.6 Fig.24-21.
 *
 * Default-off diagnostic model (D300_A_UART_TXFIFO_BIND=1, requires
 * D300_A_UART_DUALFIFO=1 on UART1): each FSEL-selected TX FIFO pop is bound
 * to the exact Round 84 NRZ/inverted-NRZ level sequence and the virtual-clock
 * bit/frame schedule. It does not alter the FIFO pop result, IRQ, RAM or byte
 * stream; when disabled none of these helpers are called.
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_txfifo_bind.h"
#include "d300_uart_wave.h"

bool d300_uart_txb_plan_frame(uint8_t smr, uint8_t escr, uint16_t data,
                              int64_t bit_ns, int fifo_id,
                              int queue_before, int queue_after,
                              int64_t start_ns, D300UartTxbPlan *out)
{
    int len;
    int pos;

    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->fifo_id = fifo_id;
    out->data = (uint8_t)data;
    out->bit_ns = bit_ns;
    out->start_ns = start_ns;
    out->queue_before = queue_before;
    out->queue_after = queue_after;
    if (bit_ns <= 0) {
        return false;
    }
    len = d300_uart_wave_len(smr, escr);
    if (len < 7 || len > D300_UART_TXB_MAX_BITS) {
        return false;
    }
    for (pos = 0; pos < len; pos++) {
        out->level_bits[pos] = d300_uart_wave_bit(smr, escr, data, pos);
    }
    d300_uart_wave_render(smr, escr, data, out->levels,
                          sizeof(out->levels));
    out->nbits = len;
    out->frame_ns = (int64_t)len * bit_ns;
    out->end_ns = start_ns + out->frame_ns;
    out->valid = true;
    return true;
}

int d300_uart_txb_shift_plan(D300UartDualFifo *df, uint8_t fcr1,
                             uint8_t smr, uint8_t escr, int64_t bit_ns,
                             int64_t start_ns, D300UartTxbPlan *out)
{
    int fifo_id;
    int q_before;
    int q_after;
    uint8_t byte = 0;
    bool popped;
    bool ok;

    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    fifo_id = d300_uart_df_tx_id(fcr1);
    out->fifo_id = fifo_id;
    if (df == NULL) {
        return 0;
    }
    q_before = d300_uart_df_count(df, fifo_id);
    popped = d300_uart_df_tx_pop(df, fcr1, &byte);
    if (!popped) {
        return 0;
    }
    q_after = d300_uart_df_count(df, fifo_id);
    ok = d300_uart_txb_plan_frame(smr, escr, byte, bit_ns, fifo_id,
                                  q_before, q_after, start_ns, out);
    if (!ok) {
        /* Preserve popped-byte metadata even when timing/frame is invalid. */
        out->fifo_id = fifo_id;
        out->data = byte;
        out->bit_ns = bit_ns;
        out->start_ns = start_ns;
        out->queue_before = q_before;
        out->queue_after = q_after;
        return 1;
    }
    return 2;
}

typedef struct TxbVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint16_t data;
    int64_t bit_ns;
    const char *expect;
    int expect_bits;
    int64_t expect_frame_ns;
} TxbVec;

static const TxbVec txb_selftest_vec[] = {
    { "8n1_0x55_1m",       0x00u, 0x00u, 0x0055u, 1000,
      "0 1 0 1 0 1 0 1 0 1", 10, 10000 },
    { "8n1_0xa3_1m",       0x00u, 0x00u, 0x00A3u, 1000,
      "0 1 1 0 0 0 1 0 1 1", 10, 10000 },
    { "8e2_0xff_1m",       0x10u, 0x10u, 0x00FFu, 1000,
      "0 1 1 1 1 1 1 1 1 0 1 1", 12, 12000 },
    { "8n1_0x55_inv_500ns", 0x00u, 0x20u, 0x0055u, 500,
      "1 0 1 0 1 0 1 0 1 0", 10, 5000 },
    { "7o1_0x55_1m",       0x00u, 0x1Bu, 0x0055u, 1000,
      "0 1 0 1 0 1 0 1 1 1", 10, 10000 },
    { "m2_9bit_msb_2stop", 0x54u, 0x04u, 0x01FFu, 1000,
      "0 1 1 1 1 1 1 1 1 1 1 1", 12, 12000 },
    { "5n1_0x1a_1m",       0x00u, 0x01u, 0x001Au, 1000,
      "0 0 1 0 1 1 1", 7, 7000 },
    { "8o1_0x00_inv_1m",   0x00u, 0x38u, 0x0000u, 1000,
      "1 1 1 1 1 1 1 1 1 0 0", 11, 11000 },
};

void d300_uart_txb_selftest(void)
{
    size_t i;
    D300UartTxbPlan p;
    D300UartTxbPlan p1;
    D300UartTxbPlan p2;
    D300UartDualFifo df;
    bool ok;
    bool ok2;
    int rc;

    for (i = 0; i < ARRAY_SIZE(txb_selftest_vec); i++) {
        const TxbVec *v = &txb_selftest_vec[i];

        ok = d300_uart_txb_plan_frame(v->smr, v->escr, v->data, v->bit_ns,
                                      1, 1, 0, 250000, &p);
        ok = ok && p.valid && p.fifo_id == 1 && p.data == (uint8_t)v->data
             && p.nbits == v->expect_bits
             && p.bit_ns == v->bit_ns
             && p.frame_ns == v->expect_frame_ns
             && p.start_ns == 250000
             && p.end_ns == 250000 + v->expect_frame_ns
             && strcmp(p.levels, v->expect) == 0;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-TXFIFO-BIND-TEST: tag=%s smr=0x%02x "
                      "escr=0x%02x data=0x%03x bit_ns=%lld nbits=%d "
                      "exp_nbits=%d frame_ns=%lld exp_frame_ns=%lld "
                      "levels=[%s] expect=[%s] %s\n",
                      v->tag, v->smr, v->escr, (unsigned)v->data,
                      (long long)v->bit_ns, p.nbits, v->expect_bits,
                      (long long)p.frame_ns, (long long)v->expect_frame_ns,
                      p.levels, v->expect, ok ? "PASS" : "FAIL");
    }

    /* Counterfactual: bit_ns=0 must reject binding rather than claim valid. */
    ok = d300_uart_txb_plan_frame(0x00u, 0x00u, 0x0055u, 0, 1, 1, 0,
                                  1000, &p);
    ok2 = !ok && !p.valid;
    qemu_log_mask(LOG_UNIMP,
                  "FR-UART-TXFIFO-BIND-TEST: tag=invalid_bit_ns bit_ns=0 "
                  "rc=%d valid=%d %s\n",
                  ok ? 1 : 0, p.valid ? 1 : 0, ok2 ? "PASS" : "FAIL");

    /* TX FIFO order: two enqueued bytes pop 0x55 then 0xA3 with depth 2->1->0. */
    d300_uart_df_reset_all(&df);
    ok = d300_uart_df_tx_push(&df, 0x03u, 0x00u, 0x55u)
         && d300_uart_df_tx_push(&df, 0x03u, 0x00u, 0xA3u);
    rc = d300_uart_txb_shift_plan(&df, 0x00u, 0x00u, 0x00u, 1000,
                                  100000, &p1);
    ok2 = rc == 2 && p1.valid && p1.data == 0x55u && p1.fifo_id == 1
          && p1.queue_before == 2 && p1.queue_after == 1
          && p1.start_ns == 100000 && p1.end_ns == 110000
          && strcmp(p1.levels, "0 1 0 1 0 1 0 1 0 1") == 0;
    rc = d300_uart_txb_shift_plan(&df, 0x00u, 0x00u, 0x00u, 1000,
                                  110000, &p2);
    ok2 = ok2 && rc == 2 && p2.valid && p2.data == 0xA3u
          && p2.queue_before == 1 && p2.queue_after == 0
          && p2.start_ns == 110000 && p2.end_ns == 120000
          && strcmp(p2.levels, "0 1 1 0 0 0 1 0 1 1") == 0
          && d300_uart_txb_shift_plan(&df, 0x00u, 0x00u, 0x00u, 1000,
                                      120000, &p) == 0;
    qemu_log_mask(LOG_UNIMP,
                  "FR-UART-TXFIFO-BIND-TEST: tag=queue_order "
                  "first=0x%02x second=0x%02x q0=%d q1=%d q2=%d %s\n",
                  (unsigned)p1.data, (unsigned)p2.data,
                  p1.queue_before, p1.queue_after, p2.queue_after,
                  (ok && ok2) ? "PASS" : "FAIL");

    /* FSEL routing: FIFO1 vs FIFO2 preserve independent bytes and levels. */
    d300_uart_df_reset_all(&df);
    ok = d300_uart_df_tx_push(&df, 0x03u, 0x00u, 0x11u)
         && d300_uart_df_tx_push(&df, 0x03u, 0x01u, 0x22u);
    rc = d300_uart_txb_shift_plan(&df, 0x01u, 0x00u, 0x00u, 1000, 0, &p1);
    ok2 = rc == 2 && p1.data == 0x22u && p1.fifo_id == 2;
    rc = d300_uart_txb_shift_plan(&df, 0x00u, 0x00u, 0x00u, 1000, 0, &p2);
    ok2 = ok2 && rc == 2 && p2.data == 0x11u && p2.fifo_id == 1;
    qemu_log_mask(LOG_UNIMP,
                  "FR-UART-TXFIFO-BIND-TEST: tag=fsel_route "
                  "fsel1=0x%02x(fifo%d) fsel0=0x%02x(fifo%d) %s\n",
                  (unsigned)p1.data, p1.fifo_id,
                  (unsigned)p2.data, p2.fifo_id,
                  (ok && ok2) ? "PASS" : "FAIL");
}
