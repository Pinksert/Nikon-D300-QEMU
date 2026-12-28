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
 *
 * Round 95 — TX-side independent transmit scheduling (Table 24-9 / 24-12 / 24-46):
 *   TDR writes enqueue one byte into the FSEL-selected TX FIFO when its FE bit
 *   is enabled; shift-out drains one byte from that same FIFO. FDRQ reflects
 *   selected-TX-FIFO occupancy (enabled && count>0), and the TX FIFO interrupt
 *   condition is FTIE && FDRQ. Switching FSEL preserves unread bytes in the
 *   other physical FIFO (no cross-FIFO leakage).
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
 * (FCR1:FSEL-driven TX policy is resolved by the d300_uart_df_tx_* helpers
 * below; Round 95 closes the previously reserved fcr1 policy gate.)
 */
uint8_t d300_uart_df_apply_fcr0(D300UartDualFifo *df, uint8_t fcr0,
                                uint8_t fcr1)
{
    uint8_t cleared = 0;

    (void)fcr1;
    if (!df) {
        return 0;
    }
    if (((fcr0 & D300_UART_DF_FCR0_FE1) == 0) ||
        (fcr0 & D300_UART_DF_FCR0_FCL1)) {
        d300_uart_df_clear(df, 1);
        cleared |= 0x01u;
    }
    if (((fcr0 & D300_UART_DF_FCR0_FE2) == 0) ||
        (fcr0 & D300_UART_DF_FCR0_FCL2)) {
        d300_uart_df_clear(df, 2);
        cleared |= 0x02u;
    }
    return cleared;
}

/* 纯函数：当前 FSEL 选中的 TX FIFO 对应 FE 使能掩码（FSEL=0→FE1，1→FE2）。 */
static inline uint8_t d300_uart_df_tx_fe_mask(uint8_t fcr1)
{
    return (fcr1 & D300_UART_DF_FCR1_FSEL)
        ? D300_UART_DF_FCR0_FE2 : D300_UART_DF_FCR0_FE1;
}

/* 纯函数：当前 FSEL 选中的 TX FIFO 对应 FCL 清位掩码（FSEL=0→FCL1，1→FCL2）。 */
static inline uint8_t d300_uart_df_tx_fcl_mask(uint8_t fcr1)
{
    return (fcr1 & D300_UART_DF_FCR1_FSEL)
        ? D300_UART_DF_FCR0_FCL2 : D300_UART_DF_FCR0_FCL1;
}

/* 纯函数：写 TDR 时把一个字节入队到选中 TX FIFO，仅当该 FIFO 已使能且未满。 */
bool d300_uart_df_tx_push(D300UartDualFifo *df, uint8_t fcr0, uint8_t fcr1,
                          uint8_t byte)
{
    if (!df || (fcr0 & d300_uart_df_tx_fe_mask(fcr1)) == 0) {
        return false;
    }
    return d300_uart_df_push(df, d300_uart_df_tx_id(fcr1), byte);
}

/* 纯函数：移位输出开始时从选中 TX FIFO 弹出一个字节（不检查 FE，已入队字节
 * 仍可移出，与 FR80 FIFO 禁能清缓冲语义互补）。 */
bool d300_uart_df_tx_pop(D300UartDualFifo *df, uint8_t fcr1, uint8_t *out)
{
    if (!df) {
        return false;
    }
    return d300_uart_df_pop(df, d300_uart_df_tx_id(fcr1), out);
}

/* 纯函数：FDRQ = 选中 TX FIFO 使能且非空（Table 24-9 发送 FIFO 数据请求）。 */
bool d300_uart_df_tx_fdrq(const D300UartDualFifo *df, uint8_t fcr0,
                          uint8_t fcr1)
{
    if (!df || (fcr0 & d300_uart_df_tx_fe_mask(fcr1)) == 0) {
        return false;
    }
    return d300_uart_df_count(df, d300_uart_df_tx_id(fcr1)) > 0;
}

/* 纯函数：发送 FIFO 中断 = FTIE && FDRQ（Table 24-12）。 */
bool d300_uart_df_tx_irq(const D300UartDualFifo *df, uint8_t fcr0,
                         uint8_t fcr1)
{
    return (fcr1 & D300_UART_DF_FCR1_FTIE) != 0
        && d300_uart_df_tx_fdrq(df, fcr0, fcr1);
}

/* 纯函数：该次 FCR0 写是否清/禁用了当前选中 TX FIFO（需要 fcr0+fcr1 联合判定）。 */
bool d300_uart_df_tx_cleared_on_fcr0(uint8_t fcr0, uint8_t fcr1)
{
    return (fcr0 & d300_uart_df_tx_fe_mask(fcr1)) == 0
        || (fcr0 & d300_uart_df_tx_fcl_mask(fcr1)) != 0;
}

/* 纯函数：一次性汇总当前 TX/RX FIFO 路由、使能、FDRQ 与发送中断条件。 */
void d300_uart_df_tx_policy(const D300UartDualFifo *df, uint8_t fcr0,
                            uint8_t fcr1, D300UartDfTxPolicy *pol)
{
    if (!pol) {
        return;
    }
    pol->tx_id = d300_uart_df_tx_id(fcr1);
    pol->rx_id = d300_uart_df_rx_id(fcr1);
    pol->tx_fe_on = (fcr0 & d300_uart_df_tx_fe_mask(fcr1)) != 0;
    pol->tx_fdrq = d300_uart_df_tx_fdrq(df, fcr0, fcr1);
    pol->tx_irq = d300_uart_df_tx_irq(df, fcr0, fcr1);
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

    /* --- Round 95：TX 侧独立发送调度样例（10..16） --- */
    d300_uart_df_reset_all(&df);

    /* 10. FSEL=0 (FE1=1,FE2=1)：TDR 写走 FIFO1，FIFO2 不受影响 */
    if (!d300_uart_df_tx_push(&df, 0x03, 0x00, 0x11) ||
        !d300_uart_df_tx_push(&df, 0x03, 0x00, 0x22) ||
        d300_uart_df_count(&df, 1) != 2 || d300_uart_df_count(&df, 2) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx fsel0 FAIL\n");
    }

    /* 11. 切 FSEL=1：TX 走 FIFO2，FIFO1 已入队字节完整保留 */
    if (!d300_uart_df_tx_push(&df, 0x03, 0x01, 0x33) ||
        d300_uart_df_count(&df, 1) != 2 || d300_uart_df_count(&df, 2) != 1) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx fsel1 isolate FAIL\n");
    }

    /* 12. FSEL=1 移位输出仅弹 FIFO2，且严格 FIFO 顺序 */
    if (!d300_uart_df_tx_pop(&df, 0x01, &out) || out != 0x33 ||
        d300_uart_df_count(&df, 2) != 0 || d300_uart_df_count(&df, 1) != 2) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx shift f2 FAIL\n");
    }

    /* 13. FSEL=0 恢复：FIFO1 两字节按序移出（跨 FSEL 切换零串扰） */
    if (!d300_uart_df_tx_pop(&df, 0x00, &out) || out != 0x11 ||
        !d300_uart_df_tx_pop(&df, 0x00, &out) || out != 0x22 ||
        d300_uart_df_tx_pop(&df, 0x00, &out)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx shift f1 FAIL\n");
    }

    /* 14. FE 门控：选中 TX FIFO 的 FEx=0 拒绝入队；另一 FIFO 的 FEx=0 不影响 */
    if (d300_uart_df_tx_push(&df, 0x02, 0x00, 0x44) ||
        !d300_uart_df_tx_push(&df, 0x02, 0x01, 0x55) ||
        d300_uart_df_count(&df, 1) != 0 || d300_uart_df_count(&df, 2) != 1) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx fe gate FAIL\n");
    }

    /* 15. FDRQ 与 FTIE&&FDRQ 中断条件（Table 24-12），含 FTIE=0 反事实 */
    {
        D300UartDfTxPolicy pol;
        d300_uart_df_tx_policy(&df, 0x03, 0x01, &pol);
        if (!pol.tx_fdrq || pol.tx_irq || pol.tx_id != 2 || pol.rx_id != 1
            || !pol.tx_fe_on
            || !d300_uart_df_tx_irq(&df, 0x03, 0x07)) {
            fails++;
            qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx fdrq/irq FAIL\n");
        }
        /* 切回 FSEL=0：TX=FIFO1 空 → FDRQ=0，即使 FTIE=1 也无中断 */
        d300_uart_df_tx_policy(&df, 0x03, 0x02, &pol);
        if (pol.tx_fdrq || pol.tx_irq || pol.tx_id != 1 || pol.rx_id != 2) {
            fails++;
            qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx fsel switch fdrq FAIL\n");
        }
    }

    /* 16. FCR0 联合策略门控：仅选中 TX FIFO 的 FCLx/FEx=0 清 TX 调度。
     * 0x0F=FE1|FE2|FCL1|FCL2，0x07=FE1|FE2|FCL1，0x0B=FE1|FE2|FCL2，
     * 0x01=仅 FE1，0x02=仅 FE2。 */
    if (!d300_uart_df_tx_cleared_on_fcr0(0x0F, 0x01) ||
        !d300_uart_df_tx_cleared_on_fcr0(0x0F, 0x00) ||
        !d300_uart_df_tx_cleared_on_fcr0(0x07, 0x00) ||
        d300_uart_df_tx_cleared_on_fcr0(0x07, 0x01) ||
        !d300_uart_df_tx_cleared_on_fcr0(0x0B, 0x01) ||
        d300_uart_df_tx_cleared_on_fcr0(0x0B, 0x00) ||
        !d300_uart_df_tx_cleared_on_fcr0(0x01, 0x01) ||
        d300_uart_df_tx_cleared_on_fcr0(0x01, 0x00) ||
        !d300_uart_df_tx_cleared_on_fcr0(0x02, 0x00) ||
        d300_uart_df_tx_cleared_on_fcr0(0x02, 0x01)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx fcr0 policy FAIL\n");
    }
    (void)d300_uart_df_apply_fcr0(&df, 0x0B, 0x00); /* FCL2 清 FIFO2 */
    if (d300_uart_df_count(&df, 2) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST tx fcl2 clear FAIL\n");
    }

    qemu_log_mask(LOG_UNIMP, "FR-UART-DUALFIFO-TEST %s (fails=%d)\n",
                  fails == 0 ? "PASS" : "FAIL", fails);
    return fails;
}
