/*
 * d300_uart_rxovf.c — Round 233：FR80 MB91610 Ch.24 接收 FIFO 多字节排队与满溢出模型
 *
 * 纯函数实现 + 设备级一次性自检。默认关 D300_A_UART_RXFIFO_OVF=1，
 * 仅在 A-CPU UART1 RX 路径诊断使用；默认路径逐字节零改动。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "d300_uart_rxovf.h"

void d300_uart_rxovf_reset(D300UartRxOvf *st)
{
    if (!st) {
        return;
    }
    memset(st, 0, sizeof(*st));
}

bool d300_uart_rxovf_push(D300UartRxOvf *st, uint8_t byte)
{
    if (!st) {
        return false;
    }
    if (st->count >= D300_UART_RXOVF_CAP) {
        /* Table 24-7：reception data full 时又收到新数据 → ORE=1，
         * 既有排队字节保持不变，新字节丢弃。 */
        st->ore = true;
        return false;
    }
    st->buf[st->tail] = byte;
    st->tail = (st->tail + 1) % D300_UART_RXOVF_CAP;
    st->count++;
    return true;
}

bool d300_uart_rxovf_pop(D300UartRxOvf *st, uint8_t *out)
{
    if (!st || st->count <= 0) {
        return false;
    }
    if (out) {
        *out = st->buf[st->head];
    }
    st->head = (st->head + 1) % D300_UART_RXOVF_CAP;
    st->count--;
    return true;
}

int d300_uart_rxovf_count(const D300UartRxOvf *st)
{
    return st ? st->count : 0;
}

bool d300_uart_rxovf_full(const D300UartRxOvf *st)
{
    return st && st->count >= D300_UART_RXOVF_CAP;
}

bool d300_uart_rxovf_ore(const D300UartRxOvf *st)
{
    return st && st->ore;
}

void d300_uart_rxovf_rec_write(D300UartRxOvf *st, uint8_t ssr_wr)
{
    if (!st) {
        return;
    }
    if (ssr_wr & 0x80u) {
        st->ore = false;
    }
}

void d300_uart_rxovf_clear(D300UartRxOvf *st)
{
    if (!st) {
        return;
    }
    memset(st->buf, 0, sizeof(st->buf));
    st->head = 0;
    st->tail = 0;
    st->count = 0;
    /* ORE 为粘滞溢出位：FCLx 只清 FIFO 数据，不清 ORE。 */
}

static bool rxovf_case_push_cap(D300UartRxOvf *st, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        if (!d300_uart_rxovf_push(st, (uint8_t)i)) {
            return false;
        }
    }
    return true;
}

void d300_uart_rxovf_selftest(void)
{
    D300UartRxOvf st;
    uint8_t out = 0;
    int i;
    int fails = 0;
    bool ok;

    /* 1. reset 初始态：空/FIFO 未满/ORE=0/空出队 false */
    d300_uart_rxovf_reset(&st);
    if (d300_uart_rxovf_count(&st) != 0 || d300_uart_rxovf_full(&st)
        || d300_uart_rxovf_ore(&st) || d300_uart_rxovf_pop(&st, &out)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: reset_empty FAIL\n");
    }

    /* 2. 连续入队 64 字节：按序存满、未溢出 */
    d300_uart_rxovf_reset(&st);
    ok = rxovf_case_push_cap(&st, D300_UART_RXOVF_CAP);
    if (!ok || d300_uart_rxovf_count(&st) != D300_UART_RXOVF_CAP
        || !d300_uart_rxovf_full(&st) || d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: fill_64 FAIL\n");
    }

    /* 3. 第 65 字节：丢弃新字节、ORE=1、既有 64 字节不变（队首仍 0x00） */
    if (d300_uart_rxovf_push(&st, 0xEEu)
        || d300_uart_rxovf_count(&st) != D300_UART_RXOVF_CAP
        || !d300_uart_rxovf_ore(&st)
        || !d300_uart_rxovf_pop(&st, &out) || out != 0x00u) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: overflow_65 FAIL\n");
    }

    /* 4. 溢出后按序出队前 15 字节（接上第 3 步已出队 0x00 → 1..15） */
    ok = true;
    for (i = 1; i < 16; i++) {
        if (!d300_uart_rxovf_pop(&st, &out) || out != (uint8_t)i) {
            ok = false;
            break;
        }
    }
    if (!ok || d300_uart_rxovf_count(&st) != 48
        || !d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: pop_prefix FAIL\n");
    }

    /* 5. 回绕：再入队 16 字节（0x80..0x8F）填满环，顺序 16..63 再接 0x80.. */
    ok = true;
    for (i = 0; i < 16; i++) {
        if (!d300_uart_rxovf_push(&st, (uint8_t)(0x80 + i))) {
            ok = false;
            break;
        }
    }
    if (!ok || d300_uart_rxovf_count(&st) != D300_UART_RXOVF_CAP) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: wrap_fill FAIL\n");
    }
    for (i = 16; i < 64 && ok; i++) {
        if (!d300_uart_rxovf_pop(&st, &out) || out != (uint8_t)i) {
            ok = false;
        }
    }
    for (i = 0; i < 16 && ok; i++) {
        if (!d300_uart_rxovf_pop(&st, &out) || out != (uint8_t)(0x80 + i)) {
            ok = false;
        }
    }
    if (!ok || d300_uart_rxovf_count(&st) != 0 || d300_uart_rxovf_pop(&st, &out)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: wrap_order FAIL\n");
    }

    /* 6. REC 写语义：写 0x00/0x7F 不清 ORE；写 0x80/0xFF 清 ORE */
    d300_uart_rxovf_rec_write(&st, 0x00u);
    if (!d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: rec0_keep FAIL\n");
    }
    d300_uart_rxovf_rec_write(&st, 0x7Fu);
    if (!d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: rec7f_keep FAIL\n");
    }
    d300_uart_rxovf_rec_write(&st, 0x80u);
    if (d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: rec80_clear FAIL\n");
    }

    /* 7. 二次满溢出 + FCLx：clear 清缓冲但保留粘滞 ORE；REC 才清 ORE */
    d300_uart_rxovf_reset(&st);
    (void)rxovf_case_push_cap(&st, D300_UART_RXOVF_CAP);
    if (d300_uart_rxovf_push(&st, 0xAAu) || !d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: second_overflow FAIL\n");
    }
    d300_uart_rxovf_clear(&st);
    if (d300_uart_rxovf_count(&st) != 0 || !d300_uart_rxovf_ore(&st)
        || d300_uart_rxovf_full(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: fcl_keep_ore FAIL\n");
    }
    d300_uart_rxovf_rec_write(&st, 0xFFu);
    if (d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: rec_ff_clear FAIL\n");
    }

    /* 8. 反事实：未满（63 字节）再入队不置 ORE；第 64 字节也不置 ORE */
    d300_uart_rxovf_reset(&st);
    (void)rxovf_case_push_cap(&st, 63);
    if (!d300_uart_rxovf_push(&st, 0x3Fu) || d300_uart_rxovf_count(&st) != 64
        || d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: no_early_ore FAIL\n");
    }
    if (d300_uart_rxovf_push(&st, 0x40u) || !d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: ore_at_65 FAIL\n");
    }

    /* 9. reset 清 ORE 与缓冲 */
    d300_uart_rxovf_reset(&st);
    if (d300_uart_rxovf_count(&st) != 0 || d300_uart_rxovf_ore(&st)) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXFIFO-OVF-TEST: reset_clear FAIL\n");
    }

    qemu_log_mask(LOG_UNIMP,
                  "FR-UART-RXFIFO-OVF-TEST: RESULT %s (fails=%d cases=9)\n",
                  fails == 0 ? "PASS" : "FAIL", fails);
}
