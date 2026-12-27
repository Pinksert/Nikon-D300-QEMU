/*
 * d300_uart_tx.c —— Round 78：FR80 MB91610 UART SSR 发送侧 TDRE/TBI 模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.1「Serial Control Register (SCR)」Table 24-5（UPCL/TIE/TBIE）、
 * §24.4.3「Serial Status Register (SSR)」Table 24-7（TDRE/TBI）、
 * §24.5.3「Occurrence of Transmission Interrupts and Flag Set Timing」
 * Fig.24-16/Fig.24-17、§24.5 Table 24-12「Interrupt Control Bits and
 * Interrupt Sources of UART」。
 *
 * 规格要点（16 位 SSR 高字节视图，字节偏移 +0）：
 *   - TDRE(bit1)：写 TDR 时清 0；数据装入发送移位寄存器、发送开始时置 1；
 *     SCR:UPCL=1 时置 1；TDRE=1 且 SCR:TIE=1 时输出发送中断请求；
 *     Table 24-12 清中断请求方式为写 TDR。
 *   - TBI(bit0)：写 TDR 时清 0；TDRE=1 且无发送进行中（总线空闲）时置 1；
 *     SCR:UPCL=1 时置 1；TBI=1 且 SCR:TBIE=1 时输出总线空闲中断请求；
 *     TBI 与其中断请求均在写 TDR 时清除。
 *   - 发送侧只改 bit1..0，接收侧/误码位 bit7..2 原样保留。
 *
 * 默认关 D300_A_UART_TX=1 才在 nikon_d300.c 的 A-CPU UART 读写路径调用；
 * 默认路径逐字节零改动。D300_A_UART_TX_SELFTEST=1 经真实纯函数重放 14 条
 * 手册样例，输出 FR-UART-TX-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_tx.h"

/* 纯函数：写 TDR（Table 24-7 / §24.5.3 / Table 24-12）。
 * TDRE=0（TDR 装有有效数据）、TBI=0 且发送中断请求被清除；rx/err 位不动。 */
uint8_t d300_uart_tx_on_tdr_write(uint8_t ssr)
{
    return (uint8_t)(ssr & ~D300_UART_TX_MASK);
}

/* 纯函数：数据装入发送移位寄存器、发送开始（§24.5.3 Fig.24-16）。
 * TDRE=1（可写下一字节）；TBI 在发送进行中保持 0。 */
uint8_t d300_uart_tx_on_shift_start(uint8_t ssr)
{
    return (uint8_t)((ssr | D300_UART_SSR_TDRE) & ~D300_UART_SSR_TBI);
}

/* 纯函数：一帧发送结束时总线是否空闲（Table 24-7 TBI）。
 * TBI=1 当且仅当 TDRE=1 且无发送进行中（busy=0）；busy=1 时 TBI 恒 0。 */
uint8_t d300_uart_tx_on_tx_complete(uint8_t ssr, bool busy)
{
    uint8_t s = (uint8_t)(ssr & ~D300_UART_SSR_TBI);

    return (!busy && (ssr & D300_UART_SSR_TDRE))
        ? (uint8_t)(s | D300_UART_SSR_TBI) : s;
}

/* 纯函数：SCR:UPCL=1 可编程清（Table 24-7：TDRE 与 TBI 均置 1）。 */
uint8_t d300_uart_tx_on_upcl(uint8_t ssr)
{
    return (uint8_t)(ssr | D300_UART_TX_MASK);
}

/* 纯函数：发送中断请求（Table 24-12：TDRE=1 且 SCR:TIE=1）。 */
bool d300_uart_tx_irq(uint8_t ssr, bool tie)
{
    return tie && (ssr & D300_UART_SSR_TDRE) != 0;
}

/* 纯函数：发送总线空闲中断请求（Table 24-12：TBI=1 且 SCR:TBIE=1）。 */
bool d300_uart_tbi_irq(uint8_t ssr, bool tbie)
{
    return tbie && (ssr & D300_UART_SSR_TBI) != 0;
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Table 24-7 / §24.5.3 Fig.24-16 /
 * Fig.24-17 / Table 24-12；顺序与 probe_r78_uart_tx_tdre_tbi.py 一致。 */
typedef struct TxVec {
    const char *tag;
    unsigned op;        /* 0=tdr_write, 1=shift_start, 2=tx_complete,
                         * 3=upcl, 4=tx_irq, 5=tbi_irq */
    uint8_t ssr;
    uint8_t arg;
    uint8_t expect;
} TxVec;

static const TxVec tx_selftest_vec[] = {
    { "tdr_write_clears_tdre_tbi",  0, 0x03u, 0, 0x00u },
    { "tdr_write_keeps_rx_err",     0, 0x3Fu, 0, 0x3Cu }, /* RDRF|ORE|FRE|PE 保留 */
    { "tdr_write_from_reset",       0, 0x02u, 0, 0x00u },
    { "shift_start_sets_tdre",      1, 0x00u, 0, 0x02u },
    { "shift_start_keeps_tbi_zero", 1, 0x01u, 0, 0x02u },
    { "tx_complete_idle",           2, 0x02u, 0, 0x03u }, /* TDRE=1 且空闲 → TBI=1 */
    { "tx_complete_busy",           2, 0x02u, 1, 0x02u }, /* 发送中 → TBI=0 */
    { "tx_complete_no_tdre",        2, 0x00u, 0, 0x00u }, /* TDRE=0 不得置 TBI */
    { "upcl_sets_tdre_tbi",         3, 0x00u, 0, 0x03u },
    { "upcl_keeps_rx_err",          3, 0x3Cu, 0, 0x3Fu },
    { "tx_irq_tdre_tie",            4, 0x02u, 1, 0x01u },
    { "tx_irq_tie_disabled",        4, 0x02u, 0, 0x00u },
    { "tbi_irq_tbi_tbie",           5, 0x01u, 1, 0x01u },
    { "tbi_irq_tbie_disabled",      5, 0x03u, 0, 0x00u },
};

void d300_uart_tx_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(tx_selftest_vec); i++) {
        const TxVec *v = &tx_selftest_vec[i];
        uint8_t got;

        switch (v->op) {
        case 0:  got = d300_uart_tx_on_tdr_write(v->ssr); break;
        case 1:  got = d300_uart_tx_on_shift_start(v->ssr); break;
        case 2:  got = d300_uart_tx_on_tx_complete(v->ssr, v->arg != 0); break;
        case 3:  got = d300_uart_tx_on_upcl(v->ssr); break;
        case 4:  got = d300_uart_tx_irq(v->ssr, v->arg != 0) ? 1u : 0u; break;
        default: got = d300_uart_tbi_irq(v->ssr, v->arg != 0) ? 1u : 0u; break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-TX-TEST: %s ssr=0x%02x arg=0x%02x "
                      "got=0x%02x expect=0x%02x %s\n",
                      v->tag, v->ssr, v->arg, got, v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
}
