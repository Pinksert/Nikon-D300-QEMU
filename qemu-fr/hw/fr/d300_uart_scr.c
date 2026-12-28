/*
 * d300_uart_scr.c —— Round 86：FR80 MB91610 UART 串行控制寄存器（SCR）
 * 控制位解码与中断使能聚合默认关模型。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4 Table 24-3（UART bit assignment：SCR 占 16 位寄存器高字节）、
 * §24.4.1「Serial Control Register (SCR)」/ §24.13.1 Table 24-18（UPCL/RIE/
 * TIE/TBIE/RXE/TXE 位名与读写语义）、§24.4.3 Table 24-7 / §24.5 Table 24-12
 * （SCR 中断使能位与 SSR 状态位组合的中断条件）。
 *
 * 纯函数口径（16 位 SCR 高字节视图 bit15..8 → 字节 bit7..0）：
 *   UPCL(bit7) 可编程清，写 1 清发送状态、读恒 0；
 *   RIE(bit4) 接收中断使能、TIE(bit3) 发送中断使能、
 *   TBIE(bit2) 发送总线空闲中断使能、RXE(bit1) 接收使能、TXE(bit0) 发送使能。
 *   接收中断 RIE && (RDRF|PE|FRE|ORE)、发送中断 TIE && TDRE、
 *   总线空闲中断 TBIE && TBI（SSR 位定义沿用 Round 77/78 的 d300_uart_ore.h）。
 *
 * 默认关 D300_A_UART_SCR=1 才在 nikon_d300.c 的 A-CPU UART SCR(+2) 写路径
 * 输出 SCR-STATE 诊断；默认路径逐字节零改动、不接管既有中断仲裁、无新定时器/IRQ。
 * D300_A_UART_SCR_SELFTEST=1 经真实纯函数重放 16 条手册样例，输出
 * FR-UART-SCR-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_ore.h"
#include "d300_uart_scr.h"

bool d300_uart_scr_upcl(uint8_t scr)
{
    return (scr & D300_UART_SCR_UPCL) != 0;
}

bool d300_uart_scr_rxe(uint8_t scr)
{
    return (scr & D300_UART_SCR_RXE) != 0;
}

bool d300_uart_scr_txe(uint8_t scr)
{
    return (scr & D300_UART_SCR_TXE) != 0;
}

bool d300_uart_scr_rie(uint8_t scr)
{
    return (scr & D300_UART_SCR_RIE) != 0;
}

bool d300_uart_scr_tie(uint8_t scr)
{
    return (scr & D300_UART_SCR_TIE) != 0;
}

bool d300_uart_scr_tbie(uint8_t scr)
{
    return (scr & D300_UART_SCR_TBIE) != 0;
}

/* §24.5 Table 24-12：RIE=1 且 SSR 任一接收标志/误码位置 1。 */
bool d300_uart_scr_rx_irq(uint8_t scr, uint8_t ssr)
{
    return d300_uart_scr_rie(scr)
        && ((ssr & (D300_UART_SSR_RDRF | D300_UART_SSR_PE
                    | D300_UART_SSR_FRE | D300_UART_SSR_ORE)) != 0);
}

/* §24.5 Table 24-12 / §24.5.3：TIE=1 且 TDRE=1。 */
bool d300_uart_scr_tx_irq(uint8_t scr, uint8_t ssr)
{
    return d300_uart_scr_tie(scr) && ((ssr & D300_UART_SSR_TDRE) != 0);
}

/* §24.5 Table 24-12：TBIE=1 且 TBI=1。 */
bool d300_uart_scr_idle_irq(uint8_t scr, uint8_t ssr)
{
    return d300_uart_scr_tbie(scr) && ((ssr & D300_UART_SSR_TBI) != 0);
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Table 24-3 / §24.4.1 / Table 24-18 /
 * Table 24-7 / §24.5 Table 24-12；顺序与 probe_r86_uart_scr.py 一致。 */
typedef struct ScrVec {
    const char *tag;
    uint8_t scr;
    uint8_t ssr;
    uint8_t exp_flags; /* bit0=upcl,1=rxe,2=txe,3=rie,4=tie,5=tbie */
    uint8_t exp_irq;   /* bit0=rx,1=tx,2=idle */
} ScrVec;

static const ScrVec scr_selftest_vec[] = {
    { "reset_zero",        0x00u, 0x00u, 0x00u, 0x00u },
    { "all_en_idle_ssr",   0x1Fu, 0x00u, 0x3Eu, 0x00u },
    { "upcl_only",         0x80u, 0x00u, 0x01u, 0x00u },
    { "upcl_en_all",       0x9Fu, 0x07u, 0x3Fu, 0x07u },
    { "rx_rdrf_rie",       0x12u, 0x04u, 0x0Au, 0x01u },
    { "rx_rdrf_no_rie",    0x02u, 0x04u, 0x02u, 0x00u },
    { "rx_pe_rie",         0x12u, 0x20u, 0x0Au, 0x01u },
    { "rx_fre_rie",        0x12u, 0x10u, 0x0Au, 0x01u },
    { "rx_ore_rie",        0x12u, 0x08u, 0x0Au, 0x01u },
    { "rx_rec_read0",      0x12u, 0x80u, 0x0Au, 0x00u },
    { "tx_tdre_tie",       0x09u, 0x02u, 0x14u, 0x02u },
    { "tx_tdre_no_tie",    0x01u, 0x02u, 0x04u, 0x00u },
    { "tx_tbi_tbie",       0x05u, 0x01u, 0x24u, 0x04u },
    { "tx_tbi_no_tbie",    0x01u, 0x01u, 0x04u, 0x00u },
    { "tx_rdrf_no_tx_irq", 0x09u, 0x04u, 0x14u, 0x00u },
    { "reserved_bits",     0x60u, 0x00u, 0x00u, 0x00u },
};

void d300_uart_scr_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(scr_selftest_vec); i++) {
        const ScrVec *v = &scr_selftest_vec[i];
        uint8_t flags = (uint8_t)((d300_uart_scr_upcl(v->scr) ? 0x01u : 0)
            | (d300_uart_scr_rxe(v->scr) ? 0x02u : 0)
            | (d300_uart_scr_txe(v->scr) ? 0x04u : 0)
            | (d300_uart_scr_rie(v->scr) ? 0x08u : 0)
            | (d300_uart_scr_tie(v->scr) ? 0x10u : 0)
            | (d300_uart_scr_tbie(v->scr) ? 0x20u : 0));
        uint8_t irq = (uint8_t)((d300_uart_scr_rx_irq(v->scr, v->ssr) ? 0x01u : 0)
            | (d300_uart_scr_tx_irq(v->scr, v->ssr) ? 0x02u : 0)
            | (d300_uart_scr_idle_irq(v->scr, v->ssr) ? 0x04u : 0));
        bool ok = (flags == v->exp_flags) && (irq == v->exp_irq);

        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-SCR-TEST: %s scr=0x%02x ssr=0x%02x "
                      "flags=0x%02x expect_flags=0x%02x irq=0x%02x "
                      "expect_irq=0x%02x %s\n",
                      v->tag, v->scr, v->ssr, flags, v->exp_flags,
                      irq, v->exp_irq, ok ? "PASS" : "FAIL");
    }
}
