/*
 * d300_uart_ore.c —— Round 77：FR80 MB91610 UART SSR 接收溢出/误码清除模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.3「Serial Status Register (SSR)」Table 24-7、§24.5.1
 *「Occurrence of Reception Interrupts and Flag Set Timing」Fig.24-11..24-13、
 * §24.5 Table 24-12「Interrupt Control Bits and Interrupt Sources of UART」。
 *
 * 规格要点（16 位 SSR 高字节视图，字节偏移 +0）：
 *   - bit7 REC：写 1 清 PE(0x20)/FRE(0x10)/ORE(0x08)，写 0 无效果；读恒 0。
 *   - bit2 RDRF：RDR 装载后置 1；读 RDR（RX FIFO 空时）清 0。
 *   - bit3 ORE：RDRF=1（上一字节未读）时又有新字节传送到 RDR → 置 1
 *     （Fig.24-13：overrun error occurs when the next data is transferred
 *      before reception data is read (RDRF = 1)）。
 *   - Table 24-12：RDRF 或 PE/FRE/ORE 且 SCR:RIE=1 时输出接收中断请求。
 *
 * 默认关 D300_A_UART_ORE=1 才在 nikon_d300.c 的 A-CPU UART 读写/RX 路径
 * 调用下列纯函数；默认路径逐字节零改动。D300_A_UART_ORE_SELFTEST=1 经
 * 真实纯函数重放 12 条手册样例，输出 FR-UART-ORE-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_ore.h"

/* 纯函数：新字节到达（RDR 装载）时的 SSR 更新。
 * §24.5.1 Fig.24-13：若 rdrf_was_set=1（上一字节未被读）又来新数据，置 ORE。
 * REC 是命令位、读回恒 0，内部不锁存。 */
uint8_t d300_uart_ore_on_rx(uint8_t ssr, bool rdrf_was_set)
{
    uint8_t s = (uint8_t)((ssr | D300_UART_SSR_RDRF) & ~D300_UART_SSR_REC);

    return rdrf_was_set ? (uint8_t)(s | D300_UART_SSR_ORE) : s;
}

/* 纯函数：读 RDR 时的 RDRF 清除（Table 24-12：RX FIFO 空时清 RDRF）。 */
uint8_t d300_uart_ore_on_rdr_read(uint8_t ssr, bool fifo_empty)
{
    return fifo_empty ? (uint8_t)(ssr & ~D300_UART_SSR_RDRF) : ssr;
}

/* 纯函数：写 SSR 的 REC 位（Table 24-7：写 1 清 PE/FRE/ORE，写 0 无效果）。 */
uint8_t d300_uart_ore_on_rec_write(uint8_t ssr, uint8_t b)
{
    return (b & D300_UART_SSR_REC) ? (uint8_t)(ssr & ~D300_UART_SSR_ERR)
                                   : (uint8_t)(ssr & ~D300_UART_SSR_REC);
}

/* 纯函数：SSR 读回（REC 位恒 0）。 */
uint8_t d300_uart_ore_ssr_read(uint8_t ssr)
{
    return (uint8_t)(ssr & ~D300_UART_SSR_REC);
}

/* 纯函数：接收中断请求条件（Table 24-12：RDRF 或 PE/FRE/ORE 且 RIE=1）。 */
bool d300_uart_ore_rx_irq(uint8_t ssr, bool rie)
{
    return rie && ((ssr & (D300_UART_SSR_RDRF | D300_UART_SSR_ERR)) != 0);
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Table 24-7 / Table 24-12 /
 * Fig.24-13；顺序与 probe_r77_uart_ssr_ore.py 一致。 */
typedef struct OsrVec {
    const char *tag;
    unsigned op;        /* 0=on_rx, 1=on_rdr_read, 2=on_rec_write, 3=ssr_read, 4=rx_irq */
    uint8_t ssr;
    uint8_t arg;
    uint8_t expect;
} OsrVec;

static const OsrVec osr_selftest_vec[] = {
    { "first_byte_rdrf",          0, 0x02u, 0, 0x06u }, /* TDRE|RDRF，无 ORE */
    { "overrun_second_byte",      0, 0x06u, 1, 0x0Eu }, /* RDRF=1 又来字节 → ORE */
    { "rdr_read_clears_rdrf",     1, 0x0Eu, 1, 0x0Au }, /* TDRE|ORE，RDRF 清 0 */
    { "rdr_read_fifo_nonempty",   1, 0x06u, 0, 0x06u }, /* FIFO 非空 RDRF 保留 */
    { "rec_clears_ore",           2, 0x0Eu, 0x80u, 0x06u },
    { "rec_clears_pe_fre_ore",    2, 0x3Eu, 0x80u, 0x06u },
    { "rec_zero_keeps_errors",    2, 0x3Eu, 0x00u, 0x3Eu },
    { "ssr_read_rec_always_zero", 3, 0xBEu, 0, 0x3Eu },
    { "rx_irq_rdrf_rie",          4, 0x06u, 1, 0x01u },
    { "rx_irq_ore_rie",           4, 0x0Au, 1, 0x01u },
    { "rx_irq_rie_disabled",      4, 0x0Eu, 0, 0x00u },
    { "rx_irq_no_flags",          4, 0x02u, 1, 0x00u },
};

void d300_uart_ore_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(osr_selftest_vec); i++) {
        const OsrVec *v = &osr_selftest_vec[i];
        uint8_t got;

        switch (v->op) {
        case 0:  got = d300_uart_ore_on_rx(v->ssr, v->arg != 0); break;
        case 1:  got = d300_uart_ore_on_rdr_read(v->ssr, v->arg != 0); break;
        case 2:  got = d300_uart_ore_on_rec_write(v->ssr, v->arg); break;
        case 3:  got = d300_uart_ore_ssr_read(v->ssr); break;
        default: got = d300_uart_ore_rx_irq(v->ssr, v->arg != 0) ? 1u : 0u; break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-ORE-TEST: %s ssr=0x%02x arg=0x%02x "
                      "got=0x%02x expect=0x%02x %s\n",
                      v->tag, v->ssr, v->arg, got, v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
}
