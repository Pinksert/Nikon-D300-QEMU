/*
 * d300_uart_fmt.c —— Round 79：FR80 MB91610 UART ESCR/SMR 帧格式解码模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2「Serial Mode Register (SMR)」Table 24-6、
 * §24.4.4「Extended Serial Control Register (ESCR)」Table 24-8、
 * §24.6「Operation of UART」Fig.24-20（Parity）/Fig.24-21（NRZ / inverted NRZ），
 * 并对照 AN99218 §2.2「Data Format」（5–9 位数据、可选奇偶校验、1–4 位停止位）。
 *
 * 规格要点：
 *   - ESCR:L2L1L0 = 000/001/010/011/100 → 8/5/6/7/9 数据位；101/110/111 禁用。
 *   - 停止位数 = 1 + SMR:SBL + 2*ESCR:ESBL，覆盖 1..4 位。
 *   - ESCR:PEN 仅在 mode 0（SMR:MD=000）有效；mode 1 不能用校验。
 *   - ESCR:P = 0 偶校验 / 1 奇校验；校验位取数据位 1 的个数按偶/奇补齐。
 *   - 一帧 = 1 起始位 + 数据位 + 校验位(可选) + 停止位 = 7..15 位。
 *
 * 默认关 D300_A_UART_FRAME_FMT=1 才在 nikon_d300.c 的 d300_a_uart_frame_ns()
 * 使用本模型替代原硬编码 10 位帧；默认路径逐字节零改动。
 * D300_A_UART_FRAME_FMT_SELFTEST=1 经真实纯函数重放 14 条手册样例，
 * 输出 FR-UART-FMT-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_fmt.h"

/* 纯函数：ESCR:L2L1L0 → 数据位宽（5..9）；101/110/111 禁用返回 0。 */
int d300_uart_fmt_data_bits(uint8_t escr)
{
    static const int bits[8] = {8, 5, 6, 7, 9, 0, 0, 0};

    return bits[escr & D300_UART_ESCR_LMASK];
}

/* 纯函数：停止位数 = 1 + SMR:SBL + 2*ESCR:ESBL（Table 24-8，1..4 位）。 */
int d300_uart_fmt_stop_bits(uint8_t smr, uint8_t escr)
{
    return 1 + ((smr & D300_UART_SMR_SBL) ? 1 : 0)
             + 2 * ((escr & D300_UART_ESCR_ESBL) ? 1 : 0);
}

/* 纯函数：校验使能（Table 24-8 / §24.6：PEN 仅 mode 0 有效，mode 1 禁止）。 */
bool d300_uart_fmt_parity_en(uint8_t smr, uint8_t escr)
{
    return (escr & D300_UART_ESCR_PEN) != 0
        && (smr & D300_UART_SMR_MD_MASK) == 0;
}

/* 纯函数：ESCR:P = 0 偶校验 / 1 奇校验。 */
bool d300_uart_fmt_parity_odd(uint8_t escr)
{
    return (escr & D300_UART_ESCR_P) != 0;
}

/* 纯函数：一帧总位数 = 1 起始 + 数据位 + 校验位(可选) + 停止位；
 * 数据位宽非法（101/110/111）返回 0。 */
int d300_uart_fmt_frame_bits(uint8_t smr, uint8_t escr)
{
    int data = d300_uart_fmt_data_bits(escr);
    int stop;

    if (data == 0) {
        return 0;
    }
    stop = d300_uart_fmt_stop_bits(smr, escr);
    return 1 + data + (d300_uart_fmt_parity_en(smr, escr) ? 1 : 0) + stop;
}

/* 纯函数：数据低 data_bits 位的偶/奇校验位（Fig.24-20）。 */
uint8_t d300_uart_fmt_parity_bit(uint16_t data, int data_bits, bool odd)
{
    unsigned mask = (unsigned)((1u << data_bits) - 1u);
    unsigned v = (unsigned)data & mask;
    unsigned ones = 0;

    while (v != 0) {
        ones += v & 1u;
        v >>= 1;
    }
    return (uint8_t)((ones & 1u) ^ (odd ? 1u : 0u));
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Table 24-6 / Table 24-8 /
 * Fig.24-20 / AN99218 §2.2；顺序与 probe_r79_uart_frame_fmt.py 一致。 */
typedef struct FmtVec {
    const char *tag;
    unsigned op;        /* 0=data_bits, 1=stop_bits, 2=parity_en,
                         * 3=frame_bits, 4=parity_bit */
    uint8_t smr;
    uint8_t escr;
    uint16_t data;
    uint8_t expect;
} FmtVec;

static const FmtVec fmt_selftest_vec[] = {
    { "escr_000_8bit",        0, 0x00u, 0x00u, 0, 8 },
    { "escr_001_5bit",        0, 0x00u, 0x01u, 0, 5 },
    { "escr_010_6bit",        0, 0x00u, 0x02u, 0, 6 },
    { "escr_011_7bit",        0, 0x00u, 0x03u, 0, 7 },
    { "escr_100_9bit",        0, 0x00u, 0x04u, 0, 9 },
    { "escr_101_prohibited",  0, 0x00u, 0x05u, 0, 0 },
    { "sbl0_esbl0_1stop",     1, 0x00u, 0x00u, 0, 1 },
    { "sbl1_esbl0_2stop",     1, 0x10u, 0x00u, 0, 2 },
    { "sbl0_esbl1_3stop",     1, 0x00u, 0x40u, 0, 3 },
    { "sbl1_esbl1_4stop",     1, 0x10u, 0x40u, 0, 4 },
    { "pen_mode0_even",       2, 0x00u, 0x10u, 0, 1 },
    { "pen_mode1_disabled",   2, 0x20u, 0x10u, 0, 0 },
    { "frame_8n1",            3, 0x00u, 0x00u, 0, 10 },
    { "frame_8e2",            3, 0x10u, 0x10u, 0, 12 },
    { "frame_7o4",            3, 0x10u, 0x5Bu, 0, 13 },
    { "frame_illegal_len",    3, 0x00u, 0x05u, 0, 0 },
    { "parity_even_0x55",     4, 0x00u, 0x10u, 0x0055u, 0 },
    { "parity_odd_0x55",      4, 0x00u, 0x18u, 0x0055u, 1 },
    { "parity_even_0xFF",     4, 0x00u, 0x04u, 0x00FFu, 0 },
    { "parity_odd_0x100_mask",4, 0x00u, 0x18u, 0x0101u, 0 },
};

void d300_uart_fmt_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(fmt_selftest_vec); i++) {
        const FmtVec *v = &fmt_selftest_vec[i];
        uint8_t got;

        switch (v->op) {
        case 0:  got = (uint8_t)d300_uart_fmt_data_bits(v->escr); break;
        case 1:  got = (uint8_t)d300_uart_fmt_stop_bits(v->smr, v->escr); break;
        case 2:  got = d300_uart_fmt_parity_en(v->smr, v->escr) ? 1u : 0u; break;
        case 3:  got = (uint8_t)d300_uart_fmt_frame_bits(v->smr, v->escr); break;
        default: got = d300_uart_fmt_parity_bit(v->data,
                         d300_uart_fmt_data_bits(v->escr),
                         d300_uart_fmt_parity_odd(v->escr)); break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-FMT-TEST: %s smr=0x%02x escr=0x%02x "
                      "data=0x%03x got=0x%02x expect=0x%02x %s\n",
                      v->tag, v->smr, v->escr, (unsigned)v->data,
                      got, v->expect, got == v->expect ? "PASS" : "FAIL");
    }
}
