/*
 * d300_uart_rxwave.c —— Round 85：FR80 MB91610 UART 逐位接收 NRZ 波形采样
 * 与 PE/FRE 误码检测引擎
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.5.1 Fig.24-13（串行接收时序与误码时 RDR 无效）、§24.4.3 Table 24-7
 * （SSR: PE bit5 / FRE bit4 / ORE bit3 / RDRF bit2 / REC bit7）、§24.4.2
 * Table 24-6（SMR:MD/BDS 位序）、§24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）、
 * §24.6 Fig.24-21（NRZ / inverted NRZ）、§24.5 Table 24-12（接收中断条件）。
 *
 * 逐位采样规格（0/1 逻辑电平序列，位位置口径与 d300_uart_wave_bit() 一致）：
 *   - pos0 起始位应为 space=0（去反相后）；若为 mark=1 判帧错 FRE；
 *   - pos1..data_bits 数据位按 SMR 位序（异步固定 LSB first、仅同步
 *     mode 2+BDS MSB first）组装；
 *   - pos data_bits+1 校验位（仅 mode 0 且 PEN=1 存在）与按数据位重算的
 *     偶/奇校验不符判 PE；
 *   - 其余停止位均应为 mark=1（去反相后）；任一停止位为 space=0 判 FRE；
 *   - SSR 更新组合 Round 77 的 ORE/RDRF/REC 语义与 PE/FRE 掩码。
 *
 * 默认关 D300_A_UART_RXWAVE=1 才在 nikon_d300.c 的 UART1 RX 字节路径输出
 * RXWAVE-STATE 诊断；默认 rxwave==0 逐字节零改动、无新定时器/IRQ。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_rxwave.h"
#include "d300_uart_ore.h"
#include "d300_uart_fmt.h"
#include "d300_uart_smr.h"
#include "d300_uart_wave.h"

/* 去反相（Fig.24-21）：ESCR:INV=1 时线上的 0/1 取反还原为真实 NRZ 电平。 */
bool d300_uart_rxwave_deinv(uint8_t bit, uint8_t escr)
{
    bool inv = d300_uart_wave_inv(escr);
    return inv ? (bit == 0u) : (bit != 0u);
}

/* 帧边界安全：位数组长度不足整帧时拒绝（返回 false / 0）。 */
static bool d300_uart_rxwave_frame_ok(uint8_t smr, uint8_t escr,
                                      const uint8_t *bits)
{
    int data_bits = d300_uart_fmt_data_bits(escr);
    int len = d300_uart_fmt_frame_bits(smr, escr);

    return bits != NULL && data_bits > 0 && len > 0;
}

/* 起始位：应为 space=0（去反相后）；mark=1 判帧错。 */
bool d300_uart_rxwave_start_ok(uint8_t escr, const uint8_t *bits)
{
    if (bits == NULL) {
        return false;
    }
    return !d300_uart_rxwave_deinv(bits[0], escr);
}

/* 所有停止位均应为 mark=1（去反相后）；任一位 space=0 判帧错 FRE。 */
bool d300_uart_rxwave_stop_ok(uint8_t smr, uint8_t escr, const uint8_t *bits)
{
    int data_bits = d300_uart_fmt_data_bits(escr);
    int len = d300_uart_fmt_frame_bits(smr, escr);
    int has_parity = d300_uart_fmt_parity_en(smr, escr) ? 1 : 0;
    int stop0 = data_bits + 1 + has_parity;
    int pos;

    if (!d300_uart_rxwave_frame_ok(smr, escr, bits) || stop0 >= len) {
        return false;
    }
    for (pos = stop0; pos < len; pos++) {
        if (!d300_uart_rxwave_deinv(bits[pos], escr)) {
            return false;
        }
    }
    return true;
}

/* 校验位：仅 mode 0 且 PEN=1 有效；与按数据位重算的偶/奇校验比较。 */
bool d300_uart_rxwave_parity_ok(uint8_t smr, uint8_t escr, const uint8_t *bits)
{
    int data_bits = d300_uart_fmt_data_bits(escr);
    uint16_t data;
    uint8_t expect, got;

    if (!d300_uart_rxwave_frame_ok(smr, escr, bits)) {
        return false;
    }
    if (!d300_uart_fmt_parity_en(smr, escr)) {
        return true;
    }
    data = d300_uart_rxwave_decode(smr, escr, bits);
    expect = d300_uart_fmt_parity_bit(data, data_bits,
                                      d300_uart_fmt_parity_odd(escr));
    got = d300_uart_rxwave_deinv(bits[data_bits + 1], escr) ? 1u : 0u;
    return got == expect;
}

/* 按 SMR 位序组装数据位（异步固定 LSB first、仅同步 mode2+BDS MSB first）。 */
uint16_t d300_uart_rxwave_decode(uint8_t smr, uint8_t escr,
                                 const uint8_t *bits)
{
    int data_bits = d300_uart_fmt_data_bits(escr);
    bool msb = d300_uart_smr_msb_first(smr);
    uint16_t data = 0;
    int idx;

    if (!d300_uart_rxwave_frame_ok(smr, escr, bits)) {
        return 0u;
    }
    for (idx = 0; idx < data_bits; idx++) {
        uint8_t b = d300_uart_rxwave_deinv(bits[1 + idx], escr) ? 1u : 0u;
        int shift = msb ? (data_bits - 1 - idx) : idx;
        data |= (uint16_t)((uint16_t)b << shift);
    }
    return data;
}

/* 综合误码掩码（Table 24-7）：FRE(0x10) 起始/停止位错、PE(0x20) 校验错。 */
uint8_t d300_uart_rxwave_errors(uint8_t smr, uint8_t escr, const uint8_t *bits)
{
    uint8_t err = 0;

    if (!d300_uart_rxwave_frame_ok(smr, escr, bits)) {
        return 0u;
    }
    if (!d300_uart_rxwave_start_ok(escr, bits)
        || !d300_uart_rxwave_stop_ok(smr, escr, bits)) {
        err |= D300_UART_SSR_FRE;
    }
    if (!d300_uart_rxwave_parity_ok(smr, escr, bits)) {
        err |= D300_UART_SSR_PE;
    }
    return err;
}

/* 组合 Round 77 ORE/RDRF/REC 与逐位 PE/FRE 的 SSR 更新。 */
uint8_t d300_uart_rxwave_ssr_on_frame(uint8_t ssr, uint8_t smr, uint8_t escr,
                                      const uint8_t *bits, bool rdrf_was_set)
{
    uint8_t cur = d300_uart_ore_on_rx(ssr, rdrf_was_set);
    return (uint8_t)(cur | d300_uart_rxwave_errors(smr, escr, bits));
}

/* 设备级一次性自检：期望值独立取自 Fig.24-13 / Table 24-7/24-8 逐位推导，
 * 顺序与 probe_r85_uart_rxwave.py 一致；输出 FR-UART-RXWAVE-TEST ... PASS|FAIL。 */
typedef struct RxWaveVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint8_t ssr_in;
    uint8_t rdrf_was;
    const uint8_t *bits;
    int nbits;
    uint8_t expect_err;
    uint16_t expect_data;
    uint8_t expect_ssr;
} RxWaveVec;

static const uint8_t v_8n1_ok[] =
    { 0, 1, 0, 1, 0, 1, 0, 1, 0, 1 };
static const uint8_t v_8n1_stop_lo[] =
    { 0, 1, 0, 1, 0, 1, 0, 1, 0, 0 };
static const uint8_t v_8n1_start_hi[] =
    { 1, 1, 0, 1, 0, 1, 0, 1, 0, 1 };
static const uint8_t v_8e2_ok[] =
    { 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1 };
static const uint8_t v_8e2_par_flip[] =
    { 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
static const uint8_t v_8e2_both_err[] =
    { 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0 };
static const uint8_t v_inv_ok[] =
    { 1, 0, 1, 0, 1, 0, 1, 0, 1, 0 };
static const uint8_t v_inv_stop_err[] =
    { 1, 0, 1, 0, 1, 0, 1, 0, 1, 1 };
static const uint8_t v_m2_ok[] =
    { 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
static const uint8_t v_m2_stop_err[] =
    { 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0 };
static const uint8_t v_inv_8o1_ok[] =
    { 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0 };
static const uint8_t v_inv_8o1_par_err[] =
    { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0 };

static const RxWaveVec rxwave_selftest_vec[] = {
    { "8n1_0x55_ok",            0x00u, 0x00u, 0x00u, 0, v_8n1_ok,
      10, 0x00u, 0x0055u, 0x04u },
    { "8n1_0x55_stop_low",      0x00u, 0x00u, 0x00u, 0, v_8n1_stop_lo,
      10, 0x10u, 0x0055u, 0x14u },
    { "8n1_0x55_start_high",    0x00u, 0x00u, 0x00u, 0, v_8n1_start_hi,
      10, 0x10u, 0x0055u, 0x14u },
    { "8e2_0xff_ok",            0x10u, 0x10u, 0x00u, 0, v_8e2_ok,
      12, 0x00u, 0x00FFu, 0x04u },
    { "8e2_0xff_parity_flip",   0x10u, 0x10u, 0x00u, 0, v_8e2_par_flip,
      12, 0x20u, 0x00FFu, 0x24u },
    { "8e2_0xff_both_err",      0x10u, 0x10u, 0x00u, 0, v_8e2_both_err,
      12, 0x30u, 0x00FFu, 0x34u },
    { "8n1_0x55_inv_ok",        0x00u, 0x20u, 0x00u, 0, v_inv_ok,
      10, 0x00u, 0x0055u, 0x04u },
    { "8n1_0x55_inv_stop_err",  0x00u, 0x20u, 0x00u, 0, v_inv_stop_err,
      10, 0x10u, 0x0055u, 0x14u },
    { "m2_9bit_msb_ok",         0x54u, 0x04u, 0x00u, 0, v_m2_ok,
      12, 0x00u, 0x01FFu, 0x04u },
    { "m2_9bit_msb_stop_err",   0x54u, 0x04u, 0x00u, 0, v_m2_stop_err,
      12, 0x10u, 0x01FFu, 0x14u },
    { "8o1_0x00_inv_ok",        0x00u, 0x38u, 0x00u, 0, v_inv_8o1_ok,
      11, 0x00u, 0x0000u, 0x04u },
    { "8o1_0x00_inv_par_err",   0x00u, 0x38u, 0x00u, 0, v_inv_8o1_par_err,
      11, 0x20u, 0x0000u, 0x24u },
    { "8n1_0x55_ore_compose",   0x00u, 0x00u, 0x04u, 1, v_8n1_ok,
      10, 0x00u, 0x0055u, 0x0Cu },
    { "8n1_0x55_rec_read0",     0x00u, 0x00u, 0x80u, 0, v_8n1_stop_lo,
      10, 0x10u, 0x0055u, 0x14u },
};

void d300_uart_rxwave_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(rxwave_selftest_vec); i++) {
        const RxWaveVec *v = &rxwave_selftest_vec[i];
        uint8_t err = d300_uart_rxwave_errors(v->smr, v->escr, v->bits);
        uint16_t data = d300_uart_rxwave_decode(v->smr, v->escr, v->bits);
        uint8_t ssr = d300_uart_rxwave_ssr_on_frame(
            v->ssr_in, v->smr, v->escr, v->bits, v->rdrf_was != 0);
        bool ok = (err == v->expect_err) && (data == v->expect_data)
                  && (ssr == v->expect_ssr);

        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXWAVE-TEST: %s smr=0x%02x escr=0x%02x "
                      "ssr_in=0x%02x rdrf_was=%u nbits=%d "
                      "err=0x%02x expect_err=0x%02x data=0x%03x "
                      "expect_data=0x%03x ssr=0x%02x expect_ssr=0x%02x %s\n",
                      v->tag, v->smr, v->escr, v->ssr_in, v->rdrf_was,
                      v->nbits, err, v->expect_err, (unsigned)data,
                      (unsigned)v->expect_data, ssr, v->expect_ssr,
                      ok ? "PASS" : "FAIL");
    }
}
