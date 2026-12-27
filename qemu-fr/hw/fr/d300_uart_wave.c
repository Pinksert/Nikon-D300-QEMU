/*
 * d300_uart_wave.c —— Round 84：FR80 MB91610 UART 逐位发送 NRZ 波形引擎
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.5.3 Fig.24-16/24-17、§24.4.2 Table 24-6、§24.4.4 Table 24-8、
 * §24.6 Fig.24-21（NRZ / inverted NRZ）。
 *
 * 逐位逻辑电平（0/1）规格：
 *   - 空闲/停止位为 mark=1，起始位为 space=0（Fig.24-16/17）；
 *   - ESCR:INV=1 时整个 NRZ 波形反相（Fig.24-21）：idle/stop→0、start→1、
 *     数据位与校验位逐位取反；
 *   - 数据位宽 8/5/6/7/9（ESCR:L2L1L0），位序由 SMR 决定：异步 mode 0/1
 *     固定 LSB first，仅时钟同步 mode 2 且 BDS=1 时 MSB first（Table 24-6）；
 *   - 校验位由 d300_uart_fmt_parity_bit() 推导（仅 mode 0 的 PEN 有效）；
 *   - 停止位数 1..4（1 + SBL + 2*ESBL）；一帧 = 1 起始 + 数据 + 校验 + 停止。
 *
 * 默认关 D300_A_UART_WAVE=1 才在 nikon_d300.c 的 TDR 写路径输出 WAVE-STATE
 * 诊断；默认 wave==0 逐字节零改动、无新定时器/IRQ。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_wave.h"
#include "d300_uart_fmt.h"
#include "d300_uart_smr.h"

/* ESCR:INV（Table 24-8 bit5）：反相 NRZ 极性。 */
bool d300_uart_wave_inv(uint8_t escr)
{
    return (escr & D300_UART_ESCR_INV) != 0;
}

/* 空闲电平：mark=1，INV=1 反相为 0（Fig.24-21）。 */
uint8_t d300_uart_wave_idle(uint8_t escr)
{
    return d300_uart_wave_inv(escr) ? 0u : 1u;
}

/* 起始位：space=0，INV=1 反相为 1（Fig.24-16/17）。 */
uint8_t d300_uart_wave_start(uint8_t escr)
{
    return d300_uart_wave_inv(escr) ? 1u : 0u;
}

/* 停止位与空闲同为 mark=1，INV=1 反相为 0（Fig.24-16/17）。 */
uint8_t d300_uart_wave_stop(uint8_t escr)
{
    return d300_uart_wave_idle(escr);
}

/* 位序：异步固定 LSB first，仅同步 mode 2 且 BDS=1 为 MSB first（Table 24-6）。 */
bool d300_uart_wave_msb_first(uint8_t smr)
{
    return d300_uart_smr_msb_first(smr);
}

/* 第 idx 个数据位（idx=0..data_bits-1）：按 LSB/MSB first 抽取后按 INV 取反。 */
uint8_t d300_uart_wave_data_bit(uint16_t data, int data_bits, int idx,
                                bool msb, bool inv)
{
    int shift;
    uint8_t bit;

    if (data_bits <= 0 || idx < 0 || idx >= data_bits) {
        return 0u;
    }
    shift = msb ? (data_bits - 1 - idx) : idx;
    bit = (uint8_t)((data >> shift) & 1u);
    return inv ? (uint8_t)(bit ^ 1u) : bit;
}

/* 校验位（Fig.24-20）；PEN 不使能时返回空闲电平，使能时按 INV 取反。 */
uint8_t d300_uart_wave_parity(uint8_t smr, uint8_t escr, uint16_t data)
{
    uint8_t p;

    if (!d300_uart_fmt_parity_en(smr, escr)) {
        return d300_uart_wave_idle(escr);
    }
    p = d300_uart_fmt_parity_bit(data, d300_uart_fmt_data_bits(escr),
                                 d300_uart_fmt_parity_odd(escr));
    return d300_uart_wave_inv(escr) ? (uint8_t)(p ^ 1u) : p;
}

/* 一帧总位数（与 Round 79 帧格式口径一致）。 */
int d300_uart_wave_len(uint8_t smr, uint8_t escr)
{
    return d300_uart_fmt_frame_bits(smr, escr);
}

/* 第 pos 位（0=起始，1..data_bits=数据，数据后可选校验，其余=停止）的逻辑电平。
 * 越界或非法数据位宽返回空闲电平。 */
uint8_t d300_uart_wave_bit(uint8_t smr, uint8_t escr, uint16_t data, int pos)
{
    int data_bits = d300_uart_fmt_data_bits(escr);
    int len = d300_uart_wave_len(smr, escr);
    bool inv = d300_uart_wave_inv(escr);
    bool msb = d300_uart_wave_msb_first(smr);
    bool has_parity = d300_uart_fmt_parity_en(smr, escr);

    if (data_bits == 0 || len == 0 || pos < 0 || pos >= len) {
        return d300_uart_wave_idle(escr);
    }
    if (pos == 0) {
        return d300_uart_wave_start(escr);
    }
    if (pos <= data_bits) {
        return d300_uart_wave_data_bit(data, data_bits, pos - 1, msb, inv);
    }
    if (has_parity && pos == data_bits + 1) {
        return d300_uart_wave_parity(smr, escr, data);
    }
    return d300_uart_wave_stop(escr);
}

/* 渲染整帧逐位波形为空格分隔的 0/1 串（cap 不足安全截断）。 */
void d300_uart_wave_render(uint8_t smr, uint8_t escr, uint16_t data,
                           char *out, size_t cap)
{
    int len = d300_uart_wave_len(smr, escr);
    size_t used = 0;
    int pos;

    if (out == NULL || cap == 0) {
        return;
    }
    out[0] = '\0';
    for (pos = 0; pos < len; pos++) {
        int n = snprintf(out + used, cap - used, "%s%u",
                         pos > 0 ? " " : "",
                         (unsigned)d300_uart_wave_bit(smr, escr, data, pos));
        if (n < 0 || (size_t)n >= cap - used) {
            break;
        }
        used += (size_t)n;
    }
}

/* 设备级一次性自检：期望串与期望值独立取自 Fig.24-16/17/20/21 逐位推导，
 * 顺序与 probe_r84_uart_wave.py 一致；输出 FR-UART-WAVE-TEST ... PASS|FAIL。 */
typedef struct WaveVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint16_t data;
    const char *expect;   /* 逐位波形串 */
    int expect_len;
} WaveVec;

static const WaveVec wave_selftest_vec[] = {
    /* 8N1, 0x55, LSB first, INV=0：0 | 1 0 1 0 1 0 1 0 | 1 */
    { "8n1_0x55",          0x00u, 0x00u, 0x0055u,
      "0 1 0 1 0 1 0 1 0 1", 10 },
    /* 8N1, 0x55, INV=1：全部取反 1 | 0 1 0 1 0 1 0 1 | 0 */
    { "8n1_0x55_inv",      0x00u, 0x20u, 0x0055u,
      "1 0 1 0 1 0 1 0 1 0", 10 },
    /* 8E2, 0xFF, SBL=1, PEN=1, P=0：偶校验=0，2 停止 */
    { "8e2_0xff",          0x10u, 0x10u, 0x00FFu,
      "0 1 1 1 1 1 1 1 1 0 1 1", 12 },
    /* 7O1, 0x55, L=011(7bit), PEN=1, P=1：7 位 1010101 有 4 个 1，奇校验=1 */
    { "7o1_0x55",          0x00u, 0x1Bu, 0x0055u,
      "0 1 0 1 0 1 0 1 1 1", 10 },
    /* mode2 同步 9bit MSB first(BDS=1), 0x1FF, SBL=1(2 停止)：1+9+0+2=12 */
    { "m2_9bit_msb_2stop", 0x54u, 0x04u, 0x01FFu,
      "0 1 1 1 1 1 1 1 1 1 1 1", 12 },
    /* 5N1, 0x1A(11010), L=001(5bit), LSB first：0 1 0 1 1 | stop 1 */
    { "5n1_0x1a",          0x00u, 0x01u, 0x001Au,
      "0 0 1 0 1 1 1", 7 },
    /* 9N4, 0x155(101010101), L=100(9bit), SBL=1 + ESBL=1(4 停止) */
    { "9n4_0x155",         0x10u, 0x44u, 0x0155u,
      "0 1 0 1 0 1 0 1 0 1 1 1 1 1", 14 },
    /* 8O1 INV=1, 0x00：偶 8bit 全 0 → 奇校验=1，INV 取反 → 0 */
    { "8o1_0x00_inv",      0x00u, 0x38u, 0x0000u,
      "1 1 1 1 1 1 1 1 1 0 0", 11 },
};

void d300_uart_wave_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(wave_selftest_vec); i++) {
        const WaveVec *v = &wave_selftest_vec[i];
        char buf[96];
        int len = d300_uart_wave_len(v->smr, v->escr);
        bool ok;

        d300_uart_wave_render(v->smr, v->escr, v->data, buf, sizeof(buf));
        ok = (len == v->expect_len) && (strcmp(buf, v->expect) == 0);
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-WAVE-TEST: %s smr=0x%02x escr=0x%02x "
                      "data=0x%03x len=%d bits=[%s] expect=[%s] %s\n",
                      v->tag, v->smr, v->escr, (unsigned)v->data,
                      len, buf, v->expect, ok ? "PASS" : "FAIL");
    }
}
