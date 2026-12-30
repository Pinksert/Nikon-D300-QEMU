/*
 * d300_uart_rxtiming.c —— Round 199：FR80 MB91610 UART 自主逐位接收采样定时引擎
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.5.1 Fig.24-13（逐位接收时序）、§24.4.2 Table 24-6、
 * §24.4.4 Table 24-8、§24.4.8 BGR、§24.4.3 Table 24-7（PE/FRE）。
 *
 * 把 Round 85 的逐位 0/1 采样序列绑定到虚拟时钟采样点网格：
 *   - 每位中点采样：sample_ns[pos] = floor((2*pos+1) * bit_ns / 2)；
 *   - 一帧 = 1 起始 + 数据 5..9 + 可选校验 + 1..4 停止（共 7..15 位）；
 *   - 帧末停止位之后按 Round 85 去反相/位序/校验/停止位口径计算
 *     decoded 数据与 PE/FRE 误码位；
 *   - 默认关 D300_A_UART_RX_TIMING=1：仅开启时在 nikon_d300.c UART1 RX
 *     字节路径规划并由独立 QEMUTimer 推进采样点；默认关闭时无定时器、
 *     无日志、逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_rxtiming.h"
#include "d300_uart_ore.h"
#include "d300_uart_wave.h"
#include "d300_uart_rxwave.h"

/* 单比特时长（ns，四舍五入）：bit_ns = (1e9 + bps/2) / bps。 */
int64_t d300_uart_rxtiming_bit_ns(uint64_t bps)
{
    if (bps == 0) {
        return 0;
    }
    return (int64_t)((1000000000ULL + bps / 2) / bps);
}

int64_t d300_uart_rxtiming_sample_ns(int pos, int64_t bit_ns)
{
    if (pos < 0 || bit_ns <= 0
        || pos >= D300_UART_RXTIMING_MAX_BITS) {
        return -1;
    }
    return ((int64_t)(2 * pos + 1) * bit_ns) / 2;
}

int d300_uart_rxtiming_build(uint8_t smr, uint8_t escr, uint16_t data,
                             int64_t bit_ns, D300UartRxTiming *out)
{
    int len;
    int pos;

    if (out == NULL || bit_ns <= 0) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    len = d300_uart_wave_len(smr, escr);
    if (len < 7 || len > D300_UART_RXTIMING_MAX_BITS) {
        return 0;
    }
    out->smr = smr;
    out->escr = escr;
    out->bit_ns = bit_ns;
    out->nbits = len;
    out->frame_ns = (int64_t)len * bit_ns;
    for (pos = 0; pos < len; pos++) {
        out->bits[pos] = d300_uart_wave_bit(smr, escr, data, pos);
        out->sample_ns[pos] = d300_uart_rxtiming_sample_ns(pos, bit_ns);
    }
    out->last_sample_ns = out->sample_ns[len - 1];
    return len;
}

bool d300_uart_rxtiming_eval(uint8_t smr, uint8_t escr, const uint8_t *samples,
                             uint16_t *data_out, uint8_t *err_out)
{
    int len;

    if (samples == NULL) {
        return false;
    }
    len = d300_uart_wave_len(smr, escr);
    if (len < 7 || len > D300_UART_RXTIMING_MAX_BITS) {
        return false;
    }
    if (data_out != NULL) {
        *data_out = d300_uart_rxwave_decode(smr, escr, samples);
    }
    if (err_out != NULL) {
        *err_out = d300_uart_rxwave_errors(smr, escr, samples);
    }
    return true;
}

/* 设备级一次性自检：期望值由 Fig.24-13 / Table 24-6/7/8 独立推导，与
 * probe_r199_uart_rx_timing.py 样例表一致；输出
 * FR-UART-RXTIMING-TEST ... PASS|FAIL。bits!=NULL 的向量为误码反事实。 */
typedef struct RxTimingVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint16_t data;
    int64_t bit_ns;
    const uint8_t *neg_bits; /* NULL=按 data 生成干净帧；否则为注入采样电平 */
    int expect_bits;
    int64_t expect_sample0;
    int64_t expect_last;
    uint16_t expect_data;
    uint8_t expect_err;
} RxTimingVec;

static const uint8_t rxt_stop_low_8n1[] =
    { 0, 1, 0, 1, 0, 1, 0, 1, 0, 0 };
static const uint8_t rxt_parity_flip_8e2[] =
    { 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };

static const RxTimingVec rxtiming_selftest_vec[] = {
    /* 8N1, 0x55, 1Mbps(bit_ns=1000)：10 位，采样点 500,1500,...,9500 */
    { "8n1_0x55_1m",       0x00u, 0x00u, 0x0055u, 1000, NULL,
      10, 500, 9500, 0x0055u, 0x00u },
    /* 8N1, 0xFF, bit_ns=3125(320kbps)：sample0=floor(3125/2)=1562，
     * last=floor(19*3125/2)=29687，frame_ns=31250。 */
    { "8n1_0xff_3125ns",   0x00u, 0x00u, 0x00FFu, 3125, NULL,
      10, 1562, 29687, 0x00FFu, 0x00u },
    /* 8E2, 0xFF, 1Mbps：12 位，最后采样点 11500 */
    { "8e2_0xff_1m",       0x10u, 0x10u, 0x00FFu, 1000, NULL,
      12, 500, 11500, 0x00FFu, 0x00u },
    /* 8N1 INV, 0x55, 500kbps(bit_ns=500)：去反相解码仍为 0x55 */
    { "8n1_0x55_inv_500ns", 0x00u, 0x20u, 0x0055u, 500, NULL,
      10, 250, 4750, 0x0055u, 0x00u },
    /* 7O1, 0x55, 1Mbps：10 位（1+7+1+1） */
    { "7o1_0x55_1m",       0x00u, 0x1Bu, 0x0055u, 1000, NULL,
      10, 500, 9500, 0x0055u, 0x00u },
    /* mode2 9bit MSB first, 0x1FF, 2 停止：12 位 */
    { "m2_9bit_msb_2stop", 0x54u, 0x04u, 0x01FFu, 1000, NULL,
      12, 500, 11500, 0x01FFu, 0x00u },
    /* 5N1, 0x1A, 1Mbps：7 位，最后采样点 6500 */
    { "5n1_0x1a_1m",       0x00u, 0x01u, 0x001Au, 1000, NULL,
      7, 500, 6500, 0x001Au, 0x00u },
    /* 8O1 INV=1, 0x00, 1Mbps：11 位，去反相后数据 0 */
    { "8o1_0x00_inv_1m",   0x00u, 0x38u, 0x0000u, 1000, NULL,
      11, 500, 10500, 0x0000u, 0x00u },
    /* 反事实：8N1 停止位采到 space → FRE(0x10)，数据仍 0x55 */
    { "8n1_stop_low_neg",  0x00u, 0x00u, 0x0055u, 1000, rxt_stop_low_8n1,
      10, 500, 9500, 0x0055u, D300_UART_SSR_FRE },
    /* 反事实：8E2 校验位翻转 → PE(0x20)，数据仍 0xFF */
    { "8e2_parity_flip_neg", 0x10u, 0x10u, 0x00FFu, 1000,
      rxt_parity_flip_8e2, 12, 500, 11500, 0x00FFu, D300_UART_SSR_PE },
};

void d300_uart_rxtiming_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(rxtiming_selftest_vec); i++) {
        const RxTimingVec *v = &rxtiming_selftest_vec[i];
        D300UartRxTiming plan;
        uint8_t samples[D300_UART_RXTIMING_MAX_BITS] = { 0 };
        uint8_t err = 0;
        uint16_t dec = 0;
        int nbits;
        int64_t frame_ns;
        int64_t sample0;
        int64_t last;
        bool ok;

        if (v->neg_bits == NULL) {
            nbits = d300_uart_rxtiming_build(v->smr, v->escr, v->data,
                                             v->bit_ns, &plan);
            memcpy(samples, plan.bits, sizeof(samples));
            frame_ns = plan.frame_ns;
            sample0 = plan.nbits > 0 ? plan.sample_ns[0] : -1;
            last = plan.last_sample_ns;
        } else {
            nbits = v->expect_bits;
            memcpy(samples, v->neg_bits, (size_t)nbits);
            frame_ns = (int64_t)nbits * v->bit_ns;
            sample0 = d300_uart_rxtiming_sample_ns(0, v->bit_ns);
            last = d300_uart_rxtiming_sample_ns(nbits - 1, v->bit_ns);
            plan.smr = v->smr;
            plan.escr = v->escr;
        }
        if (nbits <= 0) {
            nbits = 0;
        } else {
            (void)d300_uart_rxtiming_eval(v->smr, v->escr, samples,
                                          &dec, &err);
        }
        ok = (nbits == v->expect_bits)
             && (sample0 == v->expect_sample0)
             && (last == v->expect_last)
             && (dec == v->expect_data)
             && (err == v->expect_err);
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXTIMING-TEST: %s smr=0x%02x escr=0x%02x "
                      "data=0x%03x bit_ns=%lld nbits=%d sample0=%lld "
                      "last=%lld frame_ns=%lld data_out=0x%03x err=0x%02x "
                      "expect_bits=%d expect_sample0=%lld expect_last=%lld "
                      "expect_data=0x%03x expect_err=0x%02x %s\n",
                      v->tag, v->smr, v->escr, (unsigned)v->data,
                      (long long)v->bit_ns, nbits, (long long)sample0,
                      (long long)last, (long long)frame_ns, (unsigned)dec,
                      err, v->expect_bits, (long long)v->expect_sample0,
                      (long long)v->expect_last, (unsigned)v->expect_data,
                      v->expect_err, ok ? "PASS" : "FAIL");
    }
}
