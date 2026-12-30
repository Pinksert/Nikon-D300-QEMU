/*
 * d300_uart_rxline.c —— Round 206：FR80 MB91610 UART 连续异步接收线路模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
 * Ch.24 §24.5.1 Fig.24-13（接收时序/起始边沿与位中点采样）、
 * §24.4.2 Table 24-6、§24.4.4 Table 24-8、§24.4.3 Table 24-7、§24.4.8 BGR。
 *
 * 默认关 D300_A_UART_RX_LINE=1：仅在开启时于 nikon_d300.c UART1 RX 字节
 * 路径构造虚拟连续线路并输出 RX-LINE PLAN/SAMPLE/FRAME 诊断；默认关闭时
 * 不执行任何新函数、无日志、无新定时器、逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_rxline.h"
#include "d300_uart_rxtiming.h"
#include "d300_uart_wave.h"
#include "d300_uart_wavetiming.h"

void d300_uart_rxline_init(D300UartRxLine *line, uint8_t smr, uint8_t escr,
                           int64_t bit_ns)
{
    if (line == NULL) {
        return;
    }
    memset(line, 0, sizeof(*line));
    line->initialized = true;
    line->smr = smr;
    line->escr = escr;
    line->bit_ns = bit_ns;
    line->idle_level = d300_uart_wave_idle(escr);
    line->start_level = d300_uart_wave_start(escr);
}

bool d300_uart_rxline_add_seg(D300UartRxLine *line, int64_t duration_ns,
                              uint8_t level)
{
    if (line == NULL || !line->initialized || duration_ns <= 0
        || level > 1u) {
        return false;
    }
    if (line->nsegs > 0
        && line->seg[line->nsegs - 1].level == level) {
        line->seg[line->nsegs - 1].duration_ns += duration_ns;
        line->total_ns += duration_ns;
        return true;
    }
    if (line->nsegs >= D300_UART_RXLINE_MAX_SEGS) {
        return false;
    }
    line->seg[line->nsegs].offset_ns = line->total_ns;
    line->seg[line->nsegs].duration_ns = duration_ns;
    line->seg[line->nsegs].level = level;
    line->nsegs++;
    line->total_ns += duration_ns;
    return true;
}

int d300_uart_rxline_append(D300UartRxLine *line, uint8_t smr, uint8_t escr,
                            uint16_t data, int64_t bit_ns, int64_t idle_ns)
{
    D300UartWaveTiming frame;
    int nruns;
    int i;

    if (line == NULL || bit_ns <= 0 || idle_ns < 0) {
        return -1;
    }
    if (!line->initialized) {
        d300_uart_rxline_init(line, smr, escr, bit_ns);
    } else if (line->smr != smr || line->escr != escr
               || line->bit_ns != bit_ns) {
        return -1;
    }
    if (idle_ns > 0
        && !d300_uart_rxline_add_seg(line, idle_ns, line->idle_level)) {
        return -1;
    }
    nruns = d300_uart_wavetiming_build(smr, escr, data, bit_ns, &frame);
    if (nruns <= 0) {
        return -1;
    }
    for (i = 0; i < nruns; i++) {
        if (!d300_uart_rxline_add_seg(line, frame.seg[i].duration_ns,
                                      frame.seg[i].level)) {
            return -1;
        }
    }
    return line->nsegs;
}

int d300_uart_rxline_build(uint8_t smr, uint8_t escr, uint16_t data,
                           int64_t bit_ns, int64_t idle_ns,
                           D300UartRxLine *out)
{
    int nsegs;

    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    nsegs = d300_uart_rxline_append(out, smr, escr, data, bit_ns, idle_ns);
    if (nsegs <= 0) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    return nsegs;
}

int d300_uart_rxline_level_at(const D300UartRxLine *line, int64_t t_ns)
{
    int i;

    if (line == NULL || !line->initialized || line->nsegs <= 0) {
        return -1;
    }
    if (t_ns < 0 || t_ns >= line->total_ns) {
        return line->idle_level;
    }
    for (i = 0; i < line->nsegs; i++) {
        const D300UartRxLineSeg *s = &line->seg[i];
        if (t_ns < s->offset_ns + s->duration_ns) {
            return s->level;
        }
    }
    return line->idle_level;
}

int64_t d300_uart_rxline_rx_bit_ns(int64_t bit_ns, int32_t clk_ppm)
{
    int64_t delta;

    if (bit_ns <= 0) {
        return 0;
    }
    delta = (bit_ns * (int64_t)clk_ppm) / 1000000;
    if (bit_ns + delta <= 0) {
        return 0;
    }
    return bit_ns + delta;
}

bool d300_uart_rxline_detect_start(const D300UartRxLine *line,
                                   int64_t from_ns, int64_t min_active_ns,
                                   int64_t *edge_ns_out)
{
    uint8_t prev_level;
    int i;

    if (line == NULL || !line->initialized || line->nsegs <= 0
        || edge_ns_out == NULL) {
        return false;
    }
    if (min_active_ns < 0) {
        min_active_ns = 0;
    }
    for (i = 0; i < line->nsegs; i++) {
        const D300UartRxLineSeg *s = &line->seg[i];
        int64_t active_ns;

        prev_level = (i == 0) ? line->idle_level : line->seg[i - 1].level;
        if (s->offset_ns < from_ns) {
            continue;
        }
        if (s->level != line->start_level || prev_level != line->idle_level) {
            continue;
        }
        active_ns = s->duration_ns;
        if (active_ns < min_active_ns) {
            continue;
        }
        *edge_ns_out = s->offset_ns;
        return true;
    }
    return false;
}

int d300_uart_rxline_receive(const D300UartRxLine *line, int64_t from_ns,
                             int64_t min_active_ns, int32_t clk_ppm,
                             D300UartRxLineRx *out)
{
    int nbits;
    int64_t edge_ns = 0;
    int64_t rx_bit_ns;
    int pos;

    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (line == NULL || !line->initialized || line->bit_ns <= 0) {
        return 0;
    }
    nbits = d300_uart_wave_len(line->smr, line->escr);
    if (nbits < 7 || nbits > D300_UART_RXLINE_MAX_BITS) {
        return 0;
    }
    if (!d300_uart_rxline_detect_start(line, from_ns, min_active_ns,
                                       &edge_ns)) {
        return 0;
    }
    out->start_found = true;
    out->edge_ns = edge_ns;
    rx_bit_ns = d300_uart_rxline_rx_bit_ns(line->bit_ns, clk_ppm);
    if (rx_bit_ns <= 0) {
        out->start_rejected = true;
        return 0;
    }
    out->rx_bit_ns = rx_bit_ns;
    out->nbits = nbits;
    for (pos = 0; pos < nbits; pos++) {
        int64_t off = rx_bit_ns / 2 + (int64_t)pos * rx_bit_ns;
        int lvl = d300_uart_rxline_level_at(line, edge_ns + off);

        out->sample_ns[pos] = off;
        out->samples[pos] = (uint8_t)lvl;
    }
    /* Fig.24-13：起始位中点仍须为起始电平，否则判为伪起始并丢弃。 */
    if (out->samples[0] != line->start_level) {
        out->start_rejected = true;
        out->nbits = 0;
        return 0;
    }
    (void)d300_uart_rxtiming_eval(line->smr, line->escr, out->samples,
                                  &out->data, &out->err);
    return nbits;
}

/* ---------------- 设备级自检：手册样例 + 毛刺/时钟反事实 ---------------- */

typedef struct RxLineVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint16_t data;
    int64_t bit_ns;
    int64_t idle_ns;
    int32_t ppm;
    int64_t min_active_ns;
    bool glitch_mode;
    int64_t glitch_ns;
    int64_t glitch_gap_ns;
    int expect_rc;
    int64_t expect_edge;
    bool expect_rejected;
    int expect_nbits;
    uint16_t expect_data;
    uint8_t expect_err;
    bool second;
    uint16_t data2;
    int64_t expect_edge2;
    uint16_t expect_data2;
    uint8_t expect_err2;
} RxLineVec;

static const RxLineVec rxline_selftest_vec[] = {
    /* 8 条干净帧样例：idle_ns=bit_ns，起始边沿在 idle_ns 处 */
    { "8n1_0x55_1m", 0x00u, 0x00u, 0x0055u, 1000, 1000, 0, 500,
      false, 0, 0, 10, 1000, false, 10, 0x0055u, 0x00u,
      false, 0, 0, 0, 0 },
    { "8n1_0xff_3125ns", 0x00u, 0x00u, 0x00FFu, 3125, 3125, 0, 1562,
      false, 0, 0, 10, 3125, false, 10, 0x00FFu, 0x00u,
      false, 0, 0, 0, 0 },
    { "8e2_0xff_1m", 0x10u, 0x10u, 0x00FFu, 1000, 1000, 0, 500,
      false, 0, 0, 12, 1000, false, 12, 0x00FFu, 0x00u,
      false, 0, 0, 0, 0 },
    { "8n1_0x55_inv_500ns", 0x00u, 0x20u, 0x0055u, 500, 500, 0, 250,
      false, 0, 0, 10, 500, false, 10, 0x0055u, 0x00u,
      false, 0, 0, 0, 0 },
    { "7o1_0x55_1m", 0x00u, 0x1Bu, 0x0055u, 1000, 1000, 0, 500,
      false, 0, 0, 10, 1000, false, 10, 0x0055u, 0x00u,
      false, 0, 0, 0, 0 },
    { "m2_9bit_msb_2stop", 0x54u, 0x04u, 0x01FFu, 1000, 1000, 0, 500,
      false, 0, 0, 12, 1000, false, 12, 0x01FFu, 0x00u,
      false, 0, 0, 0, 0 },
    { "5n1_0x1a_1m", 0x00u, 0x01u, 0x001Au, 1000, 1000, 0, 500,
      false, 0, 0, 7, 1000, false, 7, 0x001Au, 0x00u,
      false, 0, 0, 0, 0 },
    { "8o1_0x00_inv_1m", 0x00u, 0x38u, 0x0000u, 1000, 1000, 0, 500,
      false, 0, 0, 11, 1000, false, 11, 0x0000u, 0x00u,
      false, 0, 0, 0, 0 },
    /* 连续线路：两帧背靠背（各含 1 bit 空闲），顺序解码 0x55 / 0xAA */
    { "two_frames_cont", 0x00u, 0x00u, 0x0055u, 1000, 1000, 0, 500,
      false, 0, 0, 10, 1000, false, 10, 0x0055u, 0x00u,
      true, 0x00AAu, 12000, 0x00AAu, 0x00u },
    /* 毛刺过滤：idle 1000 + 300ns 毛刺 + idle 1700 + 帧自 3000 起 */
    { "glitch_filtered", 0x00u, 0x00u, 0x0055u, 1000, 1000, 0, 500,
      true, 300, 1700, 10, 3000, false, 10, 0x0055u, 0x00u,
      false, 0, 0, 0, 0 },
    /* 反事实：min_active=0 时误锁毛刺边沿 1000，起始位中点 1500 为 idle → 拒绝 */
    { "glitch_unfiltered_neg", 0x00u, 0x00u, 0x0055u, 1000, 1000, 0, 0,
      true, 300, 1700, 0, 1000, true, 0, 0x0000u, 0x00u,
      false, 0, 0, 0, 0 },
    /* 反事实：接收端 +20% 时钟偏差（rx_bit_ns=1200），采样漂移致 0x55→0xEB */
    { "clock_skew_pos_neg", 0x00u, 0x00u, 0x0055u, 1000, 1000, 200000, 500,
      false, 0, 0, 10, 1000, false, 10, 0x00EBu, 0x00u,
      false, 0, 0, 0, 0 },
    /* 反事实：接收端 -20% 时钟偏差（rx_bit_ns=800），采样漂移致 0x55→0x29 */
    { "clock_skew_neg_neg", 0x00u, 0x00u, 0x0055u, 1000, 1000, -200000, 500,
      false, 0, 0, 10, 1000, false, 10, 0x0029u, 0x00u,
      false, 0, 0, 0, 0 },
};

static int rxline_build_vec(const RxLineVec *v, D300UartRxLine *line)
{
    memset(line, 0, sizeof(*line));
    if (v->glitch_mode) {
        int nsegs;

        d300_uart_rxline_init(line, v->smr, v->escr, v->bit_ns);
        if (!d300_uart_rxline_add_seg(line, v->idle_ns, line->idle_level)
            || !d300_uart_rxline_add_seg(line, v->glitch_ns,
                                         line->start_level)
            || !d300_uart_rxline_add_seg(line, v->glitch_gap_ns,
                                         line->idle_level)) {
            return 0;
        }
        nsegs = d300_uart_rxline_append(line, v->smr, v->escr, v->data,
                                        v->bit_ns, 0);
        return nsegs > 0 ? nsegs : 0;
    }
    if (d300_uart_rxline_build(v->smr, v->escr, v->data, v->bit_ns,
                               v->idle_ns, line) <= 0) {
        return 0;
    }
    if (v->second
        && d300_uart_rxline_append(line, v->smr, v->escr, v->data2,
                                   v->bit_ns, v->idle_ns) <= 0) {
        return 0;
    }
    return line->nsegs;
}

void d300_uart_rxline_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(rxline_selftest_vec); i++) {
        const RxLineVec *v = &rxline_selftest_vec[i];
        D300UartRxLine line;
        D300UartRxLineRx rx;
        D300UartRxLineRx rx2;
        int rc;
        int rc2 = 0;
        int built;
        bool ok;

        memset(&rx, 0, sizeof(rx));
        memset(&rx2, 0, sizeof(rx2));
        built = rxline_build_vec(v, &line);
        rc = built > 0
            ? d300_uart_rxline_receive(&line, 0, v->min_active_ns, v->ppm, &rx)
            : 0;
        if (v->second && rc > 0) {
            int64_t from = rx.edge_ns + (int64_t)rc * v->bit_ns;

            rc2 = d300_uart_rxline_receive(&line, from, v->min_active_ns,
                                           v->ppm, &rx2);
        }
        ok = built > 0 && rc == v->expect_rc
             && rx.start_rejected == v->expect_rejected
             && rx.edge_ns == v->expect_edge;
        if (v->expect_rc > 0) {
            ok = ok && rx.edge_ns == v->expect_edge
                 && rc == v->expect_nbits
                 && rx.data == v->expect_data && rx.err == v->expect_err;
        }
        if (v->second) {
            ok = ok && rc2 == v->expect_nbits
                 && rx2.edge_ns == v->expect_edge2
                 && rx2.data == v->expect_data2
                 && rx2.err == v->expect_err2;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RXLINE-TEST: tag=%s smr=0x%02x escr=0x%02x "
                      "data=0x%03x bit_ns=%lld idle_ns=%lld ppm=%d "
                      "min_active=%lld rc=%d exp_rc=%d edge=%lld "
                      "exp_edge=%lld rejected=%d exp_rejected=%d nbits=%d "
                      "exp_nbits=%d data_out=0x%03x exp_data=0x%03x "
                      "err=0x%02x exp_err=0x%02x rc2=%d edge2=%lld "
                      "data2=0x%03x err2=0x%02x %s\n",
                      v->tag, v->smr, v->escr, (unsigned)v->data,
                      (long long)v->bit_ns, (long long)v->idle_ns, v->ppm,
                      (long long)v->min_active_ns, rc, v->expect_rc,
                      (long long)rx.edge_ns, (long long)v->expect_edge,
                      (int)rx.start_rejected, (int)v->expect_rejected,
                      rx.nbits, v->expect_nbits, (unsigned)rx.data,
                      (unsigned)v->expect_data, (unsigned)rx.err,
                      (unsigned)v->expect_err, rc2, (long long)rx2.edge_ns,
                      (unsigned)rx2.data, (unsigned)rx2.err,
                      ok ? "PASS" : "FAIL");
    }
}
