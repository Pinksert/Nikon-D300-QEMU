/*
 * d300_uart_wavetiming.c —— Round 190：FR80 MB91610 UART 自主逐位发送定时引擎
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.5.3 Fig.24-16/24-17（逐位发送时序）、§24.4.2 Table 24-6、
 * §24.4.4 Table 24-8、§24.6 Fig.24-21（NRZ / inverted NRZ）、§24.4.8 BGR。
 *
 * 把 Round 84 的逐位 0/1 序列按位周期展开为「同位连续位合并」的电平段：
 *   - 每段记录相对帧起点的 offset_ns、duration_ns 与 level；
 *   - 起始位 1 位 + 数据位 5..9 + 可选校验 + 1..4 停止位（共 7..15 位）；
 *   - ESCR:INV 已由 d300_uart_wave_bit() 作用于每个电平位；
 *   - 段边界（含末停止位结束）即虚拟时钟定时器到期点。
 *
 * 默认关 D300_A_UART_WAVE_TIMING=1：仅开启时在 nikon_d300.c UART1 TDR 写路径
 * 规划并由 QEMUTimer 推进；默认关闭时无定时器、无日志、逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_wavetiming.h"
#include "d300_uart_wave.h"

/* 单比特时长（ns，四舍五入）：bit_ns = (1e9 + bps/2) / bps。 */
int64_t d300_uart_wavetiming_bit_ns(uint64_t bps)
{
    if (bps == 0) {
        return 0;
    }
    return (int64_t)((1000000000ULL + bps / 2) / bps);
}

int d300_uart_wavetiming_build(uint8_t smr, uint8_t escr, uint16_t data,
                               int64_t bit_ns, D300UartWaveTiming *out)
{
    uint8_t bits[D300_UART_WAVETIMING_MAX_SEGS];
    int len;
    int pos;
    int nruns = 0;

    if (out == NULL || bit_ns <= 0) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    len = d300_uart_wave_len(smr, escr);
    if (len < 7 || len > D300_UART_WAVETIMING_MAX_SEGS) {
        return 0;
    }
    for (pos = 0; pos < len; pos++) {
        bits[pos] = d300_uart_wave_bit(smr, escr, data, pos);
        if (pos == 0 || bits[pos] != bits[pos - 1]) {
            D300UartWaveSeg *s = &out->seg[nruns++];
            s->offset_ns = (int64_t)pos * bit_ns;
            s->duration_ns = bit_ns;
            s->level = bits[pos];
        } else {
            out->seg[nruns - 1].duration_ns += bit_ns;
        }
    }
    out->bit_ns = bit_ns;
    out->nbits = len;
    out->nruns = nruns;
    out->frame_ns = (int64_t)len * bit_ns;
    return nruns;
}

int d300_uart_wavetiming_edges(const D300UartWaveTiming *plan)
{
    if (plan == NULL || plan->nruns <= 0) {
        return 0;
    }
    return plan->nruns - 1;
}

/* 设备级一次性自检：期望段串由 Fig.24-16/17/20/21 与 Table 24-6/24-8 独立
 * 推导（与 probe_r190_uart_wave_timing.py 样例表一致），输出
 * FR-UART-WAVETIMING-TEST ... PASS|FAIL。 */
typedef struct WaveTimingVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint16_t data;
    int64_t bit_ns;
    const char *expect;   /* off:dur:lvl,... 段串 */
    int expect_runs;
    int64_t expect_frame_ns;
} WaveTimingVec;

static const WaveTimingVec wave_timing_selftest_vec[] = {
    /* 8N1, 0x55, 1Mbps(bit_ns=1000)：0 1 0 1 0 1 0 1 0 1 → 10 段各 1000ns */
    { "8n1_0x55_1m",       0x00u, 0x00u, 0x0055u, 1000,
      "0:1000:0,1000:1000:1,2000:1000:0,3000:1000:1,4000:1000:0,"
      "5000:1000:1,6000:1000:0,7000:1000:1,8000:1000:0,9000:1000:1",
      10, 10000 },
    /* 8N1, 0xFF, bit_ns=3125：起始低 1 位 + 9 位高合并为 2 段 */
    { "8n1_0xff_3125ns",   0x00u, 0x00u, 0x00FFu, 3125,
      "0:3125:0,3125:28125:1", 2, 31250 },
    /* 8E2, 0xFF, bit_ns=1000：起始 1 低 + 8 数据高 + 校验低 1 + 2 停止高 */
    { "8e2_0xff_1m",       0x10u, 0x10u, 0x00FFu, 1000,
      "0:1000:0,1000:8000:1,9000:1000:0,10000:2000:1", 4, 12000 },
    /* 8N1 INV, 0x55, bit_ns=500：整体反相，起始高、交替、停止低 */
    { "8n1_0x55_inv_500ns", 0x00u, 0x20u, 0x0055u, 500,
      "0:500:1,500:500:0,1000:500:1,1500:500:0,2000:500:1,"
      "2500:500:0,3000:500:1,3500:500:0,4000:500:1,4500:500:0",
      10, 5000 },
    /* 7O1, 0x55, bit_ns=1000：起始 0 + 交替 1/0... + 奇校验 1 + 停止 1 合并 */
    { "7o1_0x55_1m",       0x00u, 0x1Bu, 0x0055u, 1000,
      "0:1000:0,1000:1000:1,2000:1000:0,3000:1000:1,4000:1000:0,"
      "5000:1000:1,6000:1000:0,7000:3000:1", 8, 10000 },
    /* mode2 9bit MSB first(BDS=1), 0x1FF, SBL=1(2 停止)：0, 9×1 + 2×1 */
    { "m2_9bit_msb_2stop", 0x54u, 0x04u, 0x01FFu, 1000,
      "0:1000:0,1000:11000:1", 2, 12000 },
    /* 5N1, 0x1A, bit_ns=1000：0 0 | 1 | 0 | 1 1 1 */
    { "5n1_0x1a_1m",       0x00u, 0x01u, 0x001Au, 1000,
      "0:2000:0,2000:1000:1,3000:1000:0,4000:3000:1", 4, 7000 },
    /* 8O1 INV=1, 0x00, bit_ns=1000：起始/数据反相为 1×9，校验 1 反相为 0 + 停止 0 */
    { "8o1_0x00_inv_1m",   0x00u, 0x38u, 0x0000u, 1000,
      "0:9000:1,9000:2000:0", 2, 11000 },
};

static void wave_timing_format(const D300UartWaveTiming *plan, char *out,
                               size_t cap)
{
    size_t used = 0;
    int i;

    if (out == NULL || cap == 0) {
        return;
    }
    out[0] = '\0';
    for (i = 0; i < plan->nruns; i++) {
        int n = snprintf(out + used, cap - used, "%s%lld:%lld:%u",
                         i > 0 ? "," : "",
                         (long long)plan->seg[i].offset_ns,
                         (long long)plan->seg[i].duration_ns,
                         (unsigned)plan->seg[i].level);
        if (n < 0 || (size_t)n >= cap - used) {
            break;
        }
        used += (size_t)n;
    }
}

void d300_uart_wavetiming_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(wave_timing_selftest_vec); i++) {
        const WaveTimingVec *v = &wave_timing_selftest_vec[i];
        D300UartWaveTiming plan;
        char buf[256];
        int nruns;
        bool ok;

        nruns = d300_uart_wavetiming_build(v->smr, v->escr, v->data,
                                           v->bit_ns, &plan);
        wave_timing_format(&plan, buf, sizeof(buf));
        ok = (nruns == v->expect_runs)
             && (plan.frame_ns == v->expect_frame_ns)
             && (strcmp(buf, v->expect) == 0);
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-WAVETIMING-TEST: %s smr=0x%02x escr=0x%02x "
                      "data=0x%03x bit_ns=%lld bits=%d runs=%d edges=%d "
                      "frame_ns=%lld segs=[%s] expect=[%s] %s\n",
                      v->tag, v->smr, v->escr, (unsigned)v->data,
                      (long long)v->bit_ns, plan.nbits, nruns,
                      d300_uart_wavetiming_edges(&plan),
                      (long long)plan.frame_ns, buf, v->expect,
                      ok ? "PASS" : "FAIL");
    }
}