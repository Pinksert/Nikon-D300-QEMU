/*
 * d300_a_uart_diag.c —— D300 A 段 UART 诊断/波形/时序辅助（自 d300_a_uart.c 拆分）
 */
#include "qemu/osdep.h"
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "exec/address-spaces.h"
#include "cpu.h"
#include <sys/socket.h>
#include <sys/un.h>
#include "d300_env.h"
#include "d300_uart_ore.h"
#include "d300_uart_tx.h"
#include "d300_uart_fmt.h"
#include "d300_uart_fcr.h"
#include "d300_uart_dualfifo.h"
#include "d300_uart_rxovf.h"
#include "d300_uart_txfifo_bind.h"
#include "d300_uart_smr.h"
#include "d300_uart_frii.h"
#include "d300_uart_rtx.h"
#include "d300_uart_wave.h"
#include "d300_uart_wavetiming.h"
#include "d300_uart_rxtiming.h"
#include "d300_uart_rxline.h"
#include "d300_uart_rxwave.h"
#include "d300_uart_scr.h"
#include "d300_uart_sync.h"
#include "d300_uart_sync_sck.h"
#include "d300_uart3_ipc.h"
#include "d300_uart3_frame.h"
#include "d300_uart3_rxgate.h"
#include "d300_a_uart.h"



void d300_a_uart_fbyte_diag(D300AUart *u, const char *event)
{
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    int fsel = (fcr1 & 0x01u) ? 1 : 0;
    int fbyte = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
    int cnt = d300_a_uart_rx_count(u);
    bool eq = d300_a_uart_fbyte_rx_fire(u, cnt);

    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: FBYTE-TRIG %s cnt=%d fbyte=%d "
                  "fcr0=0x%02x fcr1=0x%02x fsel=%d match=%s fires=%u\n",
                  (unsigned long long)u->base, event, cnt, fbyte, fcr0, fcr1,
                  fsel, eq ? "eq" : "ne", (unsigned)u->fbyte_fires);
}

/* Round 82：FR80 MB91610 §24.14.2 / §24.21.11 Table 24-47 FRIIE 8 时钟
 * 接收空闲诊断行。仅在启用新模型（u->frii）时由 UART1 FCR/FBYTE 写路径
 * 调用，输出纯函数全部输入与结果，供探针逐行确定性重放；默认关路径不调用。 */
void d300_a_uart_frii_diag(D300AUart *u, const char *event)
{
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    int fsel = d300_uart_fcr_rx_fifo(fcr1);
    int target = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
    int cnt = d300_a_uart_rx_count(u);
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t bps = d300_a_uart_bps(u);
    int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
    int64_t dt = now - u->frii_last_ns;
    int idle_clocks = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;
    bool en = d300_uart_fcr_rx_enabled(fcr0, fcr1);
    bool frii_en = d300_uart_frii_enabled(fcr1);
    bool match = d300_uart_frii_match_rdrf(cnt, target);
    bool idle_rdrf = d300_uart_frii_idle_rdrf(fcr1, cnt, target, idle_clocks);
    bool rdrf = d300_uart_frii_rdrf(fcr1, cnt, target, idle_clocks);

    if (idle_clocks > 255) {
        idle_clocks = 255; /* 诊断行上限钳位，纯函数判 >=8 不受影响 */
    }
    /* 接收中断 SCR:RIE 位偏移沿用固件实测、未在本模型强行接管；
     * rx_irq 纯函数由 selftest 显式 rie 输入确定性覆盖，诊断行仅记录 RDRF 置位。 */
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: FRII-STATE %s fcr1=0x%02x fcr0=0x%02x "
                  "cnt=%d target=%d idle=%d en=%d frii=%d match=%d "
                  "idle_rdrf=%d rdrf=%d\n",
                  (unsigned long long)u->base, event, fcr1, fcr0,
                  cnt, target, idle_clocks, en ? 1 : 0, frii_en ? 1 : 0,
                  match ? 1 : 0, idle_rdrf ? 1 : 0, rdrf ? 1 : 0);
}

/* Round 242：FRIIE 连续事件时间线诊断。仅在 u->frii_timeline 时调用；
 * 用虚拟时钟差推进空闲计数，输出全部状态供探针逐事件重放；不改数据路径。 */
void d300_a_uart_frii_tl_advance(D300AUart *u)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t bps = d300_a_uart_bps(u);
    int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
    int64_t dt = now - u->frii_tl_last_ns;
    int clocks = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;

    if (clocks > 255) {
        clocks = 255;
    }
    d300_uart_frii_tl_tick(&u->frii_tl, clocks);
    u->frii_tl_last_ns = now;
}

void d300_a_uart_frii_tl_emit(D300AUart *u, const char *event)
{
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: FRII-TIMELINE ev=%s fcr1=0x%02x "
                  "fcr0=0x%02x target=%d cnt=%d idle=%d rie=%d en=%d "
                  "rdrf=%d irq=%d evcnt=%u\n",
                  (unsigned long long)u->base, event,
                  u->frii_tl.fcr1, u->frii_tl.fcr0, u->frii_tl.target,
                  u->frii_tl.rx_cnt, u->frii_tl.idle_clocks,
                  u->frii_tl.rie ? 1 : 0, u->frii_tl.rx_enabled ? 1 : 0,
                  u->frii_tl.rdrf ? 1 : 0, u->frii_tl.irq ? 1 : 0,
                  u->frii_tl.events);
}

void d300_a_uart_frii_tl_on_rx(D300AUart *u)
{
    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_rx(&u->frii_tl, d300_a_uart_rx_count(u));
    u->frii_tl_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    d300_a_uart_frii_tl_emit(u, "rx");
}

void d300_a_uart_frii_tl_on_rdr(D300AUart *u)
{
    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_rdr(&u->frii_tl, d300_a_uart_rx_count(u));
    d300_a_uart_frii_tl_emit(u, "rdr");
}

void d300_a_uart_frii_tl_on_fcr(D300AUart *u, hwaddr a, uint8_t b)
{
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    int fsel = d300_uart_fcr_rx_fifo(fcr1);
    int target = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
    bool clear = (a == 0x0f)
        && (b & (u->fifo_fbyte ? 0x0cu : 0x04u)) != 0;
    bool rie = d300_uart_scr_rie(u->regs[2]);

    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_config(&u->frii_tl, fcr0, fcr1, target,
                             d300_a_uart_rx_count(u), clear);
    d300_uart_frii_tl_set_rie(&u->frii_tl, rie);
    d300_a_uart_frii_tl_emit(u, a == 0x0f ? "fcr0" : "fcr1");
}

/* Round 83：FR80 MB91610 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 /
 * §24.21.10 Table 24-46 FSET/FLD/FLST 发送 FIFO 重传控制诊断行。
 * 仅在启用新模型（u->rtx）时由 UART1 FCR/TDR 写路径调用，输出纯函数
 * 全部输入与结果，供探针逐行确定性重放；默认关路径不调用。 */
void d300_a_uart_rtx_diag(D300AUart *u, const char *event)
{
    uint8_t fcr1 = u->regs[0x0e];
    uint8_t fcr0 = u->regs[0x0f];

    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RTX-STATE %s fcr1=0x%02x fcr0=0x%02x "
                  "tx_fifo=%d fe_on=%d flste=%d fdrq=%d tx_irq=%d "
                  "fset=%d fld=%d flst_wr=%d sv=%d rp=%d wp=%d srp=%d "
                  "clr_flst=%d clr_fcl=%d flst=%d rp_out=%d\n",
                  (unsigned long long)u->base, event, fcr1, fcr0,
                  d300_uart_rtx_tx_fifo(fcr1),
                  d300_uart_rtx_tx_fe_on(fcr0, fcr1) ? 1 : 0,
                  d300_uart_rtx_flste_enabled(fcr1) ? 1 : 0,
                  d300_uart_rtx_fdrq(fcr1) ? 1 : 0,
                  d300_uart_rtx_tx_irq(fcr1) ? 1 : 0,
                  (fcr0 & D300_UART_FCR0_FSET) ? 1 : 0,
                  (fcr0 & D300_UART_FCR0_FLD) ? 1 : 0,
                  (fcr0 & D300_UART_FCR0_FLST) ? 1 : 0,
                  u->rtx_saved_valid, u->rtx_rp, u->rtx_wp, u->rtx_saved_rp,
                  d300_uart_rtx_flst_clr(fcr0, u->rtx_flst) ? 1 : 0,
                  d300_uart_rtx_flst_clr_on_fcl(fcr0, fcr1,
                                                u->rtx_flst) ? 1 : 0,
                  u->rtx_flst ? 1 : 0, u->rtx_rp);
}

/* Round 84：FR80 MB91610 §24.5.3 Fig.24-16/17 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.6 Fig.24-21 逐位 TX NRZ 波形诊断行。
 * 仅在启用新模型（u->wave）且 UART1 TDR 写路径调用，输出纯函数全部输入与
 * 逐位波形，供探针逐行确定性重放；默认关路径不调用。 */
void d300_a_uart_wave_diag(D300AUart *u, uint8_t data)
{
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    char bits[96];

    d300_uart_wave_render(smr, escr, data, bits, sizeof(bits));
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: WAVE-STATE smr=0x%02x escr=0x%02x "
                  "data=0x%02x len=%d idle=%d start=%d stop=%d inv=%d msb=%d "
                  "bits=[%s]\n",
                  (unsigned long long)u->base, smr, escr, data,
                  d300_uart_wave_len(smr, escr),
                  d300_uart_wave_idle(escr), d300_uart_wave_start(escr),
                  d300_uart_wave_stop(escr),
                  d300_uart_wave_inv(escr) ? 1 : 0,
                  d300_uart_wave_msb_first(smr) ? 1 : 0, bits);
}

/* Round 190：FR80 MB91610 Ch.24 §24.5.3 Fig.24-16/17 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.6 Fig.24-21 / §24.4.8 自主逐位 TX 定时引擎。
 * 仅在 D300_A_UART_WAVE_TIMING=1 且 UART1 TDR 写路径调用；按 BGR 波特率
 * 规划连续电平段并由 QEMUTimer 在虚拟时钟段边界推进，默认关无新定时器。 */
void d300_a_uart_wavetiming_cancel(D300AUart *u)
{
    if (u->wt_timer) {
        timer_del(u->wt_timer);
    }
    u->wt_active = false;
    u->wt_idx = 0;
    u->wt_start_ns = 0;
}

void d300_a_uart_wavetiming_cb(void *opaque)
{
    D300AUart *u = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    int next_idx;

    if (!u->wt_active) {
        return;
    }
    next_idx = u->wt_idx + 1;
    if (next_idx < u->wt.nruns) {
        const D300UartWaveSeg *s = &u->wt.seg[next_idx];
        int64_t due = u->wt_start_ns + s->offset_ns;
        int64_t end_due = due + s->duration_ns;

        u->wt_idx = next_idx;
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING SEG idx=%d off=%lld "
                      "dur=%lld due=%lld now=%lld lvl=%u\n",
                      (unsigned long long)u->base, next_idx,
                      (long long)s->offset_ns, (long long)s->duration_ns,
                      (long long)due, (long long)now, (unsigned)s->level);
        timer_mod(u->wt_timer, end_due);
    } else {
        int64_t due = u->wt_start_ns + u->wt.frame_ns;

        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING END idx=%d off=%lld "
                      "due=%lld now=%lld\n",
                      (unsigned long long)u->base, next_idx,
                      (long long)u->wt.frame_ns, (long long)due,
                      (long long)now);
        u->wt_active = false;
    }
}

void d300_a_uart_wavetiming_start(D300AUart *u, uint8_t data)
{
    D300UartWaveTiming plan;
    const D300UartWaveSeg *s0;
    uint64_t bps;
    int64_t bit_ns;
    int nruns;
    int64_t now;

    if (!u->wave_timing || !u->wt_timer || u->reg_size < 16) {
        return;
    }
    if (u->wt_active) {
        timer_del(u->wt_timer);
        u->wt_active = false;
    }
    bps = d300_a_uart_bps(u);
    if (bps == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=0\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr);
        return;
    }
    bit_ns = d300_uart_wavetiming_bit_ns(bps);
    nruns = d300_uart_wavetiming_build(u->regs[3], u->regs[1], data,
                                       bit_ns, &plan);
    if (nruns <= 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=%llu bit_ns=%lld invalid\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr,
                      (unsigned long long)bps, (long long)bit_ns);
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    u->wt = plan;
    u->wt_idx = 0;
    u->wt_start_ns = now;
    u->wt_active = true;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: WAVE-TIMING PLAN data=0x%02x "
                  "smr=0x%02x escr=0x%02x bgr=0x%04x clk=%llu bps=%llu "
                  "bit_ns=%lld bits=%d runs=%d edges=%d frame_ns=%lld "
                  "start=%lld\n",
                  (unsigned long long)u->base, data, u->regs[3], u->regs[1],
                  (unsigned)u->bgr, (unsigned long long)u->clk_hz,
                  (unsigned long long)bps, (long long)bit_ns, u->wt.nbits,
                  u->wt.nruns, d300_uart_wavetiming_edges(&u->wt),
                  (long long)u->wt.frame_ns, (long long)now);
    s0 = &u->wt.seg[0];
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: WAVE-TIMING SEG idx=0 off=%lld "
                  "dur=%lld due=%lld now=%lld lvl=%u\n",
                  (unsigned long long)u->base, (long long)s0->offset_ns,
                  (long long)s0->duration_ns, (long long)now,
                  (long long)now, (unsigned)s0->level);
    timer_mod(u->wt_timer, now + s0->duration_ns);
}

/* Round 199：FR80 MB91610 Ch.24 §24.5.1 Fig.24-13 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.4.8 BGR 自主逐位 RX 采样定时引擎。仅在
 * D300_A_UART_RX_TIMING=1 且 UART1 RX 字节路径调用；按 BGR 波特率在每帧
 * 逐位中点规划虚拟时钟采样点并由 QEMUTimer 推进，默认关无新定时器。 */
void d300_a_uart_rxtiming_cancel(D300AUart *u)
{
    if (u->rt_timer) {
        timer_del(u->rt_timer);
    }
    u->rt_active = false;
    u->rt_idx = 0;
    u->rt_start_ns = 0;
}

void d300_a_uart_rxtiming_cb(void *opaque)
{
    D300AUart *u = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    if (!u->rt_active) {
        return;
    }
    if (u->rt_idx < u->rt.nbits) {
        int idx = u->rt_idx;
        int64_t due = u->rt_start_ns + u->rt.sample_ns[idx];

        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING SAMPLE idx=%d off=%lld "
                      "due=%lld now=%lld lvl=%u\n",
                      (unsigned long long)u->base, idx,
                      (long long)u->rt.sample_ns[idx], (long long)due,
                      (long long)now, (unsigned)u->rt.bits[idx]);
        u->rt_idx++;
        if (u->rt_idx < u->rt.nbits) {
            timer_mod(u->rt_timer,
                      u->rt_start_ns + u->rt.sample_ns[u->rt_idx]);
        } else {
            timer_mod(u->rt_timer, u->rt_start_ns + u->rt.frame_ns);
        }
    } else {
        uint16_t dec = 0;
        uint8_t err = 0;
        int64_t due = u->rt_start_ns + u->rt.frame_ns;

        (void)d300_uart_rxtiming_eval(u->rt.smr, u->rt.escr, u->rt.bits,
                                      &dec, &err);
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING END idx=%d off=%lld "
                      "due=%lld now=%lld data=0x%03x err=0x%02x\n",
                      (unsigned long long)u->base, u->rt_idx,
                      (long long)u->rt.frame_ns, (long long)due,
                      (long long)now, (unsigned)dec, (unsigned)err);
        u->rt_active = false;
    }
}

void d300_a_uart_rxtiming_start(D300AUart *u, uint8_t data)
{
    D300UartRxTiming plan;
    uint64_t bps;
    int64_t bit_ns;
    int nbits;
    int64_t now;

    if (!u->rx_timing || !u->rt_timer || u->reg_size < 16) {
        return;
    }
    if (u->rt_active) {
        int64_t off = u->rt_idx < u->rt.nbits
            ? u->rt.sample_ns[u->rt_idx] : u->rt.frame_ns;
        timer_del(u->rt_timer);
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING ABORT idx=%d off=%lld "
                      "data=0x%02x\n",
                      (unsigned long long)u->base, u->rt_idx, (long long)off,
                      data);
        u->rt_active = false;
    }
    bps = d300_a_uart_bps(u);
    if (bps == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=0\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr);
        return;
    }
    bit_ns = d300_uart_rxtiming_bit_ns(bps);
    nbits = d300_uart_rxtiming_build(u->regs[3], u->regs[1], data,
                                     bit_ns, &plan);
    if (nbits <= 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=%llu bit_ns=%lld invalid\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr,
                      (unsigned long long)bps, (long long)bit_ns);
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    u->rt = plan;
    u->rt_idx = 0;
    u->rt_start_ns = now;
    u->rt_active = true;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RX-TIMING PLAN data=0x%02x "
                  "smr=0x%02x escr=0x%02x bgr=0x%04x clk=%llu bps=%llu "
                  "bit_ns=%lld bits=%d frame_ns=%lld sample0=%lld last=%lld "
                  "start=%lld\n",
                  (unsigned long long)u->base, data, u->rt.smr, u->rt.escr,
                  (unsigned)u->bgr, (unsigned long long)u->clk_hz,
                  (unsigned long long)bps, (long long)bit_ns, u->rt.nbits,
                  (long long)u->rt.frame_ns,
                  (long long)u->rt.sample_ns[0],
                  (long long)u->rt.last_sample_ns, (long long)now);
    timer_mod(u->rt_timer, now + u->rt.sample_ns[0]);
}

/* Round 204：FR80 MB91610 Ch.24 §24.5.1 Fig.24-13 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.4.8 BGR 连续异步 RX 线路诊断模型。仅在
 * D300_A_UART_RX_LINE=1 且 UART1 RX 字节路径调用；把每个 RX 字节展开为
 * 「1 bit 空闲 + 逐位电平帧」的虚拟连续线路，检测空闲→起始边沿、以
 * min_active=bit_ns/2 抑制短毛刺，并按接收端位周期（含 CLK_PPM 偏差）
 * 逐位中点采样解码；默认关不调用、无日志、零改动。 */
void d300_a_uart_rxline_diag(D300AUart *u, uint8_t data)
{
    D300UartRxLine line;
    D300UartRxLineRx rx;
    uint64_t bps;
    int64_t bit_ns;
    int64_t min_active_ns;
    int64_t frame_abs;
    int64_t edge_abs;
    int64_t total_abs;
    int nsegs;
    int rc;
    int pos;
    uint32_t idx;

    if (!u->rx_line || u->reg_size < 16) {
        return;
    }
    bps = d300_a_uart_bps(u);
    if (bps == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE SKIP data=0x%02x "
                      "bgr=0x%04x bps=0\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr);
        return;
    }
    bit_ns = d300_uart_wavetiming_bit_ns(bps);
    nsegs = d300_uart_rxline_build(u->regs[3], u->regs[1], data, bit_ns,
                                   bit_ns, &line);
    if (nsegs <= 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE SKIP data=0x%02x "
                      "smr=0x%02x escr=0x%02x bit_ns=%lld invalid\n",
                      (unsigned long long)u->base, data, u->regs[3],
                      u->regs[1], (long long)bit_ns);
        return;
    }
    min_active_ns = bit_ns / 2;
    memset(&rx, 0, sizeof(rx));
    rc = d300_uart_rxline_receive(&line, 0, min_active_ns, u->rl_clk_ppm, &rx);
    idx = u->rl_frames;
    total_abs = u->rl_clock_ns + line.total_ns;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RX-LINE PLAN idx=%u data=0x%02x "
                  "smr=0x%02x escr=0x%02x bgr=0x%04x clk=%llu bps=%llu "
                  "bit_ns=%lld idle_ns=%lld segs=%d total_ns=%lld "
                  "idle_lvl=%u start_lvl=%u min_active=%lld ppm=%d "
                  "start=%lld\n",
                  (unsigned long long)u->base, idx, data, u->regs[3],
                  u->regs[1], (unsigned)u->bgr,
                  (unsigned long long)u->clk_hz, (unsigned long long)bps,
                  (long long)bit_ns, (long long)bit_ns, nsegs,
                  (long long)line.total_ns, (unsigned)line.idle_level,
                  (unsigned)line.start_level, (long long)min_active_ns,
                  (int)u->rl_clk_ppm, (long long)u->rl_clock_ns);
    if (!rx.start_found) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE NOSTART idx=%u "
                      "data=0x%02x start=%lld total=%lld\n",
                      (unsigned long long)u->base, idx, data,
                      (long long)u->rl_clock_ns, (long long)total_abs);
    } else if (rc <= 0) {
        edge_abs = u->rl_clock_ns + rx.edge_ns;
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE REJECT idx=%u "
                      "data=0x%02x edge=%lld rejected=%d start=%lld\n",
                      (unsigned long long)u->base, idx, data,
                      (long long)edge_abs, (int)rx.start_rejected,
                      (long long)u->rl_clock_ns);
    } else {
        edge_abs = u->rl_clock_ns + rx.edge_ns;
        frame_abs = (int64_t)rc * bit_ns;
        for (pos = 0; pos < rc; pos++) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: RX-LINE SAMPLE idx=%u "
                          "pos=%d off=%lld lvl=%u\n",
                          (unsigned long long)u->base, idx, pos,
                          (long long)rx.sample_ns[pos],
                          (unsigned)rx.samples[pos]);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE FRAME idx=%u "
                      "data_in=0x%02x edge=%lld start_sample=%lld "
                      "frame_ns=%lld rx_bit_ns=%lld data=0x%03x err=0x%02x "
                      "nbits=%d start=%lld total=%lld\n",
                      (unsigned long long)u->base, idx, data,
                      (long long)edge_abs,
                      (long long)(edge_abs + rx.sample_ns[0]),
                      (long long)frame_abs, (long long)rx.rx_bit_ns,
                      (unsigned)rx.data, (unsigned)rx.err, rc,
                      (long long)u->rl_clock_ns, (long long)total_abs);
    }
    u->rl_clock_ns = total_abs;
    u->rl_frames++;
}

/* Round 102：FR80 MB91610 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 /
 * §24.5.2 时钟同步 mode 2 位串行移位诊断行。仅在启用新模型（u->sync）且
 * UART1 TDR 写路径调用，输出纯函数全部输入与逐位移出位串/SCK 脉冲数供探针
 * 确定性重放；默认关路径不调用。 */
void d300_a_uart_sync_diag(D300AUart *u, uint8_t data)
{
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    char seq[16];
    int n = d300_uart_sync_shift(smr, escr, data, seq, sizeof(seq));

    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: SYNC-STATE smr=0x%02x escr=0x%02x "
                  "data=0x%02x role=%d active=%d bits=%d sck=%d seq=[%s]\n",
                  (unsigned long long)u->base, smr, escr, data,
                  d300_uart_sync_role(smr),
                  d300_uart_sync_tx_active(smr) ? 1 : 0,
                  d300_uart_sync_frame_bits(smr, escr),
                  d300_uart_sync_sck_pulses(smr, escr), n > 0 ? seq : "-");
}

/* Round 245：FR80 MB91610 §24.4.7-24.4.9 FCR1/FCR0/FBYTE 与 §24.5.2 CSIO
 * operation 帧预算/SCK 脉冲诊断行；仅在启用 u->sync_sck 且 UART1 TDR 写路径
 * 调用，输出纯函数全部输入与 frames/bits/pulses/edges 供探针重放；默认关零改动。 */
void d300_a_uart_sync_sck_diag(D300AUart *u, uint8_t data)
{
    D300UartSyncSckPlan plan;
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    uint8_t fbyte1 = u->regs[0x0d];
    uint8_t fbyte2 = u->regs[0x0c];

    d300_uart_sync_sck_plan(smr, escr, fcr0, fcr1, fbyte1, fbyte2, &plan);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: SYNC-SCK data=0x%02x smr=0x%02x "
                  "escr=0x%02x fcr0=0x%02x fcr1=0x%02x role=%d fifo=%d "
                  "fe=%d fbyte=%d frames=%d bits=%d pulses=%d edges=%d\n",
                  (unsigned long long)u->base, data, smr, escr, fcr0, fcr1,
                  plan.role, plan.tx_fifo, plan.fe, plan.fbyte,
                  plan.frames, plan.bits, plan.pulses, plan.edges);
}

/* Round 85：FR80 MB91610 §24.5.1 Fig.24-13 / §24.4.3 Table 24-7 /
 * §24.4.4 Table 24-8 / §24.6 Fig.24-21 逐位 RX NRZ 采样与 PE/FRE 诊断行。
 * 用 Round 84 逐位波形引擎按当前 SMR/ESCR/data 生成 0/1 逻辑电平序列，
 * 再以 RX 采样纯函数做去反相/位序重组/校验与停止位核验；仅启用新模型
 * （u->rxwave）且 UART1 RX 字节路径调用，输出纯函数全部输入与结果供探针
 * 逐行确定性重放；默认关路径不调用。 */
void d300_a_uart_rxwave_diag(D300AUart *u, uint8_t data)
{
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    int len = d300_uart_wave_len(smr, escr);
    uint8_t bits[16] = { 0 };
    uint8_t err, ssr;
    uint16_t dec;
    int pos;

    if (len <= 0 || len > (int)sizeof(bits)) {
        return;
    }
    for (pos = 0; pos < len; pos++) {
        bits[pos] = d300_uart_wave_bit(smr, escr, data, pos);
    }
    err = d300_uart_rxwave_errors(smr, escr, bits);
    dec = d300_uart_rxwave_decode(smr, escr, bits);
    ssr = d300_uart_rxwave_ssr_on_frame(u->regs[0], smr, escr, bits,
                                        (u->regs[0] & D300_UART_SSR_RDRF) != 0);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RXWAVE-STATE smr=0x%02x escr=0x%02x "
                  "data=0x%02x ssr_in=0x%02x len=%d start_ok=%u parity_ok=%u "
                  "stop_ok=%u err=0x%02x decoded=0x%03x ssr=0x%02x\n",
                  (unsigned long long)u->base, smr, escr, data, u->regs[0],
                  len,
                  d300_uart_rxwave_start_ok(escr, bits) ? 1 : 0,
                  d300_uart_rxwave_parity_ok(smr, escr, bits) ? 1 : 0,
                  d300_uart_rxwave_stop_ok(smr, escr, bits) ? 1 : 0,
                  err, (unsigned)dec, ssr);
}

/* Round 83：按当前 FCR0/FCR1 与指针快照推进 RTX 状态（仅 FCR0 写路径调用）。
 * Table 24-46：FSET=1 保存读指针；写 1 到 FLST 或对应 FCLx 复位 FLST；
 * FLD=1 且 FLST=0 且发送 FIFO 禁能时重载读指针。 */
void d300_a_uart_rtx_on_fcr0(D300AUart *u, uint8_t fcr0)
{
    uint8_t fcr1 = u->regs[0x0e];

    if (fcr0 & D300_UART_FCR0_FSET) {
        u->rtx_saved_rp = u->rtx_rp;
        u->rtx_saved_valid = 1;
    }
    u->rtx_flst = d300_uart_rtx_flst_clr(fcr0, u->rtx_flst);
    u->rtx_flst = d300_uart_rtx_flst_clr_on_fcl(fcr0, fcr1, u->rtx_flst);
    u->rtx_rp = d300_uart_rtx_fld_reload(
        fcr0, u->rtx_flst, d300_uart_rtx_tx_fe_on(fcr0, fcr1),
        u->rtx_saved_valid != 0, u->rtx_saved_rp, u->rtx_rp);
}

/* Round 105：只读客户机 A 侧 RAM 的大端 16 位变量（不改写、不伪造）。 */
static bool d300_uart3_rxgate_read16(uint32_t addr, uint16_t *out)
{
    uint8_t buf[2];

    if (address_space_read(&address_space_memory, addr,
                           MEMTXATTRS_UNSPECIFIED, buf, 2) != MEMTX_OK) {
        return false;
    }
    *out = (uint16_t)(((uint16_t)buf[0] << 8) | (uint16_t)buf[1]);
    return true;
}

/* Round 105：UART3 逐字节 RX 路径只读观测固件长度门/校验门 RAM 状态。
 * 仅诊断输出，不改客户机 RAM/UART3 寄存器/定时器/IRQ、不伪造上游事件。 */
void d300_a_uart3_rxgate_diag(D300AUart *u, uint8_t b)
{
    uint16_t len = 0, w41848 = 0, count = 0, flags = 0, target;
    uint8_t abuf[1];
    uint8_t accum;
    bool last_add = false;
    int eval;

    if (!d300_uart3_rxgate_read16(D300_UART3_RXGATE_LEN_ADDR, &len)
        || !d300_uart3_rxgate_read16(D300_UART3_RXGATE_W41848_ADDR, &w41848)
        || !d300_uart3_rxgate_read16(D300_UART3_RXGATE_COUNT_ADDR, &count)
        || !d300_uart3_rxgate_read16(D300_UART3_RXGATE_FLAGS_ADDR, &flags)) {
        return;
    }
    if (address_space_read(&address_space_memory,
                           D300_UART3_RXGATE_ACCUM_ADDR,
                           MEMTXATTRS_UNSPECIFIED, abuf, 1) != MEMTX_OK) {
        return;
    }
    accum = abuf[0];
    target = d300_uart3_rxgate_len_target(len, w41848);
    eval = d300_uart3_rxgate_eval(len, w41848, count, accum, &last_add);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: IPC3-RXGATE rx=0x%02x len=%u "
                  "w41848=0x%04x count=%u accum=0x%02x flags=0x%04x "
                  "target=%u len_pass=%d cksum_pass=%d eval=%d last_add=%d\n",
                  (unsigned long long)u->base, (unsigned)b,
                  (unsigned)len, (unsigned)w41848, (unsigned)count,
                  (unsigned)accum, (unsigned)flags, (unsigned)target,
                  d300_uart3_rxgate_len_pass(count, target) ? 1 : 0,
                  d300_uart3_rxgate_cksum_pass(accum) ? 1 : 0,
                  eval, last_add ? 1 : 0);
}

/* Round 233: cap non-blocking drain per poll when rxfifo_ovf bypasses rx_buf limit. */
