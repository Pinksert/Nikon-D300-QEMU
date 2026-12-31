/*
 * d300_a_uart.c —— A 侧 UART0/UART1/UART3 外设模型（自 nikon_d300.c 拆分）
 *
 * 仅做模块化搬迁，保持寄存器语义、环境变量名与诊断日志前缀不变。
 */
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


/* 零延迟单字节映射，结果写 out[0]，恒返回 1。
 * 默认关（ipc_resp_x==0）恒 out[0]=rx，零行为改动。 */
static int d300_a_uart_ipc_remap(D300AUart *u, uint8_t rx, uint8_t out[1])
{
    static const uint8_t c01[8] = {0x01, 0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00};
    const uint8_t X = 0x01, Y = 0xFE; /* R58 统一应答帧 01 00×9 FE */

    if (u->ipc_resp_x == 0) {
        out[0] = rx;
        return 1;
    }
    if (u->ipc_c01_pos < 8) { /* c01 协商阶段：原样透传，同时跟踪握手进度 */
        if (rx == c01[u->ipc_c01_pos]) {
            u->ipc_c01_pos++;
        } else if (rx == c01[0]) {
            u->ipc_c01_pos = 1;
        } else {
            u->ipc_c01_pos = 0;
        }
        out[0] = rx;
        return 1;
    }
    /* spi 应答阶段：与 R60 桥接层逐字节等价的帧首/末字节重映射 */
    if (rx == X) {
        out[0] = u->ipc_resp_x;
    } else if (rx == Y) {
        out[0] = (uint8_t)(~u->ipc_resp_x & 0xFFu);
        /* Round 64：帧末 0xFE->~X' 计一帧映射；仅 D300_A_IPC_RESP_LOG=1 打印。 */
        u->ipc_resp_frames++;
        if (u->ipc_resp_log) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: IPC-REMAP frame#%u "
                          "0x%02x->0x%02x 0x%02x->0x%02x (X'+Y'=0xFF)\n",
                          (unsigned long long)u->base, u->ipc_resp_frames,
                          X, u->ipc_resp_x, Y, out[0]);
        }
    } else {
        out[0] = rx;
    }
    return 1;
}

/* FR60 手册 AN205225 §2.3.6：异步模式 5 倍过采样要求 BGR 重载值 v >= 4
 * （等价最小分频比 5）；v=0 停重载计数器。返回 1 表示可作为异步分频使用。
 * 默认关（bgr_oversample==0）恒视为合法，不改变 R68 行为。 */
static bool d300_a_uart_bgr_oversample_ok(D300AUart *u, uint32_t v)
{
    if (!u->bgr_oversample || v == 0) {
        return true;
    }
    return v >= u->bgr_min_v;
}

/* FR60 手册：精确波特率 b = Φ / (v + 1)，v=BGR 重载值、Φ=外设机器时钟。
 * v=0 时重载计数器停止；默认关（bgr_timing==0）或未配置时钟返回 0，
 * 表示沿用原固定定时器时长（默认路径逐字节零改动）。
 * Round 70：启用 bgr_oversample 且 v < bgr_min_v 时判异步过采样非法，
 * 同样返回 0 回退固定时长（不等同于 v=0 停计数器）。 */
static uint64_t d300_a_uart_bps(D300AUart *u)
{
    uint32_t v = u->bgr;
    if (!u->bgr_timing || v == 0 || u->clk_hz == 0
        || !d300_a_uart_bgr_oversample_ok(u, v)) {
        return 0;
    }
    return u->clk_hz / (uint64_t)(v + 1);
}

/* 异步帧时长（ns，四舍五入）。默认 10 位帧（1 start + 8 data + 1 stop）；
 * 默认关 D300_A_UART_FRAME_FMT=1 时仅 UART1（reg_size>=16，ESCR=+1/SMR=+3）
 * 按 FR80 Table 24-6/24-8 推导 7..14 位帧，非法数据长度回退 10 位。
 * bps==0 时返回 0，调用方据此回退到既有固定时长。 */
static int64_t d300_a_uart_frame_ns(D300AUart *u)
{
    uint64_t bps = d300_a_uart_bps(u);
    uint64_t frame_bits = 10ULL;

    if (bps == 0) {
        return 0;
    }
    if (u->ssr_fmt && u->reg_size >= 16) {
        int bits = d300_uart_fmt_frame_bits(u->regs[3], u->regs[1]);
        if (bits > 0) {
            frame_bits = (uint64_t)bits;
        }
    }
    return (int64_t)((frame_bits * 1000000000ULL + bps / 2) / bps);
}

static int d300_a_uart_rx_count(D300AUart *u)
{
    if (u->rxfifo_ovf && u->reg_size >= 16) {
        return d300_uart_rxovf_count(&u->rxfifo_st);
    }
    if (u->dualfifo && u->reg_size >= 16) {
        return d300_uart_df_count(&u->df, d300_uart_df_rx_id(u->regs[0x0e]));
    }
    return (u->rx_tail - u->rx_head + (int)sizeof(u->rx_buf)) % (int)sizeof(u->rx_buf);
}

/* Round 256：非 FIFO RIE RX 开启时同步 SSR.RDRF 为当前 RX 非空状态（不写其他位、不写 RAM）。 */
static void d300_a_uart_rie_rx_refresh_rdrf(D300AUart *u)
{
    if (!u->rie_rx || u->reg_size < 16 ||
        d300_uart_fcr_rx_enabled(u->regs[0x0f], u->regs[0x0e])) {
        return;
    }
    u->regs[0] = d300_uart_rie_rx_ssr_rdrf(u->regs[0],
                                          d300_a_uart_rx_count(u), 1);
}

/* FR80 MB91610 Ch.24：FCR1(+0x0e):FSEL 选 RX FIFO 与 FBYTE 寄存器；
 * FSEL=0→RX=FIFO2/FBYTE2(+0x0c)/FE2(bit1)；FSEL=1→RX=FIFO1/FBYTE1(+0x0d)/FE1(bit0)。
 * 默认关（fifo_fbyte==0）或 reg_size<16 返回 0，调用方逐字节沿用原路径。 */
static int d300_a_uart_fbyte_target(D300AUart *u)
{
    if (!u->fifo_fbyte || u->reg_size < 16) {
        return 0;
    }
    return (u->regs[0x0e] & 0x01u) ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
}

/* 确定性纯函数：FR80 MB91610 §24.4.9 / §24.5 Table 24-12 接收中断相等匹配判据。
 * 启用时按 FSEL 选 target、按 FE 门控对应 FIFO，判 target != 0 && cnt == target；
 * 默认关（fifo_fbyte==0）恒返回 false（调用方完全沿用原 cnt>=thresh 路径）。
 * 非恒真：cnt > target 时返回 false，与旧 >= 判据刻意区分。 */
static bool d300_a_uart_fbyte_rx_fire(D300AUart *u, int cnt)
{
    uint8_t fcr0, fcr1;
    int target, fe_mask;

    if (!u->fifo_fbyte || u->reg_size < 16) {
        return false;
    }
    fcr1 = u->regs[0x0e];
    fcr0 = u->regs[0x0f];
    target = d300_a_uart_fbyte_target(u);
    fe_mask = (fcr1 & 0x01u) ? 0x01u : 0x02u; /* FSEL=1→FE1, FSEL=0→FE2 */
    return target != 0 && (fcr0 & fe_mask) != 0 && cnt == target;
}

/* FBYTE-TRIG 诊断行：仅在启用新模型时由 +0x0c..+0x0f 写/读与 RX 触发输出。
 * 严禁在默认关路径调用，保证默认路径逐字节零改动。 */
static void d300_a_uart_fbyte_diag(D300AUart *u, const char *event)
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
static void d300_a_uart_frii_diag(D300AUart *u, const char *event)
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
static void d300_a_uart_frii_tl_advance(D300AUart *u)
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

static void d300_a_uart_frii_tl_emit(D300AUart *u, const char *event)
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

static void d300_a_uart_frii_tl_on_rx(D300AUart *u)
{
    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_rx(&u->frii_tl, d300_a_uart_rx_count(u));
    u->frii_tl_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    d300_a_uart_frii_tl_emit(u, "rx");
}

static void d300_a_uart_frii_tl_on_rdr(D300AUart *u)
{
    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_rdr(&u->frii_tl, d300_a_uart_rx_count(u));
    d300_a_uart_frii_tl_emit(u, "rdr");
}

static void d300_a_uart_frii_tl_on_fcr(D300AUart *u, hwaddr a, uint8_t b)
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
static void d300_a_uart_rtx_diag(D300AUart *u, const char *event)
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
static void d300_a_uart_wave_diag(D300AUart *u, uint8_t data)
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
static void d300_a_uart_wavetiming_cancel(D300AUart *u)
{
    if (u->wt_timer) {
        timer_del(u->wt_timer);
    }
    u->wt_active = false;
    u->wt_idx = 0;
    u->wt_start_ns = 0;
}

static void d300_a_uart_wavetiming_cb(void *opaque)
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

static void d300_a_uart_wavetiming_start(D300AUart *u, uint8_t data)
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
static void d300_a_uart_rxtiming_cancel(D300AUart *u)
{
    if (u->rt_timer) {
        timer_del(u->rt_timer);
    }
    u->rt_active = false;
    u->rt_idx = 0;
    u->rt_start_ns = 0;
}

static void d300_a_uart_rxtiming_cb(void *opaque)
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

static void d300_a_uart_rxtiming_start(D300AUart *u, uint8_t data)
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
static void d300_a_uart_rxline_diag(D300AUart *u, uint8_t data)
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
static void d300_a_uart_sync_diag(D300AUart *u, uint8_t data)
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
static void d300_a_uart_sync_sck_diag(D300AUart *u, uint8_t data)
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
static void d300_a_uart_rxwave_diag(D300AUart *u, uint8_t data)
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
static void d300_a_uart_rtx_on_fcr0(D300AUart *u, uint8_t fcr0)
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
static void d300_a_uart3_rxgate_diag(D300AUart *u, uint8_t b)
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
#define D300_A_UART_RXOVF_POLL_BUDGET 256

static void d300_a_uart_rx_poll(D300AUart *u)
{
    uint8_t rx;
    int rxovf_budget = D300_A_UART_RXOVF_POLL_BUDGET;
    while (u->sock_fd >= 0 && (u->rxfifo_ovf
                              ? (rxovf_budget-- > 0)
                              : (d300_a_uart_rx_count(u) < (int)sizeof(u->rx_buf) - 2))) {
        ssize_t n = recv(u->sock_fd, &rx, 1, MSG_DONTWAIT);
        if (n != 1) {
            break;
        }
        uint8_t b;
        d300_a_uart_ipc_remap(u, rx, &b);
        if (u->uart3_frame) {
            /* Round 104：逐字节滑窗聚合 11 字节帧并核验 0x0AD316 校验门。
             * 仅诊断输出，不改 rx_buf/寄存器/IRQ、不伪造上游事件。 */
            bool full = d300_uart3_frame_push(&u->uart3_frame_st, b);
            if (full && d300_env_on("D300_A_UART3_FRAME_LOG")) {
                const D300Uart3Frame *fs = &u->uart3_frame_st;
                int gate = d300_uart3_frame_gate(fs->win);
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: IPC3-FRAME frame=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x "
                              "gate=%d frames=%llu pass=%llu fail=%llu\n",
                              (unsigned long long)u->base,
                              fs->win[0], fs->win[1], fs->win[2], fs->win[3],
                              fs->win[4], fs->win[5], fs->win[6], fs->win[7],
                              fs->win[8], fs->win[9], fs->win[10],
                              gate, (unsigned long long)fs->frames,
                              (unsigned long long)fs->pass,
                              (unsigned long long)fs->fail);
            }
        }
        if (u->uart3_rxgate && d300_env_on("D300_A_UART3_RXGATE_LOG")) {
            /* Round 105：只读观测固件 [0x41848]/[0x41A56] 等 RAM 状态，
             * 用纯函数重放 0x0AD304..0x0AD322 长度门/校验门。 */
            d300_a_uart3_rxgate_diag(u, b);
        }
        if (u->rxwave && u->reg_size >= 16
            && d300_env_on("D300_A_UART_RXWAVE_LOG")) {
            d300_a_uart_rxwave_diag(u, b);
        }
        if (u->ssr_ore) {
            /* FR80 Table 24-7 / Fig.24-13：RDRF=1 时又来新字节 → ORE=1。 */
            uint8_t prev = u->regs[0];
            bool was_rdrf = (prev & D300_UART_SSR_RDRF) != 0;
            u->regs[0] = d300_uart_ore_on_rx(prev, was_rdrf);
            if (d300_env_on("D300_A_UART_ORE_LOG")) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: ORE-SSR rx ssr=0x%02x->0x%02x "
                              "rdrf_was=%u ore=%u\n",
                              (unsigned long long)u->base, prev, u->regs[0],
                              (unsigned)was_rdrf,
                              (unsigned)((u->regs[0] & D300_UART_SSR_ORE) != 0));
            }
        }
        if (u->rxfifo_ovf && u->reg_size >= 16) {
            /* Round 233：多字节排队与满溢出（默认关）。满 64B 丢弃新字节
             * 并置 SSR.ORE；不清既有队列、不接管 IRQ 仲裁。 */
            bool stored = d300_uart_rxovf_push(&u->rxfifo_st, b);
            if (!stored) {
                u->regs[0] |= 0x08u; /* SSR.ORE (Table 24-7 bit3) */
            }
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: RXFIFO-OVF op=push "
                          "byte=0x%02x stored=%d cnt=%d ore=%d ssr=0x%02x\n",
                          (unsigned long long)u->base, b, stored ? 1 : 0,
                          d300_uart_rxovf_count(&u->rxfifo_st),
                          d300_uart_rxovf_ore(&u->rxfifo_st) ? 1 : 0,
                          u->regs[0]);
        } else if (u->dualfifo && u->reg_size >= 16) {
            int rx_id = d300_uart_df_rx_id(u->regs[0x0e]);
            (void)d300_uart_df_push(&u->df, rx_id, b);
            if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=rx "
                              "fcr1=0x%02x rx_fifo=%d byte=0x%02x cnt1=%d cnt2=%d\n",
                              (unsigned long long)u->base, u->regs[0x0e], rx_id, b,
                              d300_uart_df_count(&u->df, 1),
                              d300_uart_df_count(&u->df, 2));
            }
        } else {
            u->rx_buf[u->rx_tail] = b;
            u->rx_tail = (u->rx_tail + 1) % (int)sizeof(u->rx_buf);
        }
        d300_a_uart_rie_rx_refresh_rdrf(u);
        if (u->frii) {
            u->frii_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        }
        if (u->frii_timeline) {
            d300_a_uart_frii_tl_on_rx(u);
        }
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: rx 0x%02x (fifo=%d)\n",
                      (unsigned long long)u->base, b, d300_a_uart_rx_count(u));
        d300_a_uart_rxtiming_start(u, b);
        d300_a_uart_rxline_diag(u, b);
        if (u->tx_timer && u->tx_irq_en && u->tx_ack_pending) {
            if ((u->tx_any_rx || b == 0x00u) && (u->regs[0x02] & 0x10u)) {
                int64_t delay = d300_a_uart_frame_ns(u);
                timer_mod(u->tx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                          (delay > 0 ? delay : 2000000LL));
            } else if (b != 0x00u) {
                u->tx_ack_pending = 0;
                timer_del(u->tx_timer);
            }
        }
    }
}

void d300_a_uart_rx_cb(void *opaque)
{
    D300AUart *u = opaque;
    d300_a_uart_rx_poll(u);
    d300_a_uart_rie_rx_refresh_rdrf(u);
    if (u->env && u->reg_size >= 16 && !u->rx_pending_irq) {
        int cnt = d300_a_uart_rx_count(u);
        if (u->fifo_fbyte) {
            if (d300_a_uart_fbyte_rx_fire(u, cnt)) {
                int thresh = d300_a_uart_fbyte_target(u);
                u->rx_pending_irq = 1;
                u->fbyte_fires++;
                d300_a_uart_fbyte_diag(u, "fire");
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d thresh=%d)\n",
                              (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt, thresh);
                fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
            } else if (cnt > 0) {
                d300_a_uart_fbyte_diag(u, "poll");
            }
        } else if ((u->regs[0x0f] & 0x01u)) {
            int thresh = u->regs[0x0c] > 0 ? u->regs[0x0c] : 1;
            if (cnt >= thresh) {
                u->rx_pending_irq = 1;
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d thresh=%d)\n",
                              (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt, thresh);
                fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
            }
        } else if (u->rie_rx) {
            if (d300_uart_rie_rx_irq(u->regs[0x0f], u->regs[0x0e],
                                     u->regs[0x02], u->regs[0x00], u->rie_rx)) {
                u->rx_pending_irq = 1;
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u "
                              "(rie non-fifo cnt=%d ssr=0x%02x scr=0x%02x)\n",
                              (unsigned long long)u->base, u->rx_vec, u->rx_lvl,
                              d300_a_uart_rx_count(u), u->regs[0], u->regs[2]);
                fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
            }
        }
    } else if (u->env && u->reg_size < 16 && (u->regs[0x02] & 0x02u) && !u->rx_pending_irq) {
        int cnt = d300_a_uart_rx_count(u);
        if (cnt > 0) {
            u->rx_pending_irq = 1;
            u->regs[0] |= 0x04u; /* RDRF */
            qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d)\n",
                          (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt);
            fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
        }
    }
    if (u->rx_timer) {
        timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 50000LL);
    }
}

void d300_a_uart_tx_cb(void *opaque)
{
    D300AUart *u = opaque;
    if (u->env && u->tx_irq_en && u->tx_ack_pending && (u->regs[0x02] & 0x10u)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: raise TX IRQ vec=0x%02x lvl=%u (ack)\n",
                      (unsigned long long)u->base, u->tx_vec, u->tx_lvl);
        fr_request_irq(u->env, u->tx_vec, u->tx_lvl);
    }
}

/* Round 78：FR80 SSR 发送侧 TDRE/TBI 状态推进（默认关 u->ssr_tx==0 不调用）。
 * 写 TDR 时记录 tx_shift_pending=1 与 tx_done_ns=now+frame_ns；
 * 一帧后在 SSR 读时按 §24.5.3 Fig.24-16 置 TDRE=1（shift start），
 * 再按 Table 24-7 置 TBI=1（TDRE=1 且发送结束空闲）。无新定时器、无伪造 IRQ。 */
static void d300_a_uart_tx_log(D300AUart *u, const char *tag, uint8_t prev)
{
    if (d300_env_on("D300_A_UART_TX_LOG")) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: TX-SSR %s ssr=0x%02x->0x%02x\n",
                      (unsigned long long)u->base, tag, prev, u->regs[0]);
    }
}

static void d300_a_uart_tx_advance(D300AUart *u)
{
    if (u->tx_shift_pending &&
        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) >= u->tx_done_ns) {
        uint8_t prev = u->regs[0];
        u->regs[0] = d300_uart_tx_on_shift_start(u->regs[0]);
        u->tx_shift_pending = 0;
        if (u->rtx) {
            /* 一字节开始移出 → 发送 FIFO 读指针前进（6 位环形）。 */
            u->rtx_rp = (u->rtx_rp + 1) & 0x3f;
            if (d300_env_on("D300_A_UART_RTX_LOG")) {
                d300_a_uart_rtx_diag(u, "shift");
            }
        }
        if (u->dualfifo && u->reg_size >= 16) {
            /* Round 95 / Round 212：移位启动从 FSEL 选中的 TX FIFO 弹一字节。 */
            uint8_t fcr1 = u->regs[0x0e];
            uint8_t txb = 0;
            bool popped;
            D300UartTxbPlan plan;

            memset(&plan, 0, sizeof(plan));
            if (u->txfifo_bind) {
                uint64_t bps = d300_a_uart_bps(u);
                int64_t bit_ns = d300_uart_wavetiming_bit_ns(bps);
                int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                int64_t start = now > u->txb_clock_ns ? now : u->txb_clock_ns;
                int rc = d300_uart_txb_shift_plan(&u->df, fcr1, u->regs[3],
                                                  u->regs[1], bit_ns, start,
                                                  &plan);
                popped = rc != 0;
                txb = popped ? plan.data : 0;
                if (rc == 2) {
                    u->txb_clock_ns = plan.end_ns;
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=shift "
                                  "fifo=%d byte=0x%02x smr=0x%02x "
                                  "escr=0x%02x popped=1 q_before=%d "
                                  "q_after=%d bps=%llu bit_ns=%lld bits=%d "
                                  "frame_ns=%lld start_ns=%lld end_ns=%lld "
                                  "levels=[%s]\n",
                                  (unsigned long long)u->base,
                                  plan.fifo_id, (unsigned)plan.data,
                                  u->regs[3], u->regs[1],
                                  plan.queue_before, plan.queue_after,
                                  (unsigned long long)bps,
                                  (long long)plan.bit_ns, plan.nbits,
                                  (long long)plan.frame_ns,
                                  (long long)plan.start_ns,
                                  (long long)plan.end_ns, plan.levels);
                } else if (rc == 1) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=shift "
                                  "fifo=%d byte=0x%02x smr=0x%02x "
                                  "escr=0x%02x popped=1 q_before=%d "
                                  "q_after=%d bps=%llu bit_ns=%lld valid=0\n",
                                  (unsigned long long)u->base,
                                  plan.fifo_id, (unsigned)plan.data,
                                  u->regs[3], u->regs[1],
                                  plan.queue_before, plan.queue_after,
                                  (unsigned long long)bps,
                                  (long long)bit_ns);
                } else {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=shift "
                                  "fifo=%d popped=0 bits=0\n",
                                  (unsigned long long)u->base, plan.fifo_id);
                }
            } else {
                popped = d300_uart_df_tx_pop(&u->df, fcr1, &txb);
            }
            if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=tx-shift "
                              "fcr1=0x%02x tx_fifo=%d popped=%d byte=0x%02x "
                              "cnt1=%d cnt2=%d\n",
                              (unsigned long long)u->base, fcr1,
                              d300_uart_df_tx_id(fcr1), popped ? 1 : 0, txb,
                              d300_uart_df_count(&u->df, 1),
                              d300_uart_df_count(&u->df, 2));
            }
        }
        d300_a_uart_tx_log(u, "shift", prev);
    }
    if (!u->tx_shift_pending) {
        uint8_t prev = u->regs[0];
        uint8_t idle = d300_uart_tx_on_tx_complete(u->regs[0], false);
        if (idle != u->regs[0]) {
            u->regs[0] = idle;
            d300_a_uart_tx_log(u, "idle", prev);
        }
    }
}

static uint64_t d300_a_uart_read(void *opaque, hwaddr off, unsigned size)
{
    D300AUart *u = opaque;
    uint64_t v = 0;
    unsigned i;

    if (u->ssr_tx) {
        d300_a_uart_tx_advance(u);
    }
    for (i = 0; i < size && (off + i) < u->reg_size; i++) {
        hwaddr a = off + i;
        if (a == 0 && u->tdre_ready) {
            uint8_t ssr = u->ssr_ore
                ? d300_uart_ore_ssr_read((uint8_t)(u->regs[0] | 0x02u))
                : (uint8_t)(u->regs[0] | 0x02u); /* TDRE=1 */
            if (u->rx_timer && u->reg_size < 16) {
                d300_a_uart_rx_poll(u);
                if (d300_a_uart_rx_count(u) > 0) {
                    ssr |= 0x04u; /* RDRF */
                }
            }
            v = (v << 8) | ssr;
            continue;
        }
        if (u->rx_timer && u->reg_size >= 16 && (a == 0x0c ||
            (u->fifo_fbyte && a == 0x0d))) {
            d300_a_uart_rx_poll(u);
            v = (v << 8) | (uint8_t)d300_a_uart_rx_count(u);
            if (u->fifo_fbyte) {
                d300_a_uart_fbyte_diag(u, "rd");
            }
            continue;
        }
        if (a == u->dr_off && u->sock_fd >= 0) {
            if (u->rx_timer) {
                d300_a_uart_rx_poll(u);
                if (d300_a_uart_rx_count(u) > 0) {
                    if (u->rxfifo_ovf && u->reg_size >= 16) {
                        uint8_t popb = 0;
                        if (d300_uart_rxovf_pop(&u->rxfifo_st, &popb)) {
                            u->regs[a] = popb;
                        }
                        qemu_log_mask(LOG_UNIMP,
                                      "FR-A-UART[0x%05llx]: RXFIFO-OVF op=pop "
                                      "byte=0x%02x cnt=%d ore=%d\n",
                                      (unsigned long long)u->base, u->regs[a],
                                      d300_uart_rxovf_count(&u->rxfifo_st),
                                      d300_uart_rxovf_ore(&u->rxfifo_st) ? 1 : 0);
                    } else if (u->dualfifo && u->reg_size >= 16) {
                        uint8_t popb = 0;
                        int rx_id = d300_uart_df_rx_id(u->regs[0x0e]);
                        if (d300_uart_df_pop(&u->df, rx_id, &popb)) {
                            u->regs[a] = popb;
                        }
                        if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                            qemu_log_mask(LOG_UNIMP,
                                          "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=pop "
                                          "fcr1=0x%02x rx_fifo=%d byte=0x%02x cnt1=%d cnt2=%d\n",
                                          (unsigned long long)u->base, u->regs[0x0e], rx_id,
                                          u->regs[a],
                                          d300_uart_df_count(&u->df, 1),
                                          d300_uart_df_count(&u->df, 2));
                        }
                    } else {
                        u->regs[a] = u->rx_buf[u->rx_head];
                        u->rx_head = (u->rx_head + 1) % (int)sizeof(u->rx_buf);
                    }
                    if (u->frii) {
                        /* §24.14.2：8 时钟计数期间读 RDR → 计数清 0 重计。 */
                        uint8_t fcr1 = u->regs[0x0e];
                        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                        uint64_t bps = d300_a_uart_bps(u);
                        int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
                        int64_t dt = now - u->frii_last_ns;
                        int idle = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;
                        if (idle > 255) {
                            idle = 255;
                        }
                        if (d300_uart_frii_cnt_on_rdr(fcr1, idle) == 0) {
                            u->frii_last_ns = now;
                        }
                    }
                    if (u->reg_size < 16) {
                        u->rx_pending_irq = 0;
                        if (u->ssr_ore) {
                            uint8_t prev = u->regs[0];
                            u->regs[0] = d300_uart_ore_on_rdr_read(
                                prev, d300_a_uart_rx_count(u) == 0);
                            if (d300_env_on("D300_A_UART_ORE_LOG")) {
                                qemu_log_mask(LOG_UNIMP,
                                              "FR-A-UART[0x%05llx]: ORE-SSR rdr "
                                              "fifo=%d ssr=0x%02x->0x%02x\n",
                                              (unsigned long long)u->base,
                                              d300_a_uart_rx_count(u),
                                              prev, u->regs[0]);
                            }
                        } else if (d300_a_uart_rx_count(u) == 0) {
                            u->regs[0] &= (uint8_t)~0x04u;
                        }
                    }
                }
                if (u->rie_rx && u->reg_size >= 16 &&
                    !d300_uart_fcr_rx_enabled(u->regs[0x0f], u->regs[0x0e])) {
                    u->regs[0] = d300_uart_rie_rx_ssr_rdrf(
                        u->regs[0], d300_a_uart_rx_count(u), 1);
                    u->rx_pending_irq = 0;
                }
                if (u->frii_timeline) {
                    d300_a_uart_frii_tl_on_rdr(u);
                }
            } else {
                uint8_t rx;
                ssize_t n = recv(u->sock_fd, &rx, 1, MSG_DONTWAIT);
                if (n == 1) {
                    u->regs[a] = rx;
                    qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: rx 0x%02x\n", (unsigned long long)u->base, rx);
                }
            }
        }
        if (a == 0 && u->ssr_ore) {
            v = (v << 8) | d300_uart_ore_ssr_read(u->regs[0]);
            continue;
        }
        v = (v << 8) | u->regs[a];
    }
    return v;
}

static void d300_a_uart_rxfifo_ovf_on_ssr_write(D300AUart *u, uint8_t b)
{
    /* Round 233：SSR.REC(bit7)=1 清 RX FIFO 溢出 ORE；写 0 保留，
     * 并始终以内部粘滞 ORE 回写 u->regs[0].bit3，避免与 legacy 分支失步。 */
    bool ore_before = d300_uart_rxovf_ore(&u->rxfifo_st);
    d300_uart_rxovf_rec_write(&u->rxfifo_st, b);
    if (d300_uart_rxovf_ore(&u->rxfifo_st)) {
        u->regs[0] |= 0x08u;
    } else {
        u->regs[0] &= (uint8_t)~0x08u;
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RXFIFO-OVF op=rec "
                  "wr=0x%02x ore=%d->%d ssr=0x%02x\n",
                  (unsigned long long)u->base, b,
                  ore_before ? 1 : 0,
                  d300_uart_rxovf_ore(&u->rxfifo_st) ? 1 : 0,
                  u->regs[0]);
}

static void d300_a_uart_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    D300AUart *u = opaque;
    unsigned i;
    for (i = 0; i < size && (off + i) < u->reg_size; i++) {
        hwaddr a = off + i;
        uint8_t b = (uint8_t)(val >> (8 * (size - 1 - i)));
        if (a == 0) {
            uint8_t ssr_wr_prev = u->regs[0];
            /* SSR: FR80 Table 24-7 —— REC(bit7) 写 1 清 PE/FRE/ORE(0x38)，
             * 写 0 无效果、读恒 0；默认关沿用既有写法逐字节零改动。 */
            if (u->ssr_ore) {
                uint8_t prev = u->regs[0];
                u->regs[0] = d300_uart_ore_on_rec_write(prev, b);
                if (u->tdre_ready) {
                    u->regs[0] |= 0x02u;
                }
                if (d300_env_on("D300_A_UART_ORE_LOG")) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: ORE-SSR rec b=0x%02x "
                                  "ssr=0x%02x->0x%02x\n",
                                  (unsigned long long)u->base, b, prev,
                                  u->regs[0]);
                }
            } else if (b & 0x80) {
                u->regs[0] = (uint8_t)((u->regs[0] & ~0x38u) | (b & 0x80u));
            } else {
                u->regs[0] = b;
            }
            if (u->tdre_ready && !u->ssr_ore) {
                u->regs[0] |= 0x02u;
            }
            if (u->rxfifo_ovf && u->reg_size >= 16) {
                d300_a_uart_rxfifo_ovf_on_ssr_write(u, b);
            }
            if (u->ssr_tx && d300_env_on("D300_A_UART_TX_LOG")) {
                /* Round 78：SSR 写路径也纳入日志，便于逐行时序重放。 */
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: TX-SSR ssr "
                              "b=0x%02x ssr=0x%02x->0x%02x\n",
                              (unsigned long long)u->base, b,
                              ssr_wr_prev, u->regs[0]);
            }
        } else {
            uint8_t prev = u->regs[a];
            u->regs[a] = b;
            (void)prev;
            if (a == 0x02 && u->tx_timer && u->tx_irq_en && (b & 0x10u) == 0) {
                u->tx_ack_pending = 0;
                timer_del(u->tx_timer);
            }
            if (a == 0x02 && u->scr && u->reg_size >= 16
                && d300_env_on("D300_A_UART_SCR_LOG")) {
                /* Round 86：FR80 MB91610 SCR 控制位解码诊断（默认关）。
                 * 仅记录手册口径的纯函数解码与中断使能聚合，不改动既有
                 * tx_irq_en/u->regs[2] 路径，逐字节零回归。 */
                uint8_t ssr_now = u->regs[0];
                uint8_t flags = (uint8_t)((d300_uart_scr_upcl(b) ? 0x01u : 0)
                    | (d300_uart_scr_rxe(b) ? 0x02u : 0)
                    | (d300_uart_scr_txe(b) ? 0x04u : 0)
                    | (d300_uart_scr_rie(b) ? 0x08u : 0)
                    | (d300_uart_scr_tie(b) ? 0x10u : 0)
                    | (d300_uart_scr_tbie(b) ? 0x20u : 0));
                uint8_t irq = (uint8_t)((d300_uart_scr_rx_irq(b, ssr_now) ? 0x01u : 0)
                    | (d300_uart_scr_tx_irq(b, ssr_now) ? 0x02u : 0)
                    | (d300_uart_scr_idle_irq(b, ssr_now) ? 0x04u : 0));
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: SCR-STATE scr=0x%02x "
                              "ssr=0x%02x flags=0x%02x irq=0x%02x\n",
                              (unsigned long long)u->base, b, ssr_now,
                              flags, irq);
            }
            if (a == 0x02 && u->frii_timeline && u->reg_size >= 16) {
                d300_a_uart_frii_tl_advance(u);
                d300_uart_frii_tl_set_rie(&u->frii_tl,
                                          d300_uart_scr_rie(b));
                d300_a_uart_frii_tl_emit(u, "scr");
            }
            if (a == 0x0f && u->dualfifo && u->reg_size >= 16) {
                uint8_t fcr1 = u->regs[0x0e];
                uint8_t clr_mask = d300_uart_df_apply_fcr0(&u->df, b, fcr1);
                int rx_id = d300_uart_df_rx_id(fcr1);
                int tx_id = d300_uart_df_tx_id(fcr1);
                bool tx_clr = d300_uart_df_tx_cleared_on_fcr0(b, fcr1);
                D300UartDfTxPolicy pol;
                if ((rx_id == 1 && (clr_mask & 0x01u)) ||
                    (rx_id == 2 && (clr_mask & 0x02u))) {
                    u->rx_pending_irq = 0;
                    u->tx_since_fcr = 0;
                }
                if (tx_clr) {
                    u->tx_since_fcr = 0;
                }
                d300_uart_df_tx_policy(&u->df, b, fcr1, &pol);
                if (u->txfifo_bind) {
                    if (tx_clr) {
                        u->txb_clock_ns = 0;
                    }
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=flush "
                                  "fcr0=0x%02x fcr1=0x%02x tx_fifo=%d "
                                  "tx_clr=%d cnt1=%d cnt2=%d\n",
                                  (unsigned long long)u->base, b, fcr1,
                                  tx_id, tx_clr ? 1 : 0,
                                  d300_uart_df_count(&u->df, 1),
                                  d300_uart_df_count(&u->df, 2));
                }
                if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=fcr0 "
                                  "fcr0=0x%02x fcr1=0x%02x clr_mask=0x%02x "
                                  "tx_fifo=%d tx_clr=%d fdrq=%d irq=%d "
                                  "cnt1=%d cnt2=%d\n",
                                  (unsigned long long)u->base, b, fcr1, clr_mask,
                                  tx_id, tx_clr ? 1 : 0, pol.tx_fdrq ? 1 : 0,
                                  pol.tx_irq ? 1 : 0,
                                  d300_uart_df_count(&u->df, 1),
                                  d300_uart_df_count(&u->df, 2));
                }
            }
            if (a == 0x0f && u->fcr_ctrl && u->reg_size >= 16) {
                /* Round 80：FR80 FCR1:FSEL 选当前 RX FIFO 对应的 FE/FCL 位。
                 * 仅选中 FIFO 的 FEx=0 或 FCLx=1 复位单 rx_buf 与挂起中断；
                 * 另一 FIFO 的 FCLx=1 不清当前 RX（反事实非恒真）。 */
                uint8_t fcr1 = u->regs[0x0e];
                bool en = d300_uart_fcr_rx_enabled(b, fcr1);
                bool clr = d300_uart_fcr_rx_clear_on_write(b, fcr1);
                if (!en || clr) {
                    u->rx_head = 0;
                    u->rx_tail = 0;
                    u->rx_pending_irq = 0;
                    u->tx_since_fcr = 0;
                    if (u->rxfifo_ovf) {
                        d300_uart_rxovf_clear(&u->rxfifo_st);
                    }
                }
                if (d300_env_on("D300_A_UART_FCR_CTRL_LOG")) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: FCR-CTRL fcr0=0x%02x "
                                  "fcr1=0x%02x rx_fifo=%d fe=%d clr=%d en=%d\n",
                                  (unsigned long long)u->base, b, fcr1,
                                  d300_uart_fcr_rx_fifo(fcr1), en ? 1 : 0,
                                  clr ? 1 : 0, en ? 1 : 0);
                }
            } else if (a == 0x0f) {
                /* 默认关沿用 FE1(bit0) 门控；启用时按 FSEL 选 FE2/FE1 门控。 */
                uint8_t fe_mask = u->fifo_fbyte
                    ? ((u->regs[0x0e] & 0x01u) ? 0x01u : 0x02u)
                    : 0x01u;
                if ((b & fe_mask) == 0) {
                    u->rx_pending_irq = 0;
                }
                if (a == 0x0f && (b & (u->fifo_fbyte ? 0x0cu : 0x04u))) {
                    /* 默认关 FCL1(bit2)；启用时 FCL1|FCL2(bit3) 均复位单 rx_buf。 */
                    u->rx_head = 0;
                    u->rx_tail = 0;
                    u->rx_pending_irq = 0;
                    u->tx_since_fcr = 0;
                    if (u->rxfifo_ovf) {
                        d300_uart_rxovf_clear(&u->rxfifo_st);
                    }
                }
            }
            if (a == 0x0c || (u->fifo_fbyte && a == 0x0d)) {
                u->tx_since_fcr = 0;
            }
            if (u->frii && a == 0x0f && u->reg_size >= 16) {
                /* §24.14.2：接收 FIFO 禁能 → 空闲计数器清 0。 */
                uint8_t fcr1 = u->regs[0x0e];
                int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                uint64_t bps = d300_a_uart_bps(u);
                int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
                int64_t dt = now - u->frii_last_ns;
                int idle = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;
                if (idle > 255) {
                    idle = 255;
                }
                if (d300_uart_frii_cnt_on_disable(b, fcr1, idle) == 0) {
                    u->frii_last_ns = now;
                }
            }
            if (u->fifo_fbyte && a >= 0x0c && a <= 0x0f) {
                d300_a_uart_fbyte_diag(u, "wr");
            }
            if (u->frii && u->reg_size >= 16 && a >= 0x0c && a <= 0x0f
                && d300_env_on("D300_A_UART_FRIIE_LOG")) {
                d300_a_uart_frii_diag(u, "wr");
            }
            if (u->frii_timeline && u->reg_size >= 16
                && a >= 0x0c && a <= 0x0f) {
                d300_a_uart_frii_tl_on_fcr(u, a, b);
            }
            if (u->rtx && u->reg_size >= 16 && a >= 0x0c && a <= 0x0f) {
                if (a == 0x0f) {
                    d300_a_uart_rtx_on_fcr0(u, b);
                }
                if (d300_env_on("D300_A_UART_RTX_LOG")) {
                    d300_a_uart_rtx_diag(u, a == 0x0f ? "fcr0" : "fcr");
                }
            }
            if (a == u->dr_off) {
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: tx 0x%02x (pc=0x%08x)\n",
                              (unsigned long long)u->base, b, u->env ? u->env->pc : 0);
                if (u->dualfifo && u->reg_size >= 16) {
                    /* Round 95：TDR 写按 FCR1:FSEL 入队选中 TX FIFO，
                     * FCR0:FEx=1 才允许入队；FDRQ/发送中断按 Table 24-12 推导。 */
                    uint8_t fcr0 = u->regs[0x0f];
                    uint8_t fcr1 = u->regs[0x0e];
                    bool pushed = d300_uart_df_tx_push(&u->df, fcr0, fcr1, b);
                    D300UartDfTxPolicy pol;
                    d300_uart_df_tx_policy(&u->df, fcr0, fcr1, &pol);
                    if (u->txfifo_bind) {
                        qemu_log_mask(LOG_UNIMP,
                                      "FR-A-UART[0x%05llx]: TXFIFO-BIND "
                                      "op=enqueue fifo=%d byte=0x%02x "
                                      "fcr0=0x%02x fcr1=0x%02x pushed=%d "
                                      "cnt1=%d cnt2=%d\n",
                                      (unsigned long long)u->base, pol.tx_id,
                                      (unsigned)b, fcr0, fcr1, pushed ? 1 : 0,
                                      d300_uart_df_count(&u->df, 1),
                                      d300_uart_df_count(&u->df, 2));
                    }
                    if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                        qemu_log_mask(LOG_UNIMP,
                                      "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=tx "
                                      "fcr0=0x%02x fcr1=0x%02x tx_fifo=%d pushed=%d "
                                      "byte=0x%02x fdrq=%d irq=%d cnt1=%d cnt2=%d\n",
                                      (unsigned long long)u->base, fcr0, fcr1,
                                      pol.tx_id, pushed ? 1 : 0, b,
                                      pol.tx_fdrq ? 1 : 0, pol.tx_irq ? 1 : 0,
                                      d300_uart_df_count(&u->df, 1),
                                      d300_uart_df_count(&u->df, 2));
                    }
                }
                if (u->rtx && u->reg_size >= 16) {
                    /* Table 24-46：FLSTE=1 且写指针命中 FSET 保存点时写 FIFO
                     * → FLST=1（重传数据丢失）；写指针环形前进。 */
                    uint8_t fcr1 = u->regs[0x0e];
                    if (d300_uart_rtx_flst_on_tdr(fcr1, u->rtx_saved_valid != 0,
                                                  u->rtx_wp, u->rtx_saved_rp)) {
                        u->rtx_flst = true;
                    }
                    u->rtx_wp = (u->rtx_wp + 1) & 0x3f;
                    if (d300_env_on("D300_A_UART_RTX_LOG")) {
                        d300_a_uart_rtx_diag(u, "tdr");
                    }
                }
                if (u->wave && u->reg_size >= 16
                    && d300_env_on("D300_A_UART_WAVE_LOG")) {
                    d300_a_uart_wave_diag(u, b);
                }
                if (u->wave_timing) {
                    d300_a_uart_wavetiming_start(u, b);
                }
                if (u->sync && u->reg_size >= 16
                    && d300_env_on("D300_A_UART_SYNC_LOG")) {
                    d300_a_uart_sync_diag(u, b);
                }
                if (u->sync_sck && u->reg_size >= 16) {
                    d300_a_uart_sync_sck_diag(u, b);
                }
                if (u->ssr_tx) {
                    /* Table 24-7 / §24.5.3：写 TDR 清 TDRE/TBI、清发送中断请求。 */
                    uint8_t tx_prev = u->regs[0];
                    int64_t frame_ns = d300_a_uart_frame_ns(u);
                    u->regs[0] = d300_uart_tx_on_tdr_write(tx_prev);
                    u->tx_shift_pending = 1;
                    u->tx_done_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)
                        + (frame_ns > 0 ? frame_ns : 10000LL);
                    if (d300_env_on("D300_A_UART_TX_LOG")) {
                        d300_a_uart_tx_log(u, "tdr", tx_prev);
                    }
                }
                if (u->sock_fd >= 0) {
                    ssize_t ignored = send(u->sock_fd, &b, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
                    (void)ignored;
                }
                int64_t frame_ns = d300_a_uart_frame_ns(u);
                int64_t rx_delay = frame_ns > 0 ? frame_ns : 10000LL;
                if (u->rx_timer && u->reg_size >= 16) {
                    int thresh = u->fifo_fbyte
                        ? (d300_a_uart_fbyte_target(u) > 0 ? d300_a_uart_fbyte_target(u) : 1)
                        : (u->regs[0x0c] > 0 ? u->regs[0x0c] : 1);
                    u->tx_since_fcr++;
                    if (u->tx_since_fcr >= thresh) {
                        u->rx_pending_irq = 0;
                        timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + rx_delay);
                    }
                } else if (u->rx_timer && u->reg_size < 16) {
                    u->rx_pending_irq = 0;
                    timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + rx_delay);
                }
                if (u->tx_timer && u->tx_irq_en) {
                    static int c01_zero_skipped;
                    /*
                     * Round 138 default-off natural mode 2 option: FR80 Ch.24
                     * clock-synchronous mode 2 (SMR:MD2..0 == 010b) shifts a
                     * byte for every TDR write, including 0x00; the upstream
                     * stage-1 proposal stays behind an explicit opt-in so the
                     * default path remains byte-for-byte unchanged.
                     */
                    if (d300_env_on("D300_A_UART3_MODE2_TX_ACK")
                        && (u->regs[3] & 0xE0u) == 0x40u) {
                        u->tx_ack_pending = 1;
                    } else if (b != 0x00u) {
                        u->tx_ack_pending = 1;
                    } else if (d300_env_on("D300_A_UART3_TX_ZERO_ACK")) {
                        if (c01_zero_skipped) {
                            u->tx_ack_pending = 1;
                        } else {
                            c01_zero_skipped = 1;
                        }
                    }
                }
            }
        }
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: wr 0x%05llx = 0x%02x\n",
                      (unsigned long long)u->base, (unsigned long long)(u->base + a), u->regs[a]);
        if (u->ssr_fmt && u->reg_size >= 16 && (a == 1 || a == 3)
            && d300_env_on("D300_A_UART_FRAME_FMT_LOG")) {
            uint8_t smr = u->regs[3], escr = u->regs[1];
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: FRAME-FMT a=0x%02x "
                          "smr=0x%02x escr=0x%02x data=%d stop=%d "
                          "parity=%s frame_bits=%d\n",
                          (unsigned long long)u->base, (unsigned)a, smr, escr,
                          d300_uart_fmt_data_bits(escr),
                          d300_uart_fmt_stop_bits(smr, escr),
                          d300_uart_fmt_parity_en(smr, escr)
                              ? (d300_uart_fmt_parity_odd(escr) ? "odd" : "even")
                              : "off",
                          d300_uart_fmt_frame_bits(smr, escr));
        }
        if (u->smr_mode && u->reg_size >= 16 && a == 3
            && d300_env_on("D300_A_UART_SMR_MODE_LOG")) {
            uint8_t smr = u->regs[3];
            int mode = d300_uart_smr_mode(smr);
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: SMR-MODE smr=0x%02x "
                          "mode=%d valid=%d sync=%d msb=%d clk=%d oe=%d\n",
                          (unsigned long long)u->base, smr, mode,
                          d300_uart_smr_mode_valid(mode) ? 1 : 0,
                          d300_uart_smr_sync(mode) ? 1 : 0,
                          d300_uart_smr_msb_first(smr) ? 1 : 0,
                          d300_uart_smr_clk_out(smr) ? 1 : 0,
                          d300_uart_smr_out_en(smr) ? 1 : 0);
        }
    }
    if (off <= 5 && (off + size) >= 6) {
        uint16_t bgr = (uint16_t)(((uint16_t)u->regs[4] << 8) | u->regs[5]);
        u->bgr = bgr;
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: BGR = 0x%04x (%u)\n",
                      (unsigned long long)u->base, bgr, bgr);
        if (u->bgr_timing) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: BGR-TIMING v=%u clk=%llu "
                          "bps=%llu frame_ns=%lld (FR60 b=Phi/(v+1)) oversample=%s\n",
                          (unsigned long long)u->base, (unsigned)bgr,
                          (unsigned long long)u->clk_hz,
                          (unsigned long long)d300_a_uart_bps(u),
                          (long long)d300_a_uart_frame_ns(u),
                          d300_a_uart_bgr_oversample_ok(u, bgr) ? "ok" : "invalid");
        }
    }
    if (u->uart3_ipc && d300_env_on("D300_A_UART3_IPC_LOG")
        && off <= 5 && (off + size) >= 2) {
        /* Round 103：FR80 UART3（A↔B IPC 链路）寄存器配置与帧契约解码诊断。
         * 仅诊断输出、不接管 UART3 寄存器/定时器/IRQ、不伪造上游事件；
         * 默认 uart3_ipc==0 逐字节零改动。 */
        uint8_t smr = u->regs[3], escr = u->regs[1], scr = u->regs[2];
        uint16_t bgr = (uint16_t)(((uint16_t)u->regs[4] << 8) | u->regs[5]);
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: IPC3-CFG smr=0x%02x escr=0x%02x "
                      "scr=0x%02x bgr=0x%04x role=%d bits=%d bps=%llu "
                      "flags=0x%02x cksum=%d\n",
                      (unsigned long long)u->base, smr, escr, scr, bgr,
                      d300_uart3_ipc_role(smr),
                      d300_uart3_ipc_frame_bits(smr, escr),
                      (unsigned long long)d300_uart3_ipc_bps(bgr, u->clk_hz),
                      d300_uart3_ipc_scr_flags(scr),
                      d300_uart3_ipc_frame_cksum_ok(0x01u, 0xFEu) ? 1 : 0);
    }
}

static const MemoryRegionOps d300_a_uart_ops = {
    .read = d300_a_uart_read,
    .write = d300_a_uart_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

/*
 * ---- A 段（-M d300-a）默认关闭外设的复位支持 ----
 *
 * 背景：D300_A_TICK / D300_A_UART1_IRQ / D300_A_UART3_IRQ 创建的 QEMUTimer
 * 不会随 monitor `system_reset` 自动取消。旧的 tick/rx 定时器若跨复位继续
 * 触发，会把旧 IRQ 投给刚从头执行的新固件，UART 也会把复位前的 FIFO /
 * rx_pending_irq / 寄存器状态带进新启动。
 *
 * 生命周期与多实例安全：
 *   - 定时器/设备结构体都由 g_new0 分配、由 MemoryRegion 长期持有，本文件
 *     从不释放它们；因此静态表里保存的指针在进程存活期间始终有效，复位
 *     回调不会拿到悬空指针。
 *   - 回调只在 d300_a_init 末尾注册一次（d300_a_reset_registered 防重复）；
 *     极端情况下重复 init 只会把新分配的对象追加进静态表，旧指针因从不
 *     free 仍然安全，旧回调也不会重复注册。
 *   - 静态表容量远大于实际对象数（最多 1 个 tick + 3 个 UART），溢出只告警。
 *   - D592/D582/DMA208 三个默认关事件器件各自在创建处用
 *     qemu_register_reset 注册专属复位回调，取消定时器/挂起 IRQ 并清零
 *     regs、pending、fired，不并入围转 rlt50/dev700 的静态表。
 *
 * 复位语义（system_reset / qemu_devices_reset，默认开关关闭时对象不存在，
 * 对既有基线零影响；d300-b 完全不走这里）：
 *   TICK：timer_del 取消旧拍；count 归零（D300_TIMER_MAX 预算重新开始）；
 *         若有已锁存 tick IRQ 则 fr_cancel_irq；随后按原配置从复位时刻重新
 *         武装第一拍（+D300_TIMER_MS）。MAX=0 仍表示无限续拍。
 *   UART：timer_del 取消 rx_timer；若 rx_pending_irq 已请求过 IRQ 则先
 *         fr_cancel_irq；清空 rx_buf / rx_head / rx_tail / rx_pending_irq /
 *         tx_since_fcr；regs 恢复初始模型（全 0，UART3 的 TDRE=1 → SSR=0x02）；
 *         保留 base/reg_size/dr_off/sock_fd/env/rx_vec/rx_lvl/tdre_ready 等
 *         配置；若原配置带 rx_timer（*_IRQ=1）则按初始相位重新武装。
 *   冷复位：D300_COLD_RESET=1 时 d300_a_init 也注册 d300_cold_reset，清零
 *         通过 d300_map_ram 登记的 d300-a.mmio / d300-a.ram（0x1000..0x7FFFF）。
 */
#define D300_A_UART_MAX 8
static D300AUart *d300_a_uarts[D300_A_UART_MAX];
static int d300_a_uart_n;

D300AUart *d300_a_uart_add(hwaddr base, hwaddr reg_size, uint8_t dr_off,
                                  const char *name, const char *sock_env)
{
    D300AUart *u = g_new0(D300AUart, 1);
    const char *sp = sock_env ? getenv(sock_env) : NULL;
    u->base = base;
    u->reg_size = reg_size;
    u->dr_off = dr_off;
    u->sock_fd = -1;
    /* Round 68：FR60 一手 BGR 分频时序，默认关；Φ 显式模型旋钮默认 16MHz。 */
    u->bgr_timing = d300_env_on("D300_A_UART_BGR_TIMING");
    {
        const char *cs = getenv("D300_A_UART_CLK_HZ");
        unsigned long long hz = (cs && cs[0]) ? strtoull(cs, NULL, 0) : 16000000ULL;
        u->clk_hz = hz ? hz : 16000000ULL;
    }
    /* Round 70：FR60 异步过采样下限门控，默认关；v>=4（AN205225 §2.3.6）。 */
    u->bgr_oversample = d300_env_on("D300_A_UART_BGR_OVERSAMPLE");
    {
        const char *ms = getenv("D300_A_UART_BGR_MIN_V");
        unsigned long mv = (ms && ms[0]) ? strtoul(ms, NULL, 0) : 4UL;
        u->bgr_min_v = (mv >= 1 && mv <= 65535) ? (uint32_t)mv : 4U;
    }
    /* Round 71：FR80 MB91610 RX FIFO 相等匹配触发级，默认关。 */
    u->fifo_fbyte = d300_env_on("D300_A_UART_FIFO_FBYTE");
    /* Round 77：FR80 SSR 接收溢出/误码清除模型，默认关 D300_A_UART_ORE=1。 */
    u->ssr_ore = d300_env_on("D300_A_UART_ORE");
    /* Round 78：FR80 SSR 发送侧 TDRE/TBI 模型，默认关 D300_A_UART_TX=1。 */
    u->ssr_tx = d300_env_on("D300_A_UART_TX");
    /* Round 79：FR80 ESCR/SMR 帧格式解码，默认关 D300_A_UART_FRAME_FMT=1。 */
    u->ssr_fmt = d300_env_on("D300_A_UART_FRAME_FMT");
    /* Round 80：FR80 FCR0/FCR1 FIFO 清零与使能控制，默认关 D300_A_UART_FCR_CTRL=1。 */
    u->fcr_ctrl = d300_env_on("D300_A_UART_FCR_CTRL");
    /* Round 81：FR80 SMR 工作模式/时钟/位序解码，默认关 D300_A_UART_SMR_MODE=1。 */
    u->smr_mode = d300_env_on("D300_A_UART_SMR_MODE");
    /* Round 82：FR80 FRIIE 8 时钟接收空闲检测，默认关 D300_A_UART_FRIIE=1。 */
    u->frii = d300_env_on("D300_A_UART_FRIIE");
    u->frii_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    /* Round 242：FRIIE 连续事件时间线，默认关 D300_A_UART_FRIIE_TIMELINE=1。 */
    u->frii_timeline = d300_env_on("D300_A_UART_FRIIE_TIMELINE")
        && reg_size >= 16;
    if (u->frii_timeline) {
        int fsel = d300_uart_fcr_rx_fifo(u->regs[0x0e]);
        int target = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
        d300_uart_frii_tl_init(&u->frii_tl, u->regs[0x0f],
                               u->regs[0x0e], target, 0,
                               d300_uart_scr_rie(u->regs[2]));
        u->frii_tl_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        d300_a_uart_frii_tl_emit(u, "init");
    }
    /* Round 83：FR80 FSET/FLD/FLST 发送 FIFO 重传控制，默认关 D300_A_UART_RTX=1。 */
    u->rtx = d300_env_on("D300_A_UART_RTX");
    /* Round 84：FR80 逐位 TX NRZ 波形引擎，默认关 D300_A_UART_WAVE=1。 */
    u->wave = d300_env_on("D300_A_UART_WAVE");
    /* Round 190：FR80 自主逐位 TX 虚拟时钟定时引擎，默认关
     * D300_A_UART_WAVE_TIMING=1；仅 UART1(reg_size>=16) 分配定时器。 */
    u->wave_timing = d300_env_on("D300_A_UART_WAVE_TIMING");
    if (u->wave_timing && reg_size >= 16) {
        u->wt_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                   d300_a_uart_wavetiming_cb, u);
    }
    /* Round 199：FR80 自主逐位 RX 虚拟时钟采样定时引擎，默认关
     * D300_A_UART_RX_TIMING=1；仅 UART1(reg_size>=16) 分配定时器。 */
    u->rx_timing = d300_env_on("D300_A_UART_RX_TIMING");
    if (u->rx_timing && reg_size >= 16) {
        u->rt_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                   d300_a_uart_rxtiming_cb, u);
    }
    /* Round 204：FR80 连续异步 RX 线路模型，默认关 D300_A_UART_RX_LINE=1；
     * 仅 UART1(reg_size>=16) 启用，无定时器。可选 D300_A_UART_RX_LINE_CLK_PPM
     * 指定接收端时钟偏差（ppm，钳位 ±500000）。 */
    u->rx_line = d300_env_on("D300_A_UART_RX_LINE");
    if (u->rx_line && reg_size >= 16) {
        const char *ps = getenv("D300_A_UART_RX_LINE_CLK_PPM");
        long long ppm = (ps && ps[0]) ? strtoll(ps, NULL, 0) : 0;

        if (ppm < -500000) {
            ppm = -500000;
        } else if (ppm > 500000) {
            ppm = 500000;
        }
        u->rl_clk_ppm = (int32_t)ppm;
    }
    /* Round 85：FR80 逐位 RX NRZ 采样与 PE/FRE 误码检测，默认关 D300_A_UART_RXWAVE=1。 */
    u->rxwave = d300_env_on("D300_A_UART_RXWAVE");
    /* Round 86：FR80 SCR 控制位解码与中断使能聚合，默认关 D300_A_UART_SCR=1。 */
    u->scr = d300_env_on("D300_A_UART_SCR");
    /* Round 256：FR80 UART1 非 FIFO SCR.RIE 接收中断模型，默认关 D300_A_UART_RIE_RX=1（仅 UART1 reg_size>=16 生效）。 */
    u->rie_rx = d300_env_on("D300_A_UART_RIE_RX") && reg_size >= 16;
    /* Round 102：FR80 时钟同步 mode 2 位串行移位编解码，默认关 D300_A_UART_SYNC=1。 */
    u->sync = d300_env_on("D300_A_UART_SYNC");
    /* Round 245：FR80 CSIO/FBYTE 帧预算与 SCK 脉冲诊断，默认关 D300_A_UART_SYNC_SCK=1。 */
    u->sync_sck = d300_env_on("D300_A_UART_SYNC_SCK");
    /* Round 103：FR80 UART3（A↔B IPC 链路）寄存器配置与帧契约解码，
     * 默认关 D300_A_UART3_IPC=1；仅 UART3（base==0x90）且 env 打开时诊断。 */
    u->uart3_ipc = (base == 0x00090u) && d300_env_on("D300_A_UART3_IPC");
    u->uart3_frame = (base == 0x00090u) && d300_env_on("D300_A_UART3_FRAME");
    if (u->uart3_frame) {
        d300_uart3_frame_reset(&u->uart3_frame_st);
    }
    /* Round 105：UART3 长度门/校验门 RAM 状态机，默认关 D300_A_UART3_RXGATE=1。 */
    u->uart3_rxgate = (base == 0x00090u)
        && d300_env_on("D300_A_UART3_RXGATE");
    /* Round 92：FR80 双 FIFO 独立物理缓冲，默认关 D300_A_UART_DUALFIFO=1。 */
    u->dualfifo = d300_env_on("D300_A_UART_DUALFIFO");
    d300_uart_df_reset_all(&u->df);
    /* Round 233：FR80 接收 FIFO 多字节排队与满溢出，默认关
     * D300_A_UART_RXFIFO_OVF=1，仅 UART1(reg_size>=16) 生效。 */
    u->rxfifo_ovf = d300_env_on("D300_A_UART_RXFIFO_OVF") && reg_size >= 16;
    d300_uart_rxovf_reset(&u->rxfifo_st);
    /* Round 212：TX FIFO 逐字节与移位寄存器电平绑定（默认关
     * D300_A_UART_TXFIFO_BIND=1，需 DUALFIFO=1 且 UART1）。 */
    u->txfifo_bind = d300_env_on("D300_A_UART_TXFIFO_BIND")
        && u->dualfifo && reg_size >= 16;
    if (sp && sp[0]) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0) {
            struct sockaddr_un sun;
            memset(&sun, 0, sizeof(sun));
            sun.sun_family = AF_UNIX;
            strncpy(sun.sun_path, sp, sizeof(sun.sun_path) - 1);
            if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
                int fl = fcntl(fd, F_GETFL, 0);
                if (fl >= 0) {
                    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                }
                u->sock_fd = fd;
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: connected %s\n",
                              (unsigned long long)base, sp);
            } else {
                close(fd);
            }
        }
    }
    memory_region_init_io(&u->iomem, NULL, &d300_a_uart_ops, u, name, reg_size);
    memory_region_add_subregion_overlap(get_system_memory(), base, &u->iomem, 2);
    if (d300_a_uart_n < D300_A_UART_MAX) {
        d300_a_uarts[d300_a_uart_n++] = u;
    } else {
        warn_report("D300: A 段 UART 数量超过复位登记上限 %d", D300_A_UART_MAX);
    }
    return u;
}

void d300_a_uart_reset(D300AUart *u)
{
    int pending = u->rx_pending_irq;

    if (u->rx_timer) {
        timer_del(u->rx_timer);
    }
    if (u->tx_timer) {
        timer_del(u->tx_timer);
    }
    /* Round 190：取消自主逐位 TX 定时器，清活动态（不删对象/不改配置）。 */
    d300_a_uart_wavetiming_cancel(u);
    /* Round 199：取消自主逐位 RX 采样定时器，清活动态（不删对象/不改配置）。 */
    d300_a_uart_rxtiming_cancel(u);
    /* Round 204：连续 RX 线路累计时间/帧计数归零（不删配置）。 */
    u->rl_clock_ns = 0;
    u->rl_frames = 0;
    if (pending && u->env) {
        fr_cancel_irq(u->env, u->rx_vec);
    }
    memset(u->regs, 0, sizeof(u->regs));
    memset(u->rx_buf, 0, sizeof(u->rx_buf));
    d300_uart_df_reset_all(&u->df);
    d300_uart_rxovf_reset(&u->rxfifo_st);
    u->txb_clock_ns = 0;
    u->rx_head = 0;
    u->rx_tail = 0;
    u->rx_pending_irq = 0;
    u->tx_since_fcr = 0;
    u->bgr = 0;
    u->ipc_c01_pos = 0;
    u->ipc_resp_frames = 0;
    u->fbyte_fires = 0;
    u->tx_shift_pending = 0;
    u->tx_done_ns = 0;
    u->tx_ack_pending = 0;
    if (u->tdre_ready) {
        u->regs[0] |= 0x02u; /* 初始模型：SSR.TDRE=1（仅 UART3） */
    }
    if (u->rx_timer) {
        timer_mod(u->rx_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: reset (fifo flushed, pending=%d->0, "
                  "SSR=0x%02x, rearm=%s)\n",
                  (unsigned long long)u->base, pending, u->regs[0],
                  u->rx_timer ? "yes" : "no");
}

int d300_a_uart_count(void)
{
    return d300_a_uart_n;
}

void d300_a_uart_reset_all(void)
{
    int i;

    for (i = 0; i < d300_a_uart_n; i++) {
        d300_a_uart_reset(d300_a_uarts[i]);
    }
}
