/*
 * d300_ser50_stats.c —— D300 0x50 外部握手控制与统计查询接口（自 d300_ser50.c 拆分）
 */
#include "qemu/osdep.h"
#include "d300_ser50_internal.h"

void d300_ser50_set_handshake(D300Ser50State *s, bool on)
{
    s->handshake = on;
    s->rdy7 = d300_env_on("D300_SER50_RDY7");
}

/*
 * 注入 CPUArchState（vec 0x2C 出口用）。
 *
 * 为什么不在 d300_add_serial50 里直接拿 env：那块设备在 d300_b_init 里是
 * **早于** d300_create_cpu() 建的，而挪动它的建点会改变 MemoryRegion 的
 * 加入顺序（本板多处依赖"后加入者优先"，见 d300_setup_watch 的注释）。
 * 所以保持建点不动，只补一个 env 注入。
 */
void d300_ser50_post_event(D300Ser50State *s, int ch)
{
    if (s) {
        d300_ser50_post_event_internal(s, ch);
    }
}

void d300_ser50_set_irq_env(D300Ser50State *s, CPUArchState *env)
{
    if (s) {
        s->env = env;
    }
}

uint16_t d300_ser50_last_frame(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->last_frame[ch] : 0;
}

uint64_t d300_ser50_frames(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->frames[ch] : 0;
}

uint64_t d300_ser50_replies(D300Ser50State *s)
{
    return s ? s->replies : 0;
}

uint64_t d300_ser50_timing_tx_busy(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->tx_busy[ch] : 0;
}

uint64_t d300_ser50_timing_tx_empty_edges(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->tx_empty_edges[ch] : 0;
}

uint64_t d300_ser50_timing_stall_errors(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->stall_errors[ch] : 0;
}

uint64_t d300_ser50_timing_rx_samples(D300Ser50State *s, int ch)
{
    return (s && ch >= 0 && ch < SER50_CH_COUNT) ? s->rx_samples[ch] : 0;
}
