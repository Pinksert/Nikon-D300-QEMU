/*
 * d300_a_rlt50.c —— A 侧 16 位重载定时器 RLT50 模型（自 nikon_d300.c 拆分）
 *
 * 仅做模块化搬迁，保持寄存器语义、环境变量名与诊断日志前缀不变。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "hw/boards.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "cpu.h"

#include "d300_env.h"
#include "d300_rlt_csr.h"
#include "d300_rlt_uf.h"
#include "d300_a_rlt50.h"

#define D300_A_RLT50_BASE 0x0050
#define D300_A_RLT50_SIZE 8

typedef struct D300ARlt50 {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_A_RLT50_SIZE];
    uint8_t vec;
    uint8_t level;
    int64_t forced_ns;        /* >0：固定周期覆盖（_DELAY_US） */
    QEMUTimer *timer;
    bool pending;
    bool log_all;
    bool csr_decode;      /* Round 88：TMCSR 位定义/CSL 分频诊断（默认关） */
    uint64_t pclk_hz;     /* Round 88：外设时钟 Φ 显式旋钮（默认 16MHz） */
    bool uf_model;        /* Round 100：下溢 UF/RELD/CSL 联动状态机（默认关） */
    uint32_t reads;
    uint32_t writes;
    uint32_t arms;
    uint32_t fires;
} D300ARlt50;

static uint16_t d300_a_rlt50_tmrlr(const D300ARlt50 *s)
{
    return (uint16_t)(((uint16_t)s->regs[0] << 8) | s->regs[1]);
}

static uint16_t d300_a_rlt50_tmcsr(const D300ARlt50 *s)
{
    return (uint16_t)(((uint16_t)s->regs[6] << 8) | s->regs[7]);
}

static void d300_a_rlt50_set_tmcsr(D300ARlt50 *s, uint16_t v)
{
    s->regs[6] = (uint8_t)(v >> 8);
    s->regs[7] = (uint8_t)(v & 0xFF);
}

static void d300_a_rlt50_timer_cb(void *opaque)
{
    D300ARlt50 *s = opaque;
    uint16_t cs;

    s->pending = false;
    cs = d300_a_rlt50_tmcsr(s);
    if (!(cs & 0x0002u)) {
        return;
    }
    s->fires++;
    if (s->uf_model) {
        /* Round 100：FR80 Ch.20 下溢置 UF、one-shot 清 CNTE / reload 重装、中断 = INTE&&UF */
        uint16_t ncs = d300_rlt_uf_on_underflow(cs);
        bool irq = d300_rlt_uf_irq_pending(ncs);

        d300_a_rlt50_set_tmcsr(s, ncs);
        if (irq && s->env) {
            fr_request_irq(s->env, s->vec, s->level);
        }
        if (d300_rlt_uf_reload_continue(ncs)) {
            int64_t ns = d300_rlt_uf_arm_ns(s->pclk_hz, ncs,
                                            d300_a_rlt50_tmrlr(s), s->forced_ns);
            if (ns > 0) {
                timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + ns);
                s->pending = true;
            }
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: RLT-UF UNDERFLOW cs=0x%04x->0x%04x "
                      "uf=%d cn=%d reld=%d csl=%d irq=%d fires=%u vec=0x%02x\n",
                      cs, ncs, (int)d300_rlt_uf(ncs), (int)d300_rlt_cnte(ncs),
                      (int)d300_rlt_reld(ncs), d300_rlt_csl_mode(ncs),
                      (int)irq, s->fires, s->vec);
        return;
    }
    if (cs & 0x0008u) {
        if (s->env) {
            fr_request_irq(s->env, s->vec, s->level);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: TMRLR=0x%04x fire #%u → vec=0x%02x lvl=0x%02x\n",
                      d300_a_rlt50_tmrlr(s), s->fires, s->vec, s->level);
    } else {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: TMRLR=0x%04x underflow #%u (INTE=0, no IRQ)\n",
                      d300_a_rlt50_tmrlr(s), s->fires);
    }
}

static uint64_t d300_a_rlt50_read(void *opaque, hwaddr off, unsigned size)
{
    D300ARlt50 *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off >= D300_A_RLT50_SIZE) {
        return 0;
    }
    if (off + size > D300_A_RLT50_SIZE) {
        size = (unsigned)(D300_A_RLT50_SIZE - off);
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    s->reads++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: rd 0x%04llx = 0x%0*llx (size=%u)\n",
                      (unsigned long long)(D300_A_RLT50_BASE + off),
                      (int)(size * 2), (unsigned long long)v, size);
    }
    return v;
}

static void d300_a_rlt50_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300ARlt50 *s = opaque;
    unsigned i;
    uint16_t old_cs = d300_a_rlt50_tmcsr(s);
    bool touched_tmrlr = false;
    bool touched_tmcsr = false;

    if (off >= D300_A_RLT50_SIZE) {
        return;
    }
    if (off + size > D300_A_RLT50_SIZE) {
        size = (unsigned)(D300_A_RLT50_SIZE - off);
    }
    for (i = 0; i < size; i++) {
        uint8_t b = (uint8_t)(val >> (8 * (size - 1 - i)));
        s->regs[off + i] = b;
        if (off + i <= 1) {
            touched_tmrlr = true;
        }
        if (off + i >= 6) {
            touched_tmcsr = true;
        }
    }
    /* Round 100：FR80 Ch.20 UF 为 W0C——写 0 清、写 1 保持，软件写 1 不能置下溢标志 */
    if (s->uf_model && touched_tmcsr) {
        d300_a_rlt50_set_tmcsr(
            s, d300_rlt_uf_write_tmcsr(old_cs, d300_a_rlt50_tmcsr(s)));
    }
    s->writes++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: wr 0x%04llx size=%u → TMRLR=0x%04x "
                      "TMCSR=0x%04x\n",
                      (unsigned long long)(D300_A_RLT50_BASE + off), size,
                      d300_a_rlt50_tmrlr(s), d300_a_rlt50_tmcsr(s));
    }
    if (touched_tmrlr) {
        qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: TMRLR <- 0x%04x\n",
                      d300_a_rlt50_tmrlr(s));
    }
    if (touched_tmcsr) {
        uint16_t cs = d300_a_rlt50_tmcsr(s);

        /* Round 88：FR80 MB91610 Ch.20 TMCSR 位定义/CSL 分频诊断（默认关零改动） */
        if (s->csr_decode) {
            uint32_t div = d300_rlt_csl_div(cs);
            uint64_t tick = d300_rlt_tick_ns(s->pclk_hz, cs,
                                             d300_a_rlt50_tmrlr(s));
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-RLT50: RLT-CSR cs=0x%04x csl=%d div=%u "
                          "reld=%d trg=%d cn=%d inte=%d uf=%d "
                          "clk=%llu tick_ns=%llu "
                          "outl=%d gate=%d tmo=%d\n",
                          cs, d300_rlt_csl_mode(cs), div,
                          (int)d300_rlt_reld(cs), (int)d300_rlt_trg(cs),
                          (int)d300_rlt_cnte(cs), (int)d300_rlt_inte(cs),
                          (int)d300_rlt_uf(cs),
                          (unsigned long long)s->pclk_hz,
                          (unsigned long long)tick,
                          (int)d300_rlt_outl(cs), (int)d300_rlt_gate(cs),
                          d300_rlt_tmo_level(cs, d300_rlt_cnte(cs), false));
        }

        /* Round 100：下溢 UF/RELD/CSL 联动写路径诊断与中断撤销（默认关零改动） */
        if (s->uf_model) {
            int64_t arm_ns = d300_rlt_uf_arm_ns(
                s->pclk_hz, cs, d300_a_rlt50_tmrlr(s), s->forced_ns);
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-RLT50: RLT-UF wr cs=0x%04x uf=%d reld=%d "
                          "cn=%d inte=%d csl=%d div=%u tmrlr=0x%04x "
                          "arm_ns=%lld irq=%d\n",
                          cs, (int)d300_rlt_uf(cs), (int)d300_rlt_reld(cs),
                          (int)d300_rlt_cnte(cs), (int)d300_rlt_inte(cs),
                          d300_rlt_csl_mode(cs), d300_rlt_csl_div(cs),
                          d300_a_rlt50_tmrlr(s), (long long)arm_ns,
                          (int)d300_rlt_uf_irq_pending(cs));
            if (!d300_rlt_uf_irq_pending(cs) && s->env) {
                fr_cancel_irq(s->env, s->vec);
            }
        }

        if (cs & 0x0001u) {
            /* TRG 写 1 自清：保证每次重装都能重新武装 */
            cs &= (uint16_t)~0x0001u;
            d300_a_rlt50_set_tmcsr(s, cs);
            if (cs & 0x0002u) {
                int64_t ns = s->uf_model
                    ? d300_rlt_uf_arm_ns(s->pclk_hz, cs,
                                         d300_a_rlt50_tmrlr(s), s->forced_ns)
                    : (s->forced_ns > 0
                       ? s->forced_ns
                       : ((int64_t)d300_a_rlt50_tmrlr(s) + 1) * 1000LL);
                timer_mod(s->timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + ns);
                s->pending = true;
                s->arms++;
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-RLT50: arm %lldns → vec=0x%02x lvl=0x%02x "
                              "(#%u)\n",
                              (long long)ns, s->vec, s->level, s->arms);
            } else {
                if (s->pending) {
                    timer_del(s->timer);
                    s->pending = false;
                }
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-RLT50: TRG with CNTE=0 → stop\n");
            }
        } else if (!(cs & 0x0002u) && s->pending) {
            timer_del(s->timer);
            s->pending = false;
            qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: CNTE cleared → disarm\n");
        }
    }
}

static const MemoryRegionOps d300_a_rlt50_ops = {
    .read = d300_a_rlt50_read,
    .write = d300_a_rlt50_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_a_rlt50_reset(void *opaque)
{
    D300ARlt50 *s = opaque;

    if (s->timer) {
        timer_del(s->timer);
    }
    if (s->pending && s->env) {
        fr_cancel_irq(s->env, s->vec);
    }
    memset(s->regs, 0, sizeof(s->regs));
    s->pending = false;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-RLT50: reset (vec=0x%02x lvl=0x%02x)\n",
                  s->vec, s->level);
}

/* Round 100：经真实 RLT50 写/到期回调重放 FR80 Ch.20 状态机样例。
 * 使用独立 QEMUTimer 与 env=NULL 的局部影子，绝不污染客户机 CPU 或生产定时器。 */
static void d300_a_rlt50_uf_dev_selfcheck(const D300ARlt50 *proto)
{
    D300ARlt50 t = *proto;
    QEMUTimer *own = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_rlt50_timer_cb, &t);

    t.env = NULL;
    t.timer = own;
    t.uf_model = true;
    memset(t.regs, 0, sizeof(t.regs));
    t.pending = false;
    qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: RLT-UF SELFCHECK-START\n");
    /* one-shot：TMRLR=0x1869，TMCSR=0x0B（INTE|CNTE|TRG）→ 自清 0x0A、arm 781250ns */
    d300_a_rlt50_write(&t, 0, 0x1869, 2);
    d300_a_rlt50_write(&t, 6, 0x000B, 2);
    d300_a_rlt50_timer_cb(&t);               /* 下溢 0x0A→0x0C，UF=1、CNTE=0、irq=1 */
    d300_a_rlt50_write(&t, 6, 0x0008, 2);    /* W0C 写 0 清 UF → 0x08、irq=0 */
    /* reload：TMCSR=0x1B（RELD|INTE|CNTE|TRG）→ 自清 0x1A，下溢 0x1A→0x1E 重装 */
    d300_a_rlt50_write(&t, 6, 0x001B, 2);
    d300_a_rlt50_timer_cb(&t);
    /* CSL=5（PCLK/64）：TMCSR=0x0C00|0x0A，arm 25000000ns（CSL=0 的 32 倍） */
    d300_a_rlt50_write(&t, 6, 0x0C0A, 2);
    qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: RLT-UF SELFCHECK-END\n");
    timer_del(own);
    timer_free(own);
}

void d300_add_a_rlt50(MachineState *machine, CPUArchState *env)
{
    D300ARlt50 *s = g_new0(D300ARlt50, 1);
    const char *vs = getenv("D300_A_RLT50_VEC");
    const char *ls = getenv("D300_A_RLT50_LVL");
    const char *ds = getenv("D300_A_RLT50_DELAY_US");
    const char *cs = getenv("D300_A_RLT_CLK_HZ");

    (void)machine;
    s->env = env;
    s->vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x19u;
    s->level = (ls && ls[0]) ? (uint8_t)strtoul(ls, NULL, 0) : 0x10u;
    s->forced_ns = (ds && ds[0]) ? strtoll(ds, NULL, 0) * 1000LL : 0;
    if (s->forced_ns < 0) {
        s->forced_ns = 0;
    }
    s->log_all = d300_env_on("D300_A_RLT50_LOG");
    /* Round 88：TMCSR 位定义/CSL 分频诊断（默认关）+ Φ 旋钮（默认 16MHz） */
    s->csr_decode = d300_env_on("D300_A_RLT_CSR");
    {
        unsigned long long hz = (cs && cs[0]) ? strtoull(cs, NULL, 0) : 16000000ULL;
        s->pclk_hz = hz ? hz : 16000000ULL;
    }
    if (d300_env_on("D300_A_RLT_CSR_SELFTEST")) {
        d300_rlt_csr_selfcheck();
    }
    /* Round 100：FR80 Ch.20 下溢 UF/RELD/CSL 联动状态机（默认关） */
    s->uf_model = d300_env_on("D300_A_RLT_UF");
    if (s->uf_model && d300_env_on("D300_A_RLT_UF_SELFTEST")) {
        d300_rlt_uf_selfcheck();
        d300_a_rlt50_uf_dev_selfcheck(s);
    }
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_rlt50_timer_cb, s);
    memory_region_init_io(&s->iomem, NULL, &d300_a_rlt50_ops, s,
                          "d300-a.rlt50", D300_A_RLT50_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(), D300_A_RLT50_BASE,
                                        &s->iomem, 2);
    qemu_register_reset(d300_a_rlt50_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-RLT50: 0x0050..0x0057 TMRLR/TMCSR 已建模 "
                  "(vec=0x%02x lvl=0x%02x delay=%lldns log=%d)\n",
                  s->vec, s->level, (long long)s->forced_ns, (int)s->log_all);
}

/*
 * ---- 0x40070000 B 侧外设（vec 0x37 / 0x38）最小替身（默认关） ----
 *
 * 静态证据（data/B3000112.bin，TBR 0xEFC00）：
 *   - 向量表：0xEFF20 → ISR 0x172E9E（vec 0x37），0xEFF1C → ISR 0x172F2A
 *     （vec 0x38）；两个 ISR 都调共享 helper 0x4049E，再按锚块 0x9F59EF50
 *     状态 2/3 迁移。
 *   - helper 0x4049E：前置门控直页 0x4F bit1；通过后写 +0x12=0xC0、
 *     +0x0E=0x2083、直页 0x482=0x23。
 *   - 启动期半字初始化表（0x40178..0x4023E）：+02=0x25A、+04=0x400、
 *     +06=0、+08=0、+0A=0x5052、+0C=0x80、+10=0x6A00、+12=0x0808、
 *     +14=0x1FFF、+16=0xFFFF、+18=0x8081、+1A=0x554F、+1C=0x7640、
 *     +1E=0x8888、+20=0x409、+22=0x8888、+24=0x9078、+0E=0x0083。
 *   - 驱动轮询（0x136030 / 0x1A506A / 0x1A52AA / 0x1A53BA / 0x1A540E /
 *     0x1A7368 / 0x1A747C）：RMW 置 +0x12 bit7（0x80）或 bit15（0x8000），
 *     随后轮询该位直到设备自动清 0。
 *
 * 模型口径（替身，非真机建模）：
 *   - 半字寄存器影子，写入值可读回（RMW 需要回读）；
 *   - +0x12 bit7 上升沿 → 第一路完成，到期清 bit7 并请求 vec 0x37；
 *     +0x12 bit15 上升沿 → 第二路完成，到期清 bit15 并请求 vec 0x38。
 *     两路 bit ↔ vec 的对应是静态近似（ISR 结构只证明两路并存，未逐位绑定）；
 *   - 忙位由设备在完成时自动清（W1C 还是自动清静态不可区分，记为近似）；
 *   - 完成延迟由 D300_B_DEV700_DELAY（微秒，默认 0=立即）装载虚拟时钟定时器；
 *   - 外设身份（传输/DMA/传感定时）静态不能定性，本模型不猜。
 *
 * 默认关：D300_B_DEV700 未开时不建这块窗口，0x40070000 保持既有
 * 未映射读 0 / 写被吞掉的行为，与既有基线逐位一致。
 */
#define D300_DEV700_BASE   0x40070000
#define D300_DEV700_SIZE   0x100
#define D300_DEV700_REG12  0x12
#define D300_DEV700_CH7    0x0080u   /* +0x12 bit7：第一路忙/启动位 */
#define D300_DEV700_CH15   0x8000u   /* +0x12 bit15：第二路忙/完成位 */

