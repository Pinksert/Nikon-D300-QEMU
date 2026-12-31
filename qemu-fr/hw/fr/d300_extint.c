/*
 * d300_extint.c —— Round 251：FR60 GPIO 端口 6/B 与外部中断单元最小模型
 *
 * 默认关 D300_A_EXTINT=1，只在 A 侧 -M d300-a 建立；默认不建任何窗口，路径逐字节零改动。
 *
 * 建模窗口与语义：
 *   - PDR6 0x006 / PDRB 0x00b：端口数据寄存器（PDR 锁存 + 输入引脚采样视图）。
 *     PDR 读回逐位按 DDR 选择：DDR bit=1（输出）→PDR 锁存值；DDR bit=0（输入）→外部引脚电平。
 *     PDR 写只更新锁存值，输出脚由锁存驱动、输入脚不受影响（AN205262 Table 2-3）。
 *   - DDR6 0x406 / DDRB 0x40b：方向寄存器（1=输出，0=输入）。
 *   - PFR6 0x606 / PFRB 0x60b：复用寄存器（存读回；本最小模型不接具体外设复用功能）。
 *   - EIRR0 0x040：外部中断请求触发器。引脚事件按 ELVR0 检测后置 1；CPU 写 0 清位、
 *     写 1 无效（W0C）。W0C 清位后立即按当前引脚电平重新采样：电平触发通道若引脚
 *     仍处于有效电平会马上重新置位（无需等下次跳变或写 ELVR0），边沿触发通道保持清除。
 *   - ENIR0 0x041：外部中断输出使能（EIRR0 & ENIR0 才向 CPU 请求 INT0..INT7）。
 *   - ELVR0 0x042..0x043：16 位大端半字，通道 k 使用 bits[2k+1:2k]（低字节 0x043 对应
 *     INT0..INT3，高字节 0x042 对应 INT4..INT7）；LB:LA 00=L 电平、01=H 电平、
 *     10=上升沿、11=下降沿（AN205264 Table 1）。
 *
 * 外部引脚初值由显式模型旋钮 D300_A_EXTINT_P6 / D300_A_EXTINT_INT 给出（十六进制），
 * 默认 0。本模型不伪造板级信号源：运行期没有引脚跳变时不会触发任何中断，只提供
 * 未来接入真实外设/板级引脚驱动的寄存器语义底座；selftest 内通过 pin-set 接口验证逻辑。
 *
 * D300_A_EXTINT_SELFTEST=1：设备级自检，经真实 MMIO 读写函数重放 17 条手册/固件样例，
 * 输出 FR-EXTINT-TEST 行后复位，不影响客户机。
 *
 * D300_A_EXTINT_DRV=1（默认关，须配 D300_A_EXTINT=1）：显式外部 INT 引脚方波驱动器。
 * 由虚拟时钟 QEMUTimer 按半周期 D300_A_EXTINT_DRV_HALF_US（默认 1000us，钳位 1..1000000）
 * 对 D300_A_EXTINT_DRV_MASK（默认 0x08=INT3）指定的 int_pins 位做电平翻转，每次翻转只
 * 调用设备内 d300_extint_set_int_pins() 走真实 ELVR0 边沿/电平检测、EIRR0 锁存、ENIR0
 * 使能门控与 fr_request_irq/fr_cancel_irq 同步——不直接调用 fr_request_irq 注入中断，
 * 因此固件关闭 ENIR0 或切换边沿极性时行为与物理引脚一致。START_MS（默认 0）为首沿延迟
 * （首沿发生在 START_MS + HALF_US 处），MAX（默认 0 不限）为最大半周期边沿数；
 * D300_A_EXTINT_DRV_P6_MASK（默认 0）可选翻转 ext_pins6 外部采样位（不影响 PDR 输出锁存）。
 * 默认与 INT 引脚驱动器共用同一 HALF_US 边沿；D300_A_EXTINT_DRV_P6_HALF_US（默认 0=沿用
 * 同步模式）>0 且 P6_MASK 非 0 时改用独立 QEMUTimer，以该半周期单独翻转 ext_pins6，用于
 * 解耦 P62 门控引脚与 INT 引脚时序（例如 0x8E60A 需 P62=1、0x8E87E 回调需 P62=0）。
 * 仅诊断激励，未设置时不创建定时器、路径逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "cpu.h"

#include "d300_extint.h"
#include "d300_env.h"

typedef struct D300ExtInt D300ExtInt;
typedef struct D300ExtIntReg D300ExtIntReg;

enum {
    D300_EXTINT_REG_PDR6 = 0,
    D300_EXTINT_REG_DDR6,
    D300_EXTINT_REG_PFR6,
    D300_EXTINT_REG_PDRB,
    D300_EXTINT_REG_DDRB,
    D300_EXTINT_REG_PFRB,
};

struct D300ExtIntReg {
    D300ExtInt *s;
    int kind;
};

struct D300ExtInt {
    MemoryRegion iomem_int;
    MemoryRegion iomem_pdr6;
    MemoryRegion iomem_ddr6;
    MemoryRegion iomem_pfr6;
    MemoryRegion iomem_pdrb;
    MemoryRegion iomem_ddrb;
    MemoryRegion iomem_pfrb;
    D300ExtIntReg regs[6];
    CPUArchState *env;

    uint8_t eirr0;         /* 0x040 W0C */
    uint8_t enir0;         /* 0x041 */
    uint16_t elvr0;        /* 0x042..0x043 big-endian */

    uint8_t pdr6_latch;
    uint8_t ddr6;
    uint8_t pfr6;
    uint8_t pdrb_latch;
    uint8_t ddrb;
    uint8_t pfrb;

    uint8_t ext_pins6;     /* external level sampled on P60..P67 (input bits) */
    uint8_t ext_pinsb;     /* external level sampled on PB0..PB7 (input bits) */
    uint8_t int_pins;      /* external level on INT0..INT7 pins */
    uint8_t init_pins6;
    uint8_t init_pinsb;
    uint8_t init_int_pins;
    uint8_t irq_asserted;  /* EIRR0 & ENIR0 currently delivered to CPU */
    bool log_on;

    /* Default-off external INT pin square-wave driver (D300_A_EXTINT_DRV) */
    QEMUTimer *drv_timer;
    QEMUTimer *drv_p6_timer; /* non-NULL only with independent P6_HALF_US */
    bool drv_on;
    uint8_t drv_mask;
    uint8_t drv_p6_mask;
    uint64_t drv_half_ns;
    uint64_t drv_p6_half_ns;
    uint64_t drv_start_ns;
    uint64_t drv_max;
    uint64_t drv_edges;
    uint64_t drv_p6_toggles;

    /* Round 256: default-off event-paced P62/INT2 handshake pin responder
     * (D300_A_EXTINT_HS=1). Drives only external pin levels via the same
     * ext_pins6 / d300_extint_set_int_pins path as DRV; never writes guest
     * RAM/flags/slots and never calls fr_request_irq directly. */
    bool hs_on;
    QEMUTimer *hs_timer;
    int hs_step;       /* 1 = prep A pending, 2 = trigger B pending */
    uint64_t hs_pulses;
};

/* Pure function: PDR read view, bitwise mux of PDR output latch vs external pin. */
static uint8_t d300_extint_pdr_view(uint8_t latch, uint8_t ddr, uint8_t ext)
{
    return (uint8_t)((ddr & latch) | ((uint8_t)~ddr & ext));
}

/* Pure function: decode ELVR0 channel pair into 2-bit LB:LA mode. */
static unsigned d300_extint_elvr_mode(uint16_t elvr, unsigned ch)
{
    return (unsigned)((elvr >> (2u * ch)) & 0x3u);
}

/* Pure function: whether current pin transition/level triggers EIRR0 channel. */
static bool d300_extint_triggers(unsigned mode, uint8_t prev, uint8_t cur)
{
    switch (mode) {
    case 0u: /* low level */
        return cur == 0u;
    case 1u: /* high level */
        return cur != 0u;
    case 2u: /* rising edge */
        return prev == 0u && cur != 0u;
    default: /* 3: falling edge */
        return prev != 0u && cur == 0u;
    }
}

static uint8_t d300_extint_irq_line(const D300ExtInt *s)
{
    return (uint8_t)(s->eirr0 & s->enir0);
}

static void d300_extint_irq_sync(D300ExtInt *s)
{
    uint8_t want = d300_extint_irq_line(s);
    uint8_t diff = (uint8_t)(want ^ s->irq_asserted);
    unsigned ch;

    if (diff == 0u) {
        return;
    }
    for (ch = 0; ch < 8u; ch++) {
        uint8_t bit = (uint8_t)(1u << ch);
        if ((diff & bit) == 0u) {
            continue;
        }
        if (s->env != NULL) {
            if ((want & bit) != 0u) {
                fr_request_irq(s->env, 0x10u + ch, 0x1Au);
            } else {
                fr_cancel_irq(s->env, 0x10u + ch);
            }
        }
        if (s->log_on) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-EXTINT: irq INT%u vec=0x%02x %s eirr=0x%02x "
                          "enir=0x%02x\n", ch, 0x10u + ch,
                          (want & bit) ? "assert" : "clear",
                          s->eirr0, s->enir0);
        }
    }
    s->irq_asserted = want;
}

/* Sample current INT pin levels for level-sensitive channels; edges only on pin change. */
static void d300_extint_sample_levels(D300ExtInt *s)
{
    unsigned ch;

    for (ch = 0; ch < 8u; ch++) {
        unsigned mode = d300_extint_elvr_mode(s->elvr0, ch);
        uint8_t cur = (uint8_t)((s->int_pins >> ch) & 1u);
        if (mode <= 1u && d300_extint_triggers(mode, cur, cur)) {
            s->eirr0 |= (uint8_t)(1u << ch);
        }
    }
    d300_extint_irq_sync(s);
}

/* Device-internal pin-level update (intended for a future board/peripheral pin source
 * and for the model selftest; no synthetic event source is wired in this round). */
static void d300_extint_set_int_pins(D300ExtInt *s, uint8_t pins)
{
    uint8_t prev = s->int_pins;
    unsigned ch;

    s->int_pins = pins;
    for (ch = 0; ch < 8u; ch++) {
        unsigned mode = d300_extint_elvr_mode(s->elvr0, ch);
        uint8_t p = (uint8_t)((prev >> ch) & 1u);
        uint8_t c = (uint8_t)((pins >> ch) & 1u);
        if (d300_extint_triggers(mode, p, c)) {
            s->eirr0 |= (uint8_t)(1u << ch);
        }
    }
    d300_extint_irq_sync(s);
    if (s->log_on) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXTINT: int_pins 0x%02x->0x%02x eirr=0x%02x\n",
                      prev, pins, s->eirr0);
    }
}

/* Pure function: next driven pin byte (toggle masked bits, hold unmasked at init level). */
static uint8_t d300_extint_drv_next_pins(uint8_t cur, uint8_t init, uint8_t mask)
{
    return (uint8_t)(((cur ^ mask) & mask) | (init & (uint8_t)~mask));
}

static void d300_extint_drv_tick_cb(void *opaque)
{
    D300ExtInt *s = opaque;
    uint8_t next;

    if (!s->drv_on || s->drv_timer == NULL) {
        return;
    }
    if (s->drv_max != 0 && s->drv_edges >= s->drv_max) {
        return;
    }
    next = d300_extint_drv_next_pins(s->int_pins, s->init_int_pins, s->drv_mask);
    s->drv_edges++;
    if (s->drv_p6_mask != 0u && s->drv_p6_timer == NULL) {
        s->ext_pins6 = d300_extint_drv_next_pins(s->ext_pins6, s->init_pins6,
                                                 s->drv_p6_mask);
    }
    /* Route every edge through the real EIRR0/ELVR0/ENIR0 state machine only. */
    d300_extint_set_int_pins(s, next);
    if (s->log_on && (s->drv_edges <= 5u || (s->drv_edges % 500u) == 0u)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXTINT-DRV: edge=%llu int_pins=0x%02x eirr=0x%02x "
                      "enir=0x%02x ext_pins6=0x%02x\n",
                      (unsigned long long)s->drv_edges, s->int_pins, s->eirr0,
                      s->enir0, s->ext_pins6);
    }
    if (s->drv_max == 0 || s->drv_edges < s->drv_max) {
        timer_mod(s->drv_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  s->drv_half_ns);
    }
}

static void d300_extint_drv_p6_tick_cb(void *opaque)
{
    D300ExtInt *s = opaque;

    if (!s->drv_on || s->drv_p6_timer == NULL) {
        return;
    }
    if (s->drv_max != 0 && s->drv_p6_toggles >= s->drv_max) {
        return;
    }
    if (s->drv_p6_mask != 0u) {
        s->ext_pins6 = d300_extint_drv_next_pins(s->ext_pins6, s->init_pins6,
                                                 s->drv_p6_mask);
        s->drv_p6_toggles++;
        if (s->log_on && (s->drv_p6_toggles <= 5u ||
                          (s->drv_p6_toggles % 500u) == 0u)) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-EXTINT-DRV-P6: toggle=%llu ext_pins6=0x%02x "
                          "pdr6=0x%02x\n",
                          (unsigned long long)s->drv_p6_toggles, s->ext_pins6,
                          d300_extint_pdr_view(s->pdr6_latch, s->ddr6,
                                               s->ext_pins6));
        }
    }
    if (s->drv_max == 0 || s->drv_p6_toggles < s->drv_max) {
        timer_mod(s->drv_p6_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  s->drv_p6_half_ns);
    }
}

static void d300_extint_drv_schedule_initial(D300ExtInt *s)
{
    if (!s->drv_on || s->drv_timer == NULL) {
        return;
    }
    s->drv_edges = 0;
    timer_mod(s->drv_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
              s->drv_start_ns + s->drv_half_ns);
    if (s->drv_p6_timer != NULL) {
        s->drv_p6_toggles = 0;
        timer_mod(s->drv_p6_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  s->drv_start_ns + s->drv_p6_half_ns);
    }
}

/* Pure decision for handshake step pins (mode = ELVR0 ch2 2-bit mode, step 1 or 2).
 * step 1 prepares the pin level needed for a clean edge; step 2 produces it with
 * the P62 level required by the matching firmware callback. Returns 0 if no action. */
static int d300_extint_hs_step_pins(unsigned mode, int step, int *p6_hi, int *int2_hi)
{
    if (step == 1) {
        if (mode == 3u) {
            *p6_hi = 0;
            *int2_hi = 1;
            return 1;
        }
        if (mode == 2u) {
            *p6_hi = 0;
            *int2_hi = 0;
            return 1;
        }
        return 0;
    }
    if (step == 2) {
        if (mode == 3u) {
            *p6_hi = 0;
            *int2_hi = 0;
            return 1;
        }
        if (mode == 2u) {
            *p6_hi = 1;
            *int2_hi = 1;
            return 1;
        }
        return 0;
    }
    return 0;
}

/* Virtual-clock two-step pin responder callback. 10 us + 10 us stays well inside
 * the 200 us D592 window, and re-checks ENIR0 bit2 so a disarmed line never pulses. */
static void d300_extint_hs_tick_cb(void *opaque)
{
    D300ExtInt *s = opaque;
    unsigned mode;
    int p6_hi = 0, int2_hi = 0;
    int step = s->hs_step;

    s->hs_step = 0;
    if (!s->hs_on || s->hs_timer == NULL) {
        return;
    }
    if ((s->enir0 & 0x04u) == 0u) {
        return;
    }
    mode = d300_extint_elvr_mode(s->elvr0, 2u);
    if (!d300_extint_hs_step_pins(mode, step, &p6_hi, &int2_hi)) {
        return;
    }
    if (p6_hi) {
        s->ext_pins6 |= 0x04u;
    } else {
        s->ext_pins6 &= (uint8_t)~0x04u;
    }
    d300_extint_set_int_pins(s, (uint8_t)(int2_hi
                                         ? (s->int_pins | 0x04u)
                                         : (s->int_pins & (uint8_t)~0x04u)));
    s->hs_pulses++;
    if (s->log_on && (s->hs_pulses <= 20u || (s->hs_pulses % 100u) == 0u)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXTINT-HS: step=%d mode=%u enir=0x%02x elvr0=0x%04x "
                      "p6_hi=%d int2_hi=%d pulses=%llu\n",
                      step, mode, s->enir0, s->elvr0, p6_hi, int2_hi,
                      (unsigned long long)s->hs_pulses);
    }
    if (step == 1) {
        s->hs_step = 2;
        timer_mod(s->hs_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10000ULL);
    }
}

/* Called after ENIR0 write: 0->1 on bit2 schedules next handshake edge; 1->0 cancels pending. */
static void d300_extint_hs_on_enir(D300ExtInt *s, uint8_t prev_enir, uint8_t next_enir)
{
    if (!s->hs_on || s->hs_timer == NULL) {
        return;
    }
    if (!(prev_enir & 0x04u) && (next_enir & 0x04u)) {
        if (s->hs_step != 0) {
            timer_del(s->hs_timer);
        }
        s->hs_step = 1;
        timer_mod(s->hs_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10000ULL);
    } else if (!(next_enir & 0x04u) && s->hs_step != 0) {
        timer_del(s->hs_timer);
        s->hs_step = 0;
    }
}

static void d300_extint_reset_regs(D300ExtInt *s)
{
    if (s->irq_asserted != 0u && s->env != NULL) {
        unsigned ch;
        for (ch = 0; ch < 8u; ch++) {
            if ((s->irq_asserted & (1u << ch)) != 0u) {
                fr_cancel_irq(s->env, 0x10u + ch);
            }
        }
    }
    s->eirr0 = 0;
    s->enir0 = 0;
    s->elvr0 = 0;
    s->pdr6_latch = 0;
    s->ddr6 = 0;
    s->pfr6 = 0;
    s->pdrb_latch = 0;
    s->ddrb = 0;
    s->pfrb = 0;
    s->irq_asserted = 0;
    s->ext_pins6 = s->init_pins6;
    s->ext_pinsb = s->init_pinsb;
    s->int_pins = s->init_int_pins;
}

static void d300_extint_reset(void *opaque)
{
    D300ExtInt *s = opaque;

    if (s->drv_timer != NULL) {
        timer_del(s->drv_timer);
    }
    if (s->drv_p6_timer != NULL) {
        timer_del(s->drv_p6_timer);
    }
    if (s->hs_timer != NULL) {
        timer_del(s->hs_timer);
    }
    s->hs_step = 0;
    d300_extint_reset_regs(s);
    d300_extint_drv_schedule_initial(s);
}

static uint64_t d300_extint_int_read(void *opaque, hwaddr off, unsigned size)
{
    D300ExtInt *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > 4u) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        uint8_t b = 0;
        switch (off + i) {
        case 0u:
            b = s->eirr0;
            break;
        case 1u:
            b = s->enir0;
            break;
        case 2u:
            b = (uint8_t)(s->elvr0 >> 8);
            break;
        case 3u:
            b = (uint8_t)(s->elvr0 & 0xFFu);
            break;
        default:
            break;
        }
        v = (v << 8) | b;
    }
    return v;
}

static void d300_extint_int_write(void *opaque, hwaddr off, uint64_t val,
                                  unsigned size)
{
    D300ExtInt *s = opaque;
    bool elvr_dirty = false;
    bool eirr_dirty = false;
    unsigned i;

    if (off + size > 4u) {
        return;
    }
    for (i = 0; i < size; i++) {
        uint8_t b = (uint8_t)((val >> (8u * (size - 1u - i))) & 0xFFu);
        switch (off + i) {
        case 0u: /* EIRR0: W0C, write 1 has no effect; re-sample levels below */
            s->eirr0 &= b;
            eirr_dirty = true;
            break;
        case 1u: { /* ENIR0 */
            uint8_t prev_enir = s->enir0;
            s->enir0 = b;
            d300_extint_irq_sync(s);
            d300_extint_hs_on_enir(s, prev_enir, s->enir0);
            break;
        }
        case 2u: /* ELVR0 high byte: INT4..INT7 pairs */
            s->elvr0 = (uint16_t)((s->elvr0 & 0x00FFu) |
                                  ((uint16_t)b << 8));
            elvr_dirty = true;
            break;
        case 3u: /* ELVR0 low byte: INT0..INT3 pairs */
            s->elvr0 = (uint16_t)((s->elvr0 & 0xFF00u) | b);
            elvr_dirty = true;
            break;
        default:
            break;
        }
    }
    if (elvr_dirty || eirr_dirty) {
        d300_extint_sample_levels(s);
    }
}

static const MemoryRegionOps d300_extint_int_ops = {
    .read = d300_extint_int_read,
    .write = d300_extint_int_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static uint64_t d300_extint_reg_read(void *opaque, hwaddr off, unsigned size)
{
    D300ExtIntReg *r = opaque;
    D300ExtInt *s = r->s;

    if (size != 1u || off != 0u) {
        return 0;
    }
    switch (r->kind) {
    case D300_EXTINT_REG_PDR6:
        return d300_extint_pdr_view(s->pdr6_latch, s->ddr6, s->ext_pins6);
    case D300_EXTINT_REG_DDR6:
        return s->ddr6;
    case D300_EXTINT_REG_PFR6:
        return s->pfr6;
    case D300_EXTINT_REG_PDRB:
        return d300_extint_pdr_view(s->pdrb_latch, s->ddrb, s->ext_pinsb);
    case D300_EXTINT_REG_DDRB:
        return s->ddrb;
    case D300_EXTINT_REG_PFRB:
        return s->pfrb;
    default:
        break;
    }
    return 0;
}

static void d300_extint_reg_write(void *opaque, hwaddr off, uint64_t val,
                                  unsigned size)
{
    D300ExtIntReg *r = opaque;
    D300ExtInt *s = r->s;
    uint8_t b = (uint8_t)(val & 0xFFu);

    if (size != 1u || off != 0u) {
        return;
    }
    switch (r->kind) {
    case D300_EXTINT_REG_PDR6:
        s->pdr6_latch = b;
        break;
    case D300_EXTINT_REG_DDR6:
        s->ddr6 = b;
        break;
    case D300_EXTINT_REG_PFR6:
        s->pfr6 = b;
        break;
    case D300_EXTINT_REG_PDRB:
        s->pdrb_latch = b;
        break;
    case D300_EXTINT_REG_DDRB:
        s->ddrb = b;
        break;
    case D300_EXTINT_REG_PFRB:
        s->pfrb = b;
        break;
    default:
        break;
    }
    if (s->log_on) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXTINT: reg kind=%d <- 0x%02x pdr6=0x%02x ddr6=0x%02x "
                      "pfr6=0x%02x pdrb=0x%02x ddrb=0x%02x pfrb=0x%02x\n",
                      r->kind, b, s->pdr6_latch, s->ddr6, s->pfr6,
                      s->pdrb_latch, s->ddrb, s->pfrb);
    }
}

static const MemoryRegionOps d300_extint_reg_ops = {
    .read = d300_extint_reg_read,
    .write = d300_extint_reg_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static uint8_t r8(D300ExtInt *s, hwaddr off)
{
    return (uint8_t)d300_extint_int_read(s, off, 1);
}

static void w8(D300ExtInt *s, hwaddr off, uint8_t v)
{
    d300_extint_int_write(s, off, v, 1);
}

static uint8_t regr(D300ExtInt *s, int kind)
{
    D300ExtIntReg *r = &s->regs[kind];
    return (uint8_t)d300_extint_reg_read(r, 0, 1);
}

static void regw(D300ExtInt *s, int kind, uint8_t v)
{
    D300ExtIntReg *r = &s->regs[kind];
    d300_extint_reg_write(r, 0, v, 1);
}

static void extint_test_line(const char *kind, unsigned got, unsigned expect,
                             unsigned *fails, unsigned *total)
{
    bool ok = got == expect;

    (*total)++;
    if (!ok) {
        (*fails)++;
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-EXTINT-TEST: kind=%s got=0x%02x expect=0x%02x %s\n",
                  kind, got, expect, ok ? "PASS" : "FAIL");
}

static void d300_extint_selftest(D300ExtInt *s)
{
    CPUArchState *saved_env = s->env;
    unsigned fails = 0;
    unsigned total = 0;
    unsigned got, expect;

    /* Keep selftest entirely device-local: no guest IRQ injection. */
    s->env = NULL;
    d300_extint_reset_regs(s);

    /* 1. Reset state: all registers 0. */
    got = (unsigned)((regr(s, D300_EXTINT_REG_PDR6) << 24) |
                     (regr(s, D300_EXTINT_REG_DDR6) << 16) |
                     (regr(s, D300_EXTINT_REG_PFR6) << 8) |
                     r8(s, 0));
    extint_test_line("reset_zero", got, 0x00000000u, &fails, &total);

    /* 2. Output pin reads PDR latch, ignoring external pin level (DDR=1). */
    regw(s, D300_EXTINT_REG_PDR6, 0x02);
    regw(s, D300_EXTINT_REG_DDR6, 0x02);
    s->ext_pins6 = 0x00;
    extint_test_line("pdr_output_latch", regr(s, D300_EXTINT_REG_PDR6),
                     0x02u, &fails, &total);

    /* 3. Input pin reads sampled external level (DDR=0), PDR write does not override. */
    regw(s, D300_EXTINT_REG_DDR6, 0x00);
    regw(s, D300_EXTINT_REG_PFR6, 0x64);
    regw(s, D300_EXTINT_REG_PDR6, 0x00);
    s->ext_pins6 = 0xA5;
    got = regr(s, D300_EXTINT_REG_PDR6);
    expect = 0xA5u;
    extint_test_line("pdr_input_pins", got, expect, &fails, &total);
    extint_test_line("pfr_readback", regr(s, D300_EXTINT_REG_PFR6),
                     0x64u, &fails, &total);

    /* 4. Mixed direction view: DDR6=0x92, latch=0x02, ext=0x08 -> 0x0A (R250 firmware). */
    regw(s, D300_EXTINT_REG_DDR6, 0x92);
    regw(s, D300_EXTINT_REG_PDR6, 0x02);
    s->ext_pins6 = 0x08;
    extint_test_line("pdr_mixed_ddr92", regr(s, D300_EXTINT_REG_PDR6),
                     0x0Au, &fails, &total);
    regw(s, D300_EXTINT_REG_DDR6, 0x90);
    s->ext_pins6 = 0x08;
    extint_test_line("pdr_mixed_ddr90", regr(s, D300_EXTINT_REG_PDR6),
                     0x08u, &fails, &total);

    /* 5. Port B has the same read rule. */
    regw(s, D300_EXTINT_REG_PDRB, 0x08);
    regw(s, D300_EXTINT_REG_DDRB, 0x48);
    regw(s, D300_EXTINT_REG_PFRB, 0x11);
    s->ext_pinsb = 0x03;
    got = regr(s, D300_EXTINT_REG_PDRB);
    expect = 0x0Bu; /* output latch bit3=1 | input pins bit1:0=11 */
    extint_test_line("pdrb_mixed", got, expect, &fails, &total);

    /* 6. EIRR0 W0C: writing 1 cannot set. Program all channels rising-edge first
     * so the post-W0C level re-sample cannot latch from active-low default pins. */
    d300_extint_reset_regs(s);
    d300_extint_int_write(s, 2, 0xAAAAu, 2); /* all channels rising edge */
    d300_extint_set_int_pins(s, 0x00);
    w8(s, 0, 0xFF);
    extint_test_line("eirr_write1_no_set", r8(s, 0), 0x00u, &fails, &total);

    /* 7. INT3 falling edge (firmware 0xAD58E ELVR0=0xC0): 1->0 latches bit3.
     * Program all ELVR0 pairs atomically before driving pins; non-target channels
     * are rising-edge so they stay quiet. */
    d300_extint_int_write(s, 2, 0xAAEAu, 2); /* ch3 falling 11, ch0..2 rising 10 */
    d300_extint_set_int_pins(s, 0x08);
    extint_test_line("elvr_int3_falling_arm", d300_extint_irq_line(s),
                     0x00u, &fails, &total);
    d300_extint_set_int_pins(s, 0x00);
    extint_test_line("int3_falling_latch", r8(s, 0), 0x08u, &fails, &total);

    /* 8. ENIR0 gates EIRR0 output request (INT3 enable bit3). */
    w8(s, 1, 0x00);
    extint_test_line("enir_gate_off", d300_extint_irq_line(s),
                     0x00u, &fails, &total);
    w8(s, 1, 0x08);
    extint_test_line("enir_gate_on", d300_extint_irq_line(s),
                     0x08u, &fails, &total);

    /* 9. W0C clear re-samples pin levels: live low-level ch3 immediately re-latches,
     * while rising-edge ch1 stays cleared; W0C itself cannot set bits. */
    d300_extint_int_write(s, 2, 0x0000u, 2); /* all channels low-level */
    got = r8(s, 0);
    /* pin3=0 active low; other pins all 0 active low -> 0xFF expected. */
    extint_test_line("level_low_all", got, 0xFFu, &fails, &total);
    d300_extint_int_write(s, 2, 0xAA2Au, 2); /* ch3 low-level, others rising edge */
    w8(s, 0, 0x00);                          /* clear all; live ch3 re-latches only */
    d300_extint_set_int_pins(s, 0x02);       /* rising edge on ch1 latches bit1 */
    w8(s, 0, 0xFD);                          /* W0C bit1; live level ch3 re-latches */
    extint_test_line("eirr_w0c_selective", r8(s, 0), 0x08u, &fails, &total);

    /* 10. INT2 falling edge (firmware 0x8E780 ELVR0 bits5:4=11). */
    d300_extint_reset_regs(s);
    d300_extint_int_write(s, 2, 0xAABAu, 2); /* ch2 falling 11, other ch0..3 rising 10 */
    d300_extint_set_int_pins(s, 0x04);
    d300_extint_set_int_pins(s, 0x00);
    extint_test_line("int2_falling_latch", r8(s, 0), 0x04u, &fails, &total);

    /* 11. Rising edge on INT1 (ELVR0 pair 10b << 2 = 0x08). */
    d300_extint_reset_regs(s);
    d300_extint_int_write(s, 2, 0xAAAAu, 2); /* all channels rising edge */
    d300_extint_set_int_pins(s, 0x02);
    extint_test_line("int1_rising_latch", r8(s, 0), 0x02u, &fails, &total);

    /* 12. ELVR0 16-bit big-endian access at 0x042: 0xE4C0 -> read back 0xE4C0. */
    d300_extint_reset_regs(s);
    d300_extint_int_write(s, 2, 0xE4C0u, 2);
    got = (unsigned)d300_extint_int_read(s, 2, 2);
    extint_test_line("elvr_word_be", got, 0xE4C0u, &fails, &total);

    qemu_log_mask(LOG_UNIMP,
                  "FR-EXTINT-TEST: RESULT %s fails=%u total=%u\n",
                  fails == 0u ? "PASS" : "FAIL", fails, total);
    d300_extint_reset_regs(s);
    s->env = saved_env;
}

void d300_add_extint(MachineState *machine, CPUArchState *env)
{
    D300ExtInt *s = g_new0(D300ExtInt, 1);
    const char *p6s = getenv("D300_A_EXTINT_P6");
    const char *ints = getenv("D300_A_EXTINT_INT");
    const char *pbs = getenv("D300_A_EXTINT_PB");
    const char *mstr = getenv("D300_A_EXTINT_DRV_MASK");
    const char *p6m = getenv("D300_A_EXTINT_DRV_P6_MASK");
    const char *p6hu = getenv("D300_A_EXTINT_DRV_P6_HALF_US");
    const char *hus = getenv("D300_A_EXTINT_DRV_HALF_US");
    const char *sms = getenv("D300_A_EXTINT_DRV_START_MS");
    const char *dmax = getenv("D300_A_EXTINT_DRV_MAX");
    unsigned long long half_us = 1000ULL;
    unsigned long long p6_half_us = 0ULL;
    unsigned long long start_ms = 0ULL;
    unsigned long long max_edges = 0ULL;
    int i;

    s->env = env;
    s->init_pins6 = (p6s && p6s[0]) ?
        (uint8_t)(strtoul(p6s, NULL, 0) & 0xFFu) : 0;
    s->init_int_pins = (ints && ints[0]) ?
        (uint8_t)(strtoul(ints, NULL, 0) & 0xFFu) : 0;
    s->init_pinsb = (pbs && pbs[0]) ?
        (uint8_t)(strtoul(pbs, NULL, 0) & 0xFFu) : 0;
    s->log_on = d300_env_on("D300_A_EXTINT_LOG");

    for (i = 0; i < 6; i++) {
        s->regs[i].s = s;
        s->regs[i].kind = i;
    }
    d300_extint_reset_regs(s);
    qemu_register_reset(d300_extint_reset, s);

    memory_region_init_io(&s->iomem_int, NULL, &d300_extint_int_ops, s,
                          "d300-a.extint-int", 4);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_EXTINT_EIRR0,
                                        &s->iomem_int, 4);

    memory_region_init_io(&s->iomem_pdr6, NULL, &d300_extint_reg_ops,
                          &s->regs[D300_EXTINT_REG_PDR6],
                          "d300-a.extint-pdr6", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_EXTINT_PDR6,
                                        &s->iomem_pdr6, 4);
    memory_region_init_io(&s->iomem_ddr6, NULL, &d300_extint_reg_ops,
                          &s->regs[D300_EXTINT_REG_DDR6],
                          "d300-a.extint-ddr6", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_EXTINT_DDR6,
                                        &s->iomem_ddr6, 4);
    memory_region_init_io(&s->iomem_pfr6, NULL, &d300_extint_reg_ops,
                          &s->regs[D300_EXTINT_REG_PFR6],
                          "d300-a.extint-pfr6", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_EXTINT_PFR6,
                                        &s->iomem_pfr6, 4);

    memory_region_init_io(&s->iomem_pdrb, NULL, &d300_extint_reg_ops,
                          &s->regs[D300_EXTINT_REG_PDRB],
                          "d300-a.extint-pdrb", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_EXTINT_PDRB,
                                        &s->iomem_pdrb, 4);
    memory_region_init_io(&s->iomem_ddrb, NULL, &d300_extint_reg_ops,
                          &s->regs[D300_EXTINT_REG_DDRB],
                          "d300-a.extint-ddrb", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_EXTINT_DDRB,
                                        &s->iomem_ddrb, 4);
    memory_region_init_io(&s->iomem_pfrb, NULL, &d300_extint_reg_ops,
                          &s->regs[D300_EXTINT_REG_PFRB],
                          "d300-a.extint-pfrb", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        D300_EXTINT_PFRB,
                                        &s->iomem_pfrb, 4);

    qemu_log_mask(LOG_UNIMP,
                  "FR-EXTINT: PDR6(0x006)/DDR6(0x406)/PFR6(0x606), "
                  "PDRB(0x00b)/DDRB(0x40b)/PFRB(0x60b), "
                  "EIRR0(0x040)/ENIR0(0x041)/ELVR0(0x042) modeled "
                  "(default off), pins6=0x%02x pinsb=0x%02x int=0x%02x\n",
                  s->init_pins6, s->init_pinsb, s->init_int_pins);

    if (d300_env_on("D300_A_EXTINT_SELFTEST")) {
        d300_extint_selftest(s);
    }

    /* Optional default-off pin square-wave driver: created only after selftest. */
    s->drv_on = d300_env_on("D300_A_EXTINT_DRV");
    if (s->drv_on) {
        s->drv_mask = (mstr && mstr[0]) ?
            (uint8_t)(strtoul(mstr, NULL, 0) & 0xFFu) : 0x08u;
        s->drv_p6_mask = (p6m && p6m[0]) ?
            (uint8_t)(strtoul(p6m, NULL, 0) & 0xFFu) : 0u;
        if (hus && hus[0]) {
            half_us = strtoull(hus, NULL, 10);
        }
        if (half_us < 1ULL) {
            half_us = 1ULL;
        } else if (half_us > 1000000ULL) {
            half_us = 1000000ULL;
        }
        if (sms && sms[0]) {
            start_ms = strtoull(sms, NULL, 10);
        }
        if (start_ms > 600000ULL) {
            start_ms = 600000ULL;
        }
        if (dmax && dmax[0]) {
            max_edges = strtoull(dmax, NULL, 10);
        }
        s->drv_half_ns = (uint64_t)half_us * 1000ULL;
        s->drv_start_ns = (uint64_t)start_ms * 1000000ULL;
        s->drv_max = (uint64_t)max_edges;
        s->drv_edges = 0;
        s->drv_p6_toggles = 0;
        s->drv_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                    d300_extint_drv_tick_cb, s);
        if (p6hu && p6hu[0]) {
            p6_half_us = strtoull(p6hu, NULL, 10);
        }
        if (p6_half_us > 0ULL && s->drv_p6_mask != 0u) {
            if (p6_half_us > 1000000ULL) {
                p6_half_us = 1000000ULL;
            }
            s->drv_p6_half_ns = (uint64_t)p6_half_us * 1000ULL;
            s->drv_p6_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                           d300_extint_drv_p6_tick_cb, s);
        }
        d300_extint_drv_schedule_initial(s);
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXTINT-DRV: start mask=0x%02x p6_mask=0x%02x "
                      "half_us=%llu start_ms=%llu max=%llu\n",
                      s->drv_mask, s->drv_p6_mask,
                      (unsigned long long)half_us,
                      (unsigned long long)start_ms,
                      (unsigned long long)max_edges);
        if (s->drv_p6_timer != NULL) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-EXTINT-DRV: p6_half_us=%llu independent=1\n",
                          (unsigned long long)p6_half_us);
        }
    }

    s->hs_on = d300_env_on("D300_A_EXTINT_HS");
    if (s->hs_on) {
        s->hs_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                   d300_extint_hs_tick_cb, s);
        s->hs_step = 0;
        s->hs_pulses = 0;
        /* Idle levels P62=1, INT2=1 (unmasked bit2 high for optional INT3-only DRV). */
        s->init_pins6 |= 0x04u;
        s->init_int_pins |= 0x04u;
        s->ext_pins6 |= 0x04u;
        s->int_pins |= 0x04u;
        qemu_log_mask(LOG_UNIMP,
                      "FR-EXTINT-HS: start enabled=1 idle_p62=1 idle_int2=1\n");
    }
}
