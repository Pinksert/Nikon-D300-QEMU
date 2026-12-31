/*
 * d300_a_frt_be.c —— A 侧 FRT ch.BE 双通道锁存比较定时器（自 nikon_d300.c 拆分）
 *
 * 仅做模块化搬迁，保持寄存器语义、环境变量名与诊断日志前缀不变。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "cpu.h"
#include "d300_a_frt_be.h"

/* ---- R208: A-side FRT ch.BE free-run + compare-match timer (default off: D300_A_FRT_BE=1) ----
 * Verified contract from A3000111.bin (user boot-order trace + disassembly):
 *   0x0A7F98..0x0A7FB4: [0xAA] = [0xBE] + [0x41834] (0x28/0x112/0x271);
 *     0x0A7FA8 borh #0x2 @[0xAB] sets the start bit, [0xB0].bit1 armed.
 *   0x0A7FC6: Task6 enters wai_flg(4, 0x780, 2).
 *   0x0A92E8: vec 0x3E ch1 callback installed at [0x3F0E4]; reads [0xBE],
 *     rearms [0xAA] = [0xBE] + 0x7A2, writes TX byte, set_flg(4, 0x100).
 *   ICR for vec 0x3E is [0x46E] = 0x1A (level 26, enabled).
 * Minimal model: [0xBE..0xBF] 16-bit big-endian free-running counter,
 * [0xAA..0xAB] 16-bit compare register; writing the start bit [0xAB].bit5
 * (mask 0x20 from `borh #0x2`) arms a virtual-clock periodic counter, and
 * (cnt & 0x1FFF) == (cmp & 0x1FFF) requests A vec 0x3E (level 0x1A).
 * No guest RAM writes except the two registed windows; no self-issued IRQ;
 * reset does not call fr_cancel_irq (shared vector safety).
 */
static uint16_t d300_a_frtbe_be16(const uint8_t b[2])
{
    return (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
}

static void d300_a_frtbe_put16(uint8_t b[2], uint16_t v)
{
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)(v & 0xFFu);
}

void d300_a_frtbe_timer_cb(void *opaque)
{
    D300AFrtBe *d = opaque;
    uint16_t cnt;
    uint16_t cmp;

    d->ticks++;
    cnt = (uint16_t)(d300_a_frtbe_be16(d->cnt) + 1u);
    d300_a_frtbe_put16(d->cnt, cnt);
    cmp = d300_a_frtbe_be16(d->cmp);
    if (d->latch_mode) {
        uint16_t cmp_a = d300_a_frtbe_be16(d->cmp_a);
        bool ma = (d->b1 & 0x10u) && cnt == cmp_a;
        bool mb = (d->b1 & 0x20u) && cnt == cmp;
        if (ma) {
            d->b1 |= 0x40u;
            d->match_a_count++;
        }
        if (mb) {
            d->b1 |= 0x80u;
            d->match_b_count++;
        }
        if (ma || mb) {
            d->irq_count++;
            if (d->env) {
                fr_request_irq(d->env, d->vec, d->level);
            }
            if (d->log_on && d->irq_count <= 128) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-FRTLATCH: vec 0x%02x #%u cnt=0x%04x cmpA=0x%04x cmpB=0x%04x b1=0x%02x ma=%d mb=%d\n",
                              d->vec, d->irq_count, cnt, cmp_a, cmp, d->b1, ma, mb);
            }
        }
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
        return;
    }
    if (d->armed && (cnt & D300_A_FRT_BE_MASK) == (cmp & D300_A_FRT_BE_MASK)) {
        d->armed = false;
        d->irq_count++;
        if (d->env) {
            fr_request_irq(d->env, d->vec, d->level);
        }
        if (d->log_on && d->irq_count <= 32) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-FRTBE: vec 0x%02x #%u cnt=0x%04x cmp=0x%04x\n",
                          d->vec, d->irq_count, cnt, cmp);
        }
    }
    timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
}

static uint64_t d300_a_frtbe_read(void *opaque, hwaddr off, unsigned size, bool is_cnt)
{
    D300AFrtBe *d = opaque;
    const uint8_t *p = is_cnt ? d->cnt : d->cmp;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 2) ? p[off + i] : 0);
    }
    return v;
}

static void d300_a_frtbe_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size, bool is_cnt)
{
    D300AFrtBe *d = opaque;
    unsigned i;
    if (is_cnt) {
        return; /* free-running counter: firmware reads only */
    }
    for (i = 0; i < size; i++) {
        if (off + i < 2) {
            d->cmp[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    if (d->latch_mode) {
        return; /* latch mode arms via b1 software enable bits, counter free-runs */
    }
    if (d->cmp[1] & D300_A_FRT_BE_ARM) {
        if (!d->armed) {
            d->armed = true;
            if (d->timer) {
                timer_mod(d->timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
            }
        }
    } else if (d->armed) {
        d->armed = false;
        if (d->timer) {
            timer_del(d->timer);
        }
    }
}

static uint64_t d300_a_frtbe_cmp_read(void *opaque, hwaddr off, unsigned size)
{
    return d300_a_frtbe_read(opaque, off, size, false);
}

static void d300_a_frtbe_cmp_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    d300_a_frtbe_write(opaque, off, val, size, false);
}

static uint64_t d300_a_frtbe_cnt_read(void *opaque, hwaddr off, unsigned size)
{
    return d300_a_frtbe_read(opaque, off, size, true);
}

static void d300_a_frtbe_cnt_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    d300_a_frtbe_write(opaque, off, val, size, true);
}

const MemoryRegionOps d300_a_frtbe_cmp_ops = {
    .read = d300_a_frtbe_cmp_read,
    .write = d300_a_frtbe_cmp_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

const MemoryRegionOps d300_a_frtbe_cnt_ops = {
    .read = d300_a_frtbe_cnt_read,
    .write = d300_a_frtbe_cnt_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static uint64_t d300_a_frtbe_cmp_a_read(void *opaque, hwaddr off, unsigned size)
{
    D300AFrtBe *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 2) ? d->cmp_a[off + i] : 0);
    }
    return v;
}

static void d300_a_frtbe_cmp_a_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AFrtBe *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < 2) {
            d->cmp_a[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
}

const MemoryRegionOps d300_a_frtbe_cmp_a_ops = {
    .read = d300_a_frtbe_cmp_a_read,
    .write = d300_a_frtbe_cmp_a_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static uint64_t d300_a_frtbe_b1_read(void *opaque, hwaddr off, unsigned size)
{
    D300AFrtBe *d = opaque;
    return d->b1;
}

static void d300_a_frtbe_b1_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AFrtBe *d = opaque;
    d->b1 = (uint8_t)val;
}

const MemoryRegionOps d300_a_frtbe_b1_ops = {
    .read = d300_a_frtbe_b1_read,
    .write = d300_a_frtbe_b1_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

void d300_a_frtbe_reset(void *opaque)
{
    D300AFrtBe *d = opaque;
    if (d->timer) {
        timer_del(d->timer);
    }
    memset(d->cmp, 0, sizeof(d->cmp));
    memset(d->cmp_a, 0, sizeof(d->cmp_a));
    memset(d->cnt, 0, sizeof(d->cnt));
    d->b1 = 0;
    d->armed = false;
    d->ticks = 0;
    d->irq_count = 0;
    d->match_a_count = 0;
    d->match_b_count = 0;
    if (d->latch_mode && d->timer) {
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
    }
}

