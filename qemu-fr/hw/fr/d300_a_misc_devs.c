/*
 * d300_a_misc_devs.c —— A 侧握手/事件/DMA 小型外设组（自 nikon_d300.c 拆分）
 *
 * 仅做模块化搬迁，保持寄存器语义、环境变量名与诊断日志前缀不变。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "cpu.h"
#include "d300_a_misc_devs.h"

static uint64_t d300_a_af_read(void *opaque, hwaddr off, unsigned size)
{
    D300AAf *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_af_write(void *opaque, hwaddr off, uint64_t val,
                            unsigned size)
{
    D300AAf *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= 0x80; /* 完成位 bit7 置 1（仅 D300_A_AF=1 启用） */
    }
}

const MemoryRegionOps d300_a_af_ops = {
    .read = d300_a_af_read,
    .write = d300_a_af_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

/* ---- R18：A 侧 0x524 / 0x534「启动位→完成位」握手近似模型（默认关）----
 * 形态与既有 D300_A_AF(0xAF, bit1→bit7)、D300_A_ADC(0x174, bit1→bit6) 同构：
 * 固件 `BORL #2,@reg` 置命令位 bit1(0x02)，随后 `BTSTH #4,@reg` 轮询完成位
 * bit6(0x40)；模型在检测到 bit1 写 1 时立即置 bit6 完成位，不造伪中断/伪事件。
 *
 * ⚠️ 同构握手模式近似模型，默认关，非硅级身份确认：寄存器名、外设型号与真实
 *    完成条件（外部器件/DMA/中断）未逆向确认，仅依据「谁被轮询、哪一位被置起
 *    来启动」建模；对照 emu/frbox/dev_xfer.py（Oracle 同口径假设表）。
 */
static uint64_t d300_a_xfer_read(void *opaque, hwaddr off, unsigned size)
{
    D300AXfer *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_xfer_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300AXfer *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= a->done_mask; /* 命令位 bit1 已置：置完成位（近似，bit6=0x40） */
    }
}

const MemoryRegionOps d300_a_xfer_ops = {
    .read = d300_a_xfer_read,
    .write = d300_a_xfer_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};


/* ---- R13：A 侧 0x590-0x59F 事件器件（默认关，D300_A_D592=1）----
 * 固件 0xA64EA 写 0x592|=3、置 0x595 bit4 后睡 0xA652A；本器件在 0.2ms
 * 后置 0x595 bit0 并请求 vec 0x1E（lvl 0x10），vec 0x1E ISR 0x080C52
 * btstl #1 @0x595 门控清 bit0 后 call 槽 0x3F054→wup_tsk(5)。
 */
void d300_a_d592_timer_cb(void *opaque)
{
    D300AD592 *d = opaque;
    d->pending = 0;
    d->regs[5] |= 0x01u;
    if (d->env) {
        fr_request_irq(d->env, 0x1E, 0x10);
    }
    qemu_log_mask(LOG_UNIMP, "FR-A-D592: vec 0x1E raised regs[5]=0x%02x\n", d->regs[5]);
}

static void d300_a_d592_update(D300AD592 *d)
{
    bool trig = ((d->regs[3] & 0x03u) == 0x03u) && (d->regs[5] & 0x10u);
    if (trig && !d->pending) {
        d->pending = 1;
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
    } else if (!trig) {
        if (d->pending) {
            timer_del(d->timer);
            d->pending = 0;
        }
        if (d->env && !(d->regs[5] & 0x01u)) {
            fr_cancel_irq(d->env, 0x1E);
        }
    }
}

static uint64_t d300_a_d592_read(void *opaque, hwaddr off, unsigned size)
{
    D300AD592 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 16) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_d592_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AD592 *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < 16) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    d300_a_d592_update(d);
}

const MemoryRegionOps d300_a_d592_ops = {
    .read = d300_a_d592_read,
    .write = d300_a_d592_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

void d300_a_d592_reset(void *opaque)
{
    D300AD592 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env && (d->pending || (d->regs[5] & 0x01u))) {
        fr_cancel_irq(d->env, 0x1E);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
}

/* ---- G6：A 侧 0x580-0x58F 事件器件（默认关，D300_A_D582=1，对称于 R13 D300_A_D592）----
 * 固件 0xAF558/0xB809E/0xDD40C 写 0x583(regs[3]) bits1/0=3、置 0x585(regs[5]) bit4=1；
 * 本器件在 0.2ms 后置 0x585 bit0 并请求 vec 0x1D（lvl 0x10），
 * vec 0x1D ISR 0x080C24 清 0x585 bit0 后 call 槽 0x3F050（0x0AE08A）。
 */
void d300_a_d582_timer_cb(void *opaque)
{
    D300AD582 *d = opaque;
    d->pending = 0;
    d->regs[5] |= 0x01u;
    if (d->env) {
        fr_request_irq(d->env, 0x1D, 0x10);
    }
    if (!d->log_quiet) {
        qemu_log_mask(LOG_UNIMP, "FR-A-D582: vec 0x1D raised regs[5]=0x%02x\n", d->regs[5]);
    }
}

static void d300_a_d582_update(D300AD582 *d)
{
    bool trig = ((d->regs[3] & 0x03u) == 0x03u) && (d->regs[5] & 0x10u);
    if (trig && !d->pending) {
        d->pending = 1;
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
    } else if (!trig) {
        if (d->pending) {
            timer_del(d->timer);
            d->pending = 0;
        }
        if (d->env && !(d->regs[5] & 0x01u)) {
            fr_cancel_irq(d->env, 0x1D);
        }
    }
}

static uint64_t d300_a_d582_read(void *opaque, hwaddr off, unsigned size)
{
    D300AD582 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 16) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_d582_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AD582 *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < 16) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    d300_a_d582_update(d);
}

const MemoryRegionOps d300_a_d582_ops = {
    .read = d300_a_d582_read,
    .write = d300_a_d582_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

void d300_a_d582_reset(void *opaque)
{
    D300AD582 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env && (d->pending || (d->regs[5] & 0x01u))) {
        fr_cancel_irq(d->env, 0x1D);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
}

/* ---- R200: A-side 0x560..0x567 byte-level serial echo engine (default off: D300_A_SER560=1) ----
 * Verified contract from A3000111.bin (R182/R189/R200):
 *   0x0A8212..0x0A8242: installs [0x3F07C]=0xA93AE (vec 0x25, ICR21=0x17) and
 *     [0x3F020]=0xA9560 (vec 0x11); initializes [0x560]=0x80, [0x561]=0x00,
 *     [0x564..0x565]=[0x41836], [0x562]|=0x80.
 *   0x0A93AE: clears [0x560].bit4 (&=0xEF), tests [0x560].bit3 (0x08):
 *     - bit3==1 -> ERROR/NACK: sets [0x560].bit7, set_flg(4, 0x400), skips RX read.
 *     - bit3==0 -> normal echo: reads lduh [0x566], compares against [0x4562C+idx-1];
 *       match completes TX -> set_flg(4, 0x80) and arms [0xAA]=[0xBE]+0x7A2.
 */
void d300_a_ser560_timer_cb(void *opaque)
{
    D300ASer560 *d = opaque;
    d->pending = 0;
    if (d->nack_mode) {
        d->regs[0] |= 0x08u; /* bit3 = ERROR/NACK -> flag4 0x400 */
    } else {
        d->regs[0] &= (uint8_t)~0x08u;
        d->regs[0] |= 0x10u; /* bit4 cleared by 0x0A93E4 */
    }
    d->irq_count++;
    if (d->env) {
        fr_request_irq(d->env, 0x25, 0x17);
    }
    if (d->log_on && d->irq_count <= 32) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-SER560: vec 0x25 #%u regs[0]=0x%02x data=0x%02x%02x nack=%d\n",
                      d->irq_count, d->regs[0], d->regs[6], d->regs[7], d->nack_mode ? 1 : 0);
    }
}

static uint64_t d300_a_ser560_read(void *opaque, hwaddr off, unsigned size)
{
    D300ASer560 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 8) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_ser560_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300ASer560 *d = opaque;
    unsigned i;
    bool touched_data = false;

    for (i = 0; i < size; i++) {
        if (off + i < 8) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
            if (off + i == 6 || off + i == 7) {
                touched_data = true;
            }
        }
    }
    if (off == 0 && !(d->regs[0] & 0x18u) && d->env) {
        fr_cancel_irq(d->env, 0x25);
    }
    if (touched_data && d->timer && !d->pending) {
        d->pending = 1;
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->delay_ns);
        if (d->log_on && d->irq_count < 32) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-SER560: TX off=%u val=0x%04" PRIx64 " regs[2]=0x%02x\n",
                          (unsigned)off, val, d->regs[2]);
        }
    }
}

const MemoryRegionOps d300_a_ser560_ops = {
    .read = d300_a_ser560_read,
    .write = d300_a_ser560_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

void d300_a_ser560_reset(void *opaque)
{
    D300ASer560 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env) {
        fr_cancel_irq(d->env, 0x25);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
    d->irq_count = 0;
}


/* ---- R157：A 侧低页 0x208-0x20F DMA 启动/完成模型（默认关，D300_A_DMA208=1）----
 * 固件 0xAF372 写 0x208.bit7（控制）与 0x20C=0x04180002（命令）启动 DMA，
 * 并注册 [0x3F064]=0xAF79C 回调；真实硬件完成时把 0x20D 低 3 位写成 3、
 * 置完成位 bit3，并请求 vec 0x21（ISR 0x080CB6）：
 *   0x080CBE call [0x3F064] -> 0xAF79C 检查 [0x20D]&7==3 -> 0xAF7B6 set_flg(0xA,0x0400)
 *   0x080CD0 bandl [0x20D],#8 清完成位 bit3 后 call 0x081336 退出中断。
 * QEMU 默认把 0x0000-0x0FFF 映射为普通 RAM，既不会置状态位也不会请求 vec 0x21；
 * 本器件仅在显式打开时模拟 0.2 ms 完成，且同一轮启动只触发一次（由清零 0x208.bit7 复位）。
 */
void d300_a_dma208_timer_cb(void *opaque)
{
    D300ADma208 *d = opaque;
    d->pending = 0;
    d->fired = 1;
    d->regs[5] |= 0x0Bu; /* 0x20D: 低 3 位完成码=3，bit3=完成中断标志 */
    if (d->env) {
        fr_request_irq(d->env, 0x21, 0x10);
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-DMA208: vec 0x21 raised status=0x%02x\n", d->regs[5]);
}

static void d300_a_dma208_update(D300ADma208 *d)
{
    bool trig = (d->regs[0] & 0x80u) != 0;
    if (trig) {
        if (!d->pending && !d->fired) {
            d->pending = 1;
            timer_mod(d->timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->delay_ns);
        }
    } else {
        if (d->pending) {
            timer_del(d->timer);
            d->pending = 0;
        }
        d->fired = 0;
        if (d->env) {
            fr_cancel_irq(d->env, 0x21);
        }
    }
}

static uint64_t d300_a_dma208_read(void *opaque, hwaddr off, unsigned size)
{
    D300ADma208 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < sizeof(d->regs)) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_dma208_write(void *opaque, hwaddr off, uint64_t val,
                                unsigned size)
{
    D300ADma208 *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < sizeof(d->regs)) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    d300_a_dma208_update(d);
}

const MemoryRegionOps d300_a_dma208_ops = {
    .read = d300_a_dma208_read,
    .write = d300_a_dma208_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
};

void d300_a_dma208_reset(void *opaque)
{
    D300ADma208 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env && (d->pending || (d->regs[5] & 0x08u))) {
        fr_cancel_irq(d->env, 0x21);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
    d->fired = 0;
}

