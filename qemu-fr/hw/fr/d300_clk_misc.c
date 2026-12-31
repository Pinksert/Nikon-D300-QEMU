/*
 * d300_clk_misc.c —— 公共时钟/Dev700/ATick/ADC/CLZ 小外设（自 nikon_d300.c 拆分）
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
#include "d300_clk_misc.h"

#define D300_CLK_BASE  0x480
#define D300_CLK_SIZE  0x10
#define D300_CLK_TICKS 8
#define D300_CLK_CYC   256

typedef struct D300Clk {
    uint8_t reg[D300_CLK_SIZE];
    uint64_t last_tick;     /* 已结算到第几个 tick 边界 */
    int count;              /* 剩余 tick 数 */
    bool armed;
    unsigned locks;
} D300Clk;

static uint64_t d300_clk_read(void *opaque, hwaddr off, unsigned size)
{
    D300Clk *s = opaque;
    CPUState *cs;
    CPUArchState *env;
    uint64_t now;

    if (off >= D300_CLK_SIZE) {
        return 0;
    }

    if (off == 2 && s->armed) {                 /* 0x482 */
        cs = qemu_get_cpu(0);
        env = cs ? cpu_env(cs) : NULL;
        if (env) {
            now = env->insn_count / D300_CLK_CYC;
            while (s->last_tick < now && s->armed) {
                s->last_tick++;
                if (--s->count <= 0) {
                    s->armed = false;
                    s->reg[2] |= 0x80;          /* 位7 = PLL 就绪 */
                    s->locks++;
                }
            }
        }
    }
    return s->reg[off];
}

static uint64_t env_insn_count(void)
{
    CPUState *cs = qemu_get_cpu(0);
    CPUArchState *env = cs ? cpu_env(cs) : NULL;

    return env ? env->insn_count : 0;
}

static void d300_clk_write(void *opaque, hwaddr off, uint64_t val,
                           unsigned size)
{
    D300Clk *s = opaque;
    CPUState *cs;
    CPUArchState *env;

    if (off >= D300_CLK_SIZE) {
        return;
    }
    if (d300_env_on("D300_CLK_DEBUG")) {
        fprintf(stderr, "CLKDBG w off=%u val=%02x insn=%" PRIu64 "\n",
                (unsigned)off, (unsigned)(val & 0xFF), env_insn_count());
    }
    if (off == 3) {                             /* 0x483：两键写保护，只回读 */
        s->reg[3] = val & 0xFF;
        return;
    }
    if (off == 2) {                             /* 0x482 */
        s->reg[2] = val & 0x7F;                 /* 位7 只读，写忽略 */
        if (val & 0x08) {
            s->armed = true;
            s->count = D300_CLK_TICKS;
            cs = qemu_get_cpu(0);
            env = cs ? cpu_env(cs) : NULL;
            s->last_tick = env ? env->insn_count / D300_CLK_CYC : 0;
        }
        return;
    }
    s->reg[off] = val & 0xFF;
}

static const MemoryRegionOps d300_clk_ops = {
    .read = d300_clk_read,
    .write = d300_clk_write,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .endianness = DEVICE_BIG_ENDIAN,
};

static void d300_clk_reset(void *opaque)
{
    D300Clk *s = opaque;

    memset(s->reg, 0, sizeof(s->reg));
    s->last_tick = 0;
    s->count = 0;
    s->armed = false;
    s->locks = 0;
}

void d300_add_clk(MachineState *machine)
{
    D300Clk *s = g_new0(D300Clk, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    /* 直接页 0x480 这段在 RAM 之后加入，同容器内后加的优先 */
    memory_region_init_io(mr, NULL, &d300_clk_ops, s, "d300.clk",
                          D300_CLK_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_CLK_BASE, mr);
    qemu_register_reset(d300_clk_reset, s);
}

/*
 * ---- A 侧 0x0050..0x0057 16 位重载定时器最小模型（RLT50，vec 0x19，默认关） ----
 *
 * 静态证据（data/A3000111.bin，TBR 0xFFC00）：
 *   - 0x0AD67C（按 subtype 选重装值）在 0x0AD6B6/0x0AD6C0/0x0AD6CA/0x0AD6D4
 *     对 0x04E1/0x1869/0x61A7/0xC34F 执行 dmovh @0x0050；0x0050 即 TMRLR，
 *     四个常数 1:5:20:40（1,250/6,250/25,000/50,000 拍）。
 *   - 0x0AD684..0x0AD6E4 对 0x0056/0x0057（TMCSR）做 RMW：清 CNTE(0x02)、
 *     清 bit2，再依次 borl #8/#2/#1 → INTE(0x08)|CNTE(0x02)|TRG(0x01)=0x0B。
 *   - init 尾部 0x0AD1F8/0x0AD1FC/0x0AD20A 注册回调 0x0ACBDA（vec 0x13）与
 *     0x0ACAFE（vec 0x19）；0x0ACAFE 命中 0x41A56 bit7=0 分支后经 0x0AD67C
 *     subtype=2 按 0x1869 重新武装（6,250,000ns ≈ 6.25ms）。注册槽：
 *     0x0AD58E（vec 0x13）用 0x3F028，0x0AD67C（vec 0x19）用 0x3F040。
 *
 * 模型口径（替身，非真机周期精确建模）：
 *   - 0x0050..0x0057 8 字节窗口：TMRLR=0x0050..0x0051，TMCSR=0x0056..0x0057；
 *     大端影子字节供 RMW 回读。默认关（D300_A_RLT50 未开）时不建窗口，
 *     保持既有 mmio RAM 语义（逐位不变）。
 *   - 按 FR30 重载定时器手册：写 TRG(bit0)=1 且 CNTE(bit1)=1 时武装一次
 *     （单次到期，不自动重载）；TRG 写 1 后自清（regs[7] &= ~0x01），避免
 *     固件重装前 bandl #0xD 清 CNTE 后 TRG 仍为 1、borl #1 无法再触发。
 *     到期时若 INTE(0x08)=1 则请求 vec/lvl；CNTE 清 0 则取消。
 *   - 默认 cycle_ns=(TMRLR+1)*1000（1 拍 = 1µs；0x1869 → 6,250,000ns）；
 *     D300_A_RLT50_DELAY_US>0 时用固定微秒数覆盖（诊断加速用）。
 *   - D300_A_RLT50_VEC 默认 0x19，D300_A_RLT50_LVL 默认 0x10；
 *     D300_A_RLT50_LOG=1 记录每次读写；武装/触发事件始终记 LOG_UNIMP。
 */


#define D300_DEV700_BASE   0x40070000
#define D300_DEV700_SIZE   0x100
#define D300_DEV700_REG12  0x12
#define D300_DEV700_CH7    0x0080u   /* +0x12 bit7：第一路忙/启动位 */
#define D300_DEV700_CH15   0x8000u   /* +0x12 bit15：第二路忙/完成位 */

typedef struct D300Dev700State {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_DEV700_SIZE];
    uint16_t pending;            /* 已武装、等待到期清除的忙位 */
    uint8_t vec37;
    uint8_t vec38;
    uint8_t level;
    int64_t delay_ns;
    QEMUTimer *timer;
    uint32_t reads;
    uint32_t writes;
    bool log_all;
} D300Dev700State;

static uint16_t dev700_reg16(const D300Dev700State *s, hwaddr off)
{
    return (uint16_t)((s->regs[off] << 8) | s->regs[off + 1]);
}

static void dev700_set_reg16(D300Dev700State *s, hwaddr off, uint16_t v)
{
    s->regs[off] = (uint8_t)(v >> 8);
    s->regs[off + 1] = (uint8_t)(v & 0xFF);
}

static void dev700_timer_cb(void *opaque)
{
    D300Dev700State *s = opaque;
    uint16_t bits = s->pending;
    uint16_t cur;

    if (!bits) {
        return;
    }
    s->pending = 0;
    /* 完成：清对应忙位（自动清；W1C/自动清静态不可区分，记为近似） */
    cur = dev700_reg16(s, D300_DEV700_REG12);
    cur &= (uint16_t)~bits;
    dev700_set_reg16(s, D300_DEV700_REG12, cur);

    if ((bits & D300_DEV700_CH7) && s->env) {
        fr_request_irq(s->env, s->vec37, s->level);
    }
    if ((bits & D300_DEV700_CH15) && s->env) {
        fr_request_irq(s->env, s->vec38, s->level);
    }
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DEV700: 完成 bits=0x%04X → vec37=0x%02X vec38=0x%02X "
                      "lvl=0x%02X\n", bits, s->vec37, s->vec38, s->level);
    }
}

static uint64_t dev700_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dev700State *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > D300_DEV700_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    s->reads++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DEV700: 读 off=0x%02X size=%u -> 0x%0*" PRIx64 "\n",
                      (unsigned)off, size, (int)(size * 2), v);
    }
    return v;
}

static void dev700_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Dev700State *s = opaque;
    uint16_t old16 = dev700_reg16(s, D300_DEV700_REG12);
    uint16_t new16, rising;
    unsigned i;

    if (off + size > D300_DEV700_SIZE) {
        return;
    }
    s->writes++;
    for (i = 0; i < size; i++) {
        s->regs[off + i] =
            (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    /* 只对 +0x12 半字的忙位上升沿武装完成定时器 */
    if (off <= D300_DEV700_REG12 && off + size > D300_DEV700_REG12) {
        new16 = dev700_reg16(s, D300_DEV700_REG12);
        rising = (uint16_t)((new16 & ~old16) &
                            (D300_DEV700_CH7 | D300_DEV700_CH15));
        if (rising) {
            s->pending |= rising;
            timer_mod(s->timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->delay_ns);
            if (s->log_all) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-DEV700: 武装 bits=0x%04X（+0x12=0x%04X，"
                              "delay=%" PRId64 "ns）\n",
                              rising, new16, s->delay_ns);
            }
        }
    }
}

static const MemoryRegionOps d300_dev700_ops = {
    .read = dev700_read,
    .write = dev700_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void dev700_reset(void *opaque)
{
    D300Dev700State *s = opaque;

    timer_del(s->timer);
    memset(s->regs, 0, sizeof(s->regs));
    s->pending = 0;
    s->reads = 0;
    s->writes = 0;
}

void d300_add_dev700(MachineState *machine, CPUArchState *env)
{
    D300Dev700State *s = g_new0(D300Dev700State, 1);
    const char *v;

    s->env = env;
    s->vec37 = 0x37;
    s->vec38 = 0x38;
    /* 级别取自固件 ICR 0x467/0x468（动态快照实测 0x18），可用 LVL 覆盖 */
    s->level = 0x18;
    v = getenv("D300_B_DEV700_VEC");
    if (v && *v) {
        s->vec37 = s->vec38 = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_DEV700_LVL");
    if (v && *v) {
        s->level = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_DEV700_DELAY");
    s->delay_ns = (v && *v) ? (int64_t)strtoull(v, NULL, 0) * 1000LL : 0;
    s->log_all = d300_env_on("D300_B_DEV700_LOG");
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, dev700_timer_cb, s);

    memory_region_init_io(&s->iomem, NULL, &d300_dev700_ops, s,
                          "d300-b.dev700", D300_DEV700_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_DEV700_BASE,
                                &s->iomem);
    qemu_register_reset(dev700_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DEV700: 0x%08" HWADDR_PRIx " 最小替身已建模 "
                  "（vec37=0x%02X vec38=0x%02X lvl=0x%02X delay=%" PRId64 "us）\n",
                  (hwaddr)D300_DEV700_BASE, s->vec37, s->vec38, s->level,
                  (int64_t)(s->delay_ns / 1000LL));
}

/*
 * R185：B 侧低页 0x48..0x4F 最小事件源替身（默认关 D300_B_TICK48=1）。
 *
 * 固件一手实证锚点（B3000111.bin，详见 results/analysis/r185_b_tick48_vec18_model.md）：
 *   - 内核早期初始化 0x040450..0x040460：
 *       [0x448] = 0x12（vec 0x18 的 ICR08 级别）；
 *       [0x48]  = 0x80E8（0x04045C dmovh dir9=0x24，半字直接页 0x48）；
 *       [0x4E]  = 0x1B  （0x040460 dmovh dir9=0x27，半字直接页 0x4E）。
 *   - vec 0x18 ISR 0x04046E..0x04048E：
 *       0x040478 ldi:8 #0x1A,r13 + 0x04047A dmovh dir9=0x27 → 写 [0x4E]=0x1A
 *       （清 bit0、保留 bit1/bit3/bit4）后 call 0x040A44（tick 计数与延时队列）。
 *       ⚠️ R180 报告曾把该条 dmovh 写成“无 MMIO 应答”，dir9*2=0x4E 实为 MMIO 写。
 *   - 共享 helper：0x4049E 测字节 [0x4F]（0x4E 半字的低字节）的 0x02 掩码；
 *     0x404AC 写 [0x4E]=0 后配置 0x40070000 块（与 R23-B dev700 链共享低字节）。
 *
 * 模型口径（最小替身，非真机器件定性）：
 *   - 0x48..0x4F 共 8 字节半字/字节影子寄存器，大端，写入可读回（保证 0x4F bit1 回读）；
 *   - 写 [0x4E] 低字节使 bit0（0x01）置位（如固件 0x1B）→ 武装/重装载周期定时器；
 *   - ISR 应答写 0x1A 仅清 bit0、bit1/3/4 仍在 → 不拆周期定时器（由下一次周期继续投递）；
 *   - 写 0x00 使低字节 0x1B 掩码全清（如 0x404AC）→ 停表 timer_del；
 *   - 到期只调 fr_request_irq(vec, lvl)（默认 vec=0x18 / lvl=0x12，与 ICR08 一致；
 *     若同时开 D300_ICU_ICR_LEVELS=1 则由 ICR 钩子动态覆盖级别），不写客户机 RAM。
 *
 * 明确边界（KI#191 仍 OPEN）：
 *   - 周期由 D300_B_TICK48_PERIOD_US 显式指定（默认 5000 us，钳位 100..10000000 us），
 *     不拿 0x80E8=33000 当已证实的频率/分频值；
 *   - 0x48/0x4E 的真实硅器件身份、0x4049E/0x404AC 共享路径硬件关系未证，本模型不猜；
 *   - 默认关时不建窗口，0x48..0x4F 仍是 d300-b.mmio 普通 RAM，行为逐字节不变。
 */


void d300_a_tick_cb(void *opaque)
{
    D300ATick *t = opaque;
    if (t->max > 0 && t->count >= t->max) {
        return;
    }
    t->count++;
    qemu_log_mask(LOG_UNIMP, "FR-A-TICK: vec=0x%02X lvl=%u (#%d)\n",
                  t->vec, t->lvl, t->count);
    fr_request_irq(t->env, t->vec, t->lvl);
    if (t->max <= 0 || t->count < t->max) {
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
    }
}

static uint64_t d300_a_adc_read(void *opaque, hwaddr off, unsigned size)
{
    D300AAdc *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_adc_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    D300AAdc *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= 0x40; /* 完成位 bit6 置 1（仅 D300_A_ADC=1 启用） */
    }
}

const MemoryRegionOps d300_a_adc_ops = {
    .read = d300_a_adc_read,
    .write = d300_a_adc_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

static uint64_t d300_a_clz_read(void *opaque, hwaddr off, unsigned size)
{
    D300AClz *c = opaque;
    (void)size;
    if (off == 0) {
        return c->val;
    }
    if (off == 8) {
        return c->val ? (uint32_t)__builtin_clz(c->val) : 32u;
    }
    return 0;
}

static void d300_a_clz_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    D300AClz *c = opaque;
    (void)size;
    if (off == 0) {
        c->val = (uint32_t)val;
    }
}

const MemoryRegionOps d300_a_clz_ops = {
    .read = d300_a_clz_read,
    .write = d300_a_clz_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

