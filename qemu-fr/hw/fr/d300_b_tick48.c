/*
 * d300_b_tick48.c —— B 侧 48 位 Tick 计数器模型（自 nikon_d300.c 拆分）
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
#include "d300_b_tick48.h"

#define D300_B_TICK48_BASE  0x000048
#define D300_B_TICK48_SIZE  0x08
#define D300_B_TICK48_CTRL  0x06    /* 0x4E 在窗口内的偏移（0x4E-0x48=6，低字节在 +7 即 0x4F） */
#define D300_B_TICK48_MASK  0x1Bu   /* bit0 武装位 + bit1/3/4 保持位 */

typedef struct D300BTick48State {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_B_TICK48_SIZE];
    uint8_t vec;
    uint8_t level;
    bool armed;
    bool log_all;
    int64_t period_ns;
    QEMUTimer *timer;
    uint64_t ticks;
    uint32_t writes;
} D300BTick48State;

static void b_tick48_timer_cb(void *opaque)
{
    D300BTick48State *s = opaque;

    if (!s->armed || !s->env) {
        return;
    }
    s->ticks++;
    fr_request_irq(s->env, s->vec, s->level);
    timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->period_ns);
    if (s->log_all && (s->ticks <= 5 || (s->ticks % 500) == 0)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-B-TICK48: tick #%llu → vec=0x%02X lvl=0x%02X\n",
                      (unsigned long long)s->ticks, s->vec, s->level);
    }
}

static uint64_t b_tick48_read(void *opaque, hwaddr off, unsigned size)
{
    D300BTick48State *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > D300_B_TICK48_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    if (s->log_all && s->ticks <= 5) {
        qemu_log_mask(LOG_UNIMP, "FR-B-TICK48: read off=0x%X size=%u -> 0x%llx\n",
                      (unsigned)off, size, (unsigned long long)v);
    }
    return v;
}

static void b_tick48_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300BTick48State *s = opaque;
    uint8_t lo;
    unsigned i;

    if (off + size > D300_B_TICK48_SIZE) {
        return;
    }
    s->writes++;
    for (i = 0; i < size; i++) {
        s->regs[off + i] = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    if (off > D300_B_TICK48_CTRL + 1 || off + size <= D300_B_TICK48_CTRL + 1) {
        return;
    }
    lo = s->regs[D300_B_TICK48_CTRL + 1];
    if (lo & 0x01u) {
        s->armed = true;
        timer_mod(s->timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->period_ns);
        if (s->log_all) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-B-TICK48: arm ctrl_lo=0x%02X period=%" PRId64 "us\n",
                          lo, (int64_t)(s->period_ns / 1000));
        }
    } else if ((lo & D300_B_TICK48_MASK) == 0 && s->armed) {
        s->armed = false;
        timer_del(s->timer);
        if (s->log_all) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-B-TICK48: stop ctrl_lo=0x%02X ticks=%llu\n",
                          lo, (unsigned long long)s->ticks);
        }
    }
}

static const MemoryRegionOps d300_b_tick48_ops = {
    .read = b_tick48_read,
    .write = b_tick48_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_b_tick48_reset(void *opaque)
{
    D300BTick48State *s = opaque;

    timer_del(s->timer);
    memset(s->regs, 0, sizeof(s->regs));
    s->armed = false;
    s->ticks = 0;
    s->writes = 0;
}

void d300_add_b_tick48(MachineState *machine, CPUArchState *env)
{
    D300BTick48State *s = g_new0(D300BTick48State, 1);
    const char *v;
    int64_t us = 5000;

    s->env = env;
    s->vec = 0x18;
    s->level = 0x12;
    v = getenv("D300_B_TICK48_VEC");
    if (v && *v) {
        s->vec = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_TICK48_LVL");
    if (v && *v) {
        s->level = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_TICK48_PERIOD_US");
    if (v && *v) {
        us = strtoll(v, NULL, 0);
    }
    if (us < 100) {
        us = 100;
    }
    if (us > 10000000) {
        us = 10000000;
    }
    s->period_ns = us * 1000LL;
    s->log_all = d300_env_on("D300_B_TICK48_LOG");
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, b_tick48_timer_cb, s);

    memory_region_init_io(&s->iomem, NULL, &d300_b_tick48_ops, s,
                          "d300-b.tick48", D300_B_TICK48_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(), D300_B_TICK48_BASE,
                                        &s->iomem, 3);
    qemu_register_reset(d300_b_tick48_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-B-TICK48: 0x48..0x4F 最小替身已建模（vec=0x%02X lvl=0x%02X "
                  "period=%" PRId64 "us，周期为模型参数非真机标定）\n",
                  s->vec, s->level, (int64_t)(s->period_ns / 1000));
}

/*
 * 只读 ROM 区。memory_region_init_rom() 建的是"只读 RAM"：
 *   - is_ram 为真 → address_space_write_rom() 可以 memcpy 进去（灌固件用）
 *   - 客户机写入 → 落到 unassigned，-d guest_errors 会报出来
 * 实测（frbox oracle）A/B 两段跑到验收断点都是 0 次写 ROM，所以这条边界
 * 不会改变现有 35/35 的结果；一旦固件真去写，会立刻在日志里暴露。
 */
