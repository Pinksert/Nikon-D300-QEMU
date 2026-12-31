/*
 * d300_a_frt_be.h —— A 侧 FRT ch.BE 双通道锁存比较定时器（自 nikon_d300.c 拆分）
 */
#ifndef HW_FR_D300_A_FRT_BE_H
#define HW_FR_D300_A_FRT_BE_H

#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "exec/memory.h"
#include "cpu.h"

#define D300_A_FRT_BE_CMP  0x0000AA
#define D300_A_FRT_BE_CNT  0x0000BE
/* R239: opt-in latch-accurate dual compare channels (requires D300_A_FRT_BE=1
 * and D300_A_FRT_BE_LATCH=1; default off -> legacy R208 behavior unchanged).
 * Ch.A cmp @0xA8, SW en b1 bit4 (0x10), HW pending b1 bit6 (0x40).
 * Ch.B cmp @0xAA, SW en b1 bit5 (0x20), HW pending b1 bit7 (0x80).
 * MMIO b1 read returns full b1 (incl HW pending) and write stores written byte,
 * so firmware RMW (ISR bandh ack / software borh/bandh) behaves exactly. */
#define D300_A_FRT_BE_CMP_A 0x0000A8
#define D300_A_FRT_BE_B1    0x0000B1
#define D300_A_FRT_BE_MASK 0x1FFFu
#define D300_A_FRT_BE_ARM  0x20u   /* [0xAB].bit5 set by borh #0x2 */

typedef struct D300AFrtBe {
    MemoryRegion iomem_cmp;
    MemoryRegion iomem_cnt;
    MemoryRegion iomem_cmp_a;
    MemoryRegion iomem_b1;
    CPUArchState *env;
    QEMUTimer *timer;
    uint8_t cmp[2];
    uint8_t cmp_a[2];
    uint8_t cnt[2];
    uint8_t b1;
    uint8_t vec;
    uint8_t level;
    bool armed;
    bool latch_mode;
    bool log_on;
    int64_t period_ns;
    uint64_t ticks;
    uint32_t irq_count;
    uint32_t match_a_count;
    uint32_t match_b_count;
} D300AFrtBe;

extern const MemoryRegionOps d300_a_frtbe_cmp_ops;
extern const MemoryRegionOps d300_a_frtbe_cnt_ops;
extern const MemoryRegionOps d300_a_frtbe_cmp_a_ops;
extern const MemoryRegionOps d300_a_frtbe_b1_ops;

void d300_a_frtbe_timer_cb(void *opaque);
void d300_a_frtbe_reset(void *opaque);

#endif /* HW_FR_D300_A_FRT_BE_H */
