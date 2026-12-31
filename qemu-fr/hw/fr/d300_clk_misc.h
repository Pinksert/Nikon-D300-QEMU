/*
 * d300_clk_misc.h —— 公共时钟/Dev700/ATick/ADC/CLZ 小外设（自 nikon_d300.c 拆分）
 */
#ifndef HW_FR_D300_CLK_MISC_H
#define HW_FR_D300_CLK_MISC_H

#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "hw/boards.h"
#include "exec/memory.h"
#include "cpu.h"

typedef struct D300ATick {
    CPUArchState *env;
    QEMUTimer *timer;
    unsigned vec;
    unsigned lvl;
    int64_t ns;
    int max;
    int count;
} D300ATick;
typedef struct D300AAdc {
    MemoryRegion iomem;
    uint8_t reg;
} D300AAdc;
typedef struct D300AClz {
    MemoryRegion iomem;
    uint32_t val;
} D300AClz;

extern const MemoryRegionOps d300_a_adc_ops;
extern const MemoryRegionOps d300_a_clz_ops;

void d300_add_clk(MachineState *machine);
void d300_add_dev700(MachineState *machine, CPUArchState *env);
void d300_a_tick_cb(void *opaque);

#endif /* HW_FR_D300_CLK_MISC_H */
