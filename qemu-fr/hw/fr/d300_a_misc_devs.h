/*
 * d300_a_misc_devs.h —— A 侧握手/事件/DMA 小型外设组（自 nikon_d300.c 拆分）
 */
#ifndef HW_FR_D300_A_MISC_DEVS_H
#define HW_FR_D300_A_MISC_DEVS_H

#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "exec/memory.h"
#include "cpu.h"

typedef struct D300AAf {
    MemoryRegion iomem;
    uint8_t reg;
} D300AAf;
typedef struct D300AXfer {
    MemoryRegion iomem;
    uint8_t reg;
    uint8_t done_mask;
} D300AXfer;
typedef struct D300AD592 {
    MemoryRegion iomem;
    uint8_t regs[16];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
} D300AD592;
typedef struct D300AD582 {
    MemoryRegion iomem;
    uint8_t regs[16];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
    bool log_quiet; /* R164: D300_A_D582_LOG_QUIET=1 suppresses per-event FR-A-D582 LOG_UNIMP (default off) */
} D300AD582;
typedef struct D300ASer560 {
    MemoryRegion iomem;
    uint8_t regs[8];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
    int64_t delay_ns;
    bool nack_mode;
    bool log_on;
    uint32_t irq_count;
} D300ASer560;
typedef struct D300ADma208 {
    MemoryRegion iomem;
    uint8_t regs[8];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
    int fired;
    int64_t delay_ns; /* 完成延迟：默认 200us；D300_A_DMA208_DELAY_US 可覆盖（默认关模型调参） */
} D300ADma208;

extern const MemoryRegionOps d300_a_af_ops;
extern const MemoryRegionOps d300_a_xfer_ops;
extern const MemoryRegionOps d300_a_d592_ops;
extern const MemoryRegionOps d300_a_d582_ops;
extern const MemoryRegionOps d300_a_ser560_ops;
extern const MemoryRegionOps d300_a_dma208_ops;

void d300_a_d592_timer_cb(void *opaque);
void d300_a_d592_reset(void *opaque);
void d300_a_d582_timer_cb(void *opaque);
void d300_a_d582_reset(void *opaque);
void d300_a_ser560_timer_cb(void *opaque);
void d300_a_ser560_reset(void *opaque);
void d300_a_dma208_timer_cb(void *opaque);
void d300_a_dma208_reset(void *opaque);

#endif /* HW_FR_D300_A_MISC_DEVS_H */
