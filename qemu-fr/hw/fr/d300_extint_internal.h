/*
 * d300_extint_internal.h —— D300 A 段外部中断/端口内部结构与声明
 */
#ifndef HW_FR_D300_EXTINT_INTERNAL_H
#define HW_FR_D300_EXTINT_INTERNAL_H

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


uint8_t d300_extint_irq_line_export(const D300ExtInt *s);
void d300_extint_set_int_pins_export(D300ExtInt *s, uint8_t pins);
void d300_extint_reset_regs_export(D300ExtInt *s);
uint64_t d300_extint_int_read_export(void *opaque, hwaddr off, unsigned size);
void d300_extint_int_write_export(void *opaque, hwaddr off, uint64_t val, unsigned size);
uint64_t d300_extint_reg_read_export(void *opaque, hwaddr off, unsigned size);
void d300_extint_reg_write_export(void *opaque, hwaddr off, uint64_t val, unsigned size);
void d300_extint_selftest_export(D300ExtInt *s);

#endif /* HW_FR_D300_EXTINT_INTERNAL_H */
