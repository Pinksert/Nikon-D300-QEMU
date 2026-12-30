#ifndef D300_ICR_H
#define D300_ICR_H

#include "hw/boards.h"
#include "cpu.h"

/*
 * Round 73：FR60 Interrupt Control Register（ICR00–ICR63，默认关 D300_A_ICR=1）。
 * 0x440..0x47F 每字节一个 ICR，指定对应外设中断请求的级别（FR60 MB91460
 * Series FR60 User Manual Ch.24 / MB91470/480 Hardware Manual Ch.6 /
 * AN205263 §2.5.3）。与 d300_disp(0x44,0x3F4..)/d300_bsm(0x3F0..) 不重叠。
 * 默认不建，闸门与既有回归不受影响。
 */
#define D300_ICR_BASE 0x00000440
#define D300_ICR_SIZE 0x40

void d300_add_icr(MachineState *machine);
void d300_icr_set_cpu(CPUArchState *env);
bool d300_icr_is_active(void);
void d300_icr_sync_reg(unsigned idx, uint8_t raw);

/* Round 172: default-off DIM IOS[0] level-source cross-link for vec 0x3F.
 * Callback returns the effective level 16..31 for the delayed interrupt. */
typedef unsigned (*D300IcrDimLevelFn)(void *opaque);
bool d300_icr_set_dim_link(D300IcrDimLevelFn fn, void *opaque);

#endif
