/*
 * d300_b_tick48.h —— B 侧 48 位 Tick 计数器模型（自 nikon_d300.c 拆分）
 */
#ifndef HW_FR_D300_B_TICK48_H
#define HW_FR_D300_B_TICK48_H

#include "hw/boards.h"
#include "cpu.h"

void d300_add_b_tick48(MachineState *machine, CPUArchState *env);

#endif /* HW_FR_D300_B_TICK48_H */
