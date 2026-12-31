/*
 * d300_a_rlt50.h —— A 侧 16 位重载定时器 RLT50 模型（自 nikon_d300.c 拆分）
 */
#ifndef HW_FR_D300_A_RLT50_H
#define HW_FR_D300_A_RLT50_H

#include "hw/boards.h"
#include "cpu.h"

void d300_add_a_rlt50(MachineState *machine, CPUArchState *env);

#endif /* HW_FR_D300_A_RLT50_H */
