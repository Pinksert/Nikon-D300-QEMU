#ifndef D300_DISP_H
#define D300_DISP_H

#include "hw/boards.h"
#include "cpu.h"

/*
 * 两个调度相关寄存器的替身（语义来源见 d300_disp.c 文件头）：
 *   0x044  请求调度（写 1 → 挂 vec 0x3F；写 0 → 撤销）
 *   0x3F4  写就绪位图；0x3FC 读回"最高优先级号"（前导零个数）
 *
 * 只在 D300_DISPATCH=1 时由机器 init 调用 —— 默认不建，闸门不受影响。
 */
#define D300_DISP_REQ  0x00000044
#define D300_DISP_PRIO 0x000003F4

void d300_add_disp(MachineState *machine, CPUArchState *env);

/*
 * Round 72：FR60 Bit Search Module（BSM，默认关 D300_A_BSM=1）。
 * 0x3F0 BSD0(0 检测[W]) / 0x3F4 BSD1(1 检测[R/W]) /
 * 0x3F8 BSDC(变化点检测[W]) / 0x3FC BSRR(检测结果[R])。
 * 与 d300_add_disp 的 0x3F4..0x3FF 区域互斥，默认不建。
 */
void d300_add_bsm(MachineState *machine);

#endif
