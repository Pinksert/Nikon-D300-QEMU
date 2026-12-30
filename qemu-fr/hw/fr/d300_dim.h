#ifndef D300_DIM_H
#define D300_DIM_H

#include "hw/boards.h"
#include "cpu.h"

/*
 * Round 74：FR60 Delayed Interrupt Module（DICR/DLYI，默认关 D300_A_DIM=1）。
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Fujitsu/Infineon
 * FR60 Hardware Manual Ch.11 §11.1「RealOS-Related Hardware / Delayed
 * Interrupt Module」、MB91460 FR60 User Manual Ch.27、AN205265 §2。
 *
 * 寄存器（FR60 直接页，均 1 字节）：
 *   0x00000044 DICR   bit0=DLYI（0=无请求/清除，1=产生延迟中断请求）；
 *                     bit[7:1] 未定义，手册要求写 0、读值不确定（本模型读回 0）
 *   0x00000C03 IOS[0] REALOS 兼容位：0→级别取 ICR23，1→级别取 ICR47
 *   0x00000457 ICR23  默认级别源（对应 vec 0x27）
 *   0x0000046F ICR47  REALOS 兼容级别源（对应 vec 0x3F 延迟中断）
 * 延迟中断向量固定 #63（vec 0x3F），无中断使能位，级别 31=禁用；
 * DLYI 不能由硬件自动清除，必须在 ISR 里由软件写 0，否则 ISR 会被再次调用。
 *
 * 与既有 d300_disp.c（D300_A_DISPATCH）的 0x044 请求调度替身互斥（同地址）；
 * 默认不建，逐字节零改动。
 */
#define D300_DIM_DICR  0x00000044
/* Round 167: MB91460 Ch.27 alternate DICR address, default-off alias. */
#define D300_DIM_DICR38 0x00000038U
#define D300_DIM_ICR23 0x00000457
#define D300_DIM_ICR47 0x0000046F
#define D300_DIM_IOS   0x00000C03
#define D300_DIM_VEC   0x3FU

void d300_add_dim(MachineState *machine, CPUArchState *env);

#endif /* D300_DIM_H */
