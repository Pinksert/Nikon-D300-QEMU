#ifndef D300_TBR_H
#define D300_TBR_H

#include "hw/boards.h"
#include "cpu.h"

/*
 * Round 76：FR60 EIT 向量表取址模型（默认关 D300_TBR_VEC=1）。
 *
 * 一手依据：Fujitsu MB91460 Series FR60 User Manual Ch.6 §6「EIT Vector
 * Table」/ Ch.24 §4.2「Interrupt Vector」——向量区为 TBR 起 1KB，每项 4B：
 *   vctadr = TBR + (3FC_H - 4 × vct)，加法结果低 2 位恒按 00 处理；
 *   复位时向量区 0x000FFC00..0x000FFFFF；若改写 TBR，vec #0/#1 仍固定
 *   取 0x000FFFFC / 0x000FFFF8。
 *
 * 不建 MemoryRegion（向量表就在固件 ROM/flash 中），仅注册默认关的取址
 * 钩子到 target/fr，默认 NULL 时 fr_eit_ex 逐字节零改动。
 */
void d300_add_tbr(MachineState *machine);

#endif
