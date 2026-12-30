#ifndef D300_EXTINT_H
#define D300_EXTINT_H

#include "hw/boards.h"
#include "cpu.h"

/*
 * Round 251：FR60 GPIO 端口数据/方向/复用寄存器（PDR6/DDR6/PFR6、PDRB/DDRB/PFRB）
 * 与外部中断单元（EIRR0/ENIR0/ELVR0，INT0..INT7）最小模型，默认关 D300_A_EXTINT=1。
 *
 * 一手依据见 docs/d300-open-source-references.md §1：
 *   - FR60 MB91301 Hardware Manual Ch.5 Fig.5.2-1 / I/O Map Table A-1：
 *     PDR6=0x000006、PDRB=0x00000B、EIRR0=0x000040、ENIR0=0x000041、
 *     ELVR0=0x000042（16 位大端半字，byte 0x43 bits[7:6]=LB3:LA3、bits[5:4]=LB2:LA2）。
 *   - MB91260B Hardware Manual p.119-120：DDR 位于 0x400 起（DDR6=0x406、DDRB=0x40B），
 *     PFR 位于 0x600 起（PFR6=0x606、PFRB=0x60B）。
 *   - AN205262 Table 2-3：DDR=1（输出）读 PDR 返回 PDR 锁存值，DDR=0（输入）读 PDR
 *     返回外部引脚采样电平；AN205264 Table 1：ELVR LB:LA 00=低电平、01=高电平、
 *     10=上升沿、11=下降沿；EIRR 写 0 清请求触发器、写 1 无效；ENIR 使能请求输出。
 *
 * 本模型只在显式开启时覆盖这些低页寄存器窗口，默认路径逐字节零改动。外部引脚电平由
 * 显式模型输入（D300_A_EXTINT_P6 / D300_A_EXTINT_INT 初值，及设备内 pin-set 接口）给出；
 * 未建模外部板级信号源，不把任何引脚电平当作自然事件源。D300_A_EXTINT_SELFTEST=1
 * 在设备初始化时经真实 MMIO 读写函数重放手册/固件样例并输出 FR-EXTINT-TEST 行。
 */
#define D300_EXTINT_EIRR0 0x000040u
#define D300_EXTINT_ENIR0 0x000041u
#define D300_EXTINT_ELVR0 0x000042u
#define D300_EXTINT_PDR6  0x000006u
#define D300_EXTINT_PDRB  0x00000bu
#define D300_EXTINT_DDR6  0x000406u
#define D300_EXTINT_DDRB  0x00040bu
#define D300_EXTINT_PFR6  0x000606u
#define D300_EXTINT_PFRB  0x00060bu

void d300_add_extint(MachineState *machine, CPUArchState *env);

#endif /* D300_EXTINT_H */
