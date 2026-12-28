/*
 * d300_rlt_csr.h —— Round 88：FR80 MB91610 16-bit Reload Timer TMCSR 位定义与
 * CSL 时钟分频纯函数模型（默认关）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
 * Ch.20「16-bit Reload Timer」§20.1 Overview、§20.4.1 TMCSR0..2 Figure 20-2、
 * §20.6 Operation in Interval Timer Mode（CSL2..0 分频表）。
 */
#ifndef D300_RLT_CSR_H
#define D300_RLT_CSR_H

#include <stdint.h>
#include <stdbool.h>

/* TMCSR 位掩码（16 位，大端；固件 0x0056=高字节、0x0057=低字节） */
#define D300_RLT_CSR_TRG      0x0001u   /* bit0  软件触发，写 1 重装后启动并自清 */
#define D300_RLT_CSR_CNTE     0x0002u   /* bit1  计数使能 */
#define D300_RLT_CSR_UF       0x0004u   /* bit2  下溢标志（读 1 下溢，写 0 清） */
#define D300_RLT_CSR_INTE     0x0008u   /* bit3  下溢中断使能 */
#define D300_RLT_CSR_RELD     0x0010u   /* bit4  0=one-shot / 1=reload */
#define D300_RLT_CSR_OUTL     0x0020u   /* bit5  TMO 输出电平 */
#define D300_RLT_CSR_GATE     0x0100u   /* bit8  门控功能选择 */
#define D300_RLT_CSR_CSL_MASK 0x0E00u   /* bit11..9 CSL2..0 计数源选择 */
#define D300_RLT_CSR_CSL_SHIFT 9

/* 纯函数：CSL2..0 → 模式编号 0..7（bits[11:9]）。 */
int d300_rlt_csl_mode(uint16_t cs);

/* 纯函数：CSL 000..101 为 interval timer 模式（内部 PCLK 分频）。 */
bool d300_rlt_csl_is_interval(int mode);

/* 纯函数：interval 模式分频比 2/4/8/16/32/64（=2^(mode+1)）；110/111 外部/级联返回 0。 */
uint32_t d300_rlt_csl_div(uint16_t cs);

/* 纯函数：interval 模式下溢周期 (TMRLR+1)*div*1e9/pclk_hz（ns）；外部/级联返回 0。 */
uint64_t d300_rlt_tick_ns(uint64_t pclk_hz, uint16_t cs, uint16_t tmrlr);

/* 纯函数：TMCSR 控制位提取。 */
bool d300_rlt_trg(uint16_t cs);
bool d300_rlt_cnte(uint16_t cs);
bool d300_rlt_uf(uint16_t cs);
bool d300_rlt_inte(uint16_t cs);
bool d300_rlt_reld(uint16_t cs);
bool d300_rlt_outl(uint16_t cs);
bool d300_rlt_gate(uint16_t cs);

/* 纯函数：TMO 输出电平推导（OUTL=bit5；one-shot RELD=0 计数中反相，
 * reload RELD=1 随 toggled 翻转）。 */
int d300_rlt_tmo_level(uint16_t cs, bool counting, bool toggled);

/* 纯函数：门控计数允许判断（GATE=bit8；仅在 CNTE=1 且 !GATE 或 gate_pin_high 时计数）。 */
bool d300_rlt_count_allowed(uint16_t cs, bool gate_pin_high);

/* 纯函数：UF(bit2) 写 0 清标志、写 1 保持（W0C，与固件 RMW 清 bit2 一致）。 */
uint16_t d300_rlt_uf_write(uint16_t old_cs, uint16_t wr_cs);

/* 设备级自检：重放 FR80 MB91610 Ch.20 手册与固件实测样例，返回 FAIL 数。 */
int d300_rlt_csr_selfcheck(void);

#endif
