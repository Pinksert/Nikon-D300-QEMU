/*
 * d300_rlt_uf.h —— Round 100：FR80 MB91610 16-bit Reload Timer 下溢 UF 标志、
 * W0C 清除、RELD 重装与 CSL 分频到期周期联动纯函数模型（默认关）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
 * Ch.20「16-bit Reload Timer」§20.1 Overview（one-shot 停在下溢、reload 重装重复、
 * 下溢时可发中断请求）、§20.4.1 TMCSR Figure 20-2（bit1 CNTE / bit2 UF W0C /
 * bit3 INTE / bit4 RELD / bit11..9 CSL2..0）、§20.6 Operation in Interval Timer
 * Mode（CSL2..0 分频 = PCLK/2^(CSL+1)，写 CSL 应在 CNTE=0 时进行）。
 *
 * 承接 Round 88（d300_rlt_csr.c/.h：TMCSR 位解码与 CSL 分频诊断）与 Round 92
 * （OUTL/GATE/TMO 输出电平与门控纯函数），把手册规格接到 RLT50 真实到期路径：
 * 下溢置 UF(bit2)、one-shot 清 CNTE(bit1)、reload 保持 CNTE 并重装计时、
 * 中断请求 = INTE && UF、UF 为 W0C（写 0 清、写 1 保持且不可软件置 1）、
 * 到期周期由 CSL 分频驱动（D300_A_RLT_CLK_HZ=Φ 显式旋钮）。
 *
 * 默认关（D300_A_RLT_UF 未开）时 nikon_d300.c 逐字节沿用原 RLT50 替身路径。
 */
#ifndef D300_RLT_UF_H
#define D300_RLT_UF_H

#include <stdint.h>
#include <stdbool.h>

/* 纯函数：下溢后 TMCSR 新值——置 UF(bit2)、清 TRG(bit0)；
 * RELD=0（one-shot）清 CNTE(bit1) 停在下溢；RELD=1（reload）保持 CNTE。 */
uint16_t d300_rlt_uf_on_underflow(uint16_t cs);

/* 纯函数：下溢中断请求条件 = INTE(bit3) && UF(bit2)；
 * 清 UF（W0C）或清 INTE 均撤销请求。 */
bool d300_rlt_uf_irq_pending(uint16_t cs);

/* 纯函数：TMCSR 完整写入语义——除 UF 外各位按写入值更新；
 * UF 为 W0C（写 0 清、写 1 保持原值，软件写 1 不能置位下溢标志）。 */
uint16_t d300_rlt_uf_write_tmcsr(uint16_t old_cs, uint16_t wr_cs);

/* 纯函数：下溢后是否继续重装计时（RELD=1 且 CNTE 保持置位）。 */
bool d300_rlt_uf_reload_continue(uint16_t cs);

/* 纯函数：到期周期（ns）。forced_ns>0 优先（_DELAY_US 诊断覆盖）；
 * interval 模式（CSL=0..5）取 (TMRLR+1)*div*1e9/Φ；
 * 外部/级联模式（CSL=6/7）或 0 结果回退 (TMRLR+1)*1000ns 兼容既有替身。 */
int64_t d300_rlt_uf_arm_ns(uint64_t pclk_hz, uint16_t cs, uint16_t tmrlr,
                           int64_t forced_ns);

/* 设备级自检：重放 FR80 MB91610 Ch.20 手册与固件样例，返回 FAIL 数。 */
int d300_rlt_uf_selfcheck(void);

#endif
