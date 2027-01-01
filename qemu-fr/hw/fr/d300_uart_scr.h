#ifndef D300_UART_SCR_H
#define D300_UART_SCR_H

#include "qemu/osdep.h"

/*
 * Round 86：FR80 MB91610 UART 串行控制寄存器（SCR）控制位解码与中断使能
 * 聚合模型，默认关 D300_A_UART_SCR=1。一手依据：docs/d300-open-source-references.md
 * §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual
 * (CM71-10148 / Spec. # 002-04478 Rev.*A)：
 *   - Ch.24 §24.4 Table 24-3「Bit Assignment of UART (Asynchronous Serial
 *     Interface)」：SCR 占 16 位寄存器高字节 bit15..8（映射到字节视图 bit7..0）；
 *   - Ch.24 §24.4.1「Serial Control Register (SCR)」/ §24.13.1 Table 24-18
 *     （同系列 CSIO SCR 位名与读写语义对照）：
 *       UPCL（bit15→字节 bit7，Programmable clear，写 1 清发送状态、读恒 0）、
 *       RIE（bit12→字节 bit4，Reception interrupt enable）、
 *       TIE（bit11→字节 bit3，Transmission interrupt enable）、
 *       TBIE（bit10→字节 bit2，Transmission bus idle interrupt enable）、
 *       RXE（bit9→字节 bit1，Reception enable）、
 *       TXE（bit8→字节 bit0，Transmission enable）。
 *   - §24.4.3 Table 24-7 / §24.5 Table 24-12：SCR 各位与 SSR 状态位组合决定
 *     接收中断 RIE && (RDRF|PE|FRE|ORE)、发送中断 TIE && TDRE、
 *     总线空闲中断 TBIE && TBI；UPCL=1 置 TDRE/TBI（Round 78）。
 *
 * 闭环 Round 77/78/82/83 反复出现的边界：「SCR:RIE/TIE/TBIE/UPCL 字节视图
 * 位偏移沿用固件实测、未照搬手册强行接管」。本模型仅提供手册口径的纯函数
 * 解码与中断使能聚合诊断（SCR-STATE），不改动任何既有中断仲裁/定时器/IRQ
 * 路径；默认 scr==0 逐字节零改动、无新定时器、无新 IRQ、不伪造上游触发。
 * 现有 UART3 `tx_irq_en` 路径沿用固件实测 bit4 语义，本模型不接管。
 */
#define D300_UART_SCR_UPCL 0x80u /* bit15 → 字节 bit7 */
#define D300_UART_SCR_RIE  0x10u /* bit12 → 字节 bit4 */
#define D300_UART_SCR_TIE  0x08u /* bit11 → 字节 bit3 */
#define D300_UART_SCR_TBIE 0x04u /* bit10 → 字节 bit2 */
#define D300_UART_SCR_RXE  0x02u /* bit9  → 字节 bit1 */
#define D300_UART_SCR_TXE  0x01u /* bit8  → 字节 bit0 */
#define D300_UART_SCR_MASK 0x9Fu /* bit7,bit4..0 有效位 */

bool d300_uart_scr_upcl(uint8_t scr);
bool d300_uart_scr_rxe(uint8_t scr);
bool d300_uart_scr_txe(uint8_t scr);
bool d300_uart_scr_rie(uint8_t scr);
bool d300_uart_scr_tie(uint8_t scr);
bool d300_uart_scr_tbie(uint8_t scr);
bool d300_uart_scr_rx_irq(uint8_t scr, uint8_t ssr);
bool d300_uart_scr_tx_irq(uint8_t scr, uint8_t ssr);
bool d300_uart_scr_idle_irq(uint8_t scr, uint8_t ssr);
void d300_uart_scr_selftest(void);

/* Round 256：UART1 非 FIFO SCR.RIE 接收中断默认关模型
 *（开关 D300_A_UART_RIE_RX=1，自检 D300_A_UART_RIE_RX_SELFTEST=1）。
 * 依据 FR80 MB91610 Ch.24 Table 24-12：仅当选中 RX FIFO 未使能
 *（按 FCR1:FSEL 对应的 FCR0.FE 位为 0）时，非 FIFO 路径按
 * RIE && (RDRF|PE|FRE|ORE) 判接收中断；FIFO 使能时恒 false，
 * 不改变既有 FBYTE/阈值 FIFO 中断行为。model_on=0 恒 false/原样返回。 */
bool d300_uart_rie_rx_irq(uint8_t fcr0, uint8_t fcr1, uint8_t scr,
                          uint8_t ssr, uint8_t model_on);
uint8_t d300_uart_rie_rx_ssr_rdrf(uint8_t ssr, int remaining_cnt,
                                  uint8_t model_on);
/* Round 314：FR80 Table 24-7 / Table 24-12 FIFO/非 FIFO 统一 RDRF 契约
 *（默认关 D300_A_UART_RDRF_FIFO_CONTRACT=1）。model_on!=0 时按 RX 剩余
 * 数据数置/清 SSR.RDRF(bit2)，其余位保持；不依赖 FCR1:FSEL/FCR0.FE 状态。 */
uint8_t d300_uart_rx_rdrf_contract(uint8_t ssr, int remaining_cnt,
                                   uint8_t model_on);
void d300_uart_rie_rx_selftest(void);

#endif
