#ifndef D300_UART_RXWAVE_H
#define D300_UART_RXWAVE_H

#include "qemu/osdep.h"

/*
 * Round 85：FR80 MB91610 UART 逐位接收 NRZ 波形采样与 PE/FRE 误码检测引擎，
 * 默认关 D300_A_UART_RXWAVE=1。一手依据：docs/d300-open-source-references.md §1
 * 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual
 * (CM71-10148 / Spec. # 002-04478 Rev.*A)：
 *   - Ch.24 §24.5.1 Fig.24-13（串行接收时序：空闲 mark=1 → 起始 space=0 →
 *     数据位 → 校验位 → 停止 mark=1；误码发生时 RDR 数据无效）；
 *   - Ch.24 §24.4.3 Table 24-7（SSR: PE bit5 校验错、FRE bit4 帧错、
 *     ORE bit3 溢出、RDRF bit2 接收满、REC bit7 写 1 清误码）；
 *   - Ch.24 §24.4.2 Table 24-6（SMR:MD/BDS 位序）、§24.4.4 Table 24-8
 *     （ESCR:INV/L2L1L0/PEN/P/ESBL）、§24.6 Fig.24-21（NRZ / inverted NRZ）；
 *   - §24.5 Table 24-12（接收中断条件 RIE=1 && (RDRF|PE|FRE|ORE)）。
 *
 * 闭环 Round 77 §4 遗留「未做 PE（校验错，仅 mode 0 且 ESCR:PEN=1）与
 * FRE（停止位为 L）的逐位波形级误码注入」，与 Round 84 逐位 TX NRZ 波形
 * 引擎互补构成收发两端逐位逻辑电平规格。bits[] 为逐位 0/1 逻辑电平序列
 * （pos0=起始、1..data_bits=数据、data_bits+1=可选校验、其余=停止），
 * 与 d300_uart_wave_bit() 的位位置口径一致；采样时先按 ESCR:INV 去反相。
 * 仅 UART1(reg_size>=16) 在 RX 字节路径输出 RXWAVE-STATE 诊断，默认
 * rxwave==0 逐字节零改动，无新定时器、无新 IRQ、不伪造上游触发。
 */
bool d300_uart_rxwave_deinv(uint8_t bit, uint8_t escr);
bool d300_uart_rxwave_start_ok(uint8_t escr, const uint8_t *bits);
bool d300_uart_rxwave_stop_ok(uint8_t smr, uint8_t escr, const uint8_t *bits);
bool d300_uart_rxwave_parity_ok(uint8_t smr, uint8_t escr, const uint8_t *bits);
uint16_t d300_uart_rxwave_decode(uint8_t smr, uint8_t escr, const uint8_t *bits);
uint8_t d300_uart_rxwave_errors(uint8_t smr, uint8_t escr, const uint8_t *bits);
uint8_t d300_uart_rxwave_ssr_on_frame(uint8_t ssr, uint8_t smr, uint8_t escr,
                                      const uint8_t *bits, bool rdrf_was_set);
void d300_uart_rxwave_selftest(void);

#endif
