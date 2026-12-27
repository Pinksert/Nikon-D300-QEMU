#ifndef D300_UART_WAVE_H
#define D300_UART_WAVE_H

#include "qemu/osdep.h"

/*
 * Round 84：FR80 MB91610 UART 逐位发送 NRZ 波形引擎，默认关
 * D300_A_UART_WAVE=1。一手依据：docs/d300-open-source-references.md §1
 * 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual
 * (CM71-10148 / Spec. # 002-04478 Rev.*A)：
 *   - Ch.24 §24.5.3「Serial Transmission」Fig.24-16/24-17（逐位发送时序：
 *     空闲 mark=1 → 起始 space=0 → 数据位 → 校验位 → 停止 mark=1）；
 *   - Ch.24 §24.4.2 Table 24-6（SMR:MD 工作模式、BDS 位序）；
 *   - Ch.24 §24.4.4 Table 24-8（ESCR:INV 反相 NRZ、L2L1L0/PEN/P/ESBL）；
 *   - Ch.24 §24.6 Fig.24-21（NRZ / inverted NRZ 极性）。
 *
 * 闭环 Round 78/79/81 §4 遗留：「自主逐位 TX 波形引擎与停止位级时序」、
 * 「ESCR:INV 反相 NRZ 与 BDS MSB/LSB first 未落到逐位波形引擎」。
 * 复用 Round 79（d300_uart_fmt.h）帧格式与 Round 81（d300_uart_smr.h）
 * 位序口径，逐位生成 0/1 逻辑电平序列；仅 UART1（reg_size>=16）在
 * TDR 写路径输出 WAVE-STATE 诊断，默认 wave==0 逐字节零改动，无新定时器、
 * 无新 IRQ、不伪造上游触发。
 */
bool d300_uart_wave_inv(uint8_t escr);
uint8_t d300_uart_wave_idle(uint8_t escr);
uint8_t d300_uart_wave_start(uint8_t escr);
uint8_t d300_uart_wave_stop(uint8_t escr);
bool d300_uart_wave_msb_first(uint8_t smr);
uint8_t d300_uart_wave_data_bit(uint16_t data, int data_bits, int idx,
                                bool msb, bool inv);
uint8_t d300_uart_wave_parity(uint8_t smr, uint8_t escr, uint16_t data);
int d300_uart_wave_len(uint8_t smr, uint8_t escr);
uint8_t d300_uart_wave_bit(uint8_t smr, uint8_t escr, uint16_t data, int pos);
void d300_uart_wave_render(uint8_t smr, uint8_t escr, uint16_t data,
                           char *out, size_t cap);
void d300_uart_wave_selftest(void);

#endif
