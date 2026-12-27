#ifndef D300_UART_SMR_H
#define D300_UART_SMR_H

#include "qemu/osdep.h"

/*
 * Round 81：FR80 MB91610 UART SMR 工作模式/时钟/位序解码模型，
 * 默认关 D300_A_UART_SMR_MODE=1。位定义取自 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2「Serial Mode Register (SMR)」Table 24-6，
 * 闭环 Round 79 §4 留空的 BDS MSB/LSB first 与工作模式解码边界。
 *
 * SMR（高字节视图 +3，bit7..0）：
 *   bit7..5 MD2MD1MD0：000=mode0 异步普通、001=mode1 异步多机、
 *     010=mode2 时钟同步、011=禁止、100=mode4 I²C、101/110/111=禁止；
 *   bit4 SBL（停止位长度选择）、bit3 保留恒 0、
 *   bit2 BDS（0=LSB first / 1=MSB first，仅 mode2 同步有效）、
 *   bit1 SCKE（串行时钟输出使能，仅 mode2 主控有效）、
 *   bit0 SOE（串行输出引脚使能）。
 *
 * 规格要点（Table 24-6）：
 *   - 异步模式（mode 0/1）固定 LSB first，BDS 不影响位序（非恒真来源）；
 *     仅时钟同步 mode 2 下 BDS=1 选 MSB first。
 *   - SCKE 仅在 mode 2（时钟同步主控）输出串行时钟；SOE 独立于模式。
 */
#define D300_UART_SMR_MD_MASK 0xE0u
#define D300_UART_SMR_SBL     0x10u
#define D300_UART_SMR_BDS     0x04u
#define D300_UART_SMR_SCKE    0x02u
#define D300_UART_SMR_SOE     0x01u

int  d300_uart_smr_mode(uint8_t smr);
bool d300_uart_smr_mode_valid(int mode);
bool d300_uart_smr_sync(int mode);
bool d300_uart_smr_msb_first(uint8_t smr);
bool d300_uart_smr_clk_out(uint8_t smr);
bool d300_uart_smr_out_en(uint8_t smr);
void d300_uart_smr_selftest(void);

#endif
