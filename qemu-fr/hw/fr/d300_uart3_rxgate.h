/*
 * d300_uart3_rxgate.h —— Round 105：A-CPU UART3（A↔B IPC 链路）
 * 固件 0x0AD304..0x0AD322 长度门与 0x0AD316 校验门 RAM 状态机纯函数
 * 诊断模型（默认关 D300_A_UART3_RXGATE=1）。
 */
#ifndef D300_UART3_RXGATE_H
#define D300_UART3_RXGATE_H

#include "qemu/osdep.h"

/* A 侧固件 RAM 变量（大端 FR80，见 r49_a_ipc_ack_gate.md 静态反汇编） */
#define D300_UART3_RXGATE_LEN_ADDR     0x00041844u /* len，16 位 */
#define D300_UART3_RXGATE_W41848_ADDR  0x00041848u /* 长度计数，16 位 */
#define D300_UART3_RXGATE_COUNT_ADDR   0x0004184Au /* 接收计数，16 位 */
#define D300_UART3_RXGATE_ACCUM_ADDR   0x00041A63u /* 累加和，8 位 */
#define D300_UART3_RXGATE_FLAGS_ADDR   0x00041A56u /* 门控/重试标志，16 位 */

uint16_t d300_uart3_rxgate_len_target(uint16_t len, uint16_t w41848);
bool d300_uart3_rxgate_len_pass(uint16_t count, uint16_t target);
uint16_t d300_uart3_rxgate_last_add(uint16_t w41848, uint8_t last_b);
bool d300_uart3_rxgate_cksum_pass(uint8_t accum);
uint8_t d300_uart3_rxgate_fail_bits(uint8_t flags, bool cksum_fail,
                                    bool timeout);
int d300_uart3_rxgate_eval(uint16_t len, uint16_t w41848, uint16_t count,
                           uint8_t accum, bool *last_add_applied);
void d300_uart3_rxgate_selftest(void);

#endif
