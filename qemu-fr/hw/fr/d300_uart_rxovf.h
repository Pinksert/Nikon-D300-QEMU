/*
 * d300_uart_rxovf.h — Round 233：FR80 MB91610 Ch.24 接收 FIFO 多字节排队与满溢出模型
 *
 * 一手依据：Cypress/Infineon MB91610 Series Hardware Manual
 * （CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 /
 * §24.4.3 Table 24-7 SSR（ORE=bit3，REC=bit7 写 1 清 PE/FRE/ORE）/
 * §24.5 Table 24-12 接收中断条件；容量采用既有 DUALFIFO 64 字节口径。
 *
 * 默认关模型，由 D300_A_UART_RXFIFO_OVF=1 在 A-CPU UART1（0x80..0x8F）
 * 接入；默认路径逐字节零改动。语义：
 *   - 按到达顺序排队最多 64 字节；
 *   - 满 64 字节后再收到新字节：保留既有 64 字节、丢弃新字节、ORE 置 1
 *     （Table 24-7：reception data full 时又收到新数据）；
 *   - ORE 为粘滞位，直到 SSR 写 REC(bit7)=1 清零；写 0 无效果；
 *   - 读 RDR 按 FIFO 顺序弹出最旧字节，不改变 ORE。
 * 仅诊断/规格层，不接管既有 IRQ 仲裁，不伪造上游事件。
 */

#ifndef D300_UART_RXOVF_H
#define D300_UART_RXOVF_H

#include <stdbool.h>
#include <stdint.h>

#define D300_UART_RXOVF_CAP 64

typedef struct D300UartRxOvf {
    uint8_t buf[D300_UART_RXOVF_CAP];
    int head;
    int tail;
    int count;
    bool ore;
} D300UartRxOvf;

void d300_uart_rxovf_reset(D300UartRxOvf *st);

/* 入队：未满返回 true 存储；满返回 false、丢弃新字节并置 ORE。 */
bool d300_uart_rxovf_push(D300UartRxOvf *st, uint8_t byte);

/* 出队：非空返回 true 并输出最旧字节。 */
bool d300_uart_rxovf_pop(D300UartRxOvf *st, uint8_t *out);

int d300_uart_rxovf_count(const D300UartRxOvf *st);
bool d300_uart_rxovf_full(const D300UartRxOvf *st);
bool d300_uart_rxovf_ore(const D300UartRxOvf *st);

/* SSR 写：仅 REC(bit7)=1 清 ORE；写其它值无效果。 */
void d300_uart_rxovf_rec_write(D300UartRxOvf *st, uint8_t ssr_wr);

/* FCLx 清 FIFO 缓冲，不改变 ORE（ORE 仅由 REC 或 reset 清）。 */
void d300_uart_rxovf_clear(D300UartRxOvf *st);

/* 设备级一次性自检：输出 FR-UART-RXFIFO-OVF-TEST ... PASS|FAIL。 */
void d300_uart_rxovf_selftest(void);

#endif /* D300_UART_RXOVF_H */
