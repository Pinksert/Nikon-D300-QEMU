#ifndef D300_UART_RXLINE_H
#define D300_UART_RXLINE_H

#include "qemu/osdep.h"

/*
 * Round 206：FR80 MB91610 UART 连续异步接收线路模型（起始边沿检测、
 * 毛刺抑制与时钟容差），默认关 D300_A_UART_RX_LINE=1。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）：
 *   - Ch.24 §24.5.1 Fig.24-13（空闲 mark → 起始 space → 数据位 →
 *     可选校验位 → 停止位；接收在起始边沿后按位中点采样）；
 *   - Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8（SMR:MD/BDS 与
 *     ESCR:INV 反相 NRZ 极性、帧格式）；
 *   - Ch.24 §24.4.3 Table 24-7（PE/FRE 误码位，Round 85 已落地）；
 *   - Ch.24 §24.4.8 BGR 波特率分频 b = Φ / (v + 1)（Round 68 已落地）。
 *
 * 在 Round 84/85 逐位波形与 Round 199 采样网格之上补齐「连续线路」：
 *   - 线路由连续电平段（offset/duration/level）组成，可拼接空闲、毛刺、
 *     多帧（背靠背异步帧）；
 *   - 起始检测只接受「空闲→起始」跳变且有效脉宽 ≥ min_active_ns 的候选，
 *     支持 INV 反相极性（空闲 0→起始 1）；
 *   - 接收器按起始边沿对齐，以接收端位周期
 *     rx_bit_ns = bit_ns + bit_ns * clk_ppm / 1e6 在逐位中点采样；
 *     起始位中点仍非起始电平时判为伪起始（拒绝），不产生帧。
 * 仅为诊断级线路/接收状态模型，不改变既有串口字节流、IRQ 仲裁或客户机
 * RAM，默认关闭时零改动。
 */

#define D300_UART_RXLINE_MAX_SEGS 64
#define D300_UART_RXLINE_MAX_BITS 16

typedef struct D300UartRxLineSeg {
    int64_t offset_ns;
    int64_t duration_ns;
    uint8_t level;
} D300UartRxLineSeg;

typedef struct D300UartRxLine {
    bool initialized;
    uint8_t smr;
    uint8_t escr;
    uint8_t idle_level;
    uint8_t start_level;
    int64_t bit_ns;
    int64_t total_ns;
    int nsegs;
    D300UartRxLineSeg seg[D300_UART_RXLINE_MAX_SEGS];
} D300UartRxLine;

typedef struct D300UartRxLineRx {
    bool start_found;
    bool start_rejected;
    int64_t edge_ns;        /* 候选起始边沿（相对线路起点） */
    int64_t rx_bit_ns;      /* 接收端位周期（含时钟偏差） */
    int64_t sample_ns[D300_UART_RXLINE_MAX_BITS]; /* 相对起始边沿 */
    uint8_t samples[D300_UART_RXLINE_MAX_BITS];
    int nbits;
    uint16_t data;
    uint8_t err;
} D300UartRxLineRx;

void d300_uart_rxline_init(D300UartRxLine *line, uint8_t smr, uint8_t escr,
                           int64_t bit_ns);

/* 追加一段连续电平；同电平相邻段合并，越界或非法时长返回 false。 */
bool d300_uart_rxline_add_seg(D300UartRxLine *line, int64_t duration_ns,
                              uint8_t level);

/* 追加 idle_ns 空闲 + 一帧逐位电平段；返回追加后的总段数，非法返回 -1。 */
int d300_uart_rxline_append(D300UartRxLine *line, uint8_t smr, uint8_t escr,
                            uint16_t data, int64_t bit_ns, int64_t idle_ns);

/* 一次性构造 idle_ns + 单帧线路；返回段数，非法返回 0。 */
int d300_uart_rxline_build(uint8_t smr, uint8_t escr, uint16_t data,
                           int64_t bit_ns, int64_t idle_ns,
                           D300UartRxLine *out);

/* t_ns 时刻线路电平；超出线路末尾按空闲电平延续，非法返回 -1。 */
int d300_uart_rxline_level_at(const D300UartRxLine *line, int64_t t_ns);

/* 接收端位周期（含 ppm 时钟偏差，向零取整）；非法返回 0。 */
int64_t d300_uart_rxline_rx_bit_ns(int64_t bit_ns, int32_t clk_ppm);

/* 从 from_ns 后找空闲→起始边沿并做最小有效脉宽过滤。 */
bool d300_uart_rxline_detect_start(const D300UartRxLine *line,
                                   int64_t from_ns, int64_t min_active_ns,
                                   int64_t *edge_ns_out);

/* 在连续线路上执行起始检测 + 逐位中点采样解码；成功返回帧位数，否则 0。 */
int d300_uart_rxline_receive(const D300UartRxLine *line, int64_t from_ns,
                             int64_t min_active_ns, int32_t clk_ppm,
                             D300UartRxLineRx *out);

/* 设备级一次性自检：8 条帧样例 + 双帧连续 + 毛刺过滤 + 3 条反事实。 */
void d300_uart_rxline_selftest(void);

#endif
