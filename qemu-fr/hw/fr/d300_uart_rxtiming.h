#ifndef D300_UART_RXTIMING_H
#define D300_UART_RXTIMING_H

#include "qemu/osdep.h"

/*
 * Round 199：FR80 MB91610 UART 脱离虚拟时钟的自主逐位 RX 采样定时引擎，
 * 默认关 D300_A_UART_RX_TIMING=1。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）：
 *   - Ch.24 §24.5.1 Fig.24-13（串行接收时序：空闲 mark → 起始 space →
 *     数据位 → 可选校验位 → 1..4 停止位 mark）；
 *   - Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8（SMR:MD/BDS 与
 *     ESCR:INV/L/PEN/P/ESBL 帧格式与极性）；
 *   - Ch.24 §24.4.8 BGR 波特率分频 b = Φ / (v + 1)（Round 68 已落地）；
 *   - Ch.24 §24.4.3 Table 24-7（SSR: PE/FRE 误码位，Round 85 已落地）。
 *
 * 在 Round 85 逐位逻辑电平采样纯函数之上补齐「虚拟时钟采样点网格」：
 * 每帧按 bit_ns = round(1e9 / bps) 生成 bits 位逻辑电平，采样点位于
 * 每位中点 floor((2*pos+1) * bit_ns / 2)（pos=0..nbits-1）；由独立
 * QEMUTimer 在采样点边界推进并记录 due/now，帧末停止位之后再给出
 * 解码数据与误码诊断。仅为诊断级采样网格定时模型，不改变既有串口
 * 字节流、IRQ 仲裁或客户机 RAM，默认关闭时无定时器、逐字节零改动。
 */

#define D300_UART_RXTIMING_MAX_BITS 16

typedef struct D300UartRxTiming {
    uint8_t smr;
    uint8_t escr;
    int64_t bit_ns;      /* 单个位周期（ns，四舍五入） */
    int64_t frame_ns;    /* 一帧总时长 = bits * bit_ns */
    int64_t last_sample_ns; /* 最后一位采样点相对帧起始的偏移 */
    int nbits;           /* 一帧位数 7..15 */
    uint8_t bits[D300_UART_RXTIMING_MAX_BITS];       /* 逐位线路电平 */
    int64_t sample_ns[D300_UART_RXTIMING_MAX_BITS];  /* 逐位采样点偏移 */
} D300UartRxTiming;

/* 单比特周期（ns，四舍五入）；bps==0 时返回 0 表示无效。 */
int64_t d300_uart_rxtiming_bit_ns(uint64_t bps);

/* 第 pos 位中点采样偏移 floor((2*pos+1)*bit_ns/2)；非法入参返回 -1。 */
int64_t d300_uart_rxtiming_sample_ns(int pos, int64_t bit_ns);

/* 按 Round 84 逐位波形与 bit_ns 生成帧位与逐位采样点；返回位数，非法返回 0。 */
int d300_uart_rxtiming_build(uint8_t smr, uint8_t escr, uint16_t data,
                             int64_t bit_ns, D300UartRxTiming *out);

/* 对采样到的逐位电平按 Round 85 口径解码并计算 PE/FRE 误码掩码。 */
bool d300_uart_rxtiming_eval(uint8_t smr, uint8_t escr, const uint8_t *samples,
                             uint16_t *data_out, uint8_t *err_out);

/* 设备级一次性自检：重放 8 条干净帧 + 2 条误码反事实样例。 */
void d300_uart_rxtiming_selftest(void);

#endif
