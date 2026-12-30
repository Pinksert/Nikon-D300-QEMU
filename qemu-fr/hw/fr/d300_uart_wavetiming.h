#ifndef D300_UART_WAVETIMING_H
#define D300_UART_WAVETIMING_H

#include "qemu/osdep.h"

/*
 * Round 190：FR80 MB91610 UART 脱离虚拟时钟的自主逐位 TX 定时引擎，
 * 默认关 D300_A_UART_WAVE_TIMING=1。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）：
 *   - Ch.24 §24.5.3 Fig.24-16/24-17（空闲 mark → 起始 space → 数据位 →
 *     可选校验位 → 1..4 停止位 mark 的逐位时序）；
 *   - Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21
 *     （SMR:MD/BDS、ESCR:INV/L/PEN/P/ESBL 与反相 NRZ 极性）；
 *   - Ch.24 §24.4.8 BGR 波特率分频 b = Φ / (v + 1)（Round 68 已落地）。
 *
 * 闭环 KNOWN_ISSUES.md §4 遗留：「脱离虚拟时钟的自主逐位电压/边沿定时引擎
 * 与真机停止位级时序仍未建模」。本模型把 Round 84 的逐位 0/1 逻辑电平序列
 * 按 bit_ns = round(1e9 / bps) 展开为连续电平段（segments），由 QEMUTimer
 * 按虚拟时钟在每段边界推进并记录起止时刻；仅为诊断级定时模型，不改变
 * 既有串口字节流、IRQ 仲裁或客户机 RAM，默认关闭时逐字节零改动。
 */

#define D300_UART_WAVETIMING_MAX_SEGS 16

typedef struct D300UartWaveSeg {
    int64_t offset_ns;   /* 相对帧起始的段起点 */
    int64_t duration_ns; /* 段持续时间（同位连续位合并） */
    uint8_t level;       /* 0/1 逻辑电平（ESCR:INV 已作用） */
} D300UartWaveSeg;

typedef struct D300UartWaveTiming {
    int64_t bit_ns;      /* 单个位周期（ns，四舍五入） */
    int64_t frame_ns;    /* 一帧总时长 = bits * bit_ns */
    int nbits;           /* 一帧位数 7..15 */
    int nruns;           /* 合并同位连续位后的电平段数 */
    D300UartWaveSeg seg[D300_UART_WAVETIMING_MAX_SEGS];
} D300UartWaveTiming;

/* 单比特周期（ns，四舍五入）；bps==0 时返回 0 表示无效。 */
int64_t d300_uart_wavetiming_bit_ns(uint64_t bps);

/* 按 Round 84 逐位波形与 bit_ns 展开连续电平段；返回段数，非法入参返回 0。 */
int d300_uart_wavetiming_build(uint8_t smr, uint8_t escr, uint16_t data,
                               int64_t bit_ns, D300UartWaveTiming *out);

/* 电平跳变次数 = nruns - 1（起始位边界不计作段间跳变）。 */
int d300_uart_wavetiming_edges(const D300UartWaveTiming *plan);

/* 设备级一次性自检：重放 8 条手册波形 + bit_ns 缩放样例。 */
void d300_uart_wavetiming_selftest(void);

#endif