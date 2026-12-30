/*
 * d300_uart_sync_sck.h —— Round 245：FR80 MB91610 UART 时钟同步 CSIO
 * FBYTE 帧预算与 SCK 脉冲/边沿计数诊断模型（默认关）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
 * Ch.24 §24.4.2 Table 24-6、§24.4.7 FCR1、§24.4.8 FCR0、§24.4.9
 * FBYTE1/FBYTE2、§24.5.2 Clock-Synchronous Mode（CSIO operation：Master
 * SCR:MS=0 / SMR:SCKE=1，Slave SCR:MS=1 / SMR:SCKE=0；TX/RX FIFO 使能时
 * FBYTE1/FBYTE2 设定传输帧数，主控按帧数输出对应数量 SCK 脉冲）。
 *
 * 在 Round 102（单帧位串移位与 SCKE/SMR 角色）之上补足「FIFO 使能时
 * FBYTE 帧数 × 每帧数据位数 -> SCK 脉冲总数与双沿数」，并给出显式
 * SCR:MS + SMR:SCKE 主从配置配对校验纯函数（仅纯函数层，运行期不猜测
 * SCR:MS 的 D300 实测位偏移）。仅诊断，不改寄存器/中断/定时器/字节流。
 * 默认关（D300_A_UART_SYNC_SCK 未开）逐字节零改动。
 */
#ifndef D300_UART_SYNC_SCK_H
#define D300_UART_SYNC_SCK_H

#include <stdint.h>

typedef struct D300UartSyncSckPlan {
    int role;      /* 1=主控 SCKE=1、0=从属 SCKE=0、-1=非 mode 2 */
    int tx_fifo;   /* FSEL 选中 TX FIFO：FSEL=0 -> 1；FSEL=1 -> 2 */
    int fe;        /* 对应 TX FIFO 的 FCR0:FEx 使能位（0/1） */
    int fbyte;     /* 对应 TX FIFO 的 FBYTE 帧数设定（0..255） */
    int frames;    /* 本次 TDR 写生效帧预算：FIFO 禁能=1；使能=FBYTE */
    int bits;      /* 每帧数据位数 5..9；非 mode2/非法宽度=0 */
    int pulses;    /* 主控 SCK 脉冲数 = frames*bits；从属/无效=0 */
    int edges;     /* SCK 双沿数 = pulses*2 */
} D300UartSyncSckPlan;

/* 纯函数：显式 SCR:MS 与 SMR:SCKE 配对校验。
 * 返回 1=合法主控（MS=0, SCKE=1）、0=合法从属（MS=1, SCKE=0）、
 * -1=mode2 下主从配置冲突、-2=非 mode2。 */
int d300_uart_sync_role_pair(int scr_ms, uint8_t smr);

/* 纯函数：按 FCR1:FSEL/FCR0:FEx/FBYTE1/FBYTE2 计算 mode2 帧预算与 SCK 计数。 */
void d300_uart_sync_sck_plan(uint8_t smr, uint8_t escr,
                             uint8_t fcr0, uint8_t fcr1,
                             uint8_t fbyte1, uint8_t fbyte2,
                             D300UartSyncSckPlan *plan);

/* 设备级自检：重放 16 条 FBYTE/FIFO/主从/宽度样例并输出
 * FR-UART-SYNC-SCK-TEST ... PASS|FAIL；返回 FAIL 数。 */
int d300_uart_sync_sck_selftest(void);

#endif /* D300_UART_SYNC_SCK_H */
