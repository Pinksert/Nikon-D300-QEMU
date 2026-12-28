/*
 * d300_uart3_frame.h —— Round 104：A-CPU UART3（A↔B IPC 链路）字节级
 * 11 字节帧接收滑动窗口与 0x0AD316 校验门诊断模型（默认关）。
 */
#ifndef D300_UART3_FRAME_H
#define D300_UART3_FRAME_H

#include "qemu/osdep.h"

#define D300_UART3_FRAME_LEN 11

typedef struct D300Uart3Frame {
    uint8_t win[D300_UART3_FRAME_LEN];
    int n;                  /* 已累积字节数 0..11 */
    uint64_t frames;        /* 完整 11 字节窗口数 */
    uint64_t pass;          /* 通过校验门的窗口数 */
    uint64_t fail;          /* 未通过校验门的窗口数 */
} D300Uart3Frame;

void d300_uart3_frame_reset(D300Uart3Frame *st);
bool d300_uart3_frame_push(D300Uart3Frame *st, uint8_t b);
int d300_uart3_frame_gate(const uint8_t *win);
void d300_uart3_frame_selftest(void);

#endif
