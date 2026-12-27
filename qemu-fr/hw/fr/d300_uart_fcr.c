/*
 * d300_uart_fcr.c —— Round 80：FR80 MB91610 UART FCR0/FCR1 FIFO 清零与使能控制模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.7「FIFO Control Register 1 (FCR1)」、
 * §24.4.8「FIFO Control Register 0 (FCR0)」与 §24.5 Table 24-12，
 * 闭环 Round 71 §5 留空的「FSET/FLD/FLST 与双 FIFO 独立缓冲未建模」边界中的
 * FSEL / FEx / FCLx 控制位部分。字节视图与固件初始化序列对齐：
 *   +0x0008e=0x04 (FCR1:FSEL=0)、+0x0008f=0x0c->0x0d->0x0f->0x00 (FCR0)。
 *
 * 规格要点：
 *   - FSEL=0 -> RX=FIFO2 -> FE2(0x02) 门控 / FCL2(0x08) 清零；
 *     FSEL=1 -> RX=FIFO1 -> FE1(0x01) 门控 / FCL1(0x04) 清零。
 *   - 仅选中 FIFO 的 FCLx 写 1 才清当前 RX 缓冲；另一 FIFO 的 FCLx 无效。
 *   - 选中 FIFO 的 FEx=0 时禁用当前 RX 并清挂起中断。
 *
 * 默认关 D300_A_UART_FCR_CTRL=1 才在 nikon_d300.c 的 FCR0 写路径调用本模型；
 * 默认路径逐字节零改动。D300_A_UART_FCR_CTRL_SELFTEST=1 经真实纯函数重放
 * 20 条手册/固件样例，输出 FR-UART-FCR-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_fcr.h"

/* 纯函数：FCR1:FSEL -> 当前 RX FIFO 编号（0=FIFO2，1=FIFO1）。 */
int d300_uart_fcr_rx_fifo(uint8_t fcr1)
{
    return (fcr1 & D300_UART_FCR1_FSEL) ? 1 : 0;
}

/* 纯函数：当前 RX FIFO 对应的使能位掩码（FSEL=0->FE2，FSEL=1->FE1）。 */
uint8_t d300_uart_fcr_rx_fe_mask(uint8_t fcr1)
{
    return (fcr1 & D300_UART_FCR1_FSEL)
        ? D300_UART_FCR0_FE1 : D300_UART_FCR0_FE2;
}

/* 纯函数：当前 RX FIFO 对应的清零位掩码（FSEL=0->FCL2，FSEL=1->FCL1）。 */
uint8_t d300_uart_fcr_rx_clr_mask(uint8_t fcr1)
{
    return (fcr1 & D300_UART_FCR1_FSEL)
        ? D300_UART_FCR0_FCL1 : D300_UART_FCR0_FCL2;
}

/* 纯函数：当前 RX FIFO 是否使能（Table 24-12 接收门控）。 */
bool d300_uart_fcr_rx_enabled(uint8_t fcr0, uint8_t fcr1)
{
    return (fcr0 & d300_uart_fcr_rx_fe_mask(fcr1)) != 0;
}

/* 纯函数：本次 FCR0 写是否清当前 RX 缓冲（仅选中 FIFO 的 FCLx 写 1 生效）。 */
bool d300_uart_fcr_rx_clear_on_write(uint8_t fcr0, uint8_t fcr1)
{
    return (fcr0 & d300_uart_fcr_rx_clr_mask(fcr1)) != 0;
}

/* 纯函数：指定 FIFO 编号（0=FIFO2，1=FIFO1）的清零位是否写 1，
 * 用于反事实对照「非选中 FIFO 的 FCLx 不清当前 RX 缓冲」。 */
bool d300_uart_fcr_fifo_clear(uint8_t fcr0, int fifo)
{
    return (fcr0 & (fifo ? D300_UART_FCR0_FCL1 : D300_UART_FCR0_FCL2)) != 0;
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Table 24-3 / §24.4.7-24.4.8 /
 * §24.5 Table 24-12 与 r11_odd_rx.log 固件初始化序列；顺序与
 * probe_r80_uart_fcr_ctrl.py 一致。 */
typedef struct FcrVec {
    const char *tag;
    unsigned op;        /* 0=rx_fifo, 1=fe_mask, 2=clr_mask,
                         * 3=rx_enabled, 4=rx_clear_on_write, 5=fifo_clear */
    uint8_t fcr1;
    uint8_t fcr0;
    uint8_t fifo;
    uint8_t expect;
} FcrVec;

static const FcrVec fcr_selftest_vec[] = {
    { "fsel0_rx_fifo2",      0, 0x04u, 0x00u, 0, 0 },
    { "fsel1_rx_fifo1",      0, 0x05u, 0x00u, 0, 1 },
    { "fsel0_fe_mask",       1, 0x04u, 0x00u, 0, D300_UART_FCR0_FE2 },
    { "fsel1_fe_mask",       1, 0x05u, 0x00u, 0, D300_UART_FCR0_FE1 },
    { "fsel0_clr_mask",      2, 0x04u, 0x00u, 0, D300_UART_FCR0_FCL2 },
    { "fsel1_clr_mask",      2, 0x05u, 0x00u, 0, D300_UART_FCR0_FCL1 },
    { "fw_0c_fsel0_dis",     3, 0x04u, 0x0cu, 0, 0 },
    { "fw_0d_fsel0_dis",     3, 0x04u, 0x0du, 0, 0 },
    { "fw_0f_fsel0_en",      3, 0x04u, 0x0fu, 0, 1 },
    { "fw_00_fsel0_dis",     3, 0x04u, 0x00u, 0, 0 },
    { "fw_0f_fsel1_en",      3, 0x05u, 0x0fu, 0, 1 },
    { "fw_0d_fsel1_en",      3, 0x05u, 0x0du, 0, 1 },
    { "fw_0c_clr_fsel0",     4, 0x04u, 0x0cu, 0, 1 },
    { "fw_0f_clr_fsel0",     4, 0x04u, 0x0fu, 0, 1 },
    { "fw_04_clr_fsel0_no",  4, 0x04u, 0x04u, 0, 0 },
    { "fw_08_clr_fsel1_no",  4, 0x05u, 0x08u, 0, 0 },
    { "fcl2_for_fifo0",      5, 0x00u, 0x0cu, 0, 1 },
    { "fcl1_for_fifo1",      5, 0x00u, 0x0cu, 1, 1 },
    { "fcl2_not_fifo1",      5, 0x00u, 0x08u, 1, 0 },
    { "fcl1_not_fifo0",      5, 0x00u, 0x04u, 0, 0 },
};

void d300_uart_fcr_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(fcr_selftest_vec); i++) {
        const FcrVec *v = &fcr_selftest_vec[i];
        uint8_t got;

        switch (v->op) {
        case 0:  got = (uint8_t)d300_uart_fcr_rx_fifo(v->fcr1); break;
        case 1:  got = d300_uart_fcr_rx_fe_mask(v->fcr1); break;
        case 2:  got = d300_uart_fcr_rx_clr_mask(v->fcr1); break;
        case 3:  got = d300_uart_fcr_rx_enabled(v->fcr0, v->fcr1) ? 1u : 0u; break;
        case 4:  got = d300_uart_fcr_rx_clear_on_write(v->fcr0, v->fcr1) ? 1u : 0u; break;
        default: got = d300_uart_fcr_fifo_clear(v->fcr0, v->fifo) ? 1u : 0u; break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-FCR-TEST: %s fcr1=0x%02x fcr0=0x%02x "
                      "fifo=%u got=0x%02x expect=0x%02x %s\n",
                      v->tag, v->fcr1, v->fcr0, (unsigned)v->fifo,
                      got, v->expect, got == v->expect ? "PASS" : "FAIL");
    }
}
