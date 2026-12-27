/*
 * d300_uart_frii.c —— Round 82：FR80 MB91610 UART FCR1:FRIIE 8 时钟
 * 接收空闲检测与 RDRF 置位纯函数模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.7 FCR1、§24.14.2 / §24.21.11「Occurrence of Interrupts when
 * Reception FIFO is Used and Flag Set Timing」与 Table 24-47，闭环 Round 71/80
 * §4/§5 留空的「FCR1:FRIIE 8 时钟接收空闲触发未建模」边界。
 *
 * 规格要点：
 *   - 相等匹配（R71）：rx_cnt == target → RDRF=1。
 *   - FRIIE 空闲触发：FRIIE=1 且 rx_cnt < target 且 idle_clocks >= 8 → RDRF=1。
 *   - 8 时钟计数期间读 RDR → 计数清 0 重计（cnt_on_rdr）。
 *   - 接收 FIFO 禁能 → 计数清 0（cnt_on_disable）。
 *   - 接收中断：RIE=1 且 RDRF=1（rx_irq）。
 *
 * 默认关 D300_A_UART_FRIIE=1 才在 nikon_d300.c 的 UART1 FCR/FBYTE 写路径
 * 输出 FRII-STATE 诊断；默认路径逐字节零改动、无新定时器、无伪造 IRQ。
 * D300_A_UART_FRIIE_SELFTEST=1 经真实纯函数重放手册样例，
 * 输出 FR-UART-FRII-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_frii.h"

/* 纯函数：FCR1:FRIIE(bit3) 是否使能接收 FIFO 空闲检测。 */
bool d300_uart_frii_enabled(uint8_t fcr1)
{
    return (fcr1 & D300_UART_FCR1_FRIIE) != 0;
}

/* 纯函数：相等匹配（Round 71 §24.14.2 / Table 24-47 口径，非 >=）。 */
bool d300_uart_frii_match_rdrf(int rx_cnt, int target)
{
    return target > 0 && rx_cnt == target;
}

/* 纯函数：FRIIE 空闲触发——FRIIE=1、数据数未达设定数、空闲 >= 8 波特率时钟。 */
bool d300_uart_frii_idle_rdrf(uint8_t fcr1, int rx_cnt, int target,
                              int idle_clocks)
{
    return d300_uart_frii_enabled(fcr1)
        && rx_cnt >= 0 && rx_cnt < target
        && idle_clocks >= D300_UART_FRII_IDLE_CLKS;
}

/* 纯函数：RDRF 置位 = 相等匹配 OR FRIIE 空闲触发。 */
bool d300_uart_frii_rdrf(uint8_t fcr1, int rx_cnt, int target,
                         int idle_clocks)
{
    return d300_uart_frii_match_rdrf(rx_cnt, target)
        || d300_uart_frii_idle_rdrf(fcr1, rx_cnt, target, idle_clocks);
}

/* 纯函数：8 时钟仍在计数期间读 RDR → 计数器清 0 重计；
 * 若已计满 8 时钟（或 FRIIE=0）则保持原计数值（不制造假清零）。 */
int d300_uart_frii_cnt_on_rdr(uint8_t fcr1, int idle_clocks)
{
    return (d300_uart_frii_enabled(fcr1)
            && idle_clocks >= 0 && idle_clocks < D300_UART_FRII_IDLE_CLKS)
        ? 0 : idle_clocks;
}

/* 纯函数：接收 FIFO 禁能（FEx=0）→ 空闲计数器清 0；
 * 仍使能则保持（FIFO 仍含数据、重新使能后重启计数由下一轮虚拟时钟推进）。 */
int d300_uart_frii_cnt_on_disable(uint8_t fcr0, uint8_t fcr1,
                                  int idle_clocks)
{
    return d300_uart_fcr_rx_enabled(fcr0, fcr1) ? idle_clocks : 0;
}

/* 纯函数：接收中断条件 = SCR:RIE=1 且 RDRF 置位（§24.14.2 / Table 24-12）。 */
bool d300_uart_frii_rx_irq(uint8_t fcr1, int rx_cnt, int target,
                           int idle_clocks, bool rie)
{
    return rie && d300_uart_frii_rdrf(fcr1, rx_cnt, target, idle_clocks);
}

/* 设备级自检：期望值独立取自 FR80 MB91610 §24.14.2 / §24.21.11
 * Table 24-47 与 §24.4.7 FCR1 FRIIE 位定义；顺序与
 * probe_r82_uart_frii_idle.py 一致。 */
typedef struct FriiVec {
    const char *tag;
    unsigned op;        /* 0=enabled, 1=match, 2=idle_rdrf, 3=rdrf,
                         * 4=cnt_on_rdr, 5=cnt_on_disable, 6=rx_irq */
    uint8_t fcr1;
    uint8_t fcr0;
    int rx_cnt;
    int target;
    int idle_clocks;
    int rie;
    int expect;
} FriiVec;

static const FriiVec frii_selftest_vec[] = {
    /* FRIIE 位门控：FCR1 bit3=0x08 */
    { "frii_dis_fcr1_04",    0, 0x04u, 0x0fu, 2, 8, 12, 0, 0 },
    { "frii_en_fcr1_0c",     0, 0x0cu, 0x0fu, 2, 8, 12, 0, 1 },
    { "frii_en_fcr1_08",     0, 0x08u, 0x0fu, 2, 8, 12, 0, 1 },
    /* 相等匹配（target>0 且 rx_cnt==target） */
    { "match_eq_4_4",        1, 0x0cu, 0x0fu, 4, 4,  0, 0, 1 },
    { "match_lt_3_4",        1, 0x0cu, 0x0fu, 3, 4,  0, 0, 0 },
    { "match_gt_5_4",        1, 0x0cu, 0x0fu, 5, 4,  0, 0, 0 },
    { "match_target0_no",    1, 0x0cu, 0x0fu, 0, 0,  0, 0, 0 },
    /* 8 时钟空闲边界与 FRIIE/rx_cnt<target 门控 */
    { "idle_7_no",           2, 0x0cu, 0x0fu, 2, 8,  7, 0, 0 },
    { "idle_8_yes",          2, 0x0cu, 0x0fu, 2, 8,  8, 0, 1 },
    { "idle_12_yes",         2, 0x0cu, 0x0fu, 2, 8, 12, 0, 1 },
    { "idle_eq_target_no",   2, 0x0cu, 0x0fu, 8, 8, 12, 0, 0 },
    { "idle_gt_target_no",   2, 0x0cu, 0x0fu, 9, 8, 12, 0, 0 },
    { "idle_frii_dis_no",    2, 0x04u, 0x0fu, 2, 8, 12, 0, 0 },
    { "idle_target0_no",     2, 0x0cu, 0x0fu, 0, 0, 12, 0, 0 },
    /* RDRF 综合：相等匹配或空闲触发 */
    { "rdrf_match_no_idle",  3, 0x0cu, 0x0fu, 4, 4,  0, 0, 1 },
    { "rdrf_idle_no_match",  3, 0x0cu, 0x0fu, 2, 8,  8, 0, 1 },
    { "rdrf_both_no",        3, 0x04u, 0x0fu, 2, 8, 12, 0, 0 },
    /* 计数中读 RDR 清 0 重计（仅 idle_clocks<8 且 FRIIE=1） */
    { "rdr_cnt3_reset",      4, 0x0cu, 0x0fu, 2, 8,  3, 0, 0 },
    { "rdr_cnt7_reset",      4, 0x0cu, 0x0fu, 2, 8,  7, 0, 0 },
    { "rdr_cnt8_keep",       4, 0x0cu, 0x0fu, 2, 8,  8, 0, 8 },
    { "rdr_frii_dis_keep",   4, 0x04u, 0x0fu, 2, 8,  3, 0, 3 },
    /* 接收 FIFO 禁能清 0（FSEL=0 -> FE2=0x02；FCR0=0x0f 两位均使能） */
    { "dis_fsel0_fe2_off",   5, 0x04u, 0x0du, 2, 8,  5, 0, 0 },
    { "dis_fsel0_fe2_on",    5, 0x04u, 0x0fu, 2, 8,  5, 0, 5 },
    { "dis_fsel1_fe1_off",   5, 0x05u, 0x0eu, 2, 8,  5, 0, 0 },
    { "dis_fsel1_fe1_on",    5, 0x05u, 0x0fu, 2, 8,  5, 0, 5 },
    /* 接收中断 RIE 门控 */
    { "irq_rie0_no",         6, 0x0cu, 0x0fu, 2, 8,  8, 0, 0 },
    { "irq_rie1_idle_yes",   6, 0x0cu, 0x0fu, 2, 8,  8, 1, 1 },
    { "irq_rie1_match_yes",  6, 0x0cu, 0x0fu, 4, 4,  0, 1, 1 },
    { "irq_rie1_idle7_no",   6, 0x0cu, 0x0fu, 2, 8,  7, 1, 0 },
};

void d300_uart_frii_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(frii_selftest_vec); i++) {
        const FriiVec *v = &frii_selftest_vec[i];
        int got;

        switch (v->op) {
        case 0:
            got = d300_uart_frii_enabled(v->fcr1) ? 1 : 0;
            break;
        case 1:
            got = d300_uart_frii_match_rdrf(v->rx_cnt, v->target) ? 1 : 0;
            break;
        case 2:
            got = d300_uart_frii_idle_rdrf(v->fcr1, v->rx_cnt, v->target,
                                           v->idle_clocks) ? 1 : 0;
            break;
        case 3:
            got = d300_uart_frii_rdrf(v->fcr1, v->rx_cnt, v->target,
                                      v->idle_clocks) ? 1 : 0;
            break;
        case 4:
            got = d300_uart_frii_cnt_on_rdr(v->fcr1, v->idle_clocks);
            break;
        case 5:
            got = d300_uart_frii_cnt_on_disable(v->fcr0, v->fcr1,
                                                v->idle_clocks);
            break;
        default:
            got = d300_uart_frii_rx_irq(v->fcr1, v->rx_cnt, v->target,
                                        v->idle_clocks, v->rie != 0) ? 1 : 0;
            break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-FRII-TEST: %s fcr1=0x%02x fcr0=0x%02x "
                      "cnt=%d target=%d idle=%d got=%d expect=%d %s\n",
                      v->tag, v->fcr1, v->fcr0, v->rx_cnt, v->target,
                      v->idle_clocks, got, v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
}
