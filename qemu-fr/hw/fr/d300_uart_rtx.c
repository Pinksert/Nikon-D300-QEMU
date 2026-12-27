/*
 * d300_uart_rtx.c —— Round 83：FR80 MB91610 UART FCR0:FSET/FLD/FLST
 * 与 FCR1:FLSTE/FDRQ/FTIE/FSEL 发送 FIFO 指针保存/重载/重传丢失纯函数模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.7 Table 24-9（FCR1）、§24.4.8 Table 24-23 / §24.21.10
 * Table 24-46（FCR0），闭环 Round 80/82 §4 留空的「FSET/FLD/FLST 重传语义、
 * FCR1:FTIE/FDRQ/FLSTE 未建模」边界。
 *
 * 默认关 D300_A_UART_RTX=1 才在 nikon_d300.c 的 UART1 FCR/TDR 写路径
 * 输出 RTX-STATE 诊断并推进指针快照；默认路径逐字节零改动、无新定时器、
 * 无伪造 IRQ。D300_A_UART_RTX_SELFTEST=1 经真实纯函数重放手册样例，
 * 输出 FR-UART-RTX-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_rtx.h"

/* 纯函数：FCR1:FSEL 选发送 FIFO（Table 24-9：0→FIFO1，1→FIFO2，
 * 与接收 FIFO 编号相反）。 */
int d300_uart_rtx_tx_fifo(uint8_t fcr1)
{
    return (fcr1 & D300_UART_FCR1_FSEL) ? 1 : 0;
}

/* 纯函数：当前发送 FIFO 对应的 FE 使能掩码（FSEL=0→FE1，1→FE2）。 */
uint8_t d300_uart_rtx_tx_fe_mask(uint8_t fcr1)
{
    return d300_uart_rtx_tx_fifo(fcr1)
        ? D300_UART_FCR0_FE2 : D300_UART_FCR0_FE1;
}

/* 纯函数：当前发送 FIFO 是否已使能（Table 24-46 FE1/FE2）。 */
bool d300_uart_rtx_tx_fe_on(uint8_t fcr0, uint8_t fcr1)
{
    return (fcr0 & d300_uart_rtx_tx_fe_mask(fcr1)) != 0;
}

/* 纯函数：FCR1:FLSTE(bit4) 重传数据丢失检测使能。 */
bool d300_uart_rtx_flste_enabled(uint8_t fcr1)
{
    return (fcr1 & D300_UART_FCR1_FLSTE) != 0;
}

/* 纯函数：FCR1:FDRQ(bit2) 发送 FIFO 数据请求位。 */
bool d300_uart_rtx_fdrq(uint8_t fcr1)
{
    return (fcr1 & D300_UART_FCR1_FDRQ) != 0;
}

/* 纯函数：发送 FIFO 中断条件 = FTIE(bit1) && FDRQ(bit2)（Table 24-9）。 */
bool d300_uart_rtx_tx_irq(uint8_t fcr1)
{
    return (fcr1 & (D300_UART_FCR1_FTIE | D300_UART_FCR1_FDRQ))
        == (D300_UART_FCR1_FTIE | D300_UART_FCR1_FDRQ);
}

/* 纯函数：FSET(bit4)=1 保存当前发送 FIFO 读指针；写 0 无效果（Table 24-46）。 */
int d300_uart_rtx_fset_save(uint8_t fcr0, int saved_rp, int rp)
{
    return (fcr0 & D300_UART_FCR0_FSET) ? rp : saved_rp;
}

/* 纯函数：FLSTE=1 且已 FSET 保存读指针、写指针命中保存点时写 FIFO
 * → FLST=1（重传数据丢失，Table 24-46 FLST setting condition）。 */
bool d300_uart_rtx_flst_on_tdr(uint8_t fcr1, bool saved_valid,
                               int wp, int saved_rp)
{
    return d300_uart_rtx_flste_enabled(fcr1)
        && saved_valid && wp == saved_rp;
}

/* 纯函数：写 1 到 FCR0:FLST(bit6) 复位该标志（Table 24-46 FLST reset）。 */
bool d300_uart_rtx_flst_clr(uint8_t fcr0, bool flst)
{
    return (fcr0 & D300_UART_FCR0_FLST) ? false : flst;
}

/* 纯函数：FCLx=1 复位对应发送 FIFO 时清 FLST；另一 FIFO 的 FCLx 不清。
 * FSEL=0→TX FIFO1→FCL1(bit2)；FSEL=1→TX FIFO2→FCL2(bit3)。 */
bool d300_uart_rtx_flst_clr_on_fcl(uint8_t fcr0, uint8_t fcr1, bool flst)
{
    uint8_t clr_mask = d300_uart_rtx_tx_fifo(fcr1)
        ? D300_UART_FCR0_FCL2 : D300_UART_FCR0_FCL1;
    return (fcr0 & clr_mask) ? false : flst;
}

/* 纯函数：FLD(bit5)=1 且 FLST=0、发送 FIFO 禁能（未发送中）、已有 FSET
 * 保存点时重载读指针 = saved_rp；否则保持原 rp（Table 24-46 FLD）。 */
int d300_uart_rtx_fld_reload(uint8_t fcr0, bool flst, bool tx_fe_on,
                             bool saved_valid, int saved_rp, int rp)
{
    return ((fcr0 & D300_UART_FCR0_FLD) && !flst && !tx_fe_on && saved_valid)
        ? saved_rp : rp;
}

/* 设备级自检：期望值逐条取自 FR80 MB91610 Table 24-9 / 24-23 / 24-46；
 * 顺序与 probe_r83_uart_rtx.py 一致。 */
typedef struct RtxVec {
    const char *tag;
    unsigned op;        /* 0=tx_fifo,1=tx_fe_mask,2=tx_fe_on,
                         * 3=flste,4=fdrq,5=tx_irq,6=fset_save,
                         * 7=flst_on_tdr,8=flst_clr,9=flst_clr_on_fcl,
                         * 10=fld_reload */
    uint8_t fcr1;
    uint8_t fcr0;
    int saved_valid;
    int rp;
    int wp;
    int saved_rp;
    int flst;
    int expect;
} RtxVec;

static const RtxVec rtx_selftest_vec[] = {
    /* FSEL 选发送 FIFO（与 RX 相反） */
    { "txfifo_fsel0_fifo1",   0, 0x04u, 0x0fu, 0, 5, 3, 2, 0, 0 },
    { "txfifo_fsel1_fifo2",   0, 0x05u, 0x0fu, 0, 5, 3, 2, 0, 1 },
    { "txfifo_fcr1_0c",       0, 0x0cu, 0x0fu, 0, 5, 3, 2, 0, 0 },
    { "txfifo_fcr1_0d",       0, 0x0du, 0x0fu, 0, 5, 3, 2, 0, 1 },
    /* TX FIFO 对应 FE 掩码 */
    { "txfemask_fsel0_fe1",   1, 0x04u, 0x0fu, 0, 5, 3, 2, 0, 0x01 },
    { "txfemask_fsel1_fe2",   1, 0x05u, 0x0fu, 0, 5, 3, 2, 0, 0x02 },
    /* TX FIFO 使能门控（非恒真） */
    { "txfeon_fsel0_fe1_on",  2, 0x04u, 0x01u, 0, 5, 3, 2, 0, 1 },
    { "txfeon_fsel0_fe2_no",  2, 0x04u, 0x02u, 0, 5, 3, 2, 0, 0 },
    { "txfeon_fsel1_fe1_no",  2, 0x05u, 0x01u, 0, 5, 3, 2, 0, 0 },
    { "txfeon_fsel1_fe2_on",  2, 0x05u, 0x02u, 0, 5, 3, 2, 0, 1 },
    /* FLSTE bit4 */
    { "flste_fcr1_04_no",     3, 0x04u, 0x0fu, 0, 5, 3, 2, 0, 0 },
    { "flste_fcr1_14_yes",    3, 0x14u, 0x0fu, 0, 5, 3, 2, 0, 1 },
    { "flste_fcr1_10_yes",    3, 0x10u, 0x0fu, 0, 5, 3, 2, 0, 1 },
    /* FDRQ bit2 */
    { "fdrq_fcr1_00_no",      4, 0x00u, 0x0fu, 0, 5, 3, 2, 0, 0 },
    { "fdrq_fcr1_04_yes",     4, 0x04u, 0x0fu, 0, 5, 3, 2, 0, 1 },
    { "fdrq_fcr1_0c_yes",     4, 0x0cu, 0x0fu, 0, 5, 3, 2, 0, 1 },
    /* 发送 FIFO 中断 FTIE && FDRQ */
    { "txirq_ftie0_fdrq1",    5, 0x04u, 0x0fu, 0, 5, 3, 2, 0, 0 },
    { "txirq_ftie1_fdrq1",    5, 0x06u, 0x0fu, 0, 5, 3, 2, 0, 1 },
    { "txirq_ftie1_fdrq0",    5, 0x02u, 0x0fu, 0, 5, 3, 2, 0, 0 },
    /* FSET 保存读指针（写 0 无效果） */
    { "fset_wr1_save5",       6, 0x04u, 0x10u, 1, 5, 3, 2, 0, 5 },
    { "fset_wr0_keep2",       6, 0x04u, 0x00u, 1, 5, 3, 2, 0, 2 },
    { "fset_flst_wr1_save7",  6, 0x04u, 0x50u, 1, 7, 3, 2, 1, 7 },
    /* FLST 置位条件（FLSTE=1 && saved_valid && wp==saved_rp） */
    { "flst_hit_wp3_saved3",  7, 0x14u, 0x0fu, 1, 5, 3, 3, 0, 1 },
    { "flst_miss_wp4_saved3", 7, 0x14u, 0x0fu, 1, 5, 4, 3, 0, 0 },
    { "flst_flste0_no",       7, 0x04u, 0x0fu, 1, 5, 3, 3, 0, 0 },
    { "flst_nosaved_no",      7, 0x14u, 0x0fu, 0, 5, 3, 3, 0, 0 },
    /* FLST 复位：写 1 到 FCR0:FLST(bit6) */
    { "flstclr_wr1_clear",    8, 0x04u, 0x40u, 0, 5, 3, 2, 1, 0 },
    { "flstclr_wr1_already0", 8, 0x04u, 0x40u, 0, 5, 3, 2, 0, 0 },
    { "flstclr_wr0_keep",     8, 0x04u, 0x00u, 0, 5, 3, 2, 1, 1 },
    /* FLST 复位：按 FSEL 仅对应 TX FIFO 的 FCLx 清 */
    { "flstfcl_fsel0_cl1",    9, 0x04u, 0x04u, 0, 5, 3, 2, 1, 0 },
    { "flstfcl_fsel0_cl2_no", 9, 0x04u, 0x08u, 0, 5, 3, 2, 1, 1 },
    { "flstfcl_fsel1_cl2",    9, 0x05u, 0x08u, 0, 5, 3, 2, 1, 0 },
    { "flstfcl_fsel1_cl1_no", 9, 0x05u, 0x04u, 0, 5, 3, 2, 1, 1 },
    /* FLD 重载读指针（须 FLD=1 && !FLST && !tx_fe_on && saved_valid） */
    { "fld_ok_reload2",      10, 0x04u, 0x20u, 1, 5, 3, 2, 0, 2 },
    { "fld_flst1_no",        10, 0x04u, 0x20u, 1, 5, 3, 2, 1, 5 },
    { "fld_fe_on_no",        10, 0x04u, 0x21u, 1, 5, 3, 2, 0, 5 },
    { "fld_wr0_no",          10, 0x04u, 0x00u, 1, 5, 3, 2, 0, 5 },
    { "fld_nosaved_no",      10, 0x04u, 0x20u, 0, 5, 3, 2, 0, 5 },
};

void d300_uart_rtx_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(rtx_selftest_vec); i++) {
        const RtxVec *v = &rtx_selftest_vec[i];
        int got;

        switch (v->op) {
        case 0:
            got = d300_uart_rtx_tx_fifo(v->fcr1);
            break;
        case 1:
            got = d300_uart_rtx_tx_fe_mask(v->fcr1);
            break;
        case 2:
            got = d300_uart_rtx_tx_fe_on(v->fcr0, v->fcr1) ? 1 : 0;
            break;
        case 3:
            got = d300_uart_rtx_flste_enabled(v->fcr1) ? 1 : 0;
            break;
        case 4:
            got = d300_uart_rtx_fdrq(v->fcr1) ? 1 : 0;
            break;
        case 5:
            got = d300_uart_rtx_tx_irq(v->fcr1) ? 1 : 0;
            break;
        case 6:
            got = d300_uart_rtx_fset_save(v->fcr0, v->saved_rp, v->rp);
            break;
        case 7:
            got = d300_uart_rtx_flst_on_tdr(v->fcr1, v->saved_valid != 0,
                                            v->wp, v->saved_rp) ? 1 : 0;
            break;
        case 8:
            got = d300_uart_rtx_flst_clr(v->fcr0, v->flst != 0) ? 1 : 0;
            break;
        case 9:
            got = d300_uart_rtx_flst_clr_on_fcl(v->fcr0, v->fcr1,
                                                v->flst != 0) ? 1 : 0;
            break;
        default:
            got = d300_uart_rtx_fld_reload(v->fcr0, v->flst != 0,
                                           d300_uart_rtx_tx_fe_on(v->fcr0,
                                                                  v->fcr1),
                                           v->saved_valid != 0,
                                           v->saved_rp, v->rp);
            break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-RTX-TEST: %s fcr1=0x%02x fcr0=0x%02x "
                      "sv=%d rp=%d wp=%d srp=%d flst=%d got=%d expect=%d %s\n",
                      v->tag, v->fcr1, v->fcr0, v->saved_valid, v->rp,
                      v->wp, v->saved_rp, v->flst, got, v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
}
