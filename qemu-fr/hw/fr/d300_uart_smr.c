/*
 * d300_uart_smr.c —— Round 81：FR80 MB91610 UART SMR 工作模式/时钟/位序解码模型
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2「Serial Mode Register (SMR)」Table 24-6，
 * 闭环 Round 79 §4 留空的「BDS MSB/LSB first 未落到逐位波形引擎」的模式解码边界。
 *
 * 规格要点：
 *   - MD2MD1MD0 = 000/001/010/100 → mode 0 异步普通 / mode 1 异步多机 /
 *     mode 2 时钟同步 / mode 4 I²C；011/101/110/111 禁止。
 *   - 异步模式（0/1）固定 LSB first；仅 mode 2 时钟同步下 BDS=1 选 MSB first。
 *   - SCKE 仅 mode 2 主控输出串行时钟；SOE 独立于模式。
 *
 * 默认关 D300_A_UART_SMR_MODE=1 才在 nikon_d300.c 的 SMR 写路径输出诊断；
 * 默认路径逐字节零改动。D300_A_UART_SMR_MODE_SELFTEST=1 经真实纯函数重放
 * 22 条手册样例，输出 FR-UART-SMR-TEST ... PASS|FAIL。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_smr.h"

/* 纯函数：SMR:MD2MD1MD0 → 模式编号 0..7。 */
int d300_uart_smr_mode(uint8_t smr)
{
    return (int)((smr & D300_UART_SMR_MD_MASK) >> 5);
}

/* 纯函数：仅 mode 0/1/2/4 有效；3/5/6/7 禁止（Table 24-6）。 */
bool d300_uart_smr_mode_valid(int mode)
{
    return mode == 0 || mode == 1 || mode == 2 || mode == 4;
}

/* 纯函数：同步类模式（mode 2 时钟同步 / mode 4 I²C）。 */
bool d300_uart_smr_sync(int mode)
{
    return mode == 2 || mode == 4;
}

/* 纯函数：仅 mode 2 下 BDS=1 选 MSB first；异步 mode 0/1 固定 LSB first。 */
bool d300_uart_smr_msb_first(uint8_t smr)
{
    return d300_uart_smr_mode(smr) == 2 && (smr & D300_UART_SMR_BDS) != 0;
}

/* 纯函数：SCKE 仅 mode 2（时钟同步主控）输出串行时钟。 */
bool d300_uart_smr_clk_out(uint8_t smr)
{
    return d300_uart_smr_mode(smr) == 2 && (smr & D300_UART_SMR_SCKE) != 0;
}

/* 纯函数：SOE 串行输出使能，独立于工作模式。 */
bool d300_uart_smr_out_en(uint8_t smr)
{
    return (smr & D300_UART_SMR_SOE) != 0;
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Table 24-6 与 r11_odd_rx.log
 * 固件自然 SMR=0x4F；顺序与 probe_r81_uart_smr_mode.py 一致。 */
typedef struct SmrVec {
    const char *tag;
    unsigned op;        /* 0=mode, 1=mode_valid, 2=sync, 3=msb_first,
                         * 4=clk_out, 5=out_en */
    uint8_t smr;
    uint8_t expect;
} SmrVec;

static const SmrVec smr_selftest_vec[] = {
    { "mode0_async_normal",  0, 0x00u, 0 },
    { "mode1_multiproc",     0, 0x20u, 1 },
    { "mode2_sync",          0, 0x4Fu, 2 },
    { "mode3_prohibited",    0, 0x60u, 3 },
    { "mode4_i2c",           0, 0x80u, 4 },
    { "mode5_prohibited",    0, 0xA0u, 5 },
    { "mode6_prohibited",    0, 0xC0u, 6 },
    { "mode7_prohibited",    0, 0xE0u, 7 },
    { "valid_mode0",         1, 0x00u, 1 },
    { "valid_mode1",         1, 0x20u, 1 },
    { "valid_mode2",         1, 0x4Fu, 1 },
    { "valid_mode4",         1, 0x80u, 1 },
    { "invalid_mode3",       1, 0x60u, 0 },
    { "invalid_mode5",       1, 0xA0u, 0 },
    { "invalid_mode6",       1, 0xC0u, 0 },
    { "invalid_mode7",       1, 0xE0u, 0 },
    { "sync_mode2",          2, 0x4Fu, 1 },
    { "sync_mode4",          2, 0x80u, 1 },
    { "sync_mode0_no",       2, 0x00u, 0 },
    { "sync_mode1_no",       2, 0x20u, 0 },
    { "msb_mode2_bds1",      3, 0x4Fu, 1 },
    { "lsb_mode2_bds0",      3, 0x4Bu, 0 },
    { "lsb_mode0_bds1_no",   3, 0x0Fu, 0 },
    { "lsb_mode1_bds1_no",   3, 0x2Fu, 0 },
    { "msb_mode4_bds1_no",   3, 0x8Fu, 0 },
    { "clk_mode2_scke1",     4, 0x4Fu, 1 },
    { "clk_mode2_scke0",     4, 0x4Du, 0 },
    { "clk_mode0_scke1_no",  4, 0x0Fu, 0 },
    { "oe_1",                5, 0x4Fu, 1 },
    { "oe_0",                5, 0x4Eu, 0 },
};

void d300_uart_smr_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(smr_selftest_vec); i++) {
        const SmrVec *v = &smr_selftest_vec[i];
        uint8_t got;

        switch (v->op) {
        case 0:  got = (uint8_t)d300_uart_smr_mode(v->smr); break;
        case 1:  got = d300_uart_smr_mode_valid(d300_uart_smr_mode(v->smr)) ? 1u : 0u; break;
        case 2:  got = d300_uart_smr_sync(d300_uart_smr_mode(v->smr)) ? 1u : 0u; break;
        case 3:  got = d300_uart_smr_msb_first(v->smr) ? 1u : 0u; break;
        case 4:  got = d300_uart_smr_clk_out(v->smr) ? 1u : 0u; break;
        default: got = d300_uart_smr_out_en(v->smr) ? 1u : 0u; break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-SMR-TEST: %s smr=0x%02x got=0x%02x "
                      "expect=0x%02x %s\n",
                      v->tag, v->smr, got, v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
}
