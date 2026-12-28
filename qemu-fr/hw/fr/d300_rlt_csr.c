/*
 * d300_rlt_csr.c —— Round 88：FR80 MB91610 16-bit Reload Timer TMCSR 位定义与
 * CSL 时钟分频纯函数模型（默认关，逐字节零回归）。
 *
 * 一手依据：Cypress/Infineon MB91610 Series FR80 Hardware Manual
 * （Spec. # 002-04478 Rev.*A）Ch.20「16-bit Reload Timer」：
 *   - §20.1 Overview：内部计数时钟为 PCLK 除以 2/4/8/16/32/64 六种之一；
 *     下计数器从 TMRLR 装入值倒数到下溢。one-shot（RELD=0）停在下溢，
 *     reload（RELD=1）重装重复；下溢时可产生中断请求。
 *   - §20.4.1 TMCSR0..2 Figure 20-2：bit0 TRG / bit1 CNTE / bit2 UF /
 *     bit3 INTE / bit4 RELD / bit5 OUTL / bit8 GATE / bit11..9 CSL2..0；
 *     bit15,14 保留写 0 读 0，bit7,6 未定义。
 *   - §20.6 Operation in Interval Timer Mode：CSL2..0=000..101 为 interval
 *     timer 模式，分频 = PCLK/2^(CSL+1)（CSL=0→2 .. CSL=5→64）；
 *     110/111 为事件计数器/级联模式（外部时钟，无内部 PCLK 分频）。
 *   - §20.6 写 CSL 应在 CNTE=0 停止计数器时更改；bit2 UF 写 0 清除下溢标志。
 *
 * 固件实测对齐（data/A3000111.bin，0x0AD684..0x0AD6E4 RMW 序列）：
 *   TMCSR 末值 0x0B = INTE(0x08)|CNTE(0x02)|TRG(0x01)，CSL2..0=000（interval,
 *   PCLK/2），RELD=0（one-shot）；武装后 TRG 自清 → 0x0A。与既有 RLT50 替身
 *   （d300_a_rlt50，一次性到期、TRG 自清、CNTE 门控、INTE 使能中断）口径一致。
 *
 * 本文件只提供纯函数与自检，不接管 RLT50 定时器、不伪造中断、不改客户机内存。
 * 默认关（D300_A_RLT_CSR 未开）时 nikon_d300.c 逐字节沿用原路径。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_rlt_csr.h"

int d300_rlt_csl_mode(uint16_t cs)
{
    return (int)((cs & D300_RLT_CSR_CSL_MASK) >> D300_RLT_CSR_CSL_SHIFT);
}

bool d300_rlt_csl_is_interval(int mode)
{
    return mode >= 0 && mode <= 5;
}

uint32_t d300_rlt_csl_div(uint16_t cs)
{
    int mode = d300_rlt_csl_mode(cs);

    if (!d300_rlt_csl_is_interval(mode)) {
        return 0;               /* 110/111：外部时钟/级联，无内部 PCLK 分频 */
    }
    return 2U << mode;          /* 2,4,8,16,32,64 */
}

uint64_t d300_rlt_tick_ns(uint64_t pclk_hz, uint16_t cs, uint16_t tmrlr)
{
    uint32_t div = d300_rlt_csl_div(cs);

    if (div == 0 || pclk_hz == 0) {
        return 0;
    }
    /* (TMRLR+1) 个计数时钟周期，每周期 = div / pclk_hz 秒 */
    return (uint64_t)(((uint64_t)tmrlr + 1ULL) * div * 1000000000ULL / pclk_hz);
}

bool d300_rlt_trg(uint16_t cs)  { return (cs & D300_RLT_CSR_TRG) != 0; }
bool d300_rlt_cnte(uint16_t cs) { return (cs & D300_RLT_CSR_CNTE) != 0; }
bool d300_rlt_uf(uint16_t cs)   { return (cs & D300_RLT_CSR_UF) != 0; }
bool d300_rlt_inte(uint16_t cs) { return (cs & D300_RLT_CSR_INTE) != 0; }
bool d300_rlt_reld(uint16_t cs) { return (cs & D300_RLT_CSR_RELD) != 0; }
bool d300_rlt_outl(uint16_t cs) { return (cs & D300_RLT_CSR_OUTL) != 0; }
bool d300_rlt_gate(uint16_t cs) { return (cs & D300_RLT_CSR_GATE) != 0; }

int d300_rlt_tmo_level(uint16_t cs, bool counting, bool toggled)
{
    bool base = d300_rlt_outl(cs);
    if (d300_rlt_reld(cs)) {
        return (base != toggled) ? 1 : 0;
    }
    return (base != counting) ? 1 : 0;
}

bool d300_rlt_count_allowed(uint16_t cs, bool gate_pin_high)
{
    if (!d300_rlt_cnte(cs)) {
        return false;
    }
    if (!d300_rlt_gate(cs)) {
        return true;
    }
    return gate_pin_high;
}

uint16_t d300_rlt_uf_write(uint16_t old_cs, uint16_t wr_cs)
{
    /* 除 UF 外各位按写入值更新；UF 为 W0C：写 0 清、写 1 保持原值。 */
    uint16_t out = (uint16_t)(wr_cs & ~D300_RLT_CSR_UF);

    if (wr_cs & D300_RLT_CSR_UF) {
        out |= (uint16_t)(old_cs & D300_RLT_CSR_UF);
    }
    return out;
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Ch.20 手册与固件实测序列。 */
int d300_rlt_csr_selfcheck(void)
{
    static const uint16_t csl_words[8] = {
        0x0000, 0x0200, 0x0400, 0x0600, 0x0800, 0x0A00, 0x0C00, 0x0E00
    };
    static const uint32_t csl_div_exp[8] = { 2, 4, 8, 16, 32, 64, 0, 0 };
    int fails = 0;
    int i;

    for (i = 0; i < 8; i++) {
        int mode = d300_rlt_csl_mode(csl_words[i]);
        uint32_t div = d300_rlt_csl_div(csl_words[i]);

        if (mode != i || div != csl_div_exp[i] ||
            d300_rlt_csl_is_interval(mode) != (i <= 5)) {
            fails++;
            qemu_log_mask(LOG_UNIMP, "FR-RLT-CSR-TEST CSL=%d mode=%d div=%u FAIL\n",
                        i, mode, div);
        }
    }
    /* 固件实测 TMCSR=0x0B：INTE|CNTE|TRG，CSL=0（PCLK/2），RELD=0（one-shot） */
    if (!d300_rlt_trg(0x0B) || !d300_rlt_cnte(0x0B) || !d300_rlt_inte(0x0B) ||
        d300_rlt_uf(0x0B) || d300_rlt_reld(0x0B) ||
        d300_rlt_csl_div(0x0B) != 2 || d300_rlt_csl_mode(0x0B) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-CSR-TEST fw TMCSR=0x0B FAIL\n");
    }
    /* TRG 自清后 0x0A：TRG=0 / CNTE=1 / INTE=1 */
    if (d300_rlt_trg(0x0A) || !d300_rlt_cnte(0x0A) || !d300_rlt_inte(0x0A)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-CSR-TEST fw TMCSR=0x0A FAIL\n");
    }
    /* UF W0C：写 0 清（0x0C→wr 0x08 得 0x08）、写 1 保持（0x0C→wr 0x0E 得 0x0E） */
    if (d300_rlt_uf_write(0x0C, 0x08) != 0x08 ||
        d300_rlt_uf_write(0x0C, 0x0E) != 0x0E ||
        d300_rlt_uf_write(0x08, 0x0E) != 0x0A) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-CSR-TEST UF W0C FAIL\n");
    }
    /* 周期反事实：PCLK/2 与 PCLK/64 相差 32 倍（非恒真） */
    {
        uint64_t n2 = d300_rlt_tick_ns(16000000ULL, 0x0000, 0x1869);
        uint64_t n64 = d300_rlt_tick_ns(16000000ULL, 0x0A00, 0x1869);
        if (n2 == 0 || n64 != n2 * 32ULL ||
            d300_rlt_tick_ns(16000000ULL, 0x0C00, 0x1869) != 0 ||
            d300_rlt_tick_ns(0, 0x0000, 0x1869) != 0) {
            fails++;
            qemu_log_mask(LOG_UNIMP, "FR-RLT-CSR-TEST tick_ns ratio FAIL (%llu/%llu)\n",
                        (unsigned long long)n2, (unsigned long long)n64);
        }
    }
    /* Round 94：OUTL(bit5)/GATE(bit8)/TMO 输出电平与门控语义自检 */
    if (d300_rlt_outl(0x0000) || !d300_rlt_outl(0x0020) ||
        d300_rlt_gate(0x0000) || !d300_rlt_gate(0x0100) ||
        d300_rlt_tmo_level(0x0000, false, false) != 0 ||
        d300_rlt_tmo_level(0x0000, true, false) != 1 ||
        d300_rlt_tmo_level(0x0020, false, false) != 1 ||
        d300_rlt_tmo_level(0x0020, true, false) != 0 ||
        d300_rlt_tmo_level(0x0010, false, true) != 1 ||
        d300_rlt_tmo_level(0x0030, false, true) != 0 ||
        d300_rlt_count_allowed(0x0000, true) ||
        !d300_rlt_count_allowed(0x0002, false) ||
        d300_rlt_count_allowed(0x0102, false) ||
        !d300_rlt_count_allowed(0x0102, true)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-CSR-TEST OUTL/GATE FAIL\n");
    }
    qemu_log_mask(LOG_UNIMP, "FR-RLT-CSR-TEST %s (fails=%d)\n",
                fails == 0 ? "PASS" : "FAIL", fails);
    return fails;
}
