/*
 * d300_rlt_uf.c —— Round 100：FR80 MB91610 16-bit Reload Timer 下溢 UF 标志、
 * W0C 清除、RELD 重装与 CSL 分频到期周期联动纯函数模型（默认关）。
 *
 * 一手依据：Cypress/Infineon MB91610 Series FR80 Hardware Manual
 * （Spec. # 002-04478 Rev.*A）Ch.20「16-bit Reload Timer」§20.1 / §20.4.1 /
 * §20.6，及 Round 88 d300_rlt_csr.c/.h 的 TMCSR 位定义与 CSL 分频表。
 *
 * 本文件只提供纯函数与自检，不接管 RLT50 定时器、不伪造中断、不改客户机内存。
 * 默认关（D300_A_RLT_UF 未开）时 nikon_d300.c 逐字节沿用原 RLT50 替身路径。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_rlt_csr.h"
#include "d300_rlt_uf.h"

uint16_t d300_rlt_uf_on_underflow(uint16_t cs)
{
    /* 下溢置 UF(bit2)、清 TRG(bit0)；one-shot（RELD=0）清 CNTE(bit1)，
     * reload（RELD=1）保持 CNTE 以重装继续计数。 */
    uint16_t out = (uint16_t)((cs | D300_RLT_CSR_UF) & ~D300_RLT_CSR_TRG);

    if (!d300_rlt_reld(cs)) {
        out &= (uint16_t)~D300_RLT_CSR_CNTE;
    }
    return out;
}

bool d300_rlt_uf_irq_pending(uint16_t cs)
{
    return d300_rlt_inte(cs) && d300_rlt_uf(cs);
}

uint16_t d300_rlt_uf_write_tmcsr(uint16_t old_cs, uint16_t wr_cs)
{
    return d300_rlt_uf_write(old_cs, wr_cs);
}

bool d300_rlt_uf_reload_continue(uint16_t cs)
{
    return d300_rlt_reld(cs) && d300_rlt_cnte(cs);
}

int64_t d300_rlt_uf_arm_ns(uint64_t pclk_hz, uint16_t cs, uint16_t tmrlr,
                           int64_t forced_ns)
{
    uint64_t tick;

    if (forced_ns > 0) {
        return forced_ns;
    }
    tick = d300_rlt_tick_ns(pclk_hz, cs, tmrlr);
    if (tick > 0) {
        return (int64_t)tick;
    }
    /* 外部/级联模式（CSL=6/7，无内部 PCLK 分频）或 Φ=0：
     * 回退到既有 1µs/拍替身口径，保持默认路径之外的一致性。 */
    return ((int64_t)tmrlr + 1LL) * 1000LL;
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Ch.20 手册与固件实测序列。 */
int d300_rlt_uf_selfcheck(void)
{
    int fails = 0;

    /* one-shot 下溢：INTE|CNTE(0x0A) → UF|INTE(0x0C)，CNTE 清、UF 置 */
    if (d300_rlt_uf_on_underflow(0x0A) != 0x0C ||
        d300_rlt_uf_on_underflow(0x0B) != 0x0C ||
        d300_rlt_uf_on_underflow(0x02) != 0x04) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-UF-TEST one-shot underflow FAIL\n");
    }
    /* reload 下溢：RELD|INTE|CNTE(0x1A) → +UF(0x1E)，CNTE 保持；RELD|CNTE(0x12)→0x16 */
    if (d300_rlt_uf_on_underflow(0x1A) != 0x1E ||
        d300_rlt_uf_on_underflow(0x12) != 0x16 ||
        !d300_rlt_uf_reload_continue(0x1E) ||
        d300_rlt_uf_reload_continue(0x0C)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-UF-TEST reload underflow FAIL\n");
    }
    /* 中断请求 = INTE && UF */
    if (!d300_rlt_uf_irq_pending(0x0C) || d300_rlt_uf_irq_pending(0x04) ||
        d300_rlt_uf_irq_pending(0x0A) || !d300_rlt_uf_irq_pending(0x1E)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-UF-TEST irq_pending FAIL\n");
    }
    /* UF W0C：写 0 清、写 1 保持、软件写 1 不能置位 */
    if (d300_rlt_uf_write_tmcsr(0x0C, 0x08) != 0x08 ||
        d300_rlt_uf_write_tmcsr(0x0E, 0x0E) != 0x0E ||
        d300_rlt_uf_write_tmcsr(0x0C, 0x0C) != 0x0C ||
        d300_rlt_uf_write_tmcsr(0x0A, 0x0E) != 0x0A) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-RLT-UF-TEST UF W0C FAIL\n");
    }
    /* 到期周期：16MHz、TMRLR=0x1869(6249)，CSL=0→PCLK/2→6250*125=781250ns；
     * CSL=5→PCLK/64→25000000ns（32 倍，非恒真）；forced_ns 优先；外部模式回退。 */
    {
        int64_t n2 = d300_rlt_uf_arm_ns(16000000ULL, 0x0000, 0x1869, 0);
        int64_t n64 = d300_rlt_uf_arm_ns(16000000ULL, 0x0A00, 0x1869, 0);
        int64_t nforced = d300_rlt_uf_arm_ns(16000000ULL, 0x0000, 0x1869, 123456);
        int64_t next = d300_rlt_uf_arm_ns(16000000ULL, 0x0C00, 0x1869, 0);
        if (n2 != 781250LL || n64 != 25000000LL || n64 != n2 * 32LL ||
            nforced != 123456LL || next != 6250000LL) {
            fails++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-RLT-UF-TEST arm_ns FAIL (%lld/%lld/%lld/%lld)\n",
                          (long long)n2, (long long)n64,
                          (long long)nforced, (long long)next);
        }
    }
    qemu_log_mask(LOG_UNIMP, "FR-RLT-UF-TEST %s (fails=%d)\n",
                  fails == 0 ? "PASS" : "FAIL", fails);
    return fails;
}
