/*
 * d300_extint_selftest.c —— D300 A 段外部中断自检用例（自 d300_extint.c 拆分）
 */
#include "qemu/osdep.h"
#include "d300_extint_internal.h"

static uint8_t r8(D300ExtInt *s, hwaddr off)
{
    return (uint8_t)d300_extint_int_read_export(s, off, 1);
}

static void w8(D300ExtInt *s, hwaddr off, uint8_t v)
{
    d300_extint_int_write_export(s, off, v, 1);
}

static uint8_t regr(D300ExtInt *s, int kind)
{
    D300ExtIntReg *r = &s->regs[kind];
    return (uint8_t)d300_extint_reg_read_export(r, 0, 1);
}

static void regw(D300ExtInt *s, int kind, uint8_t v)
{
    D300ExtIntReg *r = &s->regs[kind];
    d300_extint_reg_write_export(r, 0, v, 1);
}

static void extint_test_line(const char *kind, unsigned got, unsigned expect,
                             unsigned *fails, unsigned *total)
{
    bool ok = got == expect;

    (*total)++;
    if (!ok) {
        (*fails)++;
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-EXTINT-TEST: kind=%s got=0x%02x expect=0x%02x %s\n",
                  kind, got, expect, ok ? "PASS" : "FAIL");
}

void d300_extint_selftest_export(D300ExtInt *s)
{
    CPUArchState *saved_env = s->env;
    unsigned fails = 0;
    unsigned total = 0;
    unsigned got, expect;

    /* Keep selftest entirely device-local: no guest IRQ injection. */
    s->env = NULL;
    d300_extint_reset_regs_export(s);

    /* 1. Reset state: all registers 0. */
    got = (unsigned)((regr(s, D300_EXTINT_REG_PDR6) << 24) |
                     (regr(s, D300_EXTINT_REG_DDR6) << 16) |
                     (regr(s, D300_EXTINT_REG_PFR6) << 8) |
                     r8(s, 0));
    extint_test_line("reset_zero", got, 0x00000000u, &fails, &total);

    /* 2. Output pin reads PDR latch, ignoring external pin level (DDR=1). */
    regw(s, D300_EXTINT_REG_PDR6, 0x02);
    regw(s, D300_EXTINT_REG_DDR6, 0x02);
    s->ext_pins6 = 0x00;
    extint_test_line("pdr_output_latch", regr(s, D300_EXTINT_REG_PDR6),
                     0x02u, &fails, &total);

    /* 3. Input pin reads sampled external level (DDR=0), PDR write does not override. */
    regw(s, D300_EXTINT_REG_DDR6, 0x00);
    regw(s, D300_EXTINT_REG_PFR6, 0x64);
    regw(s, D300_EXTINT_REG_PDR6, 0x00);
    s->ext_pins6 = 0xA5;
    got = regr(s, D300_EXTINT_REG_PDR6);
    expect = 0xA5u;
    extint_test_line("pdr_input_pins", got, expect, &fails, &total);
    extint_test_line("pfr_readback", regr(s, D300_EXTINT_REG_PFR6),
                     0x64u, &fails, &total);

    /* 4. Mixed direction view: DDR6=0x92, latch=0x02, ext=0x08 -> 0x0A (R250 firmware). */
    regw(s, D300_EXTINT_REG_DDR6, 0x92);
    regw(s, D300_EXTINT_REG_PDR6, 0x02);
    s->ext_pins6 = 0x08;
    extint_test_line("pdr_mixed_ddr92", regr(s, D300_EXTINT_REG_PDR6),
                     0x0Au, &fails, &total);
    regw(s, D300_EXTINT_REG_DDR6, 0x90);
    s->ext_pins6 = 0x08;
    extint_test_line("pdr_mixed_ddr90", regr(s, D300_EXTINT_REG_PDR6),
                     0x08u, &fails, &total);

    /* 5. Port B has the same read rule. */
    regw(s, D300_EXTINT_REG_PDRB, 0x08);
    regw(s, D300_EXTINT_REG_DDRB, 0x48);
    regw(s, D300_EXTINT_REG_PFRB, 0x11);
    s->ext_pinsb = 0x03;
    got = regr(s, D300_EXTINT_REG_PDRB);
    expect = 0x0Bu; /* output latch bit3=1 | input pins bit1:0=11 */
    extint_test_line("pdrb_mixed", got, expect, &fails, &total);

    /* 6. EIRR0 W0C: writing 1 cannot set. Program all channels rising-edge first
     * so the post-W0C level re-sample cannot latch from active-low default pins. */
    d300_extint_reset_regs_export(s);
    d300_extint_int_write_export(s, 2, 0xAAAAu, 2); /* all channels rising edge */
    d300_extint_set_int_pins_export(s, 0x00);
    w8(s, 0, 0xFF);
    extint_test_line("eirr_write1_no_set", r8(s, 0), 0x00u, &fails, &total);

    /* 7. INT3 falling edge (firmware 0xAD58E ELVR0=0xC0): 1->0 latches bit3.
     * Program all ELVR0 pairs atomically before driving pins; non-target channels
     * are rising-edge so they stay quiet. */
    d300_extint_int_write_export(s, 2, 0xAAEAu, 2); /* ch3 falling 11, ch0..2 rising 10 */
    d300_extint_set_int_pins_export(s, 0x08);
    extint_test_line("elvr_int3_falling_arm", d300_extint_irq_line_export(s),
                     0x00u, &fails, &total);
    d300_extint_set_int_pins_export(s, 0x00);
    extint_test_line("int3_falling_latch", r8(s, 0), 0x08u, &fails, &total);

    /* 8. ENIR0 gates EIRR0 output request (INT3 enable bit3). */
    w8(s, 1, 0x00);
    extint_test_line("enir_gate_off", d300_extint_irq_line_export(s),
                     0x00u, &fails, &total);
    w8(s, 1, 0x08);
    extint_test_line("enir_gate_on", d300_extint_irq_line_export(s),
                     0x08u, &fails, &total);

    /* 9. W0C clear re-samples pin levels: live low-level ch3 immediately re-latches,
     * while rising-edge ch1 stays cleared; W0C itself cannot set bits. */
    d300_extint_int_write_export(s, 2, 0x0000u, 2); /* all channels low-level */
    got = r8(s, 0);
    /* pin3=0 active low; other pins all 0 active low -> 0xFF expected. */
    extint_test_line("level_low_all", got, 0xFFu, &fails, &total);
    d300_extint_int_write_export(s, 2, 0xAA2Au, 2); /* ch3 low-level, others rising edge */
    w8(s, 0, 0x00);                                 /* clear all; live ch3 re-latches only */
    d300_extint_set_int_pins_export(s, 0x02);       /* rising edge on ch1 latches bit1 */
    w8(s, 0, 0xFD);                                 /* W0C bit1; live level ch3 re-latches */
    extint_test_line("eirr_w0c_selective", r8(s, 0), 0x08u, &fails, &total);

    /* 10. INT2 falling edge (firmware 0x8E780 ELVR0 bits5:4=11). */
    d300_extint_reset_regs_export(s);
    d300_extint_int_write_export(s, 2, 0xAABAu, 2); /* ch2 falling 11, other ch0..3 rising 10 */
    d300_extint_set_int_pins_export(s, 0x04);
    d300_extint_set_int_pins_export(s, 0x00);
    extint_test_line("int2_falling_latch", r8(s, 0), 0x04u, &fails, &total);

    /* 11. Rising edge on INT1 (ELVR0 pair 10b << 2 = 0x08). */
    d300_extint_reset_regs_export(s);
    d300_extint_int_write_export(s, 2, 0xAAAAu, 2); /* all channels rising edge */
    d300_extint_set_int_pins_export(s, 0x02);
    extint_test_line("int1_rising_latch", r8(s, 0), 0x02u, &fails, &total);

    /* 12. ELVR0 16-bit big-endian access at 0x042: 0xE4C0 -> read back 0xE4C0. */
    d300_extint_reset_regs_export(s);
    d300_extint_int_write_export(s, 2, 0xE4C0u, 2);
    got = (unsigned)d300_extint_int_read_export(s, 2, 2);
    extint_test_line("elvr_word_be", got, 0xE4C0u, &fails, &total);

    qemu_log_mask(LOG_UNIMP,
                  "FR-EXTINT-TEST: RESULT %s fails=%u total=%u\n",
                  fails == 0u ? "PASS" : "FAIL", fails, total);
    d300_extint_reset_regs_export(s);
    s->env = saved_env;
}
