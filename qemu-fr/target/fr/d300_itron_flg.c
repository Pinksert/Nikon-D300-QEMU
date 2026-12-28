/*
 * D300 RealOS 事件标志语义核对（默认关纯函数层）
 *
 * 一手规格：
 *   - TOPPERS/ASP (µITRON 4.0) asp/extension/dcre/include/kernel.h:
 *       TWF_ORW=0x01, TWF_ANDW=0x02, TA_CLR=0x04
 *     asp/extension/dcre/kernel/eventflag.c:
 *       set_flg: flgptn |= setptn，然后按等待队列逐项 check_flg_cond；
 *       clr_flg: flgptn &= clrptn（clrptn 为 1 的位保留）；
 *       check_flg_cond: ORW -> (flgptn & waiptn) != 0，
 *                       ANDW -> (flgptn & waiptn) == waiptn；
 *       满足时保存 flgptn，若 TA_CLR 则 flgptn = 0 并跳出等待队列扫描。
 *   - D300 Fujitsu RealOS (µITRON 3.0 系，emu/frbox/itron.py 固化口径):
 *       TWF_ANDW=0x00, TWF_ORW=0x02, TWF_CLR=0x01
 *       wai_flg(..., mode=2) 为 OR 等待；mode&0x01 释放时清 waiptn 位。
 *
 * 边界：本层仅做纯函数规格核对与诊断输出，不接管固件内核的等待队列/中断仲裁，
 * 不修改客户机内存，不伪造上游事件；由 D300_ITRON_FLG=1 显式开启，默认全关。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "d300_itron_flg.h"

/* set_flg: p_flgcb->flgptn |= setptn */
uint32_t d300_itron_flg_set(uint32_t flg, uint32_t setptn)
{
    return flg | setptn;
}

/* clr_flg: p_flgcb->flgptn &= clrptn（保留 clrptn 中为 1 的位） */
uint32_t d300_itron_flg_clr(uint32_t flg, uint32_t clrptn)
{
    return flg & clrptn;
}

/* Fujitsu RealOS: mode&0x02 = OR 等待，否则 AND 等待；waiptn==0 恒不满足 */
bool d300_itron_flg_cond_realos(uint32_t flg, uint32_t waiptn, uint32_t mode)
{
    if (waiptn == 0) {
        return false;
    }
    return (mode & D300_ITRON_FLG_REALOS_ORW) != 0
        ? (flg & waiptn) != 0
        : (flg & waiptn) == waiptn;
}

/* TOPPERS/ASP: mode&0x01 = OR 等待，否则 AND 等待；waiptn==0 恒不满足 */
bool d300_itron_flg_cond_toppers(uint32_t flg, uint32_t waiptn, uint32_t mode)
{
    if (waiptn == 0) {
        return false;
    }
    return (mode & D300_ITRON_FLG_TOPPERS_ORW) != 0
        ? (flg & waiptn) != 0
        : (flg & waiptn) == waiptn;
}

/* TOPPERS/ASP set_flg 单等待者释放：先 OR，满足条件即按 TA_CLR 整体清零 */
uint32_t d300_itron_flg_release_toppers(uint32_t flg, uint32_t setptn,
                                        uint32_t waiptn, uint32_t mode,
                                        bool ta_clr, bool *released)
{
    uint32_t next = d300_itron_flg_set(flg, setptn);

    *released = d300_itron_flg_cond_toppers(next, waiptn, mode);
    if (*released && ta_clr) {
        return 0;
    }
    return next;
}

/* Fujitsu RealOS 释放：先 OR，满足且 mode&TWF_CLR 时清 waiptn 位 */
uint32_t d300_itron_flg_release_realos(uint32_t flg, uint32_t setptn,
                                       uint32_t waiptn, uint32_t mode,
                                       bool *released)
{
    uint32_t next = d300_itron_flg_set(flg, setptn);

    *released = d300_itron_flg_cond_realos(next, waiptn, mode);
    if (*released && (mode & D300_ITRON_FLG_REALOS_CLR) != 0) {
        return next & ~waiptn;
    }
    return next;
}

/* 两种口径在同一 (flg, waiptn, mode) 下的释放条件是否分歧 */
bool d300_itron_flg_diverges(uint32_t flg, uint32_t waiptn, uint32_t mode)
{
    return d300_itron_flg_cond_realos(flg, waiptn, mode)
        != d300_itron_flg_cond_toppers(flg, waiptn, mode);
}

/* D300 A 侧 Task1 启动链三道 wai_flg 门（Round 65/66/67） */
uint32_t d300_itron_flg_gate_waiptn(int gate_id)
{
    switch (gate_id) {
    case 1: return 0x2000u; /* G1 0x081622 wai_flg(4, 0x2000, 2) */
    case 2: return 0x1000u; /* G2 0x081654 wai_flg(9, 0x1000, 2) */
    case 3: return 0x0100u; /* G3 0x081680 wai_flg(9, 0x0100, 2) */
    default: return 0;
    }
}

uint32_t d300_itron_flg_gate_flgid(int gate_id)
{
    switch (gate_id) {
    case 1: return 4u;
    case 2: return 9u;
    case 3: return 9u;
    default: return 0;
    }
}

typedef struct {
    const char *tag;
    uint32_t flg, setptn, clrptn, waiptn, mode;
    bool ta_clr;
    /* 期望值书写顺序与 probe_r87_itron_flg.py 的 SPEC_VEC 一致 */
    uint32_t exp_set, exp_clr;
    int exp_rc, exp_tc;
    uint32_t exp_rt, exp_rr;
    int exp_div;
} ItronFlgVec;

/* 顺序与 qemu-fr/tools/probe_r87_itron_flg.py 的 SPEC_VEC 一致 */
static const ItronFlgVec itron_flg_selftest_vec[] = {
    {"reset_zero",          0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0x00001000u, 2, false,
                            0x00000000u, 0x00000000u, 0, 0, 0x00000000u, 0x00000000u, 0},
    {"set_only_bits",       0x00000000u, 0x000000F0u, 0x0000000Fu, 0x00000010u, 2, false,
                            0x000000F0u, 0x00000000u, 1, 1, 0x000000F0u, 0x000000F0u, 0},
    {"clr_keeps_100",       0x0000FFFFu, 0x00000000u, 0x00000100u, 0x00000100u, 2, false,
                            0x0000FFFFu, 0x00000100u, 1, 1, 0x0000FFFFu, 0x0000FFFFu, 0},
    {"g1_orw_mode2_hit",    0x00000000u, 0x00002000u, 0xFFFFFFFFu, 0x00002000u, 2, false,
                            0x00002000u, 0x00002000u, 1, 1, 0x00002000u, 0x00002000u, 0},
    {"g1_orw_mode2_miss",   0x00000000u, 0x00001000u, 0xFFFFFFFFu, 0x00002000u, 2, false,
                            0x00001000u, 0x00001000u, 0, 0, 0x00001000u, 0x00001000u, 0},
    {"g2_orw_mode2_hit",    0x00000000u, 0x00001000u, 0xFFFFFFFFu, 0x00001000u, 2, false,
                            0x00001000u, 0x00001000u, 1, 1, 0x00001000u, 0x00001000u, 0},
    {"g3_orw_mode2_hit",    0x00000000u, 0x00000100u, 0xFFFFFFFFu, 0x00000100u, 2, false,
                            0x00000100u, 0x00000100u, 1, 1, 0x00000100u, 0x00000100u, 0},
    {"div_multi_mode2",     0x00000000u, 0x00001000u, 0xFFFFFFFFu, 0x00001100u, 2, false,
                            0x00001000u, 0x00001000u, 1, 0, 0x00001000u, 0x00001000u, 1},
    {"andw_mode0_both",     0x00000000u, 0x00001100u, 0xFFFFFFFFu, 0x00001100u, 0, true,
                            0x00001100u, 0x00001100u, 1, 1, 0x00000000u, 0x00001100u, 0},
    {"div_multi_mode1",     0x00000000u, 0x00001000u, 0xFFFFFFFFu, 0x00001100u, 1, false,
                            0x00001000u, 0x00001000u, 0, 1, 0x00001000u, 0x00001000u, 1},
    {"realos_clr_mode3",    0x00000000u, 0x00001300u, 0xFFFFFFFFu, 0x00001000u, 3, false,
                            0x00001300u, 0x00001300u, 1, 1, 0x00001300u, 0x00000300u, 0},
    {"toppers_ta_clr_full", 0x00000000u, 0x00001300u, 0xFFFFFFFFu, 0x00001000u, 2, true,
                            0x00001300u, 0x00001300u, 1, 1, 0x00000000u, 0x00001300u, 0},
    {"toppers_no_clr_keeps",0x00000800u, 0x00001000u, 0xFFFFFFFFu, 0x00001000u, 2, false,
                            0x00001800u, 0x00001800u, 1, 1, 0x00001800u, 0x00001800u, 0},
    {"gate9_both_bits",     0x00000100u, 0x00001000u, 0xFFFFFFFFu, 0x00001100u, 2, false,
                            0x00001100u, 0x00001100u, 1, 1, 0x00001100u, 0x00001100u, 0},
    {"waiptn_zero_guard",   0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu, 0x00000000u, 2, false,
                            0xFFFFFFFFu, 0xFFFFFFFFu, 0, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, 0},
    {"all_bits_mode0",      0x00000000u, 0xFFFFFFFFu, 0x0000FFFFu, 0x80000000u, 0, false,
                            0xFFFFFFFFu, 0x0000FFFFu, 1, 1, 0xFFFFFFFFu, 0xFFFFFFFFu, 0},
    {"realos_clr_andw_m1",  0x00000000u, 0x00001100u, 0xFFFFFFFFu, 0x00001100u, 1, false,
                            0x00001100u, 0x00001100u, 1, 1, 0x00001100u, 0x00000000u, 0},
    {"div_multi_mode3",     0x00000000u, 0x00001000u, 0xFFFFFFFFu, 0x00001100u, 3, true,
                            0x00001000u, 0x00001000u, 1, 1, 0x00000000u, 0x00000000u, 0},
};

void d300_itron_flg_selftest(void)
{
    bool rt_rel, rr_rel;
    for (size_t i = 0; i < ARRAY_SIZE(itron_flg_selftest_vec); ++i) {
        const ItronFlgVec *v = &itron_flg_selftest_vec[i];
        uint32_t s = d300_itron_flg_set(v->flg, v->setptn);
        uint32_t c = d300_itron_flg_clr(s, v->clrptn);
        int rc = d300_itron_flg_cond_realos(s, v->waiptn, v->mode) ? 1 : 0;
        int tc = d300_itron_flg_cond_toppers(s, v->waiptn, v->mode) ? 1 : 0;
        uint32_t rt = d300_itron_flg_release_toppers(
            v->flg, v->setptn, v->waiptn, v->mode, v->ta_clr, &rt_rel);
        uint32_t rr = d300_itron_flg_release_realos(
            v->flg, v->setptn, v->waiptn, v->mode, &rr_rel);
        int div = d300_itron_flg_diverges(s, v->waiptn, v->mode) ? 1 : 0;
        bool ok = (s == v->exp_set) && (c == v->exp_clr)
            && (rc == v->exp_rc) && (tc == v->exp_tc)
            && (rt == v->exp_rt) && (rr == v->exp_rr)
            && (div == v->exp_div);

        qemu_log_mask(LOG_UNIMP,
                      "FR-ITRON-FLG-TEST: %s s=0x%08x c=0x%08x "
                      "rc=%d tc=%d rt=0x%08x rr=0x%08x d=%d %s\n",
                      v->tag, s, c, rc, tc, rt, rr, div,
                      ok ? "PASS" : "FAIL");
    }
}
