/*
 * d300_tbr.c —— Round 76：FR60 EIT 向量表取址（TBR + 3FC_H - 4 × vct）
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Fujitsu/Infineon
 * FR60 MB91460 Series FR60 User Manual Ch.6 §5–§6「EIT Interrupt Level /
 * EIT Vector Table」、Ch.24 §4.2「Interrupt Vector」、MB91470/480 Hardware
 * Manual Ch.3 §3.7.6「EIT Vector Table」、Appendix B Table B-1。
 *
 * 规格要点（逐条落到纯函数 d300_tbr_vct_addr）：
 *   1. 向量区为 TBR 指向起始的 1KB 区域（0x000..0x3FC 偏移），每项 4 字节；
 *      vctadr = TBR + (3FC_H - 4 × vct)，vct∈[0,255]。
 *   2. 加法结果的低 2 位恒按 00 处理（addr & ~3u）。
 *   3. 复位时 TBR 初值 0x000FFC00，向量区 0x000FFC00..0x000FFFFF；
 *      若改写 TBR，vec #0（复位）/ #1（模式）仍固定取 0x000FFFFC /
 *      0x000FFFF8（默认关子旋钮 D300_TBR_VEC_FIXED=1 才启用，因 D300 B
 *      侧 TBR=0x000EFC00 属于芯片固化向量基址而非软件重定位，正常跑不套用）。
 *
 * D300 固件实测锚定（按 CPU 线性地址 = 文件偏移 + 加载基址换算）：
 *   B 段（基址 0x40000，TBR 0xEFC00）：
 *     vec #00 → 0x000EFFFC = 0x00040000（B 复位入口）
 *     vec #1B → 0x000EFF90 = 0x0012FDB4（CTR5C/IPC ISR）
 *     vec #25 → 0x000EFF68 = 0x00042AD2（显示完成 ISR）
 *     vec #3F → 0x000EFF00 = 0x00040D32（调度器 ISR）
 *   A 段（基址 0x80000，TBR 0xFFC00）：
 *     vec #00 → 0x000FFFFC = 0x000FC000（A 复位入口）
 *     vec #18 → 0x000FFF9C = 0x00080B4A（tick ISR）
 *     vec #1B → 0x000FFF90 = 0x00080BD4（UART3 RX ISR）
 *
 * 默认关：仅 D300_TBR_VEC=1 时注册 fr_set_vec_addr_hook；默认 NULL，
 * fr_eit_ex 沿用既有 `TBR + (255 - vec) * 4`（与 3FC-4*vct 等价），
 * 逐字节零改动。D300_TBR_VEC_LOG=1 输出 FR-TBR 取址/ISR 诊断行；
 * D300_TBR_VEC_SELFTEST=1 经真实取址钩子 + 真实地址空间读重放 14 条
 * 手册/固件/反事实样例，输出 FR-TBR-TEST 后复位恢复。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "cpu.h"

#include "d300_tbr.h"
#include "d300_env.h"

#define VCT_OFS_MAX          0x3FCu     /* 3FC_H - 4 × vct */
#define VCT_ENTRY_SIZE       4u
#define VCT_FIXED_RESET_ADDR 0x000FFFFCu
#define VCT_FIXED_MODE_ADDR  0x000FFFF8u
#define TBR_INITIAL          0x000FFC00u
#define VCT_VECTORS          256u

typedef struct D300Tbr {
    uint32_t fetches;
    uint32_t fixed_hits;
    uint32_t align_hits;
    bool fixed_mode;
    bool log_enabled;
} D300Tbr;

static D300Tbr d300_tbr_state;

/* 纯函数：FR60 一手向量地址公式。fixed_mode=1 时 vec #0/#1 固定取
 * 0x000FFFFC / 0x000FFFF8（手册「If you rewrite TBR…always use fixed
 * address」）；所有情况结果低 2 位恒清零。 */
static uint32_t d300_tbr_vct_addr(uint32_t tbr, unsigned vec, bool fixed_mode)
{
    unsigned v = vec & 0xFFu;
    uint32_t addr;

    if (fixed_mode && v == 0u) {
        return VCT_FIXED_RESET_ADDR;
    }
    if (fixed_mode && v == 1u) {
        return VCT_FIXED_MODE_ADDR;
    }
    addr = tbr + (VCT_OFS_MAX - VCT_ENTRY_SIZE * v);
    return addr & ~3u;
}

static uint32_t d300_tbr_vec_cb(uint32_t tbr, unsigned vec, void *opaque)
{
    D300Tbr *s = opaque ? opaque : &d300_tbr_state;
    uint32_t slot = d300_tbr_vct_addr(tbr, vec, s->fixed_mode);

    s->fetches++;
    if (s->fixed_mode && (vec & 0xFFu) <= 1u) {
        s->fixed_hits++;
    }
    if ((tbr + (VCT_OFS_MAX - VCT_ENTRY_SIZE * (vec & 0xFFu))) != slot) {
        s->align_hits++;
    }
    if (s->log_enabled) {
        MemTxResult tx = MEMTX_OK;
        uint32_t isr = address_space_ldl_be(&address_space_memory, slot,
                                            MEMTXATTRS_UNSPECIFIED, &tx);
        qemu_log_mask(LOG_UNIMP,
                      "FR-TBR: vec=0x%02x tbr=0x%08x slot=0x%08x "
                      "isr=0x%08x tx=%d fixed=%u\n",
                      vec & 0xFFu, tbr, slot, tx == MEMTX_OK ? isr : 0u,
                      (int)tx,
                      (unsigned)(s->fixed_mode && (vec & 0xFFu) <= 1u));
    }
    return slot;
}

/* 设备级自检：期望槽地址与 ISR 独立取自 MB91460 Ch.6 §6 / Ch.24 §4.2
 * 与两段固件向量表静态转储；expect_isr=0 表示仅核验槽地址（跨机 TBR
 * 向量在未映射区，不读 ISR）。顺序与 probe_r76_tbr_vectors.py 一致。 */
typedef struct TbrVec {
    const char *tag;
    uint32_t tbr;
    unsigned vec;
    unsigned fixed;
    uint32_t expect_slot;
    uint32_t expect_isr;    /* 0=只校验槽地址 */
} TbrVec;

static const TbrVec tbr_selftest_vec[] = {
    { "fw_B_reset_vec00",       0x000EFC00u, 0x00u, 0, 0x000EFFFCu, 0x00040000u },
    { "fw_B_mode_vec01",        0x000EFC00u, 0x01u, 0, 0x000EFFF8u, 0x000404F8u },
    { "fw_B_inte_vec09",        0x000EFC00u, 0x09u, 0, 0x000EFFD8u, 0x000404F8u },
    { "fw_B_tick_vec18",        0x000EFC00u, 0x18u, 0, 0x000EFF9Cu, 0x0004046Eu },
    { "fw_B_ctr5c_vec1B",       0x000EFC00u, 0x1Bu, 0, 0x000EFF90u, 0x0012FDB4u },
    { "fw_B_dispdone_vec25",    0x000EFC00u, 0x25u, 0, 0x000EFF68u, 0x00042AD2u },
    { "fw_B_dev700_vec37",      0x000EFC00u, 0x37u, 0, 0x000EFF20u, 0x00172E9Eu },
    { "fw_B_dispatch_vec3F",    0x000EFC00u, 0x3Fu, 0, 0x000EFF00u, 0x00040D32u },
    { "fw_B_last_vecFF",        0x000EFC00u, 0xFFu, 0, 0x000EFC00u, 0x000404F8u },
    { "manual_A_reset_vec00",   TBR_INITIAL, 0x00u, 0, 0x000FFFFCu, 0u },
    { "manual_A_ctr5c_vec1B",   TBR_INITIAL, 0x1Bu, 0, 0x000FFF90u, 0u },
    { "fixed_reset_vec00",      0x000EFC00u, 0x00u, 1, 0x000FFFFCu, 0u },
    { "fixed_mode_vec01",       0x000EFC00u, 0x01u, 1, 0x000FFFF8u, 0u },
    { "low2_clear_tbr_efc02",   0x000EFC02u, 0x18u, 0, 0x000EFF9Cu, 0u },
};

static void d300_tbr_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(tbr_selftest_vec); i++) {
        const TbrVec *v = &tbr_selftest_vec[i];
        uint32_t got;
        uint32_t isr = 0;
        bool ok;

        d300_tbr_state.fixed_mode = v->fixed != 0;
        got = d300_tbr_vec_cb(v->tbr, v->vec, &d300_tbr_state);
        ok = got == v->expect_slot;
        if (v->expect_isr != 0) {
            isr = address_space_ldl_be(&address_space_memory, got,
                                       MEMTXATTRS_UNSPECIFIED, NULL);
            ok = ok && isr == v->expect_isr;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-TBR-TEST: %s vec=0x%02x tbr=0x%08x slot=0x%08x "
                      "expect=0x%08x isr=0x%08x %s\n",
                      v->tag, v->vec, v->tbr, got, v->expect_slot, isr,
                      ok ? "PASS" : "FAIL");
    }
    d300_tbr_state.fixed_mode = d300_env_on("D300_TBR_VEC_FIXED");
    d300_tbr_state.fetches = 0;
    d300_tbr_state.fixed_hits = 0;
    d300_tbr_state.align_hits = 0;
}

void d300_add_tbr(MachineState *machine)
{
    memset(&d300_tbr_state, 0, sizeof(d300_tbr_state));
    d300_tbr_state.fixed_mode = d300_env_on("D300_TBR_VEC_FIXED");
    d300_tbr_state.log_enabled = d300_env_on("D300_TBR_VEC_LOG");

    fr_set_vec_addr_hook(d300_tbr_vec_cb, &d300_tbr_state);
    qemu_log_mask(LOG_UNIMP,
                  "FR-TBR: EIT 向量表取址 3FC_H-4*vct（默认关 D300_TBR_VEC=1，"
                  "fixed=%u）已注册\n", (unsigned)d300_tbr_state.fixed_mode);

    if (d300_env_on("D300_TBR_VEC_SELFTEST")) {
        d300_tbr_selftest();
    }
}
