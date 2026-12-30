/*
 * d300_dim.c —— Round 74：FR60 Delayed Interrupt Module（DICR/DLYI）
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Fujitsu/Infineon
 * FR60 Hardware Manual Ch.11 §11.1「RealOS-Related Hardware」、MB91460
 * Series FR60 User Manual Ch.27「Delayed Interrupt」、Cypress/Infineon
 * AN205265「FR, MB91460, Delayed Interrupt」§2.2–2.3。
 *
 * 规格要点：
 *   - DICR（FR60 Hardware Manual Ch.11 地址 0x44；MB91460 User Manual
 *     Ch.27 记为 0x38，D300 固件实测 0x44，故锚定 0x44）：bit0 DLYI，
 *     初始 0；读 0=无延迟中断请求、1=已产生请求；写 0=清除请求、1=产生请求。
 *     bit[7:1] 未定义，手册要求写 0、写它们不影响操作（本模型读回 0）。
 *   - 无中断请求使能位；延迟中断固定为中断请求 #63（vec 0x3F），主要用于
 *     RTOS 任务切换，因此优先级应最低（所有其它中断先于它受理）。
 *   - 中断级别默认取 ICR23（0x457），REALOS 兼容位 IOS[0]（0x0C03 bit0）
 *     置 1 时改取 ICR47（0x46F）；ICR 写规则与 Round 73 一致，
 *     level = max(raw & 0x1F, 16)，31=禁用。固件实测 vec 0x3F 的
 *     ICR=0x1E，与 IOS[0]=1→ICR47=0x1E 的口径吻合。
 *   - 若写 1 时无同级或更高优先级中断挂起，延迟中断 ISR 被调用；DLYI 位
 *     不会由硬件自动清除，必须在 ISR 中写 0 释放，否则 ISR 再次被调用。
 *     fr_request_irq 已按「级别号最小 + ILM 允许」仲裁，故本模型直接投递
 *     选定级别即可表达「低优先级延迟」。
 *
 * 固件实测锚定（KI#42 / docs/03-frbox.md §7.7 / results/analysis/r3_a_dispatch）：
 *   0x0FECF0 dmovb @0x44 写 1 请求调度、固件从不读它 → 只写不读的硬件
 *   寄存器；vec 0x3F → 0x000FE776 调度器，级别 0x1E（最低可编程级）。
 *   本轮把这一既有「ASSUMPTION 0x44=请求调度」正式锚定到一手 FR60
 *   Delayed Interrupt Module 规格，并补齐 DLYI 读回/软件清除、IOS[0]
 *   级别源选择与 ICR23/ICR47 钳位。
 *
 * 边界（如实记）：
 *   - 0x44 与既有 D300_A_DISPATCH 互斥（同地址）；本模型默认关。
 *   - MB91460 Ch.27 给出的 0x38 地址与 Here FR60 Hardware Manual Ch.11
 *     的 0x44 不同，D300 固件证据指向 0x44，未建 0x38 别名。
 *   - IOS 寄存器仅建模 bit0（IOS[0]），其余位读回 0；未做真机硅级测定。
 *
 * 默认关：D300_A_DIM=1 且仅在 d300-a 建四个 1 字节窗口，默认路径零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "cpu.h"

#include "d300_dim.h"
#include "d300_icr.h"

#define DIM_LEVEL_MIN     16U   /* 软件可编程最低级别号（最高优先级） */
#define DIM_LEVEL_DISABLE 31U   /* 禁用中断（ICR 复位值 0x1F） */

typedef struct D300Dim {
    MemoryRegion dicr_iomem;    /* 0x44   DICR */
    MemoryRegion dicr38_iomem;  /* 0x38   DICR alias (default off) */
    MemoryRegion icr23_iomem;   /* 0x457  ICR23 */
    MemoryRegion icr47_iomem;   /* 0x46F  ICR47 */
    MemoryRegion ios_iomem;     /* 0xC03  IOS[0] */
    CPUArchState *env;
    uint8_t dlyi;               /* DICR bit0 */
    uint8_t icr23;              /* 默认级别源 */
    uint8_t icr47;              /* REALOS 兼容级别源 */
    uint8_t ios0;               /* IOS[0] */
    bool alias38;               /* D300_A_DIM_ALIAS38=1: map MB91460 0x38 alias */
    bool icr_link;              /* Round 172: ICR vec 0x3F source cross-link */
    uint32_t raises;
    uint32_t clears;
    uint32_t rejects;           /* 级别 31=禁用时未投递 */
} D300Dim;

/* 纯函数：DICR 写入仅 bit0 DLYI 有效，bit[7:1] 未定义写无效。 */
static uint8_t d300_dim_dlyi_store(uint8_t raw)
{
    return (uint8_t)(raw & 0x01u);
}

/* 纯函数：ICR 写入钳位 level = max(raw & 0x1F, 16)，与 Round 73 一致。 */
static uint8_t d300_dim_icr_store(uint8_t raw)
{
    uint8_t level = (uint8_t)(raw & 0x1Fu);

    return level < DIM_LEVEL_MIN ? (uint8_t)DIM_LEVEL_MIN : level;
}

/* 纯函数：IOS[0] 选择级别源；0→ICR23，1→ICR47，取 bit[4:0] 并钳位。 */
static uint8_t d300_dim_level(uint8_t icr23, uint8_t icr47, uint8_t ios0)
{
    uint8_t src = (ios0 & 0x01u) ? icr47 : icr23;
    uint8_t level = (uint8_t)(src & 0x1Fu);

    return level < DIM_LEVEL_MIN ? (uint8_t)DIM_LEVEL_MIN : level;
}

/* 纯函数：级别 31 = 禁用中断。 */
static bool d300_dim_enabled(uint8_t level)
{
    return level != DIM_LEVEL_DISABLE;
}

/* 纯函数：Round 172 DIM 与 ICR 级别源交叉选择。vec 0x3F 按 IOS[0] 选
 * ICR23(0)/ICR47(1) 并钳位；其它 vec 透传 ICR 通用 ICRnn 映射的 fallback。
 * 一手依据 AN205265 §2.2–2.3 / MB91460 Ch.27。 */
static uint8_t d300_dim_vec_level(unsigned vec, uint8_t icr23, uint8_t icr47,
                                  uint8_t ios0, uint8_t fallback)
{
    if ((vec & 0xFFu) == D300_DIM_VEC) {
        return d300_dim_level(icr23, icr47, ios0);
    }
    return fallback & 0x1Fu;
}

static uint8_t d300_dim_cur_level(D300Dim *s)
{
    return d300_dim_level(s->icr23, s->icr47, s->ios0);
}

static unsigned d300_dim_icr_link_cb(void *opaque)
{
    D300Dim *s = opaque;

    return (unsigned)d300_dim_vec_level(D300_DIM_VEC, s->icr23, s->icr47,
                                        s->ios0, DIM_LEVEL_DISABLE);
}

/* 按当前 DLYI 与级别重算中断投递（IOS/ICR 变化时保持联动）。 */
static void d300_dim_sync_irq(D300Dim *s, const char *why, unsigned raw)
{
    uint8_t level = d300_dim_cur_level(s);
    hwaddr log_addr = (strcmp(why, "IOS") == 0) ? D300_DIM_IOS
        : (s->ios0 ? D300_DIM_ICR47 : D300_DIM_ICR23);

    if (s->dlyi && d300_dim_enabled(level)) {
        if (s->env) {
            fr_request_irq(s->env, D300_DIM_VEC, level);
        }
        s->raises++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM: %s(0x%03x) <- 0x%02x dlyi=%u level=%u "
                      "icr=%u(0x%03x)=0x%02x ios0=%u raise\n",
                      why, (unsigned)log_addr, raw,
                      (unsigned)s->dlyi, (unsigned)level,
                      s->ios0 ? 47U : 23U,
                      s->ios0 ? D300_DIM_ICR47 : D300_DIM_ICR23,
                      s->ios0 ? s->icr47 : s->icr23, (unsigned)s->ios0);
    } else if (s->dlyi) {
        if (s->env) {
            fr_cancel_irq(s->env, D300_DIM_VEC);
        }
        s->rejects++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM: %s(0x%03x) <- 0x%02x dlyi=%u level=%u "
                      "icr=%u disabled\n",
                      why, (unsigned)log_addr, raw,
                      (unsigned)s->dlyi, (unsigned)level,
                      s->ios0 ? 47U : 23U);
    } else {
        if (s->env) {
            fr_cancel_irq(s->env, D300_DIM_VEC);
        }
        s->clears++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM: %s(0x%03x) <- 0x%02x dlyi=0 clear\n",
                      why, (unsigned)log_addr, raw);
    }
}

static uint64_t d300_dim_dicr_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dim *s = opaque;

    return s->dlyi;
}

static void d300_dim_dicr_write(void *opaque, hwaddr off, uint64_t val,
                                unsigned size)
{
    D300Dim *s = opaque;
    uint8_t raw = (uint8_t)(val & 0xFFu);
    uint8_t prev = s->dlyi;
    uint8_t level = d300_dim_cur_level(s);

    s->dlyi = d300_dim_dlyi_store(raw);
    if (s->dlyi) {
        /* 手册：DLYI 不自清，写 1 即（重新）产生延迟中断请求 */
        if (s->env && d300_dim_enabled(level)) {
            fr_request_irq(s->env, D300_DIM_VEC, level);
        }
        if (d300_dim_enabled(level)) {
            s->raises++;
        } else {
            s->rejects++;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM: DICR(0x%03x) <- 0x%02x dlyi=%u level=%u "
                      "icr=%u(0x%03x)=0x%02x ios0=%u %s prev=%u\n",
                      D300_DIM_DICR, raw, (unsigned)s->dlyi, (unsigned)level,
                      s->ios0 ? 47U : 23U,
                      s->ios0 ? D300_DIM_ICR47 : D300_DIM_ICR23,
                      s->ios0 ? s->icr47 : s->icr23, (unsigned)s->ios0,
                      d300_dim_enabled(level) ? "raise" : "disabled",
                      (unsigned)prev);
    } else {
        if (s->env) {
            fr_cancel_irq(s->env, D300_DIM_VEC);
        }
        s->clears++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM: DICR(0x%03x) <- 0x%02x dlyi=0 clear "
                      "prev=%u\n",
                      D300_DIM_DICR, raw, (unsigned)prev);
    }
}

static uint64_t d300_dim_ios_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dim *s = opaque;

    return s->ios0;
}

static void d300_dim_ios_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300Dim *s = opaque;
    uint8_t raw = (uint8_t)(val & 0xFFu);

    s->ios0 = (uint8_t)(raw & 0x01u);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DIM: IOS(0x%03x) <- 0x%02x ios0=%u level=%u\n",
                  D300_DIM_IOS, raw, (unsigned)s->ios0,
                  (unsigned)d300_dim_cur_level(s));
    if (s->dlyi) {
        d300_dim_sync_irq(s, "IOS", raw);
    }
}

static uint64_t d300_dim_icr23_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dim *s = opaque;

    return s->icr23;
}

static void d300_dim_icr23_write(void *opaque, hwaddr off, uint64_t val,
                                 unsigned size)
{
    D300Dim *s = opaque;
    uint8_t raw = (uint8_t)(val & 0xFFu);

    s->icr23 = d300_dim_icr_store(raw);
    d300_icr_sync_reg(0x17u, raw);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DIM: ICR23(0x%03x) <- 0x%02x => 0x%02x ios0=%u "
                  "level=%u\n",
                  D300_DIM_ICR23, raw, (unsigned)s->icr23,
                  (unsigned)s->ios0, (unsigned)d300_dim_cur_level(s));
    if (s->dlyi && !s->ios0) {
        d300_dim_sync_irq(s, "ICR23", raw);
    }
}

static uint64_t d300_dim_icr47_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dim *s = opaque;

    return s->icr47;
}

static void d300_dim_icr47_write(void *opaque, hwaddr off, uint64_t val,
                                 unsigned size)
{
    D300Dim *s = opaque;
    uint8_t raw = (uint8_t)(val & 0xFFu);

    s->icr47 = d300_dim_icr_store(raw);
    d300_icr_sync_reg(0x2Fu, raw);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DIM: ICR47(0x%03x) <- 0x%02x => 0x%02x ios0=%u "
                  "level=%u\n",
                  D300_DIM_ICR47, raw, (unsigned)s->icr47,
                  (unsigned)s->ios0, (unsigned)d300_dim_cur_level(s));
    if (s->dlyi && s->ios0) {
        d300_dim_sync_irq(s, "ICR47", raw);
    }
}

static const MemoryRegionOps d300_dim_byte_ops = {
    .read = d300_dim_dicr_read,
    .write = d300_dim_dicr_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static const MemoryRegionOps d300_dim_ios_ops = {
    .read = d300_dim_ios_read,
    .write = d300_dim_ios_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static const MemoryRegionOps d300_dim_icr23_ops = {
    .read = d300_dim_icr23_read,
    .write = d300_dim_icr23_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static const MemoryRegionOps d300_dim_icr47_ops = {
    .read = d300_dim_icr47_read,
    .write = d300_dim_icr47_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static void d300_dim_reset(void *opaque)
{
    D300Dim *s = opaque;
    const char *ios = getenv("D300_A_DIM_IOS");

    s->dlyi = 0;
    /* FR60 手册复位值 IOS[0]=0（取 ICR23）；REALOS 兼容模式可由
     * D300_A_DIM_IOS=1 在复位时预置 IOS[0]=1（取 ICR47=vec 0x3F 的 ICR）。 */
    s->ios0 = (ios && ios[0] == '1') ? 1U : 0U;
    s->icr23 = DIM_LEVEL_DISABLE;   /* ICR 复位值 0x1F */
    s->icr47 = DIM_LEVEL_DISABLE;
    s->raises = 0;
    s->clears = 0;
    s->rejects = 0;
    if (s->env) {
        fr_cancel_irq(s->env, D300_DIM_VEC);
    }
}

/* 设备级自检（默认关 D300_A_DIM_SELFTEST=1）：经真实 MMIO 读写函数重放
 * FR60 手册 / 固件实测样例，输出 FR-DIM-TEST 行供离线探针对照，跑完复位。
 * 期望值独立取自 FR60 Hardware Manual Ch.11 / MB91460 Ch.27 §6 /
 * AN205265 §2.2–2.3 与固件实测 vec 0x3F ICR=0x1E。 */
typedef struct DimVec {
    const char *tag;
    hwaddr addr;
    bool is_write;
    uint8_t wval;
    uint8_t expect;
} DimVec;

/* 顺序执行：每步读对应寄存器（DICR / ICR23 / ICR47 / IOS）并核对期望值 */
static const DimVec dim_selftest_vec[] = {
    { "dicr_reset_0",       D300_DIM_DICR,  false, 0x00, 0x00 },
    { "dicr_upper_write0",  D300_DIM_DICR,  true,  0xFE, 0x00 },
    { "dicr_dlyi_set",      D300_DIM_DICR,  true,  0x01, 0x01 },
    { "dicr_all_ones_mask", D300_DIM_DICR,  true,  0xFF, 0x01 },
    { "dicr_manual_clear",  D300_DIM_DICR,  true,  0x00, 0x00 },
    { "icr23_reset_1F",     D300_DIM_ICR23, false, 0x00, 0x1F },
    { "icr23_clamp_0F",     D300_DIM_ICR23, true,  0x0F, 0x10 },
    { "icr23_fw_17",        D300_DIM_ICR23, true,  0x17, 0x17 },
    { "icr47_fw_1E",        D300_DIM_ICR47, true,  0x1E, 0x1E },
    { "ios_reset_0",        D300_DIM_IOS,   false, 0x00, 0x00 },
    { "ios0_set_1",         D300_DIM_IOS,   true,  0x01, 0x01 },
    { "ios_upper_mask",     D300_DIM_IOS,   true,  0xFE, 0x00 },
};

static void d300_dim_selftest(D300Dim *s)
{
    size_t i;

    s->ios0 = 0;    /* 自检固定按手册复位态 IOS[0]=0 起跑 */
    for (i = 0; i < ARRAY_SIZE(dim_selftest_vec); i++) {
        const DimVec *v = &dim_selftest_vec[i];
        uint64_t got;

        if (v->is_write) {
            switch (v->addr) {
            case D300_DIM_DICR:
                d300_dim_dicr_write(s, 0, v->wval, 1);
                break;
            case D300_DIM_ICR23:
                d300_dim_icr23_write(s, 0, v->wval, 1);
                break;
            case D300_DIM_ICR47:
                d300_dim_icr47_write(s, 0, v->wval, 1);
                break;
            case D300_DIM_IOS:
                d300_dim_ios_write(s, 0, v->wval, 1);
                break;
            default:
                break;
            }
        }
        switch (v->addr) {
        case D300_DIM_DICR:
            got = d300_dim_dicr_read(s, 0, 1);
            break;
        case D300_DIM_ICR23:
            got = d300_dim_icr23_read(s, 0, 1);
            break;
        case D300_DIM_ICR47:
            got = d300_dim_icr47_read(s, 0, 1);
            break;
        case D300_DIM_IOS:
            got = d300_dim_ios_read(s, 0, 1);
            break;
        default:
            got = 0;
            break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM-TEST: %s reg=0x%03x got=0x%02x expect=0x%02x "
                      "level=%u enabled=%u %s\n",
                      v->tag, (unsigned)v->addr, (unsigned)got,
                      (unsigned)v->expect,
                      (unsigned)d300_dim_cur_level(s),
                      (unsigned)d300_dim_enabled(d300_dim_cur_level(s)),
                      got == v->expect ? "PASS" : "FAIL");
    }
    d300_dim_reset(s);
}

/* Round 167: real-MMIO self-test for the optional MB91460 0x38 DICR alias.
 * Requires both D300_A_DIM=1 and D300_A_DIM_ALIAS38=1.  Writes 1 through
 * 0x38 and reads it back through 0x44, then clears through 0x44 and reads
 * through 0x38: proves both directions reach the same DICR state. */
static void d300_dim_alias_selftest(D300Dim *s)
{
    uint8_t one = 1, zero = 0, r44 = 0xEE, r38 = 0xEE;
    MemTxResult w0, w1, rd0, rd1;

    if (!s->alias38) {
        return;
    }
    w0 = address_space_write(&address_space_memory, D300_DIM_DICR,
                             MEMTXATTRS_UNSPECIFIED, &zero, 1);
    w1 = address_space_write(&address_space_memory, D300_DIM_DICR38,
                             MEMTXATTRS_UNSPECIFIED, &one, 1);
    rd0 = address_space_read(&address_space_memory, D300_DIM_DICR,
                             MEMTXATTRS_UNSPECIFIED, &r44, 1);
    rd1 = address_space_read(&address_space_memory, D300_DIM_DICR38,
                             MEMTXATTRS_UNSPECIFIED, &r38, 1);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DIM-ALIAS: ALIAS38-ON write38=0x01 read44=0x%02x "
                  "read38=0x%02x tx=%d/%d/%d/%d %s\n",
                  r44, r38,
                  w0 == MEMTX_OK, w1 == MEMTX_OK,
                  rd0 == MEMTX_OK, rd1 == MEMTX_OK,
                  (r44 == 1 && r38 == 1) ? "PASS" : "FAIL");

    w0 = address_space_write(&address_space_memory, D300_DIM_DICR,
                             MEMTXATTRS_UNSPECIFIED, &zero, 1);
    r44 = r38 = 0xEE;
    rd0 = address_space_read(&address_space_memory, D300_DIM_DICR,
                             MEMTXATTRS_UNSPECIFIED, &r44, 1);
    rd1 = address_space_read(&address_space_memory, D300_DIM_DICR38,
                             MEMTXATTRS_UNSPECIFIED, &r38, 1);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DIM-ALIAS: ALIAS38-ON write44=0x00 read44=0x%02x "
                  "read38=0x%02x tx=%d/%d/%d %s\n",
                  r44, r38,
                  w0 == MEMTX_OK, rd0 == MEMTX_OK, rd1 == MEMTX_OK,
                  (r44 == 0 && r38 == 0) ? "PASS" : "FAIL");
    s->dlyi = 0;
    if (s->env) {
        fr_cancel_irq(s->env, D300_DIM_VEC);
    }
}

/* Round 172: default-off live self-test for the DIM IOS[0]↔ICR vec 0x3F
 * cross-link (D300_A_DIM_ICR_LINK_SELFTEST=1, requires D300_A_DIM=1,
 * D300_ICR=1, D300_ICU_ICR_LEVELS=1 and D300_A_DIM_ICR_LINK=1).  Drives the
 * real d300_dim_dicr_write() → fr_request_irq() → ICR hook path for four
 * manual cases (IOS0=0/ICR23=23, IOS0=1/ICR47=30, IOS0=0/ICR23=disabled,
 * IOS0=0/ICR23 clamp 0x0F→16), then restores DIM/CPU/IRQ state. */
typedef struct DimLinkCase {
    const char *tag;
    uint8_t ios0;
    uint8_t icr23;
    uint8_t icr47;
    uint8_t expect_level;
    bool expect_pend;
} DimLinkCase;

static const DimLinkCase dim_link_cases[] = {
    { "ios0_icr23_level23",    0, 0x17, 0x1E, 23, true  },
    { "ios1_icr47_level30",    1, 0x17, 0x1E, 30, true  },
    { "ios0_icr23_disabled",   0, 0x1F, 0x1E, 31, false },
    { "ios0_icr23_clamp16",    0, 0x0F, 0x1E, 16, true  },
};

static void d300_dim_icr_link_selftest(D300Dim *s)
{
    CPUArchState *env = s->env;
    CPUState *cs;
    size_t i;
    uint8_t saved_dlyi = s->dlyi;
    uint8_t saved_icr23 = s->icr23;
    uint8_t saved_icr47 = s->icr47;
    uint8_t saved_ios0 = s->ios0;
    uint32_t saved_raises = s->raises;
    uint32_t saved_clears = s->clears;
    uint32_t saved_rejects = s->rejects;
    uint8_t saved_pend;
    uint8_t saved_lvl;
    uint32_t saved_irq_pending;
    int saved_irq_req;
    bool saved_exit;
    uint32_t saved_decr;

    if (env == NULL || !s->icr_link) {
        return;
    }
    cs = env_cpu(env);
    saved_pend = env->irq_pend[D300_DIM_VEC];
    saved_lvl = env->irq_lvl[D300_DIM_VEC];
    saved_irq_pending = env->irq_pending;
    saved_irq_req = cs->interrupt_request;
    saved_exit = cs->exit_request;
    saved_decr = cs->neg.icount_decr.u32;

    for (i = 0; i < ARRAY_SIZE(dim_link_cases); i++) {
        const DimLinkCase *v = &dim_link_cases[i];
        unsigned got_lvl, got_pend;
        bool ok;

        fr_cancel_irq(env, D300_DIM_VEC);
        env->irq_pend[D300_DIM_VEC] = 0;
        env->irq_lvl[D300_DIM_VEC] = 0;
        s->dlyi = 0;
        s->ios0 = v->ios0;
        s->icr23 = v->icr23;
        s->icr47 = v->icr47;
        d300_dim_dicr_write(s, 0, 1, 1);
        got_lvl = env->irq_lvl[D300_DIM_VEC];
        got_pend = env->irq_pend[D300_DIM_VEC];
        ok = ((got_pend != 0) == v->expect_pend)
             && (!v->expect_pend || got_lvl == v->expect_level);
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM-ICR-LINK-TEST: %s ios0=%u icr23=0x%02x "
                      "icr47=0x%02x expect_lvl=%u expect_pend=%u "
                      "got_lvl=%u got_pend=%u %s\n",
                      v->tag, (unsigned)v->ios0, v->icr23, v->icr47,
                      (unsigned)v->expect_level, (unsigned)v->expect_pend,
                      got_lvl, got_pend, ok ? "PASS" : "FAIL");
    }

    fr_cancel_irq(env, D300_DIM_VEC);
    s->dlyi = saved_dlyi;
    s->icr23 = saved_icr23;
    s->icr47 = saved_icr47;
    s->ios0 = saved_ios0;
    s->raises = saved_raises;
    s->clears = saved_clears;
    s->rejects = saved_rejects;
    env->irq_pend[D300_DIM_VEC] = saved_pend;
    env->irq_lvl[D300_DIM_VEC] = saved_lvl;
    env->irq_pending = saved_irq_pending;
    cs->interrupt_request = saved_irq_req;
    cs->exit_request = saved_exit;
    cs->neg.icount_decr.u32 = saved_decr;
}

void d300_add_dim(MachineState *machine, CPUArchState *env)
{
    D300Dim *s = g_new0(D300Dim, 1);
    const char *st = getenv("D300_A_DIM_SELFTEST");
    const char *al = getenv("D300_A_DIM_ALIAS38");
    const char *lk = getenv("D300_A_DIM_ICR_LINK");
    const char *lks = getenv("D300_A_DIM_ICR_LINK_SELFTEST");

    s->env = env;
    s->alias38 = (al && al[0] == '1');
    d300_dim_reset(s);
    qemu_register_reset(d300_dim_reset, s);
    if (lk && lk[0] == '1') {
        s->icr_link = d300_icr_set_dim_link(d300_dim_icr_link_cb, s);
        if (s->icr_link) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DIM-ICR-LINK: enabled IOS[0] selector for "
                          "ICR vec=0x%02x (D300_A_DIM_ICR_LINK=1)\n",
                          (unsigned)D300_DIM_VEC);
        } else {
            qemu_log_mask(LOG_UNIMP,
                          "FR-DIM-ICR-LINK: unavailable (requires D300_ICR=1 "
                          "+ D300_ICU_ICR_LEVELS=1)\n");
        }
    }

    memory_region_init_io(&s->dicr_iomem, NULL, &d300_dim_byte_ops, s,
                          "d300-a.dim.dicr", 1);
    memory_region_add_subregion_overlap(get_system_memory(), D300_DIM_DICR,
                                        &s->dicr_iomem, 2);
    if (s->alias38) {
        memory_region_init_io(&s->dicr38_iomem, NULL, &d300_dim_byte_ops, s,
                              "d300-a.dim.dicr38", 1);
        memory_region_add_subregion_overlap(get_system_memory(), D300_DIM_DICR38,
                                            &s->dicr38_iomem, 2);
    }
    memory_region_init_io(&s->icr23_iomem, NULL, &d300_dim_icr23_ops, s,
                          "d300-a.dim.icr23", 1);
    memory_region_add_subregion_overlap(get_system_memory(), D300_DIM_ICR23,
                                        &s->icr23_iomem, 2);
    memory_region_init_io(&s->icr47_iomem, NULL, &d300_dim_icr47_ops, s,
                          "d300-a.dim.icr47", 1);
    memory_region_add_subregion_overlap(get_system_memory(), D300_DIM_ICR47,
                                        &s->icr47_iomem, 2);
    memory_region_init_io(&s->ios_iomem, NULL, &d300_dim_ios_ops, s,
                          "d300-a.dim.ios", 1);
    memory_region_add_subregion_overlap(get_system_memory(), D300_DIM_IOS,
                                        &s->ios_iomem, 2);

    qemu_log_mask(LOG_UNIMP,
                  "FR-DIM: 0x%03x(DICR)/0x%03x(ICR23)/0x%03x(ICR47)/"
                  "0x%03x(IOS[0]) vec=0x%02x（FR60 Delayed Interrupt "
                  "Module，默认关）已建模\n",
                  D300_DIM_DICR, D300_DIM_ICR23, D300_DIM_ICR47,
                  D300_DIM_IOS, (unsigned)D300_DIM_VEC);
    if (s->alias38) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DIM: alias DICR38(0x%03x) mapped "
                      "(D300_A_DIM_ALIAS38=1, MB91460 Ch.27 address alias)\n",
                      D300_DIM_DICR38);
    }
    if (st && st[0] == '1') {
        d300_dim_selftest(s);
        d300_dim_alias_selftest(s);
    }
    if (lks && lks[0] == '1') {
        d300_dim_icr_link_selftest(s);
    }
}
