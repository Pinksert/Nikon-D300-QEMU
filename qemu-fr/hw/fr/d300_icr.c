/*
 * d300_icr.c —— Round 73：FR60 Interrupt Control Register（ICR00–ICR63）
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Infineon FR60
 * MB91460 Series FR60 User Manual Ch.24「Interrupt Control」§4.1 ICR、
 * MB91470/480 Hardware Manual Ch.6、AN205263 §2.5.3「Interrupt Control
 * Register (ICR00-63)」Table 7。
 *
 * 寄存器布局与编码：
 *   - 0x440..0x47F，64 个字节寄存器 ICR00..ICR63（ICRnn 对应 vec 16+nn，
 *     即 vec v 的 ICR 地址 = 0x430 + v，16<=v<=79）。
 *   - bit[4:0] ICR4..ICR0 = 中断级别 0..31；bit[7:5] 未定义，写无效、读回 0。
 *   - 复位值 0x1F（31 = 禁用中断）。
 *   - 级别表（MB91460 Ch.24 Table）：0..14 系统保留（不可设）、15=NMI、
 *     16=最高可编程级、30=最低可编程级、31=禁用中断。
 *   - AN205263 Table 7：bit4 只读（复位值 1、写被忽略），软件不可能写入
 *     小于 16 的级别；「写 0x0F 实际得 0x10」。故写规则的纯函数口径为
 *     level = max(raw & 0x1F, 16)，即 <16 的写入钳到 16（0x10）。
 *
 * 固件实测锚定（results/analysis/ac50_vec25_natural_entry.md 等）：
 *   0x448(vec 0x18)=0x12、0x455(vec 0x25)=0x17、0x457(vec 0x27)=0x17、
 *   0x467/0x468(vec 0x37/0x38)=0x18、vec 0x3F=0x1E，均与 ICRnn=vec 16+nn
 *   映射及「级别 16..30」口径一致。
 *
 * Round 75 联动扩展（默认关 D300_ICU_ICR_LEVELS=1）：
 *   - AN205263 §2.1.1.1 / §2.3 Table 1 明确「外设中断级别由对应 ICRxx
 *     决定（16=最高可编程级，31=禁用），vec>=16」。本轮把 Round 73 的
 *     观测/钳位层通过 fr_set_icr_level_hook() 接到 fr_request_irq：
 *     设备请求的级别由 ICR 当前值动态覆盖，ICR=0x1F 时不锁存请求；
 *     vec<16 或 vec>79 的保留异常/陷阱向量原样透传。
 *   - 仅当 D300_ICR=1 且 D300_ICU_ICR_LEVELS=1 时注册钩子；默认钩子为
 *     NULL，fr_request_irq 逐字节零改动。
 *
 * 架构边界（如实记）：
 *   - 默认（未开 D300_ICU_ICR_LEVELS）时本模型仍是观测/钳位层，不接管
 *     fr_request_irq 仲裁（各设备中断级别仍按既有硬编码，默认路径零改动）。
 *   - bit[7:5] 读回 0（手册标未定义/读值不确定）；级别 0..14 保留、15=NMI
 *     不可由软件写入，统一钳到 16；未做真机硅级测定。
 *   - D300_ICR_SELFTEST=1 为设备级自检：经真实 MMIO 读写函数重放固件实测
 *     与手册反事实样例，输出 FR-ICR-TEST 行后立即复位恢复状态。
 *
 * 默认关：D300_ICR=1 时才建 0x440..0x47F 窗口，默认路径逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "cpu.h"

#include "d300_icr.h"
#include "d300_env.h"

#define ICR_LEVEL_MIN 16U          /* 软件可编程最低级别号（最高优先级） */
#define ICR_LEVEL_DISABLE 31U      /* 禁用中断（复位值 0x1F） */
#define ICR_VEC_FIRST 16U          /* ICR00 对应 vec 16 */
#define ICR_VEC_LAST  79U          /* ICR63 对应 vec 79 */

typedef enum D300IcrRearbAction {
    D300_ICR_REARB_NONE = 0,
    D300_ICR_REARB_UPDATE,
    D300_ICR_REARB_CANCEL,
} D300IcrRearbAction;

typedef struct D300Icr {
    MemoryRegion iomem;
    CPUArchState *env;
    bool icu_levels_on;
    bool rearb_log;                /* Round 171: D300_ICU_ICR_REARB_LOG */
    bool rearb_selftest;           /* Round 171: D300_ICU_ICR_REARB_SELFTEST */
    uint8_t regs[D300_ICR_SIZE];   /* ICR00..ICR63 */
    uint32_t writes;
    uint32_t reads;
    uint32_t clamps;               /* 写入 <16 被钳到 16 的次数 */
    uint32_t rearb_updates;        /* 挂起请求按新 ICR 级别重仲裁的次数 */
    uint32_t rearb_cancels;        /* 挂起请求因 ICR=31 被撤销的次数 */
} D300Icr;

static D300Icr *d300_icr_active;
static D300IcrDimLevelFn d300_icr_dim_level_cb;
static void *d300_icr_dim_level_opaque;

/* 纯函数：FR60 ICR 写入钳位 level = max(raw & 0x1F, 16)。
 * AN205263 Table 7：写 0x0F → 0x10；软件不可设 <16（系统保留 / NMI）。 */
static uint8_t d300_icr_store(uint8_t raw)
{
    uint8_t level = (uint8_t)(raw & 0x1Fu);

    return level < ICR_LEVEL_MIN ? (uint8_t)ICR_LEVEL_MIN : level;
}

/* 纯函数：从存储值取中断级别（bit[4:0]）。 */
static uint8_t d300_icr_level(uint8_t stored)
{
    return (uint8_t)(stored & 0x1Fu);
}

/* 纯函数：级别是否使能（31 = 禁用）。 */
static bool d300_icr_enabled(uint8_t stored)
{
    return d300_icr_level(stored) != ICR_LEVEL_DISABLE;
}

/* Round 171 纯函数：ICR 改写时对已挂起请求的重仲裁动作。
 *   pending=1 且新级别 enabled -> UPDATE（更新 irq_lvl 并 fr_irq_recheck）
 *   pending=1 且新级别 disabled -> CANCEL（fr_cancel_irq）
 *   pending=0 -> NONE（不改任何挂起状态）
 * 该表也是默认关自检 D300_ICU_ICR_REARB_SELFTEST 的独立 oracle。 */
static D300IcrRearbAction d300_icr_rearb_action(bool pending, uint8_t stored)
{
    if (!pending) {
        return D300_ICR_REARB_NONE;
    }
    return d300_icr_enabled(stored)
        ? D300_ICR_REARB_UPDATE : D300_ICR_REARB_CANCEL;
}

static const char *d300_icr_rearb_name(D300IcrRearbAction act)
{
    switch (act) {
    case D300_ICR_REARB_UPDATE:
        return "update";
    case D300_ICR_REARB_CANCEL:
        return "cancel";
    default:
        return "none";
    }
}

static uint64_t d300_icr_read(void *opaque, hwaddr off, unsigned size)
{
    D300Icr *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > D300_ICR_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    s->reads++;
    return v;
}

static void d300_icr_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Icr *s = opaque;
    unsigned i;

    if (off + size > D300_ICR_SIZE) {
        return;
    }
    for (i = 0; i < size; i++) {
        uint8_t raw = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFFu);
        uint8_t stored = d300_icr_store(raw);
        unsigned idx = (unsigned)(off + i);
        unsigned vec = idx + 16U;

        if ((raw & 0x1Fu) < ICR_LEVEL_MIN) {
            s->clamps++;
        }
        s->regs[idx] = stored;
        s->writes++;
        if (s->icu_levels_on && s->env != NULL) {
            uint8_t lvl = d300_icr_level(stored);
            unsigned v = vec & 0xFFu;
            bool pending = s->env->irq_pend[v] != 0;
            D300IcrRearbAction act = d300_icr_rearb_action(pending, stored);

            if (act == D300_ICR_REARB_UPDATE) {
                s->env->irq_lvl[v] = lvl;
                fr_irq_recheck(s->env);
                s->rearb_updates++;
            } else if (act == D300_ICR_REARB_CANCEL) {
                fr_cancel_irq(s->env, vec);
                s->rearb_cancels++;
            }
            if (act != D300_ICR_REARB_NONE && s->rearb_log) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-ICU: REARB ICR%02u(0x%03x) vec=0x%02x "
                              "new=0x%02x level=%u action=%s pending=%u "
                              "updates=%u cancels=%u\n",
                              idx, D300_ICR_BASE + idx, vec, stored, lvl,
                              d300_icr_rearb_name(act),
                              (unsigned)pending,
                              (unsigned)s->rearb_updates,
                              (unsigned)s->rearb_cancels);
            }
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-ICR: ICR%02u(0x%03x) vec=0x%02x <- 0x%02x => 0x%02x "
                      "level=%u %s\n",
                      idx, D300_ICR_BASE + idx, vec, raw, stored,
                      (unsigned)d300_icr_level(stored),
                      d300_icr_enabled(stored) ? "enabled" : "disabled");
    }
}

static const MemoryRegionOps d300_icr_ops = {
    .read = d300_icr_read,
    .write = d300_icr_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

/* 纯函数：FR60 外设中断级别由对应 ICRxx 决定（ICRnn = vec 16+nn）。
 * AN205263 §2.1.1.1 / §2.3 Table 1：用户中断 vec>=16，级别 16..30，31=禁用；
 * 保留向量（vec<16 或 vec>79，异常/陷阱）无 ICR，原样返回 level。 */
static unsigned d300_icr_level_for_vec(const D300Icr *s, unsigned vec,
                                       unsigned level)
{
    /* Round 172：默认关的 DIM IOS[0] 级别源交叉联动。vec 0x3F 在 DIM 活跃时
     * 由 IOS[0] 选 ICR23/ICR47（AN205265 §2.2–2.3），否则回落到通用
     * ICRnn=vec 16+nn（ICR47）映射。回调仅在 D300_A_DIM_ICR_LINK=1 时注册。 */
    if (vec == 0x3FU && d300_icr_dim_level_cb != NULL) {
        return d300_icr_dim_level_cb(d300_icr_dim_level_opaque) & 0x1Fu;
    }
    if (vec >= ICR_VEC_FIRST && vec <= ICR_VEC_LAST) {
        return (unsigned)d300_icr_level(s->regs[vec - ICR_VEC_FIRST]);
    }
    return level & 0x1Fu;
}

bool d300_icr_set_dim_link(D300IcrDimLevelFn fn, void *opaque)
{
    if (d300_icr_active == NULL || !d300_icr_active->icu_levels_on) {
        return false;
    }
    d300_icr_dim_level_cb = fn;
    d300_icr_dim_level_opaque = opaque;
    return true;
}

/* Round 75：fr_request_irq 动态级别联动回调（默认关，仅在
 * D300_ICR=1 且 D300_ICU_ICR_LEVELS=1 时注册到 target/fr）。 */
static unsigned d300_icr_level_cb(unsigned vec, unsigned level, void *opaque)
{
    return d300_icr_level_for_vec((const D300Icr *)opaque, vec, level);
}

static void d300_icr_reset(void *opaque)
{
    D300Icr *s = opaque;

    memset(s->regs, ICR_LEVEL_DISABLE, sizeof(s->regs));
    s->writes = 0;
    s->reads = 0;
    s->clamps = 0;
    s->rearb_updates = 0;
    s->rearb_cancels = 0;
}

/* 设备级自检：经真实 MMIO 读写函数重放固件实测与手册反事实样例。
 * 期望值独立取自 FR60 手册（AN205263 Table 7 / MB91460 Ch.24）与固件实测。 */
typedef struct IcrVec {
    uint8_t off;                   /* 相对 0x440 的字节偏移 */
    uint8_t raw;
    uint8_t expect;
    const char *tag;
} IcrVec;

static const IcrVec icr_selftest_vec[] = {
    { 0x08, 0x12, 0x12, "fw_tick_vec18" },
    { 0x15, 0x17, 0x17, "fw_dispdone_vec25" },
    { 0x17, 0x17, 0x17, "fw_dma_vec27" },
    { 0x27, 0x18, 0x18, "fw_dev700_vec37" },
    { 0x28, 0x18, 0x18, "fw_dev700_vec38" },
    { 0x2F, 0x1E, 0x1E, "fw_disp_vec3F" },
    { 0x00, 0x0F, 0x10, "AN205263_Table7_0x0F_to_0x10" },
    { 0x01, 0x00, 0x10, "clamp_zero_to_16" },
    { 0x02, 0x05, 0x10, "clamp_lt16_to_16" },
    { 0x03, 0x1F, 0x1F, "disable_31" },
};

static void d300_icr_selftest(D300Icr *s)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(icr_selftest_vec); i++) {
        const IcrVec *v = &icr_selftest_vec[i];
        uint64_t got;

        d300_icr_write(s, v->off, v->raw, 1);
        got = d300_icr_read(s, v->off, 1);
        qemu_log_mask(LOG_UNIMP,
                      "FR-ICR-TEST: 0x%03x vec=0x%02x <- 0x%02x => 0x%02x "
                      "expect=0x%02x %s %s\n",
                      D300_ICR_BASE + v->off, (unsigned)(v->off + 16U),
                      v->raw, (unsigned)got, v->expect,
                      got == v->expect ? "PASS" : "FAIL", v->tag);
    }
    d300_icr_reset(s);
}

/* Round 75 设备级自检（默认关 D300_ICU_ICR_LEVELS_SELFTEST=1）：
 * 经真实 MMIO 写函数 + 联动回调重放 AN205263 §2.3 Table 1 / §3.2 样例。
 * 期望值独立取自手册（vec>=16 级别由 ICR 决定、16..30、31 禁用、<16 钳到 16）
 * 与固件实测 ICR 值，顺序与下面的 icu_selftest_vec 一致。 */
typedef struct IcuVec {
    const char *tag;
    unsigned vec;         /* 请求向量 */
    unsigned sw_level;    /* 设备硬编码级别（被 ICR 覆盖的反事实基线） */
    uint8_t off;          /* 要写的 ICR 相对偏移（0xFF=不写） */
    uint8_t raw;          /* 写入 ICR 的原始值 */
    unsigned expect;      /* 期望联动后的有效级别（31=禁用） */
} IcuVec;

static const IcuVec icu_selftest_vec[] = {
    { "icr_reset_disable",   0x18U, 0x12U, 0xFF, 0x00, 31U },
    { "fw_icr08_vec18_12",   0x18U, 0x12U, 0x08, 0x12, 0x12U },
    { "fw_icr15_vec25_17",   0x25U, 0x17U, 0x15, 0x17, 0x17U },
    { "fw_icr17_vec27_17",   0x27U, 0x12U, 0x17, 0x17, 0x17U },
    { "fw_icr39_vec37_18",   0x37U, 0x12U, 0x27, 0x18, 0x18U },
    { "fw_icr47_vec3F_1E",   0x3FU, 0x12U, 0x2F, 0x1E, 0x1EU },
    { "AN205263_clamp_0F",   0x18U, 0x12U, 0x08, 0x0F, 16U },
    { "icr_disable_1F",      0x25U, 0x17U, 0x15, 0x1F, 31U },
    { "reserved_vec07_pass", 0x07U, 0x04U, 0xFF, 0x00, 0x04U },
    { "reserved_vec50_pass", 0x50U, 0x11U, 0xFF, 0x00, 0x11U },
};

static void d300_icr_icu_selftest(D300Icr *s)
{
    size_t i;

    d300_icr_reset(s);
    for (i = 0; i < ARRAY_SIZE(icu_selftest_vec); i++) {
        const IcuVec *v = &icu_selftest_vec[i];
        unsigned got;

        if (v->off != 0xFFU) {
            d300_icr_write(s, v->off, v->raw, 1);
        }
        got = d300_icr_level_cb(v->vec, v->sw_level, s);
        qemu_log_mask(LOG_UNIMP,
                      "FR-ICU-TEST: %s vec=0x%02x sw=%u got=%u expect=%u "
                      "%s\n",
                      v->tag, v->vec, v->sw_level, got, v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
    d300_icr_reset(s);
}

/* Round 171：默认关 D300_ICU_ICR_REARB_SELFTEST=1 的纯函数矩阵自检。
 * 覆盖挂起/未挂起、使能/禁用、0x0F 钳位 5 个边界，输出独立期望值供探针核对。 */
typedef struct RearbVec {
    const char *tag;
    bool pending;
    uint8_t raw;
    uint8_t stored;
    uint8_t level;
    D300IcrRearbAction expect;
} RearbVec;

static const RearbVec rearb_selftest_vec[] = {
    { "pending_enabled_update", true,  0x1E, 0x1E, 30, D300_ICR_REARB_UPDATE },
    { "pending_disable_cancel", true,  0x1F, 0x1F, 31, D300_ICR_REARB_CANCEL },
    { "idle_enabled_none",      false, 0x17, 0x17, 23, D300_ICR_REARB_NONE },
    { "idle_disable_none",      false, 0x1F, 0x1F, 31, D300_ICR_REARB_NONE },
    { "pending_clamp_update",   true,  0x0F, 0x10, 16, D300_ICR_REARB_UPDATE },
};

static void d300_icr_rearb_selftest_pure(D300Icr *s)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(rearb_selftest_vec); i++) {
        const RearbVec *v = &rearb_selftest_vec[i];
        uint8_t stored = d300_icr_store(v->raw);
        D300IcrRearbAction got = d300_icr_rearb_action(v->pending, stored);
        bool ok = stored == v->stored && d300_icr_level(stored) == v->level
                  && got == v->expect;

        qemu_log_mask(LOG_UNIMP,
                      "FR-ICU-REARB-TEST: %s pending=%u raw=0x%02x "
                      "stored=0x%02x level=%u action=%s expect=%s %s\n",
                      v->tag, (unsigned)v->pending, v->raw, stored,
                      (unsigned)d300_icr_level(stored),
                      d300_icr_rearb_name(got),
                      d300_icr_rearb_name(v->expect),
                      ok ? "PASS" : "FAIL");
    }
    (void)s;
}

/* Round 171 实机自检：在 CPU 已绑定后经真实 d300_icr_write 路径验证
 * 挂起 ICR 重仲裁（update/cancel/none/clamp），保存并恢复 CPU/ICR 状态，
 * 不改变客户机启动前 RAM/中断状态；仅在显式 SELFTEST=1 时运行。 */
static void d300_icr_rearb_selftest_live(D300Icr *s)
{
    CPUArchState *env = s->env;
    CPUState *cs = env_cpu(env);
    uint8_t saved_reg = s->regs[0x08];
    uint8_t saved_pend = env->irq_pend[0x18];
    uint8_t saved_lvl = env->irq_lvl[0x18];
    uint32_t saved_irq_pending = env->irq_pending;
    int saved_irq_req = cs->interrupt_request;
    bool saved_exit = cs->exit_request;
    uint32_t saved_decr = cs->neg.icount_decr.u32;
    uint32_t saved_updates = s->rearb_updates;
    uint32_t saved_cancels = s->rearb_cancels;
    bool ok_update, ok_cancel, ok_none, ok_clamp;

    s->regs[0x08] = ICR_LEVEL_DISABLE;
    env->irq_pend[0x18] = 1;
    env->irq_lvl[0x18] = 0x12;
    d300_icr_write(s, 0x08, 0x1A, 1);
    ok_update = s->regs[0x08] == 0x1A && env->irq_lvl[0x18] == 26
                && s->rearb_updates == saved_updates + 1;
    qemu_log_mask(LOG_UNIMP,
                  "FR-ICU-REARB-LIVE: pending_update raw=0x1a stored=0x%02x "
                  "lvl=%u updates=%u expect_lvl=26 %s\n",
                  s->regs[0x08], (unsigned)env->irq_lvl[0x18],
                  (unsigned)s->rearb_updates, ok_update ? "PASS" : "FAIL");

    env->irq_pend[0x18] = 1;
    d300_icr_write(s, 0x08, 0x1F, 1);
    ok_cancel = s->regs[0x08] == 0x1F && env->irq_pend[0x18] == 0
                && s->rearb_cancels == saved_cancels + 1;
    qemu_log_mask(LOG_UNIMP,
                  "FR-ICU-REARB-LIVE: pending_cancel raw=0x1f stored=0x%02x "
                  "pend=%u cancels=%u expect_pend=0 %s\n",
                  s->regs[0x08], (unsigned)env->irq_pend[0x18],
                  (unsigned)s->rearb_cancels, ok_cancel ? "PASS" : "FAIL");

    env->irq_pend[0x18] = 0;
    env->irq_lvl[0x18] = 26;
    d300_icr_write(s, 0x08, 0x17, 1);
    ok_none = s->regs[0x08] == 0x17 && env->irq_lvl[0x18] == 26
              && s->rearb_updates == saved_updates + 1
              && s->rearb_cancels == saved_cancels + 1;
    qemu_log_mask(LOG_UNIMP,
                  "FR-ICU-REARB-LIVE: idle_none raw=0x17 stored=0x%02x "
                  "lvl=%u updates=%u cancels=%u expect_no_change %s\n",
                  s->regs[0x08], (unsigned)env->irq_lvl[0x18],
                  (unsigned)s->rearb_updates, (unsigned)s->rearb_cancels,
                  ok_none ? "PASS" : "FAIL");

    env->irq_pend[0x18] = 1;
    d300_icr_write(s, 0x08, 0x0F, 1);
    ok_clamp = s->regs[0x08] == 0x10 && env->irq_lvl[0x18] == 16
               && s->rearb_updates == saved_updates + 2;
    qemu_log_mask(LOG_UNIMP,
                  "FR-ICU-REARB-LIVE: pending_clamp raw=0x0f stored=0x%02x "
                  "lvl=%u updates=%u expect_lvl=16 %s\n",
                  s->regs[0x08], (unsigned)env->irq_lvl[0x18],
                  (unsigned)s->rearb_updates, ok_clamp ? "PASS" : "FAIL");

    s->regs[0x08] = saved_reg;
    env->irq_pend[0x18] = saved_pend;
    env->irq_lvl[0x18] = saved_lvl;
    env->irq_pending = saved_irq_pending;
    cs->interrupt_request = saved_irq_req;
    cs->exit_request = saved_exit;
    cs->neg.icount_decr.u32 = saved_decr;
    s->rearb_updates = saved_updates;
    s->rearb_cancels = saved_cancels;
}

void d300_add_icr(MachineState *machine)
{
    D300Icr *s = g_new0(D300Icr, 1);
    const char *st = getenv("D300_ICR_SELFTEST");
    const char *icu_st = getenv("D300_ICU_ICR_LEVELS_SELFTEST");

    d300_icr_reset(s);
    qemu_register_reset(d300_icr_reset, s);
    memory_region_init_io(&s->iomem, NULL, &d300_icr_ops, s,
                          "d300.icr", D300_ICR_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_ICR_BASE, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-ICR: 0x%03x..0x%03x（ICR00..ICR63，FR60 Interrupt "
                  "Control Register，默认关）已建模\n",
                  D300_ICR_BASE, D300_ICR_BASE + D300_ICR_SIZE - 1);
    d300_icr_active = s;
    if (d300_env_on("D300_ICU_ICR_LEVELS")) {
        s->icu_levels_on = true;
        s->rearb_log = d300_env_on("D300_ICU_ICR_REARB_LOG");
        s->rearb_selftest = d300_env_on("D300_ICU_ICR_REARB_SELFTEST");
        fr_set_icr_level_hook(d300_icr_level_cb, s);
        qemu_log_mask(LOG_UNIMP,
                      "FR-ICU: ICR 动态级别联动已启用（vec 16..79，"
                      "ICR=0x1F 禁用，默认关）\n");
        if (s->rearb_selftest) {
            d300_icr_rearb_selftest_pure(s);
        }
    }
    if (st && st[0] == '1') {
        d300_icr_selftest(s);
    }
    if (icu_st && icu_st[0] == '1') {
        d300_icr_icu_selftest(s);
    }
}

void d300_icr_set_cpu(CPUArchState *env)
{
    if (d300_icr_active != NULL) {
        d300_icr_active->env = env;
        if (env != NULL && d300_icr_active->icu_levels_on
            && d300_icr_active->rearb_selftest) {
            d300_icr_rearb_selftest_live(d300_icr_active);
        }
    }
}

bool d300_icr_is_active(void)
{
    return d300_icr_active != NULL;
}

void d300_icr_sync_reg(unsigned idx, uint8_t raw)
{
    if (d300_icr_active != NULL && idx < D300_ICR_SIZE) {
        d300_icr_write(d300_icr_active, idx, raw, 1);
    }
}
