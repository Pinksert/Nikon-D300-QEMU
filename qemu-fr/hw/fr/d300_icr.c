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
 * 架构边界（如实记）：
 *   - 本模型是默认关的寄存器级观测/钳位层，不接管 fr_request_irq 仲裁
 *     （各设备中断级别仍按既有硬编码，默认路径逐字节零改动）。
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

#define ICR_LEVEL_MIN 16U          /* 软件可编程最低级别号（最高优先级） */
#define ICR_LEVEL_DISABLE 31U      /* 禁用中断（复位值 0x1F） */

typedef struct D300Icr {
    MemoryRegion iomem;
    uint8_t regs[D300_ICR_SIZE];   /* ICR00..ICR63 */
    uint32_t writes;
    uint32_t reads;
    uint32_t clamps;               /* 写入 <16 被钳到 16 的次数 */
} D300Icr;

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

static void d300_icr_reset(void *opaque)
{
    D300Icr *s = opaque;

    memset(s->regs, ICR_LEVEL_DISABLE, sizeof(s->regs));
    s->writes = 0;
    s->reads = 0;
    s->clamps = 0;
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

void d300_add_icr(MachineState *machine)
{
    D300Icr *s = g_new0(D300Icr, 1);
    const char *st = getenv("D300_ICR_SELFTEST");

    d300_icr_reset(s);
    qemu_register_reset(d300_icr_reset, s);
    memory_region_init_io(&s->iomem, NULL, &d300_icr_ops, s,
                          "d300.icr", D300_ICR_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_ICR_BASE, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-ICR: 0x%03x..0x%03x（ICR00..ICR63，FR60 Interrupt "
                  "Control Register，默认关）已建模\n",
                  D300_ICR_BASE, D300_ICR_BASE + D300_ICR_SIZE - 1);
    if (st && st[0] == '1') {
        d300_icr_selftest(s);
    }
}
