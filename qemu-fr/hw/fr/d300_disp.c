/*
 * d300_disp.c —— 两个"调度相关"的硬件寄存器替身（docs §49）
 *
 * 这两块不是我们发明的语义，是从 frbox 已有的三条证据链搬过来的
 * （docs/03-frbox.md §7.7 "原生调度"）：frbox 在 Python 侧把这两块建出来之后，
 * 任务才第一次真正换起来；我们 QEMU 侧一直没有，所以内核的调度器读到的
 * "最高优先级"永远是错的。
 *
 * ① 直接页 0x44：**请求调度**寄存器（只写不读）
 *      内核要换任务时：ldi:8 #1,r13 / dmovb @0x44（普通内存写，不是 int）
 *      固件从不读它 ⇒ 只能是硬件：写非 0 = 挂一条 vec 0x3F。
 *      写 0 = 撤销（旧版 frbox 只置不清，结果撤销掉的请求会在下一次开中断时
 *      被当成真请求受理，见 dev_dispatch.py 的 V40 注释）。
 *      向量级别取固件自己写进 ICR 的值 0x1E（48 个 ICR 里最低，调度器本该最低）。
 *
 * ② 0x3F4 写位图 / 0x3FC 读优先级号：**硬件优先级编码器**
 *      调度器 0x40E18 那类代码：把就绪位图写到 0x3F4，再从 0x3FC 读回一个号，
 *      乘 8 当就绪队列数组（13 条 × 8 字节）的下标。
 *      所以读回值必须是"最高优先级号" = 前导零个数 = 32 − bit_length(位图)。
 *      实测：0x50800000 → 1、0x80000000 → 0、0x00000001 → 31、0 → 32。
 *      少了这一环，调度器读回的是自己写进去的位图（一个天文数字）→ 下标越界。
 *
 * 默认**不建**（D300_DISPATCH=1 才建）：建了会改客户机读 0x3FC 的结果，
 * 既有 35/35 闸门必须保持不动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "cpu.h"

#include "d300_disp.h"

#define DISP_VEC   0x3F
#define DISP_LEVEL 0x1E

typedef struct D300Disp {
    MemoryRegion req_iomem;     /* 0x44 */
    MemoryRegion prio_iomem;    /* 0x3F4..0x3FF */
    CPUArchState *env;
    uint8_t latch;              /* 请求锁存 */
    uint8_t bmp[4];             /* 位图（大端） */
    uint32_t req_count;
    uint32_t prio_lookups;
} D300Disp;

/* ---- 0x44 ---- */

static uint64_t d300_disp_req_read(void *opaque, hwaddr off, unsigned size)
{
    D300Disp *s = opaque;

    return s->latch;
}

static void d300_disp_req_write(void *opaque, hwaddr off, uint64_t val,
                                unsigned size)
{
    D300Disp *s = opaque;

    if (val & 0xFF) {
        s->latch = 1;
        s->req_count++;
        /* 真硬件语义：锁存 + 请求；能不能受理由 ILM 决定（见 fr_request_irq） */
        if (s->env) {
            fr_request_irq(s->env, DISP_VEC, DISP_LEVEL);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-DISP: 请求调度 #%u（写 0x44=%u）\n",
                      s->req_count, (unsigned)(val & 0xFF));
    } else {
        s->latch = 0;           /* 撤销，别再让旧请求活到下一次开中断 */
        if (s->env) {
            fr_cancel_irq(s->env, DISP_VEC);
        }
        qemu_log_mask(LOG_UNIMP, "FR-DISP: 撤销调度请求\n");
    }
}

static const MemoryRegionOps d300_disp_req_ops = {
    .read = d300_disp_req_read,
    .write = d300_disp_req_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

/* ---- 0x3F4 / 0x3FC ---- */

static uint32_t d300_prio_of(const uint8_t bmp[4])
{
    uint32_t w = ((uint32_t)bmp[0] << 24) | ((uint32_t)bmp[1] << 16) |
                 ((uint32_t)bmp[2] << 8) | bmp[3];

    /*
     * 调度器要的是**前导零个数**（0x40E18 拿它 ×8 当就绪队列下标）。
     * 旧写法 `32 - clz32(w)` 是"最高位位置"（bit_length），两边差得很远：
     * 0x50800000 期望 1 实得 31、0x00000001 期望 31 实得 1，
     * 只有 w=0 和 w=0x8000 两个点碰巧相同。clz32(0) 本来就返回 32，无需特判。
     */
    return (uint32_t)clz32(w);
}

static uint64_t d300_disp_prio_read(void *opaque, hwaddr off, unsigned size)
{
    D300Disp *s = opaque;
    uint32_t prio = d300_prio_of(s->bmp);
    uint8_t b[4];
    uint64_t v = 0;
    unsigned i;

    b[0] = prio >> 24; b[1] = prio >> 16; b[2] = prio >> 8; b[3] = prio;

    /*
     * 窗口 12 字节：0..3 = 32 位就绪位图、4..7 = 空洞、8..11 = 优先级回读（0x3FC）。
     * 位图只有 bmp[4]，**读也要边界检查**：旧实现 `off < 8` 直接 bmp[off+i]，
     * 客户机 `ld @0x3F8`（off=4,size=4）会读到紧邻的 req_count/prio_lookups，
     * 把模型内部计数当成寄存器值返回。写路径一直有守卫，读路径漏了。
     */
    if (off + size > 12) {
        return 0;
    }
    if (off < 4) {
        if (off + size > 4) {
            return 0;
        }
        for (i = 0; i < size; i++) {
            v = (v << 8) | s->bmp[off + i];
        }
        return v;
    }
    if (off < 8) {
        return 0;                   /* 空洞：读回 0 */
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | b[off - 8 + i];
    }
    s->prio_lookups++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-DISP: 优先级查询 #%u：位图 0x%02x%02x%02x%02x → %u\n",
                  s->prio_lookups, s->bmp[0], s->bmp[1], s->bmp[2], s->bmp[3],
                  prio);
    return v;
}

static void d300_disp_prio_write(void *opaque, hwaddr off, uint64_t val,
                                 unsigned size)
{
    D300Disp *s = opaque;
    unsigned i;

    /*
     * 只接受位图那 4 个字节。旧守卫是 `off + size > 8`，于是客户机写 0x3F8
     * （off=4,size=4）会写 bmp[4..7] —— **越界写**紧邻的 req_count/prio_lookups。
     */
    if (off + size > 4) {
        return;
    }
    for (i = 0; i < size; i++) {
        s->bmp[off + size - 1 - i] = (val >> (8 * i)) & 0xFF;
    }
}

static const MemoryRegionOps d300_disp_prio_ops = {
    .read = d300_disp_prio_read,
    .write = d300_disp_prio_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_disp_reset(void *opaque)
{
    D300Disp *s = opaque;

    s->latch = 0;
    memset(s->bmp, 0, sizeof(s->bmp));
    s->req_count = 0;
    s->prio_lookups = 0;
    if (s->env) {
        fr_cancel_irq(s->env, DISP_VEC);
    }
}

void d300_add_disp(MachineState *machine, CPUArchState *env)
{
    D300Disp *s = g_new0(D300Disp, 1);

    s->env = env;
    qemu_register_reset(d300_disp_reset, s);

    memory_region_init_io(&s->req_iomem, NULL, &d300_disp_req_ops, s,
                          "d300.disp.req", 1);
    memory_region_add_subregion(get_system_memory(), D300_DISP_REQ, &s->req_iomem);

    memory_region_init_io(&s->prio_iomem, NULL, &d300_disp_prio_ops, s,
                          "d300.disp.prio", 12);
    memory_region_add_subregion(get_system_memory(), D300_DISP_PRIO,
                                &s->prio_iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-DISP: 0x%03x（请求调度）+ 0x%03x（优先级编码器）已建模\n",
                  D300_DISP_REQ, D300_DISP_PRIO);
}

/* =========================================================================
 * Round 72：FR60 Bit Search Module（BSM）—— 默认关 D300_A_BSM=1
 *
 * 一手依据：docs/d300-open-source-references.md 第一梯队 Infineon FR60
 * MB91460/MB91470/480 Series Hardware Manual「Bit Search Module」（Ch.8 /
 * Ch.28），四寄存器布局与 MB91460A/91460K 数据手册内存映射一致：
 *   0x3F0 BSD0 [W]   0 检测：从 MSB 找首个 0 的位置
 *   0x3F4 BSD1 [R/W] 写=1 检测（从 MSB 找首个 1 的位置）；
 *                    读=BSD1 内部状态保存/恢复（中断上下文保存恢复用）
 *   0x3F8 BSDC [W]   变化点检测：从 MSB 找首个相邻位变化（0→1 或 1→0）位置
 *   0x3FC BSRR [R]   检测结果寄存器（只读，写无效；读最近一次检测结果）
 * 返回值 = 从 MSB(bit31, 位置 0) 起的序号 0..31；未检出 = 32。
 *
 * 与既有 d300_disp.c 的关系：固件实测的「0x3F4 写就绪位图 → 0x3FC 读回
 * 前导零个数」正是 BSD1(1 检测) → BSRR 通道（clz32(位图) 与手册 1 检测
 * 执行样例 0x20000000→2、0x01234567→7、0x0003FFFF→14、0x00000001→31、
 * 0x00000000→32 逐条一致）。本轮把这一「替身」正式锚定到一手 BSM 规格，
 * 并补齐 0 检测与变化点检测；BSD1 读回保存/恢复语义按手册实现。
 *
 * 字节视图边界（如实记）：手册要求 32 位字访问，D300 固件按字节/半字访问
 * 0x3F0..0x3FF（沿用 R71 字节视图口径）；四个 32 位检测寄存器共用 4 字节
 * 影子（按写入窗口分别触发检测），未做硅级验证。Round 248 通过 Cypress/
 * Infineon AN205373（FR, MB91460, Bit Search）§2.2–§3.1 确证 BSDC 口径为
 * 「从 MSB 向 LSB 扫描首个 0→1 或 1→0 的相邻位变化，变化位的 MSB 序号为
 * 1..31，无变化=32（0x20）」；同一文档给出 BSD1 保存/恢复序列，设备级
 * 一致性自检在该轮以默认关 D300_A_BSM_CONFORM=1 增补（不影响既有 R72
 * 自检与默认路径）。
 *
 * 默认关：D300_A_BSM=1 时才建，且与 D300_A_DISPATCH 互斥（0x3F4..0x3FF
 * 区域重叠）；默认路径逐字节零改动。
 */
#define D300_BSM_BASE 0x000003F0
#define D300_BSM_SIZE 0x10
#define D300_BSM_BSD0 0x0             /* 0x3F0 */
#define D300_BSM_BSD1 0x4             /* 0x3F4 */
#define D300_BSM_BSDC 0x8             /* 0x3F8 */
#define D300_BSM_BSRR 0xC             /* 0x3FC */

typedef struct D300Bsm {
    MemoryRegion iomem;
    uint32_t result;                  /* BSRR：最近一次检测结果 0..32 */
    uint32_t saved;                   /* BSD1 读回的内部状态（保存/恢复） */
    uint32_t bsd0_latch;              /* BSD0 写锁存（仅诊断） */
    uint32_t bsd1_latch;              /* BSD1 写锁存（仅诊断） */
    uint32_t bsdc_latch;              /* BSDC 写锁存（仅诊断） */
    uint32_t detections;
    uint32_t reads;
} D300Bsm;

/* 纯函数：0 检测 = 从 MSB 找首个 0 的位置；全 1 → clz32(0)=32。
 * 手册样例：0xFFFFF000→20、0xF849E0AA→5、0x8002AAAA→1、0xFFFFFFFF→32。 */
static uint32_t d300_bsm_detect_zero(uint32_t data)
{
    return (uint32_t)clz32(~data);
}

/* 纯函数：1 检测 = 从 MSB 找首个 1 的位置（前导零个数）；全 0 → 32。
 * 手册样例：0x20000000→2、0x01234567→7、0x0003FFFF→14、0x00000001→31、
 * 0x00000000→32；与 d300_prio_of() 的 clz32 口径完全一致。 */
static uint32_t d300_bsm_detect_one(uint32_t data)
{
    return (uint32_t)clz32(data);
}

/* 纯函数：变化点检测 = 从 MSB 向 LSB 扫描首个相邻位变化（0→1 或 1→0）。
 * 按 AN205373 §2.2.3/§2.3 与 MB91460 Ch.28 §5.3 的字面口径，依次比较
 * bit i 与 bit(i-1)（i=31..1）：首次不同时返回较低位 bit(i-1) 自 MSB
 * 起的位置 32-i，范围 1..31；全 0/全 1 无变化返回 32（0x20）。
 * 等价于扫描 (data^(data>>1)) 的最高置位，但不依赖 bit31 屏蔽技巧。 */
static uint32_t d300_bsm_detect_change(uint32_t data)
{
    uint32_t diff = (data ^ (data >> 1)) & 0x7FFFFFFFu;
    int i;

    if (diff == 0) {
        return 32;
    }
    for (i = 31; i >= 1; i--) {
        uint32_t hi = (data >> i) & 1u;
        uint32_t lo = (data >> (i - 1)) & 1u;

        if (hi != lo) {
            return (uint32_t)(32 - i);
        }
    }
    return 32;
}

static uint64_t d300_bsm_read(void *opaque, hwaddr off, unsigned size)
{
    D300Bsm *s = opaque;
    uint32_t v = 0;
    unsigned i;

    if (off + size > D300_BSM_SIZE) {
        return 0;
    }
    /* BSD0/BSDC 为只写，读回未定义 → 返回 0；BSD1(4..7) 读回保存的内部
     * 状态；BSRR(12..15) 读回检测结果。按字节视图从 32 位值取对应字节
     * （大端）。四个窗口均不得跨 4 字节边界读。 */
    if (off >= D300_BSM_BSD1 && off < D300_BSM_BSD1 + 4) {
        unsigned idx = (unsigned)(off - D300_BSM_BSD1);
        if (idx + size > 4) {
            return 0;
        }
        for (i = 0; i < size; i++) {
            v = (v << 8) | ((s->saved >> (8 * (3 - idx - i))) & 0xFFu);
        }
        s->reads++;
        return v;
    }
    if (off >= D300_BSM_BSRR && off < D300_BSM_BSRR + 4) {
        unsigned idx = (unsigned)(off - D300_BSM_BSRR);
        if (idx + size > 4) {
            return 0;
        }
        for (i = 0; i < size; i++) {
            v = (v << 8) | ((s->result >> (8 * (3 - idx - i))) & 0xFFu);
        }
        s->reads++;
        return v;
    }
    return 0;                   /* BSD0 / BSDC：只写，读回未定义 */
}

static void d300_bsm_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Bsm *s = opaque;
    uint32_t data = 0;
    unsigned i;

    if (off + size > D300_BSM_SIZE) {
        return;
    }
    /* 仅接受 32 位窗口内的写；按字节视图组装 32 位写入字（大端）。
     * 手册要求 32 位字访问；这里按字节/半字/字统一组装，见文件头边界说明。 */
    if (off < D300_BSM_BSD0 + 4) {
        unsigned idx = (unsigned)off;
        if (idx + size > 4) {
            return;
        }
        for (i = 0; i < size; i++) {
            data |= (uint32_t)((val >> (8 * (size - 1 - i))) & 0xFFu)
                    << (8 * (3 - idx - i));
        }
        s->bsd0_latch = data;
        s->result = d300_bsm_detect_zero(data);
    } else if (off < D300_BSM_BSD1 + 4) {
        unsigned idx = (unsigned)(off - D300_BSM_BSD1);
        if (idx + size > 4) {
            return;
        }
        for (i = 0; i < size; i++) {
            data |= (uint32_t)((val >> (8 * (size - 1 - i))) & 0xFFu)
                    << (8 * (3 - idx - i));
        }
        s->bsd1_latch = data;
        s->saved = data;
        s->result = d300_bsm_detect_one(data);
    } else if (off < D300_BSM_BSDC + 4) {
        unsigned idx = (unsigned)(off - D300_BSM_BSDC);
        if (idx + size > 4) {
            return;
        }
        for (i = 0; i < size; i++) {
            data |= (uint32_t)((val >> (8 * (size - 1 - i))) & 0xFFu)
                    << (8 * (3 - idx - i));
        }
        s->bsdc_latch = data;
        s->result = d300_bsm_detect_change(data);
    } else {
        return;                 /* BSRR 只读，写无效 */
    }
    s->detections++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-BSM: BSD%c data=0x%08x → BSRR=%u (#%u)\n",
                  off < 4 ? '0' : (off < 8 ? '1' : 'C'), data,
                  (unsigned)s->result, (unsigned)s->detections);
}

static const MemoryRegionOps d300_bsm_ops = {
    .read = d300_bsm_read,
    .write = d300_bsm_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_bsm_reset(void *opaque)
{
    D300Bsm *s = opaque;

    s->result = 32;             /* 复位态：未检出 */
    s->saved = 0;
    s->bsd0_latch = 0;
    s->bsd1_latch = 0;
    s->bsdc_latch = 0;
    s->detections = 0;
    s->reads = 0;
}

/* 设备级自检（默认关 D300_A_BSM_SELFTEST=1）：
 * 通过真实 MMIO 读写函数重放 FR60 MB91460 Ch.28 手册执行样例，逐条输出
 * FR-BSM-TEST 行供离线探针对照。跑完复位恢复状态，不干扰客户机。
 * 手册 0 检测样例：0xFFFFF000→20、0xF849E0AA→5、0x8002AAAA→1、0xFFFFFFFF→32
 * 手册 1 检测样例：0x20000000→2、0x01234567→7、0x0003FFFF→14、
 *                  0x00000001→31、0x00000000→32（与既有 d300_prio_of 一致） */
typedef struct BsmVec {
    const char *mode;
    hwaddr off;
    uint32_t data;
    uint32_t expect;
} BsmVec;

static const BsmVec bsm_selftest_vec[] = {
    { "BSD0", D300_BSM_BSD0, 0xFFFFF000u, 20 },
    { "BSD0", D300_BSM_BSD0, 0xF849E0AAu, 5 },
    { "BSD0", D300_BSM_BSD0, 0x8002AAAAu, 1 },
    { "BSD0", D300_BSM_BSD0, 0xFFFFFFFFu, 32 },
    { "BSD1", D300_BSM_BSD1, 0x20000000u, 2 },
    { "BSD1", D300_BSM_BSD1, 0x01234567u, 7 },
    { "BSD1", D300_BSM_BSD1, 0x0003FFFFu, 14 },
    { "BSD1", D300_BSM_BSD1, 0x00000001u, 31 },
    { "BSD1", D300_BSM_BSD1, 0x00000000u, 32 },
    { "BSD1", D300_BSM_BSD1, 0x50800000u, 1 },  /* 既有 d300_disp 固件实测 */
    { "BSD1", D300_BSM_BSD1, 0x80000000u, 0 },  /* 既有 d300_disp 固件实测 */
    { "BSDC", D300_BSM_BSDC, 0x00000000u, 32 }, /* 无变化 */
    { "BSDC", D300_BSM_BSDC, 0xFFFFFFFFu, 32 }, /* 无变化 */
};

static void d300_bsm_selftest(D300Bsm *s)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(bsm_selftest_vec); i++) {
        const BsmVec *v = &bsm_selftest_vec[i];
        uint64_t got;

        d300_bsm_write(s, v->off, v->data, 4);
        got = d300_bsm_read(s, D300_BSM_BSRR, 4);
        qemu_log_mask(LOG_UNIMP,
                      "FR-BSM-TEST: %s data=0x%08x bsrr=%u expect=%u %s\n",
                      v->mode, v->data, (unsigned)got, (unsigned)v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
    d300_bsm_reset(s);
}

/* Round 248 设备级一致性自检（默认关 D300_A_BSM_CONFORM=1，需 D300_A_BSM=1）：
 * 以真实 MMIO 读写函数重放 AN205373 §2.3/§3.1 与手册 §5.3 口径：
 *  1) 8 条 BSDC 变化点向量（含 0/全 1 无变化→32、边界变化→1、LSB 变化→31）；
 *  2) AN205373 §3.1 样例 Data={0x12340000,0xFFAA5500,0xFFF3230F} 三模式结果，
 *     及 ISR 用 0xFEDCBA98 打断后写回 BSD1 保存值恢复 1 检测结果；
 *  3) 非平凡保存/恢复：BSD1 0x0F000000→4，经 BSD0 32 与 BSDC 31 后写回仍→4，
 *     且 BSD0/BSDC 不改写 BSD1 读回值；
 *  4) BSRR/BSD1 的大端字节视图读回。
 * 每条输出 FR-BSM-CONFORM 行，跑完复位不干扰客户机；默认不执行。 */
static void d300_bsm_conform(D300Bsm *s)
{
    static const struct {
        uint32_t data;
        uint32_t expect;
    } change_vec[] = {
        { 0x00000000u, 32 },        /* 无变化 */
        { 0xFFFFFFFFu, 32 },        /* 无变化 */
        { 0x80000000u, 1 },         /* 1→0 首个变化位位置 1 */
        { 0x7FFFFFFFu, 1 },         /* 0→1 首个变化位位置 1 */
        { 0xFFFFFFFEu, 31 },        /* 仅 LSB 变化 → 31，非 32 也非 0 */
        { 0x00FFFFFFu, 8 },         /* 0→1 边界 bit23 → 位置 8 */
        { 0xFFFF0000u, 16 },        /* 1→0 边界 bit15 → 位置 16 */
        { 0x12340000u, 3 },         /* 0→1 边界 bit28 → 位置 3 */
    };
    unsigned fails = 0;
    unsigned total = 0;
    size_t i;
    uint64_t got;
    uint32_t saved;
    uint32_t r0, r1, r2, r3, r4;
    uint32_t restored;
    uint8_t bsr_bytes[4];
    uint8_t bsd1_bytes[4];
    int j;
    bool ok;

    d300_bsm_reset(s);
    for (i = 0; i < ARRAY_SIZE(change_vec); i++) {
        d300_bsm_write(s, D300_BSM_BSDC, change_vec[i].data, 4);
        got = d300_bsm_read(s, D300_BSM_BSRR, 4);
        total++;
        if (got != change_vec[i].expect) {
            fails++;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-BSM-CONFORM: kind=change data=0x%08x bsrr=%u "
                      "expect=%u %s\n",
                      change_vec[i].data, (unsigned)got,
                      (unsigned)change_vec[i].expect,
                      got == change_vec[i].expect ? "PASS" : "FAIL");
    }

    /* AN205373 §3.1：应用样例 + ISR 打断后写回 BSD1 恢复先前结果。 */
    d300_bsm_reset(s);
    d300_bsm_write(s, D300_BSM_BSD0, 0x12340000u, 4);
    r0 = (uint32_t)d300_bsm_read(s, D300_BSM_BSRR, 4);
    d300_bsm_write(s, D300_BSM_BSD1, 0xFFAA5500u, 4);
    r1 = (uint32_t)d300_bsm_read(s, D300_BSM_BSRR, 4);
    d300_bsm_write(s, D300_BSM_BSDC, 0xFFF3230Fu, 4);
    r2 = (uint32_t)d300_bsm_read(s, D300_BSM_BSRR, 4);
    saved = (uint32_t)d300_bsm_read(s, D300_BSM_BSD1, 4);
    d300_bsm_write(s, D300_BSM_BSDC, 0xFEDCBA98u, 4);
    r3 = (uint32_t)d300_bsm_read(s, D300_BSM_BSRR, 4);
    d300_bsm_write(s, D300_BSM_BSD1, saved, 4);
    r4 = (uint32_t)d300_bsm_read(s, D300_BSM_BSRR, 4);
    ok = (r0 == 0 && r1 == 0 && r2 == 12 && r3 == 7 && r4 == 0);
    total++;
    if (!ok) {
        fails++;
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-BSM-CONFORM: kind=an_seq r0=%u r1=%u r2=%u r3=%u r4=%u "
                  "saved=0x%08x %s\n",
                  r0, r1, r2, r3, r4, saved, ok ? "PASS" : "FAIL");

    /* 非平凡保存/恢复：区分 BSD1 原结果 4 与打断者 BSDC 结果 31。 */
    d300_bsm_reset(s);
    d300_bsm_write(s, D300_BSM_BSD1, 0x0F000000u, 4);
    saved = (uint32_t)d300_bsm_read(s, D300_BSM_BSD1, 4);
    d300_bsm_write(s, D300_BSM_BSD0, 0xFFFFFFFFu, 4);
    d300_bsm_write(s, D300_BSM_BSDC, 0xFFFFFFFEu, 4);
    r3 = (uint32_t)d300_bsm_read(s, D300_BSM_BSRR, 4);
    d300_bsm_write(s, D300_BSM_BSD1, saved, 4);
    restored = (uint32_t)d300_bsm_read(s, D300_BSM_BSRR, 4);
    r4 = (uint32_t)d300_bsm_read(s, D300_BSM_BSD1, 4);
    ok = (saved == 0x0F000000u && r3 == 31 && restored == 4 &&
          r4 == 0x0F000000u);
    total++;
    if (!ok) {
        fails++;
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-BSM-CONFORM: kind=restore saved=0x%08x interrupted=%u "
                  "restored=%u readback=0x%08x %s\n",
                  saved, r3, restored, r4, ok ? "PASS" : "FAIL");

    /* 大端字节视图：BSRR=31、BSD1=1 的 4 个字节逐字节读回。 */
    d300_bsm_reset(s);
    d300_bsm_write(s, D300_BSM_BSD1, 0x00000001u, 4);
    for (j = 0; j < 4; j++) {
        bsr_bytes[j] = (uint8_t)d300_bsm_read(s, D300_BSM_BSRR + (hwaddr)j, 1);
        bsd1_bytes[j] = (uint8_t)d300_bsm_read(s, D300_BSM_BSD1 + (hwaddr)j, 1);
    }
    ok = (bsr_bytes[0] == 0 && bsr_bytes[1] == 0 && bsr_bytes[2] == 0 &&
          bsr_bytes[3] == 31 && bsd1_bytes[0] == 0 && bsd1_bytes[1] == 0 &&
          bsd1_bytes[2] == 0 && bsd1_bytes[3] == 1);
    total++;
    if (!ok) {
        fails++;
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-BSM-CONFORM: kind=byteview bsrr=%02x%02x%02x%02x "
                  "bsd1=%02x%02x%02x%02x %s\n",
                  bsr_bytes[0], bsr_bytes[1], bsr_bytes[2], bsr_bytes[3],
                  bsd1_bytes[0], bsd1_bytes[1], bsd1_bytes[2], bsd1_bytes[3],
                  ok ? "PASS" : "FAIL");

    qemu_log_mask(LOG_UNIMP,
                  "FR-BSM-CONFORM: RESULT %s fails=%u total=%u\n",
                  fails == 0 ? "PASS" : "FAIL", fails, total);
    d300_bsm_reset(s);
}

void d300_add_bsm(MachineState *machine)
{
    D300Bsm *s = g_new0(D300Bsm, 1);
    const char *st = getenv("D300_A_BSM_SELFTEST");
    const char *cf = getenv("D300_A_BSM_CONFORM");

    d300_bsm_reset(s);
    qemu_register_reset(d300_bsm_reset, s);
    memory_region_init_io(&s->iomem, NULL, &d300_bsm_ops, s,
                          "d300.bsm", D300_BSM_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_BSM_BASE, &s->iomem);

    qemu_log_mask(LOG_UNIMP,
                  "FR-BSM: 0x%03x(BSD0)/0x%03x(BSD1)/0x%03x(BSDC)/0x%03x(BSRR) "
                  "已建模（FR60 Bit Search Module，默认关）\n",
                  D300_BSM_BASE + D300_BSM_BSD0, D300_BSM_BASE + D300_BSM_BSD1,
                  D300_BSM_BASE + D300_BSM_BSDC, D300_BSM_BASE + D300_BSM_BSRR);
    if (st && st[0] == '1') {
        d300_bsm_selftest(s);
    }
    if (cf && cf[0] == '1') {
        d300_bsm_conform(s);
    }
}
