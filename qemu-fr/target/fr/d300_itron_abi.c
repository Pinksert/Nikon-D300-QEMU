/*
 * d300_itron_abi.c — µITRON 3.0 / RealOS syscall ABI 与 ErrorCode 语义核对
 *
 * 一手依据：simeonpilgrim/nikon-firmware-tools（Java/Emulator）
 *   FrSysCallEnvironment.java / ITron3.java / ErrorCode.java /
 *   realos-systemcalls.properties，与本地 data/realos-systemcalls.properties
 *   58 条服务号逐条对齐（Round 69 已固化为离线对照）。
 *
 * 关键洞察：R12 在调用前为 signExtend(8, syscallNumber)，返回后为
 * ErrorCode.frValue；二者数值空间重叠（0xFFFFFFEC 既是 REF_TSK 服务号也是
 * E_RSFN 错误码，0xFFFFFFCC 既是 REF_SEM 服务号也是 E_NOEXS 错误码），
 * 故不可仅凭 R12 数值判定语义，须结合调用阶段与寄存器签名。
 *
 * 默认关 D300_ITRON_ABI=1；仅诊断输出、不改客户机内存、不接管内核、
 * 不伪造 IRQ 或上游事件，默认路径逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "d300_itron_abi.h"

typedef struct {
    const char *name;
    uint32_t fr_value;
    int tx_code;
} D300ItronErr;

/* ErrorCode.java 声明顺序（fromFrValue 线性查找首个匹配；NONE=0x11111111
 * 被 8 个错误共用，首个匹配为 E_SYS(-5)）。 */
static const D300ItronErr d300_itron_err_table[] = {
    {"E_OK",       0x00000000u,     0},
    {"E_SYS",      D300_ITRON_ABI_NONE, -5},
    {"E_NOSPT",    0xFFFFFFEFu,    -9},
    {"E_RSFN",     0xFFFFFFECu,   -10},
    {"E_RSATR",    0xFFFFFFE8u,   -11},
    {"E_PAR",      0xFFFFFFDFu,   -17},
    {"E_ID",       0xFFFFFFDDu,   -18},
    {"E_CTX",      0xFFFFFFBBu,   -25},
    {"E_MACV",     D300_ITRON_ABI_NONE, -26},
    {"E_OACV",     D300_ITRON_ABI_NONE, -27},
    {"E_ILUSE",    D300_ITRON_ABI_NONE, -28},
    {"E_NOMEM",    0xFFFFFFF6u,   -33},
    {"E_NOID",     D300_ITRON_ABI_NONE, -34},
    {"E_OBJ",      0xFFFFFFC1u,   -41},
    {"E_NOEXS",    0xFFFFFFCCu,   -42},
    {"E_QOVR",     0xFFFFFFB7u,   -43},
    {"E_RLWAI",    0xFFFFFFAAu,   -49},
    {"E_TMOUT",    0xFFFFFFABu,   -50},
    {"E_DLT",      D300_ITRON_ABI_NONE, -51},
    {"E_CLS",      D300_ITRON_ABI_NONE, -52},
    {"E_WBLK",     D300_ITRON_ABI_NONE, -57},
    {"E_BOVR",     D300_ITRON_ABI_NONE, -58},
    {"E_EMULATOR", 0xFFFFFFFFu,    -1},
};

static const unsigned d300_itron_err_n =
    sizeof(d300_itron_err_table) / sizeof(d300_itron_err_table[0]);

/* realos-systemcalls.properties / data/realos-systemcalls.properties 58 条
 * 服务号 -> 服务名（R12 sign-extended 32-bit 值）。 */
typedef struct {
    uint32_t svc;
    const char *name;
} D300ItronSvc;

static const D300ItronSvc d300_itron_svc_table[] = {
    {0xFFFFFF54u, "sys_trcv_msg"}, {0xFFFFFF55u, "sys_twai_sem"},
    {0xFFFFFF56u, "sys_twai_flg"}, {0xFFFFFF59u, "sys_tget_blf"},
    {0xFFFFFF71u, "sys_rel_blk"},  {0xFFFFFF73u, "sys_get_blk"},
    {0xFFFFFF74u, "sys_ref_mpl"},  {0xFFFFFF94u, "sys_prcv_msg"},
    {0xFFFFFF95u, "sys_preq_sem"}, {0xFFFFFF96u, "sys_pol_flg"},
    {0xFFFFFF98u, "sys_pget_blk"}, {0xFFFFFF99u, "sys_pget_blf"},
    {0xFFFFFFA2u, "sys_act_cyc"},  {0xFFFFFFA3u, "sys_ret_tmr"},
    {0xFFFFFFA4u, "sys_ref_cyc"},  {0xFFFFFFA5u, "sys_ref_alm"},
    {0xFFFFFFA6u, "sys_def_cyc"},  {0xFFFFFFA7u, "sys_def_alm"},
    {0xFFFFFFABu, "sys_dly_tsk"},  {0xFFFFFFACu, "sys_get_tim"},
    {0xFFFFFFADu, "sys_set_tim"},  {0xFFFFFFB1u, "sys_rel_blf"},
    {0xFFFFFFB3u, "sys_get_blf"},  {0xFFFFFFB4u, "sys_ref_mpf"},
    {0xFFFFFFBBu, "sys_ret_int"},  {0xFFFFFFBCu, "sys_ref_ilm"},
    {0xFFFFFFBDu, "sys_chg_ilm"},  {0xFFFFFFC1u, "sys_snd_msg"},
    {0xFFFFFFC3u, "sys_rcv_msg"},  {0xFFFFFFC4u, "sys_ref_mbx"},
    {0xFFFFFFC9u, "sys_sig_sem"},  {0xFFFFFFCBu, "sys_wai_sem"},
    {0xFFFFFFCCu, "sys_ref_sem"},  {0xFFFFFFD0u, "sys_set_flg"},
    {0xFFFFFFD1u, "sys_clr_flg"},  {0xFFFFFFD2u, "sys_wai_flg"},
    {0xFFFFFFD4u, "sys_ref_flg"},  {0xFFFFFFD8u, "sys_can_wup"},
    {0xFFFFFFD9u, "sys_wup_tsk"},  {0xFFFFFFDAu, "sys_slp_tsk"},
    {0xFFFFFFDBu, "sys_tslp_tsk"}, {0xFFFFFFDCu, "sys_frsm_tsk"},
    {0xFFFFFFDDu, "sys_rsm_tsk"},  {0xFFFFFFDFu, "sys_sus_tsk"},
    {0xFFFFFFE1u, "sys_rel_wai"},  {0xFFFFFFE2u, "sys_dis_dsp"},
    {0xFFFFFFE3u, "sys_ena_dsp"},  {0xFFFFFFE4u, "sys_rot_rdq"},
    {0xFFFFFFE5u, "sys_chg_pri"},  {0xFFFFFFE7u, "sys_ter_tsk"},
    {0xFFFFFFE8u, "sys_get_tid"},  {0xFFFFFFE9u, "sys_sta_tsk"},
    {0xFFFFFFEBu, "sys_ext_tsk"},  {0xFFFFFFECu, "sys_ref_tsk"},
    {0xFFFFFFF0u, "sys_get_ver"},  {0xFFFFFFF4u, "sys_ref_sys"},
    {0xFFFFFFF8u, "sys_loc_cpu"},  {0xFFFFFFF9u, "sys_unl_cpu"},
};

static const unsigned d300_itron_svc_n =
    sizeof(d300_itron_svc_table) / sizeof(d300_itron_svc_table[0]);

/* BinaryArithmetics.signExtend(8, syscallNumber) */
uint32_t d300_itron_abi_svc(uint8_t n)
{
    return (uint32_t)(int32_t)(int8_t)n;
}

uint8_t d300_itron_abi_svc_low(uint32_t r12)
{
    return (uint8_t)(r12 & 0xFFu);
}

const char *d300_itron_abi_svc_name(uint32_t r12)
{
    unsigned i;

    for (i = 0; i < d300_itron_svc_n; i++) {
        if (d300_itron_svc_table[i].svc == r12) {
            return d300_itron_svc_table[i].name;
        }
    }
    return NULL;
}

/* ITron3.java 显式声明的 6 个服务号（FrSysCallEnvironment 调用） */
bool d300_itron_abi_is_itron3_svc(uint32_t r12)
{
    switch (r12) {
    case D300_ITRON_ABI_REF_TSK:
    case D300_ITRON_ABI_REF_SEM:
    case D300_ITRON_ABI_REF_FLG:
    case D300_ITRON_ABI_REF_MBX:
    case D300_ITRON_ABI_SET_FLG:
    case D300_ITRON_ABI_CLR_FLG:
        return true;
    default:
        return false;
    }
}

int d300_itron_abi_err_from_fr(uint32_t fr)
{
    unsigned i;

    for (i = 0; i < d300_itron_err_n; i++) {
        if (d300_itron_err_table[i].fr_value == fr) {
            return d300_itron_err_table[i].tx_code;
        }
    }
    return D300_ITRON_ABI_ERR_UNKNOWN;
}

uint32_t d300_itron_abi_err_to_fr(int tx_code)
{
    unsigned i;

    for (i = 0; i < d300_itron_err_n; i++) {
        if (d300_itron_err_table[i].tx_code == tx_code) {
            return d300_itron_err_table[i].fr_value;
        }
    }
    return 0;
}

bool d300_itron_abi_svc_err_overlap(uint32_t r12)
{
    return d300_itron_abi_is_itron3_svc(r12)
        && d300_itron_abi_err_from_fr(r12) != D300_ITRON_ABI_ERR_UNKNOWN;
}

uint32_t d300_itron_abi_pk_robj(void)
{
    return D300_ITRON_ABI_PK_ROBJ;
}

uint16_t d300_itron_abi_int40_opcode(void)
{
    return D300_ITRON_ABI_INT40_OP;
}

uint16_t d300_itron_abi_halt_opcode(void)
{
    return D300_ITRON_ABI_HALT_OP;
}

/* 静态缓存：避免 int #0x40 热路径反复 getenv。 */
static int abi_checked = 0;
static bool abi_on = false;
static bool abi_log = false;

static void d300_itron_abi_init_once(void)
{
    const char *v;

    if (abi_checked) {
        return;
    }
    abi_checked = 1;
    v = getenv("D300_ITRON_ABI");
    abi_on = v != NULL && *v != '\0' && *v != '0';
    v = getenv("D300_ITRON_ABI_LOG");
    abi_log = v != NULL && *v != '\0' && *v != '0';
}

/* 由 fr_eit_ex 在 vec==0x40（int #0x40 syscall）入口调用。
 * 只读 env->r[4..7]/r[12]，不改寄存器或内存，不接管内核。 */
void d300_itron_abi_on_eit(CPUArchState *env, unsigned vec)
{
    uint32_t r12;
    const char *name;
    int err;

    d300_itron_abi_init_once();
    if (!abi_on || !abi_log || !env || vec != 0x40u) {
        return;
    }
    r12 = env->r[12];
    name = d300_itron_abi_svc_name(r12);
    err = d300_itron_abi_err_from_fr(r12);
    qemu_log_mask(LOG_UNIMP,
                  "FR-ITRON-ABI vec=0x%02x pc=0x%08x r12=0x%08x svc=%s "
                  "svc8=0x%02x err_as_fr=%d overlap=%d "
                  "r4=0x%08x r5=0x%08x r6=0x%08x r7=0x%08x\n",
                  vec, (unsigned)env->pc, r12, name ? name : "?",
                  d300_itron_abi_svc_low(r12), err,
                  d300_itron_abi_svc_err_overlap(r12) ? 1 : 0,
                  env->r[4], env->r[5], env->r[6], env->r[7]);
}

void d300_itron_abi_selftest(void)
{
    int fails = 0;
    unsigned i;

    /* 1. INT #0x40 / HALT / BASE / pk_robj */
    if (d300_itron_abi_int40_opcode() != 0x1F40u ||
        d300_itron_abi_halt_opcode() != 0xE0FFu ||
        d300_itron_abi_pk_robj() != 0xFFFFFF20u) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST constants FAIL\n");
    }

    /* 2. signExtend(8, n)：0xEC -> 0xFFFFFFEC，0x40 -> 0x00000040 */
    if (d300_itron_abi_svc(0xEC) != 0xFFFFFFECu ||
        d300_itron_abi_svc(0xD0) != 0xFFFFFFD0u ||
        d300_itron_abi_svc(0x40) != 0x00000040u ||
        d300_itron_abi_svc_low(0xFFFFFFD4u) != 0xD4u) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST signExtend FAIL\n");
    }

    /* 3. ITron3.java 6 个服务号 <-> 本地 58 条 properties 名称 */
    if (!d300_itron_abi_is_itron3_svc(0xFFFFFFECu) ||
        !d300_itron_abi_is_itron3_svc(0xFFFFFFCCu) ||
        !d300_itron_abi_is_itron3_svc(0xFFFFFFD4u) ||
        !d300_itron_abi_is_itron3_svc(0xFFFFFFC4u) ||
        !d300_itron_abi_is_itron3_svc(0xFFFFFFD0u) ||
        !d300_itron_abi_is_itron3_svc(0xFFFFFFD1u) ||
        d300_itron_abi_is_itron3_svc(0xFFFFFFD2u)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST svc set FAIL\n");
    }

    /* 4. ErrorCode.fromFrValue 关键码（含 E_OK / E_PAR / E_NOEXS / E_TMOUT） */
    if (d300_itron_abi_err_from_fr(0x00000000u) != 0 ||
        d300_itron_abi_err_from_fr(0xFFFFFFDFu) != -17 ||
        d300_itron_abi_err_from_fr(0xFFFFFFCCu) != -42 ||
        d300_itron_abi_err_from_fr(0xFFFFFFABu) != -50 ||
        d300_itron_abi_err_from_fr(0xFFFFFFFFu) != -1 ||
        d300_itron_abi_err_from_fr(0x12345678u)
            != D300_ITRON_ABI_ERR_UNKNOWN) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST fromFrValue FAIL\n");
    }

    /* 5. NONE=0x11111111 线性首匹配 = E_SYS(-5)，而非后续 E_MACV 等 */
    if (d300_itron_abi_err_from_fr(D300_ITRON_ABI_NONE) != -5 ||
        d300_itron_abi_err_to_fr(-5) != D300_ITRON_ABI_NONE ||
        d300_itron_abi_err_to_fr(-999) != 0) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST NONE first-match FAIL\n");
    }

    /* 6. R12 服务号/错误码数值空间重叠反事实（非恒真） */
    if (!d300_itron_abi_svc_err_overlap(0xFFFFFFECu) ||
        !d300_itron_abi_svc_err_overlap(0xFFFFFFCCu) ||
        d300_itron_abi_svc_err_overlap(0xFFFFFFD0u) ||
        d300_itron_abi_svc_err_overlap(0xFFFFFFD2u)) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST overlap FAIL\n");
    }

    /* 7. 全表 23 条 ErrorCode 的 fr <-> tx 往返（NONE 组按首个 tx 校验） */
    for (i = 0; i < d300_itron_err_n; i++) {
        int got = d300_itron_abi_err_from_fr(d300_itron_err_table[i].fr_value);
        int exp = d300_itron_err_table[i].tx_code;
        if (d300_itron_err_table[i].fr_value == D300_ITRON_ABI_NONE) {
            if (got != -5) {
                fails++;
            }
        } else if (got != exp ||
                   d300_itron_abi_err_to_fr(exp)
                       != d300_itron_err_table[i].fr_value) {
            fails++;
        }
    }
    if (d300_itron_abi_err_to_fr(-17) != 0xFFFFFFDFu ||
        d300_itron_abi_err_to_fr(-42) != 0xFFFFFFCCu) {
        fails++;
    }

    /* 8. 58 条 RealOS syscall 服务号表完整且关键服务名对齐 */
    if (d300_itron_svc_n != 58 ||
        d300_itron_abi_svc_name(0xFFFFFFD0u) == NULL ||
        d300_itron_abi_svc_name(0xFFFFFFD2u) == NULL ||
        d300_itron_abi_svc_name(0xFFFFFFE9u) == NULL ||
        d300_itron_abi_svc_name(0x00000040u) != NULL) {
        fails++;
        qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST svc58 table FAIL\n");
    }

    qemu_log_mask(LOG_UNIMP, "FR-ITRON-ABI-TEST %s (fails=%d)\n",
                  fails == 0 ? "PASS" : "FAIL", fails);
}
