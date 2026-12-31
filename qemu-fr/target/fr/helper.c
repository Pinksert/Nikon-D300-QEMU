/*
 * FR30/FR60 异常与中断
 *
 * 压栈顺序严格照 emu/fr_emu.py:305-333（Fr.eit）：
 *   旧 PS 先入系统栈，然后 PC；栈顶是 PC，reti 先弹 PC 再弹 PS。
 *   向量槽 = TBR + (255 - vec) * 4（倒序表，实测自 D300 两段固件）。
 *   进中断一律切到 SSP（S=0），并把原 USP 存回 dr[3]。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"   /* error_report：poke-set 超 8 组要吵出来 */
#include "cpu.h"
#include "fr_ops.h"
#include "fr_div.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "exec/address-spaces.h"
#include "exec/memory.h"
#include "exec/helper-proto.h"
#include "d300_itron_flg.h"

static bool fr_env_on(const char *name)
{
    const char *v = getenv(name);

    return v != NULL && *v != '\0' && *v != '0';
}

/* ---- helper 跨调用运行态（CPU 复位时由 fr_helpers_reset() 清零） ----
 *
 * 从各 HELPER 函数内的 static 提到文件作用域，便于统一复位。
 * 只清"运行态"：配置解析结果（fr_evtat_parsed/n_ev/step/id/bits、
 * fr_evt2_vecs/n_vecs、poke/regset 的 parsed/set_* 等）是命令行配置缓存，
 * 复位保留不重解析；另有日志计数与诊断开关探测缓存也不清。
 * 所有相关属性默认关闭，fr_helpers_reset() 对默认基线行为无影响。
 */
static bool fr_evtat_parsed;
static uint32_t fr_evtat_n_ev;
static uint64_t fr_evtat_ev_step[8];
static uint32_t fr_evtat_ev_id[8], fr_evtat_ev_bits[8];
static bool fr_evtat_ev_done[8];

static uint8_t fr_evt2_vecs[16];
static int fr_evt2_n_vecs, fr_evt2_idx;

void fr_irq_reset_state(void);
void fr_live_cmd_reset_state(void);
static uint32_t fr_logw_last_addr, fr_logw_last_val;
static int fr_logw_inited;

/* Round 122：非扰动写监视（`fr-cpu.stw-*`）已打印行数与截断标记 */
static uint32_t fr_stw_count;
static int fr_stw_over;

static int fr_dumpmem_done;


void fr_helpers_reset(void);

void fr_helpers_reset(void)
{
    /* evtat：保留排程解析结果，只清"已投递"标记，复位后可重新投递 */
    memset(fr_evtat_ev_done, 0, sizeof(fr_evtat_ev_done));

    /* evt2：保留 vecs/n_vecs 解析缓存，轮转相位回到 0 */
    fr_evt2_idx = 0;

    fr_irq_reset_state();
    /* logw：复位后首条观察值重新打印 */
    fr_logw_last_addr = 0;
    fr_logw_last_val = 0;
    fr_logw_inited = 0;

    /* stw：写监视行计数复位（配置 stw_addr/stw_len/stw_max 保留） */
    fr_stw_count = 0;
    fr_stw_over = 0;

    /* dumpmem：清一次性转储标记，复位后可再次转储 */
    fr_dumpmem_done = 0;

    /*
     * live_cmd：只清节流状态（复位后首轮立即轮询、错误可立即上报），
     * 故意保留 fr_live_last/fr_live_last_len —— 当前命令文件内容若与复位前
     * 相同仍视为"已执行过"不重复应用（前端每次更新都会写递增 seq/ts 注释头，
     * 内容变化时照常触发）；确需复位后重放同一文件内容时由前端重写文件即可。
     */
    fr_live_cmd_reset_state();
}

void HELPER(fr_illegal)(CPUArchState *env)
{
    CPUState *cs = env_cpu(env);

    qemu_log_mask(LOG_GUEST_ERROR,
                  "FR: 未实现/非法指令 @0x%08x（阶段 1 骨架，语义在阶段 2 补齐）\n",
                  env->pc);
    cs->halted = 1;
    cs->exception_index = EXCP_HLT;
    cpu_loop_exit(cs);
}

/*
 * 该函数的强符号由 hw/fr/d300_ui.c 提供（vram 模式下同步固件帧缓冲到显示表面
 * 并导出）。这里只留弱符号空实现，target/fr 不依赖 hw 头文件。
 */
void d300_ui_vram_on_stop(void);
__attribute__((weak)) void d300_ui_vram_on_stop(void)
{
}

/*
 * 快照导出：字段与 tools/parity_baseline.py 的 snapshot() 一一对应，
 * 这样 tools/parity_diff.py 可以直接拿两份 JSON 逐字段比。
 *
 * steps 用的是 insn_count（translate.c 每条指令自增），语义等价于
 * frbox 的 cpu.steps；探针插在自增之前，所以不含目标那条指令本身。
 */
void HELPER(fr_dump)(CPUArchState *env, uint32_t pc)
{
    const char *path = env->dump_file;
    FILE *f = path ? fopen(path, "w") : stderr;
    uint32_t ps = env->ps;
    int i;

    if (!f) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "FR: 打不开快照文件 %s，改写到 stderr\n", path);
        f = stderr;
    }

    fprintf(f, "{\n");
    fprintf(f, "  \"firmware\": \"qemu-system-fr\",\n");
    fprintf(f, "  \"stop_pc\": %" PRIu32 ",\n", env->dump_at);
    fprintf(f, "  \"steps\": %" PRIu64 ",\n", env->insn_count);
    fprintf(f, "  \"pc\": %" PRIu32 ",\n", pc);
    fprintf(f, "  \"r\": [");
    for (i = 0; i < 16; i++) {
        fprintf(f, "%s%" PRIu32, i ? ", " : "", env->r[i]);
    }
    fprintf(f, "],\n");
    fprintf(f, "  \"ps\": {\"c\": %u, \"v\": %u, \"z\": %u, \"n\": %u, "
               "\"i\": %u, \"s\": %u, \"t\": %u, \"d0\": %u, \"d1\": %u, "
               "\"ilm\": %u, \"word\": %" PRIu32 "},\n",
            ps & 1u, (ps >> 1) & 1u, (ps >> 2) & 1u, (ps >> 3) & 1u,
            (ps >> 4) & 1u, (ps >> 5) & 1u, (ps >> 8) & 1u,
            (ps >> 9) & 1u, (ps >> 10) & 1u, (ps >> 16) & 0x1Fu,
            ps & 0xFFFFFFFFu);
    fprintf(f, "  \"dr\": {\"tbr\": %" PRIu32 ", \"rp\": %" PRIu32 ", "
               "\"ssp\": %" PRIu32 ", \"usp\": %" PRIu32 ", "
               "\"mdh\": %" PRIu32 ", \"mdl\": %" PRIu32 "},\n",
            env->tbr, env->rp, env->ssp, env->usp, env->mdh, env->mdl);
    fprintf(f, "  \"halted\": false,\n");
    fprintf(f, "  \"halt_reason\": null,\n");
    fprintf(f, "  \"mnemonics\": {}\n");
    fprintf(f, "}\n");

    if (f != stderr) {
        fclose(f);
    } else {
        fflush(f);
    }

    /*
     * 可选：把一段客户机内存原样 dump 到文件（memdump-file/addr/len，默认关）。
     * 在 JSON 写完之后做，失败只记日志，不影响快照本身。
     */
    if (env->memdump_file && env->memdump_file[0] && env->memdump_len != 0) {
        uint8_t *buf = g_malloc(env->memdump_len);
        MemTxResult r = address_space_read(&address_space_memory,
                                           env->memdump_addr,
                                           MEMTXATTRS_UNSPECIFIED,
                                           buf, env->memdump_len);

        if (r == MEMTX_OK) {
            FILE *mf = fopen(env->memdump_file, "wb");

            if (mf) {
                fwrite(buf, 1, env->memdump_len, mf);
                fclose(mf);
                qemu_log_mask(LOG_UNIMP,
                              "FR: 内存快照已写出 %s（addr=0x%08x len=0x%x）\n",
                              env->memdump_file, env->memdump_addr,
                              env->memdump_len);
            } else {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "FR: 打不开内存快照文件 %s\n", env->memdump_file);
            }
        } else {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "FR: 内存快照读失败 addr=0x%08x len=0x%x\n",
                          env->memdump_addr, env->memdump_len);
        }
        g_free(buf);
    }

    qemu_log_mask(LOG_UNIMP, "FR: 快照已写出（pc=0x%08x, steps=%" PRIu64 "）\n",
                  pc, env->insn_count);

    /*
     * 停机那一刻"还有哪些设备中断挂着"（docs §51）：排查"请求了却没受理"时，
     * 这是唯一能区分"没 latch 上"和"latch 了却没被仲裁到"的现场。
     */
    {
        char line[512];
        int n = 0, v;

        line[0] = '\0';
        for (v = 0; v < 256; v++) {
            if (env->irq_pend[v]) {
                n += snprintf(line + n, sizeof(line) - n, " vec=0x%02X/lvl=%u",
                              v, env->irq_lvl[v]);
                if (n > (int)sizeof(line) - 24) {
                    break;
                }
            }
        }
        qemu_log_mask(LOG_UNIMP, "FR: 待受理设备中断:%s（interrupt_request=0x%x ps=0x%08x）\n",
                      n ? line : " 无",
                      env_cpu(env)->interrupt_request, env->ps);
    }
    d300_ui_vram_on_stop();
    exit(0);
}

#ifndef CONFIG_USER_ONLY

uint32_t HELPER(fr_op_add)(CPUArchState *env, uint32_t a, uint32_t b,
                           uint32_t cin)
{
    return fr_add(env, a, b, cin);
}

uint32_t HELPER(fr_op_sub)(CPUArchState *env, uint32_t a, uint32_t b,
                           uint32_t bin)
{
    return fr_sub(env, a, b, bin);
}

void HELPER(fr_op_cmp)(CPUArchState *env, uint32_t a, uint32_t b, uint32_t bin)
{
    /* cmp 只留标志位，结果丢弃 */
    (void)fr_sub(env, a, b, bin);
}

void HELPER(fr_op_btst)(CPUArchState *env, uint32_t t)
{
    /* fr_emu: z = (t == 0)，n = 结果 bit7，C/V 不动 */
    env->ps = (env->ps & ~0x0Cu)
            | ((t & 0x80u) ? 0x08u : 0u)
            | (t == 0 ? 0x04u : 0u);
}

uint32_t HELPER(fr_get_dr)(CPUArchState *env, uint32_t i)
{
    return fr_get_dr(env, i);
}

void HELPER(fr_set_dr)(CPUArchState *env, uint32_t i, uint32_t v)
{
    fr_set_dr(env, i, v);
}

uint32_t HELPER(fr_get_ps)(CPUArchState *env)
{
    return fr_get_ps(env);
}

void HELPER(fr_set_ps)(CPUArchState *env, uint32_t v)
{
    fr_set_ps(env, v);
    helper_fr_psnote(env);          /* D300_PSDBG：ILM 任何来源的变化都要记 */
}

/*
 * 中断受理：与 fr_emu._accept_irq（fr_emu.py:344-372）逐条对齐。
 *
 * 受理条件两条，缺一不可：
 *   1. PS 的 I 位为 1（进 EIT 后会由 fr_eit 清零）；
 *   2. 级别号 **小于** ILM 阈值（ILM 是阈值不是"屏蔽到几级"）：
 *      ILM=0x1F → 受理 0..30；ILM=0 → 一条都不受理。
 *      这条约定是 oracle 从固件自己的取值反推出来的（任务上下文 ILM=0x1F，
 *      而 ICR 级别落在 0x12–0x1F，按"号大优先"理解固件等于全聋）。
 *
 * 受理时把 "进入中断" 本身算一步（env->insn_count += 1）——frbox 的
 * step() 在受理分支里就是 steps += 1 后直接 return，不执行当前指令。
 * 这一步必须补，否则注入后所有后续 steps 会系统性偏 1。
 */
bool fr_cpu_exec_interrupt(CPUState *cs, int interrupt_request)
{
    CPUArchState *env = cpu_env(cs);
    /*
     * 诊断（D300_IRQ_DEBUG=1，前 40 次）：这是唯一能回答"中断到底有没有
     * 送进来"的地方 —— 只有它被调用了，才谈得上 I 位/ILM 的取舍。
     */
    static int dbg = -1;
    static int dbg_n;
    unsigned v;
    int dev_vec = -1;
    bool have_dev = false;
    uint32_t vec, level;
    bool from_inject = false;

    if (dbg < 0) {
        dbg = fr_env_on("D300_IRQ_DEBUG");
    }
    for (v = 0; v < 256; v++) {
        if (env->irq_pend[v]) {
            have_dev = true;
            break;
        }
    }
    if (dbg && dbg_n < 40 && env->irq_pend[0x1B]) {
        dbg_n++;
        fprintf(stderr, "IRQDBG 进入 req=0x%x inject=%d dev=%u ps=0x%08x"
                " force=%u ivec=0x%02x ilvl=%u steps=%" PRIu64 "\n",
                interrupt_request, env->irq_pending, have_dev, env->ps,
                env->inject_force, env->irq_vec, env->irq_level,
                env->insn_count);
    }

    if (!env->irq_pending && !have_dev) {
        cs->interrupt_request &= ~CPU_INTERRUPT_HARD;
        return false;
    }

    /*
     * 延迟槽还没执行：**不许在这里受理中断**。
     *
     * `:d` 分支把目标写进 pending_pc、置 pending_valid=1 就结束当前 TB，延迟槽
     * 是下一个 TB。也就是说 TB 边界上会短暂出现"分支已执行、延迟槽未执行"的
     * 状态 —— 而硬件不会在分支和它的延迟槽之间受理中断（延迟槽是分支的一部分）。
     *
     * 实测这一条是会出真问题的：注入落在 `0x1A4E58 bgt:d` 上时，中断在这里被
     * 受理，只执行了入口 `0x40D32` 一条指令就又回到应用，PS 留在系统态 0x1E，
     * 之后 6 万步全在系统态跑（docs §39）。加上这条守卫后，同一位置的中断会等到
     * 延迟槽 `0x1A4E5A` 执行完之后才被受理。
     */
    if (env->pending_valid) {
        if (dbg && dbg_n < 40 && env->irq_pend[0x1B]) {
            dbg_n++;
            fprintf(stderr, "IRQDBG 拒绝(延时槽) pend1B=%u ps=0x%08x steps=%"
                    PRIu64 "\n", env->irq_pend[0x1B], env->ps,
                    env->insn_count);
        }
        return false;
    }

    if (!env->inject_force && !FR_PS_I(env->ps)) {
        if (dbg && dbg_n < 40 && env->irq_pend[0x1B]) {
            dbg_n++;
            fprintf(stderr, "IRQDBG 拒绝(I=0) pend1B=%u ps=0x%08x steps=%"
                    PRIu64 "\n", env->irq_pend[0x1B], env->ps,
                    env->insn_count);
        }
        return false;               /* I 位关着：留着等开中断，与 oracle 排队一致 */
    }

    /*
     * 仲裁（docs §51）：注入探针优先（保持 §35–§45 的历史语义），否则在设备
     * 位图里挑**级别号最小**（= 优先级最高）且当前 ILM 允许的那一个。
     */
    if (env->irq_pending) {
        if (!env->inject_force &&
            (env->irq_level & 0x1F) >= FR_PS_ILM(env->ps)) {
            return false;           /* 级别号不小于阈值：被 ILM 挡掉（注入语义=丢弃） */
        }
        vec = env->irq_vec;
        level = env->irq_level;
        from_inject = true;
    } else {
        uint32_t ilm = FR_PS_ILM(env->ps);

        for (v = 0; v < 256; v++) {
            if (!env->irq_pend[v]) {
                continue;
            }
            if ((env->irq_lvl[v] & 0x1F) >= ilm) {
                continue;
            }
            if (dev_vec < 0 || env->irq_lvl[v] < env->irq_lvl[dev_vec]) {
                dev_vec = v;
            }
        }
        if (dev_vec < 0) {
            if (dbg && dbg_n < 40 && env->irq_pend[0x1B]) {
                dbg_n++;
                fprintf(stderr, "IRQDBG 拒绝(ILM) pend1B=%u ps=0x%08x steps=%"
                        PRIu64 "\n", env->irq_pend[0x1B], env->ps,
                        env->insn_count);
            }
            return false;           /* 全被 ILM 挡着：锁存着，等 ILM 放开 */
        }
        vec = (uint32_t)dev_vec;
        level = env->irq_lvl[dev_vec];
        env->irq_pend[dev_vec] = 0;
    }

    env->irq_pending = 0;
    /* 还有别的源挂着就保持 HARD（否则回到用户态后没人再拉这条线） */
    {
        bool more = env->irq_pending;
        for (v = 0; v < 256 && !more; v++) {
            more = env->irq_pend[v] != 0;
        }
        if (!more) {
            cs->interrupt_request &= ~CPU_INTERRUPT_HARD;
        }
    }

    /*
     * 返回地址优先用注入时记下的那条指令（inject_ret_pc），不要用 env->pc ——
     * 后者在 TB 边界上可能是上一个 TB 的陈旧值（docs §35 的实测）。
     * 设备请求没有"注入点"这个概念，用 env->pc（TB 边界上已是下一条指令）。
     */
    uint32_t ret_pc = (from_inject && env->inject_ret_pc) ?
                      env->inject_ret_pc : env->pc;

    env->pc = ret_pc;

    fr_eit(env, vec, (int)level, ret_pc);
    env->insn_count += 1;

    qemu_log_mask(LOG_UNIMP,
                  "FR: 受理中断 vec=0x%02X lvl=%u ret=0x%08x -> 0x%08x"
                  "（steps=%" PRIu64 "）\n",
                  vec, level, ret_pc, env->pc, env->insn_count);
    return true;
}

void fr_cpu_do_interrupt(CPUState *cs)
{
    CPUArchState *env = cpu_env(cs);
    unsigned vec = (unsigned)cs->exception_index & 0xFFu;

    /*
     * 硬件中断在 TB 边界受理，此时 env->pc 已经是下一条待执行指令，
     * 与 fr_emu 的 IRQ 路径（step() 里 pc 未推进就 eit）同口径。
     * 软件 int #n 在阶段 2 由 helper 直接调 fr_eit(..., pc + size)。
     *
     * level = -1：ILM 不改。中断级别来自 ICR，阶段 3 由 hw/intc/fr_icu.c 提供。
     */
    fr_eit(env, vec, -1, env->pc);
}

hwaddr fr_cpu_get_phys_page_debug(CPUState *cs, vaddr addr)
{
    return addr & TARGET_PAGE_MASK;
}

#endif /* !CONFIG_USER_ONLY */

/* ---------------------- 阶段 2 第二批：语义 helper ---------------------- */

uint32_t HELPER(fr_op_zn)(CPUArchState *env, uint32_t v)
{
    return fr_set_zn(env, v);
}

/*
 * 移位：fr_emu.py:559-587
 *   amt == 0 → 只置 N/Z，且 C 被清 0（不是保持）
 *   lsl: C = 移出的最高位；lsr/asr: C = 最后移出的那位
 * 寄存器型 amt 先 & 0x1F；"2" 型是 u4 + 16。
 */
uint32_t HELPER(fr_op_shift)(CPUArchState *env, uint32_t x, uint32_t amt,
                             uint32_t kind)
{
    uint32_t res;
    uint32_t c;

    if (amt == 0) {
        fr_set_zn(env, x);
        fr_set_c(env, 0);
        return x;
    }
    switch (kind) {
    case 0:                                     /* lsl */
        res = x << amt;
        c = (x >> (32 - amt)) & 1u;
        break;
    case 1:                                     /* lsr */
        res = x >> amt;
        c = (x >> (amt - 1)) & 1u;
        break;
    default:                                    /* asr */
        res = (uint32_t)((int32_t)x >> amt);
        c = (x >> (amt - 1)) & 1u;
        break;
    }
    fr_set_c(env, c);
    return fr_set_zn(env, res);
}

void HELPER(fr_op_mul)(CPUArchState *env, uint32_t a, uint32_t b, uint32_t kind)
{
    switch (kind) {
    case 0: {                                   /* mul：有符号 64 位积 */
        int64_t t = (int64_t)(int32_t)a * (int64_t)(int32_t)b;

        env->mdh = (uint32_t)((uint64_t)t >> 32);
        env->mdl = (uint32_t)t;
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdl & 0x80000000u) ? 0x08u : 0u)
                | (t == 0 ? 0x04u : 0u);
        env->ps = (env->ps & ~2u)
                | ((t > 0x7FFFFFFFLL || t < -0x80000000LL) ? 2u : 0u);
        return;
    }
    case 1: {                                   /* mulu：无符号 64 位积 */
        uint64_t t = (uint64_t)a * (uint64_t)b;

        env->mdh = (uint32_t)(t >> 32);
        env->mdl = (uint32_t)t;
        /* 手册 §7.34 MULU：N 取 MDL bit31（不是 MDH）；Z=(MDL==0)，V=MDH!=0 */
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdl & 0x80000000u) ? 0x08u : 0u)
                | (env->mdl == 0 ? 0x04u : 0u);
        env->ps = (env->ps & ~2u) | (env->mdh != 0 ? 2u : 0u);
        return;
    }
    case 2: {                                   /* mulh：低 16 位有符号积 */
        int64_t t = (int64_t)(int16_t)(a & 0xFFFF) * (int64_t)(int16_t)(b & 0xFFFF);

        env->mdl = (uint32_t)t;
        /* 手册 CM71-00101-5E §7.36：N=MDL bit31，Z=(MDL==0)，V/C 不动 */
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdl & 0x80000000u) ? 0x08u : 0u)
                | (env->mdl == 0 ? 0x04u : 0u);
        return;
    }
    default:                                    /* muluh：低 16 位无符号积 */
        env->mdl = (uint32_t)((a & 0xFFFFu) * (b & 0xFFFFu));
        /* 手册 §7.37：同上，Z=(MDL==0) */
        env->ps = (env->ps & ~0x0Cu)
                | ((env->mdl & 0x80000000u) ? 0x08u : 0u)
                | (env->mdl == 0 ? 0x04u : 0u);
        return;
    }
}

void HELPER(fr_op_div0s)(CPUArchState *env, uint32_t d)
{
    uint32_t d0, d1;

    fr_div0s_bits(env->mdl, d, &d0, &d1);
    env->ps = fr_div0s_ps(env->ps, d0, d1);
    env->mdh = d0 ? 0xFFFFFFFFu : 0u;
}

void HELPER(fr_op_div0u)(CPUArchState *env)
{
    env->ps = env->ps & ~(0x3u << 9);
    env->mdh = 0;
}

void HELPER(fr_op_div1)(CPUArchState *env, uint32_t d)
{
    uint32_t d0 = (env->ps >> 9) & 1u;
    uint32_t d1 = (env->ps >> 10) & 1u;
    uint32_t res, c;

    env->mdh = (env->mdh << 1) | ((env->mdl >> 31) & 1u);
    env->mdl = env->mdl << 1;
    /* 加减两支都必须按**无符号**算：借位 = MDH < d，见 fr_div.h */
    res = fr_div_step(env->mdh, d, d1, &c);
    fr_set_c(env, c);
    if ((d0 ^ d1 ^ c) == 0) {
        env->mdh = res;
        env->mdl |= 1;
    }
    /* 手册 §7.40 DIV1：Z 按 step division 的余数（条件提交后的 MDH）判 0 */
    env->ps = (env->ps & ~0x04u) | (env->mdh == 0 ? 0x04u : 0u);
}

void HELPER(fr_op_div2)(CPUArchState *env, uint32_t d)
{
    uint32_t d1 = (env->ps >> 10) & 1u;
    uint32_t res, c, z;

    /* 与 div1 同一支试算（无符号加减）；dz 只置标志、不回写 MDH */
    res = fr_div_step(env->mdh, d, d1, &c);
    z = res == 0 ? 1u : 0u;
    fr_set_c(env, c);
    env->ps = (env->ps & ~0x04u) | (z ? 0x04u : 0u);
    if (z) {
        env->mdh = 0;
    }
}

void HELPER(fr_op_div3)(CPUArchState *env)
{
    if (env->ps & 0x04u) {
        env->mdl = env->mdl + 1;
    }
}

void HELPER(fr_op_div4s)(CPUArchState *env)
{
    if ((env->ps >> 10) & 1u) {
        env->mdl = (uint32_t)(-(int32_t)env->mdl);
    }
}

void HELPER(fr_op_ccr)(CPUArchState *env, uint32_t v8, uint32_t is_and)
{
    uint32_t ccr = env->ps & 0x3Fu;

    ccr = is_and ? (ccr & v8) : (ccr | v8);
    /* 必须走 fr_set_ps：S 位变化要换栈（fr_emu 的注释专门强调了这条） */
    fr_set_ps(env, (env->ps & ~0xFFu) | ccr);
    helper_fr_psnote(env);          /* D300_PSDBG */
}

uint32_t HELPER(fr_op_srch)(CPUArchState *env, uint32_t v, uint32_t kind)
{
    uint32_t probe, pos = 32, mask = 0x80000000u;
    int i;

    if (kind == 0) {
        probe = ~v;
    } else if (kind == 1) {
        probe = v;
    } else {
        probe = (v & 0x80000000u) ? ~v : v;
    }
    for (i = 0; i < 32; i++) {
        if (probe & mask) {
            pos = i;
            break;
        }
        mask >>= 1;
    }
    return pos;
}

void HELPER(fr_op_int)(CPUArchState *env, uint32_t vec, uint32_t ret_pc)
{
    fr_eit(env, vec, -1, ret_pc);
}

/*
 * INTE（手册 CM71-00101-5E §7.92 p190 / §4.5.2 p46）：无操作数 0x9F30，
 * 调试用软件陷阱。压 PS、PC+2 到系统栈（SSP-=8），ILM=4、S=0、**I 不变**，
 * 跳向量 #9（TBR + (255-9)*4 = TBR + 0x3D8）；无延迟槽。
 * 与普通 int/EIT 唯一的差别就是 I 位不清零（clear_i=false）。
 */
void HELPER(fr_op_inte)(CPUArchState *env, uint32_t ret_pc)
{
    fr_eit_ex(env, 9, 4, ret_pc, false);
}

/*
 * COPOP/COPLD/COPST/COPSV（手册 §7.116-7.119 / §4.5.4 p48）：D300 没有协处理器，
 * 触发 coprocessor-not-found trap：PS、PC+4 入系统栈（SSP-=8）、S=0，
 * PC <- TBR + (255-7)*4 = TBR + 0x3E0（倒序向量 #7）。
 * 手册未提 I / ILM 改写 → 保持（clear_i=false, level=-1）；N/Z/V/C 不动。
 */
void HELPER(fr_cop_trap)(CPUArchState *env, uint32_t ret_pc)
{
    fr_eit_ex(env, 7, -1, ret_pc, false);
}

/*
 * ILM 变化记录（D300_PSDBG=1，默认关，最多 40 条）。
 *
 * 为什么要一个"任何来源"的钩子：reti 只覆盖"从帧里恢复 PS"这一条路，
 * 而 ILM 还能被 stilm 改、被 fr_set_ps 的其它调用点改。实测按 reti 过滤
 * 一条都抓不到，说明降级不是 reti 干的（docs §38）。这里把 stilm 和
 * fr_set_ps 两条路都接到同一个函数上，谁改的都跑不掉。
 */
/*
 * 每次 `int #n` 记一条 PS（D300_PSDBG=1，默认关，前 80 条）。
 *
 * 用途：应用侧 PS 从 0x1F 掉到 0x1E 到底是哪一次系统调用之后掉的。reti 侧
 * 的探针抓不到（因为掉级不是 reti 干的），所以改成在"进内核之前"取样 ——
 * 相邻两条一比就知道是哪一段把它弄坏的（docs §38）。
 */
void HELPER(fr_intnote)(CPUArchState *env, uint32_t pc)
{
    static int enabled = -1;
    static int shown;

    if (enabled < 0) {
        const char *e = getenv("D300_PSDBG");

        enabled = (e && *e && *e != '0');
    }
    if (enabled && shown < 80) {
        shown++;
        qemu_log_mask(LOG_UNIMP,
                      "FR: INT pc=0x%08x ps=0x%08x sp=0x%08x steps=%" PRIu64
                      "\n", pc, env->ps, env->r[15], env->insn_count);
    }
}

void HELPER(fr_psnote)(CPUArchState *env)
{
    static int enabled = -1;
    static int shown;
    static uint32_t last_ilm;

    if (enabled < 0) {
        const char *e = getenv("D300_PSDBG");

        enabled = (e && *e && *e != '0');
        last_ilm = (env->ps >> 16) & 0x1F;
    }
    if (!enabled || shown >= 40) {
        return;
    }

    uint32_t ilm = (env->ps >> 16) & 0x1F;

    if (ilm != last_ilm) {
        shown++;
        qemu_log_mask(LOG_UNIMP,
                      "FR: ILM 0x%02x -> 0x%02x  ps=0x%08x pc=0x%08x"
                      " sp=0x%08x steps=%" PRIu64 "\n",
                      last_ilm, ilm, env->ps, env->pc, env->r[15],
                      env->insn_count);
        last_ilm = ilm;
    }
}

void HELPER(fr_op_reti)(CPUArchState *env)
{
    fr_reti(env);
    HELPER(fr_psnote)(env);
}

/*
 * 逐指令 trace：把 "step pc" 写进 trace_file，到 trace_limit 条为止。
 * 用来和 frbox 的 (steps, pc) 序列直接 diff —— 找第一处分歧最快的手段。
 */
void HELPER(fr_trace)(CPUArchState *env, uint32_t pc)
{
    static FILE *fp;
    static uint64_t opened_for;

    if (env->trace_limit == 0 || env->insn_count > env->trace_limit) {
        return;
    }
    if (!fp || opened_for != env->trace_limit) {
        if (fp) {
            fclose(fp);
        }
        fp = env->trace_file ? fopen(env->trace_file, "w") : stderr;
        opened_for = env->trace_limit;
    }
    if (fp) {
        static uint64_t seq;
        /* 第 3 列是 helper 调用瞬间的 env->pc（TB 起点），第 4 列是调用序号：
         * 用来区分「同一条指令真执行了两次」和「TB 被从起点重放」。 */
        fprintf(fp, "%" PRIu64 " %08x %08x %" PRIu64 "\n",
                env->insn_count, pc, env->pc, ++seq);
    }
}

/*
 * 取指到 0 —— 启动链走到头的指纹。
 *
 * 只在"翻译到 pc == 0 的那个 TB"里插一次，所以运行期开销是 0；真跑到这里
 * 时默认只记一条日志（后续同地址重访不再刷屏），开 pc0-stop 才写快照退出。
 *
 * 为什么值得单独一个探针：这一步之后 QEMU 会从 0 开始每 2 字节取一条
 * （0x0000 解成 `ld r0,r0`），每个地址都是独立 TB，TB 缓存被瞬间打爆，
 * 表现是"跑到 25 万步就卡住"，实际是翻译抖动而不是死循环。见
 * docs/realos-dispatch.md §4。
 */
void HELPER(fr_pc0)(CPUArchState *env, uint32_t pc)
{
    static bool announced;

    if (!announced) {
        announced = true;
        qemu_log_mask(LOG_GUEST_ERROR,
                      "FR: 取指地址 0x00000000（ret/reti 弹出的 PC 是 0，"
                      "启动链到头）steps=%" PRIu64
                      " —— 之后每 2 字节取一条，会打爆 TB 缓存\n",
                      env->insn_count);
    }
    if (env->pc0_stop) {
        HELPER(fr_dump)(env, pc);       /* 写标准 35 字段快照后 exit(0) */
    }
}


/*
 * 注入一条硬件中断请求。刻意**不**在这里跳转：只把请求登记进 env 并置起
 * CPU_INTERRUPT_HARD，让 QEMU 回到主循环，由 fr_cpu_exec_interrupt 按
 * I 位与 ILM 仲裁。这样注入走的是真实中断路径，而不是"调试器强行改 PC"。
 */
/*
 * 门槛 latch：guest 执行到 inject_arm_pc 那一条时置位。
 * 只动 env，不碰地址空间 —— 理由见 cpu.h 里 inject_arm_pc 的注释。
 */
void HELPER(fr_arm_irq)(CPUArchState *env)
{
    if (!env->inject_armed) {
        env->inject_armed = 1;
        qemu_log_mask(LOG_UNIMP,
                      "FR: 注入门槛打开（执行到 arm-pc 0x%08x，steps=%" PRIu64
                      "）\n", env->inject_arm_pc, env->insn_count);
    }
}

/*
 * 用固件自己的 sys_set_flg 投一个事件。
 *
 * 走的是和 `int #0x40` 完全相同的路径：填好 R4(flag_id) / R5(bits) /
 * R12(服务号 0xFFFFFFD0)，然后 fr_eit(0x40) 进内核。返回地址给的是
 * "当前这条 PC"，所以内核处理完之后会回到同一条指令继续跑 ——
 * 也就是"事件在这一点到达"的语义。
 *
 * 为什么不直接写内存：事件标志是带等待队列的控制块，手写要把等它的任务
 * 搬回就绪队列；那等于复刻内核。走 syscall 就只欠一个 r12。
 *
 * 返回值 = 本次是否真的投了。翻译层据此决定要不要 exit_tb（见
 * translate.c 的 setflg 探针）：探针插在指令**之前**且 ret_pc = pc，
 * 所以事件投出、内核 reti 回来之后会**第二次**到达同一条 pc；这一次
 * 必须返回 0（不能再投），翻译层才不 exit，本条指令才终于被翻译执行。
 * latch 在这条"拒绝投"的路径上清零 —— 自复位，保证下一圈还能再投
 * （docs §79 那种"先清后等"的等待循环每圈都要一个事件先于 clr_flg 到）。
 */
uint32_t HELPER(fr_set_flg)(CPUArchState *env, uint32_t ret_pc)
{
    uint32_t id = env->setflg_id;
    uint32_t bits = env->setflg_bits;

    if (env->setflg_fired) {
        /* 内核 reti 回到同一条 pc：这次不投，并自复位 latch。 */
        env->setflg_fired = 0;
        return 0;
    }
    env->setflg_fired = 1;

    /* Round 87：默认关 µITRON 事件标志语义核对（TOPPERS/ASP vs RealOS，
     * 服务 P1 §1 Task1 启动链三道 wai_flg mode=2 门）。仅纯函数自检与诊断
     * 输出，不修改客户机内存、不接管内核等待队列、不伪造上游事件。 */
    static int itron_flg_on = -1, itron_flg_log = -1;
    if (itron_flg_on < 0) {
        itron_flg_on = fr_env_on("D300_ITRON_FLG");
        itron_flg_log = fr_env_on("D300_ITRON_FLG_LOG");
    }
    if (itron_flg_on) {
        if (itron_flg_log) {
            for (int g = 1; g <= 3; ++g) {
                if (d300_itron_flg_gate_flgid(g) == id) {
                    uint32_t w = d300_itron_flg_gate_waiptn(g);
                    bool rc = d300_itron_flg_cond_realos(bits, w, 2);
                    bool tc = d300_itron_flg_cond_toppers(bits, w, 2);
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-ITRON-FLG: gate=%d id=%u bits=0x%08x "
                                  "waiptn=0x%08x mode=0x02 realos=%d "
                                  "toppers=%d div=%d\n",
                                  g, id, bits, w, rc ? 1 : 0, tc ? 1 : 0,
                                  (rc != tc) ? 1 : 0);
                }
            }
        }
    }

    env->r[4] = id;
    env->r[5] = bits;
    env->r[12] = 0xFFFFFFD0u;           /* sys_set_flg */

    fr_eit(env, 0x40, -1, ret_pc);
    env->insn_count += 1;

    qemu_log_mask(LOG_UNIMP,
                  "FR: 投事件 set_flg(%" PRIu32 ", 0x%08" PRIx32 ")"
                  " ret=0x%08x -> 0x%08x（steps=%" PRIu64 "）\n",
                  id, bits, ret_pc, env->pc, env->insn_count);
    return 1;
}

/*
 * 有序事件源（evtat-on-pc 门控）：到第 N 条指令时，用**真正的 sys_set_flg** 投一次事件。
 *
 * 为什么要有它（§78）：任务 19 的启动链要求"先 flag12 bit4 到达、过若干步再 bit31 完成"。
 * poke 只能把某个位一直摁住（或置/清），表达不了先后；而这一步必须走内核服务，
 * 因为等待队列上的任务只有 set_flg 才会被搬回就绪（直接写内存位唤不醒被阻塞的任务）。
 *
 * 语法：`-global fr-cpu.evtat-set=STEP:FLGID:BITS,STEP:FLGID:BITS,…`（十六进制，最多 8 条）
 *       配合 `-global fr-cpu.evtat-on-pc=0x4068A`（火焰点，一般用内核主循环）。
 * 每次调用最多投一条；投完标记 fired，不重复投。
 *
 * 返回值 = 本次是否真的投了。**翻译层必须据此做条件 exit**（见 translate.c）：
 * 没有事件到点时本函数什么都不做、env->pc 不变，若翻译层无条件
 * exit_tb + DISAS_NORETURN，fr_tr_tb_stop 就不写 cpu_pc，主循环会再次
 * 取到同一条 pc —— 零条指令的原地死循环。返回 0 时翻译层不 exit，
 * 本条指令正常执行。
 */
uint32_t HELPER(fr_evtat)(CPUArchState *env, uint32_t pc)
{
    unsigned i;

    if (!fr_evtat_parsed) {
        fr_evtat_parsed = true;
        if (env->evtat_set != NULL && *env->evtat_set != '\0') {
            const char *p = env->evtat_set;

            while (*p != '\0' && fr_evtat_n_ev < 8) {
                char *end = NULL;
                unsigned long st = strtoul(p, &end, 16);

                if (end == p || *end != ':') {
                    break;
                }
                p = end + 1;
                {
                    unsigned long id = strtoul(p, &end, 16);

                    if (end == p || *end != ':') {
                        break;
                    }
                    p = end + 1;
                    {
                        unsigned long bits = strtoul(p, &end, 16);

                        if (end == p) {
                            break;
                        }
                        fr_evtat_ev_step[fr_evtat_n_ev] = (uint64_t)st;
                        fr_evtat_ev_id[fr_evtat_n_ev] = (uint32_t)id;
                        fr_evtat_ev_bits[fr_evtat_n_ev] = (uint32_t)bits;
                        fr_evtat_ev_done[fr_evtat_n_ev] = false;
                        fr_evtat_n_ev++;
                        p = end;
                        while (*p == ' ' || *p == ',') {
                            p++;
                        }
                    }
                }
            }
        }
        if (fr_evtat_n_ev != 0) {
            qemu_log_mask(LOG_UNIMP, "FR-EVTAT: %u 条排程已装载\n",
                          fr_evtat_n_ev);
        }
    }

    for (i = 0; i < fr_evtat_n_ev; i++) {
        if (fr_evtat_ev_done[i] ||
            env->insn_count < fr_evtat_ev_step[i]) {
            continue;
        }
        fr_evtat_ev_done[i] = true;
        env->r[4] = fr_evtat_ev_id[i];
        env->r[5] = fr_evtat_ev_bits[i];
        env->r[12] = 0xFFFFFFD0u;       /* sys_set_flg */
        fr_eit(env, 0x40, -1, pc);
        env->insn_count += 1;
        qemu_log_mask(LOG_UNIMP,
                      "FR-EVTAT: 投 set_flg(%u, 0x%08x) @pc=0x%08x（排程步 %" PRIu64
                      "，实际 %" PRIu64 "）\n",
                      fr_evtat_ev_id[i], fr_evtat_ev_bits[i], pc,
                      fr_evtat_ev_step[i], env->insn_count);
        return 1;                       /* 一次只投一条；返回 1 让翻译层 exit_tb */
    }
    return 0;                           /* 没到点/全投完：翻译层不 exit，本条指令正常执行 */
}

/*
 * 采样一个 32 位内核变量（只读，直接读 address_space_memory）。
 *
 * 逐字节拼是因为不能用 cpu_ldl_data 直接读 32 位：那条路在 MMIO 上会要求
 * 回编 TB（本 target 在那条路上会 fatal）。cpu_ldub_data 同样是无 _ra 包装
 * （retaddr=0），目标被 D300_WATCH 盖成 MMIO 时也会 fatal；这里逐字节走
 * address_space_ldub，对任何 MemoryRegion 都成立且不需要回编 TB。
 * 只在值变化时打一行。
 */
void HELPER(fr_logw)(CPUArchState *env, uint32_t pc)
{
    uint32_t addr = env->logw_addr;
    uint32_t v = 0;
    int i;

    for (i = 0; i < 4; i++) {
        v = (v << 8) | address_space_ldub(&address_space_memory, addr + i,
                                          MEMTXATTRS_UNSPECIFIED, NULL);
    }
    if (!fr_logw_inited || addr != fr_logw_last_addr ||
        v != fr_logw_last_val) {
        qemu_log_mask(LOG_UNIMP,
                      "FR: 观察 0x%08" PRIx32 " = 0x%08" PRIx32
                      "（pc=0x%08x steps=%" PRIu64 "）\n",
                      addr, v, pc, env->insn_count);
        fr_logw_inited = 1;
        fr_logw_last_addr = addr;
        fr_logw_last_val = v;
    }
}

/*
 * 非扰动写监视（Round 122，`fr-cpu.stw-addr` / `stw-len` / `stw-max`，默认关）。
 *
 * 为什么不用 `D300_WATCH`：那套是把 [addr, addr+len) 盖成 MMIO 子区，读/写都
 * 走设备回调；A 侧 0x46630..0x4663F 一装窗就走不到原流程（Round 121：双机卡
 * c01、独立 -d in_asm TB 671→26173），所以「0x46636 35 s 零写」是假阴性。
 *
 * 这里改用 CPU 侧钩子：翻译期（见 insns-impl.c 的 fr_do_store）在每条 st 型
 * 指令的 qemu_st 之前插一次本 helper（仅 stw_len != 0 时生成，默认零开销）。
 * helper 只看地址是否落在 [stw_addr, stw_addr+stw_len)，命中才用
 * address_space_ldub 逐字节读旧值并打一行 `FR-STW:`；不碰地址空间映射、不改
 * TB 切分、不注入任何事件，因此与无监视运行时行为一致。
 * steps 口径：本条指令执行前已完成的指令数（stw_len != 0 时 en 步精确计数）。
 * 覆盖边界：只覆盖指令级 qemu_st 路径（st/sth/stb、str13/str14/str15 各寻址族、
 * pushm/enter/dmov/xchb 以及 orb、borh、and、or、xor 等归约指令），helper 内部直接写内存的
 * 路径（EIT 压栈等）不经这里。
 */
void HELPER(fr_storewatch)(CPUArchState *env, uint32_t pc, uint32_t addr,
                           uint32_t val, uint32_t size)
{
    uint32_t len = env->stw_len;
    uint32_t base = env->stw_addr;
    uint32_t max = env->stw_max != 0 ? env->stw_max : 64;
    uint32_t old = 0;
    uint32_t i;

    if (size == 0 || size > 4) {
        return;
    }
    /* 无符号避免 addr+size 回绕：addr + size <= base 或 addr >= base + len 都不重叠 */
    if (addr + size <= base || addr >= base + len) {
        return;
    }
    if (fr_stw_count >= max) {
        if (!fr_stw_over) {
            fr_stw_over = 1;
            qemu_log_mask(LOG_UNIMP,
                          "FR-STW: 已达上限 %u 条，后续命中不再打印"
                          "（stw-addr=0x%08x stw-len=%u）\n", max, base, len);
        }
        return;
    }
    for (i = 0; i < size; i++) {
        old = (old << 8) |
            address_space_ldub(&address_space_memory, addr + i,
                               MEMTXATTRS_UNSPECIFIED, NULL);
    }
    if (size < 4) {
        uint32_t mask = (1u << (size * 8)) - 1u;

        val &= mask;
        old &= mask;
    }
    fr_stw_count++;
    qemu_log_mask(LOG_UNIMP,
                  "FR-STW: pc=0x%08x addr=0x%08x size=%u old=0x%0*x new=0x%0*x"
                  " steps=%" PRIu64 "\n",
                  pc, addr, size, (int)(size * 2), old, (int)(size * 2), val,
                  env->insn_count);
}

/*
 * 一次性转储一段内存（只读，逐字节读 address_space_memory）。
 *
 * 用途：看"派发把哪个 PS 存进了任务上下文"这类问题 —— TCB 一块 44 字节，
 * logw 一次只能看 4 个字节。用 static 的 done 保证只打一次：
 * dumpmem-on-pc 一般挂在派发段里，那条 PC 每切换一次就过一遍。
 * 逐字节走 address_space_ldub（而非 cpu_ldub_data），理由同 fr_logw：
 * 被 D300_WATCH 盖成 MMIO 时也能读且不触发回编。
 */
void HELPER(fr_dumpmem)(CPUArchState *env, uint32_t pc)
{
    uint32_t addr = env->dumpmem_addr;
    /*
     * 上限 4KB（原为 128B）：§51 要一次看清"所有标志的等待队列 + 全部 TCB"，
     * 0x68000000 起 0xC00 就够了，分 32 次跑太浪费。len<=128 的老用法不受影响。
     */
    uint32_t len = MIN(env->dumpmem_len, (uint32_t)0x1000);
    uint32_t i;

    if (fr_dumpmem_done || env->insn_count < env->dumpmem_after) {
        return;
    }
    fr_dumpmem_done = 1;

    qemu_log_mask(LOG_UNIMP,
                  "FR: 转储 0x%08" PRIx32 " +%u（pc=0x%08x steps=%" PRIu64 "）\n",
                  addr, len, pc, env->insn_count);
    for (i = 0; i < len; i += 16) {
        char line[3 * 16 + 1];
        uint32_t j;
        uint32_t n = MIN(len - i, (uint32_t)16);

        for (j = 0; j < n; j++) {
            snprintf(line + j * 3, 4, " %02x",
                     address_space_ldub(&address_space_memory, addr + i + j,
                                        MEMTXATTRS_UNSPECIFIED, NULL));
        }
        line[n * 3] = '\0';
        qemu_log_mask(LOG_UNIMP, "  +%03" PRIx32 "%s\n", i, line);
    }
}

/*
 * fr_poke 专用的 16 位大端读写：直接访问 address_space_memory，不走 CPU TLB
 * helper。
 *
 * cpu_lduw_data / cpu_stw_data 是无 _ra 包装，内部把 retaddr 写死成 0
 * （QEMU 8.2 accel/tcg/ldst_common.c.inc:461/506）；目标地址一旦被
 * D300_WATCH 盖成 MMIO，cputlb 慢路径在 can_do_io=0 的 TB 中间调用
 * cpu_io_recompile(cpu, 0)，tcg_tb_lookup(0) 找不到 TB → abort。
 * 这里按大端直接访问地址空间：
 *   - RAM：与 CPU 读写字节序/语义一致（脏页与 TB 失效由 address_space 层处理）；
 *   - MMIO（含 d300_watch）：照常走 MemoryRegion 回调，watch 的 shadow 与日志
 *     生效，且不需要退出/回编当前 TB；
 *   - d300_watch 未置 valid.unaligned，奇数地址的 2 字节访问会被判非法丢弃；
 *     原 cpu_lduw_data/cpu_stw_data 用 MO_UNALN，在 MMIO 慢路径会把奇数地址
 *     拆成两个 1 字节，这里同样显式拆字节保持原行为（见 record_writer 的奇地址
 *     poke 记录）。
 */
uint16_t fr_poke_ld16(uint32_t addr);
void fr_poke_st16(uint32_t addr, uint16_t val);

uint16_t fr_poke_ld16(uint32_t addr)
{
    if ((addr & 1u) == 0) {
        return address_space_lduw_be(&address_space_memory, addr,
                                     MEMTXATTRS_UNSPECIFIED, NULL);
    }
    return (uint16_t)((address_space_ldub(&address_space_memory, addr,
                                          MEMTXATTRS_UNSPECIFIED, NULL) << 8)
                      | address_space_ldub(&address_space_memory, addr + 1,
                                           MEMTXATTRS_UNSPECIFIED, NULL));
}

void fr_poke_st16(uint32_t addr, uint16_t val)
{
    if ((addr & 1u) == 0) {
        address_space_stw_be(&address_space_memory, addr, val,
                             MEMTXATTRS_UNSPECIFIED, NULL);
    } else {
        address_space_stb(&address_space_memory, addr, (uint8_t)(val >> 8),
                          MEMTXATTRS_UNSPECIFIED, NULL);
        address_space_stb(&address_space_memory, addr + 1, (uint8_t)val,
                          MEMTXATTRS_UNSPECIFIED, NULL);
    }
}

/*
 * 内存按位 OR（poke-on-pc 门控，默认关）。
 *
 * 用途：从外部"替设备/替别的任务"置一个 RAM 里的标志位，**不经过内核**。
 * 与 setflg-on-pc 的区别：那条走 fr_eit 进 sys_set_flg，高频注入会把内核状态
 * 打乱（实测派发塌成 1）；这里只做一次 16 位 OR，等价于"这一位已经被置过"。
 */
void HELPER(fr_poke)(CPUArchState *env, uint32_t pc)
{
    /* poke-set 只解析一次（单 CPU；格式 ADDR:MASK,ADDR:MASK,…） */
    static bool parsed;
    static uint32_t n_set;
    static uint32_t set_addr[8], set_mask[8];
    static bool set_clr[8];
    uint32_t addr, mask;
    uint16_t old, nv;
    unsigned i, hit = 0;

    if (!parsed) {
        parsed = true;
        if (env->poke_set != NULL && *env->poke_set != '\0') {
            const char *p2 = env->poke_set;

            while (*p2 != '\0' && n_set < 8) {
                char *end = NULL;
                unsigned long a = strtoul(p2, &end, 16);

                if (end == p2) {
                    break;
                }
                p2 = end;
                while (*p2 == ' ' || *p2 == ':') {
                    p2++;
                }
                {
                    /*
                     * mask 前加 `!` 表示"清位"（poke 只会置位，做不了"把 bit31 摁住"
                     * 这种反事实）。§78：任务 7 的轮询头先看 bit31，只要 0x17522A
                     * 那次自 kick 把 bit31 置上，bit4 就永远轮不到 —— 需要能清它。
                     */
                    bool clr = false;
                    unsigned long m;

                    if (*p2 == '!') {
                        clr = true;
                        p2++;
                    }
                    m = strtoul(p2, &end, 16);
                    if (end == p2) {
                        break;
                    }
                    set_addr[n_set] = (uint32_t)a;
                    set_mask[n_set] = (uint32_t)m;
                    set_clr[n_set] = clr;
                    n_set++;
                    p2 = end;
                }
                while (*p2 == ' ' || *p2 == ',') {
                    p2++;
                }
            }
            /*
             * §94 的教训：超过 8 组会**静默丢弃**。有一次 poke-set 写了 9 组，
             * 第 9 组（`9F5A106A:0100`）没生效，却看起来像"固件把那个字节清了"，
             * 白查一整轮。这里必须吵出来，不能再静默。
             */
            if (*p2 != '\0') {
                error_report("FR-POKE: poke-set 最多 %u 组，从 \"%s\" 起的项被忽略",
                             8u, p2);
            }
        }
    }

    if (env->poke_count >= env->poke_max) {
        return;
    }
    env->poke_count++;

    if (n_set == 0) {
        addr = env->poke_addr;
        mask = env->poke_mask;
        old = fr_poke_ld16(addr);
        nv = old | (uint16_t)mask;
        if (nv != old) {
            fr_poke_st16(addr, nv);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR: poke [0x%08x] 0x%04x -> 0x%04x（pc=0x%08x 第 %u 次 steps=%"
                      PRIu64 "）\n", addr, old, nv, pc, env->poke_count,
                      env->insn_count);
        return;
    }

    for (i = 0; i < n_set; i++) {
        addr = set_addr[i];
        mask = set_mask[i];
        old = fr_poke_ld16(addr);
        nv = set_clr[i] ? (uint16_t)(old & ~(uint16_t)mask)
                        : (uint16_t)(old | (uint16_t)mask);
        if (nv != old) {
            fr_poke_st16(addr, nv);
            hit++;
        }
    }
    if (hit != 0 || env->poke_count == 1) {
        qemu_log_mask(LOG_UNIMP,
                      "FR: poke-set %u 组（本拍改了 %u 组）pc=0x%08x 第 %u 次"
                      " steps=%" PRIu64 "\n", n_set, hit, pc, env->poke_count,
                      env->insn_count);
    }
}

void (*fr_flash_store_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);
uint32_t (*fr_flash_load_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);

void HELPER(fr_flash_store)(CPUArchState *env, uint32_t addr, uint32_t val,
                            uint32_t size)
{
    (void)env;
    if (fr_flash_store_cb != NULL) {
        fr_flash_store_cb(env->pc, addr, val, size);
    }
}

uint32_t HELPER(fr_flash_load)(CPUArchState *env, uint32_t addr, uint32_t val,
                               uint32_t size)
{
    if (fr_flash_load_cb != NULL) {
        val = fr_flash_load_cb(env->pc, addr, val, size);
    }
    if (size == 1) {
        val &= 0xFFu;
    } else if (size == 2) {
        val &= 0xFFFFu;
    }
    return val;
}

void HELPER(fr_reglog)(CPUArchState *env, uint32_t pc)
{
    static int n;

    if (n >= (int)env->reglog_max) {
        return;
    }
    n++;
    qemu_log_mask(LOG_UNIMP,
                  "FR: REG pc=0x%08x ps=0x%08x"
                  " r0=0x%08x r1=0x%08x r2=0x%08x r3=0x%08x"
                  " r4=0x%08x r5=0x%08x r6=0x%08x r7=0x%08x"
                  " r8=0x%08x r9=0x%08x r10=0x%08x r11=0x%08x r12=0x%08x"
                  " r13=0x%08x r14=0x%08x r15=0x%08x（第 %d 次 steps=%"
                  PRIu64 "）\n",
                  pc, env->ps, env->r[0], env->r[1], env->r[2], env->r[3],
                  env->r[4], env->r[5], env->r[6], env->r[7],
                  env->r[8], env->r[9], env->r[10], env->r[11], env->r[12],
                  env->r[13], env->r[14], env->r[15], n,
                  env->insn_count);
}

/*
 * 伪 call 注入（call-on-pc 门控，默认关）。
 *
 * 语义：在 call_on_pc 这条指令**执行之前**，把 r4 设为 call_arg4、RP(dr1) 设为
 * call_ret（0 则用下一条 PC）、PC 设为 call_target，返回 1 让翻译层 exit_tb。
 * 目标函数 ret 时回到 call_ret，然后那条原始指令会在下一圈照常执行。
 * 不走栈，所以用的是当前上下文的栈（比如空闲任务栈），别在栈很浅的地方用。
 */
uint32_t HELPER(fr_callprobe)(CPUArchState *env, uint32_t pc, uint32_t next_pc)
{
    if (env->call_on_pc == 0 || pc != env->call_on_pc) {
        return 0;
    }
    if (env->call_after_step != 0 && env->insn_count < env->call_after_step) {
        return 0;
    }
    if (env->call_seq && env->call_seq[0] != '\0') {
        const char *p = env->call_seq;
        uint32_t idx = 0;
        while (*p && idx < env->call_seq_idx) {
            const char *semi = strchr(p, ';');
            if (!semi) { return 0; }
            p = semi + 1;
            idx++;
        }
        if (!*p) { return 0; }
        const char *semi = strchr(p, ';');
        size_t len = semi ? (size_t)(semi - p) : strlen(p);
        char buf[128];
        if (len >= sizeof(buf)) { len = sizeof(buf) - 1; }
        memcpy(buf, p, len);
        buf[len] = '\0';
        uint32_t prev_r0 = env->r[0];
        uint32_t prev_r4 = env->r[4];
        uint32_t args[5] = { 0, 0, 0, 0, 0 };
        int n = 0;
        char *tok = strtok(buf, ":");
        while (tok && n < 5) {
            if (strcmp(tok, "r0") == 0 || strcmp(tok, "R0") == 0) {
                args[n] = prev_r0;
            } else if (strcmp(tok, "r4") == 0 || strcmp(tok, "R4") == 0) {
                args[n] = prev_r4;
            } else {
                args[n] = (uint32_t)strtoul(tok, NULL, 0);
            }
            n++;
            tok = strtok(NULL, ":");
        }
        if (n >= 1 && args[0] != 0) {
            bool has_more = (semi && semi[1] != '\0');
            if (env->call_seq_idx == 0 && env->call_sp != 0) {
                env->r[15] = env->call_sp;
            }
            if (env->call_seq_idx > 0 && env->call2_after_step != 0 &&
                env->insn_count < env->call2_after_step) {
                return 0;
            }
            if (n >= 2) { env->r[4] = args[1]; }
            if (n >= 3) { env->r[5] = args[2]; }
            if (n >= 4) { env->r[6] = args[3]; }
            if (n >= 5) { env->r[7] = args[4]; }
            env->rp = has_more ? pc : next_pc;
            env->pc = args[0];
            env->call_seq_idx++;
            qemu_log_mask(LOG_UNIMP,
                          "FR-CALL-SEQ[%u]: prev_r0=0x%08x prev_r4=0x%08x -> call 0x%08x "
                          "r4=0x%08x r5=0x%08x r6=0x%08x r7=0x%08x ret=0x%08x "
                          "(steps=%" PRIu64 ")\n",
                          env->call_seq_idx - 1, prev_r0, prev_r4, args[0],
                          env->r[4], env->r[5], env->r[6], env->r[7],
                          env->rp, env->insn_count);
            return 1;
        }
        return 0;
    }
    uint32_t effective_max = env->call_max ? (env->call_max + (env->call2_target ? 1u : 0u)) : 0u;
    uint32_t target = env->call_target;
    if (effective_max != 0 && env->call_count >= effective_max) {
        return 0;
    }
    bool is_call2 = false;
    if (env->call_count == 1 && env->call2_target != 0) {
        if (env->call2_after_step != 0 && env->insn_count < env->call2_after_step) {
            return 0;
        }
        target = env->call2_target;
        is_call2 = true;
    }
    env->call_count++;
    if (env->call_noint != 0) {
        env->ps &= ~(1u << 4);   /* 清 PS.I：屏蔽外部中断（节拍），调试用，不自动恢复 */
        qemu_log_mask(LOG_UNIMP,
                      "FR-CALL: call-noint 已清 PS.I（ps=0x%08x）\n", env->ps);
    }
    env->r[4] = env->call_arg4;
    if (env->call_sp != 0) {
        env->r[15] = env->call_sp;
    }
    if (env->call_frame != 0) {
        /* 与 trans_enter() 同口径：R14→[R15-4]（大端），R14=R15-4，R15-=frame*4 */
        uint32_t old_sp = env->r[15];
        uint32_t r14_slot = (old_sp - 4u) & 0xFFFFFFFFu;
        uint8_t r14_be[4] = {
            (uint8_t)(env->r[14] >> 24),
            (uint8_t)(env->r[14] >> 16),
            (uint8_t)(env->r[14] >> 8),
            (uint8_t)(env->r[14] & 0xFFu),
        };
        MemTxResult wr = address_space_write(&address_space_memory, r14_slot,
                                             MEMTXATTRS_UNSPECIFIED,
                                             r14_be, sizeof(r14_be));

        if (wr != MEMTX_OK) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "FR-CALL: 警告 call-frame 压栈失败 addr=0x%08x (res=%d)\n",
                          r14_slot, (int)wr);
        }
        env->r[14] = r14_slot;
        env->r[15] = (old_sp - env->call_frame * 4u) & 0xFFFFFFFFu;
    }
    if (env->call_target == 0x1FB206u) {
        uint8_t ctx_buf[4] = { 0 };
        MemTxResult mr = address_space_read(&address_space_memory, 0x9F5A3118u,
                                            MEMTXATTRS_UNSPECIFIED,
                                            ctx_buf, sizeof(ctx_buf));
        uint32_t ctx_ptr = ((uint32_t)ctx_buf[0] << 24) |
                           ((uint32_t)ctx_buf[1] << 16) |
                           ((uint32_t)ctx_buf[2] << 8) |
                           (uint32_t)ctx_buf[3];

        if (mr == MEMTX_OK && ctx_ptr == 0) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "FR-CALL: 警告 call-target=0x1FB206 时 "
                          "u32[0x9F5A3118]==0（未设置屏幕上下文指针）；"
                          "可能解引用空指针并跑飞到 0x00000000 / 0xFFFFFF90，"
                          "建议配合 poke-set=9F5A3118:9F5B,9F5A311A:DD30 使用\n");
        }
    }
    env->rp = (!is_call2 && env->call_ret) ? env->call_ret : next_pc;
    env->pc = target;
    qemu_log_mask(LOG_UNIMP,
                  "FR-CALL: 在 pc=0x%08x 劫持 → call 0x%08x r4=0x%08x ret=0x%08x"
                  "（第 %u 次 steps=%" PRIu64 "）\n",
                  pc, target, env->call_arg4, env->rp,
                  env->call_count, env->insn_count);
    return 1;
}

/*
 * 寄存器反事实（regset-on-pc 门控，默认关）。
 *
 * 为什么要它：§69 追到 0x138466 `cmp #1, r4` 时，用 reglog 看到 r4=0，
 * 但"如果 r4=1 会怎样"只能靠改代码重编（慢），或者继续猜调用者（更慢）。
 * 这个探针只在该 PC 上把某个寄存器改成指定值，回答"下游到底走不走"。
 *
 * 与 poke 的分工：poke 写 RAM（内核对象），regset 写寄存器；两者都不碰地址
 * 空间，所以不会触发本 target 在"TB 内 MMIO 回编"那条路上的 fatal（§30.1）。
 */
void HELPER(fr_regset)(CPUArchState *env, uint32_t pc)
{
    /* regset-set 只解析一次（单 CPU；格式 PC:REG:VAL,PC:REG:VAL,… 十六进制） */
    static bool parsed;
    static uint32_t n_set;
    static uint32_t set_pc[8], set_reg[8], set_val[8];
    static unsigned n;
    unsigned i, reg;
    uint32_t old;

    if (!parsed) {
        parsed = true;
        if (env->regset_set != NULL && *env->regset_set != '\0') {
            const char *p = env->regset_set;

            while (*p != '\0' && n_set < 8) {
                char *end = NULL;
                unsigned long a = strtoul(p, &end, 16);

                if (end == p) {
                    break;
                }
                p = end;
                while (*p == ' ') {
                    p++;
                }
                if (*p != ':') {
                    break;
                }
                p++;
                {
                    unsigned long r = strtoul(p, &end, 10);

                    if (end == p) {
                        break;
                    }
                    p = end;
                    while (*p == ' ') {
                        p++;
                    }
                    if (*p != ':') {
                        break;
                    }
                    p++;
                    {
                        unsigned long v = strtoul(p, &end, 16);

                        if (end == p) {
                            break;
                        }
                        p = end;
                        set_pc[n_set] = (uint32_t)a;
                        set_reg[n_set] = (uint32_t)(r & 0xF);
                        set_val[n_set] = (uint32_t)v;
                        n_set++;
                    }
                }
                while (*p == ' ' || *p == ',') {
                    p++;
                }
            }
        }
    }

    if (env->regset_max != 0 && n >= env->regset_max) {
        return;
    }

    if (n_set == 0) {
        /* 单组形式 */
        reg = env->regset_reg & 0xF;
        n++;
        old = env->r[reg];
        env->r[reg] = env->regset_val;
        qemu_log_mask(LOG_UNIMP,
                      "FR: REGSET pc=0x%08x r%u 0x%08x -> 0x%08x（第 %u 次 steps=%"
                      PRIu64 "）\n",
                      pc, reg, old, env->regset_val, n, env->insn_count);
        return;
    }

    for (i = 0; i < n_set; i++) {
        if (set_pc[i] != pc) {
            continue;
        }
        reg = set_reg[i];
        old = env->r[reg];
        env->r[reg] = set_val[i];
        n++;
        qemu_log_mask(LOG_UNIMP,
                      "FR: REGSET pc=0x%08x r%u 0x%08x -> 0x%08x（第 %u 次 steps=%"
                      PRIu64 "）\n",
                      pc, reg, old, set_val[i], n, env->insn_count);
        return;
    }
}

/*
 * SP + 栈顶两字采样（诊断用，splog-on-pc 门控）。
 *
 * 为什么需要它：`-d cpu` 在 TB 边界打寄存器组时 `PC=` 那一行常常还写着上一条
 * 块的首址（"滞后一块"），所以"reti 之前 SP 是多少、栈上是哪两个词"抓不准。
 * reti 弹的正好是 [SP]=PC、[SP+4]=PS，这三样一起打出来才能判断"弹的是不是
 * 真帧"。逐字节读 address_space_ldub（而非 cpu_ldub_data/cpu_ldl_data），
 * 理由同 fr_logw：无 _ra 的 CPU 读写遇到 MMIO(watch) 会要求回编 TB，本
 * target 那条路会 fatal；直接访问地址空间不触发回编。
 */
void HELPER(fr_splog)(CPUArchState *env, uint32_t pc)
{
    static int n;
    uint32_t sp = fr_get_sp(env, 0);   /* reti 实际弹的那个（与 fr_reti 同口径） */
    uint32_t w0 = 0, w1 = 0;
    int i;

    if (n >= (int)env->splog_max) {
        return;
    }
    for (i = 0; i < 4; i++) {
        w0 = (w0 << 8) | address_space_ldub(&address_space_memory, sp + i,
                                            MEMTXATTRS_UNSPECIFIED, NULL);
    }
    for (i = 0; i < 4; i++) {
        w1 = (w1 << 8) | address_space_ldub(&address_space_memory,
                                            sp + 4 + i,
                                            MEMTXATTRS_UNSPECIFIED, NULL);
    }
    n++;
    qemu_log_mask(LOG_UNIMP,
                  "FR: SP 采样 pc=0x%08x sp=0x%08" PRIx32 " ps=0x%08" PRIx32
                  " [sp]=0x%08" PRIx32 " [sp+4]=0x%08" PRIx32
                  "（r15=0x%08" PRIx32 " ssp=0x%08" PRIx32
                  " usp=0x%08" PRIx32 "，第 %d 次 steps=%" PRIu64 "）\n",
                  pc, sp, env->ps, w0, w1,
                  env->r[15], env->ssp, env->usp, n, env->insn_count);
}

/*
 * PS 变化日志（PS 不在内存里，logw/dumpmem 都看不到）。
 *
 * 挂在一条高频 PC 上，只在值变化时打一行。实测用途：把它挂在系统调用出口的
 * `reti`(0x406E2) 上，就能直接看到"ILM 从 0x1F 掉到 0x1E"发生在第几步、
 * 那一次是哪个 syscall 返回的（docs §33.3）。
 */
void HELPER(fr_pslog)(CPUArchState *env, uint32_t pc)
{
    static uint32_t last;
    static int inited;

    if (!inited || env->ps != last) {
        qemu_log_mask(LOG_UNIMP,
                      "FR: PS 0x%08" PRIx32 " -> 0x%08" PRIx32
                      "（pc=0x%08x steps=%" PRIu64 "）\n",
                      inited ? last : 0, env->ps, pc, env->insn_count);
        inited = 1;
        last = env->ps;
    }
}

/*
 * 设备侧请求一条中断（**真硬件语义：锁存，不丢**）。
 *
 * 与 fr_raise_irq 的区别，一句话：那个是探针，这个是硬件。
 *   * 探针（注入）在"当场不可受理"时直接丢弃 —— 宁可丢事件，也不要在内核里
 *     建一个 PS=0x1E 的错帧（§33/§37 的教训）；
 *   * 硬件必须**挂起**：I=0 或 level >= ILM 时先存着，等条件满足再受理。
 *     REALOS 正是靠这一点 —— 它写 0x44 请求调度时 `stilm #0x1E` 还生效，
 *     级别 0x1E >= ILM 0x1E，于是调度被自然推迟到 reti 回到任务上下文之后
 *     （frbox V11 §7.7 的结论，docs/03-frbox.md）。
 *
 * 调用点：hw/fr/d300_disp.c（0x44 请求调度寄存器）。
 */
/*
 * 设备事件（evt-every 门控，默认关）：请求一次 vec 0x1B。
 *
 * 0x1B 的 ISR（0x12FDB4）自己读 u8[0x60] 判"有没有事件"，有就
 * `set_flg(3, 0x20)` —— 这正是任务 5 在 `twai_flg(3, 0x74…)` 等的那一位
 * （§47.4 已证明任一位就够）。所以我们只负责"把线拉起来"，语义全在固件里。
 */
void HELPER(fr_evt)(CPUArchState *env, uint32_t pc)
{
    static int all_log = -1;

    if (all_log < 0) {
        all_log = fr_env_on("D300_TICKLOG");        /* 每次请求都打（诊断） */
    }
    env->evt_budget = env->evt_every;
    if (env->insn_count < env->evt_after) {
        return;
    }
    env->evt_count++;

    fr_request_irq(env, 0x1B, 0x12);

    if (all_log || env->evt_count <= 5 || (env->evt_count % 200) == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR: evt #%u（vec 0x1B lvl 0x12，pc=0x%08x steps=%" PRIu64
                      " ps=0x%08x）\n", env->evt_count, pc, env->insn_count,
                      env->ps);
    }
}

/*
 * 第二路设备事件（evt2-every 门控，默认关）。
 *
 * 用途：flag 6 的唯一来源是 vec 0x29（ISR 0x1A5432 只读 u16[0x401C0000] 的
 * bit15，为真就 `set_flg(6, 0x10000)`）。那一路的"完成位"由 hw/fr/d300_done.c
 * 提供，这里只负责按节拍把中断线拉起来。
 */
void HELPER(fr_evt2)(CPUArchState *env, uint32_t pc)
{
    static int all_log = -1;

    if (all_log < 0) {
        all_log = fr_env_on("D300_TICKLOG");
    }
    env->evt2_budget = env->evt2_every;
    if (env->insn_count < env->evt2_after) {
        return;
    }
    env->evt2_count++;

    /*
     * 有 evt2-vecs 就按列表轮转（首次调用时解析一次），否则用单向量 evt2_vec。
     * 轮转是为了把"整条串口流水线"都拉起来（§56.2）：任务 3 等的是 0x970F
     * 的九个位，逐个向量分别跑只能点到其中三位。
     */
    if (fr_evt2_n_vecs == 0 && env->evt2_vecs && *env->evt2_vecs) {
        const char *p2 = env->evt2_vecs;

        while (*p2 && fr_evt2_n_vecs < (int)sizeof(fr_evt2_vecs)) {
            char *end = NULL;
            unsigned long v = strtoul(p2, &end, 0);

            if (end == p2) {
                break;
            }
            fr_evt2_vecs[fr_evt2_n_vecs++] = (uint8_t)(v & 0xFF);
            p2 = (*end == ',') ? end + 1 : end;
            while (*p2 == ' ') {
                p2++;
            }
        }
    }
    fr_request_irq(env,
                   fr_evt2_n_vecs ?
                   fr_evt2_vecs[fr_evt2_idx % fr_evt2_n_vecs] : env->evt2_vec,
                   0x12);
    if (fr_evt2_n_vecs) {
        fr_evt2_idx = (fr_evt2_idx + 1) % fr_evt2_n_vecs;
    }

    if (all_log || env->evt2_count <= 5 || (env->evt2_count % 200) == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR: evt2 #%u（vec 0x%02X lvl 0x12，pc=0x%08x steps=%"
                      PRIu64 "）\n", env->evt2_count, env->evt2_vec, pc,
                      env->insn_count);
    }
}

/*
 * 系统节拍（tick-every 门控，默认关）。
 *
 * 只做一件事：请求一次 vec 0x18（ICR(0x448)=0x12，见 0x040456）。
 * tick 计数、延时队列递减、到期摘链、写 0x44 请求派发，全部由固件 ISR
 * （0x04046E → 0x040A44）自己完成 —— 我们不碰内核数据结构。
 */
void HELPER(fr_tick)(CPUArchState *env, uint32_t pc)
{
    env->tick_budget = env->tick_every;
    if (env->insn_count < env->tick_after) {
        return;                     /* 节拍也要等系统初始化完（见 cpu.h） */
    }
    env->tick_count++;

    fr_request_irq(env, 0x18, 0x12);

    if (env->tick_count <= 5 || (env->tick_count % 500) == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR: tick #%u（vec 0x18 lvl 0x12，pc=0x%08x steps=%" PRIu64
                      "）\n", env->tick_count, pc, env->insn_count);
    }
}
