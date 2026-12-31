/*
 * fr_irq.c —— FR30/FR60 外部中断请求/撤销/ICR-EIT 钩子（自 helper.c 拆分）
 *
 * 仅做模块化搬迁，保持仲裁口径与默认路径不变。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "exec/helper-proto.h"

extern uint16_t fr_poke_ld16(uint32_t addr);
extern void fr_poke_st16(uint32_t addr, uint16_t val);

static bool fr_env_on(const char *name)
{
    const char *v = getenv(name);

    return v != NULL && *v != '\0' && *v != '0';
}

static uint32_t fr_irq_alt_seq;

void fr_irq_reset_state(void);

void fr_irq_reset_state(void)
{
    fr_irq_alt_seq = 0;
}

/*
 * reti 之后重新看一下中断线（docs §51）。
 *
 * 只在"确实有设备请求挂着"时才动 CPUState，所以默认配置（不建设备、不注入）
 * 一条指令的行为都不变 —— 35/35 闸门就是这么保住的。
 */
void fr_irq_recheck(CPUArchState *env)
{
    CPUState *cs = env_cpu(env);
    unsigned v;

    for (v = 0; v < 256; v++) {
        if (env->irq_pend[v]) {
            cs->interrupt_request |= CPU_INTERRUPT_HARD;
            cpu_exit(cs);
            return;
        }
    }
}

/* Round 75：默认关的 FR60 ICR 中断级别联动钩子（NULL=不联动，逐字节零改动）。
 * 注册方（d300_icr.c）仅在 D300_ICR=1 且 D300_ICU_ICR_LEVELS=1 时设置。 */
static fr_icr_level_fn fr_icr_level_cb;
static void *fr_icr_level_opaque;
static bool fr_icu_log_enabled;

void fr_set_icr_level_hook(fr_icr_level_fn fn, void *opaque)
{
    fr_icr_level_cb = fn;
    fr_icr_level_opaque = opaque;
    fr_icu_log_enabled = fn != NULL && fr_env_on("D300_ICU_LOG");
}

/* Round 76：默认关的 FR60 EIT 向量表取址钩子（NULL=逐字节零改动）。
 * 注册方（d300_tbr.c）仅在 D300_TBR_VEC=1 时设置。 */
fr_vec_addr_fn fr_vec_addr_cb;
void *fr_vec_addr_opaque;

void fr_set_vec_addr_hook(fr_vec_addr_fn fn, void *opaque)
{
    fr_vec_addr_cb = fn;
    fr_vec_addr_opaque = opaque;
}

void fr_request_irq(CPUArchState *env, unsigned vec, unsigned level)
{
    CPUState *cs = env_cpu(env);
    unsigned v = vec & 0xFF;
    unsigned hw_level = level & 0x1Fu;

    /*
     * Round 75：FR60 ICR 动态级别联动（默认关）。AN205263 §2.1.1.1 /
     * §2.3 Table 1 规定外设中断级别由对应 ICRxx 决定，31=禁用；
     * 通过钩子把设备硬编码级别替换为 ICR 当前值，使 ICR 与 fr_request_irq
     * 仲裁建立联动。默认钩子为 NULL，行为与既有一致。
     */
    if (fr_icr_level_cb != NULL) {
        unsigned icr_level = fr_icr_level_cb(v, hw_level, fr_icr_level_opaque);

        if (fr_icu_log_enabled) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-ICU: vec=0x%02x sw=%u icr=%u %s\n",
                          v, hw_level, icr_level,
                          icr_level == 31U ? "disabled" : "enabled");
        }
        if (icr_level == 31U) {
            /* ICR=0x1F（复位值/禁用）：不锁存该请求 */
            return;
        }
        hw_level = icr_level & 0x1Fu;
    }

    /*
     * 锁存到"按向量"的位图里（docs §51）：多个设备源可以同时挂着，仲裁在
     * fr_cpu_exec_interrupt 里按"级别号最小 + ILM 允许"挑一个。
     * 旧版只有一个槽，后到的请求会把前面的顶掉 —— 实测就是"请求 27 次、
     * 受理 11 次"那种对不上的数字（0x44 派发请求在 boot 期被挡住的几十步里
     * 会被设备请求顶掉，反之亦然）。
     */
    env->irq_pend[v] = 1;
    env->irq_lvl[v] = hw_level;

    cs->interrupt_request |= CPU_INTERRUPT_HARD;
    /* 停在单指令自环里时 TB 之间是直连的，不打断就永远不会回来仲裁 */
    cpu_exit(cs);

}

void fr_cancel_irq(CPUArchState *env, unsigned vec)
{
    CPUState *cs = env_cpu(env);
    unsigned v = vec & 0xFF;
    bool more = env->irq_pending != 0;

    env->irq_pend[v] = 0;
    for (v = 0; v < 256 && !more; v++) {
        more = env->irq_pend[v] != 0;
    }
    if (!more) {
        cs->interrupt_request &= ~CPU_INTERRUPT_HARD;
    }
}

void HELPER(fr_raise_irq)(CPUArchState *env, uint32_t pc, uint32_t vec)
{
    CPUState *cs = env_cpu(env);

    env->inject_ret_pc = pc;

    /*
     * 门槛：不是为了改变硬件行为，是为了回答"什么时候给中断才有意义"。
     * 早给 = 打断初始化（退回地址恒 0x40384）；等 REALOS 派发之后再给，
     * 才是在模拟"外部事件把空闲任务叫醒"。
     *
     * 被门槛挡住时把预算重置成 min(inject_every, 64)：既不会每 1000 条
     * 才重新看一次门槛（那会漏掉很长一段），也不会每条指令都进来（太贵）。
     */
    if ((env->inject_after != 0 && env->insn_count < env->inject_after) ||
        (env->inject_arm_pc != 0 && !env->inject_armed)) {
        if (env->inject_every) {
            env->inject_budget = MIN(env->inject_every, (uint64_t)64);
        }
        return;
    }

    /*
     * 只在"此刻就能受理"时才发起（I=1 且级号 < ILM）。
     *
     * 为什么必须当场判：请求位一旦挂起，受理可能被推迟到**内核里**（应用在
     * 临界区里 I=0 时就会这样），中断帧于是带上内核的 PS=0x1E，任务恢复后
     * ILM 永久降级、所有等待类服务被 §32 的闸门挡掉（§33/§37 实测）。
     * 宁可丢掉这一次事件，也不要建一个上下文错误的帧。
     */
    if (!env->inject_force) {
        if (!FR_PS_I(env->ps)) {
            return;
        }
        if ((env->inject_level & 0x1F) >= FR_PS_ILM(env->ps)) {
            return;
        }
    }

    env->irq_fired = 1;
    env->irq_pending = 1;
    env->irq_vec = env->inject_vec & 0xFF;
    env->irq_level = env->inject_level & 0x1F;

    /*
     * 交替向量：偶数次用 inject_vec，奇数次用 inject_vec_alt（见 cpu.h）。
     * 必须放在上面两行**之后** —— 第一版写在前面，被这两行直接覆盖，
     * 结果交替注入完全没生效（trace 与单向量配置逐位相同）。
     */
    if (env->inject_vec_alt) {
        if (fr_irq_alt_seq++ & 1) {
            env->irq_vec = env->inject_vec_alt & 0xFF;
        }
    }
    /* 调用点指定的向量优先级最高（`inject-on-pc-vec`，见 cpu.h） */
    if (vec) {
        env->irq_vec = vec & 0xFF;
    }

    /*
     * 带着事件进来：先在 REALOS 的待处理位图上置一位，再拉中断线。
     * 顺序很重要 —— 入口 0x40D32 会 `xchb` 原子读-清这张位图，
     * 位先到才能被读到。见 cpu.h 里 inject_set_addr 的注释。
     */
    if (env->inject_set_addr != 0 && env->inject_set_mask != 0) {
        uint16_t old = fr_poke_ld16(env->inject_set_addr);

        fr_poke_st16(env->inject_set_addr,
                     old | (uint16_t)env->inject_set_mask);
        qemu_log_mask(LOG_UNIMP,
                      "FR: 事件位 0x%08x: 0x%04x -> 0x%04x（16位大端写，steps=%" PRIu64
                      "）\n", env->inject_set_addr, old,
                      old | (uint16_t)env->inject_set_mask, env->insn_count);
    }

    /*
     * 第二处（可选）：同上，但打在别的地方。用途见 cpu.h 的
     * inject_set2_addr —— 验证"入口取到非 0 位之后，还要 TCB 状态字那几位
     * 才会走 0x40CFC"这条链（§46）。
     */
    if (env->inject_set2_addr != 0 && env->inject_set2_mask != 0) {
        uint16_t old = fr_poke_ld16(env->inject_set2_addr);

        fr_poke_st16(env->inject_set2_addr,
                     old | (uint16_t)env->inject_set2_mask);
        qemu_log_mask(LOG_UNIMP,
                      "FR: 事件位2 0x%08x: 0x%04x -> 0x%04x（16位大端写，steps=%" PRIu64
                      "）\n", env->inject_set2_addr, old,
                      old | (uint16_t)env->inject_set2_mask, env->insn_count);
    }

    cs->interrupt_request |= CPU_INTERRUPT_HARD;
    /*
     * 光置位不够：guest 停在单指令自环里时，TB 之间是直连的，
     * 主循环根本不回来，仲裁永远不会发生（实测 300 万步 0 次）。
     * cpu_exit() 是 QEMU 给的"打断当前 TB 链"入口，必须成对使用。
     */
    cpu_exit(cs);

    /*
     * 这一行是"注入到底有没有落地"的唯一现场：req 是 CPUState 上的请求位，
     * pending 是本 target 的待受理标志。两个都对了才谈得上仲裁。
     */
    qemu_log_mask(LOG_UNIMP, "FR: 注入请求 vec=0x%02X lvl=0x%02X steps=%"
                  PRIu64 "（req=0x%x pending=%d cflags_next_tb=0x%x）\n",
                  env->irq_vec & 0xFF,
                  env->irq_level & 0x1F, env->insn_count,
                  cs->interrupt_request, env->irq_pending, cs->cflags_next_tb);

    /*
     * 周期注入：把下一次触发点往后推 inject_every。
     * 用 insn_count 重算而不是累加，这样即使中途被 I 位/ILM 拦下若干次、
     * 或受理时 +1，也不会越拖越偏、更不会永远错过。
     */
    if (env->inject_every) {
        env->inject_budget = env->inject_every;   /* 重置预算（条） */
    }
}
