/*
 * fr_debug.c —— FR30/FR60 内存注入/探针/寄存器日志与 flash 钩子（自 helper.c 拆分）
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "exec/helper-proto.h"
#include "exec/address-spaces.h"

static bool fr_dumpmem_done;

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
