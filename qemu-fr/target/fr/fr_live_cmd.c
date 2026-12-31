/*
 * fr_live_cmd.c —— 运行时操作通道（interactive ops）helper（自 helper.c 拆分）
 *
 * 仅做模块化搬迁，保持命令格式、限流与日志语义不变。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "cpu.h"
#include "exec/address-spaces.h"
#include "exec/memory.h"
#include "exec/helper-proto.h"

#define FR_LIVE_CMD_MAX 16384
static char fr_live_last[FR_LIVE_CMD_MAX + 1];
static gsize fr_live_last_len;
static gint64 fr_live_last_poll_us;
static gint64 fr_live_last_err_us;
static bool fr_live_poll_inited;

void fr_live_cmd_reset_state(void);

void fr_live_cmd_reset_state(void)
{
    fr_live_poll_inited = false;
    fr_live_last_poll_us = 0;
    fr_live_last_err_us = 0;
}

/* ------------------------------------------------------------------ live-cmd */
/*
 * 运行时操作通道（interactive ops）：从外部命令文件读取"写客户机 RAM"的命令。
 *
 * 设计要点（详见 results/analysis/interactive_ops_design.md）：
 *   - 默认关：live-cmd-file 为 NULL/空时 translate.c 不会插 helper；helper 自己
 *     也先判空，所以既有运行路径逐位不变。
 *   - 只在文件内容变化时执行：每次调用先按 live-cmd-poll-ms 节流，再读整个小文件
 *     （上限 16KB）与上次内容比较；相同直接返回。前端每次更新都写递增 seq/ts
 *     注释头，因此同一键连按也是不同内容。
 *   - 只写可写 RAM：address_space_translate 确认目标 MemoryRegion 是 RAM 且非 ROM、
 *     非 ram_device，且本次访问不跨区，然后才 address_space_read/write。
 *     不碰 MMIO/设备回调，也不碰 PC/寄存器，所以不需要 exit_tb。
 *   - 大端：W16/W32 按大端字节序编码；对齐要求 W16 2 字节、W32 4 字节（W8 任意）。
 *
 * 命令文件（文本，LF/CRLF 均可，# 起为注释）：
 *   W8/W16/W32 ADDR VAL         直接赋值
 *   OR8/OR16/OR32 ADDR MASK     读-改-写 |= MASK
 *   AND8/AND16/AND32 ADDR MASK  读-改-写 &= MASK
 *   ADD8/ADD16/ADD32 ADDR VAL   读-改-写 += VAL（模 2^width）
 *   SUB8/SUB16/SUB32 ADDR VAL   读-改-写 -= VAL（模 2^width）
 *   INC8/INC16/INC32 ADDR MAX   饱和 +1：旧值 < MAX 才加 1，否则不变
 *   DEC8/DEC16/DEC32 ADDR MIN   饱和 -1：旧值 > MIN 才减 1，否则不变
 *   ZERO ADDR LEN               把可写 RAM 区间 [ADDR,ADDR+LEN) 清零（均 4 字节对齐）
 *   ADDR:VAL16                  简写，等价 OR16 ADDR VAL16
 * 数字均为十六进制，可带 0x 前缀；空行忽略。
 */
static const char *fr_live_skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\r') {
        p++;
    }
    return p;
}

static bool fr_live_parse_hex(const char **pp, uint32_t *out)
{
    const char *p = fr_live_skip_ws(*pp);
    char *end = NULL;
    unsigned long long v;

    if (!g_ascii_isxdigit(*p)) {
        return false;
    }
    errno = 0;
    v = strtoull(p, &end, 16);
    if (end == p || errno != 0 || v > 0xFFFFFFFFull) {
        return false;
    }
    *pp = end;
    *out = (uint32_t)v;
    return true;
}

static void fr_live_encode(uint8_t *buf, unsigned width, uint32_t v)
{
    unsigned i;

    for (i = 0; i < width; i++) {
        buf[width - 1 - i] = (uint8_t)(v >> (8 * i));
    }
}

static uint32_t fr_live_decode(const uint8_t *buf, unsigned width)
{
    uint32_t v = 0;
    unsigned i;

    for (i = 0; i < width; i++) {
        v = (v << 8) | buf[i];
    }
    return v;
}

/* 只对可写 RAM 做 width 字节读写（拒绝 MMIO / ROM / ram_device / 跨区） */
static bool fr_live_ram_io(uint32_t addr, uint8_t *buf, unsigned width,
                           bool is_write)
{
    MemoryRegion *mr;
    hwaddr xlat = 0, plen = width;   /* 注意：plen 是入/出参，须先置请求长度 */
    MemTxResult res;

    rcu_read_lock();
    mr = address_space_translate(&address_space_memory, addr, &xlat, &plen,
                                 is_write, MEMTXATTRS_UNSPECIFIED);
    if (mr == NULL || !memory_region_is_ram(mr) ||
        memory_region_is_rom(mr) || memory_region_is_ram_device(mr) ||
        plen < width) {
        rcu_read_unlock();
        return false;
    }
    rcu_read_unlock();
    if (is_write) {
        res = address_space_write(&address_space_memory, addr,
                                  MEMTXATTRS_UNSPECIFIED, buf, width);
    } else {
        res = address_space_read(&address_space_memory, addr,
                                 MEMTXATTRS_UNSPECIFIED, buf, width);
    }
    return res == MEMTX_OK;
}

static void fr_live_apply_line(CPUArchState *env, const char *path,
                               unsigned lineno, char *line, uint32_t pc,
                               unsigned *ok, unsigned *fail)
{
    static const struct {
        const char *name;
        int kind;            /* 0=写, 1=OR, 2=AND, 3=ADD, 4=SUB */
        unsigned width;      /* 1/2/4 字节 */
    } ops[] = {
        { "W8", 0, 1 }, { "W16", 0, 2 }, { "W32", 0, 4 },
        { "OR8", 1, 1 }, { "OR16", 1, 2 }, { "OR32", 1, 4 },
        { "AND8", 2, 1 }, { "AND16", 2, 2 }, { "AND32", 2, 4 },
        { "ADD8", 3, 1 }, { "ADD16", 3, 2 }, { "ADD32", 3, 4 },
        { "SUB8", 4, 1 }, { "SUB16", 4, 2 }, { "SUB32", 4, 4 },
        { "INC8", 5, 1 }, { "INC16", 5, 2 }, { "INC32", 5, 4 },
        { "DEC8", 6, 1 }, { "DEC16", 6, 2 }, { "DEC32", 6, 4 },
    };
    char *hash = strchr(line, '#');
    const char *p, *args, *q;
    size_t wlen, i;
    int kind = -1;
    unsigned width = 0;
    uint32_t addr = 0, val = 0;
    uint8_t buf[4];

    if (hash != NULL) {
        *hash = '\0';
    }
    p = fr_live_skip_ws(line);
    if (*p == '\0') {
        return;                       /* 空行/纯注释：不算命令 */
    }
    args = p;
    while (*args != '\0' && *args != ' ' && *args != '\t' && *args != '\r') {
        args++;
    }
    wlen = (size_t)(args - p);
    for (i = 0; i < G_N_ELEMENTS(ops); i++) {
        if (wlen == strlen(ops[i].name) &&
            g_ascii_strncasecmp(p, ops[i].name, wlen) == 0) {
            kind = ops[i].kind;
            width = ops[i].width;
            break;
        }
    }

    if (kind < 0 && wlen == 4 &&
        g_ascii_strncasecmp(p, "ZERO", 4) == 0) {
        /* ZERO ADDR LEN：把可写 RAM 区间清零（4 字节对齐；用于切屏前清帧缓冲） */
        uint32_t len2 = 0;
        uint8_t zbuf[256];

        q = args;
        if (!fr_live_parse_hex(&q, &addr) || !fr_live_parse_hex(&q, &len2) ||
            *fr_live_skip_ws(q) != '\0' || len2 == 0 ||
            (addr & 3u) != 0 || (len2 & 3u) != 0) {
            (*fail)++;
            error_report("FR-LIVE: %s:%u: ZERO 参数无效（格式：ZERO 地址 长度，"
                         "均十六进制且 4 字节对齐）", path, lineno);
            return;
        }
        memset(zbuf, 0, sizeof(zbuf));
        for (i = 0; i < len2; ) {
            unsigned chunk = (unsigned)MIN((uint32_t)sizeof(zbuf), len2 - i);

            if (!fr_live_ram_io(addr + (uint32_t)i, zbuf, chunk, true)) {
                (*fail)++;
                error_report("FR-LIVE: %s:%u: ZERO 清零 [0x%08x] 失败"
                             "（不是可写 RAM 或跨区）", path, lineno,
                             addr + (uint32_t)i);
                return;
            }
            i += chunk;
        }
        (*ok)++;
        return;
    }
    if (kind < 0) {
        /* ADDR:VAL16 简写（= OR16） */
        q = p;
        if (fr_live_parse_hex(&q, &addr)) {
            q = fr_live_skip_ws(q);
            if (*q == ':') {
                q++;
                if (fr_live_parse_hex(&q, &val) &&
                    *fr_live_skip_ws(q) == '\0') {
                    kind = 1;
                    width = 2;
                }
            }
        }
        if (kind < 0) {
            (*fail)++;
            error_report("FR-LIVE: %s:%u: 无法解析命令 \"%s\""
                         "（支持 W8/16/32、OR/AND/ADD/SUB 8/16/32、ZERO、ADDR:VAL16）",
                         path, lineno, p);
            return;
        }
    } else {
        q = args;
        if (!fr_live_parse_hex(&q, &addr) ||
            !fr_live_parse_hex(&q, &val) ||
            *fr_live_skip_ws(q) != '\0') {
            (*fail)++;
            error_report("FR-LIVE: %s:%u: 命令参数无效：\"%s\""
                         "（格式：操作码 地址 值，十六进制）", path, lineno, p);
            return;
        }
    }

    if (width == 1) {
        val &= 0xFFu;
    } else if (width == 2) {
        val &= 0xFFFFu;
        if ((addr & 1u) != 0) {
            (*fail)++;
            error_report("FR-LIVE: %s:%u: 地址 0x%08x 未按 2 字节对齐，已跳过",
                         path, lineno, addr);
            return;
        }
    } else if ((addr & 3u) != 0) {
        (*fail)++;
        error_report("FR-LIVE: %s:%u: 地址 0x%08x 未按 4 字节对齐，已跳过",
                     path, lineno, addr);
        return;
    }

    if (kind == 0) {
        fr_live_encode(buf, width, val);
        if (!fr_live_ram_io(addr, buf, width, true)) {
            (*fail)++;
            error_report("FR-LIVE: %s:%u: 写 [0x%08x] 失败（不是可写 RAM 或跨区），"
                         "已跳过", path, lineno, addr);
            return;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-LIVE: 写 [0x%08x] 0x%0*x（%u 字节）pc=0x%08x steps=%"
                      PRIu64 "\n", addr, (int)(width * 2), val, width, pc,
                      env->insn_count);
    } else {
        uint32_t old, nv;

        if (!fr_live_ram_io(addr, buf, width, false)) {
            (*fail)++;
            error_report("FR-LIVE: %s:%u: 读 [0x%08x] 失败（不是 RAM 或跨区），"
                         "已跳过", path, lineno, addr);
            return;
        }
        old = fr_live_decode(buf, width);
        switch (kind) {
        case 1:  nv = old | val; break;
        case 2:  nv = old & val; break;
        case 3:  nv = old + val; break;
        case 4:  nv = old - val; break;
        case 5:  nv = (old < val) ? old + 1 : old; break;   /* INC: val=上限 */
        default: nv = (old > val) ? old - 1 : old; break;   /* DEC: val=下限 */
        }
        if (width == 1) {
            nv &= 0xFFu;
        } else if (width == 2) {
            nv &= 0xFFFFu;
        }
        if (nv != old) {
            fr_live_encode(buf, width, nv);
            if (!fr_live_ram_io(addr, buf, width, true)) {
                (*fail)++;
                error_report("FR-LIVE: %s:%u: 回写 [0x%08x] 失败，已跳过",
                             path, lineno, addr);
                return;
            }
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-LIVE: %s [0x%08x] 0x%0*x -> 0x%0*x（%u 字节）"
                      "pc=0x%08x steps=%" PRIu64 "\n",
                      kind == 1 ? "OR" : kind == 2 ? "AND" :
                      kind == 3 ? "ADD" : kind == 4 ? "SUB" :
                      kind == 5 ? "INC" : "DEC", addr,
                      (int)(width * 2), old, (int)(width * 2), nv, width,
                      pc, env->insn_count);
    }
    (*ok)++;
}

/*
 * 运行时操作通道 helper（live-cmd-file 门控，默认关）。
 * 由 translate.c 在 live-cmd-pc 命中点和/或每 live-cmd-every 条指令处调用。
 */
void HELPER(fr_live_cmd)(CPUArchState *env, uint32_t pc)
{
    const char *path = env->live_cmd_file;
    gchar *contents = NULL;
    gsize len = 0;
    GError *err = NULL;
    gint64 now;
    unsigned ok = 0, fail = 0;

    /*
     * 按步轮询进来时先重置预算：即使下面因节流/文件未变提前返回也必须重置，
     * 否则预算停在 <=0，下一条指令又会进来（变成每步都调用）。
     */
    if (env->live_cmd_every != 0) {
        env->live_cmd_budget = env->live_cmd_every;
    }
    if (path == NULL || *path == '\0') {
        return;
    }
    now = g_get_monotonic_time();
    if (env->live_cmd_poll_ms != 0 && fr_live_poll_inited &&
        now - fr_live_last_poll_us < (gint64)env->live_cmd_poll_ms * 1000) {
        return;
    }
    fr_live_poll_inited = true;
    fr_live_last_poll_us = now;

    if (!g_file_get_contents(path, &contents, &len, &err)) {
        if (now - fr_live_last_err_us >= G_USEC_PER_SEC) {
            fr_live_last_err_us = now;
            error_report("FR-LIVE: 读命令文件 %s 失败：%s", path,
                         err != NULL ? err->message : "未知错误");
        }
        if (err != NULL) {
            g_error_free(err);
        }
        g_free(contents);
        return;
    }
    if (len > FR_LIVE_CMD_MAX) {
        if (fr_live_last_len != len) {
            fr_live_last_len = len;
            error_report("FR-LIVE: 命令文件 %s 过大（%zu > %d 字节），整批忽略",
                         path, (size_t)len, FR_LIVE_CMD_MAX);
        }
        g_free(contents);
        return;
    }
    if (len == fr_live_last_len && memcmp(contents, fr_live_last, len) == 0) {
        g_free(contents);
        return;
    }
    memcpy(fr_live_last, contents, len);
    fr_live_last[len] = '\0';
    fr_live_last_len = len;

    {
        const char *p = contents;
        unsigned lineno = 0;

        while (*p != '\0') {
            const char *eol = strchr(p, '\n');
            size_t llen = (eol != NULL) ? (size_t)(eol - p) : strlen(p);
            char lbuf[512];

            if (llen > 0 && p[llen - 1] == '\r') {
                llen--;
            }
            lineno++;
            if (llen >= sizeof(lbuf)) {
                fail++;
                error_report("FR-LIVE: %s:%u: 命令行过长（%zu 字节，上限 %zu），"
                             "已跳过", path, lineno, llen, sizeof(lbuf) - 1);
            } else {
                memcpy(lbuf, p, llen);
                lbuf[llen] = '\0';
                fr_live_apply_line(env, path, lineno, lbuf, pc, &ok, &fail);
            }
            if (eol == NULL) {
                break;
            }
            p = eol + 1;
        }
    }

    if (ok + fail != 0) {
        error_report("FR-LIVE: 应用命令 %u 条（成功 %u / 失败 %u）pc=0x%08x "
                     "steps=%" PRIu64, ok + fail, ok, fail, pc,
                     env->insn_count);
    }
    g_free(contents);
}

/*
 * 寄存器采样（reglog-on-pc / reglog-on-pc2 / reglog-on-pc3 门控，默认关）。
 *
 * 打 r0..r7 与 ps。README 里那句"`-d cpu` 的 PC= 行会滞后一块"在寄存器上
 * 同样成立，读 ISR 的操作数时非常容易看错（§52 的 lduh/sth 就是这么踩的）。
 */
