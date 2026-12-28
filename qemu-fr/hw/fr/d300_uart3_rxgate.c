/*
 * d300_uart3_rxgate.c —— Round 105：A-CPU UART3（A↔B IPC 链路）
 * 固件 0x0AD304..0x0AD322 长度门与 0x0AD316 校验门 RAM 状态机纯函数
 * 诊断模型（默认关 D300_A_UART3_RXGATE=1）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
 * Ch.24 §24.4.2 Table 24-6（SMR:MD2MD1MD0=010 时钟同步，1B 全双工 SPI
 * 移位寄存器每 SCK 采样 1 字节）、§24.5.1 Fig.24-13（SCK 边沿逐字节采样）、
 * §24.5 Table 24-12（RX 中断条件），承接 Round 104 遗留「滑窗未与固件
 * [0x41848] 长度计数 / [0x41A56] 累加器 RAM 状态绑定」。
 *
 * 固件静态语义（见 results/analysis/r49_a_ipc_ack_gate.md）：
 *   0x0ACFEE..0x0ACFF4 : [0x41848] = 0x0002 初始化
 *   0x0AD294..0x0AD2DC : r8=[0x4184A] count, r9=[0x4184C],
 *                        r10=[0x41A63] accum, r11=[0x41848], r12=[0x41844] len
 *   0x0AD2DA..0x0AD2E2 : 每字节累加进 [0x41A63]
 *   0x0AD2E4..0x0AD2F6 : count==len 的末字节同时加进 [0x4184C] 与 [0x41848]
 *   0x0AD304..0x0AD314 : 长度门 target = len + [0x41848] - 1,
 *                        与 count 相等（0x0AD312 cmp / 0x0AD314 bne）才进校验段
 *   0x0AD316..0x0AD322 : 校验门 accum==0xFF 通过，否则 [0x41A56] |= 0x09
 *   0x0AD43A..0x0AD442 : RLT50 2.5s 重试 [0x41A56] |= 0x0C
 *
 * 仅诊断输出，不接管 UART3 寄存器/定时器/IRQ、不改客户机内存、不伪造上游事件；
 * 默认关（D300_A_UART3_RXGATE 未开）逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart3_rxgate.h"

/* 纯函数：0x0AD304..0x0AD314 长度门目标 = len + [0x41848] - 1（16 位环绕）。 */
uint16_t d300_uart3_rxgate_len_target(uint16_t len, uint16_t w41848)
{
    return (uint16_t)(len + w41848 - 1);
}

/* 纯函数：长度门相等匹配 0x0AD312 cmp / 0x0AD314 bne。 */
bool d300_uart3_rxgate_len_pass(uint16_t count, uint16_t target)
{
    return count == target;
}

/* 纯函数：0x0AD2F6 sth r11 —— 末字节加进 [0x41848]（16 位环绕）。
 * 客户机实证：初值 0x0002 + FE = 0x0100、+ FF = 0x0101、+ 00 = 0x0002。 */
uint16_t d300_uart3_rxgate_last_add(uint16_t w41848, uint8_t last_b)
{
    return (uint16_t)(w41848 + (uint16_t)last_b);
}

/* 纯函数：0x0AD316..0x0AD31C 校验门 [0x41A63] == 0xFF 通过。 */
bool d300_uart3_rxgate_cksum_pass(uint8_t accum)
{
    return accum == 0xFFu;
}

/* 纯函数：0x0AD322 校验失败置 |=0x09；0x0AD442 RLT50 重试置 |=0x0C。 */
uint8_t d300_uart3_rxgate_fail_bits(uint8_t flags, bool cksum_fail,
                                    bool timeout)
{
    uint8_t out = flags;

    if (cksum_fail) {
        out |= 0x09u;
    }
    if (timeout) {
        out |= 0x0Cu;
    }
    return out;
}

/* 纯函数：长度门 + 校验门组合判定。
 * 返回 2 = 长度门通过且校验通过；
 *       1 = 长度门通过但校验失败（0x0AD322 置 0x09）；
 *       0 = 长度门未通过（0x0AD314 跳过校验段）。
 * last_add_applied 输出当前 count==len 时末字节是否加进 [0x41848]。 */
int d300_uart3_rxgate_eval(uint16_t len, uint16_t w41848, uint16_t count,
                           uint8_t accum, bool *last_add_applied)
{
    uint16_t target = d300_uart3_rxgate_len_target(len, w41848);

    if (last_add_applied != NULL) {
        *last_add_applied = (count == len);
    }
    if (!d300_uart3_rxgate_len_pass(count, target)) {
        return 0;
    }
    return d300_uart3_rxgate_cksum_pass(accum) ? 2 : 1;
}

/* 顺序与 probe_r105_uart3_rxgate.py 的 EVAL_VEC / AUX_VEC 一致 */
typedef struct Uart3RxgateEvalVec {
    const char *tag;
    uint16_t len;
    uint16_t w41848;
    uint16_t count;
    uint8_t accum;
    uint16_t expect_target;
    int expect_eval;
    int expect_last_add;
} Uart3RxgateEvalVec;

static const Uart3RxgateEvalVec rxgate_eval_vec[] = {
    /* R49 真实双机 natural：10B 00×9 FE，末字节累加 [0x41848]=0x0002→0x0100 */
    { "fw_natural_fe",   9, 0x0100, 10, 0xFE,  264, 0, 0 },
    /* R49 反事实 subst_ff：末字节 FE→FF 累加得 [0x41848]=0x0101 */
    { "fw_natural_ff",   9, 0x0101, 10, 0xFF,  265, 0, 0 },
    /* R49 合成帧 synth_fe：第 10 字节改 00、追加 FE，[0x41848] 保持 2 */
    { "synth_fe",        9, 0x0002, 10, 0xFE,   10, 1, 0 },
    /* R49 合成帧 synth_ff：累加和 0xFF 通过校验门 */
    { "synth_ff",        9, 0x0002, 10, 0xFF,   10, 2, 0 },
    /* 初始化态与中间计数：长度门未到；count==len 时末字节累加条件命中 */
    { "init_state",      9, 0x0002,  0, 0x00,   10, 0, 0 },
    { "mid_count",       9, 0x0002,  9, 0x10,   10, 0, 1 },
    { "len10_synth_ff", 10, 0x0002, 11, 0xFF,   11, 2, 0 },
    /* 16 位环绕反事实 */
    { "wrap_target",     9, 0xFFF8,  0, 0xFF,    0, 2, 0 },
    { "cksum_zero",      9, 0x0002, 10, 0x00,   10, 1, 0 },
    { "count_past_gate", 9, 0x0002, 11, 0xFE,   10, 0, 0 },
};

typedef struct Uart3RxgateAuxVec {
    const char *tag;
    uint16_t a;
    uint8_t b;
    uint8_t c;
    uint16_t expect;
} Uart3RxgateAuxVec;

static const Uart3RxgateAuxVec rxgate_aux_vec[] = {
    /* last_add: [0x41848] + last_b */
    { "last_add_fe", 0x0002, 0xFE, 0, 0x0100 },
    { "last_add_ff", 0x0002, 0xFF, 0, 0x0101 },
    { "last_add_00", 0x0002, 0x00, 0, 0x0002 },
    /* fail_bits: c=bit0 cksum_fail / bit1 timeout；a=初始 flags */
    { "fail_cksum",  0x20, 0, 1, 0x29 },
    { "fail_timeout",0x20, 0, 2, 0x2C },
    { "fail_both",   0x20, 0, 3, 0x2D },
    { "fail_none",   0x20, 0, 0, 0x20 },
};

void d300_uart3_rxgate_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(rxgate_eval_vec); i++) {
        const Uart3RxgateEvalVec *v = &rxgate_eval_vec[i];
        uint16_t target = d300_uart3_rxgate_len_target(v->len, v->w41848);
        bool last_add = false;
        int eval = d300_uart3_rxgate_eval(v->len, v->w41848, v->count,
                                          v->accum, &last_add);
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART3-RXGATE-TEST: %s len=%u w41848=0x%04x "
                      "count=%u accum=0x%02x target=%u eval=%d last_add=%d "
                      "exp_target=%u exp_eval=%d exp_last_add=%d %s\n",
                      v->tag, (unsigned)v->len, (unsigned)v->w41848,
                      (unsigned)v->count, (unsigned)v->accum,
                      (unsigned)target, eval, last_add ? 1 : 0,
                      (unsigned)v->expect_target, v->expect_eval,
                      v->expect_last_add,
                      (target == v->expect_target && eval == v->expect_eval
                       && (last_add ? 1 : 0) == v->expect_last_add)
                          ? "PASS" : "FAIL");
    }
    for (i = 0; i < ARRAY_SIZE(rxgate_aux_vec); i++) {
        const Uart3RxgateAuxVec *v = &rxgate_aux_vec[i];
        uint16_t got;

        if (i < 3) {
            got = d300_uart3_rxgate_last_add(v->a, v->b);
        } else {
            got = d300_uart3_rxgate_fail_bits((uint8_t)v->a,
                                              (v->c & 1u) != 0,
                                              (v->c & 2u) != 0);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART3-RXGATE-TEST: %s a=0x%04x b=0x%02x c=%u "
                      "got=0x%04x exp=0x%04x %s\n",
                      v->tag, (unsigned)v->a, (unsigned)v->b,
                      (unsigned)v->c, (unsigned)got, (unsigned)v->expect,
                      (got == v->expect) ? "PASS" : "FAIL");
    }
}
