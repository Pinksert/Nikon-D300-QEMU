/*
 * d300_uart3_frame.c —— Round 104：A-CPU UART3（A↔B IPC 链路）字节级
 * 11 字节帧接收滑动窗口与 0x0AD316 校验门纯函数诊断模型（默认关
 * D300_A_UART3_FRAME=1）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
 * Ch.24 §24.4.2 Table 24-6（SMR:MD2MD1MD0=010 时钟同步，1B 全双工 SPI
 * 移位寄存器每 SCK 采样 1 字节）、§24.5.1 Fig.24-13（SCK 边沿逐字节采样）、
 * §24.5 Table 24-12（RX 中断条件），以及 Round 50/51/53/56/58/103 已确证的
 * A↔B 固件统一 11 字节帧契约 `X 00×9 Y`（frame[9]==0、X+Y==0xFF）与
 * A 侧 0x0AD316 校验通过点。
 *
 * 仅诊断输出，不接管 UART3 寄存器/定时器/IRQ、不改客户机内存、不伪造上游事件；
 * 默认关（D300_A_UART3_FRAME 未开）逐字节零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart3_frame.h"
#include "d300_uart3_ipc.h"

void d300_uart3_frame_reset(D300Uart3Frame *st)
{
    if (st == NULL) {
        return;
    }
    memset(st->win, 0, sizeof(st->win));
    st->n = 0;
    st->frames = 0;
    st->pass = 0;
    st->fail = 0;
}

/* 纯函数：11 字节帧契约判定。
 * 返回 1 = 通过（frame[1..9] 全 0 含 frame[9]==0，且 X+Y==0xFF）；
 * 返回 0 = 中间非零（frame[9]!=0 或 frame[1..8]!=0）；
 * 返回 -1 = 中间全零但首末字节互补校验失败（X+Y!=0xFF）。 */
int d300_uart3_frame_gate(const uint8_t *win)
{
    int i;

    if (win == NULL) {
        return 0;
    }
    for (i = 1; i <= 9; i++) {
        if (win[i] != 0) {
            return 0;
        }
    }
    return d300_uart3_ipc_frame_cksum_ok(win[0], win[10]) ? 1 : -1;
}

/* 纯函数：按 SCK 逐字节推入 11 字节滑动窗口；满 11 字节时返回 true
 * 并统计一次校验门结果，下一字节起窗口左移 1 字节继续滑窗。 */
bool d300_uart3_frame_push(D300Uart3Frame *st, uint8_t b)
{
    int i;

    if (st == NULL) {
        return false;
    }
    if (st->n < D300_UART3_FRAME_LEN) {
        st->win[st->n++] = b;
    } else {
        for (i = 0; i < D300_UART3_FRAME_LEN - 1; i++) {
            st->win[i] = st->win[i + 1];
        }
        st->win[D300_UART3_FRAME_LEN - 1] = b;
    }
    if (st->n == D300_UART3_FRAME_LEN) {
        st->frames++;
        if (d300_uart3_frame_gate(st->win) == 1) {
            st->pass++;
        } else {
            st->fail++;
        }
        return true;
    }
    return false;
}

/* 顺序与 probe_r104_uart3_frame.py 的 FRAME_VEC 一致：
 * (tag, frame_hex, expect_gate) */
typedef struct Uart3FrameVec {
    const char *tag;
    const char *hex;
    int expect;
} Uart3FrameVec;

static const Uart3FrameVec uart3_frame_selftest_vec[] = {
    /* 客户机自然 11 字节帧与 Round 62 重映射帧 */
    { "fw_natural_01_fe",     "01000000000000000000fe",  1 },
    { "remap_03_fc",          "03000000000000000000fc",  1 },
    { "remap_05_fa",          "05000000000000000000fa",  1 },
    { "cmd_b0x01_alt",        "01000000000000000000fe",  1 },
    /* 反事实：首末互补失败、中间非零、frame[9] 非零 */
    { "bad_cksum_01_01",      "0100000000000000000001", -1 },
    { "bad_cksum_03_00",      "0300000000000000000000", -1 },
    { "mid_byte_nonzero",     "01000000000000000001fe",  0 },
    { "frame9_nonzero",       "01000000000000000100fe",  0 },
    { "all_zero_frame",       "0000000000000000000000", -1 },
    { "ff_00_frame",          "ff00000000000000000000",  1 },
};

void d300_uart3_frame_selftest(void)
{
    size_t i;
    int k;
    D300Uart3Frame st;

    for (i = 0; i < ARRAY_SIZE(uart3_frame_selftest_vec); i++) {
        const Uart3FrameVec *v = &uart3_frame_selftest_vec[i];
        uint8_t frame[D300_UART3_FRAME_LEN] = {0};
        int n = 0, ready = 0, gate = 0;
        const char *p = v->hex;

        d300_uart3_frame_reset(&st);
        while (p[0] && p[1] && n < D300_UART3_FRAME_LEN) {
            unsigned b = 0;
            if (p[0] >= '0' && p[0] <= '9') {
                b = (unsigned)(p[0] - '0') << 4;
            } else if (p[0] >= 'a' && p[0] <= 'f') {
                b = (unsigned)(p[0] - 'a' + 10) << 4;
            } else if (p[0] >= 'A' && p[0] <= 'F') {
                b = (unsigned)(p[0] - 'A' + 10) << 4;
            }
            if (p[1] >= '0' && p[1] <= '9') {
                b |= (unsigned)(p[1] - '0');
            } else if (p[1] >= 'a' && p[1] <= 'f') {
                b |= (unsigned)(p[1] - 'a' + 10);
            } else if (p[1] >= 'A' && p[1] <= 'F') {
                b |= (unsigned)(p[1] - 'A' + 10);
            }
            frame[n++] = (uint8_t)b;
            if (d300_uart3_frame_push(&st, (uint8_t)b)) {
                ready = 1;
            }
            p += 2;
        }
        gate = d300_uart3_frame_gate(frame);
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART3-FRAME-TEST: %s hex=%s ready=%d gate=%d "
                      "exp=%d %s\n",
                      v->tag, v->hex, ready, gate, v->expect,
                      (ready == 1 && gate == v->expect) ? "PASS" : "FAIL");
    }

    /* 滑窗连续两帧：11 字节首帧 + 11 字节次帧 = 12 个窗口，
     * 自然帧与坏校验帧各 11 个窗口、其中 1 或 2 个对齐通过。 */
    d300_uart3_frame_reset(&st);
    for (k = 0; k < 2; k++) {
        const uint8_t *f = (k == 0)
            ? (const uint8_t *)"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\xfe"
            : (const uint8_t *)"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\xfc";
        int j;
        for (j = 0; j < D300_UART3_FRAME_LEN; j++) {
            (void)d300_uart3_frame_push(&st, f[j]);
        }
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-UART3-FRAME-TEST: slide_2frames frames=%llu pass=%llu "
                  "fail=%llu %s\n",
                  (unsigned long long)st.frames,
                  (unsigned long long)st.pass,
                  (unsigned long long)st.fail,
                  (st.frames == 12 && st.pass >= 1 && st.fail >= 1)
                      ? "PASS" : "FAIL");
}
