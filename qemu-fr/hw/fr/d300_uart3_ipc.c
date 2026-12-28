/*
 * d300_uart3_ipc.c —— Round 103：A-CPU UART3（A↔B IPC 链路）寄存器配置与
 * 11 字节帧契约解码纯函数模型（默认关 D300_A_UART3_IPC=1）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.4.1·§24.13.1 Table 24-18 /
 * §24.4.8 BGR，以及 Round 50/51/53/56/58 已确证的 1B 全双工 SPI 统一帧契约。
 *
 * 默认关（D300_A_UART3_IPC 未开）逐字节零改动；仅诊断输出，不接管中断/定时器。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart3_ipc.h"
#include "d300_uart_smr.h"
#include "d300_uart_fmt.h"
#include "d300_uart_scr.h"

/* 纯函数：mode 2 时钟同步角色（1=主控 SCKE=1 输出 SCK、0=从属、-1=非 mode2）。 */
int d300_uart3_ipc_role(uint8_t smr)
{
    if (d300_uart_smr_mode(smr) != 2) {
        return -1;
    }
    return d300_uart_smr_clk_out(smr) ? 1 : 0;
}

/* 纯函数：mode 2 同步帧位数 = 仅数据位（5..9）；非 mode2 返回 0。 */
int d300_uart3_ipc_frame_bits(uint8_t smr, uint8_t escr)
{
    if (d300_uart_smr_mode(smr) != 2) {
        return 0;
    }
    return d300_uart_fmt_data_bits(escr);
}

/* 纯函数：FR80 §24.4.8 BGR 分频 b = Φ/(v+1)；v=0 停计数器返回 0。 */
uint64_t d300_uart3_ipc_bps(uint16_t bgr, uint64_t clk_hz)
{
    if (bgr == 0 || clk_hz == 0) {
        return 0;
    }
    return clk_hz / ((uint64_t)bgr + 1ULL);
}

/* 纯函数：SCR 控制位紧凑编码（bit0=UPCL,bit1=RXE,bit2=TXE,
 * bit3=RIE,bit4=TIE,bit5=TBIE），与 probe_r103 独立 Python 口径一致。 */
uint8_t d300_uart3_ipc_scr_flags(uint8_t scr)
{
    return (uint8_t)((d300_uart_scr_upcl(scr) ? 0x01u : 0)
        | (d300_uart_scr_rxe(scr) ? 0x02u : 0)
        | (d300_uart_scr_txe(scr) ? 0x04u : 0)
        | (d300_uart_scr_rie(scr) ? 0x08u : 0)
        | (d300_uart_scr_tie(scr) ? 0x10u : 0)
        | (d300_uart_scr_tbie(scr) ? 0x20u : 0));
}

/* 纯函数：11 字节帧首末字节互补校验 X+Y==0xFF（Round 50/58 统一契约）。 */
bool d300_uart3_ipc_frame_cksum_ok(uint8_t x, uint8_t y)
{
    return ((unsigned)x + (unsigned)y) == 0xFFu;
}

/* 纯函数：11 字节帧 `X 00×9 Y` 契约：n==11、frame[1..9] 全 0（含 frame[9]==0）、
 * X+Y==0xFF；任一不满足返回 false（反事实非恒真）。 */
bool d300_uart3_ipc_frame_ok(const uint8_t *frame, int n)
{
    int i;

    if (frame == NULL || n != 11) {
        return false;
    }
    for (i = 1; i <= 9; i++) {
        if (frame[i] != 0) {
            return false;
        }
    }
    return d300_uart3_ipc_frame_cksum_ok(frame[0], frame[10]);
}

/* 顺序与 probe_r103_uart3_ipc.py 的 MANUAL_VEC 一致：
 * (tag, op, smr, escr, scr, bgr, frame_hex, expect)
 *   op: 0=role, 1=frame_bits, 2=bps(clk=16M), 3=scr_flags, 4=frame_ok
 */
typedef struct Uart3IpcVec {
    const char *tag;
    unsigned op;
    uint8_t smr;
    uint8_t escr;
    uint8_t scr;
    uint16_t bgr;
    const char *frame_hex;
    uint64_t expect;
} Uart3IpcVec;

static const Uart3IpcVec uart3_ipc_selftest_vec[] = {
    /* 客户机自然 UART3 配置：SMR=0x43 mode2 主控、ESCR=0x80(8位)、SCR=0x83、BGR=0x0031 */
    { "fw_role_master",       0, 0x43, 0x80, 0x83, 0x0031, NULL, 1 },
    { "fw_frame_bits_8",      1, 0x43, 0x80, 0x83, 0x0031, NULL, 8 },
    { "fw_bgr_0031_320000",   2, 0x43, 0x80, 0x83, 0x0031, NULL, 320000 },
    { "fw_scr_83_flags",      3, 0x43, 0x80, 0x83, 0x0031, NULL, 0x07 },
    /* 反事实：SCKE=0 从属、非 mode2、SCR 中断使能组合 */
    { "role_slave_scke0",     0, 0x41, 0x80, 0x83, 0x0031, NULL, 0 },
    { "role_async_mode0",     0, 0x03, 0x80, 0x83, 0x0031, NULL, (uint64_t)-1 },
    { "role_mode4_i2c",       0, 0x83, 0x80, 0x83, 0x0031, NULL, (uint64_t)-1 },
    { "bits_escr_5",          1, 0x43, 0x81, 0x83, 0x0031, NULL, 5 },
    { "bits_escr_9",          1, 0x43, 0x84, 0x83, 0x0031, NULL, 9 },
    { "bits_escr_illegal",    1, 0x43, 0x85, 0x83, 0x0031, NULL, 0 },
    { "bits_async_returns0",  1, 0x03, 0x80, 0x83, 0x0031, NULL, 0 },
    { "bps_bgr0_stopped",     2, 0x43, 0x80, 0x83, 0x0000, NULL, 0 },
    { "bps_bgr000f_1000000",  2, 0x43, 0x80, 0x83, 0x000f, NULL, 1000000 },
    { "scr_rie_tie_bie",      3, 0x43, 0x80, 0x9F, 0x0031, NULL, 0x3F },
    { "scr_zero",             3, 0x43, 0x80, 0x00, 0x0031, NULL, 0x00 },
    /* 11 字节帧契约正/反事实 */
    { "frame_01_00x9_fe",     4, 0, 0, 0, 0, "01000000000000000000fe", 1 },
    { "frame_03_00x9_fc",     4, 0, 0, 0, 0, "03000000000000000000fc", 1 },
    { "frame_bad_cksum",      4, 0, 0, 0, 0, "0100000000000000000001", 0 },
    { "frame_nonzero_mid",    4, 0, 0, 0, 0, "01000000000000000001fe", 0 },
    { "frame_short_10",       4, 0, 0, 0, 0, "010000000000000000fe", 0 },
};

void d300_uart3_ipc_selftest(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(uart3_ipc_selftest_vec); i++) {
        const Uart3IpcVec *v = &uart3_ipc_selftest_vec[i];
        uint8_t frame[16] = {0};
        int n = 0;
        uint64_t got = 0;

        if (v->frame_hex != NULL) {
            const char *p = v->frame_hex;
            while (p[0] && p[1] && n < 16) {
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
                p += 2;
            }
        }
        switch (v->op) {
        case 0:  got = (uint64_t)(int64_t)d300_uart3_ipc_role(v->smr); break;
        case 1:  got = (uint64_t)d300_uart3_ipc_frame_bits(v->smr, v->escr); break;
        case 2:  got = d300_uart3_ipc_bps(v->bgr, 16000000ULL); break;
        case 3:  got = d300_uart3_ipc_scr_flags(v->scr); break;
        default: got = d300_uart3_ipc_frame_ok(frame, n) ? 1ULL : 0ULL; break;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART3-IPC-TEST: %s op=%u smr=0x%02x escr=0x%02x "
                      "scr=0x%02x bgr=0x%04x got=%llu exp=%llu %s\n",
                      v->tag, v->op, v->smr, v->escr, v->scr, v->bgr,
                      (unsigned long long)got, (unsigned long long)v->expect,
                      got == v->expect ? "PASS" : "FAIL");
    }
}
