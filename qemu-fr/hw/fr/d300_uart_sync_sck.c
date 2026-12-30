/*
 * d300_uart_sync_sck.c —— Round 245：FR80 MB91610 CSIO/FBYTE SCK 帧预算
 * 计数诊断模型（默认关）。
 *
 * 仅纯函数与一次性自检；运行期在 UART1 TDR 写路径输出 SYNC-SCK 诊断行，
 * 不修改任何寄存器、FIFO、中断或客户机内存，默认关零改动。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_sync.h"
#include "d300_uart_sync_sck.h"
#include "d300_uart_smr.h"
#include "d300_uart_fmt.h"

int d300_uart_sync_role_pair(int scr_ms, uint8_t smr)
{
    if (d300_uart_smr_mode(smr) != 2) {
        return -2;
    }
    if (scr_ms) {
        return d300_uart_smr_clk_out(smr) ? -1 : 0;
    }
    return d300_uart_smr_clk_out(smr) ? 1 : -1;
}

void d300_uart_sync_sck_plan(uint8_t smr, uint8_t escr,
                             uint8_t fcr0, uint8_t fcr1,
                             uint8_t fbyte1, uint8_t fbyte2,
                             D300UartSyncSckPlan *plan)
{
    if (plan == NULL) {
        return;
    }
    memset(plan, 0, sizeof(*plan));
    plan->role = d300_uart_sync_role(smr);
    /* FSEL=0 -> TX FIFO1 / RX FIFO2；FSEL=1 -> TX FIFO2 / RX FIFO1。 */
    plan->tx_fifo = (fcr1 & 0x01u) ? 2 : 1;
    plan->fe = (plan->tx_fifo == 2)
        ? ((fcr0 & 0x02u) != 0) : ((fcr0 & 0x01u) != 0);
    plan->fbyte = (plan->tx_fifo == 2) ? fbyte2 : fbyte1;
    plan->bits = d300_uart_sync_frame_bits(smr, escr);
    if (plan->role < 0 || plan->bits <= 0) {
        plan->frames = 0;
        plan->pulses = 0;
        plan->edges = 0;
        return;
    }
    plan->frames = plan->fe ? plan->fbyte : 1;
    plan->pulses = (plan->role == 1) ? plan->frames * plan->bits : 0;
    plan->edges = plan->pulses * 2;
}

typedef struct SyncSckVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint8_t fcr0;
    uint8_t fcr1;
    uint8_t fbyte1;
    uint8_t fbyte2;
    int role;
    int tx_fifo;
    int fe;
    int fbyte;
    int frames;
    int bits;
    int pulses;
} SyncSckVec;

static const SyncSckVec sync_sck_vec[] = {
    /* 固件自然 SMR=0x4F、FIFO 禁能：每 TDR 写 1 帧 8 位 8 个 SCK 脉冲 */
    { "fw_sync_fifo_off",          0x4Fu, 0x00u, 0x00u, 0x00u,   0u,   0u, 1, 1, 0,   0,   1, 8,    8 },
    /* FSEL=0 -> TX FIFO1 -> FE1/FBYTE1 */
    { "fsel0_fe1_fbyte1_3",       0x4Fu, 0x00u, 0x01u, 0x00u,   3u,   9u, 1, 1, 1,   3,   3, 8,   24 },
    { "fsel0_fe1_select_fbyte1",  0x4Fu, 0x00u, 0x01u, 0x00u,   1u,   9u, 1, 1, 1,   1,   1, 8,    8 },
    /* FSEL=1 -> TX FIFO2 -> FE2/FBYTE2 */
    { "fsel1_fe2_fbyte2_2",       0x4Fu, 0x00u, 0x02u, 0x01u,   5u,   2u, 1, 2, 1,   2,   2, 8,   16 },
    /* FSEL 选中 TX FIFO 与 FEx 不匹配时按 FIFO 禁能处理（1 帧） */
    { "fsel0_fe2_only_tx1_off",   0x4Fu, 0x00u, 0x02u, 0x00u,   4u,   2u, 1, 1, 0,   4,   1, 8,    8 },
    { "fsel1_fe1_only_tx2_off",   0x4Fu, 0x00u, 0x01u, 0x01u,   4u,   2u, 1, 2, 0,   2,   1, 8,    8 },
    /* FIFO 使能且 FBYTE=0 -> 0 帧 0 脉冲（保守边界） */
    { "fsel0_fe1_fbyte1_zero",    0x4Fu, 0x00u, 0x01u, 0x00u,   0u,   5u, 1, 1, 1,   0,   0, 8,    0 },
    /* FBYTE 8 位上限 255 帧 */
    { "fsel0_fe1_fbyte1_255",     0x4Fu, 0x00u, 0x01u, 0x00u, 255u,   0u, 1, 1, 1, 255, 255, 8, 2040 },
    /* 5/6/7/9 位帧宽与 FBYTE 相乘 */
    { "fsel0_fe1_5bit_fbyte2",    0x4Fu, 0x01u, 0x01u, 0x00u,   2u,   0u, 1, 1, 1,   2,   2, 5,   10 },
    { "fsel1_fe2_9bit_fbyte3",    0x4Fu, 0x04u, 0x02u, 0x01u,   0u,   3u, 1, 2, 1,   3,   3, 9,   27 },
    /* SCKE=0 从属：帧预算仍计算，但 SCK 脉冲/边沿恒 0 */
    { "slave_scke0_fifo1_fbyte4", 0x4Du, 0x00u, 0x01u, 0x00u,   4u,   0u, 0, 1, 1,   4,   4, 8,    0 },
    { "slave_scke0_fifo_off",     0x4Du, 0x00u, 0x00u, 0x00u,   0u,   0u, 0, 1, 0,   0,   1, 8,    0 },
    { "slave_fsel1_fifo2_fbyte7", 0x4Du, 0x00u, 0x02u, 0x01u,   0u,   7u, 0, 2, 1,   7,   7, 8,    0 },
    /* 非 mode2（mode0/mode4 I2C）无同步帧 */
    { "nonmode0_no_sync",         0x0Fu, 0x00u, 0x01u, 0x00u,   4u,   0u, -1, 1, 1,  4,   0, 0,    0 },
    { "mode4_i2c_no_sync",        0x8Fu, 0x00u, 0x02u, 0x01u,   0u,   2u, -1, 2, 1,  2,   0, 0,    0 },
    /* ESCR:L2L1L0=101 非法宽度 -> 0 位 0 脉冲 */
    { "bad_len_101_no_sync",      0x4Fu, 0x05u, 0x01u, 0x00u,   3u,   0u, 1, 1, 1,   3,   0, 0,    0 },
};

int d300_uart_sync_sck_selftest(void)
{
    size_t i;
    int fails = 0;

    for (i = 0; i < ARRAY_SIZE(sync_sck_vec); i++) {
        const SyncSckVec *v = &sync_sck_vec[i];
        D300UartSyncSckPlan p;
        bool ok;

        d300_uart_sync_sck_plan(v->smr, v->escr, v->fcr0, v->fcr1,
                                v->fbyte1, v->fbyte2, &p);
        ok = (p.role == v->role && p.tx_fifo == v->tx_fifo &&
              p.fe == v->fe && p.fbyte == v->fbyte &&
              p.frames == v->frames && p.bits == v->bits &&
              p.pulses == v->pulses && p.edges == v->pulses * 2);
        if (!ok) {
            fails++;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-SYNC-SCK-TEST: %s smr=0x%02x escr=0x%02x "
                      "fcr0=0x%02x fcr1=0x%02x fbyte=%d role=%d fifo=%d "
                      "fe=%d frames=%d bits=%d pulses=%d edges=%d %s\n",
                      v->tag, v->smr, v->escr, v->fcr0, v->fcr1, v->fbyte,
                      p.role, p.tx_fifo, p.fe, p.frames, p.bits, p.pulses,
                      p.edges, ok ? "PASS" : "FAIL");
    }

    /* 反事实：主从配对冲突、FIFO/FBYTE 门控与位宽非恒真。 */
    {
        D300UartSyncSckPlan off, on, slave, zero;
        bool cf_ok;

        d300_uart_sync_sck_plan(0x4Fu, 0x00u, 0x00u, 0x00u, 3u, 0u, &off);
        d300_uart_sync_sck_plan(0x4Fu, 0x00u, 0x01u, 0x00u, 3u, 0u, &on);
        d300_uart_sync_sck_plan(0x4Du, 0x00u, 0x01u, 0x00u, 3u, 0u, &slave);
        d300_uart_sync_sck_plan(0x4Fu, 0x00u, 0x01u, 0x00u, 0u, 0u, &zero);
        cf_ok = (d300_uart_sync_role_pair(0, 0x4Fu) == 1 &&
                 d300_uart_sync_role_pair(1, 0x4Du) == 0 &&
                 d300_uart_sync_role_pair(1, 0x4Fu) == -1 &&
                 d300_uart_sync_role_pair(0, 0x4Du) == -1 &&
                 d300_uart_sync_role_pair(0, 0x0Fu) == -2 &&
                 off.frames == 1 && on.frames == 3 &&
                 off.pulses != on.pulses &&
                 slave.pulses == 0 && on.pulses > 0 &&
                 zero.frames == 0 && zero.pulses == 0 &&
                 on.pulses == 24 && on.edges == 48);
        if (!cf_ok) {
            fails++;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-SYNC-SCK-TEST: counterfactual %s "
                      "(off_p=%d on_p=%d slave_p=%d zero_p=%d)\n",
                      cf_ok ? "PASS" : "FAIL", off.pulses, on.pulses,
                      slave.pulses, zero.pulses);
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-UART-SYNC-SCK-TEST RESULT %s (fails=%d cases=%zu)\n",
                  fails == 0 ? "PASS" : "FAIL", fails, ARRAY_SIZE(sync_sck_vec));
    return fails;
}
