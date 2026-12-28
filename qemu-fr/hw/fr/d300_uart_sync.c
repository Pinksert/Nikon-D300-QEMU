/*
 * d300_uart_sync.c —— Round 102：FR80 MB91610 UART 时钟同步模式 2 位串行
 * 移位编解码与 SCKE/SOE/BDS 门控纯函数模型（默认关）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2 Table 24-6、§24.4.4 Table 24-8、§24.5.2 Clock-Synchronous Mode。
 *
 * 与 Round 84/85 异步 NRZ 逐位引擎的关键区别：mode 2 时钟同步帧无起始位、
 * 无停止位、无校验位，仅含 5..9 位数据；由主控 SCKE=1 输出的 SCK 逐位节拍
 * 移出/采样；位序由 BDS 决定（MSB/LSB first），极性由 ESCR:INV 决定。
 *
 * 默认关（D300_A_UART_SYNC 未开）逐字节零改动；仅诊断输出，不接管中断/定时器。
 */
#include "qemu/osdep.h"
#include "qemu/log.h"

#include "d300_uart_sync.h"
#include "d300_uart_fmt.h"
#include "d300_uart_smr.h"

/* 纯函数：mode 2 时钟同步且 SOE=1 才驱动 TX 引脚输出。 */
bool d300_uart_sync_tx_active(uint8_t smr)
{
    return d300_uart_smr_mode(smr) == 2 && d300_uart_smr_out_en(smr);
}

/* 纯函数：mode 2 角色（1=主控 SCKE=1 输出 SCK、0=从属、-1=非同步模式）。 */
int d300_uart_sync_role(uint8_t smr)
{
    if (d300_uart_smr_mode(smr) != 2) {
        return -1;
    }
    return d300_uart_smr_clk_out(smr) ? 1 : 0;
}

/* 纯函数：mode 2 帧位数 = 仅数据位（5/6/7/8/9，无起始/停止/校验）；
 * 非 mode2 或 ESCR:L2L1L0 非法（101/110/111）返回 0。 */
int d300_uart_sync_frame_bits(uint8_t smr, uint8_t escr)
{
    if (d300_uart_smr_mode(smr) != 2) {
        return 0;
    }
    return d300_uart_fmt_data_bits(escr);
}

/* 纯函数：mode 2 主控输出的 SCK 脉冲数（每数据位一脉冲）；从属/非同步返回 0。 */
int d300_uart_sync_sck_pulses(uint8_t smr, uint8_t escr)
{
    if (d300_uart_sync_role(smr) != 1) {
        return 0;
    }
    return d300_uart_sync_frame_bits(smr, escr);
}

/* 纯函数：按 BDS 位序与 ESCR:INV 极性取第 idx 个移出数据位（0/1）。 */
int d300_uart_sync_bit(uint8_t smr, uint8_t escr, uint8_t data, int idx)
{
    int bits = d300_uart_sync_frame_bits(smr, escr);
    int shift;
    int bit;

    if (bits <= 0 || idx < 0 || idx >= bits) {
        return 0;
    }
    shift = d300_uart_smr_msb_first(smr) ? (bits - 1 - idx) : idx;
    bit = (int)((data >> shift) & 1u);
    if (escr & D300_UART_ESCR_INV) {
        bit ^= 1;
    }
    return bit;
}

/* 纯函数：渲染 mode 2 整帧移出位串（'0'/'1'、NUL 结尾），返回位数；
 * 非 mode2 或容量不足返回 0。 */
int d300_uart_sync_shift(uint8_t smr, uint8_t escr, uint8_t data,
                         char *out, size_t out_cap)
{
    int bits = d300_uart_sync_frame_bits(smr, escr);
    int i;

    if (bits <= 0 || out == NULL || out_cap < (size_t)(bits + 1)) {
        return 0;
    }
    for (i = 0; i < bits; i++) {
        out[i] = d300_uart_sync_bit(smr, escr, data, i) ? '1' : '0';
    }
    out[bits] = '\0';
    return bits;
}

/* 纯函数：按 BDS 位序与 ESCR:INV 去极性从位串重组数据字节；
 * 非 mode2 或位串长度不等于帧位数返回 0。 */
uint8_t d300_uart_sync_sample(uint8_t smr, uint8_t escr, const char *bits)
{
    int n = d300_uart_sync_frame_bits(smr, escr);
    uint8_t data = 0;
    int i;

    if (n <= 0 || bits == NULL) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        int bit;

        if (bits[i] != '0' && bits[i] != '1') {
            return 0;
        }
        bit = (bits[i] == '1') ? 1 : 0;
        if (escr & D300_UART_ESCR_INV) {
            bit ^= 1;
        }
        if (bit) {
            int shift = d300_uart_smr_msb_first(smr) ? (n - 1 - i) : i;
            data |= (uint8_t)(1u << shift);
        }
    }
    return data;
}

/* 设备级自检：期望值独立取自 FR80 MB91610 Table 24-6/24-8 与固件 SMR=0x4F。
 * 顺序与 probe_r102_uart_sync_mode2.py 一致。 */
typedef struct SyncVec {
    const char *tag;
    uint8_t smr;
    uint8_t escr;
    uint8_t data;
    int role_expect;     /* -1/0/1 */
    int bits_expect;     /* 帧位数 */
    int sck_expect;      /* SCK 脉冲数 */
    const char *seq_expect; /* 移出位串，NULL 表示非同步帧跳过 */
} SyncVec;

static const SyncVec sync_selftest_vec[] = {
    /* 固件自然 SMR=0x4F（mode2/SCKE=1/SOE=1/BDS=1 MSB first）、ESCR=0x00 8 位 */
    { "fw_smr4f_data00",      0x4Fu, 0x00u, 0x00u,  1, 8, 8, "00000000" },
    { "fw_smr4f_data03",      0x4Fu, 0x00u, 0x03u,  1, 8, 8, "00000011" },
    { "fw_smr4f_data05",      0x4Fu, 0x00u, 0x05u,  1, 8, 8, "00000101" },
    { "fw_smr4f_dataa5",      0x4Fu, 0x00u, 0xA5u,  1, 8, 8, "10100101" },
    { "fw_smr4f_datab4",      0x4Fu, 0x00u, 0xB4u,  1, 8, 8, "10110100" },
    /* BDS=0 → LSB first（0xB4 非回文，与 MSB first 明确区分） */
    { "bds0_lsb_datab4",      0x4Bu, 0x00u, 0xB4u,  1, 8, 8, "00101101" },
    { "bds0_lsb_data03",      0x4Bu, 0x00u, 0x03u,  1, 8, 8, "11000000" },
    /* SCKE=0 → 从属，SCK 脉冲由外部提供（0），帧位数仍为 8 */
    { "slave_scke0_dataa5",   0x4Du, 0x00u, 0xA5u,  0, 8, 0, "10100101" },
    /* SOE=0 → TX 引脚禁能，但移位/采样口径不变（SOE 独立） */
    { "soe0_data05",          0x4Eu, 0x00u, 0x05u,  1, 8, 8, "00000101" },
    /* ESCR:INV=1 反相 NRZ */
    { "inv1_dataa5",          0x4Fu, 0x20u, 0xA5u,  1, 8, 8, "01011010" },
    { "inv1_bds0_data03",     0x4Bu, 0x20u, 0x03u,  1, 8, 8, "00111111" },
    /* ESCR:L2L1L0 数据位宽 5/6/7/9 */
    { "len5_data1f",          0x4Fu, 0x01u, 0x1Fu,  1, 5, 5, "11111" },
    { "len6_data2a",          0x4Fu, 0x02u, 0x2Au,  1, 6, 6, "101010" },
    { "len7_data55",          0x4Fu, 0x03u, 0x55u,  1, 7, 7, "1010101" },
    { "len9_data1ff",         0x4Fu, 0x04u, 0xFFu,  1, 9, 9, "011111111" },
    /* 非法 L2L1L0（101）→ 帧位数 0 */
    { "len_bad_101",          0x4Fu, 0x05u, 0xFFu,  1, 0, 0, NULL },
    /* 非 mode2（异步 mode0 / mode1 / mode4 I2C）→ 无时钟同步帧 */
    { "mode0_async_no",       0x0Fu, 0x00u, 0xA5u, -1, 0, 0, NULL },
    { "mode1_async_no",       0x2Fu, 0x00u, 0xA5u, -1, 0, 0, NULL },
    { "mode4_i2c_no",         0x8Fu, 0x00u, 0xA5u, -1, 0, 0, NULL },
};

int d300_uart_sync_selftest(void)
{
    size_t i;
    int fails = 0;

    for (i = 0; i < ARRAY_SIZE(sync_selftest_vec); i++) {
        const SyncVec *v = &sync_selftest_vec[i];
        char buf[16];
        int role = d300_uart_sync_role(v->smr);
        int bits = d300_uart_sync_frame_bits(v->smr, v->escr);
        int sck = d300_uart_sync_sck_pulses(v->smr, v->escr);
        int rendered = d300_uart_sync_shift(v->smr, v->escr, v->data,
                                            buf, sizeof(buf));
        uint8_t dec = 0;
        bool ok;

        if (bits > 0 && rendered == bits) {
            dec = d300_uart_sync_sample(v->smr, v->escr, buf);
        }
        ok = (role == v->role_expect && bits == v->bits_expect &&
              sck == v->sck_expect && rendered == v->bits_expect &&
              (v->seq_expect == NULL ||
               (bits == (int)strlen(v->seq_expect) &&
                strcmp(buf, v->seq_expect) == 0 &&
                dec == v->data)));
        if (!ok) {
            fails++;
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-SYNC-TEST: %s smr=0x%02x escr=0x%02x "
                      "data=0x%02x role=%d bits=%d sck=%d seq=%s dec=0x%02x "
                      "%s\n",
                      v->tag, v->smr, v->escr, v->data, role, bits, sck,
                      rendered > 0 ? buf : "-", dec, ok ? "PASS" : "FAIL");
    }
    /* 反事实：位串长度不符 / 主控与从属 SCK 脉冲不同 / SOE 不门控接收解码 */
    if (d300_uart_sync_sample(0x4Fu, 0x00u, "1010") != 0 ||
        d300_uart_sync_sck_pulses(0x4Fu, 0x00u) ==
            d300_uart_sync_sck_pulses(0x4Du, 0x00u) ||
        d300_uart_sync_tx_active(0x4Eu) ||
        !d300_uart_sync_tx_active(0x4Fu) ||
        d300_uart_sync_sample(0x4Du, 0x00u, "10100101") != 0xA5u) {
        fails++;
        qemu_log_mask(LOG_UNIMP,
                      "FR-UART-SYNC-TEST: counterfactual FAIL\n");
    }
    qemu_log_mask(LOG_UNIMP, "FR-UART-SYNC-TEST %s (fails=%d)\n",
                  fails == 0 ? "PASS" : "FAIL", fails);
    return fails;
}
