/*
 * d300_uart_sync.h —— Round 102：FR80 MB91610 UART 时钟同步模式 2 位串行移位
 * 编解码与 SCKE/SOE/BDS 门控纯函数模型（默认关）。
 *
 * 一手依据：docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
 * MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
 * Ch.24 §24.4.2「Serial Mode Register (SMR)」Table 24-6（MD2MD1MD0=010 时钟同步、
 * BDS 位序、SCKE 时钟输出、SOE 输出使能）、§24.4.4 Table 24-8（ESCR:L2L1L0
 * 数据位宽 8/5/6/7/9、INV 反相 NRZ）、§24.5.2 时钟同步模式传输（无起始/停止/
 * 校验位，主控 SCKE=1 输出 SCK，每数据位一时钟脉冲）。
 *
 * 承接 Round 81（SMR 模式/时钟/位序解码）、Round 84/85（异步 NRZ 逐位 TX/RX
 * 波形引擎），闭环 §4 反复留空的「BDS/SCKE 未落到逐位波形引擎、mode 2 主从切换
 * 未建模」边界：mode 2 时钟同步帧仅含数据位（5..9 位），位序由 BDS 决定
 * （MSB/LSB first），极性由 ESCR:INV 决定，主控 SCKE=1 输出 SCK 脉冲数等于
 * 帧位数，从属 SCKE=0 由外部时钟驱动。
 *
 * 仅诊断输出、不接管既有中断仲裁/定时器/IRQ、不伪造上游事件；默认关
 * （D300_A_UART_SYNC 未开）时 nikon_d300.c 逐字节沿用原路径。
 */
#ifndef D300_UART_SYNC_H
#define D300_UART_SYNC_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* 纯函数：mode 2 时钟同步且 SOE=1 才驱动 TX 引脚输出（SOE 独立于模式）。 */
bool d300_uart_sync_tx_active(uint8_t smr);

/* 纯函数：mode 2 角色（1=主控 SCKE=1 输出 SCK、0=从属外部时钟、-1=非同步模式）。 */
int d300_uart_sync_role(uint8_t smr);

/* 纯函数：mode 2 帧位数 = 仅数据位（5/6/7/8/9，无起始/停止/校验）；非 mode2 返回 0。 */
int d300_uart_sync_frame_bits(uint8_t smr, uint8_t escr);

/* 纯函数：mode 2 主控输出的 SCK 脉冲数（SCKE=1 且帧位数>0），从属/非同步返回 0。 */
int d300_uart_sync_sck_pulses(uint8_t smr, uint8_t escr);

/* 纯函数：按 BDS 位序与 ESCR:INV 极性取第 idx 个移出数据位（0/1）；idx 越界返回 0。 */
int d300_uart_sync_bit(uint8_t smr, uint8_t escr, uint8_t data, int idx);

/* 纯函数：渲染 mode 2 整帧移出位串（'0'/'1'、NUL 结尾），返回位数；
 * 非 mode2 或容量不足返回 0。 */
int d300_uart_sync_shift(uint8_t smr, uint8_t escr, uint8_t data,
                         char *out, size_t out_cap);

/* 纯函数：按 BDS 位序与 ESCR:INV 去极性从位串重组数据字节；
 * 非 mode2 或位串长度不等于帧位数返回 0。 */
uint8_t d300_uart_sync_sample(uint8_t smr, uint8_t escr, const char *bits);

/* 设备级自检：重放 FR80 MB91610 Table 24-6/24-8 与固件 SMR=0x4F 样例，返回 FAIL 数。 */
int d300_uart_sync_selftest(void);

#endif
