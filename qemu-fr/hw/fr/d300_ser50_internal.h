/*
 * d300_ser50_internal.h —— D300 0x50 串行控制内部结构与常量
 */
#ifndef HW_FR_D300_SER50_INTERNAL_H
#define HW_FR_D300_SER50_INTERNAL_H

/*
 * D300 板级：0x50000000 三通道位串行口（EXPEED 方向）
 *
 * 为什么需要它：QEMU 早先**完全没有**这块地址，固件往 0x50000000 的每一笔写
 * 都落到 unassigned（`Invalid write ... rejected`）。frbox 侧有 `dev_ctrl50`
 * 模型（V45 逐寄存器拆过），所以 QEMU 这边的读回值与 oracle 不一致 ——
 * 只是一直没被 35 字段的快照抓到而已。
 *
 * 本文件按 `emu/frbox/dev_ctrl50.py` 逐条对齐：
 *
 *   0x0000–0x000E  全局配置（boot 写 0x0001 / 0x7377 / 0x3C37 / 0x2000 …）
 *   +0x100/+0x200/+0x300  三通道，步长 0x100
 *       +04  配置 / 状态（读：bit1、bit6 由器件驱动，默认 0）
 *       +05  数据：bit3 = 出（CPU→器件）、bit1 = 入（器件→CPU）
 *       +06  时钟：bit1 = CLK；bit2 = 传输使能
 *
 * 位映射来自固件反汇编（不是猜的）：
 *   TX 0x125812 用 borl #0x8 写 +05（bit3 = 数据）、borh #0x2 作用于 +05 半字
 *   → 字节 +06 bit1（CLK）；RX 0x12588A 用 btstl #0x2 读 +05 bit1（数据入）。
 *   早先按 "+05 bit5 = CLK" 建模，永远等不到上升沿 —— 实测 0 帧。
 *
 * 位串行口径（与 frbox 一致，来自固件 0x125812 那段循环）：
 *   CS 拉高后的**第一个** CLK 上升沿是起始位，不计数据；之后 16 个上升沿
 *   按 MSB-first 拼成一个 16 位字。整场实测只发过 1 个字（0x2000，
 *   第 292,909 步，display init 里），所以这里以"记录 + 可观测"为主。
 *
 * 握手位（TXE/RXNE/BSY）：frbox 默认把状态位恒置 0，固件也不轮询它们；
 * 为了不改变 35 字段基线，这里同样默认 0，只把 `handshake` 作为可选行为
 * （见 d300_ser50_set_handshake），打开后才在 +05 的 bit6/bit7 上反映
 * "发送空/收到新字"。默认关闭 = 与 oracle 逐位一致。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "cpu.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "exec/address-spaces.h"
#include "exec/memattrs.h"
#include "sysemu/reset.h"

#include "d300_ser50.h"
#include "d300_env.h"

#define SER50_SIZE      0x400
#define SER50_CH_BASE   0x100
#define SER50_CH_STRIDE 0x100
#define SER50_CH_COUNT  3

#define R_RDY  0x01
#define R_CFG  0x04
#define R_SER  0x05     /* bit3 = 数据出，bit1 = 数据入，bit5 = CLK（实测） */
#define R_CS   0x06     /* bit2 = 片选 */
#define R_STS7 0x07     /* bit7 = "这一路有事件"（vec 0x17 用，§54.1） */
#define R_STS4 0x04     /* bit4/bit5：vec 0x1E / 0x1F 的门槛（§55.1） */
#define R_STS0 0x00     /* 任务 21 0x1A36DA 的就绪判据：((x>>2)&3)==3（§85） */

#define DATA_OUT_BIT 0x08
#define DATA_IN_BIT  0x02
#define CLK_BIT      0x20
#define CS_BIT       0x04
#define RDY_BIT      0x01

/* 发(0x125812)/收(0x12588A) 两个例程都在开头写 [0x50000014] = 0x14 */
#define TXN_START    0x14
/*
 * 另一支发送例程（0x125500）用的不是"写偏移 0x14"，而是**把值 0x14 写到
 * 偏移 0x305**，收尾写 0x3C。两者语义一样、落点不同，见
 * docs/realos-dispatch.md §22。
 *
 * TXN_START 的判据当年是照"绝对地址 0x50000014"记的，对这支例程永不命中；
 * 实测那一帧能成纯属 CS 上升顺带触发（§22.2）。这里加一个 env 开关做 A/B，
 * **不默认打开** —— 硬件到底是"CS 上升"还是"写值 0x14"开事务，还没定。
 *
 *   D300_SER50_TXNBYVAL=1  → 另外把「0x305 写值 0x14」也当成事务起点
 */
#define TXN_CMD_OFF   0x305
#define TXN_START_VAL 0x14
#define TXN_END_VAL   0x3C
#define CFG_STATUS 0x42
#define SER_STATUS 0xC0
#define BITS_PER_WORD 16

/* 握手位（可选）：+05 的 bit6 = RXNE（收到新字）、bit7 = TXE（可发下一字） */
#define HSK_RXNE 0x40
#define HSK_TXE  0x80

/*
 * ---- vec 0x2C 出口（默认关，D300_SER50_IRQ=1）----
 *
 * ISR 0x42E72 唯一读的门字节。全镜像只有 1 个读者（0x42E82 就是它自己）、
 * 0 个静态写点，所以这个值只能由设备给。见 results/analysis/ser_irq.md §2。
 */
#define SER50_EVT_ADDR 0x6B000034u
#define SER50_EVT_VEC  0x2C
/*
 * §97/§98：中断级别**必须小于 ILM** —— 仲裁判据是 `level >= ilm` 就跳过
 * （`helper.c:258-262`），数值越小优先级越高。
 *
 * 实测（1M 步，`D300_SER50_IRQ=1`）：
 *   level 0x00 / 0x04 / 0x08 → `受理中断 vec=0x2C` **1 次** ✓
 *   level 0x0E / 0x10 / 0x11 / 0x12 → **0 次**（全被 ILM 挡）
 * ⇒ ILM 落在 0x08–0x0E 之间。原来写 0x12（与 tick/evt 同级）是错的，
 *   一开就被挡，看起来像"中断没发出去"。0x08 是实测能通过的最大值。
 */
#define SER50_EVT_LVL  0x08

/*
 * ---- 0x50000104 bit4/bit5 边沿 → vec 0x1E/0x1F（默认关，STUB 刺激）----
 *
 * 固件事实（results/analysis/r3_b_flag6.md §2.1/§2.2，KNOWN_ISSUES §一.6）：
 *   vec 0x1E → ISR 0x12D710：跟踪 0x104 bit4(0x10)，上升沿锁存
 *     0x9F58C61C bit3(0x08)，sys_set_flg(5,0x04)；
 *   vec 0x1F → ISR 0x12D7E6：跟踪 0x104 bit5(0x20)，上升沿累加
 *     0x9F58C610，sys_set_flg(5,0x02)。
 *
 * 真机上把这两位拉起的外部智能体（EXPEED 应答 / 前端状态线）在模型内未建模；
 * 本模型唯一的边沿刺激是 env 武装的 QEMU 虚拟时钟定时器（STUB），不是自然
 * 启动事件。默认关时下面这套字段不参与读回/中断，基线逐位不变。
 *
 * 边界（本轮实测确认）：gdbstub/helper 对 MMIO 的写走 address_space_write_rom，
 * 只取访问宽度、**不回调设备 ops->write**，所以 poke/guest 写 0x104 触发不了
 * 本设备；边沿只能由模型内定时器翻转。ISR 次级判据（C61C bit5/bit7、C747、
 * C610 等）仍未由器件侧写出来，本轮不声称 flag6 已被置位/任务已被唤醒。
 */
#define SER50_STS104_BIT4 0x10
#define SER50_STS104_BIT5 0x20
#define SER50_EDGE_VEC_1E 0x1E
#define SER50_EDGE_VEC_1F 0x1F
#define SER50_EDGE_LVL    0x08


void d300_ser50_post_event_internal(D300Ser50State *s, int ch);
void d300_ser50_edge_update_export(D300Ser50State *s, uint8_t new_level);

#endif /* HW_FR_D300_SER50_INTERNAL_H */
