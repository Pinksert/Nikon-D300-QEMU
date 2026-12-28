/*
 * D300 RealOS 事件标志语义核对（默认关纯函数层）
 *
 * 一手依据（docs/d300-open-source-references.md §1 第一梯队 TOPPERS/ASP）：
 *   - TOPPERS/ASP（µITRON 4.0）asp/extension/dcre/include/kernel.h:
 *       TWF_ORW = 0x01, TWF_ANDW = 0x02, TA_CLR = 0x04
 *     asp/extension/dcre/kernel/eventflag.c:
 *       check_flg_cond / wai_flg / set_flg / clr_flg
 *   - D300 Fujitsu RealOS（µITRON 3.0 系，见 emu/frbox/itron.py）:
 *       TWF_ANDW = 0x00, TWF_ORW = 0x02, TWF_CLR = 0x01
 *   - D300 A 侧 Task1 启动链（KNOWN_ISSUES §1，Round 65/66/67）:
 *       G1 0x081622 wai_flg(4, 0x2000, mode=2)
 *       G2 0x081654 wai_flg(9, 0x1000, mode=2)
 *       G3 0x081680 wai_flg(9, 0x0100, mode=2)
 *
 * 两种口径对 wfmode=2 的解释相反（RealOS=OR 等待，TOPPERS=AND 等待），
 * 故两种均建模，供 P1 §1 启动链门控语义反事实交叉核对；不接管既有内核、
 * 不修改固件内存、不伪造上游触发事件，默认全关逐字节零改动。
 */
#ifndef FR_D300_ITRON_FLG_H
#define FR_D300_ITRON_FLG_H

#include "qemu/osdep.h"

#define D300_ITRON_FLG_REALOS_ANDW     0x00u
#define D300_ITRON_FLG_REALOS_ORW      0x02u
#define D300_ITRON_FLG_REALOS_CLR      0x01u
#define D300_ITRON_FLG_TOPPERS_ORW     0x01u
#define D300_ITRON_FLG_TOPPERS_ANDW    0x02u
#define D300_ITRON_FLG_TOPPERS_TA_CLR  0x04u

uint32_t d300_itron_flg_set(uint32_t flg, uint32_t setptn);
uint32_t d300_itron_flg_clr(uint32_t flg, uint32_t clrptn);
bool d300_itron_flg_cond_realos(uint32_t flg, uint32_t waiptn, uint32_t mode);
bool d300_itron_flg_cond_toppers(uint32_t flg, uint32_t waiptn, uint32_t mode);
uint32_t d300_itron_flg_release_toppers(uint32_t flg, uint32_t setptn,
                                        uint32_t waiptn, uint32_t mode,
                                        bool ta_clr, bool *released);
uint32_t d300_itron_flg_release_realos(uint32_t flg, uint32_t setptn,
                                       uint32_t waiptn, uint32_t mode,
                                       bool *released);
bool d300_itron_flg_diverges(uint32_t flg, uint32_t waiptn, uint32_t mode);
uint32_t d300_itron_flg_gate_waiptn(int gate_id);
uint32_t d300_itron_flg_gate_flgid(int gate_id);
void d300_itron_flg_selftest(void);

#endif
