/*
 * D300 µITRON 3.0 / RealOS syscall ABI & ErrorCode semantic cross-check
 * (default-off pure-function layer)
 *
 * First-hand source: simeonpilgrim/nikon-firmware-tools (Java/Emulator)
 *   - com/nikonhacker/itron/fr/FrSysCallEnvironment.java:
 *       BASE_ADDRESS_SYSCALL = 0xFFFFFF00, pk_robj = BASE + 0x20
 *       0x1F40 INT #0x40 / 0xE0FF HALT; R12 = signExtend(8, syscallNumber)
 *       R4/R5 = first two arguments; return ErrorCode.fromFrValue(R12)
 *   - com/nikonhacker/itron/fr/ITron3.java: 6 eight-bit service numbers
 *   - com/nikonhacker/itron/ErrorCode.java: FR error values & Tx codes
 *   - disassembly/fr/realos-systemcalls.properties: 58 service signatures
 *
 * Cross-checked against local data/realos-systemcalls.properties (58 entries).
 * Diagnostic-only: no kernel takeover, no guest memory modification,
 * no fabricated upstream events. Enabled by D300_ITRON_ABI=1; default off
 * leaves the execution path byte-for-byte unchanged.
 */
#ifndef FR_D300_ITRON_ABI_H
#define FR_D300_ITRON_ABI_H

#include "qemu/osdep.h"
#include "cpu.h"

#define D300_ITRON_ABI_BASE        0xFFFFFF00u
#define D300_ITRON_ABI_PK_ROBJ     0xFFFFFF20u /* BASE + 0x20 */
#define D300_ITRON_ABI_INT40_OP    0x1F40u     /* INT #0x40 */
#define D300_ITRON_ABI_HALT_OP     0xE0FFu     /* HALT */
#define D300_ITRON_ABI_NONE        0x11111111u /* ErrorCode.Constants.NONE */
#define D300_ITRON_ABI_ERR_UNKNOWN (-999)

/* ITron3.java 8-bit service numbers -> R12 sign-extended 32-bit values */
#define D300_ITRON_ABI_REF_TSK     0xFFFFFFECu /* 0xEC */
#define D300_ITRON_ABI_REF_SEM     0xFFFFFFCCu /* 0xCC */
#define D300_ITRON_ABI_REF_FLG     0xFFFFFFD4u /* 0xD4 */
#define D300_ITRON_ABI_REF_MBX     0xFFFFFFC4u /* 0xC4 */
#define D300_ITRON_ABI_SET_FLG     0xFFFFFFD0u /* 0xD0 */
#define D300_ITRON_ABI_CLR_FLG     0xFFFFFFD1u /* 0xD1 */

uint32_t d300_itron_abi_svc(uint8_t n);
uint8_t d300_itron_abi_svc_low(uint32_t r12);
const char *d300_itron_abi_svc_name(uint32_t r12);
bool d300_itron_abi_is_itron3_svc(uint32_t r12);
int d300_itron_abi_err_from_fr(uint32_t fr);
uint32_t d300_itron_abi_err_to_fr(int tx_code);
bool d300_itron_abi_svc_err_overlap(uint32_t r12);
uint32_t d300_itron_abi_pk_robj(void);
uint16_t d300_itron_abi_int40_opcode(void);
uint16_t d300_itron_abi_halt_opcode(void);
void d300_itron_abi_on_eit(CPUArchState *env, unsigned vec);
void d300_itron_abi_selftest(void);

#endif /* FR_D300_ITRON_ABI_H */
