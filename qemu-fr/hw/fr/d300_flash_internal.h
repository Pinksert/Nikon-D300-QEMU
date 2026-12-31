/*
 * d300_flash_internal.h —— D300 NOR flash 内部结构体与跨文件声明
 */
#ifndef HW_FR_D300_FLASH_INTERNAL_H
#define HW_FR_D300_FLASH_INTERNAL_H

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "hw/boards.h"

#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include "d300_flash.h"
#include "d300_env.h"

/* target/fr/helper.c 里定义并由 translate 期检查的写后/读后钩子 */
extern void (*fr_flash_store_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);
extern uint32_t (*fr_flash_load_cb)(uint32_t pc, uint32_t addr, uint32_t val, unsigned size);

#define FLASH_ID_MFG       0x00BF
#define FLASH_ID_DEV       0x234A
#define FLASH_ID_DEV_6401B 0x236D /* DS20005008B/C Table 3 官方 6401B Device ID */
#define FLASH_SECTOR       0x1000
#define FLASH_BLOCK        0x10000
#define FLASH_MAX_BAD      16

/*
 * D300_FLASH_PROFILE 器件 profile（默认关闭时保持 SST 模型逐字节不变）：
 *   sst（默认）        Microchip/SST SST39VF6401B/6402B 风格：mfg=0x00BF，
 *                      dev=0x234A，4KB 扇区，SST 解锁地址 0xAAAA/0x5554。
 *   spansion_gl064a    Spansion S29GL064A90BFIR3（丝印 GL64A90BFIR3，型号
 *                      R3：x8/x16、3.0-3.6V、Top Boot、48-ball fine-pitch
 *                      BGA、Pb-Free、Industrial）。ID 按数据手册 Table 7.12：
 *                      mfg=0x0001 (X00)，Device ID Cycle1=0x227E (X01)，
 *                      Cycle2=0x2210 (X0E，R3/R4)，Cycle3=0x2201 (X0F，R3
 *                      top boot)；base 32-bit 读得 0x0001227E，故固件
 *                      0x28117C 的 "(read & 0xFFFF0000)==0x00BF0000" 判断
 *                      结果为 0，转入 AMD/Spansion 解锁地址与 DQ5 轮询分支。
 *                      CFI/命令/扇区布局见下方 flash_cfi_spansion 与注释；
 *                      0x30 扇区擦除：低 7MB 为 64KB 扇区，顶部 0x7F0000..
 *                      0x800000 为 8 个 8KB boot 扇区（R3 Top Boot）。
 */
enum {
    FLASH_PROFILE_SST = 0,
    FLASH_PROFILE_SPANSION_GL064A,
};

enum {
    FLASH_TIMING_PROFILE_NONE = 0,
    FLASH_TIMING_PROFILE_DATASHEET,   /* SST39VF6401B/6402B 典型值 */
    FLASH_TIMING_PROFILE_SPANSION,    /* S29GL064A 典型值 */
};

#define FLASH_SPN_ID_MFG       0x0001
#define FLASH_SPN_ID_DEV1      0x227E
#define FLASH_SPN_ID_DEV2_R3   0x2210
#define FLASH_SPN_ID_DEV3_R3   0x2201
#define FLASH_SPN_BOOT_BASE    0x7F0000   /* R3 top boot 8KB 扇区起始偏移 */
#define FLASH_SPN_BOOT_SECTOR  0x2000     /* 8KB boot 扇区 */
#define FLASH_SPN_SECTOR       0x10000    /* 64KB 主扇区 */
#define FLASH_SPN_UNLOCK1_OFF  0x0AAA     /* x16 word 0x555 */
#define FLASH_SPN_UNLOCK2_OFF  0x0554     /* x16 word 0x2AA */
#define FLASH_SPN_CFI_OFF      0x00AA     /* CFI Query 0x98 @ word 0x55 */

/* 状态位：DQ7=Data# Polling（忙 0/就绪 1）、DQ6=Toggle Bit I、
 * DQ5=错误锁存（模型扩展）、DQ3=Sector Erase Timer、DQ2=Toggle Bit II */
#define FLASH_STATUS_DQ7   0x80
#define FLASH_STATUS_DQ6   0x40
#define FLASH_STATUS_DQ5   0x20
#define FLASH_STATUS_DQ3   0x08
#define FLASH_STATUS_DQ2   0x04
#define FLASH_STATUS_READY FLASH_STATUS_DQ7
#define FLASH_STATUS_BUSY  0x00

/* busy 操作类型（用于区分 DQ2/DQ3 语义与 profile 时长） */
enum {
    FLASH_BUSY_NONE = 0,
    FLASH_BUSY_PROG,
    FLASH_BUSY_SECTOR_ERASE,  /* 0x30 4KB 扇区擦除 */
    FLASH_BUSY_BLOCK_ERASE,   /* 0x50 块擦除（默认 4KB 扩展 / BLOCK64K 64KB） */
    FLASH_BUSY_CHIP_ERASE,    /* 0x60/0x10 整片擦除 */
};
#define FLASH_CFI_SIZE     0x100

/*
 * JEDEC CFI 查询表（字节流，按 flash 偏移索引；CSV 摘自 Microchip/SST
 * SST39VF6401B/SST39VF6402B 数据手册 DS20005008B/C (2006 S71288-02-000)
 * Table 7/8/9）：
 *   0x10..0x12 : 0x51 0x52 0x59 = "QRY"
 *   0x13..0x14 : Primary OEM Command Set = 0x0002（little-endian，Table 7）
 *   0x15..0x16 : Primary Extended Table addr = 0x0000
 *   0x17..0x18 : Alternate OEM Command Set = 0x0000
 *   0x19..0x1A : Alternate Extended Table addr = 0x0000
 *   0x1B..0x1C : VDD min/max = 0x27 / 0x36 (2.7V..3.6V)
 *   0x1D..0x1E : VPP min/max = 0x0000
 *   0x1F..0x22 : typical timeouts 0x03/0x00/0x04/0x05
 *   0x23..0x26 : max timeouts 0x01/0x00/0x01/0x01
 *   0x27       : device size 2^N = 0x17 → 2^23 = 8 MiB（与模型 0x800000 窗口一致）
 *   0x28..0x29 : interface = 0x0001 (x16-only asynchronous)
 *   0x2A..0x2B : max multi-byte write = 0x0000（不支持）
 *   0x2C       : number of erase regions = 0x02
 *   0x2D..0x30 : region0: 2048 个 4 KiB 扇区（count-1=0x07FF, size=0x0010*256）
 *   0x31..0x34 : region1: 128 个 64 KiB 块（count-1=0x007F, size=0x0100*256）
 * 0x00..0x03 是模型扩展：按大端 16-bit 字镜像 0x90 读 ID 的 0x00BF/0x234A
 * （0x90 ID 行为保持不变；真实 6401B 数据手册 Table 3 器件 ID 为 0x236D，
 *  而本模型沿用既有 FLASH_ID_DEV=0x234A；CFI 仅镜像模型 ID，不另造数值）。
 * 该表所有值均 ≤0xFF，因此按偏移逐字节存放；字节/半字/字读取由读后钩子
 * 按大端组合同一字节流，不复制/写入 RAM 或 shadow。
 */
static const uint8_t flash_cfi_table[FLASH_CFI_SIZE] = {
    [0x00] = 0x00, [0x01] = 0xBF, [0x02] = 0x23, [0x03] = 0x4A,
    [0x10] = 0x51, [0x11] = 0x52, [0x12] = 0x59,
    [0x13] = 0x02, [0x14] = 0x00,
    [0x15] = 0x00, [0x16] = 0x00,
    [0x17] = 0x00, [0x18] = 0x00,
    [0x19] = 0x00, [0x1A] = 0x00,
    [0x1B] = 0x27, [0x1C] = 0x36, [0x1D] = 0x00, [0x1E] = 0x00,
    [0x1F] = 0x03, [0x20] = 0x00, [0x21] = 0x04, [0x22] = 0x05,
    [0x23] = 0x01, [0x24] = 0x00, [0x25] = 0x01, [0x26] = 0x01,
    [0x27] = 0x17, [0x28] = 0x01, [0x29] = 0x00, [0x2A] = 0x00,
    [0x2B] = 0x00, [0x2C] = 0x02,
    [0x2D] = 0xFF, [0x2E] = 0x07, [0x2F] = 0x10, [0x30] = 0x00,
    [0x31] = 0x7F, [0x32] = 0x00, [0x33] = 0x00, [0x34] = 0x01,
};

/*
 * Spansion S29GL064A90BFIR3（R3 top boot，x8/x16）CFI 表，摘自
 * Spansion S29GL-A 数据手册 Publication S29GL-A_00 Rev A Amendment 11
 * (2007-09-10) Table 8.1/8.2/8.3/8.4（x16 地址 + Data 列），沿用本模型既有
 * 字节流约定：每个 CFI 字段从偏移 = 其 x16 地址处开始、16-bit 数值按
 * little-endian 存放（与默认 SST 表同一读法，供探针按 base+偏移 读取）：
 *   0x00..0x03 : 模型扩展，镜像 0x90 读 ID：00 01 22 7E
 *                （mfg=0001h, Device ID Cycle1=227Eh；32-bit 读=0x0001227E）
 *   0x10..0x12 : 51 52 59 "QRY"
 *   0x13..0x14 : 02 00 Primary OEM Command Set = 0002h
 *   0x15..0x16 : 40 00 Primary Extended Table addr = 0040h
 *   0x17..0x1A : 00 （无 Alternate OEM Command Set/table）
 *   0x1B/0x1C  : 27 / 36 (VCC 2.7..3.6V)；0x1D/0x1E = 0 (无 VPP 引脚)
 *   0x1F..0x22 : 07 / 07 / 0A / 00（typical timeouts：1F=0007h 保留；
 *                20h=0007h buffer write 2^7us；21h=000Ah block erase
 *                2^10ms；22h=0000h 不支持整片擦除超时）
 *   0x23..0x26 : 01 / 05 / 04 / 00（max timeouts：23h=0001h 保留；
 *                24h=0005h；25h=0004h；26h=0000h）
 *   0x27       : 17h → 2^23 = 8MiB (64Mb)
 *   0x28..0x29 : 02 00 → x8/x16 bus device
 *   0x2A..0x2B : 05 00 → max multi-byte write = 2^5 = 32 bytes (16 words)
 *   0x2C       : 02h → boot sector device（2 个 erase block region）
 *   0x2D..0x30 : 07 00 20 00 → region1: 8 × 8KB boot sectors
 *   0x31..0x34 : 7E 00 00 01 → region2: 127 × 64KB sectors
 *   0x40..0x50 : Primary Vendor-Specific Extended Query（Table 8.4）：
 *                0x40..0x42 = 50 52 49 "PRI"；0x43/0x44 = 31/33 ('1','3')；
 *                0x45=08h（address sensitive unlock + 200nm MirrorBit）；
 *                0x46=02h（Erase Suspend read&write）；0x47=01h；0x48=01h；
 *                0x49=04h（Standard sector protect/unprotect）；0x4A=00h；
 *                0x4B=00h；0x4C=01h（4-word page）；0x4D=B5h/0x4E=C5h（ACC）；
 *                0x4F=03h（R3 Top Boot Device）；0x50=01h（Program Suspend）。
 * 注：真实 x16 模式读 CFI 时 CPU 字节偏移为 CFI x16 地址的 2 倍；本模型沿用
 * 默认 SST 表的“偏移=CFI 地址”简化约定以保持探针口径一致，属已记录的模型
 * 简化边界（固件升级流程不读 CFI）。
 */
static const uint8_t flash_cfi_spansion[FLASH_CFI_SIZE] = {
    [0x00] = 0x00, [0x01] = 0x01, [0x02] = 0x22, [0x03] = 0x7E,
    [0x10] = 0x51, [0x11] = 0x52, [0x12] = 0x59,
    [0x13] = 0x02, [0x14] = 0x00,
    [0x15] = 0x40, [0x16] = 0x00,
    [0x17] = 0x00, [0x18] = 0x00,
    [0x19] = 0x00, [0x1A] = 0x00,
    [0x1B] = 0x27, [0x1C] = 0x36, [0x1D] = 0x00, [0x1E] = 0x00,
    [0x1F] = 0x07, [0x20] = 0x07, [0x21] = 0x0A, [0x22] = 0x00,
    [0x23] = 0x01, [0x24] = 0x05, [0x25] = 0x04, [0x26] = 0x00,
    [0x27] = 0x17, [0x28] = 0x02, [0x29] = 0x00,
    [0x2A] = 0x05, [0x2B] = 0x00, [0x2C] = 0x02,
    [0x2D] = 0x07, [0x2E] = 0x00, [0x2F] = 0x20, [0x30] = 0x00,
    [0x31] = 0x7E, [0x32] = 0x00, [0x33] = 0x00, [0x34] = 0x01,
    [0x40] = 0x50, [0x41] = 0x52, [0x42] = 0x49,
    [0x43] = 0x31, [0x44] = 0x33, [0x45] = 0x08,
    [0x46] = 0x02, [0x47] = 0x01, [0x48] = 0x01, [0x49] = 0x04,
    [0x4A] = 0x00, [0x4B] = 0x00, [0x4C] = 0x01,
    [0x4D] = 0xB5, [0x4E] = 0xC5, [0x4F] = 0x03, [0x50] = 0x01,
};

enum {
    FS_IDLE = 0,
    FS_UNLOCK1,
    FS_UNLOCK2,
    FS_ERASE1,
    FS_ERASE2,
    FS_ERASE_READY,
    FS_PROG,
    FS_PROG_BYTE,
    FS_BLOCK_ACK,       /* 0x50 已按 4KB 擦除，吸收可选的后续 0x30 */
    FS_CHIP_ACK,        /* 0x60 已整片擦除，吸收可选的后续 0x30 */
};

struct D300Flash {
    hwaddr base;
    hwaddr size;
    uint8_t *shadow;        /* 真实 flash 内容（命令地址写入不影响这里） */
    uint8_t *ram;           /* memory_region_get_ram_ptr，客户机可见副本 */
    uint8_t *map;           /* D300_FLASH_IMG 的 mmap（可空） */
    int map_fd;
    bool log;
    bool stats;

    /* 可选忙时序（默认关） */
    bool timing;
    bool timing_profile;    /* 任一 D300_FLASH_TIMING_PROFILE 生效 */
    int timing_profile_id;  /* FLASH_TIMING_PROFILE_* */
    int profile;            /* FLASH_PROFILE_*（默认 SST） */
    bool sst_id_6401b;      /* D300_FLASH_SST_ID_6401B：SST 0x90/CFI 用官方 0x236D */
    bool timing_ext;        /* 新时长/env 生效时额外打 busy start 日志 */
    bool block64k;          /* D300_FLASH_BLOCK64K：0x50 擦 64KB 对齐块 */
    uint64_t prog_ns;
    uint64_t sector_ns;
    uint64_t block_ns;
    uint64_t chip_ns;
    QEMUTimer *busy_timer;
    bool busy;
    int busy_op;
    uint64_t busy_start_ns;
    uint32_t busy_off;
    uint32_t busy_len;
    uint64_t busy_polls;    /* 当前 busy 窗口内读 flash 窗口的次数 */
    bool dq6;               /* D300_FLASH_DQ6：忙时 base 读 DQ6 翻转 */
    bool dq6_phase;
    bool dq2;               /* D300_FLASH_DQ2：擦除忙时 DQ2 翻转 */
    bool dq2_phase;
    bool dq3;               /* D300_FLASH_DQ3：扇区擦除计时位 */
    uint64_t dq3_ns;

    /* 0x70 状态读模式 */
    bool status_mode;

    /* 写保护区间（最多两个：显式区间 或 =1 的头/尾扇区） */
    uint32_t prot_start[2];
    uint32_t prot_len[2];
    int nprot;

    /* 坏块/失效区间（D300_FLASH_BAD_BLOCKS，最多 FLASH_MAX_BAD 段） */
    uint32_t bad_start[FLASH_MAX_BAD];
    uint32_t bad_len[FLASH_MAX_BAD];
    int nbad;

    int state;
    int unlock_kind;        /* 0: base+AAAA/5554；1: base+AAA/554 */
    bool id_mode;           /* 0x90 读 ID 模式 */
    bool cfi_mode;          /* 0x98 CFI 查询模式 */
    bool err_latched;       /* DQ5 Erase/Program Error 锁存（失败注入） */
    uint64_t cmd_count;
    uint64_t prog_count;
    uint64_t erase_count;
    uint64_t ignored_count;
    uint64_t busy_ignore_count;
    uint64_t protect_count;
    uint32_t ignore_log;
    uint32_t protect_log;
    uint32_t chip_erase_log;
    uint64_t poweroff_at_erase;
    uint64_t erase_fail_at;
    uint64_t prog_fail_at;
};

/* d300_flash.c 提供的内部函数 */
void d300_flash_apply_status_ram(D300Flash *s);
void d300_flash_busy_done(void *opaque);
void d300_flash_restore_range(D300Flash *s, uint32_t off, uint32_t len);

/* d300_flash_cfg.c 提供的配置与复位函数 */
void d300_flash_reset(void *opaque);
void d300_flash_parse_protect(D300Flash *s);
void d300_flash_parse_bad_blocks(D300Flash *s);
void d300_flash_parse_profile(D300Flash *s);
const char *d300_flash_timing_profile_name(const D300Flash *s);
void d300_flash_parse_timing(D300Flash *s);

#endif /* HW_FR_D300_FLASH_INTERNAL_H */
