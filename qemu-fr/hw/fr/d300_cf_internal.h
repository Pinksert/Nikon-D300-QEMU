/*
 * d300_cf_internal.h —— D300 CF/ATA 控制器内部结构与跨文件声明
 */
#ifndef HW_FR_D300_CF_INTERNAL_H
#define HW_FR_D300_CF_INTERNAL_H

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "exec/address-spaces.h"
#include "exec/cpu-common.h"
#include "sysemu/reset.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "d300_cf.h"
#include "d300_ser50.h"
#include "d300_env.h"

extern D300Ser50State *g_cf_ser50;

#define CF_MMIO_SIZE      0x4000
#define CF_SECTOR_SIZE    512

/* Slot control/status offsets (verified from B3000111.bin @ 0x1A359C..0x1A425C) */
#define CF_R_SLOT_STATUS  0x100
#define CF_R_IRQ_CLR      0x103
#define CF_R_DMA_TRIG     0x104
#define CF_R_SLOT_RST     0x109
#define CF_DMA_BASE       0x400
/* Real FR30 on-chip DMAC channels (verified from B3000112.bin @ 0x1A4632..0x1A4716) */
#define CF_DMAC_BASE_A    0x00000DC0u
#define CF_DMAC_BASE_B    0x00000DE0u
#define CF_DMAC_SIZE      0x20

/* ATA taskfile register offsets (0x1A422A passes r5=0x27, r6=0x50) */
#define CF_ATA_DATA       0x2000
#define CF_ATA_ERR_FEAT   0x2001
#define CF_ATA_SECCNT     0x2002
#define CF_ATA_LBA0       0x2003
#define CF_ATA_LBA1       0x2004
#define CF_ATA_LBA2       0x2005
#define CF_ATA_DEVHEAD    0x2006
#define CF_ATA_CMD_STAT   0x2007
#define CF_ATA_ALT_CTL    0x200E

/* ATA Status bits */
#define ATA_SR_ERR        0x01
#define ATA_SR_DRQ        0x08
#define ATA_SR_DSC        0x10
#define ATA_SR_DRDY       0x40
#define ATA_SR_BSY        0x80

/* ATA Error bits */
#define ATA_ER_ABRT       0x04

typedef struct D300CFState {
    MemoryRegion iomem;
    int ch;
    bool present;
    bool rw;
    bool verbose;
    uint8_t slot_status;
    int fd;
    uint64_t total_sectors;

    /* On-chip DMAC channel (0x0DC0 for the CF slot, 0x0DE0 for the unused channel 1) */
    MemoryRegion dmac_iomem;
    uint8_t dmac_regs[CF_DMAC_SIZE];

    /* Raw register backing store (for RMW compatibility across 0x0000..0x3FFF) */
    uint8_t regs[CF_MMIO_SIZE];

    /* ATA taskfile state */
    uint8_t ata_err;
    uint8_t ata_feat;
    uint8_t ata_seccnt;
    uint8_t ata_lba0;
    uint8_t ata_lba1;
    uint8_t ata_lba2;
    uint8_t ata_devhead;
    uint8_t ata_status;
    uint8_t ata_devctl;

    /* Active PIO transfer state */
    uint8_t active_cmd;
    uint64_t xfer_lba;
    uint32_t xfer_secs_left;
    uint32_t buf_pos;
    uint8_t buf[CF_SECTOR_SIZE];

    /* Async IRQ timers & fault injection */
    bool async_irq;
    int64_t irq_delay_ns;
    QEMUTimer *cmd_irq_timer;
    QEMUTimer *tick_timer;
    bool tick_on;
    unsigned tick_vec;
    unsigned tick_lvl;
    int64_t tick_ns;
    int tick_count;
    int tick_max;
    int tick_kick;
    unsigned tick_inject_vec;
    int tick_inject_at;
    bool test_pwr;
    int test_ipc50_at;
    bool cd_irq_en;
    int64_t cd_delay_ms_raw;
    QEMUTimer *dma_irq_timer;
    uint32_t err_on_write;
    uint32_t write_cmd_count;
    uint32_t err_on_read;
    uint32_t read_cmd_count;
    bool last_dma_err;

    /* Stats */
    uint32_t reads;
    uint32_t writes;
    uint32_t cmd_count;
    uint32_t read_sectors;
    uint32_t write_sectors;
} D300CFState;


void d300_cf_ata_put_str(uint8_t *dst, int word_off, int words, const char *s);
void d300_cf_ata_put_u16(uint8_t *dst, int word_off, uint16_t v);
void d300_cf_ata_build_identify(D300CFState *s);
uint64_t d300_cf_current_lba(const D300CFState *s);
void d300_cf_load_sector(D300CFState *s, uint64_t lba);
void d300_cf_store_sector(D300CFState *s, uint64_t lba);
void d300_cf_build_cis(D300CFState *s);

#endif /* HW_FR_D300_CF_INTERNAL_H */
