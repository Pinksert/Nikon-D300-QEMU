/*
 * d300_cf_ata.c —— D300 CF IDENTIFY/CIS 表构造与扇区后端读写（自 d300_cf.c 拆分）
 */
#include "qemu/osdep.h"
#include "d300_cf_internal.h"

void d300_cf_ata_put_str(uint8_t *dst, int word_off, int words, const char *s)
{
    size_t len = strlen(s);
    int i;

    for (i = 0; i < words; i++) {
        uint8_t c0 = (i * 2 < (int)len) ? (uint8_t)s[i * 2] : ' ';
        uint8_t c1 = (i * 2 + 1 < (int)len) ? (uint8_t)s[i * 2 + 1] : ' ';
        int o = (word_off + i) * 2;
        /* ATA IDENTIFY strings are byte-swapped per 16-bit word */
        dst[o]     = c1;
        dst[o + 1] = c0;
    }
}

void d300_cf_ata_put_u16(uint8_t *dst, int word_off, uint16_t v)
{
    int o = word_off * 2;
    dst[o]     = (uint8_t)(v & 0xFF);
    dst[o + 1] = (uint8_t)((v >> 8) & 0xFF);
}

void d300_cf_ata_build_identify(D300CFState *s)
{
    uint64_t secs = s->total_sectors ? s->total_sectors : (64ull * 1024 * 2);
    uint32_t lba28 = (secs > 0x0FFFFFFFull) ? 0x0FFFFFFFu : (uint32_t)secs;

    memset(s->buf, 0, sizeof(s->buf));
    /* Word 0: CompactFlash signature */
    d300_cf_ata_put_u16(s->buf, 0, 0x848A);
    /* Default CHS geometry (nominal) */
    d300_cf_ata_put_u16(s->buf, 1, (uint16_t)(secs > 16383 * 16 * 63 ? 16383 : (secs / (16 * 63) + 1)));
    d300_cf_ata_put_u16(s->buf, 3, 16);
    d300_cf_ata_put_u16(s->buf, 6, 63);
    /* Serial (10-19), Firmware (23-26), Model (27-46) */
    d300_cf_ata_put_str(s->buf, 10, 10, "QEMU-D300-CF00001");
    d300_cf_ata_put_str(s->buf, 23, 4, "1.12");
    d300_cf_ata_put_str(s->buf, 27, 20, "NIKON D300 QEMU CF");
    /* Capabilities: LBA supported (bit 9) */
    d300_cf_ata_put_u16(s->buf, 49, 0x0200);
    /* LBA28 total sectors (words 60-61) */
    d300_cf_ata_put_u16(s->buf, 60, (uint16_t)(lba28 & 0xFFFF));
    d300_cf_ata_put_u16(s->buf, 61, (uint16_t)((lba28 >> 16) & 0xFFFF));
    /* LBA48 supported (word 83 bit 10) + total sectors (words 100-103) */
    d300_cf_ata_put_u16(s->buf, 83, 0x4400);
    d300_cf_ata_put_u16(s->buf, 100, (uint16_t)(secs & 0xFFFF));
    d300_cf_ata_put_u16(s->buf, 101, (uint16_t)((secs >> 16) & 0xFFFF));
    d300_cf_ata_put_u16(s->buf, 102, (uint16_t)((secs >> 32) & 0xFFFF));
    d300_cf_ata_put_u16(s->buf, 103, (uint16_t)((secs >> 48) & 0xFFFF));
}

uint64_t d300_cf_current_lba(const D300CFState *s)
{
    uint64_t lba = ((uint64_t)(s->ata_devhead & 0x0F) << 24) |
                   ((uint64_t)s->ata_lba2 << 16) |
                   ((uint64_t)s->ata_lba1 << 8) |
                   (uint64_t)s->ata_lba0;
    return lba;
}

void d300_cf_load_sector(D300CFState *s, uint64_t lba)
{
    memset(s->buf, 0, sizeof(s->buf));
    if (s->fd >= 0 && lba < s->total_sectors) {
        off_t off = (off_t)lba * CF_SECTOR_SIZE;
        ssize_t n = pread(s->fd, s->buf, CF_SECTOR_SIZE, off);
        (void)n;
    }
    s->buf_pos = 0;
}

void d300_cf_store_sector(D300CFState *s, uint64_t lba)
{
    if (s->fd >= 0 && s->rw && lba < s->total_sectors) {
        off_t off = (off_t)lba * CF_SECTOR_SIZE;
        ssize_t n = pwrite(s->fd, s->buf, CF_SECTOR_SIZE, off);
        (void)n;
    }
    s->buf_pos = 0;
}



void d300_cf_build_cis(D300CFState *s)
{
    static const uint8_t cis[] = {
        /* CISTPL_DEVICE (0x01): DTYPE_FUNCSPEC, 2KB */
        0x01, 0x04, 0xDF, 0x4A, 0x01, 0xFF,
        /* CISTPL_VERS_1 (0x15): level 4.1, "Nikon", "D300 CF 64GB" */
        0x15, 0x16, 0x04, 0x01,
        'N','i','k','o','n', 0x00,
        'D','3','0','0',' ','C','F',' ','6','4','G','B', 0x00,
        0xFF,
        /* CISTPL_MANFID (0x20): vendor 0x0000, card 0x0000 */
        0x20, 0x04, 0x00, 0x00, 0x00, 0x00,
        /* CISTPL_FUNCID (0x21): Fixed Disk (0x04), POST/ROM init */
        0x21, 0x02, 0x04, 0x01,
        /* CISTPL_CONFIG (0x1A): config reg base = 0x0200, last idx = 0x03 */
        0x1A, 0x05, 0x01, 0x03, 0x00, 0x02, 0x0F,
        /* CISTPL_CFTABLE_ENTRY (0x1B): idx 0xC0 (memory mode) */
        0x1B, 0x08, 0xC0, 0xC0, 0xA1, 0x01, 0x55, 0x08, 0x00, 0x20,
        /* CISTPL_END (0xFF) at byte index 57 -> attribute offset 0x72 */
        0xFF,
    };
    size_t i;

    for (i = 0; i < sizeof(cis) && (0x1000 + i * 2) < CF_MMIO_SIZE; i++) {
        s->regs[0x1000 + i * 2] = cis[i];
    }

    if (d300_env_on("D300_CF_CIS22")) {
        /* Replace the END tuple at 0x1072 with CISTPL_FUNCE(0x22) + END. */
        static const uint8_t funce_end[] = {
            0x22, 0x02, 0x02, 0x04, 0xFF, 0x00,
        };
        hwaddr base = 0x1000 + (sizeof(cis) - 1) * 2; /* 0x1072 */

        for (i = 0; i < sizeof(funce_end); i++) {
            if (base + i * 2 < CF_MMIO_SIZE) {
                s->regs[base + i * 2] = funce_end[i];
            }
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-CF: ch%d D300_CF_CIS22=1 CISTPL_FUNCE(0x22) @+0x%04"
                      HWADDR_PRIx " = 22 02 02 04 FF 00 (default OFF)\n",
                      s->ch, base);
    }
}
