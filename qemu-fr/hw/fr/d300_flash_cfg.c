/*
 * d300_flash_cfg.c —— D300 NOR flash 环境变量配置解析与复位（自 d300_flash.c 拆分）
 */
#include "qemu/osdep.h"
#include "d300_flash_internal.h"

/*
 * 复位（含 monitor system_reset / 固件写 0xCF9 复位）时把 flash 命令状态归零，
 * 并用 shadow 复原客户机可见 RAM。D300_FLASH_IMG 的 mmap 在写时已同步，
 * 因此断电/复位后内容仍是最近一次编程/擦除后的镜像。
 */
void d300_flash_reset(void *opaque)
{
    D300Flash *s = opaque;
    bool had_err = s->err_latched;

    s->state = FS_IDLE;
    s->unlock_kind = 0;
    s->id_mode = false;
    s->status_mode = false;
    s->cfi_mode = false;
    s->err_latched = false;
    if (s->busy_timer != NULL) {
        timer_del(s->busy_timer);
    }
    s->busy = false;
    s->busy_op = FLASH_BUSY_NONE;
    if (s->shadow != NULL && s->ram != NULL) {
        memcpy(s->ram, s->shadow, s->size);
    }
    if (s->log && had_err) {
        qemu_log_mask(LOG_UNIMP, "FR-FLASH: 复位清除 DQ5 错误锁存\n");
    }
    if (s->log && s->stats) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 复位统计 命令=%" PRIu64 " 编程=%" PRIu64
                      " 擦除=%" PRIu64 " 忽略=%" PRIu64 " 忙时忽略=%" PRIu64
                      " 保护忽略=%" PRIu64 "\n",
                      s->cmd_count, s->prog_count, s->erase_count,
                      s->ignored_count, s->busy_ignore_count,
                      s->protect_count);
    }
}

static void flash_add_protect(D300Flash *s, uint64_t start, uint64_t len)
{
    if (len == 0 || start >= s->size || s->nprot >= 2) {
        return;
    }
    if (len > (uint64_t)s->size - start) {
        len = (uint64_t)s->size - start;
    }
    s->prot_start[s->nprot] = (uint32_t)start;
    s->prot_len[s->nprot] = (uint32_t)len;
    s->nprot++;
}

void d300_flash_parse_protect(D300Flash *s)
{
    const char *pv = getenv("D300_FLASH_PROTECT");
    const char *colon;

    if (pv == NULL || *pv == '\0') {
        return;
    }
    colon = strchr(pv, ':');
    if (colon != NULL) {
        char *end = NULL;
        uint64_t start = strtoull(pv, &end, 0);

        if (end == colon) {
            uint64_t len = strtoull(colon + 1, NULL, 0);
            flash_add_protect(s, start, len);
        }
    } else if (d300_env_on("D300_FLASH_PROTECT")) {
        /* =1：保护最前与最后各一个 4KB 扇区 */
        flash_add_protect(s, 0, FLASH_SECTOR);
        if (s->size >= 2 * FLASH_SECTOR) {
            flash_add_protect(s, (uint64_t)s->size - FLASH_SECTOR, FLASH_SECTOR);
        }
    }
}

static void flash_add_bad(D300Flash *s, uint64_t start, uint64_t len)
{
    if (len == 0 || start >= s->size || s->nbad >= FLASH_MAX_BAD) {
        return;
    }
    if (len > (uint64_t)s->size - start) {
        len = (uint64_t)s->size - start;
    }
    s->bad_start[s->nbad] = (uint32_t)start;
    s->bad_len[s->nbad] = (uint32_t)len;
    s->nbad++;
}

/* D300_FLASH_BAD_BLOCKS=<start:size[,start:size...]>（相对 flash base 偏移） */
void d300_flash_parse_bad_blocks(D300Flash *s)
{
    const char *p = getenv("D300_FLASH_BAD_BLOCKS");

    if (p == NULL || *p == '\0') {
        return;
    }
    while (*p != '\0' && s->nbad < FLASH_MAX_BAD) {
        char *end1 = NULL;
        char *end2 = NULL;
        uint64_t start = strtoull(p, &end1, 0);
        uint64_t len;

        if (end1 == p || *end1 != ':') {
            break;
        }
        len = strtoull(end1 + 1, &end2, 0);
        if (end2 == end1 + 1) {
            break;
        }
        flash_add_bad(s, start, len);
        p = end2;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == ',') {
            p++;
            continue;
        }
        break;
    }
}

static bool flash_env_set(const char *name)
{
    const char *v = getenv(name);

    return v != NULL && *v != '\0';
}

void d300_flash_parse_profile(D300Flash *s)
{
    const char *v = getenv("D300_FLASH_PROFILE");

    if (v == NULL || *v == '\0') {
        s->profile = FLASH_PROFILE_SST;
        return;
    }
    if (strcmp(v, "sst") == 0 || strcmp(v, "sst39vf6401b") == 0 ||
        strcmp(v, "sst39vf6402b") == 0) {
        s->profile = FLASH_PROFILE_SST;
    } else if (strcmp(v, "spansion_gl064a") == 0 ||
               strcmp(v, "spansion") == 0 ||
               strcmp(v, "s29gl064a") == 0 ||
               strcmp(v, "s29gl064a90bfir3") == 0) {
        s->profile = FLASH_PROFILE_SPANSION_GL064A;
    } else {
        s->profile = FLASH_PROFILE_SST;
        if (s->log) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-FLASH: 未知 D300_FLASH_PROFILE=%s（回退默认 SST 模型）\n",
                          v);
        }
    }
}

const char *d300_flash_timing_profile_name(const D300Flash *s)
{
    switch (s->timing_profile_id) {
    case FLASH_TIMING_PROFILE_DATASHEET:
        return "datasheet";
    case FLASH_TIMING_PROFILE_SPANSION:
        return "spansion_gl064a";
    default:
        return "custom";
    }
}

void d300_flash_parse_timing(D300Flash *s)
{
    const char *v;
    const char *prof = getenv("D300_FLASH_TIMING_PROFILE");
    bool prof_data = prof != NULL && strcmp(prof, "datasheet") == 0;
    bool prof_spn = prof != NULL &&
                    (strcmp(prof, "spansion") == 0 ||
                     strcmp(prof, "spansion_gl064a") == 0 ||
                     strcmp(prof, "s29gl064a") == 0);
    uint64_t erase_us = 1000;
    uint64_t prog_us = 10;
    uint64_t sector_us;
    uint64_t block_us;
    uint64_t chip_us;

    s->dq3_ns = 50 * 1000ULL;   /* 手册 Sector Erase Timer 典型 50us */
    v = getenv("D300_FLASH_DQ3_US");
    if (v != NULL && *v != '\0') {
        s->dq3_ns = strtoull(v, NULL, 0) * 1000ULL;
    }
    s->timing_profile_id = prof_data ? FLASH_TIMING_PROFILE_DATASHEET :
                           (prof_spn ? FLASH_TIMING_PROFILE_SPANSION :
                                       FLASH_TIMING_PROFILE_NONE);
    s->timing_profile = prof_data || prof_spn;
    s->timing = d300_env_on("D300_FLASH_TIMING") || s->timing_profile;
    if (!s->timing) {
        return;
    }
    if (s->timing_profile_id == FLASH_TIMING_PROFILE_NONE &&
        s->profile == FLASH_PROFILE_SPANSION_GL064A) {
        /*
         * D300_FLASH_PROFILE=spansion_gl064a 且 D300_FLASH_TIMING=1 但未显式
         * 指定 D300_FLASH_TIMING_PROFILE 时，自动采用 S29GL064A 典型值；
         * 显式 D300_FLASH_TIMING_PROFILE=datasheet 仍然优先（覆盖器件默认）。
         */
        s->timing_profile_id = FLASH_TIMING_PROFILE_SPANSION;
        s->timing_profile = true;
    }
    if (s->timing_profile_id == FLASH_TIMING_PROFILE_DATASHEET) {
        sector_us = 18000;      /* 4KB Sector-Erase Time: 18 ms typical */
        block_us = 18000;       /* 64KB Block-Erase Time: 18 ms typical */
        chip_us = 40000;        /* Chip-Erase Time: 40 ms typical */
        prog_us = 7;            /* Word-Program Time: 7 us typical */
    } else if (s->timing_profile_id == FLASH_TIMING_PROFILE_SPANSION) {
        /* S29GL-A_00 Rev A Amd 11：Sector Erase typ 0.5 s（8KB/64KB 同表
         * Table 17），Chip Erase typ 64 s，Single Word Program typ 60 us */
        sector_us = 500000;
        block_us = 500000;
        chip_us = 64000000;
        prog_us = 60;
    } else {
        sector_us = erase_us;
        block_us = erase_us;
        chip_us = erase_us;
    }
    /* 旧的 D300_FLASH_ERASE_US 仍统一覆盖三类擦除的忙时长（零回归） */
    if (flash_env_set("D300_FLASH_ERASE_US")) {
        erase_us = strtoull(getenv("D300_FLASH_ERASE_US"), NULL, 0);
        sector_us = erase_us;
        block_us = erase_us;
        chip_us = erase_us;
    }
    if (flash_env_set("D300_FLASH_SECTOR_ERASE_US")) {
        sector_us = strtoull(getenv("D300_FLASH_SECTOR_ERASE_US"), NULL, 0);
    }
    if (flash_env_set("D300_FLASH_BLOCK_ERASE_US")) {
        block_us = strtoull(getenv("D300_FLASH_BLOCK_ERASE_US"), NULL, 0);
    }
    if (flash_env_set("D300_FLASH_CHIP_ERASE_US")) {
        chip_us = strtoull(getenv("D300_FLASH_CHIP_ERASE_US"), NULL, 0);
    }
    if (flash_env_set("D300_FLASH_PROG_US")) {
        prog_us = strtoull(getenv("D300_FLASH_PROG_US"), NULL, 0);
    }
    s->sector_ns = sector_us * 1000ULL;
    s->block_ns = block_us * 1000ULL;
    s->chip_ns = chip_us * 1000ULL;
    s->prog_ns = prog_us * 1000ULL;
    s->timing_ext = s->timing_profile
                    || flash_env_set("D300_FLASH_SECTOR_ERASE_US")
                    || flash_env_set("D300_FLASH_BLOCK_ERASE_US")
                    || flash_env_set("D300_FLASH_CHIP_ERASE_US");
    s->busy_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_flash_busy_done, s);
    if (s->log && prof != NULL && *prof != '\0' &&
        !prof_data && !prof_spn) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-FLASH: 未知 D300_FLASH_TIMING_PROFILE=%s（已忽略）\n",
                      prof);
    }
}
