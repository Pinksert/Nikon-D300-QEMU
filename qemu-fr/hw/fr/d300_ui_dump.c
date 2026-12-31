/*
 * d300_ui_dump.c —— D300 屏显 PPM / TXT 导出（自 d300_ui.c 拆分）
 */
#include "qemu/osdep.h"
#include "d300_ui_internal.h"

/* ------------------------------- 导出 ------------------------------- */

void d300_ui_dump_ppm(D300UIState *s, const char *path)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    int width;

    if (!sf) {
        return;
    }
    width = surface_width(sf);
    int height = surface_height(sf);
    int stride = surface_stride(sf);
    uint8_t *base = surface_data(sf);
    FILE *f;
    int x, y;

    f = fopen(path, "wb");
    if (!f) {
        warn_report("D300-UI: 无法写 %s", path);
        return;
    }
    if (width <= 0 || height <= 0) {
        fclose(f);
        return;
    }
    fprintf(f, "P6\n%d %d\n255\n", width, height);
    {
        size_t row_bytes = (size_t)width * 3;
        g_autofree uint8_t *rgb = g_malloc(row_bytes);

        for (y = 0; y < height; y++) {
            uint32_t *row = (uint32_t *)(base + (size_t)y * stride);

            for (x = 0; x < width; x++) {
                uint32_t p = row[x];

                rgb[x * 3]     = (uint8_t)((p >> 16) & 0xFF);
                rgb[x * 3 + 1] = (uint8_t)((p >> 8) & 0xFF);
                rgb[x * 3 + 2] = (uint8_t)(p & 0xFF);
            }
            fwrite(rgb, 1, row_bytes, f);
        }
    }
    fclose(f);
}

/*
 * 同时写一份 .txt：解析出的条目清单（含描述符统计）。
 * `tools/parity_ui.py` 拿它跟 oracle 的 bdisp.menu_items() 逐条比 ——
 * 像素无法逐点对齐（字体是我们补的），但「屏上该有哪几行字」必须一致。
 */
static void d300_ui_dump_txt(D300UIState *s, const char *ppm_path)
{
    g_autofree char *txt = g_strdup_printf("%s.txt", ppm_path);
    FILE *f = fopen(txt, "w");
    int i;

    if (!f) {
        return;
    }
    fprintf(f, "menu=%s\n", s->cur_menu[0] ? s->cur_menu : "PLAYBACK MENU");
    fprintf(f, "desc_count=%u\n", (unsigned)s->desc_count);
    fprintf(f, "nonempty=%u\n", (unsigned)s->nonempty);
    fprintf(f, "text_bytes=%u\n", (unsigned)s->text_bytes);
    fprintf(f, "items=%d\n", s->n_items);
    for (i = 0; i < s->n_items; i++) {
        fprintf(f, "item %d %s\n", i, s->items[i]);
    }
    fclose(f);
    qemu_log_mask(LOG_UNIMP,
                  "D300-UI: %d 条菜单项（描述符 %u/%u 非空 / %u 字节文本）-> %s\n",
                  s->n_items, (unsigned)s->nonempty, (unsigned)s->desc_count,
                  (unsigned)s->text_bytes, txt);
}

void d300_ui_dump(D300UIState *s, const char *path)
{
    d300_ui_dump_ppm(s, path);
    d300_ui_dump_txt(s, path);
}
