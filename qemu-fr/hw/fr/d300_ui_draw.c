/*
 * d300_ui_draw.c —— D300 屏显基础绘图、图标、折行与相机 HUD（自 d300_ui.c 拆分）
 */
#include "qemu/osdep.h"
#include "d300_ui_internal.h"

/* -------------------------------- 画图 -------------------------------- */

void d300_ui_fill_rect(DisplaySurface *sf, int x, int y, int w, int h,
                      uint32_t color)
{
    int width = surface_width(sf);
    int height = surface_height(sf);
    int stride = surface_stride(sf);
    uint8_t *base = surface_data(sf);
    int cx, cy;

    for (cy = y; cy < y + h; cy++) {
        uint32_t *row;

        if (cy < 0 || cy >= height) {
            continue;
        }
        row = (uint32_t *)(base + (size_t)cy * stride);
        for (cx = x; cx < x + w; cx++) {
            if (cx >= 0 && cx < width) {
                row[cx] = color;
            }
        }
    }
}

/*
 * 无 alpha 通道的"压暗"：逐像素把 RGB 各通道按 num/den 缩。
 * 浮层弹出时用来压暗背景 —— 否则底下的列表文字会从浮层左右边缘"漏"出来，
 * 看起来像文字叠字。QEMU 的 DisplaySurface 没有 alpha 混合，只能这么做。
 */
void d300_ui_dim_rect(DisplaySurface *sf, int x, int y, int w, int h,
                     int num, int den)
{
    int width = surface_width(sf);
    int height = surface_height(sf);
    int stride = surface_stride(sf);
    uint8_t *base = surface_data(sf);
    int cx, cy;

    for (cy = y; cy < y + h; cy++) {
        uint32_t *row;

        if (cy < 0 || cy >= height) {
            continue;
        }
        row = (uint32_t *)(base + (size_t)cy * stride);
        for (cx = x; cx < x + w; cx++) {
            uint32_t p;
            int r, g, b;

            if (cx < 0 || cx >= width) {
                continue;
            }
            p = row[cx];
            r = (int)((p >> 16) & 0xFF) * num / den;
            g = (int)((p >> 8) & 0xFF) * num / den;
            b = (int)(p & 0xFF) * num / den;
            row[cx] = ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
        }
    }
}

void d300_ui_draw_text_clip(DisplaySurface *sf, int x, int y, const char *text,
                           int scale, uint32_t color, int max_x)
{
    int i;

    for (i = 0; text[i]; i++) {
        unsigned char c = text[i];
        const uint8_t *glyph;
        int gx, gy;

        if (x + FR_FONT_W * scale > max_x) {
            break;
        }
        if (c < FR_FONT_FIRST || c > FR_FONT_LAST) {
            x += (FR_FONT_W + 1) * scale;
            continue;
        }
        glyph = fr_font7x12[c - FR_FONT_FIRST];
        for (gy = 0; gy < FR_FONT_H; gy++) {
            uint8_t bits = glyph[gy];

            for (gx = 0; gx < FR_FONT_W; gx++) {
                if (bits & (1 << (FR_FONT_W - 1 - gx))) {
                    d300_ui_fill_rect(sf, x + gx * scale, y + gy * scale,
                              scale, scale, color);
                }
            }
        }
        x += (FR_FONT_W + 1) * scale;
    }
}

void d300_ui_draw_text(DisplaySurface *sf, int x, int y, const char *text,
                      int scale, uint32_t color)
{
    d300_ui_draw_text_clip(sf, x, y, text, scale, color, D300_UI_W);
}

/*
 * 左侧页签图标。实机是 EXPEED 画的点阵图元，固件里没有图元数据 —— 这里是
 * **合成图形**：形状按实机页签的语义画（播放=三角、拍摄=相机、个人设定=滑杆、
 * 设定=齿轮、润饰=笔、我的菜单=文件夹），不是还原原图。
 * 之前六个页签画的是同一个方框，等于没有图标。
 */
void d300_ui_draw_tab_icon(DisplaySurface *sf, int x, int y, int idx, uint32_t c)
{
    int i;

    switch (idx) {
    case 0:                     /* PLAY：右向三角 */
        for (i = 0; i < 7; i++) {
            d300_ui_fill_rect(sf, x + 4 + i, y + 1 + i, 1, 13 - 2 * i, c);
        }
        break;
    case 1:                     /* SHOOT：机身 + 镜头 + 顶部凸起 */
        d300_ui_fill_rect(sf, x + 1, y + 5, 14, 9, c);
        d300_ui_fill_rect(sf, x + 5, y + 2, 6, 3, c);
        d300_ui_fill_rect(sf, x + 5, y + 8, 6, 5, COL_BAR);
        d300_ui_fill_rect(sf, x + 7, y + 10, 2, 2, c);
        break;
    case 2:                     /* CUSTOM：三条滑杆，滑块位置不同 */
        for (i = 0; i < 3; i++) {
            int ky = y + 2 + i * 5;
            d300_ui_fill_rect(sf, x + 1, ky + 1, 14, 1, c);
            d300_ui_fill_rect(sf, x + 3 + i * 4, ky, 3, 3, c);
        }
        break;
    case 3:                     /* SETUP：齿轮（细环 + 四向齿） */
        d300_ui_fill_rect(sf, x + 3, y + 3, 10, 10, c);
        d300_ui_fill_rect(sf, x + 5, y + 5, 6, 6, COL_BAR);
        d300_ui_fill_rect(sf, x + 7, y + 1, 2, 2, c);
        d300_ui_fill_rect(sf, x + 7, y + 13, 2, 2, c);
        d300_ui_fill_rect(sf, x + 1, y + 7, 2, 2, c);
        d300_ui_fill_rect(sf, x + 13, y + 7, 2, 2, c);
        break;
    case 4:                     /* RETOUCH：笔杆 + 笔尖 */
        for (i = 0; i < 8; i++) {
            d300_ui_fill_rect(sf, x + 3 + i, y + 11 - i, 2, 2, c);
        }
        d300_ui_fill_rect(sf, x + 2, y + 12, 3, 3, c);
        d300_ui_fill_rect(sf, x + 11, y + 2, 3, 3, c);
        break;
    default:                    /* MY：文件夹 */
        d300_ui_fill_rect(sf, x + 1, y + 4, 14, 9, c);
        d300_ui_fill_rect(sf, x + 1, y + 2, 6, 2, c);
        d300_ui_fill_rect(sf, x + 3, y + 7, 10, 4, COL_BAR);
        break;
    }
}

/*
 * 五个选项卡：名字来自固件文案池（与 bdisp.MENUS 同五段）。实机选项卡是
 * EXPEED 画的点阵图标，固件里没有图元数据 —— 图标是合成的方框，
 * 列里的短名是固件字符串的截断。
 */
/*
 * 六个选项卡，顺序按实机：播放 / 拍摄 / 个人设定 / 设定 / 润饰 / 我的菜单。
 * 六段都能在固件文案池里定位到（RETOUCH MENU 也在池里，24 条）。
 */

/*
 * 右侧"当前设定值"栏：实机上这一列是右对齐的短值（--、AUTO、OFF、A、简 …）。
 * 值不在描述符表里（描述符只有 文本指针/长度/样式/绘制函数），也不在文案池里
 * 可归属，所以这里只画占位 "--" —— 这是实机"该项当前无值"的合法显示，
 * 不是编造的具体设定。等 EXPEED 帧解出来后再填真值。
 */
void d300_ui_draw_value(DisplaySurface *sf, int x_right, int y, const char *v)
{
    int w = (int)strlen(v) * (FR_FONT_W + 1);

    d300_ui_draw_text_clip(sf, x_right - w, y, v, 1, COL_DIM, x_right);
}

/*
 * 布局常量：一处定义，render 与翻页键共用 —— 否则"翻一页"和"画一页"
 * 各算各的行数，迟早对不上。
 *
 *   0 .. 44      标题栏（菜单名来自固件文案池 + 选中位置 n/N）
 *   44 .. 432    主体：左 68px 页签列，右侧列表（12 行）
 *   432 .. 480   底栏（? 帮助、按键提示、重建声明）
 */

/* 按字符数折行。字体等宽推进（FR_FONT_W + 1），所以字符数就是版面宽度。 */
int d300_ui_wrap_text(const char *text, int max_chars, char lines[][160],
                     int max_lines)
{
    int n = 0;

    while (*text && n < max_lines) {
        int len = (int)strlen(text);
        int take = len;
        int i;

        if (take > max_chars) {
            take = max_chars;
            for (i = take; i > 0; i--) {
                if (text[i] == ' ') {
                    take = i;
                    break;
                }
            }
            if (take <= 0) {
                take = max_chars;
            }
        }
        if (take > 159) {
            take = 159;
        }
        memcpy(lines[n], text, take);
        lines[n][take] = '\0';
        n++;
        text += take;
        while (*text == ' ') {
            text++;
        }
    }
    return n;
}

void d300_ui_draw_cam_hud(DisplaySurface *sf, const D300UIState *s)
{
    char line[160];
    const D300LensSpec *lens = &d300_lenses[s->cam.lens_idx];
    double ev100 = d300_cam_ev100(&s->cam);
    double hf = 0.0, dn = 0.0, df = 0.0;
    char dof_buf[64];
    int px = 28, py = 54, pw = 584, ph = 372;

    d300_cam_dof(&s->cam, &hf, &dn, &df);
    if (df < 0.0) {
        snprintf(dof_buf, sizeof(dof_buf), "%.2fm - INF (H=%.1fm)", dn, hf);
    } else {
        snprintf(dof_buf, sizeof(dof_buf), "%.2fm - %.2fm (H=%.1fm)", dn, df, hf);
    }

    d300_ui_dim_rect(sf, 0, TITLE_H, D300_UI_W, D300_UI_H - FOOT_H - TITLE_H, 1, 3);
    d300_ui_fill_rect(sf, px - 4, py - 4, pw + 8, ph + 8, COL_BG);
    d300_ui_fill_rect(sf, px, py, pw, ph, COL_BAR);
    d300_ui_fill_rect(sf, px, py, pw, 36, COL_ACCENT);
    d300_ui_fill_rect(sf, px, py, pw, 2, COL_EDGE);
    d300_ui_fill_rect(sf, px, py + ph - 2, pw, 2, COL_EDGE);

    d300_ui_draw_text_clip(sf, px + 14, py + 8,
                   "NIKON D300  CAMERA & LENS SIMULATOR", 2, COL_SEL, px + pw - 14);

    /* 曝光三要素与主要机身参数 */
    snprintf(line, sizeof(line),
             "MODE: %s    SHUTTER: %s    APERTURE: f/%.1f    ISO: %s",
             d300_mode_names[s->cam.mode],
             d300_shutter_names[s->cam.shutter_idx],
             (double)d300_aperture_x10[s->cam.aperture_idx] / 10.0,
             d300_iso_names[s->cam.iso_idx]);
    d300_ui_draw_text_clip(sf, px + 16, py + 52, line, 1, COL_SEL, px + pw - 16);

    snprintf(line, sizeof(line),
             "EV COMP: %+.1f    EV100: %.1f    WB: %s    QUAL: %s",
             (double)s->cam.ev_comp_third / 3.0, ev100,
             d300_wb_names[s->cam.wb_idx],
             d300_qual_names[s->cam.qual_idx]);
    d300_ui_draw_text_clip(sf, px + 16, py + 76, line, 1, COL_INK, px + pw - 16);

    snprintf(line, sizeof(line),
             "RELEASE: %s    METER: %s    AF: %s (%s)    %s%s",
             d300_rel_names[s->cam.rel_idx],
             d300_meter_names[s->cam.meter_idx],
             d300_af_names[s->cam.af_idx],
             d300_af_area_names[s->cam.af_area_idx],
             s->cam.ae_af_lock ? "[AE/AF-L] " : "",
             s->cam.af_locked ? "[AF-OK]" : "[AF---]");
    d300_ui_draw_text_clip(sf, px + 16, py + 100, line, 1, COL_INK, px + pw - 16);

    snprintf(line, sizeof(line),
             "FLASH: %s    BKT: %s    LV: %s    ZOOM: %dx    %s%s",
             d300_flash_names[s->cam.flash_idx],
             d300_bkt_names[s->cam.bkt_idx],
             s->cam.live_view ? "ON" : "OFF",
             s->cam.zoom_level,
             s->cam.protect_img ? "[LOCK] " : "",
             s->cam.del_confirm ? "[DEL?]" : "");
    d300_ui_draw_text_clip(sf, px + 16, py + 124, line, 1, COL_INK, px + pw - 16);

    /* 分隔线 + 镜头仿真区 */
    d300_ui_fill_rect(sf, px + 16, py + 150, pw - 32, 1, COL_EDGE);
    snprintf(line, sizeof(line), "LENS: %s", lens->name);
    d300_ui_draw_text_clip(sf, px + 16, py + 162, line, 1, COL_SEL, px + pw - 16);

    snprintf(line, sizeof(line),
             "FOCAL: %umm (DX 35mm eq %umm)    MAX AP: f/%.1f    VR: %s",
             (unsigned)s->cam.focal_mm,
             (unsigned)(s->cam.focal_mm * 3 / 2),
             (double)d300_lens_max_ap_x10(lens, s->cam.focal_mm) / 10.0,
             lens->has_vr ? (s->cam.vr_on ? "ON" : "OFF") : "N/A");
    d300_ui_draw_text_clip(sf, px + 16, py + 186, line, 1, COL_INK, px + pw - 16);

    if (d300_focus_dist_m[s->cam.focus_idx] <= 0.0) {
        snprintf(line, sizeof(line),
                 "FOCUS: INF (min %.2fm)    DoF: %s",
                 lens->min_focus_m, dof_buf);
    } else {
        snprintf(line, sizeof(line),
                 "FOCUS: %.2fm (min %.2fm)    DoF: %s",
                 d300_focus_dist_m[s->cam.focus_idx], lens->min_focus_m,
                 dof_buf);
    }
    d300_ui_draw_text_clip(sf, px + 16, py + 210, line, 1, COL_INK, px + pw - 16);

    snprintf(line, sizeof(line), "SHUTTER COUNT: %u    LAST: %s",
             s->cam.shutter_count, s->cam.last_event);
    d300_ui_draw_text_clip(sf, px + 16, py + 236, line, 1, COL_SEL, px + pw - 16);

    /* 按键操作说明 */
    d300_ui_fill_rect(sf, px + 16, py + 266, pw - 32, 1, COL_EDGE);
    d300_ui_draw_text_clip(sf, px + 16, py + 278,
                   "M:Mode  [/]:Shutter  ,/.:Aperture  -/=:EV  I:ISO  W:WB  Q:Qual",
                   1, COL_DIM, px + pw - 16);
    d300_ui_draw_text_clip(sf, px + 16, py + 298,
                   "R:Release  E:Meter  A:AF  F:AF-Area  L:AE/AF-L  B:Flash  N:BKT",
                   1, COL_DIM, px + pw - 16);
    d300_ui_draw_text_clip(sf, px + 16, py + 318,
                   "P:LV  K:Lock  BS/Del:Del  Z:Zoom  S:Half  Space:Shutter",
                   1, COL_DIM, px + pw - 16);
    d300_ui_draw_text_clip(sf, px + 16, py + 338,
                   "G:Lens  ;/':ZoomRing  //\\:FocusRing  V:VR  Tab/Esc:Close",
                   1, COL_DIM, px + pw - 16);
}
