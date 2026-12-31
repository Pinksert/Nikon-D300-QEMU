/*
 * D300 屏显 —— 两种画面来源：
 *
 *   默认（vram=false）：**结构化重建**，把固件 ROM 里的描述符表/文案池按
 *     7x12 点阵摆到 640x480 画布上。早先的证据只覆盖"自然运行的 1000 万步"
 *     （那时固件没跑到 UI 绘制代码），所以当时以为固件不产生像素；像素、字体、
 *     配色、布局都是重建侧补的。
 *
 *   vram=true（`-global d300-ui.vram=on` 或 D300_UI_VRAM=1）：**固件真实帧缓冲
 *     镜像**。`0x9F3E2B20` 是 640x480×1 字节的 8bpp 帧缓冲（FB0），由固件自己的
 *     绘制代码写入（见 results/analysis/ui_framebuffer.md）；这里在每次
 *     gfx_update 时读取它、按 值→灰 直读（8bpp 到 RGB 的真实映射仍未知）刷进
 *     QEMU 显示表面。这就是"窗口里看到的是固件画的像素"，没有重建成分。
 *     本次实验里画面是 call-on-pc 从空闲点伪调用 UI 入口后由固件画出来的
 *     （自然运行还没走到 UI 入口）。
 *
 * 重建模式下窗口里能看见 PLAYBACK MENU 与固件的菜单项，解析出的条目清单会
 * 写进 dump 的 .txt，供 `tools/parity_ui.py` 与 oracle 的 `bdisp.menu_items()`
 * 逐条对比。标题栏与条目全部来自固件数据，只有坐标与颜色是重建侧定的。
 */

#include "qemu/osdep.h"
#include "d300_ui_internal.h"

#define D300_UI_TABS 6
static const char *const d300_ui_tabs[D300_UI_TABS] = {
    "PLAY", "SHOOT", "CUSTOM", "SETUP", "RETOUCH", "MY",
};
static const char *const d300_ui_menus[D300_UI_TABS] = {
    "PLAYBACK MENU", "SHOOTING MENU", "CUSTOM SETTING MENU",
    "SETUP MENU", "RETOUCH MENU", "MY MENU",
};


/* ------------------------------- 取客户机内存 ------------------------------- */

static bool guest_read(uint32_t addr, void *buf, size_t len)
{
    MemTxResult r = address_space_read(&address_space_memory, addr,
                                       MEMTXATTRS_UNSPECIFIED, buf, len);

    return r == MEMTX_OK;
}

/*
 * 描述符表统计：70 条 × 16 字节 = { 状态字节指针, 数值/文本长度, 方式, 处理函数 }
 * （字段语义见 docs/03-frbox.md V36）。文本指针实测指向 SDRAM 0x9F58Dxxx，
 * 所以菜单文字从文案池按菜单名定位。
 *
 * 注意：70 条描述符的**索引是固件游标槽位号**（0x12E1EC 用
 * 0x9F58DA82 的槽位号 × 0x10 取条目；0 = 无效），与这里按文案池切出的
 * 菜单行（items[]，顺序由文案池排列决定）没有一一对应关系；不能拿
 * s->sel 去索引描述符表。这里只做整表统计（nonempty / text_bytes）。
 */
static void d300_ui_read_desc(D300UIState *s)
{
    uint32_t i;

    s->nonempty = 0;
    s->text_bytes = 0;
    for (i = 0; i < s->desc_count; i++) {
        uint8_t raw[16];
        uint32_t len;

        if (!guest_read(s->desc_base + i * 16, raw, sizeof(raw))) {
            return;
        }
        /*
         * 目标是大端序：address_space_read 给的是客户机字节序，必须显式转换。
         * 直接读进 uint32_t 数组会得到字节颠倒的值（实测 108 变成 0x6C000000）。
         */
        len = ldl_be_p(raw + 4);        /* 第 2 个字 = 数值/文本长度 */
        if (len) {
            s->nonempty++;
            s->text_bytes += len;
        }
    }
}

/* ------------------------------ 文案切词 ------------------------------ */

static bool is_upper(unsigned char c) { return c >= 'A' && c <= 'Z'; }
static bool is_lower(unsigned char c) { return c >= 'a' && c <= 'z'; }
static bool is_print(unsigned char c)
{
    return (c >= 32 && c <= 126) || c >= 0xA0;
}

static void item_push(D300UIState *s, const char *buf, int len)
{
    if (s->n_items >= MAX_ITEMS || len <= 0) {
        return;
    }
    /*
     * 按长度拷、自己补 0：pstrcpy 会一直读到 NUL 为止，而这里的 buf
     * 是复用缓冲区，上一条更长的词条会在尾部留下残字
     * （实测 "Rotate tall" 被写成 "Rotate talllder"）。
     */
    len = MIN(len, ITEM_MAX - 1);
    memcpy(s->items[s->n_items], buf, len);
    s->items[s->n_items][len] = 0;
    s->n_items++;
}

/*
 * 固件把菜单项首尾相接存放（"DeletePlayback folderRotate tall…"，没有分隔符）。
 * 切词规则与 oracle（emu/frbox/bdisp.py 的 split_items）逐字一致：
 * **大写字母前面若跟着小写字母、右括号或数字，就认为新词条开始**。
 * 两边必须同规则，否则 parity_ui.py 的对比没有意义。
 */
static void d300_ui_split(D300UIState *s, const char *blob, int len)
{
    char buf[ITEM_MAX];
    int cur = 0;
    int i;

    for (i = 0; i < len; i++) {
        unsigned char c = blob[i];

        if (c == 0) {
            break;
        }
        if (!is_print(c)) {
            if (cur) {
                item_push(s, buf, cur);
                cur = 0;
            }
            continue;
        }
        if (cur && is_upper(c)) {
            unsigned char p = buf[cur - 1];

            if (is_lower(p) || p == ')' || p == ']' || (p >= '0' && p <= '9')) {
                item_push(s, buf, cur);
                cur = 0;
            }
        }
        if (cur < ITEM_MAX - 1) {
            buf[cur++] = c;
        }
    }
    if (cur) {
        item_push(s, buf, cur);
    }
}

static int find_bytes(const char *hay, int hlen, const char *needle, int nlen)
{
    int i;

    for (i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return i;
        }
    }
    return -1;
}

/*
 * 从文案池取菜单项：定位 "<MENU>"，尾部截到下一个 " MENU" 或 600 字节，
 * 再按上面的规则切词。600 这个上限来自 oracle，两边保持一致。
 */
static void d300_ui_parse(D300UIState *s)
{
    size_t pool_len = s->pool_end - s->pool_base;
    char *pool;
    const char *key;
    int klen, i, tlen;

    s->n_items = 0;
    if (pool_len == 0 || pool_len > (4u << 20)) {
        return;
    }
    pool = g_malloc0(pool_len + 1);
    if (!guest_read(s->pool_base, pool, pool_len)) {
        g_free(pool);
        return;
    }

    key = s->cur_menu[0] ? s->cur_menu : "PLAYBACK MENU";
    klen = strlen(key);
    i = find_bytes(pool, pool_len, key, klen);
    if (i < 0) {
        g_free(pool);
        return;
    }
    i += klen;
    /*
     * 窗口口径必须与 oracle 完全一致（bdisp.menu_items）：
     *   找到下一个 " MENU" 就截到那里 —— **不管多远**；
     *   找不到才退化成 600 字节。
     * MY MENU 的下一段在 3761 字节外，早先多写了一个 ">600 就截断" 的
     * 条件，结果只切出 22 条（oracle 24 条），最后一条还被截成
     * "Sub-command di"。
     */
    tlen = find_bytes(pool + i, pool_len - i, " MENU", 5);
    if (tlen < 0) {
        tlen = MIN(600, (int)(pool_len - i));
    }
    d300_ui_split(s, pool + i, tlen);
    g_free(pool);
}

static D300UIState *g_ui;

/*
 * 固件帧缓冲镜像（vram 模式）：源帧缓冲是 fb_w×fb_h、1 字节/像素的 8bpp
 * 缓冲（默认 FB0 640x480；也可配成 FB1/FB2 的 320x240），值 0=背景、
 * 255=白面板、24..238=字/图标/暗面板。真实性边界：
 *   - 像素来自客户机内存（固件绘制代码写的），逐字节照搬；
 *   - 值→RGB 的真实映射（调色板/LUT）未解出，这里按 灰度 直读。
 *   - 源比 640x480 表面小时按最近邻放大：目标 (x,y) 取源
 *     (x*fb_w/width, y*fb_h/height)；整除时即 2x2 块（320x240→640x480）。
 */
static bool d300_ui_render_vram(D300UIState *s)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    int width = sf ? MIN(surface_width(sf), D300_UI_W) : 0;
    int height = sf ? MIN(surface_height(sf), D300_UI_H) : 0;
    int stride = sf ? surface_stride(sf) : 0;
    uint8_t *base = sf ? surface_data(sf) : NULL;
    size_t fb_bytes;
    int x, y;

    if (!sf || s->fb == NULL || s->fb_w == 0 || s->fb_h == 0 ||
        width <= 0 || height <= 0) {
        return false;
    }
    fb_bytes = (size_t)s->fb_w * s->fb_h;
    if (!guest_read(s->fb_addr, s->fb, fb_bytes)) {
        return false;
    }
    if (!s->fb_dirty && s->fb_prev != NULL &&
        memcmp(s->fb, s->fb_prev, fb_bytes) == 0) {
        return false;
    }
    if (s->fb_w == (uint32_t)width && s->fb_h == (uint32_t)height) {
        for (y = 0; y < height; y++) {
            uint32_t *row = (uint32_t *)(base + (size_t)y * stride);
            const uint8_t *src = s->fb + (size_t)y * s->fb_w;

            for (x = 0; x < width; x++) {
                row[x] = (uint32_t)src[x] * 0x010101u;
            }
        }
    } else if (s->fb_w * 2 == (uint32_t)width &&
               s->fb_h * 2 == (uint32_t)height) {
        for (y = 0; y < height; y++) {
            uint32_t *row = (uint32_t *)(base + (size_t)y * stride);
            const uint8_t *src = s->fb + (size_t)(y >> 1) * s->fb_w;

            for (x = 0; x < (int)s->fb_w; x++) {
                uint32_t px = (uint32_t)src[x] * 0x010101u;

                row[x * 2] = px;
                row[x * 2 + 1] = px;
            }
        }
    } else {
        for (y = 0; y < height; y++) {
            uint32_t *row = (uint32_t *)(base + (size_t)y * stride);
            const uint8_t *src = s->fb +
                (size_t)((uint64_t)y * s->fb_h / (uint64_t)height) * s->fb_w;

            for (x = 0; x < width; x++) {
                uint32_t v = src[(uint64_t)x * s->fb_w / (uint64_t)width];

                row[x] = v * 0x010101u;
            }
        }
    }
    if (s->fb_prev != NULL) {
        memcpy(s->fb_prev, s->fb, fb_bytes);
    }
    s->fb_dirty = false;
    return true;
}

#define TAB_W     68
#define ROW_H     30
#define LIST_X    (TAB_W + 12)
#define LIST_Y    (TITLE_H + 8)
#define LIST_H    (D300_UI_H - FOOT_H - LIST_Y - 8)
#define LIST_ROWS (LIST_H / ROW_H)

/*
 * 字体是**底对齐**的：12 行字形里只有第 4..11 行有墨（看 font7x12.h 里 'M'
 * 的位图，前四行全 0）。所以排版必须按"墨水高度"算，按格子高度居中会整体
 * 偏下 8px —— 之前最后一行看着像被裁掉，根因就在这里。
 */
#define FONT_INK_TOP   4
#define FONT_INK_ROWS  (FR_FONT_H - FONT_INK_TOP)

/* 右侧滚动条与箭头：宽 6px，贴右边留 8px 边距 */
#define SB_X      (D300_UI_W - 14)
#define SB_W      6

/* ---------------------------- 帮助浮层（? 键） ---------------------------- */

/*
 * 帮助正文来自固件自己的帮助表（hw/fr/d300_help.h，由 tools/gen_help.py
 * 从 data/B3000111.bin 抽出）。查表用菜单项文字精确匹配 —— 不做模糊匹配，
 * 匹配不上就如实说没有，不编一段说明出来。
 */
static const char *d300_help_lookup(const char *label)
{
    int i;

    for (i = 0; i < D300_HELP_COUNT; i++) {
        if (strcmp(d300_help_table[i].label, label) == 0) {
            return d300_help_table[i].text;
        }
    }
    return NULL;
}

static void d300_ui_render(D300UIState *s)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    char line[160];
    int body_y = TITLE_H;
    int body_h = D300_UI_H - FOOT_H - TITLE_H;
    int tab_h = body_h / D300_UI_TABS;
    int visible = LIST_ROWS;
    int first, i, y, cur, tw;

    if (!sf) {
        return;
    }
    d300_ui_fill_rect(sf, 0, 0, D300_UI_W, D300_UI_H, COL_BG);

    cur = s->tab;
    if (cur < 0 || cur >= D300_UI_TABS) {
        cur = 0;
    }
    if (s->n_items && s->sel >= (uint32_t)s->n_items) {
        s->sel = s->n_items - 1;
    }

    /*
     * 滚动位置：由 sel 反推首行，而不是让 sel 去迁就窗口。
     * 三条规则 —— 往上越界就顶到 sel、往下越界就把它放到最后一行、
     * 再夹一次不让尾部留白。这样无论键盘怎么跳，高亮永远在可见区内。
     */
    first = s->scroll;
    if (first < 0) {
        first = 0;
    }
    if ((int)s->sel < first) {
        first = (int)s->sel;
    }
    if ((int)s->sel >= first + visible) {
        first = (int)s->sel - visible + 1;
    }
    if (s->n_items > visible && first > s->n_items - visible) {
        first = s->n_items - visible;
    }
    if (first < 0) {
        first = 0;
    }
    s->scroll = first;

    /* ---- 标题栏：菜单名是固件字符串，不是我们起的名字 ---- */
    d300_ui_fill_rect(sf, 0, 0, D300_UI_W, TITLE_H, COL_BAR);
    d300_ui_fill_rect(sf, 0, TITLE_H - 2, D300_UI_W, 2, COL_ACCENT);
    d300_ui_draw_text_clip(sf, 14, (TITLE_H - FONT_INK_ROWS * 2) / 2 - FONT_INK_TOP * 2,
                   s->cur_menu, 2, COL_INK, D300_UI_W - 120);
    if (s->n_items) {
        snprintf(line, sizeof(line), "%d/%d", (int)s->sel + 1, s->n_items);
        tw = (int)strlen(line) * (FR_FONT_W + 1);
        d300_ui_draw_text(sf, D300_UI_W - 14 - tw, 16, line, 1, COL_DIM);
    }

    /* 左侧六个选项卡：选中项反白 + 左缘强调线，其余暗色 */
    for (i = 0; i < D300_UI_TABS; i++) {
        int ty = body_y + i * tab_h;

        if (i == cur) {
            d300_ui_fill_rect(sf, 0, ty, TAB_W, tab_h - 4, COL_SEL);
            d300_ui_fill_rect(sf, 0, ty, 3, tab_h - 4, COL_ACCENT);
            d300_ui_draw_tab_icon(sf, 24, ty + 8, i, COL_BG);
            d300_ui_draw_text(sf, 6, ty + 28, d300_ui_tabs[i], 1, COL_BG);
        } else {
            d300_ui_fill_rect(sf, 2, ty, TAB_W - 4, tab_h - 6, COL_BAR);
            d300_ui_draw_tab_icon(sf, 24, ty + 8, i, COL_DIM);
            d300_ui_draw_text(sf, 6, ty + 28, d300_ui_tabs[i], 1, COL_DIM);
        }
    }
    d300_ui_fill_rect(sf, TAB_W - 2, body_y, 2, body_h, COL_EDGE);

    /* 右侧列表：从 first 开始画，选中行反白，右端是设定值栏 */
    for (i = first; i < s->n_items && i < first + visible; i++) {
        int row = i - first;
        /*
         * 行带 = ROW_H 像素。文字是 2 倍字体（FR_FONT_H*2 = 24），
         * 上下各留 3/3 像素余量再画 —— 早先直接把文字顶在行带上沿，
         * 结果 24px 的字压到行带底部的分隔线上，最后一行看着像被裁掉。
         */
        int ty;

        y = LIST_Y + row * ROW_H;
        ty = y + (ROW_H - FONT_INK_ROWS * 2) / 2 - FONT_INK_TOP * 2;

        if (i == (int)s->sel) {
            d300_ui_fill_rect(sf, LIST_X - 4, y, D300_UI_W - LIST_X - 24,
                      ROW_H - 1, COL_SEL);
            d300_ui_fill_rect(sf, LIST_X - 4, y, D300_UI_W - LIST_X - 24, 1, COL_EDGE);
            d300_ui_fill_rect(sf, LIST_X - 4, y + ROW_H - 1,
                      D300_UI_W - LIST_X - 24, 1, COL_EDGE);
        }
        d300_ui_draw_text_clip(sf, LIST_X + 4, ty, s->items[i], 2,
                       i == (int)s->sel ? COL_BG : COL_INK, D300_UI_W - 96);
        d300_ui_draw_value(sf, D300_UI_W - 30, ty + 8, "--");
    }

    /* 滚动条：滑块位置跟 first 走（不是跟 sel 走 —— 一屏内移动时它不该动） */
    if (s->n_items > visible) {
        int track_y = LIST_Y - 2;
        int track_h = visible * ROW_H - 6;
        int thumb = MAX(10, track_h * visible / s->n_items);
        int span = MAX(1, s->n_items - visible);
        int off = (track_h - thumb) * MIN(first, span) / span;

        d300_ui_fill_rect(sf, SB_X, track_y, SB_W, track_h, COL_BAR);
        d300_ui_fill_rect(sf, SB_X, track_y + off, SB_W, thumb, COL_DIM);
        /* 两端箭头：还有内容的那一端点亮 */
        d300_ui_fill_rect(sf, SB_X, track_y - 6, SB_W, 4,
                  first > 0 ? COL_INK : COL_EDGE);
        d300_ui_fill_rect(sf, SB_X, track_y + track_h + 2, SB_W, 4,
                  (first + visible < s->n_items) ? COL_INK : COL_EDGE);
    }

    /*
     * 子选项浮层（Enter 打开）：实机是浅底黑字的弹出框。
     * 只显示能从固件数据确认的东西：当前菜单行号 + 描述符表的整表规模。
     * 描述符表的 70 个槽位由固件游标/槽位号索引，与菜单行（items 顺序来自
     * 文案池）不对应，不能写 "slot sel / type=desc_type[sel]"。
     */
    if (s->popup && s->n_items) {
        /*
         * 浮层放在列表区正中偏右：左边留出 LIST_X 那一栏的宽度，
         * 否则列表文字会紧贴浮层左框，看着像文字漏出来。
         */
        int px = 132, py = 118, pw = 380, ph = 200;
        uint32_t idx = s->sel;

        /* 先把主体压暗，浮层才是视觉焦点；否则列表文字会从两侧漏出来 */
        d300_ui_dim_rect(sf, 0, TITLE_H, D300_UI_W, D300_UI_H - FOOT_H - TITLE_H, 1, 3);

        /* 浮层外再压一圈更暗的边，做出"抬起来"的层次 */
        d300_ui_fill_rect(sf, px - 6, py - 6, pw + 12, ph + 12, COL_BG);
        d300_ui_fill_rect(sf, px, py, pw, ph, COL_SEL);
        d300_ui_fill_rect(sf, px, py, pw, 2, COL_EDGE);
        d300_ui_fill_rect(sf, px, py + ph - 2, pw, 2, COL_EDGE);

        d300_ui_draw_text_clip(sf, px + 14, py + 14, s->items[idx], 2, COL_BG, px + pw - 14);
        snprintf(line, sizeof(line), "row %u/%d   desc table: %u slots, %u non-empty",
                 (unsigned)idx + 1, s->n_items,
                 (unsigned)s->desc_count, (unsigned)s->nonempty);
        d300_ui_draw_text_clip(sf, px + 14, py + 56, line, 1, COL_BG, px + pw - 14);
        d300_ui_draw_text_clip(sf, px + 14, py + 76,
                       "submenu contents live on the EXPEED side",
                       1, COL_DIM, px + pw - 14);
        d300_ui_draw_text_clip(sf, px + 14, py + 96,
                       "not in the descriptor table or the text pool",
                       1, COL_DIM, px + pw - 14);
        d300_ui_draw_text(sf, px + 14, py + ph - 30,
                  "OK / ESC to close", 1, COL_BG);
    }

    /* 底部：分隔线 + 左下角 ? 帮助图标 + 提示 */
    d300_ui_fill_rect(sf, 0, D300_UI_H - FOOT_H, D300_UI_W, 1, COL_EDGE);
    d300_ui_fill_rect(sf, 10, D300_UI_H - 40, 14, 14, COL_EDGE);
    d300_ui_draw_text(sf, 14, D300_UI_H - 39, "?", 1, COL_BG);
    d300_ui_draw_text(sf, 32, D300_UI_H - 38,
              "up/down select   left/right tab   PgUp/PgDn page   OK: open   ESC: back",
              1, COL_DIM);

    snprintf(line, sizeof(line),
             "reconstruction: synth font+icons | desc %u/%u, %u bytes",
             (unsigned)s->nonempty, (unsigned)s->desc_count,
             (unsigned)s->text_bytes);
    d300_ui_draw_text(sf, 12, D300_UI_H - 20, line, 1, COL_DIM);

    /*
     * 开了 D300_LCD=1 时显示固件真正编程的几何（显示控制器 +0x14/+0x16）。
     * 这行不是装饰：它证明模型里的寄存器确实收到了 0x14C07E 那 270 笔写。
     * 只写 "fw 640x480" —— 完整模式名太长，会和左边那句撞在一起。
     */
    if (d300_lcd_width() && d300_lcd_height()) {
        snprintf(line, sizeof(line), "fw %ux%u",
                 (unsigned)d300_lcd_width(), (unsigned)d300_lcd_height());
        d300_ui_draw_text(sf, D300_UI_W - 12 - 8 * (int)strlen(line), D300_UI_H - 20,
                  line, 1, COL_DIM);
    }

    /*
     * 帮助浮层：实机按 ? 键显示当前项的说明。正文是固件帮助表里的原文，
     * 只有"正文以该项文字开头"的条目才会被链接（见 tools/gen_help.py）。
     */
    if (s->help && s->n_items) {
        const char *text = d300_help_lookup(s->items[s->sel]);
        int px = 56, py = 48, pw = D300_UI_W - 112, ph = 384;
        char lines[15][160];
        int nl, li;

        d300_ui_dim_rect(sf, 0, 0, D300_UI_W, D300_UI_H, 1, 3);
        d300_ui_fill_rect(sf, px - 3, py - 3, pw + 6, ph + 6, COL_EDGE);
        d300_ui_fill_rect(sf, px, py, pw, ph, COL_BAR);

        d300_ui_draw_text(sf, px + 16, py + 12, "HELP", 1, COL_ACCENT);
        d300_ui_draw_text_clip(sf, px + 16, py + 26, s->items[s->sel], 2, COL_INK,
                       px + pw - 16);
        d300_ui_fill_rect(sf, px + 16, py + 54, pw - 32, 1, COL_EDGE);

        if (text) {
            /*
             * 优先 2 倍字号：字体实际只有 6 行墨（7x6 点阵撑到 12 行），
             * 1 倍在 640x480 上偏小。放不下（>10 行）再退回 1 倍。
             */
            int sc = 2, lh = 24;
            int maxc = (pw - 32) / ((FR_FONT_W + 1) * 2);

            nl = d300_ui_wrap_text(text, maxc, lines, 12);
            if (nl >= 11) {
                sc = 1;
                lh = 16;
                maxc = (pw - 32) / (FR_FONT_W + 1);
                nl = d300_ui_wrap_text(text, maxc, lines, 15);
            }
            for (li = 0; li < nl; li++) {
                d300_ui_draw_text_clip(sf, px + 16, py + 70 + li * lh, lines[li],
                               sc, COL_INK, px + pw - 16);
            }
        } else {
            d300_ui_draw_text(sf, px + 16, py + 70,
                      "No help text for this item.", 1, COL_INK);
            d300_ui_draw_text(sf, px + 16, py + 92,
                      "The firmware ships help for 263 entries; this build links",
                      1, COL_DIM);
            d300_ui_draw_text(sf, px + 16, py + 108,
                      "only the ones whose text begins with the item name.",
                      1, COL_DIM);
            d300_ui_draw_text(sf, px + 16, py + 124,
                      "Unlinked does not mean unsupported.", 1, COL_DIM);
        }

        d300_ui_draw_text(sf, px + 16, py + ph - 26,
                  "H / ESC to close      text: firmware help table", 1, COL_DIM);
    }

    /* 相机控制与镜头模拟浮层（Tab / -global d300-ui.cam=on） */
    if (s->cam_hud) {
        d300_ui_draw_cam_hud(sf, s);
    }
}

/* ------------------------------ 键盘导航 ------------------------------ */

/*
 * 先说清楚这一层是什么：**键盘操作的是"重建层的界面"，不是固件**。
 *
 * 依据：固件在这套模型里没有任何按键寄存器 —— frbox 的 20 多个设备模型
 * （dev_*.py）里搜不到 key/btn/switch，B 段跑到 idle 后也只是 `bra` 自旋，
 * 没有轮询输入的代码路径。所以现在把键码写进任何"GPIO"都只会是伪造的地址，
 * 固件不会读它，界面也不会动。
 *
 * 因此这里做两件事：
 *   1. 现在可用：方向键改的是本设备的 sel/tab，直接重绘 —— 在 QEMU 窗口里
 *      能真正翻阅五段菜单、移动高亮、看滚动条跟着走；
 *   2. 预留：等逆向出真实的按键寄存器（地址 + 位定义）后，把同一个
 *      d300_ui_kbd() 里加两行"写寄存器 + 置中断"，界面就会改由固件驱动。
 *      寄存器规范写在 qemu-fr/README 的 §11.3，未接线前不编地址。
 */
#define K_ESC   0x01
#define K_RET   0x1C
#define K_HOME  0x47
#define K_UP    0x48
#define K_PGUP  0x49
#define K_LEFT  0x4B
#define K_RIGHT 0x4D
#define K_END   0x4F
#define K_DOWN  0x50
#define K_PGDN  0x51
#define K_HELP  0x23    /* H：实机是 ? 键，PS/2 上 '?' 要 shift，这里绑 H/F1 */
#define K_F1    0x3B
#define K_TAB   0x0F
#define K_BS    0x0E
#define K_DEL   0x53
#define K_SPACE 0x39
#define K_MINUS 0x0C
#define K_EQUAL 0x0D
#define K_LBRK  0x1A
#define K_RBRK  0x1B
#define K_SEMI  0x27
#define K_APOS  0x28
#define K_BSLSH 0x2B
#define K_COMMA 0x33
#define K_DOT   0x34
#define K_SLASH 0x35
#define K_Q     0x10
#define K_W     0x11
#define K_E     0x12
#define K_R     0x13
#define K_I     0x17
#define K_P     0x19
#define K_A     0x1E
#define K_S     0x1F
#define K_F     0x21
#define K_G     0x22
#define K_K     0x25
#define K_L     0x26
#define K_Z     0x2C
#define K_V     0x2F
#define K_B     0x30
#define K_N     0x31
#define K_M     0x32

static void d300_ui_set_tab(D300UIState *s, int tab)
{
    s->tab = (tab + D300_UI_TABS) % D300_UI_TABS;
    snprintf(s->cur_menu, sizeof(s->cur_menu), "%s", d300_ui_menus[s->tab]);
    s->sel = 0;
    s->scroll = 0;
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);
}

static bool d300_ui_cam_key(D300UIState *s, int key)
{
    if (key == K_TAB) {
        s->cam_hud = !s->cam_hud;
        return true;
    }
    if (s->cam_hud && key == K_ESC) {
        s->cam_hud = false;
        return true;
    }

    /* 机身按钮与镜头控制（随时可操作；操作时自动切到相机 HUD 反馈） */
    switch (key) {
    case K_M:
        s->cam.mode = (s->cam.mode + 1) % D300_MODE_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "MODE -> %s", d300_mode_names[s->cam.mode]);
        goto cam_on;
    case K_LBRK:
        if (s->cam.shutter_idx > 0) {
            s->cam.shutter_idx--;
        }
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "SHUTTER -> %s", d300_shutter_names[s->cam.shutter_idx]);
        goto cam_on;
    case K_RBRK:
        if (s->cam.shutter_idx < D300_SHUTTER_COUNT - 1) {
            s->cam.shutter_idx++;
        }
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "SHUTTER -> %s", d300_shutter_names[s->cam.shutter_idx]);
        goto cam_on;
    case K_COMMA:
        if (s->cam.aperture_idx > 0) {
            s->cam.aperture_idx--;
        }
        d300_cam_clamp_aperture(&s->cam);
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "APERTURE -> f/%.1f",
                 (double)d300_aperture_x10[s->cam.aperture_idx] / 10.0);
        goto cam_on;
    case K_DOT:
        if (s->cam.aperture_idx < D300_APERTURE_COUNT - 1) {
            s->cam.aperture_idx++;
        }
        d300_cam_clamp_aperture(&s->cam);
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "APERTURE -> f/%.1f",
                 (double)d300_aperture_x10[s->cam.aperture_idx] / 10.0);
        goto cam_on;
    case K_MINUS:
        if (s->cam.ev_comp_third > -15) {
            s->cam.ev_comp_third--;
        }
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "EV -> %+.1f", (double)s->cam.ev_comp_third / 3.0);
        goto cam_on;
    case K_EQUAL:
        if (s->cam.ev_comp_third < 15) {
            s->cam.ev_comp_third++;
        }
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "EV -> %+.1f", (double)s->cam.ev_comp_third / 3.0);
        goto cam_on;
    case K_I:
        s->cam.iso_idx = (s->cam.iso_idx + 1) % D300_ISO_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "ISO -> %s", d300_iso_names[s->cam.iso_idx]);
        goto cam_on;
    case K_W:
        s->cam.wb_idx = (s->cam.wb_idx + 1) % D300_WB_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "WB -> %s", d300_wb_names[s->cam.wb_idx]);
        goto cam_on;
    case K_Q:
        s->cam.qual_idx = (s->cam.qual_idx + 1) % D300_QUAL_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "QUAL -> %s", d300_qual_names[s->cam.qual_idx]);
        goto cam_on;
    case K_R:
        s->cam.rel_idx = (s->cam.rel_idx + 1) % D300_REL_COUNT;
        s->cam.live_view = (s->cam.rel_idx == 3);
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "RELEASE -> %s", d300_rel_names[s->cam.rel_idx]);
        goto cam_on;
    case K_E:
        s->cam.meter_idx = (s->cam.meter_idx + 1) % D300_METER_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "METER -> %s", d300_meter_names[s->cam.meter_idx]);
        goto cam_on;
    case K_A:
        s->cam.af_idx = (s->cam.af_idx + 1) % D300_AF_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "AF -> %s", d300_af_names[s->cam.af_idx]);
        goto cam_on;
    case K_F:
        s->cam.af_area_idx = (s->cam.af_area_idx + 1) % D300_AF_AREA_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "AF-AREA -> %s", d300_af_area_names[s->cam.af_area_idx]);
        goto cam_on;
    case K_L:
        s->cam.ae_af_lock = !s->cam.ae_af_lock;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "AE-L/AF-L -> %s", s->cam.ae_af_lock ? "LOCKED" : "OFF");
        goto cam_on;
    case K_B:
        s->cam.flash_idx = (s->cam.flash_idx + 1) % D300_FLASH_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "FLASH -> %s", d300_flash_names[s->cam.flash_idx]);
        goto cam_on;
    case K_N:
        s->cam.bkt_idx = (s->cam.bkt_idx + 1) % D300_BKT_COUNT;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "BKT -> %s", d300_bkt_names[s->cam.bkt_idx]);
        goto cam_on;
    case K_P:
        s->cam.live_view = !s->cam.live_view;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "LIVE VIEW -> %s", s->cam.live_view ? "ON" : "OFF");
        goto cam_on;
    case K_K:
        s->cam.protect_img = !s->cam.protect_img;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "PROTECT -> %s", s->cam.protect_img ? "LOCK" : "OFF");
        goto cam_on;
    case K_BS:
    case K_DEL:
        s->cam.del_confirm = !s->cam.del_confirm;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "DELETE -> %s", s->cam.del_confirm ? "CONFIRM?" : "CANCEL");
        goto cam_on;
    case K_Z:
        s->cam.zoom_level = (s->cam.zoom_level == 1) ? 2 :
                            (s->cam.zoom_level == 2) ? 4 : 1;
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "PB ZOOM -> %dx", s->cam.zoom_level);
        goto cam_on;
    case K_S:
        s->cam.half_press = true;
        s->cam.af_locked = (s->cam.af_idx != 2);
        snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                 "HALF-PRESS: %s", s->cam.af_locked ? "AF LOCKED" : "MF");
        goto cam_on;
    case K_SPACE:
        d300_cam_shutter_release(&s->cam);
        goto cam_on;
    case K_G:
        d300_cam_set_lens(&s->cam, s->cam.lens_idx + 1);
        goto cam_on;
    case K_SEMI:
        d300_cam_zoom(&s->cam, -5);
        goto cam_on;
    case K_APOS:
        d300_cam_zoom(&s->cam, 5);
        goto cam_on;
    case K_SLASH:
        d300_cam_focus(&s->cam, -1);
        goto cam_on;
    case K_BSLSH:
        d300_cam_focus(&s->cam, 1);
        goto cam_on;
    case K_V:
        if (d300_lenses[s->cam.lens_idx].has_vr) {
            s->cam.vr_on = !s->cam.vr_on;
            snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                     "VR -> %s", s->cam.vr_on ? "ON" : "OFF");
        } else {
            snprintf(s->cam.last_event, sizeof(s->cam.last_event),
                     "VR -> NOT SUPPORTED");
        }
        goto cam_on;
    default:
        return false;
    }

cam_on:
    s->cam_hud = true;
    return true;
}

static void d300_ui_repaint(D300UIState *s)
{
    DisplaySurface *sf;

    if (s->vram) {
        s->fb_dirty = true;
        (void)d300_ui_render_vram(s);
        sf = qemu_console_surface(s->con);
        if (s->cam_hud && sf) {
            d300_ui_draw_cam_hud(sf, s);
        }
        dpy_gfx_update_full(s->con);
    } else {
        d300_ui_render(s);
        dpy_gfx_update_full(s->con);
    }
}

/* PS/2 set-1 扫描码：break code = make | 0x80，只在按下时动作 */
static void d300_ui_kbd(void *opaque, int keycode)
{
    D300UIState *s = opaque;
    int key = keycode & 0x7F;

    if (keycode & 0x80) {
        return;                     /* break code：只在按下时动作 */
    }
    if (s->vram) {
        /*
         * 帧缓冲镜像模式：键盘不改固件画面（菜单导航不作用），但相机模拟 HUD
         * 是叠在帧缓冲镜像之上的查看层，允许 Tab/相机按键开关与操作。
         */
        if (d300_ui_cam_key(s, key)) {
            d300_ui_repaint(s);
        }
        return;
    }

    /* 帮助浮层：任意关闭键都只关它，不穿透到列表 */
    if (s->help) {
        if (key == K_ESC || key == K_RET || key == K_HELP || key == K_F1) {
            s->help = false;
            d300_ui_repaint(s);
        }
        return;
    }

    /* 相机 HUD / 机身模拟按键（Tab 开关、Esc 关、其余见 d300_ui_cam_key） */
    if (d300_ui_cam_key(s, key)) {
        d300_ui_repaint(s);
        return;
    }

    if (key == K_HELP || key == K_F1) {
        if (s->n_items) {
            s->help = true;
            d300_ui_repaint(s);
        }
        return;
    }

    /* 浮层打开时，方向键不再移动列表，避免"看着弹窗、底下在滚" */
    if (s->popup) {
        if (key == K_RET || key == K_ESC) {
            s->popup = false;
            d300_ui_repaint(s);
        }
        return;
    }

    switch (key) {
    case K_UP:
        if (s->sel > 0) {
            s->sel--;
        }
        break;
    case K_DOWN:
        if (s->sel + 1 < (uint32_t)s->n_items) {
            s->sel++;
        }
        break;
    case K_PGUP:
        s->sel = (s->sel > LIST_ROWS) ? s->sel - LIST_ROWS : 0;
        break;
    case K_PGDN:
        if (s->n_items) {
            s->sel = MIN(s->sel + LIST_ROWS, (uint32_t)s->n_items - 1);
        }
        break;
    case K_HOME:
        s->sel = 0;
        break;
    case K_END:
        if (s->n_items) {
            s->sel = s->n_items - 1;
        }
        break;
    case K_LEFT:
        d300_ui_set_tab(s, s->tab - 1);
        return;
    case K_RIGHT:
        d300_ui_set_tab(s, s->tab + 1);
        return;
    case K_ESC:
        s->sel = 0;                 /* MENU 键：回到列表首行 */
        s->scroll = 0;
        break;
    case K_RET:
        /*
         * OK 键：打开子选项浮层。框里只放固件真实拥有的字段
         * （槽位号 / 描述符 type / 绘制函数），子选项内容在 EXPEED 侧，
         * 不在这里编造。
         */
        if (s->n_items) {
            s->popup = true;
        }
        break;
    default:
        return;
    }
    d300_ui_repaint(s);
}

/* ------------------------------ 设备生命周期 ------------------------------ */

static void d300_ui_gfx_update(void *opaque)
{
    D300UIState *s = opaque;

    if (s->vram) {
        /* 每次刷新都重读客户机帧缓冲；内容未变化时跳过表面全量刷新 */
        if (d300_ui_render_vram(s)) {
            if (s->cam_hud) {
                DisplaySurface *sf = qemu_console_surface(s->con);
                if (sf) {
                    d300_ui_draw_cam_hud(sf, s);
                }
            }
            dpy_gfx_update_full(s->con);
        }
        return;
    }
    /* 内存是只读 ROM，重画只是为了让窗口刷新时不去读旧内容 */
    d300_ui_read_desc(s);
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);
}

static void d300_ui_invalidate(void *opaque)
{
    D300UIState *s = opaque;

    s->fb_dirty = true;
    d300_ui_gfx_update(opaque);
}

static const GraphicHwOps d300_ui_ops = {
    .invalidate = d300_ui_invalidate,
    .gfx_update = d300_ui_gfx_update,
};

static void d300_ui_init_menu(D300UIState *s)
{
    if (s->menu) {
        snprintf(s->cur_menu, sizeof(s->cur_menu), "%s", s->menu);
    } else {
        snprintf(s->cur_menu, sizeof(s->cur_menu), "%s", d300_ui_menus[0]);
    }
    s->tab = 0;
    for (int i = 0; i < D300_UI_TABS; i++) {
        if (!strcmp(s->cur_menu, d300_ui_menus[i])) {
            s->tab = i;
            break;
        }
    }
}

static void d300_ui_realize(DeviceState *dev, Error **errp)
{
    D300UIState *s = D300_UI(dev);
    DisplaySurface *sf;

    s->con = graphic_console_init(dev, 0, &d300_ui_ops, s);
    sf = qemu_create_displaysurface(D300_UI_W, D300_UI_H);
    dpy_gfx_replace_surface(s->con, sf);

    /* 当前菜单：命令行给了就用它，否则第一页；同时定位选项卡 */
    d300_ui_init_menu(s);
    d300_cam_reset(&s->cam);
    if (s->init_lens != 0 && s->init_lens < D300_LENS_COUNT) {
        d300_cam_set_lens(&s->cam, (int)s->init_lens);
    }
    if (s->init_mode < D300_MODE_COUNT) {
        s->cam.mode = (int)s->init_mode;
    }
    if (s->init_focal != 0) {
        const D300LensSpec *l = &d300_lenses[s->cam.lens_idx];
        uint32_t fl = s->init_focal;

        if (fl < l->fl_min_mm) {
            fl = l->fl_min_mm;
        } else if (fl > l->fl_max_mm) {
            fl = l->fl_max_mm;
        }
        s->cam.focal_mm = (uint16_t)fl;
        d300_cam_clamp_aperture(&s->cam);
    }
    if (s->init_iso >= 0 && s->init_iso < D300_ISO_COUNT) {
        s->cam.iso_idx = s->init_iso;
    }
    if (s->init_shutter >= 0 && s->init_shutter < D300_SHUTTER_COUNT) {
        s->cam.shutter_idx = s->init_shutter;
    }
    if (s->init_aperture >= 0 && s->init_aperture < D300_APERTURE_COUNT) {
        s->cam.aperture_idx = s->init_aperture;
        d300_cam_clamp_aperture(&s->cam);
    }
    if (s->init_vr == 0) {
        s->cam.vr_on = false;
    } else if (s->init_vr > 0 && d300_lenses[s->cam.lens_idx].has_vr) {
        s->cam.vr_on = true;
    }
    s->kbd = qemu_add_kbd_event_handler(d300_ui_kbd, s);
    g_ui = s;

    {
        const char *v = getenv("D300_UI_VRAM");

        if (v != NULL && *v != '\0' && *v != '0') {
            s->vram = true;         /* 环境变量与 -global d300-ui.vram=on 等价 */
        }
    }
    if (s->fb_w == 0 || s->fb_w > 2048 || s->fb_h == 0 || s->fb_h > 2048) {
        warn_report("D300-UI: 非法帧缓冲尺寸 %ux%u，回退到 %ux%u",
                    (unsigned)s->fb_w, (unsigned)s->fb_h,
                    (unsigned)D300_UI_W, (unsigned)D300_UI_H);
        s->fb_w = D300_UI_W;
        s->fb_h = D300_UI_H;
    }
    s->fb = g_malloc0((size_t)s->fb_w * s->fb_h);
    s->fb_prev = g_malloc0((size_t)s->fb_w * s->fb_h);
    s->fb_dirty = true;
    if (s->vram) {
        d300_ui_render_vram(s);
        dpy_gfx_update_full(s->con);
        qemu_log_mask(LOG_UNIMP,
                      "D300-UI: vram 模式（镜像固件帧缓冲 0x%08x %ux%u 8bpp）\n",
                      s->fb_addr, (unsigned)s->fb_w, (unsigned)s->fb_h);
        return;
    }

    d300_ui_read_desc(s);
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);

    if (s->dump_file) {
        d300_ui_dump(s, s->dump_file);
    }
}

/*
 * 停机钩子（fr_dump 退出前调用）：把最后的固件帧同步到显示表面；
 * D300_UI_PPM 非空时把**显示表面**（不是客户机内存）导出成 PPM 供验收。
 */
void d300_ui_vram_on_stop(void)
{
    const char *snap;

    if (g_ui == NULL || !g_ui->vram) {
        return;
    }
    g_ui->fb_dirty = true;
    d300_ui_render_vram(g_ui);
    dpy_gfx_update_full(g_ui->con);
    snap = getenv("D300_UI_PPM");
    if (snap != NULL && *snap != '\0') {
        d300_ui_dump_ppm(g_ui, snap);
    }
}

static Property d300_ui_props[] = {
    /*
     * dump-file 刻意不在机器里显式设置，这样 `-global d300-ui.dump-file=`
     * 就能生效（-global 在设备创建时应用，机器随后再设值会把它盖掉）。
     */
    DEFINE_PROP_STRING("dump-file", D300UIState, dump_file),
    DEFINE_PROP_STRING("menu", D300UIState, menu),
    DEFINE_PROP_UINT32("sel", D300UIState, sel, 0),
    DEFINE_PROP_BOOL("popup", D300UIState, popup, false),
    DEFINE_PROP_BOOL("help", D300UIState, help, false),
    DEFINE_PROP_BOOL("cam", D300UIState, cam_hud, false),
    DEFINE_PROP_UINT32("lens", D300UIState, init_lens, 0),
    DEFINE_PROP_UINT32("mode", D300UIState, init_mode, 2),
    DEFINE_PROP_UINT32("focal", D300UIState, init_focal, 0),
    DEFINE_PROP_INT32("iso", D300UIState, init_iso, -1),
    DEFINE_PROP_INT32("shutter", D300UIState, init_shutter, -1),
    DEFINE_PROP_INT32("aperture", D300UIState, init_aperture, -1),
    DEFINE_PROP_INT32("vr", D300UIState, init_vr, -1),
    DEFINE_PROP_UINT32("desc-base", D300UIState, desc_base, 0x001BC020),
    DEFINE_PROP_UINT32("desc-count", D300UIState, desc_count, 70),
    DEFINE_PROP_UINT32("pool-base", D300UIState, pool_base, 0x003A7FC0),
    DEFINE_PROP_UINT32("pool-end", D300UIState, pool_end, 0x003AD000),
    DEFINE_PROP_BOOL("vram", D300UIState, vram, false),
    DEFINE_PROP_UINT32("fb-addr", D300UIState, fb_addr, 0x9F3E2B20),
    DEFINE_PROP_UINT32("fb-w", D300UIState, fb_w, D300_UI_W),
    DEFINE_PROP_UINT32("fb-h", D300UIState, fb_h, D300_UI_H),
    DEFINE_PROP_END_OF_LIST(),
};

static void d300_ui_reset(DeviceState *dev);
static void d300_ui_reset_cb(void *opaque)
{
    d300_ui_reset(DEVICE(opaque));
}

static void d300_ui_reset(DeviceState *dev)
{
    D300UIState *s = D300_UI(dev);
    size_t fb_bytes = (size_t)s->fb_w * s->fb_h;

    if (!s->realized_reset_skipped) {
        s->realized_reset_skipped = true;
        s->fb_dirty = true;
        return;
    }
    s->sel = 0;
    s->scroll = 0;
    s->popup = false;
    s->help = false;
    s->cam_hud = false;
    d300_ui_init_menu(s);
    d300_cam_reset(&s->cam);
    if (s->fb) {
        memset(s->fb, 0, fb_bytes);
    }
    if (s->fb_prev) {
        memset(s->fb_prev, 0, fb_bytes);
    }
    s->fb_dirty = true;
    if (s->con) {
        d300_ui_gfx_update(s);
    }
}

static void d300_ui_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = d300_ui_realize;
    dc->reset = d300_ui_reset;
    /* 没有可迁移状态：屏幕内容全部由固件 ROM 决定，重算即可 */
    dc->user_creatable = false;
    device_class_set_props(dc, d300_ui_props);
}

static const TypeInfo d300_ui_info = {
    .name          = TYPE_D300_UI,
    .parent        = TYPE_DEVICE,
    .instance_size = sizeof(D300UIState),
    .class_init    = d300_ui_class_init,
};

static void d300_ui_register_types(void)
{
    type_register_static(&d300_ui_info);
}

type_init(d300_ui_register_types)

void d300_ui_create(MachineState *machine, uint32_t desc_base,
                    uint32_t pool_base, uint32_t pool_end)
{
    DeviceState *dev = qdev_new(TYPE_D300_UI);

    qdev_prop_set_uint32(dev, "desc-base", desc_base);
    qdev_prop_set_uint32(dev, "pool-base", pool_base);
    qdev_prop_set_uint32(dev, "pool-end", pool_end);
    object_property_add_child(OBJECT(machine), "d300-ui", OBJECT(dev));
    qdev_realize(dev, NULL, &error_fatal);
    /* d300-ui 是无总线 DeviceState，system_reset 不会自动调 dc->reset */
    qemu_register_reset(d300_ui_reset_cb, dev);
}
