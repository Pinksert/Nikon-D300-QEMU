/*
 * d300_ui_internal.h —— D300 屏显内部状态与跨文件声明
 */
#ifndef HW_FR_D300_UI_INTERNAL_H
#define HW_FR_D300_UI_INTERNAL_H

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "hw/boards.h"
#include "hw/qdev-properties.h"
#include "ui/console.h"
#include "ui/surface.h"
#include "exec/address-spaces.h"

#include "font7x12.h"
#include "d300_help.h"
#include "d300_lcd.h"
#include "d300_cam.h"
#include "sysemu/reset.h"
#include "d300_ui.h"

#define D300_UI_W 640
#define D300_UI_H 480
#define TITLE_H   34
#define FOOT_H    28

#define RGB(r, g, b) (((r) << 16) | ((g) << 8) | (b))
#define COL_BG      RGB(16, 18, 22)
#define COL_BAR     RGB(28, 31, 38)
#define COL_INK     RGB(232, 234, 240)
#define COL_DIM     RGB(120, 128, 140)
#define COL_ACCENT  RGB(29, 111, 184)
#define COL_EDGE    RGB(60, 64, 72)
#define COL_SEL     RGB(236, 238, 242)  /* 实机选中行是反白：浅底黑字 */

#define MAX_ITEMS 24
/*
 * 280 来自实测：MY MENU 的色温词条是整串数字（"Choose color temp."
 * 后面跟着 2500 K..10000 K 的取值表），oracle 不截断，这里也不能截。
 * 48 字节时 CUSTOM/MY 两个菜单会在第 5/9 条上差出几十个字符。
 */
#define ITEM_MAX  320

struct D300UIState {
    DeviceState parent_obj;

    QemuConsole *con;

    /* 固件数据的位置（d300-b：描述符表 0x1BC020、文案池 0x3A7FC0–0x3AD000） */
    uint32_t desc_base;
    uint32_t desc_count;
    uint32_t pool_base;
    uint32_t pool_end;

    char *menu;         /* 默认 "PLAYBACK MENU"（命令行可改） */
    char *dump_file;    /* 非空则在 realize 时导出 PPM + .txt */

    /* 运行态：键盘导航改的是这两个 + cur_menu */
    char cur_menu[32];
    QEMUPutKbdEntry *kbd;
    int tab;            /* 0..4，对应五个选项卡 */
    uint32_t sel;       /* 当前选中行（property sel，默认 0） */
    int scroll;         /* 列表首行索引：让 sel 始终落在可见区内 */
    bool popup;         /* Enter 打开的子选项浮层（浅底黑字） */
    bool help;          /* ? 键打开的帮助浮层（正文来自固件帮助表） */
    bool cam_hud;       /* Tab 键打开的相机控制与镜头模拟浮层 */
    uint32_t init_lens; /* 启动预设镜头索引（0..D300_LENS_COUNT-1） */
    uint32_t init_mode; /* 启动预设曝光模式（0=P 1=S 2=A 3=M） */
    uint32_t init_focal;/* 启动预设焦距（mm，0=默认） */
    int32_t init_iso;   /* 启动预设 ISO 索引（-1=默认，0..D300_ISO_COUNT-1） */
    int32_t init_shutter; /* 启动预设快门索引（-1=默认，0..D300_SHUTTER_COUNT-1） */
    int32_t init_aperture;/* 启动预设光圈索引（-1=默认，0..D300_APERTURE_COUNT-1） */
    int32_t init_vr;    /* 启动预设防抖开关（-1=默认，0=关，1=开） */
    D300CamState cam;   /* 机身全部按键与 F 卡口镜头仿真状态 */

    /* 解析结果 */
    char items[MAX_ITEMS][ITEM_MAX];
    int n_items;
    uint32_t nonempty;  /* 描述符表里文本长度非 0 的条目数 */
    uint32_t text_bytes;

    /* 固件帧缓冲镜像模式：读 fb_w×fb_h 8bpp 缓冲（默认 640x480）→ 640x480 表面 */
    bool vram;
    uint32_t fb_addr;
    uint32_t fb_w;      /* 源帧缓冲宽度（property fb-w，默认 640） */
    uint32_t fb_h;      /* 源帧缓冲高度（property fb-h，默认 480） */
    uint8_t *fb;        /* 源帧缓冲快照，长度 fb_w * fb_h */
    uint8_t *fb_prev;   /* 上一帧快照，用于脏帧跳过重复重绘 */
    bool fb_dirty;      /* true 时强制刷新显示表面（如 realize/reset） */
    bool realized_reset_skipped; /* 首次启动 reset 保留命令行 -global 初值 */
};

OBJECT_DECLARE_SIMPLE_TYPE(D300UIState, D300_UI)


/* d300_ui_draw.c 提供的绘制函数 */
void d300_ui_fill_rect(DisplaySurface *sf, int x, int y, int w, int h,
                       uint32_t color);
void d300_ui_dim_rect(DisplaySurface *sf, int x, int y, int w, int h,
                      int num, int den);
void d300_ui_draw_text_clip(DisplaySurface *sf, int x, int y,
                            const char *text, int scale, uint32_t color,
                            int x_max);
void d300_ui_draw_text(DisplaySurface *sf, int x, int y, const char *text,
                       int scale, uint32_t color);
void d300_ui_draw_tab_icon(DisplaySurface *sf, int x, int y, int idx,
                           uint32_t c);
void d300_ui_draw_value(DisplaySurface *sf, int x_right, int y,
                        const char *v);
int d300_ui_wrap_text(const char *text, int max_chars, char lines[][160],
                      int max_lines);
void d300_ui_draw_cam_hud(DisplaySurface *sf, const D300UIState *s);

/* d300_ui_dump.c 提供的导出函数 */
void d300_ui_dump_ppm(D300UIState *s, const char *path);
void d300_ui_dump(D300UIState *s, const char *path);

#endif /* HW_FR_D300_UI_INTERNAL_H */
