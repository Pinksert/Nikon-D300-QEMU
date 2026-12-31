#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ui_gallery_pages.py —— 分页总览 PNG + 单文件 HTML 画廊（纯 Python 标准库，不依赖 PIL）。

用法（仓库根目录或任意目录）：
    python3 qemu-fr/tools/ui_gallery_pages.py

输入（已存在）：
    results/analysis/artifacts/ui_gallery_manifest.json     真实固件屏幕条目：name / ctx / fb0_nonzero / source ...（当前 180 条）
    results/analysis/screens/ui_ctx_<name>_fb0.png        640x480 8bpp 灰度 PNG（每张屏幕）

输出：
    results/analysis/screens/ui_gallery_page_01.png ...   每页 20 张（4 列 x 5 行），每张 1/2 缩放 320x240，
                                                  画布 1320x1272（顶部 24px 标题条），顺序 = manifest 顺序
    results/analysis/artifacts/ui_gallery_pages.json      每页对应的索引区间 / name / ctx / 来源
    results/analysis/ui_gallery.html              单文件画廊（相对路径引用 screens/ 下 PNG，无外部依赖；界面支持
                                                  zh / en / ja 三语切换，localStorage 记忆 + 浏览器语言回退）

不修改 probe_ui_ctx.sh / manifest / ui_contact_sheet.py 及其产物。
"""
import json
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))  # D300-emulator-analysis/
ANALYSIS = os.path.join(ROOT, "results", "analysis")
SCREENS = os.path.join(ANALYSIS, "screens")
ARTIFACTS = os.path.join(ANALYSIS, "artifacts")
MANIFEST = os.path.join(ARTIFACTS, "ui_gallery_manifest.json")

# ---- 分页/拼图参数 ----
PAGE_SIZE = 20
COLS, ROWS = 4, 5
FB_W, FB_H = 640, 480
TILE_W, TILE_H = FB_W // 2, FB_H // 2  # 320x240（2x2 取左上采样）
PAD = 8
HEADER = 24
BG = 24
HEADER_BG = 34
HEADER_FG = 220
HEADER_LINE = 64
W = PAD + COLS * (TILE_W + PAD)                        # 1320
H = HEADER + PAD + ROWS * (TILE_H + PAD)               # 1272


# ---------------------------------------------------------------- PNG 编解码

def decode_gray_png(path):
    """解码 8bpp 灰度 PNG（彩色类型 0，非隔行），支持 filter 0..4。返回 (w, h, bytes)。"""
    data = open(path, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("不是 PNG: %s" % path)
    pos = 8
    idat = bytearray()
    w = h = bd = ct = None
    while pos + 8 <= len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + ln]
        pos += 12 + ln
        if typ == b"IHDR":
            w, h, bd, ct, cm, fm, im = struct.unpack(">IIBBBBB", body)
            if bd != 8 or ct != 0 or im != 0:
                raise ValueError("仅支持 8bpp 非隔行灰度 PNG: %s (bd=%s ct=%s im=%s)" % (path, bd, ct, im))
        elif typ == b"IDAT":
            idat += body
        elif typ == b"IEND":
            break
    if w is None:
        raise ValueError("缺少 IHDR: %s" % path)
    raw = zlib.decompress(bytes(idat))
    stride = w
    out = bytearray(w * h)
    prev = bytearray(stride)
    p = 0
    for y in range(h):
        ft = raw[p]
        p += 1
        line = bytearray(raw[p:p + stride])
        p += stride
        if ft == 0:
            pass
        elif ft == 1:
            for i in range(1, stride):
                line[i] = (line[i] + line[i - 1]) & 0xFF
        elif ft == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ft == 3:
            for i in range(stride):
                a = line[i - 1] if i else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif ft == 4:
            for i in range(stride):
                a = line[i - 1] if i else 0
                b = prev[i]
                c = prev[i - 1] if i else 0
                pa = abs(b - c)
                pb = abs(a - c)
                pc = abs(a + b - 2 * c)
                if pa <= pb and pa <= pc:
                    pr = a
                elif pb <= pc:
                    pr = b
                else:
                    pr = c
                line[i] = (line[i] + pr) & 0xFF
        else:
            raise ValueError("未知 PNG filter %d: %s" % (ft, path))
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return w, h, bytes(out)


def make_png(path, w, h, gray):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    rows = b"".join(b"\x00" + bytes(gray[y * w:(y + 1) * w]) for y in range(h))
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(rows, 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(png)


# ---------------------------------------------------------------- 5x7 点阵字（仅标题条用，全部大写）
_GLYPHS = {
    "A": ".###.|#...#|#...#|#####|#...#|#...#|#...#",
    "B": "####.|#...#|#...#|####.|#...#|#...#|####.",
    "C": ".###.|#...#|#....|#....|#....|#...#|.###.",
    "D": "####.|#...#|#...#|#...#|#...#|#...#|####.",
    "E": "#####|#....|#....|####.|#....|#....|#####",
    "F": "#####|#....|#....|####.|#....|#....|#....",
    "G": ".###.|#...#|#....|#.###|#...#|#...#|.###.",
    "H": "#...#|#...#|#...#|#####|#...#|#...#|#...#",
    "I": ".###.|..#..|..#..|..#..|..#..|..#..|.###.",
    "J": "..###|...#.|...#.|...#.|...#.|#..#.|.##..",
    "K": "#...#|#..#.|#.#..|##...|#.#..|#..#.|#...#",
    "L": "#....|#....|#....|#....|#....|#....|#####",
    "M": "#...#|##.##|#.#.#|#...#|#...#|#...#|#...#",
    "N": "#...#|##..#|#.#.#|#..##|#...#|#...#|#...#",
    "O": ".###.|#...#|#...#|#...#|#...#|#...#|.###.",
    "P": "####.|#...#|#...#|####.|#....|#....|#....",
    "Q": ".###.|#...#|#...#|#...#|#.#.#|#..#.|.##.#",
    "R": "####.|#...#|#...#|####.|#.#..|#..#.|#...#",
    "S": ".####|#....|#....|.###.|....#|....#|####.",
    "T": "#####|..#..|..#..|..#..|..#..|..#..|..#..",
    "U": "#...#|#...#|#...#|#...#|#...#|#...#|.###.",
    "V": "#...#|#...#|#...#|#...#|#...#|.#.#.|..#..",
    "W": "#...#|#...#|#...#|#...#|#.#.#|##.##|#...#",
    "X": "#...#|#...#|.#.#.|..#..|.#.#.|#...#|#...#",
    "Y": "#...#|#...#|.#.#.|..#..|..#..|..#..|..#..",
    "Z": "#####|....#|...#.|..#..|.#...|#....|#####",
    "0": ".###.|#...#|#..##|#.#.#|##..#|#...#|.###.",
    "1": "..#..|.##..|..#..|..#..|..#..|..#..|.###.",
    "2": ".###.|#...#|....#|...#.|..#..|.#...|#####",
    "3": "####.|....#|....#|.###.|....#|....#|####.",
    "4": "...#.|..##.|.#.#.|#..#.|#####|...#.|...#.",
    "5": "#####|#....|####.|....#|....#|#...#|.###.",
    "6": ".###.|#....|#....|####.|#...#|#...#|.###.",
    "7": "#####|....#|...#.|..#..|.#...|.#...|.#...",
    "8": ".###.|#...#|#...#|.###.|#...#|#...#|.###.",
    "9": ".###.|#...#|#...#|.####|....#|....#|.###.",
    " ": ".....|.....|.....|.....|.....|.....|.....",
    ".": ".....|.....|.....|..#..|.....|.....|.....",
    ":": ".....|..#..|..#..|.....|..#..|..#..|.....",
    "/": "....#|....#|...#.|..#..|.#...|#....|#....",
    "#": ".#.#.|.#.#.|#####|.#.#.|#####|.#.#.|.#.#.",
    "-": ".....|.....|.....|#####|.....|.....|.....",
    "_": ".....|.....|.....|.....|.....|.....|#####",
    "(": "...#.|..#..|.#...|.#...|.#...|..#..|...#.",
    ")": ".#...|..#..|...#.|...#.|...#.|..#..|.#...",
    ",": ".....|.....|.....|.....|..#..|..#..|.#...",
    "=": ".....|.....|#####|.....|#####|.....|.....",
    "+": ".....|..#..|..#..|#####|..#..|..#..|.....",
    ">": "#....|.#...|..#..|...#.|..#..|.#...|#....",
    "?": ".###.|#...#|....#|...#.|..#..|.....|..#..",
    "!": "..#..|..#..|..#..|..#..|..#..|.....|..#..",
    "|": "..#..|..#..|..#..|..#..|..#..|..#..|..#..",
}
FONT = {}
for _ch, _pat in _GLYPHS.items():
    FONT[_ch] = _pat.split("|")


def draw_text(canvas, w, x, y, text, color):
    """在 canvas(w x h) 的 (x,y) 处用 5x7 点阵写字（字符间距 1px，不越界）。"""
    h = len(canvas) // w
    cx = x
    for ch in text.upper():
        g = FONT.get(ch)
        if g is None:
            g = FONT["?"]
        for gy in range(7):
            py = y + gy
            if 0 <= py < h:
                row = g[gy]
                base = py * w
                for gx in range(5):
                    if row[gx] == "#":
                        px = cx + gx
                        if 0 <= px < w:
                            canvas[base + px] = color
        cx += 6
        if cx >= w - 6:
            break


# ---------------------------------------------------------------- 分页生成
def load_manifest():
    with open(MANIFEST, encoding="utf-8") as f:
        m = json.load(f)
    entries = m["entries"] if isinstance(m, dict) else m
    return entries

I18N_TEXT = {
    "zh": {
        "doc_title": "D300 固件 UI 屏幕画廊（{total} 张）",
        "h1": "D300 固件 UI 屏幕画廊",
        "lang_aria": "界面语言",
        "intro_html": "共 <b>{total}</b> 张真实固件屏幕（640×480 灰度，FB0 帧缓冲原始像素）。顺序与 <code>results/analysis/artifacts/ui_gallery_manifest.json</code> 的 <code>entries</code> 索引一致（#000–#{last_idx}）。",
        "source_html": "来源：<code>qemu-fr/tools/probe_ui_ctx.sh</code> 的 <code>ITEMS</code> 列表经 call-on-pc 探针 dump 的帧缓冲，截图脚本 <code>ui_shots.sh</code> 转 PNG；像素为固件自己画进帧缓冲的真实界面，帧缓冲证据与说明见 <a href=\"ui_framebuffer.md\">ui_framebuffer.md</a>。",
        "overview_html": "静态总览：<a href=\"screens/ui_gallery_contact_sheet.png\">缩略总览图（174 张 1/4 缩放）</a> · 分页总览 PNG（每页 20 张，4×5）：{page_links} · <a href=\"artifacts/ui_gallery_pages.json\">ui_gallery_pages.json</a>",
        "stat_screens": "<b>{total}</b>张屏幕",
        "stat_existing": "<b>{n_existing}</b>existing（既有上下文）",
        "stat_ramsig": "<b>{n_ramsig}</b>ram_sig（RAM 签名扫描）",
        "stat_other": "<b>{n_other}</b>其他来源",
        "stat_pages": "<b>{pg_count}</b>页分页总览（{page_size} 张/页）",
        "stat_fmt": "<b>640×480</b>8bpp 灰度 FB0",
        "filter_aria": "筛选",
        "search_placeholder": "搜索 name / ctx，例如 iso、yesno、0x9F5B...",
        "search_field_aria": "搜索字段",
        "opt_all_fields": "全部字段（name + ctx）",
        "opt_name_only": "仅 name",
        "opt_ctx_only": "仅 ctx",
        "src_aria": "来源筛选",
        "opt_all_sources": "全部来源",
        "opt_existing": "existing（{n_existing}）",
        "opt_ramsig": "ram_sig（{n_ramsig}）",
        "reset_btn": "重置",
        "grid_aria": "屏幕缩略图网格",
        "empty": "没有匹配的条目，试试清空搜索或重置筛选。",
        "pages_summary": "分页总览图（{pg_count} 页，每页 20 张，4 列 × 5 行，320×240 / 张；点击看原图）",
        "footer_html": "由 <code>qemu-fr/tools/ui_gallery_pages.py</code> 生成 · 数据内嵌自 <code>results/analysis/artifacts/ui_gallery_manifest.json</code> · 图片经相对路径 <code>screens/ui_ctx_&lt;name&gt;_fb0.png</code> 引用 · 纯静态、无外部依赖、可离线打开。",
        "lightbox_aria": "放大查看",
        "close_aria": "关闭",
        "lb_raw": "打开原图 ↗",
        "lb_prev": "← 上一张",
        "lb_next": "下一张 →",
        "zoom_aria": "放大查看 {name}",
        "nz_short": "非零 {n}",
        "count_shown": "显示 {v} / {t} 张",
        "page_alt": "分页总览 第 {page} 页",
        "page_caption": "第 {page} 页 · #{first}–#{last} · {name_first} … {name_last}",
        "lb_ctx": "ctx",
        "lb_nonzero": "非零像素",
        "lb_source": "来源",
        "lb_hash": "hash",
        "lb_sheetpos": "sheet/pos",
        "lb_file": "文件",
    },
    "en": {
        "doc_title": "D300 Firmware UI Screen Gallery ({total} screens)",
        "h1": "D300 Firmware UI Screen Gallery",
        "lang_aria": "Interface language",
        "intro_html": "A total of <b>{total}</b> real firmware screens (640×480 grayscale, raw FB0 framebuffer pixels). The order matches the <code>entries</code> indices in <code>results/analysis/artifacts/ui_gallery_manifest.json</code> (#000–#{last_idx}).",
        "source_html": "Source: framebuffers dumped by the call-on-pc probe from the <code>ITEMS</code> list in <code>qemu-fr/tools/probe_ui_ctx.sh</code>, converted to PNG by the screenshot script <code>ui_shots.sh</code>; the pixels are the real screens drawn by the firmware into the framebuffer. See <a href=\"ui_framebuffer.md\">ui_framebuffer.md</a> for framebuffer evidence and notes.",
        "overview_html": "Static overview: <a href=\"screens/ui_gallery_contact_sheet.png\">contact sheet (174 screens at 1/4 scale)</a> · paged overview PNGs (20 screens per page, 4×5): {page_links} · <a href=\"artifacts/ui_gallery_pages.json\">ui_gallery_pages.json</a>",
        "stat_screens": "<b>{total}</b> screens",
        "stat_existing": "<b>{n_existing}</b> existing (existing contexts)",
        "stat_ramsig": "<b>{n_ramsig}</b> ram_sig (RAM signature scan)",
        "stat_other": "<b>{n_other}</b> other sources",
        "stat_pages": "<b>{pg_count}</b> overview pages ({page_size} screens/page)",
        "stat_fmt": "<b>640×480</b> 8bpp grayscale FB0",
        "filter_aria": "Filters",
        "search_placeholder": "Search name / ctx, e.g. iso, yesno, 0x9F5B...",
        "search_field_aria": "Search field",
        "opt_all_fields": "All fields (name + ctx)",
        "opt_name_only": "name only",
        "opt_ctx_only": "ctx only",
        "src_aria": "Source filter",
        "opt_all_sources": "All sources",
        "opt_existing": "existing ({n_existing})",
        "opt_ramsig": "ram_sig ({n_ramsig})",
        "reset_btn": "Reset",
        "grid_aria": "Screen thumbnail grid",
        "empty": "No matching entries. Try clearing the search or resetting the filters.",
        "pages_summary": "Paged overview images ({pg_count} pages, 20 screens per page, 4 cols × 5 rows, 320×240 each; click to view full size)",
        "footer_html": "Generated by <code>qemu-fr/tools/ui_gallery_pages.py</code> · Data embedded from <code>results/analysis/artifacts/ui_gallery_manifest.json</code> · Images referenced via relative paths <code>screens/ui_ctx_&lt;name&gt;_fb0.png</code> · Purely static, no external dependencies, works offline.",
        "lightbox_aria": "Enlarge view",
        "close_aria": "Close",
        "lb_raw": "Open full image ↗",
        "lb_prev": "← Prev",
        "lb_next": "Next →",
        "zoom_aria": "Enlarge {name}",
        "nz_short": "non-zero {n}",
        "count_shown": "Showing {v} / {t}",
        "page_alt": "Overview page {page}",
        "page_caption": "Page {page} · #{first}–#{last} · {name_first} … {name_last}",
        "lb_ctx": "ctx",
        "lb_nonzero": "Non-zero pixels",
        "lb_source": "Source",
        "lb_hash": "hash",
        "lb_sheetpos": "sheet/pos",
        "lb_file": "File",
    },
    "ja": {
        "doc_title": "D300 ファームウェア UI 画面ギャラリー（{total} 枚）",
        "h1": "D300 ファームウェア UI 画面ギャラリー",
        "lang_aria": "表示言語",
        "intro_html": "実機ファームウェアの画面 <b>{total}</b> 枚（640×480 グレースケール、FB0 フレームバッファの生ピクセル）。順序は <code>results/analysis/artifacts/ui_gallery_manifest.json</code> の <code>entries</code> インデックス（#000–#{last_idx}）と一致します。",
        "source_html": "出典：<code>qemu-fr/tools/probe_ui_ctx.sh</code> の <code>ITEMS</code> リストを call-on-pc プローブでダンプしたフレームバッファを、スクリーンショットスクリプト <code>ui_shots.sh</code> で PNG に変換。ピクセルはファームウェアがフレームバッファに描画した実際の画面です。フレームバッファの証拠と説明は <a href=\"ui_framebuffer.md\">ui_framebuffer.md</a> を参照。",
        "overview_html": "静的概要：<a href=\"screens/ui_gallery_contact_sheet.png\">サムネイル一覧（174 枚・1/4 縮小）</a> · ページ別一覧 PNG（1 ページ 20 枚、4×5）：{page_links} · <a href=\"artifacts/ui_gallery_pages.json\">ui_gallery_pages.json</a>",
        "stat_screens": "<b>{total}</b> 枚の画面",
        "stat_existing": "<b>{n_existing}</b> existing（既存コンテキスト）",
        "stat_ramsig": "<b>{n_ramsig}</b> ram_sig（RAM シグネチャスキャン）",
        "stat_other": "<b>{n_other}</b> その他の出典",
        "stat_pages": "<b>{pg_count}</b> ページ一覧（{page_size} 枚/ページ）",
        "stat_fmt": "<b>640×480</b> 8bpp グレースケール FB0",
        "filter_aria": "絞り込み",
        "search_placeholder": "name / ctx を検索（例: iso、yesno、0x9F5B...）",
        "search_field_aria": "検索対象フィールド",
        "opt_all_fields": "すべてのフィールド（name + ctx）",
        "opt_name_only": "name のみ",
        "opt_ctx_only": "ctx のみ",
        "src_aria": "出典フィルター",
        "opt_all_sources": "すべての出典",
        "opt_existing": "existing（{n_existing}）",
        "opt_ramsig": "ram_sig（{n_ramsig}）",
        "reset_btn": "リセット",
        "grid_aria": "画面サムネイル一覧",
        "empty": "一致する項目がありません。検索を空にするかフィルターをリセットしてください。",
        "pages_summary": "ページ別一覧画像（{pg_count} ページ、1 ページ 20 枚、4 列 × 5 行、320×240 / 枚、クリックで原寸表示）",
        "footer_html": "<code>qemu-fr/tools/ui_gallery_pages.py</code> により生成 · データは <code>results/analysis/artifacts/ui_gallery_manifest.json</code> から埋め込み · 画像は相対パス <code>screens/ui_ctx_&lt;name&gt;_fb0.png</code> で参照 · 完全に静的・外部依存なし・オフラインで表示可能。",
        "lightbox_aria": "拡大表示",
        "close_aria": "閉じる",
        "lb_raw": "元画像を開く ↗",
        "lb_prev": "← 前へ",
        "lb_next": "次へ →",
        "zoom_aria": "{name} を拡大表示",
        "nz_short": "非ゼロ {n}",
        "count_shown": "{v} / {t} 枚を表示",
        "page_alt": "一覧ページ {page}",
        "page_caption": "{page} ページ · #{first}–#{last} · {name_first} … {name_last}",
        "lb_ctx": "ctx",
        "lb_nonzero": "非ゼロ画素",
        "lb_source": "出典",
        "lb_hash": "hash",
        "lb_sheetpos": "sheet/pos",
        "lb_file": "ファイル",
    },
}
