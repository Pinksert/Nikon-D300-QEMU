# -*- coding: utf-8 -*-
"""fr_src_view.py —— 拆分模块后的组合源码视图（只读辅助，供探针/工具做源码锚点核验）。

Round 265 将单体 `nikon_d300.c` 拆为 `d300_a_uart.c`、`d300_a_frt_be.c`、
`d300_a_misc_devs.c`、`d300_a_rlt50.c`、`d300_b_tick48.c`、`d300_clk_misc.c`，
将 `target/fr/helper.c` 拆出 `fr_live_cmd.c` 与 `fr_irq.c`；
后续又把 `d300_flash.c` 拆出 `d300_flash_cfg.c`、把 `d300_ui.c` 拆出
`d300_ui_draw.c` 与 `d300_ui_dump.c`，并把 `d300_a_uart.c` 拆出 `d300_a_uart_diag.c`、
`d300_cf.c` 拆出 `d300_cf_ata.c`、`d300_extint.c` 拆出 `d300_extint_selftest.c`、
`d300_lcd.c` 拆出 `d300_lcd_dispdone.c`、`d300_ser50.c` 拆出 `d300_ser50_stats.c`、
`helper.c` 拆出 `fr_debug.c`。
随后又对 Python 大模块做了同样处理：`qemu-fr/tools/d300_ab_bridge.py` 拆出
`d300_ab_proto.py`、`emu/frbox/machine.py` 拆出 `machine_hooks.py`、
`emu/frbox/monitor.py` 拆出 `monitor_kernel_cmds.py`、
`qemu-fr/tools/ui_gallery_pages.py` 拆出 `ui_gallery_data.py`、
`emu/fr_emu.py` 拆出 `fr_emu_mem.py`、
`qemu-fr/tools/ctrl4_diff.py` 拆出 `ctrl4_diff_cases.py`。
历史探针按源码文本做断言（`"..." in src`）时仍传入拆分前的基准路径；
`read_source()` 对这些基准路径返回「基准文件 + 拆分模块」的拼接文本，
使所有锚点无论落在哪个模块都能继续命中；其它路径行为与 `Path.read_text()` 相同。
"""
from pathlib import Path

_SPLIT_GROUPS = {
    "nikon_d300.c": (
        "nikon_d300.c",
        "d300_a_uart.c",
        "d300_a_uart_diag.c",
        "d300_a_frt_be.c",
        "d300_a_misc_devs.c",
        "d300_a_rlt50.c",
        "d300_b_tick48.c",
        "d300_clk_misc.c",
    ),
    "helper.c": (
        "helper.c",
        "fr_live_cmd.c",
        "fr_irq.c",
        "fr_debug.c",
    ),
    "d300_a_uart.c": (
        "d300_a_uart.c",
        "d300_a_uart_diag.c",
    ),
    "d300_cf.c": (
        "d300_cf.c",
        "d300_cf_ata.c",
        "d300_cf_internal.h",
    ),
    "d300_extint.c": (
        "d300_extint.c",
        "d300_extint_selftest.c",
        "d300_extint_internal.h",
    ),
    "d300_lcd.c": (
        "d300_lcd.c",
        "d300_lcd_dispdone.c",
    ),
    "d300_ser50.c": (
        "d300_ser50.c",
        "d300_ser50_stats.c",
        "d300_ser50_internal.h",
    ),
    "d300_flash.c": (
        "d300_flash.c",
        "d300_flash_cfg.c",
        "d300_flash_internal.h",
    ),
    "d300_ui.c": (
        "d300_ui.c",
        "d300_ui_draw.c",
        "d300_ui_dump.c",
        "d300_ui_internal.h",
    ),
    # Python 模块拆分（同 basename 组，便于源码锚点探针）
    "d300_ab_bridge.py": (
        "d300_ab_bridge.py",
        "d300_ab_proto.py",
    ),
    "machine.py": (
        "machine.py",
        "machine_hooks.py",
    ),
    "monitor.py": (
        "monitor.py",
        "monitor_kernel_cmds.py",
    ),
    "ui_gallery_pages.py": (
        "ui_gallery_pages.py",
        "ui_gallery_data.py",
    ),
    "fr_emu.py": (
        "fr_emu.py",
        "fr_emu_mem.py",
    ),
    "ctrl4_diff.py": (
        "ctrl4_diff.py",
        "ctrl4_diff_cases.py",
    ),
}


def split_siblings(path):
    """返回基准路径对应的源文件列表（基准 + 已存在的拆分模块）。"""
    p = Path(path)
    names = _SPLIT_GROUPS.get(p.name)
    if not names:
        return [p]
    files = [p.with_name(n) for n in names]
    existing = [f for f in files if f.is_file()]
    return existing if existing else [p]


def read_source(path, encoding="utf-8", errors="strict"):
    """读取源码；基准文件（nikon_d300.c / helper.c）返回含拆分模块的组合文本。"""
    parts = []
    for f in split_siblings(path):
        parts.append(f.read_text(encoding=encoding, errors=errors))
    return "\n".join(parts)
