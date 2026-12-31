#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r265_screen261_267_selection_init_and_context_writers.py — Round 265 (P1 §1).

子缺口（承接 R264 报告结尾“下一步”①，不重复 R262–R264）：
审计 screen 261/267 的选择/初始化链（0x24895E / 0x248980 / 0x21C752 /
0x21C774）与 UI 当前上下文全局 [0x9F5A3118] 除 boot 清零外的运行期写者。

本轮实证结论：
1) screen 方法表 261/267 的表项分别为 0x274264 / 0x2742AC；四个
   init/step 函数各自只有 1 处 4B 引用，恰为表项 +4/+8 字段。
2) init 261 (0x24895E) 与 init 267 (0x21C752) 同构：读取固定 context
   行表基址，SUB (0x9F5BDA80 - rowtbl) / (0x9F5BCF50 - rowtbl) 得 0x10，
   LSR #4 得 1，经延迟槽 STH 写入当前 context 的 u16[C+0x0C]=1，即初始化
   默认选中 row1；而动作回调门的 rowptr==行表基址仅对 row0 (S=0) 放行，
   默认 row1 路径 fail-closed。
3) 选择链：screen 260 row1 (0x9F5BDA40，动作 959) → 动作表 0x2726A4
   cb 0x24891A → rowptr==0x9F5BDA40 时调用 0x23C772，把全局 C 写成
   row->word3=0x9F5BDA50 (screen 261)；screen 266 row1 (0x9F5BCF90，
   动作 973) → 动作表 0x27274C cb 0x21C70C → 调用 0x23C772 把 C 写成
   row->word3=0x9F5BCF20 (screen 267)。
4) [0x9F5A3118] 全 ROM 4B 立即数引用 741 处（全部 ldi:32），带分支/调用
   截断的直线 store 写者 89 处（65 个紧邻 store、21 个先 load 再写、
   3 个其它直线序列），10 个目的寄存器。真实 QEMU B-only 自然启动 12 s×4
   仅 boot 清零 PC 0x40384 写该字 0→0；init/step、两父回调与 row-word3
   载入器 0x23C772、screen shell 0x1FB2A4 全 0 命中；资源 context 逐字节
   等于 ROM，全局 C=0。

取证纪律：
- 不改 C/H 模型、不新增环境变量、不写客户机 RAM、不注入 IRQ/flag/假帧。
- 静态只读 data/B3000111.bin；真实 QEMU 动态仅 B-only 自然启动。
- 本轮为纯只读取证：未自然打通 P1，P1 §1 仍 OPEN。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)

import fr_dis  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWB = str(REPO / "data" / "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r265_screen261_267_selection_init_and_context_writers"
JSON_OUT = ART / "r265_screen261_267_selection_init_and_context_writers.json"

B_BASE = 0x40000
BLOB_ROM = 0x26F534
BLOB_RAM = 0x9F5AF7D8
BLOB_LEN = 0x11C48
SCREEN_TAB_ROM = 0x273628
ACTION_TAB_ROM = 0x26F9B0
CTX_GLOBAL = 0x9F5A3118
BOOT_CLEAR_PC = 0x40384
CTX_SIZE = 0x20

C1 = 0x9F5BCF20       # screen 267
C2 = 0x9F5BDA50       # screen 261
C260 = 0x9F5BDA10     # parent screen 260
C266 = 0x9F5BCF60     # parent screen 266
DESC = 0x9F5BCF00     # descriptor referenced by C1 row0 word3

INIT261 = 0x24895E
STEP261 = 0x248980
INIT267 = 0x21C752
STEP267 = 0x21C774
SEL261 = 0x24891A
SEL267 = 0x21C70C
ROW3 = 0x23C772
SHELL_SITE = 0x1FB2A4

SCREEN_ENTRIES = {
    261: (0x274264, 0xC0000000, INIT261, STEP261),
    266: (0x2742A0, 0xC0000000, 0x21C1D8, 0x21C224),
    267: (0x2742AC, 0xC0000000, INIT267, STEP267),
    260: (0x274258, 0xC0000000, 0x2484FA, 0x24854A),
}
FUNC_REFS = {
    INIT261: (0x274268,), STEP261: (0x27426C,),
    INIT267: (0x2742B0,), STEP267: (0x2742B4,),
}
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
REG_FULL_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+).*?steps=(\d+)")


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.pure = {}
        self.dynamic = {}

    def check(self, name, ok):
        self.checks.append({"name": name, "ok": bool(ok)})
        print(("PASS " if ok else "FAIL ") + name, flush=True)

    def ok(self):
        return all(c["ok"] for c in self.checks)


def rom_bytes(rom, addr, n):
    off = addr - B_BASE
    if off < 0 or off + n > len(rom):
        return b""
    return rom[off:off + n]


def blob_bytes(rom, ram_addr, n):
    off = BLOB_ROM + (ram_addr - BLOB_RAM) - B_BASE
    if off < 0 or off + n > len(rom):
        return b""
    return rom[off:off + n]


def find_u32(rom, value):
    pat = struct.pack(">I", value)
    out = []
    s = 0
    while True:
        i = rom.find(pat, s)
        if i < 0:
            break
        out.append(B_BASE + i)
        s = i + 1
    return out


def sext16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def fr_sub32(a, b):
    """QEMU trans_sub(ri,rj) -> fr_sub(a=Ri,b=Rj) = a - b (fr_ops.h)."""
    return (a - b) & 0xFFFFFFFF


def parse_context_header(buf):
    if buf is None or len(buf) < CTX_SIZE:
        return None
    f0, f2, w4, u8, ua, cur_lo, cur_hi, u10, screen, parent, layout, rowtbl = \
        struct.unpack(">HHIHHHHHHIII", buf[:CTX_SIZE])
    return {
        "f0": f0, "f2": f2, "w4": w4, "u8": u8, "ua": ua,
        "cursor_lo": cur_lo, "cursor_hi": cur_hi, "u10": u10,
        "screen": screen, "parent": parent, "layout": layout, "rowtbl": rowtbl,
    }


def cursor_row_pointer(ctx, cursor_lo=None, cursor_hi=None):
    lo = ctx["cursor_lo"] if cursor_lo is None else cursor_lo
    hi = ctx["cursor_hi"] if cursor_hi is None else cursor_hi
    s = sext16(lo) + sext16(hi)
    return (ctx["rowtbl"] + (s << 4)) & 0xFFFFFFFF


def init_cursor_value(rowtbl_ptr, row1_addr):
    """Replicate init 261/267: SUB row1_addr - rowtbl_ptr, LSR #4, STH."""
    return ((fr_sub32(row1_addr, rowtbl_ptr) >> 4) & 0xFFFF)


def action_gate_passes(ctx, gate_rowptr, cursor_lo=None, cursor_hi=None):
    return cursor_row_pointer(ctx, cursor_lo, cursor_hi) == gate_rowptr


def screen_method_entry(table_bytes, idx):
    if not isinstance(idx, int) or idx < 0:
        return None
    off = idx * 12
    if off + 12 > len(table_bytes):
        return None
    return struct.unpack(">III", table_bytes[off:off + 12])


def resolve_selection(row_bytes, ctx_screen_map):
    if row_bytes is None or len(row_bytes) < 16:
        return None
    word3 = struct.unpack(">I", row_bytes[12:16])[0]
    return ctx_screen_map.get(word3)


def decode_at(rom, addr):
    return fr_dis.TABLE.decode(rom, addr - B_BASE)


def decode_chain(rom, addr, n):
    out = []
    p = addr
    for _ in range(n):
        ins = decode_at(rom, p)
        if ins is None:
            break
        out.append((p, ins))
        p += ins[3]
    return out


def writer_census(rom):
    refs = find_u32(rom, CTX_GLOBAL)
    bad = []
    dests = set()
    writers = []
    for ref in refs:
        pc = ref - 2
        ins = decode_at(rom, pc)
        if ins is None or ins[0] != "ldi:32" or ins[2].get("i32") != CTX_GLOBAL:
            bad.append(hex(ref))
            continue
        rd = ins[2]["ri"]
        dests.add(rd)
        regs = {rd}
        p = pc + ins[3]
        load_before = False
        for step in range(30):
            x = decode_at(rom, p)
            if x is None:
                break
            mn, bs, v, size, _ = x
            rj = v.get("rj")
            ri = v.get("ri")
            if mn.startswith("st") and bs in (0x1000, 0x1100, 0x1200, 0x1400, 0x1500, 0x1600):
                if bs >= 0x1400 and rj in regs:
                    writers.append({
                        "ldi": pc, "rd": rd, "store": p, "mn": mn,
                        "src": ri, "step": step, "load_before": load_before,
                    })
                    break
            if mn.startswith("ld") and bs in (0x0400, 0x0500, 0x0600) and rj in regs:
                load_before = True
            if mn.split(":")[0] in fr_dis.BRANCHES or mn in ("ret", "ret:d", "retx", "leave"):
                break
            if mn == "mov" and rj is not None and ri is not None:
                if rj in regs:
                    regs.add(ri)
                elif ri in regs:
                    regs.discard(ri)
            elif mn.startswith("ldi") or mn == "ldc":
                if ri in regs:
                    regs.discard(ri)
            elif mn.startswith("ld"):
                if bs in (0, 0x100, 0x200, 0x400, 0x500, 0x600) and ri in regs:
                    regs.discard(ri)
            p += size
    return refs, bad, writers, dests


def pure_checks(rep, rom):
    h_c1 = parse_context_header(blob_bytes(rom, C1, CTX_SIZE))
    h_c2 = parse_context_header(blob_bytes(rom, C2, CTX_SIZE))
    h_260 = parse_context_header(blob_bytes(rom, C260, CTX_SIZE))
    h_266 = parse_context_header(blob_bytes(rom, C266, CTX_SIZE))
    p1 = (
        h_c1 is not None and h_c2 is not None and h_260 is not None and h_266 is not None
        and h_c1["screen"] == 267 and h_c2["screen"] == 261
        and h_260["screen"] == 260 and h_266["screen"] == 266
        and h_c1["ua"] == 2 and h_c2["ua"] == 2
        and parse_context_header(b"\x00" * 16) is None
        and parse_context_header(None) is None
    )
    rep.pure["parse_context_header"] = {
        "screens": [h_260["screen"], h_c2["screen"], h_266["screen"], h_c1["screen"]],
        "parents": {hex(C1): hex(h_c1["parent"]), hex(C2): hex(h_c2["parent"])},
    }
    rep.check("P1 parse context header for 260/261/266/267 + truncated None", p1)

    v1 = init_cursor_value(h_c2["rowtbl"], C2 + 0x30)
    v2 = init_cursor_value(h_c1["rowtbl"], C1 + 0x30)
    p2 = (
        fr_sub32(0x9F5BDA80, 0x9F5BDA70) == 0x10
        and init_cursor_value(0x9F5BDA70, 0x9F5BDA70) == 0
        and init_cursor_value(0x9F5BDA80, 0x9F5BDA70) == 0xFFFF
        and init_cursor_value(0x9F5BDA70, 0x9F5BDA80) == 1
        and v1 == 1 and v2 == 1
    )
    rep.pure["init_cursor_value"] = {
        "c261_rowtbl": hex(h_c2["rowtbl"]), "c261_value": v1,
        "c267_rowtbl": hex(h_c1["rowtbl"]), "c267_value": v2,
        "reversed_sub_low16": init_cursor_value(0x9F5BDA80, 0x9F5BDA70),
    }
    rep.check("P2 init_cursor_value=1 for 261/267; sub order/boundary non-constant", p2)

    p3 = (
        action_gate_passes(h_c1, h_c1["rowtbl"]) is True
        and action_gate_passes(h_c2, h_c2["rowtbl"]) is True
        and action_gate_passes(h_c1, h_c1["rowtbl"], cursor_lo=v2) is False
        and action_gate_passes(h_c2, h_c2["rowtbl"], cursor_lo=v1) is False
        and action_gate_passes(h_c1, h_c1["rowtbl"], cursor_lo=0xFFFF) is False
        and cursor_row_pointer(h_c1, cursor_lo=1) == h_c1["rowtbl"] + 0x10
        and cursor_row_pointer(h_c2, cursor_lo=1, cursor_hi=0xFFFF) == h_c2["rowtbl"]
    )
    rep.pure["action_gate"] = {
        "initial_cursor_0_passes": True,
        "after_init_cursor_1_passes": False,
        "rowptr_cursor1": hex(cursor_row_pointer(h_c1, cursor_lo=1)),
    }
    rep.check("P3 row0 passes callback gate; init-selected row1 fails (non-tautology)", p3)

    tab = rom_bytes(rom, SCREEN_TAB_ROM, 0x1000)
    e261 = screen_method_entry(tab, 261)
    e267 = screen_method_entry(tab, 267)
    p4 = (
        e261 == (0xC0000000, INIT261, STEP261)
        and e267 == (0xC0000000, INIT267, STEP267)
        and screen_method_entry(tab, -1) is None
        and screen_method_entry(tab, 0x7FFF) is None
        and screen_method_entry(tab, 260) == (0xC0000000, 0x2484FA, 0x24854A)
    )
    rep.pure["screen_method_entry"] = {
        "261": [hex(x) for x in e261] if e261 else None,
        "267": [hex(x) for x in e267] if e267 else None,
    }
    rep.check("P4 screen method table lookup 261/267 + invalid None", p4)

    r260 = blob_bytes(rom, h_260["rowtbl"] + 16, 16)
    r266 = blob_bytes(rom, h_266["rowtbl"] + 16, 16)
    smap = {C1: 267, C2: 261}
    p5 = (
        resolve_selection(r260, smap) == 261
        and resolve_selection(r266, smap) == 267
        and resolve_selection(b"\x00" * 16, smap) is None
        and resolve_selection(b"\xff" * 12, smap) is None
    )
    rep.pure["resolve_selection"] = {"from_260_row1": 261, "from_266_row1": 267}
    rep.check("P5 row word3 resolves to screen 261/267; zero/truncated -> None", p5)


def static_checks(rep, rom):
    st = rep.static
    # S1: screen table entries + unique 4B function refs
    s1 = True
    entries = {}
    for idx, (addr, flags, init, step) in SCREEN_ENTRIES.items():
        w = struct.unpack(">III", rom_bytes(rom, addr, 12))
        entries[str(idx)] = [hex(x) for x in w]
        s1 = s1 and w == (flags, init, step)
    refs_ok = {}
    for fn, expect in FUNC_REFS.items():
        r = find_u32(rom, fn)
        refs_ok[hex(fn)] = [hex(x) for x in r]
        s1 = s1 and r == list(expect)
    st["screen_entries"] = entries
    st["func_4b_refs"] = refs_ok
    rep.check("S1 screen table 260/261/266/267 entries + 1 unique 4B ref per init/step", s1)

    # S2: init 261 and 267 exact instruction sequences + result
    init_seq_261 = [
        (0x24895E, "ldi:32", {"i32": 0x9F5BDA6C}),
        (0x248964, "ld", {}), (0x248966, "ldi:32", {"i32": 0x9F5BDA80}),
        (0x24896C, "sub", {"rj": 0, "ri": 12}), (0x24896E, "mov", {"rj": 12, "ri": 0}),
        (0x248970, "ldi:32", {"i32": CTX_GLOBAL}), (0x248976, "ld", {"rj": 12, "ri": 1}),
        (0x248978, "lsr", {"ri": 0, "u4": 4}), (0x24897A, "ldi:8", {"i8": 0xC, "ri": 13}),
        (0x24897C, "ret:d", {}), (0x24897E, "sth", {"rj": 1, "ri": 0}),
    ]
    init_seq_267 = [
        (0x21C752, "ldi:32", {"i32": 0x9F5BCF3C}),
        (0x21C758, "ld", {}), (0x21C75A, "ldi:32", {"i32": 0x9F5BCF50}),
        (0x21C760, "sub", {"rj": 0, "ri": 12}), (0x21C762, "mov", {"rj": 12, "ri": 0}),
        (0x21C764, "ldi:32", {"i32": CTX_GLOBAL}), (0x21C76A, "ld", {"rj": 12, "ri": 1}),
        (0x21C76C, "lsr", {"ri": 0, "u4": 4}), (0x21C76E, "ldi:8", {"i8": 0xC, "ri": 13}),
        (0x21C770, "ret:d", {}), (0x21C772, "sth", {"rj": 1, "ri": 0}),
    ]

    def seq_ok(seq):
        for pc, mn, expect in seq:
            ins = decode_at(rom, pc)
            if ins is None or ins[0] != mn:
                return False
            for k, v in expect.items():
                if ins[2].get(k) != v:
                    return False
        return True

    rowtbl_261 = struct.unpack(">I", blob_bytes(rom, C2 + 0x1C, 4))[0]
    rowtbl_267 = struct.unpack(">I", blob_bytes(rom, C1 + 0x1C, 4))[0]
    val261 = init_cursor_value(rowtbl_261, 0x9F5BDA80)
    val267 = init_cursor_value(rowtbl_267, 0x9F5BCF50)
    s2 = (seq_ok(init_seq_261) and seq_ok(init_seq_267)
          and rowtbl_261 == 0x9F5BDA70 and rowtbl_267 == 0x9F5BCF40
          and val261 == 1 and val267 == 1)
    st["init_sequence"] = {
        "261": {"pc": hex(INIT261), "rowtbl_field": hex(0x9F5BDA6C),
                "rowtbl_value": hex(rowtbl_261), "sub_operand": "0x9F5BDA80",
                "value_written_u16_C_0C": val261,
                "seq_ok": seq_ok(init_seq_261)},
        "267": {"pc": hex(INIT267), "rowtbl_field": hex(0x9F5BCF3C),
                "rowtbl_value": hex(rowtbl_267), "sub_operand": "0x9F5BCF50",
                "value_written_u16_C_0C": val267,
                "seq_ok": seq_ok(init_seq_267)},
    }
    rep.check("S2 init 261/267 exact sequences compute 1 and STH -> u16[C+0x0C]", s2)

    # S3: selection chain parent rows -> callbacks -> row-word3 helper
    h260 = parse_context_header(blob_bytes(rom, C260, CTX_SIZE))
    h266 = parse_context_header(blob_bytes(rom, C266, CTX_SIZE))
    r260 = blob_bytes(rom, h260["rowtbl"] + 16, 16)
    r266 = blob_bytes(rom, h266["rowtbl"] + 16, 16)
    w260 = struct.unpack(">4I", r260)
    w266 = struct.unpack(">4I", r266)
    a959 = struct.unpack(">III", rom_bytes(rom, ACTION_TAB_ROM + 959 * 12, 12))
    a973 = struct.unpack(">III", rom_bytes(rom, ACTION_TAB_ROM + 973 * 12, 12))
    # exact instruction operands for callbacks and helper
    sel_ok = True
    # 0x24891A compares rowptr with 0x9F5BDA40, calls 0x23C772, else reads C+0x14
    c261 = [
        (0x24891A, "ldi:32", {"i32": CTX_GLOBAL, "ri": 4}),
        (0x24893E, "ldi:32", {"i32": 0x9F5BDA40, "ri": 1}),
        (0x248948, "ldi:32", {"i32": ROW3, "ri": 12}),
        (0x248952, "ld", {"rj": 4, "ri": 0}),
        (0x248954, "ldi:8", {"i8": 0x14, "ri": 13}),
        (0x248956, "ld", {"rj": 0, "ri": 0}),
        (0x248958, "st", {"rj": 4, "ri": 0}),
    ]
    c267 = [
        (0x21C70C, "ldi:32", {"i32": CTX_GLOBAL, "ri": 4}),
        (0x21C730, "ldi:32", {"i32": 0x9F5BCF90, "ri": 1}),
        (0x21C73A, "ldi:32", {"i32": ROW3, "ri": 12}),
        (0x21C744, "ldi:32", {"i32": 0x9F595ABC, "ri": 12}),
        (0x21C74A, "ld", {"rj": 12, "ri": 0}),
        (0x21C74C, "st", {"rj": 4, "ri": 0}),
    ]
    helper = [
        (0x23C772, "ldi:32", {"i32": CTX_GLOBAL, "ri": 4}),
        (0x23C794, "ldi:8", {"i8": 0xC, "ri": 13}),
        (0x23C796, "ld", {"rj": 0, "ri": 0}),
        (0x23C798, "ret:d", {}),
        (0x23C79A, "st", {"rj": 4, "ri": 0}),
    ]
    for seq in (c261, c267, helper):
        for pc, mn, expect in seq:
            ins = decode_at(rom, pc)
            if ins is None or ins[0] != mn or any(ins[2].get(k) != v for k, v in expect.items()):
                sel_ok = False
    s3 = (
        sel_ok
        and h260["rowtbl"] == 0x9F5BDA30 and h266["rowtbl"] == 0x9F5BCF80
        and w260[2] & 0xFFFF == 959 and w260[3] == C2
        and w266[2] & 0xFFFF == 973 and w266[3] == C1
        and a959 == (0x16076, 0x10000, SEL261)
        and a973 == (0x16076, 0x10000, SEL267)
        and h260["parent"] == 0x9F5BD9C0 and h266["parent"] == 0x9F5BCFA0
        and h260["screen"] == 260 and h266["screen"] == 266
    )
    st["selection_chain"] = {
        "parent_260": {"ctx": hex(C260), "row1": hex(h260["rowtbl"] + 16),
                       "row1_words": [hex(x) for x in w260],
                       "action": 959, "action_cb": hex(a959[2]), "word3": hex(w260[3]),
                       "parent_link": hex(h260["parent"])},
        "parent_266": {"ctx": hex(C266), "row1": hex(h266["rowtbl"] + 16),
                       "row1_words": [hex(x) for x in w266],
                       "action": 973, "action_cb": hex(a973[2]), "word3": hex(w266[3]),
                       "parent_link": hex(h266["parent"])},
        "helper_row3": hex(ROW3),
        "callback_else": {"261": "C=u32[C+0x14]", "267": "C=u32[0x9F595ABC]"},
    }
    rep.check("S3 parent 260/266 row1 -> callbacks -> 0x23C772 sets C to C2/C1", s3)

    # S4: all 4B refs to C1/C2 and descriptor classification
    refs_c1 = find_u32(rom, C1)
    refs_c2 = find_u32(rom, C2)
    desc = parse_context_header(blob_bytes(rom, DESC, CTX_SIZE))
    c1_row0 = struct.unpack(">4I", blob_bytes(rom, 0x9F5BCF40, 16))
    s4 = (
        refs_c1 == [0x27CC70, 0x27CCF8]
        and refs_c2 == [0x27D7A8]
        and desc is not None and desc["screen"] == 0xFFFF and desc["rowtbl"] == 0
        and desc["parent"] == C1 and desc["layout"] == 0x9F5BFEC8
        and c1_row0[3] == DESC
        and rom_bytes(rom, 0x27CC70, 4) == struct.pack(">I", C1)
        and rom_bytes(rom, 0x27CCF8, 4) == struct.pack(">I", C1)
        and rom_bytes(rom, 0x27D7A8, 4) == struct.pack(">I", C2)
    )
    st["context_refs"] = {
        "c1_refs": [hex(x) for x in refs_c1],
        "c2_refs": [hex(x) for x in refs_c2],
        "desc_at_9F5BCF00": {"screen": hex(desc["screen"]) if desc else None,
                             "rowtbl": hex(desc["rowtbl"]) if desc else None,
                             "parent": hex(desc["parent"]) if desc else None},
        "c1_row0_word3": hex(c1_row0[3]),
        "classification": {
            "0x27CCF8": "C266 row1 word3 -> C1",
            "0x27D7A8": "C260 row1 word3 -> C2",
            "0x27CC70": "descriptor 0x9F5BCF00 +0x14 -> C1 (non-screen context)",
        },
    }
    rep.check("S4 C1/C2 refs exact; stray 0x9F5BCF00 descriptor is non-screen context", s4)

    # S5: CG global writer census
    refs, bad, writers, dests = writer_census(rom)
    w_pcs = sorted(w["store"] for w in writers)
    step0 = sum(1 for w in writers if w["step"] == 0)
    rmw = sum(1 for w in writers if w["load_before"])
    key_sites = {0x1847D4, 0x1FB5D8, 0x209160, 0x2480D0}
    init_has_global_store = any(INIT261 <= p < 0x248980 or INIT267 <= p < 0x21C774 for p in w_pcs)
    s5 = (
        len(refs) == 741 and len(bad) == 0
        and len(writers) == 89 and len(set(w_pcs)) == 89
        and step0 == 65 and rmw == 21 and len(dests) == 10
        and key_sites.issubset(set(w_pcs))
        and not init_has_global_store
        and 0x1FB5D8 in w_pcs and 0x209160 in w_pcs
    )
    st["context_global_writers"] = {
        "global": hex(CTX_GLOBAL),
        "u32_refs": len(refs),
        "bad_ldi": bad[:10],
        "straight_line_store_sites": len(writers),
        "immediate_step0": step0,
        "load_before_rmw": rmw,
        "other_straight_line": len(writers) - step0 - rmw,
        "dest_regs": sorted(dests),
        "key_sites": sorted(hex(x) for x in key_sites),
        "all_store_pcs": [hex(x) for x in w_pcs],
        "sample_sites": [
            {"store": "0x1FB5D8", "role": "screen shell event 0x4000000 branch writes C=0x9F5B6C30"},
            {"store": "0x209160", "role": "event consumer 0x207FC0 path writes C"},
            {"store": "0x2480D0", "role": "UI context setter example"},
        ],
    }
    rep.check("S5 [0x9F5A3118] 741 ldi32 refs -> 89 straight-line store sites (65/21/3)", s5)

    # S6: step functions table-only refs; step267 calls 0x17A868 twice
    st["step_entries"] = {
        "261": {"entry": hex(STEP261), "table_refs": [hex(x) for x in find_u32(rom, STEP261)]},
        "267": {"entry": hex(STEP267), "table_refs": [hex(x) for x in find_u32(rom, STEP267)]},
    }
    call_targets_267 = []
    lines = list(fr_dis.disasm_addr(rom, STEP267, 0x21CA00, B_BASE))
    for i, ln in enumerate(lines):
        if "call" in ln and "r12" in ln and i > 0 and "#" in lines[i - 1]:
            try:
                call_targets_267.append(int(lines[i - 1].split("#")[1].split(",")[0], 16))
            except ValueError:
                pass
    s6 = (
        find_u32(rom, STEP261) == [0x27426C]
        and find_u32(rom, STEP267) == [0x2742B4]
        and call_targets_267.count(0x17A868) == 2
        and decode_at(rom, STEP261)[0] == "stm1"
        and decode_at(rom, STEP267)[0] == "stm1"
    )
    st["step267_call_targets"] = [hex(x) for x in call_targets_267]
    rep.check("S6 step 261/267 table-only refs; step267 calls 0x17A868 twice", s6)


def qemu_monitor_boot_dump(tmpdir, rom):
    sock = os.path.join(tmpdir, "mon.sock")
    log = os.path.join(tmpdir, "boot.log")
    env = os.environ.copy()
    env.update({"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1"})
    args = [
        QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
        "-monitor", "unix:%s,server,nowait" % sock,
        "-D", log, "-d", "unimp",
        "-global", "fr-cpu.reglog-on-pc=0x%X" % BOOT_CLEAR_PC,
        "-global", "fr-cpu.reglog-max=16",
    ]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, cwd=tmpdir)
    conn = None
    dumps = {
        "global": (CTX_GLOBAL, 4, "global.bin"),
        "c1": (C1, 64, "c1.bin"),
        "c2": (C2, 64, "c2.bin"),
        "c260": (C260, 64, "c260.bin"),
        "c266": (C266, 64, "c266.bin"),
        "cdesc": (DESC, 32, "cdesc.bin"),
    }
    try:
        deadline = time.time() + 8.0
        while time.time() < deadline and not os.path.exists(sock):
            time.sleep(0.05)
        if not os.path.exists(sock):
            raise OSError("monitor socket not created")
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(0.2)
        while True:
            try:
                conn.connect(sock)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.05)
        time.sleep(2.0)

        def read_prompt():
            buf = b""
            end = time.time() + 6.0
            while time.time() < end:
                try:
                    d = conn.recv(4096)
                except socket.timeout:
                    continue
                if not d:
                    break
                buf += d
                if b"(qemu)" in buf.replace(b"\r", b"\n"):
                    return buf
            return buf

        read_prompt()
        for _key, (addr, size, fname) in dumps.items():
            conn.sendall(('pmemsave 0x%X %d "%s"\n' % (addr, size, fname)).encode("ascii"))
            read_prompt()
        fend = time.time() + 4.0
        while time.time() < fend and not all((Path(tmpdir) / v[2]).exists() for v in dumps.values()):
            time.sleep(0.02)
    finally:
        if conn is not None:
            conn.close()
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=6)
    outs = {}
    for key, (_addr, _size, fname) in dumps.items():
        fp = Path(tmpdir) / fname
        outs[key] = fp.read_bytes() if fp.exists() else b""
    log_text = Path(log).read_text(encoding="utf-8", errors="replace") if os.path.exists(log) else ""
    return outs, log_text


def qemu_natural_b(tmpdir, name, runtime, pcs, stw_addr, stw_len):
    log = os.path.join(tmpdir, name + ".log")
    env = os.environ.copy()
    env.update({"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1"})
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += [
        "-global", "fr-cpu.reglog-max=2000000",
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=%d" % stw_len,
        "-global", "fr-cpu.stw-max=400000",
    ]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, cwd=tmpdir)
    try:
        time.sleep(runtime)
    finally:
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=6)
    if not os.path.exists(log):
        return []
    return Path(log).read_text(encoding="utf-8", errors="replace").splitlines()


def parse_stw(lines, addr, size):
    rows = []
    for line in lines:
        m = STW_RE.search(line)
        if not m:
            continue
        a = int(m.group(2), 16)
        if addr <= a < addr + size:
            rows.append({"pc": int(m.group(1), 16), "addr": a, "size": int(m.group(3)),
                         "old": int(m.group(4), 16), "new": int(m.group(5), 16),
                         "steps": int(m.group(6))})
    return rows


def parse_reg_pcs(lines):
    out = set()
    for line in lines:
        m = REG_FULL_RE.search(line)
        if m:
            out.add(int(m.group(1), 16))
    return out


def dynamic_checks(rep, rom):
    if not os.path.exists(QEMU) or not os.path.exists(FWB):
        print("SKIP/ENV-MISSING qemu or firmware not found", flush=True)
        sys.exit(2)
    with tempfile.TemporaryDirectory(prefix="r265_") as td:
        dumps, boot_log = qemu_monitor_boot_dump(td, rom)
        boot_pcs = parse_reg_pcs(boot_log.splitlines())
        exp = {
            "c1": blob_bytes(rom, C1, 64),
            "c2": blob_bytes(rom, C2, 64),
            "c260": blob_bytes(rom, C260, 64),
            "c266": blob_bytes(rom, C266, 64),
            "cdesc": blob_bytes(rom, DESC, 32),
        }
        eq = {k: (dumps.get(k) == v) for k, v in exp.items()}
        d1 = (
            dumps.get("global") == b"\x00\x00\x00\x00"
            and all(eq.values()) and boot_pcs == {BOOT_CLEAR_PC}
        )
        rep.dynamic["boot_dump"] = {
            "global_hex": dumps.get("global", b"").hex(),
            "regions_match_rom": eq,
            "reglog_pcs": sorted(hex(x) for x in boot_pcs),
        }
        rep.check("D1 QEMU boot: C=0; 5 resource regions byte-equal ROM; boot PC hit", d1)

        runs = (
            ("screen_init", (BOOT_CLEAR_PC, INIT261, INIT267)),
            ("screen_step", (BOOT_CLEAR_PC, STEP261, STEP267)),
            ("row3_callbacks", (BOOT_CLEAR_PC, SEL261, SEL267)),
            ("row3_helper", (BOOT_CLEAR_PC, ROW3, SHELL_SITE)),
        )
        recs = {}
        for name, pcs in runs:
            lines = qemu_natural_b(td, name, 12.0, pcs, CTX_GLOBAL, 4)
            rows = parse_stw(lines, CTX_GLOBAL, 4)
            logged = parse_reg_pcs(lines)
            reg_lines = sum(1 for line in lines if REG_FULL_RE.search(line))
            recs[name] = {
                "target_pcs": [hex(x) for x in pcs],
                "reglog_pcs": sorted(hex(x) for x in logged),
                "reglog_line_count": reg_lines,
                "stw_rows": rows,
            }
        rep.dynamic["natural_runs"] = recs

        def group_ok(names, targets):
            ok = True
            for name in names:
                rec = recs[name]
                logged = {int(x, 16) for x in rec["reglog_pcs"]}
                ok = ok and logged == {BOOT_CLEAR_PC} and rec["reglog_line_count"] == 1
                ok = ok and not (logged & set(targets))
            return ok

        rep.check("D2 natural B 12s: screen 261/267 init 0 hits; boot control 1 hit",
                  group_ok(("screen_init",), (INIT261, INIT267)))
        rep.check("D3 natural B 12s: screen 261/267 step 0 hits; boot control 1 hit",
                  group_ok(("screen_step",), (STEP261, STEP267)))
        rep.check("D4 natural B 12s: parent callbacks 0x24891A/0x21C70C 0 hits; boot control 1 hit",
                  group_ok(("row3_callbacks",), (SEL261, SEL267)))
        rep.check("D5 natural B 12s: 0x23C772 and shell 0x1FB2A4 0 hits; boot control 1 hit",
                  group_ok(("row3_helper",), (ROW3, SHELL_SITE)))

        all_rows = [r for rec in recs.values() for r in rec["stw_rows"]]
        steps = sorted({r["steps"] for r in all_rows})
        d6 = (
            len(all_rows) == 4
            and all(len(rec["stw_rows"]) == 1 for rec in recs.values())
            and all(r["pc"] == BOOT_CLEAR_PC and r["addr"] == CTX_GLOBAL and r["size"] == 4
                    and r["old"] == 0 and r["new"] == 0 for r in all_rows)
            and len(steps) == 1 and steps[0] > 0
        )
        rep.dynamic["stw_summary"] = {
            "runs": len(recs), "rows_total": len(all_rows), "unique_steps": steps,
            "all_boot_zero_rows": all(r["pc"] == BOOT_CLEAR_PC and r["old"] == 0 and r["new"] == 0
                                      for r in all_rows),
        }
        rep.check("D6 natural B 12s x4: [0x9F5A3118] only boot write 0->0 (PC 0x40384, steps equal)", d6)


def main():
    rom = Path(FWB).read_bytes() if os.path.exists(FWB) else b""
    if not rom:
        print("SKIP/ENV-MISSING firmware not found", flush=True)
        return 2
    rep = Rep()
    pure_checks(rep, rom)
    static_checks(rep, rom)
    dynamic_checks(rep, rom)
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 265,
        "known_issues": "§一.1 P1 (R264 next-step ①)",
        "p1_status": "OPEN",
        "scope": "pure read-only evidence; no C/H change; no RAM/IRQ/frame injection",
        "static": rep.static,
        "pure": rep.pure,
        "dynamic": rep.dynamic,
        "checks": rep.checks,
        "summary": {
            "pass": sum(1 for c in rep.checks if c["ok"]),
            "fail": sum(1 for c in rep.checks if not c["ok"]),
            "ok": rep.ok(),
        },
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d" % (out["summary"]["pass"], out["summary"]["fail"]), flush=True)
    return 0 if rep.ok() else 1


if __name__ == "__main__":
    sys.exit(main())
