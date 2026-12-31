#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r267_root_state_offsets_and_ancestor_method_baseline.py — Round 267 (P1 §1).

承接并独立复核 R266 的根菜单链结论，修正草稿对 0x21E81E 根状态安装站点的偏移寻址误读：
1) 0x21E81E 装载根状态块基址 0x9F595AAC 到 r5，随后通过 r13 位移前缀写三个字段：
   0x21E830 ldi8 #16,r13 + 0x21E832 st -> [0x9F595AAC+0x10]=[0x9F595ABC]=R192；
   0x21E836 ldi8 #20,r13 + 0x21E838 sth -> [0x9F595AC0]=0；
   0x21E842 ldi8 #22,r13 + 0x21E854 stb -> [0x9F595AC2]=种类字节（R266 O2 实测 6/7）。
   即根状态块基址、根指针槽、u16 零槽、u8 种类槽是四个不同地址。enter
   helper 0x217436 入口同样把基址 0x9F595AAC 装入 r2，并在 0x217460/0x217462
   以 r13=4 前缀读取该块 +4 字节。
2) 0x246618 不是单一 row0 门：按 rowptr=u32[C+0x1C]+(S<<4) 依次比较
   0x9F5BD860(+0 row0)、+0x10(row1)、+0x20(row2)。row2 分支 0x246752 调
   0x23C772 写 C=P260；row1 分支写 0x9F5BCDF0 或 0x9F5BDAD0；row0 分支为
   0x23C772+0x19B822 路径。根/214/257/260/266 方法初始化与 step 的自然触发
   仍为 0（8 组 10 s B-only，boot 正对照 0x40384 恰 1 行）。
3) 两条完整选择链、动作表回调、screen 方法表项、引用计数与 8 组自然基线
   继续成立；P1 §1 仍 OPEN。

边界：纯只读审计，不改 C/H、不新增环境变量、不写客户机 RAM、不注入
IRQ/flag/帧；不发起任何屏幕切换。退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r267_root_state_offsets_and_ancestor_method_baseline"
JSON_OUT = ART / "r267_root_state_offsets_and_ancestor_method_baseline.json"

B_BASE = 0x40000
BLOB_ROM = 0x26F534
BLOB_RAM = 0x9F5AF7D8
BLOB_LEN = 0x11C48
SCREEN_TAB_ROM = 0x273628
ACTION_TAB_ROM = 0x26F9B0
CTX_GLOBAL = 0x9F5A3118
ROOT_STATE_BASE = 0x9F595AAC
ROOT_PTR = 0x9F595ABC       # [base+0x10]
ROOT_FLAG = 0x9F595AC0      # [base+0x14], u16
ROOT_KIND = 0x9F595AC2      # [base+0x16], u8
BOOT_CLEAR_PC = 0x40384
CTX_SIZE = 0x20
RUNTIME_S = 10.0

R192 = 0x9F5BCFA0      # root screen 192 context (parent=0, 21 rows)
C214 = 0x9F5BD840      # screen 214
C257 = 0x9F5BD9C0      # screen 257
C260 = 0x9F5BDA10      # screen 260
C2 = 0x9F5BDA50        # screen 261
C266 = 0x9F5BCF60      # screen 266
C1 = 0x9F5BCF20        # screen 267

INIT192 = 0x21710E
STEP192 = 0x20736C
INIT214 = 0x24614C
STEP214 = 0x246370
INIT257 = 0x247D3E
STEP257 = 0x247AEA
INIT260 = 0x2484FA
STEP260 = 0x24854A
INIT266 = 0x21C1D8
STEP266 = 0x21C224
INIT261 = 0x24895E
STEP261 = 0x248980
INIT267 = 0x21C752
STEP267 = 0x21C774

CB_ROOT_ENTER = 0x217426   # actions 812/813 on root screen 192 rows 13/20
CB_MID_GATE = 0x246618     # action 873 on screen 214 row2
CB_257_LOAD = 0x247DC6     # action 957 on screen 257 row2
ENTER_HELPER = 0x217436    # target of rel12 call at 0x217430
ROW3 = 0x23C772
AUX_STATE_FN = 0x19B822
INSTALL_SITE = 0x21E81E
INSTALL_STORE = 0x21E832
ROOT_INIT_CALL = 0x178838
GATE_214_ROWTBL = 0x9F5BD860
GATE_214_ROW1 = 0x9F5BD870
GATE_214_ROW2 = 0x9F5BD880

SCREEN_ENTRIES = {
    192: (0xC0000000, INIT192, STEP192),
    214: (0xC0000000, INIT214, STEP214),
    257: (0xC0000000, INIT257, STEP257),
    260: (0xC0000000, INIT260, STEP260),
    261: (0xC0000000, INIT261, STEP261),
    266: (0xC0000000, INIT266, STEP266),
    267: (0xC0000000, INIT267, STEP267),
}

# (parent_ctx, row_index, rowp, parent_screen, child_ctx, child_screen, action_idx, action_cb)
CHAIN_EDGES = [
    (R192, 13, 0x9F5BD090, 192, C214, 214, 812, CB_ROOT_ENTER),
    (R192, 20, 0x9F5BD100, 192, C266, 266, 813, CB_ROOT_ENTER),
    (C214, 2, 0x9F5BD880, 214, C257, 257, 873, CB_MID_GATE),
    (C257, 2, 0x9F5BDA00, 257, C260, 260, 957, CB_257_LOAD),
    (C260, 1, 0x9F5BDA40, 260, C2, 261, 959, 0x24891A),
    (C266, 1, 0x9F5BCF90, 266, C1, 267, 973, 0x21C70C),
]

ACTION_ENTRIES = {
    812: (0x1FFFF, 0x10000, CB_ROOT_ENTER),
    813: (0x1FFFF, 0x10000, CB_ROOT_ENTER),
    873: (0x1FFFF, 0x10000, CB_MID_GATE),
    957: (0x16076, 0x10000, CB_257_LOAD),
    959: (0x16076, 0x10000, 0x24891A),
    973: (0x16076, 0x10000, 0x21C70C),
}

ROOT_CODE_REFS = (
    0x207A5A, 0x207B40, 0x207B50, 0x208D7C, 0x216D00, 0x21E824, 0x24312C,
)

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


def sext(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def sext16(v):
    return sext(v, 16)


def fr_sub32(a, b):
    return (a - b) & 0xFFFFFFFF


def call_target(pc, rel12):
    return (pc + 2 + sext(rel12, 11) * 2) & 0xFFFFFFFF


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


def rowptr_compare_hits(ctx, target, cursor_lo=None, cursor_hi=None):
    return cursor_row_pointer(ctx, cursor_lo, cursor_hi) == target


def screen_method_entry(table_bytes, idx):
    if not isinstance(idx, int) or idx < 0:
        return None
    off = idx * 12
    if off + 12 > len(table_bytes):
        return None
    return struct.unpack(">III", table_bytes[off:off + 12])


def action_entry(rom, idx):
    if not isinstance(idx, int) or idx < 0:
        return None
    if idx * 12 + 12 > SCREEN_TAB_ROM - ACTION_TAB_ROM:
        return None
    b = rom_bytes(rom, ACTION_TAB_ROM + idx * 12, 12)
    if len(b) < 12:
        return None
    return struct.unpack(">III", b)


def row_bytes(rom, rowp):
    return blob_bytes(rom, rowp, 16)


def select_parent_edges(rom, parent_ctx, child_ctx):
    out = []
    for i in range(parent_ctx["u8"]):
        rp = parent_ctx["rowtbl"] + i * 16
        rb = row_bytes(rom, rp)
        if len(rb) < 16:
            continue
        w = struct.unpack(">IIII", rb)
        if w[3] == child_ctx:
            out.append({"row": i, "rowp": rp, "word2": w[2],
                        "action": w[2] & 0xFFFF, "word3": w[3]})
    return out


def scan_contexts(rom):
    start = BLOB_RAM
    end = BLOB_RAM + BLOB_LEN - CTX_SIZE
    out = {}
    a = start
    while a <= end:
        if a % 4 == 0:
            c = parse_context_header(blob_bytes(rom, a, CTX_SIZE))
            if (c is not None and c["f2"] == 0xFFFF and c["u8"] == c["ua"]
                    and 1 <= c["u8"] <= 64 and 1 <= c["screen"] < 0x800
                    and BLOB_RAM <= c["rowtbl"] < BLOB_RAM + BLOB_LEN):
                out[a] = c
        a += 4
    return out


def scan_edges_to(rom, contexts, target_ctx):
    out = []
    for addr, c in sorted(contexts.items()):
        for i in range(c["u8"]):
            rp = c["rowtbl"] + i * 16
            rb = row_bytes(rom, rp)
            if len(rb) < 16:
                continue
            w = struct.unpack(">IIII", rb)
            if w[3] == target_ctx:
                out.append({"parent_ctx": addr, "parent_screen": c["screen"],
                            "row": i, "rowp": rp, "word2": w[2], "action": w[2] & 0xFFFF})
    return out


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


def pure_checks(rep, rom):
    h = {}
    for name, addr in (("R192", R192), ("C214", C214), ("C257", C257), ("C260", C260),
                       ("C266", C266), ("C2", C2), ("C1", C1)):
        h[name] = parse_context_header(blob_bytes(rom, addr, CTX_SIZE))
    p1 = (
        all(v is not None for v in h.values())
        and h["R192"]["screen"] == 192 and h["R192"]["parent"] == 0 and h["R192"]["u8"] == 21
        and h["C214"]["screen"] == 214 and h["C214"]["parent"] == R192
        and h["C257"]["screen"] == 257 and h["C257"]["parent"] == C214
        and h["C260"]["screen"] == 260 and h["C260"]["parent"] == C257
        and h["C2"]["screen"] == 261 and h["C2"]["parent"] == C260
        and h["C266"]["screen"] == 266 and h["C266"]["parent"] == R192
        and h["C1"]["screen"] == 267 and h["C1"]["parent"] == C266
        and parse_context_header(b"\x00" * 16) is None
        and parse_context_header(None) is None
    )
    rep.pure["parse_context_header"] = {
        "screens": {k: v["screen"] for k, v in h.items() if v},
        "parents": {k: hex(v["parent"]) for k, v in h.items() if v},
    }
    rep.check("P1 ancestor context headers 192/214/257/260/266/261/267 + truncated None", p1)

    p2 = (
        call_target(0x217430, 2) == 0x217436
        and call_target(0x217430, 1) == 0x217434
        and call_target(0x217430, 0x7FF) == 0x217430
        and call_target(0x217430, 0) == 0x217432
    )
    rep.pure["call_target"] = {
        "rel12=2": hex(call_target(0x217430, 2)),
        "rel12=1": hex(call_target(0x217430, 1)),
        "rel12=-1": hex(call_target(0x217430, 0x7FF)),
    }
    rep.check("P2 rel12 call target 0x217430+2 -> 0x217436; sign/offset non-constant", p2)

    c214 = h["C214"]
    rp0 = cursor_row_pointer(c214, cursor_lo=0) if c214 else None
    rp1 = cursor_row_pointer(c214, cursor_lo=1) if c214 else None
    rp2 = cursor_row_pointer(c214, cursor_lo=2) if c214 else None
    p3 = (
        c214 is not None
        and rp0 == GATE_214_ROWTBL and rp1 == GATE_214_ROW1 and rp2 == GATE_214_ROW2
        and rowptr_compare_hits(c214, GATE_214_ROWTBL, cursor_lo=0) is True
        and rowptr_compare_hits(c214, GATE_214_ROW1, cursor_lo=0) is False
        and rowptr_compare_hits(c214, GATE_214_ROW1, cursor_lo=1) is True
        and rowptr_compare_hits(c214, GATE_214_ROW2, cursor_lo=1) is False
        and rowptr_compare_hits(c214, GATE_214_ROW2, cursor_lo=2) is True
        and rowptr_compare_hits(c214, GATE_214_ROWTBL, cursor_lo=1, cursor_hi=0xFFFF) is True
        and rowptr_compare_hits(c214, GATE_214_ROW2, cursor_lo=1, cursor_hi=0xFFFF) is False
    )
    rep.pure["gate_246618_three_rows"] = {
        "row0_rowptr": hex(rp0) if rp0 is not None else None,
        "row1_rowptr": hex(rp1) if rp1 is not None else None,
        "row2_rowptr": hex(rp2) if rp2 is not None else None,
        "targets": [hex(GATE_214_ROWTBL), hex(GATE_214_ROW1), hex(GATE_214_ROW2)],
    }
    rep.check("P3 0x246618 three rowptr compares (base,+0x10,+0x20): row0/1/2 hit, mismatches fail", p3)

    tab = rom_bytes(rom, SCREEN_TAB_ROM, 0x1000)
    ok4 = True
    entries = {}
    for idx, exp in SCREEN_ENTRIES.items():
        e = screen_method_entry(tab, idx)
        entries[str(idx)] = [hex(x) for x in e] if e else None
        ok4 = ok4 and e == exp
    ok4 = ok4 and screen_method_entry(tab, -1) is None and screen_method_entry(tab, 0x7FFF) is None
    rep.pure["screen_method_entry"] = entries
    rep.check("P4 screen method table 192/214/257/260/261/266/267 + invalid None", ok4)

    p5 = True
    edges = {}
    for parent, row, rowp, pscreen, child, cscreen, act, cb in CHAIN_EDGES:
        pc = h["R192" if parent == R192 else {C214: "C214", C257: "C257", C260: "C260", C266: "C266"}[parent]]
        got = select_parent_edges(rom, pc, child)
        edges[f"{pscreen}->{cscreen}"] = got
        p5 = p5 and len(got) == 1 and got[0]["row"] == row and got[0]["rowp"] == rowp \
            and got[0]["action"] == act
    zero_parent = {"u8": 2, "rowtbl": 0x9F5BDA30}
    p5 = p5 and select_parent_edges(rom, zero_parent, 0xDEADBEEF) == []
    rep.pure["parent_edges"] = edges
    rep.check("P5 row-word3 parent->child edge lookup exact for 6 chain edges; non-edge empty", p5)


def static_checks(rep, rom):
    st = rep.static
    contexts = scan_contexts(rom)
    h = {
        "R192": parse_context_header(blob_bytes(rom, R192, CTX_SIZE)),
        "C214": parse_context_header(blob_bytes(rom, C214, CTX_SIZE)),
        "C257": parse_context_header(blob_bytes(rom, C257, CTX_SIZE)),
        "C260": parse_context_header(blob_bytes(rom, C260, CTX_SIZE)),
        "C266": parse_context_header(blob_bytes(rom, C266, CTX_SIZE)),
        "C2": parse_context_header(blob_bytes(rom, C2, CTX_SIZE)),
        "C1": parse_context_header(blob_bytes(rom, C1, CTX_SIZE)),
    }
    st["context_scanner_count"] = len(contexts)

    # S1: chain edges, parent pointers, unique scan edges into C260/C266
    s1 = True
    edge_rows = {}
    for parent, row, rowp, pscreen, child, cscreen, act, cb in CHAIN_EDGES:
        key = "R192" if parent == R192 else {C214: "C214", C257: "C257", C260: "C260", C266: "C266"}[parent]
        got = select_parent_edges(rom, h[key], child)
        edge_rows[f"{pscreen}->{cscreen}"] = got
        s1 = s1 and len(got) == 1 and got[0]["row"] == row and got[0]["rowp"] == rowp \
            and got[0]["action"] == act and got[0]["word2"] & 0xFFFF == act
        # parent pointer of child equals parent context
        child_key = {C214: "C214", C257: "C257", C260: "C260", C2: "C2",
                     C266: "C266", C1: "C1"}[child]
        s1 = s1 and h[child_key]["parent"] == parent
    c260_edges = scan_edges_to(rom, contexts, C260)
    c266_edges = scan_edges_to(rom, contexts, C266)
    s1 = s1 and len(c260_edges) == 1 and c260_edges[0]["parent_ctx"] == C257 \
        and c260_edges[0]["parent_screen"] == 257 and c260_edges[0]["row"] == 2 \
        and c260_edges[0]["rowp"] == 0x9F5BDA00 and c260_edges[0]["action"] == 957
    s1 = s1 and len(c266_edges) == 1 and c266_edges[0]["parent_ctx"] == R192 \
        and c266_edges[0]["parent_screen"] == 192 and c266_edges[0]["row"] == 20 \
        and c266_edges[0]["rowp"] == 0x9F5BD100 and c266_edges[0]["action"] == 813
    st["chain_edges"] = edge_rows
    st["edges_to_C260"] = c260_edges
    st["edges_to_C266"] = c266_edges
    rep.check("S1 full 6-edge chain via parent+word3; C260/C266 each have exactly 1 scanner edge", s1)

    # S2: action table entries
    s2 = True
    arows = {}
    for idx, exp in ACTION_ENTRIES.items():
        ae = action_entry(rom, idx)
        arows[str(idx)] = [hex(x) for x in ae] if ae else None
        s2 = s2 and ae == exp
    s2 = s2 and action_entry(rom, -1) is None and action_entry(rom, 0x7FFF) is None
    st["action_entries"] = arows
    rep.check("S2 action table 812/813/873/957/959/973 callbacks exact", s2)

    # S3: screen method entries
    tab = rom_bytes(rom, SCREEN_TAB_ROM, 0x1000)
    s3 = True
    mrows = {}
    for idx, exp in SCREEN_ENTRIES.items():
        e = screen_method_entry(tab, idx)
        mrows[str(idx)] = [hex(x) for x in e] if e else None
        s3 = s3 and e == exp
    st["screen_methods"] = mrows
    rep.check("S3 screen method table entries for 192/214/257/260/261/266/267 exact", s3)

    # S4: callback wrappers and gate helper
    ch1 = decode_chain(rom, CB_ROOT_ENTER, 6)
    m1 = [x[1][0] for x in ch1]
    ldi_root_wrap = [x for x in ch1 if x[1][0] == "ldi:32" and x[1][2].get("i32") == ROW3]
    call_rel = [x for x in ch1 if x[1][0] == "call" and "rel12" in x[1][2]]

    ch2 = decode_chain(rom, CB_257_LOAD, 5)
    m2 = [x[1][0] for x in ch2]
    ldi_257 = [x for x in ch2 if x[1][0] == "ldi:32" and x[1][2].get("i32") == ROW3]

    ch3 = decode_chain(rom, CB_MID_GATE, 130)
    gate_ldi = [x for x in ch3 if x[1][0] == "ldi:32" and x[1][2].get("i32") == GATE_214_ROWTBL]
    gate_cmp = [x for x in ch3 if x[1][0] == "cmp"]
    gate_bne = [x for x in ch3 if x[1][0] == "bne" and x[1][2].get("rel9") == 75]
    aux_calls = [x for x in ch3 if x[1][0] == "ldi:32" and x[1][2].get("i32") == AUX_STATE_FN]
    row3_calls = [x for x in ch3 if x[1][0] == "ldi:32" and x[1][2].get("i32") == ROW3]
    gate_ldi_map = {x[0]: x[1][2].get("i32") for x in ch3 if x[1][0] == "ldi:32"}
    gate_cmp_pcs = [x[0] for x in gate_cmp]

    ch4 = decode_chain(rom, ENTER_HELPER, 8)
    helper_ldi = [x[1][2].get("i32") for x in ch4 if x[1][0] == "ldi:32"]

    s4 = (
        m1 == ["st", "ldi:32", "call", "call", "ld", "ret"]
        and len(ldi_root_wrap) == 1 and call_rel and len(call_rel) == 1
        and call_target(call_rel[0][0], call_rel[0][1][2].get("rel12")) == ENTER_HELPER
        and m2 == ["st", "ldi:32", "call", "ld", "ret"] and len(ldi_257) == 1
        and len(gate_ldi) == 1 and gate_ldi[0][0] == 0x246644
        and 0x246650 in gate_cmp_pcs and 0x24670a in gate_cmp_pcs and 0x24674e in gate_cmp_pcs
        and len(gate_bne) == 1 and gate_bne[0][0] == 0x246652
        and len(aux_calls) >= 2 and [x[0] for x in aux_calls[:2]] == [0x24665C, 0x246668]
        and [x[0] for x in row3_calls[:2]] == [0x246654, 0x246752]
        and gate_ldi_map.get(0x24662c) == 0x9F5BDC70
        and gate_ldi_map.get(0x246638) == 0x9F5BDC90
        and gate_ldi_map.get(0x24671a) == 0x9F5BCDF0
        and gate_ldi_map.get(0x246724) == 0x9F5BDAD0
        and helper_ldi[:4] == [C266, ROOT_STATE_BASE, 0x9F5BD740, CTX_GLOBAL]
    )
    st["callbacks"] = {
        "root_wrapper": {"pc": hex(CB_ROOT_ENTER), "mnemonics": m1,
                         "row3_ldi": [hex(x[0]) for x in ldi_root_wrap],
                         "rel12_call": [hex(x[0]) for x in call_rel],
                         "rel12_target": hex(ENTER_HELPER)},
        "screen257_wrapper": {"pc": hex(CB_257_LOAD), "mnemonics": m2,
                              "row3_ldi": [hex(x[0]) for x in ldi_257]},
        "screen214_gate": {"pc": hex(CB_MID_GATE),
                           "gate_ldi": [hex(x[0]) for x in gate_ldi],
                           "compare_pcs": [hex(x) for x in gate_cmp_pcs],
                           "gate_bne": [hex(x[0]) for x in gate_bne],
                           "aux_state_fn_ldi": [hex(x[0]) for x in aux_calls[:3]],
                           "row3_ldi": [hex(x[0]) for x in row3_calls],
                           "compare_targets": [hex(GATE_214_ROWTBL), hex(GATE_214_ROW1),
                                                hex(GATE_214_ROW2)]},
        "enter_helper_head_ldi": [hex(x) for x in helper_ldi],
    }
    rep.check("S4 callbacks: 0x217426->0x23C772+0x217436; 0x247DC6->0x23C772; 0x246618 three-row compare; helper head", s4)

    # S5: references to C260/C266 and root R192
    refs_c266 = find_u32(rom, C266)
    refs_c260 = find_u32(rom, C260)
    refs_r192 = find_u32(rom, R192)
    code_c266 = []
    data_c266 = []
    for a in refs_c266:
        ins = decode_at(rom, a - 2)
        if ins and ins[0] == "ldi:32" and ins[2].get("i32") == C266:
            code_c266.append(a - 2)
        else:
            data_c266.append(a)
    code_c260 = []
    data_c260 = []
    for a in refs_c260:
        ins = decode_at(rom, a - 2)
        if ins and ins[0] == "ldi:32" and ins[2].get("i32") == C260:
            code_c260.append(a - 2)
        else:
            data_c260.append(a)
    code_r192 = []
    data_r192 = []
    for a in refs_r192:
        ins = decode_at(rom, a - 2)
        if ins and ins[0] == "ldi:32" and ins[2].get("i32") == R192:
            code_r192.append(a - 2)
        else:
            data_r192.append(a)
    s5 = (
        len(refs_c266) == 3 and code_c266 == [ENTER_HELPER] and len(data_c266) == 2
        and len(refs_c260) == 2 and code_c260 == [] and len(data_c260) == 2
        and len(refs_r192) == 29 and tuple(code_r192) == ROOT_CODE_REFS and len(data_r192) == 22
    )
    st["refs"] = {
        "C266": {"total": len(refs_c266), "code": [hex(x) for x in code_c266],
                 "data": [hex(x) for x in data_c266]},
        "C260": {"total": len(refs_c260), "code": [hex(x) for x in code_c260],
                 "data": [hex(x) for x in data_c260]},
        "R192": {"total": len(refs_r192), "code": [hex(x) for x in code_r192],
                 "data_count": len(data_r192)},
    }
    rep.check("S5 refs: C266 3 (only code 0x217436); C260 2 (no code); R192 29 (7 code exact, 22 data)", s5)

    # S6: install site r13-prefixed displacement writes ROOT_PTR/FLAG/KIND; caller 0x178838
    ch5 = decode_chain(rom, INSTALL_SITE, 34)
    inst_ldi = [(x[0], x[1][2].get("i32")) for x in ch5 if x[1][0] == "ldi:32"]
    by_pc = {x[0]: x[1] for x in ch5}
    def i8_at(pc):
        v = by_pc.get(pc)
        return v[2].get("i8") if v and v[0] == "ldi:8" else None
    caller_ldi = decode_at(rom, 0x178832)
    caller_call = decode_at(rom, ROOT_INIT_CALL)
    s6 = (
        inst_ldi[:3] == [(INSTALL_SITE, ROOT_STATE_BASE), (0x21E824, R192), (0x21E82A, 0x9F5BCFC0)]
        and i8_at(0x21E830) == 16 and by_pc.get(INSTALL_STORE, (None,))[0] == "st"
        and ROOT_STATE_BASE + 16 == ROOT_PTR
        and i8_at(0x21E836) == 20 and by_pc.get(0x21E838, (None,))[0] == "sth"
        and ROOT_STATE_BASE + 20 == ROOT_FLAG
        and i8_at(0x21E842) == 22 and by_pc.get(0x21E854, (None,))[0] == "stb"
        and ROOT_STATE_BASE + 22 == ROOT_KIND
        and ROOT_STATE_BASE != CTX_GLOBAL and ROOT_PTR != CTX_GLOBAL
        and all(v != CTX_GLOBAL for _pc, v in inst_ldi[:3])
        and caller_ldi and caller_ldi[0] == "ldi:32" and caller_ldi[2].get("i32") == INSTALL_SITE
        and caller_call and caller_call[0] == "call:d"
    )
    st["install_site"] = {
        "head_ldi": [[hex(pc), hex(v)] for pc, v in inst_ldi[:3]],
        "r13_offsets": {"st16": i8_at(0x21E830), "sth20": i8_at(0x21E836),
                         "stb22": i8_at(0x21E842)},
        "store_pcs": {"st": hex(INSTALL_STORE), "sth": "0x21e838", "stb": "0x21e854"},
        "addresses": {"base": hex(ROOT_STATE_BASE), "ptr": hex(ROOT_PTR),
                       "flag": hex(ROOT_FLAG), "kind": hex(ROOT_KIND)},
        "caller": {"ldi_pc": "0x178832", "call_pc": hex(ROOT_INIT_CALL)},
    }
    rep.check("S6 install site r13 offsets: [AAC+16]=[ABC] root, [AC0] zero, [AC2] kind; caller 0x178838", s6)


def qemu_monitor_boot_dump(tmpdir):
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
        "global": (CTX_GLOBAL, 8, "global.bin"),
        "rootstate": (ROOT_STATE_BASE, 0x20, "rootstate.bin"),
        "rootptr": (ROOT_PTR, 8, "rootptr.bin"),
        "rootctx": (R192, 0x40, "rootctx.bin"),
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
    with tempfile.TemporaryDirectory(prefix="r267_") as td:
        dumps, boot_log = qemu_monitor_boot_dump(td)
        boot_pcs = parse_reg_pcs(boot_log.splitlines())
        rootptr = dumps.get("rootptr", b"")
        rootstate = dumps.get("rootstate", b"")
        rootptr_first = struct.unpack(">I", rootptr[:4])[0] if len(rootptr) >= 4 else None
        rootstate_first = struct.unpack(">I", rootstate[:4])[0] if len(rootstate) >= 4 else None
        exp_root = blob_bytes(rom, R192, 0x40)
        d1 = (
            dumps.get("global") == b"\x00" * 8
            and rootstate_first is not None and rootstate_first == 0x04000000
            and rootptr_first is not None and rootptr_first == 0
            and rootptr_first != R192
            and len(rootstate) >= 0x18 and len(rootptr) >= 8
            and rootstate[0x10:0x18] == rootptr[:8]
            and rootstate[0x10:0x12] == b"\x00\x00"
            and dumps.get("rootctx") == exp_root
            and boot_pcs == {BOOT_CLEAR_PC}
        )
        rep.dynamic["boot_dump"] = {
            "global_hex": dumps.get("global", b"").hex(),
            "rootstate_first": hex(rootstate_first) if rootstate_first is not None else None,
            "rootptr_first": hex(rootptr_first) if rootptr_first is not None else None,
            "rootptr_equals_R192": rootptr_first == R192,
            "rootstate_ptr_slice_matches": len(rootstate) >= 0x18 and rootstate[0x10:0x18] == rootptr[:8],
            "rootctx_matches_rom": dumps.get("rootctx") == exp_root,
            "reglog_pcs": sorted(hex(x) for x in boot_pcs),
        }
        rep.check("D1 boot dump: C=0; [0x9F595AAC]=0x04000000; [0x9F595ABC]=0 != R192; R192=ROM; boot control", d1)

        runs = (
            ("root_methods", (BOOT_CLEAR_PC, INIT192, STEP192)),
            ("screen214_methods", (BOOT_CLEAR_PC, INIT214, STEP214)),
            ("screen257_methods", (BOOT_CLEAR_PC, INIT257, STEP257)),
            ("screen260_methods", (BOOT_CLEAR_PC, INIT260, STEP260)),
            ("screen266_methods", (BOOT_CLEAR_PC, INIT266, STEP266)),
            ("callbacks_root_mid", (BOOT_CLEAR_PC, CB_ROOT_ENTER, CB_MID_GATE)),
            ("callback257_enter_helper", (BOOT_CLEAR_PC, CB_257_LOAD, ENTER_HELPER)),
            ("install_callsite", (BOOT_CLEAR_PC, ROOT_INIT_CALL, INSTALL_STORE)),
        )
        recs = {}
        for name, pcs in runs:
            lines = qemu_natural_b(td, name, RUNTIME_S, pcs, CTX_GLOBAL, 4)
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

        def group_ok(names):
            ok = True
            for name in names:
                rec = recs[name]
                logged = {int(x, 16) for x in rec["reglog_pcs"]}
                ok = ok and logged == {BOOT_CLEAR_PC} and rec["reglog_line_count"] == 1
            return ok

        rep.check("D2 natural B 10s: root screen192 init/step 0 hits; boot control 1 hit",
                  group_ok(("root_methods",)))
        rep.check("D3 natural B 10s: screen214 init/step 0 hits; boot control 1 hit",
                  group_ok(("screen214_methods",)))
        rep.check("D4 natural B 10s: screen257 init/step 0 hits; boot control 1 hit",
                  group_ok(("screen257_methods",)))
        rep.check("D5 natural B 10s: screen260 init/step 0 hits; boot control 1 hit",
                  group_ok(("screen260_methods",)))
        rep.check("D6 natural B 10s: screen266 init/step 0 hits; boot control 1 hit",
                  group_ok(("screen266_methods",)))
        rep.check("D7 natural B 10s: callbacks 0x217426/0x246618 0 hits; boot control 1 hit",
                  group_ok(("callbacks_root_mid",)))
        rep.check("D8 natural B 10s: callback 0x247DC6 + enter helper 0x217436 0 hits; boot control 1 hit",
                  group_ok(("callback257_enter_helper",)))
        rep.check("D9 natural B 10s: root init call 0x178838 / store 0x21E832 0 hits; boot control 1 hit",
                  group_ok(("install_callsite",)))

        all_rows = [r for rec in recs.values() for r in rec["stw_rows"]]
        steps = sorted({r["steps"] for r in all_rows})
        d10 = (
            len(all_rows) == len(runs)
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
        rep.check("D10 natural B 10s x8: [0x9F5A3118] only boot write 0->0 (PC 0x40384, steps equal)", d10)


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
        "round": 267,
        "known_issues": "§一.1 P1 (root state block offset semantics + ancestor method natural baseline cross-check)",
        "p1_status": "OPEN",
        "scope": "pure read-only evidence; no C/H change; no RAM/IRQ/frame injection",
        "static": rep.static,
        "pure": rep.pure,
        "dynamic": rep.dynamic,
        "checks": rep.checks,
        "summary": {
            "pass": sum(1 for c in rep.checks if c["ok"]),
            "fail": sum(1 for c in rep.checks if not c["ok"]),
            "total": len(rep.checks),
        },
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d total=%d" % (out["summary"]["pass"], out["summary"]["fail"],
                                                out["summary"]["total"]), flush=True)
    return 0 if rep.ok() else 1


if __name__ == "__main__":
    sys.exit(main())
