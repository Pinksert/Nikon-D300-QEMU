#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r264_mode_byte_writers_and_natural_entry_paths.py — Round 264 (P1 §1).

子缺口（承接 R263 报告结尾“下一步①”，不重复 R262/R263）：
审计 B 侧全局 mode 字 `[0x9F59F8B8]` 的全部静态写者、条件门与自然入口路径。
本轮实证结论：
1) B ROM 中该地址 4B 立即数共 9 处：6 处直接写者（store PC 0x17A61A/0x17A6C2/
   0x17B852/0x17B8AC/0x17B964/0x17BA4C，写入常量依次 0/0/1/2/3/4）、
   1 处取地址返回（0x17A868）与 2 处读取（0x17A924/0x17AC86）。
2) 四个非零模式写入只在 firmware-update 选择链内：
   - mode 1/2/3 setter `0x17B52E/0x17B59E/0x17B60C` 由 `0x17A60E` 依据
     wildcard `B300????.BIN`/`A300????.BIN`/`S???????.BIN` 找到后调用，
     各自门为 `[0x9F59F90A+0x14] == 0x700000` / `== 0x80002` / `<= 0x40000`；
   - mode 4 setter `0x17B67A` 由 `0x17A6B6` 在 `_WT4????.BIN` 匹配且
     `0x17A78C` 就绪后调用，另受 `[0x9F5A106B]==2`、`[0x9F5A10EE]==0`、
     `[0x9F59F90A+0x14] <= 0x1000000` 约束。
3) 两个顶层入口函数 `0x17A60E`/`0x17A6B6` 的 4B 直接引用各仅 1 处，
   分别来自屏幕方法表 init：screen 266 `0x21C1D8`（表中 0x2742A4）与
   screen 260 `0x2484FA`（表中 0x27425C）；无其它表格入口。
4) 真实 QEMU B-only 自然启动 12 s × 4（每轮 3 个 reglog PC 覆盖 boot 正对照
   + 2 个目标，`stw` 4B watch mode 字）：每轮唯一写是 boot 清零循环
   PC `0x40384` 的 old=0/new=0，4 轮 steps 相同；screen 260/266 init 与
   6 个直接 writer PC 全部 0 命中；HMP `pmemsave` 读出 mode 字为 0。

取证纪律：
- 不改 C/H 模型、不新增环境变量、不写客户机 RAM、不注入 IRQ/flag/假帧。
- 静态只读 `data/B3000111.bin`；真实 QEMU 动态仅 B-only 自然启动。
- 本轮为纯只读取证：未自然打通 P1，未写 RAM/IRQ/帧/合成中断。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r264_mode_byte_writers_and_natural_entry_paths"
JSON_OUT = ART / "r264_mode_byte_writers_and_natural_entry_paths.json"

B_BASE = 0x40000
MODE_ADDR = 0x9F59F8B8
NATURAL_C = 0x9F5A3118
MODE_SIZE = 4
BOOT_CLEAR_PC = 0x40384
BOOT_CLEAR_BASE = 0x9F58C470
BOOT_CLEAR_SPAN = 0x23368
BOOT_CLEAR_LAST = BOOT_CLEAR_SPAN - 4

# 6 direct store PCs of [0x9F59F8B8], in static address order.
DIRECT_WRITERS = {
    0x17A61A: 0,
    0x17A6C2: 0,
    0x17B852: 1,
    0x17B8AC: 2,
    0x17B964: 3,
    0x17BA4C: 4,
}
LDI32_PCS = (
    0x17A614, 0x17A6BC, 0x17A868,
    0x17A91E, 0x17AC80,
    0x17B84C, 0x17B8A6, 0x17B95E, 0x17BA2A,
)
GETTER_PC = 0x17A868
READER_LOAD_PCS = (0x17A924, 0x17AC86)

FUNC_ZERO1 = 0x17A60E
FUNC_ZERO2 = 0x17A6B6
FUNC_MODE1 = 0x17B71A
FUNC_MODE2 = 0x17B85E
FUNC_MODE3 = 0x17B8B8
FUNC_MODE4 = 0x17B970
FUNC_SET1 = 0x17B52E
FUNC_SET2 = 0x17B59E
FUNC_SET3 = 0x17B60C
FUNC_SET4 = 0x17B67A

SCREEN_INIT_260 = 0x2484FA
SCREEN_INIT_266 = 0x21C1D8
SCR_ROM = 0x273628
SCREEN_ENTRY_260 = SCR_ROM + 260 * 12
SCREEN_ENTRY_266 = SCR_ROM + 266 * 12

WILDCARDS = (
    (1, 0x1CAD74, b"B300????.BIN\x00", 0x17A634),
    (2, 0x1CAD64, b"A300????.BIN\x00", 0x17A65C),
    (3, 0x1CAD54, b"S???????.BIN\x00", 0x17A67E),
    (4, 0x1CAD44, b"_WT4????.BIN\x00", 0x17A6DC),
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

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(("PASS " if ok else "FAIL ") + name + ((" :: " + str(detail)) if detail else ""), flush=True)
        return bool(ok)

    def ok(self):
        return all(c["ok"] for c in self.checks)


def direct_writer_value(pc):
    """Pure model: direct store PC -> immediate mode value (None if not a writer)."""
    return DIRECT_WRITERS.get(pc)


def wildcard_match(pattern, filename):
    """Pure model of the firmware's fixed-length '?' wildcard matcher (0x17BA58)."""
    pb = pattern.encode("ascii") if isinstance(pattern, str) else pattern
    fb = filename.encode("ascii") if isinstance(filename, str) else filename
    if len(pb) != len(fb):
        return False
    return all(p == 0x3F or p == f for p, f in zip(pb, fb))


def fr_cmp_bls(field, bound):
    """Pure model of FR CMP bound,field + BLS (unsigned field <= bound)."""
    field &= 0xFFFFFFFF
    bound &= 0xFFFFFFFF
    diff = (field - bound) & 0xFFFFFFFF
    c = 1 if field < bound else 0
    z = 1 if diff == 0 else 0
    return bool(c or z)


def firmware_size_gate(kind, field14):
    """Pure model of setter gates on [0x9F59F90A+0x14] (kinds 1..3)."""
    if kind not in (1, 2, 3):
        return None
    field14 &= 0xFFFFFFFF
    if kind == 1:
        return field14 == 0x00700000
    if kind == 2:
        return field14 == 0x00080002
    return fr_cmp_bls(field14, 0x00040000)


def mode_dispatch_route(mode):
    """Pure model of 0x17AC50's 4-entry jump table (modes 0..4, default)."""
    mode &= 0xFFFFFFFF
    if mode in (1, 4):
        return "17AE82"
    if mode == 2:
        return "17AF0A"
    return None


def rom_bytes(rom, addr, n):
    off = addr - B_BASE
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


def pure_checks(rep):
    # P1: direct writer map / anti-tautology
    seen = [direct_writer_value(pc) for pc in sorted(DIRECT_WRITERS)]
    p1 = (
        len(DIRECT_WRITERS) == 6
        and seen == [0, 0, 1, 2, 3, 4]
        and direct_writer_value(0x17A61A) == 0
        and direct_writer_value(0x17B852) == 1
        and direct_writer_value(0x17BA4C) == 4
        and direct_writer_value(0x17B850) is None
        and direct_writer_value(0x40384) is None
    )
    rep.pure["direct_writers"] = {
        "store_pc_to_value": {hex(k): v for k, v in sorted(DIRECT_WRITERS.items())},
        "unknown_pc": None,
    }
    rep.check("P1 direct-writer value model: 6 stores = {0,0,1,2,3,4}, unknown None", p1)

    # P2: wildcard matcher positives/negatives/boundaries
    pats = [w[2].rstrip(b"\x00").decode("ascii") for w in WILDCARDS]
    names = ["B3000111.BIN", "A3000111.BIN", "S1234567.BIN", "_WT40001.BIN"]
    pos = [(p, n) for p in pats for n in names if wildcard_match(p, n)]
    expected_pos = [(pats[i], names[i]) for i in range(4)]
    boundary = [
        ("B300????.BIN", "C3000111.BIN"),   # fixed prefix mismatch
    ("B300????.BIN", "B3000110.BIN"),   # wildcard tail still matches (all '?')
        ("B300????.BIN", "B300111.BIN"),    # one byte shorter
        ("B300????.BIN", "B30001111.BIN"),  # one byte longer
        ("S???????.BIN", "S1234567.BIN"),   # 7 '?' inside 12-byte name
        ("S???????.BIN", "S123456.BIN"),    # 6 payload chars -> shorter
        ("_WT4????.BIN", "?WT40001.BIN"),   # literal '_' must not match '?'
        ("_WT4????.BIN", "_WT40001.BIN"),
    ]
    boundary_expected = [False, True, False, False, True, False, False, True]
    got_b = [wildcard_match(p, n) for p, n in boundary]
    p2 = (
        len(WILDCARDS) == 4
        and all(len(w[2].rstrip(b"\x00")) == 12 for w in WILDCARDS)
        and len(pos) == 4 and sorted(pos) == sorted(expected_pos)
        and got_b == boundary_expected
        and any(got_b) and not all(got_b)
    )
    rep.pure["wildcard"] = {
        "patterns": pats,
        "positive_pairs": [[p, n] for p, n in sorted(pos)],
        "boundary": [{"pattern": p, "name": n, "got": g} for (p, n), g in zip(boundary, got_b)],
    }
    rep.check("P2 wildcard model: 4 patterns exact positives + length/literal negatives", p2)

    # P3: unsigned CMP/BLS + setter size gates + disjointness
    vec = [
        (1, 0x006FFFFF, False), (1, 0x00700000, True), (1, 0x00700001, False),
        (2, 0x00080001, False), (2, 0x00080002, True), (2, 0x00080003, False),
        (3, 0x00000000, True), (3, 0x0003FFFF, True), (3, 0x00040000, True),
        (3, 0x00040001, False), (3, 0xFFFFFFFF, False),
    ]
    got_v = [(k, f, firmware_size_gate(k, f)) for k, f, _ in vec]
    exp_v = [(k, f, e) for k, f, e in vec]
    gate_vals = [0, 1, 0x3FFFF, 0x40000, 0x40001, 0x700000, 0x80002, 0xFFFFFFFF]
    overlap = 0
    for f in gate_vals:
        hits = [k for k in (1, 2, 3) if firmware_size_gate(k, f)]
        if len(hits) > 1:
            overlap += 1
    # exhaustive boundary around 0x40000 for the CMP/BLS unsigned edge
    cmp_bad = 0
    for f in range(0x3FFE0, 0x40020):
        want = f <= 0x40000
        if fr_cmp_bls(f, 0x40000) != want:
            cmp_bad += 1
    p3 = (
        got_v == exp_v
        and all(firmware_size_gate(k, 0) is None for k in (0, 4, 5))
        and overlap == 0 and cmp_bad == 0
        and firmware_size_gate(3, 0x40000) is True
        and firmware_size_gate(3, 0x40001) is False
    )
    rep.pure["size_gate"] = {
        "vectors": [{"kind": k, "field14": hex(f), "got": g} for k, f, g in got_v],
        "overlap_count": overlap,
        "cmp_bls_boundary_mismatch": cmp_bad,
    }
    rep.check("P3 size gate model: exclusivity + inclusive 0x40000 BLS boundary", p3)

    # P4: mode dispatch route exhaustive 8-bit states
    routes = {m: mode_dispatch_route(m) for m in range(256)}
    n_ae82 = sum(1 for v in routes.values() if v == "17AE82")
    n_af0a = sum(1 for v in routes.values() if v == "17AF0A")
    n_none = sum(1 for v in routes.values() if v is None)
    p4 = (
        n_ae82 == 2 and n_af0a == 1 and n_none == 253
        and routes[1] == "17AE82" and routes[4] == "17AE82"
        and routes[2] == "17AF0A" and routes[0] is None
        and routes[3] is None and routes[5] is None and routes[255] is None
    )
    rep.pure["dispatch_route"] = {
        "counts": {"17AE82": n_ae82, "17AF0A": n_af0a, "none": n_none},
        "boundaries": {str(m): routes[m] for m in (0, 1, 2, 3, 4, 5, 255)},
    }
    rep.check("P4 dispatch-route model: 256 modes => {1,4}->AE82, 2->AF0A, rest none", p4)


def static_checks(rep, rom):
    # S1: all 4-byte immediate occurrences of MODE_ADDR and direct stores
    occ_pcs = sorted(a - 2 for a in find_u32(rom, MODE_ADDR))
    ldi_bytes_ok = all(rom_bytes(rom, pc, 6) == b"\x9f\x8c" + struct.pack(">I", MODE_ADDR)
                       for pc in LDI32_PCS)
    stores_ok = all(rom_bytes(rom, spc, 2) == b"\x14\xc0" for spc in DIRECT_WRITERS)
    const_anchors = (
        (0x17A612, b"\xc0\x00"), (0x17A6BA, b"\xc0\x00"),
        (0x17B84A, b"\xc0\x10"), (0x17B8A4, b"\xc0\x20"),
        (0x17B95C, b"\xc0\x30"), (0x17BA4A, b"\xc0\x40"),
    )
    const_ok = all(rom_bytes(rom, a, 2) == b for a, b in const_anchors)
    readers_ok = all(rom_bytes(rom, pc, 2) == b"\x04\xc0" for pc in READER_LOAD_PCS)
    getter_ok = (rom_bytes(rom, GETTER_PC, 6) == b"\x9f\x8c" + struct.pack(">I", MODE_ADDR)
                 and rom_bytes(rom, GETTER_PC + 6, 2) == b"\x9f\x20")
    s1 = (occ_pcs == sorted(LDI32_PCS) and ldi_bytes_ok and stores_ok and const_ok
          and readers_ok and getter_ok)
    rep.static["mode_immediates"] = {
        "count": len(occ_pcs),
        "ldi32_pcs": [hex(p) for p in occ_pcs],
        "direct_stores": {hex(k): v for k, v in sorted(DIRECT_WRITERS.items())},
        "getter_pc": hex(GETTER_PC),
        "reader_load_pcs": [hex(p) for p in READER_LOAD_PCS],
        "const_store_bytes_ok": const_ok,
    }
    rep.check("S1 static: 9 immediates = 6 stores(0/0/1/2/3/4) + getter + 2 readers", s1)

    # S2: wildcard literals and their unique pointer immediates
    wc_ok = True
    wc_rec = []
    for kind, addr, literal, ptr_occ in WILDCARDS:
        got_lit = rom_bytes(rom, addr, len(literal)) == literal
        refs = find_u32(rom, addr)
        ptr_ok = refs == [ptr_occ] and rom_bytes(rom, ptr_occ - 2, 2) == b"\x9f\x84"
        wc_ok = wc_ok and got_lit and ptr_ok
        wc_rec.append({
            "kind": kind, "addr": hex(addr), "literal": literal.rstrip(b"\x00").decode("ascii"),
            "ptr_ref": hex(ptr_occ), "ok": got_lit and ptr_ok,
        })
    rep.static["wildcards"] = wc_rec
    rep.check("S2 static: B300/A300/S/_WT4 wildcard literals + single pointer refs", wc_ok)

    # S3: screen table entries 260/266 + direct/relative call graph
    flags260, init260, step260 = struct.unpack(">III", rom_bytes(rom, SCREEN_ENTRY_260, 12))
    flags266, init266, step266 = struct.unpack(">III", rom_bytes(rom, SCREEN_ENTRY_266, 12))
    refs_zero1 = find_u32(rom, FUNC_ZERO1)
    refs_zero2 = find_u32(rom, FUNC_ZERO2)
    caller1_ok = (refs_zero1 == [0x21C1F6]
                  and rom_bytes(rom, 0x21C1F4, 6) == b"\x9f\x8c" + struct.pack(">I", FUNC_ZERO1)
                  and rom_bytes(rom, 0x21C1FA, 2) == b"\x97\x1c")
    caller2_ok = (refs_zero2 == [0x248506]
                  and rom_bytes(rom, 0x248504, 6) == b"\x9f\x8c" + struct.pack(">I", FUNC_ZERO2)
                  and rom_bytes(rom, 0x24850A, 2) == b"\x97\x1c")
    table_ok = (
        (flags260, init260, step260) == (0xC0000000, SCREEN_INIT_260, 0x24854A)
        and (flags266, init266, step266) == (0xC0000000, SCREEN_INIT_266, 0x21C224)
        and struct.unpack(">I", rom_bytes(rom, SCREEN_ENTRY_260 + 4, 4))[0] == SCREEN_INIT_260
        and struct.unpack(">I", rom_bytes(rom, SCREEN_ENTRY_266 + 4, 4))[0] == SCREEN_INIT_266
    )
    step_call_ok = rom_bytes(rom, 0x21C2E8, 2) == b"\xd7\x77"
    sub_ok = True
    sub_rec = []
    for target, ptr_occ, call_pc, call_bytes, writer_pc in (
        (FUNC_SET1, 0x17A64E, 0x17B584, b"\xd8\xca", FUNC_MODE1),
        (FUNC_SET2, 0x17A670, 0x17B5F2, b"\xd9\x35", FUNC_MODE2),
        (FUNC_SET3, 0x17A692, 0x17B660, b"\xd9\x2b", FUNC_MODE3),
        (FUNC_SET4, 0x17A6F6, 0x17B6F2, b"\xd9\x3e", FUNC_MODE4),
    ):
        refs = find_u32(rom, target)
        ok = (refs == [ptr_occ]
              and rom_bytes(rom, ptr_occ - 2, 6) == b"\x9f\x8c" + struct.pack(">I", target)
              and rom_bytes(rom, call_pc, 2) == call_bytes)
        # each mode writer function has zero 4-byte pointer refs
        ok = ok and find_u32(rom, writer_pc) == []
        sub_ok = sub_ok and ok
        sub_rec.append({
            "setter": hex(target), "setter_ref": hex(ptr_occ), "call_pc": hex(call_pc),
            "writer": hex(writer_pc), "writer_4b_refs": len(find_u32(rom, writer_pc)), "ok": ok,
        })
    s3 = caller1_ok and caller2_ok and table_ok and step_call_ok and sub_ok
    rep.static["entry_graph"] = {
        "screen260": {"entry": hex(SCREEN_ENTRY_260), "flags": hex(flags260),
                      "init": hex(init260), "step": hex(step260)},
        "screen266": {"entry": hex(SCREEN_ENTRY_266), "flags": hex(flags266),
                      "init": hex(init266), "step": hex(step266)},
        "zero1_refs": [hex(a) for a in refs_zero1],
        "zero2_refs": [hex(a) for a in refs_zero2],
        "step266_relative_call": hex(0x21C2E8),
        "sub_setters": sub_rec,
    }
    rep.check("S3 static: screen 260/266 init are sole 4B entry refs; setters/writers chained", s3)

    # S4: gate instruction anchors for mode 1/2/3/4
    g_ok = (
        rom_bytes(rom, 0x17B53E, 6) == b"\x9f\x81" + struct.pack(">I", 0x00700000)
        and rom_bytes(rom, 0x17B544, 2) == b"\xaa\x10"
        and rom_bytes(rom, 0x17B546, 2) == b"\xe2\x02"
        and rom_bytes(rom, 0x17B5AE, 4) == bytes.fromhex("9b810002")
        and rom_bytes(rom, 0x17B5B2, 2) == b"\xaa\x10"
        and rom_bytes(rom, 0x17B5B4, 2) == b"\xe2\x02"
        and rom_bytes(rom, 0x17B61C, 4) == bytes.fromhex("9b410000")
        and rom_bytes(rom, 0x17B620, 2) == b"\xaa\x10"
        and rom_bytes(rom, 0x17B622, 2) == b"\xee\x02"
        and rom_bytes(rom, 0x17B688, 4) == bytes.fromhex("9b0d036b")
        and rom_bytes(rom, 0x17B68C, 2) == b"\x02\xb0"
        and rom_bytes(rom, 0x17B694, 2) == b"\xa8\x20"
        and rom_bytes(rom, 0x17B696, 2) == b"\xe2\x02"
        and rom_bytes(rom, 0x17B69C, 4) == bytes.fromhex("9b0d03ee")
        and rom_bytes(rom, 0x17B6A0, 2) == b"\x02\xb0"
        and rom_bytes(rom, 0x17B6A2, 2) == b"\xa8\x00"
        and rom_bytes(rom, 0x17B6A4, 2) == b"\xe2\x02"
        and rom_bytes(rom, 0x17B6AE, 6) == b"\x9f\x81" + struct.pack(">I", 0x01000000)
        and rom_bytes(rom, 0x17B6B4, 2) == b"\xaa\x10"
        and rom_bytes(rom, 0x17B6B6, 2) == b"\xee\x02"
    )
    rep.static["gate_anchors"] = {
        "mode1": {"eq": "0x00700000", "ldi_pc": "0x17b53e", "cmp_pc": "0x17b544"},
        "mode2": {"eq": "0x00080002", "ldi_pc": "0x17b5ae", "cmp_pc": "0x17b5b2"},
        "mode3": {"le": "0x00040000", "ldi_pc": "0x17b61c", "bls_pc": "0x17b622"},
        "mode4": {"sys36b_eq": 2, "sys3ee_eq": 0, "field14_le": "0x01000000"},
    }
    rep.check("S4 static: setter gate opcodes/immediates match mode1/2/3 AND mode4 predicates", g_ok)

    # S5: zero2 top-level readiness and WT4 dispatch anchors
    s5 = (
        rom_bytes(rom, 0x17A790, 6) == b"\x9f\x84" + struct.pack(">I", 0x9F5A0D00)
        and rom_bytes(rom, 0x17A796, 4) == bytes.fromhex("9b0d036b")
        and rom_bytes(rom, 0x17A79C, 2) == b"\xa8\x20"
        and rom_bytes(rom, 0x17A79E, 2) == b"\xe2\x02"
        and rom_bytes(rom, 0x17A7A4, 4) == bytes.fromhex("9b0d03ee")
        and rom_bytes(rom, 0x17A7AA, 2) == b"\xa8\x00"
        and rom_bytes(rom, 0x17A7AC, 2) == b"\xe2\x02"
        and rom_bytes(rom, 0x17A7B2, 6) == b"\x9f\x8c" + struct.pack(">I", 0x120F44)
        and rom_bytes(rom, 0x17A7B8, 2) == b"\x97\x1c"
        and rom_bytes(rom, 0x17A7C2, 6) == b"\x9f\x8c" + struct.pack(">I", 0x84A2)
    )
    rep.static["zero2_precondition"] = {
        "sys36b": "0x9f5a106b", "sys3ee": "0x9f5a10ee",
        "call_120f44_pc": "0x17a7b2", "byte_84a2_pc": "0x17a7c2",
        "ok": s5,
    }
    rep.check("S5 static: zero2 readiness gate reads 0x9F5A106B==2 / 0x9F5A10EE==0", s5)

    # S6: boot zero-fill loop at 0x40384 covers MODE_ADDR and NATURAL_C
    mode_off = MODE_ADDR - BOOT_CLEAR_BASE
    ctx_off = NATURAL_C - BOOT_CLEAR_BASE
    loop_ok = (
        rom_bytes(rom, 0x40370, 6) == b"\x9f\x81" + struct.pack(">I", BOOT_CLEAR_SPAN)
        and rom_bytes(rom, 0x40376, 6) == b"\x9f\x8d" + struct.pack(">I", BOOT_CLEAR_BASE)
        and rom_bytes(rom, 0x40380, 2) == b"\xa5\xc1"
        and rom_bytes(rom, 0x40382, 2) == b"\xf3\xfe"
        and rom_bytes(rom, 0x40384, 2) == b"\x10\x10"
    )
    cover_ok = (
        0 <= mode_off <= BOOT_CLEAR_LAST and mode_off % 4 == 0
        and 0 <= ctx_off <= BOOT_CLEAR_LAST and ctx_off % 4 == 0
    )
    s6 = loop_ok and cover_ok
    rep.static["boot_clear_loop"] = {
        "pc": hex(BOOT_CLEAR_PC), "base": hex(BOOT_CLEAR_BASE),
        "span": hex(BOOT_CLEAR_SPAN), "last_offset": hex(BOOT_CLEAR_LAST),
        "mode_offset": hex(mode_off), "context_ptr_offset": hex(ctx_off),
        "covered": cover_ok, "opcodes_ok": loop_ok,
    }
    rep.check("S6 static: boot zero-fill loop 0x40384 covers [0x9F59F8B8] (offset 0x13448)", s6)


def qemu_monitor_boot_dump_mode(tmpdir):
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
        conn.sendall(('pmemsave 0x%X %d "mode.bin"\n' % (MODE_ADDR, MODE_SIZE)).encode("ascii"))
        read_prompt()
        fpath = Path(tmpdir) / "mode.bin"
        fend = time.time() + 3.0
        while time.time() < fend and not fpath.exists():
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
    mode_bytes = (Path(tmpdir) / "mode.bin").read_bytes() if os.path.exists(os.path.join(tmpdir, "mode.bin")) else b""
    log_text = Path(log).read_text(encoding="utf-8", errors="replace") if os.path.exists(log) else ""
    return mode_bytes, log_text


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


def parse_stw(lines, addr):
    rows = []
    for line in lines:
        m = STW_RE.search(line)
        if not m:
            continue
        a = int(m.group(2), 16)
        if addr <= a < addr + MODE_SIZE:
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

    runs = (
        ("screen_init", (BOOT_CLEAR_PC, SCREEN_INIT_266, SCREEN_INIT_260)),
        ("zero_writers", (BOOT_CLEAR_PC, 0x17A61A, 0x17A6C2)),
        ("mode12_writers", (BOOT_CLEAR_PC, 0x17B852, 0x17B8AC)),
        ("mode34_writers", (BOOT_CLEAR_PC, 0x17B964, 0x17BA4C)),
    )
    with tempfile.TemporaryDirectory(prefix="r264_") as td:
        mode_bytes, boot_log = qemu_monitor_boot_dump_mode(td)
        boot_pcs = parse_reg_pcs(boot_log.splitlines())
        d1 = mode_bytes == b"\x00\x00\x00\x00" and boot_pcs == {BOOT_CLEAR_PC}
        rep.dynamic["boot_dump"] = {
            "mode_addr": hex(MODE_ADDR), "mode_bytes_hex": mode_bytes.hex(),
            "reglog_pcs": sorted(hex(x) for x in boot_pcs),
        }
        rep.check("D1 QEMU boot: mode word reads 0; reglog boot PC 0x40384 positive control hits", d1)

        run_recs = {}
        for name, pcs in runs:
            lines = qemu_natural_b(td, name, 12.0, pcs, MODE_ADDR, MODE_SIZE)
            rows = parse_stw(lines, MODE_ADDR)
            logged = parse_reg_pcs(lines)
            reg_lines = sum(1 for line in lines if REG_FULL_RE.search(line))
            run_recs[name] = {
                "reglog_pcs": sorted(hex(x) for x in logged),
                "reglog_line_count": reg_lines,
                "stw_rows": rows,
                "target_pcs": [hex(x) for x in pcs],
            }
        rep.dynamic["natural_runs"] = run_recs

        # D2: screen 260/266 init zero hits, boot positive control hit in each run
        d2 = True
        for name in ("screen_init",):
            rec = run_recs[name]
            logged = {int(x, 16) for x in rec["reglog_pcs"]}
            d2 = d2 and logged == {BOOT_CLEAR_PC} and rec["reglog_line_count"] == 1
            d2 = d2 and SCREEN_INIT_260 not in logged and SCREEN_INIT_266 not in logged
        rep.check("D2 natural B 12s: screen 260/266 init 0 hits; boot PC positive control 1 hit", d2)

        # D3: all six direct writer PCs zero hits, boot positive control hit in each run
        writer_targets = set(DIRECT_WRITERS)
        d3 = True
        for name in ("zero_writers", "mode12_writers", "mode34_writers"):
            rec = run_recs[name]
            logged = {int(x, 16) for x in rec["reglog_pcs"]}
            d3 = d3 and logged == {BOOT_CLEAR_PC} and rec["reglog_line_count"] == 1
            d3 = d3 and not (logged & writer_targets)
        rep.check("D3 natural B 12s: 6 direct writer PCs 0 hits; boot PC positive control 1 hit", d3)

        # D4: stw watch on mode word exactly one boot 0->0 write per run, deterministic steps
        all_rows = [r for rec in run_recs.values() for r in rec["stw_rows"]]
        steps = sorted({r["steps"] for r in all_rows})
        d4 = (
            len(all_rows) == 4
            and all(len(rec["stw_rows"]) == 1 for rec in run_recs.values())
            and all(r["pc"] == BOOT_CLEAR_PC and r["addr"] == MODE_ADDR and r["size"] == 4
                    and r["old"] == 0 and r["new"] == 0 for r in all_rows)
            and len(steps) == 1 and steps[0] > 0
        )
        rep.dynamic["stw_summary"] = {
            "runs": len(run_recs), "rows_total": len(all_rows),
            "unique_steps": steps,
            "all_boot_zero_rows": all(
                r["pc"] == BOOT_CLEAR_PC and r["old"] == 0 and r["new"] == 0 for r in all_rows
            ),
        }
        rep.check("D4 natural B 12s x4: mode word only boot write 0->0 at 0x40384 (steps equal)", d4)


def main():
    rom = Path(FWB).read_bytes() if os.path.exists(FWB) else b""
    if not rom:
        print("SKIP/ENV-MISSING firmware not found", flush=True)
        return 2
    rep = Rep()
    pure_checks(rep)
    static_checks(rep, rom)
    dynamic_checks(rep, rom)
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 264,
        "known_issues": "§一.1 P1 (R263 next-step ①)",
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
